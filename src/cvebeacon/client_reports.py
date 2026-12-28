"""Printable workbooks from the same saved comparisons as Client progress."""

from datetime import date, timedelta
from hashlib import sha256
from io import BytesIO
import os
import re
import secrets
import unicodedata
from zipfile import ZipFile

from openpyxl import Workbook
from openpyxl.styles import Alignment, Font, PatternFill
from openpyxl.utils import get_column_letter

from .client_progress import client_progress, count
from .errors import CVEBeaconError, ReportingError, StateError
from .inventory import load_inventory
from .inventory_journal import pending_exists
from .private_storage import private_file, validate_file
from .reporting import _safe
from .watch.reported import format_timestamp


def _advisory(entry, lists, held):
    item, previous = entry["finding"], entry["previous"]
    prefix, separator = ("earlier ", " · later ") if held else ("", " → ")

    def pair(value):
        return (prefix + value(previous) + separator if previous else "") + value(item)

    identifier = item.cve or item.advisory
    if identifier != item.advisory:
        identifier += " · " + item.advisory
    if lists:
        kev = {True: "Yes", False: "Not listed", None: "not recorded"}
        identifier += "\n" + lists + " " + pair(lambda f: kev[f.exploited])
    status = "Earlier only · " if entry["earlier"] else ""
    if previous and previous.affected != item.affected:
        status = prefix.capitalize() + ("Affected" if previous.affected else "Needs review") + separator
    lines = []
    for label, total, assets in entry["groups"]:
        more = f" ({len(assets)} of {total} assets shown)" if total > len(assets) else ""
        lines.append(f"{label} ({total}) · {', '.join(assets)}{more}")
    lines.extend(entry["warnings"])
    score = pair(lambda f: str(f.score) if f.score is not None else "not recorded")
    seen = format_timestamp(item.first_seen) if item.first_seen else "not recorded"
    return identifier, status + "\n".join(lines), f"CVSS {score}\nFirst seen {seen}"


def workbook(report, row):
    name, month = row["name"], report["target"][:7]
    book = Workbook()
    book.remove(book.active)
    book.properties.creator = "CVEBeacon"
    heading = Font(bold=True, color="FFFFFF")
    fill = PatternFill("solid", fgColor="204666")
    wrap = Alignment(wrap_text=True, vertical="center")
    center = Alignment(wrap_text=True, vertical="center", horizontal="center")

    def line(sheet, *values, title=False):
        sheet.append([_safe(value) for value in values])
        index = sheet.max_row
        if len(values) == 1:
            sheet.merge_cells(start_row=index, end_row=index, start_column=1, end_column=len(sheet.column_dimensions))
            sheet.row_dimensions[index].height = 21 + 15 * (len(values[0]) // 75)
        for cell in sheet[index]:
            cell.alignment = center if sheet.title == "Summary" and cell.column > 1 else wrap
            if title:
                cell.font, cell.fill = heading, fill

    def table(title, widths, headers):
        sheet = book.create_sheet(title)
        sheet.sheet_view.showGridLines = False
        sheet.sheet_properties.pageSetUpPr.fitToPage = True
        sheet.page_setup.fitToWidth, sheet.page_setup.fitToHeight = 1, 0
        if title == "Advisories":
            sheet.page_setup.orientation = "landscape"
        sheet.print_title_rows = "1:2"
        sheet.freeze_panes = "A3"
        for index, width in enumerate(widths, 1):
            sheet.column_dimensions[get_column_letter(index)].width = width
        line(sheet, f"{name} · {month} (UTC) · {title}", title=True)
        line(sheet, *headers, title=True)
        return sheet

    summary = table("Summary", (35, 29, 29), ("Client progress", "Earlier", "Later"))
    summary.page_setup.fitToHeight = 1
    earlier, later = report["earlier"].completed_at, report["latest"].completed_at
    seconds = format_timestamp(earlier) == format_timestamp(later)
    line(summary, "Scan", *(format_timestamp(stamp, seconds=seconds) for stamp in (earlier, later)))
    lists = report["list_label"] if report["lists"] else ""
    labels = ("Affected advisories", report["list_label"], "Advisories needing review", None,
              "Inconclusive assets", "No results", "Assets needing review")
    sides = row["then"], row["now"]
    for index, label in enumerate(labels):
        if not label or index == 5 and not any(side and side[5] for side in sides):
            continue
        if index == 1 and not lists:
            line(summary, label, "—")
        else:
            line(summary, label, *(count(side, index) for side in sides))
    line(summary, "Changes", title=True)
    for label, field in (("New", "added"), ("No longer found", "gone")):
        line(summary, label, row[field] if row["comparable"] else "—")
    line(summary, "Assets with incomplete checks", row["gaps"])
    line(summary, "How to read this page", title=True)
    if report["fallback"]:
        line(summary, "No earlier scan was available, so the comparison starts with the first successful scan of the month.")
    if not row["comparable"]:
        side = "later" if row["then"] else "earlier"
        line(summary, f"No {side} results for this client. Changes cannot be measured.")
    if row["gaps"]:
        line(summary, "Incomplete checks in either scan can lower advisory counts.")
    if lists:
        line(summary, "KEV lists flaws known to be actively exploited. See the Advisories sheet for details.")
        line(summary, f"{lists} counts affected advisories listed there. Other sources can report active exploitation.")
    else:
        line(summary, "No KEV lists enabled.")
    line(summary, "Dismissed findings are included.")
    if "VulnCheck" in report["lists"]:
        line(summary, "Saved history cannot confirm VulnCheck listings.")
    for term in report["terms"]:
        line(summary, term)

    detail = table("Advisories", (39, 57, 38), ("Advisory", "Status and assets", "CVSS and first seen"))
    if row.get("reminders"):
        line(detail, "Version unknown · Ask the client for the installed version", title=True)
        if row["reminder_count"] > len(row["reminders"]):
            line(detail, f"Showing {len(row['reminders'])} of {row['reminder_count']} products.")
        line(detail, "Product in later scan", "Sites and possible matches", "Check first", title=True)
        for item in row["reminders"]:
            total = item["site_count"]
            sites = f"{total} site{'s' if total != 1 else ''} · " + ", ".join(item["sites"]) if total else ""
            if total > 3:
                sites += f" and {total - 3} more"
            line(detail, item["product"], (sites + "\n" + item["counts"]).strip(), ", ".join(item["top"]))
    if not row["sections"]:
        line(detail, "No advisories recorded as affected or needing review for this client in the scans shown.")
    for section in row["sections"]:
        title, total, entries = section["title"], section["total"], section["rows"]
        line(detail, f"{title} · {total}", title=True)
        if total > len(entries):
            line(detail, f"Showing {len(entries)} of {total} advisories.")
        for entry in entries:
            line(detail, *_advisory(entry, lists, title == "Not compared"))
    if row["gaps"]:
        checks = table("Incomplete checks", (32, 61), ("Asset", "Incomplete checks"))
        if row["gaps"] > len(row["unchecked"]):
            line(checks, f"Showing {len(row['unchecked'])} of {row['gaps']} assets.")
        for asset, issue in row["unchecked"]:
            line(checks, asset, issue)
    data = BytesIO()
    book.save(data)
    ascii_name = unicodedata.normalize("NFKD", name).encode("ascii", "ignore").decode()
    slug = re.sub("[^a-z0-9]+", "-", ascii_name.lower()).strip("-")[:40].rstrip("-") or "client"
    suffix = sha256(name.casefold().encode()).hexdigest()[:12]
    return f"client-{month}-{slug}-{suffix}.xlsx", data.getvalue()


def _publish(temporary, destination):
    if os.name == "nt":
        # Windows rename already refuses to replace an existing file.
        os.rename(temporary, destination)
        return
    # POSIX rename replaces its target. Reserve the name only after the ZIP closes.
    fd = os.open(destination, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    with os.fdopen(fd, "wb") as stream:
        reservation = os.fstat(stream.fileno())
        if not os.path.samestat(reservation, destination.lstat()):
            raise FileExistsError
        try:
            os.replace(temporary, destination)
        except BaseException:
            if os.path.lexists(destination) and os.path.samestat(reservation, destination.lstat()):
                destination.unlink()
            raise


def write_reports(config, directory, month, today):
    current = today.replace(day=1)
    if month is None:
        month = (current - timedelta(days=1)).isoformat()[:7]
    try:
        start = date.fromisoformat(month + "-01")
        if start >= current or start.isoformat()[:7] != month:
            raise ValueError
    except ValueError:
        raise ReportingError("Choose a finished month in UTC (YYYY-MM).") from None
    directory = directory.absolute()
    destination = directory / f"cvebeacon-clients-{month}.zip"
    temporary = directory / f".{secrets.token_hex(12)}.tmp"
    incomplete = []
    shortened = []
    clients = []

    def write(report, row):
        clients.append(row["name"])
        filename, data = workbook(report, row)
        if filename in archive.NameToInfo:
            raise ReportingError("Duplicate workbook name. No ZIP written.")
        try:
            archive.writestr(filename, data)
        except OSError:
            raise ReportingError(f"Cannot write the ZIP in {directory}. Check free space and write permissions.") from None
        if report["fallback"] or not row["comparable"] or row["held"] or row["gaps"]:
            incomplete.append(row["name"])
        if (row["gaps"] > len(row["unchecked"])
                or any(s["total"] > len(s["rows"]) for s in row["sections"])
                or any(total > len(assets) for section in row["sections"] for entry in section["rows"]
                       for _, total, assets in entry["groups"])):
            shortened.append(row["name"])

    try:
        directory.mkdir(parents=True, exist_ok=True)
    except OSError:
        raise ReportingError(f"Cannot use {directory}. Choose a writable directory with --output-dir.") from None
    try:
        if os.path.lexists(destination):
            raise FileExistsError
        if os.name == "nt":
            fd = private_file(temporary, create=True, exclusive=True)
        else:
            # Request private access at creation, even on shares without chmod.
            fd = os.open(temporary, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        try:
            with os.fdopen(fd, "wb") as stream, ZipFile(stream, "w") as archive:
                if os.name != "nt":
                    validate_file(fd, temporary)
                report = client_progress(config.database_path, month=start, write_client=write,
                                         cvedb=config.cvedb_active(), vulncheck=config.vulncheck_active())
            if report is None:
                raise ReportingError("No ZIP written. Check the scan history and available space for the workbooks.")
            if not report.get("total"):
                message = "No scan succeeded in the selected month."
                if report.get("latest"):
                    message = "Only one scan succeeded in the selected month and none succeeded before it."
                print(month, "No clients in these scans." if report.get("earlier") else message, "No ZIP written.")
                return 4
            _publish(temporary, destination)
        finally:
            temporary.unlink(missing_ok=True)
    except FileExistsError:
        raise ReportingError(f"ZIP already exists at {destination}. Choose another output directory.") from None
    except StateError:
        raise ReportingError(f"Cannot create a private ZIP in {directory}. "
                             "Choose a folder that supports private files.") from None
    except OSError as exc:
        raise ReportingError(f"Cannot save the ZIP in {directory} ({exc.strerror or exc}). "
                             "Check write and rename permissions or choose another output directory.") from None
    print(f"{month} · {report['total']} workbook{'s' if report['total'] != 1 else ''} · {destination}")
    print("Incomplete comparisons:", ", ".join(incomplete) or "None")
    print("Shortened lists:", ", ".join(shortened) or "None")
    try:
        if config.managed_inventory and pending_exists(config.inventory_directory):
            raise StateError("Inventory change pending")
        inventory = config.effective_inventory
        if inventory is not None:
            assets = load_inventory(inventory, snapshot_directory=config.database_path.parent / "web-inventory",
                                    require_all=True)
            active = {asset.client.casefold() for asset in assets}
            absent = [name for name in clients if name.casefold() not in active]
            if absent:
                print("No longer in the current inventory:", ", ".join(absent))
    except (CVEBeaconError, OSError, ValueError, RecursionError):
        print("Could not check the current inventory.")
    print("Check every workbook for findings before you send it.")
    return 0
