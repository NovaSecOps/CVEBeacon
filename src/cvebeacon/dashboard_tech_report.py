"""Technology report and exports for the dashboard."""

import csv
from datetime import date
from io import BytesIO, StringIO
import json
import re
import unicodedata

from flask import Blueprint, abort, g, render_template, request, send_file, url_for

from . import clients, managed_inventory, web_assets
from .dashboard import requires
from .errors import CVEBeaconError
from .managed_inventory import client_key as inventory_client_key
from .reporting import write_xlsx_tables
from .tech_report import (
    CONFIDENCE_CHOICES, EXPLOITATION, FIELDS, PAGE_CVES_PER_ROW, PAGE_ROWS, PRESETS, SEVERITIES,
    InvalidReportFilters, _arg, build_report, managed_inventory_pending,
)
from .web_assets import (
    client_key, client_label, companion_available, read_directories, read_paths,
)
from .web_inventory import decode_json, read_bytes
from .web_inventory_actions import STATUS_BADGES, STATUS_LABELS
from .xlsx_safety import neutralize_formula

REPORT_VIEWS = ("site", "tech")
TECHNOLOGY_COLUMNS = (
    ("site", "Site"), ("technology", "Technology"), ("versions", "Versions"),
    ("confidence", "Confidence"), ("status", "Status"),
)
SUMMARY_COLUMNS = (
    ("window_count", "CVEs in window"), ("current_count", "Total current CVEs"),
    ("severity", "Highest severity"), ("max_cvss", "Max CVSS"), ("cisa_kev", "CISA KEV"),
    ("eu_kev", "EU KEV"), ("vulncheck_kev", "VulnCheck KEV"), ("exploitation", "Exploitation"), ("max_epss", "Max EPSS (%)"),
    ("newest_published", "Newest published"), ("first_found", "First found"),
)
BY_SITE_COLUMNS = (
    ("site", "Site"), ("technologies", "Technologies"), ("technology_count", "Technology rows"),
    ("monitored", "Monitored"), ("window_count", "CVEs in window"),
    ("current_count", "Total current CVEs"), ("critical", "Critical CVEs in window"),
    ("high", "High CVEs in window"), ("cisa_kev", "CISA KEV"), ("eu_kev", "EU KEV"),
    ("vulncheck_kev", "VulnCheck KEV"), ("active", "Actively exploited"),
    ("severity", "Highest severity"),
)
CVE_COLUMNS = (
    ("cve_id", "CVE ID"), ("advisory_id", "Advisory ID"), ("summary", "Summary"),
    ("applicability", "Applicability"), ("severity", "Severity"), ("cvss_score", "CVSS"),
    ("cvss_version", "CVSS version"), ("epss_score", "EPSS (%)"),
    ("epss_percentile", "EPSS percentile (%)"), ("cisa_kev", "CISA KEV"), ("eu_kev", "EU KEV"),
    ("vulncheck_kev", "VulnCheck KEV"), ("vulncheck_date_added", "VulnCheck date added"),
    ("exploitation", "Exploitation"), ("exploitation_sources", "Exploitation sources"),
    ("published", "Published"), ("modified", "Last modified"), ("first_seen", "First found"),
    ("last_seen", "Last seen"), ("fixed_versions", "Fixed versions"), ("references", "References"),
)
MIMETYPES = {
    "csv": "text/csv",
    "json": "application/json",
    "xlsx": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
}
MAX_QUERY_BYTES = 8 * 1024


def _cells(record, columns):
    for key, _ in columns:
        value = record.get(key)
        if isinstance(value, (list, tuple)):
            value = ", ".join(value)
        elif value is not None:
            if key in {"max_epss", "epss_score", "epss_percentile"}:
                value = round(value * 100, 5)
            elif key == "coverage" and value == "awaiting_scan":
                value = "Awaiting scan"
            elif key == "status":
                value = STATUS_LABELS[value]
            elif key == "exploitation":
                value = EXPLOITATION[value]
        yield value


def _headers(columns):
    return tuple(label for _, label in columns)


def _columns(columns, vulncheck):
    if vulncheck:
        return columns
    hidden = {"vulncheck_kev", "vulncheck_date_added"}
    return tuple(column for column in columns if column[0] not in hidden)


def _cve_rows(report, columns, *, include_empty=False):
    for row in report["technologies"]:
        technology = tuple(_cells(row, TECHNOLOGY_COLUMNS))
        if include_empty and row["coverage"] == "awaiting_scan":
            yield (*technology[:-1], "Monitored (Awaiting scan)", *(None for _ in columns))
        elif include_empty and row["window_count"] == 0 and report["filters"]["show_empty"]:
            yield (*technology, *(None for _ in columns))
        for cve in row["cves"]:
            yield (*technology, *_cells(cve, columns))


def _site_rows(report):
    """One export row per site, aggregating its technology rows and full CVE matches."""
    totals = report.get("site_totals", {})
    groups = {}
    for row in report["technologies"]:
        site = row.get("site") or "Site not recorded"
        group = groups.setdefault(site, {
            "site": site, "technologies": set(), "technology_count": 0, "monitored": 0,
            "current_count": 0, "severity": "unknown", "unavailable": False,
        })
        group["technologies"].add(row["technology"])
        group["technology_count"] += 1
        group["monitored"] += row["status"] == "monitored"
        if row["window_count"] is None or group["unavailable"]:
            group["unavailable"] = True
        else:
            group["current_count"] += row["current_count"] or 0
        if SEVERITIES.index(row["severity"]) > SEVERITIES.index(group["severity"]):
            group["severity"] = row["severity"]
    result = []
    for site in sorted(groups, key=str.casefold):
        group = groups[site]
        counts = totals.get(site, {})
        group["technologies"] = sorted(group["technologies"], key=str.casefold)
        group["window_count"] = counts.get("window_count", 0)
        for key in ("critical", "high", "cisa_kev", "eu_kev", "vulncheck_kev", "active"):
            group[key] = counts.get(key, 0)
        if group["unavailable"]:
            group["window_count"] = group["current_count"] = None
        group.pop("unavailable")
        result.append(group)
    return result


def _saved_clients(config):
    """Saved allowlist clients without creating or changing web storage."""
    clients = []
    try:
        assets, _ = read_directories(config)
        for path in sorted(assets.glob("*.json"))[:1000]:
            try:
                name = client_label(decode_json(read_bytes(path))["client"])
                if assets / f"{client_key(name)}.json" == path:
                    clients.append(name)
            except (CVEBeaconError, ValueError, OSError, KeyError, TypeError):
                continue
    except (CVEBeaconError, OSError, ValueError):
        pass
    return sorted(set(clients), key=str.casefold)


def _managed_client(config, client):
    """The managed-inventory key and profile presence, resolved only when enabled."""
    if not config.managed_inventory:
        return "", False
    try:
        key = inventory_client_key(client)
        return key, (config.inventory_directory / f"{key}.client").is_file()
    except (CVEBeaconError, OSError, ValueError):
        return "", False


def _matching_profile(config, key):
    """Read only the existing profile for key, without listing other clients."""
    if not config.managed_inventory:
        return None
    directory = config.inventory_directory
    try:
        if directory.is_symlink() or not directory.exists():
            return None
        path = directory / f"{key}.client"
        if not (path.exists() or path.is_symlink()):
            return None
        return managed_inventory.read_profile(directory, key)["name"]
    except (CVEBeaconError, OSError, ValueError, TypeError, AttributeError):
        return None


def _report_client(config, value):
    """Resolve one report label without replaying journals or listing other clients."""
    try:
        existing, _ = read_paths(config, value)
        if existing.exists() or existing.is_symlink():
            return value
    except (CVEBeaconError, OSError, ValueError):
        pass
    name = managed_inventory.normalized_client(value)
    candidate = _matching_profile(config, inventory_client_key(name))
    if candidate is not None:
        return candidate
    scanned = clients.client_name(config.database_path, name)
    return managed_inventory.normalized_client(scanned) if scanned is not None else name


def _site_groups(rows, *, open_site="", printable=False):
    groups = {}
    for row in rows:
        site = row.get("site") or "Site not recorded"
        group = groups.setdefault(site, {
            "site": site, "rows": [], "window_count": 0, "current_count": 0,
            "severity": "unknown", "unavailable": False,
        })
        group["rows"].append(row)
        if row["window_count"] is None or group["unavailable"]:
            group["unavailable"] = True
        else:
            group["window_count"] += row["window_count"]
            group["current_count"] += row["current_count"] or 0
        if SEVERITIES.index(row["severity"]) > SEVERITIES.index(group["severity"]):
            group["severity"] = row["severity"]
    result = []
    for index, site in enumerate(sorted(groups, key=str.casefold)):
        group = groups[site]
        group["count"] = len(group["rows"])
        if group["unavailable"]:
            group["window_count"] = group["current_count"] = None
        group["open"] = printable or (site == open_site if open_site else index == 0)
        result.append(group)
    return result


def _report_url(args, **updates):
    values = dict(args)
    for key, value in updates.items():
        if value is None:
            values.pop(key, None)
        else:
            values[key] = value
    return url_for("tech_report.index", **values)


def _window_label(window, export_args, *, custom_end=False):
    if window["kind"] == "all":
        label = "All time"
    elif window["kind"] == "range":
        label = f"{window['from']} to {window['to']}"
    elif window["kind"] == "days":
        label = f"Last {export_args.get('days')} days"
    else:
        label = f"Last {window['kind']} days"
    if custom_end:
        label += f" ending {window['to']}"
    return label


def _filter_chips(report, export_args, *, custom_end=False):
    filters, window = report["filters"], report["window"]
    chips = []
    custom_window = window["kind"] != "30" or custom_end
    if custom_window:
        chips.append({
            "label": "Window: " + _window_label(window, export_args, custom_end=custom_end),
            "url": _report_url(export_args, window=None, days=None,
                               **{"from": None, "to": None, "end": None}),
        })
    if window["field"] != "published":
        chips.append({"label": "Dates: " + FIELDS[window["field"]],
                      "url": _report_url(export_args, field=None)})
    if filters["site"]:
        chips.append({"label": "Site: " + filters["site"],
                      "url": _report_url(export_args, site=None)})
    if filters["category"]:
        chips.append({"label": "Category: " + filters["category"],
                      "url": _report_url(export_args, category=None)})
    if filters["status"] != "any":
        chips.append({"label": "Status: " + STATUS_LABELS[filters["status"]],
                      "url": _report_url(export_args, status=None)})
    if filters["severity"] != "any":
        chips.append({"label": "Minimum severity: " + filters["severity"].title(),
                      "url": _report_url(export_args, severity=None)})
    if filters["kev"] != "any":
        labels = {"cisa": "CISA", "eu": "EU", "vulncheck": "VulnCheck", "either": "Any catalog"}
        chips.append({"label": "KEV: " + labels[filters["kev"]],
                      "url": _report_url(export_args, kev=None)})
    if filters["exploited"] != "any":
        labels = {"active": "Active", "poc": "Active or PoC"}
        chips.append({"label": "Exploited: " + labels[filters["exploited"]],
                      "url": _report_url(export_args, exploited=None)})
    if filters["conf"] != list(CONFIDENCE_CHOICES):
        for level in CONFIDENCE_CHOICES:
            if level not in filters["conf"]:
                continue
            remaining = [value for value in CONFIDENCE_CHOICES
                         if value in filters["conf"] and value != level]
            chips.append({
                "label": level.title() + " confidence",
                "url": _report_url(export_args, conf=remaining or None),
            })
    if not filters["show_empty"]:
        chips.append({"label": "Hiding technologies with no CVEs",
                      "url": _report_url(export_args, show_empty=None)})
    return chips


def _active_filter_count(report, *, custom_end=False):
    filters, window = report["filters"], report["window"]
    count = int(window["kind"] != "30" or custom_end)
    count += int(window["field"] != "published")
    count += sum(bool(filters[key]) for key in ("site", "category"))
    count += sum(filters[key] != "any" for key in ("status", "severity", "kev", "exploited"))
    count += int(filters["conf"] != list(CONFIDENCE_CHOICES))
    count += int(not filters["show_empty"])
    return count


def _xlsx(report, vulncheck):
    payload = BytesIO()
    window = report["window"]
    dates = f"{window['from']} to {window['to']} UTC" if window["from"] else "All time"
    metadata = [
        ("Client", report["client"]), ("Window", f"{dates} · {FIELDS[window['field']]}"),
        ("Window type", window["kind"]), ("Generated at (UTC)", report["generated_at"]),
        ("Filters", json.dumps(report["filters"], ensure_ascii=False)),
    ]
    if report["cves_capped"]:
        metadata.append(("CVE details", "Capped at 50,000 CVE rows"))
    if report["notices"]:
        metadata.append(("Notices", " ".join(report["notices"])))
    columns = TECHNOLOGY_COLUMNS + _columns(SUMMARY_COLUMNS, vulncheck) + (("coverage", "Findings coverage"),)
    cve_columns = _columns(CVE_COLUMNS, vulncheck)
    site_columns = _columns(BY_SITE_COLUMNS, vulncheck)
    sites = _site_rows(report)
    write_xlsx_tables(payload, metadata, (
        ("Technologies", _headers(columns), (_cells(row, columns) for row in report["technologies"])),
        ("By site", _headers(site_columns), (_cells(row, site_columns) for row in sites)),
        ("CVEs", _headers(TECHNOLOGY_COLUMNS + cve_columns), _cve_rows(report, cve_columns)),
    ))
    payload.seek(0)
    return payload


def _csv(report, vulncheck):
    output = StringIO(newline="")
    writer = csv.writer(output, lineterminator="\r\n")
    cve_columns = _columns(CVE_COLUMNS, vulncheck)
    writer.writerow(_headers(TECHNOLOGY_COLUMNS + cve_columns))
    for row in _cve_rows(report, cve_columns, include_empty=True):
        writer.writerow(neutralize_formula(value) for value in row)
    return BytesIO(output.getvalue().encode("utf-8"))


def _json(report):
    result = {key: report[key] for key in ("client", "window", "generated_at", "filters", "technologies")}
    if report["notices"]:
        result["notices"] = report["notices"]
    return BytesIO(json.dumps(result, ensure_ascii=True, allow_nan=False).encode("utf-8"))


def _download_name(report, ext):
    name = unicodedata.normalize("NFKD", report["client"]).encode("ascii", "ignore").decode("ascii")
    slug = re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")[:64].rstrip("-") or "client"
    start = report["window"]["from"] or "all"
    end = report["window"]["to"] or "all"
    return f"cvebeacon-{slug}-{start}-{end}.{ext}"


def _export_args(report):
    window, filters = report["window"], report["filters"]
    args = {
        "client": report["client"], "window": window["kind"], "field": window["field"],
        "show_empty": int(filters["show_empty"]),
    }
    for key in ("site", "category", "conf", "status", "severity", "kev", "exploited"):
        if filters[key]:
            args[key] = filters[key]
    if window["kind"] == "range":
        args.update({"from": window["from"], "to": window["to"]})
    elif window["kind"] != "all":
        args["end"] = window["to"]
        if window["kind"] == "days":
            args["days"] = (date.fromisoformat(window["to"]) - date.fromisoformat(window["from"])).days + 1
    return args


def create_blueprint(config):
    blueprint = Blueprint("tech_report", __name__, url_prefix="/web-assets/report")

    class ReportPending(Exception):
        pass

    def unavailable():
        message = (
            "The report cannot be read while a managed inventory change is pending. "
            "Try this page or export again when the change finishes."
        )
        return render_template("error.html", code=503, message=message), 503, {
            "Retry-After": "1",
        }

    @blueprint.before_request
    def check_query_size():
        g.read_only_storage = True
        if len(request.query_string) > MAX_QUERY_BYTES:
            return "Report query string exceeds 8 KiB.", 414

    def required_option(name, limit):
        try:
            value = _arg(request.args, name, limit=limit).strip()
        except ValueError:
            abort(400)
        if not value:
            abort(400)
        return value

    def report(*, export=False):
        label = required_option("client", 256)
        try:
            canonical = client_label(label)
        except (CVEBeaconError, OSError, ValueError):
            abort(400)
        if managed_inventory_pending(config):
            raise ReportPending
        try:
            client = _report_client(config, canonical)
        except (CVEBeaconError, OSError, ValueError):
            abort(400)
        try:
            result = build_report(config, client, request.args, export=export)
        except InvalidReportFilters:
            abort(400)
        if managed_inventory_pending(config):
            raise ReportPending
        return result

    @blueprint.get("")
    @requires("view")
    def index():
        if not request.args.get("client", "").strip():
            clients = _saved_clients(config)
            return render_template(
                "tech_report.html", report=None, printable=False, clients=clients,
                inventory_clients=clients, available=companion_available(),
                notice=web_assets.COMPANION_NOTICE, marked=None, withdrawn=None,
            )
        try:
            result = report()
        except ReportPending:
            return unavailable()
        args = _export_args(result)
        windows = [(days, f"Last {days} days") for days in PRESETS] + [
            ("all", "All time"), ("days", "Custom last N days"), ("range", "Custom date range"),
        ]
        # The printable view opens every CVE list and drops the controls, so the browser's
        # "Save as PDF" produces a client-ready document without a PDF dependency.
        printable = request.args.get("print") == "1"
        view = request.args.get("view")
        view = view if view in REPORT_VIEWS else "site"
        site_groups = _site_groups(result["technologies"], open_site=result["filters"]["site"],
                                   printable=printable)
        custom_end = "end" in request.args
        chips = _filter_chips(result, {**args, "view": view}, custom_end=custom_end)
        active_filters = _active_filter_count(result, custom_end=custom_end)
        reset_args = {"client": result["client"]}
        if view != "site":
            reset_args["view"] = view
        reset_url = url_for("tech_report.index", **reset_args)
        view_urls = {
            "site": url_for("tech_report.index", **args),
            "tech": url_for("tech_report.index", view="tech", **args),
        }
        xlsx_url = url_for("tech_report.export", format="xlsx", **args)
        csv_url = url_for("tech_report.export", format="csv", **args)
        json_url = url_for("tech_report.export", format="json", **args)
        print_url = url_for("tech_report.index", print=1, filters=1, **args)
        read_only = bool(getattr(g, "accounts", False)) and "manage_web_assets" not in (
            getattr(g, "permissions", None) or ())
        clients = [] if printable else _saved_clients(config)
        client_key, has_client_inventory = _managed_client(config, result["client"])
        return render_template(
            "tech_report.html", report=result, export_args=args, windows=windows, fields=FIELDS,
            printable=printable, vulncheck_on=config.vulncheck_active(),
            severities=[("any", "Any severity"), *((level, level.title()) for level in SEVERITIES[2:])],
            confidence_choices=CONFIDENCE_CHOICES,
            status_labels=STATUS_LABELS, status_badges=STATUS_BADGES, exploitation=EXPLOITATION,
            page_rows=PAGE_ROWS, page_cves=PAGE_CVES_PER_ROW,
            view=view, view_urls=view_urls, site_groups=site_groups, filter_chips=chips,
            tab_counts=result.get("tab_counts", {}),
            active_filter_count=active_filters, reset_url=reset_url,
            xlsx_url=xlsx_url, csv_url=csv_url, json_url=json_url, print_url=print_url,
            read_only=read_only, clients=clients, inventory_clients=clients,
            client_key=client_key, has_client_inventory=has_client_inventory,
            show_changes=result.get("show_changes", False),
            available=companion_available(), notice=web_assets.COMPANION_NOTICE,
            marked=None, withdrawn=None,
        )

    @blueprint.get("/export")
    @requires("view")
    def export():
        kind = required_option("format", 4)
        if kind not in MIMETYPES:
            abort(400)
        try:
            result = report(export=True)
        except ReportPending:
            return unavailable()
        vulncheck = config.vulncheck_active()
        payload = {
            "csv": lambda value: _csv(value, vulncheck),
            "json": _json,
            "xlsx": lambda value: _xlsx(value, vulncheck),
        }[kind](result)
        response = send_file(payload, as_attachment=True, download_name=_download_name(result, kind),
                             mimetype=MIMETYPES[kind])
        if result["cves_capped"] or result["findings_capped"]:
            response.headers["X-CVEBeacon-Report-Truncated"] = "true"
        if kind == "csv":
            response.headers["X-CVEBeacon-Report-Window"] = json.dumps(result["window"])
            if result["notices"]:
                response.headers["X-CVEBeacon-Report-Notices"] = " ".join(result["notices"])
        return response

    return blueprint
