"""On-demand XLSX and JSON reporting."""

from __future__ import annotations

import json
import os
import re
import tempfile
from contextlib import suppress
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable
from zipfile import ZIP_DEFLATED, ZipFile

from openpyxl import LXML, Workbook
from openpyxl.cell import WriteOnlyCell
from openpyxl.styles import Alignment, Font, PatternFill
from openpyxl.utils import get_column_letter
from openpyxl.writer.excel import ExcelWriter
from openpyxl.xml.constants import MAX_ROW

from .models import Applicability, QueryResult, text_or_none
from .errors import ReportingError
from .optional_sources import filter_result_payload, source_visible
from .xlsx_safety import neutralize_formula


_XLSX_WRITE_ERRORS = (OSError, TypeError, ValueError)
if LXML:
    # The optional XML backend reports I/O failures as SerialisationError.
    from lxml.etree import LxmlError

    _XLSX_WRITE_ERRORS += (LxmlError,)


def _safe(value):
    if isinstance(value, str):
        value = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\ufffe\uffff]",
                       lambda match: f"\\x{ord(match.group()):02x}", value)
        if len(value) > 32_000:
            value = value[:31_980] + "…[truncated]"
    return neutralize_formula(value)


def _one_line(value):
    if isinstance(value, str):
        return " ".join(value.split())
    return value


def _detail_text(value: dict) -> str:
    text = json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return text if len(text) <= 32_000 else text[:31_980] + "…[truncated]"


def _excel_datetime(value):
    if isinstance(value, datetime) and value.tzinfo is not None:
        return value.astimezone(timezone.utc).replace(tzinfo=None)
    return value


def _visible(result: dict, *, vulncheck: bool, cvedb: bool) -> dict:
    return filter_result_payload(result, vulncheck=vulncheck, cvedb=cvedb)


def write_json(results: Iterable[QueryResult], path: str | Path, *,
               vulncheck: bool = False, cvedb: bool = False) -> Path:
    destination = Path(path)
    temporary = None
    reading = False
    try:
        destination.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile("w", encoding="utf-8", dir=destination.parent, suffix=".json", delete=False) as handle:
            temporary = Path(handle.name)
            handle.write("[")
            separator = ""
            reading = True
            for item in results:
                value = _visible(item.to_dict(), vulncheck=vulncheck, cvedb=cvedb)
                reading = False
                handle.write(separator + "\n  ")
                handle.write(json.dumps(value, indent=2, ensure_ascii=False).replace("\n", "\n  "))
                del value
                separator = ","
                reading = True
            reading = False
            handle.write("\n]" if separator else "]")
        os.replace(temporary, destination)
        temporary = None
    except (OSError, TypeError, ValueError) as exc:
        if reading:
            # Iteration and conversion errors belong to the caller.
            raise
        raise ReportingError(f"cannot write JSON report {destination}: {exc}") from exc
    finally:
        if temporary:
            temporary.unlink(missing_ok=True)
    return destination


class _ReportSheet:
    """Measure the first 200 rows before write-only mode emits the column widths."""

    def __init__(self, workbook, title, headers, formats=None):
        sheet = self.sheet = workbook.create_sheet(title)
        sheet.freeze_panes = "A2"
        sheet.sheet_view.showGridLines = False
        sheet.row_dimensions[1].height = 30
        self.headers = headers
        # Reserve a fixed-width dimension in the XML header before streaming rows.
        self.max_ref = f"A1:{get_column_letter(len(headers))}{MAX_ROW}"
        sheet.calculate_dimension = lambda: self.max_ref
        self.sample = []
        self.row_count = 1
        # append serializes synchronously. Reuse a styled cell per column,
        # including for None, which would otherwise lose its formatting.
        self.cells = [WriteOnlyCell(sheet) for _ in headers]
        font = Font(name="Arial", size=10)
        alignment = Alignment(vertical="top", wrap_text=False)
        for cell in self.cells:
            cell.font = font
            cell.alignment = alignment
        for column, number_format in (formats or {}).items():
            self.cells[column - 1].number_format = number_format

    def _start(self) -> None:
        header = []
        for index, column in enumerate(zip(self.headers, *self.sample, strict=True), 1):
            width = max(len(str(value or "")) for value in column)
            self.sheet.column_dimensions[get_column_letter(index)].width = min(max(width + 2, 10), 55)
            cell = WriteOnlyCell(self.sheet, value=column[0])
            cell.font = Font(name="Arial", size=10, bold=True, color="FFFFFF")
            cell.fill = PatternFill("solid", fgColor="1F4E78")
            cell.alignment = Alignment(horizontal="center", vertical="center", wrap_text=True)
            header.append(cell)
        self.sheet.append(header)
        for row in self.sample:
            self._write(row)
        self.sample.clear()

    def _write(self, row) -> None:
        for cell, value in zip(self.cells, row, strict=True):
            cell.value = value
        self.sheet.append(self.cells)

    def append(self, row) -> None:
        # Unlike a regular worksheet, write-only append does not check this.
        if self.row_count >= MAX_ROW:
            raise ReportingError(f"XLSX sheet {self.sheet.title} exceeds the Excel row limit")
        self.row_count += 1
        try:
            if self.row_count <= 200:
                self.sample.append(row)
                if self.row_count == 200:
                    self._start()
            else:
                self._write(row)
        except _XLSX_WRITE_ERRORS as exc:
            raise ReportingError(f"cannot write XLSX sheet {self.sheet.title}: {exc}") from exc

    def finish(self) -> None:
        if self.row_count < 200:
            self._start()
        self.sheet.auto_filter.ref = f"A1:{get_column_letter(len(self.headers))}{self.row_count}"
        self.sheet.close()
        # Read-only readers need the final range before sheetData. Patch just
        # the reserved attribute in openpyxl's closed file, before compression.
        reserved = f'ref="{self.max_ref}"'.encode("ascii")
        actual = f'ref="{self.sheet.auto_filter.ref}"'.encode("ascii")
        with open(self.sheet._writer.out, "r+b") as stream:
            offset = stream.read(4096).index(reserved)
            stream.seek(offset)
            stream.write(actual.ljust(len(reserved)))


def _discard_worksheets(workbook) -> None:
    # openpyxl 3.1 has no public abort API. sheet.close() writes more XML
    # and can fail before closing the rows. Unwind the two streams in order,
    # without letting a secondary failure hide the original exception.
    from openpyxl.worksheet._writer import ALL_TEMP_FILES

    for sheet in workbook:
        writer = getattr(sheet, "_writer", None)
        if writer is None:
            continue
        rows = getattr(sheet, "_rows", None)
        if rows is not None:
            with suppress(Exception):
                rows.close()
        with suppress(Exception):
            writer.close()
        # writer.cleanup() fails to unregister a missing file. Only remove
        # this writer's still-registered path, after closing it on Windows.
        with suppress(Exception):
            if writer.out in ALL_TEMP_FILES:
                Path(writer.out).unlink(missing_ok=True)
                ALL_TEMP_FILES.remove(writer.out)


def write_xlsx_tables(stream, metadata, tables, *, summary=()):
    """Write report tables and metadata using the same cell safety as query reports."""
    workbook = Workbook(write_only=True)
    for name, headers, rows in tables:
        sheet = workbook.create_sheet(name)
        sheet.freeze_panes = f"A{len(metadata) + 3}"
        for column, header in enumerate(headers, 1):
            sheet.column_dimensions[get_column_letter(column)].width = max(16, len(header) + 2)
        for label, value in metadata:
            sheet.append([_safe(label), _safe(value)])
        sheet.append([_safe(value) for value in summary])
        sheet.append([_safe(header) for header in headers])
        last_row = len(metadata) + 2
        for row in rows:
            sheet.append([_safe(value) for value in row])
            last_row += 1
        sheet.auto_filter.ref = f"A{len(metadata) + 2}:{get_column_letter(len(headers))}{last_row}"
    workbook.save(stream)


def _report_rows(workbook, results, *, vulncheck, cvedb):
    summary = _ReportSheet(workbook, "Summary", [
        "Asset ID", "Vendor", "Product", "Version", "Findings", "Affected", "Needs Review",
        "Coverage", "Category", "System", "Ecosystem",
    ])
    headers = [
        "Asset ID", "Vendor", "Product", "Version", "Advisory", "Applicability",
        "Confidence", "Reason", "CVSS", "CVSS Vector", "EPSS", "EPSS Percentile",
        "EPSS Date", "CISA KEV", "EU KEV",
    ]
    if vulncheck:
        headers += [
            "VulnCheck KEV", "VulnCheck Date Added", "VulnCheck Ransomware",
            "VulnCheck Reported Exploits", "VulnCheck Exploit References",
        ]
    if cvedb:
        headers += ["Shodan CVEDB KEV", "Shodan CVEDB Ransomware"]
    headers += ["Rejected", "Published", "Modified", "Summary", "Sources", "Conflicts", "Client"]
    findings = _ReportSheet(workbook, "Findings", headers, {9: "0.0", 11: "0.00000", 12: "0.00000"})
    uncertainty = _ReportSheet(workbook, "Uncertainty", [
        "Asset ID", "Advisory", "State", "Reason", "Source Health",
    ])
    timestamp = "yyyy-mm-dd hh:mm:ss"
    evidence_sheet = _ReportSheet(workbook, "Evidence", [
        "Asset ID", "Advisory", "Source", "Role", "Statement", "Source Timestamp",
        "Retrieved At", "Source URL", "Details",
    ], {7: timestamp})
    health_sheet = _ReportSheet(workbook, "Source Health", [
        "Asset ID", "Source", "Status", "Checked At", "Freshness At", "Message",
    ], {4: timestamp, 5: timestamp})
    identities = _ReportSheet(workbook, "Identities", [
        "Asset ID", "Identity Path", "Category", "System", "Ecosystem", "PURL", "CPE", "Repository", "Commit",
    ])
    advisory = _ReportSheet(workbook, "Advisory Details", [
        "Asset ID", "Advisory", "CVE", "Aliases", "Source IDs", "Fixed Boundaries (review evidence)",
    ])

    for result in results:
        asset = result.asset
        identities.append([_safe(value) for value in (asset.asset_id, asset.identity_path, asset.category, asset.system_id,
            asset.ecosystem, asset.purl, asset.cpe, asset.repository, asset.commit)])
        health_rows = [
            health for health in result.source_health
            if source_visible(health.source, vulncheck=vulncheck, cvedb=cvedb)
        ]
        if result.coverage:
            uncertainty.append([_safe(_one_line(value)) for value in [
                asset.asset_id, "", result.coverage.value, result.coverage_reason,
                "; ".join(f"{health.source}:{health.status.value}" for health in health_rows),
            ]])
        for health in health_rows:
            health_sheet.append([_safe(_one_line(value)) for value in [
                asset.asset_id, health.source, health.status.value, _excel_datetime(health.checked_at),
                _excel_datetime(health.freshness_at), health.message,
            ]])
        affected = needs_review = 0
        for item in result.findings:
            affected += item.applicability == Applicability.AFFECTED
            needs_review += item.applicability == Applicability.NEEDS_REVIEW
            vuln = item.vulnerability.for_display()
            row = [
                item.asset.asset_id, item.asset.vendor, item.asset.product, item.asset.version,
                vuln.primary_id, item.applicability.value, item.confidence, item.reason,
                vuln.cvss_score, vuln.cvss_vector, vuln.epss_score, vuln.epss_percentile,
                str(vuln.epss_date) if vuln.epss_date else None,
                vuln.cisa_kev, vuln.eu_kev,
            ]
            if vulncheck:
                row += [
                    vuln.vulncheck_kev, vuln.vulncheck_date_added,
                    vuln.vulncheck_ransomware, vuln.vulncheck_reported_exploits,
                    vuln.vulncheck_exploit_references,
                ]
            if cvedb:
                row += [vuln.shodan_cvedb_kev, vuln.shodan_cvedb_ransomware]
            advisory.append([_safe(value) for value in (asset.asset_id, vuln.primary_id, vuln.cve_id,
                ", ".join(vuln.aliases), ", ".join(vuln.source_ids), ", ".join(vuln.fixed_versions))])
            if item.applicability in {Applicability.NEEDS_REVIEW, Applicability.COVERAGE_UNKNOWN}:
                uncertainty.append([_safe(_one_line(value)) for value in [
                    item.asset.asset_id, vuln.primary_id, item.applicability.value, item.reason, "",
                ]])
            sources = set()
            for evidence in item.evidence:
                if not source_visible(evidence.source, vulncheck=vulncheck, cvedb=cvedb):
                    continue
                sources.add(evidence.source)
                evidence_sheet.append([_safe(_one_line(value)) for value in [
                    item.asset.asset_id, vuln.primary_id, evidence.source, evidence.role,
                    evidence.statement, text_or_none(evidence.source_timestamp), _excel_datetime(evidence.retrieved_at),
                    text_or_none(evidence.source_url), _detail_text(evidence.details),
                ]])
            for reference in vuln.references:
                evidence_sheet.append([_safe(_one_line(value)) for value in [
                    item.asset.asset_id, vuln.primary_id, "record", "reference",
                    "vulnerability reference", None, None, reference, "",
                ]])
            row += [
                vuln.rejected, vuln.published, vuln.modified, vuln.summary,
                ", ".join(sorted(sources)), "; ".join(item.conflicts),
                item.asset.client.strip() or "No client",
            ]
            findings.append([_safe(_one_line(value)) for value in row])
        summary.append([_safe(value) for value in [
            asset.asset_id, asset.vendor, asset.product, asset.version,
            len(result.findings), affected, needs_review,
            result.coverage.value if result.coverage else "evaluated",
            asset.category, asset.system_id, asset.ecosystem,
        ]])
    return summary, findings, uncertainty, evidence_sheet, health_sheet, identities, advisory


def write_xlsx(results: Iterable[QueryResult], path: str | Path, *,
               vulncheck: bool = False, cvedb: bool = False) -> Path:
    destination = Path(path)
    try:
        destination.parent.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise ReportingError(f"cannot prepare report directory {destination.parent}: {exc}") from exc
    workbook = Workbook(write_only=True)
    temporary = None
    try:
        sheets = _report_rows(workbook, results, vulncheck=vulncheck, cvedb=cvedb)
        try:
            for sheet in sheets:
                sheet.finish()
            with tempfile.NamedTemporaryFile(dir=destination.parent, suffix=".xlsx", delete=False) as handle:
                temporary = Path(handle.name)
                # Own the archive so even a partial save closes it before removal.
                with ZipFile(handle, "w", ZIP_DEFLATED) as archive:
                    ExcelWriter(workbook, archive).write_data()
            os.replace(temporary, destination)
        except _XLSX_WRITE_ERRORS as exc:
            raise ReportingError(f"cannot write XLSX report {destination}: {exc}") from exc
    except BaseException:
        _discard_worksheets(workbook)
        if temporary is not None:
            with suppress(OSError):
                temporary.unlink(missing_ok=True)
        raise
    return destination
