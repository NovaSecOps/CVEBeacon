from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path
from zipfile import ZipFile

import pytest
from openpyxl import LXML, Workbook, load_workbook
from openpyxl.worksheet._writer import ALL_TEMP_FILES

from cvebeacon import reporting
from cvebeacon.errors import ReportingError
from cvebeacon.models import (
    Applicability, Asset, Evidence, Finding, HealthStatus, QueryResult, SourceHealth, Vulnerability,
)


WHEN = datetime(2026, 1, 2, 3, 4, 5, tzinfo=timezone(timedelta(hours=2)))


def _result(asset_id, details):
    asset = Asset(asset_id, product=" @widget\n\x01", version="")
    vuln = Vulnerability("CVE-2026-1234", cvss_score=0, cisa_kev=False, references=("+ref",),
                         vulncheck_kev=True, shodan_cvedb_kev=False)
    sources = ("shodan_cvedb", "nvd", "vulncheck")
    evidence = tuple(Evidence(source, "role", "=1+2", retrieved_at=WHEN, details=details)
                     for source in sources)
    finding = Finding(asset, vuln, Applicability.NEEDS_REVIEW, "low", "unknown", evidence)
    health = tuple(SourceHealth(source, HealthStatus.OK, WHEN, "ok") for source in sources)
    return QueryResult(asset, (finding,), health, Applicability.COVERAGE_UNKNOWN, "missing")


def test_report_consumes_each_result_before_requesting_the_next(tmp_path):
    def results():
        details = {}
        for index in range(201):
            details["row"] = index
            asset_id = {198: "a" * 23, 199: "b" * 60}.get(index, str(index))
            yield _result(asset_id, details)

    previous = set(ALL_TEMP_FILES)
    book = load_workbook(reporting.write_xlsx(results(), tmp_path / "report.xlsx"))
    assert set(ALL_TEMP_FILES) == previous
    assert book["Summary"].column_dimensions["A"].width == 25
    assert book["Summary"]["A201"].value == "b" * 60
    assert book["Summary"]["A202"].value == "200"
    evidence = book["Evidence"]
    assert [cell.value for cell in evidence["I"][1::2]] == [
        f'{{"row":{index}}}' for index in range(201)
    ]
    assert evidence.auto_filter.ref == "A1:I403"
    for sheet in book:
        assert sheet.freeze_panes == "A2"
        assert sheet.sheet_view.showGridLines is False
        assert sheet.auto_filter.ref == sheet.dimensions
        assert sheet.row_dimensions[1].height == 30
        assert sheet["A1"].font.bold and sheet["A1"].font.color.rgb == "00FFFFFF"
        assert sheet["A1"].fill.fgColor.rgb == "001F4E78"
        assert sheet["A1"].alignment.wrap_text
        assert sheet["A2"].font.name == "Arial" and sheet["A2"].font.sz == 10
        assert sheet["A2"].alignment.vertical == "top"


@pytest.mark.parametrize("vulncheck", [False, True])
@pytest.mark.parametrize("cvedb", [False, True])
def test_report_formats_and_source_order(tmp_path, vulncheck, cvedb):
    path = reporting.write_xlsx(iter([_result("a", {})]), tmp_path / "report.xlsx",
                                vulncheck=vulncheck, cvedb=cvedb)
    book = load_workbook(path)
    findings = book["Findings"]
    row = {header.value: cell.value for header, cell in zip(findings[1], findings[2], strict=True)}
    assert ("VulnCheck KEV" in row) is vulncheck
    assert ("Shodan CVEDB KEV" in row) is cvedb
    sources = (["shodan_cvedb"] if cvedb else []) + ["nvd"] + (["vulncheck"] if vulncheck else [])
    assert row["Sources"] == ", ".join(sorted(sources))
    assert row["Product"] == "'@widget \\x01"
    assert row["CISA KEV"] is False
    assert findings["I2"].value == 0 and findings["I2"].number_format == "0.0"
    assert findings["K2"].value is None and findings["K2"].data_type == "n"
    assert findings["K2"].number_format == findings["L2"].number_format == "0.00000"
    assert findings["D2"].value is None and findings["D2"].data_type == "inlineStr"
    evidence, health = book["Evidence"], book["Source Health"]
    assert [cell.value for cell in evidence["C"][1:]] == sources + ["record"]
    assert [cell.value for cell in health["B"][1:]] == sources
    assert evidence["E2"].value == "'=1+2"
    assert evidence["H"][-1].value == "'+ref"
    assert evidence["G2"].value == health["D2"].value == datetime(2026, 1, 2, 1, 4, 5)
    assert evidence["G"][-1].value is health["E2"].value is None
    for cell in (evidence["G2"], evidence["G"][-1], health["D2"], health["E2"]):
        assert cell.number_format == "yyyy-mm-dd hh:mm:ss"
    assert book["Uncertainty"]["E2"].value == "; ".join(f"{source}:ok" for source in sources)
    assert book["Uncertainty"]["B3"].value == "CVE-2026-1234"


@pytest.mark.parametrize("count", [0, 7, 201])
def test_read_only_inspection_sees_report_dimensions(tmp_path, count):
    from cvebeacon.inventory import inspect_inventory

    path = reporting.write_xlsx((_result(str(i), {}) for i in range(count)),
                                tmp_path / "report.xlsx", cvedb=True, vulncheck=True)
    sizes = {sheet["name"]: (sheet["max_row"], sheet["max_column"])
             for sheet in inspect_inventory(path)["sheets"]}
    assert sizes == {
        "Summary": (count + 1, 11), "Findings": (count + 1, 29),
        "Uncertainty": (2 * count + 1, 5), "Evidence": (4 * count + 1, 9),
        "Source Health": (3 * count + 1, 6), "Identities": (count + 1, 9),
        "Advisory Details": (count + 1, 6),
    }


def test_empty_report_has_only_filtered_headers(tmp_path):
    book = load_workbook(reporting.write_xlsx(iter(()), tmp_path / "empty.xlsx"))
    assert len(book.worksheets) == 7
    for sheet in book:
        assert sheet.max_row == 1
        assert sheet.auto_filter.ref == sheet.dimensions


def test_report_rejects_rows_beyond_excel_limit():
    sheet = reporting._ReportSheet(reporting.Workbook(write_only=True), "Summary", ["Asset ID"])
    sheet.row_count = 1_048_576
    with pytest.raises(ReportingError, match="Summary"):
        sheet.append(["overflow"])


@pytest.mark.parametrize("failure", ["input", "archive", "replace"])
def test_failed_report_removes_private_files_and_keeps_destination(tmp_path, monkeypatch, failure):
    destination = tmp_path / "report.xlsx"
    destination.write_bytes(b"previous")
    previous = set(ALL_TEMP_FILES)
    worksheets = set()

    def results():
        for index in range(205):
            yield _result(str(index), {})
        worksheets.update(set(ALL_TEMP_FILES) - previous)
        if failure == "input":
            raise ValueError("late input failure")

    original_write = ZipFile.write

    def write(archive, filename, arcname, *args, **kwargs):
        if arcname == "xl/worksheets/sheet2.xml":
            raise OSError("archive failure")
        return original_write(archive, filename, arcname, *args, **kwargs)

    def replace(source, target):
        raise OSError("replace failure")

    if failure == "archive":
        monkeypatch.setattr(ZipFile, "write", write)
    if failure == "replace":
        monkeypatch.setattr(reporting.os, "replace", replace)
    expected = ValueError if failure == "input" else ReportingError
    with pytest.raises(expected, match=f"{failure} failure"):
        reporting.write_xlsx(results(), destination)
    assert set(ALL_TEMP_FILES) == previous
    assert worksheets
    assert all(not Path(name).exists() for name in worksheets)
    assert destination.read_bytes() == b"previous"
    assert list(tmp_path.iterdir()) == [destination]


@pytest.mark.parametrize("failure", ["stream", "save", "input", "missing"])
def test_xml_failures_preserve_primary_error_and_close_all_streams(tmp_path, monkeypatch, failure):
    book = Workbook(write_only=True)
    monkeypatch.setattr(reporting, "Workbook", lambda **kwargs: book)
    destination = tmp_path / "report.xlsx"
    destination.write_bytes(b"previous")
    previous = set(ALL_TEMP_FILES)
    xml_error = OSError
    if LXML:
        from lxml.etree import SerialisationError
        xml_error = SerialisationError

    def fail_xml(*args):
        raise xml_error("primary XML failure")

    def results():
        for index in range(200):
            yield _result(str(index), {})
        first, second = book.worksheets[:2]
        if failure == "missing":
            first.close()  # Windows requires the stream to close before unlink.
            Path(first._writer.out).unlink()
            raise ValueError("primary input failure")

        close = second._writer.close

        def fail_close():
            close()
            raise OSError("secondary close failure")

        monkeypatch.setattr(second._writer, "close", fail_close)
        if failure == "input":
            raise ValueError("primary input failure")
        if failure == "save":
            monkeypatch.setattr(first, "close", fail_xml)
        else:
            monkeypatch.setattr(first._writer, "write_row", fail_xml)
            yield _result("last", {})

    if failure in ("input", "missing"):
        with pytest.raises(ValueError, match="primary input failure"):
            reporting.write_xlsx(results(), destination)
    else:
        with pytest.raises(ReportingError, match="primary XML failure") as error:
            reporting.write_xlsx(results(), destination)
        assert isinstance(error.value.__cause__, xml_error)
    assert set(ALL_TEMP_FILES) == previous
    for sheet in book:
        assert sheet._rows.gi_frame is None
        assert sheet._writer.xf.gi_frame is None
        assert not Path(sheet._writer.out).exists()
    assert destination.read_bytes() == b"previous"
    assert list(tmp_path.iterdir()) == [destination]
