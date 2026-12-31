"""Finished-month downloads and private batch reports."""

from contextlib import closing
from dataclasses import replace
from datetime import UTC, datetime, timezone
from html import unescape
from io import BytesIO
import os
import re
import sqlite3
from types import SimpleNamespace
from zipfile import ZipFile, ZipInfo

from openpyxl import load_workbook
import pytest

from cvebeacon import backup, cli, dashboard_watch, restore_marker
from cvebeacon.config import load_config
from cvebeacon.locking import OperationLock
from cvebeacon.state import StateStore
from cvebeacon.stix import export_stix
from test_client_progress import URL, body, health, page, plain, result, risk, scan, shodan
from test_dashboard_watch import login, seeded

EARLY = "2024-11-30T23:59:00+00:00"
LATE = "2024-12-31T12:15:00+00:00"
MONTH = "2024-12"
QUERY = dict(client="Alder", month=MONTH)


@pytest.fixture(autouse=True)
def january(monkeypatch):
    class January(datetime):
        @classmethod
        def now(cls, tz=None):
            assert tz == UTC
            return cls(2025, 1, 1, tzinfo=UTC)

    monkeypatch.setattr(dashboard_watch, "datetime", January)
    monkeypatch.setattr(cli, "datetime", January)


def run(path, *args, output=None):
    return cli.main(["--config", str(path.parent / "config.toml"), "client-reports",
                     "--output-dir", str(output or path.parent / "out"), *args])


def contents(data):
    with ZipFile(BytesIO(data)) as book:
        return b" ".join(book.read(name) for name in book.namelist())


def values(book):
    return [list(sheet.values) for sheet in book]


@pytest.mark.parametrize("record", ["key", "mixed_case_key", "padded_key", "label", "asset", "detail",
                                    "contradictory_detail",
                                    "missing_asset", "invalid_asset"])
def test_disputed_ownership_withholds_client_totals_and_workbooks(page, capsys, record):
    path, browser = page
    store = StateStore(path)
    scan(store, EARLY, result("a"), result("b", client="Birch"))
    latest = scan(store, LATE, result("a", "CVE-2024-1111"), result("b", "CVE-2024-2222", client="Birch"))
    with store.transaction() as db:
        if record == "missing_asset":
            db.execute("DELETE FROM scan_assets WHERE run_id=? AND asset_id='a'", (latest,))
        elif record == "invalid_asset":
            db.execute("UPDATE scan_assets SET payload_json='bad' WHERE run_id=? AND asset_id='a'", (latest,))
        elif record in {"key", "mixed_case_key", "padded_key"}:
            key = {"key": "other", "mixed_case_key": "Other", "padded_key": " OTHER "}[record]
            db.execute("UPDATE scan_asset_clients SET client_key=? WHERE run_id=? AND asset_id='a'", (key, latest))
        elif record == "contradictory_detail":
            from cvebeacon.optional_sources import CVEDB_ONLY_REASON

            db.execute("UPDATE scan_finding_details SET payload_json=json_set(payload_json, "
                       "'$.asset.client','Other','$.applicability','needs_review','$.reason',?) "
                       "WHERE run_id=? AND asset_id='a'", (CVEDB_ONLY_REASON, latest))
        elif record == "label":
            db.execute("UPDATE scan_asset_clients SET client='Other',client_key='other' "
                       "WHERE run_id=? AND asset_id='a'", (latest,))
        else:
            table = "scan_assets" if record == "asset" else "scan_finding_details"
            db.execute(f"UPDATE {table} SET payload_json=json_set(payload_json,'$.asset.client','Other') "
                       "WHERE run_id=? AND asset_id='a'", (latest,))
    clients = browser.get("/watch/clients").text
    assert "CVE-2024-1111" not in clients and "CVE-2024-2222" in clients
    assert "Totals are incomplete" in clients and "client ownership" in clients
    comparison = body(browser, month=MONTH)
    assert "client ownership" in comparison and ">Birch</a>" in comparison
    assert ">Alder</a>" not in comparison and ">Other</a>" not in comparison
    for name in ("Other", "Alder"):
        response = browser.get(URL, query_string=dict(month=MONTH, client=name, excel="yes"))
        assert response.status_code in (404, 503) and "Content-Disposition" not in response.headers
    safe = browser.get(URL, query_string=dict(month=MONTH, client="Birch", excel="yes"))
    assert safe.status_code == 200 and b"CVE-2024-2222" in contents(safe.data)
    assert run(path) == 2 and "No ZIP written" in capsys.readouterr().err
    assert not list((path.parent / "out").iterdir())


def test_same_scan_owner_dispute_survives_detail_retention(page, capsys):
    path, browser = page
    store = StateStore(path)
    scan(store, EARLY, result("a"), result("b", client="Birch"), result("c", client="Cedar"))
    item = result("a", "CVE-2024-1111", client="Birch")
    disputed = replace(item, asset=replace(item.asset, client="Alder"))
    late = scan(store, LATE, disputed, result("b", client="Birch"), result("c", "CVE-2024-2222", client="Cedar"))
    for pruned in ("none", "one", "all"):
        if pruned == "one":
            with store.transaction() as db:
                db.execute("DELETE FROM scan_finding_details WHERE run_id=? AND asset_id='a'", (late,))
                assert db.execute("SELECT COUNT(*) FROM scan_finding_details WHERE run_id=?", (late,)).fetchone()[0] == 1
        if pruned == "all":
            scan(store, "2025-01-01T00:01:00+00:00", result("a", client="Cedar"))
            with store.transaction() as db:
                assert not db.execute("SELECT 1 FROM scan_finding_details WHERE run_id=?", (late,)).fetchone()
        for client, expected in (("Alder", 503), ("Birch", 503), ("Cedar", 200)):
            response = browser.get(URL, query_string=dict(month=MONTH, client=client, excel="yes"))
            assert response.status_code == expected
        assert run(path) == 2 and "No ZIP written" in capsys.readouterr().err


def test_hidden_review_does_not_block_an_unrelated_affected_finding(page):
    path, browser = page
    store = StateStore(path)
    scan(store, EARLY, result("a"))
    review = shodan("a")
    both = replace(review, findings=review.findings + result("a", "CVE-2024-1111").findings)
    latest = scan(store, LATE, both)
    with store.transaction() as db:
        db.execute("UPDATE scan_finding_details SET payload_json=json_set(payload_json,'$.asset.client','Other') "
                   "WHERE run_id=? AND advisory_id='CVE-2026-1200'", (latest,))
    response = browser.get(URL, query_string=dict(QUERY, excel="yes"))
    assert response.status_code == 200
    data = contents(response.data)
    assert b"CVE-2024-1111" in data and b"CVE-2026-1200" not in data


def test_disputed_progress_keeps_dates_and_verified_clients_accessible(page):
    path, browser = page
    store = StateStore(path)
    clients = [result(f"asset-{i}", client=f"Office {i:02d}") for i in range(52)]
    early = scan(store, EARLY, result("a"), *clients)
    late = scan(store, LATE, result("a", "CVE-2024-1111"), *clients)
    with store.transaction() as db:
        db.execute("UPDATE scan_asset_clients SET client='Other',client_key='other' "
                   "WHERE run_id=? AND asset_id='a'", (late,))
        db.execute("UPDATE scan_asset_clients SET client='Moved',client_key='moved' "
                   "WHERE run_id=? AND asset_id='asset-0'", (early,))
    for query in ({}, {"month": MONTH}):
        text = browser.get(URL, query_string=query).text
        assert 'name="date"' in text and 'name="month"' in text
        assert "Comparison unavailable" in text and "CVE-2024-1111" not in text and "Excel" not in text
        assert "Alder" not in text and "Other" not in text
        links = [unescape(href) for href in re.findall(r'href="([^"]+)">Office 01</a>', text)]
        assert len(links) == 1
        if query:
            assert "Office 00" not in text and "Moved" not in text
            assert f"month={MONTH}" in links[0] and "Download Excel" in browser.get(links[0]).text
        else:
            assert "date=" in links[0]
            assert "Office 51" not in text
            second = browser.get(URL, query_string={"page": 2}).text
            assert "Office 51" in second and "Office 01" not in second
        assert "Advisories by client" not in text


def test_month_table_links_download_only_the_named_client(page):
    path, browser = page
    store = StateStore(path)
    names = ['North & "West" + 50% / #1', "東京, O'Brien"]
    for stamp in (EARLY, LATE, "2025-01-01"):
        scan(store, stamp, *(result(f"asset-{i}", f"PRIVATE-{i}", client=name) for i, name in enumerate(names)))
    table = body(browser, month=MONTH).split("<tbody")[1].split("</tbody>")[0]
    *rows, total = re.findall(r"<tr[^>]*>(.*?)</tr>", table, re.S)
    assert len(rows) == 2 and "excel=yes" not in total
    for i, row in enumerate(rows):
        link, = [a for a in re.findall(r"<a [^>]+>Excel</a>", row) if "excel=yes" in a]
        assert f'aria-label="Excel for {names[i]}"' in unescape(link)
        response = browser.get(unescape(re.search(r'href="([^"]+)"', link)[1]))
        book = load_workbook(BytesIO(response.data))
        cells = "\n".join(str(cell) for sheet in book for line in sheet.values for cell in line)
        assert names[i] in cells and f"PRIVATE-{i}" in cells
        assert names[1 - i] not in cells and f"PRIVATE-{1 - i}" not in cells
    for query in ({}, dict(month="2025-01"), dict(month=MONTH, print="yes")):
        assert "excel=yes" not in body(browser, **query)


def test_month_form_keeps_client_apart_from_date_and_explains_bad_input(page):
    path, browser = page
    name = 'East & "West"'
    for stamp in (EARLY, LATE):
        scan(StateStore(path), stamp, result("one", client=name))
    for query in ({}, dict(month=MONTH)):
        text = body(browser, client=name, **query)
        forms = re.findall(r'<form [^>]*method="get".*?</form>', text, re.S)
        month, = [form for form in forms if 'name="month"' in form]
        assert 'type="month"' in month and 'max="2025-01"' in month and "YYYY-MM" in month
        assert 'name="date"' not in month and "Last month" in month
        assert f'name="client" value="{name}"' in unescape(month)
        assert any('name="date"' in form and 'name="month"' not in form for form in forms)
    for invalid in ("2025-02", "2024-1", "hello"):
        response = browser.get(URL, query_string=dict(client=name, month=invalid))
        assert response.status_code == 400
        assert 'aria-invalid="true"' in response.text and "current month or an earlier one" in response.text
        assert f'name="client" value="{name}"' in unescape(response.text)
        assert "Scan history unavailable" not in response.text


def test_closed_month_bytes_and_saved_rows_survive_scan_and_restore(page, monkeypatch):
    path, browser = page
    config = load_config(path.parent / "config.toml")
    store = StateStore(path)
    # Freeze workbook properties and both ZIP layers at creation, then compare the raw files.
    clock = SimpleNamespace(datetime=cli.datetime, timezone=timezone)
    monkeypatch.setattr("openpyxl.packaging.core.datetime", clock)
    monkeypatch.setattr("openpyxl.writer.excel.datetime", clock)
    header = ZipInfo.FileHeader

    def fixed_date(self, *args, **kwargs):
        self.date_time = (2025, 1, 1, 0, 0, 0)
        return header(self, *args, **kwargs)

    monkeypatch.setattr(ZipInfo, "FileHeader", fixed_date)

    def export(folder):
        directory = path.parent / folder
        assert run(path, output=directory) == 0
        return (directory / "cvebeacon-clients-2024-12.zip").read_bytes()

    def rows():
        with closing(sqlite3.connect(path)) as db:
            return {name: db.execute(f'SELECT rowid,* FROM "{name}" ORDER BY rowid').fetchall()
                    for name, in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}

    def record(stamp, *results, **options):
        monkeypatch.setattr("cvebeacon.state._timestamp", lambda: stamp)
        return store.record_scan(results, **options)

    _, ids = record("2024-11-01T00:00:00+00:00", risk(score=9.5), channels=("test",))
    store.mark_delivery("test", ids, accepted=True)
    record(EARLY, result("tie", "WRONG"))
    early, _ = record(EARLY, risk(score=5.1), result("moved", "MOVED"), result("gap", version="unknown"))
    with store.transaction() as db:
        db.execute("UPDATE events SET payload_json='bad' WHERE run_id=?", (early,))
    record(LATE, result("tie", "WRONG"))
    record(LATE, health(risk(score=8.7), nvd="ok"), result("moved", "MOVED", client="Birch"), result("gap"))
    record("2024-12-31T23:59:00+00:00", result("failed"), inventory_incomplete=True)
    store.start_scan()
    bundle = path.parent / "bundle.json"
    export_stix(path, bundle, generated_at=cli.datetime.now(UTC))
    original = bundle.read_bytes()
    text = plain(body(browser, **QUERY))
    assert "CVSS not recorded → 8.7" in text and "9.5" not in text and "WRONG" not in text
    assert "Moved to another client" in text and "Version not recorded" in text
    expected = export("before")
    with ZipFile(BytesIO(expected)) as archive:
        assert len(archive.infolist()) == 2
        for entry in archive.infolist():
            assert entry.date_time == (2025, 1, 1, 0, 0, 0)
            with ZipFile(BytesIO(archive.read(entry))) as workbook:
                assert all(member.date_time == entry.date_time for member in workbook.infolist())
    saved = rows()
    assert saved["stix_object_created"] and saved["review_changes"] and ids
    copy = backup.create(config)
    item = risk(name="CVE-2025-4321", client="Birch")
    finding, = item.findings
    changed = replace(finding, vulnerability=replace(finding.vulnerability, aliases=("CVE-2026-1200",)))
    record("2025-01-01T00:00:00+00:00", replace(item, findings=(changed,)))
    assert export("after") == expected and plain(body(browser, **QUERY)) == text
    backup.restore(config, copy.id)
    assert rows() == dict(saved, review_changes=[])
    assert not store.pending_events("test")
    assert export("restored") == expected and plain(body(browser, **QUERY)) == text
    export_stix(path, bundle, generated_at=cli.datetime.now(UTC))
    assert bundle.read_bytes() == original


@pytest.mark.parametrize("previous", ["", "Alder Ltd", "Birch"], ids=["assigned", "renamed", "moved"])
def test_monthly_asset_history_survives_assignment_changes(page, previous):
    path, browser = page
    store = StateStore(path)
    scan(store, "2024-10-01T10:00:00+00:00", risk(client=previous, score=9.7, cisa=True))
    for stamp in (EARLY, LATE):
        scan(store, stamp, risk(score=9.7, cisa=True))
    for printing in ("", "yes"):
        text = plain(body(browser, **QUERY, print=printing))
        assert "CISA or EU KEV 1 → 1" in text and "CVSS 9.7 → 9.7" in text
        assert "First seen 2024-10-01 10:00 UTC" in text
    assert run(path) == 0
    with ZipFile(next((path.parent / "out").glob("*.zip"))) as archive:
        filename, = archive.namelist()
        book = load_workbook(BytesIO(archive.read(filename)))
        assert ("CISA or EU KEV", 1, 1) in list(book["Summary"].values)
        assert "CVSS 9.7 → 9.7" in str(values(book)) and "First seen 2024-10-01 10:00 UTC" in str(values(book))
        assert not previous or previous not in str(values(book))


def test_moved_asset_keeps_history_but_each_client_has_its_own_gaps(page, capsys):
    path, browser = page
    store = StateStore(path)
    scan(store, EARLY, risk(client="Birch", score=9.7, cisa=True), result("stays"),
         result("moved", client="Birch", version="unknown"))
    end = scan(store, LATE, risk(score=9.7, cisa=True), result("stays"), result("moved"))
    with store.transaction() as db:
        db.execute("UPDATE scan_finding_details SET first_seen=? WHERE run_id=?", (EARLY, end))
    for printing in ("", "yes"):
        for period in (dict(month=MONTH), dict(date="2024-11-30")):
            text = plain(body(browser, client="Alder", print=printing, **period))
            assert "First seen 2024-11-30" in text and "CVSS 9.7" in text and "CISA or EU KEV 0 → 1" in text
            assert "Version not recorded" not in text and "Assets with incomplete checks 0" in text
            assert "Version not recorded" in body(browser, client="Birch", print=printing, **period)
    assert run(path) == 0
    lines = capsys.readouterr().out.splitlines()
    assert "Incomplete comparisons: Birch" in lines and "Shortened lists: None" in lines
    with ZipFile(next((path.parent / "out").glob("*.zip"))) as archive:
        alder, birch = (contents(archive.read(n)) for n in sorted(archive.namelist()))
        assert b"Version not recorded" not in alder and b"CVSS 9.7" in alder and b"Birch" not in alder
        assert b"Version not recorded" in birch and b"Alder" not in birch


def test_clients_to_check_only_lists_comparison_issues(page, capsys):
    path, _ = page
    store = StateStore(path)
    common = [result("review", "?REVIEW"), result("unknown", "UNKNOWN", client="Unscored"),
              result("stable", client="Held"), result("many", client="Cut")]
    scan(store, EARLY, *common, result("web-" + "a" * 32, "WEB", client="Held"),
         result("old", client="Left"), result("gap", client="Gap"))
    scan(store, LATE, *common, result("new", client="Joined"), result("gap", version="unknown", client="Gap"),
         result("extra", *(f"ID-{n}" for n in range(101)), client="Cut"))
    status = run(path)
    lines = capsys.readouterr().out.splitlines()
    assert "Incomplete comparisons: Gap, Held, Joined, Left" in lines
    assert "Shortened lists: Cut" in lines
    assert status == 0


def test_download_selection_permissions_and_batch_match(page, capsys, monkeypatch):
    path, browser = page
    monkeypatch.setattr("mimetypes.guess_type", lambda *args, **kwargs: (None, None))
    store = StateStore(path)
    scan(store, EARLY, risk(score=4.2), result("gone", "GONE"), result("other", "PRIVATE", client="Birch"))
    scan(store, LATE, risk(score=8.7, cisa=True), result("new", "?NEW"), shodan("hidden-asset"),
         result("gap", "UNCERTAIN", version="unknown"), result("other", "PRIVATE", client="Birch"))
    initial = path.read_bytes()
    link = re.search(r'href="([^"]+)">Download Excel</a>', body(browser, **QUERY))
    assert link
    response = browser.get(unescape(link[1]))
    assert response.status_code == 200 and response.cache_control.no_store
    assert response.headers["Content-Disposition"].startswith("attachment;")
    assert response.mimetype == "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
    for query in (dict(month=MONTH), dict(client="Alder"), dict(client="Alder", month="2025-01"),
                  dict(**QUERY, print="yes")):
        assert "Download Excel" not in body(browser, **query)
        assert browser.get(URL, query_string=dict(query, excel="yes")).status_code == 400
    assert browser.get(URL, query_string=dict(month=MONTH, client="Missing", excel="yes")).status_code == 404
    assert run(path) == 0
    output = capsys.readouterr().out
    archive_path = path.parent / "out" / "cvebeacon-clients-2024-12.zip"
    assert str(archive_path) in output and "2 workbooks" in output and "Alder" in output
    assert path.read_bytes() == initial
    if os.name == "posix":
        assert archive_path.stat().st_mode & 0o777 == 0o600
    with ZipFile(archive_path) as archive:
        assert len(archive.namelist()) == 2
        alder, birch = (archive.read(n) for n in sorted(archive.namelist()))
        assert b"Alder" not in contents(birch) and b"UNCERTAIN" not in contents(birch)
        assert load_workbook(BytesIO(birch)).sheetnames == ["Summary", "Advisories"]
    parts = contents(alder)
    for absent in (b"Birch", b"PRIVATE", b"hidden-asset", b"TargetMode=\"External\"", os.fsencode(path)):
        assert absent not in parts
    book = load_workbook(BytesIO(alder))
    assert values(book) == values(load_workbook(BytesIO(response.data)))
    assert book.sheetnames == ["Summary", "Advisories", "Incomplete checks"]
    for sheet in book:
        assert sheet.print_title_rows and sheet.page_setup.fitToWidth == 1 and sheet.sheet_properties.pageSetUpPr.fitToPage
    print_view = plain(body(browser, **QUERY, print="yes"))
    for stamp in ("2024-11-30 23:59 UTC", "2024-12-31 12:15 UTC"):
        assert stamp in print_view and stamp in str(values(book))
    compared = []
    for label, earlier, later in list(book["Summary"].values)[3:]:
        if earlier is not None:
            compared.append(label)
            pair = f"{earlier} → {later}" if later is not None else str(earlier)
            assert f"{label} {pair}" in print_view
    assert compared == ["Affected advisories", "CISA or EU KEV", "Advisories needing review",
                        "Inconclusive assets", "Assets needing review", "New", "No longer found",
                        "Assets with incomplete checks"]
    for phrase in ("New", "Still found", "No longer found", "Not compared", "4.2 → 8.7",
                   "Not listed → Yes", "Version not recorded", "First seen 2024-11-30", "Asset removed",
                   "No longer found is not proof of a repair.", "Dismissed findings are included."):
        assert phrase in print_view and phrase in str(values(book))


def test_view_permission(tmp_path):
    config, _, _, app, browser = seeded(tmp_path)
    store = StateStore(config.database_path)
    scan(store, EARLY, result("a"))
    scan(store, LATE, result("a"))
    query = dict(**QUERY, excel="yes")
    assert browser.get(URL, query_string=query).status_code == 303
    login(browser, "nobody")
    assert browser.get(URL, query_string=query).status_code == 403
    reader = app.test_client()
    login(reader, "reader")
    assert reader.get(URL, query_string=query).mimetype.endswith("sheet")


def test_missing_pair_and_bad_month(page, capsys):
    path, browser = page
    for month in ("2024-1", "2024-13", "2025-01", "2025-02", "", "202412"):
        assert run(path, "--month", month) == 2
    assert run(path) == 4 and not path.exists()
    assert "No scan succeeded" in capsys.readouterr().out
    store = StateStore(path)
    scan(store, LATE, result("a"))
    assert run(path) == 4
    assert "Only one scan succeeded" in capsys.readouterr().out
    assert not list(path.parent.rglob("*.zip"))
    assert browser.get(URL, query_string=dict(**QUERY, excel="yes")).status_code == 404


def test_automatic_single_client_fallback_and_asset_examples(page, capsys):
    path, browser = page
    store = StateStore(path)
    scan(store, "2024-12-01", result("a", client="ALDER"))
    scan(store, LATE, *(result(f"a{i}", "SHARED") for i in range(4)))
    assert "Download Excel" in body(browser, month=MONTH)
    assert run(path) == 0
    lines = capsys.readouterr().out.splitlines()
    assert "Incomplete comparisons: Alder" in lines and "Shortened lists: Alder" in lines
    with ZipFile(next((path.parent / "out").glob("*.zip"))) as archive:
        filename, = archive.namelist()
        book = load_workbook(BytesIO(archive.read(filename)))
        assert "Alder" in book["Summary"]["A1"].value
        assert "first successful scan of the month" in str(values(book))
        assert "3 of 4 assets shown" in str(values(book)) and "a3" not in str(values(book))


def test_read_only_snapshot_during_scan_and_restore_fence(page, monkeypatch, capsys):
    from cvebeacon import client_reports

    path, browser = page
    store = StateStore(path)
    scan(store, EARLY, result("a"), result("b", client="Birch"))
    scan(store, LATE, result("a"), risk("b", client="Birch"))
    original = client_reports.workbook

    def concurrent(report, row):
        if row["name"] == "Alder":
            with store.transaction() as db:
                db.execute("DELETE FROM scan_findings WHERE asset_id='b'")
        return original(report, row)

    monkeypatch.setattr(client_reports, "workbook", concurrent)
    lock = OperationLock(load_config(path.parent / "config.toml"), "scan")
    assert lock.acquire()
    try:
        assert run(path) == 0
    finally:
        lock.release()
    with ZipFile(next((path.parent / "out").glob("*.zip"))) as archive:
        data = archive.read(next(n for n in archive.namelist() if "birch" in n))
        assert b"CVE-2026-1200" in contents(data)
    (path.parent / restore_marker.MARKER).write_text("{}", encoding="utf-8", newline="\n")
    assert run(path, "--month", "2024-11") == 2
    assert "restore" in capsys.readouterr().err


def test_unnamed_clients_or_unreadable_history(page, capsys):
    path, _ = page
    store = StateStore(path)
    for stamp in (EARLY, LATE):
        scan(store, stamp, result("unassigned", client=""))
    assert run(path) == 4 and "No clients" in capsys.readouterr().out
    with store.transaction() as db:
        db.execute("DELETE FROM scan_asset_clients")
    assert run(path) == 2 and "No ZIP written" in capsys.readouterr().err
    assert not list((path.parent / "out").iterdir())


def test_names_formulas_limits_and_no_clobber(page, capsys):
    path, browser = page
    store = StateStore(path)
    names = ("CON", "Cön", "=+../con", "東京", "Å / B", "a-b")
    others = [result(f"asset-{i}", client=name) for i, name in enumerate(names)]
    scan(store, EARLY, result("a"), *others)
    scan(store, LATE, result("a", *(f"ID-{n:04}" for n in range(125))),
         *(result(f"=gap-{n:03}", version="unknown") for n in range(125)), *others)
    assert run(path, "--month", MONTH) == 0
    archive_path = next((path.parent / "out").iterdir())
    with ZipFile(archive_path) as archive:
        assert len({n.lower() for n in archive.namelist()}) == len(names) + 1
        for name in archive.namelist():
            assert re.fullmatch(r"client-[a-z0-9-]+\.xlsx", name)
            book = load_workbook(BytesIO(archive.read(name)))
            assert all(cell.data_type != "f" and not cell.hyperlink for sheet in book for row in sheet for cell in row)
            if "alder" in name:
                assert str(values(book)).count("Showing 100 of 125") == 2
                assert "ID-0099" in str(values(book)) and "ID-0100" not in str(values(book))
                assert "'=gap-099" in str(values(book)) and "=gap-100" not in str(values(book))
    before = archive_path.read_bytes()
    assert run(path) == 2 and "already exists" in capsys.readouterr().err
    assert archive_path.read_bytes() == before and list(archive_path.parent.iterdir()) == [archive_path]


def test_write_failure_removes_partial_archive(page, monkeypatch, capsys):
    path, browser = page
    store = StateStore(path)
    for stamp in (EARLY, LATE):
        scan(store, stamp, result("a"), result("b", client="Birch"))
    write = ZipFile.writestr

    def fail_second(self, name, *args, **kwargs):
        if "birch" in str(name):
            raise OSError("disk full")
        return write(self, name, *args, **kwargs)

    monkeypatch.setattr(ZipFile, "writestr", fail_second)
    assert run(path) == 2
    assert "free space" in capsys.readouterr().err
    assert not list((path.parent / "out").iterdir())
    monkeypatch.setattr(ZipFile, "writestr", write)
    assert run(path, "--month", MONTH) == 0


@pytest.fixture
def ready(page):
    path, _ = page
    store = StateStore(path)
    for stamp in (EARLY, LATE):
        scan(store, stamp, result("a"))
    return path


def test_competing_publication_keeps_winner(ready, monkeypatch, capsys):
    from cvebeacon import client_reports

    winner = ready.parent / "out" / "cvebeacon-clients-2024-12.zip"
    original = client_reports.workbook

    def publish(*args):
        data = original(*args)
        winner.write_bytes(b"already published")
        return data

    monkeypatch.setattr(client_reports, "workbook", publish)
    assert run(ready) == 2 and "already exists" in capsys.readouterr().err
    assert list(winner.parent.iterdir()) == [winner]
    assert winner.read_bytes() == b"already published"


def test_publication_needs_no_hard_links(ready, monkeypatch):
    def unsupported(*args, **kwargs):
        raise OSError("hard links unsupported")

    monkeypatch.setattr(os, "link", unsupported)
    assert run(ready) == 0
    archive, = (ready.parent / "out").iterdir()
    with ZipFile(archive) as batch:
        assert batch.testzip() is None and len(batch.namelist()) == 1


def test_failed_publication_cleans_up(ready, monkeypatch, capsys):
    def denied(source, destination):
        raise PermissionError("cannot rename")

    monkeypatch.setattr(os, "replace", denied)
    monkeypatch.setattr(os, "rename", denied)
    assert run(ready) == 2
    assert "output directory" in capsys.readouterr().err
    assert not list((ready.parent / "out").iterdir())


@pytest.mark.skipif(os.name != "posix", reason="POSIX file modes")
def test_share_that_cannot_protect_the_file_gives_a_remedy(ready, monkeypatch, capsys):
    create = os.open

    def public_file(path, *args, **kwargs):
        fd = create(path, *args, **kwargs)
        if str(path).endswith(".tmp"):
            os.fchmod(fd, 0o644)
        return fd

    monkeypatch.setattr(os, "open", public_file)
    assert run(ready) == 2
    assert "supports private files" in capsys.readouterr().err
    assert not list((ready.parent / "out").iterdir())


@pytest.mark.parametrize("folder", ["existing", "missing", "relative", "share"])
def test_report_directory_and_private_file(ready, folder, monkeypatch, capsys):
    output = ready.parent / "reports" / "monthly"
    if folder == "relative":
        monkeypatch.chdir(ready.parent)
        output = output.relative_to(ready.parent)
    if folder in ("existing", "share"):
        output.mkdir(parents=True)
        if os.name == "posix":
            output.chmod(0o755)
    if folder == "share" and os.name == "posix":
        def unsupported(*args, **kwargs):
            raise OSError("permission changes unsupported")

        monkeypatch.setattr(os, "chmod", unsupported)
        monkeypatch.setattr(os, "fchmod", unsupported)
    assert run(ready, output=output) == 0
    archive, = output.iterdir()
    assert str(archive.absolute()) in capsys.readouterr().out
    if os.name == "posix":
        assert archive.stat().st_mode & 0o777 == 0o600
        if folder in ("existing", "share"):
            assert output.stat().st_mode & 0o777 == 0o755


def test_unusable_output_path_explains_how_to_recover(ready, capsys):
    output = ready.parent / "file"
    output.write_bytes(b"unchanged")
    assert run(ready, output=output) == 2
    message = capsys.readouterr().err
    assert str(output) in message and "writable directory" in message and "ZIP already exists" not in message
    assert output.read_bytes() == b"unchanged"


@pytest.mark.parametrize("managed", ["true", "false"])
def test_partial_current_inventory_keeps_history_without_claiming_departures(page, capsys, managed):
    from test_web_inventory import snapshot

    path, _ = page
    store = StateStore(path)
    for stamp in (EARLY, LATE):
        scan(store, stamp, result("a"), result("b", client="Birch"))
    snapshot(path.parent / "input", name="assets", client="Birch", partial=True)
    with (path.parent / "config.toml").open("a", encoding="utf-8") as config:
        config.write(f'\n[inventory]\npath = "input/assets.json"\nmanaged = {managed}\n')
    assert run(path) == 0
    output = capsys.readouterr().out
    assert "2 workbooks" in output and "Could not check the current inventory" in output
    assert "No longer in the current inventory" not in output
    with ZipFile(next((path.parent / "out").glob("*.zip"))) as archive:
        assert len([name for name in archive.namelist() if name.endswith(".xlsx")]) == 2


def test_batch_distinguishes_comparison_limits_from_findings(page, capsys):
    path, _ = page
    store = StateStore(path)
    for stamp in (EARLY, LATE):
        scan(store, stamp, risk(), result("b", client="Birch"))
    with (path.parent / "config.toml").open("a", encoding="utf-8", newline="\n") as config:
        config.write('\n[inventory]\npath = "assets.csv"\n')
    inventory = path.parent / "assets.csv"
    inventory.write_text("asset_id,vendor,product,version,client\none,Acme,Example,1,ALDER\n",
                         encoding="utf-8", newline="\n")
    for readable in (True, False):
        if not readable:
            inventory.unlink()
        assert run(path, output=path.parent / str(readable)) == 0
        output = capsys.readouterr().out
        assert "Incomplete comparisons: None" in output and "Shortened lists: None" in output
        assert "Check every workbook for findings before you send it." in output
        if readable:
            assert "No longer in the current inventory: Birch" in output and "Alder" not in output
        else:
            assert "Could not check the current inventory" in output and "Birch" not in output


def test_summary_omits_kev_guidance_without_lists(page):
    path, browser = page
    store = StateStore(path)
    for stamp in (EARLY, LATE):
        scan(store, stamp, health(risk(cisa=None, eu=None), cisa_kev="disabled", eu_kev="disabled"))
    book = load_workbook(BytesIO(browser.get(URL, query_string=dict(**QUERY, excel="yes")).data))
    summary = str(list(book["Summary"].values))
    assert "No KEV lists enabled" in summary
    assert "KEV lists flaws" not in summary and "See the Advisories sheet" not in summary


def test_advisories_name_software_from_the_matching_scan(page):
    path, browser = page
    store = StateStore(path)
    scan(store, EARLY, result("old", "REMOVED", version="1.2"), result("box", "STILL"))
    scan(store, LATE, result("box", "STILL", version="2.3"))
    scan(store, "2025-01-01T01:00:00+00:00", result("box", "STILL", version="3.4"))
    book = load_workbook(BytesIO(browser.get(URL, query_string=dict(**QUERY, excel="yes")).data))
    for text in (str(list(book["Advisories"].values)), plain(body(browser, **QUERY)),
                 plain(body(browser, **QUERY, print="yes"))):
        assert "old · Example 1.2" in text and "box · Example 2.3" in text
        assert "Example 3.4" not in text
    summary = str(list(book["Summary"].values))
    assert "KEV lists flaws known to be actively exploited" in summary
    assert "See the Advisories sheet" in summary
    assert book["Summary"].page_setup.fitToHeight == 1


def test_shortened_asset_examples_count_as_a_shortened_list(page, capsys):
    path, _ = page
    store = StateStore(path)
    for stamp in (EARLY, LATE):
        scan(store, stamp, *(result(f"asset-{n}", "SHARED") for n in range(4)))
    assert run(path) == 0
    lines = capsys.readouterr().out.splitlines()
    assert "Incomplete comparisons: None" in lines and "Shortened lists: Alder" in lines


def test_shortened_incomplete_checks_appear_in_both_lists(page, capsys):
    path, _ = page
    store = StateStore(path)
    scan(store, EARLY, result("one"))
    scan(store, LATE, *(result(f"gap-{i}", version="unknown") for i in range(101)))
    assert run(path) == 0
    lines = capsys.readouterr().out.splitlines()
    assert "Incomplete comparisons: Alder" in lines and "Shortened lists: Alder" in lines
