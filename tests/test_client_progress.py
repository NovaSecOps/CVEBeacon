"""Client progress uses only dated observations from completed scans."""

from contextlib import closing
from dataclasses import replace
from datetime import datetime
from html import unescape
from importlib.resources import files
import json
import random
import re
import sqlite3

import pytest

from cvebeacon import dashboard
from cvebeacon.client_progress import client_progress
from cvebeacon.clients import client_page
from cvebeacon.config import load_config
from cvebeacon.models import Applicability, Asset, Finding, HealthStatus, QueryResult, SourceHealth, Vulnerability
from cvebeacon.optional_sources import CVEDB_ONLY_REASON
from cvebeacon.state import StateStore
from test_dashboard_watch import login, seeded
from watch_support import write_config

URL = "/watch/clients/progress"
THEN = "2026-10-01T23:59:49+00:00"
NOW = "2026-10-31T12:15:00+00:00"


@pytest.fixture
def page(tmp_path):
    config = write_config(tmp_path, inventory=False)
    app = dashboard.create_app(config)
    app.testing = True
    return config.database_path, app.test_client()


def result(asset, *identifiers, client="Alder", version="1"):
    item = Asset(asset, product="Example", version=version, client=client)
    return QueryResult(item, tuple(
        Finding(item, Vulnerability(name.lstrip("?")), Applicability.NEEDS_REVIEW
                if name.startswith("?") else Applicability.AFFECTED, "high", "test")
        for name in identifiers
    ), ())


def scan(store, stamp, *results, failed=False):
    run, _ = store.record_scan(results, inventory_incomplete=failed)
    with store.transaction() as db:
        db.execute("UPDATE runs SET completed_at=? WHERE run_id=?", (stamp, run))
        db.execute("UPDATE events SET occurred_at=? WHERE run_id=?", (stamp, run))
        db.execute("UPDATE scan_finding_details SET first_seen=? WHERE run_id=?", (stamp, run))
    return run


def body(browser, **query):
    response = browser.get(URL, query_string=query)
    assert response.status_code == 200
    return response.text.split('<main id="content"', 1)[1].split("</main>")[0]


def plain(text):
    return " ".join(re.sub("<[^>]+>", " ", text).split())


def overview(text):
    rows = re.findall(r"<tr[^>]*>(.*?)</tr>", text, re.S)[1:]
    return [tuple(plain(cell) for cell in re.findall(r"<td[^>]*>(.*?)</td>", row, re.S))
            for row in rows]


def test_view_get_only_and_entry_points(tmp_path):
    config, _, _, app, browser = seeded(tmp_path)
    assert browser.get(URL).status_code == 303
    login(browser, "reader")
    for path in ("/", "/watch/clients"):
        assert f'href="{URL}"' in browser.get(path).text
    assert "Client progress" in body(browser)
    assert app.view_functions["watch.client_progress"].dashboard_permissions["GET"] == "view"
    assert next(r.methods for r in app.url_map.iter_rules() if r.rule == URL) == {"GET", "HEAD", "OPTIONS"}
    assert browser.post(URL).status_code in (400, 405)
    forbidden = app.test_client()
    login(forbidden, "nobody")
    assert forbidden.get(URL + "?print=yes").status_code == 403


def test_absent_database_empty_scan_and_oldest_offer(page):
    path, browser = page
    before = set(path.parent.iterdir())
    assert "No successful scan" in body(browser)
    assert set(path.parent.iterdir()) == before
    store = StateStore(path)
    scan(store, THEN, result("a", "FAILED"), failed=True)
    assert "No successful scan" in body(browser)
    scan(store, "2026-10-30T09:00:00+00:00", result("x", client=""))
    assert "No clients" in body(browser)
    scan(store, NOW, result("b", "ONE"))
    text = body(browser)
    assert "No earlier successful scan" in text and "oldest=yes" in text
    assert "ONE" in text and "FAILED" not in text
    assert "2026-10-30 09:00 UTC" in body(browser, oldest="yes")
    assert "No earlier successful scan" in body(browser, days=7)


def test_clock_correction_keeps_calendar_reports_in_order(page):
    path, _ = page
    store = StateStore(path)
    later_date = scan(store, NOW, result("a", "FUTURE"))
    last_saved = scan(store, THEN, result("a", "CURRENT"))
    october = datetime.fromisoformat(THEN).date()
    for options in ({"oldest": True}, {"day": datetime.fromisoformat(NOW).date()}):
        current = client_progress(path, **options)
        assert current["latest"].run_id == last_saved
        assert current["earlier"] is None and current["oldest"] is None
    month = client_progress(path, month=october)
    assert month["earlier"].run_id == last_saved and month["latest"].run_id == later_date


def test_dates_ties_failed_attempts_and_input_validation(page):
    path, browser = page
    store = StateStore(path)
    for stamp, code in [("2026-08-01", "OLD"), (THEN, "TIE"), (THEN, "LAST"),
                        ("2026-10-24", "WEEK"), (NOW, "CURRENT"), ("2026-11-01", "FAILED")]:
        scan(store, stamp, result("a", code), failed=code == "FAILED")
    text = body(browser)
    assert "LAST" in text and "TIE" not in text and "CURRENT" in text
    assert "2026-10-01 23:59 UTC" in text and "2026-10-31 12:15 UTC" in text
    assert "failed" in text.lower() and "FAILED" not in text
    assert 'type="date"' in text and 'value="2026-10-01"' in text
    for days, expected in [(7, "WEEK"), (30, "LAST"), (90, "OLD")]:
        assert f"days={days}" in text and expected in body(browser, days=days)
    assert "LAST" in body(browser, date="2026-10-02")
    assert "WEEK" in body(browser, date="2026-10-31")
    for args in ("date=bad", "days=2", "days=7&days=30", "days=7&date=2026-10-10",
                 "date=2026-02-29", "print=maybe", "client=", "page=-1"):
        assert browser.get(URL + "?" + args).status_code == 400
    assert browser.get(URL + "?client=Missing&print=yes").status_code == 404


def test_older_client_can_change_date_even_when_neither_scan_contains_it(page):
    path, browser = page
    store = StateStore(path)
    scan(store, THEN, result("a", "PAST", client="Earlier"))
    scan(store, NOW, result("b", "OTHER"))
    assert "PAST" in body(browser, client="Earlier")
    for query in ({}, {"print": "yes"}):
        text = body(browser, client="Earlier", days=90, **query)
        assert "No results for this client" in text and "OTHER" not in text
        assert "oldest=yes" in text


def test_reasons_mixed_status_and_private_print(page):
    path, browser = page
    store = StateStore(path)
    scan(store, THEN, result("a", "VERSION", "BOTH"), result("b", "REMOVED"),
         result("c", "MOVED"), result("d", "ABSENT"), result("e", "?BOTH"),
         result("other", "PRIVATE", client="Birch"))
    now = scan(store, NOW, result("a", "BOTH", "?NEW", version="2"),
               result("c", "MOVED", client="Birch"), result("d"), result("e", "?BOTH"),
               result("other", "PRIVATE", client="Birch"))
    with store.transaction() as db:
        db.execute("UPDATE scan_finding_details SET first_seen=? WHERE run_id=? AND advisory_id='BOTH'",
                   (THEN, now))
        db.execute("UPDATE current_findings SET payload_json='{}'")
    initial = path.read_bytes()
    text = body(browser)
    assert "Printable view" in text and "print=yes" in text
    assert "fixed" not in text.lower()
    assert "<article" not in text and "First seen" not in text
    detail = body(browser, client="Alder")
    assert "2026-10-01" in plain(detail).split("First seen", 1)[1]
    assert "Needs review (1) · e" in plain(detail)
    one = body(browser, client="ALDER", print="yes")
    assert "Birch" not in one and "PRIVATE" not in one and "<form" not in one
    for words in ("Version changed", "1 → 2", "Asset removed", "Moved to another client",
                  "Scan no longer reports it", "No longer found", "Still found", "New", "not recorded"):
        assert words in plain(one)
    for name in ("Alder", "Birch"):
        assert name in body(browser, print="yes")
    assert path.read_bytes() == initial


def test_legacy_and_limited_details_and_clients_unit(page):
    path, browser = page
    store = StateStore(path)
    scan(store, THEN, result("one", "CVE-2026-1234"))
    a = Asset("one", client="Alder", version="1")
    findings = tuple(Finding(a, Vulnerability(f"CVE-2026-{n}", cvss_score=score,
                            cisa_kev=kev, eu_kev=False, advisory_id=f"adv-{n}"),
                            Applicability.AFFECTED, "high", "test")
                     for n, score, kev in [(2010, 9.0, False), (2011, 2.0, True), (2012, 9.9, False)])
    hidden = Finding(a, Vulnerability("HIDDEN"), Applicability.NEEDS_REVIEW, "low", CVEDB_ONLY_REASON)
    scan(store, NOW, QueryResult(a, (*findings, hidden), ()))
    text = body(browser)
    assert text.index("2011") < text.index("2012") < text.index("2010")
    assert "HIDDEN" not in text
    summary = client_page(path, include_cvedb_only=False)[1][0]
    assert "1 → 3" in text and "not recorded → 1" in text and "0 → 0" in text
    assert "<table" not in text and "Alder" in text
    assert summary.affected == 3 and summary.needs_review == 0
    with store.transaction() as db:
        db.execute("DROP TABLE scan_finding_details")
    assert "not recorded" in body(browser)
    assert not any(row[0] == "scan_finding_details" for row in store_tables(path))


def store_tables(path):
    with closing(sqlite3.connect(path)) as db:
        return db.execute("SELECT name FROM sqlite_master").fetchall()


def test_totals_and_limits(page):
    path, browser = page
    store = StateStore(path)
    scan(store, THEN, result("one"))
    scan(store, NOW, result("one", *(f"ID-{n:04}" for n in range(125))),
         *(result(f"asset-{i}", client=f"Name-{i:02}") for i in range(51)))
    text = body(browser)
    detail = body(browser, client="Alder")
    assert "100 of 125" in detail and "ID-0000" in detail and "ID-0124" not in detail
    assert "ID-0000" not in text and len(overview(text)) == 51
    second = body(browser, page=2)
    assert "Name-50" in second and overview(text)[-1] == overview(second)[-1]
    assert overview(second)[-1][0:2] == ("All clients", "0 → 125")
    printed = body(browser, print="yes")
    assert "Name-50" in printed and "20 of 125" in printed


def test_partial_checks_and_absent_clients(page):
    path, browser = page
    store = StateStore(path)
    old = scan(store, THEN, result("a", "BLIND"), result("b", "OUTAGE"), result("c", "UNCERTAIN"),
               result("gone", "GONE", client="Earlier"))
    now = scan(store, NOW, result("a"), result("b"), result("c"), result("new", "NEW", client="Later"))
    with store.transaction() as db:
        db.execute("UPDATE scan_assets SET payload_json='{}' WHERE asset_id='a' AND run_id=?", (old,))
        db.execute("INSERT INTO source_health VALUES (?, 'b', 'nvd', 'failed', ?, 'PRIVATE', NULL)", (now, NOW))
        db.execute("UPDATE scan_assets SET payload_json=json_set(payload_json,'$.coverage','coverage_unknown') "
                   "WHERE asset_id='c' AND run_id=?", (now,))
    text = body(browser)
    assert overview(text)[0][-3:] == ("0", "0", "3")
    assert "Select a client to see which checks were incomplete." in text
    text = body(browser, print="yes")
    assert "Select a client" not in text
    assert "PRIVATE" not in text and "nvd" in text
    assert "Earlier scan" in text and "Latest scan" in text
    assert "Not compared" in text and "No longer found · 3" not in text
    assert "No earlier results for this client" in text and "No latest results for this client" in text
    assert all(name in text for name in ["BLIND", "OUTAGE", "UNCERTAIN", "GONE", "NEW"])
    for output in (body(browser), text):
        assert "5 advisories not compared" in output
        assert overview(output)[-1][-3:] == ("0", "0", "3")
        assert overview(output)[1][0] == "Earlier No longer in the inventory 1 not compared"
        assert overview(output)[2][0] == "Later No longer in the inventory 1 not compared"
    assert "Asset removed" not in text


def test_progress_key_and_running_print_header(page):
    path, browser = page
    store = StateStore(path)
    scan(store, THEN, result("a", "ONE"), result("b", client="Birch"))
    scan(store, NOW, result("a", version="unknown"), result("b", "?TWO", client="Birch"))
    for selection in ({}, {"client": "Alder"}):
        for output in ({}, {"print": "yes"}):
            text = body(browser, **selection, **output)
            assert "source, version or scan detail" in text and "missed a required source" not in text
            assert "CISA or EU KEV counts affected advisories" in text
            assert "CVSS rates severity from 0 to 10" in text and "New includes" in text
            assert "only comparable advisories" in text
            if output:
                headers = re.findall(r'<header class="progress-running">(.*?)</header>', text, re.S)
                labels = ["Alder"] if selection else ["All clients", "Alder", "Birch"]
                for header, label in zip(headers, labels, strict=True):
                    assert label in header and "2026-10-01" in header and "2026-10-31" in header
    css = files("cvebeacon").joinpath("static/client_progress.css").read_text(encoding="utf-8")
    assert "table-header-group" in css and "counter(page)" in css


def test_missing_version_and_hidden_review_are_not_evidence_of_a_change(page):
    path, browser = page
    store = StateStore(path)
    scan(store, THEN, result("a", "UNVERIFIED"), result("b", "ONLY"))
    hidden = result("b", "?ONLY")
    item = Finding(hidden.asset, Vulnerability("ONLY"), Applicability.NEEDS_REVIEW, "low", CVEDB_ONLY_REASON)
    scan(store, NOW, result("a", version="unknown"), QueryResult(hidden.asset, (item,), ()))
    text = body(browser)
    assert "No longer found 0" in plain(text)
    assert "Version not recorded" in text and "Version changed" not in text
    assert "Not compared · 2" in text


def test_uncompared_detail_keeps_both_observations_without_a_trend(page):
    path, browser = page
    store = StateStore(path)
    scan(store, THEN, risk(score=8.5, cisa=True))
    latest = scan(store, NOW, risk(score=5.0))
    with store.transaction() as db:
        db.execute("INSERT INTO source_health VALUES (?, 'one', 'epss', 'failed', ?, '', NULL)", (latest, NOW))
    for query in ({}, {"print": "yes"}):
        section = plain(body(browser, **query).split("Not compared · 1")[1])
        assert "→" not in section
        assert "CVSS earlier 8.5 · latest 5.0" in section
        assert "CISA or EU KEV earlier Yes · latest Not listed" in section


def test_ambiguous_aliases_and_changed_status(page):
    path, browser = page
    store = StateStore(path)
    old = scan(store, THEN, result("a", "PRIOR", "OPEN"))
    now = scan(store, NOW, result("a", "NEXT", "?OPEN"), result("b", "OTHER"))
    with store.transaction() as db:
        for run, asset, advisory in [(old, "a", "PRIOR"), (now, "a", "NEXT"), (now, "b", "OTHER")]:
            db.execute("INSERT INTO scan_findings VALUES (?,?,'SHARED',?,'affected')", (run, asset, advisory))
    text = body(browser)
    assert "Not compared · 3" in text and "Still found · 1" in text
    assert "Affected → Needs review" in plain(text)
    assert "New 0 No longer found 0 Assets with incomplete checks 0" in plain(text)


def test_shared_non_cve_alias_does_not_override_conflicting_cves(page):
    path, _ = page
    store = StateStore(path)
    old = scan(store, THEN, result("a", "CVE-2026-9201"))
    now = scan(store, NOW, result("b", "CVE-2026-9202"))
    with store.transaction() as db:
        for run, asset, advisory in [(old, "a", "CVE-2026-9201"), (now, "b", "CVE-2026-9202")]:
            db.execute("INSERT INTO scan_findings VALUES (?,?,'SHARED',?,'affected')", (run, asset, advisory))
    client = client_progress(path)["clients"][0]
    assert [(s["title"], s["total"]) for s in client["sections"]] == [("Not compared", 2)]


def test_assignment_removed_and_tied_first_scan(page):
    path, browser = page
    store = StateStore(path)
    scan(store, THEN, result("a", "FIRST"), result("b", "UNCHANGED"))
    scan(store, THEN, result("a", "SECOND"), result("b", "UNCHANGED"))
    scan(store, NOW, result("a", "FIRST", client=""), result("b", "UNCHANGED"))
    text = body(browser, oldest="yes", print="yes")
    assert "FIRST" in text and "SECOND" not in text and "Client assignment removed" in text
    assert "SECOND" in body(browser)


def test_mixed_and_missing_metadata_and_unknown_applicability(page):
    path, browser = page
    store = StateStore(path)
    scan(store, THEN, result("a", "A"), result("b", "B"))
    now = scan(store, NOW, result("a", "A"), result("b", "B"))
    with store.transaction() as db:
        db.execute("UPDATE scan_finding_details SET payload_json='bad' WHERE asset_id='a'")
        db.execute("UPDATE scan_findings SET applicability='coverage_unknown' WHERE run_id=? AND asset_id='b'", (now,))
    text = body(browser)
    assert "not recorded" in text and "Coverage unknown" in text
    assert "Still found · 1" in text and "Not compared · 1" in text
    with store.transaction() as db:
        db.execute("DELETE FROM scan_asset_clients WHERE run_id=? AND asset_id='a'", (now,))
    assert "Scan history unavailable" in body(browser)


def risk(asset="one", name="CVE-2026-1200", score=3.1, cisa=False, eu=False, vc=None, client="Alder"):
    row = result(asset, name, client=client)
    vuln = Vulnerability(name, cvss_score=score, cisa_kev=cisa, eu_kev=eu, vulncheck_kev=vc)
    return replace(row, findings=(replace(row.findings[0], vulnerability=vuln),))


def health(row, **statuses):
    return replace(row, source_health=tuple(
        SourceHealth(source, HealthStatus(status), datetime.fromisoformat(THEN), "")
        for source, status in statuses.items()))


def package(row, **statuses):
    asset = replace(row.asset, purl="pkg:pypi/example@1")
    items = tuple(replace(f, asset=asset) for f in row.findings)
    return health(QueryResult(asset, items, ()), osv="ok", **statuses)


@pytest.mark.parametrize("old,new,expected", [
    (True, False, "Yes → not recorded"), (False, True, "not recorded → Not listed"),
])
def test_unchecked_list_cannot_prove_no(page, old, new, expected):
    path, browser = page
    store = StateStore(path)
    scan(store, THEN, health(risk(cisa=old, eu=False if old else None),
                             cisa_kev="ok", eu_kev="ok" if old else "disabled"))
    scan(store, NOW, health(risk(eu=False if new else None),
                            cisa_kev="ok", eu_kev="ok" if new else "disabled"))
    text = plain(body(browser))
    assert f"CISA or EU KEV {expected}" in text
    assert "CISA or EU" in text


def test_list_switched_off_retains_only_positive_detail(page):
    path, browser = page
    store = StateStore(path)
    scan(store, THEN, *(health(risk(asset, name, eu=listed), cisa_kev="ok", eu_kev="ok")
                        for asset, name, listed in [("a", "POSITIVE", True), ("b", "NEGATIVE", False)]))
    scan(store, NOW, *(health(risk(asset, name, eu=None), cisa_kev="ok", eu_kev="disabled")
                       for asset, name in [("a", "POSITIVE"), ("b", "NEGATIVE")]))
    text = plain(body(browser))
    assert "CISA or EU KEV 1 → 1 (1 not recorded)" in text
    assert "POSITIVE CISA or EU KEV Yes → Yes" in text
    assert "NEGATIVE CISA or EU KEV Not listed → not recorded" in text


@pytest.mark.parametrize("cisa,eu,vc,lists,answer", [
    (False, None, False, "CISA", "Not listed → Not listed"),
    (None, False, False, "EU", "Not listed → Not listed"),
    (None, None, True, "VulnCheck", "not recorded → Yes"),
    (None, None, False, "", None),
])
def test_only_enabled_lists_count(page, monkeypatch, cisa, eu, vc, lists, answer):
    path, browser = page
    monkeypatch.setattr("cvebeacon.config.AppConfig.vulncheck_active", lambda self: vc)
    store = StateStore(path)
    # Even retained positives from before the comparison must not count.
    scan(store, "2026-09-01", risk(cisa=True, eu=True))
    for stamp in (THEN, NOW):
        scan(store, stamp, health(risk(cisa=cisa, eu=eu, vc=vc),
                                  cisa_kev="disabled" if cisa is None else "ok",
                                  eu_kev="disabled" if eu is None else "ok"))
    text = plain(body(browser))
    if answer:
        assert f"{lists} KEV {answer}" in text
        assert f"{lists} KEV counts affected advisories" in text
    else:
        assert "No KEV lists enabled" in text and "KEV lists 0" not in text
        assert "KEV lists Yes" not in text


def shodan(asset="one"):
    row = result(asset, "?CVE-2026-1200")
    return replace(row, findings=(replace(row.findings[0], reason=CVEDB_ONLY_REASON),))


def test_disabling_shodan_hides_earlier_event_too(page):
    path, browser = page
    store = StateStore(path)
    scan(store, THEN, health(shodan(), shodan_cvedb="ok"))
    scan(store, NOW, result("one"))
    text = plain(body(browser))
    assert "Advisories needing review 0 → 0" in text and "CVE-2026-1200" not in text
    assert "No longer found 0" in text


@pytest.mark.parametrize("split", [False, True])
def test_overlap_with_an_exact_match_is_not_a_change(page, split):
    path, browser = page
    store = StateStore(path)
    first, second = "CVE-2026-1301", "CVE-2026-1302"
    separate = result("one", first, second)
    combined = replace(separate.findings[0], vulnerability=Vulnerability(first, aliases=(second,)))
    merged = package(replace(separate, findings=(combined,)))
    scan(store, THEN, merged if split else separate)
    scan(store, NOW, separate if split else merged)
    text = plain(body(browser))
    assert "New 0 No longer found 0" in text and "Still found · 1" in text
    assert "Not compared · 1" in text and "Advisory identifiers overlap" in text


def test_disabled_enrichment_only_blocks_product_comparison(page):
    path, browser = page
    store = StateStore(path)
    off = dict(nvd="disabled", euvd="disabled", cve_list="disabled")
    scan(store, THEN, package(risk(), **off), health(result("product", "OTHER"), **off))
    # A package answer covers all versions, so only an explicit exclusion counts.
    excluded = risk()
    excluded = replace(excluded, findings=(replace(excluded.findings[0], applicability=Applicability.NOT_AFFECTED),))
    scan(store, NOW, package(excluded, **off), health(result("product"), **off))
    text = plain(body(browser))
    assert "No longer found 1 Assets with incomplete checks 1" in text and "CVSS 3.1" in text
    assert "Not compared · 1" in text and "product · Earlier scan" in text


def test_optional_outage_only_blocks_uncorroborated_shodan_finding(page, monkeypatch):
    path, browser = page
    monkeypatch.setattr("cvebeacon.config.AppConfig.cvedb_active", lambda self: True)
    store = StateStore(path)
    both = shodan()
    scan(store, THEN, health(replace(both, findings=both.findings + result("one", "?OTHER").findings),
                             shodan_cvedb="ok"))
    scan(store, NOW, health(result("one", "NEW"), shodan_cvedb="degraded", vulncheck="failed"))
    row = client_progress(path, cvedb=True)["clients"][0]
    assert (row["added"], row["gone"], row["gaps"]) == (1, 1, 0)
    assert {s["title"]: [r["finding"].advisory for r in s["rows"]] for s in row["sections"]} == {
        "New": ["NEW"], "No longer found": ["OTHER"], "Not compared": ["CVE-2026-1200"]}
    assert "Shodan check incomplete" in body(browser)


def test_past_product_findings_are_not_scanned_for_package_links(page):
    from cvebeacon.client_progress import _reassigned
    from cvebeacon.clients import ScanInfo

    path, _ = page
    store = StateStore(path)
    past = scan(store, "2026-09-01", result("one"))
    earlier = ScanInfo(scan(store, THEN, risk()), THEN)
    with store.transaction() as db:
        # Count SQLite work, independent of machine or disk speed.
        steps = []
        db.set_progress_handler(lambda: steps.append(1), 100)
        assert _reassigned(db, earlier) == {}
        baseline = len(steps)
        db.set_progress_handler(None, 0)
        db.executemany("INSERT INTO scan_findings VALUES (?,'one',?,?,'affected')",
                       ((past, str(n), str(n)) for n in range(2000)))
        steps.clear()
        db.set_progress_handler(lambda: steps.append(1), 100)
        assert _reassigned(db, earlier) == {}
        assert len(steps) <= baseline + 1


def test_cohort_warning_counts_clients_outside_visible_page(page):
    path, browser = page
    store = StateStore(path)
    common = [result(f"asset-{i}", client=f"Name-{i:02}") for i in range(50)]
    scan(store, THEN, *common, result("prior", "OLD", client="Zed"))
    scan(store, NOW, *common)
    for query in ({}, {"page": 2}, {"print": "yes"}):
        text = body(browser, **query)
        assert "1 client in only one scan" in text and "does not compare the same clients" in text
        assert text.index("1 client in only one scan") < text.index("<table")


@pytest.mark.parametrize("source,status", [("nvd", "failed"), ("eu_kev", "disabled")])
def test_event_from_incomplete_scan_cannot_prove_no_after_recovery(page, source, status):
    path, _ = page
    store = StateStore(path)
    row = shodan()
    item = replace(row.findings[0], vulnerability=Vulnerability("CVE-2026-1200", cisa_kev=False, eu_kev=False))
    scan(store, "2026-09-01", health(replace(row, findings=(item,)), **{source: status}))
    recovered = row if status == "failed" else replace(row, findings=(item,))
    prior = scan(store, THEN, health(recovered, cisa_kev="ok", eu_kev="ok", shodan_cvedb="ok"))
    scan(store, NOW, health(row, cisa_kev="ok", eu_kev="ok", shodan_cvedb="ok"))
    with store.transaction() as db:
        assert not db.execute("SELECT 1 FROM events WHERE run_id=?", (prior,)).fetchone()
    entry = client_progress(path, cvedb=True)["clients"][0]["sections"][0]["rows"][0]
    assert entry["previous"].exploited is None


@pytest.mark.parametrize("source,cisa,eu", [("nvd", False, False), ("eu_kev", False, None)])
def test_first_scan_outage_does_not_hide_later_complete_answers(page, source, cisa, eu):
    path, browser = page
    store = StateStore(path)
    complete = dict.fromkeys(("nvd", "euvd", "cve_list", "cisa_kev", "eu_kev"), "ok")
    scan(store, "2026-09-01", health(risk(cisa=cisa, eu=eu), **{**complete, source: "failed"}), failed=True)
    prior = scan(store, THEN, health(risk(), **complete))
    scan(store, NOW, health(risk(), **complete))
    with store.transaction() as db:
        assert not db.execute("SELECT 1 FROM events WHERE run_id=?", (prior,)).fetchone()
    assert "CISA or EU KEV 0 → 0" in plain(body(browser))
    assert "CISA or EU KEV Not listed → Not listed" in plain(body(browser))


@pytest.mark.parametrize("source", ["nvd", "euvd", "cve_list"])
def test_source_that_is_off_does_not_hide_saved_values(page, source):
    path, browser = page
    store = StateStore(path)
    enabled = dict.fromkeys(("nvd", "euvd", "cve_list", "cisa_kev", "eu_kev"), "ok")
    off = {**enabled, source: "disabled"}
    scan(store, "2026-09-10", health(risk(score=4.2), **off))
    scan(store, "2026-09-30", health(risk(score=4.2), **off))
    scan(store, "2026-10-31", health(risk(score=8.7, cisa=True), **off))
    for query in ({"month": "2026-10"}, {"date": "2026-09-30"}):
        text = plain(body(browser, **query))
        assert "CISA or EU KEV 0 → 1" in text and "CISA or EU KEV Not listed → Yes" in text
        assert "CVSS 4.2 → 8.7" in text and "First seen not recorded" not in text


def test_overview_names_findings_that_were_not_compared(page, monkeypatch):
    path, browser = page
    monkeypatch.setattr("cvebeacon.config.AppConfig.cvedb_active", lambda self: True)
    store = StateStore(path)
    other = result("two", client="Birch")
    scan(store, THEN, health(shodan(), shodan_cvedb="ok"), health(other, shodan_cvedb="ok"))
    scan(store, NOW, health(result("one"), shodan_cvedb="failed"), health(other, shodan_cvedb="failed"))
    for query in ({}, {"print": "yes"}):
        text = body(browser, **query)
        assert overview(text)[0][0] == "Alder No longer in the inventory 1 not compared" and overview(text)[0][3] == "1 → 0"
        assert overview(text)[1][0] == "Birch No longer in the inventory"
        assert text.index("1 advisory not compared") < text.index("<table")


def test_printed_overview_precedes_client_pages(page):
    path, browser = page
    store = StateStore(path)
    for stamp in (THEN, NOW):
        scan(store, stamp, result("one", "OPEN"), result("two", client="Birch"))
    screen = body(browser)
    printed = body(browser, print="yes")
    assert overview(printed) == overview(screen) and printed.index("</table>") < printed.index("<article")
    assert printed.count("<article") == 2 and "client=Alder" not in printed


def test_dismissal_note_and_reading_guide_appear_once(page):
    path, browser = page
    store = StateStore(path)
    scan(store, NOW, result("one", "OPEN"), result("two", client="Birch"))
    for query in ({}, {"client": "Alder"}, {"print": "yes"}, {"client": "Alder", "print": "yes"}):
        text = body(browser, **query)
        assert text.count("Dismissed findings are included.") == 1
        assert text.count("How to read this page") == 1
        help_text = text.split("How to read this page")[1].split("</ul>")[0]
        assert 1 <= help_text.count("<li>") <= 8
        for phrase in ("An advisory", "without a client", "repair", "removed", "moved",
                       "not recorded", "returns", "first seen", "incomplete checks"):
            assert phrase.lower() in plain(help_text).lower()
        assert ('<details class="progress-terms" open>' if "print" in query
                else '<details class="progress-terms">') in text


def test_print_and_mobile_keep_labels_whole(page):
    _, browser = page
    css = browser.get("/static/client_progress.css").text
    screen, paper = css.split("@media print {", 1)
    assert re.search(r"td::before\s*\{[^}]*overflow-wrap: normal", screen)
    assert re.search(r"\.progress-table th\s*\{[^}]*overflow-wrap: normal", css)
    assert re.search(r"\.progress-table td\.num\s*\{[^}]*overflow-wrap: normal", css)
    assert ".progress-overview + .progress-client" in paper
    assert "line-height: 1.25" in paper
    assert ".progress-list li:nth-last-child(2) { break-after: avoid; }" in paper
    assert "nth-last-child(2)" not in screen


def test_event_order_first_seen_later_changes_and_exact_detail_precedence(page):
    path, browser = page
    store = StateStore(path)
    first = scan(store, "2026-09-10", risk(score=2.1))
    changed = scan(store, "2026-09-15", risk(score=7.4, eu=True))
    earlier = scan(store, THEN, risk(score=7.4, eu=True))
    later = scan(store, NOW, risk(score=9.9))
    with store.transaction() as db:
        assert not db.execute("SELECT 1 FROM events WHERE run_id=?", (earlier,)).fetchone()
        # Neither the event clock nor a later run backdated before the cutoff
        # determines which risk was available at the earlier scan.
        db.execute("UPDATE events SET occurred_at='2026-09-01' WHERE run_id=?", (changed,))
        db.execute("UPDATE events SET occurred_at='2026-09-02' WHERE run_id=?", (later,))
        db.execute("UPDATE runs SET completed_at='2026-09-18' WHERE run_id=?", (later,))
    scan(store, NOW, risk(score=6.2), risk("other", client="Birch"))
    assert overview(body(browser))[0][2] == "1 → 0"
    text = plain(body(browser, client="Alder"))
    assert "CVSS 7.4 → 6.2" in text and "CISA or EU KEV Yes → Not listed" in text
    assert "9.9" not in text and "2.1" not in text
    scan(store, "2026-11-01", result("one"), risk("other", client="Birch"))
    text = plain(body(browser, client="Alder", date="2026-10-01"))
    assert "First seen 2026-09-10" in text and "CVSS 7.4" in text
    with store.transaction() as db:
        db.execute("INSERT INTO scan_finding_details SELECT ?,asset_id,cve_id,?,?,payload_json "
                   "FROM events WHERE run_id=?", (earlier, "2026-08-03", THEN, first))
    text = plain(body(browser, client="Alder", date="2026-10-01"))
    assert "CVSS 2.1" in text and "First seen 2026-08-03" in text and "7.4" not in text


def test_event_cautions_and_missing_history(page):
    path, browser = page
    store = StateStore(path)
    first = scan(store, "2026-09-29", risk(vc=True, cisa=True))
    earlier = scan(store, THEN, risk(vc=False, cisa=True))
    scan(store, NOW, result("one"))
    with store.transaction() as db:
        assert not db.execute("SELECT 1 FROM events WHERE run_id=?", (earlier,)).fetchone()
        db.execute("INSERT INTO source_health VALUES (?,'one','cisa_kev','disabled',?,'',NULL)", (earlier, THEN))
    row = client_progress(path, vulncheck=True)["clients"][0]
    item = row["sections"][0]["rows"][0]["finding"]
    assert item.exploited is None and item.score == 3.1
    with store.transaction() as db:
        db.execute("DELETE FROM source_health")
        db.execute("UPDATE events SET payload_json=json_set(payload_json,'$.vulnerability.cisa_kev',json('false'))")
    item = client_progress(path, vulncheck=True)["clients"][0]["sections"][0]["rows"][0]["finding"]
    assert item.exploited is None
    with store.transaction() as db:
        db.execute("UPDATE events SET cve_id='OLD-KEY' WHERE run_id=?", (first,))
        db.execute("INSERT INTO scan_findings VALUES (?,'one','OLD-KEY','CVE-2026-1200','affected')", (earlier,))
    assert "CVSS not recorded" in plain(body(browser))
    with store.transaction() as db:
        db.execute("DELETE FROM events")
    assert "First seen not recorded" in plain(body(browser))


def test_invalid_last_event_does_not_revive_previous_risk(page):
    path, browser = page
    store = StateStore(path)
    scan(store, "2026-09-01", risk(score=9.5, eu=True))
    previous = scan(store, THEN, risk(score=5.1))
    scan(store, NOW, result("one"))
    assert "CVSS 5.1" in plain(body(browser))
    with store.transaction() as db:
        db.execute("UPDATE events SET payload_json='bad' WHERE run_id=?", (previous,))
    text = plain(body(browser))
    assert "CVSS not recorded" in text and "9.5" not in text


@pytest.mark.parametrize("source", ["cisa_kev", "nvd"])
def test_retained_risk_is_not_a_fresh_observation(page, source):
    path, browser = page
    store = StateStore(path)
    scan(store, "2026-09-10", risk(cisa=True))
    health = SourceHealth(source, HealthStatus.FAILED, datetime.fromisoformat(THEN), "Unavailable")
    previous = scan(store, THEN, replace(risk(score=8.9 if source == "nvd" else 3.1),
                                         source_health=(health,)))
    scan(store, NOW, result("one"))
    text = plain(body(browser))
    assert "Earlier scan 2026-09-10" in text and "CVSS 3.1" in text and "CISA or EU KEV Yes" in text
    with store.transaction() as db:
        assert not db.execute("SELECT 1 FROM events WHERE run_id=?", (previous,)).fetchone()
        # A restored history may label a partial scan as completed.
        db.execute("UPDATE runs SET status='completed' WHERE run_id=?", (previous,))
    text = plain(body(browser))
    lists = "CISA" if source == "cisa_kev" else "CISA or EU"
    assert "Not compared · 1" in text and f"{lists} KEV not recorded" in text
    assert ("CVSS not recorded" if source == "nvd" else "CVSS 3.1") in text


def test_prior_primary_reassignment_breaks_event_continuity(page):
    path, browser = page
    store = StateStore(path)
    scan(store, "2026-09-01", risk(score=3.1, cisa=True))
    merged = scan(store, "2026-09-20", package(risk(score=3.1, cisa=True)))
    scan(store, THEN, risk(score=3.1, cisa=True))
    scan(store, NOW, result("one"))
    # Older stores could record this CVE under a package's other primary.
    # The current row can subsequently be rekeyed without a change event.
    with store.transaction() as db:
        db.execute("UPDATE scan_findings SET advisory_id='CVE-2026-1300' WHERE run_id=?", (merged,))
    text = plain(body(browser))
    assert "CVSS not recorded" in text and "CISA or EU KEV not recorded" in text


def test_unreadable_history_on_a_client_request(page):
    path, browser = page
    path.write_bytes(b"not a database")
    assert "Scan history unavailable" in body(browser, client="Alder")


def test_overview_total_and_latest_only_links(page):
    path, browser = page
    store = StateStore(path)
    name = "Alder & Co"
    a = risk(client=name, cisa=True)
    b = risk("two", client="Birch", eu=True)
    scan(store, THEN, a, b, result("old", "REMOVED", client=name))
    extra = result("other", "adv-123", client=name)
    scan(store, NOW, a, b, extra)
    text = body(browser, date="2026-10-02")
    assert "<article" not in text and "CVE-2026-1200" not in text
    assert overview(text)[-1] == ("All clients", "3 → 3", "2 (1 not recorded) → 2 (1 not recorded)",
                                  "0 → 0", "0 → 0", "0 → 0", "1", "1", "0")
    link = unescape(re.search(r'<a href="([^"]+)">Alder &amp; Co</a>', text)[1])
    assert "date=2026-10-02" in link
    detail = browser.get(link).text
    assert "<table" not in detail and "Birch" not in detail
    links = [unescape(url) for url in re.findall(r'href="(/findings\?[^"]+)"', detail)]
    assert len(links) == 2 and all("client=Alder+%26+Co" in link for link in links)
    assert any("exact_cve=CVE-2026-1200" in link for link in links)
    assert any("adv-123" in link.lower() for link in links)
    for link in links:
        response = browser.get(link)
        assert response.status_code == 200 and "Birch" not in response.text
        assert "1 of 1" in plain(response.text)
    assert "REMOVED" in detail and "REMOVED" not in " ".join(links)
    for options in (dict(print="yes"), dict(print="yes", client=name)):
        printed = body(browser, **options)
        assert "CVE-2026-1200" in printed and "/findings?" not in printed


def test_saved_cve_alias_links_to_the_current_advisory(page):
    path, browser = page
    store = StateStore(path)
    asset = Asset("one", client="Alder", version="1", purl="pkg:pypi/example@1")
    for stamp, cve in [(THEN, "CVE-2026-1200"), (NOW, None)]:
        vuln = Vulnerability(cve, advisory_id="adv-123")
        finding = Finding(asset, vuln, Applicability.AFFECTED, "high", "test")
        scan(store, stamp, QueryResult(asset, (finding,), ()))
    # The snapshot retains a CVE alias that the latest payload no longer lists.
    links = re.findall(r'href="(/findings\?[^"]+)">([^<]+)</a>', body(browser))
    assert {name for _, name in links} == {"CVE-2026-1200", "ADV-123"}
    for url, _ in links:
        assert "1 of 1" in plain(browser.get(unescape(url)).text)


def test_print_overrides_dark_palette(page):
    _, browser = page
    css = browser.get("/static/client_progress.css").text.split("@media print {", 1)[1]
    # Chromium uses the root colour scheme for the page margins too.
    assert re.search(r":root[^{}]*\{[^}]*color-scheme: light", css)
    for token in ("--kev-bg", "--kev-text", "--border", "--warning-bg", "--warning-text"):
        assert token in css


def save_snapshot(db, run, stamp, assets, risks, previous=None):
    db.execute("INSERT INTO runs VALUES (?,?,?,'completed',?,?,0)",
               (run, stamp, stamp, len(assets), sum(len(row[3]) for row in assets.values())))
    for key, (client, version, failed, findings) in assets.items():
        db.execute("INSERT INTO scan_assets VALUES (?,?,?)", (run, key, json.dumps(
            {"asset": {"version": version}, "coverage": None})))
        db.execute("INSERT INTO scan_asset_clients VALUES (?,?,?,?)", (run, key, client, client.casefold()))
        if failed:
            db.execute("INSERT INTO source_health VALUES (?,?,?,'failed',?,'',NULL)", (run, key, failed, stamp))
        for number, affected in findings.items():
            cve = f"CVE-2026-{1000 + number}"
            advisory = f"ADV-{number}" if run != "new" or number % 2 else cve
            for name in {advisory, cve}:
                db.execute("INSERT INTO scan_findings VALUES (?,?,?,?,?)",
                           (run, key, name, advisory, "affected" if affected else "needs_review"))
            score, cisa, eu = risks[number]
            payload = {"asset": {"asset_id": key}, "applicability": "affected" if affected else "needs_review",
                       "vulnerability": {"advisory_id": advisory, "cve_id": cve, "cvss_score": score,
                                         "eu_kev": eu, "cisa_kev": cisa}}
            if not previous or previous[number] != risks[number]:
                db.execute("INSERT INTO events(run_id,occurred_at,asset_id,cve_id,event_type,fingerprint,payload_json)"
                           " VALUES (?,?,?,?,?,'test',?)", (run, stamp, key, advisory,
                                                            "changed" if previous else "new", json.dumps(payload)))
            if run == "new":
                db.execute("INSERT INTO scan_finding_details VALUES (?,?,?,?,?,?)",
                           (run, key, advisory, stamp, stamp, json.dumps(payload)))


def expected(client, old, new, past, latest):
    # Compute sets directly from the generated observations, before alias expansion.
    def counts(assets):
        owned = {a for a in assets if assets[a][0] == client}
        opened = {n for a in owned for n in assets[a][3]}
        affected = {n for a in owned for n, flag in assets[a][3].items() if flag}
        return owned, opened, affected

    before, prior, confirmed = counts(old)
    after, current, affected = counts(new)
    partial = {a for scan, owned in ((old, before), (new, after)) for a in owned if scan[a][2] == "epss"}
    groups = {"New": set(), "Still found": set(), "No longer found": set(), "Not compared": set()}
    for n in prior | current:
        uncertain = any(n in scan[a][3] for scan, owned in [(old, before), (new, after)] for a in owned & partial)
        if not before or not after or uncertain:
            label = "Not compared"
        elif n in prior & current:
            label = "Still found"
        else:
            label = "New" if n in current else "No longer found"
        groups[label].add(f"CVE-2026-{1000 + n}")

    def pair(left, right):
        return f"{left if before else '—'} → {right if after else '—'}"

    held = len(groups["Not compared"])
    def review(assets, owned):
        return sum(False in assets[a][3].values() for a in owned)

    row = (client + " No longer in the inventory" + (" Partial checks" if partial else "") + (f" {held} not compared" if held else ""), pair(len(confirmed), len(affected)),
           pair(sum(any(past[n][1:]) for n in confirmed), sum(any(latest[n][1:]) for n in affected)),
           pair(len(prior - confirmed), len(current - affected)), pair(0, 0), pair(review(old, before), review(new, after)),
           *(str(len(groups[label])) if before and after else "—" for label in ("New", "No longer found")),
           str(len(partial)))
    return row, groups, prior, current


def test_random_histories_against_rendered_page(page):
    path, browser = page
    StateStore(path).initialize()
    rng = random.Random(14237)

    def snapshot(names):
        return {f"asset-{i}": (rng.choice(names), str(rng.randint(1, 3)),
                               rng.choices(["epss", "vulncheck", None], weights=[15, 15, 70])[0],
                               {n: rng.choice([True, False]) for n in rng.sample(range(10), rng.randrange(5))})
                for i in range(15) if rng.random() < .85}

    def ratings():
        return [(rng.randint(0, 100) / 10, rng.random() < .2, rng.random() < .25) for _ in range(10)]

    with closing(sqlite3.connect(path)) as db:
        for history in range(320):
            old = snapshot(["Alder", "Birch", "Cedar", "Dismissed"])
            new = snapshot(["Alder", "Birch", "Cedar", "Joined"])
            initial, latest = ratings(), ratings()
            past = [rng.choice([a, b]) for a, b in zip(initial, ratings())]
            with db:
                for table in ("events", "scan_finding_details", "scan_findings", "source_health",
                              "scan_asset_clients", "scan_assets", "runs"):
                    db.execute(f"DELETE FROM {table}")
                save_snapshot(db, "initial", "2026-09-10", old, initial)
                save_snapshot(db, "old", THEN, old, past, initial)
                save_snapshot(db, "new", NOW, new, latest)
            text = body(browser)
            assert "<article" not in text
            printed = body(browser, print="yes")
            names = sorted({row[0] for row in (*old.values(), *new.values())})
            articles = re.findall(r"<article[^>]*>(.*?)</article>", printed, re.S)
            rows = overview(text)
            assert len(articles) == len(names) == len(rows) - 1
            assert rows[-1][0] == "All clients"
            for index, total in enumerate(rows[-1][1:], start=1):
                columns = zip(*(row[index].split(" → ") for row in rows[:-1]))
                sums = [str(sum(int(n) for n in values if n != "—")) if any(n != "—" for n in values)
                        else "—" for values in columns]
                assert total == " → ".join(sums), (history, index)
            for name, row, detail in zip(names, rows, articles):
                counts, groups, prior, current = expected(name, old, new, past, latest)
                assert row == counts, history
                assert name in detail
                for title, identifiers in groups.items():
                    section = re.search(rf"<h3>{title} · (\d+)</h3>(.*?)(?=<h3>|$)", detail, re.S)
                    actual = re.findall(r"CVE-2026-\d+", section[2]) if section else []
                    assert sorted(actual) == sorted(identifiers), (history, name, title)
                    for item in re.findall(r"<li>(.*?)</li>", section[2] if section else "", re.S):
                        n = int(re.search(r"CVE-2026-(\d+)", item)[1]) - 1000
                        values = [risk[n] for risk, found in [(past, prior), (latest, current)] if n in found]
                        held_pair = title == "Not compared" and len(values) == 2
                        prefix, divider = ("earlier ", " · latest ") if held_pair else ("", " → ")
                        assert "CVSS " + prefix + divider.join(str(v[0]) for v in values) in plain(item)
                        assert "CISA or EU KEV " + prefix + divider.join("Yes" if any(v[1:]) else "Not listed" for v in values) in plain(item)
                        if title == "No longer found":
                            assets = sorted(a for a, fields in old.items() if fields[0] == name and n in fields[3])
                            for asset in assets[:3]:
                                if asset not in new:
                                    why = "Asset removed"
                                elif new[asset][0] != name:
                                    why = "Moved to another client"
                                elif new[asset][1] != old[asset][1]:
                                    why = "Version changed"
                                else:
                                    why = "Scan no longer reports it"
                                assert f"{asset} · {old[asset][1]} · {why}" in item


def test_seconds_only_for_distinct_visible_scans_in_the_same_minute(tmp_path, monkeypatch):
    from cvebeacon import dashboard_setup

    monkeypatch.setattr(dashboard_setup, "schedule_scan_state", lambda config: "none")
    config = write_config(tmp_path)
    config.inventory.path.write_text("asset_id,vendor,product,version,client\na,Acme,Example,1,Alder\n",
                                     encoding="utf-8", newline="\n")
    browser = dashboard.create_app(config).test_client()
    store = StateStore(config.database_path)
    scan(store, THEN, result("a", "ONE", "TWO"))
    assert "23:59:49 UTC" not in browser.get("/history").text
    scan(store, THEN.replace(":49+", ":57+"), result("a", "THREE"))
    for text in (body(browser), body(browser, oldest="yes"), body(browser, oldest="yes", print="yes"),
                 browser.get("/history").text, browser.get("/").text):
        assert "23:59:49 UTC" in text and "23:59:57 UTC" in text
    assert "23:59:49 UTC" not in browser.get("/history?cve=ONE").text
    scan(store, NOW, result("a", "FOUR"))
    assert "12:15 UTC" in browser.get("/history").text
    assert "23:59 UTC" in body(browser, oldest="yes")


def test_help_distinguishes_automatic_web_products_from_manual_removals(page):
    path, browser = page
    store = StateStore(path)
    web = "web-" + "a" * 32
    scan(store, THEN, result(web, "AUTOMATIC"), result(web + "-m", "MANUAL"))
    scan(store, NOW, result("other"))
    for query in ({}, {"print": "yes"}):
        text = plain(body(browser, **query))
        assert "No longer found · 1" in text and "Not compared · 1" in text
        assert "automatically" in text and "removed by hand" in text


def test_missing_package_name_cannot_confirm_removal(page):
    path, _ = page
    store = StateStore(path)
    scan(store, THEN, result("a", "EARLIER", "STILL"))
    now = scan(store, NOW, result("a", "STILL", version="2"))
    with store.transaction() as db:
        db.execute("UPDATE scan_assets SET payload_json=json_set(payload_json,'$.asset.ecosystem','NuGet')")
        db.execute("UPDATE scan_assets SET payload_json=json_remove(payload_json,'$.asset.product') WHERE run_id=?", (now,))
    row, = client_progress(path, oldest=True)["clients"]
    assert row["gone"] == 0 and row["gaps"] == 1


def test_mixed_assets_and_list_membership_in_both_views(page):
    path, browser = page
    store = StateStore(path)
    for stamp in (THEN, NOW):
        review = risk("review-id")
        scan(store, stamp, risk("affected-id"),
             replace(review, findings=(replace(review.findings[0], applicability=Applicability.NEEDS_REVIEW),)),
             result("other", client="Birch"))
    for options in ({}, {"print": "yes"}):
        for client in (None, "Alder"):
            markup = body(browser, **options, **({"client": client} if client else {}))
            text = plain(markup)
            assert "CISA or EU KEV" in text and "Assets needing review" in text
            assert "Inconclusive assets have missing or unknown coverage, or coverage needing review" in text
            if not client:
                assert overview(markup)[0][3:6] == ("0 → 0", "0 → 0", "1 → 1")
            if client or options:
                assert "Affected advisories 1 → 1" in text
                assert "Advisories needing review 0 → 0" in text
                assert "Affected (1) · affected-id" in text
                assert "Needs review (1) · review-id" in text
                assert "Not listed → Not listed" in text


def test_comparison_end_and_removed_client(page, monkeypatch):
    path, browser = page
    scan(StateStore(path), NOW, result("a", "CVE-2026-1122"), result("b", client="Birch"))
    assert "always ends at the latest successful scan" in body(browser).split("</form>", 1)[0]
    for query in ({}, {"client": "Alder"}, {"client": "Alder", "print": "yes"}):
        assert "No longer in the inventory" in body(browser, **query)
    for counts in (None, {"alder": 1}):
        monkeypatch.setattr("cvebeacon.dashboard_inventory.current_client_counts", lambda config: counts)
        assert "No longer in the inventory" not in body(browser, client="ALDER")


@pytest.mark.parametrize("name,data", [("list.csv", b"\0" * 64), ("list.yaml", b"- asset_id: 2026-99-99\n")],
                         ids=["zeros", "impossible-date"])
def test_unreadable_inventory_does_not_block_the_report(tmp_path, name, data):
    config = write_config(tmp_path)
    source = config.config_path.read_text(encoding="utf-8").replace("missing-inventory.csv", name)
    config.config_path.write_text(source, encoding="utf-8", newline="\n")
    (tmp_path / name).write_bytes(data)
    app = dashboard.create_app(load_config(config.config_path))
    store = StateStore(config.database_path)
    for stamp in (THEN, NOW):
        scan(store, stamp, risk())
    browser = app.test_client()
    text = body(browser)
    assert "Still found · 1" in text and "No longer in the inventory" not in text
    assert "Could not check" in browser.get("/watch/clients").text


def test_last_month_link_and_validation(page, monkeypatch):
    from datetime import UTC
    from cvebeacon import dashboard_watch

    class January(datetime):
        @classmethod
        def now(cls, tz):
            assert tz == UTC
            return cls(2025, 1, 1, tzinfo=tz)

    monkeypatch.setattr(dashboard_watch, "datetime", January, raising=False)
    path, browser = page
    scan(StateStore(path), "2024-12-31", result("one"))
    assert f'href="{URL}?month=2024-12">Last month</a>' in body(browser)
    for month, name in (("0001-01", "January "), ("2024-02", "February 2024"), ("2025-01", "January 2025")):
        assert f"Nothing to compare for {name}" in plain(body(browser, month=month))
    for query in ("", "2024", "2024-1", "202412", "2024-00", "0000-01", "2024-13",
                  "2024-12-01", "2024-12%20", "2025-02", "2024-12&month=2024-12",
                  "2024-12&days=30", "2024-12&date=", "2024-12&oldest=yes"):
        assert browser.get(URL + "?month=" + query).status_code == 400


def test_current_month_shows_last_success_and_attempt_until_january(page, monkeypatch):
    class Clock(datetime):
        instant = "2024-12-30T12:00:00+00:00"

        @classmethod
        def now(cls, tz):
            return cls.fromisoformat(cls.instant).astimezone(tz)

    monkeypatch.setattr("cvebeacon.dashboard_watch.datetime", Clock)
    monkeypatch.setattr("cvebeacon.state._timestamp", lambda: Clock.instant)
    path, browser = page
    store = StateStore(path)
    views = [{}, {"print": "yes"}, {"client": "Alder"}, {"client": "Alder", "print": "yes"}]

    def december(**options):
        return body(browser, month="2024-12", **options)

    attempt = store.start_scan()
    for view in views[:2]:
        text = plain(december(**view))
        assert "This month is still in progress." in text and "Nothing to compare" in text
        assert "No scan succeeded" in text and "The latest attempt has no recorded completion." in text
    store.finish_scan(attempt, successful=False)
    assert "The latest attempt failed." in december()
    attempt = store.start_scan()
    scan(store, "2024-12-02T10:00:00+00:00", risk(score=8.5, cisa=True), result("b", client="Birch"))
    store.finish_scan(attempt, successful=True)
    text = plain(december(print="yes"))
    assert "Only one scan succeeded" in text and "2024-12-02 10:00 UTC" in text
    assert "latest attempt" not in text
    lower = replace(risk(score=5.0), discovery_inconclusive=True)
    scan(store, "2024-12-29T11:30:00+00:00", lower, result("b", client="Birch"))
    attempt = store.start_scan()
    for status in ("has no recorded completion", "failed"):
        if status == "failed":
            store.finish_scan(attempt, successful=False)
        for view in views:
            text = plain(december(**view))
            assert "This month is still in progress." in text
            assert "The last successful scan was 2024-12-29 11:30 UTC." in text
            assert f"The latest attempt {status}. Current coverage is unknown." in text
            assert "first successful scan of the month" in text
    text = plain(december(client="Alder"))
    assert "CVSS earlier 8.5 · later 8.5" in text
    assert "KEV earlier Yes · later Yes" in text
    assert "This month is still in progress" not in body(browser)
    Clock.instant = "2025-01-01T00:00:00+00:00"
    saved = [december(**view) for view in views]
    assert all("in progress" not in text and "latest attempt" not in text for text in saved)
    attempt = store.start_scan()
    scan(store, Clock.instant, risk(score=1.0))
    store.finish_scan(attempt, successful=True)
    Clock.instant = "2025-01-02T12:00:00+00:00"
    scan(store, Clock.instant, risk(), failed=True)
    january = plain(body(browser, month="2025-01"))
    assert "Earlier scan 2024-12-29 11:30 UTC" in january
    assert "The last successful scan was 2025-01-01 00:00 UTC." in january
    assert "The latest attempt failed." in january
    assert saved == [december(**view) for view in views]


def test_month_needs_two_scans_and_uses_first_success_in_leap_february(page):
    path, browser = page
    store = StateStore(path)
    scan(store, "2024-01-31T23:59:59+00:00", result("one", "FAILED"), failed=True)
    for stamp, name in (("2024-02-01T00:00:00+00:00", "FIRST"), ("2024-02-29T23:59:59+00:00", "LAST")):
        for options in ({}, {"print": "yes"}):
            text = plain(body(browser, month="2024-02", **options))
            assert "Nothing to compare for February 2024" in text
            assert "→" not in text and "Affected advisories" not in text and "FIRST" not in text
        scan(store, stamp, result("one", name))
    scan(store, "2024-03-01T00:00:00+00:00", result("one", "MARCH"))
    for options in ({}, {"print": "yes"}):
        markup = body(browser, month="2024-02", **options)
        text = plain(markup)
        assert "first successful scan of the month" in text
        assert "FIRST" in text and "LAST" in text and "MARCH" not in text and "FAILED" not in text
        assert "2024-02-29 23:59 UTC" in text and "<table" not in markup
    assert "Nothing to compare" in body(browser, month="2024-04")
    assert browser.get(URL + "?month=2024-04&client=Missing").status_code == 404


def test_month_uses_later_scan_for_incomplete_checks_and_unconfirmed_results(page):
    path, browser = page
    store = StateStore(path)
    web = "web-" + "a" * 32
    scan(store, "2024-10-31", result(web, "WEB"), package(result("pkg", "PACKAGE")),
         result("empty", "PREVIOUS"), risk(score=8.5))
    empty = replace(health(result("empty"), nvd="ok"), coverage=Applicability.NEEDS_REVIEW)
    scan(store, "2024-11-15", package(result("pkg")), empty, risk(score=5.0))
    scan(store, "2024-11-30", health(result("other", "FAILED"), nvd="failed"))
    scan(store, "2024-11-30", result("other", "INCOMPLETE"), failed=True)
    with store.transaction() as db:
        db.execute("INSERT INTO source_health SELECT run_id,'one','epss','failed',completed_at,'',NULL "
                   "FROM runs WHERE completed_at='2024-11-15'")
    for options in ({}, {"print": "yes"}):
        text = plain(body(browser, month="2024-11", **options))
        assert "latest" not in text.lower() and "FAILED" not in text and "INCOMPLETE" not in text
        assert "Later scan — epss failed" in text and "CVSS earlier 8.5 · later 5.0" in text
        assert "No results for this asset in the later scan" in text
        assert "This web product was not in the later scan" in text
        assert "The later package search did not return this advisory" in text


def test_finished_month_keeps_both_snapshots_after_later_changes(page, monkeypatch):
    path, browser = page
    store = StateStore(path)
    scan(store, "2024-11-30T23:59:59+00:00", risk(score=4.2), result("gone", "REMOVED"),
         result("move", "MOVED"), result("old", "OLD", client="Birch"))
    scan(store, "2024-12-01T00:00:00+00:00", result("one", "INTERMEDIATE"))
    scan(store, "2024-12-29", result("one", "INCOMPLETE"), failed=True)
    end = scan(store, "2024-12-31T23:59:59+00:00", risk(score=8.7, cisa=True, vc=True),
               result("move", "MOVED", client="Cedar"), result("new", "NEW-ASSET"),
               health(shodan("optional"), shodan_cvedb="ok"))
    options = dict(month="2024-12")
    views = [{}, {"client": "Alder"}, {"print": "yes"}, {"client": "Alder", "print": "yes"}]
    saved = [body(browser, **options, **view) for view in views]
    assert "2 clients in only one scan" in saved[0]
    assert "Moved to another client" in saved[1] and "Asset removed" in saved[1]
    assert "optional" not in saved[1] and "/findings?" not in saved[1]
    assert "CVSS 4.2 → 8.7" in plain(saved[1]) and "KEV Not listed → Yes" in plain(saved[1])
    assert "NEW-ASSET" in saved[1] and "Birch" not in saved[3] and "Cedar" not in saved[3]
    for text in saved:
        assert "Earlier → Later" in text and "No longer in the inventory" not in text
        assert "INTERMEDIATE" not in text and "INCOMPLETE" not in text
        assert "VulnCheck" not in text
    for text, count in zip(saved[2:], (4, 1), strict=True):
        headers = re.findall(r'<header class="progress-running">(.*?)</header>', text, re.S)
        assert len(headers) == count
        for header in headers:
            assert "December 2024 (UTC)" in header
            assert "2024-11-30 23:59 UTC" in header and "2024-12-31 23:59 UTC" in header
    scan(store, "2025-01-01T00:00:00+00:00", risk(score=1.5, eu=True, client="Cedar"),
         result("move", "CHANGED"), result("later", "JANUARY"))
    merged = risk(score=9.9)
    item = replace(merged.findings[0], vulnerability=Vulnerability("CVE-2025-4321", aliases=("CVE-2026-1200",)))
    scan(store, "2025-01-02", package(replace(merged, findings=(item,))))
    scan(store, "2025-01-03", result("one", "FAILED"), failed=True)
    store.start_scan()
    with store.transaction() as db:
        assert not db.execute("SELECT 1 FROM scan_finding_details WHERE run_id=?", (end,)).fetchone()
    assert saved == [body(browser, **options, **view) for view in views]
    monkeypatch.setattr("cvebeacon.config.AppConfig.cvedb_active", lambda self: True)
    monkeypatch.setattr("cvebeacon.config.AppConfig.vulncheck_active", lambda self: True)
    text = plain(body(browser, **options, client="Alder"))
    assert "optional" in text and "VulnCheck KEV not recorded → Yes" in text
    assert "Saved history cannot confirm VulnCheck listings" in text


def test_month_paging_client_links_and_missing_end_history(page):
    path, browser = page
    store = StateStore(path)
    scan(store, "2024-12-31T23:59:59+00:00", risk())
    scan(store, "2025-01-01T00:00:00+00:00", risk(score=7.8, eu=True),
         *(result(f"asset-{i}", client=f"Name-{i:02}") for i in range(50)))
    with store.transaction() as db:
        db.execute("DELETE FROM events WHERE asset_id='one'")
    scan(store, "2025-02-01", risk(score=9.8))
    query = dict(month="2025-01")
    first, second = (body(browser, **query, page=i) for i in (1, 2))
    assert len(overview(first)) == 51 and overview(second)[0][0].startswith("Name-49")
    assert overview(first)[-1] == overview(second)[-1]
    detail = body(browser, **query, client="Alder")
    assert "CVSS not recorded → not recorded" in plain(detail) and "9.8" not in detail
    for view in (first, second, detail, body(browser, **query, client="Alder", print="yes")):
        links = re.findall(r'href="(/watch/clients/progress[^"]*)"', unescape(view))
        assert any("month=2025-01" in link for link in links)
        assert all("month=2025-01" in link for link in links if "page=" in link or "print=" in link or "client=Name" in link)
