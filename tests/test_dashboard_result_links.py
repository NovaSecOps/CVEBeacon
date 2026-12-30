"""Dashboard totals, filters and stored observations stay in the same scope."""

from dataclasses import replace
from datetime import timedelta
from html import unescape
from io import BytesIO
import json
import re

from openpyxl import load_workbook
import pytest

from cvebeacon import cli, dashboard, dashboard_inventory, dashboard_setup, tech_report
from cvebeacon.engine import QueryEngine
from cvebeacon.managed_inventory import client_key
from cvebeacon.models import Applicability as A, Asset, Evidence, Finding, HealthStatus, QueryResult, SourceHealth, Vulnerability, utc_now
from cvebeacon.notifications import alert_items
from cvebeacon.reconcile import merge_vulnerabilities
from cvebeacon.reporting import write_json, write_xlsx
from cvebeacon.sources.euvd import EUVDSource
from cvebeacon.sources.nvd import NVDResult, NVDSource
from cvebeacon.state import StateStore
from cvebeacon.stix import build_bundle, read_latest_successful_scan
from cvebeacon.watch.users import BOOTSTRAP
from test_dashboard import post, result
from test_dashboard_inventory import add, csrf, deployment, path_for, submit, upload  # noqa: F401
from test_dashboard_home_metrics import home_kpis, make_home
from test_dashboard_page_performance import _asset_ids, _finding_cves, _link_for, _mixed_findings, _summary_values
from test_dashboard_watch import PASSWORD, login, record


@pytest.fixture(autouse=True)
def offline(monkeypatch):
    for module in (dashboard_inventory, dashboard_setup):
        monkeypatch.setattr(module, "schedule_scan_state", lambda config: "none")


@pytest.fixture
def results(tmp_path):
    config, app, client = _mixed_findings(tmp_path)
    try:
        yield config.inventory.path, StateStore(config.database_path), client
    finally:
        app.extensions["dashboard_jobs"].shutdown()


def change(path, old, new):
    text = path.read_text(encoding="utf-8")
    assert old in text
    path.write_text(text.replace(old, new), encoding="utf-8", newline="\n")


DETAIL = f"/watch/clients/{client_key('ClientA')}?name=ClientA"


def test_reassigned_findings_follow_current_client_and_keep_evidence(results):
    path, _, client = results
    change(path, "a1,Acme,Widget,1,ClientA", "a1,Acme,Widget,1,New owner")
    page = client.get("/findings?asset=a1").text
    assert '<span class="group-title">New owner</span>' in page
    assert page.count("Scanned for ClientA") == 2
    assert not _finding_cves(client.get("/findings?current=yes&asset=a1").text)
    assert len(_finding_cves(client.get("/findings?q=New+owner").text)) == 2
    change(path, "Widget,1,New owner", "Widget,2,New owner")
    page = client.get("/findings?asset=a1").text
    assert '<span class="group-title">ClientA</span>' in page
    assert "Historical observation" in page


def test_exact_client_assets_and_links_after_move(results):
    path, _, client = results
    change(path, "a2,Acme,Widget,1,ClientA", "a2,Acme,Widget,1,ClientA East")
    change(path, "b1,Beta", "b1,ClientA")
    page = client.get("/assets?client=clienta&q=Widget").text
    assert _asset_ids(page) == ["a1"]
    assert 'class="filter-chip" href="/assets?q=Widget"' in page
    for url in ("/watch/clients", DETAIL):
        page = client.get(url).text
        assert 'href="/assets?client=ClientA"' in page
        assert "1 current asset" in page
        assert "2 assets" in page


@pytest.mark.parametrize("state,warning", [
    ("old", "Stale scan data"), ("failed", "latest scan or delivery failed"),
    ("running", "may be running or interrupted"), ("incomplete", "coverage was incomplete"),
])
def test_clients_label_saved_counts_and_warn_like_home(results, state, warning):
    _, store, client = results
    if state == "old":
        with store.transaction() as db:
            db.execute("UPDATE runs SET completed_at=?", ((utc_now() - timedelta(days=4)).isoformat(),))
    elif state == "incomplete":
        store.record_scan([], inventory_incomplete=True)
    else:
        attempt = store.start_scan()
        if state == "failed":
            store.finish_scan(attempt, successful=False)
    assert ("No scan result was saved." if state == "failed" else warning) in client.get("/").text
    for url in ("/watch/clients", DETAIL):
        page = client.get(url).text
        assert warning in page and "At last successful scan" in page
        assert "Currently affected" not in page


def test_removed_client_keeps_scan_but_no_live_link(results):
    path, _, client = results
    client.get("/watch/clients")
    change(path, "ClientA", "ClientC")
    for url in ("/watch/clients", DETAIL):
        page = client.get(url).text
        assert "No longer in the inventory" in page
        assert "/assets?client=ClientA" not in page and "/assets?q=ClientA" not in page
        assert "CVE-2026-0001" in page


def test_recent_changes_keep_new_run_ahead_of_older_high_risk_rows(results):
    _, store, client = results
    asset = Asset("a1", "Acme", "Widget", "1", client="ClientA")

    def record(numbers):
        rows = tuple(Finding(asset, Vulnerability(f"CVE-2026-{i:04d}", cvss_score=score),
                             A.AFFECTED, "high", "Match") for i, score in numbers)
        store.record_scan([QueryResult(asset, rows, ())])

    record([(i, 9.8) for i in range(100, 125)])
    record([(999, 8.1), (998, 3.0)])
    page = client.get("/").text
    assert re.findall(r"CVE-2026-\d+", page.split("Recent changes", 1)[1])[:2] == [
        "CVE-2026-0999", "CVE-2026-0998"]
    assert 'href="/history">Recent changes</a>' in page


def observation(name, cve, client="Studio"):
    asset = Asset(name, "Acme", "Example", "1", client=client)
    return QueryResult(asset, (Finding(asset, Vulnerability(cve), A.AFFECTED, "high", "Match"),), ())


@pytest.mark.parametrize("limit", [22, 2000])
def test_home_groups_before_display_limit_and_links_only_sampled_changes(results, monkeypatch, limit):
    monkeypatch.setattr("cvebeacon.state.RECENT_ROW_LIMIT", limit)
    path, store, client = results
    with path.open("a", encoding="utf-8", newline="\n") as inventory:
        for i in range(24):
            inventory.write(f"item-{i},Acme,Example,1,Studio {i}\n")
    cve = "CVE-2026-7777"
    _, ids = store.record_scan([observation("older", "CVE-2026-8888"),
                                *(observation(f"item-{i}", cve, client=f"Studio {i}") for i in range(24))],
                               channels=("mail",))

    recent = client.get("/").text.split("Recent changes", 1)[1].split("</section>", 1)[0]
    shown = min(limit, 24)
    assert f"{shown} shown" in recent and ("CVE-2026-8888" in recent) == (limit > 24)
    assert len(store.dashboard_snapshot()["deliveries"]) == 20
    link = re.search(r'href="(/findings\?[^"]+)"[^>]*>Current findings', recent)
    assert link and "current=yes" in link[1] and _finding_cves(client.get(unescape(link[1])).text) == [cve] * 24
    details = recent.split("<details", 1)[1].split("</details>", 1)[0]
    assert [int(i) for i in re.findall(r'href="/event/(\d+)"', details)] == ids[-shown:][::-1]
    assert "Studio 23" in details and ("Studio 0" in details) == (shown == 24)


def test_home_only_joins_clear_changes_of_one_kind_and_scan(results):
    _, store, client = results

    cve = "CVE-2026-7777"
    store.record_scan([observation("first", cve)])
    _, ids = store.record_scan([observation(f"item-{i}", cve if i != 2 else "CVE-2026-8888")
                                for i in range(10)])
    with store.transaction() as db:
        db.executemany("UPDATE events SET event_type='changed' WHERE event_id=?", [(i,) for i in ids[5:7]])
        db.execute("UPDATE events SET payload_json=json_set(payload_json, '$.vulnerability.aliases', "
                   "json_array('CVE-2026-9999')) WHERE event_id=?", (ids[8],))
    recent = client.get("/").text.split("Recent changes", 1)[1].split("</section>", 1)[0]
    groups = re.findall(r"<details.*?</details>", recent, re.S)
    assert [[int(i) for i in re.findall(r'href="/event/(\d+)"', group)] for group in groups] == [
        [ids[i] for i in (9, 7, 4, 3, 1, 0)], ids[6:4:-1]]
    assert "New finding" in groups[0] and "Finding changed" in groups[1]
    for i in ids:
        assert recent.count(f'href="/event/{i}"') == 1


def test_home_groups_changes_of_the_same_risk(results):
    """A scan stores its changes asset by asset, so equal scores alternate."""
    _, store, client = results
    rows = []
    for i in range(30):
        asset = Asset(f"box-{i}", "Acme", "Example", "1", client=f"Studio {i}")
        rows.append(QueryResult(asset, tuple(
            Finding(asset, Vulnerability(cve, cvss_score=score), kind, "high", "Match")
            for cve, score, kind in (("CVE-2026-7001", 9.8, A.AFFECTED), ("CVE-2026-7002", 9.8, A.AFFECTED),
                                     ("CVE-2026-7003", 9.9, A.AFFECTED), ("CVE-2026-7004", 5, A.NEEDS_REVIEW),
                                     ("CVE-2026-7005", 5, A.NEEDS_REVIEW))), ()))
    _, ids = store.record_scan(rows)
    recent = client.get("/").text.split("Recent changes", 1)[1].split("</section>", 1)[0]
    groups = re.findall(r"<details.*?</details>", recent, re.S)
    assert [re.search(r"CVE-[0-9-]+", group)[0][-1] for group in groups] == ["3", "2", "1", "5", "4"]
    assert all("30 shown" in group for group in groups)
    assert sorted(int(i) for i in re.findall(r'href="/event/(\d+)"', "".join(groups))) == sorted(ids)


def test_home_totals_exclude_historical_rows_before_filtering(results):
    path, _, client = results
    change(path, "a1,Acme,Widget,1", "a1,Acme,Widget,2")
    change(path, "b1,Beta,Server,2,ClientB", "new,Beta,Server,2,ClientB")
    links = re.findall(r'href="([^"]+)"><span class="stat-value"', unescape(home_kpis(client.get("/").text)))
    for url, cve in zip(links[:2], ["CVE-2026-0004", "CVE-2026-0006"], strict=True):
        page = client.get(url).text
        assert _finding_cves(page) == [cve]
        assert "Current inventory only" in page
        assert 'class="filter-chip" href="/findings?applicability=' in page
    assert _asset_ids(client.get(links[2]).text) == ["a1", "new"]
    assert len(_finding_cves(client.get("/findings").text)) == 6


def test_watch_links_match_a_single_channel_and_state(tmp_path):
    _, app, client = make_home(tmp_path, watch_enabled=True)
    store = app.extensions["dashboard_watch"]["store"]
    store.initialize()
    with store.transaction() as db:
        for i, state in enumerate(["failed", "sent", "pending", "ambiguous", "failed"], 1):
            db.execute("INSERT INTO watch_event(id,rule,cve_id,kind,reasons_json,occurrence,initial,created_at) "
                       "VALUES(?, 'all', ?, 'match', '[]', ?, 0, ?)",
                       (i, f"CVE-2026-{i:04d}", str(i), utc_now().isoformat()))
            db.execute("INSERT INTO watch_delivery(event_id,channel,status,attempts,updated_at) VALUES(?,?,?,?,?)",
                       (i, "mail", state, 99 if i == 5 else 1, utc_now().isoformat()))
        db.execute("INSERT INTO watch_delivery(event_id,channel,status,attempts,updated_at) "
                   "VALUES(2,'other','failed',1,?)", (utc_now().isoformat(),))
    home = client.get("/").text
    for i, state in enumerate(["Failed", "Sent", "Waiting", "Unsure", "Gave up"], 1):
        page = client.get(_link_for(home, f"mail · {state}: 1")).text
        assert re.findall(r'data-label="CVE"><a [^>]+>([^<]+)', page) == [f"CVE-2026-{i:04d}"]
        assert "Channel: mail" in page and f"Delivery: {state}" in page
    assert "state=attention" in home_kpis(home)
    assert client.get("/watch/events?state=attention").text.count('data-label="CVE"') == 5
    assert client.get("/watch/events?pending=yes").text.count('data-label="CVE"') == 1
    assert client.get("/watch/events?state=invalid").status_code == 400
    app.extensions["dashboard_jobs"].shutdown()


def test_scan_failures_outside_sample_are_not_linked(results):
    _, store, client = results
    asset = Asset("a1", "Acme", "Widget", "1")
    rows = tuple(Finding(asset, Vulnerability(f"CVE-2026-{i:04d}"), A.AFFECTED, "high", "Match")
                 for i in range(100, 121))
    _, ids = store.record_scan([QueryResult(asset, rows, ())], channels=("mail",))
    store.mark_delivery("mail", ids, accepted=False)
    page = client.get("/").text
    assert "mail · Failed: 21" in page and 'href="#recent-deliveries"' not in page


def test_clients_expand_all_and_print_lists(results):
    _, _, client = results
    page = client.get("/watch/clients").text
    assert "Show all findings" in page
    expanded = client.get(_link_for(page, "Show all findings")).text
    assert expanded.count("<details open><summary>Show findings") == 2
    assert 'class="client-print">CVE-2026-0001' in page
    assert 'class="client-print">CVE-2026-0002' in page


def test_findings_and_coverage_search_the_same_client(results):
    path, _, client = results
    change(path, "a2,Acme,Widget,1", "a2,Acme,Widget,2")
    page = client.get("/findings?q=ClientA").text
    assert len(_finding_cves(page)) == 4
    assert _asset_ids(client.get("/findings?view=coverage&q=ClientA").text) == ["a2"]
    assert 'href="/findings?client=ClientA"' in client.get(DETAIL).text
    assert len(_finding_cves(client.get("/findings?client=ClientA").text)) == 4


def test_history_and_missing_watch_record_open_exact_finding(results):
    _, store, client = results
    asset = Asset("a10", "Acme", "Widget", "1", client="ClientA")
    rows = tuple(Finding(asset, Vulnerability(cve), A.AFFECTED, "high", "Match")
                 for cve in ("CVE-2026-0001", "CVE-2026-00010"))
    store.record_scan([QueryResult(asset, rows, ())])
    page = client.get("/event/1").text.split("Historical observation", 1)[1]
    result = client.get(_link_for(page, "Findings")).text
    assert _finding_cves(result) == ["CVE-2026-0001"]
    missing = client.get("/watch/cve/CVE-2026-0001?client=ClientA").text
    link = _link_for(missing, "View stored findings")
    assert "client=ClientA" in link
    assert _finding_cves(client.get(link).text) == ["CVE-2026-0001"] * 2


@pytest.mark.parametrize("damage", ["missing", "malformed"])
def test_unreadable_inventory_never_claims_empty_coverage(results, damage):
    path, _, client = results
    if damage == "missing":
        path.unlink()
    else:
        path.write_text("bad\n", encoding="utf-8", newline="\n")
    page = client.get("/inventory").text
    assert "Could not read" in page and "No inventory yet" not in page
    for url, false_text in [("/assets", "0 assets"), ("/findings", "No coverage warnings"),
                            ("/findings?view=coverage", "0 coverage records"),
                            ("/watch/clients", "No longer in the inventory"), (DETAIL, "No inventory yet")]:
        page = client.get(url).text
        assert "Could not check" in page and false_text not in page


def test_one_unreadable_finding_keeps_other_assets_visible(results):
    _, store, client = results
    with store.transaction() as db:
        db.execute("UPDATE current_findings SET payload_json='{' WHERE cve_id='CVE-2026-0001'")
    for query, count in (("", 5), ("?asset=b1", 1)):
        response = client.get("/findings" + query)
        assert response.status_code == 200 and len(_finding_cves(response.text)) == count
        assert "Totals are incomplete" in response.text
    assert "Could not check" in client.get("/").text


def test_list_checks_only_summary_then_skips_damaged_page_details(results):
    _, store, client = results
    with store.transaction() as db:
        db.execute("UPDATE current_findings SET payload_json=json_set(payload_json,'$.evidence',42) "
                   "WHERE cve_id='CVE-2026-0001'")
    data = store.dashboard_snapshot(summarize_findings=True)
    assert not data["findings_incomplete"] and len(data["findings"]) == 6
    assert "evidence" not in data["findings"][0]["finding"]
    assert "Totals are incomplete" not in client.get("/").text
    assert "Totals are incomplete" not in client.get("/findings?asset=b1").text
    for url in ("/findings?asset=a1", "/asset?asset_id=a1"):
        page = client.get(url)
        assert page.status_code == 200 and "Totals are incomplete" in page.text
        assert _finding_cves(page.text) == ["CVE-2026-0002"]
    baseline = store.latest_findings()
    assert len(baseline) == 6
    assert baseline[0]["applicability"] == "needs_review" and "stored finding" in baseline[0]["reason"]
    assert baseline[1]["vulnerability"]["cve_id"] == "CVE-2026-0002"


@pytest.mark.parametrize("damage", ["null", "42", "[1]", "missing"])
def test_damaged_fields_do_not_block_readable_results(results, monkeypatch, damage):
    _, store, client = results
    fields = [
        "asset", "vulnerability", "applicability", "reason", "confidence", "conflicts",
        "evidence", "evidence[0].source", "evidence[0].details", "evidence[0].statement",
        "evidence[0].role", "evidence[0].retrieved_at",
        *(f"asset.{key}" for key in Asset.__dataclass_fields__),
        "vulnerability.aliases", "vulnerability.source_ids", "vulnerability.rejected",
    ]
    if damage != "missing":
        fields.append("evidence[0]")
    if damage in ("42", "[1]"):
        fields.extend(("vulnerability.cve_id", "vulnerability.advisory_id"))
    # Keep the six original findings. Each additional row has just one damaged field.
    with store.transaction() as db:
        original = db.execute("SELECT payload_json FROM current_findings WHERE cve_id='CVE-2026-0001'").fetchone()[0]
        for i, field in enumerate(fields):
            identifier = f"CVE-2026-{1000 + i}"
            payload = original.replace("CVE-2026-0001", identifier)
            path = "$." + field
            if damage == "missing":
                value = db.execute("SELECT json_remove(?, ?)", (payload, path)).fetchone()[0]
            else:
                value = db.execute("SELECT json_set(?, ?, json(?))", (payload, path, damage)).fetchone()[0]
            db.execute("INSERT INTO current_findings SELECT asset_id,?,first_seen,last_seen,fingerprint,? "
                       "FROM current_findings WHERE cve_id='CVE-2026-0001'", (identifier, value))
    client.application.extensions["dashboard_watch"]["store"].upsert_nvd([record()], catalogs=("nvd",))
    for url, expected in (("/findings", range(1, 7)), ("/findings?asset=b1", [5]),
                          ("/findings?q=Acme&cvss=7", [1, 4]), ("/asset?asset_id=a1", [1, 2])):
        page = client.get(url)
        assert page.status_code == 200 and "Totals are incomplete" in page.text, url
        assert _finding_cves(page.text) == [f"CVE-2026-{i:04d}" for i in expected], url
    home = client.get("/").text
    assert "Totals are incomplete" in home and "Could not check" in home_kpis(home)
    for url in ("/watch/clients", DETAIL, "/watch/cve/CVE-2026-0001"):
        page = client.get(url)
        assert page.status_code == 200 and "CVE-2026-0001" in page.text and "ClientA" in page.text
    assert _asset_ids(client.get("/assets").text) == ["a1", "a2", "b1", "nc"]
    # Reports run a fresh query and must remain independent of damaged stored rows.
    monkeypatch.setattr(cli, "_run_query", lambda config, assets: [result()])
    assert post(client, "/reports", format="json").json[0]["findings"][0]["vulnerability"]["cve_id"] == "CVE-2026-1234"
    book = load_workbook(BytesIO(post(client, "/reports", format="xlsx").data))
    assert book["Findings"]["E2"].value == "CVE-2026-1234"
    book.close()


@pytest.mark.parametrize("damage", ["null", "42", "[1]", "missing"])
def test_descriptive_fields_keep_the_finding_and_become_unknown(results, damage):
    _, store, client = results
    fields = ("cvss_score", "cvss_version", "cvss_vector", "summary", "published", "modified",
              "epss_date", "epss_score", "epss_percentile", "references", "fixed_versions",
              "cisa_kev", "eu_kev", "vulncheck_kev", "shodan_cvedb_kev")
    with store.transaction() as db:
        for field in fields:
            path = "$.vulnerability." + field
            if damage == "missing":
                db.execute("UPDATE current_findings SET payload_json=json_remove(payload_json,?) "
                           "WHERE cve_id='CVE-2026-0001'", (path,))
            else:
                db.execute("UPDATE current_findings SET payload_json=json_set(payload_json,?,json(?)) "
                           "WHERE cve_id='CVE-2026-0001'", (path, damage))
    data = store.dashboard_snapshot()
    assert not data["findings_incomplete"] and len(data["findings"]) == 6
    vuln = data["findings"][0]["finding"]["vulnerability"]
    for field in fields:
        if field in ("references", "fixed_versions"):
            assert not vuln.get(field)
        else:
            assert vuln.get(field) is None
    for url in ("/findings", "/findings?severity=unknown&cisa=unknown&eu=unknown", "/asset?asset_id=a1"):
        page = client.get(url)
        assert page.status_code == 200 and "Totals are incomplete" not in page.text
        assert "CVE-2026-0001" in _finding_cves(page.text)
        assert "CISA: Unknown<br>EU: Unknown" in page.text
    for query in ("cvss=0", "severity=critical", "cisa=no", "cisa=yes", "eu=no"):
        assert "CVE-2026-0001" not in _finding_cves(client.get("/findings?" + query).text)
    home = client.get("/").text
    assert _summary_values(home_kpis(home))["Affected findings"] == "2"
    assert "Totals are incomplete" not in home


def _odd_result():
    asset = Asset("a1", "Acme", "Widget", "1", client="ClientA")
    values = [
        {"cvss_score": -1}, {"cvss_score": 10.1}, {"cvss_score": True}, {"cvss_score": "9"},
        {"cvss_version": 31}, {"cvss_vector": 123}, {"summary": 123}, {"published": 123},
        {"modified": 123}, {"references": ("https://example.test/one", 123)}, {"fixed_versions": (123,)},
        {"epss_score": -1}, {"epss_percentile": 2}, {"epss_date": 123},
        {"cisa_kev": 1}, {"eu_kev": "false"}, {"vulncheck_kev": [1]}, {"shodan_cvedb_kev": 1},
        {"vulncheck_date_added": 123}, {"vulncheck_reported_exploits": -1},
        {"vulncheck_exploit_references": True}, {"vulncheck_ransomware": 1}, {"shodan_cvedb_ransomware": 1},
    ]
    evidence = (Evidence("nvd", "cve_enrichment", "Details"),)
    rows = tuple(Finding(asset, Vulnerability(f"CVE-2026-{i}", **value), A.AFFECTED, "high", "Match", evidence)
                 for i, value in enumerate(values, 2000))
    return QueryResult(asset, rows, ())


def test_odd_metadata_preserves_raw_scan_comparisons_and_pages(results, monkeypatch):
    _, store, client = results
    observation = _odd_result()
    _, ids = store.record_scan([observation], channels=("mail",))
    assert len(ids) == len(observation.findings)

    def saved():
        with store.reading() as db:
            return [tuple(row) for row in db.execute(
                "SELECT payload_json,fingerprint FROM current_findings ORDER BY asset_id,cve_id")]

    before = saved()
    stored = {row["vulnerability"]["cve_id"]: row for row in store.latest_findings()}
    for finding in observation.findings:
        assert stored[finding.vulnerability.cve_id] == json.loads(json.dumps(finding.to_dict()))
    for _ in range(2):
        assert len(store.latest_findings()) == 6 + len(ids)
        assert store.record_scan([observation], channels=("mail",))[1] == []
        assert saved() == before
    assert len(store.pending_events("mail")) == len(ids)
    page = client.get("/findings?severity=unknown&asset=a1").text
    assert len(_finding_cves(page)) == len(ids) and "Totals are incomplete" not in page
    # Only a1 was included in the latest scan.
    assert _summary_values(home_kpis(client.get("/").text))["Affected findings"] == str(1 + len(ids))
    assert _finding_cves(client.get("/findings?cvss=0&asset=a1").text) == ["CVE-2026-0001", "CVE-2026-0002"]
    summaries = store.dashboard_snapshot(asset_id="a1", summarize_findings=True)["findings"]
    assert len(summaries) == 2 + len(ids)
    assert max(r["finding"]["vulnerability"]["cvss_score"] or 0 for r in summaries) == 9.5
    for index in (0, 1, 4, 5):
        event = client.get(f"/event/{ids[index]}")
        assert event.status_code == 200 and "Unknown · CVSS version unknown · No vector" in event.text
    monkeypatch.setattr(cli, "_run_query", lambda config, assets: [observation])
    query = post(client, "/query", vendor="Acme", product="Widget", version="1")
    assert query.text.count("Unknown · CVSS version unknown · No vector") == len(ids)
    assert saved() == before
    # A real change to the same raw field must still produce a material event.
    first = observation.findings[0]
    changed = replace(first, vulnerability=replace(first.vulnerability, cvss_score=0))
    assert len(store.record_scan([replace(observation, findings=(changed,))])[1]) == 1


@pytest.mark.parametrize("kind", ["json", "xlsx"])
def test_odd_metadata_is_unknown_in_reports(tmp_path, kind):
    observation = _odd_result()
    path = tmp_path / ("report." + kind)
    if kind == "json":
        write_json([observation], path, vulncheck=True, cvedb=True)
        rows = json.loads(path.read_text(encoding="utf-8"))[0]["findings"]
        assert len(rows) == len(observation.findings)
        for row in rows:
            vuln = row["vulnerability"]
            assert all(value is None for key, value in vuln.items() if key not in {
                "cve_id", "advisory_id", "references", "aliases", "source_ids", "fixed_versions", "rejected"})
            assert not vuln["fixed_versions"]
        assert rows[9]["vulnerability"]["references"] == ["https://example.test/one"]
    else:
        write_xlsx([observation], path, vulncheck=True, cvedb=True)
        book = load_workbook(path)
        rows = list(book["Findings"].values)[1:]
        assert len(rows) == len(observation.findings)
        assert all(all(value is None for value in row[8:22] + row[23:26]) for row in rows)
        assert [row[7] for row in book["Evidence"].values if row[2] == "record"] == ["https://example.test/one"]
        book.close()


@pytest.mark.parametrize("view", ["alerts", "assets"])
def test_odd_score_and_flags_do_not_raise_alert_priority_or_asset_maximum(results, view):
    _, store, _ = results
    asset = Asset("extra", "Acme", "Widget", "1")
    rows = tuple(Finding(asset, Vulnerability(f"CVE-2026-{i}", cvss_score=score, cisa_kev=kev),
                         A.AFFECTED, "high", "Match")
                 for i, (score, kev) in enumerate(((12, 1), (0, False)), 3000))
    store.record_scan([QueryResult(asset, rows, ())], channels=("mail",))
    if view == "assets":
        rows = store.dashboard_snapshot(asset_id="extra", summarize_findings=True)["findings"]
        assert [row["finding"]["vulnerability"]["cvss_score"] for row in rows] == [None, 0]
    else:
        alerts = alert_items(store.pending_events("mail"))
        assert [item.cvss_score for item in alerts] == [0, None]
        assert not alerts[1].cisa_kev


def test_source_metadata_can_be_merged_with_a_known_identifier():
    known = Vulnerability("CVE-2026-4001")
    claim = replace(known, cvss_score=-1, cvss_version=31, cvss_vector=42, summary=42, modified=42)
    for score in (-1, None):
        merged = merge_vulnerabilities([known, replace(claim, cvss_score=score)])
        assert merged == replace(known, summary=42, modified=42)


def test_invalid_high_score_cannot_displace_a_valid_claim():
    valid = Vulnerability("CVE-2026-4001", cvss_score=7.5, cvss_version="3.1")
    invalid = replace(valid, cvss_score=12, cvss_version="4.0")
    assert merge_vulnerabilities([invalid, valid]) == merge_vulnerabilities([valid, invalid]) == valid


@pytest.mark.parametrize("fields", [
    {"cvss_score": -1}, {"cvss_version": "3.1"}, {"cvss_version": ""},
    {"cvss_score": -1, "cvss_version": "", "cvss_vector": "CVSS:3.1"},
])
def test_unscored_claim_does_not_change_an_existing_alert(tmp_path, fields):
    store = StateStore(tmp_path / "state.db")
    asset = Asset("a", "Acme", "Widget", "1")
    previous = Vulnerability("CVE-2026-4001", summary="Synthetic record")
    finding = Finding(asset, previous, A.NEEDS_REVIEW, "limited", "Review")
    store.record_scan([QueryResult(asset, (finding,), ())])
    claim = replace(previous, **fields)
    for claims in ([claim, Vulnerability(previous.cve_id)], [claim]):
        current = replace(finding, vulnerability=merge_vulnerabilities(claims))
        assert store.record_scan([QueryResult(asset, (current,), ())], channels=("mail",))[1] == []
        assert not store.pending_events("mail")


@pytest.mark.parametrize("old", [{"cvss_score": -1}, {"cvss_version": "3.1"}, {"cvss_version": ""}])
@pytest.mark.parametrize("change", ["score", "applicability"])
def test_stored_unscored_claim_matches_an_empty_score_only(tmp_path, old, change):
    store = StateStore(tmp_path / "state.db")
    asset = Asset("a", "Acme", "Widget", "1")
    vuln = Vulnerability("CVE-2026-4001")
    finding = Finding(asset, vuln, A.NEEDS_REVIEW, "limited", "Review")
    prior = replace(finding, vulnerability=replace(vuln, **old))
    store.record_scan([QueryResult(asset, (prior,), ())])
    for _ in range(2):
        assert store.record_scan([QueryResult(asset, (finding,), ())], channels=("mail",))[1] == []
    assert not store.pending_events("mail")
    changed = (replace(finding, vulnerability=replace(vuln, cvss_score=0)) if change == "score"
               else replace(finding, applicability=A.AFFECTED))
    assert len(store.record_scan([QueryResult(asset, (changed,), ())], channels=("mail",))[1]) == 1
    assert len(store.pending_events("mail")) == 1


@pytest.mark.parametrize("source", ["euvd", "nvd"])
def test_source_references_keep_only_text_links(source):
    identifier = "CVE-2026-4001"
    url = "https://example.test/one"
    if source == "euvd":
        vuln, _ = EUVDSource.parse_item({"aliases": identifier, "references": [url, 42]})
    else:
        vuln, _ = NVDSource.parse_cve({"id": identifier, "references": [{"url": url}, {"url": 42}, 42]})
    assert vuln.references == (url,)


def test_technology_finding_does_not_count_non_boolean_catalog_values():
    vuln = Vulnerability("CVE-2026-4001", cisa_kev=1, eu_kev="false", vulncheck_kev=[1])
    finding = Finding(Asset("a"), vuln, A.AFFECTED, "high", "Match")
    row = tech_report._finding({"vulnerability": json.dumps(finding.to_dict()["vulnerability"]),
                               "applicability": "affected", "first_seen": None, "last_seen": None,
                               "cve_id": vuln.cve_id}, vulncheck=True)
    assert row["cisa_kev"] is row["eu_kev"] is row["vulncheck_kev"] is None


def test_source_scores_are_sorted_and_displayed_without_changing_repeat_scans(tmp_path, monkeypatch):
    config, app, client = make_home(tmp_path)
    config = replace(config, sources=replace(config.sources, euvd_enabled=True, nvd_enabled=True))
    store = StateStore(config.database_path)
    asset = Asset("a", "Acme", "Widget", "1")
    euvd = EUVDSource.parse_item({"aliases": "CVE-2026-4001", "baseScore": -1, "dateUpdated": 123, "references": [42],
                                  "baseScoreVersion": "3.1", "baseScoreVector": [123], "description": 123})
    nvd = NVDSource.parse_cve({"id": "CVE-2026-4002", "lastModified": 123, "published": 123, "references": [{"url": 42}],
                               "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 12, "vectorString": 123}}]}})
    zero = EUVDSource.parse_item({"aliases": "CVE-2026-4003", "baseScore": 0})
    try:
        with QueryEngine(config) as engine:
            monkeypatch.setattr(engine, "_resolve_cpe", lambda target: ("cpe:2.3:a:acme:widget:1:*:*:*:*:*:*:*", "Exact"))
            monkeypatch.setattr(engine.euvd, "search", lambda *args: [euvd, zero])
            monkeypatch.setattr(engine.nvd, "vulnerabilities", lambda **kwargs: NVDResult((nvd,)))
            for expected in (3, 0, 0):
                scan = engine.scan([asset], known_findings=store.latest_findings())
                assert len(store.record_scan(scan)[1]) == expected
                assert [f.vulnerability.cvss_score for f in scan[0].findings] == [0, None, None]
                _, first, second = scan[0].findings
                assert first.evidence[0].details["cvss"]["baseScore"] == -1
                assert second.evidence[0].details["metrics"]["cvssMetricV31"][0]["cvssData"]["baseScore"] == 12
        assert _finding_cves(client.get("/findings?severity=unknown").text) == ["CVE-2026-4001", "CVE-2026-4002"]
        assert _finding_cves(client.get("/findings?cvss=0").text) == ["CVE-2026-4003"]
        rows = store.dashboard_snapshot(asset_id="a", summarize_findings=True)["findings"]
        assert [row["finding"]["vulnerability"]["cvss_score"] for row in rows] == [None, None, 0]
        exported = json.loads(write_json(scan, tmp_path / "out.json").read_text(encoding="utf-8"))[0]["findings"]
        assert [f["vulnerability"]["cvss_score"] for f in exported] == [0, None, None]
        assert all(f["vulnerability"]["cvss_vector"] is None for f in exported)
        assert all(not f["vulnerability"]["references"] for f in exported)
        assert all(f["evidence"][0]["source_timestamp"] is None for f in exported)
        book = load_workbook(write_xlsx(scan, tmp_path / "out.xlsx"))
        assert [cell.value for cell in book["Findings"]["I"][1:]] == [0, None, None]
        assert all(cell.value is None for cell in book["Evidence"]["F"][1:])
        book.close()
    finally:
        app.extensions["dashboard_jobs"].shutdown()


def test_non_text_source_summary_is_omitted_from_stix(results):
    _, store, _ = results
    asset = Asset("a1", "Acme", "Widget", "1")
    finding = Finding(asset, Vulnerability("CVE-2026-5000", summary=42), A.AFFECTED, "high", "Match")
    store.record_scan([QueryResult(asset, (finding,), ())])
    bundle = build_bundle(read_latest_successful_scan(store.path).findings)
    entry, = [item for item in bundle["objects"] if item["type"] == "vulnerability"]
    assert entry["name"] == "CVE-2026-5000" and "description" not in entry


def test_null_version_does_not_break_unrelated_search(results):
    _, store, client = results
    with store.transaction() as db:
        db.execute("UPDATE current_findings SET payload_json=json_set(payload_json,'$.asset.version',NULL) "
                   "WHERE cve_id='CVE-2026-0001'")
    page = client.get("/findings?asset=b1")
    assert page.status_code == 200 and _finding_cves(page.text) == ["CVE-2026-0005"]
    assert "Totals are incomplete" in page.text
    assert "CVE-2026-0001" not in _finding_cves(client.get("/findings").text)


def test_unreadable_match_does_not_establish_a_zero(results):
    _, store, client = results
    with store.transaction() as db:
        db.execute("UPDATE current_findings SET payload_json='{' WHERE cve_id='CVE-2026-0001'")
    page = client.get("/findings?exact_cve=CVE-2026-0001").text
    assert "Totals are incomplete" in page and "0 matching findings" not in page
    assert "No findings match" not in page and "0" not in _summary_values(page).values()


def test_damaged_prior_finding_waits_for_complete_scan_without_blocking_others(results):
    _, store, _ = results
    with store.transaction() as db:
        db.execute("UPDATE current_findings SET payload_json='{' WHERE cve_id='CVE-2026-0001'")
    asset = Asset("a1", "Acme", "Widget", "1", client="ClientA")
    rows = tuple(Finding(asset, Vulnerability(cve), A.AFFECTED, "high", "Match")
                 for cve in ("CVE-2026-9999", "CVE-2026-0001"))
    failure = SourceHealth("nvd", HealthStatus.FAILED, utc_now(), "offline")
    assert len(store.record_scan([QueryResult(asset, rows, (failure,))])[1]) == 1
    with store.reading() as db:
        assert db.execute("SELECT payload_json FROM current_findings WHERE cve_id='CVE-2026-0001'").fetchone()[0] == "{"
        assert db.execute("SELECT COUNT(*) FROM current_findings").fetchone()[0] == 7
    assert len(store.record_scan([QueryResult(asset, rows, ())], channels=("mail",))[1]) == 1
    event, = store.pending_events("mail")
    assert event["cve_id"] == "CVE-2026-0001" and event["event_type"] == "changed"
    assert not store.dashboard_snapshot()["findings_incomplete"]


def test_missing_optional_scores_and_catalog_checks_stay_unknown(results):
    _, store, client = results
    with store.transaction() as db:
        db.execute("""UPDATE current_findings SET payload_json=json_remove(payload_json,
                   '$.vulnerability.cvss_score','$.vulnerability.epss_score','$.vulnerability.epss_percentile',
                   '$.vulnerability.cisa_kev','$.vulnerability.eu_kev') WHERE cve_id='CVE-2026-0001'""")
    for url in ("/findings", "/findings?severity=unknown&cisa=unknown", "/asset?asset_id=a1"):
        page = client.get(url)
        assert page.status_code == 200 and "Totals are incomplete" not in page.text
        assert "CVE-2026-0001" in _finding_cves(page.text)
        assert "CISA: Unknown<br>EU: Unknown" in page.text
        assert "Unknown · Percentile unknown" in page.text
    assert "CVE-2026-0001" not in _finding_cves(client.get("/findings?cvss=0").text)


@pytest.mark.parametrize("asset,expected", [("a1", ["CVE-2026-0002"]), ("b1", [])])
def test_asset_page_isolates_truncated_rows(results, asset, expected):
    _, store, client = results
    with store.transaction() as db:
        db.execute("UPDATE current_findings SET payload_json='{' WHERE cve_id IN ('CVE-2026-0001','CVE-2026-0005')")
    page = client.get("/asset?asset_id=" + asset)
    assert page.status_code == 200 and "Totals are incomplete" in page.text
    assert _finding_cves(page.text) == expected
    assert "No findings recorded" not in page.text
    assert "Totals are incomplete" not in client.get("/asset?asset_id=a2").text


@pytest.mark.parametrize("operation", ["scan", "run"])
def test_offline_inventory_job_finishes_with_coverage_warnings(results, operation):
    _, store, client = results
    app = client.application
    app.extensions["dashboard_users"].add("admin", password=PASSWORD, is_admin=True, authorization=BOOTSTRAP)
    login(client)
    response = client.post("/operations/run", data={"csrf": csrf(client, "/account"), "operation": operation})
    assert response.status_code == 303
    job = app.extensions["dashboard_jobs"].wait(int(response.location.rsplit("/", 1)[1]))
    assert (job.status, job.exit_code) == ("succeeded", 4)
    assert store.dashboard_snapshot()["attempt"]["status"] == "completed"
    detail = client.get(response.location).text
    assert "Coverage is incomplete" in detail and "assets without a conclusive result" in detail


@pytest.mark.parametrize("payload", ["'{'", "json_set(payload_json,'$.asset.version',NULL)"])
def test_dashboard_scan_reports_unreadable_findings_and_records_the_run(results, payload):
    _, store, client = results
    with store.transaction() as db:
        db.execute(f"UPDATE current_findings SET payload_json={payload} WHERE cve_id='CVE-2026-0001'")

    def saved():
        with store.reading() as db:
            return {row["cve_id"]: tuple(row) for row in db.execute("SELECT * FROM current_findings WHERE asset_id='a1'")}

    before = saved()
    app = client.application
    app.extensions["dashboard_users"].add("admin", password=PASSWORD, is_admin=True, authorization=BOOTSTRAP)
    login(client)
    response = client.post("/operations/run", data={"csrf": csrf(client, "/account"), "operation": "scan"})
    assert response.status_code == 303
    job = app.extensions["dashboard_jobs"].wait(int(response.location.rsplit("/", 1)[1]))
    after = saved()
    assert after["CVE-2026-0001"] == before["CVE-2026-0001"]
    assert after["CVE-2026-0002"] != before["CVE-2026-0002"]
    assert job.status == "failed" and job.exit_code == 4
    assert "stored finding" in job.message.lower()
    page = client.get(response.location).text.lower()
    assert "stored finding" in page and "traceback" not in page
    assert "cancelled" not in page and "refused" not in page
    with store.reading() as db:
        assert db.execute("SELECT COUNT(*) FROM runs").fetchone()[0] == 2
        assert db.execute("SELECT status FROM runs ORDER BY rowid DESC LIMIT 1").fetchone()[0] == "failed"
        assert db.execute("SELECT status FROM scan_attempts").fetchone()[0] == "failed"


def test_home_does_not_cache_a_result_across_inventory_change(results, monkeypatch):
    path, _, client = results
    original = dashboard.load_inventory
    calls = 0

    def replace_after_read(*args, **kwargs):
        nonlocal calls
        assets = original(*args, **kwargs)
        calls += 1
        if calls == 1:
            change(path, "a1,Acme,Widget,1", "a1,Acme,Widget,22")
        return assets

    monkeypatch.setattr(dashboard, "load_inventory", replace_after_read)
    assert _summary_values(home_kpis(client.get("/").text))["Affected findings"] == "2"
    for _ in range(2):
        cards = _summary_values(home_kpis(client.get("/").text))
        assert cards["Affected findings"] == "1" and cards["Assets with unknown coverage"] == "1"
    assert calls == 2


def test_missing_watch_record_offers_exact_cve_across_clients_after_move(results):
    path, _, client = results
    change(path, "ClientA", "New owner")
    missing = client.get(_link_for(client.get(DETAIL).text, "CVE-2026-0001"))
    assert missing.status_code == 404
    assert not _finding_cves(client.get(_link_for(missing.text, "View stored findings")).text)
    url = _link_for(missing.text, "View stored findings for all clients")
    assert url == "/findings?exact_cve=CVE-2026-0001"
    page = client.get(url).text
    assert _finding_cves(page) == ["CVE-2026-0001"]
    assert "New owner" in page and "Scanned for ClientA" in page


def test_queued_filter_uses_selected_channel_and_otherwise_whole_event(tmp_path):
    _, app, client = make_home(tmp_path, watch_enabled=True)
    store = app.extensions["dashboard_watch"]["store"]
    try:
        store.initialize()
        with store.transaction() as db:
            now = utc_now().isoformat()
            db.execute("INSERT INTO watch_event(id,rule,cve_id,kind,reasons_json,occurrence,initial,created_at) "
                       "VALUES(1,'all','CVE-2026-0001','match','[]','1',0,?)", (now,))
            db.execute("INSERT INTO watch_delivery(event_id,channel,status,attempts,updated_at) "
                       "VALUES(1,'post','sent',1,?),(1,'extra','pending',0,?)", (now, now))
        for scope, queued in (("channel=post", False), ("channel=post&state=sent", False),
                              ("channel=extra", True), ("state=sent", True), ("", True)):
            for pending, show in (("yes", queued), ("no", not queued)):
                page = client.get(f"/watch/events?pending={pending}&{scope}")
                assert page.status_code == 200
                assert ('data-label="CVE"' in page.text) is show, (scope, pending)
    finally:
        app.extensions["dashboard_jobs"].shutdown()


def test_coverage_clear_all_removes_every_filter(results):
    _, store, client = results
    store.record_scan([QueryResult(Asset("a1", "Acme", "Widget", "1", client="ClientA"), (), (), A.NEEDS_REVIEW)])
    page = client.get("/findings?view=coverage&applicability=coverage_unknown&client=ClientA").text
    assert _asset_ids(page) == ["a2"]
    clear = _link_for(page, "Clear all")
    assert clear == "/findings?view=coverage"
    assert _asset_ids(client.get(clear).text) == ["a1", "a2", "b1", "nc"]


def test_directory_names_repeated_links(results):
    _, _, client = results
    page = client.get("/watch/clients").text
    for label in ("ClientA · Affected advisories · 2", "ClientA · Advisories needing review · 1",
                  "View alerts for ClientA", "Web assets for ClientA"):
        assert f'aria-label="{label}"' in page


def test_client_watch_miss_matches_case_insensitive_alias(results):
    _, store, client = results
    asset = Asset("a1", "Acme", "Widget", "1", client="ClientA")
    advisory = Vulnerability(advisory_id="GHSA-AAAA-BBBB-CCCC", aliases=("cve-2026-0999",))
    store.record_scan([QueryResult(asset, (Finding(asset, advisory, A.AFFECTED, "high", "Match"),), ())])
    clients = client.get("/watch/clients").text
    missing = client.get(_link_for(clients, "CVE-2026-0999")).text
    target = _link_for(missing, "View stored findings")
    assert "client=ClientA" in target
    assert "GHSA-AAAA-BBBB-CCCC" in client.get(target).text


def test_asset_client_chip_persists_through_pagination(tmp_path):
    from test_dashboard_page_performance import _make_client

    _, app, client = _make_client(tmp_path, [f"a{i},Acme,Widget,1,North" for i in range(101)]
                                  + ["east,Acme,Widget,1,North East"])
    try:
        page = client.get("/assets?client=North&q=Widget").text
        url = _link_for(page, "Next")
        assert "client=North" in url and "q=Widget" in url
        assert _asset_ids(client.get(url).text) == ["a100"]
    finally:
        app.extensions["dashboard_jobs"].shutdown()


def test_managed_client_asset_link_before_first_scan(deployment):
    _, _, _, client = deployment
    detail = add(client, "North")
    assert submit(client, detail, upload(client, detail)).status_code == 303
    for url in ("/watch/clients", detail):
        assert 'href="/assets?client=North"' in client.get(url).text
    assert _asset_ids(client.get("/assets?client=North").text) == ["private-asset"]


def test_archived_only_client_keeps_last_scan_without_asset_link(deployment):
    config, _, _, client = deployment
    detail = add(client, "North")
    assert submit(client, detail, upload(client, detail)).status_code == 303
    asset = Asset("private-asset", "Example", "Widget", "1", client="North")
    item = Finding(asset, Vulnerability("CVE-2026-0001"), A.AFFECTED, "high", "Match")
    StateStore(config.database_path).record_scan([QueryResult(asset, (item,), ())])
    response = client.post(path_for(detail, "delete"), data={
        "csrf": csrf(client, detail), "confirm_name": "North",
    })
    assert response.status_code == 303
    for url in (response.location, detail):
        page = client.get(url).text
        assert "No longer in the inventory" in page and "CVE-2026-0001" in page
        assert "/assets?client=North" not in page and "/assets?q=North" not in page
    missing = client.get(_link_for(page, "CVE-2026-0001")).text
    saved = client.get(_link_for(missing, "View stored findings")).text
    assert _finding_cves(saved) == ["CVE-2026-0001"] and "Historical observation" in saved


def test_scan_only_cve_counts_retained_aliases_and_distinct_clients(results):
    _, store, client = results
    cve = "CVE-2026-0999"
    for asset_id, owner in (("a1", "ClientA"), ("a2", "ClientA"), ("b1", "ClientB"), ("nc", "")):
        asset = Asset(asset_id, "Acme", "Widget", "1", client=owner)
        vuln = Vulnerability(advisory_id="GHSA-AAAA-BBBB-CCCC", aliases=(cve.lower(),))
        store.record_scan([QueryResult(asset, (Finding(asset, vuln, A.AFFECTED, "high", "Match"),), ())])
    for url in (f"/watch/cves?header=1&q={cve}", f"/watch/cves?q={cve}", f"/watch/cve/{cve}"):
        text = client.get(url).text
        assert text.index("4 stored findings") < text.index(f"No Watch record for {cve}")
        assert "2 clients" in text and "1 unassigned" in text
        assert "0 CVEs" not in text and "Not in our database" not in text
        link = _link_for(text, "View stored findings")
        assert link == f"/findings?exact_cve={cve}"
        assert "of 4 matching findings" in client.get(link).text


def test_client_counts_do_not_mix_scans_during_a_refresh(results, monkeypatch):
    _, store, client = results
    original = dashboard_inventory.client_results

    def replace_scan(*args, **kwargs):
        prior = original(*args, **kwargs)
        store.record_scan([QueryResult(Asset("a1", "Acme", "Widget", "1", client="ClientA"), (), ())])
        return prior

    with monkeypatch.context() as patch:
        patch.setattr(dashboard_inventory, "client_results", replace_scan)
        page = client.get(DETAIL)
        assert page.status_code == 200 and "Last successful scan · 0 findings" not in page.text
        assert "Scan results changed" in page.text
        reload_url = _link_for(page.text, "Reload client")
    assert "Last successful scan · 0 findings" in client.get(reload_url).text


def test_client_finding_links_count_rows_in_each_scope(results):
    _, store, client = results
    assets = [Asset(key, "Acme", "Widget", "1", client="ClientA") for key in ("a1", "a2")]
    store.record_scan([QueryResult(a, (Finding(a, Vulnerability("CVE-2026-0100"),
                                              A.AFFECTED, "high", "Match"),), ()) for a in assets])
    text = client.get(DETAIL).text
    first = _link_for(text, "Last successful scan · 2 findings")
    wider = _link_for(text, "Include older findings · 6 findings")
    assert unescape(text).index(first) < unescape(text).index(wider)
    run = store.dashboard_snapshot()["successful"]["run_id"]
    assert first == f"/findings?scan_client=ClientA&scan_run={run}" and wider == "/findings?client=ClientA"
    assert "of 2 matching findings" in client.get(first).text
    assert "of 6 matching findings" in client.get(wider).text
    store.record_scan([QueryResult(assets[0], (), ())])
    assert client.get(first).status_code == 410
