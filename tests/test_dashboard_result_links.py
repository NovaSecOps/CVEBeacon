"""Dashboard totals, filters and stored observations stay in the same scope."""

from datetime import timedelta
from html import unescape
import re

import pytest

from cvebeacon import dashboard_inventory, dashboard_setup
from cvebeacon.managed_inventory import client_key
from cvebeacon.models import Applicability as A, Asset, Finding, QueryResult, Vulnerability, utc_now
from cvebeacon.state import StateStore
from test_dashboard_inventory import add, csrf, deployment, path_for, submit, upload  # noqa: F401
from test_dashboard_home_metrics import home_kpis, make_home
from test_dashboard_page_performance import _asset_ids, _finding_cves, _link_for, _mixed_findings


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
    assert warning in client.get("/").text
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


def test_home_totals_exclude_historical_rows_before_filtering(results):
    path, _, client = results
    change(path, "a1,Acme,Widget,1", "a1,Acme,Widget,2")
    change(path, "b1,Beta,Server,2,ClientB", "new,Beta,Server,2,ClientB")
    links = re.findall(r'href="([^"]+)"', unescape(home_kpis(client.get("/").text)))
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


def test_directory_names_repeated_links(results):
    _, _, client = results
    page = client.get("/watch/clients").text
    for label in ("ClientA · Affected · 2", "ClientA · Needs review · 1",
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
