"""Counts describe both their unit and the observation behind each finding."""

from dataclasses import replace
from datetime import datetime, timedelta, timezone
from html import unescape
import re
from urllib.parse import parse_qs, urlsplit

import pytest

from cvebeacon import dashboard, dashboard_inventory, dashboard_setup
from cvebeacon.managed_inventory import client_key
from cvebeacon.models import Applicability as A, Asset, Finding, HealthStatus, QueryResult, SourceHealth, Vulnerability
from cvebeacon.optional_sources import CVEDB_ONLY_REASON
from cvebeacon.private_storage import private_directory
from cvebeacon.state import StateStore
from test_dashboard import dashboard_config, setup  # noqa: F401
from test_dashboard_accounts import accounts, login  # noqa: F401
from test_dashboard_decisions import dismiss, ready, scan_clock  # noqa: F401
from test_dashboard_findings_fix2 import link_for
from test_dashboard_page_performance import _finding_cves, _summary_values

DETAIL = f"/watch/clients/{client_key('Example')}?name=Example"


@pytest.fixture(autouse=True)
def offline(monkeypatch):
    for module in (dashboard_inventory, dashboard_setup):
        monkeypatch.setattr(module, "schedule_scan_state", lambda config: "none")


def scan_row(name, *checks, client="Example"):
    asset = Asset(name, "Acme", "Widget", "1", client=client)
    return QueryResult(asset, tuple(
        Finding(asset, Vulnerability(f"CVE-2026-{number:04d}", cisa_kev=False, eu_kev=False,
                                     shodan_cvedb_kev=False), status, "high",
                CVEDB_ONLY_REASON if number == 9 else "Recorded assessment")
        for number, status in checks
    ), ())


def inventory(config, names):
    config.inventory.path.write_text(
        "asset_id,vendor,product,version,client\n" +
        "".join(f"{name},Acme,Widget,1,Example\n" for name in names),
        encoding="utf-8", newline="\n",
    )


def review_link(page, count):
    link = re.search(fr'aria-label="Example · Assets needing review · {count}" href="([^"]+)"', page)
    assert link
    return unescape(link[1])


@pytest.mark.parametrize("enabled", [False, True])
def test_large_list_pages_match_full_findings(accounts, scan_clock, enabled, monkeypatch):
    from cvebeacon import state
    from cvebeacon.client_archive import delete_client
    from cvebeacon.client_progress import client_progress
    from cvebeacon.clients import client_page
    from cvebeacon.watch.store import WatchStore
    from test_client_archive import write_client
    from test_dashboard_watch import _insert_legacy_reports

    config, users, app, client = accounts
    store = state.StateStore(config.database_path)
    login(client, "admin")
    scan_clock.instant = datetime(2030, 3, 10, 12, tzinfo=timezone.utc)
    key, _ = write_client(config, "Former")
    delete_client(config, key, "Former", users=users, actor="admin")
    watch = WatchStore(config.watch.database)
    watch.initialize()
    _insert_legacy_reports(watch, "CVE-2026-1234", 1)
    inventory(config, "abc")
    results = [
        scan_row("a", (1234, A.NEEDS_REVIEW)),
        scan_row("b", (1234, A.NEEDS_REVIEW), (9, A.NEEDS_REVIEW)),
        scan_row("c", (2, A.AFFECTED)),
        scan_row("old", (1234, A.NEEDS_REVIEW), client="Former"),
        scan_row("other", (1234, A.NEEDS_REVIEW), client=""),
        scan_row("bad", (3, A.AFFECTED), client=""),
    ]
    for _ in range(2):
        scan_clock.instant += timedelta(hours=1)
        store.record_scan([replace(row, findings=tuple(
            replace(f, vulnerability=replace(f.vulnerability, vulncheck_kev=False)) for f in row.findings
        )) for row in results])
    dismiss(client)
    assert "Finding dismissed." in client.get("/findings").text
    monkeypatch.setattr(type(config), "cvedb_active", lambda self: enabled)
    monkeypatch.setattr(type(config), "vulncheck_active", lambda self: enabled)
    with store.transaction() as db:
        db.execute("UPDATE current_findings SET payload_json='{' WHERE asset_id='bad'")

    urls = ("/", "/findings", "/findings?client=Example", "/findings?q=CVE-2026-1234",
            "/findings?work=dismissed", DETAIL, "/watch/clients")

    def pages():
        responses = [client.get(url) for url in urls]
        assert all(r.status_code == 200 for r in responses)
        return [r.text.split('<main id="content"', 1)[1].split("</main>")[0] for r in responses]

    expected = pages()
    assert "Totals are incomplete" in expected[1]
    assert len(_finding_cves(expected[2])) == 3 + enabled
    assert "Former" in expected[3] and "No client" in expected[3]
    assert "Dismissed by admin" in expected[4]
    assert "Example" in expected[6] and "Former" in expected[6]
    _, clients, total = client_page(store.path, include_cvedb_only=enabled)
    assert total == 2
    assert [(c.name, c.assets, c.affected, c.needs_review, c.review_assets) for c in clients] == [
        ("Example", 3, 1, 1 + enabled, 2), ("Former", 1, 0, 1, 1)]
    with monkeypatch.context() as patch:
        original = state.StateStore.dashboard_snapshot

        def full(self, **kwargs):
            kwargs["summarize_findings"] = False
            return original(self, **kwargs)

        patch.setattr(state.StateStore, "dashboard_snapshot", full)
        app.extensions.pop("dashboard_home_metrics_cache", None)
        for actual, reference in zip(pages(), expected):
            assert actual.splitlines() == reference.splitlines()

    def totals(printable):
        report = client_progress(store.path, oldest=True, cvedb=enabled, vulncheck=enabled, printable=printable)
        return report["totals"], [{k: v for k, v in row.items() if k != "sections"} for row in report["clients"]]

    assert totals(False) == totals(True)
    # Damage repaired in the same scan must invalidate cached results too.
    with store.transaction() as db:
        db.execute("DELETE FROM current_findings WHERE asset_id='bad'")
    assert "Totals are incomplete" not in client.get("/findings").text
    app.extensions["dashboard_jobs"].shutdown()


def test_repeated_advisory_is_validated_once_per_list_and_progress_skips_unused_scores(setup, scan_clock, monkeypatch):
    from cvebeacon import client_progress, state

    config, store, client = setup
    scan_clock.instant = datetime(2030, 3, 10, 12, tzinfo=timezone.utc)
    rows = [scan_row(name, (1, A.NEEDS_REVIEW), client=name.upper()) for name in "abc"]
    for _ in range(2):
        store.record_scan(rows)
    checked = []
    validate = state._valid_summary

    def counted(finding, *args, **kwargs):
        if "evidence" not in finding:
            checked.append(finding)
        return validate(finding, *args, **kwargs)

    monkeypatch.setattr(state, "_valid_summary", counted)
    for query in ("", "?q=cve-2026", "?client=B"):
        assert client.get("/findings" + query).status_code == 200
    assert len(checked) == 1
    monkeypatch.setattr(client_progress.Finding, "observe", lambda *args: pytest.fail("unused score"))
    assert len(client_progress.client_progress(config.database_path, oldest=True)["clients"]) == 3


def test_new_scan_replaces_shared_summaries_after_the_clock_is_set_back(tmp_path, scan_clock, monkeypatch):
    # The files of a scan can be complete on disk just before readers see it.
    # A page opened in between keeps the same file times as the next page.
    monkeypatch.setattr("cvebeacon.dashboard_home._path_fingerprint", lambda path: ("same",))
    config = dashboard_config(tmp_path)
    store = StateStore(config.database_path)
    client = dashboard.create_app(config).test_client()
    for checks in [((1, A.AFFECTED),), ((1, A.AFFECTED), (2, A.AFFECTED))]:
        store.record_scan([scan_row("a", *checks)])
        assert len(_finding_cves(client.get("/findings").text)) == len(checks)
        scan_clock.instant -= timedelta(hours=1)


@pytest.mark.parametrize("enabled", [False, True])
def test_review_assets_before_grouping_visibility_and_limit(setup, monkeypatch, enabled):
    config, store, _ = setup
    inventory(config, "abc")
    store.record_scan([
        scan_row("a", (1, A.AFFECTED), (2, A.AFFECTED)),
        scan_row("b", (1, A.NEEDS_REVIEW), (2, A.NEEDS_REVIEW), client="example"),
        scan_row("c", (9, A.NEEDS_REVIEW)),
        scan_row("d", (3, A.NEEDS_REVIEW), client="Example East"),
    ])
    monkeypatch.setattr("cvebeacon.clients.MAX_CLIENT_FINDINGS", 1)
    app = dashboard.create_app(replace(config, sources=replace(config.sources, shodan_cvedb_enabled=enabled)))
    try:
        client = app.test_client()
        for url in ("/watch/clients", DETAIL):
            page = client.get(url).text
            assert "Affected advisories" in page and "Advisories needing review" in page
            assert "None in this scan" not in page
            linked = client.get(review_link(page, 1 + enabled)).text
            assert _finding_cves(linked) == ["CVE-2026-0001", "CVE-2026-0002"] + ["CVE-2026-0009"] * enabled
            assert f"{2 + enabled} matching findings in {1 + enabled} asset" in linked
        assert '#needs-review">' + str(int(enabled)) + '</a>' in page
    finally:
        app.extensions["dashboard_jobs"].shutdown()


def test_client_link_keeps_successful_scan_after_move_and_partial_replacement(setup, scan_clock):
    config, store, client = setup
    inventory(config, "ab")
    store.record_scan([scan_row("a", (1, A.NEEDS_REVIEW)), scan_row("b", (2, A.NEEDS_REVIEW))])
    scan_clock.instant += timedelta(hours=1)
    store.record_scan([scan_row("a", (1, A.AFFECTED), (3, A.NEEDS_REVIEW), client="New owner")],
                      inventory_incomplete=True)
    inventory(config, "c")
    page = client.get(review_link(client.get(DETAIL).text, 2)).text
    assert "Last successful scan" in page and "coverage was incomplete" in page
    assert _finding_cves(page) == ["CVE-2026-0001", "CVE-2026-0002"]
    assert "2 matching findings in 2 assets" in page
    assert "Confirmed in latest scan</span>" not in page


@pytest.mark.parametrize("role", ["reader", "admin"])
def test_client_counts_include_dismissals_but_open_work_hides_them(ready, role):
    config, store, _, admin = ready
    inventory(config, "ab")
    store.record_scan([scan_row("a", (1234, A.NEEDS_REVIEW)), scan_row("b", (1234, A.AFFECTED))])
    dismiss(admin)
    client = admin.application.test_client()
    login(client, role)
    url = review_link(client.get("/watch/clients").text, 1)
    assert url == review_link(client.get(DETAIL).text, 1)
    for work in ("", "open", "dismissed"):
        page = client.get(url + "&work=" + work).text
        assert _summary_values(page)["Findings needing review"] == "1"
        assert ("Dismissed by admin" in page) == (work != "open")
        assert len(_finding_cves(page)) == int(work != "open")
        assert "Private" not in page


def test_home_includes_retained_but_observation_filter_checks_run_even_on_tied_clock(setup, scan_clock):
    config, store, client = setup
    inventory(config, "ab")
    store.record_scan([scan_row("a", (1, A.AFFECTED), (2, A.AFFECTED))])
    store.record_scan([scan_row("a", (2, A.AFFECTED)), scan_row("b", (3, A.NEEDS_REVIEW))])
    scan_clock.instant += timedelta(days=3)
    home = client.get("/").text
    assert _summary_values(home)["Affected findings"] == "2"
    assert _summary_values(home)["Findings needing review"] == "1"
    assert _finding_cves(client.get(link_for(home, "1 retained")).text) == ["CVE-2026-0001"]
    assert _finding_cves(client.get(link_for(home, "1 latest")).text) == ["CVE-2026-0002"]
    url = unescape(re.search(r'href="([^"]*applicability=affected[^"]*)"', home)[1])
    page = client.get(url).text
    assert 'name="observation"' in page and "2 matching findings" in page
    assert page.count("Retained observation</span>") == page.count("Confirmed in latest scan</span>") == 1
    assert "Stale scan data" in page
    for value, number in (("latest", 2), ("retained", 1)):
        filtered = client.get(url + "&observation=" + value).text
        assert _finding_cves(filtered) == [f"CVE-2026-{number:04d}"]
        assert f'value="{value}" selected' in filtered and f"observation={value}" in filtered
    assert client.get("/findings?observation=other").status_code == 400
    assert client.get("/findings?observation=latest&observation=retained").status_code == 400


def test_home_split_counts_incomplete_checks_and_failed_attempts(setup, scan_clock):
    config, store, client = setup
    inventory(config, "ab")
    store.record_scan([scan_row("a", (1, A.NEEDS_REVIEW)),
                       replace(scan_row("b", (2, A.NEEDS_REVIEW)), coverage=A.NEEDS_REVIEW)])
    home = client.get("/").text
    assert _finding_cves(client.get(link_for(home, "1 incomplete")).text) == ["CVE-2026-0002"]
    store.finish_scan(store.start_scan(), successful=False)
    home = client.get("/").text
    assert "1 latest" not in home
    assert len(_finding_cves(client.get(link_for(home, "2 incomplete")).text)) == 2


def test_home_does_not_count_an_unreadable_scan_as_zero_findings(setup):
    config, store, client = setup
    inventory(config, "a")
    store.record_scan([scan_row("a", (1, A.AFFECTED))])
    with store.transaction() as db:
        db.execute("UPDATE current_findings SET payload_json='{'")
    assert "Scan data could not be checked" in client.get("/").text


def test_direct_coverage_link_ignores_finding_only_filters(setup):
    config, _, client = setup
    inventory(config, "ab")
    filters = dict(applicability="affected", exact_cve="CVE-2026-1234", advisory="test", asset="a")
    page = client.get("/findings", query_string=dict(view="coverage", **filters)).text
    assert "1 coverage record" in page and "Applies to:" not in page
    assert parse_qs(urlsplit(link_for(page, "Back to findings")).query) == {k: [v] for k, v in filters.items()}


def test_exact_links_accept_a_long_inventory_identifier(setup):
    config, store, client = setup
    identifier = "a" * 257
    inventory(config, [identifier])
    store.record_scan([scan_row(identifier, (1234, A.AFFECTED))])
    response = client.get("/findings", query_string={"exact_asset": identifier})
    assert response.status_code == 200 and _finding_cves(response.text) == ["CVE-2026-1234"]
    assert client.get("/asset", query_string={"asset_id": identifier}).status_code == 200


def test_coverage_uses_asset_filters_and_returns_to_original_findings(ready):
    config, store, _, client = ready
    inventory(config, ["a", *(f"b{i}" for i in range(101))])
    query = dict(work="open", current="yes", client="Example", observation="latest",
                 cisa="no", applicability="affected", page="1")
    findings = client.get("/findings", query_string=query).text
    assert _finding_cves(findings) == ["CVE-2026-1234"]
    coverage = client.get(link_for(findings, "Review 101 assets with unknown coverage")).text
    for page in [coverage, client.get(link_for(coverage, "Next")).text]:
        assert "Coverage is by asset" in page and "Client: Example" in page
        assert "Coverage: Unknown" in page
        for label in ("Confirmed in latest scan", "Open work", "CISA KEV: Not listed", "Applies to: Affected"):
            assert label not in page
        back = link_for(page, "Back to findings")
        assert parse_qs(urlsplit(back).query) == {k: [v] for k, v in query.items()}
        assert _finding_cves(client.get(back).text) == ["CVE-2026-1234"]


def test_coverage_names_and_clears_the_no_client_scope(setup):
    config, store, client = setup
    store.record_scan([scan_row("a", client="")])
    config.inventory.path.write_text(
        "asset_id,vendor,product,version,client\na,Acme,Widget,1,\nb,Acme,Mail,1,North\nc,Acme,Files,1,\n",
        encoding="utf-8",
    )
    findings = client.get("/findings?successful=unassigned").text
    page = client.get(link_for(findings, "Review 1 asset with unknown coverage")).text
    assert "1 coverage record" in page and "North" not in page
    chip = re.search(r'href="([^"]+)">Client: No client ', page)
    assert chip
    cleared = client.get(unescape(chip[1])).text
    assert "2 coverage records" in cleared and "North" in cleared and "Coverage: Unknown" in cleared


def test_incomplete_and_retained_explain_and_link_to_each_other(setup):
    config, store, client = setup
    inventory(config, "a")
    store.record_scan([scan_row("a", (1, A.AFFECTED))])
    store.record_scan([replace(scan_row("a"), coverage=A.COVERAGE_UNKNOWN)])
    page = client.get("/findings?client=Example&observation=incomplete").text
    assert "0 matching findings" in page and "Incomplete shows" in page
    retained = link_for(page, "Retained")
    assert "client=Example" in retained
    page = client.get(retained).text
    assert _finding_cves(page) == ["CVE-2026-0001"] and "failed check" in page
    assert "observation=incomplete" in link_for(page, "Incomplete")


@pytest.mark.parametrize("observation", ["latest", "retained"])
def test_coverage_back_does_not_add_applicability(setup, observation):
    config, store, client = setup
    inventory(config, "ab")
    store.record_scan([scan_row("a", (1, A.AFFECTED), (2, A.AFFECTED))])
    store.record_scan([scan_row("a", (1, A.AFFECTED))])
    url = "/findings?observation=" + observation
    page = client.get(url).text
    coverage = client.get(link_for(page, "Review 1 asset with unknown coverage")).text
    assert link_for(coverage, "Back to findings") == url
    assert "Observation:" not in coverage and "1 coverage record" in coverage


def test_coverage_from_home_returns_to_all_findings(setup):
    config, store, client = setup
    inventory(config, "ab")
    store.record_scan([scan_row("a", (1, A.AFFECTED))])
    home = client.get("/").text
    link, = {unescape(url) for url in re.findall(r'href="([^"]+)"', home) if "coverage=coverage_unknown" in url}
    coverage = client.get(link).text
    assert "1 coverage record" in coverage and "Coverage: Unknown" in coverage
    back = link_for(coverage, "Back to findings")
    assert "applicability" not in back and _finding_cves(client.get(back).text) == ["CVE-2026-0001"]


@pytest.mark.parametrize("query", ["CVE-2026-0001", "cve-2026-0002"])
def test_searching_for_an_advisory_does_not_hide_coverage_warnings(setup, query):
    config, store, client = setup
    inventory(config, "ab")
    store.record_scan([scan_row("a", (1, A.AFFECTED))])
    page = client.get("/findings", query_string={"q": query}).text
    assert "No coverage warnings" not in page
    coverage = client.get(link_for(page, "Review 1 asset with unknown coverage")).text
    assert "1 coverage record" in coverage and "Search:" not in coverage
    assert query in link_for(coverage, "Back to findings")


def test_home_kev_distinguishes_affected_assets_and_names_recent_clients(setup):
    config, store, client = setup
    inventory(config, "abc")
    vuln = Vulnerability("CVE-2026-0001", cisa_kev=True, eu_kev=False)
    rows = []
    for name in "abc":
        row = scan_row(name, (1, A.NEEDS_REVIEW if name == "c" else A.AFFECTED))
        rows.append(replace(row, findings=(replace(row.findings[0], vulnerability=vuln),)))
    store.record_scan(rows)
    page = client.get("/").text
    assert "CISA KEV CVE</span>" in page and "listed · 0 unknown. 2 affected assets." in page
    recent = page.split("Recent changes", 1)[1].split("</ul>", 1)[0]
    assert recent.count("Example") == 3 and recent.count("CISA / EU KEV") == 3


def test_failed_checks_and_old_negative_are_never_shown_as_resolved(setup, scan_clock):
    from test_dashboard import result

    _, store, client = setup
    store.record_scan([result(status=A.NOT_AFFECTED)])
    stamp = scan_clock.instant.strftime("%Y-%m-%d %H:%M UTC")
    store.record_scan([result(health=HealthStatus.FAILED)])
    page = client.get("/findings?observation=retained").text
    assert stamp in page and "Retained observation</span>" in page
    assert "The latest check was incomplete" in page
    assert "Unresolved source coverage" in page
    assert "badge-success" not in page and "No match found" not in page
    assert not _finding_cves(client.get("/findings?observation=latest").text)
    scan_clock.instant += timedelta(hours=1)
    # Another client's unreadable inventory does not make the check of this asset incomplete.
    store.record_scan([result(health=HealthStatus.OK)], inventory_incomplete=True)
    assert _finding_cves(client.get("/findings?observation=latest").text) == ["CVE-2026-1234"]


def test_tied_failed_run_cannot_reveal_hidden_review_from_successful_scan(setup, scan_clock):
    config, store, client = setup
    inventory(config, "a")
    row = scan_row("a", (9, A.NEEDS_REVIEW))
    store.record_scan([row])
    store.record_scan([replace(row, findings=(replace(row.findings[0], reason="Core result"),))],
                      inventory_incomplete=True)
    url = review_link(client.get(DETAIL).text, 0)
    assert not _finding_cves(client.get(url).text)


def test_partial_refresh_does_not_revive_a_dismissed_review_in_open_work(ready, scan_clock):
    _, store, _, client = ready
    row = scan_row("a", (1234, A.NEEDS_REVIEW))
    store.record_scan([row])
    dismiss(client)
    scan_clock.instant += timedelta(minutes=5)
    store.record_scan([row], inventory_incomplete=True)
    url = review_link(client.get(DETAIL).text, 1)
    assert "Dismissed by admin" in client.get(url).text
    assert not _finding_cves(client.get(url + "&work=open").text)


def test_scan_links_and_observation_filters_paginate_independently(setup, scan_clock):
    config, store, client = setup
    inventory(config, "a")
    store.record_scan([scan_row("a", (1, A.NEEDS_REVIEW))])
    store.record_scan([scan_row("a", *((i, A.NEEDS_REVIEW) for i in range(100, 202)))])
    url = review_link(client.get(DETAIL).text, 1) + "&observation=latest"
    first = client.get(url).text
    assert "1–100 of 102 matching findings in 1 asset" in first
    next_page = unescape(re.search(r'href="([^"]+)">Next</a>', first)[1])
    second = client.get(next_page).text
    assert "101–102 of 102 matching findings in 1 asset" in second
    assert _finding_cves(second) == ["CVE-2026-0200", "CVE-2026-0201"]
    assert client.get(url + "&current=yes").status_code == 400


def test_missing_asset_check_cannot_confirm_a_negative_even_with_matching_time(setup):
    from test_dashboard import result

    _, store, client = setup
    store.record_scan([result(status=A.NOT_AFFECTED)])
    with store.transaction() as db:
        db.execute("DELETE FROM scan_assets")
    assert not _finding_cves(client.get("/findings?observation=latest").text)
    page = client.get("/findings?observation=incomplete").text
    assert "CVE-2026-1234" in page and "badge-success" not in page


@pytest.mark.parametrize("problem", ["other asset", "delivery", "running", "no result"])
def test_labels_follow_the_check_of_each_asset(setup, scan_clock, problem):
    config, store, client = setup
    inventory(config, "ab")
    other = scan_row("b", (3, A.NEEDS_REVIEW))
    if problem == "other asset":
        other = replace(other, coverage=A.NEEDS_REVIEW, coverage_reason="Unknown release")
    attempt = store.start_scan()
    store.record_scan([scan_row("a", (1, A.AFFECTED), (2, A.NOT_AFFECTED)), other], attempt_id=attempt)
    store.finish_scan(attempt, successful=problem in {"running", "no result"})
    scan_clock.instant += timedelta(hours=1)
    if problem in {"running", "no result"}:
        attempt = store.start_scan()
    if problem == "no result":
        store.finish_scan(attempt, successful=False)
    latest = client.get("/findings?observation=latest").text
    incomplete = client.get("/findings?observation=incomplete").text
    names = ["CVE-2026-0001", "CVE-2026-0002", "CVE-2026-0003"]
    count = {"other asset": 2, "no result": 0}.get(problem, 3)
    assert _finding_cves(latest) == names[:count] and _finding_cves(incomplete) == names[count:]
    assert ("check again" in client.get("/findings").text) == (problem == "no result")
    assert ("Coverage needs review." in incomplete) == (problem == "other asset")


def test_client_link_shows_the_newest_check_of_an_unchanged_finding(setup, scan_clock):
    config, store, client = setup
    inventory(config, "ab")
    row, other = scan_row("a", (1, A.NEEDS_REVIEW)), scan_row("b")
    store.record_scan([row, other])
    scan_clock.instant += timedelta(hours=2)
    store.record_scan([row, replace(other, coverage=A.COVERAGE_UNKNOWN, coverage_reason="No results")])
    page = client.get(review_link(client.get(DETAIL).text, 1)).text
    assert _finding_cves(page) == ["CVE-2026-0001"]
    assert "Confirmed in latest scan</span>" in page and "Retained observation</span>" not in page
    assert scan_clock.instant.strftime("%Y-%m-%d %H:%M UTC") in page.split('data-label="Last observed"')[1]


def test_changed_assessment_offers_no_decision_and_names_the_open_asset(ready, scan_clock):
    config, store, _, client = ready
    inventory(config, "ab")
    scan_clock.instant += timedelta(minutes=5)
    store.record_scan([scan_row("a", (1234, A.NEEDS_REVIEW)), scan_row("b", (1234, A.AFFECTED))])
    detail = client.get(DETAIL).text
    assert "still needs review on another asset" in detail
    dismiss(client)
    url = review_link(detail, 1)
    assert "Dismissed by admin" in client.get(url).text
    scan_clock.instant += timedelta(minutes=5)
    store.record_scan([scan_row("a", (1234, A.NEEDS_REVIEW), client="New owner")], inventory_incomplete=True)
    page = client.get(url).text
    assert _finding_cves(page) == ["CVE-2026-1234"]
    assert "Check latest finding</a>" in page and "Dismissed by admin" not in page
    assert "/findings/dismissal?" not in page
    assert '<input type="hidden" name="scan_client" value="Example">' in page


def test_missing_saved_details_are_announced(setup, scan_clock):
    config, store, client = setup
    inventory(config, "a")
    store.record_scan([scan_row("a", (1, A.NEEDS_REVIEW))])
    scan_clock.instant += timedelta(hours=1)
    store.record_scan([scan_row("a", (1, A.AFFECTED))], inventory_incomplete=True)
    with store.transaction() as db:
        db.execute("DELETE FROM scan_finding_details")
    page = client.get(review_link(client.get(DETAIL).text, 1)).text
    assert not _finding_cves(page) and "Totals are incomplete" in page


@pytest.mark.parametrize("next_step", ["same time", "running", "new result", "tied result"])
def test_no_result_failure_lasts_until_another_result_is_saved(setup, scan_clock, next_step):
    config, store, client = setup
    inventory(config, "a")
    row = scan_row("a", (1, A.NOT_AFFECTED))
    first = store.start_scan()
    store.record_scan([row], attempt_id=first)
    store.finish_scan(first, successful=True)
    if next_step != "same time":
        scan_clock.instant += timedelta(minutes=5)
    store.finish_scan(store.start_scan(), successful=False)
    if next_step != "tied result":
        scan_clock.instant += timedelta(minutes=5)
    if next_step == "running":
        store.start_scan()
    confirmed = next_step in {"new result", "tied result"}
    if confirmed:
        store.record_scan([row])
        assert "latest scan or delivery failed" not in client.get("/watch/clients").text
        assert "latest attempt failed" not in client.get("/watch/clients/progress").text
    if next_step == "same time":
        assert "latest scan or delivery failed" in client.get("/watch/clients").text
        assert "latest attempt failed" in client.get("/watch/clients/progress").text
    for path in ("/findings", "/asset?asset_id=a", "/findings?scan_client=Example"):
        page = client.get(path).text
        assert ("Confirmed in latest scan</span>" in page) == confirmed
        assert ("Check incomplete</span>" in page) != confirmed
        assert ("check again" in page) != confirmed


@pytest.mark.parametrize("damage", ["json_remove(payload_json, '$.coverage')", "'{'"])
def test_unreadable_or_missing_coverage_is_not_a_complete_check(setup, damage):
    config, store, client = setup
    inventory(config, "ab")
    store.record_scan([scan_row("a", (1, A.NOT_AFFECTED)), scan_row("b", (2, A.AFFECTED))])
    with store.transaction() as db:
        db.execute(f"UPDATE scan_assets SET payload_json={damage} WHERE asset_id='a'")
    assert _finding_cves(client.get("/findings?observation=latest").text) == ["CVE-2026-0002"]
    page = client.get("/findings?observation=incomplete").text
    assert _finding_cves(page) == ["CVE-2026-0001"] and "check again" in page
    assert "1 asset has unresolved coverage" in page


def test_unreadable_client_inventory_is_not_a_removal_or_another_clients_failure(setup, scan_clock):
    config, store, _ = setup
    config = replace(config, managed_inventory=True)
    inventory(config, "a")
    private_directory(config.inventory_directory, owner_only=True)
    path = config.inventory_directory / f"{client_key('Birch')}.json"
    path.write_text("{", encoding="utf-8", newline="\n")
    first, second = scan_row("a", (1, A.AFFECTED)), scan_row("b", (2, A.NOT_AFFECTED), client="Birch")
    store.record_scan([first, second])
    scan_clock.instant += timedelta(hours=1)
    store.record_scan([first], inventory_incomplete=True)
    app = dashboard.create_app(config)
    try:
        client = app.test_client()
        assert _finding_cves(client.get("/findings?observation=latest").text) == ["CVE-2026-0001"]
        page = client.get("/findings?observation=retained").text
        assert "Skipping invalid client inventory" in page
        assert _finding_cves(page) == ["CVE-2026-0002"] and "check again" in page
        assert "Inventory changed or asset removed" not in page
        assert "Could not verify the current inventory" in page
    finally:
        app.extensions["dashboard_jobs"].shutdown()


@pytest.mark.parametrize("path", ["/watch/clients", DETAIL])
def test_damaged_saved_detail_warns_instead_of_claiming_no_scan(setup, path):
    config, store, client = setup
    inventory(config, "ab")
    store.record_scan([scan_row("a", (1, A.AFFECTED)), scan_row("b", (9, A.NEEDS_REVIEW))])
    with store.transaction() as db:
        db.execute("UPDATE scan_finding_details SET payload_json='{' WHERE asset_id='b'")
    page = client.get(path).text
    assert "Totals are incomplete" in page and "No scan results" not in page
    assert "CVE-2026-0009" not in page and "No inventory yet" not in page


@pytest.mark.parametrize("status", [A.AFFECTED, A.NEEDS_REVIEW])
def test_scan_client_uses_the_directory_spelling_even_when_filtered_out(setup, status):
    config, store, client = setup
    inventory(config, "ab")
    store.record_scan([scan_row("a", (1, status), client="example"), scan_row("b")])
    page = client.get("/findings?scan_client=eXAMPLE&applicability=needs_review").text
    assert 'name="scan_client" value="Example"' in page and "eXAMPLE" not in page
    assert "Last successful scan: Example" in page
    if status == A.NEEDS_REVIEW:
        assert '<span class="group-title">Example</span>' in page


def test_home_and_client_detail_explain_counts_once(setup):
    config, store, client = setup
    inventory(config, "ab")
    store.record_scan([scan_row("a", (1, A.AFFECTED)), scan_row("b", (1, A.NEEDS_REVIEW))])
    home = client.get("/").text
    assert home.count("Includes findings from earlier scans") == 1
    assert "retained findings" not in home.lower()
    detail = client.get(DETAIL).text
    assert "Each advisory counts once" not in detail and "Counts include dismissed findings" not in detail
    assert "still needs review on another asset" in detail


def test_counts_name_inventory_assets_and_use_plural_review_badges(setup):
    config, store, client = setup
    inventory(config, "ab")
    store.record_scan([scan_row(name, (1, A.NEEDS_REVIEW)) for name in "ab"])
    home = client.get("/").text
    assert "Uncategorized: 2 assets" in home
    assert "For assets in the current inventory." in home
    assert "2 need review</span>" in client.get("/findings").text


def test_stale_warning_appears_once_and_negative_still_needs_checking(setup, scan_clock):
    config, store, client = setup
    inventory(config, "a")
    store.record_scan([scan_row("a", (1, A.NOT_AFFECTED))])
    scan_clock.instant += timedelta(days=2)
    for url in ("/findings", "/asset?asset_id=a"):
        page = client.get(url).text
        assert page.lower().count("over 24 hours old") == 1
        assert "Stale scan data" in page and "check again" in page


def test_client_number_links_have_room_to_tap(setup, tmp_path):
    from test_web_assets_browser import dump_dom, finish_script, render_page, report

    config, store, client = setup
    inventory(config, "a")
    store.record_scan([scan_row("a", (1, A.AFFECTED))])
    harness = finish_script("""
        const links = document.querySelectorAll('.client-row strong a');
        finish(Array.from(links, link => {
            const box = link.getBoundingClientRect();
            return [box.width, box.height];
        }));
    """)
    url = render_page(tmp_path, client, {}, harness, path="/watch/clients")
    sizes = report(dump_dom(url, width=1400, height=900))
    assert len(sizes) == 3 and all(min(size) >= 24 for size in sizes)


@pytest.mark.parametrize("health", [HealthStatus.FAILED, HealthStatus.DEGRADED, HealthStatus.DISABLED])
def test_missing_required_source_cannot_confirm_a_result_with_no_coverage_warning(setup, scan_clock, health):
    config, store, client = setup
    inventory(config, "ab")
    core = SourceHealth("nvd", health, scan_clock.instant, "Unavailable")
    optional = replace(core, source="shodan_cvedb")
    store.record_scan([
        replace(scan_row("a", (1, A.NOT_AFFECTED)), source_health=(core,)),
        replace(scan_row("b", (2, A.AFFECTED)), source_health=(optional,)),
    ])
    with store.reading() as db:
        coverage = dict(db.execute("SELECT asset_id, json_extract(payload_json, '$.coverage') FROM scan_assets"))
    assert coverage == {"a": "coverage_unknown", "b": None}
    assert _finding_cves(client.get("/findings?observation=latest").text) == ["CVE-2026-0002"]
    assert _finding_cves(client.get("/findings?observation=incomplete").text) == ["CVE-2026-0001"]
    assert "check again" in client.get("/asset?asset_id=a").text


def test_asset_check_must_belong_to_the_observed_client(setup):
    config, store, client = setup
    inventory(config, "a")
    store.record_scan([scan_row("a", (1, A.NOT_AFFECTED))])
    with store.transaction() as db:
        db.execute("UPDATE scan_assets SET payload_json=json_set(payload_json, '$.asset.client', 'Birch')")
    assert not _finding_cves(client.get("/findings?observation=latest").text)
    assert _finding_cves(client.get("/findings?observation=incomplete").text) == ["CVE-2026-0001"]


def test_package_checks_require_osv_instead_of_product_lookups(setup, scan_clock):
    _, store, client = setup
    results = []
    for name in "ab":
        row = scan_row(name, (1 if name == "a" else 2, A.AFFECTED))
        package = replace(row.asset, ecosystem="PyPI")
        health = (SourceHealth("nvd", HealthStatus.DISABLED, scan_clock.instant, "Off"),
                  SourceHealth("osv", HealthStatus.OK if name == "a" else HealthStatus.FAILED,
                               scan_clock.instant, "Package lookup"))
        results.append(QueryResult(package, (replace(row.findings[0], asset=package),), health))
    store.record_scan(results)
    assert _finding_cves(client.get("/findings?observation=latest").text) == ["CVE-2026-0001"]


def test_client_progress_counts_advisories_even_when_dismissed(ready, scan_clock):
    config, store, _, client = ready
    inventory(config, "ab")
    row = scan_row("a", (1234, A.NEEDS_REVIEW))
    for _ in range(2):
        scan_clock.instant += timedelta(minutes=5)
        store.record_scan([row, scan_row("b", (1234, A.AFFECTED))])
    dismiss(client)
    page = client.get("/watch/clients/progress?oldest=yes").text
    assert "Affected advisories</dt><dd>1 → 1" in page
    assert "Advisories needing review</dt><dd>0 → 0" in page
    assert "Assets with incomplete checks" in page and "Still found · 1" in page
    assert "open findings" not in page and "Still open" not in page


def test_home_separates_kev_from_retained_observations(setup, scan_clock):
    from test_dashboard import result

    _, store, client = setup
    store.record_scan([result()])
    scan_clock.instant += timedelta(hours=1)
    store.record_scan([result(health=HealthStatus.FAILED)])
    text = client.get("/").text
    assert "Assets needing coverage review" in text
    assert "listed · 0 unknown. 1 affected asset." in text
    assert "Affected findings · 1 retained." in text
