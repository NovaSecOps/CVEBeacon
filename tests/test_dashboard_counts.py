"""Counts describe both their unit and the observation behind each finding."""

from dataclasses import replace
from datetime import timedelta
from html import unescape
import re

import pytest

from cvebeacon import dashboard, dashboard_inventory, dashboard_setup
from cvebeacon.managed_inventory import client_key
from cvebeacon.models import Applicability as A, Asset, Finding, HealthStatus, QueryResult, Vulnerability
from cvebeacon.optional_sources import CVEDB_ONLY_REASON
from test_dashboard import setup  # noqa: F401
from test_dashboard_accounts import accounts, login  # noqa: F401
from test_dashboard_decisions import dismiss, ready, scan_clock  # noqa: F401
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
