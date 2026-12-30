from __future__ import annotations

from dataclasses import replace
from datetime import datetime, timezone
from html import escape, unescape
from io import BytesIO
import json
from pathlib import Path
import re
import sqlite3

import pytest

import cvebeacon.clients as clients_module
from cvebeacon import cli, dashboard, dashboard_watch
from cvebeacon.errors import CVEBeaconError, ConfigurationError
from cvebeacon.models import Applicability, Asset, Finding, QueryResult, Vulnerability
from cvebeacon.state import StateStore
from cvebeacon.watch import feeds
from cvebeacon.watch.records import (
    CVSSEntry,
    EUVDUpdate,
    Product,
    Reference,
    WatchRecord,
)
from cvebeacon.watch.reporting import ReportService
from cvebeacon.watch.rules import parse_rules
from cvebeacon.watch.store import WatchStore
from cvebeacon.watch.sync import sync_watch
from cvebeacon.watch.users import BOOTSTRAP, UserStore
from test_watch_statements import docx_bytes
from watch_support import NOW as SYNC_NOW, dashboard_users, mock_client, write_config

PASSWORD = "Synthetic dashboard watch password"
NOW = datetime(2026, 11, 3, 12, 0, tzinfo=timezone.utc)
CHANNELS = """
[watch.channels.hook]
type = "webhook"
url = "https://example.test/hook"
notify_reported = true
"""


def record(identifier: str = "CVE-2026-0001", **overrides):
    values = {
        "cve_id": identifier,
        "status": "published",
        "published": "2026-11-01T00:00:00.000",
        "last_modified": "2026-11-02T00:00:00.000",
        "description": "Acme Widget before 4.2.1 allows remote code execution.",
        "source_identifier": "security@example.test",
        "cvss": (
            CVSSEntry(
                "nvd",
                "nvd@nist.gov",
                "3.1",
                9.8,
                "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                "CRITICAL",
            ),
        ),
        "cwes": ("CWE-79",),
        "products": (Product("acme", "widget"),),
        "references": (Reference("https://example.test/a", ("Patch",)),),
        "ssvc_exploitation": "active",
    }
    values.update(overrides)
    return WatchRecord(**values)


def login(client, username: str = "admin") -> None:
    page = client.get("/login")
    assert page.status_code == 200
    token = re.search(r'name="csrf" value="([^"]+)"', page.text)[1]
    response = client.post(
        "/login",
        data={"csrf": token, "username": username, "password": PASSWORD},
    )
    assert response.status_code == 303


def csrf(client, path: str) -> str:
    page = client.get(path)
    assert page.status_code == 200
    return re.search(r'name="csrf" value="([^"]+)"', page.text)[1]


def seeded(tmp_path: Path, *, identity: str = "open", sources=("nvd", "euvd", "epss")):
    config = write_config(
        tmp_path,
        sources=sources,
        initial="backfill",
        extra=f'[watch.reporting]\nidentity = "{identity}"\n',
        channels=CHANNELS,
    )
    users = dashboard_users(config)
    users.add(
        "admin",
        password=PASSWORD,
        display_name="Alice",
        is_admin=True,
        authorization=BOOTSTRAP,
    )
    admin = users.authenticate("admin", PASSWORD)
    assert admin is not None
    users.save_role("none", set(), authorization=admin)
    users.save_role("ops", {"view", "report", "statement"}, authorization=admin)
    users.add("ops", password=PASSWORD, display_name="Olive", role="ops")
    users.add("reader", password=PASSWORD, role="viewer")
    users.add("nobody", password=PASSWORD, role="none")

    store = WatchStore(config.watch.database, clock=lambda: NOW)
    records = [
        record("CVE-2026-0001"),
        record(
            "CVE-2026-0002",
            references=(
                Reference("https://example.test/a", ("Patch",)),
                Reference("javascript:alert(1)"),
            ),
        ),
    ]
    store.replace_euvd_items(
        [
            EUVDUpdate(
                ("CVE-2026-0001",),
                "EUVD-2026-1",
                "2026-10-01",
                CVSSEntry("euvd", "euvd", "3.1", 9.8),
                "2026-11-01",
            )
        ],
        catalogs=config.watch.sources,
    )
    store.upsert_nvd(records, catalogs=config.watch.sources)
    rule = parse_rules(
        [{"name": "all", "condition": {"cvss_min": 0}, "channels": ["hook"]}]
    )[0]
    store.evaluate_touched(
        (rule,), catalogs=config.watch.sources, initial=True
    )
    store.upsert_nvd(
        [
            replace(
                records[1],
                cisa_kev_added="2026-11-03",
                cisa_kev_due="2026-11-20",
                cisa_required_action="Apply updates",
                cisa_ransomware="Known",
            )
        ],
        catalogs=config.watch.sources,
    )
    store.evaluate_touched((rule,), catalogs=config.watch.sources)
    store.set_metadata(
        {
            "nvd_cursor": NOW.isoformat(),
            "euvd_cursor": "2026-11-01",
            "euvd_page_cursor": json.dumps(
                {
                    "start": "2026-10-30",
                    "end": "2026-11-03",
                    "page": 1,
                    "total": 500,
                    "size": feeds.EUVD_PAGE_SIZE,
                    "phase": "scan",
                    "verify": 0,
                },
                sort_keys=True,
                separators=(",", ":"),
            ),
            "initial_mode": "backfill",
            "initial_window_start": "2026-10-27",
            "initialized_at": NOW.isoformat(),
            "initial_sync_completed_at": NOW.isoformat(),
            "last_sync_at": NOW.isoformat(),
            "last_sync_failures": "",
            "sync_nvd_at": NOW.isoformat(),
            "sync_nvd_requests": "3",
            "sync_nvd_records": "2",
            "sync_nvd_new": "2",
            "sync_nvd_changed": "0",
            "sync_nvd_error": "",
            "sync_euvd_at": NOW.isoformat(),
            "sync_euvd_requests": "7",
            "sync_euvd_records": "1",
            "sync_euvd_new": "1",
            "sync_euvd_changed": "0",
            "sync_euvd_error": "",
        }
    )
    ReportService(store, None, "open").report_cve(
        "CVE-2026-0001",
        by="seed",
        note="=Seed note",
        notify_channels=("hook",),
    )
    app = dashboard.create_app(config)
    return config, users, store, app, app.test_client()


@pytest.fixture
def watch(tmp_path):
    return seeded(tmp_path)


def test_known_cve_links_to_exact_stored_findings_for_all_clients(watch):
    config, _, _, app, client = watch
    store = StateStore(config.database_path)
    cve = "CVE-2026-0001"
    for owner, vuln in (
        ("Alder", Vulnerability(advisory_id="GHSA-AAAA-BBBB-CCCC", aliases=(cve.lower(),))),
        ("Other", Vulnerability(cve + "0")),
        ("Birch", Vulnerability(cve)),
    ):
        asset = Asset(owner.lower(), "Acme", "Widget", "1", client=owner)
        finding = Finding(asset, vuln, Applicability.AFFECTED, "high", "Match")
        store.record_scan([QueryResult(asset, (finding,), ())])
    login(client, "reader")
    page = client.get("/watch/cve/" + cve).text.split("Clients with matching assets")[1]
    link = re.search(r'href="([^"]+)">View stored findings for all clients</a>', page)
    assert link and link[1] == f"/findings?exact_cve={cve}"
    findings = client.get(link[1]).text
    assert "of 2 matching findings" in findings and "Historical observation" in findings
    assert "Alder" in findings and "Birch" in findings and "GHSA-AAAA-BBBB-CCCC" in findings
    forbidden = app.test_client()
    login(forbidden, "nobody")
    assert forbidden.get("/watch/cve/" + cve).status_code == forbidden.get(link[1]).status_code == 403


def test_matching_clients_link_to_one_scan_and_exact_cve_then_profile(watch):
    from test_client_progress import result

    config, _, _, app, client = watch
    cve = "CVE-2026-0001"
    name = "Zürich / A+B & 室 #1?"
    state = StateStore(config.database_path)
    state.record_scan([result("previous", cve, client=name)])
    state.record_scan([*(result(f"box-{n}", cve, client=f"Studio {n:03}") for n in range(100)),
                       result("target", "?" + cve, cve + "0", client=name)])
    login(client, "reader")
    path = "/watch/cve/" + cve + "?client=Studio+001&unassigned=yes"
    first = client.get(path).text.split('id="clients"')[1].split("</section>")[0]
    assert first.count('href="/findings?') == 101  # All clients and the first 100 matches.
    more = unescape(re.search(r'href="([^"]+)">Next clients', first)[1])
    assert "client=Studio+001" in more and "unassigned=yes" in more
    second = client.get(more).text.split('id="clients"')[1].split("</section>")[0]
    assert escape(name) in second and "Next clients" not in second
    back = unescape(re.search(r'href="([^"]+)">Previous clients', second)[1])
    assert "Studio 099" in client.get(back).text
    link = unescape(re.search(r'<li>.*?href="([^"]+)"', second, re.S)[1])
    findings = client.get(link).text
    assert "of 1 matching finding" in findings and "target" in findings and "Needs review" in findings
    assert "box-0" not in findings and "previous</" not in findings and cve + "0" not in findings
    heading = findings.split('class="product-group finding-group"')[1].split("</summary>")[0]
    profile = unescape(re.search(r'href="([^"]+)"', heading)[1])
    page = client.get(profile)
    assert page.status_code == 200 and escape(name) in page.text
    denied = app.test_client()
    login(denied, "nobody")
    for url in (path, more, link, profile):
        assert denied.get(url).status_code == 403


def seed_explorer_clients(config):
    state = StateStore(config.database_path)
    acme = Asset("named-acme", "Acme", "Widget", "1", client="Acme")
    globex = Asset("named-globex", "Acme", "Widget", "2", client="Globex")
    unassigned_review = Asset("no-client-review", "Acme", "Widget", "3")
    unassigned_affected = Asset("no-client-affected", "Acme", "Widget", "4")
    state.record_scan(
        [
            QueryResult(
                acme,
                (
                    Finding(
                        acme,
                        Vulnerability(cve_id="CVE-2026-0001"),
                        Applicability.AFFECTED,
                        "high",
                        "test",
                    ),
                ),
                (),
            ),
            QueryResult(
                unassigned_review,
                (
                    Finding(
                        unassigned_review,
                        Vulnerability(cve_id="CVE-2026-0001"),
                        Applicability.NEEDS_REVIEW,
                        "limited",
                        "test",
                    ),
                ),
                (),
            ),
            QueryResult(
                globex,
                (
                    Finding(
                        globex,
                        Vulnerability(cve_id="CVE-2026-0002"),
                        Applicability.AFFECTED,
                        "high",
                        "test",
                    ),
                ),
                (),
            ),
            QueryResult(
                unassigned_affected,
                (
                    Finding(
                        unassigned_affected,
                        Vulnerability(cve_id="CVE-2026-0002"),
                        Applicability.AFFECTED,
                        "high",
                        "test",
                    ),
                ),
                (),
            ),
        ]
    )


def test_explorer_no_client_and_named_client_filters_are_or_sets(watch):
    config, _, watch_store, _, client = watch
    seed_explorer_clients(config)
    watch_store.upsert_nvd([record("CVE-2026-0003")], catalogs=config.watch.sources)
    login(client, "reader")

    named = client.get("/watch/cves?client=Acme")
    assert named.status_code == 200
    assert "CVE-2026-0001" in named.text
    assert "CVE-2026-0002" not in named.text
    assert "CVE-2026-0003" not in named.text

    named_or = client.get("/watch/cves?client=Acme&client=Globex")
    assert named_or.status_code == 200
    assert "CVE-2026-0001" in named_or.text
    assert "CVE-2026-0002" in named_or.text
    assert "CVE-2026-0003" not in named_or.text

    unassigned = client.get("/watch/cves?unassigned=yes")
    assert unassigned.status_code == 200
    assert "CVE-2026-0001" in unassigned.text
    assert "CVE-2026-0002" in unassigned.text
    assert "CVE-2026-0003" not in unassigned.text

    combined = client.get("/watch/cves?client=Acme&client=Globex&unassigned=yes")
    assert combined.status_code == 200
    assert "CVE-2026-0001" in combined.text
    assert "CVE-2026-0002" in combined.text

    clients_page = client.get("/watch/clients")
    assert clients_page.status_code == 200
    assert "Acme" in clients_page.text and "Globex" in clients_page.text
    assert "No client" not in clients_page.text

    intersected = client.get(
        "/watch/cves?client=Acme&unassigned=yes&reported=yes"
    )
    assert intersected.status_code == 200
    assert "CVE-2026-0001" in intersected.text
    assert "CVE-2026-0002" not in intersected.text


def test_explorer_no_client_filter_validates_and_round_trips(watch, monkeypatch):
    config, _, watch_store, _, client = watch
    seed_explorer_clients(config)
    watch_store.upsert_nvd([record("CVE-2026-0003")], catalogs=config.watch.sources)
    login(client, "reader")
    original_search = WatchStore.search

    def search_with_next_page(self, *args, **kwargs):
        result = original_search(self, *args, **kwargs)
        return replace(result, total=51)

    monkeypatch.setattr(WatchStore, "search", search_with_next_page)
    response = client.get("/watch/cves?client_names=Acme&unassigned=yes&cvss_min=7")
    assert response.status_code == 200
    assert 'name="unassigned" value="yes" checked' in response.text
    assert 'name="client_names"' in response.text
    assert "unassigned=yes" in response.text
    assert "client=Acme" in response.text
    assert client.get("/watch/cves?unassigned=maybe").status_code == 400
    assert client.get("/watch/cves?unassigned=yes&unassigned=no").status_code == 400


def _record_explorer_snapshot(config, asset, cve_id):
    StateStore(config.database_path).record_scan(
        [
            QueryResult(
                asset,
                (
                    Finding(
                        asset,
                        Vulnerability(cve_id=cve_id),
                        Applicability.AFFECTED,
                        "high",
                        "test",
                    ),
                ),
                (),
            )
        ]
    )


def _commit_snapshot_after_lookup(monkeypatch, state, results, lookup=1):
    original = clients_module._latest_successful_scan
    calls = 0

    def lookup_then_commit(db):
        nonlocal calls
        scan = original(db)
        calls += 1
        if calls == lookup:
            state.record_scan(results)
        return scan

    monkeypatch.setattr(clients_module, "_latest_successful_scan", lookup_then_commit)


def test_explorer_combined_client_filter_uses_one_scan_snapshot(watch, monkeypatch):
    config, _, _, _, client = watch
    named = Asset("named-acme", "Acme", "Widget", "1", client="Acme")
    _record_explorer_snapshot(config, named, "CVE-2026-0001")
    unassigned = Asset("no-client", "Acme", "Widget", "2")
    _commit_snapshot_after_lookup(
        monkeypatch,
        StateStore(config.database_path),
        [
            QueryResult(
                unassigned,
                (
                    Finding(
                        unassigned,
                        Vulnerability(cve_id="CVE-2026-0002"),
                        Applicability.AFFECTED,
                        "high",
                        "test",
                    ),
                ),
                (),
            )
        ],
    )
    login(client, "reader")

    response = client.get("/watch/cves?client=Acme&unassigned=yes")

    assert response.status_code == 200
    assert "CVE-2026-0001" in response.text
    assert "CVE-2026-0002" not in response.text


def test_explorer_combined_client_filter_applies_cap_to_one_snapshot(
    watch, monkeypatch
):
    config, _, _, _, client = watch
    named = Asset("named-acme", "Acme", "Widget", "1", client="Acme")
    _record_explorer_snapshot(config, named, "CVE-2026-0001")
    unassigned = Asset("no-client", "Acme", "Widget", "2")
    _commit_snapshot_after_lookup(
        monkeypatch,
        StateStore(config.database_path),
        [
            QueryResult(
                unassigned,
                (
                    Finding(
                        unassigned,
                        Vulnerability(cve_id="CVE-2026-0002"),
                        Applicability.AFFECTED,
                        "high",
                        "test",
                    ),
                ),
                (),
            )
        ],
    )
    monkeypatch.setattr(clients_module, "MAX_CLIENT_CVES", 1)
    # Keep any module that imported the limit at import time in step too.
    monkeypatch.setattr(dashboard_watch, "MAX_CLIENT_CVES", 1, raising=False)
    login(client, "reader")

    response = client.get("/watch/cves?client=Acme&unassigned=yes")

    assert response.status_code == 200
    assert "CVE-2026-0001" in response.text
    assert "CVE-2026-0002" not in response.text


def test_overview_shows_database_cursors_sync_health_and_initial_state(watch):
    _, _, _, _, client = watch
    login(client, "reader")
    response = client.get("/watch")
    assert response.status_code == 200
    text = response.text
    assert "watch.db" in text
    assert "Schema version" in text and "8" in text
    assert NOW.isoformat() in text
    assert "2026-11-01" in text
    assert "scanning 2026-10-30..2026-11-03, page 2 of 5" in text
    assert "Last sync started 2026-11-03 12:00 UTC" in text
    assert "hook" in text and "pending" in text
    assert "backfill" in text
    assert "Stored CVEs" in text and "Watched CVEs" not in text
    assert "A rule can match now without an earlier alert." in text
    assert "KEV" in text
    assert "SSVC" in text
    assert "Reported to clients" in text


def test_empty_database_pages_render(tmp_path):
    config = write_config(
        tmp_path,
        sources=("nvd", "euvd", "epss"),
        initial="baseline",
        extra='[watch.reporting]\nidentity = "open"\n',
        channels=CHANNELS,
    )
    users = UserStore(config.watch.users_database)
    users.add("admin", password=PASSWORD, is_admin=True, authorization=BOOTSTRAP)
    app = dashboard.create_app(config)
    client = app.test_client()
    login(client, "admin")
    response = client.get("/watch")
    assert response.status_code == 200
    assert "No sync summary has been recorded yet" in response.text
    assert response.text.count(">Not synced yet</span>") == 3 and ">OK</span>" not in response.text
    assert client.get("/watch/events").status_code == 200
    assert "No matching events" in client.get("/watch/events").text
    assert client.get("/watch/reported").status_code == 200
    assert "No CVE is currently reported" in client.get("/watch/reported").text
    assert client.get("/watch/cve/CVE-2026-0404").status_code == 404
    assert client.get("/watch/cve/CVE-2026-0404/statement").status_code == 404


@pytest.mark.parametrize(
    "path",
    [
        "/watch",
        "/watch/events",
        "/watch/cve/CVE-2026-0001",
        "/watch/reported",
    ],
)
def test_view_pages_render_for_view_and_deny_without_it(watch, path):
    _, _, _, _, client = watch
    login(client, "reader")
    assert client.get(path).status_code == 200
    client.get("/logout")
    login(client, "nobody")
    assert client.get(path).status_code == 403


def test_cve_detail_shows_stored_view_kev_links_events_and_trail(watch):
    _, _, _, _, client = watch
    login(client, "reader")
    response = client.get("/watch/cve/CVE-2026-0002")
    assert response.status_code == 200
    text = response.text
    assert "CVE-2026-0002" in text
    assert '<p class="lead">Acme Widget' not in text
    assert '<p>Acme Widget' in text
    assert "Apply updates" in text and "2026-11-20" in text
    assert "active" in text
    assert "CWE-79" in text and "widget" in text
    assert "https://nvd.nist.gov/vuln/detail/CVE-2026-0002" in text
    assert "https://www.cve.org/CVERecord?id=CVE-2026-0002" in text
    assert 'href="javascript:' not in text
    assert "javascript:alert(1)" in text
    assert "kev_added" in text
    assert "hook: Waiting" in text
    assert "Not reported to clients" in text


def test_report_records_session_user_in_open_mode_and_queues_notice(watch):
    _, users, store, _, client = watch
    login(client, "ops")
    token = csrf(client, "/watch/cve/CVE-2026-0002")
    response = client.post(
        "/watch/cve/CVE-2026-0002/report",
        data={
            "csrf": token,
            "note": "Ticket OPS-42",
            "confirm": "CVE-2026-0002",
            "by": "attacker",
            "user": "attacker",
            "username": "attacker",
        },
    )
    assert response.status_code == 303
    entries = store.reported_cves()
    entry = next(item for item in entries if item.cve_id == "CVE-2026-0002")
    assert entry.by == "ops"
    assert entry.username is None
    assert entry.identity_mode == "open"
    assert entry.note == "Ticket OPS-42"
    notices = store.notice_deliveries(cve_id="CVE-2026-0002")
    states = notices[("report", entry.id)]
    assert [(state.channel, state.status) for state in states] == [
        ("hook", "pending")
    ]
    page = client.get(response.headers["Location"])
    assert page.status_code == 200
    assert "The report was recorded." in page.text
    assert "hook: Waiting" in page.text


def test_report_uses_registered_identity(tmp_path):
    _, users, store, _, client = seeded(tmp_path, identity="registered")
    login(client, "ops")
    token = csrf(client, "/watch/cve/CVE-2026-0002")
    response = client.post(
        "/watch/cve/CVE-2026-0002/report",
        data={"csrf": token, "confirm": "CVE-2026-0002", "note": "Registered"},
    )
    assert response.status_code == 303
    entry = next(
        item for item in store.reported_cves() if item.cve_id == "CVE-2026-0002"
    )
    assert entry.by == "Olive"
    assert entry.username == "ops"
    assert entry.identity_mode == "registered"


def test_report_uses_authenticated_dashboard_session(tmp_path):
    _, users, store, _, client = seeded(tmp_path, identity="authenticated")
    login(client, "ops")
    token = csrf(client, "/watch/cve/CVE-2026-0002")
    response = client.post(
        "/watch/cve/CVE-2026-0002/report",
        data={"csrf": token, "confirm": "CVE-2026-0002", "note": "Authenticated"},
    )
    assert response.status_code == 303
    entry = next(
        item for item in store.reported_cves() if item.cve_id == "CVE-2026-0002"
    )
    assert entry.by == "Olive"
    assert entry.username == "ops"
    assert entry.identity_mode == "authenticated"
    assert entry.user_id is not None


def test_unreport_withdraws_the_session_users_mark(watch):
    _, _, store, _, client = watch
    login(client, "ops")
    token = csrf(client, "/watch/cve/CVE-2026-0001")
    response = client.post(
        "/watch/cve/CVE-2026-0001/unreport",
        data={"csrf": token, "note": "Withdrawn"},
    )
    assert response.status_code == 303
    assert all(
        item.cve_id != "CVE-2026-0001" for item in store.reported_cves()
    )
    trail = store.report_trail("CVE-2026-0001")
    assert trail[0].action == "unreport"
    assert trail[0].note == "Withdrawn"
    page = client.get(response.headers["Location"])
    assert "The report was withdrawn." in page.text


def test_report_and_statement_require_their_permissions(watch):
    _, _, _, _, client = watch
    login(client, "reader")
    assert client.get("/watch/cve/CVE-2026-0001/statement").status_code == 403
    token = csrf(client, "/watch/cve/CVE-2026-0002")
    assert client.post(
        "/watch/cve/CVE-2026-0002/report",
        data={"csrf": token, "note": "No"},
    ).status_code == 403
    client.get("/logout")
    login(client, "nobody")
    assert client.get("/watch/cve/CVE-2026-0001/statement").status_code == 403
    token = csrf(client, "/account")
    assert client.post(
        "/watch/cve/CVE-2026-0002/report",
        data={"csrf": token},
    ).status_code == 403


def test_report_and_statement_require_csrf(watch):
    _, _, _, _, client = watch
    login(client, "ops")
    assert client.post("/watch/cve/CVE-2026-0002/report").status_code == 400
    assert client.post("/watch/cve/CVE-2026-0002/statement").status_code == 400
    stranger = client.application.test_client()
    foreign = csrf(stranger, "/login")
    assert client.post(
        "/watch/cve/CVE-2026-0002/report", data={"csrf": foreign}
    ).status_code == 400
    assert client.post(
        "/watch/cve/CVE-2026-0002/statement", data={"csrf": foreign}
    ).status_code == 400


def test_alert_days_follow_the_visible_rows_in_utc(watch, monkeypatch):
    _, _, store, _, client = watch
    login(client, "reader")
    rows = store.events()
    with store.transaction() as db:
        for row, stamp in zip(rows, ("2026-11-04T00:01:00+00:00", "2026-11-04T00:00:00+01:00",
                                     "2026-11-03T22:00:00+00:00"), strict=True):
            db.execute("UPDATE watch_event SET created_at=? WHERE id=?", (stamp, row.id))
    path = "/watch/events?rule=all"
    page = client.get(path).text
    days = r'scope="rowgroup"[^>]*>([^<]+)</th>'
    assert re.findall(days, page) == ["2026-11-04 UTC", "2026-11-03 UTC"]
    assert re.findall(r'data-label="CVE"><a [^>]+>([^<]+)', page) == [row.cve_id for row in rows]
    monkeypatch.setattr(dashboard_watch, "EVENT_PAGE_SIZE", 2)
    assert re.findall(days, client.get(path + "&page=2").text) == ["2026-11-03 UTC"]
    assert not re.findall(days, client.get(path + "&page=3").text)


def test_alert_time_keeps_full_utc_stamp_for_accessibility(watch):
    _, _, store, _, client = watch
    login(client, "reader")
    with store.transaction() as db:
        db.execute("UPDATE watch_event SET created_at='2026-11-04T00:15:00+01:00'")
    page = client.get("/watch/events").text
    cell = page.split('data-label="Time">', 1)[1].split("</td>", 1)[0]
    assert 'title="2026-11-03 23:15 UTC"' in cell
    assert 'class="visually-hidden">2026-11-03 23:15 UTC</span>' in cell
    assert 'aria-hidden="true">23:15 UTC</span>' in cell


@pytest.mark.parametrize("stored", ["", "broken <date> UTC", "0001-01-01T00:00:00+01:00"])
def test_alerts_keep_rows_without_a_readable_day(watch, stored):
    _, _, store, _, client = watch
    login(client, "reader")
    with store.transaction() as db:
        db.execute("UPDATE watch_event SET created_at=?", (stored,))
    response = client.get("/watch/events")
    assert response.status_code == 200
    assert re.findall(r'scope="rowgroup"[^>]*>([^<]+)', response.text) == ["Date unknown"]
    visible = re.findall(r'data-label="Time".*?aria-hidden="true">([^<]+)', response.text)
    assert visible == [escape(stored) or "Not recorded"] * 3


@pytest.mark.parametrize("stored,display", [
    ("2026-11-01T00:00:00.000", "2026-11-01"),
    ("2026-11-01", "2026-11-01"),
    ("2026-11-01T14:30:25", "2026-11-01 14:30"),
    ("2026-11-01T00:00:00Z", "2026-11-01 00:00 UTC"),
    ("2026-11-01T01:00:00+02:00", "2026-10-31 23:00 UTC"),
])
def test_summary_dates_keep_source_precision_and_zone(watch, stored, display):
    config, _, store, _, client = watch
    store.upsert_nvd([record(published=stored, last_modified=stored)], catalogs=config.watch.sources)
    login(client, "reader")
    summary = client.get("/watch/cve/CVE-2026-0001").text.split('class="card-grid cve-summary"')[1].split("</dl>")[0]
    for label, raw, shown in (("Published", stored, display), ("Last modified", stored, display),
                              ("First stored in Watch", NOW.isoformat(), "2026-11-03 12:00 UTC")):
        assert f'<dt>{label}</dt><dd title="{raw}">{shown}</dd>' in summary


@pytest.mark.parametrize("account", ["reader", "admin"])
def test_cve_section_links_match_visible_cards(watch, account):
    client = watch[-1]
    login(client, account)
    page = client.get("/watch/cve/CVE-2026-0001").text
    links = re.findall(r'href="#([^"]+)"', page.split('<main', 1)[1].split('<section class="card"', 1)[0])
    assert {"findings", "sources", "scores", "events", "history", "records"} <= set(links)
    assert ("report" in links) == (account == "admin")
    for target in links:
        assert page.count(f'id="{target}"') == 1
    assert 'href="#events"' not in client.get("/watch/cve/CVE-2026-9999").text


def test_events_filters_and_pagination(watch):
    _, _, store, _, client = watch
    rule = parse_rules(
        [{"name": "all", "condition": {"cvss_min": 0}, "channels": ["hook"]}]
    )[0]
    store.upsert_nvd(
        [record(f"CVE-2026-{number:04d}") for number in range(1000, 1060)],
        catalogs=("nvd", "euvd", "epss"),
    )
    store.evaluate_touched(
        (rule,), catalogs=("nvd", "euvd", "epss")
    )
    login(client, "reader")
    first = client.get("/watch/events")
    assert first.status_code == 200
    assert first.text.count('data-label="CVE"><a href="/watch/cve/') == 50
    assert "Page 1" in first.text and '>Next</a>' in first.text
    assert "<summary>Filter</summary>" in first.text
    second = client.get("/watch/events?page=2")
    assert second.status_code == 200
    assert second.text.count('data-label="CVE"><a href="/watch/cve/') == 13
    assert "Page 2" in second.text and '>Previous</a>' in second.text
    empty = client.get("/watch/events?page=3")
    assert empty.status_code == 200
    assert empty.text.count('data-label="CVE"><a href="/watch/cve/') == 0
    for path in (
        "/watch/events?page=0",
        "/watch/events?page=abc",
        "/watch/events?page=100001",
    ):
        assert client.get(path).status_code == 400


def test_events_active_filters_and_reported_badge_use_plain_language(watch):
    _, _, _, _, client = watch
    login(client, "reader")
    filtered = client.get("/watch/events?initial=yes&pending=no")
    assert filtered.status_code == 200
    assert "from the first check only" in filtered.text
    assert "with no queued delivery" in filtered.text
    assert "Sending is already in progress" in filtered.text
    assert "first check: yes" not in filtered.text
    assert "pending delivery: no" not in filtered.text
    page = client.get("/watch/events")
    assert page.status_code == 200
    assert "Reported by seed" in page.text
    assert "reported by seed" not in page.text


@pytest.mark.parametrize(
    "query,expected",
    [
        ("rule=ALL", 3),
        ("rule=missing", 0),
        ("kind=kev_added", 1),
        ("initial=yes", 2),
        ("initial=no", 1),
        ("pending=no", 0),
        ("cve=CVE-2026-0002", 2),
        ("since=2026-11-03&until=2026-11-03", 3),
        ("since=2026-11-04", 0),
    ],
)
def test_events_filter_results(watch, query, expected):
    _, _, store, _, client = watch
    login(client, "reader")
    response = client.get("/watch/events?" + query)
    assert response.status_code == 200
    assert response.text.count('data-label="CVE"><a href="/watch/cve/') == expected


@pytest.mark.parametrize(
    "query",
    [
        "kind=unknown",
        "initial=maybe",
        "pending=maybe",
        "since=not-a-date",
        "since=2026-11-04&until=2026-11-03",
        "until=9999-12-31",
        "cve=not-a-cve",
    ],
)
def test_invalid_event_filters_are_rejected(watch, query):
    _, _, _, _, client = watch
    login(client, "reader")
    assert client.get("/watch/events?" + query).status_code == 400


def test_reported_list_permission_pagination_and_exports(watch, monkeypatch):
    _, _, store, _, client = watch
    monkeypatch.setattr(dashboard_watch, "REPORT_PAGE_SIZE", 1)
    monkeypatch.setattr(dashboard_watch, "EXPORT_BATCH", 1)
    # Add a second active mark so both pages exist.
    ReportService(store, None, "open").report_cve(
        "CVE-2026-0002", by="seed", note="=SUM(1)"
    )
    login(client, "reader")
    first = client.get("/watch/reported")
    assert first.status_code == 200
    assert "CVE-2026-0001" in first.text and "CVE-2026-0002" not in first.text
    assert "Download CSV" not in first.text
    second = client.get("/watch/reported?page=2")
    assert second.status_code == 200
    assert "CVE-2026-0002" in second.text
    assert client.get("/watch/reported/export?format=csv").status_code == 403

    client.get("/logout")
    login(client, "admin")
    csv_response = client.get("/watch/reported/export?format=csv")
    assert csv_response.status_code == 200
    assert csv_response.headers["Content-Type"].startswith("text/csv")
    assert "attachment" in csv_response.headers["Content-Disposition"]
    body = csv_response.get_data(as_text=True)
    assert "cve_id,action,by" in body.splitlines()[0]
    assert "'=SUM(1)" in body

    json_response = client.get("/watch/reported/export?format=json")
    assert json_response.status_code == 200
    assert json_response.headers["Content-Type"].startswith("application/json")
    records = json.loads(json_response.get_data(as_text=True))
    assert [item["cve_id"] for item in records] == [
        "CVE-2026-0001",
        "CVE-2026-0002",
    ]
    assert any(item["note"] == "=SUM(1)" for item in records)
    assert client.get("/watch/reported/export?format=xml").status_code == 400


def test_statement_builtin_and_uploaded_templates(watch):
    _, _, _, _, client = watch
    login(client, "ops")
    page = client.get("/watch/cve/CVE-2026-0001/statement")
    assert page.status_code == 200
    assert "Built-in Markdown template" in page.text
    token = csrf(client, "/watch/cve/CVE-2026-0001/statement")
    builtin = client.post(
        "/watch/cve/CVE-2026-0001/statement",
        data={"csrf": token, "template": "builtin"},
    )
    assert builtin.status_code == 200
    assert "attachment" in builtin.headers["Content-Disposition"]
    assert builtin.headers["Content-Disposition"].endswith("-statement.md")
    assert b"# CVE statement: CVE-2026-0001" in builtin.data
    assert b"## Summary" in builtin.data

    token = csrf(client, "/watch/cve/CVE-2026-0001/statement")
    text = b"Uploaded statement for ${cve_id} with ${severity}.\n"
    uploaded = client.post(
        "/watch/cve/CVE-2026-0001/statement",
        data={
            "csrf": token,
            "template": "upload",
            "template_file": (BytesIO(text), "custom.md"),
        },
        content_type="multipart/form-data",
    )
    assert uploaded.status_code == 200
    assert b"Uploaded statement for CVE-2026-0001 with critical." in uploaded.data

    token = csrf(client, "/watch/cve/CVE-2026-0001/statement")
    docx = client.post(
        "/watch/cve/CVE-2026-0001/statement",
        data={
            "csrf": token,
            "template": "upload",
            "template_file": (
                BytesIO(
                    docx_bytes(
                        "<w:p><w:r><w:t>${cve_id}</w:t></w:r></w:p>"
                    )
                ),
                "custom.docx",
            ),
        },
        content_type="multipart/form-data",
    )
    assert docx.status_code == 200
    assert docx.data.startswith(b"PK")
    assert b"CVE-2026-0001" in docx.data
    assert "wordprocessingml.document" in docx.headers["Content-Type"]


def test_statement_builtin_includes_latest_no_client_asset_counts(watch):
    config, _, _, _, client = watch
    seed_explorer_clients(config)
    login(client, "ops")
    path = "/watch/cve/CVE-2026-0001/statement"
    response = client.post(path, data={"csrf": csrf(client, path), "template": "builtin"})
    assert response.status_code == 200
    assert b"Assets with no client: 1 needs review" in response.data


def test_statement_rejects_bad_uploads(watch, monkeypatch):
    _, _, _, _, client = watch
    login(client, "ops")
    token = csrf(client, "/watch/cve/CVE-2026-0001/statement")
    unsupported = client.post(
        "/watch/cve/CVE-2026-0001/statement",
        data={
            "csrf": token,
            "template": "upload",
            "template_file": (BytesIO(b"%PDF"), "custom.pdf"),
        },
        content_type="multipart/form-data",
    )
    assert unsupported.status_code == 400
    assert "unsupported statement template type" in unsupported.text

    token = csrf(client, "/watch/cve/CVE-2026-0001/statement")
    missing = client.post(
        "/watch/cve/CVE-2026-0001/statement",
        data={"csrf": token, "template": "upload"},
        content_type="multipart/form-data",
    )
    assert missing.status_code == 400

    monkeypatch.setattr(dashboard_watch, "MAX_STATEMENT_UPLOAD_BYTES", 10)
    token = csrf(client, "/watch/cve/CVE-2026-0001/statement")
    oversized = client.post(
        "/watch/cve/CVE-2026-0001/statement",
        data={
            "csrf": token,
            "template": "upload",
            "template_file": (BytesIO(b"x" * 100), "big.md"),
        },
        content_type="multipart/form-data",
    )
    assert oversized.status_code == 413


def test_statement_accepts_uploads_up_to_the_advertised_limit(watch):
    _, _, _, _, client = watch
    login(client, "ops")
    for size in (64 * 1024, 5 * 1024 * 1024):
        token = csrf(client, "/watch/cve/CVE-2026-0001/statement")
        response = client.post(
            "/watch/cve/CVE-2026-0001/statement",
            data={
                "csrf": token,
                "template": "upload",
                "template_file": (
                    BytesIO(b"x" * size),
                    "large.md",
                ),
            },
            content_type="multipart/form-data",
        )
        assert response.status_code == 200, (size, response.status_code)
        assert len(response.data) == size
    token = csrf(client, "/watch/cve/CVE-2026-0001/statement")
    oversized = client.post(
        "/watch/cve/CVE-2026-0001/statement",
        data={
            "csrf": token,
            "template": "upload",
            "template_file": (
                BytesIO(b"x" * (5 * 1024 * 1024 + 1)),
                "large.md",
            ),
        },
        content_type="multipart/form-data",
    )
    assert oversized.status_code == 413


def test_statement_filesystem_error_does_not_disclose_a_temp_path(
    watch, monkeypatch
):
    _, _, _, _, client = watch
    login(client, "ops")
    paths = []

    def fail(
        store,
        identifier,
        *,
        catalogs,
        template,
        out,
        client_impacts,
        unassigned_impacts,
        inventory_warning,
    ):
        assert inventory_warning == ""
        paths.append(out)
        raise CVEBeaconError(f"could not write statement: {out}")

    monkeypatch.setattr(dashboard_watch, "write_statement", fail)
    token = csrf(client, "/watch/cve/CVE-2026-0001/statement")
    response = client.post(
        "/watch/cve/CVE-2026-0001/statement",
        data={"csrf": token, "template": "builtin"},
    )
    assert response.status_code == 400
    assert paths
    assert str(paths[0]) not in response.text
    assert "could not write statement" not in response.text
    assert "temporary file" in response.text


def test_cve_detail_deliveries_survive_notice_history(watch):
    _, _, store, _, client = watch
    _insert_notice_history(store, "CVE-2026-0001", 600)
    login(client, "reader")
    response = client.get("/watch/cve/CVE-2026-0001")
    assert response.status_code == 200
    assert "No deliveries recorded." not in response.text
    assert "hook: Waiting" in response.text
    assert "channel deliveries." not in response.text


def test_cve_detail_bounds_channel_overflow(watch):
    _, _, store, _, client = watch
    event_id = store.events(cve="CVE-2026-0001")[0].id
    with sqlite3.connect(store.path) as db:
        db.executemany(
            "INSERT OR REPLACE INTO watch_delivery(event_id,channel,status,"
            "attempts,last_error,updated_at) VALUES (?,?,?,0,NULL,?)",
            [
                (event_id, f"channel-{number:02d}", "sent", NOW.isoformat())
                for number in range(25)
            ],
        )
    login(client, "reader")
    response = client.get("/watch/cve/CVE-2026-0001")
    assert response.status_code == 200
    assert "channel-19: Sent" in response.text
    assert "channel-20: Sent" not in response.text
    assert "Showing 20 of 26 channel deliveries." in response.text


def test_cve_detail_notice_query_is_bounded_by_the_rendered_trail(
    watch, monkeypatch
):
    _, _, store, _, client = watch
    _insert_legacy_reports(store, "CVE-2026-0001", 500)
    captured = []
    original = WatchStore.notice_deliveries_for

    def spy(self, cve_id, occurrences, *, per_notice=20):
        values = list(occurrences)
        captured.append(values)
        return original(self, cve_id, values, per_notice=per_notice)

    monkeypatch.setattr(
        WatchStore, "notice_deliveries_for", spy, raising=False
    )
    login(client, "reader")
    response = client.get("/watch/cve/CVE-2026-0001")
    assert response.status_code == 200
    assert len(captured) == 1
    assert len(captured[0]) == 50
    assert "Older entries" in response.text
    second = client.get("/watch/cve/CVE-2026-0001?trail_page=2")
    assert second.status_code == 200
    assert len(captured) == 2
    assert len(captured[1]) == 50
    assert "Newer entries" in second.text


def test_statement_rejects_invalid_placeholders(watch):
    _, _, _, _, client = watch
    login(client, "ops")
    token = csrf(client, "/watch/cve/CVE-2026-0001/statement")
    response = client.post(
        "/watch/cve/CVE-2026-0001/statement",
        data={
            "csrf": token,
            "template": "upload",
            "template_file": (BytesIO(b"${unknown_field}\n"), "bad.md"),
        },
        content_type="multipart/form-data",
    )
    assert response.status_code == 400
    assert "unknown_field" in response.text


def _insert_notice_history(store, cve_id: str, count: int) -> None:
    with sqlite3.connect(store.path) as db:
        for number in range(count):
            cursor = db.execute(
                "INSERT INTO watch_event(rule,cve_id,kind,reasons_json,"
                "details_json,occurrence,initial,created_at) "
                "VALUES (?,?,?,?,?,?,0,?)",
                (
                    "@reported",
                    cve_id,
                    "reported",
                    '["reported to clients"]',
                    "{}",
                    f"report:{900000 + number}",
                    NOW.isoformat(),
                ),
            )
            db.execute(
                "INSERT INTO watch_delivery(event_id,channel,status,attempts,"
                "last_error,updated_at) VALUES (?,?,?,0,NULL,?)",
                (cursor.lastrowid, "bulk", "sent", NOW.isoformat()),
            )


def _insert_legacy_reports(store, cve_id: str, count: int) -> None:
    with sqlite3.connect(store.path) as db:
        db.executemany(
            "INSERT INTO watch_report(cve_id,action,by,note,at,chain_version) "
            "VALUES (?,?,?,?,?,0)",
            [
                (cve_id, "report", "bulk", "legacy", NOW.isoformat())
                for _ in range(count)
            ],
        )


@pytest.mark.parametrize("mode", ["open", "registered", "authenticated"])
def test_dashboard_session_rejects_a_disabled_account_in_every_mode(
    tmp_path, mode
):
    config, users, store, _, _ = seeded(tmp_path, identity=mode)
    admin = users.authenticate("admin", PASSWORD)
    proof = users.authenticate("ops", PASSWORD)
    assert admin is not None and proof is not None
    users.disable("ops", authorization=admin)
    kwargs = {} if mode == "authenticated" else {"by": "ops"}
    with pytest.raises(ConfigurationError):
        ReportService(
            store, config.watch.users_database, mode
        ).report_cve(
            "CVE-2026-0002", session=proof, **kwargs
        )
    assert store.report_trail("CVE-2026-0002") == ()


def test_dashboard_session_rejects_a_disabled_account_on_unreport(tmp_path):
    config, users, store, _, _ = seeded(tmp_path, identity="open")
    admin = users.authenticate("admin", PASSWORD)
    proof = users.authenticate("ops", PASSWORD)
    assert admin is not None and proof is not None
    users.disable("ops", authorization=admin)
    with pytest.raises(ConfigurationError):
        ReportService(
            store, config.watch.users_database, "open"
        ).unreport_cve(
            "CVE-2026-0001", by="ops", session=proof
        )
    assert store.report_trail("CVE-2026-0001")[0].action == "report"


@pytest.mark.parametrize("mode", ["open", "registered", "authenticated"])
def test_dashboard_session_rejects_a_credential_change_in_every_mode(
    tmp_path, mode
):
    config, users, store, _, _ = seeded(tmp_path, identity=mode)
    admin = users.authenticate("admin", PASSWORD)
    proof = users.authenticate("ops", PASSWORD)
    assert admin is not None and proof is not None
    users.set_password(
        "ops",
        "Changed dashboard password 456",
        authorization=admin,
    )
    kwargs = {} if mode == "authenticated" else {"by": "ops"}
    with pytest.raises(ConfigurationError):
        ReportService(
            store, config.watch.users_database, mode
        ).report_cve(
            "CVE-2026-0002", session=proof, **kwargs
        )
    assert store.report_trail("CVE-2026-0002") == ()


@pytest.mark.parametrize("mode", ["open", "registered", "authenticated"])
def test_dashboard_session_rechecks_report_permission_in_every_mode(
    tmp_path, mode
):
    config, users, store, _, _ = seeded(tmp_path, identity=mode)
    admin = users.authenticate("admin", PASSWORD)
    proof = users.authenticate("ops", PASSWORD)
    assert admin is not None and proof is not None
    users.save_role("ops", {"view"}, authorization=admin)
    kwargs = {} if mode == "authenticated" else {"by": "ops"}
    with pytest.raises(ConfigurationError, match="permission required"):
        ReportService(
            store, config.watch.users_database, mode
        ).report_cve(
            "CVE-2026-0002", session=proof, **kwargs
        )
    assert store.report_trail("CVE-2026-0002") == ()


def test_authenticated_report_rechecks_the_account_before_writing(tmp_path):
    config = write_config(
        tmp_path,
        sources=("nvd",),
        initial="baseline",
        extra='[watch.reporting]\nidentity = "authenticated"\n',
        channels=CHANNELS,
    )
    users = UserStore(config.watch.users_database)
    users.add("admin", password=PASSWORD, is_admin=True, authorization=BOOTSTRAP)
    users.add("ops", password=PASSWORD, role="viewer")
    admin = users.authenticate("admin", PASSWORD)
    proof = users.authenticate("ops", PASSWORD)
    assert admin is not None and proof is not None
    store = WatchStore(config.watch.database, clock=lambda: NOW)
    store.upsert_nvd([record()], catalogs=config.watch.sources)
    users.disable("ops", authorization=admin)
    service = ReportService(store, config.watch.users_database, "authenticated")
    with pytest.raises(ConfigurationError):
        service.report_cve("CVE-2026-0001", authenticated=proof)
    assert store.report_trail("CVE-2026-0001") == ()


def test_sync_records_last_source_status(tmp_path, capsys):
    config = write_config(
        tmp_path,
        sources=("nvd",),
        initial="baseline",
        channels="",
    )

    def unexpected(request):
        raise AssertionError("baseline sync must not contact a source")

    report = sync_watch(config, mock_client(unexpected), clock=lambda: SYNC_NOW)
    assert report.baseline
    metadata = WatchStore(config.watch.database).metadata()
    assert metadata["last_sync_at"] == SYNC_NOW.isoformat()
    assert metadata["sync_nvd_at"] == SYNC_NOW.isoformat()
    assert metadata["sync_nvd_requests"] == "0"
    assert metadata["last_sync_failures"] == ""
    client = dashboard.create_app(config).test_client()
    page = client.get("/watch").text
    assert "Starting point set" in page and ">OK<" not in page
    assert "Data download finished" not in page and "First alert check finished" not in page
    assert "Later runs look for changes" in page
    cli._print_sync_report(report)
    output = capsys.readouterr().out
    assert "Starting point set" in output and "Later runs look for changes" in output
    assert "0 request(s)" in output
    assert cli.main(["--config", str(config.config_path), "watch", "status"]) == 0
    assert "Starting point set" in capsys.readouterr().out
    later = SYNC_NOW.replace(year=SYNC_NOW.year + 1).isoformat()
    WatchStore(config.watch.database).set_metadata({"last_sync_at": later, "sync_nvd_at": later})
    page = client.get("/watch").text
    assert ">OK<" in page and "Starting point set" not in page


def test_head_on_statement_route_is_the_page_not_a_download(watch, monkeypatch):
    _, _, _, _, client = watch
    login(client, "ops")
    path = "/watch/cve/CVE-2026-0001/statement"
    page = client.get(path)
    assert page.status_code == 200
    calls = []
    original = dashboard_watch.write_statement

    def record(*args, **kwargs):
        calls.append((args, kwargs))
        return original(*args, **kwargs)

    monkeypatch.setattr(dashboard_watch, "write_statement", record)
    response = client.head(path, data={"template": "builtin"})
    assert response.status_code == page.status_code
    assert calls == []
    assert "Content-Disposition" not in response.headers
    assert response.content_type.startswith("text/html")


def test_alert_delivery_states_are_independent_of_report_marks(watch, monkeypatch):
    from cvebeacon import dashboard_setup

    monkeypatch.setattr(dashboard_setup, "schedule_scan_state", lambda config: "none")
    _, _, store, _, client = watch
    login(client, "reader")
    event = store.events(cve="CVE-2026-0001")[0]

    def cell():
        text = client.get("/watch/events?cve=CVE-2026-0001").text
        assert "Reported by seed" in text
        return text.split('data-label="Delivery">')[1].split("</td>")[0]

    for status, attempts, label in [
        ("pending", 0, "Waiting"), ("sending", 1, "Sending"), ("failed", 1, "Failed"),
        ("failed", 10, "Gave up"), ("ambiguous", 1, "Unsure"), ("sent", 0, "Sent"), ("sent", 1, "Sent"),
    ]:
        with store.transaction() as db:
            db.execute("UPDATE watch_delivery SET status=?, attempts=? WHERE event_id=?",
                       (status, attempts, event.id))
        delivery = cell()
        assert label in delivery
        assert ('href="/watch/cve/CVE-2026-0001#events"' in delivery) == (status in {"pending", "failed"})
        assert ("Latest recorded failure" in delivery) == (status == "failed")
        detail = client.get("/watch/cve/CVE-2026-0001").text
        assert 'id="events"' in detail
        assert f"hook: {label}</span>" in detail and f"({attempts} attempt" not in detail
        assert ("Notified at" if status == "sent" else "Status updated") in detail
        assert f"hook · {label}: " in client.get("/").text
        if status == "sending":
            assert 'data-label="Delivery">Sending' in client.get("/watch/events?pending=no").text
    with store.transaction() as db:
        db.execute("INSERT INTO watch_delivery(event_id,channel,status,updated_at) VALUES(?,?,?,?)",
                   (event.id, "mail", "failed", NOW.isoformat()))
    assert "1 of 2 failed" in cell() and "1 of 2 sent" in cell()
    with store.transaction() as db:
        db.execute("DELETE FROM watch_delivery WHERE event_id=?", (event.id,))
    assert "No deliveries recorded." in cell() and "Sent" not in cell()
    assert "#events" not in cell() and "Latest recorded failure" not in cell()
    with store.transaction() as db:
        db.executemany("INSERT INTO watch_delivery(event_id,channel,status,updated_at) VALUES(?,?,?,?)",
                       [(event.id, str(i), "sent", NOW.isoformat()) for i in range(21)])
    assert "Sent" in cell() and "Unsure" not in cell()
    assert "Latest recorded failure" not in cell()
    with store.transaction() as db:
        db.execute("UPDATE watch_delivery SET status='failed' WHERE event_id=? AND channel='0'", (event.id,))
    assert "1 of 21 failed" in cell() and "Latest recorded failure 2026-11-03 12:00 UTC" in cell()


def test_alert_failure_time_uses_only_matching_channel_states(watch):
    _, _, store, _, client = watch
    login(client, "reader")
    cve = "CVE-2026-0001"
    event = store.events(cve=cve)[0]
    with store.transaction() as db:
        db.executemany(
            "INSERT INTO watch_delivery(event_id,channel,status,attempts,last_error,updated_at) VALUES(?,?,?,?,?,?)",
            [(event.id, channel, status, attempts, "private error", NOW.replace(hour=hour).isoformat())
             for channel, status, attempts, hour in [
                 ("mail", "failed", 1, 9), ("chat", "failed", 10, 11),
                 ("other", "ambiguous", 1, 15), ("done", "sent", 1, 16)]],
        )

    def cell(**filters):
        page = client.get("/watch/events", query_string=dict(cve=cve, **filters)).text
        assert "private error" not in page and "Reported by seed" in page
        return page.split('data-label="Delivery">')[1].split("</td>")[0]

    before = store.event_deliveries([event.id]), store.reported_marks({cve})
    assert "Latest recorded failure 2026-11-03 11:00 UTC" in cell()
    assert "Latest recorded failure 2026-11-03 09:00 UTC" in cell(channel="mail")
    assert "Latest recorded failure 2026-11-03 09:00 UTC" in cell(state="failed")
    assert "Latest recorded failure 2026-11-03 11:00 UTC" in cell(state="given_up")
    waiting = cell(channel="hook")
    assert "Waiting" in waiting and "#events" in waiting and "failure" not in waiting
    assert before == (store.event_deliveries([event.id]), store.reported_marks({cve}))
    store.reset_failed("mail")
    reset = cell(channel="mail")
    assert "Failed" in reset and "#events" in reset and "1970" not in reset and "Latest recorded failure" not in reset


def test_older_alerts_only_promise_recent_channel_details(watch):
    _, _, store, _, client = watch
    login(client, "reader")
    event = store.events(cve="CVE-2026-0001")[0]
    with store.transaction() as db:
        db.execute("UPDATE watch_delivery SET status='failed', attempts=10, channel='old-channel' "
                   "WHERE event_id=?", (event.id,))
        db.executemany("INSERT INTO watch_event(rule,cve_id,kind,reasons_json,occurrence,initial,created_at) "
                       "VALUES('all','CVE-2026-0001','match','[]',?,0,?)",
                       [(str(i), NOW.isoformat()) for i in range(50)])
    page = client.get("/watch/events?cve=CVE-2026-0001&page=2").text
    assert "Gave up" in page
    assert "old-channel" not in client.get("/watch/cve/CVE-2026-0001").text
    assert "recent channel details" in page


def test_alerts_batch_only_visible_rows_and_fold_scores(watch, monkeypatch):
    _, _, store, _, client = watch
    login(client, "reader")
    visible = store.events()[1]
    scores = (CVSSEntry("nvd", "nvd", "2.0", 8.5),
              CVSSEntry("cna", "Example", "3.1", 7.0),
              CVSSEntry("nvd", "nvd", "4.0", 9.6, "CVSS:4.0/AV:N"))
    store.upsert_nvd([record(visible.cve_id, cvss=scores)], catalogs=("nvd", "euvd", "epss"))
    original = WatchStore._connect_readonly
    calls = []

    def trace(self):
        db = original(self)
        db.set_trace_callback(lambda sql: calls.append(sql) if "FROM watch_delivery" in sql else None)
        return db

    monkeypatch.setattr(WatchStore, "_connect_readonly", trace)
    monkeypatch.setattr(dashboard_watch, "EVENT_PAGE_SIZE", 2)
    ids = sorted(row.id for row in store.events()[:2])
    assert client.get("/watch/events").text.count('data-label="Delivery"') == 2
    assert len(calls) == 1 and f"IN ({ids[0]},{ids[1]})" in calls[0]
    calls.clear()
    monkeypatch.setattr(dashboard_watch, "EVENT_PAGE_SIZE", 1)
    page = client.get("/watch/events?rule=all&pending=yes&page=2").text
    assert sum(f"IN ({visible.id})" in sql for sql in calls) == 1
    assert 'class="table-dense review-table alert-table" role="table"' in page
    labels = re.findall(r'data-label="([^"]+)"', page)
    assert labels[:5] == ["CVE", "Rule", "Delivery", "Reported for all clients", "Time"]
    assert len(labels) == 10
    scores = page.split('data-label="CVSS scores">')[1].split("</td>")[0]
    assert "<summary>9.6 v4.0" in scores
    for value in ("8.5 v2.0", "7 v3.1", "CVSS:4.0/AV:N"):
        assert scores.index("</summary>") < scores.index(value) < scores.index("</details>")
    assert 'href="/watch/events?page=3&amp;rule=all' in page


def test_alert_filter_chips_preserve_other_fields_and_reset_page(watch):
    from html import unescape
    from urllib.parse import parse_qs, urlparse

    _, _, _, _, client = watch
    login(client, "reader")
    filters = {"rule": "all", "kind": "match", "initial": "yes", "pending": "yes",
               "since": "2026-11-01", "until": "2026-11-03", "cve": "CVE-2026-0001"}
    page = client.get("/watch/events", query_string={**filters, "page": 2}).text
    assert '<details class="disclosure">' in page
    assert 'aria-label="Active filters"' in page
    chips = re.findall(r'<a class="filter-chip" href="([^"]+)"', page)
    assert len(chips) == len(filters) + 1 and chips[-1] == "/watch/events"
    remaining = [dict((k, v[0]) for k, v in parse_qs(urlparse(unescape(url)).query).items())
                 for url in chips[:-1]]
    for key in filters:
        assert {k: v for k, v in filters.items() if k != key} in remaining


def test_unchecked_catalogs_are_unknown(watch):
    _, _, store, _, client = watch
    login(client)
    path = "/watch/cve/CVE-2026-0001"
    assert "CVE-2026-0001" not in client.get("/watch/cves?kev=neither").text
    assert "CISA: Unknown" in client.get("/watch/cves").text
    detail = client.get(path).text
    for name in ("CISA", "EU"):
        assert f"<dt>{name} KEV</dt><dd>Unknown</dd>" in detail
    statement = client.post(path + "/statement", data={"csrf": csrf(client, path), "template": "builtin"})
    assert "Listed in CISA or EU KEV: Unknown" in statement.text and "EU KEV: Unknown" in statement.text
    store.set_metadata({"sync_cisa_kev_success_at": NOW.isoformat()})
    assert not store.search(kev="neither").records
    store.set_metadata({"sync_eu_kev_success_at": NOW.isoformat()})
    assert store.search(kev="neither").records


def test_report_needs_all_clients_confirmation(watch):
    _, _, store, _, client = watch
    login(client, "ops")
    path = "/watch/cve/CVE-2026-0002"
    data = {"csrf": csrf(client, path), "note": "North & West"}
    check = client.post(path + "/report", data=data)
    assert check.status_code == 200 and "all clients" in check.text
    assert "North &amp; West" in check.text and "CVE-2026-0002" in check.text
    assert "CVE-2026-0002" not in store.reported_marks(("CVE-2026-0002",))
    assert "Reported for all clients" in client.get("/watch/events").text
    assert "Note for all clients" in client.get(path).text
    assert client.post(path + "/report", data={**data, "confirm": "CVE-2026-0002"}).status_code == 303


@pytest.mark.parametrize(("query", "message"), [
    ("cve=2026-0001", "Enter a CVE ID"),
    ("since=2026-02-01&until=2026-01-01", "From date must"),
    ("until=2026-02-30", "To date must"),
])
def test_alert_filter_errors_keep_values(watch, query, message):
    config, _, _, _, client = watch
    seed_explorer_clients(config)
    login(client)
    page = client.get("/watch/events?client=Acme&" + query)
    assert page.status_code == 400 and message in page.text
    assert 'value="Acme" selected' in page.text
    for item in query.split("&"):
        assert 'value="' + item.split("=")[1] + '"' in page.text


def test_neither_needs_two_successful_checks(tmp_path):
    _, _, store, app, client = seeded(tmp_path, sources=("nvd", "cisa_kev", "eu_kev"))
    login(client)
    path = "/watch/cve/CVE-2026-0001"
    store.set_metadata({"sync_cisa_kev_requests": "0", "sync_eu_kev_requests": "1", "sync_eu_kev_error": "failed"})
    assert not store.search(kev="no").records
    with store.transaction() as db:
        db.executemany("INSERT INTO watch_source_check VALUES ('CVE-2026-0001', ?, 0, ?, NULL)",
                       [(source, NOW.isoformat()) for source in ("cisa_kev", "eu_kev")])
    assert [row.cve_id for row in store.search(kev="neither").records] == ["CVE-2026-0001"]
    assert [row.cve_id for row in store.search(kev="unknown").records] == ["CVE-2026-0002"]
    assert "<dt>EU KEV</dt><dd>Not listed</dd>" in client.get(path).text
    response = client.post(path + "/statement", data={"csrf": csrf(client, path), "template": "builtin"})
    assert "SSVC exploitation: active" in response.text
    assert "Known exploited: no" not in response.text
    assert "Listed in CISA or EU KEV: no" in response.text and "EU KEV: no" in response.text
    app.extensions["dashboard_jobs"].shutdown()


def test_source_without_sync_is_not_ok(watch):
    *_, client = watch
    login(client, "reader")
    text = client.get("/watch").text
    assert text.count(">OK</span>") == 2
    assert "Not synced yet" in text.split('<td role="cell" data-label="Source">epss</td>')[1].split("</tr>")[0]


def test_disabled_catalog_keeps_nvd_evidence(watch):
    _, _, store, _, client = watch
    login(client, "reader")
    text = client.get("/watch").text
    assert "CISA 1 (list off)" in text and "EU Unknown (list off)" in text
    assert "CISA due date</dt><dd>Unknown" in client.get("/watch/cve/CVE-2026-0001").text
    assert "2026-11-20" in client.get("/watch/cve/CVE-2026-0002").text
    store.upsert_nvd([record("CVE-2026-0002", last_modified="2026-11-05")])
    text = client.get("/watch").text
    assert "CISA Unknown (list off)" in text
    assert 'stat-value">Unknown</span><span class="stat-label">Stored CVEs in KEV' in text


def test_unread_catalog_is_unknown_not_zero():
    from cvebeacon.watch.sync import kev_counts

    sources = ("nvd", "cisa_kev", "eu_kev")
    status = dict(any_watched=0, cisa_watched=0, eu_watched=0, cisa_kev=0, eu_kev=0)
    unread = "Unknown (not synced yet)"
    assert kev_counts(status, sources) == ("Unknown", f"CISA {unread}, EU {unread}")
    status.update(any_watched=2, cisa_watched=2, cisa_kev=5)
    assert kev_counts(status, sources) == (2, f"CISA 2, EU {unread}")
    status.update(cisa_kev=0)
    assert kev_counts(status, sources) == (2, f"CISA 2, EU {unread}")
    status.update(any_watched=0, cisa_watched=0, cisa_kev=5, eu_kev=5)
    assert kev_counts(status, sources) == (0, "CISA 0, EU 0")


def test_delivery_table_includes_report_notices(watch):
    *_, client = watch
    login(client, "reader")
    text = client.get("/watch").text
    assert "Alert and report notice delivery" in text and ">Waiting</th>" in text
    assert "Home and Alerts exclude report notices." in text


def test_delivery_channels_show_current_state_alongside_failed_history(watch):
    config, _, store, app, client = watch
    channel, = config.watch.channels
    channels = (channel, replace(channel, name="weekend", enabled=False))
    app.extensions[dashboard_watch.STATE_KEY]["config"] = replace(config, watch=replace(config.watch, channels=channels))
    with store.transaction() as db:
        db.execute("UPDATE watch_delivery SET status='failed', channel='former'")
    login(client, "reader")
    table = client.get("/watch").text.split("Channel delivery health", 1)[1].split("</table>")[0]
    rows = {name: row for row in table.split("</tr>") for name in ("hook", "weekend", "former")
            if f'data-label="Channel">{name}' in row}
    assert "Enabled" in rows["hook"] and "Disabled" in rows["weekend"]
    assert "No longer configured" in rows["former"]
    assert 'data-label="Failed">0<' in rows["weekend"]
    assert f'data-label="Failed">{store.delivery_status()[0].failed}<' in rows["former"]


def test_watch_off_hides_unavailable_jobs(watch, monkeypatch):
    from cvebeacon import scheduling
    from test_dashboard_operations import fake_scheduler

    monkeypatch.setattr(scheduling.platform, "system", lambda: "Linux")
    config, *_ = watch
    app = dashboard.create_app(replace(config, watch=replace(config.watch, enabled=False)))
    app.extensions["dashboard_schedule_runner"] = fake_scheduler({})[0]
    client = app.test_client()
    login(client)
    jobs = client.get("/operations/").text
    assert "Scan inventory" in jobs and "Run scan and watch together" not in jobs
    assert "<th>What it does</th>" not in jobs and "Check the inventory for known flaws." in jobs
    assert "Deliver pending alerts" not in client.get("/watch").text
    job = app.extensions["dashboard_jobs"].store.create("watch-refresh", "admin", ["watch", "refresh"])
    form = client.get("/operations/channels/hook/test")
    assert form.status_code == 200 and "Send a test message" not in form.text
    result = client.get(f"/operations/jobs/{job.id}")
    assert result.status_code == 200 and "Deliver now" not in result.text
    for path in ("/watch/cve/CVE-2026-0001", "/watch/cve/CVE-2026-9999", "/watch/cves?q=CVE-2026-9999"):
        text = client.get(path).text
        assert "Source presence" in text
        assert "Fetch or refresh" not in text and "Deliver now" not in text
    app.extensions["dashboard_jobs"].shutdown()


def test_cve_event_sample_counts_only_alerts_and_links_to_all_pages(watch):
    _, _, store, _, client = watch
    login(client, "reader")
    cve = "CVE-2026-0001"
    with store.transaction() as db:
        db.executemany("INSERT INTO watch_event(rule,cve_id,kind,reasons_json,occurrence,initial,created_at) "
                       "VALUES(?,?,'match','[]',?,0,?)",
                       [(f"sample-{n}", cve, str(n), NOW.isoformat()) for n in range(50)])
    detail = client.get(f"/watch/cve/{cve}").text
    assert "Showing the latest 50 of 51 alerts." in detail
    assert f'href="/watch/events?cve={cve}"' in detail
    pages = [client.get(f"/watch/events?cve={cve}&page={page}").text for page in (1, 2)]
    assert re.findall('data-label="Rule">(.*?)<', "".join(pages)) == [
        *(f"sample-{n}" for n in reversed(range(50))), "all"]


def test_alert_summary_includes_failure_after_twenty_channels(watch):
    _, _, store, _, client = watch
    login(client, "reader")
    cve = "CVE-2026-0001"
    event = store.events(cve=cve)[0]
    with store.transaction() as db:
        db.execute("DELETE FROM watch_delivery WHERE event_id=?", (event.id,))
        db.executemany("INSERT INTO watch_delivery(event_id,channel,status,updated_at) VALUES(?,?,?,?)",
                       [(event.id, f"mail-{n:02}", "failed" if n == 20 else "sent", NOW.isoformat())
                        for n in range(21)])
    text = client.get(f"/watch/events?cve={cve}").text
    assert "1 of 21 failed" in text and "20 of 21 sent" in text
    assert "Latest recorded failure 2026-11-03 12:00 UTC" in text
    assert "Showing 20 of 21 channel deliveries." in client.get(f"/watch/cve/{cve}").text
