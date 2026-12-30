from __future__ import annotations

from dataclasses import replace
from io import BytesIO
import sqlite3
import pytest

from cvebeacon import dashboard
import cvebeacon.clients as clients_module

from test_dashboard_watch import csrf, login, seeded

from cvebeacon.models import (
    Applicability,
    Asset,
    Finding,
    QueryResult,
    Vulnerability,
)
from cvebeacon.state import StateStore


def with_scan(tmp_path):
    config, users, store, app, client = seeded(tmp_path)
    state = StateStore(config.database_path)
    acme = Asset("a1", "Acme", "Widget", "1", client="Acme")
    globex = Asset("g1", "Acme", "Widget", "2", client="Globex")
    initech = Asset("i1", "Acme", "Widget", "3", client="Initech")

    def finding(asset, cve_id, status):
        return Finding(
            asset, Vulnerability(cve_id), status, "high", "test"
        )

    state.record_scan(
        [
            QueryResult(
                acme,
                (
                    finding(acme, "CVE-2026-0001", Applicability.AFFECTED),
                ),
                (),
            ),
            QueryResult(
                globex,
                (
                    finding(
                        globex, "CVE-2026-0001", Applicability.NEEDS_REVIEW
                    ),
                    finding(globex, "CVE-2026-0002", Applicability.AFFECTED),
                ),
                (),
            ),
            QueryResult(initech, (), ()),
        ]
    )
    return config, users, store, app, client


def test_clients_page_lists_assets_and_affected_cves(tmp_path):
    _, _, _, _, client = with_scan(tmp_path)
    login(client, "reader")
    response = client.get("/watch/clients")
    assert response.status_code == 200
    text = response.text
    assert "Clients" in text
    assert "Acme" in text and "Globex" in text and "Initech" in text
    assert "At last successful scan" in text and "Currently affected" not in text
    assert "Affected advisories ·" in text and "Advisories needing review ·" in text
    assert "CVE-2026-0001" in text and "CVE-2026-0002" in text
    assert "review" in text
    assert 'href="/watch/events?client=Acme"' in text


def test_clients_page_without_a_scan_explains_the_missing_state(tmp_path):
    _, _, _, _, client = seeded(tmp_path)
    login(client, "reader")
    response = client.get("/watch/clients")
    assert response.status_code == 200
    assert "No successful inventory scan is available" in response.text


def test_clients_empty_state_gives_viewers_a_permission_hint(tmp_path):
    config, _, _, _, _ = seeded(tmp_path)
    client = dashboard.create_app(replace(config, inventory=None)).test_client()
    login(client, "reader")
    response = client.get("/watch/clients")
    assert response.status_code == 200
    assert "Ask someone who may manage inventories to add assets. Client is optional." in response.text
    assert "To add assets, open Inventory → Add inventory" not in response.text


def test_clients_empty_state_offers_add_inventory_to_a_manager(tmp_path):
    config, _, _, _, _ = seeded(tmp_path)
    client = dashboard.create_app(replace(config, inventory=None)).test_client()
    login(client, "admin")
    response = client.get("/watch/clients")
    assert response.status_code == 200
    assert "To add assets, open Inventory → Add inventory. Client is optional." in response.text


def test_clients_empty_state_points_to_settings_when_managed_inventory_is_off(tmp_path):
    config, _, _, _, _ = seeded(tmp_path)
    client = dashboard.create_app(
        replace(config, inventory=None, managed_inventory=False)
    ).test_client()
    login(client, "admin")
    response = client.get("/watch/clients")
    assert response.status_code == 200
    assert "No inventory is set up yet." in response.text
    assert "Open Inventory settings" in response.text
    assert 'href="/config/inventory"' in response.text


def test_clients_empty_state_after_a_scan_without_client_labels(tmp_path):
    config, _, _, _, _ = seeded(tmp_path)
    asset = Asset("a1", "Acme", "Widget", "1")
    state = StateStore(config.database_path)
    state.record_scan([QueryResult(asset, (), ())])
    labelled = Asset("a2", "Acme", "Widget", "2", client="Acme")
    state.record_scan([QueryResult(labelled, (), ())], inventory_incomplete=True)
    config.config_path.chmod(0o600)
    client = dashboard.create_app(
        replace(config, inventory=None, managed_inventory=False)
    ).test_client()
    login(client, "admin")
    response = client.get("/watch/clients")
    assert response.status_code == 200
    assert "No clients in the latest successful scan" in response.text
    assert (
        "Client labels are optional. None was found in the latest successful scan."
        in response.text
    )
    assert "No inventory is set up yet." not in response.text
    assert "Open Inventory settings" in response.text
    assert 'href="/config/inventory"' in response.text
    assert client.get("/config/inventory").status_code == 200


def test_clients_empty_state_gives_viewers_a_settings_hint_when_managed_inventory_is_off(tmp_path):
    config, _, _, _, _ = seeded(tmp_path)
    client = dashboard.create_app(
        replace(config, inventory=None, managed_inventory=False)
    ).test_client()
    login(client, "reader")
    response = client.get("/watch/clients")
    assert response.status_code == 200
    assert (
        "Ask someone who can turn on managed inventories or configure a shared file."
        in response.text
    )
    assert 'href="/config/inventory"' not in response.text


def test_cve_detail_shows_clients_with_matching_assets(tmp_path):
    _, _, _, _, client = with_scan(tmp_path)
    login(client, "reader")
    response = client.get("/watch/cve/CVE-2026-0001")
    assert response.status_code == 200
    text = response.text
    assert "Clients with matching assets" in text
    assert "Includes affected assets and assets needing review" in text
    assert "Acme" in text and "Globex" in text
    assert "review" in text


def test_cve_findings_label_empty_client_as_no_client(tmp_path):
    config, _, _, _, client = seeded(tmp_path)
    asset = Asset("asset-no-client", "Acme", "Widget", "1")
    finding = Finding(
        asset, Vulnerability("CVE-2026-0001"), Applicability.AFFECTED, "high", "test"
    )
    StateStore(config.database_path).record_scan([QueryResult(asset, (finding,), ())])
    login(client, "reader")
    response = client.get("/watch/cve/CVE-2026-0001")
    assert response.status_code == 200
    assert '<td role="cell" data-label="Client">No client</td>' in response.text
    assert "Unassigned" not in response.text


def test_cve_detail_without_a_scan_explains_the_missing_state(tmp_path):
    _, _, _, _, client = seeded(tmp_path)
    login(client, "reader")
    response = client.get("/watch/cve/CVE-2026-0001")
    assert response.status_code == 200
    assert "No successful inventory scan is available" in response.text


def test_events_page_filters_by_client(tmp_path):
    _, _, _, _, client = with_scan(tmp_path)
    login(client, "reader")
    acme = client.get("/watch/events", query_string={"client": "Acme"})
    assert acme.status_code == 200
    assert "CVE-2026-0001" in acme.text
    assert "CVE-2026-0002" not in acme.text
    globex = client.get("/watch/events", query_string={"client": "Globex"})
    assert globex.status_code == 200
    assert "CVE-2026-0001" in globex.text
    assert "CVE-2026-0002" in globex.text
    initech = client.get("/watch/events", query_string={"client": "Initech"})
    assert initech.status_code == 200
    assert "No matching events" in initech.text
    unknown = client.get("/watch/events", query_string={"client": "Missing"})
    assert unknown.status_code == 400


def test_clients_and_filter_require_view_permission(tmp_path):
    _, _, _, _, client = with_scan(tmp_path)
    login(client, "nobody")
    assert client.get("/watch/clients").status_code == 403
    assert (
        client.get("/watch/events", query_string={"client": "Acme"}).status_code
        == 403
    )


def test_statement_download_contains_affected_clients(tmp_path):
    _, _, _, _, client = with_scan(tmp_path)
    login(client, "ops")
    token = csrf(client, "/watch/cve/CVE-2026-0001/statement")
    response = client.post(
        "/watch/cve/CVE-2026-0001/statement",
        data={
            "csrf": token,
            "template": "upload",
            "template_file": (
                BytesIO(b"Clients: ${affected_clients}\n"),
                "custom.md",
            ),
        },
        content_type="multipart/form-data",
    )
    assert response.status_code == 200
    assert b"Clients: Acme, Globex \\(review\\)" in response.data


def test_clients_page_uses_cve_aliases_for_links_and_filters(tmp_path):
    config, _, _, _, client = seeded(tmp_path)
    state = StateStore(config.database_path)
    asset = Asset("a1", "Acme", "Widget", "1", client="Acme")
    advisory = Vulnerability(
        advisory_id="ghsa-aaaa-bbbb-cccc",
        aliases=("cve-2026-0001",),
    )
    state.record_scan(
        [
            QueryResult(
                asset,
                (
                    Finding(
                        asset,
                        advisory,
                        Applicability.AFFECTED,
                        "high",
                        "test",
                    ),
                ),
                (),
            )
        ]
    )
    login(client, "reader")
    page = client.get("/watch/clients")
    assert page.status_code == 200
    assert "CVE-2026-0001" in page.text
    assert "GHSA-" not in page.text
    assert 'href="/watch/cve/CVE-2026-0001?client=Acme"' in page.text
    events = client.get("/watch/events", query_string={"client": "Acme"})
    assert events.status_code == 200
    assert "CVE-2026-0001" in events.text


def test_large_client_does_not_break_the_clients_page_or_events_filter(tmp_path):
    config, _, _, _, client = seeded(tmp_path)
    state = StateStore(config.database_path)
    asset = Asset("a1", "Acme", "Widget", "1", client="Acme")
    findings = tuple(
        Finding(
            asset,
            Vulnerability(f"CVE-2026-{index:05d}"),
            Applicability.AFFECTED,
            "high",
            "test",
        )
        for index in range(5001)
    )
    state.record_scan([QueryResult(asset, findings, ())])
    login(client, "reader")
    clients_page = client.get("/watch/clients")
    assert clients_page.status_code == 200
    assert "and 4901 more" in clients_page.text
    events = client.get("/watch/events", query_string={"client": "Acme"})
    assert events.status_code == 200
    assert "No matching events" in events.text


def test_client_1001_events_link_and_dropdown_overflow(tmp_path):
    config, _, _, _, client = seeded(tmp_path)
    StateStore(config.database_path).record_scan([
        QueryResult(Asset(f"a{index}", "Acme", "Widget", "1",
            client=f"Client {index:04d}"), (), ()) for index in range(1001)
    ])
    login(client, "reader")
    page = client.get("/watch/clients?page=21")
    assert page.status_code == 200
    assert 'href="/watch/events?client=Client+1000"' in page.text
    response = client.get("/watch/events?client=Client+1000")
    assert response.status_code == 200
    assert '<option value="Client 1000" selected>' in response.text
    assert "Client choices are incomplete" in response.text
    assert client.get("/watch/events?client=Missing").status_code == 400


@pytest.mark.parametrize("exact", (False, True))
def test_client_cve_overflow_is_explicit_and_exact_filter_checks_membership(tmp_path, monkeypatch, exact):
    monkeypatch.setattr(clients_module, "MAX_CLIENT_CVES", 1)
    _, _, _, _, client = with_scan(tmp_path)
    login(client, "reader")
    response = client.get("/watch/events?client=Globex" + ("&cve=CVE-2026-0002" if exact else ""))
    assert response.status_code == 200
    if exact:
        assert 'href="/watch/cve/CVE-2026-0002?client=Globex"' in response.text
        assert "Results incomplete" not in response.text
    else:
        assert "Results incomplete" in response.text
    excluded = client.get("/watch/events?client=Acme&cve=CVE-2026-0002")
    assert excluded.status_code == 200
    assert "No matching events" in excluded.text


@pytest.mark.parametrize("exact", (False, True))
def test_real_100001_cve_filter_keeps_tail_event(tmp_path, exact):
    config, _, _, _, client = with_scan(tmp_path)
    with sqlite3.connect(config.database_path) as db:
        run = db.execute("SELECT run_id FROM runs WHERE status='completed'").fetchone()[0]
        # CVE-2026-0002 has a real watch event and sorts after this prefix.
        db.executemany("INSERT INTO scan_findings VALUES (?,?,?,?,?)", (
            (run, "a1", f"CVE-2026-0001{index:06d}", f"CVE-2026-0001{index:06d}", "affected")
            for index in range(100000)
        ))
        db.execute("INSERT INTO scan_findings VALUES (?,?,?,?,?)",
            (run, "a1", "CVE-2026-0002", "CVE-2026-0002", "affected"))
    login(client, "reader")
    response = client.get("/watch/events?client=Acme" + ("&cve=CVE-2026-0002" if exact else ""))
    assert response.status_code == 200
    if exact:
        assert 'href="/watch/cve/CVE-2026-0002?client=Acme"' in response.text
        assert "Results incomplete" not in response.text
    else:
        assert "Results incomplete" in response.text


def test_whitespace_client_does_not_break_scan_based_client_links(tmp_path):
    config, _, _, _, client = seeded(tmp_path)
    blank = Asset("blank", "Acme", "Widget", "1", client="   ")
    named = replace(blank, asset_id="named", client="Example")
    finding = Finding(blank, Vulnerability("CVE-2026-0001"),
                      Applicability.AFFECTED, "high", "test")
    StateStore(config.database_path).record_scan([
        QueryResult(blank, (finding,), ()), QueryResult(named, (), ()),
    ])
    login(client, "reader")

    clients = client.get("/watch/clients")
    assert clients.status_code == 200
    assert "2 clients." in clients.text
    row = clients.text.split("<h3>No client</h3>", 1)[1].split("</article>", 1)[0]
    assert "1 asset scanned" in row and "Affected advisories · 1" in row
    assert "View alerts" not in row and "/watch/clients/" not in row
    assert 'client=+++' not in clients.text
    assert '/watch/events?client=Example' in clients.text
    assert 'CVE-2026-0001' in clients.text
    cve = client.get("/watch/cve/CVE-2026-0001")
    assert cve.status_code == 200
    assert '<td role="cell" data-label="Client">No client</td>' in cve.text
    web = client.get("/web-assets")
    assert web.status_code == 200
    assert '<option value="Example">' in web.text
    assert '<option value="   "' not in web.text
    events = client.get("/watch/events")
    assert events.status_code == 200
    assert '<option value="   "' not in events.text


@pytest.fixture(params=[False, True], ids=["blank", "mixed"])
def space_clients(tmp_path, request):
    config, _, _, _, client = seeded(tmp_path)
    cve = "CVE-2026-0001"
    blank = Asset("blank", "Acme", "Widget", "1")
    assets = [blank]
    if request.param:
        assets.append(replace(blank, asset_id="named", client="Example"))
    StateStore(config.database_path).record_scan([
        QueryResult(asset, (Finding(asset, Vulnerability(cve), Applicability.AFFECTED,
                                    "high", "test"),), ())
        for asset in assets
    ])
    # Reproduce older snapshots regardless of how new scans store the label.
    with sqlite3.connect(config.database_path) as db:
        db.execute("UPDATE scan_asset_clients SET client='   ', client_key='   ' WHERE asset_id='blank'")
    login(client, "ops")
    return config.database_path, client, cve, request.param


def test_stored_spaces_count_as_unassigned_in_explorer(space_clients):
    _, client, cve, _ = space_clients
    explorer = client.get("/watch/cves?unassigned=yes")
    assert explorer.status_code == 200
    assert cve in explorer.text


def test_stored_spaces_count_as_unassigned_in_impacts(space_clients):
    database, _, cve, mixed = space_clients
    named, unassigned = clients_module.affected_clients_and_unassigned(database, (cve,))
    assert [item.name for item in named.get(cve, ())] == (["Example"] if mixed else [])
    assert unassigned[cve] == clients_module.UnassignedAssetImpacts(affected=1)


def test_stored_spaces_count_as_unassigned_in_statements(space_clients):
    _, client, cve, mixed = space_clients
    path = f"/watch/cve/{cve}/statement"
    template = BytesIO(b"Clients [${affected_clients}] Unassigned [${unassigned_assets}]")
    response = client.post(path, data={"csrf": csrf(client, path), "template": "upload",
                                      "template_file": (template, "custom.md")})
    assert response.status_code == 200
    expected = "Example" if mixed else "not available"
    if mixed:
        expected += " (Last successful scan. Verify current owners and installed versions before reporting.)"
    assert response.text.strip() == f"Clients [{expected}] Unassigned [1 affected]"


@pytest.mark.parametrize("enabled", [False, True])
@pytest.mark.parametrize("detail", [False, True])
def test_clients_follow_cvedb_setting_for_an_existing_scan(tmp_path, enabled, detail):
    from cvebeacon.managed_inventory import client_key
    from cvebeacon.optional_sources import CVEDB_ONLY_REASON

    config, _, _, _, _ = seeded(tmp_path)
    config.inventory.path.write_text(
        "asset_id,vendor,product,version,client\na1,Acme,Widget,1,Example\n",
        encoding="utf-8", newline="\n",
    )
    asset = Asset("a1", "Acme", "Widget", "1", client="Example")
    core = Finding(asset, Vulnerability("CVE-2026-1234"), Applicability.NEEDS_REVIEW,
                   "high", "core observation")
    optional = replace(core, vulnerability=Vulnerability("CVE-2026-1235"),
                       reason=CVEDB_ONLY_REASON)
    StateStore(config.database_path).record_scan([QueryResult(asset, (core, optional), ())])
    sources = replace(config.sources, shodan_cvedb_enabled=enabled)
    client = dashboard.create_app(replace(config, sources=sources)).test_client()
    login(client, "reader")

    client_page = f"/watch/clients/{client_key('Example')}?name=Example" if detail else "/watch/clients"
    for path in ("/", "/findings", client_page):
        page = client.get(path)
        assert page.status_code == 200, path
        assert "CVE-2026-1234" in page.text, path
        assert ("CVE-2026-1235" in page.text) is enabled, path


def test_directory_separates_status_counts_before_truncation(tmp_path, monkeypatch):
    monkeypatch.setattr(clients_module, "MAX_CLIENT_FINDINGS", 1)
    _, _, _, _, client = with_scan(tmp_path)
    login(client, "reader")
    text = client.get("/watch/clients").text
    row = text.split(">Globex</a>", 1)[1].split("</article>", 1)[0]
    assert '#affected">1</a>' in row and '#needs-review">1</a>' in row
    assert "and 1 more" in row
    assert row.index("Advisories needing review") < row.index("CVE-2026-0001")
    assert '#affected">0</a>' in text.split(">Initech</a>", 1)[1]


def test_directory_lists_profiles_once_across_scan_pages(tmp_path):
    from test_dashboard_inventory import add

    config, _, _, _, client = seeded(tmp_path)
    login(client, "admin")
    add(client, "Client 00")
    add(client, "CLIENT 50")
    add(client, "Unscanned")
    StateStore(config.database_path).record_scan([
        QueryResult(Asset(f"a{i}", "Example", "Widget", "1", client=f"Client {i:02}"), (), ())
        for i in range(51)
    ])
    first = client.get("/watch/clients").text
    last = client.get("/watch/clients?page=2").text
    assert first.count(">Client 00</a>") == 1
    assert ">Unscanned</a>" in first and ">Unscanned</a>" not in last
    assert ">client 50</a>" not in first.lower()
    assert last.lower().count(">client 50</a>") == 1
