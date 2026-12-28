"""Home KPI cards use honest, current inventory and delivery state."""

from dataclasses import asdict, replace
from datetime import datetime, timedelta
import hashlib
import json
import os

import pytest

from cvebeacon import dashboard, dashboard_setup
from cvebeacon.config import load_config
from cvebeacon.dashboard_home import HomeContextCache, home_cache_key
from cvebeacon.errors import StateError
from cvebeacon.managed_inventory import client_key
from cvebeacon.models import Applicability as A, Asset, Finding, QueryResult, Vulnerability, utc_now
from cvebeacon.private_storage import private_directory
from cvebeacon.state import StateStore
from cvebeacon.watch.channels import ChannelConfig
from cvebeacon.watch.reported import format_timestamp
from cvebeacon.web_assets import replace_bytes, save_allowlist


@pytest.fixture(autouse=True)
def _no_host_scheduler(monkeypatch):
    monkeypatch.setattr(dashboard_setup, "schedule_scan_state", lambda config: "none")


def make_home(tmp_path, *, inventory=True, watch_enabled=False, web_snapshots=False,
              vulncheck_key_file=None):
    path = tmp_path / "config.toml"
    text = "[state]\ndatabase = 'state.db'\n[output]\ndirectory = 'reports'\n"
    if inventory:
        text += "[inventory]\npath = 'inventory.csv'\n"
        if web_snapshots:
            text += "web_snapshots = true\n"
    if watch_enabled:
        text += "[watch]\nenabled = true\n"
    text += "[sources]\n" + "\n".join(
        f"{name}_enabled = false"
        for name in ("nvd", "cve", "euvd", "cisa_kev", "eu_kev", "epss")
    ) + "\n"
    if vulncheck_key_file:
        text += "vulncheck_enabled = true\n"
        text += f"vulncheck_api_key_file = '{vulncheck_key_file}'\n"
        text += "vulncheck_api_key_env = 'CVEBeacon_TEST_UNSET_VULNCHECK_TOKEN'\n"
        key_file = tmp_path / vulncheck_key_file
        key_file.write_text("", encoding="utf-8", newline="\n")
        key_file.chmod(0o600)
    path.write_text(text, encoding="utf-8", newline="\n")
    if inventory:
        (tmp_path / "inventory.csv").write_text(
            "asset_id,vendor,product,version\na,Acme,Widget,1\n",
            encoding="utf-8",
            newline="\n",
        )
    config = load_config(path)
    app = dashboard.create_app(config)
    return config, app, app.test_client()


def finding(asset, identifier, applicability):
    vuln = Vulnerability(identifier, summary="Synthetic finding", cvss_score=8.0)
    return Finding(asset, vuln, applicability, "high", "Synthetic evidence")


def home_kpis(page):
    start = page.find('id="home-kpis"')
    if start < 0:
        start = page.find('<div class="stat-grid">')
    if start < 0:
        return page
    if 'id="home-kpis"' not in page:
        end = page.find('<section class="card', start)
        return page[start:end] if end >= 0 else page[start:]
    wrapper_start = page.rfind("<div", 0, start)
    grid_start = page.index('<div class="stat-grid">', wrapper_start)
    grid_end = page.index("</div>", grid_start) + len("</div>")
    wrapper_end = page.index("</div>", grid_end) + len("</div>")
    return page[wrapper_start:wrapper_end]


def home_secondary(page):
    marker = 'id="home-secondary-counts"'
    if marker not in page:
        return ""
    start = page.find(marker)
    wrapper_start = page.rfind("<section", 0, start)
    end = page.find("</section>", start) + len("</section>")
    return page[wrapper_start:end]


def home_severity(page):
    marker = 'id="home-severity-chart-card"'
    if marker not in page:
        return ""
    start = page.rfind("<section", 0, page.index(marker))
    end = page.find("</section>", page.index(marker)) + len("</section>")
    return page[start:end]


def inventory_categories(page):
    start = page.find("Inventory categories")
    if start < 0:
        return ""
    end = page.find("</section>", start)
    return page[start:end] if end >= 0 else page[start:]


def _record_one_affected(config):
    asset = Asset("a", "Acme", "Widget", "1")
    StateStore(config.database_path).record_scan(
        [QueryResult(asset, (finding(asset, "CVE-2026-9876", A.AFFECTED),), ())]
    )


def test_kev_counts_ignore_missing_cve_ids_and_deduplicate_matching_ids(tmp_path):
    config, _, client = make_home(tmp_path, vulncheck_key_file="vulncheck.key")
    (tmp_path / "vulncheck.key").write_text(
        "test-token\n", encoding="utf-8", newline="\n",
    )
    (tmp_path / "inventory.csv").write_text(
        "asset_id,vendor,product,version\na,Acme,Widget,1\nb,Acme,Widget,1\n",
        encoding="utf-8",
        newline="\n",
    )
    first = Asset("a", "Acme", "Widget", "1")
    second = Asset("b", "Acme", "Widget", "1")
    outside = Asset("outside", "Acme", "Widget", "1")

    def kev_finding(asset, identifier, advisory_id=""):
        vulnerability = Vulnerability(
            identifier, advisory_id=advisory_id, summary="Synthetic finding",
            cisa_kev=True, eu_kev=True, vulncheck_kev=True,
        )
        return Finding(asset, vulnerability, A.AFFECTED, "high", "Synthetic evidence")

    StateStore(config.database_path).record_scan([
        QueryResult(first, (
            kev_finding(first, "CVE-2026-1001"),
            kev_finding(first, None, "ADV-2026-1003"),
            kev_finding(first, "", "ADV-2026-1004"),
            kev_finding(first, "   ", "ADV-2026-1005"),
        ), ()),
        QueryResult(second, (
            kev_finding(second, "CVE-2026-1001"),
            kev_finding(second, "CVE-2026-1002"),
        ), ()),
        QueryResult(outside, (kev_finding(outside, "CVE-2026-9999"),), ()),
    ])
    page = client.get("/").text
    secondary = home_secondary(page)
    for title in ("CISA KEV CVEs", "EU KEV CVEs", "VulnCheck KEV CVEs"):
        assert (f'<strong class="home-secondary-value">2</strong>'
                f'<span class="home-secondary-label">{title}</span>') in secondary
    assert secondary.count("2 affected assets") == 3
    assert "Affected findings" not in secondary and "retained" not in secondary
    assert ('<span class="stat-value">6</span>'
            '<span class="stat-label">Affected findings</span>') in home_kpis(page)


def test_kev_counts_stay_zero_for_null_only_findings(tmp_path):
    config, _, client = make_home(tmp_path, vulncheck_key_file="vulncheck.key")
    (tmp_path / "vulncheck.key").write_text(
        "test-token\n", encoding="utf-8", newline="\n",
    )
    asset = Asset("a", "Acme", "Widget", "1")
    vulnerabilities = (
        Vulnerability(None, advisory_id="ADV-2026-2001", summary="Synthetic finding",
                      cvss_score=9.0, cisa_kev=True, eu_kev=True, vulncheck_kev=True),
        Vulnerability("", advisory_id="ADV-2026-2002", summary="Synthetic finding",
                      cvss_score=4.0, cisa_kev=True, eu_kev=True, vulncheck_kev=True),
        Vulnerability("   ", advisory_id="ADV-2026-2003", summary="Synthetic finding",
                      cvss_score=7.0, cisa_kev=True, eu_kev=True, vulncheck_kev=True),
    )
    StateStore(config.database_path).record_scan([QueryResult(
        asset,
        tuple(Finding(asset, vulnerability, A.AFFECTED, "high", "Synthetic evidence")
              for vulnerability in vulnerabilities),
        (),
    )])
    page = client.get("/").text
    secondary = home_secondary(page)
    for title in ("CISA KEV CVEs", "EU KEV CVEs", "VulnCheck KEV CVEs"):
        assert (f'<strong class="home-secondary-value">0</strong>'
                f'<span class="home-secondary-label">{title}</span>') in secondary
    assert ('<span class="stat-value">3</span>'
            '<span class="stat-label">Affected findings</span>') in home_kpis(page)


def test_kev_counts_when_vulncheck_is_off_ignore_missing_cve_ids(tmp_path):
    config, _, client = make_home(tmp_path, vulncheck_key_file="vulncheck.key")
    assert config.vulncheck_active() is False
    asset = Asset("a", "Acme", "Widget", "1")
    vulnerabilities = (
        Vulnerability("CVE-2026-3001", summary="Synthetic finding",
                      cisa_kev=True, eu_kev=True, vulncheck_kev=True),
        Vulnerability("CVE-2026-3002", summary="Synthetic finding",
                      cisa_kev=True, eu_kev=True, vulncheck_kev=True),
        Vulnerability(None, advisory_id="ADV-2026-3003", summary="Synthetic finding",
                      cisa_kev=True, eu_kev=True, vulncheck_kev=True),
    )
    StateStore(config.database_path).record_scan([QueryResult(
        asset,
        tuple(Finding(asset, vulnerability, A.AFFECTED, "high", "Synthetic evidence")
              for vulnerability in vulnerabilities),
        (),
    )])
    secondary = home_secondary(client.get("/").text)
    assert "VulnCheck KEV CVEs" not in secondary
    for title in ("CISA KEV CVEs", "EU KEV CVEs"):
        assert (f'<strong class="home-secondary-value">2</strong>'
                f'<span class="home-secondary-label">{title}</span>') in secondary


def test_kev_fix_preserves_affected_severity_and_needs_review_without_cve_ids(tmp_path):
    config, _, client = make_home(tmp_path, vulncheck_key_file="vulncheck.key")
    (tmp_path / "vulncheck.key").write_text(
        "test-token\n", encoding="utf-8", newline="\n",
    )
    asset = Asset("a", "Acme", "Widget", "1")
    findings = (
        Finding(asset, Vulnerability(
            "CVE-2026-4001", summary="Synthetic finding", cvss_score=9.0,
            cisa_kev=True, eu_kev=True, vulncheck_kev=True,
        ), A.AFFECTED, "high", "Synthetic evidence"),
        Finding(asset, Vulnerability(
            None, advisory_id="ADV-2026-4002", summary="Synthetic finding", cvss_score=4.0,
            cisa_kev=True, eu_kev=True, vulncheck_kev=True,
        ), A.AFFECTED, "high", "Synthetic evidence"),
        Finding(asset, Vulnerability(
            "   ", advisory_id="ADV-2026-4003", summary="Synthetic finding", cvss_score=7.5,
            cisa_kev=True, eu_kev=True, vulncheck_kev=True,
        ), A.AFFECTED, "high", "Synthetic evidence"),
        Finding(asset, Vulnerability(
            None, advisory_id="ADV-2026-4004", summary="Synthetic finding", cvss_score=8.0,
            cisa_kev=True, eu_kev=True, vulncheck_kev=True,
        ), A.NEEDS_REVIEW, "high", "Synthetic evidence"),
    )
    StateStore(config.database_path).record_scan([QueryResult(asset, findings, ())])
    page = client.get("/").text
    kpis = home_kpis(page)
    assert ('<span class="stat-value">3</span>'
            '<span class="stat-label">Affected findings</span>') in kpis
    assert ('<span class="stat-value">1</span>'
            '<span class="stat-label">Findings needing review</span>') in kpis
    secondary = home_secondary(page)
    for title in ("CISA KEV CVE", "EU KEV CVE", "VulnCheck KEV CVE"):
        assert (f'<strong class="home-secondary-value">1</strong>'
                f'<span class="home-secondary-label">{title}</span>') in secondary
    severity = home_severity(page)
    for band in ("Critical", "High", "Medium"):
        assert f'<th scope="row">{band}</th><td class="num">1</td>' in severity
    for band in ("Low", "None", "Unknown score"):
        assert f'<th scope="row">{band}</th><td class="num">0</td>' in severity


def _write_web_snapshot(directory, *, partial=False):
    private_directory(directory, owner_only=True)
    path = directory / "saved.json"
    rows = [dict(asset_id="web-asset", vendor="Acme", product="Widget", version="1")]
    save_allowlist(path, rows)
    timestamp = utc_now().isoformat()
    manifest = {
        "contract": "cvebeacon.inventory.v1",
        "collector": "web-detect",
        "collector_version": "0.1.0",
        "source_id": "test-web",
        "generated_at": timestamp,
        "observed_at": timestamp,
        "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
        "record_count": 1,
        "status": "partial" if partial else "success",
        "omissions": ["blocked"] if partial else [],
    }
    save_allowlist(path.with_name(path.name + ".manifest.json"), manifest)
    return path


def test_home_shows_four_linked_kpis_and_four_secondary_numbers(tmp_path):
    _, _, client = make_home(tmp_path)
    page = client.get("/")
    assert page.status_code == 200
    kpis = home_kpis(page.text)
    assert kpis.count('<a class="stat') == 4
    for title in (
        "Affected findings",
        "Findings needing review",
        "Assets with unknown coverage",
        "Watch deliveries needing attention",
    ):
        assert title in kpis
    assert 'href="/findings?applicability=affected&amp;current=yes"' in kpis
    assert 'href="/findings?applicability=needs_review&amp;current=yes"' in kpis
    assert 'href="/findings?view=coverage&amp;coverage=coverage_unknown"' in kpis
    assert 'href="/watch/events?state=attention"' in kpis
    assert "Latest scan" not in kpis
    secondary = home_secondary(page.text)
    for restored in ("Assets", "Assets needing coverage review", "CISA KEV CVEs", "EU KEV CVEs"):
        assert restored in secondary
        assert "home-secondary-help" in secondary
    assert "CISA KEV CVEs" not in kpis
    assert "EU KEV CVEs" not in kpis
    assert "Assets needing coverage review" not in kpis
    assert '<strong class="home-secondary-value">1</strong><span class="home-secondary-label">Assets</span>' in secondary
    assert secondary.count('class="home-secondary-value">Not known') == 3


@pytest.mark.parametrize("source", ["managed_client", "no_client"])
def test_partial_inventory_sources_hide_all_three_inventory_card_counts(tmp_path, source):
    config, _, client = make_home(tmp_path)
    _record_one_affected(config)
    private_directory(config.inventory_directory, owner_only=True)
    if source == "managed_client":
        path = config.inventory_directory / f"{client_key('Broken client')}.json"
    else:
        path = config.inventory_directory / "unassigned.json"
    replace_bytes(path, b"not-json")

    page = client.get("/")
    kpis = home_kpis(page.text)
    for title in ("Affected findings", "Findings needing review", "Assets with unknown coverage"):
        assert f'<span class="stat-value">Could not check</span><span class="stat-label">{title}</span>' in kpis
    assert client.get("/").text.count("An inventory source could not be read.") == 1
    assert kpis.count('href="/inventory"') == 3
    assert '<span class="stat-value">0</span>' not in kpis
    assert '<span class="stat-value">1</span>' not in kpis


def test_partial_web_manifest_is_counted_like_the_scan_uses_it(tmp_path):
    # A partial manifest is a readable snapshot whose detection was incomplete.
    # Scans use it with a warning, so Home counts it and the checklist stays Done.
    from cvebeacon.dashboard_setup import _inventory_info

    config, _, client = make_home(tmp_path, web_snapshots=True)
    _record_one_affected(config)
    _write_web_snapshot(config.database_path.parent / "web-inventory", partial=True)
    kpis = home_kpis(client.get("/").text)
    assert "Could not check" not in kpis
    assert "An inventory source could not be read." not in kpis
    assert '<span class="stat-value">1</span><span class="stat-label">Affected findings</span>' in kpis
    info = _inventory_info(config)
    assert info is not None and info.exists


@pytest.mark.parametrize(
    ("inventory_row", "expected_affected", "expected_review", "expected_unknown"),
    [
        ("a,Acme,Widget,1", "1", "1", "0"),
        ("a,Acme,Widget,2", "0", "0", "1"),
        ("other,Acme,Widget,1", "0", "0", "1"),
    ],
)
def test_home_counts_only_matching_inventory_identity_and_version(
    tmp_path, inventory_row, expected_affected, expected_review, expected_unknown
):
    config, _, client = make_home(tmp_path)
    config.inventory.path.write_text(
        "asset_id,vendor,product,version\n" + inventory_row + "\n",
        encoding="utf-8",
        newline="\n",
    )
    asset = Asset("a", "Acme", "Widget", "1")
    store = StateStore(config.database_path)
    store.record_scan(
        [QueryResult(asset, (
            finding(asset, "CVE-2026-1111", A.AFFECTED),
            finding(asset, "CVE-2026-1112", A.NEEDS_REVIEW),
        ), ())]
    )
    kpis = home_kpis(client.get("/").text)
    assert f'<span class="stat-value">{expected_affected}</span><span class="stat-label">Affected findings</span>' in kpis
    assert f'<span class="stat-value">{expected_review}</span><span class="stat-label">Findings needing review</span>' in kpis
    assert f'<span class="stat-value">{expected_unknown}</span><span class="stat-label">Assets with unknown coverage</span>' in kpis
    if expected_affected == "0":
        assert "No affected findings recorded for this inventory." in kpis


def test_home_does_not_show_zero_for_no_inventory_or_no_scan(tmp_path):
    _, _, client = make_home(tmp_path, inventory=False, watch_enabled=True)
    kpis = home_kpis(client.get("/").text)
    assert client.get("/").text.count("No inventory is set up yet.") == 1
    assert "Affected findings" not in kpis and "Watch deliveries needing attention" in kpis
    assert '<span class="stat-value">0</span>' not in kpis


def test_home_shows_no_scan_recorded_for_configured_inventory(tmp_path):
    _, _, client = make_home(tmp_path)
    kpis = home_kpis(client.get("/").text)
    assert kpis.count('class="stat-value">Not known') == 3
    assert client.get("/").text.count("No scan results recorded") == 1
    assert '<span class="stat-value">0</span>' not in kpis


def test_home_inventory_read_error_shows_unknown_not_zero(tmp_path):
    config, _, client = make_home(tmp_path)
    config.inventory.path.write_text("not a valid inventory file\n", encoding="utf-8", newline="\n")
    kpis = home_kpis(client.get("/").text)
    for title in ("Affected findings", "Findings needing review", "Assets with unknown coverage"):
        assert f'<span class="stat-value">Could not check</span><span class="stat-label">{title}</span>' in kpis
    assert client.get("/").text.count("An inventory source could not be read.") == 1
    assert kpis.count('href="/inventory"') == 3
    assert '<span class="stat-value">0</span>' not in kpis
    secondary = home_secondary(client.get("/").text)
    assert secondary.count("Could not check") == 4


def test_home_marks_stale_inventory_counts_with_age_and_warning(tmp_path):
    config, _, client = make_home(tmp_path)
    asset = Asset("a", "Acme", "Widget", "1")
    store = StateStore(config.database_path)
    store.record_scan([QueryResult(asset, (finding(asset, "CVE-2026-2222", A.AFFECTED),), ())])
    old = (utc_now() - timedelta(days=2)).isoformat()
    with store.transaction() as db:
        db.execute("UPDATE runs SET completed_at=?", (old,))
    page = client.get("/").text
    kpis = home_kpis(page)
    assert '<span class="stat-value">1</span><span class="stat-label">Affected findings</span>' in kpis
    assert '<span class="stat-value">Not known</span><span class="stat-label">Findings needing review</span>' in kpis
    assert '<span class="stat-value">0</span>' not in kpis
    assert page.count("come from the last stored result and may be incomplete") == 1
    assert page.count("Stale scan data") == 1
    assert "2 days old" in page and old[:10] in page
    assert "Stale scan data" not in home_secondary(page)


def test_home_keeps_known_findings_when_one_product_has_no_version(tmp_path):
    config, _, client = make_home(tmp_path)
    config.inventory.path.write_text("asset_id,vendor,product,version\na,Acme,Widget,\nb,Acme,Other,1\n",
                                     encoding="utf-8", newline="\n")
    asset = Asset("a", "Acme", "Widget")
    result = QueryResult(asset, (finding(asset, "CVE-2026-2222", A.AFFECTED),
                                 finding(asset, "CVE-2026-2223", A.NEEDS_REVIEW)), (),
                         coverage=A.NEEDS_REVIEW, coverage_reason="Version not known")
    exact = Asset("b", "Acme", "Other", "1")
    StateStore(config.database_path).record_scan([
        result, QueryResult(exact, (finding(exact, "CVE-2026-2224", A.AFFECTED),), ()),
    ])
    page = client.get("/").text
    kpis = home_kpis(page)
    assert '<span class="stat-value">1</span><span class="stat-label">Affected findings</span>' in kpis
    assert '<span class="stat-value">2</span><span class="stat-label">Findings needing review</span>' in kpis
    assert "<rect" in home_severity(page) and "For assets in the current inventory." in home_severity(page)
    assert home_severity(page).count('<td class="num">0</td>') == 5
    assert "1 asset without a conclusive result" in kpis and "coverage was incomplete" not in page


def test_home_scan_read_error_is_unknown_and_does_not_render_zero(tmp_path, monkeypatch):
    _, _, client = make_home(tmp_path)

    def unreadable(_store):
        raise StateError("private scan database detail")

    monkeypatch.setattr(StateStore, "dashboard_snapshot", unreadable)
    page = client.get("/")
    assert page.status_code == 200
    kpis = home_kpis(page.text)
    assert kpis.count('class="stat-value">Could not check') == 3
    assert page.text.count("Scan data could not be checked.") == 1
    assert '<span class="stat-value">0</span>' not in kpis
    assert "No recent deliveries." not in page.text
    assert "private scan database detail" not in page.text


def test_home_attention_count_excludes_sent_and_counts_gave_up_once(tmp_path):
    _, app, client = make_home(tmp_path, watch_enabled=True)
    store = app.extensions["dashboard_watch"]["store"]
    store.initialize()
    with store.transaction() as db:
        db.executemany(
            "INSERT INTO watch_event(id,rule,cve_id,kind,reasons_json,occurrence,initial,created_at) "
            "VALUES(?, 'all', 'CVE-2026-1111', 'match', '[]', ?, 0, ?)",
            [(i, str(i), utc_now().isoformat()) for i in range(1, 6)],
        )
        db.executemany(
            "INSERT INTO watch_delivery(event_id,channel,status,attempts,updated_at) VALUES(?,?,?,?,?)",
            [
                (1, "email", "pending", 0, "2026-11-01T00:00:00+00:00"),
                (2, "email", "sending", 1, "2026-11-01T00:00:00+00:00"),
                (3, "email", "sent", 1, "2026-11-01T00:00:00+00:00"),
                (4, "email", "failed", 99, "2026-11-01T00:00:00+00:00"),
                (5, "email", "ambiguous", 1, "2026-11-01T00:00:00+00:00"),
                (10, "loose", "sent", 1, "2026-11-01T00:00:00+00:00"),
                (11, "loose", "failed", 1, "2026-11-01T00:00:00+00:00"),
            ],
        )
    page = client.get("/").text
    kpis = home_kpis(page)
    assert '<span class="stat-value">4</span><span class="stat-label">Watch deliveries needing attention' in kpis
    for label in ("Waiting", "Sending", "Gave up", "Unsure", "Sent"):
        assert f"email · {label}: 1" in page
    assert "email · Failed: 1" not in page and "loose" not in page
    assert "Accepted by the service does not confirm that a person received it." in page
    assert "Accepted by the service" not in kpis


def test_home_with_no_delivery_rows_does_not_claim_zero_alerts(tmp_path):
    _, app, client = make_home(tmp_path, watch_enabled=True)
    app.extensions["dashboard_watch"]["store"].initialize()
    kpis = home_kpis(client.get("/").text)
    assert "No alert delivery state recorded" in kpis
    assert "Queued 0 · Sending 0" not in kpis


def test_home_delivery_read_error_shows_unknown(tmp_path, monkeypatch):
    _, app, client = make_home(tmp_path, watch_enabled=True)
    store = app.extensions["dashboard_watch"]["store"]

    def unreadable():
        raise StateError("private Watch database detail")

    monkeypatch.setattr(store, "_connect_readonly", unreadable)
    kpis = home_kpis(client.get("/").text)
    assert '<span class="stat-value">Not known</span><span class="stat-label">Watch deliveries needing attention' in kpis
    assert "<h3>CVE watch alerts</h3>" in client.get("/").text
    assert "private Watch database detail" not in client.get("/").text


def test_home_shows_latest_scan_and_a_distinct_later_attempt(tmp_path, monkeypatch):
    monkeypatch.setattr("cvebeacon.state._timestamp", lambda: "2026-02-02T09:00:10+00:00")
    config, _, client = make_home(tmp_path)
    asset = Asset("a", "Acme", "Widget", "1")
    store = StateStore(config.database_path)
    store.record_scan([QueryResult(asset, (finding(asset, "CVE-2026-3333", A.AFFECTED),), ())])
    monkeypatch.setattr("cvebeacon.state._timestamp", lambda: "2026-02-02T09:00:40+00:00")
    attempt = store.start_scan()
    store.finish_scan(attempt, successful=False)
    page = client.get("/").text
    assert 'Last successful full scan</strong> 2026-02-02 09:00:10 UTC' in page
    assert '09:00:40 UTC' in page
    assert 'Latest attempt</a> Failed' in page


def test_home_shows_a_failed_attempt_when_no_scan_run_was_recorded(tmp_path):
    config, _, client = make_home(tmp_path)
    store = StateStore(config.database_path)
    attempt = store.start_scan()
    store.finish_scan(attempt, successful=False)
    page = client.get("/").text
    assert 'Last successful full scan</strong> None recorded' in page
    assert 'Latest attempt</a> Failed' in page


def test_home_status_reports_a_running_attempt(tmp_path):
    config, _, client = make_home(tmp_path)
    StateStore(config.database_path).start_scan()
    page = client.get("/").text
    assert "may be running or interrupted" in page
    assert 'Latest attempt</a> Running' in page


def test_home_does_not_repeat_an_attempt_that_matches_the_latest_scan(tmp_path):
    config, _, client = make_home(tmp_path)
    store = StateStore(config.database_path)
    attempt = store.start_scan()
    asset = Asset("a", "Acme", "Widget", "1")
    store.record_scan(
        [QueryResult(asset, (finding(asset, "CVE-2026-4444", A.AFFECTED),), ())],
        attempt_id=attempt,
    )
    store.finish_scan(attempt, successful=True)
    page = client.get("/").text
    stamp = format_timestamp(store.dashboard_snapshot()["successful"]["completed_at"])
    assert f'Last successful full scan</strong> {stamp}' in page
    assert page.count("Latest attempt") == 1


@pytest.mark.parametrize("initialized", [True, False])
def test_home_context_cache_reuses_one_snapshot_for_thirty_seconds(tmp_path, monkeypatch, initialized):
    config, _, client = make_home(tmp_path)
    if initialized:
        StateStore(config.database_path).initialize()
    original = StateStore.dashboard_snapshot
    calls = 0

    def counted(store, **kwargs):
        nonlocal calls
        calls += 1
        return original(store, **kwargs)

    monkeypatch.setattr(StateStore, "dashboard_snapshot", counted)
    assert client.get("/").status_code == 200
    assert calls == 1
    # Creating the database during the first read changes the cache key.
    assert client.get("/").status_code == 200
    assert calls == (1 if initialized else 2)
    assert client.get("/").status_code == 200
    assert calls == (1 if initialized else 2)


@pytest.mark.parametrize("source", ["managed", "web"])
def test_home_cache_invalidates_when_inventory_source_is_added_replaced_or_removed(
    tmp_path, monkeypatch, source
):
    config, _, client = make_home(tmp_path, web_snapshots=source == "web")
    original = StateStore.dashboard_snapshot
    calls = 0

    def counted(store, **kwargs):
        nonlocal calls
        calls += 1
        return original(store, **kwargs)

    monkeypatch.setattr(StateStore, "dashboard_snapshot", counted)
    assert client.get("/").status_code == 200
    assert calls == 1
    previous_key = home_cache_key(config)

    if source == "managed":
        directory = config.inventory_directory
        private_directory(directory, owner_only=True)
        path = directory / f"{client_key('Extra')}.json"
        def save(asset_id, product):
            content = json.dumps(
                [asdict(Asset(asset_id, "Acme", product, "1", client="Extra"))]
            ).encode("utf-8")
            if path.exists():
                path.write_bytes(content)
            else:
                replace_bytes(path, content)
    else:
        directory = config.database_path.parent / "web-inventory"
        private_directory(directory, owner_only=True)
        path = directory / "change.json"
        def save(asset_id, product):
            content = json.dumps({"asset_id": asset_id, "product": product}).encode("utf-8")
            if path.exists():
                path.write_bytes(content)
            else:
                save_allowlist(path, {"asset_id": asset_id, "product": product})

    directory_stamp = directory.stat()

    def keep_directory_stamp():
        os.utime(directory, ns=(directory_stamp.st_atime_ns, directory_stamp.st_mtime_ns))

    save("extra", "Widget")
    keep_directory_stamp()
    assert home_cache_key(config) != previous_key
    assert client.get("/").status_code == 200
    assert calls == 2
    previous_key = home_cache_key(config)
    save("replacement", "Different widget")
    keep_directory_stamp()
    assert home_cache_key(config) != previous_key
    assert client.get("/").status_code == 200
    assert calls == 3
    previous_key = home_cache_key(config)
    path.unlink()
    keep_directory_stamp()
    assert home_cache_key(config) != previous_key
    assert client.get("/").status_code == 200
    assert calls == 4


def test_home_cache_key_ignores_only_empty_write_ahead_logs(tmp_path):
    config, _, _ = make_home(tmp_path)
    wal = config.database_path.with_name(config.database_path.name + "-wal")
    original = home_cache_key(config)
    wal.touch()
    assert home_cache_key(config) == original
    wal.write_bytes(b"changed")
    assert home_cache_key(config) != original


def test_home_cache_key_includes_inventory_reader_settings(tmp_path):
    config, _, _ = make_home(tmp_path, web_snapshots=True)
    original_key = home_cache_key(config)
    changed_inventory = replace(config.inventory, delimiter=";")
    changed_config = replace(config, inventory=changed_inventory)
    assert home_cache_key(changed_config) != original_key


def test_home_cache_key_includes_vulncheck_becoming_active(tmp_path):
    config, _, client = make_home(tmp_path, vulncheck_key_file="vulncheck.key")
    asset = Asset("a", "Acme", "Widget", "1")
    vulnerability = Vulnerability(
        "CVE-2026-5555", summary="Synthetic finding", cvss_score=8.0,
        cisa_kev=False, eu_kev=False, vulncheck_kev=True,
    )
    StateStore(config.database_path).record_scan([QueryResult(
        asset, (Finding(asset, vulnerability, A.AFFECTED, "high", "Synthetic evidence"),), ()
    )])
    page = client.get("/")
    assert "VulnCheck KEV CVE" not in home_secondary(page.text)
    assert config.vulncheck_active() is False

    (tmp_path / "vulncheck.key").write_text(
        "test-token\n", encoding="utf-8", newline="\n",
    )
    assert config.vulncheck_active() is True
    secondary = home_secondary(client.get("/").text)
    assert "VulnCheck KEV CVE" in secondary
    assert ('<strong class="home-secondary-value">1</strong>'
            '<span class="home-secondary-label">VulnCheck KEV CVE</span>') in secondary


@pytest.mark.parametrize("next_key", ["before", "after"])
def test_home_cache_discards_a_mixed_read_under_both_keys(next_key):
    cache = HomeContextCache()
    revision = "before"

    def build():
        nonlocal revision
        revision = "after"
        return "mixed"

    assert cache.get(lambda: revision, build) == "mixed"
    revision = next_key
    assert cache.get(lambda: revision, lambda: "fresh") == "fresh"


def test_home_cache_expires_and_failed_refresh_does_not_reuse_old_value():
    now = [0.0]
    cache = HomeContextCache(ttl_seconds=30, clock=lambda: now[0])
    assert cache.get("config", lambda: "first") == "first"
    assert cache.get("config", lambda: "unused") == "first"
    now[0] = 31.0

    def failed_refresh():
        raise StateError("refresh failed")

    with pytest.raises(StateError):
        cache.get("config", failed_refresh)
    assert cache.get("config", lambda: "fresh") == "fresh"


_POSIX_PERMISSIONS = pytest.mark.skipif(
    os.name == "nt" or (hasattr(os, "geteuid") and os.geteuid() == 0),
    reason="needs POSIX permission checks as a non-root user",
)
_COULD_NOT_CHECK = '<span class="stat-value">Could not check</span>'


@_POSIX_PERMISSIONS
def test_unreadable_web_snapshot_directory_shows_could_not_check(tmp_path):
    config, _, client = make_home(tmp_path, web_snapshots=True)
    _record_one_affected(config)
    directory = config.database_path.parent / "web-inventory"
    _write_web_snapshot(directory)
    assert _COULD_NOT_CHECK not in home_kpis(client.get("/").text)
    directory.chmod(0)
    try:
        kpis = home_kpis(client.get("/").text)
    finally:
        directory.chmod(0o700)
    assert kpis.count(_COULD_NOT_CHECK) == 3


@_POSIX_PERMISSIONS
@pytest.mark.parametrize("mode", [0o000, 0o300])
def test_snapshot_directory_created_unlistable_bypasses_the_cache(tmp_path, mode):
    config, _, client = make_home(tmp_path, web_snapshots=True)
    _record_one_affected(config)
    kpis = home_kpis(client.get("/").text)
    assert _COULD_NOT_CHECK not in kpis

    directory = config.database_path.parent / "web-inventory"
    directory.mkdir()
    directory.chmod(mode)
    try:
        page = client.get("/")
    finally:
        directory.chmod(0o700)
    assert page.status_code == 200
    kpis = home_kpis(page.text)
    assert kpis.count(_COULD_NOT_CHECK) == 3
    assert '<span class="stat-value">1</span><span class="stat-label">Affected findings</span>' not in kpis


@_POSIX_PERMISSIONS
def test_unsearchable_web_snapshot_directory_shows_could_not_check_on_cards_and_checklist(tmp_path):
    config, _, client = make_home(tmp_path, web_snapshots=True)
    _record_one_affected(config)
    directory = config.database_path.parent / "web-inventory"
    _write_web_snapshot(directory)
    page = client.get("/")
    assert _COULD_NOT_CHECK not in home_kpis(page.text)
    assert "Inventory information could not be read." not in page.text

    directory.chmod(0o400)
    try:
        page = client.get("/")
    finally:
        directory.chmod(0o700)
    assert page.status_code == 200
    assert home_kpis(page.text).count(_COULD_NOT_CHECK) == 3
    assert "Inventory information could not be read." in page.text
    assert '<li class="setup-step setup-unknown" id="setup-inventory">' in page.text


@_POSIX_PERMISSIONS
def test_inventory_categories_hides_partial_counts_for_unreadable_managed_file(tmp_path):
    config, _, client = make_home(tmp_path)
    _record_one_affected(config)
    private_directory(config.inventory_directory, owner_only=True)
    path = config.inventory_directory / "unassigned.json"
    replace_bytes(path, json.dumps(
        [asdict(Asset("web", "Acme", "Widget", "1", category="Web"))]
    ).encode("utf-8"))
    page = client.get("/")
    assert "Web: 1 asset</li>" in inventory_categories(page.text)

    path.chmod(0)
    try:
        page = client.get("/")
    finally:
        path.chmod(0o600)
    assert page.status_code == 200
    assert home_kpis(page.text).count(_COULD_NOT_CHECK) == 3
    categories = inventory_categories(page.text)
    assert "Could not check." in categories
    assert "Web: 1" not in categories and "Uncategorized:" not in categories


@_POSIX_PERMISSIONS
def test_unreadable_managed_inventory_directory_shows_could_not_check(tmp_path):
    config, _, client = make_home(tmp_path)
    _record_one_affected(config)
    private_directory(config.inventory_directory, owner_only=True)
    assert _COULD_NOT_CHECK not in home_kpis(client.get("/").text)
    config.inventory_directory.chmod(0)
    try:
        response = client.get("/")
    finally:
        config.inventory_directory.chmod(0o700)
    assert response.status_code == 200
    assert home_kpis(response.text).count(_COULD_NOT_CHECK) == 3


@_POSIX_PERMISSIONS
def test_inventory_file_that_becomes_unreadable_bypasses_the_cache(tmp_path):
    config, _, client = make_home(tmp_path)
    _record_one_affected(config)
    assert _COULD_NOT_CHECK not in home_kpis(client.get("/").text)
    inventory = tmp_path / "inventory.csv"
    inventory.chmod(0)
    try:
        kpis = home_kpis(client.get("/").text)
    finally:
        inventory.chmod(0o600)
    assert kpis.count(_COULD_NOT_CHECK) == 3


def test_home_status_and_next_step_precede_counts_and_setup_follows_results(tmp_path):
    config, _, client = make_home(tmp_path)
    _record_one_affected(config)
    page = client.get("/").text
    order = ["Last successful full scan", "Latest attempt", 'href="#getting-started"',
             'id="home-kpis"', "Recent changes", "Notification delivery",
             'id="home-severity-chart-card"', 'id="home-coverage-chart-card"',
             "Source observations", "Inventory categories",
             'id="getting-started"']
    positions = [page.index(label) for label in order]
    assert positions == sorted(positions)
    assert "Next step" in page[:positions[3]]
    assert "Make a backup" not in page[:positions[3]]


def test_home_first_scan_has_one_action_and_no_repeated_scan_prompts(tmp_path):
    _, _, client = make_home(tmp_path)
    page = client.get("/").text
    intro = page.split("<h1>Home</h1>")[1].split('class="callout-body"')[1].split("</div>")[0]
    assert intro.count("<a ") == 1
    assert 'href="/operations/">View operations</a>' in intro
    assert page.count("No scan results recorded") == 1
    assert "No scan recorded" not in page
    assert "No source observations recorded" not in page


def test_empty_managed_inventory_omits_empty_delivery_card(tmp_path):
    config, _, _ = make_home(tmp_path, inventory=False, watch_enabled=True)
    config = replace(config, managed_inventory_explicit=True, watch=replace(config.watch, enabled=False))
    page = dashboard.create_app(config).test_client().get("/")
    assert page.status_code == 200 and "No inventory is set up yet" in page.text
    assert "Notification delivery" not in page.text


@pytest.mark.parametrize("reason", ["old", "failed", "both"])
def test_home_one_warning_and_no_false_zeroes(tmp_path, reason):
    config, _, client = make_home(tmp_path)
    store = StateStore(config.database_path)
    store.record_scan([QueryResult(Asset("a", "Acme", "Widget", "1"), (), ())])
    if reason != "failed":
        with store.transaction() as db:
            db.execute("UPDATE runs SET completed_at=?", ((utc_now() - timedelta(days=2)).isoformat(),))
    if reason != "old":
        store.finish_scan(store.start_scan(), successful=False)
    page = client.get("/").text
    assert page.count('role="alert"') == 1
    assert page.count("Stale scan data") == int(reason != "failed")
    assert page.count("No scan result was saved.") == int(reason != "old")
    assert home_kpis(page).count('class="stat-value">Not known<') == 3
    assert home_secondary(page).count('class="home-secondary-value">Not known<') == 3
    assert 'class="home-secondary-value">1<' in home_secondary(page)
    assert "<rect" not in home_severity(page)


def test_home_separates_scan_and_watch_channels_and_excludes_notices(tmp_path):
    config, app, client = make_home(tmp_path, watch_enabled=True)
    asset = Asset("a", "Acme", "Widget", "1")
    state = StateStore(config.database_path)
    _, ids = state.record_scan([QueryResult(asset, (finding(asset, "CVE-2026-1111", A.AFFECTED),), ())],
                               channels=("alpha", "zulu"))
    state.mark_delivery("alpha", ids, accepted=True)
    state.mark_delivery("zulu", ids, accepted=False)
    watch = app.extensions["dashboard_watch"]["store"]
    watch.initialize()
    with watch.transaction() as db:
        for i, (channel, kind, status) in enumerate([
            ("mail", "match", "sent"), ("web", "match", "failed"),
            ("notice", "reported", "failed"), ("digest", "match", "failed"),
        ], 1):
            db.execute("INSERT INTO watch_event(id,rule,cve_id,kind,reasons_json,occurrence,initial,created_at) "
                       "VALUES(?, 'all', 'CVE-2026-1111', ?, '[]', ?, 0, ?)", (i, kind, str(i), utc_now().isoformat()))
            db.execute("INSERT INTO watch_delivery(event_id,channel,status,attempts,updated_at) VALUES(?,?,?,?,?)",
                       (i, channel, status, 99 if i == 4 else 1, utc_now().isoformat()))
    section = client.get("/").text.split("Notification delivery")[1].split("</section>")[0]
    assert "Scan alerts" in section and "CVE watch alerts" in section
    assert section.index("zulu · Failed") < section.index("alpha · Accepted by the service")
    assert section.index("web · Failed") < section.index("mail · Sent")
    assert "digest · Gave up" in section and "notice ·" not in section
    assert 'href="/watch/events?state=failed&amp;channel=web">web · Failed: 1</a>' in section
    assert 'href="#recent-deliveries">zulu · Failed: 1</a>' in section
    assert 'class="table-dense review-table" role="table"' in section
    for label in ("Channel", "State", "Asset / advisory", "Attempts", "Updated"):
        assert f'data-label="{label}"' in section


def test_watch_only_starts_with_inventory_notice_and_keeps_watch_counts(tmp_path):
    _, app, client = make_home(tmp_path, inventory=False, watch_enabled=True)
    store = app.extensions["dashboard_watch"]["store"]
    store.initialize()
    with store.transaction() as db:
        db.execute("INSERT INTO watch_event(id,rule,cve_id,kind,reasons_json,occurrence,initial,created_at) "
                   "VALUES(1, 'all', 'CVE-2026-1234', 'match', '[]', '1', 0, ?)", (utc_now().isoformat(),))
        db.execute("INSERT INTO watch_delivery(event_id,channel,status,updated_at) VALUES(1,'mail','pending',?)",
                   (utc_now().isoformat(),))
    text = client.get("/").text
    assert text.index("No inventory is set up yet.") < text.index('id="home-kpis"') < text.index('id="getting-started"')
    assert "mail · Waiting" in text
    assert "Add inventory to see" not in text and "No scan recorded" not in text


def test_unknown_catalog_totals(tmp_path):
    config, _, client = make_home(tmp_path)
    asset = Asset("a", "Acme", "Widget", "1")
    StateStore(config.database_path).record_scan([
        QueryResult(asset, (finding(asset, "CVE-2026-0001", A.AFFECTED),), ()),
    ])
    assert client.get("/").text.count("listed · 1 unknown") >= 2
    assert "listed · 1 unknown" in client.get("/findings").text


def test_home_latest_attempt_explains_missing_result_and_incomplete_scan(tmp_path):
    config, _, client = make_home(tmp_path)
    store = StateStore(config.database_path)
    store.finish_scan(store.start_scan(), successful=False)
    with store.transaction() as db:
        db.execute("UPDATE scan_attempts SET message='/private/path alerts@example.com'")
    page = client.get("/").text
    status = page.split('id="home-kpis"')[0]
    assert "No scan result was saved." in status
    assert "or coverage was incomplete" not in status
    assert 'href="/operations/">Latest attempt</a> Failed' in status
    assert "/private/path" not in page and "alerts@example.com" not in page
    assert "Scan activity" not in page
    attempt = store.start_scan()
    store.record_scan([], inventory_incomplete=True, attempt_id=attempt)
    store.finish_scan(attempt, successful=False)
    status = client.get("/").text.split('id="home-kpis"')[0]
    assert "Scan coverage was incomplete." in status
    assert 'href="/sources">Latest attempt</a> Failed' in status
    assert "No scan result was saved." not in status
    attempt = store.start_scan()
    store.record_scan([], attempt_id=attempt)
    store.finish_scan(attempt, successful=False)
    status = client.get("/").text.split('id="home-kpis"')[0]
    assert "Scan saved. A later step failed." in status
    assert "coverage was incomplete" not in status


@pytest.fixture
def fixed_home_clock(monkeypatch):
    class FixedClock(datetime):
        @classmethod
        def now(cls, tz=None):
            return cls(2026, 2, 2, 14, tzinfo=tz)

    for module in (dashboard_setup, dashboard):
        monkeypatch.setattr(module, "datetime", FixedClock)
    monkeypatch.setattr("cvebeacon.state._timestamp", lambda: "2026-02-02T11:00:00+00:00")


def test_home_watch_only_sync_and_failure_are_safe(tmp_path, fixed_home_clock):
    _, app, client = make_home(tmp_path, inventory=False, watch_enabled=True)
    watch = app.extensions["dashboard_watch"]["store"]
    watch.initialize()
    watch.set_metadata({"last_sync_at": "2026-02-02T09:05:00+00:00"})
    assert "Result unknown · 2026-02-02 09:05 UTC" in client.get("/").text
    watch.set_metadata({"last_sync_failures": "",
                        "sync_nvd_error": "alerts@example.com"})
    status = client.get("/").text.split('id="home-kpis"')[0]
    assert "Last Watch sync" in status and "Finished · 2026-02-02 09:05 UTC" in status
    watch.set_metadata({"last_sync_failures": "nvd,/private/path"})
    page = client.get("/").text
    status = page.split('id="home-kpis"')[0]
    assert "Failed · 2026-02-02 09:05 UTC" in status and "Could not update NVD" in status
    assert 'href="/watch"' in status
    assert "alerts@example.com" not in page and "/private/path" not in page
    watch.set_metadata({"last_sync_at": "/private/time"})
    assert "/private/time" not in client.get("/").text


def test_baseline_checklist_follows_the_next_sync(tmp_path, fixed_home_clock):
    import httpx
    from watch_support import mock_client, nvd_page, write_config
    from cvebeacon.watch.sync import sync_watch

    config = write_config(tmp_path, inventory=False)
    now = datetime.fromisoformat("2026-02-02T09:05:00+00:00")
    app = dashboard.create_app(config)
    try:
        client = app.test_client()
        with mock_client(lambda _: httpx.Response(200, json=nvd_page([]))) as http:
            assert sync_watch(config, http, clock=lambda: now).baseline
            assert "Starting point set" in client.get("/").text
            assert not sync_watch(config, http, clock=lambda: now + timedelta(hours=1)).failures
        home = client.get("/").text
        assert 'setup-done" id="setup-sources"' in home and "Finish the first Watch download" not in home
        with mock_client(lambda _: httpx.Response(503)) as http:
            assert sync_watch(config, http, clock=lambda: now + timedelta(hours=2)).failures == ("nvd",)
        assert "The last sync failed for: nvd" in client.get("/").text
    finally:
        app.extensions["dashboard_jobs"].shutdown()


def test_watch_pages_distinguish_source_results_during_nvd_outage(tmp_path, fixed_home_clock):
    import httpx
    from watch_support import mock_client, write_config
    from cvebeacon.sources.kev import CISA_URL, EU_URL
    from cvebeacon.watch.sync import sync_watch

    config = write_config(tmp_path, inventory=False, sources=("nvd", "cisa_kev", "eu_kev"))
    now = datetime.fromisoformat("2026-02-02T09:05:00+00:00")

    def handler(request):
        if str(request.url).startswith(CISA_URL):
            return httpx.Response(200, json={"count": 0, "vulnerabilities": []})
        return httpx.Response(500 if str(request.url).startswith(EU_URL) else 503)

    with mock_client(handler) as http:
        sync_watch(config, http, clock=lambda: now - timedelta(hours=1))
        sync_watch(config, http, clock=lambda: now)
    app = dashboard.create_app(config)
    try:
        client = app.test_client()
        home = client.get("/").text.split('id="home-kpis"')[0]
        assert "Could not update NVD, EU KEV" in home
        assert "Updated CISA KEV" in home
        overview = client.get("/watch").text
        assert "These sources did not finish: nvd,eu_kev." in overview
        assert "nvd: HTTP 503" in overview and "eu_kev: HTTP 500" in overview
        assert ">OK</span>" in overview.split('<td role="cell" data-label="Source">cisa_kev</td>')[1].split("</tr>")[0]
        assert "CISA 0, EU Unknown (not synced yet)" in overview
    finally:
        app.extensions["dashboard_jobs"].shutdown()


def test_home_last_delivery_failure_only_counts_outstanding_alerts(tmp_path, fixed_home_clock):
    config, app, _ = make_home(tmp_path, watch_enabled=True)
    store = StateStore(config.database_path)
    asset = Asset("a", "Acme", "Widget", "1")
    _, ids = store.record_scan([QueryResult(asset, (finding(asset, "CVE-2026-1111", A.AFFECTED),), ())],
                               channels=("teams",))
    store.mark_delivery("teams", ids, accepted=False, error="alerts@example.com")
    watch = app.extensions["dashboard_watch"]["store"]
    watch.initialize()
    with watch.transaction() as db:
        for i, kind in enumerate(("match", "reported"), 1):
            db.execute("INSERT INTO watch_event(id,rule,cve_id,kind,reasons_json,occurrence,initial,created_at) "
                       "VALUES(?, 'all', 'CVE-2026-1111', ?, '[]', ?, 0, '2026-02-01T10:00:00+00:00')",
                       (i, kind, str(i)))
            db.execute("INSERT INTO watch_delivery(event_id,channel,status,attempts,last_error,updated_at) "
                       "VALUES(?,'teams','failed',10,'/private/path',?)", (i, f"2026-02-02T1{i+1}:00:00+00:00"))

    def configured(scan, watch):
        channels = () if watch is None else (ChannelConfig("teams", "webhook", enabled=watch),)
        current = replace(config, teams=replace(config.teams, enabled=scan),
                          watch=replace(config.watch, channels=channels))
        return dashboard.create_app(current).test_client()

    for enabled in (False, None):
        page = configured(scan=False, watch=enabled).get("/").text
        assert "Last delivery failure" not in page and 'role="alert"' not in page.split('id="home-kpis"')[0]
        assert "teams · Failed: 1" in page and "teams · Gave up: 1" in page
        assert "Scan alert not sent · 2026-02-02 11:00 UTC" in configured(scan=True, watch=enabled).get("/").text
    client = configured(scan=True, watch=True)

    def status():
        page = client.get("/").text
        assert "/private/path" not in page and "alerts@example.com" not in page
        return page.split('id="home-kpis"')[0]

    assert "Last delivery failure" in status() and "Watch retries stopped · 2026-02-02 12:00 UTC" in status()
    assert 'href="/watch/events?state=given_up"' in status()
    with watch.transaction() as db:
        db.execute("UPDATE watch_delivery SET status='sent' WHERE event_id=1")
    assert "Scan alert not sent · 2026-02-02 11:00 UTC" in status()
    assert 'href="/operations/"' in status()
    assert "Last delivery failure" not in configured(scan=False, watch=True).get("/").text
    store.mark_delivery("teams", ids, accepted=True)
    assert "Last delivery failure" not in status()
