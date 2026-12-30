"""The operator can identify the affected software and follow the evidence."""

from html import unescape
import re
from urllib.parse import parse_qs, urlsplit

import pytest

from cvebeacon.models import Applicability, Asset, Finding, HealthStatus, QueryResult, Vulnerability
from cvebeacon.state import StateStore
from test_dashboard import result
from test_dashboard_accounts import accounts  # noqa: F401
from test_dashboard_decisions import CVE, dismiss, ready  # noqa: F401
from test_dashboard_inventory import add, deployment  # noqa: F401
from test_dashboard_home_metrics import make_home, _no_host_scheduler  # noqa: F401


def sample(tmp_path):
    config, _, client = make_home(tmp_path)
    rows = ["asset_id,vendor,product,version,system_id,client"]
    results = []
    for i, score in enumerate([9.8, 4.2, 8.5, 6.1, 10.0]):
        asset = Asset(f"ref-{i}", "Acme", "Mail & Files", "4", system_id=f"desk-{i}", client="North")
        rows.append(f"ref-{i},Acme,Mail & Files,4,desk-{i},North")
        vuln = Vulnerability(f"CVE-2026-123{i}", cvss_score=score, cisa_kev=i == 1)
        status = Applicability.NOT_AFFECTED if i == 4 else Applicability.AFFECTED
        finding = Finding(asset, vuln, status, "high", f"Version evidence <{i}>")
        results.append(QueryResult(asset, (finding,), ()))
    config.inventory.path.write_text("\n".join(rows) + "\n", encoding="utf-8")
    StateStore(config.database_path).record_scan(results)
    return config, client


def attention(client):
    page = client.get("/")
    assert page.status_code == 200 and 'id="attention"' in page.text
    return unescape(page.text.split('id="attention"', 1)[1].split("</section>", 1)[0])


def test_attention_is_bounded_ranked_and_linked_to_the_exact_result(tmp_path):
    _, client = sample(tmp_path)
    panel = attention(client)
    assert panel.index("desk-1") < panel.index("desk-0") < panel.index("desk-2")
    assert "desk-3" not in panel and "desk-4" not in panel
    assert "Known exploitation" in panel and "4 open" in panel
    link = re.search(r'href="([^"]*exact_asset=ref-1[^"]*)"', panel)[1]
    assert parse_qs(urlsplit(link).query)["exact_advisory"] == ["CVE-2026-1231"]
    page = client.get(link).text
    assert "CVE-2026-1231" in page and "CVE-2026-1230" not in page
    assert page.index("Next step") < page.index('id="f-asset"')
    assert "Version evidence &lt;1&gt;" in page.split('class="row-details"')[0]


def test_held_attention_link_explains_a_reassigned_asset(tmp_path):
    config, client = sample(tmp_path)
    panel = attention(client)
    link = re.search(r'href="([^"]*exact_asset=ref-1[^"]*)"', panel)[1]
    asset = Asset("ref-1", "Other", "New software", "9", client="South", system_id="desk-7")
    config.inventory.path.write_text("asset_id,vendor,product,version,system_id,client\n"
                                     "ref-1,Other,New software,9,desk-7,South\n")
    item = Finding(asset, Vulnerability("CVE-2026-1231"), Applicability.AFFECTED, "high", "New evidence")
    StateStore(config.database_path).record_scan([QueryResult(asset, (item,), ())])
    page = client.get(link)
    assert page.status_code == 410 and "Refresh Home" in page.text
    assert "New evidence" not in page.text and "Imported results" not in page.text
    assert "New software" in attention(client)


def test_asset_names_preserve_ids_and_historical_ownership(tmp_path):
    config, client = sample(tmp_path)
    assets = client.get("/assets?q=ref-2").text
    assert '>Acme Mail &amp; Files</a>' in assets and "desk-2" in assets and "ref-3" not in assets
    detail = client.get("/asset?asset_id=ref-2").text
    assert "<h1>Acme Mail &amp; Files</h1>" in detail and "North" in detail
    assert detail.index("Findings for this asset") < detail.index("Source observations")
    assert 'href="/history?asset=ref-2"' in detail
    config.inventory.path.write_text("asset_id,vendor,product,version,client\nref-2,New,App,9,South\n")
    history = client.get("/history?asset=ref-2").text
    assert 'name="asset" value="ref-2" maxlength="8192"' in history
    assert "Mail &amp; Files" in history and "North" in history and "South" not in history
    assert "CVE-2026-1232" not in attention(client)


def test_dismissed_work_leaves_attention_but_stays_in_totals(ready):
    _, _, _, client = ready
    assert CVE in attention(client)
    dismiss(client)
    assert CVE not in attention(client)
    assert "1 dismissed finding" in client.get("/").text


def test_partial_and_retained_results_call_for_verification(tmp_path):
    config, _, client = make_home(tmp_path)
    store = StateStore(config.database_path)
    store.record_scan([result(health=HealthStatus.DEGRADED)])
    assert "Check partial result" in attention(client)
    store.record_scan([result()])
    store.record_scan([result(status=Applicability.NOT_AFFECTED, health=HealthStatus.FAILED)])
    panel = attention(client)
    assert "Verify earlier finding" in panel and "CVE-2026-1234" in panel
    assert "No open" not in panel


def test_unscanned_inventory_has_no_false_clear_message(tmp_path):
    _, _, client = make_home(tmp_path)
    text = client.get("/").text
    assert "No scan results recorded" in text and "0 open" not in text
    assert "Acme Widget" in client.get("/findings?view=coverage").text


def test_daily_navigation_and_findings_put_results_before_secondary_detail(tmp_path):
    _, client = sample(tmp_path)
    page = client.get("/findings").text
    nav = page.split('id="sidebar"', 1)[1].split("</nav>", 1)[0]
    assert nav.index(">Findings<") < nav.index(">CVE explorer<")
    assert nav.index(">Assets<") < nav.index(">Sites<")
    assert "Acme Mail &amp; Files" in page and "desk-1" in page
    assert "Known exploitation" in page


def test_client_priorities_use_the_whole_successful_scan_and_keep_scope(deployment, monkeypatch):
    from cvebeacon import dashboard_inventory

    reads = []
    original = dashboard_inventory.client_highlights

    def track(path, scan, name, **options):
        reads.append((name, scan.run_id))
        return original(path, scan, name, **options)

    monkeypatch.setattr(dashboard_inventory, "client_highlights", track)
    config, _, _, client = deployment
    detail = add(client, "North")
    asset = Asset("opaque", "Acme", "Mail", "7", client="North")
    other = Asset("elsewhere", "Else", "Browser", "8", client="South")

    def record(target, number, exploited=False):
        vuln = Vulnerability(f"CVE-2026-{number:04d}", cisa_kev=exploited, cvss_score=7.0)
        return Finding(target, vuln, Applicability.AFFECTED, "high", "Version matches")

    findings = tuple(record(asset, i) for i in range(100)) + (record(asset, 9999, True),)
    # The scan ID can contain the same digits as the other client's CVE.
    run = "09664e80-432d-4cb5-8080-d80b7c6dc870"
    StateStore(config.database_path).record_scan([
        QueryResult(asset, findings, ()), QueryResult(other, (record(other, 8080, True),), ()),
    ], run_id=run)
    text = client.get(detail).text
    block = text.split('id="scan-highlights"', 1)[1].split("</ol>", 1)[0]
    assert block.index("CVE-2026-9999") < block.index("CVE-2026-0000")
    assert "Acme Mail" in block and "Known exploitation" in block
    assert "CVE-2026-8080" not in block and "elsewhere" not in block
    link = unescape(re.search(r'href="([^"]*exact_advisory=CVE-2026-9999[^"]*)"', block)[1])
    assert parse_qs(urlsplit(link).query)["scan_client"] == ["North"]
    assert parse_qs(urlsplit(link).query)["scan_run"] == [run]
    page = client.get(link).text
    assert "Version matches" in page and "CVE-2026-8080" not in page
    assert "CVE-2026-9999" in client.get(detail).text and len(reads) == 1
    StateStore(config.database_path).record_scan([QueryResult(asset, (record(asset, 1234),), ())])
    stale = client.get(link)
    assert stale.status_code == 410 and "A newer scan" in stale.text
    refreshed = client.get(detail).text
    assert "CVE-2026-1234" in refreshed and "CVE-2026-9999" not in refreshed
    assert len(reads) == 2 and reads[0][1] != reads[1][1]


@pytest.mark.parametrize("entry", [
    {"hostname": "portal.example"},
    {"hostname": "Portal.EXAMPLE."},
    {"url": "https://Portal.Example:8443/private-path"},
])
def test_web_system_label_uses_only_the_matching_saved_site(tmp_path, entry):
    from cvebeacon import web_assets
    from cvebeacon.web_inventory import web_system_id

    config, _, client = make_home(tmp_path)
    site = "portal.example"
    key = web_system_id("North", site)
    path, _ = web_assets.paths(config, "North")
    web_assets.save_allowlist(path, {"client": "North", "assets": [
        {"url": "invalid"}, entry, {"hostname": "unrelated.example"},
    ]})
    config.inventory.path.write_text(
        f"asset_id,vendor,product,version,system_id,client\nref,Acme,Mail,4,{key},North\n")
    for url in ("/assets", "/asset?asset_id=ref", "/findings?view=coverage"):
        text = client.get(url).text
        assert site in text and "unrelated.example" not in text and "private-path" not in text
    assert key in client.get("/asset?asset_id=ref").text
    for url in ("/assets?q=PORTAL", "/findings?view=coverage&q=PORTAL", "/findings?view=coverage&system_id=portal"):
        assert "Acme Mail" in client.get(url).text, url
    asset = Asset("ref", "Acme", "Mail", "4", system_id=key, client="North")
    finding = Finding(asset, Vulnerability("CVE-2026-1234"), Applicability.AFFECTED, "high", "Version matches")
    StateStore(config.database_path).record_scan([QueryResult(asset, (finding,), ())])
    for url in ("/findings?q=portal.example", "/findings?system_id=PORTAL", f"/findings?system_id={key}"):
        assert "CVE-2026-1234" in client.get(url).text, url
    assert "CVE-2026-1234" not in client.get("/findings?q=unrelated.example").text
    for url in ("/history?asset=ref", "/event/1"):
        page = client.get(url)
        assert page.status_code == 200 and site in page.text and "unrelated.example" not in page.text
    web_assets.save_allowlist(path, {"client": "North", "assets": []})
    text = client.get("/assets").text
    assert site not in text and key in text
    assert "CVE-2026-1234" not in client.get("/findings?q=portal.example").text
