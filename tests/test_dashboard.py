from contextlib import closing
from dataclasses import replace
from datetime import timedelta
from io import BytesIO
import json
import re

import pytest
from openpyxl import load_workbook

from cvebeacon import cli, dashboard
from cvebeacon.applicability import VERSION_UNKNOWN_REASON
from cvebeacon.config import load_config
from cvebeacon.errors import CVEBeaconError, SourceError
from cvebeacon.models import Applicability as A, Asset, Evidence, Finding, HealthStatus as H, QueryResult, SourceHealth, Vulnerability, utc_now
from cvebeacon.state import StateStore


def dashboard_config(tmp_path):
    path = tmp_path / "config.toml"
    path.write_text("[inventory]\npath='inventory.csv'\n[state]\ndatabase='state.db'\n[output]\ndirectory='reports'\n[sources]\n" +
                    "\n".join(f"{name}_enabled=false" for name in ("nvd", "cve", "euvd", "cisa_kev", "eu_kev", "epss")), encoding="utf-8")
    (tmp_path / "inventory.csv").write_text("asset_id,vendor,product,version\na,Acme,Widget,1\n", encoding="utf-8")
    return load_config(path)


@pytest.fixture
def setup(tmp_path):
    config = dashboard_config(tmp_path)
    store = StateStore(config.database_path)
    app = dashboard.create_app(config)
    return config, store, app.test_client()


def result(*, status=A.AFFECTED, health=H.OK, text="Exact source evidence"):
    asset = Asset("a", "Acme", "Widget", "1")
    item = Finding(asset, Vulnerability("CVE-2026-1234", summary=text, cvss_score=9.1, epss_score=.8, cisa_kev=True, eu_kev=None),
                   status, "high", text, (Evidence("cve_list", "cna", text, source_url="javascript:alert(1)", details={"text": text}),))
    return QueryResult(asset, (item,), (SourceHealth("cve_list", health, utc_now(), text),),
                       A.COVERAGE_UNKNOWN if health != H.OK else None, "Unresolved source coverage" if health != H.OK else None)


def post(client, url, **values):
    response = client.get(url)
    assert response.status_code == 200
    token = re.search(r'name="csrf" value="([^"]+)"', response.text)[1]
    return client.post(url, data={"csrf": token, **values})


def dump(store):
    store.initialize()
    with closing(store._connect()) as db:
        return list(db.iterdump())


@pytest.mark.parametrize("mode,fields,path", [("package", {"ecosystem": "PyPI", "product": "requests", "version": "2.31.0"}, "ecosystem"),
    ("purl", {"purl": "pkg:pypi/requests@2.31.0"}, "purl")])
def test_package_manual_modes_preserve_state(setup, monkeypatch, mode, fields, path):
    _, store, client = setup
    store.record_scan([result()])
    before = dump(store)
    def query(config, assets):
        assert assets[0].identity_path == path
        vuln = Vulnerability(advisory_id="GHSA-test-only", aliases=("PYSEC-2099-1",), fixed_versions=("2.32.0",))
        return [QueryResult(assets[0], (Finding(assets[0], vuln, A.AFFECTED, "high", "package evidence"),), ())]
    monkeypatch.setattr(cli, "_run_query", query)
    response = post(client, "/query?mode=" + mode, mode=mode, **fields)
    assert response.status_code == 200
    assert "GHSA-test-only" in response.text and "PYSEC-2099-1" in response.text and "2.32.0" in response.text
    assert dump(store) == before


@pytest.mark.parametrize("query,expected", [("category=library&system_id=group&ecosystem=PyPI", True),
    ("advisory=GHSA-test-only", True), ("cve=2099-1234", True), ("purl=requests", True), ("category=firewall", False)])
def test_package_filters_and_aliases(setup, query, expected):
    _, store, client = setup
    asset = Asset("a", product="requests", version="1", ecosystem="PyPI", purl="pkg:pypi/requests@1", category="library", system_id="group")
    vuln = Vulnerability(advisory_id="GHSA-test-only", aliases=("CVE-2099-1234",))
    store.record_scan([QueryResult(asset, (Finding(asset, vuln, A.AFFECTED, "high", "package evidence"),), ())])
    response = client.get("/findings?" + query)
    assert response.status_code == 200
    assert ('>GHSA-test-only</td>' in response.text) is expected


def test_invalid_package_mode_and_purl_are_rejected(setup):
    _, _, client = setup
    assert client.get("/query?mode=unexpected").status_code == 400
    assert post(client, "/query", mode="purl", purl="not-a-purl").status_code == 400


def test_empty_database_is_unknown_and_server_is_safe(setup):
    config, store, client = setup
    response = client.get("/")
    assert response.status_code == 200
    assert "No scan results recorded" in response.text
    assert "Assets with unknown coverage" in response.text
    assert not client.application.debug
    assert response.headers["Cache-Control"] == "no-store"
    assert "frame-ancestors 'none'" in response.headers["Content-Security-Policy"]
    assert "HttpOnly" in response.headers["Set-Cookie"] and "SameSite=Strict" in response.headers["Set-Cookie"]


def test_populated_overview_reports_findings_and_delivery(setup):
    _, store, client = setup
    _, ids = store.record_scan([result()], channels=("teams",))
    store.mark_delivery("teams", ids, accepted=False, error="private delivery error")
    response = client.get("/")
    assert response.status_code == 200
    assert "CVE-2026-1234" in response.text and "Failed" in response.text
    assert "private delivery error" not in response.text
    assert "Last successful full scan" in response.text and "None recorded" not in response.text


@pytest.mark.parametrize("health", [H.FAILED, H.DEGRADED])
def test_failed_or_degraded_refresh_retains_old_finding_visibly(setup, health):
    _, store, client = setup
    store.record_scan([result()])
    store.record_scan([result(status=A.NOT_AFFECTED, health=health)])
    response = client.get("/findings")
    assert response.status_code == 200
    assert "coverage was incomplete" in response.text
    assert "Retained observation" in response.text
    assert 'class="badge badge-danger">Affected</span>' in response.text
    assert 'class="badge badge-success"' not in response.text


def test_findings_filter_disclosure_starts_closed_with_active_filter_summary(setup):
    _, store, client = setup
    store.record_scan([result()])
    closed = client.get("/findings").text
    assert '<details class="filter-panel findings-filter-panel" data-filter-panel>' in closed
    active = client.get("/findings?applicability=affected").text
    assert '<details class="filter-panel findings-filter-panel" data-filter-panel data-active-filters>' in active
    assert "Filters (1 active)" in active
    assert "open data-filter-panel" not in active


def test_findings_safety_copy_and_retained_warning_styling(setup):
    _, store, client = setup
    store.record_scan([result()])
    store.record_scan([result(status=A.NOT_AFFECTED, health=H.DEGRADED)])
    text = client.get("/findings").text
    assert "One finding per asset and advisory." in text and "Use the Observation filter" not in text
    assert "Every known vulnerability" not in text
    assert "Stored observations, grouped by client and asset." in text
    assert "newest evidence first" not in text
    assert "Coverage warnings for current assets" in text
    assert "1 asset has unresolved coverage." in text
    assert "This is not a complete list of assets" in text
    assert "unknown coverage is not the same as no vulnerabilities" in text
    assert "Retained observations are not proof of current coverage" in text
    assert '<span class="badge badge-warning">Retained observation</span>' in text
    assert "The latest check was incomplete. Current status is unknown." in text


def test_findings_historical_row_keeps_warning_badge(setup):
    config, store, client = setup
    store.record_scan([result()])
    config.inventory.path.write_text(
        "asset_id,vendor,product,version\na,Acme,Widget,2\n", encoding="utf-8"
    )
    text = client.get("/findings").text
    assert "Inventory changed or asset removed" in text
    assert '<span class="badge badge-warning">Historical observation</span>' in text


def test_findings_severity_labels_match_route_boundaries(setup):
    _, _, client = setup
    text = client.get("/findings").text
    for label in (
        "Critical (9 and above)",
        "High (7 to below 9)",
        "Medium (4 to below 7)",
        "Low (above 0 to below 4)",
        "None (0)",
    ):
        assert label in text, label


@pytest.mark.parametrize(("score", "version", "display"), [
    (9.1, "3.1", '<span class="num">9.1</span> <span class="badge badge-neutral">CVSS 3.1</span>'),
    (0, "4.0", '<span class="num">0</span> <span class="badge badge-neutral">CVSS 4.0</span>'),
    (9.1, None, '<span class="num">9.1</span> <span class="badge badge-neutral">CVSS version unknown</span>'),
])
def test_findings_severity_cell_keeps_score_version(setup, score, version, display):
    _, store, client = setup
    base = result()
    finding = base.findings[0]
    vuln = replace(finding.vulnerability, cvss_score=score, cvss_version=version)
    store.record_scan([replace(base, findings=(replace(finding, vulnerability=vuln),))])

    response = client.get("/findings")
    assert response.status_code == 200
    assert display in response.text


def test_assets_explains_coverage_and_asset_detail_marks_active_nav(setup):
    _, store, client = setup
    store.record_scan([result()])
    assets = client.get("/assets").text
    assert '<td role="cell" data-label="Client">No client</td>' in assets
    assert "Unassigned" not in assets
    assert "Coverage means whether the last scan could check an item." in assets
    assert "Unknown coverage is not the same as no vulnerabilities." in assets
    asset = client.get("/asset?asset_id=a").text
    assert '<a href="/assets" aria-current="page">' in asset


def rows_for(text, asset_id):
    marker = f"/asset?asset_id={asset_id}"
    return [row.split("</tr>", 1)[0] for row in text.split('<tr role="row">') if marker in row]


def finding_sections_for(text, asset_id):
    marker = f"/asset?asset_id={asset_id}"
    return [section.split("</section>", 1)[0]
            for section in text.split('<section class="finding-asset"')[1:]
            if marker in section]


def test_commit_only_asset_keeps_applicability_without_the_no_version_warning(setup):
    config, store, client = setup
    repository = "https://example.invalid/repo"
    commit = Asset("commit", repository=repository, commit="a" * 40)
    product = Asset("php", vendor="php", product="php")
    config.inventory.path.write_text(
        "asset_id,vendor,product,version,repository,commit\n"
        f"commit,,,,{repository},{'a' * 40}\n"
        "php,php,php,,,\n", encoding="utf-8")
    commit_finding = Finding(commit, Vulnerability("CVE-2026-0001", summary="test"),
                             A.AFFECTED, "high", "exact commit evidence")
    product_finding = Finding(product, Vulnerability("CVE-2026-0002"),
                              A.NEEDS_REVIEW, "limited", VERSION_UNKNOWN_REASON)
    store.record_scan([
        QueryResult(commit, (commit_finding,), ()),
        QueryResult(product, (product_finding,), (), A.NEEDS_REVIEW, VERSION_UNKNOWN_REASON),
    ])

    detail = client.get("/asset?asset_id=commit").text
    assert "Affected" in detail
    assert "Version unknown" in detail
    assert "No version" not in detail

    assets = client.get("/assets").text
    commit_rows = rows_for(assets, "commit")
    assert commit_rows and all("No version" not in row and "Version unknown" not in row
                               and "Check the installed version" not in row
                               for row in commit_rows)
    product_rows = rows_for(assets, "php")
    assert product_rows and all("Version unknown" in row and "Check the installed version" in row for row in product_rows)

    findings = client.get("/findings").text
    commit_sections = finding_sections_for(findings, "commit")
    assert commit_sections and all("No version" not in section and "Affected" in section
                                   for section in commit_sections)
    product_sections = finding_sections_for(findings, "php")
    assert product_sections and all("No version" in section for section in product_sections)


def test_finding_without_evidence_keeps_warning_copy(setup):
    _, store, client = setup
    base = result()
    finding = replace(base.findings[0], evidence=())
    store.record_scan([replace(base, findings=(finding,))])
    text = client.get("/findings").text
    assert '<span class="badge badge-warning">No supporting evidence recorded</span>' in text
    assert "Treat applicability with caution." in text


def test_history_keeps_newest_events_link_when_empty(setup):
    _, _, client = setup
    text = client.get("/history").text
    assert ">Newest events</a>" in text


def test_stale_scan_and_source_cannot_appear_current(setup):
    _, store, client = setup
    store.record_scan([result()])
    old = (utc_now() - timedelta(days=2)).isoformat()
    with store.transaction() as db:
        db.execute("UPDATE runs SET completed_at=?", (old,))
        db.execute("UPDATE source_health SET checked_at=?", (old,))
    assert "Stale scan data" in client.get("/").text
    assert "stale" in client.get("/sources").text
    assert "not whether the service can be reached now" in client.get("/sources").text


def test_unfinished_or_failed_attempt_overrides_old_success(setup):
    _, store, client = setup
    store.record_scan([result()])
    identifier = store.start_scan()
    assert "may be running or interrupted" in client.get("/").text
    store.finish_scan(identifier, successful=False)
    assert "No scan result was saved." in client.get("/").text


@pytest.mark.parametrize("query,expected", [("q=widget", True), ("asset=a&vendor=Acme&product=Widget&version=1&cve=1234", True),
    ("applicability=affected&cvss=9&severity=critical&cisa=yes&eu=unknown", True), ("q=absent", False),
    ("applicability=not_affected", False), ("cvss=10", False), ("cisa=no", False), ("eu=yes", False), ("severity=low", False)])
def test_findings_filters(setup, query, expected):
    _, store, client = setup
    store.record_scan([result()])
    response = client.get("/findings?" + query)
    assert response.status_code == 200
    assert ("CVE-2026-1234" in response.text) is expected


def test_findings_summary_and_chips_preserve_filters(setup):
    _, store, client = setup
    store.record_scan([result()])
    text = client.get("/findings?q=Widget").text
    assert '<a class="stat stat-critical" href="/findings?q=Widget&amp;applicability=affected"><span class="stat-value">1</span>' in text
    assert '<a class="stat" href="/findings?q=Widget&amp;cisa=yes"><span class="stat-value">1</span><span class="stat-label">CISA KEV findings</span>' in text
    assert '<a class="filter-chip" href="/findings">Search: Widget' in text
    assert "Filters (1 active)" in text
    assert "data-active-filters" in text
    assert '<a class="filter-chip" href="/findings">Clear all</a>' in text


def test_findings_group_by_client_and_asset_with_row_details(setup):
    _, store, client = setup
    first = Asset("a1", "Acme", "Widget", "1", client="Acme")
    second = Asset("b1", "Beta", "Server", "2", client="Beta")
    first_vuln = Vulnerability("CVE-2026-0001", cvss_score=9.1)
    second_vuln = Vulnerability("CVE-2026-0002", cvss_score=5.0)
    store.record_scan([
        QueryResult(first, (Finding(first, first_vuln, A.AFFECTED, "high", "first reason"),), ()),
        QueryResult(second, (Finding(second, second_vuln, A.NEEDS_REVIEW, "limited", "second reason"),), ()),
    ])
    text = client.get("/findings").text
    assert text.count('<details class="product-group finding-group" open>') == 2
    assert '<span class="group-title">Acme</span>' in text
    assert '<span class="group-title">Beta</span>' in text
    assert text.count('<section class="finding-asset"') == 2
    assert text.count('<details class="row-details">') == 2
    assert "first reason" in text and "second reason" in text
    assert '<span class="badge badge-danger">1 affected</span>' in text
    assert '<span class="badge badge-warning">1 needs review</span>' in text


def test_findings_coverage_callout_links_to_filtered_views(setup):
    client = setup[2]
    text = client.get("/findings").text
    assert "1 asset has unresolved coverage." in text
    assert '<a href="/findings?coverage=coverage_unknown&amp;view=coverage">Review 1 asset with unknown coverage</a>' in text
    filtered = client.get("/findings?applicability=coverage_unknown&asset=a").text
    assert "1 asset has unresolved coverage." in filtered
    missing = client.get("/findings?applicability=coverage_unknown&asset=absent").text
    assert "No coverage warnings for this view." in missing


def test_findings_page_has_no_inline_code_and_loads_filter_script(setup):
    _, store, client = setup
    store.record_scan([result()])
    page = client.get("/findings").text
    assert 'src="/static/web-assets.js"' in page
    assert not re.search(r"(?is)<style\b", page)
    assert not re.search(r"(?i)\sstyle\s*=", page)
    assert not re.search(r"(?is)<script\b(?![^>]*\bsrc=)", page)


def test_history_event_and_sql_input(setup):
    _, store, client = setup
    _, ids = store.record_scan([result()])
    assert "CVE-2026-1234" in client.get("/history?asset=a").text
    assert "CVE-2026-1234" not in client.get("/history", query_string={"asset": "' OR 1=1 --"}).text
    event = client.get(f"/event/{ids[0]}")
    assert event.status_code == 200 and "Exact source evidence" in event.text
    assert "Historical observation" in event.text
    assert client.get("/event/999999").status_code == 404


def test_asset_lookup_uses_inventory_and_marks_changed_version(setup):
    config, store, client = setup
    store.record_scan([result()])
    assert "Widget" in client.get("/assets?q=Acme").text
    assert "CVE-2026-1234" in client.get("/asset?asset_id=a").text
    config.inventory.path.write_text("asset_id,vendor,product,version\na,Acme,Widget,2\n", encoding="utf-8")
    response = client.get("/asset?asset_id=a")
    assert "coverage_unknown" in response.text
    assert "Inventory changed or asset removed" in response.text
    assert "Version 2" in response.text
    assert client.get("/asset?asset_id=absent").status_code == 404


def test_inventory_failure_cannot_show_clean_coverage(setup):
    config, store, client = setup
    store.record_scan([result()])
    config.inventory.path.write_text("invalid", encoding="utf-8")
    assert "Inventory unavailable" in client.get("/").text


def test_manual_query_calls_same_cli_core_and_preserves_alerts(setup, monkeypatch):
    _, store, client = setup
    store.record_scan([result()], channels=("teams", "email"))
    before = dump(store)
    called = []
    def query(config, assets):
        called.append(assets)
        return [replace(result(health=H.DEGRADED), asset=assets[0])]
    monkeypatch.setattr(cli, "_run_query", query)
    response = post(client, "/query", vendor="Acme", product="Widget", version="1")
    assert response.status_code == 200 and "coverage_unknown" in response.text
    assert "CVE-2026-1234" in response.text and "0.8" in response.text
    assert called == [[Asset("manual-query", "Acme", "Widget", "1")]]
    assert dump(store) == before


def test_real_offline_manual_engine_creates_no_monitoring_database(setup):
    config, _, client = setup
    response = post(client, "/query", vendor="Acme", product="Widget", version="unknown")
    assert response.status_code == 200 and "coverage_unknown" in response.text
    assert not config.database_path.exists()


@pytest.mark.parametrize("kind", ["json", "xlsx"])
def test_report_download_reuses_reporting_without_state_writes(setup, monkeypatch, kind):
    _, store, client = setup
    store.record_scan([result()], channels=("teams",))
    before = dump(store)
    monkeypatch.setattr(cli, "_run_query", lambda config, assets: [result()])
    response = post(client, "/reports", format=kind, output="../../arbitrary")
    assert response.status_code == 200
    assert f"cvebeacon-report.{kind}" in response.headers["Content-Disposition"]
    if kind == "json":
        assert json.loads(response.data)[0]["findings"][0]["vulnerability"]["cve_id"] == "CVE-2026-1234"
    else:
        book = load_workbook(BytesIO(response.data))
        assert book["Findings"]["E2"].value == "CVE-2026-1234"
        book.close()
    assert dump(store) == before


def test_html_and_evidence_are_escaped_and_urls_are_inert(setup):
    _, store, client = setup
    store.record_scan([result(text='<script>alert("x")</script>')])
    response = client.get("/findings")
    assert "<script>" not in response.text
    assert "&lt;script&gt;" in response.text
    assert 'href="javascript:' not in response.text
    assert "\\u003cscript\\u003e" in response.text


@pytest.mark.parametrize("url", ["/findings?cvss=nan", "/findings?cvss=11", "/findings?severity=bogus", "/findings?cisa=maybe",
    "/findings?applicability=clean", "/findings?view=bogus", "/findings?q=one&q=two", "/assets?q=" + "x" * 257])
def test_invalid_filters_rejected(setup, url):
    assert setup[2].get(url).status_code == 400


@pytest.mark.parametrize("values", [{"vendor": "", "product": "Widget", "version": "1"},
    {"vendor": "Acme", "product": "Widget", "version": "x" * 257}, {"vendor": "Acme\n", "product": "\x00", "version": "1"}])
def test_invalid_manual_input_rejected(setup, values):
    assert post(setup[2], "/query", **values).status_code == 400


@pytest.mark.parametrize("url", ["/static/../../config.toml", "/static/%2e%2e/config.toml", "/reports/../../config.toml"])
def test_path_traversal_cannot_read_files(setup, url):
    response = setup[2].get(url)
    assert response.status_code == 404
    assert "database=" not in response.text


def test_report_format_traversal_rejected(setup):
    assert post(setup[2], "/reports", format="../../config.toml").status_code == 400


def test_csrf_required_and_untrusted_host_rejected(setup):
    _, _, client = setup
    assert client.post("/query", data={"vendor": "Acme", "product": "Widget", "version": "1"}).status_code == 400
    assert client.get("/", headers={"Host": "attacker.example"}).status_code == 400
    assert client.post("/query", data={"x": "x" * 9000}).status_code == 413


def test_wildcard_binding_accepts_lan_ip_but_not_rebinding_hostname(setup):
    app = dashboard.create_app(setup[0], host="0.0.0.0")
    client = app.test_client()
    assert client.get("/", headers={"Host": "192.0.2.10:8787"}).status_code == 200
    assert client.get("/", headers={"Host": "attacker.example:8787"}).status_code == 400


def test_config_and_upstream_secrets_never_rendered(setup, monkeypatch):
    config, store, client = setup
    secret = "sensitive-test-value-123"
    for name in (config.teams.webhook_env, config.email.client_secret_env, config.sources.nvd_api_key_env):
        monkeypatch.setenv(name, secret)
    for route in ("/", "/sources", "/findings", "/history", "/assets", "/query", "/reports"):
        assert secret not in client.get(route).text
    def fail(*args):
        raise SourceError("nvd", secret)
    monkeypatch.setattr(cli, "_run_query", fail)
    response = post(client, "/query", vendor="Acme", product="Widget", version="1")
    assert response.status_code == 503 and secret not in response.text
    assert str(config.config_path) not in response.text


@pytest.mark.parametrize("host,port", [("127.0.0.1", 8787), ("0.0.0.0", 8989), ("::1", 8787)])
def test_server_binding_and_debug_disabled(setup, monkeypatch, capsys, host, port):
    import waitress
    calls = []
    class Server:
        def run(self): calls.append("run")
        def close(self): calls.append("close")
    def create(app, **kwargs):
        assert not app.debug
        calls.append(kwargs)
        return Server()
    monkeypatch.setattr(waitress, "create_server", create)
    dashboard.serve(setup[0], host=host, port=port, allow_unauthenticated_remote=True)
    assert calls[0]["host"] == host and calls[0]["port"] == port
    assert calls[0]["expose_tracebacks"] is False and calls[-1] == "close"
    assert str(port) in capsys.readouterr().out


def test_busy_dashboard_port_suggests_another_local_port(setup, monkeypatch):
    import waitress

    def busy(*args, **kwargs):
        raise OSError("address in use")

    monkeypatch.setattr(waitress, "create_server", busy)
    with pytest.raises(CVEBeaconError) as error:
        dashboard.serve(setup[0])
    assert "8787" in str(error.value)
    assert "start it again with --port 8788" in str(error.value)


@pytest.mark.parametrize("host,port", [("", 8787), ("host/path", 8787), ("127.0.0.1", 0), ("127.0.0.1", 65536)])
def test_invalid_bind_options(setup, host, port):
    with pytest.raises(CVEBeaconError):
        dashboard.serve(setup[0], host=host, port=port)


def test_cli_serve_defaults_and_options(setup, monkeypatch):
    calls = []
    monkeypatch.setattr(dashboard, "serve", lambda config, **kwargs: calls.append(kwargs))
    assert cli.main(["--config", str(setup[0].config_path), "serve"]) == 0
    assert calls[-1] == {"host": "127.0.0.1", "port": 8787, "allow_unauthenticated_remote": False}
    assert cli.main(["--config", str(setup[0].config_path), "serve", "--host", "0.0.0.0", "--port", "8989"]) == 0
    assert calls[-1] == {"host": "0.0.0.0", "port": 8989, "allow_unauthenticated_remote": False}
    assert cli.main(["--config", str(setup[0].config_path), "serve", "--host", "0.0.0.0", "--allow-unauthenticated-remote"]) == 0
    assert calls[-1]["allow_unauthenticated_remote"] is True


def test_coverage_filter_applies_to_unscanned_assets(setup):
    client = setup[2]
    assert "1 asset has unresolved coverage." in client.get("/findings?applicability=coverage_unknown&asset=a").text
    assert "No coverage warnings for this view." in client.get("/findings?applicability=coverage_unknown&asset=absent").text


def test_history_cursor_keeps_older_events_accessible(setup):
    _, store, client = setup
    _, first = store.record_scan([result()])
    _, second = store.record_scan([result(status=A.NEEDS_REVIEW)])
    rows = store.history(before_event_id=second[0])
    assert [row["event_id"] for row in rows] == first
    page = client.get(f"/history?before={second[0]}")
    assert f"/event/{first[0]}" in page.text and f"/event/{second[0]}" not in page.text
    assert client.get("/history?before=-1").status_code == 400


def test_non_ascii_csrf_is_invalid_without_querying(setup, monkeypatch):
    def forbidden(*args): raise AssertionError("invalid form reached engine")
    monkeypatch.setattr(cli, "_run_query", forbidden)
    response = setup[2].post("/query", data={"csrf": "é", "vendor": "Acme", "product": "Widget", "version": "1"})
    assert response.status_code == 400


def test_non_loopback_binding_warns_about_access_control(setup, monkeypatch, caplog):
    import waitress
    class Server:
        def run(self): pass
        def close(self): pass
    monkeypatch.setattr(waitress, "create_server", lambda *args, **kwargs: Server())
    dashboard.serve(setup[0], host="0.0.0.0", allow_unauthenticated_remote=True)
    assert "no built-in authentication" in caplog.text


def test_recent_alert_summaries_link_to_exact_version_review_group(setup):
    from html import unescape
    from cvebeacon.optional_sources import CVEDB_ONLY_REASON

    _, store, client = setup
    asset = Asset("b", "Acme", "Widget", client="North & South")
    reviews = tuple(Finding(asset, Vulnerability(
        f"CVE-2026-{i:04d}", cisa_kev=i == 1, vulncheck_kev=i == 2, shodan_cvedb_kev=i == 3,
    ), A.NEEDS_REVIEW, "limited", VERSION_UNKNOWN_REASON) for i in range(1, 31))
    other = replace(reviews[0], vulnerability=Vulnerability("CVE-2026-7000"), reason="conflict")
    hidden = replace(other, vulnerability=Vulnerability("CVE-2026-8000"), reason=CVEDB_ONLY_REASON)
    unassigned = replace(asset, asset_id="c", client="")
    _, ids = store.record_scan([result(), QueryResult(asset, (other, hidden, *reviews), ()),
        QueryResult(unassigned, (replace(reviews[0], asset=unassigned),), ())], channels=("teams",))
    store.mark_delivery("teams", ids, accepted=True)
    home = client.get("/").text
    assert home.count("30 possible CVEs, 1 on CISA / EU KEV") == 2
    assert "Totals count individual findings. A recent row can group several findings." in home
    # The independent priority list also links directly to the top finding.
    recent = home.split("Recent changes", 1)[1]
    assert recent.count("CVE-2026-1234") == 2 and recent.count("CVE-2026-7000") == 2
    assert "CVE-2026-1234" in home.split('id="attention"', 1)[1].split("</section>", 1)[0]
    assert "CVE-2026-8000" not in home and "North &amp; South" in home
    assert home.index("CVE-2026-1234") < home.index("30 possible CVEs")
    links = re.findall(r'href="([^"]+)">[^<]*30 possible CVEs', home)
    assert len(links) == 2 and links[0] == links[1]
    page = client.get(unescape(links[0]))
    assert page.status_code == 200 and "30 matching findings in 1 asset" in page.text
    assert "CVE-2026-7000" not in page.text and "CVE-2026-1234" not in page.text
    assert len(store.history()) == 34
    assert store.dashboard_snapshot()["delivery_counts"][0]["count"] == 34


@pytest.mark.parametrize("identity", [
    {"purl": "pkg:pypi/%ZZ@unknown"}, {"purl": "not-a-purl"}, {"cpe": "cpe:2.3:a:acme"},
    {"cpe": "cpe:2.3:x:acme:widget:*:*:*:*:*:*:*:*"},
])
def test_unparseable_review_identity_stays_individual(setup, identity):
    from cvebeacon.notifications import AlertItem, GroupedAlert, alert_items

    _, store, client = setup
    asset = Asset("a", "Acme", "Widget")
    review = Finding(asset, Vulnerability("CVE-2026-1111"), A.NEEDS_REVIEW, "limited", VERSION_UNKNOWN_REASON)
    other = replace(review, vulnerability=Vulnerability("CVE-2026-2222"))
    _, ids = store.record_scan([QueryResult(asset, (review, other), ())], channels=("teams",))
    with store.transaction() as db:
        for table in ("events", "current_findings"):
            db.execute(f"UPDATE {table} SET payload_json=json_patch(payload_json, ?) WHERE cve_id=?",
                       (json.dumps({"asset": identity}), "CVE-2026-2222"))
    group, single = alert_items(store.pending_events("teams"))
    assert isinstance(group, GroupedAlert) and group.event_ids == ids[:1]
    assert isinstance(single, AlertItem) and single.event_id == ids[1]
    snapshot = store.dashboard_snapshot()
    for name in ("events", "deliveries"):
        grouped, individual = snapshot[name]
        assert "1 possible CVE" in grouped["summary"]
        assert individual["event_id"] == ids[1] and "summary" not in individual
    assert client.get(f"/findings?review_event={ids[1]}").status_code == 404
    page = client.get(f"/findings?review_event={ids[0]}")
    assert page.status_code == 200 and "CVE-2026-1111" in page.text and "CVE-2026-2222" not in page.text
    assert client.get(f"/findings?review_event={ids[0]}&view=coverage").status_code == 200


def test_newer_scan_precedes_older_changes_but_deliveries_keep_risk_order(setup):
    _, store, client = setup
    store.record_scan([result()], channels=("teams",))
    results = []
    for index in range(21):
        asset = Asset(f"b{index}", "Acme", f"Other-{index}")
        review = Finding(asset, Vulnerability("CVE-2026-5678"), A.NEEDS_REVIEW, "limited",
                         VERSION_UNKNOWN_REASON)
        results.append(QueryResult(asset, (review,), ()))
    store.record_scan(results, channels=("teams",))
    home = client.get("/").text
    changes, deliveries = home.split("Recent scan deliveries", 1)
    assert changes.count("possible CVE") == 20 and "CVE-2026-1234" not in changes
    assert deliveries.index("CVE-2026-1234") < deliveries.index("possible CVE")


def test_version_link_retains_matching_coverage_warnings(setup):
    config, store, client = setup
    config.inventory.path.write_text("asset_id,vendor,product,version\na,Acme,Widget,\nb,Acme,Other,\n",
                                     encoding="utf-8", newline="\n")
    asset = Asset("a", "Acme", "Widget")
    review = Finding(asset, Vulnerability("CVE-2026-5678"), A.NEEDS_REVIEW, "limited", VERSION_UNKNOWN_REASON)
    store.record_scan([QueryResult(asset, (review,), (), A.NEEDS_REVIEW, VERSION_UNKNOWN_REASON)])
    link = re.search(r'href="([^"]+)">[^<]*1 possible CVE', client.get("/").text)
    assert link
    page = client.get(link[1])
    assert "1 asset has unresolved coverage" in page.text
    assert "Review 1 asset with coverage needing review" in page.text


def test_version_link_separates_purl_types_in_findings_and_coverage(setup):
    from cvebeacon.identity import normalize_asset

    config, store, client = setup
    config.inventory.path.write_text("asset_id,purl\na,pkg:docker/nginx\nb,pkg:oci/nginx\n",
                                     encoding="utf-8", newline="\n")
    results = []
    for name, kind, cve in (("a", "docker", "CVE-2026-1001"), ("b", "oci", "CVE-2026-1002")):
        asset = normalize_asset(Asset(name, purl=f"pkg:{kind}/nginx"))
        review = Finding(asset, Vulnerability(cve), A.NEEDS_REVIEW, "limited", VERSION_UNKNOWN_REASON)
        results.append(QueryResult(asset, (review,), (), A.NEEDS_REVIEW, VERSION_UNKNOWN_REASON))
    _, ids = store.record_scan(results)
    page = client.get(f"/findings?review_event={ids[0]}")
    assert "CVE-2026-1001" in page.text and "CVE-2026-1002" not in page.text
    assert "1 asset has unresolved coverage" in page.text


@pytest.mark.parametrize(("path", "status"), [
    ("/", 200), ("/findings", 503), ("/history", 503), ("/assets", 503),
    ("/asset?asset_id=a", 503), ("/query", 503), ("/reports", 503),
    ("/operations/", 503), ("/operations/schedule", 403),
    ("/inventory/unassigned", 503), ("/absent", 404),
])
def test_pending_inventory_without_accounts_renders_home_or_error(setup, path, status, monkeypatch):
    from cvebeacon import dashboard_ops, inventory_journal
    from cvebeacon.errors import StateError
    from cvebeacon.private_storage import private_directory

    config, _, _ = setup
    monkeypatch.setattr(dashboard_ops, "_schedule_overview", lambda config: ("Unknown", "unknown"))
    config = replace(config, managed_inventory=True)
    client = dashboard.create_app(config).test_client()
    private_directory(config.inventory_directory, owner_only=True)
    marker = config.inventory_directory / inventory_journal.MARKER
    marker.touch()
    assert not config.watch.users_database.exists()
    with pytest.raises(StateError, match="account database is required"):
        _ = config.effective_inventory

    page = client.get(path)
    assert page.status_code == status
    expected = ("Scan data could not be checked. Inventory counts are not known." if path == "/"
                else "This request could not be completed")
    assert expected in page.text
    if path == "/":
        assert "Create the first administrator" in page.text
        assert "Run a scan" not in page.text
    assert marker.exists()


@pytest.mark.parametrize("managed", [False, True])
@pytest.mark.parametrize("suffix", ["json", "yaml"])
def test_report_availability_tracks_manifest_only_changes(tmp_path, monkeypatch, managed, suffix):
    import hashlib

    path = tmp_path / f"inventory.{suffix}"
    sidecar = tmp_path / f"{path.name}.manifest.json"
    data = b'[{"asset_id":"a","purl":"pkg:pypi/example@1"}]'
    path.write_bytes(data)
    config_path = tmp_path / "config.toml"
    config_path.write_text(f"[inventory]\npath='{path.name}'\nmanaged={str(managed).lower()}\n"
                           "[state]\ndatabase='state.db'\n", encoding="utf-8")
    config = load_config(config_path)
    app = dashboard.create_app(config)
    client = app.test_client()
    monkeypatch.setattr(cli, "_run_query", lambda *args: pytest.fail("unexpected report query"))
    manifest = dict(contract="cvebeacon.inventory.v1", collector="merge", source_id="automation-merged",
                    collector_version="0.7.0", generated_at="2025-01-02T00:00:00+00:00",
                    observed_at="2025-01-01T00:00:00+00:00", record_count=1,
                    status="success", omissions=[], sha256=hashlib.sha256(data).hexdigest())
    sidecar.write_text(json.dumps(manifest), encoding="utf-8")
    ready = client.get("/reports").text
    assert "Some sources or records were skipped" not in client.get("/").text
    assert "Generate and download" in ready
    token = re.search(r'name="csrf" value="([^"]+)"', ready)[1]
    sidecar.write_text(json.dumps(dict(manifest, status="partial", omissions=["office"])), encoding="utf-8")
    blocked = client.get("/reports").text
    assert "Some sources or records were skipped" in blocked and "Generate and download" not in blocked
    home = client.get("/").text
    assert "Some sources or records were skipped" in home and "An inventory source could not be read" not in home
    assert "Some sources or records were skipped" in client.get("/inventory").text
    response = client.post("/reports", data={"format": "json", "csrf": token})
    assert response.status_code == 409 and "Content-Disposition" not in response.headers
    sidecar.write_text(json.dumps(manifest), encoding="utf-8")
    assert "Generate and download" in client.get("/reports").text
    assert "Some sources or records were skipped" not in client.get("/").text
    assert "Some sources or records were skipped" not in client.get("/inventory").text
    path.write_bytes(data + b" ")
    inventory = client.get("/inventory").text
    assert "Could not read" in inventory.split("Set in the configuration file")[1].split("</tr>")[0]


@pytest.mark.parametrize("kind", ["json", "xlsx"])
def test_report_download_omits_disabled_source_health(setup, monkeypatch, kind):
    _, _, client = setup
    query_result = replace(result(status=A.NEEDS_REVIEW), coverage=A.COVERAGE_UNKNOWN,
                           coverage_reason="Incomplete source coverage")
    health = query_result.source_health + tuple(
        SourceHealth(source, H.OK, utc_now(), "ok")
        for source in ("vulncheck", "shodan_cvedb")
    )
    monkeypatch.setattr(cli, "_run_query",
                        lambda config, assets: [replace(query_result, source_health=health)])

    page = client.get("/reports")
    assert page.status_code == 200
    assert "vulncheck" not in page.text.casefold() and "cvedb" not in page.text.casefold()
    response = post(client, "/reports", format=kind)
    assert response.status_code == 200
    if kind == "json":
        assert [row["source"] for row in response.json[0]["source_health"]] == ["cve_list"]
    else:
        book = load_workbook(BytesIO(response.data))
        for sheet in book:
            cells = " ".join(str(cell) for row in sheet.values for cell in row).casefold()
            assert "vulncheck" not in cells and "cvedb" not in cells, sheet.title
        book.close()


def test_pending_inventory_renders_home_error_after_account_database_disappears(setup):
    from cvebeacon import inventory_journal
    from cvebeacon.private_storage import private_directory
    from cvebeacon.watch.users import BOOTSTRAP, UserStore

    config, _, _ = setup
    config = replace(config, managed_inventory=True)
    UserStore(config.watch.users_database).add(
        "admin", password="Synthetic administrator password", is_admin=True, authorization=BOOTSTRAP,
    )
    client = dashboard.create_app(config).test_client()
    private_directory(config.inventory_directory, owner_only=True)
    marker = config.inventory_directory / inventory_journal.MARKER
    marker.touch()
    config.watch.users_database.rename(config.watch.users_database.with_suffix(".missing"))

    response = client.get("/")
    assert response.status_code == 503
    assert "This request could not be completed" in response.text
    assert marker.exists()


def test_history_only_links_to_nonempty_pages_with_tied_times(setup):
    _, store, client = setup
    item = result()
    identifiers = [f"CVE-2026-{n}" for n in range(1000, 1201)]
    store.record_scan([replace(item, findings=tuple(
        replace(item.findings[0], vulnerability=Vulnerability(identifier)) for identifier in identifiers
    ))])
    first = client.get("/history?asset=a").text
    second = client.get("/history?asset=a&before=2").text
    assert "Older events" in first and "Older events" not in second
    assert re.findall(r'data-label="Advisory">(.*?)<', first + second) == identifiers[::-1]
    assert "Older events" not in client.get("/history?asset=a&before=201").text


def test_source_status_uses_latest_run_when_completion_times_tie(setup):
    _, store, _ = setup
    first = result(text="First")
    second = result(text="Second")
    store.record_scan([first])
    store.record_scan([second])
    with store.transaction() as db:
        db.execute("UPDATE runs SET completed_at='2026-02-01T10:00:00+00:00'")
    assert [row["message"] for row in cli._source_status(store)] == ["Second"]


def test_home_discloses_recent_sample_and_line_limits(setup, monkeypatch):
    _, store, client = setup
    monkeypatch.setattr("cvebeacon.state.RECENT_ROW_LIMIT", 21)
    item = result()
    store.record_scan([replace(item, findings=tuple(
        replace(item.findings[0], vulnerability=Vulnerability(f"CVE-2026-{n}")) for n in range(1000, 1022)
    ))], channels=("mail",))
    text = client.get("/").text
    assert "Up to 20 lines from the latest 21 of 22 changes." in text
    assert "Up to 20 lines from the latest 21 of 22 deliveries." in text
