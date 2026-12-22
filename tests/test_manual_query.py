"""One-off checks use the scanner without changing its next run."""

from dataclasses import replace
from html import unescape
from itertools import product
import json
import re

import pytest

from cvebeacon import cli, dashboard, state
from cvebeacon.errors import SourceError
from cvebeacon.inventory import validate_records
from cvebeacon.inventory_journal import PARTS
from cvebeacon.models import (
    Applicability as A, Evidence, Finding, HealthStatus as H, QueryResult, SourceHealth, Vulnerability,
)
from cvebeacon.sources.nvd import NVDResult, NVDSource
from cvebeacon.watch.users import UserStore
from test_dashboard import post, setup
from test_dashboard_accounts import csrf
from test_dashboard_inventory import general_paste
from test_dashboard_watch_only import PASSWORD, watch_only, watch_only_client
from watch_support import NOW, write_config

CPE = r"cpe:2.3:a:example:some\:product:*:*:*:*:*:*:*:*"
PRODUCT = {"vendor": "Example", "product": "Widget"}
CVE = "CVE-2026-1234"


def finding(asset, vuln, status=A.AFFECTED, evidence=()):
    return Finding(asset, vuln, status, "high", "Example evidence", evidence)


def tree(root):
    return {path.relative_to(root): path.read_bytes() if path.is_file() else None
            for path in root.rglob("*")}


@pytest.mark.parametrize("mode,fields", [
    ("product", PRODUCT),
    ("package", {"ecosystem": "npm", "product": "MixedCase"}),
    ("purl", {"purl": "pkg:npm/%40example/MixedCase"}),
    ("cpe", {"cpe": CPE}),
    ("cpe", {"cpe": CPE.replace(":*:", ":01.0:", 1)}),
    ("purl", {"purl": "pkg:pypi/example@01.0"}),
    ("package", {"ecosystem": "npm", "product": "MixedCase", "version": "001"}),
])
def test_watch_only_modes(watch_only_client, monkeypatch, mode, fields):
    config, _, client = watch_only_client
    expected, = validate_records([{"asset_id": "manual-query", **fields}])
    seen = []

    def query(config, assets):
        seen.extend(assets)
        return [QueryResult(assets[0], (finding(assets[0], Vulnerability(CVE)),), ())]

    monkeypatch.setattr(cli, "_run_query", query)
    config.inventory_directory.mkdir(mode=0o700, exist_ok=True)
    (config.inventory_directory / PARTS["current"]).write_bytes(b"unfinished")
    (config.inventory_directory / PARTS["current"]).chmod(0o600)
    before = tree(config.config_path.parent)
    page = client.get("/query?mode=" + mode)
    assert 'href="/query"' in page.text and 'name="version"' in page.text
    assert "required" not in re.search(r'<input [^>]*name="version"[^>]*>', page.text)[0]
    response = post(client, "/query?mode=" + mode, mode=mode, **fields)
    assert tree(config.config_path.parent) == before
    assert response.status_code == 200 and seen == [expected]
    assert CVE in response.text and 'name="mode"' in response.text
    assert ("any version" in response.text) == (not expected.version)
    if not expected.version:
        assert "Compare the installed version" in response.text
        assert ">Affected<" not in response.text and "1 needs review" in response.text
    else:
        assert ">Affected<" in response.text and expected.version in response.text


@pytest.mark.parametrize("fields,key", [
    ({"mode": "purl", "purl": "pkg:npm/example@1", "version": "2"}, "version"),
    ({"mode": "cpe", "cpe": CPE.replace(":*:", ":1:", 1), "version": "2"}, "version"),
    ({"mode": "purl", "purl": "<invalid>"}, "purl"),
    ({"mode": "cpe", "cpe": "cpe:2.3:a:example"}, "cpe"),
    ({"mode": "package", "product": "Example"}, "ecosystem"),
    ({**PRODUCT, "version": "\t"}, "version"),
    ({**PRODUCT, "vendor": " "}, "vendor"),
    ({**PRODUCT, "version": "a" * 257}, "version"),
    ({**PRODUCT, "product": ["Widget", "Other"]}, "product"),
    ({**PRODUCT, "purl": "pkg:npm/example"}, "vendor"),
])
def test_invalid_identity_stays_in_form(setup, monkeypatch, fields, key):
    monkeypatch.setattr(cli, "_run_query", lambda *_: pytest.fail("invalid identity submitted"))
    page = post(setup[2], "/query", **fields)
    assert page.status_code == 400
    assert page.text.count('class="field-error"') == 1
    assert f'id="f-{key}-error"' in page.text and 'aria-invalid="true"' in page.text
    assert "<invalid>" not in page.text
    for name, value in fields.items():
        if isinstance(value, str) and f'name="{name}"' in page.text:
            assert f'name="{name}" type="text" value="{value}"' in unescape(page.text) or name == "mode"


@pytest.mark.parametrize("run,view,manage", list(product([False, True], repeat=3)))
def test_account_access(watch_only_client, monkeypatch, run, view, manage):
    config, app, _ = watch_only_client
    users = UserStore(config.watch.users_database)
    admin = users.authenticate("admin", PASSWORD)
    permissions = {key for key, allowed in (("run", run), ("view", view), ("manage_inventory", manage)) if allowed}
    users.save_role("custom", permissions, authorization=admin)
    users.add("reader", password=PASSWORD, role="custom", authorization=admin)
    client = app.test_client()
    assert post(client, "/login", username="reader", password=PASSWORD).status_code == 303
    token = csrf(client)
    calls = []

    def query(config, assets):
        calls.extend(assets)
        return [QueryResult(assets[0], (), ())]

    monkeypatch.setattr(cli, "_run_query", query)
    form = client.get("/query")
    assert form.status_code == (200 if run else 403)
    assert ('href="/query"' in client.get("/account").text) == run
    data = {"mode": "product", **PRODUCT}
    assert client.post("/query", data=data).status_code == 400
    page = client.post("/query", data={"csrf": token, **data})
    assert page.status_code == (200 if run and view else 403)
    assert len(calls) == int(run and view)
    assert ("Add to inventory" in page.text) == (run and view and manage)
    assert client.post("/inventory/add", data=data).status_code == 400
    opened = client.post("/inventory/add", data={"csrf": token, **data})
    assert opened.status_code == (200 if view and manage else 403)


@pytest.mark.parametrize("mode,fields", [
    ("cpe", {"cpe": CPE}), ("purl", {"purl": "pkg:npm/%40example/MixedCase@1"}),
    ("product", {**PRODUCT, "product": 'Example "</textarea>'}),
    ("package", {"ecosystem": "npm", "product": "MixedCase", "version": "01"}),
])
def test_prefill_only_opens_existing_add_form(watch_only_client, monkeypatch, mode, fields):
    config, _, client = watch_only_client
    monkeypatch.setattr(cli, "_run_query", lambda _, assets: [QueryResult(assets[0], (), ())])
    config.inventory_directory.mkdir(mode=0o700, exist_ok=True)
    part = config.inventory_directory / PARTS["profile"]
    part.write_bytes(b"unfinished")
    part.chmod(0o600)
    before = tree(config.config_path.parent)
    page = post(client, "/query", mode=mode, **fields)
    form = re.search(r'<form [^>]*action="/inventory/add"[^>]*>(.*?)</form>', page.text, re.S)
    assert form and "Add to inventory" in form[1]
    data = {key: unescape(value) for key, value in re.findall(r'name="(\w+)" value="([^"]*)"', form[1])}
    opened = client.post("/inventory/add", data=data)
    assert opened.status_code == 200 and tree(config.config_path.parent) == before
    assert '<option value="json" selected>' in opened.text
    rows = json.loads(unescape(re.search(r'<textarea [^>]*name="pasted_rows"[^>]*>(.*?)</textarea>', opened.text, re.S)[1]))
    asset, = validate_records(rows)
    assert asset == validate_records([{"asset_id": asset.asset_id, **fields}])[0]
    assert not asset.client and asset.asset_id != "manual-query"
    part.unlink()
    preview = general_paste(client, json.dumps(rows), "json")
    assert preview.status_code == 200 and asset.asset_id in preview.text


def test_busy_across_apps_and_release_after_error(setup, monkeypatch):
    config, _, client = setup
    other = dashboard.create_app(config).test_client()
    busy = []

    def query(config, assets):
        if not busy:
            busy.append(None)
            busy[0] = post(other, "/query", **PRODUCT, version="002")
            raise SourceError("nvd", "private failure detail")
        return [QueryResult(assets[0], (), ())]

    monkeypatch.setattr(cli, "_run_query", query)
    failed = post(client, "/query", **PRODUCT, version="1")
    assert failed.status_code == 503 and "private failure detail" not in failed.text
    assert busy[0].status_code == 429 and "already running" in busy[0].text
    assert 'value="Widget"' in busy[0].text and 'value="002"' in busy[0].text
    for _ in range(2):
        empty = post(client, "/query", **PRODUCT, version="1")
        assert empty.status_code == 200 and "No advisories returned" in empty.text
        assert "coverage" in empty.text.lower() and "safe" not in empty.text.lower()


def test_distinct_summary_and_partial_sources(setup, monkeypatch):
    def query(config, assets):
        a, = assets
        merged = Vulnerability(CVE, aliases=(CVE, "CVE-2026-1235", "GHSA-example"), cisa_kev=True, cvss_score=9.7)
        kev = Evidence("cisa_kev", "known_exploitation", "Listed", details={"cveID": CVE})
        rows = (finding(a, merged, evidence=(kev,)),
                finding(a, Vulnerability(advisory_id="OTHER", source_ids=("cve-2026-1235",))),
                finding(a, Vulnerability("CVE-2026-1236"), A.NEEDS_REVIEW),
                finding(a, Vulnerability("CVE-2026-1237", cvss_score=0), A.NEEDS_REVIEW),
                finding(a, Vulnerability(advisory_id="NO-CVE", cvss_score=10)),
                finding(a, Vulnerability("CVE-2026-1238", cvss_score=10, eu_kev=True), A.NOT_AFFECTED))
        health = (SourceHealth("nvd", H.DEGRADED, NOW, "result limit reached after 4 CVEs"),
                  SourceHealth("euvd", H.FAILED, NOW, "unavailable"))
        return [QueryResult(a, rows, health, A.COVERAGE_UNKNOWN)]

    monkeypatch.setattr(cli, "_run_query", query)
    page = post(setup[2], "/query", **PRODUCT, version="1")
    assert page.status_code == 200 and "NO-CVE" in page.text
    summary = page.text.split("Query results")[-1].split("Advisories")[0]
    for part in ("Example", "Widget", "Version 1", "Checked", "<time", "2 apply", "2 need review",
                 "1 known exploited", "9.7", "Critical", "1 unscored", "1 advisory without a CVE",
                 "Partial results", "Failed", "euvd", "Cut off", "nvd"):
        assert part in summary, part


def test_fifty_per_group_no_repeat_request(setup, monkeypatch):
    calls = []

    def query(config, assets):
        calls.extend(assets)
        a, = assets
        rows = [finding(a, Vulnerability(f"CVE-2026-{i}", cvss_score=1)) for i in range(1000, 1050)]
        rows += [finding(a, Vulnerability("CVE-2026-9000", cvss_score=10)),
                 finding(a, Vulnerability("CVE-2026-9001", eu_kev=True, cvss_score=0))]
        return [QueryResult(a, tuple(rows), ())]

    monkeypatch.setattr(cli, "_run_query", query)
    page = post(setup[2], "/query", **PRODUCT, version="1").text
    assert page.index("CVE-2026-9001") < page.index("CVE-2026-9000") < page.index("CVE-2026-1000")
    assert "1–50 of 52" in page and "51–52 of 52" in page
    assert page.index("CVE-2026-1047") < page.index("51–52") < page.index("CVE-2026-1048")
    assert page.count('name="advisories" open') == 1 and len(calls) == 1


def test_query_then_scan_matches_control(tmp_path, monkeypatch):
    config = write_config(tmp_path, extra="[sources]\n" + "\n".join(
        name + "_enabled=false" for name in ("osv", "cve", "euvd", "cisa_kev", "eu_kev", "epss", "vulncheck")))
    cpe = CPE.replace(":*:", ":01:", 1)
    config.inventory.path.write_text(f"asset_id,cpe\nexample,{cpe}\n", encoding="utf-8", newline="\n")
    evidence = Evidence("nvd", "applicability", "Matched", retrieved_at=NOW,
                        details={"configurations": [{"cpeMatch": [{"vulnerable": True, "criteria": cpe}]}]})
    data = NVDResult(((Vulnerability(CVE, cvss_score=8), evidence),))
    monkeypatch.setattr(NVDSource, "vulnerabilities", lambda self, *, cpe_name: data)
    monkeypatch.setattr(state, "_timestamp", lambda: NOW.isoformat())
    monkeypatch.setattr(cli, "configured_channels", lambda _: ("email",))
    monkeypatch.setattr(cli, "_notify_pending", lambda *_: 0)

    def scan(current):
        assert cli._run_scan(current) == 4
        store = state.StateStore(current.database_path)
        events = [dict(event) for event in store.pending_events("email")]
        for event in events:
            del event["run_id"]  # Each scan has its own UUID.
        return store.latest_findings(), events

    control = scan(replace(config, database_path=tmp_path / "control.db"))
    assert control[0] and control[1]
    client = dashboard.create_app(config).test_client()
    before = tree(tmp_path)
    page = post(client, "/query", mode="cpe", cpe=cpe)
    assert tree(tmp_path) == before
    assert page.status_code == 200 and CVE in page.text
    assert "Add to inventory" not in page.text
    assert scan(config) == control


def test_cli_without_watch_or_inventory(tmp_path, monkeypatch, capsys):
    path = tmp_path / "config.toml"
    path.write_text("[state]\ndatabase='state.db'\n", encoding="utf-8", newline="\n")
    monkeypatch.setattr(cli, "_run_query", lambda _, assets: [QueryResult(assets[0], (), (), A.COVERAGE_UNKNOWN)])
    before = tree(tmp_path)
    assert cli.main(["--config", str(path), "query", "--cpe", CPE]) == 0
    assert json.loads(capsys.readouterr().out)["asset"]["cpe"] == CPE
    assert tree(tmp_path) == before
    assert cli.main(["--config", str(path), "query", "--purl", "pkg:npm/example@1", "--version", "2"]) == 2


def test_real_source_limits_and_failure(watch_only, monkeypatch):
    config = replace(watch_only, sources=replace(watch_only.sources, cve_enabled=False, epss_enabled=False,
                                                cisa_kev_enabled=False, eu_kev_enabled=False, vulncheck_enabled=False))
    def truncated(self, *, virtual_match, limit):
        assert virtual_match == CPE
        return NVDResult(((Vulnerability(CVE), Evidence("nvd", "discovery", "Example")),), truncated=True)

    def failed(*args):
        raise SourceError("euvd", "unavailable")

    monkeypatch.setattr(NVDSource, "vulnerabilities", truncated)
    monkeypatch.setattr("cvebeacon.engine.EUVDSource.search", failed)
    page = post(dashboard.create_app(config).test_client(), "/query", mode="cpe", cpe=CPE)
    assert page.status_code == 200 and CVE in page.text
    assert "Cut off" in page.text and "Failed" in page.text and "Partial results" in page.text
    assert "Compare the installed version" in page.text and ">Affected<" not in page.text


def test_management_disabled(watch_only_client, monkeypatch):
    config, _, _ = watch_only_client
    client = dashboard.create_app(replace(config, managed_inventory=False)).test_client()
    assert post(client, "/login", username="admin", password=PASSWORD).status_code == 303
    monkeypatch.setattr(cli, "_run_query", lambda _, assets: [QueryResult(assets[0], (), ())])
    page = post(client, "/query", **PRODUCT)
    assert page.status_code == 200 and "Add to inventory" not in page.text
    assert client.post("/inventory/add", data={"csrf": csrf(client), **PRODUCT}).status_code == 403


def test_package_aliases_keep_individual_score_and_exploitation(watch_only, monkeypatch, capsys):
    from cvebeacon.sources.osv import OSVResult, OSVSource
    from test_osv import record

    config = replace(watch_only, sources=replace(watch_only.sources, cve_enabled=False, epss_enabled=False,
                                                cisa_kev_enabled=False, eu_kev_enabled=False, euvd_enabled=False))
    monkeypatch.setenv(config.sources.vulncheck_api_key_env, "synthetic")
    other = "CVE-2026-1235"
    data = OSVResult((record(aliases=[CVE, other]), record(id="OTHER", aliases=[other])))
    monkeypatch.setattr(OSVSource, "query_many", lambda self, assets: {assets[0].target_key: data})
    monkeypatch.setattr(NVDSource, "by_id", lambda self, key: [
        (Vulnerability(key, cvss_score=8.5), Evidence("nvd", "metadata", "Score"))
    ] if key == CVE else [])
    monkeypatch.setattr("cvebeacon.optional_sources.VulnCheckSource.kev", lambda self, token: {
        other: Evidence("vulncheck", "known_exploitation", "Listed")})
    response = post(dashboard.create_app(config).test_client(), "/query", mode="purl", purl="pkg:pypi/example@1")
    assert response.status_code == 200 and "2 apply" in response.text and "1–1 of 1" in response.text
    assert "1 unscored" in response.text and "1 known exploited" in response.text
    monkeypatch.setattr(cli, "load_config", lambda *args, **kwargs: config)
    assert cli.main(["query", "--purl", "pkg:pypi/example@1"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert set(payload) == {"asset", "findings", "source_health", "coverage", "coverage_reason"}
    assert len(payload["findings"]) == 1
