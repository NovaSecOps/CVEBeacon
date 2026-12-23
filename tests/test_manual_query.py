"""One-off checks use the scanner without changing its next run."""

from dataclasses import replace
from html import unescape
from itertools import product
import json
import re
from types import SimpleNamespace

import pytest

from cvebeacon import cli, dashboard, state, web_assets
from cvebeacon.engine import QueryEngine
from cvebeacon.errors import SourceError
from cvebeacon.inventory import validate_records
from cvebeacon.inventory_journal import MARKER, PARTS
from cvebeacon.models import (
    Applicability as A, Asset, Evidence, Finding, HealthStatus as H, QueryCVE, QueryResult, SourceHealth, Vulnerability,
)
from cvebeacon.notifications import render_text
from cvebeacon.private_storage import private_directory
from cvebeacon.sources.nvd import CPECandidate, NVDResult, NVDSource
from cvebeacon.sources.osv import OSVResult, OSVSource, validate_record
from cvebeacon.sources.shodan_cvedb import CVEDBDiscovery, CVEDBRecord
from cvebeacon.watch.store import WatchStore
from cvebeacon.watch.users import UserStore
from test_dashboard import dump, post, setup
from test_dashboard_accounts import PASSWORD as ACCOUNT_PASSWORD, csrf, login
from test_dashboard_inventory import add, general_paste, general_submit
from test_dashboard_watch_only import PASSWORD, watch_only, watch_only_client
from test_osv import record
from test_web_assets_inventory import PRODUCTS, blank, managed_rows, page, save_products, seed, write_managed
from watch_support import NOW, write_config

CPE = r"cpe:2.3:a:example:some\:product:*:*:*:*:*:*:*:*"
PRODUCT = {"vendor": "Example", "product": "Widget"}
CVE = "CVE-2026-1234"
OTHER = "CVE-2026-1235"


def lines(page, tag="p"):
    return [" ".join(unescape(re.sub(r"<[^>]*>", "", text)).split())
            for text in re.findall(fr"<{tag}\b[^>]*>(.*?)</{tag}>", page, re.S)]


def totals(page, counts, scores):
    paragraphs = lines(page)
    assert [p for p in paragraphs if p.startswith("Distinct CVEs")] == ["Distinct CVEs · " + counts]
    assert [p for p in paragraphs if p.startswith("Highest CVSS")] == ["Highest CVSS seen · " + scores]


def finding(asset, vuln, status=A.AFFECTED, evidence=()):
    return Finding(asset, vuln, status, "high", "Example evidence", evidence)


def tree(root):
    return {path.relative_to(root): path.read_bytes() if path.is_file() else None
            for path in root.rglob("*")}


def check_links(html):
    return [unescape(url) for url in re.findall(r'<a [^>]*href="([^"]+)"[^>]*>Check</a>', html)]


def check_target(client, html):
    """Follow Check, which is a button when a version can be typed beside the product."""
    links = check_links(html)
    if not links:
        action, = re.findall(r'<button [^>]*formaction="([^"]+)"[^>]*>Check</button>', html)
        links = [client.post(unescape(action), data={"csrf": csrf(client)}).location]
    link, = links
    return link


def query_controls(html, button):
    form, = [form for form in re.findall(r"<form\b.*?</form>", html, re.S) if button in form]
    action = re.search(r'action="([^"]+)"', form)
    fields = {name: unescape(value) for name, value in re.findall(r'name="(\w+)"[^>]* value="([^"]*)"', form)}
    return unescape(action[1]) if action else "", fields


@pytest.mark.parametrize("view", ["site", "category", "tech"])
def test_check_eligible_sites_only(blank, view):
    config = blank[0]
    item = PRODUCTS[0]
    rows = [item, dict(item, hostname="other.example", asset_id="second"),
            dict(item, asset_id="service", category="analytics", versions=[]),
            dict(item, asset_id="label", versions=["GA4"]),
            dict(item, asset_id="inferred", evidence_types=["implied"]),
            dict(item, asset_id="legacy", evidence_types=[], implied_by=["Example"]),
            dict(item, asset_id="generic", vendor="banner"),
            dict(item, asset_id="missing", vendor=""),
            dict(item, asset_id="bad-cpe", cpe="cpe:2.3:a:example"),
            dict(item, asset_id="conflict", versions=["1", "2"])]
    client = seed(blank, rows[:2] + [dict(row, hostname="third.example") for row in rows[2:]])
    write_managed(config, [Asset("current", "nginx", "nginx", "1.25.3", client="Acme", system_id="a.example")])
    links = check_links(page(client, view=view))
    # Technology has separate table and small-screen layouts.
    assert len(links) == (2 if view == "tech" else 1) and len(set(links)) == 1
    assert "other.example" in client.get(links[0]).text


@pytest.mark.parametrize("mode,item,fields", [
    ("product", PRODUCTS[2], dict(vendor="wordpress", product="wordpress", version="")),
    ("package", dict(PRODUCTS[1], package="@example/component"),
     dict(vendor="lodash", ecosystem="npm", product="@example/component", version="4.17.21")),
    ("cpe", dict(PRODUCTS[0], cpe=CPE, versions=["1", "1.0"]),
     dict(vendor="nginx", product="nginx", cpe=CPE, version="1.0")),
    ("product", dict(PRODUCTS[0], vendor='R&D / "C++" #1', product="界" * 4000 + "</textarea>+%?#"),
     dict(vendor='R&D / "C++" #1', product="界" * 4000 + "</textarea>+%?#", version="1.25.3")),
], ids=["versionless", "scoped-package", "escaped-cpe", "long-name"])
def test_web_check_round_trip(blank, monkeypatch, mode, item, fields):
    config = blank[0]
    client = seed(blank, [item])
    if mode == "cpe":
        add(client, "Acme")
    seen = []

    def query(config, assets):
        seen.extend(assets)
        return [QueryResult(assets[0], (), ())]

    monkeypatch.setattr(cli, "_run_query", query)
    link = check_target(client, page(client))
    before = tree(config.config_path.parent)
    opened = client.get(link)
    assert opened.status_code == 200 and not seen and len(link) < 2048
    action, data = query_controls(opened.text, "Query sources")
    assert data["mode"] == mode and all(data[k] == v for k, v in fields.items())
    assert item["hostname"] in opened.text and "Acme" in opened.text
    assert client.post(action or link, data={**data, "csrf": ""}).status_code == 400
    assert not seen
    result = client.post(action or link, data=data)
    assert result.status_code == 200
    target, = validate_records([dict(fields, asset_id="manual-query")])
    assert seen == [target] and not target.client and not target.system_id
    action, data = query_controls(result.text, "Add to inventory")
    form = client.post(action, data=data)
    assert form.status_code == 200 and tree(config.config_path.parent) == before
    assert len(seen) == 1
    if mode == "cpe":
        assert '<option value="Acme" selected>' in form.text
    else:
        assert 'name="new_client" type="text" maxlength="128" value="Acme"' in form.text
    pasted = unescape(re.search(r'<textarea [^>]*name="pasted_rows"[^>]*>(.*?)</textarea>', form.text, re.S)[1])
    asset, = validate_records(json.loads(pasted))
    assert asset == replace(target, asset_id=asset.asset_id, system_id=item["hostname"])
    owner = {"client" if mode == "cpe" else "new_client": "Acme"}
    preview = general_paste(client, pasted, "json", **owner)
    assert preview.status_code == 200 and "1 ready to import" in preview.text
    mapping = {field: str(i) for i, field in enumerate(json.loads(pasted)[0])}
    assert general_submit(client, preview, **mapping).status_code == 303
    assert managed_rows(config) == [replace(asset, client="Acme")]
    assert not check_links(page(client))


def test_check_add_confirms_removed_name(blank, monkeypatch):
    from test_client_archive import continue_with_removed_name, removed

    config, users, _, _ = blank
    client = seed(blank, [PRODUCTS[0]])
    archive = removed(config, users, "Acme")
    monkeypatch.setattr(cli, "_run_query", lambda _, assets: [QueryResult(assets[0], (), ())])
    link = check_target(client, page(client))
    action, data = query_controls(client.get(link).text, "Query sources")
    result = client.post(action or link, data=data)
    action, data = query_controls(result.text, "Add to inventory")
    form = client.post(action, data=data)
    assert 'name="new_client" type="text" maxlength="128" value="Acme"' in form.text
    pasted = unescape(re.search(r'<textarea [^>]*name="pasted_rows"[^>]*>(.*?)</textarea>', form.text, re.S)[1])
    preview = general_paste(client, pasted, "json", new_client="Acme")
    mapping = {field: str(i) for i, field in enumerate(json.loads(pasted)[0])}
    warning = general_submit(client, preview, **mapping)
    assert not list(config.inventory_directory.glob("*.json"))
    assert continue_with_removed_name(client, warning, archive).status_code == 303
    assert managed_rows(config)[0].system_id == PRODUCTS[0]["hostname"]


def test_web_check_permissions_and_stale_detection(blank, monkeypatch):
    config, users, app, _ = blank
    admin = seed(blank, [PRODUCTS[0]])
    link, = check_links(page(admin))
    monkeypatch.setattr(cli, "_run_query", lambda *_: pytest.fail("unexpected source request"))
    for role, grants in (("read", {"view"}), ("runonly", {"run"}), ("both", {"view", "run"})):
        users.save_role(role, grants, authorization=users.authenticate("admin", ACCOUNT_PASSWORD))
        users.add(role, password=ACCOUNT_PASSWORD, role=role)
        client = app.test_client()
        login(client, role)
        if len(grants) == 2:
            own, = check_links(page(client))
            assert own != link and client.get(own).status_code == 200
            assert client.get(link).status_code == 404 and admin.get(own).status_code == 404
        else:
            if "view" in grants:
                assert not check_links(page(client))
            assert client.get(link).status_code == 403
    assert admin.get(link + "&mode=cpe").status_code == 400
    save_products(config, [dict(PRODUCTS[0], versions=["1.27.0"])])
    changed = admin.get(link)
    assert changed.status_code == 404 and "This detection has changed" in changed.text
    assert 'href="/web-assets/products?client=Acme"' in changed.text


@pytest.mark.parametrize("item", [*PRODUCTS[:3], dict(PRODUCTS[0], cpe=CPE)],
                         ids=["product", "package", "versionless", "cpe"])
@pytest.mark.parametrize("stage", ["query", "add"])
def test_changed_detection_keeps_entries_without_reusing_site(blank, monkeypatch, item, stage):
    config = blank[0]
    client = seed(blank, [item])
    link = check_target(client, page(client))
    action, data = query_controls(client.get(link).text, "Query sources")
    data.update(version="2.3.4", product="user-entry")
    if stage == "add":
        monkeypatch.setattr(cli, "_run_query", lambda _, assets: [QueryResult(assets[0], (), ())])
        result = client.post(action or link, data=data)
        action, data = query_controls(result.text, "Add to inventory")
    monkeypatch.setattr(cli, "_run_query", lambda *_: pytest.fail("unexpected source request"))
    save_products(config, [dict(item, versions=["3.0.0"])])
    before = tree(config.config_path.parent)
    changed = client.post(action or link, data=data)
    assert changed.status_code == 409 and "This detection has changed" in changed.text
    assert 'href="/web-assets/products?client=Acme"' in changed.text
    retry, fields = query_controls(changed.text, "Query sources")
    assert retry == "/query" and fields["version"] == "2.3.4"
    assert 'value="user-entry"' in changed.text
    if "cpe" in item:
        assert fields["cpe"] == CPE
    else:
        assert fields["product"] == "user-entry"
    assert fields["mode"] == data["mode"] and "Add to inventory" not in changed.text
    assert item["hostname"] not in changed.text and tree(config.config_path.parent) == before


def test_short_check_links_are_scoped_to_the_dashboard_secret(blank, monkeypatch):
    config, _, app, _ = blank
    client = seed(blank, [PRODUCTS[0]])
    first, = check_links(page(client))
    assert client.get(first).status_code == 200
    monkeypatch.setattr(app, "secret_key", b"second synthetic dashboard secret")
    other = app.test_client()
    login(other, "admin")
    second, = check_links(page(other))
    assert second != first and other.get(second).status_code == 200
    assert other.get(first).status_code == 404
    monkeypatch.setattr(cli, "_run_query", lambda *_: pytest.fail("unexpected source request"))
    _, data = query_controls(other.get(second).text, "Query sources")
    before = tree(config.config_path.parent)
    assert other.post(first, data=data).status_code == 409
    assert tree(config.config_path.parent) == before


def test_short_check_links_are_scoped_to_the_client(blank):
    config = blank[0]
    client = seed(blank, [PRODUCTS[0]])
    allowlist, output = web_assets.paths(config, "Other")
    web_assets.save_allowlist(allowlist, {"client": "Other", "assets": []})
    review = dict(client="Other", products=[PRODUCTS[0]], reviews=[])
    web_assets.replace_bytes(output.with_name(output.name + ".review.json"), json.dumps(review).encode())
    first, = set(check_links(page(client, view="tech")))
    second, = set(check_links(client.get("/web-assets/products?client=Other&view=tech").text))
    assert re.fullmatch(r"/query\?client=Acme&web=[a-zA-Z0-9_-]{22}", first)
    assert first.replace("Acme", "Other") != second
    assert client.get(first.replace("Acme", "Other")).status_code == 404
    assert client.get(second).status_code == 200


def test_query_cannot_bypass_missing_accounts_during_inventory_recovery(setup, monkeypatch):
    config, _, _ = setup
    client = dashboard.create_app(replace(config, managed_inventory=True)).test_client()
    token = csrf(client, "/query")
    config.inventory_directory.mkdir(mode=0o700, exist_ok=True)
    (config.inventory_directory / MARKER).touch()
    before = tree(config.config_path.parent)
    monkeypatch.setattr(cli, "_run_query", lambda *_: pytest.fail("unexpected source request"))
    assert client.post("/query", data={"csrf": token, **PRODUCT}).status_code == 503
    assert tree(config.config_path.parent) == before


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
        assert ">Affected<" not in response.text
        totals(response.text, "1 needs review · KEV status unknown", "Unknown · 1 unscored")
    else:
        assert ">Affected<" in response.text and expected.version in response.text
        totals(response.text, "1 applies · 0 need review · KEV status unknown", "Unknown · 1 unscored")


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
    ({**PRODUCT, "purl": "pkg:npm/example"}, "mode"),
    ({**PRODUCT, "mode": ["product", "package"]}, "mode"),
    ({"mode": "bad", "purl": "pkg:npm/example", "version": "01"}, "mode"),
    ({**PRODUCT, "ecosystem": "npm"}, "mode"),
    ({**PRODUCT, "vendor": "XX\x7fYY"}, "vendor"),
    ({"mode": "package", "ecosystem": "PyPI", "product": "XX\x85YY"}, "product"),
    ({**PRODUCT, "version": "1\t"}, "version"),
    ({"mode": "purl", "purl": "pkg:npm/a\x7fb"}, "purl"),
    ({"mode": "cpe", "cpe": CPE + "\x85"}, "cpe"),
])
def test_invalid_identity_stays_in_form(setup, monkeypatch, fields, key):
    monkeypatch.setattr(cli, "_run_query", lambda *_: pytest.fail("invalid identity submitted"))
    page = post(setup[2], "/query", **fields)
    assert page.status_code == 400
    assert page.text.count('class="field-error"') == 1
    assert f'id="f-{key}-error"' in page.text and 'aria-invalid="true"' in page.text
    assert "<invalid>" not in page.text
    if key == "mode":
        assert 'aria-label="Query mode" aria-invalid="true" aria-describedby="f-mode-error"' in page.text
        assert not re.search(r'<input [^>]*aria-invalid', page.text)
    for name, value in fields.items():
        if isinstance(value, str) and name != "mode":
            assert f'name="{name}" type="text" value="{value}"' in unescape(page.text)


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
    if run:
        assert ("Query sources" in form.text) == view
        assert ("view permission" in form.text) == (not view)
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
    private_directory(config.inventory_directory, owner_only=True)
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


def test_prefill_after_scan_uses_only_managed_profiles(watch_only_client, monkeypatch):
    config, _, client = watch_only_client
    add(client, "Managed client")
    asset, = validate_records([dict(PRODUCT, asset_id="example", client="Scan client", version="1")])
    state.StateStore(config.database_path).record_scan([QueryResult(asset, (finding(asset, Vulnerability(CVE)),), ())])
    monkeypatch.setattr(cli, "_run_query", lambda _, assets: [QueryResult(assets[0], (), ())])
    before = tree(config.config_path.parent)
    response = post(client, "/query", **PRODUCT)
    form = re.search(r'<form [^>]*action="/inventory/add"[^>]*>(.*?)</form>', response.text, re.S)
    data = {k: unescape(v) for k, v in re.findall(r'name="(\w+)" value="([^"]*)"', form[1])}
    opened = client.post("/inventory/add", data=data)
    assert opened.status_code == 200 and tree(config.config_path.parent) == before
    assert "Managed client" in opened.text and "Scan client" not in opened.text


@pytest.mark.parametrize("mode,fields", [
    ("purl", {"purl": "pkg:npm/" + "é" * 1400}),
    ("cpe", {"cpe": CPE.replace(r"some\:product", "界" * 910)}),
    ("product", {key: "𐐷" * 256 for key in ("vendor", "product", "version")}),
], ids=["purl", "cpe", "product"])
def test_encoded_identity_and_prefill(watch_only_client, monkeypatch, mode, fields):
    _, _, client = watch_only_client
    monkeypatch.setattr(cli, "_run_query", lambda _, assets: [QueryResult(assets[0], (), ())])
    data = {"csrf": csrf(client), "mode": mode, **fields}
    for path in ("/query", "/inventory/add"):
        assert client.post(path, data=data).status_code == 200
        assert client.post(path, data={**data, mode: "a" * 33000}).status_code == 413
    assert client.post("/reports", data=data).status_code == 413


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
        return [QueryResult(a, rows, health, A.COVERAGE_UNKNOWN, cves={
            CVE: QueryCVE(best=merged, catalogs={"cisa_kev": True}),
            OTHER: QueryCVE(best=Vulnerability(OTHER, cvss_score=8.5), catalogs={"cisa_kev": False}),
        })]

    monkeypatch.setattr(cli, "_run_query", query)
    page = post(setup[2], "/query", **PRODUCT, version="1")
    assert page.status_code == 200 and "NO-CVE" in page.text
    summary = page.text.split("Query results")[-1].split("Advisories")[0]
    totals(summary, "2 apply · 2 need review · 1 on KEV lists", "9.7 Critical · 1 unscored")
    assert "1 advisory without a CVE · 1 affected · 0 need review" in lines(summary)
    for part in ("Example", "Widget", "Version 1", "Checked", "<time",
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
    monkeypatch.setattr("cvebeacon.engine.now_health", lambda name, status, message: SourceHealth(name, status, NOW, message))
    monkeypatch.setattr(cli, "configured_channels", lambda _: ("email",))
    monkeypatch.setattr(cli, "_notify_pending", lambda *_: 0)

    def scan(current, number):
        ids = iter([f"attempt-{number}", f"run-{number}"])
        monkeypatch.setattr(state, "uuid", SimpleNamespace(uuid4=lambda: next(ids)))
        assert cli._run_scan(current) == 4
        store = state.StateStore(current.database_path)
        events = [dict(event) for event in store.pending_events("email")]
        return store.latest_findings(), events, render_text(cli.alert_items(events)), dump(store)

    baseline = replace(config, database_path=tmp_path / "control.db")
    control = scan(baseline, 1)
    assert control[0] and control[1]
    client = dashboard.create_app(config).test_client()
    before = tree(tmp_path)
    page = post(client, "/query", mode="cpe", cpe=cpe)
    assert tree(tmp_path) == before
    assert page.status_code == 200 and CVE in page.text
    assert "Add to inventory" not in page.text
    assert scan(config, 1) == control
    WatchStore(config.watch.database).initialize()
    data = NVDResult(((Vulnerability(CVE, cvss_score=9.4), evidence),))
    control = scan(baseline, 2)
    assert len(control[1]) == 2 and "9.4" in control[2]
    before = tree(tmp_path)
    assert cli.main(["--config", str(config.config_path), "query", "--cpe", cpe]) == 0
    assert "9.4" in post(client, "/query", mode="cpe", cpe=cpe).text
    assert tree(tmp_path) == before
    assert scan(config, 2) == control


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
    assert response.status_code == 200 and "1–1 of 1" in response.text
    totals(response.text, "2 apply · 0 need review · 1 on KEV lists", "8.5 High · 1 unscored")
    assert any(other + " · VulnCheck" in row for row in lines(response.text, "summary"))
    monkeypatch.setattr(cli, "load_config", lambda *args, **kwargs: config)
    assert cli.main(["query", "--purl", "pkg:pypi/example@1"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert set(payload) == {"asset", "findings", "source_health", "coverage", "coverage_reason"}
    assert len(payload["findings"]) == 1


def package_page(config, monkeypatch, *records, **enabled):
    for item in records:
        validate_record(item)
    flags = dict(nvd_enabled=False, euvd_enabled=False, epss_enabled=False, cve_enabled=False,
                 cisa_kev_enabled=False, eu_kev_enabled=False, vulncheck_enabled=False)
    config = replace(config, sources=replace(config.sources, **(flags | enabled)))
    monkeypatch.setattr(OSVSource, "query_many", lambda self, assets: {assets[0].target_key: OSVResult(records)})
    response = post(dashboard.create_app(config).test_client(), "/query", mode="purl", purl="pkg:pypi/example@1")
    assert response.status_code == 200
    return response.text


def test_disputed_alias_and_negative_only(watch_only, monkeypatch):
    excluded = record(id="OTHER", aliases=[CVE, OTHER], events=[{"introduced": "2"}])
    page = package_page(watch_only, monkeypatch, record(aliases=[CVE.lower()]), excluded)
    totals(page, "0 apply · 1 needs review · KEV status unknown", "Unknown · 1 unscored")
    assert lines(page, "summary").count("1–2 of 2") == 1
    assert ">Affected<" not in page and ">Not affected<" not in page
    assert "Sources disagree" in page


def test_case_variant_dispute_matches_scan(tmp_path):
    from test_package_engine import engine, package

    records = [record(aliases=[CVE.lower()]), record(id="OTHER", aliases=[CVE, OTHER],
                                                    events=[{"introduced": "2"}])]
    with engine(tmp_path, records + [record(id="UNRELATED", aliases=["CVE-2026-1236"])]) as scanner:
        scan, = scanner.scan([package()])
    unrelated, = [f for f in scan.findings if f.vulnerability.primary_id == "CVE-2026-1236"]
    assert unrelated.applicability == A.AFFECTED
    scan = replace(scan, findings=tuple(f for f in scan.findings if f is not unrelated))
    result = dashboard._query_result(scan)
    assert [row["applicability"] for row in result["findings"]] == [f.applicability for f in scan.findings]
    assert all(f.applicability == A.NEEDS_REVIEW for f in scan.findings)
    assert sorted(row["vulnerability"]["advisory_id"] for row in result["findings"]) == sorted(
        f.vulnerability.primary_id for f in scan.findings)


@pytest.mark.parametrize("listed", [False, True])
def test_duplicate_cve_with_opposite_decisions(setup, monkeypatch, listed):
    def query(config, assets):
        asset, = assets
        rows = (finding(asset, Vulnerability(CVE, cvss_score=7, eu_kev=False)),
                finding(asset, Vulnerability(CVE, eu_kev=listed), A.NOT_AFFECTED))
        return [QueryResult(asset, rows, ())]

    monkeypatch.setattr(cli, "_run_query", query)
    page = post(setup[2], "/query", **PRODUCT, version="1").text
    totals(page, f"0 apply · 1 needs review · {int(listed)} on KEV lists", "7 High · 0 unscored")
    assert sum("Needs review" in row for row in lines(page, "summary")) == 2


@pytest.mark.parametrize("source,label", [("cisa", "CISA KEV"), ("eu", "EU KEV"),
                                         ("vulncheck", "VulnCheck KEV"), ("shodan", "Shodan CVEDB")])
def test_only_listed_alias_has_catalogue_label(watch_only, monkeypatch, source, label):
    flags = {"cisa_kev_enabled": source == "cisa", "eu_kev_enabled": source == "eu",
             "vulncheck_enabled": source == "vulncheck", "shodan_cvedb_enabled": source == "shodan"}
    monkeypatch.setenv(watch_only.sources.vulncheck_api_key_env, "synthetic")
    catalog = {OTHER: Evidence(source, "known_exploitation", "Listed")}
    monkeypatch.setattr("cvebeacon.engine.KEVSource.cisa", lambda self: catalog)
    monkeypatch.setattr("cvebeacon.engine.KEVSource.eu", lambda self: catalog)
    monkeypatch.setattr("cvebeacon.optional_sources.VulnCheckSource.kev", lambda self, token: catalog)
    monkeypatch.setattr("cvebeacon.optional_sources.ShodanCVEDBSource.lookup",
                        lambda self, key: CVEDBRecord(key.upper(), kev=key.upper() == OTHER))
    page = package_page(watch_only, monkeypatch, record(aliases=[CVE, OTHER.lower()]), **flags)
    totals(page, "2 apply · 0 need review · 1 on KEV lists", "Unknown · 2 unscored")
    heading, = [line for line in lines(page, "summary") if line.startswith(CVE)]
    assert OTHER + " · " + label in heading and CVE + " · " + label not in heading
    assert "KEV lists enabled · " + label in page
    assert label in page.split("<dt>KEV lists</dt>")[1].split("</dd>")[0]


@pytest.mark.parametrize("answer", ["absent", "failed", "unknown", False, True])
def test_query_requires_a_shodan_answer_for_every_alias(watch_only, monkeypatch, answer):
    def lookup(self, key):
        if key == CVE:
            if answer == "failed":
                raise SourceError("shodan_cvedb", "unavailable")
            if answer == "absent":
                return None
            return CVEDBRecord(key, kev=None if answer == "unknown" else answer)
        return CVEDBRecord(key, kev=False)

    monkeypatch.setattr("cvebeacon.optional_sources.ShodanCVEDBSource.lookup", lookup)
    monkeypatch.setattr("cvebeacon.engine.KEVSource.cisa", lambda self: {})
    page = package_page(watch_only, monkeypatch, record(aliases=[CVE.lower(), OTHER]),
                        shodan_cvedb_enabled=True, cisa_kev_enabled=True)
    summary, flag = {True: ("1 on KEV lists", "Yes"), False: ("0 on KEV lists", "Not listed")}.get(
        answer, ("KEV status unknown", "Unknown"))
    totals(page, "2 apply · 0 need review · " + summary, "Unknown · 2 unscored")
    assert "Shodan CVEDB: " + flag in lines(page, "dd")[lines(page, "dt").index("KEV lists")]
    assert ("Partial results" in page) == (answer == "failed")


def test_query_failed_list_cannot_be_cleared_by_another_list(watch_only, monkeypatch):
    def unavailable(self):
        raise SourceError("cisa_kev", "unavailable")

    monkeypatch.setattr("cvebeacon.engine.KEVSource.cisa", unavailable)
    monkeypatch.setattr("cvebeacon.engine.KEVSource.eu", lambda self: {})
    page = package_page(watch_only, monkeypatch, record(), cisa_kev_enabled=True, eu_kev_enabled=True)
    totals(page, "1 applies · 0 need review · KEV status unknown", "Unknown · 1 unscored")
    assert "Partial results" in page and "cisa_kev" in page


def test_best_valid_alias_score_and_order(watch_only, monkeypatch):
    scores = {CVE: 8.7, OTHER: 11, "CVE-2026-1236": 7.0}
    monkeypatch.setattr(NVDSource, "by_id", lambda self, key: [
        (Vulnerability(key, cvss_score=scores[key], cvss_vector=f"vector-{scores[key]}"),
         Evidence("nvd", "metadata", "Score"))])
    page = package_page(watch_only, monkeypatch, record(aliases=[CVE, OTHER]),
                        record(id="OTHER", aliases=["CVE-2026-1236"]), nvd_enabled=True)
    totals(page, "3 apply · 0 need review · KEV status unknown", "8.7 High · 1 unscored")
    headings = [row for row in lines(page, "summary") if row.startswith("CVE-")]
    assert "CVSS 8.7" in headings[0] and "CVSS 7.0" in headings[1]
    assert "vector-8.7" in page and "vector-11" not in page


@pytest.mark.parametrize("scores", [[8.6], [8.6, 11], [0, -1]])
def test_official_scores_case_and_range(watch_only, monkeypatch, scores):
    metrics = [{"cvssV3_1": {"baseScore": score}} for score in scores]
    payload = {"dataVersion": "5.1", "cveMetadata": {"cveId": CVE, "state": "PUBLISHED"},
               "containers": {"cna": {"metrics": metrics}}}
    monkeypatch.setattr("cvebeacon.engine.HttpClient.get_json", lambda self, url, **kwargs: payload)
    page = package_page(watch_only, monkeypatch, record(aliases=[CVE.lower()]), cve_enabled=True)
    expected = "8.6 High" if scores[0] else "0.0 None"
    totals(page, "1 applies · 0 need review · KEV status unknown", expected + " · 0 unscored")
    assert any(row.startswith(CVE + " · Affected") for row in lines(page, "summary"))


@pytest.mark.parametrize("state", ["PUBLISHED", "REJECTED"])
def test_official_record_keeps_first_tied_score_and_state(watch_only, monkeypatch, state):
    metrics = [{f"cvssV{version.replace('.', '_')}": dict(version=version, baseScore=9.8, vectorString=f"vector-{version}")}
               for version in ("3.1", "3.0", "4.0")]
    payload = {"dataVersion": "5.1", "cveMetadata": {"cveId": CVE, "state": state},
               "containers": {"cna": {"metrics": metrics}}}
    monkeypatch.setattr("cvebeacon.engine.HttpClient.get_json", lambda self, url, **kwargs: payload)
    page = package_page(watch_only, monkeypatch, record(aliases=[CVE]), cve_enabled=True)
    decision = "1 applies · 0 need review" if state == "PUBLISHED" else "0 apply · 1 needs review"
    totals(page, decision + " · KEV status unknown", "9.8 Critical · 0 unscored")
    assert "9.8 · 3.1 · vector-3.1" in page


def test_product_preserves_valid_score_before_merge(watch_only, monkeypatch):
    config = replace(watch_only, sources=replace(watch_only.sources, cve_enabled=False, epss_enabled=False,
                                                cisa_kev_enabled=False, eu_kev_enabled=False, vulncheck_enabled=False))
    data = NVDResult(((Vulnerability(CVE, cvss_score=11), Evidence("nvd", "discovery", "Example")),))
    monkeypatch.setattr(NVDSource, "vulnerabilities", lambda self, **kwargs: data)
    monkeypatch.setattr("cvebeacon.engine.EUVDSource.search", lambda *args: [
        (Vulnerability(CVE, cvss_score=9.6), Evidence("euvd", "metadata", "Example"))])
    page = post(dashboard.create_app(config).test_client(), "/query", mode="cpe", cpe=CPE).text
    totals(page, "1 needs review · KEV status unknown", "9.6 Critical · 0 unscored")
    assert any("CVSS 9.6" in row for row in lines(page, "summary"))


@pytest.mark.parametrize("withdrawn,counts", [(None, "1 affected · 0 need review"),
                                             ("2026-01-01", "0 affected · 1 needs review")])
def test_advisory_without_cve(watch_only, monkeypatch, withdrawn, counts):
    item = record(aliases=[])
    if withdrawn:
        item["withdrawn"] = withdrawn
    page = package_page(watch_only, monkeypatch, item)
    totals(page, "0 apply · 0 need review · KEV status unknown", "Unknown · 0 unscored")
    assert "1 advisory without a CVE · " + counts in lines(page)
    if withdrawn:
        assert "one or more package assessments require review" in page.split("Advisories")[0]


def test_discarded_response_is_failed(setup, monkeypatch):
    def query(config, assets):
        health = SourceHealth("nvd", H.FAILED, NOW, "source response exceeded the size limit")
        return [QueryResult(assets[0], (), (health,), A.COVERAGE_UNKNOWN)]

    monkeypatch.setattr(cli, "_run_query", query)
    page = post(setup[2], "/query", **PRODUCT).text
    assert "Failed · nvd" in lines(page) and "Cut off" not in page
    assert "Failed" in page.split("Source observations for this query")[1]


@pytest.mark.parametrize("sources", ["all", "off", "failed", "partial", "core"])
def test_query_matches_fresh_scan(watch_only, monkeypatch, sources):
    """Compare the rows sent to the template with an independent, history-free inventory scan."""
    monkeypatch.setenv(watch_only.sources.vulncheck_api_key_env, "synthetic")
    enabled = sources != "off"
    flags = {name + "_enabled": enabled for name in ("nvd", "cve", "euvd", "osv", "cisa_kev", "eu_kev", "epss")}
    flags.update(shodan_cvedb_enabled=sources in {"all", "failed"}, vulncheck_enabled=sources in {"all", "failed"})
    config = replace(watch_only, sources=replace(watch_only.sources, **flags))
    client = dashboard.create_app(config).test_client()
    rejected, disputed = "CVE-2026-1236", "CVE-2026-1237"

    def packages(self, assets):
        def result(a):
            def advisory(**kwargs):
                return record(a.ecosystem, a.product, **kwargs)
            rows = (advisory(aliases=[CVE, OTHER.lower()]), advisory(id="NO-CVE", aliases=[]),
                    advisory(id="REJECTED", aliases=[rejected]), advisory(id="YES", aliases=[disputed]),
                    advisory(id="NO", aliases=[disputed], events=[{"introduced": "2.0.0"}]))
            if sources == "failed":
                return OSVResult(error="unavailable")
            return OSVResult(rows, "incomplete" if sources == "partial" else None)
        return {a.target_key: result(a) for a in assets}

    def product(self, cpe_name=None, virtual_match=None, **kwargs):
        if sources == "failed":
            raise SourceError("nvd", "unavailable")
        match = {"vulnerable": True, "criteria": cpe_name or virtual_match}
        return NVDResult(tuple(NVDSource.parse_cve(dict(id=key, configurations=[{"cpeMatch": [match]}]))
                               for key in (CVE, rejected, disputed)), truncated=sources == "partial")

    def official(self, identifier):
        return {"cveMetadata": {"cveId": identifier, "state": "REJECTED" if identifier == rejected else "PUBLISHED"},
                "containers": {"cna": {"metrics": [{"cvssV3_1": {"baseScore": score}} for score in [8.6, 11]],
                                       "affected": [{"vendor": "example", "product": "widget",
                                                     "defaultStatus": "unaffected" if identifier == disputed else "affected"}]}}}

    def catalog(*args):
        if sources in {"failed", "partial"}:
            raise SourceError("catalog", "unavailable")
        return {OTHER: Evidence("cisa_kev", "catalog", "Listed")}

    def euvd(self, vendor, product, identifier=None):
        if sources in {"failed", "partial"}:
            raise SourceError("euvd", "unavailable")
        return [(Vulnerability(identifier or CVE, cvss_score=6), Evidence("euvd", "metadata", "Score"))]

    monkeypatch.setattr(OSVSource, "query_many", packages)
    monkeypatch.setattr(NVDSource, "resolve_cpes", lambda self, a: [
        CPECandidate(f"cpe:2.3:a:{a.vendor}:{a.product}:*:*:*:*:*:*:*:*", "", "a", a.vendor, a.product)])
    monkeypatch.setattr(NVDSource, "vulnerabilities", product)
    monkeypatch.setattr(NVDSource, "by_id", lambda self, key: [])
    monkeypatch.setattr("cvebeacon.engine.CVEListSource.record", official)
    monkeypatch.setattr("cvebeacon.engine.EUVDSource.search", euvd)
    monkeypatch.setattr("cvebeacon.engine.KEVSource.cisa", catalog)
    monkeypatch.setattr("cvebeacon.engine.KEVSource.eu", lambda self: {})
    monkeypatch.setattr("cvebeacon.engine.EPSSSource.scores", lambda self, ids: {})
    monkeypatch.setattr("cvebeacon.optional_sources.VulnCheckSource.kev", catalog)
    monkeypatch.setattr("cvebeacon.optional_sources.ShodanCVEDBSource.lookup",
                        lambda self, key: CVEDBRecord(key.upper(), kev=key.upper() == OTHER))
    monkeypatch.setattr("cvebeacon.optional_sources.ShodanCVEDBSource.discover", lambda self, cpe: CVEDBDiscovery({}))
    rendered = []
    render = dashboard.render_template

    def capture(template, **context):
        if context.get("result"):
            rendered.append(context["result"])
        return render(template, **context)

    monkeypatch.setattr(dashboard, "render_template", capture)
    cases = []
    for i, version in enumerate(["1.0.0", "2.0.0", "", "-", "*", "unknown", "latest", "1.5.0"]):
        cases.extend([("product", dict(vendor="example", product="widget", version=version)),
                      ("cpe", dict(cpe=CPE.replace("example", f"example{i}"), version=version)),
                      ("package", dict(ecosystem="npm", product=f"@example/widget-{i}", version=version)),
                      ("purl", dict(purl=f"pkg:pypi/widget-{i}", version=version))])
    assets = validate_records([dict(fields, asset_id=f"asset-{i}", client="Example", system_id="internal")
                               for i, (_, fields) in enumerate(cases)])
    with QueryEngine(config) as engine:
        scanned = engine.scan(assets)

    def decisions(rows):
        keys = ("advisory_id", "cve_id", "aliases", "source_ids", "rejected", "cvss_score", "cvss_vector",
                "cvss_version", "cisa_kev", "eu_kev", "vulncheck_kev", "shodan_cvedb_kev")
        return sorted((r["applicability"], *(r["vulnerability"].get(k) for k in keys)) for r in rows)

    before = tree(config.config_path.parent)
    for (mode, fields), scan in zip(cases, scanned, strict=True):
        assert post(client, "/query", mode=mode, **fields).status_code == 200
        result = rendered.pop()
        assert result["coverage"] == scan.coverage
        assert decisions(result["findings"]) == decisions(scan.to_dict()["findings"]), (mode, fields)
        assert [(h["source"], h["status"]) for h in result["source_health"]] == [
            (h.source, h.status) for h in scan.source_health]
    assert tree(config.config_path.parent) == before
