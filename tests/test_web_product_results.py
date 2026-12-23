"""Exercise saved web detections, inventory forms and scans together, offline."""

from contextlib import nullcontext
import csv
from dataclasses import replace
from datetime import timedelta
from io import BytesIO, StringIO
import json
import os
import re
from types import SimpleNamespace

from openpyxl import load_workbook
import pytest

from cvebeacon import dashboard_inventory, dashboard_setup, tech_report, web_assets, web_inventory_sync as sync
from cvebeacon.engine import QueryEngine
from cvebeacon.inventory import load_inventory
from cvebeacon.models import Applicability, Asset
from cvebeacon.sources.euvd import EUVDSource
from cvebeacon.sources.nvd import CPECandidate, NVDResult, NVDSource
from cvebeacon.sources.osv import OSVResult
from cvebeacon.state import StateStore
from cvebeacon.web_inventory import web_asset_id
from test_dashboard_inventory import general_paste, general_submit, general_upload
from test_dashboard_web import save
from test_tech_report import export, id_for, page, products_page, scan_result
from test_web_assets_inventory import build, confirmation, managed_rows, preview, row, save_inventory, write_managed
from test_web_inventory_sync import detection, locked, page as changes, post

HOST = "example.com"
JQUERY = '<script src="/jquery-3.4.1.min.js"></script>'


@pytest.fixture
def site(request, tmp_path, monkeypatch):
    web = pytest.importorskip("cvebeacon_extensions.web")
    for module in (dashboard_inventory, dashboard_setup):
        monkeypatch.setattr(module, "schedule_scan_state", lambda config: "none")
    for config, _, _, browser in build(tmp_path, snapshots=getattr(request, "param", False)):
        saved = set()

        def detect(pages, *, run=None):
            pages = {(HOST, path) if isinstance(path, str) else path: data for path, data in pages.items()}
            for host, path in pages:
                if (host, path) not in saved:
                    assert save(browser, hostname=host, path=path).status_code == 303
                    saved.add((host, path))

            def fetch(endpoint, address, **kwargs):
                if endpoint.path == "/jquery-3.4.1.min.js":
                    return web._Response(200, {"content-type": ("application/javascript",)}, b"/* library */")
                if (endpoint.hostname, endpoint.path) not in pages:
                    return web._Response(404, {}, b"")
                server, body = pages[endpoint.hostname, endpoint.path]
                headers = {"content-type": ("text/html",), "server": (server,)}
                return web._Response(200, headers, body.encode())

            allowlist, output = web_assets.paths(config, "Acme")
            with detection(config, run) if run else nullcontext() as run_id:
                web.detect_web(allowlist, output, client="Acme", source_id="web-" + web_assets.client_key("Acme"),
                               run_id=run_id, resolver=SimpleNamespace(resolve=lambda *_: ("93.184.216.34",)),
                               transport=SimpleNamespace(fetch=fetch), host_interval=0, max_workers=1)
            return json.loads(output.with_name(output.name + ".review.json").read_bytes())["products"]

        yield (config, browser), detect


def inventory(browser, rows, *, paste=False, mode="add"):
    text = "asset_id,vendor,product,version,system_id,cpe\n" + rows
    response = (general_paste(browser, text, new_client="Acme") if paste else
                general_upload(browser, text.encode(), new_client="Acme"))
    assert response.status_code == 200
    assert general_submit(browser, response, mode=mode, system_id="4", cpe="5").status_code == 303


def scan(config, outcome="complete"):
    assets = load_inventory(config.effective_inventory, snapshot_directory=web_assets.paths(config, "Acme")[1].parent)
    numbers = {name: id_for(i) for i, name in enumerate(sorted({a.product for a in assets}), 50)}

    def claim(identifier, cpe=""):
        return NVDSource.parse_cve({
            "id": identifier, "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 9.8}}]},
            "configurations": [{"cpeMatch": [{"vulnerable": True, "criteria": cpe}]}],
        })

    def packages(targets):
        return {a.target_key: OSVResult(({
            "id": numbers[a.product], "affected": [{"package": {"ecosystem": a.ecosystem, "name": a.product},
                                                    "versions": [a.version]}],
        },)) for a in targets}

    store = StateStore(config.database_path)
    with QueryEngine(replace(config, sources=replace(config.sources, vulncheck_enabled=False))) as engine:
        engine.nvd.resolve_cpes = lambda a: [CPECandidate(
            f"cpe:2.3:a:{a.vendor}:{a.product}:*:*:*:*:*:*:*:*", "", "a", a.vendor, a.product)]

        def answer(cpe_name="", *, virtual_match="", limit=None):
            cpe = cpe_name or virtual_match
            return NVDResult((claim(numbers[cpe.split(":")[4]], cpe),))

        engine.nvd.vulnerabilities = answer
        engine.nvd.by_id = lambda identifier: [claim(identifier)]
        engine.osv.query_many = packages
        engine.euvd.search = lambda vendor, product, identifier=None: [
            EUVDSource.parse_item({"aliases": identifier or numbers[product], "baseScore": 9.8})]
        engine.cve.record = lambda identifier: {
            "cveMetadata": {"state": "PUBLISHED", "cveId": identifier}, "containers": {"cna": {}}}
        engine.kev.cisa = engine.kev.eu = lambda: {}
        engine.epss.scores = lambda identifiers: {}
        results = engine.scan(assets, known_findings=store.latest_findings())
    for result in results:
        assert len(result.findings) == 1, result
        if result.asset.version:
            assert result.coverage is None and result.findings[0].applicability == Applicability.AFFECTED
        else:
            assert result.findings[0].applicability == Applicability.NEEDS_REVIEW
    if outcome != "complete":
        results = [replace(r, coverage=Applicability.COVERAGE_UNKNOWN,
                           findings=() if outcome == "failed" else r.findings) for r in results]
    store.record_scan(results)
    return assets


def check_views(env, count, pending="", scanned=""):
    query = {"client": "Acme", "window": "all"}
    report = export(env, **query).json
    identifiers = {id_for(i) for i in range(50, 50 + count)}
    status = "Version change pending" if pending else "Monitored"
    assert {f["cve_id"] for r in report["technologies"] for f in r["cves"]} == identifiers
    for row in report["technologies"]:
        if row["technology"] == "PHP":  # Implied by WordPress, with no installed version.
            assert row["coverage"] == "unmonitored" and not row["cves"]
            continue
        assert row["coverage"] == ("version_change_pending" if pending else "monitored")
        assert row["window_count"] == row["current_count"] == (1 if count else None)
        if scanned:
            assert row["versions"] == [scanned]
    for view in ("site", "tech"):
        text = products_page(env, "Acme", view)
        assert status in text and "Ready to add" not in text and pending in text
        assert "detected ," not in text
        assert text.split("</table>")[0].count("1 CVE</a>") == count
        assert ("Critical" in text) == bool(count)
        if scanned:
            assert f"Scanned {scanned}" in text
        if not pending:
            assert "Add selected" not in text
    for options in ({}, {"print": "1"}):
        text = page(env, **query, **options).text
        assert status in text and pending in text and scanned in text
        if options and count:
            assert f"{count} CVEs in window · {count} critical" in text
        assert set(re.findall(r"CVE-2024-\d+", text)) == identifiers
    lines = list(csv.DictReader(StringIO(export(env, "csv", **query).text)))
    assert {r["CVE ID"] for r in lines} == (identifiers or {""})
    assert all(status in r["Status"] and pending in r["Status"] for r in lines if r["Technology"] != "PHP")
    if scanned:
        assert {r["Versions"] for r in lines} == {scanned}
    book = load_workbook(BytesIO(export(env, "xlsx", **query).data))
    try:
        assert {r[5] for r in book["CVEs"].iter_rows(min_row=8, values_only=True)} == identifiers
        for row in book["Technologies"].iter_rows(min_row=8, values_only=True):
            if row[1] == "PHP":
                continue
            assert status in row[4] and pending in row[4] and row[5:7] == ((1, 1) if count else (None, None))
            if scanned:
                assert row[2] == scanned
    finally:
        book.close()


@pytest.mark.parametrize("site", [True], indirect=True)
def test_snapshot_products_are_already_monitored(site):
    env, detect = site
    products = detect({"/": ("nginx/1.4.0", JQUERY)})
    assets = scan(env[0])
    assert {a.asset_id for a in assets} == {p["asset_id"] for p in products}
    assert {a.product: a.version for a in assets} == {"nginx": "1.4.0", "jquery": "3.4.1"}
    assert all(re.fullmatch("web-[0-9a-f]{16}", a.system_id) for a in assets)
    assert any(a.purl == "pkg:npm/jquery@3.4.1" for a in assets)
    check_views(env, 2)
    assert "/web-assets/inventory/save" not in preview(env[1], action="all").text


@pytest.mark.parametrize("site", [False, True], indirect=True)
def test_versionless_web_dismissal_keeps_exposure_totals(site, monkeypatch):
    from test_dashboard_decisions import day, detail, dismiss, preview as decision_preview
    from test_dashboard_page_performance import _summary_values

    env, detect = site
    config, browser = env
    assert post(browser, "mode", mode="auto").status_code == 303
    html_rules(monkeypatch, {"widget": {"cpe": "cpe:2.3:a:sample:widget:*:*:*:*:*:*:*:*"}})
    item, = detect({"/": ("", "widget=")}, run=1)
    if not (config.inventory and config.inventory.web_snapshots):
        assert save_inventory(browser, preview(browser, without_version=[item["asset_id"]])).status_code == 303
    asset, = scan(config)
    assert not asset.version
    assert f'max="{day(7)}"' in detail(browser).text
    assert decision_preview(browser, end=day(8)).status_code == 400
    dismiss(browser, end=day(7))
    home = browser.get("/").text
    assert "1 dismissed finding" in home and _summary_values(home)["Findings needing review"] == "1"
    products = products_page(env, "Acme", "tech")
    assert "1 CVE" in products and f"exact_asset={asset.asset_id}" in products
    query = {"current": "web", "exact_asset": asset.asset_id}
    page = browser.get("/findings", query_string=query).text
    assert _summary_values(page)["Findings needing review"] == "1"
    assert id_for(50) in page and "Dismissed by admin" in page
    assert id_for(50) not in browser.get("/findings", query_string={**query, "work": "open"}).text


def test_auto_web_dismissal_keeps_all_exposures_and_one_open_item(site):
    from test_dashboard_decisions import dismiss
    from test_dashboard_page_performance import _summary_values

    env, detect = site
    config, browser = env
    assert post(browser, "mode", mode="auto").status_code == 303
    detect({"/": ("nginx/1.2.3", JQUERY)}, run=1)
    assert len(scan(config)) == 2
    dismiss(browser)
    home = browser.get("/").text
    assert "1 dismissed finding" in home and _summary_values(home)["Affected findings"] == "2"
    assert 'aria-label="Acme · Affected advisories · 2"' in browser.get("/watch/clients").text
    assert products_page(env, "Acme", "tech").split("</table>")[0].count("1 CVE</a>") == 2
    for query, count in (("", "2"), ("work=open", "1"), ("work=dismissed", "1")):
        page = browser.get("/findings?" + query).text
        assert _summary_values(page)["Affected findings"] == "2"
        assert f"{count} matching finding" in page


def test_hidden_login_version_cannot_explain_old_inventory(site):
    env, detect = site
    products = detect({"/": ("", '<meta name="generator" content="WordPress 6.5">'),
                       "/login": ("", '<meta name="generator" content="WordPress">')})
    assert sorted(p["versions"] for p in products if p["product"] == "wordpress") == [[], ["6.5"]]
    inventory(env[1], f"cms,wordpress,wordpress,6.4,{HOST},\n", paste=True)
    scan(env[0])
    check_views(env, 0, "detected 6.5, inventory 6.4")
    assert products_page(env, "Acme").count("Version change pending") == 2


def test_inferred_php_needs_an_independent_inventory_row(site):
    env, detect = site
    config, browser = env
    items = detect({"/": ("", '<meta name="generator" content="WordPress 6.5">')})
    php = next(p for p in items if p["product"] == "php")
    key = php["asset_id"]
    assert php["evidence_types"] == ["implied"]
    assert key not in confirmation(preview(browser, action="all"))["pick"]
    assert 'name="v-' not in row(products_page(env, "Acme"), "PHP")
    assert "/inventory/save" not in preview(browser, [key], {key: "8.3"}).text
    inventory(browser, f"runtime,php,php,8.2,{HOST},\n", paste=True)
    scan(config)
    assert "Already monitored" in preview(browser, [key], {key: "8.3"}).text
    for view in ("site", "category", "tech"):
        text = row(products_page(env, "Acme", view), "PHP")
        assert "Monitored" in text and "1 CVE</a>" in text and "Scanned 8.2" in text
    query = dict(client="Acme", window="all")
    report = next(r for r in export(env, **query).json["technologies"] if r["technology"] == "PHP")
    assert report["coverage"] == "monitored" and report["versions"] == ["8.2"]
    assert report["current_count"] == report["window_count"] == 1
    for printed in ("0", "1"):
        assert id_for(50) in page(env, **query, print=printed).text
    assert id_for(50) in export(env, "csv", **query).text
    book = load_workbook(BytesIO(export(env, "xlsx", **query).data))
    try:
        assert [r[5] for r in book["CVEs"].iter_rows(min_row=8, values_only=True)] == [id_for(50)]
    finally:
        book.close()


@pytest.mark.parametrize("cpe", ["", "cpe:2.3:a:jquery:jquery:3.4.1:*:*:*:*:*:*:*"])
def test_detected_package_matches_ordinary_csv_row(site, cpe):
    env, detect = site
    item, = detect({"/": ("", JQUERY)})
    assert item["package"] == "jquery" and item["ecosystem"] == "npm"
    inventory(env[1], f"library,jquery,jquery,3.4.1,{HOST},{cpe}\n")
    scan(env[0])
    check_views(env, 1)
    assert "/web-assets/inventory/save" not in preview(env[1], action="all").text


@pytest.mark.parametrize("detected,typed,with_cpe", [
    ("v3", "3.5.1", False), ("v3", "3.5.1", True), ("7", "7.4.3", False), ("2.4", "2.4.62", True),
])
def test_confirmed_version_is_used_after_saving(site, monkeypatch, detected, typed, with_cpe):
    env, detect = site
    config, browser = env
    if detected == "2.4":
        item, = detect({"/": ("Apache/2.4", "")})
        assert item["cpe"]
        assert save_inventory(browser, preview(browser, action="all")).status_code == 303
        old, = managed_rows(config)
        assert old.version == detected
        inventory(browser, f"{old.asset_id},apache,http_server,{typed},{HOST},{item['cpe']}\n",
                  paste=True, mode="replace")
    else:
        rules = pytest.importorskip("cvebeacon_extensions.webrules")
        cpe = "cpe:2.3:a:widget:widget:*:*:*:*:*:*:*:*" if with_cpe else ""
        rule = rules._rule("widget", "widget" if with_cpe else "file-name", "widget", "js-library",
                           "html" if with_cpe else "url", "widget.js", name="Widget", fixed_version=detected, cpe=cpe)
        compiled = rules._CompiledRule(rule, re.compile(rule.pattern), None)
        monkeypatch.setattr(rules, "_rule_index", lambda: (compiled,))
        item, = detect({"/": ("", '<script src="/widget.js"></script>')})
        assert item["inventory"] == with_cpe
        assert "/web-assets/inventory/save" not in preview(browser, action="all").text
        key = item["asset_id"]
        assert save_inventory(browser, preview(browser, [key], {key: typed})).status_code == 303
    assert item["versions"] == [detected]
    asset, = scan(config)
    assert asset.version == typed
    check_views(env, 1, scanned=typed)


def test_products_read_only_finding_summaries(site, monkeypatch):
    env, detect = site
    detect({"/": ("nginx/1.4.0", "")})
    inventory(env[1], f"server,nginx,nginx,1.4.0,{HOST},\n")
    scan(env[0])

    def unexpected(*args, **kwargs):
        pytest.fail("Products decoded a full vulnerability record")
    monkeypatch.setattr(tech_report, "_finding", unexpected)
    for view in ("site", "tech"):
        assert "1 CVE</a>" in products_page(env, "Acme", view)


def test_two_start_pages_add_one_inventory_entry(site):
    env, detect = site
    config, browser = env
    products = detect({"/": ("nginx/1.4.0", ""), "/about": ("nginx/1.4.0", "")})
    assert len({p["asset_id"] for p in products}) == 2
    assert "Add all 1 ready products" in products_page(env, "Acme")
    assert save_inventory(browser, preview(browser, action="all")).status_code == 303
    assert len(managed_rows(config)) == len(scan(config)) == 1
    assert products_page(env, "Acme").count("1 CVE</a>") == 2
    assert "/web-assets/inventory/save" not in preview(browser, action="all").text


@pytest.mark.parametrize("version", ["2.4.62", "2.4-rc1", "2.40"])
def test_changes_respects_the_confirmed_release(site, version):
    (config, browser), detect = site
    assert post(browser, "mode", mode="auto").status_code == 303
    item, = detect({"/": ("Apache/2.4", "")})
    inventory(browser, f"server,apache,http_server,{version},{HOST},{item['cpe']}\n")
    detect({"/": ("Apache/2.4", "")}, run=1)
    assert [a.version for a in managed_rows(config)] == [version]
    assert not sync.inspect(config, "Acme").proposals
    assert "/inventory/save" not in preview(browser, action="all").text
    if version == "2.40":
        assert "Version change pending" in products_page((config, browser), "Acme")
    else:
        scan(config)
        check_views((config, browser), 1, scanned=version)


def test_auto_does_not_shorten_a_more_specific_release(site):
    (config, browser), detect = site
    assert post(browser, "mode", mode="auto").status_code == 303
    detect({"/": ("Apache/2.4.62", "")}, run=1)
    detect({"/": ("Apache/2.4", "")}, run=2)
    assert [a.version for a in managed_rows(config)] == ["2.4.62"]
    scan(config)
    check_views((config, browser), 1, scanned="2.4.62")


def handover_form(text):
    token = re.search(r'name="handover_token" value="([a-f0-9]{64})"', text)
    assert token
    return dict(handover_token=token[1], manual_page=re.search(r'name="manual_page" value="(\d+)"', text)[1],
                manual=re.findall(r'name="manual" value="([^"]+)"', text))


def test_back_cannot_replay_handover_after_a_second_keep(site):
    from test_dashboard_accounts import login
    from test_web_inventory_sync import selection

    (config, browser), detect = site
    other = browser.application.test_client()
    login(other, "admin")
    assert post(browser, "mode", mode="auto").status_code == 303
    detect({"/": ("nginx/1.0", "")}, run=1)
    assert post(browser, "mode", mode="review").status_code == 303
    item, = detect({"/": ("nginx/2.0", "")}, run=2)
    assert post(other, "keep-version", **selection(changes(other), item)).status_code == 303
    path = sync.state_path(config, "Acme")
    kept = path.read_bytes()
    form = handover_form(changes(browser))
    selected = handover_form(post(browser, "handover", **form).text)
    assert post(browser, "confirm-handover", **selected).status_code == 303
    assert post(browser, "confirm-handover", **selected).status_code == 409
    assert post(other, "keep-version", **selection(changes(other), item)).status_code == 303
    assert path.read_bytes() == kept
    replay = (post(browser, "handover", **form).status_code,
              post(browser, "confirm-handover", **selected).status_code)
    users = browser.application.extensions["dashboard_users"]
    grants = sum(e.action.startswith("web_inventory_sync_handover:") for e in users.audit_entries())
    assert post(browser, "mode", mode="auto").status_code == 303
    detect({"/": ("nginx/3.0", "")}, run=3)
    assert (replay, grants, [a.version for a in managed_rows(config)]) == ((409, 409), 1, ["1.0"])


def test_review_shows_the_removal_policy_before_handover(site):
    (_, browser), detect = site
    assert post(browser, "mode", mode="review", auto_remove="on").status_code == 303
    pages = {"/": ("nginx/1.0", "")}
    detect(pages)
    assert save_inventory(browser, preview(browser, action="all")).status_code == 303
    detect(pages, run=1)
    text = changes(browser)
    assert "Off in Review, on in Auto" in text and "Automatic removal is off." not in text
    assert 'aria-label="Manually managed rows"' in text and "Rows outside Auto" not in text
    confirm = post(browser, "handover", **handover_form(text))
    assert "mode stays Review" in confirm.text and "Automatic removal is on in Auto mode" in confirm.text
    assert "next complete detection" in confirm.text and "since the second miss" in confirm.text


def test_handover_is_explicit_and_scoped_to_the_site_and_client(site, monkeypatch):
    (config, browser), detect = site
    assert post(browser, "mode", mode="auto", auto_remove="on").status_code == 303
    pages = {(host, "/"): ("nginx/1.4", "") for host in (HOST, "other.example.com")}
    items = detect(pages)
    assert len(items) == 2
    assert save_inventory(browser, preview(browser, action="all")).status_code == 303
    old = managed_rows(config)
    other = [replace(a, client="Other", asset_id=web_asset_id(
        "Other", "https", a.system_id, 443, "/", a.vendor, a.product) + "-m") for a in old]
    write_managed(config, other, "Other")
    later = {site: ("nginx/2.0", "") for site in pages}
    detect(later, run=1)
    text = changes(browser)
    assert "Let Auto manage the selected rows" in text
    form = handover_form(text)
    assert len(form["manual"]) == 2
    key = next(p["asset_id"] for p in items if p["hostname"] == HOST)
    form["manual"] = [key]
    confirm = post(browser, "handover", **form)
    assert confirm.status_code == 200 and "1 row" in confirm.text and "grace" in confirm.text
    assert "next complete detection" in confirm.text and "mode stays Auto" in confirm.text
    assert "two consecutive" in confirm.text and f"{config.web.removal_grace_days} days" in confirm.text
    assert "Automatic removal is on" in confirm.text
    assert len(sync.inspect(config, "Acme").manual_rows) == 2
    selected = handover_form(confirm.text)
    assert post(browser, "confirm-handover", **dict(selected, manual=[items[0]["asset_id"], items[1]["asset_id"]])).status_code == 409
    assert post(browser, "confirm-handover", **selected).status_code == 303
    assert not json.loads(sync.state_path(config, "Acme").read_bytes())["binding"]
    assert post(browser, "confirm-handover", **selected).status_code == 409
    assert managed_rows(config) == old
    detect(later, run=2)
    assert {a.system_id: a.version for a in managed_rows(config)} == {HOST: "2.0", "other.example.com": "1.4"}
    assert managed_rows(config, "Other") == other
    assert len(sync.inspect(config, "Acme").manual_rows) == 1
    now = sync._now()
    monkeypatch.setattr(sync, "_now", lambda: now)
    missing = {site: ("", "") for site in pages}
    detect(missing, run=3)
    detect(missing, run=4)
    assert len(managed_rows(config)) == 2
    now += timedelta(days=config.web.removal_grace_days, seconds=1)
    detect(missing, run=5)
    assert managed_rows(config) == [a for a in old if a.system_id != HOST]
    assert managed_rows(config, "Other") == other


def html_rules(monkeypatch, products):
    rules = pytest.importorskip("cvebeacon_extensions.webrules")
    compiled = []
    for name, options in products.items():
        for suffix in ("", "-also"):
            pattern = f"{name}{suffix}="
            values = {"vendor": "sample", "name": name, **options}
            rule = rules._rule(name + suffix, values.pop("vendor"), name, "web-server", "html", pattern,
                               version=pattern + r"([0-9.]+)", **values)
            compiled.append(rules._CompiledRule(rule, re.compile(rule.pattern), re.compile(rule.version_pattern)))
    monkeypatch.setattr(rules, "_rule_index", lambda: compiled)


def test_handover_paging_authority_and_atomic_publication(site, monkeypatch):
    from cvebeacon import inventory_journal
    from test_dashboard_accounts import login

    (config, browser), detect = site
    assert post(browser, "mode", mode="auto").status_code == 303
    names = {f"widget-{i}": {} for i in range(101)}
    html_rules(monkeypatch, names)
    pages = {"/": ("", " ".join(name + "=1.2" for name in names))}
    assert len(detect(pages)) == 101
    assert save_inventory(browser, preview(browser, action="all")).status_code == 303
    detect(pages, run=1)
    first, last = (changes(browser, manual_page=n) for n in (1, 2))
    form, other = handover_form(first), handover_form(last)
    assert "Select all on this page" in first and 'manual_page=2' in first
    assert len(form["manual"]) == 100 and len(other["manual"]) == 1
    assert not re.search(r'<input[^>]*(?:all_manual|name="manual")[^>]*checked', first)
    assert post(browser, "handover", **dict(form, manual=other["manual"])).status_code == 409
    assert post(browser, "handover", **dict(form, manual=[])).status_code == 409
    confirm = post(browser, "handover", **dict(form, manual=[], all_manual="on"))
    assert confirm.status_code == 200 and "100 rows" in confirm.text
    selected = handover_form(confirm.text)
    assert selected["manual"] == form["manual"]
    app = browser.application
    users = app.extensions["dashboard_users"]
    reader = app.test_client()
    login(reader, "webonly")
    assert "Let Auto manage" not in changes(reader)
    assert post(reader, "confirm-handover", **selected).status_code == 403
    assert post(browser, "confirm-handover", csrf="wrong", **selected).status_code == 400
    with locked(config):
        assert post(browser, "confirm-handover", **selected).status_code == 409
    writes = len(users.audit_entries())
    original = inventory_journal.replace_bytes

    def fail_sync(path, data):
        if path.name == inventory_journal.PARTS["sync"]:
            raise OSError
        original(path, data)

    with monkeypatch.context() as patch:
        patch.setattr(inventory_journal, "replace_bytes", fail_sync)
        assert post(browser, "confirm-handover", **selected).status_code == 503
    assert len(users.audit_entries()) == writes
    assert len(sync.inspect(config, "Acme").manual_rows) == 101
    assert post(browser, "confirm-handover", **selected).status_code == 303
    assert handover_form(changes(browser))["manual"] == other["manual"]
    audit = [e for e in users.audit_entries() if e.action.startswith("web_inventory_sync_handover:")]
    assert len(audit) == 1 and audit[0].actor == "admin" and not users.verify_audit()
    assert json.loads(audit[0].action.split(":", 1)[1])["asset_ids"] == selected["manual"]


@pytest.mark.parametrize("change", ["session", "detection", "mode", "removal", "global", "grace", "restored", "replace"])
def test_both_handover_steps_require_the_original_publication_and_settings(site, change):
    from test_dashboard_accounts import login

    (config, browser), detect = site
    mode = "auto" if change == "removal" else "review"
    removal = "default" if change == "global" else "off"
    assert post(browser, "mode", mode=mode, auto_remove=removal).status_code == 303
    pages = {"/": ("nginx/1.0", "")}
    detect(pages)
    assert save_inventory(browser, preview(browser, action="all")).status_code == 303
    detect(pages, run=1)
    path = config.inventory_directory / f"{dashboard_inventory.client_key('Acme')}.json"
    original = path.read_bytes()
    form = handover_form(changes(browser))
    selected = handover_form(post(browser, "handover", **form).text)
    other = browser.application.test_client()
    login(other, "admin")
    if change == "session":
        browser = other
    elif change == "detection":
        # A standalone detection can replace the review without touching sync state.
        detect({"/": ("nginx/1.1", "")})
    elif change in {"mode", "removal"}:
        assert post(other, "mode", mode="auto", auto_remove="on" if change == "removal" else "off").status_code == 303
    elif change in {"grace", "global"}:
        text = config.config_path.read_text(encoding="utf-8")
        setting = "removal_grace_days = 7" if change == "grace" else "inventory_auto_remove = true"
        config.config_path.write_text(text + f"\n[web]\n{setting}\n", encoding="utf-8", newline="\n")
    elif change == "restored":
        path.write_bytes(original.replace(b"1.0", b"2.0"))
        path.write_bytes(original)
        os.utime(path, (1700000000, 1700000000))
    else:
        assert post(browser, "confirm-handover", **selected).status_code == 303
        assert post(browser, "confirm-handover", **selected).status_code == 409
        asset, = managed_rows(config)
        text = ("asset_id,vendor,product,version,system_id,category\n"
                f"{asset.asset_id},nginx,nginx,1.0,{HOST},{asset.category}\n")
        pasted = general_paste(other, text, new_client="Acme")
        assert general_submit(other, pasted, mode="replace", system_id="4", category="5").status_code == 303
    assert path.read_bytes() == original
    assert post(browser, "handover", **form).status_code == 409
    assert post(browser, "confirm-handover", **selected).status_code == 409
    assert len(sync.inspect(config, "Acme").manual_rows) == 1
    if change in {"grace", "global"}:
        from cvebeacon import dashboard
        from cvebeacon.config import load_config

        app = dashboard.create_app(load_config(config.config_path), session_app=browser.application)
        try:
            browser.application = app
            assert post(browser, "handover", **form).status_code == 409
            assert post(browser, "confirm-handover", **selected).status_code == 409
            text = changes(browser)
            fresh = post(browser, "handover", **handover_form(text))
            assert fresh.status_code == 200
            if change == "grace":
                assert "7 days" in fresh.text
            else:
                assert "Off in Review, on in Auto" in text
                assert "Automatic removal is on in Auto mode" in fresh.text
        finally:
            app.extensions["dashboard_jobs"].shutdown()


def test_handover_describes_only_eligible_versions(site):
    (_, browser), detect = site
    assert post(browser, "mode", mode="review", auto_remove="off").status_code == 303
    pages = {"/": ("nginx/1.0", ""), "/other": ("nginx/2.0", ""), "/old": ("nginx/3.0", "")}
    items = detect(pages)
    assert save_inventory(browser, preview(browser, action="all")).status_code == 303
    pages["/old"] = ("", "")
    detect(pages, run=1)
    text = changes(browser)
    table = text.split("Manually managed rows", 1)[1].split("</table>", 1)[0]
    assert "web-sync-table" in table and 'data-label="Version"' in table
    for version in ("1.0", "2.0"):
        assert f'aria-label="Select nginx {version} on {HOST}' in text
    assert "Not detected at the original site" in text
    form = handover_form(text)
    assert len(form["manual"]) == 2
    confirm = post(browser, "handover", **dict(form, all_manual="on"))
    assert confirm.status_code == 200 and "mode stays Review" in confirm.text
    assert "Automatic removal is off" in confirm.text
    assert handover_form(confirm.text)["manual"] == form["manual"]
    forged = dict(form, manual=[p["asset_id"] for p in items])
    assert post(browser, "handover", **forged).status_code == 409


@pytest.mark.parametrize("change", ["row", "run", "missing", "incomplete", "product", "site"])
def test_handover_rejects_stale_or_unconfirmed_rows(site, change):
    (config, browser), detect = site
    pages = {"/": ("nginx/1.4", JQUERY)}
    detect(pages)
    assert save_inventory(browser, preview(browser, action="all")).status_code == 303
    old = managed_rows(config)
    detect(pages, run=1)
    assert sync.inspect(config, "Acme").evidence.complete
    form = handover_form(changes(browser))
    selected = handover_form(post(browser, "handover", **form).text)
    if change == "missing":
        detect({"/": ("nginx/1.4", "")}, run=2)
    if change in {"product", "site"}:
        fields = {"product": "other", "purl": "", "ecosystem": ""} if change == "product" else {"system_id": "elsewhere.example"}
        write_managed(config, [old[0], replace(old[1], **fields)])
    if change == "incomplete":
        output = web_assets.paths(config, "Acme")[1]
        review = output.with_name(output.name + ".review.json")
        data = json.loads(review.read_bytes())
        next(iter(data["run"]["inventory_sync"]["sites"].values()))[-1] = False
        web_assets.replace_bytes(review, json.dumps(data).encode())
    if change in {"missing", "incomplete", "product", "site"}:
        form = handover_form(changes(browser))
        assert len(form["manual"]) == (0 if change == "incomplete" else 1)
        form["manual"] = [a.asset_id[:-2] for a in old]
        assert post(browser, "handover", **form).status_code == 409
    if change == "row":
        write_managed(config, [old[0], replace(old[1], category="private")])
    if change == "run":
        detect(pages, run=2)
    assert post(browser, "confirm-handover", **selected).status_code == 409
    assert len(sync.inspect(config, "Acme").manual_rows) == 2


@pytest.mark.parametrize("site", [False, True], indirect=True)
@pytest.mark.parametrize("sites", [1, 2])
@pytest.mark.parametrize("outcome", ["complete", "off", "failed", "waiting"])
def test_real_detection_matrix(site, sites, outcome, monkeypatch):
    """Eight inventory sources by four observations, two site counts and four scan outcomes."""
    env, detect = site
    config, browser = env
    hosts = (HOST, "other.example.com")[:sites]
    snapshots = config.inventory is not None and config.inventory.web_snapshots
    kinds = ["snapshot"] if snapshots else ["same", "other", "blank", "global", "package", "cpe", "added"]
    products, pages, records = {}, {}, []
    for kind in kinds:
        for case in ("one", "two", "none", "endpoints"):
            name = f"{kind}-{case}"
            cpe = f"cpe:2.3:a:sample:{name}:*:*:*:*:*:*:*:*" if kind in {"snapshot", "cpe"} else ""
            package = kind == "package"
            products[name] = dict(ecosystem="npm", package=name) if package else dict(cpe=cpe)
            if kind not in {"added", "snapshot"}:
                for host in (("",) if kind == "global" else hosts):
                    version = {"other": "2.6", "blank": ""}.get(kind, "1.4")
                    records.append(f"row-{len(records)},sample,{name},{version},{host},{cpe},{'npm' if package else ''}")
    html_rules(monkeypatch, products)
    if records:
        text = "asset_id,vendor,product,version,system_id,cpe,ecosystem\n" + "\n".join(records) + "\n"
        upload = general_upload(browser, text.encode(), new_client="Acme")
        assert general_submit(browser, upload, system_id="4", cpe="5", ecosystem="6").status_code == 303
        initial = " ".join(name + "=" for name in products if name.startswith("added-"))
        items = detect({(host, "/"): ("", initial) for host in hosts})
        assert len(items) == 4 * sites
        picks = [p["asset_id"] for p in items]
        assert save_inventory(browser, preview(browser, without_version=picks)).status_code == 303
        assert sum(not a.version for a in managed_rows(config)) == 8 * sites
    for host in hosts:
        first = [name + ("=" if name.endswith("-none") else "=1.4") for name in products]
        first.extend(name + "-also=1.0" for name in products if name.endswith("-two"))
        pages[host, "/"] = ("", " ".join(first))
        pages[host, "/more"] = ("", " ".join(name + "=3.0" for name in products if name.endswith("-endpoints")))
    items = detect(pages)
    assert len(items) == 5 * len(kinds) * sites
    assert all(set(p["versions"]) == {"1.4", "1.0"} and not p["inventory"]
               for p in items if p["product"].endswith("-two"))
    if outcome != "waiting":
        scan(config, outcome)
    query = dict(client="Acme", window="all")
    data = export(env, **query).json["technologies"]
    lines = list(csv.DictReader(StringIO(export(env, "csv", **query).text)))
    book = load_workbook(BytesIO(export(env, "xlsx", **query).data))
    try:
        cells = list(book["Technologies"].iter_rows(min_row=8, values_only=True))
    finally:
        book.close()
    screen = re.findall(r'<tr>\s*<th scope="row" class="tech-report-name".*?</tr>', page(env, **query).text, re.S)
    cards = re.findall(r'<article class="report-tech-card">.*?</article>', page(env, print="1", **query).text, re.S)
    tech = {m[1]: row for row in products_page(env, "Acme", "tech").split("</tr>")
            if (m := re.search(r"<strong>([a-z-]+)</strong>", row))}
    endpoints = products_page(env, "Acme")
    assert len(data) == len(lines) == len(cells) == len(screen) == len(cards) == len(products) * sites
    for report, line, values, table, card in zip(data, lines, cells, screen, cards):
        name, host = report["technology"], report["site"]
        kind, case = name.split("-")
        unknown = kind in {"blank", "added", "snapshot"} and case == "none"
        status = {"waiting": "Awaiting scan", "complete": "Monitored"}.get(outcome, "Coverage unknown")
        found = outcome in {"complete", "off"}
        if kind == "snapshot" and case == "two":
            status, found = "Needs review", False
        elif kind in {"blank", "added", "other"} and case != "none":
            status = ("Version change pending" if kind == "other" else
                      "Needs review" if case == "two" or (kind == "added" and case == "one") else "Ready to add")
            found = False
        elif (case == "endpoints" and not snapshots) or (unknown and outcome != "waiting"):
            status = "Coverage unknown"
        count = 1 if found else None
        assert report["window_count"] == report["current_count"] == count, report
        assert len(report["cves"]) == int(found)
        if found and unknown:
            assert report["cves"][0]["applicability"] == "needs_review"
            assert report["versions"] == ["Version not disclosed"]
        assert (line["Site"], line["Technology"]) == values[:2] == (host, name)
        assert values[5:7] == (count, count) and bool(line["CVE ID"]) == found
        assert all(status in s for s in (line["Status"], values[4], table, card, tech[name])), (name, status)
        assert ("Critical" in tech[name]) == found
        for item in (p for p in items if p["hostname"] == host and p["product"] == name):
            endpoint = endpoints.split('id="product-' + item["asset_id"] + '"')[1].split("</tr>")[0]
            assert ("Critical" in endpoint) == (found and (snapshots or item["versions"] != ["3.0"]))


def test_mixed_group_exports_only_contributing_versions_per_finding(site):
    env, detect = site
    config, browser = env
    # Without a disclosed release both confirmed rows contribute.
    detect({"/": ("nginx", ""), "/other": ("nginx", "")})
    inventory(browser, f"blank,nginx,nginx,,{HOST},\nexact,nginx,nginx,2.0,{HOST},\n")
    blank, exact = managed_rows(config)
    StateStore(config.database_path).record_scan([scan_result(blank, 50, 52), scan_result(exact, 51, 52)])
    result, = export(env, client="Acme").json["technologies"]
    unknown = "Version not disclosed"
    assert result["possible"] and set(result["versions"]) == {unknown, "2.0"}
    expected = {id_for(50): [unknown], id_for(51): ["2.0"], id_for(52): ["2.0", unknown]}
    assert {f["cve_id"]: f["versions"] for f in result["cves"]} == expected
    assert [f["applicability"] for f in result["cves"]] == ["needs_review", "affected", "affected"]
    lines = csv.DictReader(StringIO(export(env, "csv", client="Acme").text))
    assert {line["CVE ID"]: line["Versions"].split(", ") for line in lines} == expected
    book = load_workbook(BytesIO(export(env, "xlsx", client="Acme").data))
    try:
        assert {r[5]: r[2].split(", ") for r in book["CVEs"].iter_rows(min_row=8, values_only=True)} == expected
    finally:
        book.close()


def test_manual_versions_and_coverage_stay_separate(site, monkeypatch):
    env, detect = site
    config, browser = env
    html_rules(monkeypatch, {"swiperish": {"vendor": "file-name", "name": "Swiperish"}})
    items = detect({"/": ("", "swiperish=1.2"), "/two": ("", "swiperish=1.2"), "/three": ("", "swiperish=2.3")})
    assert len(items) == 3 and not any(p["inventory"] for p in items)
    inventory(browser, f"one-m,swiperish,swiperish,1.2,{HOST},\n")
    scan(config)
    result, = export(env, client="Acme", window="all").json["technologies"]
    assert result["asset_ids"] == sorted(p["asset_id"] for p in items) and result["versions"] == ["1.2"]
    assert result["coverage"] == "coverage_unknown" and result["current_count"] == 1
    assert products_page(env, "Acme", "tech").count("<strong>Swiperish</strong>") == 1
    text = products_page(env, "Acme")
    for item in items:
        endpoint = text.split(f'id="product-{item["asset_id"]}"')[1].split("</tr>")[0]
        assert ("Critical" in endpoint) == (item["versions"] == ["1.2"])
        assert ("Needs review" in endpoint) == (item["versions"] == ["2.3"])
    line, = csv.DictReader(StringIO(export(env, "csv", client="Acme", window="all").text))
    assert line["CVE ID"] == id_for(50) and line["Status"] == "Coverage unknown" and line["Versions"] == "1.2"


def test_plain_package_is_monitored_before_bulk_add(site):
    env, detect = site
    _, browser = env
    items = detect({"/": ("nginx/1.4", JQUERY)})
    inventory(browser, f"import,jquery,jquery,3.4.1,{HOST},\n")
    assert "Monitored" in row(products_page(env, "Acme"), "jQuery")
    assert confirmation(preview(browser, action="all"))["pick"] == [p["asset_id"] for p in items if p["product"] == "nginx"]


def test_package_checks_both_plain_names_and_matches_one_sided_cpe(site, monkeypatch):
    env, detect = site
    _, browser = env
    html_rules(monkeypatch, {"vue.js": dict(vendor="vuejs", name="Vue", ecosystem="npm", package="vue"),
                             "server": {}})
    items = detect({"/": ("", "vue.js=3.3.4 server=1.2")})
    library = next(p for p in items if p.get("package") == "vue")
    server = next(p for p in items if p["product"] == "server")
    for spelling, cpe in [("vue", ""), ("vue.js", ""), ("vue.js", "cpe:2.3:a:vuejs:vue.js:3.3.4:*:*:*:*:*:*:*")]:
        inventory(browser, f"import,vuejs,{spelling},3.3.4,{HOST},{cpe}\n", mode="replace")
        label = "Existing inventory row import" if spelling == "vue" else "Monitored"
        assert label in row(products_page(env, "Acme"), "Vue")
        assert confirmation(preview(browser, action="all"))["pick"] == [server["asset_id"]]
        key = library["asset_id"]
        assert "/inventory/save" not in preview(browser, [key], {key: "3.3.4"}).text


@pytest.mark.parametrize("scoped", [False, True])
def test_foreign_product_ids_cannot_drive_sync(site, monkeypatch, scoped):
    env, detect = site
    config, browser = env
    cpe = "cpe:2.3:o:sample:sample:*:*:*:*:*:*:*:*" if scoped else ""
    html_rules(monkeypatch, {"sample": {"cpe": cpe}})
    assert post(browser, "mode", mode="review").status_code == 303
    item, = detect({"/": ("", "sample=2")}, run=1)
    foreign = web_asset_id("Other", "https", HOST, 443, "/", *item["sync_identity"])
    inventory(browser, f"{foreign}-m,sample,sample,1,{HOST},\n")
    imported = managed_rows(config)
    assert "New · 2" not in changes(browser)
    assert "detected 2, inventory 1" in products_page(env, "Acme")
    output = web_assets.paths(config, "Acme")[1]
    review = output.with_name(output.name + ".review.json")
    data = json.loads(review.read_bytes())
    data["products"][0]["asset_id"] = foreign
    web_assets.replace_bytes(review, json.dumps(data).encode())
    text = changes(browser)
    assert sync.RESULTS_WARNING in text and "Version changed ·" not in text
    assert managed_rows(config) == imported


def test_hidden_version_uses_releases_outside_the_page(site, monkeypatch):
    from cvebeacon import dashboard_web

    env, detect = site
    config, browser = env
    items = detect({"/": ("nginx", ""), "/other": ("nginx/1.5", "")})
    assert [p["versions"] for p in items] == [[], ["1.5"]]
    inventory(browser, f"server,nginx,nginx,1.4,{HOST},\n")
    scan(config)
    monkeypatch.setattr(dashboard_web, "_ROW_LIMIT", 1)
    text = products_page(env, "Acme")
    assert text.count("Version change pending") == 1 and "Critical" not in text
    assert "detected 1.5, inventory 1.4" in text
    assert "/inventory/save" not in preview(browser, [items[0]["asset_id"]], {items[0]["asset_id"]: "1.5"}).text
    result, = export(env, client="Acme").json["technologies"]
    assert result["coverage"] == "version_change_pending" and not result["cves"]


def test_auto_move_cannot_duplicate_a_more_specific_import(site):
    (config, browser), detect = site
    assert post(browser, "mode", mode="auto").status_code == 303
    item, = detect({"/": ("Apache/1.0", "")}, run=1)
    inventory(browser, f"server,apache,http_server,2.4.62,{HOST},{item['cpe']}\n")
    saved = managed_rows(config)
    assert len(saved) == 2
    detect({"/": ("Apache/2.4", "")}, run=2)
    assert managed_rows(config) == saved
    assert "Inventory conflict" in changes(browser)


def test_matching_package_import_is_not_a_sync_conflict(site):
    (config, browser), detect = site
    assert post(browser, "mode", mode="auto").status_code == 303
    inventory(browser, f"library,jquery,jquery,3.4.1,{HOST},\n")
    detect({"/": ("", JQUERY)}, run=1)
    current = sync.inspect(config, "Acme")
    assert current.evidence.complete and not current.conflicts
    assert "Inventory conflict" not in changes(browser)
    assert [a.asset_id for a in managed_rows(config)] == ["library"]


def test_report_separates_uncovered_version_and_conflicting_evidence(site, monkeypatch):
    env, detect = site
    config, browser = env
    html_rules(monkeypatch, {"sample": {}})
    items = detect({"/": ("", "sample=1.25.3"), "/new": ("", "sample=1.25.5"),
                    "/blank": ("", "sample="), "/conflict": ("", "sample=1.0 sample-also=2.0")})
    assert len(items) == 4
    inventory(browser, f"blank,sample,sample,,{HOST},\nexact,sample,sample,1.25.3,{HOST},\n")
    scan(config)
    result, = export(env, client="Acme", window="all").json["technologies"]
    assert result["versions"] == ["1.25.3"] and result["covered_ids"] == ["exact"]
    assert result["coverage"] == "coverage_unknown" and result["severity"] == "critical"

    def endpoint(versions):
        key, = [p["asset_id"] for p in items if sorted(p["versions"]) == versions]
        return products_page(env, "Acme").split(f'id="product-{key}"')[1].split("</tr>")[0]

    assert "Critical" in endpoint([]) and "Scanned 1.25.3" in endpoint([])
    new = endpoint(["1.25.5"])
    conflict = endpoint(["1.0", "2.0"])
    assert "Ready to add" in new and "Critical" not in new
    assert "Needs review" in conflict and "Critical" not in conflict
    inventory(browser, f"new,sample,sample,1.25.5,{HOST},\n")
    new = endpoint(["1.25.5"])
    assert "Awaiting scan" in new and "Critical" not in new


@pytest.mark.parametrize("status", ["monitored", "review"])
def test_technology_badge_includes_sites_hidden_by_inventory_status(site, status):
    env, detect = site
    _, browser = env
    other = "other.example.com"
    detect({"/": ("nginx/1.2.3", ""), (other, "/"): ("nginx", "")})
    assert save_inventory(browser, preview(browser, action="all")).status_code == 303
    response = browser.get("/web-assets/products", query_string=dict(client="Acme", view="tech", inv=status))
    assert response.status_code == 200
    group = response.text.split('id="detected-products"', 1)[1]
    assert group.count(">Partially monitored</span>") == 2
    assert 'data-label="Sites">1</td>' in group
    assert (other in group) == (status == "review")


def test_technology_distinguishes_unmonitored_sites_from_uncovered_releases(site):
    env, detect = site
    config, browser = env
    other = "other.example.com"
    pages = {"/": ("nginx/1.2.3", ""), (other, "/"): ("nginx", ""), (other, "/login"): ("nginx", "")}
    detect(pages)
    assert save_inventory(browser, preview(browser, action="all")).status_code == 303
    asset, = managed_rows(config)
    StateStore(config.database_path).record_scan([scan_result(asset)])
    group = products_page(env, "Acme", "tech")
    assert "Coverage unknown · Not monitored on 1 of 2 sites" in group and "No CVEs found yet" not in group
    assert group.count(">Partially monitored</span>") == 2 and ">Monitored</span>" not in group
    results = export(env, client="Acme").json["technologies"]
    assert {r["site"]: r["current_count"] for r in results} == {HOST: 0, other: None}

    pages.update({(other, "/"): ("", ""), (other, "/login"): ("", ""), "/login": ("nginx/2.0", "")})
    detect(pages)
    group = products_page(env, "Acme", "tech")
    assert "Partially monitored" in group and "Coverage unknown" in group and "Not monitored on" not in group
    detect({**pages, "/login": ("nginx", "")})
    group = products_page(env, "Acme", "tech")
    assert ">Monitored</span>" in group and "No CVEs found yet" in group and "Partially monitored" not in group


def test_two_releases_on_one_site_count_and_add_separately(site):
    env, detect = site
    config, browser = env
    detect({"/": ("nginx/1.4.0", ""), "/about": ("nginx/1.6.0", "")})
    assert "Add all 2 ready products" in products_page(env, "Acme")
    assert save_inventory(browser, preview(browser, action="all")).status_code == 303
    assert {row.version for row in managed_rows(config)} == {"1.4.0", "1.6.0"}
