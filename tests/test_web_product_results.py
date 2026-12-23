"""Exercise saved web detections, inventory forms and scans together, offline."""

import csv
from dataclasses import replace
from io import BytesIO, StringIO
import json
import re
from types import SimpleNamespace

from openpyxl import load_workbook
import pytest

from cvebeacon import dashboard_inventory, dashboard_setup, tech_report, web_assets
from cvebeacon.engine import QueryEngine
from cvebeacon.inventory import load_inventory
from cvebeacon.models import Applicability
from cvebeacon.sources.euvd import EUVDSource
from cvebeacon.sources.nvd import CPECandidate, NVDResult, NVDSource
from cvebeacon.sources.osv import OSVResult
from cvebeacon.state import StateStore
from test_dashboard_inventory import general_paste, general_submit, general_upload
from test_dashboard_web import save
from test_tech_report import export, id_for, page, products_page
from test_web_assets_inventory import build, managed_rows, preview, save_inventory

HOST = "example.com"
JQUERY = '<script src="/jquery-3.4.1.min.js"></script>'


@pytest.fixture
def site(request, tmp_path, monkeypatch):
    web = pytest.importorskip("cvebeacon_extensions.web")
    for module in (dashboard_inventory, dashboard_setup):
        monkeypatch.setattr(module, "schedule_scan_state", lambda config: "none")
    for config, _, _, browser in build(tmp_path, snapshots=getattr(request, "param", False)):
        def detect(pages):
            for path in pages:
                assert save(browser, hostname=HOST, path=path).status_code == 303

            def fetch(endpoint, address, **kwargs):
                if endpoint.path not in pages:
                    return web._Response(404, {}, b"")
                server, body = pages[endpoint.path]
                headers = {"content-type": ("text/html",), "server": (server,)}
                return web._Response(200, headers, body.encode())

            allowlist, output = web_assets.paths(config, "Acme")
            web.detect_web(allowlist, output, client="Acme", source_id="web-acme",
                           resolver=SimpleNamespace(resolve=lambda *_: ("93.184.216.34",)),
                           transport=SimpleNamespace(fetch=fetch), host_interval=0, max_workers=1)
            return json.loads(output.with_name(output.name + ".review.json").read_bytes())["products"]

        yield (config, browser), detect


def inventory(browser, rows, *, paste=False, mode="add"):
    text = "asset_id,vendor,product,version,system_id,cpe\n" + rows
    response = (general_paste(browser, text, new_client="Acme") if paste else
                general_upload(browser, text.encode(), new_client="Acme"))
    assert response.status_code == 200
    assert general_submit(browser, response, mode=mode, system_id="4", cpe="5").status_code == 303


def scan(config):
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
        engine.nvd.vulnerabilities = lambda cpe_name: NVDResult((claim(numbers[cpe_name.split(":")[4]], cpe_name),))
        engine.nvd.by_id = lambda identifier: [claim(identifier)]
        engine.osv.query_many = packages
        engine.euvd.search = lambda vendor, product, identifier=None: [
            EUVDSource.parse_item({"aliases": identifier or numbers[product], "baseScore": 9.8})]
        engine.cve.record = lambda identifier: {
            "cveMetadata": {"state": "PUBLISHED", "cveId": identifier}, "containers": {"cna": {}}}
        engine.kev.cisa = engine.kev.eu = lambda: {}
        engine.epss.scores = lambda identifiers: {}
        results = engine.scan(assets, known_findings=store.latest_findings())
    assert all(r.coverage is None and len(r.findings) == 1 and
               r.findings[0].applicability == Applicability.AFFECTED for r in results), results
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


def test_hidden_login_version_cannot_explain_old_inventory(site):
    env, detect = site
    products = detect({"/": ("", '<meta name="generator" content="WordPress 6.5">'),
                       "/login": ("", '<meta name="generator" content="WordPress">')})
    assert sorted(p["versions"] for p in products if p["product"] == "wordpress") == [[], ["6.5"]]
    inventory(env[1], f"cms,wordpress,wordpress,6.4,{HOST},\n", paste=True)
    scan(env[0])
    check_views(env, 0, "detected 6.5, inventory 6.4")
    assert products_page(env, "Acme").count("Version change pending") == 2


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
        rule = rules._rule("widget", "widget" if with_cpe else "file-name", "widget", "js-library", "url",
                           "widget.js", name="Widget", fixed_version=detected, cpe=cpe)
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


def test_two_releases_on_one_site_count_and_add_separately(site):
    env, detect = site
    config, browser = env
    detect({"/": ("nginx/1.4.0", ""), "/about": ("nginx/1.6.0", "")})
    assert "Add all 2 ready products" in products_page(env, "Acme")
    assert save_inventory(browser, preview(browser, action="all")).status_code == 303
    assert {row.version for row in managed_rows(config)} == {"1.4.0", "1.6.0"}
