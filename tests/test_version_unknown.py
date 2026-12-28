"""Unknown versions use the same product identities and priorities as alerts."""
from dataclasses import replace
from datetime import date, timedelta
from io import BytesIO

from openpyxl import load_workbook
import pytest

from cvebeacon import web_assets
from cvebeacon.client_progress import client_progress
from cvebeacon.client_reports import workbook
from cvebeacon.models import Vulnerability
from cvebeacon.notifications import alert_items, render_text
from cvebeacon.state import StateStore
from cvebeacon.web_inventory import web_system_id
from test_client_progress import scan
from test_notifications import version_result
from test_web_assets_inventory import blank, client_key, preview, save_inventory, save_products, write_managed
from test_web_inventory_sync import (BASE_SITE, NOW, complete, csrf, import_widget, managed_rows, page, post,
                                     product, reconcile, row, selection, setup, sync, write_auto_rows)


def direct(name="php", site=BASE_SITE):
    return dict(product(name, "", site=site), versions=[], inventory=False, name=name.upper(),
                evidence_types=["header"], confidence="high")


def inventory(browser):
    response = browser.get("/watch/clients/" + client_key("Acme"))
    assert response.status_code == 200
    return response.text.split('<main id="content"', 1)[1]


def test_detection_before_scan_and_when_version_returns(blank):
    config, _, browser = setup(blank, "off")
    write_managed(config, [row("other", "1")])
    implied = dict(direct("cms"), evidence_types=["implied"], implied_by=["Example"])
    save_products(config, [direct(), implied, product("known", "1")])
    for path in ("", "/products"):
        response = browser.get("/web-assets" + path, query_string={"client": "Acme"})
        assert response.status_code == 200
        assert "Version unknown" in response.text and "version=without" in response.text
    text = inventory(browser)
    assert "Version unknown" in text and "PHP" in text and BASE_SITE[1] in text
    assert "CMS" in text and "Inferred" in text and "Possible CVEs are not known yet" in text
    save_products(config, [product("php", "8.3")])
    assert "Version unknown" not in inventory(browser)


def test_unknown_notice_only_on_overview_and_products(blank):
    config, _, browser = setup(blank)
    complete(config, 1, [direct()])
    for path in ("", "/products", "/sites", "/detection", "/changes", "/report"):
        response = browser.get("/web-assets" + path, query_string={"client": "Acme"})
        assert response.status_code == 200
        assert response.text.count("Version unknown · 1 product") == int(path in ("", "/products")), path


def test_products_combines_version_advice_and_keeps_fallback(blank):
    config, _, browser = setup(blank)
    _, output = web_assets.read_paths(config, "Acme")
    review = output.with_name(output.name + ".review.json")
    for items in ([direct()], []):
        web_assets.save_allowlist(review, dict(client="Acme", products=items, reviews=[dict(reason="version-unknown")]))
        text = browser.get("/web-assets/products?client=Acme").text
        assert ("Version unknown · 1 product" in text) == bool(items)
        assert ("Version numbers are hidden" in text) == (not items)
        assert "Add without a version" in text and "Possible matches need review." in text
        assert "Version numbers are hidden" in browser.get("/web-assets/detection?client=Acme").text


def test_warning_labels_the_inferred_site_separately(blank):
    config, _, browser = setup(blank, "off")
    implied = ("https", "indirect.example.invalid", 443, "/")
    write_managed(config, [row("php", "")])
    save_products(config, [direct(), dict(direct(site=implied), evidence_types=["implied"], implied_by=["CMS"])])
    text = inventory(browser)
    assert "indirect.example.invalid (Inferred)" in text
    assert "· example.invalid, indirect.example.invalid (Inferred)" in text


def test_latest_inventory_warning_and_historical_excel(blank):
    config, _, browser = setup(blank, "off")
    second = ("https", "two.example.invalid", 443, "/")
    assets = [row("php", ""), row("php", "", site=second)]
    write_managed(config, assets)
    save_products(config, [direct(), direct(site=second)])
    assert "Possible CVEs are not known yet" in inventory(browser)
    store = StateStore(config.database_path)
    results = [version_result(a, n) for a, n in zip(assets, (7, 5))]
    results.append(version_result(row("php", "", client="Other"), 10))
    for stamp in ("2025-12-31", "2026-01-30"):
        scan(store, stamp + "T12:00:00+00:00", *results)
    warning = inventory(browser).split('id="version-unknown"', 1)[1].split("</section>", 1)[0]
    assert "2 sites" in warning and "7 possible CVEs" in warning and "5 known exploited" in warning
    assert warning.count("/watch/cve/") == 3
    for number in (5, 4, 3):
        link = f'/watch/cve/CVE-2026-{number:04d}?client=Acme'
        warning = warning.split(link, 1)[1]
    known = [replace(a, version="8.3") for a in assets]
    write_managed(config, known)
    assert "Version unknown" not in inventory(browser)
    scan(store, "2026-02-01T12:00:00+00:00", *(version_result(a, 0) for a in known))
    report = client_progress(config.database_path, month=date(2026, 1, 1), client="Acme")
    book = load_workbook(BytesIO(workbook(report, report["clients"][0])[1]))
    text = str(list(book["Advisories"].values)).split("Version unknown", 1)[1]
    assert "php" in text and "2 sites" in text and "7 possible CVEs" in text and "5 known exploited" in text
    assert "CVE-2026-0005, CVE-2026-0004, CVE-2026-0003" in text


def test_review_offers_direct_evidence_only_and_saves_a_personal_row(blank):
    config, _, browser = setup(blank)
    item = direct()
    complete(config, 1, [item, dict(direct("cms"), evidence_types=["implied"], implied_by=["Example"])])
    assert list(sync.inspect(config, "Acme").proposals) == [item["asset_id"]]
    text = page(browser)
    assert "New · Version unknown" in text
    pick = selection(text, item)
    preview = browser.post("/web-assets/inventory/preview", data={
        **pick, "pick": pick["asset_id"], "action": "sync-add", "client": "Acme", "csrf": csrf(browser),
    })
    assert save_inventory(browser, preview).status_code == 303
    assert post(browser, "mode", mode="auto").status_code == 303
    complete(config, 2, [product("php", "8.3")])
    assert managed_rows(config) == [row("php", "")]


@pytest.mark.parametrize("mode", ["review", "auto"])
def test_ignore_without_version_expires_when_version_appears(blank, mode):
    config, _, browser = setup(blank)
    item = direct()
    complete(config, 1, [item])
    assert post(browser, "ignore", **selection(page(browser), item)).status_code == 303
    complete(config, 2, [dict(item, category="web-server")])
    assert not sync.inspect(config, "Acme").proposals
    assert post(browser, "mode", mode=mode).status_code == 303
    complete(config, 3, [product("php", "8.3")])
    view = sync.inspect(config, "Acme")
    if mode == "review":
        assert not view.assets and view.proposals[item["asset_id"]].new == row("php", "8.3")
    else:
        assert view.assets == [row("php", "8.3")]


@pytest.mark.parametrize("mode,automatic", [("review", False), ("auto", False), ("auto", True)])
def test_removed_product_returns_after_two_misses(blank, monkeypatch, mode, automatic):
    config, _, browser = setup(blank, mode, auto_remove="on" if automatic else "off")
    now = NOW
    monkeypatch.setattr(sync, "_now", lambda: now)
    write_auto_rows(config, [row("php", "8.3")], personal=[row("other", "1")])
    complete(config, 1)
    complete(config, 2)
    if automatic:
        now += timedelta(days=31)
        reconcile(config)
    else:
        assert post(browser, "remove", **selection(page(browser), direct())).status_code == 303
    assert managed_rows(config) == [row("other", "1")]
    complete(config, 3, [direct()])
    view = sync.inspect(config, "Acme")
    assert view.assets == [row("other", "1")]
    if mode == "review":
        assert view.proposals[direct()["asset_id"]].new == row("php", "")
    complete(config, 4, [product("php", "8.3")])
    view = sync.inspect(config, "Acme")
    if mode == "review":
        assert view.proposals[direct()["asset_id"]].new == row("php", "8.3")
    else:
        assert view.assets == [row("other", "1"), row("php", "8.3")]


def test_keeps_last_version_and_drops_stale_scan_results(blank):
    config, _, browser = setup(blank, "auto")
    asset = row("php", "")
    write_auto_rows(config, [asset])
    complete(config, 1, [direct()])
    StateStore(config.database_path).record_scan([version_result(asset, 1)])
    assert "1 possible CVE" in inventory(browser)
    complete(config, 2, [product("php", "8.3")])
    assert "Version unknown" not in inventory(browser)
    complete(config, 3, [direct()])
    assert managed_rows(config) == [row("php", "8.3")]
    assert "1 possible CVE" not in inventory(browser)


def test_replacement_allows_redetected_web_row(blank):
    config, _, browser = setup(blank, "auto")
    write_auto_rows(config, [row("php", "")])
    path = config.inventory_directory / f"{client_key('Acme')}.json"
    import_widget(browser, path, "paste")
    complete(config, 1, [direct()])
    assert [a.product for a in managed_rows(config)] == ["widget"]
    complete(config, 2, [product("php", "8.3")])
    assert [a.product for a in managed_rows(config)] == ["widget", "php"]


def test_cached_warning_refreshes_on_new_scan_and_checks_target(blank, monkeypatch):
    from cvebeacon import dashboard_inventory

    config, _, browser = setup(blank, "off")
    asset = row("php", "")
    write_managed(config, [asset])
    builds = []
    build = dashboard_inventory.inventory_warnings
    get = dashboard_inventory.HomeContextCache.get

    def fixed_clock(cache, key, builder):
        cache._clock = lambda: 1.0
        return get(cache, key, builder)

    def counted(*args):
        builds.append(1)
        return build(*args)

    monkeypatch.setattr(dashboard_inventory.HomeContextCache, "get", fixed_clock)
    monkeypatch.setattr(dashboard_inventory, "inventory_warnings", counted)
    for _ in range(2):
        assert "Possible CVEs are not known yet" in inventory(browser)
    assert len(builds) == 1
    store = StateStore(config.database_path)
    scan(store, "2026-01-01T12:00:00+00:00", version_result(replace(asset, system_id="other.example"), 6))
    assert "Possible CVEs are not known yet" in inventory(browser)
    result = version_result(asset, 7)
    skip = replace(result.findings[-1], reason="conflicting evidence")
    scan(store, "2026-01-02T12:00:00+00:00", replace(result, findings=(*result.findings[:-1], skip)))
    assert "6 possible CVEs" in inventory(browser)
    assert len(builds) == 3


def test_empty_scan_is_not_a_clean_bill_of_health(blank):
    config, _, browser = setup(blank, "off")
    asset = row("php", "")
    write_managed(config, [asset])
    StateStore(config.database_path).record_scan([version_result(asset, 0)])
    assert "0 possible CVEs returned. Coverage is uncertain." in inventory(browser)


@pytest.mark.parametrize("mode", ["off", "review", "auto"])
def test_preview_unknown_products_requires_personal_confirmation(blank, mode):
    config, _, browser = setup(blank, mode)
    write_managed(config, [row("present", "1")])
    items = [direct(), direct("other"), direct("present"),
             dict(direct("implied"), evidence_types=["implied"]), dict(direct("service"), category="analytics")]
    complete(config, 1, items)
    assert managed_rows(config) == [row("present", "1")]
    for text in (inventory(browser), browser.get("/web-assets/products?client=Acme&version=without").text):
        assert "Add" in text and "scan it to see possible CVEs" in text
    assert 'value="without-version"' in text
    response = preview(browser, action="without-version")
    assert response.status_code == 200 and "To add (2)" in response.text
    assert managed_rows(config) == [row("present", "1")]
    save_products(config, [product("php", "8.3"), *items[1:]])
    assert save_inventory(browser, response).status_code == 409
    save_products(config, items)
    assert save_inventory(browser, preview(browser, action="without-version")).status_code == 303
    assert managed_rows(config) == [row("present", "1"), row("php", ""), row("other", "")]


def test_preview_all_respects_ignore_and_limit(blank, monkeypatch):
    config, _, browser = setup(blank)
    ignored = direct("ignored")
    complete(config, 1, [ignored, direct(), direct("other")])
    assert post(browser, "ignore", **selection(page(browser), ignored)).status_code == 303
    monkeypatch.setattr(sync.actions, "MAX_PICKS", 1)
    response = preview(browser, action="without-version")
    assert response.status_code == 200 and "1 more eligible" in response.text
    assert save_inventory(browser, response).status_code == 303
    assert managed_rows(config) == [row("php", "")]


def test_saved_version_ends_the_web_assets_notice(blank):
    config, _, browser = setup(blank, "off")
    save_products(config, [direct()])
    for version, unknown in (("", True), ("8.3", False)):
        write_managed(config, [row("php", version)])
        for path in ("", "/products"):
            text = browser.get("/web-assets" + path, query_string={"client": "Acme"}).text
            assert ("Version unknown · 1 product" in text) == unknown, (version, path)
        assert ("Version unknown" in inventory(browser)) == unknown


def test_card_finds_sites_saved_with_other_capitals(blank):
    config, _, browser = setup(blank, "off")
    write_managed(config, [row("other", "1", client="ACME")], "ACME")
    save_products(config, [direct()])
    text = inventory(browser)
    assert "Version unknown · 1 product" in text and BASE_SITE[1] in text


def test_advisories_without_a_cve_agree_with_the_alert(blank):
    config, _, browser = setup(blank, "off")
    asset = replace(row("lodash", ""), ecosystem="npm", purl="pkg:npm/lodash")
    write_managed(config, [asset])
    result = version_result(asset, 1)
    advisory = replace(result.findings[0], vulnerability=Vulnerability("GHSA-aaaa-bbbb-cccc", cvss_score=9.0))
    store = StateStore(config.database_path)
    store.record_scan([replace(result, findings=(advisory,))], channels=("teams",))
    assert "1 possible advisory" in render_text(alert_items(store.pending_events("teams")))
    text = inventory(browser)
    assert "1 possible advisory" in text and "not known yet" not in text
    assert "/findings?exact_advisory=GHSA-aaaa-bbbb-cccc&amp;client=Acme" in text
    both = replace(result, findings=(*result.findings, advisory))
    for stamp in ("2025-12-31", "2026-01-30"):
        scan(store, stamp + "T12:00:00+00:00", both)
    report = client_progress(config.database_path, month=date(2026, 1, 1), client="Acme")
    text = str(list(load_workbook(BytesIO(workbook(report, report["clients"][0])[1]))["Advisories"].values))
    assert "1 known exploited · 2 possible advisories" in text


def test_many_sites_never_hide_the_numbers(blank, monkeypatch):
    """The same product repeats its results at every site."""
    from cvebeacon import tech_report

    config, _, browser = setup(blank, "off")
    assets = [row("php", "", site=("https", f"s{n}.example.invalid", 443, "/")) for n in range(6)]
    write_managed(config, assets)
    results = [version_result(asset, 3) for asset in assets]
    # A result that needs review for another reason at one site still counts from the next one.
    results[0] = replace(results[0], findings=tuple(replace(f, reason="other") for f in results[0].findings))
    StateStore(config.database_path).record_scan(results)
    monkeypatch.setattr(tech_report, "FINDINGS_CAP", 5)
    text = inventory(browser)
    assert "6 sites · s0.example.invalid, s1.example.invalid, s2.example.invalid and 3 more" in text
    assert "3 known exploited · 3 possible CVEs" in text


def test_excel_counts_snapshot_sites_without_their_internal_id(blank):
    config, _, _ = setup(blank, "off")
    hidden = web_system_id("Acme", "one.example.invalid")
    assets = [replace(row("php", ""), system_id=hidden), row("php", "", site=("https", "two.example.invalid", 443, "/")),
              replace(row("cms", ""), system_id=hidden)]
    store = StateStore(config.database_path)
    for stamp in ("2025-12-31", "2026-01-30"):
        scan(store, stamp + "T12:00:00+00:00", *(version_result(a, 1) for a in assets))
    report = client_progress(config.database_path, month=date(2026, 1, 1), client="Acme")
    text = str(list(load_workbook(BytesIO(workbook(report, report["clients"][0])[1]))["Advisories"].values))
    assert hidden not in text
    assert "2 sites · two.example.invalid and 1 more\\n" in text and "'1 site\\n" in text
