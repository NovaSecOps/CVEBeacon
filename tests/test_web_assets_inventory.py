"""Honest inventory status, "Add to inventory" from Web assets, confidence colours and known CVEs."""
from dataclasses import replace
import hashlib
import html
import json
from pathlib import Path
import re

import pytest

from cvebeacon import dashboard_web, web_assets, web_inventory_actions as actions, web_inventory_sync
from cvebeacon.config import load_config
from cvebeacon.dashboard import create_app
from cvebeacon.inventory import load_inventory
from cvebeacon.locking import OperationLock
from cvebeacon.managed_inventory import client_key, read_inventory
from cvebeacon.models import (Applicability as A, Asset, Evidence, Finding, HealthStatus as H,
                              QueryResult, SourceHealth, Vulnerability, utc_now)
from cvebeacon.state import StateStore
from cvebeacon.web_assets import paths
from cvebeacon.watch.users import BOOTSTRAP

from test_dashboard_accounts import PASSWORD, csrf, login
from test_dashboard_web import save
from test_web_inventory import snapshot
from watch_support import dashboard_users, write_config

PRODUCTS = [
    dict(asset_id="w-nginx", hostname="a.example", vendor="nginx", product="nginx", name="nginx",
         category="web-server", categories=["web-server"], confidence="high", versions=["1.25.3"],
         evidence_types=["header"], inventory=True),
    dict(asset_id="w-lodash", hostname="a.example", vendor="lodash", product="lodash", name="Lodash",
         category="js-library", categories=["js-library"], confidence="medium", versions=["4.17.21"],
         evidence_types=["script"], ecosystem="npm", package="lodash", inventory=True),
    dict(asset_id="w-wp", hostname="b.example", vendor="wordpress", product="wordpress", name="WordPress",
         category="cms", categories=["cms"], confidence="low", versions=[],
         evidence_types=["meta"], inventory=False),
    dict(asset_id="w-multi", hostname="b.example", vendor="jquery", product="jquery", name="jQuery",
         category="js-library", categories=["js-library"], confidence="low", versions=["1.0", "2.0"],
         evidence_types=["script"], inventory=False),
]


def build(tmp_path, *, snapshots=False):
    pytest.importorskip("cvebeacon_extensions")
    yield from _dashboard(tmp_path, snapshots=snapshots)


def _dashboard(tmp_path, *, snapshots=False):
    config = write_config(tmp_path, inventory=False)
    config.config_path.chmod(0o644)
    if snapshots:
        text = config.config_path.read_text(encoding="utf-8")
        config.config_path.write_text("[inventory]\nweb_snapshots = true\n\n" + text,
                                      encoding="utf-8", newline="\n")
        config = load_config(config.config_path)
    users = dashboard_users(config)
    users.add("admin", password=PASSWORD, is_admin=True, authorization=BOOTSTRAP)
    admin = users.authenticate("admin", PASSWORD)
    users.save_role("web-only", {"view", "manage_web_assets"}, authorization=admin)
    users.add("webonly", password=PASSWORD, role="web-only")
    app = create_app(config)
    client = app.test_client()
    login(client, "admin")
    yield config, users, app, client
    app.extensions["dashboard_jobs"].shutdown()


@pytest.fixture
def blank(tmp_path):
    yield from build(tmp_path)


@pytest.fixture
def snapshots_on(tmp_path):
    yield from build(tmp_path, snapshots=True)


@pytest.fixture
def saved_web(tmp_path):
    """Reading saved products and adding them to inventory only requires Core."""
    for config, _, _, client in _dashboard(tmp_path):
        allowlist, _ = paths(config, "Acme")
        web_assets.save_allowlist(allowlist, {"client": "Acme", "assets": []})
        yield config, client


def seed(env, products=PRODUCTS):
    config, _, _, client = env
    assert save(client).status_code == 303
    save_products(config, products)
    return client


def save_products(config, products):
    _, output = paths(config, "Acme")
    detail = {"client": "Acme", "products": [dict(item) for item in products], "reviews": []}
    web_assets.replace_bytes(Path(str(output) + ".review.json"), json.dumps(detail).encode("utf-8"))


def snapshot_system_id(client, site):
    return "web-" + hashlib.sha256(f"{client}\0{site}".encode()).hexdigest()[:16]


def save_snapshot(config, *asset_ids, client="Acme"):
    _, output = paths(config, client)
    rows = [dict(asset_id=asset_id, vendor="lodash", product="lodash", version="4.17.21",
                 ecosystem="npm", purl="pkg:npm/lodash@4.17.21", client=client) if asset_id == "w-lodash"
            else dict(asset_id=asset_id, vendor="nginx", product="nginx", version="1.25.3", client=client)
            for asset_id in asset_ids]
    snapshot(output.parent, name=output.stem, client=client,
             rows=[dict(row, system_id=snapshot_system_id(client, "c.example" if row["asset_id"] == "s2" else "a.example")) for row in rows])


def page(client, **query):
    response = client.get("/web-assets/products", query_string={"client": "Acme", **query})
    assert response.status_code == 200, response.text
    return response.text


def products_card(text):
    return text.split('id="detected-products"', 1)[1].split("</main>", 1)[0]


def row(text, name):
    return next(chunk for chunk in text.split("<tr") if f"<strong>{name}</strong>" in chunk)


def preview(client, picks=(), versions=None, action="selected", **extra):
    data = {"csrf": csrf(client), "client": "Acme", "action": action, "pick": list(picks), **extra}
    for key, value in (versions or {}).items():
        data["v-" + key] = value
    return client.post("/web-assets/inventory/preview", data=data)


def confirmation(response):
    """The hidden fields of the confirmation form, as the browser would send them."""
    match = re.search(r'<form[^>]+action="[^"]*inventory/save[^"]*"[^>]*>(.*?)</form>', response.text, re.S)
    assert match, "confirmation form is missing"
    form = match.group(1)
    data = {}
    for name, value in re.findall(r'<input type="hidden" name="([^"]+)" value="([^"]*)"', form):
        data.setdefault(name, []).append(html.unescape(value))
    return data


def save_inventory(client, response, **override):
    data = confirmation(response)
    data.update(override)
    match = re.search(r'<form[^>]+action="([^"]*inventory/save[^"]*)"', response.text)
    action = html.unescape(match[1]) if match else "/web-assets/inventory/save"
    return client.post(action, data=data)


def managed_rows(config, client_name="Acme"):
    path = config.inventory_directory / f"{client_key(client_name)}.json"
    return read_inventory(path.read_bytes())


@pytest.mark.parametrize("route", ["site", "import", "products"])
def test_web_save_confirms_removed_name(blank, route):
    from test_client_archive import continue_with_removed_name, removed
    from test_web_assets_import import do_import, saved

    config, users, _, client = blank
    if route == "products":
        seed(blank)
    archive = removed(config, users, "Acme")
    if route == "site":
        warning = save(client)
    elif route == "import":
        warning = do_import(client, "hostname,allow_private_address\na.example.com,true\n", private=True)
    else:
        warning = save_inventory(client, preview(client, action="all"))
    assert not (config.inventory_directory / f"{client_key('Acme')}.client").exists()
    if route != "products":
        assert not saved(config)
    assert continue_with_removed_name(client, warning, archive).status_code == 303
    if route == "products":
        assert {a.product for a in managed_rows(config)} == {"nginx", "lodash"}
    else:
        assert len(saved(config)) == 1


def test_products_offer_restore_before_adding_again(blank):
    from test_client_archive import REMOVED, removed, write_client

    config, users, app, client = blank
    seed(blank)
    other = removed(config, users, "Another client")
    assert other not in page(client)
    archive = removed(config, users, "Acme")
    products = page(client)
    link = f'href="{REMOVED}/{archive}">Preview</a>'
    assert link in products and products.index(link) < products.index("Tick the products")
    assert 'name="confirm_name"' in client.get(f"{REMOVED}/{archive}").text
    reader = app.test_client()
    login(reader, "webonly")
    assert archive not in page(reader)
    save_products(config, [PRODUCTS[2]])
    review = page(client)
    assert link in review and review.index(link) < review.index("Add selected to inventory")
    write_client(config, "Acme", current=False, history=0, sync=0)
    assert archive not in page(client)


def test_web_only_writer_learns_nothing_about_removed_names(blank):
    from test_client_archive import removed

    config, users, app, _ = blank
    archive = removed(config, users, "Acme")
    client = app.test_client()
    login(client, "webonly")
    result = save(client)
    assert result.status_code == 303
    assert archive not in result.text and archive not in client.get(result.location).text


def test_detection_confirms_removed_name_before_queueing(blank, monkeypatch):
    from test_client_archive import continue_with_removed_name, removed

    config, users, app, client = blank
    assert save(client).status_code == 303
    archive = removed(config, users, "Acme")
    manager = app.extensions["dashboard_jobs"]
    monkeypatch.setattr(manager, "start_thread", lambda: None)
    warning = client.post("/web-assets/run", data=dict(csrf=csrf(client), client="Acme", action="web-detect"))
    assert not manager.store.recent(1)
    assert continue_with_removed_name(client, warning, archive).status_code == 303
    job = manager.store.recent(1)[0]
    assert job.operation == "web-detect"
    # The first detection saves its state, so a later one has nothing left to protect.
    assert manager.cancel(job.id)
    web_inventory_sync.detection_started(config, "Acme", "a" * 32)
    data = dict(csrf=csrf(client), client="Acme", action="web-detect")
    assert client.post("/web-assets/run", data=data).status_code == 303


def test_cli_detection_requires_deliberate_reuse_of_removed_name(blank, monkeypatch, capsys):
    from cvebeacon import cli
    from test_client_archive import removed

    config, users, _, client = blank
    assert save(client).status_code == 303
    archive = removed(config, users, "Acme")
    calls = []

    def detect(cfg, name, plan):
        calls.append((name, plan))
        if not plan:
            web_inventory_sync.detection_started(cfg, "Acme", "a" * 32)
        return 0

    monkeypatch.setattr(web_assets, "run_detection", detect)
    args = ["--config", str(config.config_path), "web-detect", "acme"]
    assert cli.main(args) == 1 and not calls
    error = capsys.readouterr().err
    assert "removed client" in error and f"--reuse-archive {archive}" in error and "restore-client" in error
    assert ".web-sync" in error and "blocks a later restore" in error
    assert cli.main([*args, "--plan"]) == 0
    assert cli.main([*args, "--reuse-archive", archive]) == 0
    assert cli.main(args) == 0  # A scheduled detection is asked only once.
    assert calls == [("acme", True), ("acme", False), ("acme", False)]


def write_managed(config, assets, client_name="Acme"):
    from dataclasses import asdict
    from cvebeacon.private_storage import private_directory
    private_directory(config.inventory_directory, owner_only=True)
    path = config.inventory_directory / f"{client_key(client_name)}.json"
    web_assets.replace_bytes(path, json.dumps([asdict(asset) for asset in assets]).encode("utf-8"))
    web_assets.replace_bytes(path.with_suffix(".client"), json.dumps(
        {"name": client_name, "notes": "", "contact": ""}).encode("utf-8"))


# Status ----------------------------------------------------------------------

def test_web_coverage_requires_the_observed_version_site_and_scope(blank):
    item = dict(PRODUCTS[1], versions=[])
    npm = Asset("npm", product="lodash", ecosystem="npm", system_id="a.example", client="Acme")
    write_managed(blank[0], [npm])
    client = seed(blank, [item])
    assert "Monitored" in row(page(client), "Lodash")
    write_managed(blank[0], [replace(npm, purl="pkg:npm/lodash", version="4.17.21")])
    assert "Monitored" in row(page(client), "Lodash")
    for other in (replace(npm, system_id="b.example"), replace(npm, client="Elsewhere"),
                  replace(npm, purl="pkg:npm/lodash?repository_url=other"),
                  replace(npm, purl="pkg:npm/lodash#lib"),
                  replace(npm, product="@other/lodash", purl="pkg:npm/%40other/lodash")):
        write_managed(blank[0], [replace(other, asset_id="w-lodash-m")])
        assert "Monitored" not in row(page(client), "Lodash")


def test_web_coverage_checks_saved_snapshot_owner_host_scope_and_digest(snapshots_on):
    config = snapshots_on[0]
    client = seed(snapshots_on, [PRODUCTS[0]])
    _, output = paths(config, "Acme")
    review = Path(str(output) + ".review.json")
    saved = review.read_bytes()
    hashed = "web-" + hashlib.sha256(b"Acme\0a.example").hexdigest()[:16]
    exact = Asset("w-nginx", "nginx", "nginx", "1.25.3", client="Acme", system_id=hashed)
    for candidate in (replace(exact, system_id="b.example"), replace(exact, system_id="web-" + "0" * 16),
                      replace(exact, version="1.25.4"), replace(exact, client="Other"),
                      replace(exact, cpe="cpe:2.3:o:nginx:nginx:*:*:*:*:*:*:*:*"), exact):
        snapshot(output.parent, name=output.stem, rows=[candidate.to_dict()])
        web_assets.replace_bytes(review, saved)
        # A CPE on just one side falls back to vendor and product.
        matched = candidate == exact or bool(candidate.cpe)
        assert ("Monitored" in row(page(client), "nginx")) == matched
        assert ("Already monitored" in preview(client, ["w-nginx"]).text) == matched
    web_assets.replace_bytes(output, output.read_bytes() + b" ")
    assert confirmation(preview(client, action="all"))["pick"] == ["w-nginx"]


def test_web_coverage_exact_plain_cpe_compatibility_and_blank_separation(blank):
    cpe = "cpe:2.3:a:nginx:nginx:*:*:*:*:*:*:*:*"
    client = seed(blank, [PRODUCTS[0], dict(PRODUCTS[0], asset_id="empty", versions=[]),
                          dict(PRODUCTS[0], asset_id="explicit", versions=[], cpe=cpe)])
    base = Asset("existing", "nginx", "nginx", system_id="a.example", client="Acme")
    write_managed(blank[0], [replace(base, cpe=cpe), replace(base, asset_id="other", version="1.25.3")])
    card = products_card(page(client))
    assert "Monitored" in card.split('id="product-empty"', 1)[1].split("</tr>", 1)[0]
    assert "Monitored" in card.split('id="product-explicit"', 1)[1].split("</tr>", 1)[0]
    assert products_card(page(client, view="tech")).count("<strong>nginx</strong>") == 2
    write_managed(blank[0], [replace(base, cpe=cpe.replace(":*:", ":1.25.3:", 1))])
    assert "Already monitored" in preview(client, ["w-nginx"]).text


def test_web_coverage_preserves_exact_additions_and_explicit_scope(blank):
    cpe = "cpe:2.3:a:nginx:nginx:*:*:*:*:*:windows:*:*"
    item = dict(PRODUCTS[0], cpe=cpe)
    client = seed(blank, [item, PRODUCTS[1]])
    asset = Asset("other", "nginx", "nginx", "1.25.3", system_id="a.example", client="Acme")
    for other in (replace(asset, cpe=cpe, version=""), replace(asset, cpe=cpe.replace("windows", "linux")),
                  replace(asset, cpe=cpe.replace(":a:", ":o:")),
                  replace(asset, repository="https://example.com/repo", commit="a" * 40)):
        write_managed(blank[0], [other, Asset("npm", product="lodash", version="4.17.21",
                                              purl="pkg:npm/lodash", client="Acme")])
        assert confirmation(preview(client, action="all"))["pick"] == ["w-nginx"]
    write_managed(blank[0], [asset])
    assert "Already monitored" in preview(client, ["w-nginx"]).text
    write_managed(blank[0], [replace(asset, system_id="b.example", cpe=cpe.replace(":*:", ":1.25.3:", 1))])
    assert "Ready to add" in row(page(client), "nginx")


@pytest.mark.parametrize("source", ["snapshot", "manual"])
def test_web_coverage_does_not_transfer_critical_to_exact_medium(snapshots_on, source):
    config = snapshots_on[0]
    exact = Asset("exact", "nginx", "nginx", "1.25.3", client="Acme", system_id="a.example")
    unknown = replace(exact, asset_id="w-nginx" if source == "snapshot" else "w-nginx-m", version="")
    if source == "snapshot":
        _, output = paths(config, "Acme")
        snapshot(output.parent, name=output.stem, rows=[unknown.to_dict()])
    write_managed(config, [exact] if source == "snapshot" else [unknown, exact])
    client = seed(snapshots_on, [PRODUCTS[0]])
    StateStore(config.database_path).record_scan([
        QueryResult(asset, (Finding(asset, Vulnerability(f"CVE-2026-{number}", cvss_score=score),
                                    A.AFFECTED, "high", "saved"),), ())
        for asset, number, score in [(exact, 1000, 5.0), (unknown, 1001, 9.8)]])
    text = row(page(client), "nginx")
    assert "Medium" in text and "1 CVE" in text and "Critical" not in text


def test_web_coverage_requires_current_scan_and_discards_stale_payload(blank):
    config = blank[0]
    client = seed(blank, [PRODUCTS[0]])
    write_managed(config, [Asset("id", "nginx", "nginx", "1.25.3", client="Acme", system_id="a.example")])
    StateStore(config.database_path).record_scan([result("id", 9.8)])
    for table in ("scan_assets", "current_findings"):
        with StateStore(config.database_path).transaction() as db:
            db.execute(f"UPDATE {table} SET payload_json=json_set(payload_json,'$.asset.version','')")
        text = row(page(client), "nginx")
        assert "Critical" not in text
        assert ("Awaiting scan" if table == "scan_assets" else "No CVEs found yet") in text
        with StateStore(config.database_path).transaction() as db:
            db.execute(f"UPDATE {table} SET payload_json=json_set(payload_json,'$.asset.version','1.25.3')")


def test_web_coverage_labels_placeholders_and_prefixes(blank):
    item = dict(PRODUCTS[0], category="analytics", versions=["GA4", "1.25", "\t1.25.3\n"])
    client = seed(blank, [item, dict(PRODUCTS[1], versions=["latest"])])
    assert confirmation(preview(client, action="all"))["pick"] == ["w-nginx"]
    assert actions.typed_version("\t2.1\n") == "2.1"
    for value in ("*", "unknown", "\t", "1\x002"):
        with pytest.raises(actions.RowRefused):
            actions.typed_version(value)


def test_web_coverage_cpe_version_and_contradictions(blank):
    cpe = "cpe:2.3:a:nginx:nginx:1.25.3:*:*:*:*:*:*:*"
    client = seed(blank, [dict(PRODUCTS[0], versions=[], cpe=cpe),
                          dict(PRODUCTS[1], cpe=cpe)])
    result = preview(client, action="all")
    assert confirmation(result)["pick"] == ["w-nginx"]
    assert '<td role="cell" data-label="Version">1.25.3</td>' in result.text and "v-w-nginx" not in confirmation(result)
    assert save_inventory(client, result).status_code == 303
    saved, = managed_rows(blank[0])
    assert (saved.version, saved.cpe) == ("1.25.3", cpe)
    assert "/web-assets/inventory/save" not in preview(client, ["w-lodash"], {"w-lodash": "4.17.21"}).text


def test_saved_inference_without_evidence_types_cannot_be_added(saved_web):
    config, client = saved_web
    item = dict(asset_id="inferred", hostname="a.example", vendor="php", product="php",
                name="PHP", implied_by=["WordPress"], versions=[])
    save_products(config, [item])
    entry = row(products_card(page(client)), "PHP")
    assert "Inferred from WordPress" in entry and 'name="v-inferred"' not in entry
    assert "/inventory/save" not in preview(client, ["inferred"], {"inferred": "8.2"}).text
    assert "/inventory/save" not in preview(client, without_version=["inferred"]).text


def test_blank_install_shows_ready_to_add_never_monitored(blank):
    config = blank[0]
    client = seed(blank)
    assert not config.inventory_directory.exists()
    text = page(client)
    card = products_card(text)
    assert "badge-success" not in card
    assert "Ready to add" in row(card, "nginx") and "Ready to add" in row(card, "Lodash")
    assert "Needs review" in row(card, "WordPress") and "Needs review" in row(card, "jQuery")
    assert "2 detected products are not covered by CVE scans yet." in text
    assert "Include saved web snapshots in scans" in text
    assert text.count("Include saved web snapshots in scans") == 1
    assert "Not monitored" in row(card, "nginx")


def test_web_snapshots_on_marks_rows_monitored(snapshots_on):
    save_snapshot(snapshots_on[0], "w-nginx", "w-lodash")
    client = seed(snapshots_on)
    text = page(client)
    card = products_card(text)
    assert "badge-success\">Monitored" in row(card, "nginx")
    assert "badge-success\">Monitored" in row(card, "Lodash")
    assert "Needs review" in row(card, "WordPress")
    assert "not covered by CVE scans yet" not in text


def test_managed_rows_match_by_identity_and_not_manual_id_alone(blank):
    config = blank[0]
    client = seed(blank)
    write_managed(config, [
        Asset("w-nginx-m", vendor="Other", product="Other", version="9", client="Acme"),
        Asset("unrelated", vendor="x", product="lodash", version="4.17.21",
              purl="pkg:npm/lodash@4.17.21", ecosystem="npm", client="Acme"),
        Asset("third", vendor="JQUERY", product="JQuery", version="2.0", client="Acme"),
    ])
    card = products_card(page(client))
    assert "Needs review" in row(card, "nginx")
    assert "Not monitored" in row(card, "nginx") and ">Monitored<" not in row(card, "nginx")
    assert "badge-success\">Monitored" in row(card, "Lodash")
    assert 'badge-success">Monitored' in row(card, "jQuery")
    assert "Needs review" in row(card, "WordPress")
    assert "<strong>nginx</strong>" not in products_card(page(client, inv="monitored"))
    # The notice only appears while nothing is monitored.
    assert "not covered by CVE scans yet" not in page(client)


@pytest.mark.parametrize("change", [{"product": "other"}, {"system_id": "b.example"}, {"version": ""}])
def test_used_manual_id_prevents_offering_and_saving_a_duplicate(blank, change):
    client = seed(blank, [PRODUCTS[0]])
    asset = Asset("W-NGINX-M", "nginx", "nginx", "1.25.3", system_id="a.example", client="Acme")
    write_managed(blank[0], [replace(asset, **change)])
    for view in ("site", "tech"):
        card = products_card(page(client, view=view))
        assert "Needs review" in card and "Ready to add" not in card
        assert "An inventory entry already uses this asset ID." in card
        assert 'name="v-w-nginx"' not in card and "Add all 1 ready" not in card
    response = preview(client, ["w-nginx"], {"w-nginx": "1.25.3"})
    assert "An inventory entry already uses this asset ID." in response.text
    assert "/web-assets/inventory/save" not in response.text
    assert "/web-assets/inventory/save" not in preview(client, action="all").text


def test_missing_detection_id_explains_why_the_product_cannot_be_added(blank):
    item = dict(PRODUCTS[0])
    del item["asset_id"]
    client = seed(blank, [item])
    for view in ("site", "tech"):
        card = products_card(page(client, view=view))
        assert "The saved detection has no asset ID." in card
        assert "Ready to add" not in card and "Add selected to inventory" not in card


def test_older_review_files_without_inventory_flag_keep_working(blank):
    old = [{key: value for key, value in item.items() if key != "inventory"} for item in PRODUCTS]
    client = seed(blank, old)
    card = products_card(page(client))
    assert "Ready to add" in row(card, "nginx")
    assert "Needs review" in row(card, "WordPress")


def test_unreadable_managed_inventory_warns_and_page_still_renders(blank):
    config = blank[0]
    client = seed(blank)
    config.inventory_directory.mkdir(mode=0o700)
    (config.inventory_directory / f"{client_key('Acme')}.json").write_bytes(b"not json")
    text = page(client)
    assert "could not be read" in text
    assert "nginx" in products_card(text) and "Ready to add" not in text
    overview = client.get("/web-assets?client=Acme").text
    assert "Inventory sync unavailable" in overview and "Managed inventory coverage is unavailable." not in overview
    assert "ready to add" not in overview and "Add 2 products" not in overview
    steps = overview.split("Next steps", 1)[1]
    assert "No outstanding work" not in steps and "products to review" not in steps
    changes = client.get("/web-assets/changes?client=Acme").text
    assert "Save sync settings" in changes and "You need permission" not in changes


def test_inventory_status_filter_values(blank):
    config = blank[0]
    client = seed(blank)
    write_managed(config, [Asset("w-nginx-m", vendor="nginx", product="nginx", version="1.25.3", client="Acme")])
    names = lambda text: re.findall(r"<strong>([^<]+)</strong>", products_card(text).split("Entries", 1)[0])
    assert names(page(client, inv="monitored")) == ["nginx"]
    assert names(page(client, inv="ready")) == ["Lodash"]
    assert sorted(names(page(client, inv="review"))) == ["WordPress", "jQuery"]
    assert len(names(page(client, inv="in"))) == 4
    assert len(names(page(client, inv="bogus"))) == 4
    tech = page(client, view="tech", inv="ready")
    assert "Lodash" in tech and "Ready to add" in tech and "nginx<" not in tech
    assert '<span class="stat-value">2</span><span class="stat-label">Products needing review</span>' in tech


# Add flow --------------------------------------------------------------------

def test_first_add_on_a_blank_install_creates_inventory_profile_and_file(blank):
    config, users, _, _ = blank
    client = seed(blank)
    assert config.effective_inventory is None and not config.inventory_directory.exists()
    response = preview(client, ["w-nginx", "w-lodash"])
    assert response.status_code == 200, response.text
    assert "has no inventory yet" in response.text
    assert not config.inventory_directory.exists()  # a preview writes nothing
    assert "pkg:npm/lodash@4.17.21" in response.text and "1.25.3" in response.text
    saved = save_inventory(client, response)
    assert saved.status_code == 303, saved.text
    assert "added=2" in saved.location

    key = client_key("Acme")
    assert (config.inventory_directory / f"{key}.client").is_file()
    assert json.loads((config.inventory_directory / f"{key}.client").read_text(encoding="utf-8")) == {
        "name": "Acme", "notes": "", "contact": ""}
    rows = {asset.asset_id: asset for asset in managed_rows(config)}
    assert sorted(rows) == ["w-lodash-m", "w-nginx-m"]
    nginx, lodash = rows["w-nginx-m"], rows["w-lodash-m"]
    assert (nginx.vendor, nginx.product, nginx.version, nginx.category) == ("nginx", "nginx", "1.25.3", "web-server")
    assert nginx.system_id == "a.example" and nginx.client == "Acme" and nginx.purl == ""
    assert (lodash.product, lodash.ecosystem, lodash.purl, lodash.version) == (
        "lodash", "npm", "pkg:npm/lodash@4.17.21", "4.17.21")

    assert config.effective_inventory is not None
    assert {asset.asset_id for asset in load_inventory(config.effective_inventory)} == {"w-nginx-m", "w-lodash-m"}
    assert config.has_managed_dashboard
    detail = client.get(f"/watch/clients/{key}?name=Acme")
    assert detail.status_code == 200 and '#saved-inventory">2</a></dd>' in detail.text
    assert f"/watch/clients/{key}" in client.get("/watch/clients").text
    actions = [entry.action for entry in users.audit_entries()]
    assert any(action.startswith("inventory_saved:") and '"mode":"add"' in action.replace(" ", "")
               for action in actions)
    assert not users.verify_audit()

    followed = client.get(saved.location)
    assert "Added 2 products to Acme's inventory. The next scan checks them for CVEs." in followed.text
    assert saved.location.startswith("/web-assets/products?")
    card = products_card(followed.text)
    assert "badge-success\">Monitored" in row(card, "nginx")
    assert "badge-success\">Monitored" in row(card, "Lodash")


def test_add_all_ready_ignores_filters_and_skips_the_rest(blank):
    config = blank[0]
    client = seed(blank)
    response = preview(client, action="all", site="b.example", tech="zzz")
    assert sorted(confirmation(response)["pick"]) == ["w-lodash", "w-nginx"]
    assert save_inventory(client, response).status_code == 303
    assert sorted(asset.asset_id for asset in managed_rows(config)) == ["w-lodash-m", "w-nginx-m"]


def test_all_sites_contribute_to_counts_actions_and_findings(blank, monkeypatch):
    from datetime import datetime
    from test_tech_report import export, scan_result
    from test_web_assets_reported import mark
    from test_web_inventory_sync import NOW, complete, page as changes, post, product

    class Clock(datetime):
        @classmethod
        def now(cls, tz=None):
            return NOW.replace(hour=2).astimezone(tz)  # One hour after detection.

    monkeypatch.setattr(dashboard_web, "datetime", Clock)
    config, _, _, client = blank
    sites = {("https", f"h{h:02d}.example", 443, "/"): True for h in range(15)}
    web_assets.save_allowlist(paths(config, "Acme")[0],
                              {"client": "Acme", "assets": [{"hostname": s[1]} for s in sites]})
    items = [dict(product(f"tech{i:03d}", "1.2", site=site), name=f"Tech{i:03d}",
                  category="framework", confidence=("high", "medium", "low")[i % 3])
             for site in sites for i in range(100)]
    assert post(client, "mode", mode="review").status_code == 303
    complete(config, 1, items, sites=sites)
    for number in (1, 2, 3):
        text = changes(client, sync_page=number)
        assert f"Page {number} of 3" in text and text.count('value="sync-add"') == 500
    assert post(client, "mode", mode="off").status_code == 303
    for path in ("", "/sites", "/products", "/detection", "/report"):
        text = client.get(f"/web-assets{path}?client=Acme").text
        assert 'Products <span class="badge badge-info">1500 ready to add</span>' in text
        if not path:
            assert "Add 1500 products to inventory" in text
        if path == "/detection":
            assert "Showing the first 1,000" not in text
    text = page(client, conf="high")
    assert "Showing 510 of 1500 products." in text and "Add all 510 ready products shown" in text
    assert "Add all except Low confidence (1005)" in text and "Add all 1500 ready products" in text
    assert len(confirmation(preview(client, action="filtered", conf="high"))["pick"]) == 510
    assert len(confirmation(preview(client, action="filtered", conf=["high", "medium"]))["pick"]) == 1005
    assert len(confirmation(preview(client, action="filtered", tech="Tech099"))["pick"]) == 15
    last = items[-1]["asset_id"]
    assert last in page(client, page=3)
    assert confirmation(preview(client, [last]))["pick"] == [last]
    assert mark(client, [last]).status_code == 303
    assert last in page(client, rep="reported")
    all_ready = preview(client, action="all")
    assert len(confirmation(all_ready)["pick"]) == 1500
    assert save_inventory(client, all_ready).status_code == 303
    rows = managed_rows(config)
    assert len(rows) == 1500
    assert "ready products</button>" not in page(client)
    assert "No outstanding work" in client.get("/web-assets?client=Acme").text
    StateStore(config.database_path).record_scan([scan_result(a, 50) if a.asset_id == last + "-m"
                                                  else scan_result(a) for a in rows if a.product == "tech099"])
    group = row(page(client, view="tech", tech="Tech099"), "Tech099")
    assert "Sites (15)" in group and "1 CVE</a>" in group and last + "-m" in group
    assert "1 CVE</a>" in page(client, page=3)
    report = export((config, client), client="Acme", window="all").json
    assert len(report["technologies"]) == 1500
    assert sum(r["current_count"] or 0 for r in report["technologies"]) == 1


def test_skipped_selection_is_not_a_remaining_ready_product(blank):
    client = seed(blank, [PRODUCTS[0], PRODUCTS[2]])
    batch = preview(client, ["w-nginx", "w-wp"])
    assert "Not added (1)" in batch.text and "1 in this batch · 0 remaining" in batch.text
    saved = save_inventory(client, batch)
    assert saved.status_code == 303 and "1 in this batch · 0 remaining" in client.get(saved.location).text


@pytest.mark.parametrize("action,expected", [
    ("all", [(2000, 2999), (2000, 999), (999, 0)]),
    ("filtered", [(2000, 1499)]),
    ("selected", [(1, 4999)]),
])
def test_preview_counts_ready_products_after_overlapping_releases(blank, action, expected):
    from test_web_inventory_sync import product

    items = [dict(product(f"tech{i % 100}", "1.2.3", site=("https", f"h{i // 100}.example", 443, "/")),
                  confidence="high" if i < 3500 else "low") for i in range(5000)]
    # One row in the first batch also covers the first detection of the next batch.
    items[2000] = dict(product("tech99", "1.2", site=("https", "h19.example", 443, "/login")), confidence="high")
    client = seed(blank, items)
    assert "Add all 5000 ready products" in page(client)
    picks = [items[0]["asset_id"]] if action == "selected" else []
    for size, remaining in expected:
        batch = preview(client, picks, action=action, conf="high", inv="ready")
        notice = f"{size} in this batch · {remaining} remaining"
        assert notice in batch.text and len(confirmation(batch)["pick"]) == size
        saved = save_inventory(client, batch)
        assert saved.status_code == 303 and notice in client.get(saved.location).text
    rows = managed_rows(blank[0])
    assert len(rows) == len({a.asset_id for a in rows}) == sum(size for size, _ in expected)
    assert all(a.version == "1.2.3" for a in rows)


@pytest.mark.parametrize("action", ["all", "filtered"])
def test_add_batches_distinct_ready_rows_across_pages(blank, action):
    from test_web_assets_filters import product

    version = "1" if action == "all" else "1.2+" + "é" * 48
    items = [product("a.example", f"Tech{i}", versions=[version]) for i in range(actions.MAX_PICKS + 3)]
    items.insert(1, dict(items[0], asset_id="second-path"))
    items.append(product("a.example", "Other", versions=["1"]))
    client = seed(blank, items)
    remaining = 3 if action == "filtered" else 4
    batch = preview(client, action=action, tech="Tech")
    assert len(confirmation(batch)["pick"]) == actions.MAX_PICKS
    assert f"{actions.MAX_PICKS} in this batch" in batch.text and f"{remaining} remaining" in batch.text
    saved = save_inventory(client, batch)
    assert saved.status_code == 303 and len(managed_rows(blank[0])) == actions.MAX_PICKS
    text = client.get(saved.location).text
    assert f"Added {actions.MAX_PICKS} products" in text and f"{remaining} remaining" in text
    last = preview(client, action=action, tech="Tech")
    assert len(confirmation(last)["pick"]) == remaining
    assert save_inventory(client, last).status_code == 303
    assert len(managed_rows(blank[0])) == actions.MAX_PICKS + remaining


@pytest.mark.parametrize("action", ["selected", "all", "filtered"])
def test_preview_matches_sibling_releases_before_filtering_or_paging(blank, action):
    from test_web_assets_filters import product

    item = product("a.example", "Widget", versions=["2.0"])
    other = dict(item, versions=["1.0"], asset_id="other-path")
    middle = [product("b.example", f"Tech{i}", versions=["1.0"]) for i in range(1000)]
    client = seed(blank, [item, *middle, other])
    write_managed(blank[0], [Asset("old", "widget", "widget", "1.0", system_id="a.example", client="Acme")])
    response = preview(client, [item["asset_id"]], action=action, tech="Widget")
    picks = confirmation(response)["pick"]
    assert item["asset_id"] in picks and len(picks) == (1001 if action == "all" else 1)
    assert save_inventory(client, response).status_code == 303
    assert {a.version for a in managed_rows(blank[0]) if a.product == "widget"} == {"1.0", "2.0"}


def test_other_site_does_not_block_adding_a_ready_endpoint(blank):
    config = blank[0]
    client = seed(blank, [PRODUCTS[0], dict(PRODUCTS[0], asset_id="second", hostname="b.example")])
    write_managed(config, [Asset("first", "nginx", "nginx", "1.25.3", system_id="a.example", client="Acme")])
    assert "Ready to add" in products_card(page(client, site="b.example"))
    for action in ("all", "filtered", "selected"):
        proposal = preview(client, ["second"], action=action, site="b.example")
        assert confirmation(proposal)["pick"] == ["second"]
    assert save_inventory(client, proposal).status_code == 303
    assert {a.system_id for a in managed_rows(config)} == {"a.example", "b.example"}


def test_add_appends_to_an_existing_inventory_and_keeps_old_rows(blank):
    config = blank[0]
    client = seed(blank)
    old = Asset("keep-me", vendor="Example", product="Widget", version="1", client="Acme")
    write_managed(config, [old])
    response = preview(client, ["w-nginx"])
    assert "has no inventory yet" not in response.text
    assert save_inventory(client, response).status_code == 303
    assert sorted(asset.asset_id for asset in managed_rows(config)) == ["keep-me", "w-nginx-m"]
    again = preview(client, ["w-nginx"])
    assert "Already monitored" in again.text and "/web-assets/inventory/save" not in again.text


def test_review_rows_need_a_typed_version_and_use_it(blank):
    config = blank[0]
    client = seed(blank)
    missing = preview(client, ["w-wp", "w-nginx"])
    assert "Enter a version for this product." in missing.text
    assert confirmation(missing)["pick"] == ["w-nginx"]
    typed = preview(client, ["w-wp", "w-multi"], {"w-wp": "  6.4.2 ", "w-multi": "2.0"})
    assert "2 in this batch · 2 remaining ready to add" in typed.text
    assert "repeat the same Add action" not in typed.text
    fields = confirmation(typed)
    assert fields["v-w-wp"] == ["6.4.2"] and fields["v-w-multi"] == ["2.0"]
    saved = save_inventory(client, typed)
    assert saved.status_code == 303 and "2 in this batch · 2 remaining ready to add" in client.get(saved.location).text
    rows = {asset.asset_id: asset for asset in managed_rows(config)}
    assert rows["w-wp-m"].version == "6.4.2" and rows["w-multi-m"].version == "2.0"
    for bad in ("x" * 101, "1.0\x07"):
        refused = preview(client, ["w-wp"], {"w-wp": bad})
        assert "/web-assets/inventory/save" not in refused.text and refused.status_code == 200
    page_text = page(client)
    assert "Monitored" in row(products_card(page_text), "WordPress")
    assert "Monitored" in row(products_card(page_text), "jQuery")



def test_label_and_generic_versions_need_review_and_generic_rows_name_no_vendor(blank):
    config = blank[0]
    labelled = dict(asset_id="w-ga", hostname="a.example", vendor="google", product="google-analytics",
                    name="Google Analytics", category="hosted-platform", categories=["hosted-platform"],
                    confidence="high", versions=["GA4"], evidence_types=["script"], inventory=False)
    generic = dict(asset_id="w-swiper", hostname="a.example", vendor="banner", product="swiper",
                   name="Swiper", category="js-library", categories=["js-library"], confidence="low",
                   versions=["8.4.5"], evidence_types=["script"], inventory=False)
    labelled_service = dict(labelled, asset_id="w-ga-cms", name="Example Analytics CMS", category="cms",
                            categories=["cms"])
    client = seed(blank, [labelled, labelled_service, generic])
    card = products_card(page(client))
    for name, version in (("Example Analytics CMS", "GA4"), ("Swiper", "8.4.5")):
        assert "Needs review" in row(card, name)
        assert f'value="{version}" placeholder="Enter version"' in row(card, name)
    service = row(card, "Google Analytics")
    assert "Third-party service" in service and 'name="v-w-ga"' not in service and "Enter version" not in service
    assert "A third-party service has no installed version to scan." in service
    assert "Not covered by CVE scans yet" not in page(client)
    assert "Google Analytics" in products_card(page(client, inv="service"))
    assert "Swiper" not in products_card(page(client, inv="service"))
    everything = preview(client, action="all")
    assert "/web-assets/inventory/save" not in everything.text
    forged = preview(client, ["w-ga"], {"w-ga": "GA4"})
    assert "has no installed version to scan" in forged.text
    assert "/web-assets/inventory/save" not in forged.text
    typed = preview(client, ["w-swiper"], {"w-swiper": "8.4.5"})
    assert save_inventory(client, typed).status_code == 303
    (row_added,) = managed_rows(config)
    assert (row_added.vendor, row_added.product, row_added.version) == ("swiper", "swiper", "8.4.5")


def test_a_cpe_product_keeps_its_cpe_when_added_with_a_typed_version(blank):
    config = blank[0]
    server = dict(asset_id="w-srv", hostname="a.example", vendor="f5", product="nginx", name="Nginx",
                  category="web-server", categories=["web-server"], confidence="high", versions=[],
                  evidence_types=["header"], inventory=True, cpe="cpe:2.3:a:f5:nginx:*:*:*:*:*:*:*:*")
    client = seed(blank, [server])
    assert "Needs review" in row(products_card(page(client)), "Nginx")
    typed = preview(client, ["w-srv"], {"w-srv": "1.25.3"})
    assert save_inventory(client, typed).status_code == 303
    (added,) = managed_rows(config)
    assert added.cpe == "cpe:2.3:a:f5:nginx:*:*:*:*:*:*:*:*" and added.version == "1.25.3"

def test_npm_purl_and_version_agree_for_a_typed_version(blank):
    config = blank[0]
    products = [dict(PRODUCTS[1], asset_id="w-npm-none", versions=[], inventory=False)]
    client = seed(blank, products)
    assert save_inventory(client, preview(client, ["w-npm-none"], {"w-npm-none": "3.1.0"})).status_code == 303
    asset = managed_rows(config)[0]
    assert (asset.version, asset.purl) == ("3.1.0", "pkg:npm/lodash@3.1.0")


def test_rows_are_rebuilt_from_the_saved_review_not_the_form(blank):
    config = blank[0]
    client = seed(blank)
    response = preview(client, ["w-nginx", "no-such-id"], vendor="evil", product="evil",
                       category="evil", version="9.9.9", **{"v-w-nginx": "9.9.9"})
    assert "1 selected product was not found" in response.text
    assert "evil" not in response.text and "9.9.9" not in response.text
    forged = confirmation(response)
    forged.update(vendor=["evil"], product=["evil"], category=["evil"], version=["9.9.9"])
    assert client.post("/web-assets/inventory/save", data=forged).status_code == 303
    asset = managed_rows(config)[0]
    assert (asset.vendor, asset.version, asset.category) == ("nginx", "1.25.3", "web-server")


def test_more_than_2000_picks_are_refused_politely(blank):
    config = blank[0]
    client = seed(blank)
    response = preview(client, [f"id-{index}" for index in range(2001)])
    assert response.status_code == 400
    assert "Too many products were selected at once" in response.text
    assert not config.inventory_directory.exists()
    nothing = preview(client, [])
    assert nothing.status_code == 400 and "Select at least one product" in nothing.text


# Requests ----------------------------------------------------------------------

def test_permission_and_csrf_are_enforced(blank, tmp_path):
    config, _, app, client = blank
    seed(blank)
    token = csrf(client)
    assert client.post("/web-assets/inventory/preview", data={
        "client": "Acme", "action": "all"}).status_code == 400
    assert client.post("/web-assets/inventory/save", data={
        "csrf": "0" * 64, "client": "Acme", "action": "selected", "revision": "empty", "digest": "x"}).status_code == 400
    limited = app.test_client()
    login(limited, "webonly")
    text = limited.get("/web-assets/products?client=Acme").text
    assert 'name="pick"' not in text and "Add selected to inventory" not in text
    assert "You need permission to manage inventories" in text
    for endpoint in ("preview", "save"):
        assert limited.post(f"/web-assets/inventory/{endpoint}", data={
            "csrf": csrf(limited), "client": "Acme", "action": "all",
            "revision": "empty", "digest": "x"}).status_code == 403
    assert not config.inventory_directory.exists()
    assert token


def test_managed_inventories_turned_off_hides_and_refuses(tmp_path):
    for env in build(tmp_path):
        config, _, app, client = env
        seed(env)
        config.config_path.write_text(
            config.config_path.read_text(encoding="utf-8").replace(
                "[state]", "[inventory]\nmanaged = false\n\n[state]", 1), encoding="utf-8", newline="\n")
        off = create_app(load_config(config.config_path))
        browser = off.test_client()
        login(browser, "admin")
        text = browser.get("/web-assets/products?client=Acme").text
        assert "Managed inventories are turned off" in text
        assert "Add selected to inventory" not in text and 'name="action" value="all"' not in text
        assert browser.post("/web-assets/inventory/preview", data={
            "csrf": csrf(browser), "client": "Acme", "action": "all"}).status_code == 403
        off.extensions["dashboard_jobs"].shutdown()


def test_a_changed_inventory_between_preview_and_save_writes_nothing(blank):
    config = blank[0]
    client = seed(blank)
    response = preview(client, ["w-nginx"])
    write_managed(config, [Asset("late", vendor="Example", product="Widget", version="1", client="Acme")])
    before = (config.inventory_directory / f"{client_key('Acme')}.json").read_bytes()
    refused = save_inventory(client, response)
    assert refused.status_code == 409 and "Nothing was added" in refused.text
    assert (config.inventory_directory / f"{client_key('Acme')}.json").read_bytes() == before


def test_changed_detection_results_between_preview_and_save_write_nothing(blank):
    config = blank[0]
    client = seed(blank)
    response = preview(client, ["w-nginx"])
    seed_again = [dict(item, versions=["1.26.0"]) if item["asset_id"] == "w-nginx" else item for item in PRODUCTS]
    _, output = paths(config, "Acme")
    detail = {"client": "Acme", "products": seed_again, "reviews": []}
    web_assets.replace_bytes(Path(str(output) + ".review.json"), json.dumps(detail).encode("utf-8"))
    assert save_inventory(client, response).status_code == 409
    assert not config.inventory_directory.exists()


def test_inventory_save_publishes_under_the_lock_it_already_holds(blank, monkeypatch):
    from cvebeacon import dashboard_inventory

    config = blank[0]
    client = seed(blank)
    response = preview(client, ["w-nginx"])

    def public_publish_must_not_run(*args, **kwargs):
        raise AssertionError("the public publisher must not be called while the operation lock is held")

    monkeypatch.setattr(dashboard_inventory, "publish_managed_inventory", public_publish_must_not_run)
    assert save_inventory(client, response).status_code == 303
    assert [asset.asset_id for asset in managed_rows(config)] == ["w-nginx-m"]


def test_a_busy_inventory_lock_is_refused_without_writing(blank):
    config = blank[0]
    client = seed(blank)
    response = preview(client, ["w-nginx"])
    lock = OperationLock(config, "client-inventory")
    assert lock.acquire()
    try:
        refused = save_inventory(client, response)
    finally:
        lock.release()
    assert refused.status_code == 409 and "in progress" in refused.text
    assert not config.inventory_directory.exists()
    assert save_inventory(client, response).status_code == 303


def test_turning_web_snapshots_on_later_causes_no_collision(tmp_path):
    for env in build(tmp_path):
        config, _, app, client = env
        seed(env)
        assert save_inventory(client, preview(client, ["w-nginx", "w-lodash"])).status_code == 303
    # Web snapshots on: the snapshot of the same detections uses the plain asset IDs.
    from test_web_inventory import snapshot
    text = config.config_path.read_text(encoding="utf-8")
    config.config_path.write_text("[inventory]\nweb_snapshots = true\n\n" + text, encoding="utf-8", newline="\n")
    reloaded = load_config(config.config_path)
    _, output = paths(reloaded, "Acme")
    snapshot(output.parent, name=output.stem)
    assets = load_inventory(reloaded.effective_inventory, snapshot_directory=output.parent)
    assert {"w-nginx-m", "w-lodash-m"} <= {asset.asset_id for asset in assets}


# Confidence ---------------------------------------------------------------------

def test_confidence_badges_read_high_is_good(blank):
    client = seed(blank)
    for view in ("site", "tech"):
        card = products_card(page(client, view=view))
        assert 'badge-conf-high">High' in card and 'badge-conf-medium">Medium' in card
        assert 'badge-conf-low">Low' in card
        assert not re.search(r'badge-(high|medium|low)">(High|Medium|Low)', card)
    css = (Path(dashboard_web.__file__).parent / "static" / "dashboard.css").read_text(encoding="utf-8")
    assert re.search(r"\.badge-conf-high\s*{[^}]*--success-", css)
    assert re.search(r"\.badge-conf-medium\s*{[^}]*--info-", css)
    assert re.search(r"\.badge-conf-low\s*{[^}]*--warning-", css)


# Known CVEs -----------------------------------------------------------------------

def result(asset_id, *scores, site="a.example", start=1000):
    asset = Asset(asset_id, "nginx", "nginx", "1.25.3", client="Acme", system_id=site)
    findings = tuple(
        Finding(asset, Vulnerability(f"CVE-2026-{start + index}", cvss_score=score), A.AFFECTED, "high",
                "reason", (Evidence("cve_list", "cna", "statement"),))
        for index, score in enumerate(scores))
    return QueryResult(asset, findings, (SourceHealth("cve_list", H.OK, utc_now(), "ok"),))


def test_known_cves_column_for_monitored_unmonitored_and_clear(blank):
    config = blank[0]
    client = seed(blank)
    assert save_inventory(client, preview(client, ["w-nginx", "w-lodash"])).status_code == 303
    nginx_result = result("w-nginx-m", 9.8, 5.0)
    StateStore(config.database_path).record_scan([nginx_result])
    card = products_card(page(client))
    nginx = row(card, "nginx")
    assert 'badge-critical">Critical' in nginx and ">2 CVEs</a>" in nginx
    assert "asset=w-nginx-m" in nginx
    assert "Awaiting scan" in row(card, "Lodash")
    lodash = next(asset for asset in managed_rows(config) if asset.product == "lodash")
    StateStore(config.database_path).record_scan([nginx_result, QueryResult(lodash, (), ())])
    assert "No CVEs found yet" in row(products_card(page(client)), "Lodash")
    assert "Not monitored" in row(card, "WordPress")
    tech = products_card(page(client, view="tech"))
    assert 'badge-critical">Critical' in row(tech, "nginx") and "2 CVEs" in row(tech, "nginx")
    assert "Not monitored" in row(tech, "WordPress")


@pytest.mark.parametrize("start", [1000, 1001])
def test_known_cves_aggregate_in_the_technology_view_and_one_finding_wording(snapshots_on, start):
    config = snapshots_on[0]
    products = [dict(PRODUCTS[0], asset_id="s1"), dict(PRODUCTS[0], asset_id="s2", hostname="c.example")]
    _, output = paths(config, "Acme")
    snapshot(output.parent, name=output.stem, rows=[
        dict(asset_id=p["asset_id"], system_id=p["hostname"], vendor="nginx", product="nginx",
             version="1.25.3", client="Acme") for p in products])
    client = seed(snapshots_on, products)
    StateStore(config.database_path).record_scan([result("s1", 5.0), result("s2", 7.5, site="c.example", start=start)])
    tech = row(products_card(page(client, view="tech")), "nginx")
    assert 'badge-high">High' in tech and ("1 CVE" in tech if start == 1000 else "2 CVEs" in tech)
    assert ("2 CVEs" in tech) == (start == 1001)
    assert "exact_asset=s1" in tech and "exact_asset=s2" in tech
    sites = products_card(page(client))
    assert ">1 CVE</a>" in row(sites, "nginx")


def test_known_cves_lookup_failure_shows_unavailable_and_keeps_the_page(snapshots_on, monkeypatch):
    save_snapshot(snapshots_on[0], "w-nginx")
    client = seed(snapshots_on)
    from cvebeacon import tech_report
    from cvebeacon.errors import StateError

    def broken(*args, **kwargs):
        raise StateError("boom")
    monkeypatch.setattr(tech_report, "_read_findings", broken)
    text = page(client)
    assert "Unavailable" in row(products_card(text), "nginx")


@pytest.mark.parametrize("has_snapshot", [False, True])
def test_review_prediction_does_not_provide_snapshot_status_or_known_cves(snapshots_on, has_snapshot):
    config = snapshots_on[0]
    if has_snapshot:
        save_snapshot(config, "w-lodash")
    client = seed(snapshots_on)
    StateStore(config.database_path).record_scan([result("w-nginx", 9.8)])
    card = products_card(page(client))
    nginx = row(card, "nginx")
    assert "Ready to add" in nginx and "Not monitored" in nginx
    assert "Critical" not in nginx and "1 CVE" not in nginx
    if has_snapshot:
        assert "badge-success\">Monitored" in row(card, "Lodash")


def test_product_findings_are_chunked_and_read_only(tmp_path):
    from cvebeacon.tech_report import _read_findings

    store = StateStore(tmp_path / "state.db")
    asset = Asset("asset-1", vendor="v", product="p", version="1", client="Acme")
    targets = {f"a-{index}": replace(asset, asset_id=f"a-{index}") for index in range(1200)}
    targets[asset.asset_id] = asset
    assert _read_findings(store.path, targets) == ({}, False)
    assert not (tmp_path / "state.db").exists()
    store.record_scan([QueryResult(asset, (Finding(
        asset, Vulnerability("CVE-2026-1001", cvss_score=7.0), A.AFFECTED, "high", "r",
        (Evidence("cve_list", "cna", "s"),)),), (SourceHealth("cve_list", H.OK, utc_now(), "ok"),), None, None)])
    found, capped = _read_findings(store.path, targets)
    assert not capped and list(found) == ["asset-1"]
    assert [row["cvss_score"] for row in found["asset-1"]] == [7.0]


# Markup ----------------------------------------------------------------------------

def test_markup_has_no_inline_code_and_forms_are_not_nested(blank):
    client = seed(blank)
    preview_text = preview(client, ["w-nginx"]).text
    for text in (page(client), page(client, view="tech"), preview_text):
        assert not re.search(r"(?i)\sstyle\s*=", text)
        assert not re.search(r"(?is)<style\b", text)
        assert not re.search(r"(?is)<script\b(?![^>]*\bsrc=)[^>]*>", text)
        depth = 0
        for tag in re.findall(r"(?i)</?form\b", text):
            depth += -1 if tag.startswith("</") else 1
            assert depth in (0, 1)
    site = page(client)
    pick = site.index('name="pick"')
    assert site.rfind("<form", 0, pick) > site.rfind("</form>", 0, pick)
    assert 'action="/web-assets/inventory/preview"' in site
    assert 'name="pick"' not in page(client, view="tech")
    assert "Add all 2 ready products" in page(client, view="tech")
    assert "switch to By site" in page(client, view="tech")
    assert re.search(r'<label class="visually-hidden" for="ver-\d+">Version of WordPress', site)


def test_table_columns_take_widths_from_header_classes_not_positions(blank):
    client = seed(blank)
    css = (Path(dashboard_web.__file__).parent / "static" / "dashboard.css").read_text(encoding="utf-8")
    assert "web-products-table thead th:nth-child" not in css
    for view, table in (("site", "web-products-table"), ("tech", "web-tech-table")):
        text = page(client, view=view)
        head = text.split(f'class="{table}"', 1)[1].split("</thead>", 1)[0]
        for name in ("web-product-cell", "web-version-cell", "web-confidence-cell", "web-cve-cell",
                     "web-reported-cell", "web-evidence-cell"):
            assert f'<th class="{name}"' in head, (view, name)
            assert f".{table} thead th.{name} {{ width:" in css, (table, name)


def test_coverage_exclusions_and_snapshot_collision():
    from cvebeacon.web_inventory import WebCoverage

    item = dict(PRODUCTS[0], asset_id="x", versions=["1.2"])
    exact = Asset("x", "nginx", "nginx", "1.2", system_id="a.example", client="Acme")
    managed = WebCoverage("Acme", [exact])
    assert managed.classify(dict(item, evidence_types=["implied"])) == ("monitored", ["x"])
    assert WebCoverage("Acme").classify(dict(item, evidence_types=["implied"])) == ("review", [])
    commit = replace(exact, repository="https://example.com/repo", commit="a" * 40)
    assert WebCoverage("Acme", [commit]).classify(item) == ("ready", [])
    blank = replace(exact, asset_id="X", version="")
    assert WebCoverage("Acme", [blank], {"x": exact}).classify(item) == ("ready", [])
    assert WebCoverage("Acme", [blank]).classify(dict(item, versions=["1.2", "2.1"])) == ("review", [])


@pytest.mark.parametrize("table", ["scan_assets", "current_findings"])
def test_reused_id_requires_same_scanned_row(blank, table):
    config = blank[0]
    client = seed(blank, [PRODUCTS[1]])
    asset = actions.build_row(PRODUCTS[1], "Acme", "4.17.21")
    write_managed(config, [asset])
    state = StateStore(config.database_path)
    finding = Finding(asset, Vulnerability("CVE-2026-1234", cvss_score=9.9), A.AFFECTED, "high", "saved")
    state.record_scan([QueryResult(asset, (finding,), ())])
    assert "Critical" in row(page(client), "Lodash")
    for different in (replace(asset, client="Other"), replace(asset, system_id="other.example"),
                      replace(asset, purl=asset.purl + "#lib"),
                      replace(asset, product="@scope/lodash", purl="pkg:npm/%40scope/lodash@4.17.21"),
                      replace(asset, product="other", purl="pkg:npm/other@4.17.21"),
                      replace(asset, product="other")):
        with state.transaction() as db:
            db.execute(f"UPDATE {table} SET payload_json=json_set(payload_json,'$.asset',json(?))",
                       (json.dumps(different.to_dict()),))
        text = row(page(client), "Lodash")
        assert "Critical" not in text
        assert ("Awaiting scan" if table == "scan_assets" else "No CVEs found yet") in text, different


def test_generic_matches_only_confirmed_site_product_and_version(blank):
    from cvebeacon.web_inventory import WebCoverage

    config = blank[0]
    item = dict(PRODUCTS[0], vendor="file-name", product="swiperish", name="Swiperish",
                asset_id="swiper", versions=["8.4.5"], inventory=False)
    client = seed(blank, [item])
    assert save_inventory(client, preview(client, ["swiper"], {"swiper": "8.4.5"})).status_code == 303
    saved, = managed_rows(config)
    finding = Finding(saved, Vulnerability("CVE-2026-1234", cvss_score=9.9), A.AFFECTED, "high", "saved")
    StateStore(config.database_path).record_scan([QueryResult(saved, (finding,), ())])
    assert "Critical" in row(page(client), "Swiperish")
    for other in (replace(saved, system_id="other.example"), replace(saved, vendor="different")):
        write_managed(config, [other])
        assert "Needs review" in row(page(client), "Swiperish")
    write_managed(config, [replace(saved, version="8.4.6")])
    assert "Version change pending" in row(page(client), "Swiperish")
    write_managed(config, [replace(saved, asset_id="unrelated")])
    text = row(page(client), "Swiperish")
    assert "Monitored" in text and "Awaiting scan" in text and "Critical" not in text
    collision = WebCoverage("Acme", [replace(saved, client="Other")], {saved.asset_id: saved})
    assert collision.classify(item) == ("review", [])


def test_groups_combine_versions_separate_packages_and_show_embedded_version(blank):
    items = [PRODUCTS[0], dict(PRODUCTS[0], asset_id="new", versions=["1.25.4"]),
             dict(PRODUCTS[0], asset_id="npm", ecosystem="npm", package="nginx"),
             dict(PRODUCTS[2], cpe="cpe:2.3:a:wordpress:wordpress:6.7.2:*:*:*:*:*:*:*")]
    client = seed(blank, items)
    text = products_card(page(client, view="tech", version="with"))
    assert text.count("<strong>nginx</strong>") == 2
    assert "1.25.3" in row(text, "nginx") and "1.25.4" in row(text, "nginx")
    assert "6.7.2" in row(text, "WordPress")
    assert "6.7.2" in row(page(client, version="with"), "WordPress")


def test_small_unrelated_runs_skip_payload_batches(blank, monkeypatch):
    import sqlite3

    config = blank[0]
    client = seed(blank, [PRODUCTS[0]])
    targets = [Asset(str(i), "nginx", "nginx", "1.25.3", client="Acme", system_id="a.example") for i in range(501)]
    write_managed(config, targets)
    state = StateStore(config.database_path)
    state.record_scan([QueryResult(asset, (), ()) for asset in targets])
    state.record_scan([QueryResult(replace(targets[0], version="other"), (), ())])
    for n in range(3):
        state.record_scan([QueryResult(replace(targets[0], asset_id=f"unrelated{n}"), (), ())])
    statements = []
    connect = sqlite3.connect

    def trace(*args, **kwargs):
        db = connect(*args, **kwargs)
        db.set_trace_callback(statements.append)
        return db

    monkeypatch.setattr(sqlite3, "connect", trace)
    assert "Awaiting scan" in row(page(client), "nginx")
    reads = [sql for sql in statements if "FROM scan_assets " in sql and "payload_json" in sql]
    assert 0 < len(reads) <= 3


@pytest.mark.parametrize("action", ["all", "filtered", "selected"])
def test_preview_reserves_site_identity_and_version(blank, action):
    items = [PRODUCTS[0], dict(PRODUCTS[0], asset_id="second", vendor="f5"),
             dict(PRODUCTS[0], asset_id="third", hostname="b.example"),
             dict(PRODUCTS[0], asset_id="fourth", versions=["1.25.4"])]
    client = seed(blank, items)
    result = preview(client, [item["asset_id"] for item in items], action=action)
    assert confirmation(result)["pick"] == ["w-nginx", "third", "fourth"]
    assert save_inventory(client, result).status_code == 303
    assert len(managed_rows(blank[0])) == 3


def test_conflicting_embedded_and_observed_versions_cannot_supply_a_row():
    from cvebeacon.web_inventory import row_key, web_decision

    cpe = "cpe:2.3:a:lib:lib:2.0:*:*:*:*:*:*:*"
    assert web_decision(dict(versions=["1.2"], cpe=cpe)).conflict
    assert row_key(Asset("a", "lib", "lib", "1.2", cpe=cpe)) is None
    assert row_key(Asset("b", "lib", "lib", "1.2", purl="pkg:npm/lib@3.0")) is None


@pytest.mark.parametrize("reverse", [False, True])
def test_plain_and_package_spelling_in_one_selection(reverse):
    from cvebeacon.web_inventory import WebCoverage

    plain = dict(PRODUCTS[0], vendor="vuejs", product="vue", versions=["3.3.4"])
    npm = dict(plain, asset_id="npm", product="vue.js", ecosystem="npm", package="vue")
    items = [npm, plain] if reverse else [plain, npm]
    from cvebeacon.tech_report import match_products
    match_products("Acme", items, {}, [])
    rows, skipped, _ = actions.plan_rows(items, actions.ready_picks(items), {}, "Acme", coverage=WebCoverage("Acme"))
    assert len(rows) == len(skipped) == 1
    assert rows[0][0] == items[0]


def test_site_results_and_group_links_count_distinct_local_cves(snapshots_on):
    config = snapshots_on[0]
    save_snapshot(config, "s1")
    items = [dict(PRODUCTS[0], asset_id=name, hostname=site + ".example")
             for name, site in (("s1", "a"), ("path", "a"), ("other", "c"), ("fallback", "z"))]
    client = seed(snapshots_on, items)
    first, second = result("row", 5.1), result("row-two", 9.9, site="c.example", start=1001)
    write_managed(config, [first.asset, second.asset])
    StateStore(config.database_path).record_scan([first, second, result("s1", 5.0, site=snapshot_system_id("Acme", "a.example"))])
    for view in ("site", "category"):
        card = products_card(page(client, view=view))
        if view == "site":
            summaries = re.findall(r'<summary><span class="group-title">(.+?)</summary>', card)
            assert any("c.example" in group and "Critical" in group and "with CVEs" in group for group in summaries)
            assert not any("z.example" in group and "with CVEs" in group for group in summaries)
        local, repeated, other, fallback = [
            card.split(f'id="product-{item["asset_id"]}"')[1].split("</tr>")[0] for item in items]
        assert "Medium" in local and "1 CVE" in local and "Critical" not in local
        assert "Medium" in repeated and "exact_asset=row" in repeated and "row-two" not in repeated
        assert "Critical" in other and "exact_asset=row-two" in other and "1 CVE" in other
        assert "Ready to add" in fallback and "Not monitored" in fallback
        assert "exact_asset" not in fallback and "Critical" not in fallback
    tech = products_card(page(client, view="tech"))
    assert tech.count("<strong>nginx</strong>") == 1 and "Coverage unknown" in tech
    group = row(tech, "nginx").split("</tr>")[0]
    assert "2 CVEs" in group and "Critical" in group
    assert re.search(r'exact_asset=row-two[^"]*">c.example', group)
    assert re.search(r'exact_asset=row&amp;[^"]*">a.example', group)
    links = [html.unescape(url) for url in re.findall(r'href="([^"]*exact_asset=[^"]*)"', group)]
    assert len(links) == 3
    for url in links:
        response = client.get(url)
        assert response.status_code == 200
        assert ("CVE-2026-1001" in response.text) == ("row-two" in url)
        assert ("CVE-2026-1000" in response.text) == ("row-two" not in url)


def test_product_link_keeps_equivalent_package_and_excludes_unrelated_findings(blank):
    config = blank[0]
    client = seed(blank, [PRODUCTS[1]])
    npm = actions.build_row(PRODUCTS[1], "Acme", "4.17.21")
    write_managed(config, [npm])
    state = StateStore(config.database_path)
    for index, asset in enumerate((replace(npm, system_id="b.example"), replace(npm, purl="pkg:npm/lodash"))):
        finding = Finding(asset, Vulnerability(f"CVE-2026-{1100 + index}"), A.AFFECTED, "high", "saved")
        excluded = replace(finding, vulnerability=Vulnerability("CVE-2026-1102"), applicability=A.NOT_AFFECTED)
        state.record_scan([QueryResult(asset, (finding, excluded), ())])
    text = row(products_card(page(client)), "Lodash")
    url = html.unescape(re.search(r'href="([^"]+)">1 CVE</a>', text)[1])
    response = client.get(url)
    assert response.status_code == 200 and "CVE-2026-1101" in response.text
    assert "CVE-2026-1100" not in response.text and "CVE-2026-1102" not in response.text


@pytest.mark.parametrize("item", [PRODUCTS[2], dict(PRODUCTS[1], versions=[], inventory=False),
                                  dict(PRODUCTS[0], versions=[], cpe="cpe:2.3:a:nginx:nginx:*:*:*:*:*:*:*:*")])
def test_add_without_version_needs_an_explicit_choice_and_links_only_possible_matches(saved_web, item):
    config, client = saved_web
    save_products(config, [item])
    key = item["asset_id"]
    assert 'name="without_version"' in row(page(client), item["name"])
    assert "/inventory/save" not in preview(client, [key]).text
    assert "/inventory/save" not in preview(client, action="all", without_version=key).text
    assert "/inventory/save" not in preview(client, [key], {key: "1.2"}, without_version=key).text
    proposal = preview(client, [key], without_version=key)
    assert "Possible matches need review" in proposal.text
    assert confirmation(proposal)["without_version"] == [key]
    assert save_inventory(client, proposal, without_version=[]).status_code == 409
    assert save_inventory(client, proposal).status_code == 303
    saved, = managed_rows(config)
    assert saved.version == "" and saved.system_id == item["hostname"] and saved.asset_id == key + "-m"
    assert saved.cpe == item.get("cpe", "")
    assert saved.purl == ("pkg:npm/lodash" if item.get("package") else "")
    finding = Finding(saved, Vulnerability("CVE-2026-1200"), A.AFFECTED, "high", "Saved")
    StateStore(config.database_path).record_scan([QueryResult(saved, (finding,), ())])
    text = row(page(client), item["name"])
    assert "Needs review" in text and "Possible matches need review" in text
    link = html.unescape(re.search(r'href="([^"]+)">1 CVE</a>', text)[1])
    details = client.get(link)
    assert details.status_code == 200 and "CVE-2026-1200" in details.text
    entry = next(part for part in details.text.split("<tr") if "CVE-2026-1200" in part)
    assert "Needs review" in entry and ">Affected<" not in entry


def test_without_version_cannot_override_a_new_detection_or_ineligible_evidence(saved_web):
    config, client = saved_web
    item = PRODUCTS[2]
    items = [item, PRODUCTS[0], PRODUCTS[3]]
    for key, fields in (("implied", {"evidence_types": ["implied"]}), ("link", {"evidence_types": ["url"]}),
                        ("generic", {"vendor": "banner"}), ("service", {"category": "analytics"}),
                        ("embedded", {"cpe": "cpe:2.3:a:wordpress:wordpress:6.7.2:*:*:*:*:*:*:*"})):
        items.append(dict(item, asset_id=key, **fields))
    save_products(config, items)
    ids = [p["asset_id"] for p in items]
    proposal = preview(client, ids, without_version=ids)
    assert confirmation(proposal)["pick"] == ["w-wp"]
    save_products(config, [dict(item, versions=["6.7.2"])])
    assert save_inventory(client, proposal).status_code == 409
    assert not config.inventory_directory.exists()


@pytest.mark.parametrize("host,kinds", [("", ["meta"]), ("  ", ["meta"]), ("b.example", ["url"])])
def test_blank_requires_a_real_site_and_direct_evidence_alone(saved_web, host, kinds):
    config, client = saved_web
    item = dict(PRODUCTS[2], hostname=host, evidence_types=kinds)
    save_products(config, [item])
    assert 'name="without_version"' not in page(client)
    assert "/inventory/save" not in preview(client, [item["asset_id"]], without_version=item["asset_id"]).text
    with pytest.raises(actions.RowRefused):
        actions.build_row(item, "Acme", "")


def test_blank_option_alone_selects_the_named_site_without_script(saved_web):
    config, client = saved_web
    save_products(config, [PRODUCTS[2]])
    text = row(page(client), "WordPress")
    assert "Add without a version for WordPress on b.example" in text
    proposal = preview(client, without_version="w-wp")
    assert confirmation(proposal)["pick"] == ["w-wp"]
    assert save_inventory(client, proposal).status_code == 303
    assert managed_rows(config)[0].version == ""


def test_snapshot_requires_verified_owner_even_for_legacy_source():
    asset = Asset("x", "widget", "widget", client="Acme")
    assert actions.snapshot_index("Ａcme", [asset], {"source_id": "legacy"}) == {}


def test_plain_package_keys_are_distinct_after_normalization():
    from cvebeacon.web_inventory import plain_keys

    for product in ("lodash", "Lodash"):
        assert len(list(plain_keys(dict(PRODUCTS[1], product=product), "4.17.21"))) == 1
    assert len(list(plain_keys(dict(PRODUCTS[1], product="other"), "4.17.21"))) == 2


def test_plain_package_reservations_consult_only_this_site_and_client_wide_rows():
    from cvebeacon.web_inventory import WebCoverage

    item = PRODUCTS[1]
    package = actions.build_row(item, "Acme", "4.17.21")
    plain = Asset("plain", "lodash", "lodash", package.version, client="Acme")
    for site, expected in (("b.example", None), ("a.example", "plain"), ("", "plain")):
        coverage = WebCoverage("Acme", [replace(plain, system_id=site)])
        assert coverage.plain_match(item, package.version) == expected
        assert coverage.reserve(item, package) == expected
    assert WebCoverage("Acme", [plain], require_same_site=True).plain_match(item, package.version) is None


@pytest.mark.parametrize("purl,package", [
    ("pkg:generic/widget", ""), ("pkg:generic/widget", "widget"),
    ("pkg:npm/%40team%2Fwidget", "@team/widget"),
    ("pkg:npm/widget?build=test", "widget"), ("pkg:npm/widget#lib", "widget"),
])
def test_different_package_cannot_hide_blank_choice(saved_web, purl, package):
    config, client = saved_web
    item = dict(PRODUCTS[2], vendor="widget", product=package or "widget", name="Widget")
    if package:
        item.update(package=package, ecosystem="npm")
    save_products(config, [item])
    asset = Asset("other", "widget", item["product"], purl=purl, ecosystem=item.get("ecosystem", ""),
                  client="Acme", system_id=item["hostname"])
    write_managed(config, [asset])
    finding = Finding(asset, Vulnerability("CVE-2026-1201"), A.NEEDS_REVIEW, "low", "saved")
    StateStore(config.database_path).record_scan([QueryResult(asset, (finding,), ())])
    text = row(page(client), "Widget")
    assert 'name="without_version"' in text and "1 CVE" not in text
    report = client.get("/web-assets/report/export?client=Acme&format=json&window=all").json
    current, = report["technologies"]
    assert current["covered_ids"] == current["cves"] == []
    assert confirmation(preview(client, [item["asset_id"]], without_version=item["asset_id"]))["pick"]


@pytest.mark.parametrize("case", ["owner", "site", "omitted", "tied", "finding-owner", "finding-site", "finding-id",
                                  "scan-id", "npm", "old-version", "unknown", "embedded", "commit"])
def test_current_views_require_latest_and_retained_target(saved_web, case):
    config, client = saved_web
    asset = Asset("widget", "widget", "widget", system_id="b.example", client="Acme")
    item = dict(PRODUCTS[2], vendor="widget", product="widget", name="Widget")
    scanned = asset
    if case in {"npm", "old-version", "embedded"}:
        item.update(package="widget", ecosystem="npm")
        asset = replace(asset, ecosystem="npm", version={"old-version": "2.0", "embedded": "1.0"}.get(case, ""))
        scanned = replace(asset, purl="pkg:npm/widget" + ("@1.0" if asset.version else ""),
                          version="1.0" if case == "old-version" else "")
    elif case == "commit":
        asset = scanned = replace(asset, repository="https://example.com/widget", commit="a" * 40)
    elif case == "owner":
        scanned = replace(asset, client="Other")
    elif case == "site":
        scanned = replace(asset, system_id="a.example")
    save_products(config, [item])
    write_managed(config, [asset])
    state = StateStore(config.database_path)
    finding = Finding(scanned, Vulnerability("CVE-2026-1202"), A.AFFECTED, "high", "saved")
    _, events = state.record_scan([QueryResult(scanned, (finding,), ())])
    if case in {"omitted", "tied"}:
        state.record_scan([QueryResult(replace(asset, asset_id="different"), (), ())])
        if case == "tied":
            with state.transaction() as db:
                db.execute("UPDATE runs SET completed_at=(SELECT max(completed_at) FROM runs)")
    elif case.startswith("finding-") or case == "scan-id":
        table = "scan_assets" if case == "scan-id" else "current_findings"
        field = {"finding-owner": "client", "finding-site": "system_id"}.get(case, "asset_id")
        with state.transaction() as db:
            db.execute(f"UPDATE {table} SET payload_json=json_set(payload_json,'$.asset.{field}','other')")
    review = case in {"npm", "unknown"}
    affected = case in {"embedded", "commit"}
    if review:
        assert "CVE-2026-1202" in client.get(f"/findings?review_event={events[0]}").text
    home = client.get("/").text
    for label, count in (("Findings needing review", int(review)), ("Affected findings", int(affected))):
        assert f'<span class="stat-value">{count}</span><span class="stat-label">{label}</span>' in home
    assert "CVE-2026-1202" in client.get("/findings").text
    for current in ("yes", "web"):
        if current == "web" and case == "commit":
            continue
        text = client.get(f"/findings?current={current}&exact_asset=widget").text
        assert ("CVE-2026-1202" in text) == (review or affected)
        if review or affected:
            entry = next(part for part in text.split("<tr") if "CVE-2026-1202" in part)
            assert (">Affected<" in entry) == affected
            assert (">Needs review<" in entry) == review
    if case != "commit":
        result, = client.get("/web-assets/report/export?client=Acme&format=json&window=all").json["technologies"]
        assert bool(result["cves"]) == (review or affected)
        assert ("1 CVE" in row(page(client), "Widget")) == (review or affected)


def test_web_link_uses_primary_advisory_when_a_cve_alias_exists(saved_web):
    config, client = saved_web
    save_products(config, [PRODUCTS[2]])
    asset = actions.build_row(PRODUCTS[2], "Acme", "")
    write_managed(config, [asset])
    vuln = Vulnerability("CVE-2026-1234", advisory_id="GHSA-2345-6789-cfgh")
    finding = Finding(asset, vuln, A.NEEDS_REVIEW, "low", "saved")
    StateStore(config.database_path).record_scan([QueryResult(asset, (finding,), ())])
    link = html.unescape(re.search(r'href="([^"]+)">1 CVE</a>', row(page(client), "WordPress"))[1])
    assert "GHSA-2345-6789-cfgh" in client.get(link).text


def test_snapshot_advice_requires_inventory_settings_access(blank):
    _, _, app, admin = blank
    seed(blank)
    assert ">Inventory settings</a>" in page(admin)
    reader = app.test_client()
    login(reader, "webonly")
    text = page(reader)
    assert ">Inventory settings</a>" not in text
    assert "Ask an administrator to change snapshot settings." in text


@pytest.mark.parametrize("view", ["site", "category", "tech"])
def test_products_with_unreadable_inventory(blank, view):
    config, _, _, client = blank
    seed(blank)
    write_managed(config, [])
    web_assets.replace_bytes(config.inventory_directory / f"{client_key('Acme')}.json", b"invalid")
    text = client.get("/web-assets/products", query_string={"client": "Acme", "view": view}).text
    assert "Managed inventory coverage is unavailable." in text
    for claim in ("Ready to add", "Not monitored", "Add all", "Add selected", "not covered by CVE scans"):
        assert claim not in text
    assert "Mark selected as reported" in text or view == "tech"
