"""Inventory sync uses saved observations and publishes reversible client changes."""

from contextlib import contextmanager
from dataclasses import asdict, replace
from datetime import datetime, timedelta, timezone
import json
import os
import re
import subprocess
import threading
from urllib.parse import parse_qs, urlsplit

import pytest

from cvebeacon import client_archive, inventory_journal, update_state, web_assets, web_inventory_sync as sync, web_sync_maintenance
from cvebeacon.config import InventoryConfig, WebConfig, load_config
from cvebeacon.errors import ConfigurationError
from cvebeacon.locking import OperationLock
from cvebeacon.managed_inventory import client_key, versions
from cvebeacon.models import Asset
from cvebeacon.private_storage import private_directory, private_file
from cvebeacon.web_inventory import WEB_SYNC_SCHEMA, read_bytes, web_asset_id

from test_dashboard_accounts import PASSWORD, csrf, login
from test_dashboard_config import confirm, preview
from test_dashboard_inventory import change
from test_dashboard_web import save
from test_web_assets_inventory import blank, managed_rows, save_inventory, snapshots_on, write_managed

HOST = "example.invalid"
BASE_SITE = ("https", HOST, 443, "/")
PATH_SITE = ("https", HOST, 443, "/about")
NOW = datetime(2026, 1, 1, tzinfo=timezone.utc)
SAMPLE_CPE = "cpe:2.3:o:sample:sample:*:*:*:*:*:*:*:*"
SCOPED_IDENTITY = ["\0".join(("product", "sample", "sample", "o", *("*",) * 7)), ""]


@pytest.fixture(autouse=True)
def unhurried_maintenance(monkeypatch):
    """On a slow machine one check may stop early and continue at the next one."""
    monkeypatch.setattr(web_sync_maintenance, "BATCH_SECONDS", 600)


def product(name, version, *, npm=False, site=BASE_SITE, client="Acme", identity=None):
    identity = identity or [name, name]
    item = dict(asset_id=web_asset_id(client, *site, *identity),
                site_id=web_asset_id(client, *site), hostname=site[1], vendor=name,
                product=name, versions=[version], inventory=True, sync_identity=identity)
    if identity == SCOPED_IDENTITY:
        item["cpe"] = SAMPLE_CPE
    if npm:
        item.update(ecosystem="npm", package=name)
    return item


def row(name, version, *, client="Acme", site=BASE_SITE, npm=False, manual=True):
    identity = web_asset_id(client, *site, name, name)
    return Asset(identity + ("-m" if manual else ""), name, name, version, system_id=site[1],
                 ecosystem="npm" if npm else "", purl=f"pkg:npm/{name}@{version}" if npm else "",
                 client=client)


def write_auto_rows(config, assets, *, personal=(), client="Acme", sites=None, identity=None):
    """Seed the inventory and the matching receipts from an earlier Auto publication."""
    write_managed(config, [*assets, *personal], client)
    state = sync._empty_state(client)
    for asset, site in zip(assets, sites or [BASE_SITE] * len(assets), strict=True):
        item = product(asset.product, asset.version, site=site, client=client, identity=identity,
                       npm=asset.ecosystem == "npm")
        assert asset.asset_id == item["asset_id"] + "-m"
        entry = sync._empty_entry(item["site_id"], sync._association_inputs(item))
        entry["digest"] = sync.actions.digest([asset])
        state["entries"][item["asset_id"]] = entry
    web_assets.replace_bytes(sync.state_path(config, client), sync._encoded(state))


def run(config, number, products=(), *, sites=None, status="success", started=True, stopped=0,
        client="Acme", sync_schema=True, run_id=None, previous=None):
    allowlist, output = web_assets.paths(config, client)
    _, revision = web_assets.read_allowlist(allowlist, client)
    sites = {BASE_SITE: True} if sites is None else sites
    date = (NOW + timedelta(hours=number)).isoformat()
    metadata = dict(started_at=date, ended_at=date, status=status, asset_count=len(sites),
                    fetched_count=sum(sites.values()) + stopped, products_recognized=len(products),
                    products_with_version=len(products), analysis_stopped=stopped,
                    review_truncated=False)
    if started:
        metadata["inventory_sync"] = {"id": run_id or f"{number:032x}",
                                      "previous": (previous if previous is not None else
                                                   f"{number - 1:032x}" if number > 1 else ""),
                                      "allowlist": revision,
                                      "sites": {web_asset_id(client, *site): [*site, complete]
                                                for site, complete in sites.items()}}
        if sync_schema:
            metadata["inventory_sync"]["schema"] = (WEB_SYNC_SCHEMA if sync_schema is True else sync_schema)
    detail = {"client": client, "products": list(products), "reviews": [], "run": metadata}
    web_assets.replace_bytes(output.with_name(output.name + ".review.json"), json.dumps(detail).encode("utf-8"))


def card(text):
    return text.split("Changes since the last scan", 1)[1].split("</main>", 1)[0]


def page(client, **query):
    """The Changes page owns the inventory sync settings and proposals."""
    response = client.get("/web-assets/changes", query_string={"client": "Acme", **query})
    assert response.status_code == 200, response.text
    return response.text


def overview(client, **query):
    """The Overview page keeps the Off-mode missing-product decisions."""
    response = client.get("/web-assets", query_string={"client": "Acme", **query})
    assert response.status_code == 200, response.text
    return response.text


def post(client, action, **fields):
    return client.post("/web-assets/inventory/sync", data={
        "csrf": csrf(client), "client": "Acme", "action": action, **fields,
    })


def setup(env, mode="review", *, auto_remove="default"):
    config, users, _, client = env
    assert save(client).status_code == 303
    assert post(client, "mode", mode=mode, auto_remove=auto_remove).status_code == 303
    return config, users, client


def global_auto(env, *, auto_remove=False):
    config, users, app, client = env
    assert save(client).status_code == 303
    path = config.config_path
    text = path.read_text(encoding="utf-8")
    assert "[web]" not in text
    path.write_text(
        text + '\n[web]\ninventory_sync = "auto"\nremoval_grace_days = 30\n'
        f'inventory_auto_remove = {"true" if auto_remove else "false"}\n',
        encoding="utf-8", newline="\n",
    )
    loaded = load_config(path)
    app.extensions["dashboard_jobs"].reconfigure(loaded, users)
    return loaded, users, client


def write_web_config(env, config, web):
    path = config.config_path
    text = path.read_text(encoding="utf-8")
    assert "[web]" not in text
    path.write_text(
        text + f'\n[web]\ninventory_sync = "{web.inventory_sync}"\n'
        f'removal_grace_days = {web.removal_grace_days}\n'
        f'inventory_auto_remove = {"true" if web.inventory_auto_remove else "false"}\n',
        encoding="utf-8", newline="\n",
    )
    loaded = load_config(path)
    app = env[2]
    app.extensions["dashboard_jobs"].reconfigure(loaded, env[1])
    return loaded


def selection_any(text, item):
    identity = item["asset_id"]
    found = re.search(fr'name="asset_id" value="{identity}"><input type="hidden" '
                      r'name="sync_token" value="([a-f0-9]{64})"', text)
    assert found, text
    return {"asset_id": identity, "sync_token": found[1]}


def selection(text, item):
    return selection_any(card(text), item)


def audit(users, action, *, actor="admin"):
    assert any(entry.actor == actor and action in entry.action for entry in users.audit_entries())


def test_global_settings_are_validated(tmp_path):
    path = tmp_path / "config.toml"
    base = '[inventory]\nmanaged = true\n'
    path.write_text(base, encoding="utf-8", newline="\n")
    assert load_config(path).web.inventory_sync == "off"
    assert load_config(path).web.removal_grace_days == 30
    assert load_config(path).web.inventory_auto_remove is False
    for mode in ("off", "review", "auto"):
        path.write_text(base + f'[web]\ninventory_sync = "{mode}"\nremoval_grace_days = 0\n',
                        encoding="utf-8", newline="\n")
        assert load_config(path).web.inventory_sync == mode
        assert load_config(path).web.removal_grace_days == 0
    for field in ('inventory_sync = "unknown"', 'inventory_sync = true',
                  'removal_grace_days = true', 'removal_grace_days = -1',
                  'removal_grace_days = 366', 'removal_grace_days = 1.5'):
        path.write_text(base + "[web]\n" + field + "\n", encoding="utf-8", newline="\n")
        with pytest.raises(ConfigurationError, match=r"web\."):
            load_config(path)
    path.write_text(base + '[web]\ninventory_auto_remove = "true"\n', encoding="utf-8", newline="\n")
    with pytest.raises(ConfigurationError, match="inventory_auto_remove must be true or false"):
        load_config(path)


def test_inventory_settings_form_shows_sync_options(blank):
    response = blank[3].get("/config/inventory")
    assert response.status_code == 200
    assert 'name="g1_inventory_sync"' in response.text
    assert 'name="g1_removal_grace_days"' in response.text
    assert 'name="g1_inventory_auto_remove"' in response.text
    assert 'name="g1_inventory_auto_remove_on"' in response.text
    assert 'min="0"' in response.text and 'max="365"' in response.text
    reviewed = preview(blank[3], "inventory", g1_inventory_sync="review", g1_removal_grace_days="365",
                       g1_inventory_auto_remove_on="yes")
    assert reviewed.status_code == 200, reviewed.text
    assert confirm(blank[3], reviewed, "inventory").status_code == 303
    assert load_config(blank[0].config_path).web == WebConfig("review", 365, True)


def test_global_sync_changes_require_inventory_management(blank):
    config, users, app, _ = blank
    proof = users.authenticate("admin", PASSWORD)
    users.save_role("settings-only", {"view", "edit_inventory"}, authorization=proof)
    users.add("settingsonly", password=PASSWORD, role="settings-only")
    client = app.test_client()
    login(client, "settingsonly")
    reviewed = preview(client, "inventory", g1_inventory_sync="auto", g1_inventory_auto_remove_on="yes")
    assert reviewed.status_code == 200
    assert confirm(client, reviewed, "inventory").status_code == 403
    assert load_config(config.config_path).web == WebConfig()


def test_off_preserves_inventory_and_override_is_validated(blank):
    config, users, client = setup(blank, "off")
    old = row("older", "1")
    write_managed(config, [old])
    complete(config, 1, [product("fresh", "2")])
    complete(config, 2, [product("fresh", "2")])
    text = page(client)
    assert "Rescans flag missing products. Additions and version updates are manual." in text
    assert "New ·" not in text
    assert "Changes since the last scan" not in text
    assert managed_rows(config) == [old]
    assert post(client, "mode", mode="invalid").status_code == 409
    assert post(client, "mode", mode="auto", auto_remove="bad").status_code == 409
    assert post(client, "mode", mode="default").status_code == 303
    assert "(global default)" in page(client)
    assert not sync.mode_path(web_assets.paths(config, "Acme")[0]).exists()
    audit(users, "web_inventory_sync_mode:")


def test_off_changes_serves_settings_only_and_overview_keeps_manual_decisions(blank):
    config, _, client = setup(blank, "off")
    write_managed(config, [row("missing", "1")])
    for number in (1, 2):
        complete(config, number)
        page(client)
    changes = page(client, sync_page=2)
    assert "Inventory sync is off" in changes
    assert "Save sync settings" in changes
    assert "Changes since the last scan" not in changes
    assert "Not detected since" not in changes
    assert 'name="asset_id"' not in changes
    landing = overview(client)
    assert "Turn on inventory sync" in landing
    assert "Review 1 missing product" in landing and 'href="#missing-products"' in landing
    assert 'id="missing-products"' in landing and "No outstanding work" not in landing
    assert 'href="/web-assets/changes?client=Acme#sync-settings"' in landing
    assert "Not detected since" in landing
    assert 'name="action" value="remove"' in landing
    assert 'name="action" value="keep-removal"' in landing


def test_switching_sync_off_moves_proposals_to_overview(blank):
    config, _, client = setup(blank)
    write_managed(config, [row("missing", "1")])
    for number in (1, 2):
        complete(config, number)
        page(client)
    assert "Not detected since" in page(client)
    response = post(client, "mode", mode="off")
    assert response.status_code == 303
    location = urlsplit(response.headers["Location"])
    assert location.path == "/web-assets/changes"
    assert parse_qs(location.query)["sync_result"] == ["mode"]
    text = client.get(response.headers["Location"]).text
    assert "Inventory sync setting saved." in text
    assert "Inventory sync is off" in text
    assert "Not detected since" not in text
    landing = overview(client)
    assert "Not detected since" in landing
    assert 'name="action" value="remove"' in landing


def test_off_overview_keeps_decisions_and_bookmark_without_sites(blank):
    config, _, client = setup(blank, "off")
    write_managed(config, [row("missing", "1")])
    for number in (1, 2):
        complete(config, number)
        page(client)
    assert save(client, action="remove", index="0").status_code == 303
    landing = overview(client)
    assert "No authorised sites yet." in landing
    assert 'id="inventory-sync"' in landing
    assert 'href="/web-assets/changes?client=Acme" data-inventory-sync-link' in landing
    assert "Missing products" in landing
    assert "Review 1 missing product" in landing
    assert "Not detected since" in landing
    assert 'name="action" value="keep-removal"' in landing


@pytest.mark.parametrize("mode", ["review", "off"])
@pytest.mark.parametrize("action", ["keep-removal", "remove"])
def test_unsaved_flag_keeps_its_deadline_and_decision(blank, monkeypatch, mode, action):
    config, users, client = setup(blank, mode, auto_remove="on")
    now = NOW + timedelta(days=3)
    monkeypatch.setattr(sync, "_now", lambda: now)
    item = product("missing", "1")
    old = row("missing", "1")
    write_managed(config, [old])
    complete(config, 1)

    def fail_save(self):
        raise OSError("observation write interrupted")

    with monkeypatch.context() as patch:
        patch.setattr(sync.Session, "save_observations", fail_save)
        complete(config, 2)
    state = sync.state_path(config, "Acme")
    pending = read_bytes(state)
    assert json.loads(pending)["confirmed"] == f"{2:032x}"
    view = overview if mode == "off" else page
    fields = selection_any(view(client), item)
    due = sync.inspect(config, "Acme").proposals[item["asset_id"]].due
    assert due == now + timedelta(days=30)
    now += timedelta(days=31)
    reconcile(config)
    assert managed_rows(config) == [old] and not auto_events(users)
    assert read_bytes(state) == pending
    response = post(client, action, **fields)
    assert response.status_code == 303
    if action == "keep-removal":
        saved = sync.inspect(config, "Acme").proposals[item["asset_id"]]
        assert saved.kept and saved.due == due
        assert managed_rows(config) == [old]
    else:
        assert not (config.inventory_directory / f"{client_key('Acme')}.json").exists()


def test_older_pending_manual_flag_uses_parent_time_until_next_detection(blank, monkeypatch):
    config, _, client = setup(blank)
    now = NOW + timedelta(days=3)
    monkeypatch.setattr(sync, "_now", lambda: now)
    write_managed(config, [row("missing", "1")])
    complete(config, 1)
    path = sync.state_path(config, "Acme")
    pending = json.loads(read_bytes(path))
    run(config, 2)
    pending["confirmed"] = f"{2:032x}"
    web_assets.replace_bytes(path, sync._encoded(pending))
    item = product("missing", "1")
    assert sync.inspect(config, "Acme").proposals[item["asset_id"]].since == now
    _, output = web_assets.paths(config, "Acme")
    review = output.with_name(output.name + ".review.json")
    detail = json.loads(read_bytes(review))
    detail["run"]["ended_at"] = "9999-12-31T00:00:00+00:00"
    web_assets.replace_bytes(review, json.dumps(detail).encode("utf-8"))
    assert sync.inspect(config, "Acme").proposals[item["asset_id"]].since == now
    assert json.loads(read_bytes(path)) == pending
    complete(config, 3)
    complete(config, 4)
    fields = selection(page(client), item)
    now += timedelta(days=1)
    assert post(client, "keep-removal", **fields).status_code == 303
    assert sync.inspect(config, "Acme").proposals[item["asset_id"]].since == now - timedelta(days=1)


def pending_auto(config, monkeypatch, products=()):
    write_auto_rows(config, [row("missing", "1")])
    complete(config, 1)

    def fail_save(self):
        raise OSError("observation write interrupted")

    with monkeypatch.context() as patch:
        patch.setattr(sync.Session, "save_observations", fail_save)
        complete(config, 2, products)
    state = json.loads(read_bytes(sync.state_path(config, "Acme")))
    assert state["confirmed"] == f"{2:032x}" and state["binding"] and "confirmed_at" not in state


def test_pending_auto_switched_to_review_preserves_full_grace(blank, monkeypatch):
    config, users, client = setup(blank, "auto", auto_remove="on")
    now = NOW + timedelta(days=31)
    monkeypatch.setattr(sync, "_now", lambda: now)
    extra = product("extra", "1")
    pending_auto(config, monkeypatch, [extra])
    now += timedelta(days=1)
    revoked = now
    assert post(client, "mode", mode="review", auto_remove="on").status_code == 303
    now += timedelta(seconds=1)
    assert post(client, "ignore", **selection(page(client), extra)).status_code == 303
    now += timedelta(minutes=1)
    assert post(client, "mode", mode="auto", auto_remove="on").status_code == 303
    complete(config, 3)
    path = config.inventory_directory / f"{client_key('Acme')}.json"
    assert path.exists() and not auto_events(users)
    assert sync.inspect(config, "Acme").proposals[product("missing", "1")["asset_id"]].since == revoked
    now = revoked + timedelta(days=30, seconds=-1)
    reconcile(config)
    assert managed_rows(config) == [row("missing", "1")] and not auto_events(users)
    now += timedelta(seconds=1)
    reconcile(config)
    assert not path.exists() and len(auto_events(users)) == 1


@pytest.mark.parametrize("action", ["keep-removal", "remove"])
@pytest.mark.parametrize("change", [("inventory_sync = \"auto\"", "inventory_sync = \"review\""),
                                    ("removal_grace_days = 30", "removal_grace_days = 31")])
def test_pending_auto_decision_after_settings_change(blank, monkeypatch, action, change):
    from cvebeacon.dashboard import create_app

    config, _, _ = global_auto(blank, auto_remove=True)
    now = NOW
    monkeypatch.setattr(sync, "_now", lambda: now)
    pending_auto(config, monkeypatch)
    text = config.config_path.read_text(encoding="utf-8")
    assert change[0] in text
    config.config_path.write_text(text.replace(*change), encoding="utf-8", newline="\n")
    config = load_config(config.config_path)
    app = create_app(config)
    client = app.test_client()
    try:
        login(client, "admin")
        fields = selection(page(client), product("missing", "1"))
        now += timedelta(seconds=1)
        assert post(client, action, **fields).status_code == 303
    finally:
        app.extensions["dashboard_jobs"].shutdown()
    assert (config.inventory_directory / f"{client_key('Acme')}.json").exists() == (action == "keep-removal")


@pytest.mark.parametrize("action", ["keep-removal", "remove"])
def test_restored_pending_auto_decision(blank, monkeypatch, action):
    config, users, client = setup(blank, "auto", auto_remove="on")
    now = NOW
    monkeypatch.setattr(sync, "_now", lambda: now)
    pending_auto(config, monkeypatch)
    archive = client_archive.delete_client(config, client_key("Acme"), "Acme", users=users, actor="admin")
    now += timedelta(days=31)
    client_archive.restore_client(config, archive, users=users, actor="admin")
    item = product("missing", "1")
    fields = selection(page(client), item)
    now += timedelta(seconds=1)
    assert post(client, action, **fields).status_code == 303
    if action == "keep-removal":
        saved = sync.inspect(config, "Acme").proposals[item["asset_id"]]
        assert saved.kept and saved.since == now - timedelta(seconds=1)
    else:
        assert not (config.inventory_directory / f"{client_key('Acme')}.json").exists()


def test_auto_retry_never_backdates_new_flags_to_the_detector_clock(blank, monkeypatch):
    config, users, _ = setup(blank, "auto", auto_remove="on")
    now = NOW + timedelta(days=31)
    monkeypatch.setattr(sync, "_now", lambda: now)
    old = row("missing", "1")
    write_auto_rows(config, [old])
    complete(config, 1)

    def fail_save(self):
        raise OSError("observation write interrupted")

    with monkeypatch.context() as patch:
        patch.setattr(sync.Session, "save_observations", fail_save)
        complete(config, 2)
    now += timedelta(days=31)
    reconcile(config)
    assert managed_rows(config) == [old] and not auto_events(users)
    assert sync.inspect(config, "Acme").proposals[old.asset_id[:-2]].since == now


def test_off_manual_remove_keep_and_undo_keep_stay_reachable(blank):
    config, _, client = setup(blank, "off")
    missing = row("missing", "1")
    write_managed(config, [missing])
    for number in (1, 2):
        complete(config, number)
        page(client)
    landing = overview(client)
    kept = post(client, "keep-removal", **selection_any(landing, product("missing", "1")))
    assert kept.status_code == 303
    location = urlsplit(kept.headers["Location"])
    assert location.path == "/web-assets"
    assert parse_qs(location.query) == {"client": ["Acme"], "sync_result": ["keep-removal"]}
    kept_page = client.get(kept.headers["Location"]).text
    assert "Kept the product in the inventory." in kept_page
    assert "Kept in inventory." in kept_page and "Undo keep" in kept_page
    back = post(client, "reconsider", **selection_any(kept_page, product("missing", "1")))
    assert back.status_code == 303
    back_page = client.get(back.headers["Location"]).text
    assert "The product is eligible for removal again after complete detection." in back_page
    removed = post(client, "remove", **selection_any(back_page, product("missing", "1")))
    assert removed.status_code == 303
    removed_page = client.get(removed.headers["Location"]).text
    assert "Removed the product from the inventory." in removed_page
    path = config.inventory_directory / f"{client_key('Acme')}.json"
    assert not path.exists()


def test_off_overview_pages_missing_products_without_redirecting(blank):
    config, _, client = setup(blank, "off")
    write_managed(config, [row(f"sample-{index:03}", "1") for index in range(501)])
    for number in (1, 2):
        complete(config, number)
        page(client)
    response = client.get("/web-assets", query_string={"client": "Acme", "sync_page": "2"})
    assert response.status_code == 200
    assert "Page 2 of 2" in response.text
    assert "sample-500" in response.text


def test_review_add_update_remove_ignore_and_keep(blank):
    config, users, client = setup(blank)
    missing = product("missing", "1")
    newest, ignored = product("fresh", "3"), product("ignored", "4")
    changed, kept = product("changed", "2", npm=True), product("kept", "8")
    old = [row("missing", "1"), row("changed", "1", npm=True), row("kept", "7")]
    write_managed(config, old)
    observations = [newest, ignored, changed, kept]
    complete(config, 1, observations)
    assert "Not detected since" not in card(page(client))
    complete(config, 2, observations)
    text = page(client)
    assert "New · 3" in card(text) and "Version changed · 1 → 2" in card(text)
    assert "Not detected since" in card(text) and managed_rows(config) == old
    assert text.count('<details class="product-group web-sync-group" open>') == 3
    assert ('<span class="group-title">New products</span><span class="group-meta">2 changes</span>'
            in text)
    assert ('<span class="group-title">Version changes</span><span class="group-meta">2 changes</span>'
            in text)
    assert ('<span class="group-title">Not detected</span><span class="group-meta">1 change</span>'
            in text)
    assert "Page 1 of 1 · 500 changes per page · 5 changes waiting" in text
    assert 'class="web-sync-product-cell" scope="col" role="columnheader">Product</th>' in text
    assert 'class="web-sync-site-cell" scope="col" role="columnheader">Site</th>' in text
    assert 'class="web-sync-change-cell" scope="col" role="columnheader">Change</th>' in text
    assert 'class="web-sync-actions-cell" scope="col" role="columnheader">Actions</th>' in text
    new_table = text.split('aria-label="New products changes"', 1)[1].split("</table>", 1)[0]
    assert new_table.count('role="columnheader"') == 4
    assert new_table.count('role="rowheader"') == 2
    for row_markup in re.findall(r'<tr role="row">(.*?)</tr>', new_table, re.S)[1:]:
        assert re.findall(r'headers="([^"]+)"', row_markup) == [
            "sync-add-product", "sync-add-site", "sync-add-change", "sync-add-actions"]
    assert 'class="btn btn-danger btn-small" name="action" value="remove"' in text
    overview = client.get("/web-assets", query_string={"client": "Acme"}).text
    assert "Open changes" in overview
    assert "2 new, 2 updated, 1 missing" in overview
    assert "built-in method" not in overview

    pick = selection(text, newest)
    proposed = client.post("/web-assets/inventory/preview", data={
        **pick, "pick": pick["asset_id"], "action": "sync-add", "client": "Acme", "csrf": csrf(client),
    })
    assert proposed.status_code == 200 and "To add (1)" in proposed.text
    assert 'href="/web-assets/changes?client=Acme">Back</a>' in proposed.text
    saved = save_inventory(client, proposed)
    assert saved.status_code == 303
    assert urlsplit(saved.headers["Location"]).path == "/web-assets/changes"
    assert "Products added" in client.get(saved.headers["Location"]).text
    for action, item in [("ignore", ignored), ("keep-version", kept), ("update", changed),
                         ("keep-removal", missing)]:
        response = post(client, action, **selection(page(client), item))
        assert response.status_code == 303
        location = urlsplit(response.headers["Location"])
        assert location.path == "/web-assets/changes"
        assert parse_qs(location.query)["sync_result"] == [action]
    audit(users, '"mode":"web-sync-add"')
    audit(users, '"mode":"web-sync-update"')
    for action in ("ignore", "keep_version", "keep_removal"):
        audit(users, f"web_inventory_sync_{action}:")
    assert {asset.product: (asset.version, asset.purl) for asset in managed_rows(config)} == {
        "missing": ("1", ""), "changed": ("2", "pkg:npm/changed@2"),
        "kept": ("7", ""), "fresh": ("3", ""),
    }

    complete(config, 3, observations)
    text = page(client)
    assert "Kept in inventory." in card(text) and "Undo keep" in card(text)
    assert ">ignored</th>" not in card(text) and ">kept</th>" not in card(text)
    assert post(client, "reconsider", **selection(text, missing)).status_code == 303
    assert post(client, "remove", **selection(page(client), missing)).status_code == 303
    assert "missing" not in {asset.product for asset in managed_rows(config)}
    audit(users, "web_inventory_sync_reconsider:")
    audit(users, '"mode":"web-sync-remove"')
    assert not users.verify_audit()

    complete(config, 4, [newest, product("ignored", "5"), changed, product("kept", "9")])
    text = card(page(client))
    assert "New · 5" in text and "Version changed · 7 → 9" in text


def test_sync_add_keeps_the_proposal_page_on_back_and_save(blank):
    config, _, client = setup(blank)
    products = [product(f"sample-{index:03}", "1") for index in range(502)]
    complete(config, 1, products)
    second = page(client, sync_page=2)
    assert "Page 2 of 2 · 500 changes per page · 502 changes waiting" in second
    pick = selection(second, products[-1])
    proposed = client.post("/web-assets/inventory/preview", data={
        **pick, "pick": pick["asset_id"], "action": "sync-add", "client": "Acme",
        "csrf": csrf(client), "sync_page": "2",
    })
    assert proposed.status_code == 200
    assert 'href="/web-assets/changes?client=Acme&amp;sync_page=2">Back</a>' in proposed.text
    assert 'action="/web-assets/inventory/save?sync_page=2"' in proposed.text
    saved = save_inventory(client, proposed)
    assert saved.status_code == 303
    location = urlsplit(saved.headers["Location"])
    assert location.path == "/web-assets/changes"
    assert parse_qs(location.query) == {"client": ["Acme"], "added": ["1"], "sync_page": ["2"]}
    after = client.get(saved.headers["Location"]).text
    assert "Page 2 of 2 · 500 changes per page · 501 changes waiting" in after


def test_auto_applies_additions_and_versions_and_respects_grace_and_keep(blank, monkeypatch):
    config, users, client = setup(blank, "auto", auto_remove="on")
    clock = [NOW]
    monkeypatch.setattr(sync, "_now", lambda: clock[0])
    missing, kept = product("missing", "1"), product("kept", "1")
    write_auto_rows(config, [row("missing", "1"), row("kept", "1"), row("changed", "1", npm=True)])
    detected = [product("fresh", "3"), product("changed", "2", npm=True)]
    complete(config, 1, detected)
    first = card(page(client))
    assert "1 added · 1 updated · 0 removed." in first
    assert next(asset for asset in managed_rows(config) if asset.product == "changed").purl == "pkg:npm/changed@2"
    complete(config, 2, detected)
    text = page(client)
    assert card(text).count("Pending removal from") == 2
    assert post(client, "keep-removal", **selection(text, kept)).status_code == 303
    maintenance = clock_for(blank)
    clock[0] += timedelta(days=29)
    maintenance.tick()
    assert "Pending removal from" in card(page(client))
    assert {asset.product for asset in managed_rows(config)} >= {"missing", "kept"}
    clock[0] += timedelta(days=1)
    before = inventory_tree(config)
    assert "Pending removal from" in card(page(client))
    assert inventory_tree(config) == before
    maintenance.tick()
    text = page(client)
    assert "0 added · 0 updated · 1 removed." in card(text)
    assert "Kept in inventory." in card(text)
    assert {asset.product for asset in managed_rows(config)} == {"kept", "fresh", "changed"}
    audit(users, '"mode":"web-sync-auto"', actor="system (inventory sync)")
    assert post(client, "reconsider", **selection(text, kept)).status_code == 303
    page(client)
    assert {asset.product for asset in managed_rows(config)} == {"kept", "fresh", "changed"}
    maintenance.tick()
    assert {asset.product for asset in managed_rows(config)} == {"kept", "fresh", "changed"}
    assert post(client, "remove", **selection(page(client), kept)).status_code == 303
    assert {asset.product for asset in managed_rows(config)} == {"fresh", "changed"}
    assert not users.verify_audit()


def test_web_coverage_review_proposals_and_update_conflicts(blank):
    config, _, _ = setup(blank)
    item = product("sample", "2.1")
    existing = replace(row("sample", "2.1"), asset_id="existing")
    cpe = SAMPLE_CPE.replace(":o:", ":a:")
    for saved, detected in [(existing, dict(item, cpe=cpe)), (replace(existing, cpe=cpe), item),
                            (replace(existing, vendor="", ecosystem="npm"), product("sample", "2.1", npm=True))]:
        write_managed(config, [saved])
        run(config, 1, [detected])
        assert not sync.inspect(config, "Acme").proposals
    run(config, 2, [item])
    write_managed(config, [replace(existing, version="")])
    proposal = sync.inspect(config, "Acme").proposals[item["asset_id"]]
    assert proposal.kind == "add" and proposal.new == row("sample", "2.1")
    for saved in (row("sample", ""), replace(row("sample", ""), product="other"),
                  replace(row("sample", ""), cpe=SAMPLE_CPE), replace(row("sample", ""), system_id="other.example")):
        write_managed(config, [saved])
        current = sync.inspect(config, "Acme")
        if saved == row("sample", ""):
            assert current.proposals[item["asset_id"]].kind == "update"
        else:
            assert not current.proposals and not current.automatic_changes()


def test_web_coverage_snapshot_prediction_cannot_hide_a_review_add(snapshots_on):
    config, _, _ = setup(snapshots_on)
    item = product("sample", "2.1")
    run(config, 1, [item])
    _, output = web_assets.paths(config, "Acme")
    web_assets.replace_bytes(output, b"[]")
    proposal = sync.inspect(config, "Acme").proposals[item["asset_id"]]
    assert proposal.kind == "add" and proposal.new == row("sample", "2.1")


@pytest.mark.parametrize("versions", [[], ["1", "2"]])
def test_web_coverage_published_blank_replacement(snapshots_on, monkeypatch, versions):
    from cvebeacon_extensions.contract import write_snapshot

    config, _, client = setup(snapshots_on, "auto", auto_remove="on")
    clock = [NOW]
    monkeypatch.setattr(sync, "_now", lambda: clock[0])
    assert save(client, path="/about").status_code == 303
    item = dict(product("sample", "", site=PATH_SITE, npm=True), versions=versions, evidence_types=["script"])
    old = row("sample", "1")
    write_auto_rows(config, [old])
    _, output = web_assets.paths(config, "Acme")
    for number in (1, 2):
        complete(config, number, [item], sites={BASE_SITE: True, PATH_SITE: True})
    clock[0] += timedelta(days=30)
    candidate = replace(row("sample", "", site=PATH_SITE, manual=False), purl="pkg:npm/sample")
    for saved in (replace(candidate, system_id="elsewhere.example"),
                  replace(candidate, purl="pkg:npm/sample?repository_url=other"), candidate):
        write_snapshot(output, [asdict(saved)], source_id="test-web", collector="web-detect")
        current = sync.inspect(config, "Acme")
        assert current.coverage_deferred == (saved != candidate)
        assert not any(change.kind == "add" for change in current.proposals.values())


def test_version_update_keeps_an_exact_cpe_consistent(blank):
    config, _, client = setup(blank, "auto")
    cpe = "cpe:2.3:a:sample:sample:1:*:*:*:*:*:*:*"
    write_auto_rows(config, [replace(row("sample", "1"), cpe=cpe)])
    complete(config, 1, [dict(product("sample", "2"), cpe=cpe.replace(":1:", ":2:"))])
    page(client)
    (updated,) = managed_rows(config)
    assert updated.version == "2"
    assert updated.cpe == "cpe:2.3:a:sample:sample:2:*:*:*:*:*:*:*"


def test_partial_failed_duplicate_and_returned_runs_break_the_miss_streak(blank):
    config, _, client = setup(blank)
    write_managed(config, [row("missing", "1", site=PATH_SITE)])
    assert save(client, path="/about").status_code == 303
    partial = {BASE_SITE: True, PATH_SITE: False}
    full = {BASE_SITE: True, PATH_SITE: True}
    for number, flags in enumerate([full, partial, full, full, full, full,
                                    {BASE_SITE: False, PATH_SITE: False}, full], 1):
        items = [product("missing", "1", site=PATH_SITE)] if number == 5 else []
        complete(config, number, items, sites=flags, status="failed" if number == 7 else "success",
                 stopped=1 if number == 2 else 0)
        for _ in range(2):
            text = card(page(client))
            assert ("Not detected since" in text) == (number == 4)


def test_changes_warn_about_incomplete_evidence_without_proposals(blank):
    config, _, client = setup(blank)
    assert save(client, path="/about").status_code == 303
    complete(config, 1, sites={BASE_SITE: True, PATH_SITE: False})
    text = page(client)
    warning = "Detection was incomplete. Automatic updates and removals wait for a complete scan."
    assert warning in text
    assert "No inventory changes in the checked sites" in text
    assert text.index(warning) < text.index("No inventory changes in the checked sites")
    assert "Detection found no additions, version changes or missing products for this client." not in text
    assert "No changes are waiting for review" not in text


def test_changes_show_waiting_explanation_above_retained_flags(blank):
    config, _, client = setup(blank)
    write_managed(config, [row("missing", "1")])
    for number in (1, 2):
        complete(config, number)
        page(client)
    run(config, 3, started=False)
    text = page(client)
    assert "Not detected since" in text
    assert sync.WAITING in text
    assert text.index(sync.WAITING) < text.index('<span class="group-title">New products</span>')
    assert 'href="/web-assets/detection?client=Acme"' in text


def test_unfinished_result_keeps_a_flag_visible_but_cannot_remove(blank, monkeypatch):
    config, _, client = setup(blank, "auto", auto_remove="on")
    clock = [NOW]
    monkeypatch.setattr(sync, "_now", lambda: clock[0])
    old = row("missing", "1")
    write_auto_rows(config, [old])
    for number in (1, 2):
        complete(config, number)
        page(client)
    clock[0] += timedelta(days=31)
    run(config, 3, started=False)
    text = page(client)
    assert "Not detected since 2026-01-01" in card(text)
    assert managed_rows(config) == [old]
    missing = selection(text, product("missing", "1"))
    assert post(client, "remove", **missing).status_code == 409


def test_auto_zero_grace_publishes_on_detection_completion_and_restores(blank, monkeypatch):
    config, users, client = setup(blank, "auto")
    config = write_web_config(blank, config,
                              WebConfig(removal_grace_days=0, inventory_auto_remove=True))
    gone = row("gone", "1")
    other = row("other", "1", client="Other")
    unsuffixed = row("unsuffixed", "1", manual=False)
    unrelated = Asset("custom-m", "example", "unrelated", "1", client="Acme")
    wrong_client = replace(row("foreign", "1", client="Other"), client="Acme")
    write_auto_rows(config, [gone], personal=[unsuffixed, unrelated, wrong_client])
    write_managed(config, [other], "Other")
    complete(config, 1)

    class Child:
        def __init__(self, run_id):
            self.run_id = run_id

        def wait(self, *, timeout):
            run(config, 2, run_id=self.run_id)
            return 0

    lock = OperationLock(config, "web-detect")
    assert lock.acquire()
    try:
        with monkeypatch.context() as patch:
            patch.setattr(web_assets.subprocess, "Popen",
                          lambda args, *, env, **kwargs: Child(env["CVEBEACON_WEB_RUN_ID"]))
            assert web_assets.run_detection(config, "Acme") == 0
    finally:
        lock.release()
    assert managed_rows(config) == [unsuffixed, unrelated, wrong_client]
    assert managed_rows(config, "Other") == [other]
    audit(users, '"removed":1', actor="system (inventory sync)")

    path = config.inventory_directory / f"{client_key('Acme')}.json"
    (archive,) = versions(path)
    url = f"/watch/clients/{path.stem}?name=Acme"
    response = change(client, url, "restore", version=archive.name.split(".")[1])
    assert response.status_code == 303, response.text
    page(client)
    assert gone in managed_rows(config)


def test_requests_fail_closed_on_csrf_permission_stale_or_corrupt_state(blank):
    config, _, client = setup(blank)
    item = product("fresh", "2")
    complete(config, 1, [item])
    selected = selection(page(client), item)
    denied = client.post("/web-assets/inventory/sync", data={**selected, "client": "Acme", "action": "ignore"})
    assert denied.status_code == 400
    other = blank[2].test_client()
    login(other, "webonly")
    assert post(other, "ignore", **selected).status_code == 403
    assert post(other, "mode", mode="auto").status_code == 403
    complete(config, 2, [item])
    assert post(client, "ignore", **selected).status_code == 409
    assert post(client, "mode", mode="auto").status_code == 303
    saved = sync.state_path(config, "Acme")
    web_assets.replace_bytes(saved, b"{")
    assert "No sync changes were made." in page(client)
    assert not (config.inventory_directory / f"{client_key('Acme')}.json").exists()
    assert read_bytes(saved) == b"{"


def test_auto_leaves_unreadable_inventory_untouched(blank):
    config, _, client = setup(blank, "auto", auto_remove="on")
    write_managed(config, [row("missing", "1")])
    path = config.inventory_directory / f"{client_key('Acme')}.json"
    web_assets.replace_bytes(path, b"{")
    complete(config, 1, [product("fresh", "2")])
    assert "The saved inventory for this client could not be read." in page(client)
    assert read_bytes(path) == b"{"
    assert not versions(path)


@pytest.mark.parametrize("mode", ["off", "review", "auto"])
def test_missing_products_stay_scanned_by_default_and_manual_remove_works(blank, monkeypatch, mode):
    config, users, client = setup(blank, mode)
    clock = [NOW]
    monkeypatch.setattr(sync, "_now", lambda: clock[0])
    missing = row("missing", "1")
    returned = row("returned", "1")
    write_auto_rows(config, [missing, returned])

    def decisions():
        return overview(client) if mode == "off" else card(page(client))

    complete(config, 1)
    assert "Not detected since" not in decisions()
    complete(config, 2)
    assert decisions().count("Not detected since 2026-01-01") == 2
    clock[0] += timedelta(days=365)
    text = page(client)
    assert "Automatic removal is off." in text
    assert "until someone clicks <strong>Remove</strong>" in text
    assert 'name="action" value="remove">Remove</button>' in decisions()
    assert "Pending removal from" not in decisions()
    assert managed_rows(config) == [missing, returned]
    assert post(client, "remove",
                **selection_any(decisions(), product("missing", "1"))).status_code == 303
    audit(users, '"mode":"web-sync-remove"')
    complete(config, 3, [product("returned", "1")])
    assert "Not detected since" not in decisions()
    assert managed_rows(config) == [returned]


@pytest.mark.parametrize("mode", ["off", "review"])
def test_automatic_removal_requires_auto_mode(blank, mode):
    config, _, client = setup(blank, mode, auto_remove="on")
    config = write_web_config(blank, config, WebConfig(removal_grace_days=0, inventory_auto_remove=True))
    old = row("missing", "1")
    write_auto_rows(config, [old])
    complete(config, 1)
    complete(config, 2)
    assert managed_rows(config) == [old]
    assert "Not detected since" in (overview(client) if mode == "off" else card(page(client)))


def test_keep_on_second_proposal_page_survives_deadline(blank, monkeypatch):
    config, _, client = setup(blank, "auto", auto_remove="on")
    clock = [NOW]
    monkeypatch.setattr(sync, "_now", lambda: clock[0])
    rows = [row(f"sample-{index:03}", "1") for index in range(501)]
    write_auto_rows(config, rows)
    for number in (1, 2):
        complete(config, number)
        first = page(client)
    last = product("sample-500", "1")
    assert "sync_page=2" in card(first) and last["asset_id"] not in card(first)
    assert "Page 1 of 2 · 500 changes per page · 501 changes waiting" in card(first)
    second = page(client, sync_page=2)
    assert "Page 2 of 2 · 500 changes per page · 501 changes waiting" in card(second)
    assert ("Not detected</span><span class=\"group-meta\">501 changes · 1 on this page</span>"
            in card(second))
    response = post(client, "keep-removal", sync_page="2", **selection(second, last))
    assert response.status_code == 303
    location = urlsplit(response.headers["Location"])
    assert location.path == "/web-assets/changes"
    assert parse_qs(location.query)["sync_page"] == ["2"]
    assert parse_qs(location.query)["sync_result"] == ["keep-removal"]
    clock[0] += timedelta(days=30)
    page(client)
    assert managed_rows(config) == rows
    clock_for(blank).tick()
    assert managed_rows(config) == [rows[-1]]


@pytest.mark.parametrize("update,grace", [(False, 0), (False, 30), (True, 0)])
def test_auto_covers_detected_versions_after_selected_inventory_changes(blank, monkeypatch, update, grace):
    config, users, client = setup(blank, "auto", auto_remove="off" if update else "on")
    config = write_web_config(blank, config, WebConfig(removal_grace_days=grace))
    clock = [NOW]
    monkeypatch.setattr(sync, "_now", lambda: clock[0])
    assert save(client, path="/about").status_code == 303
    original = row("sample", "1")
    replacement = row("sample", "1", site=PATH_SITE)
    write_auto_rows(config, [original])
    detected = [product("sample", "1", site=PATH_SITE)]
    if update:
        detected.insert(0, product("sample", "2"))
    for number in range(1, 2 if update else 3):
        complete(config, number, detected if update or number == 2 else [],
                 sites={BASE_SITE: True, PATH_SITE: True})

    if grace:
        assert managed_rows(config) == [original]
        clock[0] += timedelta(days=grace)
        clock_for(blank).tick()
        page(client)
    expected = {replacement.asset_id: "1"}
    if update:
        expected[original.asset_id] = "2"
    assert {asset.asset_id: asset.version for asset in managed_rows(config)} == expected
    audit(users, '"added":1', actor="system (inventory sync)")
    journal_count = len(users.audit_entries())
    page(client)
    page(client)
    assert {asset.asset_id: asset.version for asset in managed_rows(config)} == expected
    assert len(users.audit_entries()) == journal_count


@pytest.mark.parametrize("status,headers,padding,body_complete", [
    (206, {}, b"<html>", True),
    (200, {"content-range": ("bytes 0-5/100",)}, b"<html>", True),
    (200, {"content-type": ("multipart/byteranges; boundary=range",)}, b"<html>", True),
    (200, {}, b"<html>", False),
    (200, {}, b'<meta name="generator" content="other">' * 4096, True),
])
def test_incomplete_producer_observations_do_not_count_as_misses(blank, status, headers, padding,
                                                               body_complete):
    from cvebeacon_extensions.web import _Response, detect_web

    config, _, _ = setup(blank, "auto", auto_remove="on")
    config = write_web_config(blank, config, WebConfig(removal_grace_days=0))
    allowlist, output = web_assets.paths(config, "Acme")
    document, _ = web_assets.read_allowlist(allowlist, "Acme")
    document["assets"][0].update(hostname="example.com", authorized_at="2026-01-01T00:00:00Z",
                                 expires_at="2027-01-01T00:00:00Z")
    web_assets.save_allowlist(allowlist, document)
    responses = {
        "/robots.txt": _Response(404, {}, b""),
        "/favicon.ico": _Response(404, {}, b""),
    }

    class Transport:
        def fetch(self, endpoint, address, **kwargs):
            return responses[endpoint.path]

    class Resolver:
        def resolve(self, hostname, port):
            return ("93.184.216.34",)

    def observe(number, body, code=200, fields=None, *, complete=True):
        responses["/"] = _Response(code, fields or {}, body, body_complete=complete)
        with detection(config, number) as run_id:
            detect_web(allowlist, output, client="Acme", source_id="test-web", run_id=run_id,
                       resolver=Resolver(), transport=Transport(),
                       host_interval=0, max_workers=1, now=lambda: NOW + timedelta(days=1))
        return json.loads(read_bytes(output.with_name(output.name + ".review.json")))

    generator = b'<meta name="generator" content="WordPress 6.2">'
    first = observe(1, generator)
    (item,) = [item for item in first["products"] if item["product"] == "wordpress"]
    assert all(site[-1] for site in first["run"]["inventory_sync"]["sites"].values())
    old = Asset(item["asset_id"] + "-m", item["vendor"], item["product"], "6.2",
                system_id="example.com", client="Acme")
    write_managed(config, [old])
    for number in (2, 3):
        detail = observe(number, padding + (generator if len(padding) > 6 else b""), status,
                         {"server": ("nginx/1.25.3",), **headers}, complete=body_complete)
        assert any(item["product"] == "nginx" for item in detail["products"])
        current = sync.inspect(config, "Acme")
        assert old in managed_rows(config)
        assert current.state["entries"][old.asset_id[:-2]]["misses"] == 0
        assert not any(site[-1] for site in detail["run"]["inventory_sync"]["sites"].values())


@pytest.mark.parametrize("inputs", [["sample", "sample"], SCOPED_IDENTITY])
def test_foreign_product_ids_cannot_drive_sync(blank, inputs):
    config, _, client = setup(blank)
    item = product("sample", "2", identity=inputs)
    foreign = web_asset_id("Other", *BASE_SITE, *inputs)
    imported = replace(row("sample", "1"), asset_id=foreign + "-m")
    write_managed(config, [imported])
    complete(config, 1, [item])
    before = card(page(client))
    assert "Inventory conflict" in before and imported.asset_id in before
    assert "New · 2" not in before and "Version changed ·" not in before
    run(config, 2, [{**item, "asset_id": foreign}])
    text = page(client)
    assert sync.RESULTS_WARNING in text
    assert "Version changed ·" not in text
    assert managed_rows(config) == [imported]


def test_review_only_product_keeps_its_identity_without_becoming_a_row(blank):
    config, _, client = setup(blank, "auto")
    review_only = product("cdn", "", identity=["cdn", ""])
    review_only.update(product="", name="CDN library", versions=[], inventory=False)
    complete(config, 1, [review_only, product("sample", "1")])
    text = page(client)
    products = client.get("/web-assets/products", query_string={"client": "Acme"}).text
    assert "CDN library" in products and sync.RESULTS_WARNING not in text
    assert managed_rows(config) == [row("sample", "1")]


def test_scoped_product_association_cannot_move_to_another_endpoint(blank):
    config, _, client = setup(blank, "auto", auto_remove="on")
    config = write_web_config(blank, config, WebConfig(removal_grace_days=0))
    assert save(client, path="/about").status_code == 303
    item = product("sample", "1", identity=SCOPED_IDENTITY)
    sites = {BASE_SITE: True, PATH_SITE: True}
    old = replace(row("sample", "1"), asset_id=item["asset_id"] + "-m", cpe=SAMPLE_CPE)
    write_managed(config, [old])
    complete(config, 1, [item], sites=sites)
    current = sync.inspect(config, "Acme")
    current.state["entries"][item["asset_id"]]["site"] = web_asset_id("Acme", *PATH_SITE)
    web_assets.replace_bytes(sync.state_path(config, "Acme"), sync._encoded(current.state))
    for number in (2, 3):
        complete(config, number, sites=sites)
        current = sync.inspect(config, "Acme")
        assert current.state["entries"][item["asset_id"]]["misses"] == 0
        assert old.asset_id in current.conflicts
        assert old in managed_rows(config)


@pytest.mark.parametrize("schema", [False, 1])
def test_previous_producer_schema_cannot_authorize_absence(blank, schema):
    config, _, client = setup(blank)
    old = row("missing", "1")
    write_managed(config, [old])
    for number in (1, 2):
        run(config, number, sync_schema=schema)
        assert "Not detected since" not in card(page(client))
    assert managed_rows(config) == [old]


def test_unrepresentable_flag_deadline_warns_without_changing_inventory(blank):
    config, _, client = setup(blank, "auto", auto_remove="on")
    old = row("missing", "1")
    write_managed(config, [old])
    complete(config, 1)
    current = sync.inspect(config, "Acme")
    current.state["entries"][old.asset_id[:-2]]["since"] = "9999-12-31T00:00:00Z"
    web_assets.replace_bytes(sync.state_path(config, "Acme"), sync._encoded(current.state))
    assert sync.STATE_WARNING in page(client)
    assert managed_rows(config) == [old]


@pytest.mark.parametrize("managed,write_fails", [(True, True), (True, False), (False, False)])
def test_detection_requires_start_marker_and_blocks_unchanged_review_on_timeout(blank, monkeypatch,
                                                                               managed, write_fails):
    config, _, client = setup(blank, "auto", auto_remove="on")
    clock = [NOW]
    monkeypatch.setattr(sync, "_now", lambda: clock[0])
    old = row("missing", "1")
    write_auto_rows(config, [old])
    for number in (1, 2):
        complete(config, number)
        page(client)
    started = []

    class Child:
        def wait(self, *, timeout):
            if timeout != web_assets.CHILD_STOP_GRACE:
                raise subprocess.TimeoutExpired("web detection", timeout)
            return -15

        def terminate(self):
            pass

    def launch(*args, **kwargs):
        started.append(True)
        return Child()

    def refuse(*args, **kwargs):
        raise OSError("test marker write failure")

    monkeypatch.setattr(web_assets.subprocess, "Popen", launch)
    lock = OperationLock(config, "web-detect")
    assert lock.acquire()
    try:
        if write_fails:
            with monkeypatch.context() as patch:
                patch.setattr(web_assets, "replace_bytes", refuse)
                with pytest.raises(ConfigurationError, match="could not finish"):
                    web_assets.run_detection(config, "Acme")
            assert not started
        else:
            with pytest.raises(ConfigurationError, match=re.escape(web_assets.RUN_TIMEOUT_REASON)):
                web_assets.run_detection(replace(config, managed_inventory=managed), "Acme")
            assert started == [True]
    finally:
        lock.release()
    if not write_fails:
        clock[0] += timedelta(days=30)
        assert "Not detected since" in card(page(client))
        assert managed_rows(config) == [old]


def test_idle_get_displays_flags_while_scan_holds_lock(blank):
    config, _, client = setup(blank, "off")
    old = row("missing", "1")
    write_managed(config, [old])
    for number in (1, 2):
        complete(config, number)
        page(client)
    lock = OperationLock(config, "web-detect")
    assert lock.acquire()
    try:
        text = overview(client)
        assert "Not detected since" in text
        assert "A scan or inventory change is in progress" not in text
    finally:
        lock.release()


def test_review_with_unsaved_proposals_is_readable_while_locked(blank):
    config, users, client = setup(blank)
    item = product("sample", "1")
    run(config, 1, [item])
    with locked(config):
        before = inventory_tree(config)
        assert "1 new, 0 updated, 0 missing" in overview(client)
        assert selection(page(client), item)["asset_id"] == item["asset_id"]
        assert inventory_tree(config) == before
    clock_for(blank).tick()
    assert inventory_tree(config) == before and not auto_events(users)


def test_legacy_allowlists_have_independent_state_and_migrate_to_the_embedded_owner(blank):
    config, _, client = setup(blank, "off")
    legacy_label = "Ａcme"
    assert client_key(legacy_label) == client_key("Acme")
    assert web_assets.client_key(legacy_label) != web_assets.client_key("Acme")
    allowlist, _ = web_assets.paths(config, "Acme")
    document, _ = web_assets.read_allowlist(allowlist, "Acme")
    legacy_allowlist, _ = web_assets.paths(config, legacy_label)
    web_assets.save_allowlist(legacy_allowlist, {**document, "client": legacy_label})
    run(config, 1, client=legacy_label)
    state = sync._empty_state("Acme")
    state["run"] = f"{1:032x}"
    old_path = config.inventory_directory / f"{client_key(legacy_label)}.web-sync"
    private_directory(old_path.parent, owner_only=True)
    web_assets.replace_bytes(old_path, sync._encoded(state))
    for number, label in [(1, "Acme"), (2, legacy_label), (2, "Acme"), (3, legacy_label)]:
        complete(config, number, client=label)
        response = client.get("/web-assets/changes", query_string={"client": label})
        assert response.status_code == 200 and sync.STATE_WARNING not in response.text
    assert sync.state_path(config, "Acme") != sync.state_path(config, legacy_label)
    assert not old_path.exists()
    stored = json.loads(read_bytes(sync.state_path(config, "Acme")))
    assert stored["client"] == web_assets.client_key("Acme")
    assert stored["run"] == f"{2:032x}"
    assert not sync.state_path(config, legacy_label).exists()


def test_upgrade_rollback_restores_keep_decisions(blank, monkeypatch, tmp_path_factory):
    config, _, client = setup(blank, "auto", auto_remove="on")
    clock = [NOW]
    monkeypatch.setattr(sync, "_now", lambda: clock[0])
    old = row("missing", "1")
    write_auto_rows(config, [old])
    for number in (1, 2):
        complete(config, number)
        page(client)
    item = product("missing", "1")
    assert post(client, "keep-removal", **selection(page(client), item)).status_code == 303
    clock[0] += timedelta(days=31)
    data = config.config_path.parent
    snapshot = tmp_path_factory.mktemp("sync-upgrade-snapshot")
    update_state.backup(config, data, snapshot)
    assert post(client, "reconsider", **selection(page(client), item)).status_code == 303
    page(client)
    clock_for(blank).tick()
    assert managed_rows(config) == [old]
    assert post(client, "remove", **selection(page(client), item)).status_code == 303
    assert not (config.inventory_directory / f"{client_key('Acme')}.json").exists()
    update_state.restore(config, data, snapshot)
    update_state.verify_restore(config, data, snapshot)
    assert managed_rows(config) == [old]
    for number in (3, 4):
        complete(config, number)
        assert "Kept in inventory." in card(page(client))
        assert managed_rows(config) == [old]


def test_older_upgrade_manifest_preserves_live_sync_state(blank, tmp_path_factory):
    config, _, client = setup(blank)
    write_managed(config, [row("missing", "1")])
    data = config.config_path.parent
    snapshot = tmp_path_factory.mktemp("old-upgrade-snapshot")
    update_state.backup(config, data, snapshot)
    manifest_path = snapshot / "manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert manifest.pop("managed_web_sync") is True
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8", newline="\n")
    for number in (1, 2):
        complete(config, number)
        page(client)
    item = product("missing", "1")
    assert post(client, "keep-removal", **selection(page(client), item)).status_code == 303
    saved = sync.state_path(config, "Acme")
    decision = read_bytes(saved)
    update_state.restore(config, data, snapshot)
    update_state.verify_restore(config, data, snapshot)
    assert read_bytes(saved) == decision


@pytest.mark.parametrize("limit", [
    "inline-imports", "chunk-map", "nested-budget", "external-resource", "cached-error",
    *[pytest.param(kind, marks=pytest.mark.skipif(os.name == "nt", reason="fingerprints are POSIX-only"))
      for kind in ("meta", "dom", "text")],
])
def test_omitted_producer_evidence_cannot_count_as_absence(blank, monkeypatch, limit):
    from cvebeacon_extensions import web, webfingerprints

    config, _, client = setup(blank, "auto", auto_remove="on")
    config = write_web_config(blank, config, WebConfig(removal_grace_days=0))
    cached = limit == "cached-error"
    if cached:
        assert save(client, path="/about").status_code == 303
    allowlist, output = web_assets.paths(config, "Acme")
    document, _ = web_assets.read_allowlist(allowlist, "Acme")
    for entry in document["assets"]:
        entry.update(hostname="example.com", allow_private_address=True, authorized_at="2026-01-01T00:00:00Z",
                     expires_at="2027-01-01T00:00:00Z")
    web_assets.save_allowlist(allowlist, document)

    fingerprints = None
    external = limit in {"meta", "dom", "text"}
    if external:
        fingerprints = web_assets.fingerprint_directory(config)
        directory = fingerprints / "technologies"
        directory.mkdir(parents=True)
        (fingerprints / "categories.json").write_text(
            '{"2": {"name": "JavaScript libraries"}}', encoding="utf-8", newline="\n")
        pattern = {
            "meta": {"meta": {"application-name": r"Demo ([0-9.]+)\;version:\1"}},
            "dom": {"dom": {"#example": {"text": r"Demo ([0-9.]+)\;version:\1"}}},
            "text": {"text": [r"Demo ([0-9.]+)\;version:\1"]},
        }
        rules = {"Demo": {"cats": [2], **pattern[limit]}}
        (directory / "d.json").write_text(json.dumps(rules), encoding="utf-8", newline="\n")

    style_import = b'@import "/framework.css";'
    empty_import = b'@import "/empty.css";'
    empty_imports = empty_import * web.RESOURCE_MAX_REFERENCES
    root = b'<style>' + style_import + b'</style>'
    if limit == "meta":
        root = b'<meta name="application-name" content="Demo 2.4.0">'
    elif limit == "dom":
        monkeypatch.setattr(webfingerprints, "MAX_DOM_NODES", 64)
        root = b'<span id="example">Demo 2.4.0</span>'
    elif limit == "text":
        monkeypatch.setattr(webfingerprints, "MAX_TEXT_LENGTH", 64)
        root = b'<span>Demo 2.4.0</span>'
    elif limit == "cached-error":
        root = b'<link rel="stylesheet" href="/framework.css">'
    elif limit == "chunk-map":
        root = b'<script type="module" src="/loader.js"></script>'
    elif limit == "nested-budget":
        root = b'<link rel="stylesheet" href="/nested.css">'

    loader = b'__vite__mapDeps=["/framework.css"];'
    prefix = b""
    if limit == "inline-imports":
        prefix = b'<style>' + empty_imports + style_import + b'</style>'
    elif limit == "nested-budget":
        prefix = root + b'<style>' + empty_import * (web.RESOURCE_MAX_REFERENCES - 1) + b'</style>'
    elif limit == "external-resource":
        prefix = b'<link rel="stylesheet" href="https://example.invalid/framework.css">'
    elif limit == "meta":
        prefix = b'<meta name="other" content="unrelated">' * webfingerprints.MAX_META_TAGS
    elif limit == "dom":
        prefix = b'<div></div>' * webfingerprints.MAX_DOM_NODES
    elif limit == "text":
        prefix = b'x' * webfingerprints.MAX_TEXT_LENGTH
    actual_page = root
    fail_resource = False
    detect_builtin = web._detect_builtin

    def builtin(page, **kwargs):
        if fail_resource and any(resource.url.endswith("/framework.css") for resource in page.resources):
            raise ValueError("test resource analysis failure")
        return detect_builtin(page, **kwargs)

    class Transport:
        def fetch(self, endpoint, address, **kwargs):
            if endpoint.path in {"/", "/about"}:
                return web._Response(200, {"server": ("nginx/1.25.3",),
                                           "referrer-policy": ("no-referrer",)}, actual_page)
            if endpoint.path == "/loader.js":
                return web._Response(200, {"content-type": ("application/javascript",)}, loader)
            styles = {"/framework.css": b"/*! Bootstrap v5.3.3 | https://getbootstrap.com/ */",
                      "/nested.css": style_import, "/empty.css": b""}
            if endpoint.path in styles:
                return web._Response(200, {"content-type": ("text/css",)}, styles[endpoint.path])
            return web._Response(404, {}, b"")

    class Resolver:
        def resolve(self, hostname, port):
            return ("203.0.113.10",)

    def observe(number):
        with detection(config, number) as run_id:
            web.detect_web(allowlist, output, client="Acme", source_id="test-web", run_id=run_id,
                           resolver=Resolver(), transport=Transport(), fingerprints=fingerprints,
                           host_interval=0, max_workers=1, now=lambda: NOW + timedelta(days=1))
        detail = json.loads(read_bytes(output.with_name(output.name + ".review.json")))
        return detail["run"]["inventory_sync"]["sites"], detail["products"]

    monkeypatch.setattr(web, "_detect_builtin", builtin)
    sites, products = observe(1)
    assert all(site[-1] for site in sites.values())
    name = "Demo" if external else "bootstrap"
    detected = [item for item in products if item.get("name") == name or item["product"] == name]
    assert len(detected) == (2 if cached else 1)
    old = [sync.actions.build_row(item, "Acme", item["versions"][0]) for item in detected]
    write_managed(config, old)
    if prefix:
        actual_page = prefix + (root if external else b"")
    if limit == "chunk-map":
        loader = b'__vite__mapDeps=[' + b'"/empty.css",' * web.RESOURCE_MAX_REFERENCES + b'"/framework.css"];'
    fail_resource = cached
    for number in (2, 3):
        sites, products = observe(number)
        assert any(item["product"] == "nginx" for item in products)
        assert not {item["asset_id"] for item in detected} & {item["asset_id"] for item in products}
        current = sync.inspect(config, "Acme")
        assert all(asset in managed_rows(config) for asset in old)
        assert all(current.state["entries"][asset.asset_id[:-2]]["misses"] == 0 for asset in old)
        assert not any(site[-1] for site in sites.values())


@pytest.mark.parametrize("snapshot", ["missing", "invalid", "wrong-version", "valid"])
@pytest.mark.parametrize("detected_version", ["1", "2"])
def test_due_removal_rechecks_projected_snapshot_coverage(snapshots_on, monkeypatch, snapshot,
                                                          detected_version):
    from cvebeacon_extensions.contract import write_snapshot

    config, users, client = setup(snapshots_on, "auto", auto_remove="on")
    clock = [NOW]
    monkeypatch.setattr(sync, "_now", lambda: clock[0])
    assert save(client, path="/about").status_code == 303
    old = row("sample", "1")
    other = product("sample", detected_version, site=PATH_SITE)
    write_auto_rows(config, [old])
    _, output = web_assets.paths(config, "Acme")

    def publish(version):
        write_snapshot(output, [{"asset_id": other["asset_id"], "vendor": "sample", "product": "sample",
                                 "version": version, "system_id": HOST, "client": "Acme"}],
                       source_id="test-web", collector="web-detect", observed_at=NOW.isoformat())

    publish(detected_version)
    for number in (1, 2):
        complete(config, number, [other], sites={BASE_SITE: True, PATH_SITE: True})
        page(client)
    assert managed_rows(config) == [old]
    if snapshot == "missing":
        output.unlink()
    elif snapshot == "invalid":
        web_assets.replace_bytes(output, b"{}")
    elif snapshot == "wrong-version":
        publish("9")
    clock[0] += timedelta(days=30)
    count = len(users.audit_entries())
    maintenance = clock_for(snapshots_on)
    for _ in range(2):
        maintenance.tick()
        text = page(client)
        assert (sync.COVERAGE_WARNING in text) == (snapshot != "valid")
        if snapshot == "valid":
            assert not (config.inventory_directory / f"{client_key('Acme')}.json").exists()
            assert len(users.audit_entries()) == count + 1
        else:
            assert managed_rows(config) == [old]
            assert len(users.audit_entries()) == count


@pytest.mark.parametrize("saved", ["Acme", "ACME"])
@pytest.mark.parametrize("label", ["Acme", "Ａcme"])
def test_snapshot_coverage_requires_the_original_web_client(snapshots_on, monkeypatch, saved, label):
    from cvebeacon_extensions.contract import write_snapshot

    config, users, client = setup(snapshots_on, "auto", auto_remove="on")
    now = NOW
    monkeypatch.setattr(sync, "_now", lambda: now)
    assert save(client, path="/about").status_code == 303
    other = "Acme" if label == "Ａcme" else "Ａcme"
    original, _ = web_assets.paths(config, "Acme")
    allowlist, output = web_assets.paths(config, label)
    document, _ = web_assets.read_allowlist(original, "Acme")
    web_assets.save_allowlist(allowlist, {**document, "client": label})
    web_assets.replace_bytes(sync.mode_path(allowlist), read_bytes(sync.mode_path(original)))
    old = replace(row("sample", "1", client=label), client=saved)
    write_auto_rows(config, [old], client=label)
    profile = {"name": saved, "notes": "", "contact": ""}
    web_assets.replace_bytes(config.inventory_directory / f"{client_key(label)}.client", json.dumps(profile).encode())
    item = product("sample", "1", site=PATH_SITE, client=label)
    for number in (1, 2):
        complete(config, number, [item], client=label, sites={BASE_SITE: True, PATH_SITE: True})
    now += timedelta(days=30)

    def publish(source, owner, identity):
        write_snapshot(output, [dict(asset_id=identity, vendor="sample", product="sample",
                                     version="1", system_id=HOST, client=owner)],
                       source_id="web-" + web_assets.client_key(source), collector="web-detect")
        with locked(config):
            sync.reconcile_locked(config, label)

    for source, owner, identity in [
        (other, "Acme", item["asset_id"]),
        (label, "Other", item["asset_id"]),
        (label, label, product("sample", "1", site=PATH_SITE, client=other)["asset_id"]),
    ]:
        publish(source, owner, identity)
        assert managed_rows(config) == [old] and not auto_events(users)
    publish(label, label, item["asset_id"])
    assert json.loads(read_bytes(output))[0]["client"] == "Acme"
    if label == "Acme":
        assert not (config.inventory_directory / f"{client_key(label)}.json").exists()
        assert len(auto_events(users)) == 1
    else:
        assert managed_rows(config) == [old] and not auto_events(users)
        assert "owner does not match" in client.get("/web-assets/changes", query_string={"client": label}).text


def test_conflicting_scoped_product_identity_cannot_update_same_site_row(blank):
    config, _, client = setup(blank)
    item = product("sample", "1", identity=SCOPED_IDENTITY)
    old = replace(row("sample", "1"), asset_id=item["asset_id"] + "-m", cpe=SAMPLE_CPE)
    write_managed(config, [old])
    complete(config, 1, [item])
    assert sync.RESULTS_WARNING not in page(client)
    run(config, 2, [dict(item, vendor="wrong", product="wrong", versions=["9"],
                         cpe=SAMPLE_CPE.replace(":sample:sample:", ":wrong:wrong:"))])
    text = page(client)
    assert sync.RESULTS_WARNING in text
    assert "Version changed ·" not in text
    assert managed_rows(config) == [old]


@pytest.mark.parametrize("source", ["managed", "snapshot"])
@pytest.mark.parametrize("conflict", ["cpe-part", "cpe-qualifier", "unstructured", "npm-package"])
def test_due_removal_requires_matching_product_identity(snapshots_on, monkeypatch, source, conflict):
    from cvebeacon_extensions.contract import write_snapshot

    config, users, client = setup(snapshots_on, "auto", auto_remove="on")
    clock = [NOW]
    monkeypatch.setattr(sync, "_now", lambda: clock[0])
    # Each tick must finish the directory pass before the replacement changes.
    monkeypatch.setattr("cvebeacon.web_sync_maintenance.monotonic", lambda: 0)
    assert save(client, path="/about").status_code == 303
    original = product("sample", "1", identity=SCOPED_IDENTITY)
    old = replace(row("sample", "1"), asset_id=original["asset_id"] + "-m", cpe=SAMPLE_CPE)
    if conflict == "npm-package":
        detected = product("sample", "1", site=PATH_SITE, npm=True)
        detected["package"] = "@scope/sample"
        matching = replace(row("@scope/sample", "1", npm=True),
                           asset_id=detected["asset_id"], vendor="sample")
        replacement = replace(matching, product="sample", purl="pkg:npm/sample@1")
    else:
        detected = product("sample", "1", site=PATH_SITE, identity=SCOPED_IDENTITY)
        matching = replace(old, asset_id=detected["asset_id"],
                           cpe=SAMPLE_CPE.replace(":sample:sample:*:", ":sample:sample:1:"))
        replacement = replace(matching, cpe={
            "cpe-part": SAMPLE_CPE.replace(":o:", ":a:"),
            "cpe-qualifier": SAMPLE_CPE.replace(":o:sample:sample:*:*:", ":o:sample:sample:*:sp1:"),
            "unstructured": "",
        }[conflict])
    write_auto_rows(config, [old], identity=SCOPED_IDENTITY)
    sites = {BASE_SITE: True, PATH_SITE: True}
    complete(config, 1, [original], sites=sites)
    page(client)
    for number in (2, 3):
        complete(config, number, [detected], sites=sites)
        text = page(client)
        assert ("Not detected since" in card(text)) == (number == 3)

    _, output = web_assets.paths(config, "Acme")

    def publish(candidate):
        if source == "managed":
            write_managed(config, [old, replace(candidate, asset_id="other")])
        else:
            write_snapshot(output, [asdict(candidate)], source_id="test-web",
                           collector="web-detect", observed_at=NOW.isoformat())

    publish(replacement)
    before = managed_rows(config)
    count = len(users.audit_entries())
    clock[0] += timedelta(days=30)
    maintenance = clock_for(snapshots_on)
    maintenance.tick()
    assert sync.COVERAGE_WARNING in page(client)
    assert managed_rows(config) == before
    assert len(users.audit_entries()) == count

    publish(matching)
    maintenance.tick()
    if source == "managed":
        # The manual edit invalidates the old publication. Reconfirm the coverage.
        assert len(users.audit_entries()) == count
        complete(config, 4, [detected], sites=sites)
    assert sync.COVERAGE_WARNING not in page(client)
    assert len(users.audit_entries()) == count + 1
    if source == "managed":
        assert [asset.asset_id for asset in managed_rows(config)] == ["other"]
    else:
        assert not (config.inventory_directory / f"{client_key('Acme')}.json").exists()


def test_review_cannot_substitute_another_path_at_the_same_origin(blank):
    config, _, client = setup(blank, "auto", auto_remove="on")
    config = write_web_config(blank, config, WebConfig(removal_grace_days=0))
    old = row("sample", "1", site=PATH_SITE)
    write_managed(config, [old])
    allowlist, _ = web_assets.paths(config, "Acme")
    document, _ = web_assets.read_allowlist(allowlist, "Acme")
    entry = document["assets"][0]
    entry.pop("hostname")
    entry["url"] = "HTTPS://EXAMPLE.INVALID./"
    web_assets.save_allowlist(allowlist, document)
    complete(config, 1)
    assert sync.RESULTS_WARNING not in page(client)
    for number in (2, 3):
        run(config, number, sites={PATH_SITE: True})
        assert sync.RESULTS_WARNING in page(client)
        with pytest.raises(ConfigurationError, match=re.escape(sync.RESULTS_WARNING)):
            sync.inspect(config, "Acme")
    assert managed_rows(config) == [old]


@pytest.mark.parametrize("unconfirmed_review", ["unchanged", "legacy", "different-id"])
def test_invalid_old_review_can_be_replaced_but_timeout_still_blocks_evidence(blank, monkeypatch,
                                                                             unconfirmed_review):
    config, _, client = setup(blank, "auto")
    _, output = web_assets.paths(config, "Acme")
    complete(config, 1)
    page(client)
    web_assets.replace_bytes(output.with_name(output.name + ".review.json"), b'{"run":')
    item = product("sample", "1")
    launches = []

    class Child:
        def __init__(self, run_id, num):
            self.run_id = run_id
            self.num = num

        def wait(self, *, timeout):
            if timeout == web_assets.CHILD_STOP_GRACE:
                return -15
            if self.num != 3:
                run(config, self.num, [item], run_id=self.run_id)
            elif unconfirmed_review != "unchanged":
                # An older companion can succeed and publish a review without echoing this ID.
                run(config, self.num, [item], started=unconfirmed_review != "legacy")
            if self.num == 2:
                raise subprocess.TimeoutExpired("web detection", timeout)
            return 0

        def terminate(self):
            pass

    def launch(command, *, env, **kwargs):
        launches.append(env["CVEBEACON_WEB_RUN_ID"])
        return Child(launches[-1], len(launches) + 1)

    monkeypatch.setattr(web_assets.subprocess, "Popen", launch)
    lock = OperationLock(config, "web-detect")
    assert lock.acquire()
    try:
        with pytest.raises(ConfigurationError, match=re.escape(web_assets.RUN_TIMEOUT_REASON)):
            web_assets.run_detection(config, "Acme")
    finally:
        lock.release()
    assert sync.WAITING in page(client)
    assert not (config.inventory_directory / f"{client_key('Acme')}.json").exists()
    for _ in range(2):
        assert lock.acquire()
        try:
            assert web_assets.run_detection(config, "Acme") == 0
        finally:
            lock.release()
        if len(launches) == 2:
            assert sync.WAITING in page(client)
            assert not (config.inventory_directory / f"{client_key('Acme')}.json").exists()
    assert len(launches) == 3
    assert managed_rows(config) == [row("sample", "1")]


def inventory_tree(config):
    root = config.database_path.parent
    return {path.relative_to(root): (path.stat().st_mtime_ns, path.read_bytes() if path.is_file() else None)
            for name in ("web-assets", "web-inventory", "inventories")
            for path in (root / name, *(root / name).rglob("*")) if path.exists()}


def test_web_reads_leave_storage_untouched(blank):
    config, users, app, client = blank
    proof = users.authenticate("admin", PASSWORD)
    users.save_role("no-view", set(), authorization=proof)
    users.edit_user("webonly", role="no-view", disabled=False, authorization=proof)
    other = app.test_client()
    login(other, "webonly")
    directory = config.inventory_directory
    directory.mkdir(mode=0o700, exist_ok=True)
    web_assets.replace_bytes(directory / inventory_journal.PARTS["current"], b"orphan")
    before = inventory_tree(config)
    for method in ("GET", "HEAD", "OPTIONS"):
        for suffix in ("", "/sites", "/products", "/detection", "/changes", "/overview"):
            for query in ("", "?client=Acme"):
                response = client.open("/web-assets" + suffix + query, method=method)
                assert response.status_code in {200, 302}
                assert inventory_tree(config) == before
    assert client.get("/web-assets?client=Acme&sync_page=2").status_code == 200
    assert client.get("/web-assets?client=Acme&view=tech").status_code == 302
    assert client.get("/web-assets?client=A&client=B").status_code == 400
    assert client.get("/web-assets/unknown").status_code == 404
    assert app.test_client().get("/web-assets").status_code == 303
    assert other.get("/web-assets/changes?client=Acme").status_code == 403
    assert inventory_tree(config) == before


@pytest.mark.parametrize("when", ["before", "during", "changed", "in-place"])
def test_web_reads_reject_pending_or_inconsistent_inventory(blank, monkeypatch, when):
    from cvebeacon import dashboard_web

    config, _, client = setup(blank)
    if when == "in-place":
        write_managed(config, [row("other", "1")])
    complete(config, 1, [product("sample", "1")])
    marker = config.inventory_directory / inventory_journal.MARKER
    if when == "before":
        web_assets.replace_bytes(marker, b"{}")
    else:
        original = dashboard_web._read_managed

        def read(*args, **kwargs):
            result = original(*args, **kwargs)
            if when == "during":
                web_assets.replace_bytes(marker, b"{}")
            elif when == "in-place":
                path = config.inventory_directory / f"{client_key('Acme')}.json"
                path.write_bytes(read_bytes(path) + b"\n")
            else:
                write_managed(config, [row("sample", "1")])
            return result

        monkeypatch.setattr(dashboard_web, "_read_managed", read)
    response = client.get("/web-assets/changes?client=Acme")
    assert response.status_code == 503 and "not available" in response.text
    assert "No inventory changes" not in response.text and "New ·" not in response.text
    if when in {"before", "during"}:
        for suffix in ("", "/sites", "/detection", "/products", "/changes"):
            assert client.head("/web-assets" + suffix + "?client=Acme").status_code == 503
        assert read_bytes(marker) == b"{}"


@pytest.mark.parametrize("target", ["state", "marks"])
def test_web_reads_check_canonical_inputs_once(blank, monkeypatch, target):
    from cvebeacon import dashboard_web, web_reported

    config, _, client = setup(blank)
    write_managed(config, [row("old", "1")])
    complete(config, 1, [product("sample", "1")])
    path = sync.state_path(config, "Acme")
    if target == "marks":
        path = web_reported.marks_path(web_assets.read_paths(config, "Acme")[1])
        web_assets.replace_bytes(path, b'{"client":"Acme","marks":{}}')
    read = dashboard_web._read_managed
    canonical = dashboard_web._canonical_client
    calls = []

    def resolve(*args, **kwargs):
        calls.append(canonical(*args, **kwargs))
        return calls[-1]

    def change(*args, **kwargs):
        result = read(*args, **kwargs)
        path.write_bytes(read_bytes(path) + b"\n")
        return result

    monkeypatch.setattr(dashboard_web, "_canonical_client", resolve)
    monkeypatch.setattr(dashboard_web, "_read_managed", change)
    route = "products" if target == "marks" else "changes"
    response = client.get("/web-assets/" + route, query_string={"client": "Ａcme"})
    assert response.status_code == 503 and "not available" in response.text
    assert calls == ["Acme"]


def test_restore_preserves_state_too_large_to_encode(blank, monkeypatch):
    config, users, client = setup(blank, "auto")
    write_managed(config, [row("missing", "1")])
    path = sync.state_path(config, "Acme")
    state = dict(sync._empty_state("Acme"), binding="a" * 64)
    item = product("missing", "1")
    state["entries"][item["asset_id"]] = sync._empty_entry(item["site_id"], ["é" * 100, "sample"])
    data = json.dumps(state, ensure_ascii=False).encode("utf-8")
    web_assets.replace_bytes(path, data)
    monkeypatch.setattr(sync, "MAX_BYTES", len(data))
    with pytest.raises(ConfigurationError, match="storage limit"):
        sync.inspect(config, "Acme")
    archive = client_archive.delete_client(config, client_key("Acme"), "Acme", users=users, actor="admin")
    client_archive.restore_client(config, archive, users=users, actor="admin")
    assert path.read_bytes() == data
    # Turning automatic changes off must stay possible.
    assert post(client, "mode", mode="off").status_code == 303
    assert sync.mode(config, web_assets.paths(config, "Acme")[0]).mode == "off"
    assert path.read_bytes() == data


@pytest.mark.parametrize("damage", [
    "entries", "oversized", "contradictory", "wrong-client", "malformed",
    pytest.param("permissions", marks=pytest.mark.skipif(os.name != "posix", reason="POSIX mode bits")),
])
def test_restore_preserves_rejected_sync_state(blank, damage):
    config, users, _ = setup(blank, "auto")
    write_managed(config, [row("missing", "1")])
    path = sync.state_path(config, "Acme")
    state = dict(sync._empty_state("Acme"), confirmed="1" * 32, binding="a" * 64)
    if damage == "entries":
        state["entries"] = {str(i): 0 for i in range(sync.MAX_CONTRACT_ROWS + 1)}
    elif damage == "contradictory":
        state["confirmed_at"] = NOW.isoformat()
    elif damage == "wrong-client":
        state["client"] = web_assets.client_key("Other")
    elif damage == "malformed":
        state["entries"] = {"invalid": {}}
    data = json.dumps(state).encode("ascii")
    if damage == "oversized":
        data = data.ljust(sync.MAX_BYTES + 1)
    web_assets.replace_bytes(path, data)
    if damage == "permissions":
        path.chmod(0o644)
    with pytest.raises(ConfigurationError):
        sync._read_state(path, "Acme")
    archive = client_archive.delete_client(config, client_key("Acme"), "Acme", users=users, actor="admin")
    client_archive.restore_client(config, archive, users=users, actor="admin")
    assert path.read_bytes() == data
    assert not client_archive.unfinished_archives(config.inventory_directory)
    with pytest.raises(ConfigurationError):
        sync._read_state(path, "Acme")


@pytest.mark.parametrize("interrupt", [None, "write", "sync", "read-cli", "read-dashboard"])
def test_restore_revokes_due_removals_before_finishing(blank, monkeypatch, interrupt):
    from cvebeacon import cli
    from test_client_archive import RESTORE, restore_form

    config, users, browser = setup(blank, "auto", auto_remove="on")
    now = NOW
    monkeypatch.setattr(sync, "_now", lambda: now)
    old = row("missing", "1")
    write_auto_rows(config, [old])
    complete(config, 1)
    complete(config, 2)
    path = sync.state_path(config, "Acme")
    saved = json.loads(read_bytes(path))
    assert saved["binding"]
    other = sync.state_path(config, "Ａcme")
    web_assets.replace_bytes(other, sync._encoded({**saved, "client": web_assets.client_key("Ａcme")}))
    archive = client_archive.delete_client(config, client_key("Acme"), "Acme", users=users, actor="admin")
    command = ["--config", str(config.config_path), "inventory", "restore-client", archive]
    now += timedelta(days=31)
    if interrupt:
        replace_bytes = web_assets.replace_bytes

        def fail_clear(target, data):
            if target == path:
                raise OSError("state write interrupted")
            replace_bytes(target, data)

        sync_directory = web_assets.sync_directory

        def fail_sync(directory):
            if directory == path.parent and not any(json.loads(read_bytes(p))["binding"] for p in (path, other)):
                raise OSError("state sync interrupted")
            sync_directory(directory)

        with monkeypatch.context() as patch:
            if interrupt.startswith("read"):
                def fail_once(target):
                    if target == path:
                        patch.setattr(sync, "read_bytes", read_bytes)
                        raise OSError("state read interrupted")
                    return read_bytes(target)

                patch.setattr(sync, "read_bytes", fail_once)
                if interrupt == "read-dashboard":
                    assert browser.post(RESTORE, data=restore_form(browser, archive, "Acme")).status_code == 503
                else:
                    assert cli.main(command) == 2
                assert json.loads(read_bytes(path))["binding"]
                assert not any(a.action.startswith("client_restored:") for a in users.audit_entries())
            elif interrupt == "write":
                patch.setattr(web_assets, "replace_bytes", fail_clear)
            else:
                patch.setattr(web_assets, "sync_directory", fail_sync)
            if not interrupt.startswith("read"):
                with pytest.raises(OSError):
                    client_archive.restore_client(config, archive, users=users, actor="admin")
        assert client_archive.unfinished_archives(config.inventory_directory) == (archive,)
        with pytest.raises(ConfigurationError, match="unfinished"):
            reconcile(config)
        assert managed_rows(config) == [old]
        if interrupt == "sync":
            with monkeypatch.context() as patch:
                patch.setattr(client_archive, "sync_directory", fail_sync)
                with pytest.raises(OSError, match="state sync interrupted"):
                    client_archive.restore_client(config, archive, users=users, actor="admin")
            assert client_archive.unfinished_archives(config.inventory_directory) == (archive,)
    assert cli.main(command) == 0
    reconcile(config)
    assert managed_rows(config) == [old] and not auto_events(users)
    saved["entries"][old.asset_id[:-2]]["digest"] = ""
    assert json.loads(read_bytes(path)) == {**saved, "binding": ""}
    restored_other = json.loads(read_bytes(other))
    assert not restored_other["binding"] and not restored_other["entries"][old.asset_id[:-2]]["digest"]
    complete(config, 3, sites={BASE_SITE: False}, status="partial")
    reconcile(config)
    assert managed_rows(config) == [old] and not auto_events(users)
    complete(config, 4)
    assert managed_rows(config) == [old]
    complete(config, 5)
    assert managed_rows(config) == [old] and not auto_events(users)
    assert sync.inspect(config, "Acme").proposals[old.asset_id[:-2]].manual


def test_web_reads_and_clock_leave_retained_review_after_archive_alone(blank):
    config, users, client = setup(blank, "auto")
    complete(config, 1, [product("sample", "1")])
    client_archive.delete_client(config, client_key("Acme"), "Acme", users=users, actor="admin")
    assert not sync.state_path(config, "Acme").exists()
    before = inventory_tree(config)
    for suffix in ("", "/changes", "/products", "/detection", "/sites"):
        for method in ("GET", "HEAD"):
            assert client.open("/web-assets" + suffix + "?client=Acme", method=method).status_code == 200
            assert inventory_tree(config) == before
    clock_for(blank).tick()
    assert inventory_tree(config) == before and len(auto_events(users)) == 1


def clock_for(env):
    from cvebeacon.web_sync_maintenance import Maintenance

    return Maintenance(env[2].extensions["dashboard_jobs"])


@pytest.mark.parametrize("mode", ["off", "review"])
def test_disabling_auto_leaves_corrupt_sync_state_intact(blank, mode):
    config, users, client = setup(blank, "auto")
    complete(config, 1)
    path = sync.state_path(config, "Acme")
    web_assets.replace_bytes(path, b"{corrupt")
    assert post(client, "mode", mode=mode).status_code == 303
    assert sync.mode(config, web_assets.read_paths(config, "Acme")[0]).mode == mode
    assert sync.STATE_WARNING in page(client)
    assert post(client, "mode", mode="auto").status_code == 409
    assert read_bytes(path) == b"{corrupt"
    audit(users, f'"mode": "{mode}"')
    assert not users.verify_audit()


@pytest.mark.parametrize("mode", ["off", "review"])
def test_global_mode_round_trip_requires_fresh_confirmation(blank, monkeypatch, mode):
    config, users, _ = setup(blank, "default")
    manager = blank[2].extensions["dashboard_jobs"]
    path = config.config_path
    original = path.read_text(encoding="utf-8")

    def reload(value):
        text = original + f'\n[web]\ninventory_sync = "{value}"\n'
        path.write_text(text, encoding="utf-8", newline="\n")
        manager.reconfigure(load_config(path), users)

    def fail(*args, **kwargs):
        raise OSError("publication interrupted")

    reload("auto")
    items = [product("sample", "1")]
    with monkeypatch.context() as patch:
        patch.setattr(sync, "_publish", fail)
        complete(manager.config, 1, items)
    state = sync.state_path(config, "Acme")
    before = read_bytes(state)
    assert json.loads(before)["binding"]
    reload(mode)
    clock_for(blank).tick()
    reload("auto")
    clock_for(blank).tick()
    assert not auto_events(users) and read_bytes(state) == before
    assert not (config.inventory_directory / f"{client_key('Acme')}.json").exists()
    complete(manager.config, 2, items)
    assert len(auto_events(users)) == 1 and managed_rows(config) == [row("sample", "1")]


@pytest.mark.skipif(os.name != "posix", reason="POSIX read-only configuration directory")
@pytest.mark.parametrize("existing", [False, True])
def test_maintenance_read_only_config_requires_safe_absent_or_free_lock(blank, monkeypatch, existing):
    from cvebeacon.dashboard_config import _config_writer_lock

    config, users, _ = setup(blank, "auto")
    folder = config.config_path.parent / "settings"
    folder.mkdir(mode=0o700)
    path = folder / "config.toml"
    text = config.config_path.read_text(encoding="utf-8")
    text = text.replace('"state.db"', '"../state.db"').replace('"watch.db"', '"../watch.db"')
    path.write_text(text, encoding="utf-8", newline="\n")
    path.chmod(0o600)
    config = load_config(path)
    blank[2].extensions["dashboard_jobs"].reconfigure(config, users)
    maintenance = clock_for(blank)
    lock = folder / ".config-config.toml.lock"
    inventory = config.inventory_directory / f"{client_key('Acme')}.json"

    def fail(*args, **kwargs):
        raise OSError("publication interrupted")

    with monkeypatch.context() as patch:
        patch.setattr(sync, "_publish", fail)
        complete(config, 1, [product("sample", "1")])
    assert not inventory.exists()
    with _config_writer_lock(path):
        lock.chmod(0o400)
        folder.chmod(0o500)
        try:
            maintenance.tick()
            assert not inventory.exists()
        finally:
            folder.chmod(0o700)
    try:
        folder.chmod(0o500)
        if os.access(folder, os.W_OK):
            pytest.skip("directory remains writable by this account")
        lock.chmod(0o444)
        maintenance.tick()
        assert not inventory.exists()
        folder.chmod(0o700)
        lock.unlink()
        lock.symlink_to(path)
        folder.chmod(0o500)
        maintenance.tick()
        assert not inventory.exists()
        folder.chmod(0o700)
        lock.unlink()
        if existing:
            lock.touch(mode=0o400)
        folder.chmod(0o500)
        maintenance.tick()
        assert lock.exists() == existing
        assert managed_rows(config) == [row("sample", "1")]
        assert len(auto_events(users)) == 1
    finally:
        folder.chmod(0o700)


@pytest.mark.parametrize("change", ["disabled", "drift", "missing"])
def test_maintenance_closes_stale_iterator(blank, monkeypatch, change):
    from cvebeacon import web_sync_maintenance

    config, users, app, _ = blank
    monkeypatch.setattr(web_sync_maintenance, "BATCH_SIZE", 1)
    for name in ("One", "Two"):
        web_assets.save_allowlist(web_assets.paths(config, name)[0], {"client": name, "assets": [{}]})
    clock = clock_for(blank)
    clock.tick()
    assert clock.entries is not None
    if change == "disabled":
        app.extensions["dashboard_jobs"].reconfigure(replace(config, managed_inventory=False), users)
    elif change == "missing":
        config.config_path.unlink()
    else:
        with config.config_path.open("a", encoding="utf-8", newline="\n") as handle:
            handle.write('\n[web]\ninventory_sync = "review"\n')
    clock.tick()
    assert clock.entries is None


def test_failed_publication_keeps_miss_before_next_detection(blank, monkeypatch):
    config, users, client = setup(blank, "auto", auto_remove="on")
    now = NOW
    monkeypatch.setattr(sync, "_now", lambda: now)
    old = row("missing", "1")
    write_auto_rows(config, [old])

    def fail(*args, **kwargs):
        raise OSError("publication interrupted")

    with monkeypatch.context() as patch:
        patch.setattr(sync, "_publish", fail)
        complete(config, 1, [product("sample", "1")])
    assert managed_rows(config) == [old] and not auto_events(users)
    pending = page(client)
    complete(config, 2, [product("sample", "1")])
    assert "Pending removal from" in page(client)
    assert "Automatic inventory changes are pending" in pending
    assert len(auto_events(users)) == 1
    now += timedelta(days=30)
    clock_for(blank).tick()
    assert managed_rows(config) == [row("sample", "1")]
    assert len(auto_events(users)) == 2


@pytest.mark.parametrize("failure", ["mode", "state"])
def test_failed_mode_edit_preserves_confirmation(blank, monkeypatch, failure):
    config, users, client = setup(blank, "auto", auto_remove="on")
    now = NOW
    monkeypatch.setattr(sync, "_now", lambda: now)
    write_auto_rows(config, [row("missing", "1")])
    complete(config, 1)
    complete(config, 2)
    state = sync.state_path(config, "Acme")
    before = read_bytes(state)
    assert json.loads(before)["binding"]
    allowlist, _ = web_assets.read_paths(config, "Acme")
    mode = sync.mode_path(allowlist)
    original = web_assets.replace_bytes

    def fail_after_replace(path, data):
        original(path, data)
        if ((failure == "mode" and path == mode and json.loads(data)["mode"] == "off")
                or (failure == "state" and path == state and not json.loads(data)["binding"])):
            raise OSError("mode change interrupted")

    with monkeypatch.context() as patch:
        patch.setattr(web_assets, "replace_bytes", fail_after_replace)
        assert post(client, "mode", mode="off").status_code == 503
    assert sync.mode(config, allowlist).mode == "auto"
    assert read_bytes(state) == before
    now += timedelta(days=30)
    clock_for(blank).tick()
    assert len(auto_events(users)) == 1


def test_maintenance_yields_between_expensive_entries(blank, monkeypatch):
    from cvebeacon import web_sync_maintenance as maintenance

    config = blank[0]
    clock = clock_for(blank)
    for name in ("One", "Two", "Three"):
        web_assets.save_allowlist(web_assets.paths(config, name)[0], {"client": name, "assets": [{}]})
    calls = []

    def visit(live, client):
        calls.append(client)

    monkeypatch.setattr(sync, "reconcile_locked", visit)
    monkeypatch.setattr(maintenance, "BATCH_SECONDS", 0.25)
    monkeypatch.setattr(maintenance, "monotonic", lambda: 10 * len(calls))
    for count in (1, 2, 3):
        clock.tick()
        assert len(set(calls)) == count
        with locked(config):
            pass
    clock.shutdown()


def test_maintenance_config_and_manager_unavailable(blank, monkeypatch, caplog):
    from cvebeacon import dashboard_config, web_sync_maintenance

    config, users, app, _ = blank
    manager = app.extensions["dashboard_jobs"]
    clock = clock_for(blank)
    path = config.config_path
    text = path.read_text(encoding="utf-8") + """
[inventory]
path = "assets.csv"
web_snapshots = true
columns = { asset_id = "ID", product = "Product" }
[backup]
directory = "retained"
[[product_mappings]]
vendor = "sample"
product = "sample"
cpe = "cpe:2.3:a:sample:sample:*:*:*:*:*:*:*:*"
[notifications.email]
recipients = ["alerts@example.com"]
"""
    path.write_text(text, encoding="utf-8", newline="\n")
    loaded = load_config(path)
    manager.reconfigure(loaded, users)
    assert manager.config == load_config(path)
    web_assets.save_allowlist(web_assets.paths(loaded, "Acme")[0], {"client": "Acme", "assets": [{}]})
    calls = []
    monkeypatch.setattr(sync, "reconcile_locked", lambda *args: calls.append(args))
    with manager.maintenance_lock:
        clock.tick()
    with monkeypatch.context() as patch:
        def busy(*, blocking):
            assert not blocking
            return False

        patch.setattr(manager._condition, "acquire", busy)
        clock.tick()
    assert not calls
    path.unlink()
    clock.tick()
    assert not calls and web_sync_maintenance.WARNING in caplog.text
    path.write_text(text, encoding="utf-8", newline="\n")
    if os.name == "posix":
        path.chmod(0o664)
        clock.tick()
        assert not calls
    path.chmod(0o600)
    original = os.open

    def read_only(target, *args, **kwargs):
        if target == path.with_name(".config-" + path.name + ".lock"):
            raise PermissionError("private error")
        return original(target, *args, **kwargs)

    with monkeypatch.context() as patch:
        patch.setattr(dashboard_config.os, "open", read_only)
        clock.tick()
    assert not calls and "private error" not in caplog.text
    clock.tick()
    assert calls == [(loaded, "Acme")]


def test_maintenance_obeys_live_configuration_reservations_and_update_fence(blank, monkeypatch):
    from cvebeacon import update_transaction
    from cvebeacon.dashboard_config import _config_writer_lock

    config, users, client = setup(blank, "auto", auto_remove="on")
    manager = blank[2].extensions["dashboard_jobs"]
    maintenance = clock_for(blank)
    now = NOW
    monkeypatch.setattr(sync, "_now", lambda: now)
    old = row("missing", "1")
    write_auto_rows(config, [old])
    complete(config, 1)
    complete(config, 2)
    now += timedelta(days=30)
    original = config.config_path.read_text(encoding="utf-8")
    config.config_path.write_text(original + "\n[web]\nremoval_grace_days = 31\n",
                                  encoding="utf-8", newline="\n")
    maintenance.tick()
    assert managed_rows(config) == [old]
    config.config_path.write_text(original, encoding="utf-8", newline="\n")
    # The file revision changed. Establish fresh authority before testing contention.
    assert post(client, "mode", mode="auto", auto_remove="off").status_code == 303
    complete(config, 3)
    assert post(client, "mode", mode="auto", auto_remove="on").status_code == 303
    assert sync.inspect(config, "Acme").bound
    with _config_writer_lock(config.config_path):
        maintenance.tick()
    assert managed_rows(config) == [old]
    transition = manager.reserve_reconfigure(config, users)
    maintenance.tick()
    assert managed_rows(config) == [old]
    transition.abort()

    def blocked(command):
        raise ConfigurationError("update pending")

    with monkeypatch.context() as patch:
        patch.setattr(update_transaction, "ensure_ready", blocked)
        maintenance.tick()
    assert managed_rows(config) == [old]
    reviewed = preview(client, "inventory", g1_removal_grace_days="31")
    assert confirm(client, reviewed, "inventory").status_code == 303
    assert manager.config.web.removal_grace_days == 31
    assert manager.config == load_config(config.config_path)
    assert not sync.inspect(manager.config, "Acme").bound
    complete(manager.config, 4)
    assert sync.inspect(manager.config, "Acme").bound
    maintenance.tick()
    assert managed_rows(config) == [old] and not auto_events(users)
    now += timedelta(days=1)
    maintenance.tick()
    assert not (config.inventory_directory / f"{client_key('Acme')}.json").exists()
    assert len(auto_events(users)) == 1


def test_maintenance_rotates_bounded_entries_and_switches_storage(blank, monkeypatch, caplog):
    from cvebeacon import web_sync_maintenance as maintenance

    config, users, app, _ = blank
    manager = app.extensions["dashboard_jobs"]
    clock = clock_for(blank)
    directory, _ = web_assets.directories(config)
    monkeypatch.setattr(maintenance, "monotonic", lambda: 0)
    names = {f"Client {i}" for i in range(1005)}
    for name in names:
        # Seed existing private files without running publication and fsync for each one.
        path = directory / f"{web_assets.client_key(name)}.json"
        with os.fdopen(private_file(path, create=True, exclusive=True), "w", encoding="utf-8", newline="\n") as out:
            json.dump({"client": name, "assets": [{}]}, out)
            out.write("\n")
    for i, bad in enumerate((b"{", b"[]", b'{"client":"wrong","assets":[{}]}')):
        web_assets.replace_bytes(directory / f"{i:064x}.json", bad)
    calls = []

    def visit(live, client):
        assert live is manager.config
        assert not OperationLock(live, "client-inventory").acquire()
        calls.append(client)
        if client == "Client 5":
            raise ValueError("private failure")

    monkeypatch.setattr(sync, "reconcile_locked", visit)
    for _ in range(1008 // maintenance.BATCH_SIZE + 1):
        start = len(calls)
        clock.tick()
        assert len(calls) - start <= maintenance.BATCH_SIZE
    assert set(calls) == names and len(calls) == len(names)
    assert "private failure" not in caplog.text
    assert caplog.text.count(maintenance.WARNING) == 1
    clock.tick()
    assert len(calls) > len(names)
    text = config.config_path.read_text(encoding="utf-8").replace('"state.db"', '"second/state.db"')
    config.config_path.write_text(text, encoding="utf-8", newline="\n")
    moved = load_config(config.config_path)
    manager.reconfigure(moved, users)
    web_assets.save_allowlist(web_assets.paths(moved, "New")[0], {"client": "New", "assets": [{}]})
    calls.clear()
    clock.tick()
    assert calls == ["New"]
    clock.shutdown()


def test_maintenance_starts_only_after_bind_and_stops_without_requests(blank, monkeypatch):
    import waitress
    from cvebeacon import dashboard, web_sync_maintenance

    events = []
    config, _, _, _ = blank

    class Thread:
        def __init__(self, *, target, **kwargs):
            self.target = target

        def start(self):
            events.append("start")
            self.target.__self__.stop.wait = lambda delay: events.append(delay) or True
            self.target()
            assert not self.target.__self__.stop.is_set()

        def join(self):
            assert self.target.__self__.stop.is_set()
            events.append("join")

    class Server:
        def run(self):
            events.append("run")

        def close(self):
            events.append("close")

    def bind(app, **kwargs):
        events.append("bind")
        if len(events) == 1:
            raise OSError
        return Server()

    def tick(self):
        events.append("tick")

    monkeypatch.setattr(web_sync_maintenance, "Thread", Thread)
    monkeypatch.setattr(web_sync_maintenance.Maintenance, "tick", tick)
    monkeypatch.setattr(waitress, "create_server", bind)
    from cvebeacon.errors import CVEBeaconError
    with pytest.raises(CVEBeaconError, match="bind"):
        dashboard.serve(config)
    assert events == ["bind"]
    dashboard.serve(config)
    assert events == ["bind", "bind", "start", "tick", web_sync_maintenance.INTERVAL, "run", "close", "join"]


def test_independent_tick_retries_inventory_publication_and_reads_never_do(blank, monkeypatch, caplog):
    config, users, client = setup(blank, "auto")
    item = product("sample", "1")
    published = sync._publish
    attempts = []

    def publish(*args, **kwargs):
        attempts.append(True)
        if len(attempts) == 1:
            raise OSError("test inventory publication failure")
        return published(*args, **kwargs)

    class Child:
        def __init__(self, run_id):
            self.run_id = run_id

        def wait(self, *, timeout):
            run(config, 1, [item], run_id=self.run_id)
            return 0

    monkeypatch.setattr(sync, "_publish", publish)
    monkeypatch.setattr(web_assets.subprocess, "Popen",
                        lambda command, *, env, **kwargs: Child(env["CVEBEACON_WEB_RUN_ID"]))
    lock = OperationLock(config, "web-detect")
    assert lock.acquire()
    try:
        assert web_assets.run_detection(config, "Acme") == 0
    finally:
        lock.release()
    assert sync.WRITE_WARNING in caplog.text
    assert not (config.inventory_directory / f"{client_key('Acme')}.json").exists()
    assert attempts == [True]
    before = inventory_tree(config)
    for _ in range(2):
        page(client)
        overview(client)
        assert client.head("/web-assets/changes?client=Acme").status_code == 200
        assert inventory_tree(config) == before
        assert attempts == [True] and not auto_events(users)
    from cvebeacon.dashboard_jobs import JobManager
    from cvebeacon.web_sync_maintenance import Maintenance

    restarted = JobManager(load_config(config.config_path), users)
    try:
        clock = Maintenance(restarted)
        with locked(config):
            clock.tick()
            assert attempts == [True] and inventory_tree(config) == before
        clock.tick()
        clock.tick()
    finally:
        restarted.shutdown()
    assert managed_rows(config) == [row("sample", "1")]
    audit(users, '"added":1', actor="system (inventory sync)")
    assert len(auto_events(users)) == 1 and not users.verify_audit()
    count = len(users.audit_entries())
    page(client)
    assert attempts == [True, True]
    assert len(users.audit_entries()) == count


@contextmanager
def locked(config):
    lock = OperationLock(config, "client-inventory")
    assert lock.acquire()
    try:
        yield
    finally:
        lock.release()


@contextmanager
def detection(config, number, client="Acme"):
    with locked(config):
        run_id = f"{number:032x}"
        revision = sync.detection_started(config, client, run_id)
        yield run_id
        sync.detection_finished(config, client, run_id, revision)


def complete(config, number, products=(), **kwargs):
    with detection(config, number, kwargs.get("client", "Acme")):
        run(config, number, products, **kwargs)


def reconcile(config):
    with locked(config):
        sync.reconcile_locked(config, "Acme")


def auto_events(users):
    return [entry for entry in users.audit_entries()
            if entry.actor == "system (inventory sync)" and '"mode":"web-sync-auto"' in entry.action]


@pytest.mark.parametrize("failure", ["none", "before-audit", "after-audit", "startup", "tick"])
def test_confirmed_publication_survives_restart_once(blank, monkeypatch, failure):
    config, users, client = setup(blank, "auto")
    monkeypatch.setattr(sync, "_now", lambda: NOW)
    path = config.inventory_directory / f"{client_key('Acme')}.json"
    publish = sync._publish
    attempts = []

    def publish_once(*args, **kwargs):
        attempts.append(True)
        if failure == "before-audit" and len(attempts) == 1:
            raise OSError("publication interrupted")
        return publish(*args, **kwargs)

    def interrupt_current(target, data):
        if target == path:
            raise OSError("journal replay interrupted")
        web_assets.replace_bytes(target, data)

    monkeypatch.setattr(sync, "_publish", publish_once)
    interrupted = failure in {"after-audit", "startup", "tick"}
    with monkeypatch.context() as patch:
        if interrupted:
            patch.setattr(inventory_journal, "replace_bytes", interrupt_current)
        complete(config, 1, [product("sample", "1")])
    assert path.exists() == (failure == "none")
    assert inventory_journal.pending_exists(path.parent) == interrupted
    assert len(auto_events(users)) == (0 if failure == "before-audit" else 1)
    restarted = load_config(config.config_path)
    if interrupted:
        before = inventory_tree(config)
        assert client.get("/web-assets/changes?client=Acme").status_code == 503
        assert inventory_tree(config) == before
    if failure == "startup":
        from cvebeacon.dashboard import create_app

        app = create_app(restarted)
        app.extensions["dashboard_jobs"].shutdown()
        assert path.exists() and not inventory_journal.pending_exists(path.parent)
    elif failure == "tick":
        web_assets.read_paths(config, "Acme")[0].unlink()
        clock_for(blank).tick()
        assert path.exists() and not inventory_journal.pending_exists(path.parent)
    reconcile(restarted)
    assert managed_rows(restarted) == [row("sample", "1")]
    assert not inventory_journal.pending_exists(path.parent)
    state = sync.state_path(config, "Acme")
    before = read_bytes(state)
    reconcile(restarted)
    assert read_bytes(state) == before
    assert len(attempts) == (2 if failure == "before-audit" else 1)
    assert len(auto_events(users)) == 1 and not users.verify_audit()


@pytest.mark.parametrize("change", [
    "archive", "legacy", "foreign", "invalid", "review", "allowlist", "inventory",
    "interrupted", "newer", "off", "disabled", "profile", "state", "inspect-off", "inspect-review",
])
def test_confirmed_retry_requires_unchanged_inputs(blank, monkeypatch, change):
    config, users, client = setup(blank, "auto")
    monkeypatch.setattr(sync, "_now", lambda: NOW)
    state = sync.state_path(config, "Acme")
    inventory = config.inventory_directory / f"{client_key('Acme')}.json"
    allowlist, output = web_assets.paths(config, "Acme")
    item = product("sample", "1")

    def fail(*args, **kwargs):
        raise OSError("publication interrupted")

    with monkeypatch.context() as patch:
        patch.setattr(sync, "_publish", fail)
        complete(config, 1, [item])
    assert not inventory.exists()
    saved = json.loads(read_bytes(state))
    if change == "archive":
        client_archive.delete_client(config, inventory.stem, "Acme", users=users, actor="admin")
        assert not state.exists() and output.with_name(output.name + ".review.json").exists()
    elif change == "legacy":
        saved.pop("binding", None)
        saved["confirmed"] = f"{1:032x}"
        web_assets.replace_bytes(state, sync._encoded(saved))
    elif change == "foreign":
        saved["client"] = web_assets.client_key("Other")
        web_assets.replace_bytes(state, sync._encoded(saved))
    elif change == "invalid":
        web_assets.replace_bytes(state, b"{}")
    elif change == "review":
        run(config, 1, [product("sample", "9")])
    elif change == "allowlist":
        web_assets.replace_bytes(allowlist, read_bytes(allowlist) + b"\n")
    elif change == "inventory":
        write_managed(config, [row("manual", "2")])
    elif change == "profile":
        web_assets.replace_bytes(inventory.with_suffix(".client"), b'{"name":"ACME","notes":"","contact":""}')
    elif change == "state":
        saved["applied"] = not saved["applied"]
        web_assets.replace_bytes(state, sync._encoded(saved))
    elif change == "interrupted":
        with locked(config):
            sync.detection_started(config, "Acme", f"{2:032x}")
    elif change == "newer":
        run(config, 2, [item])
    elif change == "off":
        web_assets.replace_bytes(sync.mode_path(allowlist), b'{"mode":"off"}')
    elif change.startswith("inspect-"):
        assert post(client, "mode", mode=change.removeprefix("inspect-")).status_code == 303
        page(client)
        assert post(client, "mode", mode="auto").status_code == 303
        assert not json.loads(read_bytes(state))["binding"]
    elif change == "disabled":
        config = replace(config, managed_inventory=False)
    before = read_bytes(state) if state.exists() else None
    if change in {"foreign", "invalid"}:
        with pytest.raises(ConfigurationError, match=re.escape(sync.STATE_WARNING)):
            reconcile(config)
    else:
        reconcile(config)
    assert (read_bytes(state) if state.exists() else None) == before
    assert inventory.exists() == (change == "inventory")
    if inventory.exists():
        assert managed_rows(config) == [row("manual", "2")]
    assert not auto_events(users)


@pytest.mark.parametrize("kind", ["add", "update"])
def test_legacy_auto_changes_link_to_fresh_detection(blank, monkeypatch, kind):
    config, users, client = setup(blank, "auto")
    write_auto_rows(config, [row("sample", "1")])
    items = [product("sample", "2" if kind == "update" else "1")]
    if kind == "add":
        items.append(product("extra", "1"))

    def fail(*args, **kwargs):
        raise OSError("publication interrupted")

    with monkeypatch.context() as patch:
        patch.setattr(sync, "_publish", fail)
        complete(config, 1, items)
    assert "Automatic inventory changes are pending" in page(client)
    path = sync.state_path(config, "Acme")
    state = json.loads(read_bytes(path))
    del state["binding"]
    web_assets.replace_bytes(path, sync._encoded(state))
    before = inventory_tree(config)
    for _ in range(3):
        reconcile(config)
    text = page(client)
    assert inventory_tree(config) == before and not auto_events(users)
    assert managed_rows(config) == [row("sample", "1")]
    assert [proposal.kind for proposal in sync.inspect(config, "Acme").proposals.values()] == [kind]
    assert "Automatic inventory changes are pending" not in text
    assert 'Run a new complete scan in <a href="/web-assets/detection?client=Acme">Detection</a>' in text
    complete(config, 2, items)
    assert set(managed_rows(config)) == {row(item["product"], item["versions"][0]) for item in items}
    assert "Run a new complete scan in" not in page(client)


@pytest.mark.parametrize("alias", [False, True])
def test_confirmed_completion_excludes_configured_input_before_read(blank, monkeypatch, alias):
    config, users, _ = setup(blank, "auto")
    monkeypatch.setattr(sync, "_now", lambda: NOW)
    original = row("original", "1")
    write_managed(config, [original])
    path = config.inventory_directory / f"{client_key('Acme')}.json"
    if alias:
        path = path.parent / ".." / path.parent.name / path.name
    configured = replace(config, inventory=InventoryConfig(path=path))
    with monkeypatch.context() as patch:
        patch.setattr(sync, "_current", lambda path: pytest.fail("read configured inventory"))
        # Reach the inventory check itself, not the earlier settings comparison.
        patch.setattr(sync, "settled_revision", sync._config_revision)
        complete(configured, 1, [product("sample", "1")])
    assert not json.loads(read_bytes(sync.state_path(config, "Acme")))["binding"]
    reconcile(config)
    assert managed_rows(config) == [original] and not auto_events(users)


@pytest.mark.skipif(os.name == "nt", reason="Creating symbolic links can require privileges on Windows")
def test_confirmed_retry_refuses_dangling_state_link(blank):
    config, users, _ = setup(blank, "auto")
    path = sync.state_path(config, "Acme")
    path.parent.mkdir(mode=0o700, exist_ok=True)
    path.symlink_to(path.with_suffix(".missing"))
    with pytest.raises(ConfigurationError, match=re.escape(sync.STATE_WARNING)):
        reconcile(config)
    assert path.is_symlink() and not auto_events(users)


@pytest.mark.parametrize("change", ["review", "inventory"])
def test_confirmed_decision_discards_unrelated_authority(blank, monkeypatch, change):
    config, users, client = setup(blank, "auto", auto_remove="on")
    monkeypatch.setattr(sync, "_now", lambda: NOW)
    old = row("missing", "1")
    write_auto_rows(config, [old])
    complete(config, 1)
    complete(config, 2)
    fields = selection(page(client), product("missing", "1"))
    if change == "review":
        assert post(client, "mode", mode="review", auto_remove="on").status_code == 303
    else:
        write_managed(config, [old, row("manual", "2")])
    assert post(client, "keep-removal", **fields).status_code == 303
    state = json.loads(read_bytes(sync.state_path(config, "Acme")))
    assert state["entries"][old.asset_id[:-2]]["decision"] == "keep-removal"
    assert not state["binding"] and not auto_events(users)


def test_confirmed_run_requires_completion_metadata(blank, monkeypatch):
    config, users, _ = setup(blank, "auto")
    monkeypatch.setattr(sync, "_now", lambda: NOW)
    with locked(config):
        run_id = f"{1:032x}"
        revision = sync.detection_started(config, "Acme", run_id)
        run(config, 1, [product("sample", "1")])
        _, output = web_assets.paths(config, "Acme")
        review = output.with_name(output.name + ".review.json")
        detail = json.loads(read_bytes(review))
        del detail["run"]["ended_at"]
        web_assets.replace_bytes(review, json.dumps(detail).encode("utf-8"))
        sync.detection_finished(config, "Acme", run_id, revision)
    assert not auto_events(users)
    reconcile(config)
    assert not (config.inventory_directory / f"{client_key('Acme')}.json").exists()


@pytest.mark.parametrize("change", ["due", "edited", "inspect", "unconfirmed", "migrated"])
def test_confirmed_removal_rechecks_streak_grace_keep_and_inventory(blank, monkeypatch, change):
    config, users, client = setup(blank, "auto", auto_remove="on")
    now = NOW
    monkeypatch.setattr(sync, "_now", lambda: now)
    missing, kept = row("missing", "1"), row("kept", "1")
    write_auto_rows(config, [missing, kept])
    state = sync.state_path(config, "Acme")
    complete(config, 1)
    reconcile(config)
    assert json.loads(read_bytes(state))["entries"][missing.asset_id[:-2]]["misses"] == 1
    if change == "inspect":
        run(config, 2)
        sync.inspect(config, "Acme")
    else:
        complete(config, 2, [product("new", "1")])
        assert len(auto_events(users)) == 1
    if change == "unconfirmed":
        with locked(config):
            revision = sync.detection_started(config, "Acme", f"{3:032x}")
            run(config, 3)
            sync.detection_finished(config, "Acme", f"{2:032x}", revision)
    elif change == "edited":
        write_managed(config, [replace(missing, version="9"), kept])
    elif change == "migrated":
        state.rename(state.parent / f"{client_key('Acme')}.web-sync")
        current = sync.inspect(config, "Acme")
        assert current.proposals[missing.asset_id[:-2]].since == NOW and not state.exists()
        with locked(config):
            current.save_observations()
        assert state.exists() and not json.loads(read_bytes(state))["binding"]
    elif change == "due":
        assert post(client, "keep-removal", **selection(page(client), product("kept", "1"))).status_code == 303
    before = managed_rows(config)
    count = len(auto_events(users))
    now += timedelta(days=30)
    reconcile(replace(config, web=replace(config.web, removal_grace_days=31)))
    assert managed_rows(config) == before
    reconcile(config)
    reconcile(config)
    assert managed_rows(config) == ([kept, row("new", "1")] if change == "due" else before)
    assert len(auto_events(users)) == count + (change == "due")
    if change == "due":
        fields = selection(page(client), product("kept", "1"))
        assert post(client, "reconsider", **fields).status_code == 303
        reconcile(config)
        assert managed_rows(config) == [kept, row("new", "1")]
        assert post(client, "remove", **selection(page(client), product("kept", "1"))).status_code == 303
        assert managed_rows(config) == [row("new", "1")]
        assert len(auto_events(users)) == count + 1
        audit(users, '"mode":"web-sync-remove"')


def test_confirmed_removal_rechecks_snapshot(snapshots_on, monkeypatch):
    from cvebeacon_extensions.contract import write_snapshot

    config, users, client = setup(snapshots_on, "auto", auto_remove="on")
    now = NOW
    monkeypatch.setattr(sync, "_now", lambda: now)
    assert save(client, path="/about").status_code == 303
    old = row("sample", "1")
    other = product("sample", "1", site=PATH_SITE)
    write_auto_rows(config, [old])
    _, output = web_assets.paths(config, "Acme")
    write_snapshot(output, [{"asset_id": other["asset_id"], "vendor": "sample", "product": "sample",
                             "version": "1", "system_id": HOST, "client": "Acme"}],
                   source_id="test-web", collector="web-detect", observed_at=NOW.isoformat())
    for number in (1, 2):
        complete(config, number, [other], sites={BASE_SITE: True, PATH_SITE: True})
    snapshot = read_bytes(output)
    output.unlink()
    now += timedelta(days=30)
    reconcile(config)
    assert managed_rows(config) == [old] and not auto_events(users)
    web_assets.replace_bytes(output, snapshot)
    reconcile(config)
    assert not (config.inventory_directory / f"{client_key('Acme')}.json").exists()
    assert len(auto_events(users)) == 1


@pytest.mark.skipif(os.name != "posix", reason="POSIX configuration ownership and permissions")
@pytest.mark.parametrize("change", ["foreign-owner", "group-writable", "hard-linked", "large"])
def test_auto_detection_accepts_settings_files_the_editor_refuses(blank, monkeypatch, change, caplog):
    from cvebeacon import dashboard_config

    config, users, _ = global_auto(blank)
    if change == "foreign-owner":
        class OSProxy:
            def __getattr__(self, name):
                return getattr(os, name)

            def fstat(self, fd):
                fields = list(os.fstat(fd))
                fields[4] = os.geteuid() + 1
                return os.stat_result(fields, {})

        monkeypatch.setattr(sync, "os", OSProxy())
    elif change == "group-writable":
        config.config_path.chmod(0o664)
    elif change == "hard-linked":
        os.link(config.config_path, config.config_path.with_name("second-name.toml"))
    else:
        with config.config_path.open("a", encoding="utf-8", newline="\n") as handle:
            handle.write("# " + "x" * dashboard_config.MAX_CONFIG + "\n")
    complete(config, 1, [product("sample", "1")])
    state = json.loads(read_bytes(sync.state_path(config, "Acme")))
    assert state["run"] == f"{1:032x}" and not state["detecting"]
    assert state["applied"] is True and state["binding"]
    assert managed_rows(config) == [row("sample", "1")]
    assert len(auto_events(users)) == 1
    assert sync.WRITE_WARNING not in caplog.text
    reconcile(config)
    assert managed_rows(config) == [row("sample", "1")]
    assert len(auto_events(users)) == 1 and not users.verify_audit()


@pytest.mark.parametrize("kind", ["removal", "addition"])
@pytest.mark.parametrize("change", ["off", "review", "off-restored"])
def test_detection_records_but_does_not_apply_settings_changed_during_run(blank, monkeypatch,
                                                                           kind, change):
    config, users, _ = global_auto(blank, auto_remove=kind == "removal")
    clock = [NOW]
    monkeypatch.setattr(sync, "_now", lambda: clock[0])
    old = row("missing", "1")
    write_auto_rows(config, [old])
    for number in (1, 2):
        complete(config, number)
    state_file = sync.state_path(config, "Acme")
    saved = json.loads(read_bytes(state_file))
    entry = saved["entries"][old.asset_id[:-2]]
    assert entry["misses"] == 2 and entry["since"] == NOW.isoformat()
    clock[0] += timedelta(days=30)
    inventory = config.inventory_directory / f"{client_key('Acme')}.json"
    before_inventory = read_bytes(inventory)
    original = config.config_path.read_bytes()
    item = product("sample", "1")
    numbers = iter((3, 4))
    run_ids = []

    def launch(command, *, env, **kwargs):
        number = next(numbers)
        run_id = env["CVEBEACON_WEB_RUN_ID"]
        run_ids.append(run_id)

        class Child:
            def wait(self, *, timeout):
                if number == 3:
                    run(config, 3, [item] if kind == "addition" else [], run_id=run_id)
                    path = config.config_path
                    original_text = original.decode("utf-8")
                    target = "review" if change == "review" else "off"
                    path.write_text(original_text.replace('inventory_sync = "auto"',
                                                          f'inventory_sync = "{target}"'),
                                    encoding="utf-8", newline="\n")
                    if change == "off-restored":
                        path.write_bytes(original)
                else:
                    run(config, 4, [item] if kind == "addition" else [], run_id=run_id,
                        previous=run_ids[0])
                return 0

        return Child()

    monkeypatch.setattr(web_assets.subprocess, "Popen", launch)
    lock = OperationLock(config, "web-detect")
    assert lock.acquire()
    try:
        assert web_assets.run_detection(config, "Acme") == 0
    finally:
        lock.release()
    assert read_bytes(inventory) == before_inventory
    assert managed_rows(config) == [old] and not auto_events(users)
    saved = json.loads(read_bytes(state_file))
    assert saved["run"] == run_ids[0] and not saved["detecting"] and saved["blocked"] == ""
    assert saved["binding"] == "" and saved["applied"] is False
    entry = saved["entries"][old.asset_id[:-2]]
    assert entry["misses"] == 2 and entry["since"] == NOW.isoformat()
    recorded = read_bytes(state_file)
    maintenance = clock_for(blank)
    for _ in range(2):
        maintenance.tick()
        assert read_bytes(inventory) == before_inventory
        assert managed_rows(config) == [old] and not auto_events(users)
        assert read_bytes(state_file) == recorded
    config.config_path.write_bytes(original)
    fresh = load_config(config.config_path)
    blank[2].extensions["dashboard_jobs"].reconfigure(fresh, users)
    lock = OperationLock(config, "web-detect")
    assert lock.acquire()
    try:
        assert web_assets.run_detection(fresh, "Acme") == 0
    finally:
        lock.release()
    if kind == "removal":
        assert not inventory.exists()
    else:
        assert {asset.product for asset in managed_rows(config)} == {"missing", "sample"}
    assert len(auto_events(users)) == 1 and not users.verify_audit()
    maintenance = clock_for(blank)
    maintenance.tick()
    if kind == "removal":
        assert not inventory.exists()
    else:
        assert {asset.product for asset in managed_rows(config)} == {"missing", "sample"}
    assert len(auto_events(users)) == 1


def test_detection_does_not_apply_settings_changed_before_start(blank, monkeypatch):
    config, users, _ = global_auto(blank)
    monkeypatch.setattr(sync, "_now", lambda: NOW)
    path = config.config_path
    text = path.read_text(encoding="utf-8")
    assert text.count("removal_grace_days = 30") == 1
    path.write_text(text.replace("removal_grace_days = 30", "removal_grace_days = 31"),
                    encoding="utf-8", newline="\n")
    complete(config, 1, [product("sample", "1")])
    state = json.loads(read_bytes(sync.state_path(config, "Acme")))
    assert state["run"] == f"{1:032x}" and not state["detecting"]
    assert state["binding"] == "" and state["applied"] is False
    inventory = config.inventory_directory / f"{client_key('Acme')}.json"
    assert not inventory.exists() and not auto_events(users)
    reconcile(config)
    assert not inventory.exists() and not auto_events(users)


def test_auto_commit_rechecks_config_revision_before_publishing(blank, monkeypatch):
    config, users, _ = global_auto(blank)
    monkeypatch.setattr(sync, "_now", lambda: NOW)
    item = product("sample", "1")
    inventory = config.inventory_directory / f"{client_key('Acme')}.json"
    state = sync.state_path(config, "Acme")

    def fail(*args, **kwargs):
        raise OSError("publication interrupted")

    with monkeypatch.context() as patch:
        patch.setattr(sync, "_publish", fail)
        complete(config, 1, [item])
    assert not inventory.exists() and not auto_events(users)
    before = read_bytes(state)
    assert json.loads(before)["binding"] and not json.loads(before)["applied"]
    original_changes = sync.Session.automatic_changes
    edits = []

    def select_then_edit(self):
        selected = original_changes(self)
        if selected and not edits:
            path = config.config_path
            text = path.read_text(encoding="utf-8")
            assert text.count('inventory_sync = "auto"') == 1
            path.write_text(text.replace('inventory_sync = "auto"', 'inventory_sync = "review"'),
                            encoding="utf-8", newline="\n")
            edits.append(True)
        return selected

    monkeypatch.setattr(sync.Session, "automatic_changes", select_then_edit)
    with pytest.raises(ConfigurationError, match=re.escape(sync.STALE)):
        reconcile(config)
    assert not inventory.exists() and not auto_events(users)
    assert read_bytes(state) == before
    assert edits == [True]


@pytest.mark.skipif(os.name != "posix", reason="POSIX configuration ownership and permissions")
@pytest.mark.parametrize("owner,mode,accepted", [
    ("root", 0o644, True),
    ("other", 0o644, False),
    ("self", 0o664, False),
])
def test_maintenance_config_owner_and_mode_policy(blank, monkeypatch, caplog, owner, mode, accepted):
    from cvebeacon import web_sync_maintenance

    config, users, _ = global_auto(blank)
    if owner != "self":
        class Stat:
            def __init__(self, info):
                self._info = info
                self.st_uid = 0 if owner == "root" else os.geteuid() + 1

            def __getattr__(self, name):
                return getattr(self._info, name)

        class OSProxy:
            def __getattr__(self, name):
                return getattr(os, name)

            def stat(self, path):
                assert path == config.config_path
                return Stat(os.stat(path))

        monkeypatch.setattr(web_sync_maintenance, "os", OSProxy())
    config.config_path.chmod(mode)
    item = product("sample", "1")
    inventory = config.inventory_directory / f"{client_key('Acme')}.json"

    def fail(*args, **kwargs):
        raise OSError("publication interrupted")

    with monkeypatch.context() as patch:
        patch.setattr(sync, "_publish", fail)
        complete(config, 1, [item])
    assert not inventory.exists() and not auto_events(users)
    state = json.loads(read_bytes(sync.state_path(config, "Acme")))
    assert state["binding"] and not state["applied"]
    caplog.clear()
    clock_for(blank).tick()
    if accepted:
        assert managed_rows(config) == [row("sample", "1")]
        assert len(auto_events(users)) == 1 and not users.verify_audit()
        assert "Web inventory maintenance" not in caplog.text
    else:
        assert not inventory.exists() and not auto_events(users)
        assert f"{config.config_path.name} must belong to the dashboard account or root" in caplog.text


def test_serve_shuts_down_jobs_when_maintenance_shutdown_fails(blank, monkeypatch):
    import waitress
    from cvebeacon import dashboard, web_sync_maintenance
    from cvebeacon.dashboard_jobs import JobManager

    config = blank[0]
    events = []

    class Server:
        def run(self):
            events.append("run")

        def close(self):
            events.append("close")

    def fail_shutdown(self):
        events.append("maintenance-stop")
        raise OSError("maintenance shutdown failure")

    original = JobManager.shutdown

    def record_shutdown(self):
        events.append("jobs-stop")
        return original(self)

    monkeypatch.setattr(waitress, "create_server", lambda app, **kwargs: Server())
    monkeypatch.setattr(web_sync_maintenance.Maintenance, "start",
                        lambda self: events.append("start"))
    monkeypatch.setattr(web_sync_maintenance.Maintenance, "shutdown", fail_shutdown)
    monkeypatch.setattr(JobManager, "shutdown", record_shutdown)
    with pytest.raises(OSError, match="maintenance shutdown failure"):
        dashboard.serve(config)
    assert events == ["start", "run", "close", "maintenance-stop", "jobs-stop"]


def test_command_line_detection_applies_automatic_changes(blank, monkeypatch):
    from cvebeacon import cli

    config, users, _ = global_auto(blank)

    def launch(command, *, env, **kwargs):
        class Child:
            def wait(self, *, timeout):
                run(config, 1, [product("sample", "1")], run_id=env["CVEBEACON_WEB_RUN_ID"])
                return 0

        return Child()

    monkeypatch.setattr(web_assets.subprocess, "Popen", launch)
    monkeypatch.chdir(config.config_path.parent)
    # A relative path must still match the settings read again by the detection.
    assert cli.main(["--config", config.config_path.name, "web-detect", "Acme"]) == 0
    assert managed_rows(config) == [row("sample", "1")]
    assert len(auto_events(users)) == 1 and not users.verify_audit()


@pytest.mark.parametrize("kind", ["removal", "addition"])
@pytest.mark.parametrize("target", ["off", "review"])
def test_settings_saved_just_before_the_change_is_audited_win(blank, monkeypatch, kind, target):
    from cvebeacon import managed_inventory

    config, users, _ = global_auto(blank, auto_remove=kind == "removal")
    clock = [NOW]
    monkeypatch.setattr(sync, "_now", lambda: clock[0])
    old = row("missing", "1")
    write_auto_rows(config, [old])
    for number in (1, 2):
        complete(config, number)
    clock[0] += timedelta(days=30)
    path = config.config_path
    text = path.read_text(encoding="utf-8")
    original = managed_inventory.sync_directory
    saves = []

    def save_settings(directory):
        original(directory)
        if not saves:
            # The last step before the account transaction that audits the change.
            path.write_text(text.replace('inventory_sync = "auto"', f'inventory_sync = "{target}"'),
                            encoding="utf-8", newline="\n")
            saves.append(target)

    monkeypatch.setattr(managed_inventory, "sync_directory", save_settings)
    complete(config, 3, [product("sample", "1")] if kind == "addition" else [])
    assert saves == [target]
    assert managed_rows(config) == [old] and not auto_events(users)
    assert not inventory_journal.pending_exists(config.inventory_directory)
    assert json.loads(read_bytes(sync.state_path(config, "Acme")))["run"] == f"{3:032x}"
    clock_for(blank).tick()
    assert managed_rows(config) == [old] and not auto_events(users)
    assert not users.verify_audit()


@pytest.mark.parametrize("stage", ["committed", "orphan"])
def test_every_web_page_leaves_an_interrupted_change_alone(blank, monkeypatch, stage):
    config, _, client = setup(blank, "auto")
    inventory = config.inventory_directory / f"{client_key('Acme')}.json"
    if stage == "committed":
        replace_bytes = inventory_journal.replace_bytes

        def interrupted(path, data):
            if path == inventory:
                raise OSError("publication interrupted")
            replace_bytes(path, data)

        with monkeypatch.context() as patch:
            patch.setattr(inventory_journal, "replace_bytes", interrupted)
            complete(config, 1, [product("sample", "1")])
        assert inventory_journal.pending_exists(config.inventory_directory) and not inventory.exists()
    else:
        config.inventory_directory.mkdir(mode=0o700, exist_ok=True)
        web_assets.replace_bytes(config.inventory_directory / inventory_journal.PARTS["current"], b"orphan")
    before = inventory_tree(config)
    exposure = f"/web-assets/{web_assets.client_key('Acme')}/exposure"
    targets = [f"/web-assets{suffix}?client=Acme" for suffix in
               ("", "/sites", "/detection", "/products", "/changes", "/overview", "/report",
                "/import-template")]
    targets += ["/web-assets/report", "/web-assets/report/export?client=Acme&format=json",
                "/web-assets/report/export?client=Other&format=json", exposure,
                "/web-assets/" + "0" * 64 + "/exposure"]
    with locked(config):
        for target in targets:
            for method in ("GET", "HEAD"):
                response = client.open(target, method=method)
                assert response.status_code in {200, 302, 404, 503}, target
                assert inventory_tree(config) == before, (method, target)
        assert client.get(exposure).status_code == 200


def test_exposure_page_does_not_create_web_storage(blank):
    config, _, _, client = blank
    root = config.database_path.parent
    present = {name for name in ("web-assets", "web-inventory") if (root / name).exists()}
    for method in ("GET", "HEAD"):
        assert client.open("/web-assets/" + "0" * 64 + "/exposure", method=method).status_code == 404
    assert {name for name in ("web-assets", "web-inventory") if (root / name).exists()} == present


def test_exposure_page_does_not_write_the_account_database(blank):
    config, users, _, client = blank
    proof = users.authenticate("admin", PASSWORD)
    users.edit_user("webonly", role="viewer", disabled=False, email="viewer@example.test", authorization=proof)
    assert save(client).status_code == 303
    before = config.watch.users_database.read_bytes()
    for method in ("GET", "HEAD"):
        target = f"/web-assets/{web_assets.client_key('Acme')}/exposure"
        assert client.open(target, method=method).status_code == 200
        assert config.watch.users_database.read_bytes() == before


def test_older_state_without_confirmed_does_not_count_standalone_misses(blank):
    config, _, _ = setup(blank, "review")
    write_managed(config, [row("missing", "1")])
    state = sync._empty_state("Acme")
    state.pop("confirmed")
    web_assets.replace_bytes(sync.state_path(config, "Acme"), json.dumps(state).encode("utf-8"))
    run(config, 1)
    identity = web_asset_id("Acme", *BASE_SITE, "missing", "missing")
    current = sync.inspect(config, "Acme")
    assert current.state["confirmed"] == ""
    assert current.state["entries"][identity]["misses"] == 0
    complete(config, 2)
    saved = json.loads(read_bytes(sync.state_path(config, "Acme")))
    assert saved["entries"][identity]["misses"] == 1


def test_standalone_miss_does_not_count_for_another_product_after_keep(blank, monkeypatch):
    config, _, client = setup(blank, "auto", auto_remove="on")
    clock = [NOW]
    monkeypatch.setattr(sync, "_now", lambda: clock[0])
    wordpress, nginx = product("wordpress", "1"), product("nginx", "1")
    complete(config, 1, [wordpress, nginx])
    assert {asset.product for asset in managed_rows(config)} == {"wordpress", "nginx"}
    for number in (2, 3):
        complete(config, number, [nginx])
    assert "Pending removal from" in card(page(client))
    run(config, 4)
    assert post(client, "keep-removal", **selection(page(client), wordpress)).status_code == 303
    saved = json.loads(read_bytes(sync.state_path(config, "Acme")))
    assert saved["entries"][nginx["asset_id"]]["misses"] == 0
    assert saved["entries"][nginx["asset_id"]]["since"] is None
    complete(config, 5)
    saved = json.loads(read_bytes(sync.state_path(config, "Acme")))
    assert saved["entries"][nginx["asset_id"]]["misses"] == 1
    assert saved["entries"][nginx["asset_id"]]["since"] is None
    clock[0] += timedelta(days=31)
    clock_for(blank).tick()
    assert {asset.product for asset in managed_rows(config)} == {"wordpress", "nginx"}


def test_standalone_miss_is_not_saved_by_ignore(blank, monkeypatch):
    config, _, client = setup(blank, "review")
    monkeypatch.setattr(sync, "_now", lambda: NOW)
    write_managed(config, [row("nginx", "1")])
    fresh = product("fresh", "1")
    complete(config, 1, [product("nginx", "1")])
    run(config, 2, [fresh])
    assert post(client, "ignore", **selection(page(client), fresh)).status_code == 303
    saved = json.loads(read_bytes(sync.state_path(config, "Acme")))
    assert saved["entries"][fresh["asset_id"]]["decision"] == "ignore"
    nginx_id = web_asset_id("Acme", *BASE_SITE, "nginx", "nginx")
    assert saved["entries"][nginx_id]["misses"] == 0
    assert saved["entries"][nginx_id]["since"] is None
    complete(config, 3, [fresh])
    assert "Not detected since" not in card(page(client))
    assert managed_rows(config) == [row("nginx", "1")]


def test_standalone_miss_is_not_saved_by_undo_keep(blank, monkeypatch):
    config, _, client = setup(blank, "auto", auto_remove="on")
    clock = [NOW]
    monkeypatch.setattr(sync, "_now", lambda: clock[0])
    victim, kept = row("victim", "1"), row("kept", "1")
    write_auto_rows(config, [victim, kept])
    for number in (1, 2):
        complete(config, number, [product("victim", "1")])
    assert post(client, "keep-removal", **selection(page(client), product("kept", "1"))).status_code == 303
    run(config, 3)
    assert post(client, "reconsider", **selection(page(client), product("kept", "1"))).status_code == 303
    victim_id = web_asset_id("Acme", *BASE_SITE, "victim", "victim")
    saved = json.loads(read_bytes(sync.state_path(config, "Acme")))
    assert saved["entries"][victim_id]["misses"] == 0
    assert saved["entries"][victim_id]["since"] is None
    complete(config, 4)
    saved = json.loads(read_bytes(sync.state_path(config, "Acme")))
    assert saved["entries"][victim_id]["misses"] == 1
    assert saved["entries"][victim_id]["since"] is None
    clock[0] += timedelta(days=31)
    clock_for(blank).tick()
    assert {asset.product for asset in managed_rows(config)} == {"victim", "kept"}


@pytest.mark.parametrize("action", ["remove", "keep-removal", "reconsider"])
def test_open_page_cannot_act_on_a_newer_standalone_run(blank, monkeypatch, action):
    config, _, client = setup(blank, "review")
    monkeypatch.setattr(sync, "_now", lambda: NOW)
    missing = product("missing", "1")
    write_managed(config, [row("missing", "1")])
    for number in (1, 2):
        complete(config, number)
    if action == "reconsider":
        assert post(client, "keep-removal", **selection(page(client), missing)).status_code == 303
    shown = selection(page(client), missing)
    run(config, 3, [product("other", "2")])
    before = read_bytes(sync.state_path(config, "Acme"))
    assert post(client, action, **shown).status_code == 409
    assert managed_rows(config) == [row("missing", "1")]
    assert read_bytes(sync.state_path(config, "Acme")) == before
    assert post(client, action, **selection(page(client), missing)).status_code == 303


def test_two_confirmed_misses_still_flag_and_later_remove(blank, monkeypatch):
    config, _, client = setup(blank, "auto", auto_remove="on")
    clock = [NOW]
    monkeypatch.setattr(sync, "_now", lambda: clock[0])
    write_auto_rows(config, [row("missing", "1")])
    for number in (1, 2):
        complete(config, number)
    assert "Pending removal from" in card(page(client))
    clock[0] += timedelta(days=30)
    clock_for(blank).tick()
    assert not (config.inventory_directory / f"{client_key('Acme')}.json").exists()


def test_standalone_run_between_confirmed_misses_does_not_add_miss_or_remove_sooner(blank, monkeypatch):
    config, _, client = setup(blank, "auto", auto_remove="on")
    clock = [NOW]
    monkeypatch.setattr(sync, "_now", lambda: clock[0])
    old = row("missing", "1")
    write_auto_rows(config, [old])
    complete(config, 1)
    run(config, 2)
    current = sync.inspect(config, "Acme")
    identity = web_asset_id("Acme", *BASE_SITE, "missing", "missing")
    assert current.state["entries"][identity]["misses"] == 1
    assert current.state["entries"][identity]["since"] is None
    assert "Pending removal from" not in card(page(client))
    complete(config, 3)
    saved = json.loads(read_bytes(sync.state_path(config, "Acme")))
    assert saved["entries"][identity]["misses"] == 1
    assert saved["entries"][identity]["since"] is None
    clock[0] += timedelta(days=31)
    clock_for(blank).tick()
    assert managed_rows(config) == [old]


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="named pipes")
def test_settings_replaced_by_a_pipe_cancel_the_change_without_waiting(blank, monkeypatch):
    from cvebeacon import managed_inventory

    config, users, _ = global_auto(blank)
    path = config.config_path
    original = managed_inventory.sync_directory
    swapped = []

    def swap(directory):
        original(directory)
        if not swapped:
            path.rename(path.with_name("saved.toml"))
            os.mkfifo(path, 0o600)
            swapped.append(True)

    monkeypatch.setattr(managed_inventory, "sync_directory", swap)
    errors = []

    def run_complete():
        try:
            complete(config, 1, [product("sample", "1")])
        except BaseException as exc:
            errors.append(exc)

    worker = threading.Thread(target=run_complete, daemon=True)
    worker.start()
    worker.join(20)
    if worker.is_alive():
        # Release the reader so a failure cannot leave the account database locked.
        os.close(os.open(path, os.O_WRONLY | os.O_NONBLOCK))
        worker.join(20)
        pytest.fail("the settings check waited on a pipe")
    assert not errors, repr(errors[0])
    assert swapped and not auto_events(users)
    assert not (config.inventory_directory / f"{client_key('Acme')}.json").exists()
    assert not inventory_journal.pending_exists(config.inventory_directory)


@pytest.mark.parametrize("change", ["product", "site", "scope", "subpath"])
@pytest.mark.parametrize("observed", [True, False])
def test_replaced_row_ends_association_and_misses(blank, change, observed):
    config, _, client = setup(blank, "auto", auto_remove="on")
    config = write_web_config(blank, config, WebConfig(removal_grace_days=0))
    npm = change in {"scope", "subpath"}
    item = product("sample", "1", npm=npm)
    old = row("sample", "1", npm=npm)
    changed = {"product": replace(old, vendor="example", product="other"),
               "site": replace(old, system_id="other.example"),
               "scope": replace(old, product="@scope/sample", purl="pkg:npm/%40scope/sample@1"),
               "subpath": replace(old, purl=old.purl + "#lib")}[change]
    complete(config, 1, [item])
    complete(config, 2)
    write_managed(config, [changed])
    complete(config, 3, [dict(item, versions=["2"])] if observed else [])
    assert managed_rows(config) == [changed]
    entry = json.loads(read_bytes(sync.state_path(config, "Acme")))["entries"][item["asset_id"]]
    assert entry["identity"] is None and entry["misses"] == 0 and entry["since"] is None
    assert "Inventory conflict" in page(client)
    complete(config, 4)
    complete(config, 5)
    assert managed_rows(config) == [changed]


def test_plain_row_blocks_auto_package_duplicate(blank):
    config, _, _ = setup(blank, "auto")
    existing = replace(row("jquery", "3.7.1"), asset_id="import")
    write_managed(config, [existing])
    complete(config, 1, [product("jquery", "3.7.1", npm=True)])
    assert managed_rows(config) == [existing]


def test_confirmation_from_previous_matching_rules_cannot_retry(blank, monkeypatch):
    import hashlib

    config, _, _ = setup(blank, "auto")
    with monkeypatch.context() as patch:
        patch.setattr(sync, "reconcile_locked", lambda *args: None)
        complete(config, 1, [product("sample", "1")])
    current = sync.session(config, "Acme")
    state = json.loads(read_bytes(current.state_file))
    digest = hashlib.sha256(sync._encoded({**state, "binding": ""}))
    for part in (current.evidence.revision, sync._revision(current.previous),
                 current.config_revision, current.profile["name"]):
        digest.update(part.encode())
    state["binding"] = digest.hexdigest()
    web_assets.replace_bytes(current.state_file, sync._encoded(state))
    reconcile(config)
    assert not current.path.exists()
    complete(config, 2, [product("sample", "1")])
    assert managed_rows(config) == [row("sample", "1")]


def test_update_waits_for_verified_replacement_on_retry(snapshots_on):
    from cvebeacon_extensions.contract import write_snapshot

    config, users, client = setup(snapshots_on, "auto")
    assert save(client, path="/about").status_code == 303
    old = row("php", "8.2.3")
    write_auto_rows(config, [old])
    items = [product("php", "8.3.0"), product("php", "8.2.3", site=PATH_SITE)]
    _, output = web_assets.paths(config, "Acme")
    write_snapshot(output, [asdict(row("php", "8.3.0", manual=False)),
                            asdict(row("php", "8.2.3", site=PATH_SITE, manual=False))],
                   source_id="test-web", collector="web-detect")
    data = read_bytes(output)
    web_assets.replace_bytes(output, data + b" ")
    complete(config, 1, items, sites={BASE_SITE: True, PATH_SITE: True})
    for _ in range(2):
        assert managed_rows(config) == [old] and not auto_events(users)
        assert sync.COVERAGE_WARNING in page(client)
        reconcile(config)
    web_assets.replace_bytes(output, data)
    reconcile(config)
    assert managed_rows(config) == [row("php", "8.3.0")] and len(auto_events(users)) == 1


def test_normalized_name_alone_cannot_authorize_managed_add(blank):
    config, users, client = setup(blank, "auto")
    label = "Ａcme"
    original, _ = web_assets.paths(config, "Acme")
    allowlist, _ = web_assets.paths(config, label)
    document, _ = web_assets.read_allowlist(original, "Acme")
    web_assets.save_allowlist(allowlist, {**document, "client": label})
    web_assets.replace_bytes(sync.mode_path(allowlist), read_bytes(sync.mode_path(original)))
    item = product("sample", "1", client=label)
    complete(config, 1, [item], client=label)
    assert not auto_events(users)
    response = client.post("/web-assets/inventory/preview", data={
        "csrf": csrf(client), "client": label, "action": "all"})
    assert response.status_code == 400 and "/web-assets/inventory/save" not in response.text
    assert not (config.inventory_directory / f"{client_key(label)}.json").exists()
    assert "owner does not match" in client.get("/web-assets/changes", query_string={"client": label}).text


def test_deferred_update_cannot_supply_another_updates_coverage(snapshots_on):
    config, _, client = setup(snapshots_on, "auto")
    extra = (*BASE_SITE[:3], "/new")
    for path in ("/about", "/new"):
        assert save(client, path=path).status_code == 303
    old = [row("php", "1"), row("php", "2", site=PATH_SITE), row("other", "1")]
    write_auto_rows(config, old, sites=[BASE_SITE, PATH_SITE, BASE_SITE])
    items = [product("php", "2"), product("php", "3", site=PATH_SITE),
             product("php", "1", site=extra), product("other", "2")]
    complete(config, 1, items, sites={BASE_SITE: True, PATH_SITE: True, extra: True})
    assert managed_rows(config) == [*old[:2], row("other", "2")]
    assert sync.COVERAGE_WARNING in page(client)


def test_package_replaced_by_plain_row_cannot_be_readopted_on_absence(blank):
    config, _, client = setup(blank, "auto", auto_remove="on")
    config = write_web_config(blank, config, WebConfig(removal_grace_days=0))
    item = product("sample", "1", npm=True)
    complete(config, 1, [item])
    plain = row("sample", "1")
    write_managed(config, [plain])
    for number in range(2, 6):
        complete(config, number)
        assert managed_rows(config) == [plain]
    assert "Inventory conflict" in page(client)


def test_backup_restore_requires_manual_removal_even_after_fresh_detection(blank, monkeypatch):
    from cvebeacon import backup

    config, users, client = setup(blank, "auto", auto_remove="on")
    now = NOW
    monkeypatch.setattr(sync, "_now", lambda: now)
    missing = row("missing", "1")
    write_auto_rows(config, [missing])
    complete(config, 1)
    complete(config, 2)
    state = sync.state_path(config, "Acme")
    assert json.loads(read_bytes(state))["binding"]
    saved = backup.create(config)
    now += timedelta(days=31)
    backup.restore(config, saved.id)
    assert not json.loads(read_bytes(state))["binding"]
    reconcile(config)
    assert managed_rows(config) == [missing]
    complete(config, 3, status="partial", sites={BASE_SITE: False})
    reconcile(config)
    assert managed_rows(config) == [missing]
    complete(config, 4)
    complete(config, 5)
    now += timedelta(days=31)
    reconcile(config)
    assert managed_rows(config) == [missing] and not auto_events(users)
    proposal = sync.inspect(config, "Acme").proposals[missing.asset_id[:-2]]
    assert proposal.manual and proposal.can_remove


def test_owner_mismatch_blocks_changes_and_retry(blank):
    config, users, client = setup(blank, "auto", auto_remove="on")
    config = write_web_config(blank, config, WebConfig(removal_grace_days=0))
    label = "Ａcme"
    original, _ = web_assets.paths(config, "Acme")
    allowlist, _ = web_assets.paths(config, label)
    document, _ = web_assets.read_allowlist(original, "Acme")
    web_assets.save_allowlist(allowlist, {**document, "client": label})
    web_assets.replace_bytes(sync.mode_path(allowlist), read_bytes(sync.mode_path(original)))
    item = product("sample", "2", client=label)
    saved = replace(row("sample", "1", client=label), client="Acme")
    write_managed(config, [saved])
    # A previous installation could confirm a run against this other profile.
    run(config, 1, [item], client=label)
    document, revision = web_assets.read_allowlist(allowlist, label)
    observation = sync._observation(web_assets.paths(config, label)[1], label, revision, document["assets"])
    state = dict(sync._empty_state(label), confirmed=observation.id)
    data = read_bytes(config.inventory_directory / f"{client_key(label)}.json")
    state["binding"] = sync._binding(state, observation, data, {"name": "Acme"}, sync._config_revision(config))
    path = sync.state_path(config, label)
    web_assets.replace_bytes(path, sync._encoded(state))
    with locked(config):
        sync.reconcile_locked(config, label)
    assert managed_rows(config) == [saved] and read_bytes(path) == sync._encoded(state)
    for number, products in enumerate(([item], [], []), 1):
        complete(config, number, products, client=label)
        with locked(config):
            sync.reconcile_locked(config, label)
        assert managed_rows(config) == [saved] and not auto_events(users)
        text = client.get("/web-assets/changes", query_string={"client": label}).text
        assert "owner does not match" in text and "No inventory changes to review" not in text
        assert "No changes are waiting for review" not in text


@pytest.mark.parametrize("source", ["version", "category", "products", "review"])
def test_persons_row_requires_a_decision_in_auto(blank, source):
    from test_web_assets_inventory import preview

    config, users, client = setup(blank, "off" if source == "products" else
                                   "review" if source == "review" else "auto")
    config = write_web_config(blank, config, WebConfig(removal_grace_days=0))
    item = product("sample", "1")
    complete(config, 1, [item])
    if source == "products":
        assert save_inventory(client, preview(client, action="all")).status_code == 303
    elif source == "review":
        fields = selection(page(client), item)
        proposed = client.post("/web-assets/inventory/preview", data={
            **fields, "pick": item["asset_id"], "action": "sync-add", "client": "Acme", "csrf": csrf(client)})
        assert save_inventory(client, proposed).status_code == 303
    else:
        write_managed(config, [replace(row("sample", "1"), **{source: "9" if source == "version" else "custom"})])
    assert post(client, "mode", mode="auto", auto_remove="on").status_code == 303
    before = managed_rows(config)
    count = len(auto_events(users))
    complete(config, 2, [product("sample", "2")])
    reconcile(config)
    assert managed_rows(config) == before and len(auto_events(users)) == count
    text = card(page(client))
    assert "Version changed" in text and 'value="keep-version"' in text
    assert post(client, "update", **selection_any(text, item)).status_code == 303
    updated = replace(before[0], version="2")
    for number in (3, 4):
        complete(config, number)
        reconcile(config)
        assert managed_rows(config) == [updated]
    text = card(page(client))
    assert "Pending removal" not in text and 'value="remove"' in text
    assert post(client, "remove", **selection_any(text, item)).status_code == 303


def test_pre_digest_rows_stay_personal_even_if_exact(blank):
    config, _, client = setup(blank, "auto")
    exact, edited = product("exact", "1"), product("edited", "1")
    complete(config, 1, [exact, edited])
    path = sync.state_path(config, "Acme")
    state = json.loads(read_bytes(path))
    for entry in state["entries"].values():
        entry.pop("digest", None)
    web_assets.replace_bytes(path, sync._encoded(state))
    custom = replace(row("edited", "1"), category="custom")
    write_managed(config, [row("exact", "1"), custom])
    complete(config, 2, [product("exact", "2"), product("edited", "2")])
    assert managed_rows(config) == [row("exact", "1"), custom]
    assert "Version changed" in card(page(client))
    write_managed(config, [row("exact", "2"), row("edited", "1")])
    complete(config, 3, [product("exact", "3"), product("edited", "3")])
    assert managed_rows(config) == [row("exact", "2"), row("edited", "1")]
    entries = json.loads(read_bytes(path))["entries"]
    assert entries[exact["asset_id"]]["digest"] == ""
    assert entries[edited["asset_id"]]["digest"] == ""


@pytest.mark.parametrize("evidence", ["partial", "blank", "absent", "conflict"])
def test_keep_and_ignore_wait_for_a_different_usable_proposal(blank, evidence):
    config, _, client = setup(blank)
    write_auto_rows(config, [row("kept", "1")])
    items = [product("kept", "2"), product("ignored", "2")]
    complete(config, 1, items)
    for action, item in zip(("keep-version", "ignore"), items):
        assert post(client, action, **selection(page(client), item)).status_code == 303
    assert post(client, "mode", mode="auto").status_code == 303
    if evidence == "partial":
        complete(config, 2, [dict(item, versions=["3"]) for item in items],
                 status="partial", sites={BASE_SITE: False})
    else:
        versions = [] if evidence == "blank" else ["2", "3"]
        complete(config, 2, [] if evidence == "absent" else
                 [dict(item, versions=versions, evidence_types=["header"]) for item in items])
    complete(config, 3, items)
    assert managed_rows(config) == [row("kept", "1")]
    complete(config, 4, [dict(item, versions=["4"]) for item in items])
    assert managed_rows(config) == [row("kept", "1"), row("ignored", "4")]
    assert sync.inspect(config, "Acme").proposals[items[0]["asset_id"]].manual


@pytest.mark.parametrize("decision", ["keep-version", "keep-removal"])
def test_keep_requires_new_handover_for_updates_and_removal(blank, decision, monkeypatch):
    from test_web_product_results import handover_form

    config, _, client = setup(blank, "auto", auto_remove="on")
    now = NOW
    monkeypatch.setattr(sync, "_now", lambda: now)
    original, changed = product("widget", "1"), product("widget", "2")
    complete(config, 1, [original])
    assert post(client, "mode", mode="review").status_code == 303
    for number in (2, 3):
        complete(config, number, [changed] if decision == "keep-version" else [])
    assert post(client, decision, **selection(page(client), original)).status_code == 303
    assert post(client, "mode", mode="auto", auto_remove="on").status_code == 303
    complete(config, 4, [product("widget", "3")])
    assert managed_rows(config) == [row("widget", "1")]
    complete(config, 5)
    complete(config, 6)
    assert sync.inspect(config, "Acme").proposals[original["asset_id"]].manual
    now += timedelta(days=config.web.removal_grace_days + 1)
    reconcile(config)
    assert managed_rows(config) == [row("widget", "1")]
    complete(config, 7, [changed])
    selected = post(client, "handover", **handover_form(page(client)))
    assert post(client, "confirm-handover", **handover_form(selected.text)).status_code == 303
    assert not json.loads(sync.state_path(config, "Acme").read_bytes())["binding"]
    reconcile(config)
    assert managed_rows(config) == [row("widget", "1")]
    complete(config, 8, [changed])
    assert managed_rows(config) == [row("widget", "2")]


@pytest.mark.parametrize("decision", ["keep-version", "keep-removal"])
def test_fresh_handover_supersedes_a_keep(blank, decision):
    from test_web_product_results import handover_form

    config, _, _, client = blank
    web_assets.save_allowlist(web_assets.paths(config, "Acme")[0],
                              {"client": "Acme", "assets": [{"hostname": HOST}]})
    assert post(client, "mode", mode="auto").status_code == 303
    original, changed = product("widget", "1"), product("widget", "2")
    complete(config, 1, [original])
    assert post(client, "mode", mode="review").status_code == 303
    complete(config, 2, [changed] if decision == "keep-version" else [])
    complete(config, 3, [changed] if decision == "keep-version" else [])
    assert post(client, decision, **selection(page(client), original)).status_code == 303
    complete(config, 4, [changed if decision == "keep-version" else original])
    text = page(client)
    assert "web-sync-table" in text.split("Manually managed rows", 1)[1] and 'data-label="Version"' in text
    check = post(client, "handover", **handover_form(text))
    saved = post(client, "confirm-handover", **handover_form(check.text))
    assert saved.status_code == 303
    assert "Permission saved. Switch to Auto" in client.get(saved.location, follow_redirects=True).text
    assert post(client, "mode", mode="auto", auto_remove="on").status_code == 303
    assert managed_rows(config) == [row("widget", "1")]
    if decision == "keep-version":
        complete(config, 5, [changed])
        assert managed_rows(config) == [row("widget", "2")]
    else:
        complete(config, 5)
        complete(config, 6)
        proposal = sync.inspect(config, "Acme").proposals[original["asset_id"]]
        assert proposal.can_remove and not proposal.kept and not proposal.manual


def test_auto_summary_and_empty_review_queue_can_coexist(blank):
    config, _, client = setup(blank, "auto")
    complete(config, 1, [product("widget", "1")])
    complete(config, 2, [product("widget", "2"), product("studio", "1")])
    text = page(client)
    assert "1 added · 1 updated" in text
    assert "No changes are waiting for review" in text and "Detection found no additions" not in text


def test_auto_reserves_each_version_at_a_site(blank, monkeypatch):
    config, _, client = setup(blank, "auto")
    assert save(client, path="/about").status_code == 303
    sites = {BASE_SITE: True, PATH_SITE: True}
    items = [product("sample", "1", site=site) for site in sites]
    indexes = []

    def indexed(*args, **kwargs):
        indexes.append(coverage(*args, **kwargs))
        return indexes[-1]

    coverage = sync.WebCoverage
    monkeypatch.setattr(sync, "WebCoverage", indexed)
    complete(config, 1, items, sites=sites)
    assert len(indexes) == 1
    assert managed_rows(config) == [row("sample", "1")]


def test_update_cannot_collide_with_an_import(blank):
    config, _, client = setup(blank, "auto")
    other = replace(row("sample", "2"), asset_id="import")
    write_auto_rows(config, [row("sample", "1")], personal=[other])
    complete(config, 1, [product("sample", "2")])
    assert managed_rows(config) == [row("sample", "1"), other]
    assert "Inventory conflict" in page(client)
    assert post(client, "mode", mode="review").status_code == 303
    assert 'value="update"' not in card(page(client))


def test_auto_uses_exact_embedded_version_for_updates(blank):
    config, _, _ = setup(blank, "auto")
    for number, version in enumerate(("6.7.2", "6.7.3", "6.7.3"), 1):
        cpe = f"cpe:2.3:a:wordpress:wordpress:{version}:*:*:*:*:*:*:*"
        item = dict(product("wordpress", ""), versions=[], cpe=cpe)
        complete(config, number, [item])
        assert managed_rows(config) == [replace(row("wordpress", version), cpe=cpe)]


def test_auto_cannot_remove_an_edited_row_after_two_misses(blank):
    config, _, client = setup(blank, "auto", auto_remove="on")
    config = write_web_config(blank, config, WebConfig(removal_grace_days=0))
    complete(config, 1, [product("sample", "1")])
    complete(config, 2)
    edited = replace(row("sample", "1"), category="custom")
    write_managed(config, [edited])
    complete(config, 3)
    reconcile(config)
    assert managed_rows(config) == [edited]
    text = card(page(client))
    assert 'value="remove"' in text and "Pending removal" not in text


def test_incomplete_or_blank_return_does_not_cancel_removal_keep(blank, monkeypatch):
    config, _, client = setup(blank, "auto", auto_remove="on")
    now = NOW
    monkeypatch.setattr(sync, "_now", lambda: now)
    item = product("sample", "1")
    complete(config, 1, [item])
    complete(config, 2)
    complete(config, 3)
    assert post(client, "keep-removal", **selection(page(client), item)).status_code == 303
    complete(config, 4, [item], status="partial", sites={BASE_SITE: False})
    complete(config, 5, [dict(item, versions=[], evidence_types=["header"])])
    complete(config, 6)
    complete(config, 7)
    now += timedelta(days=31)
    reconcile(config)
    assert managed_rows(config) == [row("sample", "1")]
    assert "Kept in inventory" in page(client)


def test_other_site_update_is_independent_of_missing_snapshot(snapshots_on):
    config, _, client = setup(snapshots_on, "auto")
    other = ("https", "other.invalid", 443, "/")
    assert save(client, path="/about").status_code == 303
    assert save(client, hostname=other[1]).status_code == 303
    old = row("php", "1")
    write_auto_rows(config, [old, row("php", "1", site=other)], sites=[BASE_SITE, other])
    items = [product("php", "2"), product("php", "1", site=PATH_SITE), product("php", "2", site=other)]
    complete(config, 1, items, sites={BASE_SITE: True, PATH_SITE: True, other: True})
    assert managed_rows(config) == [old, row("php", "2", site=other)]
    assert sync.COVERAGE_WARNING in page(client)


def test_package_spelling_blocks_auto_and_explains_why(blank):
    config, _, client = setup(blank, "auto")
    plain = Asset("import", "vuejs", "vue", "3.3.4", client="Acme", system_id=HOST)
    write_managed(config, [plain])
    item = dict(product("vuejs", "3.3.4", identity=["vuejs", "vue.js"]),
                product="vue.js", ecosystem="npm", package="vue")
    complete(config, 1, [item])
    assert managed_rows(config) == [plain]
    assert "import" in card(page(client))


def test_products_add_before_first_confirmed_run_is_never_adopted(blank):
    from test_web_assets_inventory import preview

    config, _, client = setup(blank, "off")
    item = product("sample", "1")
    run(config, 1, [item])
    assert save_inventory(client, preview(client, action="all")).status_code == 303
    assert post(client, "mode", mode="auto").status_code == 303
    complete(config, 2, [product("sample", "2")])
    assert managed_rows(config) == [row("sample", "1")]
    assert post(client, "keep-version", **selection(page(client), item)).status_code == 303
    complete(config, 3, [product("sample", "2")])
    assert "Version changed" not in card(page(client))


def test_keep_survives_a_miss_streak_and_versionless_return(blank):
    config, _, client = setup(blank)
    item = product("sample", "2")
    write_auto_rows(config, [row("sample", "1")])
    complete(config, 1, [item])
    assert post(client, "keep-version", **selection(page(client), item)).status_code == 303
    assert post(client, "mode", mode="auto").status_code == 303
    complete(config, 2)
    complete(config, 3)
    complete(config, 4, [dict(item, versions=[])])
    complete(config, 5, [item])
    assert managed_rows(config) == [row("sample", "1")]


def test_owner_mismatch_does_not_arm_auto_or_change_sync_state(blank):
    config, users, client = setup(blank, "auto")
    write_managed(config, [row("sample", "1", client="Other")])
    path = sync.state_path(config, "Acme")
    complete(config, 1, [product("other", "2")])
    assert not path.exists()
    assert not auto_events(users)
    assert "owner does not match" in page(client)


def test_incomplete_package_identity_does_not_forget_a_keep(blank):
    config, _, client = setup(blank)
    item = product("sample", "2", npm=True)
    write_managed(config, [row("sample", "1", npm=True)])
    complete(config, 1, [item])
    assert post(client, "keep-version", **selection(page(client), item)).status_code == 303
    complete(config, 2, [dict(product("sample", ""), versions=[])], status="partial", sites={BASE_SITE: False})
    complete(config, 3, [item])
    assert "Version changed" not in card(page(client))


def test_auto_reserves_update_before_add_from_another_path(blank):
    config, _, client = setup(blank, "auto")
    assert save(client, path="/about").status_code == 303
    sites = {BASE_SITE: True, PATH_SITE: True}
    complete(config, 1, [product("sample", "1")], sites=sites)
    complete(config, 2, [product("sample", "2", site=PATH_SITE), product("sample", "2")], sites=sites)
    assert managed_rows(config) == [row("sample", "2")]


def test_auto_explains_add_waiting_for_a_missing_snapshot(snapshots_on):
    config, _, client = setup(snapshots_on, "auto")
    complete(config, 1, [product("sample", "1")])
    text = card(page(client))
    assert sync.COVERAGE_WARNING in text and "No inventory changes to review" not in text
    assert "No changes are waiting for review" not in text


def test_personal_update_never_promises_a_future_auto_write(blank):
    config, _, client = setup(blank)
    write_managed(config, [replace(row("sample", "1"), category="custom")])
    complete(config, 1, [product("sample", "2")])
    assert post(client, "mode", mode="auto").status_code == 303
    text = card(page(client))
    assert "Version changed" in text and "before Auto can apply" not in text
    assert "Manual review required" in text


@pytest.mark.parametrize("observed", [True, False])
def test_legacy_manual_only_product_stays_personal(blank, observed):
    config, _, client = setup(blank, "auto", auto_remove="on")
    config = write_web_config(blank, config, WebConfig(removal_grace_days=0))
    item = dict(product("file-name", "1", identity=["file-name", "sample"]), product="sample", inventory=False)
    saved = sync.actions.build_row(item, "Acme", "1")
    write_managed(config, [saved])
    complete(config, 1, [item] if observed else [])
    complete(config, 2)
    complete(config, 3)
    assert managed_rows(config) == [saved]
    assert 'value="remove"' in card(page(client))


@pytest.mark.parametrize("change", ["update", "remove"])
def test_auto_requires_a_recorded_write_even_for_an_exact_import(blank, change):
    config, users, client = setup(blank, "auto", auto_remove="on")
    config = write_web_config(blank, config, WebConfig(removal_grace_days=0))
    original = row("sample", "1")
    write_managed(config, [original])
    for number in (1, 2):
        complete(config, number, [product("sample", "2")] if change == "update" else [])
        reconcile(config)
    assert managed_rows(config) == [original] and not auto_events(users)
    assert f'value="{change}"' in card(page(client))


def import_widget(client, path, source, category="web-server", mode="replace"):
    from test_dashboard_inventory import paste_upload, submit, upload

    url = f"/watch/clients/{path.stem}?name=Acme"
    data = ("asset_id,vendor,product,version,system_id,category\n"
            f"{row('widget', '1.0').asset_id},widget,widget,1.0,{HOST},{category}\n")
    form = upload(client, url, data.encode()) if source == "csv" else paste_upload(client, url, data)
    result = submit(client, url, form, mode=mode, system_id="4", category="5")
    assert result.status_code == 303, result.text
    return url


@pytest.mark.parametrize("source", ["paste", "csv", "restore", "remove-add", "client", "backup"])
@pytest.mark.parametrize("next_change", ["update", "remove"])
def test_human_publication_revokes_auto_even_for_equal_content(blank, source, next_change):
    from cvebeacon import backup

    config, users, client = setup(blank, "auto", auto_remove="on")
    config = write_web_config(blank, config, WebConfig(removal_grace_days=0))
    path = config.inventory_directory / f"{client_key('Acme')}.json"
    original = dict(product("widget", "1.0"), category="web-server")
    complete(config, 1, [original])
    before = managed_rows(config)
    if source == "client":
        archive = client_archive.delete_client(config, path.stem, "Acme", users=users, actor="admin")
        client_archive.restore_client(config, archive, users=users, actor="admin")
    elif source == "backup":
        saved = backup.create(config)
        backup.restore(config, saved.id)
    elif source == "restore":
        url = import_widget(client, path, "paste", "private")
        assert managed_rows(config)[0].category == "private"
        assert change(client, url, "restore", version=versions(path)[0].name.split(".")[1]).status_code == 303
    elif source == "remove-add":
        url = f"/watch/clients/{path.stem}?name=Acme"
        assert change(client, url, "remove", confirm="remove").status_code == 303
        import_widget(client, path, "paste", mode="add")
    else:
        import_widget(client, path, source)
    assert managed_rows(config) == before
    state = sync._read_state(sync.state_path(config, "Acme"), "Acme")
    assert not state["binding"] and not state["entries"][original["asset_id"]]["digest"]
    for number in (2, 3):
        complete(config, number, [product("widget", "2.0")] if next_change == "update" else [])
        reconcile(config)
        assert managed_rows(config) == before


def test_append_retains_only_untouched_auto_rows_and_fails_closed(blank, monkeypatch):
    config, _, client = setup(blank, "auto")
    path = config.inventory_directory / f"{client_key('Acme')}.json"
    complete(config, 1, [product("other", "1")])
    before = managed_rows(config)
    state_path = sync.state_path(config, "Acme")
    saved = read_bytes(state_path)
    replace_bytes = inventory_journal.replace_bytes

    def interrupt(target, data):
        if target.name == inventory_journal.PARTS["sync"]:
            raise OSError
        replace_bytes(target, data)

    from test_dashboard_inventory import paste_upload, submit

    url = f"/watch/clients/{path.stem}?name=Acme"
    data = "asset_id,vendor,product,version\nextra,extra,extra,1\n"
    with monkeypatch.context() as patch:
        patch.setattr(inventory_journal, "replace_bytes", interrupt)
        result = submit(client, url, paste_upload(client, url, data), mode="add")
        assert result.status_code == 503
    assert managed_rows(config) == before and read_bytes(state_path) == saved
    import_widget(client, path, "paste", mode="add")
    assert not sync._read_state(state_path)["binding"]
    complete(config, 2, [product("other", "2"), product("widget", "2")])
    assert [a.version for a in managed_rows(config)] == ["2", "1.0"]


@pytest.mark.parametrize("reverse", [False, True])
def test_auto_covers_a_later_site_in_either_order(blank, reverse):
    config, _, client = setup(blank, "auto")
    second = ("https", "b.test", 443, "/")
    assert save(client, hostname=second[1]).status_code == 303
    sites = {BASE_SITE: True, second: True}
    items = [product("widget", "1.0", site=site) for site in sites]
    if reverse:
        items.reverse()
    complete(config, 1, items[:1], sites=sites)
    complete(config, 2, items, sites=sites)
    complete(config, 3, items[::-1], sites=sites)
    reconcile(config)
    assert {a.system_id for a in managed_rows(config)} == {HOST, "b.test"}
    assert len(managed_rows(config)) == 2


def test_auto_respects_site_less_coverage_on_update(blank):
    config, _, _ = setup(blank, "auto")
    old = row("widget", "1.0")
    shared = replace(old, asset_id="shared", system_id="", version="2.0")
    write_auto_rows(config, [old], personal=[shared])
    complete(config, 1, [product("widget", "2.0")])
    assert managed_rows(config) == [old, shared]


def test_manual_update_cannot_depend_on_a_simultaneous_auto_move(blank):
    config, _, client = setup(blank, "auto")
    assert save(client, path="/about").status_code == 303
    sites = {BASE_SITE: True, PATH_SITE: True}
    moving, manual = row("widget", "2"), row("widget", "1", site=PATH_SITE)
    write_auto_rows(config, [moving], personal=[manual])
    run(config, 1, [product("widget", "3"), product("widget", "2", site=PATH_SITE)], sites=sites)
    current = sync.inspect(config, "Acme")
    assert not current.proposals and moving.asset_id in current.conflicts


def test_changes_explains_manual_count_and_blank_update(blank):
    config, _, client = setup(blank, "auto")
    write_auto_rows(config, [row("auto", "1")], personal=[row("widget", ""), row("older", "1")])
    complete(config, 1, [product("auto", "1"), product("widget", "2.0"), product("older", "1")])
    text = card(page(client))
    assert "2 web inventory rows require manual decisions" in text
    assert "Version not disclosed → 2.0" in text
    assert post(client, "mode", mode="review").status_code == 303
    assert "require manual decisions" not in card(page(client))


@pytest.mark.parametrize("pending", [False, True])
def test_undo_of_interrupted_restore_returns_rows_to_manual_control(blank, monkeypatch, pending):
    from cvebeacon import backup, backup_restore

    config, _, _ = setup(blank, "auto")
    complete(config, 1, [product("widget", "1.0")])
    saved = backup.create(config)
    path = config.inventory_directory / f"{client_key('Acme')}.json"

    def interrupt_current(target, data):
        if target == path:
            raise OSError("publication interrupted")
        web_assets.replace_bytes(target, data)

    with monkeypatch.context() as patch:
        if pending:
            patch.setattr(inventory_journal, "replace_bytes", interrupt_current)
        complete(config, 2, [product("widget", "2.0")])
    assert inventory_journal.pending_exists(path.parent) == pending

    def interrupt(*args, **kwargs):
        raise OSError("interrupted")

    with monkeypatch.context() as patch:
        patch.setattr(update_state, "migrate", interrupt)
        patch.setattr(backup_restore.Folders, "undo", interrupt)
        with pytest.raises(backup.BackupError, match="rollback"):
            backup.restore(config, saved.id)
    safety = backup_restore.pending_restore(config)["safety"]
    assert backup.restore(config, safety)["undo"]
    reconcile(config)
    assert managed_rows(config) == [row("widget", "2.0")]
    complete(config, 3, [product("widget", "3.0")])
    assert managed_rows(config) == [row("widget", "2.0")]
