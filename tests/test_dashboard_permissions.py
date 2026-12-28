"""The dashboard guide's access rules, independent of the Flask decorators."""

from datetime import datetime
from functools import cache
from pathlib import Path
import re
import subprocess
import sys
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from cvebeacon import backup, cli, dashboard, dashboard_jobs, dashboard_ops, dashboard_update, scheduling, state, web_assets
from cvebeacon.managed_inventory import UNASSIGNED_KEY, client_key
from cvebeacon.watch.permissions import PERMISSIONS
from cvebeacon.watch.store import WatchStore
from cvebeacon.watch.users import BOOTSTRAP
from test_client_archive import removed, restore_form, write_client
from test_dashboard_accounts import PASSWORD, csrf, login
from test_dashboard_channel_wizard import form_values, required_values
from test_dashboard_config import form
from test_dashboard_decisions import inventory, observation, request_data
from test_dashboard_inventory import _review_form, general_upload, upload
from test_dashboard_operations import fake_scheduler
from test_dashboard_rule_builder import page_form
from test_dashboard_watch import record
from test_web_assets_import import fields, preview
from test_web_assets_inventory import confirmation, save_products, write_managed
from test_web_assets_reported import PRODUCTS
from watch_support import NOW, dashboard_users, write_config


# Each value is (GET, POST). A space means both permissions are required.
VIEW = "view"
MANAGE = "view manage_inventory"
EDIT = {
    "watch": "edit_watch", "sources": "edit_sources", "rules": "edit_rules",
    "channels": "edit_channels", "notifications": "edit_channels", "reporting": "edit_reporting",
    "inventory": "edit_inventory", "product-mappings": "edit_inventory",
    "dashboard": "edit_dashboard", "http": "edit_http", "system": "edit_system", "backup": "edit_system",
}
ROLLBACK = "view " + " ".join(sorted(set(EDIT.values())))
ROUTES = {
    "/static/<path:filename>": ("public", None),
    "/healthz": ("public", None),
    "/bootstrap": ("public", "public"),  # Local, empty store only.
    "/login": ("public", "public"),
    "/logout": (None, "self"),
    "/account": ("self", "self"),
    "/users": ("manage_users", "manage_users"),
    "/users/<username>": ("manage_users", "manage_users"),
    "/roles": ("admin", "admin"),
    "/audit": ("view_audit", "view_audit"),
    "/": (VIEW, None),
    "/findings": (VIEW, None),
    "/findings/dismissal": (VIEW, None),
    "/findings/decision": (None, "view dismiss_findings"),
    "/findings/contact": (None, "view report"),
    "/assets": (VIEW, None),
    "/asset": (VIEW, None),
    "/history": (VIEW, None),
    "/event/<int:event_id>": (VIEW, None),
    "/sources": (VIEW, None),
    "/query": ("run", "view run"),
    "/reports": ("run", "view run"),
    "/watch": (VIEW, None),
    "/watch/events": (VIEW, None),
    "/watch/cves": (VIEW, None),
    "/watch/cve/<cve_id>": (VIEW, None),
    "/watch/cve/<cve_id>/refresh": (None, "run"),
    "/watch/cve/<cve_id>/report": (None, "report"),
    "/watch/cve/<cve_id>/unreport": (None, "report"),
    "/watch/cve/<cve_id>/statement": ("statement", "statement"),
    "/watch/reported": (VIEW, None),
    "/watch/reported/export": ("view_audit", None),
    "/watch/clients": (VIEW, None),
    "/watch/clients/progress": (VIEW, None),
    "/watch/clients/inventory-template": (VIEW, None),
    "/watch/clients/add": (MANAGE, MANAGE),
    "/watch/clients/<key>": (VIEW, None),
    "/watch/clients/<key>/download": (VIEW, None),
    "/watch/clients/<key>/upload": (None, MANAGE),
    "/watch/clients/<key>/review": (None, MANAGE),
    "/watch/clients/<key>/inventory": (None, MANAGE),
    "/watch/clients/<key>/delete": (None, MANAGE),
    "/watch/clients/removed": (MANAGE, None),
    "/watch/clients/removed/<archive>": (MANAGE, None),
    "/watch/clients/removed/restore": (None, MANAGE),
    "/inventory": (VIEW, None),
    "/inventory/add": (MANAGE, MANAGE),
    "/inventory/upload": (None, MANAGE),
    "/inventory/review": (None, MANAGE),
    "/inventory/unassigned": (VIEW, None),
    "/inventory/unassigned/download": (VIEW, None),
    "/inventory/unassigned/inventory": (None, MANAGE),
    "/web-assets": (VIEW, None),
    "/web-assets/overview": (VIEW, None),
    "/web-assets/sites": (VIEW, None),
    "/web-assets/detection": (VIEW, None),
    "/web-assets/products": (VIEW, None),
    "/web-assets/changes": (VIEW, None),
    "/web-assets/report": (VIEW, None),
    "/web-assets/report/export": (VIEW, None),
    "/web-assets/import-template": (VIEW, None),
    "/web-assets/save": (None, "manage_web_assets"),
    "/web-assets/import/preview": (None, "manage_web_assets"),
    "/web-assets/import/save": (None, "manage_web_assets"),
    "/web-assets/<key>/exposure": (VIEW, "view manage_web_assets"),
    "/web-assets/run": (None, "run"),
    "/web-assets/products/check": (None, "view run"),
    "/web-assets/reported": (None, "report"),
    "/web-assets/inventory/sync": (None, MANAGE),
    "/web-assets/inventory/preview": (None, MANAGE),
    "/web-assets/inventory/save": (None, MANAGE),
    "/operations/": (VIEW, None),
    "/operations/jobs": (VIEW, None),
    "/operations/jobs/<int:job_id>": (VIEW, None),
    "/operations/jobs/<int:job_id>/cancel": (None, "run"),
    "/operations/run": (None, "run"),
    "/operations/retry": (None, "retry"),
    "/operations/test": (None, "test_channel"),
    "/operations/channels/<name>/test": (VIEW, "test_channel"),
    "/operations/channels/<name>/test/<int:job_id>": (VIEW, None),
    "/operations/schedule": ("manage_schedule", None),
    "/operations/schedule/install": (None, "manage_schedule"),
    "/operations/schedule/pause": (None, "manage_schedule"),
    "/operations/schedule/resume": (None, "manage_schedule"),
    "/operations/schedule/remove": (None, "manage_schedule"),
    "/config/": (VIEW, None),
    **{"/config/" + section: ("view " + edit, "view " + edit) for section, edit in EDIT.items()},
    "/config/channels/new": ("view edit_channels", None),
    "/config/channels/new/<kind>": ("view edit_channels", "view edit_channels"),
    "/config/backups": (ROLLBACK, ROLLBACK),
    "/updates/": (VIEW, None),
    "/updates/check": (None, "admin"),
    "/updates/request": (None, "admin"),
    "/updates/remove": (None, "admin"),
    "/backups/": (VIEW, None),
    "/backups/create": (None, "admin"),
    "/backups/verify": (None, "admin"),
    "/backups/restore": (None, "admin"),
    "/backups/download": (None, "admin"),
    "/backups/prune": (None, "admin"),
}


def check_route_table(app):
    expected = {(path, method): set(policy.split()) for path, pair in ROUTES.items()
                for method, policy in zip(("GET", "POST"), pair) if policy}
    actual = {}
    for rule in app.url_map.iter_rules():
        view = app.view_functions[rule.endpoint]
        automatic = {"OPTIONS"} if rule.provide_automatic_options else set()
        if "GET" in rule.methods:
            automatic.add("HEAD")
        assert automatic <= rule.methods, rule.rule
        for method in rule.methods - automatic:
            key = rule.rule, method
            assert key in expected, f"Add {method} {rule.rule} and its documented permission to ROUTES"
            assert key not in actual, f"Duplicate {method} {rule.rule}"
            policy = "public" if rule.endpoint == "static" else getattr(view, "dashboard_permissions", {}).get(method)
            actual[key] = {policy} if isinstance(policy, str) else set(policy or ())
    assert actual == expected


CVE = "CVE-2026-1234"
CHANNEL = """
[watch.channels.canarymail]
type = "smtp"
host = "example.invalid"
from = "alerts@example.com"
to = ["reader@example.com"]
"""
SETTINGS = """
[dashboard]
client_contacts = true
[sources]
cisa_kev_enabled = false
eu_kev_enabled = false
vulncheck_enabled = false
[update]
enabled = true
"""


def accounts(app):
    """Reuse logins across rows, with a different non-admin role for each set."""
    users = app.extensions["dashboard_users"]
    admin = users.authenticate("admin", PASSWORD)
    users.save_role("empty", set(), authorization=admin)
    users.add("target", role="empty", password=PASSWORD)
    users.add("second", is_admin=True, password=PASSWORD, authorization=admin)

    @cache
    def browser(grants, variant=""):
        client = app.test_client()
        if grants is None:
            return client, csrf(client, "/login")
        if grants == "admin" and variant and variant[0] == "/account":
            name = "disposable"
            users.add(name, is_admin=True, password=PASSWORD, authorization=admin)
        elif isinstance(grants, str):
            name = grants
        else:
            name = f"member{len(users.users())}"
            users.save_role(name, grants, authorization=admin)
            users.add(name, role=name, password=PASSWORD)
        login(client, name)
        return client, csrf(client)

    return browser


def make_app(tmp_path, monkeypatch, mode):
    class FixedClock(datetime):
        @classmethod
        def now(cls, tz=None):
            return NOW.astimezone(tz)

    monkeypatch.setattr(dashboard, "datetime", FixedClock)
    monkeypatch.setattr(state, "_timestamp", lambda: NOW.isoformat())
    monkeypatch.setattr(cli, "_run_query", lambda config, assets: [observation()])
    monkeypatch.setattr(dashboard_update, "check", lambda config: {})
    monkeypatch.setattr(dashboard_update, "unsupported_reason", lambda: None)
    monkeypatch.setattr(scheduling.platform, "system", lambda: "Linux")
    monkeypatch.setattr(dashboard_ops, "UPDATE_POLICY_PATH", tmp_path / "absent")
    if mode == "core":
        for package in ("cvebeacon_extensions", "cvebeacon_automation"):
            monkeypatch.setitem(sys.modules, package, None)
        assert not web_assets.companion_available()

    config = write_config(tmp_path, inventory=mode != "watch", enabled=mode != "inventory",
                          channels=CHANNEL, extra=SETTINGS)
    config.config_path.chmod(0o600)
    if config.inventory:
        inventory(config)
    users = dashboard_users(config)
    users.add("admin", password=PASSWORD, is_admin=True, authorization=BOOTSTRAP)
    app = dashboard.create_app(config)
    app.extensions["dashboard_schedule_runner"] = fake_scheduler({})[0]
    # Exercise the real submission path but never start a child or send a notification.
    monkeypatch.setattr(app.extensions["dashboard_jobs"], "start_thread", lambda: None)
    return config, app


def seed_observations(config):
    state.StateStore(config.database_path).record_scan([observation()], channels=("canaryscan",))
    WatchStore(config.watch.database).apply_view_policy(config.watch.sources)
    WatchStore(config.watch.database).upsert_nvd(
        [record(CVE, description="Canarycatalog")], catalogs=config.watch.sources)


def seed(config, app):
    users = app.extensions["dashboard_users"]
    seed_observations(config)
    jobs = app.extensions["dashboard_jobs"].store
    job = jobs.create("notify-test", "admin", ["demo", "watch", "notify", "test", "canarymail"])
    jobs.finish(job.id, "succeeded", exit_code=0, message="Canaryresult")
    retained = config.config_path.parent / ".config.toml.backups"
    retained.mkdir(mode=0o700)
    web_assets.replace_bytes(retained / "20260101T120000000000Z-0123456789abcdef.toml",
                             config.config_path.read_bytes())
    allowlist, _ = web_assets.paths(config, "Acme")
    web_assets.save_allowlist(allowlist, {"client": "Acme", "assets": [
        {"hostname": "a.example", "scheme": "https", "port": 443, "path": "/",
         "authorized_by": "admin", "authorized_at": NOW.isoformat()}]})
    save_products(config, PRODUCTS)
    archive = removed(config, users, "Old", current=False, history=0, sync=0)
    return {
        "/static/<path:filename>": "/static/dashboard.css",
        "/findings/dismissal": f"/findings/dismissal?asset=a&advisory={CVE}",
        "/asset": "/asset?asset_id=a",
        "/watch/clients/removed/<archive>": "/watch/clients/removed/" + archive,
        "/web-assets/<key>/exposure": f"/web-assets/{web_assets.client_key('Acme')}/exposure",
        "/web-assets/report/export": "/web-assets/report/export?client=Acme&format=json",
    }


def example_url(rule, samples):
    return (samples.get(rule, rule).replace("<username>", "target").replace("<cve_id>", CVE)
            .replace("<int:event_id>", "1").replace("<int:job_id>", "1")
            .replace("<name>", "canarymail").replace("<kind>", "smtp")
            .replace("<key>", client_key("Sample")))


PRODUCT = {"vendor": "Acme", "product": "Widget", "version": "1"}
PASTE = {"pasted_rows": "asset_id,vendor,product,version\nb,Acme,Widget,1\n", "paste_format": "csv"}


def post_form(rule, url, client, config, index, backup_id):
    """Supply ordinary forms, including session-bound previews for the second steps."""
    app = client.application
    name = f"Example{index}"
    if rule.startswith("/config/"):
        page = client.get(url)
        assert page.status_code == 200
        if rule.endswith("/<kind>"):
            values = required_values("smtp", index=1)
            values.pop("g1_password_new", None)
            return url, {**form_values(page.text, "preview"), **values}
        return url, page_form(page.text) if rule == "/config/rules" else form(page.text)
    if rule == "/findings/decision":
        return url, request_data(client)
    if rule == "/findings/contact":
        from test_dashboard_decisions import form as finding_form
        take = finding_form(client.get("/findings"), "taken")
        if index:
            return url, take
        assert client.post(url, data=take).status_code == 303
        return url, finding_form(client.get("/findings"), "cleared")
    if rule.endswith("/review"):
        page = general_upload(client) if rule == "/inventory/review" else upload(client, url.removesuffix("/review"))
        return url, _review_form(page, "preview", "add", "2", {})
    if rule.endswith("/inventory"):
        prepare_list(config, rule)
        page = client.get(url.removesuffix("/inventory"))
        revision = re.search(r'name="revision" value="([^"]+)"', page.text)[1]
        return url, {"action": "remove", "revision": revision, "confirm": "remove"}
    if rule.endswith("/delete"):
        key, _ = write_client(config, "Retire" + name, current=False, history=0, sync=0)
        return rule.replace("<key>", key), {"confirm_name": "Retire" + name}
    if rule == "/watch/clients/removed/restore":
        label = "Former" + name
        archive = removed(config, app.extensions["dashboard_users"], label, current=False, history=0, sync=0)
        return url, restore_form(client, archive, label)
    if rule == "/web-assets/products/check":
        page = client.get("/web-assets/products?client=Acme&tech=Alpha&site=a.example")
        key = re.search(r'href="/query\?client=Acme&amp;web=([^"]+)"', page.text)[1]
        return f"{url}?client=Acme&web={key}&asset={PRODUCTS[0]['asset_id']}", {}
    if rule == "/web-assets/import/save":
        # Obtain the real preview before simulating loss of the companion on save.
        with pytest.MonkeyPatch.context() as patch:
            patch.setattr(web_assets, "companion_available", lambda: True)
            page = preview(client, "hostname\nsite.example.com\n", name)
        assert page.status_code == 200
        return url, {**fields(page.text), "attest": "yes"}
    if rule == "/web-assets/inventory/save":
        page = client.post("/web-assets/inventory/preview", data={
            "csrf": csrf(client), "client": "Acme", "action": "selected", "pick": PRODUCTS[index]["asset_id"]})
        return url, confirmation(page)
    if rule.endswith("/cancel"):
        job = app.extensions["dashboard_jobs"].store.create("scan", "admin", ["demo", "scan"])
        return rule.replace("<int:job_id>", str(job.id)), {}
    if rule.startswith("/operations/schedule/"):
        runner, _ = fake_scheduler({})
        app.extensions["dashboard_schedule_runner"] = runner
        command = "watch" if config.watch.enabled else "scan"
        if not rule.endswith("/install"):
            scheduling.install(scheduling.make_plan(config.config_path, 4, command=command), run=runner)
            if rule.endswith("/resume"):
                scheduling.set_paused(config, True, run=runner)
        return url, {"mode": "interval", "every": "4", "command": command, "confirm": "remove"}
    if rule.startswith("/backups/"):
        return url, {"backup_id": backup_id, "confirm": backup_id}
    return url, {
        "/bootstrap": {"username": "first", "password": PASSWORD},
        "/login": {"username": "target", "password": PASSWORD},
        "/logout": {},
        "/account": {"action": "logout_all"},
        "/users": {"username": "new" + name, "password": PASSWORD, "role": "empty"},
        "/users/<username>": {"action": "unlock"},
        "/roles": {"action": "save", "name": "custom"},
        "/audit": {"from": "2026-01-01", "to": "2026-01-02", "format": "json"},
        "/query": PRODUCT,
        "/reports": {"format": "json"},
        "/watch/cve/<cve_id>/refresh": {},
        "/watch/cve/<cve_id>/report": {"confirm": CVE},
        "/watch/cve/<cve_id>/unreport": {},
        "/watch/cve/<cve_id>/statement": {"template": "builtin"},
        "/watch/clients/add": {"name": "New" + name},
        "/watch/clients/<key>/upload": PASTE,
        "/inventory/add": PRODUCT,
        "/inventory/upload": {**PASTE, "client": "", "new_client": ""},
        "/web-assets/save": {"client": "Site" + name, "action": "add", "version": "new",
                             "hostname": "test.example.com", "scheme": "https", "port": "443",
                             "path": "/", "max_redirects": "2", "attest": "yes"},
        "/web-assets/import/preview": {"client": name, "csv_text": "hostname\nsite.example.com\n"},
        "/web-assets/<key>/exposure": {"action": "disable"},
        "/web-assets/run": {"client": "Acme", "action": "web-plan"},
        "/web-assets/reported": {"client": "Acme", "action": "mark", "pick": PRODUCTS[0]["asset_id"]},
        "/web-assets/inventory/sync": {"client": "Acme", "action": "mode", "mode": "review"},
        "/web-assets/inventory/preview": {"client": "Acme", "action": "selected", "pick": PRODUCTS[0]["asset_id"]},
        "/operations/run": {"operation": "watch-notify" if config.watch.enabled else "scan"},
        "/operations/retry": {"operation": "watch-retry-failed"},
        "/operations/test": {"channel": "canarymail"},
        "/operations/channels/<name>/test": {},
        "/updates/check": {},
        "/updates/request": {"version": "1.2.3"},
        "/updates/remove": {"version": "1.2.3"},
    }[rule]


def actors(policy):
    required = frozenset(policy.split()) & PERMISSIONS
    yield "admin", "admin", True
    yield "only", "second" if policy == "admin" else required, True
    yield "others", PERMISSIONS - required, policy in {"self", "public"}
    yield "none", frozenset(), policy in {"self", "public"}
    yield "anonymous", None, policy == "public"
    if len(required) > 1:
        for missing in sorted(required):
            yield "missing " + missing, PERMISSIONS - {missing}, False


def expected_post(rule, config):
    if rule == "/updates/remove":
        return 400, ""  # These installations have no old program folder.
    if rule == "/bootstrap":
        return 403, ""
    if rule == "/reports" and not config.inventory:
        return 400, "No inventory is set up yet."
    if not config.watch.enabled:
        if rule in {"/operations/retry", "/operations/test", "/operations/channels/<name>/test"}:
            return 400, "watch mode is disabled"
        if rule.endswith("/refresh"):
            return 400, "The request was not accepted"
    if not web_assets.companion_available() and rule in {
        "/web-assets/run", "/web-assets/save", "/web-assets/import/preview", "/web-assets/import/save",
    }:
        return 400, "optional Extensions package"
    if rule.startswith("/config/") or rule in {
        "/query", "/reports", "/audit", "/findings/decision", "/updates/request",
        "/watch/cve/<cve_id>/statement", "/inventory/add", "/inventory/upload", "/inventory/review",
        "/watch/clients/<key>/upload", "/watch/clients/<key>/review", "/web-assets/import/preview",
        "/web-assets/inventory/preview", "/backups/download",
    }:
        return 200, ""
    return 303, ""


def exercise(config, browser, rule, url, method, policy, backup_id):
    posting = method == "POST"
    content_type = "multipart/form-data" if rule.startswith("/web-assets/import/") else None
    for index, (who, grants, allowed) in enumerate(actors(policy)):
        # These actions change the session, so give each case a fresh login.
        rotating = posting and rule in {"/login", "/logout", "/account"}
        client, token = browser(grants, (rule, who) if rotating else "")
        path, data, message = url, {}, ""
        if not allowed:
            expected = 303 if grants is None else 403
        elif posting:
            path, data = post_form(rule, url, client, config, index, backup_id)
            expected, message = expected_post(rule, config)
        else:
            expected = {"/bootstrap": 403, "/web-assets/overview": 302}.get(rule, 200)
        if not posting:
            with client.head(path) as head:
                assert head.status_code == expected and not head.data, ("HEAD", rule, who)
                if expected == 303:
                    assert head.location == "/login"
        if not posting or ROUTES[rule][0] is None:
            options = client.options(path)
            if grants is None and policy != "public":
                assert options.status_code == 303 and options.location == "/login", rule
            elif rule in {"/inventory/upload", "/watch/clients/<key>/upload"} and not allowed:
                # The upload guard runs before the request body is parsed, on every method.
                assert options.status_code == 403
            else:
                assert options.status_code == 200 and not options.data, ("OPTIONS", rule, who)
                assert {m for m, p in zip(("GET", "POST"), ROUTES[rule]) if p} <= set(options.allow)
        if posting:
            data = data.copy()
            data.pop("csrf", None)
            if who == "admin":
                assert client.post(path, data=data, content_type=content_type).status_code == 400, rule
                # GET on dual-method routes is already covered by its own row.
                if ROUTES[rule][0] is None:
                    # 'restore' also matches the archive detail rule as an invalid ID.
                    status = 400 if rule == "/watch/clients/removed/restore" else 405
                    assert client.get(path).status_code == status, rule
            data["csrf"] = token
        with client.open(path, method=method, data=data, content_type=content_type, buffered=True) as response:
            case = method, rule, who, response.status_code, response.location
            assert response.status_code == expected, case
            if message:
                assert message in response.text, case
            if expected == 303:
                to_login = not allowed or rule in {"/logout", "/account"}
                assert response.location and (response.location == "/login") == to_login, case
            if expected == 302:
                assert response.location == "/web-assets"


def prepare_list(config, rule):
    if rule.startswith("/inventory/unassigned"):
        web_assets.replace_bytes(config.inventory_directory / f"{UNASSIGNED_KEY}.json",
                                 b'[{"asset_id":"loose","vendor":"Acme","product":"Device","version":"1"}]')
    else:
        write_client(config, "Sample", history=0, sync=0)


@pytest.mark.parametrize("mode", ["both", "watch", "inventory", "core"])
def test_dashboard_permissions(tmp_path, monkeypatch, mode):
    config, app = make_app(tmp_path, monkeypatch, mode)
    check_route_table(app)
    browser = accounts(app)
    samples = seed(config, app)
    backup_id = backup.create(config, include_managed=False).id

    def plan(args, **kwargs):
        assert args[-1] == "--plan" and "cvebeacon_extensions" in args
        return subprocess.CompletedProcess(args, 0, b"", b"")

    monkeypatch.setattr(web_assets, "subprocess", SimpleNamespace(
        run=plan, DEVNULL=subprocess.DEVNULL, TimeoutExpired=subprocess.TimeoutExpired))
    # Create active lists only for the actions that need one, after testing Watch alone.
    needs_list = {"/findings/decision", "/findings/contact", "/watch/clients/<key>/download", "/watch/clients/<key>/inventory",
                  "/inventory/unassigned/download", "/inventory/unassigned/inventory", "/web-assets/inventory/save"}
    write_client(config, "Sample", current=False, history=0, sync=0)
    for rule in sorted(ROUTES, key=lambda path: path in needs_list):
        if rule == "/findings/decision" and not config.inventory:
            write_managed(config, [observation().asset], "Example")
        if rule in {"/watch/clients/<key>/download", "/inventory/unassigned/download"}:
            prepare_list(config, rule)
        url = example_url(rule, samples)
        for method, policy in zip(("GET", "POST"), ROUTES[rule]):
            if not policy:
                continue
            if rule.endswith("/refresh") and not config.watch.enabled:
                # The disabled Watch action and a form error both render a generic 400.
                with patch.object(dashboard_jobs, "build_command", wraps=dashboard_jobs.build_command) as build:
                    exercise(config, browser, rule, url, method, policy, backup_id)
                assert [call.args[1] for call in build.call_args_list] == ["watch-refresh"] * 2
                assert all(job.operation != "watch-refresh" for job in app.extensions["dashboard_jobs"].store.recent(20))
            else:
                exercise(config, browser, rule, url, method, policy, backup_id)


@pytest.mark.parametrize("change", ["disable", "role", "password", "permissions"])
@pytest.mark.parametrize("method", ["GET", "POST"])
def test_next_request_after_account_change(tmp_path, monkeypatch, change, method):
    _, app = make_app(tmp_path, monkeypatch, "both")
    users = app.extensions["dashboard_users"]
    admin = users.authenticate("admin", PASSWORD)
    users.save_role("custom", {"view", "run"}, authorization=admin)
    users.add("worker", password=PASSWORD, role="custom")
    client = app.test_client()
    login(client, "worker")
    token = csrf(client)
    assert client.get("/operations/jobs").status_code == 200
    if change == "disable":
        users.disable("worker", authorization=admin)
    elif change == "role":
        users.edit_user("worker", role="viewer", disabled=False, authorization=admin)
    elif change == "password":
        users.set_password("worker", PASSWORD + " changed", authorization=admin)
    else:
        users.save_role("custom", set(), authorization=admin)

    response = (client.get("/operations/jobs") if method == "GET" else
                client.post("/operations/run", data={"operation": "scan", "csrf": token}))
    if change == "permissions":
        assert response.status_code == 403
        assert client.get("/account").status_code == 200
    else:
        assert response.status_code == 303 and response.location == "/login"
    assert not app.extensions["dashboard_jobs"].store.recent(1)


def test_mixed_pages(tmp_path, monkeypatch):
    config, app = make_app(tmp_path, monkeypatch, "watch")
    browser = accounts(app)
    seed_observations(config)
    users = app.extensions["dashboard_users"]
    users.record_action("canaryaudit", username="Canaryaccount", actor="Canaryactor")
    jobs = app.extensions["dashboard_jobs"].store
    normal = jobs.create("watch-sync", "admin", ["demo"])
    jobs.finish(normal.id, "succeeded", exit_code=0, message="Canarynormal")
    web_assets.replace_bytes(Path(normal.log_path), b"Canarypubliclog")
    private = jobs.create("backup-create", "Canaryowner", ["demo"])
    jobs.finish(private.id, "succeeded", exit_code=0, message="Canarybackup")
    web_assets.replace_bytes(Path(private.log_path), b"Canarylog")
    current = jobs.create("watch-refresh", "Canaryactive", ["demo"])

    # A control with no record of its own gets a distinctive word in its URL.
    # Inspect the page body separately so sidebar links cannot satisfy a check.
    @app.url_defaults
    def mark_link(endpoint, values):
        values["area"] = "sample-" + endpoint

    monkeypatch.setitem(dashboard_ops.OPERATION_LABELS, "watch-retry-failed", "Canaryretry")

    pages = {
        "/": {
            "canaryscan": VIEW, "canarymail": VIEW, "sample-operations.index": "run",
            "sample-operations.schedule": "manage_schedule", "sample-config_editor.rules": "edit_rules",
            "sample-operations.channel_test_form": "test_channel",
            "sample-client_inventory.inventory_add": "manage_inventory", "sample-backups.index": "admin",
        },
        "/watch/cves": {"Canarycatalog": VIEW},
        "/watch/cves?q=CVE-2026-9876": {
            "CVE-2026-9876": VIEW, "sample-watch.refresh_cve": "run", "sample-operations.run_job": "run",
        },
        f"/watch/cve/{CVE}": {
            "Canarycatalog": VIEW, "sample-watch.refresh_cve": "run", "sample-operations.run_job": "run",
            "sample-watch.report_cve": "report", "sample-watch.statement": "statement",
        },
        "/operations/": {
            "Canaryactive": VIEW, "sample-operations.schedule": "manage_schedule",
            "sample-operations.run_job": "run", "Canaryretry</button>": "retry",
            "Send test to canarymail": "test_channel",
        },
        "/config/": {
            **{"sample-config_editor." + key + '"': edit for key, edit in EDIT.items()},
            "sample-config_editor.channel_wizard": "edit_channels",
            "sample-config_editor.backups": ROLLBACK, "0 retries": "edit_http",
            "1 channel": "edit_channels", "Secure cookies off": "edit_dashboard",
        },
        "/audit": {"canaryaudit": "view_audit", "Canaryaccount": "view_audit", "Canaryactor": "view_audit"},
        "/operations/jobs": {"Canarynormal": VIEW, "Canaryowner": VIEW, "Canarybackup": "admin"},
        f"/operations/jobs/{normal.id}": {"Canarynormal": VIEW, "Canarypubliclog": VIEW},
        f"/operations/jobs/{private.id}": {"Canaryowner": VIEW, "Canarybackup": "admin", "Canarylog": "admin"},
        f"/operations/jobs/{current.id}": {
            "Canaryactive": VIEW, "sample-operations.cancel_job": "run", "sample-operations.run_job": "run",
        },
    }
    for path, areas in pages.items():
        required = "view_audit" if path == "/audit" else VIEW
        roles = ["admin", PERMISSIONS, frozenset(), frozenset({required}), PERMISSIONS - {required}]
        roles.extend(frozenset({required, *policy.split()}) for policy in sorted(set(areas.values()))
                     if policy not in {required, "admin"})
        for role in roles:
            client, _ = browser(role)
            grants = PERMISSIONS if role == "admin" else role
            page = client.get(path)
            assert page.status_code == (200 if required in grants else 403), (path, role)
            main = page.text.split('<main id="content"', 1)[1].split("</main>", 1)[0]
            seen = {word for word in areas if word in main}
            expected = {word for word, policy in areas.items() if required in grants
                        and (role == "admin" or set(policy.split()) <= grants)}
            assert seen == expected, (path, role)
            if role != "admin":
                assert "Canarybackup" not in page.text and "Canarylog" not in page.text


def test_default_operator_needs_schedule_permission(tmp_path, monkeypatch):
    _, app = make_app(tmp_path, monkeypatch, "both")
    app.extensions["dashboard_users"].add("operator", role="operator", password=PASSWORD)
    client = app.test_client()
    login(client, "operator")
    page = client.get("/operations/")
    assert page.status_code == 200 and 'action="/operations/run"' in page.text
    assert client.get("/operations/schedule").status_code == 403
    response = client.post("/operations/schedule/remove", data={"csrf": csrf(client), "confirm": "remove"})
    assert response.status_code == 403
    guide = (Path(__file__).resolve().parents[1] / "docs" / "USER_GUIDE.md").read_text(encoding="utf-8")
    assert "`manage_schedule`" in guide
