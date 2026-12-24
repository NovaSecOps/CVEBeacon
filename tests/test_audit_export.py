"""Account audit downloads, including the independent check in the user guide."""

import csv
from contextlib import closing
from datetime import datetime
from html import unescape
import json
from pathlib import Path
import re
import sqlite3
import tracemalloc

import pytest

from cvebeacon import audit_export, cli
from cvebeacon.errors import StateError
from cvebeacon.watch.chain import chain_hash
from cvebeacon.watch.users import UserStore, append_audit_row
from test_backup_managed import assert_private
from test_dashboard_accounts import PASSWORD, accounts, csrf, login
from watch_support import write_config

START, END = "2024-10-01", "2024-12-31"
STAMP = "2024-10-05T00:00:00+00:00"


def test_audit_summaries_keep_the_original_details_and_export(accounts):
    _, users, _, client = accounts
    login(client, "admin")
    cases = [
        ("role_save", "analyst:view,view_audit", "analyst · 2 permissions"),
        ("role_delete", "analyst", "analyst"),
        ("user_edit", "viewer:disabled", "viewer · disabled"),
        ("finding_dismissed finding_reopened", "Asset A · CVE-2026-1234 · #8", "Asset A · CVE-2026-1234 · #8"),
        ("config_save", "product-mappings:changed_lines=2:secrets=0", "Product mappings · 2 lines changed · 0 secrets written"),
        ("job_started job_cancel_requested job_succeeded job_failed job_cancelled job_interrupted",
         "54:backup-create", "#54 · Create backup"),
        ("timer_schedule_update_requested timer_schedule_updated", '{"mode":"interval","every":4,"times":null}', "Every 4 hours"),
        ("schedule_install_requested schedule_installed", '{"command":"watch","times":"07:00,19:00","every":null}', "Watch · 07:00, 19:00"),
        ("backup_create_requested", "new:secrets:omit-managed:compress-state", "Compressed scan history"),
        ("backup_verify_requested backup_restore_requested backup_download_requested backup_download", "backup-1", "backup-1"),
        ("backup_prune", "removed=1", "1 backup"),
        ("update_request", "0.7.0", "0.7.0"),
        ("cve_refresh_requested", "CVE-2026-1234", "CVE-2026-1234"),
        ("client_added web_snapshot_remove", '{"client":"Acme"}', "Acme"),
        ("client_deleted client_restored", '{"client":"Acme","files":1,"key":"abc"}', "Acme · 1 file"),
        ("client_restore_started", "archive-1", "archive-1"),
        ("inventory_saved inventory_removed", '{"client":"Acme","row_count":12,"mode":"replace"}', "Acme · 12 rows"),
        ("web_inventory_sync_mode", '{"client":"Acme","mode":"auto","auto_remove":"off"}', "Acme · Auto · Automatic removal off"),
        ("web_inventory_sync_handover", '{"client":"Acme","asset_ids":["a","b"]}', "Acme · 2 assets"),
        ("web_inventory_sync_ignore web_inventory_sync_keep_version web_inventory_sync_keep_removal web_inventory_sync_reconsider",
         '{"client":"Acme","asset_id":"A-1"}', "Acme · A-1"),
        ("web_asset_add web_asset_change web_asset_remove web_asset_replaced",
         '{"client": "Acme", "host": "example.invalid"}', "Acme · example.invalid"),
        ("web_asset_import", '{"client":"Acme","count":1}', "Acme · 1 site"),
        ("web_report_mark web_report_withdraw", '{"client":"Acme","count":3}', "Acme · 3 products"),
        ("shodan_exposure_enable shodan_exposure_disable", '{"client":"Acme","key":"abc"}', "Acme"),
        ("shodan_exposure_run_start", '{"hosts":1,"status":"started"}', "1 host"),
        ("shodan_exposure_run", '{"hosts":4,"status":"ok","results":3,"errors":0}', "Complete · 4 hosts · 3 results · 0 errors"),
        ("audit_export", "json:2024-10-01:2024-12-31", "JSON · 2024-10-01 · 2024-12-31"),
    ]
    expected = [(name, detail, summary) for group, detail, summary in cases for name in group.split()]
    ids = set()
    with users.transaction() as db:
        for name, detail, _ in expected:
            ids.add(append_audit_row(db, name + ":" + detail, "admin", STAMP, "test", "host"))
    page = client.get("/audit")
    assert page.status_code == 200 and "Other recorded action" not in page.text
    cells = re.findall(r'data-label="What happened"[^>]*>(.*?)</td>', page.text, re.S)
    for cell, (name, detail, summary) in zip(cells[:len(expected)], reversed(expected), strict=True):
        visible, disclosure = unescape(cell).split("<details", 1)
        assert summary in visible and "{" not in visible, name
        assert "<summary>Details</summary>" in disclosure and detail in disclosure
    with client.post("/audit", data={"csrf": csrf(client), "from": START, "to": END, "format": "json"}) as r:
        stored = [row["action"] for row in json.loads(r.data)["rows"] if row["id"] in ids]
    assert stored == [name + ":" + detail for name, detail, _ in expected]


def test_audit_distinguishes_saved_settings_and_remaining_rows(accounts):
    _, users, _, client = accounts
    login(client, "admin")
    name = "North: A · <East>"
    actions = [
        ("inventory_removed", {"client": name, "row_count": 0, "mode": "remove"}),
        ("web_inventory_sync_mode", {"client": name, "mode": "review", "auto_remove": "on"}),
        ("web_inventory_sync_mode", {"client": name, "mode": "off", "auto_remove": "on"}),
        ("web_inventory_sync_mode", {"client": name, "mode": "auto", "auto_remove": "default"}),
    ]
    for action, detail in actions:
        users.record_action(action, username="admin", detail=json.dumps(detail))
    page = client.get("/audit").text
    assert "<East>" not in page
    visible = unescape(re.sub(r"<details\b.*?</details>", "", page, flags=re.S))
    assert f"{name} · 0 rows remaining" in visible
    assert f"{name} · Auto · Automatic removal uses the default" in visible
    for mode in ("Review", "Off"):
        assert f"{name} · {mode} · Automatic removal in Auto mode is on" in visible


def test_audit_does_not_claim_a_queued_job_ran_or_a_role_changed(accounts, monkeypatch):
    _, users, app, client = accounts
    login(client, "admin")
    admin = users.authenticate("admin", PASSWORD)
    for _ in range(2):
        users.save_role("analyst", {"view"}, authorization=admin)
    manager = app.extensions["dashboard_jobs"]
    monkeypatch.setattr(manager, "start_thread", lambda: None)
    job = manager.submit("scan", started_by="admin", argv=["unused"])
    assert manager.store.get(job.id).status == "queued"
    assert manager.cancel(job.id)
    page = client.get("/audit").text
    assert "Job queued" in page and "Job started" not in page
    assert page.count("Role saved") == 2


@pytest.mark.parametrize("action,label", [
    ("config_save:http:23:4", "Configuration changed"),
    ("backup_prune:7", "Expired backup cleanup"),
    ("role_save:viewer:view,,view", "Role saved"),
    ('web_inventory_sync_mode:{"client":"A","mode":"review","auto_remove":"yes"}',
     "Inventory sync settings changed"),
])
def test_audit_does_not_infer_counts_or_settings_from_damaged_details(accounts, action, label):
    _, users, _, client = accounts
    login(client, "admin")
    with users.transaction() as db:
        append_audit_row(db, action, "sample", STAMP, "test", "host")
    page = client.get("/audit")
    cell = re.search(r'data-label="What happened"[^>]*>(.*?)</td>', page.text, re.S)[1]
    visible, details = cell.split("<details", 1)
    assert action.split(":", 1)[1] in unescape(details)
    assert re.sub(r"<[^>]*>", "", visible).strip() == label


def test_audit_shows_when_expiry_removed_nothing(accounts):
    _, users, _, client = accounts
    login(client, "admin")
    assert client.post("/backups/prune", data={"csrf": csrf(client)}).status_code == 303
    assert users.audit_entries()[-1].action == "backup_prune:removed=0"
    page = client.get("/audit").text
    assert "0 backups deleted" in page and "Expired backups deleted" not in page


def test_audit_keeps_other_actions_visible_for_unconvertible_time(accounts):
    _, users, _, client = accounts
    login(client, "admin")
    with users.transaction() as db:
        append_audit_row(db, "logout", "sample", "0001-01-01T00:00:00+01:00", "test", "host")
    page = client.get("/audit")
    assert page.status_code == 200 and "Signed in" in page.text
    assert "0001-01-01T00:00:00+01:00" in page.text


def test_audit_damaged_details_stay_in_disclosures(accounts):
    _, users, _, client = accounts
    login(client, "admin")
    damaged = ["web_asset_add:{bad", "client_deleted:null", "inventory_saved:[]", "role_save:",
               "schedule_installed:" + "[" * 2000, 'web_asset_import:{"count":true,"client":[]}',
               r'client_added:{"client":"\ud800"}', "config_save:bad", "future_action:<script>bad()</script>"]
    with users.transaction() as db:
        for action in damaged:
            append_audit_row(db, action, "sample", STAMP, "test", "host")
    page = client.get("/audit")
    assert page.status_code == 200 and "<script>bad()" not in page.text
    visible = re.sub(r"<details\b.*?</details>", "", page.text, flags=re.S)
    assert "Other recorded action" in visible and visible.count("sample") == len(damaged)
    assert "{bad" not in visible and "future_action" not in visible and "[[" not in visible
    assert "future_action:&lt;script&gt;" in page.text and "{bad" in page.text


def export(config, path, start=START, end=END):
    return cli.main(["--config", str(config.config_path), "users", "export",
                     "--from", start, "--to", end, "--format", path.suffix[1:], "--output", str(path)])


@pytest.fixture
def trail(tmp_path):
    config = write_config(tmp_path)
    users = UserStore(config.watch.users_database, clock=lambda: datetime.fromisoformat(STAMP))
    users.initialize()
    with users.transaction() as db:
        for i, stamp in enumerate((
            "2024-10-01T01:59:59.999999+02:00", "2024-09-30T20:00:00-04:00",
            STAMP, "2024-12-31T23:59:59.999999Z", "2025-01-01T00:00:00+00:00",
        )):
            append_audit_row(db, "add", f"user{i}", stamp, "local", "café", "admin" if i == 2 else None)
    return config, users


def check_guide(tmp_path, monkeypatch):
    guide = (Path(__file__).parents[1] / "docs/USER_GUIDE.md").read_text(encoding="utf-8")
    recipe = guide.split("### Export the account audit", 1)[1].split("```python\n", 1)[1].split("```", 1)[0]
    monkeypatch.chdir(tmp_path)
    exec(recipe, {})


def test_period_and_standalone_check(trail, tmp_path, monkeypatch):
    config, users = trail
    path = tmp_path / "audit.json"
    assert export(config, path) == 0
    assert_private(path)
    data = json.loads(path.read_bytes())
    entries = users.audit_entries()
    assert data["verified"] and data["broken_at"] is None
    assert (data["from"], data["to"], data["timezone"]) == (START, END, "UTC")
    assert [row["id"] for row in data["rows"]] == [2, 3, 4]
    assert data["rows"][0]["previous"] == entries[0].chain
    assert data["rows"][1]["actor"] == "admin"
    assert entries[-1].action == f"audit_export:json:{START}:{END}"
    assert entries[-1].actor is None and users.verify_audit() is None
    check_guide(tmp_path, monkeypatch)
    data["rows"][1]["action"] = "changed"
    path.write_text(json.dumps(data), encoding="utf-8")
    with pytest.raises(ValueError):
        check_guide(tmp_path, monkeypatch)


def test_broken_middle_and_empty_period(trail, tmp_path, monkeypatch):
    config, users = trail
    with users.transaction() as db:
        db.execute("UPDATE cb_user_audit SET action='disable' WHERE id=3")
    path = tmp_path / "audit.json"
    assert export(config, path) == 0
    data = json.loads(path.read_bytes())
    assert data["verified"] is False and data["broken_at"] == 3
    assert data["rows"][1]["action"] == "disable"
    with pytest.raises(ValueError):
        check_guide(tmp_path, monkeypatch)
    empty = tmp_path / "empty.json"
    assert export(config, empty, "2000-01-01", "2000-01-01") == 0
    data = json.loads(empty.read_bytes())
    assert data["rows"] == [] and not data["verified"] and data["broken_at"] == 3


def test_separated_runs_use_actual_predecessors(trail, tmp_path, monkeypatch, capsys):
    config, users = trail
    users.record_action("logout", username="reader")
    path = tmp_path / "audit.json"
    assert export(config, path) == 0
    rows = json.loads(path.read_bytes())["rows"]
    assert rows[-1]["previous"] == users.audit_entries()[4].chain
    check_guide(tmp_path, monkeypatch)
    assert "2 runs" in capsys.readouterr().out


def test_private_csv_literals_and_no_overwrite(trail, tmp_path):
    config, users = trail
    prefixes = "=+-@\t\r"
    with users.transaction() as db:
        for char in prefixes:
            append_audit_row(db, "login", char + "A", STAMP, char + "B", char + "C", char + "D")
    path = tmp_path / "audit.csv"
    assert export(config, path) == 0
    assert_private(path)
    with path.open(encoding="utf-8", newline="") as stream:
        rows = list(csv.DictReader(stream))
    assert len(rows) == 9
    for char, row in zip(prefixes, rows[3:], strict=True):
        assert [row[k] for k in ("username", "os_account", "host", "actor")] == [
            "'" + char + letter for letter in "ABCD"]
    original = path.read_bytes()
    assert export(config, path) == 2 and path.read_bytes() == original
    assert users.audit_entries()[-1].action == f"audit_export:csv:{START}:{END}"


@pytest.mark.parametrize("start", ["2024-02-30", "2025-01-01", "20241001"])
def test_bad_dates_create_no_file(trail, tmp_path, start):
    config, users = trail
    path = tmp_path / "audit.json"
    assert export(config, path, start) == 2
    assert not path.exists() and users.audit_count() == 5


@pytest.mark.parametrize("role", ["admin", "viewer", "custom"])
@pytest.mark.parametrize("kind", ["json", "csv"])
def test_download_permissions_and_same_export(accounts, tmp_path, role, kind):
    config, users, app, client = accounts
    app.extensions["dashboard_users"]._clock = lambda: datetime.fromisoformat("2025-01-03T00:00:00Z")
    if role == "custom":
        proof = users.authenticate("admin", PASSWORD)
        users.save_role("auditor", {"view_audit"}, authorization=proof)
        users.edit_user("reader", role="auditor", disabled=False, authorization=proof)
    name = "admin" if role == "admin" else "reader"
    login(client, name)
    with users.transaction() as db:
        append_audit_row(db, "login", "sample", STAMP, "test", "host")
        db.execute("ALTER TABLE cb_user_audit ADD COLUMN unrelated TEXT DEFAULT 'private-value'")
    form = {"csrf": csrf(client), "from": START, "to": END, "format": kind}
    page = client.get("/audit")
    response = client.post("/audit", data=form)
    if role == "viewer":
        assert page.status_code == response.status_code == 403
        return
    assert "Export" in page.text and "UTC" in page.text
    assert response.status_code == 200 and "attachment" in response.headers["Content-Disposition"]
    assert response.headers["Cache-Control"] == "no-store"
    with response:
        payload = response.data
    assert b"sample" in payload
    for secret in (b"private-value", PASSWORD.encode(), b"scrypt:", form["csrf"].encode()):
        assert secret not in payload
    entry = users.audit_entries()[-1]
    assert entry.actor == name and entry.action == f"audit_export:{kind}:{START}:{END}"
    path = tmp_path / f"audit.{kind}"
    assert export(config, path) == 0 and path.read_bytes() == payload
    assert client.post("/audit", data={**form, "from": "invalid"}).status_code == 400
    assert client.post("/audit", data={**form, "format": "html"}).status_code == 400


def test_page_is_bounded_but_download_includes_every_page(accounts):
    _, users, _, client = accounts
    login(client, "admin")
    with users.transaction() as db:
        for i in range(120):
            append_audit_row(db, "login", f"person-{i}", STAMP, "local", "host")
    page = client.get("/audit")
    assert page.text.index("person-119") < page.text.index("person-60") and "Next" in page.text
    assert "person-0<" not in page.text and "person-0<" in client.get("/audit?page=2").text
    with client.post("/audit", data={"csrf": csrf(client), "from": START, "to": END, "format": "json"}) as r:
        assert len([row for row in r.json["rows"] if row["username"].startswith("person-")]) == 120


@pytest.mark.parametrize("kind", ["json", "csv"])
def test_an_entry_that_looks_like_a_link_or_key_does_not_block_the_export(trail, tmp_path, kind):
    config, users = trail
    with users.transaction() as db:
        append_audit_row(db, "login_failed", "https://example.test/start", STAMP, "local", "host")
        append_audit_row(db, "client_added:Token: Service GmbH", "reader", STAMP, "local", "host")
    path = tmp_path / f"audit.{kind}"
    assert export(config, path) == 0
    saved = path.read_text(encoding="utf-8")
    assert "https://example.test/start" in saved and "Token: Service GmbH" in saved


def test_failed_recording_blocks_download(accounts, monkeypatch):
    _, _, _, client = accounts
    login(client, "admin")

    def fail(*args, **kwargs):
        raise StateError("Cannot record export")

    monkeypatch.setattr(UserStore, "record_action", fail)
    response = client.post("/audit", data={"csrf": csrf(client), "from": START, "to": END, "format": "json"})
    assert response.status_code == 503 and "Content-Disposition" not in response.headers


def test_no_guess_for_unreadable_date(trail, tmp_path):
    config, users = trail
    with users.transaction() as db:
        db.execute("UPDATE cb_user_audit SET at='unknown' WHERE id=2")
    path = tmp_path / "audit.json"
    assert export(config, path) == 2 and not path.exists()


def test_audit_reports_why_it_cannot_select_a_period(accounts):
    _, users, _, client = accounts
    login(client, "admin")
    with users.transaction() as db:
        append_audit_row(db, "login", "sample", "unknown", "test", "host")
    response = client.post("/audit", data={"csrf": csrf(client), "from": START, "to": END, "format": "json"})
    assert response.status_code == 503 and "Content-Disposition" not in response.headers
    assert "users verify" in response.text


def test_unreadable_action_outside_the_period_does_not_hide_other_records(accounts, tmp_path, monkeypatch):
    config, users, app, client = accounts
    login(client, "admin")
    app.extensions["dashboard_users"]._clock = lambda: datetime.fromisoformat("2025-01-03T00:00:00Z")
    with users.transaction() as db:
        damaged = append_audit_row(db, "login", "first", "2024-09-30T23:59:59Z", "local", "host")
        selected = append_audit_row(db, "logout", "second", STAMP, "local", "host")
        db.execute("UPDATE cb_user_audit SET action=CAST(X'80' AS TEXT) WHERE id=?", (damaged,))
    page = client.get("/audit")
    assert page.status_code == 200 and f"Record check failed at row {damaged}" in page.text
    assert "second" in page.text and "Action unreadable" in page.text
    with client.post("/audit", data={"csrf": csrf(client), "from": START, "to": END, "format": "json"}) as r:
        assert r.status_code == 200
        data = r.json
    assert not data["verified"] and data["broken_at"] == damaged
    assert data["rows"][-1]["id"] == selected
    path = tmp_path / "audit.json"
    assert export(config, path) == 0
    assert json.loads(path.read_bytes()) == data
    check_guide(tmp_path, monkeypatch)
    assert export(config, tmp_path / "bad.json", "2024-09-30") == 2


@pytest.mark.parametrize("failure", ["record", "copy"])
def test_failed_export_does_not_leave_an_empty_or_partial_csv(trail, tmp_path, monkeypatch, failure):
    config, users = trail
    path = tmp_path / "audit.csv"

    def fail(*args, **kwargs):
        if failure == "copy":
            args[1].write(b"id,at,action")
            raise OSError("no space")
        raise StateError("cannot record export")

    if failure == "copy":
        monkeypatch.setattr(audit_export, "copyfileobj", fail)
    else:
        monkeypatch.setattr(UserStore, "record_action", fail)
    assert export(config, path) == 2
    assert not path.exists()
    assert users.audit_count() == (6 if failure == "copy" else 5)


def test_verified_snapshot_excludes_a_concurrent_append_and_keeps_long_values(trail, tmp_path, monkeypatch):
    config, users = trail
    with closing(sqlite3.connect(users.path)) as db:
        assert db.execute("PRAGMA journal_mode=WAL").fetchone()[0] == "wal"
    detail = "café" * 50_000
    with users.transaction() as db:
        append_audit_row(db, "long:" + detail, "reader", STAMP, "local", "host")
    write = audit_export._write

    def append_then_write(*args):
        users.record_action("logout", username="concurrent")
        write(*args)

    monkeypatch.setattr(audit_export, "_write", append_then_write)
    path = tmp_path / "audit.json"
    assert export(config, path) == 0
    data = json.loads(path.read_bytes())
    assert data["verified"] and data["rows"][-1]["action"] == "long:" + detail
    assert users.audit_entries()[-2].username == "concurrent" and users.verify_audit() is None
    check_guide(tmp_path, monkeypatch)


def test_large_verified_export_has_bounded_memory(tmp_path):
    config = write_config(tmp_path)
    users = UserStore(config.watch.users_database)
    users.initialize()

    def records():
        previous = ""
        for i in range(1, 200_001):
            row = dict(id=i, action="login", username="reader", at=STAMP, os_account="local", host="host")
            previous = chain_hash(previous, row)
            yield {**row, "chain": previous}

    with users.transaction() as db:
        db.executemany("INSERT INTO cb_user_audit(id, action, username, at, os_account, host, chain) "
                       "VALUES (:id, :action, :username, :at, :os_account, :host, :chain)", records())
    path = tmp_path / "large.json"
    tracemalloc.start()
    try:
        assert export(config, path) == 0
        assert tracemalloc.get_traced_memory()[1] < 12 * 1024 * 1024
    finally:
        tracemalloc.stop()
    with path.open("rb") as stream:
        assert b'"verified":true' in stream.readline().replace(b" ", b"")
        assert sum(line.count(b'"id"') for line in stream) == 200_000
