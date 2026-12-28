"""Restore publication, concurrent dashboard reads and interrupted folder swaps."""

from contextlib import closing
import errno
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys

import pytest

from cvebeacon import backup, backup_restore, cli, dashboard, inventory_journal, update_state, web_assets, web_inventory_sync
from cvebeacon.dashboard_jobs import build_command
from cvebeacon.managed_inventory import client_key, encode_records
from cvebeacon.models import Asset
from cvebeacon.private_storage import private_directory
from cvebeacon.watch.users import UserStore
from test_backup import _accounts, _login, _submit, _wait, _job_id, seed, values
from test_backup_create_managed import CLIENT, CURRENT, KEY, expected_sources, populate_managed, write
from test_backup_managed_safety import _stage_pending_change
from test_dashboard_watch import csrf
from watch_support import write_config

ROOTS = ("inventories", "web-assets", "web-inventory")


def example(tmp_path):
    cfg = write_config(tmp_path, inventory=False)
    seed(cfg)
    for role in ROOTS:
        write(tmp_path / role / CURRENT, b"saved")
    saved = backup.create(cfg)
    for role in ROOTS:
        (tmp_path / role / CURRENT).write_bytes(b"live")
    with closing(sqlite3.connect(cfg.database_path)) as db, db:
        db.execute("DELETE FROM backup_sentinel")
    return cfg, saved


def check(cfg, restored):
    for role in ROOTS:
        assert (cfg.database_path.parent / role / CURRENT).read_bytes() == (b"saved" if restored else b"live")
    assert values(cfg.database_path) == (["state original"] if restored else [])


@pytest.mark.parametrize("surface", ["cli", "dashboard"])
def test_all_files_and_preview(tmp_path, surface, capsys, monkeypatch):
    cfg = write_config(tmp_path, inventory=False)
    seed(cfg)
    _accounts(cfg)
    populate_managed(cfg)
    run = "b" * 32
    state = {**web_inventory_sync._initial_state(KEY), "binding": "a" * 64, "run": run, "confirmed": run}
    for name in (f"{KEY}.web-sync", f"{KEY}.{KEY}.web-sync"):
        write(cfg.inventory_directory / name, json.dumps(state).encode())
    write(cfg.inventory_directory / f"{KEY}.client", b'{"name":"Example client","contact":"","notes":""}')
    saved = backup.create(cfg)
    expected = expected_sources(cfg)
    for name in expected:
        (tmp_path / name).write_bytes(b"new")
    for label in ("Other client", "Second client"):
        key = web_assets.client_key(label)
        write(cfg.inventory_directory / f"{key}.client",
              json.dumps(dict(name=label, contact="", notes="")).encode())
    for name in ("inventories/custom.csv", "web-assets/ca.pem", "web-inventory/custom.json",
                 "web-inventory/custom.json.manifest.json"):
        expected[name] = write(tmp_path / name, b"local").read_bytes()
    if surface == "dashboard":
        app = dashboard.create_app(cfg)
        browser = app.test_client()
        _login(browser, "admin")
        preview = browser.get(f"/backups/?restore={saved.id}").text
        job_id = _job_id(_submit(browser, "/backups/restore", confirm=saved.id, backup_id=saved.id))
        _wait(app, job_id)
        detail = browser.get(f"/operations/jobs/{job_id}").text.split("<pre>")[0]
    else:
        prompts = []
        monkeypatch.setattr("builtins.input", lambda question: prompts.append(question) or "yes")
        assert cli.main(["--config", str(cfg.config_path), "backup", "restore", saved.id]) == 0
        preview = prompts[0]
        detail = capsys.readouterr().out
    assert "Other client" in preview and "Second client" in preview and "2 clients" in preview
    assert "new detection" in preview and str(tmp_path / "restore-kept") in detail and "4 carried over" in detail
    actual = expected_sources(cfg)
    assert actual.keys() == expected.keys()
    for name, data in actual.items():
        if name.endswith(".web-sync") and ".archive" not in name:
            restored = json.loads(data)
            assert restored.pop("confirmed_at") and restored == {**state, "binding": ""}
        else:
            assert data == expected[name]
    assert backup.verify(cfg, saved.id).valid


@pytest.mark.parametrize("mode", ["included", "failed", "legacy", "opt-out"])
def test_pending_is_preserved(tmp_path, mode):
    cfg = write_config(tmp_path, inventory=False)
    seed(cfg)
    _accounts(cfg)
    if mode == "failed":
        write(cfg.inventory_directory / inventory_journal.PARTS["sync"])
    saved = backup.create(cfg, include_managed=mode != "legacy")
    current, part, marker, data = _stage_pending_change(cfg)
    pending = {p.name: p.read_bytes() for p in (part, marker)}
    result = backup.restore(cfg, saved.id, include_managed=mode != "opt-out")
    kept = tmp_path / "restore-kept" / result["safety"] / "inventories"
    assert all((kept / name).read_bytes() == content for name, content in pending.items())
    assert marker.exists() == (mode != "included")
    assert not current.exists()


@pytest.mark.parametrize("mode", ["included", "legacy", "opt-out", "update"])
def test_pending_save_of_several_clients_is_preserved(tmp_path, mode):
    data_dir = tmp_path / "data"
    data_dir.mkdir(mode=0o700)
    cfg = write_config(data_dir, inventory=False)
    seed(cfg)
    _accounts(cfg)
    snapshot = tmp_path / "snapshot"
    if mode == "update":
        snapshot.mkdir(mode=0o700)
        update_state.backup(cfg, data_dir, snapshot)
    else:
        saved = backup.create(cfg, include_managed=mode != "legacy")
    directory = cfg.inventory_directory
    private_directory(directory, owner_only=True)
    users = UserStore(cfg.watch.users_database)
    with users.transaction() as db:
        for name in ("East", "West"):
            key = client_key(name)
            rows = encode_records([Asset("asset-" + name, "Example", "Widget", "1", client=name)])
            inventory_journal.stage_change(directory, db, users, "admin", "inventory_saved", key, {"client": name},
                                           {"current": (directory / f"{key}.json", rows)}, batch=True)
    pending = directory / inventory_journal.MARKER
    files = {p.relative_to(directory): p.read_bytes() for p in pending.rglob("*") if p.is_file()}
    assert len(files) == 4
    if mode == "update":
        update_state.restore(cfg, data_dir, snapshot)
    else:
        backup.restore(cfg, saved.id, include_managed=mode != "opt-out")
    kept = next((data_dir / "restore-kept").iterdir()) / "inventories"
    assert {p.relative_to(kept): p.read_bytes() for p in kept.rglob("*") if p.is_file()} == files


@pytest.mark.parametrize("uppercase", [False, True] if os.name == "nt" else [False])
def test_detector_contention_and_damage(tmp_path, capsys, uppercase):
    contract = pytest.importorskip("cvebeacon_extensions.contract")
    cfg, saved = example(tmp_path)
    output = tmp_path / "web-inventory" / CURRENT
    if uppercase:
        with contract.output_lock(output):
            pass
        lock = output.with_name(CURRENT + ".lock")
        lock.rename(lock.with_name(lock.name.upper()))
        assert lock.name.upper() in os.listdir(output.parent)
    with contract.output_lock(output):
        with pytest.raises(backup.BackupError, match="Web detector holds an output lock"):
            backup.restore(cfg, saved.id)
        check(cfg, False)
    (saved.path / "m000001.bin").unlink()
    with pytest.raises(backup.BackupError, match="--no-managed"):
        backup.restore(cfg, saved.id)
    argv = ["--config", str(cfg.config_path), "backup", "restore", saved.id, "--yes", "--no-managed"]
    assert cli.main(argv) == 0
    assert values(cfg.database_path) == ["state original"]
    assert (cfg.inventory_directory / CURRENT).read_bytes() == b"live"
    (saved.path / "config.toml").write_bytes(b"broken")
    assert cli.main(argv) == 2
    assert "--no-managed" in build_command(cfg, "backup-restore", backup_id=saved.id, include_managed=False)


@pytest.mark.parametrize("role", ROOTS)
def test_killed_between_renames_then_retry(tmp_path, role, capsys):
    cfg, saved = example(tmp_path)
    local = write(tmp_path / role / "custom.pem", b"private input")
    script = """
import sys
from pathlib import Path
from cvebeacon import backup
from cvebeacon.config import load_config
config = load_config(sys.argv[1])
real = Path.rename
def pause(path, target):
    result = real(path, target)
    if path == config.database_path.parent / sys.argv[3]:
        print("between", flush=True)
        sys.stdin.readline()
    return result
Path.rename = pause
backup.restore(config, sys.argv[2])
"""
    with subprocess.Popen([sys.executable, "-c", script, str(cfg.config_path), saved.id, role],
                          stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True) as child:
        try:
            assert child.stdout.readline().strip() == "between"
        finally:
            child.kill()
            child.wait(timeout=20)
    assert cli.main(["--config", str(cfg.config_path), "backup", "list"]) == 0
    warning = "".join(capsys.readouterr()[:2])
    assert f"backup restore {saved.id}" in warning and str(cfg.config_path) in warning
    earlier = next((tmp_path / "restore-kept").iterdir())
    result = backup.restore(cfg, saved.id)
    check(cfg, True)
    assert local.read_bytes() == b"private input"
    assert result["safety"] != earlier.name and backup.verify(cfg, earlier.name).valid
    assert (tmp_path / result["kept"] / role / CURRENT).read_bytes() == b"live"
    assert not backup_restore.warning(cfg)


def test_absent_and_discovery(tmp_path):
    cfg = write_config(tmp_path, inventory=False)
    seed(cfg)
    saved = backup.create(cfg)
    live = write(cfg.inventory_directory / CURRENT)
    result = backup.restore(cfg, saved.id)
    assert not live.parent.exists()
    kept = tmp_path / "restore-kept" / result["safety"]
    with closing(sqlite3.connect(kept / "private.db")) as db, db:
        db.execute("CREATE TABLE t(x)")
    assert kept / "private.db" not in update_state.databases(cfg, tmp_path)
    assert backup.create(cfg).databases == 2


@pytest.mark.parametrize("surface", ["cli", "dashboard"])
@pytest.mark.parametrize("phase", ["prepare", "marker", *ROOTS, "database", "finish"])
def test_requests_during_restore(tmp_path, monkeypatch, surface, phase):
    cfg, saved = example(tmp_path)
    _accounts(cfg)
    app = dashboard.create_app(cfg)
    browser = app.test_client()
    _login(browser, "admin")
    token = csrf(browser, "/inventory")
    current, part, marker, data = _stage_pending_change(cfg)
    seen = []

    def requests():
        seen.append(phase)
        assert [j["operation"] for j in backup._active_jobs(cfg)] == (["backup-restore"] if surface == "dashboard" else [])
        assert browser.get("/inventory").status_code == 200
        assert browser.get("/inventory/unassigned/download").status_code == (409 if phase == "marker" else 404)
        assert browser.post("/web-assets/run", data={
            "csrf": token, "client": CLIENT, "action": "web-plan"}).status_code == (400 if phase in ("prepare", "finish") else 503)
        assert [j["operation"] for j in backup._active_jobs(cfg)] == (["backup-restore"] if surface == "dashboard" else [])

    original = Path.rename
    def rename(path, target):
        result = original(path, target)
        if path == tmp_path / phase:
            requests()
        return result

    monkeypatch.setattr(Path, "rename", rename)
    if phase not in ROOTS:
        owner, method = {
            "prepare": (backup_restore.Folders, "prepare"),
            "marker": (backup_restore.Folders, "mark"),
            "database": (backup, "_replace_staged"),
            "finish": (backup_restore.Folders, "finish"),
        }[phase]
        real = getattr(owner, method)

        def pause(*args, **kwargs):
            result = real(*args, **kwargs)
            if not seen:
                requests()
            return result
        monkeypatch.setattr(owner, method, pause)
    if surface == "dashboard":
        # Run the submitted command synchronously to pause it at exact publication boundaries.
        manager = app.extensions["dashboard_jobs"]
        monkeypatch.setattr(manager, "submit", manager.store.create)
        response = browser.post("/backups/restore", data=dict(csrf=token, backup_id=saved.id, confirm=saved.id))
        job = manager.store.get(_job_id(response))
        assert manager.store.mark_running(job.id)
        monkeypatch.setenv("CVEBEACON_DASHBOARD_JOB", str(job.id))
        argv = list(job.argv[job.argv.index("--config"):])
    else:
        argv = ["--config", str(cfg.config_path), "backup", "restore", saved.id, "--yes"]
    assert cli.main(argv) == 0
    assert seen == [phase]
    check(cfg, True)
    kept = next((tmp_path / "restore-kept").iterdir()) / "inventories"
    assert (kept / (current.name if phase == "prepare" else part.name)).read_bytes() == data


@pytest.mark.parametrize("exception", [KeyboardInterrupt, OSError])
@pytest.mark.parametrize("phase", ["prepare", "mark", *range(6), "database", "migrate", "finish"])
def test_fault_at_publication(tmp_path, monkeypatch, phase, exception):
    cfg, saved = example(tmp_path)
    owner, method = {
        "prepare": (backup_restore.Folders, "prepare"),
        "mark": (backup_restore.Folders, "mark"),
        "database": (backup, "_replace_staged"),
        "migrate": (update_state, "migrate"),
        "finish": (backup_restore.Folders, "finish"),
    }.get(phase, (Path, "rename"))
    real = getattr(owner, method)
    calls = []

    def interrupt(*args, **kwargs):
        result = real(*args, **kwargs)
        calls.append(True)
        if len(calls) == (phase + 1 if isinstance(phase, int) else 1):
            raise exception(errno.ENOSPC, "disk full")
        return result

    monkeypatch.setattr(owner, method, interrupt)
    with pytest.raises(KeyboardInterrupt if exception is KeyboardInterrupt else backup.BackupError):
        backup.restore(cfg, saved.id)
    check(cfg, phase == "finish")
    assert not backup_restore.warning(cfg)


@pytest.mark.parametrize("exception", [KeyboardInterrupt, OSError])
@pytest.mark.parametrize("failure", ["database", "folders", "marker"])
def test_rollback_interruption_keeps_marker_and_allows_retry(tmp_path, monkeypatch, exception, failure):
    cfg, saved = example(tmp_path)
    def fail(*args):
        raise OSError("migration")
    def interrupt(*args, **kwargs):
        raise exception()
    with monkeypatch.context() as patch:
        patch.setattr(update_state, "migrate", fail)
        owner, method = {"database": (backup, "_rollback"), "folders": (backup_restore.Folders, "undo"),
                         "marker": (backup_restore.Folders, "finish")}[failure]
        patch.setattr(owner, method, interrupt)
        with pytest.raises(backup.BackupError, match="rollback"):
            backup.restore(cfg, saved.id)
    assert saved.id in backup_restore.warning(cfg)
    backup.restore(cfg, saved.id)
    check(cfg, True)
    assert not backup_restore.warning(cfg)


def test_refuse_nonempty_recreated_destination(tmp_path, monkeypatch):
    cfg, saved = example(tmp_path)
    original = Path.rename
    def rename(path, target):
        result = original(path, target)
        if path == cfg.inventory_directory and target.name == "inventories":
            write(path / "extra", b"reader")
        return result
    monkeypatch.setattr(Path, "rename", rename)
    with pytest.raises(backup.BackupError, match="previous state"):
        backup.restore(cfg, saved.id)
    check(cfg, False)
    assert [p.read_bytes() for p in (tmp_path / "restore-kept").rglob("extra")] == [b"reader"]


def test_pending_on_updater_restore(tmp_path, capsys):
    data_dir = tmp_path / "data"
    data_dir.mkdir(mode=0o700)
    cfg = write_config(data_dir, inventory=False)
    seed(cfg)
    _accounts(cfg)
    snapshot = tmp_path / "snapshot"
    snapshot.mkdir(mode=0o700)
    update_state.backup(cfg, data_dir, snapshot)
    _, part, marker, data = _stage_pending_change(cfg)
    previous = marker.read_bytes()
    update_state.restore(cfg, data_dir, snapshot)
    kept = next((data_dir / "restore-kept").iterdir()) / "inventories"
    assert (kept / part.name).read_bytes() == data
    assert (kept / marker.name).read_bytes() == previous
    assert "restore-kept" in capsys.readouterr().err


def test_detector_cannot_publish_across_marker(tmp_path):
    contract = pytest.importorskip("cvebeacon_extensions.contract")
    cfg, saved = example(tmp_path)
    web_assets.replace_bytes(tmp_path / ".restore-pending", b"{}")
    with pytest.raises(contract.ExtensionError, match="restore"):
        with contract.output_lock(tmp_path / "web-inventory" / CURRENT):
            pytest.fail("extension admitted a publisher")


def test_damaged_users_refuse_before_swapping(tmp_path):
    cfg, saved = example(tmp_path)
    cfg.watch.users_database.write_bytes(b"damaged" * 100)
    with pytest.raises(backup.BackupError):
        backup.restore(cfg, saved.id)
    check(cfg, False)
    assert cfg.watch.users_database.read_bytes() == b"damaged" * 100


def test_dashboard_opt_out_and_warning(tmp_path):
    cfg, saved = example(tmp_path)
    _accounts(cfg)
    app = dashboard.create_app(cfg)
    browser = app.test_client()
    _login(browser, "admin")
    (saved.path / "m000001.bin").unlink()
    token = csrf(browser, "/backups/")
    write(cfg.inventory_directory / inventory_journal.PARTS["profile"], b"unfinished")
    response = browser.post("/backups/restore", data=dict(
        csrf=token, confirm=saved.id, backup_id=saved.id, omit_managed="yes"))
    job = _wait(app, _job_id(response))
    assert "--no-managed" in job.argv
    assert "unfinished" in job.message and "without managed data" in job.message
    assert (cfg.inventory_directory / CURRENT).read_bytes() == b"live"


def test_failed_folder_move(tmp_path, monkeypatch):
    cfg, saved = example(tmp_path)
    original = Path.rename
    def busy(path, target):
        if path == tmp_path / "web-assets":
            raise PermissionError("busy")
        return original(path, target)
    monkeypatch.setattr(Path, "rename", busy)
    with pytest.raises(backup.BackupError, match="previous state restored"):
        backup.restore(cfg, saved.id)
    check(cfg, False)


def test_local_input_conflict_and_nested_ca(tmp_path):
    cfg = write_config(tmp_path, inventory=False)
    seed(cfg)
    write(cfg.inventory_directory / CURRENT, b"saved")
    write(tmp_path / "web-assets" / CURRENT, b"saved")
    saved = backup.create(cfg)
    from dataclasses import replace
    from cvebeacon.config import InventoryConfig
    live = write(cfg.inventory_directory / CURRENT, b"local")
    cfg = replace(cfg, inventory=InventoryConfig(live))
    ca = write(tmp_path / "web-assets" / "certs" / "ca.pem", b"ca")
    with pytest.raises(backup.BackupError, match="move.*--no-managed"):
        backup.restore(cfg, saved.id)
    assert live.read_bytes() == b"local"
    assert ca.read_bytes() == b"ca"
    result = backup.restore(replace(cfg, inventory=None), saved.id)
    assert live.read_bytes() == b"saved"
    assert (tmp_path / result["kept"] / "inventories" / CURRENT).read_bytes() == b"local"
    assert ca.read_bytes() == b"ca"


def test_restore_marker_on_status_surfaces_and_prune(tmp_path, monkeypatch, capsys):
    from dataclasses import replace
    from test_backup import delay

    cfg = write_config(tmp_path, inventory=False)
    seed(cfg)
    _accounts(cfg)
    saved = backup.create(cfg)
    safety = backup.create(cfg)
    delay(saved, 30)
    delay(safety, 30)
    backup_restore.Folders(cfg, saved, safety, {"status": "included"}).mark()
    from html import unescape
    from cvebeacon.restore_marker import command
    expected = "A restore did not finish. Run it again: " + command(cfg, "backup", "restore", saved.id)
    browser = dashboard.create_app(cfg).test_client()
    _login(browser, "admin")
    assert expected in unescape(browser.get("/backups/").text)
    monkeypatch.setattr(cli, "_schedule_check", lambda: "ok")
    monkeypatch.setattr(dashboard, "serve", lambda *args, **kwargs: None)
    for action in ("list", "doctor", "serve"):
        args = ["backup", "list"] if action == "list" else [action]
        cli.main(["--config", str(cfg.config_path), *args])
        assert expected in capsys.readouterr().err
    policy = replace(cfg, backup=replace(cfg.backup, keep_min=0))
    assert not backup.prune(policy)["removed"]


def test_pending_copy_completed_by_reader(tmp_path, monkeypatch):
    cfg, saved = example(tmp_path)
    current, part, marker, data = _stage_pending_change(cfg)
    copy = backup_restore._copy

    def finish(source, target, *args):
        if source == marker:
            inventory_journal.recover(cfg.inventory_directory, cfg.watch.users_database)
        return copy(source, target, *args)

    monkeypatch.setattr(backup_restore, "_copy", finish)
    backup.restore(cfg, saved.id, include_managed=False)
    assert current.read_bytes() == data and not marker.exists() and not part.exists()


def test_refuse_failed_core_safety(tmp_path, monkeypatch):
    cfg, saved = example(tmp_path)
    def full(*args):
        raise OSError(errno.ENOSPC, "disk full")
    monkeypatch.setattr(backup, "copy_sqlite", full)
    with pytest.raises(backup.BackupError):
        backup.restore(cfg, saved.id)
    check(cfg, False)
    assert not backup_restore.warning(cfg)


def test_failed_kept_parent_cannot_clean_unrelated_tree(tmp_path, monkeypatch):
    cfg, saved = example(tmp_path)
    unrelated = tmp_path / "elsewhere"
    unrelated.mkdir()
    (tmp_path / "restore-kept").symlink_to(unrelated, target_is_directory=True)
    real = backup._create
    sentinels = []
    def add_tree(*args, **kwargs):
        safety = real(*args, **kwargs)
        sentinels.append(write(unrelated / safety.id / ".new" / "sentinel", b"keep"))
        return safety
    monkeypatch.setattr(backup, "_create", add_tree)
    with pytest.raises(backup.BackupError):
        backup.restore(cfg, saved.id)
    assert sentinels[0].read_bytes() == b"keep"


def test_restore_in_both_date_directions_and_limit_client_preview(tmp_path):
    cfg, older = example(tmp_path)
    for index in range(12):
        label = f"Customer {index:02}"
        key = web_assets.client_key(label)
        write(cfg.inventory_directory / f"{key}.client",
              json.dumps(dict(name=label, contact="", notes="")).encode())
    additional = "Web only"
    write(tmp_path / "web-assets" / (web_assets.client_key(additional) + ".json"),
          json.dumps(dict(client=additional, assets=[])).encode())
    newer = backup.create(cfg)
    preview = backup.preview(cfg, older.id)
    assert "13 clients" in preview and preview.count("Customer ") + preview.count(additional) == 10
    newer_tree = expected_sources(cfg)
    backup.restore(cfg, older.id)
    check(cfg, True)
    backup.restore(cfg, newer.id)
    assert expected_sources(cfg) == newer_tree
    check(cfg, False)


def test_pending_part_disappears_during_copy(tmp_path, monkeypatch):
    cfg, saved = example(tmp_path)
    current, part, marker, data = _stage_pending_change(cfg)
    copy = backup_restore._copy

    def finish(source, target, *args):
        if source == part:
            inventory_journal.recover(cfg.inventory_directory, cfg.watch.users_database)
            raise backup.BackupError("source changed")
        return copy(source, target, *args)

    monkeypatch.setattr(backup_restore, "_copy", finish)
    backup.restore(cfg, saved.id, include_managed=False)
    assert current.read_bytes() == data and not marker.exists() and not part.exists()


def test_pending_recovery_cannot_straddle_inventory_rename(tmp_path, monkeypatch):
    cfg, saved = example(tmp_path)
    _stage_pending_change(cfg)
    original = Path.rename
    excluded = []

    def rename(source, target):
        if source == cfg.inventory_directory:
            with closing(sqlite3.connect(cfg.watch.users_database, timeout=0)) as db, db:
                try:
                    db.execute("BEGIN IMMEDIATE")
                except sqlite3.OperationalError as exc:
                    excluded.append(exc.sqlite_errorcode == sqlite3.SQLITE_BUSY)
        return original(source, target)
    monkeypatch.setattr(Path, "rename", rename)
    backup.restore(cfg, saved.id)
    assert excluded == [True]
