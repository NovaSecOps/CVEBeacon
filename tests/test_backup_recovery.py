"""Recovery boundaries, retention and restore scope."""

import errno
import json
import os
from dataclasses import replace
from pathlib import Path
import shutil
import sqlite3
import stat

import pytest

from cvebeacon import backup, backup_restore as folders, cli, dashboard, inventory_journal
from cvebeacon import managed_inventory, shodan_internetdb, update_state, web_assets
from cvebeacon.config import InventoryConfig
from cvebeacon.dashboard_jobs import JobManager, JobStore
from cvebeacon.errors import ConfigurationError
from test_backup import _accounts, _login, delay, manifest, seed, values, write_manifest
from test_backup_create_managed import CURRENT, write
from test_backup_restore_managed import check, example
from test_backup_write_safety import secret_config
from watch_support import write_config


def fail(*args, **kwargs):
    raise OSError(errno.ENOSPC, "full")


def interrupt(cfg, saved, monkeypatch, *, include=True, after=1):
    """Leave a real marker and renamed trees, as after process loss."""
    move = folders._move
    calls = []

    def stop(source, target):
        move(source, target)
        calls.append(source)
        if len(calls) == after:
            fail()

    with monkeypatch.context() as patch:
        patch.setattr(folders, "_move", stop)
        patch.setattr(folders.Folders, "undo", fail)
        if not include:
            patch.setattr(update_state, "migrate", fail)
            patch.setattr(backup, "_rollback", fail)
        with pytest.raises(backup.BackupError, match="rollback"):
            backup.restore(cfg, saved.id, include_managed=include)
    return folders.pending_restore(cfg)["safety"]


@pytest.mark.parametrize("include", [False, True])
@pytest.mark.parametrize("choice", ["same", "other", "safety"])
def test_repeat_interruption_then_choose_scope(tmp_path, monkeypatch, include, choice):
    cfg, saved = example(tmp_path)
    local = write(cfg.inventory_directory / "custom.pem", b"local")
    other = backup.create(cfg)
    first = interrupt(cfg, saved, monkeypatch, after=1)
    latest = interrupt(cfg, saved, monkeypatch, after=3)
    assert latest != first
    target = {"same": saved.id, "other": other.id, "safety": first}[choice]
    result = backup.restore(cfg, target, include_managed=include)
    assert local.read_bytes() == b"local"
    assert not folders.warning(cfg)
    for role in folders.ROOTS:
        expected = b"saved" if include and choice == "same" else b"live"
        assert (tmp_path / role / CURRENT).read_bytes() == expected
    assert values(cfg.database_path) == (["state original"] if choice == "same" else [])
    assert result["original"] == first


def test_retry_failure_names_both_folders_and_keeps_marker(tmp_path, monkeypatch):
    cfg, saved = example(tmp_path)
    first = interrupt(cfg, saved, monkeypatch)
    monkeypatch.setattr(folders, "_move", fail)
    with pytest.raises(backup.BackupError) as error:
        backup.restore(cfg, saved.id, include_managed=False)
    assert str(tmp_path / folders.KEPT / first / "inventories") in str(error.value)
    assert str(cfg.inventory_directory) in str(error.value)
    assert folders.pending_restore(cfg)["safety"] == first


def test_recover_original_absence_and_recreated_folder(tmp_path, monkeypatch):
    cfg, saved = example(tmp_path)
    shutil.rmtree(cfg.inventory_directory)
    first = interrupt(cfg, saved, monkeypatch)
    kept = tmp_path / folders.KEPT / first
    write(kept / "replaced-inventories" / "note", b"prior")
    backup.restore(cfg, saved.id, include_managed=False)
    assert not cfg.inventory_directory.exists()
    assert (kept / "replaced-inventories" / "note").read_bytes() == b"prior"
    assert [p.read_bytes() for p in kept.rglob(CURRENT)] == [b"saved"]


def test_warning_repeats_scope_and_locates_store(tmp_path, monkeypatch):
    cfg, saved = example(tmp_path)
    interrupt(cfg, saved, monkeypatch, include=False)
    other = replace(cfg, backup=replace(cfg.backup, directory=tmp_path / "elsewhere"))
    assert f"backup restore {saved.id} --no-managed" in folders.warning(other)
    assert backup.backup_path(other, saved.id) == saved.path
    backup.restore(other, saved.id, include_managed=False)
    assert backup.backup_root(other) == other.backup.directory


@pytest.mark.parametrize("action", ["create", "scheduled", "prune", "restore"])
def test_unreadable_marker_blocks_changes(tmp_path, action):
    cfg, saved = example(tmp_path)
    delay(saved, 30)
    marker = write(tmp_path / folders.MARKER, b"{")
    cfg = replace(cfg, backup=replace(cfg.backup, keep_min=0))
    if action == "prune":
        result = backup.prune(cfg)
        assert not result["removed"]
        message = result["warning"]
    else:
        with pytest.raises(backup.BackupError) as error:
            if action == "restore":
                backup.restore(cfg, saved.id)
            else:
                backup.create(cfg, created_by=action)
        message = str(error.value)
    assert "restore-kept" in message and ".restore-pending" in message and "remove" in message
    assert saved.path.exists() and marker.read_bytes() == b"{"


def test_pending_marker_stops_capture_and_all_deletions(tmp_path, monkeypatch):
    cfg, saved = example(tmp_path)
    other = backup.create(cfg)
    delay(other, 30)
    interrupt(cfg, saved, monkeypatch)
    cfg = replace(cfg, backup=replace(cfg.backup, keep_min=0))
    with pytest.raises(backup.BackupError, match=saved.id):
        backup.create(cfg, created_by="scheduled")
    result = backup.prune(cfg)
    assert result["removed"] == [] and saved.id in result["warning"]
    assert other.path.exists()


def test_job_submission_rechecks_marker_after_insert(tmp_path, monkeypatch):
    cfg, saved = example(tmp_path)
    manager = JobManager(cfg, None)
    monkeypatch.setattr(manager, "start_thread", lambda: None)
    create = manager.store.create

    def insert(*args):
        job = create(*args)
        write(tmp_path / folders.MARKER, b"{")
        return job

    monkeypatch.setattr(manager.store, "create", insert)
    with pytest.raises(ConfigurationError, match="restore"):
        manager.submit("backup-create", started_by="admin", argv=[], audit=False)
    assert not manager.store.recent()
    job = manager.submit("backup-restore", started_by="admin", argv=[saved.id], audit=False)
    assert manager.store.active() == (job,)


def test_restore_rechecks_jobs_after_marker(tmp_path, monkeypatch):
    cfg, saved = example(tmp_path)
    store = JobStore(backup.jobs_database(cfg).parent)
    store.initialize()
    mark = folders.Folders.mark

    def enqueue(plan):
        mark(plan)
        store.create("backup-create", "admin", [])

    monkeypatch.setattr(folders.Folders, "mark", enqueue)
    with pytest.raises(backup.BackupError, match="dashboard jobs are active"):
        backup.restore(cfg, saved.id)
    assert len(store.active()) == 1
    assert not folders.warning(cfg)
    check(cfg, False)


def test_staged_job_history_is_interrupted(tmp_path):
    cfg = write_config(tmp_path, inventory=False)
    store = JobStore(backup.jobs_database(cfg).parent)
    job = store.create("backup-create", "admin", [])
    store.mark_running(job.id)
    store.create("backup-verify", "admin", [])
    saved = backup.create(cfg)
    store.fail_interrupted()
    result = backup.restore(cfg, saved.id)
    assert not store.active()
    assert all(row.status == "failed" and "stopped" in row.message for row in store.recent())
    assert backup.verify(cfg, saved.id).valid
    backup.restore(cfg, result["safety"])


@pytest.mark.parametrize("boundary", ["unlink", "cleanup", "release"])
@pytest.mark.parametrize("exception", [KeyboardInterrupt, OSError])
def test_late_errors_report_committed_restore(tmp_path, monkeypatch, boundary, exception, capsys):
    cfg, saved = example(tmp_path)
    owner, method = {"unlink": (Path, "unlink"), "cleanup": (folders.Folders, "cleanup"),
                     "release": (backup.OperationLock, "release")}[boundary]
    original = getattr(owner, method)

    def stop(obj, *args, **kwargs):
        result = original(obj, *args, **kwargs)
        if boundary != "unlink" or obj.name == folders.MARKER:
            raise exception()
        return result

    with monkeypatch.context() as patch:
        patch.setattr(owner, method, stop)
        assert cli.main(["--config", str(cfg.config_path), "backup", "restore", saved.id, "--yes"]) == (
            130 if exception is KeyboardInterrupt else 2)
    check(cfg, True)
    safety = backup.list_backups(cfg)[0]
    message = capsys.readouterr().err
    assert f"restored {saved.id}" in message and f"restore-kept/{safety.id}" in message
    assert "before publication" not in message and not folders.warning(cfg)


@pytest.mark.parametrize("action", ["create", "restore"])
def test_result_output_failure_names_saved_copy(tmp_path, action, monkeypatch, capsys):
    cfg, saved = example(tmp_path)
    output = print

    def broken(*args, **kwargs):
        if str(args[0]).startswith(("created ", "restored ")):
            raise OSError("output unavailable")
        output(*args, **kwargs)

    monkeypatch.setattr("builtins.print", broken)
    extra = [saved.id, "--yes"] if action == "restore" else []
    assert cli.main(["--config", str(cfg.config_path), "backup", action, *extra]) == 2
    assert backup.list_backups(cfg)[0].id in capsys.readouterr().err


def test_retry_mark_failure_does_not_claim_rollback(tmp_path, monkeypatch):
    cfg, saved = example(tmp_path)
    first = interrupt(cfg, saved, monkeypatch)
    monkeypatch.setattr(web_assets, "replace_bytes", fail)
    with pytest.raises(backup.BackupError) as error:
        backup.restore(cfg, saved.id)
    assert "incomplete" not in str(error.value) and "restore-kept/" in str(error.value)
    assert folders.pending_restore(cfg)["safety"] == first


def test_refused_folder_explains_why(tmp_path):
    cfg, saved = example(tmp_path)
    cfg.inventory_directory.rename(tmp_path / "old")
    write(cfg.inventory_directory, b"file")
    with pytest.raises(backup.BackupError, match="real folder"):
        backup.restore(cfg, saved.id)


def policy(cfg, count=1):
    return replace(cfg, backup=replace(cfg.backup, keep_min=count, retention_days=1))


@pytest.mark.parametrize("problem", ["database", "read", "newer", "role", "managed", "short"])
def test_retention_uses_verified_parts(tmp_path, monkeypatch, problem):
    cfg, old = example(tmp_path)
    if problem == "newer":
        with sqlite3.connect(cfg.database_path) as db:
            db.execute("UPDATE schema_info SET version=version+1")
    if problem == "role":
        cfg.database_path.unlink()
    new = backup.create(cfg, include_managed=problem != "managed")
    delay(old, 30)
    delay(new, 30)
    if problem in ("database", "read", "short"):
        (old.path / "m000001.bin").unlink()
        row = next(row for row in manifest(new)["databases"] if row["exists"])
        (new.path / row["backup"]).unlink()
    if problem == "read":
        digest = backup.digest

        def read(path):
            if path.parent == old.path:
                raise OSError(errno.EIO, "read")
            return digest(path)

        monkeypatch.setattr(backup, "digest", read)
    result = backup.prune(policy(cfg, 2 if problem == "short" else 1))
    assert old.path.exists()
    if problem in ("read", "short"):
        assert not result["removed"] and new.id in result["warning"]
    if problem in ("role", "managed"):
        assert new.path.exists()


def test_prune_counts_disappeared_directory_as_removed(tmp_path, monkeypatch):
    cfg, saved = example(tmp_path)
    delay(saved, 30)
    remove = shutil.rmtree

    def removed(path):
        remove(path)
        fail()

    monkeypatch.setattr(shutil, "rmtree", removed)
    assert backup.prune(policy(cfg, 0))["removed"] == [saved.id]


@pytest.mark.parametrize("operation", ["create", "restore", "update"])
def test_staging_files_never_become_databases(tmp_path, operation):
    cfg, saved = example(tmp_path)
    files = [write(tmp_path / f".backup-{kind}-a1b2c3_d", cfg.database_path.read_bytes())
             for kind in ("db", "config", "secret")]
    unrelated = write(tmp_path / ".backup-db-personal.txt", b"local")
    if operation == "update":
        assert not set(files).intersection(update_state.databases(cfg, tmp_path))
        return
    if operation == "restore":
        result = backup.restore(cfg, saved.id)
        created = next(x for x in backup.list_backups(cfg) if x.id == result["safety"])
    else:
        created = backup.create(cfg)
    assert created.databases == 2 and not any(p.exists() for p in files)
    assert unrelated.read_bytes() == b"local"


def test_cleanup_respects_configured_database(tmp_path):
    cfg = write_config(tmp_path, inventory=False)
    path = tmp_path / ".backup-db-a1234567"
    cfg = replace(cfg, database_path=path)
    seed(cfg)
    assert backup.create(cfg).databases == 2
    assert path in update_state.databases(cfg, tmp_path)
    assert values(path) == ["state original"]


@pytest.mark.parametrize("kind", ["exposure", "unconfigured", "hidden", "overlap"])
def test_check_all_restore_destinations(tmp_path, kind):
    cfg = secret_config(tmp_path)
    seed(cfg)
    saved = backup.create(cfg, include_secrets=True)
    data = manifest(saved)
    if kind == "hidden":
        data["include_secrets"] = False
    elif kind == "overlap":
        row = next(r for r in data["databases"] if r["exists"])
        row.update(role=None, path=str(tmp_path / "sub" / ".." / "inventories" / "db"))
        data["schema_versions"].pop("state")
    else:
        target = (shodan_internetdb.restore_generation_path(cfg) if kind == "exposure"
                  else tmp_path / "other.txt")
        data["secrets"][0]["path"] = str(target)
    write_manifest(saved, data)
    with pytest.raises(backup.BackupError, match="exposure|secret|--no-managed"):
        backup.restore(cfg, saved.id)
    assert len(backup.list_backups(cfg)) == 1


def test_configuration_published_last_and_external_keys_listed(tmp_path, monkeypatch):
    cfg = secret_config(tmp_path)
    seed(cfg)
    saved = backup.create(cfg, include_secrets=True)
    other = replace(cfg, database_path=tmp_path / "data" / "state.db",
                    backup=replace(cfg.backup, directory=saved.path.parent))
    assert str(tmp_path / "secret.txt") in backup.preview(other, saved.id)
    replaced = []
    original = backup._replace_staged

    def record(item):
        replaced.append(item.kind)
        original(item)

    monkeypatch.setattr(backup, "_replace_staged", record)
    backup.restore(cfg, saved.id)
    assert replaced[-2:] == ["secret", "config"]


@pytest.mark.parametrize("role", folders.ROOTS)
def test_configured_inputs_are_never_swapped(tmp_path, role):
    cfg, saved = example(tmp_path)
    path = write(tmp_path / role / "custom.json", b"local")
    cfg = replace(cfg, inventory=InventoryConfig(path))
    with pytest.raises(backup.BackupError, match="move.*setting.*--no-managed"):
        backup.restore(cfg, saved.id)
    assert not (tmp_path / folders.KEPT).exists()
    assert path.read_bytes() == b"local"
    backup.restore(cfg, saved.id, include_managed=False)


def test_single_preview_and_manifest_walk(tmp_path, monkeypatch):
    cfg, saved = example(tmp_path)
    backup.create(cfg)
    _accounts(cfg)
    app = dashboard.create_app(cfg)
    admin = app.test_client()
    viewer = app.test_client()
    _login(admin, "admin")
    _login(viewer, "viewer")
    reads, clients = [], []
    read = backup._read_manifest
    summary = folders.client_summary

    def count(path):
        reads.append(path)
        return read(path)

    def live(*args):
        clients.append(True)
        return summary(*args)

    monkeypatch.setattr(backup, "_read_manifest", count)
    monkeypatch.setattr(folders, "client_summary", live)
    page = admin.get("/backups/").text
    assert len(reads) == 2 and not clients
    assert f'/backups/?restore={saved.id}' in page and 'name="confirm"' not in page
    reads.clear()
    url = f"/backups/?restore={saved.id}"
    preview = admin.get(url).text
    assert len(reads) == 2 and len(clients) == 1
    assert preview.count('name="confirm"') == 1
    assert preview.index('name="confirm"') < preview.index("<table")
    assert "Skip managed files" in preview
    reads.clear()
    hidden = viewer.get(url).text
    assert saved.id not in hidden and len(reads) == 2 and len(clients) == 1


def test_normalized_and_unassigned_clients(tmp_path):
    cfg, saved = example(tmp_path)
    label = "Ａcme"
    key = managed_inventory.client_key(label)
    write(cfg.inventory_directory / f"{key}.client", json.dumps(dict(name=label)).encode())
    web = web_assets.client_key(label)
    write(tmp_path / "web-assets" / f"{web}.json", json.dumps(dict(client=label)).encode())
    write(cfg.inventory_directory / "unassigned.json", b"[]")
    text = backup.preview(cfg, saved.id)
    assert "No client" in text and "2 clients" in text and text.count(label) == 1


@pytest.mark.parametrize("kind", ["hardlink", "lock", "preview"])
def test_skip_transient_and_linked_local_files(tmp_path, kind):
    cfg, saved = example(tmp_path)
    if kind == "hardlink":
        path = write(cfg.inventory_directory / "custom.txt", b"keep")
        os.link(path, tmp_path / "other")
    elif kind == "lock":
        path = write(tmp_path / "web-inventory" / "other.lock", b"local")
        path.chmod(0o644)
    else:
        path = write(tmp_path / "web-assets" / (".web-assets-" + "a" * 32 + ".tmp"), b"transient")
    result = backup.restore(cfg, saved.id)
    if kind == "lock":
        assert path.read_bytes() == b"local"
    else:
        assert not path.exists()
        if kind == "hardlink":
            assert "Skipped linked" in str(result["warnings"])


@pytest.mark.parametrize("pending", [True, False])
def test_linked_inventory_core_restore(tmp_path, pending):
    cfg, saved = example(tmp_path)
    real = tmp_path / "outside"
    cfg.inventory_directory.rename(real)
    try:
        cfg.inventory_directory.symlink_to(real, target_is_directory=True)
    except OSError:
        pytest.skip("directory links unavailable")
    if pending:
        write(real / inventory_journal.MARKER, b"unfinished")
        with pytest.raises(backup.BackupError, match="unfinished.*real folder"):
            backup.restore(cfg, saved.id, include_managed=False)
    else:
        backup.restore(cfg, saved.id, include_managed=False)
        assert values(cfg.database_path) == ["state original"]


@pytest.mark.skipif(os.name != "posix", reason="POSIX mode bits")
def test_private_before_filling_backup_files(tmp_path, monkeypatch):
    cfg = secret_config(tmp_path)
    seed(cfg)
    original = Path.chmod
    modes = {}

    def record(path, mode, *args, **kwargs):
        if "backups" in path.parts and path.is_file():
            modes[path.name] = stat.S_IMODE(path.stat().st_mode)
        original(path, mode, *args, **kwargs)

    monkeypatch.setattr(Path, "chmod", record)
    previous = os.umask(0o022)
    try:
        saved = backup.create(cfg, include_secrets=True)
    finally:
        os.umask(previous)
    for row in manifest(saved)["files"]:
        path = saved.path / row["name"]
        assert modes.get(path.name, stat.S_IMODE(path.stat().st_mode)) == 0o600


def test_rollback_instructions_cover_old_stores_and_writers():
    guide = (Path(__file__).parents[1] / "docs" / "UPGRADING.md").read_text(encoding="utf-8")
    assert "old backup stores" in guide and "restore-kept/" in guide
    assert "stopped throughout the update" in guide


def test_rollback_sync_error_keeps_recovery_details(tmp_path, monkeypatch):
    cfg, saved = example(tmp_path)
    finish = folders.Folders.finish

    def unsynced(plan, rollback=False):
        finish(plan, rollback=rollback)
        if rollback:
            fail()

    original = folders.Folders.mark
    marks = []

    def mark(plan):
        if marks:
            fail()
        marks.append(plan.kept.name)
        original(plan)

    monkeypatch.setattr(update_state, "migrate", fail)
    monkeypatch.setattr(folders.Folders, "mark", mark)
    monkeypatch.setattr(folders.Folders, "finish", unsynced)
    with pytest.raises(backup.BackupError) as error:
        backup.restore(cfg, saved.id)
    assert f"restore-kept/{marks[0]}" in str(error.value)
    assert "incomplete" not in str(error.value)
    check(cfg, False)


def test_lone_unassigned_inventory_is_live(tmp_path):
    cfg, saved = example(tmp_path)
    write(cfg.inventory_directory / "unassigned.json", b"[]")
    assert "1 client (No client)" in backup.preview(cfg, saved.id)


def test_configuration_is_last(tmp_path, monkeypatch):
    cfg = secret_config(tmp_path)
    saved = backup.create(cfg, include_secrets=True)
    order = []
    original = backup._replace_staged

    def record(item):
        order.append(item.kind)
        original(item)

    monkeypatch.setattr(backup, "_replace_staged", record)
    backup.restore(cfg, saved.id)
    assert order == ["secret", "config"]


def test_cleanup_failure_identifies_the_remaining_file(tmp_path, monkeypatch):
    cfg, saved = example(tmp_path)
    unlink = Path.unlink
    leftovers = []

    def busy(path, *args, **kwargs):
        if path.name.startswith(".backup-db-") and not leftovers:
            leftovers.append(path)
            raise PermissionError("busy")
        return unlink(path, *args, **kwargs)

    monkeypatch.setattr(Path, "unlink", busy)
    with pytest.raises(backup.BackupError) as error:
        backup.restore(cfg, saved.id)
    assert leftovers[0].exists() and str(leftovers[0]) in str(error.value)
    check(cfg, True)


def test_failed_retry_before_new_safety_names_original(tmp_path, monkeypatch):
    cfg, saved = example(tmp_path)
    first = interrupt(cfg, saved, monkeypatch)
    monkeypatch.setattr(backup, "copy_sqlite", fail)
    with pytest.raises(backup.BackupError) as error:
        backup.restore(cfg, saved.id)
    assert first in str(error.value) and f"restore-kept/{first}" in str(error.value)
    assert folders.pending_restore(cfg)["safety"] == first


def test_prune_does_not_remove_unreadable_copy_even_with_another_winner(tmp_path, monkeypatch):
    cfg, saved = example(tmp_path)
    backup.create(cfg)
    delay(saved, 30)
    read = backup._read_manifest

    def unreadable(path):
        if path.parent == saved.path:
            raise OSError(errno.EIO, "temporary read failure")
        return read(path)

    monkeypatch.setattr(backup, "_read_manifest", unreadable)
    assert not backup.prune(policy(cfg))["removed"]
    assert saved.path.is_dir()


def test_marker_cleanup_failure_before_swap_does_not_claim_data_loss(tmp_path, monkeypatch):
    cfg, saved = example(tmp_path)
    monkeypatch.setattr(folders, "_check_detector", fail)
    monkeypatch.setattr(folders.Folders, "finish", fail)
    with pytest.raises(backup.BackupError) as error:
        backup.restore(cfg, saved.id)
    assert "incomplete" not in str(error.value)
    assert "marker" in str(error.value)
    assert saved.id in folders.warning(cfg)
    check(cfg, False)


def test_restored_configured_input_is_exempt_from_staging_cleanup(tmp_path):
    cfg = write_config(tmp_path, inventory=False)
    seed(cfg)
    source = write(tmp_path / ".backup-config-0a1_b2c3", b"[]")
    original = cfg.config_path.read_bytes()
    cfg.config_path.write_bytes(original + b'\n[inventory]\npath = ".backup-config-0a1_b2c3"\n')
    saved = backup.create(replace(cfg, inventory=InventoryConfig(source)))
    cfg.config_path.write_bytes(original)
    backup.restore(cfg, saved.id)
    assert source.read_bytes() == b"[]"


def test_legacy_safety_copy_can_put_back_a_restore_only_key(tmp_path):
    cfg, _ = example(tmp_path)
    path = write(tmp_path / "earlier.key", b"synthetic")
    older = backup._create(cfg, include_secrets=True, created_by="pre-restore",
                           include_managed=False, extra_secret_paths=[path])
    path.write_bytes(b"changed")
    backup.restore(cfg, older.id)
    assert path.read_bytes() == b"synthetic"


@pytest.mark.parametrize("operation", ["create", "restore"])
@pytest.mark.parametrize("exception", [KeyboardInterrupt, OSError])
def test_failure_at_saved_result_handoff(tmp_path, monkeypatch, capsys, operation, exception):
    cfg, saved = example(tmp_path)
    create = backup._create
    published = []

    def interrupted(*args, **kwargs):
        published.append(create(*args, **kwargs))
        raise exception()

    monkeypatch.setattr(backup, "_create", interrupted)
    extra = [saved.id, "--yes"] if operation == "restore" else []
    assert cli.main(["--config", str(cfg.config_path), "backup", operation, *extra]) == (
        130 if exception is KeyboardInterrupt else 2)
    message = capsys.readouterr().err
    assert published[0].id in message
    if operation == "restore":
        assert f"restore-kept/{published[0].id}" in message
        check(cfg, False)
