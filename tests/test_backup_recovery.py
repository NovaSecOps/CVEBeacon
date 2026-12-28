"""Recovery boundaries, retention and restore scope."""

from contextlib import ExitStack, closing
import errno
from itertools import count
import json
import os
from dataclasses import replace
from pathlib import Path
import shlex
import shutil
import subprocess
import sqlite3
import sys
from types import SimpleNamespace

import pytest

from cvebeacon import backup, backup_restore as folders, cli, dashboard, inventory_journal
from cvebeacon import managed_inventory, shodan_internetdb, update_state, web_assets
from cvebeacon.config import InventoryConfig
from cvebeacon.dashboard_jobs import JobManager, JobStore
from cvebeacon.errors import ConfigurationError
from cvebeacon.state import StateStore
from test_backup import _accounts, _login, delay, manifest, replace_file, seed, values, write_manifest
from test_backup_create_managed import CURRENT, write
from test_backup_managed import assert_private, make_public
from test_backup_restore_managed import check, example
from test_backup_write_safety import secret_config
from watch_support import write_config


def write_state(path, data):
    # The state folder may be shared. Only the file must be owner-only.
    web_assets.replace_bytes(path, data)
    return path


def test_restore_staging_and_published_keys_stay_private(tmp_path, monkeypatch):
    cfg = secret_config(tmp_path)
    seed(cfg)
    saved = backup.create(cfg, include_secrets=True)
    key = tmp_path / "secret.txt"
    key.unlink()
    publish = backup._replace_staged
    checked = []

    def check_private(item):
        assert_private(tmp_path / folders.MARKER)
        assert_private(item.temporary)
        checked.append(item.kind)
        publish(item)

    monkeypatch.setattr(backup, "_replace_staged", check_private)
    backup.restore(cfg, saved.id)
    assert set(checked) == {"database", "config", "secret"}
    for path in (key, cfg.config_path):
        assert_private(path)
    assert key.read_bytes() == b"synthetic secret"


def test_restore_validation_copies_are_private(tmp_path, monkeypatch):
    cfg = secret_config(tmp_path)
    seed(cfg)
    saved = backup.create(cfg, include_secrets=True)
    load = backup.load_config
    checked = []

    def check_private(path, **kwargs):
        if path.name.startswith(".backup-config-"):
            directory, = tmp_path.glob(".backup-validate-*")
            assert_private(directory)
            assert_private(directory / "0")
            assert_private(path)
            checked.append(path)
        return load(path, **kwargs)

    monkeypatch.setattr(backup, "load_config", check_private)
    backup.restore(cfg, saved.id)
    assert len(checked) == 1 and not checked[0].exists()


@pytest.mark.parametrize("folder", [True, False])
def test_staging_retries_name_collisions(tmp_path, monkeypatch, folder):
    cfg = secret_config(tmp_path)
    saved = backup.create(cfg, include_secrets=True)
    prefix = ".backup-validate-" if folder else ".backup-config-"
    occupied = tmp_path / (prefix + "aaaaaaaa")
    keep = write(occupied / "note", b"mine") if folder else write_state(occupied, b"mine")
    names = iter(["aaaaaaaa", "bbbbbbbb", "cccccccc"] if folder else ["00000000", "aaaaaaaa", "bbbbbbbb"])
    monkeypatch.setattr(backup, "secrets", SimpleNamespace(token_hex=lambda _: next(names)))
    with ExitStack() as cleanup:
        restored, copies = backup._validate_restored_config(cfg, saved.path, manifest(saved), cleanup)
        staged = next(iter(copies.values()))
        assert keep.read_bytes() == b"mine" and staged.is_file()
        assert (staged.parent if folder else restored.config_path).name == prefix + "bbbbbbbb"
    assert not restored.config_path.exists() and not staged.parent.exists()


def test_failed_validation_unlink_removes_key_copies(tmp_path, monkeypatch):
    cfg = secret_config(tmp_path)
    saved = backup.create(cfg, include_secrets=True)
    unlink = Path.unlink
    blocked = []

    def remove(path, *args, **kwargs):
        if path.name.startswith(".backup-config-"):
            blocked.append(path)
            if os.name == "nt":
                with path.open("rb"):
                    return unlink(path, *args, **kwargs)
            raise PermissionError(errno.EACCES, "busy", str(path))
        return unlink(path, *args, **kwargs)

    monkeypatch.setattr(Path, "unlink", remove)
    with pytest.raises(backup.BackupError) as error:
        backup.restore(cfg, saved.id)
    assert str(blocked[0]) in str(error.value)
    assert not list(tmp_path.glob(".backup-validate-*")) and not folders.pending_restore(cfg)


@pytest.mark.parametrize("kind", ["config", "key"])
def test_validation_cleanup_leaves_a_replacement_for_inspection(tmp_path, monkeypatch, kind):
    cfg = secret_config(tmp_path)
    saved = backup.create(cfg, include_secrets=True)
    load = backup.load_config
    replaced = []

    def exchange(path, **kwargs):
        result = load(path, **kwargs)
        if path.name.startswith(".backup-config-"):
            if kind == "key":
                path = next(tmp_path.glob(".backup-validate-*")) / "0"
            path.rename(tmp_path / "aside")
            replaced.append(write_state(path, b"mine"))
        return result

    monkeypatch.setattr(backup, "load_config", exchange)
    with pytest.raises(backup.BackupError) as error:
        backup.restore(cfg, saved.id)
    assert str(replaced[0]) in str(error.value) and replaced[0].read_bytes() == b"mine"
    assert len(backup.list_backups(cfg)) == 1


def test_restore_closes_source_before_checking_destination(tmp_path, monkeypatch):
    source = write_state(tmp_path / "source", b"saved")
    target = tmp_path / "destination"
    opened = []
    open_source, digest = backup._open_copy_source, folders.digest

    def track(*args, **kwargs):
        opened.append(open_source(*args, **kwargs))
        return opened[-1]

    def check_closed(path):
        with pytest.raises(OSError):
            os.fstat(opened[0])
        return digest(path)

    monkeypatch.setattr(backup, "_open_copy_source", track)
    monkeypatch.setattr(folders, "digest", check_closed)
    folders._copy(source, target, digest(source))
    assert target.read_bytes() == b"saved"


def test_marker_still_present_after_failed_open_blocks_changes(tmp_path, monkeypatch):
    from cvebeacon import restore_marker

    cfg, saved = example(tmp_path)
    marker = write_state(tmp_path / folders.MARKER, b"{")

    def unavailable(*args, **kwargs):
        raise FileNotFoundError

    monkeypatch.setattr(restore_marker, "private_file", unavailable)
    with pytest.raises(backup.BackupError, match="marker is unreadable"):
        backup.create(cfg)
    assert marker.read_bytes() == b"{" and saved.path.is_dir()


def test_restore_error_preserves_native_paths_and_reason():
    source, target = r"C:\state\inventories", r"C:\kept\inventories"
    error = OSError(errno.EXDEV, "cross volume", source, None, target)
    detail = backup._detail(error)
    assert source in detail and target in detail and "cross volume" in detail


@pytest.mark.skipif(os.name != "nt", reason="Windows write sharing")
@pytest.mark.parametrize("keep_open", [False, True])
def test_managed_copy_excludes_same_size_writers(tmp_path, monkeypatch, keep_open):
    cfg = write_config(tmp_path, inventory=False)
    chunk = 128 * 1024
    data = b"1" * (2 * chunk)
    source = write(cfg.inventory_directory / CURRENT, data)
    initial = source.stat()
    read = os.read
    writers, readers = [], []

    def overwrite(fd, count):
        contents = read(fd, count)
        if count == chunk and not readers and os.path.samestat(initial, os.fstat(fd)):
            with source.open("rb") as reader:
                readers.append(reader.read(1))
            try:
                writer = source.open("r+b")
            except PermissionError:
                return contents
            writers.append(writer)
            writer.write(b"2" * len(data))
            writer.flush()
            if not keep_open:
                writer.close()
                os.utime(source, ns=(initial.st_atime_ns, initial.st_mtime_ns))
        return contents

    try:
        with monkeypatch.context() as patch:
            patch.setattr(os, "read", overwrite)
            saved = backup.create(cfg)
    finally:
        for writer in writers:
            writer.close()
    assert readers == [b"1"] and backup.verify(cfg, saved.id).managed == "included"
    source.write_bytes(b"live")
    backup.restore(cfg, saved.id)
    restored = source.read_bytes()
    assert restored[:chunk] == data[:chunk] and restored[chunk:] == data[chunk:]
    assert not writers


@pytest.mark.skipif(os.name != "nt", reason="Windows sharing violations")
@pytest.mark.parametrize("mode", ["exclusive", "writer", "brief", "local"])
def test_busy_copy_source(tmp_path, monkeypatch, mode):
    import ctypes
    from cvebeacon import publication, windows_private

    cfg, saved = example(tmp_path)
    source = cfg.inventory_directory / CURRENT
    if mode == "local":
        source = write(cfg.inventory_directory / "custom.csv", b"private input")
    handle = windows_private._create(str(source), 0x40000000, 0 if mode == "exclusive" else 7,
                                     None, 3, 0, None)
    assert handle != ctypes.c_void_p(-1).value
    waits = []

    def release(delay):
        nonlocal handle
        waits.append(delay)
        if mode == "brief":
            windows_private._close(handle)
            handle = None

    clock = SimpleNamespace(monotonic=lambda: 3 * len(waits), sleep=release)
    monkeypatch.setattr(publication, "time", clock)
    try:
        if mode == "local":
            with pytest.raises(backup.BackupError) as error:
                backup.restore(cfg, saved.id)
            reason = str(error.value)
            check(cfg, False)
        else:
            created = backup.create(cfg)
            assert created.managed == ("included" if mode == "brief" else "failed")
            reason = created.managed_reason
        if mode != "brief":
            assert source.name in reason and "in use" in reason and "ACL" not in reason
            assert "close" in reason.lower() and "retry" in reason.lower()
        assert len(waits) == 1
    finally:
        if handle is not None:
            windows_private._close(handle)


@pytest.mark.skipif(os.name != "nt", reason="Windows read-only attribute")
@pytest.mark.parametrize("name", ["config.toml", "secret.txt"])
def test_read_only_target_stops_before_swap(tmp_path, monkeypatch, name):
    cfg = secret_config(tmp_path)
    seed(cfg)
    write(cfg.inventory_directory / CURRENT, b"saved")
    saved = backup.create(cfg, include_secrets=True)
    target = tmp_path / name
    target.chmod(0o400)
    monkeypatch.setattr(folders.Folders, "swap", lambda plan: pytest.fail("swap started"))
    try:
        with pytest.raises(backup.BackupError, match="read-only") as error:
            backup.restore(cfg, saved.id)
        assert str(target) in str(error.value) and not folders.pending_restore(cfg)
    finally:
        target.chmod(0o600)


def test_transient_case_matches_native_names(tmp_path):
    cfg, saved = example(tmp_path)
    lock = write(tmp_path / "web-inventory" / (CURRENT + ".lock").upper())
    temporary = write(tmp_path / "web-assets" / (".WEB-ASSETS-" + "A" * 32 + ".TMP"))
    local = write(lock.with_name("other.lock"), b"keep")
    result = backup.restore(cfg, saved.id)
    for path in (lock, temporary):
        assert (Path(result["kept"]) / path.relative_to(tmp_path)).is_file()
        assert path.exists() == (os.name != "nt")
    assert local.read_bytes() == b"keep"


@pytest.mark.parametrize("folder", ["store", "validation"])
@pytest.mark.parametrize("action", ["create", "restore"])
def test_untrusted_backup_folder_needs_owner_access(tmp_path, folder, action):
    cfg, saved = example(tmp_path)
    path = saved.path.parent
    if folder == "validation":
        path = tmp_path / ".backup-validate-a1234567"
        write(path / "0", b"private")
    make_public(path)
    with pytest.raises(backup.BackupError) as error:
        backup.create(cfg) if action == "create" else backup.restore(cfg, saved.id)
    message = str(error.value)
    assert str(path) in message and "owner-only" in message and "CVEBeacon" in message
    if folder == "validation":
        assert "inspect" in message.lower() and (path / "0").read_bytes() == b"private"


@pytest.mark.parametrize("managed", [False, True])
@pytest.mark.parametrize("skip", [False, True])
@pytest.mark.parametrize("kind", ["database", "config", "secret"])
def test_foreign_backup_paths_refused(tmp_path, capsys, managed, skip, kind):
    cfg = secret_config(tmp_path)
    seed(cfg)
    saved = backup.create(cfg, include_secrets=True, include_managed=managed)
    data = manifest(saved)
    foreign = "/state/file" if os.name == "nt" else r"C:\state\file"
    if kind == "database":
        data["databases"][0]["path"] = foreign
    elif kind == "config":
        data["config"]["source"] = foreign
    else:
        data["secrets"][0]["path"] = foreign
    write_manifest(saved, data)
    argv = ["--config", str(cfg.config_path), "backup", "restore", saved.id, "--yes"]
    assert cli.main(argv + (["--no-managed"] if skip else [])) == 2
    message = capsys.readouterr().err
    assert "operating system" in message and "configured paths" in message and "--no-managed" in message
    assert not folders.pending_restore(cfg) and len(backup.list_backups(cfg)) == 1


@pytest.mark.skipif(os.name != "nt", reason="Windows delete sharing")
def test_open_reader_blocks_restore_until_closed(tmp_path, monkeypatch):
    from cvebeacon import publication

    cfg, saved = example(tmp_path)
    with cfg.config_path.open("rb"), monkeypatch.context() as patch:
        # Exhaust the bounded wait immediately without delaying recovery.
        times = count(0, 3)
        patch.setattr(publication, "time", SimpleNamespace(monotonic=lambda: next(times)))
        with pytest.raises(backup.BackupError, match="close open readers") as error:
            backup.restore(cfg, saved.id)
        assert str(cfg.config_path) in str(error.value)
        assert "read-only" in str(error.value) and "access" in str(error.value)
        assert folders.pending_restore(cfg)
    backup.restore(cfg, saved.id)
    check(cfg, True)


@pytest.mark.skipif(os.name != "nt", reason="Windows directory handle without delete sharing")
def test_busy_live_folder_preserves_originals_then_restores(tmp_path, monkeypatch):
    import ctypes
    from cvebeacon import windows_private

    cfg, saved = example(tmp_path)
    directory = tmp_path / "web-assets"
    handle = windows_private._create(str(directory), 0x80000000, 3, None, 3, 0x02200000, None)
    assert handle != ctypes.c_void_p(-1).value
    try:
        monkeypatch.setattr(folders, "time", SimpleNamespace(sleep=lambda _: None))
        with pytest.raises(backup.BackupError, match="previous state restored") as error:
            backup.restore(cfg, saved.id)
        assert str(directory) in str(error.value)
        assert not folders.pending_restore(cfg)
        check(cfg, False)
    finally:
        windows_private._close(handle)
    backup.restore(cfg, saved.id)
    check(cfg, True)


@pytest.mark.skipif(os.name != "nt", reason="Windows case-insensitive directory names")
@pytest.mark.parametrize("role", [*folders.ROOTS, folders.KEPT])
def test_case_variant_folder_does_not_supply_live_databases(tmp_path, role):
    cfg = write_config(tmp_path, inventory=False)
    seed(cfg)
    write(tmp_path / role.upper() / "extra.db", cfg.database_path.read_bytes())
    assert backup.create(cfg).databases == 2


@pytest.mark.skipif(os.name != "nt", reason="Windows case-insensitive managed names")
@pytest.mark.parametrize("role, name", [
    ("inventories", "UNASSIGNED.JSON"), ("inventories", ".ARCHIVE"),
    ("web-assets", "A" * 64 + ".JSON"), ("web-inventory", "a" * 64 + ".json.MANIFEST.JSON"),
])
def test_restore_never_carries_a_managed_alias_as_a_local_file(tmp_path, role, name):
    cfg, saved = example(tmp_path)
    path = tmp_path / role / name
    live = write(path / "extra" if name == ".ARCHIVE" else path, b"live only")
    if name != ".ARCHIVE":
        captured = backup.create(cfg)
        assert captured.managed == "included" and captured.excluded == 1
    with pytest.raises(backup.BackupError, match="case"):
        backup.restore(cfg, saved.id)
    assert live.read_bytes() == b"live only" and not folders.pending_restore(cfg)
    check(cfg, False)


def test_long_managed_paths_round_trip(tmp_path):
    cfg, _ = example(tmp_path)
    local = write(cfg.inventory_directory / ("x" * 120) / ("y" * 120) / "notes", b"local")
    assert len(str(local)) > 260
    saved = backup.create(cfg)
    assert saved.managed == "included"
    result = backup.restore(cfg, saved.id)
    assert local.read_bytes() == b"local"
    assert (Path(result["kept"]) / local.relative_to(tmp_path)).read_bytes() == b"local"


def fail(*args, **kwargs):
    raise OSError(errno.ENOSPC, "full")


def interrupt(cfg, saved, monkeypatch, *, include=True, after=1):
    """Leave a real marker and renamed trees, as after process loss."""
    move = folders._move
    calls = []
    undo = folders.Folders.undo

    def stop(source, target):
        move(source, target)
        calls.append(source)
        if len(calls) == after:
            fail()

    with monkeypatch.context() as patch:
        patch.setattr(folders, "_move", stop)
        def fail_new_undo(plan, moves):
            if len(calls) >= after:
                fail()
            undo(plan, moves)
            calls.clear()

        patch.setattr(folders.Folders, "undo", fail_new_undo)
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
    assert result["safety"] not in (first, latest) and backup.verify(cfg, first).valid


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
@pytest.mark.parametrize("damage", ["json", "permissions"])
def test_unreadable_marker_blocks_changes(tmp_path, action, damage):
    cfg, saved = example(tmp_path)
    delay(saved, 30)
    marker = tmp_path / folders.MARKER
    if damage == "json":
        write_state(marker, b"{")
    else:
        folders.Folders(cfg, saved, backup.create(cfg), None).mark()
        assert_private(marker)
        assert folders.pending_restore(cfg)["backup"] == saved.id
        make_public(marker)
    original = marker.read_bytes()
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
    assert "marker is unreadable" in message
    assert saved.path.exists() and marker.read_bytes() == original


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
        write_state(tmp_path / folders.MARKER, b"{")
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
    assert f"restored {saved.id}" in message and str(Path(folders.KEPT) / safety.id) in message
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
    # Undo can update its recovery record. Fail the next restore's initial marker.
    monkeypatch.setattr(folders.Folders, "mark", fail)
    with pytest.raises(backup.BackupError) as error:
        backup.restore(cfg, saved.id)
    assert "incomplete" not in str(error.value) and str(tmp_path / folders.KEPT) in str(error.value)
    assert not folders.pending_restore(cfg) and first in str(error.value)
    assert "original state is back" in str(error.value)
    check(cfg, False)


def test_refused_folder_explains_why(tmp_path):
    cfg, saved = example(tmp_path)
    cfg.inventory_directory.rename(tmp_path / "old")
    write_state(cfg.inventory_directory, b"file")
    with pytest.raises(backup.BackupError, match="real folder"):
        backup.restore(cfg, saved.id)


def policy(cfg, count=1):
    return replace(cfg, backup=replace(cfg.backup, keep_min=count, retention_days=1))


@pytest.mark.parametrize("problem", ["database", "read", "newer", "role", "managed", "short"])
def test_retention_uses_verified_parts(tmp_path, monkeypatch, problem):
    cfg, old = example(tmp_path)
    if problem == "newer":
        with closing(sqlite3.connect(cfg.database_path)) as db, db:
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
    contents = cfg.database_path.read_bytes()
    files = [write_state(tmp_path / f".backup-{kind}-a1b2c3_d", contents)
             for kind in ("db", "config", "secret")]
    unrelated = write_state(tmp_path / ".backup-db-personal.txt", b"local")
    if operation == "update":
        assert not set(files).intersection(update_state.databases(cfg, tmp_path))
        return
    if operation == "restore":
        result = backup.restore(cfg, saved.id)
        created = next(x for x in backup.list_backups(cfg) if x.id == result["safety"])
    else:
        created = backup.create(cfg)
    assert created.databases == 2 and all(p.read_bytes() == contents for p in files)
    assert unrelated.read_bytes() == b"local"


def test_create_preserves_personal_and_retired_external_keys(tmp_path):
    data = tmp_path / "data"
    data.mkdir()
    cfg = secret_config(data)
    original = write(tmp_path / "keys" / ".backup-secret-original", b"retired")
    current = write(original.with_name("current"), b"active")
    cfg.config_path.write_bytes(cfg.config_path.read_bytes().replace(b"secret.txt", b"../keys/.backup-secret-original"))
    backup.create(backup.load_config(cfg.config_path), include_secrets=True)
    personal = write(current.with_name(".backup-secret-personal"), b"mine")
    cfg.config_path.write_bytes(cfg.config_path.read_bytes().replace(b".backup-secret-original", b"current"))
    saved = backup.create(backup.load_config(cfg.config_path), include_secrets=True)
    assert (saved.path / manifest(saved)["secrets"][0]["file"]).read_bytes() == b"active"
    assert personal.read_bytes() == b"mine" and original.read_bytes() == b"retired"


@pytest.mark.parametrize("managed", [False, True])
@pytest.mark.parametrize("skip", [False, True])
def test_restore_refuses_to_move_the_recovery_marker(tmp_path, capsys, managed, skip):
    cfg = secret_config(tmp_path)
    key = tmp_path / "secret.txt"
    path = cfg.config_path
    path.write_bytes(path.read_bytes().replace(b'"state.db"', b'"A/state.db"') + b'\n[backup]\ndirectory = "store"\n')
    saved = backup.create(backup.load_config(path), include_secrets=True, include_managed=managed)
    key.unlink()
    live = b'[state]\ndatabase = "B/state.db"\n[watch]\nenabled = true\n[backup]\ndirectory = "store"\n'
    path.write_bytes(live)
    argv = ["--config", str(path), "backup", "restore", saved.id, "--yes"]
    assert cli.main(argv + (["--no-managed"] if skip else [])) == 2
    assert "data folder" in capsys.readouterr().err
    assert path.read_bytes() == live and not key.exists()
    assert not (tmp_path / "B").exists() and list(saved.path.parent.iterdir()) == [saved.path]


def test_advice_for_another_data_folder_works(tmp_path):
    cfg = write_config(tmp_path, inventory=False)
    path = cfg.config_path
    original = path.read_bytes()
    old = original.replace(b'"state.db"', b'"old/state.db"')
    path.write_bytes(old)
    source = backup.load_config(path)
    StateStore(source.database_path).initialize()
    saved = backup.create(source, include_managed=False)
    # Only the backup folder reaches the new installation.
    new = original.replace(b'"state.db"', b'"new/state.db"')
    path.write_bytes(new)
    live = backup.load_config(path)
    StateStore(live.database_path).initialize()
    store = live.database_path.parent / "backups"
    saved.path.parent.rename(store)  # Unlike a copy, this keeps the owner-only access on Windows.
    source.database_path.parent.rename(tmp_path / "gone")
    with pytest.raises(backup.BackupError) as caught:
        backup.restore(live, saved.id)
    message = str(caught.value)
    assert f"database to {source.database_path} and" in message and f"directory to {store}," in message
    directory = json.dumps(str(store)).encode()
    path.write_bytes(old + b"\n[backup]\ndirectory = " + directory + b"\n")
    assert backup.restore(backup.load_config(path), saved.id)["restored"] == saved.id
    assert source.database_path.is_file() and path.read_bytes() == old


def test_restore_rechecks_data_folder_under_lock(tmp_path, monkeypatch):
    cfg, saved = example(tmp_path)
    verify = backup._verify

    def changed(*args, **kwargs):
        contents = cfg.config_path.read_bytes().replace(b'"state.db"', b'"elsewhere/state.db"')
        replace_file(saved, "config.toml", contents)
        return verify(*args, **kwargs)

    monkeypatch.setattr(backup, "_verify", changed)
    with pytest.raises(backup.BackupError, match="data folder"):
        backup.restore(cfg, saved.id, include_managed=False)
    assert not shodan_internetdb.restore_generation_path(cfg).exists()
    assert len(backup.list_backups(cfg)) == 1
    check(cfg, False)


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
        make_public(path)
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


def test_private_before_filling_backup_files(tmp_path, monkeypatch):
    cfg = secret_config(tmp_path)
    seed(cfg)
    original = Path.chmod

    def record(path, mode, *args, **kwargs):
        if "backups" in path.parts and path.is_file():
            assert_private(path)
        original(path, mode, *args, **kwargs)

    monkeypatch.setattr(Path, "chmod", record)
    previous = os.umask(0o022)
    try:
        saved = backup.create(cfg, include_secrets=True)
    finally:
        os.umask(previous)
    for row in manifest(saved)["files"]:
        path = saved.path / row["name"]
        assert_private(path)


def test_rollback_instructions_cover_old_stores_and_writers():
    guide = (Path(__file__).parents[1] / "docs" / "UPGRADING.md").read_text(encoding="utf-8")
    assert "old backup stores" in guide and "restore-kept/" in guide
    assert "stopped throughout the update" in guide
    assert "finish any pending restore" in " ".join(guide.lower().split())
    help_text = (Path(__file__).parents[1] / "docs" / "BACKUP.md").read_text(encoding="utf-8")
    for term in ("one backup store per installation", "unticked to include", "live client archives",
                 "reapply", "stray", "undo only"):
        assert term in " ".join(help_text.lower().split())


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
    assert str(Path(folders.KEPT) / marks[0]) in str(error.value)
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


def test_publication_must_not_move_a_replacement_key(tmp_path, monkeypatch):
    cfg = secret_config(tmp_path)
    saved = backup.create(cfg, include_secrets=True)
    publish = backup._replace_staged
    replaced = []

    def exchange(item):
        if item.kind == "secret" and not replaced:
            item.temporary.rename(tmp_path / "aside")
            replaced.append(write_state(item.temporary, b"mine"))
        publish(item)

    monkeypatch.setattr(backup, "_replace_staged", exchange)
    with pytest.raises(backup.BackupError) as error:
        backup.restore(cfg, saved.id)
    assert str(replaced[0]) in str(error.value) and replaced[0].read_bytes() == b"mine"
    assert (tmp_path / "secret.txt").read_bytes() == b"synthetic secret"


def test_cleanup_after_publication_leaves_a_replacement_for_inspection(tmp_path, monkeypatch):
    cfg, saved = example(tmp_path)
    finish = folders.Folders.finish
    replaced = []

    def exchange(plan):
        finish(plan)
        path = next(tmp_path.glob(".backup-db-*"))
        path.rename(tmp_path / "aside")
        replaced.append(write_state(path, b"mine"))

    monkeypatch.setattr(folders.Folders, "finish", exchange)
    with pytest.raises(backup.BackupError) as error:
        backup.restore(cfg, saved.id)
    assert str(replaced[0]) in str(error.value) and replaced[0].read_bytes() == b"mine"
    check(cfg, True)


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
    assert first in str(error.value) and str(Path(folders.KEPT) / first) in str(error.value)
    assert not folders.pending_restore(cfg) and "original state is back" in str(error.value)
    check(cfg, False)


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
    source = write_state(tmp_path / ".backup-config-0a1_b2c3", b"[]")
    original = cfg.config_path.read_bytes()
    cfg.config_path.write_bytes(original + b'\n[inventory]\npath = ".backup-config-0a1_b2c3"\n')
    saved = backup.create(replace(cfg, inventory=InventoryConfig(source)))
    cfg.config_path.write_bytes(original)
    backup.restore(cfg, saved.id)
    assert source.read_bytes() == b"[]"


def test_legacy_safety_copy_can_put_back_a_restore_only_key(tmp_path):
    cfg, _ = example(tmp_path)
    path = write_state(tmp_path / "earlier.key", b"synthetic")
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
        assert str(Path(folders.KEPT) / published[0].id) in message
        check(cfg, False)


def stop_after_publication(cfg, saved, monkeypatch, *, managed=True, dashboard_job=False):
    with monkeypatch.context() as patch:
        if dashboard_job:
            patch.setenv("CVEBEACON_DASHBOARD_JOB", "42")
        def interrupt(*args):
            patch.setattr(backup, "_rollback", fail)
            fail()

        patch.setattr(update_state, "migrate", interrupt)
        with pytest.raises(backup.BackupError, match="rollback"):
            backup.restore(cfg, saved.id, include_managed=managed)
    return folders.pending_restore(cfg)["safety"]


@pytest.mark.parametrize("managed", [True, False])
@pytest.mark.parametrize("dashboard_job", [True, False])
def test_undo_first_even_if_next_choice_missing(tmp_path, monkeypatch, managed, dashboard_job):
    cfg, saved = example(tmp_path)
    _accounts(cfg)
    saved = backup.create(cfg)
    cfg.database_path.unlink()
    cfg.config_path.write_bytes(cfg.config_path.read_bytes() + b"# before\n")
    for role in folders.ROOTS:
        write(tmp_path / role / CURRENT, b"before")
    safety = stop_after_publication(cfg, saved, monkeypatch, managed=managed, dashboard_job=dashboard_job)
    if dashboard_job:
        store = JobStore(backup.jobs_database(cfg).parent)
        job = store.create("backup-verify", "admin", [])
        store.finish(job.id, "failed", exit_code=2, message="test")
    with pytest.raises(backup.BackupError, match="original state is back"):
        backup.restore(cfg, "20200101T000000Z")
    assert not folders.warning(cfg) and not cfg.database_path.exists()
    assert cfg.config_path.read_bytes().endswith(b"# before\n")
    assert all((tmp_path / role / CURRENT).read_bytes() == b"before" for role in folders.ROOTS)
    assert backup.list_backups(cfg)[0].id == safety
    if dashboard_job:
        assert store.get(job.id).message == "test"


def test_undo_comes_before_refusing_another_data_folder(tmp_path, monkeypatch):
    cfg, saved = example(tmp_path)
    other = backup.create(cfg)
    replace_file(other, "config.toml", cfg.config_path.read_bytes().replace(b'"state.db"', b'"elsewhere/state.db"'))
    before = cfg.config_path.read_bytes()
    stop_after_publication(cfg, saved, monkeypatch)
    with pytest.raises(backup.BackupError, match="original state is back"):
        backup.restore(cfg, other.id)
    assert not folders.warning(cfg) and cfg.config_path.read_bytes() == before


def stop_before_first_replacement(tmp_path):
    data = tmp_path / "data"
    data.mkdir()
    cfg = secret_config(data)
    seed(cfg)
    key = write(tmp_path / "keys" / "retired.txt", b"saved key")
    cfg.config_path.write_bytes(cfg.config_path.read_bytes().replace(b"secret.txt", b"../keys/retired.txt"))
    saved = backup.create(backup.load_config(cfg.config_path), include_secrets=True)
    key.unlink()
    cfg = write_config(data, inventory=False)
    other = backup.create(cfg)
    script = """
import os, sys
from cvebeacon import backup
backup._replace_staged = lambda item: os._exit(47)
backup.restore(backup.load_config(sys.argv[1]), sys.argv[2])
"""
    child = subprocess.run([sys.executable, "-c", script, str(cfg.config_path), saved.id])
    assert child.returncode == 47
    loose = [*data.glob(".backup-*-*"), *key.parent.glob(".backup-secret-*")]
    assert len(loose) == 4 and loose[-1].read_bytes() == b"saved key"
    return cfg, other, key, loose


@pytest.mark.parametrize("another", [False, True])
def test_undo_removes_only_interrupted_staging(tmp_path, another):
    cfg, other, key, loose = stop_before_first_replacement(tmp_path)
    unrelated = write(key.parent / ".backup-secret-abcdef12", b"mine")
    safety = folders.pending_restore(cfg)["safety"]
    result = backup.restore(cfg, other.id if another else safety)
    assert result.get("undo", False) == (not another)
    assert not any(path.exists() for path in loose)
    assert not key.exists() and not folders.pending_restore(cfg)
    backup.create(cfg)
    assert unrelated.read_bytes() == b"mine"


@pytest.mark.parametrize("problem", ["busy", "link", "directory", "replacement", "legacy"])
def test_undo_names_unremovable_staging(tmp_path, monkeypatch, problem):
    cfg, _, key, loose = stop_before_first_replacement(tmp_path)
    path = loose[-1]
    if problem == "busy":
        unlink = Path.unlink

        def remove(file, *args, **kwargs):
            if file == path:
                raise PermissionError("busy")
            return unlink(file, *args, **kwargs)

        monkeypatch.setattr(Path, "unlink", remove)
    elif problem == "link":
        os.link(path, key.parent / "other")
    elif problem == "replacement":
        path.rename(key.parent / "aside")
        write(path, b"mine")
    elif problem == "legacy":
        record = folders.pending_restore(cfg)
        record["staged"] = {str(key): path.name}
        write_state(cfg.database_path.parent / folders.MARKER, backup._encode_manifest(record))
    else:
        path.unlink()
        path.mkdir()
    with pytest.raises(backup.BackupError) as error:
        backup.restore(cfg, folders.pending_restore(cfg)["safety"])
    assert str(path) in str(error.value) and path.exists() and folders.pending_restore(cfg)
    if problem == "replacement":
        assert path.read_bytes() == b"mine"
        path.rename(key.parent / "mine")
        (key.parent / "aside").rename(path)
        assert backup.restore(cfg, folders.pending_restore(cfg)["safety"])["undo"]
        assert not path.exists()


def test_undo_tolerates_missing_retired_key_folder(tmp_path):
    cfg, _, key, loose = stop_before_first_replacement(tmp_path)
    loose[-1].unlink()
    key.parent.rmdir()
    assert backup.restore(cfg, folders.pending_restore(cfg)["safety"])["undo"]
    assert not key.parent.exists() and not folders.pending_restore(cfg)


@pytest.mark.parametrize("damage", ["parent", "name", "input"])
def test_undo_rejects_unsafe_staging_record(tmp_path, monkeypatch, damage):
    cfg, saved = example(tmp_path)
    safety = interrupt(cfg, saved, monkeypatch)
    record = folders.pending_restore(cfg)
    target = tmp_path / "elsewhere" / "unknown" if damage == "parent" else cfg.config_path
    target.parent.mkdir(exist_ok=True)
    path = write_state(target.with_name("notes" if damage == "name" else ".backup-config-01234567"), b"keep")
    if damage == "input":
        cfg = replace(cfg, inventory=InventoryConfig(path))
    info = path.stat()
    record["staged"] = {str(target): [path.name, info.st_dev, info.st_ino]}
    write_state(tmp_path / folders.MARKER, backup._encode_manifest(record))
    with pytest.raises(backup.BackupError):
        backup.restore(cfg, safety)
    assert folders.pending_restore(cfg) and path.read_bytes() == b"keep"


def test_undo_reports_all_busy_paths_and_removes_other_copies(tmp_path):
    cfg, _, _, loose = stop_before_first_replacement(tmp_path)
    for path in loose[:2]:
        os.link(path, path.with_suffix(".linked"))
    with pytest.raises(backup.BackupError) as error:
        backup.restore(cfg, folders.pending_restore(cfg)["safety"])
    assert all(str(path) in str(error.value) and path.exists() for path in loose[:2])
    assert not any(path.exists() for path in loose[2:])


def test_staging_record_precedes_data_and_legacy_marker_still_works(tmp_path, monkeypatch):
    cfg = secret_config(tmp_path)
    seed(cfg)
    saved = backup.create(cfg, include_secrets=True)
    original = shutil.copyfileobj
    checked = []

    def copy(source, output, *args, **kwargs):
        record = folders.pending_restore(cfg)
        if record:
            loose = [p for p in tmp_path.glob(".backup-*-*") if os.path.samestat(p.stat(), os.fstat(output.fileno()))]
            if loose:
                info = os.fstat(output.fileno())
                checked.append([loose[0].name, info.st_dev, info.st_ino] in record.get("staged", {}).values()
                               and info.st_size == 0)
        return original(source, output, *args, **kwargs)

    monkeypatch.setattr(shutil, "copyfileobj", copy)
    safety = stop_after_publication(cfg, saved, monkeypatch)
    assert checked == [True] * 4
    record = folders.pending_restore(cfg)
    record.pop("staged")
    write_state(tmp_path / folders.MARKER, backup._encode_manifest(record))
    assert backup.restore(cfg, safety)["undo"] and not folders.pending_restore(cfg)
    assert checked == [True] * 8


def test_undo_only_reinstates_unreferenced_key_and_removes_new_files(tmp_path, monkeypatch):
    cfg = secret_config(tmp_path)
    seed(cfg)
    saved = backup.create(cfg, include_secrets=True)
    key = tmp_path / "secret.txt"
    key.unlink()
    cfg = write_config(tmp_path, inventory=False)
    cfg.watch.database.unlink()
    safety = stop_after_publication(cfg, saved, monkeypatch)
    assert key.exists() and cfg.watch.database.exists()
    result = backup.restore(cfg, safety)
    assert "undo" in backup._restore_message(result).lower()
    assert not key.exists() and not cfg.watch.database.exists() and not folders.warning(cfg)
    assert backup.list_backups(cfg)[0].id == safety


def test_manual_steps_work_with_an_unused_key_file(tmp_path, monkeypatch):
    tmp_path /= "Köln Süd"
    tmp_path.mkdir()
    cfg = secret_config(tmp_path)
    seed(cfg)
    saved = backup.create(cfg, include_secrets=True)
    key = write_state(tmp_path / "secret.txt", b"unused now")
    cfg = write_config(tmp_path, inventory=False)
    original = cfg.config_path.read_bytes()
    safety = stop_after_publication(cfg, saved, monkeypatch, managed=False)
    assert key.read_bytes() != b"unused now"
    with monkeypatch.context() as patch:
        patch.setattr(backup, "_replace_staged", fail)
        with pytest.raises(backup.BackupError, match="Correct this first and run") as error:
            backup.restore(cfg, saved.id, include_managed=False)
    command = str(error.value).split("then run ")[-1]
    (tmp_path / folders.MARKER).unlink()
    run_recovery_command(command, cfg, safety)
    assert safety in command and key.read_bytes() == b"unused now"
    assert cfg.config_path.read_bytes() == original


def run_recovery_command(command, cfg, safety):
    args = ["cvebeacon", "--config", str(cfg.config_path), "backup", "restore", safety, "--no-managed"]
    if os.name == "nt":
        assert command == subprocess.list2cmdline(args)
        subprocess.run(command + " --yes", check=True)
    else:
        parsed = shlex.split(command)
        assert parsed == args
        assert cli.main([*parsed[1:], "--yes"]) == 0


def test_account_command_checks_again_after_the_password_prompt(tmp_path, monkeypatch, capsys):
    cfg, saved = example(tmp_path)
    _accounts(cfg)
    plan = folders.Folders(cfg, saved, backup.create(cfg), None)

    def typing(_):
        if not folders.pending_restore(cfg):
            plan.mark()
        return "a synthetic password 123"

    monkeypatch.setattr("cvebeacon.passwords.getpass.getpass", typing)
    assert cli.main(["--config", str(cfg.config_path), "users", "add", "late", "--email", "late@example.com"]) == 2
    assert "restore did not finish" in capsys.readouterr().err
    from cvebeacon.watch.users import UserStore
    assert UserStore(cfg.watch.users_database).find("late") is None


def test_update_without_config_option_refuses_during_restore(tmp_path, monkeypatch):
    from types import SimpleNamespace
    from cvebeacon import updater

    cfg, saved = example(tmp_path)
    folders.Folders(cfg, saved, backup.create(cfg), None).mark()
    monkeypatch.setattr(updater, "unsupported_reason", lambda: None)
    monkeypatch.setattr(updater.Policy, "read", lambda *_: SimpleNamespace(config=cfg.config_path))
    monkeypatch.setattr(updater, "Updater", lambda _: pytest.fail("the update started"))
    with pytest.raises(updater.UpdateError, match="restore did not finish"):
        updater.cli(SimpleNamespace(update_command="apply", from_request=False, version=None,
                                    config="missing.toml", policy="unused"))


@pytest.mark.parametrize("lost", ["child", "parent", "safety", "store", "marker", "substitute"])
def test_check_every_original_before_undo(tmp_path, monkeypatch, lost):
    cfg, saved = example(tmp_path)
    safety = stop_after_publication(cfg, saved, monkeypatch)
    kept = tmp_path / folders.KEPT / safety
    copy = saved.path.parent / safety
    marker = tmp_path / folders.MARKER
    paths = dict(child=kept / "inventories", parent=kept, safety=copy,
                 store=copy.parent, marker=marker, substitute=kept / "inventories")
    missing = paths[lost]
    missing.rename(tmp_path / "parked")
    if lost == "marker":
        write_state(marker, b"{")
    if lost == "substitute":
        missing.mkdir(mode=0o700)
    before = marker.read_bytes()
    with pytest.raises(backup.BackupError) as error:
        backup.restore(cfg, saved.id)
    check(cfg, True)
    text = str(error.value)
    for path in (marker, kept, copy, cfg.inventory_directory, missing):
        assert str(path) in text
    assert "remove" in text and "by hand" in text and "backup restore" in text
    assert marker.read_bytes() == before
    if lost == "substitute":
        missing.rmdir()
    if lost != "marker":
        (tmp_path / "parked").rename(missing)
    for role in folders.ROOTS:
        (tmp_path / role).rename(tmp_path / ("aside-" + role))
        (kept / role).rename(tmp_path / role)
    marker.unlink()
    run_recovery_command(text.split("then run ")[-1], cfg, safety)
    check(cfg, False)


def test_second_stop_never_saves_a_mixed_pair(tmp_path, monkeypatch):
    cfg, saved = example(tmp_path)
    before = stop_after_publication(cfg, saved, monkeypatch)
    after = stop_after_publication(cfg, saved, monkeypatch)
    assert before != after
    for safety in (before, after):
        item = backup.verify(cfg, safety)
        row = next(r for r in manifest(item)["databases"] if r["role"] == "state")
        assert values(item.path / row["backup"]) == []
    result = backup.restore(cfg, saved.id)
    assert any(str(tmp_path / folders.KEPT / after) in text for text in result["warnings"])
    assert Path(result["safety_path"]) == saved.path.parent / result["safety"]
    assert Path(result["kept"]) == tmp_path / folders.KEPT / result["safety"]
    check(cfg, True)


def test_all_pages_and_writes_during_pending_inventory_change(tmp_path, monkeypatch, capsys):
    from test_backup_managed_safety import _stage_pending_change
    from cvebeacon.web_sync_maintenance import Maintenance
    cfg, saved = example(tmp_path)
    _accounts(cfg)
    app = dashboard.create_app(cfg)
    app.extensions["dashboard_schedule_runner"] = fail
    admin, viewer = app.test_client(), app.test_client()
    _login(admin, "admin")
    _login(viewer, "viewer")
    _, part, journal, data = _stage_pending_change(cfg)
    folders.Folders(cfg, saved, backup.create(cfg), None).mark()
    for rule in app.url_map.iter_rules():
        if "POST" in rule.methods and rule.endpoint not in {"login", "logout", "backups.restore_backup"}:
            import re
            path = re.sub("<[^>]+>", "1", rule.rule)
            response = admin.post(path)
            assert response.status_code == 503 and "restore" in response.text, rule
    for path in ("/", "/inventory", "/operations/", "/backups/", "/reports", "/assets", "/history"):
        response = admin.get(path, follow_redirects=True)
        readable = path in {"/", "/inventory", "/backups/"}
        assert response.status_code == (200 if readable else 503), path
        assert response.text.count("A restore did not finish") == 1, path
        assert "--config" in response.text
        text = viewer.get(path, follow_redirects=True).text
        assert "An administrator has to finish a restore" in text and saved.id not in text
    assert "checked" in admin.get(f"/backups/?restore={saved.id}").text.split("Skip managed files")[0].split("omit_managed")[-1]
    manager = app.extensions["dashboard_jobs"]
    maintenance = Maintenance(manager)
    monkeypatch.setattr(maintenance, "_maintain", lambda *_: pytest.fail("maintenance ran"))
    maintenance.tick()
    for command in ("migrate", "run", "scan", "watch evaluate --all", "watch sync", "backup prune",
                    "users disable viewer", "inventory validate", "inventory restore-client absent"):
        assert cli.main(["--config", str(cfg.config_path), *command.split()]) == 2, command
        assert "restore did not finish" in capsys.readouterr().err
    monkeypatch.setattr(update_state, "migrate", lambda *_: pytest.fail("doctor migrated"))
    assert cli.main(["--config", str(cfg.config_path), "doctor", "--allow-watch-only"]) == 0
    assert journal.exists() and part.read_bytes() == data


def test_recovery_waits_for_matching_accounts(tmp_path, monkeypatch):
    from test_backup_managed_safety import _stage_pending_change
    cfg, saved = example(tmp_path)
    _accounts(cfg)
    saved = backup.create(cfg)
    current, part, journal, data = _stage_pending_change(cfg)
    safety = stop_after_publication(cfg, saved, monkeypatch)
    real = folders._move

    def stop(source, target):
        real(source, target)
        if target == cfg.inventory_directory:
            fail()

    with monkeypatch.context() as patch:
        patch.setattr(folders, "_move", stop)
        with pytest.raises(backup.BackupError):
            backup.restore(cfg, saved.id)
    try:
        inventory_journal.recover(cfg.inventory_directory, cfg.watch.users_database)
    except backup.CVEBeaconError as exc:
        assert "restore" in str(exc)
    assert part.read_bytes() == data and journal.exists()
    backup.restore(cfg, safety)
    inventory_journal.recover(cfg.inventory_directory, cfg.watch.users_database)
    assert current.read_bytes() == data and not journal.exists()


@pytest.mark.parametrize("issue", ["other", "future", "kept", "permissions", "zero"])
def test_prune_protects_distinct_copies(tmp_path, issue):
    root = tmp_path / "one"
    root.mkdir(mode=0o700)
    cfg = write_config(root, inventory=False)
    write(cfg.inventory_directory / CURRENT, b"only")
    if issue != "zero":
        seed(cfg)
    saved = backup.create(cfg)
    delay(saved, 30)
    if issue == "other":
        second = tmp_path / "two"
        second.mkdir(mode=0o700)
        cfg = write_config(second, inventory=False)
        cfg = replace(cfg, backup=replace(cfg.backup, directory=saved.path.parent))
        seed(cfg)
    if issue == "zero":
        seed(cfg)
    if issue == "kept":
        (root / folders.KEPT / saved.id).mkdir(parents=True, mode=0o700)
    if issue == "permissions":
        make_public(saved.path / "m000001.bin")
    new = backup.create(cfg, include_managed=issue not in ("permissions", "zero"))
    if issue == "future":
        delay(new, -30)
    result = backup.prune(policy(cfg))
    assert saved.path.is_dir() and new.path.is_dir()
    if issue == "other":
        assert "other installation" in result["warning"]
    if issue == "permissions":
        with pytest.raises(backup.BackupError, match="permissions"):
            backup.verify(cfg, saved.id)


def test_reserve_above_gaps_and_preserve_unrecorded_staging(tmp_path, monkeypatch):
    from datetime import datetime, timezone

    class Fixed(datetime):
        @classmethod
        def now(cls, tz=None):
            return cls(2026, 1, 1, tzinfo=timezone.utc)

    monkeypatch.setattr(backup, "datetime", Fixed)
    cfg, first = example(tmp_path)
    second = backup.create(cfg)
    first.path.rename(tmp_path / "parked")
    obsolete = tmp_path / folders.KEPT / second.id / ".new"
    validation = tmp_path / ".backup-validate-a1234567"
    write(validation / "0", b"private")
    write(obsolete / "inventories" / CURRENT, b"private")
    unrelated = write(tmp_path / ".backup-validate-personal" / "note", b"local")
    numbered = write(tmp_path / ".backup-validate-original" / "0", b"mine")
    third = backup.create(cfg)
    assert third.id == first.id + "-2"
    assert (obsolete / "inventories" / CURRENT).read_bytes() == b"private"
    assert (validation / "0").read_bytes() == b"private" and unrelated.read_bytes() == b"local"
    assert numbered.read_bytes() == b"mine"


def test_restore_storage_errors_and_validation_lifetime(tmp_path, monkeypatch):
    cfg = secret_config(tmp_path)
    seed(cfg)
    saved = backup.create(cfg, include_secrets=True)
    seen = []

    def full(self):
        seen.extend(tmp_path.glob(".backup-validate-*"))
        raise OSError(errno.ENOSPC, "disk full", str(self.stage))

    monkeypatch.setattr(folders.Folders, "prepare", full)
    with pytest.raises(backup.BackupError) as error:
        backup.restore(cfg, saved.id)
    assert not seen and "disk full" in str(error.value) and ".new" in str(error.value)


def test_web_reset_read_error_stops_before_swap(tmp_path, monkeypatch):
    from cvebeacon import web_inventory_sync
    from test_backup_create_managed import KEY
    cfg, _ = example(tmp_path)
    path = write(cfg.inventory_directory / f"{KEY}.web-sync", b"{}")
    saved = backup.create(cfg)
    path.write_bytes(b"live")
    read = web_inventory_sync.read_bytes

    def unreadable(source, *args):
        if source.name == path.name and ".new" in source.parts:
            raise OSError(errno.EIO, "cannot read state", str(source))
        return read(source, *args)

    monkeypatch.setattr(web_inventory_sync, "read_bytes", unreadable)
    with pytest.raises(backup.BackupError, match="cannot read state"):
        backup.restore(cfg, saved.id)
    assert path.read_bytes() == b"live" and not folders.pending_restore(cfg)


def test_preview_only_claims_known_clients_and_lists_external_databases(tmp_path):
    cfg, saved = example(tmp_path)
    other = replace(cfg, database_path=tmp_path / "elsewhere" / "state.db",
                    backup=replace(cfg.backup, directory=saved.path.parent))
    assert str(cfg.database_path) in backup.preview(other, saved.id)
    write(cfg.inventory_directory / ".archive" / "example", b"local")
    assert "Every current" not in backup.preview(cfg, saved.id)
    folders.Folders(cfg, saved, backup.create(cfg), None).mark()
    assert "Every current" not in backup.preview(cfg, saved.id)


def test_backup_directory_outside_managed_folders(tmp_path):
    cfg, _ = example(tmp_path)
    cfg = replace(cfg, backup=replace(cfg.backup, directory=cfg.inventory_directory / "store"))
    with pytest.raises(backup.BackupError, match="managed"):
        backup.create(cfg)
    assert not cfg.backup.directory.exists()


def test_job_log_number_after_restore_and_private_output(tmp_path):
    cfg, _ = example(tmp_path)
    _accounts(cfg)
    store = JobStore(backup.jobs_database(cfg).parent)
    store.initialize()
    saved = backup.create(cfg)
    write(store.log_directory / "job-75.log", b"old")
    backup.restore(cfg, saved.id)
    job = store.create("backup-restore", "admin", [])
    assert job.id > 75
    write(Path(job.log_path), b"private log")
    store.finish(job.id, "failed", exit_code=2, message="private message")
    app = dashboard.create_app(cfg)
    for role in ("admin", "viewer"):
        client = app.test_client()
        _login(client, role)
        for url in ("/operations/jobs", f"/operations/jobs/{job.id}"):
            text = client.get(url, follow_redirects=True).text
            assert ("private message" in text) == (role == "admin")
            if url.endswith(str(job.id)):
                assert ("private log" in text) == (role == "admin")


def test_restore_private_database_before_filling(tmp_path, monkeypatch):
    cfg, saved = example(tmp_path)
    cfg.database_path.unlink()
    connect = sqlite3.connect
    checked = []

    def record(path, *args, **kwargs):
        if path == cfg.database_path and not checked:
            assert_private(path)
            checked.append(path)
        return connect(path, *args, **kwargs)

    monkeypatch.setattr(sqlite3, "connect", record)
    backup.restore(cfg, saved.id)
    assert checked == [cfg.database_path]


def test_restore_submission_cannot_cross_locked_publication(tmp_path, monkeypatch):
    cfg, saved = example(tmp_path)
    manager = JobManager(cfg, None)
    monkeypatch.setattr(manager, "start_thread", lambda: None)
    with backup._locked(cfg, "backup-restore"):
        with pytest.raises((backup.BackupBusy, backup.RunInProgress)):
            manager.submit("backup-restore", started_by="admin", argv=[saved.id], audit=False)
    assert not manager.store.active()


def test_exclusive_second_reservation(tmp_path, monkeypatch):
    cfg, _ = example(tmp_path)
    create = backup._exclusive_directory
    raced = []

    def competing_create(path):
        if path.parent == backup.backup_root(cfg) and not raced:
            raced.append(path)
            create(path)
            write(path / "other", b"unrelated")
        return create(path)

    monkeypatch.setattr(backup, "_exclusive_directory", competing_create)
    saved = backup.create(cfg)
    assert saved.path != raced[0] and list(raced[0].iterdir()) == [raced[0] / "other"]


def test_dashboard_finishes_interrupted_cli_restore_with_job_intact(tmp_path, monkeypatch):
    cfg, _ = example(tmp_path)
    store = JobStore(backup.jobs_database(cfg).parent)
    store.initialize()
    saved = backup.create(cfg)
    stop_after_publication(cfg, saved, monkeypatch, managed=False)
    job = store.create("backup-restore", "admin", [])
    store.mark_running(job.id)
    monkeypatch.setenv("CVEBEACON_DASHBOARD_JOB", str(job.id))
    backup.restore(cfg, saved.id, include_managed=False)
    assert store.get(job.id).status == "running"


def test_empty_safety_does_not_replace_only_managed_inventory(tmp_path):
    cfg = write_config(tmp_path, inventory=False)
    path = write(cfg.inventory_directory / CURRENT)
    saved = backup.create(cfg)
    delay(saved, 30)
    path.unlink()
    backup.restore(cfg, saved.id)
    path.unlink()
    backup.create(cfg, include_managed=False)
    assert saved.id not in backup.prune(policy(cfg))["removed"]
    assert backup.verify(cfg, saved.id).managed == "included"


def test_unverified_managed_files_survive_even_without_a_database_minimum(tmp_path):
    cfg, saved = example(tmp_path)
    delay(saved, 30)
    (saved.path / "m000001.bin").unlink()
    backup.prune(policy(cfg, 0))
    assert saved.path.exists()


def test_last_backup_ignores_future_dates_and_other_installations(tmp_path):
    cfg, saved = example(tmp_path)
    future = backup.create(cfg)
    delay(future, -2)
    assert backup.summary(cfg)["last_id"] == saved.id
    other = replace(cfg, database_path=tmp_path / "second.db")
    assert backup.summary(other)["last_id"] is None


def test_read_only_start_does_not_initialize_job_or_user_storage(tmp_path, monkeypatch):
    cfg, saved = example(tmp_path)
    _accounts(cfg)
    folders.Folders(cfg, saved, backup.create(cfg), None).mark()
    manager = JobManager(cfg, None)
    assert not manager.store.path.exists()
    from cvebeacon.watch.users import UserStore
    monkeypatch.setattr(UserStore, "initialize", fail)
    monkeypatch.setattr(cli.scheduling, "timer_control", lambda action: "disabled")
    for args in (["users", "list"], ["schedule", "timer-control", "status"]):
        assert cli.main(["--config", str(cfg.config_path), *args]) == 0


@pytest.mark.parametrize("where", ["stage", "move", "safety"])
def test_io_error_names_the_path_even_when_the_system_omits_it(tmp_path, monkeypatch, where):
    cfg, saved = example(tmp_path)
    original = {"stage": backup._stage_file, "safety": backup.copy_sqlite, "move": Path.rename}[where]
    targets = []

    def refuse(source, target, *args, **kwargs):
        if not targets or where == "move":
            targets.append(str(target if where != "move" else source))
            fail()
        return original(source, target, *args, **kwargs)

    if where == "move":
        monkeypatch.setattr(Path, "rename", refuse)
        monkeypatch.setattr(folders.time, "sleep", lambda _: None)
    else:
        monkeypatch.setattr(backup, original.__name__, refuse)
    with pytest.raises(backup.BackupError) as error:
        backup.restore(cfg, saved.id)
    assert "full" in str(error.value) and targets[0] in str(error.value)


def test_status_pages_and_commands_leave_absent_state_absent(tmp_path):
    cfg, saved = example(tmp_path)
    _accounts(cfg)
    cfg.database_path.unlink()
    folders.Folders(cfg, saved, backup.create(cfg), None).mark()
    for command in ("source-status", "history"):
        assert cli.main(["--config", str(cfg.config_path), command]) == 0
        assert not cfg.database_path.exists()
    browser = dashboard.create_app(cfg).test_client()
    _login(browser, "admin")
    for path in ("/", "/history"):
        assert browser.get(path).status_code == 200 and not cfg.database_path.exists()


def test_unreadable_marker_links_to_admin_instructions_only(tmp_path):
    cfg, _ = example(tmp_path)
    _accounts(cfg)
    write_state(tmp_path / folders.MARKER, b"{")
    app = dashboard.create_app(cfg)
    admin, viewer = app.test_client(), app.test_client()
    _login(admin, "admin")
    _login(viewer, "viewer")
    home = admin.get("/").text
    assert "restore marker is unreadable" in home and "/backups/" in home
    assert "Stop writers" not in home and "Stop writers" in admin.get("/backups/").text
    assert "Stop writers" not in viewer.get("/backups/").text


def test_cross_volume_move_names_failing_directory(tmp_path, monkeypatch):
    cfg, saved = example(tmp_path)

    def wrong_volume(*args):
        raise OSError(errno.EXDEV, "cross volume")

    monkeypatch.setattr(folders, "_move", wrong_volume)
    with pytest.raises(backup.BackupError) as error:
        backup.restore(cfg, saved.id)
    assert "cross volume" in str(error.value) and str(cfg.inventory_directory) in str(error.value)


def test_pending_restore_offers_only_recovery(tmp_path):
    cfg, saved = example(tmp_path)
    _accounts(cfg)
    app = dashboard.create_app(cfg)
    admin = app.test_client()
    _login(admin, "admin")
    folders.Folders(cfg, saved, backup.create(cfg), None).mark()
    page = admin.get("/backups/").text
    assert f'href="/backups/?restore={saved.id}">Finish restore' in page
    for action in ("verify", "create", "prune", "download"):
        assert f'action="/backups/{action}"' not in page
    denied = admin.post("/backups/verify")
    assert denied.status_code == 503 and "account-menu" in denied.text and "Finish restore" in denied.text


@pytest.mark.parametrize("compressed", [False, True])
@pytest.mark.parametrize("role", ["state", "watch"])
def test_restore_after_moving_a_damaged_live_database_away(tmp_path, role, compressed):
    root = tmp_path / "app"
    root.mkdir(mode=0o700)
    cfg = write_config(root, inventory=False)
    seed(cfg)
    saved = backup.create(cfg, compress_state=compressed)
    live = cfg.database_path if role == "state" else cfg.watch.database
    live.write_bytes(b"damaged " * 4096)
    with pytest.raises(backup.BackupError, match="DatabaseError"):
        backup.restore(cfg, saved.id)
    assert live.read_bytes() == b"damaged " * 4096
    for suffix in ("", "-wal", "-shm"):
        path = Path(f"{live}{suffix}")
        if path.exists():
            path.rename(tmp_path / path.name)
    backup.restore(cfg, saved.id)
    assert values(live) == [f"{role} original"]
    assert (tmp_path / live.name).read_bytes() == b"damaged " * 4096
