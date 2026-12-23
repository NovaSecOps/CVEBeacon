"""Regression coverage for backup publication, pruning and operator guidance."""

from __future__ import annotations

from contextlib import closing
import errno
import html
import json
import os
from pathlib import Path
import re
import shutil
import sqlite3
from dataclasses import replace
from datetime import datetime, timedelta, timezone

import pytest

from cvebeacon import (
    backup,
    backup_managed,
    backup_managed_payload,
    cli,
    dashboard,
    inventory_journal,
    managed_inventory,
    restore_marker,
    web_assets,
)
from cvebeacon.config import BackupConfig
from cvebeacon.dashboard_jobs import exit_meaning
from cvebeacon.locking import OperationLock
from cvebeacon.models import Asset
from cvebeacon.private_storage import private_directory
from cvebeacon.state import StateStore
from cvebeacon.watch.store import WatchStore
from cvebeacon.watch.users import BOOTSTRAP, UserStore
from test_backup_managed import make_public
from watch_support import write_config

PASSWORD = "Synthetic backup password 123"
CLIENT = "Example client"
KEY = managed_inventory.client_key(CLIENT)
CURRENT = f"{KEY}.json"
CHUNK = backup_managed_payload._CHUNK


def write(path: Path, data: bytes = b"opaque") -> Path:
    private_directory(path.parent, owner_only=True)
    web_assets.replace_bytes(path, data)
    return path


def seed(config):
    StateStore(config.database_path).initialize()
    WatchStore(config.watch.database).initialize()
    with closing(sqlite3.connect(config.database_path)) as db, db:
        db.execute("CREATE TABLE backup_sentinel(value TEXT)")
        db.execute("INSERT INTO backup_sentinel VALUES ('state original')")
        db.commit()
    with closing(sqlite3.connect(config.watch.database)) as db, db:
        db.execute("CREATE TABLE backup_sentinel(value TEXT)")
        db.execute("INSERT INTO backup_sentinel VALUES ('watch original')")
        db.commit()


def values(path):
    with closing(sqlite3.connect(path)) as db, db:
        return [row[0] for row in db.execute("SELECT value FROM backup_sentinel")]


def manifest(created):
    return json.loads((created.path / "manifest.json").read_text(encoding="utf-8"))


def write_manifest(created, value):
    (created.path / "manifest.json").write_text(
        json.dumps(value), encoding="utf-8", newline="\n")


def delay(created, days):
    value = manifest(created)
    value["created_at"] = (
        datetime.now(timezone.utc) - timedelta(days=days)
    ).isoformat(timespec="seconds")
    write_manifest(created, value)


def accounts(config):
    users = UserStore(config.watch.users_database)
    if not users.dashboard_accounts():
        users.add("admin", password=PASSWORD, is_admin=True, authorization=BOOTSTRAP)
    return users


def login(client):
    page = client.get("/login")
    token = re.search(r'name="csrf" value="([^"]+)"', page.text)[1]
    response = client.post(
        "/login", data={"csrf": token, "username": "admin", "password": PASSWORD})
    assert response.status_code == 303


def page_text(markup):
    return " ".join(html.unescape(re.sub(r"<[^>]+>", " ", markup)).split())


def secret_config(tmp_path):
    secret = tmp_path / "secret.txt"
    web_assets.replace_bytes(secret, b"synthetic secret")
    channels = """
[watch.channels.mail]
type = "smtp"
host = "smtp.example.com"
from = "alerts@example.com"
to = ["security@example.com"]
password_file = "secret.txt"
"""
    return write_config(tmp_path, inventory=False, channels=channels)


def _manifest_matches(path: Path, target: str | None) -> bool:
    try:
        value = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError, TypeError):
        return False
    section = value.get("managed")
    if target is None:
        return "managed" not in value
    return isinstance(section, dict) and section.get("status") == target


@pytest.mark.skipif(os.name != "nt", reason="Windows delete sharing")
@pytest.mark.parametrize("persistent", [False, True])
def test_manifest_publication_waits_for_a_brief_reader(tmp_path, monkeypatch, persistent, capsys):
    from types import SimpleNamespace
    from cvebeacon import publication

    config = write_config(tmp_path, inventory=False)
    write(config.inventory_directory / CURRENT)
    publish = backup._write_manifest
    closed = []

    def read_baseline(destination, value):
        if value["managed"]["status"] != "included":
            return publish(destination, value)
        with (destination / "manifest.json").open("rb") as reader:
            def release(_):
                if not persistent:
                    reader.close()
                    closed.append(True)
            clock = SimpleNamespace(monotonic=iter([0, 1, 3]).__next__, sleep=release)
            with monkeypatch.context() as patch:
                patch.setattr(publication, "time", clock)
                publish(destination, value)

    monkeypatch.setattr(backup, "_write_manifest", read_baseline)
    if persistent:
        assert cli.main(["--config", str(config.config_path), "backup", "create"]) == 1
        message = capsys.readouterr().err
        saved, = backup.list_backups(config)
        assert str(saved.path / "manifest.json") in message and "close open readers" in message
        assert "without managed data" in message and backup.MANAGED_BASELINE_REASON in message
        assert backup.verify(config, saved.id).managed_reason == backup.MANAGED_BASELINE_REASON
        assert not list(saved.path.glob("m*.bin"))
        return
    created = backup.create(config)
    assert closed == [True] and created.managed == "included"
    assert backup.verify(config, created.id).managed == "included"


@pytest.mark.parametrize("interrupt", ["replace", "cleanup"])
@pytest.mark.parametrize(
    "include_managed,target",
    [(False, None), (True, "failed"), (True, "included")],
    ids=["version-1", "version-2-baseline", "version-2-included"],
)
def test_manifest_interrupt_keeps_the_published_backup(
        tmp_path, monkeypatch, capsys, include_managed, target, interrupt):
    config = write_config(tmp_path, inventory=False)
    seed(config)
    real_replace = os.replace
    real_unlink = Path.unlink

    def replace_then_interrupt(source, destination):
        real_replace(source, destination)
        if Path(destination).name == "manifest.json" and _manifest_matches(destination, target):
            raise KeyboardInterrupt

    def cleanup_interrupt(self, *args, **kwargs):
        if self.name == ".manifest-completing":
            manifest_path = self.parent / "manifest.json"
            if manifest_path.exists() and _manifest_matches(manifest_path, target):
                raise KeyboardInterrupt
        return real_unlink(self, *args, **kwargs)

    with monkeypatch.context() as patch:
        if interrupt == "replace":
            patch.setattr(os, "replace", replace_then_interrupt)
        else:
            patch.setattr(Path, "unlink", cleanup_interrupt)
        assert cli.main([
            "--config", str(config.config_path), "backup", "create",
            *([] if include_managed else ["--no-managed"]),
        ]) == 130
    output = capsys.readouterr()
    text = output.out + output.err
    saved = backup.list_backups(config)
    assert len(saved) == 1
    created = saved[0]
    expected = "not included" if target is None else target
    assert created.valid and created.managed == expected
    assert created.id in text
    assert expected in text
    assert "saved without managed data" not in text
    assert backup.verify(config, created.id).managed == expected


def test_publish_syncs_secrets_and_folder_before_each_manifest(tmp_path, monkeypatch):
    config = secret_config(tmp_path)
    seed(config)
    write(config.inventory_directory / CURRENT, b"managed bytes")
    calls = []
    real_sync = backup._sync_directory

    def record(path):
        path = Path(path)
        status = None
        if path.name != "secrets":
            manifest_path = path / "manifest.json"
            if manifest_path.exists():
                status = json.loads(
                    manifest_path.read_text(encoding="utf-8")
                ).get("managed", {}).get("status")
        calls.append((path, status))
        return real_sync(path)

    monkeypatch.setattr(backup, "_sync_directory", record)
    created = backup.create(config, include_secrets=True)
    root = backup.backup_root(config).resolve()
    labels = []
    for path, status in calls:
        if path == root:
            labels.append(("root", status))
        elif path == created.path:
            labels.append(("folder", status))
        elif path == created.path / "secrets":
            labels.append(("secrets", status))
        else:
            raise AssertionError(f"unexpected sync path: {path}")
    assert labels == [
        ("secrets", None),
        ("folder", None),
        ("folder", "failed"),
        ("root", None),
        ("folder", "failed"),
        ("folder", "included"),
        ("root", None),
    ]


def test_sync_failure_after_baseline_manifest_names_saved_backup(tmp_path, monkeypatch, capsys):
    config = write_config(tmp_path, inventory=False)
    seed(config)
    real_sync = backup._sync_directory

    def fail_published_folder(path):
        manifest_path = Path(path) / "manifest.json"
        if manifest_path.exists():
            status = json.loads(
                manifest_path.read_text(encoding="utf-8")
            ).get("managed", {}).get("status")
            if status == "failed":
                raise OSError(errno.EIO, "sync failed")
        return real_sync(path)

    monkeypatch.setattr(backup, "_sync_directory", fail_published_folder)
    assert cli.main(["--config", str(config.config_path), "backup", "create"]) == 2
    output = capsys.readouterr()
    saved = backup.list_backups(config)
    assert len(saved) == 1
    created = saved[0]
    assert created.valid and created.managed == "failed"
    assert created.id in output.err
    assert "storage did not confirm it" in output.err.casefold()
    assert restore_marker.command(config, "backup", "verify", created.id) in output.err
    assert backup.verify(config, created.id).managed == "failed"


def test_included_sync_failure_is_not_downgraded_to_failed(tmp_path, monkeypatch, capsys):
    config = write_config(tmp_path, inventory=False)
    seed(config)
    write(config.inventory_directory / CURRENT, b"managed bytes")
    real_sync = backup._sync_directory
    real_write = backup._write_manifest

    def fail_included_sync(path):
        manifest_path = Path(path) / "manifest.json"
        if manifest_path.exists():
            value = json.loads(manifest_path.read_text(encoding="utf-8"))
            if value.get("managed", {}).get("status") == "included":
                raise OSError(errno.EIO, "sync failed")
        return real_sync(path)

    def fail_fallback_write(destination, value):
        managed = value.get("managed") or {}
        if (managed.get("status") == "failed"
                and managed.get("reason") != backup.MANAGED_BASELINE_REASON):
            raise OSError(errno.ENOSPC, "No space left on device")
        return real_write(destination, value)

    monkeypatch.setattr(backup, "_sync_directory", fail_included_sync)
    monkeypatch.setattr(backup, "_write_manifest", fail_fallback_write)
    assert cli.main(["--config", str(config.config_path), "backup", "create"]) == 2
    output = capsys.readouterr()
    saved = backup.list_backups(config)
    assert len(saved) == 1
    created = saved[0]
    assert created.valid and created.managed == "included"
    assert created.id in output.err
    assert "storage did not confirm it" in output.err.casefold()
    assert restore_marker.command(config, "backup", "verify", created.id) in output.err
    assert list(created.path.glob("m*.bin"))
    assert backup.verify(config, created.id).managed == "included"


def test_specific_failure_sync_failure_reports_saved_backup_not_baseline(
        tmp_path, monkeypatch, capsys):
    config = write_config(tmp_path, inventory=False)
    seed(config)
    make_public(write(config.inventory_directory / CURRENT, b"managed bytes"))
    real_sync = backup._sync_directory

    def fail_specific_failure_sync(path):
        manifest_path = Path(path) / "manifest.json"
        if manifest_path.exists():
            value = json.loads(manifest_path.read_text(encoding="utf-8"))
            managed = value.get("managed") or {}
            if (managed.get("status") == "failed"
                    and managed.get("reason") != backup.MANAGED_BASELINE_REASON):
                raise OSError(errno.EIO, "sync failed")
        return real_sync(path)

    monkeypatch.setattr(backup, "_sync_directory", fail_specific_failure_sync)
    assert cli.main(["--config", str(config.config_path), "backup", "create"]) == 2
    output = capsys.readouterr()
    saved = backup.list_backups(config)
    assert len(saved) == 1
    created = saved[0]
    assert created.valid and created.managed == "failed"
    assert created.id in output.err
    assert "storage did not confirm it" in output.err.casefold()
    assert restore_marker.command(config, "backup", "verify", created.id) in output.err
    on_disk = manifest(created)
    assert on_disk["managed"]["status"] == "failed"
    assert on_disk["managed"]["reason"] != backup.MANAGED_BASELINE_REASON
    assert "private" in on_disk["managed"]["reason"]


@pytest.mark.parametrize("boundary", ["rename", "cleanup", "folder-sync", "root-sync"])
def test_keyboard_interrupt_after_included_publication_reports_disk_status(
        tmp_path, monkeypatch, capsys, boundary):
    config = write_config(tmp_path, inventory=False)
    seed(config)
    write(config.inventory_directory / CURRENT, b"managed bytes")
    real_write = backup._write_manifest
    real_replace = os.replace
    real_unlink = Path.unlink
    real_sync = backup._sync_directory
    root_calls = []

    def include_target(value):
        return value.get("managed", {}).get("status") == "included"

    def write_then_interrupt(destination, value):
        real_write(destination, value)
        if include_target(value) and boundary == "rename":
            raise KeyboardInterrupt

    def replace_then_interrupt(source, destination):
        real_replace(source, destination)
        if (Path(destination).name == "manifest.json"
                and _manifest_matches(destination, "included") and boundary == "rename"):
            raise KeyboardInterrupt

    def cleanup_interrupt(self, *args, **kwargs):
        if (self.name == ".manifest-completing" and boundary == "cleanup"
                and (self.parent / "manifest.json").exists()
                and _manifest_matches(self.parent / "manifest.json", "included")):
            raise KeyboardInterrupt
        return real_unlink(self, *args, **kwargs)

    def sync_interrupt(path):
        path = Path(path)
        if boundary == "folder-sync":
            manifest_path = path / "manifest.json"
            if manifest_path.exists() and _manifest_matches(manifest_path, "included"):
                raise KeyboardInterrupt
        if boundary == "root-sync" and path == backup.backup_root(config).resolve():
            root_calls.append(path)
            if len(root_calls) == 2:
                raise KeyboardInterrupt
        return real_sync(path)

    with monkeypatch.context() as patch:
        if boundary == "rename":
            patch.setattr(backup, "_write_manifest", write_then_interrupt)
        elif boundary == "cleanup":
            patch.setattr(Path, "unlink", cleanup_interrupt)
        else:
            patch.setattr(backup, "_sync_directory", sync_interrupt)
        assert cli.main(["--config", str(config.config_path), "backup", "create"]) == 130
    output = capsys.readouterr()
    text = output.err.casefold()
    saved = backup.list_backups(config)
    assert len(saved) == 1
    created = saved[0]
    assert created.valid and created.managed == "included"
    assert created.id.casefold() in text
    assert "included" in text
    assert "saved without managed data" not in text
    assert list(created.path.glob("m*.bin"))
    assert backup.verify(config, created.id).managed == "included"


def test_keyboard_interrupt_with_unreadable_manifest_asks_for_verify_only(
        tmp_path, monkeypatch, capsys):
    config = write_config(tmp_path, inventory=False)
    seed(config)
    write(config.inventory_directory / CURRENT, b"managed bytes")
    real_write = backup._write_manifest

    def write_corrupt_then_interrupt(destination, value):
        real_write(destination, value)
        if value.get("managed", {}).get("status") == "included":
            web_assets.replace_bytes(destination / "manifest.json", b"not json")
            raise KeyboardInterrupt

    monkeypatch.setattr(backup, "_write_manifest", write_corrupt_then_interrupt)
    assert cli.main(["--config", str(config.config_path), "backup", "create"]) == 130
    output = capsys.readouterr()
    text = output.err
    lowered = text.casefold()
    listed = backup.list_backups(config)
    assert len(listed) == 1
    created = listed[0]
    assert not created.valid
    assert created.id.casefold() in lowered
    assert restore_marker.command(config, "backup", "verify", created.id).casefold() in lowered
    assert "included" not in lowered
    assert "failed" not in lowered
    assert "not included" not in lowered
    assert "saved without managed data" not in lowered
    assert (created.path / "manifest.json").exists()


def test_sync_failure_before_first_manifest_removes_new_folder(
        tmp_path, monkeypatch, capsys):
    config = write_config(tmp_path, inventory=False)
    seed(config)

    def fail_sync(path):
        raise OSError(errno.EIO, "sync failed")

    monkeypatch.setattr(backup, "_sync_directory", fail_sync)
    assert cli.main(["--config", str(config.config_path), "backup", "create"]) == 2
    output = capsys.readouterr()
    assert backup.list_backups(config) == []
    root = backup.backup_root(config)
    assert not root.exists() or not list(root.iterdir())
    assert "sync failed" in output.err


def test_lock_release_error_after_creation_names_saved_backup(tmp_path, monkeypatch, capsys):
    config = write_config(tmp_path, inventory=False)
    seed(config)
    real_release = OperationLock.release
    failed = []

    def release_then_fail(self):
        real_release(self)
        if not failed:
            failed.append(True)
            raise OSError(errno.EIO, "release failed")

    monkeypatch.setattr(OperationLock, "release", release_then_fail)
    assert cli.main(["--config", str(config.config_path), "backup", "create"]) == 2
    output = capsys.readouterr()
    saved = backup.list_backups(config)
    assert len(saved) == 1
    created = saved[0]
    assert created.valid and created.managed == "included"
    assert created.id in output.err
    assert "included" in output.err
    assert restore_marker.command(config, "backup", "verify", created.id) in output.err
    assert backup.verify(config, created.id).managed == "included"


def test_changed_same_size_blob_before_manifest_fails_managed_and_keeps_failed_manifest(
        tmp_path, monkeypatch, capsys):
    config = write_config(tmp_path, inventory=False)
    seed(config)
    write(config.inventory_directory / CURRENT, b"original")
    real_stage = backup_managed_payload.stage

    def stage_then_damage(config_arg, destination):
        section = real_stage(config_arg, destination)
        row = next(item for item in section["files"] if item["basename"] == CURRENT)
        blob = destination / row["name"]
        data = blob.read_bytes()
        changed = bytes([data[0] ^ 0xFF]) + data[1:]
        assert len(changed) == len(data)
        web_assets.replace_bytes(blob, changed)
        return section

    monkeypatch.setattr(backup_managed_payload, "stage", stage_then_damage)
    assert not hasattr(backup_managed_payload, "check_staged")
    assert cli.main(["--config", str(config.config_path), "backup", "create"]) == 1
    output = capsys.readouterr()
    saved = backup.list_backups(config)
    assert len(saved) == 1
    created = saved[0]
    assert created.valid and created.managed == "failed"
    assert created.id in output.err
    assert "could not be verified" in (created.managed_reason or "")
    on_disk = manifest(created)
    assert on_disk["managed"]["status"] == "failed"
    assert not list(created.path.glob("m*.bin"))
    assert backup.verify(config, created.id).managed == "failed"
    with closing(sqlite3.connect(config.database_path)) as db, db:
        db.execute("DELETE FROM backup_sentinel")
        db.execute("INSERT INTO backup_sentinel VALUES ('changed live')")
        db.commit()
    backup.restore(config, created.id)
    assert values(config.database_path) == ["state original"]


def _copy_same_second_backups(config, kind):
    if kind == "v1":
        base = backup.create(config, include_managed=False)
    elif kind == "included":
        base = backup.create(config, include_managed=True)
    else:
        make_public(write(config.inventory_directory / CURRENT, b"managed bytes"))
        base = backup.create(config, include_managed=True)
        assert base.managed == "failed"
    stamp = base.id
    root = base.path.parent
    old = (datetime.now(timezone.utc) - timedelta(days=30)).isoformat(timespec="seconds")
    names = [stamp] + [f"{stamp}-{suffix}" for suffix in range(1, 11)]
    for name in names[1:]:
        private_directory(root / name, owner_only=True)
        shutil.copytree(base.path, root / name, dirs_exist_ok=True)
    for name in names:
        path = root / name
        value = json.loads((path / "manifest.json").read_text(encoding="utf-8"))
        value["id"] = name
        value["created_at"] = old
        (path / "manifest.json").write_text(
            json.dumps(value), encoding="utf-8", newline="\n")
    return stamp, names


@pytest.mark.parametrize("kind", ["v1", "included", "failed"])
def test_retention_orders_same_second_suffixes_numerically(tmp_path, kind):
    config = write_config(tmp_path, inventory=False)
    seed(config)
    stamp, names = _copy_same_second_backups(config, kind)
    expected = [f"{stamp}-{suffix}" for suffix in range(10, 0, -1)] + [stamp]
    assert [item.id for item in backup.list_backups(config)] == expected
    policy = replace(config, backup=BackupConfig(retention_days=1, keep_min=1))
    result = backup.prune(policy)
    newest = f"{stamp}-10"
    assert set(result["removed"]) == set(names) - {newest}
    assert [item.id for item in backup.list_backups(config)] == [newest]


@pytest.mark.parametrize("damage", ["blob", "database"])
def test_prune_does_not_let_unverifiable_newer_backup_displace_older(tmp_path, damage):
    config = write_config(tmp_path, inventory=False)
    seed(config)
    write(config.inventory_directory / CURRENT, b"managed bytes")
    older = backup.create(config)
    newer = backup.create(config)
    delay(older, 30)
    delay(newer, 30)
    if damage == "blob":
        row = next(item for item in manifest(newer)["managed"]["files"]
                   if item["basename"] == CURRENT)
        (newer.path / row["name"]).unlink()
    else:
        row = next(item for item in manifest(newer)["databases"] if item["exists"])
        (newer.path / row["backup"]).unlink()
    with pytest.raises(backup.BackupError):
        backup.verify(config, newer.id)
    policy = replace(config, backup=BackupConfig(retention_days=1, keep_min=1))
    result = backup.prune(policy)
    if damage == "blob":
        assert not result["removed"]
        assert [item.id for item in backup.list_backups(config)] == [newer.id, older.id]
        assert backup._verify(config, newer.id, include_managed=False)[0].valid
    else:
        assert result["removed"] == [newer.id]
        assert [item.id for item in backup.list_backups(config)] == [older.id]


def test_prune_does_not_let_zero_database_backup_displace_database_copy(tmp_path):
    config = write_config(tmp_path, inventory=False)
    seed(config)
    older = backup.create(config)
    for path in (config.database_path, config.watch.database):
        Path(path).unlink()
        for suffix in ("-wal", "-shm", "-journal"):
            Path(str(path) + suffix).unlink(missing_ok=True)
    newer = backup.create(config)
    assert newer.databases == 0
    delay(older, 30)
    delay(newer, 30)
    policy = replace(config, backup=BackupConfig(retention_days=1, keep_min=1))
    result = backup.prune(policy)
    assert result["removed"] == []
    assert [item.id for item in backup.list_backups(config)] == [newer.id, older.id]


def test_prune_does_no_hashing_when_nothing_is_old_enough(tmp_path, monkeypatch):
    config = write_config(tmp_path, inventory=False)
    seed(config)
    created = backup.create(config)
    calls = []

    def record(*args, **kwargs):
        calls.append(args)
        raise AssertionError("verified a recent backup")

    monkeypatch.setattr(backup, "_verify", record)
    result = backup.prune(config)
    assert result == {"removed": [], "kept": 1}
    assert calls == []
    assert [item.id for item in backup.list_backups(config)] == [created.id]


def test_prune_delete_failure_continues_and_reports_id(tmp_path, monkeypatch, capsys):
    config = write_config(
        tmp_path, inventory=False,
        extra="\n[backup]\nretention_days = 1\nkeep_min = 0\n",
    )
    seed(config)
    first = backup.create(config)
    failed = backup.create(config)
    third = backup.create(config)
    for item in (first, failed, third):
        delay(item, 30)
    real_rmtree = shutil.rmtree

    def guarded(path, *args, **kwargs):
        if Path(path).name == failed.id:
            raise PermissionError("busy folder")
        return real_rmtree(path, *args, **kwargs)

    monkeypatch.setattr(backup.shutil, "rmtree", guarded)
    assert cli.main(["--config", str(config.config_path), "backup", "prune"]) == 2
    output = capsys.readouterr()
    assert failed.id in output.err
    assert [item.id for item in backup.list_backups(config)] == [failed.id]
    assert not first.path.exists() and not third.path.exists()


@pytest.mark.parametrize("keep_min", [0, 1])
def test_prune_protects_the_last_unverifiable_database_backup_only_with_a_minimum(tmp_path, keep_min):
    config = write_config(tmp_path, inventory=False)
    seed(config)
    created = backup.create(config)
    row = next(item for item in manifest(created)["databases"] if item["exists"])
    (created.path / row["backup"]).unlink()
    delay(created, 30)
    with pytest.raises(backup.BackupError):
        backup.verify(config, created.id)
    policy = replace(config, backup=BackupConfig(retention_days=1, keep_min=keep_min))
    result = backup.prune(policy)
    if keep_min:
        assert created.id in result.pop("warning")
    assert result == {"removed": [] if keep_min else [created.id], "kept": keep_min}
    assert created.path.exists() == bool(keep_min)


def test_prune_lets_an_unverifiable_backup_age_out_when_verified_copy_remains(tmp_path):
    config = write_config(tmp_path, inventory=False)
    seed(config)
    stale = backup.create(config, include_managed=False)
    good = backup.create(config, include_managed=False)
    row = next(item for item in manifest(stale)["databases"] if item["exists"])
    (stale.path / row["backup"]).unlink()
    delay(stale, 30)
    delay(good, 30)
    policy = replace(config, backup=BackupConfig(retention_days=1, keep_min=1))
    result = backup.prune(policy)
    assert result["removed"] == [stale.id]
    assert [item.id for item in backup.list_backups(config)] == [good.id]


@pytest.mark.parametrize("busy", [False, True], ids=["cleanup", "busy-unlink"])
def test_failed_manifest_blob_cleanup_is_best_effort_and_warns_for_leftovers(
        tmp_path, monkeypatch, capsys, busy):
    config = write_config(tmp_path, inventory=False)
    seed(config)
    write(config.inventory_directory / CURRENT, b"managed bytes")
    real_write = backup._write_manifest

    def limited(destination, value):
        if value.get("managed", {}).get("status") == "included":
            raise backup.BackupError("backup manifest exceeds the size limit")
        return real_write(destination, value)

    if busy:
        real_unlink = os.unlink

        def busy_unlink(path, *args, **kwargs):
            target = Path(path)
            if target.name.startswith("m") and target.suffix == ".bin":
                raise PermissionError("busy managed blob")
            return real_unlink(path, *args, **kwargs)

        monkeypatch.setattr(os, "unlink", busy_unlink)
    monkeypatch.setattr(backup, "_write_manifest", limited)
    assert cli.main(["--config", str(config.config_path), "backup", "create"]) == 1
    output = capsys.readouterr()
    saved = backup.list_backups(config)
    assert len(saved) == 1
    created = saved[0]
    assert created.valid and created.managed == "failed"
    assert created.id in output.err
    assert str(created.path / "manifest.json") in output.err and "size limit" in output.err
    assert created.managed_reason == backup.MANAGED_BASELINE_REASON
    blobs = list(created.path.glob("m*.bin"))
    if busy:
        assert blobs
        assert "could not be removed" in output.err
        assert "remain in the backup folder" in output.err
    else:
        assert not blobs
        assert "could not be removed" not in output.err
    assert backup.verify(config, created.id).managed == "failed"


def _stage_pending_change(config):
    users = UserStore(config.watch.users_database)
    if not users.dashboard_accounts():
        users.add("admin", password=PASSWORD, is_admin=True, authorization=BOOTSTRAP)
    actor = users.authenticate("admin", PASSWORD)
    directory = config.inventory_directory
    private_directory(directory, owner_only=True)
    current = directory / CURRENT
    data = managed_inventory.encode_records(
        [Asset("new-asset", "Example", "Widget", "1", client=CLIENT)])
    with users.transaction() as db:
        inventory_journal.stage_change(
            directory, db, users, actor, "inventory_saved", KEY,
            {"client": CLIENT, "row_count": 1, "mode": "replace"},
            {"current": (current, data)},
        )
    return current, directory / inventory_journal.PARTS["current"], directory / inventory_journal.MARKER


def test_pending_change_reason_is_short_and_puts_matching_account_first(tmp_path):
    config = write_config(tmp_path, inventory=False)
    seed(config)
    _stage_pending_change(config)
    with pytest.raises(backup_managed.ManagedSourceError) as error:
        backup_managed.enumerate_sources(config)
    reason = str(error.value)
    assert len(reason) <= 256
    assert reason.isprintable()
    assert "an inventory change is unfinished" in reason
    assert "matching" in reason
    assert "Inventory page" in reason
    assert reason.index("matching") < reason.index("cvebeacon inventory validate")
    assert "included" in reason


def test_backup_docs_have_one_unfinished_inventory_section_and_one_archives_hint():
    docs = Path(__file__).resolve().parents[1] / "docs" / "BACKUP.md"
    text = docs.read_text(encoding="utf-8")
    match = re.search(
        r"^#{2,3} Unfinished inventory changes\n(.*?)(?=^#{2,3} |\Z)",
        text, re.MULTILINE | re.DOTALL,
    )
    assert match is not None
    section = " ".join(match.group(1).split())
    assert text.count("cvebeacon inventory archives") == 1
    assert "cvebeacon inventory archives" in section
    assert "managed inventory is on" in section
    assert "matching account database" in section
    assert "cvebeacon inventory validate" in section
    assert "included" in section
    assert "keep" in section and "investigate" in section
    assert section.index("matching account database") < section.index(
        "cvebeacon inventory validate")
    assert "Before copying, finish unfinished inventory operations" not in text


def test_managed_discovery_skips_top_level_names_before_resolving_or_store_scan(
        tmp_path, monkeypatch):
    config = write_config(tmp_path, inventory=False)
    seed(config)
    directory = config.inventory_directory
    private_directory(directory, owner_only=True)
    for index in range(5):
        write(directory / f"entry-{index}.json", b"data")
    resolved = []
    scanned = []
    store_calls = []
    real_resolve = Path.resolve
    real_iterdir = Path.iterdir
    real_store = backup._backup_store

    def resolve(self, *args, **kwargs):
        if self == directory:
            resolved.append(self)
        return real_resolve(self, *args, **kwargs)

    def iterdir(self):
        if self == directory:
            scanned.append(self)
        return real_iterdir(self)

    def backup_store(path):
        if path == directory:
            store_calls.append(path)
        return real_store(path)

    monkeypatch.setattr(Path, "resolve", resolve)
    monkeypatch.setattr(Path, "iterdir", iterdir)
    monkeypatch.setattr(backup, "_backup_store", backup_store)
    created = backup.create(config, include_managed=False)
    assert created.databases == 2
    assert resolved == []
    assert scanned == []
    assert store_calls == []


def test_restore_prompt_always_names_any_included_password_and_key_files_without_listing(
        tmp_path, monkeypatch, capsys):
    config = write_config(tmp_path, inventory=False)
    seed(config)
    created = backup.create(config, include_managed=False)
    prompts = []

    def refuse(prompt):
        prompts.append(prompt)
        return "no"

    def forbidden(config_arg):
        raise AssertionError("restore confirmation listed every backup")

    monkeypatch.setattr("builtins.input", refuse)
    monkeypatch.setattr(backup, "list_backups", forbidden)
    assert cli.main([
        "--config", str(config.config_path), "backup", "restore", created.id,
    ]) == 1
    assert prompts
    assert "any included password and key files" in prompts[0]
    assert "Databases and configuration are restored" not in prompts[0]


def test_zero_keep_min_footer_and_opt_out_help_are_accurate(tmp_path, capsys):
    config = write_config(tmp_path, inventory=False)
    seed(config)
    backup.create(config)
    accounts(config)
    policy = replace(config, backup=BackupConfig(retention_days=1, keep_min=0))
    app = dashboard.create_app(policy)
    client = app.test_client()
    login(client)
    response = client.get("/backups/")
    assert response.status_code == 200
    visible = page_text(response.text).casefold()
    assert "deleting expired backups never removes" not in visible
    assert "with a minimum of zero, expired backups can be deleted even if they are the last verified copy" in visible
    assert ('data-confirm="Delete backups older than 1 day(s)? With a minimum of zero, expired backups can be deleted even if they are the last verified copy."'
            in response.text)
    assert "a backup without managed data also counts for retention" in visible
    with pytest.raises(SystemExit) as error:
        cli.main([
            "--config", str(config.config_path), "backup", "create", "--help",
        ])
    assert error.value.code == 0
    help_text = " ".join(capsys.readouterr().out.split()).casefold()
    assert "a backup without managed data also counts for retention" in help_text


def test_exit_labels_keep_partial_backup_label_only_for_exit_one():
    assert exit_meaning(1, "backup-create") == "Saved without managed data"
    assert exit_meaning(2, "backup-create") == "Validation or operational failure"
    assert exit_meaning(130, "backup-create") == "Interrupted (exit 130)"
