"""Regression coverage for safer managed backup capture and retention."""

from __future__ import annotations

from contextlib import closing
from dataclasses import replace
from datetime import datetime, timedelta, timezone
import errno
import hashlib
import html
import json
import os
from pathlib import Path
import re
import shutil
import sqlite3
import subprocess
import sys
import tarfile
from unittest.mock import Mock

import pytest

from cvebeacon import (
    backup,
    backup_managed,
    backup_managed_payload,
    client_archive,
    cli,
    dashboard,
    inventory_journal,
    managed_inventory,
    web_assets,
    web_inventory,
)
from cvebeacon.backup import private_file
from cvebeacon.config import BackupConfig
from cvebeacon.models import Asset
from cvebeacon.private_storage import private_directory
from cvebeacon.state import StateStore
from cvebeacon.watch.channels import ChannelConfig, SecretRef
from cvebeacon.watch.store import WatchStore
from cvebeacon.watch.users import BOOTSTRAP, UserStore
from test_backup_managed import make_public
from watch_support import write_config

PASSWORD = "Synthetic backup password 123"
CLIENT = "Example client"
KEY = managed_inventory.client_key(CLIENT)
WEB = web_assets.client_key(CLIENT)
CURRENT = f"{KEY}.json"
SNAPSHOT = f"{WEB}.json"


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
    (created.path / "manifest.json").write_text(json.dumps(value), encoding="utf-8")


def delay(created, days):
    value = manifest(created)
    value["created_at"] = (datetime.now(timezone.utc) - timedelta(days=days)).isoformat(timespec="seconds")
    write_manifest(created, value)


def _accounts(config):
    users = UserStore(config.watch.users_database)
    users.add("admin", password=PASSWORD, is_admin=True, authorization=BOOTSTRAP)
    return users


def _login(client):
    page = client.get("/login")
    token = re.search(r'name="csrf" value="([^"]+)"', page.text)[1]
    response = client.post("/login", data={"csrf": token, "username": "admin", "password": PASSWORD})
    assert response.status_code == 303


def _page_text(markup):
    return " ".join(html.unescape(re.sub(r"<[^>]+>", " ", markup)).split())


class _OsProxy:
    def __init__(self, *, fsync=None, read=None):
        self._fsync = fsync
        self._read = read

    def __getattr__(self, name):
        return getattr(os, name)

    def fsync(self, descriptor):
        if self._fsync is not None:
            return self._fsync(descriptor)
        return os.fsync(descriptor)

    def read(self, descriptor, count):
        if self._read is not None:
            return self._read(descriptor, count)
        return os.read(descriptor, count)


class _FailFsync:
    def __init__(self, start=1):
        self.calls = 0
        self.start = start

    def __call__(self, descriptor):
        self.calls += 1
        if self.calls >= self.start:
            raise OSError(errno.ENOSPC, "No space left on device")
        return os.fsync(descriptor)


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
    part = directory / inventory_journal.PARTS["current"]
    marker = directory / inventory_journal.MARKER
    return current, part, marker, data


def _bytes(*paths):
    return [path.read_bytes() if path.exists() else None for path in paths]


def test_backup_does_not_recover_pending_change_with_older_account_database(
        tmp_path, capsys):
    config = write_config(tmp_path, inventory=False)
    seed(config)
    users = UserStore(config.watch.users_database)
    users.add("admin", password=PASSWORD, is_admin=True, authorization=BOOTSTRAP)
    current = write(config.inventory_directory / CURRENT, b"old current bytes")
    earlier = tmp_path / "earlier-users.db"
    shutil.copyfile(config.watch.users_database, earlier)
    stage = _stage_pending_change(config)
    current = stage[0]
    part, marker = stage[1], stage[2]
    assert list(backup.list_backups(config)) == []
    shutil.copyfile(earlier, config.watch.users_database)
    for suffix in ("-wal", "-shm", "-journal"):
        Path(str(config.watch.users_database) + suffix).unlink(missing_ok=True)
    before = _bytes(current, part, marker)
    assert cli.main(["--config", str(config.config_path), "backup", "create"]) == 1
    output = capsys.readouterr()
    assert _bytes(current, part, marker) == before
    saved = backup.list_backups(config)
    assert len(saved) == 1
    assert saved[0].valid and saved[0].managed == "failed"
    reason = saved[0].managed_reason or ""
    assert "an inventory change is unfinished" in reason
    assert "Inventory page" in reason
    assert "matching" in reason
    assert saved[0].id in output.out + output.err


def test_restore_safety_copy_does_not_publish_pending_change(tmp_path):
    config = write_config(tmp_path, inventory=False)
    seed(config)
    users = UserStore(config.watch.users_database)
    users.add("admin", password=PASSWORD, is_admin=True, authorization=BOOTSTRAP)
    earlier_backup = backup.create(config, created_by="pre-change")
    current = write(config.inventory_directory / CURRENT, b"old current bytes")
    stage = _stage_pending_change(config)
    current, part, marker = stage[0], stage[1], stage[2]
    with closing(sqlite3.connect(config.database_path)) as db, db:
        db.execute("DELETE FROM backup_sentinel")
        db.execute("INSERT INTO backup_sentinel VALUES ('changed live')")
        db.commit()
    before = _bytes(current, part, marker)
    result = backup.restore(config, earlier_backup.id)
    assert result["restored"] == earlier_backup.id
    assert result["managed"] == "restored"
    assert result.get("safety_managed") == "failed"
    assert "inventory change is unfinished" in (result.get("safety_reason") or "")
    kept = tmp_path / result["kept"] / "inventories"
    assert _bytes(*(kept / path.name for path in (current, part, marker))) == before
    assert not any(path.exists() for path in (current, part, marker))
    assert values(config.database_path) == ["state original"]
    safety = next(item for item in backup.list_backups(config) if item.id == result["safety"])
    assert safety.valid and safety.managed == "failed"


def test_restore_with_missing_account_database_keeps_pending_change(tmp_path):
    config = write_config(tmp_path, inventory=False)
    seed(config)
    users = UserStore(config.watch.users_database)
    users.add("admin", password=PASSWORD, is_admin=True, authorization=BOOTSTRAP)
    earlier_backup = backup.create(config, created_by="pre-change")
    current = write(config.inventory_directory / CURRENT, b"old current bytes")
    stage = _stage_pending_change(config)
    current, part, marker = stage[0], stage[1], stage[2]
    config.watch.users_database.unlink()
    for suffix in ("-wal", "-shm", "-journal"):
        Path(str(config.watch.users_database) + suffix).unlink(missing_ok=True)
    before = _bytes(current, part, marker)
    result = backup.restore(config, earlier_backup.id)
    assert result["restored"] == earlier_backup.id
    assert result.get("safety_managed") == "failed"
    kept = tmp_path / result["kept"] / "inventories"
    assert _bytes(*(kept / path.name for path in (current, part, marker))) == before
    assert not any(path.exists() for path in (current, part, marker))
    again = backup.create(config)
    assert again.managed == "included"
    kept = tmp_path / result["kept"] / "inventories"
    assert _bytes(*(kept / path.name for path in (current, part, marker))) == before
    assert not any(path.exists() for path in (current, part, marker))
    assert backup.list_backups(config)[0].managed == "included"
    assert UserStore(config.watch.users_database).dashboard_accounts()


def test_blob_fsync_failure_keeps_saved_database_backup(tmp_path, monkeypatch, capsys):
    config = write_config(tmp_path, inventory=False)
    seed(config)
    write(config.inventory_directory / CURRENT, b"managed bytes")
    monkeypatch.setattr(
        backup_managed_payload, "os",
        _OsProxy(fsync=_FailFsync(start=1)),
    )
    assert cli.main(["--config", str(config.config_path), "backup", "create"]) == 1
    output = capsys.readouterr()
    saved = backup.list_backups(config)
    assert len(saved) == 1
    created = saved[0]
    assert created.valid and created.managed == "failed"
    assert created.id in output.out + output.err
    assert backup.verify(config, created.id).managed == "failed"
    with closing(sqlite3.connect(config.database_path)) as db, db:
        db.execute("DELETE FROM backup_sentinel")
        db.execute("INSERT INTO backup_sentinel VALUES ('changed live')")
        db.commit()
    backup.restore(config, created.id)
    assert values(config.database_path) == ["state original"]


@pytest.mark.parametrize("persistent", [False, True])
def test_manifest_fsync_failure_keeps_baseline_manifest(tmp_path, monkeypatch, persistent):
    config = write_config(tmp_path, inventory=False)
    seed(config)
    write(config.inventory_directory / CURRENT, b"managed bytes")
    write(config.inventory_directory / "unassigned.json", b"unassigned")
    real_fsync = os.fsync
    calls = []

    def failing(descriptor):
        calls.append(descriptor)
        if len(calls) == 2 or (persistent and len(calls) >= 2):
            raise OSError(errno.ENOSPC, "No space left on device")
        return real_fsync(descriptor)

    with monkeypatch.context() as create_only:
        create_only.setattr(backup, "os", _OsProxy(fsync=failing))
        created = backup.create(config)
    assert created.valid and created.managed == "failed"
    data = manifest(created)
    assert data["version"] == 2
    assert data["managed"]["status"] == "failed"
    assert data["managed"]["reason"]
    assert len(list(created.path.glob("*.db"))) == 2
    assert backup.verify(config, created.id).managed == "failed"
    with closing(sqlite3.connect(config.database_path)) as db, db:
        db.execute("DELETE FROM backup_sentinel")
        db.execute("INSERT INTO backup_sentinel VALUES ('changed live')")
        db.commit()
    backup.restore(config, created.id)
    assert values(config.database_path) == ["state original"]


def test_manifest_size_failure_keeps_backup_when_blob_cleanup_fails(
        tmp_path, monkeypatch):
    config = write_config(tmp_path, inventory=False)
    seed(config)
    write(config.inventory_directory / CURRENT, b"managed bytes")
    real_write = backup._write_manifest

    def limited(destination, value):
        if value.get("managed", {}).get("status") == "included":
            raise backup.BackupError("backup manifest exceeds the size limit")
        return real_write(destination, value)

    real_unlink = os.unlink

    def busy(path, *args, **kwargs):
        target = Path(path)
        if target.name.startswith("m") and target.suffix == ".bin":
            raise PermissionError("busy managed blob")
        return real_unlink(path, *args, **kwargs)

    monkeypatch.setattr(backup, "_write_manifest", limited)
    monkeypatch.setattr(os, "unlink", busy)
    created = backup.create(config)
    assert created.valid and created.managed == "failed"
    assert created.managed_residual
    assert created.managed_reason
    assert list(created.path.glob("m*.bin"))
    assert backup.verify(config, created.id).managed == "failed"
    stream = backup.build_archive(config, created.id, compress=False)
    try:
        with tarfile.open(fileobj=stream, mode="r:") as archive:
            names = archive.getnames()
            assert not any("/m" in name and name.endswith(".bin") for name in names)
            archived = json.loads(archive.extractfile(f"{created.id}/manifest.json").read())
            assert archived["managed"]["status"] == "failed"
    finally:
        stream.close()
    with closing(sqlite3.connect(config.database_path)) as db, db:
        db.execute("DELETE FROM backup_sentinel")
        db.execute("INSERT INTO backup_sentinel VALUES ('changed live')")
        db.commit()
    backup.restore(config, created.id)
    assert values(config.database_path) == ["state original"]


def _interrupt_on_second_read(chunk):
    calls = []

    def read(descriptor, count):
        calls.append(count)
        if len(calls) == 2:
            raise KeyboardInterrupt
        return os.read(descriptor, count)

    return read, calls


def test_keyboard_interrupt_during_copy_keeps_baseline_and_names_backup(
        tmp_path, monkeypatch, capsys):
    config = write_config(tmp_path, inventory=False)
    seed(config)
    write(config.inventory_directory / CURRENT, b"x" * (2 * backup_managed_payload._CHUNK + 1))
    read, calls = _interrupt_on_second_read(backup_managed_payload._CHUNK)
    monkeypatch.setattr(backup_managed_payload, "os", _OsProxy(read=read))
    assert cli.main(["--config", str(config.config_path), "backup", "create"]) == 130
    output = capsys.readouterr()
    assert calls
    saved = backup.list_backups(config)
    assert len(saved) == 1
    created = saved[0]
    assert created.valid and created.managed == "failed"
    assert created.id in output.out + output.err
    assert backup.verify(config, created.id).managed == "failed"
    with closing(sqlite3.connect(config.database_path)) as db, db:
        db.execute("DELETE FROM backup_sentinel")
        db.execute("INSERT INTO backup_sentinel VALUES ('changed live')")
        db.commit()
    backup.restore(config, created.id)
    assert values(config.database_path) == ["state original"]


@pytest.mark.skipif(os.name != "posix", reason="POSIX SIGTERM")
def test_sigterm_during_second_read_keeps_verifiable_backup(tmp_path):
    config = write_config(tmp_path, inventory=False)
    seed(config)
    write(config.inventory_directory / CURRENT, b"x" * (2 * backup_managed_payload._CHUNK + 1))
    script = """
import os, sys
from cvebeacon import backup, backup_managed_payload
from cvebeacon.config import load_config

config = load_config(sys.argv[1])
real_read = os.read
calls = 0

class OsProxy:
    def __getattr__(self, name):
        return getattr(os, name)

    def read(self, descriptor, count):
        global calls
        calls += 1
        if calls == 2:
            print("READY", flush=True)
            read_fd, write_fd = os.pipe()
            return real_read(read_fd, count)
        return real_read(descriptor, count)

backup_managed_payload.os = OsProxy()
backup.create(config)
"""
    child = subprocess.Popen(
        [sys.executable, "-c", script, str(config.config_path)],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
    )
    try:
        line = child.stdout.readline()
        assert line.strip() == "READY", child.stderr.read()
        child.terminate()
        child.wait(timeout=20)
    finally:
        if child.poll() is None:
            child.kill()
            child.wait(timeout=10)
    saved = backup.list_backups(config)
    assert len(saved) == 1
    created = saved[0]
    assert created.valid and created.managed == "failed"
    leftovers = list(created.path.glob("m*.bin"))
    assert len(leftovers) == 1
    assert leftovers[0].stat().st_size == backup_managed_payload._CHUNK
    assert backup.verify(config, created.id).managed == "failed"
    with closing(sqlite3.connect(config.database_path)) as db, db:
        db.execute("DELETE FROM backup_sentinel")
        db.execute("INSERT INTO backup_sentinel VALUES ('changed live')")
        db.commit()
    backup.restore(config, created.id)
    assert values(config.database_path) == ["state original"]


def test_shrinking_source_with_busy_blob_fails_managed(tmp_path, monkeypatch):
    config = write_config(tmp_path, inventory=False)
    seed(config)
    directory = config.inventory_directory
    source = write(directory / CURRENT, b"first managed bytes")
    real_read = os.read
    reads = []

    def shrink(descriptor, count):
        data = real_read(descriptor, count)
        if not reads:
            reads.append(count)
            source.unlink()
        return data

    real_unlink = Path.unlink

    def busy_unlink(self, *args, **kwargs):
        if self.parent.name == "backups" or "backups" in self.parts:
            if self.name.startswith("m") and self.suffix == ".bin":
                raise PermissionError("busy managed blob")
        return real_unlink(self, *args, **kwargs)

    monkeypatch.setattr(backup_managed_payload.os, "read", shrink)
    monkeypatch.setattr(Path, "unlink", busy_unlink)
    created = backup.create(config)
    assert created.valid
    assert created.managed == "failed"
    assert not any(row.get("basename") == CURRENT for row in manifest(created).get("managed", {}).get("files", []))
    assert backup.verify(config, created.id).managed == "failed"


def test_changed_blob_privacy_before_manifest_fails_managed(tmp_path, monkeypatch):
    config = write_config(tmp_path, inventory=False)
    seed(config)
    write(config.inventory_directory / CURRENT, b"managed bytes")
    real_stage = backup_managed_payload.stage

    def alter(config_arg, destination):
        section = real_stage(config_arg, destination)
        for row in section["files"]:
            make_public(destination / row["name"])
        return section

    monkeypatch.setattr(backup_managed_payload, "stage", alter)
    created = backup.create(config)
    assert created.valid and created.managed == "failed"
    assert backup.verify(config, created.id).managed == "failed"


def test_failed_managed_backup_cannot_displace_last_complete(tmp_path):
    config = write_config(tmp_path, inventory=False)
    seed(config)
    complete = backup.create(config)
    delay(complete, 30)
    current = write(config.inventory_directory / CURRENT, b"managed bytes")
    make_public(current)
    failed = backup.create(config)
    assert failed.managed == "failed"
    policy = replace(config, backup=BackupConfig(retention_days=1, keep_min=1))
    result = backup.prune(policy)
    assert result["removed"] == []
    assert {item.id for item in backup.list_backups(config)} == {complete.id, failed.id}


def test_two_failures_protect_managed_files_but_release_redundant_legacy_copy(tmp_path):
    config = write_config(tmp_path, inventory=False)
    seed(config)
    legacy = backup.create(config, include_managed=False)
    included = backup.create(config)
    delay(legacy, 30)
    delay(included, 30)
    failure_one = write(config.inventory_directory / CURRENT, b"managed bytes")
    make_public(failure_one)
    failed_one = backup.create(config)
    failure_two = write(config.inventory_directory / "unassigned.json", b"second")
    make_public(failure_two)
    failed_two = backup.create(config)
    assert failed_one.managed == failed_two.managed == "failed"
    policy = replace(config, backup=BackupConfig(retention_days=1, keep_min=2))
    result = backup.prune(policy)
    assert result["removed"] == [legacy.id]
    assert {item.id for item in backup.list_backups(config)} == {
        included.id, failed_one.id, failed_two.id}


def test_prune_after_later_success_releases_older_success(tmp_path):
    config = write_config(tmp_path, inventory=False)
    seed(config)
    first = backup.create(config)
    delay(first, 30)
    failure_file = write(config.inventory_directory / CURRENT, b"managed bytes")
    make_public(failure_file)
    failed = backup.create(config)
    delay(failed, 30)
    policy = replace(config, backup=BackupConfig(retention_days=1, keep_min=1))
    kept = backup.prune(policy)
    assert kept["removed"] == []
    assert {item.id for item in backup.list_backups(config)} == {first.id, failed.id}
    failure_file.unlink()
    latest = backup.create(config)
    result = backup.prune(policy)
    assert {first.id, failed.id} <= set(result["removed"])
    assert latest.id in {item.id for item in backup.list_backups(config)}


def test_prune_zero_keep_min_protects_nothing_extra(tmp_path):
    config = write_config(tmp_path, inventory=False)
    seed(config)
    complete = backup.create(config)
    delay(complete, 30)
    policy = replace(config, backup=BackupConfig(retention_days=1, keep_min=0))
    result = backup.prune(policy)
    assert result["removed"] == [complete.id]
    assert backup.list_backups(config) == []


def test_database_discovery_ignores_managed_entries_and_limits(tmp_path, monkeypatch):
    config = write_config(tmp_path, inventory=False)
    seed(config)
    private_directory(config.inventory_directory, owner_only=True)
    bulk = config.inventory_directory / "bulk-files"
    bulk.mkdir()
    assert backup.MAX_ENTRIES == 20_000
    monkeypatch.setattr(backup, "MAX_ENTRIES", 64)
    monkeypatch.setattr(backup_managed, "MAX_ENTRIES", 64)
    for index in range(backup.MAX_ENTRIES + 1):
        (bulk / f"f{index:05d}").write_bytes(b"")
    # Scanning the same files directly would exceed the discovery budget.
    with pytest.raises(backup.BackupError, match="entry limit"):
        backup._sqlite_files(bulk, tmp_path / "backups")
    created = backup.create(config)
    assert created.valid and created.managed == "included"
    assert created.databases == 2
    assert backup.verify(config, created.id).managed == "included"
    with closing(sqlite3.connect(config.database_path)) as db, db:
        db.execute("DELETE FROM backup_sentinel")
        db.execute("INSERT INTO backup_sentinel VALUES ('changed live')")
        db.commit()
    result = backup.restore(config, created.id)
    assert result["restored"] == created.id
    assert values(config.database_path) == ["state original"]
    safety = next(item for item in backup.list_backups(config) if item.id == result["safety"])
    assert safety.valid


def test_entry_limit_inside_managed_folder_still_saves_database_and_safety(tmp_path, monkeypatch):
    config = write_config(tmp_path, inventory=False)
    seed(config)
    directory = config.inventory_directory
    private_directory(directory, owner_only=True)
    assert backup_managed.MAX_ENTRIES == 20_000
    monkeypatch.setattr(backup_managed, "MAX_ENTRIES", 64)
    for index in range(backup_managed.MAX_ENTRIES + 1):
        os.close(private_file(directory / f"{index:064x}.json", create=True, exclusive=True))
    created = backup.create(config, include_managed=False)
    assert created.valid and created.managed == "not included"
    assert backup.verify(config, created.id).valid
    with closing(sqlite3.connect(config.database_path)) as db, db:
        db.execute("DELETE FROM backup_sentinel")
        db.execute("INSERT INTO backup_sentinel VALUES ('changed live')")
        db.commit()
    result = backup.restore(config, created.id)
    assert result["restored"] == created.id
    assert result.get("safety_managed") == "failed"
    assert "entry limit" in (result.get("safety_reason") or "")
    assert values(config.database_path) == ["state original"]


@pytest.mark.parametrize("kind", ["cli", "dashboard"])
def test_inventory_finish_command_recovers_pending_change(tmp_path, kind):
    config = write_config(tmp_path, inventory=False)
    seed(config)
    current, part, marker, data = _stage_pending_change(config)
    assert marker.exists() and part.exists()
    if kind == "cli":
        assert cli.main(["--config", str(config.config_path), "inventory", "validate"]) == 0
    else:
        if not UserStore(config.watch.users_database).dashboard_accounts():
            _accounts(config)
        app = dashboard.create_app(config)
        client = app.test_client()
        _login(client)
        page = client.get("/inventory")
        assert page.status_code == 200
    assert not marker.exists() and not part.exists()
    assert current.read_bytes() == data


def test_sqlite_header_managed_file_is_not_a_database(tmp_path):
    config = write_config(tmp_path, inventory=False)
    seed(config)
    body = b"SQLite format 3\x00" + b"not really a database" * 16
    write(config.inventory_directory / CURRENT, body)
    created = backup.create(config)
    assert created.valid and created.managed == "included"
    data = manifest(created)
    assert created.databases == 2
    assert not any(Path(row["path"]).name == CURRENT for row in data["databases"])
    row = next(row for row in data["managed"]["files"] if row["basename"] == CURRENT)
    assert (created.path / row["name"]).read_bytes() == body
    assert backup.verify(config, created.id).managed == "included"
    with closing(sqlite3.connect(config.database_path)) as db, db:
        db.execute("DELETE FROM backup_sentinel")
        db.execute("INSERT INTO backup_sentinel VALUES ('changed live')")
        db.commit()
    backup.restore(config, created.id)
    assert values(config.database_path) == ["state original"]


def test_explicit_configured_database_inside_managed_folder_is_backed_up(tmp_path):
    config = write_config(tmp_path, inventory=False)
    assets = config.database_path.parent / "web-assets"
    private_directory(assets, owner_only=True)
    watch_db = assets / "configured.db"
    config = replace(config, watch=replace(config.watch, database=watch_db))
    StateStore(config.database_path).initialize()
    WatchStore(watch_db).initialize()
    with closing(sqlite3.connect(config.database_path)) as db, db:
        db.execute("CREATE TABLE backup_sentinel(value TEXT)")
        db.execute("INSERT INTO backup_sentinel VALUES ('state original')")
        db.commit()
    created = backup.create(config)
    rows = manifest(created)["databases"]
    assert any(Path(row["path"]) == watch_db and row["exists"] for row in rows)
    assert backup.verify(config, created.id).valid


def test_skipped_count_is_shown_on_create_list_and_page(tmp_path, capsys):
    config = write_config(tmp_path, inventory=False)
    seed(config)
    write(config.inventory_directory / CURRENT, b"managed current bytes")
    skipped_names = [
        "operator-private.csv",
        "custom-private-snapshot.json",
    ]
    write(config.inventory_directory / skipped_names[0], b"private one")
    write(config.database_path.parent / "web-inventory" / skipped_names[1], b"private two")
    assert cli.main(["--config", str(config.config_path), "backup", "create"]) == 0
    created_output = capsys.readouterr()
    created_text = created_output.out + created_output.err
    assert "2" in created_text
    assert "skipped" in created_text.casefold()
    for name in skipped_names:
        assert name not in created_text
    assert cli.main(["--config", str(config.config_path), "backup", "list"]) == 0
    list_output = capsys.readouterr()
    list_text = list_output.out + list_output.err
    assert "2" in list_text
    assert "skipped" in list_text.casefold()
    for name in skipped_names:
        assert name not in list_text
    _accounts(config)
    app = dashboard.create_app(config)
    client = app.test_client()
    _login(client)
    page = client.get("/backups/")
    assert page.status_code == 200
    visible = _page_text(page.text)
    assert "2 skipped" in visible
    assert "copy" in visible.casefold()
    for name in skipped_names:
        assert name not in visible


def test_dashboard_backup_create_exit_1_has_its_own_label(tmp_path):
    config = write_config(tmp_path, inventory=False)
    seed(config)
    current = write(config.inventory_directory / CURRENT, b"managed bytes")
    make_public(current)
    _accounts(config)
    app = dashboard.create_app(config)
    client = app.test_client()
    _login(client)
    page = client.get("/account")
    token = re.search(r'name="csrf" value="([^"]+)"', page.text)[1]
    response = client.post("/backups/create", data={"csrf": token})
    assert response.status_code == 303
    job_id = int(response.headers["Location"].rstrip("/").rsplit("/", 1)[1])
    job = app.extensions["dashboard_jobs"].wait(job_id, timeout=60)
    assert job is not None and job.status == "failed"
    assert job.exit_code == 1
    assert job.message == "Saved without managed data"
    assert job.exit_meaning == "Saved without managed data"
    detail = client.get(f"/operations/jobs/{job_id}")
    assert detail.status_code == 200
    visible = _page_text(detail.text)
    assert "Saved without managed data" in visible


def test_restore_reports_failed_safety_managed_copy_and_still_succeeds(
        tmp_path, monkeypatch, capsys):
    config = write_config(tmp_path, inventory=False)
    seed(config)
    write(config.inventory_directory / CURRENT, b"managed bytes")
    created = backup.create(config)
    with closing(sqlite3.connect(config.database_path)) as db, db:
        db.execute("DELETE FROM backup_sentinel")
        db.execute("INSERT INTO backup_sentinel VALUES ('changed live')")
        db.commit()
    monkeypatch.setattr(
        backup_managed_payload, "stage",
        Mock(side_effect=backup_managed.ManagedSourceError(
            "the managed files changed during backup")),
    )
    assert cli.main(["--config", str(config.config_path), "backup", "restore",
                     created.id, "--yes"]) == 0
    output = capsys.readouterr()
    safety = backup.list_backups(config)[0]
    assert safety.created_by == "pre-restore"
    assert safety.managed == "failed"
    assert safety.id in output.out + output.err
    assert "without managed data" in (output.out + output.err)
    assert values(config.database_path) == ["state original"]


def test_verify_prints_managed_status(tmp_path, capsys):
    config = write_config(tmp_path, inventory=False)
    seed(config)
    v1 = backup.create(config, include_managed=False)
    v2 = backup.create(config)
    current = write(config.inventory_directory / CURRENT, b"managed bytes")
    make_public(current)
    failed = backup.create(config)
    assert failed.managed == "failed"
    for item, expected in ((v1, "not included"), (v2, "included"), (failed, "failed")):
        assert cli.main(["--config", str(config.config_path), "backup",
                         "verify", item.id]) == 0
        output = capsys.readouterr().out
        assert "managed" in output.casefold()
        assert expected in output.casefold()


def test_restore_prompt_and_page_mention_included_passwords_and_keys(tmp_path, capsys, monkeypatch):
    secret = tmp_path / "secret.txt"
    web_assets.replace_bytes(secret, b"synthetic secret")
    channel = ChannelConfig(
        "mail", "smtp",
        options={"password": SecretRef("mail-password", file=secret)},
    )
    config = write_config(
        tmp_path, inventory=False,
        channels="""
[watch.channels.mail]
type = "smtp"
host = "smtp.example.com"
from = "alerts@example.com"
to = ["security@example.com"]
password_file = "secret.txt"
""",
    )
    seed(config)
    created = backup.create(config, include_secrets=True)
    prompts = []

    def refuse(prompt):
        prompts.append(prompt)
        return "no"

    monkeypatch.setattr("builtins.input", refuse)
    assert cli.main(["--config", str(config.config_path), "backup",
                     "restore", created.id]) == 1
    assert any("password" in prompt.casefold() and "key" in prompt.casefold()
               for prompt in prompts)
    _accounts(config)
    app = dashboard.create_app(config)
    client = app.test_client()
    _login(client)
    page = client.get("/backups/")
    visible = _page_text(page.text).casefold()
    assert "password and key files" in visible


def test_archive_reader_tolerates_extra_manifest_field_and_errors_name_archives(
        tmp_path):
    config = write_config(tmp_path, inventory=False)
    seed(config)
    write(config.inventory_directory / CURRENT, b"managed bytes")
    name = client_archive._delete_locked(
        config, KEY, CLIENT, users=Mock(), actor="admin")
    folder = config.inventory_directory / ".archive" / name
    data = json.loads((folder / "manifest.json").read_bytes())
    data["extra_field"] = "accepted by the archive reader"
    write(folder / "manifest.json", json.dumps(data).encode())
    created = backup.create(config)
    assert created.valid and created.managed == "included"
    assert backup.verify(config, created.id).managed == "included"

    destination = tmp_path / "detached"
    private_directory(destination, owner_only=True)
    raw = b'{"version": 1}'
    blob = write(destination / "m000001.bin", raw)
    archive = f"{KEY}-20260101T120000000000Z"
    section = {
        "status": "included", "excluded": 0,
        "roots": {"inventories": True, "inventories/.archive": True,
                  "web-assets": False, "web-inventory": False},
        "files": [{
            "role": "inventories/.archive", "archive": archive,
            "basename": "manifest.json", "name": blob.name,
            "size": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
        }],
    }
    with pytest.raises(backup_managed.ManagedSourceError, match="live client archives.*--config.*inventory archives"):
        backup_managed_payload.verify(config, destination, section)


def test_read_error_is_not_reported_as_a_change(tmp_path, monkeypatch):
    config = write_config(tmp_path, inventory=False)
    seed(config)
    write(config.inventory_directory / CURRENT, b"managed bytes")
    destination = tmp_path / "destination"
    private_directory(destination, owner_only=True)
    calls = []

    def denied(descriptor, count):
        calls.append(count)
        raise PermissionError("denied")

    monkeypatch.setattr(backup_managed_payload, "os", _OsProxy(read=denied))
    with pytest.raises(backup_managed.ManagedSourceError) as error:
        backup_managed_payload.stage(config, destination)
    message = str(error.value).casefold()
    assert "changed" not in message
    assert "read" in message
    assert len(calls) == 1


@pytest.mark.parametrize("kind", ["link", "folder", "file"])
def test_managed_storage_refusal_reasons_are_actionable(tmp_path, kind):
    config = write_config(tmp_path, inventory=False)
    if kind == "link":
        real = tmp_path / "real-inventories"
        private_directory(real, owner_only=True)
        write(real / CURRENT)
        config.inventory_directory.symlink_to(real, target_is_directory=True)
    else:
        directory = config.inventory_directory
        private_directory(directory, owner_only=True)
        path = write(directory / CURRENT)
        if kind == "folder":
            make_public(directory)
        else:
            make_public(path)
    with pytest.raises(backup_managed.ManagedSourceError) as error:
        backup_managed.enumerate_sources(config)
    message = str(error.value).casefold()
    if kind == "link":
        assert "link" in message
        assert "real folder" in message
    else:
        assert "private" in message
        assert "owner-only" in message
        if os.name == "nt":
            assert "windows acl" in message
        else:
            assert ("mode 700" if kind == "folder" else "mode 600") in message


def test_cli_help_does_not_promise_a_verified_copy(tmp_path, capsys):
    with pytest.raises(SystemExit) as error:
        cli.main(["--config", str(tmp_path / "config.toml"), "backup", "--help"])
    assert error.value.code == 0
    output = " ".join(capsys.readouterr().out.split()).casefold()
    assert "verified" not in output
    assert "create a backup" in output


def test_schedule_examples_run_prune_on_its_own_schedule():
    text = " ".join(
        (Path(__file__).resolve().parents[1] / "docs" / "BACKUP.md")
        .read_text(encoding="utf-8").split())
    lowered = text.casefold()
    assert "backup create &&" not in lowered
    assert "skips `backup prune`" not in lowered
    assert "backup prune" in lowered
    assert "own schedule" in lowered
    assert "partial backup" in lowered


@pytest.mark.parametrize("include_managed", [False, True], ids=["version-1", "version-2"])
def test_download_metadata_is_private_and_ownerless(tmp_path, include_managed):
    config = write_config(tmp_path, inventory=False)
    seed(config)
    write(config.inventory_directory / CURRENT, b"managed bytes")
    created = backup.create(config, include_managed=include_managed)
    stream = backup.build_archive(config, created.id, compress=False)
    try:
        with tarfile.open(fileobj=stream, mode="r:") as archive:
            members = archive.getmembers()
            assert members
            for member in members:
                assert member.uid == 0
                assert member.gid == 0
                assert member.uname == ""
                assert member.gname == ""
            manifest_member = next(
                item for item in members if item.name.endswith("/manifest.json"))
            assert manifest_member.mode == 0o600
            archived = json.loads(
                archive.extractfile(manifest_member).read().decode("utf-8"))
            assert not re.search(r'"(?:path|source)": "/', json.dumps(archived))
    finally:
        stream.close()


@pytest.mark.parametrize("include_managed", [False, True], ids=["version-1", "version-2"])
def test_legacy_flow_works_for_both_formats(tmp_path, include_managed):
    config = write_config(tmp_path, inventory=False)
    seed(config)
    created = backup.create(config, include_managed=include_managed)
    data = manifest(created)
    assert data["version"] == (2 if include_managed else 1)
    assert created.valid and backup.verify(config, created.id).id == created.id
    assert backup.list_backups(config)[0].id == created.id
    with closing(sqlite3.connect(config.database_path)) as db, db:
        db.execute("DELETE FROM backup_sentinel")
        db.execute("INSERT INTO backup_sentinel VALUES ('live changed')")
        db.commit()
    backup.restore(config, created.id)
    assert values(config.database_path) == ["state original"]
    delay(created, 30)
    result = backup.prune(replace(config, backup=BackupConfig(
        retention_days=1, keep_min=0)))
    assert created.id in result["removed"]
