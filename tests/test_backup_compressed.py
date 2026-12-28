"""Compatibility and recovery for backups with a compressed state database."""

from contextlib import closing
from dataclasses import replace
from datetime import datetime, timezone
import errno
import gzip
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tarfile
from types import SimpleNamespace
import zlib

import pytest

from cvebeacon import backup, backup_restore, cli, dashboard, shodan_internetdb, update_state
from cvebeacon.dashboard_jobs import JobStore
from test_backup import _accounts, _login, _submit, manifest, replace_file, seed, values, write_manifest
from test_backup_managed import assert_private, make_public
from test_backup_restore_managed import check, example
from test_backup_write_safety import secret_config
from watch_support import write_config


@pytest.fixture(autouse=True)
def fixed_clock(monkeypatch):
    class Clock(datetime):
        @classmethod
        def now(cls, tz=None):
            return cls(2030, 3, 1, 12, tzinfo=timezone.utc)

    monkeypatch.setattr(backup, "datetime", Clock)


def state(data):
    return next(row for row in data["databases"] if row["role"] == "state")


def encode(saved):
    """Make a v3 fixture independently of the writer."""
    data = manifest(saved)
    row = state(data)
    original = saved.path / row["backup"]
    stored = original.with_suffix(".db.gz")
    plain = original.read_bytes()
    original.rename(stored)
    entry = next(item for item in data["files"] if item["name"] == original.name)
    entry["name"] = stored.name
    row.update(backup=stored.name, encoding="gzip", uncompressed_size=len(plain),
               uncompressed_sha256=hashlib.sha256(plain).hexdigest())
    write_manifest(saved, dict(data, version=3))
    replace_file(saved, stored.name, gzip.compress(plain, compresslevel=1, mtime=0))
    return stored


@pytest.fixture
def encoded(tmp_path):
    config = write_config(tmp_path, inventory=False)
    seed(config)
    saved = backup.create(config)
    return config, saved, encode(saved)


@pytest.mark.parametrize("managed", [False, True])
def test_read_compressed_copy(tmp_path, monkeypatch, managed):
    config = write_config(tmp_path, inventory=False)
    seed(config)
    with closing(sqlite3.connect(config.database_path)) as db, db:
        db.execute("INSERT INTO backup_sentinel VALUES (zeroblob(2700000))")
        db.execute("INSERT INTO backup_sentinel VALUES (randomblob(350000))")
    saved = backup.create(config, include_managed=managed)
    stored = encode(saved)
    data = manifest(saved)
    listed, = backup.list_backups(config, page=True)
    assert listed.valid and listed.state_size == saved.state_size > stored.stat().st_size
    assert listed.total_size == saved.total_size - saved.state_size + stored.stat().st_size
    assert listed.managed == saved.managed
    checked = []
    logical_digest = backup.logical_digest

    def inspect(path):
        if backup.STAGING_FILE.fullmatch(path.name):
            assert_private(path)
            assert path.read_bytes() == gzip.decompress(stored.read_bytes())
            checked.append(path)
        return logical_digest(path)

    monkeypatch.setattr(backup, "logical_digest", inspect)
    assert backup.verify(config, saved.id) == listed
    assert len(checked) == 1 and not checked[0].exists()
    assert manifest(saved) == data


@pytest.mark.parametrize("problem", [
    "encoding", "missing encoding", "second state", "no state", "absent", "other role",
    "filename", "plain name", "size", "negative", "hash", "missing size", "missing hash",
    "schema", "mode", "logical", "listing", "v2", "v2 metadata", "plain v3", "bad managed",
    "config encoding", "file encoding", "zero stored", "schema type", "total type",
    "watch schema type", "missing role", "missing schema",
])
def test_strict_compressed_manifest(encoded, problem):
    config, saved, stored = encoded
    data = manifest(saved)
    row = state(data)
    watch = next(item for item in data["databases"] if item["role"] == "watch")
    if problem == "encoding":
        row["encoding"] = "zip"
    elif problem == "second state":
        watch["role"] = "state"
        data["schema_versions"] = {"state": watch["schema"]}
    elif problem == "no state":
        row["role"] = None
        del data["schema_versions"]["state"]
    elif problem == "absent":
        row["exists"] = False
    elif problem == "other role":
        watch["encoding"] = "gzip"
    elif problem == "size":
        row["uncompressed_size"] = True
    elif problem == "negative":
        row["uncompressed_size"] = -1
    elif problem == "hash":
        row["uncompressed_sha256"] = "x" * 64
    elif problem == "schema":
        row["schema"] = data["schema_versions"]["state"] = None
    elif problem == "schema type":
        data["schema_versions"]["state"] = float(row["schema"])
    elif problem == "watch schema type":
        data["schema_versions"]["watch"] = float(watch["schema"])
    elif problem == "total type":
        data["total_size"] = float(data["total_size"])
    elif problem == "missing role":
        del watch["role"], data["schema_versions"]["watch"]
    elif problem == "missing schema":
        watch["role"] = None
        del watch["schema"], data["schema_versions"]["watch"]
    elif problem == "config encoding":
        data["config"]["encoding"] = "gzip"
    elif problem == "file encoding":
        data["files"][0]["encoding"] = "zip"
    elif problem == "zero stored":
        data["total_size"] -= row["size"]
        row["size"] = next(f for f in data["files"] if f["name"] == stored.name)["size"] = 0
    elif problem == "mode":
        row["mode"] = -1
    elif problem == "logical":
        del row["logical_sha256"]
    elif problem.startswith("missing"):
        del row[{"missing size": "uncompressed_size", "missing hash": "uncompressed_sha256",
                 "missing encoding": "encoding"}[problem]]
    elif problem == "listing":
        next(f for f in data["files"] if f["name"] == stored.name)["sha256"] = "0" * 64
    elif problem == "bad managed":
        data["managed"] = None
    else:
        if problem.startswith("v2"):
            data["version"] = 2
        if problem != "v2":
            name = "../1.db.gz" if problem == "filename" else stored.stem
            row["backup"] = next(f for f in data["files"] if f["name"] == stored.name)["name"] = name
        if problem == "plain v3":
            for key in ("encoding", "uncompressed_sha256", "uncompressed_size"):
                del row[key]
    write_manifest(saved, data)
    assert not backup.list_backups(config, page=True)[0].valid
    with pytest.raises(backup.BackupError):
        backup.verify(config, saved.id)


@pytest.mark.parametrize("problem, message", [
    ("truncated", "gzip"), ("crc", "gzip"), ("tail", "gzip"), ("second member", "gzip"),
    ("short", "size"), ("long", "size"), ("hash", "checksum"), ("logical", "content"),
    ("schema", "schema"), ("not sqlite", "SQLite"),
])
def test_damage_even_with_new_stored_checksum(encoded, problem, message):
    config, saved, stored = encoded
    raw = stored.read_bytes()
    data = manifest(saved)
    row = state(data)
    if problem == "short":
        row["uncompressed_size"] -= 1
    elif problem == "long":
        row["uncompressed_size"] += 1
    elif problem == "hash":
        row["uncompressed_sha256"] = "0" * 64
    elif problem == "logical":
        row["logical_sha256"] = "0" * 64
    elif problem == "schema":
        row["schema"] = data["schema_versions"]["state"] = row["schema"] + 1
    elif problem == "not sqlite":
        plain = b"x" * row["uncompressed_size"]
        row["uncompressed_sha256"] = hashlib.sha256(plain).hexdigest()
        raw = gzip.compress(plain, mtime=0)
    else:
        raw = {"truncated": raw[:-1], "crc": raw[:-8] + bytes([raw[-8] ^ 1]) + raw[-7:],
               "tail": raw + b"\0", "second member": raw + gzip.compress(b"", mtime=0)}[problem]
    write_manifest(saved, data)
    replace_file(saved, stored.name, raw)
    with pytest.raises(backup.BackupError, match=message):
        backup.verify(config, saved.id)
    assert not list(saved.path.parent.rglob(".backup-db-*"))


@pytest.mark.parametrize("problem, message", [
    ("size", "size"), ("checksum", "checksum"), ("space", "space"),
    ("unknown", "space"), ("link", "link"), ("config", "checksum"),
])
def test_refuse_before_expansion(encoded, monkeypatch, problem, message):
    config, saved, stored = encoded
    if problem == "size":
        stored.write_bytes(stored.read_bytes()[:-1])
    elif problem == "checksum":
        stored.write_bytes(b"x" * stored.stat().st_size)
    elif problem == "config":
        path = saved.path / "config.toml"
        path.write_bytes(b"x" * path.stat().st_size)
    elif problem == "link":
        os.link(stored, saved.path / "second")
    else:
        monkeypatch.setattr(backup, "_volume", lambda path: (1, 0) if problem == "space" else (None, None))
    monkeypatch.setattr(zlib, "decompressobj", lambda *a, **k: pytest.fail("expanded before checks"))
    with pytest.raises(backup.BackupError, match=message):
        backup.verify(config, saved.id)


def test_replaced_compressed_input_is_refused(encoded, monkeypatch):
    config, saved, stored = encoded
    original = backup.logical_digest

    def swap(path):
        if backup.STAGING_FILE.fullmatch(path.name):
            stored.rename(saved.path / "original")
            stored.write_bytes((saved.path / "original").read_bytes())
        return original(path)

    monkeypatch.setattr(backup, "logical_digest", swap)
    with pytest.raises(backup.BackupError, match="changed"):
        backup.verify(config, saved.id)


def test_compressed_file_needs_private_access(encoded):
    config, saved, stored = encoded
    make_public(stored)
    with pytest.raises(backup.BackupError, match="owner-only|permissions"):
        backup.verify(config, saved.id)


def test_unrelated_sqlite_with_matching_user_version_is_not_state(encoded, tmp_path):
    config, saved, stored = encoded
    data = manifest(saved)
    row = state(data)
    other = tmp_path / "other.db"
    with closing(sqlite3.connect(other)) as db, db:
        db.execute(f"PRAGMA user_version={row['schema']}")
        db.execute("CREATE TABLE unrelated (id INTEGER)")
    row.update(uncompressed_size=other.stat().st_size, uncompressed_sha256=backup.digest(other),
               logical_sha256=backup.logical_digest(other))
    write_manifest(saved, data)
    replace_file(saved, stored.name, gzip.compress(other.read_bytes(), mtime=0))
    with pytest.raises(backup.BackupError, match="schema"):
        backup.verify(config, saved.id)


@pytest.mark.parametrize("missing", [True, False])
def test_restore_one_private_expansion_and_plain_safety(tmp_path, monkeypatch, missing):
    config = write_config(tmp_path, inventory=False)
    seed(config)
    with closing(sqlite3.connect(config.database_path)) as db, db:
        db.execute("INSERT INTO review_changes VALUES ('asset', '', 'run', 'saved')")
    saved = backup.create(config)
    stored = encode(saved)
    if missing:
        config.database_path.unlink()
    else:
        with closing(sqlite3.connect(config.database_path)) as db, db:
            db.execute("DELETE FROM backup_sentinel")
    expanded = []
    decode = zlib.decompressobj
    publish = backup._replace_staged

    def once(*args, **kwargs):
        assert not expanded
        expanded.append(True)
        return decode(*args, **kwargs)

    def inspect(item):
        if item.reference == "state":
            assert_private(item.temporary)
            assert item.temporary not in update_state.databases(config, tmp_path)
            marker = backup_restore.pending_restore(config)
            assert marker["staged"][str(config.database_path)] == [item.temporary.name, *item.identity]
        publish(item)

    monkeypatch.setattr(zlib, "decompressobj", once)
    monkeypatch.setattr(backup, "_replace_staged", inspect)
    result = backup.restore(config, saved.id)
    assert values(config.database_path) == ["state original"] and expanded
    with closing(sqlite3.connect(config.database_path)) as db:
        assert not db.execute("SELECT * FROM review_changes").fetchall()
    safety = backup.verify(config, result["safety"])
    assert safety.created_by == "pre-restore" and not safety.compressed
    assert manifest(safety)["version"] == 2 and state(manifest(safety))["exists"] is not missing
    assert stored.is_file() and not list(tmp_path.rglob(".backup-db-*"))
    assert not backup_restore.pending_restore(config)


@pytest.mark.parametrize("problem", [
    "stored", "expanded", "space", "safety disk", "same disk", "swap", "overwrite", "wrong path",
])
def test_restore_refused_before_any_live_write(tmp_path, monkeypatch, problem):
    config, saved = example(tmp_path)
    stored = encode(saved)
    data = manifest(saved)
    row = state(data)
    original = config.database_path.read_bytes()
    if problem == "stored":
        stored.write_bytes(stored.read_bytes()[:-1])
    elif problem == "expanded":
        row["uncompressed_sha256"] = "0" * 64
        write_manifest(saved, data)
    elif problem == "wrong path":
        row["path"] = str(tmp_path / "other.db")
        write_manifest(saved, data)
    elif problem in ("swap", "overwrite"):
        logical = backup.logical_digest

        def change(path):
            result = logical(path)
            if backup.STAGING_FILE.fullmatch(path.name):
                if problem == "swap":
                    path.rename(tmp_path / "old")
                    path.write_bytes(b"replacement")
                else:
                    with closing(sqlite3.connect(path)) as db, db:
                        db.execute("DELETE FROM backup_sentinel")
            return result

        monkeypatch.setattr(backup, "logical_digest", change)
    else:
        def volume(path):
            if problem == "safety disk":
                return (2, 0) if path == saved.path.parent else (1, 10**9)
            return (1, row["uncompressed_size"] - 1 if problem == "space" else row["uncompressed_size"])

        monkeypatch.setattr(backup, "_volume", volume)
    with pytest.raises(backup.BackupError, match="size|space|checksum|identified|changed|path"):
        backup.restore(config, saved.id, include_managed=problem != "wrong path")
    assert config.database_path.read_bytes() == original
    assert not shodan_internetdb.restore_generation_path(config).exists()
    assert len(backup.list_backups(config)) == 1
    assert not backup_restore.pending_restore(config)
    check(config, False)
    if problem == "swap":
        replacement, = tmp_path.rglob(".backup-db-*")
        assert replacement.read_bytes() == b"replacement"
    else:
        assert not list(tmp_path.rglob(".backup-db-*"))


def test_dashboard_restore_keeps_accounts_and_skips_managed(tmp_path, monkeypatch):
    config, _ = example(tmp_path)
    _accounts(config)
    jobs = JobStore(backup.jobs_database(config).parent)
    jobs.initialize()
    saved = backup.create(config)
    encode(saved)
    job = jobs.create("backup-restore", "admin", [saved.id])
    original = config.watch.users_database.read_bytes()
    monkeypatch.setenv("CVEBEACON_DASHBOARD_JOB", str(job.id))
    result = backup.restore(config, saved.id, include_managed=False)
    assert result["skipped"] == ["jobs", "users"] and result["managed"] == "left in place"
    assert config.watch.users_database.read_bytes() == original
    assert jobs.get(job.id) == job


def test_automatic_undo_of_compressed_restore(tmp_path, monkeypatch):
    config, saved = example(tmp_path)
    encode(saved)

    def full(*args):
        raise OSError("no space")

    monkeypatch.setattr(update_state, "migrate", full)
    with pytest.raises(backup.BackupError, match="previous state restored"):
        backup.restore(config, saved.id)
    check(config, False)
    assert not backup_restore.pending_restore(config)
    assert not list(tmp_path.rglob(".backup-db-*"))


@pytest.mark.parametrize("compressed", [False, True])
def test_restore_needs_room_to_undo_a_live_only_database(tmp_path, monkeypatch, compressed):
    config = write_config(tmp_path, inventory=False)
    seed(config)
    saved = backup.create(config, compress_state=compressed)
    with closing(sqlite3.connect(tmp_path / "extra.db")) as db, db:
        db.execute("CREATE TABLE extra AS SELECT zeroblob(4000000)")
    monkeypatch.setattr(backup, "_volume", lambda p: (2, 20_000_000) if p == saved.path.parent else (1, 3_000_000))
    stage = backup._stage_file

    def limited(source, target, *args, **kwargs):
        if source.stat().st_size > 3_000_000:
            raise OSError(errno.ENOSPC, "no space for undo")
        return stage(source, target, *args, **kwargs)

    monkeypatch.setattr(backup, "_stage_file", limited)
    monkeypatch.setattr(update_state, "migrate", lambda *_: pytest.fail("reached migration"))
    with pytest.raises(backup.BackupError, match="Not enough free space"):
        backup.restore(config, saved.id)
    assert not shodan_internetdb.restore_generation_path(config).exists()
    assert not backup_restore.pending_restore(config)


@pytest.mark.parametrize("compressed", [False, True])
def test_restore_needs_room_to_undo_a_live_only_key(tmp_path, monkeypatch, compressed):
    config = secret_config(tmp_path)
    seed(config)
    saved = backup.create(config, compress_state=compressed, include_secrets=True)
    directory = tmp_path / "keys"
    directory.mkdir(mode=0o700)
    key = directory / "current.txt"
    key.write_bytes(b"synthetic")
    config = replace(config, sources=replace(config.sources, nvd_api_key_file=key))
    monkeypatch.setattr(backup, "_volume", lambda p: (2, 0) if p == directory else (1, 10_000_000))
    with pytest.raises(backup.BackupError, match="space"):
        backup.restore(config, saved.id)
    assert not shodan_internetdb.restore_generation_path(config).exists()


@pytest.mark.parametrize("compressed", [False, True])
def test_restore_rechecks_room_after_carrying_local_files(tmp_path, monkeypatch, compressed):
    config, saved = example(tmp_path)
    if compressed:
        encode(saved)
    (config.inventory_directory / "local.csv").write_bytes(b"x" * 3_000_000)
    kept = tmp_path / backup_restore.KEPT

    def volume(directory):
        used = sum(p.stat().st_size for p in kept.glob("*/.new/inventories/local.csv"))
        return (2, 10_000_000) if directory == saved.path.parent else (1, 3_010_000 - used)

    monkeypatch.setattr(backup, "_volume", volume)
    with monkeypatch.context() as patch:
        patch.setattr(backup_restore.Folders, "mark", lambda plan: pytest.fail("started publication"))
        with pytest.raises(backup.BackupError, match="space.*--no-managed"):
            backup.restore(config, saved.id)
    check(config, False)
    assert not backup_restore.pending_restore(config)
    assert backup.restore(config, saved.id, include_managed=False)["managed"] == "left in place"


@pytest.mark.parametrize("compressed", [False, True])
@pytest.mark.parametrize("saved_size,live_size,shared,free_mb", [
    (4, 4, False, 10), (4, 1, False, 10), (1, 4, False, 10), (4, 4, True, 15),
])
def test_restore_reuses_stage_space_for_undo(tmp_path, monkeypatch, compressed, saved_size, live_size, shared, free_mb):
    config = write_config(tmp_path, inventory=False)
    seed(config)

    def resize(mb):
        with closing(sqlite3.connect(config.database_path)) as db:
            db.execute("UPDATE backup_sentinel SET value=zeroblob(?)", (mb * 1_000_000,))
            db.commit()
            db.execute("VACUUM")

    resize(saved_size)
    saved = backup.create(config, compress_state=compressed, include_managed=False)
    resize(live_size)

    def volume(directory):
        if not shared and directory == saved.path.parent:
            return 2, 20_000_000
        used = sum(p.stat().st_size for p in tmp_path.glob(".backup-db-*"))
        if shared:
            used += sum(p.stat().st_size for p in saved.path.parent.glob("*/*.db") if p.parent != saved.path)
        return 1, free_mb * 1_000_000 - used

    monkeypatch.setattr(backup, "_volume", volume)
    assert backup.restore(config, saved.id)["restored"] == saved.id
    assert len(values(config.database_path)[0]) == saved_size * 1_000_000


@pytest.mark.parametrize("compressed", [False, True])
def test_restore_needs_both_wal_writes_while_a_reader_holds_the_old_state(tmp_path, monkeypatch, compressed):
    config = write_config(tmp_path, inventory=False)
    seed(config)
    with closing(sqlite3.connect(config.database_path)) as db, db:
        db.execute("UPDATE backup_sentinel SET value=zeroblob(4000000)")
    saved = backup.create(config, compress_state=compressed, include_managed=False)
    store = saved.path.parent

    def volume(directory):
        if directory == store:
            return 2, 20_000_000
        staged = sum(p.stat().st_size for p in tmp_path.glob(".backup-db-*"))
        return 1, 10_000_000 - staged

    monkeypatch.setattr(backup, "_volume", volume)
    with closing(sqlite3.connect(config.database_path)) as reader:
        reader.execute("BEGIN")
        reader.execute("SELECT COUNT(*) FROM backup_sentinel").fetchone()
        with pytest.raises(backup.BackupError, match="free space"):
            backup.restore(config, saved.id)
    assert not shodan_internetdb.restore_generation_path(config).exists()
    assert not backup_restore.pending_restore(config)
    assert backup.restore(config, saved.id)["restored"] == saved.id


@pytest.mark.parametrize("shared", [False, True])
def test_restore_reuses_journal_space_between_databases(tmp_path, monkeypatch, shared):
    config = write_config(tmp_path, inventory=False)
    seed(config)
    for path in (config.database_path, config.watch.database):
        with closing(sqlite3.connect(path)) as db, db:
            db.execute("UPDATE backup_sentinel SET value=zeroblob(4000000)")
    saved = backup.create(config, include_managed=False)

    def volume(directory):
        if not shared and directory == saved.path.parent:
            return 2, 20_000_000
        safety = sum(p.stat().st_size for p in saved.path.parent.glob("*/*.db") if p.parent != saved.path)
        return 1, 23_000_000 - safety if shared else 14_000_000

    monkeypatch.setattr(backup, "_volume", volume)
    assert backup.restore(config, saved.id)["restored"] == saved.id


def test_refused_restore_does_not_checkpoint_a_pending_wal(tmp_path, monkeypatch):
    config = write_config(tmp_path, inventory=False)
    seed(config)
    saved = backup.create(config)
    state = config.database_path
    wal = Path(str(state) + "-wal")
    with closing(sqlite3.connect(state)) as db:
        db.execute("UPDATE backup_sentinel SET value=zeroblob(700000)")
        db.commit()
        original, pending = state.read_bytes(), wal.read_bytes()
    # Recreate the committed pair as it was before the last connection closed.
    state.write_bytes(original)
    wal.write_bytes(pending)
    monkeypatch.setattr(backup, "_volume", lambda _: (1, 0))
    with pytest.raises(backup.BackupError, match="free space"):
        backup.restore(config, saved.id)
    assert state.read_bytes() == original and wal.read_bytes() == pending


@pytest.mark.parametrize("operation", ["create", "restore"])
def test_snapshot_space_counts_committed_pages_once(encoded, monkeypatch, operation):
    config, saved, _ = encoded
    with closing(sqlite3.connect(config.watch.database)) as db:
        db.execute("PRAGMA journal_mode=WAL")
        db.execute("PRAGMA wal_autocheckpoint=0")
        for _ in range(4):
            db.execute("UPDATE backup_sentinel SET value=randomblob(700000)")
            db.commit()
        assert Path(str(config.watch.database) + "-wal").stat().st_size > 2_000_000
        store = saved.path.parent
        monkeypatch.setattr(backup, "_volume", lambda p: (2, 2_000_000) if p == store else (1, 20_000_000))
        if operation == "create":
            result = backup.create(config, compress_state=True)
        else:
            result = backup.verify(config, backup.restore(config, saved.id)["safety"])
        assert result.total_size < 2_000_000


def test_staged_state_changed_after_review_clearing(tmp_path, monkeypatch):
    config, saved = example(tmp_path)
    encode(saved)
    publish = backup._replace_staged
    modified = []

    def overwrite(item):
        if item.reference == "state" and not modified:
            with closing(sqlite3.connect(item.temporary)) as db, db:
                db.execute("INSERT INTO backup_sentinel VALUES ('changed after verification')")
            modified.append(True)
        publish(item)

    monkeypatch.setattr(backup, "_replace_staged", overwrite)
    with pytest.raises(backup.BackupError, match="changed|checksum"):
        backup.restore(config, saved.id)
    assert modified
    check(config, False)


@pytest.mark.parametrize("choice", ["undo", "retry"])
def test_process_loss_after_state_publication(tmp_path, choice):
    config, saved = example(tmp_path)
    encode(saved)
    script = """
import os, subprocess, sys
from unittest.mock import Mock
subprocess.run = Mock(side_effect=AssertionError)
from cvebeacon import backup
config = backup.load_config(sys.argv[1])
publish = backup._replace_staged
def stop(item):
    publish(item)
    if item.reference == 'state':
        os._exit(51)
backup._replace_staged = stop
backup.restore(config, sys.argv[2])
"""
    proc = subprocess.run([sys.executable, "-c", script, str(config.config_path), saved.id])
    assert proc.returncode == 51
    marker = backup_restore.pending_restore(config)
    safety = marker["safety"]
    assert not backup.verify(config, safety).compressed
    assert not backup.prune(config)["removed"]
    result = backup.restore(config, safety if choice == "undo" else saved.id)
    check(config, choice == "retry")
    assert bool(result.get("undo")) == (choice == "undo")
    assert not list(tmp_path.rglob(".backup-db-*")) and not backup_restore.pending_restore(config)


@pytest.mark.parametrize("outer_gzip", [True, False])
def test_download_keeps_encoded_member_and_removes_paths(encoded, outer_gzip):
    config, saved, stored = encoded
    with backup.build_archive(config, saved.id, compress=outer_gzip) as stream:
        with tarfile.open(fileobj=stream, mode="r:gz" if outer_gzip else "r:") as archive:
            data = json.load(archive.extractfile(f"{saved.id}/manifest.json"))
            assert data["archived"] and state(data)["encoding"] == "gzip"
            assert not any(Path(row["path"]).is_absolute() for row in data["databases"] + data["secrets"])
            assert data["config"]["source"] == "config.toml"
            assert archive.extractfile(f"{saved.id}/{stored.name}").read() == stored.read_bytes()
            assert not any(".backup-db-" in name for name in archive.getnames())


def test_download_refuses_a_late_swap(encoded, monkeypatch):
    config, saved, stored = encoded
    verify = backup._verify

    def swap(*args, **kwargs):
        result = verify(*args, **kwargs)
        stored.write_bytes(b"x" * stored.stat().st_size)
        return result

    monkeypatch.setattr(backup, "_verify", swap)
    with pytest.raises(backup.BackupError, match="changed|checksum"):
        backup.build_archive(config, saved.id)


@pytest.mark.parametrize("problem", ["none", "space", "kept", "minimum"])
def test_prune_mixed_copies(encoded, monkeypatch, problem):
    config, saved, _ = encoded
    newer = backup.create(config)
    if problem == "space":
        data = manifest(saved)
        del data["managed"]
        write_manifest(saved, data)
    for item in (saved, newer):
        write_manifest(item, dict(manifest(item), created_at="2030-01-01T12:00:00Z"))
    if problem == "space":
        monkeypatch.setattr(backup, "_volume", lambda path: (1, 0))
    if problem == "kept":
        (config.database_path.parent / backup_restore.KEPT / saved.id).mkdir(parents=True, mode=0o700)
    policy = replace(config, backup=replace(config.backup, keep_min=2 if problem == "minimum" else 1))
    result = backup.prune(policy)
    assert result["removed"] == ([saved.id] if problem == "none" else [])
    assert saved.path.exists() == (problem != "none") and newer.path.exists()


@pytest.mark.parametrize("managed", [False, True])
def test_writer_changes_only_normalized_state(tmp_path, managed):
    config = secret_config(tmp_path)
    seed(config)
    with closing(sqlite3.connect(config.database_path)) as db:
        db.execute("PRAGMA journal_mode=WAL")
        db.execute("INSERT INTO backup_sentinel VALUES ('in the WAL')")
        db.commit()
        plain = backup.create(config, include_managed=managed, include_secrets=True)
        saved = backup.create(config, include_managed=managed, include_secrets=True, compress_state=True)
        again = backup.create(config, include_managed=managed, include_secrets=True, compress_state=False)
    assert not plain.compressed and not again.compressed
    expected = manifest(plain)
    assert manifest(again) == dict(expected, id=again.id)
    assert expected["version"] == (2 if managed else 1)
    data = manifest(saved)
    row, original = state(data), state(expected)
    assert data["version"] == 3 and saved.compressed
    assert row["encoding"] == "gzip" and row["backup"] == original["backup"] + ".gz"
    assert row["uncompressed_size"] == original["size"] == saved.state_size
    assert row["uncompressed_sha256"] == original["sha256"]
    assert row["logical_sha256"] == original["logical_sha256"]
    assert not (saved.path / original["backup"]).exists()
    raw = (saved.path / row["backup"]).read_bytes()
    assert raw[8] == 4 and raw[3] == 0  # Fastest gzip level, no stored filename.
    assert gzip.decompress(raw) == (plain.path / original["backup"]).read_bytes()
    assert len(raw) == row["size"] and hashlib.sha256(raw).hexdigest() == row["sha256"]
    assert data["total_size"] == expected["total_size"] - original["size"] + len(raw)
    for item in expected["files"]:
        name = item["name"]
        baseline = (plain.path / name).read_bytes()
        assert baseline == (again.path / name).read_bytes()
        if name != original["backup"]:
            assert baseline == (saved.path / name).read_bytes()
    for item in data["files"]:
        assert_private(saved.path / item["name"])
    assert backup.verify(config, saved.id) == saved
    key = tmp_path / "secret.txt"
    key.unlink()
    with closing(sqlite3.connect(config.database_path)) as db, db:
        db.execute("DELETE FROM backup_sentinel")
    backup.restore(config, saved.id)
    assert key.read_bytes() == b"synthetic secret"
    assert values(config.database_path) == ["state original", "in the WAL"]


def test_writer_without_scan_history_leaves_legacy_format(tmp_path):
    config = write_config(tmp_path, inventory=False)
    saved = backup.create(config, compress_state=True)
    assert not saved.compressed and manifest(saved)["version"] == 2
    assert not config.database_path.exists()


def test_writer_detects_state_lost_during_managed_copy(tmp_path, monkeypatch):
    config = write_config(tmp_path, inventory=False)
    seed(config)
    stage = backup.managed_payload.stage

    def interrupted(config, directory):
        section = stage(config, directory)
        next(directory.glob("*.db.gz")).unlink()
        return section

    monkeypatch.setattr(backup.managed_payload, "stage", interrupted)
    with pytest.raises(backup.BackupError, match="verify"):
        backup.create(config, compress_state=True)
    assert values(config.database_path) == ["state original"]


def test_compressed_writer_cannot_round_a_damaged_schema_version(tmp_path):
    config = write_config(tmp_path, inventory=False)
    seed(config)
    with closing(sqlite3.connect(config.database_path)) as db, db:
        db.execute("UPDATE schema_info SET version=version+0.5")
    with pytest.raises(backup.BackupError, match="schema"):
        backup.create(config, compress_state=True)
    assert not backup.list_backups(config)


@pytest.mark.parametrize("managed", ["included", "omitted", "failed"])
def test_cli_compression_and_managed_fallback(tmp_path, monkeypatch, capsys, managed):
    config = write_config(tmp_path, inventory=False)
    seed(config)
    args = ["--config", str(config.config_path), "backup"]
    if managed == "failed":
        def fail(*args):
            raise OSError(errno.ENOSPC, "full")

        monkeypatch.setattr(backup.managed_payload, "stage", fail)
    flags = ["--no-managed"] if managed == "omitted" else []
    assert cli.main([*args, "create", "--compress-state", *flags]) == int(managed == "failed")
    saved, = backup.list_backups(config)
    assert saved.compressed and saved.managed == ("not included" if managed == "omitted" else managed)
    output = capsys.readouterr()
    assert saved.id in output.out
    if managed == "failed":
        assert saved.id in output.err and "without managed data" in output.err
    assert cli.main([*args, "list"]) == 0
    assert "compressed" in capsys.readouterr().out
    assert cli.main([*args, "verify", saved.id]) == 0
    assert cli.main([*args, "restore", saved.id, "--yes"]) == 0
    assert not backup.list_backups(config)[0].compressed


def test_dashboard_compression_is_per_request_and_audited(tmp_path, monkeypatch):
    config = write_config(tmp_path, inventory=False)
    seed(config)
    users = _accounts(config)
    app = dashboard.create_app(config)
    client, viewer = app.test_client(), app.test_client()
    _login(client, "admin")
    _login(viewer, "viewer")
    requests = []

    def submit(operation, *, started_by, argv):
        assert operation == "backup-create" and started_by == "admin"
        requests.append(argv[argv.index("--config"):])
        return SimpleNamespace(id=1)

    monkeypatch.setattr(app.extensions["dashboard_jobs"], "submit", submit)
    page = client.get("/backups/").text
    control, = [line for line in page.splitlines() if 'name="compress_state"' in line]
    assert 'type="checkbox"' in control and "checked" not in control
    assert "compress_state" not in viewer.get("/backups/").text
    assert _submit(viewer, "/backups/create", compress_state="yes").status_code == 403
    assert _submit(client, "/backups/create", compress_state=["yes", "yes"]).status_code == 400
    assert _submit(client, "/backups/create", compress_state="yes", omit_managed="yes",
                   include_secrets="yes").status_code == 303
    assert _submit(client, "/backups/create").status_code == 303
    first, second = requests
    assert {"--compress-state", "--no-managed", "--include-secrets", "--created-by=admin"} <= set(first)
    assert "--compress-state" not in second
    assert any("compress-state" in entry.action and entry.actor == "admin" for entry in users.audit_entries())
    assert "Include secrets · Omit managed data · Compressed scan history requested" in client.get("/audit").text
    assert cli.main(first) == 0
    saved, = backup.list_backups(config)
    assert saved.compressed and saved.include_secrets and saved.managed == "not included"
    page = client.get("/backups/").text
    assert "Compressed scan history" in page and "0.6.0 or later" in page and "0.5.0 or earlier" in page
    assert backup.space_forecast(config)["next_backup"] in page


def test_forecast_and_doctor_use_plain_sizes_without_expansion(tmp_path, monkeypatch, capsys):
    config = write_config(tmp_path)
    config.inventory.path.write_text("asset_id,vendor,product,version\na,Example,Widget,1\n",
                                     encoding="utf-8", newline="\n")
    seed(config)
    with closing(sqlite3.connect(config.database_path)) as db, db:
        db.execute("INSERT INTO backup_sentinel VALUES (zeroblob(4500000))")
    first = backup.create(config)
    second = backup.create(config)
    write_manifest(first, dict(manifest(first), created_at="2030-01-30T12:00:00Z"))
    write_manifest(second, dict(manifest(second), created_at="2030-02-20T12:00:00Z"))
    with closing(sqlite3.connect(config.database_path)) as db, db:
        db.execute("INSERT INTO backup_sentinel VALUES (zeroblob(3000000))")
    monkeypatch.setattr(backup, "_volume", lambda path: (1, 10_000_000))
    expected = backup.space_forecast(config)
    encode(first)
    monkeypatch.setattr(backup, "_decode", lambda *a: pytest.fail("expanded during a status check"))
    assert cli.main(["--config", str(config.config_path), "doctor"]) == 0
    space = json.loads(capsys.readouterr().out)["space"]
    assert space == expected == backup.space_forecast(config)
    assert "3 MB per month" in space["estimate"]
    assert "compression" in space["next_backup"] and "15 MB" in space["next_backup"]
    assert "Free up space" in space["next_backup"] and "warning" not in space


@pytest.mark.parametrize("failure", [
    "space", "open", "write", "corrupt", "sync", "unlink", "directory", "baseline", "final", "root",
])
def test_writer_publication_failures(tmp_path, monkeypatch, failure):
    config = write_config(tmp_path, inventory=False)
    seed(config)
    store = backup.backup_root(config)
    before = config.database_path.read_bytes()
    original_open = backup.private_file
    original_write = gzip.GzipFile.write
    original_sync = os.fsync
    original_unlink = Path.unlink
    original_dir = backup._sync_directory
    original_publish = backup._write_manifest
    injected = []

    def full(*args):
        injected.append(True)
        raise OSError(errno.ENOSPC, "full")

    def opened(path, **kwargs):
        if failure == "open" and path.suffix == ".gz":
            injected.append(True)
            raise PermissionError(errno.EACCES, "denied")
        return original_open(path, **kwargs)

    def corrupt(stream, data):
        if data:
            injected.append(True)
            data = b"x" * len(data)
        return original_write(stream, data)

    def sync(fd):
        if failure == "sync" and any(os.path.samestat(os.fstat(fd), p.stat()) for p in store.glob("*/*.gz")):
            full()
        original_sync(fd)

    def unlink(path, *args, **kwargs):
        if failure == "unlink" and path.suffix == ".db" and path.with_suffix(".db.gz").exists():
            full()
        original_unlink(path, *args, **kwargs)

    def directory(path):
        if failure == "directory" and list(path.glob("*.gz")) and not (path / "manifest.json").exists():
            full()
        if failure == "root" and path == store and list(path.glob("*/manifest.json")):
            full()
        original_dir(path)

    def publish(path, data):
        if failure == ("baseline" if data["managed"]["status"] == "failed" else "final"):
            full()
        original_publish(path, data)

    with monkeypatch.context() as patch:
        patch.setattr(backup, "private_file", opened)
        patch.setattr(os, "fsync", sync)
        patch.setattr(Path, "unlink", unlink)
        patch.setattr(backup, "_sync_directory", directory)
        patch.setattr(backup, "_write_manifest", publish)
        if failure == "space":
            patch.setattr(backup, "_volume", lambda path: (1, config.database_path.stat().st_size))
        if failure in ("write", "corrupt"):
            patch.setattr(gzip.GzipFile, "write", full if failure == "write" else corrupt)
        if failure == "final":
            saved = backup.create(config, compress_state=True)
            assert saved.managed == "failed"
        else:
            with pytest.raises(backup.BackupError, match="space|denied|full|checksum|confirm"):
                backup.create(config, compress_state=True)
    assert injected or failure == "space"
    assert config.database_path.read_bytes() == before
    copies = backup.list_backups(config)
    if failure in ("root", "final"):
        saved, = copies
        assert saved.compressed and backup.verify(config, saved.id).managed == "failed"
    else:
        assert not copies and not list(store.iterdir())


@pytest.mark.parametrize("boundary", ["encoding", "managed"])
def test_process_loss_during_compressed_creation(tmp_path, boundary):
    config = write_config(tmp_path, inventory=False)
    seed(config)
    script = """
import gzip, os, subprocess, sys
from unittest.mock import Mock
subprocess.run = Mock(side_effect=AssertionError)
from cvebeacon import backup
config = backup.load_config(sys.argv[1])
def stop(*args):
    os._exit(52)
if sys.argv[2] == 'encoding':
    gzip.GzipFile.write = stop
else:
    backup.managed_payload.stage = stop
backup.create(config, compress_state=True)
"""
    proc = subprocess.run([sys.executable, "-c", script, str(config.config_path), boundary])
    assert proc.returncode == 52
    assert values(config.database_path) == ["state original"]
    copies = backup.list_backups(config)
    if boundary == "encoding":
        assert not copies
    else:
        saved, = copies
        assert saved.compressed and backup.verify(config, saved.id).managed == "failed"
    assert backup.create(config).valid


def test_disk_fills_during_expansion(encoded, monkeypatch):
    config, saved, _ = encoded
    sync = os.fsync
    failed = []

    def full(fd):
        for path in config.database_path.parent.glob(".backup-db-*"):
            if os.path.samestat(path.stat(), os.fstat(fd)):
                failed.append(path)
                raise OSError(errno.ENOSPC, "disk full")
        sync(fd)

    monkeypatch.setattr(os, "fsync", full)
    with pytest.raises(backup.BackupError, match="disk full"):
        backup.restore(config, saved.id)
    assert len(failed) == 1 and not failed[0].exists()
    assert values(config.database_path) == ["state original"]
    assert not shodan_internetdb.restore_generation_path(config).exists()
    assert not backup_restore.pending_restore(config) and len(backup.list_backups(config)) == 1


def test_decoder_never_writes_past_recorded_limit(encoded, monkeypatch):
    config, saved, stored = encoded
    limit = state(manifest(saved))["uncompressed_size"]
    replace_file(saved, stored.name, gzip.compress(b"x" * (limit * 100), mtime=0))
    remove = backup._remove_staging
    sizes = []

    def inspect(path, *args):
        sizes.append(path.stat().st_size)
        remove(path, *args)

    monkeypatch.setattr(backup, "_remove_staging", inspect)
    with pytest.raises(backup.BackupError, match="exceeds the recorded size"):
        backup.verify(config, saved.id)
    assert sizes and max(sizes) <= limit
