"""Compatibility and recovery for backups with a compressed state database."""

from contextlib import closing
from dataclasses import replace
from datetime import datetime, timezone
import gzip
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tarfile
import zlib

import pytest

from cvebeacon import backup, backup_restore, shodan_internetdb, update_state
from test_backup import _accounts, manifest, replace_file, seed, values, write_manifest
from test_backup_managed import assert_private
from test_backup_restore_managed import check, example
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
    saved = backup.create(config)
    encode(saved)
    original = config.watch.users_database.read_bytes()
    monkeypatch.setenv("CVEBEACON_DASHBOARD_JOB", "42")
    result = backup.restore(config, saved.id, include_managed=False)
    assert result["skipped"] == ["users"] and result["managed"] == "left in place"
    assert config.watch.users_database.read_bytes() == original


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
