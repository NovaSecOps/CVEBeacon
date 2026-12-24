"""Compatibility and recovery for backups with a compressed state database."""

from contextlib import closing
from datetime import datetime, timezone
import gzip
import hashlib
import os
from pathlib import Path
import sqlite3
import zlib

import pytest

from cvebeacon import backup
from test_backup import manifest, replace_file, seed, write_manifest
from test_backup_managed import assert_private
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
