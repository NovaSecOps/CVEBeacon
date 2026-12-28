"""Managed data in administrator backups: create, list, verify and download."""

from __future__ import annotations

from contextlib import closing, nullcontext
from dataclasses import replace
from datetime import datetime, timedelta, timezone
import hashlib
import html
import json
import os
from pathlib import Path
import re
import shutil
import sqlite3
import stat
import tarfile
from unittest.mock import Mock

import pytest

from cvebeacon import backup, backup_managed, backup_managed_payload, cli, client_archive, dashboard
from cvebeacon import inventory_journal, managed_inventory, shodan_internetdb, update_state, web_assets
from cvebeacon import web_inventory_sync
from cvebeacon.config import BackupConfig
from cvebeacon.dashboard_jobs import JobStore, build_command
from cvebeacon.private_storage import private_directory
from cvebeacon.state import StateStore
from cvebeacon.watch.store import WatchStore
from cvebeacon.watch.users import BOOTSTRAP, UserStore
from test_backup_managed import make_public, shared_parent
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


def web_manifest(data: bytes) -> bytes:
    return json.dumps({
        "contract": "cvebeacon.inventory.v1",
        "collector": "web-detect",
        "collector_version": "1",
        "source_id": "example",
        "generated_at": "2026-01-01T12:00:00+00:00",
        "observed_at": "2026-01-01T12:00:00+00:00",
        "status": "success",
        "omissions": [],
        "record_count": 1,
        "sha256": hashlib.sha256(data).hexdigest(),
    }).encode("utf-8")


def populate_managed(config):
    """Create recognized files in all three stores plus one completed archive."""
    data = config.database_path.parent
    directory = config.inventory_directory
    write(directory / CURRENT, b"current bytes\x00\xff")
    write(directory / f"{KEY}.client", b'{"name":"Example client","notes":"","contact":""}')
    write(directory / f"{KEY}.web-sync", b"legacy sync")
    write(web_inventory_sync.state_path(config, CLIENT), b"per-allowlist sync")
    write(directory / f"{KEY}.20260101T120000000000Z.json", b"history bytes")
    write(directory / "unassigned.json", b"unassigned bytes")
    write(directory / "unassigned.20260101T120000000000Z.json", b"unassigned history")
    allowlist, output = web_assets.paths(config, CLIENT)
    write(allowlist, b"allowlist bytes")
    write(web_inventory_sync.mode_path(allowlist), b"mode override")
    snapshot = b"snapshot bytes\n"
    write(output, snapshot)
    write(Path(str(output) + ".manifest.json"), web_manifest(snapshot))
    write(Path(str(output) + ".review.json"), b"review bytes")
    write(Path(str(output) + ".reported.json"), b"reported bytes")
    write(Path(str(output) + ".removed"), b"removed bytes")
    private_directory(directory, owner_only=True)
    name = client_archive._delete_locked(config, KEY, CLIENT, users=Mock(), actor="admin")
    folder = directory / ".archive" / name
    # A live file can be recreated after the client was archived.
    write(directory / CURRENT, b"live current after archive")
    assert folder.is_dir()
    return output.parent


def expected_sources(config):
    state = config.database_path.parent
    expected = {}
    for role in ("inventories", "web-assets", "web-inventory"):
        root = state / role
        if not root.is_dir():
            continue
        for path in sorted(root.rglob("*")):
            if path.is_file() and not path.is_symlink():
                expected[path.relative_to(state).as_posix()] = path.read_bytes()
    return expected


def test_default_backup_includes_all_managed_folders_and_archives(tmp_path):
    config = write_config(tmp_path, inventory=False)
    seed(config)
    populate_managed(config)
    expected = expected_sources(config)
    assert any(name.startswith("inventories/.archive/") for name in expected)
    assert any(name.startswith("web-assets/") for name in expected)
    assert any(name.startswith("web-inventory/") for name in expected)

    created = backup.create(config, created_by="tester")
    data = manifest(created)
    assert data["version"] == 2
    assert data["managed"]["status"] == "included"
    assert data["managed"]["roots"] == {
        "inventories": True, "inventories/.archive": True,
        "web-assets": True, "web-inventory": True,
    }
    managed_rows = data["managed"]["files"]
    assert len(managed_rows) == len(expected)
    top_rows = {row["name"]: row for row in data["files"]}
    for row in managed_rows:
        relative = f"{row['role']}/{row['archive'] + '/' if row['archive'] else ''}{row['basename']}"
        assert relative in expected
        assert (created.path / row["name"]).read_bytes() == expected[relative]
        assert row["size"] == len(expected[relative])
        assert row["sha256"] == hashlib.sha256(expected[relative]).hexdigest()
        assert top_rows[row["name"]]["size"] == row["size"]
        assert top_rows[row["name"]]["sha256"] == row["sha256"]
    assert data["total_size"] == sum(row["size"] for row in data["files"])
    assert created.managed == "included"
    assert backup.list_backups(config)[0].managed == "included"
    assert backup.verify(config, created.id).managed == "included"


@pytest.mark.parametrize("kind", ["parent-0775", "parent-0777", "foreign-2775"])
def test_shared_parent_and_foreign_state_folder_back_up_and_verify(tmp_path, kind, monkeypatch):
    if kind == "foreign-2775" and os.name != "posix":
        pytest.skip("POSIX foreign UID and setgid directory")
    workspace = tmp_path / "workspace"
    workspace.mkdir(mode=0o700)
    config = write_config(workspace, inventory=False)
    seed(config)
    write(config.inventory_directory / CURRENT, b"managed bytes")
    state = config.database_path.parent
    permissions = nullcontext()
    if kind == "foreign-2775":
        original = Path.lstat
        real = original(state)
        details = Mock(wraps=real, st_mode=stat.S_IFDIR | 0o2775,
                       st_uid=os.geteuid() + 1, st_file_attributes=0)
        monkeypatch.setattr(Path, "lstat",
                            lambda p: details if p == state else original(p))
    else:
        permissions = shared_parent(state, int(kind.split("-")[1], 8))
    with permissions:
        assert cli.main(["--config", str(config.config_path), "backup", "create"]) == 0
        saved = backup.list_backups(config)[0]
        data = manifest(saved)
        assert data["version"] == 2
        assert data["managed"]["status"] == "included"
        assert any(row["basename"] == CURRENT for row in data["managed"]["files"])
        assert backup.verify(config, saved.id).managed == "included"


@pytest.mark.parametrize("case", ["missing-manifest", "missing-snapshot", "mismatched-manifest"])
def test_web_snapshot_files_are_backed_up_byte_for_byte_without_pair_checks(tmp_path, case):
    config = write_config(tmp_path, inventory=False)
    seed(config)
    allowlist, output = web_assets.paths(config, CLIENT)
    write(allowlist, b"allowlist bytes")
    snapshot = b"snapshot bytes\x00\xff"
    manifest_path = Path(str(output) + ".manifest.json")
    if case == "missing-manifest":
        write(output, snapshot)
    elif case == "missing-snapshot":
        write(manifest_path, web_manifest(snapshot))
    else:
        write(output, snapshot)
        write(manifest_path, web_manifest(b"different snapshot bytes"))
    expected = expected_sources(config)
    created = backup.create(config)
    data = manifest(created)
    assert data["version"] == 2
    assert data["managed"]["status"] == "included"
    rows = {f"{row['role']}/{row['archive'] + '/' if row['archive'] else ''}{row['basename']}": row
            for row in data["managed"]["files"]}
    for relative, body in expected.items():
        if relative.startswith(("web-assets/", "web-inventory/")):
            assert rows[relative]["sha256"] == hashlib.sha256(body).hexdigest()
            assert (created.path / rows[relative]["name"]).read_bytes() == body
    if case == "missing-manifest":
        assert f"web-inventory/{SNAPSHOT}" in expected
        assert f"web-inventory/{SNAPSHOT}.manifest.json" not in expected
    elif case == "missing-snapshot":
        assert f"web-inventory/{SNAPSHOT}.manifest.json" in expected
        assert f"web-inventory/{SNAPSHOT}" not in expected
    else:
        assert f"web-inventory/{SNAPSHOT}" in expected
        assert f"web-inventory/{SNAPSHOT}.manifest.json" in expected
    assert backup.verify(config, created.id).managed == "included"


def test_opt_out_keeps_exact_v1_manifest_and_no_managed_blobs(tmp_path):
    config = write_config(tmp_path, inventory=False)
    seed(config)
    populate_managed(config)
    created = backup.create(config, include_managed=False)
    data = manifest(created)
    assert data["version"] == 1
    assert "managed" not in data
    assert created.managed == "not included"
    assert backup.list_backups(config)[0].managed == "not included"
    assert not list(created.path.glob("m*.bin"))
    assert backup.verify(config, created.id).managed == "not included"

    assert cli.main(["--config", str(config.config_path), "backup",
                     "create", "--no-managed"]) == 0
    newest = backup.list_backups(config)[0]
    assert newest.managed == "not included"
    assert manifest(newest)["version"] == 1
    assert not list(newest.path.glob("m*.bin"))


def test_empty_and_absent_roots_are_recorded(tmp_path):
    config = write_config(tmp_path, inventory=False)
    seed(config)
    created = backup.create(config)
    script = manifest(created)
    assert script["version"] == 2
    assert script["managed"] == {
        "status": "included",
        "roots": {"inventories": False, "inventories/.archive": False,
                  "web-assets": False, "web-inventory": False},
        "files": [],
        "excluded": 0,
    }
    assert backup.verify(config, created.id).managed == "included"

    private_directory(config.inventory_directory, owner_only=True)
    private_directory(config.inventory_directory / ".archive", owner_only=True)
    web_assets.directories(config)
    empty = backup.create(config)
    assert manifest(empty)["managed"]["roots"] == {
        "inventories": True, "inventories/.archive": True,
        "web-assets": True, "web-inventory": True,
    }
    assert manifest(empty)["managed"]["files"] == []


def test_disabled_managed_inventory_still_captures_existing_data(tmp_path):
    config = replace(write_config(tmp_path, inventory=False), managed_inventory=False)
    seed(config)
    populate_managed(config)
    created = backup.create(config)
    data = manifest(created)
    assert data["managed"]["status"] == "included"
    assert data["managed"]["files"]


def test_unknown_entries_are_skipped_counted_and_never_copied(tmp_path):
    config = write_config(tmp_path, inventory=False)
    seed(config)
    populate_managed(config)
    state = config.database_path.parent
    unknown = [
        state / "inventories/operator.json",
        state / "inventories/notes.txt",
        state / "inventories/.inventory-pending-other",
        state / "web-assets/other.json",
        state / "web-assets/secret.txt",
        state / "web-assets/cache",
        state / "web-inventory/other.json",
        state / "web-inventory" / (SNAPSHOT + ".lock"),
        state / "web-inventory" / ("." + SNAPSHOT + ".tmp"),
    ]
    for path in unknown:
        if path.suffix == "" and path.name == "cache":
            private_directory(path, owner_only=True)
        else:
            write(path, b"private sentinel data")
    sources = backup_managed.enumerate_sources(config)
    assert sources.excluded == len(unknown)
    created = backup.create(config)
    data = manifest(created)
    assert data["managed"]["excluded"] == len(unknown)
    for row in data["managed"]["files"]:
        assert row["basename"] not in {path.name for path in unknown}
    for path in created.path.rglob("*"):
        if path.is_file():
            assert b"private sentinel data" not in path.read_bytes()


def test_exposure_lock_temporary_and_secret_files_are_never_managed(tmp_path):
    config = write_config(tmp_path, inventory=False)
    seed(config)
    populate_managed(config)
    state = config.database_path.parent
    exposure = [
        write(state / "web-exposure" / SNAPSHOT, b"exposure sentinel"),
        write(state / "web-exposure" / "consent.lock", b"exposure sentinel"),
        write(state / "web-exposure" / "restore-generation", b"exposure sentinel"),
        write(state / "web-assets" / ".web-assets-example.tmp", b"temp sentinel"),
        write(state / "inventories" / (CURRENT + ".lock"), b"lock sentinel"),
        write(state / "inventories" / "secret.txt", b"secret sentinel"),
    ]
    created = backup.create(config)
    data = manifest(created)
    managed_paths = {
        f"{row['role']}/{row['archive'] + '/' if row['archive'] else ''}{row['basename']}"
        for row in data["managed"]["files"]
    }
    for path in exposure:
        assert Path(path).relative_to(state).as_posix() not in managed_paths
    assert not any(name.startswith("web-exposure/") for name in managed_paths)
    for path in created.path.rglob("*"):
        if path.is_file():
            body = path.read_bytes()
            assert b"exposure sentinel" not in body
            assert b"temp sentinel" not in body
            assert b"lock sentinel" not in body
            assert b"secret sentinel" not in body


@pytest.mark.parametrize("kind", ["symlink", "archive", "limit", "journal"])
def test_managed_failure_keeps_database_backup_records_failed_and_exits_1(
        tmp_path, kind, capsys, monkeypatch):
    config = write_config(tmp_path, inventory=False)
    seed(config)
    state = config.database_path.parent
    directory = config.inventory_directory
    if kind == "symlink":
        private_directory(directory, owner_only=True)
        (directory / CURRENT).symlink_to(tmp_path / "outside.json")
        expected_reason = "link"
    elif kind == "archive":
        folder = directory / ".archive" / (KEY + "-20260101T120000000000Z")
        private_directory(folder, owner_only=True)
        write(folder / CURRENT, b"archive payload sentinel")
        expected_reason = "cvebeacon inventory archives"
    elif kind == "limit":
        write(state / "web-assets" / f"{WEB}.sync-mode", b"x" * 129)
        expected_reason = "size"
    else:
        write(directory / inventory_journal.MARKER, b"{}")
        expected_reason = "inventory change"

    assert cli.main(["--config", str(config.config_path), "backup", "create"]) == 1
    captured = capsys.readouterr()
    listed = backup.list_backups(config)
    assert len(listed) == 1
    saved = listed[0]
    assert saved.valid and saved.databases == 2
    assert saved.managed == "failed"
    data = manifest(saved)
    assert data["version"] == 2
    assert data["managed"]["status"] == "failed"
    assert set(data["managed"]) == {"status", "reason"}
    assert expected_reason in data["managed"]["reason"]
    assert "cannot stage managed backup data" not in data["managed"]["reason"]
    assert str(data["managed"]["reason"]) == saved.managed_reason
    assert not list(saved.path.glob("m*.bin"))
    assert saved.id in captured.out + captured.err
    assert "--no-managed" in captured.out + captured.err
    assert saved.id in captured.out
    assert "outside.json" not in captured.out + captured.err
    assert "archive payload sentinel" not in captured.out + captured.err
    assert values(config.database_path) == ["state original"]
    assert backup.verify(config, saved.id).managed == "failed"


@pytest.mark.parametrize("case", [
    "symlink", "public", "archive", "archive-bad", "archive-extra", "size", "entry",
    "journal", "overlap", "duplicate", "io", "parent-link", "changed", "error", "manifest",
])
def test_every_failed_managed_backup_verifies_and_restores(tmp_path, case, monkeypatch):
    workspace = tmp_path / "workspace"
    workspace.mkdir(mode=0o700)
    config = write_config(workspace, inventory=False)
    seed(config)
    state = config.database_path.parent
    directory = config.inventory_directory
    expected = ""
    restore_config = config
    with monkeypatch.context() as patch:
        if case == "symlink":
            private_directory(directory, owner_only=True)
            (directory / CURRENT).symlink_to(tmp_path / "outside.json")
            expected = "link"
        elif case == "public":
            make_public(write(directory / CURRENT, b"managed bytes"))
            expected = "private"
        elif case == "archive":
            folder = directory / ".archive" / (KEY + "-20260101T120000000000Z")
            private_directory(folder, owner_only=True)
            write(folder / CURRENT, b"archive payload sentinel")
            expected = "cvebeacon inventory archives"
        elif case == "archive-bad":
            folder = directory / ".archive" / (KEY + "-20260101T120000000000Z")
            private_directory(folder, owner_only=True)
            write(folder / CURRENT, b"archive payload sentinel")
            write(folder / "manifest.json", b"invalid")
            expected = "incomplete or invalid"
        elif case == "archive-extra":
            folder = directory / ".archive" / (KEY + "-20260101T120000000000Z")
            private_directory(folder, owner_only=True)
            write(folder / CURRENT, b"archive payload sentinel")
            write(folder / "unexpected.txt", b"unexpected")
            expected = "unexpected files"
        elif case == "size":
            write(state / "web-assets" / f"{WEB}.sync-mode", b"x" * 129)
            expected = "size"
        elif case == "entry":
            write(state / "web-assets" / "notes-one", b"x")
            write(state / "web-assets" / "notes-two", b"y")
            patch.setattr(backup_managed, "MAX_ENTRIES", 1)
            expected = "entry limit"
        elif case == "journal":
            write(directory / inventory_journal.MARKER, b"{}")
            expected = "inventory change"
        elif case == "overlap":
            config = replace(config, output_dir=state / "web-assets")
            expected = "overlap"
        elif case == "duplicate":
            first = write(directory / CURRENT, b"first")
            second = write(directory / "unassigned.json", b"second")
            details = first.lstat()
            original_lstat = Path.lstat
            patch.setattr(Path, "lstat",
                          lambda p: details if p == second else original_lstat(p))
            expected = "more than once"
        elif case == "io":
            write(directory / CURRENT, b"managed bytes")
            original_scandir = os.scandir

            def fail_scandir(path):
                if Path(path) == directory:
                    raise PermissionError("private value")
                return original_scandir(path)

            patch.setattr(os, "scandir", fail_scandir)
            expected = "could not be read safely"
        elif case == "parent-link":
            write(directory / CURRENT, b"managed bytes")
            moved = tmp_path / "moved-workspace"
            workspace.rename(moved)
            workspace.symlink_to(moved, target_is_directory=True)
            config = replace(config, backup=replace(config.backup, directory=tmp_path / "outside-backups"))
            restore_config = replace(
                config,
                config_path=moved / "config.toml",
                database_path=moved / "state.db",
                watch=replace(config.watch, database=moved / "watch.db"),
            )
            expected = "link"
        elif case == "changed":
            write(directory / CURRENT, b"first")
            original_copy = backup_managed_payload._copy_file

            def change_copy(source, target, signature):
                web_assets.replace_bytes(source, b"changed bytes during copy")
                return original_copy(source, target, signature)

            patch.setattr(backup_managed_payload, "_copy_file", change_copy)
            expected = "changed during backup"
        elif case == "error":
            patch.setattr(backup_managed_payload, "stage",
                          Mock(side_effect=RuntimeError("private sentinel value")))
            expected = "could not be copied"
        else:
            for index in range(6):
                write(directory / f"unassigned.20260101T12000000{index:04d}Z.json", b"x")
            baseline = backup.create(config, include_managed=False)
            base_size = len((baseline.path / "manifest.json").read_bytes())
            patch.setattr(backup, "MAX_MANIFEST", base_size + 300)
            expected = "did not fit"
        created = backup.create(config)
    data = manifest(created)
    assert data["version"] == 2
    assert data["managed"]["status"] == "failed"
    assert expected in data["managed"]["reason"]
    if case.startswith("archive"):
        assert "run cvebeacon inventory archives" in data["managed"]["reason"]
    assert "cannot stage managed backup data" not in data["managed"]["reason"]
    assert "private sentinel" not in data["managed"]["reason"]
    assert not list(created.path.glob("m*.bin"))
    write(created.path / "m000001.bin", b"leftover managed blob")
    altered = replace(config, config_path=created.path / "manifest.json")
    if os.name == "posix":
        state.chmod(0o775)
    try:
        assert backup.verify(altered, created.id).managed == "failed"
    finally:
        if os.name == "posix":
            state.chmod(0o700)
    with closing(sqlite3.connect(restore_config.database_path)) as db, db:
        db.execute("DELETE FROM backup_sentinel")
        db.execute("INSERT INTO backup_sentinel VALUES ('changed live')")
        db.commit()
    result = backup.restore(restore_config, created.id)
    assert result["restored"] == created.id
    assert result["managed"] == "left in place"
    assert values(restore_config.database_path) == ["state original"]


def test_included_verify_ignores_current_configuration(tmp_path):
    config = write_config(tmp_path, inventory=False)
    seed(config)
    populate_managed(config)
    created = backup.create(config)
    altered = replace(
        config,
        config_path=created.path / "manifest.json",
        output_dir=config.database_path.parent / "web-assets",
    )
    assert backup.verify(altered, created.id).managed == "included"
    fresh = tmp_path / "fresh-stage"
    private_directory(fresh, owner_only=True)
    with pytest.raises(backup_managed.ManagedSourceError):
        backup_managed_payload.stage(replace(config, config_path=fresh / "config.toml"), fresh)


def test_v2_download_contains_managed_blobs_and_relative_names(tmp_path):
    config = write_config(tmp_path, inventory=False)
    seed(config)
    populate_managed(config)
    expected = expected_sources(config)
    created = backup.create(config)
    data = manifest(created)
    stream = backup.build_archive(config, created.id, compress=False)
    try:
        with tarfile.open(fileobj=stream, mode="r:") as archive:
            names = archive.getnames()
            assert f"{created.id}/manifest.json" in names
            archived = json.loads(archive.extractfile(f"{created.id}/manifest.json").read())
            assert archived["archived"] is True
            assert archived["version"] == 2
            assert archived["managed"]["status"] == "included"
            assert not re.search(r'"(?:path|source)": "/', json.dumps(archived))
            for row in data["managed"]["files"]:
                member = f"{created.id}/{row['name']}"
                assert member in names
                relative = f"{row['role']}/{row['archive'] + '/' if row['archive'] else ''}{row['basename']}"
                assert archive.extractfile(member).read() == expected[relative]
    finally:
        stream.close()


def test_verify_refuses_tampered_missing_extra_and_renamed_managed_blobs(tmp_path):
    for damage in ("tampered", "missing", "extra", "renamed"):
        case = tmp_path / damage
        case.mkdir(mode=0o700)
        config = write_config(case, inventory=False)
        seed(config)
        populate_managed(config)
        created = backup.create(config)
        rows = manifest(created)["managed"]["files"]
        blob = created.path / rows[0]["name"]
        if damage == "tampered":
            original = bytearray(blob.read_bytes())
            original[-1] ^= 0xFF
            blob.write_bytes(original)
        elif damage == "missing":
            blob.unlink()
        elif damage == "extra":
            write(created.path / "m999999.bin", b"extra")
        else:
            blob.rename(created.path / "m999999.bin")
        with pytest.raises(backup.BackupError):
            backup.verify(config, created.id)


def test_manifest_versions_refuse_v1_managed_and_v2_without_managed(tmp_path):
    config = write_config(tmp_path, inventory=False)
    seed(config)
    v1 = backup.create(config, include_managed=False)
    value = manifest(v1)
    value["managed"] = {"status": "failed", "reason": "unexpected"}
    write_manifest(v1, value)
    assert not backup.list_backups(config)[0].valid
    with pytest.raises(backup.BackupError):
        backup.verify(config, v1.id)

    v2 = backup.create(config)
    value = manifest(v2)
    del value["managed"]
    write_manifest(v2, value)
    listed = backup.list_backups(config)
    assert any(item.id == v2.id and not item.valid for item in listed)
    with pytest.raises(backup.BackupError):
        backup.verify(config, v2.id)


@pytest.mark.parametrize("version", [0, 3, True, "2"])
def test_other_manifest_versions_are_refused(tmp_path, version):
    config = write_config(tmp_path, inventory=False)
    seed(config)
    created = backup.create(config, include_managed=False)
    value = manifest(created)
    value["version"] = version
    write_manifest(created, value)
    assert not backup.list_backups(config)[0].valid
    with pytest.raises(backup.BackupError):
        backup.verify(config, created.id)


def test_manifest_size_is_checked_before_publication(tmp_path, monkeypatch):
    config = write_config(tmp_path, inventory=False)
    seed(config)
    monkeypatch.setattr(backup, "MAX_MANIFEST", 64)
    with pytest.raises(backup.BackupError, match="size limit"):
        backup.create(config)
    assert not list((tmp_path / "backups").iterdir())


def test_prune_handles_mixed_v1_and_v2_backups(tmp_path):
    config = write_config(tmp_path, inventory=False)
    seed(config)
    first = backup.create(config, include_managed=False)
    second = backup.create(config)
    assert manifest(first)["version"] == 1 and manifest(second)["version"] == 2
    delay(first, 30)
    delay(second, 30)
    policy = replace(config, backup=BackupConfig(retention_days=1, keep_min=2))
    assert backup.prune(policy)["removed"] == []
    assert {item.id for item in backup.list_backups(config)} == {first.id, second.id}
    policy = replace(config, backup=BackupConfig(retention_days=1, keep_min=1))
    result = backup.prune(policy)
    assert result["removed"] == [first.id]
    assert [item.id for item in backup.list_backups(config)] == [second.id]


def test_restore_of_v2_backup_replaces_managed_data_and_keeps_old_files(tmp_path):
    config = write_config(tmp_path, inventory=False)
    seed(config)
    populate_managed(config)
    original_config = config.config_path.read_bytes()
    created = backup.create(config)
    state = config.database_path.parent
    live_current = state / "inventories" / CURRENT
    live_current.write_bytes(b"newer live managed bytes")
    extra_name = f"{KEY}.20270101T120000000000Z.json"
    live_extra = write(state / "inventories" / extra_name, b"live only")
    with closing(sqlite3.connect(config.database_path)) as db, db:
        db.execute("DELETE FROM backup_sentinel")
        db.execute("INSERT INTO backup_sentinel VALUES ('state changed')")
        db.commit()
    config.config_path.write_text(original_config.decode("utf-8") + "\n# local change\n", encoding="utf-8")

    result = backup.restore(config, created.id)
    assert result["restored"] == created.id
    assert result["managed"] == "restored"
    kept = state / result["kept"] / "inventories"
    assert (kept / CURRENT).read_bytes() == b"newer live managed bytes"
    assert (kept / extra_name).read_bytes() == b"live only"
    assert result["databases"] == 2
    assert values(config.database_path) == ["state original"]
    assert config.config_path.read_bytes() == original_config
    assert live_current.read_bytes() == b"live current after archive"
    assert not live_extra.exists()
    safety = next(item for item in backup.list_backups(config) if item.id == result["safety"])
    assert safety.managed == "included"
    safety_data = manifest(safety)
    safety_rows = safety_data["managed"]["files"]
    safety_current = next(row for row in safety_rows if row["basename"] == CURRENT
                          and row["role"] == "inventories" and row["archive"] is None)
    assert (safety.path / safety_current["name"]).read_bytes() == b"newer live managed bytes"
    assert any(row["basename"] == extra_name for row in safety_rows)

    assert cli.main(["--config", str(config.config_path), "backup",
                     "restore", created.id, "--yes"]) == 0
    assert live_current.read_bytes() == b"live current after archive"
    assert not live_extra.exists()


def test_restore_continues_when_safety_managed_capture_fails(tmp_path, monkeypatch):
    config = write_config(tmp_path, inventory=False)
    seed(config)
    populate_managed(config)
    created = backup.create(config)
    live_current = config.database_path.parent / "inventories" / CURRENT
    live_current.write_bytes(b"live managed stays")
    with closing(sqlite3.connect(config.database_path)) as db, db:
        db.execute("DELETE FROM backup_sentinel")
        db.execute("INSERT INTO backup_sentinel VALUES ('changed')")
        db.commit()
    from cvebeacon import backup_managed_payload

    monkeypatch.setattr(backup_managed_payload, "stage", Mock(
        side_effect=backup_managed.ManagedSourceError("managed data changed during backup")))
    result = backup.restore(config, created.id)
    assert values(config.database_path) == ["state original"]
    assert live_current.read_bytes() == b"live current after archive"
    assert (tmp_path / result["kept"] / "inventories" / CURRENT).read_bytes() == b"live managed stays"
    safety = next(item for item in backup.list_backups(config) if item.id == result["safety"])
    assert safety.managed == "failed"
    assert manifest(safety)["managed"]["status"] == "failed"


def _accounts(config):
    users = UserStore(config.watch.users_database)
    users.add("admin", password=PASSWORD, is_admin=True, authorization=BOOTSTRAP)
    return users


def _login(client, username="admin"):
    page = client.get("/login")
    token = re.search(r'name="csrf" value="([^"]+)"', page.text)[1]
    response = client.post("/login", data={"csrf": token, "username": username, "password": PASSWORD})
    assert response.status_code == 303


def _submit(client, path, **values):
    page = client.get("/account")
    assert page.status_code == 200
    token = re.search(r'name="csrf" value="([^"]+)"', page.text)[1]
    return client.post(path, data={"csrf": token, **values})


def _job_id(response):
    return int(response.headers["Location"].rstrip("/").rsplit("/", 1)[1])


def _wait(app, job_id):
    job = app.extensions["dashboard_jobs"].wait(job_id, timeout=60)
    assert job is not None and job.status == "succeeded", job.message if job else "missing job"
    return job


def test_dashboard_form_includes_managed_by_default_and_honours_opt_out(tmp_path, monkeypatch):
    config = write_config(tmp_path, inventory=False)
    seed(config)
    populate_managed(config)
    _accounts(config)
    app = dashboard.create_app(config)
    client = app.test_client()
    _login(client)

    page = client.get("/backups/")
    assert page.status_code == 200
    assert 'name="omit_managed"' in page.text
    assert "Leave out managed inventories, Web assets data and archived clients" in page.text
    field = re.search(r"<input[^>]*name=\"omit_managed\"[^>]*>", page.text)[0]
    assert "checked" not in field

    response = _submit(client, "/backups/create")
    assert response.status_code == 303
    job = _wait(app, _job_id(response))
    assert "--no-managed" not in job.argv
    first = backup.list_backups(config)[0]
    assert manifest(first)["version"] == 2
    assert manifest(first)["managed"]["status"] == "included"

    response = _submit(client, "/backups/create", omit_managed="yes")
    assert response.status_code == 303
    job = _wait(app, _job_id(response))
    assert "--no-managed" in job.argv
    second = backup.list_backups(config)[0]
    assert manifest(second)["version"] == 1
    assert "managed" not in manifest(second)
    assert not list(second.path.glob("m*.bin"))


def test_scheduled_and_dashboard_backup_create_commands_keep_the_default(
        tmp_path, monkeypatch):
    config = write_config(tmp_path, inventory=False)
    scheduled = build_command(config, "backup-create", created_by="admin")
    assert scheduled[-3:] == ["backup", "create", "--created-by=admin"]
    assert "--no-managed" not in scheduled
    assert build_command(config, "backup-create")[-2:] == ["backup", "create"]
    assert "--no-managed" in build_command(config, "backup-create", include_managed=False)


def test_backups_page_describes_managed_data_and_restore_scope(tmp_path):
    config = write_config(tmp_path, inventory=False)
    seed(config)
    created = backup.create(config)
    _accounts(config)
    app = dashboard.create_app(config)
    client = app.test_client()
    _login(client)
    page = client.get("/backups/")
    assert page.status_code == 200
    visible = " ".join(html.unescape(re.sub(r"<[^>]+>", " ", page.text)).split()).casefold()
    assert "managed inventories" in visible
    assert "web assets data" in visible
    assert "archived clients" in visible
    assert "client data" in visible and "larger" in visible
    assert "skip managed files" in visible and "restore-kept" in visible
    assert "restore generation" not in visible
    assert '<th scope="col" role="columnheader">Managed data</th>' in page.text
    assert "Included" in page.text


def test_cli_help_describes_no_managed(tmp_path, capsys):
    with pytest.raises(SystemExit) as error:
        cli.main(["--config", str(tmp_path / "config.toml"), "backup", "create", "--help"])
    assert error.value.code == 0
    output = " ".join(capsys.readouterr().out.split())
    assert "--no-managed" in output
    assert "Leave out managed inventories, Web assets data and archived clients" in output

def test_update_state_skips_a_moved_store_holding_v2_backups(tmp_path):
    config = write_config(tmp_path, inventory=False)
    seed(config)
    created = backup.create(config)
    assert manifest(created)["version"] == 2
    moved_root = tmp_path / "moved-store"
    moved_root.mkdir(mode=0o700)
    moved = moved_root / created.id
    shutil.copytree(created.path, moved)
    found = update_state.databases(config, tmp_path)
    assert all(not path.is_relative_to(moved.resolve()) for path in found)
    snapshot = tmp_path.parent / (tmp_path.name + "-v2-update-snapshot")
    snapshot.mkdir(mode=0o700)
    update_state.backup(config, tmp_path, snapshot)
    saved = json.loads((snapshot / "manifest.json").read_text(encoding="utf-8"))
    assert all("moved-store" not in row["path"] for row in saved["databases"])
    update_state.restore(config, tmp_path, snapshot)
    update_state.verify_restore(config, tmp_path, snapshot)
    assert backup.verify(config, created.id).managed == "included"
