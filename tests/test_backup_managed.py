"""Read-only selection of private inventory and Web backup sources."""

from contextlib import contextmanager
import ctypes
from dataclasses import replace
import json
import os
from pathlib import Path
import stat
import subprocess
from unittest.mock import Mock

import pytest

from cvebeacon import backup_managed as managed
from cvebeacon import client_archive, inventory_journal, managed_inventory, private_storage
from cvebeacon import web_assets, web_inventory_sync, web_reported
from cvebeacon.config import AppConfig, InventoryConfig, WatchConfig
from cvebeacon.errors import StateError
from cvebeacon.models import Asset
from cvebeacon.private_storage import private_directory
from cvebeacon.watch.channels import ChannelConfig, SecretRef
from cvebeacon.watch.users import BOOTSTRAP, UserStore
from test_operation_windows_acl import configure_acl, windows_acl

CLIENT = "Ｅxample"
KEY = managed_inventory.client_key(CLIENT)
WEB = web_assets.client_key(CLIENT)
CURRENT = f"{KEY}.json"
SNAPSHOT = f"{WEB}.json"


@pytest.fixture
def config(tmp_path):
    data = tmp_path / "data"
    return AppConfig(tmp_path / "config.toml", None, data / "state.db", tmp_path / "reports",
                     watch=WatchConfig(database=data / "watch.db"), managed_inventory=False)


def write(path, data=b"opaque"):
    private_directory(path.parent, owner_only=True)
    web_assets.replace_bytes(path, data)
    return path


def make_public(path):
    if os.name == "nt":
        # Grant the built-in Users group read access, independent of locale.
        subprocess.run(["icacls", str(path), "/grant", "*S-1-5-32-545:R"], check=True)
    else:
        path.chmod(0o755 if path.is_dir() else 0o644)


def assert_private(path):
    if path.is_dir():
        private_directory(path, owner_only=True, create=False)
    else:
        with path.open("rb") as stream:
            private_storage.validate_file(stream.fileno(), path)
    if os.name == "posix":
        assert stat.S_IMODE(path.stat().st_mode) == (0o700 if path.is_dir() else 0o600)


@pytest.mark.skipif(os.name != "nt", reason="Windows case-insensitive archive directory")
def test_archive_directory_alias_cannot_be_silently_excluded(config):
    private_directory(config.inventory_directory / ".ARCHIVE", owner_only=True)
    with pytest.raises(managed.ManagedSourceError, match="archive"):
        managed.enumerate_sources(config)


def snapshot(root):
    return {path.relative_to(root): (path.stat().st_mode, path.stat().st_mtime_ns,
                                     path.read_bytes() if path.is_file() else None)
            for path in root.rglob("*")}


def delete(config):
    name = client_archive._delete_locked(config, KEY, CLIENT, users=Mock(), actor="admin")
    return config.inventory_directory / ".archive" / name


def test_missing_empty_and_disabled_roots(config, tmp_path):
    assert managed.enumerate_sources(config).present_roots == ()
    assert not config.database_path.parent.exists()
    private_directory(config.inventory_directory / ".archive", owner_only=True)
    private_directory(config.inventory_directory, owner_only=True)
    web_assets.directories(config)
    before = snapshot(tmp_path)
    result = managed.enumerate_sources(config)
    assert result.present_roots == ("inventories", "inventories/.archive", "web-assets", "web-inventory")
    assert result.files == ()
    assert snapshot(tmp_path) == before


def test_exact_sources_before_and_after_deletion(config, tmp_path):
    assert KEY != WEB
    directory = config.inventory_directory
    client = [directory / CURRENT, directory / f"{KEY}.client", directory / f"{KEY}.web-sync",
              web_inventory_sync.state_path(config, CLIENT)]
    client += [directory / f"{KEY}.20260101T12000000000{i}Z.json" for i in range(7)]
    allowlist, output = web_assets.paths(config, CLIENT)
    retained = [directory / "unassigned.json", managed_inventory.archive_path(directory / "unassigned.json"),
                allowlist, web_inventory_sync.mode_path(allowlist), output,
                Path(str(output) + ".manifest.json"), Path(str(output) + ".removed"),
                Path(str(output) + ".review.json"), web_reported.marks_path(output)]
    for path in client + retained:
        write(path, b"invalid rows")
    for archived in (False, True):
        if archived:
            folder = delete(config)
            client = [folder / p.name for p in client] + [folder / "manifest.json"]
            # A newly created live file and an older archived file can share a basename.
            retained.append(write(directory / CURRENT))
        before = snapshot(tmp_path)
        result = managed.enumerate_sources(config)
        assert result == managed.enumerate_sources(config)
        assert snapshot(tmp_path) == before
        expected = sorted(p.relative_to(config.database_path.parent).as_posix() for p in client + retained)
        assert [f.relative_path.as_posix() for f in result.files] == expected
        for item in result.files:
            path = config.database_path.parent / item.relative_path
            info = path.lstat()
            assert item.basename == path.name
            assert item.archive == (path.parent.name if ".archive" in path.parts else None)
            assert (item.device, item.inode, item.size) == (info.st_dev, info.st_ino, info.st_size)
            assert item.mtime_ns == info.st_mtime_ns


@pytest.mark.parametrize("suffix", [".review.json", ".reported.json", ".removed"])
def test_independent_web_sidecars_and_no_payload_opens(config, monkeypatch, suffix):
    path = write(config.database_path.parent / "web-inventory" / (SNAPSHOT + suffix))
    with monkeypatch.context() as patch:
        for target in ("builtins.open", "io.open", "os.open"):
            patch.setattr(target, Mock(side_effect=AssertionError("opened a payload")))
        assert [f.basename for f in managed.enumerate_sources(config).files] == [path.name]


def test_unrelated_inputs_are_counted_without_recursing(config):
    data = config.database_path.parent
    source = write(config.inventory_directory / "operator.json")
    secret = write(data / "web-assets" / "secret.txt")
    config = replace(config, inventory=InventoryConfig(source),
                     sources=replace(config.sources, nvd_api_key_file=secret))
    write(data / "web-exposure" / SNAPSHOT)
    write(data / "web-assets" / "cache" / SNAPSHOT)
    for name in (SNAPSHOT + ".lock", SNAPSHOT + "~", "." + SNAPSHOT + ".swp",
                 ".web-assets-example.tmp", ".cvebeacon-example", "notes.txt"):
        write(data / "web-inventory" / name)
    result = managed.enumerate_sources(config)
    assert result.files == ()
    assert result.excluded == 9


def test_nonhex_operator_stem_with_digest_length(config):
    source = write(config.inventory_directory / ("operator" * 8 + ".json"))
    result = managed.enumerate_sources(replace(config, inventory=InventoryConfig(source)))
    assert result.files == ()
    assert result.excluded == 1


def test_pending_journal_is_not_recovered_before_selection(config, tmp_path):
    users = UserStore(config.watch.users_database)
    users.add("admin", password="Synthetic password 123", is_admin=True, authorization=BOOTSTRAP)
    actor = users.authenticate("admin", "Synthetic password 123")
    directory = config.inventory_directory
    private_directory(directory, owner_only=True)
    current = directory / CURRENT
    current.write_bytes(b"old bytes")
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
    before = tuple(path.read_bytes() for path in (current, part, marker))
    assert inventory_journal.pending_exists(directory)
    with pytest.raises(managed.ManagedSourceError, match="inventory change is unfinished") as error:
        managed.enumerate_sources(config)
    assert "Inventory page" in str(error.value)
    assert "matching" in str(error.value)
    assert inventory_journal.pending_exists(directory)
    assert tuple(path.read_bytes() for path in (current, part, marker)) == before


def test_failing_journal_recovery_is_a_managed_source_error(config):
    write(config.inventory_directory / inventory_journal.MARKER, b"{}")
    with pytest.raises(managed.ManagedSourceError, match="inventory change") as error:
        managed.enumerate_sources(config)
    assert "private" not in str(error.value)
    assert (config.inventory_directory / inventory_journal.MARKER).exists()


@pytest.mark.parametrize("names", [
    (SNAPSHOT,),
    (SNAPSHOT + ".manifest.json",),
    (SNAPSHOT, SNAPSHOT + ".manifest.json"),
])
def test_web_snapshot_files_are_selected_independently(config, names):
    for name in names:
        write(config.database_path.parent / "web-inventory" / name)
    result = managed.enumerate_sources(config)
    assert [item.basename for item in result.files] == sorted(names)


@pytest.mark.parametrize("damage", ["missing", "extra", "manifest", "duplicate", "foreign", "bad-json", "folder"])
def test_incomplete_or_invalid_archive(config, damage):
    write(config.inventory_directory / CURRENT)
    folder = delete(config)
    manifest = folder / "manifest.json"
    if damage == "missing":
        (folder / CURRENT).unlink()
    elif damage == "extra":
        write(folder / "extra")
    elif damage == "manifest":
        manifest.unlink()
    elif damage == "folder":
        folder.rename(folder.with_name("unexpected"))
    elif damage == "bad-json":
        write(manifest, b"invalid")
    else:
        data = json.loads(manifest.read_bytes())
        data["files"].append(CURRENT if damage == "duplicate" else SNAPSHOT)
        write(manifest, json.dumps(data).encode())
    with pytest.raises(managed.ManagedSourceError) as error:
        managed.enumerate_sources(config)
    assert "cvebeacon inventory archives" in str(error.value)
    assert not any(value in str(error.value) for value in (KEY, CLIENT, str(folder)))


@pytest.mark.parametrize("role,name", [
    ("inventories", CURRENT.upper()), ("inventories", f"{KEY}.future.json"),
    ("inventories", "unassigned.client"), ("inventories", "foreign.web-sync"),
    ("inventories", ".ARCHIVE"), ("web-assets", SNAPSHOT + ".sync-mode"),
    ("web-inventory", f"{WEB}.review.json"), ("web-inventory", "other.json.manifest.json"),
    ("web-inventory", "other.json"), ("web-assets", "other.json"),
    ("inventories", f"{KEY[:-1]}.json"),
])
def test_unrecognized_names_are_skipped_and_counted(config, role, name):
    write(config.database_path.parent / role / name)
    result = managed.enumerate_sources(config)
    assert result.files == ()
    assert result.excluded == 1


@pytest.mark.parametrize("kind", ["inventory", "api", "channel", "database", "backup", "output",
                                  "nested-backup", "nested-output", "config"])
def test_configured_overlap(config, kind):
    path = write(config.database_path.parent / "web-assets" / SNAPSHOT)
    channel = ChannelConfig("test", "smtp", options={"password": SecretRef("test", file=path)})
    changes = {
        "inventory": dict(inventory=InventoryConfig(path)),
        "api": dict(sources=replace(config.sources, vulncheck_api_key_file=path)),
        "channel": dict(watch=replace(config.watch, channels=(channel,))),
        "database": dict(watch=replace(config.watch, database=path)),
        "backup": dict(backup=replace(config.backup, directory=path.parent)),
        "output": dict(output_dir=path.parent),
        "nested-backup": dict(backup=replace(config.backup, directory=path.parent / "copies")),
        "nested-output": dict(output_dir=path.parent / "reports"),
        "config": dict(config_path=path),
    }
    with pytest.raises(managed.ManagedSourceError, match="overlap"):
        managed.enumerate_sources(replace(config, **changes[kind]))


@pytest.mark.parametrize("kind", ["root", "file", "hardlink", "archive"])
def test_wrong_type_or_link(config, kind):
    directory = config.inventory_directory
    if kind == "root":
        write(directory)
    elif kind == "file":
        private_directory(directory / CURRENT, owner_only=True)
    elif kind == "archive":
        write(directory / ".archive")
    else:
        os.link(write(directory / CURRENT), directory / "other")
    with pytest.raises(managed.ManagedSourceError):
        managed.enumerate_sources(config)


@pytest.mark.parametrize("kind", ["ancestor", "root", "dangling", "fifo", "public", "unreadable",
                                  "public-directory", "unsearchable"])
def test_unsafe_storage(config, tmp_path, kind):
    if kind == "fifo" and not hasattr(os, "mkfifo"):
        pytest.skip("POSIX named pipes require mkfifo")
    directory = config.inventory_directory
    path = directory / CURRENT
    denied = None
    if kind == "ancestor":
        directory.parent.symlink_to(tmp_path / "missing", target_is_directory=True)
    elif kind == "root":
        directory.parent.mkdir()
        directory.symlink_to(tmp_path, target_is_directory=True)
    else:
        private_directory(directory, owner_only=True)
        if kind == "dangling":
            path.symlink_to(tmp_path / "missing")
        elif kind == "fifo":
            os.mkfifo(path)
        elif kind in ("public-directory", "public"):
            make_public(directory if kind == "public-directory" else write(path))
        elif os.name == "nt":
            # FILE_READ_DATA on a file is FILE_LIST_DIRECTORY on a directory.
            denied = directory if kind == "unsearchable" else write(path)
            subprocess.run(["icacls", str(denied), "/deny", "*S-1-1-0:(RD)"], check=True)
        elif kind == "unsearchable":
            directory.chmod(0o600)
        else:
            write(path).chmod(0o200)
    try:
        with pytest.raises(managed.ManagedSourceError):
            managed.enumerate_sources(config)
    finally:
        if denied is not None:
            subprocess.run(["icacls", str(denied), "/remove:d", "*S-1-1-0"], check=True)
        elif kind == "unsearchable":
            directory.chmod(0o700)


@contextmanager
def shared_parent(parent, mode):
    if os.name == "nt":
        principal = "*S-1-5-32-545" if mode == 0o775 else "*S-1-1-0"
        subprocess.run(["icacls", str(parent), "/grant", principal + ":M"], check=True)
    else:
        parent.chmod(mode)
    try:
        yield
    finally:
        if os.name == "nt":
            subprocess.run(["icacls", str(parent), "/remove:g", principal], check=True)
        else:
            parent.chmod(0o700)


@pytest.mark.parametrize("mode", [0o775, 0o777])
def test_shared_parent_directory_is_allowed(config, mode):
    write(config.inventory_directory / CURRENT)
    with shared_parent(config.database_path.parent, mode):
        result = managed.enumerate_sources(config)
        assert [item.basename for item in result.files] == [CURRENT]


def test_linked_parent_is_refused(config, tmp_path):
    directory = config.inventory_directory
    write(directory / CURRENT)
    moved = directory.parent.with_name("real-data")
    directory.parent.rename(moved)
    directory.parent.symlink_to(moved, target_is_directory=True)
    with pytest.raises(managed.ManagedSourceError):
        managed.enumerate_sources(config)


def test_generic_io_failure(config, monkeypatch):
    write(config.inventory_directory / CURRENT)
    monkeypatch.setattr(os, "scandir", Mock(side_effect=PermissionError("private-value")))
    with pytest.raises(managed.ManagedSourceError) as error:
        managed.enumerate_sources(config)
    assert "private-value" not in str(error.value)
    assert error.value.__cause__ is None


@pytest.mark.skipif(os.name != "posix", reason="POSIX directory ownership")
def test_state_folder_owned_by_another_account_with_2775(config, monkeypatch):
    write(config.inventory_directory / CURRENT)
    parent = config.database_path.parent
    original = Path.lstat
    real = original(parent)
    details = Mock(wraps=real, st_mode=stat.S_IFDIR | 0o2775,
                   st_uid=os.geteuid() + 1, st_file_attributes=0)
    monkeypatch.setattr(Path, "lstat",
                        lambda p: details if p == parent else original(p))
    result = managed.enumerate_sources(config)
    assert [item.basename for item in result.files] == [CURRENT]


@pytest.mark.parametrize("mask", [1, 0x80000000, 0x10000000])
def test_windows_read_access_checked_once_by_open(windows_acl, monkeypatch, mask):
    buffers = configure_acl(windows_acl, monkeypatch, [(0, 0, mask, 1)])
    windows_acl._create = Mock(return_value=123)
    windows_acl._get_security = Mock(wraps=windows_acl._get_security)
    windows_acl._close = Mock()
    windows_acl.validate_readable_path(Path("source"))
    windows_acl._create.assert_called_once_with("source", 0x20001, 7, None, 3, 0x02200000, None)
    windows_acl._get_security.assert_called_once()
    windows_acl._close.assert_called_once_with(123)


@pytest.mark.parametrize("denied", [True, False])
def test_windows_read_or_acl_failure(windows_acl, monkeypatch, denied):
    buffers = configure_acl(windows_acl, monkeypatch, [(0, 0, 1, 2)])
    windows_acl._create = Mock(return_value=ctypes.c_void_p(-1).value if denied else 123)
    windows_acl._close = Mock()
    monkeypatch.setattr(ctypes, "get_last_error", lambda: 5, raising=False)
    windows_acl.validate_handle = Mock(wraps=windows_acl.validate_handle)
    with pytest.raises(StateError):
        windows_acl.validate_readable_path(Path("source"))
    if denied:
        windows_acl.validate_handle.assert_not_called()
        windows_acl._close.assert_not_called()
    else:
        windows_acl.validate_handle.assert_called_once_with(123)
        windows_acl._close.assert_called_once_with(123)


@pytest.mark.parametrize("code", [32, 33])
def test_windows_sharing_failure_preserves_cause(windows_acl, monkeypatch, code):
    windows_acl._create = Mock(return_value=ctypes.c_void_p(-1).value)
    monkeypatch.setattr(ctypes, "get_last_error", lambda: code, raising=False)
    error = PermissionError("busy")
    error.winerror = code
    monkeypatch.setattr(ctypes, "WinError", lambda number: error, raising=False)
    with pytest.raises(PermissionError) as caught:
        windows_acl.validate_readable_path(Path("source"))
    assert caught.value.winerror == code


@pytest.mark.parametrize("kind", ["reparse", "alias"])
def test_reparse_or_duplicate_identity(config, monkeypatch, kind):
    first = write(config.inventory_directory / CURRENT)
    second = write(config.inventory_directory / "unassigned.json")
    details = first.lstat()
    if kind == "reparse":
        details = Mock(wraps=details, st_file_attributes=0x400, st_mode=details.st_mode)
    original = Path.lstat
    monkeypatch.setattr(Path, "lstat", lambda p: details if p == second else original(p))
    with pytest.raises(managed.ManagedSourceError):
        managed.enumerate_sources(config)


def test_unlisted_but_canonical_archive_member(config):
    write(config.inventory_directory / CURRENT)
    folder = delete(config)
    write(folder / f"{KEY}.client")
    with pytest.raises(managed.ManagedSourceError, match="client archive") as error:
        managed.enumerate_sources(config)
    assert "cvebeacon inventory archives" in str(error.value)


def test_archive_manifest_limit_and_overlap_before_read(config, monkeypatch):
    write(config.inventory_directory / CURRENT)
    manifest = delete(config) / "manifest.json"
    monkeypatch.setattr(client_archive, "_read_manifest", Mock(side_effect=AssertionError("read manifest")))
    with pytest.raises(managed.ManagedSourceError, match="overlap"):
        managed.enumerate_sources(replace(config, sources=replace(config.sources, nvd_api_key_file=manifest)))
    monkeypatch.setattr(client_archive, "MAX_MANIFEST_BYTES", manifest.stat().st_size - 1)
    with pytest.raises(managed.ManagedSourceError, match="size"):
        managed.enumerate_sources(config)


def test_inspection_stops_at_first_excess_entry(config, monkeypatch):
    for i in range(4):
        write(config.inventory_directory / str(i))
    scan = os.scandir

    @contextmanager
    def bounded(path):
        def guarded(entries):
            for index, entry in enumerate(entries):
                assert index < 3
                yield entry
        with scan(path) as entries:
            yield guarded(entries)

    monkeypatch.setattr(managed, "MAX_ENTRIES", 2)
    monkeypatch.setattr(os, "scandir", bounded)
    with pytest.raises(managed.ManagedSourceError, match="entry limit"):
        managed.enumerate_sources(config)


def test_global_entry_budget_includes_ignored_and_archive_entries(config, monkeypatch):
    write(config.inventory_directory / CURRENT)
    delete(config)
    write(config.database_path.parent / "web-assets" / "notes")
    monkeypatch.setattr(managed, "MAX_ENTRIES", 5)
    assert len(managed.enumerate_sources(config).files) == 2
    monkeypatch.setattr(managed, "MAX_ENTRIES", 4)
    with pytest.raises(managed.ManagedSourceError, match="entry limit"):
        managed.enumerate_sources(config)


def test_sizes_across_roots_and_individual_limits(config, monkeypatch):
    write(config.inventory_directory / CURRENT, b"ab")
    write(config.database_path.parent / "web-assets" / SNAPSHOT, b"cd")
    monkeypatch.setattr(managed, "MAX_TOTAL_BYTES", 4)
    assert len(managed.enumerate_sources(config).files) == 2
    monkeypatch.setattr(managed, "MAX_TOTAL_BYTES", 3)
    with pytest.raises(managed.ManagedSourceError, match="size"):
        managed.enumerate_sources(config)
    monkeypatch.setattr(managed, "MAX_TOTAL_BYTES", 4)
    monkeypatch.setattr(managed, "MAX_BYTES", 1)
    with pytest.raises(managed.ManagedSourceError, match="size"):
        managed.enumerate_sources(config)


@pytest.mark.parametrize("role,name,limit", [
    ("inventories", f"{KEY}.client", 16384), ("web-assets", f"{WEB}.sync-mode", 128),
    ("web-inventory", SNAPSHOT + ".manifest.json", 65536),
])
def test_smaller_producer_limits(config, role, name, limit):
    folder = config.database_path.parent / role
    if role == "web-inventory":
        write(folder / SNAPSHOT)
    path = write(folder / name, b"x" * limit)
    assert managed.enumerate_sources(config).files
    write(path, b"x" * (limit + 1))
    with pytest.raises(managed.ManagedSourceError, match="size"):
        managed.enumerate_sources(config)
