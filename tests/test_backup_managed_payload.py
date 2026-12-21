"""Staging private managed files and checking a detached backup section."""

from contextlib import contextmanager
from dataclasses import replace
import errno
import hashlib
import json
import os
from pathlib import Path
import stat
from unittest.mock import Mock

import pytest

from cvebeacon import backup_managed as managed
from cvebeacon import backup_managed_payload as payload
from cvebeacon import private_storage, web_assets, web_inventory_sync
from test_backup_managed import CLIENT, CURRENT, KEY, SNAPSHOT, WEB, config, delete, snapshot, write
from test_web_inventory import snapshot as web_snapshot

STAGING_PRIMITIVES = ("O_TMPFILE", "O_DIRECTORY", "O_NOFOLLOW", "pread", "fchmod")
requires_staging = pytest.mark.usefixtures("staging_filesystem")


@pytest.fixture
def destination(tmp_path):
    directory = tmp_path / "backup"
    private_storage.private_directory(directory, owner_only=True)
    write(directory / "0.db", b"existing database")
    write(directory / "config.toml", b"existing config")
    return directory


@pytest.fixture
def staging_filesystem(destination):
    """Probe the filesystem holding this backup, independently of stage()."""
    if not all(hasattr(os, name) for name in STAGING_PRIMITIVES):
        pytest.skip("unnamed file primitives unavailable")
    directory = os.open(destination, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        try:
            fd = os.open(".", os.O_TMPFILE | os.O_RDWR | os.O_EXCL, 0o600, dir_fd=directory)
        except NotImplementedError:
            pytest.skip("directory-relative open unavailable")
        except OSError as exc:
            if exc.errno not in (errno.EOPNOTSUPP, errno.ENOTSUP, errno.ENOSYS, errno.EISDIR):
                raise
            pytest.skip("filesystem does not support unnamed files")
        os.close(fd)
    finally:
        os.close(directory)


def detached(destination, entries):
    """Build the wire format independently of source selection and staging."""
    roots = dict.fromkeys(("inventories", "inventories/.archive", "web-assets", "web-inventory"), False)
    rows = []
    for index, (role, archive, basename, data) in enumerate(entries, 1):
        roots[role] = True
        if archive:
            roots["inventories"] = True
        path = write(destination / f"m{index:06d}.bin", data)
        rows.append(dict(role=role, archive=archive, basename=basename, name=path.name,
                         size=len(data), sha256=hashlib.sha256(data).hexdigest()))
    return {"roots": roots, "files": rows}


@pytest.fixture
def inventory_section(config, destination, monkeypatch):
    monkeypatch.delattr(os, "O_TMPFILE", raising=False)
    section = detached(destination, [("inventories", None, CURRENT, b"x"),
                                     ("inventories", None, "unassigned.json", b"x")])
    digest = hashlib.sha256(b"x").hexdigest()
    assert payload.verify(config, destination, section) == {
        "m000001.bin": (1, digest), "m000002.bin": (1, digest)}
    return section


@pytest.fixture
def nested_entries(monkeypatch):
    monkeypatch.delattr(os, "O_TMPFILE", raising=False)
    archive = f"{KEY}-20260101T120000000000Z"
    stamp = "2026-01-01T12:00:00+00:00"
    profile = f"{KEY}.client"
    deleted = dict(version=1, client=CLIENT, client_key=KEY, created_by="admin",
                   created_at=stamp, files=[profile, CURRENT])
    data = json.dumps([dict(asset_id="web-example", vendor="Example", product="Demo",
                            version="1", client=CLIENT)]).encode()
    manifest = dict(contract="cvebeacon.inventory.v1", collector="web-detect", collector_version="1",
                    source_id="example", generated_at=stamp, observed_at=stamp, status="success",
                    omissions=[], record_count=1, sha256=hashlib.sha256(data).hexdigest())
    return [
        ("inventories/.archive", archive, profile, b"old profile"),
        ("inventories/.archive", archive, CURRENT, b"invalid history"),
        ("inventories/.archive", archive, "manifest.json", json.dumps(deleted).encode()),
        ("web-inventory", None, SNAPSHOT, data),
        ("web-inventory", None, SNAPSHOT + ".manifest.json", json.dumps(manifest).encode()),
    ]


@requires_staging
def test_missing_and_empty(config, destination, tmp_path):
    before = snapshot(tmp_path)
    section = payload.stage(config, destination)
    assert section == {"roots": {"inventories": False, "inventories/.archive": False,
                                 "web-assets": False, "web-inventory": False}, "files": []}
    assert payload.verify(config, destination, section) == {}
    assert snapshot(tmp_path) == before
    private_storage.private_directory(config.inventory_directory, owner_only=True)
    private_storage.private_directory(config.inventory_directory / ".archive", owner_only=True)
    web_assets.directories(config)
    empty = payload.stage(config, destination)
    assert empty == {"roots": dict.fromkeys(section["roots"], True), "files": []}
    assert payload.verify(config, destination, empty) == {}


@requires_staging
def test_exact_bytes_and_read_only_verification(config, destination, tmp_path, monkeypatch):
    directory = config.inventory_directory
    for path in (directory / CURRENT, directory / f"{KEY}.client", directory / f"{KEY}.web-sync",
                 web_inventory_sync.state_path(config, CLIENT),
                 directory / f"{KEY}.20260101T120000000000Z.json"):
        write(path, b"invalid historical rows\x00\xff")
    delete(config)
    write(directory / CURRENT, bytes(range(256)) * 5000)
    write(directory / "unassigned.json", b"")
    write(directory / "operator.json")
    assets, output = web_assets.paths(config, CLIENT)
    write(assets, b'{"ca_bundle":"unavailable"}')
    write(web_inventory_sync.mode_path(assets))
    web_snapshot(output.parent, name=WEB)
    for suffix in (".removed", ".reported.json"):
        write(Path(str(output) + suffix))
    state = config.database_path.parent
    before, existing = snapshot(state), snapshot(destination)
    sources = managed.enumerate_sources(config)
    section = payload.stage(config, destination)
    assert snapshot(state) == before
    assert existing.items() <= snapshot(destination).items()
    expected = {}
    for index, (item, row) in enumerate(zip(sources.files, section["files"], strict=True), 1):
        blob = destination / f"m{index:06d}.bin"
        data = (state / item.relative_path).read_bytes()
        assert blob.read_bytes() == data
        if os.name == "posix":
            assert stat.S_IMODE(blob.stat().st_mode) == 0o600
        digest = hashlib.sha256(data).hexdigest()
        assert row == dict(role=item.role, archive=item.archive, basename=item.basename,
                           name=blob.name, size=len(data), sha256=digest)
        expected[blob.name] = len(data), digest
    before = snapshot(tmp_path)
    monkeypatch.setattr(managed, "enumerate_sources", lambda *_: pytest.fail("read live state"))
    monkeypatch.setattr(os, "write", lambda *_: pytest.fail("wrote during verification"))
    assert payload.verify(config, destination, json.loads(json.dumps(section))) == expected
    assert snapshot(tmp_path) == before


@pytest.mark.parametrize("damage", [
    "unknown", "root", "absent", "type", "parent", "field", "role", "archive", "alias",
    "traversal", "backslash", "duplicate", "order", "name", "bool", "negative", "hash", "digest",
    "oversized", "total", "count", "extra", "missing", "hardlink", "bytes",
])
def test_bad_section_or_blobs(config, destination, inventory_section, damage, monkeypatch):
    section = inventory_section
    roots, rows = section["roots"], section["files"]
    first, second = rows
    path = destination / first["name"]
    if damage == "unknown":
        section["extra"] = True
    elif damage == "root":
        del roots["web-assets"]
    elif damage == "absent":
        roots["inventories"] = False
    elif damage == "type":
        roots["inventories"] = 1
    elif damage == "parent":
        roots.update({"inventories": False, "inventories/.archive": True})
        rows.clear()
        for blob in destination.glob("*.bin"):
            blob.unlink()
    elif damage == "field":
        first["path"] = CURRENT
    elif damage == "duplicate":
        second["basename"] = CURRENT
    elif damage == "order":
        first["basename"], second["basename"] = second["basename"], CURRENT
    elif damage in ("oversized", "total", "count"):
        monkeypatch.setattr(managed, {"oversized": "MAX_BYTES", "total": "MAX_TOTAL_BYTES",
                                     "count": "MAX_ENTRIES"}[damage], int(damage != "oversized"))
    elif damage == "extra":
        write(destination / "m000003.bin")
    elif damage == "missing":
        path.unlink()
    elif damage == "hardlink":
        os.link(path, destination / "other")
    elif damage == "bytes":
        write(path, b"y")
    else:
        first.update({
            "role": dict(role="inventories/."), "archive": dict(archive=""),
            "alias": dict(basename=CURRENT.upper()), "traversal": dict(basename="../" + CURRENT),
            "backslash": dict(basename="a\\" + CURRENT), "name": dict(name="../m000001.bin"),
            "bool": dict(size=True), "negative": dict(size=-1),
            "hash": dict(sha256=first["sha256"].upper()), "digest": dict(sha256="0" * 64),
        }[damage])
    before = snapshot(destination)
    with pytest.raises(managed.ManagedSourceError):
        payload.verify(config, destination, section)
    assert snapshot(destination) == before


@pytest.mark.parametrize("damage", ["owner", "unlisted", "missing", "duplicate", "version",
                                    "id", "wrong-role", "stale", "orphan"])
def test_nested_membership_even_with_new_digest(config, destination, nested_entries, damage):
    section = detached(destination, nested_entries)
    rows = section["files"]
    assert payload.verify(config, destination, section) == {
        row["name"]: (row["size"], row["sha256"]) for row in rows}
    if damage == "id":
        for row in rows:
            if row["archive"]:
                row["archive"] = "../" + row["archive"]
    elif damage in ("orphan", "wrong-role"):
        row = next(item for item in rows if item["basename"] == SNAPSHOT)
        row["basename"] += ".removed" if damage == "orphan" else ".sync-mode"
    else:
        name = SNAPSHOT + ".manifest.json" if damage == "stale" else "manifest.json"
        row = next(item for item in rows if item["basename"] == name)
        path = destination / row["name"]
        data = json.loads(path.read_bytes())
        if damage == "owner":
            data["client"] = "Another"
        elif damage == "unlisted":
            data["files"].pop()
        elif damage == "missing":
            data["files"].append(f"{KEY}.web-sync")
        elif damage == "duplicate":
            data["files"].append(CURRENT)
        elif damage == "version":
            data["version"] = True
        else:
            data["sha256"] = "0" * 64
        raw = json.dumps(data).encode()
        write(path, raw)
        row.update(size=len(raw), sha256=hashlib.sha256(raw).hexdigest())
    with pytest.raises(managed.ManagedSourceError):
        payload.verify(config, destination, section)


@pytest.mark.parametrize("indexes", [(0, 1), (2,), (3,), (4,)])
def test_detached_incomplete_groups(config, destination, nested_entries, indexes):
    section = detached(destination, [nested_entries[index] for index in indexes])
    with pytest.raises(managed.ManagedSourceError):
        payload.verify(config, destination, section)


@pytest.mark.parametrize("present", [True, False])
def test_detached_empty_or_absent(config, destination, present):
    section = detached(destination, [])
    section["roots"] = dict.fromkeys(section["roots"], present)
    assert payload.verify(config, destination, section) == {}
    assert not config.database_path.parent.exists()


@requires_staging
def test_stale_pair_rolls_back(config, destination, monkeypatch):
    path = web_snapshot(web_assets.directories(config)[1], name=WEB)
    write(path, b"changed")
    before = snapshot(config.database_path.parent)
    nested = Mock(wraps=payload._nested)
    monkeypatch.setattr(payload, "_nested", nested)
    with pytest.raises(managed.ManagedSourceError):
        payload.stage(config, destination)
    nested.assert_called_once()
    assert nested.call_args.args[0]["basename"] == SNAPSHOT + ".manifest.json"
    assert snapshot(config.database_path.parent) == before
    assert not list(destination.glob("*.bin"))


@pytest.mark.parametrize("kind", ["source", "config", "secret", "database", "inside", "above",
                                  "preexisting", "absent"])
def test_overlap_or_unowned_destination(config, destination, tmp_path, kind):
    source = write(config.inventory_directory / CURRENT)
    target = destination / "m000001.bin"
    if kind == "source":
        config = replace(config, config_path=source)
    elif kind == "config":
        config = replace(config, config_path=target)
    elif kind == "secret":
        config = replace(config, sources=replace(config.sources, nvd_api_key_file=target))
    elif kind == "database":
        config = replace(config, watch=replace(config.watch, database=target))
    elif kind == "inside":
        destination = config.inventory_directory
    elif kind == "above":
        destination = config.database_path.parent
    elif kind == "preexisting":
        write(target, b"keep")
    else:
        destination /= "missing"
    before = snapshot(tmp_path)
    if kind != "source":
        with pytest.raises(managed.ManagedSourceError):
            payload.verify(config, destination, detached(destination, []))
    with pytest.raises(managed.ManagedSourceError):
        payload.stage(config, destination)
    assert snapshot(tmp_path) == before


@requires_staging
@pytest.mark.parametrize("kind", ["short-read", "short-write", "interrupt", "io", "new-source",
                                  "growth", "same-size", "replace-blob", "repurposed",
                                  "replace-root", "destination"])
def test_change_during_copy(config, destination, monkeypatch, kind):
    source = write(config.inventory_directory / CURRENT, b"first")
    write(config.inventory_directory / "unassigned.json", b"second")
    existing = snapshot(destination)
    original = os.read if kind == "short-read" else os.write
    calls = 0
    open_file = private_storage.private_file

    def before_open(path, **kwargs):
        if path.name == "unassigned.json":
            if kind == "replace-root":
                old = source.parent.rename(source.parent.with_name("old"))
                private_storage.private_directory(source.parent, owner_only=True)
                for member in old.iterdir():
                    member.rename(source.parent / member.name)
            if kind == "destination":
                destination.rename(destination.with_name("moved"))
                write(destination / "m000001.bin", b"foreign")
        return open_file(path, **kwargs)

    def change(fd, value):
        nonlocal calls
        calls += 1
        if kind == "short-read":
            return original(fd, value - 1)
        if kind == "short-write":
            return original(fd, value[:-1])
        if calls == 2:
            if kind == "interrupt":
                raise KeyboardInterrupt
            if kind == "io":
                raise OSError("private-value")
            if kind == "new-source":
                write(source.parent / f"{KEY}.client")
            if kind in ("same-size", "growth"):
                write(source, b"other" if kind == "same-size" else b"longer")
            if kind == "replace-blob":
                write(destination / "m000001.bin", b"first")
            if kind == "repurposed":
                (destination / "m000001.bin").write_bytes(b"foreign")
                raise OSError("private-value")
        return original(fd, value)

    monkeypatch.setattr(private_storage, "private_file", before_open)
    monkeypatch.setattr(os, original.__name__, change)
    with pytest.raises(KeyboardInterrupt if kind == "interrupt" else managed.ManagedSourceError) as exc:
        payload.stage(config, destination)
    assert "private-value" not in str(exc.value)
    if kind == "replace-root":
        assert source.parent.with_name("old").is_dir()
    elif kind != "destination":
        assert calls >= (1 if kind in ("short-read", "short-write") else 2)
    if kind in ("repurposed", "destination"):
        assert (destination / "m000001.bin").read_bytes() == b"foreign"
    elif kind == "replace-blob":
        assert (destination / "m000001.bin").read_bytes() == b"first"
        assert not (destination / "m000002.bin").exists()
    else:
        assert snapshot(destination) == existing


@requires_staging
@pytest.mark.parametrize("kind", ["source", "destination", "late-blob"])
def test_changes_during_final_selection(config, destination, monkeypatch, kind):
    source = write(config.inventory_directory / CURRENT)
    select = managed.enumerate_sources

    def change(config):
        blob = destination / "m000001.bin"
        if blob.exists():
            if kind == "source":
                old = source.parent.rename(source.parent.with_name("old"))
                private_storage.private_directory(source.parent, owner_only=True)
                (old / CURRENT).rename(source)
            elif kind == "destination":
                destination.rename(destination.with_name("moved"))
                write(blob, b"foreign")
            else:
                write(blob, b"foreign")
        return select(config)

    monkeypatch.setattr(managed, "enumerate_sources", change)
    with pytest.raises(managed.ManagedSourceError):
        payload.stage(config, destination)
    if kind == "source":
        assert source.parent.with_name("old").is_dir()
    else:
        assert (destination / "m000001.bin").read_bytes() == b"foreign"


def test_verify_rechecks_earlier_blobs(config, destination, inventory_section, monkeypatch):
    section = inventory_section
    original = private_storage.private_file
    first = destination / "m000001.bin"
    previous = first.lstat()

    def change(path, **kwargs):
        if path.name == "m000002.bin":
            write(first, b"x")
        return original(path, **kwargs)

    monkeypatch.setattr(private_storage, "private_file", change)
    with pytest.raises(managed.ManagedSourceError):
        payload.verify(config, destination, section)
    assert not os.path.samestat(previous, first.lstat())


@requires_staging
def test_managed_limits_with_existing_outer_files(config, destination, monkeypatch):
    monkeypatch.setattr(managed, "MAX_ENTRIES", 1)
    path = write(config.inventory_directory / f"{KEY}.client", b"x" * 16385)
    before = snapshot(destination)
    with pytest.raises(managed.ManagedSourceError):
        payload.stage(config, destination)
    assert snapshot(destination) == before
    write(path, b"x" * 16384)
    section = payload.stage(config, destination)
    assert len(payload.verify(config, destination, section)) == 1


@pytest.mark.skipif(os.name != "posix", reason="POSIX links and permissions")
@pytest.mark.parametrize("kind", ["public", "parent", "link", "blob", "redirect"])
def test_private_storage_required(config, destination, kind):
    write(config.inventory_directory / CURRENT)
    if kind == "public":
        destination.chmod(0o755)
    elif kind == "parent":
        destination.parent.chmod(0o777)
    elif kind == "link":
        original = destination.rename(destination.with_name("original"))
        destination.symlink_to(original)
    else:
        section = detached(destination, [("inventories", None, CURRENT, b"opaque")])
        blob = destination / "m000001.bin"
        if kind == "blob":
            blob.chmod(0o644)
        else:
            blob.unlink()
            blob.symlink_to(config.inventory_directory / CURRENT)
        with pytest.raises(managed.ManagedSourceError):
            payload.verify(config, destination, section)
        return
    with pytest.raises(managed.ManagedSourceError):
        payload.verify(config, destination, detached(destination, []))
    with pytest.raises(managed.ManagedSourceError):
        payload.stage(config, destination)


@pytest.mark.skipif(os.name != "posix", reason="POSIX double slash")
@pytest.mark.parametrize("kind", ["managed", "reserved", "configured", "state"])
def test_ambiguous_anchor_before_access(config, destination, tmp_path, kind):
    source = write(config.inventory_directory / CURRENT)
    if kind == "managed":
        destination = source.parent / "holding"
        private_storage.private_directory(destination, owner_only=True)
    if kind in ("reserved", "configured"):
        database = destination / "m000001.bin"
        if kind == "configured":
            database = Path("/" + str(database))
        config = replace(config, watch=replace(config.watch, database=database))
    if kind == "state":
        config = replace(config, database_path=Path("/" + str(config.database_path)))
    if kind in ("managed", "reserved"):
        destination = Path("/" + str(destination))
    before = snapshot(tmp_path)
    section = {"roots": dict.fromkeys(("inventories", "inventories/.archive",
                                       "web-assets", "web-inventory"), False), "files": []}
    with pytest.raises(managed.ManagedSourceError):
        payload.verify(config, destination, section)
    with pytest.raises(managed.ManagedSourceError):
        payload.stage(config, destination)
    assert snapshot(tmp_path) == before


@requires_staging
@pytest.mark.skipif(os.name != "posix", reason="POSIX directory descriptors")
def test_replaced_parent_cannot_redirect_exclusive_create(config, destination, monkeypatch):
    source = write(config.inventory_directory / CURRENT)
    before = snapshot(source.parent)
    original = os.open
    moved = destination.with_name("moved")

    def redirect(path, flags, *args, **kwargs):
        if flags & os.O_CREAT and Path(path).name == "m000001.bin":
            destination.rename(moved)
            destination.symlink_to(source.parent)
        return original(path, flags, *args, **kwargs)

    monkeypatch.setattr(os, "open", redirect)
    with pytest.raises(managed.ManagedSourceError):
        payload.stage(config, destination)
    assert moved.is_dir()
    assert snapshot(source.parent) == before


@requires_staging
@pytest.mark.parametrize("replacement", [b"new", b"longer"])
def test_content_changed_at_sync_is_preserved(config, destination, monkeypatch, replacement):
    write(config.inventory_directory / CURRENT, b"abc")
    blob = destination / "m000001.bin"
    original = os.fsync

    def repurpose(fd):
        original(fd)
        if blob.exists() and os.path.samestat(blob.lstat(), os.fstat(fd)):
            blob.write_bytes(replacement)

    monkeypatch.setattr(os, "fsync", repurpose)
    with pytest.raises(managed.ManagedSourceError):
        payload.stage(config, destination)
    assert blob.read_bytes() == replacement


@requires_staging
def test_no_unlink_of_unprotected_name_on_failure(config, destination, monkeypatch):
    write(config.inventory_directory / CURRENT)
    blob = destination / "m000001.bin"
    other = write(destination / "other", b"foreign")
    original = os.unlink

    def fail(fd):
        if blob.exists():
            raise OSError("sync failed")

    def swap(path, **kwargs):
        if Path(path).name == blob.name:
            other.replace(blob)
        return original(path, **kwargs)

    sync = Mock(side_effect=fail)
    monkeypatch.setattr(os, "fsync", sync)
    monkeypatch.setattr(os, "unlink", swap)
    with pytest.raises(managed.ManagedSourceError):
        payload.stage(config, destination)
    sync.assert_called_once()
    assert other.read_bytes() == b"foreign"
    assert blob.read_bytes() == b"opaque"


@requires_staging
@pytest.mark.skipif(os.name != "posix", reason="POSIX file creation")
def test_initial_permission_failure_leaves_no_name(config, destination, monkeypatch):
    write(config.inventory_directory / CURRENT)
    before = snapshot(destination)

    fail = Mock(side_effect=OSError("cannot set private mode"))

    with monkeypatch.context() as patch:
        patch.setattr(os, "fchmod", fail)
        with pytest.raises(managed.ManagedSourceError):
            payload.stage(config, destination)
    fail.assert_called_once()
    assert snapshot(destination) == before
    assert payload.stage(config, destination)["files"]


@pytest.mark.skipif(os.name != "posix", reason="POSIX links and permissions")
@pytest.mark.parametrize("kind,occurrence", [
    ("source", 2), ("archive", 2), ("stage", 4), ("verify", 2),
    ("source", 3), ("archive", 3), ("stage", 5),
])
@pytest.mark.parametrize("link", [False, True])
def test_trust_after_last_scan(config, destination, monkeypatch, kind, occurrence, link, request):
    if kind != "verify":
        request.getfixturevalue("staging_filesystem")
    source = write(config.inventory_directory / CURRENT)
    target = destination
    if kind == "archive":
        target = delete(config)
    if kind == "source":
        target = source.parent
    if kind == "verify":
        section = detached(destination, [("inventories", None, CURRENT, b"opaque")])
    scan = os.scandir
    count = 0

    @contextmanager
    def change(directory):
        nonlocal count
        if directory == target:
            count += 1
        inject = directory == target and count == occurrence
        if inject and link:
            moved = target.rename(target.with_name("moved"))
            target.symlink_to(moved)
        with scan(directory) as entries:
            if inject and not link:
                target.chmod(0o755)
            yield entries

    monkeypatch.setattr(os, "scandir", change)
    with pytest.raises(managed.ManagedSourceError):
        if kind == "verify":
            payload.verify(config, destination, section)
        else:
            payload.stage(config, destination)
    assert count >= occurrence


def test_unsupported_staging_still_allows_detached_verification(config, destination, monkeypatch):
    write(config.inventory_directory / CURRENT)
    before = snapshot(destination)
    monkeypatch.delattr(os, "O_TMPFILE", raising=False)
    with pytest.raises(managed.ManagedSourceError):
        payload.stage(config, destination)
    assert snapshot(destination) == before
    path = write(destination / "m000001.bin", b"abc")
    digest = hashlib.sha256(b"abc").hexdigest()
    section = {"roots": {"inventories": True, "inventories/.archive": False,
                         "web-assets": False, "web-inventory": False},
               "files": [dict(role="inventories", archive=None, basename=CURRENT, name=path.name,
                              size=3, sha256=digest)]}
    assert payload.verify(config, destination, section) == {path.name: (3, digest)}
    write(path, b"xyz")
    with pytest.raises(managed.ManagedSourceError):
        payload.verify(config, destination, section)


def test_filesystem_refusal_has_no_named_fallback(config, destination, monkeypatch):
    write(config.inventory_directory / CURRENT)
    before = snapshot(destination)
    original = os.open
    refused = False

    def unsupported(path, flags, *args, **kwargs):
        nonlocal refused
        if path == "." and kwargs.get("dir_fd") is not None:
            assert flags & os.O_TMPFILE == os.O_TMPFILE
            refused = True
            raise OSError(errno.EOPNOTSUPP, "unnamed file unavailable")
        return original(path, flags, *args, **kwargs)

    monkeypatch.setattr(os, "open", unsupported)
    with pytest.raises(managed.ManagedSourceError):
        payload.stage(config, destination)
    assert refused == all(hasattr(os, name) for name in STAGING_PRIMITIVES)
    assert snapshot(destination) == before


@requires_staging
def test_interrupted_publication_requires_fresh_destination(config, destination, monkeypatch):
    write(config.inventory_directory / CURRENT, b"first")
    write(config.inventory_directory / "unassigned.json", b"second")
    existing = snapshot(destination)
    blob = destination / "m000002.bin"
    original = os.write

    def short(fd, data):
        if blob.exists() and os.path.samestat(blob.lstat(), os.fstat(fd)):
            return original(fd, data[:1])
        return original(fd, data)

    with monkeypatch.context() as patch:
        patch.setattr(os, "write", short)
        with pytest.raises(managed.ManagedSourceError):
            payload.stage(config, destination)
    assert blob.read_bytes() == b"s"
    assert stat.S_IMODE(blob.stat().st_mode) == 0o600
    assert existing.items() <= snapshot(destination).items()
    partial = snapshot(destination)
    with pytest.raises(managed.ManagedSourceError):
        payload.stage(config, destination)
    assert snapshot(destination) == partial
