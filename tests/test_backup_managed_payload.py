"""Staging flat managed files and checking a detached backup section."""

from dataclasses import replace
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
from test_backup_managed import CLIENT, CURRENT, KEY, SNAPSHOT, WEB, config, delete, make_public, snapshot, write
from test_web_inventory import snapshot as web_snapshot

ROOTS = ("inventories", "inventories/.archive", "web-assets", "web-inventory")


@pytest.fixture
def destination(tmp_path):
    directory = tmp_path / "backup"
    private_storage.private_directory(directory, owner_only=True)
    write(directory / "0.db", b"existing database")
    write(directory / "config.toml", b"existing config")
    return directory


def detached(destination, entries, *, excluded=0):
    """Build the manifest section independently of source selection and staging."""
    roots = dict.fromkeys(ROOTS, False)
    rows = []
    for index, (role, archive, basename, data) in enumerate(entries, 1):
        roots[role] = True
        if archive:
            roots["inventories"] = True
        path = write(destination / f"m{index:06d}.bin", data)
        rows.append(dict(role=role, archive=archive, basename=basename, name=path.name,
                         size=len(data), sha256=hashlib.sha256(data).hexdigest()))
    return {"status": "included", "roots": roots, "files": rows, "excluded": excluded}


@pytest.fixture
def inventory_section(config, destination):
    return detached(destination, [("inventories", None, CURRENT, b"x"),
                                  ("inventories", None, "unassigned.json", b"x")])


@pytest.fixture
def nested_entries():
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


def test_missing_and_empty(config, destination, tmp_path):
    before = snapshot(destination)
    section = payload.stage(config, destination)
    assert section == {"status": "included", "roots": dict.fromkeys(ROOTS, False),
                       "files": [], "excluded": 0}
    assert payload.verify(config, destination, section) == {}
    assert snapshot(destination) == before
    private_storage.private_directory(config.inventory_directory, owner_only=True)
    private_storage.private_directory(config.inventory_directory / ".archive", owner_only=True)
    web_assets.directories(config)
    empty = payload.stage(config, destination)
    assert empty == {"status": "included", "roots": dict.fromkeys(ROOTS, True),
                     "files": [], "excluded": 0}
    assert payload.verify(config, destination, empty) == {}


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
    assert section["excluded"] == 1
    before = snapshot(tmp_path)
    monkeypatch.setattr(managed, "enumerate_sources", lambda *_: pytest.fail("read live state"))
    monkeypatch.setattr(os, "write", lambda *_: pytest.fail("wrote during verification"))
    assert payload.verify(config, destination, json.loads(json.dumps(section))) == expected
    assert snapshot(tmp_path) == before


@pytest.mark.parametrize("damage", [
    "unknown", "status", "excluded", "root", "absent", "type", "parent", "field", "role", "archive",
    "alias", "traversal", "backslash", "duplicate", "order", "name", "bool", "negative", "hash",
    "digest", "oversized", "total", "count", "extra", "missing", "hardlink", "bytes",
])
def test_bad_section_or_blobs(config, destination, inventory_section, damage, monkeypatch):
    section = inventory_section
    roots, rows = section["roots"], section["files"]
    first, second = rows
    path = destination / first["name"]
    if damage == "unknown":
        section["extra"] = True
    elif damage == "status":
        section["status"] = "failed"
    elif damage == "excluded":
        section["excluded"] = -1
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


@pytest.mark.parametrize("damage", ["owner", "unlisted", "missing", "duplicate", "version", "id"])
def test_nested_membership_even_with_new_digest(config, destination, nested_entries, damage):
    section = detached(destination, nested_entries)
    rows = section["files"]
    assert payload.verify(config, destination, section) == {
        row["name"]: (row["size"], row["sha256"]) for row in rows}
    if damage == "id":
        for row in rows:
            if row["archive"]:
                row["archive"] = "../" + row["archive"]
    else:
        row = next(item for item in rows if item["basename"] == "manifest.json")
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
        else:
            data["version"] = True
        raw = json.dumps(data).encode()
        write(path, raw)
        row.update(size=len(raw), sha256=hashlib.sha256(raw).hexdigest())
    with pytest.raises(managed.ManagedSourceError):
        payload.verify(config, destination, section)


@pytest.mark.parametrize("indexes", [(0, 1), (2,)])
def test_detached_incomplete_archives(config, destination, nested_entries, indexes):
    section = detached(destination, [nested_entries[index] for index in indexes])
    with pytest.raises(managed.ManagedSourceError):
        payload.verify(config, destination, section)


@pytest.mark.parametrize("indexes", [(3,), (4,), (3, 4)])
def test_detached_web_files_are_verified_as_ordinary_files(
        config, destination, nested_entries, indexes):
    section = detached(destination, [nested_entries[index] for index in indexes])
    rows = section["files"]
    assert payload.verify(config, destination, section) == {
        row["name"]: (row["size"], row["sha256"]) for row in rows}


@pytest.mark.parametrize("present", [True, False])
def test_detached_empty_or_absent(config, destination, present):
    section = detached(destination, [])
    section["roots"] = dict.fromkeys(section["roots"], present)
    assert payload.verify(config, destination, section) == {}
    assert not config.database_path.parent.exists()


def test_mismatched_web_manifest_is_copied_and_verified(config, destination):
    _, output = web_assets.paths(config, CLIENT)
    snapshot_bytes = b"snapshot bytes"
    write(output, snapshot_bytes)
    stamp = "2026-01-01T12:00:00+00:00"
    manifest = dict(contract="cvebeacon.inventory.v1", collector="web-detect",
                    collector_version="1", source_id="example", generated_at=stamp,
                    observed_at=stamp, status="success", omissions=[], record_count=1,
                    sha256="0" * 64)
    manifest_bytes = json.dumps(manifest).encode()
    manifest_path = Path(str(output) + ".manifest.json")
    write(manifest_path, manifest_bytes)
    before = snapshot(config.database_path.parent)
    section = payload.stage(config, destination)
    rows = {row["basename"]: row for row in section["files"]}
    for name, data in ((SNAPSHOT, snapshot_bytes),
                       (SNAPSHOT + ".manifest.json", manifest_bytes)):
        assert rows[name]["sha256"] == hashlib.sha256(data).hexdigest()
        assert (destination / rows[name]["name"]).read_bytes() == data
    expected = payload.verify(config, destination, section)
    assert expected == {row["name"]: (row["size"], row["sha256"])
                        for row in section["files"]}
    assert snapshot(config.database_path.parent) == before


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
    with pytest.raises(managed.ManagedSourceError):
        payload.stage(config, destination)
    assert snapshot(tmp_path) == before


@pytest.mark.parametrize("kind", ["source", "config", "secret", "database", "inside", "above"])
def test_verify_does_not_depend_on_current_configuration(config, destination, tmp_path, kind):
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
    else:
        destination = config.database_path.parent
    section = {"status": "included", "excluded": 0,
               "roots": dict.fromkeys(ROOTS, False), "files": []}
    before = snapshot(tmp_path)
    assert payload.verify(config, destination, section) == {}
    assert snapshot(tmp_path) == before


def change_open_source(path, data):
    if os.name == "nt":
        # Windows can refuse replacement until the reading handle closes.
        path.write_bytes(data)
    else:
        write(path, data)


def test_changed_source_retries_once_then_fails_cleanly(config, destination, monkeypatch):
    source = write(config.inventory_directory / CURRENT, b"first")
    write(config.inventory_directory / "unassigned.json", b"second")
    existing = snapshot(destination)
    original = os.read
    seen = 0

    def change(fd, count):
        nonlocal seen
        data = original(fd, count)
        if data and count > 1 and seen < 2:  # Exclude the one-byte EOF probe.
            seen += 1
            change_open_source(source, b"changed" + b"x" * seen)
        return data

    monkeypatch.setattr(os, "read", change)
    with pytest.raises(managed.ManagedSourceError, match="changed during backup"):
        payload.stage(config, destination)
    assert seen == 2
    assert snapshot(destination) == existing


def test_changed_source_once_succeeds_on_retry(config, destination, monkeypatch):
    source = write(config.inventory_directory / CURRENT, b"first")
    existing = snapshot(destination)
    original = os.read
    seen = 0

    def change(fd, count):
        nonlocal seen
        data = original(fd, count)
        if data and seen == 0:
            seen += 1
            change_open_source(source, b"changed once")
        return data

    monkeypatch.setattr(os, "read", change)
    section = payload.stage(config, destination)
    assert seen == 1
    assert section["files"][0]["size"] == len(b"changed once")
    assert (destination / "m000001.bin").read_bytes() == b"changed once"
    assert existing.items() <= snapshot(destination).items()


def test_copy_interrupt_and_cleanup(config, destination, monkeypatch):
    write(config.inventory_directory / CURRENT, b"first")
    write(config.inventory_directory / "unassigned.json", b"second")
    existing = snapshot(destination)
    original = os.read

    def interrupt(fd, count):
        raise KeyboardInterrupt

    monkeypatch.setattr(os, "read", interrupt)
    with pytest.raises(KeyboardInterrupt):
        payload.stage(config, destination)
    assert snapshot(destination) == existing

    monkeypatch.setattr(os, "read", original)
    def fail_sync(fd):
        raise OSError("private-value")

    monkeypatch.setattr(os, "fsync", fail_sync)
    with pytest.raises(managed.ManagedSourceError) as error:
        payload.stage(config, destination)
    assert "private-value" not in str(error.value)
    assert snapshot(destination) == existing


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


@pytest.mark.parametrize("kind", ["public", "link", "blob", "redirect"])
def test_private_storage_required(config, destination, kind):
    write(config.inventory_directory / CURRENT)
    if kind == "public":
        make_public(destination)
    elif kind == "link":
        original = destination.rename(destination.with_name("original"))
        destination.symlink_to(original, target_is_directory=True)
    else:
        section = detached(destination, [("inventories", None, CURRENT, b"opaque")])
        blob = destination / "m000001.bin"
        if kind == "blob":
            make_public(blob)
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


@pytest.mark.skipif(os.name != "posix", reason="POSIX permissions")
def test_shared_backup_parent_is_allowed(config, destination):
    write(config.inventory_directory / CURRENT)
    destination.parent.chmod(0o777)
    try:
        section = payload.stage(config, destination)
        assert len(section["files"]) == 1
        assert len(payload.verify(config, destination, section)) == 1
    finally:
        destination.parent.chmod(0o700)


def test_failed_section_verification_only_checks_shape(config, destination, tmp_path):
    section = {"status": "failed", "reason": "the managed files could not be copied"}
    assert payload.verify(config, tmp_path / "missing", section) == {}
    write(destination / "m000001.bin", b"leftover")
    altered = replace(config, config_path=destination / "m000001.bin")
    assert payload.verify(altered, destination, section) == {}
    for bad in (
        {"status": "failed"},
        {"status": "failed", "reason": ""},
        {"status": "failed", "reason": "x", "files": []},
        {"status": "failed", "reason": "line\nbreak"},
    ):
        with pytest.raises(managed.ManagedSourceError):
            payload.verify(config, tmp_path / "missing", bad)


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
    section = {"status": "included", "excluded": 0,
               "roots": dict.fromkeys(ROOTS, False), "files": []}
    if kind in ("managed", "reserved"):
        with pytest.raises(managed.ManagedSourceError):
            payload.verify(config, destination, section)
    else:
        assert payload.verify(config, destination, section) == {}
    with pytest.raises(managed.ManagedSourceError):
        payload.stage(config, destination)
    assert snapshot(tmp_path) == before


@pytest.mark.parametrize("mtime", [None, 1700000000123456700])
def test_path_and_open_file_have_the_same_signature(tmp_path, mtime):
    path = tmp_path / "private" / "file.json"
    write(path, b"one")
    path.write_bytes(b"two more")
    if mtime is not None:
        os.utime(path, ns=(mtime, mtime))
    with path.open("rb") as stream:
        by_path, by_file = path.lstat(), os.fstat(stream.fileno())
    assert by_path.st_mtime_ns == by_file.st_mtime_ns == payload._signature(by_path)[3]
    assert payload._signature(by_path) == payload._signature(by_file)


def test_signature_uses_creation_time_only_on_windows():
    from types import SimpleNamespace

    both = SimpleNamespace(st_birthtime_ns=1, st_ctime_ns=2)
    assert managed.changed_ns(both) == (1 if os.name == "nt" else 2)
    assert managed.changed_ns(SimpleNamespace(st_ctime_ns=2)) == 2
