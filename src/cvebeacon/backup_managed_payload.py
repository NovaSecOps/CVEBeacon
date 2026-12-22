"""Flat managed payloads for a caller holding the operation lock.

The caller owns a fresh private backup folder and removes it on failure.
Verification checks backup integrity and membership, not fitness for activation.
"""

from __future__ import annotations

import hashlib
import os
from pathlib import Path

from . import backup
from . import backup_managed as managed
from . import client_archive, managed_inventory, private_storage, web_inventory
from .config import AppConfig
from .errors import CVEBeaconError

_ROOTS = (managed.INVENTORIES, managed.ARCHIVES, managed.ASSETS, managed.WEB)
_FIELDS = {"role", "archive", "basename", "name", "size", "sha256"}
_INCLUDED = ("status", "roots", "files", "excluded")
_FAILED = ("status", "reason")
_CHUNK = 128 * 1024


class _Changed(Exception):
    pass


def _require(condition):
    if not condition:
        raise managed.ManagedSourceError("the managed files could not be checked")


def _signature(info):
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns


def _private_chain(directory):
    """Check that the backup folder is private and every parent is a real folder."""
    chain = managed._directory_chain(directory)
    _require(chain and chain[-1][1])
    info = directory.lstat()
    managed._check_private(directory, info, directory=True)
    _require(chain[-1] == (info.st_dev, info.st_ino))
    return chain


def _destination(config, directory):
    """Reject a staging folder that overlaps configured, backup or state paths."""
    target = Path(str(directory).casefold())
    state = config.database_path.absolute().parent
    reserved = managed._configured_paths(config)
    reserved.add(str(backup.jobs_database(config).absolute()).casefold())
    reserved.update(str(state / role).casefold() for role in _ROOTS)
    for path in map(Path, reserved):
        _require(not (target.is_relative_to(path) or path.is_relative_to(target)))
    return _private_chain(directory)


def _opened_source(source):
    try:
        return private_storage.private_file(source, readonly=True)
    except FileNotFoundError:
        raise _Changed from None
    except OSError:
        raise managed.ManagedSourceError(managed.READ_ERROR) from None
    except CVEBeaconError:
        raise _Changed from None


def _source_signature(fd, source, expected):
    try:
        if _signature(private_storage.validate_file(fd, source)) != expected:
            raise _Changed
    except FileNotFoundError:
        raise _Changed from None
    except OSError:
        raise managed.ManagedSourceError(managed.READ_ERROR) from None
    except CVEBeaconError:
        raise _Changed from None


def _copy_file(source, target, expected):
    """Copy one checked source into an exclusive private blob."""
    fd = _opened_source(source)
    try:
        _source_signature(fd, source, expected)
        output = private_storage.private_file(target, create=True, exclusive=True)
        with os.fdopen(output, "wb") as stream:
            digest, remaining = hashlib.sha256(), expected[2]
            while remaining:
                count = min(remaining, _CHUNK)
                try:
                    chunk = os.read(fd, count)
                except OSError:
                    raise managed.ManagedSourceError(managed.READ_ERROR) from None
                if len(chunk) != count:
                    raise _Changed
                digest.update(chunk)
                stream.write(chunk)
                remaining -= count
            stream.flush()
            os.fsync(stream.fileno())
            if private_storage.validate_file(stream.fileno(), target).st_size != expected[2]:
                raise managed.ManagedSourceError(
                    "the managed files could not be written to the backup; check free space")
        try:
            if os.read(fd, 1):
                raise _Changed
        except OSError:
            raise managed.ManagedSourceError(managed.READ_ERROR) from None
        _source_signature(fd, source, expected)
        return digest.hexdigest()
    finally:
        os.close(fd)


def _copy_once(config, directory, sources, created):
    """Copy every selected source and check completed archive manifests."""
    state = config.database_path.absolute().parent
    rows = []
    for index, item in enumerate(sources.files, 1):
        target = directory / f"m{index:06d}.bin"
        created.append(target)
        expected = item.device, item.inode, item.size, item.mtime_ns, item.ctime_ns
        digest = _copy_file(state / item.relative_path, target, expected)
        rows.append(dict(role=item.role, archive=item.archive, basename=item.basename,
                         name=target.name, size=item.size, sha256=digest))
    section = {
        "status": "included",
        "excluded": sources.excluded,
        "files": rows,
        "roots": {role: role in sources.present_roots for role in _ROOTS},
    }
    _, archives = _section(section)
    for row in rows:
        if not _manifest(row):
            continue
        path = directory / row["name"]
        info = path.lstat()
        _require(info.st_size == row["size"])
        digest, raw = _read(path, _signature(info), capture=True)
        _require(digest == row["sha256"])
        _nested(row, raw, archives)
    if archives:
        raise managed.ManagedSourceError(
            f"a client archive is unfinished or invalid; {managed.ARCHIVE_HINT}")
    return section


def stage(config: AppConfig, destination: Path) -> dict:
    """Copy selected files into a fresh private folder, retrying one change."""
    try:
        directory = managed._absolute(destination)
        _require(not _blobs(directory, _destination(config, directory)))
    except managed.ManagedSourceError:
        raise
    except (OSError, CVEBeaconError, ValueError):
        raise managed.ManagedSourceError("the managed files could not be copied") from None
    failure = managed.ManagedSourceError("the managed files changed during backup")
    for _attempt in range(2):
        sources = managed.enumerate_sources(config)
        created, keep = [], False
        cleanup_failed = False
        try:
            try:
                section = _copy_once(config, directory, sources, created)
            except _Changed:
                pass
            else:
                try:
                    after = managed.enumerate_sources(config)
                except managed.ManagedSourceError:
                    after = None
                if after == sources:
                    keep = True
                    return section
                failure = managed.ManagedSourceError("the managed files changed during backup")
        except managed.ManagedSourceError:
            raise
        except OSError:
            raise managed.ManagedSourceError(
                "the managed files could not be copied; check free space and permissions for the backup folder") from None
        except (CVEBeaconError, ValueError):
            raise managed.ManagedSourceError("the managed files could not be copied") from None
        finally:
            if not keep:
                for path in reversed(created):
                    try:
                        path.unlink(missing_ok=True)
                    except OSError:
                        cleanup_failed = True
        if cleanup_failed:
            raise managed.ManagedSourceError(
                "the managed files could not be copied; a file left in the backup folder could not be removed")
    raise failure


def check_staged(config: AppConfig, destination: Path, section: dict) -> None:
    """Check staged blobs exactly match the included section and are private."""
    rows = section.get("files") if isinstance(section, dict) else None
    archive_hint = ""
    if isinstance(rows, list) and any(
            isinstance(row, dict) and row.get("role") == managed.ARCHIVES for row in rows):
        archive_hint = f"; {managed.ARCHIVE_HINT}"
    problem = (
        "the managed files in the backup do not match their list; create the backup again"
        + archive_hint
    )
    try:
        directory = managed._absolute(destination)
        chain = _private_chain(directory)
        expected, _ = _section(section)
        blobs = _blobs(directory, chain)
        _require(blobs.keys() == expected.keys())
        _require(len({value[:2] for value in blobs.values()}) == len(blobs))
        for name, (size, _digest) in expected.items():
            _require(blobs[name][2] == size)
    except managed.ManagedSourceError:
        raise managed.ManagedSourceError(problem) from None
    except (OSError, CVEBeaconError, ValueError):
        raise managed.ManagedSourceError(problem) from None


def _fields(value, keys):
    _require(type(value) is dict and set(value) == set(keys))


def _section(section):
    """Validate an included managed section and return expected blobs and archives."""
    _fields(section, _INCLUDED)
    _require(section["status"] == "included")
    _require(type(section["excluded"]) is int
             and 0 <= section["excluded"] <= managed.MAX_ENTRIES)
    roots, rows = section["roots"], section["files"]
    _fields(roots, _ROOTS)
    _require(all(type(value) is bool for value in roots.values()))
    _require(not roots[managed.ARCHIVES] or roots[managed.INVENTORIES])
    _require(type(rows) is list and len(rows) <= managed.MAX_ENTRIES)
    expected, archives, previous, total = {}, {}, "", 0
    for index, row in enumerate(rows, 1):
        _fields(row, _FIELDS)
        role, archive, name = row["role"], row["archive"], row["basename"]
        _require(type(role) is str and role in _ROOTS and roots[role])
        _require(type(name) is str and 0 < len(name) <= 255 and name.isascii()
                 and not any(char in name for char in "/\\:"))
        if role == managed.ARCHIVES:
            _require(type(archive) is str and len(archive) <= 128)
            match = client_archive.ARCHIVE_NAME.fullmatch(archive)
            _require(match)
            members = archives.setdefault(archive, set())
            if name == client_archive.MANIFEST_NAME:
                limit = client_archive.MAX_MANIFEST_BYTES
            else:
                _require(client_archive._client_file_name(name, match["key"]))
                members.add(name)
                _require(len(members) <= client_archive.MAX_FILES)
                limit = managed._limit(managed.INVENTORIES, name)
        else:
            _require(archive is None)
            limit = managed._limit(role, name)
        key = f"{role}/{archive}/{name}" if archive else f"{role}/{name}"
        _require(key > previous)
        previous = key
        size, digest, blob = row["size"], row["sha256"], f"m{index:06d}.bin"
        _require(row["name"] == blob and type(size) is int and limit is not None
                 and 0 <= size <= limit)
        _require(type(digest) is str and backup.HASH.fullmatch(digest))
        total += size
        _require(total <= managed.MAX_TOTAL_BYTES)
        expected[blob] = size, digest
    _require(len(rows) + len(archives) + int(roots[managed.ARCHIVES]) <= managed.MAX_ENTRIES)
    return expected, archives


def validate_section(section) -> dict[str, tuple[int, str]]:
    """Validate a manifest managed section and return its expected blob rows."""
    if type(section) is dict and section.get("status") == "failed":
        _fields(section, _FAILED)
        reason = section["reason"]
        _require(type(reason) is str and 0 < len(reason) <= 256 and reason.isprintable())
        return {}
    return _section(section)[0]


_ARCHIVE_FIELDS = ("version", "client_key", "client", "created_at", "created_by", "files")


def _archive(data, archive, members):
    _require(isinstance(data, dict) and all(name in data for name in _ARCHIVE_FIELDS))
    key = client_archive.ARCHIVE_NAME.fullmatch(archive)["key"]
    _require(type(data["version"]) is int and data["version"] == client_archive.MANIFEST_VERSION)
    _require(data["client_key"] == key and isinstance(data["client"], str)
             and 0 < len(data["client"]) <= 120
             and client_archive.client_key(data["client"]) == key)
    _require(isinstance(data["created_at"], str) and data["created_at"]
             and isinstance(data["created_by"], str) and 0 < len(data["created_by"]) <= 120)
    files = data["files"]
    _require(isinstance(files, list) and 0 < len(files) == len(members)
             and all(isinstance(name, str) for name in files) and set(files) == members)


def _manifest(row):
    return (row["role"] == managed.ARCHIVES
            and row["basename"] == client_archive.MANIFEST_NAME)


def _nested(row, raw, archives):
    """Check one client archive manifest against its listed member rows."""
    try:
        _require(row["role"] == managed.ARCHIVES and row["archive"] in archives)
        manifest = web_inventory.decode_json(raw)
        _archive(manifest, row["archive"], archives.pop(row["archive"]))
    except managed.ManagedSourceError as exc:
        text = str(exc)
        if managed.ARCHIVE_HINT in text:
            raise
        raise managed.ManagedSourceError(f"{text}; {managed.ARCHIVE_HINT}") from None
    except (CVEBeaconError, ValueError, TypeError):
        raise managed.ManagedSourceError(
            f"a client archive could not be checked; {managed.ARCHIVE_HINT}") from None


def _blobs(directory, chain):
    """Read the private blob signatures in the verified backup folder."""
    _require(_private_chain(directory) == chain)
    result = {}
    with os.scandir(directory) as entries:
        for count, entry in enumerate(entries, 1):
            # Allow the outer databases, config, secrets directory and manifest.
            _require(count <= managed.MAX_ENTRIES + backup.MAX_DATABASES + 3)
            folded = entry.name.casefold().rstrip(" .")
            if not (folded.startswith("m") and folded.endswith(".bin")):
                continue
            _require(len(result) < managed.MAX_ENTRIES)
            path = directory / entry.name
            info = path.lstat()
            managed._check_private(path, info, directory=False)
            _require(info.st_ino)
            result[entry.name] = _signature(info)
    _require(_private_chain(directory) == chain)
    return result


def _read(path, expected, *, capture=False):
    """Hash one verified blob, optionally returning its bounded bytes."""
    info = path.lstat()
    managed._check_private(path, info, directory=False)
    _require(_signature(info) == expected)
    fd = private_storage.private_file(path, readonly=True)
    try:
        _require(_signature(private_storage.validate_file(fd, path)) == expected)
        digest, data, remaining = hashlib.sha256(), bytearray(), expected[2]
        while remaining:
            count = min(remaining, _CHUNK)
            chunk = os.read(fd, count)
            _require(len(chunk) == count)
            digest.update(chunk)
            if capture:
                data.extend(chunk)
            remaining -= count
        _require(not os.read(fd, 1))
        _require(_signature(private_storage.validate_file(fd, path)) == expected)
        return digest.hexdigest(), data
    finally:
        os.close(fd)


def _verify(directory, chain, section):
    """Check the included section's exact blobs and archive manifests."""
    expected, archives = _section(section)
    blobs = _blobs(directory, chain)
    _require(blobs.keys() == expected.keys())
    _require(len({value[:2] for value in blobs.values()}) == len(blobs))
    for index, row in enumerate(section["files"], 1):
        blob = f"m{index:06d}.bin"
        path, signature = directory / blob, blobs[blob]
        _require(signature[2] == row["size"])
        _require(_private_chain(directory) == chain)
        digest, raw = _read(path, signature, capture=_manifest(row))
        _require(digest == row["sha256"])
        if _manifest(row):
            _nested(row, raw, archives)
    _require(not archives)
    _require(_blobs(directory, chain) == blobs)
    return expected


def verify(config: AppConfig, destination: Path, section: dict) -> dict[str, tuple[int, str]]:
    """Read only the backup and return its expected outer file-list entries."""
    try:
        if type(section) is dict and section.get("status") == "failed":
            validate_section(section)
            return {}
        directory = managed._absolute(destination)
        chain = _private_chain(directory)
        return _verify(directory, chain, section)
    except (OSError, CVEBeaconError, ValueError):
        raise managed.ManagedSourceError(
            "the managed backup data could not be verified; for a client archive "
            "problem run cvebeacon inventory archives") from None
