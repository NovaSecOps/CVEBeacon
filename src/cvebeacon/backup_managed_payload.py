"""Flat managed payloads for a caller holding the operation and writer locks.

Verification checks backup integrity and membership, not fitness for activation.
The caller exclusively owns a fresh destination and must abandon it on failure.
Directory checks cannot isolate other writers with the same privileges.
"""

from __future__ import annotations

import hashlib
import os
from pathlib import Path

from . import backup_managed as managed
from . import backup, client_archive, managed_inventory, private_storage, web_inventory
from .config import AppConfig
from .errors import CVEBeaconError

_ROOTS = (managed.INVENTORIES, managed.ARCHIVES, managed.ASSETS, managed.WEB)
_FIELDS = {"role", "archive", "basename", "name", "size", "sha256"}


def _require(condition):
    if not condition:
        raise managed.ManagedSourceError("invalid or changed managed backup data")


def _destination(config, directory):
    target = Path(str(directory).casefold())
    state = config.database_path.absolute().parent
    reserved = managed._configured_paths(config)
    reserved.add(str(backup.jobs_database(config).absolute()).casefold())
    reserved.update(str(state / role).casefold() for role in _ROOTS)
    for path in map(Path, reserved):
        _require(not (target.is_relative_to(path) or path.is_relative_to(target)))
    return _private_chain(directory)


def _private_chain(directory):
    chain = managed._directory_chain(directory)
    _require(chain and chain[-1][1])
    info = directory.lstat()
    managed._check_private(directory, info, directory=True)
    _require(chain[-1] == (info.st_dev, info.st_ino))
    return chain


def _check_source(parent, item, state_chain, directories):
    _require(managed._directory_chain(parent) == state_chain)
    for part in item.relative_path.parent.parts:
        parent /= part
        info = parent.lstat()
        managed._check_private(parent, info, directory=True)
        _require(directories[parent] == (info.st_dev, info.st_ino))


def _signature(info):
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns


def _transfer(fd, remaining, *, output=None, capture=False):
    digest = hashlib.sha256()
    data = bytearray()
    while remaining:
        count = min(remaining, 128 * 1024)
        chunk = os.read(fd, count)
        _require(len(chunk) == count)
        if output is not None:
            _require(os.write(output, chunk) == count)
        if capture:
            data.extend(chunk)
        digest.update(chunk)
        remaining -= count
    return digest.hexdigest(), data


def _read(path, expected, *, output=None, capture=False):
    info = path.lstat()
    managed._check_private(path, info, directory=False)
    _require(_signature(info) == expected)
    fd = private_storage.private_file(path, readonly=True)
    try:
        _require(_signature(private_storage.validate_file(fd, path)) == expected)
        result = _transfer(fd, expected[2], output=output, capture=capture)
        _require(not os.read(fd, 1))
        _require(_signature(private_storage.validate_file(fd, path)) == expected)
        return result
    finally:
        os.close(fd)


def _prepare(config, sources, spool):
    parent = config.database_path.absolute().parent
    directories = {parent / name: identity for name, identity in sources.directories}
    rows = []
    for index, item in enumerate(sources.files, 1):
        _check_source(parent, item, sources.state_chain, directories)
        expected = item.device, item.inode, item.size, item.mtime_ns, item.ctime_ns
        digest, _ = _read(parent / item.relative_path, expected, output=spool)
        _check_source(parent, item, sources.state_chain, directories)
        rows.append(dict(role=item.role, archive=item.archive, basename=item.basename,
                         name=f"m{index:06d}.bin", size=item.size, sha256=digest))
    section = {"roots": {role: role in sources.present_roots for role in _ROOTS}, "files": rows}
    _, archives, pairs = _section(section)
    offset = 0
    for row in rows:
        if _manifest(row):
            raw = os.pread(spool, row["size"], offset)
            _require(len(raw) == row["size"])
            _nested(row, raw, archives, pairs)
        offset += row["size"]
    _require(not archives and not pairs and os.fstat(spool).st_size == offset)
    _require(managed.enumerate_sources(config) == sources)
    return section


def _publish(directory, chain, handle, spool, rows):
    # private_file has no dir_fd parameter. Create relative to the pinned
    # directory, then apply the same descriptor checks as for reads.
    flags = os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
    created = {}
    os.lseek(spool, 0, os.SEEK_SET)
    for index, row in enumerate(rows, 1):
        name = f"m{index:06d}.bin"
        path = directory / name
        _require(_private_chain(directory) == chain)
        fd = os.open(name, flags, 0o600, dir_fd=handle)
        try:
            _require(_private_chain(directory) == chain)
            info = private_storage.validate_file(fd, path)
            _require(info.st_size == 0 and info.st_mode & 0o777 == 0o600)
            digest, _ = _transfer(spool, row["size"], output=fd)
            _require(digest == row["sha256"])
            os.fsync(fd)
            current = private_storage.validate_file(fd, path)
            _require(os.path.samestat(info, current) and current.st_size == row["size"])
            created[name] = _signature(current)
        finally:
            os.close(fd)
    _require(not os.read(spool, 1))
    return created


def stage(config: AppConfig, destination: Path) -> dict:
    """Stage on filesystems supporting unnamed files and directory-relative opens.

    Closing the unnamed spool discards preparation failures. Once publication
    starts, even a failed attempt may leave private blobs. Never unlink by name.
    """
    try:
        _require(all(hasattr(os, name) for name in
                     ("O_TMPFILE", "O_DIRECTORY", "O_NOFOLLOW", "pread", "fchmod")))
        directory = managed._absolute(destination)
        chain = _destination(config, directory)
        _require(not _blobs(directory, chain))
        sources = managed.enumerate_sources(config)
        _require(not set(chain).intersection(identity for _, identity in sources.directories))
        handle = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            _require(_signature(os.fstat(handle))[:2] == chain[-1] and _private_chain(directory) == chain)
            spool = os.open(".", os.O_TMPFILE | os.O_RDWR | os.O_EXCL, 0o600, dir_fd=handle)
            try:
                os.fchmod(spool, 0o600)
                info = os.fstat(spool)
                _require(info.st_nlink == 0 and info.st_mode & 0o777 == 0o600)
                section = _prepare(config, sources, spool)
                _require(not _blobs(directory, chain))
                created = _publish(directory, chain, handle, spool, section["files"])
            finally:
                os.close(spool)
        finally:
            os.close(handle)
        _verify(directory, chain, section, created)
        _require(managed.enumerate_sources(config) == sources)
        _require(_blobs(directory, chain) == created)
        return section
    except (OSError, CVEBeaconError, ValueError, NotImplementedError):
        raise managed.ManagedSourceError("cannot stage managed backup data") from None


def _fields(value, keys):
    _require(type(value) is dict and len(value) == len(keys) and all(k in value for k in keys))


def _section(section):
    _fields(section, ("roots", "files"))
    roots, rows = section["roots"], section["files"]
    _fields(roots, _ROOTS)
    _require(all(type(value) is bool for value in roots.values()))
    _require(not roots[managed.ARCHIVES] or roots[managed.INVENTORIES])
    _require(type(rows) is list and len(rows) <= managed.MAX_ENTRIES)
    expected, archives, pairs = {}, {}, {}
    previous = ""
    total = 0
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
        size, digest = row["size"], row["sha256"]
        blob = f"m{index:06d}.bin"
        _require(row["name"] == blob and type(size) is int and limit is not None and 0 <= size <= limit)
        _require(type(digest) is str and backup.HASH.fullmatch(digest))
        total += size
        _require(total <= managed.MAX_TOTAL_BYTES)
        expected[blob] = size, digest
        if role == managed.WEB and managed_inventory.KEY.fullmatch(name.removesuffix(".json")):
            pairs[name + managed.MANIFEST] = digest
    _require(len(rows) + len(archives) + int(roots[managed.ARCHIVES]) <= managed.MAX_ENTRIES)
    return expected, archives, pairs


def _archive(data, archive, members):
    # The producer's reader requires a live folder. Use its ownership and name
    # contracts on decoded bytes, matching only the already validated rows.
    _fields(data, ("version", "client_key", "client", "created_at", "created_by", "files"))
    key = client_archive.ARCHIVE_NAME.fullmatch(archive)["key"]
    _require(type(data["version"]) is int and data["version"] == client_archive.MANIFEST_VERSION)
    _require(data["client_key"] == key and isinstance(data["client"], str)
             and 0 < len(data["client"]) <= 120 and client_archive.client_key(data["client"]) == key)
    _require(isinstance(data["created_at"], str) and data["created_at"]
             and isinstance(data["created_by"], str) and 0 < len(data["created_by"]) <= 120)
    files = data["files"]
    _require(isinstance(files, list) and 0 < len(files) == len(members)
             and all(isinstance(name, str) for name in files) and set(files) == members)


def _manifest(row):
    return (row["role"] == managed.ARCHIVES and row["basename"] == client_archive.MANIFEST_NAME
            or row["role"] == managed.WEB and row["basename"].endswith(managed.MANIFEST))


def _nested(row, raw, archives, pairs):
    manifest = web_inventory.decode_json(raw)
    if row["role"] == managed.ARCHIVES:
        _archive(manifest, row["archive"], archives.pop(row["archive"]))
    else:
        name = row["basename"]
        _fields(manifest, web_inventory.MANIFEST_KEYS)
        _require(name in pairs and manifest["sha256"] == pairs.pop(name)
                 and manifest["contract"] == "cvebeacon.inventory.v1"
                 and manifest["collector"] == "web-detect" and type(manifest["record_count"]) is int)


def _blobs(directory, chain):
    _require(_private_chain(directory) == chain)
    result = {}
    with os.scandir(directory) as entries:
        for count, entry in enumerate(entries, 1):
            # Allow the outer databases, config, secrets directory and manifest.
            _require(count <= managed.MAX_ENTRIES + backup.MAX_DATABASES + 3)
            folded = entry.name.casefold().rstrip(" .")
            if folded.startswith("m") and folded.endswith(".bin"):
                _require(len(result) < managed.MAX_ENTRIES)
                path = directory / entry.name
                info = path.lstat()
                managed._check_private(path, info, directory=False)
                _require(info.st_ino)
                result[entry.name] = _signature(info)
    _require(_private_chain(directory) == chain)
    return result


def _verify(directory, chain, section, created=None):
    expected, archives, pairs = _section(section)
    blobs = _blobs(directory, chain)
    _require(blobs.keys() == expected.keys())
    _require(len({value[:2] for value in blobs.values()}) == len(blobs))
    for index, row in enumerate(section["files"], 1):
        blob = f"m{index:06d}.bin"
        path, signature = directory / blob, blobs[blob]
        _require(signature[2] == row["size"] and (created is None or signature == created[blob]))
        _require(_private_chain(directory) == chain)
        digest, raw = _read(path, signature, capture=_manifest(row))
        _require(digest == row["sha256"])
        if _manifest(row):
            _nested(row, raw, archives, pairs)
    _require(not archives and not pairs)
    _require(_blobs(directory, chain) == blobs)
    return expected


def verify(config: AppConfig, destination: Path, section: dict) -> dict[str, tuple[int, str]]:
    """Read only the backup and return its expected outer file-list entries."""
    try:
        directory = managed._absolute(destination)
        return _verify(directory, _destination(config, directory), section)
    except (OSError, CVEBeaconError, ValueError):
        raise managed.ManagedSourceError("cannot verify managed backup data") from None
