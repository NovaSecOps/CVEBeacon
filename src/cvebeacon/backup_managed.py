"""Read-only managed source selection for backup.

Selection runs under the caller's operation lock and never recovers an
inventory change or changes live files. A copier must reopen without following
links and recheck trust, identity and size against the open descriptors.
"""

from __future__ import annotations

from dataclasses import dataclass
import os
from pathlib import Path
import stat
from typing import Iterator

from . import client_archive, inventory_journal, managed_inventory, web_reported
from .config import AppConfig
from .errors import CVEBeaconError
from .publication import PublicationTimeout, retry_windows
from .watch.channels import SecretRef
from .web_inventory import MAX_BYTES

MAX_ENTRIES = 20_000
MAX_TOTAL_BYTES = 1 << 30
INVENTORIES = "inventories"
ARCHIVES = f"{INVENTORIES}/{client_archive.ARCHIVE_DIRECTORY}"
ASSETS = "web-assets"
WEB = "web-inventory"
MANIFEST = ".manifest.json"
PROFILE_BYTES = 16_384
WEB_SUFFIXES = (".json", ".json" + MANIFEST, ".json.review.json",
                ".json" + web_reported.SUFFIX, ".json.removed")
ARCHIVE_HINT = "run cvebeacon inventory archives"
READ_ERROR = (
    "the managed files could not be read safely; check that the CVEBeacon account can read "
    "the inventories, web-assets and web-inventory folders and their files"
)


class ManagedSourceError(CVEBeaconError):
    """Source selection cannot safely establish complete membership."""


@dataclass(frozen=True, slots=True)
class ManagedFile:
    role: str
    basename: str
    archive: str | None
    device: int
    inode: int
    size: int
    mtime_ns: int
    ctime_ns: int

    @property
    def relative_path(self) -> Path:
        return Path(self.role) / (self.archive or "") / self.basename


@dataclass(frozen=True, slots=True)
class ManagedSources:
    present_roots: tuple[str, ...]
    files: tuple[ManagedFile, ...]
    excluded: int
    state_chain: tuple[tuple[int, int], ...] | None
    directories: tuple[tuple[str, tuple[int, int]], ...]


def _absolute(path: Path) -> Path:
    path = Path(path).absolute()
    if ".." in path.parts or (os.name == "posix" and path.anchor != "/"):
        raise ManagedSourceError("the managed files are not in a usable location")
    return path


def _configured_paths(config: AppConfig) -> set[str]:
    # Loaded configuration already has absolute paths. Never resolve a reference
    # here, including when its target is absent or outside the state directory.
    parent = _absolute(config.database_path).parent
    for directory in (config.output_dir, config.backup.directory):
        if directory is not None:
            target = Path(str(_absolute(directory)).casefold())
            if any(target.is_relative_to(Path(str(parent).casefold()) / role)
                   for role in (INVENTORIES, ASSETS, WEB)):
                raise ManagedSourceError("a configured folder overlaps the managed files")
    paths = [config.config_path, config.database_path, config.watch.database,
             config.watch.users_database,
             config.inventory.path if config.inventory else None,
             config.sources.nvd_api_key_file, config.sources.vulncheck_api_key_file,
             config.sources.shodan_api_key_file]
    paths.extend(option.file for channel in config.watch.channels
                 for option in channel.options.values() if isinstance(option, SecretRef))
    return {str(_absolute(path)).casefold() for path in paths if path is not None}


def changed_ns(info: os.stat_result) -> int:
    # Windows path and handle signatures agreed with birth time and the
    # original mtime. Keep POSIX ctime even when birth time is available.
    if os.name == "nt" and hasattr(info, "st_birthtime_ns"):
        return info.st_birthtime_ns
    return info.st_ctime_ns


def _in_use(path):
    return ManagedSourceError(f"{path.name} is in use. Close the program using it and retry")


def _check_private(path: Path, info: os.stat_result, *, directory: bool) -> None:
    if client_archive._reparse(info) or not (
        stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode) and info.st_nlink == 1
    ):
        if directory:
            raise ManagedSourceError(
                "a managed folder is a link or is not a real folder; use real folders named "
                "inventories, web-assets and web-inventory beside the state database")
        raise ManagedSourceError(
            "a managed file is a link or has an unsupported type; replace it with a regular file")
    if os.name == "posix":
        required = 0o500 if directory else 0o400
        if (info.st_uid != os.geteuid() or info.st_mode & 0o077
                or info.st_mode & required != required):
            if directory:
                raise ManagedSourceError(
                    "a managed folder is not private or cannot be read; make the inventories, "
                    "web-assets and web-inventory folders owner-only (mode 700) and readable "
                    "by the CVEBeacon account")
            raise ManagedSourceError(
                "a managed file is not private or cannot be read; make managed files owner-only "
                "(mode 600) and readable by the CVEBeacon account")
    elif os.name == "nt":
        from .windows_private import validate_readable_path
        try:
            retry_windows(validate_readable_path, path, sharing_only=True)
        except PublicationTimeout:
            raise _in_use(path) from None
        except (CVEBeaconError, OSError):
            kind = "folder" if directory else "file"
            raise ManagedSourceError(
                f"a managed {kind} is not private or cannot be read; set an owner-only "
                "Windows ACL granting the CVEBeacon account read access") from None


def _directory_chain(parent: Path) -> tuple[tuple[int, int], ...] | None:
    # Check from the volume down so lstat never traverses an unchecked ancestor.
    # Only the managed folders themselves must be private; a shared parent or
    # volume folder only has to be a real directory.
    parent = _absolute(parent)
    chain = []
    for path in (*reversed(parent.parents), parent):
        try:
            info = path.lstat()
        except FileNotFoundError:
            return None
        if not stat.S_ISDIR(info.st_mode) or client_archive._reparse(info):
            raise ManagedSourceError(
                "a managed folder or its parent is a link or is not a folder; "
                "use real folders beside the state database")
        chain.append((info.st_dev, info.st_ino))
    return tuple(chain)


def _pending_change_error() -> ManagedSourceError:
    return ManagedSourceError(
        "Use the matching account database first if replaced or restored; "
        "an inventory change is unfinished: run cvebeacon inventory validate without a "
        "file path (managed inventory on) or open Inventory page; check the next backup "
        "says included")


def _pending_change(directory: Path) -> bool:
    for name in (inventory_journal.MARKER, *inventory_journal.PARTS.values()):
        try:
            (directory / name).lstat()
        except FileNotFoundError:
            continue
        return True
    return False


def _limit(role: str, name: str) -> int | None:
    """Recognize only producer basenames. Return None for unrelated entries."""
    key, _, tail = name.partition(".")
    if role == INVENTORIES:
        if name in (inventory_journal.MARKER, *inventory_journal.PARTS.values()):
            raise _pending_change_error()
        if managed_inventory.is_managed_file(Path(name)):
            return PROFILE_BYTES if name.endswith(".client") else MAX_BYTES
    elif managed_inventory.KEY.fullmatch(key):
        suffix = "." + tail
        if role == ASSETS and suffix in (".json", ".sync-mode"):
            return 128 if suffix == ".sync-mode" else MAX_BYTES
        if role == WEB and suffix in WEB_SUFFIXES:
            return 65536 if suffix.endswith(MANIFEST) else MAX_BYTES
    return None


class _Selection:
    def __init__(self, config: AppConfig):
        self.reserved = _configured_paths(config)
        self.parent = config.database_path.absolute().parent
        self.directories = {}
        self.roots: list[str] = []
        self.files: list[ManagedFile] = []
        self.identities: set[tuple[int, int]] = set()
        self.inspected = self.excluded = self.total = 0

    def check(self, path: Path, info: os.stat_result, *, directory: bool) -> None:
        if str(path).casefold() in self.reserved:
            raise ManagedSourceError("a configured folder overlaps the managed files")
        _check_private(path, info, directory=directory)
        identity = info.st_dev, info.st_ino
        if not info.st_ino or identity in self.identities:
            raise ManagedSourceError("a managed file or folder appears more than once")
        self.identities.add(identity)
        if directory:
            self.directories[path.relative_to(self.parent).as_posix()] = identity

    def entries(self, directory: Path, info: os.stat_result) -> Iterator[tuple[Path, os.stat_result]]:
        self.check(directory, info, directory=True)
        with os.scandir(directory) as entries:
            for entry in entries:
                self.inspected += 1
                if self.inspected > MAX_ENTRIES:
                    raise ManagedSourceError("the managed files exceed the entry limit")
                path = directory / entry.name
                yield path, path.lstat()
        current = directory.lstat()
        _check_private(directory, current, directory=True)
        if not os.path.samestat(info, current):
            raise ManagedSourceError("the managed files changed during backup")

    def add(self, path: Path, info: os.stat_result, role: str, limit: int,
            archive: str | None = None) -> None:
        self.check(path, info, directory=False)
        self.total += info.st_size
        if info.st_size > limit or self.total > MAX_TOTAL_BYTES:
            raise ManagedSourceError("the managed files exceed the size limit")
        self.files.append(ManagedFile(role, path.name, archive, info.st_dev, info.st_ino,
                                      info.st_size, info.st_mtime_ns, changed_ns(info)))

    def archives(self, root: Path, info: os.stat_result) -> None:
        self.roots.append(ARCHIVES)
        for folder, details in self.entries(root, info):
            try:
                match = client_archive.ARCHIVE_NAME.fullmatch(folder.name)
                if not match:
                    raise ManagedSourceError("a client archive is incomplete or invalid")
                names = set()
                for path, entry in self.entries(folder, details):
                    if client_archive._probe_entry(path):
                        continue
                    if path.name == client_archive.MANIFEST_NAME:
                        limit = client_archive.MAX_MANIFEST_BYTES
                    else:
                        if not client_archive._client_file_name(path.name, match["key"]):
                            raise ManagedSourceError("a client archive has unexpected files")
                        limit = PROFILE_BYTES if path.name.endswith(".client") else MAX_BYTES
                    self.add(path, entry, ARCHIVES, limit, folder.name)
                    names.add(path.name)
                if client_archive.MANIFEST_NAME not in names:
                    raise ManagedSourceError("a client archive is unfinished")
                try:
                    manifest = client_archive._read_manifest(folder, match["key"])
                except (CVEBeaconError, OSError, ValueError):
                    raise ManagedSourceError("a client archive is incomplete or invalid") from None
                if names != {*manifest.files, client_archive.MANIFEST_NAME}:
                    raise ManagedSourceError("a client archive is unfinished or invalid")
            except ManagedSourceError as exc:
                text = str(exc)
                if ARCHIVE_HINT not in text:
                    raise ManagedSourceError(f"{text}; {ARCHIVE_HINT}") from None
                raise

    def root(self, path: Path, role: str) -> None:
        try:
            info = path.lstat()
        except FileNotFoundError:
            return
        self.roots.append(role)
        for child, entry in self.entries(path, info):
            name = child.name
            if role == INVENTORIES and name == client_archive.ARCHIVE_DIRECTORY:
                try:
                    self.archives(child, entry)
                except ManagedSourceError as exc:
                    if ARCHIVE_HINT in str(exc):
                        raise
                    raise ManagedSourceError(f"{exc}; {ARCHIVE_HINT}") from None
                except (OSError, ValueError, CVEBeaconError):
                    raise ManagedSourceError(
                        f"the client archive could not be read safely; {ARCHIVE_HINT}") from None
                continue
            # An archive directory can be reached as .archive on Windows
            # even if directory enumeration returns a different spelling.
            if (role == INVENTORIES and child == path / client_archive.ARCHIVE_DIRECTORY
                    and (stat.S_ISDIR(entry.st_mode) or client_archive._reparse(entry))):
                raise ManagedSourceError(
                    f"the client archive folder has unexpected letter case; use .archive; {ARCHIVE_HINT}")
            limit = _limit(role, name)
            if limit is None:
                self.excluded += 1
                continue
            self.add(child, entry, role, limit)


def enumerate_sources(config: AppConfig) -> ManagedSources:
    """List existing managed files without recovering or changing live state."""
    try:
        parent = _absolute(config.database_path).parent
        if _pending_change(parent / INVENTORIES):
            raise _pending_change_error()
        selected = _Selection(config)
        chain = _directory_chain(parent)
        if chain is not None:
            for role in (INVENTORIES, ASSETS, WEB):
                selected.root(parent / role, role)
        selected.files.sort(key=lambda item: item.relative_path.as_posix())
        if _directory_chain(parent) != chain:
            raise ManagedSourceError("the managed files changed during backup; try again when no inventory or Web files are being changed")
        directories = tuple(sorted(selected.directories.items()))
        for name, identity in directories:
            directory = parent / name
            info = directory.lstat()
            _check_private(directory, info, directory=True)
            if (info.st_dev, info.st_ino) != identity:
                raise ManagedSourceError("the managed files changed during backup; try again when no inventory or Web files are being changed")
        return ManagedSources(tuple(selected.roots), tuple(selected.files), selected.excluded,
                              chain, directories)
    except ManagedSourceError:
        raise
    except (OSError, ValueError, CVEBeaconError):
        raise ManagedSourceError(READ_ERROR) from None
