"""Move a client's managed inventory files into a restorable archive.

Every managed client file is either in its normal place or in the archive at
every moment. Deletion renames files; restore links each archived file into
place without replacing an existing destination and then removes the archive
copy. Before completing a restore, revoke saved web sync bindings.
"""

from __future__ import annotations

from contextlib import nullcontext
from dataclasses import dataclass
from datetime import datetime, timezone
import errno
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import stat

from .errors import CVEBeaconError, ConfigurationError, StateError
from .inventory_journal import ARCHIVE as HISTORY_NAME, SYNC_STATE_NAME, recover
from .locking import OperationLock
from .managed_inventory import KEY, ManagedInventoryCollision, client_key, normalized_client, read_inventory, read_profile
from .private_storage import private_directory, private_file
from .snapshot import sync_directory
from .web_inventory import UnreadableSnapshot, decode_json, read_bytes

ARCHIVE_DIRECTORY = ".archive"
MANIFEST_NAME = "manifest.json"
MANIFEST_VERSION = 1
ARCHIVE_NAME = re.compile(
    r"(?P<key>[0-9a-f]{64})-(?P<stamp>[0-9]{8}T[0-9]{6,12}Z)"
)
MAX_MANIFEST_BYTES = 2 * 1024 * 1024
MAX_FILES = 10_000
MAX_ARCHIVES = 10_000
MAX_LIST_BYTES = 8 * 1024 * 1024
ARCHIVES_PER_PAGE = 50
PROBE_PREFIX = ".archive-probe-"


class ArchiveConflict(ConfigurationError):
    """A busy operation or conflicting files prevent a safe restore."""


class RestoreWarning(ArchiveConflict):
    """A restore refusal safe to display on the dashboard."""


class ArchiveLimit(StateError):
    """A complete listing would exceed the dashboard's storage read limit."""


@dataclass(frozen=True, slots=True)
class ArchiveManifest:
    folder: Path
    name: str
    key: str
    client: str
    created_at: str
    files: tuple[str, ...]
    digest: str


@dataclass(frozen=True, slots=True)
class ArchiveEntry:
    name: str
    client: str
    key: str
    created_at: str
    files: int
    state: str
    revision: str = ""
    profile: bool = False
    current: bool = False
    versions: int = 0
    sync: int = 0


def _utc_stamp():
    return datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")


def _entries(directory: Path):
    try:
        if directory.is_symlink():
            raise StateError("managed inventory storage must not be a symbolic link")
        return tuple(directory.iterdir())
    except FileNotFoundError:
        return ()
    except NotADirectoryError as exc:
        raise StateError("managed inventory storage is not a directory") from exc


def _client_file_name(name, key):
    if name in {f"{key}.json", f"{key}.client"}:
        return True
    match = HISTORY_NAME.fullmatch(name)
    if match is not None and match.group("key") == key:
        return True
    match = SYNC_STATE_NAME.fullmatch(name)
    return match is not None and name.startswith(f"{key}.")


def client_file_names(directory: Path, key: str):
    """The managed files owned by this client key, using main's name rules."""
    if not KEY.fullmatch(key):
        raise ConfigurationError("invalid client key")
    return tuple(sorted(
        path.name for path in _entries(directory)
        if _client_file_name(path.name, key)
    ))


def _require_regular(path: Path, *, what="client inventory file", allow_links=False):
    try:
        details = path.lstat()
    except FileNotFoundError:
        return False
    if not stat.S_ISREG(details.st_mode) or _reparse(details):
        raise ConfigurationError(f"{what} must be a regular file: {path.name}")
    if not allow_links and details.st_nlink != 1:
        raise ConfigurationError(f"{what} must be a regular file without links: {path.name}")
    return details


def _require_private_directory(path: Path, *, owner_only=True) -> bool:
    """Validate an existing archive storage directory without creating it."""
    try:
        path.lstat()
    except FileNotFoundError:
        return False
    private_directory(path, owner_only=owner_only, create=False)
    return True


def _present(path: Path):
    return path.exists() or path.is_symlink()


def _same_identity(first: Path, second: Path):
    try:
        one = first.stat(follow_symlinks=False)
        two = second.stat(follow_symlinks=False)
    except OSError:
        return False
    return (one.st_dev, one.st_ino) == (two.st_dev, two.st_ino)


def _stamp(name):
    value = name.split("-", 1)[1]
    try:
        date = datetime.strptime(value[:15], "%Y%m%dT%H%M%S")
        return date.replace(microsecond=int(value[15:-1].ljust(6, "0")))
    except ValueError:
        return datetime.min


def _move_order(names):
    return sorted(names, key=lambda name: (name.endswith(".client"), name))


def _write_manifest(folder: Path, manifest: dict):
    encoded = json.dumps(
        manifest, ensure_ascii=True, separators=(",", ":"),
    ) + "\n"
    files = manifest.get("files")
    if not isinstance(files, list) or len(files) > MAX_FILES:
        raise ConfigurationError("This client has too many managed inventory files to archive.")
    if len(encoded.encode("utf-8")) > MAX_MANIFEST_BYTES:
        raise ConfigurationError("The client archive manifest is too large.")
    temporary = folder / f".manifest-{secrets.token_hex(8)}.tmp"
    descriptor = private_file(temporary, create=True, exclusive=True)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8", newline="\n") as stream:
            stream.write(encoded)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, folder / MANIFEST_NAME)
        sync_directory(folder)
    finally:
        temporary.unlink(missing_ok=True)


@dataclass(slots=True)
class _ReadBudget:
    remaining: int


def _read_manifest(folder: Path, key: str, *, owner_only=True, budget=None):
    path = folder / MANIFEST_NAME
    try:
        descriptor = private_file(path, readonly=True, owner_only=owner_only)
    except FileNotFoundError as exc:
        raise StateError("the client archive manifest is missing") from exc
    with os.fdopen(descriptor, "rb") as stream:
        limit = min(MAX_MANIFEST_BYTES, budget.remaining) if budget else MAX_MANIFEST_BYTES
        raw = stream.read(limit + 1)
    if budget:
        budget.remaining -= len(raw)
        if budget.remaining < 0:
            raise ArchiveLimit("client archive read limit exceeded")
    if len(raw) > MAX_MANIFEST_BYTES:
        raise StateError("the client archive manifest is too large")
    try:
        data = decode_json(raw)
    except ValueError as exc:
        raise StateError("the client archive manifest is invalid") from exc
    if (not isinstance(data, dict) or type(data.get("version")) is not int
            or data["version"] != MANIFEST_VERSION
            or data.get("client_key") != key):
        raise StateError("the client archive manifest is invalid")
    client = data.get("client")
    created_at = data.get("created_at")
    created_by = data.get("created_by")
    files = data.get("files")
    if (not isinstance(client, str) or not client or len(client) > 120
            or client_key(client) != key
            or not isinstance(created_at, str) or not created_at
            or not isinstance(created_by, str) or not created_by
            or len(created_by) > 120
            or not isinstance(files, list) or not files or len(files) > MAX_FILES
            or any(not isinstance(name, str) or not _client_file_name(name, key) for name in files)
            or len(set(files)) != len(files)):
        raise StateError("the client archive manifest is invalid")
    return ArchiveManifest(
        folder=folder, name=folder.name, key=key, client=client,
        created_at=created_at, files=tuple(files),
        digest=hashlib.sha256(raw).hexdigest(),
    )


def _reparse(details):
    return bool(getattr(details, "st_file_attributes", 0)
                & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400))


def _new_archive(directory: Path, key: str, client: str, actor: str, files):
    root = directory / ARCHIVE_DIRECTORY
    private_directory(directory, owner_only=True)
    root_present = _present(root)
    private_directory(root, owner_only=True)
    if not root_present:
        sync_directory(directory)
    while True:
        folder = root / f"{key}-{_utc_stamp()}"
        try:
            if os.name == "nt":
                # The client inventory lock is held, so no other writer can
                # create this name. The Windows helper creates the folder with
                # an owner-only ACL instead of an inherited one.
                if folder.exists() or folder.is_symlink():
                    raise FileExistsError(folder)
                private_directory(folder, owner_only=True)
            else:
                folder.mkdir(mode=0o700)
        except FileExistsError:
            continue
        break
    private_directory(folder, owner_only=True)
    manifest = {
        "version": MANIFEST_VERSION,
        "client_key": key,
        "client": client,
        "created_at": _stamp(folder.name).replace(tzinfo=timezone.utc).isoformat(timespec="seconds"),
        "created_by": actor,
        "files": list(files),
    }
    try:
        _write_manifest(folder, manifest)
    except BaseException:
        try:
            folder.rmdir()
        except OSError:
            pass
        raise
    sync_directory(root)
    sync_directory(directory)
    return folder, manifest


def _metadata(info):
    return (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns,
            info.st_nlink, info.st_uid, info.st_mode)


def _manifest_draft(folder):
    """Before the first move, the only possible file is the unpublished manifest."""
    error = StateError(f"Inspect the files and missing manifest in client archive {folder.name}.")
    with os.scandir(folder) as entries:
        first = next(entries, None)
        if first is None:
            return None
        if next(entries, None) or not re.fullmatch(r"\.manifest-[0-9a-f]{16}\.tmp", first.name):
            raise error
    path = folder / first.name
    # A short write may stop anywhere in the fixed header, even before byte one.
    prefix = f'{{"version":{MANIFEST_VERSION},"client_key":"{folder.name[:64]}","client":'.encode()
    # Path and handle times can differ on Windows. Compare the path with itself.
    before = path.lstat()
    with os.fdopen(private_file(path, readonly=True), "rb") as stream:
        if (before.st_size > MAX_MANIFEST_BYTES or stream.read(len(prefix)) != prefix[:before.st_size]
                or _metadata(path.lstat()) != _metadata(before)):
            raise error
    return path


def _discard_unpublished(folder):
    """Only under the inventory lock, after inspection found no manifest or payload."""
    private_directory(folder, owner_only=True, create=False)
    draft = _manifest_draft(folder)
    if draft:
        draft.unlink()
    folder.rmdir()
    sync_directory(folder.parent)


def _inspect(folder, *, owner_only=True, budget=None):
    """Classify a stable set of names without reading any archived payload."""
    match = ARCHIVE_NAME.fullmatch(folder.name)
    if not match or _stamp(folder.name) == datetime.min:
        raise StateError("invalid archive name")
    private_directory(folder, owner_only=owner_only, create=False)
    before = _metadata(folder.lstat())
    path = folder / MANIFEST_NAME
    try:
        original = _metadata(path.lstat())
    except FileNotFoundError as exc:
        _manifest_draft(folder)
        if _metadata(folder.lstat()) == before:
            return ArchiveEntry(folder.name, "", match["key"], "", 0, "unfinished"), None
        raise StateError("the client archive manifest is missing") from exc
    manifest = _read_manifest(folder, match["key"], owner_only=owner_only, budget=budget)
    if (normalized_client(manifest.client) != manifest.client
            or not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:]{8}(?:Z|[+]00:00)", manifest.created_at)):
        raise StateError("invalid archive date or name")
    datetime.fromisoformat(manifest.created_at)
    # Earlier writers read the clock again for the manifest. The folder name decides order and date.
    created = _stamp(folder.name).replace(microsecond=0, tzinfo=timezone.utc)
    names = set(manifest.files)
    with os.scandir(folder) as entries:
        for index, entry in enumerate(entries):
            # An interrupted storage probe can leave two empty names.
            if index > len(names) + 2 or (entry.name != MANIFEST_NAME and entry.name not in names
                                         and not _probe_entry(folder / entry.name)):
                raise StateError("Unexpected archive entry. Inspect the archive before restoring.")
    state = "complete"
    members = {}
    for name in manifest.files:
        member = folder / name
        info = _require_regular(member, allow_links=True)
        if not info:
            state = "unfinished"
            continue
        if info.st_nlink != 1:
            if info.st_nlink != 2 or not _same_identity(member, folder.parent.parent / name):
                raise ArchiveConflict(_extra_links(member, folder.name))
            state = "unfinished"
        members[member] = _metadata(info)
    if (any(_metadata(member.lstat()) != value for member, value in members.items())
            or _metadata(path.lstat()) != original or _metadata(folder.lstat()) != before):
        raise StateError("archive changed during inspection")
    revision = hashlib.sha256(repr((manifest.digest, original, list(members.values()))).encode()).hexdigest()
    return ArchiveEntry(
        name=folder.name, client=manifest.client, key=manifest.key, created_at=created.isoformat(),
        files=len(names), state=state, revision=revision, profile=f"{manifest.key}.client" in names,
        current=f"{manifest.key}.json" in names,
        versions=sum(bool(HISTORY_NAME.fullmatch(name)) for name in names),
        sync=sum(bool(SYNC_STATE_NAME.fullmatch(name)) for name in names),
    ), manifest


def _entry(folder, *, config=None, owner_only=True, budget=None):
    try:
        entry, manifest = _inspect(folder, owner_only=owner_only, budget=budget)
        if entry.state == "unfinished" and config is not None and manifest is not None:
            _restore_plan(config, manifest)
        return entry
    except ArchiveLimit:
        raise
    except (CVEBeaconError, OSError, ValueError):
        return ArchiveEntry(folder.name, "", folder.name[:64], "", 0, "invalid")


def _archive_paths(directory, *, bounded=False, owner_only=True):
    root = directory / ARCHIVE_DIRECTORY
    if not (_require_private_directory(directory, owner_only=owner_only)
            and _require_private_directory(root, owner_only=owner_only)):
        return
    before = _metadata(root.lstat())
    with os.scandir(root) as entries:
        for index, entry in enumerate(entries):
            if bounded and index >= MAX_ARCHIVES:
                raise ArchiveLimit("client archive entry limit exceeded")
            yield root / entry.name
    if _metadata(root.lstat()) != before:
        raise StateError("archive storage changed during listing")


def archive_versions(directory):
    """Identify reused names without opening every archived inventory."""
    names = {}
    for path in _archive_paths(directory, bounded=True):
        if match := ARCHIVE_NAME.fullmatch(path.name):
            names.setdefault(match["key"], []).append(path.name)
    return {key: hashlib.sha256("\n".join(sorted(values)).encode()).hexdigest() for key, values in names.items()}


def has_archived_client(directory):
    """Allow dashboard startup after deletion of the last managed client."""
    for path in _archive_paths(directory, bounded=True):
        if ARCHIVE_NAME.fullmatch(path.name) and _stamp(path.name) != datetime.min:
            try:
                if _require_private_directory(path):
                    return True
            except (OSError, StateError):
                continue
    return False


def archive_detail(config, name):
    if not ARCHIVE_NAME.fullmatch(name):
        raise ConfigurationError("invalid archive name")
    directory = config.inventory_directory
    root = directory / ARCHIVE_DIRECTORY
    if not (_require_private_directory(directory) and _require_private_directory(root)):
        raise ArchiveConflict("archive no longer available")
    folder = root / name
    folder.lstat()
    return _entry(folder, config=config)


def archive_page(config, page=None):
    """Sort basenames first. Each dashboard page opens at most 50 bounded manifests."""
    paths = list(_archive_paths(config.inventory_directory, bounded=page is not None))
    folders = sorted((p for p in paths if ARCHIVE_NAME.fullmatch(p.name)),
                     key=lambda p: (_stamp(p.name), p.name), reverse=True)
    total = len(folders)
    if page is not None:
        start = (page - 1) * ARCHIVES_PER_PAGE
        folders = folders[start:start + ARCHIVES_PER_PAGE]
    budget = _ReadBudget(MAX_LIST_BYTES) if page is not None else None
    return tuple(_entry(folder, config=config, budget=budget) for folder in folders), total, total != len(paths)


def list_archives(config):
    """Every recognized archive, newest first."""
    return archive_page(config)[0]


def removed_client(config, client):
    """Newest complete archive that reusing this name would keep from being restored."""
    directory, key = config.inventory_directory, client_key(client)
    # Any live file of this client already prevents a restore.
    if client_file_names(directory, key):
        return None
    matches = (p for p in _archive_paths(directory, bounded=True)
               if p.name.startswith(key + "-") and ARCHIVE_NAME.fullmatch(p.name))
    newest = sorted(matches, key=lambda p: _stamp(p.name), reverse=True)
    budget = _ReadBudget(MAX_LIST_BYTES)
    return next((p.name for p in newest if _entry(p, budget=budget).state == "complete"), None)


def _unfinished(directory, *, config=None, key=None, skip=None):
    budget = _ReadBudget(MAX_LIST_BYTES) if skip is not None else None
    owner_only = config is not None or key is not None
    paths = _archive_paths(directory, bounded=skip is not None, owner_only=key is not None)
    if key is None:
        paths = sorted(paths, reverse=True)
    for folder in paths:
        matches = folder.name.startswith(f"{key}-") if key else ARCHIVE_NAME.fullmatch(folder.name)
        if folder == skip or not matches:
            continue
        entry = _entry(folder, config=config, owner_only=owner_only, budget=budget)
        if entry.state != "complete" and not (skip and entry.state == "unfinished" and not entry.files):
            yield entry


def unfinished_archives(directory: Path):
    """Names of all invalid or interrupted archives."""
    return tuple(entry.name for entry in _unfinished(directory))


def blocking_archive(config, key=None, *, allow_empty=False):
    entries = _unfinished(config.inventory_directory, config=config, key=key)
    return next((e for e in entries if not allow_empty or e.state == "invalid" or e.files), None)


def blocked_client_keys(config, keys):
    """Inspect only archives that could block a live inventory choice."""
    budget = _ReadBudget(MAX_LIST_BYTES)
    for folder in _archive_paths(config.inventory_directory, bounded=True):
        key = folder.name.partition("-")[0]
        if key in keys and _entry(folder, config=config, budget=budget).state != "complete":
            yield key


def archive_warning(entry):
    if entry.state == "invalid":
        return f"Inspect the invalid client archive {entry.name} and its manifest before continuing."
    return (f"A delete or restore of a client is unfinished: {entry.name}. Run "
            f"`cvebeacon inventory restore-client {entry.name}` first.")


def require_no_unfinished_archive(config, key: str):
    """Refuse a managed-file write while a delete or restore is unfinished."""
    entry = blocking_archive(config, key, allow_empty=True)
    if entry:
        raise ConfigurationError(archive_warning(entry))


def path_inside_archive(path: Path, directory: Path) -> bool:
    """Whether a configured path resolves into the client archive subtree."""
    try:
        archive = (directory / ARCHIVE_DIRECTORY).resolve()
        candidate = Path(path).resolve()
    except (OSError, RuntimeError):
        return False
    if candidate == archive or candidate.is_relative_to(archive):
        return True
    archive_text = os.path.normcase(str(archive)) + os.sep
    return os.path.normcase(str(candidate)).startswith(archive_text)


def _same_path(first, second):
    try:
        one = Path(first).resolve()
        two = Path(second).resolve()
    except (OSError, RuntimeError):
        return False
    return one == two or os.path.normcase(str(one)) == os.path.normcase(str(two))


def _validate_sources(directory: Path, names):
    for name in names:
        path = directory / name
        if not _require_regular(path, allow_links=True):
            continue
        if path.lstat().st_nlink == 1:
            continue
        raise ConfigurationError(
            f"Delete refused because {path.name} has extra hard links. Remove "
            "the extra link or replace the file with an unlinked owner-only "
            "copy, then retry."
        )


def _move_into_archive(directory: Path, folder: Path, name: str):
    source = directory / name
    target = folder / name
    target_present = target.exists() or target.is_symlink()
    if target_present:
        _require_regular(target, what="archived client file")
        if not _present(source):
            return
        raise StateError(f"the client archive already contains {name}")
    if not _require_regular(source):
        raise StateError(f"the client inventory file {name} is missing")
    os.rename(source, target)
    sync_directory(directory)
    sync_directory(folder)


def _fault(fault, label):
    if fault is not None:
        fault(label)


def _audit_exists(users, action: str, archive: str):
    prefix = action + ":"
    for entry in reversed(users.audit_entries()):
        if action == "client_restored" and entry.action == "client_restore_started:" + archive:
            break
        if not entry.action.startswith(prefix):
            continue
        try:
            detail = json.loads(entry.action[len(prefix):])
        except ValueError:
            continue
        if isinstance(detail, dict) and detail.get("archive") == archive:
            return True
    return False


def _audit(users, actor, action, archive, client, key, files, *, fault=None,
           recovered=False):
    _fault(fault, "audit")
    payload = {"archive": archive, "client": client, "files": files, "key": key}
    if recovered:
        payload["recovered"] = True
    detail = json.dumps(
        payload, ensure_ascii=False, separators=(",", ":"),
    )
    users.record_action(action, username=actor, actor=actor, detail=detail)


def _probe_entry(path: Path) -> bool:
    """Whether path is an empty regular probe file inside an archive folder."""
    if not path.name.startswith(PROBE_PREFIX):
        return False
    try:
        details = path.lstat()
    except OSError:
        return False
    return (stat.S_ISREG(details.st_mode) and not _reparse(details)
            and details.st_size == 0 and details.st_nlink <= 2)


def _manifest_entry(path: Path) -> bool:
    """Whether path is a regular archive manifest file."""
    if path.name != MANIFEST_NAME:
        return False
    try:
        details = path.lstat()
    except OSError:
        return False
    return stat.S_ISREG(details.st_mode) and not _reparse(details)


def _remove_probe_files(folder: Path) -> bool:
    try:
        entries = tuple(folder.iterdir())
    except (FileNotFoundError, NotADirectoryError):
        return False
    removed = False
    for entry in entries:
        if not _probe_entry(entry):
            continue
        try:
            entry.unlink()
        except FileNotFoundError:
            continue
        except OSError:
            continue
        removed = True
    return removed


def _cleanup_probes(directory: Path):
    """Remove probe files left in archive folders by an interrupted probe."""
    root = directory / ARCHIVE_DIRECTORY
    try:
        details = root.lstat()
    except FileNotFoundError:
        return
    if not stat.S_ISDIR(details.st_mode) or _reparse(details):
        return
    try:
        folders = tuple(root.iterdir())
    except (FileNotFoundError, NotADirectoryError):
        return
    for folder in folders:
        try:
            folder_details = folder.lstat()
        except OSError:
            continue
        if (not stat.S_ISDIR(folder_details.st_mode) or _reparse(folder_details)
                or ARCHIVE_NAME.fullmatch(folder.name) is None):
            continue
        if _remove_probe_files(folder):
            sync_directory(folder)


def _discard_probe(folder: Path, probe: Path, linked: Path):
    for path in (linked, probe):
        try:
            path.unlink()
        except OSError:
            pass
    try:
        sync_directory(folder)
    except OSError:
        pass


def _probe_unavailable(operation: str) -> str:
    return (
        f"Client {operation} is not available on this storage: it cannot "
        "restore files here (hard links are not supported). Nothing was "
        f"{'changed' if operation == 'delete' else 'moved'}."
    )


def _probe_restore_path(directory: Path, folder: Path, *, operation: str):
    """Prove this archive can link two names before moving any client file."""
    try:
        same_storage = folder.stat().st_dev == directory.stat().st_dev
    except OSError:
        same_storage = False
    if not same_storage:
        raise ConfigurationError(_probe_unavailable(operation))
    probe = folder / f"{PROBE_PREFIX}{secrets.token_hex(8)}"
    linked = folder / f"{PROBE_PREFIX}{secrets.token_hex(8)}"
    descriptor = private_file(probe, create=True, exclusive=True)
    os.close(descriptor)
    try:
        os.link(probe, linked)
    except OSError as exc:
        _discard_probe(folder, probe, linked)
        raise ConfigurationError(_probe_unavailable(operation)) from exc
    try:
        sync_directory(folder)
        linked.unlink()
        sync_directory(folder)
        probe.unlink()
        sync_directory(folder)
    except OSError:
        _discard_probe(folder, probe, linked)
        raise


def _discard_new_archive(directory: Path, folder: Path, *, remove_root: bool):
    """Remove an archive folder created for a delete that never moved a file."""
    try:
        entries = tuple(folder.iterdir())
    except OSError:
        return
    if any(not (_manifest_entry(entry) or _probe_entry(entry)) for entry in entries):
        return
    for entry in entries:
        try:
            entry.unlink()
        except OSError:
            pass
    try:
        folder.rmdir()
        root = directory / ARCHIVE_DIRECTORY
        sync_directory(root)
        if remove_root:
            try:
                root.rmdir()
            except OSError:
                pass
        sync_directory(directory)
    except OSError:
        pass


def delete_client(config, key: str, name: str, *, users, actor: str, fault=None):
    """Move this client's managed files into an archive and audit the result."""
    lock = OperationLock(config, "client-inventory")
    if not lock.acquire():
        raise ConfigurationError("A scan or inventory change is in progress. Try again when it finishes.")
    try:
        recover(config.inventory_directory, config.watch.users_database)
        return _delete_locked(config, key, name, users=users, actor=actor, fault=fault)
    finally:
        lock.release()


def _delete_locked(config, key, name, *, users, actor, fault=None):
    if not KEY.fullmatch(key):
        raise ConfigurationError("invalid client key")
    client = normalized_client(name)
    if client_key(client) != key:
        raise ConfigurationError("the client name does not match its key")
    directory = config.inventory_directory
    current = client_file_names(directory, key)
    if not current:
        raise ConfigurationError("This client has no managed inventory files to delete.")
    private_directory(directory, owner_only=True)
    _cleanup_probes(directory)
    for entry in list(_unfinished(directory, config=config, key=key)):
        if entry.state == "invalid" or entry.files:
            raise ConfigurationError(archive_warning(entry))
        _discard_unpublished(directory / ARCHIVE_DIRECTORY / entry.name)
    _validate_sources(directory, current)
    root_present = _present(directory / ARCHIVE_DIRECTORY)
    folder, payload = _new_archive(directory, key, client, actor, current)
    files = tuple(payload["files"])
    _fault(fault, "manifest")
    try:
        _probe_restore_path(directory, folder, operation="delete")
    except ConfigurationError:
        _discard_new_archive(directory, folder, remove_root=not root_present)
        raise
    for filename in _move_order(files):
        _move_into_archive(directory, folder, filename)
        _fault(fault, f"moved:{filename}")
    _audit(
        users, actor, "client_deleted", folder.name, payload["client"], key,
        len(files), fault=fault,
    )
    return folder.name


def _archive_folder(directory: Path, value):
    if directory.is_symlink() or (directory / ARCHIVE_DIRECTORY).is_symlink():
        raise ConfigurationError("that client archive was not found")
    text = str(value)
    if not text:
        raise ConfigurationError("choose a client archive to restore")
    if "/" in text or "\\" in text:
        path = Path(text).expanduser()
        try:
            path = path.resolve()
            root = (directory / ARCHIVE_DIRECTORY).resolve()
        except (OSError, RuntimeError) as exc:
            raise ConfigurationError("that client archive was not found") from exc
        if path.parent != root:
            raise ConfigurationError("that client archive was not found")
        text = path.name
    if ARCHIVE_NAME.fullmatch(text) is None:
        raise ConfigurationError("that client archive was not found")
    folder = directory / ARCHIVE_DIRECTORY / text
    if folder.is_symlink() or not folder.is_dir():
        raise ConfigurationError("that client archive was not found")
    return folder


def _extra_links(path: Path, archive: str):
    return (
        f"Restore refused because {path} has extra hard links. Remove the extra "
        "hard link or replace the file with an unlinked owner-only copy, then run "
        f"`cvebeacon inventory restore-client {archive}` again."
    )


def _already_exists(target: Path, archive: str):
    return (
        f"Restore refused because {target} already exists. Move or remove that file, "
        f"then run `cvebeacon inventory restore-client {archive}` again."
    )


def _move_no_replace(source: Path, target: Path, *, fault=None):
    try:
        os.link(source, target)
    except FileExistsError:
        raise ArchiveConflict(_already_exists(target, source.parent.name)) from None
    except OSError as exc:
        if exc.errno in {errno.EEXIST, errno.ENOTEMPTY}:
            raise ArchiveConflict(_already_exists(target, source.parent.name)) from None
        raise
    # Make the new name durable before removing the archive copy, so a crash
    # cannot leave the file in neither place.
    sync_directory(target.parent)
    _fault(fault, f"linked:{target.name}")
    # The link is published; a rerun sees both names and removes the
    # archive copy after confirming they still refer to the same file.
    os.unlink(source)
    sync_directory(source.parent)


def _checked_manifest(config, archive, preview):
    """Only a complete, unchanged archive may start a dashboard restore."""
    directory = config.inventory_directory
    if not ARCHIVE_NAME.fullmatch(archive) or archive != preview.name:
        raise ArchiveConflict("Invalid client archive.")
    folder = directory / ARCHIVE_DIRECTORY / archive
    try:
        private_directory(directory, owner_only=True, create=False)
        private_directory(folder.parent, owner_only=True, create=False)
        entry, manifest = _inspect(folder)
        if entry != preview or entry.state != "complete":
            raise ArchiveConflict("The client archive changed.")
        if client_file_names(directory, entry.key) or next(_unfinished(directory, key=entry.key, skip=folder), None):
            raise ArchiveConflict("There are live or unfinished files for this client.")
        for name in manifest.files:
            os.close(private_file(folder / name, readonly=True))
            if config.inventory and config.inventory.path and _same_path(config.inventory.path, directory / name):
                raise ArchiveConflict("A destination is the configured inventory.")
        if entry.profile and read_profile(folder, entry.key)["name"] != entry.client:
            raise ArchiveConflict("The archived profile belongs to a different client.")
        return manifest
    except (ArchiveConflict, ArchiveLimit):
        raise
    except (CVEBeaconError, OSError, ValueError) as exc:
        raise RestoreWarning("The archive could not be read. Check the files and their permissions.") from exc


def _check_current(config, manifest, name, *, linked=False):
    from .inventory import load_inventory

    try:
        target = config.inventory_directory / name
        data = read_bytes(manifest.folder / name, linked_to=target if linked else None)
        rows = read_inventory(data, client=manifest.client)
        load_inventory(config.inventory_for_management(), managed_candidate=(target, rows),
                       snapshot_directory=config.database_path.parent / "web-inventory", require_all=True)
        return rows
    except ManagedInventoryCollision as exc:
        raise RestoreWarning("A duplicate asset ID prevents restore. Give each asset a unique ID.") from exc
    except UnreadableSnapshot as exc:
        raise RestoreWarning(str(exc)) from exc
    except (CVEBeaconError, OSError, ValueError) as exc:
        raise RestoreWarning("An inventory could not be read or validated. Check the inventory files.") from exc


def _check_settings(config):
    from .config import load_config

    try:
        live = load_config(config.config_path, allow_state_only=True)
    except (CVEBeaconError, OSError, RuntimeError, TypeError, ValueError) as exc:
        raise RestoreWarning("The inventory settings could not be read. Check the configuration.") from exc
    if (live.inventory_for_management() != config.inventory_for_management()
            or live.managed_inventory != config.managed_inventory or live.database_path != config.database_path):
        raise RestoreWarning("Inventory settings changed. Open the archive again. If this repeats, restart the dashboard.")


def restore_client(config, archive, *, users=None, actor=None, fault=None, preview=None, authorize=None):
    """Return the restored archive name, or None if only an empty folder was cleared."""
    from . import restore_marker, update_transaction

    lock = OperationLock(config, "client-inventory")
    if not lock.acquire():
        raise RestoreWarning("A scan or inventory change is in progress. Try again when it finishes.")
    try:
        update_transaction.ensure_ready("dashboard-write" if preview else "inventory")
        if restore_marker.present(config.database_path.parent):
            raise StateError("Finish the backup restore before restoring a client.")
        recover(config.inventory_directory, config.watch.users_database)
        if users is None:
            from .watch.users import UserStore
            users = UserStore(config.watch.users_database)
        if actor is None and preview is None:
            from .watch.reported import os_account
            actor = os_account()
        return _restore_locked(config, archive, users=users, actor=actor, fault=fault,
                               preview=preview, authorize=authorize)
    finally:
        lock.release()


def _check_interruption(config, manifest, layout):
    from .watch.users import UserStore

    deleted = recreated = False
    stamp = _stamp(manifest.name).replace(tzinfo=timezone.utc)
    for action, at in UserStore(config.watch.users_database).client_file_events(manifest.name):
        event, _, payload = action.partition(":")
        if event == "client_restore_started":
            deleted = True  # A complete archive had no live suffix when this restore began.
            continue
        # Older entries recorded the key directly.
        if KEY.fullmatch(payload.partition(":")[0]):
            detail = {"key": payload.partition(":")[0]}
        else:
            detail = json.loads(payload)
        if not isinstance(detail, dict):
            raise StateError("Invalid client audit entry. Inspect the archive.")
        key = detail.get("key") or (detail.get("client") and client_key(detail["client"]))
        if key != manifest.key:
            continue
        if event == "client_deleted":
            deleted |= detail.get("archive") == manifest.name
            recreated = False
        elif detail.get("archive") != manifest.name and (deleted or datetime.fromisoformat(at) > stamp):
            recreated = True
    # A restore leaves a live prefix and possibly one half-link. A deletion
    # interrupted before audit can also leave an untouched live suffix.
    if recreated or not re.fullmatch("L*H?A*", layout if deleted else layout.rstrip("L")):
        raise ArchiveConflict("The live files do not match an interrupted move. Inspect the archive.")


def _restore_plan(config, manifest):
    """Plan the moves of an archive that _inspect has just checked."""
    directory = config.inventory_directory
    folder = manifest.folder
    configured = config.inventory.path if config.inventory is not None else None
    if configured is not None and any(
        _same_path(configured, folder / filename) for filename in manifest.files
    ):
        raise ArchiveConflict(
            "The configured inventory file is inside this client archive. Choose a "
            "different inventory path before restoring."
        )
    plan = []
    layout = []
    names = set(manifest.files)
    for filename in _move_order(manifest.files):
        source = folder / filename
        target = directory / filename
        source_present = _present(source)
        target_present = _present(target)
        if target_present:
            _require_regular(target, what="client inventory destination", allow_links=True)
            if source_present and _same_identity(source, target):
                plan.append(("unlink", filename))
                layout.append("H")
                continue
            if source_present:
                raise ArchiveConflict(_already_exists(target, folder.name))
            if target.lstat().st_nlink != 1:
                raise ArchiveConflict(_extra_links(target, folder.name))
            layout.append("L")
            continue
        if not source_present:
            raise StateError(f"the client archive is missing {filename}")
        plan.append(("move", filename))
        layout.append("A")
    if set(client_file_names(directory, manifest.key)) - names:
        raise ArchiveConflict("A client with the same key already exists.")
    if len(plan) != len(names) or "H" in layout:
        try:
            _check_interruption(config, manifest, "".join(layout))
        except (TypeError, ValueError) as exc:
            raise StateError("Cannot check client audit history. Inspect the archive.") from exc
    return plan


def _move_files(directory, manifest, plan, fault):
    folder = manifest.folder
    for action, filename in plan:
        _fault(fault, f"before:{filename}")
        source = folder / filename
        if action == "unlink":
            # The first pass made the live name durable before removing the
            # archive name. A retry sees both names and must repeat that order.
            sync_directory(directory)
            os.unlink(source)
            sync_directory(folder)
        else:
            _move_no_replace(source, directory / filename, fault=fault)
        _fault(fault, f"moved:{filename}")
    missing = [filename for filename in manifest.files if not _present(directory / filename)]
    if missing:
        raise StateError(f"restore did not put back {len(missing)} file(s)")
    # All archive links are gone. Keep the unfinished manifest in place
    # until every allowlist's old publication authority is durably revoked.
    from .web_inventory_sync import clear_restored_binding

    for filename in manifest.files:
        if SYNC_STATE_NAME.fullmatch(filename):
            clear_restored_binding(directory / filename)
    # A previous attempt may have replaced the last binding but failed
    # to sync the directory. A retry then has no further files to write.
    sync_directory(directory)


def _restore_locked(config, archive, *, users, actor, fault, preview, authorize):
    directory = config.inventory_directory
    if preview is not None:
        manifest = _checked_manifest(config, archive, preview)
        folder = manifest.folder
        entry = preview
    else:
        folder = _archive_folder(directory, archive)
        private_directory(directory, owner_only=True)
        private_directory(directory / ARCHIVE_DIRECTORY, owner_only=True)
        private_directory(folder, owner_only=True)
        _cleanup_probes(directory)
        entry, manifest = _inspect(folder)
        if manifest is None:
            _discard_unpublished(folder)
            return None
    plan = _restore_plan(config, manifest)
    current = f"{manifest.key}.json"
    linked = ("unlink", current) in plan
    rows = ()
    if linked or ("move", current) in plan:
        rows = _check_current(config, manifest, current, linked=linked)
    if preview is not None:
        with users.transaction() as db:
            actor = authorize(db).username
            _check_settings(config)
            _remove_probe_files(folder)
    if any(action == "move" for action, _ in plan):
        _probe_restore_path(directory, folder, operation="restore")
    if entry.state == "complete":
        # A dashboard backup can restore the same archive while retaining later audit rows.
        users.record_action("client_restore_started", username=actor, actor=actor, detail=folder.name)
    # The start must be durable before the first move. Serialize publication with permission changes.
    with users.transaction() if preview is not None else nullcontext() as db:
        if preview is not None:
            actor = authorize(db).username
        if rows and config.database_path.exists():
            # Break continuity before any restored row becomes visible, even on an interrupted move.
            from .state import StateStore
            with StateStore(config.database_path).transaction() as state:
                if state.execute("PRAGMA table_info(review_changes)").fetchone():
                    state.executemany("DELETE FROM review_changes WHERE asset_id=?",
                                      ((asset.asset_id,) for asset in rows))
        _move_files(directory, manifest, plan, fault)
    if not _audit_exists(users, "client_deleted", folder.name):
        _audit(
            users, actor, "client_deleted", folder.name, manifest.client,
            manifest.key, len(manifest.files), fault=fault, recovered=True,
        )
    if not _audit_exists(users, "client_restored", folder.name):
        _audit(
            users, actor, "client_restored", folder.name, manifest.client,
            manifest.key, len(manifest.files), fault=fault,
        )
    (folder / MANIFEST_NAME).unlink()
    sync_directory(folder)
    _fault(fault, "after-manifest-removal")
    leftovers = sorted(path.name for path in folder.iterdir())
    if leftovers:
        raise StateError(
            f"All client files were restored. Inspect and remove {folder}. "
            f"Leftover files: {', '.join(leftovers)}."
        )
    folder.rmdir()
    sync_directory(directory / ARCHIVE_DIRECTORY)
    return folder.name
