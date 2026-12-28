"""Administrator backups, verification, retention and atomic restore.

A backup is one private directory holding online SQLite copies of every state
database, the configuration file and an optional set of referenced secret
files. The manifest records sizes and hashes so a restore can prove what it is
about to write. Downloads are built on demand from the verified directory.
"""

from __future__ import annotations

import gzip
import hashlib
import io
import json
import os
import re
import secrets
import shutil
import sqlite3
import stat
import sys
import tarfile
import tempfile
import tomllib
import zlib
from contextlib import ExitStack, closing, contextmanager
from dataclasses import dataclass, field, replace
from datetime import datetime, timedelta, timezone
from pathlib import Path, PurePosixPath, PureWindowsPath
from typing import BinaryIO

from . import backup_managed as managed
from . import backup_managed_payload as managed_payload
from . import backup_restore as folders
from . import restore_marker, shodan_internetdb
from .client_archive import ARCHIVE_DIRECTORY
from .config import AppConfig, load_config, state_database_path
from .errors import CVEBeaconError, StateError
from .locking import (
    DASHBOARD_LOCK_CONFLICT_EXIT,
    OperationLock,
    RunInProgress,
    dashboard_job_id,
)
from .private_storage import private_directory, private_file
from .publication import PublicationTimeout, replace_file, retry_windows
from .snapshot import (
    SnapshotError,
    copy_sqlite,
    digest,
    logical_digest,
    sync_directory as _sync_directory,
    sync_file,
)
from .watch.channels import SecretRef

BACKUP_MANIFEST = "manifest.json"
BACKUP_ID = re.compile(r"[0-9]{8}T[0-9]{6}Z(?:-[0-9]{1,4})?")
MAX_MANIFEST = 8 * 1024 * 1024
MAX_ENTRIES = 20000
MAX_DATABASES = 1000
STAGING_FILE = re.compile(r"\.backup-(?:db|config|secret)-[a-z0-9_]{8}")
HASH = re.compile(r"[0-9a-f]{64}")
DATABASE_FILE = re.compile(r"[0-9]{1,4}\.db")
COMPRESSED_FILE = re.compile(r"[0-9]{1,4}\.db\.gz")
ENCODING_FIELDS = {"encoding", "uncompressed_size", "uncompressed_sha256"}
MANAGED_BASELINE_REASON = "the managed files were not copied before the backup ended"
MANAGED_FAILED_REASON = "the managed files could not be copied"
RESIDUAL_HINT = "some managed files could not be removed and remain in the backup folder"
SKIPPED_HINT = (
    "copy the configured inventory file, CA files, web-fingerprints/ and "
    "custom snapshot files separately"
)


class BackupError(CVEBeaconError):
    pass


class BackupBusy(BackupError):
    """A backup operation could not take the shared run lock."""


@dataclass(frozen=True)
class Backup:
    id: str
    path: Path
    created_at: str | None = None
    created_by: str | None = None
    total_size: int = 0
    databases: int = 0
    include_secrets: bool = False
    managed: str = "not included"
    managed_reason: str | None = None
    excluded: int = 0
    schema_versions: dict = field(default_factory=dict)
    valid: bool = True
    error: str | None = None
    managed_residual: bool = False
    restore_preview: str | None = None
    state_path: Path | None = None
    has_managed_files: bool = False
    state_size: int | None = None
    compressed: bool = False

    @property
    def size_label(self) -> str:
        value = float(self.total_size)
        for unit in ("B", "KiB", "MiB", "GiB"):
            if value < 1024 or unit == "GiB":
                return f"{value:.0f} {unit}" if unit == "B" else f"{value:.1f} {unit}"
            value /= 1024
        return f"{self.total_size} B"


def backup_root(config: AppConfig) -> Path:
    pending = folders.pending_restore(config)
    if pending and "store" in pending:
        return Path(pending["store"])
    root = Path(config.backup.directory or config.database_path.parent / "backups")
    data = config.database_path.parent.resolve()
    resolved = root.resolve()
    if resolved.is_relative_to(data / folders.KEPT):
        raise BackupError("the backup directory must be outside restore-kept")
    if any(resolved.is_relative_to(data / role) or root.absolute().is_relative_to(data / role)
           for role in folders.ROOTS):
        raise BackupError("the backup directory must be outside the managed folders")
    return root


def jobs_database(config: AppConfig) -> Path:
    return Path(config.database_path).parent / "dashboard-jobs" / "dashboard-jobs.db"


def _current_schemas() -> dict[str, int]:
    # User and job stores have no schema-version constant; their manifest
    # values remain informational until one exists.
    from .state import SCHEMA_VERSION as state_schema
    from .watch.store import SCHEMA_VERSION as watch_schema

    return {"state": state_schema, "watch": watch_schema}


def _schema_version(path: Path, role: str | None) -> int | None:
    try:
        with closing(sqlite3.connect(str(path.as_uri()) + "?mode=ro", uri=True, timeout=30)) as db:
            tables = {
                row[0]
                for row in db.execute(
                    "SELECT name FROM sqlite_master WHERE type='table'"
                )
            }
            value = None
            if role == "state" and "schema_info" in tables:
                row = db.execute("SELECT version FROM schema_info").fetchone()
                value = row[0] if row else None
            elif role == "watch" and "watch_meta" in tables:
                row = db.execute(
                    "SELECT value FROM watch_meta WHERE key='schema_version'"
                ).fetchone()
                value = row[0] if row else None
            elif "schema_info" in tables:
                row = db.execute("SELECT version FROM schema_info").fetchone()
                value = row[0] if row else None
            elif "watch_meta" in tables:
                row = db.execute(
                    "SELECT value FROM watch_meta WHERE key='schema_version'"
                ).fetchone()
                value = row[0] if row else None
            if value is None:
                value = db.execute("PRAGMA user_version").fetchone()[0] or None
    except (sqlite3.Error, OSError, ValueError) as exc:
        raise BackupError(f"cannot read a state database schema version ({type(exc).__name__})") from None
    if value is None:
        return None
    try:
        version = int(value)
    except (TypeError, ValueError):
        raise BackupError("invalid state database schema version") from None
    return version if version > 0 else None


def _configured_databases(config: AppConfig) -> list[tuple[Path, str | None]]:
    return [
        (Path(config.database_path), "state"),
        (Path(config.watch.database), "watch"),
        (Path(config.watch.users_database), "users"),
        (jobs_database(config), "jobs"),
    ]


def _file_identity(descriptor):
    info = os.fstat(descriptor)
    return info.st_dev, info.st_ino


def _check_staging(path, identity, protected=()):
    info = path.lstat()
    if (path in protected or not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
            or managed.client_archive._reparse(info) or not info.st_ino
            or (info.st_dev, info.st_ino) != identity):
        raise BackupError(f"Staged file cannot be identified safely. Inspect {path}")


def _remove_staging(path, identity, protected=()):
    try:
        _check_staging(path, identity, protected)
        path.unlink()
    except FileNotFoundError:
        pass


def _sqlite_files(root: Path, excluded) -> set[Path]:
    result: set[Path] = set()
    try:
        root = root.resolve(strict=True)
    except OSError:
        return result
    managed_folders = {root / name for name in (*folders.ROOTS, folders.KEPT)}
    count = 0
    for parent, directories, files in os.walk(root, followlinks=False):
        here = Path(parent)
        directories[:] = [
            name for name in directories
            if here / name not in managed_folders
            and not (here / name).is_symlink()
            and not _inside((here / name).resolve(), excluded)
            and not _backup_store(here / name)
        ]
        for name in directories + files:
            count += 1
            if count > MAX_ENTRIES:
                raise BackupError("data directory exceeds the backup entry limit")
        for name in files:
            path = here / name
            if STAGING_FILE.fullmatch(name):
                continue
            if path.is_symlink() or _inside(path.resolve(), excluded):
                continue
            try:
                if path.stat().st_size == 0:
                    continue
                with path.open("rb") as stream:
                    header = stream.read(16)
            except OSError:
                continue
            if header == b"SQLite format 3\x00":
                result.add(path.resolve())
    return result


def _inside(path: Path, directory: Path) -> bool:
    try:
        path.relative_to(directory)
    except ValueError:
        return False
    return True


def _secret_files(config: AppConfig, extra=()) -> dict[Path, list[str]]:
    """Resolve referenced secret files once per target path."""
    result: dict[Path, list[str]] = {}

    def add(path, reference):
        target = Path(path).expanduser()
        result.setdefault(target, []).append(reference)

    if config.sources.nvd_api_key_file is not None:
        add(config.sources.nvd_api_key_file, "sources.nvd_api_key_file")
    if config.sources.vulncheck_api_key_file is not None:
        add(config.sources.vulncheck_api_key_file, "sources.vulncheck_api_key_file")
    if config.sources.shodan_api_key_file is not None:
        add(config.sources.shodan_api_key_file, "sources.shodan_api_key_file")
    for channel in config.watch.channels:
        for key, value in channel.options.items():
            if isinstance(value, SecretRef) and value.file is not None:
                add(value.file, f"watch.channels.{channel.name}.{key}")
    for path in extra:
        add(path, "restore-target")
    return {path: list(dict.fromkeys(references)) for path, references in result.items()}


def _backup_store(path: Path) -> bool:
    """Identify a backup directory by name, layout or manifest identity."""
    if BACKUP_ID.fullmatch(path.name):
        return True
    folded = path.name.casefold()
    if folded in {"backup", "backups"} or folded.startswith(("backup-", "backups-")):
        return True
    try:
        names = {entry.name for entry in path.iterdir()}
    except OSError:
        return False
    return BACKUP_MANIFEST in names or (
        "config.toml" in names and any(DATABASE_FILE.fullmatch(name) for name in names)
    )


def _file_size(path: Path) -> int:
    try:
        details = path.lstat()
    except OSError:
        raise BackupError("a backup file disappeared during creation") from None
    if not stat.S_ISREG(details.st_mode):
        raise BackupError("backup files must be regular files")
    return details.st_size


def _saved(destination: Path, identifier: str) -> Backup | None:
    """Return what the folder holds, or None when no manifest was written."""
    try:
        (destination / BACKUP_MANIFEST).lstat()
    except FileNotFoundError:
        return None
    except OSError:
        pass
    try:
        saved = _backup(identifier, destination, _load_manifest(destination))
    except Exception:
        return Backup(identifier, destination, valid=False)
    if saved.managed == "failed":
        saved = replace(saved, managed_residual=_remove_managed_blobs(destination))
    return saved


def _remove_managed_blobs(destination: Path) -> bool:
    """Remove managed copies that no manifest lists. Report whether any remain."""
    residual = False
    try:
        for path in destination.iterdir():
            if re.fullmatch(r"m[0-9]{6}\.bin", path.name):
                try:
                    path.unlink()
                except OSError:
                    residual = True
    except OSError:
        return True
    return residual


def _unfinished(config, saved: Backup, why: str) -> str:
    """Name a backup that exists although its creation did not end normally."""
    if saved.valid:
        reason = f": {saved.managed_reason}" if saved.managed_reason else ""
        text = f"backup {saved.id} was saved (managed data {saved.managed}{reason}), but {why}"
    else:
        text = f"backup {saved.id} may have been saved, but {why}"
    if saved.managed_residual:
        text += f"; {RESIDUAL_HINT}"
    return text + "; run " + restore_marker.command(config, "backup", "verify", saved.id)


def _managed_failure(exc: Exception) -> dict:
    reason = MANAGED_FAILED_REASON
    if isinstance(exc, managed.ManagedSourceError):
        reason = str(exc)
        if len(reason) > 256:
            reason = reason.partition(". ")[0]  # Omit long recovery commands in the manifest.
    elif isinstance(exc, BackupError) and "size limit" in str(exc):
        reason = "the managed files did not fit in the backup manifest"
    if not reason or len(reason) > 256 or not reason.isprintable():
        reason = MANAGED_FAILED_REASON
    return {"status": "failed", "reason": reason}


@dataclass
class _Publication:
    saved: Backup | None = None
    stage: str = "checking"
    result: dict = field(default_factory=dict)
    temporary: list[Path] = field(default_factory=list)
    undone: str = ""
    expanded: _StagedFile | None = None
    encoded: tuple | None = None


def _exclusive_directory(path):
    if os.name == "nt":
        from .windows_private import private_directory as windows_directory
        windows_directory(path, owner_only=True, exclusive=True)
    else:
        path.mkdir(mode=0o700)


def _reserve(config, root):
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    kept = config.database_path.parent / folders.KEPT
    suffix = max((_backup_order(p.name)[1] for directory in (root, kept)
                  if directory.is_dir() and not directory.is_symlink()
                  for p in directory.glob(stamp + "*") if BACKUP_ID.fullmatch(p.name)), default=-1)
    while suffix < 9999:
        suffix += 1
        path = root / (stamp if not suffix else f"{stamp}-{suffix}")
        try:
            _exclusive_directory(path)
        except FileExistsError:
            continue
        return path
    raise BackupError(f"No backup identifier available in {root} for {stamp}")


def _private_backup_directory(path, *, create):
    try:
        private_directory(path, owner_only=True, create=create)
    except StateError:
        advice = "" if create else " Inspect the old validation folder before removing it."
        raise BackupError(f"{path} must be a real folder with owner-only access for the "
                          f"CVEBeacon account.{advice}") from None


def _check_old_validation_folders(config):
    base = config.config_path.parent
    for path in base.glob(".backup-validate-*"):
        if (re.fullmatch(r"\.backup-validate-[a-z0-9_]{8}", path.name)
                and managed._directory_chain(path)
                and all(p.name.isdecimal() and p.is_file() and not p.is_symlink() for p in path.iterdir())):
            _private_backup_directory(path, create=False)


def _gzip_budget(size):
    # Allow for incompressible data, deflate blocks and the gzip wrapper.
    return size + size // 100 + 1024


def _compress_state(plain, row):
    if not row["schema"] or _history_size(plain) != (row["schema"], row["size"]):
        raise BackupError("Cannot compress scan history with an invalid schema version or size.")
    path = plain.with_suffix(".db.gz")
    _require_space((path.parent, _gzip_budget(row["size"])))
    with os.fdopen(private_file(path, create=True, exclusive=True), "wb") as output:
        identity = _file_identity(output.fileno())
        with gzip.GzipFile(filename="", mode="wb", fileobj=output, compresslevel=1, mtime=0) as writer:
            with os.fdopen(_open_copy_source(plain), "rb") as stream:
                shutil.copyfileobj(stream, writer, 1024 * 1024)
        output.flush()
        os.fsync(output.fileno())
    _check_staging(path, identity)
    signature = managed_payload._signature(path.lstat())
    row.update(backup=path.name, encoding="gzip", uncompressed_size=row["size"],
               uncompressed_sha256=row["sha256"], size=signature[2], sha256=digest(path))
    with _gzip_input(path, row, signature) as stream:
        _decode(stream, row, None)
    plain.unlink()
    return path, signature


def _create(config: AppConfig, *, include_secrets: bool, created_by: str,
            extra_databases=(), extra_secret_paths=(),
            include_managed: bool = True, compress_state=False, publication=None) -> Backup:
    root = backup_root(config)
    _private_backup_directory(root, create=True)
    destination = _reserve(config, root)
    identifier = destination.name
    root = root.resolve()
    created_at = datetime.now(timezone.utc).isoformat(timespec="seconds")
    entries: list[dict] = []
    files: list[dict] = []
    schema_versions: dict[str, int | None] = {}
    encoded = None
    saved = None
    configured = _configured_databases(config)
    seen: set[Path] = set()
    try:
        targets: list[tuple[Path, str | None]] = []
        for path, role in configured:
            path = path.expanduser().resolve()
            if path in seen:
                continue
            seen.add(path)
            targets.append((path, role))
        data = Path(config.database_path).parent
        for path in sorted(_sqlite_files(data, root)):
            if path in seen:
                continue
            seen.add(path)
            targets.append((path, None))
        for path in extra_databases:
            path = Path(path).expanduser().resolve()
            if path in seen:
                continue
            seen.add(path)
            targets.append((path, None))
        targets.sort(key=lambda item: str(item[0]))
        if len(targets) > MAX_DATABASES:
            raise BackupError("data directory has too many databases for one backup")
        if compress_state and config.database_path.is_file():
            _, size = _history_size(config.database_path)
            other = sum(_snapshot_size(p) for p, role in targets if role != "state")
            if include_secrets:
                other += sum(_live_size(p) for p in _secret_files(config) if not p.is_symlink())
            _require_space((root, size + _gzip_budget(size) + other + _live_size(config.config_path)))
        for index, (path, role) in enumerate(targets):
            exists = path.is_file() and not path.is_symlink()
            entry = {
                "path": str(path),
                "role": role,
                "exists": exists,
                "schema": None,
            }
            if exists:
                name = f"{index}.db"
                target = destination / name
                os.close(private_file(target, create=True, exclusive=True))
                _at(target, copy_sqlite, path, target)
                _normalize_sqlite_copy(target)
                schema = _schema_version(target, role)
                entry.update(
                    backup=name,
                    size=_file_size(target),
                    sha256=digest(target),
                    logical_sha256=logical_digest(target),
                    mode=stat.S_IMODE(path.stat().st_mode),
                    schema=schema,
                )
                if role is not None:
                    schema_versions[role] = schema
                if compress_state and role == "state":
                    encoded = _compress_state(target, entry)
                    files.append(dict(name=entry["backup"], size=entry["size"], sha256=entry["sha256"]))
                else:
                    files.append(_file_row(name, target))
            elif path.exists():
                raise BackupError("a configured state database is not a regular file")
            entries.append(entry)
        config_target = destination / "config.toml"
        os.close(private_file(config_target, create=True, exclusive=True))
        shutil.copyfile(config.config_path, config_target)
        config_target.chmod(0o600)
        sync_file(config_target)
        config_entry = {
            "source": str(Path(config.config_path)),
            "name": "config.toml",
            "size": _file_size(config_target),
            "sha256": digest(config_target),
            "mode": stat.S_IMODE(Path(config.config_path).stat().st_mode),
        }
        files.append(_file_row("config.toml", config_target))
        secret_entries: list[dict] = []
        skipped_secrets: list[str] = []
        secrets_directory = False
        if include_secrets:
            secret_targets = _secret_files(config, extra_secret_paths)
            for index, (path, references) in enumerate(sorted(secret_targets.items(), key=lambda item: str(item[0]))):
                path = path.expanduser()
                if path.is_symlink() or not path.is_file():
                    skipped_secrets.extend(references)
                    continue
                name = f"secrets/{index}"
                target = destination / name
                private_directory(target.parent, owner_only=True)
                secrets_directory = True
                os.close(private_file(target, create=True, exclusive=True))
                shutil.copyfile(path, target)
                target.chmod(0o600)
                sync_file(target)
                secret_entries.append({
                    "reference": references[0],
                    "references": references,
                    "path": str(path.resolve()),
                    "file": name,
                    "size": _file_size(target),
                    "sha256": digest(target),
                    "mode": stat.S_IMODE(path.stat().st_mode),
                })
                files.append(_file_row(name, target))
        def build_manifest(version, managed_section=None, manifest_files=None):
            rows = list(files if manifest_files is None else manifest_files)
            value = {
                "version": 3 if encoded else version,
                "id": identifier,
                "created_at": created_at,
                "created_by": created_by,
                "include_secrets": include_secrets,
                "schema_versions": schema_versions,
                "databases": entries,
                "config": config_entry,
                "secrets": secret_entries,
                "skipped_secrets": skipped_secrets,
                "files": rows,
                "total_size": sum(item["size"] for item in rows),
            }
            if managed_section is not None:
                value["managed"] = managed_section
            return value

        def sync():
            _sync_directory(destination)
            _sync_directory(root)

        if secrets_directory:
            _sync_directory(destination / "secrets")
        _sync_directory(destination)
        if encoded:
            _unchanged(*encoded)
        manifest_error = None
        if not include_managed:
            _write_manifest(destination, build_manifest(1))
        else:
            # Save the databases first. Nothing below may remove them again.
            _write_manifest(destination, build_manifest(
                2, {"status": "failed", "reason": MANAGED_BASELINE_REASON}))
            sync()
            try:
                if encoded:
                    _require_space((root, sum(item.size for item in managed.enumerate_sources(config).files)))
                section = managed_payload.stage(config, destination)
                managed_payload.verify(config, destination, section)
                manifest = build_manifest(2, section, [*files, *(
                    {"name": row["name"], "size": row["size"], "sha256": row["sha256"]}
                    for row in section["files"]
                )])
                _encode_manifest(manifest)
                _sync_directory(destination)
            except Exception as exc:
                manifest = build_manifest(2, _managed_failure(exc))
            try:
                _write_manifest(destination, manifest)
            except Exception as exc:
                manifest_error = f"Could not replace {destination / BACKUP_MANIFEST} ({_detail(exc)})"
        sync()
        if encoded:
            _unchanged(*encoded)
        saved = _saved(destination, identifier)
        if saved is None or not saved.valid:
            raise BackupError("backup manifest is unreadable")
        if manifest_error and saved.managed == "failed":
            saved = replace(saved, managed_reason=f"{saved.managed_reason}. {manifest_error}")
    except BaseException:
        saved = _saved(destination, identifier)
        if saved is None:
            shutil.rmtree(destination, ignore_errors=True)
        raise
    finally:
        if publication is not None:
            publication.saved = saved
    return saved


def _file_row(name: str, path: Path) -> dict:
    return {"name": name, "size": _file_size(path), "sha256": digest(path)}


def _normalize_sqlite_copy(path: Path) -> None:
    """Checkpoint a copy so the backup is one self-contained file."""
    try:
        with closing(sqlite3.connect(path)) as db:
            mode = db.execute("PRAGMA journal_mode=DELETE").fetchone()[0]
    except sqlite3.Error as exc:
        raise BackupError(f"cannot finalize a SQLite snapshot ({type(exc).__name__})") from None
    if str(mode).casefold() != "delete":
        raise BackupError("cannot finalize a SQLite snapshot")
    for suffix in ("-wal", "-shm", "-journal"):
        Path(str(path) + suffix).unlink(missing_ok=True)
    sync_file(path)


def _encode_manifest(manifest: dict) -> bytes:
    raw = json.dumps(manifest, ensure_ascii=True, sort_keys=True).encode("utf-8")
    if len(raw) > MAX_MANIFEST:
        raise BackupError("backup manifest exceeds the size limit")
    return raw


def _write_manifest(destination: Path, manifest: dict) -> None:
    raw = _encode_manifest(manifest)
    temporary = destination / ".manifest-completing"
    descriptor = private_file(temporary, create=True, exclusive=True)
    try:
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
        replace_file(temporary, destination / BACKUP_MANIFEST)
    finally:
        try:
            temporary.unlink()
        except OSError:
            pass


def _backup(identifier: str, path: Path, manifest: dict) -> Backup:
    states = [row for row in manifest["databases"] if row.get("role") == "state"]
    section = manifest.get("managed")
    managed_status = "not included"
    managed_reason = None
    excluded = 0
    if isinstance(section, dict):
        if section.get("status") == "failed":
            managed_status = "failed"
            managed_reason = section.get("reason")
        else:
            managed_status = "included"
            value = section.get("excluded")
            if type(value) is int and value > 0:
                excluded = value
    return Backup(
        id=identifier,
        path=path,
        created_at=manifest.get("created_at"),
        created_by=manifest.get("created_by"),
        total_size=int(manifest.get("total_size") or 0),
        databases=sum(1 for row in manifest.get("databases") or () if row.get("exists")),
        include_secrets=bool(manifest.get("include_secrets")),
        managed=managed_status,
        managed_reason=managed_reason,
        excluded=excluded,
        schema_versions={key: value for key, value in (manifest.get("schema_versions") or {}).items()
                         if type(value) is int},
        state_path=Path(states[0]["path"]) if states else None,
        state_size=(states[0].get("uncompressed_size", states[0]["size"])
                    if len(states) == 1 and states[0]["exists"] else None),
        compressed=manifest["version"] == 3,
        has_managed_files=bool(section and section.get("files")),
    )


def backup_path(config: AppConfig, backup_id: str) -> Path:
    if not isinstance(backup_id, str) or not BACKUP_ID.fullmatch(backup_id):
        raise BackupError("invalid backup identifier")
    root = backup_root(config)
    path = root / backup_id
    if path.is_symlink() or not path.is_dir():
        raise BackupError(f"backup not found in {root}. On a new server, use backup import with the copied ID folder.")
    if path.resolve().parent != root.resolve():
        raise BackupError("invalid backup location")
    return path


def _backup_id_time(name: str) -> str | None:
    try:
        return datetime.strptime(name.split("-", 1)[0], "%Y%m%dT%H%M%SZ").replace(tzinfo=timezone.utc).isoformat(timespec="seconds")
    except ValueError:
        return None


def _backup_order(name: str) -> tuple[str, int]:
    stamp, _, suffix = name.partition("-")
    return stamp, int(suffix) if suffix else 0


def list_backups(config: AppConfig, *, page=False, preview_id=None) -> list[Backup]:
    root = backup_root(config)
    if not root.is_dir() or root.is_symlink():
        return []
    result = []
    try:
        names = sorted(
            (path.name for path in root.iterdir()
             if path.is_dir() and not path.is_symlink()
             and BACKUP_ID.fullmatch(path.name)),
            key=_backup_order, reverse=True,
        )
    except OSError:
        raise BackupError("cannot read the backup directory") from None
    for name in names:
        try:
            # A process can stop after reserving the ID but before publishing any manifest.
            (root / name / BACKUP_MANIFEST).lstat()
            manifest = _load_manifest(root / name, summary_only=page and name != preview_id)
        except FileNotFoundError:
            continue
        except (BackupError, OSError) as exc:
            error = str(exc) if isinstance(exc, BackupError) else "backup manifest is unreadable"
            result.append(Backup(name, root / name, created_at=_backup_id_time(name),
                                 valid=False, error=error))
            continue
        item = _backup(name, root / name, manifest)
        if name == preview_id:
            pending = folders.pending_restore(config) or {}
            include = pending.get("backup") != name or pending["managed"]
            item = replace(item, restore_preview=_preview(config, manifest, include, dashboard=True))
        result.append(item)
    return result


def _read_manifest(path: Path) -> dict:
    try:
        descriptor = private_file(path, readonly=True, owner_only=False)
    except (OSError, CVEBeaconError):
        raise BackupError("backup manifest is unreadable") from None
    try:
        with os.fdopen(descriptor, "rb") as stream:
            raw = stream.read(MAX_MANIFEST + 1)
    except OSError:
        raise BackupError("backup manifest is unreadable") from None
    if len(raw) > MAX_MANIFEST:
        raise BackupError("backup manifest exceeds the size limit")
    try:
        value = json.loads(raw, object_pairs_hook=_unique_pairs)
    except (ValueError, UnicodeError, RecursionError):
        raise BackupError("backup manifest is not valid JSON") from None
    if not isinstance(value, dict):
        raise BackupError("invalid backup manifest")
    return value


def _unique_pairs(items):
    result = {}
    for key, value in items:
        if key in result:
            raise ValueError("duplicate key")
        result[key] = value
    return result


def _absolute_backup_path(value):
    if not isinstance(value, str):
        return False
    if Path(value).is_absolute():
        return True
    if PureWindowsPath(value).is_absolute() or PurePosixPath(value).is_absolute():
        raise BackupError("This backup was made on another operating system. Restore it on the "
                          "original operating system with the same configured paths. "
                          "--no-managed does not translate database paths.")
    return False


def _load_manifest(source: Path, *, summary_only=False, importing=False) -> dict:
    manifest = _read_manifest(source / BACKUP_MANIFEST)
    archived = manifest.get("archived") is True
    if archived and not importing:
        raise BackupError("Move the unpacked download outside the store and use backup import with its ID folder.")

    def valid_path(value, exported):
        return (isinstance(value, str) and value == exported) if archived else _absolute_backup_path(value)

    version = manifest.get("version")
    if type(version) is not int or version not in (1, 2, 3) or manifest.get("id") != source.name:
        raise BackupError("invalid backup manifest version or identity")
    if version == 1 and "managed" in manifest:
        raise BackupError("invalid backup manifest managed data section")
    if version == 2 and "managed" not in manifest:
        raise BackupError("invalid backup manifest managed data section")
    created_at = manifest.get("created_at")
    try:
        datetime.fromisoformat(created_at)
    except (TypeError, ValueError):
        raise BackupError("invalid backup creation time") from None
    if not isinstance(manifest.get("created_by"), str) or not manifest["created_by"] or len(manifest["created_by"]) > 128:
        raise BackupError("invalid backup creator")
    if type(manifest.get("include_secrets")) is not bool:
        raise BackupError("invalid backup secret marker")
    databases = manifest.get("databases")
    if not isinstance(databases, list) or len(databases) > MAX_DATABASES:
        raise BackupError("invalid backup database list")
    seen_paths: set[str] = set()
    expected: dict[str, tuple[int, str]] = {}
    schema_versions = {}
    compressed = False
    for index, row in enumerate(databases):
        if not isinstance(row, dict):
            raise BackupError("invalid backup database entry")
        path = row.get("path")
        exported = row.get("backup") if row.get("exists") else f"absent-{index}.db"
        if not valid_path(path, exported) or path in seen_paths:
            raise BackupError("invalid backup database path")
        seen_paths.add(path)
        if type(row.get("exists")) is not bool:
            raise BackupError("invalid backup database existence marker")
        if (version == 3 or importing) and ("role" not in row or "schema" not in row):
            raise BackupError("missing backup database role or schema")
        role = row.get("role")
        if role is not None and (not isinstance(role, str) or role not in {"state", "watch", "users", "jobs"}):
            raise BackupError("invalid backup database role")
        schema = row.get("schema")
        if schema is not None and (type(schema) is not int or schema < 0):
            raise BackupError("invalid backup database schema")
        encoded = version == 3 and role == "state"
        if encoded:
            if (compressed or not row["exists"] or row.get("encoding") != "gzip" or not schema or not row.get("size")
                    or not _valid_size(row.get("uncompressed_size")) or not row["uncompressed_size"]
                    or not _valid_hash(row.get("uncompressed_sha256"))
                    or type(row.get("mode")) is not int or not 0 <= row["mode"] <= 0o7777):
                raise BackupError("invalid compressed state database entry")
            compressed = True
        elif ENCODING_FIELDS.intersection(row):
            raise BackupError("unexpected backup database encoding")
        if row["exists"]:
            name = row.get("backup")
            pattern = COMPRESSED_FILE if encoded else DATABASE_FILE
            if not isinstance(name, str) or not pattern.fullmatch(name) or name in expected:
                raise BackupError("invalid backup database filename")
            if not _valid_size(row.get("size")) or not _valid_hash(row.get("sha256")) or not _valid_hash(row.get("logical_sha256")):
                raise BackupError("invalid backup database checksum")
            if type(row.get("mode")) is not int:
                raise BackupError("invalid backup database mode")
            expected[name] = (row["size"], row["sha256"])
            if role is not None:
                schema_versions[role] = schema
    if version == 3 and not compressed:
        raise BackupError("missing compressed state database entry")
    config_row = manifest.get("config")
    if not isinstance(config_row, dict) or config_row.get("name") != "config.toml":
        raise BackupError("invalid backup configuration entry")
    if not _valid_size(config_row.get("size")) or not _valid_hash(config_row.get("sha256")):
        raise BackupError("invalid backup configuration checksum")
    if type(config_row.get("mode")) is not int:
        raise BackupError("invalid backup configuration mode")
    if not valid_path(config_row.get("source"), "config.toml"):
        raise BackupError("invalid backup configuration path")
    expected["config.toml"] = (config_row["size"], config_row["sha256"])
    secrets = manifest.get("secrets")
    if not isinstance(secrets, list) or (secrets and not manifest["include_secrets"]):
        raise BackupError("invalid backup secret list")
    for row in secrets:
        if not isinstance(row, dict):
            raise BackupError("invalid backup secret entry")
        name = row.get("file")
        if not isinstance(name, str) or not re.fullmatch(r"secrets/[0-9]{1,4}", name) or name in expected:
            raise BackupError("invalid backup secret filename")
        if not isinstance(row.get("reference"), str) or not row["reference"]:
            raise BackupError("invalid backup secret reference")
        references = row.get("references", [row["reference"]])
        if (not isinstance(references, list) or not references
                or any(not isinstance(item, str) or not item for item in references)
                or references[0] != row["reference"]):
            raise BackupError("invalid backup secret references")
        if not valid_path(row.get("path"), name):
            raise BackupError("invalid backup secret path")
        if not _valid_size(row.get("size")) or not _valid_hash(row.get("sha256")) or type(row.get("mode")) is not int:
            raise BackupError("invalid backup secret checksum")
        expected[name] = (row["size"], row["sha256"])
    if manifest.get("schema_versions") != schema_versions:
        raise BackupError("backup schema versions do not match its databases")
    files = manifest.get("files")
    if not isinstance(files, list) or not files:
        raise BackupError("invalid backup file list")
    if compressed:
        if not _valid_size(manifest.get("total_size")) or any(
                v is not None and type(v) is not int for v in manifest["schema_versions"].values()):
            raise BackupError("invalid compressed backup size or schema version")
        if any(isinstance(item, dict) and ENCODING_FIELDS.intersection(item)
               for item in (config_row, *secrets, *files)):
            raise BackupError("unexpected backup file encoding")
    if summary_only and version == 2:
        section = manifest["managed"]
        if isinstance(section, dict) and section.get("status") == "included":
            # The table needs only status and totals. Check every row on selection,
            # verification, download, restore and prune.
            rows = section.get("files")
            try:
                if (isinstance(rows, list) and len(rows) <= managed.MAX_ENTRIES
                        and len(files) == len(expected) + len(rows)
                        and type(section["excluded"]) is int and 0 <= section["excluded"] <= managed.MAX_ENTRIES
                        and _valid_size(manifest["total_size"])
                        and sum(row["size"] for row in files) == manifest["total_size"]):
                    return manifest
            except (TypeError, KeyError):
                pass
            raise BackupError("invalid backup managed data totals")
    if "managed" in manifest:
        try:
            managed_expected = managed_payload.validate_section(manifest["managed"])
        except (CVEBeaconError, ValueError, TypeError):
            raise BackupError("invalid backup managed data section") from None
        for name, checksum in managed_expected.items():
            if name in expected:
                raise BackupError("invalid backup file name")
            expected[name] = checksum
    listed: dict[str, tuple[int, str]] = {}
    total = 0
    for row in files:
        if not isinstance(row, dict):
            raise BackupError("invalid backup file entry")
        name = row.get("name")
        if not isinstance(name, str) or name in listed:
            raise BackupError("invalid backup file name")
        if not _valid_size(row.get("size")) or not _valid_hash(row.get("sha256")):
            raise BackupError("invalid backup file checksum")
        listed[name] = (row["size"], row["sha256"])
        total += row["size"]
    if listed != expected or total != manifest.get("total_size"):
        raise BackupError("backup file list does not match its content")
    return manifest


def _valid_size(value) -> bool:
    return type(value) is int and value >= 0


def _valid_hash(value) -> bool:
    return isinstance(value, str) and HASH.fullmatch(value) is not None


def _require_space(*costs, restoring_managed=False):
    """Add persistent costs per disk. Only one temporary journal is in use at a time."""
    disks = {}
    for directory, size, *journal in costs:
        device, free = _volume(directory)
        if free is None:
            raise BackupError(f"Cannot check free space in {directory}. Check the folder permissions.")
        previous, total, peak = disks.get(device, (free, 0, 0))
        total += size
        peak = max([peak, *journal])
        disks[device] = min(previous, free), total, peak
        if min(previous, free) < total + peak:
            hint = " To keep the current managed folders, retry with --no-managed." if restoring_managed else ""
            raise BackupError(f"Not enough free space in {directory}. At least {total + peak} bytes must be free.{hint}")


def _decode(stream, row, output):
    """Accept exactly one complete gzip member, including its CRC and trailer."""
    decoder = zlib.decompressobj(16 + zlib.MAX_WBITS)
    remaining = row["uncompressed_size"]
    checksum = hashlib.sha256()
    try:
        while chunk := decoder.unconsumed_tail or stream.read(128 * 1024):
            plain = decoder.decompress(chunk, min(1024 * 1024, remaining + 1))
            if decoder.unused_data:
                raise BackupError("extra data after the gzip state database")
            remaining -= len(plain)
            if remaining < 0:
                raise BackupError("expanded state database exceeds the recorded size")
            checksum.update(plain)
            if output is not None:
                output.write(plain)
    except zlib.error:
        raise BackupError("damaged gzip state database") from None
    if not decoder.eof:
        raise BackupError("incomplete gzip state database")
    if remaining:
        raise BackupError("expanded state database size differs")
    if checksum.hexdigest() != row["uncompressed_sha256"]:
        raise BackupError("expanded state database checksum differs")


def _unchanged(path, signature):
    if managed_payload._signature(path.lstat()) != signature:
        raise BackupError(f"compressed state database changed: {path.name}")


@contextmanager
def _gzip_input(path, row, signature=None):
    try:
        descriptor = _open_copy_source(path)
    except StateError:
        raise BackupError("compressed state database must be a regular file with owner-only permissions") from None
    with os.fdopen(descriptor, "rb") as stream:
        details = os.fstat(descriptor)
        current = managed_payload._signature(details)
        if signature and current != signature:
            raise BackupError("compressed state database changed before verification")
        if details.st_size != row["size"] or hashlib.file_digest(stream, "sha256").hexdigest() != row["sha256"]:
            raise BackupError("compressed state database checksum differs")
        _unchanged(path, current)
        stream.seek(0)
        yield stream
        _unchanged(path, current)


def _expand_state(path, row, signature, directory, cleanup):
    private_directory(directory, create=False)
    _require_space((directory, row["uncompressed_size"]))
    with _gzip_input(path, row, signature) as stream:
        descriptor, temporary = _staging_file(directory, ".backup-db-")
        with os.fdopen(descriptor, "wb") as output:
            identity = _file_identity(descriptor)
            cleanup.callback(_remove_staging, temporary, identity)
            _decode(stream, row, output)
            output.flush()
            os.fsync(descriptor)
    _check_staging(temporary, identity)
    _sync_directory(directory)
    return temporary, identity


def _verify_database(path, row):
    try:
        logical = logical_digest(path)
    except (SnapshotError, sqlite3.Error) as exc:
        raise BackupError(f"backup database is not a valid SQLite snapshot: {path} ({type(exc).__name__})") from None
    if logical != row["logical_sha256"]:
        raise BackupError(f"backup database content differs: {row['backup']}")
    if "encoding" in row:
        try:
            schema, size = _history_size(path)
        except (sqlite3.Error, ValueError):
            raise BackupError("invalid scan history schema in the compressed backup") from None
        if size != row["uncompressed_size"]:
            raise BackupError("scan history page count differs from the recorded size")
    else:
        schema = _schema_version(path, row["role"])
    if schema != row["schema"]:
        raise BackupError(f"backup database schema differs: {row['backup']}")


def _verify(config: AppConfig, backup_id: str, *, include_managed=True, restore=None, import_from=None) -> tuple[Backup, dict]:
    source = import_from or backup_path(config, backup_id)
    importing = import_from is not None
    try:
        manifest = _load_manifest(source, importing=importing)
    except BackupError as exc:
        if not importing:
            raise
        raise BackupError(f"{exc}. Use a complete, verified copy with the original ID folder name.") from None
    hint = ". Copy the whole ID folder again from a verified backup." if importing else ""
    managed_section = manifest.get("managed")
    managed_names = set()
    if isinstance(managed_section, dict) and managed_section.get("status") == "included":
        managed_names = {row["name"] for row in managed_section["files"]}
    encoded = None
    for row in manifest["files"]:
        if row["name"] in managed_names:
            continue
        path = source / row["name"]
        try:
            details = path.lstat()
        except FileNotFoundError:
            raise BackupError(f"backup file is missing: {path}{hint}") from None
        if not stat.S_ISREG(details.st_mode) or details.st_size != row["size"]:
            raise BackupError(f"backup file size differs: {row['name']}{hint}")
        if COMPRESSED_FILE.fullmatch(row["name"]):
            if details.st_nlink != 1 or managed.client_archive._reparse(details):
                raise BackupError("compressed state database must be a regular file without links")
            encoded = path, managed_payload._signature(details)
        elif digest(path) != row["sha256"]:
            raise BackupError(f"backup file checksum differs: {row['name']}{hint}")
    for row in manifest["databases"]:
        if row["exists"] and "encoding" not in row:
            _verify_database(source / row["backup"], row)
    if include_managed and managed_section is not None:
        try:
            managed_payload.verify(config, source, managed_section)
        except (CVEBeaconError, ValueError, TypeError) as exc:
            if importing:
                raise BackupError(f"Cannot verify managed files in {source}. Check owner-only permissions "
                                  "and use a complete, verified copy.") from None
            raise BackupError(
                f"backup managed data failed verification at {source}. {exc}. Restore the rest with --no-managed") from None
    if encoded:
        path, signature = encoded
        row = next(row for row in manifest["databases"] if row["role"] == "state")
        directory = config.database_path.parent if restore or importing else source.parent
        with ExitStack() as scratch:
            plain, identity = _expand_state(path, row, signature, directory, scratch)
            _verify_database(plain, row)
            _check_staging(plain, identity)
            if _file_size(plain) != row["uncompressed_size"] or digest(plain) != row["uncompressed_sha256"]:
                raise BackupError("staged state database size or checksum differs")
            _unchanged(path, signature)
            if restore:
                progress, cleanup = restore
                progress.expanded = _StagedFile("database", Path(row["path"]), plain, identity, "state")
                progress.encoded = encoded
                cleanup.enter_context(scratch.pop_all())
    return _backup(backup_id, source, manifest), manifest


def _refuse_newer(manifest: dict) -> None:
    current = _current_schemas()
    for role, value in manifest.get("schema_versions", {}).items():
        if role not in current or type(value) is not int:
            continue
        if value > current[role]:
            raise BackupError(
                f"backup {manifest['id']} uses a newer {role} schema "
                f"({value} > {current[role]}); upgrade CVEBeacon before restoring"
            )


@contextmanager
def _locked(config: AppConfig, operation: str):
    lock = OperationLock(config, operation)
    if not lock.acquire():
        raise BackupBusy(f"{operation.replace('-', ' ')} refused: {RunInProgress(lock.holder)}")
    try:
        yield
    finally:
        lock.release()


def _open_copy_source(path, *, owner_only=True):
    try:
        return retry_windows(private_file, path, readonly=True, owner_only=owner_only,
                             share_write=False, sharing_only=True)
    except PublicationTimeout:
        raise managed._in_use(path) from None


def _at(path, operation, *args, **kwargs):
    """Some file descriptor and SQLite operations omit the filename."""
    try:
        return operation(*args, **kwargs)
    except OSError as exc:
        if exc.filename is None:
            exc.filename = str(path)
        raise


def _detail(exc):
    if isinstance(exc, (BackupError, managed.ManagedSourceError)):
        return str(exc)
    if isinstance(exc, PublicationTimeout):
        return f"{exc.args[0]} ({exc.filename})" if exc.filename else str(exc)
    if isinstance(exc, OSError) and exc.strerror:
        # OSError quotes filenames with repr(), doubling Windows separators.
        text = str(exc)
        for path in (exc.filename, exc.filename2):
            if isinstance(path, str) and path.isprintable():
                text = text.replace(repr(path), path)
        return text
    return type(exc).__name__


def _failure(operation: str, exc: BaseException) -> BackupError:
    return BackupError(f"{operation} failed ({_detail(exc)})")


def create(config: AppConfig, *, include_secrets: bool = False, created_by: str = "cli",
           include_managed: bool = True, compress_state: bool = False) -> Backup:
    publication = _Publication()
    try:
        with _locked(config, "backup-create"):
            if warning := folders.warning(config):
                raise BackupError(warning)
            _check_old_validation_folders(config)
            return _create(config, include_secrets=include_secrets, created_by=created_by,
                           include_managed=include_managed, compress_state=compress_state, publication=publication)
    except BaseException as exc:
        if publication.saved:
            why = "the backup was interrupted" if isinstance(exc, KeyboardInterrupt) else (
                f"storage did not confirm it ({_detail(exc)})")
            message = _unfinished(config, publication.saved, why)
            if isinstance(exc, KeyboardInterrupt):
                print(message, file=sys.stderr)
                raise
            raise BackupError(message) from None
        if isinstance(exc, BackupError) or not isinstance(exc, Exception):
            raise
        raise _failure("backup creation", exc) from None


def verify(config: AppConfig, backup_id: str) -> Backup:
    try:
        with _locked(config, "backup-verify"):
            backup, _ = _verify(config, backup_id)
        return backup
    except BackupError:
        raise
    except (CVEBeaconError, OSError, sqlite3.Error, shutil.Error) as exc:
        raise _failure("backup verification", exc) from None


def _import_backup(config, source, targets):
    """Make a local copy with reviewed paths. Never write to the saved targets."""
    if not BACKUP_ID.fullmatch(source.name):
        raise BackupError("Choose the folder named with the backup ID. Unpack a dashboard download first.")
    private_directory(source, owner_only=True, create=False)
    source = source.resolve()
    if os.path.lexists(source / "secrets"):
        private_directory(source / "secrets", owner_only=True, create=False)
    saved, manifest = _verify(config, source.name, import_from=source)
    _refuse_newer(manifest)
    if saved.managed == "included" and any(source.is_relative_to(config.database_path.parent / role)
                                           for role in folders.ROOTS):
        raise BackupError("Keep the copied ID folder outside the managed folders that restore replaces.")
    rows = manifest["databases"]
    if len(rows) != len(targets) or {row["role"] for row in rows} != targets.keys():
        raise BackupError("Cannot map extra or missing databases. Restore the original folder at the original paths.")
    for row in rows:
        row["path"] = str(targets[row["role"]])
    keys = {frozenset(refs): path for path, refs in _secret_files(config).items()}
    for row in manifest["secrets"]:
        refs = frozenset(row.get("references", [row["reference"]]))
        if saved.created_by == "pre-restore":
            # A safety copy also marks keys about to be replaced, even when configured.
            refs = refs - {"restore-target"}
        path = keys.pop(refs, None)
        if not path or digest(path) != row["sha256"]:
            raise BackupError("Match each saved key file to its references in the new configuration before import.")
        row["path"] = str(path)
    manifest.pop("archived", None)
    local = _file_row("config.toml", config.config_path)
    manifest["config"].update(local, source=str(config.config_path))
    next(row for row in manifest["files"] if row["name"] == "config.toml").update(local)
    manifest["total_size"] = sum(row["size"] for row in manifest["files"])
    _validate_restore(config, config, manifest, {}, include_managed=saved.managed == "included")
    target = backup_root(config) / saved.id
    if os.path.lexists(target):
        raise BackupError(f"{target} already exists. Use a separate empty backup store.")
    _require_space((target.parent, manifest["total_size"] + len(_encode_manifest(manifest))))
    _private_backup_directory(target.parent, create=True)
    _exclusive_directory(target)
    chain = managed._directory_chain(target)
    if not chain or not chain[-1][1]:
        raise BackupError(f"Cannot identify the new backup folder. Inspect {target}.")
    try:
        if manifest["secrets"]:
            private_directory(target / "secrets", owner_only=True)
        for row in manifest["files"]:
            name = row["name"]
            original = config.config_path if name == "config.toml" else source / name
            try:
                folders._copy(original, target / name, row["sha256"])
            except StateError:
                raise BackupError(f"Check that {original} is a regular file with owner-only access "
                                  "for the CVEBeacon account.") from None
            if managed._directory_chain(target) != chain:
                raise BackupError(f"Backup folder changed during import. Inspect {target}.")
        if manifest["secrets"]:
            _sync_directory(target / "secrets")
        _write_manifest(target, manifest)
    except BaseException:
        if managed._directory_chain(target) == chain:
            shutil.rmtree(target)
        raise
    try:
        _sync_directory(target)
        _sync_directory(target.parent)
    except OSError as exc:
        raise BackupError(_unfinished(config, saved, f"storage did not confirm it ({_detail(exc)})")) from None
    return saved, len(keys)


def _active_jobs(config: AppConfig) -> list[dict]:
    path = jobs_database(config)
    if not path.is_file():
        return []
    try:
        with closing(sqlite3.connect(str(path.as_uri()) + "?mode=ro", uri=True, timeout=5)) as db:
            db.row_factory = sqlite3.Row
            rows = db.execute(
                "SELECT id, operation, status FROM dashboard_job "
                "WHERE status IN ('queued','running') ORDER BY id"
            ).fetchall()
    except (sqlite3.Error, OSError, ValueError) as exc:
        raise BackupError(
            "cannot confirm that dashboard jobs are idle; stop the dashboard "
            f"service before restoring ({type(exc).__name__})"
        ) from None
    return [dict(row) for row in rows]


@dataclass(frozen=True)
class _StagedFile:
    kind: str
    target: Path
    temporary: Path
    identity: tuple[int, int]
    reference: str | None = None
    checksum: str | None = None


def _rewrite_secret_paths(node, base: Path, copies: dict[Path, Path]) -> None:
    if isinstance(node, dict):
        for key, value in list(node.items()):
            if key.endswith("_file") and isinstance(value, str):
                raw = Path(value).expanduser()
                target = (raw if raw.is_absolute() else base / raw).resolve()
                if target in copies:
                    node[key] = str(copies[target])
            else:
                _rewrite_secret_paths(value, base, copies)
    elif isinstance(node, list):
        for item in node:
            _rewrite_secret_paths(item, base, copies)


def _staging_file(directory, prefix, *, folder=False):
    for _ in range(100):
        path = directory / (prefix + secrets.token_hex(4))
        try:
            if folder:
                _exclusive_directory(path)
                return path
            return private_file(path, create=True, exclusive=True), path
        except FileExistsError:
            continue
    raise BackupError(f"Cannot reserve a staging name in {directory}")


def _validate_restored_config(config: AppConfig, source: Path, manifest: dict, cleanup):
    """Load the backed-up configuration with the running loader.

    Secret file references are validated against private copies of the files
    that this restore would install, so missing live secrets do not reject a
    complete backup and no live path is touched.
    """
    base = Path(config.config_path).parent
    copies: dict[Path, Path] = {}
    try:
        if manifest["secrets"]:
            directory = _staging_file(base, ".backup-validate-", folder=True)
            identity = folders._identity(directory)

            def remove_empty():
                if folders._identity(directory) == identity and not any(directory.iterdir()):
                    directory.rmdir()

            cleanup.callback(remove_empty)
            for index, row in enumerate(manifest["secrets"]):
                target = Path(row["path"]).expanduser().resolve()
                staged = directory / str(index)
                with os.fdopen(private_file(staged, create=True, exclusive=True), "wb") as output:
                    cleanup.callback(_remove_staging, staged, _file_identity(output.fileno()))
                    with (source / row["file"]).open("rb") as stream:
                        shutil.copyfileobj(stream, output)
                copies[target] = staged
        raw = (source / manifest["config"]["name"]).read_bytes()
        document = tomllib.loads(raw.decode("utf-8"))
        _rewrite_secret_paths(document, base, copies)
        from .dashboard_config import dumps

        content = dumps(document).encode("utf-8")
        descriptor, validation = _staging_file(base, ".backup-config-")
        with os.fdopen(descriptor, "wb") as stream:
            cleanup.callback(_remove_staging, validation, _file_identity(descriptor))
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
        return load_config(validation, allow_state_only=True), copies
    except (CVEBeaconError, ValueError, UnicodeError, RecursionError):
        raise BackupError("backup configuration is not compatible with this version") from None


def _check_data_folder(config, database):
    if database.parent.resolve() != config.database_path.parent.resolve():
        raise BackupError(f"This backup keeps its data in {database.parent}, but this installation uses the data folder "
                          f"{config.database_path.parent}. Set [state] database to {database} and [backup] directory "
                          f"to {backup_root(config)}, then restore again. On a new server, use backup import first.")


def _preflight_data_folder(config, backup_id):
    # Even taking the run lock can create the data folder. Recheck under
    # the lock with the verified configuration before allowing publication.
    if restore_marker.present(config.database_path.parent):
        return  # Undo comes first, even if the next choice is unavailable.
    try:
        path = backup_path(config, backup_id) / "config.toml"
        with os.fdopen(private_file(path, readonly=True, owner_only=False), "rb") as stream:
            database = state_database_path(config.config_path.parent, tomllib.load(stream))
    except (OSError, CVEBeaconError, ValueError, TypeError, RecursionError):
        return  # Let the locked verifier report invalid or missing backups.
    _check_data_folder(config, database)


def _preserved_absent(manifest: dict) -> list[str]:
    preserved = []
    for row in manifest["databases"]:
        if not row["exists"] and Path(row["path"]).exists():
            preserved.append(row.get("role") or Path(row["path"]).name)
    return preserved


def _validate_restore(config: AppConfig, restored: AppConfig, manifest: dict,
                      validation_copies: dict[Path, Path], *, include_managed: bool) -> None:
    """Refuse every unsafe target before the first write."""
    _check_data_folder(config, restored.database_path)
    current_data = config.database_path.parent.resolve()
    configured = {p.resolve() for cfg in (config, restored) for p, _ in _configured_databases(cfg)}
    staged_to_target = {staged: target for target, staged in validation_copies.items()}
    secrets = {p.resolve() for p in _secret_files(config)}
    secrets.update(staged_to_target.get(p, p) for p in map(Path.resolve, _secret_files(restored)))
    seen: set[Path] = {Path(config.config_path).resolve()}
    backup_directory = backup_root(config).resolve()
    archive_roots = {
        (Path(config.inventory_directory) / ARCHIVE_DIRECTORY).resolve(),
        (Path(restored.inventory_directory) / ARCHIVE_DIRECTORY).resolve(),
    }
    exposure = {shodan_internetdb.exposure_directory(cfg).resolve() for cfg in (config, restored)}
    databases = [row for row in manifest["databases"] if row["exists"]]
    if os.name == "nt":
        for path in [config.config_path, *(Path(row["path"]) for row in manifest["secrets"])]:
            if path.exists() and path.lstat().st_file_attributes & stat.FILE_ATTRIBUTE_READONLY:
                raise BackupError(f"{path} is read-only. Clear the read-only attribute and retry.")
    for index, row in enumerate(databases + manifest["secrets"]):
        raw = Path(row["path"])
        if raw.is_symlink():
            raise BackupError("restore target must not be a symbolic link")
        target = raw.resolve()
        if target in seen:
            raise BackupError("backup contains duplicate restore targets")
        seen.add(target)
        if _inside(target, backup_directory):
            raise BackupError("restore target must not be inside the backup store")
        if any(_inside(target, root) for root in archive_roots):
            raise BackupError("restore target must not be inside the client archive")
        if index >= len(databases):
            # Safety copies also hold key files that only the chosen backup refers to.
            legacy = (manifest["created_by"] == "pre-restore"
                      and row["reference"] == "restore-target"
                      and _inside(target, current_data))
            if target not in secrets and not legacy:
                raise BackupError("restore target is outside the configured secret files")
        elif not (_inside(target, current_data) or target in configured):
            raise BackupError("restore target is outside the configured state. On a new server, use backup import first.")
        if target.exists() and not target.is_file():
            raise BackupError("restore target is not a regular file")
    if any(_inside(path, root) for path in seen for root in exposure):
        raise BackupError("restore target must not be inside host exposure storage")
    if any(p.is_relative_to(current_data / folders.KEPT) or p == current_data / folders.MARKER for p in seen):
        raise BackupError("restore target overlaps restore storage")
    if include_managed:
        inputs = seen | configured | secrets
        for cfg in (config, restored):
            if cfg.inventory and cfg.inventory.path:
                inputs.add(cfg.inventory.path.resolve())
        roots = [(current_data / role).resolve() for role in folders.ROOTS]
        inputs.add(backup_root(restored).resolve())
        for path in inputs:
            if any(path.is_relative_to(root) for root in roots):
                raise BackupError(f"{path} overlaps managed folders. For a live input, move it out and change "
                                  "the setting. For a saved setting use --no-managed, then restore the separate "
                                  "input or reapply its new path.")


def _check_layout(config: AppConfig, restored: AppConfig, manifest: dict) -> None:
    """Managed folders belong beside the databases and configuration they were saved with."""
    roles = {role: path.resolve() for path, role in _configured_databases(config)}
    if (Path(manifest["config"]["source"]).resolve() != config.config_path.resolve()
            or roles != {role: path.resolve() for path, role in _configured_databases(restored)}
            or any(row["role"] and Path(row["path"]).resolve() != roles[row["role"]]
                   for row in manifest["databases"])):
        raise BackupError("the managed files need the folder layout they were saved from. "
                          "Restore the rest with --no-managed")


def _stage_file(source: Path, target: Path, expected: str, *, prefix: str, remember) -> tuple[Path, tuple[int, int]]:
    try:
        private_directory(target.parent)
    except (CVEBeaconError, OSError) as exc:
        raise BackupError(f"cannot create restore directory {target.parent} ({_detail(exc)})") from None
    descriptor, temporary = _staging_file(target.parent, prefix)
    with os.fdopen(descriptor, "wb") as output:
        identity = _file_identity(descriptor)
        remember(target, temporary, identity)
        with source.open("rb") as stream:
            shutil.copyfileobj(stream, output, length=1024 * 1024)
        output.flush()
        os.fsync(output.fileno())
    if digest(temporary) != expected:
        raise BackupError("staged restore file checksum differs")
    return temporary, identity


def _restore_database_content(source: Path, target: Path) -> None:
    """Copy a verified snapshot into a live database with SQLite's backup API."""
    try:
        if not target.exists():
            os.close(private_file(target, create=True, exclusive=True))
        with closing(sqlite3.connect(source.as_uri() + "?mode=ro", uri=True, timeout=30)) as src:
            with closing(sqlite3.connect(target, timeout=30)) as dst:
                src.backup(dst, pages=-1)
                if dst.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
                    raise BackupError("restored database integrity check failed")
        if os.name == "posix":
            target.chmod(0o600)
    except BackupError:
        raise
    except (sqlite3.Error, OSError) as exc:
        raise BackupError(f"database restore failed for {target} ({exc})") from None


def _replace_staged(item: _StagedFile) -> None:
    _check_staging(item.temporary, item.identity)
    if item.checksum and digest(item.temporary) != item.checksum:
        raise BackupError("staged state database changed before restore")
    if item.kind == "database":
        _restore_database_content(item.temporary, item.target)
        return
    _at(item.target, replace_file, item.temporary, item.target)
    _sync_directory(item.target.parent)


def _stage_restore(source, manifest, config, record, cleanup, *, undo=False, expanded=None):
    items = []
    if not expanded:
        record["staged"] = {}

    def remember(target, temporary, identity):
        record["staged"][str(target)] = [temporary.name, *identity]
        cleanup.callback(_remove_staging, temporary, identity)
        folders.write_marker(config.database_path.parent / folders.MARKER, record)

    def stage(kind, name, target, row, reference):
        prefix = f".backup-{'db' if kind == 'database' else kind}-"
        temporary, identity = _at(target, _stage_file, source / name, target, row["sha256"],
                                  prefix=prefix, remember=remember)
        items.append(_StagedFile(kind, target, temporary, identity, reference))

    for row in manifest["databases"]:
        if row["exists"] and row["role"] not in record["skip"]:
            if expanded and row["role"] == "state":
                _check_staging(expanded.temporary, expanded.identity)
                if digest(expanded.temporary) != row["uncompressed_sha256"]:
                    raise BackupError("staged state database checksum differs")
                items.append(expanded)
            else:
                stage("database", row["backup"], Path(row["path"]), row, row["role"])
            if row["role"] == "state" and not undo:
                with closing(sqlite3.connect(items[-1].temporary)) as db, db:
                    if db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='review_changes'").fetchone():
                        db.execute("DELETE FROM review_changes")
                if expanded:
                    items[-1] = replace(expanded, checksum=digest(expanded.temporary))
            if row["role"] == "jobs":
                from .dashboard_jobs import restore_history
                restore_history(items[-1].temporary, items[-1].target, undo=undo)
    for row in manifest["secrets"]:
        stage("secret", row["file"], Path(row["path"]), row, row["reference"])
    stage("config", manifest["config"]["name"], config.config_path, manifest["config"], "config")
    return items


def _remove_interrupted_staging(config, record, manifest):
    # Older markers contain no names. Never infer them from a directory listing.
    if not record.get("staged"):
        return
    targets = {config.config_path, *map(Path, record["absent"])}
    targets.update(Path(row["path"]) for row in manifest["databases"] + manifest["secrets"])
    protected = targets | set(_secret_files(config)) | {p for p, _ in _configured_databases(config)}
    if config.inventory and config.inventory.path:
        protected.add(config.inventory.path.resolve())
    leftovers = []
    for destination, entry in record["staged"].items():
        target = Path(destination)
        if target not in targets:
            raise BackupError(f"Invalid staging record for {target}")
        # A name alone from an older marker cannot identify a file for deletion.
        name, *identity = [entry] if isinstance(entry, str) else entry
        path = target.with_name(name)
        try:
            if managed._directory_chain(path.parent):
                _remove_staging(path, tuple(identity), protected)
        except (OSError, CVEBeaconError):
            leftovers.append(str(path))
    if leftovers:
        raise BackupError("Cannot safely remove staged files. Inspect " + ", ".join(leftovers))


def _rollback(config, record, *, core=True, manual=False):
    """Check all recovery inputs before writing. Leave the marker until the last move."""
    try:
        safety, manifest = _verify(config, record["safety"])
        if (digest(safety.path / BACKUP_MANIFEST) != record["manifest"]
                or Path(manifest["config"]["source"]) != config.config_path):
            raise BackupError(f"Safety backup does not match the marker at {safety.path}")
        plan = folders.Folders(config, None, safety, None)
        moves = plan.check_undo(record["roots"])
        _remove_interrupted_staging(config, record, manifest)
        with ExitStack() as cleanup:
            items = _stage_restore(safety.path, manifest, config, record, cleanup, undo=True) if core else []
            for item in items:
                _replace_staged(item)
            databases = {row["path"] for row in manifest["databases"]}
            for name in record["absent"] if core else ():
                if name in databases:
                    for suffix in ("-wal", "-shm", "-journal"):
                        Path(name + suffix).unlink(missing_ok=True)
                Path(name).unlink(missing_ok=True)
                try:
                    _sync_directory(Path(name).parent)
                except FileNotFoundError:
                    pass  # The retired key's entire folder may already be gone.
            plan.undo(moves)
            if manual and record["roots"].get("inventories"):
                plan.revoke_inventory()
    except BaseException as exc:
        raise BackupError(restore_marker.manual(config, record, f"Cannot undo restore ({_detail(exc)})")) from None
    try:
        plan.finish(rollback=True)
    except BaseException as exc:
        raise BackupError(f"The original state is back but marker cleanup failed at {plan.marker} "
                          f"({_detail(exc)}). Check {safety.path} and {plan.kept}.") from None
    return safety, plan.kept


def _restore_message(result):
    action = "Undo complete. The original state is back" if result.get("undo") else f"restored {result['restored']}"
    return f"{action}, safety backup {result['safety_path']}. Check {result['kept']}."


def restore(config: AppConfig, backup_id: str, *, include_managed=True) -> dict:
    """Finish undo under the same lock before considering a new restore."""
    progress = _Publication()
    try:
        _preflight_data_folder(config, backup_id)
        with _locked(config, "backup-restore"), ExitStack() as cleanup:
            lock = shodan_internetdb.try_consent_lock(config, wait=shodan_internetdb.CONSENT_LOCK_TIMEOUT)
            if lock is None:
                raise BackupError("Exposure consent is being changed; try the restore again.")
            cleanup.callback(lock.release)
            record = folders.pending_restore(config)
            if record:
                if record.get("unreadable"):
                    raise BackupError(folders.warning(config))
                safety, kept = _rollback(config, record, manual=True)
                progress.undone = f"The original state is back. Check {safety.path} and {kept}. "
                config = load_config(config.config_path, allow_state_only=True)
                if backup_id == safety.id:
                    progress.result = dict(undo=True, restored=backup_id, safety=safety.id,
                                           safety_path=str(safety.path), kept=str(kept))
            _check_old_validation_folders(config)
            if not progress.result:
                _restore_locked(config, backup_id, include_managed, cleanup, progress)
                if record:
                    progress.result["warnings"].append(f"Undo used {safety.path}. Check files set aside in {kept}.")
        return progress.result
    except BaseException as exc:
        if progress.result and not restore_marker.present(config.database_path.parent):
            message = _restore_message(progress.result) + f" Final sync or cleanup did not finish ({_detail(exc)})."
            remaining = [str(path) for path in progress.temporary if os.path.lexists(path)]
            if remaining:
                message += " Temporary files or folders left behind: " + ", ".join(remaining)
        elif progress.saved:
            safety = progress.saved
            kept = config.database_path.parent / folders.KEPT / safety.id
            message = f"restore failed ({_detail(exc)}). Check safety backup {safety.path} and {kept}."
            if progress.stage == "undone":
                message += " Automatic rollback succeeded, previous state restored. The original state is back."
            elif progress.stage == "rollback":
                message = f"Automatic rollback failed. {message}"
            else:
                message = progress.undone + message
        elif not progress.undone and isinstance(exc, (BackupError, KeyboardInterrupt, SystemExit)):
            raise
        else:
            message = progress.undone + str(_failure("backup restore", exc))
        if isinstance(exc, KeyboardInterrupt):
            print(message, file=sys.stderr)
            raise
        raise BackupError(message) from None


def _require_idle(config, own_job):
    active = [job for job in _active_jobs(config) if job["id"] != own_job]
    if active:
        labels = ", ".join(
            f"job {job['id']} ({job['operation']}, {job['status']})" for job in active
        )
        raise BackupError(
            "restore refused while dashboard jobs are active: " + labels
            + ". Wait for them to finish or cancel them from the Operations page"
        )


def _live_size(path):
    try:
        return path.stat().st_size
    except FileNotFoundError:
        return 0


def _snapshot_size(path):
    # A WAL can hold many revisions of one page. SQLite copies only the latest committed image.
    if not path.is_file() or not _live_size(Path(str(path) + "-wal")):
        return _live_size(path)
    with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)) as db:
        db.execute("BEGIN")
        return _page_bytes(db)


def _wal_in_use(path):
    wal = Path(str(path) + "-wal")
    try:
        size = wal.stat().st_size
    except FileNotFoundError:
        return False
    # Never open a pending WAL for writing before the safety copy. Closing
    # the last writable connection could checkpoint it into the live file.
    if size:
        return True
    # Read-only snapshots also leave empty WALs. Check whether another
    # connection holds one open, without waiting or creating a database.
    try:
        with closing(sqlite3.connect(path.as_uri() + "?mode=rw", uri=True, timeout=0)) as db:
            db.execute("PRAGMA locking_mode=EXCLUSIVE")
            db.execute("PRAGMA page_count")
    except sqlite3.Error:
        return True
    return False


def _restore_space(config, manifest, section, databases, secrets, skip):
    """Allow for the safety copy, staging and SQLite writes on each disk."""
    data, store = config.database_path.parent, backup_root(config)
    configured = {p.resolve(): role for p, role in _configured_databases(config)}
    current = databases | configured.keys() | _sqlite_files(data, store.resolve())
    sizes = {p: _snapshot_size(p) for p in current}
    keys = {p: _live_size(p) for p in _secret_files(config, secrets) if not p.is_symlink()} if secrets else {}
    config_size = _live_size(config.config_path)
    safety = sum(sizes.values()) + config_size + sum(keys.values())
    try:
        safety += sum(item.size for item in managed.enumerate_sources(config).files)
    except (OSError, CVEBeaconError):
        pass  # The safety copy can still save the databases without managed files.
    costs = [(config.config_path.parent, max(config_size, manifest["config"]["size"]))]
    for row in manifest["secrets"]:
        path = Path(row["path"])
        keys[path] = max(keys.get(path, 0), row["size"])
    costs.extend((p.parent, size) for p, size in keys.items())
    for row in manifest["databases"]:
        if row["exists"] and row["role"] not in skip:
            path = Path(row["path"])
            size = row.get("uncompressed_size", row["size"])
            live = sizes.pop(path)
            # Undo drops the forward stages first. A reader can pin the
            # forward WAL while SQLite appends the entire undo to it.
            expanded = size if "encoding" in row else 0
            if live and _wal_in_use(path):
                costs.append((path.parent, max(2 * size, size + 2 * live) - expanded))
            else:
                # All stages and any growth persist across the sequential writes.
                stage = max(size, live) - expanded
                costs.append((path.parent, stage + max(0, size - live), live))
    # Undo stages every database in the safety copy, including live-only databases.
    for path, size in sizes.items():
        if size and configured.get(path) not in skip:
            costs.append((path.parent, 2 * size) if _wal_in_use(path) else (path.parent, size, size))
    managed_size = sum(row["size"] for row in section["files"]) if section else 0
    _require_space((store, safety), (data, managed_size), *costs, restoring_managed=bool(section))
    return costs


def _restore_locked(config, backup_id, include_managed, cleanup, progress):
    backup, manifest = _verify(config, backup_id, include_managed=include_managed, restore=(progress, cleanup))
    _refuse_newer(manifest)
    section = manifest.get("managed") if include_managed and backup.managed == "included" else None
    with ExitStack() as validation:
        restored, copies = _validate_restored_config(config, backup.path, manifest, validation)
        _validate_restore(config, restored, manifest, copies, include_managed=bool(section))
        if section:
            _check_layout(config, restored, manifest)
    own_job = dashboard_job_id()
    _require_idle(config, own_job)
    skip = ["jobs", "users"] if own_job is not None else []
    preserved = _preserved_absent(manifest)
    databases = {Path(row["path"]) for row in manifest["databases"] if row["exists"] and row["role"] not in skip}
    databases.add(restored.database_path)
    if restored.watch.enabled:
        databases.add(restored.watch.database)
    secrets = {Path(row["path"]) for row in manifest["secrets"]}
    expanded = progress.expanded
    if expanded and (expanded.target != restored.database_path.resolve()
                     or expanded.target.parent != expanded.temporary.parent.resolve()):
        raise BackupError("compressed state database path does not match the saved configuration")
    remaining = _restore_space(config, manifest, section, databases, secrets, skip)
    if expanded:
        _check_staging(expanded.temporary, expanded.identity)
        _unchanged(*progress.encoded)
    shodan_internetdb.reset_restore_generation(config)
    safety = _create(config, include_secrets=bool(secrets), created_by="pre-restore",
                     publication=progress,
                     extra_databases=databases, extra_secret_paths=secrets)
    plan = folders.Folders(config, backup, safety, section)
    plan.record.update(skip=skip, absent=[str(p) for p in databases | secrets if not p.exists()])
    if expanded:
        plan.record["staged"] = {str(expanded.target): [expanded.temporary.name, *expanded.identity]}
    progress.temporary.append(plan.stage)
    cleanup.callback(plan.cleanup)
    plan.prepare()
    try:
        # Local files carried into the new folders can take additional space.
        _require_space(*remaining, restoring_managed=bool(section))
        if expanded:
            _unchanged(*progress.encoded)
        _at(plan.marker, plan.mark)
        _require_idle(config, own_job)
        plan.swap()
        items = _stage_restore(backup.path, manifest, config, plan.record, cleanup, expanded=expanded)
        progress.temporary.extend(item.temporary for item in items)
        progress.stage = "publishing"
        for item in items:
            _replace_staged(item)
        from .update_state import migrate

        _at(restored.database_path, migrate, load_config(config.config_path, allow_state_only=True))
        if "state" in preserved:
            with closing(sqlite3.connect(restored.database_path)) as db, db:
                db.execute("DELETE FROM review_changes")
        progress.result = dict(
            restored=backup_id, safety=safety.id, safety_path=str(safety.path), kept=str(plan.kept),
            databases=sum(1 for item in items if item.kind == "database"),
            secrets=[item.reference for item in items if item.kind == "secret"],
            managed="restored" if section else "left in place", carried=plan.carried,
            warnings=plan.warnings, safety_managed=safety.managed,
            safety_reason=safety.managed_reason, preserved=preserved,
            skipped=sorted({r["role"] for r in manifest["databases"] if r["role"] in skip and r["exists"]}),
        )
        plan.finish()
    except BaseException as exc:
        if restore_marker.present(plan.data):
            core = progress.stage == "publishing"
            progress.stage = "rollback"
            progress.result.clear()
            try:
                _rollback(config, plan.record, core=core)
            except BaseException as failure:
                raise BackupError(f"{_detail(exc)}. {_detail(failure)}") from None
            progress.stage = "undone"
        raise


def prune(config: AppConfig) -> dict:
    """Delete expired backups while retaining the newest valid ``keep_min``."""
    try:
        with _locked(config, "backup-prune"):
            return _prune(config)
    except BackupError:
        raise
    except (CVEBeaconError, OSError, sqlite3.Error, shutil.Error) as exc:
        raise _failure("backup prune", exc) from None


def _created(item):
    date = datetime.fromisoformat(item.created_at)
    return date if date.tzinfo else date.replace(tzinfo=timezone.utc)


def _prune(config: AppConfig) -> dict:
    if warning := folders.warning(config):
        return {"removed": [], "kept": len(list_backups(config)), "warning": warning}
    root = backup_root(config)
    if root.is_symlink():
        raise BackupError("backup directory must not be a symbolic link")
    now = datetime.now(timezone.utc)
    cutoff = now - timedelta(days=config.backup.retention_days)
    backups = list_backups(config)
    candidates, expired, unverified = [], set(), []
    warnings = []
    for item in backups:
        if not item.valid or not item.state_path:
            unverified.append(item.id)
            continue  # Cannot establish which installation owns it.
        if item.state_path != config.database_path.resolve():
            if not warnings:
                warnings.append("Backups from other installations were left alone.")
            continue
        created = _created(item)
        if created > now:
            continue
        candidates.append(item)
        if created < cutoff and not os.path.lexists(config.database_path.parent / folders.KEPT / item.id):
            expired.add(item.id)
    limit = config.backup.keep_min
    if expired and not limit:
        for item in candidates:
            if item.id in expired and item.has_managed_files:
                try:
                    _verify(config, item.id)
                except (CVEBeaconError, OSError, sqlite3.Error, ValueError):
                    expired.discard(item.id)
    elif expired:
        roles, uncertain = set(), set()
        usable = 0
        for item in candidates:
            try:
                saved, manifest = _verify(config, item.id, include_managed=False)
                _refuse_newer(manifest)
            except (CVEBeaconError, OSError, sqlite3.Error, ValueError) as exc:
                unverified.append(item.id)
                if item.compressed or isinstance(exc, (OSError, sqlite3.OperationalError)):
                    expired.discard(item.id)
                if item.managed == "included":
                    uncertain.add(item.id)
                continue
            section = manifest.get("managed", {})
            if (saved.managed == "included" and "managed" not in roles
                    and (section["files"] or "empty" not in roles)):
                expired.discard(item.id)
                try:
                    managed_payload.verify(config, saved.path, manifest["managed"])
                except (CVEBeaconError, OSError, ValueError):
                    pass  # A failed check cannot disprove the presence of the last managed copy.
                else:
                    roles.add("managed" if section["files"] else "empty")
            if not saved.databases:
                unverified.append(item.id)
                continue
            parts = {row["role"] or row["path"] for row in manifest["databases"] if row["exists"]}
            if usable < limit or parts - roles:
                expired.discard(item.id)
            roles.update(parts)
            usable += 1
        if "managed" not in roles:
            expired.difference_update(uncertain)
        if usable < limit:
            warnings.append(f"Prune skipped. Only {usable} of {limit} required backups could be verified.")
            if unverified:
                warnings.append("Could not verify: " + ", ".join(unverified))
            expired.clear()
    to_delete = [item for item in candidates if item.id in expired]
    removed: list[str] = []
    failed: list[str] = []
    for backup in to_delete:
        try:
            shutil.rmtree(backup.path)
        except OSError as exc:
            try:
                backup.path.lstat()
            except FileNotFoundError:
                removed.append(backup.id)
                continue
            except OSError:
                pass
            failed.append(f"{backup.path} ({_detail(exc)})")
            continue
        removed.append(backup.id)
    if removed:
        _sync_directory(root)
    if failed:
        raise BackupError("backup prune could not remove: " + ", ".join(failed))
    result = {"removed": removed, "kept": len(backups) - len(removed)}
    if warnings:
        result["warning"] = " ".join(warnings)
    return result


def _archive_manifest(manifest: dict) -> dict:
    """Remove local filesystem identities from a downloaded manifest."""
    value = json.loads(json.dumps(manifest))
    for index, row in enumerate(value["databases"]):
        row["path"] = row.get("backup") or f"absent-{index}.db"
    value["config"]["source"] = value["config"]["name"]
    for row in value["secrets"]:
        row["path"] = row["file"]
    value["archived"] = True
    return value


def build_archive(config: AppConfig, backup_id: str, *, compress: bool | None = None) -> BinaryIO:
    """Stream one verified backup through a temporary, unnamed file."""
    try:
        with _locked(config, "backup-download"):
            return _build_archive(config, backup_id, compress=compress)
    except BackupError:
        raise
    except (CVEBeaconError, OSError, sqlite3.Error, shutil.Error, tarfile.TarError) as exc:
        raise _failure("backup download", exc) from None


def _archive_member_filter(info: tarfile.TarInfo) -> tarfile.TarInfo:
    info.uid = 0
    info.gid = 0
    info.uname = ""
    info.gname = ""
    return info


def _build_archive(config: AppConfig, backup_id: str, *, compress: bool | None = None) -> BinaryIO:
    backup, manifest = _verify(config, backup_id)
    gzip = config.backup.compress if compress is None else compress
    buffer = tempfile.TemporaryFile()
    try:
        with tarfile.open(fileobj=buffer, mode="w:gz" if gzip else "w") as archive:
            for row in manifest["files"]:
                if COMPRESSED_FILE.fullmatch(row["name"]):
                    with _gzip_input(backup.path / row["name"], row) as stream:
                        info = tarfile.TarInfo(f"{backup.id}/{row['name']}")
                        info.mode, info.size = 0o600, row["size"]
                        archive.addfile(info, stream)
                    continue
                archive.add(backup.path / row["name"], arcname=f"{backup.id}/{row['name']}",
                            filter=_archive_member_filter)
            raw = json.dumps(_archive_manifest(manifest), ensure_ascii=True,
                             sort_keys=True, indent=2).encode("utf-8")
            info = tarfile.TarInfo(f"{backup.id}/{BACKUP_MANIFEST}")
            info.size = len(raw)
            info.mtime = int(datetime.now(timezone.utc).timestamp())
            info.mode = 0o600
            info.uid = 0
            info.gid = 0
            info.uname = ""
            info.gname = ""
            archive.addfile(info, io.BytesIO(raw))
        buffer.seek(0)
    except BaseException:
        buffer.close()
        raise
    return buffer


def preview(config, backup_id, include_managed=True, *, dashboard=False):
    try:
        manifest = _load_manifest(backup_path(config, backup_id))
    except BackupError:
        if not folders.pending_restore(config):
            raise
        return f"Undo the unfinished restore first, then try to restore {backup_id} (currently unavailable)?"
    return _preview(config, manifest, include_managed, dashboard=dashboard)


def _preview(config, manifest, include_managed, *, dashboard):
    backup_id = manifest["id"]
    pending = folders.pending_restore(config) or {}
    if backup_id == pending.get("safety"):
        return f"Undo the unfinished restore using safety backup {backup_id} and its kept folders?"
    section = manifest.get("managed", {})
    keys = f"{len(manifest['secrets'])} saved" if manifest["secrets"] else "none included"
    scope = "the saved databases and configuration"
    scope += " (preserving accounts and job history)" if dashboard else " (including saved accounts and job history)"
    text = "Undo the unfinished restore first. " if pending else ""
    text += f"Restore {backup_id} from {manifest['created_at']}? Replace {scope} and any included password and key files ({keys})."
    for row in manifest["databases"]:
        if row["exists"] and not (dashboard and row["role"] in ("users", "jobs")):
            path = Path(row["path"]).resolve()
            if not path.is_relative_to(config.database_path.parent.resolve()):
                text += f" External database: {path}."
    for row in manifest["secrets"]:
        path = Path(row["path"]).resolve()
        if not path.is_relative_to(config.database_path.parent.resolve()):
            text += f" External password or key file: {path}."
    if include_managed and section.get("status") == "included":
        text += " Replace managed inventories, archives and Web files. Automatic changes wait for a new detection."
        text += folders.client_summary(config, section)
    else:
        text += " Managed files will be skipped. Automatic changes wait for a new detection."
    return text


def _volume(path):
    while True:
        try:
            return path.stat().st_dev, shutil.disk_usage(path).free
        except FileNotFoundError:
            if path == path.parent:
                return None, None
            path = path.parent
        except OSError:
            return None, None


def _space_label(size):
    if size is None:
        return "Unavailable"
    if 0 < size < 1_000_000:
        return "under 1 MB"
    return f"{size / 1e9:.1f} GB" if size >= 1e9 else f"{size / 1e6:.0f} MB"


def _growth(backups, path, schema, size, free):
    now = datetime.now(timezone.utc)
    samples = []
    for item in backups:
        if not item.valid or item.state_path != path:
            continue
        stamp = datetime.fromisoformat(item.created_at)
        if stamp.tzinfo and timedelta() <= now - stamp <= timedelta(days=30):
            samples.append((stamp, item))
    # A safety copy or a break in the history rules out all earlier samples.
    first = last = None
    for stamp, item in sorted(samples, key=lambda pair: pair[0]):
        if (item.created_by == "pre-restore" or not item.state_size
                or item.schema_versions.get("state") != schema):
            first = last = None
            continue
        if last is None or item.state_size < last:
            first, prior = stamp, item.state_size
        latest, last = stamp, item.state_size
    if not first or latest - first < timedelta(days=7):
        return "Growth estimates start after two backups at least seven days apart within 30 days.", None
    if size < last or size == prior:
        return "No estimate yet. Scan history has shrunk or stayed the same.", None
    elapsed = now - first
    interval = elapsed // timedelta(microseconds=1)
    growth = (size - prior) * (timedelta(days=30) // timedelta(microseconds=1))
    rate = _space_label(growth / interval)
    estimate = f"Estimated growth over the last {elapsed.days} days is {rate} per month."
    if free is None:
        return estimate + " Free space is unavailable.", None
    months = free * interval // growth
    if months:
        estimate += f" That leaves about {months} month{'s' if months != 1 else ''} for history alone."
    return estimate, months


def _page_bytes(db):
    return db.execute("PRAGMA page_count").fetchone()[0] * db.execute("PRAGMA page_size").fetchone()[0]


def _history_size(path):
    with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)) as db:
        db.execute("BEGIN")
        (schema,), = db.execute("SELECT version FROM schema_info LIMIT 2")
        return schema, _page_bytes(db)


def space_forecast(config: AppConfig, *, backups=None) -> dict:
    """Estimate history growth from manifest summaries without opening a writer."""
    path = config.database_path
    device, free = _volume(path)
    try:
        target, available = _volume(backup_root(config))
    except (CVEBeaconError, OSError):
        target = available = None
    result = {}
    if device is not None and device == target:
        free = available = min(free, available)
    else:
        result["backup_free"] = _space_label(available)
    result["free"] = _space_label(free)
    try:
        wal = Path(str(path) + "-wal").stat().st_size
    except FileNotFoundError:
        wal = 0
    except OSError:
        wal = None
    result["wal"] = _space_label(wal)
    try:
        schema, size = _history_size(path)
    except (sqlite3.Error, OSError, ValueError):
        return dict(result, history="Unavailable", estimate="No estimate yet. Scan history is unavailable.")
    result["history"] = _space_label(size)
    peak = size + _gzip_budget(size)
    result["next_backup"] = (f"The next backup needs about {result['history']} for scan history alone. "
                             f"With compression, allow about {_space_label(peak)} while both copies are on disk. "
                             "Other files need extra space.")
    if available is not None and size <= available < peak:
        result["next_backup"] += " Free up space before choosing compression."
    try:
        if backups is None:
            backups = list_backups(config, page=True)
        result["estimate"], months = _growth(backups, path.resolve(), schema, size, free)
    except (CVEBeaconError, OSError):
        result["estimate"], months = "No estimate yet. Backup records are unavailable.", None
    if available is not None and available < size:
        result["warning"] = "The next full backup cannot fit on the backup disk. Free up space first."
        if size >= 1_000_000 and result["history"] != _space_label(available):
            result["warning"] = (f"The next full backup needs at least {result['history']}, "
                                 f"but only {_space_label(available)} is free. Free up space first.")
        if months == 0:
            result["estimate"] += " Less than a month remains for history alone."
    elif months == 0:
        result["warning"] = "At this rate, scan history has less than a month of space left. Free up space soon."
    return result


def summary(config: AppConfig, *, backups=None) -> dict:
    if backups is None:
        backups = list_backups(config)
    now = datetime.now(timezone.utc)
    state = config.database_path.resolve()
    valid = [b for b in backups if b.valid and b.state_path == state and _created(b) <= now]
    return {
        "count": len(backups),
        "last": valid[0].created_at if valid else None,
        "last_id": valid[0].id if valid else None,
        "total_size": sum(backup.total_size for backup in valid),
    }


def cli(args, config: AppConfig) -> int:
    try:
        return _cli(args, config)
    except BackupBusy as exc:
        if dashboard_job_id() is not None:
            print(f"error: {exc}", file=sys.stderr)
            return DASHBOARD_LOCK_CONFLICT_EXIT
        raise


def _cli(args, config: AppConfig) -> int:
    command = args.backup_command
    if command == "import":
        try:
            source = args.folder.resolve()
            targets = {role: path for path, role in _configured_databases(config)}
            paths = [config.config_path, backup_root(config), *targets.values(), *_secret_files(config)]
            if len(set(targets.values())) != len(targets) or any(p.resolve().is_relative_to(source) for p in paths):
                raise BackupError("Use separate database paths and keep the copied folder outside the installation.")
            with _locked(config, "backup-create"):
                if warning := folders.warning(config):
                    raise BackupError(warning)
                saved, omitted = _import_backup(config, args.folder.absolute(), targets)
        except (OSError, sqlite3.Error) as exc:
            raise _failure("backup import", exc) from None
        print(f"imported {saved.id} into {backup_root(config)} with {config.config_path}. "
              f"{saved.databases} database(s), managed data {saved.managed}.")
        if saved.managed != "included":
            print("Recover managed folders separately if you use them.")
        if saved.excluded:
            print(f"Skipped {saved.excluded} managed entries. Remember to {SKIPPED_HINT}.")
        if omitted:
            print(f"Keep {omitted} key file(s) separately. This backup omits them.")
        print(f"Check the data folder {config.database_path.parent} before restoring. "
              f"Run {restore_marker.command(config, 'backup', 'verify', saved.id)}.")
        return 0
    if command == "list":
        if warning := folders.warning(config):
            print(warning, file=sys.stderr)
        backups = list_backups(config)
        if not backups:
            print(f"no backups in {backup_root(config)}. On a new server, use backup import with the copied ID folder.")
            return 0
        for backup in backups:
            state = "ok" if backup.valid else "invalid: " + (backup.error or "unknown")
            created = backup.created_at or "unknown"
            schema = ", ".join(
                f"{name} {value}" for name, value in sorted(backup.schema_versions.items())
            ) or ("unknown" if backup.databases else "no databases")
            managed = backup.managed
            if backup.managed_reason:
                managed += f": {backup.managed_reason}"
            if backup.excluded:
                managed += f"; {backup.excluded} skipped ({SKIPPED_HINT})"
            print(f"{backup.id}  {created}  {backup.size_label}  "
                  f"{backup.databases} database(s)  {backup.created_by or 'unknown'}  "
                  f"{schema}  managed {managed}  {state}" + ("  compressed state" if backup.compressed else ""))
        return 0
    if command == "create":
        created_by = getattr(args, "created_by", None) or "cli"
        if not isinstance(created_by, str) or not re.fullmatch(r"[\w.@-]{1,64}", created_by, re.ASCII):
            raise BackupError("invalid backup creator")
        include_managed = not getattr(args, "no_managed", False)
        backup = create(config, include_secrets=getattr(args, "include_secrets", False),
                        created_by=created_by, include_managed=include_managed,
                        compress_state=getattr(args, "compress_state", False))
        try:
            return _print_create(backup, include_managed)
        except (OSError, KeyboardInterrupt) as exc:
            message = _unfinished(config, backup, "could not finish printing the result")
            if isinstance(exc, KeyboardInterrupt):
                print(message, file=sys.stderr)
                raise
            raise BackupError(message) from None
    if command == "verify":
        backup = verify(config, args.backup_id)
        detail = (
            f"verified {backup.id}: {backup.databases} database(s), {backup.size_label}; "
            f"managed data {backup.managed}"
        )
        if backup.managed_reason:
            detail += f": {backup.managed_reason}"
        print(detail)
        return 0
    if command == "restore":
        include = not getattr(args, "no_managed", False)
        if not getattr(args, "yes", False):
            scope = preview(config, args.backup_id, include)
            try:
                answer = input(scope + " [y/N] ").strip().casefold()
            except EOFError:
                answer = ""
            if answer not in {"y", "yes"}:
                print("cancelled")
                return 1
        result = restore(config, args.backup_id, include_managed=include)
        try:
            return _print_restore(result)
        except (OSError, KeyboardInterrupt) as exc:
            message = _restore_message(result) + " Could not finish printing the result."
            if isinstance(exc, KeyboardInterrupt):
                print(message, file=sys.stderr)
                raise
            raise BackupError(message) from None
    if command == "prune":
        result = prune(config)
        if result.get("warning"):
            print(result["warning"], file=sys.stderr)
        print(f"removed {len(result['removed'])} backup(s); {result['kept']} retained")
        return 0
    raise BackupError("unsupported backup command")


def _print_create(backup, include_managed):
    print(f"created {backup.id}: {backup.databases} database(s), {backup.size_label}")
    if include_managed and backup.excluded:
        print(f"warning: {backup.excluded} managed entries were skipped; {SKIPPED_HINT}.",
              file=sys.stderr)
    if include_managed and backup.managed == "failed":
        reason = backup.managed_reason or MANAGED_FAILED_REASON
        warning = (
            f"warning: backup {backup.id} was saved without managed data: {reason}. "
            "Use --no-managed to leave managed data out."
        )
        if backup.managed_residual:
            warning += f" Also, {RESIDUAL_HINT}."
        print(warning, file=sys.stderr)
        return 1
    return 0


def _print_restore(result):
    print(_restore_message(result))
    if result.get("undo"):
        return 0
    status = "restored" if result["managed"] == "restored" else "skipped"
    print(f"Managed files {status}. {result['carried']} carried over. "
          "Remove the kept folder by hand after checking the restore.")
    for warning in result["warnings"]:
        print("warning: " + warning, file=sys.stderr)
    if result.get("safety_managed") == "failed":
        reason = result.get("safety_reason") or MANAGED_FAILED_REASON
        print(f"warning: safety backup {result['safety']} was saved without managed data: "
              f"{reason}", file=sys.stderr)
    if result.get("skipped"):
        print("preserved live dashboard job history and accounts: " + ", ".join(result["skipped"]))
    if result.get("preserved"):
        print("left live data in place for entries absent from the backup: "
              + ", ".join(result["preserved"]))
    return 0
