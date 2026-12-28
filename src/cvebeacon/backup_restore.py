"""Prepare complete managed trees and retain the old trees across restore."""

import hashlib
import os
from contextlib import nullcontext
from datetime import datetime, timezone
from pathlib import Path
import re
import shutil
import stat
import time

from . import backup, backup_managed as managed, backup_managed_payload as payload
from . import inventory_journal, managed_inventory, web_assets, web_inventory
from .errors import CVEBeaconError
from .private_storage import private_directory, private_file
from .snapshot import digest, sync_directory
from .watch.users import UserStore
from .web_inventory_sync import clear_restored_binding

from .restore_marker import KEPT, MARKER, ROOTS, pending_restore, warning

PENDING = (inventory_journal.MARKER, *inventory_journal.PARTS.values())
_NAME_FLAGS = re.ASCII | re.IGNORECASE if os.name == "nt" else 0
DETECTOR_LOCK = re.compile(r"[a-f0-9]{64}\.json\.lock", _NAME_FLAGS)
IMPORT_TEMP = re.compile(r"\.web-assets-[a-f0-9]{32}\.tmp", _NAME_FLAGS)


def _identity(path):
    chain = managed._directory_chain(path)
    return list(chain[-1]) if chain else None


def _raise_io(error):
    raise error


def _directory(path):
    private_directory(path, owner_only=True)
    sync_directory(path.parent)


def _copy(source, target, expected=None):
    info = source.lstat()
    private = expected is not None or source.name in PENDING
    with os.fdopen(backup._open_copy_source(source, owner_only=private), "rb") as stream:
        if not os.path.samestat(info, os.fstat(stream.fileno())):
            raise backup.BackupError("restore source changed")
        with os.fdopen(private_file(target, create=True, exclusive=True), "wb") as output:
            checksum = hashlib.sha256()
            remaining = info.st_size
            while remaining:
                chunk = stream.read(min(remaining, 128 * 1024))
                if not chunk:
                    raise backup.BackupError("restore source truncated")
                remaining -= len(chunk)
                checksum.update(chunk)
                output.write(chunk)
            output.flush()
            os.fsync(output.fileno())
        if (payload._signature(info) != payload._signature(os.fstat(stream.fileno()))
                or (expected is not None and checksum.hexdigest() != expected)):
            raise backup.BackupError("restored file checksum differs")
    if digest(target) != checksum.hexdigest():
        raise backup.BackupError("restored file checksum differs")


def _keep_pending(source, target):
    try:
        info = source.lstat()
        if stat.S_ISDIR(info.st_mode):  # One folder for each list of a joint save.
            managed._check_private(source, info, directory=True)
            _directory(target)
            for path in source.iterdir():
                _keep_pending(path, target / path.name)
            sync_directory(target)
        else:
            _copy(source, target)
    except (OSError, CVEBeaconError):
        try:
            source.lstat()
        except FileNotFoundError:
            return  # Concurrent recovery finished this part.
        raise


def save_pending(config, kept):
    directory = config.inventory_directory
    if directory.is_symlink() or (directory.exists() and managed.client_archive._reparse(directory.lstat())):
        if managed._pending_change(directory):
            raise backup.BackupError("An inventory change is unfinished. Restore the real folder "
                                     "and finish the change with the matching account database first.")
        return False
    if managed._directory_chain(directory) is None:
        return False
    target = kept / managed.INVENTORIES
    for name in PENDING:
        source = directory / name
        try:
            source.lstat()
        except FileNotFoundError:
            continue
        _directory(target)
        _keep_pending(source, target / name)
        sync_directory(target)
    return target.exists()


def _check_detector(directory):
    # The marker prevents new publication. Probe existing output locks only
    # after publishing it, then close them before moving their parent on Windows.
    if not managed._directory_chain(directory):
        return
    for path in directory.iterdir():
        if not DETECTOR_LOCK.fullmatch(path.name):
            continue
        try:
            with os.fdopen(private_file(path), "r+b") as handle:
                if os.name == "nt":
                    import msvcrt
                    handle.seek(64)
                    msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
                else:
                    import fcntl
                    fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            raise backup.BackupError("a Web detector holds an output lock. Retry after it finishes") from None


def _move(source, target):
    for attempt in range(21):
        try:
            if target.exists() or target.is_symlink():
                managed._directory_chain(target)
                target.rmdir()  # Only an empty directory recreated by a reader.
            source.rename(target)
            break
        except OSError:
            if attempt == 20 or not source.exists():
                raise
            time.sleep(0.025)
    sync_directory(source.parent)
    sync_directory(target.parent)


def _move_live(config, live, target):
    users = config.watch.users_database
    pending = live.name == managed.INVENTORIES and managed._pending_change(live) and users.is_file()
    # Let any recovery already publishing under BEGIN IMMEDIATE finish first.
    with UserStore(users).transaction() if pending else nullcontext():
        backup._at(live, _move, live, target)


def write_marker(path, record):
    web_assets.replace_bytes(path, backup._encode_manifest(record))


class Folders:
    def __init__(self, config, saved, safety, section):
        self.config, self.saved, self.section = config, saved, section
        self.data = config.database_path.parent
        self.kept = self.data / KEPT / safety.id
        self.stage = self.kept / ".new"
        self.marker = self.data / MARKER
        self.stage_chain, self.carried, self.warnings = None, 0, []
        self.record = dict(backup=saved.id if saved else None, safety=safety.id,
                           managed=bool(section), store=str(safety.path.parent.absolute()),
                           skip=[], absent=[], roots={})

    def prepare(self):
        _directory(self.kept.parent)
        backup._exclusive_directory(self.kept)
        _directory(self.kept)
        if not self.section:
            if self.saved.managed == "failed":
                self.warnings.append("Backup omitted managed data. " + self.saved.managed_reason)
            if save_pending(self.config, self.kept):
                self.warnings.append("An unfinished inventory change was copied to the kept folder.")
            return
        _directory(self.stage)
        self.stage_chain = managed._directory_chain(self.stage)
        for role, present in self.section["roots"].items():
            if present:
                _directory(self.stage / role)
        for row in self.section["files"]:
            relative = Path(row["role"]) / (row["archive"] or "") / row["basename"]
            target = self.stage / relative
            if row["archive"] and not target.parent.exists():
                _directory(target.parent)
            backup._at(target, _copy, self.saved.path / row["name"], target, row["sha256"])
            if target.suffix == ".web-sync":
                backup._at(target, clear_restored_binding, target, staged=True)
        for role in ROOTS:
            live = self.data / role
            if managed._directory_chain(live):
                managed._check_private(live, live.lstat(), directory=True)
            if role == managed.INVENTORIES and managed._pending_change(live):
                self.warnings.append("The old inventories folder includes an unfinished change.")
            if not self.section["roots"][role]:
                continue
            self._carry(live, role)
        for directory, _, _ in os.walk(self.stage, topdown=False, onerror=_raise_io):
            sync_directory(Path(directory))

    def cleanup(self):
        if self.stage_chain and managed._directory_chain(self.stage) == self.stage_chain:
            shutil.rmtree(self.stage)

    def _carry(self, directory, role):
        if not directory.exists():
            return
        for path in directory.iterdir():
            if role == managed.INVENTORIES and path.name in (*PENDING, backup.ARCHIVE_DIRECTORY):
                continue
            if (managed._limit(role, path.name) is not None
                    or role == managed.ASSETS and IMPORT_TEMP.fullmatch(path.name)
                    or role == managed.WEB and DETECTOR_LOCK.fullmatch(path.name)):
                continue
            # A skipped name must not become live managed data on Windows.
            if os.name == "nt":
                if role == managed.INVENTORIES:
                    alias = (path.name.lower() == backup.ARCHIVE_DIRECTORY
                             or managed_inventory.is_managed_storage_name(path.name, ignore_case=True))
                else:
                    alias = managed._limit(role, path.name.lower()) is not None
                if alias:
                    raise backup.BackupError(
                        f"Unexpected letter case in {path}. Correct it or restore with --no-managed")
            self._copy_local(path, self.stage / role / path.name)

    def _copy_local(self, path, target):
        info = path.lstat()
        if stat.S_ISREG(info.st_mode) and info.st_nlink == 1:
            _copy(path, target)
            self.carried += 1
        elif stat.S_ISDIR(info.st_mode) and not managed.client_archive._reparse(info):
            _directory(target)
            for child in path.iterdir():
                self._copy_local(child, target / child.name)
        else:
            self.warnings.append(f"Skipped linked or special file {path.name!r}. Check the kept folder.")

    def mark(self):
        if self.section:
            self.record["roots"] = {role: _identity(self.data / role) for role in ROOTS}
        manifest = Path(self.record["store"]) / self.kept.name / backup.BACKUP_MANIFEST
        self.record.update(manifest=digest(manifest), time=datetime.now(timezone.utc).isoformat())
        write_marker(self.marker, self.record)

    def swap(self):
        if not self.section:
            return
        _check_detector(self.data / managed.WEB)
        for role, identity in self.record["roots"].items():
            live, old, new = self.data / role, self.kept / role, self.stage / role
            if _identity(live) != identity:
                raise backup.BackupError(f"Folder changed during restore: {live}")
            if identity:
                _move_live(self.config, live, old)
            if new.exists():
                backup._at(new, _move, new, live)

    def check_undo(self, roots):
        if not managed._directory_chain(self.kept):
            raise backup.BackupError(f"Missing kept folder {self.kept}")
        moves = []
        for role, identity in roots.items():
            live, old = self.data / role, self.kept / role
            current, kept = _identity(live), _identity(old)
            if current == identity and kept is None:
                continue
            if kept != identity or current == identity:
                raise backup.BackupError(f"Cannot identify the original {live} in {live} or {old}")
            if role == managed.WEB:
                _check_detector(live)
            moves.append((live, old, current, kept))
        return moves

    def undo(self, moves):
        for live, old, current, kept in reversed(moves):
            if current:
                aside = self.kept / ("replaced-" + live.name)
                index = 0
                while os.path.lexists(aside):
                    index += 1
                    aside = self.kept / f"replaced-{live.name}-{index}"
                _move_live(self.config, live, aside)
            if kept:
                backup._at(old, _move, old, live)

    def revoke_inventory(self):
        # A retry may find all original folders already back in place.
        directory = self.data / managed.INVENTORIES
        for path in directory.iterdir():
            if path.name == inventory_journal.PARTS["sync"] or inventory_journal.SYNC_STATE_NAME.fullmatch(path.name):
                clear_restored_binding(path)
        sync_directory(directory)

    def finish(self, rollback=False):
        self.marker.unlink()
        sync_directory(self.data)


def client_summary(config, section):
    try:
        if pending_restore(config):
            return " The client count is uncertain during recovery or with archived clients. Live-only clients will be kept aside."
        saved = {Path(row["basename"]).stem for row in section["files"]
                 if row["role"] in (managed.INVENTORIES, managed.ASSETS)
                 and row["basename"].endswith((".client", ".json"))}
        live = {}
        for role in (managed.ASSETS, managed.INVENTORIES):
            directory = config.database_path.parent / role
            if managed._directory_chain(directory):
                for path in directory.iterdir():
                    if ((path.name == "unassigned.json" and role == managed.INVENTORIES
                         or path.suffix in (".client", ".json") and managed_inventory.KEY.fullmatch(path.stem))
                            and (path.suffix == ".client" or path.stem not in live)):
                        live[path.stem] = path
        missing = {}
        for key in sorted(live.keys() - saved):
            path = live[key]
            if key == "unassigned":
                missing[key] = "No client"
                continue
            try:
                value = web_inventory.decode_json(web_inventory.read_bytes(path))
                name = value[0] if isinstance(value, list) else value
                label = web_assets.client_label(name["name" if path.suffix == ".client" else "client"])
                identity = managed_inventory.client_key(label)
                if identity not in saved and web_assets.client_key(label) not in saved:
                    missing.setdefault(identity, label)
            except (OSError, ValueError, TypeError, KeyError, IndexError, CVEBeaconError):
                missing.setdefault(key, key[:12])
        labels = list(missing.values())[:10]
        if not missing:
            if os.path.lexists(config.inventory_directory / backup.ARCHIVE_DIRECTORY):
                return " Archived clients could not be compared. Check the kept folder after restoring."
            return " Every current client is in this backup."
        more = f" and {len(missing) - len(labels)} more" if len(missing) > len(labels) else ""
        return (f" {len(missing)} client{'' if len(missing) == 1 else 's'} ({', '.join(labels)}{more}) "
                "will be kept aside and no longer active.")
    except (OSError, CVEBeaconError):
        return " Live clients could not be counted. Live-only clients will be kept aside and no longer active."
