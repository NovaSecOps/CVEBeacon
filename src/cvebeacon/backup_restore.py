"""Prepare complete managed trees and retain the old trees across restore."""

import hashlib
import json
import os
from datetime import datetime, timezone
from pathlib import Path
import shutil
import stat
import time

from . import backup, backup_managed as managed, backup_managed_payload as payload
from . import inventory_journal, managed_inventory, web_assets, web_inventory
from .errors import CVEBeaconError
from .private_storage import private_directory, private_file
from .snapshot import digest, sync_directory
from .watch.users import UserStore

ROOTS = (managed.INVENTORIES, managed.ASSETS, managed.WEB)
PENDING = (inventory_journal.MARKER, *inventory_journal.PARTS.values())
KEPT = "restore-kept"
MARKER = ".restore-pending"


def pending_restore(config):
    path = config.database_path.parent / MARKER
    try:
        with os.fdopen(private_file(path, readonly=True), "rb") as stream:
            record = json.loads(stream.read(1024))
        if all(backup.BACKUP_ID.fullmatch(record[key]) for key in ("backup", "safety")):
            return record
    except FileNotFoundError:
        return None
    except (OSError, ValueError, TypeError, KeyError, CVEBeaconError):
        pass
    return {"backup": "ID", "safety": ""}


def warning(config):
    record = pending_restore(config)
    return (f"A restore did not finish. Run it again: cvebeacon backup restore {record['backup']}"
            if record else "")


def _raise_io(error):
    raise error


def _directory(path):
    private_directory(path, owner_only=True)
    sync_directory(path.parent)


def _copy(source, target, expected=None):
    info = source.lstat()
    private = expected is not None or source.name in PENDING
    with os.fdopen(private_file(source, readonly=True, owner_only=private, share_delete=True), "rb") as stream:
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
                or (expected is not None and checksum.hexdigest() != expected)
                or digest(target) != checksum.hexdigest()):
            raise backup.BackupError("restored file checksum differs")


def save_pending(config, kept):
    directory = config.inventory_directory
    if managed._directory_chain(directory) is None:
        return False
    target = kept / managed.INVENTORIES
    for name in PENDING:
        source = directory / name
        try:
            source.lstat()
            _directory(target)
            _copy(source, target / name)
        except (OSError, CVEBeaconError):
            try:
                source.lstat()
            except FileNotFoundError:
                continue  # Concurrent recovery finished this part.
            raise
        sync_directory(target)
    return target.exists()


def _check_detector(directory):
    # The marker prevents new publication. Probe existing output locks only
    # after publishing it, then close them before moving their parent on Windows.
    if not managed._directory_chain(directory):
        return
    for path in directory.iterdir():
        if not path.name.endswith(".lock"):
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


class Folders:
    def __init__(self, config, saved, safety, section):
        self.config, self.saved, self.section = config, saved, section
        self.data = config.database_path.parent
        self.kept = self.data / KEPT / safety.id
        self.stage = self.kept / ".new"
        self.marker = self.data / MARKER
        self.previous = pending_restore(config)
        self.stage_chain, self.carried = None, 0
        self.attempted, self.warnings = [], []

    def prepare(self):
        _directory(self.kept.parent)
        self.kept.mkdir(mode=0o700)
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
        reserved = managed._configured_paths(self.config)
        for row in self.section["files"]:
            relative = Path(row["role"]) / (row["archive"] or "") / row["basename"]
            target = self.stage / relative
            if row["archive"] and not target.parent.exists():
                _directory(target.parent)
            _copy(self.saved.path / row["name"], target, row["sha256"])
            if target.suffix == ".web-sync":
                self._unbind(target)
        for role in ROOTS:
            live = self.data / role
            if managed._directory_chain(live):
                managed._check_private(live, live.lstat(), directory=True)
            if role == managed.INVENTORIES and managed._pending_change(live):
                self.warnings.append("The old inventories folder includes an unfinished change.")
            if not self.section["roots"][role]:
                continue
            self._carry(live, role, reserved)
            if self.previous and self.previous["safety"] and self.previous["backup"] == self.saved.id:
                old = self.kept.parent / self.previous["safety"] / role
                if managed._directory_chain(old):
                    self._carry(old, role, reserved)
        for directory, _, _ in os.walk(self.stage, topdown=False, onerror=_raise_io):
            sync_directory(Path(directory))

    def cleanup(self):
        if self.stage_chain and managed._directory_chain(self.stage) == self.stage_chain:
            shutil.rmtree(self.stage, ignore_errors=True)

    def _carry(self, directory, role, reserved):
        if not directory.exists():
            return
        for path in directory.iterdir():
            if role == managed.INVENTORIES and path.name in (*PENDING, backup.ARCHIVE_DIRECTORY):
                continue
            relative = Path(role) / path.name
            if (managed._limit(role, path.name) is not None
                    and str(self.data / relative).casefold() not in reserved):
                continue
            target = self.stage / relative
            if target.exists():
                if directory.parent == self.data:
                    self.warnings.append(f"{relative.as_posix()} is taken. The original is in the kept folder.")
            elif role != managed.WEB or not path.name.endswith(".json.lock"):
                self._copy_local(path, target)

    def _copy_local(self, path, target):
        info = path.lstat()
        if stat.S_ISREG(info.st_mode):
            _copy(path, target)
            self.carried += 1
        elif stat.S_ISDIR(info.st_mode) and not managed.client_archive._reparse(info):
            _directory(target)
            for child in path.iterdir():
                self._copy_local(child, target / child.name)
        else:
            self.warnings.append(f"Skipped linked or special file {path.name!r}. Check the kept folder.")

    def _unbind(self, path):
        try:
            state = web_inventory.decode_json(path.read_bytes(), max_items=1_000_032)
            if isinstance(state, dict) and state.get("binding"):
                state["binding"] = ""
                raw = json.dumps(state, ensure_ascii=True, separators=(",", ":")).encode()
                web_assets.replace_bytes(path, raw)
                if digest(path) != hashlib.sha256(raw).hexdigest():
                    raise backup.BackupError("restored sync state checksum differs")
        except ValueError:
            # Opaque legacy bytes have no usable automatic-change binding.
            return

    def mark(self):
        record = dict(backup=self.saved.id, safety=self.kept.name, time=datetime.now(timezone.utc).isoformat())
        web_assets.replace_bytes(self.marker, json.dumps(record).encode())

    def swap(self):
        if not self.section:
            return
        _check_detector(self.data / managed.WEB)
        for role in ROOTS:
            live, old, new = self.data / role, self.kept / role, self.stage / role
            present = managed._directory_chain(live) is not None
            self.attempted.append((role, present))
            users = self.config.watch.users_database
            if role == managed.INVENTORIES and managed._pending_change(live) and users.is_file():
                # Let any recovery already publishing under BEGIN IMMEDIATE finish first.
                with UserStore(users).transaction():
                    _move(live, old)
            elif present:
                _move(live, old)
            if new.exists():
                _move(new, live)

    def undo(self):
        for role, present in reversed(self.attempted):
            live, old = self.data / role, self.kept / role
            if present and not old.exists():
                continue
            if managed._directory_chain(live):
                _move(live, self.kept / ("replaced-" + role))
            if present:
                _move(old, live)

    def finish(self, rollback=False):
        if rollback and self.previous:
            web_assets.replace_bytes(self.marker, json.dumps(self.previous).encode())
        else:
            self.marker.unlink(missing_ok=True)
            sync_directory(self.data)


def client_summary(config, section):
    try:
        saved = {Path(row["basename"]).stem for row in section["files"]
                 if row["role"] in (managed.INVENTORIES, managed.ASSETS)
                 and row["basename"].endswith((".client", ".json"))}
        live = {}
        for role in (managed.ASSETS, managed.INVENTORIES):
            directory = config.database_path.parent / role
            if managed._directory_chain(directory):
                for path in directory.iterdir():
                    if (path.suffix in (".client", ".json") and managed_inventory.KEY.fullmatch(path.stem)
                            and (path.suffix == ".client" or path.stem not in live)):
                        live[path.stem] = path
        missing = sorted(live.keys() - saved)
        labels = []
        for key in missing[:10]:
            path = live[key]
            try:
                value = web_inventory.decode_json(web_inventory.read_bytes(path))
                name = (value[0] if isinstance(value, list) else value)
                labels.append(web_assets.client_label(name["name" if path.suffix == ".client" else "client"]))
            except (OSError, ValueError, TypeError, KeyError, IndexError, CVEBeaconError):
                labels.append(key[:12])
        if not missing:
            return " Every current client is in this backup."
        more = f" and {len(missing) - len(labels)} more" if len(missing) > len(labels) else ""
        return (f" {len(missing)} client{'' if len(missing) == 1 else 's'} ({', '.join(labels)}{more}) "
                "will be kept aside and no longer active.")
    except (OSError, CVEBeaconError):
        return " Live clients could not be counted. Live-only clients will be kept aside and no longer active."
