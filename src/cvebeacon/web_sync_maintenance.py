"""Retry confirmed Web inventory changes while the dashboard is serving."""

import logging
import os
from pathlib import Path
from threading import Event, Thread
from time import monotonic

from . import inventory_journal, restore_marker, update_transaction, web_assets, web_inventory_sync
from .dashboard_config import _config_writer_lock
from .locking import OperationLock
from .managed_inventory import KEY
from .web_inventory import decode_json, read_bytes

LOG = logging.getLogger("cvebeacon")
BATCH_SIZE = 16
BATCH_SECONDS = 0.25
INTERVAL = 15
WARNING = "Web inventory maintenance could not finish. Check local configuration and storage."


class Maintenance:
    def __init__(self, jobs):
        self.jobs = jobs
        self.stop = Event()
        self.thread = None
        self.entries = None
        self.directory = None
        self.next_warning = 0

    def start(self):
        thread = Thread(target=self._run, name="web-inventory-maintenance", daemon=True)
        thread.start()
        self.thread = thread

    def shutdown(self):
        self.stop.set()
        if self.thread is not None:
            self.thread.join()
        self._close()

    def _run(self):
        while not self.stop.is_set():
            self.tick()
            if self.stop.wait(INTERVAL):
                break

    def _warn(self, message=WARNING):
        now = monotonic()
        if now >= self.next_warning:
            LOG.warning(message)
            self.next_warning = now + 300

    def _close(self):
        if self.entries is not None:
            self.entries.close()
            self.entries = None

    def tick(self):
        config = self.jobs.maintenance_config()
        if not config:
            return
        if not config.managed_inventory or self.stop.is_set() or restore_marker.present(config.database_path.parent):
            self._close()
            return
        try:
            update_transaction.ensure_ready("dashboard-write")
            # Match the editor's lock order. Never hold the jobs condition across I/O.
            with _config_writer_lock(config.config_path, blocking=False, allow_read_only=True):
                if not self.jobs.maintenance_lock.acquire(blocking=False):
                    return
                try:
                    if self.jobs.maintenance_config() is config:
                        self._maintain(config)
                finally:
                    self.jobs.maintenance_lock.release()
        except BlockingIOError:
            return
        except Exception:
            self._close()
            self._warn()

    def _maintain(self, config):
        if os.name == "posix":
            info = os.stat(config.config_path)
            # A root-owned file is supported. Anyone else who can write it could change what applies.
            if info.st_uid not in (0, os.geteuid()) or info.st_mode & 0o022:
                self._close()
                self._warn(f"Web inventory maintenance is off. {config.config_path.name} must belong to the "
                           "dashboard account or root, and no one else may write it.")
                return
        revision = web_inventory_sync.settled_revision(config)
        if not revision:
            self._close()
            self._warn()
            return
        lock = OperationLock(config, "client-inventory")
        if not lock.acquire():
            return
        try:
            update_transaction.ensure_ready("dashboard-write")
            if restore_marker.present(config.database_path.parent):
                self._close()
                return
            if inventory_journal.pending_exists(config.inventory_directory):
                inventory_journal.recover(config.inventory_directory, config.watch.users_database)
            directory, _ = web_assets.read_directories(config)
            try:
                info = directory.stat()
            except FileNotFoundError:
                self._close()
                return
            identity = directory, info.st_dev, info.st_ino
            if self.entries is None or self.directory != identity:
                self._close()
                self.entries = os.scandir(directory)
                self.directory = identity
            # Finish an in-flight transaction, but yield the locks before starting
            # another expensive client. Keep the iterator at the next entry.
            deadline = monotonic() + BATCH_SECONDS
            for index in range(BATCH_SIZE):
                if self.stop.is_set() or (index and monotonic() >= deadline):
                    return
                try:
                    entry = next(self.entries, None)
                except OSError:
                    self._close()
                    raise
                if entry is None:
                    self._close()
                    break
                path = Path(entry.path)
                if path.suffix != ".json" or not KEY.fullmatch(path.stem):
                    continue
                try:
                    # The iterator may predate a replacement. Read the owner under
                    # the operation lock and let the writer revalidate all inputs.
                    try:
                        data = read_bytes(path)
                    except FileNotFoundError:
                        continue
                    client = web_assets.client_label(decode_json(data)["client"])
                    if web_assets.client_key(client) != path.stem:
                        raise ValueError
                    web_inventory_sync.reconcile_locked(config, client)
                except Exception:
                    self._warn()
        finally:
            lock.release()
