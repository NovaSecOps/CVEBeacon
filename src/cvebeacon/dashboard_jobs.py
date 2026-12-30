"""Background jobs, persistent job history and the shared single-flight lock.

Dashboard operations run as short-lived children of the same ``cvebeacon``
command line, using the same configuration and exit codes. The child takes the
required storage locks itself; the dashboard waits for scheduled or interactive
runs before starting it. Channel tests have a separate, single-job lane.
"""

from __future__ import annotations

import os
import atexit
import queue
from contextlib import ExitStack, closing
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
import json
import logging
import signal
import sqlite3
import stat
import subprocess
import sys
import threading
import time
import uuid
from typing import Callable, Iterable

from . import restore_marker
from .config import AppConfig
from .errors import CVEBeaconError, ConfigurationError, StateError
from .locking import OperationLock, RunInProgress, DASHBOARD_LOCK_CONFLICT_EXIT, dashboard_job_id
from .private_storage import private_directory, private_file, validate_file
from .launching import command_prefix, child_environment
from .state import ASSET_WARNINGS, OPTIONAL_WARNINGS, STORED_FINDING_ERROR
from .watch.users import _pin_database

LOG = logging.getLogger(__name__)
WORKER_RETRY_MAX_SECONDS = 5.0
LOCK_WAIT_TIMEOUT_SECONDS = 6 * 60 * 60
LOCK_WAIT_POLL_SECONDS = 0.25
LOCK_FREE_OPERATIONS = frozenset({"notify-test"})

JOB_STATUSES = ("queued", "running", "succeeded", "failed", "cancelled")
ACTIVE_STATUSES = frozenset({"queued", "running"})
TERMINAL_STATUSES = frozenset({"succeeded", "failed", "cancelled"})
MAX_JOBS = 200
MAX_PENDING_JOBS = 20
CANCEL_GRACE_SECONDS = 3.0
TERMINATE_GRACE_SECONDS = 2.0
MAX_HISTORY = MAX_JOBS
MAX_LOG_BYTES = 128 * 1024
MAX_LOG_TAIL = 16 * 1024
WINDOWS_INTERRUPT_EXIT = 0xC000013A

RUN_OPERATIONS = (
    "scan",
    "watch-sync",
    "watch-evaluate",
    "watch-notify",
    "watch-run",
    "run",
)
RETRY_OPERATIONS = ("watch-retry-failed", "watch-retry-ambiguous")
FULL_HISTORY_OPERATIONS = frozenset({"watch-sync", "watch-run", "run"})
WATCH_OPERATIONS = frozenset(RUN_OPERATIONS[1:-1]) | frozenset(RETRY_OPERATIONS) | {"notify-test", "watch-refresh"}
EXPOSURE_LOOKUP_OPERATION = "web-exposure-lookup"

OPERATION_LABELS = {
    "scan": "Scan inventory",
    "web-detect": "Detect client web technologies",
    "web-plan": "Show planned web requests",
    EXPOSURE_LOOKUP_OPERATION: "Run Shodan host lookup",
    "watch-sync": "Synchronise watch data",
    "watch-refresh": "Fetch or refresh a CVE",
    "watch-evaluate": "Evaluate every stored CVE",
    "watch-notify": "Deliver pending alerts",
    "watch-retry-failed": "Retry failed deliveries",
    "watch-retry-ambiguous": "Retry Unsure deliveries",
    "watch-run": "Watch run",
    "run": "Run scan and watch together",
    "notify-test": "Send channel test",
    "backup-create": "Create backup",
    "backup-verify": "Verify backup",
    "backup-restore": "Restore backup",
}

BACKUP_OPERATIONS = frozenset({"backup-create", "backup-verify", "backup-restore"})

DATA_CHANGING = frozenset(
    operation for operation in OPERATION_LABELS if operation != "notify-test"
)

EXIT_MEANINGS = {
    0: "Completed",
    1: "Cancelled or a required confirmation was refused",
    2: "Validation or operational failure",
    3: "Notification delivery failure",
    4: "Completed with uncertain coverage or degraded sources",
    5: "Completed with degraded optional operations",
    75: "Another run was in progress",
    130: "Interrupted (exit 130)",
    143: "Terminated after cleanup",
    WINDOWS_INTERRUPT_EXIT: "Interrupted (exit 130)",
}


def normalize_exit_code(code: int | None) -> tuple[int | None, bool]:
    """Map an unhandled Windows break to the shared interrupt result.

    Returning true means the child was stopped by the default CTRL_BREAK
    action and did not run a cleanup handler.
    """
    if code == WINDOWS_INTERRUPT_EXIT:
        return 130, True
    return code, False


def exit_meaning(code: int | None, operation: str | None = None) -> str:
    if code is None:
        return "Not finished"
    if code < 0:
        return f"Terminated by signal {-code}"
    if code == 1 and operation == "backup-create":
        return "Saved without managed data"
    return EXIT_MEANINGS.get(code, "Unrecognised exit code")


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


@dataclass(frozen=True, slots=True)
class Job:
    id: int
    operation: str
    status: str
    started_by: str
    created_at: str
    started_at: str | None
    ended_at: str | None
    exit_code: int | None
    cancel_requested: bool
    log_path: str
    message: str | None
    argv: tuple[str, ...] = ()
    audit_pending: str | None = None
    cancelled_by: str | None = None

    @property
    def scan_run_id(self) -> str | None:
        """Keep the same run identity through queue retries and dashboard restarts."""
        if self.operation in {"scan", "run"}:
            return str(uuid.uuid5(uuid.NAMESPACE_URL, f"cvebeacon:scan:{self.created_at}:{self.id}"))
        return None

    @property
    def label(self) -> str:
        return OPERATION_LABELS.get(self.operation, self.operation)

    @property
    def active(self) -> bool:
        return self.status in ACTIVE_STATUSES

    @property
    def exit_meaning(self) -> str:
        return exit_meaning(self.exit_code, self.operation)


class JobHistoryUnavailable(StateError):
    """The existing history could not be opened for reading."""


class JobStore:
    """A private directory holding the last ``MAX_JOBS`` jobs and their logs."""

    def __init__(self, directory: Path):
        self.directory = Path(directory).absolute()
        self.path = self.directory / "dashboard-jobs.db"
        self.log_directory = self.directory

    def _connect(self, *, readonly=False) -> sqlite3.Connection:
        try:
            private_directory(self.path.parent, owner_only=True, create=not readonly)
            if readonly and not stat.S_ISREG(self.path.lstat().st_mode):
                raise StateError("dashboard job history must be a regular file")
            if os.name == "posix":
                # Process-lifetime pins avoid closing raw descriptors while
                # another SQLite connection holds POSIX record locks.
                descriptor, created = _pin_database(self.path, create=not readonly)
                if created:
                    os.fchmod(descriptor, 0o600)
                validate_file(descriptor, self.path)
            else:
                descriptor = private_file(self.path, create=not readonly, readonly=readonly)
            expected = os.fstat(descriptor)
            try:
                if readonly:
                    # Permit SQLite to recover a hot journal without creating a missing database.
                    connection = sqlite3.connect(f"{self.path.as_uri()}?mode=rw", uri=True, timeout=30)
                else:
                    connection = sqlite3.connect(self.path, timeout=30)
                actual = self.path.lstat()
                if (actual.st_dev, actual.st_ino) != (expected.st_dev, expected.st_ino):
                    connection.close()
                    raise StateError("dashboard job history was replaced while opening")
                validate_file(descriptor, self.path)
            finally:
                if os.name == "nt":
                    os.close(descriptor)
            connection.row_factory = sqlite3.Row
            connection.execute("PRAGMA temp_store = MEMORY")
            if readonly:
                connection.execute("PRAGMA query_only = ON")
                return connection
            connection.execute(
                "CREATE TABLE IF NOT EXISTS dashboard_job ("
                "id INTEGER PRIMARY KEY AUTOINCREMENT,"
                "operation TEXT NOT NULL,"
                "status TEXT NOT NULL,"
                "started_by TEXT NOT NULL,"
                "created_at TEXT NOT NULL,"
                "started_at TEXT,"
                "ended_at TEXT,"
                "exit_code INTEGER,"
                "cancel_requested INTEGER NOT NULL DEFAULT 0,"
                "log_path TEXT NOT NULL,"
                "argv TEXT NOT NULL,"
                "message TEXT, audit_pending TEXT, cancelled_by TEXT)"
            )
            columns = {row[1] for row in connection.execute("PRAGMA table_info(dashboard_job)")}
            for column in ("audit_pending", "cancelled_by"):
                if column not in columns:
                    connection.execute(f"ALTER TABLE dashboard_job ADD COLUMN {column} TEXT")
            connection.execute(
                "CREATE TABLE IF NOT EXISTS dashboard_action ("
                "id INTEGER PRIMARY KEY, action TEXT NOT NULL, actor TEXT NOT NULL, detail TEXT)"
            )
            connection.commit()
            return connection
        except (OSError, sqlite3.Error) as exc:
            raise StateError(
                f"cannot open dashboard job history {self.path}: {exc}"
            ) from exc

    @staticmethod
    def _job(row: sqlite3.Row) -> Job:
        try:
            argv = tuple(json.loads(row["argv"] or "[]"))
        except (TypeError, ValueError):
            argv = ()
        keys = row.keys()
        return Job(
            int(row["id"]),
            str(row["operation"]),
            str(row["status"]),
            str(row["started_by"]),
            str(row["created_at"]),
            row["started_at"],
            row["ended_at"],
            None if row["exit_code"] is None else int(row["exit_code"]),
            bool(row["cancel_requested"]),
            str(row["log_path"]),
            row["message"],
            argv,
            row["audit_pending"] if "audit_pending" in keys else None,
            row["cancelled_by"] if "cancelled_by" in keys else None,
        )

    def initialize(self) -> None:
        with closing(self._connect()):
            pass

    def create(self, operation: str, started_by: str, argv: list[str]) -> Job:
        private_directory(self.log_directory, owner_only=True)
        with closing(self._connect()) as db, db:
            # History can be older than log files still on disk after a restore.
            highest = max((int(p.stem[4:]) for p in self.log_directory.glob("job-*.log")
                           if p.stem[4:].isascii() and p.stem[4:].isdecimal()), default=0)
            if highest:
                db.execute("UPDATE sqlite_sequence SET seq=max(seq,?) WHERE name='dashboard_job'", (highest,))
                if not db.execute("SELECT 1 FROM sqlite_sequence WHERE name='dashboard_job'").fetchone():
                    db.execute("INSERT INTO sqlite_sequence VALUES ('dashboard_job', ?)", (highest,))
            cursor = db.execute(
                "INSERT INTO dashboard_job("
                "operation,status,started_by,created_at,started_at,"
                "cancel_requested,log_path,argv) VALUES (?,?,?,?,?,0,'',?)",
                (
                    operation,
                    "queued",
                    started_by,
                    _utc_now(),
                    None,
                    json.dumps(list(argv), ensure_ascii=False),
                ),
            )
            job_id = int(cursor.lastrowid)
            log_path = self.log_directory / f"job-{job_id}.log"
            db.execute(
                "UPDATE dashboard_job SET log_path=? WHERE id=?",
                (str(log_path), job_id),
            )
            db.execute(
                "DELETE FROM dashboard_job WHERE status IN ('succeeded','failed','cancelled') "
                "AND audit_pending IS NULL AND id NOT IN "
                "(SELECT id FROM dashboard_job WHERE status IN ('succeeded','failed','cancelled') "
                "ORDER BY id DESC LIMIT ?)",
                (MAX_JOBS,),
            )
            row = db.execute(
                "SELECT * FROM dashboard_job WHERE id=?", (job_id,)
            ).fetchone()
        self._remove_orphans()
        return self._job(row)

    def _remove_orphans(self) -> None:
        try:
            known = {
                Path(row[0]).name
                for row in self._rows("SELECT log_path FROM dashboard_job")
                if row[0]
            }
            for path in self.log_directory.glob("job-*.log"):
                if path.name not in known:
                    try:
                        path.unlink()
                    except OSError:
                        pass
        except (OSError, StateError):
            pass

    def _rows(self, sql: str, values: Iterable = ()) -> list[sqlite3.Row]:
        try:
            with closing(self._connect(readonly=True)) as db:
                try:
                    return list(db.execute(sql, tuple(values)).fetchall())
                except sqlite3.OperationalError as exc:
                    # A zero-byte database has no tables until the first write.
                    if "no such table" in str(exc) and db.execute("PRAGMA page_count").fetchone()[0] == 0:
                        return []
                    raise
        except (OSError, sqlite3.Error, StateError) as exc:
            raise JobHistoryUnavailable("Job history is unavailable.") from exc

    def get(self, job_id: int) -> Job | None:
        rows = self._rows("SELECT * FROM dashboard_job WHERE id=?", (job_id,))
        return self._job(rows[0]) if rows else None

    def recent(self, limit: int = MAX_HISTORY) -> tuple[Job, ...]:
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= MAX_JOBS:
            raise ValueError("invalid job history limit")
        if limit == MAX_HISTORY:
            # Retention applies to completed jobs. Active jobs have their own slots.
            sql = """SELECT * FROM dashboard_job WHERE status IN ('queued','running')
                     OR id IN (SELECT id FROM dashboard_job
                               WHERE status IN ('succeeded','failed','cancelled')
                               ORDER BY id DESC LIMIT ?) ORDER BY id DESC"""
        else:
            sql = "SELECT * FROM dashboard_job ORDER BY id DESC LIMIT ?"
        return tuple(self._job(row) for row in self._rows(sql, (limit,)))

    def active(self) -> tuple[Job, ...]:
        return tuple(
            self._job(row)
            for row in self._rows(
                "SELECT * FROM dashboard_job WHERE status IN ('queued','running') "
                "ORDER BY id"
            )
        )

    def last_failures(self) -> tuple[Job, ...]:
        """Failed jobs with no later success of the same kind; a cancelled job settles nothing."""
        return tuple(
            self._job(row)
            for row in self._rows(
                "WITH recent AS (SELECT id, operation, status FROM dashboard_job "
                "WHERE status IN ('succeeded','failed','cancelled') ORDER BY id DESC LIMIT ?) "
                "SELECT * FROM dashboard_job WHERE status='failed' AND id IN "
                "(SELECT max(id) FROM recent WHERE status!='cancelled' GROUP BY operation) ORDER BY id DESC",
                (MAX_JOBS,),
            )
        )

    def fail_interrupted(self) -> int:
        """Mark jobs abandoned by a previous dashboard process as failed."""
        with closing(self._connect()) as db, db:
            return interrupt_jobs(db)

    def discard_queued(self, job_id: int) -> None:
        with closing(self._connect()) as db, db:
            db.execute("DELETE FROM dashboard_job WHERE id=? AND status='queued'", (job_id,))

    def mark_running(self, job_id: int) -> bool:
        with closing(self._connect()) as db, db:
            cursor = db.execute(
                "UPDATE dashboard_job SET status='running',started_at=?,message=NULL "
                "WHERE id=? AND status='queued'",
                (_utc_now(), job_id),
            )
            return cursor.rowcount == 1

    def waiting(self, job_id: int, message: str) -> None:
        with closing(self._connect()) as db, db:
            db.execute("UPDATE dashboard_job SET message=? WHERE id=? AND status='queued'",
                       (message, job_id))

    def requeue_conflict(self, job_id: int) -> bool:
        with closing(self._connect()) as db, db:
            cursor = db.execute(
                "UPDATE dashboard_job SET status='queued',started_at=NULL,message=? "
                "WHERE id=? AND status='running' AND cancel_requested=0",
                ("waiting for another run to finish", job_id),
            )
            return cursor.rowcount == 1

    def cancel_queued(self, job_id: int, actor: str | None = None) -> bool:
        with closing(self._connect()) as db, db:
            cursor = db.execute(
                "UPDATE dashboard_job SET cancel_requested=1,status='cancelled',cancelled_by=?,"
                "ended_at=?,message=?,audit_pending='job_cancelled' WHERE id=? AND status='queued'",
                (
                    actor,
                    _utc_now(),
                    "Cancelled before the command started.",
                    job_id,
                ),
            )
            return cursor.rowcount == 1

    def request_cancel(self, job_id: int, actor: str | None = None) -> None:
        with closing(self._connect()) as db, db:
            db.execute(
                "UPDATE dashboard_job SET cancel_requested=1,cancelled_by=? WHERE id=?",
                (actor, job_id),
            )

    def finish(
        self,
        job_id: int,
        status: str,
        *,
        exit_code: int | None,
        message: str | None = None,
        audit_action: str | None = None,
    ) -> None:
        if status not in TERMINAL_STATUSES:
            raise ValueError("invalid terminal job status")
        pending = audit_action or "job_" + status
        with closing(self._connect()) as db, db:
            db.execute(
                "UPDATE dashboard_job SET status=?,ended_at=?,exit_code=?,"
                "message=?,audit_pending=? WHERE id=?",
                (status, _utc_now(), exit_code, message, pending, job_id),
            )

    def log_tail(self, job: Job, limit: int = MAX_LOG_TAIL) -> str:
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= MAX_LOG_TAIL:
            raise ValueError("invalid log tail limit")
        try:
            path = Path(job.log_path)
            if path != self.log_directory / f"job-{job.id}.log":
                return ""
            private_directory(self.log_directory, owner_only=True, create=False)
            descriptor = private_file(path, readonly=True)
            with os.fdopen(descriptor, "rb") as handle:
                size = os.fstat(handle.fileno()).st_size
                if size > limit:
                    handle.seek(size - limit)
                return handle.read(limit).decode("utf-8", "replace")
        except (OSError, StateError):
            return ""

    def pending_audits(self) -> list[tuple[Job, str]]:
        return [(self._job(row), row["audit_pending"]) for row in self._rows(
            "SELECT * FROM dashboard_job WHERE audit_pending IS NOT NULL")]

    def clear_audit(self, job_id: int) -> None:
        with closing(self._connect()) as db, db:
            db.execute("UPDATE dashboard_job SET audit_pending=NULL WHERE id=?", (job_id,))

    def queue_action(self, action: str, actor: str, detail: str | None) -> int:
        with closing(self._connect()) as db, db:
            return int(db.execute(
                "INSERT INTO dashboard_action(action,actor,detail) VALUES (?,?,?)",
                (action, actor, detail),
            ).lastrowid)

    def pending_actions(self):
        return self._rows("SELECT * FROM dashboard_action ORDER BY id")

    def clear_action(self, action_id: int) -> None:
        with closing(self._connect()) as db, db:
            db.execute("DELETE FROM dashboard_action WHERE id=?", (action_id,))


def restore_history(staged, live, *, undo):
    """Preserve only the running recovery job when undoing a CLI restore from the dashboard."""
    with closing(sqlite3.connect(staged)) as db, db:
        if not undo:
            interrupt_jobs(db)
        elif job_id := dashboard_job_id():
            with closing(sqlite3.connect(live.as_uri() + "?mode=ro", uri=True)) as source:
                row = source.execute(
                    "SELECT * FROM dashboard_job WHERE id=? AND operation='backup-restore' AND status='running'",
                    (job_id,),
                ).fetchone()
            if row:
                db.execute("INSERT INTO dashboard_job VALUES (" + ",".join("?" for _ in row) + ")", row)


def interrupt_jobs(db: sqlite3.Connection) -> int:
    """Apply the same interrupted-job status at startup and to restored history."""
    columns = {row[1] for row in db.execute("PRAGMA table_info(dashboard_job)")}
    if not columns:
        return 0
    audit = ",audit_pending='job_failed'" if "audit_pending" in columns else ""
    return db.execute(
        "UPDATE dashboard_job SET status='failed',ended_at=?,message=?"
        + audit + " WHERE status IN ('queued','running')",
        (_utc_now(), "The dashboard stopped before this job finished."),
    ).rowcount


class _JobLog:
    """Capture through one checked descriptor, with bounded tail rotation.

    Rotation rewrites the open file in place. Renaming or replacing a log that
    is still open is refused on Windows, and an in-place rewrite keeps capture
    bound to the descriptor checked at open time.
    """

    def __init__(self, path: str | Path):
        self.path = Path(path)
        private_directory(self.path.parent, owner_only=True)
        descriptor = private_file(self.path, create=True, exclusive=True)
        self._handle = os.fdopen(descriptor, "w+b", buffering=0)
        self._size = 0

    def write(self, chunk: bytes) -> None:
        if not chunk:
            return
        chunk = chunk[-MAX_LOG_BYTES:]
        if self._size + len(chunk) > MAX_LOG_BYTES:
            keep = MAX_LOG_BYTES - len(chunk)
            self._handle.seek(max(0, self._size - keep))
            tail = self._handle.read(keep)
            self._handle.seek(0)
            self._handle.write(tail)
            self._handle.truncate(len(tail))
            self._size = len(tail)
        self._handle.seek(self._size)
        self._handle.write(chunk)
        self._size += len(chunk)

    def close(self) -> None:
        self._handle.close()


def channel_names(config: AppConfig) -> tuple[str, ...]:
    return tuple(channel.name for channel in config.watch.channels)


def full_history_confirmation_required(config: AppConfig) -> bool:
    return full_history_state(config) is not False


def full_history_state(config: AppConfig) -> bool | None:
    """Whether the next sync starts full history, or None if we cannot check."""
    if not config.watch.enabled:
        return False
    database = Path(config.watch.database)
    metadata: dict[str, str] = {}
    try:
        if not stat.S_ISREG(database.stat().st_mode):
            return None
        # Let SQLite read committed WAL frames and respect locks without waiting.
        with closing(sqlite3.connect(
            f"{database.resolve().as_uri()}?mode=ro", uri=True, timeout=0
        )) as db:
            metadata = dict(db.execute("SELECT key,value FROM watch_meta"))
    except FileNotFoundError:
        pass  # A new store uses the configured initial mode.
    except (sqlite3.Error, OSError, ValueError):
        return None
    first_run = "initialized_at" not in metadata
    if not first_run:
        return False
    mode = metadata.get("initial_mode") or config.watch.initial
    return mode == "full" and metadata.get("nvd_cursor") is None


def build_command(
    config: AppConfig,
    operation: str,
    *,
    confirmed: bool = False,
    channel: str | None = None,
    client: str | None = None,
    backup_id: str | None = None,
    include_secrets: bool = False,
    include_managed: bool = True,
    compress_state: bool = False,
    created_by: str | None = None,
    cve_id: str | None = None,
    actor: str | None = None,
    account_consent: str | None = None,
) -> list[str]:
    """Build the CLI child command without a shell or any secret value."""
    if operation not in OPERATION_LABELS:
        raise ConfigurationError("unknown operation")
    if operation in WATCH_OPERATIONS and not config.watch.enabled:
        raise ConfigurationError("watch mode is disabled; set [watch] enabled = true")
    if operation == "scan" and config.effective_inventory is None:
        raise ConfigurationError(
            "this configuration has no inventory; scans cannot run"
        )
    if operation == "run" and config.effective_inventory is None:
        raise ConfigurationError(
            "this configuration has no inventory; upload a client inventory "
            "to use the combined run, or choose a watch operation"
        )
    base = [
        *command_prefix(),
        "--config",
        str(config.config_path),
    ]
    if operation in BACKUP_OPERATIONS:
        if operation == "backup-create":
            args = [*base, "backup", "create"]
            if include_secrets:
                args.append("--include-secrets")
            if compress_state:
                args.append("--compress-state")
            if not include_managed:
                args.append("--no-managed")
            if created_by:
                args.extend([f"--created-by={created_by}"])
            return args
        if not isinstance(backup_id, str) or not backup_id:
            raise ConfigurationError("choose a retained backup")
        action = "restore" if operation == "backup-restore" else "verify"
        flags = ["--yes"] if operation == "backup-restore" else []
        if flags and not include_managed:
            flags.append("--no-managed")
        return [*base, "backup", action, backup_id, *flags]
    if operation in {"web-detect", "web-plan"}:
        from .web_assets import client_label, require_companion
        require_companion()
        label = client_label(client)
        plan = ["--plan"] if operation == "web-plan" else []
        if label.startswith("-"):
            return [*base, "web-detect", *plan, "--", label]
        return [*base, "web-detect", label, *plan]
    if operation == EXPOSURE_LOOKUP_OPERATION:
        from .web_assets import client_label
        label = client_label(client)
        args = [*base, "web", "exposure-lookup", f"--client={label}"]
        if account_consent is not None:
            args.extend(["--shodan-account", f"--consent-at={account_consent}"])
        if actor:
            args.append(f"--actor={actor}")
        return args
    if operation == "scan":
        return [*base, "scan"]
    if operation == "watch-refresh":
        from .watch.reported import normalize_cve_id
        return [*base, "watch", "refresh", normalize_cve_id(cve_id)]
    if operation == "watch-sync":
        args = [*base, "watch", "sync"]
    elif operation == "watch-evaluate":
        args = [*base, "watch", "evaluate", "--all", "--yes"]
    elif operation == "watch-notify":
        args = [*base, "watch", "notify"]
    elif operation == "watch-retry-failed":
        args = [*base, "watch", "notify", "--retry-failed"]
    elif operation == "watch-retry-ambiguous":
        args = [*base, "watch", "notify", "--retry-ambiguous"]
    elif operation == "watch-run":
        args = [*base, "watch", "run"]
    elif operation == "run":
        args = [*base, "run"]
    elif operation == "notify-test":
        if channel not in channel_names(config):
            raise ConfigurationError("unknown watch channel")
        return [*base, "watch", "notify", "test", channel]
    else:  # pragma: no cover - guarded by the operation check above
        raise ConfigurationError("unknown operation")
    if operation in FULL_HISTORY_OPERATIONS and full_history_confirmation_required(config):
        if not confirmed:
            raise ConfigurationError(
                "full-history confirmation is required before this operation"
            )
        args.append("--yes")
    return args


def _windows_console_available() -> bool:
    import ctypes
    return bool(ctypes.windll.kernel32.GetConsoleCP())


class JobQueueFull(CVEBeaconError):
    """The bounded set of pending jobs is full."""


class JobConflict(CVEBeaconError):
    """A submission conflicts with a job that is already active."""


class _JobStorageTransition:
    """A reserved job-manager configuration update, published after a save."""

    def __init__(self, manager, config, users, store):
        self.manager = manager
        self.config = config
        self.users = users
        self.store = store

    def publish(self) -> None:
        self.manager._publish_reconfigure(self.config, self.users, self.store)

    def abort(self) -> None:
        self.manager._abort_reconfigure()


class _JobLane:
    def __init__(self):
        self._queue: list[int] = []
        self._thread: threading.Thread | None = None
        self._process: subprocess.Popen | None = None
        self._running: int | None = None
        self._cancel_deadline: float | None = None


class JobManager(_JobLane):
    """Serialize state-changing jobs and independently serialize channel tests."""

    def __init__(
        self,
        config: AppConfig,
        users,
        *,
        store: JobStore | None = None,
        command_builder: Callable[..., list[str]] = build_command,
    ):
        self.config = config
        self.users = users
        self.store = store or JobStore(
            Path(config.database_path).parent / "dashboard-jobs"
        )
        self.command_builder = command_builder
        self._defer_interrupted = restore_marker.present(config.database_path.parent)
        try:
            if not self._defer_interrupted:
                self.store.fail_interrupted()
        except CVEBeaconError:
            # A missing or read-only state directory is reported when an
            # operations page or job is requested.
            pass
        self._condition = threading.Condition()
        super().__init__()
        self._free_lane = _JobLane()
        self._audit_lock = threading.RLock()
        self._stopping = False
        self._reserved = False
        self.maintenance_lock = threading.Lock()
        try:
            if self.store.pending_audits() or self.store.pending_actions():
                self.start_thread()
        except CVEBeaconError:
            pass

    def maintenance_config(self) -> AppConfig | None:
        """Snapshot the active generation without waiting behind job or storage I/O."""
        if not self._condition.acquire(blocking=False):
            return None
        try:
            return None if self._stopping or self._reserved else self.config
        finally:
            self._condition.release()

    def reserve_reconfigure(self, config: AppConfig, users):
        """Reserve a job-manager update before a configuration is committed.

        The manager stays on its current store until ``publish``. Reservations
        block new submissions so a concurrent job cannot invalidate a storage
        move between the preflight and the live configuration replacement.
        """
        store = JobStore(Path(config.database_path).parent / "dashboard-jobs")
        changed = store.path != self.store.path
        with self.maintenance_lock, self._condition:
            if self._reserved:
                raise ConfigurationError(
                    "A dashboard job configuration change is already in progress")
            if changed and (
                any(lane._queue or lane._running is not None
                    or (lane._thread is not None and lane._thread.is_alive())
                    for lane in self._lanes())
            ):
                raise ConfigurationError(
                    "Cannot change dashboard job storage while a job or pending job audit is active"
                )
            if changed:
                try:
                    store.fail_interrupted()
                except CVEBeaconError as exc:
                    raise ConfigurationError(
                        "Cannot use the destination dashboard job storage") from exc
            self._reserved = True
        return _JobStorageTransition(self, config, users, store)

    def _publish_reconfigure(self, config, users, store) -> None:
        changed = store.path != self.store.path
        with self._condition:
            self.config = config
            self.users = users
            self.store = store
            self._reserved = False
            self._condition.notify_all()
        if changed:
            try:
                if self.store.pending_audits() or self.store.pending_actions():
                    self.start_thread()
            except Exception:
                LOG.warning("Destination job storage could not be recovered; restart may be required.")

    def _abort_reconfigure(self) -> None:
        with self._condition:
            self._reserved = False
            self._condition.notify_all()

    def reconfigure(self, config: AppConfig, users) -> None:
        """Point the process-wide manager at a reloaded configuration."""
        transition = self.reserve_reconfigure(config, users)
        try:
            transition.publish()
        except BaseException:
            transition.abort()
            raise

    def start_thread(self) -> None:
        with self._condition:
            if self._stopping:
                return
            for lane in self._lanes():
                if lane is self._free_lane and not lane._queue:
                    continue
                if lane._thread is not None and lane._thread.is_alive():
                    continue
                lane._thread = threading.Thread(
                    target=self._loop, args=(lane,),
                    name="cvebeacon-channel-tests" if lane is self._free_lane else "cvebeacon-dashboard-jobs",
                    daemon=True,
                )
                lane._thread.start()
            atexit.register(self.shutdown)

    def _lanes(self):
        return (self, self._free_lane)

    def _lane(self, operation: str):
        return self._free_lane if operation in LOCK_FREE_OPERATIONS else self

    def queue_details(self) -> dict[int, str]:
        """Compute positions from durable rows, including a worker waiting for a lock."""
        active = self.store.active()
        details = {}
        for lane in self._lanes():
            ahead = None
            position = 0
            for job in active:
                if self._lane(job.operation) is not lane:
                    continue
                if job.status == "queued":
                    position += 1
                    reason = (f"behind job {ahead.id} ({ahead.label})" if ahead else
                              job.message or "waiting for the worker to start")
                    details[job.id] = f"Queue position {position}: {reason}"
                ahead = job
        return details

    def submit(
        self,
        operation: str,
        *,
        started_by: str,
        argv: list[str],
        audit: bool = True,
        conflict: Callable[[tuple[Job, ...]], str | None] | None = None,
    ) -> Job:
        if operation not in OPERATION_LABELS:
            raise ConfigurationError("unknown operation")
        with self._condition, ExitStack() as locks:
            if self._stopping:
                raise ConfigurationError("the dashboard is stopping")
            if self._reserved:
                raise ConfigurationError(
                    "a configuration change is in progress; try again")
            if operation == "backup-restore":
                from .backup import _locked
                locks.enter_context(_locked(self.config, operation))
            elif message := restore_marker.warning(self.config):
                raise ConfigurationError(message)
            if self._defer_interrupted:
                self.store.fail_interrupted()
                self._defer_interrupted = False
            self.store.initialize()
            active = self.store.active()
            if len(active) >= MAX_PENDING_JOBS:
                raise JobQueueFull("the job queue is full; wait for a job to finish")
            if conflict is not None:
                message = conflict(active)
                if message:
                    raise JobConflict(message)
            job = self.store.create(operation, started_by, argv)
            if operation != "backup-restore" and (message := restore_marker.warning(self.config)):
                self.store.discard_queued(job.id)
                raise ConfigurationError(message)
            try:
                if audit:
                    self.users.record_action(
                        "job_started", username=started_by, actor=started_by,
                        detail=f"{job.id}:{job.operation}",
                    )
            except Exception:
                self.store.finish(
                    job.id, "failed", exit_code=None,
                    message="The job audit entry could not be recorded.",
                )
                raise
            self._lane(operation)._queue.append(job.id)
            self._condition.notify_all()
        self.start_thread()
        return job

    def cancel(self, job_id: int, *, actor: str | None = None) -> bool:
        try:
            with self._condition:
                if self.store.path.exists():
                    self.store.initialize()
                job = self.store.get(job_id)
                if job is None or not job.active:
                    return False
                self.users.record_action(
                    "job_cancel_requested", username=job.started_by,
                    actor=actor or job.started_by, detail=f"{job.id}:{job.operation}",
                )
                if self.store.cancel_queued(job_id, actor or job.started_by):
                    lane = self._lane(job.operation)
                    if job_id in lane._queue:
                        lane._queue.remove(job_id)
                    self._audit_finished(self.store.get(job_id), "job_cancelled")
                    self._condition.notify_all()
                    return True
                self.store.request_cancel(job_id, actor or job.started_by)
                lane = self._lane(job.operation)
                process = lane._process
                if lane._running == job_id and process is not None and process.poll() is None:
                    if lane._cancel_deadline is None:
                        lane._cancel_deadline = time.monotonic() + CANCEL_GRACE_SECONDS
                        try:
                            self._interrupt(process)
                        except OSError:
                            pass
                self._condition.notify_all()
                return True
        except Exception:
            # An unavailable cancellation row must not prevent supervision of
            # an already running child. Preserve the error for the requester.
            with self._condition:
                process = next((lane._process for lane in self._lanes() if lane._running == job_id), None)
            if process is not None:
                self._stop_process(process)
            raise

    @staticmethod
    def _interrupt(process: subprocess.Popen) -> None:
        if os.name == "nt":  # pragma: no cover - exercised on Windows
            process.send_signal(signal.CTRL_BREAK_EVENT)
            return
        try:
            os.killpg(os.getpgid(process.pid), signal.SIGINT)
        except (ProcessLookupError, PermissionError):
            process.send_signal(signal.SIGINT)

    def wait(
        self,
        job_id: int,
        *,
        timeout: float = 10.0,
        statuses: frozenset[str] = TERMINAL_STATUSES,
    ) -> Job | None:
        deadline = time.monotonic() + timeout
        while True:
            job = self.store.get(job_id)
            if job is not None and job.status in statuses:
                return job
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return job
            with self._condition:
                self._condition.wait(min(0.05, remaining))

    def _loop(self, lane) -> None:
        try:
            self._work_loop(lane)
        finally:
            with self._condition:
                if lane._thread is threading.current_thread():
                    lane._thread = None
                    if all(item._thread is None for item in self._lanes()):
                        atexit.unregister(self.shutdown)
                    self._condition.notify_all()

    def _work_loop(self, lane) -> None:
        backoff = 0.5
        while True:
            with self._condition:
                if not lane._queue and not self._stopping:
                    self._condition.wait(backoff)
                if self._stopping:
                    return
            try:
                audited = self.retry_audits()
                with self._condition:
                    if not lane._queue:
                        if not self.store.pending_audits() and not self.store.pending_actions():
                            lane._thread = None
                            if all(item._thread is None for item in self._lanes()):
                                atexit.unregister(self.shutdown)
                            return
                        backoff = 0.5 if audited else min(backoff * 2, WORKER_RETRY_MAX_SECONDS)
                        continue
                    if self._stopping:
                        return
                    # Keep the identifier queued until its initial read succeeds.
                    job_id = lane._queue[0]
                    job = self.store.get(job_id)
                    lane._queue.pop(0)
                backoff = 0.5
            except Exception:
                LOG.warning("Dashboard job storage is unavailable; retrying.")
                with self._condition:
                    if not self._stopping:
                        self._condition.wait(backoff)
                backoff = min(backoff * 2, WORKER_RETRY_MAX_SECONDS)
                continue
            try:
                if job is None or job.status != "queued":
                    continue
                if job.cancel_requested:
                    self.store.finish(
                        job_id, "cancelled", exit_code=None,
                        message="Cancelled before the command started.",
                    )
                    self._audit_finished(self.store.get(job_id), "job_cancelled")
                    continue
                self._run_job(job)
            except Exception:
                LOG.warning("The dashboard could not complete a job; retaining its stored outcome.")
                try:
                    job = self.store.get(job_id)
                    if job is not None and job.status in ACTIVE_STATUSES:
                        self.store.finish(
                            job_id, "failed", exit_code=None,
                            message="The dashboard could not run this job.",
                        )
                        self._audit_finished(self.store.get(job_id), "job_failed")
                except Exception:
                    LOG.warning("Job outcome storage is unavailable; restart recovery is required.")
            finally:
                with self._condition:
                    lane._running = None
                    lane._process = None
                    lane._cancel_deadline = None
                    self._condition.notify_all()

    def _wait_for_lock(self, job: Job, deadline: float) -> bool:
        previous = None
        while True:
            with self._condition:
                current = self.store.get(job.id)
                if self._stopping or current is None or current.status != "queued":
                    return False
                holder = OperationLock(self.config, job.operation).probe()
                if time.monotonic() >= deadline:
                    self.store.finish(job.id, "failed", exit_code=None, message=str(RunInProgress(holder)))
                    self._audit_finished(self.store.get(job.id), "job_failed")
                    return False
                if holder is None:
                    return True
                message = f"waiting for {holder} to finish"
                if message != previous:
                    self.store.waiting(job.id, message)
                    previous = message
                self._condition.wait(min(LOCK_WAIT_POLL_SECONDS, max(0, deadline - time.monotonic())))

    def _run_job(self, job: Job) -> None:
        age = max(0, (datetime.now(timezone.utc) - datetime.fromisoformat(job.created_at)).total_seconds())
        deadline = time.monotonic() + max(0, LOCK_WAIT_TIMEOUT_SECONDS - age)
        lane = self._lane(job.operation)
        log = None
        try:
            with self._condition:
                lane._running = job.id
            while True:
                if job.operation in DATA_CHANGING and not self._wait_for_lock(job, deadline):
                    return
                if not job.argv:
                    self.store.finish(job.id, "failed", exit_code=None, message="The job has no command.")
                    self._audit_finished(self.store.get(job.id), "job_failed")
                    return
                if log is None:
                    log = _JobLog(job.log_path)
                if not self._run_attempt(job, log):
                    return
        finally:
            if log is not None:
                log.close()

    def _run_attempt(self, job: Job, log) -> bool:
        argv = list(job.argv)
        lane = self._lane(job.operation)
        if not self.store.mark_running(job.id):
            # A queued cancel won the race before the worker started it.
            return False
        with self._condition:
            lane._running = job.id
        process = None
        reader = None
        forced = False
        code: int | None = None
        chunks = queue.Queue(maxsize=16)
        reader_stop = threading.Event()

        def capture():
            try:
                while not reader_stop.is_set():
                    chunk = process.stdout.read(4096)
                    while not reader_stop.is_set():
                        try:
                            chunks.put(chunk, timeout=0.1)
                            break
                        except queue.Full:
                            pass
                    if not chunk:
                        return
            except Exception as exc:
                while not reader_stop.is_set():
                    try:
                        chunks.put(exc, timeout=0.1)
                        break
                    except queue.Full:
                        pass

        try:
            if os.name == "nt" and not _windows_console_available():
                raise ConfigurationError("background jobs require a Windows console for cooperative cancellation")
            with self._condition:
                if self._stopping:
                    return False  # The row is retained for restart recovery.
                environment = child_environment(self.config)
                environment["CVEBEACON_DASHBOARD_JOB"] = str(job.id)
                if job.scan_run_id:
                    environment["CVEBEACON_DASHBOARD_SCAN_ID"] = job.scan_run_id
                process = subprocess.Popen(
                    argv,
                    cwd=sys.prefix,
                    env=environment,
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.STDOUT,
                    bufsize=0,
                    start_new_session=os.name != "nt",
                    creationflags=(subprocess.CREATE_NEW_PROCESS_GROUP if os.name == "nt" else 0),
                )
                lane._process = process
            reader = threading.Thread(target=capture, daemon=True)
            reader.start()
            output_done = False
            while True:
                current = self.store.get(job.id)
                with self._condition:
                    if (self._stopping or (current and current.cancel_requested)) and lane._cancel_deadline is None:
                        lane._cancel_deadline = time.monotonic() + CANCEL_GRACE_SECONDS
                        try:
                            self._interrupt(process)
                        except OSError:
                            pass
                    deadline = lane._cancel_deadline
                if deadline is not None and time.monotonic() >= deadline and process.poll() is None:
                    forced = self._stop_process(process, interrupt=False)
                if output_done:
                    if process.poll() is not None:
                        break
                    time.sleep(0.05)
                    continue
                try:
                    chunk = chunks.get(timeout=0.05)
                except queue.Empty:
                    continue
                if isinstance(chunk, Exception):
                    raise chunk
                if not chunk:
                    output_done = True
                    continue
                log.write(chunk)
            code, unclean_interrupt = normalize_exit_code(process.wait())
            forced = forced or unclean_interrupt
        finally:
            # Capture/store failures must not detach a child that still owns
            # monitoring state. Stop and reap before the worker clears it.
            if process is not None and process.poll() is None:
                forced = self._stop_process(process) or forced
            reader_stop.set()
            if process is not None and process.stdout is not None:
                process.stdout.close()
            if reader is not None:
                reader.join(timeout=1)
        with self._condition:
            lane._process = None
            lane._cancel_deadline = None
            if (code == DASHBOARD_LOCK_CONFLICT_EXIT and job.operation in DATA_CHANGING
                    and not forced and not self._stopping and self.store.requeue_conflict(job.id)):
                return True
            current = self.store.get(job.id)
        requested = bool(current and current.cancel_requested)
        audit_action = None
        if requested:
            status = "cancelled"
            message = (
                "Cancellation required forced termination; cleanup is not confirmed."
                if forced else "Cancelled by interrupt; the command had an opportunity to run cleanup."
            )
            audit_action = "job_cancelled"
        elif code == 130:
            status = "failed"
            message = (
                "Interrupted externally and forced to terminate; cleanup is not confirmed."
                if forced
                else "Interrupted externally; the command had an opportunity to run cleanup."
            )
            audit_action = "job_interrupted"
        elif code == 0:
            status = "succeeded"
            message = None
        elif (code == 4 and job.operation in {"scan", "run"}
              and (last := self.store.log_tail(job).splitlines()[-1:]) in ([ASSET_WARNINGS], [OPTIONAL_WARNINGS])):
            status = "succeeded"
            message = last[0]
        else:
            status = "failed"
            message = exit_meaning(code, job.operation)
            if (job.operation in {"scan", "run"}
                    and f"warning: {STORED_FINDING_ERROR}" in self.store.log_tail(job).splitlines()):
                message = f"{message}. {STORED_FINDING_ERROR}"
        if job.operation == "backup-restore":
            details = [line for line in self.store.log_tail(job).splitlines()
                       if line.startswith(("restored ", "Managed files ", "warning:", "error:", "restore failed"))]
            message = " ".join(filter(None, [message, *details])) or None
        self.store.finish(
            job.id, status, exit_code=code, message=message, audit_action=audit_action
        )
        self._audit_finished(
            self.store.get(job.id),
            audit_action or {
                "succeeded": "job_succeeded",
                "failed": "job_failed",
                "cancelled": "job_cancelled",
            }[status],
        )
        return False

    @classmethod
    def _stop_process(cls, process, *, interrupt=True) -> bool:
        if process.poll() is not None:
            process.wait()
            return False
        if interrupt:
            try:
                cls._interrupt(process)
            except OSError:
                pass
            try:
                process.wait(timeout=CANCEL_GRACE_SECONDS)
                return False
            except subprocess.TimeoutExpired:
                pass
        try:
            process.terminate()
        except OSError:
            pass
        try:
            process.wait(timeout=TERMINATE_GRACE_SECONDS)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()
        return True

    def shutdown(self) -> None:
        """Reap children even when queued cancellation cannot be persisted.

        Rows whose cancellation fails remain durable; the next dashboard
        startup marks them interrupted rather than executing them again.
        """
        with self._condition:
            self._stopping = True
            queued = []
            for lane in self._lanes():
                queued.extend(lane._queue)
                if lane._running is not None:
                    queued.append(lane._running)
                lane._queue.clear()
            self._condition.notify_all()
            threads = [lane._thread for lane in self._lanes()]
        try:
            for job_id in queued:
                try:
                    self.store.cancel_queued(job_id)
                except Exception:
                    LOG.warning("Queued cancellation could not be stored; restart recovery is required.")
        finally:
            # No bookkeeping or worker read is allowed to bypass supervision.
            with self._condition:
                processes = [lane._process for lane in self._lanes()]
                for lane in self._lanes():
                    process = lane._process
                    if process is not None and process.poll() is None and lane._cancel_deadline is None:
                        lane._cancel_deadline = time.monotonic() + CANCEL_GRACE_SECONDS
                        try:
                            self._interrupt(process)
                        except OSError:
                            pass
            for thread in threads:
                if thread is not None and thread is not threading.current_thread():
                    thread.join(timeout=CANCEL_GRACE_SECONDS + TERMINATE_GRACE_SECONDS + 2)
            for process in processes:
                if process is not None and process.poll() is None:
                    self._stop_process(process, interrupt=False)
            self.retry_audits()

    def _audit_finished(self, job: Job | None, action: str) -> bool:
        if job is None:
            return True
        with self._audit_lock:
            try:
                current = self.store.get(job.id)
                if current is None or current.audit_pending != action:
                    return True
                if action == "job_cancelled":
                    actor = current.cancelled_by or job.started_by
                elif action == "job_interrupted":
                    # The dashboard did not request this stop, so no account
                    # is recorded as the cancelling actor.
                    actor = None
                else:
                    actor = job.started_by
                self.users.record_action(
                    action, username=job.started_by,
                    actor=actor,
                    detail=f"{job.id}:{job.operation}",
                )
                self.store.clear_audit(job.id)
                return True
            except Exception:
                # State and pending action are durable; retain the row/log.
                LOG.warning("A job outcome audit could not be recorded; retrying.")
                return False

    def audit_action(self, action: str, actor: str, detail: str | None = None) -> None:
        try:
            with self._audit_lock:
                action_id = self.store.queue_action(action, actor, detail)
                self.users.record_action(action, username=actor, actor=actor, detail=detail)
                self.store.clear_action(action_id)
        finally:
            self.start_thread()

    def retry_audits(self) -> bool:
        if restore_marker.present(self.config.database_path.parent):
            return False
        complete = True
        with self._audit_lock:
            try:
                actions = self.store.pending_actions()
                audits = self.store.pending_audits()
            except Exception:
                LOG.warning("Pending operation audits could not be read; retrying.")
                return False
            for row in actions:
                try:
                    self.users.record_action(
                        row["action"], username=row["actor"], actor=row["actor"], detail=row["detail"]
                    )
                    self.store.clear_action(row["id"])
                except Exception:
                    LOG.warning("An operation audit could not be recorded; retrying.")
                    complete = False
            for job, action in audits:
                if not self._audit_finished(job, action):
                    complete = False
        return complete
