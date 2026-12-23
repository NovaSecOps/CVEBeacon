"""Regression cases for the updater's recovery and diagnostic boundaries."""
from dataclasses import replace
import errno
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
from types import SimpleNamespace

import pytest

from cvebeacon import update_state, updater as u
from cvebeacon.locking import RunInProgress, RunLock
from test_updater import signed, transaction, value


pytestmark = pytest.mark.skipif(sys.platform != "linux", reason="Native updates are Linux-only")


def _audit(updater):
    return [json.loads(line) for line in (updater.policy.prefix / "update-audit.jsonl")
            .read_text(encoding="utf-8").splitlines()]


@pytest.mark.parametrize("obstacle", ["monitor", "writer"])
def test_recovery_leaves_running_dashboard_alone_if_writers_have_not_quiesced(transaction, monkeypatch, obstacle):
    updater, native, config = transaction
    updater._begin("0.1.0", "0.1.1", updater.policy.units)
    journal = updater.policy.prefix / u.JOURNAL
    initial = journal.read_bytes()
    lock = RunLock(config.watch.database.parent / u.LOCK_NAME)
    if obstacle == "monitor":

        def stop(units):
            raise u.UpdateError("monitoring service is still active")
        monkeypatch.setattr(native, "stop", stop)
    else:
        assert lock.acquire()
        updater.policy = replace(updater.policy, wait_seconds=0)
    try:
        with pytest.raises(u.UpdateError, match="recovery remains incomplete"):
            updater.recover()
        assert "freeze" not in native.calls
        assert journal.read_bytes() == initial
        assert u.read_status(config)["last_update"]["recovery_reason"] == (
            "quiesce-failed" if obstacle == "monitor" else "lock-failed")
    finally:
        lock.release()


def test_recovery_stops_a_partially_started_dashboard_while_writer_lock_is_held(transaction, monkeypatch):
    updater, native, config = transaction
    updater._begin("0.1.0", "0.1.1", updater.policy.units)
    stops = []
    started = False

    def start(units):
        nonlocal started
        started = True
        raise subprocess.TimeoutExpired("private synthetic command", 1)

    # Check both stops without ever taking or releasing recovery's lock.
    def record_stop(units):
        with pytest.raises(RunInProgress):
            with RunLock(config.watch.database.parent / u.LOCK_NAME):
                pytest.fail("dashboard stop occurred without the writer lock")
        stops.append(started)

    monkeypatch.setattr(native, "freeze", record_stop)
    monkeypatch.setattr(native, "start", start)
    with pytest.raises(u.UpdateError, match="recovery remains incomplete"):
        updater.recover()
    assert stops == [False, True]


@pytest.mark.parametrize("code", [sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED,
                                 sqlite3.SQLITE_BUSY_SNAPSHOT, sqlite3.SQLITE_LOCKED_SHAREDCACHE])
@pytest.mark.parametrize("direct", [False, True])
def test_backup_worker_times_confirmed_primary_and_extended_contention(tmp_path, monkeypatch, code, direct):
    clock = [0.0]
    attempts = []

    class Source:
        def backup(self, destination, *, pages, progress, sleep):
            attempts.append(clock[0])
            assert pages > 0
            if direct:
                error = sqlite3.OperationalError("synthetic lock contention")
                error.sqlite_errorcode = code
                raise error
            for _ in range(5):
                progress(code, 1000, 1000)
                clock[0] += sleep

        def close(self):
            pass

    monkeypatch.setattr(update_state.sqlite3, "connect", lambda *args, **kwargs: Source())
    monkeypatch.setattr(update_state.time, "monotonic", lambda: clock[0])
    monkeypatch.setattr(update_state.time, "sleep", lambda seconds: clock.__setitem__(0, clock[0] + seconds))
    with pytest.raises(update_state.BackupDatabaseBusy):
        update_state._backup_copy_worker(tmp_path / "source", tmp_path / "destination", wait_seconds=0.2)
    assert clock[0] >= 0.2 and attempts[0] == 0
    assert len(attempts) > 1 if direct else len(attempts) == 1


@pytest.mark.parametrize("terminal_failure", [False, True])
def test_backup_worker_allows_progress_near_expiry_and_preserves_terminal_errors(tmp_path, monkeypatch, terminal_failure):
    clock = [0.0]
    destination = tmp_path / "destination"
    destination.touch()

    class Connection:
        def backup(self, target, *, pages, progress, sleep):
            assert 0 < pages < 1000
            progress(sqlite3.SQLITE_BUSY, 1000, 1000)
            clock[0] = 0.29
            if terminal_failure:
                clock[0] = 0.3
                raise OSError(errno.EIO, "synthetic terminal write error")
            progress(sqlite3.SQLITE_OK, 1000 - pages, 1000)
            clock[0] = 1.0
            progress(sqlite3.SQLITE_BUSY, 1000 - pages, 1000)
            clock[0] = 1.29
            progress(sqlite3.SQLITE_DONE, 0, 1000)

        def execute(self, query):
            clock[0] = 9.0
            return self

        def fetchone(self):
            return ("ok",)

        def close(self):
            pass

    monkeypatch.setattr(update_state.sqlite3, "connect", lambda *args, **kwargs: Connection())
    monkeypatch.setattr(update_state.time, "monotonic", lambda: clock[0])
    if terminal_failure:
        with pytest.raises(OSError, match="terminal write error"):
            update_state._backup_copy_worker(tmp_path / "source", destination, wait_seconds=0.3)
    else:
        update_state._backup_copy_worker(tmp_path / "source", destination, wait_seconds=0.3)
        assert clock[0] == 9.0


def test_backup_parent_preserves_a_terminal_failure_when_a_busy_worker_exits(tmp_path, monkeypatch):
    import io

    class ExitingWorker:
        def __init__(self):
            self.args = ["snapshot worker"]
            self.stdout = io.BytesIO(b"busy\n")
            self.returncode = None

        def __enter__(self):
            return self

        def __exit__(self, *args):
            self.stdout.close()

        def communicate(self, *args, **kwargs):
            self.returncode = 1
            return b"", b""

        def poll(self):
            status, self.returncode = self.returncode, 1
            return status

        def wait(self, *args, **kwargs):
            return 1

    worker = ExitingWorker()
    monkeypatch.setattr(update_state.subprocess, "Popen", lambda *args, **kwargs: worker)
    moments = iter((0.0, 0.3))
    monkeypatch.setattr(update_state.time, "monotonic", lambda: next(moments))
    with pytest.raises(update_state.SnapshotError, match="snapshot operation failed") as error:
        update_state._copy_sqlite_bounded(tmp_path / "source", tmp_path / "destination", wait_seconds=0.3)
    assert not isinstance(error.value, update_state.BackupDatabaseBusy)


@pytest.mark.parametrize("exit_code,stdout,stderr", [
    (1, b"", b"permission denied: no crontab for service"),
    (1, b"permission denied", b"no crontab for service"),
    (1, b"", b"no crontab for another"),
    (2, b"", b"no crontab for service"),
])
def test_root_crontab_check_accepts_only_the_named_absence_diagnostic(tmp_path, monkeypatch, exit_code, stdout, stderr):
    import pwd

    account = SimpleNamespace(pw_name="service", pw_uid=1234, pw_gid=1234)
    monkeypatch.setattr(pwd, "getpwnam", lambda login: account)
    native = u.Native(u.Policy(tmp_path, tmp_path / "config", tmp_path, "service"))
    monkeypatch.setattr(u.shutil, "which", lambda *args, **kwargs: "/usr/bin/crontab")
    monkeypatch.setattr(native, "run", lambda *args, **kwargs: subprocess.CompletedProcess([], exit_code, stdout, stderr))
    with pytest.raises(u.UpdateError) as error:
        native.managed_cron()
    assert error.value.reason_code == "preflight-crontab-unreadable"


def test_crontab_uses_the_policy_login_and_refuses_a_changed_lookup(tmp_path, monkeypatch):
    import pwd

    account = SimpleNamespace(pw_name="canonical", pw_uid=1234, pw_gid=1234)
    monkeypatch.setattr(pwd, "getpwnam", lambda login: account)
    native = u.Native(u.Policy(tmp_path, tmp_path / "config", tmp_path, "service"))
    monkeypatch.setattr(u.shutil, "which", lambda *args, **kwargs: "/usr/bin/crontab")
    calls = []

    def run(argv, **kwargs):
        calls.append((argv, kwargs))
        return subprocess.CompletedProcess(argv, 1, b"", b"no crontab for service\n")

    monkeypatch.setattr(native, "run", run)
    native.managed_cron()
    assert calls[0][0] == ["crontab", "-l", "-u", "service"]
    assert not calls[0][1].get("service", False)
    assert calls[0][1]["env"]["LC_ALL"] == "C"
    monkeypatch.setattr(pwd, "getpwnam", lambda login: SimpleNamespace(
        pw_name="canonical", pw_uid=1235, pw_gid=1234))
    with pytest.raises(u.UpdateError) as error:
        native.managed_cron()
    assert error.value.reason_code == "preflight-crontab-unreadable"
    assert len(calls) == 1


@pytest.mark.parametrize("failure", ["late", "timeouts", "restart", "relisten"])
def test_health_probe_shares_deadline_and_rechecks_process_and_listener(tmp_path, monkeypatch, failure):
    native = object.__new__(u.Native)
    native.policy = u.Policy(tmp_path, tmp_path / "config", tmp_path, "service")
    clock = [0.0]
    start_id = [111]
    listener = ["10"]
    clients = []
    requests = []
    timeouts = []

    def systemctl(*, timeout=600):
        timeouts.append((clock[0], timeout))
        if failure == "timeouts":
            clock[0] += timeout
            raise subprocess.TimeoutExpired("systemctl", timeout)
        return 42

    native.dashboard_pid = systemctl
    native.process_start = lambda pid: start_id[0]
    native.listener_sockets = lambda pid: {listener[0]}
    native.owns_listener = lambda pid: True

    class Client:
        def __init__(self, *args, **kwargs):
            clients.append(self)

        def __enter__(self):
            return self

        def __exit__(self, *args):
            pass

        def stream(self, *args, timeout, **kwargs):
            requests.append(timeout)
            assert 0 < timeout <= min(2, 120 - clock[0])
            if failure == "late":
                clock[0] = 121.0
            elif failure == "restart":
                start_id[0] += 1
            elif failure == "relisten":
                listener[0] = str(int(listener[0]) + 1)

            from contextlib import nullcontext
            return nullcontext(SimpleNamespace(
                status_code=200, headers={}, iter_raw=lambda: [b'{"status":"ok","version":"0.1.1","pid":42}']))

    monkeypatch.setattr(u.httpx, "Client", Client)
    monkeypatch.setattr(u.time, "monotonic", lambda: clock[0])
    monkeypatch.setattr(u.time, "sleep", lambda seconds: clock.__setitem__(0, clock[0] + seconds))
    with pytest.raises(u.UpdateError, match="health probe failed"):
        native.probe("0.1.1")
    assert clock[0] == (121 if failure == "late" else 120)
    assert len(clients) == len(requests)
    assert all(0 < timeout <= 120 - now for now, timeout in timeouts)


@pytest.mark.parametrize("failure", ["malformed", "unclaimable", "timeout"])
def test_request_service_classifies_failures_and_keeps_details_private(transaction, monkeypatch, failure):
    updater, native, config = transaction
    request = updater.policy.data / u.REQUEST
    private = "synthetic private request text"
    if failure == "malformed":
        request.write_text(private, encoding="utf-8", newline="\n")
    else:
        u.atomic_json(request, {"version": "0.1.1", "user": "admin", "time": u.stamp()})
    if failure == "unclaimable":
        original_rename = os.rename

        def rename(source, destination, **kwargs):
            if source == request:
                raise PermissionError(private)
            return original_rename(source, destination, **kwargs)

        monkeypatch.setattr(os, "rename", rename)
    if failure == "timeout":
        def preflight(venv):
            raise subprocess.TimeoutExpired(private, 1)
        monkeypatch.setattr(native, "preflight", preflight)
    args = SimpleNamespace(update_command="apply", from_request=True, version=None,
                           config=str(config.config_path), policy="unused")
    monkeypatch.setattr(u, "unsupported_reason", lambda: None)
    monkeypatch.setattr(u.Policy, "read", lambda path: updater.policy)
    monkeypatch.setattr(u, "Updater", lambda policy: updater)
    monkeypatch.setattr(u.subprocess, "run", lambda argv, **kwargs: subprocess.CompletedProcess(argv, 0))
    assert u.cli(args) == 0
    expected = {"malformed": "request-invalid", "unclaimable": "request-claim-failed", "timeout": "preflight-failed"}[failure]
    status = u.read_status(config)
    assert status["last_request"]["reason"] == expected
    assert _audit(updater)[-1]["reason"] == expected
    assert private not in json.dumps(status) + json.dumps(_audit(updater))


@pytest.mark.parametrize("operation", ["apply", "recover"])
def test_update_lock_open_errors_are_classified_as_advisory_attempts(transaction, monkeypatch, operation):
    updater, _, config = transaction

    def cannot_open(lock):
        raise PermissionError("synthetic private lock path")

    monkeypatch.setattr(u.RunLock, "acquire", cannot_open)
    with pytest.raises(PermissionError):
        getattr(updater, operation)()
    assert u.read_status(config)["last_attempt"]["reason"] == "lock-failed"
    assert _audit(updater)[-1]["reason"] == "lock-failed"
    assert not (updater.policy.prefix / "update-result.json").exists()


@pytest.mark.parametrize("operation", ["apply", "recover"])
def test_contender_cannot_replace_the_newly_written_transaction_result(transaction, monkeypatch, operation):
    updater, native, config = transaction
    contender = type(updater)(updater.policy, native, updater.releases)
    original = contender.event
    lock = RunLock(updater.policy.prefix / "update.lock")
    assert lock.acquire()

    def finish_original(*args, **kwargs):
        lock.release()
        assert updater.apply("0.1.1")["result"] == "updated"
        return original(*args, **kwargs)

    monkeypatch.setattr(contender, "event", finish_original)
    try:
        with pytest.raises(RunInProgress):
            getattr(contender, operation)()
    finally:
        lock.release()
    mirror = json.loads((updater.policy.prefix / "update-result.json").read_text(encoding="utf-8"))
    status = u.read_status(config)
    assert mirror["result"] == status["last_update"]["result"] == "updated"
    assert status["last_attempt"]["reason"] == "update-busy"


@pytest.mark.parametrize("obstacle", ["lock", "preflight"])
def test_invalid_manual_version_never_enters_status_or_audit(transaction, monkeypatch, obstacle):
    updater, native, config = transaction
    private = "synthetic private version text"
    lock = RunLock(updater.policy.prefix / "update.lock")

    def preflight(venv):
        raise u.UpdateError("synthetic private exception details")

    monkeypatch.setattr(native, "preflight", preflight)
    if obstacle == "lock":
        assert lock.acquire()
    try:
        with pytest.raises(u.UpdateError, match="release version"):
            updater.apply(private)
    finally:
        lock.release()
    updater.target = private
    updater.event("check")
    status, audit = u.read_status(config), _audit(updater)
    assert status["last_attempt"]["reason"] == "version-invalid"
    assert status["last_attempt"]["version"] is audit[-1]["version"] is None
    assert private not in json.dumps(status) + json.dumps(audit)
    assert "synthetic private exception details" not in json.dumps(status) + json.dumps(audit)


@pytest.mark.parametrize("failure", ["timer", "archive"])
def test_finalization_failure_keeps_completed_outcome_and_records_phase(transaction, monkeypatch, failure):
    updater, _, config = transaction
    attr = "_resume_timers" if failure == "timer" else "_archive"

    def fail(*args):
        raise OSError("synthetic private finalization details")

    with monkeypatch.context() as patch:
        patch.setattr(updater, attr, fail)
        assert updater.apply("0.1.1")["result"] == "updated"
    expected = "finalize-timers-failed" if failure == "timer" else "finalize-archive-failed"
    entry = u.read_status(config)["last_update"]
    assert entry["result"] == "updated" and entry["finalization_reason"] == expected
    assert _audit(updater)[-1]["reason"] == expected
    assert updater.recover()["result"] == "updated"
    assert "finalization_reason" not in u.read_status(config)["last_update"]


def test_pending_adoption_failure_is_classified(transaction, monkeypatch):
    updater, native, config = transaction
    updater._begin("0.1.0", "0.1.0", (), kind="adopt")
    (updater.policy.prefix / ".venv").mkdir()

    def preflight(venv):
        raise subprocess.TimeoutExpired("synthetic private adoption command", 1)

    monkeypatch.setattr(native, "preflight", preflight)
    with pytest.raises(u.UpdateError, match="recovery remains incomplete"):
        updater.recover()
    assert u.read_status(config)["last_update"]["recovery_reason"] == "adopt-failed"
    assert any(event.get("reason") == "adopt-failed" for event in _audit(updater))
    assert (updater.policy.prefix / u.JOURNAL).exists()


def test_verified_recovery_clears_incomplete_without_losing_original_update_reason(transaction, monkeypatch):
    updater, native, config = transaction
    native.failure = "migrate"

    def cannot_start(units):
        raise u.UpdateError("synthetic partial start")

    with monkeypatch.context() as patch:
        patch.setattr(native, "start", cannot_start)
        with pytest.raises(u.UpdateError, match="recovery remains incomplete"):
            updater.apply("0.1.1")
    failed = u.read_status(config)["last_update"]
    assert failed["reason"] == "migrate-failed" and failed["recovery_reason"] == "start-failed"
    assert type(updater)(updater.policy, native, updater.releases).recover()["result"] == "rolled-back"
    recovered = u.read_status(config)["last_update"]
    assert recovered["reason"] == "migrate-failed" and "recovery_reason" not in recovered
    assert value(config.watch.database) == "old"


@pytest.mark.parametrize("phase", ["installing", "complete"])
def test_post_replacement_fsync_failure_uses_the_disk_checkpoint(transaction, monkeypatch, phase):
    updater, native, config = transaction
    journal = updater.policy.prefix / u.JOURNAL
    original_fsync = os.fsync
    injected = []
    restores = []

    def fsync(fd):
        if (not injected and Path(f"/proc/self/fd/{fd}").resolve() == journal.parent
                and journal.exists()):
            record = json.loads(journal.read_text(encoding="utf-8"))
            if record["phase"] == phase:
                injected.append(record)
                raise OSError(errno.EIO, "synthetic fsync failure after replacement")
        return original_fsync(fd)

    original_state = native.state

    def state(python, action, directory, digest=None):
        if action == "restore":
            restores.append(digest)
        return original_state(python, action, directory, digest)

    monkeypatch.setattr(os, "fsync", fsync)
    monkeypatch.setattr(native, "state", state)
    if phase == "installing":
        with pytest.raises(u.UpdateError, match="previous release and state restored"):
            updater.apply("0.1.1")
    else:
        # A complete record skips diagnostic rewriting and restoration.
        assert updater.apply("0.1.1")["result"] == "updated"
        # Force the complete branch through the same audit-visible recovery
        # boundary by asserting that the final record remains complete below.
        assert "restore" not in native.calls
    assert len(injected) == 1
    record = injected[0]
    archived = json.loads((updater.policy.prefix / "transactions" / (record["id"] + ".json"))
                          .read_text(encoding="utf-8"))
    assert archived["snapshot_ready"]
    assert archived["manifest_sha256"] == record["manifest_sha256"]
    assert restores == ([record["manifest_sha256"]] if phase == "installing" else [])
    assert value(config.watch.database) == ("old" if phase == "installing" else "new")


def test_unreadable_checkpoint_reread_does_not_overwrite_the_fence(transaction, monkeypatch):
    updater, native, config = transaction
    journal = updater.policy.prefix / u.JOURNAL
    original = native.backup_directory

    def fail_after_invalid_record(path):
        original(path)
        journal.write_text("{", encoding="utf-8", newline="\n")
        raise OSError("synthetic private write details")

    monkeypatch.setattr(native, "backup_directory", fail_after_invalid_record)
    with pytest.raises(u.UpdateError, match="recovery remains incomplete"):
        updater.apply("0.1.1")
    assert journal.read_bytes() == b"{"
    assert u.read_status(config)["last_update"]["reason"] == "recovery-incomplete"
    assert _audit(updater)[-1]["reason"] == "recovery-incomplete"


@pytest.mark.parametrize("config_form", ["relative", "absolute"])
@pytest.mark.parametrize("reason", ["policy-invalid", "recovery-incomplete"])
def test_invalid_policy_reports_only_to_the_system_journal(transaction, monkeypatch, caplog, config_form, reason):
    updater, _, config = transaction
    request = updater.policy.data / u.REQUEST
    u.atomic_json(request, {"version": "0.1.1", "user": "admin", "time": u.stamp()})
    original = request.stat().st_ino, request.read_bytes()
    (updater.policy.data).chmod(0o700)
    args = SimpleNamespace(update_command="apply", from_request=True,
                           config=str(config.config_path) if config_form == "absolute" else config.config_path.name,
                           policy="unused")
    monkeypatch.setattr(u, "unsupported_reason", lambda: None)
    monkeypatch.setattr(os, "geteuid", lambda: 0)

    def policy(path):
        raise u.UpdateError("synthetic private policy error", reason_code=reason)

    monkeypatch.setattr(u.Policy, "read", policy)
    stopped = []

    def stop(argv, **kwargs):
        stopped.append(argv)
        return subprocess.CompletedProcess(argv, 0)

    monkeypatch.setattr(u.subprocess, "run", stop)
    assert u.cli(args) == 0
    assert reason in caplog.text and "synthetic private policy error" not in caplog.text
    status = u.read_status(config)
    assert "last_request" not in status
    assert (request.stat().st_ino, request.read_bytes()) == original
    assert stopped == [["systemctl", "stop", "cvebeacon-update.path"]]


def test_apply_runs_backup_with_the_020_interpreter_and_state_module(transaction, monkeypatch):
    updater, native, config = transaction
    prefix = updater.policy.prefix
    (prefix / "releases/0.1.0").rename(prefix / "releases/0.2.0")
    (prefix / "current").unlink()
    (prefix / "current").symlink_to("releases/0.2.0", target_is_directory=True)
    native.versions = {package: "0.2.0" for package in u.PACKAGES}
    monkeypatch.setattr(updater.releases, "check", lambda *args: u.Release("0.2.1", "", ()))

    def verify(release, directory, signers):
        (directory / "synthetic.whl").touch()

    monkeypatch.setattr(updater.releases, "verify", verify)
    observed = []
    executor = object.__new__(u.Native)
    executor.policy = updater.policy

    def run(argv, **kwargs):
        assert (prefix / "current").resolve() == prefix / "releases/0.2.0"
        assert kwargs["service"]
        assert argv == [prefix / "releases/0.2.0/.venv/bin/python", "-I", "-m",
                        "cvebeacon.update_state", "backup", config.config_path, updater.policy.data, argv[-1]]
        observed.append(argv[-1])
        update_state.backup(config, updater.policy.data, argv[-1])
        return subprocess.CompletedProcess(argv, 0, b"", b"")

    executor.run = run
    monkeypatch.setattr(native, "state", executor.state)
    assert updater.apply("0.2.1")["result"] == "updated"
    assert len(observed) == 1 and (observed[0] / "manifest.json").is_file()


def test_long_multilingual_notes_cannot_hide_diagnostic_status(transaction, monkeypatch):
    updater, _, config = transaction
    release = u.Release("0.1.1", "🚀漢" * 32768, ())
    monkeypatch.setattr(updater.releases, "check", lambda *args: release)

    def fail(*args):
        raise u.UpdateError("synthetic private verification details", reason_code="verify-signature")

    monkeypatch.setattr(updater.releases, "verify", fail)
    with pytest.raises(u.UpdateError):
        updater.apply("0.1.1")
    status = u.read_status(config)
    assert status["last_update"]["reason"] == "verify-signature"
    assert status["notes"] and release.notes.startswith(status["notes"])
    assert (config.config_path.parent / u.UPDATE_STATUS_DIR / u.STATUS).stat().st_size <= 131072


def test_every_consumed_request_gets_a_terminal_result(transaction):
    updater, _, config = transaction
    u.atomic_json(updater.policy.data / u.REQUEST, {"version": "0.1.1", "user": "admin", "time": u.stamp()})
    assert updater.apply(from_request=True)["result"] == "updated"
    entry = u.read_status(config)["last_request"]
    assert entry["version"] == "0.1.1" and entry["result"] == "updated" and "reason" not in entry


MIB = 1024 ** 2
PRIVATE = "private-user /private/storage synthetic raw error"


def _refused_early(updater, native, config, reason, *, requested=False):
    if requested:
        u.atomic_json(updater.policy.data / u.REQUEST, {"version": "0.1.1", "user": "private-user", "time": u.stamp()})
    with pytest.raises(u.UpdateError) as caught:
        updater.apply(None if requested else "0.1.1", from_request=requested)
    assert not {"stop", "freeze", "backup"}.intersection(native.calls)
    assert updater.record is None and not (updater.policy.prefix / u.JOURNAL).exists()
    status = u.read_status(config)
    assert status["last_update"]["reason"] == _audit(updater)[-1]["reason"] == reason
    if requested:
        assert status["last_request"]["reason"] == reason
    for secret in ("private-user", "/private/storage", "synthetic raw error", str(updater.policy.data)):
        assert secret not in json.dumps([status, _audit(updater)]) + str(caught.value)
    return str(caught.value)


@pytest.mark.parametrize("role", ["shared", "snapshots", "data", "releases", "temporary files"])
def test_space_refuses_before_download_on_each_volume(transaction, signed, monkeypatch, role):
    updater, native, config = transaction
    _server_sizes(updater, config, signed, monkeypatch)
    prefix = updater.policy.prefix
    (prefix / "backups").mkdir()
    # Each charge fits alone on the shared volume, but their sum does not.
    def volume(path):
        if role == "shared":
            return 1, 200 * MIB, 4096
        name = {prefix / "backups": "snapshots", prefix / "releases": "releases",
                updater.policy.data: "data"}.get(path, "temporary files")
        return name, (101 if role == name else 5000) * MIB, 4096

    monkeypatch.setattr(u, "_volume", volume, raising=False)
    message = _refused_early(updater, native, config, "space-low", requested=True)
    assert len(signed[-1]) == 1
    entry = u.read_status(config)["last_request"]
    assert entry["needed_mib"] > entry["free_mib"] and "MiB" in message and "Free" in message
    if role != "shared":
        assert entry["storage"] == role and role in message


def test_new_wal_after_verification_refuses_snapshot_before_journal(transaction, signed, monkeypatch):
    updater, native, config = transaction
    backups = updater.policy.prefix / "backups"
    backups.mkdir()
    original = updater.releases.verify
    wal = Path(str(config.watch.database) + "-wal")

    def verify(*args):
        wheels = original(*args)
        wal.touch()
        return wheels

    def volume(path):
        return (2, 300 * MIB, 4096) if path == backups else (1, 10_000 * MIB, 4096)

    stat = Path.stat

    def size(path, **kwargs):
        info = stat(path, **kwargs)
        return os.stat_result((*info[:6], 512 * MIB, *info[7:])) if path == wal else info

    monkeypatch.setattr(updater.releases, "verify", verify)
    monkeypatch.setattr(Path, "stat", size)
    monkeypatch.setattr(u, "_volume", volume, raising=False)
    assert "snapshots" in _refused_early(updater, native, config, "space-low")
    assert len(signed[-1]) > 1 and u.read_status(config)["last_update"]["needed_mib"] == 621


def test_unreadable_size_and_lost_advisories(transaction, monkeypatch, caplog):
    updater, native, config = transaction
    def unreadable(*args):
        raise PermissionError(PRIVATE)

    monkeypatch.setattr(u, "_volume", unreadable, raising=False)
    message = _refused_early(updater, native, config, "space-unknown")
    assert "estimate" in message and "retry" in message
    caplog.clear()
    monkeypatch.setattr(u, "_publish_status", unreadable)
    original = u.private_file
    monkeypatch.setattr(u, "private_file", lambda path, **kw: unreadable() if path.name == "update-audit.jsonl"
                        else original(path, **kw))
    with pytest.raises(u.UpdateError):
        updater.apply("0.1.1", _requested=True)
    assert "space-unknown" in caplog.text and PRIVATE not in caplog.text


@pytest.mark.parametrize("pending", ["recover", "apply", "none"])
def test_full_disk_estimate_never_gates_recovery_or_no_candidate(transaction, monkeypatch, pending):
    updater, _, config = transaction
    monkeypatch.setattr(u, "_volume", lambda path: pytest.fail("unexpected space check"), raising=False)
    monkeypatch.setattr(updater.releases, "check", lambda *args: None)
    if pending == "none":
        assert updater.apply()["result"] == "up-to-date"
    else:
        updater._begin("0.1.0", "0.1.1", updater.policy.units)
        assert getattr(updater, pending)()["result"] == "rolled-back"
    assert u.read_status(config)["last_update"]["releases"] == 1


@pytest.mark.parametrize("role", ["config", "run"])
def test_held_writer_refuses_before_stopping_any_service(transaction, role, monkeypatch):
    updater, native, config = transaction
    lock = (u.ConfigLock(config.config_path.with_name(".config-config.toml.lock"), command=PRIVATE)
            if role == "config" else RunLock(config.watch.database.parent / u.LOCK_NAME, command=PRIVATE))
    updater.policy = replace(updater.policy, wait_seconds=0)
    monkeypatch.setattr(u.time, "sleep", lambda delay: None)
    with lock:
        message = _refused_early(updater, native, config, role + "-busy", requested=True)
    assert ("configuration change" if role == "config" else "scan") in message and "retry" in message


def test_short_lived_run_lock_clears_on_second_probe(transaction, monkeypatch):
    updater, _, config = transaction
    lock = RunLock(config.watch.database.parent / u.LOCK_NAME)
    pauses = []

    def release(delay):
        pauses.append(delay)
        lock.release()

    monkeypatch.setattr(u, "time", SimpleNamespace(sleep=release, monotonic=u.time.monotonic))
    with lock:
        assert updater.apply("0.1.1")["result"] == "updated"
    assert pauses == [0.1]


@pytest.mark.parametrize("failure", ["timers", "archive"])
def test_lost_main_result_still_requires_recovery(transaction, monkeypatch, failure):
    import fcntl
    from cvebeacon import dashboard_update, update_transaction

    updater, native, config = transaction
    prefix = updater.policy.prefix
    monkeypatch.setattr(update_transaction, "installation_prefix", lambda: prefix)
    publish = u._publish_status

    def busy(path, entry):
        if path.name != u.STATUS:
            return publish(path, entry)
        fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            publish(path, entry)
        finally:
            os.close(fd)

    def full(*args):
        raise OSError(errno.ENOSPC, PRIVATE)

    u.atomic_json(config.config_path.parent / u.REQUEST, dict(version="0.1.1", user="admin", time=u.stamp()))
    with monkeypatch.context() as patch:
        patch.setattr(u, "_publish_status", busy)
        if failure == "timers":
            patch.setattr(updater, "_resume_timers", full)
            assert updater.apply(from_request=True)["result"] == "updated"
        else:
            native.failure = "migrate"
            patch.setattr(updater, "_archive", full)
            with pytest.raises(u.UpdateError, match="previous release"):
                updater.apply(from_request=True)
    assert u.read_record(prefix)["phase"] == "complete"
    status = dashboard_update._display_status(config)
    assert "last_update" not in status and status["last_request"]["disk_full"]
    assert status["disk_hint"] == u.DISK_HINT and status.get("failure_action") != "apply"
    assert status.get("recovery_text") or status.get("finalization_recover")
    assert updater.recover()["result"] == ("updated" if failure == "timers" else "rolled-back")
    assert u.read_record(prefix) is None


def test_busy_updater_has_safe_manual_and_request_advice(transaction):
    updater, _, config = transaction
    with RunLock(updater.policy.prefix / "update.lock", command=PRIVATE):
        with pytest.raises(RunInProgress, match="Another update.*retry"):
            updater.apply()
        assert updater.apply("0.1.1", _requested=True)["result"] == "busy"
    assert u.read_status(config)["last_request"]["reason"] == "update-busy"
    assert PRIVATE not in json.dumps([u.read_status(config), _audit(updater)])


@pytest.mark.parametrize("phase,method", [
    ("preflight", "preflight"), ("check", "check"), ("verify", "verify"), ("quiesce", "stop"),
    ("lock", "acquire_lock"), ("freeze", "freeze"), ("backup", "state"), ("install", "install"),
    ("migrate", "command"), ("switch", "switch"), ("start", "start"), ("doctor", "command"),
    ("probe", "probe"), ("finalize-timers", "start"), ("finalize-archive", "_archive"),
])
def test_disk_full_phase_and_transaction_outcome(transaction, monkeypatch, phase, method, caplog):
    updater, native, config = transaction
    owner = (updater.releases if method in {"check", "verify"} else u if method == "switch"
             else updater if method == "_archive" else native)
    original = getattr(owner, method)
    raised = []

    def fail_once(*args, **kwargs):
        result = original(*args, **kwargs) if method in {"command", "switch"} else None
        if not raised and (method != "command" or (args[1] == phase and args[0].name == "0.1.1")) and (
            method != "probe" or args[0] == "0.1.1"
        ) and (phase != "finalize-timers" or args[0][0].endswith(".timer")):
            raised.append(True)
            if phase == "migrate":
                error = sqlite3.OperationalError(PRIVATE)
                error.sqlite_errorcode = sqlite3.SQLITE_FULL | 256
                raise error
            raise OSError(errno.EDQUOT if phase == "backup" else errno.ENOSPC, PRIVATE)
        return result if method in {"command", "switch"} else original(*args, **kwargs)

    monkeypatch.setattr(owner, method, fail_once)
    committed = phase.startswith("finalize")
    if committed:
        message = updater.apply("0.1.1")["warning"]
    else:
        with pytest.raises((OSError, u.UpdateError)) as caught:
            updater.apply("0.1.1", _requested=True)
        if phase in {"preflight", "check", "verify"}:
            assert isinstance(caught.value, OSError) and caught.value.errno == errno.ENOSPC
            message = caplog.text
        else:
            assert isinstance(caught.value, u.UpdateError)
            message = str(caught.value)
    assert raised and caplog.text.count("The disk or quota was full. Free space first.") == 1
    status = u.read_status(config)
    entry = status["last_update"]
    assert entry["finalization_reason" if committed else "reason"] == u.REASON_STEPS[phase]
    assert entry["disk_full"] is True
    assert PRIVATE not in json.dumps([status, _audit(updater)]) + message + caplog.text
    assert value(config.watch.database) == ("new" if committed else "old")
    assert updater.current().name == ("0.1.1" if committed else "0.1.0")
    assert bool(u.read_record(updater.policy.prefix)) == committed
    if committed:
        assert "recover" in message and entry["result"] == "updated"
    else:
        assert status["last_request"]["disk_full"] is True and status["last_request"]["result"] == "refused"
        if phase not in {"preflight", "check", "verify"}:
            assert message == "update failed; previous release and state restored"
        assert entry["result"] == ("refused" if phase in {"preflight", "check", "verify"} else "rolled-back")


def test_disk_full_restoring_keeps_both_reasons_and_fence(transaction, monkeypatch):
    updater, native, config = transaction
    native.failure = "migrate"
    original = native.state

    def state(python, action, *args):
        if action == "restore":
            raise OSError(errno.ENOSPC, PRIVATE)
        original(python, action, *args)

    monkeypatch.setattr(native, "state", state)
    with pytest.raises(u.UpdateError, match="update recovery remains incomplete; writers are blocked until recovery succeeds"):
        updater.apply("0.1.1")
    entry = u.read_status(config)["last_update"]
    assert entry["reason"] == "migrate-failed" and entry["recovery_reason"] == "recovery-incomplete"
    assert entry["disk_full"] is True
    assert entry["result"] == "rollback-failed" and u.read_record(updater.policy.prefix)
    assert value(config.watch.database) == "new"
    monkeypatch.setattr(native, "state", original)
    assert updater.recover()["result"] == "rolled-back"
    assert value(config.watch.database) == "old" and not u.read_record(updater.policy.prefix)
    assert "disk_full" not in u.read_status(config)["last_update"]


@pytest.mark.parametrize("number", [errno.ENOSPC, getattr(errno, "EDQUOT", 122), errno.EACCES])
def test_preflight_child_reports_only_confirmed_disk_errors(transaction, monkeypatch, number):
    updater, _, config = transaction
    native = object.__new__(u.Native)
    native.policy = updater.policy
    native.service_access = native.managed_cron = lambda *args: None
    native.lock_paths = lambda *args: (config.watch.database.parent / u.LOCK_NAME,)
    run = subprocess.run
    codes = []

    def child(args, **kwargs):
        code = (f"import tempfile,sys\nsys.path.insert(0, {str(Path(u.__file__).parents[1])!r})\n"
                f"def full(**kwargs): raise OSError({number}, {PRIVATE!r})\ntempfile.mkstemp = full\n")
        result = run([sys.executable, "-I", "-c", code + args[3], *args[4:]], **kwargs)
        codes.append(result.returncode)
        return result

    monkeypatch.setattr(subprocess, "run", child)
    with pytest.raises(u.UpdateError) as caught:
        native.preflight(Path(sys.prefix))
    full = number != errno.EACCES
    assert codes == [74 if full else 1]
    assert u.disk_full(caught.value) is full and PRIVATE not in str(caught.value)
    assert "journal" not in str(caught.value)


@pytest.mark.parametrize("module,line", [
    ("venv", "Error: [Errno 28]"),
    ("venv", "Unable to symlink 'python'\nError: [Errno 122]"),
    ("ensurepip", "Traceback (most recent call last):\nOSError: [Errno 28]"),
    ("ensurepip", "[Errno 28]"),
    ("ensurepip", "ERROR: Could not install packages due to an OSError: [Errno 122]"),
])
def test_venv_failure_rolls_back_with_disk_hint(transaction, monkeypatch, module, line):
    updater, native, config = transaction
    run = subprocess.run

    def fail_venv(args, **kwargs):
        if module in args:
            return subprocess.CompletedProcess(args, 1, b"", f"{line} {PRIVATE}".encode())
        if "venv" in args:
            assert "--without-pip" in args
            return subprocess.CompletedProcess(args, 0, b"", b"")
        return run(args, **kwargs)

    monkeypatch.setattr(subprocess, "run", fail_venv)
    native.install = object.__new__(u.Native).install
    with pytest.raises(u.UpdateError, match="previous release"):
        updater.apply("0.1.1")
    entry = u.read_status(config)["last_update"]
    assert entry["result"] == "rolled-back" and entry["reason"] == "install-failed"
    assert entry.get("disk_full") and PRIVATE not in json.dumps(entry)


@pytest.mark.parametrize("worker", ["pip", "helper", "copy", "migration"])
def test_disk_full_crosses_process_boundary_without_stderr(tmp_path, monkeypatch, worker):
    native = object.__new__(u.Native)
    native.policy = u.Policy(tmp_path, tmp_path / "config", tmp_path, "service")
    stderr = b"note\nERROR: Could not install packages due to an OSError: [Errno 28] No space left on device"
    result = subprocess.CompletedProcess([], 74 if worker in {"copy", "helper", "migration"} else 1, b"",
                                         stderr + PRIVATE.encode() if worker == "pip" else b"")
    monkeypatch.setattr(subprocess, "run", lambda *args, **kwargs: result)
    with pytest.raises((OSError, u.UpdateError)) as caught:
        if worker == "copy":
            update_state._copy_sqlite_bounded(tmp_path, tmp_path)
        elif worker == "helper":
            native.state(tmp_path, "backup", tmp_path)
        elif worker == "migration":
            native.command(tmp_path, "migrate")
        else:
            native.run(["python", "-I", "-m", "pip", "--isolated", "install"])
    assert u.disk_full(caught.value) and PRIVATE not in str(caught.value)


def test_update_check_reports_actual_retained_counts(transaction, capsys):
    updater, _, config = transaction
    updater.policy = replace(updater.policy, retention=1)
    (updater.policy.prefix / "backups/old").mkdir(parents=True)
    (updater.policy.prefix / "releases/0.0.9").mkdir()
    assert updater.apply("0.1.1")["result"] == "updated"
    assert u.cli(SimpleNamespace(update_command="check", daily=False), config) == 0
    entry = json.loads(capsys.readouterr().out)["last_update"]
    assert entry["snapshots"] == 1 and entry["releases"] == 2


def test_snapshot_margin_accounts_for_managed_files_and_config(transaction, monkeypatch):
    from cvebeacon.web_assets import client_key
    updater, native, config = transaction
    backups = updater.policy.prefix / "backups"
    backups.mkdir()
    config.inventory_directory.mkdir(mode=0o700)
    managed = config.inventory_directory / (client_key("example") + ".json")
    managed.write_bytes(b"[]")
    stat = Path.stat

    def fake_size(path, **kwargs):
        info = stat(path, **kwargs)
        if path == managed:
            return os.stat_result((*info[:6], 3000 * MIB, *info[7:]))
        return info

    monkeypatch.setattr(Path, "stat", fake_size)
    monkeypatch.setattr(u, "_volume", lambda path: (2, 3300 * MIB, 4096) if path == backups else (1, 20000 * MIB, 4096),
                        raising=False)
    _refused_early(updater, native, config, "space-low")
    expected = 3008 * MIB + config.config_path.stat().st_size + sum(
        p.stat().st_size for p in update_state.databases(config, updater.policy.data))
    assert u.read_status(config)["last_update"]["needed_mib"] == (expected * 11 + 10 * MIB - 1) // (10 * MIB)


@pytest.mark.parametrize("action", ["--backup-copy", "backup"])
def test_worker_and_helper_return_private_full_exit(transaction, monkeypatch, action):
    import runpy
    updater, _, config = transaction
    def full(*args, **kwargs):
        error = sqlite3.OperationalError(PRIVATE)
        error.sqlite_errorcode = sqlite3.SQLITE_FULL
        raise error

    path = updater.policy.prefix
    if action == "backup":
        monkeypatch.setattr(subprocess, "run", lambda *args, **kwargs: subprocess.CompletedProcess([], 74))
        args = [str(config.config_path), str(updater.policy.data), str(path)]
    else:
        monkeypatch.setattr(sqlite3, "connect", full)
        args = [str(config.watch.database), str(path), "1"]
    monkeypatch.setattr(sys, "argv", ["update_state", action, *args])
    monkeypatch.delitem(sys.modules, "cvebeacon.update_state")
    with pytest.raises(SystemExit) as caught:
        runpy.run_module("cvebeacon.update_state", run_name="__main__")
    assert caught.value.code == 74


@pytest.mark.parametrize("command,inventory", [("migrate", False), ("doctor", False), ("doctor", True)])
@pytest.mark.parametrize("full", [True, False])
def test_wrapped_sqlite_failure_in_update_child(transaction, monkeypatch, capsys, command, inventory, full):
    from cvebeacon import cli
    from watch_support import write_config
    updater, _, config = transaction
    if inventory:
        config = write_config(updater.policy.data, inventory=True)

    def migrate(config):
        error = sqlite3.OperationalError(PRIVATE)
        error.sqlite_errorcode = sqlite3.SQLITE_FULL if full else sqlite3.SQLITE_BUSY
        raise u.CVEBeaconError("migration failed") from error

    monkeypatch.setattr(update_state, "migrate", migrate)
    args = ["--config", str(config.config_path), command]
    if command == "doctor":
        args += ["--allow-watch-only", "--local-state"]
    assert cli.main(args) == 2
    assert PRIVATE not in capsys.readouterr().err
    monkeypatch.setenv("CVEBEACON_UPDATE_CHILD", "1")
    assert cli.main(args) == (74 if full else 2)
    assert capsys.readouterr().err == ("" if full else "error: migration failed\n")


def test_full_disk_after_completed_replacement_preserves_commit(transaction, monkeypatch):
    updater, native, config = transaction
    original = u.atomic_json
    injected = []

    def after_write(path, data, **kwargs):
        original(path, data, **kwargs)
        if path.name == u.JOURNAL and data.get("phase") == "complete" and not injected:
            injected.append(True)
            raise OSError(errno.ENOSPC, PRIVATE)

    monkeypatch.setattr(u, "atomic_json", after_write)
    result = updater.apply("0.1.1")
    assert result["result"] == "updated" and "restore" not in native.calls
    assert value(config.watch.database) == "new" and not u.read_record(updater.policy.prefix)
    assert "warning" not in result
    entry = u.read_status(config)["last_update"]
    assert "reason" not in entry and entry["disk_full"] is True


def test_full_disk_during_request_claim_suspends_watcher_with_specific_reason(transaction, monkeypatch):
    updater, native, config = transaction
    request = config.config_path.parent / u.REQUEST
    u.atomic_json(request, {"version": "0.1.1", "user": "private-user", "time": u.stamp()})
    rename = os.rename
    def full(source, *args, **kwargs):
        if source == request:
            raise OSError(errno.EDQUOT, PRIVATE)
        return rename(source, *args, **kwargs)

    monkeypatch.setattr(os, "rename", full)
    monkeypatch.setattr(u, "unsupported_reason", lambda: None)
    monkeypatch.setattr(u.Policy, "read", lambda path: updater.policy)
    monkeypatch.setattr(u, "Updater", lambda policy: updater)
    stopped = []
    monkeypatch.setattr(subprocess, "run", lambda argv, **kwargs: stopped.append(argv))
    args = SimpleNamespace(update_command="apply", from_request=True, version=None,
                           config=str(config.config_path), policy="unused")
    assert u.cli(args) == 0
    assert request.exists() and not native.calls and stopped == [["systemctl", "stop", "cvebeacon-update.path"]]
    entry = u.read_status(config)["last_request"]
    assert entry["reason"] == "request-claim-failed" and entry["disk_full"] is True
    assert PRIVATE not in json.dumps(_audit(updater))


def test_disk_full_in_native_probe_survives_retry_boundary(tmp_path, monkeypatch):
    native = object.__new__(u.Native)
    native.policy = u.Policy(tmp_path, tmp_path / "config", tmp_path, "service")
    def full(**kwargs):
        raise OSError(errno.ENOSPC, PRIVATE)

    native.dashboard_pid = full
    clock = [0]
    monkeypatch.setattr(u.time, "monotonic", lambda: clock[0])
    monkeypatch.setattr(u.time, "sleep", lambda delay: clock.__setitem__(0, clock[0] + delay))
    with pytest.raises(u.UpdateError) as exc:
        native.probe("0.1.1")
    assert clock[0] == 120 and exc.value.reason_code == "probe-unhealthy" and u.disk_full(exc.value)


def test_full_disk_before_commit_identifies_journal_phase_and_restores_state(transaction, monkeypatch):
    updater, native, config = transaction
    original = u.atomic_json
    def before_write(path, data, **kwargs):
        if path.name == u.JOURNAL and data.get("result") == "updated":
            raise OSError(errno.ENOSPC, PRIVATE)
        original(path, data, **kwargs)

    monkeypatch.setattr(u, "atomic_json", before_write)
    with pytest.raises(u.UpdateError, match="previous release and state restored"):
        updater.apply("0.1.1")
    assert updater.current().name == "0.1.0" and value(config.watch.database) == "old"
    entry = u.read_status(config)["last_update"]
    assert entry["reason"] == "probe-unhealthy" and entry["disk_full"] is True


def test_full_disk_during_staging_cleanup_keeps_new_release(transaction, monkeypatch):
    updater, native, config = transaction
    cleanup = u.tempfile.TemporaryDirectory.cleanup
    def full(directory):
        cleanup(directory)
        if Path(directory.name).parent == updater.policy.prefix:
            raise OSError(errno.ENOSPC, PRIVATE)

    monkeypatch.setattr(u.tempfile.TemporaryDirectory, "cleanup", full)
    result = updater.apply("0.1.1")
    assert result["result"] == "updated" and result["warning"] == "update committed; temporary-file cleanup needs administrator review"
    entry = u.read_status(config)["last_update"]
    assert entry["finalization_reason"] == "finalize-cleanup-failed" and entry["disk_full"] is True
    assert value(config.watch.database) == "new" and not u.read_record(updater.policy.prefix)


def _server_sizes(updater, config, signed, monkeypatch, *, database_mib=5, download_mib=20):
    assets = signed[2]["assets"]
    for asset in assets:
        asset["size"] = len(signed[1][asset["name"]])
    assets[0]["size"] = download_mib * MIB - sum(asset["size"] for asset in assets[1:])
    installed = updater.current() / ".venv" / "installed"
    installed.touch()
    sizes = {installed: 69 * MIB, config.watch.database: database_mib * MIB}
    original = Path.stat

    def stat(path, **kwargs):
        info = original(path, **kwargs)
        if path == installed:
            return os.stat_result(info, {"st_blocks": sizes[path] // 512})
        return os.stat_result((*info[:6], sizes[path], *info[7:])) if path in sizes else info

    monkeypatch.setattr(Path, "stat", stat)


@pytest.mark.parametrize("download,needed", [(20, 232), (60, 272)])
def test_small_server_counts_real_download_only_once(transaction, signed, monkeypatch, download, needed):
    updater, native, config = transaction
    _server_sizes(updater, config, signed, monkeypatch, download_mib=download)
    calls = signed[-1]
    free = [needed - 1]
    monkeypatch.setattr(u, "_volume", lambda path: (1, (free[0] - (download if len(calls) > 1 else 0)) * MIB, 4096))
    _refused_early(updater, native, config, "space-low")
    assert u.read_status(config)["last_update"]["needed_mib"] == needed < 500
    assert len(calls) == 1
    calls.clear()
    free[0] = needed
    assert updater.apply("0.1.1")["result"] == "updated"
    assert len(calls) == len(signed[1]) + 1


def test_four_gib_database_still_refused_early(transaction, signed, monkeypatch):
    updater, native, config = transaction
    _server_sizes(updater, config, signed, monkeypatch, database_mib=4096)
    monkeypatch.setattr(u, "_volume", lambda path: (1, 12000 * MIB, 4096))
    _refused_early(updater, native, config, "space-low")
    assert len(signed[-1]) == 1
    assert u.read_status(config)["last_update"]["needed_mib"] == 13645


@pytest.mark.parametrize("bad", [None, True, 0, -1, 0.5, "20", 2**60])
def test_unusable_asset_size_skips_download_estimate_but_rechecks(transaction, signed, monkeypatch, bad):
    updater, native, config = transaction
    _server_sizes(updater, config, signed, monkeypatch)
    asset = signed[2]["assets"][-1]
    if bad is None:
        del asset["size"]
    else:
        asset["size"] = bad
    calls = signed[-1]
    monkeypatch.setattr(u, "_volume", lambda path: (1, (212 if len(calls) == 1 else 211) * MIB, 4096))
    _refused_early(updater, native, config, "space-low")
    assert len(calls) == 1 + len(signed[1])
    assert u.read_status(config)["last_update"]["needed_mib"] == 212


def test_wheel_expansion_can_exceed_installed_environment(transaction, signed, monkeypatch):
    updater, native, config = transaction
    _server_sizes(updater, config, signed, monkeypatch)
    original = updater.releases.verify
    def verify(*args):
        wheels = original(*args)
        monkeypatch.setattr(u.zipfile.ZipFile, "infolist", lambda archive: [SimpleNamespace(file_size=60 * MIB)])
        return wheels

    monkeypatch.setattr(updater.releases, "verify", verify)
    monkeypatch.setattr(u, "_volume", lambda path: (1, 250 * MIB, 4096))
    _refused_early(updater, native, config, "space-low")
    assert len(signed[-1]) == 1 + len(signed[1])
    assert u.read_status(config)["last_update"]["needed_mib"] == 276


@pytest.mark.parametrize("location", ["data", "environment", "unused temporary directory"])
def test_unneeded_directory_cannot_block_install(transaction, signed, monkeypatch, location):
    updater, _, config = transaction
    _server_sizes(updater, config, signed, monkeypatch)
    unrelated = (updater.policy.data if location == "data" else updater.current() / ".venv") / "unrelated"
    unrelated.mkdir()
    original = os.scandir

    def scandir(path):
        if location != "unused temporary directory" and not isinstance(path, int) and Path(path) == unrelated:
            raise PermissionError(PRIVATE)
        return original(path)

    def volume(path):
        if location == "unused temporary directory" and path in (Path("/tmp"), Path("/var/tmp")):
            raise PermissionError(PRIVATE)
        return 1, 10000 * MIB, 4096

    monkeypatch.setattr(os, "scandir", scandir)
    monkeypatch.setattr(u, "_volume", volume)
    assert updater.apply("0.1.1")["result"] == "updated"


def test_installer_and_sqlite_scratch_use_budgeted_locations(tmp_path):
    native = object.__new__(u.Native)
    native.policy = u.Policy(tmp_path / "prefix", tmp_path / "config", tmp_path, "service")
    staging = native.policy.prefix / "verified"
    environments = []
    native.run = lambda args, **kwargs: environments.append(kwargs.get("env", {}))
    native.install(tmp_path / "new", staging, ["cvebeacon"], "0.1.1")
    assert len(environments) == 4 and all(env.get("TMPDIR") == str(staging) for env in environments)
    native.command(tmp_path, "migrate")
    assert environments[-1]["SQLITE_TMPDIR"] == str(native.policy.data)
    assert environments[-1]["CVEBEACON_UPDATE_CHILD"] == "1"


def test_foreign_wheels_are_verified_but_not_counted_as_installed(transaction, signed, monkeypatch):
    updater, _, config = transaction
    _server_sizes(updater, config, signed, monkeypatch)
    original = updater.releases.verify
    def verify(*args):
        wheels = original(*args)
        foreign = "extra-1.0-cp311-cp311-win_amd64.whl"
        with u.zipfile.ZipFile(args[1] / foreign, "w") as archive:
            archive.writestr("extra", b"data")
        infolist = u.zipfile.ZipFile.infolist
        def entries(archive):
            if Path(archive.filename).name == foreign:
                return [SimpleNamespace(file_size=200 * MIB)]
            return infolist(archive)
        monkeypatch.setattr(u.zipfile.ZipFile, "infolist", entries)
        return (*wheels, foreign)

    monkeypatch.setattr(updater.releases, "verify", verify)
    monkeypatch.setattr(u, "_volume", lambda path: (1, 232 * MIB, 4096))
    assert updater.apply("0.1.1")["result"] == "updated"


@pytest.mark.parametrize("name,limit", [("SHA256SUMS", 65536), ("SHA256SUMS.sig", 16384)])
def test_oversized_manifest_metadata_omits_download_estimate(signed, name, limit):
    remote, files, row, _, calls = signed
    for asset in row["assets"]:
        asset["size"] = limit + 1 if asset["name"] == name else len(files[asset["name"]])
    assert remote.check("0.1.0").download_bytes == 0
    assert len(calls) == 1


@pytest.mark.parametrize("command,stderr,code", [
    (["systemctl", "show"], b'Invalid argument: "/example/No space left on device/label"', 1),
    (["systemctl", "show"], b"ERROR: [Errno 28] No space left on device", 74),
    (["python", "-I", "-m", "pip", "--isolated", "install"], b"warning: ERROR: [Errno 28] No space left on device", 1),
    (["python", "-I", "-m", "pip", "--isolated", "install"], b"ERROR: Invalid path /No space left on device/", 1),
    (["cvebeacon", "migrate"], b"database or disk is full", 2),
    (["python", "-I", "-c", "pass"], b"Error: [Errno 28]", 74),
    (["python", "-I", "-S", "-m", "venv", "dest"], b"warning: Error: [Errno 28]", 1),
    (["python", "-I", "-m", "ensurepip", "--upgrade"], b"PermissionError: [Errno 28]", 1),
    (["python", "-I", "-S", "-m", "venv", "dest"], b"Error: [Errno 280]", 1),
    (["python", "-I", "-S", "-m", "venv", "dest"], b"Error: [Errno 13]", 74),
])
def test_unrelated_child_diagnostics_are_not_disk_errors(monkeypatch, command, stderr, code):
    native = object.__new__(u.Native)
    monkeypatch.setattr(subprocess, "run", lambda *a, **kw: subprocess.CompletedProcess(command, code, b"", stderr))
    with pytest.raises(u.UpdateError) as caught:
        native.run(command)
    assert not u.disk_full(caught.value) and stderr.decode() not in str(caught.value)


def test_transient_disk_error_during_recovery_retries_and_clears(transaction, monkeypatch):
    updater, native, config = transaction
    updater._begin("0.1.0", "0.1.1", updater.policy.units)
    probe = object.__new__(u.Native)
    probe.policy = updater.policy
    calls = []

    def pid(**kwargs):
        calls.append(True)
        if len(calls) == 1:
            raise OSError(errno.ENOSPC, PRIVATE)
        return 123

    probe.dashboard_pid = pid
    probe.listener_sockets = lambda pid: {42}
    probe.process_start = lambda pid: 1
    monkeypatch.setattr(u, "_health_response", lambda *a: dict(status="ok", version="0.1.0", pid=123))
    clock = [0]
    monkeypatch.setattr(u, "time", SimpleNamespace(monotonic=lambda: clock[0],
                                                    sleep=lambda delay: clock.__setitem__(0, clock[0] + delay)))
    native.probe = probe.probe
    assert updater.recover()["result"] == "rolled-back"
    assert len(calls) == 3 and native.calls[-1] == "start" and not u.read_record(updater.policy.prefix)
    assert "disk_full" not in u.read_status(config)["last_update"]


@pytest.mark.parametrize("code", [errno.ENOSPC, errno.EDQUOT, errno.EIO])
def test_first_journal_failure_retains_quiesce_reason(transaction, monkeypatch, code):
    updater, native, config = transaction
    replace_file = os.rename

    def replace_before_journal(source, target, **kwargs):
        if Path(target).name == u.JOURNAL:
            raise OSError(code, PRIVATE)
        return replace_file(source, target, **kwargs)

    monkeypatch.setattr(os, "rename", replace_before_journal)
    with pytest.raises(OSError) as exc:
        updater.apply("0.1.1", _requested=True)
    assert exc.value.errno == code and "stop" not in native.calls and not u.read_record(updater.policy.prefix)
    assert updater.record is None
    for key in ("last_request", "last_update"):
        entry = u.read_status(config)[key]
        assert entry["reason"] == "quiesce-failed" and entry["result"] == "refused"
        assert entry.get("disk_full", False) is (code != errno.EIO)
    assert _audit(updater)[-1]["reason"] == "quiesce-failed"


def test_failed_install_same_version_names_existing_directory(transaction):
    updater, native, config = transaction
    install = native.install

    def partial(*args, **kwargs):
        install(*args, **kwargs)
        raise OSError(errno.ENOSPC, PRIVATE)

    native.install = partial
    with pytest.raises(u.UpdateError, match="previous release and state restored"):
        updater.apply("0.1.1")
    assert u.read_status(config)["last_update"]["releases"] == 2
    native.calls.clear()
    message = _refused_early(updater, native, config, "release-exists")
    assert "already exists" in message and "recover" in message and "inspect" in message
    assert "disk_full" not in u.read_status(config)["last_update"]


def test_migration_full_and_archive_failure_retain_both_diagnostics(transaction, monkeypatch):
    updater, native, config = transaction

    def command(release, command):
        if command == "migrate":
            raise OSError(errno.ENOSPC, PRIVATE)

    def archive():
        raise OSError(errno.EIO, PRIVATE)

    native.command = command
    monkeypatch.setattr(updater, "_archive", archive)
    with pytest.raises(u.UpdateError, match="previous release and state restored"):
        updater.apply("0.1.1")
    entry = u.read_status(config)["last_update"]
    assert entry["reason"] == "migrate-failed" and entry["disk_full"] is True
    assert entry["finalization_reason"] == "finalize-archive-failed"
    assert entry["warning"] == "update committed; run update recover to finish finalization"
    assert u.read_record(updater.policy.prefix)["result"] == "rolled-back"


def test_staging_removal_failure_after_doctor_error(transaction, monkeypatch):
    updater, native, config = transaction
    native.failure = "doctor"
    rmdir = os.rmdir

    def fail_staging(path, **kw):
        if Path(path).name.startswith(".verified-"):
            raise OSError(errno.ENOSPC, PRIVATE)
        return rmdir(path, **kw)

    monkeypatch.setattr(os, "rmdir", fail_staging)
    with pytest.raises(u.UpdateError, match="previous release and state restored"):
        updater.apply("0.1.1")
    entry = u.read_status(config)["last_update"]
    assert entry["reason"] == "doctor-failed" and entry["disk_full"] is True
    assert entry["result"] == "rolled-back" and value(config.watch.database) == "old"


def test_volume_uses_available_blocks_and_existing_parent(tmp_path, monkeypatch):
    def volume(path):
        assert path == tmp_path
        return SimpleNamespace(f_bavail=3, f_bfree=42, f_frsize=65536, f_bsize=4096)

    monkeypatch.setattr(os, "statvfs", volume)
    assert u._volume(tmp_path / "missing" / "child") == (tmp_path.stat().st_dev, 3 * 65536, 65536)


@pytest.mark.parametrize("vanish", [1, 2])
def test_vanishing_wal_repeats_discovery_once(transaction, monkeypatch, vanish):
    updater, native, config = transaction
    wal = Path(str(config.watch.database) + "-wal")
    stat = Path.stat
    calls = []
    discover = update_state.databases

    def listing(*args):
        calls.append(True)
        if len(calls) <= vanish:
            wal.touch()
        return discover(*args)

    def disappear(path, **kwargs):
        if path == wal and kwargs.get("follow_symlinks", True):
            path.unlink(missing_ok=True)
        return stat(path, **kwargs)

    monkeypatch.setattr(Path, "stat", disappear)
    monkeypatch.setattr(update_state, "databases", listing)
    if vanish == 2:
        _refused_early(updater, native, config, "space-unknown")
    else:
        assert not u._space(updater.policy, updater.current())
    assert len(calls) == 2


@pytest.mark.parametrize("kind", ["managed", "other databases", "rounding"])
def test_peak_replacement_and_snapshot_allocation(transaction, monkeypatch, kind):
    updater, _, config = transaction
    p = updater.policy
    backup = p.prefix / "backups"
    unit = 65536 if kind == "rounding" else 4096
    free = {"managed": 300, "other databases": 600, "rounding": 5000}[kind]
    def volume(path):
        if path == backup:
            return 2, (200 if kind == "rounding" else 5000) * MIB, unit
        return (1, free * MIB, 4096) if path in (p.data, config.inventory_directory) else (3, 5000 * MIB, 4096)

    monkeypatch.setattr(u, "_volume", volume)
    stat = Path.stat
    if kind == "other databases":
        paths = {p.data / "extra.sqlite3", p.data / "extra2.sqlite3"}
        (p.data / "extra2.sqlite3").write_bytes(b"SQLite format 3\x00")
        size = 256 * MIB
    else:
        paths = {config.inventory_directory / str(i) for i in range(16384 if kind == "rounding" else 512)}
        size = 1 if kind == "rounding" else MIB
        monkeypatch.setattr(update_state, "_managed_files", lambda config: paths)

    def sized(path, **kw):
        if path in paths:
            return SimpleNamespace(st_size=size) if not path.name.endswith("sqlite3") else os.stat_result(
                (*stat(path, **kw)[:6], size, *stat(path, **kw)[7:]))
        return stat(path, **kw)

    monkeypatch.setattr(Path, "stat", sized)
    result = u._space(p, updater.current())
    if kind == "rounding":
        assert result["storage"] == "snapshots" and result["needed_mib"] > 1100
    else:
        assert result == {}
        free = 100
        expected = 102 if kind == "managed" else 357
        assert u._space(p, updater.current()) == dict(storage="data", needed_mib=expected, free_mib=100)


def test_sparse_and_linked_installed_files_count_allocations_once(transaction, monkeypatch):
    updater, _, config = transaction
    old = updater.current()
    installed = old / ".venv" / "installed"
    installed.touch()
    duplicate = installed.with_name("duplicate")
    duplicate.hardlink_to(installed)
    stat = Path.stat

    def sparse(path, **kw):
        info = stat(path, **kw)
        if path in (installed, duplicate):
            return os.stat_result((*info[:6], 2048 * MIB, *info[7:]), {"st_blocks": 80 * MIB // 512})
        return info

    monkeypatch.setattr(Path, "stat", sparse)
    monkeypatch.setattr(u, "_volume", lambda path: (1, 150 * MIB, 4096) if path.name == "releases" else (2, 5000 * MIB, 4096))
    assert u._space(updater.policy, old)["needed_mib"] == 200


def test_largest_compatible_wheel_per_package(transaction, monkeypatch):
    updater, _, config = transaction
    p = updater.policy
    names = ("some_pkg-1.0-py3-none-any.whl", "Some_Pkg-2.0-py3-none-any.whl")
    for name in names:
        with u.zipfile.ZipFile(p.prefix / name, "w") as archive:
            archive.writestr("payload", b"data")
    monkeypatch.setattr(u.zipfile.ZipFile, "infolist", lambda archive: [
        SimpleNamespace(file_size=(200 if "2.0" in archive.filename else 180) * MIB)])
    monkeypatch.setattr(u, "_volume", lambda path: (1, 300 * MIB, 4096) if path.name == "releases" else (2, 5000 * MIB, 4096))
    assert u._space(p, updater.current(), artifacts=p.prefix, wheels=names)["needed_mib"] == 350


@pytest.mark.parametrize("over", [0, 1])
def test_artifact_subtotal_excludes_checksum_allowance(signed, over):
    remote, _, row, _, calls = signed
    row["assets"] = [dict(name=name, size=100) for name in ("SHA256SUMS", "SHA256SUMS.sig")]
    row["assets"] += [dict(name=f"asset{i}", size=u.MAX_ARTIFACT) for i in range(4)]
    if over:
        row["assets"].append(dict(name="extra", size=over))
    assert remote.check("0.1.0").download_bytes == (0 if over else u.MAX_TOTAL + 200)
    assert len(calls) == 1

def test_service_available_space_wins_on_shared_device(transaction, monkeypatch):
    from contextlib import contextmanager
    updater, _, config = transaction
    service = []

    @contextmanager
    def credentials(policy):
        service.append(True)
        try:
            yield
        finally:
            service.pop()

    def statvfs(path):
        return SimpleNamespace(f_bavail=1 if service else 1000000, f_bfree=2000000, f_frsize=4096)

    monkeypatch.setattr(u, "_service_credentials", credentials)
    monkeypatch.setattr(os, "statvfs", statvfs)
    assert u._space(updater.policy, updater.current())["free_mib"] == 0


def test_manual_cli_disk_hint_preserves_safe_error(transaction, monkeypatch, caplog):
    updater, native, config = transaction
    monkeypatch.setattr(u, "unsupported_reason", lambda: None)
    monkeypatch.setattr(u.Policy, "read", lambda path: updater.policy)
    monkeypatch.setattr(u, "Updater", lambda policy: updater)

    def fail(venv):
        raise OSError(errno.ENOSPC, PRIVATE)

    native.preflight = fail
    args = SimpleNamespace(update_command="apply", from_request=False, version="0.1.1", policy="unused")
    with pytest.raises(u.UpdateError, match="update operation failed safely"):
        u.cli(args)
    assert caplog.text.count("The disk or quota was full. Free space first.") == 1
    assert u.read_status(config)["last_update"]["reason"] == "preflight-failed"
    assert PRIVATE not in caplog.text
