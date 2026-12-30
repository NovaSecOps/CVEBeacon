"""Recovery after a killed scanner or a clock correction."""

from dataclasses import replace
from datetime import datetime, timedelta, timezone
import json
import os
import subprocess
import sys
import uuid

import pytest

from cvebeacon import cli, dashboard, locking, scheduling, state
from cvebeacon.models import QueryResult
from cvebeacon.state import StateStore
from systemd_support import FakeSystemd, TICK
from test_dashboard import dashboard_config, result


NOW = datetime(2026, 11, 25, 7, tzinfo=timezone.utc)
FUTURE = NOW + timedelta(hours=1)


@pytest.fixture
def monitor(tmp_path, monkeypatch):
    config = dashboard_config(tmp_path)
    monkeypatch.setattr(cli, "_run_query", lambda config, assets, **kw: [QueryResult(assets[0], (), ())])
    monkeypatch.setattr(state, "_timestamp", lambda: NOW.isoformat())
    return config, StateStore(config.database_path), ["--config", str(config.config_path)]


CHILD = """
import sys
from cvebeacon import cli, state
from cvebeacon.models import QueryResult

def stop(*args, **kwargs):
    print("ready", flush=True)
    sys.stdin.readline()
    raise AssertionError("expected termination")

state._timestamp = lambda: "2026-11-25T06:00:00+00:00"
if sys.argv[2] == "saved":
    cli._run_query = lambda config, assets, **kw: [QueryResult(assets[0], (), ())]
    state.StateStore.finish_scan = stop
else:
    cli._run_query = stop
sys.exit(cli.main(["--config", sys.argv[1], "scan"]))
"""


@pytest.mark.parametrize("stage", ["query", "saved"])
def test_killed_scan_recovered_only_under_exclusive_lock(monitor, stage):
    config, store, args = monitor
    lock = locking.RunLock(config.database_path.parent / locking.LOCK_NAME)
    with subprocess.Popen([sys.executable, "-c", CHILD, str(config.config_path), stage],
                          stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True) as child:
        try:
            assert any(line.strip() == "ready" for line in child.stdout)
            assert cli.main([*args, "scan"]) == 2
            attempt = store.dashboard_snapshot()["attempt"]
            assert attempt["status"] == "running" and bool(attempt["run_id"]) == (stage == "saved")
            owner = lock.owner_path
            assert owner.is_file()
        finally:
            child.kill()
            child.wait()
    assert lock.probe() is None
    lock.snapshot()
    assert owner.is_file() and store.dashboard_snapshot()["attempt"]["status"] == "running"
    assert cli.main([*args, "run"]) == 0
    with store.reading() as db:
        rows = db.execute("SELECT * FROM scan_attempts ORDER BY rowid").fetchall()
    assert [r["status"] for r in rows] == ["failed", "completed"]
    assert rows[0]["completed_at"] == NOW.isoformat() and "interrupted" in rows[0]["message"].lower()
    assert rows[0]["run_id"] == attempt["run_id"]
    assert not owner.exists()


def test_only_proven_dead_owner_files_are_removed(tmp_path, monkeypatch):
    path = tmp_path / locking.LOCK_NAME
    with locking.RunLock(path) as lock:
        record = json.loads(lock.owner_path.read_bytes())
    # Use a real exited PID. Keep a second record leased despite its stale PID.
    with subprocess.Popen([sys.executable, "-c", "pass"]) as child:
        assert child.wait() == 0
    dead = dict(record, pid=child.pid)
    del dead["owner_token"]

    def write(**values):
        token = uuid.uuid4().hex
        candidate = locking.owner_record_path(path, token)
        with os.fdopen(locking.private_file(candidate, create=True), "wb") as stream:
            stream.write(json.dumps({"owner_token": token, **dead, **values}).encode())
        return candidate

    stale = write()
    keep = [write(pid=os.getpid()), write(host="another.invalid"), write(host="unknown"),
            write(lock_inode=record["lock_inode"] + 1), write(lock_device=record["lock_device"] + 1),
            write(owner_token="a" * 32), write(pid=-1)]
    leased = write()
    with monkeypatch.context() as patch:
        patch.setattr(locking, "_local_storage", lambda *args: False, raising=False)
        with locking.RunLock(path):
            assert stale.is_file() and leased.is_file()
    damaged = write()
    damaged.write_bytes(b"[" * 2048)
    keep.append(damaged)
    fd = locking.private_file(leased, share_delete=True)
    try:
        locking.RunLock._owner_lock(fd)
        with locking.RunLock(path):
            assert all(p.exists() for p in [*keep, leased])
            assert not stale.exists()
    finally:
        os.close(fd)


def test_linked_state_in_another_directory_cannot_prove_interruption(monitor, tmp_path):
    config, store, _ = monitor
    directory = tmp_path / "second"
    directory.mkdir(mode=0o700)
    other = replace(config, database_path=directory / "state.db")
    active = locking.OperationLock(config, "scan")
    assert active.acquire()
    try:
        store.start_scan()
        other.database_path.hardlink_to(store.path)
        second = locking.OperationLock(other, "scan")
        assert second.acquire()
        try:
            StateStore(other.database_path).recover_scan_attempts()
            assert store.dashboard_snapshot()["attempt"]["status"] == "running"
        finally:
            second.release()
    finally:
        active.release()


def test_idle_timer_recovers_attempts_without_inventing_a_scan(monitor, monkeypatch):
    config, store, args = monitor
    monkeypatch.setattr(scheduling, "_aware_now", lambda value=None: value or NOW)
    scheduling.save_timer_schedule(store.path.parent, scheduling.build_timer_schedule(4, last_start=NOW))
    for _ in range(2):
        store.start_scan()
    assert cli.main([*args, "run", "--if-due"]) == 0
    with store.reading() as db:
        assert [row[0] for row in db.execute("SELECT status FROM scan_attempts")] == ["failed"] * 2
        assert not db.execute("SELECT * FROM runs").fetchall()
    home = dashboard.create_app(config).test_client().get("/").text
    assert "Interrupted" in home and "Detected 2026-11-25 07:00 UTC" in home


@pytest.mark.parametrize("command", ["scan", "run"])
def test_future_scan_warns_but_latest_save_selects_the_result(monitor, monkeypatch, capsys, command):
    config, store, args = monitor

    now = NOW

    class Clock(datetime):
        @classmethod
        def now(cls, tz=None):
            return now.astimezone(tz)

    monkeypatch.setattr(dashboard, "datetime", Clock)
    monkeypatch.setattr(cli, "datetime", Clock)
    with monkeypatch.context() as patch:
        patch.setattr(state, "_timestamp", lambda: FUTURE.isoformat())
        first, _ = store.record_scan([result()])
    assert cli.main([*args, command]) == 0
    output = capsys.readouterr().err
    latest = store.dashboard_snapshot()["latest"]["run_id"]
    assert latest != first
    with store.reading() as db:
        assert db.execute("SELECT run_id FROM runs ORDER BY rowid DESC").fetchone()[0] == latest
    client = dashboard.create_app(config).test_client()
    home = client.get("/").text
    for text in (home, output):
        assert "clock was wrong" in text and "2026-11-25 08:00:00 UTC" in text
        assert "Check the server clock" in text and "wrong period" in text
    now = FUTURE
    assert "clock was wrong" not in client.get("/").text
    monkeypatch.setattr(state, "_timestamp", lambda: now.isoformat())
    assert cli.main([*args, command]) == 0
    assert "clock was wrong" not in capsys.readouterr().err
    assert store.dashboard_snapshot()["latest"]["run_id"] != first


@pytest.mark.parametrize("field", ["last_start", "eligible_since"])
def test_home_explains_clock_guard_until_within_five_minutes(monitor, monkeypatch, caplog, field):
    config, store, args = monitor
    monkeypatch.setattr(scheduling.platform, "system", lambda: "Linux")
    runner = FakeSystemd(config.config_path, command=("run", "--if-due"), calendar=TICK)
    monkeypatch.setattr(cli.subprocess, "run", runner)
    now = NOW
    monkeypatch.setattr(scheduling, "_aware_now", lambda value=None: value or now)
    schedule = replace(scheduling.build_timer_schedule(times="07:00"), **{field: FUTURE})
    path = scheduling.save_timer_schedule(config.database_path.parent, schedule)
    original = path.read_bytes()
    assert cli.main([*args, "run", "--if-due"]) == 2
    assert "schedule history is too far in the future" in caplog.text
    assert path.read_bytes() == original and not store.path.exists()
    app = dashboard.create_app(config)
    app.extensions["dashboard_schedule_runner"] = runner
    client = app.test_client()
    home = client.get("/").text
    assert "Scheduled runs are skipped" in home and "five minutes" in home and "clock" in home
    assert "If it is correct, save the schedule again." in home
    now = FUTURE - timedelta(minutes=5)
    assert "Scheduled runs are skipped" not in client.get("/").text
    assert not runner.actions
