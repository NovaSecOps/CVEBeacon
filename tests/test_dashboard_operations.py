"""Dashboard operations: permissions, jobs, locking and schedules."""

from __future__ import annotations

from contextlib import closing
from dataclasses import replace
from datetime import datetime, timedelta, timezone
import html
import os
import re
import shlex
import shutil
import sqlite3
import stat
import subprocess
import sys
import textwrap
import time
from pathlib import Path

import pytest

from cvebeacon import cli, dashboard, dashboard_ops, scheduling
from cvebeacon.config import UpdateConfig, load_config
from cvebeacon.dashboard_jobs import (
    JobHistoryUnavailable,
    MAX_LOG_BYTES,
    MAX_LOG_TAIL,
    JobStore,
    build_command,
    full_history_confirmation_required,
)
from cvebeacon.errors import ConfigurationError, StateError
from cvebeacon.locking import RunLock, run_lock_path
from cvebeacon.models import Applicability, Asset, QueryResult
from cvebeacon.state import StateStore
from cvebeacon.watch.users import BOOTSTRAP, UserStore
from systemd_support import EXECUTABLE, SERVICE, TICK, TIMER, FakeSystemd
from watch_support import dashboard_users, write_config

PASSWORD = "Synthetic operations password 123"
CHANNELS = """
[watch.channels.sink]
type = "webhook"
url = "http://127.0.0.1:9/sink"
allow_insecure = true
"""


def csrf(client, path="/account"):
    page = client.get(path)
    assert page.status_code == 200
    return re.search(r'name="csrf" value="([^"]+)"', page.text)[1]


def login(client, username="admin"):
    token = csrf(client, "/login")
    response = client.post(
        "/login",
        data={"csrf": token, "username": username, "password": PASSWORD},
    )
    assert response.status_code == 303


def submit(client, path, **values):
    response = client.post(
        path, data={"csrf": csrf(client), **values}
    )
    return response


def make_config(tmp_path, *, initial="baseline", channels=CHANNELS):
    config = write_config(
        tmp_path,
        sources=("nvd",),
        initial=initial,
        channels=channels,
        extra="",
    )
    (tmp_path / "missing-inventory.csv").write_text(
        "asset_id,vendor,product,version\na,Acme,Widget,1\n", encoding="utf-8"
    )
    return config


def new_accounts(config):
    users = dashboard_users(config)
    users.add("admin", password=PASSWORD, is_admin=True, authorization=BOOTSTRAP)
    for name in ("viewer", "runner", "retrier", "tester", "scheduler", "empty"):
        users.add(name, password=PASSWORD)
    admin = users.authenticate("admin", PASSWORD)
    users.save_role("viewer-only", {"view"}, authorization=admin)
    users.save_role("runner-only", {"view", "run"}, authorization=admin)
    users.save_role("retrier-only", {"view", "retry"}, authorization=admin)
    users.save_role("tester-only", {"view", "test_channel"}, authorization=admin)
    users.save_role(
        "scheduler-only", {"view", "manage_schedule"}, authorization=admin
    )
    users.save_role("empty", set(), authorization=admin)
    for name, role in (
        ("viewer", "viewer-only"),
        ("runner", "runner-only"),
        ("retrier", "retrier-only"),
        ("tester", "tester-only"),
        ("scheduler", "scheduler-only"),
        ("empty", "empty"),
    ):
        users.edit_user(name, role=role, disabled=False, authorization=admin)
    return users


@pytest.fixture
def ops(tmp_path):
    config = make_config(tmp_path)
    users = new_accounts(config)
    app = dashboard.create_app(config)
    app.extensions["dashboard_schedule_runner"] = fake_scheduler({})[0]
    return config, users, app, app.test_client()


class _Result:
    def __init__(self, returncode=0, stdout="", stderr=""):
        self.returncode = returncode
        self.stdout = stdout
        self.stderr = stderr


def fake_scheduler(state):
    """A crontab-like fake that also records every invocation."""
    calls = []

    def run(args, **kwargs):
        calls.append((list(args), kwargs))
        if args == ["crontab", "-l"]:
            return _Result(stdout=state.get("text", ""))
        if args == ["crontab", "-"]:
            state["text"] = kwargs.get("input", b"").decode("utf-8")
            return _Result()
        if args[:2] == ["schtasks", "/Query"]:
            return _Result(stdout=state.get("windows", ""))
        return _Result()

    return run, calls


def _systemd_runner(config_path, **kwargs):
    runner = FakeSystemd(config_path, **kwargs)
    return runner, runner.calls


def _policy_file(tmp_path, *, units=("cvebeacon.timer", "cvebeacon.service",
                                    "cvebeacon-dashboard.service"), enabled=True):
    path = tmp_path / "update.toml"
    encoded_units = ", ".join(f'"{unit}"' for unit in units)
    path.write_text(
        f"enabled = {str(enabled).lower()}\n"
        'prefix = "/opt/cvebeacon"\n'
        'config = "/var/lib/cvebeacon/cvebeacon.toml"\n'
        'data = "/var/lib/cvebeacon"\n'
        'user = "cvebeacon"\n'
        f"units = [{encoded_units}]\n"
        'dashboard_unit = "cvebeacon-dashboard.service"\n',
        encoding="utf-8",
    )
    return path


def test_systemd_timer_probe_maps_active_enabled_status_and_scan(tmp_path, monkeypatch):
    monkeypatch.setattr(scheduling.platform, "system", lambda: "Linux")
    config = make_config(tmp_path)
    runner, calls = _systemd_runner(config.config_path, command=("run",))

    result = scheduling.systemd_timer_status(
        "cvebeacon.timer", "cvebeacon.service", config.config_path, run=runner
    )

    assert result == {
        "state": "On",
        "boot": "Yes",
        "next_run": "2026-11-26 07:00",
        "last_run": "2026-11-25 07:04",
        "last_trigger": "2026-11-25 07:00",
        "last_result": "Succeeded",
        "scan_state": "scan",
    }
    assert len(calls) == 3
    assert all(call[1]["timeout"] == 2 for call in calls)
    assert all(call[1]["env"] == {"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"} for call in calls)
    assert calls[0][0] == [
        "systemctl", "show",
        "--property=ActiveState,UnitFileState,NextElapseUSecRealtime,LastTriggerUSec",
        "--", "cvebeacon.timer",
    ]
    assert calls[1][0] == [
        "systemctl", "show",
        "--property=Result,ExecMainStatus,ExecMainExitTimestamp",
        "--", "cvebeacon.service",
    ]
    assert calls[2][0][:4] == ["busctl", "--system", "--json=short", "get-property"]
    assert calls[2][0][-1] == "ExecStartEx"
    assert not any("/opt/cvebeacon" in str(call) for call in result.values())


def test_systemd_timer_probe_maps_inactive_disabled_and_watch(tmp_path, monkeypatch):
    monkeypatch.setattr(scheduling.platform, "system", lambda: "Linux")
    config = make_config(tmp_path)
    runner, _ = _systemd_runner(
        config.config_path, command=("watch", "run"), timer_state="inactive",
        unit_file_state="disabled",
    )

    result = scheduling.systemd_timer_status(
        "cvebeacon.timer", "cvebeacon.service", config.config_path, run=runner
    )

    assert result["state"] == "Off"
    assert result["boot"] == "No"
    assert result["scan_state"] == "watch"


@pytest.mark.parametrize("mode", ["missing", "malformed", "another_config"])
def test_systemd_timer_probe_shows_unknown_for_unmatched_service(mode, tmp_path, monkeypatch):
    monkeypatch.setattr(scheduling.platform, "system", lambda: "Linux")
    config = make_config(tmp_path)
    manager = FakeSystemd(
        tmp_path / "another.toml" if mode == "another_config" else config.config_path,
        command=("watch", "run"),
    )

    def runner(args, **kwargs):
        if args[-1] == "ExecStartEx":
            if mode == "missing":
                return _Result(returncode=1)
            if mode == "malformed":
                return _Result(stdout='{"type":"a(sasasttttuii)","data":["bad"]}')
        return manager(args, **kwargs)

    result = scheduling.systemd_timer_status(
        "cvebeacon.timer", "cvebeacon.service", config.config_path, run=runner
    )

    assert result == {
        "state": "Unknown", "boot": "Unknown", "next_run": "Unknown",
        "last_run": "Unknown", "last_result": "Unknown", "scan_state": "unknown",
    }


def test_systemd_timer_probe_maps_failed_result_and_never_run(tmp_path, monkeypatch):
    monkeypatch.setattr(scheduling.platform, "system", lambda: "Linux")
    config = make_config(tmp_path)
    failed, _ = _systemd_runner(
        config.config_path, result="exit-code", exit_status=2,
    )
    failed_result = scheduling.systemd_timer_status(
        "cvebeacon.timer", "cvebeacon.service", config.config_path, run=failed
    )
    assert failed_result["last_result"] == "Failed"

    never, _ = _systemd_runner(
        config.config_path, next_run="n/a", last_trigger="n/a", last_exit="n/a",
    )
    never_result = scheduling.systemd_timer_status(
        "cvebeacon.timer", "cvebeacon.service", config.config_path, run=never
    )
    assert never_result["last_run"] == "Never"
    assert never_result["last_result"] == "Never run"
    assert never_result["next_run"] == "Not scheduled"


@pytest.mark.parametrize("mode", ["timeout", "garbage"])
def test_systemd_timer_probe_fails_closed(mode, tmp_path, monkeypatch):
    monkeypatch.setattr(scheduling.platform, "system", lambda: "Linux")
    config = make_config(tmp_path)

    def run(args, **kwargs):
        if mode == "timeout":
            raise subprocess.TimeoutExpired(args, 2)
        return _Result(stdout="not systemctl output")

    result = scheduling.systemd_timer_status(
        "cvebeacon.timer", "cvebeacon.service", config.config_path, run=run
    )

    assert result == {
        "state": "Unknown", "boot": "Unknown", "next_run": "Unknown",
        "last_run": "Unknown", "last_result": "Unknown",
        "scan_state": "unknown",
    }


def test_nonmatching_standalone_timer_keeps_cron(tmp_path, monkeypatch):
    monkeypatch.setattr(scheduling.platform, "system", lambda: "Linux")
    config = make_config(tmp_path)
    app = dashboard.create_app(config)
    runner, calls = _systemd_runner(tmp_path / "another.toml")
    app.extensions["dashboard_schedule_runner"] = runner
    monkeypatch.setattr(dashboard_ops, "UPDATE_POLICY_PATH", tmp_path / "missing-update.toml")

    with app.app_context():
        assert dashboard_ops.schedule_scan_state(config) == "none"
    assert any(call[0][-1] == TIMER for call in calls)
    assert any(call[0][0] == "crontab" for call in calls)


def test_policy_presence_ignores_contents_and_blocks_cron_for_custom_units(
    tmp_path, monkeypatch
):
    # Timer detection is Linux-only; read the fakes as Linux on every runner.
    monkeypatch.setattr(scheduling.platform, "system", lambda: "Linux")
    config = replace(
        make_config(tmp_path), update=UpdateConfig(enabled=False)
    )
    new_accounts(config)
    app = dashboard.create_app(config)
    policy = _policy_file(
        tmp_path,
        units=("custom.timer", "custom.service", "cvebeacon-dashboard.service"),
        enabled=False,
    )
    monkeypatch.setattr(dashboard_ops, "UPDATE_POLICY_PATH", policy)
    monkeypatch.setattr(dashboard_ops, "_policy_is_administrator_owned", lambda path: True)
    monkeypatch.setattr(dashboard_ops, "_policy_file_is_administrator_owned", lambda details: True)
    calls = []

    def runner(args, **kwargs):
        calls.append((list(args), kwargs))
        return _Result(returncode=1)

    app.extensions["dashboard_schedule_runner"] = runner

    def unexpected_open(*args, **kwargs):
        raise AssertionError("the dashboard must not read the updater policy")

    with monkeypatch.context() as scoped:
        scoped.setattr(dashboard_ops.os, "open", unexpected_open)
        with app.app_context():
            snapshot = dashboard_ops._schedule_snapshot(config)

    assert snapshot["timer_managed"] is True
    assert snapshot["summary"] == "Unknown"
    assert snapshot["scan_state"] == "unknown"
    assert snapshot["timer_status"] == {
        "state": "Unknown", "boot": "Unknown", "next_run": "Unknown",
        "last_run": "Unknown", "last_result": "Unknown", "scan_state": "unknown",
    }
    assert [call[0][-1] for call in calls] == [
        "cvebeacon.timer", "cvebeacon.timer", "cvebeacon.service",
    ]

    client = app.test_client()
    login(client)
    page = client.get("/operations/schedule")
    assert page.status_code == 200
    assert "Monitoring timer" in page.text
    assert "Unknown" in page.text
    denied = submit(
        client, "/operations/schedule/install", mode="interval", every="4",
        command="watch",
    )
    assert denied.status_code == 409
    assert "Enable dashboard schedule control" in denied.text
    assert not any(call[0][0] == "crontab" for call in calls)


def test_schedule_page_shows_systemd_timer_and_enable_instructions(tmp_path, monkeypatch):
    # Timer detection is Linux-only; read the fakes as Linux on every runner.
    monkeypatch.setattr(scheduling.platform, "system", lambda: "Linux")
    config = make_config(tmp_path)
    new_accounts(config)
    app = dashboard.create_app(config)
    runner, calls = _systemd_runner(config.config_path, command=("run",))
    app.extensions["dashboard_schedule_runner"] = runner
    policy = _policy_file(tmp_path)
    monkeypatch.setattr(dashboard_ops, "UPDATE_POLICY_PATH", policy)
    monkeypatch.setattr(dashboard_ops, "_policy_is_administrator_owned", lambda path: True)
    monkeypatch.setattr(dashboard_ops, "_policy_file_is_administrator_owned", lambda details: True)
    monkeypatch.setattr(dashboard_ops, "_running_as_root", lambda: False)
    monkeypatch.setattr(scheduling, "_trusted_executable", lambda path, *args: path == EXECUTABLE, raising=False)
    client = app.test_client()
    login(client)

    page = client.get("/operations/schedule")
    assert page.status_code == 200
    assert "Monitoring timer" in page.text
    assert "On" in page.text and "Starts at boot" in page.text
    assert "2026-11-26 07:00" in page.text
    assert "2026-11-25 07:04" in page.text
    assert "Succeeded" in page.text
    assert "Current timer schedule: Every day at 07:00 and 19:00." in page.text
    assert "sudo /opt/cvebeacon/current/.venv/bin/cvebeacon" in page.text
    assert "schedule timer-control enable" in page.text
    assert "15-minute check" in page.text
    assert "Install schedule" not in page.text
    assert "permission denied" not in page.text.casefold()
    assert "sudo /opt/cvebeacon/current/.venv/bin/cvebeacon" in page.text
    assert "ExecStart=" not in page.text
    assert [args for args, _ in calls if args[0] == "crontab"] == [["crontab", "-l"]]

    denied = submit(
        client, "/operations/schedule/install", mode="interval", every="4",
        command="watch",
    )
    assert denied.status_code == 409
    assert "Enable dashboard schedule control" in denied.text
    assert [args for args, _ in calls if args[0] == "crontab"] == [["crontab", "-l"]] * 2


def test_standalone_timer_editor_requires_permission_csrf_and_confirmation(
    ops, monkeypatch,
):
    config, users, app, client = ops
    monkeypatch.setattr(scheduling.platform, "system", lambda: "Linux")
    monkeypatch.setattr(dashboard_ops, "UPDATE_POLICY_PATH", config.config_path.with_name("missing-update.toml"))
    runner, calls = _systemd_runner(config.config_path, command=("run", "--if-due"), calendar=TICK)
    app.extensions["dashboard_schedule_runner"] = runner
    now = datetime(2026, 11, 26, 7, tzinfo=timezone.utc)
    monkeypatch.setattr(scheduling, "local_now", lambda: now)

    login(client, "runner")
    assert client.get("/operations/schedule").status_code == 403
    login(client, "scheduler")
    page = client.get("/operations/schedule")
    assert page.status_code == 200
    assert "Change schedule" in page.text
    assert "Next scheduled run:" in page.text
    assert "Timer tick: Every 15 minutes" in page.text
    assert "Last scheduled monitoring start: Never" in page.text
    assert "Last timer check: 2026-11-25 07:00" in page.text
    assert "Last result: Succeeded" not in page.text
    assert [args for args, _ in calls if args[0] == "crontab"] == [["crontab", "-l"]]
    assert "This schedule is managed on the server" not in page.text

    denied = client.post(
        "/operations/schedule/install", data={"mode": "interval", "every": "5"}
    )
    assert denied.status_code == 400
    assert not (config.database_path.parent / "schedule.json").exists()

    review = submit(
        client, "/operations/schedule/install", mode="interval", every="5"
    )
    assert review.status_code == 200
    assert "Confirm schedule change" in review.text
    assert "Every 5 hours" in review.text
    assert not (config.database_path.parent / "schedule.json").exists()
    token = re.search(r'name="confirm" value="([^"]+)"', review.text)[1]

    missing_csrf = client.post(
        "/operations/schedule/install", data={"confirm": token}
    )
    assert missing_csrf.status_code == 400
    saved = client.post(
        "/operations/schedule/install",
        data={"csrf": csrf(client), "confirm": token},
    )
    assert saved.status_code == 303
    schedule = scheduling.load_timer_schedule(config.database_path.parent)
    assert schedule.every_hours == 5
    actions = [entry.action for entry in users.audit_entries()]
    assert "timer_schedule_update_requested:{\"mode\":\"interval\",\"every\":5,\"times\":null}" in actions
    assert "timer_schedule_updated:{\"mode\":\"interval\",\"every\":5,\"times\":null}" in actions


def test_dashboard_timer_schedule_validation_uses_shared_messages(ops, monkeypatch):
    config, _, app, client = ops
    monkeypatch.setattr(scheduling.platform, "system", lambda: "Linux")
    monkeypatch.setattr(
        dashboard_ops,
        "_schedule_snapshot",
        lambda _config: {
            "summary": "Scheduled automatically",
            "scan_state": "scan",
            "timer_managed": True,
            "timer_status": dict(dashboard_ops.TIMER_STATUS_LABELS),
            "timer_control": {"enabled": True, "calendar_words": "", "timer_tick": "Every 15 minutes"},
        },
    )
    login(client, "scheduler")

    response = submit(
        client, "/operations/schedule/install", mode="times", times="25:00"
    )

    assert response.status_code == 400
    assert "invalid schedule time '25:00'; use HH:MM from 00:00 to 23:59" in html.unescape(response.text)
    assert not (config.database_path.parent / "schedule.json").exists()


def test_home_and_operations_use_the_same_active_timer_state(tmp_path, monkeypatch):
    # Timer detection is Linux-only; read the fakes as Linux on every runner.
    monkeypatch.setattr(scheduling.platform, "system", lambda: "Linux")
    config = make_config(tmp_path)
    new_accounts(config)
    app = dashboard.create_app(config)
    runner, calls = _systemd_runner(config.config_path, command=("run",))
    app.extensions["dashboard_schedule_runner"] = runner
    policy = _policy_file(tmp_path)
    monkeypatch.setattr(dashboard_ops, "UPDATE_POLICY_PATH", policy)
    monkeypatch.setattr(dashboard_ops, "_policy_is_administrator_owned", lambda path: True)
    monkeypatch.setattr(dashboard_ops, "_policy_file_is_administrator_owned", lambda details: True)
    client = app.test_client()
    login(client)

    operations = client.get("/operations/")
    count_after_operations = len(calls)
    home = client.get("/")

    assert "Scheduled automatically" in operations.text
    assert "A schedule is installed for this configuration" in home.text
    assert len(calls) == count_after_operations == 6
    assert calls[-1][0] == ["crontab", "-l"] and calls[-1][1]["timeout"] == 2
    cached = app.extensions["operations_schedule_summary"][3]
    assert cached["summary"] == "Scheduled automatically"
    assert "/opt/cvebeacon" not in repr(cached)
    assert "argv" not in repr(cached)


def test_timer_remove_control_remains_available_for_managed_cron(tmp_path, monkeypatch):
    # Timer detection is Linux-only; read the fakes as Linux on every runner.
    monkeypatch.setattr(scheduling.platform, "system", lambda: "Linux")
    config = make_config(tmp_path)
    new_accounts(config)
    app = dashboard.create_app(config)
    systemd, _ = _systemd_runner(config.config_path)
    cron_state = {
        "text": (
            scheduling.CRON_BEGIN
            + f"\n0 */4 * * * cvebeacon --config {config.config_path} scan\n"
            + scheduling.CRON_END + "\n"
        )
    }

    def runner(args, **kwargs):
        if args[:2] == ["systemctl", "show"] or args[0] == "busctl":
            return systemd(args, **kwargs)
        if args == ["crontab", "-l"]:
            return _Result(stdout=cron_state["text"])
        if args == ["crontab", "-"]:
            cron_state["text"] = kwargs["input"].decode("utf-8")
            return _Result()
        return _Result(returncode=1)

    app.extensions["dashboard_schedule_runner"] = runner
    policy = _policy_file(tmp_path)
    monkeypatch.setattr(dashboard_ops, "UPDATE_POLICY_PATH", policy)
    monkeypatch.setattr(dashboard_ops, "_policy_is_administrator_owned", lambda path: True)
    monkeypatch.setattr(dashboard_ops, "_policy_file_is_administrator_owned", lambda details: True)
    client = app.test_client()
    login(client)

    page = client.get("/operations/schedule")

    assert "Remove a managed cron schedule" in page.text
    assert "The systemd timer will continue to run." in page.text
    removed = submit(client, "/operations/schedule/remove", confirm="remove")
    assert removed.status_code == 303
    assert scheduling.CRON_BEGIN not in cron_state["text"]




def fake_job(script, *arguments):
    return [sys.executable, "-c", textwrap.dedent(script), *map(str, arguments)]


def set_builder(app, builder):
    app.extensions["dashboard_jobs"].command_builder = builder


def job_id(response):
    location = response.headers["Location"]
    return int(location.rstrip("/").rsplit("/", 1)[1])


def wait_for(predicate, timeout=5.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        value = predicate()
        if value:
            return value
        time.sleep(0.01)
    raise AssertionError("condition was not reached in time")


@pytest.mark.parametrize("route", [
    "/", "/operations/", "/operations/jobs", "/operations/jobs/1",
    "/operations/channels/sink/test/1", "/backups/", "/web-assets?client=Acme",
    "/web-assets/sites?client=Acme", "/web-assets/changes?client=Acme", "/web-assets/products?client=Acme",
    "/web-assets/detection?client=Acme", "/web-assets/{key}/exposure",
])
def test_pages_leave_missing_job_history_unavailable(ops, route, monkeypatch):
    from cvebeacon import web_assets

    config, _, app, client = ops
    monkeypatch.setattr(scheduling.platform, "system", lambda: "Linux")
    login(client, "viewer" if route == "/backups/" else "admin")
    allowlist, _ = web_assets.paths(config, "Acme")
    web_assets.save_allowlist(allowlist, {"client": "Acme", "assets": []})
    route = route.format(key=web_assets.client_key("Acme"))
    store = app.extensions["dashboard_jobs"].store
    no_history = route.partition("?")[0] in {
        "/web-assets", "/web-assets/sites", "/web-assets/products", "/web-assets/changes",
    }
    if no_history:
        monkeypatch.setattr(store, "recent", lambda *args: pytest.fail("unexpected job history lookup"))
    shutil.rmtree(store.directory)
    for method in ("HEAD", "GET"):
        response = client.open(route, method=method)
        assert not store.directory.exists()
        assert response.status_code == (503 if route.endswith("/1") else 200)
    message = "Test history could not be read." if route == "/" else "Job history is unavailable"
    assert (message in response.text) == (not no_history)
    assert "No detection job" not in response.text


def leave_hot_journal(path):
    # Spill an uncommitted update to disk, then exit without closing SQLite.
    subprocess.run([sys.executable, "-c", textwrap.dedent("""
        import os, sqlite3, sys
        db = sqlite3.connect(sys.argv[1])
        db.execute("PRAGMA cache_size=2")
        db.execute("UPDATE dashboard_job SET message=zeroblob(262144)")
        os._exit(0)
    """), str(path)], check=True)
    assert Path(str(path) + "-journal").stat().st_size > 512


@pytest.mark.parametrize("history", ["older", "hot", "empty"])
def test_job_pages_read_existing_history_without_initializing(ops, monkeypatch, history):
    _, _, app, client = ops
    monkeypatch.setattr(scheduling.platform, "system", lambda: "Linux")
    login(client)
    store = app.extensions["dashboard_jobs"].store
    job = store.create("scan", "admin", ["scan"])
    if history == "older":
        with closing(sqlite3.connect(store.path)) as db:
            db.execute("ALTER TABLE dashboard_job DROP COLUMN audit_pending")
            db.execute("ALTER TABLE dashboard_job DROP COLUMN cancelled_by")
    elif history == "hot":
        leave_hot_journal(store.path)
    else:
        store.path.write_bytes(b"")
    for route in ("/operations/jobs/1", "/", "/operations/", "/operations/jobs", "/backups/"):
        response = client.get(route)
        assert response.status_code == (404 if history == "empty" and route.endswith("/1") else 200)
        assert "Job history is unavailable" not in response.text
        assert "Test history could not be read" not in response.text
    if history == "empty":
        assert store.path.stat().st_size == 0
    else:
        assert store.get(job.id) == job
    if history == "older":
        with closing(sqlite3.connect(store.path)) as db:
            assert "audit_pending" not in {row[1] for row in db.execute("PRAGMA table_info(dashboard_job)")}


@pytest.mark.parametrize("action", ["submit", "cancel"])
def test_job_writes_initialize_empty_history(ops, monkeypatch, action):
    manager = ops[2].extensions["dashboard_jobs"]
    monkeypatch.setattr(manager, "start_thread", lambda: None)
    manager.store.path.write_bytes(b"")
    if action == "submit":
        job = manager.submit("scan", started_by="admin", argv=["scan"])
        assert manager.store.get(job.id) == job
    else:
        assert not manager.cancel(1)
    assert manager.store.path.stat().st_size > 0


def test_locked_job_history_is_not_queried_again(tmp_path, monkeypatch):
    store, statements = JobStore(tmp_path / "jobs"), []

    class Locked:
        def execute(self, sql, *values):
            statements.append(sql)
            raise sqlite3.OperationalError("database is locked")

        def close(self):
            pass

    monkeypatch.setattr(store, "_connect", lambda **kwargs: Locked())
    with pytest.raises(JobHistoryUnavailable):
        store.active()
    assert len(statements) == 1


def test_job_history_reads_are_query_only(tmp_path):
    store = JobStore(tmp_path / "jobs")
    store.initialize()
    with closing(store._connect(readonly=True)) as db:
        assert db.execute("PRAGMA query_only").fetchone()[0] == 1
        with pytest.raises(sqlite3.OperationalError):
            db.execute("DELETE FROM dashboard_job")


def test_job_log_read_does_not_recreate_missing_storage(ops):
    store = ops[2].extensions["dashboard_jobs"].store
    job = store.create("scan", "admin", ["scan"])
    shutil.rmtree(store.directory)
    assert store.log_tail(job) == ""
    assert not store.directory.exists()


@pytest.mark.parametrize("missing", ["database", "directory"])
def test_job_read_skips_missing_database_but_submission_initializes_it(ops, monkeypatch, missing):
    _, _, app, client = ops
    login(client)
    manager = app.extensions["dashboard_jobs"]
    if missing == "directory":
        shutil.rmtree(manager.store.directory)
    else:
        manager.store.path.unlink()
    response = client.get("/operations/jobs")
    assert not manager.store.path.exists()
    assert "Job history is unavailable" in response.text
    monkeypatch.setattr(manager, "start_thread", lambda: None)
    job = manager.submit("scan", started_by="admin", argv=["scan"])
    assert manager.store.get(job.id) == job
    assert "Job history is unavailable" not in client.get("/operations/jobs").text


def test_operations_page_and_job_history_are_visible_with_view(ops):
    _, _, app, client = ops
    login(client, "viewer")
    response = client.get("/operations/")
    assert response.status_code == 200
    assert "Operations" in response.text
    assert client.get("/operations/jobs").status_code == 200


def test_retry_explains_scope_and_duplicate_risk_before_controls(ops):
    _, _, _, client = ops
    login(client, "retrier")
    card = client.get("/operations/").text.split("Retry deliveries")[1].split("</section>")[0]
    warning, forms = card.split("<form", 1)
    assert "several CVEs" in warning and "may arrive twice" in warning
    assert 'value="watch-retry-ambiguous"' in forms and "Retry Unsure deliveries" in forms
    assert "Retry failed deliveries" in forms


def test_each_operation_uses_its_declared_permission(ops):
    _, _, app, client = ops

    login(client, "runner")
    set_builder(app, lambda *args, **kwargs: fake_job("print('ok')"))
    response = submit(client, "/operations/run", operation="watch-notify")
    assert response.status_code == 303
    app.extensions["dashboard_jobs"].wait(job_id(response))
    assert submit(client, "/operations/retry", operation="watch-retry-failed").status_code == 403
    assert submit(client, "/operations/test", channel="sink").status_code == 403
    client.get("/logout")

    login(client, "retrier")
    response = submit(client, "/operations/retry", operation="watch-retry-failed")
    assert response.status_code == 303
    app.extensions["dashboard_jobs"].wait(job_id(response))
    assert submit(client, "/operations/run", operation="watch-notify").status_code == 403
    client.get("/logout")

    login(client, "tester")
    response = submit(client, "/operations/test", channel="sink")
    assert response.status_code == 303
    app.extensions["dashboard_jobs"].wait(job_id(response))
    assert submit(client, "/operations/run", operation="watch-notify").status_code == 403
    client.get("/logout")

    login(client, "scheduler")
    assert client.get("/operations/schedule").status_code == 200
    assert submit(client, "/operations/run", operation="watch-notify").status_code == 403
    assert submit(client, "/operations/retry", operation="watch-retry-failed").status_code == 403
    client.get("/logout")

    login(client, "empty")
    assert client.get("/operations/").status_code == 403
    assert submit(client, "/operations/run", operation="watch-notify").status_code == 403


@pytest.mark.parametrize("operation", ["scan", "run"])
def test_worker_passes_the_recorded_scan_identity_to_the_child(ops, operation):
    _, _, app, client = ops
    login(client)
    script = "import os; print(os.environ['CVEBEACON_DASHBOARD_SCAN_ID'])"
    set_builder(app, lambda *args, **kwargs: fake_job(script))
    response = submit(client, "/operations/run", operation=operation)
    manager = app.extensions["dashboard_jobs"]
    job = manager.wait(job_id(response))
    assert job.status == "succeeded"
    assert manager.store.log_tail(job).strip() == job.scan_run_id


def test_job_succeeds_records_log_and_audit(ops):
    _, users, app, client = ops
    login(client)
    set_builder(app, lambda *args, **kwargs: fake_job("print('job succeeded')"))
    response = submit(client, "/operations/run", operation="watch-notify")
    assert response.status_code == 303
    manager = app.extensions["dashboard_jobs"]
    job = manager.wait(job_id(response))
    assert job.status == "succeeded"
    assert job.exit_code == 0
    assert "job succeeded" in manager.store.log_tail(job)
    assert "job succeeded" in client.get(f"/operations/jobs/{job.id}").text
    history = client.get("/operations/jobs")
    assert history.status_code == 200
    assert "Deliver pending alerts" in history.text
    assert "Succeeded" in history.text
    actions = [entry.action for entry in users.audit_entries()]
    assert f"job_started:{job.id}:{job.operation}" in actions
    wait_for(lambda: f"job_succeeded:{job.id}:{job.operation}" in [entry.action for entry in users.audit_entries()])
    assert users.verify_audit() is None


def test_job_failure_shows_exit_meaning(ops):
    _, _, app, client = ops
    login(client)
    set_builder(app, lambda *args, **kwargs: fake_job("import sys; print('bad'); sys.exit(2)"))
    response = submit(client, "/operations/run", operation="watch-notify")
    manager = app.extensions["dashboard_jobs"]
    job = manager.wait(job_id(response))
    assert job.status == "failed"
    assert job.exit_code == 2
    page = client.get(f"/operations/jobs/{job.id}")
    assert page.status_code == 200
    assert "Validation or operational failure" in page.text
    assert "bad" in page.text


def test_cancel_sends_interrupt_and_cleanup_runs(ops, tmp_path):
    _, _, app, client = ops
    login(client)
    marker = tmp_path / "cleanup.txt"

    def builder(config, operation, *, confirmed=False, channel=None):
        return fake_job(
            """
            import pathlib
            import signal
            import sys
            import time

            def stop(signum, frame):
                pathlib.Path(sys.argv[1]).write_text("cleaned")
                raise SystemExit(130)

            signal.signal(signal.SIGINT, stop)
            if hasattr(signal, "SIGBREAK"):
                signal.signal(signal.SIGBREAK, stop)
            print("ready", flush=True)
            for _ in range(3000):
                time.sleep(0.01)  # short slices let a Windows break handler run
            """,
            marker,
        )

    set_builder(app, builder)
    response = submit(client, "/operations/run", operation="watch-notify")
    manager = app.extensions["dashboard_jobs"]
    job = manager.wait(job_id(response), statuses=frozenset({"running"}))
    wait_for(lambda: "ready" in manager.store.log_tail(manager.store.get(job.id)))
    assert client.post(
        f"/operations/jobs/{job.id}/cancel",
        data={"csrf": csrf(client)},
    ).status_code == 303
    job = manager.wait(job.id, timeout=10)
    assert job.status == "cancelled"
    assert job.exit_code == 130
    assert marker.read_text(encoding="utf-8") == "cleaned"
    assert "cleanup" in client.get(f"/operations/jobs/{job.id}").text.lower()


def test_queued_job_can_be_cancelled_before_it_starts(tmp_path):
    config = make_config(tmp_path)
    users = new_accounts(config)
    app = dashboard.create_app(config)
    manager = app.extensions["dashboard_jobs"]
    first = manager.submit(
        "watch-notify",
        started_by="admin",
        argv=fake_job("import time; time.sleep(5)"),
    )
    assert manager.wait(first.id, statuses=frozenset({"running"}))
    second = manager.submit(
        "watch-notify",
        started_by="admin",
        argv=fake_job("print('must not run')"),
    )
    assert manager.store.get(second.id).status == "queued"
    assert manager.cancel(second.id)
    assert manager.store.get(second.id).status == "cancelled"
    assert manager.cancel(first.id)
    assert manager.wait(first.id).status == "cancelled"
    assert not Path(second.log_path).exists()


def test_log_storage_and_tail_are_bounded(ops):
    _, _, app, client = ops
    login(client)
    set_builder(
        app,
        lambda *args, **kwargs: fake_job("print('x' * 400000, flush=True)"),
    )
    response = submit(client, "/operations/run", operation="watch-notify")
    manager = app.extensions["dashboard_jobs"]
    job = manager.wait(job_id(response), timeout=15)
    assert job.status == "succeeded"
    assert Path(job.log_path).stat().st_size <= MAX_LOG_BYTES
    tail = manager.store.log_tail(job)
    assert 0 < len(tail) <= MAX_LOG_TAIL
    page = client.get(f"/operations/jobs/{job.id}")
    assert page.status_code == 200


def test_single_flight_queues_behind_a_cli_style_lock_holder(ops):
    config, _, app, client = ops
    login(client)
    set_builder(app, lambda *a, **k: fake_job("print('after release')"))
    manager = app.extensions["dashboard_jobs"]
    try:
        with RunLock(run_lock_path(config), command="watch sync"):
            response = submit(client, "/operations/run", operation="watch-sync")
            assert response.status_code == 303
            identifier = job_id(response)
            wait_for(lambda: manager.store.get(identifier).message)
            assert manager.store.get(identifier).status == "queued"
            assert "waiting for" in manager.store.get(identifier).message
        assert manager.wait(identifier).status == "succeeded"
    finally:
        manager.shutdown()


def test_cli_refuses_when_the_shared_lock_is_held(tmp_path, capsys):
    config = make_config(tmp_path)
    with RunLock(run_lock_path(config), command="watch sync"):
        assert cli.main(
            ["--config", str(config.config_path), "watch", "sync"]
        ) == 2
    assert "another run is in progress" in capsys.readouterr().err


def test_cli_releases_the_lock_after_a_command(tmp_path):
    config = make_config(tmp_path)
    arguments = [
        "--config",
        str(config.config_path),
        "watch",
        "evaluate",
        "--all",
        "--yes",
    ]
    assert cli.main(arguments) == 0
    assert cli.main(arguments) == 0


def test_full_history_requires_confirmation_before_the_yes_flag(tmp_path):
    config = make_config(tmp_path, initial="full")
    assert full_history_confirmation_required(config)
    with pytest.raises(ConfigurationError, match="full-history"):
        build_command(config, "watch-sync")
    command = build_command(config, "watch-sync", confirmed=True)
    assert command[-1] == "--yes"
    assert full_history_confirmation_required(replace(config, watch=replace(config.watch, initial="baseline"))) is False


@pytest.mark.parametrize("journal", ["wal", "delete"])
def test_full_history_reads_committed_settings_during_sync(ops, journal):
    config, _, _, client = ops
    login(client, "runner")
    path = config.watch.database
    with closing(sqlite3.connect(path)) as writer:
        writer.execute(f"PRAGMA journal_mode={journal}")
        writer.execute("CREATE TABLE watch_meta(key TEXT PRIMARY KEY,value TEXT)")
        writer.execute("INSERT INTO watch_meta VALUES ('initial_mode','full')")
        writer.commit()
        assert full_history_confirmation_required(config)
        writer.execute("INSERT INTO watch_meta VALUES ('initialized_at','2026-01-01')")
        writer.commit()
        writer.execute("DELETE FROM watch_meta")
        sidecar = Path(str(path) + ("-wal" if journal == "wal" else "-journal"))
        before = path.read_bytes(), sidecar.read_bytes()
        page = client.get("/operations/").text
        assert "Full history is on" not in page and 'value="full-history"' not in page
        assert not full_history_confirmation_required(config)
        assert "--yes" not in build_command(config, "watch-sync")
        assert (path.read_bytes(), sidecar.read_bytes()) == before


def test_full_history_unreadable_state_still_needs_confirmation(ops):
    config, _, _, client = ops
    login(client, "runner")
    with closing(sqlite3.connect(config.watch.database)) as writer:
        writer.execute("CREATE TABLE watch_meta(key TEXT PRIMARY KEY,value TEXT)")
        writer.execute("BEGIN EXCLUSIVE")
        assert full_history_confirmation_required(config)
        page = client.get("/operations/").text
        assert "Watch settings could not be checked" in page and "Full history is on" not in page
        assert page.count('value="full-history"') == 3
        response = submit(client, "/operations/run", operation="watch-sync")
        assert response.status_code == 409 and "Full history is on" not in response.text
        with pytest.raises(ConfigurationError, match="confirmation"):
            build_command(config, "watch-sync")


def test_full_history_route_has_a_confirmation_step(tmp_path):
    config = make_config(tmp_path, initial="full")
    users = new_accounts(config)
    app = dashboard.create_app(config)
    client = app.test_client()
    login(client)
    captured = {}

    def builder(config, operation, *, confirmed=False, channel=None):
        captured["value"] = confirmed
        return fake_job("print('started')")

    set_builder(app, builder)
    response = submit(client, "/operations/run", operation="watch-sync")
    assert response.status_code == 409
    assert "confirmation" in response.text.lower()
    assert app.extensions["dashboard_jobs"].store.recent() == ()
    response = submit(
        client, "/operations/run", operation="watch-sync", confirm="full-history"
    )
    assert response.status_code == 303
    assert captured["value"] is True


def test_schedule_page_installs_and_removes_with_fake_runners(ops, monkeypatch):
    config, _, app, client = ops
    state = {}
    runner, calls = fake_scheduler(state)
    app.extensions["dashboard_schedule_runner"] = runner
    # Keep launcher paths independent of the checkout's name.
    monkeypatch.setattr(scheduling.platform, "system", lambda: "Linux")
    monkeypatch.setattr(scheduling.sys, "executable", "/opt/monitor/python")
    monkeypatch.setattr(scheduling.sys, "argv", ["/opt/monitor/pytest"])
    login(client)
    page = client.get("/operations/schedule")
    assert page.status_code == 200
    assert "not installed" in page.text
    response = submit(
        client,
        "/operations/schedule/install",
        mode="times",
        times="07:00,19:00",
        command="watch",
    )
    assert response.status_code == 303
    assert any(args == ["crontab", "-"] for args, _ in calls)
    assert scheduling.CRON_BEGIN in state["text"]
    assert scheduling.CRON_END in state["text"]
    assert "0 7,19 * * *" in state["text"]
    home = client.get("/").text
    assert "A schedule is installed for this configuration" in home
    assert "Last scheduled start" not in home and "No scheduled scan" not in home
    assert "Next scheduled run" not in home and str(config.config_path) not in home
    page = client.get("/operations/schedule")
    assert "CVEBeacon" in page.text
    assert submit(
        client,
        "/operations/schedule/remove",
        confirm="remove",
    ).status_code == 303
    assert state["text"] == ""
    actions = [entry.action for entry in app.extensions["dashboard_users"].audit_entries()]
    assert any(action.startswith('schedule_installed:{"command":"watch","times":"07:00,19:00"') for action in actions)
    assert "schedule_removed" in actions


def test_schedule_interval_install(ops, monkeypatch):
    monkeypatch.setattr(scheduling.platform, "system", lambda: "Linux")
    _, _, app, client = ops
    state = {}
    runner, _ = fake_scheduler(state)
    app.extensions["dashboard_schedule_runner"] = runner
    login(client)
    response = submit(
        client,
        "/operations/schedule/install",
        mode="interval",
        every="6",
        command="watch",
    )
    assert response.status_code == 303
    assert "*/6" in state["text"]


def test_windows_logged_out_password_is_memory_only(tmp_path, monkeypatch):
    config = make_config(tmp_path)
    users = new_accounts(config)
    app = dashboard.create_app(config)
    client = app.test_client()
    login(client)
    monkeypatch.setattr("cvebeacon.scheduling.platform.system", lambda: "Windows")
    secret = "Synthetic service password 456"
    calls = []

    def runner(args, **kwargs):
        calls.append((list(args), kwargs))
        return _Result()

    app.extensions["dashboard_schedule_runner"] = runner
    response = submit(
        client,
        "/operations/schedule/install",
        mode="interval",
        every="4",
        command="watch",
        run_logged_out="yes",
        account="svc-cvebeacon",
        password=secret,
    )
    assert response.status_code == 303
    assert any(
        "register.ps1" in " ".join(args) for args, _ in calls
    )
    assert any(
        secret in kwargs.get("input", b"").decode("utf-8", "replace")
        for _, kwargs in calls
    )
    page = client.get("/operations/schedule")
    assert secret not in page.text
    assert all(secret not in entry.action for entry in users.audit_entries())
    for path in tmp_path.rglob("*"):
        if path.is_file():
            assert secret.encode() not in path.read_bytes()


def test_windows_logged_out_password_is_redacted_from_errors(tmp_path, monkeypatch):
    config = make_config(tmp_path)
    new_accounts(config)
    app = dashboard.create_app(config)
    client = app.test_client()
    login(client)
    monkeypatch.setattr("cvebeacon.scheduling.platform.system", lambda: "Windows")
    secret = "Synthetic rejection password 987"

    def runner(args, **kwargs):
        if "register.ps1" in " ".join(args):
            return _Result(returncode=1, stderr=f"registration rejected {secret}")
        return _Result()

    app.extensions["dashboard_schedule_runner"] = runner
    response = submit(
        client,
        "/operations/schedule/install",
        mode="interval",
        every="4",
        command="watch",
        run_logged_out="yes",
        account="svc-cvebeacon",
        password=secret,
    )
    assert response.status_code == 400
    assert secret not in response.text
    assert "[redacted]" in response.text


def test_schedule_install_is_blocked_when_it_would_use_root(tmp_path, monkeypatch):
    config = make_config(tmp_path)
    users = new_accounts(config)
    app = dashboard.create_app(config)
    client = app.test_client()
    login(client)
    runner, _ = fake_scheduler({})
    app.extensions["dashboard_schedule_runner"] = runner
    monkeypatch.setattr("cvebeacon.dashboard_ops._running_as_root", lambda: True)
    page = client.get("/operations/schedule")
    assert page.status_code == 200
    assert "running as root" in page.text
    assert "Command-line fallback" in page.text
    response = submit(
        client,
        "/operations/schedule/install",
        mode="interval",
        every="4",
        command="watch",
    )
    assert response.status_code == 400
    assert "command-line fallback" in response.text.lower()


def test_schedule_failure_does_not_claim_an_unchanged_schedule(ops, monkeypatch):
    _, _, app, client = ops
    monkeypatch.setattr(scheduling.platform, "system", lambda: "Linux")

    def runner(args, **kwargs):
        if list(args) == ["crontab", "-l"]:
            return _Result(returncode=0, stdout="")
        return _Result(returncode=1, stderr="synthetic install failure")

    app.extensions["dashboard_schedule_runner"] = runner
    login(client)
    response = submit(
        client,
        "/operations/schedule/install",
        mode="interval",
        every="4",
        command="watch",
    )
    assert response.status_code == 400
    assert "synthetic install failure" in response.text
    assert "The schedule action failed" in response.text
    assert "Nothing else was changed" not in response.text
    assert "Check the value and try again" not in response.text


def test_job_history_store_retains_only_the_latest_jobs(tmp_path):
    store = JobStore(tmp_path / "dashboard-jobs")
    first = store.create("scan", "admin", ["scan"])
    store.finish(first.id, "succeeded", exit_code=0)
    store.clear_audit(first.id)
    # Seed completed history in one transaction, then cross the real pruning
    # boundary through the public create, finish and audit operations.
    with closing(store._connect()) as db, db:
        db.executemany(
            """INSERT INTO dashboard_job(operation,status,started_by,created_at,ended_at,exit_code,log_path,argv)
               SELECT operation,status,started_by,created_at,ended_at,exit_code,?,argv
               FROM dashboard_job WHERE id=?""",
            [(str(store.directory / f"job-{i}.log"), first.id) for i in range(2, 201)],
        )
    assert store.get(first.id) is not None
    for _ in range(6):
        job = store.create("scan", "admin", ["scan"])
        store.finish(job.id, "succeeded", exit_code=0)
        store.clear_audit(job.id)
    jobs = store.recent(50)
    assert len(jobs) == 50
    assert store.get(first.id) is None


def test_job_history_file_is_owner_only(tmp_path):
    from cvebeacon.dashboard_jobs import _JobLog
    store = JobStore(tmp_path / "dashboard-jobs")
    job = store.create("scan", "admin", ["scan"])
    log = _JobLog(job.log_path)
    log.write(b"private log")
    log.close()
    paths = (tmp_path / "dashboard-jobs" / "dashboard-jobs.db", Path(job.log_path))
    if os.name == "nt":
        import msvcrt
        from cvebeacon.windows_private import validate_handle
        for path in paths:
            with open(path, "rb") as handle:
                validate_handle(msvcrt.get_osfhandle(handle.fileno()))
        assert Path(job.log_path).parent == tmp_path / "dashboard-jobs"
    else:
        for path in paths:
            assert stat.S_IMODE(path.stat().st_mode) == 0o600
        assert Path(job.log_path).parent.stat().st_mode & 0o077 == 0


def test_abandoned_jobs_are_failed_after_a_restart(tmp_path):
    store = JobStore(tmp_path / "dashboard-jobs")
    job = store.create("scan", "admin", ["scan"])
    assert store.mark_running(job.id)
    assert store.fail_interrupted() == 1
    current = store.get(job.id)
    assert current.status == "failed"
    assert "stopped" in current.message


def test_audit_action_does_not_create_a_missing_user_store(tmp_path):
    users = UserStore(tmp_path / "users.db")
    with pytest.raises(StateError, match="not found"):
        users.record_action("job_started", username="admin")
    assert not (tmp_path / "users.db").exists()


def test_channel_tests_disabled_in_builder_and_routes(tmp_path):
    config = make_config(tmp_path)
    config = replace(config, watch=replace(config.watch, enabled=False))
    new_accounts(config)
    app = dashboard.create_app(config)
    client = app.test_client()
    login(client)
    assert 'Test a channel' not in client.get('/operations/').text
    assert submit(client, '/operations/test', channel='sink').status_code == 400
    assert app.extensions['dashboard_jobs'].store.recent() == ()
    with pytest.raises(ConfigurationError, match='disabled'):
        build_command(config, 'notify-test', channel='sink')


def test_timer_confirmation_keeps_a_start_admitted_after_review(ops, monkeypatch):
    config, _, _, client = ops
    monkeypatch.setattr(scheduling.platform, "system", lambda: "Linux")
    monkeypatch.setattr(dashboard_ops, "_schedule_snapshot", lambda config: {
        "timer_managed": True,
        "timer_status": dict(dashboard_ops.TIMER_STATUS_LABELS),
        "timer_control": {"enabled": True},
    })
    login(client, "scheduler")
    review = submit(client, "/operations/schedule/install", mode="interval", every="5")
    token = re.search(r'name="confirm" value="([^"]+)"', review.text)[1]
    now = datetime(2026, 11, 26, 7, tzinfo=timezone.utc)
    original_record = dashboard_ops._record

    def admit_during_confirmation(action, detail=None):
        if action == "timer_schedule_update_requested":
            assert scheduling.should_run_scheduled(config.database_path.parent, now)
        original_record(action, detail)

    monkeypatch.setattr(dashboard_ops, "_record", admit_during_confirmation)
    assert submit(client, "/operations/schedule/install", confirm=token).status_code == 303
    schedule = scheduling.load_timer_schedule(config.database_path.parent)
    assert schedule.every_hours == 5
    assert schedule.last_start == now


def test_scan_job_times_distinguish_only_same_minute_scans(ops, monkeypatch):
    _, _, app, client = ops
    login(client, "viewer")
    store = app.extensions["dashboard_jobs"].store
    job = store.create("scan", "admin", ["scan"])
    rows = [replace(job, id=index, operation=kind, created_at=f"2026-10-01T12:{time}+00:00")
            for index, (kind, time) in enumerate([("scan", "15:31"), ("run", "15:03"),
                                                  ("scan", "14:31"), ("watch-sync", "14:30")], 1)]
    monkeypatch.setattr(store, "recent", lambda limit: rows)
    text = client.get("/operations/jobs").text
    assert "12:15:31 UTC" in text and "12:15:03 UTC" in text
    assert text.count("12:14 UTC") == 2


def test_home_timer_distinguishes_idle_checks_from_monitoring(ops, monkeypatch):
    config, _, app, client = ops
    monkeypatch.setattr(scheduling.platform, "system", lambda: "Linux")
    runner = FakeSystemd(config.config_path, command=("run", "--if-due"), calendar=TICK)
    app.extensions["dashboard_schedule_runner"] = runner
    start = datetime(2026, 11, 25, 3, tzinfo=timezone.utc)
    now = start.replace(hour=7, minute=10)
    monkeypatch.setattr(scheduling, "local_now", lambda: now)
    schedule = scheduling.build_timer_schedule(4, last_start=start)
    monkeypatch.setattr(scheduling, "load_timer_schedule", lambda directory: schedule)
    login(client, "viewer")

    def status():
        return client.get("/").text.split('id="home-kpis"')[0]

    head = status()
    assert "Last scheduled start" in head and "2026-11-25 03:00 UTC" in head
    assert "Next scheduled run" in head and "2026-11-25 07:15 UTC" in head
    assert "Succeeded" not in head and "No scheduled" not in head
    assert len(runner.calls) == 6 and runner.calls[-1][0] == ["crontab", "-l"]
    now = now.replace(hour=8)
    assert "No scheduled scan since 2026-11-25 03:00 UTC" in status()
    with RunLock(run_lock_path(config), command="run"):
        head = status()
        assert "A run is in progress" in head and "No scheduled scan" not in head
    assert "No scheduled scan since 2026-11-25 03:00 UTC" in status()
    assert '/operations/schedule' not in status()
    login(client, "scheduler")
    assert 'href="/operations/schedule">Check schedule</a>' in status()
    schedule = scheduling.build_timer_schedule(times=("03:00", "09:00"), last_start=start)
    assert "No scheduled scan" not in status() and "2026-11-25 09:00 UTC" in status()
    now = now.replace(hour=11)
    assert "No scheduled scan since" in status()
    schedule = scheduling.build_timer_schedule(times=("03:00",))
    assert "No scheduled scan" not in status()
    schedule = replace(schedule, eligible_since=start.replace(hour=0))
    assert "No scheduled scan recorded since 2026-11-25 03:00 UTC" in status()

    def unreadable(directory):
        raise OSError("/private/path")

    monkeypatch.setattr(scheduling, "load_timer_schedule", unreadable)
    head = status()
    assert "No scheduled scan" not in head and "/private/path" not in head
    assert "07:00" not in head and "Succeeded" not in head
    app.extensions["dashboard_schedule_runner"] = FakeSystemd(
        config.config_path, command=("run", "--if-due"), calendar=TICK, result="timeout",
    )
    assert "Last timer check" in status() and "Timed out · 2026-11-25 07:00" in status()
    assert "Last timer run" not in status() and "No scheduled scan" not in status()
    app.extensions["dashboard_schedule_runner"] = FakeSystemd(
        config.config_path, command=("run", "--if-due"), calendar=TICK, timer_state="inactive",
    )
    assert "Last scheduled start" not in status() and "Next scheduled run" not in status()


def test_home_waits_for_the_first_check_after_saving_an_earlier_time(ops, monkeypatch):
    config, _, app, client = ops
    monkeypatch.setattr(scheduling.platform, "system", lambda: "Linux")
    app.extensions["dashboard_schedule_runner"] = FakeSystemd(
        config.config_path, command=("run", "--if-due"), calendar=TICK)
    saved = datetime(2026, 11, 25, 10, 2, tzinfo=timezone.utc)
    now = saved
    monkeypatch.setattr(scheduling, "local_now", lambda: now)
    path = scheduling.save_timer_schedule(config.database_path.parent, replace(
        scheduling.build_timer_schedule(times=("08:00",), last_start=saved.replace(hour=7)),
        eligible_since=saved.replace(hour=0, minute=0)))
    os.utime(path, (saved.timestamp(), saved.timestamp()))
    login(client, "viewer")
    assert "No scheduled scan" not in client.get("/").text
    now = saved + timedelta(minutes=31)
    assert "No scheduled scan since" in client.get("/").text


def test_home_direct_timer_shows_service_outcome_and_next_tick(ops, monkeypatch):
    config, _, app, client = ops
    monkeypatch.setattr(scheduling.platform, "system", lambda: "Linux")
    app.extensions["dashboard_schedule_runner"] = FakeSystemd(config.config_path, result="timeout")
    login(client, "scheduler")
    head = client.get("/").text.split('id="home-kpis"')[0]
    assert "Last timer start" in head and "2026-11-25 07:00" in head
    assert "Last timer run" in head and "Timed out · 2026-11-25 07:04" in head
    assert "Next scheduled run" in head and "2026-11-26 07:00" in head
    assert 'href="/operations/schedule">Check schedule</a>' in head
    assert "No scheduled scan" not in head and EXECUTABLE not in head


@pytest.mark.parametrize("path", ["/", "/operations/schedule"])
def test_direct_timer_exit_four_keeps_the_scan_result(ops, monkeypatch, path):
    config, _, app, client = ops
    monkeypatch.setattr(scheduling.platform, "system", lambda: "Linux")
    app.extensions["dashboard_schedule_runner"] = FakeSystemd(
        config.config_path, result="exit-code", exit_status=4,
    )
    login(client, "scheduler")
    store = StateStore(config.database_path)
    result = QueryResult(Asset("a", "Acme", "Widget", "1"), (), (), Applicability.NEEDS_REVIEW)
    store.record_scan([result])
    page = client.get(path).text
    if path == "/operations/schedule":
        assert "Last result: Finished with warnings" in page
        return
    head = page.split('id="home-kpis"')[0]
    assert "Finished with warnings" in head and "Latest attempt</a> Finished" in head
    assert 'role="alert"' not in head and "Check schedule" not in head
    store.record_scan([result], inventory_incomplete=True)
    head = client.get("/").text.split('id="home-kpis"')[0]
    assert 'role="alert"' in head and "Latest attempt</a> Failed" in head
    assert "Finished with warnings" in head and "Check schedule" not in head


def test_repeated_resume_does_not_claim_an_inactive_timer_is_running(ops, monkeypatch):
    config, users, app, client = ops
    monkeypatch.setattr(scheduling.platform, "system", lambda: "Linux")
    timer = FakeSystemd(config.config_path, timer_state="inactive")
    timer.loaded_dropins = (True, True)
    app.extensions["dashboard_schedule_runner"] = timer
    scheduling.set_paused(config, True, timer=True, run=timer)
    login(client)
    for _ in range(2):
        assert submit(client, "/operations/schedule/resume").status_code == 303
    assert users.audit_entries()[-1].action == "schedule_resume_skipped"
    assert "Schedule was not paused" in client.get("/audit").text


@pytest.mark.parametrize("timer", [False, True])
def test_pause_schedule_permission_audit_and_home(ops, monkeypatch, timer):
    config, users, app, client = ops
    monkeypatch.setattr(scheduling.platform, "system", lambda: "Linux")
    monkeypatch.setattr(dashboard_ops, "UPDATE_POLICY_PATH", config.config_path.with_name("absent"))
    now = datetime(2026, 11, 26, 13, tzinfo=timezone.utc)
    monkeypatch.setattr(scheduling, "local_now", lambda: now)
    if timer:
        runner = FakeSystemd(config.config_path, command=("run", "--if-due"), calendar=TICK)
        scheduling.save_timer_schedule(config.database_path.parent,
                                       scheduling.build_timer_schedule(4, last_start=now.replace(hour=1)))
    else:
        runner, _ = fake_scheduler({})
        scheduling.install(scheduling.make_plan(config.config_path, 4), run=runner)
    app.extensions["dashboard_schedule_runner"] = runner
    url = "/operations/schedule"
    login(client, "viewer")
    assert submit(client, url + "/pause").status_code == 403
    login(client, "scheduler")
    assert client.post(url + "/pause").status_code == 400
    page = client.get(url).text
    assert ">Pause</button>" in page and 'action="/operations/schedule/pause"' in page
    assert submit(client, url + "/pause").status_code == 303
    home = client.get("/").text.split('id="home-kpis"')[0]
    assert "Schedule is paused" in home and 'href="/operations/schedule"' in home
    assert ("2026-11-26 13:00 UTC" in home) is timer
    assert "No scheduled scan" not in home and "Next scheduled run" not in home
    assert "Paused" in client.get("/operations/").text
    page = client.get(url).text
    assert ">Resume</button>" in page and ">Pause</button>" not in page
    assert 'action="/operations/schedule/resume"' in page
    assert "Next scheduled run" not in page
    login(client, "viewer")
    home = client.get("/").text
    assert "Schedule is paused" in home and "/operations/schedule" not in home
    assert submit(client, url + "/resume").status_code == 403
    login(client, "scheduler")
    assert submit(client, url + "/resume").status_code == 303
    assert "Schedule is paused" not in client.get("/").text
    assert ">Pause</button>" in client.get(url).text
    assert {"schedule_pause_requested", "schedule_paused", "schedule_resume_requested",
            "schedule_resumed"} <= {event.action for event in users.audit_entries()}
    login(client)
    audit = client.get("/audit").text
    assert "Schedule paused" in audit and "Schedule resumed" in audit
    if timer:
        # A command-line pause can happen while the dashboard has a cached timer probe.
        scheduling.set_paused(config, True, timer=True, run=runner)
        home = client.get("/").text
        assert "Schedule is paused" in home and "No scheduled scan" not in home


@pytest.mark.parametrize("timer_state,notice", [
    ("inactive", "Cron is active. The systemd timer is off."),
    ("active", "Cron and the systemd timer are both active."),
    ("overdue", "Cron and the systemd timer are both active."),
    ("paused", "Cron is active. The timer schedule is paused."),
])
def test_matching_cron_and_timer_on_all_status_views(ops, monkeypatch, capsys, timer_state, notice):
    config, _, app, client = ops
    monkeypatch.setattr(scheduling.platform, "system", lambda: "Linux")
    monkeypatch.setattr(scheduling, "local_now", lambda: datetime(2026, 11, 26, 13, tzinfo=timezone.utc))
    timer = FakeSystemd(config.config_path, timer_state="inactive" if timer_state == "inactive" else "active",
                        next_run="" if timer_state == "inactive" else "Thu 2026-11-26 19:00:00 UTC")
    if timer_state == "paused":
        timer.loaded_dropins = (True, True)
        scheduling.set_paused(config, True, timer=True, run=timer)
    if timer_state == "overdue":
        timer.loaded_dropins = (True, True)
        start = scheduling.local_now().replace(hour=1)
        path = scheduling.save_timer_schedule(config.database_path.parent,
                                              scheduling.build_timer_schedule(4, last_start=start))
        os.utime(path, (start.timestamp(), start.timestamp()))
    cron, calls = fake_scheduler({})
    scheduling.install(scheduling.make_plan(config.config_path, times="05:30"), run=cron)
    calls.clear()

    def runner(args, **kw):
        return (cron if args[0] == "crontab" else timer)(args, **kw)

    app.extensions["dashboard_schedule_runner"] = runner
    login(client, "scheduler")
    operations = client.get("/operations/").text
    home = client.get("/").text
    page = client.get("/operations/schedule").text
    monkeypatch.setattr(cli.subprocess, "run", runner)
    assert cli.main(["--config", str(config.config_path), "schedule", "status"]) == 0
    output = capsys.readouterr().out
    views = {"Operations": operations, "Home": home, "Schedule": page, "CLI": output}
    assert [name for name, text in views.items() if notice not in text] == []
    assert "Scheduled automatically" in operations and "No automatic run" not in operations
    assert "A schedule is installed" in home and "Nothing is scheduled" not in home
    assert "Schedule is paused" not in home and "05:30" in output
    assert "Starts at boot: Yes" in page and "Monitoring timer" in page
    if timer_state == "overdue":
        assert "No run started by the timer since" in home and "No scheduled scan" not in home
    if timer_state == "paused":
        assert ">Resume</button>" in page and "Schedule is paused" not in page
    if timer_state == "inactive":
        assert "Not scheduled" not in page and "will continue to run" not in page
        assert "Next scheduled run" not in home
    assert str(config.config_path) not in home + operations
    assert not timer.actions and all(args == ["crontab", "-l"] for args, _ in calls)


@pytest.mark.parametrize("other", ["paused", "different"])
def test_timer_does_not_count_paused_or_unrelated_cron(ops, monkeypatch, other):
    config, _, app, client = ops
    monkeypatch.setattr(scheduling.platform, "system", lambda: "Linux")
    timer = FakeSystemd(config.config_path)
    cron, _ = fake_scheduler({})
    path = config.config_path if other == "paused" else config.config_path.with_name("another.toml")
    scheduling.install(scheduling.make_plan(path, times="05:30"), run=cron)
    if other == "paused":
        scheduling.set_paused(config, True, run=cron)
    app.extensions["dashboard_schedule_runner"] = lambda args, **kw: (
        cron if args[0] == "crontab" else timer)(args, **kw)
    login(client, "scheduler")
    for path in ("/operations/", "/", "/operations/schedule"):
        assert "both active" not in client.get(path).text


@pytest.mark.parametrize("mode", ["invalid", "paused-off", "custom-pause", "unknown"])
def test_cron_remains_visible_when_timer_cannot_run(ops, monkeypatch, capsys, mode):
    config, _, app, client = ops
    monkeypatch.setattr(scheduling.platform, "system", lambda: "Linux")
    now = datetime(2026, 11, 26, 13, tzinfo=timezone.utc)
    monkeypatch.setattr(scheduling, "local_now", lambda: now)
    timer = FakeSystemd(config.config_path, timer_state={
        "invalid": "active", "paused-off": "inactive", "custom-pause": "active", "unknown": "activating",
    }[mode])
    timer.loaded_dropins = (mode != "custom-pause", True)
    if mode == "invalid":
        path = scheduling.save_timer_schedule(config.database_path.parent, scheduling.build_timer_schedule(4))
        path.write_bytes(b"{")
    elif mode in {"paused-off", "custom-pause"}:
        scheduling.set_paused(config, True, timer=True, run=timer)
    cron, calls = fake_scheduler({})
    scheduling.install(scheduling.make_plan(config.config_path, times="05:30"), run=cron)
    calls.clear()

    def runner(args, **kw):
        return (cron if args[0] == "crontab" else timer)(args, **kw)

    app.extensions["dashboard_schedule_runner"] = runner
    login(client, "viewer")
    home, operations = client.get("/").text, client.get("/operations/").text
    assert client.get("/operations/schedule").status_code == 403
    assert len(calls) == 1 and calls[0][0] == ["crontab", "-l"]
    assert all(value not in home + operations for value in ("05:30", str(config.config_path), "Open Schedule"))
    editor = app.test_client()
    login(editor, "scheduler")
    page = editor.get("/operations/schedule").text
    assert len(calls) == 2 and not timer.actions
    monkeypatch.setattr(cli.subprocess, "run", runner)
    code = cli.main(["--config", str(config.config_path), "schedule", "status"])
    output = capsys.readouterr().out
    assert code == (2 if mode == "invalid" else 0)
    for text in (home, operations, page, output):
        assert "Cron is active." in text and "both active" not in text
    assert "05:30" in output and len(calls) == 3
    if mode == "paused-off":
        assert "still checks" not in page and "schedule is paused" in page
        assert "resumes automatic runs" not in page and "does not start the timer" in page
    if mode == "custom-pause":
        assert "schedule is paused" in page and ">Resume</button>" not in page
    if mode == "unknown":
        assert "timer status is unknown" in home


def test_unreadable_cron_does_not_confirm_all_runs_are_paused(ops, monkeypatch, capsys):
    config, _, app, client = ops
    monkeypatch.setattr(scheduling.platform, "system", lambda: "Linux")
    now = datetime(2026, 11, 26, 13, tzinfo=timezone.utc)
    monkeypatch.setattr(scheduling, "local_now", lambda: now)
    timer = FakeSystemd(config.config_path, command=("run", "--if-due"), calendar=TICK)
    scheduling.set_paused(config, True, timer=True, run=timer)

    def runner(args, **kw):
        if args == ["crontab", "-l"]:
            return _Result(1, stderr="private cron error")
        return timer(args, **kw)

    app.extensions["dashboard_schedule_runner"] = runner
    login(client, "scheduler")
    home, operations, page = (client.get(path).text for path in ("/", "/operations/", "/operations/schedule"))
    monkeypatch.setattr(cli.subprocess, "run", runner)
    assert cli.main(["--config", str(config.config_path), "schedule", "status"]) == 0
    for text in (home, operations, page, capsys.readouterr().out):
        assert "Cron could not be checked" in text and "private cron error" not in text
    assert "Schedule is paused" not in home and "Unknown" in operations and ">Resume</button>" in page


@pytest.mark.parametrize("controlled", [False, True])
def test_dashboard_uses_cron_when_timer_is_off_and_disabled(ops, monkeypatch, controlled):
    config, _, app, client = ops
    monkeypatch.setattr(scheduling.platform, "system", lambda: "Linux")
    timer = FakeSystemd(config.config_path, timer_state="inactive", unit_file_state="disabled")
    timer.loaded_dropins = (controlled, controlled)
    cron, _ = fake_scheduler({})
    scheduling.install(scheduling.make_plan(config.config_path, times="05:30"), run=cron)
    if controlled:
        scheduling.set_paused(config, True, timer=True, run=timer)

    def runner(args, **kw):
        return (cron if args[0] == "crontab" else timer)(args, **kw)

    app.extensions["dashboard_schedule_runner"] = runner
    login(client, "scheduler")
    assert "Scheduled automatically" in client.get("/operations/").text
    assert "A schedule is installed for this configuration" in client.get("/").text
    page = client.get("/operations/schedule").text
    assert "daily at 05:30" in page and ">Pause</button>" in page and "Monitoring timer" not in page
    assert submit(client, "/operations/schedule/pause").status_code == 303
    assert scheduling.status(run=cron).startswith("Paused")
    assert "Schedule is paused" in client.get("/").text
    assert not timer.actions


@pytest.mark.parametrize("system", ["Linux", "Windows"])
@pytest.mark.parametrize("other_config", [True, False])
def test_schedule_names_other_target_before_replacement(ops, monkeypatch, system, other_config):
    config, _, app, client = ops
    monkeypatch.setattr(scheduling.platform, "system", lambda: system)
    state = {}
    runner, calls = fake_scheduler(state)
    app.extensions["dashboard_schedule_runner"] = runner
    path = config.config_path
    other = path.with_name("other site.toml") if other_config else path.parent / "other bin" / "monitor.exe"
    plan = scheduling.make_plan(other if other_config else path, 4,
                                executable=None if other_config else other)

    def seed(plan):
        if system == "Windows":
            state["windows"] = scheduling._windows_xml(plan, now=datetime(2026, 11, 26))
        else:
            scheduling.install(plan, run=runner)
        calls.clear()

    seed(plan)
    reason = "different configuration" if other_config else "different program path"
    url = "/operations/schedule"
    login(client, "viewer")
    assert client.get(url).status_code == 403
    for route in ("/", "/operations/"):
        page = client.get(route).text
        assert str(other) not in page and "Scheduled automatically" not in page
        assert "A schedule is installed for this configuration" not in page
    login(client, "scheduler")
    page = client.get(url).text
    assert reason in page and ">Installed<" not in page and ">Pause</button>" not in page
    confirm = re.search(r'name="replace" value="([^"]+)"[^>]*required.*?</label>', page, re.S)
    assert confirm and str(other) in html.unescape(confirm[0])
    form = dict(mode="interval", every="6", command="watch")
    assert submit(client, url + "/install", **form).status_code == 409
    assert not any(args == ["crontab", "-"] or "/Create" in args for args, _ in calls)
    seed(replace(plan, config_path=path.with_name("changed.toml")))
    assert submit(client, url + "/install", replace=confirm[1], **form).status_code == 409
    assert not any(args == ["crontab", "-"] or "/Create" in args for args, _ in calls)
    seed(plan)
    assert submit(client, url + "/install", replace=confirm[1], **form).status_code == 303
    assert any(args == ["crontab", "-"] or "/Create" in args for args, _ in calls)


def test_schedule_page_can_replace_a_partly_paused_block(ops, monkeypatch):
    config, _, app, client = ops
    monkeypatch.setattr(scheduling.platform, "system", lambda: "Linux")
    state = {}
    runner, _ = fake_scheduler(state)
    app.extensions["dashboard_schedule_runner"] = runner
    scheduling.install(scheduling.make_plan(config.config_path, times="07:00,19:15"), run=runner)
    first, line, rest = state["text"].split("\n", 2)
    state["text"] = "\n".join((first, scheduling.CRON_PAUSED + line, rest))
    login(client, "scheduler")
    page = client.get("/operations/schedule").text
    assert "changed by hand" in page and ">Installed<" not in page and ">Pause</button>" not in page
    form = dict(mode="interval", every="6", command="watch")
    confirm = re.search(r'name="replace" value="([^"]+)"', page)
    if confirm:
        form["replace"] = confirm[1]
    assert submit(client, "/operations/schedule/install", **form).status_code == 303
    assert "PAUSED" not in state["text"] and "watch run" in state["text"]


@pytest.mark.parametrize("system", ["Linux", "Windows"])
def test_schedule_distinguishes_interpreters_in_one_directory(ops, monkeypatch, system):
    config, _, app, client = ops
    monkeypatch.setattr(scheduling.platform, "system", lambda: system)
    monkeypatch.setattr(sys, "argv", ["__main__.py"])
    folder = config.config_path.parent / "Program Files"
    old = folder / ("python-old.exe" if system == "Windows" else "python3.13")
    monkeypatch.setattr(sys, "executable", str(old))
    plan = scheduling.make_plan(config.config_path, 4)
    state = {}
    runner, calls = fake_scheduler(state)
    if system == "Windows":
        state["windows"] = scheduling._windows_xml(plan, now=datetime(2026, 11, 26))
    else:
        scheduling.install(plan, run=runner)
    calls.clear()
    app.extensions["dashboard_schedule_runner"] = runner
    monkeypatch.setattr(sys, "executable", str(folder / ("python.exe" if system == "Windows" else "python3.14")))
    login(client, "scheduler")
    url = "/operations/schedule"
    page = client.get(url).text
    assert "different program path" in page and str(old) in html.unescape(page)
    assert submit(client, url + "/install", mode="interval", every="6", command="watch").status_code == 409
    assert not any(args == ["crontab", "-"] or "/Create" in args for args, _ in calls)


def test_schedule_recognizes_a_link_to_the_current_launcher(tmp_path, monkeypatch):
    monkeypatch.setattr(scheduling.platform, "system", lambda: "Linux")
    config = tmp_path / "settings.toml"
    launcher = tmp_path / "bin" / "cvebeacon"
    launcher.parent.mkdir()
    launcher.touch()
    link = tmp_path / "cvebeacon"
    try:
        link.symlink_to(launcher)
    except PermissionError:
        if os.name == "nt":
            pytest.skip("Creating symlinks requires Windows developer mode or permission")
        raise
    monkeypatch.setattr(sys, "argv", [str(launcher)])
    command = shlex.join([str(link), "--config", str(config), "run"])
    assert scheduling.native_schedule("Commands:\n  " + command, config, windows=False) == ("scan", None)

    # Sharing a system interpreter does not make two virtual environments the same.
    python = tmp_path / "python"
    python.touch()
    current = launcher.with_name("python")
    current.symlink_to(python)
    other = tmp_path / "other" / "python"
    other.parent.mkdir()
    other.symlink_to(python)
    monkeypatch.setattr(sys, "executable", str(current))
    command = shlex.join([str(other), "-m", "cvebeacon", "--config", str(config), "run"])
    assert scheduling.native_schedule("Commands:\n  " + command, config, windows=False)[0] == "unknown"


def test_schedule_accepts_both_ways_to_start_one_environment(tmp_path, monkeypatch):
    config, folder = tmp_path / "cvebeacon.toml", tmp_path / "venv" / "bin"
    monkeypatch.setattr(sys, "executable", str(folder / "python"))
    started = {"launcher": folder / "cvebeacon", "module": tmp_path / "cvebeacon" / "__main__.py"}
    commands = {"launcher": f"{folder / 'cvebeacon'}", "module": f"{folder / 'python'} -m cvebeacon"}
    old = f"{tmp_path / 'old' / 'bin' / 'cvebeacon'}"
    for argv in started.values():
        monkeypatch.setattr(sys, "argv", [str(argv)])
        for command in (*commands.values(), old):
            summary = f"Commands:\n  {command} --config {config} run --yes"
            state, other = scheduling.native_schedule(summary, config, windows=os.name == "nt")
            assert (state, bool(other)) == (("unknown", True) if command == old else ("scan", False))


@pytest.mark.parametrize("system", ["Linux", "Windows"])
@pytest.mark.parametrize("other_config", [True, False])
def test_cli_schedule_names_other_target_before_replacement(tmp_path, monkeypatch, capsys, system, other_config):
    config = make_config(tmp_path)
    monkeypatch.setattr(scheduling.platform, "system", lambda: system)
    monkeypatch.setattr(cli, "_schedule_timer", lambda args: None)
    other = tmp_path / ("other site.toml" if other_config else "other program.exe")
    plan = scheduling.make_plan(other if other_config else config.config_path, 4,
                                executable=None if other_config else other)
    state = {}
    runner, _ = fake_scheduler(state)
    if system == "Windows":
        state["windows"] = scheduling._windows_xml(plan, now=datetime(2026, 11, 26))
    else:
        scheduling.install(plan, run=runner)
    monkeypatch.setattr(cli, "status", lambda **kw: scheduling.status(run=runner))
    installed, prompts = [], []
    monkeypatch.setattr(cli, "install", lambda plan, **kw: installed.append(plan))
    monkeypatch.setattr("builtins.input", lambda question: prompts.append(question) or "no")
    args = ["--config", str(config.config_path), "schedule"]
    assert cli.main([*args, "status"]) == 0
    reason = "different configuration" if other_config else "different program path"
    assert reason in capsys.readouterr().out
    assert cli.main([*args, "install", "--every", "6", "--dry-run"]) == 0
    assert reason in capsys.readouterr().out and not installed and not prompts
    assert cli.main([*args, "install", "--every", "6"]) == 1
    assert not installed and str(other) in prompts[-1] and "Replace" in prompts[-1]
    capsys.readouterr()
    assert cli.main([*args, "install", "--every", "6", "--yes"]) == 0
    assert str(other) in capsys.readouterr().out and len(installed) == 1


@pytest.mark.parametrize("command", [("status",), ("install", "--every", "6", "--yes")])
@pytest.mark.parametrize("system", ["Linux", "Windows"])
def test_missing_scheduler_is_a_handled_error(tmp_path, monkeypatch, capsys, command, system):
    config = make_config(tmp_path)
    monkeypatch.setattr(scheduling.platform, "system", lambda: system)
    monkeypatch.setattr(cli, "_schedule_timer", lambda args: None)
    monkeypatch.setattr(cli, "install", lambda *a, **kw: pytest.fail("unexpected installation"))

    def missing(args, **kw):
        assert args[:2] in (["crontab", "-l"], ["schtasks", "/Query"])
        raise FileNotFoundError("missing scheduler")

    monkeypatch.setattr(cli, "status", lambda **kw: scheduling.status(run=missing))
    assert cli.main(["--config", str(config.config_path), "schedule", *command]) == 2
    assert "could not be checked" in capsys.readouterr().err


def test_cli_can_preview_but_not_replace_an_unreadable_schedule(tmp_path, monkeypatch, capsys):
    config = make_config(tmp_path)
    monkeypatch.setattr(scheduling.platform, "system", lambda: "Linux")
    monkeypatch.setattr(cli, "_schedule_timer", lambda args: None)
    monkeypatch.setattr(cli, "install", lambda *a, **kw: pytest.fail("unexpected installation"))

    def unreadable(**kw):
        raise scheduling.SchedulingError("cannot read user crontab")

    monkeypatch.setattr(cli, "status", unreadable)
    args = ["--config", str(config.config_path), "schedule", "install", "--every", "6"]
    assert cli.main([*args, "--dry-run"]) == 0
    assert "could not be checked" in capsys.readouterr().out
    assert cli.main([*args, "--yes"]) == 2


def test_cli_rechecks_cron_after_confirmation(tmp_path, monkeypatch, capsys):
    config = make_config(tmp_path)
    monkeypatch.setattr(scheduling.platform, "system", lambda: "Linux")
    monkeypatch.setattr(cli, "_schedule_timer", lambda args: None)
    state = {}
    runner, calls = fake_scheduler(state)
    monkeypatch.setattr(cli, "status", lambda **kw: scheduling.status(run=runner))
    monkeypatch.setattr(cli, "install", lambda plan: scheduling.install(plan, run=runner))

    def confirm(prompt):
        scheduling.install(scheduling.make_plan(tmp_path / "other.toml", 4), run=runner)
        calls.clear()
        return "yes"

    monkeypatch.setattr("builtins.input", confirm)
    assert cli.main(["--config", str(config.config_path), "schedule", "install", "--every", "6"]) == 2
    assert "schedule changed" in capsys.readouterr().err
    assert all(args != ["crontab", "-"] for args, _ in calls)


def test_schedule_explains_edited_cron_only_for_matching_config(ops, monkeypatch):
    config, _, app, client = ops
    monkeypatch.setattr(scheduling.platform, "system", lambda: "Linux")
    state = {}
    runner, calls = fake_scheduler(state)
    app.extensions["dashboard_schedule_runner"] = runner
    login(client, "scheduler")
    for path in (config.config_path, config.config_path.with_name("other.toml")):
        command = f"monitor --config {shlex.quote(str(path))} run"
        state["text"] = f"{scheduling.CRON_BEGIN}\n@daily {command}\n{scheduling.CRON_END}\n"
        page = client.get("/operations/schedule").text
        assert ">Pause</button>" not in page
        if path == config.config_path:
            with pytest.raises(scheduling.SchedulingError, match="changed by hand") as error:
                scheduling.set_paused(config, True, run=runner)
            assert str(error.value) in page
            assert ">Installed<" not in page
        else:
            assert "changed by hand" not in page
    assert all(args != ["crontab", "-"] for args, _ in calls)


@pytest.mark.parametrize("policy,active", [(True, False), (False, False), (True, True)])
def test_schedule_warns_before_installing_cron_under_update_policy(ops, monkeypatch, policy, active):
    config, _, app, client = ops
    monkeypatch.setattr(scheduling.platform, "system", lambda: "Linux")
    monkeypatch.setattr(dashboard_ops, "_update_timer_units",
                        lambda: (policy, dashboard_ops.REFERENCE_UPDATE_UNITS if policy else None))
    timer = FakeSystemd(config.config_path)
    if not active:
        timer.fields.update(ActiveState="inactive", UnitFileState="disabled")
    cron, _ = fake_scheduler({})
    app.extensions["dashboard_schedule_runner"] = lambda args, **kw: (
        cron if args[0] == "crontab" else timer)(args, **kw)
    login(client, "scheduler")
    page = client.get("/operations/schedule").text
    warning = "The updater cannot install updates while this cron schedule exists, even when paused."
    assert (warning in page) == (policy and not active)
    if policy and not active:
        assert page.index(warning) < page.index(">Install schedule</button>")


def test_pause_is_not_offered_while_the_timer_is_off(ops, monkeypatch):
    config, _, app, client = ops
    monkeypatch.setattr(scheduling.platform, "system", lambda: "Linux")
    monkeypatch.setattr(dashboard_ops, "UPDATE_POLICY_PATH", config.config_path.with_name("absent"))
    app.extensions["dashboard_schedule_runner"] = FakeSystemd(
        config.config_path, command=("run", "--if-due"), calendar=TICK, timer_state="inactive")
    login(client, "scheduler")
    assert ">Pause</button>" not in client.get("/operations/schedule").text
    scheduling.set_paused(config, True, timer=True)
    assert ">Resume</button>" in client.get("/operations/schedule").text


def test_pause_wrong_configuration_or_direct_timer_is_refused(ops, monkeypatch):
    config, _, app, client = ops
    monkeypatch.setattr(scheduling.platform, "system", lambda: "Linux")
    state = {}
    runner, _ = fake_scheduler(state)
    scheduling.install(scheduling.make_plan(config.config_path.with_name("other.toml"), 4), run=runner)
    app.extensions["dashboard_schedule_runner"] = runner
    login(client, "scheduler")
    original = state.copy()
    url = "/operations/schedule"
    assert ">Pause</button>" not in client.get(url).text
    response = submit(client, url + "/pause")
    assert response.status_code == 400 and state == original
    assert "no matching schedule for this configuration" in response.text
    direct = FakeSystemd(config.config_path)
    app.extensions["dashboard_schedule_runner"] = direct
    page = client.get(url).text
    assert "sudo systemctl stop cvebeacon.timer" in page and "sudo systemctl start cvebeacon.timer" in page
    assert ">Pause</button>" not in page
    assert submit(client, url + "/pause").status_code == 400
    assert not direct.actions and not (config.database_path.parent / "schedule.json").exists()


def test_active_jobs_do_not_displace_finished_history(tmp_path):
    store = JobStore(tmp_path / "dashboard-jobs")
    first = store.create("notify-test", "admin", ["notify-test", "mail"])
    store.finish(first.id, "failed", exit_code=3)
    store.clear_audit(first.id)
    with closing(store._connect()) as db, db:
        db.executemany(
            """INSERT INTO dashboard_job(operation,status,started_by,created_at,log_path,argv)
               VALUES('scan','succeeded','admin','2026-02-01T10:00:00Z',?,'[]')""",
            [(f"job-{i}.log",) for i in range(2, 201)],
        )
    active = store.create("scan", "admin", ["scan"])
    assert [job.id for job in store.recent()] == list(range(active.id, first.id - 1, -1))
    assert store.recent(1) == (active,)
