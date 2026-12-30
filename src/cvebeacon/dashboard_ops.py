"""Dashboard operations: background jobs, channel tests and schedules."""

from __future__ import annotations

import hashlib
import json
import os
import secrets
import shlex
import stat
import subprocess
import threading
import time
from dataclasses import replace
from datetime import datetime
from pathlib import Path
from flask import (
    Blueprint, abort, current_app, g, redirect, render_template, request,
    session, url_for,
)

from . import scheduling
from .clients import latest_recorded_scan
from .config import AppConfig
from .dashboard_jobs import (
    FULL_HISTORY_OPERATIONS,
    MAX_HISTORY,
    OPERATION_LABELS,
    RETRY_OPERATIONS,
    RUN_OPERATIONS,
    JobHistoryUnavailable,
    JobManager,
    JobQueueFull,
    full_history_confirmation_required,
    full_history_state,
)
from .errors import CVEBeaconError, ConfigurationError, SchedulingError
from .identity import validate_client_name
from .locking import OperationLock, RunInProgress
from .launching import command_prefix

UPDATE_POLICY_PATH = Path("/etc/cvebeacon/update.toml")
REFERENCE_UPDATE_UNITS = (
    "cvebeacon.timer", "cvebeacon.service",
)
TIMER_STATUS_LABELS = {
    "state": "Unknown",
    "boot": "Unknown",
    "next_run": "Unknown",
    "last_run": "Unknown",
    "last_result": "Unknown",
    "scan_state": "unknown",
}


def _policy_file_is_administrator_owned(details) -> bool:
    return details.st_uid == 0 and stat.S_ISREG(details.st_mode)


def requires(permission):
    """Declare route policy; the shared request guard enforces it centrally."""
    def decorate(function):
        function.dashboard_permissions = {"GET": permission, "POST": permission}
        return function
    return decorate


def _text(values, name: str, *, required=False, limit=256) -> str:
    if len(values.getlist(name)) > 1:
        abort(400)
    value = values.get(name, "").strip()
    if len(value) > limit or any(ord(char) < 32 for char in value) or (required and not value):
        abort(400)
    return value


def _password(values, name: str) -> str:
    items = values.getlist(name)
    if len(items) != 1 or len(items[0]) > 1024 or any(ord(ch) < 32 for ch in items[0]):
        abort(400)
    return items[0]


def _manager() -> JobManager:
    return current_app.extensions["dashboard_jobs"]


def _accounts() -> bool:
    return bool(getattr(g, "accounts", False)) and g.user is not None


def require_accounts() -> None:
    if not _accounts():
        abort(403)


def _runner():
    return current_app.extensions.get("dashboard_schedule_runner") or subprocess.run


def _actor() -> str:
    return g.user.username


def _record(action: str, detail: str | None = None) -> None:
    _manager().audit_action(action, _actor(), detail)


def _policy_is_administrator_owned(path: Path) -> bool:
    """Detect the root-owned policy without reading it; require trusted parents."""
    path = Path(path).absolute()
    try:
        details = path.lstat()
        if not _policy_file_is_administrator_owned(details):
            return False
        for candidate in path.parents:
            details = candidate.lstat()
            if (
                details.st_uid != 0
                or details.st_mode & 0o022
                or not stat.S_ISDIR(details.st_mode)
            ):
                return False
    except OSError:
        return False
    return True


def _update_timer_units() -> tuple[bool, tuple[str, str] | None]:
    """Use policy-file presence as the managed signal and fixed reference units."""
    if not _policy_is_administrator_owned(UPDATE_POLICY_PATH):
        return False, None
    return True, REFERENCE_UPDATE_UNITS


def _bounded_schedule_runner(runner):
    def bounded(*args, **kwargs):
        kwargs.setdefault("timeout", 2)
        return runner(*args, **kwargs)
    return bounded


def _schedule_snapshot(config: AppConfig) -> dict:
    snapshot = _scheduler_probe(config)
    timer = snapshot["timer_status"]
    if not timer:
        return snapshot
    unreadable = False
    if (snapshot["timer_control"] or {}).get("uses_saved_schedule"):
        try:
            saved = scheduling.load_timer_schedule(config.database_path.parent)
        except (CVEBeaconError, OSError):
            saved = None
            unreadable = True
            snapshot = dict(snapshot, summary="Unknown", scan_state="unknown")
        if saved and saved.paused_at:
            snapshot = dict(snapshot, summary="Paused", scan_state="paused", paused_at=saved.paused_at)
    cron = snapshot.get("cron_state")
    notice = scheduling.cron_notice(cron, timer["state"], snapshot.get("paused_at"), unreadable=unreadable)
    if notice:
        snapshot = dict(snapshot, timer_status=dict(timer, cron_notice=notice))
        if cron == "unknown":
            return dict(snapshot, summary="Unknown", scan_state="unknown")
        state = "scan" if "scan" in (snapshot["scan_state"], cron) else "watch"
        return dict(snapshot, summary="Scheduled automatically", scan_state=state)
    return snapshot


def _scheduler_probe(config: AppConfig) -> dict:
    """Cache mapped scheduler labels only; never retain scheduler output."""
    app = current_app
    guard = app.extensions.setdefault("operations_schedule_guard", threading.Lock())
    runner = _runner()
    platform = scheduling.platform.system().casefold()
    with guard:
        cache = app.extensions.get("operations_schedule_summary")
        if cache and cache[0] is runner and cache[1] == platform and time.monotonic() < cache[2]:
            return cache[3]
        bounded_run = _bounded_schedule_runner(runner)
        managed = update_policy = False
        timer_units = None
        timer_status = None
        timer_control = None
        cron_state = None
        if platform == "linux":
            managed, timer_units = _update_timer_units()
            update_policy = managed
            timer_control = scheduling.systemd_timer_control_status(
                *REFERENCE_UPDATE_UNITS, config.config_path, run=bounded_run
            )
            timer_control.pop("enable_command", None)
            timer_control.pop("command", None)
            if timer_control["matches"]:
                managed, timer_units = True, REFERENCE_UPDATE_UNITS
        if managed:
            timer_status = dict(TIMER_STATUS_LABELS)
            if timer_units is not None:
                timer_status = scheduling.systemd_timer_status(
                    *timer_units, config.config_path, run=bounded_run
                )
            if timer_control["matches"] and scheduling.timer_leaves_schedule_to_cron(timer_status):
                managed = False
                timer_status = timer_control = None
            elif timer_control["matches"]:
                cron_state, _ = scheduling.timer_cron(config.config_path, bounded_run)
        if managed:
            if timer_status["state"] == "On":
                scan_state = timer_status["scan_state"]
            elif timer_status["state"] == "Off":
                scan_state = "unknown" if cron_state == "unknown" else "none"
            else:
                scan_state = "unknown"
            summary = (
                "Scheduled automatically" if scan_state in {"scan", "watch"}
                else "Not scheduled" if scan_state == "none"
                else "Unknown"
            )
        else:
            try:
                status = scheduling.status(run=bounded_run)
                scan_state = scheduling.installed_scan_state(
                    status, config.config_path, windows=platform == "windows"
                )
                if status == "not installed":
                    summary, scan_state = "Not scheduled", "none"
                elif scan_state in {"scan", "watch"}:
                    summary = "Scheduled automatically"
                else:
                    summary = "Unknown"
            except (CVEBeaconError, OSError, subprocess.SubprocessError):
                summary, scan_state = "Unknown", "unknown"
        result = {
            "summary": "Paused" if scan_state == "paused" else summary,
            "scan_state": scan_state,
            "timer_managed": managed,
            "cron_state": cron_state,
            "update_policy": update_policy,
            "timer_status": timer_status,
            "timer_control": timer_control,
        }
        app.extensions["operations_schedule_summary"] = (runner, platform, time.monotonic() + 30, result)
        return result


def _schedule_overview(config: AppConfig) -> tuple[str, str]:
    result = _schedule_snapshot(config)
    return result["summary"], result["scan_state"]


def schedule_scan_state(config: AppConfig) -> str:
    return _schedule_overview(config)[1]


def _operations_context(config: AppConfig, *, error: str | None = None) -> dict:
    manager = _manager()
    try:
        external_runs = [record for record in OperationLock(config, "run").snapshots()
                         if not record["dashboard"] or record["state"] != "active"]
    except CVEBeaconError:
        external_runs = [{"state": "unavailable", "dashboard": False, "elapsed": None}]
    schedule = _schedule_snapshot(config)
    channels = tuple(
        channel.name for channel in config.watch.channels if channel.enabled
    )
    try:
        active = manager.store.active()
        queue_details = manager.queue_details()
        last_failures = manager.store.last_failures()
    except JobHistoryUnavailable:
        active, queue_details, last_failures = None, {}, ()
    return {
        "error": error,
        "active": active,
        "last_failures": last_failures,
        "external_runs": external_runs,
        "cron_notice": (schedule["timer_status"] or {}).get("cron_notice"),
        "schedule_state": schedule["scan_state"],
        "queue_details": queue_details,
        "full_history": full_history_state(config),
        "channels": channels,
        "jira_channels": {item.name for item in config.watch.channels if item.type == "jira"},
        "watch_enabled": config.watch.enabled,
        "has_inventory": config.effective_inventory is not None,
        "operation_labels": {
            operation: _operation_label(operation) for operation in RUN_OPERATIONS
        },
        "retry_labels": {
            operation: _operation_label(operation) for operation in RETRY_OPERATIONS
        },
    }


def _scan_client(values) -> str | None:
    names = values.getlist("client")
    try:
        return validate_client_name(names[0]) if len(names) == 1 and names[0].strip() else None
    except ValueError:
        return None


def _scan_since(config: AppConfig, job, imported_assets):
    """A combined job can fail after its scan has stored findings."""
    if job.operation not in {"scan", "run"} or job.status not in {"succeeded", "failed"}:
        return None
    client = _scan_client(request.args) if job.operation == "scan" else None
    scan = latest_recorded_scan(config.database_path, client, job_run=job.scan_run_id)
    try:
        if scan:
            later = scan["run_id"] != job.scan_run_id
            if later and not scan.get("superseded"):
                # No result is tied to this job. Only offer a separate, newer timestamp.
                if datetime.fromisoformat(scan["completed_at"]) <= datetime.fromisoformat(job.ended_at):
                    return None
            imported = (not later and job.operation == "scan" and scan["status"] == "completed"
                        and imported_assets(job.id, scan["run_id"]))
            return dict(scan, later=later, imported=bool(imported))
    except (AttributeError, TypeError, ValueError):
        return None


def _operation_label(operation: str) -> str:
    return OPERATION_LABELS.get(operation, operation)


def _render_operations(config: AppConfig, *, error: str | None = None, status: int = 200):
    return render_template(
        "operations.html", **_operations_context(config, error=error)
    ), status


def _submit_channel_test(config: AppConfig, channel: str):
    """Queue one channel test on the shared lock-free test lane.

    Returns ``(job, error_response)``: the queued job on success, otherwise
    the operations response that explains why nothing was started.
    """
    enabled = {
        item.name for item in config.watch.channels if item.enabled
    }
    if channel not in enabled:
        abort(400)
    try:
        argv = _manager().command_builder(
            config, "notify-test", channel=channel
        )
        job = _manager().submit(
            "notify-test", started_by=_actor(), argv=argv
        )
    except (RunInProgress, JobQueueFull) as exc:
        return None, _render_operations(config, error=str(exc), status=409)
    except ConfigurationError as exc:
        return None, _render_operations(config, error=str(exc), status=400)
    return job, None


def _enabled_channel(config: AppConfig, name: str):
    for channel in config.watch.channels:
        if channel.enabled and channel.name == name:
            return channel
    abort(404)


def _channel_test_job(name: str, job_id: int):
    if not 1 <= job_id <= 2**63 - 1:
        abort(404)
    job = _manager().store.get(job_id)
    if (
        job is None
        or job.operation != "notify-test"
        or not job.argv
        or job.argv[-1] != name
    ):
        abort(404)
    return job


def _fallback_install_command(
    config: AppConfig,
    *,
    every: int = 4,
    times: str | None = None,
    command: str | None = None,
    run_logged_out: bool = False,
    account: str | None = None,
) -> str:
    target = command or scheduling.default_command(
        inventory=config.effective_inventory is not None, watch=config.watch.enabled
    )
    parts = [
        *command_prefix(),
        "--config",
        str(config.config_path),
        "schedule",
        "install",
    ]
    if times:
        parts.extend(["--times", times])
    else:
        parts.extend(["--every", str(every)])
    parts.extend(["--command", target])
    if run_logged_out:
        parts.append("--run-logged-out")
        if account:
            parts.extend(["--account", account])
        parts.append("--password-stdin")
    parts.append("--yes")
    if os.name == "nt":
        return subprocess.list2cmdline(parts)
    return shlex.join(parts)


def _running_as_root() -> bool:
    return (
        os.name == "posix"
        and hasattr(os, "geteuid")
        and os.geteuid() == 0
    )


def _install_block_reason() -> str | None:
    system = scheduling.platform.system().casefold()
    if system not in {"windows", "linux"}:
        return (
            "This host is not Windows or Linux, so the dashboard cannot manage "
            "a native schedule here."
        )
    if _running_as_root():
        return (
            "The dashboard is running as root. A schedule installed here would "
            "run as root, which is usually not the account that should own "
            "monitoring work."
        )
    return None


def _replacement(config, status_text):
    _, target = scheduling.native_schedule(
        status_text, config.config_path, windows=scheduling.platform.system() == "Windows"
    )
    if target:
        return {"target": target, "token": hashlib.sha256(status_text.encode("utf-8", "surrogateescape")).hexdigest()}


def _schedule_context(
    config: AppConfig,
    *,
    error: str | None = None,
    fallback_command: str | None = None,
    schedule_confirmation: dict | None = None,
) -> dict:
    runner = _runner()
    snapshot = _schedule_snapshot(config)
    status_text = ""
    status_error = None
    if not snapshot["timer_managed"]:
        try:
            status_text = scheduling.status(run=_bounded_schedule_runner(runner))
        except (CVEBeaconError, OSError, subprocess.SubprocessError) as exc:
            status_error = str(exc)
    timer_control = snapshot.get("timer_control") or {}
    timer_control_enabled = timer_control.get("enabled") is True
    timer_enable_command = None
    timer_schedule_mode = "times"
    timer_schedule_every = 4
    timer_schedule_times = ",".join(scheduling.DEFAULT_TIMER_TIMES)
    timer_schedule_next_run = "Unknown"
    timer_schedule_last_start = "Unknown"
    if snapshot["timer_managed"] and timer_control_enabled:
        try:
            saved_schedule = scheduling.load_timer_schedule(config.database_path.parent)
            timer_schedule_mode = saved_schedule.mode
            timer_schedule_every = saved_schedule.every_hours or 4
            timer_schedule_times = ",".join(saved_schedule.times)
            now = scheduling.local_now()
            next_run = scheduling.schedule_next_run(saved_schedule, now)
            if snapshot["timer_status"]["state"] == "On":
                timer_schedule_next_run = next_run.strftime("%Y-%m-%d %H:%M")
            elif snapshot["timer_status"]["state"] == "Off":
                timer_schedule_next_run = "Not scheduled"
            timer_schedule_last_start = (
                saved_schedule.last_start.astimezone(now.tzinfo).strftime("%Y-%m-%d %H:%M")
                if saved_schedule.last_start else "Never"
            )
        except (CVEBeaconError, OSError, ValueError):
            error = error or "The saved timer schedule could not be read."
    elif snapshot["timer_managed"]:
        try:
            control_details = scheduling.systemd_timer_control_status(
                *REFERENCE_UPDATE_UNITS,
                config.config_path,
                run=_bounded_schedule_runner(runner),
                data_directory=(
                    None if _policy_is_administrator_owned(UPDATE_POLICY_PATH)
                    else config.database_path.parent
                ),
            )
            timer_enable_command = control_details.get("enable_command")
        except (CVEBeaconError, OSError, subprocess.SubprocessError):
            timer_enable_command = None
    paused = snapshot.get("scan_state") == "paused" or bool(snapshot.get("paused_at"))
    return {
        "error": error,
        "status_text": status_text,
        "replacement": _replacement(config, status_text),
        "cron_hint": scheduling.edited_cron_hint(status_text, config.config_path)
        if scheduling.platform.system().casefold() == "linux" else None,
        "update_policy": snapshot.get("update_policy"),
        "paused": paused,
        # Pausing a timer that is off would leave a cron schedule running.
        "can_pause": timer_control_enabled and (paused or snapshot["timer_status"]["state"] != "Off")
        if snapshot["timer_managed"] else (
            not status_error and snapshot["scan_state"] in {"scan", "watch", "paused"} and not _install_block_reason()
        ),
        "status_error": status_error,
        "platform_name": scheduling.platform.system(),
        "fallback_command": fallback_command or _fallback_install_command(config),
        "block_reason": None if snapshot["timer_managed"] else _install_block_reason(),
        "timer_managed": snapshot["timer_managed"],
        "timer_status": snapshot["timer_status"],
        "timer_control_enabled": timer_control_enabled,
        "timer_control_matches": timer_control.get("matches"),
        "timer_calendar_words": timer_control.get(
            "calendar_words", "The current timer schedule is unavailable"
        ),
        "timer_tick": timer_control.get("timer_tick", "Unknown"),
        "timer_enable_command": timer_enable_command,
        "timer_schedule_mode": timer_schedule_mode,
        "timer_schedule_every": timer_schedule_every,
        "timer_schedule_times": timer_schedule_times,
        "timer_schedule_next_run": timer_schedule_next_run,
        "timer_schedule_last_start": timer_schedule_last_start,
        "schedule_confirmation": schedule_confirmation,
        "default_command": scheduling.default_command(
            inventory=config.effective_inventory is not None, watch=config.watch.enabled
        ),
        "has_inventory": config.effective_inventory is not None,
        "watch_enabled": config.watch.enabled,
        "allow_combined": config.watch.enabled and (config.managed_inventory or config.effective_inventory is not None),
    }


def _render_schedule(
    config: AppConfig,
    *,
    error: str | None = None,
    status: int = 200,
    fallback_command: str | None = None,
    schedule_confirmation: dict | None = None,
):
    return render_template(
        "schedule.html",
        **_schedule_context(
            config, error=error, fallback_command=fallback_command,
            schedule_confirmation=schedule_confirmation,
        ),
    ), status


def _timer_schedule_confirmation(config: AppConfig):
    """Review a schedule, then save it only after a separate confirmation post."""
    token = _text(request.form, "confirm", limit=128)
    pending = session.get("pending_timer_schedule")
    if token:
        session.pop("pending_timer_schedule", None)
        if (
            not isinstance(pending, dict)
            or pending.get("token") != token
            or pending.get("user") != _actor()
        ):
            abort(400)
        try:
            schedule = scheduling.build_timer_schedule(
                pending.get("every_hours"),
                times=pending.get("times"),
            )
            detail = json.dumps(
                {
                    "mode": schedule.mode,
                    "every": schedule.every_hours,
                    "times": ",".join(schedule.times) or None,
                },
                ensure_ascii=False,
                separators=(",", ":"),
            )
            _record("timer_schedule_update_requested", detail)
            scheduling.change_timer_schedule(config.database_path.parent, schedule)
            current_app.extensions.pop("operations_schedule_summary", None)
            _record("timer_schedule_updated", detail)
        except (CVEBeaconError, OSError) as exc:
            return _render_schedule(config, error=str(exc), status=400)
        return redirect(url_for("operations.schedule"), code=303)

    mode = _text(request.form, "mode", required=True, limit=16)
    try:
        if mode == "interval":
            schedule = scheduling.build_timer_schedule(
                every_hours=_text(request.form, "every", required=True, limit=8)
            )
        elif mode == "times":
            schedule = scheduling.build_timer_schedule(
                times=_text(request.form, "times", required=True, limit=200)
            )
        else:
            abort(400)
    except SchedulingError as exc:
        return _render_schedule(config, error=str(exc), status=400)
    pending = {
        "token": secrets.token_urlsafe(24),
        "user": _actor(),
        "every_hours": schedule.every_hours,
        "times": list(schedule.times) if schedule.every_hours is None else None,
    }
    session["pending_timer_schedule"] = pending
    description = (
        f"Every {schedule.every_hours} hours"
        if schedule.every_hours is not None
        else "Every day at " + " and ".join(schedule.times)
    )
    return _render_schedule(
        config,
        schedule_confirmation={
            "token": pending["token"],
            "description": description,
            "mode": schedule.mode,
        },
    )


def create_blueprint(config: AppConfig, *, imported_assets, job_manager=None) -> Blueprint:
    blueprint = Blueprint("operations", __name__, url_prefix="/operations")

    @blueprint.record_once
    def setup(state):
        app = state.app
        app.extensions["dashboard_jobs"] = job_manager or JobManager(
            config, app.extensions["dashboard_users"]
        )
        app.extensions.setdefault("dashboard_schedule_runner", None)

    @blueprint.get("/")
    @requires("view")
    def index():
        return _render_operations(config)

    def show_output(job):
        return not job.operation.startswith("backup-") or bool(g.accounts and g.user and g.user.is_admin)

    @blueprint.get("/jobs")
    @requires("view")
    def jobs():
        try:
            recent = _manager().store.recent(MAX_HISTORY)
            details = _manager().queue_details()
        except JobHistoryUnavailable:
            recent, details = None, {}
        return render_template(
            "jobs.html",
            jobs=recent, show_output=show_output,
            max_jobs=MAX_HISTORY,
            queue_details=details,
        )

    @blueprint.errorhandler(JobHistoryUnavailable)
    def history_unavailable(exc):
        return render_template("error.html", code=503, message="Job history is unavailable."), 503

    @blueprint.get("/jobs/<int:job_id>")
    @requires("view")
    def job_detail(job_id: int):
        if not 1 <= job_id <= 2**63 - 1:
            abort(404)
        job = _manager().store.get(job_id)
        if job is None:
            abort(404)
        return render_template(
            "job.html", job=job, scan=_scan_since(config, job, imported_assets), show_output=show_output(job),
            log=_manager().store.log_tail(job) if show_output(job) else "",
            queue_detail=_manager().queue_details().get(job.id) if show_output(job) else None,
        )

    @blueprint.post("/run")
    @requires("run")
    def run_job():
        require_accounts()
        operation = _text(request.form, "operation", required=True, limit=32)
        if operation not in RUN_OPERATIONS:
            abort(400)
        confirmed = _text(request.form, "confirm") == "full-history"
        if (
            operation in FULL_HISTORY_OPERATIONS
            and full_history_confirmation_required(config)
            and not confirmed
        ):
            return _render_operations(
                config,
                error=(
                    "This sync needs explicit confirmation. "
                    "Review the warning and use the confirmed form."
                ),
                status=409,
            )
        try:
            argv = _manager().command_builder(
                config, operation, confirmed=confirmed
            )
            job = _manager().submit(
                operation, started_by=_actor(), argv=argv
            )
        except (RunInProgress, JobQueueFull) as exc:
            return _render_operations(config, error=str(exc), status=409)
        except ConfigurationError as exc:
            return _render_operations(config, error=str(exc), status=400)
        client = _scan_client(request.form) if operation == "scan" else None
        receipts = request.form.getlist("import_receipt")
        if operation == "scan" and len(receipts) == 1 and len(receipts[0]) == 32:
            current_app.extensions["import_results"].attach(g.sid, receipts[0], job.id, job.scan_run_id)
        return redirect(url_for("operations.job_detail", job_id=job.id, client=client), code=303)

    @blueprint.post("/retry")
    @requires("retry")
    def retry_jobs():
        require_accounts()
        operation = _text(request.form, "operation", required=True, limit=32)
        if operation not in RETRY_OPERATIONS:
            abort(400)
        try:
            argv = _manager().command_builder(config, operation)
            job = _manager().submit(
                operation, started_by=_actor(), argv=argv
            )
        except (RunInProgress, JobQueueFull) as exc:
            return _render_operations(config, error=str(exc), status=409)
        except ConfigurationError as exc:
            return _render_operations(config, error=str(exc), status=400)
        return redirect(url_for("operations.job_detail", job_id=job.id), code=303)

    @blueprint.post("/test")
    @requires("test_channel")
    def test_channel():
        require_accounts()
        channel = _text(request.form, "channel", required=True, limit=64)
        job, error_response = _submit_channel_test(config, channel)
        if error_response is not None:
            return error_response
        return redirect(url_for("operations.job_detail", job_id=job.id), code=303)

    @blueprint.get("/channels/<name>/test")
    @requires("view")
    def channel_test_form(name: str):
        channel = _enabled_channel(config, name)
        return render_template(
            "channel_test.html",
            channel_name=channel.name,
            channel_type=channel.type,
            job=None,
            queue_detail=None,
            log="",
        )

    @blueprint.post("/channels/<name>/test")
    @requires("test_channel")
    def channel_test_submit(name: str):
        require_accounts()
        _enabled_channel(config, name)
        job, error_response = _submit_channel_test(config, name)
        if error_response is not None:
            return error_response
        return redirect(
            url_for("operations.channel_test_result", name=name, job_id=job.id),
            code=303,
        )

    @blueprint.get("/channels/<name>/test/<int:job_id>")
    @requires("view")
    def channel_test_result(name: str, job_id: int):
        job = _channel_test_job(name, job_id)
        channel = next(
            (item for item in config.watch.channels if item.name == name), None
        )
        return render_template(
            "channel_test.html",
            channel_name=name,
            channel_type=channel.type if channel is not None else "unknown",
            job=job,
            queue_detail=_manager().queue_details().get(job.id),
            log=_manager().store.log_tail(job),
        )

    @blueprint.post("/jobs/<int:job_id>/cancel")
    @requires("run")
    def cancel_job(job_id: int):
        require_accounts()
        if not 1 <= job_id <= 2**63 - 1:
            abort(404)
        if not _manager().cancel(job_id, actor=_actor()):
            abort(404)
        return redirect(url_for("operations.job_detail", job_id=job_id), code=303)

    @blueprint.get("/schedule")
    @requires("manage_schedule")
    def schedule():
        require_accounts()
        current_app.extensions.pop("operations_schedule_summary", None)
        return _render_schedule(config)

    @blueprint.post("/schedule/install")
    @requires("manage_schedule")
    def schedule_install():
        require_accounts()
        current_app.extensions.pop("operations_schedule_summary", None)
        schedule_snapshot = _schedule_snapshot(config)
        if scheduling.platform.system().casefold() == "linux" and schedule_snapshot["timer_managed"]:
            if (schedule_snapshot.get("timer_control") or {}).get("enabled") is True:
                return _timer_schedule_confirmation(config)
            return _render_schedule(
                config,
                error="Enable dashboard schedule control with the one-time command shown on this page before saving a schedule.",
                status=409,
            )
        blocked = _install_block_reason()
        if blocked:
            return _render_schedule(
                config,
                error=blocked
                + " Use the command-line fallback below from the intended account.",
                status=400,
            )
        mode = _text(request.form, "mode", required=True, limit=16)
        if mode not in {"interval", "times"}:
            abort(400)
        command = _text(request.form, "command", required=True, limit=16)
        if command in {"watch", "both"} and not config.watch.enabled:
            return _render_schedule(
                config, error="watch mode is disabled; set [watch] enabled = true", status=400
            )
        if config.effective_inventory is None and (command == "scan" or (
                command == "both" and not config.managed_inventory)):
            return _render_schedule(
                config, error="this configuration has no inventory; choose watch", status=400
            )
        run_logged_out = _text(request.form, "run_logged_out") == "yes"
        account = _text(request.form, "account", limit=256) if run_logged_out else ""
        password = _password(request.form, "password") if run_logged_out else None
        times_value = ""
        every_value = 4
        if mode == "times":
            times_value = _text(request.form, "times", required=True, limit=200)
        else:
            raw = _text(request.form, "every", required=True, limit=8)
            try:
                every_value = int(raw)
            except ValueError:
                password = None
                return _render_schedule(
                    config,
                    error="schedule interval must look like 4",
                    status=400,
                )
        fallback = _fallback_install_command(
            config,
            every=every_value,
            times=times_value or None,
            command=command,
            run_logged_out=run_logged_out,
            account=account or None,
        )
        try:
            if mode == "times":
                plan = scheduling.make_plan(
                    config.config_path,
                    times=times_value,
                    command=command,
                    run_logged_out=run_logged_out,
                    account=account or None,
                )
            else:
                plan = scheduling.make_plan(
                    config.config_path,
                    every_value,
                    command=command,
                    run_logged_out=run_logged_out,
                    account=account or None,
                )
            detail = json.dumps({
                "command": command, "times": ",".join(plan.times) or None,
                "every": plan.every_hours,
                "logged_out": plan.run_logged_out, "account": plan.user_id or None,
            }, ensure_ascii=False, separators=(",", ":"))
            if plan.run_logged_out and not password:
                raise ConfigurationError("the Windows account password is required for a logged-out schedule")
            current = scheduling.status(run=_bounded_schedule_runner(_runner()))
            replacement = _replacement(config, current)
            if replacement and _text(request.form, "replace") != replacement["token"]:
                return _render_schedule(config, error="Review the current schedule and confirm its replacement.", status=409)
            if plan.system == "linux":
                plan = replace(plan, expected_cron=current)
            _record("schedule_install_requested", detail)
            if plan.run_logged_out:
                scheduling.install(plan, password=password, run=_runner())
            else:
                scheduling.install(plan, run=_runner())
            current_app.extensions.pop("operations_schedule_summary", None)
            _record("schedule_installed", detail)
        except (CVEBeaconError, OSError, subprocess.SubprocessError) as exc:
            detail = (
                "Schedule installation or its audit failed; password-bearing diagnostics [redacted]. "
                "Check schedule status before retrying."
                if run_logged_out else str(exc)
            )
            return _render_schedule(
                config, error=detail, status=400, fallback_command=fallback
            )
        finally:
            password = None
        return redirect(url_for("operations.schedule"), code=303)

    @blueprint.post("/schedule/pause", defaults={"action": "pause"}, endpoint="schedule_pause")
    @blueprint.post("/schedule/resume", defaults={"action": "resume"}, endpoint="schedule_pause")
    @blueprint.post("/schedule/remove", endpoint="schedule_remove")
    @requires("manage_schedule")
    def schedule_change(action="remove"):
        require_accounts()
        if action == "remove" and _text(request.form, "confirm", required=True, limit=16) != "remove":
            abort(400)
        try:
            _record(f"schedule_{action}_requested")
            if action == "remove":
                changed = scheduling.remove(run=_runner())
            else:
                current_app.extensions.pop("operations_schedule_summary", None)
                snapshot = _schedule_snapshot(config)
                timer = snapshot["timer_managed"]
                if timer and not snapshot["timer_control"]["enabled"]:
                    raise SchedulingError("Ask an administrator to stop or start the timer.")
                if not timer and (reason := _install_block_reason()):
                    raise SchedulingError(reason)
                changed = scheduling.set_paused(config, action == "pause", timer=timer, run=_runner())
            current_app.extensions.pop("operations_schedule_summary", None)
            _record(f"schedule_{action}d" if changed else f"schedule_{action}_skipped")
        except (CVEBeaconError, OSError) as exc:
            return _render_schedule(config, error=str(exc), status=400)
        return redirect(url_for("operations.schedule"), code=303)

    return blueprint
