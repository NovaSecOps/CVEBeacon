"""Getting-started checklist for the Home page.

Every step is derived on each page load from state the dashboard already has.
Nothing is stored, so there is no dismissed state and no new configuration.
A finished or inapplicable step is shown as it is; missing data is never
reported as a good state.
"""

from __future__ import annotations

from dataclasses import dataclass, replace
from datetime import datetime, timedelta, timezone
from pathlib import Path
import sqlite3
import stat
from typing import Callable, Mapping

from flask import current_app, g, url_for

from . import backup, scheduling
from .config import AppConfig, WATCH_SOURCES
from .dashboard_jobs import MAX_HISTORY
from .dashboard_ops import _schedule_snapshot, schedule_scan_state
from .errors import CVEBeaconError
from .locking import OperationLock
from .managed_inventory import has_managed_inventory
from .watch.reported import format_timestamp
from .watch.sync import last_sync_was_baseline

STALE_SYNC_DAYS = 3
STALE_BACKUP_DAYS = 7
STEP_STATES = frozenset({"done", "todo", "attention", "unknown", "na"})
READ_FAILURES = (CVEBeaconError, OSError, sqlite3.Error)

SOURCES_TITLE = "Watch data"
CHANNEL_TITLE = "Set up and test a way to receive alerts"
RULE_TITLE = "Choose what should trigger an alert"
INVENTORY_TITLE = "Add inventory"
SCHEDULE_TITLE = "Run CVEBeacon automatically"
BACKUP_TITLE = "Make a backup"
WATCH_UNREADABLE = "The watch data could not be read. Open the Watch overview for details."
INVENTORY_UNREADABLE = "Inventory information could not be read. Open Inventory for details."
INVENTORY_PRESENT = "An inventory is set up."


@dataclass(frozen=True, slots=True)
class Step:
    """One row of the checklist; field names match the setup_checklist macro."""

    id: str
    title: str
    state: str
    detail: str
    action_url: str | None = None
    action_label: str | None = None
    hint: str | None = None


@dataclass(frozen=True, slots=True)
class InventoryInfo:
    """Whether an inventory source is present."""

    exists: bool


@dataclass(frozen=True, slots=True)
class Viewer:
    """Who is reading Home and which endpoints this application registers."""

    accounts: bool
    permissions: frozenset[str] = frozenset()
    endpoints: frozenset[str] = frozenset()
    is_admin: bool = False
    link: Callable[[str, Mapping[str, object]], str] | None = None

    @classmethod
    def from_flask(cls, app) -> "Viewer":
        return cls(
            accounts=bool(getattr(g, "accounts", False)),
            permissions=frozenset(getattr(g, "permissions", ())),
            endpoints=frozenset(app.view_functions),
            is_admin=bool(getattr(getattr(g, "user", None), "is_admin", False)),
        )

    def can(self, permission: str) -> bool:
        """True only in account mode and with the named permission."""
        return self.accounts and permission in self.permissions

    def has(self, endpoint: str) -> bool:
        return endpoint in self.endpoints

    def url(self, endpoint: str, values: Mapping[str, object] | None = None) -> str:
        if self.link is not None:
            return self.link(endpoint, dict(values or {}))
        return url_for(endpoint, **(values or {}))


@dataclass(frozen=True, slots=True)
class Setup:
    """Checklist rows plus the counts and open state the Home template needs."""

    items: tuple[Step, ...]
    done: int
    total: int
    unknown: int
    open: bool
    sync_at: str | None = None
    sync_failures: tuple[str, ...] | None = None
    sync_updated: tuple[str, ...] = ()
    timer: dict | None = None

    @classmethod
    def from_steps(cls, steps) -> "Setup":
        items = tuple(steps)
        return cls(
            items=items,
            done=sum(item.state == "done" for item in items),
            total=len(items),
            unknown=sum(item.state == "unknown" for item in items),
            open=any(item.state in {"todo", "attention"} for item in items),
        )


def _age(value, now: datetime) -> timedelta | None:
    """Return a non-negative age, or None for unreadable and future values."""
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(str(value))
    except (TypeError, ValueError):
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    if parsed > now:
        return None
    return now - parsed


def _failure_names(value) -> tuple[str, ...]:
    if not isinstance(value, str):
        return ()
    return tuple(part.strip() if part.strip() in WATCH_SOURCES else "unknown source"
                 for part in value.split(",") if part.strip())


def _failed_test_detail(names) -> str:
    """One sentence naming up to three failed channels and any remainder."""
    shown = list(names)[:3]
    quoted = [f'"{name}"' for name in shown]
    if len(names) > len(shown):
        listed = ", ".join(quoted)
        return f"The last test to {listed} and {len(names) - len(shown)} more failed."
    if len(quoted) == 1:
        return f"The last test to {quoted[0]} failed."
    return f"The last test to {', '.join(quoted[:-1])} and {quoted[-1]} failed."


def _link(
    viewer: Viewer,
    permission: str | None,
    endpoint: str,
    label: str,
    hint: str | None,
    *,
    values: Mapping[str, object] | None = None,
    fallback: str | None = None,
    fallback_values: Mapping[str, object] | None = None,
    admin: bool = False,
) -> tuple[str | None, str | None, str | None]:
    """Build one action link, or return the permission hint instead.

    Endpoints from packages that may not be merged yet fall back to the page
    that already provides the same work.
    """
    allowed = viewer.is_admin if admin else viewer.can(permission or "")
    url = None
    if allowed:
        if viewer.has(endpoint):
            url = viewer.url(endpoint, values)
        elif fallback is not None and viewer.has(fallback):
            url = viewer.url(fallback, fallback_values)
    if url is not None:
        return url, label, None
    return None, None, hint if viewer.accounts and not allowed else None


def _step(
    step_id: str,
    title: str,
    state: str,
    detail: str,
    action: tuple[str | None, str | None, str | None] = (None, None, None),
) -> Step:
    if state not in STEP_STATES:
        raise ValueError(f"unknown setup step state {state!r}")
    action_url, action_label, hint = action
    return Step(step_id, title, state, detail, action_url, action_label, hint)


def _sources_step(config: AppConfig, meta, now: datetime, viewer: Viewer) -> Step:
    if not config.watch.enabled:
        return _step(
            "sources", "Turn on watching and get the first data", "todo",
            "Watch mode is off, so CVEBeacon is not collecting vulnerability data.",
            _link(viewer, "edit_watch", "config_editor.watch", "Turn on watch mode",
                  "Ask an administrator to turn on watch mode."),
        )
    if meta is None:
        return _step(
            "sources", SOURCES_TITLE, "unknown", WATCH_UNREADABLE,
            _link(viewer, "view", "watch.overview", "Open Watch overview", None),
        )
    completion = "initialized_at" if meta.get("initial_mode") == "baseline" else "initial_sync_completed_at"
    if meta.get("initial_mode") and not meta.get(completion):
        return _step(
            "sources", "Finish the first Watch download", "todo",
            "The first sync has not finished. Run it again if it stopped.",
            _link(viewer, "run", "operations.index", "Open Operations",
                  "Ask someone who may run jobs to start the first sync."),
        )
    failures = _failure_names(meta.get("last_sync_failures"))
    if failures:
        return _step(
            "sources", SOURCES_TITLE, "attention",
            f"The last sync failed for: {', '.join(failures)}. Data may be out of date.",
            _link(viewer, "view", "watch.overview", "See sync details", None),
        )
    sources = tuple(config.watch.sources or ())
    if not sources:
        return _step(
            "sources", "Choose Watch sources", "todo",
            "Watch mode is on, but no data source is selected.",
            _link(viewer, "edit_watch", "config_editor.watch", "Choose sources",
                  "Ask an administrator to choose data sources."),
        )
    last_sync_at = meta.get("last_sync_at")
    if not last_sync_at:
        return _step(
            "sources", "Download the first Watch data", "todo",
            "Watch mode is on, but no data has been downloaded yet.",
            _link(viewer, "run", "operations.index", "Run the first sync",
                  "Ask someone who may run jobs to start the first sync."),
        )
    age = _age(last_sync_at, now)
    if age is None:
        return _step(
            "sources", SOURCES_TITLE, "unknown", WATCH_UNREADABLE,
            _link(viewer, "view", "watch.overview", "Open Watch overview", None),
        )
    if age > timedelta(days=STALE_SYNC_DAYS):
        return _step(
            "sources", SOURCES_TITLE, "attention",
            f"The last sync started {age.days} days ago. Data may be out of date.",
            _link(viewer, "view", "watch.overview", "See sync details", None),
        )
    if last_sync_was_baseline(meta):
        return _step(
            "sources", SOURCES_TITLE, "todo",
            "Starting point set. Run Watch again to check for changes.",
            _link(viewer, "run", "operations.index", "Open Operations",
                  "Ask someone who may run jobs to run Watch again."),
        )
    pending = [name for name in sources if not meta.get(f"sync_{name}_at")]
    if pending:
        return _step(
            "sources", SOURCES_TITLE, "todo", f"Not synced yet: {', '.join(pending)}.",
            _link(viewer, "view", "watch.overview", "See sync details", None),
        )
    return _step(
        "sources", SOURCES_TITLE, "done",
        f"Watching {len(sources)} {'source' if len(sources) == 1 else 'sources'}. "
        f"Last sync {format_timestamp(last_sync_at)}.",
    )


def _job_stamp(job) -> str:
    for value in (job.ended_at, job.started_at, job.created_at):
        if value:
            return format_timestamp(value)
    return ""


def _channel_step(config: AppConfig, jobs, viewer: Viewer) -> Step:
    enabled = tuple(channel for channel in config.watch.channels if channel.enabled)
    if not enabled:
        return _step(
            "channel", CHANNEL_TITLE, "todo", "No alert channel is set up yet.",
            _link(viewer, "edit_channels", "config_editor.channel_wizard", "Add a channel",
                  "Ask an administrator to add an alert channel.",
                  fallback="config_editor.channels"),
        )
    if jobs is None:
        return _step(
            "channel", CHANNEL_TITLE, "unknown", "Test history could not be read.",
            _link(viewer, "view", "operations.index", "Open Operations", None),
        )
    names = {channel.name for channel in enabled}
    jira = {channel.name for channel in enabled if channel.type == "jira"}
    latest = {}
    for job in jobs:
        if job.operation != "notify-test" or not job.argv:
            continue
        name = job.argv[-1]
        if name not in names:
            continue
        current = latest.get(name)
        if current is None or job.id > current.id:
            latest[name] = job

    def accepted(job) -> bool:
        return job.status == "succeeded" and job.exit_code == 0

    tested = [channel.name for channel in enabled
              if channel.name in latest and accepted(latest[channel.name])]
    failed = [channel.name for channel in enabled
              if channel.name in latest and latest[channel.name].status == "failed"]
    if tested:
        name = tested[0]
        detail = (
            f'"{name}" accepted a test message on {_job_stamp(latest[name])}. '
            "Accepted means the service took it; check that it arrived."
        )
        if name in jira:
            detail = f'Jira access checked for "{name}" on {_job_stamp(latest[name])}. No ticket was created.'
        if len(enabled) > 1:
            detail += f" {len(tested)} of {len(enabled)} channels tested."
        if failed:
            # A failure on another channel must not be hidden by a success.
            detail += " " + _failed_test_detail(failed)
            job = latest[failed[0]]
            return _step(
                "channel", CHANNEL_TITLE, "attention", detail,
                _link(viewer, "view", "operations.channel_test_result", "Review the test", None,
                      values={"name": failed[0], "job_id": job.id},
                      fallback="operations.job_detail", fallback_values={"job_id": job.id}),
            )
        return _step("channel", CHANNEL_TITLE, "done", detail)
    if failed:
        name = failed[0]
        job = latest[name]
        return _step(
            "channel", CHANNEL_TITLE, "attention",
            f'The last test to "{name}" failed. Alerts may not reach anyone.',
            _link(viewer, "view", "operations.channel_test_result", "Review the test", None,
                  values={"name": name, "job_id": job.id},
                  fallback="operations.job_detail", fallback_values={"job_id": job.id}),
        )
    name = next((channel.name for channel in enabled if channel.name not in latest),
                enabled[0].name)
    return _step(
        "channel", CHANNEL_TITLE, "todo",
        f'Channel "{name}" is set up, but there is no recent test on record.',
        _link(viewer, "test_channel", "operations.channel_test_form", "Check Jira access" if name in jira else "Send a test",
              "Ask someone who may send tests.",
              values={"name": name}, fallback="operations.index") if config.watch.enabled else (None, None, None),
    )


def _rule_step(config: AppConfig, viewer: Viewer) -> Step:
    channels = {channel.name for channel in config.watch.channels if channel.enabled}
    sending = [rule for rule in config.watch.rules
               if rule.enabled and channels.intersection(rule.channels)]
    if sending:
        if not config.watch.enabled:
            return _step("rule", RULE_TITLE, "done", "Rule configured. Watch is off.")
        count = len(sending)
        detail = ("1 rule sends alerts to an enabled channel." if count == 1
                  else f"{count} rules send alerts to an enabled channel.")
        return _step("rule", RULE_TITLE, "done", detail)
    return _step(
        "rule", RULE_TITLE, "todo",
        "No enabled rule sends alerts to an enabled channel, so no alert will be delivered.",
        _link(viewer, "edit_rules", "config_editor.rules", "Create a rule",
              "Ask someone who may edit alert rules."),
    )


def _inventory_step(
    inventory_info: InventoryInfo | None,
    viewer: Viewer,
    *,
    managed_inventory_enabled: bool,
) -> Step:
    if inventory_info is None:
        return _step(
            "inventory", INVENTORY_TITLE, "unknown", INVENTORY_UNREADABLE,
            _link(viewer, "view", "client_inventory.index", "Open Inventory", None),
        )
    if inventory_info.exists:
        return _step(
            "inventory", INVENTORY_TITLE, "done", INVENTORY_PRESENT,
        )
    detail = "No inventory has been added yet, so there is nothing to scan."
    if not managed_inventory_enabled:
        action = _link(
            viewer, "edit_inventory", "config_editor.inventory", "Open Inventory settings",
            "Ask someone who can turn on managed inventories or configure a shared file.",
        )
    else:
        action = _link(
            viewer, "manage_inventory", "client_inventory.inventory_add", "Add inventory",
            "Ask someone who may manage inventories.",
        )
    return _step("inventory", INVENTORY_TITLE, "todo", detail, action)


def _schedule_step(state: str, viewer: Viewer) -> Step:
    if state == "paused":
        return _step("schedule", SCHEDULE_TITLE, "attention", "The schedule is paused.",
                     _link(viewer, "manage_schedule", "operations.schedule", "Open Schedule",
                           "Ask an administrator to resume the schedule."))
    if state in {"scan", "watch"}:
        return _step(
            "schedule", SCHEDULE_TITLE, "done",
            "A schedule is installed for this configuration. " + (
                "Open Schedule for the times." if viewer.can("manage_schedule")
                else "Ask an administrator for the times."),
        )
    if state == "none":
        return _step(
            "schedule", SCHEDULE_TITLE, "todo",
            "Nothing is scheduled. CVEBeacon only runs when someone starts it.",
            _link(viewer, "manage_schedule", "operations.schedule", "Set a schedule",
                  "Ask an administrator to set a schedule."),
        )
    return _step(
        "schedule", SCHEDULE_TITLE, "unknown",
        "The schedule could not be checked on this server.",
        _link(viewer, "manage_schedule", "operations.schedule", "Open Schedule",
              "Ask an administrator to check the schedule."),
    )


def _backup_step(info, now: datetime, viewer: Viewer) -> Step | None:
    if not viewer.has("backups.index"):
        return None
    hint = "Ask an administrator to create a backup."
    if info is None:
        return _step(
            "backup", BACKUP_TITLE, "unknown", "Backups could not be read.",
            _link(viewer, "view", "backups.index", "Open Backups", None),
        )
    last = info.get("last")
    if not last:
        detail = "No valid backup exists yet." if info.get("count") else "No backup exists yet."
        return _step(
            "backup", BACKUP_TITLE, "todo", detail,
            _link(viewer, None, "backups.index", "Open Backups", hint, admin=True),
        )
    age = _age(last, now)
    if age is None:
        return _step(
            "backup", BACKUP_TITLE, "unknown", "Backups could not be read.",
            _link(viewer, "view", "backups.index", "Open Backups", None),
        )
    if age > timedelta(days=STALE_BACKUP_DAYS):
        return _step(
            "backup", BACKUP_TITLE, "attention", f"The newest backup is {age.days} days old.",
            _link(viewer, None, "backups.index", "Open Backups", hint, admin=True),
        )
    return _step(
        "backup", BACKUP_TITLE, "done",
        f"Last backup {format_timestamp(last)}. Use Verify on the Backups page "
        "before you rely on it.",
    )


def build_setup(
    config: AppConfig,
    *,
    meta,
    jobs,
    schedule_state: str,
    backup_info,
    now: datetime,
    viewer: Viewer,
    inventory_info: InventoryInfo | None = None,
) -> list[Step]:
    """Build the checklist from already-read state; reads nothing itself.

    ``None`` for meta, jobs, backup_info or inventory_info means the read failed
    and that step is reported as "Could not check".
    """
    steps = [
        _sources_step(config, meta, now, viewer),
        _channel_step(config, jobs, viewer),
        _rule_step(config, viewer),
    ]
    inventory = _inventory_step(
        inventory_info, viewer, managed_inventory_enabled=config.managed_inventory,
    )
    # Watch-only configurations also allow managed uploads by default.
    if (config.inventory is not None or config.managed_inventory_explicit
            or (inventory_info and inventory_info.exists)):
        steps.insert(0, inventory)
    else:
        steps.append(inventory)
    steps.append(_schedule_step(schedule_state, viewer))
    backup_step = _backup_step(backup_info, now, viewer)
    if backup_step is not None:
        steps.append(backup_step)
    return steps


def _watch_metadata(config: AppConfig):
    """Read watch metadata only when the database already exists."""
    if not config.watch.enabled:
        return {}
    if not Path(config.watch.database).is_file():
        return {}
    from .dashboard_watch import STATE_KEY
    state = current_app.extensions.get(STATE_KEY)
    store = state.get("store") if isinstance(state, dict) else None
    if store is None:
        return None
    try:
        return store.metadata()
    except READ_FAILURES:
        return None


def _recent_jobs():
    manager = current_app.extensions.get("dashboard_jobs")
    if manager is None:
        return None
    try:
        return manager.store.recent(MAX_HISTORY)
    except READ_FAILURES:
        return None


def _schedule_status(config: AppConfig):
    try:
        state = schedule_scan_state(config)
        if state == "paused":
            paused_at = _schedule_snapshot(config).get("paused_at")
            return state, {"paused": True, "since": format_timestamp(paused_at.isoformat()) if paused_at else None}
        return state, _timer_status(config) if state in {"scan", "watch", "unknown"} else None
    except READ_FAILURES:
        return "unknown", None


def _timer_status(config: AppConfig):
    """Use the checklist's cached probe. An idle check is not a monitoring run."""
    snapshot = _schedule_snapshot(config)
    if not snapshot["timer_status"]:
        return None
    timer = snapshot["timer_status"].copy()
    if timer.get("cron_notice") and (timer["state"] != "On" or snapshot.get("paused_at")):
        return {"cron_notice": timer["cron_notice"]}
    if timer["state"] != "On":
        return None
    timer["failed"] = timer["last_result"] not in {
        "Succeeded", "Finished with warnings", "Unknown", "Never", "Never run",
    }
    if not snapshot["timer_control"].get("enabled"):
        return timer if timer.get("last_trigger") or timer.get("cron_notice") else None
    try:
        saved = scheduling.load_timer_schedule(config.database_path.parent)
        now = scheduling.local_now()
        upcoming = scheduling.schedule_next_run(saved, now)
        start = saved.last_start
        # Allow a full timer tick after the first eligible quarter-hour.
        due = scheduling._schedule_window(saved, now)
        path = config.database_path.parent / scheduling.TIMER_SCHEDULE_FILENAME
        # A schedule saved after its time has passed starts at the next check.
        changed = datetime.fromtimestamp(path.stat().st_mtime, timezone.utc) if path.exists() else due
        overdue = (start or saved.eligible_since) and max(due, changed) + timedelta(minutes=30) <= now
        if overdue and any(row["state"] == "active" for row in OperationLock(config, "run").snapshots()):
            timer["running"] = True
            overdue = False
        timer.update(start=format_timestamp(start.isoformat()) if start else "Never",
                     next_run=format_timestamp(upcoming.isoformat()),
                     overdue=format_timestamp((start or due).isoformat()) if overdue else None)
    except scheduling.ScheduleClockError:
        timer.update(clock_error=True, next_run="Unknown",
                     start=format_timestamp(saved.last_start.isoformat()) if saved.last_start else "Never")
    except (CVEBeaconError, OSError, ValueError, OverflowError):
        timer.update(start="Unknown", next_run="Unknown")
    return timer


def _backup_info(config: AppConfig, viewer: Viewer):
    if not viewer.has("backups.index"):
        return None
    try:
        return backup.summary(config)
    except READ_FAILURES:
        return None


def _has_web_snapshot(directory: Path) -> bool:
    """Whether an enabled Web snapshot directory holds at least one snapshot file.

    A missing directory is empty and an unreadable one raises. Files are listed,
    matched and excluded as in ``append_snapshots``, so Home and the loader agree
    on every platform.
    """
    try:
        paths = [path for path in directory.iterdir() if path.match("*.json")]
    except FileNotFoundError:
        return False
    return any(
        not path.name.endswith((".manifest.json", ".review.json", ".reported.json"))
        and _is_regular_file(path)
        for path in paths
    )


def _is_regular_file(path: Path) -> bool:
    """Whether a path is a regular file; unreadable metadata raises."""
    try:
        mode = path.stat().st_mode
    except (FileNotFoundError, NotADirectoryError):
        return False
    return stat.S_ISREG(mode)


def _inventory_info(config: AppConfig):
    """Check that an inventory source is present without reading its contents."""
    try:
        source = config.inventory
        exists = bool(source and source.path is not None and _is_regular_file(source.path))
        if config.managed_inventory and has_managed_inventory(config.inventory_directory):
            exists = True
        if source and source.web_snapshots:
            if _has_web_snapshot(config.database_path.parent / "web-inventory"):
                exists = True
        return InventoryInfo(exists=exists)
    except READ_FAILURES:
        return None


def gather(config: AppConfig, *, viewer: Viewer, now: datetime | None = None) -> Setup:
    """Read the real state once, then build the checklist."""
    now = now or datetime.now(timezone.utc)
    meta = _watch_metadata(config)
    state, timer = _schedule_status(config)
    steps = build_setup(
        config,
        meta=meta,
        jobs=_recent_jobs(),
        schedule_state=state,
        backup_info=_backup_info(config, viewer),
        inventory_info=_inventory_info(config),
        now=now,
        viewer=viewer,
    )
    sync_at = (meta or {}).get("last_sync_at")
    failures = (meta or {}).get("last_sync_failures")
    updated = tuple(
        name for name in config.watch.sources
        if sync_at and meta.get(f"sync_{name}_success_at") == sync_at
        and not meta.get(f"sync_{name}_error")
    )
    return replace(Setup.from_steps(steps), timer=timer,
                   sync_at=sync_at if _age(sync_at, now) is not None else None,
                   sync_updated=updated,
                   sync_failures=_failure_names(failures) if failures is not None else None)
