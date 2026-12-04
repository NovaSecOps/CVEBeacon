"""Derived Home KPI context and its short-lived per-application cache."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
import sqlite3
import stat
from threading import RLock
import time

from .errors import CVEBeaconError
from .state import coverage_week_keys
HOME_CACHE_EXTENSION = "dashboard_home_metrics_cache"
HOME_CACHE_SECONDS = 30
ALERT_DESCRIPTION = (
    "Counts queued, sending, failed or unsure Watch delivery rows; "
    "this activity is not inventory-specific. "
    "Delivery state does not confirm that a person received an alert."
)

_INVENTORY_CARDS = (
    (
        "Affected findings",
        "Affected findings",
        "Known findings marked affected on inventory items that still match the scan result.",
        "findings",
    ),
    (
        "Needs review",
        "Needs review",
        "Known findings where the scan could not confirm whether they apply.",
        "review",
    ),
    (
        "Assets with unknown coverage",
        "Coverage unknown assets",
        "The latest result does not establish coverage for these inventory items.",
        "coverage",
    ),
)

_SECONDARY_CARDS = (
    ("Assets", "Assets", "Software and systems in your inventory."),
    ("Assets to check", "Assets needing coverage review", "Assets whose scan result is unclear and should be checked."),
    ("CISA KEV CVEs", "CISA KEV CVEs", "Vulnerabilities on the US government list of known exploited flaws."),
    ("EU KEV CVEs", "EU KEV CVEs", "Vulnerabilities on the European list of known exploited flaws."),
)
_VULNCHECK_CARD = (
    "VulnCheck KEV CVEs",
    "VulnCheck KEV CVEs",
    "Vulnerabilities on the VulnCheck known exploited list matched to current inventory findings.",
)

_SEVERITY_BANDS = (
    ("critical", "Critical", "home-chart-bar-critical"),
    ("high", "High", "home-chart-bar-high"),
    ("medium", "Medium", "home-chart-bar-medium"),
    ("low", "Low", "home-chart-bar-low"),
    ("none", "None", "home-chart-bar-none"),
    ("unknown", "Unknown score", "home-chart-bar-unknown"),
)


class HomeContextCache:
    """Cache one derived Home context; failed refreshes never expose old data."""

    def __init__(self, ttl_seconds: float = HOME_CACHE_SECONDS, clock=time.monotonic):
        self._ttl = ttl_seconds
        self._clock = clock
        self._lock = RLock()
        self._key = None
        self._expires = 0.0
        self._value = None

    def get(self, key, build):
        with self._lock:
            key_value = key() if callable(key) else key
            now = self._clock()
            if self._value is not None and self._key == key_value and now < self._expires:
                return self._value
            # Clear first so an expired value cannot survive a failed rebuild.
            self._key = None
            self._expires = 0.0
            self._value = None
            value = build()
            self._key = key() if callable(key) else key
            self._expires = self._clock() + self._ttl
            self._value = value
            return value


def cached_home_context(app, key, build):
    """Return the per-app cached context, building it under a single lock."""
    cache = app.extensions.get(HOME_CACHE_EXTENSION)
    if cache is None:
        cache = HomeContextCache()
        cache = app.extensions.setdefault(HOME_CACHE_EXTENSION, cache)
    return cache.get(key, build)


def _path_fingerprint(path) -> tuple:
    if path is None:
        return ()
    path = Path(path)
    stamps = []
    for candidate in (
        path,
        path.with_name(path.name + "-wal"),
    ):
        try:
            details = candidate.stat()
        except OSError:
            stamps.append(None)
        else:
            stamps.append((details.st_mtime_ns, details.st_size, details.st_mode,
                           details.st_uid, details.st_gid, details.st_ctime_ns))
    return tuple(stamps)


def _directory_fingerprint(path) -> tuple:
    """Fingerprint directory entries without reading inventory contents."""
    if path is None:
        return ()
    path = Path(path)
    try:
        directory = path.lstat()
    except FileNotFoundError:
        return (("missing",), ())
    except OSError:
        return (("stat_error",), ())
    if not stat.S_ISDIR(directory.st_mode):
        return (("", directory.st_size, directory.st_mtime_ns, directory.st_mode,
                 directory.st_uid, directory.st_gid, directory.st_ctime_ns), ())
    try:
        candidates = sorted(path.iterdir(), key=lambda item: (item.name.casefold(), item.name))
    except OSError:
        return (("unreadable", directory.st_mode, directory.st_uid, directory.st_gid,
                 directory.st_mtime_ns, directory.st_ctime_ns), ())
    entries = []
    for candidate in candidates:
        try:
            details = candidate.lstat()
        except OSError:
            entries.append((candidate.name, None, None, None, None, None, None))
        else:
            entries.append((candidate.name, details.st_size, details.st_mtime_ns,
                            details.st_mode, details.st_uid, details.st_gid,
                            details.st_ctime_ns))
    return (("", directory.st_size, directory.st_mtime_ns, directory.st_mode,
             directory.st_uid, directory.st_gid, directory.st_ctime_ns), tuple(entries))


def home_cache_key(config) -> tuple:
    """Include inventory settings and file stamps so input changes bypass the TTL."""
    inventory = getattr(config, "inventory", None)
    inventory_path = getattr(inventory, "path", None)
    managed_directory = getattr(config, "inventory_directory", None) if config.managed_inventory else None
    snapshot_directory = config.database_path.parent / "web-inventory"
    inventory_settings = None if inventory is None else (
        str(inventory.path) if inventory.path is not None else None,
        inventory.format,
        inventory.worksheet,
        inventory.header_row,
        inventory.records_path,
        inventory.delimiter,
        inventory.encoding,
        tuple(sorted(inventory.columns.items())),
        bool(inventory.web_snapshots),
        bool(config.managed_inventory),
    )
    return (
        str(config.database_path),
        _path_fingerprint(config.database_path),
        str(config.watch.database),
        _path_fingerprint(config.watch.database),
        bool(config.watch.enabled),
        _path_fingerprint(inventory_path),
        inventory_settings,
        _directory_fingerprint(managed_directory),
        _directory_fingerprint(snapshot_directory) if inventory and inventory.web_snapshots else (),
        bool(config.vulncheck_active()),
        bool(config.cvedb_active()),
    )


def _age(timestamp: str, now: datetime) -> str | None:
    try:
        parsed = datetime.fromisoformat(timestamp)
    except (TypeError, ValueError):
        return None
    if parsed.tzinfo is None:
        return None
    seconds = (now - parsed.astimezone(timezone.utc)).total_seconds()
    if seconds < 0:
        return None
    if seconds < 60:
        return "less than a minute"
    if seconds < 3600:
        return f"{int(seconds // 60)} minutes"
    if seconds < 86400:
        return f"{int(seconds // 3600)} hours"
    return f"{int(seconds // 86400)} days"


def _attempt_is_distinct(latest, attempt) -> bool:
    if not attempt:
        return False
    if not latest:
        return True
    if attempt.get("run_id"):
        if attempt["run_id"] != latest.get("run_id"):
            return True
        return _status_label(attempt.get("status")) != _status_label(latest.get("status"))
    try:
        started = datetime.fromisoformat(attempt["started_at"])
        completed = datetime.fromisoformat(latest["completed_at"])
        return started > completed
    except (KeyError, TypeError, ValueError):
        return True


def _status_label(value) -> str:
    return {
        "completed": "Finished",
        "failed": "Failed",
        "running": "Running",
    }.get(value, "Not known")


def _watch_delivery_counts(store) -> tuple[str, dict[str, int]]:
    """Read only outstanding Watch delivery counts without touching watch_cve."""
    db = None
    try:
        db = store._connect_readonly()
        has_history = db.execute("SELECT 1 FROM watch_delivery LIMIT 1").fetchone() is not None
        rows = db.execute(
            "SELECT status, COUNT(*) AS count FROM watch_delivery "
            "WHERE status IN ('pending','sending','failed','ambiguous') GROUP BY status"
        ).fetchall()
    except (CVEBeaconError, OSError, sqlite3.Error, ValueError):
        return "could_not_check", {}
    finally:
        if db is not None:
            db.close()
    if not has_history:
        return "empty", {}
    counts = {"pending": 0, "sending": 0, "failed": 0, "ambiguous": 0}
    for row in rows:
        counts[row["status"]] = int(row["count"])
    return "available", counts


def _inventory_card_value(state: str, counts: dict, count_key: str) -> int | str:
    if state == "not_configured":
        return "Add inventory"
    if state == "no_scan_recorded":
        return "No scan recorded"
    if state == "could_not_check":
        return "Could not check"
    value = counts.get(count_key)
    return int(value) if isinstance(value, int) and value >= 0 else "Unknown"


def _secondary_metrics(data: dict, inventory_state: str, *, freshness: str) -> list[dict]:
    counts = data.get("counts") or {}
    source_incomplete = bool(data.get("inventory_incomplete") or data.get("inventory_error"))
    cards = list(_SECONDARY_CARDS)
    if data.get("vulncheck_on") and "VulnCheck KEV CVEs" in counts:
        cards.append(_VULNCHECK_CARD)
    result = []
    for title, count_key, description in cards:
        if inventory_state == "not_configured":
            value, help_text = "Add inventory", "Add inventory to see this number."
        elif inventory_state == "could_not_check":
            value = "Could not check"
            help_text = "An inventory source could not be read." if source_incomplete else "Could not check."
        elif title != "Assets" and not data.get("latest"):
            value, help_text = "No scan recorded", f"{description} No scan recorded."
        else:
            count = counts.get(count_key)
            value = int(count) if isinstance(count, int) and count >= 0 else "Could not check"
            help_text = description + (freshness if title != "Assets" else "")
            if title != "Assets" and value == "Could not check":
                help_text += " Could not check."
        result.append({"title": title, "value": value, "help": help_text})
    return result


def _severity_chart(data: dict, inventory_state: str, *, freshness: str) -> dict:
    chart = {
        "id": "home-severity-chart",
        "title": "Affected findings by severity",
        "description": (
            "Horizontal bars show CVSS severity bands for findings marked affected in the current inventory. "
            "Critical is 9 and above, High is 7 and above, Medium is 4 and above, Low is above 0, "
            "None is 0, and Unknown score means no score. Values are counts of findings."
        ),
        "state": inventory_state,
        "state_message": {
            "not_configured": "Add inventory to see these numbers.",
            "could_not_check": "Could not check.",
            "no_scan_recorded": "No scan recorded.",
        }.get(inventory_state, "Could not check."),
        "category_label": "Severity band",
        "value_label": "Affected findings (count)",
        "view_box": "0 0 420 310",
        "headers": ["Severity band", "Affected findings (count)"],
        "table_label": "Affected findings by severity values",
        "rows": [],
        "empty_message": None,
        "note": "This shows current findings, not history." + freshness,
    }
    if inventory_state != "available":
        return chart

    counts = data.get("affected_severity") or {}
    for key, label, css_class in _SEVERITY_BANDS:
        value = counts.get(key, 0)
        chart["rows"].append({
            "label": label,
            "value": value,
            "css_class": css_class,
            "cells": [label, value],
        })
    if not any(row["value"] for row in chart["rows"]):
        chart["empty_message"] = "No affected findings recorded for this inventory."
    chart["max_value"] = max((row["value"] for row in chart["rows"]), default=0) or 1
    return chart


_COVERAGE_CHART_DESCRIPTION = (
    "Each point is the latest scan recorded in that week; the count includes assets marked "
    "needs review or coverage unknown. A completed run plots its count, normally 0. A failed "
    "run with coverage warnings plots the count with a hollow marker, and a key says Count "
    "from an incomplete run; a failed run with no warnings is labelled Incomplete and is not "
    "plotted. Only the latest plotted week shows its count on the chart. Every point names "
    "its week and value on hover and in the data table."
)
_COVERAGE_CHART_NOTE = (
    "Weeks without a scan are left as gaps, and failed runs without coverage warnings are not "
    "plotted. A change to the inventory can change these counts."
)
_MONTHS = ("Jan", "Feb", "Mar", "Apr", "May", "Jun",
           "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")
_COVERAGE_VIEW_BOX = "0 0 460 300"
_COVERAGE_VIEW_WIDTH = 460
_COVERAGE_MIN_WEEK_LABEL_GAP = 90


def _coverage_path(points: list[dict]) -> str:
    return " ".join(
        f"{'M' if index == 0 else 'L'} {point['x']} {point['y']}"
        for index, point in enumerate(points)
    )


def _coverage_week_label(week: str) -> tuple[str, str]:
    day = datetime.fromisoformat(week)
    readable = f"{day.day} {_MONTHS[day.month - 1]} {day.year}"
    return f"Week of {readable}", f"{day.day} {_MONTHS[day.month - 1]}"


def _coverage_point_label_anchor(x: float, text: str) -> str:
    """Keep the approximate text width inside the view box."""
    half_width = len(text) * 4
    if x + half_width > _COVERAGE_VIEW_WIDTH - 8:
        return "end"
    if x - half_width < 8:
        return "start"
    return "middle"


def _coverage_week_label_indices(points: list[dict]) -> set[int]:
    """Choose a few week labels so each is at least 90 SVG units from its neighbour."""
    if not points:
        return set()
    chosen = [0]
    for index in range(1, len(points)):
        if points[index]["x"] - points[chosen[-1]]["x"] >= _COVERAGE_MIN_WEEK_LABEL_GAP:
            chosen.append(index)
    last = len(points) - 1
    if chosen[-1] != last:
        if points[last]["x"] - points[chosen[-1]]["x"] >= _COVERAGE_MIN_WEEK_LABEL_GAP:
            chosen.append(last)
        elif (
            len(chosen) > 1
            and points[last]["x"] - points[chosen[-2]]["x"] >= _COVERAGE_MIN_WEEK_LABEL_GAP
        ):
            chosen[-1] = last
    return set(chosen)


def _coverage_chart(inventory_state: str, runs: list[dict] | None, *, now: datetime) -> dict:
    chart = {
        "id": "home-coverage-chart",
        "title": "Coverage warnings by week",
        "description": _COVERAGE_CHART_DESCRIPTION,
        "state": "could_not_check",
        "state_message": "Could not check.",
        "view_box": _COVERAGE_VIEW_BOX,
        "headers": ["Week", "Latest run", "Coverage warnings (count)"],
        "numeric_columns": [2],
        "table_label": "Coverage warnings by week values",
        "rows": [],
        "points": [],
        "segments": [],
        "ticks": [],
        "show_incomplete_key": False,
        "note": _COVERAGE_CHART_NOTE,
        "empty_message": None,
        "plot_left": 60,
        "plot_right": 428,
        "plot_top": 64,
        "plot_bottom": 228,
        "max_value": 1,
    }
    if inventory_state == "not_configured":
        chart["state"] = "not_configured"
        chart["state_message"] = "Add inventory to see these numbers."
        return chart
    if inventory_state == "could_not_check" or runs is None:
        return chart
    if not runs:
        chart["state"] = "no_scan_recorded"
        chart["state_message"] = "No scan recorded in the last 12 weeks."
        return chart

    keys = coverage_week_keys(now)
    by_week = {}
    for row in runs:
        if (
            not isinstance(row, dict)
            or not isinstance(row.get("week"), str)
            or row.get("week") not in keys
            or row.get("status") not in {"completed", "failed"}
            or type(row.get("coverage_unknown_count")) is not int
            or row["coverage_unknown_count"] < 0
            or row["week"] in by_week
        ):
            chart["state"] = "could_not_check"
            chart["state_message"] = "Could not check."
            return chart
        by_week[row["week"]] = row

    counts = [
        by_week[key]["coverage_unknown_count"]
        if key in by_week
        and (
            by_week[key]["status"] == "completed"
            or by_week[key]["coverage_unknown_count"] > 0
        )
        else None
        for key in keys
    ]
    max_value = max((count for count in counts if count is not None), default=0) or 1
    chart["plot_left"] = max(60, 16 + 8 * len(str(max_value)))
    span = chart["plot_bottom"] - chart["plot_top"]
    step = (chart["plot_right"] - chart["plot_left"]) / max(len(keys) - 1, 1)

    points = []
    for index, key in enumerate(keys):
        row = by_week.get(key)
        label, short_label = _coverage_week_label(key)
        point = {
            "week": key,
            "label": label,
            "short_label": short_label,
            "x": round(chart["plot_left"] + step * index, 1),
            "status": row["status"] if row else "missing",
            "count": None,
            "incomplete": False,
            "value_label": None,
            "label_anchor": "middle",
            "show_value_label": False,
            "show_week_label": False,
            "y": None,
        }
        if row is not None and row["status"] == "completed":
            point["count"] = row["coverage_unknown_count"]
            point["value_label"] = str(point["count"])
            point["y"] = round(
                chart["plot_bottom"] - (point["count"] / max_value) * span, 1
            )
        elif row is not None and row["coverage_unknown_count"] > 0:
            point["count"] = row["coverage_unknown_count"]
            point["incomplete"] = True
            point["value_label"] = f"{point['count']} (incomplete run)"
            point["y"] = round(
                chart["plot_bottom"] - (point["count"] / max_value) * span, 1
            )
        elif row is not None:
            point["incomplete"] = True
        if point["value_label"] is not None:
            point["label_anchor"] = _coverage_point_label_anchor(
                point["x"], point["value_label"]
            )
        points.append(point)

    for point in reversed(points):
        if point["count"] is not None:
            point["show_value_label"] = True
            break
    show_incomplete_key = any(
        point["count"] is not None and point["status"] == "failed"
        for point in points
    )

    week_label_indices = _coverage_week_label_indices(points)
    for index, point in enumerate(points):
        point["show_week_label"] = index in week_label_indices

    segments = []
    segment = []
    for point in points:
        if point["count"] is None:
            if len(segment) >= 2:
                segments.append(_coverage_path(segment))
            segment = []
        else:
            segment.append(point)
    if len(segment) >= 2:
        segments.append(_coverage_path(segment))

    for point in points:
        if point["status"] == "completed":
            cells = [point["label"], "Finished", point["count"]]
        elif point["status"] == "failed" and point["count"] is not None:
            cells = [point["label"], "Incomplete", point["value_label"]]
        elif point["status"] == "failed":
            cells = [point["label"], "Incomplete", "Incomplete"]
        else:
            cells = [point["label"], "No scan", "No scan"]
        chart["rows"].append({"label": point["label"], "cells": cells})

    chart.update({
        "state": "available",
        "points": points,
        "segments": segments,
        "ticks": [
            {"value": 0, "y": chart["plot_bottom"]},
            {"value": max_value, "y": chart["plot_top"]},
        ],
        "max_value": max_value,
        "show_incomplete_key": show_incomplete_key,
    })
    return chart


def build_home_context(
    config,
    data: dict,
    watch_store,
    *,
    inventory_configured: bool,
    links: dict[str, str],
    now: datetime | None = None,
) -> dict:
    """Build five Home cards from the existing scan aggregation and Watch rows."""
    now = now or datetime.now(timezone.utc)
    latest = data.get("latest")
    scan_error = bool(data.get("home_scan_error"))
    inventory_source_incomplete = bool(
        data.get("inventory_incomplete") or data.get("inventory_error")
    )
    if not inventory_configured:
        inventory_state = "not_configured"
    elif scan_error or inventory_source_incomplete:
        inventory_state = "could_not_check"
    elif not latest:
        inventory_state = "no_scan_recorded"
    else:
        inventory_state = "available"

    counts = data.get("counts") or {}
    if inventory_state == "available" and any(
        not isinstance(counts.get(key), int) or counts[key] < 0
        for key in ("Affected findings", "Needs review", "Coverage unknown assets")
    ):
        inventory_state = "could_not_check"
    severity_counts = data.get("affected_severity")
    if inventory_state == "available" and (
        not isinstance(severity_counts, dict)
        or any(type(severity_counts.get(key, 0)) is not int or severity_counts.get(key, 0) < 0
               for key, _label, _class_name in _SEVERITY_BANDS)
        or sum(severity_counts.get(key, 0) for key, _label, _class_name in _SEVERITY_BANDS)
        != counts["Affected findings"]
    ):
        inventory_state = "could_not_check"

    scan_stale = bool(latest and data.get("stale"))
    scan_failed = bool(data.get("failed"))
    freshness = ""
    if latest:
        completed = latest.get("completed_at")
        age = _age(completed, now) if completed else None
        if completed:
            freshness = f" Latest scan: {completed}"
            if age:
                freshness += f" ({age} old)"
            freshness += "."
        if scan_stale:
            freshness += " Stale scan data: the scan is over 24 hours old or its time is unknown."
        if scan_failed:
            freshness += " The latest scan needs attention."

    cards = []
    for title, count_key, description, link_key in _INVENTORY_CARDS:
        value = _inventory_card_value(inventory_state, counts, count_key)
        help_text = description
        if inventory_state == "not_configured":
            help_text = "Add inventory to see these numbers."
        elif inventory_state == "no_scan_recorded":
            help_text += " No scan recorded."
        elif inventory_state == "could_not_check":
            help_text = (
                "An inventory source could not be read."
                if inventory_source_incomplete else help_text + " Could not check."
            )
        else:
            help_text += freshness
            if title == "Affected findings" and value == 0:
                help_text += " No affected findings recorded for this inventory."
        if inventory_state == "not_configured":
            value = "Add inventory"
        tone = None
        if inventory_state == "could_not_check" or scan_stale or scan_failed:
            tone = "warning"
        elif value not in (0, "Unknown", "No scan recorded", "Add inventory"):
            tone = "critical" if title == "Affected findings" else "warning"
        cards.append({
            "title": title,
            "value": value,
            "help": help_text,
            "tone": tone,
            "href": links["inventory"] if inventory_source_incomplete else links[link_key],
        })

    if scan_error:
        latest_value = "Unknown"
        latest_help = "The latest stored scan run and the most recent attempt. Could not check."
        latest_tone = "warning"
    elif not latest:
        latest_help = "The latest stored scan run and the most recent attempt."
        attempt = data.get("attempt")
        if attempt and attempt.get("status") == "running":
            latest_value = "Scan in progress"
            latest_tone = "warning"
            latest_help = "No stored scan result yet."
        else:
            latest_value = "No scan recorded"
            latest_tone = None
        if attempt:
            latest_help += (
                f" Latest attempt: {_status_label(attempt.get('status'))}, "
                f"started {attempt.get('started_at') or 'time not recorded'}."
            )
    else:
        latest_value = latest.get("completed_at") or "Unknown"
        latest_help = f"Latest stored scan result: {_status_label(latest.get('status'))}."
        if _attempt_is_distinct(latest, data.get("attempt")):
            attempt = data["attempt"]
            latest_help += (
                f" Latest attempt: {_status_label(attempt.get('status'))}, "
                f"started {attempt.get('started_at') or 'time not recorded'}."
            )
        if scan_stale:
            latest_help += " Stale scan data."
        if scan_failed:
            latest_help += " The latest scan needs attention."
        latest_tone = "warning" if scan_stale or scan_failed else None
    cards.append({
        "title": "Latest scan",
        "value": latest_value,
        "help": latest_help,
        "tone": latest_tone,
        "href": links["scan"],
    })

    if not config.watch.enabled:
        alert_value = "Watch mode is off"
        alert_help = ALERT_DESCRIPTION
        alert_tone = None
    else:
        delivery_state, delivery_counts = _watch_delivery_counts(watch_store)
        if delivery_state == "could_not_check":
            alert_value = "Unknown"
            alert_help = ALERT_DESCRIPTION + " Could not check."
            alert_tone = "warning"
        elif delivery_state == "empty":
            alert_value = "No alert delivery state recorded"
            alert_help = ALERT_DESCRIPTION
            alert_tone = None
        else:
            alert_value = (
                f"Queued {delivery_counts['pending']} · Sending {delivery_counts['sending']} · "
                f"Failed {delivery_counts['failed']} · Unsure {delivery_counts['ambiguous']}"
            )
            alert_help = ALERT_DESCRIPTION + " Gave up is included in failed."
            alert_tone = "warning" if any(delivery_counts.values()) else None
    cards.insert(3, {
        "title": "Alerts waiting or uncertain",
        "value": alert_value,
        "help": alert_help,
        "tone": alert_tone,
        "href": links["alerts"],
    })
    return {
        "cards": cards,
        "secondary": _secondary_metrics(data, inventory_state, freshness=freshness),
        "severity_chart": _severity_chart(data, inventory_state, freshness=freshness),
        "coverage_chart": _coverage_chart(
            inventory_state, data.get("coverage_weeks"), now=now
        ),
        "inventory_state": inventory_state,
        "scan_error": scan_error,
        "inventory_incomplete": inventory_source_incomplete,
    }


def unavailable_home_context(*, inventory_configured: bool, watch_enabled: bool, links: dict[str, str]) -> dict:
    """Render unknown states after a Home context refresh itself failed."""
    cards = []
    for title, _count_key, description, link_key in _INVENTORY_CARDS:
        if not inventory_configured:
            value, help_text = "Add inventory", "Add inventory to see these numbers."
            tone = None
        else:
            value, help_text = "Could not check", f"{description} Could not check."
            tone = "warning"
        cards.append({"title": title, "value": value, "help": help_text,
                      "tone": tone, "href": links.get("inventory", links[link_key])})
    if not watch_enabled:
        alert_value, alert_help, alert_tone = "Watch mode is off", ALERT_DESCRIPTION, None
    else:
        alert_value, alert_help, alert_tone = "Unknown", ALERT_DESCRIPTION + " Could not check.", "warning"
    cards.insert(3, {"title": "Alerts waiting or uncertain", "value": alert_value,
                     "help": alert_help, "tone": alert_tone, "href": links["alerts"]})
    cards.append({"title": "Latest scan", "value": "Unknown",
                  "help": "The latest stored scan run and the most recent attempt. Could not check.",
                  "tone": "warning", "href": links["scan"]})
    return {
        "cards": cards,
        "secondary": [
            {
                "title": title,
                "value": "Add inventory" if not inventory_configured else "Could not check",
                "help": "Add inventory to see this number." if not inventory_configured else "Could not check.",
            }
            for title, _count_key, _description in _SECONDARY_CARDS
        ],
        "severity_chart": _severity_chart(
            {}, "not_configured" if not inventory_configured else "could_not_check", freshness=""
        ),
        "coverage_chart": _coverage_chart(
            "not_configured" if not inventory_configured else "could_not_check",
            None,
            now=datetime.now(timezone.utc),
        ),
        "inventory_state": "not_configured" if not inventory_configured else "could_not_check",
        "scan_error": True,
    }
