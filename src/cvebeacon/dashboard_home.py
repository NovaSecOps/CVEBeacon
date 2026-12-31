"""Derived Home KPI context and its short-lived per-application cache."""

from __future__ import annotations

from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
import sqlite3
import stat
from threading import RLock
import time

from .alert_groups import risk
from .errors import CVEBeaconError
from .inventory import configured_manifest_path
from .notifications import configured_channels
from .state import coverage_week_keys
from .watch.reported import NOTICE_KINDS
from .watch.store import DELIVERY_MAX_ATTEMPTS, DELIVERY_STATE_SQL

HOME_CACHE_EXTENSION = "dashboard_home_metrics_cache"
HOME_CACHE_SECONDS = 30
_DELIVERY_ORDER = ("failed", "given_up", "ambiguous", "sending", "pending", "sent", "accepted")

_INVENTORY_CARDS = (
    (
        "Affected findings",
        "Affected findings",
        "",
        "findings",
    ),
    (
        "Findings needing review",
        "Needs review",
        "",
        "review",
    ),
    (
        "Assets with unknown coverage",
        "Coverage unknown assets",
        "Includes searches with no results. Coverage marked Needs review counts separately.",
        "coverage",
    ),
)

_KEV_UNIT = "Each primary CVE ID counts once. A match can come from an alias."
_KEV_FILTERS = {"CISA KEV CVEs": "cisa", "EU KEV CVEs": "eu", "VulnCheck KEV CVEs": "vulncheck"}
_SECONDARY_CARDS = (
    ("Assets", "Assets", "Software and systems in your inventory."),
    ("Assets needing coverage review", "Assets needing coverage review",
     "Counts assets whose scan coverage needs review. Individual findings can also need review."),
    ("CISA KEV CVEs", "CISA KEV CVEs", "On the US government list of known exploited flaws. " + _KEV_UNIT),
    ("EU KEV CVEs", "EU KEV CVEs", "On the European list of known exploited flaws. " + _KEV_UNIT),
)
_VULNCHECK_CARD = (
    "VulnCheck KEV CVEs",
    "VulnCheck KEV CVEs",
    "On the VulnCheck list of known exploited flaws. " + _KEV_UNIT,
)

_SEVERITY_BANDS = (
    ("critical", "Critical", "home-chart-bar-critical"),
    ("high", "High", "home-chart-bar-high"),
    ("medium", "Medium", "home-chart-bar-medium"),
    ("low", "Low", "home-chart-bar-low"),
    ("none", "None", "home-chart-bar-none"),
    ("unknown", "Unknown score", "home-chart-bar-unknown"),
)


class Attention:
    """Keep only three links while the dashboard counts the full inventory."""

    def __init__(self, *, vulncheck, cvedb):
        self.vulncheck = vulncheck
        self.cvedb = cvedb
        self.count = 0
        self.affected = 0
        self.items = []

    def add(self, row, observation):
        self.count += 1
        finding = row["finding"]
        vuln = finding["vulnerability"]
        exploited, score = risk(vuln, vulncheck=self.vulncheck, cvedb=self.cvedb)
        affected = finding["applicability"] == "affected"
        self.affected += affected
        rank = affected, exploited, score, observation == "latest"
        if len(self.items) == 3 and rank <= self.items[-1]["rank"]:
            return
        self.items.append({
            "rank": rank, "asset": finding["asset"], "status": finding["applicability"],
            "advisory": vuln.get("advisory_id") or vuln["cve_id"], "score": score,
            "exploited": exploited, "observation": observation,
        })
        self.items.sort(key=lambda item: item["rank"], reverse=True)
        self.items = self.items[:3]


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
            if callable(key) and key() != key_value:
                return value
            self._key = key_value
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
            # Closing the last SQLite connection can remove an empty WAL.
            # No transaction was lost or added in that case.
            if candidate != path and not details.st_size:
                stamps.append(None)
                continue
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
        _path_fingerprint(getattr(config, "config_path", None)),
        str(config.watch.database),
        _path_fingerprint(config.watch.database),
        bool(config.watch.enabled),
        _path_fingerprint(inventory_path),
        _path_fingerprint(configured_manifest_path(inventory)),
        inventory_settings,
        _directory_fingerprint(managed_directory),
        _directory_fingerprint(snapshot_directory) if inventory and inventory.web_snapshots else (),
        bool(config.vulncheck_active()),
        bool(config.cvedb_active()),
    )


def age(timestamp: str, now: datetime) -> str | None:
    try:
        parsed = datetime.fromisoformat(timestamp)
    except (TypeError, ValueError):
        return None
    if parsed.tzinfo is None:
        return None
    seconds = (now - parsed.astimezone(timezone.utc)).total_seconds()
    if seconds < 0:
        return None
    for unit, size in (("day", 86400), ("hour", 3600), ("minute", 60)):
        if seconds >= size:
            count = int(seconds // size)
            return f"{count} {unit}{'s' if count != 1 else ''}"
    return "less than a minute"


def _delivery_order(row: dict) -> int:
    state = row["state"]
    return _DELIVERY_ORDER.index(state) if state in _DELIVERY_ORDER else len(_DELIVERY_ORDER)


def _watch_delivery_counts(store) -> list[dict] | None:
    """Count alert deliveries by channel, excluding report and withdrawal notices."""
    db = None
    try:
        db = store._connect_readonly()
        rows = db.execute(
            f"SELECT d.channel, {DELIVERY_STATE_SQL} AS state, COUNT(*) AS count, MAX(d.updated_at) AS updated_at "
            "FROM watch_delivery d JOIN watch_event e ON e.id=d.event_id "
            "WHERE e.kind NOT IN (?, ?) GROUP BY d.channel, state",
            (DELIVERY_MAX_ATTEMPTS, *NOTICE_KINDS),
        )
        return sorted((dict(row) for row in rows), key=_delivery_order)
    except (CVEBeaconError, OSError, sqlite3.Error, ValueError):
        return None
    finally:
        if db is not None:
            db.close()


def _secondary_metrics(data: dict, inventory_state: str) -> list[dict]:
    counts = data.get("counts") or {}
    cards = list(_SECONDARY_CARDS)
    if data.get("vulncheck_on") and "VulnCheck KEV CVEs" in counts:
        cards.append(_VULNCHECK_CARD)
    result = []
    for title, count_key, description in cards:
        value = counts.get(count_key)
        if inventory_state == "could_not_check" or type(value) is not int or value < 0:
            value = "Could not check"
        elif title != "Assets" and (inventory_state == "no_scan_recorded"
                                    or inventory_state == "uncertain" and not value):
            value = "Not known"
        linked = _KEV_FILTERS.get(count_key) if isinstance(value, int) and value else None
        if linked:
            if value == 1:
                title = title.removesuffix("s")
            assets = data["kev_assets"][linked]
            observations = data["kev_observations"][linked]
            # The split only matters when the latest scan did not confirm every finding.
            split = " · ".join(f"{observations[name]} {name}" for name in ("latest", "retained", "incomplete")
                               if observations[name]) if observations["retained"] or observations["incomplete"] else ""
            description = (f"{assets} affected asset{'s' if assets != 1 else ''}. "
                           f"{f'Affected findings · {split}. ' if split else ''}{description}")
        if isinstance(value, int) and count_key in data.get("kev_unknown", {}):
            description = f"listed · {data['kev_unknown'][count_key]} unknown. {description}"
        result.append({"title": title, "help": description, "value": value, "filter": linked})
    return result


def _severity_chart(data: dict, inventory_state: str) -> dict:
    chart = {
        "id": "home-severity-chart",
        "title": "Affected findings by severity",
        "description": (
            "Horizontal bars show CVSS severity bands for findings marked affected in the current inventory. "
            "Critical is 9 and above, High is 7 and above, Medium is 4 and above, Low is above 0, "
            "None is 0, and Unknown score means no score. Values are counts of findings."
        ),
        "state": inventory_state,
        "state_message": "Could not check.",
        "category_label": "Severity",
        "value_label": "Affected findings (count)",
        "view_box": "0 0 420 310",
        "headers": ["Severity band", "Affected findings (count)"],
        "table_label": "Affected findings by severity values",
        "rows": [],
        "empty_message": None,
        "note": None,
    }
    counts = data.get("affected_severity") or {}
    if inventory_state == "uncertain" and not any(counts.values()):
        chart["state_message"] = "Current severity counts are not known."
        return chart
    if inventory_state not in ("available", "uncertain"):
        return chart
    chart["state"] = "available"
    chart["note"] = ("For assets in the current inventory." if inventory_state == "available"
                     else "From the last stored result. It may be incomplete.")
    for key, label, css_class in _SEVERITY_BANDS:
        value = counts.get(key, 0)
        chart["rows"].append({
            "label": label,
            "value": value,
            "css_class": css_class,
            "cells": [label, "Not known" if inventory_state == "uncertain" and not value else value],
        })
    if not any(row["value"] for row in chart["rows"]):
        chart["empty_message"] = "No affected findings recorded for this inventory."
    chart["max_value"] = max((row["value"] for row in chart["rows"]), default=0) or 1
    return chart


_COVERAGE_CHART_DESCRIPTION = (
    "Each point is the latest scan recorded in that week; the count includes assets marked "
    "needs review or coverage unknown. A completed run plots its count with a solid marker. A failed "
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
    """Build Home from the existing scan aggregation and Watch delivery totals."""
    now = now or datetime.now(timezone.utc)
    latest = data.get("latest")
    scan_error = bool(data.get("home_scan_error"))
    inventory_source_incomplete = bool(
        data.get("inventory_incomplete") or data.get("inventory_error")
    )
    if not inventory_configured:
        inventory_state = "not_configured"
    elif scan_error or inventory_source_incomplete or data.get("findings_incomplete"):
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

    if inventory_state == "available" and (data.get("stale") or data.get("failed")):
        # Known findings stay visible. A zero is no longer evidence of anything.
        inventory_state = "uncertain"

    cards = []
    if inventory_configured:
        for title, count_key, description, link_key in _INVENTORY_CARDS:
            value = counts.get(count_key) if inventory_state in ("available", "uncertain") else None
            if inventory_state == "uncertain":
                value = value or None
            tone = None if value == 0 else "warning"
            if value is None:
                value = "Could not check" if inventory_state == "could_not_check" else "Not known"
            elif title == "Affected findings":
                if value:
                    tone = "critical"
                else:
                    description = "No affected findings recorded for this inventory."
            cards.append({
                "title": title, "value": value, "help": description, "tone": tone,
                "href": links["inventory"] if inventory_source_incomplete else links[link_key],
                "observations": data.get("observations", {}).get(
                    {"findings": "affected", "review": "needs_review"}.get(link_key)
                ) if isinstance(value, int) and value else None,
            })

    watch_counts = _watch_delivery_counts(watch_store) if config.watch.enabled else None
    scan_counts = sorted(data.get("delivery_counts", ()), key=_delivery_order)
    watch_channels = {channel.name for channel in config.watch.channels if channel.enabled}
    failures = ((row["updated_at"], kind, row["state"])
                for kind, rows, enabled in (("Scan", scan_counts, configured_channels(config)),
                                            ("Watch", watch_counts or (), watch_channels))
                for row in rows if row["channel"] in enabled and row["state"] in {"failed", "given_up"})
    failure = max(failures, default=None)
    cards.append(_watch_card(config.watch.enabled, watch_counts, links["alerts"]))
    success = data.get("successful")
    return {
        "cards": cards,
        "success_age": age(success["completed_at"], now) if success else None,
        "secondary": _secondary_metrics(data, inventory_state),
        "severity_chart": _severity_chart(data, inventory_state),
        "coverage_chart": _coverage_chart(
            inventory_state, data.get("coverage_weeks"), now=now
        ),
        "inventory_state": inventory_state,
        "scan_error": scan_error,
        "watch_enabled": config.watch.enabled,
        "watch_counts": watch_counts,
        "scan_counts": scan_counts,
        "failure": failure if failure and age(failure[0], now) else None,
        "recent_failures": Counter(row["channel"] for row in data.get("deliveries", ())
                                   if row["state"] == "failed" and not row.get("summary")),
    }


def _watch_card(enabled: bool, rows: list[dict] | None, href: str) -> dict:
    value = "Watch mode is off"
    help_text = "CVE watch alerts across all clients."
    tone = None
    if enabled and rows is None:
        value, tone = "Not known", "warning"
    elif enabled and not rows:
        value = "No alert delivery state recorded"
    elif rows:
        value = sum(row["count"] for row in rows if row["state"] != "sent")
        tone = "warning" if value else None
        help_text = "Failed, waiting or uncertain across all clients."
    return {"title": "Watch deliveries needing attention", "value": value,
            "help": help_text, "tone": tone, "href": href}


def unavailable_home_context(*, inventory_configured: bool, watch_enabled: bool, links: dict[str, str]) -> dict:
    """Render unknown states after a Home context refresh itself failed."""
    cards = [
        {"title": title, "value": "Could not check", "help": description,
         "tone": "warning", "href": links.get("inventory", links[link_key])}
        for title, _count_key, description, link_key in _INVENTORY_CARDS if inventory_configured
    ]
    cards.append(_watch_card(watch_enabled, None, links["alerts"]))
    return {
        "cards": cards,
        "secondary": _secondary_metrics({}, "could_not_check"),
        "severity_chart": _severity_chart({}, "could_not_check"),
        "coverage_chart": _coverage_chart("could_not_check", None, now=datetime.now(timezone.utc)),
        "inventory_state": "could_not_check",
        "scan_error": True,
        "watch_enabled": watch_enabled,
        "watch_counts": None,
    }
