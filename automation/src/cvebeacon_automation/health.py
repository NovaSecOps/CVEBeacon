"""Operational state contains categories and timestamps, never vulnerability truth."""

from datetime import datetime, timezone
from pathlib import Path

from .common import AutomationError, identifier, read_json, write_json


def status(state_dir: Path) -> dict:
    filename = state_dir / "health.json"
    if not filename.exists():
        return {"version": 1, "status": "never_run"}
    value = read_json(filename)
    if (not isinstance(value, dict) or type(value.get("version")) is not int or value["version"] != 1
            or value.get("status") not in {"never_run", "running", "operational", "coverage_warning", "degraded", "failed", "skipped_locked", "interrupted"}
            or type(value.get("consecutive_failures", 0)) is not int
            or not 0 <= value.get("consecutive_failures", 0) <= 10**9):
        raise AutomationError("invalid_automation_health")
    sources = value.get("sources", {})
    if not isinstance(sources, dict) or len(sources) > 128:
        raise AutomationError("invalid_automation_health")
    for name, entry in sources.items():
        identifier(name)
        if not isinstance(entry, dict):
            raise AutomationError("invalid_automation_health")
    return value


def report(state_dir: Path, *, max_age_seconds: int | None = None) -> dict:
    """Summarize the saved run without changing its outcome or the state file."""
    if max_age_seconds is not None and max_age_seconds <= 0:
        raise AutomationError("invalid_max_age_seconds")
    value = status(state_dir)
    sources = value.get("sources", {})
    partial = sorted(name for name, entry in sources.items()
                     if entry.get("snapshot_status", entry.get("status")) == "partial")
    unavailable = sorted(name for name, entry in sources.items()
                         if entry.get("status") == "stale_missing_or_invalid")
    age = None
    freshness = "unknown"
    if value.get("ended_at"):
        try:
            ended = datetime.fromisoformat(value["ended_at"])
            elapsed = (datetime.now(timezone.utc) - ended).total_seconds()
        except (ValueError, TypeError, OverflowError):
            freshness = "invalid"
        else:
            if elapsed < 0:
                freshness = "future"
            else:
                age = int(elapsed)
                freshness = "unchecked" if max_age_seconds is None else (
                    "stale" if elapsed > max_age_seconds else "fresh")
    needs_attention = (value["status"] != "operational" or bool(partial or unavailable)
                       or freshness not in ("fresh", "unchecked"))
    return dict(value, age_seconds=age, freshness=freshness, partial_sources=partial,
                unavailable_sources=unavailable, needs_attention=needs_attention)


def save(state_dir: Path, value: dict):
    write_json(state_dir / "health.json", value)
