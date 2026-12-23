"""Pure parser helpers for source adapters."""

from __future__ import annotations

import re
import math
from functools import wraps
from datetime import datetime, timezone
from typing import Any, Iterator

from ..models import HealthStatus, SourceHealth, Vulnerability

CVE_PATTERN = re.compile(r"^CVE-(1999|2[0-9]{3})-[0-9]{4,19}$")


def cve_id(value: Any) -> str | None:
    text = str(value or "").strip().upper()
    return text if CVE_PATTERN.fullmatch(text) else None


def cve_ids(vulnerability: Vulnerability) -> tuple[str, ...]:
    """Canonical lookup keys without changing the source's advisory names or aliases."""
    return tuple(sorted({key for value in vulnerability.identifiers if (key := cve_id(value))}))


def as_float(value: Any) -> float | None:
    try:
        number = float(value) if value not in (None, "") else None
        return number if number is not None and math.isfinite(number) else None
    except (TypeError, ValueError, OverflowError):
        return None


CVSS_VERSIONS = ("4.0", "3.1", "3.0", "2.0")


def _metrics(source: str, details: dict) -> Iterator[tuple[str | None, Any, dict]]:
    metrics = details.get("metrics")
    if source == "nvd" and isinstance(metrics, dict):
        # NVD reports the preferred entry first, even when a later score is higher.
        for key, version in zip(("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"), CVSS_VERSIONS):
            entries = metrics.get(key)
            if entries:
                if isinstance(entries, list) and isinstance(entries[0], dict):
                    yield version, entries[0].get("cvssData"), {"metrics": {key: [entries[0]]}}
                break
    elif source == "cve_list" and isinstance(metrics, list):
        for metric in metrics:
            if isinstance(metric, dict):
                for version in CVSS_VERSIONS:
                    key = "cvssV" + version.replace(".", "_")
                    if key in metric:
                        yield version, metric[key], {"metrics": [{key: metric[key]}], "provider": details.get("provider")}
    elif source == "euvd" and isinstance(details.get("cvss"), dict):
        yield None, details["cvss"], {"cvss": details["cvss"], "euvd_id": details.get("euvd_id")}


def cvss_metrics(source: str, details: dict, *, strict: bool = False) -> Iterator[tuple[tuple[float, str | None, str | None], dict]]:
    """Parse selectable scores and their evidence without the applicability claims."""
    for expected, data, evidence in _metrics(source, details):
        if not isinstance(data, dict):
            continue
        score = data.get("baseScore")
        version = data.get("baseScoreVersion" if source == "euvd" else "version")
        vector = data.get("baseScoreVector" if source == "euvd" else "vectorString")
        if type(score) not in (int, float) or not 0 <= score <= 10:
            continue
        if version is not None and not isinstance(version, str):
            continue
        if vector is not None and not isinstance(vector, str):
            continue
        if strict:
            if version not in CVSS_VERSIONS or (expected and version != expected):
                continue
            if vector and vector.startswith("CVSS:") and vector.partition("/")[0] != f"CVSS:{version}":
                continue
        yield (float(score), vector, version or None), evidence


def best_cvss(source: str, details: dict) -> tuple[float | None, str | None, str | None]:
    return max((claim for claim, _ in cvss_metrics(source, details)),
               key=lambda claim: claim[0], default=(None, None, None))


def source_payload(source: str):
    """Translate invalid nested upstream data into an isolated source failure."""
    def decorate(function):
        @wraps(function)
        def checked(*args, **kwargs):
            from ..errors import SourceError
            try:
                return function(*args, **kwargs)
            except (AttributeError, TypeError, ValueError, KeyError, IndexError) as exc:
                raise SourceError(source, "source returned malformed structured data") from exc
        return checked
    return decorate


def now_health(source: str, status: HealthStatus, message: str) -> SourceHealth:
    return SourceHealth(source, status, datetime.now(timezone.utc), message)
