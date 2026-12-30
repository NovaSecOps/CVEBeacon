"""Transactional SQLite monitoring history and per-channel delivery state."""

from __future__ import annotations

import hashlib
import json
import sqlite3
import stat
import uuid
from contextlib import closing, contextmanager, nullcontext
from datetime import datetime, timedelta, timezone
from functools import lru_cache
from itertools import groupby, islice
from pathlib import Path
from typing import Collection, Iterator, Sequence

from . import restore_marker
from .alert_groups import VersionSummary, risk, version_group
from .errors import StateError
from .finding_decisions import KEV, binding, decision_identity, review_observation
from .identity import validate_client_name
from .models import Applicability, Asset, Finding, HealthStatus, QueryResult, Vulnerability, display_finding, score_or_none
from .optional_sources import (
    CVEDB_FIELDS,
    CVEDB_ONLY_REASON,
    OPTIONAL_SOURCES,
    lookup_failed,
    VULNCHECK_FIELDS,
    is_cvedb_only,
)
from .reconcile import CVSS_CONFLICT
from .sources.common import cve_id, cvss_metrics
from .watch.directories import ensure_private_directory
from .watch.reported import format_timestamp

SCHEMA_VERSION = 3
INTERRUPTED_SCAN = "Scan interrupted. Completion time records when the interruption was detected."
COVERAGE_WEEKS = 12
RECENT_ROW_LIMIT = 2_000
_RECENT_VULN_FIELDS = ("cve_id", "cvss_score", "cisa_kev", "eu_kev", "vulncheck_kev", "shodan_cvedb_kev")
_EVENT_FIELDS = _RECENT_VULN_FIELDS + ("advisory_id", "aliases", "source_ids")


def _recent_payload(fields):
    paths = ", ".join(f"'$.vulnerability.{name}'" for name in fields)
    return f"json_extract(e.payload_json, '$.asset', '$.applicability', '$.reason', {paths})"


def _timestamp() -> str:
    return datetime.now(timezone.utc).isoformat()


def scan_clock_warning(completed: str | None, now: datetime) -> str | None:
    try:
        if completed and datetime.fromisoformat(completed) > now:
            stamp = format_timestamp(completed, seconds=True)
            return (f"The clock was wrong. A scan is dated {stamp}. "
                    "Home and Findings won't show newer scans until a scan is saved at or after that time.")
    except (TypeError, ValueError, OverflowError):
        pass
    return None


def _utc(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def _coverage_week_start(value: datetime) -> datetime:
    value = _utc(value)
    return (value - timedelta(days=value.weekday())).replace(
        hour=0, minute=0, second=0, microsecond=0
    )


def coverage_week_keys(now: datetime | None = None) -> list[str]:
    """Return the Monday dates of the rolling coverage window, oldest first."""
    start = _coverage_week_start(now or datetime.now(timezone.utc))
    return [
        (start - timedelta(weeks=offset)).date().isoformat()
        for offset in range(COVERAGE_WEEKS - 1, -1, -1)
    ]


def material_fingerprint(finding: Finding) -> str:
    """Hash fields that should produce an alert; EPSS and timestamp churn are excluded."""
    return _payload_fingerprint(finding.to_dict())


SNAPSHOT_PARTS = frozenset({"findings", "assets", "health", "events", "deliveries"})
STORED_FINDING_ERROR = "Could not read a stored finding. Other findings were scanned. Check the monitoring database."
ASSET_WARNINGS = "Scan completed with asset coverage warnings."
OPTIONAL_WARNINGS = "Scan completed with optional source warnings."
# When extending Asset, accept the preceding field set here as well as the new one.
_ASSET_FIELDS = frozenset(Asset.__dataclass_fields__)
_LEGACY_ASSET_FIELDS = {"asset_id", "vendor", "product", "version"}
_APPLICABILITIES = frozenset(item.value for item in Applicability)
_CVSS_FIELDS = ("cvss_score", "cvss_vector", "cvss_version")
# Keep only filter, count and sort fields in memory across the whole list.
_SUMMARY_FLAGS = ("cisa_kev", "eu_kev", "vulncheck_kev", "shodan_cvedb_kev")
_SUMMARY_FIELDS = ("cve_id", "advisory_id", "aliases", "source_ids", "cvss_score") + _SUMMARY_FLAGS
_SUMMARY_PAYLOAD = (
    "CASE WHEN json_valid(payload_json) THEN json_quote(json_extract(payload_json, '$.asset')) END AS asset, "
    "CASE WHEN json_valid(payload_json) THEN json_extract(payload_json, "
    "'$.applicability', '$.reason', '$.conflicts', {paths}) END"
).format(paths=", ".join(f"'$.vulnerability.{key}'" for key in _SUMMARY_FIELDS))
_compact_json = json.JSONEncoder(sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode
_stored_json = json.JSONEncoder(sort_keys=True, ensure_ascii=False).encode


def _strings(value) -> bool:
    return isinstance(value, list) and (not value or all(isinstance(item, str) for item in value))


def _valid_asset(asset) -> bool:
    # Schema 2 stored only product identity, before package and client fields.
    return (isinstance(asset, dict) and bool(asset.get("asset_id"))
            and asset.keys() in (_ASSET_FIELDS, _LEGACY_ASSET_FIELDS)
            and all(isinstance(v, str) for v in asset.values()))


def _valid_summary(finding: dict, legacy: bool) -> bool:
    if (not isinstance(finding.get("applicability"), str) or finding["applicability"] not in _APPLICABILITIES
            or not isinstance(finding.get("reason"), str)):
        return False
    vuln = finding.get("vulnerability")
    if not isinstance(vuln, dict) or "cve_id" not in vuln or not (vuln.get("advisory_id") or vuln["cve_id"]):
        return False
    if not legacy and not isinstance(vuln.get("advisory_id"), str):
        return False
    for key in ("aliases", "source_ids"):
        if (not legacy or key in vuln) and not _strings(vuln.get(key)):
            return False
    return ((vuln["cve_id"] is None or isinstance(vuln["cve_id"], str))
            and (vuln.get("advisory_id") is None or isinstance(vuln["advisory_id"], str)))


def _decode(encoded):
    try:
        return json.loads(encoded)
    except (ValueError, TypeError, RecursionError):
        return None


def _valid_details(finding):
    return (isinstance(finding["vulnerability"].get("rejected"), bool)
            and isinstance(finding.get("confidence"), str) and _strings(finding.get("conflicts"))
            and isinstance(finding.get("evidence"), list)
            and all(isinstance(item, dict) and isinstance(item.get("details"), dict)
                    and all(isinstance(item.get(k), str) for k in ("source", "role", "statement", "retrieved_at"))
                    for item in finding["evidence"]))


def _stored_finding(encoded: str, *, keep_private: bool = False, review=None) -> dict | None:
    """Validate the usable structure without changing the observation or its fingerprint."""
    finding = _decode(encoded)
    if (not isinstance(finding, dict) or not _valid_asset(finding.get("asset"))
            or not _valid_summary(finding, finding["asset"].keys() == _LEGACY_ASSET_FIELDS)
            or not _valid_details(finding)):
        return None
    if "package_groups" in finding:
        groups = finding["package_groups"]
        vuln = finding["vulnerability"]
        names = {vuln["cve_id"], *vuln.get("aliases", ()), *vuln.get("source_ids", ())}
        if (not isinstance(groups, list) or not all(_strings(group) for group in groups)
                or {name for group in groups for name in group} != names - {None}):
            return None
    finding.pop("_negative", None)
    if not keep_private:
        finding.pop("_outage", None)
        unanswered = finding.pop("_unanswered", [])
        if review is not None:
            review["unanswered"] = unanswered if _strings(unanswered) else KEV
    return finding


def _display_finding(encoded: str, review=None) -> dict | None:
    finding = _stored_finding(encoded, review=review)
    if finding is None:
        return None
    score = finding["vulnerability"].get("cvss_score")
    if score is not None and score_or_none(score) is None:
        finding["invalid_score"] = True
    return display_finding(finding)


def _list_summary(encoded, legacy):
    if not (values := _decode(encoded)):
        return None
    vuln = {k: v for k, v in zip(_SUMMARY_FIELDS, values[3:]) if v is not None or k == "cve_id"}
    finding = {"applicability": values[0], "reason": values[1], "conflicts": values[2] or (),
               "vulnerability": vuln}
    if not _valid_summary(finding, legacy):
        return None
    # Most findings have no additional identifiers. Avoid keeping empty lists per row.
    for key in ("aliases", "source_ids"):
        if not vuln.get(key):
            vuln[key] = ()
    vuln["cvss_score"] = score_or_none(vuln.get("cvss_score"))
    for key in _SUMMARY_FLAGS:
        if key in vuln and not isinstance(vuln[key], bool):
            vuln[key] = None
    return finding


def _list_finding(encoded, asset):
    if asset is not None and (summary := _list_summary(encoded, asset.keys() == _LEGACY_ASSET_FIELDS)):
        return dict(summary, asset=asset)
    return None


def _payload_fingerprint(finding: dict) -> str:
    vulnerability = finding["vulnerability"]
    package_finding = any(item["source"] == "osv" for item in finding["evidence"])
    evidence = set()
    for item in finding["evidence"]:
        if item["role"] == "cve_enrichment" or (package_finding and item["source"] == "euvd"):
            continue
        details = {key: item["details"][key] for key in (
            "state", "affected", "products", "sources", "configurations", "severity"
        ) if item["details"].get(key) is not None}
        if details:
            evidence.add((item["source"], item["role"], _compact_json(_canonical(details))))
    value = {
        "cve_id": vulnerability.get("advisory_id") or vulnerability.get("cve_id"),
        "applicability": finding["applicability"],
        "rejected": vulnerability["rejected"],
        "cvss": [vulnerability.get(key) for key in _CVSS_FIELDS],
        "kev": [vulnerability.get(key) for key in ("cisa_kev", "eu_kev")],
        "evidence": sorted(evidence),
        "conflicts": sorted(finding["conflicts"]),
    }
    encoded = _compact_json(value)
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()


def _other_cve(names, identifiers: set[str]) -> bool:
    return any(name.upper().startswith("CVE-") and name not in identifiers for name in names)


def _link_owner(db, asset_id: str, primary: str) -> str | None:
    """Say which CVE of a product may use this saved advisory. None means any, empty means none.

    One advisory can join several CVEs of a package, but each is its own finding
    once the asset is a product. A product finding that was saved under another
    CVE because of such a link moves to its own.
    """
    cves = {row[0] for row in db.execute("SELECT alias FROM advisory_aliases WHERE asset_id=? AND primary_id=?"
                                         " AND alias LIKE 'CVE-%' AND alias<>primary_id", (asset_id, primary))}
    row = db.execute("SELECT payload_json FROM current_findings WHERE asset_id=? AND cve_id=?",
                     (asset_id, primary)).fetchone()
    saved = _stored_finding(row[0], keep_private=True) if row else None
    if saved is None:
        return None
    vulnerability = saved["vulnerability"]
    cve = vulnerability.get("cve_id") or ""
    if any(saved["asset"].get(key) for key in ("purl", "ecosystem", "commit")):
        names = {cve, *vulnerability.get("aliases", ()), *vulnerability.get("source_ids", ())}
        return "" if len(cves | {name for name in names if name.upper().startswith("CVE-")}) > 1 else None
    if not primary.upper().startswith("CVE-"):
        return cve if len(cves) > 1 else None
    if cve in cves:
        vulnerability["advisory_id"] = cve
        # An older row of this CVE was hidden by the link. Keep only its earlier date.
        db.execute("UPDATE OR REPLACE current_findings SET cve_id=?,fingerprint=?,payload_json=?,"
                   "first_seen=(SELECT MIN(first_seen) FROM current_findings WHERE asset_id=? AND cve_id IN (?,?))"
                   " WHERE asset_id=? AND cve_id=?",
                   (cve, _payload_fingerprint(saved), json.dumps(saved, sort_keys=True, ensure_ascii=False),
                    asset_id, primary, cve, asset_id, primary))
        db.execute("UPDATE advisory_aliases SET primary_id=? WHERE asset_id=? AND alias=?", (cve, asset_id, cve))
    return None


def _canonical(value):
    if isinstance(value, dict):
        return {key: _canonical(item) for key, item in value.items()}
    if isinstance(value, list):
        return sorted((_canonical(item) for item in value), key=lambda item: json.dumps(item, sort_keys=True))
    return value


_LISTS = {"cisa_kev", "eu_kev"}


def _alert_facts(finding: dict) -> tuple:
    vuln = finding["vulnerability"]
    return (finding["applicability"], vuln["rejected"], vuln.get("cvss_score"), vuln.get("cvss_version"),
            vuln.get("cisa_kev") is True, vuln.get("eu_kev") is True)


def _material_change(old: dict, current: dict, fingerprint: str) -> bool:
    # Older CVE List records stored an empty version. Package fingerprints
    # also used to include enrichment claims.
    old_vuln = old["vulnerability"]
    if (score_or_none(old_vuln.get("cvss_score")) is None
            and all(current["vulnerability"].get(k) is None for k in _CVSS_FIELDS)):
        old_vuln.update(dict.fromkeys(_CVSS_FIELDS))
    elif old_vuln.get("cvss_version") == "":
        old_vuln["cvss_version"] = None
    if old.get("_outage") and Asset(**old["asset"]).target_key == Asset(**current["asset"]).target_key:
        return _alert_facts(old) != _alert_facts(current)
    return _payload_fingerprint(old) != fingerprint


def _higher_score(previous: dict, current: dict, health: dict) -> list[dict]:
    """Verify a rise against the stored CVSS version and keep its evidence."""
    old, new = previous["vulnerability"], current["vulnerability"]
    selected = tuple(new[key] for key in _CVSS_FIELDS)
    prior = old.get("cvss_score")
    if prior is not None and score_or_none(prior) is None:
        return []
    available = [item for item in current["evidence"]
                 if health.get(item["source"]) not in {HealthStatus.FAILED, HealthStatus.DISABLED}]
    if prior is not None and selected[2] != old.get("cvss_version"):
        comparable = (claim for item in available
                      for claim, _ in cvss_metrics(item["source"], item["details"], strict=True)
                      if claim[2] == old.get("cvss_version"))
        selected = max(comparable, key=lambda claim: claim[0], default=(None, None, None))
        new.update(zip(_CVSS_FIELDS, selected))
    score = selected[0]
    if score_or_none(score) is None or score <= (prior or 0):
        return []

    # A truncated search can still supply an exact metric for this CVE.
    disagreement = CVSS_CONFLICT in current["conflicts"]
    evidence = []
    matched = False
    for item in available:
        source = item["source"]
        details = None
        for claim, fields in cvss_metrics(source, item["details"], strict=True):
            if claim == selected:
                matched = True
            elif not disagreement:
                continue
            if details is None:
                details = fields
            else:
                details["metrics"].extend(fields["metrics"])
        if details:
            evidence.append({**item, "role": "cvss", "statement": "Reported CVSS base score", "details": details})
            if not disagreement:
                break
    return evidence if matched else []


def _retain_package_names(saved: dict, other: dict) -> None:
    """Keep same-target aliases and their groups together across a partial OSV answer."""
    if "package_groups" in saved or "package_groups" in other:
        from .package_query import retained_groups
        saved["package_groups"] = retained_groups(saved, other)
    target, extra = saved["vulnerability"], other["vulnerability"]
    target["cve_id"] = target["cve_id"] or extra["cve_id"]
    target["source_ids"] = sorted(set(target.get("source_ids", ())) | set(extra.get("source_ids", ())))
    aliases = set(target.get("aliases", ())) | set(extra.get("aliases", ())) | {extra["cve_id"]}
    target["aliases"] = sorted(aliases - {None, target["cve_id"]})


def _newer_epss(old: dict, new: dict, item: dict) -> bool:
    """Match the dated product score to its evidence before replacing either."""
    if not new["cve_id"] or old["cve_id"] != new["cve_id"] or item["role"] != "predictive_enrichment":
        return False
    # The EPSS adapter validates dates and Finding.to_dict writes ISO calendar dates.
    prior, stamp = old.get("epss_date"), new.get("epss_date")
    if not isinstance(stamp, str) or not stamp:
        return False
    if prior is not None and (not isinstance(prior, str) or stamp <= prior):
        return False
    score = score_or_none(new.get("epss_score"), 1)
    percentile = score_or_none(new.get("epss_percentile"), 1)
    details = item["details"]
    return (score is not None and percentile is not None
            and details.get("cve_id", new["cve_id"]) == new["cve_id"]
            and details.get("score_date") == stamp
            and details.get("score") == score and details.get("percentile") == percentile)


def _keep_newer_epss(previous: dict, current: dict, asset: Asset) -> str | None:
    """Keep the freshest verified score but preserve the scan's own answer for export."""
    old, new = previous["vulnerability"], current["vulnerability"]
    if (not new["epss_date"] or asset.identity_path not in {"product", "cpe"}
            or new["epss_date"] == old.get("epss_date")):
        return None
    for item in previous["evidence"]:
        if item["source"] == "epss" and _newer_epss(new, old, item):
            if Asset(**previous["asset"]).target_key != asset.target_key:
                return None
            answer = _stored_json(current)
            for key in ("epss_score", "epss_percentile", "epss_date"):
                new[key] = old[key]
            current["evidence"] = [e for e in current["evidence"] if e["source"] != "epss"] + [item]
            return answer
    return None


def _refresh_risk(previous: dict, current: dict, health: dict) -> bool:
    """Refresh independent evidence and report only new listings or higher CVSS."""
    old, new = previous["vulnerability"], current["vulnerability"]
    asset = Asset(**current["asset"])
    same_target = Asset(**previous["asset"]).target_key == asset.target_key
    # Only an incomplete OSV answer looks up the risk of an excluded advisory. It is no news.
    excluded = (same_target and previous["applicability"] == Applicability.NOT_AFFECTED
                and asset.identity_path in {"purl", "ecosystem", "commit"})
    if same_target and new["source_ids"]:
        _retain_package_names(previous, current)

    identifiers = {key for name in (new["cve_id"], *new["aliases"], *new["source_ids"])
                   if (key := cve_id(name))}
    listed = set()
    fresh = []
    refreshed_epss = False
    for item in current["evidence"]:
        source = item["source"]
        if source in OPTIONAL_SOURCES:
            fresh.append(item)
        elif (source == "epss" and same_target and asset.identity_path in {"product", "cpe"}
              and health.get(source) == HealthStatus.OK and _newer_epss(old, new, item)):
            for key in ("epss_score", "epss_percentile", "epss_date"):
                old[key] = new[key]
            refreshed_epss = True
            fresh.append(item)
        elif (not excluded and source in _LISTS and health.get(source) == HealthStatus.OK
              and new[source] is True and old.get(source) is not True and item["role"] == "known_exploitation"):
            details = item["details"]
            identifier = details.get("cveID", details.get("cveId"))
            if identifier is None or cve_id(identifier) in identifiers:
                listed.add(source)
                fresh.append(item)
    if previous["reason"] == CVEDB_ONLY_REASON and (listed or any(
            item["source"] in {"nvd", "cve_list", "euvd", "osv"} for item in current["evidence"])):
        previous["reason"] = "Authoritative evidence is now available but applicability still needs review"
        old.update(dict.fromkeys(_CVSS_FIELDS))
    scores = [] if excluded else _higher_score(previous, current, health)
    if scores:
        for key in _CVSS_FIELDS:
            old[key] = new[key]
        previous["conflicts"] = [text for text in previous["conflicts"] if text != CVSS_CONFLICT]
        if CVSS_CONFLICT in current["conflicts"]:
            previous["conflicts"].append(CVSS_CONFLICT)
    if listed or scores:
        for source in _LISTS:
            if source in listed or (health.get(source) == HealthStatus.OK and old.get(source) is None and new[source] is False):
                old[source] = new[source]
        if not same_target:
            for key in ("asset", "applicability", "confidence", "reason"):
                previous[key] = current[key]
            for key in ("cve_id", "source_ids", "aliases"):
                old[key] = new[key]
            previous.pop("package_groups", None)
            if "package_groups" in current:
                previous["package_groups"] = current["package_groups"]

    # Optional badges always reflect this scan, even without a change event.
    for key in (*VULNCHECK_FIELDS, *CVEDB_FIELDS):
        if key in new:
            old[key] = new[key]
        else:
            old.pop(key, None)
    previous["evidence"] = [
        item for item in previous["evidence"]
        if item["source"] not in OPTIONAL_SOURCES and item["source"] not in listed
        and not (refreshed_epss and item["source"] == "epss")
        and not (scores and item["role"] == "cvss")
    ] + fresh + scores
    return bool(listed or scores)


def _recent_alerts(rows, *, vulncheck: bool, cvedb: bool, newest_scan_first: bool) -> list[dict]:
    """Rank the latest bounded sample, with separate totals for each scan and outcome."""
    sample = list(islice(rows, RECENT_ROW_LIMIT))
    truncated = next(rows, None) is not None
    # Events arrive in descending event order, with each scan written atomically.
    # Delivery updates can span many scans and retain their existing priority.
    batches = groupby(sample, lambda row: row["run_id"]) if newest_scan_first else [(None, sample)]
    result = []
    for _, batch in batches:
        ranked = _rank_alerts(batch, truncated=truncated, vulncheck=vulncheck, cvedb=cvedb)
        if newest_scan_first:
            ranked = _group_changes(ranked)
        result.extend(islice(ranked, 20 - len(result)))
        if len(result) >= 20:
            break
    return result


def _change_key(item, vuln):
    """Keep uncertain identities separate, even when they share an alias."""
    primary = item["cve_id"]
    if (not isinstance(primary, str) or not primary or primary != (vuln["advisory_id"] or vuln["cve_id"])
            or primary != primary.strip() or len(primary) > 256 or any(ord(c) < 32 for c in primary)
            or (vuln["cve_id"] is not None and not isinstance(vuln["cve_id"], str))
            or not _strings(vuln["aliases"]) or not _strings(vuln["source_ids"])):
        return None
    names = (primary, vuln["cve_id"], *vuln["aliases"], *vuln["source_ids"])
    cves = frozenset(key for name in names if (key := cve_id(name)))
    if len(cves) > 1:
        return None
    return primary, item["event_type"], cves


def _group_changes(rows) -> Iterator[dict]:
    """Fold consecutive changes in one ranked scan before the display cap."""
    for key, batch in groupby(rows, lambda row: row.pop("change_key", None)):
        if key is None:
            yield from batch
            continue
        changes = list(batch)
        if len(changes) == 1:
            yield changes[0]
        else:
            yield dict(changes[0], changes=changes, exploited=any(c["exploited"] for c in changes))


def _rank_alerts(rows, *, truncated: bool, vulncheck: bool, cvedb: bool) -> Iterator[dict]:
    confirmed, other, groups, places = [], [], {}, {}
    for row in rows:
        item = dict(row)
        asset, applicability, reason, *values = json.loads(item.pop("payload_json"))
        item["asset"] = asset
        event = "event_type" in item
        vuln = dict(zip(_EVENT_FIELDS if event else _RECENT_VULN_FIELDS, values))
        priority = risk(vuln, vulncheck=vulncheck, cvedb=cvedb)
        if event:
            item.update(client=(asset.get("client") or "").strip(), exploited=priority[0])
        key = version_group({"asset": asset, "applicability": applicability, "reason": reason})
        if key is not None:
            key = (item["run_id"], item.get("channel"), item.get("state"), item.get("attempts"), key)
            if key not in groups:
                groups[key] = (item, VersionSummary.from_asset(asset))
            groups[key][1].add(item["cve_id"], vuln, vulncheck=vulncheck, cvedb=cvedb)
        else:
            place = 0
            if event:
                # A scan stores its changes by asset. Keep one advisory together
                # among changes of the same risk, so that they can share a row.
                key = item["change_key"] = _change_key(item, vuln)
                place = -places.setdefault(key or item["event_id"], len(places))
            if applicability == "affected":
                confirmed.append((priority, place, item))
            else:
                other.append((place, item))
    confirmed.sort(key=lambda row: row[:2], reverse=True)
    for *_, item in confirmed:
        yield item
    for item, summary in sorted(groups.values(), key=lambda pair: not pair[1].exploited):
        lists = ["CISA", "EU"]
        if vulncheck:
            lists.append("VulnCheck")
        if cvedb:
            lists.append("Shodan CVEDB")
        item["summary"] = summary.text(at_least=truncated, kev_label="on " + " / ".join(lists) + " KEV")
        yield item
    other.sort(key=lambda row: row[0], reverse=True)
    for _, item in other:
        yield item


class AliasCollision(StateError):
    def __init__(self, index: int) -> None:
        super().__init__("unreconciled advisory alias collision in scan")
        self.index = index


class StateStore:
    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)

    def _connect(self) -> sqlite3.Connection:
        try:
            ensure_private_directory(self.path.parent)
            connection = sqlite3.connect(self.path, timeout=30)
            connection.row_factory = sqlite3.Row
            connection.execute("PRAGMA foreign_keys = ON")
            connection.execute("PRAGMA journal_mode = WAL")
            return connection
        except (sqlite3.Error, OSError) as exc:
            raise StateError(f"cannot open state database {self.path}: {exc}") from exc

    @contextmanager
    def reading(self) -> Iterator[sqlite3.Connection]:
        """Give several reads one consistent view while scans continue to write."""
        if restore_marker.present(self.path.parent):
            # A reader must never create or migrate a partially restored database.
            missing = not self.path.exists()
            uri = ":memory:" if missing else self.path.absolute().as_uri() + "?mode=ro"
            with closing(sqlite3.connect(uri, uri=True)) as db:
                db.row_factory = sqlite3.Row
                if missing:
                    self._initialize(db)
                db.execute("PRAGMA query_only = ON")
                db.execute("BEGIN")
                yield db
            return
        self.initialize()
        with closing(self._connect()) as db:
            db.execute("BEGIN")
            yield db

    @contextmanager
    def transaction(self) -> Iterator[sqlite3.Connection]:
        connection = self._connect()
        try:
            connection.execute("BEGIN IMMEDIATE")
            yield connection
            connection.commit()
        except sqlite3.Error as exc:
            connection.rollback()
            raise StateError(f"state transaction failed: {exc}") from exc
        except Exception:
            connection.rollback()
            raise
        finally:
            connection.close()

    def initialize(self) -> None:
        self._initialize(self.transaction())

    @staticmethod
    def _initialize(transaction):
        with transaction as db:
            db.executescript(
                """
                BEGIN IMMEDIATE;
                CREATE TABLE IF NOT EXISTS schema_info (
                    version INTEGER NOT NULL
                );
                CREATE TABLE IF NOT EXISTS runs (
                    run_id TEXT PRIMARY KEY,
                    started_at TEXT NOT NULL,
                    completed_at TEXT NOT NULL,
                    status TEXT NOT NULL CHECK(status IN ('completed','failed')),
                    asset_count INTEGER NOT NULL,
                    finding_count INTEGER NOT NULL,
                    coverage_unknown_count INTEGER NOT NULL
                );
                CREATE TABLE IF NOT EXISTS review_changes (
                    asset_id TEXT NOT NULL, advisory TEXT NOT NULL,
                    run_id TEXT NOT NULL REFERENCES runs(run_id), detail TEXT NOT NULL,
                    PRIMARY KEY(asset_id, advisory)
                );
                CREATE TABLE IF NOT EXISTS current_findings (
                    asset_id TEXT NOT NULL,
                    cve_id TEXT NOT NULL,
                    first_seen TEXT NOT NULL,
                    last_seen TEXT NOT NULL,
                    fingerprint TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    PRIMARY KEY(asset_id, cve_id)
                );
                CREATE TABLE IF NOT EXISTS events (
                    event_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    run_id TEXT NOT NULL REFERENCES runs(run_id),
                    occurred_at TEXT NOT NULL,
                    asset_id TEXT NOT NULL,
                    cve_id TEXT NOT NULL,
                    event_type TEXT NOT NULL CHECK(event_type IN ('new','changed')),
                    fingerprint TEXT NOT NULL,
                    payload_json TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS source_health (
                    run_id TEXT NOT NULL REFERENCES runs(run_id),
                    asset_id TEXT NOT NULL,
                    source TEXT NOT NULL,
                    status TEXT NOT NULL,
                    checked_at TEXT NOT NULL,
                    message TEXT NOT NULL,
                    freshness_at TEXT,
                    PRIMARY KEY(run_id, asset_id, source)
                );
                CREATE TABLE IF NOT EXISTS deliveries (
                    event_id INTEGER NOT NULL REFERENCES events(event_id),
                    channel TEXT NOT NULL,
                    state TEXT NOT NULL CHECK(state IN ('pending','accepted','failed')),
                    attempts INTEGER NOT NULL DEFAULT 0,
                    updated_at TEXT NOT NULL,
                    error TEXT,
                    PRIMARY KEY(event_id, channel)
                );
                CREATE INDEX IF NOT EXISTS events_asset_cve ON events(asset_id, cve_id, occurred_at);
                CREATE TABLE IF NOT EXISTS scan_attempts (
                    attempt_id TEXT PRIMARY KEY,
                    started_at TEXT NOT NULL,
                    completed_at TEXT,
                    status TEXT NOT NULL CHECK(status IN ('running','completed','failed')),
                    run_id TEXT REFERENCES runs(run_id),
                    message TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS scan_assets (
                    run_id TEXT NOT NULL REFERENCES runs(run_id),
                    asset_id TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    PRIMARY KEY(run_id, asset_id)
                );
                CREATE TABLE IF NOT EXISTS advisory_aliases (
                    asset_id TEXT NOT NULL,
                    alias TEXT NOT NULL,
                    primary_id TEXT NOT NULL,
                    PRIMARY KEY(asset_id, alias)
                );
                CREATE TABLE IF NOT EXISTS scan_asset_clients (
                    run_id TEXT NOT NULL REFERENCES runs(run_id),
                    asset_id TEXT NOT NULL,
                    client TEXT NOT NULL,
                    client_key TEXT NOT NULL,
                    PRIMARY KEY(run_id, asset_id)
                );
                CREATE TABLE IF NOT EXISTS scan_findings (
                    run_id TEXT NOT NULL REFERENCES runs(run_id),
                    asset_id TEXT NOT NULL,
                    identifier TEXT NOT NULL,
                    advisory_id TEXT NOT NULL,
                    applicability TEXT NOT NULL,
                    PRIMARY KEY(run_id, asset_id, identifier)
                );
                CREATE TABLE IF NOT EXISTS scan_finding_details (
                    run_id TEXT NOT NULL REFERENCES runs(run_id),
                    asset_id TEXT NOT NULL,
                    advisory_id TEXT NOT NULL,
                    first_seen TEXT NOT NULL,
                    last_seen TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    PRIMARY KEY(run_id, asset_id, advisory_id)
                );
                CREATE INDEX IF NOT EXISTS runs_successful ON runs(status, completed_at);
                CREATE INDEX IF NOT EXISTS advisory_aliases_alias ON advisory_aliases(alias, asset_id);
                CREATE INDEX IF NOT EXISTS advisory_aliases_primary ON advisory_aliases(asset_id, primary_id, alias);
                CREATE INDEX IF NOT EXISTS scan_findings_lookup ON scan_findings(run_id, identifier, asset_id, applicability);
                CREATE INDEX IF NOT EXISTS scan_findings_asset ON scan_findings(run_id, asset_id, applicability, identifier);
                CREATE INDEX IF NOT EXISTS scan_findings_advisory ON scan_findings(run_id, advisory_id, asset_id);
                """
            )
            rows = db.execute("SELECT version FROM schema_info").fetchall()
            if len(rows) > 1:
                raise StateError("ambiguous state schema metadata; expected one version row")
            row = rows[0] if rows else None
            if row is None:
                db.execute("INSERT INTO schema_info(version) VALUES (?)", (SCHEMA_VERSION,))
            elif row["version"] in {1, 2}:
                db.execute("UPDATE schema_info SET version=?", (SCHEMA_VERSION,))
            elif row["version"] != SCHEMA_VERSION:
                raise StateError(f"unsupported state schema version {row['version']}")
            columns = {
                item[1]
                for item in db.execute("PRAGMA table_info(scan_asset_clients)")
            }
            if "client_key" not in columns:
                db.execute(
                    "ALTER TABLE scan_asset_clients "
                    "ADD COLUMN client_key TEXT NOT NULL DEFAULT ''"
                )
                for item in db.execute(
                    "SELECT run_id,asset_id,client FROM scan_asset_clients"
                ).fetchall():
                    db.execute(
                        "UPDATE scan_asset_clients SET client_key=? "
                        "WHERE run_id=? AND asset_id=?",
                        (
                            str(item["client"]).casefold(),
                            item["run_id"],
                            item["asset_id"],
                        ),
                    )
            db.execute(
                "CREATE INDEX IF NOT EXISTS scan_asset_clients_client "
                "ON scan_asset_clients(run_id, client_key, asset_id)"
            )

    @staticmethod
    def _tracked_run(db):
        """Return tied, retained keys, or None if the last writer did not track answers."""
        row = db.execute("""SELECT detail FROM review_changes WHERE asset_id='' AND advisory=''
            AND run_id=(SELECT run_id FROM runs ORDER BY rowid DESC LIMIT 1)""").fetchone()
        keys = row and _decode(row[0])
        if isinstance(keys, list) and all(_strings(k) and len(k) == 2 for k in keys):
            return set(map(tuple, keys))
        return None

    def record_scan(self, results: Sequence[QueryResult], *, channels: Sequence[str] = (),
                    attempt_id: str | None = None, inventory_incomplete: bool = False,
                    run_id: str | None = None) -> tuple[str, list[int]]:
        self.initialize()
        run_id = run_id or str(uuid.uuid4())
        started = completed = _timestamp()
        event_ids: list[int] = []
        try:
            with self.transaction() as db:
                observed = set()
                findings = [item for result in results for item in result.findings]
                coverage_warnings = sum(result.coverage is not None for result in results)
                # Asset-level uncertainty is counted even when every lookup finished.
                status = "failed" if inventory_incomplete or lookup_failed(results) else "completed"
                scan_assets_rows: list[tuple] = []
                scan_asset_client_rows: list[tuple] = []
                source_health_rows: list[tuple] = []
                scan_findings_rows: list[tuple] = []
                scan_finding_detail_rows: list[tuple] = []

                def flush_batches() -> None:
                    if scan_assets_rows:
                        db.executemany("INSERT INTO scan_assets VALUES (?,?,?)", scan_assets_rows)
                        scan_assets_rows.clear()
                    if scan_asset_client_rows:
                        db.executemany(
                            "INSERT INTO scan_asset_clients(run_id,asset_id,client,client_key) VALUES (?,?,?,?)",
                            scan_asset_client_rows,
                        )
                        scan_asset_client_rows.clear()
                    if source_health_rows:
                        db.executemany(
                            "INSERT INTO source_health VALUES (?,?,?,?,?,?,?)",
                            source_health_rows,
                        )
                        source_health_rows.clear()
                    if scan_findings_rows:
                        db.executemany(
                            "INSERT INTO scan_findings(run_id,asset_id,identifier,advisory_id,applicability)"
                            " VALUES (?,?,?,?,?) ON CONFLICT(run_id,asset_id,identifier)"
                            " DO UPDATE SET advisory_id=excluded.advisory_id,"
                            " applicability=excluded.applicability"
                            " WHERE CASE excluded.applicability WHEN 'affected' THEN 2"
                            " WHEN 'needs_review' THEN 1 ELSE 0 END >"
                            " CASE scan_findings.applicability WHEN 'affected' THEN 2"
                            " WHEN 'needs_review' THEN 1 ELSE 0 END",
                            scan_findings_rows,
                        )
                        scan_findings_rows.clear()
                    if scan_finding_detail_rows:
                        db.executemany(
                            """INSERT INTO scan_finding_details(run_id,asset_id,advisory_id,first_seen,last_seen,payload_json)
                               VALUES (?,?,?,?,?,?)
                               ON CONFLICT(run_id,asset_id,advisory_id) DO UPDATE SET
                                 last_seen=excluded.last_seen, payload_json=excluded.payload_json""",
                            scan_finding_detail_rows,
                        )
                        scan_finding_detail_rows.clear()

                if self._tracked_run(db) is None:
                    db.execute("DELETE FROM review_changes")
                db.execute(
                    "INSERT INTO runs VALUES (?,?,?,?,?,?,?)",
                    (run_id, started, completed, status, len(results), len(findings), coverage_warnings),
                )
                retained_at_completion = []
                for index, result in enumerate(results):
                    try:
                        validate_client_name(result.asset.client)
                    except ValueError as exc:
                        raise StateError(str(exc)) from None
                    # An empty advisory tracks the asset even when no findings were returned.
                    db.execute("""INSERT INTO review_changes VALUES (?,'',?,?)
                        ON CONFLICT(asset_id,advisory) DO UPDATE SET run_id=excluded.run_id,detail=excluded.detail
                        WHERE detail<>excluded.detail""",
                        (result.asset.asset_id, run_id, decision_identity(result.asset, {})))
                    scan_asset_client_rows.append((
                        run_id,
                        result.asset.asset_id,
                        result.asset.client,
                        result.asset.client.casefold(),
                    ))
                    source_health_rows.extend(
                        (run_id, result.asset.asset_id, health.source, health.status.value, health.checked_at.isoformat(), health.message, health.freshness_at.isoformat() if health.freshness_at else None)
                        for health in result.source_health
                    )
                    health = {h.source: h.status for h in result.source_health}
                    failed_lists = {source for source in health.keys() & _LISTS if health[source] != HealthStatus.OK}
                    package = result.asset.identity_path in {"purl", "ecosystem", "commit"}
                    unavailable = {source for source, status in health.items()
                                   if status in {HealthStatus.FAILED, HealthStatus.DEGRADED} and source not in OPTIONAL_SOURCES}
                    # Empty discovery cannot overwrite stronger evidence or trigger recovery alerts.
                    scores_incomplete = result.discovery_inconclusive or bool(unavailable & {"nvd", "cve_list", "euvd"})
                    core_incomplete = "osv" in unavailable if package else scores_incomplete
                    core = {"osv"} if package else {"nvd", "cve_list", "euvd"}
                    uncertain = result.discovery_inconclusive or any(
                        source in core and status != HealthStatus.OK for source, status in health.items())
                    # Save the check with the asset so lists need no source-health lookup.
                    coverage = result.coverage or (Applicability.COVERAGE_UNKNOWN if uncertain else None)
                    scan_assets_rows.append((
                        run_id, result.asset.asset_id, json.dumps({"asset": result.asset.to_dict(),
                            "coverage": coverage.value if coverage else None,
                            "coverage_reason": result.coverage_reason}, ensure_ascii=False),
                    ))
                    incomplete = bool(unavailable) or result.coverage == Applicability.COVERAGE_UNKNOWN
                    owners = {}  # Decided once, before this scan changes the links.
                    for finding in result.findings:
                        identifiers = finding.vulnerability.identifiers
                        if not identifiers:
                            raise StateError("finding requires a primary advisory identifier")
                        # Prefer an existing persisted identity. A later CVE alias
                        # must not turn a known advisory into a new alert.
                        identifier_set = set(identifiers)
                        marks = ",".join("?" * len(identifiers))
                        alias_rows = db.execute(
                            # Use both indexes. The first lookup already includes self aliases.
                            # The sets below absorb any other duplicates without a SQL sort.
                            f"SELECT alias,primary_id FROM advisory_aliases WHERE asset_id=? AND alias IN ({marks})"
                            f" UNION ALL SELECT alias,primary_id FROM advisory_aliases WHERE asset_id=?"
                            f" AND primary_id IN ({marks}) AND alias<>primary_id",
                            (finding.asset.asset_id, *identifiers) * 2).fetchall()
                        cve = finding.vulnerability.cve_id if not package else None
                        if cve:
                            for name in {row[1] for row in alias_rows if not identifier_set.issuperset(row)} - owners.keys():
                                owners[name] = _link_owner(db, finding.asset.asset_id, name)
                            alias_rows = [row for row in alias_rows if not _other_cve(row, identifier_set)
                                          and (row[1] in identifier_set or owners[row[1]] in (None, cve))]
                        alias_primaries = {row[0]: row[1] for row in alias_rows if row[0] in identifier_set}
                        candidates = identifiers
                        if not identifier_set.issuperset(alias_primaries.values()):
                            candidates = sorted(identifier_set.union(alias_primaries.values()))
                            marks = ",".join("?" * len(candidates))
                        previous_rows = db.execute(
                            f"""SELECT cve_id,fingerprint,first_seen,last_seen,payload_json
                                FROM current_findings WHERE asset_id=? AND cve_id IN ({marks}) ORDER BY first_seen,cve_id""",
                            (finding.asset.asset_id, *candidates)).fetchall()
                        if core_incomplete and len(previous_rows) > 1:
                            # The package query normally splits these before enrichment.
                            # An already combined result cannot establish whose risk rose.
                            if len({alias_primaries.get(r["cve_id"], r["cve_id"]) for r in previous_rows}) > 1:
                                continue
                        previous = previous_rows[0] if previous_rows else None
                        primary = previous["cve_id"] if previous else finding.vulnerability.primary_id
                        identity = (finding.asset.asset_id, primary)
                        if identity in observed or any((finding.asset.asset_id, candidate) in observed for candidate in candidates):
                            raise AliasCollision(index)
                        observed.add(identity)
                        primary_id = primary.strip().upper()
                        # Freeze the known alias closure with this run. Delivery
                        # must not depend on later changes to the alias ledger.
                        if all(row[0] in identifier_set and row[1] in identifier_set for row in alias_rows):
                            snapshot_identifiers = candidates
                        else:
                            seeds = ",".join("(?)" for _ in candidates)
                            known = db.execute(
                                "WITH RECURSIVE names(identifier) AS ("
                                f" VALUES {seeds}"
                                " UNION SELECT aa.alias FROM advisory_aliases aa JOIN names n"
                                " ON aa.primary_id=n.identifier WHERE aa.asset_id=?"
                                " UNION SELECT aa.primary_id FROM advisory_aliases aa JOIN names n"
                                " ON aa.alias=n.identifier WHERE aa.asset_id=?"
                                ") SELECT identifier FROM names",
                                (*candidates, finding.asset.asset_id, finding.asset.asset_id),
                            )
                            snapshot_identifiers = sorted(row[0] for row in known
                                                          if not (cve and _other_cve(row, identifier_set)))
                        for identifier in snapshot_identifiers:
                            value = identifier.strip().upper()
                            if not value:
                                continue
                            scan_findings_rows.append((
                                run_id,
                                finding.asset.asset_id,
                                value,
                                primary_id,
                                finding.applicability.value,
                            ))
                        payload_dict = finding.to_dict()
                        payload_dict["vulnerability"]["advisory_id"] = primary
                        old = previous and _stored_finding(previous["payload_json"], keep_private=True)
                        if previous and (reason := review_observation(payload_dict, finding.asset, old, uncertain)):
                            db.execute("INSERT OR REPLACE INTO review_changes VALUES (?,?,?,?)",
                                       (*identity, run_id, reason))
                        if previous and old is None and incomplete:
                            continue  # Only a complete observation can replace an unreadable row.
                        retain = old is not None and (
                            (core_incomplete and not finding.vulnerability.rejected)
                            or ((core_incomplete or scores_incomplete) and old["vulnerability"]["rejected"])
                        )
                        if retain:
                            # The run snapshot must describe this answer, even when the
                            # alert baseline keeps an older assessment or a higher score.
                            if status == "completed":
                                scan_finding_detail_rows.append((
                                    run_id, finding.asset.asset_id, primary, previous["first_seen"], completed,
                                    _stored_json(payload_dict),
                                ))
                            if not _refresh_risk(old, payload_dict, health):
                                # Membership and time alone cannot distinguish a retained row on a tied clock.
                                if previous["last_seen"] == completed:
                                    retained_at_completion.append(identity)
                                old["_outage"] = True
                                db.execute(
                                    "UPDATE current_findings SET payload_json=? WHERE asset_id=? AND cve_id=?",
                                    (_stored_json(old), finding.asset.asset_id, primary),
                                )
                                continue
                            payload_dict = old
                            payload_dict.pop("_unanswered", None)
                        elif old and (incomplete or failed_lists):
                            if (scores_incomplete and finding.applicability != Applicability.NOT_AFFECTED
                                    and old["reason"] != CVEDB_ONLY_REASON and not _higher_score(old, payload_dict, health)):
                                for key in _CVSS_FIELDS:
                                    payload_dict["vulnerability"][key] = old["vulnerability"].get(key)
                            if ("osv" in unavailable and finding.vulnerability.rejected
                                    and Asset(**old["asset"]).target_key == finding.asset.target_key):
                                _retain_package_names(payload_dict, old)
                            for source in failed_lists:
                                payload_dict["vulnerability"][source] = old["vulnerability"].get(source)
                            payload_dict["evidence"] = [
                                item for item in payload_dict["evidence"] if item["source"] not in failed_lists
                            ] + [item for item in old["evidence"] if item["source"] in failed_lists]
                        scan_answer = None
                        if old and not retain and health.get("epss") == HealthStatus.OK:
                            scan_answer = _keep_newer_epss(old, payload_dict, finding.asset)
                        fingerprint = _payload_fingerprint(payload_dict)
                        # A confirmed rise can match a previous, non-authoritative hint.
                        changed = retain
                        if previous and not retain and previous["fingerprint"] != fingerprint:
                            changed = old is None or _material_change(old, payload_dict, fingerprint)
                        event_type = "new" if previous is None else ("changed" if changed else None)
                        payload_dict.pop("_outage", None)
                        payload = _stored_json(payload_dict)
                        # Only the current observation carries private recovery information.
                        if core_incomplete or unavailable & _LISTS:
                            payload_dict["_outage"] = True
                        carried = [k for k in KEV if payload_dict["vulnerability"].get(k) is False
                                   and getattr(finding.vulnerability, k) is not False]
                        if carried:
                            payload_dict["_unanswered"] = carried
                        stored = _stored_json(payload_dict) if carried or "_outage" in payload_dict else payload
                        first_seen = previous["first_seen"] if previous else completed
                        # Keep historical finding/event/delivery rows byte-for-byte.
                        # The alias index selects a single current representative.
                        former_primaries = {row[1] for row in alias_rows}
                        for alias in set(candidates) | {primary}:
                            if alias != primary and (alias not in identifier_set or alias in former_primaries):
                                db.execute("UPDATE advisory_aliases SET primary_id=? WHERE asset_id=? AND primary_id=?",
                                           (primary, finding.asset.asset_id, alias))
                            if alias in identifier_set:
                                existing = alias_primaries.get(alias)
                                if existing == primary or (existing == alias and alias != primary):
                                    continue
                            db.execute("INSERT INTO advisory_aliases VALUES (?,?,?) ON CONFLICT(asset_id,alias) DO UPDATE SET primary_id=excluded.primary_id",
                                       (finding.asset.asset_id, alias, primary))
                        db.execute(
                            """INSERT INTO current_findings(asset_id,cve_id,first_seen,last_seen,fingerprint,payload_json)
                               VALUES (?,?,?,?,?,?)
                               ON CONFLICT(asset_id,cve_id) DO UPDATE SET
                                 last_seen=excluded.last_seen, fingerprint=excluded.fingerprint, payload_json=excluded.payload_json""",
                            (finding.asset.asset_id, primary, first_seen, completed, fingerprint, stored),
                        )
                        if not retain:
                            scan_finding_detail_rows.append((
                                run_id, finding.asset.asset_id, primary, first_seen, completed, scan_answer or payload,
                            ))
                        if event_type:
                            cursor = db.execute(
                                "INSERT INTO events(run_id,occurred_at,asset_id,cve_id,event_type,fingerprint,payload_json) VALUES (?,?,?,?,?,?,?)",
                                (run_id, completed, finding.asset.asset_id, primary, event_type, fingerprint, payload),
                            )
                            event_id = int(cursor.lastrowid)
                            event_ids.append(event_id)
                            for channel in channels:
                                db.execute(
                                    "INSERT INTO deliveries(event_id,channel,state,updated_at) VALUES (?,?,?,?)",
                                    (event_id, channel, "pending", completed),
                                )
                    if len(scan_assets_rows) >= 1000:
                        flush_batches()
                flush_batches()
                db.execute("INSERT OR REPLACE INTO review_changes VALUES ('','',?,?)",
                           (run_id, _compact_json(retained_at_completion)))
                latest = db.execute(
                    "SELECT run_id FROM runs WHERE status='completed' "
                    "ORDER BY completed_at DESC, rowid DESC LIMIT 1"
                ).fetchone()
                # The export only reads the newest successful run. Keep that
                # snapshot and drop detail rows for every other run so the
                # table stays bounded to one run's findings.
                db.execute(
                    "DELETE FROM scan_finding_details WHERE run_id<>?",
                    (str(latest[0]) if latest is not None else "",),
                )
                if attempt_id:
                    db.execute("UPDATE scan_attempts SET run_id=? WHERE attempt_id=?", (run_id, attempt_id))
                else:
                    # A standalone result can supersede a failure at the very same
                    # timestamp. Keep the ordering without rewriting the failure.
                    db.execute(
                        "INSERT INTO scan_attempts SELECT ?, ?, ?, ?, ?, 'Scan result saved' "
                        "WHERE (SELECT status='failed' AND run_id IS NULL FROM scan_attempts "
                        "ORDER BY started_at DESC, rowid DESC LIMIT 1)",
                        (str(uuid.uuid4()), started, completed, status, run_id),
                    )
        except (sqlite3.Error, OSError) as exc:
            raise StateError(f"scan state transaction failed: {exc}") from exc
        return run_id, event_ids

    def recover_scan_attempts(self) -> str | None:
        """Under the exclusive scan lock, close abandoned attempts and read the latest scan time."""
        try:
            details = self.path.stat()
        except OSError:
            return None
        # Another name for this database can have a different directory lock.
        if not stat.S_ISREG(details.st_mode) or details.st_nlink != 1:
            return None
        with self.transaction() as db:
            if [r[0] for r in db.execute("SELECT version FROM schema_info")] != [SCHEMA_VERSION]:
                return None
            db.execute("UPDATE scan_attempts SET status='failed', completed_at=?, message=? WHERE status='running'",
                       (_timestamp(), INTERRUPTED_SCAN))
            return db.execute("SELECT max(completed_at) FROM runs").fetchone()[0]

    def start_scan(self) -> str:
        self.initialize()
        identifier = str(uuid.uuid4())
        with self.transaction() as db:
            db.execute("INSERT INTO scan_attempts VALUES (?,?,NULL,'running',NULL,?)",
                       (identifier, _timestamp(), "Scan in progress; completion not yet recorded"))
        return identifier

    def finish_scan(self, identifier: str, *, successful: bool) -> None:
        with self.transaction() as db:
            db.execute("UPDATE scan_attempts SET completed_at=?,status=?,message=? WHERE attempt_id=?",
                       (_timestamp(), "completed" if successful else "failed",
                        "Scan and configured deliveries completed" if successful else "Scan failed, coverage was incomplete, or delivery failed; inspect scanner logs", identifier))

    def dashboard_snapshot(
        self,
        *,
        include_cvedb_only: bool = True,
        include_vulncheck: bool = False,
        include_coverage_weeks: bool = False,
        parts: Collection[str] = SNAPSHOT_PARTS,
        summarize_findings: bool = False,
        summary_cache=None,
        review_keys: Collection[tuple[str, str]] = (),
        summarize_health: bool = False,
        asset_id: str | None = None,
        now: datetime | None = None,
        db: sqlite3.Connection | None = None,
    ) -> dict:
        """Read one consistent view without changing findings, events or delivery state.

        Parts that are not requested stay empty. Summarized findings hold only the
        fields that lists need; finding_payloads() reads the complete ones by key.
        Pass one reading() connection to both for a consistent page.
        """
        with self.reading() if db is None else nullcontext(db) as db:
            def one(sql):
                row = db.execute(sql).fetchone()
                return dict(row) if row else None

            visible = ""
            counts_filter = ""
            params = ()
            hidden = """json_extract(e.payload_json, '$.reason') IS ?
                        AND json_extract(e.payload_json, '$.applicability') IS 'needs_review'"""
            if not include_cvedb_only:
                visible = f"WHERE NOT ({hidden})"
                params = (CVEDB_ONLY_REASON,)
                # Accepted totals are historical. Only check the payload of outstanding deliveries.
                counts_filter = f"""WHERE d.state='accepted' OR EXISTS (
                    SELECT 1 FROM events e {visible} AND e.event_id=d.event_id)"""

            @lru_cache(maxsize=1)
            def hidden_counts():
                # Scan historical payloads only once for both lists. Look up
                # channels only for the events excluded by the source filter.
                return db.execute(
                    "SELECT COUNT(*) AS events, COALESCE(SUM((SELECT COUNT(*) FROM deliveries d "
                    f"WHERE d.event_id=e.event_id)), 0) AS deliveries FROM events e WHERE {hidden}", params,
                ).fetchone()

            recent_counts = {}

            def recent(part, sql):
                if part not in parts:
                    return []
                rows = db.execute(sql, (*params, RECENT_ROW_LIMIT + 1)).fetchall()
                total = len(rows)
                if total > RECENT_ROW_LIMIT:
                    total = db.execute(f"SELECT COUNT(*) FROM {part}").fetchone()[0]
                    if visible:
                        total -= hidden_counts()[part]
                if total > 20:
                    recent_counts[part] = (min(total, RECENT_ROW_LIMIT), total)
                return _recent_alerts(iter(rows), vulncheck=include_vulncheck, cvedb=include_cvedb_only,
                                      newest_scan_first=part == "events")

            latest = one("SELECT * FROM runs ORDER BY completed_at DESC, rowid DESC LIMIT 1")
            run_id = latest["run_id"] if latest else ""
            only_asset = "" if asset_id is None else " AND asset_id=?"
            asset_values = () if asset_id is None else (asset_id,)
            payload = _SUMMARY_PAYLOAD if summarize_findings else "payload_json"
            findings_sql = (
                f"SELECT asset_id,cve_id,first_seen,last_seen,{payload} AS payload FROM current_findings f "
                "WHERE NOT EXISTS (SELECT 1 FROM advisory_aliases a WHERE a.asset_id=f.asset_id "
                f"AND a.alias=f.cve_id AND a.primary_id!=f.cve_id){only_asset} ORDER BY asset_id,cve_id"
            )
            if summarize_health:
                health_sql = (
                    "SELECT source,status,COUNT(*) AS count,MIN(checked_at) AS oldest,MAX(checked_at) AS newest "
                    f"FROM source_health WHERE run_id=?{only_asset} GROUP BY source,status "
                    "ORDER BY CASE status WHEN 'failed' THEN 0 WHEN 'degraded' THEN 1 WHEN 'disabled' THEN 2 "
                    "WHEN 'ok' THEN 4 ELSE 3 END,source,status"
                )
            else:
                health_sql = (
                    "SELECT asset_id,source,status,checked_at,message,freshness_at "
                    f"FROM source_health WHERE run_id=?{only_asset} ORDER BY asset_id,source"
                )

            def read(part, sql, values=()):
                return db.execute(sql, values) if part in parts else ()

            def asset_checks():
                for key, encoded in read("assets", "SELECT asset_id,payload_json FROM scan_assets WHERE run_id=?"
                                         + only_asset, (run_id, *asset_values)):
                    item = _decode(encoded)
                    asset = item.get("asset") if isinstance(item, dict) else None
                    if not _valid_asset(asset) or asset["asset_id"] != key:
                        continue
                    if item.get("coverage", "") not in (None, "needs_review", "coverage_unknown"):
                        item["coverage"] = "coverage_unknown"
                    yield item

            @lru_cache(maxsize=1)
            def list_asset(encoded):
                asset = _decode(encoded)
                return asset if _valid_asset(asset) else None

            retained = None
            if ("reviews" in parts or "observations" in parts) and db.execute("PRAGMA table_info(review_changes)").fetchone():
                retained = self._tracked_run(db)

            def records():
                # Many assets share the same advisories. Validate each distinct
                # summary once, keeping the legacy asset rules separate.
                summary = lru_cache(maxsize=512)(_list_summary)
                share = lru_cache(maxsize=1024)(lambda value: value)
                for row in read("findings", findings_sql, asset_values):
                    if not summarize_findings:
                        yield (row[0], row[1]), row[2], row[3], None, row[4]
                        continue
                    asset = list_asset(row[4])
                    info = summary(row[5], asset.keys() == _LEGACY_ASSET_FIELDS) if asset else None
                    yield (share(row[0]), share(row[1])), share(row[2]), share(row[3]), asset, info

            reuse = summarize_findings and asset_id is None and "findings" in parts and summary_cache
            if reuse:
                # Each scan that changes findings adds a run, even if a clock
                # change keeps an older run as the latest.
                saved = one("SELECT run_id FROM runs ORDER BY rowid DESC LIMIT 1")
                records_for_page = summary_cache(saved and saved["run_id"], records)
            else:
                records_for_page = records()
            findings = []
            incomplete = False
            for key, first, last, asset, info in records_for_page:
                item = {"key": key, "first_seen": first, "last_seen": last}
                if retained and key in retained:
                    item["retained"] = True
                if not summarize_findings:
                    finding = _display_finding(info, item if "reviews" in parts else None)
                elif key in review_keys:
                    finding = next(self.finding_payloads(db, [item]))
                    if finding is not None:
                        item["stored"] = finding
                    elif info:
                        finding = dict(info, asset=asset, invalid_details=True)
                else:
                    finding = dict(info, asset=asset) if info else None
                if finding is None:
                    incomplete = True
                    continue
                item["finding"] = finding
                findings.append(item)
            if incomplete and not findings and asset_id is None:
                raise StateError("No readable findings")
            snapshot = {
                "latest": latest,
                "successful": one("SELECT * FROM runs WHERE status='completed' ORDER BY completed_at DESC, rowid DESC LIMIT 1"),
                "attempt": one("SELECT * FROM scan_attempts ORDER BY started_at DESC, rowid DESC LIMIT 1"),
                "findings": findings,
                "findings_incomplete": incomplete,
                "runs": {r[0]: r[1:] for r in read("reviews", "SELECT run_id,rowid,completed_at FROM runs ORDER BY rowid")},
                "changes": {(r[0], r[1]): r[2:] for r in db.execute(
                    "SELECT asset_id,advisory,run_id,detail FROM review_changes WHERE asset_id<>''" + only_asset,
                    asset_values)} if retained is not None and "reviews" in parts else {},
                "assets": list(asset_checks()),
                "health": [dict(row) for row in read("health", health_sql, (run_id, *asset_values))],
                "recent_counts": recent_counts,
                "events": recent("events", f"""
                    SELECT event_id,run_id,occurred_at,asset_id,cve_id,event_type,{_recent_payload(_EVENT_FIELDS)} AS payload_json
                    FROM events e {visible} ORDER BY event_id DESC LIMIT ?"""),
                # Sort narrow delivery rows before reading event JSON. LIMIT -1
                # keeps SQLite from flattening this sort without cutting any rows.
                "deliveries": recent("deliveries", f"""
                    SELECT d.event_id,d.channel,d.state,d.attempts,d.updated_at,
                           e.run_id,e.asset_id,e.cve_id,{_recent_payload(_RECENT_VULN_FIELDS)} AS payload_json
                    FROM (SELECT event_id,channel,state,attempts,updated_at FROM deliveries
                          ORDER BY updated_at DESC,event_id DESC,channel LIMIT -1) d
                    JOIN events e ON e.event_id=d.event_id
                    {visible} ORDER BY d.updated_at DESC,d.event_id DESC,d.channel LIMIT ?"""),
                "delivery_counts": [dict(row) for row in read("deliveries", f"""
                    SELECT channel,state,COUNT(*) AS count,MAX(updated_at) AS updated_at FROM deliveries d
                    {counts_filter} GROUP BY channel,state""", params)],
            }
            if include_coverage_weeks:
                # Group by the UTC Monday that starts each week so a week that
                # spans 31 December and 1 January stays in one bucket.
                week_start = "date(completed_at, '-6 days', 'weekday 1')"
                window_end = _utc(now or datetime.now(timezone.utc))
                window_start = _coverage_week_start(window_end) - timedelta(
                    weeks=COVERAGE_WEEKS - 1
                )
                snapshot["coverage_weeks"] = [
                    dict(row) for row in db.execute(
                        f"""
                        SELECT week, completed_at, status, asset_count, coverage_unknown_count
                        FROM (
                            SELECT {week_start} AS week,
                                   completed_at, status, asset_count, coverage_unknown_count,
                                   ROW_NUMBER() OVER (
                                       PARTITION BY {week_start}
                                       ORDER BY strftime('%Y-%m-%d %H:%M:%f', completed_at) DESC, rowid DESC
                                   ) AS week_position
                            FROM runs
                            WHERE strftime('%Y-%m-%d %H:%M:%f', completed_at) >= strftime('%Y-%m-%d %H:%M:%f', ?)
                              AND strftime('%Y-%m-%d %H:%M:%f', completed_at) <= strftime('%Y-%m-%d %H:%M:%f', ?)
                        )
                        WHERE week_position = 1
                        ORDER BY week
                        LIMIT ?
                        """,
                        (
                            window_start.isoformat(),
                            window_end.isoformat(),
                            COVERAGE_WEEKS,
                        ),
                    )
                ]
            return snapshot

    def client_scan_findings(self, db, data, client, *, identifier="", pinned=False):
        """Select the successful scan's observations, even after a later partial write."""
        def identity(item):
            return binding(Asset(**item["asset"]), item["vulnerability"])

        scan = data["successful"]
        if not scan:
            return []
        scope = " AND client_key=?" if client else ""
        args = (scan["run_id"], client.casefold()) if client else (scan["run_id"],)
        # The run records known aliases even if the latest source omits one.
        exact = " AND identifier=?" if identifier else ""
        membership = (*args, identifier.upper()) if identifier else args
        keys = {}
        # A missing ownership record must not look like a known blank client.
        selected = " AND (client_key=? OR client_key IS NULL)" if client and identifier else scope
        for asset, advisory, status, owner in db.execute(f"""
                SELECT DISTINCT asset_id, advisory_id, applicability, client_key FROM scan_findings
                LEFT JOIN scan_asset_clients USING (run_id, asset_id) WHERE run_id=?{selected}{exact}""", membership):
            if owner is None:
                data["findings_incomplete"] = True
            else:
                keys[asset, advisory] = status
        results, later = [], {}
        for row in () if pinned else data["findings"]:
            asset, advisory = row["key"]
            key = asset, advisory.strip().upper()
            finding = row["finding"]
            if keys.get(key) != finding["applicability"] or (
                    client and finding["asset"].get("client", "").casefold() != args[1]):
                continue
            if data["latest"]["run_id"] == scan["run_id"] and row["last_seen"] == scan["completed_at"]:
                row["display_client"] = client or finding["asset"].get("client", "")
                results.append(row)
                del keys[key]
            else:
                later[key] = row
        if keys:
            # A partial scan may have changed the evidence, even on a tied clock.
            if identifier:
                # Look up only the selected evidence. Some package keys preserve
                # their original case while membership uses upper-case aliases.
                details = db.execute(f"""
                    SELECT d.asset_id, d.advisory_id, d.last_seen, {_SUMMARY_PAYLOAD}
                    FROM json_each(?) k CROSS JOIN scan_finding_details d
                    WHERE d.run_id=? AND d.asset_id=json_extract(k.value,'$[0]')
                    AND d.advisory_id=coalesce(
                        (SELECT advisory_id FROM scan_finding_details
                         WHERE run_id=? AND asset_id=json_extract(k.value,'$[0]')
                         AND advisory_id=json_extract(k.value,'$[1]')),
                        (SELECT advisory_id FROM scan_finding_details
                         WHERE run_id=? AND asset_id=json_extract(k.value,'$[0]')
                         AND upper(trim(advisory_id))=json_extract(k.value,'$[1]')))""",
                    (json.dumps(list(keys)), scan["run_id"], scan["run_id"], scan["run_id"]))
            else:
                details = db.execute(f"""
                    SELECT asset_id, advisory_id, last_seen, {_SUMMARY_PAYLOAD} FROM scan_asset_clients
                    JOIN scan_finding_details USING (run_id, asset_id) WHERE run_id=?{scope}""", args)
            for asset, advisory, stamp, encoded, payload in details:
                key = asset, advisory.strip().upper()
                if key not in keys:
                    continue
                saved_asset = _decode(encoded)
                finding = _list_finding(payload, saved_asset) if _valid_asset(saved_asset) else None
                if not finding or finding["applicability"] != keys[key]:
                    continue
                del keys[key]
                if not data["cvedb_on"] and is_cvedb_only(finding):
                    continue
                current = later.get(key)
                if not pinned and current and identity(current["finding"]) == identity(finding):
                    # The same assessment. Show its latest date, evidence and decision.
                    item = current
                else:
                    item = dict(key=(asset, advisory), current_inventory=False,
                                superseded=not pinned or data["latest"]["run_id"] != scan["run_id"],
                                last_seen=stamp, finding=finding, scan_run=scan["run_id"])
                item["display_client"] = client or finding["asset"].get("client", "")
                results.append(item)
            if keys:
                data["findings_incomplete"] = True
        return results

    def saved_review(self, db, data, row):
        """Keep saved evidence and use private decision flags only from the same observation."""
        saved = next(self.finding_payloads(db, [row]))
        # The saved evidence omits the private marker for a carried negative.
        # Without a matching baseline we cannot confirm a dismissal.
        row["unanswered"] = KEV
        if not saved:
            return saved
        # A partial scan of other assets leaves this baseline intact. A tied
        # timestamp alone cannot identify which scan wrote the current answer.
        row["review_unknown"] = True
        if row["scan_run"] != next(reversed(data["runs"]), None) and db.execute(
            """SELECT 1 FROM runs r JOIN scan_assets a ON a.run_id=r.run_id
               WHERE r.rowid > (SELECT rowid FROM runs WHERE run_id=?)
               AND r.completed_at=? AND a.asset_id=? LIMIT 1""",
            (row["scan_run"], row["last_seen"], row["key"][0]),
        ).fetchone():
            return saved
        current = db.execute(
            "SELECT payload_json FROM current_findings WHERE asset_id=? AND cve_id=? AND last_seen=?",
            (*row["key"], row["last_seen"]),
        ).fetchone()
        review = {}
        baseline = current and _stored_finding(current[0], review=review)
        if (baseline and baseline["asset"] == saved["asset"]
                and binding(Asset(**baseline["asset"]), baseline["vulnerability"])
                == binding(Asset(**saved["asset"]), saved["vulnerability"])):
            row["unanswered"] = review["unanswered"]
            row["review_unknown"] = False
        return saved

    def finding_payloads(self, db: sqlite3.Connection, rows: Sequence[dict]) -> Iterator[dict | None]:
        """Reuse full findings already read for decisions, preserving row order."""
        query = "SELECT payload_json FROM current_findings WHERE asset_id=? AND cve_id=?"
        for row in rows:
            if row.get("stored") is not None:
                yield row["stored"]
            elif "scan_run" in row:
                saved = db.execute("SELECT payload_json FROM scan_finding_details WHERE run_id=? AND asset_id=? "
                                   "AND advisory_id=?", (row["scan_run"], *row["key"])).fetchone()
                yield _display_finding(saved[0], row) if saved else None
            else:
                yield _display_finding(db.execute(query, row["key"]).fetchone()[0], row)

    def pending_events(self, channel: str) -> list[sqlite3.Row]:
        self.initialize()
        with closing(self._connect()) as db:
            return list(db.execute(
                """SELECT e.*, d.state, d.attempts FROM events e JOIN deliveries d ON d.event_id=e.event_id
                   WHERE d.channel=? AND d.state IN ('pending','failed') ORDER BY e.event_id""", (channel,)
            ))

    def mark_delivery(self, channel: str, event_ids: Sequence[int], *, accepted: bool, error: str | None = None) -> None:
        if not event_ids:
            return
        state = "accepted" if accepted else "failed"
        # A repeated ID would be counted once per chunk while a failed row stays
        # eligible for the next update.
        ids = list(dict.fromkeys(event_ids))
        changed = _timestamp()
        with self.transaction() as db:
            # SQLite limits host parameters per statement. Chunk the backlog so a
            # large first scan can still be acknowledged in one transaction.
            for start in range(0, len(ids), 500):
                chunk = ids[start:start + 500]
                placeholders = ",".join("?" for _ in chunk)
                db.execute(
                    f"UPDATE deliveries SET state=?, attempts=attempts+1, updated_at=?, error=? WHERE channel=? AND event_id IN ({placeholders}) AND state!='accepted'",
                    (state, changed, error, channel, *chunk),
                )

    def history(self, *, asset_id: str | None = None, cve_id: str | None = None, limit: int = 100,
                before_event_id: int | None = None, include_asset: bool = False) -> list[dict[str, object]]:
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 10_000:
            raise StateError("history limit must be an integer from 1 through 10000")
        clauses, values = [], []
        if asset_id:
            clauses.append("asset_id=?"); values.append(asset_id)
        if cve_id:
            if cve_id.casefold().startswith("cve-"):
                cve_id = cve_id.upper()
            clauses.append("""(cve_id=? OR EXISTS (
                SELECT 1 FROM advisory_aliases requested JOIN advisory_aliases historical
                ON requested.asset_id=historical.asset_id AND requested.primary_id=historical.primary_id
                WHERE requested.asset_id=events.asset_id AND requested.alias=? AND historical.alias=events.cve_id)
                OR EXISTS (SELECT 1 FROM scan_findings saved WHERE saved.run_id=events.run_id
                AND saved.asset_id=events.asset_id AND saved.identifier=? AND saved.advisory_id=UPPER(events.cve_id)))""")
            values.extend((cve_id, cve_id, cve_id))
        if before_event_id is not None:
            if type(before_event_id) is not int or not 1 <= before_event_id <= 2**63 - 1:
                raise StateError("history cursor must be a positive event ID")
            clauses.append("event_id<?"); values.append(before_event_id)
        where = " WHERE " + " AND ".join(clauses) if clauses else ""
        with self.reading() as db:
            fields = "event_id,run_id,occurred_at,asset_id,cve_id,event_type"
            if include_asset:
                fields += ",CASE WHEN json_valid(payload_json) THEN json_quote(json_extract(payload_json,'$.asset')) END AS asset"
            rows = db.execute(f"SELECT {fields} FROM events{where} ORDER BY event_id DESC LIMIT ?", (*values, limit))
            result = [dict(row) for row in rows]
            if include_asset:
                for item in result:
                    asset = _decode(item.pop("asset"))
                    if _valid_asset(asset) and asset["asset_id"] == item["asset_id"]:
                        item["asset"] = asset
            return result

    def latest_findings(self, *, unreadable: dict[str, set[str]] | None = None) -> list[dict[str, object]]:
        """Keep unreadable rows in the scan baseline as review-only placeholders."""
        self.initialize()
        findings = []
        with closing(self._connect()) as db:
            rows = db.execute(
                "SELECT asset_id,cve_id,payload_json, (SELECT json_group_array(alias) FROM advisory_aliases a "
                "WHERE a.asset_id=f.asset_id AND a.primary_id=f.cve_id) AS aliases "
                "FROM current_findings f WHERE NOT EXISTS "
                "(SELECT 1 FROM advisory_aliases a WHERE a.asset_id=f.asset_id "
                "AND a.alias=f.cve_id AND a.primary_id!=f.cve_id) ORDER BY asset_id,cve_id"
            )
            for row in rows:
                finding = _stored_finding(row["payload_json"])
                names = json.loads(row["aliases"])
                if finding is None:
                    if unreadable is not None:
                        identifiers = unreadable.setdefault(row["asset_id"], set())
                        identifiers.add(row["cve_id"])
                        identifiers.update(names)
                    finding = Finding(Asset(row["asset_id"]), Vulnerability(advisory_id=row["cve_id"]),
                                      Applicability.NEEDS_REVIEW, "limited", STORED_FINDING_ERROR).to_dict()
                if len(names) > 1:
                    # Index links can outlive observations. Never treat them as fresh evidence.
                    finding["stored_aliases"] = names
                findings.append(finding)
        return findings

    def history_event(self, event_id: int) -> dict | None:
        with self.reading() as db:
            row = db.execute("SELECT event_id,occurred_at,event_type,payload_json FROM events WHERE event_id=?", (event_id,)).fetchone()
            return {"event_id": row["event_id"], "occurred_at": row["occurred_at"], "event_type": row["event_type"],
                    "finding": display_finding(json.loads(row["payload_json"]))} if row else None
