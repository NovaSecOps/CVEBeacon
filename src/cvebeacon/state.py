"""Transactional SQLite monitoring history and per-channel delivery state."""

from __future__ import annotations

import hashlib
import json
import sqlite3
import uuid
from contextlib import closing, contextmanager, nullcontext
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from functools import lru_cache
from itertools import groupby, islice
from pathlib import Path
from typing import Collection, Iterator, Sequence

from . import restore_marker
from .alert_groups import VersionSummary, risk, version_group
from .errors import StateError
from .identity import normalize_asset, validate_client_name
from .models import Applicability, Asset, Finding, QueryResult, HealthStatus
from .optional_sources import (
    CVEDB_FIELDS,
    CVEDB_ONLY_REASON,
    OPTIONAL_SOURCES,
    VULNCHECK_FIELDS,
)
from .watch.directories import ensure_private_directory

SCHEMA_VERSION = 3
COVERAGE_WEEKS = 12
RECENT_ROW_LIMIT = 2_000
_RECENT_VULN_FIELDS = ("cve_id", "cvss_score", "cisa_kev", "eu_kev", "vulncheck_kev", "shodan_cvedb_kev")
_RECENT_FIELDS = ", ".join(f"'$.vulnerability.{name}'" for name in _RECENT_VULN_FIELDS)
_RECENT_PAYLOAD = f"json_extract(e.payload_json, '$.asset', '$.applicability', '$.reason', {_RECENT_FIELDS})"


def _timestamp() -> str:
    return datetime.now(timezone.utc).isoformat()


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
# What finding lists filter, count and sort by. Evidence and long texts stay on disk.
_SUMMARY_FIELDS = (
    "cve_id", "advisory_id", "aliases", "source_ids", "cvss_score", "cisa_kev", "eu_kev", "vulncheck_kev",
)
_SUMMARY_PATHS = ("$.applicability", "$.reason", "$.asset", *(f"$.vulnerability.{name}" for name in _SUMMARY_FIELDS))


def _finding_summary(encoded: str | None) -> dict | None:
    if encoded is None:
        return None
    applicability, reason, asset, *values = json.loads(encoded)
    if not isinstance(asset, dict) or not asset.get("asset_id") or not applicability:
        return None
    vulnerability = {name: value for name, value in zip(_SUMMARY_FIELDS, values)
                     if value is not None or name == "cvss_score"}
    if not (vulnerability.get("advisory_id") or vulnerability.get("cve_id")
            or vulnerability.get("aliases") or vulnerability.get("source_ids")):
        return None
    return {"applicability": applicability, "reason": reason, "asset": asset, "vulnerability": vulnerability}


def _payload_fingerprint(finding: dict) -> str:
    vulnerability = finding["vulnerability"]
    package_finding = any(item["source"] == "osv" for item in finding["evidence"])
    value = {
        "cve_id": vulnerability.get("advisory_id") or vulnerability.get("cve_id"),
        "applicability": finding["applicability"],
        "rejected": vulnerability["rejected"],
        "cvss": [vulnerability[key] for key in ("cvss_score", "cvss_vector", "cvss_version")],
        "kev": [vulnerability[key] for key in ("cisa_kev", "eu_kev")],
        "evidence": sorted(set(
            (
                item["source"],
                item["role"],
                json.dumps(
                    _canonical({key: item["details"][key] for key in ("state", "affected", "products", "sources", "configurations", "severity") if item["details"].get(key) is not None}),
                    sort_keys=True,
                    separators=(",", ":"),
                    ensure_ascii=False,
                ),
            )
            for item in finding["evidence"]
            if item["role"] != "cve_enrichment" and not (package_finding and item["source"] == "euvd")
            and any(item["details"].get(key) is not None for key in ("state", "affected", "products", "sources", "configurations", "severity"))
        )),
        "conflicts": sorted(finding["conflicts"]),
    }
    encoded = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()


def _canonical(value):
    if isinstance(value, dict):
        return {key: _canonical(item) for key, item in value.items()}
    if isinstance(value, list):
        return sorted((_canonical(item) for item in value), key=lambda item: json.dumps(item, sort_keys=True))
    return value


def _recent_alerts(rows, *, vulncheck: bool, cvedb: bool, newest_scan_first: bool) -> list[dict]:
    """Rank the latest bounded sample, with separate totals for each scan and outcome."""
    sample = list(islice(rows, RECENT_ROW_LIMIT))
    truncated = next(rows, None) is not None
    # Events arrive in descending event order, with each scan written atomically.
    # Delivery updates can span many scans and retain their existing priority.
    batches = groupby(sample, lambda row: row["run_id"]) if newest_scan_first else [(None, sample)]
    result = []
    for _, batch in batches:
        result.extend(_rank_alerts(batch, truncated=truncated, vulncheck=vulncheck, cvedb=cvedb))
        if len(result) >= 20:
            break
    return result[:20]


def _rank_alerts(rows, *, truncated: bool, vulncheck: bool, cvedb: bool) -> list[dict]:
    confirmed, other, groups = [], [], {}
    for row in rows:
        item = dict(row)
        asset, applicability, reason, *values = json.loads(item.pop("payload_json"))
        vuln = dict(zip(_RECENT_VULN_FIELDS, values))
        key = version_group({"asset": asset, "applicability": applicability, "reason": reason})
        if key is not None:
            key = (item["run_id"], item.get("channel"), item.get("state"), item.get("attempts"), key)
            if key not in groups:
                groups[key] = (item, VersionSummary.from_asset(asset))
            groups[key][1].add(item["cve_id"], vuln, vulncheck=vulncheck, cvedb=cvedb)
        elif applicability == "affected":
            confirmed.append((risk(vuln, vulncheck=vulncheck, cvedb=cvedb), item))
        elif len(other) < 20:
            other.append(item)
    confirmed.sort(key=lambda pair: pair[0], reverse=True)
    result = [item for _, item in confirmed[:20]]
    for item, summary in sorted(groups.values(), key=lambda pair: not pair[1].exploited):
        if len(result) == 20:
            break
        item["summary"] = summary.text(at_least=truncated)
        result.append(item)
    return (result + other)[:20]


class ScanRows:
    """Match both the last scan of each asset and its retained findings to inventory."""

    def __init__(self, rows, asset_ids):
        self.rows = rows
        self.awaiting = set(asset_ids)

    def prepare(self, db):
        from .web_inventory import row_key

        # Findings for an asset usually repeat the same serialized row.
        @lru_cache(maxsize=32)
        def matches(asset_id, payload):
            expected = self.rows[asset_id]
            try:
                asset = Asset(**json.loads(payload))
                if asset.purl:
                    asset = normalize_asset(asset)
                return (asset.asset_id == asset_id and asset.system_id == expected.system_id
                        and asset.client.strip().casefold() == expected.client.strip().casefold()
                        and row_key(asset) == row_key(expected))
            except (TypeError, ValueError, AttributeError):
                return False

        # A partial scan can omit assets. Stop looking for an ID at its newest
        # appearance, even when the row there is different.
        pending = self.awaiting.copy()
        low, high = min(pending), max(pending)
        for run, count in db.execute("SELECT run_id, asset_count FROM runs ORDER BY completed_at DESC, rowid DESC"):
            if count <= len(pending):
                ids = [key for key, in db.execute(
                    "SELECT asset_id FROM scan_assets WHERE run_id=? AND asset_id BETWEEN ? AND ?",
                    (run, low, high)) if key in pending]
            else:
                ids = list(pending)
            for start in range(0, len(ids), 500):
                chunk = ids[start:start + 500]
                for asset_id, payload in db.execute(
                    "SELECT asset_id, json_extract(payload_json,'$.asset') FROM scan_assets "
                    f"WHERE run_id=? AND asset_id IN ({','.join('?' * len(chunk))})", (run, *chunk),
                ):
                    pending.remove(asset_id)
                    if matches(asset_id, payload):
                        self.awaiting.discard(asset_id)
            if not pending:
                break
        unscanned = self.awaiting.copy()

        def retained(asset_id, payload):
            if asset_id not in unscanned and matches(asset_id, payload):
                return True
            self.awaiting.add(asset_id)
            return False

        db.create_function("matches_scan", 2, retained)
        return "AND matches_scan(f.asset_id, json_extract(f.payload_json,'$.asset')) "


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

    def record_scan(self, results: Sequence[QueryResult], *, channels: Sequence[str] = (),
                    attempt_id: str | None = None, inventory_incomplete: bool = False) -> tuple[str, list[int]]:
        self.initialize()
        run_id = str(uuid.uuid4())
        started = completed = _timestamp()
        event_ids: list[int] = []
        try:
            with self.transaction() as db:
                observed = set()
                findings = [item for result in results for item in result.findings]
                coverage_warnings = sum(result.coverage is not None for result in results)
                degraded = any(
                    health.status in {HealthStatus.FAILED, HealthStatus.DEGRADED}
                    for result in results for health in result.source_health
                    if health.source not in OPTIONAL_SOURCES
                )
                status = "failed" if inventory_incomplete or coverage_warnings or degraded else "completed"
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

                db.execute(
                    "INSERT INTO runs VALUES (?,?,?,?,?,?,?)",
                    (run_id, started, completed, status, len(results), len(findings), coverage_warnings),
                )
                for result in results:
                    try:
                        validate_client_name(result.asset.client)
                    except ValueError as exc:
                        raise StateError(str(exc)) from None
                    scan_assets_rows.append((
                        run_id, result.asset.asset_id, json.dumps({"asset": result.asset.to_dict(),
                            "coverage": result.coverage.value if result.coverage else None,
                            "coverage_reason": result.coverage_reason}, ensure_ascii=False),
                    ))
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
                    for finding in result.findings:
                        identifiers = finding.vulnerability.identifiers
                        if not identifiers:
                            raise StateError("finding requires a primary advisory identifier")
                        # Prefer an existing persisted identity. A later CVE alias
                        # must not turn a known advisory into a new alert.
                        identifier_set = set(identifiers)
                        marks = ",".join("?" for _ in identifiers)
                        alias_rows = db.execute(
                            # One lookup per index. A single OR would read every alias of the asset.
                            f"SELECT alias,primary_id FROM advisory_aliases WHERE asset_id=? AND alias IN ({marks})"
                            f" UNION SELECT alias,primary_id FROM advisory_aliases WHERE asset_id=? AND primary_id IN ({marks})",
                            (finding.asset.asset_id, *identifiers) * 2).fetchall()
                        linked = {row[1] for row in alias_rows if row[0] in identifier_set}
                        candidates = sorted(set(identifiers) | linked)
                        marks = ",".join("?" for _ in candidates)
                        previous_rows = db.execute(
                            f"SELECT cve_id,fingerprint,first_seen,payload_json FROM current_findings WHERE asset_id=? AND cve_id IN ({marks}) ORDER BY first_seen,cve_id",
                            (finding.asset.asset_id, *candidates)).fetchall()
                        previous = previous_rows[0] if previous_rows else None
                        primary = previous["cve_id"] if previous else finding.vulnerability.primary_id
                        identity = (finding.asset.asset_id, primary)
                        if identity in observed or any((finding.asset.asset_id, candidate) in observed for candidate in candidates):
                            raise StateError("unreconciled advisory alias collision in scan")
                        observed.add(identity)
                        finding = replace(finding, vulnerability=replace(finding.vulnerability, advisory_id=primary))
                        primary_id = primary.strip().upper()
                        # Freeze the known alias closure with this run. Delivery
                        # must not depend on later changes to the alias ledger.
                        snapshot_identifiers = set(finding.vulnerability.identifiers)
                        if all(row[0] in identifier_set and row[1] in identifier_set for row in alias_rows):
                            snapshot_identifiers.update(candidates)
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
                            snapshot_identifiers.update(row[0] for row in known)
                        for identifier in sorted(snapshot_identifiers):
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
                        failed_sources = {health.source for health in result.source_health if health.status != HealthStatus.OK}
                        core_sources = {"osv"} if result.asset.identity_path in {"purl", "ecosystem", "commit"} else {"nvd", "cve_list", "euvd"}
                        core_incomplete = any(health.source in core_sources and health.status in {HealthStatus.FAILED, HealthStatus.DEGRADED} for health in result.source_health)
                        if previous and core_incomplete and not finding.vulnerability.rejected:
                            # Retain the last observation rather than turn a failed
                            # applicability refresh into a resolution or new baseline.
                            # Optional fields and evidence are not authoritative, so
                            # replace only those in the current row with this scan's
                            # view; an empty result clears them.
                            retained = json.loads(previous["payload_json"])
                            current = json.loads(json.dumps(finding.to_dict(), sort_keys=True, ensure_ascii=False))
                            retained_vulnerability = retained.get("vulnerability")
                            current_vulnerability = current.get("vulnerability", {})
                            if isinstance(retained_vulnerability, dict):
                                for field in (*VULNCHECK_FIELDS, *CVEDB_FIELDS):
                                    value = current_vulnerability.get(field)
                                    if value is None:
                                        retained_vulnerability.pop(field, None)
                                    else:
                                        retained_vulnerability[field] = value
                            retained["evidence"] = [
                                item for item in retained.get("evidence", ())
                                if not (isinstance(item, dict) and item.get("source") in OPTIONAL_SOURCES)
                            ] + [
                                item for item in current.get("evidence", ())
                                if isinstance(item, dict) and item.get("source") in OPTIONAL_SOURCES
                            ]
                            db.execute(
                                "UPDATE current_findings SET payload_json=? WHERE asset_id=? AND cve_id=?",
                                (
                                    json.dumps(retained, sort_keys=True, ensure_ascii=False),
                                    finding.asset.asset_id,
                                    primary,
                                ),
                            )
                            continue
                        if previous and failed_sources.intersection({"cisa_kev", "eu_kev", "epss"}):
                            old = json.loads(previous["payload_json"])
                            old_vuln = old["vulnerability"]
                            updates = {}
                            for source, fields in (("cisa_kev", ("cisa_kev",)), ("eu_kev", ("eu_kev",))):
                                if source in failed_sources:
                                    updates.update({field: old_vuln[field] for field in fields})
                            # Historical KEV claims keep their original retrieval
                            # time; source_health describes the failed refresh.
                            from .models import Evidence
                            old_evidence = tuple(Evidence(**{**item, "retrieved_at": datetime.fromisoformat(item["retrieved_at"])}) for item in old["evidence"] if item["source"] in failed_sources.intersection({"cisa_kev", "eu_kev"}))
                            finding = replace(finding, vulnerability=replace(finding.vulnerability, **updates), evidence=tuple(item for item in finding.evidence if item.source not in failed_sources.intersection({"cisa_kev", "eu_kev"})) + old_evidence)
                        payload_dict = finding.to_dict()
                        payload = json.dumps(payload_dict, sort_keys=True, ensure_ascii=False)
                        fingerprint = _payload_fingerprint(payload_dict)
                        # Recompute existing enrichment-bearing observations
                        # with the same material policy to avoid an upgrade
                        # alert storm. Historical payloads/events stay intact.
                        previous_fingerprint = previous["fingerprint"] if previous else None
                        if previous:
                            old_payload = json.loads(previous["payload_json"])
                            if any(item["role"] == "cve_enrichment" or item["source"] == "osv" for item in old_payload["evidence"]):
                                previous_fingerprint = _payload_fingerprint(old_payload)
                        event_type = "new" if previous is None else ("changed" if previous_fingerprint != fingerprint else None)
                        first_seen = previous["first_seen"] if previous else completed
                        # Keep historical finding/event/delivery rows byte-for-byte.
                        # The alias index selects a single current representative.
                        alias_primaries = {row[0]: row[1] for row in alias_rows if row[0] in identifier_set}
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
                            (finding.asset.asset_id, primary, first_seen, completed, fingerprint, payload),
                        )
                        scan_finding_detail_rows.append((
                            run_id, finding.asset.asset_id, primary, first_seen, completed, payload,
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
        except (sqlite3.Error, OSError) as exc:
            raise StateError(f"scan state transaction failed: {exc}") from exc
        return run_id, event_ids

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
            if not include_cvedb_only:
                visible = """WHERE NOT (json_extract(e.payload_json, '$.reason') IS ?
                                  AND json_extract(e.payload_json, '$.applicability') IS 'needs_review')"""
                params = (CVEDB_ONLY_REASON,)
                # Accepted totals are historical. Only check the payload of outstanding deliveries.
                counts_filter = f"""WHERE d.state='accepted' OR EXISTS (
                    SELECT 1 FROM events e {visible} AND e.event_id=d.event_id)"""

            def recent(part, sql):
                if part not in parts:
                    return []
                return _recent_alerts(db.execute(sql, (*params, RECENT_ROW_LIMIT + 1)),
                                      vulncheck=include_vulncheck, cvedb=include_cvedb_only,
                                      newest_scan_first=part == "events")

            latest = one("SELECT * FROM runs ORDER BY completed_at DESC LIMIT 1")
            run_id = latest["run_id"] if latest else ""
            only_asset = "" if asset_id is None else " AND asset_id=?"
            asset_values = () if asset_id is None else (asset_id,)
            if summarize_findings:
                # Guard JSON extraction so one truncated record cannot abort the list.
                payload = (
                    "CASE WHEN json_valid(payload_json) "
                    f"THEN json_extract(payload_json,{','.join('?' * len(_SUMMARY_PATHS))}) END"
                )
                payload_values, decode = _SUMMARY_PATHS, _finding_summary
            else:
                payload, payload_values, decode = "payload_json", (), json.loads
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

            findings = []
            incomplete = False
            for row in read("findings", findings_sql, (*payload_values, *asset_values)):
                finding = decode(row["payload"])
                if summarize_findings and finding is None:
                    incomplete = True
                    continue
                findings.append({
                    "key": (row["asset_id"], row["cve_id"]), "finding": finding,
                    "first_seen": row["first_seen"], "last_seen": row["last_seen"],
                })
            if incomplete and not findings:
                raise StateError("No readable findings")
            snapshot = {
                "latest": latest,
                "successful": one("SELECT * FROM runs WHERE status='completed' ORDER BY completed_at DESC LIMIT 1"),
                "attempt": one("SELECT * FROM scan_attempts ORDER BY started_at DESC LIMIT 1"),
                "findings": findings,
                "findings_incomplete": incomplete,
                "assets": [json.loads(row[0]) for row in read("assets", f"SELECT payload_json FROM scan_assets WHERE run_id=?{only_asset}", (run_id, *asset_values))],
                "health": [dict(row) for row in read("health", health_sql, (run_id, *asset_values))],
                "events": recent("events", f"""
                    SELECT event_id,run_id,occurred_at,asset_id,cve_id,event_type,{_RECENT_PAYLOAD} AS payload_json
                    FROM events e {visible} ORDER BY event_id DESC LIMIT ?"""),
                # Sort narrow delivery rows before reading event JSON. LIMIT -1
                # keeps SQLite from flattening this sort without cutting any rows.
                "deliveries": recent("deliveries", f"""
                    SELECT d.event_id,d.channel,d.state,d.attempts,d.updated_at,
                           e.run_id,e.asset_id,e.cve_id,{_RECENT_PAYLOAD} AS payload_json
                    FROM (SELECT event_id,channel,state,attempts,updated_at FROM deliveries
                          ORDER BY updated_at DESC,event_id DESC,channel LIMIT -1) d
                    JOIN events e ON e.event_id=d.event_id
                    {visible} ORDER BY d.updated_at DESC,d.event_id DESC,d.channel LIMIT ?"""),
                "delivery_counts": [dict(row) for row in read("deliveries", f"""
                    SELECT channel,state,COUNT(*) AS count FROM deliveries d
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
                                       ORDER BY strftime('%Y-%m-%d %H:%M:%f', completed_at) DESC, run_id DESC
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

    def finding_payloads(self, db: sqlite3.Connection, keys: Sequence[tuple[str, str]]) -> list[dict]:
        """Read the complete findings for the rows a page shows, in the same order."""
        query = "SELECT payload_json FROM current_findings WHERE asset_id=? AND cve_id=?"
        return [json.loads(db.execute(query, key).fetchone()[0]) for key in keys]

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

    def history(self, *, asset_id: str | None = None, cve_id: str | None = None, limit: int = 100, before_event_id: int | None = None) -> list[dict[str, object]]:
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
                WHERE requested.asset_id=events.asset_id AND requested.alias=? AND historical.alias=events.cve_id))""")
            values.extend((cve_id, cve_id))
        if before_event_id is not None:
            if type(before_event_id) is not int or not 1 <= before_event_id <= 2**63 - 1:
                raise StateError("history cursor must be a positive event ID")
            clauses.append("event_id<?"); values.append(before_event_id)
        where = " WHERE " + " AND ".join(clauses) if clauses else ""
        with self.reading() as db:
            rows = db.execute(f"SELECT event_id,run_id,occurred_at,asset_id,cve_id,event_type FROM events{where} ORDER BY event_id DESC LIMIT ?", (*values, limit)).fetchall()
            return [dict(row) for row in rows]

    def latest_findings(self) -> list[dict[str, object]]:
        self.initialize()
        with closing(self._connect()) as db:
            return [json.loads(row[0]) for row in db.execute("SELECT payload_json FROM current_findings f WHERE NOT EXISTS (SELECT 1 FROM advisory_aliases a WHERE a.asset_id=f.asset_id AND a.alias=f.cve_id AND a.primary_id!=f.cve_id) ORDER BY asset_id,cve_id")]

    def finding_summary(self, asset_ids: Sequence[str], *, scans=None) -> dict[str, tuple[int, float | None]]:
        """Return the count of current findings and the highest CVSS score per asset ID.

        Read-only. Assets without findings are absent. A finding with no score counts
        toward the total, and the score is None when no finding of the asset has one.
        """
        unique = list(dict.fromkeys(asset_ids))
        if not unique or not self.path.exists():
            return {}
        summary: dict[str, tuple[int, float | None]] = {}
        try:
            with closing(sqlite3.connect(f"{self.path.resolve().as_uri()}?mode=ro", uri=True, timeout=5)) as db:
                db.execute("BEGIN")
                scan_clause = scans.prepare(db) if scans else ""
                for start in range(0, len(unique), 500):
                    chunk = unique[start:start + 500]
                    marks = ",".join("?" for _ in chunk)
                    for row in db.execute(
                        "SELECT asset_id, COUNT(*), MAX(json_extract(payload_json,'$.vulnerability.cvss_score')) "
                        f"FROM current_findings f WHERE asset_id IN ({marks}) "
                        "AND COALESCE(json_extract(payload_json,'$.applicability'),'') != 'not_affected' "
                        f"{scan_clause}"
                        "AND NOT EXISTS (SELECT 1 FROM advisory_aliases a WHERE a.asset_id=f.asset_id "
                        "AND a.alias=f.cve_id AND a.primary_id!=f.cve_id) GROUP BY asset_id",
                        chunk,
                    ):
                        score = row[2]
                        summary[row[0]] = (int(row[1]), float(score) if isinstance(score, (int, float)) else None)
        except sqlite3.OperationalError as exc:
            if scans is None and "no such table" in str(exc):
                return {}
            raise StateError(f"cannot read findings: {exc}") from exc
        except sqlite3.Error as exc:
            raise StateError(f"cannot read findings: {exc}") from exc
        return summary

    def history_event(self, event_id: int) -> dict | None:
        with self.reading() as db:
            row = db.execute("SELECT event_id,occurred_at,event_type,payload_json FROM events WHERE event_id=?", (event_id,)).fetchone()
            return {"event_id": row["event_id"], "occurred_at": row["occurred_at"], "event_type": row["event_type"],
                    "finding": json.loads(row["payload_json"])} if row else None
