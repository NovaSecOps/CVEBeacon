"""Client assignment and read-only correlation with inventory findings.

Inventory assets may carry an optional ``client`` label. A watch CVE affects a
client when the latest successful inventory scan recorded an ``affected`` or
``needs_review`` finding for that CVE on one of the client's assets.
Assets without a client label are counted separately with the same statuses.

Correlation reads the run-scoped snapshot written by ``StateStore.record_scan``
(``scan_asset_clients`` and ``scan_findings``), never the mutable
``current_findings`` cache. The newest run with ``status='completed'`` is the
only scan considered. Client names stay local; they are never sent to public
sources.
"""

from __future__ import annotations

import heapq
import html
import json
import re
import sqlite3
from collections import defaultdict
from contextlib import closing, contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Callable, Iterable, Mapping, Sequence

from .optional_sources import CVEDB_ONLY_REASON
from .watch.catalog import DEFAULT_LANGUAGE, catalog_for, translate

OWNER_CHECK = "Verify current owners and installed versions before reporting."
MAX_REQUESTED_CVES = 100
MAX_IMPACT_CLIENTS = 100
MAX_IMPACT_ROWS = MAX_REQUESTED_CVES * MAX_IMPACT_CLIENTS
MAX_SUMMARY_CLIENTS = 1000
MAX_CLIENT_FINDINGS = 100
MAX_CLIENT_CVES = 100_000
AFFECTED_STATUSES = ("affected", "needs_review")
_MARKDOWN_SPECIAL = re.compile(r"([\\`*_{}\[\]()#+\-.!|~])")


@dataclass(frozen=True, slots=True)
class ClientImpact:
    """One client affected by a CVE, with the number of matching assets."""

    name: str
    assets: int
    status: str


@dataclass(frozen=True, slots=True)
class ClientImpacts:
    """Bounded client impacts for one CVE and the count left out."""

    clients: tuple[ClientImpact, ...] = ()
    omitted: int = 0

    def __bool__(self) -> bool:
        return bool(self.clients)

    def __iter__(self):
        return iter(self.clients)

    def __len__(self) -> int:
        return len(self.clients)

    def __getitem__(self, index):
        return self.clients[index]


@dataclass(frozen=True, slots=True)
class UnassignedAssetImpacts:
    """Counts of client-less assets affected by one CVE in a scan run."""

    affected: int = 0
    needs_review: int = 0

    def __bool__(self) -> bool:
        return bool(self.affected or self.needs_review)


@dataclass(frozen=True, slots=True)
class ClientFinding:
    cve_id: str
    status: str
    is_cve: bool = True


@dataclass(frozen=True, slots=True)
class ClientSummary:
    name: str
    assets: int
    findings: tuple[ClientFinding, ...]
    omitted_findings: int = 0
    affected: int = 0
    review_assets: int = 0
    inconclusive: int = 0

    @property
    def needs_review(self) -> int:
        return len(self.findings) + self.omitted_findings - self.affected


@dataclass(frozen=True, slots=True)
class ScanInfo:
    run_id: str
    completed_at: str
    coverage_unknown_count: int = 0

    @property
    def coverage_warning(self) -> str:
        count = self.coverage_unknown_count
        if not count:
            return ""
        return f"Across all clients, {count} asset{'s' if count != 1 else ''} could not be fully checked."


def _connect(path: str | Path) -> sqlite3.Connection | None:
    source = Path(path)
    try:
        if not source.is_file():
            return None
        uri = source.resolve().as_uri() + "?mode=ro"
        connection = sqlite3.connect(uri, uri=True, timeout=5.0)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA query_only = ON")
        return connection
    except (sqlite3.Error, OSError, ValueError):
        return None


@contextmanager
def inventory_snapshot(path: str | Path, *, status=None):
    """Pin one read-only inventory view for all lookups on a page."""
    connection = _connect(path)
    if connection is None:
        if status is not None:
            try:
                Path(path).stat()
            except FileNotFoundError:
                pass  # Watch can be used before the first inventory scan.
            except OSError:
                status["unreadable"] = True
            else:
                status["unreadable"] = True
        yield None
        return
    with closing(connection):
        try:
            connection.execute("BEGIN")
        except sqlite3.Error:
            if status is not None:
                status["unreadable"] = True
            yield None
            return
        yield connection


def _read(path: str | Path | sqlite3.Connection | None, operation, default, *, status=None):
    try:
        if path is None:
            return default
        if isinstance(path, sqlite3.Connection):
            return operation(path)
        with inventory_snapshot(path, status=status) as db:
            return operation(db) if db is not None else default
    except (sqlite3.Error, OSError, TypeError, ValueError, KeyError):
        if status is not None:
            status["unreadable"] = True
        return default


def _fetch(cursor: sqlite3.Cursor, limit: int) -> list[sqlite3.Row]:
    return cursor.fetchmany(limit + 1)


def _latest_successful_scan(db: sqlite3.Connection) -> ScanInfo | None:
    row = db.execute(
        "SELECT run_id,completed_at,coverage_unknown_count FROM runs WHERE status='completed' "
        "ORDER BY rowid DESC LIMIT 1"
    ).fetchone()
    if row is None:
        return None
    return ScanInfo(str(row["run_id"]), str(row["completed_at"]), row["coverage_unknown_count"])


def scan_is_old(value: str | None, now: datetime) -> bool:
    if not value:
        return True
    try:
        timestamp = datetime.fromisoformat(value)
        return timestamp.tzinfo is None or now - timestamp > timedelta(hours=24) or timestamp > now + timedelta(minutes=5)
    except (TypeError, ValueError):
        return True


def scan_report_warning(scan, attempt):
    """Keep the same ownership caveat in actions, tickets and statements."""
    if not scan:
        if attempt:
            return "No successful inventory scan is available, so exposure is unknown. " + OWNER_CHECK
        return ""
    reasons = []
    if scan.coverage_warning:
        reasons.append(scan.coverage_warning)
    if attempt and attempt["run_id"] != scan.run_id and attempt["status"] in {"running", "failed"}:
        reasons.append("A newer scan has no recorded completion." if attempt["status"] == "running" else "A newer scan is incomplete.")
    if scan_is_old(scan.completed_at, datetime.now(UTC)):
        reasons.append("The last successful scan may be out of date.")
    return " ".join([*reasons, OWNER_CHECK]) if reasons else ""


def _display_name(names: Iterable[str]) -> str:
    values = set(names)
    return min(values, key=lambda item: (item.casefold(), item)) if values else ""


def latest_successful_scan(path: str | Path | sqlite3.Connection | None, *, status=None) -> ScanInfo | None:
    """Return the newest completed inventory run, if the state database exists."""
    return _read(path, _latest_successful_scan, None, status=status)


def latest_recorded_scan(path: str | Path, client: str | None = None, *, job_run=None) -> dict | None:
    """Include saved observations with incomplete coverage on the job page."""
    def read(db):
        scan = db.execute(
            "SELECT run_id, completed_at, status, coverage_unknown_count FROM runs "
            "ORDER BY rowid DESC LIMIT 1"
        ).fetchone()
        if not scan:
            return None
        if job_run and job_run != scan["run_id"] and db.execute(
                "SELECT 1 FROM runs WHERE run_id=?", (job_run,)).fetchone():
            return dict(scan, superseded=True)
        if client and scan["status"] == "completed" and scan_client_name(db, scan["run_id"], client) == client:
            earlier = db.execute(
                "SELECT 1 FROM runs WHERE status='completed' AND run_id<>? AND completed_at<=? LIMIT 1",
                (scan["run_id"], scan["completed_at"]),
            ).fetchone()
            return dict(scan, client=client, progress=bool(earlier))
        return dict(scan)

    return _read(path, read, None)


def _requested_names(cve_ids: Iterable[str]) -> dict[str, str]:
    output: dict[str, str] = {}
    for value in cve_ids:
        text = str(value).strip().upper()
        if text:
            output.setdefault(text, text)
    return output


@dataclass(frozen=True)
class _ScanSource:
    table: str = "scan_findings"
    parameters: tuple[str, ...] = ()


_ALL_SCAN_ROWS = _ScanSource()


def _index_detail_keys(db, run_id, identifiers):
    """Resolve non-exact advisory spellings once for all lookups in this batch."""
    # The normal path is an exact primary-key lookup. Only visit other details
    # on assets where that failed, even if the run has many unrelated assets.
    aliases = {}
    for asset, key, saved in db.execute(
        "WITH missing AS ("
        " SELECT DISTINCT f.asset_id,f.advisory_id FROM scan_findings f"
        " LEFT JOIN scan_finding_details d USING (run_id,asset_id,advisory_id)"
        " WHERE f.run_id=? AND f.identifier IN (SELECT value FROM json_each(?)) AND d.asset_id IS NULL"
        ") SELECT d.asset_id,upper(trim(d.advisory_id)),d.advisory_id"
        " FROM (SELECT DISTINCT asset_id FROM missing) m"
        " CROSS JOIN scan_finding_details d ON d.asset_id=m.asset_id AND d.run_id=?"
        " WHERE (d.asset_id,upper(trim(d.advisory_id))) IN (SELECT asset_id,advisory_id FROM missing)",
        (run_id, json.dumps(list(identifiers)), run_id),
    ):
        aliases.setdefault((asset, key), saved)
    db.create_function("scan_detail_key", 2, lambda asset, key: aliases.get((asset, key), key))


def _saved_detail_value(value, *, batch=False):
    """Use the primary key first, then the original spelling of a package alias."""
    def lookup(condition):
        return (
            f"(SELECT {value} FROM scan_finding_details d "
            f"WHERE d.run_id=f.run_id AND d.asset_id=f.asset_id AND {condition})"
        )

    if batch:
        return lookup("d.advisory_id=scan_detail_key(f.asset_id,f.advisory_id)")
    exact = lookup("d.advisory_id=f.advisory_id")
    fallback = lookup("upper(trim(d.advisory_id))=f.advisory_id")
    return f"coalesce({exact},{fallback})"


def _scan_source(db, include_cvedb_only, filter_status=None, *, bulk_run=None, clients=(), batch=False):
    """Keep unknown reviews visible and flag only the rows actually considered."""
    if include_cvedb_only:
        return _ALL_SCAN_ROWS

    def unknown(identifier):
        if filter_status is not None:
            filter_status["incomplete"] = True
            if bulk_run is None:
                filter_status.setdefault("uncertain", set()).add(identifier)
        return 1

    db.create_function("unverified_source", 1, unknown)
    warning = "unverified_source(f.identifier)"
    if clients:
        # SQLite can evaluate this predicate before joining the client table.
        # Only a missing detail in the requested scope should raise a warning.
        members = ",".join("?" for _ in clients)
        column = "trim(client_key)" if "" in clients else "client_key"
        scope = f"{column} IN ({members})"
        warning = (
            "CASE WHEN EXISTS (SELECT 1 FROM scan_asset_clients "
            f"WHERE run_id=f.run_id AND asset_id=f.asset_id AND {scope}) THEN {warning} ELSE 1 END"
        )
    reason = "NULL"
    if db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='scan_finding_details'").fetchone():
        # Empty, non-text and unreadable reasons cannot establish the source.
        value = (
            "CASE WHEN json_valid(payload_json) THEN CASE WHEN json_type(payload_json,'$.reason')='text' "
            "THEN trim(json_extract(payload_json,'$.reason')) END END"
        )
        if bulk_run is not None and not clients and filter_status is None:
            # Ownership can disagree with the index. Check all visible assets,
            # building the disabled-source set only once for mixed-case aliases.
            return _ScanSource(
                "(SELECT f.* FROM scan_findings f WHERE f.applicability <> 'needs_review' OR CASE WHEN "
                "(f.asset_id,f.advisory_id) IN (SELECT asset_id,upper(trim(advisory_id)) "
                f"FROM scan_finding_details WHERE run_id=? AND {value}=?) THEN 0 ELSE 1 END)",
                (bulk_run, CVEDB_ONLY_REASON),
            )
        if bulk_run is None or not clients:
            reason = _saved_detail_value(f"coalesce({value},'')", batch=batch)
        else:
            # SQLite builds each membership set once, even with missing details.
            def known(condition):
                return (
                    "(f.asset_id,f.advisory_id) IN (SELECT asset_id,upper(trim(advisory_id)) "
                    "FROM scan_finding_details WHERE run_id=? AND asset_id IN "
                    f"(SELECT asset_id FROM scan_asset_clients WHERE run_id=? AND {scope}) AND {condition})"
                )

            hidden = known(f"{value} = ?")
            verified = known(f"nullif({value},'') IS NOT NULL")
            return _ScanSource(
                "(SELECT f.* FROM scan_findings f WHERE f.applicability <> 'needs_review' "
                f"OR CASE WHEN {hidden} THEN 0 WHEN {verified} THEN 1 ELSE {warning} END)",
                (bulk_run, bulk_run, *clients, CVEDB_ONLY_REASON, bulk_run, bulk_run, *clients, *clients),
            )
    return _ScanSource(
        "(SELECT f.* FROM scan_findings f WHERE f.applicability <> 'needs_review' "
        f"OR coalesce(nullif({reason},'') <> ?,{warning}))",
        (CVEDB_ONLY_REASON, *clients),
    )


def _impact_rows(
    db: sqlite3.Connection, run_id: str, names: Sequence[str], offset: int = 0, *, source=_ALL_SCAN_ROWS
) -> list[sqlite3.Row]:
    marks = ",".join("?" for _ in names)
    cursor = db.execute(
        "SELECT identifier, client, assets, rank, total, rn FROM ("
        " SELECT sf.identifier AS identifier, sac.client_key AS client_key,"
        " MIN(sac.client) AS client,"
        " COUNT(DISTINCT sf.asset_id) AS assets,"
        " MIN(CASE sf.applicability WHEN 'affected' THEN 1 ELSE 2 END) AS rank,"
        " COUNT(*) OVER (PARTITION BY sf.identifier) AS total,"
        " ROW_NUMBER() OVER ("
        "PARTITION BY sf.identifier ORDER BY sac.client_key"
        ") AS rn"
        f" FROM {source.table} sf JOIN scan_asset_clients sac"
        " ON sac.run_id = sf.run_id AND sac.asset_id = sf.asset_id"
        " WHERE sf.run_id = ? AND TRIM(sac.client_key) <> ''"
        " AND sf.applicability IN ('affected','needs_review')"
        " AND sf.identifier IN (" + marks + ")"
        " GROUP BY sf.identifier, sac.client_key"
        ") WHERE rn > ? AND rn <= ? ORDER BY identifier, rn",
        (*source.parameters, run_id, *names, offset, offset + MAX_IMPACT_CLIENTS),
    )
    return _fetch(cursor, MAX_IMPACT_ROWS)


def _unassigned_impact_rows(
    db: sqlite3.Connection,
    run_id: str,
    names: Sequence[str] | None = None,
    *,
    source=_ALL_SCAN_ROWS,
    cves_only: bool = False,
    limit: int | None = None,
) -> list[sqlite3.Row]:
    """Count client-less assets with indexed, per-CVE grouping."""
    clauses = [
        "sf.run_id = ?",
        "TRIM(sac.client_key) = ''",
        "sf.applicability IN ('affected','needs_review')",
    ]
    parameters: list[object] = [*source.parameters, run_id]
    if names:
        clauses.append("sf.identifier IN (" + ",".join("?" for _ in names) + ")")
        parameters.extend(names)
    if cves_only:
        clauses.append("sf.identifier LIKE 'CVE-%'")
    sql = (
        "WITH per_asset AS ("
        " SELECT sf.identifier AS identifier, sf.asset_id AS asset_id,"
        " MIN(CASE sf.applicability WHEN 'affected' THEN 1 ELSE 2 END) AS rank"
        f" FROM {source.table} sf JOIN scan_asset_clients sac"
        " ON sac.run_id = sf.run_id AND sac.asset_id = sf.asset_id"
        " WHERE "
        + " AND ".join(clauses)
        + " GROUP BY sf.identifier, sf.asset_id"
        ") SELECT identifier,"
        " SUM(CASE rank WHEN 1 THEN 1 ELSE 0 END) AS affected,"
        " SUM(CASE rank WHEN 2 THEN 1 ELSE 0 END) AS needs_review"
        " FROM per_asset GROUP BY identifier ORDER BY identifier"
    )
    if limit is not None:
        sql += " LIMIT ?"
        parameters.append(limit + 1)
    cursor = db.execute(sql, parameters)
    row_limit = limit if limit is not None else len(names or ())
    return _fetch(cursor, row_limit)


def _affected_from_run(
    db: sqlite3.Connection, run_id: str, requested: Mapping[str, str], *, offset: int = 0,
    source=_ALL_SCAN_ROWS,
) -> dict[str, ClientImpacts]:
    names = tuple(requested)
    collected: dict[str, dict[str, object]] = {}
    totals: dict[str, int] = {}
    for start in range(0, len(names), MAX_REQUESTED_CVES):
        chunk = names[start : start + MAX_REQUESTED_CVES]
        for row in _impact_rows(db, run_id, chunk, offset, source=source):
            cve_id = str(row["identifier"])
            key = str(row["client"]).casefold()
            entry = collected.setdefault(
                cve_id, {"names": set(), "assets": defaultdict(int), "status": {}}
            )
            entry["names"].add(str(row["client"]))
            entry["assets"][key] = int(row["assets"])
            previous = entry["status"].get(key)
            status = "affected" if int(row["rank"]) == 1 else "needs_review"
            if previous != "affected":
                entry["status"][key] = status
            totals[cve_id] = int(row["total"])
    output: dict[str, ClientImpacts] = {}
    for cve_id, entry in collected.items():
        values = [
            ClientImpact(
                _display_name(
                    name for name in entry["names"] if name.casefold() == key
                ),
                assets,
                entry["status"][key],
            )
            for key, assets in entry["assets"].items()
        ]
        values.sort(key=lambda item: (item.name.casefold(), item.name))
        output[cve_id] = ClientImpacts(
            tuple(values), max(0, totals.get(cve_id, len(values)) - len(values))
        )
    return output


def _unassigned_from_run(
    db: sqlite3.Connection, run_id: str, requested: Mapping[str, str], *, source=_ALL_SCAN_ROWS
) -> dict[str, UnassignedAssetImpacts]:
    names = tuple(requested)
    output: dict[str, UnassignedAssetImpacts] = {}
    for start in range(0, len(names), MAX_REQUESTED_CVES):
        chunk = names[start : start + MAX_REQUESTED_CVES]
        for row in _unassigned_impact_rows(db, run_id, chunk, source=source):
            output[str(row["identifier"])] = UnassignedAssetImpacts(
                int(row["affected"]), int(row["needs_review"])
            )
    return output


def affected_clients(
    path: str | Path, cve_ids: Iterable[str]
) -> dict[str, ClientImpacts]:
    """Return the clients affected by each requested CVE in the latest scan.

    Identifiers are matched case-insensitively because the snapshot stores them
    upper-cased, including CVE aliases of package advisories.
    """
    requested = _requested_names(cve_ids)
    if not requested:
        return {}

    def read(db: sqlite3.Connection):
        scan = _latest_successful_scan(db)
        if scan is None:
            return {}
        return _affected_from_run(db, scan.run_id, _verified_names(db, scan.run_id, requested))

    return _read(path, read, {})


def owner_agrees(key, label, owner):
    return (isinstance(label, str) and isinstance(owner, str) and key == label.casefold()
            and label.strip().casefold() == owner.strip().casefold())


_SAVED_OWNER_CONFLICT = (
    "CASE WHEN json_valid(d.payload_json) THEN CASE WHEN json_type(d.payload_json,'$.asset') IS NOT NULL THEN "
    "json_extract(d.payload_json,'$.asset.asset_id') IS NOT d.asset_id OR "
    "scan_owner_conflict(c.client_key,c.client,json_extract(d.payload_json,'$.asset.client')) END END"
)


def disputed_clients(db, run_id, include_cvedb_only):
    """Retain both sides of a disputed assignment so neither receives a partial report."""
    # Earlier history can hold only a version or an asset ID. Such a record
    # supplies no second label. Verify the membership key and any fields present.
    db.create_function("scan_owner_agrees", 3, owner_agrees)
    sources = [("scan_assets", "", ())]
    tables = {row[0] for row in db.execute(
        "SELECT name FROM sqlite_master WHERE type='table' AND name IN ('scan_finding_details','events')")}
    details = None
    if "scan_finding_details" in tables and db.execute(
            "SELECT 1 FROM scan_finding_details WHERE run_id=? LIMIT 1", (run_id,)).fetchone():
        details = "scan_finding_details"
    elif "events" in tables and db.execute("SELECT 1 FROM scan_findings WHERE run_id=? LIMIT 1", (run_id,)).fetchone():
        # Full details expire. Only a new event for this very observation can
        # supply a second owner. Changed events may retain an older assessment.
        details = """(SELECT a.run_id,e.asset_id,e.cve_id AS advisory_id,e.payload_json
            FROM scan_assets a CROSS JOIN events e ON e.asset_id=a.asset_id AND e.run_id=a.run_id
            WHERE e.event_type='new' AND EXISTS (
                SELECT 1 FROM scan_findings f WHERE f.run_id=a.run_id AND f.asset_id=a.asset_id
                AND f.advisory_id=upper(trim(e.cve_id))))"""
    if details:
        hidden = "" if include_cvedb_only else (
            " AND CASE WHEN json_valid(d.payload_json) THEN "
            "json_extract(d.payload_json,'$.applicability') IS NOT 'needs_review' OR "
            "json_extract(d.payload_json,'$.reason') IS NOT ? OR "
            # A review-only reason cannot hide a conflicting owner for an
            # affected finding that the client page and workbook still count.
            "EXISTS (SELECT 1 FROM scan_findings f WHERE f.run_id=d.run_id AND f.asset_id=d.asset_id "
            "AND f.advisory_id=upper(trim(d.advisory_id)) AND f.applicability='affected') END"
        )
        sources.append((details, hidden, () if include_cvedb_only else (CVEDB_ONLY_REASON,)))
    # The checks below start from saved records. Also catch an indexed member
    # whose corresponding asset is missing or unreadable.
    disputed = {
        value.strip().casefold()
        for row in db.execute(
            "SELECT c.client_key,c.client FROM scan_asset_clients c "
            "LEFT JOIN scan_assets a USING (run_id,asset_id) "
            "WHERE c.run_id=? AND (a.asset_id IS NULL OR NOT json_valid(a.payload_json))",
            (run_id,),
        )
        for value in row if isinstance(value, str) and value.strip()
    }
    for table, visibility, args in sources:
        for row in db.execute(
            "SELECT c.client_key,c.client,json_extract(d.payload_json,'$.asset.client') "
            f"FROM {table} d LEFT JOIN scan_asset_clients c USING (run_id,asset_id) "
            f"WHERE d.run_id=?{visibility} AND CASE WHEN json_valid(d.payload_json) THEN "
            "(json_type(d.payload_json,'$.asset.asset_id') IS NOT NULL AND "
            "json_extract(d.payload_json,'$.asset.asset_id') IS NOT d.asset_id) OR "
            "NOT scan_owner_agrees(c.client_key,c.client,CASE WHEN json_type(d.payload_json,'$.asset.client') IS NULL "
            "THEN c.client ELSE json_extract(d.payload_json,'$.asset.client') END) END",
            (run_id, *args),
        ):
            disputed.update(value.strip().casefold() for value in row if isinstance(value, str) and value.strip())
    return disputed


def _detail_conflicts(db, run_id, identifiers):
    """Cross-check a saved detail when it contains an asset, using the visible finding's key."""
    if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='scan_finding_details'").fetchone():
        return "0", ()
    if identifiers is not None:
        batch = len(identifiers) > 1
        if batch:
            # Both the ownership and disabled-source queries reuse this index.
            _index_detail_keys(db, run_id, identifiers)
        return _saved_detail_value(f"coalesce({_SAVED_OWNER_CONFLICT},0)", batch=batch), ()
    # Normalize each saved advisory once, even when a single asset has thousands of aliases.
    return (
        "(f.asset_id,f.advisory_id) IN (SELECT d.asset_id,upper(trim(d.advisory_id)) "
        "FROM scan_finding_details d LEFT JOIN scan_asset_clients c USING (run_id,asset_id) "
        f"WHERE d.run_id=? AND {_SAVED_OWNER_CONFLICT})",
        (run_id,),
    )


def unverified_owners(db, run_id, identifiers, source, *, by_asset=False, selected=()):
    """Check both sides of a client filter, including assets the index would leave out."""
    def conflict(key, label, owner):
        if owner_agrees(key, label, owner):
            return False
        # A missing record can affect any selection. With both records, warn
        # only when a disputed name or index key is part of this selection.
        if not selected or not isinstance(owner, str) or not isinstance(label, str):
            return True
        return any(isinstance(value, str) and value.strip().casefold() in selected for value in (key, owner, label))

    db.create_function("scan_owner_conflict", 3, conflict)
    detail, params = _detail_conflicts(db, run_id, identifiers)
    target = "f.asset_id" if by_asset else "f.identifier"
    applicable = "" if by_asset else "AND f.applicability IN ('affected','needs_review') "
    scope = "AND f.identifier IN (SELECT value FROM json_each(?)) " if identifiers is not None else ""
    args = (json.dumps(list(identifiers)),) if identifiers is not None else ()
    return {row[0] for row in db.execute(
        f"SELECT DISTINCT {target} FROM {source.table} f "
        "LEFT JOIN scan_asset_clients c ON c.run_id=f.run_id AND c.asset_id=f.asset_id "
        "LEFT JOIN scan_assets a ON a.run_id=f.run_id AND a.asset_id=f.asset_id "
        f"WHERE f.run_id=? {scope}{applicable}"
        "AND (CASE WHEN json_valid(a.payload_json) THEN "
        "json_extract(a.payload_json,'$.asset.asset_id') IS NOT f.asset_id OR "
        "scan_owner_conflict(c.client_key,c.client,json_extract(a.payload_json,'$.asset.client')) ELSE 1 END "
        f"OR {detail})",
        (*source.parameters, run_id, *args, *params),
    )}


def _verified_names(db, run_id, requested, source=_ALL_SCAN_ROWS, status=None):
    unknown = unverified_owners(db, run_id, requested, source)
    if status is not None:
        status["ownership_verified"] = not unknown
    if unknown and status is not None:
        status["incomplete"] = True
        status["ownership_unknown"] = True
        status["unverified_identifiers"] = unknown
    return {key: name for key, name in requested.items() if key not in unknown}


def affected_clients_and_unassigned(
    path: str | Path | sqlite3.Connection, cve_ids: Iterable[str], *, include_cvedb_only: bool = True, filter_status=None
) -> tuple[dict[str, ClientImpacts], dict[str, UnassignedAssetImpacts]]:
    """Return client impacts and no-client counts from the same successful run."""
    requested = _requested_names(cve_ids)
    if not requested:
        return {}, {}

    def read(db: sqlite3.Connection):
        scan = _latest_successful_scan(db)
        if filter_status is not None:
            filter_status["scan_completed_at"] = scan.completed_at if scan else None
            attempt = newer_scan_attempt(db, scan)
            filter_status["report_warning"] = scan_report_warning(scan, attempt)
            filter_status["newer_incomplete"] = bool(
                scan and attempt and attempt["run_id"] != scan.run_id and attempt["status"] in {"running", "failed"})
        if scan is None:
            return {}, {}
        source = _scan_source(db, include_cvedb_only, filter_status, batch=len(requested) > 1)
        verified = _verified_names(db, scan.run_id, requested, source, filter_status)
        return (
            _affected_from_run(db, scan.run_id, verified, source=source),
            _unassigned_from_run(db, scan.run_id, verified, source=source),
        )

    return _read(path, read, ({}, {}), status=filter_status)


def inventory_note(status, language=DEFAULT_LANGUAGE):
    """Describe the same scan that supplied the impact counts, without exposing raw metadata."""
    catalog = catalog_for(language)
    if status.get("unreadable"):
        return catalog["inventory_unverified"]
    stamp = status.get("scan_completed_at")
    if not stamp:
        return catalog["inventory_unverified"] if status.get("report_warning") else ""
    try:
        completed = datetime.fromisoformat(stamp)
        if completed.tzinfo is None:
            return catalog["inventory_unverified"]
        when = completed.astimezone(UTC).strftime("%Y-%m-%d %H:%M UTC")
    except (TypeError, ValueError, OverflowError):
        return catalog["inventory_unverified"]
    note = translate(catalog, "inventory_scan", when=when)
    if status.get("newer_incomplete"):
        note += " " + catalog["inventory_newer"]
    elif status.get("report_warning") or (status.get("incomplete") and not status.get("ownership_unknown")):
        note += " " + catalog["inventory_caution"]
    if status.get("ownership_unknown"):
        note += " " + catalog["inventory_owner"]
    return note


def _client_cves_from_run(
    db: sqlite3.Connection,
    run_id: str,
    wanted: Sequence[str],
    *,
    cve_id: str | None = None,
    include_cvedb_only: bool = True,
    filter_status: dict | None = None,
) -> tuple[tuple[str, ...], bool]:
    exact = " AND sf.identifier=?" if cve_id else ""
    limit = 1 if cve_id else MAX_CLIENT_CVES + 1
    placeholders = ",".join("?" for _ in wanted)

    source = _scan_source(db, include_cvedb_only, filter_status,
                          bulk_run=None if cve_id else run_id, clients=wanted)
    rows = db.execute(
        "SELECT DISTINCT sf.identifier FROM scan_asset_clients sac "
        f"CROSS JOIN {source.table} sf "
        "ON sac.run_id = sf.run_id AND sac.asset_id = sf.asset_id "
        f"WHERE sac.run_id=? AND sac.client_key IN ({placeholders}) "
        "AND sf.applicability IN ('affected','needs_review') "
        "AND sf.identifier LIKE 'CVE-%'" + exact + " ORDER BY sf.identifier LIMIT ?",
        (*source.parameters, run_id, *wanted, *((cve_id.upper(),) if cve_id else ()), limit),
    ).fetchmany(limit)
    return (tuple(str(row["identifier"]) for row in rows[:MAX_CLIENT_CVES]),
            not cve_id and len(rows) > MAX_CLIENT_CVES)


def _unassigned_cves_from_run(
    db: sqlite3.Connection, run_id: str, *, include_cvedb_only: bool = True, filter_status=None
) -> tuple[tuple[str, ...], bool]:
    rows = _unassigned_impact_rows(
        db, run_id, cves_only=True, limit=MAX_CLIENT_CVES,
        source=_scan_source(db, include_cvedb_only, filter_status, bulk_run=run_id, clients=("",))
    )
    identifiers = tuple(str(row["identifier"]) for row in rows[:MAX_CLIENT_CVES])
    return identifiers, len(rows) > MAX_CLIENT_CVES


def unassigned_cve_filter(path: str | Path) -> tuple[tuple[str, ...], bool]:
    """Return bounded CVEs with no-client affected or needs-review findings."""

    def read(db: sqlite3.Connection):
        scan = _latest_successful_scan(db)
        if scan is None:
            return (), False
        unknown = filter_ownership(db, scan.run_id, ("",), True)
        matches, overflow = _unassigned_cves_from_run(db, scan.run_id)
        return tuple(key for key in matches if key not in unknown), overflow

    return _read(path, read, ((), False))


def affected_clients_on_connection(
    db: sqlite3.Connection, cve_ids: Iterable[str]
) -> dict[str, ClientImpacts]:
    """Correlate through an existing read-only connection (Automation reader)."""
    return affected_clients_and_unassigned(db, cve_ids)[0]


def _client_visibility(db, run_id, names, include_cvedb_only):
    """Prepare a single indexed exclusion set for all advisories of these clients."""
    marks = ",".join("?" for _ in names)
    visibility = ""
    visibility_parameters = ()
    if not include_cvedb_only and db.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='scan_finding_details'"
    ).fetchone():
        # Collect the hidden findings of these clients once. The identifiers in
        # scan_findings are upper case. A plain NOT IN would search the whole
        # set again for every visible row.
        visibility = (
            " AND (sf.applicability <> 'needs_review' OR CASE WHEN (sf.asset_id, sf.advisory_id) IN ("
            " SELECT detail.asset_id, UPPER(TRIM(detail.advisory_id)) FROM scan_finding_details detail"
            " WHERE detail.run_id = ? AND json_extract(detail.payload_json, '$.reason') = ?"
            " AND detail.asset_id IN (SELECT asset_id FROM scan_asset_clients"
            " WHERE run_id = ? AND client_key IN (" + marks + "))) THEN 0 ELSE 1 END)"
        )
        visibility_parameters = (run_id, CVEDB_ONLY_REASON, run_id, *names)
    return visibility, visibility_parameters


def _client_page_rows(
    db: sqlite3.Connection, run_id: str, names: Sequence[str], *, include_cvedb_only: bool
) -> list[sqlite3.Row]:
    marks = ",".join("?" for _ in names)
    visibility, visibility_parameters = _client_visibility(db, run_id, names, include_cvedb_only)
    if visibility:
        # Keep SQLite from repeating the JSON check for both aggregates.
        visibility += " LIMIT -1"
    cursor = db.execute(
        "WITH visible AS ("
        " SELECT sac.client_key, sf.asset_id, sf.advisory_id, sf.identifier, sf.applicability"
        " FROM scan_asset_clients sac CROSS JOIN scan_findings sf"
        " ON sac.run_id = sf.run_id AND sac.asset_id = sf.asset_id"
        " WHERE sf.run_id = ? AND sf.applicability IN ('affected','needs_review')"
        " AND sac.client_key IN (" + marks + ")" + visibility +
        "), reviews AS ("
        " SELECT client_key, COUNT(DISTINCT asset_id) AS review_assets FROM visible"
        " WHERE applicability='needs_review' GROUP BY client_key"
        "), grouped AS ("
        " SELECT client_key, advisory_id,"
        " MIN(CASE WHEN identifier LIKE 'CVE-%' THEN identifier END) AS cve,"
        " MIN(CASE applicability WHEN 'affected' THEN 1 ELSE 2 END) AS rank"
        " FROM visible GROUP BY client_key, advisory_id"
        ")"
        " SELECT client_key, COALESCE(cve, advisory_id) AS display_id,"
        " COALESCE(review_assets,0) AS review_assets, rank, total, affected, rn FROM ("
        " SELECT grouped.*, COUNT(*) OVER (PARTITION BY client_key) AS total,"
        " SUM(rank=1) OVER (PARTITION BY client_key) AS affected,"
        " ROW_NUMBER() OVER ("
        "PARTITION BY client_key ORDER BY COALESCE(cve, advisory_id)"
        ") AS rn FROM grouped"
        ") LEFT JOIN reviews USING (client_key) WHERE rn <= ? ORDER BY client_key, rn",
        (run_id, *names, *visibility_parameters, MAX_CLIENT_FINDINGS),
    )
    return _fetch(cursor, len(names) * MAX_CLIENT_FINDINGS)


def client_highlights(path, scan, name, *, vulncheck, cvedb):
    """Rank the client's successful scan independently of the alphabetical page cap."""
    from .alert_groups import risk
    from .state import _SUMMARY_PAYLOAD, _decode, _list_finding, _valid_asset

    def candidates(db):
        key = name.strip().casefold()
        for identifier, encoded, summary in db.execute(
            f"SELECT asset_id, {_SUMMARY_PAYLOAD} FROM scan_asset_clients "
            "CROSS JOIN scan_finding_details USING (run_id, asset_id) "
            "WHERE run_id=? AND client_key=? ORDER BY asset_id, advisory_id",
            (scan.run_id, key),
        ):
            asset = _decode(encoded)
            if (not _valid_asset(asset) or asset["asset_id"] != identifier
                    or asset.get("client", "").strip().casefold() != key):
                continue
            finding = _list_finding(summary, asset)
            if not finding or finding["applicability"] not in AFFECTED_STATUSES:
                continue
            if not cvedb and finding["reason"] == CVEDB_ONLY_REASON and finding["applicability"] == "needs_review":
                continue
            vuln = finding["vulnerability"]
            exploited, score = risk(vuln, vulncheck=vulncheck, cvedb=cvedb)
            yield dict(asset=asset, status=finding["applicability"], exploited=exploited, score=score,
                       advisory=vuln.get("advisory_id") or vuln["cve_id"])

    def order(item):
        return item["status"] == "affected", item["exploited"], item["score"]

    # Older databases have no per-finding details. Keep the existing advisory list.
    return _read(path, lambda db: heapq.nlargest(3, candidates(db), key=order), [])


def client_page(
    path: str | Path, *, limit: int = 50, offset: int = 0, name: str | None = None,
    include_cvedb_only: bool = True, scan_status: dict | None = None,
) -> tuple[ScanInfo | None, tuple[ClientSummary, ...], int]:
    """Return one bounded page of clients with counts and current findings."""
    if limit < 1 or limit > 1000:
        raise ValueError("client page limit must be from 1 through 1000")
    if offset < 0:
        raise ValueError("client page offset must not be negative")

    def read(db: sqlite3.Connection):
        if scan_status is None:
            scan = _latest_successful_scan(db)
        else:
            # Read the attempt and successful snapshot in the same transaction.
            row = db.execute(
                "SELECT s.run_id, s.completed_at, "
                "(SELECT status FROM runs ORDER BY rowid DESC LIMIT 1) AS latest, "
                "(SELECT status FROM scan_attempts ORDER BY rowid DESC LIMIT 1) AS attempt "
                "FROM (SELECT 1) LEFT JOIN (SELECT run_id, completed_at FROM runs "
                "WHERE status='completed' ORDER BY rowid DESC LIMIT 1) s ON 1"
            ).fetchone()
            scan_status.update(failed=row["latest"] == "failed" or row["attempt"] == "failed",
                               unfinished=row["attempt"] == "running")
            scan = ScanInfo(row["run_id"], row["completed_at"]) if row["run_id"] else None
        if scan is None:
            return None, (), 0
        condition = "run_id=? AND client_key=? " if name is not None else "run_id=? AND client_key<>'' "
        parameters = (scan.run_id, name.strip().casefold()) if name is not None else (scan.run_id,)
        total = int(
            db.execute(
                "SELECT COUNT(DISTINCT client_key) FROM scan_asset_clients WHERE " + condition,
                parameters,
            ).fetchone()[0]
        )
        rows = db.execute(
            "SELECT client_key, MIN(client) AS client, COUNT(*) AS assets, "
            "SUM(CASE WHEN json_valid(payload_json) THEN json_type(payload_json,'$.coverage') IS NOT 'null' "
            "ELSE 1 END) AS inconclusive FROM scan_asset_clients "
            "LEFT JOIN scan_assets USING(run_id,asset_id) WHERE " + condition +
            "GROUP BY client_key ORDER BY client_key LIMIT ? OFFSET ?",
            (*parameters, limit, offset),
        ).fetchall()
        disputed = disputed_clients(db, scan.run_id, include_cvedb_only)
        if disputed:
            if scan_status is not None and (name is None or name.strip().casefold() in disputed):
                scan_status.update(incomplete=True, ownership_unknown=True)
            rows = [row for row in rows if str(row["client_key"]).strip().casefold() not in disputed
                    and str(row["client"]).strip().casefold() not in disputed]
        keys = [str(row["client_key"]) for row in rows]
        findings: dict[str, list[sqlite3.Row]] = defaultdict(list)
        totals: dict[str, int] = {}
        if keys:
            try:
                details = _client_page_rows(db, scan.run_id, keys, include_cvedb_only=include_cvedb_only)
            except sqlite3.Error:
                # Unreadable details cannot establish which findings are visible.
                if scan_status is None:
                    raise
                scan_status["incomplete"] = True
                return scan, (), total
            for row in details:
                findings[str(row["client_key"])].append(row)
                totals[str(row["client_key"])] = int(row["total"])
        clients = []
        for row in rows:
            key = str(row["client_key"])
            label = str(row["client"])
            values = findings.get(key, [])
            items = tuple(
                ClientFinding(
                    str(item["display_id"]),
                    "affected" if int(item["rank"]) == 1 else "needs_review",
                    str(item["display_id"]).startswith("CVE-"),
                )
                for item in values
            )
            clients.append(
                ClientSummary(
                    label,
                    int(row["assets"]),
                    items,
                    max(0, totals.get(key, len(items)) - len(items)),
                    int(values[0]["affected"]) if values else 0,
                    int(values[0]["review_assets"]) if values else 0,
                    int(row["inconclusive"]),
                )
            )
        return scan, tuple(clients), total

    return _read(path, read, (None, (), 0))


def scanned_client_keys(path: str | Path, run_id: str, names: Sequence[str]) -> set[str]:
    """Check managed profiles against the whole run, including later pages."""
    def read(db: sqlite3.Connection):
        found = set()
        for start in range(0, len(names), 500):
            batch = [name.casefold() for name in names[start:start + 500]]
            marks = ",".join("?" for _ in batch)
            found.update(row[0] for row in db.execute(
                "SELECT DISTINCT client_key FROM scan_asset_clients "
                f"WHERE run_id=? AND client_key IN ({marks})", (run_id, *batch),
            ))
        return found

    return _read(path, read, set())


def client_summaries(
    path: str | Path,
) -> tuple[ScanInfo | None, tuple[ClientSummary, ...]]:
    """Return up to the first bounded page of client summaries."""
    scan, clients, _ = client_page(path, limit=MAX_SUMMARY_CLIENTS)
    return scan, clients


def client_options(path: str | Path) -> tuple[tuple[str, ...], bool]:
    """Return bounded client choices and whether more choices exist."""
    def read(db: sqlite3.Connection):
        scan = _latest_successful_scan(db)
        if scan is None:
            return (), False
        rows = db.execute(
            "SELECT MIN(client) AS client FROM scan_asset_clients "
            "WHERE run_id=? AND client_key<>'' GROUP BY client_key "
            "ORDER BY client_key LIMIT ?",
            (scan.run_id, MAX_SUMMARY_CLIENTS + 1),
        ).fetchall()
        return (tuple(str(row["client"]) for row in rows[:MAX_SUMMARY_CLIENTS]),
                len(rows) > MAX_SUMMARY_CLIENTS)

    return _read(path, read, ((), False))


def client_names(path: str | Path) -> tuple[str, ...]:
    """Return the first bounded set of client labels; see client_options."""
    return client_options(path)[0]


def scan_client_name(db: sqlite3.Connection, run_id: str, name: str) -> str | None:
    """Use the same spelling as the Clients list, even for an empty selection."""
    key = name.strip().casefold()
    label = db.execute(
        "SELECT MIN(client) FROM scan_asset_clients WHERE run_id=? AND client_key=?",
        (run_id, key),
    ).fetchone()[0]
    return label if isinstance(label, str) and label.casefold() == key else None


def client_name(path: str | Path, name: str, *, status=None) -> str | None:
    """Resolve a selected client by exact indexed membership, beyond the choices."""
    if not name.strip():
        return None

    def read(db: sqlite3.Connection):
        scan = _latest_successful_scan(db)
        return scan_client_name(db, scan.run_id, name) if scan else None

    return _read(path, read, None, status=status)


def filter_ownership(db, run_id, selected, include_cvedb_only, *, cve_id=None, by_asset=False, status=None):
    """Use the same visible sources for the ownership check as for the results."""
    source = _scan_source(db, include_cvedb_only, bulk_run=None if cve_id else run_id)
    unknown = unverified_owners(db, run_id, (cve_id.upper(),) if cve_id else None,
                                source, by_asset=by_asset, selected=set(selected))
    if unknown and status is not None:
        status["ownership_unknown"] = True
        status["incomplete"] = True
    return unknown


def client_cve_filter(
    path: str | Path, name: str | tuple[str, ...], *, cve_id: str | None = None,
    include_cvedb_only: bool = True, filter_status: dict | None = None,
) -> tuple[tuple[str, ...], bool]:
    """Return matching CVEs and whether the set was truncated or unreadable."""
    names = (name,) if isinstance(name, str) else name
    wanted = tuple(dict.fromkeys(item.strip().casefold() for item in names if item.strip()))
    if not wanted:
        return (), False

    def read(db: sqlite3.Connection):
        scan = _latest_successful_scan(db)
        if scan is None:
            return (), False
        unknown = filter_ownership(db, scan.run_id, wanted, include_cvedb_only, cve_id=cve_id, status=filter_status)
        matches, overflow = _client_cves_from_run(db, scan.run_id, wanted, cve_id=cve_id,
                                                 include_cvedb_only=include_cvedb_only, filter_status=filter_status)
        return tuple(key for key in matches if key not in unknown), overflow

    return _read(path, read, ((), True), status=filter_status)


def explorer_cve_filter(
    path: str | Path,
    name: str | tuple[str, ...] = (),
    *,
    unassigned: bool = False,
    include_cvedb_only: bool = True,
    filter_status: dict | None = None,
) -> tuple[tuple[str, ...], bool]:
    """Return the explorer's client and no-client CVEs from one scan snapshot.

    Both selections share one read transaction and one successful-scan choice,
    so a scan committed during the request cannot mix snapshots. The union is
    deduplicated before the result limit applies.
    """
    names = (name,) if isinstance(name, str) else name
    wanted = tuple(dict.fromkeys(item.strip().casefold() for item in names if item.strip()))
    if not wanted and not unassigned:
        return (), False

    def read(db: sqlite3.Connection):
        scan = _latest_successful_scan(db)
        if scan is None:
            return None
        keys = (*wanted, "") if unassigned else wanted
        unknown = filter_ownership(db, scan.run_id, keys, include_cvedb_only, status=filter_status)
        selected: set[str] = set()
        if wanted:
            identifiers, overflow = _client_cves_from_run(
                db, scan.run_id, wanted, include_cvedb_only=include_cvedb_only, filter_status=filter_status)
            if overflow:
                return (), True
            selected.update(identifiers)
        if unassigned:
            identifiers, overflow = _unassigned_cves_from_run(
                db, scan.run_id, include_cvedb_only=include_cvedb_only, filter_status=filter_status)
            if overflow:
                return (), True
            selected.update(identifiers)
        selected.difference_update(unknown)
        if len(selected) > MAX_CLIENT_CVES:
            return (), True
        return tuple(sorted(selected)), False

    result = _read(path, read, None, status=filter_status)
    if result is None:
        if filter_status is not None:
            filter_status["incomplete" if filter_status.get("unreadable") else "no_scan"] = True
        return (), False
    return result


def client_cves(path: str | Path, name: str) -> tuple[str, ...]:
    """Return the first bounded set of client CVEs; see client_cve_filter."""
    return client_cve_filter(path, name)[0]


def _impact_parts(value) -> tuple[tuple[ClientImpact, ...], int]:
    if isinstance(value, ClientImpacts):
        return value.clients, value.omitted
    return tuple(value or ()), 0


def markdown_escape_client(value: str) -> str:
    """Render a client name as literal Markdown text, including raw HTML."""
    escaped = html.escape(value, quote=True)
    return _MARKDOWN_SPECIAL.sub(r"\\\1", escaped)


def format_client_names(
    impacts,
    *,
    language: str = DEFAULT_LANGUAGE,
    limit: int | None = None,
    escape: Callable[[str], str] | None = None,
) -> str:
    """Format a comma-separated client list, or an empty string."""
    clients, omitted = _impact_parts(impacts)
    if not clients:
        return ""
    catalog = catalog_for(language)
    shown = list(clients if limit is None else clients[:limit])
    labels = []
    for impact in shown:
        label = impact.name
        if impact.status == "needs_review":
            label = translate(catalog, "client_review_suffix", name=label)
        labels.append(escape(label) if escape is not None else label)
    text = ", ".join(labels)
    more = omitted + (len(clients) - len(shown) if limit is not None else 0)
    if more:
        text += ", " + translate(catalog, "affected_clients_more", count=more)
    return text


def format_affected_clients(
    impacts,
    *,
    language: str = DEFAULT_LANGUAGE,
    limit: int | None = None,
    escape: Callable[[str], str] | None = None,
) -> str:
    """Format the localized "Affected clients:" line, or an empty string."""
    names = format_client_names(
        impacts, language=language, limit=limit, escape=escape
    )
    if not names:
        return ""
    return translate(catalog_for(language), "affected_clients", clients=names)


def format_unassigned_assets(
    impacts: UnassignedAssetImpacts,
    *,
    language: str = DEFAULT_LANGUAGE,
) -> str:
    """Format the localized no-client asset summary, or an empty string."""
    if not impacts:
        return ""
    return translate(
        catalog_for(language),
        "unassigned_assets_line",
        affected=impacts.affected,
        needs_review=impacts.needs_review,
    )


def impacts_for(
    clients: Mapping[str, ClientImpacts | Sequence[ClientImpact]] | None,
    cve_id: str,
) -> ClientImpacts:
    if not clients:
        return ClientImpacts()
    value = clients.get(str(cve_id).strip().upper())
    if isinstance(value, ClientImpacts):
        return value
    return ClientImpacts(tuple(value or ()))


def unassigned_impacts_for(
    impacts: Mapping[str, UnassignedAssetImpacts] | None,
    cve_id: str,
) -> UnassignedAssetImpacts:
    """Return the bounded no-client counts for one CVE, if present."""
    if not impacts:
        return UnassignedAssetImpacts()
    value = impacts.get(str(cve_id).strip().upper())
    return (
        value
        if isinstance(value, UnassignedAssetImpacts)
        else UnassignedAssetImpacts()
    )


def newer_scan_attempt(db, scan):
    """Distinguish a newer attempt from a failure after this run was saved."""
    # Compare insertion order within each table. Use the clock only when
    # the saved run was recorded without a corresponding attempt.
    run = db.execute("""
        SELECT status, completed_at AS stamp, run_id FROM runs
        WHERE rowid > coalesce((SELECT rowid FROM runs WHERE run_id=?), 0)
        ORDER BY rowid DESC LIMIT 1""", (scan.run_id if scan else None,)).fetchone()
    since = max(run["stamp"] if run else "", scan.completed_at if scan else "")
    anchor = run["run_id"] if run else scan.run_id if scan else None
    attempt = db.execute("""
        SELECT status, coalesce(completed_at,started_at) AS stamp, run_id FROM scan_attempts
        WHERE run_id IS NULL AND coalesce(
            rowid > (SELECT max(rowid) FROM scan_attempts WHERE run_id=?),
            coalesce(completed_at,started_at) > ?)
        ORDER BY rowid DESC LIMIT 1""", (anchor, since)).fetchone()
    if attempt or run or not scan:
        return attempt or run
    return db.execute("""
        SELECT status, completed_at AS stamp, run_id FROM scan_attempts
        WHERE run_id=? AND status='failed' ORDER BY rowid DESC LIMIT 1""", (scan.run_id,)).fetchone()


def cve_scan(path: str | Path, identifier: str, *, limit: int = 100, clients=(), unassigned=False,
             client_offset: int = 0, include_cvedb_only: bool = True, filter_status=None):
    """Keep the scan time, newer attempt and all lists on one snapshot."""
    keys = [*(name.casefold() for name in clients), *([""] if unassigned else ())]

    def read(db):
        scan = _latest_successful_scan(db)
        attempt = newer_scan_attempt(db, scan)
        if scan is None:
            return scan, attempt, (), (), ()
        source = _scan_source(db, include_cvedb_only, filter_status)
        rows = db.execute(
            "SELECT sf.asset_id,sf.advisory_id,sf.applicability,sac.client AS client "
            f"FROM {source.table} sf LEFT JOIN scan_asset_clients sac "
            "ON sac.run_id=sf.run_id AND sac.asset_id=sf.asset_id "
            "WHERE sf.run_id=? AND sf.identifier=? ORDER BY sf.asset_id LIMIT ?",
            (*source.parameters, scan.run_id, identifier, max(1, min(int(limit), 100))),
        ).fetchall()
        # The table includes negative results as well as actionable findings.
        if unverified_owners(db, scan.run_id, (identifier,), source, by_asset=True):
            if filter_status is not None:
                filter_status["ownership_unknown"] = True
            return scan, attempt, (), tuple(dict(row, client=None) for row in rows), ()
        impacts = _affected_from_run(db, scan.run_id, {identifier: identifier},
                                     offset=client_offset, source=source).get(identifier, ())
        # Select the clients here. The list above can end before their first asset.
        matching = db.execute(
            "SELECT sf.asset_id,sf.applicability,sac.client AS client,COUNT(*) OVER () AS total "
            f"FROM {source.table} sf LEFT JOIN scan_asset_clients sac "
            "ON sac.run_id=sf.run_id AND sac.asset_id=sf.asset_id "
            "WHERE sf.run_id=? AND sf.identifier=? AND sf.applicability IN ('affected','needs_review') "
            + ("AND trim(sac.client_key) IN (" + ",".join("?" for _ in keys) + ") " if keys else "")
            + "ORDER BY sf.asset_id LIMIT 20", (*source.parameters, scan.run_id, identifier, *keys),
        ).fetchall()
        return scan, attempt, impacts, tuple(map(dict, rows)), tuple(map(dict, matching))
    return _read(path, read, (None, None, (), (), ()), status=filter_status)


def cve_findings(path: str | Path, identifier: str, *, limit: int = 100):
    """Read bounded findings from the latest complete scan, including unassigned assets."""
    return cve_scan(path, identifier, limit=limit)[3]
