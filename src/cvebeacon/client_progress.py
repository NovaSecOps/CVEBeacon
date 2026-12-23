"""Compare two completed inventory snapshots in one read-only transaction."""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
from datetime import date, timedelta
from functools import lru_cache
from heapq import nsmallest
from itertools import groupby
import json
from operator import itemgetter
from pathlib import Path
import sqlite3

from .applicability import known_version
from .clients import MAX_CLIENT_FINDINGS, ScanInfo, _latest_successful_scan, _read
from .models import score_or_none
from .optional_sources import CVEDB_ONLY_REASON

PAGE_SIZE = 50


@dataclass(slots=True)
class Asset:
    client: str
    version: str
    gap: str = ""


@dataclass(slots=True)
class Finding:
    """One primary advisory for a client, regardless of aliases or asset count."""

    advisory: str
    assets: dict[str, str] = field(default_factory=dict)
    aliases: set[str] | None = None
    cve: str = ""
    original_id: str = ""
    first_seen: str = ""
    score: float | None = None
    exploited: bool | None = None
    negatives: int = 0

    def observe(self, first, score, flags):
        if first and (not self.first_seen or first < self.first_seen):
            self.first_seen = first
        if score_or_none(score) is not None and (self.score is None or score > self.score):
            self.score = score
        if any(value is True for value in flags):
            self.exploited = True
        elif all(value is False for value in flags):
            self.negatives += 1

    @property
    def affected(self):
        return "affected" in self.assets.values()

    @property
    def priority(self):
        return (self.exploited is not True, 1 if self.score is None else -self.score,
                self.cve or self.advisory, self.advisory)


@dataclass(slots=True)
class Snapshot:
    run: ScanInfo | None
    assets: dict[str, Asset] = field(default_factory=dict)
    names: dict[str, str] = field(default_factory=dict)
    unavailable: dict[str, set[str]] = field(default_factory=lambda: defaultdict(set))
    reassigned: dict[tuple[str, str], int] = field(default_factory=dict)


def _inventory(db, run):
    snapshot = Snapshot(run)
    if not run:
        return snapshot
    incomplete = 0
    version_known = lru_cache(maxsize=1024)(known_version)
    for key, name, asset, version, commit, coverage_type, coverage in db.execute(
        """SELECT c.client_key,c.client,c.asset_id,json_extract(a.payload_json,'$.asset.version'),
                  json_extract(a.payload_json,'$.asset.commit'),json_type(a.payload_json,'$.coverage'),
                  json_extract(a.payload_json,'$.coverage')
           FROM scan_asset_clients c LEFT JOIN scan_assets a
             ON a.run_id=c.run_id AND a.asset_id=c.asset_id AND json_valid(a.payload_json)
           WHERE c.run_id=?""", (run.run_id,)
    ):
        if key:
            snapshot.names[key] = min(name, snapshot.names.get(key, name))
        version = version if isinstance(version, str) else ""
        gap = ""
        if coverage_type is None:
            gap = "Check not recorded"
        elif coverage_type != "null":
            incomplete += 1
            gap = "Coverage unknown" if coverage == "coverage_unknown" else "Incomplete check"
        elif not commit and not version_known(version):
            gap = "Version not recorded"
        snapshot.assets[asset] = Asset(key, version, gap)
    # A missing assignment must never look like a removed asset.
    expected, unknown = db.execute(
        "SELECT asset_count,coverage_unknown_count FROM runs WHERE run_id=?", (run.run_id,)
    ).fetchone()
    if len(snapshot.assets) != expected:
        raise ValueError("Incomplete client snapshot")
    if unknown > incomplete:
        for item in snapshot.assets.values():
            item.gap = item.gap or "Incomplete scan, affected assets not recorded"
    for (asset,) in db.execute(
        "SELECT asset_id FROM scan_findings WHERE run_id=? AND applicability='coverage_unknown'",
        (run.run_id,),
    ):
        snapshot.assets[asset].gap = "Coverage unknown"
    for asset, source, status in db.execute(
        "SELECT asset_id,source,status FROM source_health WHERE run_id=? AND "
        "(status IN ('failed','degraded') OR (status='disabled' AND source IN "
        "('osv','nvd','euvd','cve_list','cisa_kev','eu_kev')))",
        (run.run_id,),
    ):
        item = snapshot.assets[asset]
        snapshot.unavailable[asset].add(source)
        if status == "disabled" and source in ("cisa_kev", "eu_kev"):
            continue
        item.gap = (item.gap + ", " if item.gap else "") + f"{source} {status}"
    return snapshot


def _reassigned(db, run):
    """Find primaries that were aliases before this scan.

    StateStore can move a product back to its own CVE without an event,
    replacing a hidden row whose last event then describes the wrong risk.
    """
    rows = db.execute(
        """SELECT f.asset_id,f.identifier,max(r.rowid)
           FROM runs r CROSS JOIN scan_findings f ON f.run_id=r.run_id
           WHERE r.rowid < (SELECT rowid FROM runs WHERE run_id=?)
             AND f.identifier<>f.advisory_id
             AND EXISTS (SELECT 1 FROM scan_findings s WHERE s.run_id=? AND s.asset_id=f.asset_id
                         AND s.identifier=f.identifier AND s.advisory_id=f.identifier)
           GROUP BY f.asset_id,f.identifier""", (run.run_id, run.run_id),
    )
    return {(asset, primary): sequence for asset, primary, sequence in rows}


def _past_events(db, snapshot, key, group, recorded, vulncheck):
    """Recover only fingerprinted fields for the exact saved asset and primary.

    Run insertion order is independent of both clocks. Include the last event
    even if unreadable, so damage cannot silently revive an older observation.
    """
    run = snapshot.run.run_id
    events = db.execute(
        """SELECT e.asset_id,upper(trim(e.cve_id)),r.rowid,e.event_type,e.occurred_at,
                  CASE WHEN json_valid(e.payload_json) THEN json_extract(e.payload_json,
                    '$.vulnerability.cvss_score','$.vulnerability.cisa_kev','$.vulnerability.eu_kev',
                    '$.vulnerability.advisory_id','$.vulnerability.cve_id','$.applicability','$.asset.asset_id')
                  END
           FROM scan_asset_clients c CROSS JOIN events e ON e.asset_id=c.asset_id
           CROSS JOIN runs r ON r.run_id=e.run_id
           WHERE c.run_id=? AND c.client_key=? AND r.rowid <= (SELECT rowid FROM runs WHERE run_id=?)
           ORDER BY c.asset_id,upper(trim(e.cve_id)),r.rowid,e.event_id""", (run, key, run),
    )
    for (asset, primary), history in groupby(events, itemgetter(0, 1)):
        finding = group.get(primary)
        if not finding or asset not in finding.assets or (asset, primary) in recorded:
            continue
        first = None
        for _, _, sequence, kind, stamp, fields in history:
            if first is None:
                first = stamp if kind == "new" else ""
        if not fields or snapshot.reassigned.get((asset, primary), 0) >= sequence:
            continue
        score, cisa, eu, advisory, cve, status, owner = json.loads(fields)
        # A primary can move during alias repair without an event. Never use
        # an alias ledger, another primary's event or a contradictory payload.
        if (owner not in (None, asset) or status not in (None, finding.assets[asset])
                or (advisory and str(advisory).strip().upper() != primary)
                or (cve and str(cve).upper() != primary and str(cve).upper() not in (finding.aliases or ()))):
            continue
        unavailable = snapshot.unavailable.get(asset, ())
        if unavailable and any(source in unavailable for source in ("nvd", "euvd", "cve_list", "osv")):
            continue
        # Catalog failures can carry forward an older flag. VulnCheck can
        # refresh without a change event, even when the score stays the same.
        flags = (None if "cisa_kev" in unavailable else cisa, None if "eu_kev" in unavailable else eu)
        finding.observe(first, score, (*flags, None) if vulncheck else flags)


def _observations(db, snapshot, key, cvedb, vulncheck, *, earlier=False):
    """Use the client and asset indexes to process just one client at a time."""
    group = {}
    excluded = set()
    if key not in snapshot.names:
        return group, excluded
    run_id = snapshot.run.run_id
    for asset, identifier, primary, status in db.execute(
        "SELECT f.asset_id,f.identifier,f.advisory_id,f.applicability "
        "FROM scan_asset_clients c CROSS JOIN scan_findings f USING(run_id,asset_id) "
        "WHERE c.run_id=? AND c.client_key=? AND f.applicability IN ('affected','needs_review')",
        (run_id, key),
    ):
        finding = group.get(primary)
        if finding is None:
            finding = group[primary] = Finding(primary)
        if finding.assets.get(asset) != "affected":
            finding.assets[asset] = status
        if identifier.startswith("CVE-") and (not finding.cve or identifier < finding.cve):
            finding.cve = identifier
        if identifier != primary:
            if finding.aliases is None:
                finding.aliases = set()
            finding.aliases.add(identifier)

    # Older snapshots usually have no detail rows. Project only the display
    # fields, never fetch the evidence documents or consult current_findings.
    recorded = set()
    details = db.execute(
        """SELECT d.asset_id,advisory_id,first_seen,
                  CASE WHEN json_valid(payload_json) THEN json_extract(payload_json,
                    '$.vulnerability.cvss_score','$.vulnerability.cisa_kev','$.vulnerability.eu_kev',
                    '$.vulnerability.vulncheck_kev','$.reason') END
           FROM scan_asset_clients c CROSS JOIN scan_finding_details d USING(run_id,asset_id)
           WHERE c.run_id=? AND c.client_key=?""", (run_id, key),
    ) if db.execute("SELECT 1 FROM sqlite_master WHERE name='scan_finding_details'").fetchone() else ()
    for asset, original, first, fields in details:
        primary = original.strip().upper()
        finding = group.get(primary)
        if not finding or asset not in finding.assets:
            continue
        if earlier:
            recorded.add((asset, primary))
        if not fields:
            continue
        score, cisa, eu, vc, reason = json.loads(fields)
        if not cvedb and reason == CVEDB_ONLY_REASON and finding.assets[asset] == "needs_review":
            del finding.assets[asset]
            if not finding.assets:
                excluded.add(primary)
                excluded.update(finding.aliases or ())
                del group[primary]
            continue
        finding.original_id = original
        finding.observe(first, score, (cisa, eu, vc) if vulncheck else (cisa, eu))
    if earlier and any((asset, f.advisory) not in recorded for f in group.values() for asset in f.assets):
        _past_events(db, snapshot, key, group, recorded, vulncheck)
    for finding in group.values():
        if finding.negatives == len(finding.assets):
            finding.exploited = False
    return group, excluded


def _counts(group):
    affected = sum(f.affected for f in group.values())
    known = sum(f.exploited is True and f.affected for f in group.values())
    unknown = sum(f.exploited is None and f.affected for f in group.values())
    return affected, known, len(group) - affected, unknown


def _unmatched_names(group, other):
    names = defaultdict(list)
    for key, finding in group.items():
        if key not in other:
            names[key].append(key)
            for alias in finding.aliases or ():
                names[alias].append(key)
    return names


def _matches(before, after):
    """Keep exact keys, then accept only one-to-one shared aliases."""
    earlier = _unmatched_names(before, after)
    latest = _unmatched_names(after, before)
    # Unmatched primary keys are disjoint, so one map works in both directions.
    links = defaultdict(set)
    uncertain = set()
    for name in earlier.keys() & latest.keys():
        left, right = earlier[name], latest[name]
        if len(left) != 1 or len(right) != 1:
            uncertain.update(left)
            uncertain.update(right)
            continue
        a, b = before[left[0]], after[right[0]]
        if a.cve and b.cve and a.cve != b.cve and not name.startswith("CVE-"):
            uncertain.update((a.advisory, b.advisory))
            continue
        links[a.advisory].add(b.advisory)
        links[b.advisory].add(a.advisory)
    used = set()
    for key, finding in after.items():
        prior = before.get(key)
        if key not in uncertain and key in links and len(links[key]) == 1:
            previous = next(iter(links[key]))
            if previous not in uncertain and len(links[previous]) == 1:
                prior = before[previous]
        if prior:
            used.add(prior.advisory)
        yield prior, finding, key in uncertain or (key in links and not prior)
    for key, finding in before.items():
        if key not in used:
            yield finding, None, key in uncertain or key in links


def _reason(asset, old, new):
    previous, current = old.assets[asset], new.assets.get(asset)
    if not current:
        return "Asset removed"
    if previous.client != current.client:
        return "Moved to another client" if current.client else "Client assignment removed"
    if previous.version and current.version and previous.version != current.version:
        return f"Version changed · {previous.version} → {current.version}"
    return "Scan no longer reports it as open"


def _compare(db, key, old, new, gaps, limit, cvedb, vulncheck):
    before, hidden_then = _observations(db, old, key, cvedb, vulncheck, earlier=True)
    after, hidden_now = _observations(db, new, key, cvedb, vulncheck)
    then, now = key in old.names, key in new.names
    groups = {"New": [], "Still open": [], "No longer found": [], "Not compared": []}
    added = gone = 0
    for prior, current, ambiguous in _matches(before, after):
        missing = any(asset in gaps for f in (prior, current) if f for asset in f.assets)
        finding = current or prior
        hidden = hidden_then if current else hidden_now
        excluded = (not prior or not current) and (
            finding.advisory in hidden or not hidden.isdisjoint(finding.aliases or ()))
        if missing or ambiguous or excluded or not (then and now):
            title = "Not compared"
        else:
            title = "Still open" if prior and current else "New" if current else "No longer found"
            added += not prior
            gone += not current
        if limit:
            groups[title].append((finding, prior, current, ambiguous, missing, excluded))

    sections = []
    for title, items in groups.items():
        rows = []
        top = nsmallest(limit, items, key=lambda row: row[0].priority)
        for finding, prior, current, ambiguous, missing, excluded in top:
            assets = nsmallest(3, finding.assets)
            reasons = []
            if not current and not missing and not ambiguous and not excluded:
                reasons = [f"{asset} · {_reason(asset, old, new)}" for asset in assets]
            rows.append(dict(finding=finding, earlier=not current, assets=assets, reasons=reasons,
                             previous=prior if current else None,
                             ambiguous=ambiguous, missing=missing, excluded=excluded))
        if items:
            sections.append(dict(title=title, total=len(items), rows=rows))
    return dict(name=new.names.get(key) or old.names[key], sections=sections,
                then=_counts(before) if then else None, now=_counts(after) if now else None,
                added=added, gone=gone, comparable=then and now,
                gaps=len(gaps), unchecked=nsmallest(limit, gaps.items()))


def _totals(rows):
    """Sum the per-client units across pages, retaining unknown KEV counts."""
    def side(name):
        counts = [row[name] for row in rows if row[name]]
        return tuple(map(sum, zip(*counts))) if counts else None

    return dict(name="All clients", then=side("then"), now=side("now"),
                comparable=any(row["comparable"] for row in rows),
                added=sum(row["added"] for row in rows), gone=sum(row["gone"] for row in rows),
                gaps=sum(row["gaps"] for row in rows))


def client_progress(path: Path, *, day: date | None = None, days: int = 30,
                    oldest: bool = False, client: str = "", page: int = 1,
                    printable: bool = False, cvedb: bool = False, vulncheck: bool = False):
    """Return bounded display rows and full counts from the selected scans."""
    def read(db: sqlite3.Connection):
        latest = _latest_successful_scan(db)
        if not latest:
            return {}
        target = day or date.fromisoformat(latest.completed_at[:10]) - timedelta(days=days)
        first = db.execute(
            "SELECT run_id,completed_at FROM runs WHERE status='completed' AND run_id<>? "
            "ORDER BY completed_at,rowid LIMIT 1", (latest.run_id,)
        ).fetchone()
        row = first if oldest else db.execute(
            "SELECT run_id,completed_at FROM runs WHERE status='completed' AND run_id<>? "
            "AND completed_at<? ORDER BY completed_at DESC,rowid DESC LIMIT 1",
            (latest.run_id, (target + timedelta(days=1)).isoformat()),
        ).fetchone()
        earlier = ScanInfo(*row) if row else None
        if oldest and earlier:
            target = date.fromisoformat(earlier.completed_at[:10])
        failed = db.execute(
            "SELECT status FROM runs ORDER BY completed_at DESC,rowid DESC LIMIT 1"
        ).fetchone()[0] == "failed"
        attempt = db.execute("SELECT status FROM scan_attempts ORDER BY started_at DESC LIMIT 1").fetchone()
        old, new = _inventory(db, earlier), _inventory(db, latest)
        if earlier:
            old.reassigned = _reassigned(db, earlier)
        names = sorted(old.names.keys() | new.names.keys())
        start = (page - 1) * PAGE_SIZE
        selected = names
        if client:
            selected = [client.casefold()] if client.casefold() in names else []
        keys = set(selected)
        gaps = defaultdict(dict)
        for asset in old.assets.keys() | new.assets.keys():
            a, b = old.assets.get(asset), new.assets.get(asset)
            if (a and a.gap) or (b and b.gap):
                message = " · ".join(f"{label} scan — {item.gap}" for label, item in
                                     (("Earlier", a), ("Latest", b)) if item and item.gap)
                for item in (a, b):
                    if item and item.client in keys:
                        gaps[item.client][asset] = message
        single = bool(client) or len(names) == 1
        limit = MAX_CLIENT_FINDINGS if single else 20 if printable else 0
        rows = [_compare(db, key, old, new, gaps[key], limit, cvedb, vulncheck) for key in selected]
        totals = None
        if not limit:
            totals = _totals(rows)
            rows = rows[start:start + PAGE_SIZE]
        return dict(latest=latest, earlier=earlier, target=target.isoformat(),
                    oldest=first[1] if first else None, total=len(names),
                    failed=failed or (attempt and attempt[0] == "failed"),
                    running=attempt and attempt[0] == "running",
                    more=start + PAGE_SIZE < len(names), single=single, totals=totals, clients=rows)

    return _read(path, read, None if Path(path).exists() else {})
