"""Compare two completed inventory snapshots in one read-only transaction."""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
from datetime import date, timedelta
from heapq import nsmallest
import json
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
    first_seen: str = ""
    score: float | None = None
    exploited: bool | None = None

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


def _inventory(db, run):
    snapshot = Snapshot(run)
    if not run:
        return snapshot
    incomplete = 0
    for key, name, asset, raw in db.execute(
        "SELECT c.client_key,c.client,c.asset_id,a.payload_json FROM scan_asset_clients c "
        "LEFT JOIN scan_assets a USING(run_id,asset_id) WHERE c.run_id=?", (run.run_id,)
    ):
        if key:
            snapshot.names[key] = min(name, snapshot.names.get(key, name))
        try:
            data = json.loads(raw or "{}")
            version = data["asset"].get("version") or ""
            gap = ""
            if data["coverage"] is not None:
                incomplete += 1
                gap = "Coverage unknown" if data["coverage"] == "coverage_unknown" else "Incomplete check"
            elif not data["asset"].get("commit") and not known_version(version):
                gap = "Version not recorded"
        except (KeyError, TypeError, ValueError, AttributeError, RecursionError):
            version, gap = "", "Check not recorded"
        snapshot.assets[asset] = Asset(key, version if isinstance(version, str) else "", gap)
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
        "(status IN ('failed','degraded') OR (status='disabled' AND source IN ('osv','nvd','euvd','cve_list')))",
        (run.run_id,),
    ):
        item = snapshot.assets[asset]
        item.gap = (item.gap + ", " if item.gap else "") + f"{source} {status}"
    return snapshot


def _observations(db, snapshot, key, cvedb, vulncheck):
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
    if not db.execute("SELECT 1 FROM sqlite_master WHERE name='scan_finding_details'").fetchone():
        return group, excluded
    for asset, primary, first, score, cisa, eu, vc, hidden in db.execute(
        """SELECT d.asset_id,upper(trim(advisory_id)),first_seen,
                  json_extract(payload_json,'$.vulnerability.cvss_score'),
                  json_type(payload_json,'$.vulnerability.cisa_kev'),
                  json_type(payload_json,'$.vulnerability.eu_kev'),
                  json_type(payload_json,'$.vulnerability.vulncheck_kev'),
                  json_extract(payload_json,'$.reason')=?
           FROM scan_asset_clients c CROSS JOIN scan_finding_details d USING(run_id,asset_id)
           WHERE c.run_id=? AND c.client_key=? AND json_valid(payload_json)""",
        (CVEDB_ONLY_REASON, run_id, key),
    ):
        finding = group.get(primary)
        if not finding or asset not in finding.assets:
            continue
        if not cvedb and hidden and finding.assets[asset] == "needs_review":
            del finding.assets[asset]
            if not finding.assets:
                excluded.add(primary)
                excluded.update(finding.aliases or ())
                del group[primary]
            continue
        if first and (not finding.first_seen or first < finding.first_seen):
            finding.first_seen = first
        if score_or_none(score) is not None and (finding.score is None or score > finding.score):
            finding.score = score
        flags = (cisa, eu, vc) if vulncheck else (cisa, eu)
        if "true" in flags:
            finding.exploited = True
        elif finding.exploited is None and all(flag == "false" for flag in flags):
            finding.exploited = False
    return group, excluded


def _counts(group):
    affected = sum(f.affected for f in group.values())
    known = sum(f.exploited is True and f.affected for f in group.values())
    unknown = sum(f.exploited is None and f.affected for f in group.values())
    kev = known
    if unknown:
        kev = "not recorded" if unknown == affected else f"{known} ({unknown} not recorded)"
    return affected, kev, len(group) - affected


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
    before, hidden_then = _observations(db, old, key, cvedb, vulncheck)
    after, hidden_now = _observations(db, new, key, cvedb, vulncheck)
    then, now = key in old.names, key in new.names
    groups = {"New": [], "Still open": [], "No longer found": [], "Not compared": []}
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
                             previous=prior.affected if prior and current else None,
                             ambiguous=ambiguous, missing=missing, excluded=excluded))
        if items:
            sections.append(dict(title=title, total=len(items), rows=rows))
    return dict(name=new.names.get(key) or old.names[key], sections=sections,
                then=_counts(before) if then else None, now=_counts(after) if now else None,
                added=len(groups["New"]), gone=len(groups["No longer found"]),
                gaps=len(gaps), unchecked=sorted(gaps.items())[:limit])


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
        names = sorted(old.names.keys() | new.names.keys())
        start = (page - 1) * PAGE_SIZE
        selected = names if printable else names[start:start + PAGE_SIZE]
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
        limit = MAX_CLIENT_FINDINGS if client else 20
        return dict(latest=latest, earlier=earlier, target=target.isoformat(),
                    oldest=first[1] if first else None, total=len(names),
                    failed=failed or (attempt and attempt[0] == "failed"),
                    running=attempt and attempt[0] == "running",
                    more=start + PAGE_SIZE < len(names),
                    clients=[_compare(db, key, old, new, gaps[key], limit, cvedb, vulncheck)
                             for key in selected])

    return _read(path, read, None if Path(path).exists() else {})
