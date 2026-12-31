"""Compare two completed inventory snapshots in one read-only transaction."""

from __future__ import annotations

from calendar import monthrange
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import date, timedelta
from functools import lru_cache
from heapq import nsmallest
from itertools import groupby
import json
from operator import itemgetter
from pathlib import Path
import sqlite3

from .applicability import UNIDENTIFIED_REASON, VERSION_UNKNOWN_REASON, known_version
from .clients import MAX_CLIENT_FINDINGS, ScanInfo, _latest_successful_scan, _read, disputed_clients
from .identity import name_key
from .models import score_or_none
from .optional_sources import CVEDB_ONLY_REASON, OPTIONAL_SOURCES
from .sources.osv import UNSUPPORTED_IDENTITY
from .state import _LISTS
from .version_warnings import VersionWarnings
from .web_inventory import WEB_ASSET_ID

PAGE_SIZE = 50
PRIORITY_LIMIT = 5
LISTS = {"cisa_kev": "CISA", "eu_kev": "EU", "vulncheck": "VulnCheck"}
CORE = {"nvd", "euvd", "cve_list", "osv"}
TERMS = (
    "An advisory is a published security problem, usually a CVE. Each counts once per client. Assets without a client are excluded.",
    "If any asset is affected, the advisory counts as affected. Each asset with a finding needing review still counts once under Assets needing review.",
    "CVSS rates severity from 0 to 10.",
    "New includes only comparable advisories absent from the earlier scan. Those needing review count too. An advisory that returns keeps its first seen date.",
    "No longer found is not proof of a repair. An asset may have moved or been removed by hand. Products included automatically from a web detection go under Not compared if they disappear.",
    "Inconclusive assets have missing or unknown coverage, or coverage needing review. No results covers empty searches with complete checks in that scan.",
    "Assets with incomplete checks count once across both scans for a missing source, version or scan detail. A dash means no comparison.",
    "Not recorded means the scan did not check or save that value. An advisory without a CVE cannot be looked up on these lists.",
)


def count(side, index):
    if not side:
        return "—"
    if index != 1 or not side[3]:
        return side[index]
    return "not recorded" if side[3] == side[0] else f"{side[1]} ({side[3]} not recorded)"


@dataclass(slots=True)
class Asset:
    client: str
    version: str
    gap: str = ""
    empty: bool = False
    unidentified: bool = False
    package: tuple[str, str] | None = None
    commit: str = ""
    product: str = ""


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
    corroborated: bool = False

    def observe(self, first, score, exploited):
        if first and (not self.first_seen or first < self.first_seen):
            self.first_seen = first
        if score_or_none(score) is not None and (self.score is None or score > self.score):
            self.score = score
        if exploited is True:
            self.exploited = True
        elif exploited is False:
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
    inconclusive: Counter = field(default_factory=Counter)
    empty: Counter = field(default_factory=Counter)
    unavailable: dict[str, set[str]] = field(default_factory=lambda: defaultdict(set))
    disabled: dict[str, set[str]] = field(default_factory=lambda: defaultdict(set))
    lists: dict[str, bool] = field(default_factory=dict)
    shodan: set[str] = field(default_factory=set)
    reassigned: dict[tuple[str, str], int] = field(default_factory=dict)


def _inventory(db, run):
    snapshot = Snapshot(run)
    if not run:
        return snapshot
    incomplete = 0
    version_known = lru_cache(maxsize=1024)(known_version)
    for key, name, asset, version, commit, coverage_type, coverage, reason, answered, found, ecosystem, product in db.execute(
        """SELECT c.client_key,c.client,c.asset_id,json_extract(a.payload_json,'$.asset.version'),
                  json_extract(a.payload_json,'$.asset.commit'),json_type(a.payload_json,'$.coverage'),
                  json_extract(a.payload_json,'$.coverage'),json_extract(a.payload_json,'$.coverage_reason'),
                  EXISTS (SELECT 1 FROM source_health h WHERE h.run_id=c.run_id AND h.asset_id=c.asset_id
                          AND h.source IN ('nvd','euvd','osv') AND h.status='ok'),
                  EXISTS (SELECT 1 FROM scan_findings f WHERE f.run_id=c.run_id AND f.asset_id=c.asset_id),
                  coalesce(nullif(json_extract(a.payload_json,'$.asset.ecosystem'),''),
                           json_extract(a.payload_json,'$.asset.purl')),
                  json_extract(a.payload_json,'$.asset.product')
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
            if reason == UNSUPPORTED_IDENTITY:
                gap = "OSV lookup not supported for this package"
            elif not answered:
                gap = "Coverage unknown" if coverage == "coverage_unknown" else "Incomplete check"
        elif not commit and not version_known(version):
            gap = "Version not recorded"
        if coverage_type != "null":
            snapshot.inconclusive[key] += 1
        package = None
        if ecosystem:
            if isinstance(product, str) and product:
                package = (ecosystem, name_key(ecosystem, product))
            else:
                gap = gap or "Package name not recorded"
        snapshot.assets[asset] = Asset(key, version, gap, bool(coverage and answered and not found),
                                       reason == UNIDENTIFIED_REASON, package, commit or "",
                                       product if isinstance(product, str) else "")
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
        """SELECT asset_id,source,status FROM source_health h WHERE run_id=?
           AND (source IN ('cisa_kev','eu_kev','shodan_cvedb') OR status IN ('failed','degraded')
                OR (status='disabled' AND source IN ('osv','nvd','euvd','cve_list')))
           AND NOT (status='disabled' AND source IN ('nvd','euvd','cve_list')
                    AND EXISTS (SELECT 1 FROM source_health o WHERE o.run_id=h.run_id
                                AND o.asset_id=h.asset_id AND o.source='osv'))""",
        (run.run_id,),
    ):
        item = snapshot.assets[asset]
        if source in ("cisa_kev", "eu_kev"):
            snapshot.lists[source] = status != "disabled" or snapshot.lists.get(source, False)
        if status == "ok":
            if source == "shodan_cvedb":
                snapshot.shodan.add(asset)
            continue
        if status == "disabled" and source in CORE:
            # Scans without this source still save every change as an event.
            snapshot.disabled[source].add(asset)
            continue
        snapshot.unavailable[asset].add(source)
        if status != "disabled" and source not in OPTIONAL_SOURCES:
            item.gap = (item.gap + ", " if item.gap else "") + f"{source} {status}"
    return snapshot


def _settle_gaps(old, new):
    """A source that is off in both scans does not stop them from being compared."""
    for side, other in ((old, new), (new, old)):
        for source, assets in side.disabled.items():
            if other.run and source not in other.disabled:
                for asset in assets:
                    item = side.assets[asset]
                    item.gap = (item.gap + ", " if item.gap else "") + f"{source} disabled"
        side.empty.update(item.client for item in side.assets.values() if item.empty and not item.gap)


def _unconfirmed(asset, key, old, new):
    """No results at all only mean something when a new version or commit was checked."""
    previous, current = old.assets[asset], new.assets.get(asset)
    if not current or current.client != key or not current.empty:
        return False
    if previous.package or current.package:
        # OSV is asked for all versions, so even a repaired package still returns its advisories.
        return True
    if previous.commit or current.commit:
        return not previous.commit or not current.commit or previous.commit == current.commit
    return current.unidentified or current.version == previous.version or not known_version(current.version)


def _package_exclusions(db, old, new):
    """Map each package to the earlier advisories that the latest scan ruled out under any saved alias."""
    excluded = {asset: set() for asset, current in new.assets.items()
                if current.package and (previous := old.assets.get(asset))
                and previous.client == current.client and previous.package == current.package}
    if excluded:
        for asset, advisory in db.execute(
            """SELECT f.asset_id,p.advisory_id FROM scan_findings f
               JOIN scan_findings p USING(asset_id,identifier)
               WHERE f.run_id=? AND p.run_id=? AND f.applicability='not_affected'
                 AND p.applicability IN ('affected','needs_review')""", (new.run.run_id, old.run.run_id)
        ):
            if asset in excluded:
                excluded[asset].add(advisory)
    return excluded


def _reassigned(db, run):
    """Find primaries that were aliases before this scan.

    StateStore can move a product back to its own CVE without an event,
    replacing a hidden row whose last event then describes the wrong risk.
    Only products previously checked as packages can have such a link.
    """
    rows = db.execute(
        """SELECT f.asset_id,f.identifier,max(r.rowid)
           FROM runs r CROSS JOIN scan_findings f ON f.run_id=r.run_id AND f.asset_id IN (
             SELECT c.asset_id FROM scan_asset_clients c WHERE c.run_id=?1
               AND NOT EXISTS (SELECT 1 FROM source_health h WHERE h.run_id=?1
                               AND h.asset_id=c.asset_id AND h.source='osv')
               AND EXISTS (SELECT 1 FROM runs p CROSS JOIN source_health h ON h.run_id=p.run_id
                           WHERE p.rowid < (SELECT rowid FROM runs WHERE run_id=?1)
                             AND h.asset_id=c.asset_id AND h.source='osv'))
           WHERE r.rowid < (SELECT rowid FROM runs WHERE run_id=?1)
             AND f.identifier<>f.advisory_id
             AND EXISTS (SELECT 1 FROM scan_findings s WHERE s.run_id=?1 AND s.asset_id=f.asset_id
                         AND s.identifier=f.identifier AND s.advisory_id=f.identifier)
           GROUP BY f.asset_id,f.identifier""", (run.run_id,),
    )
    return {(asset, primary): sequence for asset, primary, sequence in rows}


def _past_events(db, snapshot, key, group, recorded):
    """Recover only fingerprinted fields for the exact saved asset and primary.

    Run insertion order is independent of both clocks. Include the last event
    even if unreadable, so damage cannot silently revive an older observation.
    """
    run = snapshot.run.run_id
    events = db.execute(
        """SELECT e.asset_id,upper(trim(e.cve_id)),r.rowid,e.run_id,e.event_type,e.occurred_at,
                  CASE WHEN json_valid(e.payload_json) THEN json_extract(e.payload_json,
                    '$.vulnerability.cvss_score','$.vulnerability.cisa_kev','$.vulnerability.eu_kev',
                    '$.vulnerability.advisory_id','$.vulnerability.cve_id','$.applicability','$.asset.asset_id','$.reason')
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
        for _, _, sequence, origin, kind, stamp, fields in history:
            if first is None:
                first = stamp if kind == "new" else ""
        if not fields or snapshot.reassigned.get((asset, primary), 0) >= sequence:
            continue
        score, cisa, eu, advisory, cve, status, owner, reason = json.loads(fields)
        # A primary can move during alias repair without an event. Never use
        # an alias ledger, another primary's event or a contradictory payload.
        if (owner not in (None, asset) or status not in (None, finding.assets[asset])
                or (advisory and str(advisory).strip().upper() != primary)
                or (cve and str(cve).upper() != primary and str(cve).upper() not in (finding.aliases or ()))):
            continue
        # VulnCheck can refresh without a change event.
        yield finding, asset, first, score, cisa, eu, None, reason, origin


def _observations(db, snapshot, key, cvedb, lists, *, earlier=False, monthly=False, warnings=None,
                  totals_only=False):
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

    # Review-only totals need no dates, scores or KEV flags. The only
    # evidence that can hide a row is a Shodan-only reason. If present,
    # let the normal history rules resolve aliases and later changes.
    has_details = not monthly and db.execute(
        "SELECT 1 FROM sqlite_master WHERE name='scan_finding_details'").fetchone()
    if totals_only and not cvedb and not any(f.affected for f in group.values()):
        def hidden(source):
            return db.execute(
                f"""SELECT 1 FROM scan_asset_clients c CROSS JOIN {source}
                    WHERE c.run_id=? AND c.client_key=? AND CASE WHEN json_valid(d.payload_json)
                    THEN json_extract(d.payload_json,'$.reason') END=? LIMIT 1""",
                (run_id, key, CVEDB_ONLY_REASON),
            ).fetchone()

        if not (has_details and hidden("scan_finding_details d USING(run_id,asset_id)")
                or (earlier or monthly) and hidden("events d ON d.asset_id=c.asset_id")):
            return group, excluded

    @lru_cache(maxsize=128)
    def unanswered(origin, asset):
        return {source for source, in db.execute(
            "SELECT source FROM source_health WHERE run_id=? AND asset_id=? AND status<>'ok' "
            "AND NOT (status='disabled' AND source IN ('osv','nvd','euvd','cve_list'))", (origin, asset))}

    def observe(finding, asset, first, score, cisa, eu, vc, reason, origin=None):
        only_shodan = reason == CVEDB_ONLY_REASON and finding.assets[asset] == "needs_review"
        if not cvedb and only_shodan:
            del finding.assets[asset]
            if not finding.assets:
                excluded.add(finding.advisory)
                excluded.update(finding.aliases or ())
                del group[finding.advisory]
            return
        finding.corroborated |= not only_shodan and bool(reason)
        unavailable = snapshot.unavailable.get(asset, ())
        if origin and not CORE.isdisjoint(unavailable):
            return
        # A saved positive survives a disabled catalog. Its old negative
        # proves nothing, and events alone cannot confirm a carried value.
        values = {"cisa_kev": cisa, "eu_kev": eu, "vulncheck": vc}
        exploited = None
        if any(values[source] is True and (not origin or source not in unavailable) for source in lists):
            exploited = True
        elif lists and lists.isdisjoint(unavailable):
            missing = unanswered(origin, asset) if origin and origin != run_id else set()
            if missing and finding.cve and finding.assets[asset] == "affected":
                # A listing found after an outage always makes an event, so
                # this scan's complete answer was No. Only a review can lose
                # its answer without one, when Shodan alone still reports it.
                values.update(dict.fromkeys(missing & _LISTS, False))
                missing = set()
            if missing.isdisjoint(lists | CORE) and all(values[source] is False for source in lists):
                exploited = False
        finding.observe(first, score, exploited)
        if warnings and asset in warnings.by_asset and reason == VERSION_UNKNOWN_REASON:
            warnings.by_asset[asset].add_priority(finding.cve or finding.advisory, exploited is True,
                                                  score if score_or_none(score) is not None else -1)

    # Full details are temporary. Monthly reports use durable events on
    # both sides so later scans cannot change the comparison.
    recorded = set()
    details = db.execute(
        """SELECT d.asset_id,advisory_id,first_seen,
                  CASE WHEN json_valid(payload_json) THEN json_extract(payload_json,
                    '$.vulnerability.cvss_score','$.vulnerability.cisa_kev','$.vulnerability.eu_kev',
                    '$.vulnerability.vulncheck_kev','$.reason') END
           FROM scan_asset_clients c CROSS JOIN scan_finding_details d USING(run_id,asset_id)
           WHERE c.run_id=? AND c.client_key=?""", (run_id, key),
    ) if has_details else ()
    for asset, original, first, fields in details:
        primary = original.strip().upper()
        finding = group.get(primary)
        if not finding or asset not in finding.assets:
            continue
        if earlier:
            recorded.add((asset, primary))
        if not fields:
            continue
        finding.original_id = original
        observe(finding, asset, first, *json.loads(fields))
    if (earlier or monthly) and any((asset, f.advisory) not in recorded for f in group.values() for asset in f.assets):
        for event in _past_events(db, snapshot, key, group, recorded):
            observe(*event)
    for finding in group.values():
        if finding.negatives == len(finding.assets):
            finding.exploited = False
    return group, excluded


def _counts(group, snapshot, key):
    affected = sum(f.affected for f in group.values())
    known = sum(f.exploited is True and f.affected for f in group.values())
    unknown = sum(f.exploited is None and f.affected for f in group.values())
    review = {asset for f in group.values() for asset, status in f.assets.items() if status == "needs_review"}
    return affected, known, len(group) - affected, unknown, snapshot.inconclusive[key], snapshot.empty[key], len(review)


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
    # A merge or split can leave one exact partner and a second advisory
    # that still appears among that partner's identifiers.
    if earlier or latest:
        for key in before.keys() & after.keys():
            for matched, unmatched in ((before[key], latest), (after[key], earlier)):
                for name in (key, *(matched.aliases or ())):
                    uncertain.update(unmatched.get(name, ()))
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
        return (f"Version changed · {previous.version} → {current.version}"
                + (" · No results for the new version" if current.empty else ""))
    return "Scan no longer reports it as affected or needing review"


def _compare(db, key, old, new, gaps, limit, cvedb, lists, exclusions, monthly):
    before, hidden_then = _observations(db, old, key, cvedb, lists, earlier=True, monthly=monthly,
                                        totals_only=not limit)
    reminders = VersionWarnings()
    if monthly and limit and key in new.names:
        for identity, payload in db.execute(
            """SELECT a.asset_id,a.payload_json FROM scan_asset_clients c
               CROSS JOIN scan_assets a USING(run_id,asset_id)
               WHERE c.run_id=? AND c.client_key=? AND json_valid(a.payload_json)""", (new.run.run_id, key)
        ):
            item = new.assets[identity]
            if not item.commit and not known_version(item.version):
                asset = json.loads(payload).get("asset")
                if (isinstance(asset, dict) and asset.get("asset_id") == identity
                        and isinstance(asset.get("client"), str) and asset["client"].casefold() == key):
                    reminders.register(asset, empty=item.empty)
    after, hidden_now = _observations(db, new, key, cvedb, lists, monthly=monthly, warnings=reminders,
                                      totals_only=not limit)
    end = "later" if monthly else "latest"
    then, now = key in old.names, key in new.names
    groups = {"New": [], "Still found": [], "No longer found": [], "Not compared": []}
    added = gone = held = 0
    for prior, current, ambiguous in _matches(before, after):
        missing = "Incomplete checks" if any(asset in gaps for f in (prior, current) if f for asset in f.assets) else ""
        if not current and not missing:
            # A detection can miss a product or a whole site, so absence alone proves nothing.
            if any(asset not in new.assets and WEB_ASSET_ID.fullmatch(asset) for asset in prior.assets):
                missing = f"This web product was not in the {end} scan. The earlier finding is unconfirmed."
            elif any(_unconfirmed(asset, key, old, new) for asset in prior.assets):
                missing = f"No results for this asset in the {end} scan. The earlier finding is unconfirmed."
            elif any(asset in exclusions and prior.advisory not in exclusions[asset] for asset in prior.assets):
                missing = f"The {end} package search did not return this advisory. The earlier finding is unconfirmed."
        finding = current or prior
        if (cvedb and not (prior and current) and not finding.corroborated and not finding.affected
                and any(asset in side.assets and asset not in side.shodan
                        for side in (old, new) for asset in finding.assets)):
            missing = "Shodan check incomplete"
        hidden = hidden_then if current else hidden_now
        excluded = (not prior or not current) and (
            finding.advisory in hidden or not hidden.isdisjoint(finding.aliases or ()))
        if missing or ambiguous or excluded or not (then and now):
            title = "Not compared"
            held += 1
        else:
            title = "Still found" if prior and current else "New" if current else "No longer found"
            added += not prior
            gone += not current
        if limit:
            groups[title].append((finding, prior, current, ambiguous, missing, excluded))

    sections = []
    for title, items in groups.items():
        rows = []
        top = nsmallest(limit, items, key=lambda row: row[0].priority)
        for finding, prior, current, ambiguous, missing, excluded in top:
            groups_by_status = []
            for status, label in (("affected", "Affected"), ("needs_review", "Needs review")):
                assets = [asset for asset, value in finding.assets.items() if value == status]
                if assets:
                    shown = []
                    for asset in nsmallest(3, assets):
                        saved = (new if current else old).assets[asset]
                        software = f"{saved.product} {saved.version}".strip()
                        detail = f"{asset} · {software}" if software else asset
                        if title == "No longer found":
                            detail += f" · {_reason(asset, old, new)}"
                        shown.append(detail)
                    groups_by_status.append((label, len(assets), shown))
            warnings = [missing] if missing else []
            if excluded:
                warnings.append("An optional source is hidden. The two scans cannot be compared.")
            if ambiguous:
                warnings.append("Advisory identifiers overlap. The match is uncertain.")
            rows.append(dict(finding=finding, earlier=not current, groups=groups_by_status,
                             previous=prior if current else None, warnings=warnings))
        if items:
            sections.append(dict(title=title, total=len(items), rows=rows))
    return dict(name=new.names.get(key) or old.names[key], sections=sections,
                reminders=reminders.rows(), reminder_count=len(reminders.groups),
                then=_counts(before, old, key) if then else None, now=_counts(after, new, key) if now else None,
                added=added, gone=gone, held=held, comparable=then and now,
                gaps=len(gaps), unchecked=nsmallest(limit, gaps.items()))


def _totals(rows):
    """Sum the per-client units across pages, retaining unknown KEV counts."""
    def side(name):
        counts = [row[name] for row in rows if row[name]]
        return tuple(map(sum, zip(*counts))) if counts else None

    return dict(name="All clients", then=side("then"), now=side("now"),
                comparable=any(row["comparable"] for row in rows),
                added=sum(row["added"] for row in rows), gone=sum(row["gone"] for row in rows),
                held=sum(row["held"] for row in rows),
                gaps=sum(row["gaps"] for row in rows),
                one_scan=sum(not row["comparable"] for row in rows))


def _priorities(rows, list_label, lists):
    """Rank saved signals across all clients without changing table order."""
    candidates = []
    total = 0
    fields = ((0, "Affected advisories"), (2, "Advisories needing review"),
              (4, "Inconclusive assets"), (6, "Assets needing review"))
    for row in rows:
        now, then = row["now"], row["then"]
        if now is None:
            continue
        known = now[1] if lists else 0
        added = row["added"] if row["comparable"] else 0
        increases = [max(0, now[index] - then[index]) if row["comparable"] else 0
                     for index, _ in fields]
        if not (known or added or any(increases)):
            continue
        reasons = []
        if known:
            reasons.append(f"{known} affected advisor{'y' if known == 1 else 'ies'} in {list_label} (known exploited)")
        if added:
            reasons.append(f"{added} new advisor{'y' if added == 1 else 'ies'}")
        for (index, label), increase in zip(fields, increases):
            if increase:
                reasons.append(f"{label} {then[index]} → {now[index]}")
        notes = []
        if then is None:
            notes.append("No earlier results. Changes cannot be measured.")
        if lists and now[3]:
            notes.append(f"KEV status not recorded for {now[3]} affected advisor{'y' if now[3] == 1 else 'ies'}.")
        if row["gaps"]:
            notes.append("Partial checks.")
        if row["held"]:
            notes.append(f"{row['held']} advisor{'y' if row['held'] == 1 else 'ies'} not compared.")
        rank = (-known, -added, *(-value for value in increases), row["name"].casefold(), row["name"])
        item = dict(name=row["name"], reasons=reasons, notes=notes, rank=rank)
        candidates = nsmallest(PRIORITY_LIMIT, [*candidates, item], key=itemgetter("rank"))
        total += 1
    return candidates, total


def _month_scans(db, month):
    """Use UTC completion times, breaking ties in the same order as the latest view."""
    start = month.isoformat()
    stop = (month + timedelta(days=monthrange(month.year, month.month)[1])).isoformat()
    completed = "SELECT run_id,completed_at FROM runs WHERE status='completed' AND completed_at<? "
    last = "ORDER BY completed_at DESC,rowid DESC LIMIT 1"
    end = db.execute(completed + "AND completed_at>=? " + last, (stop, start)).fetchone()
    if not end:
        return None, None, False
    prior = db.execute(completed + last, (start,)).fetchone()
    if prior:
        return ScanInfo(*prior), ScanInfo(*end), False
    first = db.execute(completed + "ORDER BY completed_at,rowid LIMIT 1", (stop,)).fetchone()
    earlier = ScanInfo(*first) if first != end else None
    return earlier, ScanInfo(*end), True


def _known_client(db, client):
    return db.execute(
        "SELECT 1 FROM runs r CROSS JOIN scan_asset_clients c USING(run_id) "
        "WHERE r.status='completed' AND c.client_key=? LIMIT 1", (client.casefold(),)
    ).fetchone()


def _attempt_status(db):
    run = db.execute("SELECT status FROM runs ORDER BY rowid DESC LIMIT 1").fetchone()
    attempt = db.execute("SELECT status FROM scan_attempts ORDER BY rowid DESC LIMIT 1").fetchone()
    return dict(failed=bool((run and run[0] == "failed") or (attempt and attempt[0] == "failed")),
                running=bool(attempt and attempt[0] == "running"))


def client_progress(path: Path, *, day: date | None = None, days: int = 30, month: date | None = None,
                    current_month: bool = False,
                    oldest: bool = False, client: str = "", page: int = 1,
                    printable: bool = False, cvedb: bool = False, vulncheck: bool = False, write_client=None):
    """Return bounded display rows and full counts from the selected scans."""
    def read(db: sqlite3.Connection):
        if month:
            status = _attempt_status(db) if current_month else dict(failed=False, running=False)
            earlier, latest, fallback = _month_scans(db, month)
            if not earlier:
                if client and not _known_client(db, client):
                    return {}
                return dict(no_pair=True, latest=latest, clients=[], **status)
            target = month
            first = None
        else:
            fallback = False
            latest = _latest_successful_scan(db)
            if not latest:
                return {}
            target = day or date.fromisoformat(latest.completed_at[:10]) - timedelta(days=days)
            # A clock correction can put a previous save after the comparison endpoint.
            baseline = ("SELECT run_id,completed_at FROM runs WHERE status='completed' "
                        "AND run_id<>? AND completed_at<=? ")
            bounds = (latest.run_id, latest.completed_at)
            first = db.execute(baseline + "ORDER BY completed_at,rowid LIMIT 1", bounds).fetchone()
            row = first if oldest else db.execute(
                baseline + "AND completed_at<? ORDER BY completed_at DESC,rowid DESC LIMIT 1",
                (*bounds, (target + timedelta(days=1)).isoformat()),
            ).fetchone()
            earlier = ScanInfo(*row) if row else None
            if oldest and earlier:
                target = date.fromisoformat(earlier.completed_at[:10])
            status = _attempt_status(db)
        old, new = _inventory(db, earlier), _inventory(db, latest)
        disputed = set()
        for scan in (earlier, latest):
            if scan:
                disputed.update(disputed_clients(db, scan.run_id, cvedb))
        if disputed and (not client or client.casefold() in disputed):
            # Neither scan can supply a disputed name. Keep the aggregate and
            # batch export closed while offering individual verified reports.
            verified = []
            if not (client or printable or write_client):
                verified = sorted(
                    (name for key, name in (old.names | new.names).items()
                     if isinstance(name, str) and key == name.strip().casefold() and key not in disputed),
                    key=str.casefold,
                )
            start = (page - 1) * PAGE_SIZE
            return dict(ownership_unknown=True, latest=None, clients=[], target=target.isoformat(),
                        verified=verified[start:start + PAGE_SIZE],
                        more=start + PAGE_SIZE < len(verified), **status)
        _settle_gaps(old, new)
        lists = {source for side in (old, new) for source, enabled in side.lists.items() if enabled}
        if not old.lists and not new.lists:
            # Histories without catalog health only have the two original flags.
            lists = {"cisa_kev", "eu_kev"}
        if vulncheck:
            lists.add("vulncheck")
        if earlier:
            old.reassigned = _reassigned(db, earlier)
        if month:
            new.reassigned = _reassigned(db, latest)
        names = sorted(old.names.keys() | new.names.keys())
        start = (page - 1) * PAGE_SIZE
        selected = names
        if client:
            selected = [client.casefold()] if client.casefold() in names else []
            if not selected and not _known_client(db, client):
                return {}
        keys = set(selected)
        gaps = defaultdict(dict)
        for label, side in (("Earlier", old), ("Later" if month else "Latest", new)):
            for asset, item in side.assets.items():
                if item.gap and item.client in keys:
                    prior = gaps[item.client].get(asset)
                    gaps[item.client][asset] = (prior + " · " if prior else "") + f"{label} scan — {item.gap}"
        single = bool(client) or len(names) == 1
        limit = MAX_CLIENT_FINDINGS if single or write_client else 20 if printable else 0
        exclusions = _package_exclusions(db, old, new)
        enabled = [name for source, name in LISTS.items() if source in lists]
        prefix = ", ".join(enabled[:-1]) + " or " if len(enabled) > 1 else ""
        label = prefix + enabled[-1] + " KEV" if enabled else "KEV lists"
        report = dict(latest=latest, earlier=earlier, target=target.isoformat(), fallback=fallback,
                      lists=enabled, list_label=label, terms=TERMS, total=len(names), **status)
        rows = []
        for key in selected:
            row = _compare(db, key, old, new, gaps[key], limit, cvedb, lists, exclusions, bool(month))
            if write_client:
                write_client(report, row)
            else:
                rows.append(row)
        if write_client:
            return report
        totals = None if single else _totals(rows)
        priorities, priority_total = _priorities(rows, label, enabled) if not single and not printable else ([], 0)
        if not printable and not single:
            rows = rows[start:start + PAGE_SIZE]
        return dict(**report, oldest=first[1] if first else None,
                    more=start + PAGE_SIZE < len(names), single=single, totals=totals, clients=rows,
                    priorities=priorities, priority_total=priority_total)

    return _read(path, read, None if Path(path).exists() else {})
