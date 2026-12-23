"""Build a client technology exposure report from saved observations and findings."""

from collections import defaultdict
from contextlib import ExitStack, closing, nullcontext
from dataclasses import dataclass
from datetime import date, datetime, timedelta, timezone
from functools import lru_cache
import json
import re
import sqlite3

from . import web_inventory_actions as actions
from .dashboard_web import _CONFIDENCE_CHOICES as CONFIDENCE_CHOICES
from .dashboard_web import (
    _CONFIDENCE_RANK, _read_managed, _review_metadata,
    _severity_level, _site_label, section_show_changes, section_tab_counts,
)
from .errors import CVEBeaconError, ConfigurationError, StateError
from .identity import identity_conflict
from .inventory_journal import pending_exists
from .models import Applicability, display_vulnerability
from .optional_sources import CVEDB_ONLY_REASON
from .sources.common import cve_id
from .watch.rules import _exploitation_level, _exploitation_sources
from .watch.store import WatchStore
from .web_assets import read_allowlist, read_paths
from .web_inventory import (decode_json, matches_target, npm_purl, plain_keys, read_bytes, read_web_snapshot, row_key,
                            technology_key, unknown_release, web_cpe_fields, web_decision, web_product_key, web_system_id)

PRESETS = ("7", "30", "60", "90")
FIELDS = {
    "published": "CVE published",
    "first_seen": "First found by CVEBeacon",
    "modified": "Last modified",
}
SEVERITIES = ("unknown", "none", "low", "medium", "high", "critical")
EXPLOITATION = {"active": "Active", "poc": "PoC", "none": "None", "unknown": "Unknown"}
UNDISCLOSED = "Version not disclosed"
PAGE_ROWS = 1_000
PAGE_CVES_PER_ROW = 200
EXPORT_CVES = 50_000
FINDINGS_CAP = 200_000


class InvalidReportFilters(ValueError):
    """The report query contains an invalid filter selection."""


@dataclass(frozen=True)
class Window:
    kind: str
    field: str
    start: date | None
    end: date | None

    def includes(self, value):
        if self.kind == "all":
            return True
        return value is not None and self.start.isoformat() <= value[:10] <= self.end.isoformat()

    def as_dict(self):
        return {
            "kind": self.kind, "field": self.field,
            "from": self.start.isoformat() if self.start is not None else None,
            "to": self.end.isoformat() if self.end is not None else None,
        }


def _arg(args, key, default="", limit=32):
    values = args.getlist(key)
    if not values:
        return default
    if len(values) != 1 or len(values[0]) > limit or any(ord(c) < 32 for c in values[0]):
        raise ValueError("invalid report option")
    return values[0]


def _date_arg(args, key):
    value = _arg(args, key, limit=10)
    if not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", value):
        raise ValueError("invalid report date")
    return date.fromisoformat(value)


def read_window(args, today):
    """Return the effective UTC window and whether invalid input had to be reset."""
    default = Window("30", "published", today - timedelta(days=29), today)
    try:
        kind = _arg(args, "window", "30")
        field = _arg(args, "field", "published")
        if field not in FIELDS:
            raise ValueError("invalid report date field")
        if kind == "all":
            return Window(kind, field, None, None), False
        if kind == "range":
            start, end = _date_arg(args, "from"), _date_arg(args, "to")
            if not start <= end <= today or (end - start).days >= 3650:
                raise ValueError("invalid report range")
            return Window(kind, field, start, end), False
        if kind == "days":
            value = _arg(args, "days", limit=4)
            if not re.fullmatch(r"[0-9]{1,4}", value) or not 1 <= int(value) <= 3650:
                raise ValueError("invalid report day count")
        elif kind not in PRESETS:
            raise ValueError("invalid report window")
        else:
            value = kind
        end = _date_arg(args, "end") if "end" in args else today
        if not 0 <= (today - end).days <= 3650:
            raise ValueError("invalid report end date")
        start = end - timedelta(days=int(value) - 1)
        return Window(kind, field, start, end), False
    except (ValueError, OverflowError):
        return default, True


def _choice(args, key, choices, default="", limit=32):
    try:
        value = _arg(args, key, limit=limit)
    except ValueError:
        return default
    return value if value in choices else default


def read_filters(args, sites, categories, *, vulncheck=False):
    # A hidden field distinguishes an unchecked checkbox from the initial GET.
    marker = args.getlist("filters")
    if marker and marker != ["1"]:
        raise InvalidReportFilters
    confidence = args.getlist("conf")
    if len(confidence) > len(CONFIDENCE_CHOICES) or any(value not in CONFIDENCE_CHOICES for value in confidence):
        raise InvalidReportFilters
    chosen = [value for value in CONFIDENCE_CHOICES if value in confidence]
    return {
        "site": _choice(args, "site", sites, limit=256),
        "category": _choice(args, "category", categories, limit=80),
        "conf": chosen or list(CONFIDENCE_CHOICES),
        "status": _choice(args, "status", actions.STATUS_LABELS, "any"),
        "severity": _choice(args, "severity", SEVERITIES[2:], "any"),
        "kev": _choice(args, "kev",
                       ("cisa", "eu", "vulncheck", "either") if vulncheck else ("cisa", "eu", "either"),
                       "any"),
        "exploited": _choice(args, "exploited", ("active", "poc"), "any"),
        "show_empty": _choice(args, "show_empty", ("0", "1"),
                              "0" if marker else "1") == "1",
    }


def _identities(vendor, product, cpe, package):
    if package:
        yield "package", package
        return
    if cpe and web_cpe_fields(cpe):
        yield "cpe", *web_product_key(vendor, product, cpe=cpe)
    if vendor and product:
        yield web_product_key(vendor, product)


def match_products(client, products, snapshots, managed_assets):
    """Match the client's inventory by site and product before resolving version changes."""
    index = defaultdict(list)
    owner = client.strip().casefold()
    managed_assets = [asset for asset in managed_assets if asset.client.strip().casefold() == owner]
    managed_ids = {asset.asset_id.casefold() for asset in managed_assets}
    enabled = (a for a in snapshots.values() if a.asset_id.casefold() not in managed_ids)
    sites = {item["asset_id"]: item.get("hostname") for item in products if item.get("asset_id")} if snapshots else {}
    for asset in (*managed_assets, *enabled):
        if asset.commit or identity_conflict(asset):
            continue
        site = asset.system_id.casefold()
        if asset.asset_id in snapshots and asset.asset_id.casefold() not in managed_ids:
            host = sites.get(asset.asset_id)
            if not host or site not in (host.casefold(), web_system_id(client, host)):
                continue
            site = host.casefold()
        package = ""
        if asset.purl or asset.ecosystem:
            key = row_key(asset)
            if not key:
                continue
            package = key[0]
        for identity in _identities(asset.vendor, asset.product, asset.cpe, package):
            index[site, identity].append(asset)

    def at_site(site, identity):
        if site:
            yield from index.get((site, identity), ())
        yield from index.get(("", identity), ())

    def candidates(item, site):
        vendor, product = actions.inventory_vendor(item), item.get("product", "")
        package = npm_purl(item["package"], "") if item.get("package") else ""
        if package:
            yield from at_site(site, ("package", package))
        for identity in _identities(vendor, product, item.get("cpe"), ""):
            for asset in at_site(site, identity):
                if identity[0] == "cpe" or not (asset.cpe and item.get("cpe")):
                    yield asset

    def plain_match(item, site, version):
        for key, _ in plain_keys(item, version):
            for asset in at_site(site, key):
                if not asset.cpe and asset.version == version:
                    return asset.asset_id

    def matches(version, detected):
        return not detected or any(version == v or version.startswith((v + ".", v + "-")) for v in detected)

    releases = defaultdict(set)
    for item in products:
        item["shown_versions"] = actions.shown_versions(item)
        releases[actions.product_key(item)].update(item["shown_versions"])

    targets = {}
    for item in products:
        key = actions.product_key(item)
        site = key[0]
        decision = web_decision(item)
        seen = releases[key]
        if not item["shown_versions"]:
            item["shown_versions"] = sorted(seen)
        covered, pending = [], set()
        for asset in candidates(item, site):
            if matches(asset.version, item["shown_versions"]):
                covered.append(asset.asset_id)
                targets[asset.asset_id] = asset
            elif asset.version and not matches(asset.version, seen):
                pending.add(asset.version)
        item["plain_match"] = None
        item["covered_ids"] = covered
        item["inventory_versions"] = [] if covered else sorted(pending)
        item["id_in_use"] = (item.get("asset_id", "") + actions.MANUAL_SUFFIX).casefold() in managed_ids
        if covered:
            item["status"] = "monitored"
        elif pending or item["id_in_use"] or not item.get("asset_id"):
            item["status"] = "review"
        else:
            item["status"] = "service" if decision.service else "review"
            if actions.ready_version(item, decision) and not item["id_in_use"]:
                item["plain_match"] = plain_match(item, site, decision.version)
                item["status"] = "review" if item["plain_match"] else "ready"
    return targets


def _group_products(products):
    groups = {}
    for item in products:
        site = _site_label(item)
        key = site.casefold(), technology_key(item)
        name = item.get("name") or f"{item.get('vendor', '')}/{item.get('product', '')}"
        row = groups.setdefault(key, {
            "site": site, "technology": name, "versions": set(), "categories": set(),
            "asset_ids": set(), "covered_ids": set(), "inventory_versions": set(),
            "status": "service", "confidence": "unknown",
        })
        row["status"] = actions.best_status((row["status"], item["status"]))
        versions = item["shown_versions"]
        if not item["covered_ids"] and versions:
            row["uncovered"] = True
        row["covered_ids"].update(item["covered_ids"])
        row["inventory_versions"].update(item["inventory_versions"])
        if item.get("asset_id"):
            row["asset_ids"].add(item["asset_id"])
        row["versions"].update(versions or [UNDISCLOSED])
        row["categories"].update(item.get("categories") or [item.get("category") or "Category not recorded"])
        confidence = item.get("confidence", "").casefold()
        if _CONFIDENCE_RANK.get(confidence, 0) > _CONFIDENCE_RANK.get(row["confidence"], 0):
            row["confidence"] = confidence
    for row in groups.values():
        if row["covered_ids"]:
            row["inventory_versions"].clear()
        for key in ("versions", "categories", "asset_ids", "covered_ids", "inventory_versions"):
            row[key] = sorted(row[key], key=lambda value: (value.casefold(), value))
    return sorted(groups.values(), key=lambda row: (row["site"].casefold(), row["technology"].casefold()))


def managed_inventory_pending(config):
    """Whether a directory-wide pending journal marker blocks consistent reads."""
    if not getattr(config, "managed_inventory", False):
        return False
    try:
        return pending_exists(config.inventory_directory)
    except (CVEBeaconError, OSError, ValueError, TypeError):
        return True


def _read_technologies(config, client, notices, output):
    snapshots = {}
    snapshots_on = config.inventory is not None and config.inventory.web_snapshots
    managed_assets = []
    review = output.with_name(output.name + ".review.json")
    try:
        detail = decode_json(read_bytes(review))
    except FileNotFoundError:
        return [], {}, 0, []
    products, reviews, _ = _review_metadata(detail, client)
    if output.exists() or output.is_symlink():
        try:
            snapshots = actions.snapshot_index(client, *read_web_snapshot(output, preserve_client=True))
        except (CVEBeaconError, OSError, ValueError):
            notices.append("The saved web snapshot could not be read. Snapshot coverage is unavailable.")
    if config.managed_inventory and products:
        try:
            _, managed_assets = _read_managed(config, client)
        except ConfigurationError:
            notices.append("The managed inventory could not be read. Managed inventory coverage is unavailable.")
    targets = match_products(client, products, snapshots if snapshots_on else {}, managed_assets)
    ready = actions.ready_count(products[:1000])
    return _group_products(products), targets, ready, reviews


def _timestamp(value):
    if not isinstance(value, str) or len(value) > 64:
        return None
    try:
        parsed = datetime.fromisoformat(value)
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed.astimezone(timezone.utc).isoformat(timespec="microseconds")
    except (ValueError, OverflowError):
        return None


def _finding_text(value):
    return value.encode("utf-8", "replace").decode("utf-8") if isinstance(value, str) else None


def _finding_list(value):
    if isinstance(value, list):
        return [_finding_text(item) for item in value if isinstance(item, str)]
    return []


def _finding(record, *, vulncheck=False):
    vuln = json.loads(record["vulnerability"])
    if not isinstance(vuln, dict):
        raise ValueError("invalid saved vulnerability")
    display_vulnerability(vuln)
    advisory = _finding_text(vuln.get("advisory_id")) or record["cve_id"]
    cvss = vuln["cvss_score"]
    value = {
        "cve_id": cve_id(vuln.get("cve_id")) or advisory, "advisory_id": advisory,
        "summary": _finding_text(vuln.get("summary")), "applicability": record["applicability"],
        "published": _timestamp(vuln.get("published")), "modified": _timestamp(vuln.get("modified")),
        "first_seen": _timestamp(record["first_seen"]), "last_seen": _timestamp(record["last_seen"]),
        "severity": _severity_level(cvss), "cvss_score": cvss, "cvss_version": _finding_text(vuln.get("cvss_version")),
        "epss_score": vuln["epss_score"], "epss_percentile": vuln["epss_percentile"],
        "cisa_kev": vuln.get("cisa_kev"), "eu_kev": vuln.get("eu_kev"),
        "fixed_versions": _finding_list(vuln.get("fixed_versions")), "references": _finding_list(vuln.get("references")),
    }
    if vulncheck:
        value["vulncheck_kev"] = vuln.get("vulncheck_kev")
        value["vulncheck_date_added"] = _timestamp(vuln.get("vulncheck_date_added"))
    return value


class _ObservedFindings(list):
    """Findings, or just their IDs and highest score for Products."""

    def __init__(self, checked, asset):
        super().__init__()
        self.version = asset.version or UNDISCLOSED
        self.top = None
        self.review = unknown_release(asset)
        self.checked = checked and not self.review


def _read_findings(path, targets, *, vulncheck=False, cvedb=True, db=None, summary=False):
    """Read bounded, client-scoped findings in one read-only transaction."""
    by_asset = {}
    if not targets or not path.exists():
        return by_asset, False
    asset_ids = sorted(targets)
    connection = (nullcontext(db) if db is not None else
                  closing(sqlite3.connect(f"{path.resolve().as_uri()}?mode=ro", uri=True, timeout=5)))
    with connection as db:
        db.row_factory = sqlite3.Row
        if not db.in_transaction:
            db.execute("BEGIN")
        if not db.execute("SELECT 1 FROM sqlite_master WHERE name='current_findings' AND type='table'").fetchone():
            return by_asset, False

        @lru_cache(maxsize=500)
        def matches(identifier, payload):
            try:
                return matches_target(targets[identifier], json.loads(payload))
            except (TypeError, ValueError):
                return False

        db.create_function("report_matches", 2, matches)
        db.create_function("report_cve", 1, cve_id)
        # A disabled optional source contributes no visible current finding, so
        # exclude its provenance before the result cap is charged.
        cvedb_clause = ""
        cvedb_values: tuple[str, ...] = ()
        if not cvedb:
            cvedb_clause = (
                "AND NOT (json_extract(f.payload_json, '$.reason') = ? "
                "AND json_extract(f.payload_json, '$.applicability') = ?) "
            )
            cvedb_values = (CVEDB_ONLY_REASON, Applicability.NEEDS_REVIEW.value)
        fields = (
            "json_extract(f.payload_json, '$.vulnerability.cve_id') AS identifier, "
            "CASE WHEN json_type(f.payload_json, '$.vulnerability.cvss_score') IN ('real','integer') "
            "THEN json_extract(f.payload_json, '$.vulnerability.cvss_score') END AS score"
            if summary else
            "f.first_seen, f.last_seen, json_extract(f.payload_json, '$.vulnerability') AS vulnerability"
        )
        remaining = FINDINGS_CAP
        for start in range(0, len(asset_ids), 500):
            chunk = asset_ids[start:start + 500]
            placeholders = ",".join("?" for _ in chunk)
            # Only an explicit null coverage marker establishes a checked zero.
            for record in db.execute(
                "SELECT asset_id, "
                "json_type(payload_json, '$.coverage') = 'null' AS checked "
                "FROM scan_assets WHERE run_id=(SELECT run_id FROM runs ORDER BY completed_at DESC, rowid DESC LIMIT 1) "
                f"AND asset_id IN ({placeholders}) AND report_matches(asset_id, json_extract(payload_json, '$.asset'))",
                chunk,
            ):
                by_asset[record["asset_id"]] = _ObservedFindings(record["checked"], targets[record["asset_id"]])
            # Current findings outlive an inventory change. Require the latest
            # observation and the finding itself to agree with the live target.
            observed = [key for key in chunk if key in by_asset]
            if not observed:
                continue
            placeholders = ",".join("?" for _ in observed)
            statement = (
                f"SELECT f.asset_id, f.cve_id, {fields}, "
                "json_extract(f.payload_json, '$.applicability') AS applicability "
                f"FROM current_findings f WHERE f.asset_id IN ({placeholders}) "
                "AND report_matches(f.asset_id, json_extract(f.payload_json, '$.asset')) "
                "AND COALESCE(json_extract(f.payload_json, '$.applicability'), '') != 'not_affected' "
                f"{cvedb_clause}"
                "AND NOT EXISTS (SELECT 1 FROM advisory_aliases a WHERE a.asset_id=f.asset_id "
                "AND a.alias=f.cve_id AND a.primary_id!=f.cve_id) ORDER BY f.asset_id, f.cve_id LIMIT ?"
            )
            if summary:
                # Apply the cap before aggregation. Keep IDs to deduplicate across sites.
                statement = (
                    "SELECT asset_id, json_group_array(COALESCE(report_cve(identifier), cve_id)) AS ids, "
                    "MAX(CASE WHEN score BETWEEN 0 AND 10 THEN score END) AS top, "
                    "MAX(applicability = 'needs_review') AS review "
                    f"FROM ({statement}) GROUP BY asset_id"
                )
            for record in db.execute(statement, (*observed, *cvedb_values, remaining)):
                found = by_asset[record["asset_id"]]
                if summary:
                    found.extend(json.loads(record["ids"]))
                    found.top = record["top"]
                    found.review = found.review or record["review"]
                    remaining -= len(found)
                else:
                    finding = _finding(record, vulncheck=True) if vulncheck else _finding(record)
                    if found.review:
                        finding["applicability"] = "needs_review"
                    finding["versions"] = [found.version]
                    found.append(finding)
                    remaining -= 1
                if not remaining:
                    return by_asset, True
    return by_asset, False


def read_results(config, rows, targets, *, vulncheck=False, summary=False):
    """Apply the same saved observations, source selection and coverage to both views."""
    selected = {key: targets[key] for row in rows for key in row["covered_ids"]}
    try:
        by_asset, capped = _read_findings(config.database_path, selected, vulncheck=vulncheck,
                                         cvedb=config.cvedb_active(), summary=summary)
    except (CVEBeaconError, sqlite3.Error, OSError, ValueError, TypeError, KeyError):
        by_asset, capped = None, False
    for row in rows:
        ids = row["covered_ids"]
        uncovered = row.pop("uncovered", False)
        if not ids:
            coverage = "version_change_pending" if row["inventory_versions"] else "unmonitored"
        elif by_asset is None or (capped and not any(by_asset.get(key) for key in ids)):
            coverage = "unavailable"
        elif not uncovered and not any(key in by_asset for key in ids):
            coverage = "awaiting_scan"
        elif uncovered or capped or any(key not in by_asset or not by_asset[key].checked for key in ids):
            coverage = "coverage_unknown"
        else:
            coverage = "monitored"
        row["possible"] = any(unknown_release(targets[key]) for key in ids)
        row["coverage"] = coverage
    return by_asset, capped


def coverage_label(row, *, pending="Version change pending"):
    if row["coverage"] == "version_change_pending":
        return (f"{pending} (detected {', '.join(row.get('shown_versions') or row['versions'])}, "
                f"inventory {', '.join(row['inventory_versions'])})")
    if row["coverage"] == "coverage_unknown" and row.get("possible"):
        return "Coverage unknown · Possible matches need review"
    return {"awaiting_scan": "Awaiting scan", "coverage_unknown": "Coverage unknown",
            "unavailable": "Unavailable"}.get(row["coverage"])


def _ignore_missing(values, select=max):
    return select((value for value in values if value is not None), default=None)


def _merge_finding(left, right):
    """Consolidate a CVE seen on both snapshot and managed rows for this technology."""
    if right["cvss_score"] is not None and (left["cvss_score"] is None or right["cvss_score"] > left["cvss_score"]):
        for key in ("severity", "cvss_score", "cvss_version"):
            left[key] = right[key]
    for key in ("published", "first_seen"):
        left[key] = _ignore_missing((left[key], right[key]), min)
    for key in ("modified", "last_seen", "epss_score", "epss_percentile", "cisa_kev", "eu_kev"):
        left[key] = _ignore_missing((left[key], right[key]))
    for key in ("vulncheck_kev", "vulncheck_date_added"):
        if key in left or key in right:
            left[key] = _ignore_missing((left.get(key), right.get(key)))
    left["versions"] = sorted(set(left["versions"] + right["versions"]))
    for key in ("fixed_versions", "references"):
        left[key] = list(dict.fromkeys((*left[key], *right[key])))
    if right["applicability"] == "affected" or not left["applicability"]:
        left["applicability"] = right["applicability"]
    if not left["summary"]:
        left["summary"] = right["summary"]


def _current_cves(row, by_asset):
    current = {}
    for asset_id in row["covered_ids"]:
        for finding in by_asset.get(asset_id, ()):
            cve_id = finding["cve_id"]
            if cve_id in current:
                _merge_finding(current[cve_id], finding)
            else:
                current[cve_id] = finding.copy()
    return current.values()


def _watch_exploitation(config, stack):
    # Use one read snapshot for the whole report.
    if not config.watch.enabled:
        return lambda _identifier: ("unknown", ())
    store = WatchStore(config.watch.database)
    try:
        if not store.path.is_file():
            return lambda _identifier: ("unknown", ())
        db = stack.enter_context(store.read())
    except (StateError, OSError, ValueError):
        return lambda _identifier: ("unknown", ())

    def exploitation(identifier):
        try:
            view = store._view(db, identifier, config.watch.sources)
            if view is not None:
                return _exploitation_level(view), _exploitation_sources(view)
        except (StateError, sqlite3.Error, OSError, TypeError, ValueError, KeyError):
            pass
        return "unknown", ()

    return exploitation


def _technology_matches(row, filters):
    confidence = filters["conf"]
    return (
        (not filters["site"] or row["site"] == filters["site"])
        and (not filters["category"] or filters["category"] in row["categories"])
        and (row["confidence"] in confidence or confidence == list(CONFIDENCE_CHOICES))
        and (filters["status"] == "any" or row["status"] == filters["status"])
    )


def _cve_matches(cve, window, filters):
    kev = filters["kev"]
    minimum = filters["severity"]
    return (
        window.includes(cve[window.field])
        and (minimum == "any" or SEVERITIES.index(cve["severity"]) >= SEVERITIES.index(minimum))
        and (kev == "any" or kev in ("cisa", "either") and cve["cisa_kev"]
             or kev in ("eu", "either") and cve["eu_kev"]
             or kev in ("vulncheck", "either") and cve.get("vulncheck_kev"))
    )


def _matching_cves(current, window, filters, exploitation):
    for cve in current:
        if _cve_matches(cve, window, filters):
            level, sources = exploitation(cve["cve_id"])
            chosen = filters["exploited"]
            if chosen == "any" or level == "active" or chosen == "poc" and level == "poc":
                yield {**cve, "exploitation": level, "exploitation_sources": sources}


def _row_summary(cves, current_count, coverage):
    max_cvss = _ignore_missing(cve["cvss_score"] for cve in cves)
    empty = 0 if coverage == "monitored" else None
    absent = False if coverage == "monitored" else None
    return {
        "window_count": len(cves) or empty,
        "current_count": current_count or empty,
        "coverage": coverage,
        "severity": _severity_level(max_cvss), "max_cvss": max_cvss,
        **{key: any(cve.get(key) for cve in cves) or absent for key in ("cisa_kev", "eu_kev", "vulncheck_kev")},
        "exploitation": next((level for level in EXPLOITATION
                              if any(cve["exploitation"] == level for cve in cves)), "unknown"),
        "max_epss": _ignore_missing(cve["epss_score"] for cve in cves),
        "newest_published": _ignore_missing(cve["published"] for cve in cves),
        "first_found": _ignore_missing((cve["first_seen"] for cve in cves), min),
    }


def build_report(config, client, args, *, export=False, now=None):
    """Build the same filtered report for the dashboard and each export format."""
    now = now or datetime.now(timezone.utc)
    window, invalid = read_window(args, now.date())
    notices = []
    if invalid:
        notices.append("Invalid time window. Showing the last 30 days by CVE published date.")
    document = {}
    output = None
    show_changes = False
    try:
        allowlist, output = read_paths(config, client)
        document = read_allowlist(allowlist, client)[0]
        client = document["client"]
        show_changes = section_show_changes(config, allowlist, document)
        technologies, targets, ready, reviews = _read_technologies(config, client, notices, output=output)
    except (CVEBeaconError, ValueError, OSError, TypeError, KeyError):
        notices.append("Saved web detections could not be read.")
        technologies, targets, ready, reviews = [], {}, 0, []
    sites = sorted({row["site"] for row in technologies}, key=str.casefold)
    categories = sorted({category for row in technologies for category in row["categories"]}, key=str.casefold)
    vulncheck_on = bool(getattr(config, "vulncheck_active", lambda: False)())
    filters = read_filters(args, sites, categories, vulncheck=vulncheck_on)
    selected = [row for row in technologies if _technology_matches(row, filters)]
    unmonitored = sum(row["status"] != "monitored" for row in selected)
    by_asset, findings_capped = read_results(config, selected, targets, vulncheck=vulncheck_on)
    if by_asset is None:
        notices.append("Current CVE findings could not be read. Counts for monitored technologies are unavailable.")
    if findings_capped:
        notices.append(f"Results were truncated at {FINDINGS_CAP:,} findings; narrow the window or filters.")

    rows, chip_sets, severities = [], defaultdict(set), {}
    incomplete_sites = set()
    site_cves, site_totals = defaultdict(dict), {}
    matched_rows = monitored = retained_cves = 0
    cves_capped = False
    with ExitStack() as stack:
        lookup = _watch_exploitation(config, stack)
        exploitation_cache = {}

        def exploitation(identifier):
            return exploitation_cache.get(identifier) or lookup(identifier)

        for row in selected:
            coverage = row["coverage"]
            current = _current_cves(row, by_asset) if coverage in {"monitored", "coverage_unknown"} else ()
            if current:
                # Only put the scanned releases beside findings, even in a mixed group.
                row["versions"] = sorted({by_asset[key].version for key in row["covered_ids"]
                                          if by_asset.get(key) and by_asset[key].version})
            cves = list(_matching_cves(current, window, filters, exploitation))
            if not cves and not filters["show_empty"] and coverage in {"monitored", "unmonitored"}:
                continue
            matched_rows += 1
            monitored += row["status"] == "monitored"
            chip_sets["sites"].add(row["site"])
            site = row["site"] or "Site not recorded"
            group = site_totals.setdefault(site, {
                "site": site, "technologies": set(), "technology_count": 0, "monitored": 0,
                "current_ids": set(), "severity": "unknown",
            })
            group["technologies"].add(row["technology"])
            group["technology_count"] += 1
            group["monitored"] += row["status"] == "monitored"
            if coverage != "monitored":
                incomplete_sites.add(site)
            group["current_ids"].update(cve["cve_id"] for cve in current)
            for cve in cves:
                identifier = cve["cve_id"]
                rank = SEVERITIES.index(cve["severity"])
                severities[identifier] = max(rank, severities.get(identifier, 0))
                keys = ("cisa_kev", "eu_kev", "active")
                if vulncheck_on:
                    keys = ("cisa_kev", "eu_kev", "vulncheck_kev", "active")
                for key in keys:
                    if cve.get(key) or cve["exploitation"] == key:
                        chip_sets[key].add(identifier)
                entry = site_cves[site].setdefault(identifier, {
                    "severity": rank, "cisa_kev": False, "eu_kev": False,
                    "vulncheck_kev": False, "active": False,
                })
                entry["severity"] = max(entry["severity"], rank)
                entry["cisa_kev"] |= bool(cve["cisa_kev"])
                entry["eu_kev"] |= bool(cve["eu_kev"])
                entry["vulncheck_kev"] |= bool(cve.get("vulncheck_kev"))
                entry["active"] |= cve["exploitation"] == "active"
            if export or len(rows) < PAGE_ROWS:
                limit = EXPORT_CVES - retained_cves if export else PAGE_CVES_PER_ROW
                totals = _row_summary(cves, len(current), coverage)
                cves.sort(key=lambda cve: (-SEVERITIES.index(cve["severity"]), cve["cve_id"]))
                capped = len(cves) > limit
                retained = cves[:limit]
                rows.append({**row, **totals, "cves": retained, "cves_capped": capped})
                exploitation_cache.update((cve["cve_id"], (cve["exploitation"], cve["exploitation_sources"]))
                                          for cve in retained)
                retained_cves += len(retained)
                cves_capped |= capped
    if not vulncheck_on:
        for row in rows:
            row.pop("vulncheck_kev", None)
            for cve in row["cves"]:
                cve.pop("vulncheck_kev", None)
                cve.pop("vulncheck_date_added", None)
    summary_keys = ("sites", "cisa_kev", "eu_kev", "active")
    if vulncheck_on:
        summary_keys = ("sites", "cisa_kev", "eu_kev", "vulncheck_kev", "active")
    for site, group in site_totals.items():
        group["technologies"] = sorted(group["technologies"], key=str.casefold)
        entries = site_cves[site].values()
        group["severity"] = SEVERITIES[max((entry["severity"] for entry in entries), default=0)]
        empty = None if site in incomplete_sites else 0
        group["window_count"] = len(entries) or empty
        group["current_count"] = len(group.pop("current_ids")) or empty
        for key in ("critical", "high"):
            group[key] = sum(entry["severity"] == SEVERITIES.index(key) for entry in entries) or empty
        for key in ("cisa_kev", "eu_kev", "vulncheck_kev", "active"):
            group[key] = sum(entry[key] for entry in entries) or empty
    summary = {
        **{key: len(chip_sets[key]) for key in summary_keys},
        "cves": len(severities),
        "critical": sum(rank == SEVERITIES.index("critical") for rank in severities.values()),
        "high": sum(rank == SEVERITIES.index("high") for rank in severities.values()),
        "technologies": matched_rows, "monitored": monitored, "unmonitored": matched_rows - monitored,
    }
    if incomplete_sites:
        for key in ("cves", "critical", "high", *summary_keys[1:]):
            summary[key] = summary[key] or "—"
    return {
        "client": client, "window": window.as_dict(), "generated_at": now.isoformat(),
        "filters": filters, "technologies": rows, "summary": summary, "notices": notices,
        "sites": sites, "categories": categories, "unmonitored": unmonitored,
        "total_technologies": len(technologies), "site_totals": site_totals,
        "tab_counts": {} if export else section_tab_counts(
            config, client, output=output, document=document, ready_count=ready, reviews=reviews),
        "show_changes": show_changes,
        "rows_capped": matched_rows > len(rows), "cves_capped": cves_capped, "findings_capped": findings_capped,
    }
