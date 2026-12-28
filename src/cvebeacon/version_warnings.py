"""Client reminders from saved detections and inventory scan evidence."""

from dataclasses import dataclass, field
import json
import re

from . import web_inventory_actions as actions
from .alert_groups import VersionSummary, risk, version_group, version_product
from .clients import MAX_CLIENT_FINDINGS, _read
from .sources.common import cve_id
from .web_inventory import inferred_only, matches_target, unknown_release

# Snapshot rows save this digest in place of the site name.
_HIDDEN_SITE = re.compile(r"web-[0-9a-f]{16}")


@dataclass
class Product(VersionSummary):
    sites: set[str] = field(default_factory=set)
    implied: set[str] = field(default_factory=set)
    empty: bool = False
    unmonitored: bool = False


class VersionWarnings:
    """Keep distinct sites and CVEs per alert identity, including unscanned products."""

    def __init__(self):
        self.groups = {}
        self.by_asset = {}

    def register(self, asset, *, name="", inferred=False, empty=False):
        key = version_product(asset)
        if not key:
            return
        if key not in self.groups:
            self.groups[key] = Product.from_asset(asset)
        summary = self.groups[key]
        summary.empty |= empty
        if name:
            summary.product = name
        if site := asset.get("system_id"):
            (summary.implied if inferred else summary.sites).add(site)
        if asset.get("asset_id"):
            self.by_asset[asset["asset_id"]] = summary
        else:
            summary.unmonitored = True

    def detections(self, client, products, targets):
        for item in products:
            inferred = inferred_only(item)
            if item["releases"] or not (inferred or actions.can_add_without_version(item)):
                continue
            name = item.get("name") or item.get("product")
            if item["covered_ids"]:
                for identity in item["covered_ids"]:
                    asset = targets[identity]
                    if unknown_release(asset):
                        self.register(dict(asset.to_dict(), system_id=item.get("hostname")), name=name,
                                      inferred=inferred)
            else:
                self.register(dict(client=client, vendor=item.get("vendor", ""),
                                   product=item.get("package") or item.get("product") or name,
                                   ecosystem=item.get("ecosystem", ""), cpe=item.get("cpe", ""),
                                   system_id=item.get("hostname")), name=name, inferred=inferred)

    def rows(self):
        rows = []
        for summary in self.groups.values():
            total = len(summary.priorities)
            known = summary.exploited
            counts = f"{total:,} possible {summary.kind}"
            if known:
                counts = f"{known:,} known exploited · {counts}"
            if not total:
                counts = ("0 possible CVEs returned. Coverage is uncertain." if summary.empty
                          else "Possible CVEs are not known yet.")
            names = sorted(summary.sites | summary.implied)
            shown = [name if name in summary.sites else f"{name} (Inferred)"
                     for name in names if not _HIDDEN_SITE.fullmatch(name)][:3]
            sites = f"{len(names)} site{'s' if len(names) != 1 else ''}" if names else ""
            if shown:
                sites += " · " + ", ".join(shown)
                if more := len(names) - len(shown):
                    sites += f" and {more} more"
            rows.append(dict(product=summary.product, sites=sites,
                             counts=counts, top=summary.top, exploited=known, unmonitored=summary.unmonitored))
        rows.sort(key=lambda r: (-r["exploited"], r["product"].casefold()))
        return rows[:MAX_CLIENT_FINDINGS]


def inventory_warnings(config, client, assets, products, targets, scan):
    warnings = VersionWarnings()
    live = {a.asset_id: a for a in assets if unknown_release(a)}
    for asset in live.values():
        warnings.register(asset.to_dict())
    warnings.detections(client, products, targets)
    if scan and warnings.by_asset:
        def read(db):
            scanned = []
            for identity, payload, found in db.execute(
                """SELECT c.asset_id,a.payload_json,EXISTS (SELECT 1 FROM scan_findings f
                     WHERE f.run_id=c.run_id AND f.asset_id=c.asset_id)
                   FROM scan_asset_clients c CROSS JOIN scan_assets a USING(run_id,asset_id)
                   WHERE c.run_id=? AND c.client_key=? AND c.asset_id IN (SELECT value FROM json_each(?))""",
                (scan.run_id, client.casefold(), json.dumps(list(warnings.by_asset))),
            ):
                if matches_target(live.get(identity) or targets.get(identity), json.loads(payload)["asset"]):
                    scanned.append(identity)
                    warnings.by_asset[identity].empty |= not found
            vulncheck, cvedb = config.vulncheck_active(), config.cvedb_active()
            counted = set()
            for identity, advisory in db.execute(
                """SELECT asset_id,advisory_id FROM scan_finding_details
                   WHERE run_id=? AND asset_id IN (SELECT value FROM json_each(?))""",
                (scan.run_id, json.dumps(scanned)),
            ).fetchall():
                summary = warnings.by_asset[identity]
                # One scan returns the same details for a product at every site.
                if (id(summary), advisory) in counted:
                    continue
                finding = json.loads(db.execute(
                    "SELECT payload_json FROM scan_finding_details WHERE run_id=? AND asset_id=? AND advisory_id=?",
                    (scan.run_id, identity, advisory)).fetchone()[0])
                if version_group(finding):
                    counted.add((id(summary), advisory))
                    vuln = finding["vulnerability"]
                    identifier = vuln.get("cve_id") or advisory
                    summary.add_priority(cve_id(identifier) or identifier,
                                         *risk(vuln, vulncheck=vulncheck, cvedb=cvedb))
            return True

        if not _read(config.database_path, read, False):
            for summary in warnings.by_asset.values():
                summary.priorities.clear()
                summary.empty = False
    return warnings.rows(), len(warnings.groups)
