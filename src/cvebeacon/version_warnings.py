"""Client reminders from saved detections and inventory scan evidence."""

from dataclasses import dataclass, field
import json

from . import web_inventory_actions as actions
from .alert_groups import VersionSummary, risk, version_group, version_product
from .applicability import VERSION_UNKNOWN_REASON
from .clients import MAX_CLIENT_FINDINGS, _read
from .sources.common import cve_id
from .web_inventory import inferred_only, matches_target, unknown_release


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
            counts = f"{total:,} possible CVE{'s' if total != 1 else ''}"
            if known:
                counts = f"{known:,} known exploited · {counts}"
            if not total:
                counts = ("0 possible CVEs returned. Coverage is uncertain." if summary.empty
                          else "Possible CVEs are not known yet.")
            names = sorted(summary.sites | summary.implied)
            sites = [name if name in summary.sites else f"{name} (Inferred)" for name in names[:3]]
            rows.append(dict(product=summary.product, sites=sites, site_count=len(names),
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
        from .tech_report import FINDINGS_CAP

        def read(db):
            records = db.execute(
                """SELECT c.asset_id,d.advisory_id,coalesce(d.payload_json,a.payload_json)
                   FROM scan_asset_clients c CROSS JOIN scan_assets a USING(run_id,asset_id)
                   LEFT JOIN scan_finding_details d USING(run_id,asset_id)
                   WHERE c.run_id=? AND c.client_key=? AND c.asset_id IN (SELECT value FROM json_each(?))
                     AND (json_extract(d.payload_json,'$.reason')=? OR
                          (d.asset_id IS NULL AND NOT EXISTS (SELECT 1 FROM scan_findings f
                           WHERE f.run_id=c.run_id AND f.asset_id=c.asset_id))) LIMIT ?""",
                (scan.run_id, client.casefold(), json.dumps(list(warnings.by_asset)),
                 VERSION_UNKNOWN_REASON, FINDINGS_CAP + 1),
            )
            vulncheck, cvedb = config.vulncheck_active(), config.cvedb_active()
            for index, (identity, advisory, payload) in enumerate(records):
                if index == FINDINGS_CAP:
                    return False
                finding = json.loads(payload)
                if not matches_target(live.get(identity) or targets.get(identity), finding["asset"]):
                    continue
                summary = warnings.by_asset[identity]
                if advisory is None:
                    summary.empty = True
                    continue
                vuln = finding["vulnerability"]
                if version_group(finding) and (identifier := cve_id(vuln.get("cve_id") or advisory)):
                    summary.add_priority(identifier, *risk(vuln, vulncheck=vulncheck, cvedb=cvedb))
            return True

        if not _read(config.database_path, read, False):
            for summary in warnings.by_asset.values():
                summary.priorities.clear()
                summary.empty = False
    return warnings.rows(), len(warnings.groups)
