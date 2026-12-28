"""Presentation of material scan events caused by an unknown version."""

from __future__ import annotations

from dataclasses import dataclass, field
import unicodedata

from .applicability import VERSION_UNKNOWN_REASON, known_version
from .identity import PURL_ECOSYSTEMS, name_key, package_name, parse_purl, purl_string
from .sources.nvd import split_cpe23
from .web_inventory import npm_purl, valid_npm_name


def version_group(finding: dict) -> tuple[str, ...] | None:
    if (finding.get("applicability") == "affected"
            or (finding.get("applicability") == "needs_review" and finding.get("reason") == VERSION_UNKNOWN_REASON)):
        return version_product(finding.get("asset") or {})
    return None


def version_product(asset: dict) -> tuple[str, ...] | None:
    """Match the same product and client in alerts, findings and coverage."""
    if any(not isinstance(asset.get(name, ""), str)
           for name in ("client", "vendor", "product", "version", "ecosystem", "purl", "cpe", "repository")):
        raise ValueError("Invalid version review identity")
    if known_version(asset.get("version", "")) or asset.get("commit"):
        return None
    client = asset.get("client", "").strip().casefold()
    repository = asset.get("repository", "")
    cpe = asset.get("cpe", "")
    if cpe:
        fields = split_cpe23(cpe, keep_escapes=True)
        if len(fields) != 11 or fields[0] not in {"a", "o", "h"} or not all(fields):
            return None
        if known_version(fields[3]):
            return None
        # Keep every component except version and update.
        cpe = ":".join(fields[:3] + fields[5:])
    if asset.get("purl"):
        try:
            package = parse_purl(asset["purl"])
            if known_version(package.version or ""):
                return None
            name = name_key(PURL_ECOSYSTEMS.get(package.type, ""), package.name)
            purl = purl_string(package._replace(name=name, version=None))
        except ValueError:
            return None
        return client, repository, cpe, "purl", purl
    product = asset.get("product")
    if not product:
        return None
    if ecosystem := asset.get("ecosystem"):
        if ecosystem == "npm" and valid_npm_name(product):
            return client, repository, cpe, "purl", npm_purl(product, "")
        return client, repository, cpe, "ecosystem", ecosystem, name_key(ecosystem, product)
    return client, repository, cpe, "product", asset.get("vendor", "").casefold(), product if cpe else product.casefold()


def risk(vuln: dict, *, vulncheck: bool, cvedb: bool) -> tuple[bool, float]:
    """Higher values take precedence. Hidden sources cannot influence the order."""
    kev = (vuln.get("cisa_kev") is True or vuln.get("eu_kev") is True
           or (vulncheck and vuln.get("vulncheck_kev") is True)
           or (cvedb and vuln.get("shodan_cvedb_kev") is True))
    score = vuln.get("cvss_score")
    if type(score) not in (int, float) or not 0 <= score <= 10:
        score = -1
    return kev, score


def display_label(value: str, limit: int) -> str:
    if len(value) > limit:
        value = value[:limit - 1] + "…"
    return "".join(" " if unicodedata.category(c).startswith("C") or c.isspace() else c for c in value)


@dataclass
class VersionSummary:
    product: str
    client: str
    priorities: dict[str, tuple[bool, float]] = field(default_factory=dict)

    @classmethod
    def from_asset(cls, asset: dict) -> VersionSummary:
        qualifier = asset.get("ecosystem") or asset.get("vendor")
        if not qualifier and asset.get("purl"):
            qualifier = asset["purl"].removeprefix("pkg:").partition("/")[0]
        # Leave space for the client and three examples even on short channels.
        product = display_label(asset.get("product") or package_name(parse_purl(asset["purl"])), 120)
        if qualifier:
            product = f"{display_label(qualifier, 40)} / {product}"
        if asset.get("cpe"):
            edition = split_cpe23(asset["cpe"])[5]
            if edition not in ("*", "-"):
                product += f" ({display_label(edition, 40)})"
        return cls(product, display_label(asset.get("client", "").strip(), 120))

    def add(self, identifier: str, vuln: dict, *, vulncheck: bool = False, cvedb: bool = False) -> str:
        cve = vuln.get("cve_id") or identifier
        # Prefer the stored advisory identity to an oversized alias. Only
        # shorten the displayed example, never the key used for counting.
        if isinstance(cve, str) and len(cve) > 1024:
            cve = identifier
        if not isinstance(cve, str) or not cve:
            raise ValueError("Invalid version review identifier")
        self.add_priority(cve, *risk(vuln, vulncheck=vulncheck, cvedb=cvedb))
        return cve

    def add_priority(self, cve: str, kev: bool, score: float) -> None:
        previous_kev, previous_score = self.priorities.get(cve, (False, -1))
        self.priorities[cve] = (kev or previous_kev, max(score, previous_score))

    @property
    def exploited(self) -> int:
        return sum(kev for kev, _ in self.priorities.values())

    @property
    def kind(self) -> str:
        cves = all(key.startswith("CVE-") for key in self.priorities)
        if len(self.priorities) == 1:
            return "CVE" if cves else "advisory"
        return "CVEs" if cves else "advisories"

    @property
    def top(self) -> list[str]:
        return sorted(self.priorities, key=lambda key: (
            not self.priorities[key][0], -self.priorities[key][1], key,
        ))[:3]

    def text(self, *, at_least: bool = False, label_limit: int | None = None, kev_label: str = "known exploited") -> str:
        count = len(self.priorities)
        prefix = "at least " if at_least else ""
        name = display_label(self.client, label_limit) if label_limit else self.client
        product = display_label(self.product, label_limit) if label_limit else self.product
        client = f"Client {name}" if name else "No client"
        return (f"{client} · {product}, no version: {prefix}{count:,} possible {self.kind}, "
                f"{prefix}{self.exploited:,} {kev_label} · "
                + ", ".join(display_label(key, min(32, label_limit or 32)) for key in self.top))
