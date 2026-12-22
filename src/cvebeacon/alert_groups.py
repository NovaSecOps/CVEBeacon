"""Presentation of material scan events caused by an unknown version."""

from __future__ import annotations

from dataclasses import dataclass, field
import unicodedata

from .applicability import VERSION_UNKNOWN_REASON, known_version


def version_group(finding: dict) -> tuple[str, ...] | None:
    if finding.get("applicability") != "needs_review" or finding.get("reason") != VERSION_UNKNOWN_REASON:
        return None
    return version_product(finding["asset"])


def version_product(asset: dict) -> tuple[str, ...] | None:
    """Match the same product and client in alerts, findings and coverage."""
    if any(not isinstance(asset.get(name, ""), str)
           for name in ("client", "vendor", "product", "version", "ecosystem")):
        raise ValueError("Invalid version review identity")
    if known_version(asset.get("version", "")) or asset.get("commit") or not asset.get("product"):
        return None
    product = asset["product"]
    ecosystem = asset.get("ecosystem", "")
    return (asset.get("client", "").casefold(), asset.get("vendor", "").casefold(),
            ecosystem, product if ecosystem or asset.get("purl") else product.casefold())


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
        # Leave space for the client and three examples even on short channels.
        product = display_label(asset["product"], 120)
        if qualifier:
            product = f"{display_label(qualifier, 40)} / {product}"
        return cls(product, display_label(asset.get("client", ""), 120))

    def add(self, identifier: str, vuln: dict, *, vulncheck: bool = False, cvedb: bool = False) -> None:
        cve = vuln.get("cve_id") or identifier
        if not isinstance(cve, str) or not cve:
            raise ValueError("Invalid version review identifier")
        # Prefer the stored advisory identity to an oversized alias. Only
        # shorten the displayed example, never the key used for counting.
        if len(cve) > 1024:
            cve = identifier
        kev, score = risk(vuln, vulncheck=vulncheck, cvedb=cvedb)
        previous_kev, previous_score = self.priorities.get(cve, (False, -1))
        self.priorities[cve] = (kev or previous_kev, max(score, previous_score))

    @property
    def exploited(self) -> int:
        return sum(kev for kev, _ in self.priorities.values())

    def text(self, *, at_least: bool = False, compact: bool = False) -> str:
        count = len(self.priorities)
        prefix = "at least " if at_least else ""
        top = sorted(self.priorities, key=lambda key: (
            not self.priorities[key][0], -self.priorities[key][1], key,
        ))[:3]
        kind = "CVE" if all(key.startswith("CVE-") for key in self.priorities) else "advisory"
        if count != 1:
            kind = "CVEs" if kind == "CVE" else "advisories"
        name = display_label(self.client, 36) if compact else self.client
        product = display_label(self.product, 36) if compact else self.product
        client = f"Client {name}" if name else "No client"
        return (f"{client} · {product}, no version: {prefix}{count:,} possible {kind}, "
                f"{prefix}{self.exploited:,} known exploited · " + ", ".join(display_label(key, 32) for key in top))
