"""Canonical models shared by the CLI and optional interfaces."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import date, datetime, timezone
from enum import StrEnum
from typing import Any


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


class Applicability(StrEnum):
    AFFECTED = "affected"
    NOT_AFFECTED = "not_affected"
    NEEDS_REVIEW = "needs_review"
    COVERAGE_UNKNOWN = "coverage_unknown"


class HealthStatus(StrEnum):
    OK = "ok"
    DEGRADED = "degraded"
    FAILED = "failed"
    DISABLED = "disabled"


@dataclass(frozen=True, slots=True)
class Asset:
    asset_id: str
    vendor: str = ""
    product: str = ""
    version: str = ""
    category: str = ""
    system_id: str = ""
    ecosystem: str = ""
    purl: str = ""
    cpe: str = ""
    repository: str = ""
    commit: str = ""
    client: str = ""

    @property
    def identity_path(self) -> str:
        return "purl" if self.purl else "cpe" if self.cpe else "ecosystem" if self.ecosystem else "commit" if self.commit else "product"

    @property
    def target_key(self) -> tuple[str, ...]:
        if self.identity_path != "product":
            # Labels/grouping never change applicability. Preserve package case
            # and every explicit qualifier; do not deduplicate unlike identities.
            return (self.identity_path, self.purl, self.cpe, self.ecosystem,
                    self.product, self.version, self.repository, self.commit)
        return (
            self.vendor.casefold().strip(),
            self.product.casefold().strip(),
            self.version.strip(),
        )


@dataclass(frozen=True, slots=True)
class Evidence:
    source: str
    role: str
    statement: str
    source_url: str | None = None
    source_timestamp: str | None = None
    retrieved_at: datetime = field(default_factory=utc_now)
    details: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class Vulnerability:
    cve_id: str | None = None
    summary: str | None = None
    published: str | None = None
    modified: str | None = None
    rejected: bool = False
    cvss_score: float | None = None
    cvss_vector: str | None = None
    cvss_version: str | None = None
    epss_score: float | None = None
    epss_percentile: float | None = None
    epss_date: date | None = None
    cisa_kev: bool | None = None
    eu_kev: bool | None = None
    vulncheck_kev: bool | None = None
    vulncheck_date_added: str | None = None
    vulncheck_ransomware: bool | None = None
    vulncheck_reported_exploits: int | None = None
    vulncheck_exploit_references: int | None = None
    shodan_cvedb_kev: bool | None = None
    shodan_cvedb_ransomware: bool | None = None
    references: tuple[str, ...] = ()
    advisory_id: str = ""
    aliases: tuple[str, ...] = ()
    source_ids: tuple[str, ...] = ()
    fixed_versions: tuple[str, ...] = ()

    @property
    def primary_id(self) -> str:
        return self.advisory_id or self.cve_id or ""

    @property
    def identifiers(self) -> tuple[str, ...]:
        return tuple(sorted({value for value in (self.primary_id, self.cve_id, *self.aliases, *self.source_ids) if value}))


@dataclass(frozen=True, slots=True)
class Finding:
    asset: Asset
    vulnerability: Vulnerability
    applicability: Applicability
    confidence: str
    reason: str
    evidence: tuple[Evidence, ...] = ()
    conflicts: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        value = asdict(self)
        # Optional source fields are omitted when the source produced no value,
        # so an off or absent source leaves the same keys as before it existed.
        for key in (
            "vulncheck_kev", "vulncheck_date_added", "vulncheck_ransomware",
            "vulncheck_reported_exploits", "vulncheck_exploit_references",
            "shodan_cvedb_kev", "shodan_cvedb_ransomware",
        ):
            if value["vulnerability"].get(key) is None:
                value["vulnerability"].pop(key, None)
        value["vulnerability"]["advisory_id"] = self.vulnerability.primary_id
        value["applicability"] = self.applicability.value
        if self.vulnerability.epss_date:
            value["vulnerability"]["epss_date"] = self.vulnerability.epss_date.isoformat()
        for item in value["evidence"]:
            item["retrieved_at"] = item["retrieved_at"].isoformat()
        return value


@dataclass(frozen=True, slots=True)
class SourceHealth:
    source: str
    status: HealthStatus
    checked_at: datetime
    message: str
    freshness_at: datetime | None = None


@dataclass(slots=True)
class QueryCVE:
    """Individual evidence for the dashboard, before alias scores and flags merge."""
    best: Vulnerability | None = None
    catalogs: dict[str, bool] = field(default_factory=dict)
    states: set[Applicability] = field(default_factory=set)

    def consider(self, claim: Vulnerability) -> None:
        score = claim.cvss_score
        if score is not None and 0 <= score <= 10 and (self.best is None or score > self.best.cvss_score):
            self.best = claim

    @property
    def status(self) -> Applicability:
        return next(iter(self.states)) if len(self.states) == 1 else Applicability.NEEDS_REVIEW


@dataclass(frozen=True, slots=True)
class QueryResult:
    asset: Asset
    findings: tuple[Finding, ...]
    source_health: tuple[SourceHealth, ...]
    coverage: Applicability | None = None
    coverage_reason: str | None = None
    cves: dict[str, QueryCVE] = field(default_factory=dict, repr=False, compare=False)

    def to_dict(self) -> dict[str, Any]:
        return {
            "asset": asdict(self.asset),
            "findings": [finding.to_dict() for finding in self.findings],
            "source_health": [
                {
                    **asdict(health),
                    "status": health.status.value,
                    "checked_at": health.checked_at.isoformat(),
                    "freshness_at": (
                        health.freshness_at.isoformat() if health.freshness_at else None
                    ),
                }
                for health in self.source_health
            ],
            "coverage": self.coverage.value if self.coverage else None,
            "coverage_reason": self.coverage_reason,
        }
