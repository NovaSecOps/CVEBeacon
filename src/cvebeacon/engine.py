"""Reusable scan engine with per-run target deduplication and degraded-source handling."""

from __future__ import annotations

from collections import defaultdict
from dataclasses import replace
from typing import Iterable

from . import optional_sources
from .applicability import (Decision, UNIDENTIFIED_REASON, VERSION_UNKNOWN_REASON, evaluate_cve_evidence, evaluate_nvd_evidence,
                            exact_cpe_version, identity_text, known_version, wildcard_cpe_version)
from .config import AppConfig
from .errors import SourceError
from .http import HttpClient
from .identity import identity_conflict, normalize_asset
from .models import Applicability, Asset, Evidence, HealthStatus, QueryResult, SourceHealth, Vulnerability, score_or_none
from .reconcile import CVSS_CONFLICT, merge_vulnerabilities, reconcile
from .sources import CVEListSource, EPSSSource, EUVDSource, KEVSource, NVDSource
from .sources.common import cvss_metrics, now_health
from .sources.epss import EPSS_URL
from .sources.nvd import MAX_WILDCARD_RESULTS
from .sources.osv import ADVISORY_GONE_ERROR, OSVSource, OSVResult, UNSUPPORTED_IDENTITY, query_identity

NO_CPE_MATCH = "no unambiguous exact CPE identity"
AMBIGUOUS_CPE = "multiple exact CPE identities require an explicit product mapping"
QUALIFIED_CPE = "CPE edition or platform requires an explicit product mapping"


class QueryEngine:
    def __init__(self, config: AppConfig, http: HttpClient | None = None) -> None:
        self.config = config
        self.http = http or HttpClient(config.http)
        self._owned = http is None
        api_key = config.nvd_api_key()
        self.nvd = NVDSource(self.http, api_key=api_key, interval=config.sources.minimum_request_interval)
        self.cve = CVEListSource(self.http)
        self.euvd = EUVDSource(self.http)
        self.kev = KEVSource(self.http)
        self.epss = EPSSSource(self.http)
        self.osv = OSVSource(self.http)
        self._catalogs: dict[str, dict[str, Evidence] | SourceError] = {}
        self._cve_records: dict[str, tuple[Evidence, ...] | SourceError] = {}

    def close(self) -> None:
        if self._owned:
            self.http.close()

    def __enter__(self) -> "QueryEngine":
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def _configured_cpe(self, asset: Asset) -> str | None:
        if asset.cpe:
            return asset.cpe
        for mapping in self.config.product_mappings:
            if identity_text(mapping.vendor) == identity_text(asset.vendor) and identity_text(mapping.product) == identity_text(asset.product):
                return mapping.cpe
        return None

    def _resolve_cpe(self, asset: Asset) -> tuple[str | None, str]:
        configured = self._configured_cpe(asset)
        if configured:
            try:
                if known_version(asset.version):
                    return exact_cpe_version(configured, asset.version), "configured product mapping"
                return wildcard_cpe_version(configured), "configured product mapping; version unknown"
            except ValueError as exc:
                return None, str(exc)
        candidates = self.nvd.resolve_cpes(asset)
        exact = [
            item for item in candidates
            if identity_text(item.vendor.replace("_", " ")) == identity_text(asset.vendor)
            and identity_text(item.product.replace("_", " ")) == identity_text(asset.product)
        ]
        identities = {(item.part, item.vendor.casefold(), item.product.casefold()) for item in exact}
        if len(identities) != 1:
            return None, NO_CPE_MATCH if not identities else AMBIGUOUS_CPE
        try:
            # Automatic resolution establishes product identity only. Qualifiers
            # remain unknown and must be checked against each configuration.
            from .sources.nvd import split_cpe23
            fields = split_cpe23(exact[0].name)
            if any(field != "*" for field in fields[4:]):
                return None, QUALIFIED_CPE
            if known_version(asset.version):
                return exact_cpe_version(exact[0].name, asset.version), "unique exact NVD CPE identity"
            return wildcard_cpe_version(exact[0].name), "unique NVD product identity; version unknown"
        except ValueError as exc:
            return None, str(exc)

    def _catalog(self, name: str) -> dict[str, Evidence]:
        cached = self._catalogs.get(name)
        if cached is None:
            try:
                cached = self.kev.cisa() if name == "cisa_kev" else self.kev.eu()
            except SourceError as exc:
                cached = exc
            self._catalogs[name] = cached
        if isinstance(cached, SourceError):
            raise cached
        return cached

    def _official_evidence(self, identifier: str) -> tuple[Evidence, ...]:
        cached = self._cve_records.get(identifier)
        if cached is None:
            try:
                cached = self.cve.evidence(self.cve.record(identifier))
            except SourceError as exc:
                cached = exc
            self._cve_records[identifier] = cached
        if isinstance(cached, SourceError):
            raise cached
        return cached

    def _absent_from_nvd(self, identifier: str) -> bool:
        # A product search alone cannot establish that NVD lacks a CVE.
        if not self.config.sources.nvd_enabled:
            return False
        try:
            return not self.nvd.by_id(identifier)
        except SourceError:
            return False

    def query_asset(self, asset: Asset) -> QueryResult:
        asset = normalize_asset(asset)
        if identity_conflict(asset):
            return QueryResult(asset, (), (), Applicability.NEEDS_REVIEW, "explicit identity systems require authoritative equivalence evidence")
        if asset.identity_path in {"purl", "ecosystem", "commit"}:
            if not self.config.sources.osv_enabled:
                return QueryResult(asset, (), (now_health("osv", HealthStatus.DISABLED, "disabled by configuration"),),
                                   Applicability.COVERAGE_UNKNOWN, "required package source OSV is disabled")
            if query_identity(asset) is None:
                # Nothing is sent, so this is a limit of this asset and no source failure.
                return QueryResult(asset, (), (now_health("osv", HealthStatus.OK, f"not requested; {UNSUPPORTED_IDENTITY}"),),
                                   Applicability.COVERAGE_UNKNOWN, UNSUPPORTED_IDENTITY)
            from .package_query import query_package
            data = getattr(self, "_osv_results", {}).get(asset.target_key)
            if data is None:
                data = self.osv.query_many([asset])[asset.target_key]
            records = {record["id"]: record for record in data.records}
            error = data.error
            history = getattr(self, "_package_history", {}).get(asset, ())
            for identifier in {name for prior in history for name in prior.source_ids}:
                if identifier not in records:
                    try:
                        records[identifier] = self.osv.record(identifier)
                    except SourceError as exc:
                        # OSV answered the query. A deleted advisory leaves a lasting gap here,
                        # but any other error still counts as a failed lookup.
                        if exc.status_code != 404:
                            error = str(exc)
                        elif error is None:
                            error = ADVISORY_GONE_ERROR
            return query_package(self, asset, OSVResult(tuple(records.values()), error, data.matched_ids), history)
        health: list[SourceHealth] = []
        claims: dict[str, list[Vulnerability]] = defaultdict(list)
        evidence: dict[str, list[Evidence]] = defaultdict(list)
        decisions: dict[str, list[Decision]] = defaultdict(list)
        nvd_ids: set[str] = set()
        cpe: str | None = None
        # A completed lookup can still leave product coverage uncertain.
        inconclusive = capped = False
        version_known = known_version(asset.version)
        for identifier in getattr(self, "_known_targets", {}).get(asset.target_key, ()):
            claims[identifier].append(Vulnerability(identifier))
        if self.config.sources.nvd_enabled:
            try:
                cpe, resolution = self._resolve_cpe(asset)
                if cpe:
                    data = (self.nvd.vulnerabilities(cpe_name=cpe) if version_known
                            else self.nvd.vulnerabilities(virtual_match=cpe, limit=MAX_WILDCARD_RESULTS))
                    for vuln, item in data.records:
                        claims[vuln.cve_id].append(vuln)
                        evidence[vuln.cve_id].append(item)
                        decisions[vuln.cve_id].append(
                            evaluate_nvd_evidence(cpe, item) if version_known
                            else Decision(Applicability.NEEDS_REVIEW, VERSION_UNKNOWN_REASON))
                        nvd_ids.add(vuln.cve_id)
                    if data.truncated:
                        capped = True
                        health.append(now_health(
                            "nvd", HealthStatus.DEGRADED,
                            f"{resolution}; result limit reached after {len(nvd_ids)} CVEs"))
                    else:
                        matches = f"{len(nvd_ids)} exact-version matches" if version_known else f"{len(nvd_ids)} CVEs for all versions"
                        health.append(now_health("nvd", HealthStatus.OK, f"{resolution}; {matches}"))
                else:
                    inconclusive = True
                    health.append(now_health("nvd", HealthStatus.OK, resolution))
            except SourceError as exc:
                health.append(now_health("nvd", HealthStatus.FAILED, str(exc)))
        else:
            health.append(now_health("nvd", HealthStatus.DISABLED, "disabled by configuration"))

        if self.config.sources.euvd_enabled:
            try:
                values = self.euvd.search(asset.vendor, asset.product)
                for vuln, item in values:
                    claims[vuln.cve_id].append(vuln)
                    evidence[vuln.cve_id].append(item)
                message = f"{len(values)} product search results"
                if not values:
                    inconclusive = True
                    message += "; independent discovery coverage is unconfirmed"
                health.append(now_health("euvd", HealthStatus.OK, message))
            except SourceError as exc:
                health.append(now_health("euvd", HealthStatus.FAILED, str(exc)))
        else:
            health.append(now_health("euvd", HealthStatus.DISABLED, "disabled by configuration"))

        identifiers = sorted(claims)
        missing_records = set()
        if self.config.sources.cve_enabled:
            failures = 0
            for identifier in identifiers:
                try:
                    for item in self._official_evidence(identifier):
                        evidence[identifier].append(item)
                        for (score, vector, version), _ in cvss_metrics("cve_list", item.details):
                            claims[identifier].append(Vulnerability(
                                identifier, cvss_score=score, cvss_vector=vector, cvss_version=version))
                        references = item.details.get("references", [])
                        claims[identifier].append(Vulnerability(identifier, references=tuple(ref["url"] for ref in references if isinstance(ref, dict) and isinstance(ref.get("url"), str))))
                        decisions[identifier].append(evaluate_cve_evidence(asset, item))
                        if item.details.get("state") == "REJECTED":
                            claims[identifier] = [replace(vuln, rejected=True) for vuln in claims[identifier]]
                except (SourceError, ValueError) as exc:
                    # Findings from earlier scans count too. EUVD may no longer list them.
                    if (getattr(exc, "status_code", None) == 404
                            and identifier not in nvd_ids and self._absent_from_nvd(identifier)):
                        missing_records.add(identifier)
                    else:
                        failures += 1
                    decisions[identifier].append(Decision(Applicability.NEEDS_REVIEW, "official CVE applicability record could not be retrieved or parsed"))
            status = HealthStatus.OK if failures == 0 else HealthStatus.DEGRADED
            message = f"{len(identifiers) - failures - len(missing_records)}/{len(identifiers)} records retrieved"
            if missing_records:
                message += f"; {len(missing_records)} possibly unpublished CVEs"
            health.append(now_health("cve_list", status, message))
        else:
            health.append(now_health("cve_list", HealthStatus.DISABLED, "disabled by configuration"))

        cisa: dict[str, Evidence] = {}
        eu: dict[str, Evidence] = {}
        for enabled, source, name in [
            (self.config.sources.cisa_kev_enabled, lambda: self._catalog("cisa_kev"), "cisa_kev"),
            (self.config.sources.eu_kev_enabled, lambda: self._catalog("eu_kev"), "eu_kev"),
        ]:
            if not enabled:
                health.append(now_health(name, HealthStatus.DISABLED, "disabled by configuration"))
                continue
            if not identifiers:
                health.append(now_health(name, HealthStatus.OK, "not requested; no discovered CVEs"))
                continue
            try:
                loaded = source()
                if name == "cisa_kev": cisa = loaded
                else: eu = loaded
                health.append(now_health(name, HealthStatus.OK, f"catalog loaded; {len(loaded)} CVEs"))
            except SourceError as exc:
                health.append(now_health(name, HealthStatus.FAILED, str(exc)))

        scores = {}
        if self.config.sources.epss_enabled and identifiers:
            try:
                scores = self.epss.scores(identifiers)
                health.append(now_health("epss", HealthStatus.OK, f"{len(scores)}/{len(identifiers)} scores returned"))
            except SourceError as exc:
                health.append(now_health("epss", HealthStatus.FAILED, str(exc)))
        elif not self.config.sources.epss_enabled:
            health.append(now_health("epss", HealthStatus.DISABLED, "disabled by configuration"))
        else:
            health.append(now_health("epss", HealthStatus.OK, "not requested; no discovered CVEs"))

        findings = []
        for identifier in identifiers:
            vuln = merge_vulnerabilities(claims[identifier])
            vuln = replace(vuln,
                cisa_kev=(identifier in cisa) if any(h.source == "cisa_kev" and h.status == HealthStatus.OK for h in health) else None,
                eu_kev=(identifier in eu) if any(h.source == "eu_kev" and h.status == HealthStatus.OK for h in health) else None)
            if identifier in cisa:
                vuln = replace(vuln, cisa_kev=True)
                evidence[identifier].append(cisa[identifier])
            if identifier in eu:
                vuln = replace(vuln, eu_kev=True)
                evidence[identifier].append(eu[identifier])
            if identifier in scores:
                score, percentile, score_date = scores[identifier]
                vuln = replace(vuln, epss_score=score, epss_percentile=percentile, epss_date=score_date)
                evidence[identifier].append(Evidence(
                    "epss", "predictive_enrichment", "FIRST EPSS probability and percentile",
                    EPSS_URL, score_date.isoformat(),
                    details={"score": score, "percentile": percentile, "score_date": score_date.isoformat()},
                ))
            if inconclusive or any(item.source in {"nvd", "cve_list", "euvd"} and item.status in {HealthStatus.FAILED, HealthStatus.DEGRADED} for item in health):
                decisions[identifier].append(Decision(Applicability.NEEDS_REVIEW, "core applicability sources are incomplete"))
            finding = reconcile(asset, vuln, evidence[identifier], decisions[identifier])
            if not version_known:
                finding = replace(finding, applicability=Applicability.NEEDS_REVIEW,
                                  confidence="limited", reason=VERSION_UNKNOWN_REASON)
            severities = ((value.cvss_score, value.cvss_vector, value.cvss_version)
                          for value in claims[identifier] if value.cvss_score is not None)
            first = next(severities, None)
            if any(claim != first for claim in severities):
                finding = replace(finding, conflicts=finding.conflicts + (CVSS_CONFLICT,))
            findings.append(finding)

        def priority(item):
            vuln = item.vulnerability
            score = score_or_none(vuln.cvss_score)
            return (vuln.cisa_kev is not True, vuln.eu_kev is not True, 1 if score is None else -score, vuln.cve_id)

        findings.sort(key=priority)
        any_failed = any(item.status in {HealthStatus.FAILED, HealthStatus.DEGRADED} or (item.source in {"nvd", "cve_list", "euvd"} and item.status == HealthStatus.DISABLED) for item in health)
        if not cpe:
            coverage, reason = Applicability.COVERAGE_UNKNOWN, UNIDENTIFIED_REASON
        elif any_failed:
            coverage, reason = Applicability.COVERAGE_UNKNOWN, "one or more authoritative sources were unavailable or incomplete"
        elif missing_records:
            coverage, reason = Applicability.COVERAGE_UNKNOWN, "official metadata unavailable for a possibly unpublished CVE"
        elif not findings:
            coverage, reason = Applicability.COVERAGE_UNKNOWN, "no results is not proof of complete vulnerability coverage"
        elif inconclusive:
            coverage, reason = Applicability.COVERAGE_UNKNOWN, "EUVD returned no matching products"
        elif not version_known:
            coverage, reason = Applicability.NEEDS_REVIEW, VERSION_UNKNOWN_REASON
        else:
            coverage, reason = None, None
        return QueryResult(asset, tuple(findings), tuple(health), coverage, reason,
                           discovery_inconclusive=inconclusive, capped_source="nvd" if capped else None,
                           missing_official=frozenset(missing_records))

    def scan(self, assets: Iterable[Asset], *, known_findings: Iterable[dict] = ()) -> list[QueryResult]:
        assets = [normalize_asset(asset) for asset in assets]
        self._known_targets: dict[tuple[str, str, str], set[str]] = defaultdict(set)
        self._package_history = defaultdict(list)
        packages = {asset.asset_id: asset for asset in assets
                    if asset.identity_path in {"purl", "ecosystem", "commit"} and not identity_conflict(asset)}
        if packages:
            from .package_query import PackageHistory
        for item in known_findings:
            if optional_sources.is_cvedb_only(item):
                continue
            previous_asset = Asset(**item["asset"])
            target = packages.get(previous_asset.asset_id)
            if target:
                same_target = previous_asset.target_key == target.target_key
                if same_target or item.get("stored_aliases"):
                    self._package_history[target].append(PackageHistory.from_finding(item, same_target))
            if (previous_asset.identity_path not in {"purl", "ecosystem", "commit"}
                    and item["vulnerability"].get("cve_id")):
                self._known_targets[previous_asset.target_key].add(item["vulnerability"]["cve_id"])
        package_assets = {asset.target_key: asset for asset in packages.values()}
        self._osv_results = self.osv.query_many(list(package_assets.values())) if package_assets and self.config.sources.osv_enabled else {}
        config = getattr(self, "config", None)
        optional_context = None
        if config is not None and (
            optional_sources.vulncheck_active(config)
            or optional_sources.cvedb_active(config)
        ):
            optional_context = optional_sources.new_context(self)
        cached: dict[tuple, QueryResult] = {}
        output: list[QueryResult] = []
        for asset in assets:
            # Share discovery by target, but only share assessments with the same history.
            key = asset.target_key, tuple(self._package_history.get(asset, ()))
            if key not in cached:
                cached[key] = optional_sources.apply(
                    self, asset, self.query_asset(asset), optional_context
                )
                output.append(cached[key])
                continue
            shared = cached[key]
            output.append(replace(shared, asset=asset, findings=tuple(
                replace(finding, asset=asset) for finding in shared.findings)))
        return output
