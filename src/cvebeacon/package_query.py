"""Package-native applicability with CVE metadata enrichment where available."""

from dataclasses import dataclass, replace
from typing import NamedTuple

from .applicability import Decision, VERSION_UNKNOWN_REASON, known_version
from .errors import SourceError
from .models import Applicability as A, Evidence, Finding, HealthStatus as H, QueryCVE, QueryResult, Vulnerability
from .osv_applicability import evaluate_osv
from .reconcile import merge_vulnerabilities, reconcile
from .sources.common import best_cvss, cve_id, cve_ids, now_health
from .sources.osv import ADVISORY_GONE_ERROR, ADVISORY_LIMIT_ERROR, BASE_URL
from .identity import name_key


@dataclass(frozen=True, slots=True, kw_only=True)
class _JoinedFinding(Finding):
    """Preserve each group's same-target aliases for the next refresh."""

    package_groups: tuple[tuple[str, ...], ...]


class PackageHistory(NamedTuple):
    source_ids: tuple[str, ...]
    target_groups: tuple[tuple[str, ...], ...]
    stored_aliases: tuple[str, ...]
    actionable: bool

    @classmethod
    def from_finding(cls, item, same_target):
        stored = tuple(item.get("stored_aliases", ()))
        if not same_target:
            return cls((), (), stored, False)
        vuln = item["vulnerability"]
        sources = tuple(vuln.get("source_ids", ()))
        groups = tuple(tuple(names) for names in item.get("package_groups", ()))
        if not groups:
            # The stored advisory_id can be an old representative absent from
            # the last answer. Actual primary names are already in these fields.
            groups = (tuple(name for name in (vuln.get("cve_id"), *vuln.get("aliases", ()), *sources) if name),)
        return cls(sources, groups, stored, item.get("applicability") != A.NOT_AFFECTED)


def fixed_versions(asset, record):
    values = set()
    for item in record.get("affected", []):
        package = item.get("package", {})
        if not isinstance(package, dict) or package.get("ecosystem") != asset.ecosystem or not isinstance(package.get("name"), str) or name_key(asset.ecosystem, package["name"]) != name_key(asset.ecosystem, asset.product):
            continue
        ranges = item.get("ranges", [])
        for value in ranges if isinstance(ranges, list) else []:
            if not isinstance(value, dict) or not isinstance(value.get("events", []), list):
                continue
            values.update(event["fixed"] for event in value.get("events", []) if isinstance(event, dict) and isinstance(event.get("fixed"), str))
    return tuple(sorted(values))


def _known_groups(known_aliases):
    groups = []
    for identifiers in known_aliases:
        identifiers = set(identifiers)
        selected = [group for group in groups if identifiers & group]
        for group in selected:
            identifiers.update(group)
            groups.remove(group)
        groups.append(identifiers)
    return groups


def retained_groups(previous, current):
    """Keep distinct same-target links when an incomplete refresh adds names."""
    groups = (group for item in (previous, current)
              for group in PackageHistory.from_finding(item, True).target_groups)
    return sorted(sorted(names) for names in _known_groups(groups))


def alias_groups(records, known_aliases=(), *, incomplete=False):
    """Union only explicit authoritative aliases; never related IDs or prose."""
    groups = [(names, []) for names in _known_groups(known_aliases)]
    known = {name for names, _ in groups for name in names} if incomplete else set()
    for record in records:
        identifiers = {record["id"], *record.get("aliases", [])}
        selected = [group for group in groups if identifiers & group[0]]
        if incomplete and len(selected) > 1:
            # Defer links between stored advisories. Enrich each with its own
            # CVEs before selecting scores or looking up list membership.
            prior = [group for group in selected if known & group[0]]
            if len(prior) > 1:
                owner = next((group for group in prior if record["id"] in group[0]), prior[0])
                for group in prior:
                    if group is not owner:
                        identifiers.difference_update(group[0])
                        selected.remove(group)
        members = [record]
        for group in selected:
            identifiers.update(group[0]); members.extend(group[1]); groups.remove(group)
        groups.append((identifiers, members))
    return [group for group in groups if group[1] or (incomplete and group[0])]


def _package_groups(records, history, *, incomplete):
    known = (names for prior in history for names in prior.target_groups)
    groups = [(names, members, ()) for names, members in alias_groups(records, known, incomplete=incomplete)
              if members or any(prior.actionable and not names.isdisjoint(group)
                                for prior in history for group in prior.target_groups)]
    # Index links join existing groups without supplying records or CVEs of their own.
    for prior in history:
        if len(groups) < 2:
            break
        if not prior.stored_aliases:
            continue
        matches = [group for group in groups if not group[0].isdisjoint(prior.stored_aliases)]
        if len(matches) > 1:
            parts = []
            for group in matches:
                parts.extend(group[2] or (tuple(sorted(group[0])),))
                groups.remove(group)
            groups.append((set().union(*(group[0] for group in matches)),
                           [row for group in matches for row in group[1]], tuple(sorted(parts))))
    return groups


def query_package(engine, asset, data, history=()):
    lasting_gap = data.error in (ADVISORY_LIMIT_ERROR, ADVISORY_GONE_ERROR)
    health = [now_health("osv", H.OK if not data.error else H.DEGRADED if data.records or lasting_gap else H.FAILED,
                         data.error or f"{len(data.records)} package advisory records retrieved")]
    findings = []
    for identifiers, records, parts in _package_groups(data.records, history, incomplete=bool(data.error)):
        cves = sorted(identifier for identifier in identifiers if cve_id(identifier))
        primary = cves[0] if cves else min([record["id"] for record in records] or identifiers)
        claims, evidence, decisions = [], [], []
        if not records:
            # An earlier alias can still supply risk, never package applicability.
            claims.append(Vulnerability(primary if cves else None, advisory_id=primary,
                                        aliases=tuple(sorted(identifiers - {primary}))))
        for record in records:
            try:
                decision = evaluate_osv(asset, record, commit_match=record["id"] in data.matched_ids)
            except (ValueError, TypeError, AttributeError, KeyError):
                decision = Decision(A.NEEDS_REVIEW, "OSV applicability data is malformed or unsupported")
            decisions.append(decision)
            fixed = fixed_versions(asset, record) if decision.state != A.COVERAGE_UNKNOWN else ()
            refs = record.get("references", [])
            if not isinstance(refs, list):
                refs = []
            claims.append(Vulnerability(cves[0] if cves else None, record.get("summary") or record.get("details"),
                record.get("published"), record.get("modified"), bool(record.get("withdrawn")),
                references=tuple(ref["url"] for ref in refs if isinstance(ref, dict) and isinstance(ref.get("url"), str)),
                advisory_id=primary, aliases=tuple(sorted(identifiers - {primary})),
                source_ids=tuple(sorted(item["id"] for item in records)), fixed_versions=tuple(sorted(fixed))))
            evidence.append(Evidence("osv", "package_applicability", decision.reason,
                f"{BASE_URL}/vulns/{record['id']}", record.get("modified"),
                details={"id": record["id"], "aliases": record.get("aliases", []), "state": "withdrawn" if record.get("withdrawn") else "published",
                         "affected": record.get("affected", []), "severity": record.get("severity", []),
                         "database_specific": record.get("database_specific", {})}))
        assessment = decisions
        if data.error:
            assessment = [*decisions, Decision(A.NEEDS_REVIEW, "required OSV discovery or record retrieval is incomplete")]
        finding = reconcile(asset, merge_vulnerabilities(claims), evidence, assessment)
        if (finding.applicability == A.NOT_AFFECTED and any(d.state == A.COVERAGE_UNKNOWN for d in decisions)
                and (parts or len(alias_groups(records)) > 1)):
            finding = replace(finding, applicability=A.NEEDS_REVIEW, confidence="limited",
                              reason="One advisory does not establish package identity")
        if parts:
            # A separate exclusion or withdrawal cannot clear a positive match.
            # Keep the disagreement visible and require review as well.
            states = {d.state for d in decisions}
            if A.AFFECTED in states and len(states) > 1:
                finding = replace(finding, applicability=A.AFFECTED, confidence="limited",
                                  reason="One advisory confirms a match and another requires review",
                                  conflicts=tuple(d.reason for d in decisions))
            finding = _JoinedFinding(asset, finding.vulnerability, finding.applicability, finding.confidence,
                                     finding.reason, finding.evidence, finding.conflicts, package_groups=parts)
        findings.append(finding)

    # Refresh only actionable aliases; excluded package advisories already have
    # their affirmative package evidence and need no broad CPE discovery.
    active_ids = sorted({identifier for finding in findings if finding.applicability != A.NOT_AFFECTED
                         for identifier in cve_ids(finding.vulnerability)})
    metadata, extra = {}, {}
    by_cve = {key: QueryCVE() for key in active_ids}
    unpublished = set()
    missing_records = set()
    for source, enabled in (("nvd", engine.config.sources.nvd_enabled), ("euvd", engine.config.sources.euvd_enabled), ("cve_list", engine.config.sources.cve_enabled)):
        if not enabled:
            health.append(now_health(source, H.DISABLED, "disabled by configuration")); continue
        failures = 0
        for identifier in active_ids:
            try:
                if source == "nvd":
                    values = engine.nvd.by_id(identifier)
                    if not values:
                        unpublished.add(identifier)
                elif source == "euvd":
                    values = engine.euvd.search("", "", identifier=identifier)
                else:
                    values = []
                    for item in engine._official_evidence(identifier):
                        score, vector, version = best_cvss("cve_list", item.details)
                        values.append((Vulnerability(identifier, rejected=item.details.get("state") == "REJECTED",
                            cvss_score=score, cvss_vector=vector, cvss_version=version),
                            replace(item, role="cve_enrichment", statement="Official CVE alias metadata; package applicability is assessed separately")))
                for vuln, item in values:
                    by_cve[identifier].consider(vuln)
                    metadata.setdefault(identifier, []).append(vuln)
                    extra.setdefault(identifier, []).append(replace(item, role="cve_enrichment"))
            except (SourceError, ValueError, TypeError) as exc:
                # A reserved CVE has no official record yet. NVD must confirm that,
                # so moved or missing files still count as a failure.
                if source == "cve_list" and getattr(exc, "status_code", None) == 404 and identifier in unpublished:
                    missing_records.add(identifier)
                else:
                    failures += 1
        message = f"{len(active_ids) - failures - len(missing_records)}/{len(active_ids)} CVE metadata lookups completed"
        if missing_records:
            message += f"; {len(missing_records)} possibly unpublished CVEs without official records"
        health.append(now_health(source, H.DEGRADED if failures else H.OK,
                                 message + "; package applicability uses OSV"))
    catalogs = {}
    for source, enabled in (("cisa_kev", engine.config.sources.cisa_kev_enabled), ("eu_kev", engine.config.sources.eu_kev_enabled)):
        try:
            if enabled and active_ids:
                catalogs[source] = engine._catalog(source)
                for key, entry in by_cve.items():
                    entry.catalogs[source] = key in catalogs[source]
            health.append(now_health(source, H.OK if enabled else H.DISABLED, "catalog loaded" if source in catalogs else "not requested; no actionable CVE aliases" if enabled else "disabled by configuration"))
        except SourceError as exc:
            health.append(now_health(source, H.FAILED, str(exc)))
    scores = {}
    try:
        if engine.config.sources.epss_enabled and active_ids:
            scores = engine.epss.scores(active_ids)
        health.append(now_health("epss", H.OK if engine.config.sources.epss_enabled else H.DISABLED, f"{len(scores)} alias scores retrieved" if engine.config.sources.epss_enabled else "disabled by configuration"))
    except SourceError as exc:
        health.append(now_health("epss", H.FAILED, str(exc)))
    enriched = []
    # A commit identity establishes applicability without a release version.
    version_unknown = asset.identity_path in {"purl", "ecosystem"} and not known_version(asset.version)
    for finding in findings:
        original = finding.vulnerability
        cves = cve_ids(original)
        claims = [original] + [value for identifier in cves for value in metadata.get(identifier, [])]
        vuln = replace(merge_vulnerabilities(claims), cve_id=original.cve_id, advisory_id=original.primary_id)
        evidence = list(finding.evidence) + [item for identifier in cves for item in extra.get(identifier, [])]
        for source, catalog in catalogs.items():
            if cves and finding.applicability != A.NOT_AFFECTED:
                vuln = replace(vuln, **{source: any(identifier in catalog for identifier in cves)})
                evidence.extend(catalog[identifier] for identifier in cves if identifier in catalog)
        matching_scores = [(identifier, scores[identifier]) for identifier in cves if identifier in scores]
        if matching_scores:
            identifier, (score, percentile, date) = max(matching_scores, key=lambda item: item[1][0])
            vuln = replace(vuln, epss_score=score, epss_percentile=percentile, epss_date=date)
            evidence.append(Evidence("epss", "predictive_enrichment", "Highest FIRST EPSS among authoritative CVE aliases",
                details={"cve_id": identifier, "score": score, "percentile": percentile, "score_date": date.isoformat()}))
        updated = replace(finding, vulnerability=vuln, evidence=tuple(evidence))
        if vuln.rejected:
            keep_match = isinstance(finding, _JoinedFinding) and finding.applicability == A.AFFECTED
            updated = replace(updated, applicability=A.AFFECTED if keep_match else A.NEEDS_REVIEW,
                              reason="An advisory confirms a match but a linked record was withdrawn or rejected"
                              if keep_match else "An authoritative advisory or CVE alias was withdrawn/rejected")
        if version_unknown:
            updated = replace(updated, applicability=A.NEEDS_REVIEW, confidence="limited",
                              reason=VERSION_UNKNOWN_REASON)
        for key in cves:
            by_cve.setdefault(key, QueryCVE()).states.add(updated.applicability)
        enriched.append(updated)
    # Distinct OSV groups can spell a shared CVE differently. Preserve each group's
    # evidence and unrelated exclusions, but flag the disputed CVE on both rows.
    disputed = {key for key, entry in by_cve.items() if len(entry.states) > 1}
    if disputed:
        enriched = [replace(f, applicability=A.NEEDS_REVIEW, confidence="limited",
                            reason="Sources disagree on applicability. Check the evidence for this CVE.")
                    if disputed.intersection(cve_ids(f.vulnerability)) else f for f in enriched]
    uncertain = any(f.applicability in {A.COVERAGE_UNKNOWN, A.NEEDS_REVIEW}
                    or f.conflicts or f.vulnerability.rejected for f in enriched)
    coverage = A.COVERAGE_UNKNOWN if data.error or not enriched or any(f.applicability == A.COVERAGE_UNKNOWN for f in enriched) else A.NEEDS_REVIEW if uncertain else None
    reason = ("required package source is incomplete" if data.error else
              VERSION_UNKNOWN_REASON if version_unknown and enriched else
              "no results is not proof of complete vulnerability coverage" if not enriched else
              "one or more package assessments require review" if uncertain else None)
    if missing_records and coverage is None:
        coverage, reason = A.COVERAGE_UNKNOWN, "official metadata unavailable for a possibly unpublished CVE"
    return QueryResult(asset, tuple(sorted(enriched, key=lambda f: f.vulnerability.primary_id)),
                       tuple(health), coverage, reason, by_cve,
                       capped_source="osv" if lasting_gap else None, missing_official=frozenset(missing_records))
