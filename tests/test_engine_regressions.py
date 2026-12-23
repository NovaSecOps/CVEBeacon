from dataclasses import replace
from types import SimpleNamespace

import pytest

from cvebeacon.config import AppConfig, InventoryConfig, SourceConfig
from cvebeacon.engine import QueryEngine
from cvebeacon.errors import SourceError
from cvebeacon.models import Applicability as A, Asset, Evidence, HealthStatus, Vulnerability
from cvebeacon.sources.euvd import EUVDSource
from cvebeacon.sources.nvd import NVDResult, NVDSource
from cvebeacon.state import StateStore


ASSET = Asset("a", "Acme", "Widget", "1.0.0")
CPE = "cpe:2.3:a:acme:widget:1.0.0:*:*:*:*:*:*:*"
ID = "CVE-2026-1234"


def engine(tmp_path):
    value = object.__new__(QueryEngine)
    value.config = AppConfig(tmp_path / "c.toml", InventoryConfig(tmp_path / "i.csv"), tmp_path / "s.db", tmp_path)
    value._resolve_cpe = lambda asset: (CPE, "test identity")
    nvd = Evidence("nvd", "applicability", "test", details={"configurations": [{"nodes": [{"operator": "OR", "cpeMatch": [{"vulnerable": True, "criteria": CPE}]}]}]})
    official = Evidence("cve_list", "cna", "test", details={"affected": [{"vendor": "Acme", "product": "Widget", "versions": [{"version": "1.0.0", "status": "affected"}]}]})
    value.nvd = SimpleNamespace(vulnerabilities=lambda **kw: NVDResult(((Vulnerability(ID), nvd),)))
    value.euvd = SimpleNamespace(search=lambda *a: [(Vulnerability(ID), Evidence("euvd", "enrichment", "test"))])
    value._official_evidence = lambda identifier: (official,)
    value._catalog = lambda name: {}
    value.epss = SimpleNamespace(scores=lambda ids: {})
    return value


@pytest.mark.parametrize("source", ["nvd", "cve_list", "euvd", "cisa_kev", "eu_kev", "epss"])
def test_each_source_failure_is_visible_and_preserves_useful_findings(tmp_path, source):
    value = engine(tmp_path)
    def fail(*a, **kw): raise SourceError(source, "unavailable")
    if source == "nvd": value.nvd.vulnerabilities = fail
    elif source == "euvd": value.euvd.search = fail
    elif source == "cve_list": value._official_evidence = fail
    elif source == "epss": value.epss.scores = fail
    else: value._catalog = lambda name: fail() if name == source else {}
    result = value.query_asset(ASSET)
    assert result.coverage == A.COVERAGE_UNKNOWN
    assert result.findings
    assert result.findings[0].applicability != A.NOT_AFFECTED
    assert any(h.source == source and h.status in {HealthStatus.FAILED, HealthStatus.DEGRADED} for h in result.source_health)
    if source in {"cisa_kev", "eu_kev"}:
        assert getattr(result.findings[0].vulnerability, source) is None


def test_monitoring_refreshes_rejected_cve_no_longer_in_discovery(tmp_path):
    value = engine(tmp_path)
    value.nvd.vulnerabilities = lambda **kw: NVDResult()
    value.euvd.search = lambda *a: []
    value._official_evidence = lambda identifier: (Evidence("cve_list", "cna", "rejected", details={"state": "REJECTED"}),)
    known = {"asset": {"asset_id": "a", "vendor": "Acme", "product": "Widget", "version": "1.0.0"}, "vulnerability": {"cve_id": ID}}
    result = value.scan([ASSET], known_findings=[known])[0]
    assert result.findings[0].vulnerability.rejected
    assert result.findings[0].applicability == A.NEEDS_REVIEW


def test_product_range_changes_still_alert_while_epss_is_down(tmp_path):
    value = engine(tmp_path)
    store = StateStore(tmp_path / "s.db")
    def offline(ids):
        raise SourceError("epss", "offline")
    value.epss.scores = offline
    for end, expected in (("1.5.0", 1), ("1.6.0", 1), ("1.7.0", 1), ("1.7.0", 0)):
        match = {"vulnerable": True, "criteria": CPE, "versionEndExcluding": end}
        parsed = NVDSource.parse_cve({"id": ID, "configurations": [
            {"nodes": [{"operator": "OR", "cpeMatch": [match]}]}]})
        value.nvd.vulnerabilities = lambda **kwargs: NVDResult((parsed,))
        results = value.scan([ASSET], known_findings=store.latest_findings())
        assert results[0].findings[0].applicability == A.AFFECTED
        assert len(store.record_scan(results)[1]) == expected


@pytest.mark.parametrize("provider,version", [
    ("nvd", "4.0"), ("cve_list", "3.1"), ("cve_list", "3.0"), ("euvd", "2.0"),
])
def test_incomplete_scan_uses_the_selected_score_and_its_evidence(tmp_path, provider, version):
    value = engine(tmp_path)
    store = StateStore(tmp_path / "s.db")
    official, = value._official_evidence(ID)
    vector = "AV:N" if version == "2.0" else f"CVSS:{version}/AV:N"

    def scan(score, incomplete=False):
        metric = {"version": version, "baseScore": score, "vectorString": vector}
        if provider == "nvd":
            # NVD uses the first entry for the preferred version, not the maximum.
            metrics = {"cvssMetricV40": [{"cvssData": metric}, {"cvssData": dict(metric, baseScore=10)}],
                       "cvssMetricV31": [{"cvssData": dict(metric, version="3.1", baseScore=10)}]}
            parsed = NVDSource.parse_cve({"id": ID, "metrics": metrics})
            value.nvd.vulnerabilities = lambda **kw: NVDResult((parsed,))
        elif provider == "cve_list":
            # A present NVD entry without a score does not supply the winner.
            unscored = NVDSource.parse_cve({"id": ID, "metrics": {"cvssMetricV31": [{}]}})
            value.nvd.vulnerabilities = lambda **kw: NVDResult((unscored,))
            metrics = [{"cvssV" + version.replace(".", "_"): metric}]
            if score > 5:
                metrics.insert(0, {"cvssV2_0": {"version": "2.0", "baseScore": 4.0}})
            value._official_evidence = lambda identifier: (replace(
                official, details={"affected": [] if incomplete else official.details["affected"],
                                   "metrics": metrics}),)
        else:
            parsed = EUVDSource.parse_item({"id": ID, "baseScore": score, "baseScoreVersion": version,
                                            "baseScoreVector": vector})
            value.euvd.search = lambda *a: [parsed]
        if incomplete:
            if provider == "euvd":
                value._resolve_cpe = lambda asset: (None, "offline")
            else:
                value.euvd.search = lambda *a: []
        return value.scan([ASSET], known_findings=store.latest_findings())

    store.record_scan(scan(5.0))
    complete = scan(9.0)
    partial = scan(9.0, incomplete=True)
    assert partial[0].coverage == A.COVERAGE_UNKNOWN
    before, = store.latest_findings()
    assert len(store.record_scan(partial)[1]) == 1
    saved, = store.latest_findings()
    vuln = saved["vulnerability"]
    assert (vuln["cvss_score"], vuln["cvss_version"], vuln["cvss_vector"]) == (9.0, version, vector)
    assert saved["applicability"] == before["applicability"]
    assert saved["conflicts"] == list(complete[0].findings[0].conflicts)
    assert saved["evidence"][:len(before["evidence"])] == before["evidence"]
    evidence, = saved["evidence"][len(before["evidence"]):]
    assert evidence["source"] == provider and "affected" not in evidence["details"]
    if provider == "nvd":
        assert evidence["details"]["metrics"] == {"cvssMetricV40": [{"cvssData": {
            "baseScore": 9.0, "version": version, "vectorString": vector}}]}
    assert evidence["retrieved_at"] == next(item.retrieved_at.isoformat()
                                            for item in partial[0].findings[0].evidence if item.source == provider)
    assert not store.record_scan(complete)[1]


def nvd_score(value, score, *, key="cvssMetricV31", version="3.1", vector=None):
    data = {"baseScore": score, "version": version, "vectorString": vector}
    parsed = NVDSource.parse_cve({"id": ID, "metrics": {key: [{"cvssData": data}]}})
    value.nvd.vulnerabilities = lambda **kw: NVDResult((parsed,))


def test_complete_scan_uses_first_preferred_nvd_metric(tmp_path):
    value = engine(tmp_path)
    parsed = NVDSource.parse_cve({"id": ID, "metrics": {
        "cvssMetricV40": [{"cvssData": {"baseScore": 4.0, "version": "4.0"}}],
        "cvssMetricV31": [{"cvssData": {"baseScore": 9.0, "version": "3.1"}}],
    }})
    value.nvd.vulnerabilities = lambda **kw: NVDResult((parsed,))
    vuln = value.scan([ASSET])[0].findings[0].vulnerability
    assert (vuln.cvss_score, vuln.cvss_version) == (4.0, "4.0")


@pytest.mark.parametrize("provider", ["euvd", "nvd", "cve_list"])
@pytest.mark.parametrize("version,vector", [("", None), ("3.1", "CVSS:3.0/AV:N")])
def test_complete_scan_keeps_metrics_not_comparable_during_an_outage(tmp_path, provider, version, vector):
    value = engine(tmp_path)
    store = StateStore(tmp_path / "s.db")
    store.record_scan(value.scan([ASSET]))
    if provider == "euvd":
        parsed = EUVDSource.parse_item({"id": ID, "baseScore": 9.8, "baseScoreVersion": version,
                                        "baseScoreVector": vector})
        value.euvd.search = lambda *a: [parsed]
    elif provider == "nvd":
        nvd_score(value, 9.8, version=version, vector=vector)
    else:
        metric = {"version": version, "vectorString": vector, "baseScore": 9.8}
        value._official_evidence = lambda identifier: (Evidence(
            "cve_list", "cna", "test", details={"metrics": [{"cvssV3_1": metric}]}),)
    complete = value.scan([ASSET])
    vuln = complete[0].findings[0].vulnerability
    assert (vuln.cvss_score, vuln.cvss_version, vuln.cvss_vector) == (9.8, version or None, vector)
    if provider == "euvd":
        value._resolve_cpe = lambda asset: (None, "offline")
    else:
        value.euvd.search = lambda *a: []
    assert not store.record_scan(value.scan([ASSET]))[1]
    assert len(store.record_scan(complete)[1]) == 1
    if provider == "cve_list" and not version:
        # Older CVE List observations stored an empty version as literal text.
        original = complete[0].findings[0]
        legacy = replace(original, vulnerability=replace(vuln, cvss_version=""))
        prior = StateStore(tmp_path / "legacy.db")
        prior.record_scan([replace(complete[0], findings=(legacy,))])
        assert not prior.record_scan(complete)[1]
        assert prior.latest_findings()[0]["vulnerability"]["cvss_version"] is None


def test_rise_in_stored_version_keeps_all_competing_metrics(tmp_path):
    value = engine(tmp_path)
    store = StateStore(tmp_path / "s.db")
    nvd_score(value, 6.0)
    store.record_scan(value.scan([ASSET]))
    metrics = [{"cvssV3_1": {"version": "3.1", "baseScore": 7.0}},
               {"cvssV4_0": {"version": "4.0", "baseScore": 9.3}},
               {"cvssV3_1": {"version": "3.1", "baseScore": 8.8}}]
    value._official_evidence = lambda identifier: (Evidence(
        "cve_list", "cna", "test", details={"metrics": metrics}),)
    complete = value.scan([ASSET])
    value.euvd.search = lambda *a: []
    partial = value.scan([ASSET])
    assert partial[0].findings[0].vulnerability.cvss_score == 9.3
    assert len(store.record_scan(partial)[1]) == 1
    saved, = store.latest_findings()
    assert saved["vulnerability"]["cvss_score"] == 8.8 and saved["vulnerability"]["cvss_version"] == "3.1"
    claim, = [e for e in saved["evidence"] if e["role"] == "cvss" and e["source"] == "cve_list"]
    assert claim["details"]["metrics"] == metrics
    assert not store.record_scan(partial)[1]
    assert len(store.record_scan(complete)[1]) == 1


@pytest.mark.parametrize("initial,score,vector", [(6.0, 6.0, None), (6.0, 9.8, "CVSS:3.1/AV:N"), (9.8, 6.0, None)])
def test_recovery_with_only_a_new_score_disagreement_is_silent(tmp_path, initial, score, vector):
    value = engine(tmp_path)
    store = StateStore(tmp_path / "s.db")
    official, = value._official_evidence(ID)
    nvd_score(value, initial)
    store.record_scan(value.scan([ASSET]))
    value._official_evidence = lambda identifier: (replace(official, details={
        **official.details, "metrics": [{"cvssV3_1": {"version": "3.1", "baseScore": 9.8}}]}),)
    value._resolve_cpe = lambda asset: (None, "offline")
    assert len(store.record_scan(value.scan([ASSET]))[1]) == int(initial < 9.8)
    value._resolve_cpe = lambda asset: (CPE, "test identity")
    nvd_score(value, score, vector=vector)
    assert not store.record_scan(value.scan([ASSET]))[1]
    assert "CVSS claims differ" in store.latest_findings()[0]["conflicts"][-1]


@pytest.mark.parametrize("score,version,vector", [
    (True, "3.1", None), ("9", "3.1", None), (9, "7.8", None), (9, "4.0", None),
    (9, 3.1, None), (9, "3.1", 42), (9, None, None),
])
def test_unsupported_nvd_metrics_cannot_raise_risk(tmp_path, score, version, vector):
    value = engine(tmp_path)
    store = StateStore(tmp_path / "s.db")
    store.record_scan(value.scan([ASSET]))
    value.euvd.search = lambda *a: []
    nvd_score(value, score, version=version, vector=vector)
    assert not store.record_scan(value.scan([ASSET]))[1]


def test_missing_versions_do_not_make_two_scores_comparable(tmp_path):
    value = engine(tmp_path)
    store = StateStore(tmp_path / "s.db")
    nvd_score(value, 5.5, version=None)
    store.record_scan(value.scan([ASSET]))
    value.euvd.search = lambda *a: []
    nvd_score(value, 8.5, key="cvssMetricV40", version=None)
    assert not store.record_scan(value.scan([ASSET]))[1]


@pytest.mark.parametrize("provider,field,bad", [
    ("nvd", "vectorString", []), ("nvd", "version", {}),
    ("cve_list", "vectorString", []), ("cve_list", "version", {}),
    ("euvd", "baseScoreVector", []), ("euvd", "baseScoreVersion", {}),
])
def test_malformed_metric_does_not_block_a_healthy_listing(tmp_path, provider, field, bad):
    value = engine(tmp_path)
    if provider == "nvd":
        nvd_score(value, 9.0, **{"version" if field == "version" else "vector": bad})
    elif provider == "cve_list":
        data = {"version": "3.1", "baseScore": 9.0, field: bad}
        value._official_evidence = lambda identifier: (Evidence(
            "cve_list", "cna", "test", details={"metrics": [{"cvssV3_1": data}]}),)
    else:
        parsed = EUVDSource.parse_item({"id": ID, "baseScore": 9.0, "baseScoreVersion": "3.1", field: bad})
        value.euvd.search = lambda *a: [parsed]
    value._catalog = lambda source: {ID: Evidence(source, "known_exploitation", "listed")}
    item, = value.query_asset(ASSET).findings
    assert item.vulnerability.cisa_kev is True and item.vulnerability.cvss_score is None


def test_only_supported_cve_list_keys_supply_score_evidence(tmp_path):
    value = engine(tmp_path)
    store = StateStore(tmp_path / "s.db")
    store.record_scan(value.scan([ASSET]))
    metric = {"version": "3.1", "baseScore": 8.8}
    value.euvd.search = lambda *a: []
    value._official_evidence = lambda identifier: tuple(Evidence(
        "cve_list", role, "test", details={"provider": {"shortName": role}, "metrics": [{key: metric}]})
        for role, key in (("cna", "cvssBogus"), ("adp", "cvssV3_1")))
    assert len(store.record_scan(value.scan([ASSET]))[1]) == 1
    saved, = store.latest_findings()
    evidence, = [e for e in saved["evidence"] if e["role"] == "cvss"]
    assert evidence["details"]["provider"] == {"shortName": "adp"}
    assert evidence["statement"] == "Reported CVSS base score"


@pytest.mark.parametrize("old_claim,new_claim", [(4.0, 7.7), (3.0, 8.5)])
def test_current_disagreement_and_its_evidence_follow_the_raise(tmp_path, old_claim, new_claim):
    value = engine(tmp_path)
    store = StateStore(tmp_path / "s.db")
    official, = value._official_evidence(ID)
    def scan(score, claim):
        nvd_score(value, score)
        data = {"version": "3.1", "baseScore": claim}
        value._official_evidence = lambda identifier: (replace(
            official, details={**official.details, "metrics": [{"cvssV3_1": data}]}),)
        return value.scan([ASSET])

    store.record_scan(scan(4.0, old_claim))
    complete = scan(8.5, new_claim)
    value.euvd.search = lambda *a: []
    assert len(store.record_scan(scan(8.5, new_claim))[1]) == 1
    saved, = store.latest_findings()
    assert saved["conflicts"] == list(complete[0].findings[0].conflicts)
    if new_claim != 8.5:
        assert any(e["role"] == "cvss" and e["source"] == "cve_list"
                   and e["details"]["metrics"][0]["cvssV3_1"]["baseScore"] == new_claim
                   for e in saved["evidence"])
    assert not store.record_scan(complete)[1]


def test_version_case_is_not_deduplicated():
    assert replace(ASSET, version="1.0.0-ALPHA").target_key != replace(ASSET, version="1.0.0-alpha").target_key


def test_unknown_kev_is_distinct_from_verified_nonmembership(tmp_path):
    result = engine(tmp_path).query_asset(ASSET)
    assert result.findings[0].vulnerability.cisa_kev is False
