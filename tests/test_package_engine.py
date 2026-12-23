from contextlib import closing
from dataclasses import replace
import json
from types import SimpleNamespace

import pytest

from cvebeacon.config import AppConfig, InventoryConfig, SourceConfig
from cvebeacon.engine import QueryEngine
from cvebeacon.errors import SourceError, StateError
from cvebeacon.identity import normalize_asset
from cvebeacon.models import Asset, Applicability as A, Evidence, Finding, HealthStatus as H, QueryResult, SourceHealth, Vulnerability, utc_now
from cvebeacon.notifications import alert_items
from cvebeacon.package_query import alias_groups
from cvebeacon.sources.osv import ADVISORY_LIMIT_ERROR, OSVResult
from cvebeacon.state import StateStore, material_fingerprint
from test_osv import record


def engine(tmp_path, records=(), error=None):
    sources = SourceConfig(nvd_enabled=False, cve_enabled=False, euvd_enabled=False,
        cisa_kev_enabled=False, eu_kev_enabled=False, epss_enabled=False)
    config = AppConfig(tmp_path / "c.toml", InventoryConfig(tmp_path / "i.csv"), tmp_path / "s.db", tmp_path, sources=sources)
    value = QueryEngine(config)
    value.osv.query_many = lambda assets: {asset.target_key: OSVResult(tuple(records), error, frozenset(r["id"] for r in records)) for asset in assets}
    return value


def package():
    return normalize_asset(Asset("a", purl="pkg:pypi/example@1.0.0", category="library", system_id="private-system"))


def test_non_cve_advisory_and_authoritative_alias_dedup(tmp_path):
    first = record(aliases=[])
    second = record(id="OTHER-2026-1", aliases=[first["id"]])
    with engine(tmp_path, [first, second]) as value:
        result = value.scan([package()])[0]
    assert result.coverage is None and len(result.findings) == 1
    vuln = result.findings[0].vulnerability
    assert vuln.cve_id is None and vuln.primary_id == "OTHER-2026-1"
    assert set(vuln.source_ids) == {first["id"], second["id"]}
    assert len(result.findings[0].evidence) == 2
    assert result.findings[0].applicability == A.AFFECTED
    assert result.to_dict()["findings"][0]["vulnerability"]["advisory_id"] == vuln.primary_id


def test_related_and_description_do_not_merge():
    first = record(aliases=[], related=["OTHER-2026-1"], summary="identical")
    second = record(id="OTHER-2026-1", aliases=[], summary="identical")
    assert len(alias_groups([first, second])) == 2


def test_alias_conflicting_assessments_require_review(tmp_path):
    first = record()
    second = record(id="OTHER-2026-1", events=[{"introduced": "0"}, {"fixed": "1.0.0"}])
    with engine(tmp_path, [first, second]) as value:
        result = value.scan([package()])[0]
    assert len(result.findings) == 1 and result.findings[0].applicability == A.NEEDS_REVIEW
    assert result.findings[0].conflicts


def test_package_source_failure_no_false_clean_and_generic_independence(tmp_path):
    with engine(tmp_path, error="OSV unavailable") as value:
        native, generic = value.scan([package(), Asset("b", "Acme", "Widget", "1")])
    assert native.coverage == A.COVERAGE_UNKNOWN and native.source_health[0].status == H.FAILED
    assert all(health.source != "osv" for health in generic.source_health)


def test_nvd_failure_preserves_package_applicability(tmp_path):
    with engine(tmp_path, [record()]) as value:
        value.config = replace(value.config, sources=replace(value.config.sources, nvd_enabled=True))
        def fail(_): raise SourceError("nvd", "unavailable")
        value.nvd.by_id = fail
        result = value.scan([package()])[0]
    assert result.findings[0].applicability == A.AFFECTED and result.coverage is None
    assert any(h.source == "nvd" and h.status == H.DEGRADED for h in result.source_health)


def test_withdrawal_refreshed_after_disappearance(tmp_path):
    with engine(tmp_path, [record()]) as value:
        first = value.scan([package()])[0]
        value.osv.query_many = lambda assets: {asset.target_key: OSVResult() for asset in assets}
        value.osv.record = lambda identifier: record(withdrawn="2026-09-20T01:00:00Z")
        after = value.scan([package()], known_findings=[first.findings[0].to_dict()])[0]
    assert after.findings[0].vulnerability.rejected
    assert after.findings[0].applicability == A.NEEDS_REVIEW


def test_disabled_required_source_is_unknown(tmp_path):
    with engine(tmp_path) as value:
        value.config = replace(value.config, sources=replace(value.config.sources, osv_enabled=False))
        value.osv.query_many = lambda _: pytest.fail("disabled source requested")
        result = value.scan([package()])[0]
    assert result.coverage == A.COVERAGE_UNKNOWN and result.source_health[0].status == H.DISABLED


def test_osv_advisory_limit_degrades_package_coverage(tmp_path):
    with engine(tmp_path) as query:
        query.osv.query_many = lambda assets: {
            asset.target_key: OSVResult((record(),), ADVISORY_LIMIT_ERROR, frozenset({record()["id"]}))
            for asset in assets}
        result = query.query_asset(package())
    assert result.coverage is A.COVERAGE_UNKNOWN
    assert result.coverage_reason == "required package source is incomplete"
    assert any(health.source == "osv" and health.status is H.DEGRADED
               and ADVISORY_LIMIT_ERROR in health.message for health in result.source_health)


def commit_asset():
    return Asset("commit", repository="https://example.invalid/repo", commit="a" * 40)


def commit_record(repository):
    value = record()
    value["affected"][0]["ranges"] = [{"type": "GIT", "repo": repository,
                                       "events": [{"introduced": "b" * 40}]}]
    return value


def test_commit_identity_keeps_exact_applicability(tmp_path):
    value = commit_record(commit_asset().repository)
    with engine(tmp_path, [value]) as query:
        result = query.query_asset(commit_asset())
    assert result.findings[0].applicability is A.AFFECTED
    assert result.coverage is None and result.coverage_reason is None


@pytest.mark.parametrize("repository,matched", [
    ("https://example.invalid/repo", False),
    ("https://example.invalid/other", True),
])
def test_commit_identity_without_exact_membership_stays_uncertain(tmp_path, repository, matched):
    value = commit_record(repository)
    with engine(tmp_path) as query:
        query.osv.query_many = lambda assets: {
            asset.target_key: OSVResult((value,), None,
                                        frozenset({value["id"]}) if matched else frozenset())
            for asset in assets}
        result = query.query_asset(commit_asset())
    assert result.findings[0].applicability is A.COVERAGE_UNKNOWN
    assert result.coverage is A.COVERAGE_UNKNOWN
    assert result.coverage_reason == "one or more package assessments require review"


def test_grouping_changes_share_lookup_but_keep_local_metadata(tmp_path, monkeypatch):
    first = package()
    second = replace(first, asset_id="b", category="other", system_id="second-system")
    with engine(tmp_path, [record()]) as value:
        calls = []
        def query(assets):
            calls.extend(assets)
            return {a.target_key: OSVResult((record(),)) for a in assets}
        value.osv.query_many = query
        results = value.scan([first, second])
        assert len(calls) == 1
        previous = [finding.to_dict() for result in results for finding in result.findings]
        assessed = []
        assess = value.query_asset

        def count(asset):
            assessed.append(asset)
            return assess(asset)

        monkeypatch.setattr(value, "query_asset", count)
        results = value.scan([first, second], known_findings=previous)
        assert assessed == [first]
    assert len(calls) == 2
    assert results[1].asset == second and results[1].findings[0].asset == second


def native_finding():
    return Finding(package(), Vulnerability(advisory_id="TEST-2026-123", source_ids=("TEST-2026-123",)), A.AFFECTED, "high", "test",
                   (Evidence("osv", "package_applicability", "test", details={"state": "published", "affected": record()["affected"]}),))


def test_alias_addition_preserves_delivery_and_does_not_alert(tmp_path):
    store = StateStore(tmp_path / "s.db")
    finding = native_finding()
    _, events = store.record_scan([QueryResult(finding.asset, (finding,), ())], channels=("teams", "email"))
    store.mark_delivery("teams", events, accepted=True)
    changed = replace(finding, vulnerability=replace(finding.vulnerability, advisory_id="CVE-2026-1234", cve_id="CVE-2026-1234", aliases=("TEST-2026-123",)))
    _, new_events = store.record_scan([QueryResult(changed.asset, (changed,), ())], channels=("teams", "email"))
    assert not new_events
    assert not store.pending_events("teams") and len(store.pending_events("email")) == 1
    assert store.latest_findings()[0]["vulnerability"]["advisory_id"] == "TEST-2026-123"
    assert len(store.history(cve_id="CVE-2026-1234")) == 1


def test_state_required_source_failure_is_identity_aware(tmp_path):
    store = StateStore(tmp_path / "s.db")
    finding = native_finding()
    store.record_scan([QueryResult(finding.asset, (finding,), ())])
    excluded = replace(finding, applicability=A.NOT_AFFECTED)
    osv_failure = (SourceHealth("osv", H.FAILED, utc_now(), "failed"),)
    assert not store.record_scan([QueryResult(finding.asset, (excluded,), osv_failure, A.COVERAGE_UNKNOWN)])[1]
    assert store.latest_findings()[0]["applicability"] == "affected"
    nvd_failure = (SourceHealth("nvd", H.FAILED, utc_now(), "failed"),)
    assert len(store.record_scan([QueryResult(finding.asset, (excluded,), nvd_failure)])[1]) == 1
    assert store.latest_findings()[0]["applicability"] == "not_affected"


def test_partial_osv_refresh_links_new_alias_and_alerts_once(tmp_path):
    store = StateStore(tmp_path / "s.db")
    cve = "CVE-2026-7654"
    original = record(aliases=[])
    with engine(tmp_path, [original]) as value:
        store.record_scan(value.scan([package()]))
    with engine(tmp_path, [record(aliases=[cve])], error="one lookup failed") as value:
        value.config = replace(value.config, sources=replace(
            value.config.sources, cve_enabled=True, cisa_kev_enabled=True, eu_kev_enabled=True))
        value._catalog = lambda source: {cve: Evidence(source, "known_exploitation", "listed")}
        value._official_evidence = lambda identifier: (Evidence(
            "cve_list", "cna", "test", details={"metrics": [{"cvssV3_1": {
                "version": "3.1", "baseScore": 8.5, "vectorString": "CVSS:3.1/AV:N"}}]}),)
        partial = value.scan([package()], known_findings=store.latest_findings())
        assert partial[0].source_health[0].status == H.DEGRADED
        assert len(store.record_scan(partial)[1]) == 1
        assert len(store.history(cve_id=cve)) == 2
        saved, = store.latest_findings()
        vuln = saved["vulnerability"]
        assert vuln["advisory_id"] == original["id"]
        assert vuln["cve_id"] == cve
        assert vuln["cisa_kev"] and vuln["eu_kev"] and vuln["cvss_score"] == 8.5
        assert {e["source"] for e in saved["evidence"]} == {"osv", "cve_list", "cisa_kev", "eu_kev"}
        # A later record can omit the alias. The next scan still needs that link.
        value.osv.query_many = lambda assets: {a.target_key: OSVResult((original,)) for a in assets}
        assert not store.record_scan(value.scan([package()], known_findings=store.latest_findings()))[1]


def risk_sources(value, *, cisa=(), eu=(), scores=None):
    value.config = replace(value.config, sources=replace(
        value.config.sources, cve_enabled=True, cisa_kev_enabled=True, eu_kev_enabled=True))
    value._catalog = lambda source: {
        cve: Evidence(source, "known_exploitation", "listed", details={"cveID": cve})
        for cve in (cisa if source == "cisa_kev" else eu)}
    value._official_evidence = lambda identifier: (Evidence(
        "cve_list", "cna", "test", details={"metrics": [{"cvssV3_1": {
            "version": "3.1", "baseScore": scores[identifier]}}]}),) if scores and identifier in scores else ()


def test_extended_advisory_alerts_after_upgrade_and_gap_in_discovery(tmp_path):
    store = StateStore(tmp_path / "s.db")
    upgraded = Asset("a", purl="pkg:pypi/example@2.0.0")
    extended = record(events=[{"introduced": "0"}, {"fixed": "3.0.0"}])
    for asset, records, error, expected in (
        (package(), [record()], None, 1),
        (package(), [record()], "incomplete", 0),
        (upgraded, [], None, 0),
        (upgraded, [extended], None, 1),
        (upgraded, [extended], None, 0),
    ):
        with engine(tmp_path, records, error) as value:
            risk_sources(value, scores={"CVE-2026-1234": 9.8})
            results = value.scan([asset], known_findings=store.latest_findings())
            assert len(store.record_scan(results, channels=("mail",))[1]) == expected
    _, event = store.pending_events("mail")
    assert event["event_type"] == "changed"
    assert json.loads(event["payload_json"])["asset"]["version"] == "2.0.0"


@pytest.mark.parametrize("source", ["epss", "nvd", "cve_list", "euvd"])
def test_healthy_osv_range_changes_alert_through_enrichment_outage(tmp_path, source):
    store = StateStore(tmp_path / "s.db")
    records = []
    def offline(*args, **kwargs):
        raise SourceError(source, "offline")
    with engine(tmp_path, records) as value:
        field = "cve_enabled" if source == "cve_list" else source + "_enabled"
        value.config = replace(value.config, sources=replace(value.config.sources, **{field: True}))
        value.epss.scores = value.nvd.by_id = value._official_evidence = value.euvd.search = offline
        for fixed, expected in (("1.5.0", 1), ("1.6.0", 1), ("1.7.0", 1), ("1.7.0", 0)):
            records[:] = [record(events=[{"introduced": "0"}, {"fixed": fixed}])]
            results = value.scan([package()], known_findings=store.latest_findings())
            assert any(h.source == source and h.status in {H.FAILED, H.DEGRADED} for h in results[0].source_health)
            assert len(store.record_scan(results)[1]) == expected


def test_fixed_package_does_not_inherit_score_during_other_cve_lookup_failure(tmp_path):
    store = StateStore(tmp_path / "s.db")
    other = record(id="OTHER-2026-2", aliases=["CVE-2026-2222"],
                   events=[{"introduced": "0"}, {"fixed": "3.0.0"}])
    upgraded = Asset("a", purl="pkg:pypi/example@2.0.0")
    with engine(tmp_path, [record(), other]) as value:
        value.config = replace(value.config, sources=replace(value.config.sources, nvd_enabled=True))
        def healthy(identifier):
            return [(Vulnerability(identifier, cvss_score=8.8, cvss_version="3.1", cvss_vector="CVSS:3.1/AV:N"),
                     Evidence("nvd", "cve_enrichment", "test"))]
        def offline(identifier):
            raise SourceError("nvd", "offline")
        value.nvd.by_id = healthy
        store.record_scan(value.scan([package()]))
        value.nvd.by_id = offline
        store.record_scan(value.scan([upgraded]), channels=("mail",))
        alert, = alert_items(store.pending_events("mail"))
        assert alert.applicability == "not_affected" and alert.cvss_score is None
        value.nvd.by_id = healthy
        assert not store.record_scan(value.scan([upgraded]))[1]


@pytest.mark.parametrize("listed", [True, False])
def test_healthy_osv_keeps_score_when_metadata_lookup_fails(tmp_path, listed):
    store = StateStore(tmp_path / "s.db")
    cve = record()["aliases"][0]
    with engine(tmp_path, [record()]) as value:
        risk_sources(value)
        value.config = replace(value.config, sources=replace(value.config.sources, nvd_enabled=True))
        def healthy(identifier):
            return [(Vulnerability(identifier, cvss_score=9.8, cvss_version="3.1", cvss_vector="CVSS:3.1/AV:N"),
                     Evidence("nvd", "cve_enrichment", "test"))]
        def offline(identifier):
            raise SourceError("nvd", "offline")
        value.nvd.by_id = healthy
        store.record_scan(value.scan([package()]))
        value.nvd.by_id = offline
        risk_sources(value, cisa=[cve] if listed else [])
        assert len(store.record_scan(value.scan([package()]), channels=("mail",))[1]) == int(listed)
        vuln = store.latest_findings()[0]["vulnerability"]
        assert (vuln["cvss_score"], vuln["cvss_version"], vuln["cvss_vector"]) == (9.8, "3.1", "CVSS:3.1/AV:N")
        if listed:
            assert alert_items(store.pending_events("mail"))[0].cvss_score == 9.8
        value.nvd.by_id = healthy
        assert not store.record_scan(value.scan([package()]))[1]


def test_missing_metadata_cannot_undo_a_package_rejection(tmp_path):
    store = StateStore(tmp_path / "s.db")
    item = native_finding()
    rejected = replace(item, applicability=A.NEEDS_REVIEW, vulnerability=replace(item.vulnerability, rejected=True))
    store.record_scan([QueryResult(item.asset, (rejected,), ())])
    failure = SourceHealth("cve_list", H.DEGRADED, utc_now(), "offline")
    assert not store.record_scan([QueryResult(item.asset, (item,), (failure,))])[1]
    assert store.latest_findings()[0]["vulnerability"]["rejected"]
    assert len(store.record_scan([QueryResult(item.asset, (item,), ())])[1]) == 1


def test_partial_link_assigns_new_cve_to_record_owner_then_refreshes_joined_aliases(tmp_path):
    store = StateStore(tmp_path / "s.db")
    a, b, c = "CVE-2026-1111", "CVE-2026-2222", "CVE-2026-3333"
    first, second = record(aliases=[a]), record(id="OTHER-2026-2", aliases=[b])
    native = record(id="NATIVE-1", aliases=[])
    linked = dict(second, aliases=[b, first["id"], c])
    with engine(tmp_path, [first, second, native]) as value:
        risk_sources(value)
        store.record_scan(value.scan([package()]))
    with engine(tmp_path, [linked, first, native], error="partial") as value:
        risk_sources(value, cisa=[c])
        assert len(store.record_scan(value.scan([package()], known_findings=store.latest_findings()))[1]) == 1
        assert store.history()[0]["cve_id"] == b
        saved = store.latest_findings()[1]["vulnerability"]
        assert saved["source_ids"] == [second["id"]] and c in saved["aliases"]
    with engine(tmp_path, [linked, first, native]) as value:
        risk_sources(value)
        store.record_scan(value.scan([package()], known_findings=store.latest_findings()))
        assert len(store.latest_findings()) == 2
    with engine(tmp_path, error="offline") as value:
        def unavailable(identifier):
            raise SourceError("osv", "offline")
        value.osv.record = unavailable
        risk_sources(value, eu=[c])
        partial = value.scan([package(), replace(package(), asset_id="b")], known_findings=store.latest_findings())
        assert not partial[1].findings
        assert len(store.record_scan(partial)[1]) == 1
        assert store.history()[0]["cve_id"] == a
        assert store.latest_findings()[0]["vulnerability"]["eu_kev"]


@pytest.mark.parametrize("outage", [True, False])
def test_incomplete_osv_link_keeps_separate_risk_and_withdrawal_lookups(tmp_path, outage):
    store = StateStore(tmp_path / "s.db")
    a, b = "CVE-2026-1111", "CVE-2026-2222"
    first, second = record(aliases=[a]), record(id="OTHER-2026-2", aliases=[b])
    with engine(tmp_path, [first, second]) as value:
        risk_sources(value, cisa=[b], scores={a: 4.0, b: 9.8})
        store.record_scan(value.scan([package()]))
    linked = dict(first, aliases=[a, second["id"]])
    with engine(tmp_path, [linked, second], error="one record failed") as value:
        risk_sources(value, cisa=[b], eu=[a] if outage else [], scores={a: 4.0, b: 9.8})
        if outage:
            def unavailable(identifier):
                if identifier == b:
                    raise SourceError("cve_list", "offline")
                return ()
            value._official_evidence = unavailable
            catalog = value._catalog
            def load(source):
                if source == "cisa_kev":
                    raise SourceError(source, "offline")
                return catalog(source)
            value._catalog = load
        partial = value.scan([package()], known_findings=store.latest_findings())
        assert len(store.record_scan(partial, channels=("email",))[1]) == int(outage)
        assert not store.record_scan(partial)[1]
        left, right = [row["vulnerability"] for row in store.latest_findings()]
        assert left["cvss_score"] == 4.0 and left["eu_kev"] is outage and not left["cisa_kev"]
        assert right["cvss_score"] == 9.8 and right["cisa_kev"] and not right["eu_kev"]
        assert left["source_ids"] == [first["id"]] and right["source_ids"] == [second["id"]]
        assert len(store.history(cve_id=b)) == 1
    with engine(tmp_path, [linked]) as value:
        calls = []
        def withdrawn(identifier):
            calls.append(identifier)
            return dict(second, withdrawn="2026-09-20T01:00:00Z")
        value.osv.record = withdrawn
        store.record_scan(value.scan([package()], known_findings=store.latest_findings()))
        assert calls == [second["id"]]
        saved, = store.latest_findings()
        assert saved["vulnerability"]["rejected"]


@pytest.mark.parametrize("signal", ["cisa", "eu", "score"])
def test_healthy_negative_is_recorded_with_first_alias_rise(tmp_path, signal):
    store = StateStore(tmp_path / "s.db")
    cve = "CVE-2026-1234"
    with engine(tmp_path, [record(aliases=[])]) as value:
        store.record_scan(value.scan([package()]))
    with engine(tmp_path, [record()], error="partial") as value:
        risk_sources(value, cisa=[cve] if signal == "cisa" else [], eu=[cve] if signal == "eu" else [],
                     scores={cve: 8.7} if signal == "score" else {})
        partial = value.scan([package()], known_findings=store.latest_findings())
        assert len(store.record_scan(partial)[1]) == 1
        assert not store.record_scan(partial)[1]
        value.osv.query_many = lambda assets: {a.target_key: OSVResult((record(),)) for a in assets}
        assert not store.record_scan(value.scan([package()], known_findings=store.latest_findings()))[1]


@pytest.mark.parametrize("missing", [True, False])
def test_stored_alias_enriches_only_existing_findings_during_osv_outage(tmp_path, monkeypatch, missing):
    store = StateStore(tmp_path / "s.db")
    cve = "CVE-2026-1234"
    with engine(tmp_path, [record(aliases=[cve] if missing else [])]) as value:
        store.record_scan(value.scan([package()]))
    if not missing:
        with engine(tmp_path, [record()], error="partial") as value:
            monkeypatch.setattr("cvebeacon.state._timestamp", lambda: "2026-01-01T00:00:00+00:00")
            with store.reading() as db:
                before = db.execute("SELECT last_seen FROM current_findings").fetchone()[0]
            assert not store.record_scan(value.scan([package()], known_findings=store.latest_findings()))[1]
            with store.reading() as db:
                assert db.execute("SELECT last_seen FROM current_findings").fetchone()[0] == before
                assert not db.execute("SELECT 1 FROM advisory_aliases WHERE alias=?", (cve,)).fetchone()
            assert store.latest_findings()[0]["vulnerability"]["cve_id"] == cve
    with engine(tmp_path, [] if missing else [record(aliases=[])], error="offline") as value:
        risk_sources(value, cisa=[cve], eu=[cve], scores={cve: 9.1})
        def unavailable(identifier):
            raise SourceError("osv", "offline")
        value.osv.record = unavailable
        assets = [package(), replace(package(), asset_id="b")] if missing else [package()]
        partial = value.scan(assets, known_findings=store.latest_findings())
        assert partial[0].coverage == A.COVERAGE_UNKNOWN
        assert len(store.record_scan(partial)[1]) == 1
        assert not store.record_scan(partial)[1]
        saved, = store.latest_findings()
        assert saved["applicability"] == "affected"
        vuln = saved["vulnerability"]
        assert vuln["cisa_kev"] and vuln["eu_kev"] and vuln["cvss_score"] == 9.1
        assert vuln["source_ids"] == [record()["id"]]
        if missing:
            assert not partial[1].findings


def test_combined_partial_input_cannot_replace_two_independent_rows(tmp_path):
    store = StateStore(tmp_path / "s.db")
    first, second = record(), record(id="OTHER-2026-2", aliases=["CVE-2026-2222"])
    with engine(tmp_path, [first, second]) as value:
        risk_sources(value, cisa=second["aliases"], scores={"CVE-2026-2222": 9.8})
        store.record_scan(value.scan([package()]))
    before = store.latest_findings()
    # A caller without the history can supply an already combined observation.
    linked = dict(first, aliases=[*first["aliases"], second["id"]])
    with engine(tmp_path, [linked, second], error="partial") as value:
        risk_sources(value, cisa=second["aliases"], scores={"CVE-2026-2222": 9.8})
        assert not store.record_scan(value.scan([package()]))[1]
    assert store.latest_findings() == before


def test_missing_osv_record_does_not_forget_source_id_on_rejection(tmp_path):
    store = StateStore(tmp_path / "s.db")
    with engine(tmp_path, [record()]) as value:
        store.record_scan(value.scan([package()]))
    with engine(tmp_path, error="offline") as value:
        risk_sources(value)
        def unavailable(identifier):
            raise SourceError("osv", "offline")
        value.osv.record = unavailable
        value._official_evidence = lambda identifier: (Evidence(
            "cve_list", "cna", "test", details={"state": "REJECTED"}),)
        assert len(store.record_scan(value.scan([package()], known_findings=store.latest_findings()))[1]) == 1
    saved, = store.latest_findings()
    assert saved["vulnerability"]["rejected"]
    assert saved["vulnerability"]["source_ids"] == [record()["id"]]


def test_product_rejection_does_not_inherit_package_source_ids(tmp_path):
    store = StateStore(tmp_path / "s.db")
    with engine(tmp_path, [record()]) as value:
        store.record_scan(value.scan([package()]))
    product = Asset("a", "Acme", "Example", "1.0.0")
    rejected = Finding(product, Vulnerability(record()["aliases"][0], rejected=True),
                       A.NEEDS_REVIEW, "limited", "rejected")
    failure = SourceHealth("euvd", H.FAILED, utc_now(), "offline")
    store.record_scan([QueryResult(product, (rejected,), (failure,), A.COVERAGE_UNKNOWN)])
    saved, = store.latest_findings()
    assert saved["vulnerability"]["rejected"] and not saved["vulnerability"]["source_ids"]


def test_alias_only_lookups_need_an_existing_actionable_asset(tmp_path):
    with engine(tmp_path, [record()]) as value:
        previous = value.scan([package()])[0].findings[0]
    with engine(tmp_path, error="offline") as value:
        risk_sources(value)
        def unavailable(identifier):
            raise SourceError("osv", "offline")
        value.osv.record = unavailable
        value._catalog = value._official_evidence = lambda _: pytest.fail("unexpected alias lookup")
        for asset, old in [(replace(package(), asset_id="b"), previous),
                           (package(), replace(previous, applicability=A.NOT_AFFECTED))]:
            result, = value.scan([asset], known_findings=[old.to_dict()])
            assert not result.findings and result.coverage == A.COVERAGE_UNKNOWN


def test_schema2_upgrade_preserves_all_rows_and_no_alert_storm(tmp_path):
    store = StateStore(tmp_path / "s.db")
    legacy = Finding(Asset("a", "Acme", "Widget", "1"), Vulnerability("CVE-2026-1234"), A.AFFECTED, "high", "test")
    attempt = store.start_scan()
    _, ids = store.record_scan([QueryResult(legacy.asset, (legacy,), ())], channels=("teams", "email"), attempt_id=attempt)
    store.finish_scan(attempt, successful=True); store.mark_delivery("teams", ids, accepted=True)
    tables = ("runs", "current_findings", "events", "deliveries", "source_health", "scan_attempts", "scan_assets")
    with store.transaction() as db:
        db.execute("DROP TABLE advisory_aliases")
        db.execute("UPDATE schema_info SET version=2")
        before = {t: [tuple(r) for r in db.execute(f"SELECT * FROM {t}")] for t in tables}
    store.initialize(); store.initialize()
    with closing(store._connect()) as db:
        assert db.execute("SELECT version FROM schema_info").fetchone()[0] == 3
        assert before == {t: [tuple(r) for r in db.execute(f"SELECT * FROM {t}")] for t in tables}
    assert not store.record_scan([QueryResult(legacy.asset, (legacy,), ())], channels=("teams", "email"))[1]
    assert len(store.pending_events("email")) == 1 and not store.pending_events("teams")


def test_migration_failure_rolls_back_schema_and_alias_table(tmp_path):
    store = StateStore(tmp_path / "s.db")
    store.initialize()
    with store.transaction() as db:
        db.execute("DROP TABLE advisory_aliases")
        db.execute("UPDATE schema_info SET version=2")
        db.execute("CREATE TRIGGER fail_migration BEFORE UPDATE ON schema_info BEGIN SELECT RAISE(ABORT,'synthetic failure'); END")
    with pytest.raises(StateError, match="synthetic failure"):
        store.initialize()
    with closing(store._connect()) as db:
        assert db.execute("SELECT version FROM schema_info").fetchone()[0] == 2
        assert db.execute("SELECT name FROM sqlite_master WHERE name='advisory_aliases'").fetchone() is None


def test_alias_reconciliation_keeps_original_history_rows(tmp_path):
    store = StateStore(tmp_path / "s.db")
    first = native_finding()
    second = replace(first, vulnerability=Vulnerability(advisory_id="OTHER-2026-1", source_ids=("OTHER-2026-1",)))
    store.record_scan([QueryResult(first.asset, (first, second), ())], channels=("email",))
    with closing(store._connect()) as db:
        before = [tuple(row) for row in db.execute("SELECT * FROM events")]
        deliveries = [tuple(row) for row in db.execute("SELECT * FROM deliveries")]
    merged = replace(first, vulnerability=replace(first.vulnerability, aliases=(second.vulnerability.primary_id,)))
    assert not store.record_scan([QueryResult(first.asset, (merged,), ())], channels=("email",))[1]
    assert len(store.latest_findings()) == 1
    assert len(store.history(cve_id=first.vulnerability.primary_id)) == 2
    assert len(store.history(cve_id=second.vulnerability.primary_id)) == 2
    with closing(store._connect()) as db:
        assert before == [tuple(row) for row in db.execute("SELECT * FROM events")]
        assert deliveries == [tuple(row) for row in db.execute("SELECT * FROM deliveries")]
        assert db.execute("SELECT count(*) FROM current_findings").fetchone()[0] == 2
