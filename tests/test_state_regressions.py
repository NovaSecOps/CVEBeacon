from dataclasses import replace
from datetime import date, datetime, timedelta, timezone
from contextlib import closing
import json
import sqlite3

import pytest

from cvebeacon.models import Applicability as A, Asset, Evidence, Finding, HealthStatus, QueryResult, SourceHealth, Vulnerability, utc_now
from cvebeacon.state import StateStore, material_fingerprint
from cvebeacon.errors import StateError
from cvebeacon.notifications import alert_items
from cvebeacon.optional_sources import CVEDB_ONLY_REASON


def finding():
    product = {"vendor": "Acme", "product": "Widget", "versions": [{"version": "1", "status": "affected"}, {"version": "2", "status": "unaffected"}]}
    return Finding(Asset("a", "Acme", "Widget", "1"), Vulnerability("CVE-2026-1234", cisa_kev=True), A.AFFECTED, "high", "test", (Evidence("cve_list", "cna", "test", details={"affected": [product]}), Evidence("cisa_kev", "known_exploitation", "listed")))


def test_material_evidence_array_order_and_duplicates_do_not_alert():
    item = finding()
    product = item.evidence[0].details["affected"][0]
    changed = replace(item.evidence[0], details={"affected": [{**product, "versions": list(reversed(product["versions"]))}]})
    assert material_fingerprint(item) == material_fingerprint(replace(item, evidence=(changed, changed, item.evidence[1])))


def test_epss_appearing_does_not_create_material_event():
    item = finding()
    scored = replace(item, vulnerability=replace(item.vulnerability, epss_score=.8, epss_date=date(2026, 1, 1)), evidence=item.evidence + (Evidence("epss", "predictive_enrichment", "score", details={"score": .8}),))
    assert material_fingerprint(item) == material_fingerprint(scored)


def test_first_epss_during_outage_and_only_new_kev_alerts(tmp_path):
    store = StateStore(tmp_path / "s.db")
    item = finding()
    now = datetime(2026, 11, 3, 12, tzinfo=timezone.utc)
    health = (SourceHealth("nvd", HealthStatus.FAILED, now, "offline"),
              SourceHealth("epss", HealthStatus.OK, now, "loaded"),
              SourceHealth("eu_kev", HealthStatus.OK, now, "loaded"))
    store.record_scan([QueryResult(item.asset, (item,), ())])

    def scored(day, score):
        stamp = date(2026, 11, day)
        details = {"score": score, "percentile": .8, "score_date": stamp.isoformat()}
        evidence = Evidence("epss", "predictive_enrichment", "test", details=details)
        return replace(item, evidence=(evidence,), vulnerability=replace(
            item.vulnerability, epss_score=score, epss_percentile=.8, epss_date=stamp))

    def record(answer, checks=health):
        return store.record_scan([QueryResult(answer.asset, (answer,), checks)], channels=("email",))[1]

    assert not record(scored(3, .3))
    saved, = store.latest_findings()
    assert saved["vulnerability"]["epss_score"] == .3
    fresh = scored(4, .9)
    other = replace(fresh.evidence[0], details={**fresh.evidence[0].details, "cve_id": "CVE-2026-4321"})
    for answer in (item, scored(2, .8), scored(3, .7), replace(fresh, evidence=()),
                   replace(fresh, evidence=(other,)),
                   replace(fresh, evidence=scored(3, .3).evidence),
                   replace(fresh, asset=replace(item.asset, version="2"))):
        assert not record(answer)
        assert store.latest_findings() == [saved]
    assert not record(fresh, health[:1])
    assert store.latest_findings() == [saved]
    for status in (HealthStatus.FAILED, HealthStatus.DISABLED, HealthStatus.DEGRADED):
        assert not record(fresh, (health[0], replace(health[1], status=status)))
        assert store.latest_findings() == [saved]
    assert not store.pending_events("email")
    eu = Evidence("eu_kev", "known_exploitation", "listed", details={"cveId": item.vulnerability.cve_id})
    assert len(record(replace(fresh, vulnerability=replace(fresh.vulnerability, eu_kev=True),
                              evidence=(eu, *fresh.evidence)))) == 1
    event, = store.pending_events("email")
    current, = store.latest_findings()
    assert current == json.loads(event["payload_json"])
    assert current["vulnerability"]["epss_score"] == .9
    assert current["vulnerability"]["eu_kev"] is True
    assert len(store.history()) == 2


def test_recovery_keeps_newer_product_epss_and_records_the_scan_answer(tmp_path, monkeypatch):
    store = StateStore(tmp_path / "s.db")
    item = finding()
    now = datetime(2026, 11, 3, 12, tzinfo=timezone.utc)
    monkeypatch.setattr("cvebeacon.state._timestamp", lambda: now.isoformat())

    def scan(day, score, *, outage=False, target=item):
        nonlocal now
        now += timedelta(days=1)
        stamp = date(2026, 11, day)
        details = {"score": score, "percentile": score, "score_date": stamp.isoformat()}
        evidence = Evidence("epss", "predictive_enrichment", "test", details=details)
        answer = replace(target, evidence=(*target.evidence, evidence), vulnerability=replace(
            target.vulnerability, epss_score=score, epss_percentile=score, epss_date=stamp))
        checks = (SourceHealth("nvd", HealthStatus.FAILED if outage else HealthStatus.OK, now, "test"),
                  SourceHealth("epss", HealthStatus.OK, now, "test"))
        return store.record_scan([QueryResult(answer.asset, (answer,), checks)])

    scan(3, .2)
    assert not scan(5, .8, outage=True)[1]
    recovery, events = scan(4, .1)
    assert not events
    saved, = store.latest_findings()
    vuln = saved["vulnerability"]
    assert (vuln["epss_date"], vuln["epss_score"], vuln["epss_percentile"]) == ("2026-11-05", .8, .8)
    proof, = [e for e in saved["evidence"] if e["source"] == "epss"]
    assert proof["details"] == {"score": .8, "percentile": .8, "score_date": "2026-11-05"}
    with store.reading() as db:
        raw, = db.execute("SELECT payload_json FROM scan_finding_details WHERE run_id=?", (recovery,)).fetchone()
    assert json.loads(raw)["vulnerability"]["epss_date"] == "2026-11-04"
    with store.reading() as db:
        data = store.dashboard_snapshot(db=db)
        data["cvedb_on"] = True
        pinned = store.client_scan_findings(db, data, "", identifier="CVE-2026-1234", pinned=True)
        payload, = store.finding_payloads(db, pinned)
        assert payload["vulnerability"]["epss_score"] == .1
    assert not scan(6, .05)[1]
    assert store.latest_findings()[0]["vulnerability"]["epss_score"] == .05
    scan(4, .1, target=replace(item, asset=replace(item.asset, version="2")))
    assert store.latest_findings()[0]["vulnerability"]["epss_score"] == .1


def test_core_failure_preserves_known_finding_and_no_false_resolution(tmp_path):
    store = StateStore(tmp_path / "s.db"); item = finding()
    store.record_scan([QueryResult(item.asset, (item,), ())])
    degraded = replace(item, applicability=A.NOT_AFFECTED, evidence=())
    health = (SourceHealth("nvd", HealthStatus.FAILED, utc_now(), "offline"),)
    _, events = store.record_scan([QueryResult(item.asset, (degraded,), health, A.COVERAGE_UNKNOWN, "offline")])
    assert not events
    assert store.latest_findings()[0]["applicability"] == "affected"
    store.record_scan([QueryResult(item.asset, (), health, A.COVERAGE_UNKNOWN, "offline")])
    assert len(store.latest_findings()) == 1


def test_kev_failure_does_not_remove_known_membership_or_alert(tmp_path):
    store = StateStore(tmp_path / "s.db"); item = finding()
    store.record_scan([QueryResult(item.asset, (item,), ())])
    degraded = replace(item, vulnerability=replace(item.vulnerability, cisa_kev=False), evidence=item.evidence[:1])
    health = (SourceHealth("cisa_kev", HealthStatus.FAILED, utc_now(), "offline"),)
    _, events = store.record_scan([QueryResult(item.asset, (degraded,), health)])
    assert events == []
    assert store.latest_findings()[0]["vulnerability"]["cisa_kev"]


@pytest.mark.parametrize("source", ["nvd", "cve_list", "euvd", "osv"])
@pytest.mark.parametrize("status", [HealthStatus.FAILED, HealthStatus.DEGRADED])
def test_incomplete_refresh_alerts_on_new_kev_only_once(tmp_path, source, status):
    store = StateStore(tmp_path / "s.db")
    item = finding()
    if source == "osv":
        item = replace(item, asset=Asset("a", ecosystem="PyPI", product="widget", version="1"))
    original = replace(item, vulnerability=replace(item.vulnerability, eu_kev=False, cvss_score=8.0))
    store.record_scan([QueryResult(item.asset, (original,), ())])
    old = store.latest_findings()[0]
    eu = Evidence("eu_kev", "known_exploitation", "listed", details={"sources": ["eukev_kev"]})
    partial = replace(item, applicability=A.NOT_AFFECTED, reason="partial", conflicts=("new",),
                      vulnerability=replace(item.vulnerability, cisa_kev=False, eu_kev=True,
                                            cvss_score=3.0, epss_score=.9, vulncheck_kev=True),
                      evidence=(eu, Evidence("vulncheck", "independent_enrichment", "listed")))
    health = (SourceHealth(source, status, utc_now(), "offline"),
              SourceHealth("eu_kev", HealthStatus.OK, utc_now(), "loaded"))
    result = QueryResult(item.asset, (partial,), health)
    channels = ("teams", "email")
    run, ids = store.record_scan([result], channels=channels)
    assert len(ids) == 1
    expected = {**old, "vulnerability": {**old["vulnerability"], "eu_kev": True, "vulncheck_kev": True},
                "evidence": old["evidence"] + list(partial.to_dict()["evidence"])}
    assert store.latest_findings() == [expected]
    event, = store.pending_events("teams")
    assert event["run_id"] == run and event["event_type"] == "changed"
    assert json.loads(event["payload_json"]) == expected
    assert store.dashboard_snapshot()["latest"]["status"] == "failed"
    store.mark_delivery("teams", ids, accepted=True)
    store.mark_delivery("email", ids, accepted=False)
    assert not store.record_scan([result], channels=channels)[1]
    recovered = replace(original, vulnerability=replace(original.vulnerability, eu_kev=True),
                        evidence=original.evidence + (eu,))
    assert not store.record_scan([QueryResult(item.asset, (recovered,), ())], channels=channels)[1]
    assert not store.pending_events("teams")
    retry, = store.pending_events("email")
    assert retry["event_id"] == ids[0] and retry["attempts"] == 1
    assert retry["payload_json"] == event["payload_json"]
    store.mark_delivery("email", ids, accepted=True)
    assert not store.pending_events("email")
    assert len(store.record_scan([QueryResult(item.asset, (original,), ())])[1]) == 1


def test_alternating_outage_keeps_versionless_alerts_grouped(tmp_path, monkeypatch):
    from cvebeacon.applicability import VERSION_UNKNOWN_REASON

    store = StateStore(tmp_path / "s.db")
    asset = Asset("a", "Acme", "Widget")
    start = datetime(2026, 1, 1, tzinfo=timezone.utc)
    for day in range(31):
        now = start + timedelta(days=day)
        monkeypatch.setattr("cvebeacon.state._timestamp", now.isoformat)
        health = (SourceHealth("euvd", HealthStatus.FAILED, now, "offline"),
                  SourceHealth("cisa_kev", HealthStatus.OK, now, "loaded")) if day % 2 else ()
        evidence = (Evidence("cisa_kev", "known_exploitation", "listed", retrieved_at=now),) if day else ()
        items = tuple(Finding(asset, Vulnerability(cve, cisa_kev=True if day else None),
                              A.NEEDS_REVIEW, "limited", VERSION_UNKNOWN_REASON, evidence)
                      for cve in ("CVE-2026-1234", "CVE-2026-1235"))
        _, ids = store.record_scan([QueryResult(asset, items, health)], channels=("teams",) if day else ())
        assert len(ids) == (2 if day < 2 else 0)
    group, = alert_items(store.pending_events("teams"))
    assert len(group.event_ids) == group.summary.exploited == 2
    assert "2 possible CVEs" in group.summary.text()


@pytest.mark.parametrize("version,score,vector", [
    ("2.0", 10, "AV:N"), ("3.0", 9, "CVSS:3.0/AV:N"), ("4.0", 9, "CVSS:4.0/AV:N"),
    ("3.1", 6, "CVSS:3.1/AV:N"), ("3.1", 9, "CVSS:4.0/AV:N"),
])
def test_incomplete_refresh_defers_incomparable_scores_and_failed_catalog(tmp_path, version, score, vector):
    store = StateStore(tmp_path / "s.db")
    item = finding()
    initial = replace(item, vulnerability=replace(item.vulnerability, cvss_version="3.1", cvss_score=6))
    store.record_scan([QueryResult(item.asset, (initial,), ())])
    old = store.latest_findings()
    metric = {"baseScoreVersion": version, "baseScore": score, "baseScoreVector": vector}
    changed = replace(item, vulnerability=replace(item.vulnerability, cvss_version=version, cvss_score=score,
                                                 cvss_vector=vector, eu_kev=True),
                      evidence=(Evidence("euvd", "independent_enrichment", "test", details={"cvss": metric}),
                                Evidence("eu_kev", "known_exploitation", "listed")))
    health = tuple(SourceHealth(source, HealthStatus.FAILED, utc_now(), "offline") for source in ("nvd", "eu_kev"))
    assert not store.record_scan([QueryResult(item.asset, (changed,), health)])[1]
    assert store.latest_findings() == old
    assert len(store.record_scan([QueryResult(item.asset, (changed,), ())])[1]) == 1


def partial_result(item):
    health = tuple(SourceHealth(source, status, utc_now(), "test") for source, status in (
        ("euvd", HealthStatus.FAILED), ("cisa_kev", HealthStatus.OK), ("eu_kev", HealthStatus.OK)))
    return QueryResult(item.asset, (item,), health, A.COVERAGE_UNKNOWN)


@pytest.mark.parametrize("change", [{"cvss_version": "4.0"}, {"rejected": True}])
def test_recovery_alerts_on_new_cvss_version_or_rejection_alone(tmp_path, change):
    store = StateStore(tmp_path / "s.db")
    asset = Asset("a", "Acme", "Widget")
    vuln = Vulnerability("CVE-2026-1234", cvss_score=9.8, cvss_version="3.1")
    item = Finding(asset, vuln, A.NEEDS_REVIEW, "limited", "unknown version")
    store.record_scan([partial_result(item)])
    recovered = QueryResult(asset, (replace(item, vulnerability=replace(vuln, **change)),), ())
    assert len(store.record_scan([recovered])[1]) == 1
    assert not store.record_scan([recovered])[1]


def test_first_negative_after_catalogue_outage_is_silent(tmp_path):
    store = StateStore(tmp_path / "s.db")
    item = finding()
    failure = SourceHealth("eu_kev", HealthStatus.FAILED, utc_now(), "offline")
    assert len(store.record_scan([QueryResult(item.asset, (item,), (failure,))])[1]) == 1
    checked = replace(item, vulnerability=replace(item.vulnerability, eu_kev=False))
    assert not store.record_scan([QueryResult(item.asset, (checked,), ())])[1]
    assert store.latest_findings()[0]["vulnerability"]["eu_kev"] is False


def test_rejection_during_outage_does_not_inherit_a_cvedb_score(tmp_path):
    store = StateStore(tmp_path / "s.db")
    item = finding()
    hint = replace(item, applicability=A.NEEDS_REVIEW, reason=CVEDB_ONLY_REASON,
                   vulnerability=Vulnerability(item.vulnerability.cve_id, cvss_score=9.1, cvss_version="3.1"),
                   evidence=(Evidence("shodan_cvedb", "independent_enrichment", "hint"),))
    store.record_scan([QueryResult(item.asset, (hint,), ())])
    rejected = replace(item, applicability=A.NEEDS_REVIEW,
                       vulnerability=Vulnerability(item.vulnerability.cve_id, rejected=True),
                       evidence=(Evidence("nvd", "applicability", "rejected"),))
    store.record_scan([partial_result(rejected)], channels=("mail",))
    event, = store.pending_events("mail")
    vuln = json.loads(event["payload_json"])["vulnerability"]
    assert vuln["rejected"] and vuln["cvss_score"] is None and vuln["cvss_version"] is None
    assert not store.record_scan([QueryResult(item.asset, (rejected,), ())])[1]


@pytest.mark.parametrize("missing", [
    "cvss_score", "cvss_vector", "cvss_version", "cisa_kev", "eu_kev", "rejected",
    "conflicts", "evidence", "role", "details", "source", "bad_entry",
    "bad_conflicts", "bad_evidence", "bad_cve_id",
])
def test_incomplete_historical_rows_do_not_roll_back_other_assets(tmp_path, missing):
    store = StateStore(tmp_path / "s.db")
    item = finding()
    before = replace(item, vulnerability=replace(item.vulnerability, cisa_kev=False),
                     evidence=item.evidence[:1])
    store.record_scan([QueryResult(item.asset, (before,), ())])
    payload, = store.latest_findings()
    if missing == "bad_entry":
        payload["evidence"].append(None)
    elif missing == "bad_cve_id":
        payload["vulnerability"]["cve_id"] = ["invalid"]
    elif missing.startswith("bad_"):
        payload[missing[4:]] = 42
    elif missing in {"role", "details", "source"}:
        del payload["evidence"][0][missing]
    elif missing in payload:
        del payload[missing]
    else:
        del payload["vulnerability"][missing]
    with store.transaction() as db:
        db.execute("UPDATE schema_info SET version=2")
        db.execute("UPDATE current_findings SET payload_json=?", (json.dumps(payload),))
    other = replace(item, asset=replace(item.asset, asset_id="b"))
    assert len(store.record_scan([partial_result(other), partial_result(before)])[1]) == 1
    readable = missing in {"cvss_score", "cvss_vector", "cvss_version", "cisa_kev", "eu_kev"}
    assert len(store.record_scan([partial_result(item)])[1]) == int(readable)
    assert len(store.latest_findings()) == 2
    if not readable:
        assert store.latest_findings()[0]["applicability"] == "needs_review"
        with store.reading() as db:
            assert db.execute("SELECT payload_json FROM current_findings WHERE asset_id='a'").fetchone()[0] == json.dumps(payload)
    store.record_scan([QueryResult(item.asset, (item,), ())])
    assert store.latest_findings()[0]["vulnerability"]["cisa_kev"] is True
    assert store.latest_findings()[0]["vulnerability"]["cve_id"] == item.vulnerability.cve_id


@pytest.mark.parametrize("score", ["bad", True, -2, [], 11])
def test_invalid_previous_score_is_incomparable(tmp_path, score):
    store = StateStore(tmp_path / "s.db")
    item = finding()
    initial = replace(item, vulnerability=replace(item.vulnerability, cvss_version="3.1", cvss_score=score))
    store.record_scan([QueryResult(item.asset, (initial,), ())])
    evidence = Evidence("cve_list", "cna", "test", details={"metrics": [
        {"cvssV3_1": {"version": "3.1", "baseScore": 9}}]})
    current = replace(item, vulnerability=replace(initial.vulnerability, cvss_score=9),
                      evidence=item.evidence + (evidence,))
    assert not store.record_scan([partial_result(current)])[1]
    assert not store.record_scan([partial_result(current)])[1]


@pytest.mark.parametrize("broken", ["{", "null", '{"vulnerability": []}', "asset_id", "empty_id", "version", "aliases", "source_ids"])
def test_unreadable_history_is_isolated_for_review(tmp_path, broken):
    store = StateStore(tmp_path / "s.db")
    item = finding()
    store.record_scan([partial_result(item)])
    if broken in {"asset_id", "empty_id", "version", "aliases", "source_ids"}:
        payload = item.to_dict()
        if broken == "asset_id":
            del payload["asset"][broken]
        elif broken == "empty_id":
            payload["asset"]["asset_id"] = ""
        elif broken == "version":
            payload["asset"][broken] = 42
        else:
            payload["vulnerability"][broken] = [[]]
        broken = json.dumps(payload)
    with store.transaction() as db:
        db.execute("UPDATE current_findings SET payload_json=?", (broken,))
    assert store.latest_findings()[0]["applicability"] == "needs_review"
    other = replace(item, asset=replace(item.asset, asset_id="b"))
    rejected = replace(item, vulnerability=replace(item.vulnerability, rejected=True))
    assert len(store.record_scan([partial_result(other), partial_result(rejected)])[1]) == 1
    assert len(store.latest_findings()) == 2
    assert store.latest_findings()[0]["applicability"] == "needs_review"
    with store.reading() as db:
        assert db.execute("SELECT payload_json FROM current_findings WHERE asset_id='a'").fetchone()[0] == broken
    store.record_scan([QueryResult(item.asset, (item,), (), A.COVERAGE_UNKNOWN)])
    assert store.latest_findings()[0]["applicability"] == "needs_review"
    store.record_scan([QueryResult(item.asset, (item,), ())])
    assert store.latest_findings()[0]["applicability"] == "affected"


@pytest.mark.parametrize("change", [{"version": "2"}, {"product": "Different"}])
def test_outage_alert_uses_the_current_target(tmp_path, change):
    store = StateStore(tmp_path / "s.db")
    item = finding()
    previous = replace(item, vulnerability=replace(item.vulnerability, cisa_kev=False,
                                                   cvss_score=9.8, cvss_version="3.1"), evidence=())
    store.record_scan([QueryResult(item.asset, (previous,), ())])
    asset = replace(item.asset, **change)
    unscored = replace(previous, asset=asset, vulnerability=Vulnerability(item.vulnerability.cve_id, cisa_kev=False))
    assert not store.record_scan([partial_result(unscored)])[1]
    assert store.latest_findings()[0]["asset"] == previous.asset.to_dict()
    complete = replace(previous, asset=asset)
    assert not store.record_scan([QueryResult(asset, (complete,), ())])[1]
    store.record_scan([QueryResult(item.asset, (previous,), ())])
    current = replace(item, asset=asset, applicability=A.NEEDS_REVIEW, confidence="limited", reason="uncertain")
    store.record_scan([partial_result(current)], channels=("teams",))
    event, = store.pending_events("teams")
    saved = json.loads(event["payload_json"])
    assert saved["asset"] == current.asset.to_dict()
    assert saved["applicability"] == "needs_review"
    assert saved["reason"] == current.reason and saved["confidence"] == current.confidence
    assert saved["vulnerability"]["cvss_score"] == 9.8


@pytest.mark.parametrize("score,listed", [(9.1, True), (9.1, False), (7.0, False)])
def test_authoritative_score_replaces_a_cvedb_hint(tmp_path, score, listed):
    store = StateStore(tmp_path / "s.db")
    item = finding()
    hint = replace(item, applicability=A.NEEDS_REVIEW, confidence="limited", reason=CVEDB_ONLY_REASON,
                   vulnerability=Vulnerability(item.vulnerability.cve_id, cvss_score=score, cvss_version="3.1",
                                               cisa_kev=False),
                   evidence=(Evidence("shodan_cvedb", "independent_enrichment", "hint"),))
    store.record_scan([QueryResult(item.asset, (hint,), ())])
    metric = {"cvssData": {"baseScore": 7.0, "version": "3.1"}}
    nvd = Evidence("nvd", "applicability", "test", details={"metrics": {"cvssMetricV31": [metric]}})
    current = replace(item, evidence=(nvd, *item.evidence[1:]) if listed else (nvd,),
                      vulnerability=replace(item.vulnerability, cvss_score=7.0, cvss_version="3.1", cisa_kev=listed))
    store.record_scan([partial_result(current)], channels=("teams",))
    alert, = alert_items(store.pending_events("teams"))
    assert alert.applicability == "needs_review" and alert.cisa_kev is listed and alert.cvss_score == 7.0
    saved, = store.latest_findings()
    assert saved["reason"] != CVEDB_ONLY_REASON and saved["confidence"] == "limited"


@pytest.mark.parametrize("scenario", ["new", "rise", "new_then_rise"])
def test_recovery_adds_missing_evidence_and_negative_catalogue_without_realerting(tmp_path, scenario):
    store = StateStore(tmp_path / "s.db")
    item = finding()
    if scenario != "new":
        before = replace(item, evidence=(), vulnerability=replace(item.vulnerability, cisa_kev=False))
        initial = partial_result(before) if scenario == "new_then_rise" else QueryResult(item.asset, (before,), ())
        store.record_scan([initial])
    partial = partial_result(replace(item, evidence=item.evidence[1:]))
    assert len(store.record_scan([partial], channels=("mail",))[1]) == 1
    if scenario != "new":
        assert not store.record_scan([partial])[1]
    saved, = store.latest_findings()
    event, = store.pending_events("mail")
    assert json.loads(event["payload_json"]) == saved
    assert saved.keys() == item.to_dict().keys() == store.dashboard_snapshot()["findings"][0]["finding"].keys()
    recovered = replace(item, vulnerability=replace(item.vulnerability, eu_kev=False))
    assert not store.record_scan([QueryResult(item.asset, (recovered,), ())])[1]
    assert store.latest_findings() == [json.loads(json.dumps(recovered.to_dict()))]
    # Once complete, a material evidence change must alert again.
    assert len(store.record_scan([QueryResult(item.asset, (replace(recovered, evidence=()),), ())])[1]) == 1


def test_rejection_retains_score_and_does_not_repeat_as_sources_alternate(tmp_path):
    store = StateStore(tmp_path / "s.db")
    item = finding()
    original = replace(item, vulnerability=replace(item.vulnerability, cvss_score=9.8, cvss_version="3.1"))
    store.record_scan([QueryResult(item.asset, (original,), ())])
    rejected = replace(item, applicability=A.NEEDS_REVIEW, vulnerability=replace(item.vulnerability, rejected=True))
    for index, failed in enumerate(("nvd", "euvd", "nvd")):
        evidence = Evidence("cve_list", "cna", "test", details={"state": "REJECTED"})
        current = replace(rejected, evidence=(evidence,) + (item.evidence if index == 1 else ()))
        health = (SourceHealth(failed, HealthStatus.FAILED, utc_now(), "offline"),)
        assert len(store.record_scan([QueryResult(item.asset, (current,), health)])[1]) == int(index == 0)
        saved, = store.latest_findings()
        assert saved["vulnerability"]["rejected"] and saved["vulnerability"]["cvss_score"] == 9.8
        assert len(saved["evidence"]) == 1


@pytest.mark.parametrize("missing", ["health", "evidence", "both", "wrong_id", "wrong_role"])
def test_early_listing_requires_healthy_catalogue_and_matching_evidence(tmp_path, missing):
    store = StateStore(tmp_path / "s.db")
    item = finding()
    previous = replace(item, vulnerability=replace(item.vulnerability, cisa_kev=False), evidence=())
    store.record_scan([QueryResult(item.asset, (previous,), ())])
    if missing in {"evidence", "both"}:
        item = replace(item, evidence=item.evidence[:1])
    elif missing in {"wrong_id", "wrong_role"}:
        listing = replace(item.evidence[1], details={"cveID": "CVE-2026-5678"}) if missing == "wrong_id" else replace(item.evidence[1], role="other")
        item = replace(item, evidence=(listing,))
    result = partial_result(item)
    if missing in {"health", "both"}:
        result = replace(result, source_health=result.source_health[:1])
    assert not store.record_scan([result])[1]
    assert store.latest_findings()[0]["vulnerability"]["cisa_kev"] is False


def test_listing_replaces_stale_evidence_without_removing_other_positive(tmp_path):
    store = StateStore(tmp_path / "s.db")
    item = finding()
    stale = Evidence("eu_kev", "known_exploitation", "old")
    current = replace(stale, statement="listed")
    previous = replace(item, evidence=item.evidence + (stale,))
    store.record_scan([QueryResult(item.asset, (previous,), ())])
    changed = replace(item, vulnerability=replace(item.vulnerability, cisa_kev=False, eu_kev=True),
                      evidence=(current,))
    assert len(store.record_scan([partial_result(changed)])[1]) == 1
    saved, = store.latest_findings()
    assert saved["vulnerability"]["cisa_kev"] and saved["vulnerability"]["eu_kev"]
    assert [e["statement"] for e in saved["evidence"] if e["source"] == "eu_kev"] == ["listed"]


def test_incomplete_refresh_still_records_new_and_rejected_findings(tmp_path):
    store = StateStore(tmp_path / "s.db")
    item = finding()
    health = (SourceHealth("euvd", HealthStatus.DEGRADED, utc_now(), "incomplete"),)
    rejected = replace(item, vulnerability=replace(item.vulnerability, rejected=True),
                       applicability=A.NEEDS_REVIEW)
    for current in (item, rejected, rejected):
        store.record_scan([QueryResult(item.asset, (current,), health)])
    assert [row["event_type"] for row in store.history()] == ["changed", "new"]
    assert store.latest_findings()[0]["vulnerability"]["rejected"]


def test_truncated_search_can_supply_a_score_but_failed_lookup_cannot(tmp_path):
    store = StateStore(tmp_path / "s.db")
    item = finding()
    store.record_scan([QueryResult(item.asset, (item,), ())])
    for status, score, expected in ((HealthStatus.FAILED, 10, 0), (HealthStatus.DEGRADED, 7, 1),
                                    (HealthStatus.DEGRADED, 9, 1), (HealthStatus.OK, 9, 0)):
        metric = {"cvssData": {"baseScore": score, "version": "3.1"}}
        evidence = Evidence("nvd", "applicability_and_enrichment", "test",
                            details={"metrics": {"cvssMetricV31": [metric]}})
        current = replace(item, evidence=item.evidence + (evidence,),
                          vulnerability=replace(item.vulnerability, cvss_version="3.1", cvss_score=score))
        health = (SourceHealth("nvd", status, utc_now(), "test"),)
        assert len(store.record_scan([QueryResult(item.asset, (current,), health)])[1]) == expected
        if status == HealthStatus.DEGRADED:
            saved, = store.latest_findings()
            assert saved["vulnerability"]["cvss_score"] == score
            assert len(saved["evidence"]) == len(item.evidence) + 1


def test_failed_metric_cannot_mask_a_comparable_rise(tmp_path):
    store = StateStore(tmp_path / "s.db")
    item = finding()
    initial = replace(item, vulnerability=replace(item.vulnerability, cvss_version="3.1", cvss_score=6))
    store.record_scan([QueryResult(item.asset, (initial,), ())])
    failed = Evidence("euvd", "independent_enrichment", "stale", details={
        "cvss": {"baseScoreVersion": "3.1", "baseScore": 9.0}})
    official = Evidence("cve_list", "cna", "test", details={"metrics": [
        {"cvssV4_0": {"version": "4.0", "baseScore": 9.3}},
        {"cvssV3_1": {"version": "3.1", "baseScore": 8.8}}]})
    current = replace(item, vulnerability=replace(item.vulnerability, cvss_version="4.0", cvss_score=9.3),
                      evidence=(failed, official))
    assert len(store.record_scan([partial_result(current)])[1]) == 1
    assert store.latest_findings()[0]["vulnerability"]["cvss_score"] == 8.8


@pytest.mark.parametrize("accepted_teams,accepted_email", [(True, True), (True, False), (False, True), (False, False)])
def test_independent_delivery_outcomes_and_retry(tmp_path, accepted_teams, accepted_email):
    store = StateStore(tmp_path / "s.db"); item = finding()
    _, ids = store.record_scan([QueryResult(item.asset, (item,), ())], channels=("teams", "email"))
    for channel, accepted in (("teams", accepted_teams), ("email", accepted_email)):
        store.mark_delivery(channel, ids, accepted=accepted)
        assert bool(store.pending_events(channel)) is not accepted
    _, events = store.record_scan([QueryResult(item.asset, (item,), ())], channels=("teams", "email"))
    assert not events


def test_failed_run_is_recorded_and_latest_health_exposes_failure(tmp_path):
    from cvebeacon.cli import _source_status
    store = StateStore(tmp_path / "s.db"); item = finding()
    store.record_scan([QueryResult(item.asset, (item,), ())])
    health = (SourceHealth("euvd", HealthStatus.FAILED, utc_now(), "offline"),)
    run_id, _ = store.record_scan([QueryResult(item.asset, (), health, A.COVERAGE_UNKNOWN)])
    with closing(store._connect()) as db:
        assert db.execute("SELECT status FROM runs WHERE run_id=?", (run_id,)).fetchone()[0] == "failed"
    assert _source_status(store)[0]["status"] == "failed"


def test_busy_database_fails_without_committing_a_run(tmp_path, monkeypatch):
    store = StateStore(tmp_path / "s.db"); store.initialize()
    original = store._connect
    def impatient():
        db = original(); db.execute("PRAGMA busy_timeout=1"); return db
    monkeypatch.setattr(store, "_connect", impatient)
    with closing(original()) as lock:
        lock.execute("BEGIN IMMEDIATE")
        with pytest.raises(StateError, match="locked"):
            store.record_scan([QueryResult(finding().asset, (), ())])
        lock.rollback()
    with closing(original()) as db:
        assert db.execute("SELECT count(*) FROM runs").fetchone()[0] == 0


def test_unsupported_schema_initialization_rolls_back_new_tables(tmp_path):
    path = tmp_path / "s.db"
    with closing(sqlite3.connect(path)) as db:
        db.execute("CREATE TABLE schema_info(version INTEGER)")
        db.execute("INSERT INTO schema_info VALUES (999)"); db.commit()
    with pytest.raises(StateError, match="unsupported"):
        StateStore(path).initialize()
    with closing(sqlite3.connect(path)) as db:
        assert [r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")] == ["schema_info"]
