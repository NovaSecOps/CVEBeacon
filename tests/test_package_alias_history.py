"""Package advisories may stop naming each other between scans."""

from dataclasses import replace
from datetime import datetime, timezone
import json
import random

import pytest

from cvebeacon import cli
from cvebeacon.clients import affected_clients
from cvebeacon.errors import SourceError
from cvebeacon.models import Applicability as A, Asset, Evidence, Finding, HealthStatus, QueryResult, SourceHealth, Vulnerability
from cvebeacon.sources.osv import OSVResult
from cvebeacon.state import StateStore, _payload_fingerprint
from test_osv import record
from test_package_engine import engine, package, risk_sources


X, Y = "CVE-2026-1001", "CVE-2026-1002"
OLD = package()
NEW = replace(OLD, purl="pkg:pypi/example@1.1.0", version="1.1.0")


def advisory(identifier, *aliases, **fields):
    return record(id=identifier, aliases=list(aliases), **fields)


def scan(query, store, assets, records):
    query.osv.query_many = lambda targets: {
        target.target_key: OSVResult(tuple(records[target.product])) for target in targets
    }
    query.osv.record = lambda identifier: pytest.fail(f"unexpected refresh of {identifier}")
    results = query.scan(assets, known_findings=store.latest_findings())
    _, events = store.record_scan(results, channels=("email",))
    return results, events


LINKED = [advisory("OSV-A", "OSV-B")]
PAIR = [advisory("OSV-A"), advisory("OSV-B")]
SHARED = [advisory("OSV-A", X), advisory("OSV-B", X)]
SEPARATE = [advisory("OSV-A", X), advisory("OSV-B", Y)]


@pytest.mark.parametrize("steps", [
    [(OLD, LINKED), (NEW, PAIR), (NEW, PAIR), (NEW, LINKED + PAIR[1:]), (NEW, PAIR)],
    [(OLD, LINKED), (OLD, PAIR)],
    [(OLD, SHARED[:1]), (NEW, [PAIR[0], SHARED[1]])],
    [(OLD, SHARED), (NEW, SHARED), (NEW, [SHARED[0], PAIR[1]])],
    [(OLD, [advisory("OSV-A", X, Y)]), (NEW, [advisory("OSV-B", X), advisory("OSV-C", Y)])],
    [(OLD, SEPARATE), (NEW, SEPARATE + [advisory("OSV-C", X, Y)])],
    [(OLD, LINKED), (NEW, PAIR[:1]), (NEW, PAIR)],
], ids=["restore", "same-version", "moved-cve", "shared-cve", "two-cves", "bridge", "index-only"])
def test_alias_history_preserves_evidence_and_events(tmp_path, steps):
    store = StateStore(tmp_path / "state.db")
    with engine(tmp_path) as query:
        for index, (asset, records) in enumerate(steps):
            results, events = scan(query, store, [asset], {"example": records})
            if not index:
                initial = events
                assert len(initial) == (2 if records == SEPARATE else 1)
                continue
            assert events == []
            finding, = results[0].findings
            assert finding.applicability == A.AFFECTED
            assert set(finding.vulnerability.source_ids) == {row["id"] for row in records}
            assert {item.details["id"]: item.details["aliases"] for item in finding.evidence} == {
                row["id"]: row["aliases"] for row in records
            }
            assert len(store.latest_findings()) == 1
        assert [row["event_id"] for row in store.pending_events("email")] == initial
        assert len(store.history(cve_id=records[-1]["id"])) == len(initial)


@pytest.mark.parametrize("change", ["withdrawn", "excluded", "unknown", "score", "listed", "excluded-listed"])
def test_split_keeps_positive_evidence_and_material_changes(tmp_path, change):
    store = StateStore(tmp_path / "state.db")
    with engine(tmp_path) as query:
        query.config = replace(query.config, sources=replace(
            query.config.sources, nvd_enabled=True, cisa_kev_enabled=True))
        scores = {X: 4.0, Y: 3.0}
        catalog = {}
        query.kev.cisa = lambda: catalog
        query.nvd.by_id = lambda identifier: [(
            Vulnerability(identifier, cvss_score=scores[identifier]),
            Evidence("nvd", "cve_enrichment", identifier))]
        _, initial = scan(query, store, [OLD], {"example": [advisory("OSV-A", X, Y)]})
        store.mark_delivery("email", initial, accepted=True)
        fields = {}
        if change == "withdrawn":
            fields["withdrawn"] = "2026-09-21T00:00:00Z"
        if change == "unknown":
            fields["name"] = "unrelated"
        if "excluded" in change:
            fields["events"] = [{"introduced": "0"}, {"fixed": "1.1.0"}]
        if change == "score":
            scores[Y] = 9.8
        if "listed" in change:
            catalog[Y] = Evidence("cisa_kev", "known_exploitation", Y)
        records = [advisory("OSV-A", X), advisory("OSV-B", Y, **fields)]
        for index in range(3):
            records.reverse()
            results, events = scan(query, store, [NEW], {"example": records})
            assert len(events) == (1 if index == 0 else 0)
            finding, = results[0].findings
            assert finding.applicability == A.AFFECTED
            assert finding.vulnerability.rejected == (change == "withdrawn")
            assert finding.vulnerability.cvss_score == max(scores.values())
            assert finding.vulnerability.cisa_kev == bool(catalog)
            assert {e.statement for e in finding.evidence if e.source == "nvd"} == {X, Y}
            if fields:
                assert results[0].coverage == A.NEEDS_REVIEW
                assert finding.conflicts or finding.vulnerability.rejected
            saved, = store.latest_findings()
            assert saved["applicability"] == "affected"
            assert saved["vulnerability"]["cvss_score"] == max(scores.values())
            assert saved["vulnerability"]["cisa_kev"] == bool(catalog)
        pending, = store.pending_events("email")
        assert pending["event_type"] == "changed"
        assert len(store.history(cve_id=Y)) == 2


@pytest.mark.parametrize("records", [PAIR, PAIR[:1]], ids=["split", "one-answer"])
def test_index_links_do_not_request_absent_records_or_cves(tmp_path, records):
    store = StateStore(tmp_path / "state.db")
    with engine(tmp_path) as query:
        scan(query, store, [OLD], {"example": [advisory("OSV-C", "OSV-A", "OSV-B", X)]})
        query.config = replace(query.config, sources=replace(query.config.sources, nvd_enabled=True))
        query.nvd.by_id = lambda identifier: pytest.fail(f"unexpected lookup of {identifier}")
        for _ in range(3):
            results, events = scan(query, store, [NEW], {"example": records})
            finding, = results[0].findings
            assert finding.vulnerability.identifiers == tuple(row["id"] for row in records)
            assert events == []


@pytest.mark.parametrize("asset", [OLD, NEW], ids=["same-version", "upgrade"])
def test_split_unknown_identity_prevents_exclusion(tmp_path, asset):
    store = StateStore(tmp_path / "state.db")
    with engine(tmp_path) as query:
        scan(query, store, [OLD], {"example": LINKED})
        records = [advisory("OSV-A", events=[{"introduced": "0"}, {"fixed": asset.version}]),
                   advisory("OSV-B", name="unrelated")]
        for index in range(3):
            results, events = scan(query, store, [asset], {"example": records})
            assert len(events) == (1 if index == 0 else 0)
            finding, = results[0].findings
            assert finding.applicability == results[0].coverage == A.NEEDS_REVIEW


def test_split_preserves_same_target_cve_eligibility_on_replay(tmp_path):
    store = StateStore(tmp_path / "state.db")
    with engine(tmp_path) as query:
        scan(query, store, [OLD], {"example": LINKED})
        query.config = replace(query.config, sources=replace(query.config.sources, nvd_enabled=True))
        query.nvd.by_id = lambda identifier: [(
            Vulnerability(identifier, cvss_score=9.0), Evidence("nvd", "cve_enrichment", identifier))]
        _, changed = scan(query, store, [NEW], {"example": SHARED[:1]})
        assert len(changed) == 1
        for _ in range(3):
            results, events = scan(query, store, [NEW], {"example": PAIR})
            assert events == []
            finding, = results[0].findings
            assert (finding.vulnerability.cve_id, finding.vulnerability.cvss_score) == (X, 9.0)


def test_stored_groups_cannot_introduce_an_unobserved_cve(tmp_path):
    store = StateStore(tmp_path / "state.db")
    with engine(tmp_path) as query:
        scan(query, store, [OLD], {"example": LINKED})
        scan(query, store, [NEW], {"example": PAIR})
    with store.transaction() as db:
        db.execute("UPDATE current_findings SET payload_json=json_insert(payload_json, "
                   "'$.package_groups[0][#]', ?)", (X,))
    unreadable = {}
    saved, = store.latest_findings(unreadable=unreadable)
    assert saved["applicability"] == A.NEEDS_REVIEW and "stored finding" in saved["reason"]
    assert unreadable == {OLD.asset_id: {"OSV-A", "OSV-B"}}
    assert X not in str(saved) and "package_groups" not in saved
    # The saved link alone keeps the two records together, so the asset can still be scanned.
    assert set(saved["stored_aliases"]) == {"OSV-A", "OSV-B"}
    with engine(tmp_path) as query:
        results, events = scan(query, store, [NEW], {"example": PAIR})
        assert len(results[0].findings) == 1
    healed, = store.latest_findings()
    assert healed["applicability"] == A.AFFECTED and "stored finding" not in healed["reason"]


@pytest.mark.parametrize("listed", [False, True])
def test_partial_refresh_of_split_advisories_keeps_each_groups_aliases(tmp_path, listed):
    store = StateStore(tmp_path / "state.db")
    with engine(tmp_path) as query:
        risk_sources(query)
        scan(query, store, [OLD], {"example": LINKED})
        scan(query, store, [NEW], {"example": SEPARATE})
    added = "CVE-2026-1003"
    records = [advisory("OSV-A", X, added), SEPARATE[1]]
    with engine(tmp_path, records, error="incomplete") as query:
        risk_sources(query, eu=[added] if listed else [])
        partial = query.scan([NEW], known_findings=store.latest_findings())
        assert len(store.record_scan(partial)[1]) == int(listed)
    saved, = store.latest_findings()
    assert saved["applicability"] == A.AFFECTED
    assert {frozenset(group) for group in saved["package_groups"]} == {
        frozenset({"OSV-A", X, added}), frozenset({"OSV-B", Y})}
    with engine(tmp_path, PAIR) as query:
        risk_sources(query, eu=[added])
        recovered = query.scan([NEW], known_findings=[saved])
        assert len(store.record_scan(recovered)[1]) == int(not listed)
    saved, = store.latest_findings()
    assert saved["vulnerability"]["eu_kev"] is True


@pytest.mark.parametrize("second_cve", [False, True])
def test_withdrawal_during_partial_refresh_preserves_separate_sources(tmp_path, second_cve):
    store = StateStore(tmp_path / "state.db")
    initial = [advisory("OSV-A", "OSV-B", "OSV-C")]
    separate = [SEPARATE[0], SEPARATE[1] if second_cve else PAIR[1], advisory("OSV-C")]
    with engine(tmp_path) as query:
        scan(query, store, [OLD], {"example": initial})
        scan(query, store, [NEW], {"example": separate})

    def unavailable(identifier):
        assert identifier == "OSV-C"
        raise SourceError("osv", "record unavailable")

    partial = [dict(separate[0], withdrawn="2026-09-21T00:00:00Z"), separate[1]]
    with engine(tmp_path, partial) as query:
        query.osv.record = unavailable
        current = query.scan([NEW], known_findings=store.latest_findings())
        assert len(store.record_scan(current)[1]) == 1
    unreadable = {}
    saved, = store.latest_findings(unreadable=unreadable)
    assert not unreadable and saved["vulnerability"]["rejected"]
    assert saved["vulnerability"]["source_ids"] == ["OSV-A", "OSV-B", "OSV-C"]
    assert {frozenset(group) for group in saved["package_groups"]} == {
        frozenset([item["id"], *item["aliases"]]) for item in separate}


def test_partial_withdrawal_on_new_version_does_not_refresh_old_sources(tmp_path):
    store = StateStore(tmp_path / "state.db")
    with engine(tmp_path) as query:
        scan(query, store, [OLD], {"example": SHARED})
    withdrawn = [dict(SHARED[0], withdrawn="2026-09-21T00:00:00Z")]
    with engine(tmp_path, withdrawn, error="incomplete") as query:
        result = query.scan([NEW], known_findings=store.latest_findings())
        assert len(store.record_scan(result)[1]) == 1
    with engine(tmp_path) as query:
        scan(query, store, [NEW], {"example": withdrawn})


def test_lowercase_alias_keeps_confirmed_listing_during_outage(tmp_path):
    store = StateStore(tmp_path / "state.db")
    records = [advisory("OSV-A", X.lower())]
    with engine(tmp_path, records) as query:
        risk_sources(query)
        store.record_scan(query.scan([OLD]))
    with engine(tmp_path, records, error="incomplete") as query:
        risk_sources(query, cisa=[X])
        result, = query.scan([OLD], known_findings=store.latest_findings())
        assert result.findings[0].vulnerability.cisa_kev is True
        assert len(store.record_scan([result])[1]) == 1
        assert not store.record_scan([result])[1]
    saved, = store.latest_findings()
    assert saved["vulnerability"]["cisa_kev"] is True and saved["vulnerability"]["cve_id"] == X.lower()


@pytest.mark.parametrize("risk", [{"scores": {X: 9.0}}, {"cisa": [X]}, {"eu": [X]}])
def test_incomplete_osv_answer_is_no_news_for_an_excluded_advisory(tmp_path, risk):
    store = StateStore(tmp_path / "state.db")
    records = [advisory("OSV-A", X), advisory("OSV-B", Y)]
    fixed = replace(OLD, purl="pkg:pypi/example@9.0.0", version="9.0.0")
    for error, first in ((None, 2), ("one record unavailable", 0), (None, 0), ("one record unavailable", 0), (None, 0)):
        with engine(tmp_path, records, error) as query:
            risk_sources(query, **risk)
            result, = query.scan([fixed], known_findings=store.latest_findings())
            _, events = store.record_scan([result])
        assert len(events) == first
        assert {item["applicability"] for item in store.latest_findings()} == {A.NOT_AFFECTED}


def test_unrelated_osv_failure_does_not_create_a_dispute_between_split_records(tmp_path):
    store = StateStore(tmp_path / "state.db")
    with engine(tmp_path) as query:
        scan(query, store, [OLD], {"example": LINKED})
        scan(query, store, [NEW], {"example": SEPARATE})
    with engine(tmp_path, SEPARATE, error="unrelated record unavailable") as query:
        partial, = query.scan([NEW], known_findings=store.latest_findings())
        assert partial.coverage == A.COVERAGE_UNKNOWN
        finding, = partial.findings
        assert not finding.conflicts and finding.applicability == A.AFFECTED
        run, events = store.record_scan([partial])
        assert not events
    with store.reading() as db:
        assert not db.execute("SELECT 1 FROM review_changes WHERE asset_id=? AND run_id=?",
                              (NEW.asset_id, run)).fetchone()


def test_partial_upgrade_does_not_carry_obsolete_aliases_to_the_new_version(tmp_path):
    store = StateStore(tmp_path / "state.db")
    with engine(tmp_path) as query:
        risk_sources(query)
        scan(query, store, [OLD], {"example": [advisory("OSV-A", X, Y)]})
    with engine(tmp_path, [advisory("OSV-A", X)], error="incomplete") as query:
        risk_sources(query, eu=[X])
        assert len(store.record_scan(query.scan([NEW], known_findings=store.latest_findings()))[1]) == 1
    with engine(tmp_path, [advisory("OSV-A", X)]) as query:
        risk_sources(query, eu=[X])
        current, = query.scan([NEW], known_findings=store.latest_findings())
        assert set(current.cves) == {X}
        assert not store.record_scan([current])[1]


def test_transitive_split_joins_both_saved_groups_without_reviving_old_ids(tmp_path):
    store = StateStore(tmp_path / "state.db")
    with engine(tmp_path) as query:
        first = [advisory("OSV-A", "OSV-B", X), advisory("OSV-C", "OSV-D", Y)]
        _, initial = scan(query, store, [OLD], {"example": first})
        records = [advisory("OSV-A"), advisory("OSV-B", "OSV-C"), advisory("OSV-D")]
        for _ in range(3):
            results, events = scan(query, store, [NEW], {"example": records})
            assert not events
            finding, = results[0].findings
            assert finding.vulnerability.source_ids == ("OSV-A", "OSV-B", "OSV-D")
            assert finding.vulnerability.cve_id is None
        assert len(store.latest_findings()) == 1
        assert len(store.history(cve_id=Y)) == len(initial) == 2


@pytest.mark.parametrize("reverse", [False, True])
def test_aliases_are_local_even_when_assets_share_a_target_or_client(tmp_path, reverse):
    store = StateStore(tmp_path / "state.db")
    upgraded = replace(NEW, client="One")
    twin = replace(NEW, asset_id="b", client="Two")
    other = Asset("c", ecosystem="PyPI", product="other", version="1.1.0", client="One")
    assets = [upgraded, twin, other]
    if reverse:
        assets.reverse()
    with engine(tmp_path) as query:
        scan(query, store, [OLD], {"example": [advisory("OSV-A", X, Y)]})
        for index in range(3):
            results, events = scan(query, store, assets, {
                "example": SEPARATE, "other": [advisory("OSV-D", X, name="other")]})
            assert len(events) == (3 if not index else 0)
            assert {r.asset.asset_id: len(r.findings) for r in results} == {"a": 1, "b": 2, "c": 1}
    impacts = affected_clients(store.path, [X, Y])
    assert {item.name: item.assets for item in impacts[X]} == {"One": 2, "Two": 1}
    assert {item.name: item.assets for item in impacts[Y]} == {"One": 1, "Two": 1}


def test_retry_with_failed_attempt_and_unchanged_baseline(tmp_path):
    store = StateStore(tmp_path / "state.db")
    with engine(tmp_path) as query:
        _, initial = scan(query, store, [OLD], {"example": LINKED})
        failed = store.start_scan()
        store.finish_scan(failed, successful=False)
    with engine(tmp_path) as query:
        results, events = scan(query, StateStore(store.path), [NEW], {"example": PAIR})
        assert events == []
        assert len(results[0].findings) == 1
    assert [row["event_id"] for row in store.pending_events("email")] == initial
    with store.reading() as db:
        assert db.execute("SELECT COUNT(*) FROM runs").fetchone()[0] == 2
        assert db.execute("SELECT status FROM scan_attempts WHERE attempt_id=?", (failed,)).fetchone()[0] == "failed"


def test_index_still_applies_after_a_product_observation(tmp_path):
    store = StateStore(tmp_path / "state.db")
    with engine(tmp_path) as query:
        scan(query, store, [OLD], {"example": [advisory("OSV-A", "OSV-B", X)]})
        query.config = replace(query.config, sources=replace(query.config.sources, euvd_enabled=True))
        query.euvd.search = lambda *a, **kw: [(Vulnerability(X), Evidence("euvd", "enrichment", X))]
        scan(query, store, [Asset(OLD.asset_id, "Example", "Suite", "1")], {})
        results, events = scan(query, store, [NEW], {"example": PAIR})
        assert len(results[0].findings) == len(events) == 1


def test_package_changed_to_a_product_keeps_its_cves_apart(tmp_path):
    # One package advisory named both CVEs. The product has two findings.
    store = StateStore(tmp_path / "state.db")
    product = Asset(OLD.asset_id, "Example", "Suite", "1")
    Z = "CVE-2026-1003"
    with engine(tmp_path) as query:
        scan(query, store, [OLD], {"example": [advisory("OSV-A", X, Y)]})
        query.config = replace(query.config, sources=replace(query.config.sources, euvd_enabled=True))
        found = [X, Y]
        query.euvd.search = lambda *a, **kw: [(Vulnerability(cve), Evidence("euvd", "enrichment", cve))
                                             for cve in found]
        assert len(scan(query, store, [product], {})[1]) == 2
        assert scan(query, store, [product], {})[1] == []
        found.append(Z)
        assert len(scan(query, store, [product], {})[1]) == 1
        current = {row["vulnerability"]["cve_id"] for row in store.latest_findings()
                   if row["asset"]["product"] == "Suite"}
        assert current == {X, Y, Z}
        # The same asset ID can become the package again.
        results, events = scan(query, store, [OLD], {"example": [advisory("OSV-A", X, Y)]})
        assert len(results[0].findings) == 1 and len(events) <= 1
        assert scan(query, store, [OLD], {"example": [advisory("OSV-A", X, Y)]})[1] == []


@pytest.mark.parametrize("name", ["OSV-A", X])
def test_second_cve_of_a_former_package_is_found_later(tmp_path, name):
    store = StateStore(tmp_path / "state.db")
    product = Asset(OLD.asset_id, "Example", "Suite", "1")

    def saved(*names):
        with store.reading() as db:
            return [tuple(row) for row in db.execute(
                "SELECT identifier,advisory_id FROM scan_findings WHERE run_id=(SELECT run_id FROM runs"
                " ORDER BY rowid DESC LIMIT 1) AND identifier IN (?,?) ORDER BY 1", names)]

    with engine(tmp_path) as query:
        scan(query, store, [OLD], {"example": [advisory(name, *({X, Y} - {name}))]})
        query.config = replace(query.config, sources=replace(query.config.sources, euvd_enabled=True))
        found = [X]
        query.euvd.search = lambda *a, **kw: [(Vulnerability(cve), Evidence("euvd", "enrichment", cve))
                                             for cve in found]
        scan(query, store, [product], {})
        assert saved(X, Y) == [(X, X)]
        found.append(Y)
        assert len(scan(query, store, [product], {})[1]) == 1
        assert scan(query, store, [product], {})[1] == []
        assert saved(X, Y) == [(X, X), (Y, Y)]


def save(store, asset, *items, health=()):
    findings = tuple(Finding(asset, item, A.AFFECTED, "high", "test") for item in items)
    return len(store.record_scan([QueryResult(asset, findings, health)], channels=("email",))[1])


def test_incomplete_product_scan_keeps_every_cve_of_a_former_package(tmp_path):
    # The advisory was saved before it named the CVEs, so only the links join them.
    store = StateStore(tmp_path / "state.db")
    commit = Asset(OLD.asset_id, "", "example", "", commit="a" * 40)
    product = Asset(OLD.asset_id, "Example", "Suite", "1")
    alone = Vulnerability(advisory_id="GHSA-aaaa-bbbb-cccc")
    save(store, OLD, alone)
    save(store, OLD, replace(alone, aliases=(X, Y)))
    save(store, commit, alone)
    partial = (SourceHealth("euvd", HealthStatus.DEGRADED, datetime.now(timezone.utc), "partial"),)
    items = [Vulnerability(cve) for cve in (X, Y, "CVE-2026-1003")]
    assert save(store, product, *items, health=partial) == 3
    assert save(store, product, *items, health=partial) == 0


@pytest.mark.parametrize("name", ["GHSA-aaaa-bbbb-cccc", X])
@pytest.mark.parametrize("reverse", [False, True])
def test_product_finding_saved_under_another_name_keeps_its_history(tmp_path, name, reverse):
    # Earlier versions saved the second CVE under the first name of the package advisory.
    store = StateStore(tmp_path / "state.db")
    product = Asset(OLD.asset_id, "Example", "Suite", "1")
    save(store, product, Vulnerability(Y, cvss_score=9.8))
    with store.transaction() as db:
        payload = json.loads(db.execute("SELECT payload_json FROM current_findings").fetchone()[0])
        payload["vulnerability"]["advisory_id"] = name
        db.execute("UPDATE current_findings SET cve_id=?,payload_json=?,fingerprint=?",
                   (name, json.dumps(payload), _payload_fingerprint(payload)))
        db.execute("DELETE FROM advisory_aliases")
        db.executemany("INSERT INTO advisory_aliases VALUES (?,?,?)",
                       [(product.asset_id, alias, name) for alias in {name, X, Y}])
        db.execute("UPDATE current_findings SET first_seen='2026-01-01T00:00:00+00:00'")
    assert save(store, product, Vulnerability(Y, cvss_score=9.8)) == 0
    items = [Vulnerability(X), Vulnerability(Y, cvss_score=9.8)]
    assert save(store, product, *(reversed(items) if reverse else items)) == 1
    assert {row["vulnerability"]["cve_id"] for row in store.latest_findings()} == {X, Y}
    with store.reading() as db:
        seen = dict(db.execute("SELECT json_extract(payload_json,'$.vulnerability.cve_id'),first_seen FROM current_findings"))
    assert len(seen) == 2 and seen[Y].startswith("2026-01-01")


def test_product_finding_replaces_its_hidden_older_row(tmp_path):
    # Product, package and product again: an earlier version updated the first name only.
    store = StateStore(tmp_path / "state.db")
    product = Asset(OLD.asset_id, "Example", "Suite", "1")
    save(store, product, Vulnerability(X), Vulnerability(Y, cvss_score=3.1))
    with store.transaction() as db:
        payload = json.loads(db.execute("SELECT payload_json FROM current_findings WHERE cve_id=?", (Y,)).fetchone()[0])
        payload["vulnerability"].update(advisory_id=X, cvss_score=9.8)
        db.execute("UPDATE current_findings SET payload_json=?,fingerprint=?,first_seen='2026-02-01T00:00:00+00:00' WHERE cve_id=?",
                   (json.dumps(payload), _payload_fingerprint(payload), X))
        db.execute("UPDATE current_findings SET first_seen='2026-01-01T00:00:00+00:00' WHERE cve_id=?", (Y,))
        db.execute("UPDATE advisory_aliases SET primary_id=? WHERE alias=?", (X, Y))
    assert save(store, product, Vulnerability(Y, cvss_score=9.8)) == 0
    with store.reading() as db:
        rows = db.execute("SELECT cve_id,first_seen,json_extract(payload_json,'$.vulnerability.cvss_score') FROM current_findings").fetchall()
    assert [tuple(row) for row in rows] == [(Y, "2026-01-01T00:00:00+00:00", 9.8)]
    assert save(store, product, Vulnerability(Y, cvss_score=3.1)) == 1


def test_history_finds_a_cve_by_the_names_saved_with_the_scan(tmp_path):
    store = StateStore(tmp_path / "state.db")
    product = Asset(OLD.asset_id, "Example", "Suite", "1")
    save(store, OLD, Vulnerability(advisory_id="GHSA-aaaa-bbbb-cccc", aliases=(X, Y)))
    save(store, product, Vulnerability(X), Vulnerability(Y))
    assert [row["cve_id"] for row in store.history(cve_id=Y)] == [Y, "GHSA-aaaa-bbbb-cccc"]
    assert [row["cve_id"] for row in store.history(cve_id=X)] == [X, "GHSA-aaaa-bbbb-cccc"]


def test_product_keeps_its_finding_when_a_source_adds_and_drops_the_cve(tmp_path):
    store = StateStore(tmp_path / "state.db")
    product = Asset("p", "Example", "Suite", "1")
    named = Vulnerability(advisory_id="EUVD-2026-1")
    both = replace(named, cve_id=X)
    events = []
    for item in (named, both, Vulnerability(X), both):
        finding = Finding(product, item, A.AFFECTED, "high", "test")
        events.append(len(store.record_scan([QueryResult(product, (finding,), ())])[1]))
    assert events[0] == 1 and len(store.latest_findings()) == 1
    with store.reading() as db:
        assert {row[0] for row in db.execute("SELECT DISTINCT cve_id FROM events")} == {"EUVD-2026-1"}


def test_scan_isolates_an_unexpected_collision_and_reports_incomplete_coverage(tmp_path, monkeypatch):
    # Without the stored links the package query cannot join the two advisories.
    with engine(tmp_path) as query:
        config = query.config
        store = StateStore(config.database_path)
        scan(query, store, [OLD], {"example": LINKED})
        before = store.latest_findings()[0]
        other = replace(NEW, asset_id="other", purl="pkg:pypi/other@1.1.0", product="other")
        records = {"example": PAIR, "other": [advisory("OSV-D", name="other")]}
        query.osv.query_many = lambda targets: {a.target_key: OSVResult(tuple(records[a.product])) for a in targets}
        monkeypatch.setattr(cli.StateStore, "latest_findings", lambda self, *, unreadable: [])
        monkeypatch.setattr(cli, "_load_inventory", lambda *a, **kw: [other, NEW])
        monkeypatch.setattr(cli, "QueryEngine", lambda config: query)
        report = tmp_path / "report.json"
        monkeypatch.setattr(cli, "_report_path", lambda *a: report)
        assert cli._run_scan(config, report="json") == 4
    monkeypatch.undo()
    assert store.latest_findings()[0] == before
    assert len(store.history(asset_id="other")) == 1
    assert len(store.history(asset_id=OLD.asset_id)) == 1
    healthy, limited = json.loads(report.read_text(encoding="utf-8"))
    assert healthy["coverage"] is None
    assert limited["coverage"] == "coverage_unknown" and "alias" in limited["coverage_reason"]
    assert len(limited["findings"]) == 2
    with store.reading() as db:
        run = db.execute("SELECT * FROM runs ORDER BY rowid DESC LIMIT 1").fetchone()
        assert (run["status"], run["asset_count"], run["coverage_unknown_count"]) == ("failed", 2, 1)


def test_random_damaged_links_keep_independent_findings_and_new_records(tmp_path):
    randomizer = random.Random(731)
    with engine(tmp_path) as query:
        for index in range(12):
            store = StateStore(tmp_path / f"state-{index}.db")
            # Establish disjoint alias sets, then remove all links from fresh records.
            groups = [tuple(f"OSV-{i}-{j}" for j in range(randomizer.randint(2, 4)))
                      for i in range(randomizer.randint(2, 5))]
            initial = [advisory(*names) for names in groups]
            scan(query, store, [OLD], {"example": initial})
            for step in range(5):
                damaged = randomizer.choice([names for names in groups if len(names) > 1])
                with store.transaction() as db:
                    db.execute("UPDATE current_findings SET payload_json='{' WHERE cve_id=?", (damaged[0],))
                unreadable = {}
                store.latest_findings(unreadable=unreadable)
                assert unreadable == {OLD.asset_id: set(damaged)}
                groups.append((f"NEW-{step}",))
                records = [advisory(name) for names in groups for name in names]
                randomizer.shuffle(records)
                asset = randomizer.choice([OLD, NEW])
                results, events = scan(query, store, [asset], {"example": records})
                expected = {frozenset(names) for names in groups}
                assert {frozenset(f.vulnerability.source_ids) for f in results[0].findings} == expected
                saved = store.latest_findings()
                assert len(saved) == len(groups)
                assert {frozenset(f["vulnerability"]["source_ids"]) for f in saved} == expected
                assert all(f["applicability"] == A.AFFECTED and f["asset"]["version"] == asset.version
                           for f in saved)
                assert any(e["event_id"] in events and e["event_type"] == "new"
                           for e in store.history(cve_id=f"NEW-{step}"))
                assert not scan(query, store, [asset], {"example": records})[1]
