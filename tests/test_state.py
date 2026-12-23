from __future__ import annotations

from dataclasses import asdict as std_asdict
from dataclasses import replace
from datetime import date, datetime, timezone
from contextlib import closing
import json
import sqlite3

import cvebeacon.models as models
import pytest

from cvebeacon.errors import StateError
from cvebeacon.models import Applicability, Asset, Evidence, Finding, HealthStatus, QueryResult, SourceHealth, Vulnerability
from cvebeacon.state import StateStore, material_fingerprint


def finding(*, epss=0.1, score=8.0, applicability=Applicability.AFFECTED):
    asset = Asset("a1", "Acme", "Widget", "1")
    vuln = Vulnerability("CVE-2026-1234", cvss_score=score, epss_score=epss, epss_date=date(2026, 1, 1))
    return Finding(asset, vuln, applicability, "high", "exact", (Evidence("nvd", "applicability", "exact"),))


def result(item): return QueryResult(item.asset, (item,), ())


def test_epss_change_is_not_material():
    assert material_fingerprint(finding(epss=0.1)) == material_fingerprint(finding(epss=0.9))


def test_rejection_and_cvss_changes_are_material():
    original = finding()
    rejected = replace(original, vulnerability=replace(original.vulnerability, rejected=True))
    rescored = replace(original, vulnerability=replace(original.vulnerability, cvss_score=9.9))
    assert material_fingerprint(original) != material_fingerprint(rejected)
    assert material_fingerprint(original) != material_fingerprint(rescored)


def test_state_new_unchanged_changed_and_channel_isolation(tmp_path):
    store = StateStore(tmp_path / "state.db")
    _, first = store.record_scan([result(finding())], channels=("teams", "email"))
    _, unchanged = store.record_scan([result(finding(epss=0.8))], channels=("teams", "email"))
    _, changed = store.record_scan([result(finding(score=9.0))], channels=("teams", "email"))
    assert len(first) == 1 and unchanged == [] and len(changed) == 1
    store.mark_delivery("teams", first, accepted=True)
    store.mark_delivery("email", first, accepted=False, error="temporary")
    assert not any(row["event_id"] == first[0] for row in store.pending_events("teams"))
    assert any(row["event_id"] == first[0] for row in store.pending_events("email"))
    with store._connect() as db:
        current = db.execute("SELECT first_seen,last_seen FROM current_findings").fetchone()
        assert current["first_seen"] <= current["last_seen"]


def test_large_delivery_acknowledgement_chunks_sql_bind_parameters(tmp_path, monkeypatch):
    store = StateStore(tmp_path / "state.db")
    asset = Asset("a1", "Acme", "Widget", "1")
    findings = tuple(
        Finding(asset, Vulnerability(f"CVE-2026-{1000 + number}"), Applicability.AFFECTED,
                "high", "test")
        for number in range(1200))
    _, ids = store.record_scan([QueryResult(asset, findings, ())], channels=("teams",))
    assert len(ids) == 1200
    original = StateStore._connect

    def limited(self):
        connection = original(self)
        connection.setlimit(sqlite3.SQLITE_LIMIT_VARIABLE_NUMBER, 999)
        return connection

    monkeypatch.setattr(StateStore, "_connect", limited)
    store.mark_delivery("teams", ids, accepted=True)
    assert store.pending_events("teams") == []
    with store._connect() as db:
        assert db.execute("SELECT count(*) FROM deliveries WHERE state='accepted'").fetchone()[0] == 1200


def _delivery_ids(store, count):
    asset = Asset("a1", "Acme", "Widget", "1")
    findings = tuple(
        Finding(asset, Vulnerability(f"CVE-2026-{3000 + number}"), Applicability.AFFECTED,
                "high", "test")
        for number in range(count))
    _, ids = store.record_scan([QueryResult(asset, findings, ())], channels=("teams",))
    assert len(ids) == count
    return ids


def test_failed_acknowledgement_deduplicates_an_event_across_chunks(tmp_path):
    store = StateStore(tmp_path / "state.db")
    ids = _delivery_ids(store, 500)
    store.mark_delivery("teams", [*ids, ids[0]], accepted=False, error="temporary")
    with closing(store._connect()) as db:
        rows = db.execute(
            "SELECT state, attempts FROM deliveries WHERE channel='teams'").fetchall()
    assert len(rows) == 500
    assert {row["state"] for row in rows} == {"failed"}
    assert {row["attempts"] for row in rows} == {1}
    assert len(store.pending_events("teams")) == 500


def test_failed_second_acknowledgement_chunk_rolls_back(tmp_path):
    store = StateStore(tmp_path / "state.db")
    ids = _delivery_ids(store, 501)
    with closing(store._connect()) as db:
        db.execute(
            "CREATE TRIGGER fail_second_chunk BEFORE UPDATE OF state ON deliveries "
            f"WHEN NEW.event_id={int(ids[-1])} BEGIN SELECT RAISE(ABORT, 'second chunk'); END",
        )
        db.commit()
    with pytest.raises(StateError, match="state transaction failed"):
        store.mark_delivery("teams", ids, accepted=False, error="temporary")
    with closing(store._connect()) as db:
        rows = db.execute(
            "SELECT state, attempts FROM deliveries WHERE channel='teams'").fetchall()
    assert len(rows) == 501
    assert {row["state"] for row in rows} == {"pending"}
    assert {row["attempts"] for row in rows} == {0}


def test_failed_transaction_does_not_commit_partial_run(tmp_path, monkeypatch):
    store = StateStore(tmp_path / "state.db"); store.initialize()
    bad = finding()
    original = Finding.to_dict
    monkeypatch.setattr(Finding, "to_dict", lambda self: (_ for _ in ()).throw(RuntimeError("boom")))
    try:
        try: store.record_scan([result(bad)])
        except RuntimeError: pass
    finally: monkeypatch.setattr(Finding, "to_dict", original)
    with store._connect() as db:
        assert db.execute("SELECT count(*) FROM runs").fetchone()[0] == 0


def test_recent_alerts_decode_at_most_two_thousand_per_list(tmp_path, monkeypatch):
    from cvebeacon import state
    from cvebeacon.applicability import VERSION_UNKNOWN_REASON

    store = StateStore(tmp_path / "state.db")
    asset = Asset("a", "Acme", "Widget")
    findings = tuple(Finding(asset, Vulnerability(f"CVE-2025-{i:04d}", eu_kev=i == 2100),
                             Applicability.NEEDS_REVIEW, "limited", VERSION_UNKNOWN_REASON)
                     for i in range(1, 2101))
    store.record_scan([QueryResult(asset, findings, ())], channels=("teams",))
    decode = state.json.loads
    recent = state._recent_alerts
    counts = []

    def counted(rows, **kwargs):
        counts.append(0)

        def loads(value):
            counts[-1] += 1
            assert '"evidence"' not in value and '"summary"' not in value
            return decode(value)

        with monkeypatch.context() as patch:
            patch.setattr(state.json, "loads", loads)
            return recent(rows, **kwargs)

    monkeypatch.setattr(state, "_recent_alerts", counted)
    data = store.dashboard_snapshot()
    assert counts == [2000, 2000]
    for name in ("events", "deliveries"):
        assert len(data[name]) == 1
        assert "at least 2,000 possible CVEs" in data[name][0]["summary"]
        assert "CVE-2025-2100" in data[name][0]["summary"]


def test_recent_alerts_prioritize_exploitation_before_display_cap(tmp_path):
    from cvebeacon.applicability import VERSION_UNKNOWN_REASON

    store = StateStore(tmp_path / "state.db")
    asset = Asset("a", "Acme", "Widget", "1.0")
    first = Finding(asset, Vulnerability("CVE-2025-0001", eu_kev=True), Applicability.AFFECTED, "high", "exact")
    second = replace(first, vulnerability=Vulnerability("CVE-2025-0002", cvss_score=10))
    other = replace(first, applicability=Applicability.NEEDS_REVIEW, reason="conflict",
                    vulnerability=Vulnerability("CVE-2025-0003"))
    groups = []
    for i in range(22):
        product = replace(asset, asset_id=f"p{i}", product=f"Product-{i:02d}", version="")
        groups.append(result(replace(other, asset=product, reason=VERSION_UNKNOWN_REASON,
                                     vulnerability=Vulnerability("CVE-2025-0004", cisa_kev=i == 0))))
    store.record_scan([*groups, QueryResult(asset, (first, second, other), ())], channels=("teams",))
    data = store.dashboard_snapshot()
    for name in ("events", "deliveries"):
        rows = data[name]
        assert [row["cve_id"] for row in rows[:2]] == ["CVE-2025-0001", "CVE-2025-0002"]
        assert "Product-00" in rows[2]["summary"] and "at least" not in rows[2]["summary"]


def test_hidden_events_do_not_use_recent_slots_or_count_as_waiting(tmp_path, monkeypatch):
    from cvebeacon.optional_sources import CVEDB_ONLY_REASON

    monkeypatch.setattr("cvebeacon.state.RECENT_ROW_LIMIT", 1)
    store = StateStore(tmp_path / "state.db")
    visible = finding()
    hidden = tuple(replace(visible, vulnerability=Vulnerability(f"CVE-2026-{i}"),
                           applicability=Applicability.NEEDS_REVIEW, reason=CVEDB_ONLY_REASON)
                   for i in range(2000, 2003))
    _, ids = store.record_scan([QueryResult(visible.asset, (visible, *hidden), ())], channels=("teams",))
    store.mark_delivery("teams", [ids[2]], accepted=False)
    store.mark_delivery("teams", [ids[3]], accepted=True)
    data = store.dashboard_snapshot(include_cvedb_only=False)
    for name in ("events", "deliveries"):
        assert [row["event_id"] for row in data[name]] == ids[:1]
    assert {row["state"]: row["count"] for row in data["delivery_counts"]} == {"pending": 1, "accepted": 1}
    assert {row["state"]: row["count"] for row in store.dashboard_snapshot()["delivery_counts"]} == {
        "pending": 2, "failed": 1, "accepted": 1,
    }


@pytest.mark.parametrize("limit", [2, 3])
def test_truncated_recent_lists_mark_all_summary_counts_as_lower_bounds(tmp_path, monkeypatch, limit):
    from cvebeacon.applicability import VERSION_UNKNOWN_REASON

    monkeypatch.setattr("cvebeacon.state.RECENT_ROW_LIMIT", limit)
    store = StateStore(tmp_path / "state.db")
    for name, count in (("Older", 2), ("Newest", 1)):
        asset = Asset(name, "Acme", name)
        reviews = tuple(Finding(asset, Vulnerability(f"CVE-2026-{i:04d}"), Applicability.NEEDS_REVIEW,
                                "limited", VERSION_UNKNOWN_REASON) for i in range(count))
        store.record_scan([QueryResult(asset, reviews, ())], channels=("teams",))
    data = store.dashboard_snapshot()
    for name in ("events", "deliveries"):
        newest, older = data[name]
        assert "Newest, no version:" in newest["summary"] and "1 possible CVE" in newest["summary"]
        for item in (newest, older):
            assert item["summary"].count("at least") == (2 if limit == 2 else 0)


def test_finding_to_dict_matches_asdict_for_all_field_types(monkeypatch):
    asset = Asset(
        "asset-all", "Vendor", "Product", "1.0", category="Server",
        system_id="SYS-1", ecosystem="PyPI", purl="pkg:pypi/pkg@1.0",
        cpe="cpe:2.3:a:vendor:product:1.0:*:*:*:*:*:*:*",
        repository="https://example.invalid/repo", commit="abc123",
        client="Acme",
    )
    vulnerability = Vulnerability(
        cve_id="CVE-2026-1234", summary="Summary \u00e9", published="2026-01-01",
        modified="2026-01-02", rejected=False, cvss_score=7.5,
        cvss_vector="CVSS:3.1/AV:N", cvss_version="3.1", epss_score=0.1,
        epss_percentile=0.5, epss_date=date(2026, 1, 1), cisa_kev=True,
        eu_kev=False, vulncheck_kev=True, vulncheck_date_added="2026-01-03",
        vulncheck_ransomware=False, vulncheck_reported_exploits=2,
        vulncheck_exploit_references=1, shodan_cvedb_kev=False,
        shodan_cvedb_ransomware=True, references=("https://example.invalid/ref",),
        aliases=("GHSA-aaaa-bbbb-cccc",), source_ids=("ADV-1",),
        fixed_versions=("1.0",),
    )
    evidence = Evidence(
        "nvd", "applicability", "statement \u2014 \u00fcnicode",
        source_url="https://example.invalid/advisory",
        source_timestamp="2026-01-02T00:00:00+00:00",
        retrieved_at=datetime(2026, 1, 1, tzinfo=timezone.utc),
        details={
            "text": "value", "number": 2.5, "flag": True, "none": None,
            "nested": {"items": [1, 2, 3], "pairs": (("a", 1),)},
        },
    )
    finding = Finding(
        asset, vulnerability, Applicability.AFFECTED, "high", "reason",
        (evidence, Evidence("nvd", "applicability", "second")),
        ("conflict-a",),
    )
    expected = std_asdict(finding)
    for key in (
        "vulncheck_kev", "vulncheck_date_added", "vulncheck_ransomware",
        "vulncheck_reported_exploits", "vulncheck_exploit_references",
        "shodan_cvedb_kev", "shodan_cvedb_ransomware",
    ):
        if expected["vulnerability"].get(key) is None:
            expected["vulnerability"].pop(key, None)
    expected["vulnerability"]["advisory_id"] = vulnerability.primary_id
    expected["applicability"] = finding.applicability.value
    expected["vulnerability"]["epss_date"] = vulnerability.epss_date.isoformat()
    for item in expected["evidence"]:
        item["retrieved_at"] = item["retrieved_at"].isoformat()
    assert finding.to_dict() == expected

    minimal = Finding(
        Asset("asset-min"), Vulnerability("CVE-2026-0001"),
        Applicability.NEEDS_REVIEW, "limited", "reason",
    )
    minimal_expected = std_asdict(minimal)
    for key in (
        "vulncheck_kev", "vulncheck_date_added", "vulncheck_ransomware",
        "vulncheck_reported_exploits", "vulncheck_exploit_references",
        "shodan_cvedb_kev", "shodan_cvedb_ransomware",
    ):
        minimal_expected["vulnerability"].pop(key, None)
    minimal_expected["vulnerability"]["advisory_id"] = "CVE-2026-0001"
    minimal_expected["applicability"] = Applicability.NEEDS_REVIEW.value
    assert minimal.to_dict() == minimal_expected

    result = QueryResult(
        asset, (finding,),
        (SourceHealth("nvd", HealthStatus.OK,
                      datetime(2026, 1, 1, tzinfo=timezone.utc), "ok",
                      datetime(2026, 1, 1, tzinfo=timezone.utc)),),
        Applicability.COVERAGE_UNKNOWN, "synthetic coverage",
    )
    result_dict = result.to_dict()
    assert result_dict["asset"] == std_asdict(asset)
    assert result_dict["source_health"] == [{
        "source": "nvd", "status": "ok",
        "checked_at": "2026-01-01T00:00:00+00:00", "message": "ok",
        "freshness_at": "2026-01-01T00:00:00+00:00",
    }]
    assert result_dict["coverage"] == "coverage_unknown"

    def evidence_only(value):
        assert isinstance(value, Evidence), "copy only what a caller could change"
        return std_asdict(value)

    monkeypatch.setattr(models, "asdict", evidence_only)
    assert finding.to_dict() == expected
    assert minimal.to_dict() == minimal_expected
    assert result.to_dict() == result_dict


def test_record_scan_builds_each_finding_payload_once(tmp_path, monkeypatch):
    store = StateStore(tmp_path / "state.db")
    calls = []
    original = Finding.to_dict

    def counted(self):
        calls.append(self)
        return original(self)

    monkeypatch.setattr(Finding, "to_dict", counted)
    asset = Asset("asset-once", "Acme", "Widget", "1")
    item = Finding(
        asset,
        Vulnerability("CVE-2026-2222", cisa_kev=True),
        Applicability.AFFECTED,
        "high",
        "reason",
        (Evidence("cisa_kev", "known_exploitation", "listed"),),
    )
    store.record_scan([QueryResult(asset, (item,), ())])
    assert len(calls) == 1

    calls.clear()
    degraded = replace(
        item, vulnerability=replace(item.vulnerability, cisa_kev=False),
        evidence=(),
    )
    health = SourceHealth(
        "cisa_kev", HealthStatus.FAILED,
        datetime(2026, 1, 1, tzinfo=timezone.utc), "offline",
    )
    store.record_scan([QueryResult(asset, (degraded,), (health,))])
    assert len(calls) == 1

    calls.clear()
    still_degraded = replace(degraded, applicability=Applicability.NOT_AFFECTED)
    nvd_failure = SourceHealth(
        "nvd", HealthStatus.FAILED,
        datetime(2026, 1, 1, tzinfo=timezone.utc), "offline",
    )
    store.record_scan([
        QueryResult(
            asset, (still_degraded,), (nvd_failure,),
            Applicability.COVERAGE_UNKNOWN, "offline",
        )
    ])
    assert len(calls) == 1


class _CountingConnection:
    def __init__(self, connection):
        self._connection = connection
        self.executed = []
        self.executemany_calls = []

    def execute(self, sql, *args):
        self.executed.append(sql)
        return self._connection.execute(sql, *args)

    def executemany(self, sql, sequence):
        self.executemany_calls.append(sql)
        return self._connection.executemany(sql, sequence)

    def __getattr__(self, name):
        return getattr(self._connection, name)


def test_record_scan_skips_noop_alias_work(tmp_path, monkeypatch):
    wrappers = []
    original_connect = StateStore._connect

    def wrapped(self):
        connection = _CountingConnection(original_connect(self))
        wrappers.append(connection)
        return connection

    monkeypatch.setattr(StateStore, "_connect", wrapped)
    store = StateStore(tmp_path / "state.db")
    item = finding()
    store.record_scan([result(item)])
    first = wrappers[-1]
    assert not any("WITH RECURSIVE names" in sql for sql in first.executed)
    assert not any(
        sql.lstrip().upper().startswith("UPDATE ADVISORY_ALIASES")
        for sql in first.executed
    )
    assert sum(
        "INSERT INTO advisory_aliases" in sql for sql in first.executed
    ) == 1

    wrappers.clear()
    store.record_scan([result(item)])
    second = wrappers[-1]
    assert not any("WITH RECURSIVE names" in sql for sql in second.executed)
    assert not any("advisory_aliases" in sql and sql.lstrip().upper().startswith(
        ("UPDATE", "INSERT")
    ) for sql in second.executed)


def test_record_scan_batches_run_scoped_rows_with_executemany(tmp_path, monkeypatch):
    wrappers = []
    original_connect = StateStore._connect

    def wrapped(self):
        connection = _CountingConnection(original_connect(self))
        wrappers.append(connection)
        return connection

    monkeypatch.setattr(StateStore, "_connect", wrapped)
    store = StateStore(tmp_path / "state.db")
    results = []
    for index in range(3):
        asset = Asset(f"batch-asset-{index}", "Acme", f"Widget-{index}", "1")
        item = Finding(
            asset, Vulnerability(f"CVE-2026-{7000 + index}"),
            Applicability.AFFECTED, "high", "reason",
        )
        health = SourceHealth(
            "nvd", HealthStatus.OK,
            datetime(2026, 1, 1, tzinfo=timezone.utc), "ok",
        )
        results.append(QueryResult(asset, (item,), (health,)))
    run_id, _ = store.record_scan(results, channels=("teams",))
    connection = wrappers[-1]
    batched = "\n".join(connection.executemany_calls)
    for table in (
        "scan_assets", "scan_asset_clients", "source_health",
        "scan_findings", "scan_finding_details",
    ):
        assert f"INSERT INTO {table}" in batched
        assert not any(
            sql.lstrip().upper().startswith(f"INSERT INTO {table.upper()}")
            for sql in connection.executed
        )
    with closing(sqlite3.connect(tmp_path / "state.db")) as db:
        for table in ("scan_assets", "scan_asset_clients", "source_health",
                      "scan_findings", "scan_finding_details"):
            assert db.execute(f"SELECT COUNT(*) FROM {table} WHERE run_id=?", (run_id,)).fetchone()[0] == 3
        payload = db.execute("SELECT payload_json FROM scan_finding_details WHERE asset_id='batch-asset-1'").fetchone()[0]
    assert json.loads(payload)["vulnerability"]["cve_id"] == "CVE-2026-7001"


def test_alias_lookup_does_not_read_unrelated_aliases(tmp_path):
    """Count SQLite's work: it must not grow with the other aliases of the asset."""
    work = []
    for others in (0, 4000):
        store = StateStore(tmp_path / f"state-{others}.db")
        store.initialize()
        with store.transaction() as db:
            db.executemany("INSERT INTO advisory_aliases VALUES('asset',?,?)",
                           ((f"CVE-2020-{n}", f"GHSA-{n}") for n in range(others)))
        steps = []
        original = StateStore._connect

        def counted(self):
            connection = original(self)
            connection.set_progress_handler(lambda: steps.append(1) and None, 100)
            return connection

        with pytest.MonkeyPatch.context() as patch:
            patch.setattr(StateStore, "_connect", counted)
            asset = Asset("asset", "Acme", "Widget", "1")
            store.record_scan([QueryResult(asset, tuple(
                Finding(asset, Vulnerability(f"CVE-2026-{n:04}"), Applicability.AFFECTED, "high", "reason")
                for n in range(50)
            ), ())])
        work.append(len(steps))
    assert work[1] < work[0] * 2


def test_changing_a_result_dictionary_leaves_the_evidence_alone():
    item = finding()
    evidence = replace(item.evidence[0], details={"affected": [{"name": "widget"}]})
    item = replace(item, evidence=(evidence,))
    item.to_dict()["evidence"][0]["details"]["affected"][0]["name"] = "other"
    assert item.evidence[0].details == {"affected": [{"name": "widget"}]}
