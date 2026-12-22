from __future__ import annotations

from dataclasses import replace
from datetime import date
from contextlib import closing
import sqlite3

import pytest

from cvebeacon.errors import StateError
from cvebeacon.models import Applicability, Asset, Evidence, Finding, QueryResult, Vulnerability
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
    asset = Asset("a", "Acme", "Widget")
    first = Finding(asset, Vulnerability("CVE-2025-0001", eu_kev=True), Applicability.AFFECTED, "high", "exact")
    second = replace(first, vulnerability=Vulnerability("CVE-2025-0002", cvss_score=10))
    other = replace(first, applicability=Applicability.NEEDS_REVIEW, reason="conflict",
                    vulnerability=Vulnerability("CVE-2025-0003"))
    groups = []
    for i in range(22):
        product = replace(asset, asset_id=f"p{i}", product=f"Product-{i:02d}")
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
