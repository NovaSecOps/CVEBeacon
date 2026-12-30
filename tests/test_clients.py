from __future__ import annotations

from contextlib import closing
import json
import os
import sqlite3

import pytest

import cvebeacon.clients as clients_module
from cvebeacon.clients import (
    ClientImpact,
    ClientImpacts,
    affected_clients,
    client_cves,
    client_names,
    client_page,
    client_summaries,
    format_affected_clients,
    latest_successful_scan,
)
from cvebeacon.models import (
    Applicability,
    Asset,
    Finding,
    QueryResult,
    Vulnerability,
)
from cvebeacon.optional_sources import CVEDB_ONLY_REASON
from cvebeacon.state import StateStore


def finding(asset: Asset, cve_id: str, status: Applicability) -> Finding:
    return Finding(asset, Vulnerability(cve_id), status, "high", "test")


def scan(store: StateStore, results, *, failed: bool = False) -> str:
    if failed:
        results = [
            QueryResult(
                result.asset,
                result.findings,
                (),
                Applicability.COVERAGE_UNKNOWN,
                "offline coverage is unknown",
            )
            for result in results
        ]
    run_id, _ = store.record_scan(results, inventory_incomplete=failed)
    return run_id


def test_affected_and_review_clients_are_grouped(tmp_path):
    path = tmp_path / "state.db"
    store = StateStore(path)
    acme_one = Asset("a1", "Acme", "Widget", "1", client="Acme")
    acme_two = Asset("a2", "Acme", "Widget", "2", client="Acme")
    globex = Asset("g1", "Acme", "Widget", "3", client="Globex")
    initech = Asset("i1", "Acme", "Widget", "4", client="Initech")
    scan(
        store,
        [
            QueryResult(
                acme_one,
                (finding(acme_one, "CVE-2026-0001", Applicability.AFFECTED),),
                (),
            ),
            QueryResult(
                acme_two,
                (
                    finding(
                        acme_two, "CVE-2026-0001", Applicability.NEEDS_REVIEW
                    ),
                ),
                (),
            ),
            QueryResult(
                globex,
                (
                    finding(
                        globex, "CVE-2026-0001", Applicability.NEEDS_REVIEW
                    ),
                ),
                (),
            ),
            QueryResult(
                initech,
                (
                    finding(
                        initech, "CVE-2026-0001", Applicability.NOT_AFFECTED
                    ),
                ),
                (),
            ),
        ],
    )
    impacts = affected_clients(path, ("CVE-2026-0001",))
    assert impacts == {
        "CVE-2026-0001": ClientImpacts(
            (
                ClientImpact("Acme", 2, "affected"),
                ClientImpact("Globex", 1, "needs_review"),
            )
        )
    }


def test_no_client_asset_counts_are_separate_and_use_same_run(tmp_path):
    path = tmp_path / "state.db"
    store = StateStore(path)
    named = Asset("a1", "Acme", "Widget", "1", client="Acme")
    no_client_affected = Asset("fw1", "Acme", "Widget", "2")
    no_client_review = Asset("fw2", "Acme", "Widget", "3")
    no_client_unaffected = Asset("fw3", "Acme", "Widget", "4")
    scan(
        store,
        [
            QueryResult(
                named,
                (finding(named, "CVE-2026-0001", Applicability.AFFECTED),),
                (),
            ),
            QueryResult(
                no_client_affected,
                (finding(no_client_affected, "CVE-2026-0001", Applicability.AFFECTED),),
                (),
            ),
            QueryResult(
                no_client_review,
                (finding(no_client_review, "CVE-2026-0001", Applicability.NEEDS_REVIEW),),
                (),
            ),
            QueryResult(
                no_client_unaffected,
                (finding(no_client_unaffected, "CVE-2026-0001", Applicability.NOT_AFFECTED),),
                (),
            ),
        ],
    )
    # A failed, newer run must not replace either half of the same-run result.
    newer = Asset("g1", "Acme", "Widget", "5", client="Globex")
    scan(
        store,
        [
            QueryResult(
                newer,
                (finding(newer, "CVE-2026-0001", Applicability.AFFECTED),),
                (),
            )
        ],
        failed=True,
    )

    impact_reader = getattr(clients_module, "affected_clients_and_unassigned", None)
    assert callable(impact_reader)
    named_impacts, no_client_impacts = impact_reader(path, ("CVE-2026-0001",))

    assert named_impacts == {
        "CVE-2026-0001": ClientImpacts(
            (ClientImpact("Acme", 1, "affected"),)
        )
    }
    summary = no_client_impacts["CVE-2026-0001"]
    assert (summary.affected, summary.needs_review) == (1, 1)
    assert "Unassigned" not in repr(named_impacts)


def test_no_client_impacts_omit_zero_counts(tmp_path):
    path = tmp_path / "state.db"
    store = StateStore(path)
    asset = Asset("a1", "Acme", "Widget", "1", client="Acme")
    scan(
        store,
        [
            QueryResult(
                asset,
                (finding(asset, "CVE-2026-0001", Applicability.AFFECTED),),
                (),
            )
        ],
    )

    impact_reader = getattr(clients_module, "affected_clients_and_unassigned", None)
    assert callable(impact_reader)
    _, no_client_impacts = impact_reader(path, ("CVE-2026-0001",))
    assert no_client_impacts == {}


def test_unassigned_cve_filter_reuses_latest_scan_statuses(tmp_path, monkeypatch):
    path = tmp_path / "state.db"
    store = StateStore(path)
    affected = Asset("u1", "Acme", "Widget", "1")
    review = Asset("u2", "Acme", "Widget", "2")
    unaffected = Asset("u3", "Acme", "Widget", "3")
    named = Asset("a1", "Acme", "Widget", "4", client="Acme")
    scan(
        store,
        [
            QueryResult(affected, (finding(affected, "CVE-2026-0001", Applicability.AFFECTED),), ()),
            QueryResult(review, (finding(review, "CVE-2026-0002", Applicability.NEEDS_REVIEW),), ()),
            QueryResult(unaffected, (finding(unaffected, "CVE-2026-0003", Applicability.NOT_AFFECTED),), ()),
            QueryResult(named, (finding(named, "CVE-2026-0004", Applicability.AFFECTED),), ()),
        ],
    )
    later = Asset("u5", "Acme", "Widget", "5")
    scan(
        store,
        [QueryResult(later, (finding(later, "CVE-2026-0005", Applicability.AFFECTED),), ())],
        failed=True,
    )

    assert clients_module.unassigned_cve_filter(path) == (
        ("CVE-2026-0001", "CVE-2026-0002"),
        False,
    )
    monkeypatch.setattr(clients_module, "MAX_CLIENT_CVES", 1)
    assert clients_module.unassigned_cve_filter(path) == (
        ("CVE-2026-0001",),
        True,
    )


def test_unaffected_cves_and_unassigned_assets_are_omitted(tmp_path):
    store = StateStore(tmp_path / "state.db")
    assigned = Asset("a1", "Acme", "Widget", "1", client="Acme")
    unassigned = Asset("a2", "Acme", "Widget", "2")
    scan(
        store,
        [
            QueryResult(
                assigned,
                (
                    finding(
                        assigned, "CVE-2026-0001", Applicability.NOT_AFFECTED
                    ),
                ),
                (),
            ),
            QueryResult(
                unassigned,
                (finding(unassigned, "CVE-2026-0002", Applicability.AFFECTED),),
                (),
            ),
        ],
    )
    assert affected_clients(
        tmp_path / "state.db", ("CVE-2026-0001", "CVE-2026-0002")
    ) == {}


def test_missing_state_database_is_omitted_and_not_created(tmp_path):
    path = tmp_path / "absent.db"
    assert latest_successful_scan(path) is None
    assert affected_clients(path, ("CVE-2026-0001",)) == {}
    assert client_summaries(path) == (None, ())
    assert not path.exists()


def test_database_without_a_successful_scan_is_omitted(tmp_path):
    path = tmp_path / "state.db"
    StateStore(path).initialize()
    assert latest_successful_scan(path) is None
    assert affected_clients(path, ("CVE-2026-0001",)) == {}


def test_latest_failed_scan_does_not_replace_the_last_successful_scan(tmp_path):
    path = tmp_path / "state.db"
    store = StateStore(path)
    acme = Asset("a1", "Acme", "Widget", "1", client="Acme")
    newco = Asset("n1", "Acme", "Widget", "1", client="Newco")
    scan(
        store,
        [
            QueryResult(
                acme,
                (finding(acme, "CVE-2026-0001", Applicability.AFFECTED),),
                (),
            )
        ],
    )
    scan(
        store,
        [
            QueryResult(
                newco,
                (finding(newco, "CVE-2026-0001", Applicability.AFFECTED),),
                (),
            )
        ],
        failed=True,
    )
    impacts = affected_clients(path, ("CVE-2026-0001",))
    assert impacts == {
        "CVE-2026-0001": ClientImpacts(
            (ClientImpact("Acme", 1, "affected"),)
        )
    }


def test_failed_run_cannot_change_or_drop_the_successful_status(tmp_path):
    path = tmp_path / "state.db"
    store = StateStore(path)
    first = Asset("a1", "Acme", "Widget", "1", client="Acme")
    scan(
        store,
        [
            QueryResult(
                first,
                (finding(first, "CVE-2026-0001", Applicability.AFFECTED),),
                (),
            )
        ],
    )
    changed = Asset("a1", "Acme", "Widget", "2", client="Acme")
    scan(
        store,
        [
            QueryResult(
                changed,
                (
                    finding(
                        changed, "CVE-2026-0001", Applicability.NOT_AFFECTED
                    ),
                ),
                (),
            )
        ],
        failed=True,
    )
    assert affected_clients(path, ("CVE-2026-0001",)) == {
        "CVE-2026-0001": ClientImpacts(
            (ClientImpact("Acme", 1, "affected"),)
        )
    }
    review = Asset("a1", "Acme", "Widget", "3", client="Acme")
    scan(
        store,
        [
            QueryResult(
                review,
                (
                    finding(
                        review, "CVE-2026-0001", Applicability.NEEDS_REVIEW
                    ),
                ),
                (),
            )
        ],
        failed=True,
    )
    assert affected_clients(path, ("CVE-2026-0001",)) == {
        "CVE-2026-0001": ClientImpacts(
            (ClientImpact("Acme", 1, "affected"),)
        )
    }


def test_successful_rescan_without_a_finding_clears_the_client(tmp_path):
    path = tmp_path / "state.db"
    store = StateStore(path)
    first = Asset("a1", "Acme", "Widget", "1", client="Acme")
    scan(
        store,
        [
            QueryResult(
                first,
                (finding(first, "CVE-2026-0001", Applicability.AFFECTED),),
                (),
            )
        ],
    )
    second = Asset("a1", "Acme", "Widget", "2", client="Acme")
    scan(store, [QueryResult(second, (), ())])
    assert affected_clients(path, ("CVE-2026-0001",)) == {}


def test_a_client_change_without_a_finding_does_not_keep_the_old_impact(tmp_path):
    path = tmp_path / "state.db"
    store = StateStore(path)
    first = Asset("a1", "Acme", "Widget", "1", client="Acme")
    scan(
        store,
        [
            QueryResult(
                first,
                (finding(first, "CVE-2026-0001", Applicability.AFFECTED),),
                (),
            )
        ],
    )
    second = Asset("a1", "Acme", "Widget", "2", client="Globex")
    scan(store, [QueryResult(second, (), ())])
    assert affected_clients(path, ("CVE-2026-0001",)) == {}


def test_a_successful_client_change_is_used_by_the_next_scan(tmp_path):
    path = tmp_path / "state.db"
    store = StateStore(path)
    first = Asset("a1", "Acme", "Widget", "1", client="Acme")
    scan(
        store,
        [
            QueryResult(
                first,
                (finding(first, "CVE-2026-0001", Applicability.AFFECTED),),
                (),
            )
        ],
    )
    second = Asset("a1", "Acme", "Widget", "1", client="Globex")
    scan(
        store,
        [
            QueryResult(
                second,
                (finding(second, "CVE-2026-0001", Applicability.AFFECTED),),
                (),
            )
        ],
    )
    assert affected_clients(path, ("CVE-2026-0001",)) == {
        "CVE-2026-0001": ClientImpacts(
            (ClientImpact("Globex", 1, "affected"),)
        )
    }
    _, clients = client_summaries(path)
    assert [item.name for item in clients] == ["Globex"]


def test_alias_finding_matches_case_insensitive_requests(tmp_path):
    path = tmp_path / "state.db"
    store = StateStore(path)
    asset = Asset("a1", "Acme", "Widget", "1", client="Acme")
    advisory = Vulnerability(
        advisory_id="ghsa-aaaa-bbbb-cccc",
        aliases=("cve-2026-0009",),
    )
    item = Finding(asset, advisory, Applicability.AFFECTED, "high", "test")
    store.record_scan([QueryResult(asset, (item,), ())])
    expected = {
        "CVE-2026-0009": ClientImpacts(
            (ClientImpact("Acme", 1, "affected"),)
        )
    }
    assert affected_clients(path, ("CVE-2026-0009",)) == expected
    assert affected_clients(path, ("cve-2026-0009",)) == expected
    _, clients = client_summaries(path)
    assert clients[0].findings[0].cve_id == "CVE-2026-0009"
    assert clients[0].findings[0].is_cve is True
    assert client_cves(path, "Acme") == ("CVE-2026-0009",)


def test_non_cve_advisory_is_not_linked_as_a_cve(tmp_path):
    path = tmp_path / "state.db"
    store = StateStore(path)
    asset = Asset("a1", "Acme", "Widget", "1", client="Acme")
    advisory = Vulnerability(advisory_id="GHSA-aaaa-bbbb-cccc")
    item = Finding(asset, advisory, Applicability.AFFECTED, "high", "test")
    store.record_scan([QueryResult(asset, (item,), ())])
    _, clients = client_summaries(path)
    assert clients[0].findings[0].cve_id == "GHSA-AAAA-BBBB-CCCC"
    assert clients[0].findings[0].is_cve is False
    assert client_cves(path, "Acme") == ()


def test_client_summaries_count_assets_and_current_findings(tmp_path):
    path = tmp_path / "state.db"
    store = StateStore(path)
    first = Asset("a1", "Acme", "Widget", "1", client="Acme")
    second = Asset("a2", "Acme", "Widget", "2", client="Acme")
    other = Asset("b1", "Acme", "Widget", "3", client="Globex")
    unassigned = Asset("u1", "Acme", "Widget", "4")
    scan(
        store,
        [
            QueryResult(
                first,
                (finding(first, "CVE-2026-0002", Applicability.AFFECTED),),
                (),
            ),
            QueryResult(
                second,
                (finding(second, "CVE-2026-0001", Applicability.NEEDS_REVIEW),),
                (),
            ),
            QueryResult(other, (), ()),
            QueryResult(unassigned, (), ()),
        ],
    )
    info, clients = client_summaries(path)
    assert info is not None
    assert [(item.name, item.assets) for item in clients] == [
        ("Acme", 2),
        ("Globex", 1),
    ]
    assert [
        (finding.cve_id, finding.status) for finding in clients[0].findings
    ] == [("CVE-2026-0001", "needs_review"), ("CVE-2026-0002", "affected")]
    assert clients[1].findings == ()
    assert client_cves(path, "acme") == ("CVE-2026-0001", "CVE-2026-0002")
    assert client_cves(path, "Globex") == ()


def test_client_names_differing_only_by_case_are_one_client(tmp_path):
    path = tmp_path / "state.db"
    store = StateStore(path)
    first = Asset("a1", "Acme", "Widget", "1", client="Acme")
    second = Asset("a2", "Acme", "Widget", "2", client="acme")
    scan(
        store,
        [
            QueryResult(first, (), ()),
            QueryResult(second, (), ()),
        ],
    )
    _, clients = client_summaries(path)
    assert len(clients) == 1
    assert clients[0].name == "Acme"
    assert clients[0].assets == 2


def test_client_page_is_bounded_and_paginates(tmp_path):
    path = tmp_path / "state.db"
    store = StateStore(path)
    results = [
        QueryResult(Asset(f"a{index}", "Acme", "Widget", "1", client=f"Client {index:03d}"), (), ())
        for index in range(120)
    ]
    scan(store, results)
    first, clients, total = client_page(path, limit=50, offset=0)
    assert first is not None and total == 120 and len(clients) == 50
    assert clients[0].name == "Client 000" and clients[-1].name == "Client 049"
    _, second, _ = client_page(path, limit=50, offset=50)
    assert second[0].name == "Client 050"
    _, last, _ = client_page(path, limit=50, offset=100)
    assert len(last) == 20 and last[-1].name == "Client 119"
    assert client_names(path)[0] == "Client 000"


def test_asset_client_is_stored_with_the_scan(tmp_path):
    path = tmp_path / "state.db"
    store = StateStore(path)
    asset = Asset("a1", "Acme", "Widget", "1", client="Acme")
    run_id = scan(store, [QueryResult(asset, (), ())])
    snapshot = store.dashboard_snapshot()
    assert snapshot["assets"][0]["asset"]["client"] == "Acme"
    with sqlite3.connect(path) as db:
        payload = db.execute(
            "SELECT payload_json FROM scan_assets WHERE run_id=?", (run_id,)
        ).fetchone()[0]
        clients = db.execute(
            "SELECT client FROM scan_asset_clients WHERE run_id=?", (run_id,)
        ).fetchone()[0]
    assert json.loads(payload)["asset"]["client"] == "Acme"
    assert clients == "Acme"


def test_correlation_does_not_modify_state_database(tmp_path):
    path = tmp_path / "state.db"
    store = StateStore(path)
    asset = Asset("a1", "Acme", "Widget", "1", client="Acme")
    scan(
        store,
        [
            QueryResult(
                asset,
                (finding(asset, "CVE-2026-0001", Applicability.AFFECTED),),
                (),
            )
        ],
    )
    before = path.read_bytes()
    assert affected_clients(path, ("CVE-2026-0001",))
    assert client_summaries(path)
    assert path.read_bytes() == before


def test_read_only_correlation_omits_unreadable_wal_database(tmp_path):
    if os.name != "posix":
        pytest.skip("POSIX directory permissions")
    path = tmp_path / "state.db"
    store = StateStore(path)
    asset = Asset("a1", "Acme", "Widget", "1", client="Acme")
    scan(
        store,
        [
            QueryResult(
                asset,
                (finding(asset, "CVE-2026-0001", Applicability.AFFECTED),),
                (),
            )
        ],
    )
    os.chmod(tmp_path, 0o555)
    try:
        if os.access(tmp_path, os.W_OK):
            pytest.skip("directory permissions are not enforced for this user")
        assert affected_clients(path, ("CVE-2026-0001",)) == {}
    finally:
        os.chmod(tmp_path, 0o755)


def test_impact_query_uses_the_run_cve_index(tmp_path):
    path = tmp_path / "state.db"
    store = StateStore(path)
    asset = Asset("a1", "Acme", "Widget", "1", client="Acme")
    scan(
        store,
        [
            QueryResult(
                asset,
                (finding(asset, "CVE-2026-0001", Applicability.AFFECTED),),
                (),
            )
        ],
    )
    with sqlite3.connect(path) as db:
        plan = db.execute(
            "EXPLAIN QUERY PLAN SELECT * FROM scan_findings "
            "WHERE run_id=? AND identifier IN (?)",
            ("run", "CVE-2026-0001"),
        ).fetchall()
    description = " ".join(str(row[3]) for row in plan)
    assert "scan_findings_lookup" in description
    assert "SCAN scan_findings" not in description


def test_affected_clients_line_is_localized_and_bounded():
    impacts = tuple(
        ClientImpact(f"Client {index}", 1, "affected") for index in range(1, 13)
    )
    english = format_affected_clients(impacts, limit=10)
    assert english.startswith("Affected clients: Client 1, Client 2,")
    assert english.endswith("and 2 more")
    assert "Client 11" not in english
    portuguese = format_affected_clients(impacts, language="pt-PT", limit=10)
    assert portuguese.startswith("Clientes afetados: Client 1,")
    assert portuguese.endswith("e mais 2")
    omitted = ClientImpacts(tuple(impacts[:10]), 2)
    assert format_affected_clients(omitted).endswith("and 2 more")


def test_client_counts_without_cvedb_stay_linear_with_many_findings(tmp_path):
    """Count SQLite's work instead of time: each visible finding is looked up once."""
    path = tmp_path / "state.db"
    StateStore(path).initialize()
    now, work = "2026-12-22T10:00:00+00:00", []
    with closing(sqlite3.connect(path)) as db:
        db.row_factory = sqlite3.Row
        db.execute("INSERT INTO scan_asset_clients VALUES('run','asset','Acme','acme')")
        for number in range(3000):
            cve = f"CVE-2026-{number:05}"
            reason = CVEDB_ONLY_REASON if number % 2 else "core"
            db.execute("INSERT INTO scan_findings VALUES('run','asset',?,?,'needs_review')", (cve, cve))
            db.execute("INSERT INTO scan_finding_details VALUES('run','asset',?,?,?,?)",
                       (cve, now, now, json.dumps({"reason": reason})))
        db.set_progress_handler(lambda: work.append(1) and None, 1000)
        rows = clients_module._client_page_rows(db, "run", ["acme"], include_cvedb_only=False)
        assert rows[0]["total"] == 1500
        assert len(work) < 1500
        work.clear()
        db.set_progress_handler(lambda: work.append(1) or len(work) > 1500, 1000)
        matches, overflow = clients_module._client_cves_from_run(
            db, "run", ["acme"], include_cvedb_only=False)
        assert len(matches) == 1500 and not overflow
        assert len(work) < 1500
        work.clear()
        db.set_progress_handler(lambda: work.append(1) or len(work) > 20, 1000)
        matches, overflow = clients_module._client_cves_from_run(
            db, "run", ["acme"], cve_id="CVE-2026-02998", include_cvedb_only=False)
        assert matches == ("CVE-2026-02998",) and not overflow
        assert len(work) < 20
