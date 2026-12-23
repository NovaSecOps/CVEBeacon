from contextlib import closing

import pytest

from cvebeacon import cli
from cvebeacon.config import load_config
from cvebeacon.errors import CVEBeaconError
from cvebeacon.models import Applicability, Asset, Finding, QueryResult, Vulnerability
from cvebeacon.state import StateStore


def test_v1_upgrade_preserves_existing_monitoring_data(tmp_path):
    store = StateStore(tmp_path / "state.db")
    asset = Asset("a", "Acme", "Widget", "1")
    finding = Finding(asset, Vulnerability("CVE-2026-1234"), Applicability.NEEDS_REVIEW, "limited", "unknown range")
    _, ids = store.record_scan([QueryResult(asset, (finding,), (), Applicability.COVERAGE_UNKNOWN, "unknown")], channels=("teams", "email"))
    store.mark_delivery("teams", ids, accepted=True)
    tables = ("runs", "current_findings", "events", "source_health", "deliveries")
    with store.transaction() as db:
        before = {table: [tuple(row) for row in db.execute(f"SELECT * FROM {table}")] for table in tables}
        db.execute("DROP TABLE scan_attempts")
        db.execute("DROP TABLE scan_assets")
        db.execute("DROP TABLE advisory_aliases")
        db.execute("UPDATE schema_info SET version=1")
    store.initialize()
    with closing(store._connect()) as db:
        assert {table: [tuple(row) for row in db.execute(f"SELECT * FROM {table}")] for table in tables} == before
        assert db.execute("SELECT version FROM schema_info").fetchone()[0] == 3
    assert store.dashboard_snapshot()["assets"] == []  # Legacy coverage is unknown, not invented.


@pytest.mark.parametrize("failure,expected", [(CVEBeaconError("invalid inventory"), 2), (KeyboardInterrupt(), 130)])
def test_scan_attempt_failure_before_result_is_visible(tmp_path, monkeypatch, failure, expected):
    config = tmp_path / "config.toml"
    config.write_text("[inventory]\npath='inventory.csv'\n[state]\ndatabase='state.db'\n", encoding="utf-8")

    def fail(_config, **_options):
        raise failure

    monkeypatch.setattr(cli, "load_inventory", fail)
    assert cli.main(["--config", str(config), "scan"]) == expected
    store = StateStore(tmp_path / "state.db")
    snapshot = store.dashboard_snapshot()
    assert snapshot["attempt"]["status"] == "failed"
    assert snapshot["latest"] is None
    assert "invalid inventory" not in snapshot["attempt"]["message"]


def test_completed_scan_links_attempt_and_preserves_manual_isolation(tmp_path, monkeypatch):
    path = tmp_path / "config.toml"
    path.write_text("[inventory]\npath='inventory.csv'\n[state]\ndatabase='state.db'\n", encoding="utf-8")
    (tmp_path / "inventory.csv").write_text("asset_id,vendor,product,version\na,Acme,Widget,1\n", encoding="utf-8")
    monkeypatch.setattr(cli, "_run_query", lambda config, assets, **kwargs: [QueryResult(assets[0], (), ())])
    assert cli.main(["--config", str(path), "scan"]) == 0
    store = StateStore(load_config(path).database_path)
    data = store.dashboard_snapshot()
    assert data["attempt"]["status"] == "completed"
    assert data["attempt"]["run_id"] == data["latest"]["run_id"]
    assert data["assets"][0]["asset"]["version"] == "1"
    assert cli.main(["--config", str(path), "query", "--vendor", "Acme", "--product", "Widget", "--version", "1"]) == 0
    assert store.dashboard_snapshot()["attempt"] == data["attempt"]


@pytest.mark.parametrize("owner,identifiers", [("b", ("CVE-2026-1111",)), ("a", ("CVE-2026-3333",))])
def test_unreadable_history_only_degrades_relevant_scans(tmp_path, monkeypatch, capsys, owner, identifiers):
    path = tmp_path / "config.toml"
    path.write_text("[inventory]\npath='inventory.csv'\n[state]\ndatabase='state.db'\n", encoding="utf-8", newline="\n")
    inventory = tmp_path / "inventory.csv"
    store = StateStore(tmp_path / "state.db")
    asset = Asset("a", "Acme", "Widget", "1")
    old = ("CVE-2026-1111", "CVE-2026-2222")

    def result(asset, identifiers, coverage=None):
        return QueryResult(asset, tuple(Finding(asset, Vulnerability(cve), Applicability.AFFECTED,
                                                "high", "Match") for cve in identifiers), (), coverage)

    store.record_scan([result(asset, old)])
    with store.transaction() as db:
        db.execute("UPDATE current_findings SET payload_json='{'")
        db.execute("INSERT INTO advisory_aliases VALUES ('a','CVE-2026-4444',?)", (old[0],))
        before = db.execute("SELECT * FROM current_findings ORDER BY cve_id").fetchall()

    def scan(owner, identifiers, coverage=None):
        inventory.write_text(f"asset_id,vendor,product,version\n{owner},Acme,Widget,1\n", encoding="utf-8", newline="\n")
        monkeypatch.setattr(cli, "_run_query", lambda config, assets, **kwargs: [result(assets[0], identifiers, coverage)])
        code = cli.main(["--config", str(path), "scan"])
        return code, capsys.readouterr().err.count("stored finding")

    assert scan("a", (), Applicability.COVERAGE_UNKNOWN) == (4, 1)
    for _ in range(2):
        assert scan(owner, identifiers) == (0, 0)
    with store.reading() as db:
        assert db.execute("SELECT * FROM current_findings WHERE payload_json='{' ORDER BY cve_id").fetchall() == before
        assert db.execute("SELECT status FROM runs ORDER BY rowid DESC LIMIT 1").fetchone()[0] == "completed"
    assert len(store.history(asset_id="a", cve_id=old[0])) == 1
    assert scan("a", ["CVE-2026-4444"]) == (4, 1)
    assert scan("a", old) == (4, 1)
    assert scan("a", old) == (0, 0)
