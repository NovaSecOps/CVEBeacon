"""A completed inventory can contain inconclusive asset checks."""

from dataclasses import replace
from datetime import datetime, timezone
import json

from openpyxl import load_workbook
import pytest

from cvebeacon import cli, dashboard, dashboard_inventory, dashboard_setup, state
from cvebeacon.client_progress import client_progress
from cvebeacon.clients import affected_clients, client_page
from cvebeacon.config import load_config
from cvebeacon.engine import QueryEngine
from cvebeacon.errors import CVEBeaconError, SourceError
from cvebeacon.managed_inventory import client_key
from cvebeacon.models import Evidence, Vulnerability, utc_now
from cvebeacon.sources.nvd import CPECandidate, NVDResult
from cvebeacon.sources.osv import OSVResult
from cvebeacon.state import StateStore
from cvebeacon.stix import export_stix, read_latest_successful_scan
from cvebeacon.watch.messages import webhook_payload
from cvebeacon.watch.statements import build_fields
from test_client_progress import URL, plain
from test_dashboard_page_performance import _summary_values
from test_managed_inventory import write_managed
from test_osv import record
from test_versionless_scan import nvd_evidence
from test_watch_messages import event


PRODUCT = "CVE-2026-1234"
PACKAGE = "CVE-2026-2345"
HEADER = "asset_id,vendor,product,version,ecosystem,client\n"
ROWS = ("Acme,widget,1,", "Acme,empty,1,", "Acme,unknown,1,", "Acme,widget,,",
        ",example,1,PyPI", ",empty,1,PyPI")


def inventory(config, rows):
    config.inventory.path.write_text(HEADER + "".join(
        f"item-{i},{row},Client-{i % 8}\n" for i, row in enumerate(rows)
    ), encoding="utf-8", newline="\n")


def sources(config, *, problem=""):
    engine = QueryEngine(config)
    cpe = "cpe:2.3:a:acme:widget:*:*:*:*:*:*:*:*"
    engine.nvd.resolve_cpes = lambda a: [] if a.product == "unknown" else [
        CPECandidate(cpe.replace("widget", a.product), "", "a", "acme", a.product)]

    def nvd(**kwargs):
        if problem == "outage":
            raise SourceError("nvd", "offline")
        if "empty" in (kwargs.get("cpe_name") or ""):
            return NVDResult()
        return NVDResult(((Vulnerability(PRODUCT), nvd_evidence(cpe)),), problem == "limit")

    engine.nvd.vulnerabilities = nvd
    engine.nvd.by_id = lambda identifier: []
    engine.euvd.search = lambda vendor, product, **kw: [
        (Vulnerability(PRODUCT), Evidence("euvd", "enrichment", "test"))
    ] if product == "widget" and problem != "empty-euvd" else []
    engine._official_evidence = lambda identifier: (Evidence("cve_list", "cna", "test", details={"affected": []}),)
    engine._catalog = lambda name: {}
    engine.osv.query_many = lambda assets: {
        a.target_key: OSVResult((record(aliases=[PACKAGE]),)) if a.product == "example" else OSVResult()
        for a in assets}
    return engine


@pytest.fixture
def mixed(tmp_path, monkeypatch):
    path = tmp_path / "config.toml"
    path.write_text("[inventory]\npath='items.csv'\n[state]\ndatabase='state.db'\n"
                    "[sources]\nepss_enabled=false\nvulncheck_enabled=false\n", encoding="utf-8", newline="\n")
    config = load_config(path)
    monkeypatch.setattr(cli, "QueryEngine", sources)
    for module in (dashboard_inventory, dashboard_setup):
        monkeypatch.setattr(module, "schedule_scan_state", lambda config: "none")
    app = dashboard.create_app(config)
    app.testing = True
    yield config, StateStore(config.database_path), app.test_client()
    app.extensions["dashboard_jobs"].shutdown()


def test_only_a_dashboard_child_uses_the_assigned_scan_id(mixed, monkeypatch):
    config, store, _ = mixed
    inventory(config, [ROWS[0]])
    assigned = "352c2765-f712-5846-a18a-80b245f160c5"
    monkeypatch.setenv("CVEBEACON_DASHBOARD_SCAN_ID", assigned)
    monkeypatch.delenv("CVEBEACON_DASHBOARD_JOB", raising=False)
    assert cli._run_scan(config) in {0, 4}
    assert store.dashboard_snapshot()["latest"]["run_id"] != assigned
    monkeypatch.setenv("CVEBEACON_DASHBOARD_JOB", "1")
    assert cli._run_scan(config) in {0, 4}
    assert store.dashboard_snapshot()["latest"]["run_id"] == assigned


def test_ordinary_inventory_updates_clients_home_alerts_and_exports(mixed):
    config, store, browser = mixed
    inventory(config, [ROWS[i // 8 % len(ROWS)] for i in range(300)])
    for _ in range(2):
        assert cli._run_scan(config) == 4
        data = store.dashboard_snapshot()
        assert data["latest"]["coverage_unknown_count"] == 196
        assert data["latest"]["status"] == data["attempt"]["status"] == "completed"
        assert data["successful"]["run_id"] == data["attempt"]["run_id"]
    scan, clients, total = client_page(config.database_path)
    assert total == 8 and scan.run_id == data["latest"]["run_id"]
    assert sum(c.inconclusive for c in clients) == 196
    assert all((c.affected, c.needs_review, c.review_assets) == (2, 0, 6) for c in clients)
    home = browser.get("/").text
    assert "Latest attempt</a> Finished" in home and "196 assets without a conclusive result" in home
    assert _summary_values(home)["Assets with unknown coverage"] == "148"
    assert 'href="/findings?view=coverage"' in home
    assert "of 196 coverage records" in browser.get("/findings?view=coverage").text
    totals = client_progress(config.database_path, oldest=True)["totals"]
    assert totals["then"] == totals["now"] == (16, 0, 0, 0, 196, 148, 48)
    assert totals["gaps"] == 0
    for url in ("/watch/clients", f"/watch/clients/{client_key('Client-0')}?name=Client-0"):
        text = plain(browser.get(url).text)
        assert "25 assets without a conclusive result" in text and "latest scan or delivery failed" not in text
    impacts = affected_clients(config.database_path, [PRODUCT])
    alert = event(cve_id=PRODUCT)
    fields = build_fields(alert.view, first_seen=None, generated_at=utc_now(), client_impacts=impacts[PRODUCT])
    assert fields["affected_clients"] == ", ".join(c.name for c in clients)
    payload = webhook_payload([alert], {}, clients=impacts)
    assert [row["name"] for row in payload["events"][0]["affected_clients"]] == [c.name for c in clients]
    snapshot = read_latest_successful_scan(config.database_path)
    assert snapshot.run_id == scan.run_id and len(snapshot.findings) == 152


def test_an_update_that_leaves_no_findings_is_progress(mixed, monkeypatch):
    config, _, browser = mixed
    inventory(config, [ROWS[0], ROWS[0], ROWS[0], ROWS[4]])
    assert cli._run_scan(config) in {0, 4}

    def nothing_left(config):
        engine = sources(config)
        engine.nvd.vulnerabilities = lambda **kwargs: NVDResult()
        engine.euvd.search = lambda vendor, product, **kwargs: []
        engine.osv.query_many = lambda assets: {a.target_key: OSVResult() for a in assets}
        return engine

    monkeypatch.setattr(cli, "QueryEngine", nothing_left)
    # Only the product update is known to help. OSV returns the advisories of a package for
    # every version, so an empty answer says nothing about the new one.
    inventory(config, ["Acme,widget,2,", "Acme,unknown,2,", "Acme,empty,1,", ",example,2,PyPI"])
    assert cli._run_scan(config) == 4
    rows = client_progress(config.database_path, oldest=True, printable=True)["clients"]
    assert {row["name"]: (row["gone"], row["held"], row["gaps"]) for row in rows} == {
        "Client-0": (1, 0, 0), "Client-1": (0, 1, 0), "Client-2": (0, 1, 0), "Client-3": (0, 1, 0)}
    one = plain(browser.get(URL + "?oldest=yes&client=Client-0").text)
    assert "Version changed · 1 → 2 · No results for the new version" in one


@pytest.mark.parametrize("then,now", [(False, False), (True, False), (False, True)])
def test_a_source_that_stays_off_does_not_stop_the_comparison(mixed, then, now):
    config, _, _ = mixed
    inventory(config, ["Acme,widget,1,"] * 2)
    assert cli._run_scan(replace(config, sources=replace(config.sources, euvd_enabled=then))) in {0, 4}
    inventory(config, ["Acme,widget,1,", "Acme,empty,2,"])
    assert cli._run_scan(replace(config, sources=replace(config.sources, euvd_enabled=now))) in {0, 4}
    totals = client_progress(config.database_path, oldest=True)["totals"]
    assert (totals["gone"], totals["held"], totals["gaps"]) == ((1, 0, 0) if then == now else (0, 2, 2))


def test_answered_empty_search_is_quiet_but_lost_results_are_held(mixed):
    config, _, browser = mixed
    inventory(config, [ROWS[0], ROWS[1], ROWS[5], ROWS[2]])
    assert cli._run_scan(config) == 4
    inventory(config, [ROWS[1], ROWS[1], ROWS[5], ROWS[2]])
    assert cli._run_scan(config) == 4
    report = client_progress(config.database_path, oldest=True, printable=True)
    assert report["totals"]["gaps"] == report["totals"]["gone"] == 0
    assert report["totals"]["held"] == 1 and report["totals"]["now"][4:] == (4, 4, 0)
    assert not read_latest_successful_scan(config.database_path).findings
    for mode in ("", "&print=yes"):
        text = plain(browser.get(URL + "?oldest=yes" + mode).text)
        assert "Inconclusive assets" in text and "No results" in text
        assert "Incomplete checks can lower counts" not in text and "item-1" not in text
        one = plain(browser.get(URL + "?oldest=yes&client=Client-0" + mode).text)
        assert "No longer found 0" in one and "Not compared · 1" in one
        assert "No results for this asset in the latest scan" in one and PRODUCT in one


def test_only_completed_observations_replace_export_details(mixed, monkeypatch):
    config, store, _ = mixed
    inventory(config, [ROWS[0]])
    assert cli._run_scan(config) == 0
    for problem in ("empty-euvd", "empty-euvd", "outage", "limit"):
        monkeypatch.setattr(cli, "QueryEngine", lambda cfg: sources(cfg, problem=problem))
        assert cli._run_scan(config) == 4
        data = store.dashboard_snapshot()
        if problem in ("empty-euvd", "limit"):
            saved = data["latest"]["run_id"]
            assert data["attempt"]["status"] == "completed"
        else:
            assert data["latest"]["status"] == data["attempt"]["status"] == "failed"
        assert data["latest"]["coverage_unknown_count"] == 1
        snapshot = read_latest_successful_scan(config.database_path)
        assert snapshot.run_id == saved and len(snapshot.findings) == 1
        assert snapshot.findings[0].last_seen == snapshot.completed_at


def test_known_product_epss_during_three_days_without_nvd(mixed, monkeypatch, tmp_path):
    config, store, browser = mixed
    config = replace(config, sources=replace(config.sources, epss_enabled=True))
    inventory(config, [ROWS[0]])

    def engine(cfg):
        built = sources(cfg, problem="outage" if outage else "")
        if outage:
            built.euvd.search = lambda *args: []  # Only the saved target supplies this CVE.
        built.epss.scores = lambda ids: {key: (score, percentile, today.date()) for key in ids}
        return built

    monkeypatch.setattr(cli, "QueryEngine", engine)
    monkeypatch.setattr(cli, "_report_path", lambda cfg, kind: tmp_path / f"scan.{kind}")
    monkeypatch.setattr(state, "_timestamp", lambda: today.isoformat())
    for day, score, percentile in ((3, .05, .4), (4, .65, .95), (5, .2, .7), (6, 0.0, 0.0), (7, .1, .6)):
        today = datetime(2026, 11, day, 12, tzinfo=timezone.utc)
        stamp = today.date().isoformat()
        outage = 4 <= day <= 6
        assert cli._run_scan(config, report={4: "xlsx", 6: "json"}.get(day)) == (4 if outage else 0)
        data = store.dashboard_snapshot()
        row, = data["findings"]
        saved = row["finding"]
        if day == 3:
            baseline = saved
        assert data["assets"][0]["coverage"] == ("coverage_unknown" if outage else None)
        assert row["last_seen"] == ("2026-11-03T12:00:00+00:00" if outage else today.isoformat())
        assert saved["applicability"] == "affected"
        assert len(store.history()) == 1
        vuln = saved["vulnerability"]
        assert (vuln["epss_score"], vuln["epss_percentile"], vuln["epss_date"]) == (score, percentile, stamp)
        evidence, = [e for e in saved["evidence"] if e["source"] == "epss"]
        assert evidence["source_timestamp"] == stamp
        assert evidence["details"] == {"score": score, "percentile": percentile, "score_date": stamp}
        if outage:
            assert [e for e in saved["evidence"] if e["source"] != "epss"] == [
                e for e in baseline["evidence"] if e["source"] != "epss"]

        if day == 4:
            book = load_workbook(tmp_path / "scan.xlsx")
            headers, values = book["Findings"].values
            fields = dict(zip(headers, values))
            assert (fields["EPSS"], fields["EPSS Percentile"], fields["EPSS Date"]) == (score, percentile, stamp)
            entry, = [r for r in book["Evidence"].values if r[2] == "epss"]
            assert json.loads(entry[-1]) == evidence["details"]
        if day == 6:
            result, = json.loads((tmp_path / "scan.json").read_text(encoding="utf-8"))
            assert result["coverage"] == "coverage_unknown"
            reported, = result["findings"]
            assert evidence in reported["evidence"]
            for key in ("epss_score", "epss_percentile", "epss_date"):
                assert reported["vulnerability"][key] == vuln[key]
            for url in ("/findings", "/asset?asset_id=item-0"):
                page = browser.get(url).text
                assert "Retained observation" in page and "2026-11-03 12:00 UTC" in page
                assert f"{score} · Percentile {percentile} · Date {stamp}" in page
        if day in (6, 7):
            path = export_stix(config.database_path, tmp_path / "stix.json", generated_at=today)
            objects = json.loads(path.read_text(encoding="utf-8"))["objects"]
            item, = [obj for obj in objects if obj["type"] == "vulnerability"]
            assert item["name"] == PRODUCT and "epss" in item["x_cvebeacon_sources"]
            assert item["modified"][:10] == ("2026-11-03" if outage else stamp)
            assert "epss_score" not in item
    assert store.history_event(store.history()[0]["event_id"])["finding"] == baseline


def test_disabled_lookup_delivery_failure_and_partial_inventory(mixed, monkeypatch):
    config, store, _ = mixed
    config = replace(config, sources=replace(config.sources, osv_enabled=False))
    inventory(config, [ROWS[4], ROWS[0]])
    assert cli._run_scan(config) == 4
    assert store.dashboard_snapshot()["attempt"]["status"] == "completed"
    assert client_progress(config.database_path)["totals"]["gaps"] == 1

    def failed(*args):
        raise CVEBeaconError("delivery failed")

    with monkeypatch.context() as patch:
        patch.setattr(cli, "configured_channels", lambda cfg: ("teams",))
        patch.setattr(cli, "_notify_pending", failed)
        assert cli._run_scan(config) == 3
    data = store.dashboard_snapshot()
    assert data["latest"]["status"] == "completed" and data["attempt"]["status"] == "failed"
    damaged = write_managed(config.inventory_directory, "Other", "lost")
    damaged.write_text("{", encoding="utf-8", newline="\n")
    assert cli._run_scan(config) == 4
    last = store.dashboard_snapshot()
    assert last["latest"]["status"] == last["attempt"]["status"] == "failed"
    assert last["successful"] == data["successful"]


@pytest.mark.parametrize("problem", ["optional", "required", "limit"])
def test_summary_separates_source_problems_from_asset_results(mixed, monkeypatch, capsys, problem):
    from cvebeacon.models import HealthStatus, SourceHealth

    config, store, _ = mixed
    inventory(config, [ROWS[0], ROWS[0]])
    with sources(config, problem=problem) as engine:
        results = engine.scan(cli._load_inventory(config, config.inventory))
    if problem != "limit":
        name = "vulncheck" if problem == "optional" else "epss"
        failure = SourceHealth(name, HealthStatus.FAILED, utc_now(), "private detail")
        results = [replace(row, source_health=tuple(h for h in row.source_health if h.source != name) + (failure,))
                   for row in results]
    monkeypatch.setattr(cli, "_run_query", lambda *a, **kw: results)
    monkeypatch.setattr(cli, "dashboard_job_id", lambda: 1)
    assert cli.main(["--config", str(config.config_path), "scan"]) == 4
    lines = capsys.readouterr().out.splitlines()
    run = store.dashboard_snapshot()["latest"]["run_id"]
    assert lines[0].startswith(f"run {run}: 2 assets, 2 findings, ")
    assert f"{2 if problem == 'limit' else 0} assets without a conclusive result" in lines[0]
    assert "private detail" not in lines[0]
    if problem == "limit":
        assert "incomplete sources: nvd" in lines[0]
        assert lines[-1] == "Scan completed with asset coverage warnings."
    else:
        assert f"failed sources: {name}" in lines[0] and lines[0].count(name) == 1
        if problem == "optional":
            assert lines[-1] == "Scan completed with optional source warnings."
        else:
            assert len(lines) == 1
    assert store.dashboard_snapshot()["attempt"]["status"] == ("failed" if problem == "required" else "completed")


def test_sources_distinguishes_unidentified_product_from_zero_matches(mixed):
    config, store, browser = mixed
    inventory(config, [ROWS[2], ROWS[1]])
    assert cli._run_scan(config) == 4
    health = [row for row in store.dashboard_snapshot()["health"] if row["source"] == "nvd"]
    assert [row["status"] for row in health] == ["ok", "ok"]
    text = plain(browser.get("/sources").text)
    assert "item-0 nvd Answered Product not identified" in text
    assert "item-1 nvd OK" in text


def test_home_shows_seconds_only_when_the_attempt_is_a_different_scan(mixed, monkeypatch):
    from cvebeacon import state

    config, _, browser = mixed
    inventory(config, [ROWS[0]])
    monkeypatch.setattr(state, "_timestamp", lambda: "2026-01-01T10:00:11+00:00")
    assert cli._run_scan(config) == 0
    assert "10:00:11 UTC" not in browser.get("/").text
    monkeypatch.setattr(state, "_timestamp", lambda: "2026-01-01T10:00:35+00:00")
    monkeypatch.setattr(cli, "QueryEngine", lambda cfg: sources(cfg, problem="outage"))
    assert cli._run_scan(config) == 4
    header = plain(browser.get("/").text).split("Last successful full scan")[1].split("Stale scan data")[0]
    assert "10:00:11 UTC" in header and "10:00:35 UTC" in header
