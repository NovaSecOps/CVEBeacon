"""An absent record is different from an unavailable inventory or record service."""

from contextlib import closing
from importlib.metadata import version
import json
from pathlib import Path
import sqlite3

import httpx
import pytest

from cvebeacon import cli, package_query, update_transaction
from cvebeacon.client_progress import client_progress
from cvebeacon.http import HttpClient
from cvebeacon.models import Evidence, Vulnerability
from cvebeacon.sources.nvd import NVDResult
from cvebeacon.stix import read_latest_successful_scan
from cvebeacon.web_assets import paths, save_allowlist
from test_managed_inventory import write_managed
from test_osv import record
from test_scan_asset_limits import states
from test_scan_completion import PACKAGE, PRODUCT, ROWS, inventory, mixed, sources  # noqa: F401
from test_web_inventory import config_file, snapshot


def damaged_detection(config):
    allowlist, output = paths(config, "Example")
    save_allowlist(allowlist, {"client": "Example", "assets": []})
    snapshot(output.parent, name=output.stem, client="Example")
    Path(str(output) + ".manifest.json").unlink()


def test_legacy_update_health_uses_the_admitted_transaction(tmp_path, monkeypatch, capsys):
    config = config_file(tmp_path, enabled=True)
    damaged_detection(config)
    write_managed(config.inventory_directory, "Other", "other").write_text("{", encoding="utf-8", newline="\n")
    args = ["--config", str(config.config_path), "doctor"]
    flags = ["--local-state", "--allow-watch-only"]
    monkeypatch.delenv("CVEBEACON_UPDATE_CHILD", raising=False)
    monkeypatch.setattr(update_transaction, "installation_prefix", lambda: tmp_path)
    assert cli.main(args + flags) == 2
    # The 0.4.0 updater sets no environment marker. Use its actual journal format.
    transaction = dict(format=1, kind="apply", id="a" * 32, old="0.4.0", new=version("cvebeacon"),
                       config=str(config.config_path), phase="health", snapshot_ready=True,
                       backup="20260101T000000-" + "a" * 32, manifest_sha256="b" * 64)
    journal = tmp_path / update_transaction.JOURNAL
    journal.write_text(json.dumps(transaction), encoding="utf-8", newline="\n")
    assert cli.main(args) == 2
    assert cli.main(args + flags[:1]) == 2
    capsys.readouterr()
    assert cli.main(args + flags) == 0
    checks = json.loads(capsys.readouterr().out)
    assert len(checks["managed_inventory"]) == 2 and "Example" in str(checks["managed_inventory"])
    # Any other phase is refused before the check starts.
    journal.write_text(json.dumps({**transaction, "phase": "switching"}), encoding="utf-8", newline="\n")
    assert cli.main(args + flags) == 2
    journal.unlink()
    assert cli.main(args + flags) == 2


@pytest.mark.parametrize("problem", ["collision", "configured", "folder"])
def test_update_warning_does_not_hide_inventory_errors(tmp_path, monkeypatch, problem):
    config = config_file(tmp_path, enabled=True)
    damaged_detection(config)
    if problem == "collision":
        write_managed(config.inventory_directory, "Other", "supplied")
    if problem == "configured":
        config.inventory.path.unlink()
    if problem == "folder":
        original = Path.iterdir

        def unreadable(path):
            if path == config.database_path.parent / "web-inventory":
                raise PermissionError
            return original(path)

        monkeypatch.setattr(Path, "iterdir", unreadable)
    args = ["--config", str(config.config_path), "doctor", "--allow-watch-only", "--local-state"]
    monkeypatch.delenv("CVEBEACON_UPDATE_CHILD", raising=False)
    assert cli.main(args) == 2
    monkeypatch.setenv("CVEBEACON_UPDATE_CHILD", "1")
    assert cli.main(args) == 2


def test_scan_warning_identifies_the_client_on_the_command_line(tmp_path, caplog):
    config = config_file(tmp_path, enabled=True)
    damaged_detection(config)
    assert cli.main(["--config", str(config.config_path), "scan"]) == 4
    assert "saved web detection for 'Example'" in caplog.text


@pytest.fixture
def replies(mixed, monkeypatch):
    config, store, _ = mixed
    rows = [record(aliases=[PACKAGE])]
    listed = [PRODUCT]
    missing = {}
    calls = []

    def respond(request):
        name = request.url.path.rsplit("/", 1)[-1].removesuffix(".json")
        if name == "querybatch":
            return httpx.Response(200, json={"results": [{"vulns": [{"id": row["id"]} for row in rows]}]})
        calls.append(name)
        status = missing.get(name, missing.get(request.url.host))
        if status:
            return httpx.Response(status)
        if request.url.host == "api.osv.dev":
            return httpx.Response(200, json=next((r for r in rows if r["id"] == name), record(id=name)))
        affected = [{"vendor": "Acme", "product": "widget", "versions": [{"version": "1", "status": "affected"}]}]
        return httpx.Response(200, json={
            "dataVersion": "5.1", "cveMetadata": {"cveId": name, "state": "PUBLISHED"},
            "containers": {"cna": {"affected": affected, "metrics": [{"cvssV3_1": {"version": "3.1", "baseScore": 8.7}}]}},
        })

    def engine(config):
        built = sources(config)
        del built._official_evidence, built.osv.query_many
        built.cve.http = built.osv.http = HttpClient(config.http, client=client, sleep=lambda _: None)
        built.nvd.vulnerabilities = lambda **kwargs: NVDResult()
        built.euvd.search = lambda vendor, product, **kw: [
            (Vulnerability(name), Evidence("euvd", "independent_enrichment", "test", details={"products": []}))
            for name in listed if product]
        return built

    monkeypatch.setattr(cli, "QueryEngine", engine)
    with httpx.Client(transport=httpx.MockTransport(respond)) as client:
        yield config, store, rows, listed, missing, calls


def test_a_cve_that_never_had_a_record_stays_current(replies):
    config, store, rows, listed, missing, calls = replies
    inventory(config, [ROWS[0]])
    missing[PRODUCT] = 404
    for _ in range(3):
        assert cli._run_scan(config) == 4
        assert states(store)[0] == "completed"
        saved, = store.latest_findings()
        assert saved["applicability"] == "needs_review"
        with sqlite3.connect(config.database_path) as db:
            seen, = db.execute("SELECT last_seen=(SELECT max(completed_at) FROM runs) FROM current_findings").fetchone()
        assert seen
        assert len(store.history()) == 1
    # Its first official record is news.
    missing.clear()
    assert cli._run_scan(config) == 0
    assert store.latest_findings()[0]["applicability"] == "affected"
    assert len(store.history()) == 2


def test_a_package_cve_that_never_had_a_record_still_updates(replies):
    config, store, rows, listed, missing, calls = replies
    inventory(config, [ROWS[4]])
    missing[PACKAGE] = 404
    for changed, applicability in (({}, "affected"), ({"withdrawn": "2026-01-01T00:00:00Z"}, "needs_review"),
                                   ({}, "affected"), ({}, "affected")):
        rows[:] = [record(aliases=[PACKAGE], **changed)]
        assert cli._run_scan(config) == 4
        assert states(store)[0] == "completed"
        saved, = store.latest_findings()
        assert (saved["applicability"], saved["vulnerability"]["rejected"]) == (applicability, bool(changed))
    # New, withdrawn and affected again. The repeated answer is no news.
    assert len(store.history()) == 3


def test_an_unpublished_alias_does_not_freeze_the_score_of_another(replies, monkeypatch):
    config, store, rows, listed, missing, calls = replies
    inventory(config, [ROWS[4]])
    rows[:] = [record(aliases=[PACKAGE, PRODUCT])]
    missing[PRODUCT] = 404
    assert cli._run_scan(config) == 4
    assert store.latest_findings()[0]["vulnerability"]["cvss_score"] == 8.7
    monkeypatch.setattr(package_query, "best_cvss", lambda *args: (5.0, None, "3.1"))
    assert cli._run_scan(config) == 4
    assert states(store)[0] == "completed"
    assert store.latest_findings()[0]["vulnerability"]["cvss_score"] == 5.0
    assert len(store.history()) == 2


@pytest.mark.parametrize("original", [record(aliases=[]), record(id="PYSEC-2026-9", aliases=["GHSA-aaaa-bbbb-cccc"])])
def test_deleted_native_advisory_survives_two_completed_scans_and_return(replies, original):
    config, store, rows, listed, missing, calls = replies
    inventory(config, [ROWS[4]])
    rows[:] = [original]
    assert cli._run_scan(config) == 0
    rows.clear()
    missing[original["id"]] = 404
    for _ in range(2):
        assert cli._run_scan(config) == 4
        assert states(store)[0] == "completed"
        latest, = read_latest_successful_scan(config.database_path).findings
        assert latest.finding["vulnerability"]["advisory_id"] == original["id"]
        assert latest.finding["vulnerability"]["cve_id"] is None
        assert latest.applicability == "needs_review"
        row, = client_progress(config.database_path, oldest=True)["clients"]
        assert (row["gone"], row["held"], row["gaps"]) == (0, 1, 1)
    rows.append(original)
    missing.clear()
    assert cli._run_scan(config) == 0
    assert len(store.history()) == 1


def test_deleted_and_renamed_advisories_do_not_hide_an_outage_or_repeat_alerts(replies):
    config, store, rows, listed, missing, calls = replies
    inventory(config, [ROWS[4]])
    first = rows[0]
    second = record(id="OTHER-2026-1", aliases=[PRODUCT])
    rows.append(second)
    assert cli._run_scan(config) == 0
    rows[:] = [record(id="OTHER-2026-2", aliases=[first["id"], PACKAGE, PRODUCT])]
    missing[first["id"]] = 404
    for status in (404, 503, 404):
        missing[second["id"]] = status
        assert cli._run_scan(config) == 4
        assert states(store)[0] == ("failed" if status == 503 else "completed")
        assert len(store.history()) == 2
        report = client_progress(config.database_path, oldest=True)
        assert not report["clients"][0]["gone"]
    rows.extend([first, second])
    missing.clear()
    assert cli._run_scan(config) == 0
    assert len(store.history()) == 2
    assert not client_progress(config.database_path, oldest=True)["clients"][0]["gone"]


def test_reports_recheck_web_only_inputs_when_a_manifest_changes(tmp_path):
    from cvebeacon import dashboard
    from test_dashboard_accounts import BOOTSTRAP, PASSWORD, UserStore, csrf, login

    config = config_file(tmp_path, enabled=True)
    UserStore(config.watch.users_database).add("admin", password=PASSWORD, is_admin=True, authorization=BOOTSTRAP)
    app = dashboard.create_app(config)
    try:
        browser = app.test_client()
        login(browser, "admin")
        assert "Generate and download" in browser.get("/reports").text
        damaged_detection(config)
        page = browser.get("/reports")
        assert "Example" in page.text and "Generate and download" not in page.text
        assert browser.post("/reports", data={"csrf": csrf(browser), "format": "json"}).status_code == 409
        _, output = paths(config, "Example")
        snapshot(output.parent, name=output.stem, client="Example")
        assert "Generate and download" in browser.get("/reports").text
    finally:
        app.extensions["dashboard_jobs"].shutdown()


@pytest.fixture
def scored_euvd(replies, monkeypatch):
    from cvebeacon.sources.euvd import EUVDSource

    listed = replies[3]
    build = cli.QueryEngine
    catalog = {}

    def engine(config):
        def search(vendor, product, **kw):
            return [EUVDSource.parse_item(dict(id="EUVD-2026-1111", aliases=[name], baseScore=9.9,
                                               baseScoreVersion="3.1"))
                    for name in listed if kw.get("identifier", name) == name]

        built = build(config)
        built.euvd.search = search
        built._catalog = lambda source: catalog if source == "cisa_kev" else {}
        return built

    monkeypatch.setattr(cli, "QueryEngine", engine)
    return catalog


def test_missing_euvd_cannot_mask_another_alias_score(replies, scored_euvd, monkeypatch):
    config, store, rows, listed, missing, _ = replies
    inventory(config, [ROWS[4]])
    rows[:] = [record(aliases=[PRODUCT, PACKAGE])]
    missing[PRODUCT] = 404
    assert cli._run_scan(config) == 4
    assert store.latest_findings()[0]["vulnerability"]["cvss_score"] == 9.9
    listed.clear()
    for score, version in ((5.0, "3.1"), (8.0, "4.0")):
        monkeypatch.setattr(package_query, "best_cvss", lambda *args: (score, None, version))
        assert cli._run_scan(config) == 4
        saved = store.latest_findings()[0]["vulnerability"]
        assert (saved["cvss_score"], saved["cvss_version"]) == (score, version)
    assert len(store.history()) == 3


def test_missing_euvd_allows_withdrawal_upgrade_and_reinstatement(replies, scored_euvd):
    config, store, rows, listed, missing, _ = replies
    inventory(config, [ROWS[4]])
    listed[:] = [PACKAGE]
    missing[PACKAGE] = 404
    assert cli._run_scan(config) == 4
    listed.clear()
    for version, withdrawn in (("1", True), ("1.1", True), ("1.1", False)):
        inventory(config, [f",example,{version},PyPI"])
        changes = {"withdrawn": "2026-01-01T00:00:00Z"} if withdrawn else {}
        rows[:] = [record(aliases=[PACKAGE], **changes)]
        assert cli._run_scan(config) == 4
        saved, = store.latest_findings()
        assert saved["asset"]["version"] == version
        assert saved["vulnerability"]["rejected"] == withdrawn
        assert saved["applicability"] == ("needs_review" if withdrawn else "affected")
    assert len(store.history()) == 3


def test_unpublished_product_upgrade_is_current(replies, scored_euvd):
    config, store, _, _, missing, _ = replies
    inventory(config, [ROWS[0]])
    assert cli._run_scan(config) == 0
    missing[PRODUCT] = 404
    assert cli._run_scan(config) == 4
    inventory(config, ["Acme,widget,2,"])
    assert cli._run_scan(config) == 4
    saved, = store.latest_findings()
    assert saved["asset"]["version"] == "2" and saved["applicability"] == "needs_review"


def test_one_missing_package_advisory_after_upgrade(replies):
    config, store, rows, _, missing, _ = replies
    inventory(config, [ROWS[4]])
    rows.append(record(id="OTHER-2026-1", aliases=[PRODUCT]))
    assert cli._run_scan(config) == 0
    first = rows.pop(0)
    missing[first["id"]] = 404
    inventory(config, [",example,1.1,PyPI"])
    assert cli._run_scan(config) == 0
    row, = client_progress(config.database_path, oldest=True)["clients"]
    assert (row["gone"], row["held"]) == (0, 1)
    rows.append(first)
    missing.clear()
    assert cli._run_scan(config) == 0
    assert len(store.history()) == 2
    inventory(config, [",example,2.1,PyPI"])
    assert cli._run_scan(config) == 0
    row, = client_progress(config.database_path, oldest=True)["clients"]
    assert (row["gone"], row["held"]) == (2, 0)
    first["withdrawn"] = "2026-10-01T00:00:00Z"
    assert cli._run_scan(config) == 4
    row, = client_progress(config.database_path, oldest=True)["clients"]
    assert row["gone"] == 1 and row["now"][2] == 1


@pytest.mark.parametrize("entry", ["purl", "spelling", "rollback"])
def test_missing_package_advisory_after_a_changed_entry(replies, entry):
    config, store, rows, _, _, _ = replies
    inventory(config, [ROWS[4]])
    rows.append(record(id="OTHER-2026-1", aliases=[PRODUCT]))
    assert cli._run_scan(config) == 0
    if entry == "rollback":  # Version 2.1 is excluded, so the last scan starts a new search.
        inventory(config, [",example,2.1,PyPI"])
        assert cli._run_scan(config) == 0
        inventory(config, [ROWS[4]])
    del rows[0]
    if entry == "purl":
        config.inventory.path.write_text("asset_id,purl,client\nitem-0,pkg:pypi/example@1,Client-0\n",
                                         encoding="utf-8", newline="\n")
    elif entry == "spelling":
        inventory(config, [ROWS[4].replace("example", "Example")])
    cli._run_scan(config)
    assert states(store)[0] == "completed"
    row, = client_progress(config.database_path, oldest=True)["clients"]
    assert (row["gone"], row["held"]) == (0, 1)


@pytest.mark.parametrize("command", ["doctor", "scan"])
@pytest.mark.parametrize("operation", ["lstat", "iterdir"])
def test_cannot_access_client_lists(tmp_path, monkeypatch, capsys, command, operation):
    config = config_file(tmp_path)
    write_managed(config.inventory_directory, "Other", "other")
    original = getattr(Path, operation)

    def deny(path, *args, **kwargs):
        if (path.parent if operation == "lstat" else path) == config.inventory_directory:
            raise PermissionError("private detail")
        return original(path, *args, **kwargs)

    monkeypatch.setattr(Path, operation, deny)
    assert cli.main(["--config", str(config.config_path), command]) == 2
    error = capsys.readouterr().err
    assert "client lists" in error and "permissions" in error and "private detail" not in error
