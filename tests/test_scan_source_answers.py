"""Regression checks for complete inventories and source answers."""

from dataclasses import replace
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from cvebeacon import cli
from cvebeacon.client_progress import client_progress
from cvebeacon.errors import SourceError
from cvebeacon.models import Evidence, Vulnerability
from cvebeacon.sources.euvd import EUVDSource
from cvebeacon.sources.nvd import NVDResult
from cvebeacon.sources.osv import OSVResult
from cvebeacon.stix import read_latest_successful_scan
from test_osv import record
from test_scan_asset_limits import states, write
from test_scan_completion import PACKAGE, PRODUCT, ROWS, inventory, mixed, sources  # noqa: F401
from test_web_inventory import config_file, snapshot


WEB_ID = "web-" + "a" * 32


def web_row(asset_id):
    return dict(asset_id=asset_id, vendor="Acme", product="widget", version="1", client="Client-0")


def test_an_unreadable_web_snapshot_cannot_replace_the_last_full_scan(mixed, capsys):
    config, store, _ = mixed
    config = replace(config, inventory=replace(config.inventory, web_snapshots=True))
    inventory(config, [ROWS[0]])
    directory = config.database_path.parent / "web-inventory"
    snapshot(directory, rows=[web_row(WEB_ID)])
    assert cli._run_scan(config) == 0
    previous = read_latest_successful_scan(config.database_path)
    (directory / "acme.json.manifest.json").unlink()
    assert cli._run_scan(config, report="json") == 4
    assert "Report not written" in capsys.readouterr().err
    assert states(store)[:2] == ("failed", "failed")
    assert read_latest_successful_scan(config.database_path).run_id == previous.run_id


@pytest.mark.parametrize("asset_id,gone,held", [(WEB_ID, 0, 1), (WEB_ID + "-m", 1, 0)])
def test_a_product_missing_from_a_web_detection_is_not_reported_as_gone(mixed, asset_id, gone, held):
    config, store, _ = mixed
    config = replace(config, inventory=replace(config.inventory, web_snapshots=True))
    inventory(config, [ROWS[2]])
    directory = config.database_path.parent / "web-inventory"
    other = dict(web_row("site"), product="empty")
    snapshot(directory, rows=[web_row(asset_id), other])
    cli._run_scan(config)
    snapshot(directory, partial=True, rows=[other])
    cli._run_scan(config)
    assert states(store)[:2] == ("completed", "completed")
    row = next(row for row in client_progress(config.database_path, oldest=True)["clients"]
               if row["name"] == "Client-0")
    assert (row["gone"], row["held"]) == (gone, held)


def test_an_unreadable_snapshot_folder_stops_the_scan(mixed, monkeypatch):
    from cvebeacon.errors import StateError
    from cvebeacon.inventory import load_inventory

    config, _, _ = mixed
    config = replace(config, inventory=replace(config.inventory, web_snapshots=True))
    inventory(config, [ROWS[0]])
    directory = config.database_path.parent / "web-inventory"
    snapshot(directory)
    original = Path.iterdir

    def refuse(path):
        if path == directory:
            raise PermissionError
        return original(path)

    monkeypatch.setattr(Path, "iterdir", refuse)
    with pytest.raises(StateError, match="could not be read"):
        load_inventory(config.inventory, snapshot_directory=directory)


@pytest.mark.parametrize("lookup", [False, True])
@pytest.mark.parametrize("bad", [
    {"id": "EUVD-2026-2", "alternativeNames": PACKAGE},
    {"id": "EUVD-2026-2", "aliases": {"name": PACKAGE}},
    {"id": "EUVD-2026-2", "aliases": [{"name": PACKAGE}]},
])
def test_one_unreadable_euvd_row_cannot_pass_as_a_complete_answer(lookup, bad):
    items = [bad] if lookup else [{"id": "EUVD-2026-1", "aliases": [PRODUCT]}, bad]
    source = EUVDSource(SimpleNamespace(get_json=lambda *a, **kw: {"items": items, "total": len(items)}))
    with pytest.raises(SourceError):
        source.search("Acme", "widget", identifier=PACKAGE if lookup else None)


def test_an_euvd_row_with_a_direct_cve_id_has_an_identifier():
    source = EUVDSource(SimpleNamespace(get_json=lambda *a, **kw: {"items": [{"id": PRODUCT}], "total": 1}))
    assert [v.cve_id for v, _ in source.search("Acme", "widget")] == [PRODUCT]


@pytest.mark.parametrize("reply,expected", [
    ("absent", "completed"), ("present", "failed"), ("timeout", "failed"),
    ("disabled", "failed"), ("server-error", "failed"),
])
def test_an_euvd_only_cve_needs_an_independent_answer_before_accepting_a_404(mixed, monkeypatch, reply, expected):
    config, store, _ = mixed
    if reply == "disabled":
        config = replace(config, sources=replace(config.sources, nvd_enabled=False))
    inventory(config, [ROWS[0]])

    def engine(config):
        built = sources(config)
        records = built.nvd.vulnerabilities().records
        built.nvd.vulnerabilities = lambda **kwargs: NVDResult()

        def by_id(identifier):
            assert identifier == PRODUCT and reply not in {"disabled", "server-error"}
            if reply == "timeout":
                raise SourceError("nvd", "timeout")
            return list(records) if reply == "present" else []

        def missing(identifier):
            raise SourceError("cve_list", "unavailable", status_code=500 if reply == "server-error" else 404)

        built.nvd.by_id = by_id
        built._official_evidence = missing
        return built

    monkeypatch.setattr(cli, "QueryEngine", engine)
    for _ in range(2):
        assert cli._run_scan(config) == 4
        assert states(store) == (expected, expected, 1)
    if expected == "completed":
        assert read_latest_successful_scan(config.database_path).findings[0].applicability == "needs_review"


def test_an_unpublished_package_alias_is_not_a_complete_metadata_lookup(mixed, monkeypatch):
    config, store, _ = mixed
    inventory(config, [ROWS[4]])

    def engine(config):
        built = sources(config)

        def missing(identifier):
            raise SourceError("cve_list", "absent", status_code=404)

        built._official_evidence = missing
        return built

    monkeypatch.setattr(cli, "QueryEngine", engine)
    assert cli._run_scan(config) == 4
    assert states(store) == ("completed", "completed", 1)
    assert any("unpublished" in item["message"] for item in store.dashboard_snapshot()["health"]
               if item["source"] == "cve_list")


@pytest.mark.parametrize("failed", [False, True])
def test_osv_limit_is_local_but_a_record_failure_is_not(mixed, monkeypatch, failed):
    from cvebeacon.sources import osv

    config, store, _ = mixed
    inventory(config, [ROWS[4]])
    monkeypatch.setattr(osv, "ADVISORY_LIMIT", 2)

    def engine(config):
        built = sources(config)
        del built.osv.query_many
        built.osv.http.post_json = lambda *a, **kw: {
            "results": [{"vulns": [{"id": f"TEST-{i}"} for i in range(3)]}]}

        def get(identifier):
            if identifier == "TEST-1" and failed:
                raise SourceError("osv", "timeout")
            return record(id=identifier, aliases=[])

        built.osv.record = get
        return built

    monkeypatch.setattr(cli, "QueryEngine", engine)
    assert cli._run_scan(config) == 4
    expected = "failed" if failed else "completed"
    assert states(store) == (expected, expected, 1)
    if not failed:
        assert client_progress(config.database_path)["clients"][0]["gaps"] == 1


def test_a_package_that_was_never_sent_is_not_an_empty_search(mixed):
    config, store, _ = mixed
    write(config, "host,,,pkg:deb/debian/example@1?arch=amd64,,,Client-1")
    assert cli._run_scan(config) == 4
    assert states(store) == ("completed", "completed", 1)
    row, = client_progress(config.database_path)["clients"]
    assert row["now"][4:] == (1, 0, 0)
    assert row["gaps"] == 1


@pytest.mark.parametrize("reason", ["version-unknown", "version-conflict", "no-technologies"])
def test_a_complete_web_observation_can_be_inconclusive(mixed, reason):
    config, store, _ = mixed
    config = replace(config, inventory=replace(config.inventory, web_snapshots=True))
    inventory(config, [ROWS[0]])
    directory = config.database_path.parent / "web-inventory"
    snapshot(directory, partial=True)
    path = directory / "acme.json.manifest.json"
    manifest = json.loads(path.read_text(encoding="utf-8"))
    manifest["omissions"] = [reason]
    path.write_text(json.dumps(manifest), encoding="utf-8", newline="\n")
    assert cli._run_scan(config) == 4
    assert states(store) == ("completed", "completed", 1)


def test_a_skipped_snapshot_does_not_produce_a_partial_export(mixed, tmp_path):
    config, _, _ = mixed
    inventory(config, [ROWS[0]])
    config.config_path.write_text("[inventory]\npath='items.csv'\nweb_snapshots=true\n[state]\ndatabase='state.db'\n",
                                  encoding="utf-8", newline="\n")
    directory = config.database_path.parent / "web-inventory"
    snapshot(directory)
    (directory / "acme.json.manifest.json").unlink()
    output = tmp_path / "out.json"
    assert cli.main(["--config", str(config.config_path), "export", "--format", "json", "--output", str(output)]) == 4
    assert not output.exists()


@pytest.mark.parametrize("later", ["no-rows", "another-cve", "euvd-disabled"])
def test_an_euvd_only_cve_that_euvd_drops_does_not_fail_every_later_scan(mixed, monkeypatch, later):
    config, store, _ = mixed
    inventory(config, [ROWS[0]])
    listed = [PRODUCT]

    def engine(config):
        built = sources(config)
        built.nvd.vulnerabilities = lambda **kwargs: NVDResult()
        built.euvd.search = lambda vendor, product, **kwargs: [
            (Vulnerability(name), Evidence("euvd", "enrichment", "test")) for name in listed]
        official = built._official_evidence

        def evidence(identifier):
            if identifier == PRODUCT:
                raise SourceError("cve_list", "absent", status_code=404)
            return official(identifier)

        built._official_evidence = evidence
        return built

    monkeypatch.setattr(cli, "QueryEngine", engine)
    assert cli._run_scan(config) == 4
    assert states(store)[:2] == ("completed", "completed")
    listed[:] = [PACKAGE] if later == "another-cve" else []
    if later == "euvd-disabled":
        config = replace(config, sources=replace(config.sources, euvd_enabled=False))
    for _ in range(2):
        assert cli._run_scan(config) == 4
        assert states(store)[:2] == ("completed", "completed")
    kept = {f.finding["vulnerability"]["cve_id"]: f.applicability
            for f in read_latest_successful_scan(config.database_path).findings}
    assert kept[PRODUCT] == "needs_review"


@pytest.mark.parametrize("supplied", [True, False])
def test_an_unreadable_web_snapshot_does_not_fail_the_update_check(tmp_path, capsys, monkeypatch, supplied):
    config = config_file(tmp_path, enabled=True, path=supplied)
    saved = snapshot(config.database_path.parent / "web-inventory")
    Path(str(saved) + ".manifest.json").unlink()
    arguments = ["--config", str(config.config_path), "doctor", "--allow-watch-only", "--local-state"]
    assert cli.main(arguments) == 2
    capsys.readouterr()
    monkeypatch.setenv("CVEBEACON_UPDATE_CHILD", "1")
    assert cli.main(arguments) == 0
    assert "could not be read" in json.loads(capsys.readouterr().out)["managed_inventory"][0]


@pytest.mark.parametrize("status,expected", [(404, "completed"), (503, "failed")])
def test_an_advisory_that_osv_deleted_does_not_fail_every_later_scan(mixed, monkeypatch, status, expected):
    config, store, _ = mixed
    inventory(config, [ROWS[4]])
    assert cli._run_scan(config) == 0

    def engine(config):
        built = sources(config)
        built.osv.query_many = lambda assets: {a.target_key: OSVResult() for a in assets}

        def deleted(identifier):
            raise SourceError("osv", f"HTTP {status}", status_code=status)

        built.osv.record = deleted
        return built

    monkeypatch.setattr(cli, "QueryEngine", engine)
    for _ in range(2):
        assert cli._run_scan(config) == 4
        assert states(store)[:2] == (expected, expected)
    if expected == "completed":
        row, = client_progress(config.database_path, oldest=True)["clients"]
        assert (row["gone"], row["held"], row["gaps"]) == (0, 1, 1)


def test_an_unreadable_web_snapshot_names_its_client(mixed):
    from cvebeacon.inventory import load_inventory
    from cvebeacon.web_assets import client_key, paths, save_allowlist

    config, _, _ = mixed
    config = replace(config, inventory=replace(config.inventory, web_snapshots=True))
    inventory(config, [ROWS[0]])
    allowlist, saved = paths(config, "Acme")
    save_allowlist(allowlist, {"client": "Acme", "assets": []})
    for name in (client_key("Acme"), "other"):
        snapshot(saved.parent, name=name, asset_id=name)
        (saved.parent / f"{name}.json.manifest.json").unlink()
    warnings = []
    load_inventory(config.inventory, snapshot_directory=saved.parent, managed_warnings=warnings)
    named, unknown = sorted(warnings, key=lambda text: "other.json" in text)
    assert "'Acme'" in named and "remove all its sites" in named and client_key("Acme") not in named
    assert "other.json" in unknown and "administrator" in unknown


def test_inventory_warns_about_damaged_detections_but_skips_sidecars(tmp_path):
    from html import unescape
    from cvebeacon import dashboard
    from test_scan_refresh_gaps import damaged_detection

    config = config_file(tmp_path, enabled=True)
    damaged_detection(config)
    directory = config.database_path.parent / "web-inventory"
    snapshot(directory)
    (directory / "acme.json.reported.json").write_text("{}", encoding="utf-8", newline="\n")
    app = dashboard.create_app(config)
    try:
        text = unescape(app.test_client().get("/inventory").text)
    finally:
        app.extensions["dashboard_jobs"].shutdown()
    assert "saved web detection for 'Example'" in text and "run detection again" in text
    assert "review.json" not in text and "reported.json" not in text and text.count(">1</td>") == 2
