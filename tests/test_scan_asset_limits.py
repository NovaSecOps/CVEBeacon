"""A limit of one asset must not fail a scan or look like a repair."""

from dataclasses import replace

import pytest

from cvebeacon import cli
from cvebeacon.client_progress import client_progress
from cvebeacon.errors import SourceError
from cvebeacon.models import Applicability, HealthStatus
from cvebeacon.sources.nvd import NVDResult
from cvebeacon.sources.osv import OSVResult
from cvebeacon.sources.shodan_cvedb import ShodanCVEDBSource
from cvebeacon.stix import read_latest_successful_scan
from test_osv import record
from test_scan_completion import PACKAGE, ROWS, inventory, mixed, sources  # noqa: F401

HEADER = "asset_id,product,version,purl,repository,commit,client\n"


def write(config, *rows):
    config.inventory.path.write_text(HEADER + "".join(f"{row}\n" for row in rows), encoding="utf-8", newline="\n")


def states(store):
    data = store.dashboard_snapshot()
    return data["latest"]["status"], data["attempt"]["status"], data["latest"]["coverage_unknown_count"]


@pytest.mark.parametrize("purl", [
    "pkg:deb/debian/openssl@3.0.1?arch=amd64&distro=debian-12", "pkg:rpm/fedora/curl@8.0?arch=x86_64",
    "pkg:npm/left@1.0.0?vcs_url=example", "pkg:docker/library/nginx@1.27"])
def test_a_package_that_osv_cannot_look_up_does_not_fail_the_scan(mixed, monkeypatch, purl):
    config, store, _ = mixed

    def engine(config):
        built = sources(config)
        del built.osv.query_many  # The real method must send nothing for this identity.
        built.osv.http.post_json = lambda *args, **kwargs: pytest.fail("identity was sent")
        return built

    monkeypatch.setattr(cli, "QueryEngine", engine)
    write(config, f"host-1,,,{purl},,,Client-1")
    assert cli._run_scan(config) == 4
    assert states(store) == ("completed", "completed", 1)
    asset, = store.dashboard_snapshot()["assets"]
    assert asset["coverage"] == "coverage_unknown" and "not supported" in asset["coverage_reason"]


def test_the_result_limit_of_a_product_without_version_stays_with_that_asset(mixed, monkeypatch):
    config, store, _ = mixed
    monkeypatch.setattr(cli, "QueryEngine", lambda config: sources(config, problem="limit"))
    inventory(config, [ROWS[3], ROWS[4]])
    for _ in range(2):
        assert cli._run_scan(config) == 4
    assert states(store) == ("completed", "completed", 1)
    health = {(row["asset_id"], row["source"]): row["status"] for row in store.dashboard_snapshot()["health"]}
    assert health["item-0", "nvd"] == "degraded"
    rows = client_progress(config.database_path, oldest=True, printable=True)["clients"]
    assert {row["name"]: row["gaps"] for row in rows} == {"Client-0": 1, "Client-1": 0}


@pytest.mark.parametrize("known,code,status", [(False, 404, "completed"), (True, 404, "failed"), (False, 500, "failed")])
def test_only_a_cve_that_nvd_does_not_know_either_may_lack_an_official_record(mixed, monkeypatch, known, code, status):
    config, store, _ = mixed

    def engine(config):
        built = sources(config)
        if known:
            built.nvd.by_id = lambda identifier: list(built.nvd.vulnerabilities().records)

        def missing(identifier):
            raise SourceError("cve_list", f"HTTP {code}", status_code=code)

        built._official_evidence = missing
        return built

    monkeypatch.setattr(cli, "QueryEngine", engine)
    inventory(config, [ROWS[4]])
    cli._run_scan(config)
    assert states(store)[:2] == (status, status)


def test_an_optional_source_does_not_fail_the_attempt(mixed, monkeypatch):
    config, store, _ = mixed

    def down(*args, **kwargs):
        raise SourceError("shodan_cvedb", "HTTP 500")

    for name in ("discover", "lookup"):
        monkeypatch.setattr(ShodanCVEDBSource, name, down)
    inventory(config, [ROWS[0]])
    config = replace(config, sources=replace(config.sources, shodan_cvedb_enabled=True))
    assert cli._run_scan(config) == 4
    assert states(store)[:2] == ("completed", "completed")


def test_an_empty_package_answer_is_no_repair_but_a_new_commit_is(mixed, monkeypatch):
    config, _, _ = mixed
    git = "https://example.com/a"

    def engine(config, empty=False):
        built = sources(config)
        package = record(aliases=[PACKAGE])
        source = dict(package, affected=[{"ranges": [
            {"type": "GIT", "repo": git, "events": [{"introduced": "0"}]}]}])
        built.osv.query_many = lambda assets: {a.target_key: OSVResult() if empty else OSVResult(
            (source if a.commit else package,), matched_ids=frozenset({package["id"]})) for a in assets}
        built.osv.record = lambda identifier: source
        return built

    monkeypatch.setattr(cli, "QueryEngine", engine)
    write(config, "pip,,,pkg:pypi/example@1,,,Client-1", f"git,lib,,,{git},{'a' * 40},Client-2",
          f"same,lib,,,{git},{'c' * 40},Client-3")
    assert cli._run_scan(config) in {0, 4}
    monkeypatch.setattr(cli, "QueryEngine", lambda config: engine(config, empty=True))
    write(config, "pip,,,pkg:pypi/example@1.5,,,Client-1", f"git,lib,,,{git},{'b' * 40},Client-2",
          f"same,lib,,,{git},{'c' * 40},Client-3")
    assert cli._run_scan(config) == 4
    rows = client_progress(config.database_path, oldest=True)["clients"]
    assert {row["name"]: (row["gone"], row["held"]) for row in rows} == {
        "Client-1": (0, 1), "Client-2": (1, 0), "Client-3": (0, 1)}
