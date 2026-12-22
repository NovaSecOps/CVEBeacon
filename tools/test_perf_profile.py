"""Small, offline checks for the standalone synthetic profiler."""
from contextlib import closing
from functools import partial
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
from types import SimpleNamespace
from unittest.mock import patch
import weakref

import pytest

import perf_profile as perf


SCRIPT = Path(__file__).with_name("perf_profile.py").absolute()
TINY = ("--scenario", "watch", "--mode", "profile", "--watch-profile-rows", "2")
posix = pytest.mark.skipif(os.name != "posix", reason="profiler requires POSIX")


def _run(tmp_path, *args, missing=None, temp=None):
    command = [sys.executable]
    if missing:
        command.extend([
            "-c", "import runpy, sys; sys.modules[sys.argv.pop(1)] = None; "
            "sys.argv.pop(0); runpy.run_path(sys.argv[0], run_name='__main__')", missing,
        ])
    env = {**os.environ, "TMPDIR": str(temp or tmp_path)}
    for key in ("NVD_API_KEY", "VULNCHECK_API_TOKEN", "CVEBEACON_DASHBOARD_PASSWORD_HASH"):
        env[key] = "synthetic-environment-marker"
    result = subprocess.run(
        [*command, str(SCRIPT), *TINY, *args], env=env, capture_output=True, text=True, timeout=30
    )
    output = result.stdout + result.stderr
    assert "Traceback" not in output
    assert "synthetic-environment-marker" not in output
    assert str(tmp_path) not in output
    assert str(SCRIPT.parent) not in output
    return result


@posix
@pytest.mark.parametrize("option", ["--work-dir", "--internal", "--result-file"])
def test_existing_workspace_is_never_used(tmp_path, option):
    work = tmp_path / "work"
    sentinel = work / "watch-profile" / "keep"
    sentinel.parent.mkdir(parents=True)
    sentinel.write_text("untouched", encoding="utf-8", newline="\n")
    arguments = {
        "--work-dir": ["--work-dir", str(work)],
        "--internal": ["--internal", "--work-dir", str(work), "--result-file", str(sentinel)],
        "--result-file": ["--result-file", str(sentinel)],
    }
    assert _run(tmp_path, *arguments[option]).returncode == 2
    assert sentinel.read_text(encoding="utf-8") == "untouched"
    assert list(sentinel.parent.iterdir()) == [sentinel]


@posix
def test_result_collision_and_links_are_rejected(tmp_path):
    target = tmp_path / "existing"
    target.mkdir()
    sentinel = target / "summary.json"
    sentinel.write_text("untouched", encoding="utf-8", newline="\n")
    link = tmp_path / "link"
    link.symlink_to(target, target_is_directory=True)
    dangling = tmp_path / "dangling"
    dangling.symlink_to(target / "missing", target_is_directory=True)
    for path in (target, sentinel, target / ".." / "new", link, link / "new", dangling):
        assert _run(tmp_path, "--result-dir", str(path)).returncode == 2
    assert _run(tmp_path, temp=link).returncode == 2
    assert sentinel.read_text(encoding="utf-8") == "untouched"
    assert list(target.iterdir()) == [sentinel]


@posix
def test_child_profile_and_saved_results_are_path_free(tmp_path):
    out = tmp_path / "results"
    result = _run(tmp_path, "--result-dir", str(out))
    assert result.returncode == 0, result.stderr
    assert list(tmp_path.iterdir()) == [out]
    assert out.stat().st_mode & 0o077 == 0
    summary = json.loads(result.stdout)
    assert summary == json.loads((out / "summary.json").read_text(encoding="utf-8"))
    sample = summary["results"]["watch"]["profile"]
    assert sample["counts"]["watch_cve"] == 2
    assert sample["profile"]["top"]
    assert all("/" not in row["function"] for row in sample["profile"]["top"])
    assert json.loads((out / "watch-profile.json").read_text(encoding="utf-8")) == {
        "scenario": "watch", "mode": "profile", "result": sample,
    }
    assert "work_dir" not in summary
    assert _run(tmp_path, "--result-dir", str(out)).returncode == 2
    assert not any(key.startswith("tracemalloc") for key in sample["profile"])


def test_missing_resource_is_a_clean_error(tmp_path):
    result = _run(tmp_path, missing="resource")
    assert result.returncode == 2
    assert "resource" in result.stderr


@posix
def test_offline_before_child_import_and_clean_dependency_error(tmp_path, monkeypatch):
    # No arguments or addresses are supplied, even if a guard is missing.
    package = tmp_path / "cvebeacon"
    package.mkdir()
    (package / "__init__.py").write_text(
        """import os
import socket
from pathlib import Path
assert not {"NVD_API_KEY", "VULNCHECK_API_TOKEN", "CVEBEACON_DASHBOARD_PASSWORD_HASH"} & os.environ.keys()
assert socket.getfqdn is socket.getaddrinfo
for operation in (
    socket.socket.connect, socket.socket.connect_ex, socket.socket.sendto, socket.create_connection,
    socket.getaddrinfo, socket.getnameinfo, socket.gethostbyaddr, socket.getfqdn,
    socket.gethostbyname, socket.gethostbyname_ex,
):
    try:
        operation()
    except RuntimeError:
        continue
    raise AssertionError("network guard missing")
scratch = Path(os.environ["TMPDIR"])
assert scratch.parent == Path(__file__).parent.parent
assert scratch.stat().st_mode & 0o077 == 0
print(__file__)
raise ImportError(__file__)
""",
        encoding="utf-8", newline="\n",
    )
    monkeypatch.setenv("PYTHONPATH", str(tmp_path))
    result = _run(tmp_path)
    assert result.returncode == 2
    assert "Missing profiling dependency" in result.stderr
    assert list(tmp_path.iterdir()) == [package]


@posix
@pytest.mark.parametrize("option", [
    "--watch-profile-rows", "--profile-reports-rows", "--memory-reports-rows",
])
@pytest.mark.parametrize("value", ["0", "-1"])
def test_invalid_sample_size_fails_before_setup(tmp_path, option, value):
    result = _run(tmp_path, option, value)
    assert result.returncode == 2
    assert "Invalid profiling arguments" in result.stderr
    assert not list(tmp_path.iterdir())


@pytest.fixture
def tiny(tmp_path, monkeypatch):
    monkeypatch.setattr(perf, "WEB_SITES", 2)
    monkeypatch.setattr(perf, "WATCH_ROWS", 3)
    monkeypatch.setattr(perf, "SCAN_SIZES", (2, 3))
    monkeypatch.setattr(perf, "_load_corpus", partial(perf._load_corpus, rows=3))
    with patch.dict(os.environ, {"TMPDIR": str(tmp_path)}, clear=True):
        yield tmp_path


@posix
def test_web_dashboard_shows_saved_inventory(tiny):
    from cvebeacon.dashboard import create_app
    from cvebeacon.web_assets import paths

    perf.run_watch_pass(tiny / "watch", rows=3)
    perf.run_scan_pass(tiny / "scan100", 3, work=tiny)
    web = perf.run_web_pass(tiny / "web")
    assert (web["status"], web["requests"], web["products"]) == ("success", 8, 8)
    config = perf._dashboard_config(tiny)
    perf._attach_web_fixture(config, tiny)
    app = create_app(config)
    try:
        with app.test_client().get("/web-assets?client=Synthetic%20Client") as response:
            assert response.status_code == 200
            assert b"saved snapshot is invalid" not in response.data
            assert b"No saved snapshot" not in response.data
            assert b"saved inventory record" in response.data
    finally:
        app.extensions["dashboard_jobs"].shutdown()
    _, output = paths(config, perf.CLIENT)
    manifest = output.with_name(output.name + ".manifest.json")
    assert manifest.stat().st_mode & 0o077 == 0
    manifest.write_text("{}", encoding="utf-8", newline="\n")
    with pytest.raises((ValueError, RuntimeError)):
        perf._attach_web_fixture(config, tiny)
    manifest.unlink()
    with pytest.raises((FileNotFoundError, RuntimeError)):
        perf._attach_web_fixture(config, tiny)


@posix
@pytest.mark.parametrize("name", [
    "allowlist.json", "snapshot.json", "snapshot.json.manifest.json", "snapshot.json.review.json",
])
def test_incomplete_web_fixture_is_rejected(tiny, name):
    perf.run_web_pass(tiny / "web", profile=True)
    (tiny / "web" / name).unlink()
    with pytest.raises((FileNotFoundError, RuntimeError)):
        perf.ensure_web_fixture(tiny)


@posix
@pytest.mark.parametrize("name", [
    "allowlist.json", "snapshot.json", "snapshot.json.manifest.json", "snapshot.json.review.json",
])
def test_invalid_web_fixture_is_rejected(tiny, name):
    perf.run_web_pass(tiny / "web", memory=True)
    (tiny / "web" / name).write_text("{}", encoding="utf-8", newline="\n")
    config = SimpleNamespace(database_path=tiny / "state.db")
    with pytest.raises((ValueError, RuntimeError)):
        perf._attach_web_fixture(config, tiny)


@posix
def test_incomplete_scan_and_watch_are_rejected(tiny):
    perf.run_scan_pass(tiny / "scan100", 3, work=tiny)
    perf.run_watch_pass(tiny / "watch", rows=3)
    with closing(sqlite3.connect(tiny / "watch" / "watch.db")) as db:
        db.execute("DELETE FROM watch_cve")
        db.commit()
    with pytest.raises(RuntimeError):
        perf._dashboard_config(tiny)
    with pytest.raises(RuntimeError):
        perf._load_corpus(tiny)
    with closing(sqlite3.connect(tiny / "scan100" / "state.db")) as db:
        db.execute("UPDATE runs SET status='failed'")
        db.commit()
    with pytest.raises(RuntimeError):
        perf.ensure_scan_fixture(tiny, 3)


@posix
@pytest.mark.parametrize("damage", ["inventory", "assets", "findings"])
def test_scan_fixture_requires_matching_contents(tiny, damage):
    root = perf.ensure_scan_fixture(tiny, 3)
    if damage == "inventory":
        (root / "inventory.csv").write_text("invalid\n", encoding="utf-8", newline="\n")
    else:
        with closing(sqlite3.connect(root / "state.db")) as db:
            db.execute("DELETE FROM scan_assets" if damage == "assets" else "DELETE FROM scan_findings")
            db.commit()
    with pytest.raises(RuntimeError):
        perf.ensure_scan_fixture(tiny, 3)


@posix
@pytest.mark.parametrize("mode", ["timing", "profile", "memory"])
@pytest.mark.parametrize("statuses", [(200, 303), (503,)])
def test_dashboard_releases_responses_and_rejects_errors(tiny, monkeypatch, mode, statuses):
    from cvebeacon import dashboard

    events = []
    responses = iter(statuses)
    previous = None

    class Response:
        data = b"page"

        def close(self):
            events.append("close")

    def get(url):
        nonlocal previous
        assert previous is None or previous() is None
        response = Response()
        response.status_code = next(responses)
        previous = weakref.ref(response)
        events.append("get")
        return response

    jobs = SimpleNamespace(shutdown=lambda: events.append("shutdown"))
    app = SimpleNamespace(test_client=lambda: SimpleNamespace(get=get), extensions={"dashboard_jobs": jobs})
    monkeypatch.setattr(dashboard, "create_app", lambda config: app)
    monkeypatch.setattr(perf, "_dashboard_config", lambda work: None)
    monkeypatch.setattr(perf, "_attach_web_fixture", lambda config, work: None)
    with pytest.raises(RuntimeError, match=str(statuses[-1])):
        perf.run_dashboard_pass(tiny, profile=mode == "profile", memory=mode == "memory")
    assert events == ["get", "close"] * len(statuses) + ["shutdown"]


@posix
def test_reports_use_fresh_database_including_wal(tiny, monkeypatch):
    from cvebeacon import stix

    scan = perf.run_scan_pass(tiny / "scan100", 3, work=tiny)
    assert (scan["assets"], scan["findings"], scan["requests"]) == (3, 3, 12)
    source = tiny / "scan100" / "state.db"
    export = stix.export_stix
    copies = []

    def checked_export(database, output):
        assert database != source and database not in copies
        copies.append(database)
        with closing(sqlite3.connect(database)) as db:
            assert db.execute("SELECT * FROM marker").fetchall() == [(1,)]
            assert not db.execute("SELECT 1 FROM sqlite_master WHERE name='stix_object_created'").fetchone()
            export(database, output)
            assert db.execute("SELECT count(*) FROM stix_object_created").fetchone()[0] > 0

    monkeypatch.setattr(stix, "export_stix", checked_export)
    with closing(sqlite3.connect(source)) as db:
        assert db.execute("PRAGMA journal_mode=WAL").fetchone()[0] == "wal"
        db.execute("CREATE TABLE marker AS SELECT 1")
        db.commit()
        for _ in range(2):
            result = perf.run_reports_pass(tiny, profile=True, profile_rows=2)
            assert result["xlsx_rows"] == result["xlsx_findings"] == 2
        assert not db.execute("SELECT 1 FROM sqlite_master WHERE name='stix_object_created'").fetchone()
    assert len(copies) == 2


@posix
def test_timing_rss_is_scoped_and_optional(tiny, monkeypatch):
    monkeypatch.setattr(perf, "_rss_bytes", lambda: 2**20)
    result = perf.run_watch_pass(tiny / "watch", rows=3)
    assert result["rss_baseline_bytes"] == result["peak_rss_bytes"] == 2**20
    assert "process" in result["rss_scope"] and "setup" in result["rss_scope"]
    assert "json.dumps" in result["transport_overhead"]


@posix
def test_unavailable_current_rss_omits_lifetime_peak(tiny, monkeypatch):
    with patch.object(perf, "open", create=True, side_effect=OSError):
        assert perf._rss_bytes() is None
    monkeypatch.setattr(perf, "_rss_bytes", lambda: None)
    result = perf.run_watch_pass(tiny / "watch", rows=3)
    assert "peak_rss_bytes" not in result and "peak_rss_mib" not in result


@posix
def test_tiny_scenarios_across_modes(tiny):
    args = SimpleNamespace(watch_profile_rows=3, profile_reports_rows=2, memory_reports_rows=1)
    for mode in ("timing", "profile", "memory"):
        watch = perf.run_scenario("watch", tiny, mode, args)
        assert watch["counts"]["watch_cve"] == 3 and watch["requests"] == 2
        scans = perf.run_scenario("scan", tiny, mode, args)["cases"]
        for rows, scan in scans.items():
            assert scan["corpus_source"] == "watch store"
            assert scan["assets"] == scan["findings"] == int(rows)
            assert "json.dumps" in scan["transport_overhead"]
        web = perf.run_scenario("web", tiny, mode, args)
        assert (web["sites"], web["requests"], web["products"]) == (2, 8, 8)
        dashboard = perf.run_scenario("dashboard", tiny, mode, args)
        if mode == "timing":
            assert [page["status"] for page in dashboard["requests"]] == [200] * 10
        else:
            assert len(dashboard[f"{mode}_pages"]) == 6
        reports = perf.run_scenario("reports", tiny, mode, args)
        assert reports["stix_rows"] == (2 if mode == "memory" else 3)
        assert reports["xlsx_rows"] == {"timing": 3, "profile": 2, "memory": 1}[mode]
        assert reports["stix_bytes"] > 0 and reports["xlsx_bytes"] > 0
        for result in (watch, *scans.values(), web, dashboard, reports):
            if mode == "profile":
                assert result["profile"]["top"]
                assert not any(key.startswith("tracemalloc") for key in result["profile"])
            elif mode == "memory":
                assert result["memory"]["tracemalloc_peak_bytes"] > 0
            elif "peak_rss_bytes" in result:
                assert 0 < result["rss_baseline_bytes"] <= result["peak_rss_bytes"]
                assert "setup" in result["rss_scope"]
