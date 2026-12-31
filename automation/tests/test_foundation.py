from dataclasses import replace
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import sqlite3

import pytest

from cvebeacon_extensions.contract import manifest_path, read_snapshot, write_snapshot
from cvebeacon_automation.common import AutomationError, Secret, lock, read_json
from cvebeacon_automation.config import Config, Source, load_config
from cvebeacon_automation.health import status
from cvebeacon_automation.pipeline import run_pipeline
from cvebeacon_automation.staging import current_snapshot, publish


def setup(tmp_path):
    output = tmp_path / "merged.json"
    core = tmp_path / "core.toml"
    core.write_text('[inventory]\npath="merged.json"\nformat="json"\n[state]\ndatabase="core.db"\n[sources]\nosv_enabled=false\nnvd_enabled=false\ncve_enabled=false\neuvd_enabled=false\ncisa_kev_enabled=false\neu_kev_enabled=false\nepss_enabled=false\n')
    source = tmp_path / "source.json"
    write_snapshot(source, [dict(asset_id="a", purl="pkg:pypi/example@1.0")], source_id="host-a", collector="synthetic")
    config = Config(tmp_path / "auto.toml", tmp_path / "state", tmp_path / "staging", output, core,
                    (Source("host-a", snapshot=source),))
    return config, source


@pytest.mark.parametrize("code", [0, 2, 3, 4])
def test_preserves_core_exit_and_health(tmp_path, code):
    config, source = setup(tmp_path)
    assert run_pipeline(config, scanner=lambda c: code) == code
    assert status(config.state_dir)["core_exit"] == code
    assert read_snapshot(config.inventory_path).records[0]["product"] == "example"
    if code == 4:
        assert status(config.state_dir)["status"] == "coverage_warning"


@pytest.mark.skipif(os.name != "posix", reason="POSIX mounted directory modes")
@pytest.mark.parametrize("mode", [0o775, 0o777, 0o1777])
def test_real_core_preserves_coverage_warning_in_shared_state(tmp_path, mode):
    config, _ = setup(tmp_path)
    shared = tmp_path / "core-state"
    shared.mkdir()
    shared.chmod(mode)
    config.core_config.write_text(config.core_config.read_text(encoding="utf-8").replace(
        'database="core.db"', 'database="core-state/core.db"'
    ))
    for _ in range(2):
        assert run_pipeline(config) == 4
        assert status(config.state_dir)["core_exit"] == 4
        assert status(config.state_dir)["status"] == "coverage_warning"
    with sqlite3.connect(shared / "core.db") as db:
        assert db.execute("SELECT count(*) FROM runs").fetchone()[0] == 2
        assert db.execute("SELECT count(*) FROM deliveries").fetchone()[0] == 0


@pytest.mark.parametrize("command", ["status", "doctor"])
def test_health_age_is_optional_and_read_only(tmp_path, monkeypatch, capsys, command):
    from cvebeacon_automation import cli, config as configuration, health

    config, _ = setup(tmp_path)
    monkeypatch.setattr(configuration, "load_config", lambda _: config)
    check = [command, "--json", "--max-age-seconds", "3600"]
    assert cli.main(check) == 4
    assert json.loads(capsys.readouterr().out)["status"] == "never_run"
    assert run_pipeline(config, scanner=lambda _: 0) == 0
    assert cli.main(check) == 0
    fresh = json.loads(capsys.readouterr().out)
    assert fresh["freshness"] == "fresh" and not fresh["needs_attention"]
    now = datetime.now(timezone.utc)
    for stamp, reason in [((now - timedelta(days=1)).isoformat(), "stale"),
                          ((now + timedelta(days=1)).isoformat(), "future"),
                          (None, "unknown"), ("bad", "invalid"), ("2026-01-01", "invalid")]:
        saved = dict(status(config.state_dir), ended_at=stamp)
        health.save(config.state_dir, saved)
        assert cli.main(check) == 4
        result = json.loads(capsys.readouterr().out)
        assert result["status"] == "operational" and result["freshness"] == reason
        assert result["needs_attention"]
        assert cli.main([command]) == 0
        capsys.readouterr()
        assert status(config.state_dir) == saved
    assert cli.main([command, "--max-age-seconds", "0"]) == 2


def test_permitted_partial_input_is_visible_on_operational_run(tmp_path):
    from cvebeacon_automation.health import report

    config, source = setup(tmp_path)
    config = replace(config, sources=(replace(config.sources[0], allow_partial=True),))
    write_snapshot(source, [dict(asset_id="a", purl="pkg:pypi/example@1.0")], source_id="host-a",
                   collector="synthetic", omissions=["missing-component"])
    assert run_pipeline(config, scanner=lambda _: 0) == 0
    summary = report(config.state_dir)
    assert summary["status"] == "operational" and summary["needs_attention"]
    assert summary["partial_sources"] == ["host-a"] and summary["unavailable_sources"] == []


@pytest.mark.parametrize("legacy", [False, True])
@pytest.mark.parametrize("identical", [False, True])
def test_declared_nested_omissions_are_not_missing_private_inputs(tmp_path, monkeypatch, legacy, identical):
    from cvebeacon_automation import pipeline

    if legacy:
        monkeypatch.setattr(pipeline, "_TRACK_MISSING_INPUTS", False)
    config, source = setup(tmp_path)
    config = replace(config, sources=(replace(config.sources[0], allow_partial=True),))
    write_snapshot(source, [dict(asset_id="a", purl="pkg:pypi/example@1.0")], source_id="host-a",
                   collector="merge", omissions=["host-a", "missing-input"])
    original = manifest_path(source).read_bytes()
    if identical:
        other = tmp_path / "other.json"
        write_snapshot(other, [dict(asset_id="a", purl="pkg:pypi/example@1.0")],
                       source_id="other", collector="synthetic")
        config = replace(config, sources=(*config.sources, Source("other", snapshot=other)))
    assert run_pipeline(config, scanner=lambda _: 0) == 0
    assert status(config.state_dir)["sources"]["host-a"]["status"] == "partial"
    assert manifest_path(source).read_bytes() == original
    merged = read_snapshot(config.inventory_path, allow_partial=True)
    assert len(merged.records) == 1
    assert merged.manifest["omissions"] == ["host-a", "missing-input"]


@pytest.mark.parametrize("partial", ["omitted", "lost_copy", "declared", "complete"])
@pytest.mark.parametrize("suffix", ["json", "yaml", "yml"])
def test_only_complete_merges_advance_the_successful_core_scan(tmp_path, monkeypatch, partial, suffix):
    from cvebeacon import cli
    from cvebeacon.clients import latest_successful_scan
    from cvebeacon.models import Applicability, Asset, Finding, QueryResult, Vulnerability
    from cvebeacon.state import StateStore
    from cvebeacon_automation import pipeline

    config, source = setup(tmp_path)
    if suffix != "json":
        config = replace(config, inventory_path=tmp_path / f"merged.{suffix}")
        settings = config.core_config.read_text(encoding="utf-8")
        config.core_config.write_text(settings.replace("merged.json", config.inventory_path.name)
                                      .replace('format="json"', 'format="auto"'), encoding="utf-8")
    write_snapshot(source, [dict(asset_id="a", purl="pkg:pypi/example@1.0", client="Alder")],
                   source_id="host-a", collector="synthetic", omissions=["package"] if partial == "declared" else [])
    sources = (replace(config.sources[0], allow_partial=True),)
    if partial in ("omitted", "lost_copy"):
        other = tmp_path / "other.json"
        if partial == "lost_copy":
            from cvebeacon_extensions import merge

            write_snapshot(other, [dict(asset_id="b", vendor="Acme", product="Mail", version="1", client="Alder")],
                           source_id="other", collector="synthetic")

            def missing(filename, **options):
                if filename.name == "source-1.json":
                    raise FileNotFoundError()
                return read_snapshot(filename, **options)

            monkeypatch.setattr(merge, "read_snapshot", missing)
        sources += (Source("other", required=False, snapshot=other),)
    config = replace(config, sources=sources)
    path = tmp_path / "core.db"
    previous = Asset("b", "Acme", "Mail", "1", client="Alder")
    finding = Finding(previous, Vulnerability("CVE-2026-1234"), Applicability.AFFECTED, "high", "Saved")
    first, _ = StateStore(path).record_scan([QueryResult(previous, (finding,), ())])

    def invoke(command, **kwargs):
        return cli.main(command[4:]), b""

    monkeypatch.setattr(pipeline, "run", invoke)
    monkeypatch.setattr(cli, "_run_query", lambda _, assets, **kwargs: [QueryResult(a, (), ()) for a in assets])
    assert run_pipeline(config) == (0 if partial == "complete" else 4)
    assert (latest_successful_scan(path).run_id == first) is (partial != "complete")
    with sqlite3.connect(path) as db:
        assert db.execute("SELECT status FROM runs ORDER BY rowid DESC LIMIT 1").fetchone()[0] == (
            "completed" if partial == "complete" else "failed")

    # A dashboard scan invokes this same command without Automation's flag.
    before = latest_successful_scan(path).run_id
    assert cli.main(["--config", str(config.core_config), "scan"]) == (0 if partial == "complete" else 4)
    assert (latest_successful_scan(path).run_id == before) is (partial != "complete")
    if partial != "complete":
        from cvebeacon.clients import affected_clients

        clients = affected_clients(path, ("CVE-2026-1234",))
        assert clients["CVE-2026-1234"][0].name == "Alder"
        command = ["--config", str(config.core_config)]
        output = tmp_path / "report.json"
        assert cli.main([*command, "export", "--format", "json", "--output", str(output)]) == 4
        assert not output.exists()
        assert cli.main([*command, "inventory", "validate"]) == 2

        # A later full publication restores normal scans without a manual reset.
        write_snapshot(config.inventory_path, [dict(asset_id="a", purl="pkg:pypi/example@1.0", client="Alder")],
                       source_id="automation-merged", collector="merge")
        assert cli.main([*command, "scan"]) == 0
        assert latest_successful_scan(path).run_id != before


def test_health_waits_for_the_final_notification(tmp_path, monkeypatch, capsys):
    from cvebeacon_automation import cli, config as configuration, pipeline
    from cvebeacon_automation.notifications import service

    config, _ = setup(tmp_path)
    config = replace(config, notifications=({"id": "test"},), operations={"enabled": True})
    monkeypatch.setattr(configuration, "load_config", lambda _: config)
    monkeypatch.setattr(service, "dispatch", lambda *args: {"unhealthy": False})
    completed = datetime.now(timezone.utc).isoformat()

    def notify(*args):
        assert cli.main(["doctor", "--max-age-seconds", "60"]) == 4
        saved = json.loads(capsys.readouterr().out)
        assert saved["status"] == "running" and saved["ended_at"] is None
        monkeypatch.setattr(pipeline, "now", lambda: completed)
        return {"unhealthy": True}

    monkeypatch.setattr(service, "operational", notify)
    assert run_pipeline(config, scanner=lambda _: 0) == 5
    saved = status(config.state_dir)
    assert saved["status"] == "degraded" and saved["ended_at"] == completed
    assert saved["consecutive_failures"] == 1


def test_interrupted_final_notification_cannot_leave_healthy_state(tmp_path, monkeypatch):
    from cvebeacon_automation.notifications import service

    config, _ = setup(tmp_path)
    config = replace(config, notifications=({"id": "test"},), operations={"enabled": True})
    monkeypatch.setattr(service, "dispatch", lambda *args: {"unhealthy": False})

    def interrupt(*args):
        raise KeyboardInterrupt

    monkeypatch.setattr(service, "operational", interrupt)
    with pytest.raises(KeyboardInterrupt):
        run_pipeline(config, scanner=lambda _: 0)
    saved = status(config.state_dir)
    assert saved["status"] == "interrupted" and saved["ended_at"] is not None
    assert saved["core_exit"] == 0 and saved["consecutive_failures"] == 1


def test_source_expires_before_merge(tmp_path, monkeypatch):
    from cvebeacon_automation import health, pipeline

    config, source = setup(tmp_path)
    config.inventory_path.write_bytes(b"last good inventory")

    def read(path, **options):
        if path != source:
            options["now"] = datetime.now(timezone.utc) + timedelta(days=2)
        return read_snapshot(path, **options)

    monkeypatch.setattr(pipeline, "read_snapshot", read)
    assert run_pipeline(config, scanner=lambda _: pytest.fail("unexpected scan")) == 2
    saved = health.report(config.state_dir)
    assert saved["unavailable_sources"] == ["host-a"]
    assert saved["sources"]["host-a"]["failure_category"] == "source_stale_or_future"
    assert config.inventory_path.read_bytes() == b"last good inventory"


@pytest.mark.parametrize("required", [False, True])
@pytest.mark.parametrize("when", ["copy", "merge", "publish"])
def test_each_source_must_still_be_fresh_at_publication(tmp_path, monkeypatch, required, when):
    from cvebeacon_automation import health, pipeline
    from cvebeacon_extensions import contract

    start = datetime.now(timezone.utc)
    clock = [start]
    monkeypatch.setattr(contract, "utc_now", lambda: clock[0])
    config, source = setup(tmp_path)
    config.inventory_path.write_bytes(b"last good inventory")
    other = tmp_path / "other.json"
    write_snapshot(other, [dict(asset_id="b", purl="pkg:pypi/other@1")], source_id="other",
                   collector="synthetic", observed_at=(start - timedelta(hours=1)).isoformat())
    config = replace(config, sources=(replace(config.sources[0], required=required, max_age_seconds=1),
                                      Source("other", snapshot=other, max_age_seconds=86400)))
    stage = {"copy": "read_snapshot", "merge": "merge_snapshots", "publish": "load_inventory"}[when]
    original = getattr(pipeline, stage)

    def advance(*args, **kwargs):
        if when != "copy" or args[0] not in (source, other):
            clock[0] = start + timedelta(seconds=2)
        return original(*args, **kwargs)

    monkeypatch.setattr(pipeline, stage, advance)
    code = run_pipeline(config, scanner=lambda _: 0)
    saved = health.report(config.state_dir)
    assert saved["unavailable_sources"] == ["host-a"]
    assert saved["sources"]["host-a"]["failure_category"] == "source_stale_or_future"
    if required:
        assert code == 2 and saved["core_exit"] is None
        assert config.inventory_path.read_bytes() == b"last good inventory"
    else:
        assert code == 5 and saved["core_exit"] == 0
        merged = read_snapshot(config.inventory_path, allow_partial=True)
        assert [row["asset_id"] for row in merged.records] == ["b"]
        assert merged.manifest["omissions"] == ["host-a"]


@pytest.mark.parametrize("required", [False, True])
def test_invalid_inventory_is_classified_per_source(tmp_path, required):
    import hashlib
    from cvebeacon_automation.health import report

    config, source = setup(tmp_path)
    other = tmp_path / "other.json"
    write_snapshot(other, [dict(asset_id="b", purl="pkg:pypi/other@1")], source_id="other", collector="synthetic")
    config = replace(config, sources=(replace(config.sources[0], required=required), Source("other", snapshot=other)))
    data = json.dumps(json.loads(source.read_bytes()) * 2).encode()
    source.write_bytes(data)
    manifest = json.loads(manifest_path(source).read_bytes())
    manifest.update(record_count=2, sha256=hashlib.sha256(data).hexdigest())
    manifest_path(source).write_bytes(json.dumps(manifest).encode())
    assert run_pipeline(config, scanner=lambda _: 0) == (2 if required else 5)
    saved = report(config.state_dir)
    assert saved["unavailable_sources"] == ["host-a"]
    assert saved["sources"]["host-a"]["failure_category"] == "source_invalid"
    assert saved["sources"]["other"]["status"] == "success"
    if required:
        assert not config.inventory_path.exists() and saved["core_exit"] is None
    else:
        assert read_snapshot(config.inventory_path, allow_partial=True).manifest["omissions"] == ["host-a"]


@pytest.mark.parametrize("required", [False, True])
@pytest.mark.parametrize("legacy", [False, True])
@pytest.mark.parametrize("overlap", ["distinct", "identical", "nested"])
def test_missing_private_copy_respects_source_policy(tmp_path, monkeypatch, required, legacy, overlap):
    from cvebeacon_automation import pipeline
    from cvebeacon_extensions import merge

    if legacy:
        monkeypatch.setattr(pipeline, "_TRACK_MISSING_INPUTS", False)

    config, _ = setup(tmp_path)
    config.inventory_path.write_bytes(b"last good inventory")
    other = tmp_path / "other.json"
    record = (dict(asset_id="b", purl="pkg:pypi/other@1") if overlap == "distinct"
              else dict(asset_id="a", purl="pkg:pypi/example@1.0"))
    omissions = ["host-a", "missing-input"] if overlap == "nested" else []
    write_snapshot(other, [record], source_id="other", collector="synthetic", omissions=omissions)
    config = replace(config, sources=(replace(config.sources[0], required=required),
                                      Source("other", snapshot=other, allow_partial=bool(omissions))))

    def missing(filename, **options):
        if filename.name == "source-0.json":
            raise FileNotFoundError()
        return read_snapshot(filename, **options)

    monkeypatch.setattr(merge, "read_snapshot", missing)
    assert run_pipeline(config, scanner=lambda _: 0) == (2 if required else 5)
    saved = status(config.state_dir)
    assert saved["sources"]["host-a"]["failure_category"] == "source_missing"
    if required:
        assert saved["core_exit"] is None and config.inventory_path.read_bytes() == b"last good inventory"
    else:
        assert saved["core_exit"] == 0
        assert read_snapshot(config.inventory_path, allow_partial=True).manifest["omissions"] == (omissions or ["host-a"])


@pytest.mark.parametrize("filename", ["source-0.json", "source-0.json.manifest.json"])
def test_legacy_merge_records_a_lost_last_private_input(tmp_path, monkeypatch, filename):
    from cvebeacon_automation import pipeline
    from cvebeacon_extensions import contract

    config, _ = setup(tmp_path)
    monkeypatch.setattr(pipeline, "_TRACK_MISSING_INPUTS", False)
    real_merge = pipeline.merge_snapshots
    read = contract.read_bytes

    def missing(path, *args, **kwargs):
        if path.name == filename:
            raise FileNotFoundError()
        return read(path, *args, **kwargs)

    def merge(*args, **kwargs):
        monkeypatch.setattr(contract, "read_bytes", missing)
        return real_merge(*args, **kwargs)

    monkeypatch.setattr(pipeline, "merge_snapshots", merge)
    assert run_pipeline(config, scanner=lambda _: pytest.fail("unexpected scan")) == 2
    assert status(config.state_dir)["sources"]["host-a"]["failure_category"] == "source_missing"
    assert not config.inventory_path.exists()


def test_last_private_copy_missing_during_merge_records_source_failure(tmp_path, monkeypatch):
    from cvebeacon_extensions import merge

    config, _ = setup(tmp_path)

    def missing(*args, **options):
        raise FileNotFoundError()

    monkeypatch.setattr(merge, "read_snapshot", missing)
    assert run_pipeline(config, scanner=lambda _: pytest.fail("unexpected scan")) == 2
    assert status(config.state_dir)["sources"]["host-a"]["failure_category"] == "source_missing"
    assert not config.inventory_path.exists()


@pytest.mark.parametrize("when", ["before_merge", "during_merge", "surviving_conflict"])
def test_expired_optional_source_cannot_conflict_with_fresh_inventory(tmp_path, monkeypatch, when):
    from cvebeacon_automation import pipeline
    from cvebeacon_extensions import contract

    start = datetime.now(timezone.utc)
    clock = [start]
    monkeypatch.setattr(contract, "utc_now", lambda: clock[0])
    config, _ = setup(tmp_path)
    other = tmp_path / "other.json"
    write_snapshot(other, [dict(asset_id="a", purl="pkg:pypi/other@1")], source_id="other", collector="synthetic")
    config = replace(config, sources=(replace(config.sources[0], required=False, max_age_seconds=1),
                                      Source("other", snapshot=other)))

    def advance(path, **options):
        result = read_snapshot(path, **options)
        if when == "before_merge" and path.name == "source-1.json":
            clock[0] += timedelta(seconds=2)
        return result

    original = pipeline.merge_snapshots

    def merge(*args, **kwargs):
        if when != "before_merge":
            clock[0] = start + timedelta(seconds=2)
        return original(*args, **kwargs)

    monkeypatch.setattr(pipeline, "read_snapshot", advance)
    monkeypatch.setattr(pipeline, "merge_snapshots", merge)
    if when == "surviving_conflict":
        third = tmp_path / "third.json"
        write_snapshot(third, [dict(asset_id="a", purl="pkg:pypi/other@2")], source_id="third", collector="synthetic")
        config = replace(config, sources=(*config.sources, Source("third", snapshot=third)))
        assert run_pipeline(config, scanner=lambda _: pytest.fail("unexpected scan")) == 2
        assert not config.inventory_path.exists()
        return
    assert run_pipeline(config, scanner=lambda _: 0) == 5
    assert status(config.state_dir)["sources"]["host-a"]["failure_category"] == "source_stale_or_future"
    merged = read_snapshot(config.inventory_path, allow_partial=True)
    assert merged.manifest["omissions"] == ["host-a"]
    assert [row["product"] for row in merged.records] == ["other"]


def test_merge_expiry_leaves_no_publishable_sources(tmp_path, monkeypatch):
    from cvebeacon_automation import health, pipeline
    from cvebeacon_extensions import contract

    config, _ = setup(tmp_path)
    config = replace(config, sources=(replace(config.sources[0], required=False),))
    original = pipeline.merge_snapshots

    def expire(*args, **kwargs):
        monkeypatch.setattr(contract, "utc_now", lambda: datetime.now(timezone.utc) + timedelta(days=2))
        return original(*args, **kwargs)

    monkeypatch.setattr(pipeline, "merge_snapshots", expire)
    assert run_pipeline(config, scanner=lambda _: pytest.fail("unexpected scan")) == 2
    assert health.report(config.state_dir)["unavailable_sources"] == ["host-a"]
    assert not config.inventory_path.exists()


def test_partial_fallback_is_visible_even_when_required_collection_fails(tmp_path, monkeypatch):
    from cvebeacon_automation import health, pipeline

    config, source = setup(tmp_path)
    config = replace(config, sources=(replace(config.sources[0], allow_partial=True),))
    write_snapshot(source, [dict(asset_id="a", purl="pkg:pypi/example@1.0")], source_id="host-a",
                   collector="synthetic", omissions=["missing-component"])

    def unavailable(*args):
        raise OSError("collection failed")

    monkeypatch.setattr(pipeline, "collect", unavailable)
    assert run_pipeline(config, scanner=lambda _: pytest.fail("unexpected scan")) == 2
    saved = health.report(config.state_dir)
    assert saved["partial_sources"] == ["host-a"]
    assert saved["sources"]["host-a"]["status"] == "using_previous"


def test_required_failure_preserves_previous_inventory(tmp_path):
    config, source = setup(tmp_path)
    assert run_pipeline(config, scanner=lambda c: 0) == 0
    before = config.inventory_path.read_bytes()
    source.write_text("corrupted")
    assert run_pipeline(config, scanner=lambda c: pytest.fail("must stop before scan")) == 2
    assert config.inventory_path.read_bytes() == before


def test_unfinished_core_restore_stops_pipeline_and_notifications(tmp_path, monkeypatch, capsys):
    from cvebeacon_automation import cli, config as configuration
    from cvebeacon_automation.notifications import service

    config, _ = setup(tmp_path)
    assert run_pipeline(config, scanner=lambda c: 0) == 0
    before = config.inventory_path.read_bytes()
    (tmp_path / ".restore-pending").write_text("{", encoding="utf-8")
    monkeypatch.setattr(service, "dispatch", lambda *_: pytest.fail("an alert was sent"))
    monkeypatch.setattr(configuration, "load_config", lambda _: config)
    assert run_pipeline(config, scanner=lambda c: pytest.fail("scanned")) == 2
    assert config.inventory_path.read_bytes() == before
    assert "core_restore_unfinished" in json.dumps(status(config.state_dir))
    assert cli.main(["notify", "run"]) != 0
    output = capsys.readouterr()
    assert "core_restore_unfinished" in output.out + output.err


def test_optional_failure_is_degraded_and_manifest_partial(tmp_path):
    config, source = setup(tmp_path)
    config = replace(config, sources=(*config.sources, Source("optional", required=False, snapshot=tmp_path / "missing.json")))
    assert run_pipeline(config, scanner=lambda c: 0) == 5
    assert read_snapshot(config.inventory_path, allow_partial=True).manifest["omissions"] == ["optional"]
    from cvebeacon_automation.health import report
    assert report(config.state_dir)["unavailable_sources"] == ["optional"]


def test_watch_only_core_config_is_refused_before_scanning(tmp_path):
    config, _ = setup(tmp_path)
    config.core_config.write_text(
        '[watch]\nenabled = true\ndatabase = "watch.db"\nsources = ["nvd"]\n'
    )
    assert run_pipeline(config, scanner=lambda c: pytest.fail("a watch-only core must not scan")) == 2
    assert status(config.state_dir)["failures"] == ["core_inventory_configuration_mismatch"]


def test_whole_pipeline_lock(tmp_path):
    config, source = setup(tmp_path)
    with lock(config.state_dir / "automation.lock"):
        with pytest.raises(AutomationError, match="locked"):
            run_pipeline(config, scanner=lambda c: pytest.fail("locked pipeline"))
    assert run_pipeline(config, scanner=lambda c: 0) == 0


def test_exact_byte_staging_and_idempotence(tmp_path):
    config, source = setup(tmp_path)
    raw, side = source.read_bytes(), manifest_path(source).read_bytes()
    assert publish(config.staging_dir, "host-a", raw, side)["status"] == "accepted"
    assert publish(config.staging_dir, "host-a", raw, side)["status"] == "idempotent"
    assert current_snapshot(config.staging_dir, "host-a").read_bytes() == raw
    with pytest.raises(AutomationError, match="source_identity_mismatch"):
        publish(config.staging_dir, "host-b", raw, side)


def test_rollback_cannot_replace_fresher_staging(tmp_path):
    config, source = setup(tmp_path)
    old_raw, old_side = source.read_bytes(), manifest_path(source).read_bytes()
    publish(config.staging_dir, "host-a", old_raw, old_side)
    metadata = json.loads(old_side)
    metadata["generated_at"] = (datetime.now(timezone.utc) - timedelta(hours=1)).isoformat()
    metadata["observed_at"] = metadata["generated_at"]
    with pytest.raises(AutomationError, match="snapshot_replay_or_rollback"):
        publish(config.staging_dir, "host-a", old_raw, json.dumps(metadata).encode())


@pytest.mark.parametrize("name", ["../evil", "a/b", "x:y", "CON", "name.", "a\\b"])
def test_staging_source_path_traversal(tmp_path, name):
    with pytest.raises(AutomationError):
        current_snapshot(tmp_path, name)


def test_configuration_strict_and_no_secret_resolution(tmp_path, monkeypatch):
    text = '[automation]\nversion=1\ncore_config="core.toml"\n[[sources]]\nid="host-a"\nsnapshot="host.json"\n'
    filename = tmp_path / "auto.toml"
    filename.write_text(text)
    assert load_config(filename).sources[0].required
    filename.write_text(text + 'raw_password="canary"\n')
    with pytest.raises(AutomationError):
        load_config(filename)
    secret = Secret.parse({"env": "FAKE_CREDENTIAL"}, tmp_path)
    assert "FAKE_CREDENTIAL" not in repr(secret)
    with pytest.raises(AutomationError, match="secret_unavailable"):
        secret.resolve()


def test_core_child_environment_contains_no_automation_secrets(monkeypatch):
    from cvebeacon_automation.process import clean_environment
    monkeypatch.setenv("AUTOMATION_TOKEN", "credential-canary")
    monkeypatch.setenv("SSLKEYLOGFILE", "/secret/path")
    monkeypatch.setenv("HTTPS_PROXY", "https://secret.invalid")
    assert not {"AUTOMATION_TOKEN", "SSLKEYLOGFILE", "HTTPS_PROXY"} & clean_environment().keys()


def test_manifest_destination_preflight_preserves_good_inventory(tmp_path):
    config, source = setup(tmp_path)
    config.inventory_path.write_bytes(b"previous-good-inventory")
    manifest_path(config.inventory_path).mkdir()
    assert run_pipeline(config, scanner=lambda c: pytest.fail("bad pair must not scan")) == 2
    assert config.inventory_path.read_bytes() == b"previous-good-inventory"


@pytest.mark.parametrize("existing", ["absent", "different", "identical"])
def test_partial_inventory_is_never_visible_as_complete(tmp_path, monkeypatch, existing):
    from cvebeacon.config import InventoryConfig
    from cvebeacon.errors import InventoryValidationError
    from cvebeacon.inventory import load_inventory
    from cvebeacon_automation import common

    config, _ = setup(tmp_path)
    output = config.inventory_path
    if existing != "absent":
        version = "1.0" if existing == "identical" else "0.9"
        write_snapshot(output, [dict(asset_id="a", purl=f"pkg:pypi/example@{version}")],
                       source_id="automation-merged", collector="merge")
    optional = Source("other", snapshot=tmp_path / "missing.json", required=False)
    config = replace(config, sources=(*config.sources, optional))
    original = common.atomic
    observed = []

    def observe(destination, data):
        original(destination, data)
        if destination not in (output, manifest_path(output)):
            return
        warnings = []
        try:
            load_inventory(InventoryConfig(output), managed_warnings=warnings)
        except InventoryValidationError:
            observed.append("unavailable")
        else:
            observed.append("partial" if warnings else "complete")

    monkeypatch.setattr(common, "atomic", observe)
    assert run_pipeline(config, scanner=lambda _: 0) == 5
    assert observed == ["partial" if existing == "identical" else "unavailable", "partial"]


@pytest.mark.parametrize("existing", [False, True])
@pytest.mark.parametrize("filename", ["merged.json", "merged.json.manifest.json"])
@pytest.mark.parametrize("after_replace", [False, True])
def test_publication_failure_restores_both_files(tmp_path, monkeypatch, existing, filename, after_replace):
    from cvebeacon_automation import common

    config, source = setup(tmp_path)
    if existing:
        assert run_pipeline(config, scanner=lambda _: 0) == 0
    pair = (config.inventory_path, manifest_path(config.inventory_path))
    before = [path.read_bytes() if path.exists() else None for path in pair]
    original = common.atomic
    failed = False

    def fail_once(destination, data):
        nonlocal failed
        if not failed and destination == tmp_path / filename:
            failed = True
            if after_replace:
                original(destination, data)
            raise OSError("synthetic failure")
        return original(destination, data)

    monkeypatch.setattr(common, "atomic", fail_once)
    write_snapshot(source, [dict(asset_id="a", purl="pkg:pypi/example@2.0")], source_id="host-a", collector="synthetic")
    assert run_pipeline(config, scanner=lambda _: pytest.fail("failed publish must not scan")) == 2
    assert failed
    assert [path.read_bytes() if path.exists() else None for path in pair] == before


def test_different_state_dirs_lock_shared_resources(tmp_path):
    config, source = setup(tmp_path)
    resource = config.inventory_path.with_name(config.inventory_path.name + ".automation.lock")
    with lock(resource):
        assert run_pipeline(replace(config, state_dir=tmp_path / "another-state"), scanner=lambda c: pytest.fail("shared inventory locked")) == 75


def test_sidecar_cannot_overwrite_input(tmp_path):
    config, source = setup(tmp_path)
    config = replace(config, inventory_path=tmp_path / "overlap.json", sources=(Source("host-a", snapshot=tmp_path / "overlap.json.manifest.json"),))
    # Set a valid matching Core path so collision, not config mismatch, is decisive.
    config.core_config.write_text(config.core_config.read_text(encoding="utf-8").replace('"merged.json"', '"overlap.json"'))
    assert run_pipeline(config, scanner=lambda c: pytest.fail("collision")) == 2
    assert "pipeline_path_collision" in status(config.state_dir)["failures"]


@pytest.mark.parametrize("core_exit", [0, 4])
def test_operational_delivery_failure_is_persisted_without_erasing_core_coverage(tmp_path, monkeypatch, core_exit):
    from cvebeacon_automation.notifications import service
    config, source = setup(tmp_path)
    config = replace(config, notifications=({"id": "synthetic"},), operations={"enabled": True})
    monkeypatch.setattr(service, "dispatch", lambda *args: {"unhealthy": False})
    monkeypatch.setattr(service, "operational", lambda *args: {"version": 1, "unhealthy": True, "attempted": 1})
    assert run_pipeline(config, scanner=lambda c: core_exit) == (5 if core_exit == 0 else 4)
    health = status(config.state_dir)
    assert health["core_exit"] == core_exit and health["operations"]["unhealthy"]
    assert "operational_notification_failure" in health["failures"]
    assert health["consecutive_failures"] == 1


def test_disabled_discovery_does_not_degrade_pipeline(tmp_path, monkeypatch):
    from cvebeacon_automation.discovery import nmap
    config, source = setup(tmp_path)
    config = replace(config, discovery=({"id": "disabled", "enabled": False},))
    monkeypatch.setattr(nmap, "run_jobs", lambda config: {"disabled": {"status": "disabled"}})
    assert run_pipeline(config, scanner=lambda c: 0) == 0
    assert status(config.state_dir)["discovery"]["disabled"]["status"] == "disabled"


@pytest.mark.parametrize("value", [[], {"version": 99, "status": "operational"},
    {"version": 1, "status": "operational", "consecutive_failures": "1"},
    {"version": 1, "status": "operational", "sources": []}])
def test_corrupt_health_is_not_silently_reset(tmp_path, value):
    directory = tmp_path / "state"
    directory.mkdir()
    filename = directory / "health.json"
    raw = json.dumps(value).encode()
    filename.write_bytes(raw)
    with pytest.raises(AutomationError, match="invalid_automation_health"):
        status(directory)
    assert filename.read_bytes() == raw


def test_kubernetes_observation_collision_preserves_input(tmp_path):
    config, source = setup(tmp_path)
    raw = source.read_bytes()
    config = replace(config, sources=(Source("cluster", kind="kubernetes", options={"observations": str(config.inventory_path)}),))
    assert run_pipeline(config, scanner=lambda c: pytest.fail("observation collision must halt")) == 2
    assert source.read_bytes() == raw
    assert "pipeline_path_collision" in status(config.state_dir)["failures"]


def test_core_database_cannot_overwrite_static_source(tmp_path):
    config, source = setup(tmp_path)
    raw = source.read_bytes()
    config.core_config.write_text(config.core_config.read_text(encoding="utf-8").replace('database="core.db"', 'database="source.json"'))
    assert run_pipeline(config, scanner=lambda c: pytest.fail("database collides with input")) == 2
    assert source.read_bytes() == raw
    assert "core_state_path_collision" in status(config.state_dir)["failures"]


def test_explicit_container_coverage_policy_preserves_health(tmp_path, monkeypatch, capsys):
    from cvebeacon_automation import cli, config as configuration, pipeline
    config, source = setup(tmp_path)
    monkeypatch.setattr(configuration, "load_config", lambda _: config)
    monkeypatch.setattr(pipeline, "core_scan", lambda _, **kwargs: 4)
    assert cli.main(["run", "--accept-coverage-warning"]) == 0
    assert status(config.state_dir)["core_exit"] == 4
    assert status(config.state_dir)["status"] == "coverage_warning"
    assert "coverage warning" in capsys.readouterr().err


def test_pipeline_validates_candidate_then_core_loads_web_snapshots(tmp_path):
    from cvebeacon.config import load_config as load_core
    from cvebeacon.private_storage import private_directory
    from cvebeacon.web_inventory import read_web_snapshot
    config, _ = setup(tmp_path)
    config.core_config.write_text(config.core_config.read_text(encoding="utf-8").replace(
        '[inventory]\n', '[inventory]\nweb_snapshots=true\n'))
    core = load_core(config.core_config)
    directory = core.database_path.parent / "web-inventory"
    private_directory(directory, owner_only=True)
    write_snapshot(directory / "web.json", [dict(asset_id="web-client", vendor="nginx", product="nginx",
                   version="1.26.2", client="Web Client")], source_id="web-client", collector="web-detect")
    # Check the exact Core boundary, including native Windows file ACLs,
    # before exercising the isolated child with its restricted environment.
    rows, _ = read_web_snapshot(directory / "web.json")
    assert rows[0].client == "Web Client"
    assert run_pipeline(config) == 4
    assert status(config.state_dir)["core_exit"] == 4
    assert len(read_snapshot(config.inventory_path).records) == 1
    with sqlite3.connect(core.database_path) as db:
        payloads = [json.loads(row[0]) for row in db.execute("SELECT payload_json FROM scan_assets")]
    assert any(row["asset"]["client"] == "Web Client" for row in payloads)


def test_pipeline_accepts_the_previous_core_inventory_configuration(tmp_path, monkeypatch):
    from dataclasses import dataclass
    from types import SimpleNamespace

    from cvebeacon.config import InventoryConfig
    from cvebeacon.inventory import load_inventory
    from cvebeacon_automation import pipeline

    @dataclass(frozen=True)
    class PreviousInventory:
        path: Path
        format: str = "json"
        web_snapshots: bool = True

    config, _ = setup(tmp_path)
    previous = SimpleNamespace(
        inventory=PreviousInventory(config.inventory_path), database_path=tmp_path / "core.db",
    )
    monkeypatch.setattr(pipeline, "load_core", lambda _: previous)

    def previous_loader(candidate):
        assert isinstance(candidate, PreviousInventory) and not candidate.web_snapshots
        return load_inventory(InventoryConfig(candidate.path, format=candidate.format))

    monkeypatch.setattr(pipeline, "load_inventory", previous_loader)
    assert run_pipeline(config, scanner=lambda _: 0) == 0
    assert config.inventory_path.exists()
