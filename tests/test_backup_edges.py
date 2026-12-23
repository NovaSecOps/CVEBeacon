"""Offline recovery, access mode and coexistence checks."""
from contextlib import closing
import os
from pathlib import Path
import sqlite3
import time
import threading
import pytest

from cvebeacon import backup, backup_managed_payload as payload, backup_restore as folders
from cvebeacon import cli, dashboard, restore_marker, web_assets
from cvebeacon.config import load_config
from test_backup import _accounts, _login, seed, values
from test_backup_create_managed import CURRENT, write
from test_backup_steps import setup, state, run, build_parent
import subprocess
import sys
from test_backup_write_safety import secret_config
from watch_support import write_config


def test_reused_name(tmp_path):
    cfg, chosen = setup(tmp_path)
    run(cfg, chosen, "before_publish1")
    record = restore_marker.pending_restore(cfg)
    key = tmp_path / "unused/retired.key"
    stage = key.with_name(record["staged"][str(key)])
    assert stage.read_bytes() == b"retired"
    original = stage.rename(stage.with_name("set-aside"))
    stage.write_bytes(b"replacement")
    assert not original.samefile(stage)
    result = backup.restore(cfg, record["safety"])
    assert result["undo"]
    state(tmp_path, cfg)
    assert stage.exists(), "undo removed a different file now occupying the recorded name"


@pytest.mark.parametrize("old", [False, True])
def test_recovery_after_changed_state_parent(tmp_path, old):
    parent = tmp_path / "previous" if old else None
    if old:
        build_parent(parent)
    # A store and a configuration shared across a change of state location.
    data = tmp_path / "state"
    data.mkdir()
    cfg = secret_config(data)
    original = cfg.config_path.read_bytes()
    key = write(tmp_path / "unused/retired.key", b"saved")
    cfg.config_path.write_bytes(original.replace(b"secret.txt", b"../unused/retired.key") +
                                b'\n[backup]\ndirectory = "../store"\n')
    first = load_config(cfg.config_path)
    seed(first)
    saved = backup.create(first, include_secrets=True)
    key.unlink()
    new = tmp_path / "new"
    new.mkdir()
    second = write_config(data, inventory=False, extra='[backup]\ndirectory = "../store"')
    second.config_path.write_bytes(second.config_path.read_bytes().replace(b'"state.db"', b'"../new/state.db"')
                                   .replace(b'"watch.db"', b'"../new/watch.db"'))
    second = load_config(second.config_path)
    seed(second)
    run(second, saved.id, "migrate1", parent, scope="skip")
    record = restore_marker.pending_restore(second)
    assert record and key.read_bytes() == b"saved"
    active = load_config(second.config_path)
    assert active.database_path == first.database_path
    visible = restore_marker.pending_restore(active)
    code = """
import sys
from cvebeacon import backup
from cvebeacon.config import load_config
assert hasattr(backup, "_remove_interrupted_staging") == (sys.argv[3] == "new")
res = backup.restore(load_config(sys.argv[1]), sys.argv[2], include_managed=False)
print(bool(res.get("undo")))
"""
    result = subprocess.run([sys.executable, "-c", code, str(active.config_path), record["safety"],
                             "old" if old else "new"], cwd=parent, capture_output=True, timeout=90)
    assert result.returncode == 0, result.stderr
    assert (bool(visible), result.stdout.strip() == b"True", key.exists(), restore_marker.present(new)) == (
        True, True, False, False)


def test_failed_cleanup_can_be_retried(tmp_path):
    cfg, chosen = setup(tmp_path)
    run(cfg, chosen, "before_publish1")
    record = restore_marker.pending_restore(cfg)
    key = tmp_path / "unused/retired.key"
    stage = key.with_name(record["staged"][str(key)])
    other = stage.with_name("other")
    os.link(stage, other)
    with pytest.raises(backup.BackupError) as err:
        backup.restore(cfg, record["safety"])
    assert str(stage) in str(err.value) and restore_marker.pending_restore(cfg)
    other.unlink()
    assert backup.restore(cfg, record["safety"])["undo"]
    state(tmp_path, cfg)
    assert not stage.exists()


@pytest.mark.parametrize("old", [False, True])
def test_legacy_sweep_in_external_directory(tmp_path, old):
    cfg, chosen = setup(tmp_path)
    user = write(tmp_path / "keys" / ".backup-secret-personal", b"keep")
    other = write(user.with_name(".backup-secret-personal.txt"), b"keep too")
    if old:
        parent = tmp_path / "previous"
        build_parent(parent)
        subprocess.run([sys.executable, "-c", """
import sys
from cvebeacon import backup
assert not hasattr(backup, "_remove_interrupted_staging")
backup.create(backup.load_config(sys.argv[1]))
""", str(cfg.config_path)], cwd=parent, check=True, timeout=90)
    else:
        backup.create(cfg)
    assert other.exists()
    assert user.exists(), "create removed a user file with an eight-letter suffix"


def test_read_only_non_targets(tmp_path):
    cfg = secret_config(tmp_path)
    seed(cfg)
    managed = write(cfg.inventory_directory / CURRENT, b"saved")
    key = tmp_path / "secret.txt"
    for path in (managed, key):
        path.chmod(0o400)
    try:
        target = backup.create(cfg)
        assert target.managed == "included"
        assert backup.verify(cfg, target.id).valid
        res = backup.restore(cfg, target.id)
        assert res["managed"] == "restored" and managed.read_bytes() == b"saved"
        assert key.read_bytes() == b"synthetic secret"
    finally:
        for path in tmp_path.rglob("*"):
            if path.name in (CURRENT, "secret.txt"):
                path.chmod(0o600)


@pytest.mark.skipif(os.name == "nt", reason="POSIX atomic replacement in a writable directory")
def test_read_only_targets_posix(tmp_path):
    cfg = secret_config(tmp_path)
    seed(cfg)
    saved = backup.create(cfg, include_secrets=True)
    for path in (cfg.config_path, tmp_path / "secret.txt"):
        path.chmod(0o400)
    assert backup.restore(cfg, saved.id)["secrets"]
    assert not restore_marker.pending_restore(cfg)


def test_service_coexistence(tmp_path, monkeypatch, capsys):
    from cvebeacon_extensions import contract
    cfg = write_config(tmp_path, inventory=False)
    seed(cfg)
    _accounts(cfg)
    app = dashboard.create_app(cfg)
    client = app.test_client()
    _login(client, "admin")
    web = write(tmp_path / "web-inventory" / CURRENT, b"[]")
    report = []
    real = os.read
    info = web.stat()
    with closing(sqlite3.connect(cfg.database_path)) as db, contract.output_lock(web):
        db.execute("PRAGMA journal_mode=WAL")
        db.execute("BEGIN IMMEDIATE")
        db.execute("INSERT INTO backup_sentinel VALUES ('pending')")
        def read(fd, n):
            block = real(fd, n)
            if block == b"[]" and not report and os.path.samestat(info, os.fstat(fd)):
                report.append(client.get("/backups/").status_code)
                report.append(client.get("/inventory").status_code)
                report.append(web.read_bytes())
                report.append(cli.main(["--config", str(cfg.config_path), "scan"]))
                with monkeypatch.context() as patch:
                    patch.setenv("CVEBEACON_DASHBOARD_JOB", "32")
                    report.append(cli.main(["--config", str(cfg.config_path), "scan"]))
                report.append(db.execute("PRAGMA integrity_check").fetchone()[0])
            return block
        with monkeypatch.context() as patch:
            patch.setattr(os, "read", read)
            saved = backup.create(cfg)
        assert saved.managed == "included", saved.managed_reason
        assert report == [200, 200, b"[]", 2, 75, "ok"], (report, capsys.readouterr().err)
        assert "another run is in progress" in capsys.readouterr().err
        db.commit()
        assert values(cfg.database_path) == ["state original", "pending"]
        row, = [r for r in backup._load_manifest(saved.path)["databases"] if r["role"] == "state"]
        assert values(saved.path / row["backup"]) == ["state original"]
        contract.write_snapshot(web, [dict(asset_id="a", purl="pkg:pypi/example@1")], source_id="example", collector="example", lock=False)
    assert backup.verify(cfg, saved.id).managed == "included"
    assert client.get("/backups/").status_code == 200


def test_concurrent_detector_publication(tmp_path, monkeypatch):
    from cvebeacon_extensions import contract
    cfg = write_config(tmp_path, inventory=False)
    web = write(tmp_path / "web-inventory" / CURRENT, b"[]")
    started, result = threading.Event(), []
    def publish():
        started.set()
        try:
            result.append(contract.write_snapshot(web, [dict(asset_id="a", purl="pkg:pypi/example@1")], source_id="example", collector="example"))
        except BaseException as exc:
            result.append(type(exc).__name__)
    thread = threading.Thread(target=publish)
    original = os.read
    info = web.stat()
    def read(fd, n):
        block = original(fd, n)
        if block == b"[]" and not started.is_set() and os.path.samestat(info, os.fstat(fd)):
            thread.start()
            assert started.wait(5)
            time.sleep(0.20)
        return block
    monkeypatch.setattr(os, "read", read)
    saved = backup.create(cfg)
    thread.join(10)
    assert len(result) == 1 and isinstance(result[0], dict), result
    assert contract.read_snapshot(web).records[0]["asset_id"] == "a"
    assert saved.managed in ("included", "failed")
    if saved.managed == "included":
        assert backup.verify(cfg, saved.id).managed == "included"
    else:
        assert "changed" in saved.managed_reason


@pytest.mark.skipif(os.name != "nt", reason="Windows handle lifetime")
@pytest.mark.parametrize("kind", ["brief", "persistent"])
def test_elapsed_time(tmp_path, kind):
    cfg = write_config(tmp_path, inventory=False)
    path = write(cfg.inventory_directory / CURRENT, b"saved")
    with path.open("r+b") as writer:
        started = time.monotonic()
        timer = threading.Timer(0.25, writer.close)
        if kind == "brief":
            timer.start()
        saved = backup.create(cfg)
        elapsed = time.monotonic() - started
        if kind == "brief":
            timer.join()
            assert 0.18 <= elapsed < 2.5 and saved.managed == "included"
        else:
            assert 1.94 <= elapsed < 4.0 and saved.managed == "failed"
            assert path.name in saved.managed_reason and "in use" in saved.managed_reason
    with path.open("r+b"):
        pass
    assert backup.create(cfg).managed == "included"


@pytest.mark.skipif(os.name != "nt", reason="Windows handle lifetime")
def test_handle_lifetime(tmp_path, monkeypatch):
    cfg = write_config(tmp_path, inventory=False)
    first = write(cfg.inventory_directory / CURRENT, b"saved")
    target = tmp_path / "out"
    observed = []
    real_copy, real_digest = payload._copy_file, folders.digest
    def copying(source, *a):
        result = real_copy(source, *a)
        with source.open("r+b"):
            observed.append("released")
        return result
    monkeypatch.setattr(payload, "_copy_file", copying)
    assert backup.create(cfg).managed == "included"
    assert observed == ["released"]
    def digest(path):
        if path == target:
            with pytest.raises(PermissionError):
                first.open("r+b").close()
            observed.append("held for reread")
        return real_digest(path)
    monkeypatch.setattr(folders, "digest", digest)
    folders._copy(first, target)
    with first.open("r+b"):
        pass
    assert observed == ["released", "held for reread"]
