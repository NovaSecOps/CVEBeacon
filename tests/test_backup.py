"""Offline backup creation, verification, retention, restore and dashboard rules."""

from __future__ import annotations

from contextlib import closing
from dataclasses import replace
from datetime import datetime, timedelta, timezone
import hashlib
import html
import json
import os
from pathlib import Path
import re
import sqlite3
import tarfile
import threading
from types import SimpleNamespace

import pytest

from cvebeacon import backup, cli, dashboard, shodan_internetdb, snapshot, web_assets
from cvebeacon.config import BackupConfig, load_config
from cvebeacon.dashboard_jobs import JobStore, build_command
from cvebeacon.locking import LOCK_NAME, RunLock
from cvebeacon.state import SCHEMA_VERSION as STATE_SCHEMA
from cvebeacon.state import StateStore
from cvebeacon.watch.store import SCHEMA_VERSION as WATCH_SCHEMA
from cvebeacon.watch.store import WatchStore
from cvebeacon.watch.users import BOOTSTRAP, UserStore
from test_backup_managed import assert_private
from watch_support import write_config

PASSWORD = "Synthetic backup password 123"


def seed(config):
    StateStore(config.database_path).initialize()
    WatchStore(config.watch.database).initialize()
    with closing(sqlite3.connect(config.database_path)) as db, db:
        db.execute("CREATE TABLE backup_sentinel(value TEXT)")
        db.execute("INSERT INTO backup_sentinel VALUES ('state original')")
        db.commit()
    with closing(sqlite3.connect(config.watch.database)) as db, db:
        db.execute("CREATE TABLE backup_sentinel(value TEXT)")
        db.execute("INSERT INTO backup_sentinel VALUES ('watch original')")
        db.commit()


def values(path):
    with closing(sqlite3.connect(path)) as db, db:
        return [row[0] for row in db.execute("SELECT value FROM backup_sentinel")]


def manifest(created):
    return json.loads((created.path / "manifest.json").read_text(encoding="utf-8"))


def write_manifest(created, value):
    (created.path / "manifest.json").write_text(json.dumps(value), encoding="utf-8")


def delay(created, days):
    value = manifest(created)
    value["created_at"] = (datetime.now(timezone.utc) - timedelta(days=days)).isoformat(timespec="seconds")
    write_manifest(created, value)


def replace_file(created, name, data):
    """Edit a backed-up file and update its manifest row and file hash."""
    path = created.path / name
    path.write_bytes(data)
    value = manifest(created)
    sha = hashlib.sha256(data).hexdigest()
    for row in value["files"]:
        if row["name"] == name:
            row["size"] = len(data)
            row["sha256"] = sha
            break
    else:
        raise AssertionError("file is not listed in the manifest")
    if name == "config.toml":
        value["config"]["size"] = len(data)
        value["config"]["sha256"] = sha
    for row in value["databases"]:
        if row.get("backup") == name:
            row["size"] = len(data)
            row["sha256"] = sha
    value["total_size"] = sum(row["size"] for row in value["files"])
    write_manifest(created, value)


def test_create_list_and_verify(tmp_path):
    config = write_config(tmp_path, inventory=False)
    seed(config)
    created = backup.create(config, created_by="tester", include_managed=False)
    assert created.valid and created.databases == 2
    assert (tmp_path / "backups" / created.id / "manifest.json").is_file()
    listed = backup.list_backups(config)
    assert [item.id for item in listed] == [created.id]
    assert listed[0].created_by == "tester"
    data = manifest(created)
    assert data["version"] == 1
    assert "managed" not in data
    assert created.managed == "not included"
    assert data["created_by"] == "tester"
    assert data["schema_versions"]["state"] == STATE_SCHEMA
    assert data["schema_versions"]["watch"] == WATCH_SCHEMA
    assert data["include_secrets"] is False
    assert all(len(item["sha256"]) == 64 for item in data["files"])
    assert all(item["size"] == (created.path / item["name"]).stat().st_size for item in data["files"])
    assert backup.verify(config, created.id).id == created.id

    current = backup.create(config, created_by="tester")
    current_data = manifest(current)
    assert current.valid and current.databases == 2
    assert current_data["version"] == 2
    assert current_data["managed"]["status"] == "included"
    assert current.managed == "included"
    assert current_data["created_by"] == "tester"
    assert current_data["schema_versions"]["state"] == STATE_SCHEMA
    assert current_data["schema_versions"]["watch"] == WATCH_SCHEMA
    assert current_data["include_secrets"] is False
    assert all(len(item["sha256"]) == 64 for item in current_data["files"])
    assert all(item["size"] == (current.path / item["name"]).stat().st_size
               for item in current_data["files"])
    assert backup.verify(config, current.id).id == current.id


def test_create_through_the_cli_and_refuse_a_cancelled_restore(tmp_path, capsys, monkeypatch):
    config = write_config(tmp_path, inventory=False)
    seed(config)
    assert cli.main(["--config", str(config.config_path), "backup", "create"]) == 0
    created = re.search(r"created (\S+):", capsys.readouterr().out)[1]
    assert cli.main(["--config", str(config.config_path), "backup", "list"]) == 0
    assert created in capsys.readouterr().out
    assert cli.main(["--config", str(config.config_path), "backup", "verify", created]) == 0
    assert "verified" in capsys.readouterr().out
    with closing(sqlite3.connect(config.database_path)) as db, db:
        db.execute("DELETE FROM backup_sentinel")
        db.commit()
    monkeypatch.setattr("builtins.input", lambda *args: "no")
    assert cli.main(["--config", str(config.config_path), "backup", "restore", created]) == 1
    assert values(config.database_path) == []
    assert cli.main(["--config", str(config.config_path), "backup", "restore", created, "--yes"]) == 0
    assert values(config.database_path) == ["state original"]
    assert cli.main(["--config", str(config.config_path), "backup", "prune"]) == 0


@pytest.mark.parametrize("include_managed", [False, True], ids=["v1", "v2"])
def test_tampered_file_is_detected(tmp_path, include_managed):
    config = write_config(tmp_path, inventory=False)
    seed(config)
    created = backup.create(config, include_managed=include_managed)
    row = next(item for item in manifest(created)["databases"] if item["role"] == "state")
    path = created.path / row["backup"]
    raw = bytearray(path.read_bytes())
    raw[-1] ^= 0xFF
    path.write_bytes(raw)
    with pytest.raises(backup.BackupError, match="checksum"):
        backup.verify(config, created.id)


@pytest.mark.parametrize("include_managed", [False, True], ids=["v1", "v2"])
@pytest.mark.parametrize("target", ["config", "database"])
def test_manifest_row_hashes_must_match_the_file_list(tmp_path, target, include_managed):
    config = write_config(tmp_path, inventory=False)
    seed(config)
    created = backup.create(config, include_managed=include_managed)
    value = manifest(created)
    if target == "config":
        value["config"]["sha256"] = "0" * 64
    else:
        row = next(item for item in value["databases"] if item["role"] == "state")
        row["sha256"] = "0" * 64
    write_manifest(created, value)
    with pytest.raises(backup.BackupError, match="does not match"):
        backup.verify(config, created.id)
    with pytest.raises(backup.BackupError, match="does not match"):
        backup.restore(config, created.id)


@pytest.mark.parametrize("include_managed", [False, True], ids=["v1", "v2"])
def test_live_wal_rows_are_included_in_the_backup(tmp_path, include_managed):
    config = write_config(tmp_path, inventory=False)
    StateStore(config.database_path).initialize()
    connection = sqlite3.connect(config.database_path)
    try:
        connection.execute("PRAGMA journal_mode=WAL")
        connection.execute("CREATE TABLE wal_sentinel(value TEXT)")
        connection.execute("INSERT INTO wal_sentinel VALUES ('committed to wal')")
        connection.commit()
        created = backup.create(config, include_managed=include_managed)
    finally:
        connection.close()
    row = next(item for item in manifest(created)["databases"] if item["role"] == "state")
    with closing(sqlite3.connect(created.path / row["backup"])) as db, db:
        assert db.execute("SELECT value FROM wal_sentinel").fetchone()[0] == "committed to wal"


@pytest.fixture
def history(tmp_path, monkeypatch):
    class Clock(datetime):
        @classmethod
        def now(cls, tz=None):
            return cls(2030, 3, 1, 12, tzinfo=timezone.utc)

    monkeypatch.setattr(backup, "datetime", Clock)
    config = write_config(tmp_path, inventory=False)
    seed(config)
    copies = []
    for days in (30, 7):
        item = backup.create(config, include_managed=days == 7)
        data = manifest(item)
        data["created_at"] = (Clock.now() - timedelta(days=days)).isoformat()
        write_manifest(item, data)
        copies.append(item)
    with closing(sqlite3.connect(config.database_path)) as db:
        db.execute("PRAGMA wal_autocheckpoint=0")
        db.execute("INSERT INTO backup_sentinel VALUES (zeroblob(4500000))")
        db.commit()
        yield config, copies, db


def test_forecast_uses_logical_pages_oldest_manifest_and_unrounded_rate(history, monkeypatch):
    config, copies, db = history
    size = db.execute("PRAGMA page_count").fetchone()[0] * db.execute("PRAGMA page_size").fetchone()[0]
    prior = next(r["size"] for r in manifest(copies[0])["databases"] if r["role"] == "state")
    rate = size - prior
    assert size > config.database_path.stat().st_size
    wal = Path(str(config.database_path) + "-wal").stat().st_size
    free = 5 * rate - 1
    volumes = {config.database_path: (1, 2_000_000_000), backup.backup_root(config): (1, free)}
    monkeypatch.setattr(backup, "_volume", volumes.__getitem__)
    space = backup.space_forecast(config)
    assert space["history"] == f"{size / 1e6:.0f} MB"
    assert space["wal"] == f"{wal / 1e6:.0f} MB"
    assert space["free"] == f"{free / 1e6:.0f} MB" and "backup_free" not in space
    assert f"{rate / 1e6:.0f} MB per month" in space["estimate"]
    assert "30 days" in space["estimate"] and "4 months" in space["estimate"]
    assert "warning" not in space
    volumes[backup.backup_root(config)] = (2, size - 1)
    space = backup.space_forecast(config)
    assert space["free"] == "2.0 GB" and space["backup_free"] == space["history"]
    assert "next full backup" in space["warning"]
    volumes[config.database_path] = (1, rate - 1)
    volumes[backup.backup_root(config)] = (2, size)
    space = backup.space_forecast(config)
    assert "less than a month" in space["warning"] and "0 months" not in space["estimate"]
    volumes[config.database_path] = (1, rate)
    space = backup.space_forecast(config)
    assert "warning" not in space and "1 month for history alone" in space["estimate"]
    volumes[config.database_path] = (None, None)
    space = backup.space_forecast(config)
    assert "per month" in space["estimate"] and "Free space is unavailable" in space["estimate"]


def test_forecast_uses_elapsed_utc_time_and_recovers_after_restore(history, monkeypatch):
    config, _, db = history
    size = db.execute("PRAGMA page_count").fetchone()[0] * db.execute("PRAGMA page_size").fetchone()[0]
    latest, old = backup.list_backups(config)
    safety = replace(old, created_by="pre-restore", created_at="2030-02-10T00:00:00Z")
    first = replace(old, created_at="2030-02-22T01:00:00+01:00", state_size=size - 2_000_000)
    last = replace(latest, created_at="2030-03-01T00:00:00Z", state_size=size)
    monkeypatch.setattr(backup, "_volume", lambda path: (1, 16_000_000))
    space = backup.space_forecast(config, backups=[last, safety, old, first])
    assert "8 MB per month" in space["estimate"] and "2 months for history alone" in space["estimate"]


@pytest.mark.parametrize("reason", [
    "future", "invalid", "naive", "old", "too close", "other path", "schema", "ambiguous",
    "absent", "restore", "shrink", "unchanged", "one copy",
])
def test_forecast_requires_comparable_history(history, reason):
    config, copies, db = history
    first, last = backup.list_backups(config)[::-1]
    now = backup.datetime.now()
    if reason == "invalid":
        write_manifest(copies[0], dict(manifest(copies[0]), created_at="bad date"))
    if reason == "ambiguous":
        data = manifest(copies[0])
        next(row for row in data["databases"] if row["role"] == "jobs")["role"] = "state"
        write_manifest(copies[0], data)
    if reason in ("invalid", "ambiguous"):
        first = backup.list_backups(config)[-1]
    size = db.execute("PRAGMA page_count").fetchone()[0] * db.execute("PRAGMA page_size").fetchone()[0]
    changes = {
        "future": dict(created_at=(now + timedelta(seconds=1)).isoformat()),
        "naive": dict(created_at="2030-02-01"),
        "old": dict(created_at=(now - timedelta(days=30, seconds=1)).isoformat()),
        "too close": dict(created_at=(now - timedelta(days=13)).isoformat()),
        "other path": dict(state_path=config.watch.database),
        "schema": dict(schema_versions={"state": STATE_SCHEMA + 1}),
        "absent": dict(state_size=None),
        "shrink": dict(state_size=size + 1),
        "unchanged": dict(state_size=size),
    }
    if reason in ("shrink", "unchanged"):
        last = replace(last, **changes[reason])
    items = [replace(first, **changes.get(reason, {})), last]
    if reason == "restore":
        items.append(replace(last, created_by="pre-restore", created_at=now.isoformat()))
    if reason == "one copy":
        items.pop()
    estimate = backup.space_forecast(config, backups=items)["estimate"]
    assert "per month" not in estimate and "months left" not in estimate
    if reason == "one copy":
        assert "two backups at least seven days apart" in estimate
    if reason in ("shrink", "unchanged"):
        assert "shrunk or stayed the same" in estimate


def test_space_status_is_read_only_and_tolerates_missing_access(tmp_path, monkeypatch):
    config = write_config(tmp_path, inventory=False, extra='[backup]\ndirectory="missing/copies"')
    paths = []

    def usage(path):
        paths.append(path)
        return SimpleNamespace(free=12_000_000)

    monkeypatch.setattr(backup.shutil, "disk_usage", usage)
    space = backup.space_forecast(config)
    assert paths == [tmp_path, tmp_path] and space["free"] == "12 MB"
    assert not config.database_path.exists() and not (tmp_path / "missing").exists()
    assert "unavailable" in space["history"].lower()

    def denied(*args, **kwargs):
        raise PermissionError(str(tmp_path))

    monkeypatch.setattr(backup.shutil, "disk_usage", denied)
    monkeypatch.setattr(backup, "list_backups", denied)
    seed(config)
    space = backup.space_forecast(config)
    assert "MB" in space["history"] and "unavailable" in space["free"].lower()
    assert str(tmp_path) not in str(space) and "warning" not in space


def test_viewer_sees_one_space_warning_without_paths_or_backup_details(history, monkeypatch):
    config, copies, _ = history
    _accounts(config)
    client = dashboard.create_app(config).test_client()
    _login(client, "viewer")
    monkeypatch.setattr(backup, "_volume", lambda path: (1, 0))
    page = client.get("/backups/")
    assert page.status_code == 200 and page.text.count("next full backup") == 1
    assert "per month" in page.text and "Scan history" in page.text
    assert str(config.database_path.parent) not in page.text and copies[0].id not in page.text
    assert "Create a backup" not in page.text

    def denied(*args, **kwargs):
        raise backup.BackupError(str(config.database_path))

    monkeypatch.setattr("cvebeacon.dashboard_backup.list_backups", denied)
    page = client.get("/backups/")
    assert "Cannot read backups" in page.text and str(config.database_path.parent) not in page.text


@pytest.mark.parametrize("include_managed", [False, True], ids=["v1", "v2"])
def test_retention_keeps_the_minimum(tmp_path, include_managed):
    config = write_config(tmp_path, inventory=False)
    seed(config)
    created = [backup.create(config, include_managed=include_managed) for _ in range(3)]
    ids = [item.id for item in created]
    for item in created:
        delay(item, 30)
    policy = replace(config, backup=BackupConfig(retention_days=1, keep_min=2))
    result = backup.prune(policy)
    assert result["removed"] == [ids[0]]
    assert {item.id for item in backup.list_backups(config)} == set(ids[1:])
    for item in backup.list_backups(config):
        delay(item, 30)
    result = backup.prune(replace(config, backup=BackupConfig(retention_days=1, keep_min=3)))
    assert result["removed"] == []
    assert len(backup.list_backups(config)) == 2
    recent = backup.create(config, include_managed=include_managed)
    result = backup.prune(replace(config, backup=BackupConfig(retention_days=7, keep_min=0)))
    assert set(result["removed"]) == set(ids[1:])
    assert [item.id for item in backup.list_backups(config)] == [recent.id]


def test_prune_leaves_unknown_installations_without_consuming_keep_min(tmp_path):
    config = write_config(tmp_path, inventory=False)
    seed(config)
    valid = backup.create(config)
    delay(valid, 30)
    invalid = tmp_path / "backups" / "20250101T000000Z"
    invalid.mkdir(mode=0o700)
    result = backup.prune(replace(config, backup=BackupConfig(retention_days=1, keep_min=1)))
    assert invalid.exists() and "20250101T000000Z" not in result["removed"]
    assert valid.id not in result["removed"]
    assert valid.id in {item.id for item in backup.list_backups(config)}


def test_prune_takes_the_backup_lock(tmp_path):
    config = write_config(tmp_path, inventory=False)
    lock = RunLock(Path(config.database_path).parent / LOCK_NAME, command="scan")
    assert lock.acquire()
    try:
        with pytest.raises(backup.BackupBusy):
            backup.prune(config)
        with pytest.raises(backup.BackupBusy):
            backup.build_archive(config, "20250101T000000Z")
    finally:
        lock.release()


@pytest.mark.parametrize("include_managed", [False, True], ids=["v1", "v2"])
def test_restore_round_trip_and_safety_backup_contents(tmp_path, include_managed):
    config = write_config(tmp_path, inventory=False)
    seed(config)
    original_config = config.config_path.read_bytes()
    created = backup.create(config, include_managed=include_managed)
    with closing(sqlite3.connect(config.database_path)) as db, db:
        db.execute("DELETE FROM backup_sentinel")
        db.execute("INSERT INTO backup_sentinel VALUES ('state changed')")
        db.commit()
    with closing(sqlite3.connect(config.watch.database)) as db, db:
        db.execute("DELETE FROM backup_sentinel")
        db.execute("INSERT INTO backup_sentinel VALUES ('watch changed')")
        db.commit()
    config.config_path.write_text(original_config.decode("utf-8") + "\n# local change\n", encoding="utf-8")
    result = backup.restore(config, created.id)
    assert values(config.database_path) == ["state original"]
    assert values(config.watch.database) == ["watch original"]
    assert config.config_path.read_bytes() == original_config
    assert result["databases"] == 2
    safety = next(item for item in backup.list_backups(config) if item.id == result["safety"])
    assert safety.created_by == "pre-restore"
    assert safety.id != created.id
    safety_manifest = manifest(safety)
    state_row = next(item for item in safety_manifest["databases"] if item["role"] == "state")
    with closing(sqlite3.connect(safety.path / state_row["backup"])) as db, db:
        assert db.execute("SELECT value FROM backup_sentinel").fetchone()[0] == "state changed"
    assert (safety.path / "config.toml").read_text(encoding="utf-8").endswith("# local change\n")


def enable_exposure_consent(config):
    users = UserStore(config.watch.users_database)
    if not users.dashboard_accounts():
        users.add("admin", password=PASSWORD, is_admin=True, authorization=BOOTSTRAP)
    shodan_internetdb.set_enabled(
        config, "Acme", True, actor="admin", acknowledged=True,
        disclosure_version=shodan_internetdb.DISCLOSURE_VERSION,
    )
    return web_assets.client_key("Acme")


def test_dashboard_restore_holds_the_consent_lock_through_publication(tmp_path, monkeypatch):
    config = write_config(
        tmp_path,
        inventory=False,
        extra="\n[sources]\nshodan_internetdb_enabled = true\n",
    )
    key = enable_exposure_consent(config)
    assert shodan_internetdb.is_enabled(config, "Acme") is True
    created = backup.create(config)
    monkeypatch.setattr(backup, "dashboard_job_id", lambda: 1)
    monkeypatch.setattr(shodan_internetdb, "CONSENT_LOCK_TIMEOUT", 0)
    entered = threading.Event()
    release = threading.Event()
    real_stage = backup._stage_restore

    def paused_stage(*args, **kwargs):
        entered.set()
        assert release.wait(10)
        return real_stage(*args, **kwargs)

    monkeypatch.setattr(backup, "_stage_restore", paused_stage)
    outcome = {}

    def run_restore():
        try:
            outcome["result"] = backup.restore(config, created.id)
        except BaseException as exc:
            outcome["error"] = exc

    thread = threading.Thread(target=run_restore)
    thread.start()
    try:
        assert entered.wait(10)
        with pytest.raises(shodan_internetdb.ExposureError) as caught:
            shodan_internetdb.set_enabled(
                config, "Acme", True, actor="admin", acknowledged=True,
                disclosure_version=shodan_internetdb.DISCLOSURE_VERSION,
            )
        assert caught.value.code == "consent-busy"
    finally:
        release.set()
        thread.join(10)
    assert not thread.is_alive()
    assert "error" not in outcome
    assert "users" in outcome["result"].get("skipped", [])
    row = UserStore(config.watch.users_database).exposure_consent(key)
    assert row["enabled"] is True
    assert shodan_internetdb.is_enabled(config, "Acme") is False


def test_consent_lock_covers_cli_restore_and_rollback(tmp_path, monkeypatch):
    config = write_config(
        tmp_path,
        inventory=False,
        extra="\n[sources]\nshodan_internetdb_enabled = true\n",
    )
    enable_exposure_consent(config)
    created = backup.create(config)
    monkeypatch.setattr(shodan_internetdb, "CONSENT_LOCK_TIMEOUT", 0)
    entered = threading.Event()
    release = threading.Event()
    real_verify = backup._verify

    def paused_verify(*args, **kwargs):
        entered.set()
        assert release.wait(10)
        return real_verify(*args, **kwargs)

    users_path = Path(config.watch.users_database).resolve()
    real_replace_database = backup._restore_database_content
    failures = []

    def fail_after_users(source, target):
        result = real_replace_database(source, target)
        if Path(target).resolve() == users_path and not failures:
            failures.append(target)
            raise OSError("injected failure after users publication")
        return result

    monkeypatch.setattr(backup, "_verify", paused_verify)
    monkeypatch.setattr(backup, "_restore_database_content", fail_after_users)
    outcome = {}

    def run_restore():
        try:
            outcome["result"] = backup.restore(config, created.id)
        except BaseException as exc:
            outcome["error"] = exc

    thread = threading.Thread(target=run_restore)
    thread.start()
    try:
        assert entered.wait(10)
        with pytest.raises(shodan_internetdb.ExposureError) as caught:
            shodan_internetdb.set_enabled(
                config, "Acme", True, actor="admin", acknowledged=True,
                disclosure_version=shodan_internetdb.DISCLOSURE_VERSION,
            )
        assert caught.value.code == "consent-busy"
    finally:
        release.set()
        thread.join(10)
    assert not thread.is_alive()
    assert failures
    assert isinstance(outcome.get("error"), backup.BackupError)
    assert "previous state restored" in str(outcome["error"])
    after = shodan_internetdb.restore_generation(config)
    row = UserStore(config.watch.users_database).exposure_consent(
        web_assets.client_key("Acme"))
    assert row["enabled"] is True
    assert row["generation"] != after
    assert shodan_internetdb.is_enabled(config, "Acme") is False


def test_a_consent_before_the_restore_cannot_join_the_new_generation(tmp_path, monkeypatch):
    config = write_config(
        tmp_path,
        inventory=False,
        extra="\n[sources]\nshodan_internetdb_enabled = true\n",
    )
    UserStore(config.watch.users_database).add(
        "admin", password=PASSWORD, is_admin=True, authorization=BOOTSTRAP)
    created = backup.create(config)
    monkeypatch.setattr(shodan_internetdb, "CONSENT_LOCK_TIMEOUT", 0)
    entered = threading.Event()
    release = threading.Event()
    real_reset = shodan_internetdb.reset_restore_generation
    calls = []

    def paused_reset(current):
        calls.append(current)
        if len(calls) == 1:
            entered.set()
            assert release.wait(10)
        return real_reset(current)

    monkeypatch.setattr(shodan_internetdb, "reset_restore_generation", paused_reset)
    outcome = {}

    def run_consent():
        try:
            outcome["row"] = shodan_internetdb.set_enabled(
                config, "Acme", True, actor="admin", acknowledged=True,
                disclosure_version=shodan_internetdb.DISCLOSURE_VERSION,
            )
        except BaseException as exc:
            outcome["error"] = exc

    thread = threading.Thread(target=run_consent)
    thread.start()
    try:
        assert entered.wait(10)
        with pytest.raises(backup.BackupError, match="Exposure consent is being changed"):
            backup.restore(config, created.id)
        assert not shodan_internetdb.restore_generation_path(config).exists()
    finally:
        release.set()
        thread.join(10)
    assert not thread.is_alive()
    assert "error" not in outcome
    assert shodan_internetdb.is_enabled(config, "Acme") is True
    consented = backup.create(config)
    backup.restore(config, consented.id)
    after = shodan_internetdb.restore_generation(config)
    row = UserStore(config.watch.users_database).exposure_consent(
        web_assets.client_key("Acme"))
    assert row["enabled"] is True
    assert row["generation"] != after
    assert shodan_internetdb.is_enabled(config, "Acme") is False


def test_two_first_consents_refuse_the_second(tmp_path, monkeypatch):
    config = write_config(
        tmp_path,
        inventory=False,
        extra="\n[sources]\nshodan_internetdb_enabled = true\n",
    )
    UserStore(config.watch.users_database).add(
        "admin", password=PASSWORD, is_admin=True, authorization=BOOTSTRAP)
    assert not shodan_internetdb.restore_generation_path(config).exists()
    entered = threading.Event()
    release = threading.Event()
    real_reset = shodan_internetdb.reset_restore_generation
    calls = []

    def paused_reset(current):
        calls.append(current)
        if len(calls) == 1:
            entered.set()
            assert release.wait(10)
        return real_reset(current)

    monkeypatch.setattr(shodan_internetdb, "reset_restore_generation", paused_reset)
    outcome = {}

    def run_consent():
        try:
            outcome["row"] = shodan_internetdb.set_enabled(
                config, "Acme", True, actor="admin", acknowledged=True,
                disclosure_version=shodan_internetdb.DISCLOSURE_VERSION,
            )
        except BaseException as exc:
            outcome["error"] = exc

    thread = threading.Thread(target=run_consent)
    thread.start()
    try:
        assert entered.wait(10)
        with pytest.raises(shodan_internetdb.ExposureError) as caught:
            shodan_internetdb.set_enabled(
                config, "Beta", True, actor="admin", acknowledged=True,
                disclosure_version=shodan_internetdb.DISCLOSURE_VERSION,
            )
        assert caught.value.code == "consent-busy"
    finally:
        release.set()
        thread.join(10)
    assert not thread.is_alive()
    assert "error" not in outcome
    assert shodan_internetdb.is_enabled(config, "Acme") is True
    assert shodan_internetdb.consent_for(config, "Beta") is None


def test_disable_is_not_blocked_by_the_consent_lock(tmp_path):
    config = write_config(
        tmp_path,
        inventory=False,
        extra="\n[sources]\nshodan_internetdb_enabled = true\n",
    )
    enable_exposure_consent(config)
    lock = shodan_internetdb.try_consent_lock(config)
    assert lock is not None
    try:
        with pytest.raises(shodan_internetdb.ExposureError) as caught:
            shodan_internetdb.set_enabled(
                config, "Acme", True, actor="admin", acknowledged=True,
                disclosure_version=shodan_internetdb.DISCLOSURE_VERSION,
            )
        assert caught.value.code == "consent-busy"
        row = shodan_internetdb.set_enabled(config, "Acme", False, actor="admin")
        assert row["enabled"] is False
    finally:
        lock.release()


def test_restore_refuses_another_data_folder_without_rotating_consent(tmp_path, monkeypatch):
    data_a = tmp_path / "data_a"
    data_b = tmp_path / "data_b"
    data_a.mkdir(mode=0o700)
    data_b.mkdir(mode=0o700)
    path = tmp_path / "config.toml"

    def write_config_for(data, enabled):
        path.write_text(
            f"""
[inventory]
path = "missing-inventory.csv"

[state]
database = "{data}/cvebeacon.db"

[output]
directory = "reports"

[watch]
enabled = false
database = "{data}/watch.db"

[backup]
directory = "backups"

[sources]
shodan_internetdb_enabled = {str(enabled).lower()}
""",
            encoding="utf-8",
        )
        path.chmod(0o600)
        return load_config(path)

    config_a = write_config_for("data_a", True)
    key = enable_exposure_consent(config_a)
    before = shodan_internetdb.restore_generation(config_a)
    assert before
    created = backup.create(config_a)
    config_b = write_config_for("data_b", False)
    assert shodan_internetdb.restore_generation(config_b) is None
    for managed in (True, False):
        with pytest.raises(backup.BackupError, match="data folder.*backup import"):
            backup.restore(config_b, created.id, include_managed=managed)
        assert load_config(path).database_path == config_b.database_path
        assert shodan_internetdb.restore_generation(config_a) == before
        assert shodan_internetdb.restore_generation(config_b) is None
    backup.restore(write_config_for("data_a", False), created.id, include_managed=False)
    live = load_config(path)
    after = shodan_internetdb.restore_generation(live)
    assert after and after != before
    row = UserStore(live.watch.users_database).exposure_consent(key)
    assert row["enabled"] is True
    assert row["generation"] == before
    assert shodan_internetdb.is_enabled(live, "Acme") is False
    calls = []
    monkeypatch.setattr(
        shodan_internetdb, "resolve_addresses",
        lambda *args, **kwargs: calls.append("dns") or (),
    )
    monkeypatch.setattr(
        shodan_internetdb, "HttpClient",
        lambda *args, **kwargs: calls.append("http"),
    )
    with pytest.raises(shodan_internetdb.ExposureError) as caught:
        shodan_internetdb.run_lookup(live, "Acme")
    assert caught.value.code == "consent-required"
    assert calls == []


def test_cli_restore_resets_consent_and_enabling_again_activates(tmp_path):
    config = write_config(
        tmp_path,
        inventory=False,
        extra="\n[sources]\nshodan_internetdb_enabled = true\n",
    )
    key = enable_exposure_consent(config)
    assert shodan_internetdb.is_enabled(config, "Acme") is True
    created = backup.create(config)
    assert all(
        "restore-generation" not in row["name"]
        for row in manifest(created)["files"]
    )
    before = shodan_internetdb.restore_generation(config)
    assert cli.main([
        "--config", str(config.config_path), "backup", "restore", created.id, "--yes",
    ]) == 0
    after = shodan_internetdb.restore_generation(config)
    assert len(after) == 32 and after != before
    restored = UserStore(config.watch.users_database)
    row = restored.exposure_consent(key)
    assert row["enabled"] is True
    assert row["generation"] != after
    assert restored.verify_audit() is None
    assert shodan_internetdb.is_enabled(config, "Acme") is False
    if os.name == "posix":
        path = shodan_internetdb.restore_generation_path(config)
        assert path.stat().st_mode & 0o777 == 0o600
        assert path.parent.stat().st_mode & 0o777 == 0o700
    enabled = shodan_internetdb.set_enabled(
        config, "Acme", True, actor="admin", acknowledged=True,
        disclosure_version=shodan_internetdb.DISCLOSURE_VERSION,
    )
    assert enabled["generation"] == after
    assert shodan_internetdb.is_enabled(config, "Acme") is True


def test_restore_with_a_preserved_absent_account_store_resets_consent(tmp_path):
    config = write_config(
        tmp_path,
        inventory=False,
        extra="\n[sources]\nshodan_internetdb_enabled = true\n",
    )
    created = backup.create(config)
    key = enable_exposure_consent(config)
    assert shodan_internetdb.is_enabled(config, "Acme") is True
    result = backup.restore(config, created.id)
    assert "users" in result.get("preserved", [])
    restored = UserStore(config.watch.users_database).exposure_consent(key)
    assert restored["enabled"] is True
    assert shodan_internetdb.is_enabled(config, "Acme") is False


def test_dashboard_preserved_store_restore_resets_consent(tmp_path, monkeypatch):
    config = write_config(
        tmp_path,
        inventory=False,
        extra="\n[sources]\nshodan_internetdb_enabled = true\n",
    )
    key = enable_exposure_consent(config)
    created = backup.create(config)
    monkeypatch.setattr(backup, "dashboard_job_id", lambda: 1)
    result = backup.restore(config, created.id)
    assert "users" in result.get("skipped", [])
    restored = UserStore(config.watch.users_database).exposure_consent(key)
    assert restored["enabled"] is True
    assert shodan_internetdb.is_enabled(config, "Acme") is False
    shodan_internetdb.set_enabled(
        config, "Acme", True, actor="admin", acknowledged=True,
        disclosure_version=shodan_internetdb.DISCLOSURE_VERSION,
    )
    assert shodan_internetdb.is_enabled(config, "Acme") is True


def test_failed_restore_rollback_does_not_reactivate_consent(tmp_path, monkeypatch):
    config = write_config(
        tmp_path,
        inventory=False,
        extra="\n[sources]\nshodan_internetdb_enabled = true\n",
    )
    users = UserStore(config.watch.users_database)
    users.add("admin", password=PASSWORD, is_admin=True, authorization=BOOTSTRAP)
    created = backup.create(config)
    key = enable_exposure_consent(config)
    users_path = Path(config.watch.users_database).resolve()
    real = backup._restore_database_content
    failures = []

    def fail_after_users(source, target):
        result = real(source, target)
        if Path(target).resolve() == users_path and not failures:
            failures.append(target)
            raise OSError("injected failure after users publication")
        return result

    monkeypatch.setattr(backup, "_restore_database_content", fail_after_users)
    with pytest.raises(backup.BackupError, match="previous state restored"):
        backup.restore(config, created.id)
    assert failures
    after = shodan_internetdb.restore_generation(config)
    assert after
    restored = UserStore(config.watch.users_database).exposure_consent(key)
    assert restored["enabled"] is True
    assert restored["generation"] != after
    assert shodan_internetdb.is_enabled(config, "Acme") is False


@pytest.mark.parametrize("stage", ["_verify", "_create", "_stage_restore"])
def test_restore_interruption_rotates_consent_only_after_validation(
        tmp_path, monkeypatch, stage):
    config = write_config(
        tmp_path,
        inventory=False,
        extra="\n[sources]\nshodan_internetdb_enabled = true\n",
    )
    key = enable_exposure_consent(config)
    created = backup.create(config)
    before = shodan_internetdb.restore_generation(config)

    def interrupted(*args, **kwargs):
        raise OSError("interrupted")

    monkeypatch.setattr(backup, stage, interrupted)
    with pytest.raises(backup.BackupError):
        backup.restore(config, created.id)
    after = shodan_internetdb.restore_generation(config)
    if stage == "_verify":
        assert after == before
        assert shodan_internetdb.is_enabled(config, "Acme") is True
        return
    assert after and after != before
    restored = UserStore(config.watch.users_database).exposure_consent(key)
    assert restored["enabled"] is True
    assert shodan_internetdb.is_enabled(config, "Acme") is False


def test_restore_interruption_after_partial_publication_keeps_consent_inactive(
        tmp_path, monkeypatch):
    config = write_config(
        tmp_path,
        inventory=False,
        extra="\n[sources]\nshodan_internetdb_enabled = true\n",
    )
    key = enable_exposure_consent(config)
    created = backup.create(config)
    real_replace = backup._replace_staged

    def publish_then_interrupt(item):
        real_replace(item)
        raise RuntimeError("interrupted after publication")

    def no_rollback(*args, **kwargs):
        raise RuntimeError("interrupted before rollback")

    monkeypatch.setattr(backup, "_replace_staged", publish_then_interrupt)
    monkeypatch.setattr(backup, "_rollback", no_rollback)
    with pytest.raises(backup.BackupError, match="rollback"):
        backup.restore(config, created.id)
    restored = UserStore(config.watch.users_database).exposure_consent(key)
    assert restored["enabled"] is True
    assert shodan_internetdb.is_enabled(config, "Acme") is False


def test_restored_consent_table_without_a_generation_is_no_consent(tmp_path):
    config = write_config(
        tmp_path,
        inventory=False,
        extra="\n[sources]\nshodan_internetdb_enabled = true\n",
    )
    users = UserStore(config.watch.users_database)
    users.add("admin", password=PASSWORD, is_admin=True, authorization=BOOTSTRAP)
    key = web_assets.client_key("Acme")
    with closing(sqlite3.connect(config.watch.users_database)) as db, db:
        db.execute("DROP TABLE cb_exposure_consent")
        db.execute(
            "CREATE TABLE cb_exposure_consent ("
            "client_key TEXT PRIMARY KEY, client TEXT NOT NULL, "
            "enabled INTEGER NOT NULL CHECK(enabled IN (0,1)), "
            "actor TEXT NOT NULL, at TEXT NOT NULL, "
            "disclosure_version TEXT NOT NULL)"
        )
        db.execute(
            "INSERT INTO cb_exposure_consent VALUES (?,?,1,'admin',?,?)",
            (key, "Acme", "2020-01-01T00:00:00+00:00", "1"),
        )
        db.commit()
    created = backup.create(config)
    backup.restore(config, created.id)
    restored = UserStore(config.watch.users_database)
    assert restored.exposure_consent(key) is None
    assert shodan_internetdb.is_enabled(config, "Acme") is False
    shodan_internetdb.set_enabled(
        config, "Acme", True, actor="admin", acknowledged=True,
        disclosure_version=shodan_internetdb.DISCLOSURE_VERSION,
    )
    assert shodan_internetdb.is_enabled(config, "Acme") is True


def test_restore_migrates_an_older_account_store_without_consent(tmp_path):
    config = write_config(tmp_path, inventory=False)
    users = UserStore(config.watch.users_database)
    users.add("admin", password=PASSWORD, is_admin=True, authorization=BOOTSTRAP)
    with closing(sqlite3.connect(config.watch.users_database)) as db, db:
        db.execute("DROP TABLE cb_exposure_consent")
        db.commit()
    created = backup.create(config)
    backup.restore(config, created.id)
    restored = UserStore(config.watch.users_database)
    assert restored.verify_audit() is None
    with closing(sqlite3.connect(config.watch.users_database)) as db, db:
        row = db.execute(
            "SELECT 1 FROM sqlite_master "
            "WHERE type='table' AND name='cb_exposure_consent'"
        ).fetchone()
    assert row is not None


@pytest.mark.parametrize("include_managed", [False, True], ids=["v1", "v2"])
def test_restore_rolls_back_when_a_later_replacement_fails(tmp_path, monkeypatch, include_managed):
    config = write_config(tmp_path, inventory=False)
    seed(config)
    created = backup.create(config, include_managed=include_managed)
    with closing(sqlite3.connect(config.database_path)) as db, db:
        db.execute("UPDATE backup_sentinel SET value='live state'")
        db.commit()
    with closing(sqlite3.connect(config.watch.database)) as db, db:
        db.execute("UPDATE backup_sentinel SET value='live watch'")
        db.commit()
    original = config.config_path.read_bytes()
    real = backup._restore_database_content
    calls = []

    def failing(source, target):
        calls.append(Path(target))
        if len(calls) == 2:
            raise OSError("injected restore failure")
        return real(source, target)

    monkeypatch.setattr(backup, "_restore_database_content", failing)
    with pytest.raises(backup.BackupError, match="previous state restored") as failure:
        backup.restore(config, created.id)
    assert "OSError" in str(failure.value)
    assert len(calls) > 2
    assert values(config.database_path) == ["live state"]
    assert values(config.watch.database) == ["live watch"]
    assert config.config_path.read_bytes() == original


@pytest.mark.parametrize("include_managed", [False, True], ids=["v1", "v2"])
def test_restore_does_not_replace_database_files(tmp_path, monkeypatch, include_managed):
    config = write_config(tmp_path, inventory=False)
    seed(config)
    created = backup.create(config, include_managed=include_managed)
    with closing(sqlite3.connect(config.database_path)) as db, db:
        db.execute("DELETE FROM backup_sentinel")
        db.execute("INSERT INTO backup_sentinel VALUES ('changed')")
        db.commit()
    real_replace = backup.os.replace

    def guarded(source, target):
        if Path(target).suffix == ".db":
            raise OSError("database files must be restored through SQLite")
        return real_replace(source, target)

    monkeypatch.setattr(backup.os, "replace", guarded)
    backup.restore(config, created.id)
    assert values(config.database_path) == ["state original"]


@pytest.mark.parametrize("include_managed", [False, True], ids=["v1", "v2"])
def test_restore_works_with_an_open_database_connection(tmp_path, include_managed):
    config = write_config(tmp_path, inventory=False)
    seed(config)
    created = backup.create(config, include_managed=include_managed)
    connection = sqlite3.connect(config.database_path)
    try:
        with closing(sqlite3.connect(config.database_path)) as db, db:
            db.execute("DELETE FROM backup_sentinel")
            db.execute("INSERT INTO backup_sentinel VALUES ('changed')")
            db.commit()
        backup.restore(config, created.id)
        assert values(config.database_path) == ["state original"]
    finally:
        connection.close()


def test_restore_checks_the_lock_before_verification(tmp_path, monkeypatch):
    config = write_config(tmp_path, inventory=False)
    lock = RunLock(Path(config.database_path).parent / LOCK_NAME, command="scan")
    assert lock.acquire()
    monkeypatch.setattr(backup, "_verify", lambda *args: pytest.fail("verification ran before the lock check"))
    try:
        with pytest.raises(backup.BackupBusy):
            backup.restore(config, "20250101T000000Z")
    finally:
        lock.release()


@pytest.mark.parametrize("include_managed", [False, True], ids=["v1", "v2"])
def test_restore_leaves_live_data_recorded_absent(tmp_path, include_managed):
    config = write_config(tmp_path, inventory=False)
    seed(config)
    created = backup.create(config, include_managed=include_managed)
    store = JobStore(tmp_path / "dashboard-jobs")
    store.initialize()
    job = store.create("scan", "tester", ["cvebeacon", "scan"])
    store.finish(job.id, "succeeded", exit_code=0)
    result = backup.restore(config, created.id)
    assert "jobs" in result["preserved"]
    assert store.recent()


def test_restore_recreates_missing_private_job_directory(tmp_path):
    config = write_config(tmp_path, inventory=False)
    store = JobStore(tmp_path / "dashboard-jobs")
    store.initialize()
    created = backup.create(config)
    import shutil
    shutil.rmtree(tmp_path / "dashboard-jobs")
    backup.restore(config, created.id)
    assert_private(tmp_path / "dashboard-jobs")
    assert JobStore(tmp_path / "dashboard-jobs").active() == ()


def test_restore_rejects_incompatible_configuration_before_writing(tmp_path):
    config = write_config(tmp_path, inventory=False)
    seed(config)
    created = backup.create(config)
    current = config.config_path.read_text(encoding="utf-8")
    replace_file(created, "config.toml", current.replace("[http]\nretries = 0", "[http]\nretries = -1").encode("utf-8"))
    before = config.config_path.read_bytes()
    with pytest.raises(backup.BackupError, match="not compatible"):
        backup.restore(config, created.id)
    assert config.config_path.read_bytes() == before
    assert values(config.database_path) == ["state original"]
    assert len(backup.list_backups(config)) == 1


def test_restore_is_refused_while_the_run_lock_is_held(tmp_path):
    config = write_config(tmp_path, inventory=False)
    seed(config)
    created = backup.create(config)
    lock = RunLock(Path(config.database_path).parent / LOCK_NAME, command="scan")
    assert lock.acquire()
    try:
        with pytest.raises(backup.BackupBusy, match="another run is in progress"):
            backup.restore(config, created.id)
        with pytest.raises(backup.BackupBusy):
            backup.create(config)
        with pytest.raises(backup.BackupBusy):
            backup.verify(config, created.id)
    finally:
        lock.release()
    assert backup.restore(config, created.id)["restored"] == created.id


def test_dashboard_supervised_lock_contention_exits_75(tmp_path, monkeypatch):
    config = write_config(tmp_path, inventory=False)
    lock = RunLock(Path(config.database_path).parent / LOCK_NAME, command="scan")
    assert lock.acquire()
    monkeypatch.setenv("CVEBEACON_DASHBOARD_JOB", "1")
    try:
        assert cli.main(["--config", str(config.config_path), "backup", "create"]) == 75
    finally:
        lock.release()


def test_restore_is_refused_for_a_newer_schema(tmp_path, monkeypatch):
    config = write_config(tmp_path, inventory=False)
    seed(config)
    created = backup.create(config)
    monkeypatch.setattr("cvebeacon.state.SCHEMA_VERSION", 2)
    with pytest.raises(backup.BackupError, match="newer state schema"):
        backup.restore(config, created.id)
    assert [item.id for item in backup.list_backups(config)] == [created.id]


def test_restore_is_refused_while_dashboard_jobs_are_active(tmp_path):
    config = write_config(tmp_path, inventory=False)
    seed(config)
    created = backup.create(config)
    store = JobStore(tmp_path / "dashboard-jobs")
    store.create("scan", "tester", ["cvebeacon", "scan"])
    with pytest.raises(backup.BackupError, match="dashboard jobs are active"):
        backup.restore(config, created.id)


@pytest.mark.parametrize("include_managed", [False, True], ids=["v1", "v2"])
def test_secret_files_are_excluded_by_default(tmp_path, include_managed):
    secret = tmp_path / "smtp-secret.txt"
    web_assets.replace_bytes(secret, b"synthetic secret")
    channels = """
[watch.channels.mail]
type = "smtp"
host = "smtp.example.com"
from = "alerts@example.com"
to = ["security@example.com"]
password_file = "smtp-secret.txt"
"""
    config = write_config(tmp_path, inventory=False, channels=channels)
    assert config.watch.channels[0].secret("password").file == secret
    plain = backup.create(config, include_managed=include_managed)
    assert plain.include_secrets is False
    assert manifest(plain)["secrets"] == []
    assert not (plain.path / "secrets").exists()
    included = backup.create(config, include_secrets=True, include_managed=include_managed)
    data = manifest(included)
    assert included.include_secrets is True
    assert data["secrets"][0]["reference"] == "watch.channels.mail.password"
    copied = included.path / data["secrets"][0]["file"]
    assert copied.read_text(encoding="utf-8") == "synthetic secret"
    assert_private(copied.parent)
    assert_private(copied)


@pytest.mark.parametrize("include_managed", [False, True], ids=["v1", "v2"])
def test_duplicate_secret_references_share_one_entry_and_restore(
        tmp_path, include_managed):
    secret = tmp_path / "shared-secret.txt"
    web_assets.replace_bytes(secret, b"shared value")
    channels = """
[watch.channels.one]
type = "smtp"
host = "smtp.example.com"
from = "alerts@example.com"
to = ["security@example.com"]
password_file = "shared-secret.txt"

[watch.channels.two]
type = "smtp"
host = "smtp.example.com"
from = "alerts@example.com"
to = ["security@example.com"]
password_file = "shared-secret.txt"
"""
    config = write_config(tmp_path, inventory=False, channels=channels)
    created = backup.create(config, include_secrets=True, include_managed=include_managed)
    data = manifest(created)
    assert len(data["secrets"]) == 1
    assert data["secrets"][0]["references"] == [
        "watch.channels.one.password", "watch.channels.two.password",
    ]
    secret.write_text("live value", encoding="utf-8")
    result = backup.restore(config, created.id)
    assert secret.read_text(encoding="utf-8") == "shared value"
    assert_private(secret)
    safety = next(item for item in backup.list_backups(config) if item.id == result["safety"])
    safety_secret = manifest(safety)["secrets"][0]
    assert (safety.path / safety_secret["file"]).read_text(encoding="utf-8") == "live value"


@pytest.mark.parametrize("include_managed", [False, True], ids=["v1", "v2"])
def test_restore_uses_the_restored_configuration_for_secret_paths(tmp_path, include_managed):
    data = tmp_path / "data"
    data.mkdir()
    secret = tmp_path / "secret.txt"
    web_assets.replace_bytes(secret, b"outside secret")
    path = tmp_path / "config.toml"
    path.write_text(
        """
[inventory]
path = "missing.csv"
[state]
database = "data/state.db"
[output]
directory = "reports"
[watch]
enabled = false
database = "data/watch.db"
[watch.channels.mail]
type = "smtp"
host = "smtp.example.com"
from = "alerts@example.com"
to = ["security@example.com"]
password_file = "secret.txt"
""",
        encoding="utf-8",
    )
    path.chmod(0o600)
    from cvebeacon.config import load_config
    config = load_config(path)
    created = backup.create(config, include_secrets=True, include_managed=include_managed)
    secret.unlink()
    path.write_text(path.read_text(encoding="utf-8").replace(
        '\n[watch.channels.mail]\ntype = "smtp"\nhost = "smtp.example.com"\nfrom = "alerts@example.com"\nto = ["security@example.com"]\npassword_file = "secret.txt"\n', "\n"
    ), encoding="utf-8")
    path.chmod(0o600)
    result = backup.restore(load_config(path), created.id)
    assert result["secrets"] == ["watch.channels.mail.password"]
    assert secret.read_text(encoding="utf-8") == "outside secret"
    assert_private(secret)


def test_backup_discovery_ignores_the_client_archive(tmp_path, monkeypatch):
    config = write_config(tmp_path, inventory=False)
    seed(config)
    archive = config.inventory_directory / ".archive" / (
        "a" * 64 + "-20260101T120000000000Z")
    archive.mkdir(parents=True)
    with closing(sqlite3.connect(archive / "archived.db")) as db, db:
        db.execute("CREATE TABLE archived(value TEXT)")
        db.execute("INSERT INTO archived VALUES ('not live state')")
    for index in range(20):
        (archive / f"filler-{index}").write_bytes(b"not a database")
    (archive / "link").symlink_to(tmp_path / "outside")
    monkeypatch.setattr(backup, "MAX_ENTRIES", 10)

    created = backup.create(config)

    assert created.databases == 2
    paths = {Path(row["path"]).resolve() for row in manifest(created)["databases"]}
    assert all(not path.is_relative_to(archive.resolve()) for path in paths)


@pytest.mark.parametrize("kind", ["database", "secret"])
def test_restore_refuses_a_target_inside_the_client_archive(tmp_path, kind):
    archive = tmp_path / "inventories" / ".archive" / (
        "a" * 64 + "-20260101T120000000000Z")
    archive.mkdir(parents=True)
    if kind == "database":
        config = write_config(tmp_path, inventory=False)
        seed(config)
        created = backup.create(config)
        value = manifest(created)
        row = next(item for item in value["databases"] if item["exists"])
        row["path"] = str(archive / "state.db")
        write_manifest(created, value)
        target = archive / "state.db"
    else:
        target = archive / "secret.txt"
        target.write_text("archived secret", encoding="utf-8")
        target.chmod(0o600)
        channels = f"""
[watch.channels.mail]
type = "smtp"
host = "smtp.example.com"
from = "alerts@example.com"
to = ["security@example.com"]
password_file = '{target}'
"""
        config = write_config(tmp_path, inventory=False, channels=channels)
        created = backup.create(config, include_secrets=True)
        assert Path(manifest(created)["secrets"][0]["path"]) == target
        target.write_text("live secret", encoding="utf-8")

    with pytest.raises(backup.BackupError, match="client archive"):
        backup.restore(config, created.id)
    if kind == "database":
        assert not target.exists()
    else:
        assert target.read_text(encoding="utf-8") == "live secret"


def test_discovery_skips_old_backup_directories(tmp_path):
    config = write_config(tmp_path, inventory=False)
    seed(config)
    backup.create(config)
    stale = tmp_path / "backups-2025"
    stale.mkdir()
    with closing(sqlite3.connect(stale / "0.db")) as db, db:
        db.execute("CREATE TABLE stale(value TEXT)")
        db.execute("INSERT INTO stale VALUES ('not state')")
        db.commit()
    second_root = tmp_path / "backups2"
    policy = replace(config, backup=BackupConfig(directory=second_root))
    created = backup.create(policy)
    paths = [row["path"] for row in manifest(created)["databases"]]
    assert not any(str(tmp_path / "backups") in path for path in paths)
    assert not any("backups-2025" in path for path in paths)
    assert len(paths) == 4


@pytest.mark.parametrize("include_managed", [False, True], ids=["v1", "v2"])
def test_backup_permissions_are_private(tmp_path, include_managed):
    config = write_config(tmp_path, inventory=False)
    seed(config)
    created = backup.create(config, include_secrets=False, include_managed=include_managed)
    assert_private(tmp_path / "backups")
    assert_private(created.path)
    for path in created.path.rglob("*"):
        assert_private(path)


def test_old_config_without_backup_section_keeps_working(tmp_path):
    config = write_config(tmp_path, inventory=False)
    assert config.backup.directory is None
    assert (config.backup.retention_days, config.backup.keep_min, config.backup.compress) == (7, 3, True)
    assert backup.backup_root(config) == tmp_path / "backups"
    seed(config)
    assert backup.create(config).valid


def test_windows_file_sync_uses_a_writable_handle(tmp_path, monkeypatch):
    path = tmp_path / "snapshot"
    path.write_bytes(b"data")
    modes = []
    real_open = Path.open

    def recording_open(self, mode="r", *args, **kwargs):
        modes.append(mode)
        return real_open(self, mode, *args, **kwargs)

    monkeypatch.setattr(Path, "open", recording_open)
    monkeypatch.setattr(snapshot, "os", SimpleNamespace(name="nt", fsync=os.fsync))
    snapshot.sync_file(path)
    snapshot.sync_directory(tmp_path)
    assert modes == ["rb+"]


def test_corrupt_database_returns_a_backup_error(tmp_path):
    config = write_config(tmp_path, inventory=False)
    Path(config.database_path).write_bytes(b"not a sqlite database")
    with pytest.raises(backup.BackupError):
        backup.create(config)
    assert cli.main(["--config", str(config.config_path), "backup", "create"]) == 2


def test_generic_failure_reports_the_exception_class_without_details(tmp_path, monkeypatch):
    config = write_config(tmp_path, inventory=False)

    def fail(*args, **kwargs):
        raise OSError("/sensitive/example/path")

    monkeypatch.setattr(backup, "_create", fail)
    with pytest.raises(backup.BackupError) as failure:
        backup.create(config)
    assert "backup creation failed" in str(failure.value)
    assert "OSError" in str(failure.value)
    assert "/sensitive/example/path" not in str(failure.value)


def test_backup_settings_use_existing_config_editor_metadata():
    from cvebeacon import dashboard_config as dc

    assert dc.SECTIONS["backup"] == "edit_system"
    assert dc.FIELD_METADATA["backup.directory"].help
    assert "administrator" in dc.FIELD_METADATA["backup.directory"].help.casefold()
    assert dc.FIELD_METADATA["backup.retention_days"].default == 7
    assert dc.FIELD_METADATA["backup.keep_min"].default == 3
    assert dc.FIELD_METADATA["backup.compress"].default is True


def test_config_editor_saves_backup_settings(tmp_path):
    from cvebeacon.config import load_config
    from test_dashboard_config import confirm, preview

    config = write_config(tmp_path, inventory=False, extra='[backup]\ndirectory = "custom-backups"\n')
    config.config_path.chmod(0o600)
    _accounts(config)
    app = dashboard.create_app(config)
    client = app.test_client()
    _login(client, "admin")
    page = client.get("/config/backup")
    assert page.status_code == 200
    assert "retention_days" in page.text and "keep_min" in page.text
    response = preview(client, "backup", g0_retention_days="14", g0_keep_min="5")
    assert response.status_code == 200
    assert confirm(client, response, "backup").status_code == 303
    saved = load_config(config.config_path)
    assert saved.backup.directory == tmp_path / "custom-backups"
    assert saved.backup.retention_days == 14
    assert saved.backup.keep_min == 5


@pytest.mark.parametrize("include_managed", [False, True], ids=["v1", "v2"])
def test_download_archive_manifest_has_no_absolute_paths(tmp_path, include_managed):
    config = write_config(tmp_path, inventory=False)
    seed(config)
    created = backup.create(config, include_managed=include_managed)
    stream = backup.build_archive(config, created.id)
    try:
        with tarfile.open(fileobj=stream, mode="r:gz") as archive:
            raw = archive.extractfile(f"{created.id}/manifest.json").read()
    finally:
        stream.close()
    text = raw.decode("utf-8")
    assert str(tmp_path) not in text
    assert not re.search(r'"(?:path|source)": "/', text)
    archived = json.loads(text)
    assert archived["archived"] is True
    assert all(not Path(row["path"]).is_absolute() for row in archived["databases"])


@pytest.mark.parametrize("include_managed", [False, True], ids=["v1", "v2"])
@pytest.mark.parametrize("change", [
    lambda value: value["databases"][0].__setitem__("path", "relative.db"),
    lambda value: value["databases"][0].__setitem__("role", ["state"]),
    lambda value: value["config"].__setitem__("name", "../config.toml"),
    lambda value: value["files"][0].__setitem__("name", "../escape"),
])
def test_malformed_manifests_are_refused(tmp_path, change, include_managed):
    config = write_config(tmp_path, inventory=False)
    seed(config)
    created = backup.create(config, include_managed=include_managed)
    value = manifest(created)
    change(value)
    write_manifest(created, value)
    with pytest.raises(backup.BackupError):
        backup.verify(config, created.id)
    assert any(not item.valid for item in backup.list_backups(config))


def test_backup_identifier_traversal_is_refused(tmp_path):
    config = write_config(tmp_path, inventory=False)
    for identifier in ("../escape", "/tmp/escape", "20261119T120000Z/../x", ""):
        with pytest.raises(backup.BackupError, match="identifier"):
            backup.verify(config, identifier)


def test_created_by_leading_hyphen_is_one_argument(tmp_path):
    config = write_config(tmp_path, inventory=False)
    argv = build_command(config, "backup-create", created_by="-operator")
    assert "--created-by=-operator" in argv
    assert cli.main(["--config", str(config.config_path), "backup", "create",
                     "--created-by=-operator"]) == 0
    assert backup.list_backups(config)[0].created_by == "-operator"


def _page_text(markup):
    return " ".join(html.unescape(re.sub(r"<[^>]+>", " ", markup)).split())


def _submit(client, path, **values):
    page = client.get("/account")
    assert page.status_code == 200
    token = re.search(r'name="csrf" value="([^"]+)"', page.text)[1]
    return client.post(path, data={"csrf": token, **values})


def _login(client, username):
    page = client.get("/login")
    token = re.search(r'name="csrf" value="([^"]+)"', page.text)[1]
    response = client.post("/login", data={"csrf": token, "username": username, "password": PASSWORD})
    assert response.status_code == 303


def _accounts(config):
    users = UserStore(config.watch.users_database)
    users.add("admin", password=PASSWORD, is_admin=True, authorization=BOOTSTRAP)
    users.add("viewer", password=PASSWORD)
    proof = users.authenticate("admin", PASSWORD)
    users.save_role("viewer-only", {"view"}, authorization=proof)
    users.edit_user("viewer", role="viewer-only", disabled=False, authorization=proof)
    return users


def _wait(app, job_id):
    job = app.extensions["dashboard_jobs"].wait(job_id, timeout=60)
    assert job is not None and job.status == "succeeded", job.message if job else "missing job"
    return job


def _job_id(response):
    return int(response.headers["Location"].rstrip("/").rsplit("/", 1)[1])


def test_dashboard_permission_boundary_csrf_audit_and_restore(tmp_path):
    config = write_config(tmp_path, inventory=False)
    seed(config)
    users = _accounts(config)
    app = dashboard.create_app(config)
    client = app.test_client()
    _login(client, "admin")
    viewer = app.test_client()
    _login(viewer, "viewer")

    page = viewer.get("/backups/")
    assert page.status_code == 200
    assert "Create a backup" not in page.text
    assert "Backup (UTC)" not in page.text
    assert "day(s), keeping at least" not in page.text and ", minimum " not in page.text
    viewer_token = re.search(r'name="csrf" value="([^"]+)"', viewer.get("/account").text)[1]
    for path in ("/backups/create", "/backups/verify", "/backups/restore",
                 "/backups/prune", "/backups/download"):
        assert viewer.post(path, data={"csrf": viewer_token}).status_code == 403

    for path in ("/backups/create", "/backups/verify", "/backups/restore",
                 "/backups/prune", "/backups/download"):
        assert client.post(path).status_code == 400

    empty = client.get("/backups/").text
    assert "No backups in this folder" in empty and "backup import" in empty
    response = _submit(client, "/backups/create", include_secrets="yes")
    assert response.status_code == 303
    assert _wait(app, _job_id(response)).operation == "backup-create"
    created = backup.list_backups(config)[0]
    assert created.include_secrets is True
    assert created.created_by == "admin"
    page = viewer.get("/backups/")
    assert created.id not in page.text
    assert 'class="muted">admin<' not in page.text

    response = _submit(client, "/backups/verify", backup_id=created.id)
    assert response.status_code == 303
    _wait(app, _job_id(response))

    download = _submit(client, "/backups/download", backup_id=created.id)
    assert download.status_code == 200
    assert "Download prepared" in client.get("/audit").text
    assert download.data[:2] == b"\x1f\x8b"

    with closing(sqlite3.connect(config.database_path)) as db, db:
        db.execute("DELETE FROM backup_sentinel")
        db.execute("INSERT INTO backup_sentinel VALUES ('dashboard changed')")
        db.commit()
    response = _submit(client, "/backups/restore", backup_id=created.id, confirm=created.id)
    assert response.status_code == 303
    _wait(app, _job_id(response))
    assert values(config.database_path) == ["state original"]
    assert JobStore(tmp_path / "dashboard-jobs").recent()

    response = _submit(client, "/backups/prune")
    assert response.status_code == 303

    actions = [entry.action for entry in users.audit_entries()]
    for expected in ("backup_create_requested", "backup_verify_requested",
                     "backup_download_requested", "backup_download",
                     "backup_restore_requested", "backup_prune_requested", "backup_prune"):
        assert any(action.startswith(expected) for action in actions), expected
    assert any(action.startswith("job_succeeded") for action in actions)


def test_backups_page_warns_about_separate_copies_and_manifest_only_verify(tmp_path):
    config = write_config(tmp_path, inventory=False)
    seed(config)
    created = backup.create(config)
    second = backup.create(config)
    _accounts(config)
    app = dashboard.create_app(config)
    admin = app.test_client()
    _login(admin, "admin")
    viewer = app.test_client()
    _login(viewer, "viewer")

    page = admin.get("/backups/")
    assert page.status_code == 200
    visible = _page_text(page.text).casefold()
    assert "managed inventories, web assets data and archived clients" in visible
    assert "included by default" in visible
    assert "backups now hold client data and are larger" in visible
    assert "if managed data cannot be captured, the backup still saves the databases and configuration" in visible
    assert "records that managed data is missing and reports a failure" in visible
    assert visible.count("verify checks every file in the manifest, including managed data, not separate copies") == 1
    assert "restore also replaces managed files by default when included" in visible
    assert visible.index("how long backups are kept") < visible.index(
        "restores replace the databases, the configuration and any password and key files "
        "included in the backup.") < visible.index(
        created.id.casefold())
    assert "dashboard restore keeps the live account database and job-history database" in visible
    assert "command-line restore with the service stopped" in visible
    assert "only the databases recorded as present in the backup" in visible
    assert (
        "host lookups stay off after a restore that starts, even if it later fails; "
        "a restore refused before it starts leaves them unchanged"
    ) in visible
    assert "review the disclosure and enable a client again only if you choose" in visible
    assert "restore generation" not in visible
    assert visible.index("backup import") < visible.index(created.id.casefold())
    assert "cannot restore a download directly" in visible
    assert "extra databases" in visible and "schedule" in visible

    viewer_page = viewer.get("/backups/")
    assert viewer_page.status_code == 200
    viewer_visible = _page_text(viewer_page.text).casefold()
    assert "backups are managed by an administrator" in viewer_visible
    assert created.id.casefold() not in viewer_visible
    assert second.id.casefold() not in viewer_visible
    for hidden_text in (
        "archived clients", "verify checks every file in the manifest",
        "backup import", "host lookups stay off", "command-line restore",
    ):
        assert hidden_text not in viewer_visible


def test_backup_docs_cover_managed_data_separate_copies_and_export_scope():
    root = Path(__file__).resolve().parents[1]
    text = (root / "docs" / "BACKUP.md").read_text(encoding="utf-8")
    lowered = " ".join(text.split()).casefold()
    assert "pause all writes" in lowered and "same point in time" in lowered
    assert "hidden `.archive/`" in lowered and "`inventories/` directory" in lowered
    assert all(term in lowered for term in (
        "inventory history", "web sync state", "reporting marks",
        "managed inventories, web assets data and archived clients",
        "web-exposure/", "excluded", "--no-managed", "version 2",
    ))
    assert "web-fingerprints/" in lowered and "configured inventory file" in lowered
    assert "keep the live inventory directory matched to the account database" in lowered
    assert "invalid archive" in lowered and "investigation" in lowered
    assert "inventory validate" in lowered and "without an input path" in lowered
    assert "--config" in lowered and "does not resolve a pending change" in lowered
    assert "only the databases recorded as present in the backup" in lowered
    assert "in a dashboard restore, the live account database and job-history database" in lowered
    assert "failed restore after the restore generation" in lowered
    assert "only if you choose" in lowered and "enable a client again" in lowered
    assert lowered.count("verify checks every file recorded in the manifest, including managed data") == 1
    assert "cannot restore a download directly" in lowered and "backup import" in lowered
    assert "extra databases" in lowered and "schedule.json" in lowered
    assert "`web-exposure/`" in lowered
    assert "does not need to be copied for a complete backup" in lowered
    assert "do not copy or restore `restore-generation`" in lowered
    upgrading = " ".join(
        (root / "docs" / "UPGRADING.md").read_text(encoding="utf-8").split()).casefold()
    assert "earlier cvebeacon versions cannot read version 2 backups and may remove them as expired" in upgrading
    assert "keep a verified copy elsewhere before going back to an older version" in upgrading
