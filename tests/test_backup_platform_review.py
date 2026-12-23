"""Synthetic, offline upgrade, file-sharing and recovery checks."""
from contextlib import closing
import ctypes
import os
from pathlib import Path, PurePosixPath, PureWindowsPath
import sqlite3
import subprocess
import sys
import threading
import time

import pytest

from cvebeacon import backup, backup_managed_payload as payload, dashboard, restore_marker, web_assets
from cvebeacon import private_storage
from cvebeacon.dashboard_jobs import JobStore
from cvebeacon.errors import StateError
from release030 import build_release
from test_backup import _accounts, _login, manifest, seed, values, write_manifest
from test_backup_create_managed import CURRENT, write
from test_backup_managed import assert_private
from test_backup_restore_managed import check, example
from test_backup_write_safety import secret_config
from watch_support import write_config

WINDOWS = pytest.mark.skipif(os.name != "nt", reason="Native Windows behavior")
ROOT = Path(__file__).resolve().parents[1]


def child(program, *args, cwd=None, expected=0, timeout=90):
    result = subprocess.run([sys.executable, "-c", program, *args], cwd=cwd,
                            capture_output=True, timeout=timeout)
    assert result.returncode == expected, (result.stdout, result.stderr)
    return result.stdout.strip()


def cli(cfg, *args, executable=None, expected=0):
    entry = [executable] if executable else [sys.executable, "-m", "cvebeacon"]
    p = subprocess.run([*entry, "--config", cfg.config_path, "backup", *args],
                       capture_output=True, timeout=90)
    assert p.returncode == expected, (p.stdout, p.stderr)
    return p.stdout + p.stderr


def test_tag_upgrade(tmp_path):
    release = tmp_path / "release"
    build_release(release)
    data = tmp_path / "Grüße Köln"
    data.mkdir()
    if os.name == "nt":
        subprocess.run(["icacls", data, "/grant", "*S-1-5-32-544:(OI)(CI)F"], check=True)
    cfg = secret_config(data)
    original = cfg.config_path.read_bytes()
    name = child("""
from pathlib import Path
from contextlib import closing
import sys, sqlite3
from cvebeacon import backup, __version__
from cvebeacon.state import StateStore
from cvebeacon.watch.store import WatchStore
from cvebeacon.config import load_config
assert __version__ == '0.3.0' and Path(backup.__file__).is_relative_to(Path.cwd())
cfg = load_config(Path(sys.argv[1]))
for store, path in [(StateStore, cfg.database_path), (WatchStore, cfg.watch.database)]:
    store(path).initialize()
    with closing(sqlite3.connect(path)) as db, db:
        db.execute('CREATE TABLE backup_sentinel(value TEXT)')
        db.execute("INSERT INTO backup_sentinel VALUES ('release')")
print(backup.create(cfg, include_secrets=True).id)
""", cfg.config_path, cwd=release).decode()
    saved = backup.verify(cfg, name)
    assert manifest(saved)["version"] == 1 and saved.databases == 2
    key = data / "secret.txt"
    web_assets.replace_bytes(key, b"current")
    cfg.config_path.write_bytes(original + b"\n# changed\n")
    local = write(cfg.inventory_directory / CURRENT, b"keep me")
    for path in [cfg.database_path, cfg.watch.database]:
        with closing(sqlite3.connect(path)) as db, db:
            db.execute("DELETE FROM backup_sentinel")
    cli(cfg, "restore", name, "--yes")
    assert values(cfg.database_path) == values(cfg.watch.database) == ["release"]
    assert key.read_bytes() == b"synthetic secret" and cfg.config_path.read_bytes() == original
    assert local.read_bytes() == b"keep me"
    assert_private(key)
    assert_private(cfg.config_path)
    assert not list(data.glob(".backup-*")) and not restore_marker.present(data)
    assert backup.create(cfg).managed == "included"


@pytest.mark.parametrize("managed", [False, True])
def test_foreign_layout(tmp_path, managed):
    cfg = write_config(tmp_path, inventory=False)
    seed(cfg)
    saved = backup.create(cfg, include_managed=managed)
    data = manifest(saved)
    parent = PurePosixPath("/") if os.name == "nt" else PureWindowsPath("Q:/")
    for row in data["databases"]:
        row["path"] = str(parent / "example" / Path(row["path"]).name)
    data["config"]["source"] = str(parent / "example" / "config.toml")
    write_manifest(saved, data)
    for skip in [[], ["--no-managed"]]:
        msg = cli(cfg, "restore", saved.id, "--yes", *skip, expected=2)
        assert b"invalid backup database path" in msg, msg
    assert not restore_marker.present(tmp_path) and len(backup.list_backups(cfg)) == 1


def test_dashboard_with_separate_cli(tmp_path):
    cfg = write_config(tmp_path, inventory=False)
    seed(cfg)
    _accounts(cfg)
    app = dashboard.create_app(cfg)
    client = app.test_client()
    _login(client, "admin")
    jobs = JobStore(tmp_path / "dashboard-jobs")
    jobs.active()
    saved = backup.create(cfg)
    with closing(sqlite3.connect(cfg.database_path)) as db, db:
        db.execute("DELETE FROM backup_sentinel")
    with closing(sqlite3.connect(cfg.watch.users_database)) as accounts:
        accounts.execute("SELECT COUNT(*) FROM sqlite_master").fetchall()
        cli(cfg, "restore", saved.id, "--yes")
        assert accounts.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
    assert values(cfg.database_path) == ["state original"]
    assert client.get("/login").status_code in (200, 302, 303)
    jobs.create("scan", "synthetic", ["cvebeacon", "scan"])
    msg = cli(cfg, "restore", saved.id, "--yes", expected=2)
    assert b"dashboard jobs are active" in msg, msg
    assert jobs.active() and not restore_marker.present(tmp_path)


@pytest.mark.parametrize("phase", ["validation", "publish"])
def test_crash_and_recover(tmp_path, phase):
    cfg = secret_config(tmp_path)
    seed(cfg)
    write(cfg.inventory_directory / CURRENT, b"saved")
    saved = backup.create(cfg, include_secrets=True)
    web_assets.replace_bytes(tmp_path / "secret.txt", b"live key")
    write(cfg.inventory_directory / CURRENT, b"live")
    child("""
from cvebeacon import backup
from cvebeacon.config import load_config
from pathlib import Path
import os, sys
cfg = load_config(Path(sys.argv[1]))
def stop(*args, **kwargs):
    os._exit(37)
if sys.argv[3] == 'validation':
    backup.load_config = stop
else:
    backup._replace_staged = stop
backup.restore(cfg, sys.argv[2])
""", cfg.config_path, saved.id, phase, expected=37)
    leftovers = list(tmp_path.glob(".backup-*"))
    assert leftovers
    for p in leftovers:
        assert_private(p)
        if p.is_dir():
            assert_private(p / "0")
    if phase == "publish":
        assert {p.name.split("-")[1] for p in leftovers} == {"db", "config", "secret"}
        marker = restore_marker.pending_restore(cfg)
        assert_private(tmp_path / restore_marker.MARKER)
        assert backup.restore(cfg, marker["safety"])["undo"]
        assert (cfg.inventory_directory / CURRENT).read_bytes() == b"live"
        assert (tmp_path / "secret.txt").read_bytes() == b"live key"
        assert not restore_marker.present(tmp_path)
    residual = sorted(p.name.split("-")[1] for p in leftovers if p.exists())
    later = backup.create(cfg)
    assert later.databases == 2 and not list(tmp_path.glob(".backup-*"))
    if phase == "publish":
        assert residual == [], residual


@WINDOWS
def test_marker_sharing_violation(tmp_path):
    from cvebeacon import windows_private
    cfg, saved = example(tmp_path)
    path = tmp_path / restore_marker.MARKER
    web_assets.replace_bytes(path, b"{")
    handle = windows_private._create(str(path), 0x80000000, 0, None, 3, 0x00200000, None)
    assert handle != ctypes.c_void_p(-1).value
    try:
        assert restore_marker.pending_restore(cfg) == {"unreadable": True}
        for action in (lambda: backup.restore(cfg, saved.id), lambda: backup.create(cfg)):
            with pytest.raises(backup.BackupError, match="unreadable"):
                action()
        assert not backup.prune(cfg)["removed"]
    finally:
        windows_private._close(handle)
    assert path.read_bytes() == b"{"
    check(cfg, False)


@WINDOWS
def test_inherited_managed_folder(tmp_path):
    cfg = write_config(tmp_path, inventory=False)
    seed(cfg)
    subprocess.run(["icacls", tmp_path, "/grant", "*S-1-5-32-544:(OI)(CI)F"], check=True)
    cfg.inventory_directory.mkdir()
    (cfg.inventory_directory / CURRENT).write_bytes(b"synthetic")
    saved = backup.create(cfg)
    assert saved.managed == "failed" and "owner-only" in saved.managed_reason
    assert backup.verify(cfg, saved.id).databases == 2


@WINDOWS
def test_brief_reader_real_time(tmp_path, monkeypatch):
    cfg, saved = example(tmp_path)
    real = backup.replace_file
    waited = []
    def held(src, dst):
        if dst != cfg.config_path:
            return real(src, dst)
        with dst.open("rb") as reader:
            timer = threading.Timer(0.25, reader.close)
            start = time.monotonic()
            timer.start()
            try:
                real(src, dst)
                waited.append(time.monotonic() - start)
            finally:
                timer.join()
    monkeypatch.setattr(backup, "replace_file", held)
    backup.restore(cfg, saved.id)
    assert len(waited) == 1 and 0.20 <= waited[0] < 2.5
    check(cfg, True)


@WINDOWS
def test_persistent_manifest_reader(tmp_path, monkeypatch):
    cfg = write_config(tmp_path, inventory=False)
    seed(cfg)
    write(cfg.inventory_directory / CURRENT, b"contents")
    publish = backup._write_manifest
    def held(path, data):
        if data.get("managed", {}).get("status") == "included":
            with (path / "manifest.json").open("rb"):
                return publish(path, data)
        return publish(path, data)
    monkeypatch.setattr(backup, "_write_manifest", held)
    saved = backup.create(cfg)
    assert saved.managed == "failed" and backup.verify(cfg, saved.id).databases == 2
    assert not list(saved.path.glob("m*.bin"))
    assert "reader" in saved.managed_reason, saved.managed_reason


@pytest.mark.parametrize("restore_time", [False, True])
def test_same_size_writer(tmp_path, monkeypatch, restore_time):
    cfg = write_config(tmp_path, inventory=False)
    size = payload._CHUNK * 2
    old, new = b"a" * size, b"b" * size
    src = write(cfg.inventory_directory / CURRENT, old)
    before = src.stat()
    read, changed = os.read, []
    with src.open("r+b", buffering=0) as writer:
        def update(fd, n):
            data = read(fd, n)
            if not changed and n == payload._CHUNK and data == old[:n]:
                changed.append(True)
                writer.write(new)
                if restore_time:
                    os.utime(src, ns=(before.st_atime_ns, before.st_mtime_ns))
            return data
        with monkeypatch.context() as patch:
            patch.setattr(os, "read", update)
            saved = backup.create(cfg)
        assert changed
        if saved.managed == "included":
            assert backup.verify(cfg, saved.id).managed == "included"
            content = (saved.path / "m000001.bin").read_bytes()
            assert content in (old, new), (content[:1], content[-1:])


@WINDOWS
@pytest.mark.parametrize("mode", ["onedir", "onefile"])
def test_packaged_backup(tmp_path, mode):
    dist, work = tmp_path / "dist", tmp_path / "build"
    run = subprocess.run([sys.executable, "-m", "PyInstaller", "--noconfirm", "--clean",
                          "--" + mode, "--name", "cvebeacon", "--collect-data", "cvebeacon",
                          "--copy-metadata", "cvebeacon", "--distpath", dist, "--workpath", work,
                          "--specpath", work, "--paths", ROOT / "src", ROOT / "scripts" / "cvebeacon_entry.py"],
                         timeout=480, capture_output=True)
    assert run.returncode == 0, run.stderr[-1200:]
    exe = (dist / "cvebeacon" if mode == "onedir" else dist) / "cvebeacon.exe"
    data = tmp_path / "Köln Süd"
    data.mkdir()
    cfg = secret_config(data)
    seed(cfg)
    managed = write(cfg.inventory_directory / CURRENT, b"saved")
    cli(cfg, "create", "--include-secrets", executable=exe)
    saved, = backup.list_backups(cfg)
    assert saved.managed == "included"
    cli(cfg, "verify", saved.id, executable=exe)
    managed.write_bytes(b"live")
    web_assets.replace_bytes(data / "secret.txt", b"current")
    cli(cfg, "restore", saved.id, "--yes", executable=exe)
    assert managed.read_bytes() == b"saved"
    assert (data / "secret.txt").read_bytes() == b"synthetic secret"
    assert not restore_marker.present(data)

