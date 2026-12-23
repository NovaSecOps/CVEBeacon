"""Targeted checks for interrupted restore, file identity, and case handling."""
from pathlib import Path
import os
import subprocess
import sys
import tempfile

import pytest

from cvebeacon import backup, backup_managed_payload as payload, restore_marker, web_assets
from cvebeacon.config import load_config
from test_backup import seed
from test_backup_create_managed import CURRENT, write
from test_backup_managed import assert_private, make_public
from test_backup_restore_managed import check, example
from test_backup_write_safety import secret_config
from watch_support import write_config

WINDOWS = pytest.mark.skipif(os.name != "nt", reason="Native Windows behavior")


def test_retired_key_after_undo(tmp_path):
    base = tmp_path / "Köln Süd"
    base.mkdir()
    cfg = secret_config(base)
    seed(cfg)
    key = write(tmp_path / "keys" / "old.txt", b"retired value")
    cfg.config_path.write_bytes(cfg.config_path.read_bytes().replace(b"secret.txt", b"../keys/old.txt"))
    cfg = load_config(cfg.config_path)
    saved = backup.create(cfg, include_secrets=True)
    key.unlink()
    cfg = write_config(base, inventory=False)
    result = subprocess.run([sys.executable, "-c", """
from cvebeacon import backup
from cvebeacon.config import load_config
from pathlib import Path
import os, sys
cfg = load_config(Path(sys.argv[1]))
backup._replace_staged = lambda *a: os._exit(38)
backup.restore(cfg, sys.argv[2])
""", cfg.config_path, saved.id], timeout=60, capture_output=True)
    assert result.returncode == 38, result.stderr
    staged, = key.parent.glob(".backup-secret-*")
    assert_private(staged)
    assert staged.read_bytes() == b"retired value"
    safety = restore_marker.pending_restore(cfg)["safety"]
    assert backup.restore(cfg, safety)["undo"]
    assert not key.exists() and not restore_marker.present(base)
    assert backup.create(cfg).managed == "included"
    assert not staged.exists(), "Undo and the next create both left the retired key in staging"


@pytest.mark.parametrize("changes", [1, 2])
def test_identity_change_before_open(tmp_path, monkeypatch, changes):
    cfg = write_config(tmp_path, inventory=False)
    src = write(cfg.inventory_directory / CURRENT, b"0000")
    original, opened = payload._opened_source, []
    def swap(path):
        opened.append(path)
        if len(opened) <= changes:
            before = path.stat()
            fresh = write(path.with_name("fresh"), str(len(opened)).encode() * 4)
            os.utime(fresh, ns=(before.st_atime_ns, before.st_mtime_ns))
            os.replace(fresh, path)
            assert not os.path.samestat(before, path.stat())
        return original(path)
    monkeypatch.setattr(payload, "_opened_source", swap)
    saved = backup.create(cfg)
    assert opened == [src, src]
    if changes == 1:
        assert saved.managed == "included" and (saved.path / "m000001.bin").read_bytes() == b"1111"
    else:
        assert saved.managed == "failed" and "changed" in saved.managed_reason
        assert not list(saved.path.glob("m*.bin"))


@WINDOWS
@pytest.mark.parametrize("where", ["validation", "store"])
def test_acl_diagnostic(tmp_path, where):
    cfg = write_config(tmp_path, inventory=False)
    seed(cfg)
    if where == "validation":
        path = Path(tempfile.mkdtemp(prefix=".backup-validate-", dir=tmp_path))
        (path / "0").write_bytes(b"synthetic")
    else:
        path = tmp_path / "backups"
        path.mkdir()
    make_public(path)
    with pytest.raises(backup.BackupError) as err:
        backup.create(cfg)
    assert path.is_dir()
    assert "owner-only" in str(err.value) and str(path) in str(err.value), str(err.value)


@WINDOWS
@pytest.mark.parametrize("role, name", [
    ("web-inventory", CURRENT.upper() + ".LOCK"),
    ("web-assets", ".WEB-ASSETS-" + "A" * 32 + ".TMP"),
])
def test_transient_case(tmp_path, role, name):
    cfg, saved = example(tmp_path)
    entry = write(tmp_path / role / name, b"temporary")
    result = backup.restore(cfg, saved.id)
    check(cfg, True)
    assert (Path(result["kept"]) / role / name).read_bytes() == b"temporary"
    assert not entry.exists(), "A transient alias was copied into the restored folder"


@WINDOWS
def test_existing_key_with_inherited_acl(tmp_path):
    cfg = secret_config(tmp_path)
    seed(cfg)
    saved = backup.create(cfg, include_secrets=True)
    key = tmp_path / "secret.txt"
    key.unlink()
    key.write_bytes(b"current")
    make_public(key)
    result = backup.restore(cfg, saved.id)
    assert key.read_bytes() == b"synthetic secret"
    assert_private(key)
    original = backup.backup_path(cfg, result["safety"]) / "secrets" / "0"
    assert original.read_bytes() == b"current"
    assert_private(original)


@WINDOWS
def test_exclusive_reader_diagnostic(tmp_path):
    import ctypes
    from cvebeacon import windows_private
    cfg, saved = example(tmp_path)
    path = cfg.inventory_directory / CURRENT
    handle = windows_private._create(str(path), 0x80000000, 0, None, 3, 0x00200000, None)
    assert handle != ctypes.c_void_p(-1).value
    try:
        held = backup.create(cfg)
        assert held.managed == "failed"
    finally:
        windows_private._close(handle)
    assert backup.create(cfg).managed == "included"
    assert "in use" in held.managed_reason or "reader" in held.managed_reason, held.managed_reason


@WINDOWS
def test_blocked_marker_removal(tmp_path, monkeypatch):
    cfg, saved = example(tmp_path)
    finish = backup.folders.Folders.finish
    def held(self, rollback=False):
        if rollback:
            return finish(self, rollback=True)
        with self.marker.open("rb"):
            finish(self)
    with monkeypatch.context() as patch:
        patch.setattr(backup.folders.Folders, "finish", held)
        with pytest.raises(backup.BackupError, match="previous state restored"):
            backup.restore(cfg, saved.id)
    check(cfg, False)
    assert not restore_marker.present(tmp_path)
    backup.restore(cfg, saved.id)
    check(cfg, True)



@WINDOWS
def test_read_only_file_diagnostic(tmp_path):
    import stat
    cfg, saved = example(tmp_path)
    cfg.config_path.chmod(stat.S_IREAD)
    try:
        with pytest.raises(backup.BackupError) as err:
            backup.restore(cfg, saved.id)
        text = str(err.value)
        assert not restore_marker.pending_restore(cfg)
    finally:
        cfg.config_path.chmod(stat.S_IREAD | stat.S_IWRITE)
    backup.restore(cfg, saved.id)
    check(cfg, True)
    assert "read-only" in text or "denied" in text, text


@WINDOWS
def test_mixed_capitalization_roundtrip(tmp_path):
    cfg = write_config(tmp_path, inventory=False)
    seed(cfg)
    path = write(tmp_path / "Inventories" / CURRENT, b"saved")
    write(tmp_path / "WEB-Assets" / CURRENT, b"assets")
    saved = backup.create(cfg)
    assert saved.managed == "included" and saved.databases == 2 and not saved.excluded
    path.write_bytes(b"live")
    result = backup.restore(cfg, saved.id)
    assert path.read_bytes() == b"saved"
    assert (Path(result["kept"]) / "inventories" / CURRENT).read_bytes() == b"live"


@WINDOWS
def test_junction_managed_root(tmp_path):
    cfg = write_config(tmp_path, inventory=False)
    seed(cfg)
    other = tmp_path / "local"
    local = write(other / CURRENT, b"synthetic")
    subprocess.run(["cmd", "/c", "mklink", "/J", cfg.inventory_directory, other], check=True)
    try:
        saved = backup.create(cfg)
        assert saved.managed == "failed" and "link" in saved.managed_reason
        assert not list(saved.path.glob("m*.bin"))
    finally:
        cfg.inventory_directory.rmdir()
    assert local.read_bytes() == b"synthetic"


def test_replacement_during_open_read(tmp_path, monkeypatch):
    cfg = write_config(tmp_path, inventory=False)
    src = write(cfg.inventory_directory / CURRENT, b"0000")
    original, swaps = os.read, []
    def changed(fd, count):
        data = original(fd, count)
        if data == b"0000" and not swaps:
            swaps.append(src.rename(tmp_path / "saved-old"))
            write(src, b"1111")
        return data
    with monkeypatch.context() as patch:
        patch.setattr(os, "read", changed)
        saved = backup.create(cfg)
    assert len(swaps) == 1, saved.managed_reason
    assert saved.managed == "included" and (saved.path / "m000001.bin").read_bytes() == b"1111"
