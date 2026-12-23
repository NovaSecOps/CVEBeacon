"""Reproduce timestamp-preserving desktop sync and test the Windows sharing contract."""
import ctypes
import os
import sys

import pytest

from cvebeacon import backup, backup_managed as managed, backup_managed_payload as payload
from test_backup_create_managed import CURRENT, write
from watch_support import write_config


@pytest.mark.parametrize("signature", ["current", "previous"])
def test_closed_writer_preserving_mtime(tmp_path, monkeypatch, signature):
    cfg = write_config(tmp_path, inventory=False)
    chunk = payload._CHUNK
    a, b = b"1" * (2 * chunk), b"2" * (2 * chunk)
    source = write(cfg.inventory_directory / CURRENT, a)
    stamp = source.stat()
    original = os.read
    changed = []
    def read(fd, n):
        block = original(fd, n)
        if not changed and n == chunk and block == a[:n]:
            changed.append(True)
            source.write_bytes(b)
            os.utime(source, ns=(stamp.st_atime_ns, stamp.st_mtime_ns))
            assert source.stat().st_mtime_ns == stamp.st_mtime_ns
            assert os.path.samestat(source.stat(), stamp)
        return block
    with monkeypatch.context() as patch:
        if signature == "previous":
            patch.setattr(managed, "changed_ns", lambda info: info.st_ctime_ns)
        patch.setattr(os, "read", read)
        saved = backup.create(cfg)
    if signature == "current":
        assert changed
    if saved.managed == "failed":
        assert "changed" in saved.managed_reason, saved.managed_reason
        assert not list(saved.path.glob("m*.bin"))
        return
    assert changed and source.read_bytes() == b
    assert backup.verify(cfg, saved.id).managed == "included"
    captured = (saved.path / "m000001.bin").read_bytes()
    restored = backup.restore(cfg, saved.id)
    assert restored["managed"] == "restored" and source.read_bytes() == captured
    assert captured in (a, b), (captured == a[:chunk] + b[chunk:], "mixed data restored")


@pytest.mark.skipif(os.name != "nt", reason="Native file timestamps")
def test_original_timestamp_field_on_closed_files(tmp_path):
    p = write(tmp_path / "sub" / CURRENT, b"example")
    p.write_bytes(b"change")
    with p.open("rb") as stream:
        a, b = p.lstat(), os.fstat(stream.fileno())
    assert payload._signature(a) == payload._signature(b)
    assert a.st_ctime_ns == b.st_ctime_ns, (a.st_ctime_ns, b.st_ctime_ns, sys.version_info[:2])


@pytest.mark.skipif(os.name != "nt", reason="Native file sharing")
def test_snapshot_read_sharing(tmp_path):
    from cvebeacon import windows_private as native
    p = write(tmp_path / "sub" / CURRENT, b"example")
    invalid = ctypes.c_void_p(-1).value
    def open_reader():
        return native._create(str(p), 0x80000000, 5, None, 3, 0x00200000, None)
    with p.open("r+b"):
        handle = open_reader()
        if handle != invalid:
            native._close(handle)
            pytest.fail("the writer can coexist with the snapshot reader")
        assert ctypes.get_last_error() == 32
    handle = open_reader()
    assert handle != invalid
    try:
        native.validate_handle(handle)
        with p.open("rb") as reader:
            assert reader.read() == b"example"
        with pytest.raises(PermissionError):
            p.open("r+b").close()
    finally:
        native._close(handle)

