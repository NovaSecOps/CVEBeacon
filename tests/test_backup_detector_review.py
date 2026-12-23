"""Detector coordination, using only the optional contract in this source tree."""
from pathlib import Path
import os

import pytest

from cvebeacon import backup, restore_marker, web_assets
from test_backup_create_managed import CURRENT, write
from test_backup_restore_managed import check, example
import test_backup_restore_managed as existing


@pytest.fixture
def contract(monkeypatch):
    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parents[1] / "extensions" / "src"))
    from cvebeacon_extensions import contract
    return contract


def test_original_contention_check(tmp_path, capsys, contract):
    existing.test_detector_contention_and_damage(tmp_path, capsys, False)


def test_original_marker_check(tmp_path, contract):
    existing.test_detector_cannot_publish_across_marker(tmp_path)


def test_private_marker_on_shared_parent(tmp_path, contract):
    cfg, _ = example(tmp_path)
    web_assets.replace_bytes(tmp_path / restore_marker.MARKER, b"{}")
    with pytest.raises(contract.ExtensionError, match="restore"):
        with contract.output_lock(tmp_path / "web-inventory" / CURRENT):
            pytest.fail("unexpected publication")


@pytest.mark.skipif(os.name != "nt", reason="Native case-insensitive lookup")
def test_active_output_lock_with_case_variant(tmp_path, contract):
    cfg, saved = example(tmp_path)
    folder = tmp_path / "web-inventory"
    output = folder / CURRENT
    lock = write(folder / (CURRENT.upper() + ".LOCK"), b"0000000000\n")
    assert lock.samefile(folder / (CURRENT + ".lock"))
    with contract.output_lock(output):
        with pytest.raises(backup.BackupError, match="detector"):
            backup.restore(cfg, saved.id)
    check(cfg, False)
    assert not restore_marker.present(tmp_path)
