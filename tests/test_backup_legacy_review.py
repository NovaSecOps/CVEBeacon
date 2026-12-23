"""Upgrade after a stopped validation, and independent native ACL checks."""
import os
from pathlib import Path
import subprocess
import sys

import pytest

from cvebeacon import backup, restore_marker
from release030 import build_release
from test_backup import seed
from test_backup_create_managed import CURRENT, write
from test_backup_write_safety import secret_config


def test_stopped_release_validation(tmp_path):
    release = tmp_path / "source"
    build_release(release)
    data = tmp_path / "Köln Süd"
    data.mkdir()
    if os.name == "nt":
        subprocess.run(["icacls", data, "/grant", "*S-1-5-32-544:(OI)(CI)F"], check=True)
    cfg = secret_config(data)
    result = subprocess.run([sys.executable, "-c", """
from pathlib import Path
import os, sys
from cvebeacon import backup
from cvebeacon.config import load_config
assert Path(backup.__file__).is_relative_to(Path.cwd())
cfg = load_config(Path(sys.argv[1]))
saved = backup.create(cfg, include_secrets=True)
copy = backup.shutil.copyfile
def stop(src, dst, *args, **kwargs):
    done = copy(src, dst, *args, **kwargs)
    if Path(dst).parent.name.startswith('.backup-validate-'):
        os._exit(39)
    return done
backup.shutil.copyfile = stop
backup.restore(cfg, saved.id)
""", cfg.config_path], cwd=release, capture_output=True, timeout=60)
    assert result.returncode == 39, result.stderr
    old, = data.glob(".backup-validate-*")
    assert (old / "0").read_bytes() == b"synthetic secret"
    saved, = backup.list_backups(cfg)
    assert backup.verify(cfg, saved.id).valid
    failures = []
    for operation in (lambda: backup.create(cfg), lambda: backup.restore(cfg, saved.id)):
        try:
            operation()
        except backup.BackupError as exc:
            failures.append(str(exc))
    assert not restore_marker.present(data)
    if failures:
        assert len(failures) == 2 and (old / "0").is_file()
        assert all(str(old) in why and "owner-only" in why for why in failures), failures
    else:
        assert not old.exists()


@pytest.mark.skipif(os.name != "nt", reason="Native argument splitting")
def test_printed_recovery_command(tmp_path):
    import shutil
    data = tmp_path / "Köln Süd"
    data.mkdir()
    cfg = secret_config(data)
    seed(cfg)
    saved = backup.create(cfg, include_secrets=True)
    child = subprocess.run([sys.executable, "-c", """
from cvebeacon import backup
from cvebeacon.config import load_config
from pathlib import Path
import os, sys
cfg = load_config(Path(sys.argv[1]))
backup._replace_staged = lambda *a: os._exit(41)
backup.restore(cfg, sys.argv[2])
""", cfg.config_path, saved.id], capture_output=True, timeout=60)
    assert child.returncode == 41, child.stderr
    pending = restore_marker.pending_restore(cfg)
    line = restore_marker.warning(cfg).split("Run it again: ")[1]
    assert str(cfg.config_path) in line and saved.id in line
    launcher = shutil.which("cvebeacon")
    assert launcher
    outcome = subprocess.run(line + " --yes", executable=launcher, capture_output=True, timeout=90)
    assert outcome.returncode == 0, (outcome.stdout, outcome.stderr)
    assert not restore_marker.present(data)
    assert backup.verify(cfg, pending["safety"]).valid
