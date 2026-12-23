"""Process termination at publication boundaries, with real disk state and fresh readers."""
from contextlib import closing
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import pytest

from cvebeacon import backup, restore_marker, web_assets
from cvebeacon.config import load_config
from test_backup import seed, values
from test_backup_create_managed import CURRENT, write
from test_backup_write_safety import secret_config
from previous_backup import build_parent

PROGRAM = r"""
import os, sys
from pathlib import Path
from cvebeacon import backup, backup_restore as folders, update_state, web_assets, restore_marker
from cvebeacon.config import load_config
path, identifier, step, revision, scope = sys.argv[1:]
assert hasattr(backup, "_remove_interrupted_staging") == (revision == "new")
if revision == "old":
    assert Path(backup.__file__).is_relative_to(Path.cwd())
cfg = load_config(Path(path), allow_state_only=True)
base = cfg.database_path.parent
seen = {}
def tick(event):
    seen[event] = seen.get(event, 0) + 1
    if step == event + str(seen[event]):
        os._exit(51)
def hook(module, attr, event, check=lambda a,kw: True):
    fn = getattr(module, attr)
    def observed(*a, **kw):
        active = check(a,kw)
        if active:
            tick("before_" + event)
        value = fn(*a, **kw)
        if active:
            tick(event)
        return value
    setattr(module, attr, observed)
hook(backup, "_validate_restored_config", "validate")
hook(backup, "_create", "safety")
hook(folders.Folders, "prepare", "prepare")
hook(folders.Folders, "mark", "mark")
hook(folders, "_move", "move")
hook(backup, "_staging_file", "reserve", lambda a,k: restore_marker.present(base))
hook(backup, "_stage_file", "fill")
hook(backup, "_replace_staged", "publish")
hook(update_state, "migrate", "migrate")
hook(folders.Folders, "finish", "finish")
hook(web_assets, "replace_file", "marker", lambda a,k: a[1].name == restore_marker.MARKER)
hook(Path, "unlink", "absent", lambda a,k: a[0].name == "retired.key")
if revision == "new":
    hook(backup, "_remove_interrupted_staging", "clean")
    hook(backup, "_remove_staging", "discard", lambda a,k: k.get("recorded", False))
result = backup.restore(cfg, identifier, include_managed=(scope == "all"))
if step == "undo":
    assert result.get("undo")
else:
    raise AssertionError((step, seen))
"""


def run(cfg, identifier, step, parent=None, scope="all"):
    p = subprocess.run([sys.executable, "-c", PROGRAM, str(cfg.config_path), identifier, step,
                        "old" if parent else "new", scope], cwd=parent, capture_output=True, timeout=100)
    assert p.returncode == (0 if step == "undo" else 51), (step, p.stderr[-1400:])


def setup(root):
    data = root / "state"
    data.mkdir()
    cfg = secret_config(data)
    seed(cfg)
    key = write(root / "keys" / "active.key", b"saved")
    retired = write(root / "unused" / "retired.key", b"retired")
    source = cfg.config_path.read_bytes().replace(b"secret.txt", b"../keys/active.key")
    cfg.config_path.write_bytes(source + b'\n[sources]\nnvd_api_key_file = "../unused/retired.key"\n')
    for role in restore_marker.ROOTS:
        write(data / role / CURRENT, b"saved")
    saved = backup.create(load_config(cfg.config_path), include_secrets=True)
    assert saved.managed == "included" and len(backup._load_manifest(saved.path)["secrets"]) == 2
    web_assets.replace_bytes(key, b"live")
    retired.unlink()
    cfg.config_path.write_bytes(source + b"\n# live\n")
    for role in restore_marker.ROOTS:
        (data / role / CURRENT).write_bytes(b"live")
    for path in (cfg.database_path, cfg.watch.database):
        with closing(sqlite3.connect(path)) as db, db:
            db.execute("UPDATE backup_sentinel SET value='live'")
    return load_config(cfg.config_path), saved.id


def state(root, cfg, live=True):
    assert not restore_marker.present(cfg.database_path.parent)
    assert cfg.config_path.read_bytes().endswith(b"# live\n") == live
    assert (root / "keys/active.key").read_bytes() == (b"live" if live else b"saved")
    assert (root / "unused/retired.key").exists() != live
    for role in restore_marker.ROOTS:
        assert (cfg.database_path.parent / role / CURRENT).read_bytes() == (b"live" if live else b"saved")
    for path, label in ((cfg.database_path, "state"), (cfg.watch.database, "watch")):
        assert values(path) == (["live"] if live else [label + " original"])


def series(name, n):
    return [name + str(i+1) for i in range(n)]


def files(n):
    return series("reserve", n) + series("marker", n) + series("fill", n) + series("publish", n)


RESTORE = (["validate1", "safety1", "prepare1", "before_marker1", "mark1"] + series("move", 6)
           + files(5) + ["marker6", "before_publish1", "migrate1", "finish1"])
UNDO = (series("discard", 5) + ["clean1"] + files(4) + ["absent1"] + series("move", 6)
        + ["before_finish1", "finish1"])


@pytest.mark.parametrize("step", RESTORE)
def test_stop_restore(tmp_path, step):
    cfg, chosen = setup(tmp_path)
    run(cfg, chosen, step)
    current = load_config(cfg.config_path)
    record = restore_marker.pending_restore(current)
    if step in ["validate1", "safety1", "prepare1", "before_marker1", "finish1"]:
        assert not record
        state(tmp_path, current, step != "finish1")
        assert backup.create(current).managed == "included"
    else:
        assert record and backup.restore(current, record["safety"])["undo"]
        state(tmp_path, current)
    loose = list(tmp_path.rglob(".backup-*-*"))
    assert not [p for p in loose if p.stat().st_size or not step.startswith("reserve")]


@pytest.mark.parametrize("step", UNDO)
def test_stop_undo(tmp_path, step):
    cfg, chosen = setup(tmp_path)
    run(cfg, chosen, "before_publish1" if step.startswith("discard") else "migrate1")
    safety = restore_marker.pending_restore(cfg)["safety"]
    run(cfg, safety, step)
    current = load_config(cfg.config_path)
    if step != "finish1":
        assert restore_marker.pending_restore(current)["safety"] == safety
        assert backup.restore(current, safety)["undo"]
    state(tmp_path, current)
    loose = list(tmp_path.rglob(".backup-*-*"))
    assert not [p for p in loose if p.stat().st_size or not step.startswith("reserve")]


def test_three_attempts(tmp_path):
    cfg, chosen = setup(tmp_path)
    run(cfg, chosen, "before_publish1")
    safety = restore_marker.pending_restore(cfg)["safety"]
    for step in ["discard3", "fill3", "publish3", "move2", "before_finish1"]:
        run(cfg, safety, step)
    assert backup.restore(load_config(cfg.config_path), safety)["undo"]
    state(tmp_path, cfg)
    assert not list(tmp_path.rglob(".backup-*-*"))
    again = backup.restore(cfg, safety)
    assert not again.get("undo") and again["safety"] != safety
    state(tmp_path, cfg)


@pytest.mark.parametrize("first_old", [True, False])
@pytest.mark.parametrize("step", ["before_publish1", "migrate1"])
def test_versions(tmp_path, first_old, step):
    parent = tmp_path / "previous"
    build_parent(parent)
    cfg, chosen = setup(tmp_path)
    run(cfg, chosen, step, parent if first_old else None)
    marker = restore_marker.pending_restore(cfg)
    assert ("staged" in marker) != first_old
    run(cfg, marker["safety"], "undo", None if first_old else parent)
    state(tmp_path, cfg)
    backup.create(cfg)
    remaining = list((tmp_path / "unused").glob(".backup-secret-*"))
    assert [p.read_bytes() for p in remaining] == ([b"retired"] if step == "before_publish1" else [])
