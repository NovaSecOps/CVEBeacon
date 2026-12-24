"""Rebuild a local store from one private copy without opening old targets."""

import json
from pathlib import Path
import re
import shlex
import tarfile

import pytest

from cvebeacon import backup, cli
from cvebeacon.config import load_config
from cvebeacon.private_storage import private_directory
from cvebeacon.watch.users import UserStore
from test_backup import PASSWORD, _accounts, manifest, seed, values, write_manifest
from test_backup_create_managed import CURRENT, write
from test_backup_managed import assert_private, make_public, snapshot


def installation(directory):
    private_directory(directory, owner_only=True)
    write(directory / "hook", b"https://example.invalid/hook")
    path = write(directory / "service.toml", f"""
[state]
database = '{directory}/state.db'
[watch]
enabled = true
database = '{directory}/watch.db'
[watch.channels.alerts]
type = "webhook"
url_file = '{directory}/hook'
""".encode())
    return load_config(path)


def unpack(config, identifier, directory):
    with backup.build_archive(config, identifier) as stream, tarfile.open(fileobj=stream) as archive:
        for member in archive:
            write(directory / member.name, archive.extractfile(member).read())
    return directory / identifier


@pytest.mark.parametrize("download", [False, True])
@pytest.mark.parametrize("compressed", [False, True])
@pytest.mark.parametrize("keys", [False, True])
def test_import_and_restore_on_an_empty_server(tmp_path, download, compressed, keys, monkeypatch, capsys):
    old = installation(tmp_path / "old")
    seed(old)
    _accounts(old)
    write(old.inventory_directory / CURRENT, b"saved")
    saved = backup.create(old, compress_state=compressed, include_secrets=keys)
    source = unpack(old, saved.id, tmp_path / "media") if download else saved.path
    before = snapshot(source)
    new = installation(tmp_path / "new")
    command = ["--config", str(new.config_path), "backup"]
    assert cli.main([*command, "list"]) == 0
    assert "backup import" in capsys.readouterr().out
    assert cli.main([*command, "verify", saved.id]) == 2
    assert str(backup.backup_root(new)) in capsys.readouterr().err
    assert cli.main([*command, "import", str(source)]) == 0
    assert not new.database_path.exists() and not new.watch.users_database.exists()
    local = backup.verify(new, saved.id)
    assert local.compressed == compressed and local.include_secrets == keys
    assert local.created_at == saved.created_at and local.managed == "included"
    data = manifest(local)
    assert data["config"]["source"] == str(new.config_path)
    assert {row["role"]: Path(row["path"]) for row in data["databases"]} == {
        "state": new.database_path, "watch": new.watch.database, "users": new.watch.users_database,
        "jobs": backup.jobs_database(new),
    }
    assert [Path(row["path"]) for row in data["secrets"]] == ([tmp_path / "new" / "hook"] if keys else [])
    for path in (local.path, *local.path.rglob("*")):
        assert_private(path)
    assert cli.main([*command, "import", str(source)]) == 2
    assert "already exists" in capsys.readouterr().err
    if keys:
        (tmp_path / "new" / "hook").write_bytes(b"https://example.invalid/changed")
    monkeypatch.setattr("builtins.input", lambda question: "y")
    assert cli.main([*command, "restore", saved.id]) == 0
    assert load_config(new.config_path) == new
    assert values(new.database_path) == ["state original"]
    assert values(new.watch.database) == ["watch original"]
    assert UserStore(new.watch.users_database).authenticate("admin", PASSWORD).user.is_admin
    assert (new.inventory_directory / CURRENT).read_bytes() == b"saved"
    assert (tmp_path / "new" / "hook").read_bytes() == b"https://example.invalid/hook"
    assert snapshot(source) == before


def test_import_accepts_the_first_backup_format(tmp_path, monkeypatch):
    old = installation(tmp_path / "old")
    seed(old)
    saved = backup.create(old, include_managed=False)
    assert manifest(saved)["version"] == 1
    new = installation(tmp_path / "new")
    command = ["--config", str(new.config_path), "backup"]
    assert cli.main([*command, "import", str(saved.path)]) == 0
    monkeypatch.setattr("builtins.input", lambda question: "y")
    assert cli.main([*command, "restore", saved.id]) == 0
    assert values(new.database_path) == ["state original"]
    assert values(new.watch.database) == ["watch original"]


@pytest.mark.parametrize("problem", ["extra", "duplicate", "key", "changed key", "config", "permissions", "space", "copy"])
def test_import_refuses_unsafe_or_incomplete_copies(tmp_path, problem, monkeypatch, capsys):
    old = installation(tmp_path / "old")
    seed(old)
    saved = backup.create(old, include_secrets=True)
    new = installation(tmp_path / "new")
    data = manifest(saved)
    if problem == "extra":
        data["databases"].append(dict(path=str(tmp_path / "other.db"), role=None, schema=None, exists=False))
    elif problem == "duplicate":
        next(row for row in data["databases"] if row["role"] == "jobs")["role"] = "users"
    elif problem == "key":
        data["secrets"][0].update(reference="unknown", references=["unknown"])
    elif problem == "changed key":
        (tmp_path / "new" / "hook").write_bytes(b"https://example.invalid/reissued")
    elif problem == "config":
        (saved.path / "config.toml").write_bytes(b"changed")
    elif problem == "permissions":
        make_public(saved.path)
    elif problem == "space":
        monkeypatch.setattr(backup, "_volume", lambda path: (1, 0))
    else:
        def fail(*args):
            raise OSError("disk full")
        monkeypatch.setattr(backup.folders, "_copy", fail)
    write_manifest(saved, data)
    before = snapshot(saved.path)
    assert cli.main(["--config", str(new.config_path), "backup", "import", str(saved.path)]) == 2
    error = capsys.readouterr().err
    assert "example.invalid" not in error
    if problem == "space":
        assert "Not enough free space" in error
    assert not (backup.backup_root(new) / saved.id).exists()
    assert not backup.list_backups(new) and not new.database_path.exists()
    assert snapshot(saved.path) == before


@pytest.mark.parametrize("present", [True, False])
def test_download_requires_explicit_import_and_exact_export_names(tmp_path, capsys, present):
    old = installation(tmp_path / "old")
    seed(old)
    saved = backup.create(old, include_secrets=True)
    new = installation(tmp_path / "new")
    source = unpack(old, saved.id, backup.backup_root(new))
    with pytest.raises(backup.BackupError, match="backup import"):
        backup.restore(new, saved.id)
    path = source / "manifest.json"
    data = json.loads(path.read_text(encoding="utf-8"))
    row = next(row for row in data["databases"] if row["exists"] == present)
    row["path"] = "../state.db"
    if not present:
        row["backup"] = row["path"]
    path.write_text(json.dumps(data), encoding="utf-8", newline="\n")
    target = installation(tmp_path / "other")
    assert cli.main(["--config", str(target.config_path), "backup", "import", str(source)]) == 2
    assert "database path" in capsys.readouterr().err
    assert not backup.list_backups(target)


@pytest.mark.parametrize("overlap", ["copy", "database", "state"])
def test_import_never_publishes_overlapping_paths(tmp_path, overlap):
    old = installation(tmp_path / "old")
    seed(old)
    saved = backup.create(old)
    before = snapshot(saved.path)
    new = installation(tmp_path / "new")
    text = new.config_path.read_text(encoding="utf-8")
    if overlap == "copy":
        text += f"\n[backup]\ndirectory = '{saved.path}/store'\n"
    elif overlap == "state":
        text = text.replace(str(new.database_path), str(saved.path / "state.db"))
    else:
        # The account database was absent. Its target must still be distinct.
        text = text.replace("watch.db", "cvebeacon-users.db")
    write(new.config_path, text.encode())
    assert cli.main(["--config", str(new.config_path), "backup", "import", str(saved.path)]) == 2
    assert snapshot(saved.path) == before
    assert not backup.list_backups(load_config(new.config_path))


def test_new_server_guide_commands():
    guide = (Path(__file__).parents[1] / "docs" / "BACKUP.md").read_text(encoding="utf-8")
    title = "## Moving to a new server or starting again after a loss"
    chapter = guide.split(title, 1)[1].split("\n## ", 1)[0]
    assert len((title + chapter).rstrip().splitlines()) <= 60
    commands = re.findall(r"^cvebeacon (.+)$", chapter, re.MULTILINE)
    parser = cli._parser()
    for command in commands:
        parser.parse_args(shlex.split(command))
    for command in re.findall(r"`cvebeacon ([^`]+)`", chapter):
        parser.parse_args(shlex.split(command))
    assert commands[:3] == ["backup import COPY", "backup verify BACKUP_ID", "backup restore BACKUP_ID"]
    assert {"doctor --allow-watch-only --local-state", "users list", "inventory validate",
            "watch status", "watch rules check", "watch events --pending", "doctor"} <= set(commands[3:])
    assert "[archive check](#unfinished-inventory-changes)" in chapter
    checks = guide.split("### Unfinished inventory changes", 1)[1].split("\n### ", 1)[0]
    assert "`cvebeacon inventory archives`" in checks
    parser.parse_args(["inventory", "archives"])
