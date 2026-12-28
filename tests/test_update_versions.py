"""Installed program folders, independent of data backups and update snapshots."""
from dataclasses import replace
import json
import os
from pathlib import Path
import signal
import sqlite3
import subprocess
import sys

import pytest

from cvebeacon import backup, cli, dashboard, update_versions as versions, updater as u
from cvebeacon.config import UpdateConfig
from test_backup import seed, values
from test_dashboard_operations import login, make_config, new_accounts, submit
from test_dashboard_updates import updates
from test_updater import signed, transaction

pytestmark = pytest.mark.skipif(sys.platform != "linux", reason="Native Linux updater")


def test_plain_install_explains_versions(updates, capsys):
    _, _, client = updates
    login(client)
    page = client.get("/updates/")
    assert "Installed versions" in page.text and "Review removal" not in page.text
    assert cli.main(["update", "versions"]) == 0
    assert "native updater" in capsys.readouterr().out


def test_install_keeps_original_transaction(transaction):
    worker, _, _ = transaction
    old = os.umask(0o022)
    try:
        assert worker.apply("0.1.1")["result"] == "updated"
    finally:
        os.umask(old)
    archive, = (worker.policy.prefix / "transactions").iterdir()
    assert "release_id" not in json.loads(archive.read_text(encoding="utf-8"))


def test_installer_retains_system_python_links(tmp_path):
    native = object.__new__(u.Native)
    calls = []

    def create_only(args, **kwargs):
        if "venv" in args:
            calls.append(args)
            subprocess.run(args, check=True, **kwargs)

    native.run = create_only
    first = tmp_path / "first"
    native.install(first, tmp_path, ["cvebeacon"], "0.1.1")
    assert calls == [[sys.executable, "-I", "-S", "-m", "venv", "--without-pip", first]]
    assert (first / "bin/python").is_symlink()


def test_viewer_cannot_request_removal(updates):
    _, _, client = updates
    login(client, "viewer")
    assert submit(client, "/updates/remove", version="0.1.1").status_code == 403


def package(venv):
    return venv / f"lib/python3.13/site-packages/cvebeacon-{venv.parent.name}.dist-info"


@pytest.fixture
def installed(transaction, monkeypatch):
    worker, native, config = transaction
    prefix = worker.policy.prefix
    old = os.umask(0o022)
    try:
        def install(venv, *args, **kwargs):
            (venv / "bin").mkdir(parents=True)
            (venv / "bin/cvebeacon").write_bytes(b"program")
            package(venv).mkdir(parents=True)
        native.install = install
        worker.apply("0.1.1")
        archive, = (prefix / "transactions").iterdir()
        record = json.loads(archive.read_text(encoding="utf-8"))
        for n in (2, 3):
            name = f"0.1.{n}"
            folder = prefix / "releases" / name
            install(folder / ".venv")
            record.update(id=str(n) * 32, old=record["new"], new=name,
                          time=f"2026-01-0{n}T12:00:00+00:00")
            u.atomic_json(archive.with_name(record["id"] + ".json"), record)
            u.switch(prefix, folder)
    finally:
        os.umask(old)
    monkeypatch.setattr(sys, "prefix", str(folder / ".venv"))
    monkeypatch.setattr(u, "installed_version", lambda _: "0.1.3")
    native.calls.clear()
    runtime = prefix.parent / "runtime"
    runtime.mkdir(mode=0o700)
    config = replace(make_config(runtime), update=UpdateConfig(enabled=True))
    worker.policy = replace(worker.policy, config=config.config_path, data=runtime)
    return worker, config, prefix / "releases/0.1.1"


def queue(worker, name="0.1.1", *, reviewed="0.1.1", **extra):
    path = worker.policy.config
    row = versions.selected(path, reviewed)
    value = {"remove": name, "release_id": row["release_id"], "user": "admin", "time": u.stamp()}
    u.atomic_json(path.parent / u.REQUEST, value | extra)


@pytest.mark.parametrize("history", ["none", "older", "current"])
def test_real_venv_without_installation_identity(installed, history):
    worker, config, folder = installed
    archive = worker.policy.prefix / "transactions"
    if history == "none":
        archive.rename(archive.with_name("saved"))
    elif history == "older":
        (archive / ("3" * 32 + ".json")).unlink()
    legacy = folder.with_name("0.0.9")
    env = legacy / ".venv"
    old = os.umask(0o022)
    try:
        subprocess.run([sys.executable, "-I", "-m", "venv", "--without-pip", env], check=True)
        site = next((env / "lib").glob("python*/site-packages"))
        (site / "cvebeacon-0.0.9.dist-info").mkdir()
    finally:
        os.umask(old)
    assert (env / "bin/python").is_symlink()
    # Some Python installations have writable templates, and venv keeps their mode.
    (env / "bin/activate").chmod(0o666)
    target = config.config_path
    contents = target.read_bytes()
    (env / "bin/file-link").symlink_to(target)
    (env / "dir-link").symlink_to(target.parent)
    (env / "loop").symlink_to("loop")
    rows, warning = versions.inventory(config.config_path)
    assert not warning
    assert [r["version"] for r in rows if r["role"] == "Previous"] == ["0.1.2"]
    assert versions.selected(config.config_path, legacy.name)
    queue(worker, legacy.name, reviewed=legacy.name)
    assert worker.apply(from_request=True)["result"] == "removed"
    assert not legacy.exists() and target.read_bytes() == contents


def test_history_takes_precedence_over_version_order(installed):
    worker, config, _ = installed
    current = worker.policy.prefix / "transactions" / ("3" * 32 + ".json")
    u.atomic_json(current, json.loads(current.read_text(encoding="utf-8")) | {"old": "0.1.1"})
    rows, warning = versions.inventory(config.config_path)
    assert not warning and [r["role"] for r in rows[:3]] == ["Current", "Older", "Previous"]


def test_second_update_to_the_same_version(installed):
    """After a manual return, the same version can be installed again. The newest record counts."""
    worker, config, folder = installed
    archive = worker.policy.prefix / "transactions"
    record = json.loads((archive / ("3" * 32 + ".json")).read_text(encoding="utf-8"))
    for key, old, day in (("a", "0.1.1", 1), ("b", "0.1.0", 2)):
        u.atomic_json(archive / (key * 32 + ".json"),
                      record | {"id": key * 32, "old": old, "time": f"2026-01-0{day}T12:00:00+00:00"})
    rows, warning = versions.inventory(config.config_path)
    assert warning is None and [r["role"] for r in rows] == ["Current", "Previous", "Older", "Kept"]
    assert rows[0]["date"] == "2026-01-03"
    queue(worker)
    assert worker.apply(from_request=True)["result"] == "removed" and not folder.exists()


def test_unreadable_history_is_not_an_empty_history(installed):
    worker, config, folder = installed
    archive = worker.policy.prefix / "transactions"
    archive.chmod(0)
    try:
        if os.access(archive, os.R_OK):
            pytest.skip("this account can read every folder")
        rows, warning = versions.inventory(config.config_path)
    finally:
        archive.chmod(0o755)
    assert warning == versions.UNCLEAR and not any(row["release_id"] for row in rows)


@pytest.mark.parametrize("name", ["claimed", "archive"])
def test_leftover_of_a_stopped_updater_does_not_block_removal(installed, name):
    worker, config, folder = installed
    leftover = {"claimed": config.config_path.parent / (".claimed-update-" + "0" * 32),
                "archive": worker.policy.prefix / "transactions" / (".update-" + "0" * 32)}[name]
    leftover.write_bytes(b"{")
    queue(worker)
    assert worker.apply(from_request=True)["result"] == "removed"
    assert not folder.exists() and leftover.exists()


@pytest.mark.parametrize("kind", ["extra", "wrong", "missing", "ambiguous", "linked", "fake-site",
                                  "adopted", "special", "hardlink", "writable", "newer"])
def test_not_offered_even_before_review(installed, kind):
    worker, config, folder = installed
    env = folder / ".venv"
    metadata = package(env)
    if kind == "extra":
        (folder / "notes").write_bytes(b"keep")
    elif kind == "wrong":
        metadata.rename(metadata.with_name("cvebeacon-0.1.0.dist-info"))
    elif kind == "missing":
        metadata.rmdir()
    elif kind == "ambiguous":
        metadata.with_name("cvebeacon-0.1.0.dist-info").mkdir(mode=0o755)
    elif kind == "linked":
        metadata.rmdir()
        metadata.symlink_to(config.config_path.parent)
    elif kind == "fake-site":
        metadata.rename(env / metadata.name)
    elif kind == "adopted":
        env.rename(worker.policy.prefix / ".venv")
        env.symlink_to(worker.policy.prefix / ".venv")
    elif kind == "special":
        os.mkfifo(env / "pipe")
    elif kind == "hardlink":
        os.link(env / "bin/cvebeacon", env / "alias")
    elif kind == "writable":
        env.chmod(0o777)
    elif kind == "newer":
        metadata.rename(metadata.with_name("cvebeacon-0.1.4.dist-info"))
        folder = folder.rename(folder.with_name("0.1.4"))
    assert not versions.selected(config.config_path, folder.name)


def test_changed_link_requires_fresh_review(installed):
    worker, config, folder = installed
    link = folder / ".venv/bin/python"
    link.symlink_to("old")
    queue(worker)
    link.unlink()
    link.symlink_to("new")
    with pytest.raises(u.UpdateError):
        worker.apply(from_request=True)
    assert link.readlink() == Path("new") and versions.selected(config.config_path, folder.name)


def test_link_must_have_program_owner(installed, monkeypatch):
    _, config, folder = installed
    link = folder / ".venv/bin/python"
    link.symlink_to("python3")
    assert versions.selected(config.config_path, folder.name)
    original = os.lstat

    def different_owner(path, **kwargs):
        info = original(path, **kwargs)
        if Path(path) != link:
            return info
        return os.stat_result((*info[:4], info.st_uid + 1, *info[5:]), vars_for_stat)

    details = link.lstat()
    vars_for_stat = {"st_blocks": details.st_blocks, "st_ctime_ns": details.st_ctime_ns}
    monkeypatch.setattr(os, "lstat", different_owner)
    assert not versions.selected(config.config_path, folder.name)


def test_list_and_remove_only_after_same_session_review(installed, capsys):
    worker, config, folder = installed
    users = new_accounts(config)
    client = dashboard.create_app(config).test_client()
    assert cli.main(["--config", str(config.config_path), "update", "versions"]) == 0
    result = json.loads(capsys.readouterr().out)
    rows = result["versions"]
    assert [r["role"] for r in rows] == ["Current", "Previous", "Older", "Kept"]
    assert rows[0]["date"] == "2026-01-03" and rows[2]["bytes"] > 0
    assert "release_id" not in rows[2]
    login(client)
    page = client.get("/updates/")
    assert page.text.count(">Review removal</button>") == 1
    assert "Previous" in page.text and "snapshots" in page.text
    path = config.config_path.parent / u.REQUEST
    form = {"version": "0.1.1", "confirm": "0.1.1"}
    assert submit(client, "/updates/remove", **form).status_code == 400
    assert client.post("/updates/remove", data=form).status_code == 400
    for bad in ("0.1.0", "0.1.2", "0.1.3", "../0.1.1", "0.1.1 "):
        assert submit(client, "/updates/remove", version=bad).status_code == 400
    assert submit(client, "/updates/remove", version="0.1.1").status_code == 200
    (folder / ".venv/bin/python").symlink_to("python3")
    assert submit(client, "/updates/remove", **form).status_code == 400 and not path.exists()
    review = submit(client, "/updates/remove", version="0.1.1")
    assert "releases/0.1.1" in review.text and "without following" in review.text
    assert "cron entry, service or script" in review.text
    assert str(versions.selected(config.config_path, folder.name)["bytes"]) in review.text
    assert "reinstall the matching version" in review.text and not path.exists()
    assert submit(client, "/updates/remove", **form).status_code == 303
    payload = json.loads(path.read_text(encoding="utf-8"))
    assert set(payload) == {"remove", "release_id", "user", "time"} and payload["remove"] == folder.name
    assert any(e.action == "remove_version:0.1.1" and e.actor == "admin" for e in users.audit_entries())
    assert "Version removal requested" in client.get("/audit").text
    assert "Removal of 0.1.1 is waiting" in client.get("/updates/").text and folder.exists()
    assert worker.apply(from_request=True) == {"result": "removed", "version": "0.1.1"}
    assert not folder.exists() and not worker.native.calls
    assert worker.events[-1]["step"] == "remove" and worker.events[-1]["version"] == folder.name
    assert worker.current().name == "0.1.3" and folder.with_name("0.1.2").exists()
    assert "removed" in client.get("/updates/").text


@pytest.mark.parametrize("case", ["file", "edit", "link", "hardlink", "mount", "writable", "journal",
                                  "invalid", "duplicate", "missing-previous", "current", "busy", "receipt"])
def test_service_rechecks_under_update_lock(installed, case, monkeypatch):
    worker, config, folder = installed
    prefix = worker.policy.prefix
    queue(worker)
    program = folder / ".venv/bin/cvebeacon"
    archive = prefix / "transactions"
    if case == "file":
        (folder / "foreign").write_bytes(b"keep")
    elif case == "edit":
        program.write_bytes(b"changed")
    elif case == "link":
        (folder / "link").symlink_to(config.config_path)
    elif case == "hardlink":
        os.link(program, prefix / "alias")
    elif case == "mount":
        monkeypatch.setattr(versions, "_mounts", lambda: {program})
    elif case == "writable":
        program.chmod(0o666)
    elif case == "journal":
        (prefix / u.JOURNAL).symlink_to(prefix / "missing")
    elif case == "invalid":
        (archive / "broken.json").write_bytes(b"{")
    elif case == "duplicate":
        item = json.loads(next(archive.iterdir()).read_text(encoding="utf-8"))
        u.atomic_json(archive / ("a" * 32 + ".json"), item | {"id": "a" * 32})
    elif case == "missing-previous":
        folder.with_name("0.1.2").rename(prefix / "saved")
    elif case == "current":
        u.switch(prefix, folder)
    elif case == "receipt":
        path = config.config_path.parent / u.REQUEST
        u.atomic_json(path, json.loads(path.read_text(encoding="utf-8")) | {"release_id": "0" * 64})
    if case == "busy":
        with u.RunLock(prefix / "update.lock"):
            assert worker.apply(from_request=True)["result"] == "busy"
    else:
        with pytest.raises(u.UpdateError):
            worker.apply(from_request=True)
    assert program.is_file() and not worker.native.calls


@pytest.mark.parametrize("name,extra", [("0.1.3", {}), ("0.1.2", {}), ("0.1.0", {}), ("../old", {}),
                                        ("0.1.1 ", {}), ("0.1.1", {"version": "0.1.4"}), ("0.1.1", {"size": 0})])
def test_untrusted_removal_never_becomes_an_update(installed, name, extra):
    worker, _, folder = installed
    queue(worker, name, **extra)
    with pytest.raises(u.UpdateError):
        worker.apply(from_request=True)
    assert folder.exists() and worker.current().name == "0.1.3" and not worker.native.calls


def test_backup_restore_and_snapshot_survive_removal(installed):
    worker, config, folder = installed
    seed(config)
    created = backup.create(config, include_managed=False)
    with sqlite3.connect(config.database_path) as db:
        db.execute("DELETE FROM backup_sentinel")
    snapshot, = (worker.policy.prefix / "backups").iterdir()
    original = {p: p.read_bytes() for p in snapshot.rglob("*") if p.is_file()}
    queue(worker)
    worker.apply(from_request=True)
    assert not folder.exists() and original and all(p.read_bytes() == data for p, data in original.items())
    backup.restore(config, created.id)
    assert values(config.database_path) == ["state original"]


@pytest.mark.parametrize("stop", range(1, 16))
def test_kill_after_each_filesystem_step(installed, monkeypatch, stop):
    worker, config, folder = installed
    queue(worker)
    pid = os.fork()
    if not pid:
        # mkdir, sync, rename, two syncs, unlink, eight rmdirs and final sync.
        steps = []
        original = versions.remove

        def watch(module, name):
            operation = getattr(module, name)
            def after(*args, **kwargs):
                result = operation(*args, **kwargs)
                steps.append(name)
                if len(steps) == stop:
                    os.kill(os.getpid(), signal.SIGKILL)
                return result
            monkeypatch.setattr(module, name, after)

        def interrupted(*args):
            for name in ("mkdir", "rename", "unlink", "rmdir"):
                watch(os, name)
            watch(u, "sync_directory")
            original(*args)

        try:
            monkeypatch.setattr(versions, "remove", interrupted)
            worker.apply(from_request=True)
        finally:
            os._exit(1)
    _, status = os.waitpid(pid, 0)
    assert os.waitstatus_to_exitcode(status) == -signal.SIGKILL
    private = folder.with_name(".removing-" + folder.name)
    if stop < 3:
        assert (folder / ".venv/bin/cvebeacon").read_bytes() == b"program"
    else:
        assert not folder.exists()
    rows, warning = versions.inventory(config.config_path)
    if private.exists():
        assert private.stat().st_mode & 0o077 == 0
        assert warning == versions.INTERRUPTED and all(not row["release_id"] for row in rows)
    else:
        assert stop >= 14 and warning is None
    assert worker.current().name == "0.1.3" and folder.with_name("0.1.2").exists()


@pytest.mark.parametrize("error", [16, 28, 30])
def test_failed_retirement_leaves_whole_program(installed, monkeypatch, error):
    worker, _, folder = installed
    queue(worker)
    original = os.rename
    def fail(source, target, **kwargs):
        if source == folder:
            raise OSError(error, "synthetic failure")
        original(source, target, **kwargs)
    monkeypatch.setattr(os, "rename", fail)
    with pytest.raises(OSError):
        worker.apply(from_request=True)
    assert (folder / ".venv/bin/cvebeacon").read_bytes() == b"program"
