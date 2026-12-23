"""Completion admission barriers and finalization feedback regressions."""
import ast
import errno
import json
import os
from pathlib import Path
import sqlite3
import sys

import pytest

from cvebeacon import updater as u
from cvebeacon.config import load_config
from cvebeacon.errors import CVEBeaconError, ConfigurationError
from cvebeacon.locking import RunLock
from cvebeacon.private_storage import private_directory
from cvebeacon.update_transaction import ensure_ready
from cvebeacon.web_assets import client_key
from test_updater import transaction, signed, value
from watch_support import write_config
from test_dashboard_updates import updates
from test_dashboard_operations import login

pytestmark = pytest.mark.skipif(sys.platform != "linux", reason="Native completion and permissions require Linux")


@pytest.mark.parametrize("restart", [False, True])
def test_failed_completion_barrier_blocks_writers_until_recovery(transaction, monkeypatch, restart):
    updater, native, config = transaction
    prefix = updater.policy.prefix
    journal = prefix / u.JOURNAL
    real = os.fsync
    durable = []
    def sync(fd):
        target = Path(os.readlink(f"/proc/self/fd/{fd}"))
        if target == prefix and journal.exists():
            record = journal.read_bytes()
            if json.loads(record)["phase"] == "complete":
                raise OSError(errno.EIO, "synthetic completion parent sync failure")
            real(fd)
            durable[:] = [record]
            return
        return real(fd)
    monkeypatch.setattr(os, "fsync", sync)
    with pytest.raises(u.UpdateError):
        updater.apply("0.1.1")
    assert json.loads(durable[0])["phase"] == "health"
    assert json.loads(journal.read_bytes())["phase"] == "complete"
    # Resource locks are released after the failure. The independent mutation
    # guard must still refuse both ordinary CLI and dashboard writes.
    with RunLock(config.watch.database.parent / u.LOCK_NAME):
        for command in ("run", "watch", "dashboard-write"):
            with pytest.raises(CVEBeaconError, match="recovery"):
                ensure_ready(command, prefix=prefix, running_version="0.1.1")
        assert value(config.watch.database) == "new"
    monkeypatch.setattr(os, "fsync", real)
    if restart:
        # A possible crash outcome is the last successfully synced health
        # record. No acknowledged writer was admitted against that old state.
        u.atomic_json(journal, json.loads(durable[0]))
    recovered = u.Updater(updater.policy, native, updater.releases)
    result = recovered.recover()
    assert result["result"] == ("rolled-back" if restart else "updated")
    ensure_ready("dashboard-write", prefix=prefix, running_version=result["version"])
    with sqlite3.connect(config.watch.database) as db:
        db.execute("UPDATE sentinel SET value='acknowledged after recovery'")
    assert recovered.recover()["result"] == "no-recovery-required"
    assert value(config.watch.database) == "acknowledged after recovery"


@pytest.mark.parametrize("barrier_fails", [True, False])
def test_writer_in_completion_rename_window_must_establish_durability(transaction, monkeypatch, barrier_fails):
    updater, native, config = transaction
    prefix, journal = updater.policy.prefix, updater.policy.prefix / u.JOURNAL
    real = os.fsync
    observed, durable = [], []
    checking = False
    def sync(fd):
        nonlocal checking
        if Path(os.readlink(f"/proc/self/fd/{fd}")) == prefix and journal.exists() and json.loads(journal.read_bytes())["phase"] == "complete":
            if checking:
                if barrier_fails:
                    raise OSError(errno.EIO, "synthetic guard completion sync failure")
                real(fd)
                durable.append(journal.read_bytes())
                return
            if not observed:
                checking = True
                try:
                    ensure_ready("dashboard-write", prefix=prefix, running_version="0.1.1")
                except CVEBeaconError:
                    observed.append("blocked")
                else:
                    observed.append("admitted")
                    with sqlite3.connect(config.watch.database) as db:
                        db.execute("UPDATE sentinel SET value='acknowledged in completion window'")
                finally:
                    checking = False
                # Only the guard's successful barrier can have persisted the
                # completed record before this simulated updater failure.
                raise OSError(errno.EIO, "synthetic updater completion sync failure")
        return real(fd)
    monkeypatch.setattr(os, "fsync", sync)
    assert updater.apply("0.1.1")["result"] == "updated"
    assert observed == (["blocked"] if barrier_fails else ["admitted"])
    if not barrier_fails:
        assert durable and json.loads(durable[0])["phase"] == "complete"
        monkeypatch.setattr(os, "fsync", real)
        # Restart with the completion persisted by the guard itself. Recovery
        # must preserve the later acknowledged write rather than old snapshots.
        u.atomic_json(journal, json.loads(durable[0]))
        assert u.Updater(updater.policy, native, updater.releases).recover()["result"] == "updated"
        assert value(config.watch.database) == "acknowledged in completion window"
        assert "restore" not in native.calls


@pytest.mark.parametrize("modified", [False, True])
def test_dashboard_maps_only_the_exact_legacy_committed_update_warning(updates, modified):
    config, _, client = updates
    warning = "update committed; run update recover to finish finalization"
    if modified:
        warning += " <script>unsafe</script>"
    u.atomic_json(u.control_paths(config.config_path)[1], {
        "last_update": {"result": "updated", "version": "0.1.1", "time": u.stamp(), "warning": warning}})
    login(client, "viewer")
    page = client.get("/updates/")
    assert page.status_code == 200 and "Last update: updated" in page.text
    assert ("The update was committed and finalization still needs to finish." in page.text) is not modified
    assert ("Run <code>cvebeacon update recover</code>" in page.text) is not modified
    assert "&lt;script&gt;unsafe&lt;/script&gt;" not in page.text
    assert "<script>unsafe</script>" not in page.text


def test_directory_access_documentation_covers_traversal_only_backups():
    guide = Path("docs/UPGRADING.md").read_text()
    layout = guide.split("Generated `releases`", 1)[1].split("Use the reference units", 1)[0]
    assert "`0711`" in layout and "traversal-only" in layout
    assert "Every generated layout directory" not in layout


def test_adoption_retry_repairs_existing_private_layout_directories(transaction):
    updater, _, _ = transaction
    prefix = updater.policy.prefix
    (prefix / "current").unlink()
    (prefix / "releases/0.1.0/.venv").rmdir()
    (prefix / ".venv").mkdir()
    updater._begin("0.1.0", "0.1.0", (), kind="adopt")
    for path in (prefix / "releases", prefix / "releases/0.1.0"):
        path.chmod(0o700)
    previous = os.umask(0o077)
    try:
        assert updater.recover()["result"] == "adopted"
    finally:
        os.umask(previous)
    for path in (prefix / "releases", prefix / "releases/0.1.0", prefix / "transactions"):
        assert path.stat().st_mode & 0o777 == 0o755
    assert not (prefix / u.JOURNAL).exists()


@pytest.mark.parametrize("mask", [0o077, 0o027])
def test_first_apply_sets_traversal_only_backup_container_before_snapshot(transaction, mask):
    updater, native, _ = transaction
    state, seen = native.state, []
    def snapshot(python, action, backup, *args):
        if action == "backup":
            assert backup.parent.stat().st_mode & 0o777 == 0o711
            assert backup.stat().st_mode & 0o777 == 0o700
            seen.append(True)
        return state(python, action, backup, *args)
    native.state = snapshot
    previous = os.umask(mask)
    try:
        assert updater.apply("0.1.1")["result"] == "updated"
    finally:
        os.umask(previous)
    assert seen


def test_active_journal_unlink_failure_retains_completed_recovery(transaction, monkeypatch):
    updater, native, config = transaction
    unlink = Path.unlink
    def fail(path, *args, **kwargs):
        if path == updater.policy.prefix / u.JOURNAL:
            raise OSError(errno.EACCES, "synthetic active journal unlink failure")
        return unlink(path, *args, **kwargs)
    monkeypatch.setattr(Path, "unlink", fail)
    result = updater.apply("0.1.1")
    assert result["result"] == "updated" and "recover" in result["warning"]
    assert json.loads((updater.policy.prefix / u.JOURNAL).read_text())["phase"] == "complete"
    monkeypatch.setattr(Path, "unlink", unlink)
    assert u.Updater(updater.policy, native, updater.releases).recover()["result"] == "updated"
    assert value(config.watch.database) == "new" and "restore" not in native.calls


def test_credential_acceptance_installs_the_generated_directory_version():
    # Evaluate only the path/version expressions, with no privileged commands.
    module = ast.parse(Path("tools/updater_permissions_smoke.py").read_text())
    function = next(node for node in module.body if isinstance(node, ast.FunctionDef) and node.name == "acceptance")
    assignment = next(node for node in ast.walk(function) if isinstance(node, ast.Assign) and any(isinstance(target, ast.Name) and target.id == "generated" for target in node.targets))
    path_expression = assignment.value.args[0]
    generated = eval(compile(ast.Expression(path_expression), "<release path>", "eval"), {"prefix": Path("/opt/cvebeacon")})
    install = next(node for node in ast.walk(function) if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "install" and isinstance(node.args[0], ast.BinOp) and isinstance(node.args[0].left, ast.Name) and node.args[0].left.id == "generated")
    target = eval(compile(ast.Expression(install.args[3]), "<release version>", "eval"), {"generated": generated})
    assert target == generated.name


@pytest.mark.parametrize("damage", ["missing", "extra", "public-manifest", "interrupted"])
def test_native_preflight_refuses_an_unfinished_client_archive_before_any_probe(tmp_path, damage):
    from cvebeacon.client_archive import restore_client
    from cvebeacon.watch.users import UserStore

    config = write_config(tmp_path, inventory=False)
    key = client_key("Example client")
    folder = config.inventory_directory / ".archive" / f"{key}-20260101T120000000000Z"
    private_directory(folder, owner_only=True)
    manifest = {
        "version": 1, "client_key": key, "client": "Example client",
        "created_at": "2026-01-01T12:00:00+00:00", "created_by": "admin",
        "files": [f"{key}.json"],
    }
    (folder / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8", newline="\n")
    (folder / "manifest.json").chmod(0o644 if damage == "public-manifest" else 0o600)
    if damage == "extra":
        (folder / f"{key}.json").write_bytes(b"archived")
        (folder / "extra").write_bytes(b"unexpected")
    if damage in {"interrupted", "public-manifest"}:
        UserStore(config.watch.users_database).initialize()
        (config.inventory_directory / f"{key}.json").write_bytes(b"live")

    native = object.__new__(u.Native)
    native.policy = u.Policy(tmp_path / "prefix", config.config_path, tmp_path, "service")
    native.service_access = lambda *args: (_ for _ in ()).throw(
        AssertionError("archive check must run before other preflight probes"))
    native.managed_cron = lambda: None
    native.lock_paths = lambda *args: ()

    with pytest.raises(u.UpdateError) as caught:
        native.preflight(tmp_path / ".venv")
    assert folder.name in str(caught.value)
    if damage == "interrupted":
        assert "A delete or restore of a client is unfinished" in str(caught.value)
        assert f"cvebeacon inventory restore-client {folder.name}" in str(caught.value)
        assert caught.value.reason_code == "preflight-unfinished-client-archive"
        assert restore_client(config, folder.name) == folder.name
    else:
        assert "inspect" in str(caught.value).lower() and "restore-client" not in str(caught.value)
        assert caught.value.reason_code == "preflight-invalid-client-archive"


@pytest.mark.parametrize("draft", [False, True])
def test_update_ignores_only_unpublished_archive_without_payload(tmp_path, draft):
    config = write_config(tmp_path, inventory=False)
    key = client_key("Example client")
    folder = config.inventory_directory / ".archive" / f"{key}-20260101T120000000000Z"
    private_directory(folder, owner_only=True)
    if draft:
        path = folder / ".manifest-1234567890abcdef.tmp"
        path.write_bytes(b'{"version":1,')
        path.chmod(0o600)
    before = set(folder.iterdir())
    native = object.__new__(u.Native)
    native.policy = u.Policy(tmp_path / "prefix", config.config_path, tmp_path, "service")
    native.unfinished_client_archive()
    assert set(folder.iterdir()) == before
    (folder / f"{key}.json").write_bytes(b"archived")
    with pytest.raises(u.UpdateError, match=folder.name) as caught:
        native.unfinished_client_archive()
    assert caught.value.reason_code == "preflight-invalid-client-archive"


def _unfinished_archive(folder, key, client):
    private_directory(folder, owner_only=True)
    manifest = {
        "version": 1, "client_key": key, "client": client,
        "created_at": "2026-01-01T12:00:00+00:00", "created_by": "admin",
        "files": [f"{key}.json", f"{key}.client"],
    }
    (folder / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8", newline="\n")
    (folder / f"{key}.json").write_bytes(b"ARCHIVED")


@pytest.mark.skipif(os.name == "nt", reason="symlink creation needs POSIX")
def test_unfinished_client_archive_refuses_a_symlinked_inventory_directory(tmp_path):
    config = write_config(tmp_path, inventory=False)
    key = client_key("Example client")
    outside = tmp_path / "outside"
    _unfinished_archive(outside / ".archive" / f"{key}-20260101T120000000000Z",
                        key, "Example client")
    config.inventory_directory.symlink_to(outside, target_is_directory=True)
    native = object.__new__(u.Native)
    native.policy = u.Policy(tmp_path / "prefix", config.config_path, tmp_path, "service")

    with pytest.raises(u.UpdateError, match="client archive storage could not be checked") as caught:
        native.unfinished_client_archive()
    assert caught.value.reason_code == "preflight-invalid-client-archive"


@pytest.mark.skipif(os.name == "nt", reason="modes need POSIX")
@pytest.mark.parametrize("archives", [False, True])
def test_update_accepts_a_group_readable_inventory_directory(tmp_path, archives):
    config = write_config(tmp_path, inventory=False)
    private_directory(config.inventory_directory, owner_only=True)
    if archives:
        key = client_key("Example client")
        folder = config.inventory_directory / ".archive" / f"{key}-20260101T120000000000Z"
        _unfinished_archive(folder, key, "Example client")
        (folder / f"{key}.client").write_bytes(b"PROFILE")
        for path in folder.iterdir():
            path.chmod(0o600)
    config.inventory_directory.chmod(0o750)
    native = object.__new__(u.Native)
    native.policy = u.Policy(tmp_path / "prefix", config.config_path, tmp_path, "service")
    native.unfinished_client_archive()


def test_unfinished_client_archive_loads_a_watch_off_config_with_only_web_sync(tmp_path):
    config = write_config(tmp_path, inventory=False)
    key = client_key("Example client")
    private_directory(config.inventory_directory, owner_only=True)
    (config.inventory_directory / f"{key}.{'a' * 64}.web-sync").write_bytes(b"{}")
    folder = config.inventory_directory / ".archive" / f"{key}-20260101T120000000000Z"
    _unfinished_archive(folder, key, "Example client")
    text = config.config_path.read_text(encoding="utf-8")
    config.config_path.write_text(
        text.replace("[watch]\nenabled = true", "[watch]\nenabled = false"),
        encoding="utf-8", newline="\n",
    )
    with pytest.raises(ConfigurationError, match="inventory.path is required"):
        load_config(config.config_path)

    native = object.__new__(u.Native)
    native.policy = u.Policy(tmp_path / "prefix", config.config_path, tmp_path, "service")
    with pytest.raises(u.UpdateError, match="[Ii]nspect") as caught:
        native.unfinished_client_archive()
    assert "restore-client" not in str(caught.value)
    assert folder.name in str(caught.value)
    assert caught.value.reason_code == "preflight-invalid-client-archive"


def test_archive_warning_describes_finalization_without_claiming_timer_failure(transaction, monkeypatch):
    updater, _, _ = transaction
    monkeypatch.setattr(updater, "_archive", lambda: (_ for _ in ()).throw(OSError(errno.EIO, "synthetic archive failure")))
    assert updater.apply("0.1.1")["warning"] == "update committed; run update recover to finish finalization"
