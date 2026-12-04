"""Recover pending inventory changes according to the durable audit decision."""

import hashlib
import os
from pathlib import Path

import pytest

from cvebeacon import inventory_journal as journal, snapshot as primitives
from cvebeacon.inventory import load_inventory
from cvebeacon.managed_inventory import client_key, encode_records, profiles
from cvebeacon.models import Asset
from cvebeacon.private_storage import private_directory, private_file
from cvebeacon.watch.users import BOOTSTRAP, UserStore
from test_dashboard_watch import PASSWORD
from watch_support import write_config


@pytest.fixture
def storage(tmp_path):
    data = tmp_path / "data"
    private_directory(data, owner_only=True)
    config = write_config(data, inventory=False)
    directory = config.inventory_directory
    private_directory(directory, owner_only=True)
    users = UserStore(config.watch.users_database)
    users.add("admin", password=PASSWORD, is_admin=True, authorization=BOOTSTRAP)
    actor = users.authenticate("admin", PASSWORD)
    name = "Sample client"
    key = client_key(name)
    return config, directory, users, actor, name, key


def _stage(storage, changes, *, commit=True, event="inventory_saved"):
    _, directory, users, actor, label, key = storage
    with users.transaction() as db:
        journal.stage_change(directory, db, users, actor, event, key,
                             {"client": label, "row_count": 1, "mode": "replace"}, changes)
        if not commit:
            db.rollback()


def _data(asset_id, label):
    return encode_records([Asset(asset_id, "Vendor", "Product", "1", client=label)])


def test_rolled_back_profile_and_inventory_never_become_visible(storage):
    config, directory, users, _, label, key = storage
    current = directory / f"{key}.json"
    profile = directory / f"{key}.client"
    _stage(storage, {
        "current": (current, _data("new", label)),
        "profile": (profile, b'{"name":"Sample client","notes":"","contact":""}'),
    }, commit=False)
    assert journal.pending_exists(directory)
    assert config.effective_inventory is None
    assert not current.exists() and not profile.exists() and not journal.pending_exists(directory)
    assert all(not entry.action.startswith("inventory_saved:") for entry in users.audit_entries())


@pytest.mark.parametrize("interrupt", ("archive", "current"))
def test_committed_change_is_replayed_after_interrupted_publication(storage, monkeypatch, interrupt):
    config, directory, users, _, label, key = storage
    current = directory / f"{key}.json"
    archived = directory / f"{key}.20261119T120000000000Z.json"
    previous = _data("before", label)
    journal.replace_bytes(current, previous)
    _stage(storage, {"archive": (archived, previous), "current": (current, _data("after", label))})
    real_replace = journal.replace_bytes

    def fail_after_replacement(path: Path, data: bytes):
        real_replace(path, data)
        if path == (archived if interrupt == "archive" else current):
            raise OSError("simulated interrupted directory sync")

    with monkeypatch.context() as failure:
        failure.setattr(journal, "replace_bytes", fail_after_replacement)
        with pytest.raises(OSError):
            load_inventory(config.effective_inventory)
    assert journal.pending_exists(directory)
    assert [asset.asset_id for asset in load_inventory(config.effective_inventory)] == ["after"]
    assert archived.read_bytes() == previous and not journal.pending_exists(directory)
    assert sum(entry.action.startswith("inventory_saved:") for entry in users.audit_entries()) == 1


def test_new_profile_and_removal_finish_after_commit(storage):
    config, directory, _, _, label, key = storage
    profile = directory / f"{key}.client"
    _stage(storage, {"profile": (profile, b'{"name":"Sample client","notes":"","contact":""}')},
           event="client_added")
    assert not profile.exists()
    assert profiles(directory, config.watch.users_database)[0]["name"] == label
    current = directory / f"{key}.json"
    archived = directory / f"{key}.20261119T120000000000Z.json"
    previous = _data("existing", label)
    journal.replace_bytes(current, previous)
    _stage(storage, {"archive": (archived, previous), "current": (current, None)}, event="inventory_removed")
    assert current.exists()
    assert config.effective_inventory is None
    assert archived.read_bytes() == previous and not current.exists()


@pytest.mark.parametrize("without_unix_flags", (False, True), ids=("native", "without-unix-flags"))
def test_update_snapshot_restores_managed_files_and_audit_together(
    storage, tmp_path, monkeypatch, without_unix_flags,
):
    from cvebeacon import update_state

    if without_unix_flags:
        class WindowsFileAPI:
            name = "nt"

            def __getattr__(self, name):
                if name in {"O_DIRECTORY", "O_NOFOLLOW", "fchmod"}:
                    raise AttributeError(name)
                return getattr(os, name)

        monkeypatch.setattr(primitives, "os", WindowsFileAPI())
        monkeypatch.setattr(update_state, "os", WindowsFileAPI())

    config, directory, users, _, label, key = storage
    current = directory / f"{key}.json"
    profile = directory / f"{key}.client"
    history = directory / f"{key}.20261119T120000000000Z.json"
    previous = _data("before", label)
    _stage(storage, {
        "current": (current, previous), "archive": (history, previous),
        "profile": (profile, b'{"name":"Sample client","notes":"","contact":""}'),
    })
    snapshot = tmp_path / "snapshots" / "one"
    private_directory(snapshot, owner_only=True)
    update_state.backup(config, config.config_path.parent, snapshot)
    for entry in snapshot.iterdir():
        os.close(private_file(entry, readonly=True))
    before = users.audit_entries()
    _stage(storage, {"current": (current, _data("after", label))})
    assert config.effective_inventory is not None
    other = directory / f"{client_key('New client')}.json"
    journal.replace_bytes(other, _data("new", "New client"))
    unrelated = directory / "notes.json"
    unrelated.write_text("Nota do operador — privada", encoding="utf-8")
    history.unlink()

    update_state.restore(config, config.config_path.parent, snapshot)
    update_state.verify_restore(config, config.config_path.parent, snapshot)
    assert users.audit_entries() == before
    assert current.read_bytes() == history.read_bytes() == previous
    assert profile.exists() and not other.exists()
    assert unrelated.read_text(encoding="utf-8") == "Nota do operador — privada"
    for path in (current, history, profile, config.config_path, config.watch.users_database):
        os.close(private_file(path, readonly=True))


@pytest.mark.parametrize("platform", ("nt", "posix"))
def test_directory_sync_works_without_unix_open_flags(tmp_path, monkeypatch, platform):
    from types import SimpleNamespace

    calls = []
    monkeypatch.setattr(primitives, "os", SimpleNamespace(
        name=platform, O_RDONLY=0, open=lambda *args: 7,
        fsync=lambda fd: calls.append(("sync", fd)), close=lambda fd: calls.append(("close", fd)),
    ))
    journal.sync_directory(tmp_path)
    assert calls == ([] if platform == "nt" else [("sync", 7), ("close", 7)])


def test_recovery_removes_staging_files_left_before_the_marker(storage):
    config, directory, users, _, label, _ = storage
    orphan = directory / journal.PARTS["current"]
    journal.replace_bytes(orphan, _data("orphan", label))
    assert not journal.pending_exists(directory)
    assert config.effective_inventory is None
    assert not orphan.exists()
    assert all(not entry.action.startswith("inventory_saved:") for entry in users.audit_entries())


@pytest.mark.parametrize("entry", ([], "text", {}, {"name": "missing-fields"}, {"sha256": None}))
def test_malformed_inventory_snapshot_has_a_clean_error(storage, tmp_path, entry):
    from cvebeacon import update_state

    config, *_ = storage
    with pytest.raises(update_state.SnapshotError, match="invalid managed inventory snapshot"):
        update_state._managed_entries(config, tmp_path, {"managed_inventories": [entry]})


def test_snapshot_refuses_too_many_entries_before_copying(storage, tmp_path, monkeypatch):
    from cvebeacon import update_state

    config, directory, _, _, label, key = storage
    journal.replace_bytes(directory / f"{key}.json", _data("sample", label))
    monkeypatch.setattr(update_state, "MAX_MANAGED_FILES", 0, raising=False)
    with pytest.raises(update_state.SnapshotError, match="managed inventory snapshot"):
        update_state._managed_snapshot(config, tmp_path)
    assert not list(tmp_path.glob("inventory-*.copy"))


def test_unsafe_orphan_staging_path_does_not_block_current_inventory(storage, caplog):
    config, directory, _, _, label, key = storage
    current = directory / f"{key}.json"
    journal.replace_bytes(current, _data("active", label))
    orphan = directory / journal.PARTS["current"]
    orphan.mkdir()
    sentinel = orphan / "operator-note"
    sentinel.write_text("private content", encoding="utf-8")

    assert [asset.asset_id for asset in load_inventory(config.effective_inventory)] == ["active"]
    assert sentinel.read_text(encoding="utf-8") == "private content"
    assert "Skipping an unsafe orphaned inventory staging file" in caplog.text
    assert "private content" not in caplog.text


def test_unassigned_journal_recovery_after_interrupted_publish(storage, monkeypatch):
    config, directory, users, actor, _, _ = storage
    current = directory / "unassigned.json"
    archived = directory / "unassigned.20261119T120000000000Z.json"
    previous = _data("before", "")
    journal.replace_bytes(current, previous)
    with users.transaction() as db:
        journal.stage_change(
            directory, db, users, actor, "inventory_saved", "unassigned",
            {"client": "", "row_count": 1, "mode": "replace"},
            {"archive": (archived, previous), "current": (current, _data("after", ""))},
        )
    real_replace = journal.replace_bytes

    def fail_after_current(path: Path, data: bytes):
        real_replace(path, data)
        if path == current:
            raise OSError("simulated interrupted directory sync")

    with monkeypatch.context() as failure:
        failure.setattr(journal, "replace_bytes", fail_after_current)
        with pytest.raises(OSError):
            load_inventory(config.inventory_for_management())
    assert journal.pending_exists(directory)
    assert [asset.asset_id for asset in load_inventory(config.inventory_for_management())] == ["after"]
    assert archived.read_bytes() == previous
    assert not journal.pending_exists(directory)
    assert sum(entry.action.startswith('inventory_saved:{"client":""') for entry in users.audit_entries()) == 1


def test_sync_state_is_replayed_with_its_inventory(storage, monkeypatch):
    from cvebeacon.web_assets import client_key as web_key

    config, directory, users, actor, label, key = storage
    current = directory / f"{key}.json"
    previous = _data("before", label)
    journal.replace_bytes(current, previous)
    sync_path = directory / f"{key}.{web_key(label)}.web-sync"
    state = b'{"client":"' + web_key(label).encode("ascii") + b'"}'
    with users.transaction() as db:
        journal.stage_change(
            directory, db, users, actor, "inventory_saved", key,
            {"client": label, "row_count": 1, "mode": "replace"},
            {"current": (current, _data("after", label)), "sync": (sync_path, state)},
            sync_client=label,
        )
    real_replace = journal.replace_bytes

    def fail_after_sync(path: Path, data: bytes):
        real_replace(path, data)
        if path == sync_path:
            raise OSError("simulated interrupted directory sync")

    with monkeypatch.context() as failure:
        failure.setattr(journal, "replace_bytes", fail_after_sync)
        with pytest.raises(OSError):
            load_inventory(config.effective_inventory)
    assert journal.pending_exists(directory)
    assert [asset.asset_id for asset in load_inventory(config.effective_inventory)] == ["after"]
    assert sync_path.read_bytes() == state
    assert not journal.pending_exists(directory)


def test_unassigned_journal_accepts_current_but_rejects_profile_target(storage):
    from cvebeacon.errors import StateError

    _, directory, users, actor, _, _ = storage
    current = directory / "unassigned.json"
    with users.transaction() as db:
        journal.stage_change(
            directory, db, users, actor, "inventory_saved", "unassigned",
            {"client": "", "row_count": 1, "mode": "replace"},
            {"current": (current, _data("reserved", ""))},
        )
    assert journal.pending_exists(directory)
    journal.recover(directory, users.path)
    assert current.read_bytes() == _data("reserved", "")

    with users.transaction() as db:
        with pytest.raises(StateError, match="Invalid inventory change target"):
            journal.stage_change(
                directory, db, users, actor, "inventory_saved", "unassigned",
                {"client": "", "row_count": 1, "mode": "replace"},
                {"profile": (directory / "unassigned.client", b"{}")},
            )


def test_reserved_publish_refuses_the_configured_inventory_file(storage):
    from dataclasses import replace

    from cvebeacon.config import InventoryConfig
    from cvebeacon.errors import ConfigurationError
    from cvebeacon.managed_inventory import publish_unassigned_inventory

    config, directory, users, actor, _, _ = storage
    current = directory / "unassigned.json"
    previous = encode_records([
        Asset("one", "Vendor", "Product", "1", client="First client"),
        Asset("two", "Vendor", "Product", "1", client="Second client"),
    ])
    journal.replace_bytes(current, previous)
    config = replace(config, inventory=InventoryConfig(path=current))
    before = users.audit_entries()

    with pytest.raises(ConfigurationError, match="configured inventory"):
        publish_unassigned_inventory(
            config, [Asset("new", "Vendor", "Product", "1")],
            expected_revision=hashlib.sha256(previous).hexdigest(), users=users, proof=actor, mode="replace",
        )
    assert current.read_bytes() == previous
    assert users.audit_entries() == before
    assert not journal.pending_exists(directory)


def test_history_ignores_files_outside_the_archive_scheme(storage):
    from dataclasses import replace

    from cvebeacon.config import InventoryConfig
    from cvebeacon.managed_inventory import HISTORY_LIMIT, prune, versions

    config, directory, users, actor, _, _ = storage
    current = directory / "unassigned.json"
    configured = directory / "unassigned.20260101T000000000000Z.keep.json"
    configured_bytes = _data("configured", "")
    journal.replace_bytes(configured, configured_bytes)
    config = replace(config, inventory=InventoryConfig(path=configured))
    archives = [directory / f"unassigned.20260101T1200{index:02d}000000Z.json" for index in range(HISTORY_LIMIT)]
    for index, archive in enumerate(archives):
        journal.replace_bytes(archive, _data(f"history-{index}", ""))

    assert configured not in versions(current)
    assert len(versions(current)) == HISTORY_LIMIT
    prune(current)
    assert configured.read_bytes() == configured_bytes

    newest = directory / "unassigned.20260102T120000000000Z.json"
    with users.transaction() as db:
        journal.stage_change(
            directory, db, users, actor, "inventory_saved", "unassigned",
            {"client": "", "row_count": 1, "mode": "replace"},
            {"archive": (newest, _data("before", "")), "current": (current, _data("after", ""))},
        )
    assert [asset.asset_id for asset in load_inventory(config.effective_inventory)] == ["configured", "after"]
    assert configured.read_bytes() == configured_bytes
    assert len(versions(current)) == HISTORY_LIMIT
    assert not journal.pending_exists(directory)


@pytest.mark.skipif(os.name != "posix", reason="self-referencing symlinks need POSIX semantics")
def test_symlink_loop_at_the_reserved_inventory_is_a_state_error(storage, tmp_path):
    from dataclasses import replace

    from cvebeacon.config import InventoryConfig
    from cvebeacon.errors import StateError
    from cvebeacon.managed_inventory import publish_unassigned_inventory

    config, directory, users, actor, _, _ = storage
    config = replace(config, inventory=InventoryConfig(path=tmp_path / "configured.json"))
    reserved = directory / "unassigned.json"
    reserved.symlink_to("unassigned.json")
    before = users.audit_entries()

    with pytest.raises(StateError, match="could not be resolved"):
        publish_unassigned_inventory(
            config, [Asset("reserved", "Vendor", "Product", "1")],
            expected_revision="empty", users=users, proof=actor, mode="replace",
        )

    assert users.audit_entries() == before
    assert not journal.pending_exists(directory)


def test_reserved_publisher_add_revision_archive_and_restore(storage):
    from cvebeacon.errors import ConfigurationError
    from cvebeacon.managed_inventory import (
        HISTORY_LIMIT, publish_unassigned_inventory, prune, read_unassigned_inventory, versions,
    )

    config, directory, users, actor, _, _ = storage
    current = directory / "unassigned.json"
    before = Asset("before", "Vendor", "Product", "1")
    publish_unassigned_inventory(
        config, [before], expected_revision="empty", users=users, proof=actor, mode="replace",
    )
    first_revision = hashlib.sha256(current.read_bytes()).hexdigest()
    added = Asset("added", "Vendor", "Product", "1")
    publish_unassigned_inventory(
        config, [added], expected_revision=first_revision, users=users, proof=actor, mode="add",
    )
    assert [asset.asset_id for asset in read_unassigned_inventory(current.read_bytes())] == ["before", "added"]
    history = versions(current)
    assert len(history) == 1
    assert [asset.asset_id for asset in read_unassigned_inventory(history[0].read_bytes())] == ["before"]

    after_revision = hashlib.sha256(current.read_bytes()).hexdigest()
    with pytest.raises(ConfigurationError, match="changed"):
        publish_unassigned_inventory(
            config, [Asset("stale", "Vendor", "Product", "1")], expected_revision=first_revision,
            users=users, proof=actor, mode="replace",
        )
    publish_unassigned_inventory(
        config, read_unassigned_inventory(history[0].read_bytes()), expected_revision=after_revision,
        users=users, proof=actor, mode="restore",
    )
    assert [asset.asset_id for asset in read_unassigned_inventory(current.read_bytes())] == ["before"]
    assert len(versions(current)) == 2
    for index in range(HISTORY_LIMIT + 2):
        archived = directory / f"unassigned.20261119T120000{index:06d}Z.json"
        journal.replace_bytes(archived, _data(f"history-{index}", ""))
    prune(current)
    assert len(versions(current)) == HISTORY_LIMIT


def test_reserved_publisher_keeps_named_rows_for_default_calls(storage):
    from cvebeacon.errors import ConfigurationError
    from cvebeacon.managed_inventory import publish_unassigned_inventory, read_unassigned_inventory, versions

    config, directory, users, actor, _, _ = storage
    current = directory / "unassigned.json"
    label = "Example Team"

    def revision():
        return hashlib.sha256(current.read_bytes()).hexdigest()

    publish_unassigned_inventory(
        config, [Asset("one", "Vendor", "Product", "1", client=label)],
        expected_revision="empty", users=users, proof=actor, mode="replace",
    )
    first = revision()
    publish_unassigned_inventory(
        config, [Asset("two", "Vendor", "Product", "1", client=label)],
        expected_revision=first, users=users, proof=actor, mode="add",
    )
    assert [asset.asset_id for asset in read_unassigned_inventory(current.read_bytes())] == ["one", "two"]
    assert {asset.client for asset in read_unassigned_inventory(current.read_bytes())} == {label}

    second = revision()
    publish_unassigned_inventory(
        config, [Asset("three", "Vendor", "Product", "1", client=label)],
        expected_revision=second, users=users, proof=actor, mode="replace",
    )
    named_archive = versions(current)[0]
    before_restore = revision()
    before_audit = users.audit_entries()
    with pytest.raises(ConfigurationError, match="saved version"):
        publish_unassigned_inventory(
            config, [], expected_revision=before_restore, users=users, proof=actor, mode="restore",
            restore_stamp=named_archive.name.split(".")[1],
        )
    assert revision() == before_restore
    assert users.audit_entries() == before_audit
    publish_unassigned_inventory(
        config, read_unassigned_inventory(named_archive.read_bytes()), expected_revision=before_restore,
        users=users, proof=actor, mode="restore",
    )
    restored = read_unassigned_inventory(current.read_bytes())
    assert [asset.asset_id for asset in restored] == ["one", "two"]
    assert {asset.client for asset in restored} == {label}


def test_reserved_publisher_default_call_refuses_remove(storage):
    from cvebeacon.errors import ConfigurationError
    from cvebeacon.managed_inventory import publish_unassigned_inventory, read_unassigned_inventory

    config, directory, users, actor, _, _ = storage
    current = directory / "unassigned.json"
    label = "Example Team"
    publish_unassigned_inventory(
        config, [Asset("one", "Vendor", "Product", "1", client=label)],
        expected_revision="empty", users=users, proof=actor, mode="replace",
    )
    before = current.read_bytes()
    before_audit = users.audit_entries()

    with pytest.raises(ConfigurationError, match="Choose Add, Replace or Restore"):
        publish_unassigned_inventory(
            config, [], expected_revision=hashlib.sha256(before).hexdigest(),
            users=users, proof=actor, mode="remove",
        )

    assert current.read_bytes() == before
    assert users.audit_entries() == before_audit
    assert [asset.asset_id for asset in read_unassigned_inventory(current.read_bytes())] == ["one"]


def test_reserved_publisher_default_stale_revision_stays_configuration_error(storage):
    from cvebeacon.errors import ConfigurationError
    from cvebeacon.managed_inventory import InventoryRevisionConflict, publish_unassigned_inventory

    config, directory, users, actor, _, _ = storage
    current = directory / "unassigned.json"
    publish_unassigned_inventory(
        config, [Asset("one", "Vendor", "Product", "1")],
        expected_revision="empty", users=users, proof=actor, mode="replace",
    )
    before = current.read_bytes()

    with pytest.raises(ConfigurationError, match="This inventory changed") as raised:
        publish_unassigned_inventory(
            config, [Asset("stale", "Vendor", "Product", "1")], expected_revision="0" * 64,
            users=users, proof=actor, mode="replace",
        )

    assert type(raised.value) is ConfigurationError
    assert not isinstance(raised.value, InventoryRevisionConflict)
    assert current.read_bytes() == before
