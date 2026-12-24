"""Deleting a client moves its managed files into a restorable archive."""

from contextlib import nullcontext
from dataclasses import asdict, replace
import errno
import hashlib
from html import unescape
from io import BytesIO
import json
import os
from pathlib import Path
import re
from types import SimpleNamespace
from urllib.parse import urlencode, urljoin

import pytest
from werkzeug.datastructures import MultiDict

from cvebeacon import backup, cli, client_archive, update_state, web_inventory_sync
from cvebeacon.client_archive import (
    ARCHIVE_DIRECTORY, MAX_FILES, MAX_MANIFEST_BYTES, ArchiveConflict, client_file_names,
    delete_client, list_archives, restore_client, unfinished_archives,
)
from cvebeacon.config import InventoryConfig, load_config
from cvebeacon.dashboard import create_app
from cvebeacon.errors import ConfigurationError, StateError
from cvebeacon.inventory import load_inventory
from cvebeacon.managed_inventory import (
    client_key as managed_client_key, inventory_files, is_managed_storage_name, profiles,
    publish_managed_inventory,
)
from cvebeacon.models import Asset, QueryResult
from cvebeacon.private_storage import private_directory
from cvebeacon.state import StateStore
from cvebeacon.web_assets import client_key, replace_bytes
from cvebeacon.watch.users import BOOTSTRAP, UserStore
from test_backup_managed import shared_parent
from test_dashboard_watch import PASSWORD, csrf, login
from watch_support import dashboard_users, write_config

CLIENT = "Example client"
OTHER = "Other client"
PROBE_PREFIX = ".archive-probe-"
DIRECTORY_LINK_ERROR = "must not be a link" if os.name == "nt" else "symbolic link|symlink"


@pytest.fixture
def deployment(tmp_path):
    config = write_config(tmp_path, inventory=False)
    users = dashboard_users(config)
    users.add("admin", password=PASSWORD, is_admin=True, authorization=BOOTSTRAP)
    admin = users.authenticate("admin", PASSWORD)
    users.save_role("inventory", {"view", "manage_inventory"}, authorization=admin)
    users.add("manager", password=PASSWORD, role="inventory")
    users.add("reader", password=PASSWORD, role="viewer")
    app = create_app(config)
    browser = app.test_client()
    login(browser, "manager")
    return config, users, app, browser


def _write(directory, name, data):
    private_directory(directory, owner_only=True)
    path = directory / name
    replace_bytes(path, data)
    return path


def _profile(name, *, notes="private-notes-marker"):
    return json.dumps(
        {"name": name, "notes": notes, "contact": "private-contact@example.test"},
        ensure_ascii=True,
    ).encode("ascii")


def _inventory(name, identifier, client_field=None):
    return json.dumps(
        [asdict(Asset(identifier, vendor="Example", product="Widget", version="1", client=client_field))],
        ensure_ascii=True,
    ).encode("ascii")


def write_client(config, name, *, profile=True, current=True, history=2, sync=2):
    directory = config.inventory_directory
    key = managed_client_key(name)
    payloads = {}
    if profile:
        payloads[f"{key}.client"] = _profile(name)
    if current:
        payloads[f"{key}.json"] = _inventory(name, f"asset-{key[:12]}", name)
    for index in range(history):
        payloads[f"{key}.2026010{index + 1}T120000000000Z.json"] = _inventory(
            name, f"history-{index}", name,
        )
    if sync:
        payloads[f"{key}.web-sync"] = b'{"client":"legacy"}'
        payloads[f"{key}.{'a' * 64}.web-sync"] = b'{"client":"current"}'
    for filename, data in payloads.items():
        _write(directory, filename, data)
    return key, payloads


def _archives(config):
    return list_archives(config)


def _only_archive(config):
    found = _archives(config)
    assert len(found) == 1
    return found[0]


def _archive_folder(config, name):
    return config.inventory_directory / ARCHIVE_DIRECTORY / name


def _manifest(config, name):
    return json.loads((_archive_folder(config, name) / "manifest.json").read_text(encoding="utf-8"))


def _assert_no_loss(config, key, payloads):
    folder = _archive_folder(config, _only_archive(config).name)
    manifest = _manifest(config, folder.name)
    assert manifest["client_key"] == key
    assert set(manifest["files"]) == set(payloads)
    for filename, data in payloads.items():
        source = config.inventory_directory / filename
        archived = folder / filename
        assert source.exists() != archived.exists()
        assert (source if source.exists() else archived).read_bytes() == data


class Crash(RuntimeError):
    pass


def _crash_after_manifest(label):
    if label == "manifest":
        raise Crash(label)


def _crash_after_rename(index):
    seen = 0

    def fault(label):
        nonlocal seen
        if label.startswith("moved:"):
            seen += 1
            if seen > index:
                raise Crash(label)

    return fault


def _crash_before_audit(label):
    if label == "audit":
        raise Crash(label)


@pytest.mark.parametrize("stage", ["folder", "opened", "partial", "flushed"])
@pytest.mark.parametrize("retry", ["delete", "restore"])
def test_stopped_before_manifest_publication(tmp_path, stage, retry):
    config = write_config(tmp_path, inventory=False)
    users = UserStore(config.watch.users_database)
    users.add("admin", password=PASSWORD, is_admin=True, authorization=BOOTSTRAP)
    key, payloads = write_client(config, CLIENT)
    folder = _archive_folder(config, f"{key}-20260101T120000000000Z")
    private_directory(folder, owner_only=True)
    if stage != "folder":
        client_archive._write_manifest(folder, dict(version=1, client_key=key, client=CLIENT,
                                       created_at="2026-01-01T12:00:00+00:00", created_by="admin", files=list(payloads)))
        draft = (folder / "manifest.json").rename(folder / ".manifest-0123456789abcdef.tmp")
        if stage != "flushed":
            draft.write_bytes(b"" if stage == "opened" else draft.read_bytes()[:50])
    assert _only_archive(config).state != "invalid"
    if retry == "delete":
        archive = delete_client(config, key, CLIENT, users=users, actor="admin")
        _assert_no_loss(config, key, payloads)
        assert restore_client(config, archive, users=users, actor="admin") == archive
    else:
        assert restore_client(config, folder.name, users=users, actor="admin") is None
        assert not any(row.action.startswith("client_") for row in users.audit_entries())
    assert not folder.exists() and not list_archives(config)
    assert {name: (config.inventory_directory / name).read_bytes() for name in payloads} == payloads


def test_manifest_draft_allows_different_path_and_handle_times(tmp_path, monkeypatch):
    # Python 3.12 and later on Windows report another st_ctime for an open file.
    folder = tmp_path / f"{managed_client_key(CLIENT)}-20260101T120000000000Z"
    draft = _write(folder, ".manifest-0123456789abcdef.tmp", b'{"version":1,')
    fstat = os.fstat

    def handle_times(descriptor):
        info = fstat(descriptor)
        values = {name: getattr(info, name) for name in dir(info) if name.startswith("st_")}
        return SimpleNamespace(**{**values, "st_ctime_ns": info.st_ctime_ns + 1})

    monkeypatch.setattr(os, "fstat", handle_times)
    assert client_archive._manifest_draft(folder) == draft


@pytest.mark.parametrize("draft_first", [True, False])
def test_draft_with_an_extra_file_is_never_discarded(tmp_path, monkeypatch, draft_first):
    folder = tmp_path / f"{managed_client_key(CLIENT)}-20260101T120000000000Z"
    draft = _write(folder, ".manifest-0123456789abcdef.tmp", b'{"version":1,')
    extra = _write(folder, f"{managed_client_key(CLIENT)}.client", b"{")
    order = [draft, extra] if draft_first else [extra, draft]
    with monkeypatch.context() as patch:
        patch.setattr(os, "scandir", lambda path: nullcontext(iter(order)))
        with pytest.raises(StateError, match="missing manifest"):
            client_archive._discard_unpublished(folder)
    assert draft.read_bytes() == b'{"version":1,' and extra.read_bytes() == b"{"


@pytest.mark.parametrize("damage", ["extra", "name", "linked", "directory", "oversize", "payload"])
def test_uncertain_manifest_draft_stays_blocked(tmp_path, damage):
    config = write_config(tmp_path, inventory=False)
    users = UserStore(config.watch.users_database)
    key, payloads = write_client(config, CLIENT)
    folder = _archive_folder(config, f"{key}-20260101T120000000000Z")
    draft = folder / ".manifest-0123456789abcdef.tmp"
    if damage == "directory":
        private_directory(draft, owner_only=True)
    else:
        _write(folder, draft.name, b"")
        if damage == "extra":
            _write(folder, f"{key}.json", b"archived")
        elif damage == "name":
            draft.rename(folder / ".manifest-short.tmp")
        elif damage == "linked":
            os.link(draft, tmp_path / "linked")
        elif damage == "oversize":
            draft.write_bytes(b" " * (MAX_MANIFEST_BYTES + 1))
        else:
            draft.write_bytes(b"unidentified content")
    original = set(folder.iterdir())
    assert _only_archive(config).state == "invalid"
    with pytest.raises(ConfigurationError, match=folder.name) as caught:
        delete_client(config, key, CLIENT, users=users, actor="admin")
    assert "manifest" in str(caught.value)
    with pytest.raises((StateError, ConfigurationError)):
        restore_client(config, folder.name, users=users, actor="admin")
    assert set(folder.iterdir()) == original
    assert {name: (config.inventory_directory / name).read_bytes() for name in payloads} == payloads


def test_removed_clients_explains_draft_without_a_move(deployment):
    config, _, _, browser = deployment
    key, _ = write_client(config, CLIENT)
    folder = _archive_folder(config, f"{key}-20260101T120000000000Z")
    draft = _write(folder, ".manifest-0123456789abcdef.tmp", b'{"version":1,')
    for url in (REMOVED, f"{REMOVED}/{folder.name}"):
        page = browser.get(url).text
        assert "No client files are in this folder" in page and "retry the removal" in page
        assert folder.name in page and "Invalid archive" not in page
        assert draft.read_bytes() == b'{"version":1,'


@pytest.mark.skipif(os.name == "nt", reason="symlink creation needs POSIX")
def test_draft_cleanup_rechecks_the_archive_directory(tmp_path):
    folder = tmp_path / f"{managed_client_key(CLIENT)}-20260101T120000000000Z"
    other = tmp_path / "other"
    draft = _write(other, ".manifest-0123456789abcdef.tmp", b'{"version":1,')
    folder.symlink_to(other, target_is_directory=True)
    with pytest.raises(StateError):
        client_archive._discard_unpublished(folder)
    assert draft.read_bytes() == b'{"version":1,'


def _crash_after_link(label):
    if label.startswith("linked:"):
        raise Crash(label)


def test_delete_moves_only_the_clients_managed_files(deployment):
    config, users, app, browser = deployment
    key, payloads = write_client(config, CLIENT)
    other_key, other_payloads = write_client(config, OTHER, history=1, sync=0)
    _write(config.inventory_directory, "unassigned.json", _inventory("", "no-client", ""))
    _write(config.inventory_directory, "configured.json", b"CONFIGURED-MARKER")
    web_assets = config.database_path.parent / "web-assets"
    web_inventory = config.database_path.parent / "web-inventory"
    web_file = _write(web_assets, f"{key}.json", b'{"client":"Example client","assets":[]}')
    scan_file = _write(web_inventory, f"{key}.json", b"SCAN-MARKER")
    before_other = {name: (config.inventory_directory / name).read_bytes() for name in other_payloads}

    detail = f"/watch/clients/{key}"
    page = browser.get(detail)
    assert page.status_code == 200
    assert ("The client's inventory files move to an archive. Web assets data and "
            "scan history are kept.") in page.text
    assert "cvebeacon inventory restore-client" in page.text

    response = browser.post(f"{detail}/delete", data={
        "csrf": csrf(browser, detail), "confirm_name": CLIENT,
    })
    assert response.status_code == 303
    location = response.headers["Location"]
    assert location == "/watch/clients"
    name = _only_archive(config).name
    assert name.startswith(f"{key}-")
    folder = _archive_folder(config, name)
    manifest = _manifest(config, name)
    assert manifest["client"] == CLIENT
    assert manifest["files"] == sorted(payloads)
    assert set(manifest["files"]) == set(payloads)
    for filename, data in payloads.items():
        assert (folder / filename).read_bytes() == data
        assert not (config.inventory_directory / filename).exists()

    assert all((config.inventory_directory / name).read_bytes() == data
               for name, data in before_other.items())
    assert (config.inventory_directory / "unassigned.json").read_bytes() == _inventory("", "no-client", "")
    assert (config.inventory_directory / "configured.json").read_bytes() == b"CONFIGURED-MARKER"
    assert web_file.read_bytes() == b'{"client":"Example client","assets":[]}'
    assert scan_file.read_bytes() == b"SCAN-MARKER"
    assert client_file_names(config.inventory_directory, key) == ()

    loaded = load_inventory(config.effective_inventory, snapshot_directory=config.database_path.parent / "web-inventory")
    assert CLIENT not in {asset.client for asset in loaded}
    assert OTHER in {asset.client for asset in loaded}
    assert CLIENT not in {profile["name"] for profile in profiles(config.inventory_directory)}
    assert CLIENT not in browser.get("/inventory").text
    notice = browser.get(location).text
    assert name in notice and "Removed clients" in notice and CLIENT not in notice
    assert "Client removed" not in browser.get(f"{location}?deleted={name}").text

    audits = [entry.action for entry in users.audit_entries() if entry.action.startswith("client_deleted:")]
    assert len(audits) == 1
    detail = json.loads(audits[0].split(":", 1)[1])
    assert detail == {"archive": name, "client": CLIENT, "files": len(payloads), "key": key}
    assert "private-notes-marker" not in audits[0]


def test_delete_leaves_a_configured_inventory_file_untouched(tmp_path):
    config = write_config(tmp_path, inventory=True)
    configured = tmp_path / "missing-inventory.csv"
    data = (
        b"asset_id,vendor,product,version,client\n"
        b"configured-asset,Example,Widget,1,Configured client\n"
    )
    configured.write_bytes(data)
    users = UserStore(config.watch.users_database)
    users.add("admin", password=PASSWORD, is_admin=True, authorization=BOOTSTRAP)
    key, payloads = write_client(config, CLIENT)

    delete_client(config, key, CLIENT, users=users, actor="admin")

    assert configured.read_bytes() == data
    loaded = load_inventory(config.effective_inventory)
    assert [asset.asset_id for asset in loaded] == ["configured-asset"]
    assert CLIENT not in {asset.client for asset in loaded}


def test_delete_requires_permission_csrf_and_the_exact_name(deployment):
    config, users, app, browser = deployment
    key, payloads = write_client(config, CLIENT)
    detail = f"/watch/clients/{key}"

    viewer = app.test_client()
    login(viewer, "reader")
    denied = viewer.post(f"{detail}/delete", data={"csrf": csrf(viewer, detail), "confirm_name": CLIENT})
    assert denied.status_code == 403
    assert all((config.inventory_directory / name).exists() for name in payloads)

    missing_csrf = browser.post(f"{detail}/delete", data={"confirm_name": CLIENT})
    assert missing_csrf.status_code == 400
    assert all((config.inventory_directory / name).exists() for name in payloads)

    wrong = browser.post(f"{detail}/delete", data={
        "csrf": csrf(browser, detail), "confirm_name": "Not the client",
    })
    assert wrong.status_code == 400
    assert all((config.inventory_directory / name).exists() for name in payloads)
    assert _archives(config) == ()


def test_delete_confirmation_with_invalid_unicode_returns_400(deployment):
    config, users, app, browser = deployment
    key, payloads = write_client(config, CLIENT)
    detail = f"/watch/clients/{key}"

    for typed in ("\u200b" + CLIENT, "\ufb01" * 100):
        response = browser.post(f"{detail}/delete", data={
            "csrf": csrf(browser, detail), "confirm_name": typed,
        })
        assert response.status_code == 400
        assert "Type the client name exactly to remove it." in response.text
        assert all((config.inventory_directory / name).exists() for name in payloads)
    assert _archives(config) == ()


def test_delete_card_is_hidden_without_managed_client_files(deployment):
    config, users, app, browser = deployment
    name = "History only"
    StateStore(config.database_path).record_scan([QueryResult(
        Asset("history-asset", vendor="Example", product="Widget", version="1", client=name),
        (), (),
    )])
    key = client_key(name)

    page = browser.get(f"/watch/clients/{key}?name=History%20only")
    assert page.status_code == 200
    assert name in page.text
    assert "Remove client" not in page.text
    assert f"/watch/clients/{key}/delete" not in page.text


@pytest.mark.parametrize("suffix", [
    ".20260101T120000000000Z.json",
    f".{'c' * 64}.web-sync",
])
def test_delete_form_carries_the_name_for_a_history_client_with_leftover_files(
        deployment, suffix):
    config, users, app, browser = deployment
    name = "History leftover"
    StateStore(config.database_path).record_scan([QueryResult(
        Asset("history-asset", vendor="Example", product="Widget", version="1", client=name),
        (), (),
    )])
    key = client_key(name)
    _write(config.inventory_directory, f"{key}{suffix}", b"LEFTOVER")
    detail = f"/watch/clients/{key}?{urlencode({'name': name})}"

    page = browser.get(detail)
    assert page.status_code == 200
    assert name in page.text
    assert "Remove client" in page.text
    action = f"/watch/clients/{key}/delete?{urlencode({'name': name})}"
    assert action in page.text

    without_name = browser.post(f"/watch/clients/{key}/delete", data={
        "csrf": csrf(browser, detail), "confirm_name": name,
    })
    assert without_name.status_code == 404
    assert (config.inventory_directory / f"{key}{suffix}").exists()

    response = browser.post(action, data={
        "csrf": csrf(browser, detail), "confirm_name": name,
    })
    assert response.status_code == 303
    archive = _only_archive(config).name
    assert not (config.inventory_directory / f"{key}{suffix}").exists()
    assert _manifest(config, archive)["files"] == [f"{key}{suffix}"]


@pytest.mark.parametrize("crash", [
    pytest.param(_crash_after_manifest, id="after-manifest"),
    pytest.param(_crash_after_rename(0), id="after-rename-1"),
    pytest.param(_crash_after_rename(1), id="after-rename-2"),
    pytest.param(_crash_after_rename(2), id="after-rename-3"),
    pytest.param(_crash_after_rename(3), id="after-rename-4"),
    pytest.param(_crash_after_rename(4), id="after-rename-5"),
    pytest.param(_crash_after_rename(5), id="after-rename-6"),
    pytest.param(_crash_before_audit, id="before-audit"),
])
def test_delete_crash_loses_no_file_and_restores_every_file(tmp_path, crash):
    config = write_config(tmp_path, inventory=False)
    users = UserStore(config.watch.users_database)
    users.add("admin", password=PASSWORD, is_admin=True, authorization=BOOTSTRAP)
    key, payloads = write_client(config, CLIENT)

    with pytest.raises(Crash):
        delete_client(config, key, CLIENT, users=users, actor="admin", fault=crash)
    _assert_no_loss(config, key, payloads)
    archive = _only_archive(config)
    assert archive.state in {"complete", "unfinished"}

    restored = restore_client(config, archive.name, users=users, actor="admin")
    assert restored == archive.name
    for filename, data in payloads.items():
        assert (config.inventory_directory / filename).read_bytes() == data
    assert not _archive_folder(config, archive.name).exists()
    assert _archives(config) == ()


@pytest.mark.parametrize("crash", [
    pytest.param(_crash_after_manifest, id="after-manifest"),
    pytest.param(_crash_after_rename(0), id="after-rename-1"),
    pytest.param(_crash_after_rename(1), id="after-rename-2"),
    pytest.param(_crash_after_rename(2), id="after-rename-3"),
    pytest.param(_crash_after_rename(3), id="after-rename-4"),
    pytest.param(_crash_after_rename(4), id="after-rename-5"),
    pytest.param(_crash_after_rename(5), id="after-rename-6"),
    pytest.param(_crash_before_audit, id="before-audit"),
])
def test_delete_refuses_an_unfinished_archive_then_restore_and_delete(tmp_path, crash):
    config = write_config(tmp_path, inventory=False)
    users = UserStore(config.watch.users_database)
    users.add("admin", password=PASSWORD, is_admin=True, authorization=BOOTSTRAP)
    key, payloads = write_client(config, CLIENT)

    with pytest.raises(Crash):
        delete_client(config, key, CLIENT, users=users, actor="admin", fault=crash)
    first = _only_archive(config)
    _assert_no_loss(config, key, payloads)

    with pytest.raises(ConfigurationError) as caught:
        delete_client(config, key, CLIENT, users=users, actor="admin")
    if first.state == "unfinished":
        assert "A delete or restore of a client is unfinished" in str(caught.value)
        assert f"restore-client {first.name}" in str(caught.value)
    else:
        assert "no managed inventory files to delete" in str(caught.value)
    _assert_no_loss(config, key, payloads)

    assert restore_client(config, first.name, users=users, actor="admin") == first.name
    for filename, data in payloads.items():
        assert (config.inventory_directory / filename).read_bytes() == data
    assert _archives(config) == ()

    second = delete_client(config, key, CLIENT, users=users, actor="admin")
    assert second != first.name
    folder = _archive_folder(config, second)
    for filename, data in payloads.items():
        assert not (config.inventory_directory / filename).exists()
        assert (folder / filename).read_bytes() == data
    assert client_file_names(config.inventory_directory, key) == ()
    assert [(entry.name, entry.state) for entry in _archives(config)] == [(second, "complete")]
    deleted = [entry.action for entry in users.audit_entries()
               if entry.action.startswith("client_deleted:")]
    assert len(deleted) == 2
    details = [json.loads(action.split(":", 1)[1]) for action in deleted]
    assert sum(detail.get("recovered") is True for detail in details) == 1
    assert sum(entry.action.startswith("client_restored:")
               for entry in users.audit_entries()) == 1


def test_delete_refuses_an_archive_folder_open_to_other_accounts(tmp_path):
    config = write_config(tmp_path, inventory=False)
    users = UserStore(config.watch.users_database)
    users.add("admin", password=PASSWORD, is_admin=True, authorization=BOOTSTRAP)
    key, payloads = write_client(config, CLIENT)
    with pytest.raises(Crash):
        delete_client(config, key, CLIENT, users=users, actor="admin",
                      fault=_crash_after_manifest)
    archive = _only_archive(config)
    folder = _archive_folder(config, archive.name)
    with shared_parent(folder, 0o777):
        with pytest.raises(ConfigurationError, match="Inspect the invalid client archive") as caught:
            delete_client(config, key, CLIENT, users=users, actor="admin")
    assert archive.name in str(caught.value) and "restore-client" not in str(caught.value)
    for filename, data in payloads.items():
        assert (config.inventory_directory / filename).read_bytes() == data
    assert (folder / "manifest.json").exists()


@pytest.mark.parametrize("broken", ["no-manifest", "bad-manifest", "bad-name"])
def test_delete_refuses_a_broken_archive_for_the_key(tmp_path, broken):
    config = write_config(tmp_path, inventory=False)
    users = UserStore(config.watch.users_database)
    users.add("admin", password=PASSWORD, is_admin=True, authorization=BOOTSTRAP)
    key, payloads = write_client(config, CLIENT)
    folder_name = f"{key}-notes" if broken == "bad-name" else f"{key}-20260101T120000000000Z"
    folder = _archive_folder(config, folder_name)
    private_directory(folder, owner_only=True)
    if broken == "bad-manifest":
        _write(folder, "manifest.json", b"{not json")
    elif broken == "no-manifest":
        _write(folder, f"{key}.json", b"unidentified content")

    with pytest.raises(ConfigurationError, match="Inspect the invalid client archive") as caught:
        delete_client(config, key, CLIENT, users=users, actor="admin")
    assert folder.name in str(caught.value) and "restore-client" not in str(caught.value)
    for filename, data in payloads.items():
        assert (config.inventory_directory / filename).read_bytes() == data
    assert folder.is_dir()


def test_delete_of_a_recreated_client_creates_a_new_complete_archive(tmp_path):
    config = write_config(tmp_path, inventory=False)
    users = UserStore(config.watch.users_database)
    users.add("admin", password=PASSWORD, is_admin=True, authorization=BOOTSTRAP)
    key, payloads = write_client(config, CLIENT)
    first = delete_client(config, key, CLIENT, users=users, actor="admin")
    first_manifest = _manifest(config, first)

    key, payloads = write_client(config, CLIENT, history=1, sync=0)
    second = delete_client(config, key, CLIENT, users=users, actor="admin")

    assert second != first
    assert _manifest(config, first) == first_manifest
    assert _manifest(config, second)["files"] == sorted(payloads)
    for filename, data in payloads.items():
        assert not (config.inventory_directory / filename).exists()
        assert (_archive_folder(config, second) / filename).read_bytes() == data
    assert [entry.state for entry in _archives(config)] == ["complete", "complete"]
    assert sum(entry.action.startswith("client_deleted:")
               for entry in users.audit_entries()) == 2


def test_delete_refuses_an_external_hard_link_with_a_clear_message(tmp_path):
    config = write_config(tmp_path, inventory=False)
    users = UserStore(config.watch.users_database)
    users.add("admin", password=PASSWORD, is_admin=True, authorization=BOOTSTRAP)
    key, payloads = write_client(config, CLIENT)
    os.link(config.inventory_directory / f"{key}.json", tmp_path / "outside.json")

    with pytest.raises(ConfigurationError) as caught:
        delete_client(config, key, CLIENT, users=users, actor="admin")
    message = str(caught.value)
    assert message.startswith("Delete refused because ")
    assert f"{key}.json" in message
    assert "has extra hard links" in message
    assert "Remove the extra link" in message
    assert "restore-client" not in message
    assert _archives(config) == ()
    for filename, data in payloads.items():
        assert (config.inventory_directory / filename).read_bytes() == data


def test_delete_refuses_when_hard_links_are_not_supported(tmp_path, monkeypatch):
    config = write_config(tmp_path, inventory=False)
    users = UserStore(config.watch.users_database)
    users.add("admin", password=PASSWORD, is_admin=True, authorization=BOOTSTRAP)
    key, payloads = write_client(config, CLIENT)
    before = [entry.action for entry in users.audit_entries()]

    def unsupported(source, target, *args, **kwargs):
        raise OSError(errno.EOPNOTSUPP, "operation not supported")

    monkeypatch.setattr(client_archive.os, "link", unsupported)
    with pytest.raises(ConfigurationError) as caught:
        delete_client(config, key, CLIENT, users=users, actor="admin")

    assert str(caught.value) == (
        "Client delete is not available on this storage: it cannot restore "
        "files here (hard links are not supported). Nothing was changed."
    )
    for filename, data in payloads.items():
        assert (config.inventory_directory / filename).read_bytes() == data
    root = config.inventory_directory / ARCHIVE_DIRECTORY
    assert not root.exists() or tuple(root.iterdir()) == ()
    assert [entry.action for entry in users.audit_entries()] == before


def test_restore_refuses_when_hard_links_are_not_supported(tmp_path, monkeypatch):
    config = write_config(tmp_path, inventory=False)
    users = UserStore(config.watch.users_database)
    users.add("admin", password=PASSWORD, is_admin=True, authorization=BOOTSTRAP)
    key, payloads = write_client(config, CLIENT)
    archive = delete_client(config, key, CLIENT, users=users, actor="admin")
    folder = _archive_folder(config, archive)
    before = [entry.action for entry in users.audit_entries()]

    def unsupported(source, target, *args, **kwargs):
        raise OSError(errno.EOPNOTSUPP, "operation not supported")

    monkeypatch.setattr(client_archive.os, "link", unsupported)
    with pytest.raises(ConfigurationError) as caught:
        restore_client(config, archive, users=users, actor="admin")

    assert str(caught.value) == (
        "Client restore is not available on this storage: it cannot restore "
        "files here (hard links are not supported). Nothing was moved."
    )
    for filename, data in payloads.items():
        assert (folder / filename).read_bytes() == data
        assert not (config.inventory_directory / filename).exists()
    assert _manifest(config, archive)["files"] == sorted(payloads)
    assert [entry.action for entry in users.audit_entries()] == before
    assert not any(path.name.startswith(PROBE_PREFIX)
                   for path in list(folder.iterdir()) + list(config.inventory_directory.iterdir()))


def test_stale_probe_files_in_an_archive_are_ignored_and_cleaned(tmp_path):
    config = write_config(tmp_path, inventory=False)
    users = UserStore(config.watch.users_database)
    users.add("admin", password=PASSWORD, is_admin=True, authorization=BOOTSTRAP)
    key, payloads = write_client(config, CLIENT)
    user_file = config.inventory_directory / f"{PROBE_PREFIX}x.json"
    user_file.write_bytes(b'{"keep":true}')

    assert user_file.name not in {path.name for path in inventory_files(config.inventory_directory)}
    assert client_file_names(config.inventory_directory, key) == tuple(sorted(payloads))
    assert [profile["name"] for profile in profiles(
        config.inventory_directory, config.watch.users_database)] == [CLIENT]
    assert _archives(config) == ()
    assert unfinished_archives(config.inventory_directory) == ()

    archive = delete_client(config, key, CLIENT, users=users, actor="admin")
    folder = _archive_folder(config, archive)
    assert user_file.read_bytes() == b'{"keep":true}'
    assert not any(path.name.startswith(PROBE_PREFIX) for path in folder.iterdir())

    stale = folder / f"{PROBE_PREFIX}stale"
    stale.write_bytes(b"")
    assert [(entry.name, entry.state) for entry in _archives(config)] == [
        (archive, "complete"),
    ]
    assert unfinished_archives(config.inventory_directory) == ()
    assert client_file_names(config.inventory_directory, key) == ()
    assert [profile["name"] for profile in profiles(
        config.inventory_directory, config.watch.users_database)] == []

    assert restore_client(config, archive, users=users, actor="admin") == archive
    assert not stale.exists()
    assert not folder.exists()
    assert user_file.read_bytes() == b'{"keep":true}'
    for filename, data in payloads.items():
        assert (config.inventory_directory / filename).read_bytes() == data


def test_cleanup_probes_removes_only_empty_regular_probe_files(tmp_path):
    config = write_config(tmp_path, inventory=False)
    key = managed_client_key(CLIENT)
    folder = _archive_folder(config, f"{key}-20260101T120000000000Z")
    private_directory(folder, owner_only=True)
    empty_probe = folder / f"{PROBE_PREFIX}empty"
    empty_probe.write_bytes(b"")
    nonempty_probe = folder / f"{PROBE_PREFIX}nonempty"
    nonempty_probe.write_bytes(b"DATA")
    probe_directory = folder / f"{PROBE_PREFIX}directory"
    probe_directory.mkdir()
    other_file = folder / "other.txt"
    other_file.write_bytes(b"KEEP")
    outside = tmp_path / "outside"
    outside.write_bytes(b"OUTSIDE")
    linked_probe = folder / f"{PROBE_PREFIX}linked"
    os.link(outside, linked_probe)
    os.link(outside, tmp_path / "outside-again")

    client_archive._cleanup_probes(config.inventory_directory)

    assert not empty_probe.exists()
    assert nonempty_probe.read_bytes() == b"DATA"
    assert probe_directory.is_dir()
    assert other_file.read_bytes() == b"KEEP"
    assert linked_probe.exists()
    assert outside.read_bytes() == b"OUTSIDE"


def test_crash_between_probe_link_and_unlink_keeps_archive_usable(tmp_path, monkeypatch, capsys):
    config = write_config(tmp_path, inventory=False)
    users = UserStore(config.watch.users_database)
    users.add("admin", password=PASSWORD, is_admin=True, authorization=BOOTSTRAP)
    key, payloads = write_client(config, CLIENT)
    archive = delete_client(config, key, CLIENT, users=users, actor="admin")
    folder = _archive_folder(config, archive)
    real_link = os.link

    def crash_after_link(source, target, *args, **kwargs):
        result = real_link(source, target, *args, **kwargs)
        if Path(source).name.startswith(PROBE_PREFIX):
            raise Crash("probe")
        return result

    monkeypatch.setattr(client_archive.os, "link", crash_after_link)
    with pytest.raises(Crash):
        restore_client(config, archive, users=users, actor="admin")
    monkeypatch.setattr(client_archive.os, "link", real_link)

    probes = [path for path in folder.iterdir() if path.name.startswith(PROBE_PREFIX)]
    assert len(probes) == 2
    assert all(path.stat().st_size == 0 and path.stat().st_nlink == 2 for path in probes)
    assert [(entry.name, entry.state) for entry in _archives(config)] == [
        (archive, "complete"),
    ]
    assert unfinished_archives(config.inventory_directory) == ()
    assert client_file_names(config.inventory_directory, key) == ()

    found = update_state.databases(config, tmp_path)
    assert all(not path.is_relative_to(folder) for path in found)
    assert backup.create(config).valid
    assert cli.main(["--config", str(config.config_path), "inventory", "archives"]) == 0
    output = capsys.readouterr().out
    assert archive in output
    assert "complete" in output

    other_key, _ = write_client(config, OTHER)
    other_archive = delete_client(config, other_key, OTHER, users=users, actor="admin")
    assert _archive_folder(config, other_archive).is_dir()
    assert not any(path.name.startswith(PROBE_PREFIX) for path in folder.iterdir())

    probe = folder / f"{PROBE_PREFIX}again"
    probe.write_bytes(b"")
    assert restore_client(config, archive, users=users, actor="admin") == archive
    assert not folder.exists()
    for filename, data in payloads.items():
        assert (config.inventory_directory / filename).read_bytes() == data


def test_delete_refuses_an_archive_folder_on_another_volume(tmp_path, monkeypatch):
    config = write_config(tmp_path, inventory=False)
    users = UserStore(config.watch.users_database)
    users.add("admin", password=PASSWORD, is_admin=True, authorization=BOOTSTRAP)
    key, payloads = write_client(config, CLIENT)
    before = [entry.action for entry in users.audit_entries()]
    original_stat = Path.stat

    class OtherVolume:
        def __init__(self, details):
            self._details = details

        def __getattr__(self, name):
            return getattr(self._details, name)

        @property
        def st_dev(self):
            return self._details.st_dev + 1

    def other_volume(self, *args, **kwargs):
        details = original_stat(self, *args, **kwargs)
        if self.parent.name == ARCHIVE_DIRECTORY:
            return OtherVolume(details)
        return details

    monkeypatch.setattr(Path, "stat", other_volume)
    with pytest.raises(ConfigurationError) as caught:
        delete_client(config, key, CLIENT, users=users, actor="admin")

    assert str(caught.value) == (
        "Client delete is not available on this storage: it cannot restore "
        "files here (hard links are not supported). Nothing was changed."
    )
    for filename, data in payloads.items():
        assert (config.inventory_directory / filename).read_bytes() == data
    root = config.inventory_directory / ARCHIVE_DIRECTORY
    assert not root.exists() or tuple(root.iterdir()) == ()
    assert [entry.action for entry in users.audit_entries()] == before


def test_cleanup_probes_skips_a_symlinked_archive_folder(tmp_path):
    config = write_config(tmp_path, inventory=False)
    outside = tmp_path / "outside"
    private_directory(outside, owner_only=True)
    outside_probe = outside / f"{PROBE_PREFIX}stale"
    outside_probe.write_bytes(b"")
    root = config.inventory_directory / ARCHIVE_DIRECTORY
    private_directory(root, owner_only=True)
    key = managed_client_key(CLIENT)
    (root / f"{key}-20260101T120000000000Z").symlink_to(outside, target_is_directory=True)
    other = root / "notes"
    private_directory(other, owner_only=True)
    other_probe = other / f"{PROBE_PREFIX}stale"
    other_probe.write_bytes(b"")

    client_archive._cleanup_probes(config.inventory_directory)

    assert outside_probe.read_bytes() == b""
    assert other_probe.read_bytes() == b""


@pytest.mark.skipif(os.name != "nt", reason="junction creation needs Windows")
def test_cleanup_probes_skips_a_junction_archive_folder(tmp_path):
    import subprocess

    config = write_config(tmp_path, inventory=False)
    outside = tmp_path / "outside"
    private_directory(outside, owner_only=True)
    outside_probe = outside / f"{PROBE_PREFIX}stale"
    outside_probe.write_bytes(b"")
    root = config.inventory_directory / ARCHIVE_DIRECTORY
    private_directory(root, owner_only=True)
    key = managed_client_key(CLIENT)
    folder = root / f"{key}-20260101T120000000000Z"
    result = subprocess.run(
        [os.environ.get("COMSPEC", "cmd.exe"), "/c", "mklink", "/J", str(folder), str(outside)],
        capture_output=True, text=True,
    )
    assert result.returncode == 0, result.stderr

    client_archive._cleanup_probes(config.inventory_directory)

    assert outside_probe.read_bytes() == b""


def test_discard_new_archive_leaves_a_folder_holding_an_unexpected_file(tmp_path):
    config = write_config(tmp_path, inventory=False)
    key = managed_client_key(CLIENT)
    folder = _archive_folder(config, f"{key}-20260101T120000000000Z")
    private_directory(folder, owner_only=True)
    (folder / "manifest.json").write_bytes(b"{}")
    unexpected = folder / "keep.txt"
    unexpected.write_bytes(b"KEEP")

    client_archive._discard_new_archive(
        config.inventory_directory, folder, remove_root=True,
    )

    assert folder.is_dir()
    assert (folder / "manifest.json").read_bytes() == b"{}"
    assert unexpected.read_bytes() == b"KEEP"

    unexpected.unlink()
    probe = folder / f"{PROBE_PREFIX}left"
    probe.write_bytes(b"")
    client_archive._discard_new_archive(
        config.inventory_directory, folder, remove_root=True,
    )

    assert not folder.exists()
    assert not (config.inventory_directory / ARCHIVE_DIRECTORY).exists()


def test_restore_interruption_continues_and_audits_once(tmp_path):
    config = write_config(tmp_path, inventory=False)
    users = UserStore(config.watch.users_database)
    users.add("admin", password=PASSWORD, is_admin=True, authorization=BOOTSTRAP)
    key, payloads = write_client(config, CLIENT)
    archive = delete_client(config, key, CLIENT, users=users, actor="admin")
    folder = _archive_folder(config, archive)

    seen = 0

    def interrupt(label):
        nonlocal seen
        if label.startswith("moved:"):
            seen += 1
            if seen == 1:
                raise Crash(label)

    with pytest.raises(Crash):
        restore_client(config, archive, users=users, actor="admin", fault=interrupt)
    assert folder.exists()
    assert any((config.inventory_directory / name).exists() for name in payloads)
    assert any((folder / name).exists() for name in payloads)

    assert restore_client(config, archive, users=users, actor="admin") == archive
    for filename, data in payloads.items():
        assert (config.inventory_directory / filename).read_bytes() == data
    assert not folder.exists()
    audits = [entry for entry in users.audit_entries() if entry.action.startswith("client_restored:")]
    assert len(audits) == 1
    detail = json.loads(audits[0].action.split(":", 1)[1])
    assert detail["archive"] == archive
    assert detail["files"] == len(payloads)


def test_restore_records_a_missing_delete_audit_before_its_own(tmp_path):
    config = write_config(tmp_path, inventory=False)
    users = UserStore(config.watch.users_database)
    users.add("admin", password=PASSWORD, is_admin=True, authorization=BOOTSTRAP)
    key, payloads = write_client(config, CLIENT)

    with pytest.raises(Crash):
        delete_client(config, key, CLIENT, users=users, actor="admin",
                      fault=_crash_before_audit)
    assert not any(entry.action.startswith("client_deleted:")
                   for entry in users.audit_entries())
    archive = _only_archive(config)

    assert restore_client(config, archive.name, users=users, actor="admin") == archive.name
    audits = [entry.action for entry in users.audit_entries()
              if entry.action.startswith(("client_deleted:", "client_restored:"))]
    assert [action.split(":", 1)[0] for action in audits] == [
        "client_deleted", "client_restored",
    ]
    deleted = json.loads(audits[0].split(":", 1)[1])
    assert deleted["archive"] == archive.name
    assert deleted["recovered"] is True
    assert sum(entry.action.startswith("client_deleted:")
               for entry in users.audit_entries()) == 1


def test_restore_resumes_after_a_crash_between_link_and_unlink(tmp_path):
    config = write_config(tmp_path, inventory=False)
    users = UserStore(config.watch.users_database)
    users.add("admin", password=PASSWORD, is_admin=True, authorization=BOOTSTRAP)
    key, payloads = write_client(config, CLIENT)
    archive = delete_client(config, key, CLIENT, users=users, actor="admin")
    folder = _archive_folder(config, archive)

    with pytest.raises(Crash):
        restore_client(config, archive, users=users, actor="admin", fault=_crash_after_link)
    restored = [name for name in payloads if (config.inventory_directory / name).exists()]
    assert len(restored) == 1
    filename = restored[0]
    assert (config.inventory_directory / filename).stat().st_nlink == 2
    assert (folder / filename).exists()

    assert restore_client(config, archive, users=users, actor="admin") == archive
    for name, data in payloads.items():
        path = config.inventory_directory / name
        assert path.read_bytes() == data
        assert path.stat().st_nlink == 1
    assert not folder.exists()
    assert sum(entry.action.startswith("client_restored:")
               for entry in users.audit_entries()) == 1


def _crash_after_moves(count):
    seen = 0

    def fault(label):
        nonlocal seen
        if label.startswith("moved:"):
            seen += 1
            if seen == count:
                raise Crash(label)

    return fault


def test_inventory_save_refuses_while_restore_is_unfinished_and_works_after(
        tmp_path):
    config = write_config(tmp_path, inventory=False)
    users = UserStore(config.watch.users_database)
    users.add("admin", password=PASSWORD, is_admin=True, authorization=BOOTSTRAP)
    key, payloads = write_client(config, CLIENT, history=5, sync=0)
    archive = delete_client(config, key, CLIENT, users=users, actor="admin")
    folder = _archive_folder(config, archive)

    # Move the current inventory and all five saved versions back, then stop
    # before the profile. The archive is unfinished but the live files include
    # every original version.
    with pytest.raises(Crash):
        restore_client(config, archive, users=users, actor="admin",
                       fault=_crash_after_moves(6))
    assert (config.inventory_directory / f"{key}.json").exists()
    assert (folder / f"{key}.client").exists()
    _assert_no_loss(config, key, payloads)

    path = config.inventory_directory / f"{key}.json"
    assets = [Asset("new-asset", vendor="Example", product="Widget", version="2",
                    client=CLIENT)]
    with pytest.raises(ConfigurationError, match="A delete or restore of a client is unfinished") as caught:
        publish_managed_inventory(
            config, path, assets,
            expected_revision=hashlib.sha256(path.read_bytes()).hexdigest(),
            users=users, proof=None, mode="replace", client=CLIENT, system=True,
        )
    assert archive in str(caught.value)
    assert "cvebeacon inventory restore-client" in str(caught.value)
    _assert_no_loss(config, key, payloads)

    assert restore_client(config, archive, users=users, actor="admin") == archive
    assert not folder.exists()
    publish_managed_inventory(
        config, path, assets,
        expected_revision=hashlib.sha256(path.read_bytes()).hexdigest(),
        users=users, proof=None, mode="replace", client=CLIENT, system=True,
    )
    assert b"new-asset" in path.read_bytes()


def test_client_profile_create_refuses_while_archive_is_unfinished(deployment):
    config, users, app, browser = deployment
    key, payloads = write_client(config, CLIENT, history=0, sync=0)
    archive = delete_client(config, key, CLIENT, users=users, actor="admin")
    folder = _archive_folder(config, archive)
    with pytest.raises(Crash):
        restore_client(config, archive, users=users, actor="admin",
                       fault=_crash_after_moves(1))
    assert not (config.inventory_directory / f"{key}.client").exists()

    response = browser.post("/watch/clients/add", data={
        "csrf": csrf(browser, "/watch/clients/add"), "name": CLIENT,
        "contact": "private-contact@example.test", "notes": "recreated",
    })
    assert response.status_code == 400
    assert "A delete or restore of a client is unfinished" in response.text
    assert archive in response.text
    assert not (config.inventory_directory / f"{key}.client").exists()
    assert (folder / f"{key}.client").exists()


def test_web_sync_state_save_refuses_while_archive_is_unfinished(deployment):
    config, users, app, browser = deployment
    key, payloads = write_client(config, CLIENT, history=0, sync=0)
    archive = delete_client(config, key, CLIENT, users=users, actor="admin")
    with pytest.raises(Crash):
        restore_client(config, archive, users=users, actor="admin",
                       fault=_crash_after_moves(1))

    session = web_inventory_sync.Session(
        config=config, settings=None, client=CLIENT,
        path=config.inventory_directory / f"{key}.json",
        state_file=web_inventory_sync.state_path(config, CLIENT),
        legacy_path=None, profile={"name": CLIENT}, previous=None, assets=[],
        state=web_inventory_sync._empty_state(CLIENT), evidence=None, proposals={},
        before=b"", now=web_inventory_sync._now(),
    )
    with pytest.raises(ConfigurationError, match="A delete or restore of a client is unfinished") as caught:
        session.save_observations()
    assert archive in str(caught.value)
    assert not session.state_file.exists()


def test_web_sync_mode_refuses_while_archive_is_unfinished(deployment):
    from cvebeacon import web_assets

    config, users, app, browser = deployment
    key, payloads = write_client(config, CLIENT, history=0, sync=0)
    archive = delete_client(config, key, CLIENT, users=users, actor="admin")
    with pytest.raises(Crash):
        restore_client(config, archive, users=users, actor="admin",
                       fault=_crash_after_moves(1))
    allowlist, _ = web_assets.paths(config, CLIENT)
    proof = users.authenticate("manager", PASSWORD)

    with pytest.raises(ConfigurationError, match="A delete or restore of a client is unfinished") as caught:
        web_inventory_sync.save_mode(config, allowlist, CLIENT, "auto", "off", users, proof)
    assert archive in str(caught.value)
    assert not web_inventory_sync.mode_path(allowlist).exists()


def test_web_sync_detection_start_refuses_while_archive_is_unfinished(deployment):
    config, users, app, browser = deployment
    key, payloads = write_client(config, CLIENT, history=0, sync=0)
    archive = delete_client(config, key, CLIENT, users=users, actor="admin")
    with pytest.raises(Crash):
        restore_client(config, archive, users=users, actor="admin",
                       fault=_crash_after_moves(1))

    with pytest.raises(ConfigurationError, match="A delete or restore of a client is unfinished") as caught:
        web_inventory_sync.detection_started(config, CLIENT, "a" * 32)
    assert archive in str(caught.value)
    assert not web_inventory_sync.state_path(config, CLIENT).exists()


def test_restore_retry_syncs_the_live_directory_before_removing_archive_name(
        tmp_path, monkeypatch):
    config = write_config(tmp_path, inventory=False)
    users = UserStore(config.watch.users_database)
    users.add("admin", password=PASSWORD, is_admin=True, authorization=BOOTSTRAP)
    key, payloads = write_client(config, CLIENT)
    archive = delete_client(config, key, CLIENT, users=users, actor="admin")
    folder = _archive_folder(config, archive)

    with pytest.raises(Crash):
        restore_client(config, archive, users=users, actor="admin", fault=_crash_after_link)
    linked = [name for name in payloads if (config.inventory_directory / name).exists()]
    assert len(linked) == 1

    real_sync = client_archive.sync_directory
    syncs = []

    def fail_destination(path):
        if path == config.inventory_directory:
            syncs.append(path)
            if ((folder / linked[0]).exists()
                    and (config.inventory_directory / linked[0]).exists()):
                raise OSError(errno.EIO, "synthetic destination sync failure")
        return real_sync(path)

    monkeypatch.setattr(client_archive, "sync_directory", fail_destination)
    with pytest.raises(OSError, match="destination sync"):
        restore_client(config, archive, users=users, actor="admin")
    assert syncs == [config.inventory_directory]
    assert (folder / linked[0]).exists()
    assert (config.inventory_directory / linked[0]).exists()

    monkeypatch.setattr(client_archive, "sync_directory", real_sync)
    assert restore_client(config, archive, users=users, actor="admin") == archive
    for name, data in payloads.items():
        path = config.inventory_directory / name
        assert path.read_bytes() == data
        assert path.stat().st_nlink == 1


def test_delete_refuses_after_a_crash_between_restore_link_and_unlink(tmp_path):
    config = write_config(tmp_path, inventory=False)
    users = UserStore(config.watch.users_database)
    users.add("admin", password=PASSWORD, is_admin=True, authorization=BOOTSTRAP)
    key, payloads = write_client(config, CLIENT)
    archive = delete_client(config, key, CLIENT, users=users, actor="admin")
    folder = _archive_folder(config, archive)

    with pytest.raises(Crash):
        restore_client(config, archive, users=users, actor="admin", fault=_crash_after_link)
    linked = [name for name in payloads if (config.inventory_directory / name).exists()]
    assert len(linked) == 1
    assert (config.inventory_directory / linked[0]).stat().st_nlink == 2

    with pytest.raises(ConfigurationError, match="restore of a client is unfinished") as caught:
        delete_client(config, key, CLIENT, users=users, actor="admin")
    assert archive in str(caught.value)
    assert [entry.name for entry in _archives(config)] == [archive]
    assert sorted(
        path.name for path in config.inventory_directory.iterdir()
        if path.name != ARCHIVE_DIRECTORY
    ) == linked
    for filename, data in payloads.items():
        assert (folder / filename).read_bytes() == data

    assert restore_client(config, archive, users=users, actor="admin") == archive
    for name, data in payloads.items():
        path = config.inventory_directory / name
        assert path.read_bytes() == data
        assert path.stat().st_nlink == 1


def test_list_archives_reports_unfinished_after_link_before_unlink_crash(tmp_path):
    config = write_config(tmp_path, inventory=False)
    users = UserStore(config.watch.users_database)
    users.add("admin", password=PASSWORD, is_admin=True, authorization=BOOTSTRAP)
    key, _ = write_client(config, CLIENT)
    archive = delete_client(config, key, CLIENT, users=users, actor="admin")

    with pytest.raises(Crash):
        restore_client(config, archive, users=users, actor="admin", fault=_crash_after_link)

    assert _only_archive(config).state == "unfinished"
    assert unfinished_archives(config.inventory_directory) == (archive,)


def test_restore_refuses_an_archived_file_with_an_extra_hard_link(tmp_path):
    config = write_config(tmp_path, inventory=False)
    users = UserStore(config.watch.users_database)
    users.add("admin", password=PASSWORD, is_admin=True, authorization=BOOTSTRAP)
    key, payloads = write_client(config, CLIENT)
    archive = delete_client(config, key, CLIENT, users=users, actor="admin")
    folder = _archive_folder(config, archive)
    source = folder / f"{key}.json"
    os.link(source, tmp_path / "outside-archive.json")

    with pytest.raises(ArchiveConflict) as caught:
        restore_client(config, archive, users=users, actor="admin")
    message = str(caught.value)
    assert str(source) in message
    assert "has extra hard links" in message
    assert f"restore-client {archive}" in message
    for filename, data in payloads.items():
        assert (folder / filename).read_bytes() == data
        assert not (config.inventory_directory / filename).exists()
    assert not any(entry.action.startswith("client_restored:") for entry in users.audit_entries())


def test_restore_reports_an_existing_destination_before_extra_links(tmp_path):
    config = write_config(tmp_path, inventory=False)
    users = UserStore(config.watch.users_database)
    users.add("admin", password=PASSWORD, is_admin=True, authorization=BOOTSTRAP)
    key, payloads = write_client(config, CLIENT)
    archive = delete_client(config, key, CLIENT, users=users, actor="admin")
    folder = _archive_folder(config, archive)
    target = config.inventory_directory / f"{key}.json"
    _write(config.inventory_directory, target.name, b"NEW-CONTENT")
    os.link(target, tmp_path / "outside-target.json")

    with pytest.raises(ArchiveConflict) as caught:
        restore_client(config, archive, users=users, actor="admin")
    message = str(caught.value)
    assert str(target) in message
    assert "already exists" in message
    assert "extra hard links" not in message
    assert f"restore-client {archive}" in message
    assert target.read_bytes() == b"NEW-CONTENT"
    for filename, data in payloads.items():
        assert (folder / filename).read_bytes() == data


def test_restore_refuses_a_half_linked_file_with_an_extra_link(tmp_path):
    config = write_config(tmp_path, inventory=False)
    users = UserStore(config.watch.users_database)
    users.add("admin", password=PASSWORD, is_admin=True, authorization=BOOTSTRAP)
    key, payloads = write_client(config, CLIENT)
    archive = delete_client(config, key, CLIENT, users=users, actor="admin")
    folder = _archive_folder(config, archive)

    with pytest.raises(Crash):
        restore_client(config, archive, users=users, actor="admin", fault=_crash_after_link)
    linked = [name for name in payloads if (config.inventory_directory / name).exists()]
    assert len(linked) == 1
    source = folder / linked[0]
    os.link(config.inventory_directory / linked[0], tmp_path / "third-link.json")

    with pytest.raises(ArchiveConflict) as caught:
        restore_client(config, archive, users=users, actor="admin")
    message = str(caught.value)
    assert str(source) in message
    assert "has extra hard links" in message
    assert f"restore-client {archive}" in message
    for filename, data in payloads.items():
        assert (folder / filename).read_bytes() == data


def test_restore_refuses_a_public_inventory_directory(tmp_path):
    config = write_config(tmp_path, inventory=False)
    users = UserStore(config.watch.users_database)
    users.add("admin", password=PASSWORD, is_admin=True, authorization=BOOTSTRAP)
    key, payloads = write_client(config, CLIENT)
    archive = delete_client(config, key, CLIENT, users=users, actor="admin")
    folder = _archive_folder(config, archive)
    with shared_parent(config.inventory_directory, 0o777):
        with pytest.raises(StateError, match="owner-only"):
            restore_client(config, archive, users=users, actor="admin")
    for filename, data in payloads.items():
        assert (folder / filename).read_bytes() == data
        assert not (config.inventory_directory / filename).exists()


def test_restore_finishes_after_the_manifest_was_already_removed(deployment):
    config, users, _, browser = deployment
    key, payloads = write_client(config, CLIENT)
    archive = delete_client(config, key, CLIENT, users=users, actor="admin")
    folder = _archive_folder(config, archive)

    def interrupt(label):
        if label == "after-manifest-removal":
            raise Crash(label)

    with pytest.raises(Crash):
        restore_client(config, archive, users=users, actor="admin", fault=interrupt)
    assert all((config.inventory_directory / name).read_bytes() == data
               for name, data in payloads.items())
    assert folder.exists()
    assert tuple(folder.iterdir()) == ()
    command = f"cvebeacon inventory restore-client {archive}"
    assert command in client_archive.archive_warning(client_archive.blocking_archive(config))
    for path in (REMOVED, f"{REMOVED}/{archive}"):
        page = browser.get(path).text
        assert command in page and "Invalid archive" not in page

    assert restore_client(config, archive, users=users, actor="admin") is None
    assert not folder.exists()
    assert sum(entry.action.startswith("client_restored:") for entry in users.audit_entries()) == 1


def test_restore_refuses_unexpected_files_before_moving_anything(tmp_path):
    config = write_config(tmp_path, inventory=False)
    users = UserStore(config.watch.users_database)
    users.add("admin", password=PASSWORD, is_admin=True, authorization=BOOTSTRAP)
    key, payloads = write_client(config, CLIENT)
    archive = delete_client(config, key, CLIENT, users=users, actor="admin")
    folder = _archive_folder(config, archive)
    _write(folder, "leftover.tmp", b"STRAY")

    with pytest.raises(StateError) as caught:
        restore_client(config, archive, users=users, actor="admin")
    message = str(caught.value)
    assert "inspect" in message.lower() and "restore-client" not in message
    assert cli.main(["--config", str(config.config_path), "inventory", "restore-client", archive]) == 2
    for filename, data in payloads.items():
        assert (folder / filename).read_bytes() == data
        assert not (config.inventory_directory / filename).exists()
    assert (folder / "manifest.json").exists()
    assert not any(a.action.startswith("client_restored:") for a in users.audit_entries())
    assert (folder / "leftover.tmp").read_bytes() == b"STRAY"
    assert [(entry.name, entry.state) for entry in _archives(config)] == [
        (archive, "invalid"),
    ]

    key, _ = write_client(config, CLIENT, current=False, history=0, sync=0)
    with pytest.raises(ConfigurationError, match="[Ii]nspect") as caught:
        delete_client(config, key, CLIENT, users=users, actor="admin")
    assert archive in str(caught.value) and "restore-client" not in str(caught.value)
    (config.inventory_directory / f"{key}.client").unlink()

    (folder / "leftover.tmp").unlink()
    assert restore_client(config, archive) == archive
    second = delete_client(config, key, CLIENT, users=users, actor="admin")
    for filename, data in payloads.items():
        assert (_archive_folder(config, second) / filename).read_bytes() == data
    assert sum(entry.action.startswith("client_deleted:")
               for entry in users.audit_entries()) == 2
    assert sum(entry.action.startswith("client_restored:")
               for entry in users.audit_entries()) == 1


def test_list_archives_marks_a_symlinked_member_invalid_and_restore_refuses(tmp_path):
    config = write_config(tmp_path, inventory=False)
    users = UserStore(config.watch.users_database)
    users.add("admin", password=PASSWORD, is_admin=True, authorization=BOOTSTRAP)
    key, payloads = write_client(config, CLIENT)
    archive = delete_client(config, key, CLIENT, users=users, actor="admin")
    folder = _archive_folder(config, archive)
    outside = tmp_path / "outside.json"
    outside.write_bytes(b"OUTSIDE")
    member = folder / f"{key}.json"
    member.unlink()
    member.symlink_to(outside)

    entry = _only_archive(config)
    assert entry.state == "invalid"
    with pytest.raises(ConfigurationError, match="regular file"):
        restore_client(config, archive, users=users, actor="admin")
    assert outside.read_bytes() == b"OUTSIDE"
    assert not (config.inventory_directory / f"{key}.json").exists()


def test_unfinished_archives_refuses_a_symlinked_inventory_directory(tmp_path):
    config = write_config(tmp_path, inventory=False)
    key = managed_client_key(CLIENT)
    outside = tmp_path / "outside"
    folder = outside / ARCHIVE_DIRECTORY / f"{key}-20260101T120000000000Z"
    private_directory(folder, owner_only=True)
    manifest = {
        "version": 1, "client_key": key, "client": CLIENT,
        "created_at": "2026-01-01T12:00:00+00:00", "created_by": "admin",
        "files": [f"{key}.json"],
    }
    (folder / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8", newline="\n")
    (folder / f"{key}.json").write_bytes(b"ARCHIVED")
    config.inventory_directory.symlink_to(outside, target_is_directory=True)

    with pytest.raises(StateError, match=DIRECTORY_LINK_ERROR):
        unfinished_archives(config.inventory_directory)


def test_list_archives_refuses_a_symlinked_inventory_directory(tmp_path):
    config = write_config(tmp_path, inventory=False)
    users = UserStore(config.watch.users_database)
    users.add("admin", password=PASSWORD, is_admin=True, authorization=BOOTSTRAP)
    key, payloads = write_client(config, CLIENT)
    delete_client(config, key, CLIENT, users=users, actor="admin")
    real = tmp_path / "real-inventories"
    config.inventory_directory.rename(real)
    config.inventory_directory.symlink_to(real, target_is_directory=True)

    with pytest.raises(StateError, match=DIRECTORY_LINK_ERROR):
        list_archives(config)


@pytest.mark.skipif(os.name != "nt", reason="junction creation needs Windows")
def test_list_archives_refuses_a_junction_archive_root(tmp_path):
    import subprocess

    config = write_config(tmp_path, inventory=False)
    users = UserStore(config.watch.users_database)
    users.add("admin", password=PASSWORD, is_admin=True, authorization=BOOTSTRAP)
    key, payloads = write_client(config, CLIENT)
    delete_client(config, key, CLIENT, users=users, actor="admin")
    root = config.inventory_directory / ARCHIVE_DIRECTORY
    outside = tmp_path / "outside-archive"
    root.rename(outside)
    result = subprocess.run(
        [os.environ.get("COMSPEC", "cmd.exe"), "/c", "mklink", "/J", str(root), str(outside)],
        capture_output=True, text=True,
    )
    assert result.returncode == 0, result.stderr

    with pytest.raises(StateError, match="symbolic link|link"):
        list_archives(config)


def test_restore_refuses_a_symlinked_archive_directory_and_keeps_external_files(tmp_path):
    config = write_config(tmp_path, inventory=False)
    users = UserStore(config.watch.users_database)
    users.add("admin", password=PASSWORD, is_admin=True, authorization=BOOTSTRAP)
    key, _ = write_client(config, CLIENT)
    outside = tmp_path / "outside"
    private_directory(outside, owner_only=True)
    name = f"{key}-20260101T120000000000Z"
    external = outside / name
    private_directory(external, owner_only=True)
    (config.inventory_directory / ARCHIVE_DIRECTORY).symlink_to(
        outside, target_is_directory=True,
    )

    with pytest.raises(ConfigurationError, match="not found"):
        restore_client(config, name, users=users, actor="admin")
    assert external.is_dir()
    assert tuple(external.iterdir()) == ()


def test_restore_refuses_when_the_configured_inventory_is_an_archived_file(tmp_path):
    config = write_config(tmp_path, inventory=True)
    users = UserStore(config.watch.users_database)
    users.add("admin", password=PASSWORD, is_admin=True, authorization=BOOTSTRAP)
    key, payloads = write_client(config, CLIENT)
    archive = delete_client(config, key, CLIENT, users=users, actor="admin")
    folder = _archive_folder(config, archive)
    configured = replace(
        config, inventory=replace(config.inventory, path=folder / f"{key}.json"),
    )

    with pytest.raises(ConfigurationError, match="configured inventory file is inside this client archive"):
        restore_client(configured, archive, users=users, actor="admin")
    for filename, data in payloads.items():
        assert (folder / filename).read_bytes() == data
        assert not (config.inventory_directory / filename).exists()


def test_restore_refuses_existing_destination_without_changing_anything(tmp_path):
    config = write_config(tmp_path, inventory=False)
    users = UserStore(config.watch.users_database)
    users.add("admin", password=PASSWORD, is_admin=True, authorization=BOOTSTRAP)
    key, payloads = write_client(config, CLIENT)
    archive = delete_client(config, key, CLIENT, users=users, actor="admin")
    folder = _archive_folder(config, archive)
    current = f"{key}.json"
    _write(config.inventory_directory, current, b"NEW-CONTENT")

    with pytest.raises(ArchiveConflict):
        restore_client(config, archive, users=users, actor="admin")
    assert (config.inventory_directory / current).read_bytes() == b"NEW-CONTENT"
    for filename, data in payloads.items():
        assert (folder / filename).read_bytes() == data
    assert not any(entry.action.startswith("client_restored:") for entry in users.audit_entries())


def test_restore_refuses_a_new_client_with_the_same_key(tmp_path):
    config = write_config(tmp_path, inventory=False)
    users = UserStore(config.watch.users_database)
    users.add("admin", password=PASSWORD, is_admin=True, authorization=BOOTSTRAP)
    key, payloads = write_client(config, CLIENT, profile=False)
    archive = delete_client(config, key, CLIENT, users=users, actor="admin")
    folder = _archive_folder(config, archive)
    _write(config.inventory_directory, f"{key}.client", _profile(CLIENT, notes="new client"))

    with pytest.raises(ArchiveConflict, match="same key"):
        restore_client(config, archive, users=users, actor="admin")
    for filename, data in payloads.items():
        assert (folder / filename).read_bytes() == data
        assert not (config.inventory_directory / filename).exists()


@pytest.mark.parametrize("suffix", [
    ".20260201T120000000000Z.json",
    f".{'b' * 64}.web-sync",
])
def test_restore_refuses_other_managed_files_for_the_same_key(tmp_path, suffix):
    config = write_config(tmp_path, inventory=False)
    users = UserStore(config.watch.users_database)
    users.add("admin", password=PASSWORD, is_admin=True, authorization=BOOTSTRAP)
    key, payloads = write_client(config, CLIENT)
    archive = delete_client(config, key, CLIENT, users=users, actor="admin")
    folder = _archive_folder(config, archive)
    extra = f"{key}{suffix}"
    _write(config.inventory_directory, extra, b"EXTRA")

    with pytest.raises(ArchiveConflict, match="same key"):
        restore_client(config, archive, users=users, actor="admin")
    assert (config.inventory_directory / extra).read_bytes() == b"EXTRA"
    for filename, data in payloads.items():
        assert (folder / filename).read_bytes() == data
        assert not (config.inventory_directory / filename).exists()


def test_restore_never_replaces_a_file_created_after_preflight(tmp_path):
    config = write_config(tmp_path, inventory=False)
    users = UserStore(config.watch.users_database)
    users.add("admin", password=PASSWORD, is_admin=True, authorization=BOOTSTRAP)
    key, payloads = write_client(config, CLIENT)
    archive = delete_client(config, key, CLIENT, users=users, actor="admin")
    folder = _archive_folder(config, archive)

    second = sorted(payloads)[1]

    def create_destination(label):
        if label == f"before:{second}":
            _write(config.inventory_directory, second, b"INTERVENING")

    with pytest.raises(ArchiveConflict):
        restore_client(config, archive, users=users, actor="admin", fault=create_destination)
    assert (config.inventory_directory / second).read_bytes() == b"INTERVENING"
    assert (folder / second).read_bytes() == payloads[second]

    (config.inventory_directory / second).unlink()
    assert restore_client(config, archive, users=users, actor="admin") == archive
    for filename, data in payloads.items():
        assert (config.inventory_directory / filename).read_bytes() == data


def test_client_name_variants_use_the_same_key(tmp_path):
    config = write_config(tmp_path, inventory=False)
    users = UserStore(config.watch.users_database)
    users.add("admin", password=PASSWORD, is_admin=True, authorization=BOOTSTRAP)
    name = "Caf\u00e9"
    variant = "Cafe\u0301"
    assert managed_client_key(name) == managed_client_key(variant)
    key, payloads = write_client(config, name)
    archive = delete_client(config, key, variant, users=users, actor="admin")
    manifest = _manifest(config, archive)
    assert manifest["client"] == name
    assert set(manifest["files"]) == set(payloads)
    assert (config.inventory_directory / f"{key}.json").exists() is False


def test_long_non_bmp_client_name_is_audited_on_delete_and_restore(tmp_path):
    config = write_config(tmp_path, inventory=False)
    users = UserStore(config.watch.users_database)
    users.add("admin", password=PASSWORD, is_admin=True, authorization=BOOTSTRAP)
    name = "\U0001f3e2" * 120
    key, payloads = write_client(config, name)

    archive = delete_client(config, key, name, users=users, actor="admin")
    deleted = [entry.action for entry in users.audit_entries()
               if entry.action.startswith("client_deleted:")]
    assert len(deleted) == 1
    detail = json.loads(deleted[0].split(":", 1)[1])
    assert detail["client"] == name
    assert detail["files"] == len(payloads)

    assert restore_client(config, archive, users=users, actor="admin") == archive
    restored = [entry.action for entry in users.audit_entries()
                if entry.action.startswith("client_restored:")]
    assert len(restored) == 1
    detail = json.loads(restored[0].split(":", 1)[1])
    assert detail["client"] == name
    assert detail["files"] == len(payloads)


def test_manifest_limits_admit_every_allowed_file_count():
    key = "a" * 64
    files = [f"{key}.{index:064x}.web-sync" for index in range(MAX_FILES)]
    manifest = {
        "version": 1,
        "client_key": key,
        "client": "\U0001f3e2" * 120,
        "created_at": "2026-01-01T00:00:00+00:00",
        "created_by": "a" * 120,
        "files": files,
    }
    encoded = json.dumps(manifest, ensure_ascii=True, separators=(",", ":")) + "\n"
    assert len(encoded.encode("utf-8")) <= MAX_MANIFEST_BYTES


def test_delete_refuses_a_client_over_the_manifest_file_limit_and_moves_nothing(
        tmp_path, monkeypatch):
    config = write_config(tmp_path, inventory=False)
    users = UserStore(config.watch.users_database)
    users.add("admin", password=PASSWORD, is_admin=True, authorization=BOOTSTRAP)
    key, payloads = write_client(config, CLIENT)
    monkeypatch.setattr(client_archive, "MAX_FILES", len(payloads) - 1)

    with pytest.raises(ConfigurationError, match="too many"):
        delete_client(config, key, CLIENT, users=users, actor="admin")
    assert all((config.inventory_directory / name).exists() for name in payloads)
    root = config.inventory_directory / ARCHIVE_DIRECTORY
    assert not root.exists() or tuple(root.iterdir()) == ()

    monkeypatch.setattr(client_archive, "MAX_FILES", len(payloads))
    archive = delete_client(config, key, CLIENT, users=users, actor="admin")
    assert _only_archive(config).name == archive
    assert client_file_names(config.inventory_directory, key) == ()


def test_write_manifest_refuses_an_encoded_manifest_over_the_size_limit(
        tmp_path, monkeypatch):
    folder = tmp_path / "archive"
    private_directory(folder, owner_only=True)
    manifest = {
        "version": 1,
        "client_key": "a" * 64,
        "client": CLIENT,
        "created_at": "2026-01-01T00:00:00+00:00",
        "created_by": "admin",
        "files": [f"{'a' * 64}.json"],
    }
    encoded = json.dumps(manifest, ensure_ascii=True, separators=(",", ":")) + "\n"
    monkeypatch.setattr(client_archive, "MAX_MANIFEST_BYTES", len(encoded) - 1)

    with pytest.raises(ConfigurationError, match="too large"):
        client_archive._write_manifest(folder, manifest)
    assert tuple(folder.iterdir()) == ()

    monkeypatch.setattr(client_archive, "MAX_MANIFEST_BYTES", len(encoded))
    client_archive._write_manifest(folder, manifest)
    assert (folder / "manifest.json").read_bytes() == encoded.encode("utf-8")


def test_deeply_nested_manifest_is_invalid_and_refused(tmp_path):
    config = write_config(tmp_path, inventory=False)
    users = UserStore(config.watch.users_database)
    users.add("admin", password=PASSWORD, is_admin=True, authorization=BOOTSTRAP)
    key, payloads = write_client(config, CLIENT)
    archive = delete_client(config, key, CLIENT, users=users, actor="admin")
    folder = _archive_folder(config, archive)
    _write(folder, "manifest.json", b"[" * 30_000 + b"]" * 30_000)

    entries = _archives(config)
    assert len(entries) == 1
    assert entries[0].name == archive
    assert entries[0].state == "invalid"

    with pytest.raises(ConfigurationError, match="no managed inventory files"):
        delete_client(config, key, CLIENT, users=users, actor="admin")
    with pytest.raises(StateError, match="manifest is invalid"):
        restore_client(config, archive, users=users, actor="admin")
    assert folder.exists()
    for filename, data in payloads.items():
        assert (folder / filename).read_bytes() == data


def test_archive_directory_is_ignored_by_managed_storage(tmp_path):
    config = write_config(tmp_path, inventory=False)
    key, payloads = write_client(config, CLIENT)
    archive_root = config.inventory_directory / ARCHIVE_DIRECTORY
    private_directory(archive_root, owner_only=True)
    folder = archive_root / f"{key}-20260101T120000000000Z"
    private_directory(folder, owner_only=True)
    (folder / "manifest.json").write_text(json.dumps({
        "version": 1, "client_key": key, "client": CLIENT,
        "created_at": "2026-01-01T12:00:00+00:00", "created_by": "admin",
        "files": [f"{key}.json"],
    }), encoding="utf-8")
    (folder / f"{key}.json").write_bytes(b"ARCHIVED")

    assert is_managed_storage_name(ARCHIVE_DIRECTORY) is False
    assert is_managed_storage_name(ARCHIVE_DIRECTORY, ignore_case=True) is False
    assert set(path.name for path in inventory_files(config.inventory_directory)) == {f"{key}.json"}
    assert [profile["name"] for profile in profiles(config.inventory_directory)] == [CLIENT]
    loaded = load_inventory(config.effective_inventory)
    assert [asset.asset_id for asset in loaded] == [f"asset-{key[:12]}"]
    assert {path.name for path in config.inventory_directory.iterdir()} >= {ARCHIVE_DIRECTORY}


@pytest.mark.parametrize("draft", [False, True])
def test_cli_clears_an_empty_archive_without_claiming_a_restore(deployment, capsys, draft):
    config, users, _, _ = deployment
    folder = _archive_folder(config, f"{managed_client_key(CLIENT)}-20260101T120000000000Z")
    private_directory(folder, owner_only=True)
    if draft:
        _write(folder, ".manifest-0123456789abcdef.tmp", b'{"version":1,')
    assert cli.main(["--config", str(config.config_path), "inventory", "restore-client", folder.name]) == 0
    output = capsys.readouterr().out.lower()
    assert "cleared empty folder" in output and "nothing was restored" in output
    assert not folder.exists() and not any(a.action.startswith("client_restor") for a in users.audit_entries())


def test_cli_lists_and_restores_an_archive(tmp_path, capsys):
    config = write_config(tmp_path, inventory=False)
    users = UserStore(config.watch.users_database)
    users.add("admin", password=PASSWORD, is_admin=True, authorization=BOOTSTRAP)
    key, payloads = write_client(config, CLIENT)

    with pytest.raises(Crash):
        delete_client(config, key, CLIENT, users=users, actor="admin", fault=_crash_after_manifest)
    archive = _only_archive(config)
    assert cli.main(["--config", str(config.config_path), "inventory", "archives"]) == 0
    output = capsys.readouterr().out
    assert archive.name in output
    assert CLIENT in output
    assert "unfinished" in output

    assert cli.main([
        "--config", str(config.config_path), "inventory", "restore-client", archive.name,
    ]) == 0
    assert "restored" in capsys.readouterr().out
    for filename, data in payloads.items():
        assert (config.inventory_directory / filename).read_bytes() == data
    assert not _archive_folder(config, archive.name).exists()
    assert cli.main(["--config", str(config.config_path), "inventory", "archives"]) == 0
    assert "no archives" in capsys.readouterr().out


@pytest.mark.parametrize("command", ["archives", "restore-client"])
def test_cli_archive_commands_load_a_watch_off_state_only_config(tmp_path, capsys, command):
    config = write_config(tmp_path, inventory=False)
    users = UserStore(config.watch.users_database)
    users.add("admin", password=PASSWORD, is_admin=True, authorization=BOOTSTRAP)
    key, payloads = write_client(config, CLIENT)
    archive = delete_client(config, key, CLIENT, users=users, actor="admin")
    text = config.config_path.read_text(encoding="utf-8")
    config.config_path.write_text(
        text.replace("[watch]\nenabled = true", "[watch]\nenabled = false"),
        encoding="utf-8", newline="\n",
    )
    with pytest.raises(ConfigurationError, match="inventory.path is required"):
        load_config(config.config_path)

    arguments = ["--config", str(config.config_path), "inventory", command]
    if command == "restore-client":
        arguments.append(archive)
    assert cli.main(arguments) == 0
    output = capsys.readouterr().out
    if command == "archives":
        assert archive in output
    else:
        assert "restored" in output
        for filename, data in payloads.items():
            assert (config.inventory_directory / filename).read_bytes() == data


def test_cli_restore_refuses_an_existing_file(tmp_path, capsys):
    config = write_config(tmp_path, inventory=False)
    users = UserStore(config.watch.users_database)
    users.add("admin", password=PASSWORD, is_admin=True, authorization=BOOTSTRAP)
    key, payloads = write_client(config, CLIENT)
    archive = delete_client(config, key, CLIENT, users=users, actor="admin")
    assert cli.main(["--config", str(config.config_path), "inventory", "archives"]) == 0
    output = capsys.readouterr().out
    assert "complete" in output
    _write(config.inventory_directory, f"{key}.json", b"NEW-CONTENT")

    assert cli.main([
        "--config", str(config.config_path), "inventory", "restore-client", archive,
    ]) == 2
    assert "already exists" in capsys.readouterr().err
    assert (config.inventory_directory / f"{key}.json").read_bytes() == b"NEW-CONTENT"
    assert _archive_folder(config, archive).exists()


REMOVED = "/watch/clients/removed"
RESTORE = REMOVED + "/restore"


def removed(config, users, name=CLIENT, **options):
    key, _ = write_client(config, name, **options)
    return delete_client(config, key, name, users=users, actor="admin")


def restore_form(browser, archive, name=CLIENT):
    page = browser.get(f"{REMOVED}/{archive}")
    assert page.status_code == 200
    assert "private-notes-marker" not in page.text and "private-contact" not in page.text
    return {"confirm_name": name, **{
        field: re.search(fr'name="{field}" value="([^"]+)"', page.text)[1]
        for field in ("token", "csrf")
    }}


def continue_with_removed_name(browser, warning, archive):
    assert warning.status_code == 409
    assert "A removed client has this name" in warning.text and "Continue" in warning.text
    assert f'href="{REMOVED}/{archive}"' in warning.text
    assert "private-notes-marker" not in warning.text and "private-contact" not in warning.text
    form, = [f for f in re.findall(r"<form .*?</form>", warning.text, re.S) if "Continue" in f]
    action = unescape(re.search(r'action="([^"]+)"', form)[1])
    fields = MultiDict((unescape(k), unescape(v)) for k, v in
                       re.findall(r'<input type="hidden" name="([^"]+)" value="([^"]*)"', form))
    encoding = "multipart/form-data" if 'enctype="multipart/form-data"' in form else None
    return browser.post(urljoin(warning.request.url, action), data=fields, content_type=encoding)


def recreate_client(browser, archive):
    url = "/watch/clients/add"
    warning = browser.post(url, data={"csrf": csrf(browser, url), "name": CLIENT, "notes": "new"})
    assert continue_with_removed_name(browser, warning, archive).status_code == 303


def test_add_client_confirms_the_latest_removed_name(deployment):
    config, users, _, browser = deployment
    older, newer = sorted(removed(config, users) for _ in range(2))
    url = "/watch/clients/add"
    data = {"csrf": csrf(browser, url), "name": "  ＥXAMPLE CLIENT  ", "notes": 'new & "different"'}
    warning = browser.post(url, data=data, query_string={"reuse_archive": older})
    assert not profiles(config.inventory_directory)
    assert not any(a.action.startswith("client_added:") for a in users.audit_entries())
    assert continue_with_removed_name(browser, warning, newer).status_code == 303
    profile, = profiles(config.inventory_directory)
    assert profile["name"] == "EXAMPLE CLIENT" and profile["notes"] == data["notes"]
    assert len(list_archives(config)) == 2


@pytest.mark.parametrize("paste", [False, True])
def test_upload_confirms_removed_name_before_first_save(deployment, paste):
    from test_dashboard_inventory import general_paste, general_submit, general_upload

    config, users, _, browser = deployment
    rows = "asset_id,vendor,product,version\nnew,Example,Widget,1\n"
    archive = removed(config, users)
    preview = (general_paste(browser, rows, new_client=CLIENT.lower()) if paste
               else general_upload(browser, rows.encode(), new_client=CLIENT.lower()))
    warning = general_submit(browser, preview)
    assert not client_file_names(config.inventory_directory, managed_client_key(CLIENT))
    assert continue_with_removed_name(browser, warning, archive).status_code == 303
    assert load_inventory(config.effective_inventory)[0].asset_id == "new"
    again = general_paste(browser, rows.replace("new,", "another,"), client=CLIENT.lower())
    assert general_submit(browser, again).status_code == 303


@pytest.mark.parametrize("draft", [False, True])
@pytest.mark.parametrize("operation", ["restore", "save"])
def test_dashboard_writes_beside_unpublished_archive(deployment, draft, operation):
    from test_dashboard_inventory import general_paste, general_submit

    config, users, _, browser = deployment
    key = managed_client_key(CLIENT)
    if operation == "restore":
        archive = removed(config, users)
        form = restore_form(browser, archive)
    folder = _archive_folder(config, f"{key}-20260101T120000000000Z")
    private_directory(folder, owner_only=True)
    if draft:
        _write(folder, ".manifest-0123456789abcdef.tmp", b'{"version":1,')
    if operation == "restore":
        response = browser.post(RESTORE, data=form)
    else:
        rows = "asset_id,vendor,product,version\nnew,Example,Widget,1\n"
        response = general_submit(browser, general_paste(browser, rows, new_client=CLIENT))
    assert response.status_code == 303
    assert (config.inventory_directory / f"{key}.json").is_file()
    assert [p.read_bytes() for p in folder.iterdir()] == ([b'{"version":1,'] if draft else [])


@pytest.mark.parametrize("route", ["dashboard", "retry", "cli"])
def test_restoring_a_client_reopens_only_its_findings(deployment, monkeypatch, route):
    from test_dashboard_decisions import CVE, NOTE, URL, form, observation

    config, users, app, manager = deployment
    monkeypatch.setattr("cvebeacon.dashboard_setup.schedule_scan_state", lambda config: "none")
    admin = app.test_client()
    login(admin, "admin")
    key, _ = write_client(config, CLIENT, sync=0)
    write_client(config, OTHER, sync=0)
    assets = {asset.client: asset for asset in load_inventory(config.effective_inventory)}
    example = observation()
    results = [replace(example, asset=asset, findings=(replace(example.findings[0], asset=asset),))
               for asset in assets.values()]
    store = StateStore(config.database_path)
    store.record_scan(results)

    def decision(name):
        return admin.get("/findings/dismissal", query_string={"asset": assets[name].asset_id, "advisory": CVE})

    for name in (CLIENT, OTHER):
        data = form(decision(name))
        page = admin.post(URL, data=dict(data, reason="Risk accepted", note=NOTE))
        assert admin.post(URL, data=form(page, "confirm")).status_code == 303
    assert "2 dismissed findings" in admin.get("/").text
    before = store.latest_findings()
    archive = delete_client(config, key, CLIENT, users=users, actor="manager")
    if route == "dashboard":
        assert manager.post(RESTORE, data=restore_form(manager, archive)).status_code == 303
    else:
        if route == "retry":
            with pytest.raises(Crash):
                restore_client(config, archive, fault=_crash_after_link)
        assert cli.main(["--config", str(config.config_path), "inventory", "restore-client", archive]) == 0
    assert "Dismissed by admin" not in decision(CLIENT).text
    assert "client or backup was restored" in decision(CLIENT).text
    assert 'value="preview"' not in decision(CLIENT).text
    assert "Dismissed by admin" in decision(OTHER).text
    assert "1 dismissed finding" in admin.get("/").text
    assert store.latest_findings() == before and not store.record_scan(results)[1]
    assert "Dismissed by admin" not in decision(CLIENT).text
    assert 'value="preview"' in decision(CLIENT).text and "Dismissed by admin" in decision(OTHER).text
    audit = admin.get("/audit").text
    assert all(label in audit for label in ("Finding dismissed", "Client removed", "Client restore started",
                                            "Client restored"))
    assert "Private" not in audit and users.verify_audit() is None
    roles = admin.get("/roles").text
    assert "Restoring a client with View and Manage inventory ends its dismissals" in roles
    assert "View and either Dismiss findings or View audit" in roles


def test_restore_rechecks_inventory_after_settings_confirmation(deployment, monkeypatch):
    from test_dashboard_config import confirm, preview

    config, users, app, browser = deployment
    config.config_path.chmod(0o644)
    archive = removed(config, users)
    form = restore_form(browser, archive)
    key = managed_client_key(CLIENT)
    shared = config.config_path.parent / "shared.csv"
    shared.write_text(f"asset_id,vendor,product,version\nASSET-{key[:12]},Example,Widget,1\n",
                      encoding="utf-8", newline="\n")
    admin = app.test_client()
    login(admin)
    change = preview(admin, "inventory", g0_path=shared.name)
    check = client_archive._check_current

    def save_between_check_and_move(*args, **kwargs):
        check(*args, **kwargs)
        assert confirm(admin, change, "inventory").status_code == 303
        assert load_config(config.config_path).inventory.path == shared

    monkeypatch.setattr(client_archive, "_check_current", save_between_check_and_move)
    response = browser.post(RESTORE, data=form)
    assert response.status_code == 409 and "settings" in response.text
    assert not client_file_names(config.inventory_directory, key)
    assert _only_archive(config).state == "complete"


@pytest.mark.parametrize("change", ['[inventory]\nmanaged = false', '[inventory]\nweb_snapshots = true',
                                    'invalid', 'database = "elsewhere.db"', '[inventory]\npath = 1'])
def test_restore_refuses_changed_or_unreadable_configuration(deployment, change):
    config, users, _, browser = deployment
    archive = removed(config, users)
    form = restore_form(browser, archive)
    path = config.config_path
    text = path.read_text(encoding="utf-8")
    text = (text.replace('database = "state.db"', change) if change.startswith("database")
            else text + "\n" + change + "\n")
    path.write_text(text, encoding="utf-8", newline="\n")
    assert browser.post(RESTORE, data=form).status_code == 409
    assert _only_archive(config).state == "complete"


@pytest.mark.parametrize("current", [True, False])
def test_recreated_client_is_not_a_restore_retry(deployment, current):
    config, users, _, browser = deployment
    archive = removed(config, users, history=0, sync=0, current=current)
    folder = _archive_folder(config, archive)
    key = managed_client_key(CLIENT)
    recreate_client(browser, archive)
    (folder / f"{key}.client").unlink()
    for url in (REMOVED, f"{REMOVED}/{archive}"):
        page = browser.get(url)
        assert "inspect" in page.text and "restore-client" not in page.text
    assert cli.main(["--config", str(config.config_path), "inventory", "restore-client", archive]) == 2
    assert (folder / "manifest.json").exists()
    assert not (config.inventory_directory / f"{key}.json").exists()
    assert profiles(config.inventory_directory)[0]["notes"] == "new"


def test_retry_interrupted_recovery_of_partial_deletion(deployment):
    config, users, _, browser = deployment
    key, payloads = write_client(config, CLIENT)
    with pytest.raises(Crash):
        delete_client(config, key, CLIENT, users=users, actor="admin", fault=_crash_after_rename(2))
    archive = _only_archive(config).name
    with pytest.raises(Crash):
        restore_client(config, archive, fault=_crash_after_moves(1))
    with pytest.raises(Crash):
        restore_client(config, archive, fault=_crash_after_link)
    assert f"restore-client {archive}" in browser.get(REMOVED).text
    assert restore_client(config, archive) == archive
    assert all((config.inventory_directory / name).read_bytes() == data for name, data in payloads.items())


def test_new_inventory_is_not_an_interrupted_restore_prefix(deployment):
    config, users, _, browser = deployment
    archive = removed(config, users, history=0, sync=0)
    key = managed_client_key(CLIENT)
    path = config.inventory_directory / f"{key}.json"
    publish_managed_inventory(config, path, [Asset("new", "Example", "Widget", "1", client=CLIENT)],
                              expected_revision="empty", users=users, proof=None, mode="replace",
                              client=CLIENT, system=True)
    (_archive_folder(config, archive) / path.name).unlink()
    assert "restore-client" not in browser.get(REMOVED).text
    with pytest.raises(ConfigurationError, match="[Ii]nspect"):
        restore_client(config, archive)
    assert not path.with_suffix(".client").exists()
    assert load_inventory(config.effective_inventory)[0].asset_id == "new"


def test_later_deletion_allows_retry_of_older_generation(deployment):
    config, users, _, browser = deployment
    users.record_action("inventory_saved", username="admin", detail=managed_client_key(OTHER) + ":old")
    older = removed(config, users)
    recreate_client(browser, older)
    newer = delete_client(config, managed_client_key(CLIENT), CLIENT, users=users, actor="admin")
    with pytest.raises(Crash):
        restore_client(config, older, fault=_crash_after_moves(1))
    assert f"restore-client {older}" in browser.get(REMOVED).text
    assert restore_client(config, older) == older
    assert _only_archive(config).name == newer


def test_interrupted_second_deletion_is_recoverable(deployment):
    # The deletion of the earlier generation must not count as this one.
    config, users, _, browser = deployment
    older = removed(config, users)
    recreate_client(browser, older)
    key, payloads = write_client(config, CLIENT)
    with pytest.raises(Crash):
        delete_client(config, key, CLIENT, users=users, actor="admin", fault=_crash_after_moves(1))
    newer = next(entry.name for entry in _archives(config) if entry.name != older)
    assert f"restore-client {newer}" in browser.get(REMOVED).text
    assert restore_client(config, newer) == newer
    assert all((config.inventory_directory / name).read_bytes() == data for name, data in payloads.items())
    assert _only_archive(config).name == older


@pytest.mark.parametrize("links", [1, 2])
def test_only_one_half_link_can_come_from_an_interrupted_move(deployment, links):
    config, users, _, browser = deployment
    archive = removed(config, users)
    folder = _archive_folder(config, archive)
    names = client_archive._move_order(_manifest(config, archive)["files"])
    for name in names[:links]:
        os.link(folder / name, config.inventory_directory / name)
    assert _only_archive(config).state == ("unfinished" if links == 1 else "invalid")


def test_recreation_before_the_deletion_audit_blocks_the_retry(deployment):
    config, users, _, browser = deployment
    key, _ = write_client(config, CLIENT, history=0, sync=0)
    with pytest.raises(Crash):
        delete_client(config, key, CLIENT, users=users, actor="admin", fault=_crash_before_audit)
    archive = _only_archive(config).name
    users.record_action("client_added", username="admin", detail=json.dumps({"client": CLIENT, "key": key}))
    folder = _archive_folder(config, archive)
    (folder / f"{key}.client").rename(config.inventory_directory / f"{key}.client")
    assert _only_archive(config).state == "invalid"
    assert "restore-client" not in browser.get(REMOVED).text


def test_early_audit_entries_do_not_block_a_retry(deployment):
    config, users, _, browser = deployment
    other = managed_client_key(OTHER)
    users.record_action("client_added", username="admin", detail=f'{other}:{{"client": "{OTHER}"}}')
    archive = removed(config, users)
    with pytest.raises(Crash):
        restore_client(config, archive, fault=_crash_after_moves(1))
    assert restore_client(config, archive) == archive


def test_blocked_update_names_the_newest_archive(deployment):
    config, users, _, _ = deployment
    names = [removed(config, users) for _ in range(2)]
    for name in names:
        (_archive_folder(config, name) / f"{managed_client_key(CLIENT)}.client").unlink()
    assert client_archive.blocking_archive(config).name == max(names)


def test_restore_after_recreation_names_the_client(deployment):
    config, users, _, browser = deployment
    archive = removed(config, users)
    form = restore_form(browser, archive)
    recreate_client(browser, archive)
    response = browser.post(RESTORE, data=form)
    assert response.status_code == 409 and "same name" in response.text


def test_restore_after_outside_change_suggests_a_restart(deployment):
    config, users, _, browser = deployment
    archive = removed(config, users)
    form = restore_form(browser, archive)
    path = config.config_path
    path.write_text(path.read_text(encoding="utf-8").replace('database = "state.db"', 'database = "other.db"'),
                    encoding="utf-8", newline="\n")
    response = browser.post(RESTORE, data=form)
    assert response.status_code == 409 and "restart the dashboard" in response.text


def test_retry_requires_readable_creation_evidence(deployment):
    config, users, _, browser = deployment
    archive = removed(config, users)
    with pytest.raises(Crash):
        restore_client(config, archive, fault=_crash_after_moves(1))
    users.record_action("client_added", username="admin", detail="{")
    assert "restore-client" not in browser.get(REMOVED).text
    assert cli.main(["--config", str(config.config_path), "inventory", "restore-client", archive]) == 2
    assert len(client_file_names(config.inventory_directory, managed_client_key(CLIENT))) == 1


def interrupt_current(browser, archive, monkeypatch):
    def stop(label):
        if label == f"linked:{archive[:64]}.json":
            raise OSError("interrupted")

    with monkeypatch.context() as patch:
        patch.setattr("cvebeacon.dashboard_inventory.restore_client",
                      lambda *args, **kwargs: restore_client(*args, **kwargs, fault=stop))
        assert browser.post(RESTORE, data=restore_form(browser, archive)).status_code == 503


def test_half_moved_inventory_blocks_peer_and_unassigned_saves(deployment, monkeypatch):
    from test_dashboard_inventory import add, submit, upload

    def unavailable(*args, **kwargs):
        raise OSError("Scheduler unavailable")

    config, users, app, browser = deployment
    app.extensions["dashboard_schedule_runner"] = unavailable
    detail = add(browser, OTHER)
    key, _ = write_client(config, CLIENT, sync=0)
    archive = delete_client(config, key, CLIENT, users=users, actor="admin")
    interrupt_current(browser, archive, monkeypatch)
    command = f"cvebeacon inventory restore-client {archive}"
    csv = f"asset_id,vendor,product,version\nASSET-{key[:12]},Example,Widget,1\n"
    response = submit(browser, detail, upload(browser, detail, csv.encode()))
    assert response.status_code == 400 and command in response.text
    assert not (config.inventory_directory / f"{managed_client_key(OTHER)}.json").exists()
    with pytest.raises(ConfigurationError, match=command):
        publish_managed_inventory(config, config.inventory_directory / "unassigned.json",
                                  [Asset("unrelated", "Example", "Widget", "1")],
                                  expected_revision="empty", users=users, proof=None, mode="replace", system=True)
    assert restore_client(config, archive) == archive
    assert len(load_inventory(config.effective_inventory)) == 1


def test_damaged_archive_does_not_block_other_clients(deployment):
    from test_dashboard_inventory import add, submit, upload

    config, users, _, browser = deployment
    archive = removed(config, users)
    (_archive_folder(config, archive) / "manifest.json").write_text("{", encoding="utf-8")
    assert _only_archive(config).state == "invalid"
    detail = add(browser, OTHER)
    csv = b"asset_id,vendor,product,version\nother,Example,Widget,1\n"
    assert submit(browser, detail, upload(browser, detail, csv)).status_code == 303
    assert (config.inventory_directory / f"{managed_client_key(OTHER)}.json").exists()


@pytest.mark.parametrize("retry", [False, True, "linked"])
def test_cli_checks_conflicting_ids_before_publishing_current(deployment, retry, monkeypatch, capsys):
    config, users, _, browser = deployment
    archive = removed(config, users, sync=0)
    key = managed_client_key(CLIENT)
    if retry == "linked":
        interrupt_current(browser, archive, monkeypatch)
    elif retry:
        form = restore_form(browser, archive)
        with monkeypatch.context() as patch:
            def interrupted(*args, **kwargs):
                try:
                    return restore_client(*args, **kwargs, fault=_crash_after_moves(1))
                except Crash as exc:
                    raise OSError from exc
            patch.setattr("cvebeacon.dashboard_inventory.restore_client", interrupted)
            assert browser.post(RESTORE, data=form).status_code == 503
    # A previous writer could save a conflicting ID while the restore was interrupted.
    conflict = _inventory("", f"ASSET-{key[:12]}", "")
    path = _write(config.inventory_directory, "unassigned.json", conflict)
    if retry is True:
        assert browser.post(RESTORE, data=form).status_code == 409
    args = ["--config", str(config.config_path), "inventory", "restore-client", archive]
    assert cli.main(args) == 2
    assert "duplicate asset ID" in capsys.readouterr().err
    assert (_archive_folder(config, archive) / f"{key}.json").exists()
    assert len(client_file_names(config.inventory_directory, key)) == (3 if retry == "linked" else int(retry))
    assert path.read_bytes() == conflict
    path.unlink()
    assert cli.main(args) == 0
    assert len(load_inventory(config.effective_inventory)) == 1


@pytest.mark.parametrize("linked", [False, True])
def test_cleanup_after_current_publication_needs_no_other_inventory(deployment, linked):
    config, users, _, _ = deployment
    archive = removed(config, users, history=0, sync=0, profile=False)
    with pytest.raises(Crash):
        restore_client(config, archive, fault=_crash_after_link if linked else _crash_after_moves(1))
    path = _write(config.inventory_directory, "unassigned.json", b"unreadable")
    if linked:
        with pytest.raises(client_archive.RestoreWarning, match="could not be read"):
            restore_client(config, archive)
        assert (_archive_folder(config, archive) / f"{managed_client_key(CLIENT)}.json").exists()
        path.unlink()
    assert restore_client(config, archive) == archive


def test_restore_busy_message(deployment, monkeypatch):
    config, users, _, browser = deployment
    archive = removed(config, users)
    form = restore_form(browser, archive)
    monkeypatch.setattr(client_archive.OperationLock, "acquire", lambda self: False)
    response = browser.post(RESTORE, data=form)
    assert response.status_code == 409 and "in progress" in response.text
    assert "asset ID" not in response.text


def test_removed_keeps_exact_spaces_and_distinguishes_same_second(deployment, monkeypatch):
    config, users, _, browser = deployment
    name = "North  Shop"
    stamps = iter(["20260101T120000000001Z", "20260101T120000000002Z"])
    monkeypatch.setattr(client_archive, "_utc_stamp", lambda: next(stamps))
    first, second = [removed(config, users, name) for _ in range(2)]
    page = browser.get(REMOVED).text
    assert page.count("2026-01-01 12:00:00 UTC") == 2
    links = re.findall(r">Preview<span[^>]*>(.*?)</span></a>", page)
    assert len(set(links)) == 2 and second.split("-")[1] in links[0]
    detail = browser.get(f"{REMOVED}/{first}").text
    assert "removed-clients" in page and "removed-clients" in detail
    assert f"Type {name} to confirm" in detail
    css = (Path(client_archive.__file__).parent / "static" / "dashboard.css").read_text(encoding="utf-8")
    assert re.search(r"\.removed-clients [^{]+\{\s*white-space: pre-wrap", css)
    form = restore_form(browser, first, name)
    assert browser.post(RESTORE, data={**form, "confirm_name": "North Shop"}).status_code == 400
    assert browser.post(RESTORE, data=form).status_code == 303


def test_archive_written_across_a_second_boundary_stays_restorable(deployment, monkeypatch):
    # 0.4.0 names the folder first and reads the clock again for the manifest.
    config, users, _, browser = deployment
    monkeypatch.setattr(client_archive, "_utc_stamp", lambda: "20260101T120000999999Z")
    archive = removed(config, users)
    client_archive._write_manifest(
        _archive_folder(config, archive), {**_manifest(config, archive), "created_at": "2026-01-01T12:00:01+00:00"})
    entry = _only_archive(config)
    assert entry.state == "complete" and entry.created_at == "2026-01-01T12:00:00+00:00"
    assert not client_archive.unfinished_archives(config.inventory_directory)
    assert browser.post(RESTORE, data=restore_form(browser, archive)).status_code == 303


def test_backup_ignores_only_empty_archive_probes(deployment):
    from cvebeacon.backup_managed import ManagedSourceError, enumerate_sources

    config, users, _, _ = deployment
    archive = removed(config, users, sync=0)
    expected = enumerate_sources(config)
    probe = _write(_archive_folder(config, archive), PROBE_PREFIX + "old", b"")
    assert enumerate_sources(config) == expected
    assert probe.read_bytes() == b""
    replace_bytes(probe, b"unexpected")
    with pytest.raises(ManagedSourceError, match="unexpected files"):
        enumerate_sources(config)
    assert backup.create(config).managed == "failed"


def test_removed_pages_are_read_only_and_page_before_inspection(deployment, monkeypatch):
    from cvebeacon import inventory_journal

    config, users, app, browser = deployment
    directory = config.inventory_directory
    assert not directory.exists()
    assert "No removed clients" in browser.get(REMOVED).text
    assert not directory.exists()
    # Reverse key order disagrees with time order. Include fractional and whole seconds.
    root = directory / ARCHIVE_DIRECTORY
    names = []
    for i in range(200):
        client = f"Customer {i}"
        key = managed_client_key(client)
        stamp = f"20260101T12{i // 60:02}{i % 60:02}" + ("123" if i % 2 else "") + "Z"
        folder = root / f"{key}-{stamp}"
        names.append(folder.name)
        _write(folder, f"{key}.client", _profile(client))
        client_archive._write_manifest(folder, dict(
            version=1, client=client, client_key=key, files=[f"{key}.client"],
            created_by="admin", created_at=f"2026-01-01T12:{i // 60:02}:{i % 60:02}+00:00",
        ))
    assert [a.name for a in list_archives(config)] == names[::-1]
    pending = _write(directory, inventory_journal.MARKER, b"do not replay")
    calls = []
    read = client_archive._read_manifest

    def counted(folder, *args, **kwargs):
        calls.append(folder.name)
        return read(folder, *args, **kwargs)

    monkeypatch.setattr(client_archive, "_read_manifest", counted)
    for page in range(1, 5):
        response = browser.get(f"{REMOVED}?page={page}")
        assert response.status_code == 200
        assert calls == names[::-1][:50 * page]
        assert all(name in response.text for name in calls[-50:])
        assert ("Next</a>" in response.text) == (page < 4)
    assert browser.get(REMOVED + "?page=0").status_code == 400
    assert browser.get(f"{REMOVED}/{names[0]}").status_code == 200
    assert pending.read_bytes() == b"do not replay"
    monkeypatch.setattr(client_archive, "MAX_ARCHIVES", 199)
    limited = browser.get(REMOVED)
    assert "No removed clients" not in limited.text and "limit" in limited.text
    assert len(calls) == 201


def test_only_archives_left_after_restart(deployment, monkeypatch):
    config, users, _, _ = deployment
    archive = removed(config, users)
    path = config.config_path
    path.write_text(path.read_text(encoding="utf-8").replace("[watch]\nenabled = true", "[watch]\nenabled = false"),
                    encoding="utf-8", newline="\n")
    served = []
    monkeypatch.setattr("cvebeacon.dashboard.serve", lambda cfg, **kwargs: served.append(create_app(cfg)))
    args = ["--config", str(path)]
    assert cli.main([*args, "serve"]) == 0
    browser = served.pop().test_client()
    login(browser, "manager")
    assert archive in browser.get(REMOVED).text
    assert load_config(path, allow_state_only=True).effective_inventory is None
    assert cli.main([*args, "scan"]) == 2
    assert browser.post(RESTORE, data=restore_form(browser, archive)).status_code == 303
    delete_client(config, managed_client_key(CLIENT), CLIENT, users=users, actor="admin")
    path.write_text(path.read_text(encoding="utf-8") + "\n[inventory]\nmanaged = false\n",
                    encoding="utf-8", newline="\n")
    assert cli.main([*args, "serve"]) == 2 and not served


@pytest.mark.parametrize("recreated", [False, True])
def test_dashboard_backup_preserves_history_but_starts_a_new_restore(deployment, monkeypatch, recreated):
    config, users, _, browser = deployment
    archive = removed(config, users, sync=0)
    saved = backup.create(config)
    if recreated:
        recreate_client(browser, archive)
    else:
        assert browser.post(RESTORE, data=restore_form(browser, archive)).status_code == 303
    monkeypatch.setattr(backup, "dashboard_job_id", lambda: 1)
    assert backup.restore(config, saved.id)["managed"] == "restored"
    if recreated:
        interrupt_current(browser, archive, monkeypatch)
        assert _only_archive(config).state == "unfinished"
        assert cli.main(["--config", str(config.config_path), "inventory", "restore-client", archive]) == 0
    else:
        assert browser.post(RESTORE, data=restore_form(browser, archive)).status_code == 303
    events = [row.action.split(":")[0] for row in users.audit_entries() if row.action.startswith("client_restore")]
    assert events.count("client_restored") == (1 if recreated else 2)
    assert events == ["client_restore_started", "client_restored"] * (1 if recreated else 2)
    assert not list_archives(config) and users.verify_audit() is None


def test_restore_from_backup_with_two_generations_and_no_script(deployment):
    config, users, _, _ = deployment
    name = "Shop & <Co>"
    key = managed_client_key(name)
    older = removed(config, users, name, sync=0)
    newer = removed(config, users, name, current=False, history=0, sync=0)
    probe = _write(_archive_folder(config, older), PROBE_PREFIX + "old", b"")
    saved = backup.create(config)
    assert backup.verify(config, saved.id).managed == "included"
    assert probe.read_bytes() == b""
    restore_client(config, newer)
    assert backup.restore(config, saved.id)["managed"] == "restored"
    assert not probe.exists()
    browser = create_app(config).test_client()
    login(browser, "manager")
    assert REMOVED in browser.get("/watch/clients").text
    page = browser.get(REMOVED).text
    assert older in page and newer in page and "Shop &amp; &lt;Co&gt;" in page
    assert "UTC" in page and "4 files" in page and "1 file" in page
    preview = browser.get(f"{REMOVED}/{older}").text
    assert "2 saved versions" in preview and "host exposure" in preview and "Auto" in preview
    assert 'for="f-confirm_name"' in preview and f'action="{RESTORE}"' in preview
    form = restore_form(browser, older, name)
    response = browser.post(RESTORE, data=form)
    assert response.status_code == 303 and response.location == "/watch/clients"
    notice = browser.get(response.location).text
    assert "Client restored" in notice and ">Run a scan</a>" not in notice
    assert "Client restored" not in browser.get(response.location).text
    assert browser.get(f"/watch/clients/{key}/download").data == _inventory(name, f"asset-{key[:12]}", name)
    assert browser.post(RESTORE, data=form).status_code == 409
    assert _only_archive(config).name == newer
    audits = [a for a in users.audit_entries() if a.action.startswith("client_restored:")]
    assert len(audits) == 1 and audits[0].actor == "manager"
    assert json.loads(audits[0].action.split(":", 1)[1]) == dict(archive=older, client=name, key=key, files=4)


def test_removed_access_and_confirmation(deployment, monkeypatch):
    config, users, app, browser = deployment
    archive = removed(config, users)
    path = f"{REMOVED}/{archive}"
    form = restore_form(browser, archive)
    for other, user in ((app, "reader"), (create_app(replace(config, managed_inventory=False)), "manager")):
        denied = other.test_client()
        login(denied, user)
        assert REMOVED not in denied.get("/watch/clients").text
        assert denied.get(REMOVED).status_code == denied.get(path).status_code == 403
        assert denied.post(RESTORE, data={**form, "csrf": csrf(denied, "/watch/clients")}).status_code == 403
    assert browser.get(REMOVED + "/bad-name").status_code == 400
    assert browser.get(REMOVED + "/..%2F" + archive).status_code in (400, 404)
    for change in ({"csrf": ""}, {"confirm_name": CLIENT.upper()}, {"confirm_name": [CLIENT, CLIENT]},
                   {"archive": str(_archive_folder(config, archive))}, {"token": [form["token"]] * 2}):
        assert browser.post(RESTORE, data={**form, **change}).status_code == 400
    second = app.test_client()
    login(second, "manager")
    assert second.post(RESTORE, data={**form, "csrf": csrf(second, REMOVED)}).status_code == 409
    monkeypatch.setattr("cvebeacon.dashboard_inventory.monotonic", lambda: float("inf"))
    assert browser.post(RESTORE, data=form).status_code == 409
    assert _only_archive(config).state == "complete"


def test_removed_requires_accounts(tmp_path, monkeypatch):
    from cvebeacon.passwords import hash_password_value

    config = write_config(tmp_path, inventory=False)
    monkeypatch.setenv(config.dashboard.password_hash_env, hash_password_value(PASSWORD))
    browser = create_app(config).test_client()
    assert browser.post("/login", data={"csrf": csrf(browser, "/login"), "password": PASSWORD}).status_code == 303
    assert REMOVED not in browser.get("/watch/clients").text
    assert browser.get(REMOVED).status_code == 403
    assert browser.get(REMOVED + "/invalid").status_code == 403
    assert browser.post(RESTORE, data={"csrf": csrf(browser, "/watch/clients")}).status_code == 403


def test_two_managers_restore_profile_only(deployment, monkeypatch):
    from concurrent.futures import ThreadPoolExecutor

    config, users, app, browser = deployment
    archive = removed(config, users, current=False, history=0, sync=0)
    second = app.test_client()
    login(second)
    form = restore_form(browser, archive)
    other = restore_form(second, archive)
    move = client_archive._move_no_replace
    statuses = []

    def competing(*args, **kwargs):
        with ThreadPoolExecutor(max_workers=1) as pool:
            statuses.append(pool.submit(browser.post, RESTORE, data=form).result().status_code)
        move(*args, **kwargs)

    monkeypatch.setattr(client_archive, "_move_no_replace", competing)
    assert second.post(RESTORE, data=other).status_code == 303
    assert statuses == [409]
    assert browser.post(RESTORE, data=form).status_code == 409
    assert profiles(config.inventory_directory)[0]["name"] == CLIENT
    assert config.effective_inventory is None and not list_archives(config)
    assert sum(a.action.startswith("client_restored:") for a in users.audit_entries()) == 1



@pytest.mark.parametrize("change", ["manifest", "member", "recreated", "sibling", "marker", "update", "view", "manage_inventory"])
def test_dashboard_restore_rechecks_under_lock(deployment, monkeypatch, change):
    from cvebeacon import restore_marker, update_transaction

    config, users, app, browser = deployment
    archive = removed(config, users)
    key = managed_client_key(CLIENT)
    folder = _archive_folder(config, archive)
    form = restore_form(browser, archive)
    expected = 409
    if change == "manifest":
        # The same fields, but a different manifest digest.
        path = folder / "manifest.json"
        replace_bytes(path, path.read_bytes() + b" ")
    elif change == "member":
        replace_bytes(folder / f"{key}.client", _profile(CLIENT, notes="edited"))
    elif change == "recreated":
        write_client(config, CLIENT, current=False, history=0, sync=0)
    elif change == "sibling":
        sibling = removed(config, users)
        (_archive_folder(config, sibling) / f"{key}.client").unlink()
    else:
        expected = 503 if change in {"marker", "update"} else 403
        acquire = client_archive.OperationLock.acquire
        admin = users.authenticate("admin", PASSWORD)

        def intervening(lock):
            assert acquire(lock)
            if change == "marker":
                replace_bytes(config.database_path.parent / restore_marker.MARKER, b"unfinished")
            elif change == "update":
                def blocked(command):
                    raise StateError("private-error")
                monkeypatch.setattr(update_transaction, "ensure_ready", blocked)
            else:
                users.save_role("inventory", {"view", "manage_inventory"} - {change}, authorization=admin)
            return True

        monkeypatch.setattr(client_archive.OperationLock, "acquire", intervening)
    response = browser.post(RESTORE, data=form)
    assert response.status_code == expected
    assert "private-error" not in response.text and str(folder) not in response.text
    assert all((folder / f).exists() for f in _manifest(config, archive)["files"])
    assert not any(a.action.startswith("client_restored:") for a in users.audit_entries())


@pytest.mark.parametrize("source", ["profile", "current", "managed", "unassigned", "configured", "web",
                                    "bad-managed", "bad-web", "destination"])
def test_dashboard_checks_archived_and_other_inputs(deployment, source):
    config, users, app, browser = deployment
    key = managed_client_key(CLIENT)
    duplicate = f"ASSET-{key[:12]}"
    archive = removed(config, users)
    folder = _archive_folder(config, archive)
    directory = config.inventory_directory
    if source == "profile":
        _write(folder, f"{key}.client", _profile(CLIENT.upper()))
    elif source == "current":
        _write(folder, f"{key}.json", _inventory(CLIENT, duplicate, CLIENT.upper()))
    elif source == "unassigned":
        _write(directory, "unassigned.json", _inventory("", duplicate, ""))
    elif source in {"managed", "bad-managed"}:
        data = _inventory(OTHER, duplicate, OTHER) if source == "managed" else b"broken"
        _write(directory, f"{managed_client_key(OTHER)}.json", data)
    else:
        external = None
        if source == "destination":
            external = directory / f"{key}.client"
        elif source == "configured":
            external = _write(directory.parent / "configured", "shared.json", _inventory(OTHER, duplicate, OTHER))
        else:
            data = _inventory(OTHER, duplicate, OTHER)
            snapshots = directory.parent / "web-inventory"
            _write(snapshots, "example.json", data)
            if source == "web":
                stamp = "2026-01-01T00:00:00+00:00"
                manifest = dict(contract="cvebeacon.inventory.v1", collector="web-detect", collector_version="1",
                                source_id="example", generated_at=stamp, observed_at=stamp, status="success",
                                omissions=[], record_count=1, sha256=hashlib.sha256(data).hexdigest())
                _write(snapshots, "example.json.manifest.json", json.dumps(manifest).encode())
        inventory = InventoryConfig(path=external, web_snapshots=external is None)
        browser = create_app(replace(config, inventory=inventory)).test_client()
        login(browser, "manager")
    response = browser.post(RESTORE, data=restore_form(browser, archive))
    assert response.status_code == 409
    if source in {"managed", "unassigned", "configured", "web"}:
        assert "duplicate asset ID" in response.text and "in progress" not in response.text
    elif source in {"bad-managed", "bad-web", "current"}:
        assert "could not be read" in response.text and "asset ID" not in response.text
    assert "private-contact" not in response.text and duplicate not in response.text
    assert _only_archive(config).state == "complete" and not client_file_names(directory, key)


@pytest.mark.parametrize("damage", ["unexpected", "date", "missing", "extra-link", "unfinished", "stamp",
                                    "version", "lost", "out-of-order", "late-link"])
def test_removed_damaged_archive_never_offers_restore(deployment, damage):
    config, users, app, browser = deployment
    archive = removed(config, users)
    folder = _archive_folder(config, archive)
    profile = folder / f"{managed_client_key(CLIENT)}.client"
    if damage == "unexpected":
        _write(folder, "unexpected-secret", b"private")
    elif damage == "version":
        client_archive._write_manifest(folder, {**_manifest(config, archive), "version": True})
    elif damage == "date":
        client_archive._write_manifest(folder, {**_manifest(config, archive), "created_at": "bad-secret"})
    elif damage == "lost":
        profile.unlink()
    elif damage == "out-of-order":
        profile.rename(config.inventory_directory / profile.name)
    elif damage == "late-link":
        os.link(profile, config.inventory_directory / profile.name)
    elif damage == "missing":
        (folder / "manifest.json").unlink()
    elif damage == "extra-link":
        os.link(profile, folder.parent.parent / "outside")
    elif damage == "stamp":
        archive = archive.split("-")[0] + "-20261901T120000Z"
        folder = folder.rename(folder.with_name(archive))
    else:
        first = min(_manifest(config, archive)["files"])
        (folder / first).rename(config.inventory_directory / first)
    state = "unfinished" if damage == "unfinished" else "invalid"
    assert _only_archive(config).state == state
    for url in (REMOVED, f"{REMOVED}/{archive}"):
        page = browser.get(url)
        assert state in page.text.lower() and archive in page.text
        assert 'name="token"' not in page.text and "secret" not in page.text and str(folder) not in page.text
        assert (f"cvebeacon inventory restore-client {archive}" in page.text) == (state == "unfinished")
    if state == "invalid":
        assert cli.main(["--config", str(config.config_path), "inventory", "restore-client", archive]) == 2
        assert folder.exists()


@pytest.mark.parametrize("step", ["linked", "moved", "binding", "audit", "cleanup", "rmdir"])
def test_interrupted_dashboard_restore_retries_on_cli(deployment, monkeypatch, step):
    config, users, app, browser = deployment
    archive = removed(config, users)
    folder = _archive_folder(config, archive)
    form = restore_form(browser, archive)
    original = client_archive.restore_client

    def stop(label):
        if label.split(":")[0] == step or (step == "rmdir" and label == "after-manifest-removal"):
            raise OSError("private-error")

    def fail(*args, **kwargs):
        raise OSError("private-error")

    with monkeypatch.context() as patch:
        if step == "binding":
            patch.setattr(web_inventory_sync, "clear_restored_binding", fail)
        elif step == "cleanup":
            unlink = Path.unlink

            def interrupt(path, *args, **kwargs):
                if path == folder / "manifest.json":
                    fail()
                return unlink(path, *args, **kwargs)
            patch.setattr(Path, "unlink", interrupt)
        else:
            patch.setattr("cvebeacon.dashboard_inventory.restore_client",
                          lambda *a, **kw: original(*a, **kw, fault=stop))
        result = browser.post(RESTORE, data=form)
    assert result.status_code == 503
    assert "Restore may be incomplete. Check the client and archive." in result.text
    assert "private-error" not in result.text
    assert cli.main(["--config", str(config.config_path), "inventory", "restore-client", archive]) == 0
    assert not folder.exists() and len(client_file_names(config.inventory_directory, managed_client_key(CLIENT))) == 6
    for event in ("client_deleted", "client_restored"):
        assert sum(a.action.startswith(event + ":") for a in users.audit_entries()) == 1



def test_removed_limits_total_manifest_reads_and_rejects_changes(deployment, monkeypatch):
    config, users, app, browser = deployment
    archive = removed(config, users)
    folder = _archive_folder(config, archive)
    removed(config, users)
    with monkeypatch.context() as patch:
        patch.setattr(client_archive, "MAX_LIST_BYTES", (folder / "manifest.json").stat().st_size)
        response = browser.get(REMOVED)
        assert response.status_code == 503 and "limit" in response.text
        patch.setattr(client_archive, "MAX_LIST_BYTES", 1)
        refused = browser.post(RESTORE, data=restore_form(browser, archive))
        assert refused.status_code == 409 and "limit" in refused.text
    read = client_archive._read_manifest

    def change(*args, **kwargs):
        manifest = read(*args, **kwargs)
        _write(folder, "manifest.json", b"changed")
        return manifest

    monkeypatch.setattr(client_archive, "_read_manifest", change)
    response = browser.get(f"{REMOVED}/{archive}")
    assert "Invalid" in response.text and 'name="token"' not in response.text
    assert "No removed clients" not in response.text


def test_removed_detects_entry_added_during_member_check(deployment, monkeypatch):
    config, users, _, browser = deployment
    archive = removed(config, users)
    folder = _archive_folder(config, archive)
    check = client_archive._require_regular

    def add_entry(path, **kwargs):
        if path.parent == folder and not (folder / "extra").exists():
            _write(folder, "extra", b"")
            os.utime(folder, (1_700_000_000, 1_700_000_000))
        return check(path, **kwargs)

    monkeypatch.setattr(client_archive, "_require_regular", add_entry)
    assert "Invalid" in browser.get(f"{REMOVED}/{archive}").text


@pytest.mark.skipif(os.name == "nt", reason="POSIX file modes")
def test_restore_requires_private_saved_versions(deployment):
    config, users, _, browser = deployment
    archive = removed(config, users)
    folder = _archive_folder(config, archive)
    next(folder.glob("*.20*Z.json")).chmod(0o644)
    response = browser.post(RESTORE, data=restore_form(browser, archive))
    assert response.status_code == 409 and "could not be read" in response.text
    assert "asset ID" not in response.text
    assert _only_archive(config).state == "complete"


def test_cli_checks_pending_backup_after_lock(deployment, monkeypatch, capsys):
    from cvebeacon import restore_marker

    config, users, _, _ = deployment
    archive = removed(config, users)
    acquire = client_archive.OperationLock.acquire

    def pending(lock):
        assert acquire(lock)
        replace_bytes(config.database_path.parent / restore_marker.MARKER, b"unfinished")
        return True

    monkeypatch.setattr(client_archive.OperationLock, "acquire", pending)
    assert cli.main(["--config", str(config.config_path), "inventory", "restore-client", archive]) == 2
    assert "Finish the backup restore" in capsys.readouterr().err
    assert _only_archive(config).state == "complete"


def test_restore_rejects_query_and_attachment(deployment):
    config, users, _, browser = deployment
    archive = removed(config, users)
    form = restore_form(browser, archive)
    assert browser.post(RESTORE + "?extra=value", data=form).status_code == 400
    assert browser.post(RESTORE, data={**form, "file": (BytesIO(b"data"), "file.txt")}).status_code == 400
    assert _only_archive(config).state == "complete"


def test_pending_backup_has_no_restore_preview(deployment):
    from cvebeacon import restore_marker

    config, users, _, browser = deployment
    archive = removed(config, users)
    replace_bytes(config.database_path.parent / restore_marker.MARKER, b"unfinished")
    response = browser.get(f"{REMOVED}/{archive}")
    assert response.status_code == 200 and 'name="token"' not in response.text


def test_replay_reports_expired_preview(deployment):
    config, users, _, browser = deployment
    form = restore_form(browser, removed(config, users))
    assert browser.post(RESTORE, data=form).status_code == 303
    replay = browser.post(RESTORE, data=form)
    assert replay.status_code == 409 and "preview expired" in replay.text


@pytest.mark.skipif(os.name == "nt", reason="POSIX directory modes")
def test_restore_requires_readable_web_directory(deployment):
    config, users, _, _ = deployment
    archive = removed(config, users)
    path = config.config_path
    path.write_text(path.read_text(encoding="utf-8") + "\n[inventory]\nweb_snapshots = true\n",
                    encoding="utf-8", newline="\n")
    browser = create_app(load_config(path)).test_client()
    login(browser, "manager")
    folder = config.database_path.parent / "web-inventory"
    private_directory(folder, owner_only=True)
    form = restore_form(browser, archive)
    folder.chmod(0o100)
    try:
        if os.access(folder, os.R_OK):
            pytest.skip("directory modes do not restrict this account")
        assert browser.post(RESTORE, data=form).status_code == 409
    finally:
        folder.chmod(0o700)
    assert _only_archive(config).state == "complete"


def test_removed_storage_warning_and_unrecognized_names(deployment):
    config, _, _, browser = deployment
    root = _write(config.inventory_directory, ARCHIVE_DIRECTORY, b"private-error")
    response = browser.get(REMOVED)
    assert response.status_code == 503 and "unavailable" in response.text
    assert str(root) not in response.text and "No removed clients" not in response.text
    root.unlink()
    _write(root, "bad-secret", b"")
    page = browser.get(REMOVED).text
    assert "not recognized" in page and "bad-secret" not in page and "No removed clients" not in page


def test_removed_notice_is_latest_action_and_scan_link_requires_run(deployment):
    config, users, app, _ = deployment
    admin = app.test_client()
    login(admin)
    key, _ = write_client(config, CLIENT)
    url = f"/watch/clients/{key}"
    assert admin.post(url + "/delete", data={"csrf": csrf(admin, url), "confirm_name": CLIENT}).status_code == 303
    archive = _only_archive(config).name
    form = restore_form(admin, archive, " Ｅxample client ")
    assert admin.post(RESTORE, data=form).status_code == 303
    page = admin.get("/watch/clients").text
    assert "Client restored" in page and "Client removed" not in page and ">Run a scan</a>" in page


@pytest.mark.parametrize("known", [True, False])
def test_restore_names_damaged_detection_before_moving_files(deployment, known):
    from html import unescape
    from test_scan_refresh_gaps import damaged_detection
    from cvebeacon.web_assets import paths

    config, users, _, _ = deployment
    archive = removed(config, users)
    path = config.config_path
    path.write_text(path.read_text(encoding="utf-8") + "\n[inventory]\nweb_snapshots = true\n",
                    encoding="utf-8", newline="\n")
    app = create_app(load_config(path))
    try:
        browser = app.test_client()
        login(browser, "manager")
        form = restore_form(browser, archive)
        damaged_detection(config)
        allowlist, output = paths(config, "Example")
        if not known:
            allowlist.unlink()
        response = browser.post(RESTORE, data=form)
        assert response.status_code == 409 and _only_archive(config).state == "complete"
        warning = unescape(response.text)
        assert ("for 'Example'" if known else output.name) in warning
        assert "detection again" in warning
    finally:
        app.extensions["dashboard_jobs"].shutdown()
