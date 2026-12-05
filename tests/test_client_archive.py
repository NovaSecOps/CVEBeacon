"""Deleting a client moves its managed files into a restorable archive."""

from dataclasses import asdict, replace
import errno
import hashlib
import json
import os
from pathlib import Path
from urllib.parse import parse_qs, urlencode, urlsplit

import pytest

from cvebeacon import backup, cli, client_archive, update_state, web_inventory_sync
from cvebeacon.client_archive import (
    ARCHIVE_DIRECTORY, MAX_FILES, MAX_MANIFEST_BYTES, ArchiveConflict, client_file_names,
    delete_client, list_archives, restore_client, unfinished_archives,
)
from cvebeacon.config import load_config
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
from test_dashboard_watch import PASSWORD, csrf, login
from watch_support import write_config

CLIENT = "Example client"
OTHER = "Other client"
PROBE_PREFIX = ".archive-probe-"


@pytest.fixture
def deployment(tmp_path):
    config = write_config(tmp_path, inventory=False)
    users = UserStore(config.watch.users_database)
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
    name = parse_qs(urlsplit(location).query)["deleted"][0]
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
    assert CLIENT not in browser.get("/watch/clients").text
    assert name in browser.get(location).text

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
        assert "Type the client name exactly to delete it." in response.text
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
    assert "Delete this client" not in page.text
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
    assert "Delete this client" in page.text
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
    archive = parse_qs(urlsplit(response.headers["Location"]).query)["deleted"][0]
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
        assert "An unfinished archive exists for this client" in str(caught.value)
        assert first.name in str(caught.value)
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


@pytest.mark.skipif(os.name == "nt", reason="POSIX directory modes")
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
    folder.chmod(0o777)

    with pytest.raises(ConfigurationError, match="unfinished archive exists") as caught:
        delete_client(config, key, CLIENT, users=users, actor="admin")
    assert archive.name in str(caught.value)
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

    with pytest.raises(ConfigurationError, match="unfinished archive exists") as caught:
        delete_client(config, key, CLIENT, users=users, actor="admin")
    assert folder.name in str(caught.value)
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


@pytest.mark.skipif(os.name == "nt", reason="symlink creation needs POSIX")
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
    with pytest.raises(ConfigurationError, match="A delete or restore of this client is unfinished") as caught:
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
    assert "A delete or restore of this client is unfinished" in response.text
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
    with pytest.raises(ConfigurationError, match="A delete or restore of this client is unfinished") as caught:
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

    with pytest.raises(ConfigurationError, match="A delete or restore of this client is unfinished") as caught:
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

    with pytest.raises(ConfigurationError, match="A delete or restore of this client is unfinished") as caught:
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

    with pytest.raises(ConfigurationError, match="restore of this client is unfinished") as caught:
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


@pytest.mark.skipif(os.name == "nt", reason="POSIX directory modes")
def test_restore_refuses_a_public_inventory_directory(tmp_path):
    config = write_config(tmp_path, inventory=False)
    users = UserStore(config.watch.users_database)
    users.add("admin", password=PASSWORD, is_admin=True, authorization=BOOTSTRAP)
    key, payloads = write_client(config, CLIENT)
    archive = delete_client(config, key, CLIENT, users=users, actor="admin")
    folder = _archive_folder(config, archive)
    config.inventory_directory.chmod(0o777)

    with pytest.raises(StateError, match="owner-only"):
        restore_client(config, archive, users=users, actor="admin")
    for filename, data in payloads.items():
        assert (folder / filename).read_bytes() == data
        assert not (config.inventory_directory / filename).exists()


def test_restore_finishes_after_the_manifest_was_already_removed(tmp_path):
    config = write_config(tmp_path, inventory=False)
    users = UserStore(config.watch.users_database)
    users.add("admin", password=PASSWORD, is_admin=True, authorization=BOOTSTRAP)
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

    assert restore_client(config, archive, users=users, actor="admin") == archive
    assert not folder.exists()
    assert sum(entry.action.startswith("client_restored:") for entry in users.audit_entries()) == 1


def test_restore_reports_leftover_files_after_every_file_is_back(tmp_path):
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
    assert "All client files were restored. Inspect and remove" in message
    assert str(folder) in message
    assert "leftover.tmp" in message
    for filename, data in payloads.items():
        assert (config.inventory_directory / filename).read_bytes() == data
    assert not (folder / "manifest.json").exists()
    assert (folder / "leftover.tmp").read_bytes() == b"STRAY"
    assert [(entry.name, entry.state) for entry in _archives(config)] == [
        (archive, "invalid"),
    ]

    with pytest.raises(ConfigurationError, match="unfinished archive exists") as caught:
        delete_client(config, key, CLIENT, users=users, actor="admin")
    assert archive in str(caught.value)

    (folder / "leftover.tmp").unlink()
    folder.rmdir()
    second = delete_client(config, key, CLIENT, users=users, actor="admin")
    for filename, data in payloads.items():
        assert (_archive_folder(config, second) / filename).read_bytes() == data
    assert sum(entry.action.startswith("client_deleted:")
               for entry in users.audit_entries()) == 2
    assert sum(entry.action.startswith("client_restored:")
               for entry in users.audit_entries()) == 1


@pytest.mark.skipif(os.name == "nt", reason="symlink creation needs POSIX")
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


@pytest.mark.skipif(os.name == "nt", reason="symlink creation needs POSIX")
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

    with pytest.raises(StateError, match="symbolic link|symlink"):
        unfinished_archives(config.inventory_directory)


@pytest.mark.skipif(os.name == "nt", reason="symlink creation needs POSIX")
def test_list_archives_refuses_a_symlinked_inventory_directory(tmp_path):
    config = write_config(tmp_path, inventory=False)
    users = UserStore(config.watch.users_database)
    users.add("admin", password=PASSWORD, is_admin=True, authorization=BOOTSTRAP)
    key, payloads = write_client(config, CLIENT)
    delete_client(config, key, CLIENT, users=users, actor="admin")
    real = tmp_path / "real-inventories"
    config.inventory_directory.rename(real)
    config.inventory_directory.symlink_to(real, target_is_directory=True)

    with pytest.raises(StateError, match="symbolic link|symlink"):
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


@pytest.mark.skipif(os.name == "nt", reason="symlink creation needs POSIX")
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
