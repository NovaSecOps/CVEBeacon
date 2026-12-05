"""Deleting a client moves its managed files into a restorable archive."""

from dataclasses import asdict
import json
import os
from urllib.parse import parse_qs, urlsplit

import pytest

from cvebeacon import cli, client_archive
from cvebeacon.client_archive import (
    ARCHIVE_DIRECTORY, MAX_FILES, MAX_MANIFEST_BYTES, ArchiveConflict, client_file_names,
    delete_client, list_archives, restore_client,
)
from cvebeacon.dashboard import create_app
from cvebeacon.errors import ConfigurationError, StateError
from cvebeacon.inventory import load_inventory
from cvebeacon.managed_inventory import (
    client_key as managed_client_key, inventory_files, is_managed_storage_name, profiles,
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
def test_delete_retry_continues_the_same_archive(tmp_path, crash):
    config = write_config(tmp_path, inventory=False)
    users = UserStore(config.watch.users_database)
    users.add("admin", password=PASSWORD, is_admin=True, authorization=BOOTSTRAP)
    key, payloads = write_client(config, CLIENT)

    with pytest.raises(Crash):
        delete_client(config, key, CLIENT, users=users, actor="admin", fault=crash)
    first = _only_archive(config)
    _assert_no_loss(config, key, payloads)

    assert delete_client(config, key, CLIENT, users=users, actor="admin") == first.name
    assert delete_client(config, key, CLIENT, users=users, actor="admin") == first.name
    folder = _archive_folder(config, first.name)
    for filename, data in payloads.items():
        assert not (config.inventory_directory / filename).exists()
        assert (folder / filename).read_bytes() == data
    assert client_file_names(config.inventory_directory, key) == ()
    audits = [entry for entry in users.audit_entries() if entry.action.startswith("client_deleted:")]
    assert len(audits) == 1


@pytest.mark.skipif(os.name == "nt", reason="POSIX directory modes")
def test_delete_retry_refuses_public_archive_directories(tmp_path):
    config = write_config(tmp_path, inventory=False)
    users = UserStore(config.watch.users_database)
    users.add("admin", password=PASSWORD, is_admin=True, authorization=BOOTSTRAP)
    key, payloads = write_client(config, CLIENT)
    with pytest.raises(Crash):
        delete_client(config, key, CLIENT, users=users, actor="admin",
                      fault=_crash_after_manifest)
    archive = _only_archive(config)
    root = config.inventory_directory / ARCHIVE_DIRECTORY
    folder = _archive_folder(config, archive.name)
    root.chmod(0o777)
    folder.chmod(0o777)

    with pytest.raises(StateError, match="owner-only"):
        delete_client(config, key, CLIENT, users=users, actor="admin")
    for filename, data in payloads.items():
        assert (config.inventory_directory / filename).read_bytes() == data
    assert (folder / "manifest.json").exists()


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
