from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from cvebeacon.config import load_config
from cvebeacon.errors import ConfigurationError


BASE = """
[inventory]
path = "inventory.csv"
[inventory.columns]
asset_id = "asset_id"
vendor = "vendor"
product = "product"
version = "version"
[state]
database = "state/state.db"
[output]
directory = "reports"
"""


def test_relative_paths_resolve_from_configuration(tmp_path):
    path = tmp_path / "config.toml"; path.write_text(BASE, encoding="utf-8")
    config = load_config(path)
    assert config.inventory.path == (tmp_path / "inventory.csv").resolve()
    assert config.database_path == (tmp_path / "state/state.db").resolve()


def test_inventory_client_column_is_accepted(tmp_path):
    path = tmp_path / "config.toml"
    path.write_text(
        BASE.replace(
            'version = "version"', 'version = "version"\nclient = "Client"'
        ),
        encoding="utf-8",
    )
    config = load_config(path)
    assert config.inventory.columns["client"] == "Client"


def test_container_example_loads_with_and_without_watch(tmp_path):
    example = Path(__file__).parents[1] / "deploy/container/cvebeacon.example.toml"
    config = load_config(example)
    assert config.watch.enabled is False
    assert config.watch.database == config.database_path.parent / "cvebeacon-watch.db"
    text = example.read_text(encoding="utf-8").replace(
        "[watch]\nenabled = false", "[watch]\nenabled = true"
    )
    assert "enabled = true" in text
    path = tmp_path / "cvebeacon.toml"
    path.write_text(text, encoding="utf-8")
    config = load_config(path)
    assert config.watch.enabled is True
    assert [rule.name for rule in config.watch.rules] == ["critical"]
    assert [channel.name for channel in config.watch.channels] == ["soc-webhook"]


def test_boolean_strings_are_rejected(tmp_path):
    path = tmp_path / "config.toml"; path.write_text(BASE + "\n[sources]\nnvd_enabled = \"false\"\n", encoding="utf-8")
    with pytest.raises(ConfigurationError, match="true or false"): load_config(path)


def test_invalid_mapping_is_rejected(tmp_path):
    text = BASE.replace('version = "version"', 'version = ""')
    path = tmp_path / "config.toml"; path.write_text(text, encoding="utf-8")
    with pytest.raises(ConfigurationError, match="missing mappings"): load_config(path)


def test_enabled_email_requires_addresses(tmp_path):
    path = tmp_path / "config.toml"
    path.write_text(BASE + "\n[notifications.email]\nenabled = true\n", encoding="utf-8")
    with pytest.raises(ConfigurationError, match="sender"):
        load_config(path)


@pytest.mark.parametrize(
    "name",
    (
        f"{'a' * 64}.json",
        f"{'a' * 64}.20260101T000000000000Z.json",
        f"{'a' * 64}.client",
        f"{'a' * 64}.{'b' * 64}.web-sync",
        "unassigned.json",
        "unassigned.20260101T000000000000Z.json",
        ".inventory-pending",
        ".inventory-pending-current",
    ),
)
def test_inventory_path_using_a_managed_storage_name_is_rejected(tmp_path, name):
    managed = tmp_path / "state" / "inventories"
    managed.mkdir(parents=True)
    sentinel = managed / "operator-note"
    sentinel.write_bytes(b"private content")
    path = tmp_path / "config.toml"
    path.write_text(
        BASE.replace('path = "inventory.csv"', f'path = "state/inventories/{name}"'),
        encoding="utf-8",
    )

    with pytest.raises(ConfigurationError) as caught:
        load_config(path)

    message = str(caught.value)
    assert str((managed / name).resolve()) in message
    assert str(managed.resolve()) in message
    assert "Move the inventory file out of the managed folder" in message
    assert set(managed.iterdir()) == {sentinel}
    assert sentinel.read_bytes() == b"private content"


@pytest.mark.skipif(os.name != "posix", reason="symlinks need POSIX semantics")
def test_inventory_symlink_into_managed_storage_is_rejected(tmp_path):
    managed = tmp_path / "state" / "inventories"
    managed.mkdir(parents=True)
    target = managed / f"{'a' * 64}.json"
    target.write_bytes(b"[]\n")
    (tmp_path / "inventory.csv").symlink_to(target)
    path = tmp_path / "config.toml"
    path.write_text(BASE, encoding="utf-8")

    with pytest.raises(ConfigurationError) as caught:
        load_config(path)

    message = str(caught.value)
    assert str(target.resolve()) in message
    assert str(managed.resolve()) in message
    assert set(managed.iterdir()) == {target}
    assert target.read_bytes() == b"[]\n"


@pytest.mark.parametrize(
    "name",
    (
        ".INVENTORY-PENDING-CURRENT",
        f"{'A' * 64}.JSON",
        "UNASSIGNED.json",
    ),
)
def test_inventory_path_with_a_case_variant_of_a_managed_storage_name_is_rejected(tmp_path, name):
    managed = tmp_path / "state" / "inventories"
    managed.mkdir(parents=True)
    target = managed / name
    target.write_bytes(b"private content")
    path = tmp_path / "config.toml"
    path.write_text(
        BASE.replace('path = "inventory.csv"', f'path = "state/inventories/{name}"'),
        encoding="utf-8",
    )

    with pytest.raises(ConfigurationError) as caught:
        load_config(path)

    message = str(caught.value)
    assert str(target.resolve()) in message
    assert str(managed.resolve()) in message
    assert set(managed.iterdir()) == {target}
    assert target.read_bytes() == b"private content"


@pytest.mark.parametrize("parent", ("STATE/INVENTORIES", "state/Inventories"))
def test_inventory_path_case_variant_of_a_missing_managed_folder_is_rejected(tmp_path, parent):
    managed = tmp_path / "state" / "inventories"
    name = f"{'a' * 64}.json"
    path = tmp_path / "config.toml"
    path.write_text(
        BASE.replace('path = "inventory.csv"', f'path = "{parent}/{name}"'),
        encoding="utf-8",
    )

    with pytest.raises(ConfigurationError) as caught:
        load_config(path)

    assert str(managed.resolve()) in str(caught.value)


@pytest.mark.skipif(os.name != "posix", reason="symlinks need POSIX semantics")
def test_looping_managed_directory_does_not_block_an_external_inventory(tmp_path, monkeypatch, capsys):
    from cvebeacon.cli import main

    state = tmp_path / "state"
    state.mkdir()
    loop = state / "inventories"
    loop.symlink_to(loop)
    source = tmp_path / "stock.json"
    data = json.dumps(
        [{"asset_id": "asset", "vendor": "vendor", "product": "product", "version": "1"}]
    ).encode("utf-8")
    source.write_bytes(data)
    path = tmp_path / "config.toml"
    path.write_text(
        "[state]\ndatabase = 'state/state.db'\n[inventory]\npath = 'stock.json'\nmanaged = false\n"
        "[inventory.columns]\nasset_id = 'asset_id'\nvendor = 'vendor'\n"
        "product = 'product'\nversion = 'version'\n",
        encoding="utf-8",
    )
    resolved = Path.resolve

    def older_resolve(self, *args, **kwargs):
        if self == loop:
            raise RuntimeError("Symlink loop")
        return resolved(self, *args, **kwargs)

    monkeypatch.setattr(Path, "resolve", older_resolve)
    config = load_config(path)
    assert config.effective_inventory.path == source.resolve()
    assert main(["--config", str(path), "inventory", "validate"]) == 0
    assert "valid: 1 asset(s)" in capsys.readouterr().out
    assert source.read_bytes() == data


@pytest.mark.parametrize("name", ("stock.json", "assets/my-assets.csv"))
def test_inventory_path_inside_managed_storage_with_an_unmanaged_name_is_accepted(tmp_path, name):
    managed = tmp_path / "state" / "inventories"
    managed.mkdir(parents=True)
    path = tmp_path / "config.toml"
    path.write_text(
        BASE.replace('path = "inventory.csv"', f'path = "state/inventories/{name}"'),
        encoding="utf-8",
    )

    config = load_config(path)
    assert config.inventory.path == (managed / name).resolve()


def test_inventory_path_inside_the_client_archive_is_rejected(tmp_path):
    archive = (tmp_path / "state" / "inventories" / ".archive"
               / f"{'a' * 64}-20260101T120000000000Z")
    archive.mkdir(parents=True)
    archived = archive / "archived-inventory.json"
    archived.write_bytes(b"[]\n")
    path = tmp_path / "config.toml"
    path.write_text(
        BASE.replace(
            'path = "inventory.csv"',
            f'path = "state/inventories/.archive/{archive.name}/archived-inventory.json"',
        ),
        encoding="utf-8",
    )

    with pytest.raises(ConfigurationError) as caught:
        load_config(path)

    message = str(caught.value)
    assert "client archive" in message
    assert str(archived.resolve()) in message
    assert archived.read_bytes() == b"[]\n"


@pytest.mark.skipif(os.name != "posix", reason="symlinks need POSIX semantics")
def test_inventory_symlink_into_the_client_archive_is_rejected(tmp_path):
    archive = (tmp_path / "state" / "inventories" / ".archive"
               / f"{'a' * 64}-20260101T120000000000Z")
    archive.mkdir(parents=True)
    archived = archive / "archived-inventory.json"
    archived.write_bytes(b"[]\n")
    (tmp_path / "inventory.csv").symlink_to(archived)
    path = tmp_path / "config.toml"
    path.write_text(BASE, encoding="utf-8")

    with pytest.raises(ConfigurationError, match="client archive"):
        load_config(path)
    assert archived.read_bytes() == b"[]\n"


def test_inventory_path_outside_managed_storage_is_accepted(tmp_path):
    path = tmp_path / "config.toml"
    path.write_text(BASE, encoding="utf-8")
    config = load_config(path)
    assert config.inventory.path == (tmp_path / "inventory.csv").resolve()
    assert not config.inventory_directory.exists()


@pytest.mark.parametrize("filename", ["cvebeacon.example.toml", "examples/json.toml", "examples/yaml.toml", "examples/xlsx.toml"])
def test_example_inventories_include_a_client(filename):
    from cvebeacon.inventory import load_inventory

    config = load_config(Path(__file__).parents[1] / filename)
    asset, = load_inventory(config.inventory)
    assert asset.client == "Example Client"


@pytest.mark.parametrize("agent", [None, "CVEBeacon/0.1", "Example client"])
def test_http_user_agent_follows_version_unless_configured(tmp_path, agent):
    from cvebeacon import __version__
    from cvebeacon.config import HttpConfig
    from cvebeacon.http import HttpClient

    path = tmp_path / "config.toml"
    setting = f'[http]\nuser_agent = "{agent}"\n' if agent else ""
    path.write_text(BASE + setting, encoding="utf-8", newline="\n")
    with HttpClient(load_config(path).http) as client:
        request = client._client.build_request("GET", "https://example.com/")
        assert request.headers["User-Agent"] == (agent or f"CVEBeacon/{__version__}")
    if not agent:
        assert HttpConfig().user_agent == f"CVEBeacon/{__version__}"
