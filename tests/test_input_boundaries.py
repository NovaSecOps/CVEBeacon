"""Errors reading inventory, configuration, backups and HTTP replies."""

from contextlib import ExitStack
from unittest.mock import patch

import httpx
import pytest

from cvebeacon import backup
from cvebeacon.config import HttpConfig, load_config
from cvebeacon.errors import ConfigurationError, InventoryValidationError, SourceError
from cvebeacon.http import HttpClient
from cvebeacon.inventory import inspect_inventory, load_inventory
from test_dashboard_inventory import add, deployment, upload
from watch_support import mock_client, write_config

CONFIG = '[inventory]\npath = "inventory.csv"\n'
CSV = "asset_id,vendor,product,version\r\na,Café,São Müller,1\r\n"
DEEP_TOML = "value = " + "[" * 5000 + "]" * 5000


@pytest.mark.parametrize("encoding", ["cp1252", "utf-16"])
def test_csv_encoding_hint_and_retry(tmp_path, encoding):
    path = tmp_path / "config.toml"
    path.write_text(CONFIG, encoding="utf-8", newline="\n")
    csv = tmp_path / "inventory.csv"
    csv.write_bytes(CSV.encode(encoding))
    with pytest.raises(InventoryValidationError, match="CSV UTF-8") as error:
        load_inventory(load_config(path).inventory)
    if encoding == "cp1252":
        assert "line 2" in str(error.value) and "cp1252" in str(error.value)
    with pytest.raises(InventoryValidationError, match="CSV UTF-8"):
        inspect_inventory(csv)
    path.write_text(CONFIG + f'encoding = "{encoding}"\n', encoding="utf-8", newline="\n")
    asset, = load_inventory(load_config(path).inventory)
    assert (asset.vendor, asset.product) == ("Café", "São Müller")


def test_csv_upload_suggests_saving_as_utf8(deployment):
    browser = deployment[-1]
    detail = add(browser)
    error = upload(browser, detail, CSV.encode("cp1252"))
    assert error.status_code == 400
    assert "CSV UTF-8" in error.text and "cp1252" not in error.text
    assert upload(browser, detail, CSV.encode("utf-8-sig")).status_code == 200


@pytest.mark.parametrize("encoding", ["utf-16", "utf-8-sig"])
def test_configuration_encoding_hint(tmp_path, encoding):
    path = tmp_path / "config.toml"
    path.write_bytes(CONFIG.encode(encoding))
    with pytest.raises(ConfigurationError, match="UTF-8 without a byte order mark"):
        load_config(path)


@pytest.mark.parametrize("text", [
    "inventory.path = 123", 'inventory.path = "bad\\u0000path"',
    CONFIG + "[state]\ndatabase = 123",
    CONFIG + "[output]\ndirectory = 123",
    CONFIG + '[[product_mappings]]\nvendor = 123\nproduct = "Widget"\ncpe = "example"',
    DEEP_TOML,
])
def test_configuration_errors(tmp_path, text):
    path = tmp_path / "config.toml"
    path.write_text(text, encoding="utf-8", newline="\n")
    with pytest.raises(ConfigurationError):
        load_config(path)


def test_numeric_records_path_is_reported_when_reading_json(tmp_path):
    path = tmp_path / "config.toml"
    path.write_text('inventory.path = "a.json"\ninventory.records_path = 1', encoding="utf-8", newline="\n")
    (tmp_path / "a.json").write_bytes(b"[]")
    with pytest.raises(InventoryValidationError, match="records_path"):
        load_inventory(load_config(path).inventory)


def test_manifest_decoder_recursion(tmp_path):
    path = tmp_path / "manifest.json"
    path.write_bytes(b"{}")
    with patch("json.loads", side_effect=RecursionError), pytest.raises(backup.BackupError, match="JSON"):
        backup._read_manifest(path)


def test_deep_restored_configuration(tmp_path):
    config = write_config(tmp_path)
    (tmp_path / "copy.toml").write_text(DEEP_TOML, encoding="utf-8", newline="\n")
    manifest = {"secrets": [], "config": {"name": "copy.toml"}}
    with ExitStack() as cleanup, pytest.raises(backup.BackupError, match="not compatible"):
        backup._validate_restored_config(config, tmp_path, manifest, cleanup)


def test_http_decoder_recursion():
    http = mock_client(lambda request: httpx.Response(200, content=b"{}"))
    with patch("json.loads", side_effect=RecursionError), pytest.raises(SourceError, match="invalid JSON"):
        http.get_json("https://example.test", source="test")


@pytest.mark.parametrize("stream", [False, True])
def test_invalid_compressed_reply(stream):
    http = mock_client(lambda request: httpx.Response(200, content=b"bad", headers={"Content-Encoding": "gzip"}))
    with pytest.raises(SourceError, match="compressed"):
        if stream:
            list(http.stream_bytes("https://example.test", source="test", byte_cap=1024))
        else:
            http.get_json("https://example.test", source="test")


def test_bad_proxy(monkeypatch):
    monkeypatch.setenv("no_proxy", "")
    monkeypatch.setenv("https_proxy", "http://example:secret@127.0.0.1:notaport")
    with pytest.raises(SourceError, match="proxy") as error:
        HttpClient(HttpConfig())
    assert "secret" not in str(error.value)


@pytest.mark.parametrize("value", ["café", "line\nbreak", "a\x00b"])
def test_unsendable_user_agent(value):
    with pytest.raises(SourceError, match="user_agent") as error:
        HttpClient(HttpConfig(user_agent=value))
    assert value not in str(error.value)
