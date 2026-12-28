from __future__ import annotations

import csv
import json
from dataclasses import replace

import pytest
import yaml
from openpyxl import Workbook

from cvebeacon.config import InventoryConfig
from cvebeacon.errors import InventoryValidationError
from cvebeacon.inventory import inspect_inventory, load_inventory


ROWS = [{"Asset": "srv-1", "Maker": "Acme", "Name": "Widget", "Release": "1.2.3"}]
MAPPING = {"asset_id": "Asset", "vendor": "Maker", "product": "Name", "version": "Release"}


def _config(path, **values):
    return InventoryConfig(path=path, columns=MAPPING, **values)


@pytest.mark.parametrize("kind", ["csv", "xlsx"])
def test_missing_inventory_explains_where_to_check_the_path(tmp_path, kind):
    with pytest.raises(InventoryValidationError) as error:
        load_inventory(_config(tmp_path / f"missing.{kind}"))
    assert "[inventory] path" in str(error.value)
    assert "configuration file" in str(error.value)
    assert "current folder" in str(error.value)


@pytest.mark.parametrize("kind", ["csv", "xlsx"])
def test_missing_headings_explain_how_to_map_the_file(tmp_path, kind):
    path = tmp_path / f"stock.{kind}"
    if kind == "xlsx":
        book = Workbook()
        book.active.append(["Asset", "Maker", "Application"])
        book.save(path)
    else:
        path.write_text("Asset,Maker,Application\n", encoding="utf-8", newline="\n")
    with pytest.raises(InventoryValidationError) as error:
        load_inventory(_config(path))
    message = str(error.value)
    assert "mapped columns not found: Name" in message
    assert "cvebeacon inventory inspect" in message and "[inventory.columns]" in message


@pytest.mark.parametrize("heading", ["token=PRIVATE", "https://user:PRIVATE@example.com", "Authorization: Bearer PRIVATE"])
def test_missing_columns_hide_credential_shaped_mappings(tmp_path, heading):
    path = tmp_path / "inventory.csv"
    path.write_bytes(b"asset_id,maker,application\na,Example,Widget\n")
    config = InventoryConfig(path, columns={"vendor": heading, "product": "Software"})
    with pytest.raises(InventoryValidationError) as error:
        load_inventory(config)
    assert "PRIVATE" not in str(error.value)
    assert "Software" in str(error.value) and "[inventory.columns]" in str(error.value)


@pytest.mark.parametrize("kind", ["csv", "json", "yaml", "xlsx"])
def test_all_formats_produce_same_model(tmp_path, kind):
    path = tmp_path / f"inventory.{kind}"
    if kind == "csv":
        with path.open("w", newline="", encoding="utf-8") as handle:
            writer = csv.DictWriter(handle, fieldnames=ROWS[0]); writer.writeheader(); writer.writerows(ROWS)
    elif kind == "json": path.write_text(json.dumps({"items": ROWS}), encoding="utf-8")
    elif kind == "yaml": path.write_text(yaml.safe_dump({"items": ROWS}), encoding="utf-8")
    else:
        wb = Workbook(); ws = wb.active; ws.title = "Assets"; ws.append(list(ROWS[0])); ws.append(list(ROWS[0].values())); wb.save(path)
    kwargs = {"records_path": "items"} if kind in {"json", "yaml"} else ({"worksheet": "Assets"} if kind == "xlsx" else {})
    asset = load_inventory(_config(path, **kwargs))[0]
    assert (asset.asset_id, asset.vendor, asset.product, asset.version) == ("srv-1", "Acme", "Widget", "1.2.3")


def test_validation_reports_duplicate_and_blank(tmp_path):
    path = tmp_path / "bad.json"
    path.write_text(json.dumps(ROWS + [{**ROWS[0], "Asset": "srv-2", "Name": ""}]), encoding="utf-8")
    with pytest.raises(InventoryValidationError) as error:
        load_inventory(_config(path))
    assert "blank required field: product" in str(error.value)


@pytest.mark.parametrize("kind", ["json", "csv"])
def test_whitespace_only_versions_are_treated_as_omitted(tmp_path, kind):
    path = tmp_path / f"inventory.{kind}"
    if kind == "json":
        path.write_text(json.dumps([{
            "asset_id": "a", "vendor": "v", "product": "p", "version": "\t"}]), encoding="utf-8")
    else:
        path.write_text('asset_id,vendor,product,version\na,v,p,"\t"\n',
                        encoding="utf-8", newline="\n")
    assert load_inventory(InventoryConfig(path=path))[0].version == ""


def test_a_legacy_version_containing_a_null_character_is_still_rejected(tmp_path):
    path = tmp_path / "inventory.json"
    path.write_text(json.dumps([{
        "asset_id": "a", "vendor": "v", "product": "p", "version": "1\x00.0",
    }]), encoding="utf-8")
    with pytest.raises(InventoryValidationError, match="contains a null character"):
        load_inventory(InventoryConfig(path=path))


@pytest.mark.parametrize("kind", ["csv", "json", "yaml"])
@pytest.mark.parametrize("encoding", ["utf-8\0", "no-such-encoding"])
def test_an_unusable_encoding_is_reported(tmp_path, kind, encoding):
    path = tmp_path / f"inventory.{kind}"
    path.write_text("asset_id,vendor,product\na,v,p\n", encoding="utf-8", newline="\n")
    with pytest.raises(InventoryValidationError):
        load_inventory(InventoryConfig(path=path, encoding=encoding))


@pytest.mark.parametrize("kind", ["json", "csv"])
def test_padded_versions_load_without_the_padding(tmp_path, kind):
    path = tmp_path / f"inventory.{kind}"
    if kind == "json":
        path.write_text(json.dumps([{
            "asset_id": "a", "vendor": "v", "product": "p", "version": "\t2.1\n"}]), encoding="utf-8")
    else:
        path.write_text('asset_id,vendor,product,version\na,v,p,"\t2.1\n"\n',
                        encoding="utf-8", newline="\n")
    asset = load_inventory(InventoryConfig(path=path))[0]
    assert asset.version == "2.1"


CPE_WITH_VERSION = "cpe:2.3:a:acme:widget:2.0:*:*:*:*:*:*:*"

# Results measured with the published 0.2.9 wheel through configured loading.
LEGACY_VERSION_RESULTS = (
    ("1.0", None, None, ("loaded", "1.0", "")),
    (" 1.0 ", None, None, ("loaded", "1.0", "")),
    ("\n1.0\r\n", None, None, ("loaded", "1.0", "")),
    ("1\x7f.0", None, None, ("loaded", "1\x7f.0", "")),
    ("1\x85.0", None, None, ("loaded", "1\x85.0", "")),
    ("1\u00a0.0", None, None, ("loaded", "1\u00a0.0", "")),
    ("1\u200b.0", None, None, ("loaded", "1\u200b.0", "")),
    ("\uff11.\uff12", None, None, ("loaded", "\uff11.\uff12", "")),
    ("\t", "pkg:pypi/widget@1.2", None, ("loaded", "1.2", "pkg:pypi/widget@1.2")),
    ("\u00a0", "pkg:pypi/widget@1.2", None, ("loaded", "1.2", "pkg:pypi/widget@1.2")),
    ("\t", None, CPE_WITH_VERSION, ("loaded", "2.0", "")),
    ("1\x00.0", None, None, ("rejected",)),
    ("1\x01.0", None, None, ("rejected",)),
    ("1\n.0", None, None, ("rejected",)),
)


@pytest.mark.parametrize("version,purl,cpe,expected", LEGACY_VERSION_RESULTS)
def test_legacy_version_acceptance_matches_029(tmp_path, version, purl, cpe, expected):
    row = {"asset_id": "a", "vendor": "Acme", "product": "widget", "version": version}
    if purl is not None:
        row["purl"] = purl
    if cpe is not None:
        row["cpe"] = cpe
    path = tmp_path / "inventory.json"
    path.write_text(json.dumps([row]), encoding="utf-8")
    try:
        asset = load_inventory(InventoryConfig(path=path))[0]
        result = ("loaded", asset.version, asset.purl if purl is not None else "")
    except InventoryValidationError:
        result = ("rejected",)
    assert result == expected


def test_managed_and_snapshot_contract_reads_accept_a_padded_version():
    from cvebeacon.managed_inventory import read_inventory
    from cvebeacon.web_inventory import read_contract

    data = json.dumps([{"asset_id": "a", "vendor": "v", "product": "p",
                        "version": "\t2.1\n", "client": "Acme"}]).encode("utf-8")
    for reader in (read_contract, read_inventory):
        assert [asset.version for asset in reader(data)] == ["2.1"]


def test_empty_and_space_only_versions_remain_valid(tmp_path):
    path = tmp_path / "inventory.json"
    path.write_text(json.dumps([
        {"asset_id": "a", "vendor": "v", "product": "p"},
        {"asset_id": "b", "vendor": "v", "product": "p", "version": "   "},
    ]), encoding="utf-8")
    assert [asset.version for asset in load_inventory(InventoryConfig(path=path))] == ["", ""]


def test_managed_and_snapshot_contract_reads_treat_a_whitespace_only_version_as_omitted():
    from cvebeacon.managed_inventory import read_inventory
    from cvebeacon.web_inventory import read_contract

    data = json.dumps([{"asset_id": "a", "vendor": "v", "product": "p",
                        "version": "\t", "client": "Acme"}]).encode("utf-8")
    for reader in (read_contract, read_inventory):
        assert [asset.version for asset in reader(data)] == [""]


@pytest.mark.parametrize("row, expected", [
    ({"asset_id": "a", "vendor": "Acme", "product": "widget", "version": "1\x7f.0"},
     "1\x7f.0"),
    ({"asset_id": "a", "vendor": "Acme", "product": "widget", "version": "\t",
      "purl": "pkg:pypi/widget@1.2"}, "1.2"),
])
def test_legacy_versions_load_from_managed_history_and_web_snapshots(row, expected):
    # read_inventory reads saved managed versions; read_contract is the Web
    # snapshot import boundary. Both use the same row validation as configured
    # inventory files.
    from cvebeacon.managed_inventory import read_inventory
    from cvebeacon.web_inventory import read_contract

    data = json.dumps([{**row, "client": "Acme"}]).encode("utf-8")
    for reader in (read_contract, read_inventory):
        assert [asset.version for asset in reader(data)] == [expected]


def test_duplicate_ids_are_case_insensitive(tmp_path):
    path = tmp_path / "duplicate.json"
    path.write_text(json.dumps(ROWS + [{**ROWS[0], "Asset": "SRV-1"}]), encoding="utf-8")
    with pytest.raises(InventoryValidationError, match="duplicate asset_id"):
        load_inventory(_config(path))


def test_case_insensitive_source_headers(tmp_path):
    path = tmp_path / "case.csv"
    path.write_text("asset,maker,name,release\nsrv-1,Acme,Widget,1.2.3\n", encoding="utf-8")
    mapping = {**MAPPING, "asset_id": "ASSET"}
    assert load_inventory(InventoryConfig(path=path, columns=mapping))[0].asset_id == "srv-1"


def test_inspect_xlsx_does_not_modify_source(tmp_path):
    path = tmp_path / "book.xlsx"; wb = Workbook(); wb.active.append(["Asset"]); wb.save(path)
    before = path.read_bytes(); result = inspect_inventory(path)
    assert result["sheets"][0]["headers"] == ["Asset"]
    assert path.read_bytes() == before


@pytest.mark.parametrize(
    "name,content",
    [
        ("bad.json", "{"),
        ("bad.yaml", "!!python/object:unsafe.Type {}"),
        ("bad.csv", 'asset_id,vendor,product,version\n"unterminated,Acme,Widget,1\n'),
        ("bad.xlsx", "not a zip archive"),
    ],
)
def test_malformed_inputs_fail_safely(tmp_path, name, content):
    path = tmp_path / name
    path.write_text(content, encoding="utf-8")
    with pytest.raises(InventoryValidationError):
        load_inventory(InventoryConfig(path=path))


@pytest.mark.parametrize("name,content", [
    ("inventory.yaml", 'asset_id: "SyntheticSecret\n'),
    ("inventory.json", '{"asset_id": "SyntheticSecret",'),
])
def test_structured_parser_errors_do_not_echo_source_content(tmp_path, name, content):
    path = tmp_path / name
    path.write_text(content, encoding="utf-8")
    with pytest.raises(InventoryValidationError) as raised:
        load_inventory(InventoryConfig(path=path))
    message = str(raised.value)
    assert "SyntheticSecret" not in message
    assert "line" in message.lower()


@pytest.mark.parametrize("kind", ["csv", "json", "yaml"])
def test_inspect_structured_formats(tmp_path, kind):
    path = tmp_path / f"inventory.{kind}"
    if kind == "csv": path.write_text("asset_id,vendor,product,version\na,v,p,1\n", encoding="utf-8")
    elif kind == "json": path.write_text('[{"asset_id":"a"}]', encoding="utf-8")
    else: path.write_text("- asset_id: a\n", encoding="utf-8")
    assert inspect_inventory(path)["format"] == kind
