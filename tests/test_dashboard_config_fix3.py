"""Structured inventory column mapping review regressions."""

import html
import re
import tomllib

import pytest

from cvebeacon import dashboard_config as dc
from cvebeacon.config import CANONICAL_FIELDS, OPTIONAL_FIELDS, load_config
from test_dashboard import setup
from test_dashboard_accounts import login
from test_dashboard_config import account_fixture, accounts, form
from test_dashboard_config_structured import _browser_form, _write_config


def columns_table(mapping):
    lines = ["[inventory.columns]"]
    lines.extend(f"{dc.value(key)} = {dc.value(heading)}" for key, heading in mapping.items())
    return "\n".join(lines) + "\n\n"


def confirm_saved(client, section, response):
    assert response.status_code == 200, response.text
    return client.post("/config/" + section, data=form(response.text, "confirm"))


def _full_mapping():
    return {key: key.replace("_", " ") for key in (*CANONICAL_FIELDS, *OPTIONAL_FIELDS)}


def test_full_column_mapping_previews_edits_and_removes_at_limit(accounts):
    path = _write_config(accounts, columns_table(_full_mapping()))
    _, _, _, client = accounts
    login(client, "admin")
    before = path.read_bytes()

    page = client.get("/config/inventory")
    assert page.status_code == 200, page.text
    assert 'name="g0_columns_remove"' in page.text
    assert 'name="g0_column_add_key"' not in page.text
    unchanged = _browser_form(page.text)
    preview_response = client.post("/config/inventory", data=unchanged)
    assert preview_response.status_code == 200, preview_response.text
    assert "Nothing has changed" in preview_response.text
    assert path.read_bytes() == before

    changed = _browser_form(page.text)
    changed.setlist("g0_column_heading_0", ["asset-key-edited"])
    edited = client.post("/config/inventory", data=changed)
    assert edited.status_code == 200, edited.text
    assert "asset-key-edited" in html.unescape(edited.text)
    assert confirm_saved(client, "inventory", edited).status_code == 303
    assert tomllib.loads(path.read_text(encoding="utf-8"))["inventory"]["columns"]["asset_id"] == "asset-key-edited"

    limited = client.get("/config/inventory")
    removed = _browser_form(limited.text, click=("g0_columns_remove", "1"))
    response = client.post("/config/inventory", data=removed)
    assert response.status_code == 200, response.text
    assert 'name="g0_columns_count" value="11"' in response.text
    preview_response = client.post("/config/inventory", data=_browser_form(response.text))
    assert preview_response.status_code == 200, preview_response.text
    assert confirm_saved(client, "inventory", preview_response).status_code == 303
    columns = tomllib.loads(path.read_text(encoding="utf-8"))["inventory"]["columns"]
    assert set(columns) == set(_full_mapping()) - {"vendor"}
    assert columns["asset_id"] == "asset-key-edited"


def test_multiline_column_heading_uses_toml_fallback_and_keeps_the_heading(accounts):
    heading = "Product\nname"
    path = _write_config(accounts, columns_table({"asset_id": "asset", "product": heading}))
    _, _, _, client = accounts
    login(client, "admin")
    before = path.read_bytes()

    page = client.get("/config/inventory")
    assert page.status_code == 200, page.text
    assert 'name="g0_columns_mode" value="text"' in page.text
    assert 'name="g0_column_heading_' not in page.text
    data = form(page.text)
    # A browser normalizes single-line input values. The textarea path must not
    # depend on that behaviour.
    for name in list(data):
        if re.fullmatch(r"g0_column_heading_[0-9]+", name):
            data[name] = data[name].replace("\r", "").replace("\n", "")
    preview_response = client.post("/config/inventory", data=data)
    assert preview_response.status_code == 200, preview_response.text
    assert "Nothing has changed" in preview_response.text
    assert path.read_bytes() == before
    assert confirm_saved(client, "inventory", preview_response).status_code == 303
    saved = path.read_text(encoding="utf-8")
    assert tomllib.loads(saved)["inventory"]["columns"]["product"] == heading
    assert dc.value(heading) in saved


@pytest.mark.parametrize("heading", [
    "Product\x00Name", "Product\tName", "Product\rName", "Product\nName",
    "Product\ufffdName",
])
def test_unrepresentable_heading_uses_the_toml_fallback_and_survives_a_save(accounts, heading):
    path = _write_config(accounts, columns_table({"asset_id": "asset", "product": heading}))
    _, _, _, client = accounts
    login(client, "admin")

    page = client.get("/config/inventory")
    assert page.status_code == 200, page.text
    assert 'name="g0_columns_mode" value="text"' in page.text
    assert 'name="g0_column_heading_' not in page.text
    preview_response = client.post("/config/inventory", data=form(page.text))
    assert preview_response.status_code == 200, preview_response.text
    assert "Nothing has changed" in preview_response.text
    assert confirm_saved(client, "inventory", preview_response).status_code == 303
    saved = path.read_text(encoding="utf-8")
    assert dc.value(heading) in saved
    assert tomllib.loads(saved)["inventory"]["columns"]["product"] == heading


def test_duplicate_mapping_preview_keeps_heading_web_edit_and_added_row(accounts):
    path = _write_config(accounts, columns_table({"asset_id": "asset", "vendor": "vendor", "product": "product"}))
    _, _, _, client = accounts
    login(client, "admin")
    before = path.read_bytes()

    page = client.get("/config/inventory")
    data = form(page.text)
    data["g0_column_heading_0"] = "changed asset heading"
    data["g1_removal_grace_days"] = "45"
    data["g0_column_add_key"] = "category"
    data["g0_column_add_heading"] = "kind"
    data["g0_column_key_1"] = "asset_id"
    response = client.post("/config/inventory", data=data)

    assert response.status_code == 400, response.text
    assert path.read_bytes() == before
    retained = form(response.text)
    assert retained["g0_column_heading_0"] == "changed asset heading"
    assert retained["g1_removal_grace_days"] == "45"
    assert retained["g0_column_key_3"] == "category"
    assert retained["g0_column_heading_3"] == "kind"


def test_add_mapping_duplicate_keeps_the_editor_draft(accounts):
    path = _write_config(accounts, columns_table({"asset_id": "asset", "vendor": "vendor", "product": "product"}))
    _, _, _, client = accounts
    login(client, "admin")
    before = path.read_bytes()

    page = client.get("/config/inventory")
    data = _browser_form(page.text, click=("g0_columns_add", "yes"))
    data.setlist("g0_column_add_key", ["asset_id"])
    data.setlist("g0_column_add_heading", ["duplicate asset"])
    data.setlist("g1_removal_grace_days", ["45"])
    response = client.post("/config/inventory", data=data)

    assert response.status_code == 400, response.text
    assert path.read_bytes() == before
    assert 'name="g0_columns_add" value="yes"' in response.text
    retained = form(response.text)
    assert retained["g1_removal_grace_days"] == "45"
    assert retained["g0_column_key_3"] == "asset_id"
    assert retained["g0_column_heading_3"] == "duplicate asset"


def test_add_mapping_without_a_canonical_field_keeps_the_draft(accounts):
    path = _write_config(accounts, columns_table({"asset_id": "asset", "vendor": "vendor", "product": "product"}))
    _, _, _, client = accounts
    login(client, "admin")
    before = path.read_bytes()

    page = client.get("/config/inventory")
    data = _browser_form(page.text, click=("g0_columns_add", "yes"))
    data.setlist("g0_column_heading_0", ["changed asset heading"])
    data.setlist("g1_removal_grace_days", ["45"])
    data.setlist("g0_column_add_key", [""])
    data.setlist("g0_column_add_heading", ["kind"])
    response = client.post("/config/inventory", data=data)

    assert response.status_code == 400, response.text
    assert "select a canonical field" in html.unescape(response.text)
    assert path.read_bytes() == before
    retained = form(response.text)
    assert retained["g0_column_heading_0"] == "changed asset heading"
    assert retained["g1_removal_grace_days"] == "45"
    assert retained["g0_column_add_key"] == ""
    assert retained["g0_column_add_heading"] == "kind"
    assert retained["g0_columns_count"] == "3"


def test_add_mapping_with_an_empty_heading_keeps_the_draft(accounts):
    path = _write_config(accounts, columns_table({"asset_id": "asset", "vendor": "vendor", "product": "product"}))
    _, _, _, client = accounts
    login(client, "admin")
    before = path.read_bytes()

    page = client.get("/config/inventory")
    data = _browser_form(page.text, click=("g0_columns_add", "yes"))
    data.setlist("g0_column_heading_0", ["changed asset heading"])
    data.setlist("g1_removal_grace_days", ["45"])
    data.setlist("g0_column_add_key", ["category"])
    data.setlist("g0_column_add_heading", [""])
    response = client.post("/config/inventory", data=data)

    assert response.status_code == 400, response.text
    assert "enter a source heading" in html.unescape(response.text)
    assert path.read_bytes() == before
    retained = form(response.text)
    assert retained["g0_column_heading_0"] == "changed asset heading"
    assert retained["g1_removal_grace_days"] == "45"
    assert retained["g0_column_add_key"] == "category"
    assert retained["g0_column_add_heading"] == ""
    assert retained["g0_columns_count"] == "3"


def test_removing_asset_id_mapping_reports_incomplete_mapping_with_draft(accounts):
    path = _write_config(accounts, columns_table({"asset_id": "asset", "vendor": "vendor", "product": "product"}))
    _, _, _, client = accounts
    login(client, "admin")
    before = path.read_bytes()

    page = client.get("/config/inventory")
    data = _browser_form(page.text, click=("g0_columns_remove", "0"))
    data.setlist("g1_removal_grace_days", ["45"])
    response = client.post("/config/inventory", data=data)

    assert response.status_code == 400, response.text
    assert "required asset_id" in html.unescape(response.text)
    assert path.read_bytes() == before
    retained = form(response.text)
    assert retained["g1_removal_grace_days"] == "45"
    assert retained["g0_columns_count"] == "2"
    assert retained["g0_column_key_0"] == "vendor"


def test_dormant_incomplete_mapping_does_not_block_a_web_edit(accounts):
    path = accounts[0].config_path
    document = {
        "watch": {"enabled": True},
        "inventory": {"columns": {"product": "Product"}},
        "state": {"database": "state.db"},
        "output": {"directory": "reports"},
        "sources": {f"{name}_enabled": False for name in
                    ("nvd", "cve", "euvd", "cisa_kev", "eu_kev", "epss")},
    }
    path.write_text(dc.dumps(document), encoding="utf-8", newline="\n")
    _, _, _, client = accounts
    login(client, "admin")

    page = client.get("/config/inventory")
    assert page.status_code == 200, page.text
    data = form(page.text)
    data["g1_removal_grace_days"] = "45"
    response = client.post("/config/inventory", data=data)
    assert response.status_code == 200, response.text
    assert confirm_saved(client, "inventory", response).status_code == 303
    saved = tomllib.loads(path.read_text(encoding="utf-8"))
    assert saved["inventory"]["columns"] == {"product": "Product"}
    assert load_config(path).web.removal_grace_days == 45


def test_inventory_default_submitter_previews_without_removing_a_row(accounts):
    path = _write_config(accounts, columns_table({"product": "Product", "asset_id": "Asset"}))
    _, _, _, client = accounts
    login(client, "admin")

    page = client.get("/config/inventory")
    assert page.status_code == 200, page.text
    forms = re.findall(r"<form\b[^>]*>(.*?)</form>", page.text, re.S)
    markup = next(source for source in forms if 'name="action" value="preview"' in source)
    buttons = re.findall(r"<button\b(?=[^>]*\btype=\"submit\")[^>]*>.*?</button>", markup, re.S)
    assert buttons
    assert "Validate and preview" in buttons[0]
    assert 'class="btn"' in buttons[0]
    assert "tabindex" not in buttons[0]
    assert 'name="g0_columns_remove"' in page.text
    assert 'name="g0_columns_add"' in page.text

    data = _browser_form(page.text)
    attributes = dict(re.findall(r'([\w-]+)="([^"]*)"', buttons[0]))
    if attributes.get("name"):
        # Implicit submission includes the default submitter's name and value.
        data.setlist(attributes["name"], [html.unescape(attributes.get("value", ""))])
    data.setlist("g1_removal_grace_days", ["45"])
    response = client.post("/config/inventory", data=data)

    assert response.status_code == 200, response.text
    assert '"removal_grace_days" = 45' in html.unescape(response.text)
    assert confirm_saved(client, "inventory", response).status_code == 303
    saved = tomllib.loads(path.read_text(encoding="utf-8"))
    assert saved["inventory"]["columns"] == {"product": "Product", "asset_id": "Asset"}
    assert saved["web"]["removal_grace_days"] == 45


def test_column_action_keeps_checkbox_edits(accounts):
    _write_config(accounts, columns_table({"asset_id": "Asset", "product": "Product"}))
    client = accounts[3]
    login(client, "admin")
    page = client.get("/config/inventory")
    data = _browser_form(page.text, click=("g0_columns_remove", "1"))
    data["g0_web_snapshots_on"] = "yes"
    response = client.post("/config/inventory", data=data)
    assert response.status_code == 200
    draft = _browser_form(response.text)
    assert draft["g0_web_snapshots"] == "true" and draft["g0_web_snapshots_on"] == "yes"
    assert draft["g0_managed"] == "" and draft["g0_managed_on"] == "yes"
