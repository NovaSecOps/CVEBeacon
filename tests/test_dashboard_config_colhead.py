"""Inventory column editor heading-mask regressions."""

import html
import tomllib

import pytest

from cvebeacon import dashboard_config as dc
from test_dashboard import setup  # noqa: F401 - exposes the shared fixture dependency
from test_dashboard_accounts import login
from test_dashboard_config import account_fixture, accounts, form
from test_dashboard_config_fix3 import columns_table, confirm_saved
from test_dashboard_config_structured import _BASE, _browser_form, _write_config


SECRET = "https://example.invalid/synthetic-stored-column-heading"
SECRET_NEW = "https://example.invalid/synthetic-replacement-column-heading"
SECRET_OPTIONAL = "https://example.invalid/synthetic-optional-column-heading"


def _assert_hidden(response, *secrets):
    plain = html.unescape(response.text)
    for secret in secrets:
        assert secret
        assert secret not in response.text
        assert secret not in plain
        assert secret.encode("utf-8") not in response.data


def _inline_columns(text):
    return tomllib.loads("value = " + text)["value"]


def _column_value(page, key):
    data = form(page)
    if data.get("g0_columns_mode") == "rows":
        for index in range(int(data["g0_columns_count"])):
            if data[f"g0_column_key_{index}"] == key:
                return data[f"g0_column_heading_{index}"]
        return None
    return _inline_columns(data["g0_columns"]).get(key)


def _assert_marker_rejected(response, *secrets):
    assert response.status_code == 400, response.text
    _assert_hidden(response, *secrets)
    text = html.unescape(response.text).lower()
    assert "reload the form" in text
    assert "enter a replacement heading" in text


def _make_backup_with_http_save(accounts):
    _, _, app, client = accounts
    login(client, "admin")
    page = client.get("/config/http")
    assert page.status_code == 200, page.text
    data = form(page.text)
    data["g0_retries"] = "4"
    preview = client.post("/config/http", data=data)
    assert preview.status_code == 200, preview.text
    saved = client.post("/config/http", data=form(preview.text, "confirm"))
    assert saved.status_code == 303, saved.text
    login(client, "admin")
    editor = app.extensions["dashboard_config"]
    backup = editor.backups()[0]
    return backup, editor.backup_dir / backup


def _write_rollback_live(config, backup_path, **heading_changes):
    document = tomllib.loads(backup_path.read_text(encoding="utf-8"))
    document["inventory"]["columns"].update(heading_changes)
    config.config_path.write_text(dc.dumps(document), encoding="utf-8", newline="\n")


def _rollback_preview(client, backup):
    page = client.get("/config/backups")
    assert page.status_code == 200, page.text
    data = form(page.text)
    data["backup"] = backup
    response = client.post("/config/backups", data=data)
    assert response.status_code == 200, response.text
    return response


def _row_index(page, key):
    data = form(page)
    for index in range(int(data["g0_columns_count"])):
        if data[f"g0_column_key_{index}"] == key:
            return index
    raise AssertionError(f"missing row {key}")


def _set_row_key_and_heading(data, index, key, heading):
    data.setlist(f"g0_column_key_{index}", [key])
    data.setlist(f"g0_column_heading_{index}", [heading])


@pytest.mark.parametrize("mode", ["rows", "text"])
def test_masked_stored_heading_survives_unrelated_save_and_confirm(accounts, mode):
    mapping = {"asset_id": "asset", "vendor": "vendor", "product": SECRET}
    if mode == "text":
        mapping["version"] = 7
    path = _write_config(accounts, columns_table(mapping))
    before = path.read_bytes()
    _, _, _, client = accounts
    login(client, "admin")

    page = client.get("/config/inventory")
    assert page.status_code == 200, page.text
    assert f'name="g0_columns_mode" value="{mode}"' in page.text
    _assert_hidden(page, SECRET)
    mask = _column_value(page.text, "product")
    assert mask and mask != SECRET and SECRET not in mask
    if mode == "text":
        parsed = _inline_columns(form(page.text)["g0_columns"])
        assert parsed["version"] == 7
        assert parsed["product"] == mask

    data = form(page.text)
    data["g1_removal_grace_days"] = "45"
    preview = client.post("/config/inventory", data=data)
    assert preview.status_code == 200, preview.text
    _assert_hidden(preview, SECRET)
    assert "Review changes" in preview.text
    assert '"removal_grace_days" = 45' in html.unescape(preview.text)
    assert path.read_bytes() == before

    saved = confirm_saved(client, "inventory", preview)
    assert saved.status_code == 303, saved.text
    document = tomllib.loads(path.read_text(encoding="utf-8"))
    assert document["inventory"]["columns"] == mapping
    assert document["web"]["removal_grace_days"] == 45


def test_row_actions_mask_stored_heading_and_preserve_it_on_confirm(accounts):
    mapping = {"asset_id": "asset", "vendor": "vendor", "product": SECRET}
    path = _write_config(accounts, columns_table(mapping))
    before = path.read_bytes()
    _, _, _, client = accounts
    login(client, "admin")

    page = client.get("/config/inventory")
    assert page.status_code == 200, page.text
    _assert_hidden(page, SECRET)
    mask = _column_value(page.text, "product")
    assert mask and mask != SECRET

    added = _browser_form(page.text, click=("g0_columns_add", "yes"))
    added.setlist("g0_column_add_key", ["category"])
    added.setlist("g0_column_add_heading", ["kind"])
    response = client.post("/config/inventory", data=added)
    assert response.status_code == 200, response.text
    _assert_hidden(response, SECRET)
    assert mask in html.unescape(response.text)
    assert path.read_bytes() == before

    removed = _browser_form(response.text, click=("g0_columns_remove", "1"))
    response = client.post("/config/inventory", data=removed)
    assert response.status_code == 200, response.text
    _assert_hidden(response, SECRET)
    assert mask in html.unescape(response.text)
    assert path.read_bytes() == before

    preview = client.post("/config/inventory", data=form(response.text))
    assert preview.status_code == 200, preview.text
    _assert_hidden(preview, SECRET)
    saved = confirm_saved(client, "inventory", preview)
    assert saved.status_code == 303, saved.text
    columns = tomllib.loads(path.read_text(encoding="utf-8"))["inventory"]["columns"]
    assert columns == {"asset_id": "asset", "product": SECRET, "category": "kind"}


@pytest.mark.parametrize("mode", ["rows", "text"])
def test_presets_mask_stored_headings_and_preserve_unpatched_credentials(accounts, mode):
    mapping = {
        "asset_id": "asset",
        "vendor": "vendor",
        "product": SECRET,
        "version": "version",
        "purl": SECRET_OPTIONAL,
    }
    if mode == "text":
        mapping["product"] = 7
    path = _write_config(accounts, columns_table(mapping))
    before = path.read_bytes()
    _, _, _, client = accounts
    login(client, "admin")

    page = client.get("/config/inventory")
    assert page.status_code == 200, page.text
    assert f'name="g0_columns_mode" value="{mode}"' in page.text
    _assert_hidden(page, SECRET, SECRET_OPTIONAL)

    data = _browser_form(page.text, click=("preset", "inventory-required-columns"))
    preview = client.post("/config/inventory", data=data)
    assert preview.status_code == 200, preview.text
    _assert_hidden(preview, SECRET, SECRET_OPTIONAL)
    assert path.read_bytes() == before

    saved = confirm_saved(client, "inventory", preview)
    assert saved.status_code == 303, saved.text
    columns = tomllib.loads(path.read_text(encoding="utf-8"))["inventory"]["columns"]
    assert columns == {
        "asset_id": "asset_id",
        "vendor": "vendor",
        "product": "product",
        "version": "version",
        "purl": SECRET_OPTIONAL,
    }


def test_incomplete_preset_draft_masks_stored_heading(accounts):
    mapping = {"asset_id": "asset", "vendor": "vendor", "product": SECRET}
    path = _write_config(accounts, columns_table(mapping))
    before = path.read_bytes()
    _, _, _, client = accounts
    login(client, "admin")

    page = client.get("/config/inventory")
    assert page.status_code == 200, page.text
    mask = _column_value(page.text, "product")
    assert mask and mask != SECRET

    data = _browser_form(page.text, click=("preset", "inventory-required-columns"))
    data.setlist("g0_column_add_key", [""])
    data.setlist("g0_column_add_heading", ["source heading"])
    data.setlist("g0_worksheet", ["Changed"])
    response = client.post("/config/inventory", data=data)
    assert response.status_code == 400, response.text
    _assert_hidden(response, SECRET)
    assert "must select a canonical field" in html.unescape(response.text)
    assert form(response.text)["g0_worksheet"] == "Changed"
    assert _column_value(response.text, "product") == mask
    assert path.read_bytes() == before


def test_incomplete_add_action_draft_masks_stored_heading(accounts):
    mapping = {"asset_id": "asset", "vendor": "vendor", "product": SECRET}
    path = _write_config(accounts, columns_table(mapping))
    before = path.read_bytes()
    _, _, _, client = accounts
    login(client, "admin")

    page = client.get("/config/inventory")
    assert page.status_code == 200, page.text
    mask = _column_value(page.text, "product")
    assert mask and mask != SECRET

    data = _browser_form(page.text, click=("g0_columns_add", "yes"))
    data.setlist("g0_column_add_key", [""])
    data.setlist("g0_column_add_heading", ["source heading"])
    data.setlist("g1_removal_grace_days", ["45"])
    response = client.post("/config/inventory", data=data)
    assert response.status_code == 400, response.text
    _assert_hidden(response, SECRET)
    assert "must select a canonical field" in html.unescape(response.text)
    retained = form(response.text)
    assert retained["g1_removal_grace_days"] == "45"
    assert retained["g0_column_add_heading"] == "source heading"
    assert _column_value(response.text, "product") == mask
    assert path.read_bytes() == before


@pytest.mark.parametrize("mode", ["rows", "text"])
def test_intentional_credential_replacement_is_hidden_and_saved(accounts, mode):
    mapping = {"asset_id": "asset", "vendor": "vendor", "product": SECRET}
    if mode == "text":
        mapping["version"] = 7
    path = _write_config(accounts, columns_table(mapping))
    before = path.read_bytes()
    _, _, _, client = accounts
    login(client, "admin")

    page = client.get("/config/inventory")
    assert page.status_code == 200, page.text
    _assert_hidden(page, SECRET, SECRET_NEW)
    data = form(page.text)
    if mode == "rows":
        index = _row_index(page.text, "product")
        data[f"g0_column_heading_{index}"] = SECRET_NEW
    else:
        parsed = _inline_columns(data["g0_columns"])
        parsed["product"] = SECRET_NEW
        data["g0_columns"] = dc.value(parsed)
    preview = client.post("/config/inventory", data=data)
    assert preview.status_code == 200, preview.text
    _assert_hidden(preview, SECRET, SECRET_NEW)
    assert "Inventory column mapping changed; credential-shaped heading values are hidden." in html.unescape(preview.text)
    assert path.read_bytes() == before

    saved = confirm_saved(client, "inventory", preview)
    assert saved.status_code == 303, saved.text
    columns = tomllib.loads(path.read_text(encoding="utf-8"))["inventory"]["columns"]
    expected = {**mapping, "product": SECRET_NEW}
    assert columns == expected


@pytest.mark.parametrize("mode", ["rows", "text"])
def test_intentional_credential_drop_does_not_disclose_or_restore(accounts, mode):
    mapping = {"asset_id": "asset", "vendor": "vendor", "product": SECRET}
    if mode == "text":
        mapping["version"] = 7
    path = _write_config(accounts, columns_table(mapping))
    _, _, _, client = accounts
    login(client, "admin")

    page = client.get("/config/inventory")
    assert page.status_code == 200, page.text
    _assert_hidden(page, SECRET)
    if mode == "rows":
        index = _row_index(page.text, "product")
        data = _browser_form(page.text, click=("g0_columns_remove", str(index)))
        response = client.post("/config/inventory", data=data)
        assert response.status_code == 200, response.text
        _assert_hidden(response, SECRET)
        preview = client.post("/config/inventory", data=form(response.text))
    else:
        data = form(page.text)
        parsed = _inline_columns(data["g0_columns"])
        parsed.pop("product")
        data["g0_columns"] = dc.value(parsed)
        preview = client.post("/config/inventory", data=data)
    assert preview.status_code == 200, preview.text
    _assert_hidden(preview, SECRET)
    saved = confirm_saved(client, "inventory", preview)
    assert saved.status_code == 303, saved.text
    columns = tomllib.loads(path.read_text(encoding="utf-8"))["inventory"]["columns"]
    assert columns == {key: heading for key, heading in mapping.items() if key != "product"}


def test_rejected_row_edit_masks_stored_and_submitted_headings(accounts):
    mapping = {"asset_id": "asset", "product": SECRET}
    path = _write_config(accounts, columns_table(mapping))
    before = path.read_bytes()
    _, _, _, client = accounts
    login(client, "admin")

    page = client.get("/config/inventory")
    assert page.status_code == 200, page.text
    mask = _column_value(page.text, "product")
    assert mask and mask != SECRET
    data = form(page.text)
    for index in range(int(data["g0_columns_count"])):
        key = data[f"g0_column_key_{index}"]
        if key == "asset_id":
            data[f"g0_column_heading_{index}"] = ""
        elif key == "product":
            data[f"g0_column_heading_{index}"] = SECRET_NEW
    response = client.post("/config/inventory", data=data)
    assert response.status_code == 400, response.text
    _assert_hidden(response, SECRET, SECRET_NEW)
    assert "must include the required asset_id mapping" in html.unescape(response.text)
    assert _column_value(response.text, "product") == mask
    assert path.read_bytes() == before

    fixed = form(response.text)
    for index in range(int(fixed["g0_columns_count"])):
        if fixed[f"g0_column_key_{index}"] == "asset_id":
            fixed[f"g0_column_heading_{index}"] = "asset"
    preview = client.post("/config/inventory", data=fixed)
    assert preview.status_code == 200, preview.text
    _assert_hidden(preview, SECRET, SECRET_NEW)
    saved = confirm_saved(client, "inventory", preview)
    assert saved.status_code == 303, saved.text
    columns = tomllib.loads(path.read_text(encoding="utf-8"))["inventory"]["columns"]
    assert columns == mapping


def test_rejected_toml_edit_masks_stored_and_submitted_headings(accounts):
    mapping = {"asset_id": "asset", "product": SECRET, "vendor": 7}
    path = _write_config(accounts, columns_table(mapping))
    before = path.read_bytes()
    _, _, _, client = accounts
    login(client, "admin")

    page = client.get("/config/inventory")
    assert page.status_code == 200, page.text
    assert 'name="g0_columns_mode" value="text"' in page.text
    mask = _column_value(page.text, "product")
    assert mask and mask != SECRET
    data = form(page.text)
    data["g0_columns"] = (
        '{ "asset_id" = "asset", "product" = ' + dc.value(SECRET_NEW)
        + ', "vendor" = 7 '
    )
    response = client.post("/config/inventory", data=data)
    assert response.status_code == 400, response.text
    _assert_hidden(response, SECRET, SECRET_NEW)
    assert path.read_bytes() == before
    retained = _inline_columns(form(response.text)["g0_columns"])
    assert retained["product"] == mask
    assert retained["vendor"] == 7


def test_copied_generated_mask_is_rejected_without_overwriting_other_key(accounts):
    mapping = {"asset_id": "asset", "vendor": "vendor", "product": SECRET}
    path = _write_config(accounts, columns_table(mapping))
    before = path.read_bytes()
    _, _, _, client = accounts
    login(client, "admin")

    page = client.get("/config/inventory")
    assert page.status_code == 200, page.text
    mask = _column_value(page.text, "product")
    assert mask and mask != SECRET
    data = form(page.text)
    vendor_index = _row_index(page.text, "vendor")
    data[f"g0_column_heading_{vendor_index}"] = mask
    response = client.post("/config/inventory", data=data)
    _assert_marker_rejected(response, SECRET)
    assert mask not in path.read_text(encoding="utf-8")
    assert path.read_bytes() == before
    columns = tomllib.loads(path.read_text(encoding="utf-8"))["inventory"]["columns"]
    assert columns == mapping


def test_existing_literal_placeholder_and_redacted_text_are_preserved(accounts):
    literal_mask = "[hidden-inventory-column-heading:vendor:0123456789abcdef01234567]"
    mapping = {
        "asset_id": "asset",
        "vendor": literal_mask,
        "product": "[redacted]",
        "version": SECRET,
    }
    path = _write_config(accounts, columns_table(mapping))
    before = path.read_bytes()
    _, _, _, client = accounts
    login(client, "admin")

    page = client.get("/config/inventory")
    assert page.status_code == 200, page.text
    _assert_hidden(page, SECRET)
    text = html.unescape(page.text)
    assert literal_mask in text
    assert "[redacted]" in text
    mask = _column_value(page.text, "version")
    assert mask and mask != SECRET

    data = form(page.text)
    data["g1_removal_grace_days"] = "45"
    preview = client.post("/config/inventory", data=data)
    assert preview.status_code == 200, preview.text
    _assert_hidden(preview, SECRET)
    assert path.read_bytes() == before
    saved = confirm_saved(client, "inventory", preview)
    assert saved.status_code == 303, saved.text
    document = tomllib.loads(path.read_text(encoding="utf-8"))
    assert document["inventory"]["columns"] == mapping
    assert document["web"]["removal_grace_days"] == 45


def test_ordinary_redacted_literal_can_replace_a_credential_heading(accounts):
    mapping = {"asset_id": "asset", "product": SECRET}
    path = _write_config(accounts, columns_table(mapping))
    _, _, _, client = accounts
    login(client, "admin")

    page = client.get("/config/inventory")
    assert page.status_code == 200, page.text
    data = form(page.text)
    index = _row_index(page.text, "product")
    data[f"g0_column_heading_{index}"] = "[redacted]"
    preview = client.post("/config/inventory", data=data)
    assert preview.status_code == 200, preview.text
    _assert_hidden(preview, SECRET)
    assert "Inventory column mapping changed" in html.unescape(preview.text)
    saved = confirm_saved(client, "inventory", preview)
    assert saved.status_code == 303, saved.text
    columns = tomllib.loads(path.read_text(encoding="utf-8"))["inventory"]["columns"]
    assert columns == {"asset_id": "asset", "product": "[redacted]"}


def test_reordered_rows_keep_masks_bound_to_their_keys(accounts):
    mapping = {"asset_id": "asset", "vendor": "vendor", "product": SECRET}
    path = _write_config(accounts, columns_table(mapping))
    _, _, _, client = accounts
    login(client, "admin")

    page = client.get("/config/inventory")
    assert page.status_code == 200, page.text
    _assert_hidden(page, SECRET)
    data = _browser_form(page.text)
    first = _row_index(page.text, "vendor")
    second = _row_index(page.text, "product")
    key_first = data[f"g0_column_key_{first}"]
    key_second = data[f"g0_column_key_{second}"]
    heading_first = data[f"g0_column_heading_{first}"]
    heading_second = data[f"g0_column_heading_{second}"]
    _set_row_key_and_heading(data, first, key_second, heading_second)
    _set_row_key_and_heading(data, second, key_first, heading_first)
    preview = client.post("/config/inventory", data=data)
    assert preview.status_code == 200, preview.text
    _assert_hidden(preview, SECRET)
    saved = confirm_saved(client, "inventory", preview)
    assert saved.status_code == 303, saved.text
    columns = tomllib.loads(path.read_text(encoding="utf-8"))["inventory"]["columns"]
    assert columns == {"asset_id": "asset", "product": SECRET, "vendor": "vendor"}


def test_renamed_key_with_mask_is_rejected_without_dropping_or_copying(accounts):
    mapping = {"asset_id": "asset", "vendor": "vendor", "product": SECRET}
    path = _write_config(accounts, columns_table(mapping))
    before = path.read_bytes()
    _, _, _, client = accounts
    login(client, "admin")

    page = client.get("/config/inventory")
    assert page.status_code == 200, page.text
    mask = _column_value(page.text, "product")
    assert mask and mask != SECRET
    data = form(page.text)
    index = _row_index(page.text, "product")
    data[f"g0_column_key_{index}"] = "category"
    response = client.post("/config/inventory", data=data)
    _assert_marker_rejected(response, SECRET)
    assert mask not in path.read_text(encoding="utf-8")
    assert path.read_bytes() == before
    columns = tomllib.loads(path.read_text(encoding="utf-8"))["inventory"]["columns"]
    assert columns == mapping


def test_duplicate_mapping_with_mask_is_rejected_without_disclosure(accounts):
    mapping = {"asset_id": "asset", "vendor": "vendor", "product": SECRET}
    path = _write_config(accounts, columns_table(mapping))
    before = path.read_bytes()
    _, _, _, client = accounts
    login(client, "admin")

    page = client.get("/config/inventory")
    assert page.status_code == 200, page.text
    data = form(page.text)
    index = _row_index(page.text, "product")
    data[f"g0_column_key_{index}"] = "vendor"
    response = client.post("/config/inventory", data=data)
    assert response.status_code == 400, response.text
    _assert_hidden(response, SECRET)
    assert "must map each canonical inventory field only once" in html.unescape(response.text)
    assert path.read_bytes() == before


def test_stale_version_submission_is_rejected_without_disclosure(accounts):
    mapping = {"asset_id": "asset", "product": SECRET}
    path = _write_config(accounts, columns_table(mapping))
    _, _, _, client = accounts
    login(client, "admin")

    page = client.get("/config/inventory")
    assert page.status_code == 200, page.text
    data = form(page.text)
    document = tomllib.loads(path.read_text(encoding="utf-8"))
    document["web"] = {"removal_grace_days": 45}
    path.write_text(dc.dumps(document), encoding="utf-8", newline="\n")
    before = path.read_bytes()
    response = client.post("/config/inventory", data=data)
    assert response.status_code == 409, response.text
    _assert_hidden(response, SECRET)
    assert path.read_bytes() == before


def test_stale_mask_from_previous_version_is_rejected(accounts):
    mapping = {"asset_id": "asset", "product": SECRET}
    path = _write_config(accounts, columns_table(mapping))
    _, _, _, client = accounts
    login(client, "admin")

    page = client.get("/config/inventory")
    assert page.status_code == 200, page.text
    old_mask = _column_value(page.text, "product")
    assert old_mask and old_mask != SECRET
    document = tomllib.loads(path.read_text(encoding="utf-8"))
    document["inventory"]["columns"]["product"] = SECRET_NEW
    path.write_text(dc.dumps(document), encoding="utf-8", newline="\n")
    before = path.read_bytes()

    page = client.get("/config/inventory")
    assert page.status_code == 200, page.text
    _assert_hidden(page, SECRET, SECRET_NEW)
    new_mask = _column_value(page.text, "product")
    assert new_mask and new_mask not in {SECRET, SECRET_NEW, old_mask}
    data = form(page.text)
    index = _row_index(page.text, "product")
    data[f"g0_column_heading_{index}"] = old_mask
    response = client.post("/config/inventory", data=data)
    _assert_marker_rejected(response, SECRET, SECRET_NEW)
    assert old_mask not in path.read_text(encoding="utf-8")
    assert path.read_bytes() == before
    columns = tomllib.loads(path.read_text(encoding="utf-8"))["inventory"]["columns"]
    assert columns == {"asset_id": "asset", "product": SECRET_NEW}


def test_stale_mask_after_unrelated_change_is_rejected(accounts):
    mapping = {"asset_id": "asset", "product": SECRET}
    path = _write_config(accounts, columns_table(mapping))
    _, _, _, client = accounts
    login(client, "admin")

    page = client.get("/config/inventory")
    assert page.status_code == 200, page.text
    old_mask = _column_value(page.text, "product")
    assert old_mask and old_mask != SECRET
    document = tomllib.loads(path.read_text(encoding="utf-8"))
    document["web"] = {"removal_grace_days": 45}
    path.write_text(dc.dumps(document), encoding="utf-8", newline="\n")
    before = path.read_bytes()

    page = client.get("/config/inventory")
    assert page.status_code == 200, page.text
    _assert_hidden(page, SECRET)
    new_mask = _column_value(page.text, "product")
    assert new_mask and new_mask not in {SECRET, old_mask}
    data = form(page.text)
    index = _row_index(page.text, "product")
    data[f"g0_column_heading_{index}"] = old_mask
    response = client.post("/config/inventory", data=data)
    _assert_marker_rejected(response, SECRET)
    assert path.read_bytes() == before
    columns = tomllib.loads(path.read_text(encoding="utf-8"))["inventory"]["columns"]
    assert columns == mapping


def test_absent_columns_table_rejects_generated_marker_in_existing_row(accounts):
    marker = "[hidden-inventory-column-heading:product:0123456789abcdef01234567]"
    path = _write_config(accounts, "")
    before = path.read_bytes()
    _, _, _, client = accounts
    login(client, "admin")

    page = client.get("/config/inventory")
    assert page.status_code == 200, page.text
    assert 'name="g0_columns_mode" value="rows"' in page.text
    data = form(page.text)
    index = _row_index(page.text, "product")
    data[f"g0_column_heading_{index}"] = marker
    response = client.post("/config/inventory", data=data)
    _assert_marker_rejected(response)
    assert marker not in path.read_text(encoding="utf-8")
    assert path.read_bytes() == before


def test_absent_columns_table_rejects_generated_marker_in_add_row(accounts):
    marker = "[hidden-inventory-column-heading:product:0123456789abcdef01234567]"
    path = _write_config(accounts, "")
    before = path.read_bytes()
    _, _, _, client = accounts
    login(client, "admin")

    page = client.get("/config/inventory")
    assert page.status_code == 200, page.text
    data = form(page.text)
    data["g0_column_add_key"] = "category"
    data["g0_column_add_heading"] = marker
    response = client.post("/config/inventory", data=data)
    _assert_marker_rejected(response)
    assert marker not in path.read_text(encoding="utf-8")
    assert path.read_bytes() == before


def test_absent_columns_table_rejects_generated_marker_from_add_row_action(accounts):
    marker = "[hidden-inventory-column-heading:product:0123456789abcdef01234567]"
    path = _write_config(accounts, "")
    before = path.read_bytes()
    _, _, _, client = accounts
    login(client, "admin")

    page = client.get("/config/inventory")
    assert page.status_code == 200, page.text
    data = _browser_form(page.text, click=("g0_columns_add", "yes"))
    data.setlist("g0_column_add_key", ["category"])
    data.setlist("g0_column_add_heading", [marker])
    response = client.post("/config/inventory", data=data)
    _assert_marker_rejected(response)
    assert marker not in path.read_text(encoding="utf-8")
    assert path.read_bytes() == before


def test_rollback_preview_masks_changed_inventory_headings_and_keeps_notice(accounts):
    config, _, _, client = accounts
    mapping = {"asset_id": "asset", "vendor": "vendor", "product": SECRET}
    path = _write_config(accounts, columns_table(mapping))
    backup, backup_path = _make_backup_with_http_save(accounts)
    _write_rollback_live(config, backup_path, product=SECRET_NEW)

    response = _rollback_preview(client, backup)
    _assert_hidden(response, SECRET, SECRET_NEW)
    text = html.unescape(response.text)
    assert "Inventory column mapping changed; credential-shaped heading values are hidden." in text
    assert "No differences to show" not in text

    saved = client.post("/config/backups", data=form(response.text, "confirm"))
    assert saved.status_code == 303, saved.text
    restored = tomllib.loads(path.read_text(encoding="utf-8"))
    assert restored["inventory"]["columns"] == mapping


def test_rollback_preview_masks_unchanged_context_inventory_heading(accounts):
    config, _, _, client = accounts
    mapping = {"asset_id": "asset", "vendor": "vendor", "product": SECRET}
    path = _write_config(accounts, columns_table(mapping))
    backup, backup_path = _make_backup_with_http_save(accounts)
    _write_rollback_live(config, backup_path, vendor="vendor-v2")

    response = _rollback_preview(client, backup)
    _assert_hidden(response, SECRET)
    text = html.unescape(response.text)
    assert '"product" = "[redacted]"' in text
    assert "vendor-v2" in text
    assert "Inventory column mapping changed; credential-shaped heading values are hidden." not in text

    saved = client.post("/config/backups", data=form(response.text, "confirm"))
    assert saved.status_code == 303, saved.text
    restored = tomllib.loads(path.read_text(encoding="utf-8"))
    assert restored["inventory"]["columns"] == mapping


def test_rollback_redaction_preserves_url_keys(accounts):
    document = {
        "url": "https://example.invalid/raw-url",
        "nested": {"webhook_url": "https://example.invalid/nested-url"},
        "inventory": {"columns": {"product": SECRET}},
    }
    result = dc.redacted(document)
    assert result["url"] == "[redacted]"
    assert result["nested"]["webhook_url"] == "[redacted]"
    assert result["inventory"]["columns"]["product"] == "[redacted]"
    assert document["inventory"]["columns"]["product"] == SECRET


def test_text_mode_rejects_copied_marker_between_keys(accounts):
    mapping = {"asset_id": "asset", "product": SECRET, "purl": SECRET_OPTIONAL, "version": 7}
    path = _write_config(accounts, columns_table(mapping))
    before = path.read_bytes()
    _, _, _, client = accounts
    login(client, "admin")

    page = client.get("/config/inventory")
    assert page.status_code == 200, page.text
    assert 'name="g0_columns_mode" value="text"' in page.text
    _assert_hidden(page, SECRET, SECRET_OPTIONAL)
    data = form(page.text)
    parsed = _inline_columns(data["g0_columns"])
    parsed["purl"] = _inline_columns(data["g0_columns"])["product"]
    data["g0_columns"] = dc.value(parsed)
    response = client.post("/config/inventory", data=data)
    _assert_marker_rejected(response, SECRET, SECRET_OPTIONAL)
    assert path.read_bytes() == before


def test_text_mode_preset_rejects_mismatched_marker_on_unpatched_key(accounts):
    mapping = {"asset_id": "asset", "product": 7, "purl": SECRET_OPTIONAL}
    path = _write_config(accounts, columns_table(mapping))
    before = path.read_bytes()
    _, _, _, client = accounts
    login(client, "admin")

    page = client.get("/config/inventory")
    assert page.status_code == 200, page.text
    assert 'name="g0_columns_mode" value="text"' in page.text
    data = _browser_form(page.text, click=("preset", "inventory-required-columns"))
    parsed = _inline_columns(data["g0_columns"])
    parsed["purl"] = "[hidden-inventory-column-heading:product:0123456789abcdef01234567]"
    data.setlist("g0_columns", [dc.value(parsed)])
    response = client.post("/config/inventory", data=data)
    _assert_marker_rejected(response, SECRET_OPTIONAL)
    assert path.read_bytes() == before


def test_windows_line_endings_and_verbatim_copy_preserve_mask(accounts):
    heading = "https://example.invalid/synthetic-crlf\r\nheading"
    secret_part = "https://example.invalid/synthetic-crlf"
    mapping = {"asset_id": "asset", "product": heading}
    content = (columns_table(mapping) + _BASE).replace("\n", "\r\n")
    path = accounts[0].config_path
    path.write_bytes(content.encode("utf-8"))
    assert b"\r\n" in path.read_bytes()
    _, _, _, client = accounts
    login(client, "admin")

    page = client.get("/config/inventory")
    assert page.status_code == 200, page.text
    assert 'name="g0_columns_mode" value="text"' in page.text
    _assert_hidden(page, heading, secret_part)
    mask = _column_value(page.text, "product")
    assert mask and mask != heading

    preview = client.post("/config/inventory", data=form(page.text))
    assert preview.status_code == 200, preview.text
    _assert_hidden(preview, heading, secret_part)
    assert "Nothing has changed" in html.unescape(preview.text)
    saved = confirm_saved(client, "inventory", preview)
    assert saved.status_code == 303, saved.text
    columns = tomllib.loads(path.read_text(encoding="utf-8"))["inventory"]["columns"]
    assert columns == mapping
