"""Inventory heading display guard regressions."""

import html
import tomllib

import pytest

from cvebeacon import dashboard_config as dc
from cvebeacon.errors import ConfigurationError
from test_dashboard import setup
from test_dashboard_accounts import login
from test_dashboard_config import account_fixture, accounts, form
from test_dashboard_config_fix3 import columns_table, confirm_saved
from test_dashboard_config_structured import _write_config


@pytest.mark.parametrize("heading", [["nested"], {"label": "INLINE-SYNTHETIC-LABEL"}])
def test_container_valued_headings_are_rejected_at_the_validator_boundary(heading):
    document = {
        "inventory": {"path": "inventory.csv", "columns": {"asset_id": heading}},
    }
    with pytest.raises(ConfigurationError, match="Inventory column mappings"):
        dc.check_document(document)
    # The scalar fallback keeps non-text scalar headings available as TOML text.
    dc.check_document({"inventory": {"path": "inventory.csv", "columns": {"asset_id": 7}}})


@pytest.mark.parametrize("heading", [["nested"], {"label": "INLINE-SYNTHETIC-LABEL"}])
def test_container_valued_heading_is_not_rendered_by_the_editor(accounts, heading):
    path = accounts[0].config_path
    document = tomllib.loads(path.read_text(encoding="utf-8"))
    document["inventory"] = {"path": "inventory.csv", "columns": {"asset_id": heading}}
    path.write_text(dc.dumps(document), encoding="utf-8", newline="\n")
    _, _, _, client = accounts
    login(client, "admin")
    before = path.read_bytes()

    response = client.get("/config/inventory")
    assert response.status_code == 400
    assert "INLINE-SYNTHETIC-LABEL" not in html.unescape(response.text)
    assert path.read_bytes() == before


def test_submitted_credential_shaped_heading_is_not_redisplayed(accounts):
    path = _write_config(accounts, columns_table({"asset_id": "asset", "vendor": "vendor"}))
    _, _, _, client = accounts
    login(client, "admin")
    before = path.read_bytes()
    url = "https://secret.example/token/SYNTHETIC-HEADING"

    page = client.get("/config/inventory")
    data = form(page.text)
    data["g0_column_heading_0"] = ""
    data["g0_column_heading_1"] = url
    response = client.post("/config/inventory", data=data)

    assert response.status_code == 400, response.text
    assert url not in html.unescape(response.text)
    assert path.read_bytes() == before


def test_successful_inventory_preview_redacts_credential_shaped_headings(accounts):
    stored = "https://example.invalid/synthetic-column-heading-old"
    marker = "https://example.invalid/synthetic-column-heading"
    path = _write_config(accounts, columns_table({"asset_id": "asset", "product": stored}))
    _, _, _, client = accounts
    login(client, "admin")

    page = client.get("/config/inventory")
    data = form(page.text)
    data["g0_column_heading_1"] = marker
    response = client.post("/config/inventory", data=data)

    assert response.status_code == 200, response.text
    text = html.unescape(response.text)
    assert marker not in text
    assert stored not in text
    assert "Inventory column mapping changed" in text
    assert confirm_saved(client, "inventory", response).status_code == 303
    assert tomllib.loads(path.read_text(encoding="utf-8"))["inventory"]["columns"]["product"] == marker


def test_untouched_nan_heading_does_not_report_a_hidden_change(accounts):
    path = _write_config(accounts, columns_table({"asset_id": "Asset", "product": float("nan")}))
    _, _, _, client = accounts
    login(client, "admin")
    before = path.read_bytes()

    page = client.get("/config/inventory")
    assert page.status_code == 200, page.text
    assert 'name="g0_columns_mode" value="text"' in page.text
    response = client.post("/config/inventory", data=form(page.text))

    assert response.status_code == 200, response.text
    text = html.unescape(response.text)
    assert "Inventory column mapping changed" not in text
    assert "Nothing has changed" in text
    assert path.read_bytes() == before


def test_hidden_heading_change_is_shown_with_a_visible_web_diff(accounts):
    stored = "https://example.invalid/heading-old"
    submitted = "https://example.invalid/heading-new"
    path = _write_config(accounts, columns_table({"asset_id": "Asset", "product": stored}))
    _, _, _, client = accounts
    login(client, "admin")

    page = client.get("/config/inventory")
    data = form(page.text)
    data["g0_column_heading_1"] = submitted
    data["g1_removal_grace_days"] = "45"
    response = client.post("/config/inventory", data=data)

    assert response.status_code == 200, response.text
    text = html.unescape(response.text)
    assert stored not in text
    assert submitted not in text
    assert "Inventory column mapping changed" in text
    assert '"removal_grace_days" = 45' in text
    assert confirm_saved(client, "inventory", response).status_code == 303
    saved = tomllib.loads(path.read_text(encoding="utf-8"))
    assert saved["inventory"]["columns"]["product"] == submitted
    assert saved["web"]["removal_grace_days"] == 45
