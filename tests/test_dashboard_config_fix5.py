"""Unchanged settings saves must not rewrite the configuration file."""

import tomllib

import pytest

from cvebeacon import dashboard_config as dc
from cvebeacon.config import load_config
from test_dashboard import setup
from test_dashboard_accounts import login
from test_dashboard_config import account_fixture, accounts, form
from test_dashboard_config_fix3 import confirm_saved
from test_dashboard_rule_builder import page_form


def document_paths(*, web=False, sources=False):
    document = {
        "inventory": {"path": "inventory.csv"},
        "state": {"database": "state.db"},
        "output": {"directory": "reports"},
    }
    if web:
        document["web"] = {
            "inventory_sync": "review",
            "removal_grace_days": 21,
            "inventory_auto_remove": True,
        }
    if sources:
        document["sources"] = {
            "nvd_enabled": False,
            "cve_enabled": False,
            "euvd_enabled": False,
            "cisa_kev_enabled": False,
            "eu_kev_enabled": False,
            "epss_enabled": False,
            "vulncheck_enabled": False,
        }
    return document


def replace_config(accounts, document, comment="# synthetic configuration format\n"):
    path = accounts[0].config_path
    path.write_text(comment + dc.dumps(document), encoding="utf-8", newline="\n")
    return path


@pytest.mark.parametrize("section", list(dc.SECTIONS))
@pytest.mark.parametrize("web_present", [False, True])
@pytest.mark.parametrize("sources_present", [False, True])
def test_untouched_settings_save_does_not_rewrite_the_file(accounts, section, web_present, sources_present):
    path = replace_config(accounts, document_paths(web=web_present, sources=sources_present))
    _, _, _, client = accounts
    login(client, "admin")
    before = path.read_bytes()

    page = client.get("/config/" + section)
    assert page.status_code == 200, page.text
    data = page_form(page.text) if section == "rules" else form(page.text)
    preview_response = client.post("/config/" + section, data=data)
    assert preview_response.status_code == 200, preview_response.text
    assert "Nothing has changed" in preview_response.text
    assert path.read_bytes() == before
    confirm_data = (page_form(preview_response.text, "confirm") if section == "rules"
                    else form(preview_response.text, "confirm"))
    saved = client.post("/config/" + section, data=confirm_data)
    assert saved.status_code == 303, saved.text
    assert path.read_bytes() == before
    message = client.get(saved.headers["Location"])
    assert "Nothing has changed" in message.text


@pytest.mark.parametrize("kind", ["env", "file"])
def test_untouched_sources_save_keeps_key_order_and_vulncheck_reference(accounts, monkeypatch, kind):
    config = accounts[0]
    path = config.config_path
    key_file = path.parent / "vulncheck-key"
    key_file.write_text("synthetic token\n", encoding="utf-8", newline="\n")
    key_file.chmod(0o600)
    sources = {name + "_enabled": False for name in
               ("nvd", "cve", "euvd", "cisa_kev", "eu_kev", "epss")}
    sources["vulncheck_enabled"] = True
    if kind == "env":
        sources["vulncheck_api_key_env"] = "VULNCHECK_API_TOKEN"
        monkeypatch.setenv("VULNCHECK_API_TOKEN", "synthetic token")
    else:
        monkeypatch.delenv("VULNCHECK_API_TOKEN", raising=False)
        sources["vulncheck_api_key_file"] = key_file.name
    sources["minimum_request_interval"] = 6.0
    document = {
        "inventory": {"path": "inventory.csv"},
        "state": {"database": "state.db"},
        "output": {"directory": "reports"},
        # Reverse the schema order so an untouched save must not rewrite the file.
        "sources": dict(reversed(list(sources.items()))),
    }
    path.write_text("# synthetic source ordering\n" + dc.dumps(document), encoding="utf-8", newline="\n")
    before = path.read_bytes()
    _, _, _, client = accounts
    login(client, "admin")

    page = client.get("/config/sources")
    assert page.status_code == 200, page.text
    preview_response = client.post("/config/sources", data=form(page.text))
    assert preview_response.status_code == 200, preview_response.text
    assert "Nothing has changed" in preview_response.text
    assert path.read_bytes() == before
    assert confirm_saved(client, "sources", preview_response).status_code == 303
    assert path.read_bytes() == before
    loaded = load_config(path)
    assert loaded.sources.vulncheck_enabled is True
    if kind == "env":
        assert loaded.sources.vulncheck_api_key_env == "VULNCHECK_API_TOKEN"
        assert loaded.vulncheck_active() is True
    else:
        assert loaded.sources.vulncheck_api_key_file == key_file.resolve()
        assert loaded.vulncheck_active() is True


def test_explicit_non_default_web_value_still_writes(accounts):
    path = replace_config(accounts, document_paths())
    _, _, _, client = accounts
    login(client, "admin")
    before = path.read_bytes()

    page = client.get("/config/inventory")
    data = form(page.text)
    data["g1_inventory_auto_remove"] = "true"
    preview_response = client.post("/config/inventory", data=data)
    assert preview_response.status_code == 200, preview_response.text
    assert confirm_saved(client, "inventory", preview_response).status_code == 303
    after = path.read_bytes()
    assert after != before
    assert tomllib.loads(after.decode("utf-8"))["web"]["inventory_auto_remove"] is True


def test_removing_an_existing_entry_still_writes(accounts):
    document = document_paths()
    document["product_mappings"] = [{
        "vendor": "Acme", "product": "Widget",
        "cpe": "cpe:2.3:a:acme:widget:*:*:*:*:*:*:*:*",
    }]
    path = replace_config(accounts, document)
    _, _, _, client = accounts
    login(client, "admin")
    before = path.read_bytes()

    page = client.get("/config/product-mappings")
    data = form(page.text)
    data["remove0"] = "yes"
    preview_response = client.post("/config/product-mappings", data=data)
    assert preview_response.status_code == 200, preview_response.text
    assert confirm_saved(client, "product-mappings", preview_response).status_code == 303
    assert path.read_bytes() != before
    assert load_config(path).product_mappings == ()
