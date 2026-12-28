"""Field-linked validation errors for ordinary configuration controls."""

import html
import re
import tomllib

import pytest
from werkzeug.datastructures import MultiDict

from cvebeacon import dashboard_config as dc
from cvebeacon.config import load_config
from cvebeacon.errors import ConfigurationError

from test_dashboard import setup
from test_dashboard_accounts import accounts as account_fixture, login
from test_dashboard_config_fixes import set_role


@pytest.fixture
def accounts(account_fixture):
    account_fixture[0].config_path.chmod(0o644)
    return account_fixture


_BASE = '''[inventory]
path = "inventory.csv"

[state]
database = "state.db"

[output]
directory = "reports"

[sources]
nvd_enabled = false
cve_enabled = false
euvd_enabled = false
cisa_kev_enabled = false
eu_kev_enabled = false
epss_enabled = false
'''

_RULE_CHANNEL = '''[watch.channels.smtp]
type = "smtp"
host = "smtp.example.com"
from = "alerts@example.com"
to = ["alerts@example.com"]
'''


def _write_config(accounts, extra=""):
    path = accounts[0].config_path
    path.write_text(extra + _BASE, encoding="utf-8", newline="\n")
    return path


def _form_pairs(page, *, action="preview"):
    forms = re.findall(r"<form\b[^>]*>(.*?)</form>", page, re.S)
    source = next(part for part in forms if f'name="action" value="{action}"' in part)
    pairs = []
    for tag in re.findall(r"<(?:input|button)\b[^>]*>", source):
        attrs = dict(re.findall(r'([\w-]+)="([^"]*)"', tag))
        name = attrs.get("name")
        if not name:
            continue
        if tag.startswith("<button"):
            continue
        if attrs.get("type") == "checkbox" and "checked" not in tag:
            continue
        pairs.append((name, html.unescape(attrs.get("value", ""))))
    for name, contents in re.findall(r'<textarea[^>]*\bname="([^"]+)"[^>]*>(.*?)</textarea>', source, re.S):
        pairs.append((name, html.unescape(contents)))
    for name, contents in re.findall(r'<select[^>]*\bname="([^"]+)"[^>]*>(.*?)</select>', source, re.S):
        options = re.findall(r"<option([^>]*)>(.*?)</option>", contents, re.S)
        selected = next((item for item in options if "selected" in item[0]), options[0] if options else ("", ""))
        match = re.search(r'value="([^"]*)"', selected[0])
        pairs.append((name, html.unescape(match[1] if match else selected[1])))
    return pairs


def _form_data(page):
    data = MultiDict()
    for name, value in _form_pairs(page):
        if name not in data:
            data.add(name, value)
    return data


def _post(client, section, page, changes):
    data = _form_data(page)
    for name, value in changes.items():
        data.setlist(name, [value])
    return client.post("/config/" + section, data=data)


def _control_tags(page, control_id):
    tags = re.findall(
        rf'<(?:input|select|textarea)\b[^>]*\bid="control-{re.escape(control_id)}"[^>]*>',
        page,
    )
    return tags or re.findall(
        rf'<fieldset\b[^>]*\bid="control-{re.escape(control_id)}"[^>]*>',
        page,
    )


def _assert_linked_error(response, control_id):
    assert response.status_code == 400, response.text
    page = response.text
    assert 'id="error-summary"' in page
    assert f'href="#control-{control_id}"' in page
    tags = _control_tags(page, control_id)
    assert len(tags) == 1, (control_id, tags)
    tag = tags[0]
    assert 'aria-invalid="true"' in tag
    described = re.search(r'aria-describedby="([^"]*)"', tag)
    assert described is not None, tag
    ids = set(re.findall(r'\bid="([^"]+)"', page))
    for token in described.group(1).split():
        assert token in ids, (token, control_id)
    assert f'id="control-{control_id}-help"' in page
    assert f'id="control-{control_id}-error"' in page


def _error_text(page):
    summary = re.search(
        r'<div class="callout callout-danger".*?<div class="error-summary".*?</div>',
        page,
        re.S,
    )
    inline = re.findall(r'<p class="field-error"[^>]*>(.*?)</p>', page, re.S)
    return " ".join([summary.group(0) if summary else "", *inline])


def _summary_text(page):
    match = re.search(
        r'<div class="error-summary" id="error-summary"><p>(.*?)</p>',
        page,
        re.S,
    )
    return html.unescape(match.group(1)) if match else None


def _inline_error_texts(page):
    return [html.unescape(value) for value in
            re.findall(r'<p class="field-error"[^>]*>(.*?)</p>', page, re.S)]


def _assert_exact_error_text(response, expected):
    assert _summary_text(response.text) == expected
    assert _inline_error_texts(response.text) == [expected]


def _assert_page_level_error(response, expected):
    assert response.status_code == 400, response.text
    assert _summary_text(response.text) == expected
    assert _inline_error_texts(response.text) == []
    assert 'href="#control-' not in response.text
    assert 'aria-invalid="true"' not in response.text


@pytest.mark.parametrize("section,control,value,message", [
    ("watch", "g0_backfill_days", "0",
     "watch.backfill_days must be an integer from 1 to 120"),
    ("sources", "g0_minimum_request_interval", "0",
     "sources.minimum_request_interval must be greater than 0"),
    ("inventory", "g0_header_row", "0",
     "inventory.header_row must be an integer of at least 1"),
    ("inventory", "g1_removal_grace_days", "400",
     "web.removal_grace_days must be an integer from 0 to 365"),
    ("dashboard", "g0_session_lifetime_seconds", "10",
     "dashboard.session_lifetime_seconds must be an integer from 60 to 86400"),
    ("http", "g0_retries", "-1",
     "http.retries must be an integer from 0 to 10"),
    ("backup", "g0_retention_days", "0",
     "backup.retention_days must be an integer from 1 to 3650"),
])
def test_scalar_loader_errors_link_to_their_ordinary_controls(
        accounts, section, control, value, message):
    _write_config(accounts)
    _, _, _, client = accounts
    login(client, "admin")
    page = client.get("/config/" + section)
    assert page.status_code == 200, page.text

    response = _post(client, section, page.text, {control: value})

    _assert_linked_error(response, control)
    _assert_exact_error_text(response, message)
    assert "Configuration could not be loaded or saved" in response.text


def test_enum_field_error_links_to_the_select(accounts):
    _write_config(accounts)
    _, _, _, client = accounts
    login(client, "admin")
    page = client.get("/config/reporting")

    response = _post(client, "reporting", page.text, {"g0_identity": "invalid"})

    _assert_linked_error(response, "g0_identity")
    _assert_exact_error_text(
        response, "watch.reporting.identity must be one of open, registered, authenticated")


def test_environment_field_error_links_to_the_text_input(accounts):
    _write_config(accounts)
    _, _, _, client = accounts
    login(client, "admin")
    page = client.get("/config/notifications")

    response = _post(client, "notifications", page.text,
                     {"g0_webhook_env": "SYNTHETIC CREDENTIAL REFERENCE"})

    _assert_linked_error(response, "g0_webhook_env")
    _assert_exact_error_text(
        response,
        "notifications.teams.webhook_env must be an environment variable name, "
        "for example EXAMPLE_SECRET")
    assert "SYNTHETIC CREDENTIAL REFERENCE" not in _error_text(response.text)
    assert "SYNTHETIC CREDENTIAL REFERENCE" not in response.text


def test_boolean_field_error_links_to_the_checkbox(accounts):
    _write_config(accounts)
    _, _, _, client = accounts
    login(client, "admin")
    page = client.get("/config/sources")

    response = _post(client, "sources", page.text, {"g0_osv_enabled": "maybe"})

    _assert_linked_error(response, "g0_osv_enabled")
    _assert_exact_error_text(response, "sources.osv_enabled must be true or false")
    assert 'type="checkbox"' in _control_tags(response.text, "g0_osv_enabled")[0]
    corrected = _form_data(response.text)
    assert corrected["g0_osv_enabled"] == "" and corrected["g0_osv_enabled_on"] == "yes"
    assert client.post("/config/sources", data=corrected).status_code == 200


def test_rule_textarea_error_links_to_the_text_mode_control(accounts):
    extra = '''[watch]
enabled = true
sources = ["nvd"]

[[watch.rules]]
name = "first"
condition = { not = { kev = "cisa" } }
channels = ["smtp"]
events = ["match"]
''' + _RULE_CHANNEL
    _write_config(accounts, extra)
    _, _, _, client = accounts
    login(client, "admin")
    page = client.get("/config/rules")
    assert page.status_code == 200, page.text
    assert 'name="b0_mode" value="text"' in page.text

    response = _post(client, "rules", page.text, {"g0_condition": "["})

    _assert_linked_error(response, "g0_condition")
    _assert_exact_error_text(
        response, "watch.rules.condition must be a valid TOML array or table")
    assert "<textarea" in _control_tags(response.text, "g0_condition")[0]


def test_rule_condition_loader_error_links_to_the_text_control(accounts):
    extra = '''[watch]
enabled = true
sources = ["nvd"]

[[watch.rules]]
name = "first"
condition = { not = { kev = "cisa" } }
channels = ["smtp"]
events = ["match"]
''' + _RULE_CHANNEL
    _write_config(accounts, extra)
    _, _, _, client = accounts
    login(client, "admin")
    page = client.get("/config/rules")
    assert page.status_code == 200, page.text
    assert 'name="b0_mode" value="text"' in page.text

    response = _post(client, "rules", page.text,
                     {"g0_condition": "{ cvss_min = 12.0 }"})

    _assert_linked_error(response, "g0_condition")
    _assert_exact_error_text(
        response, "watch.rules[0].condition.cvss_min must be a number from 0 to 10")
    assert "cvss_min" in _error_text(response.text)


def test_blank_builder_rule_error_stays_page_level_and_text_rows_still_link(accounts):
    extra = '''[watch]
enabled = true
sources = ["nvd"]

[[watch.rules]]
name = "first"
condition = { not = { kev = "cisa" } }
channels = ["smtp"]
events = ["match"]
''' + _RULE_CHANNEL
    _write_config(accounts, extra)
    _, _, _, client = accounts
    login(client, "admin")
    page = client.get("/config/rules")
    assert page.status_code == 200, page.text
    assert 'name="b0_mode" value="text"' in page.text
    assert 'name="b1_mode" value="builder"' in page.text

    response = _post(client, "rules", page.text, {"g1_name": "   "})

    _assert_page_level_error(
        response,
        "watch.rules.condition is required; expected a nonempty TOML array or table")

    page = client.get("/config/rules")
    response = _post(client, "rules", page.text, {"g0_condition": "["})

    _assert_linked_error(response, "g0_condition")
    _assert_exact_error_text(
        response, "watch.rules.condition must be a valid TOML array or table")


def test_malformed_stored_sibling_rule_keeps_the_error_page_level():
    document = {
        "watch": {
            "rules": [
                {
                    "name": "first",
                    "condition": {"not": {"kev": "cisa"}},
                    "channels": ["smtp"],
                    "events": ["match"],
                },
                {
                    "name": "second",
                    "condition": {"kev": "cisa"},
                    "channels": ["smtp"],
                    "events": ["match"],
                },
            ],
        },
    }
    groups = dc.groups_for("rules", document)
    assert dc._field_error_control_id(
        "rules", "watch.rules[0].condition", groups, document) == "g0_condition"

    document["watch"]["rules"][1]["channels"] = [1]
    groups = dc.groups_for("rules", document)
    assert dc._field_error_control_id(
        "rules", "watch.rules[0].condition", groups, document) is None


def test_reserved_rule_name_keeps_the_loader_guidance(accounts):
    extra = '''[watch]
enabled = true
sources = ["nvd"]

[[watch.rules]]
name = "first"
condition = { not = { kev = "cisa" } }
channels = ["smtp"]
events = ["match"]
''' + _RULE_CHANNEL
    _write_config(accounts, extra)
    _, _, _, client = accounts
    login(client, "admin")
    page = client.get("/config/rules")
    assert page.status_code == 200, page.text

    response = _post(client, "rules", page.text, {"g0_name": "@reserved"})

    _assert_linked_error(response, "g0_name")
    _assert_exact_error_text(
        response,
        "watch.rules[0].name must not start with @; @-prefixed names are reserved")
    assert "already used" not in _error_text(response.text)


def test_rule_loader_error_links_to_the_submitted_row_after_a_removed_row(accounts):
    extra = '''[watch]
enabled = true
sources = ["nvd"]

[[watch.rules]]
name = "first"
condition = { cvss_min = 9.0 }
channels = ["smtp"]
events = ["match"]

[[watch.rules]]
name = "remove-me"
condition = { cvss_min = 8.0 }
channels = ["smtp"]
events = ["match"]

[[watch.rules]]
name = "third"
condition = { cvss_min = 7.0 }
channels = ["smtp"]
events = ["match"]
''' + _RULE_CHANNEL
    _write_config(accounts, extra)
    _, _, _, client = accounts
    login(client, "admin")
    page = client.get("/config/rules")
    assert page.status_code == 200, page.text

    response = _post(client, "rules", page.text,
                     {"remove1": "yes", "g2_name": "first"})

    _assert_linked_error(response, "g2_name")
    _assert_exact_error_text(
        response, "watch.rules[1] duplicate watch rule name [value]")
    assert "already used" not in _error_text(response.text)


def test_indexed_provider_loader_error_links_to_the_submitted_row_after_a_removed_row(accounts):
    extra = '''[watch]
enabled = true
sources = ["nvd"]

[[watch.rules]]
name = "first"
condition = { cvss_min = 9.0 }
channels = ["smtp"]
events = ["match"]

[[watch.rules]]
name = "second"
condition = { cvss_min = 8.0 }
channels = ["smtp"]
events = ["match"]
cvss_providers = ["nvd", "nvd"]

[[watch.rules]]
name = "third"
condition = { cvss_min = 7.0 }
channels = ["smtp"]
events = ["match"]
''' + _RULE_CHANNEL
    _write_config(accounts, extra)
    _, _, _, client = accounts
    login(client, "admin")
    page = client.get("/config/rules")
    assert page.status_code == 200, page.text

    response = _post(client, "rules", page.text,
                     {"remove0": "yes", "g1_cvss_providers": '["future-provider"]'})

    _assert_linked_error(response, "g1_cvss_providers")
    _assert_exact_error_text(
        response, "CVSS provider settings are invalid. Choose supported providers.")
    assert "future-provider" not in _error_text(response.text)


def test_channel_port_error_stays_page_level_with_main_text(accounts):
    extra = '''[watch.channels.alerts]
type = "smtp"
host = "smtp.example.com"
from = "alerts@example.com"
to = ["alerts@example.com"]
port = 587

[watch.channels.backup]
type = "smtp"
host = "smtp.example.com"
from = "alerts@example.com"
to = ["alerts@example.com"]
port = 587
'''
    _write_config(accounts, extra)
    _, _, _, client = accounts
    login(client, "admin")
    page = client.get("/config/channels")
    assert page.status_code == 200, page.text

    response = _post(client, "channels", page.text,
                     {"remove0": "yes", "g1_port": "70000"})

    _assert_page_level_error(
        response,
        "watch channel [value] port must be an integer from 1 to 65535")


def test_teams_conversation_reference_error_stays_page_level(accounts):
    secret = accounts[0].config_path.parent / "bot-secret.txt"
    secret.write_text("Synthetic bot secret\n", encoding="utf-8", newline="\n")
    secret.chmod(0o600)
    extra = '''[watch]
enabled = true
sources = ["nvd"]

[watch.channels.bot]
type = "teams_bot"
tenant_id = "22222222-2222-2222-2222-222222222222"
app_id = "33333333-3333-3333-3333-333333333333"
client_secret_file = "bot-secret.txt"
recipients = ["alerts@example.com"]
'''
    _write_config(accounts, extra)
    _, _, _, client = accounts
    login(client, "admin")
    page = client.get("/config/channels")
    assert page.status_code == 200, page.text

    long_url = "https://smba.trafficmanager.net/teams/" + "a" * 2001
    reference = ('[{ conversation_id = "conversation-id", service_url = "'
                 + long_url + '" }]')
    response = _post(client, "channels", page.text,
                     {"g0_conversation_references": reference})

    _assert_page_level_error(
        response,
        "watch channel [value] service_url must be at most 2000 characters")


@pytest.mark.parametrize("role", [None, {"view", "edit_channels"}])
def test_missing_webhook_reference_stays_page_level(accounts, role):
    _write_config(accounts)
    _, users, _, client = accounts
    if role is not None:
        set_role(users, "channel-editor", role)
        login(client)
    else:
        login(client, "admin")
    page = client.get("/config/channels", query_string={"new_type": "webhook"})

    response = _post(client, "channels", page.text, {"g0_name": "hook"})

    _assert_page_level_error(
        response,
        "watch channel [value] url requires url, url_env or url_file")


def test_read_only_environment_reference_error_stays_page_level(accounts):
    _write_config(accounts)
    _, users, _, client = accounts
    set_role(users, "channel-editor", {"view", "edit_channels"})
    login(client)
    page = client.get("/config/channels", query_string={"new_type": "webhook"})
    assert page.status_code == 200, page.text
    assert 'name="g0_url_env"' in page.text

    response = _post(client, "channels", page.text,
                     {"g0_name": "hook", "g0_url_env": "not an env name"})

    _assert_page_level_error(
        response,
        "watch.channels.webhook.url_env (row 1) must be an environment variable "
        "name, for example EXAMPLE_SECRET")


def test_validation_error_on_a_page_that_becomes_read_only_stays_page_level(accounts, monkeypatch):
    _write_config(accounts)
    _, _, app, client = accounts
    login(client, "admin")
    page = client.get("/config/http")
    assert page.status_code == 200, page.text

    editor = app.extensions["dashboard_config"]
    checks = []

    def read_only_after_the_initial_check():
        checks.append(True)
        return len(checks) > 2

    monkeypatch.setattr(editor, "read_only", read_only_after_the_initial_check)

    response = _post(client, "http", page.text, {"g0_retries": "many"})

    _assert_page_level_error(
        response, "http.retries must be a TOML number")
    assert "Read-only configuration" in response.text
    assert len(checks) >= 3


def test_disabled_boolean_error_stays_page_level(accounts):
    _write_config(accounts)
    _, users, _, client = accounts
    set_role(users, "channel-editor", {"view", "edit_channels"})
    login(client)
    page = client.get("/config/notifications")
    assert page.status_code == 200, page.text

    response = _post(client, "notifications", page.text,
                     {"g0_enabled": "not-a-bool"})

    _assert_page_level_error(
        response, "notifications.teams.enabled must be true or false")


def test_inventory_columns_shape_error_stays_page_level_with_main_text(accounts):
    path = accounts[0].config_path
    path.write_text('''[inventory]
path = "inventory.csv"

[inventory.columns]
asset_id = 7

[state]
database = "state.db"

[output]
directory = "reports"

[sources]
nvd_enabled = false
cve_enabled = false
euvd_enabled = false
cisa_kev_enabled = false
eu_kev_enabled = false
epss_enabled = false
''', encoding="utf-8", newline="\n")
    _, _, _, client = accounts
    login(client, "admin")
    page = client.get("/config/inventory")
    assert page.status_code == 200, page.text
    assert 'name="g0_columns"' in page.text

    response = _post(client, "inventory", page.text, {"g0_columns": "[]"})

    _assert_page_level_error(response, "inventory.columns must be a table")


def test_protected_output_path_error_stays_page_level_with_main_text(accounts):
    _write_config(accounts)
    _, _, _, client = accounts
    login(client, "admin")
    page = client.get("/config/system")
    assert page.status_code == 200, page.text

    response = _post(client, "system", page.text,
                     {"g1_directory": "config.toml"})

    _assert_page_level_error(
        response,
        "output.directory must not alias the configuration, account, secret "
        "or operational store")


def test_mapping_loader_error_links_to_the_submitted_row_after_a_removed_row(accounts):
    extra = '''
[[product_mappings]]
vendor = "Acme"
product = "Widget"
cpe = "cpe:2.3:a:acme:widget:*:*:*:*:*:*:*:*"

[[product_mappings]]
vendor = "Beta"
product = "Gadget"
cpe = "cpe:2.3:a:beta:gadget:*:*:*:*:*:*:*:*"
'''
    _write_config(accounts, extra)
    _, _, _, client = accounts
    login(client, "admin")
    page = client.get("/config/product-mappings")
    assert page.status_code == 200, page.text

    response = _post(client, "product-mappings", page.text,
                     {"remove0": "yes", "g1_cpe": "not-a-cpe"})

    _assert_linked_error(response, "g1_cpe")
    _assert_exact_error_text(
        response, "product_mappings entry 1 must use a CPE 2.3 name")
    assert "not-a-cpe" not in _error_text(response.text)


def test_rejected_mapping_cpe_is_not_redisplayed(accounts):
    extra = '''
[[product_mappings]]
vendor = "Acme"
product = "Widget"
cpe = "cpe:2.3:a:acme:widget:*:*:*:*:*:*:*:*"

[[product_mappings]]
vendor = "Beta"
product = "Gadget"
cpe = "cpe:2.3:a:beta:gadget:*:*:*:*:*:*:*:*"
'''
    _write_config(accounts, extra)
    _, _, _, client = accounts
    login(client, "admin")
    page = client.get("/config/product-mappings")
    assert page.status_code == 200, page.text

    rejected = "SYNTHETIC_REJECTED_CPE"
    valid_cpe = "cpe:2.3:a:acme:widget:2:*:*:*:*:*:*:*"
    response = _post(client, "product-mappings", page.text,
                     {"g0_vendor": "Example", "g0_product": "Widget 2",
                      "g0_cpe": valid_cpe, "g1_cpe": rejected})

    _assert_linked_error(response, "g1_cpe")
    _assert_exact_error_text(
        response, "product_mappings entry 2 must use a CPE 2.3 name")
    assert rejected not in response.text
    retained = _form_data(response.text)
    assert retained["g0_vendor"] == "Example"
    assert retained["g0_product"] == "Widget 2"
    assert retained["g0_cpe"] == valid_cpe


def _mapping(number):
    return {"vendor": f"Vendor{number}", "product": f"Product{number}",
            "cpe": f"cpe:2.3:a:v{number}:p{number}:1:*:*:*:*:*:*:*"}


@pytest.mark.parametrize("changes, reset", [
    ({"g1_cpe": "bad", "g2_cpe": "also-bad"}, {1, 2}),
    ({"g1_cpe": ""}, {1}),
    ({"g1_product": ""}, {1}),
    ({"g1_product": "   "}, {1}),
    ({"g1_vendor": ""}, {1}),
    ({"g1_vendor": " vendor12 ", "g1_product": "PRODUCT12"}, {1, 2}),
    ({"g5_product": ""}, {5}),
    ({"g5_vendor": ""}, {5}),
])
def test_mapping_retry_saves_only_whole_rows(accounts, changes, reset):
    stored = [_mapping(i) for i in range(5)]
    path = _write_config(accounts, dc.dumps({"product_mappings": stored}))
    client = accounts[-1]
    login(client, "admin")
    url = "/config/product-mappings"
    edited = [_mapping(i + 10) for i in range(6)]
    fields = {f"g{i}_{key}": value for i, row in enumerate(edited) for key, value in row.items()}
    fields.update(g4_vendor="Vendor10", g4_product="Product10")
    response = _post(client, "product-mappings", client.get(url).text,
                     {**fields, **changes, "remove4": "yes"})
    assert response.status_code == 400
    retry = _form_data(response.text)
    assert retry["remove4"] == "yes"
    # Re-enter just the first rejected row, leaving all other rows as rendered.
    first = min(reset)
    preview = _post(client, "product-mappings", response.text,
                    {f"g{first}_{key}": value for key, value in edited[first].items()})
    assert preview.status_code == 200
    confirmed = client.post(url, data=MultiDict(_form_pairs(preview.text, action="confirm")))
    assert confirmed.status_code == 303
    saved = tomllib.loads(path.read_text(encoding="utf-8"))["product_mappings"]
    assert saved == [stored[i] if i in reset and i != first else edited[i]
                     for i in (0, 1, 2, 3, 5)]
    for i in reset:
        expected = stored[i] if i < len(stored) else dict.fromkeys(edited[i], "")
        assert {key: retry[f"g{i}_{key}"] for key in expected} == expected


@pytest.mark.parametrize("marker", [
    "alerts@example.com", "Bearer SYNTHETIC-DEMO", "basic SYNTHETIC-DEMO",
    "Authorization: Custom example", "https://example.com", "PLACEHOLDER=fixture",
])
def test_mapping_refusal_discards_the_whole_sensitive_row(accounts, marker):
    stored = _mapping(0)
    _write_config(accounts, dc.dumps({"product_mappings": [stored]}))
    client = accounts[-1]
    login(client, "admin")
    page = client.get("/config/product-mappings")
    response = _post(client, "product-mappings", page.text, {
        "g0_vendor": marker, "g0_product": "Edited", "g0_cpe": _mapping(1)["cpe"],
        "g1_vendor": "New", "g1_product": "Other", "g1_cpe": "bad",
    })
    _assert_linked_error(response, "g1_cpe")
    assert marker not in response.text
    retry = _form_data(response.text)
    assert {key: retry[f"g0_{key}"] for key in stored} == stored
    assert all(retry[f"g1_{key}"] == "" for key in stored)


def test_multiple_mapping_resets_are_announced(accounts):
    _write_config(accounts, dc.dumps({"product_mappings": [_mapping(0), _mapping(1)]}))
    client = accounts[-1]
    login(client, "admin")
    page = client.get("/config/product-mappings")
    response = _post(client, "product-mappings", page.text,
                     {"g0_cpe": "bad", "g1_cpe": "also-bad"})
    _assert_linked_error(response, "g0_cpe")
    assert "2 mapping rows were reset." in _summary_text(response.text)


def test_loader_error_without_a_rendered_control_keeps_the_page_message(accounts):
    _write_config(accounts)
    _, _, _, client = accounts
    login(client, "admin")
    page = client.get("/config/system")

    response = _post(client, "system", page.text,
                     {"g1_directory": "update-status/reports"})

    _assert_page_level_error(
        response, "configured paths must not use update status storage")


def test_bare_boolean_loader_error_does_not_select_another_setting(accounts):
    path = accounts[0].config_path
    path.write_text(_BASE + '\n[update]\nenabled = "yes"\n',
                    encoding="utf-8", newline="\n")
    with pytest.raises(ConfigurationError) as caught:
        load_config(path)
    assert str(caught.value) == "update.enabled must be true or false"
    document = tomllib.loads(path.read_text(encoding="utf-8"))
    identity = dc._config_loader_field_key(caught.value, document)
    assert dc._field_error_control_id(
        "watch", identity, dc.groups_for("watch", document)) is None
    assert dc._config_loader_field_key(
        ConfigurationError("enabled must be true or false"), document) is None
    assert dc._field_error_control_id(
        "watch", "enabled", dc.groups_for("watch", document)) is None
    assert dc._field_error_control_id(
        "notifications", "sender", dc.groups_for("notifications", document)) is None

    path.write_text(_BASE.replace('nvd_enabled = false', 'nvd_enabled = "no"'),
                    encoding="utf-8", newline="\n")
    with pytest.raises(ConfigurationError) as caught:
        load_config(path)
    assert str(caught.value) == "sources.nvd_enabled must be true or false"
    document = tomllib.loads(path.read_text(encoding="utf-8"))
    identity = dc._config_loader_field_key(caught.value, document)
    assert dc._field_error_control_id(
        "sources", identity, dc.groups_for("sources", document)) == "g0_nvd_enabled"


def test_invalid_submission_writes_nothing_and_creates_no_preview(accounts):
    path = _write_config(accounts)
    _, _, app, client = accounts
    login(client, "admin")
    before = path.read_bytes()
    editor = app.extensions["dashboard_config"]
    pending = set(editor.pending)
    page = client.get("/config/http")

    response = _post(client, "http", page.text, {"g0_retries": "99"})

    _assert_linked_error(response, "g0_retries")
    _assert_exact_error_text(response, "http.retries must be an integer from 0 to 10")
    assert path.read_bytes() == before
    assert not editor.backups()
    assert set(editor.pending) == pending
    assert 'name="preview"' not in response.text


@pytest.mark.parametrize("name", ["url", "host", "not"])
def test_stored_channel_name_matching_schema_vocabulary_keeps_main_text(accounts, name):
    extra = f'''[watch]
enabled = true
sources = ["nvd"]

[watch.channels.{name}]
type = "smtp"
host = "smtp.example.com"
from = "alerts@example.com"
to = ["alerts@example.com"]
'''
    _write_config(accounts, extra)
    _, _, _, client = accounts
    login(client, "admin")
    page = client.get("/config/channels")
    assert page.status_code == 200, page.text

    response = _post(client, "channels", page.text,
                     {"g0_host": "a" * 254})

    _assert_page_level_error(
        response, "watch channel [value] host must be at most 253 characters")


def test_submitted_webhook_channel_named_url_keeps_main_text(accounts):
    _write_config(accounts)
    _, _, _, client = accounts
    login(client, "admin")
    page = client.get("/config/channels", query_string={"new_type": "webhook"})

    response = _post(client, "channels", page.text, {"g0_name": "url"})

    _assert_page_level_error(
        response, "watch channel [value] url requires url, url_env or url_file")


def test_error_text_never_echoes_submitted_secrets_labels_or_addresses(accounts):
    extra = '''[watch]
enabled = true
sources = ["nvd"]

[[watch.rules]]
name = "first"
condition = { cvss_min = 9.0 }
channels = ["smtp"]
events = ["match"]

[[watch.rules]]
name = "second"
condition = { cvss_min = 8.0 }
channels = ["smtp"]
events = ["match"]

[[product_mappings]]
vendor = "Acme"
product = "Widget"
cpe = "cpe:2.3:a:acme:widget:*:*:*:*:*:*:*:*"
''' + _RULE_CHANNEL
    _write_config(accounts, extra)
    _, _, _, client = accounts
    login(client, "admin")

    rule_marker = "SYNTHETIC RULE LABEL MARKER"
    page = client.get("/config/rules")
    data = MultiDict(_form_pairs(page.text))
    data.setlist("g0_name", [rule_marker])
    data.setlist("g1_name", [rule_marker])
    response = client.post("/config/rules", data=data)
    assert response.status_code == 400
    _assert_linked_error(response, "g1_name")
    assert rule_marker not in _error_text(response.text)

    page = client.get("/config/channels")
    data = MultiDict(_form_pairs(page.text))
    data.setlist("g0_port", ["70000"])
    data.setlist("g0_name", ["SYNTHETIC_CHANNEL_LABEL_MARKER"])
    response = client.post("/config/channels", data=data)
    _assert_page_level_error(
        response, "watch channel [value] port must be an integer from 1 to 65535")
    assert "SYNTHETIC_CHANNEL_LABEL_MARKER" not in _error_text(response.text)

    secret_marker = "SYNTHETIC SECRET VALUE MARKER"
    page = client.get("/config/channels")
    data = MultiDict(_form_pairs(page.text))
    data.setlist("g0_port", ["70000"])
    data.setlist("g0_password_file_new", [secret_marker])
    response = client.post("/config/channels", data=data)
    _assert_page_level_error(
        response, "watch channel [value] port must be an integer from 1 to 65535")
    assert secret_marker not in response.text

    page = client.get("/config/channels")
    data = MultiDict(_form_pairs(page.text))
    address_marker = "SYNTHETIC ADDRESS MARKER"
    data.setlist("g0_to", [address_marker])
    response = client.post("/config/channels", data=data)
    assert response.status_code == 400
    _assert_linked_error(response, "g0_to")
    _assert_exact_error_text(
        response,
        "watch.channels.smtp.to (row 1) must be comma-separated email addresses "
        "or a TOML array of email addresses")
    assert address_marker not in _error_text(response.text)

    page = client.get("/config/notifications")
    data = MultiDict(_form_pairs(page.text))
    data.setlist("g1_client_secret_env", ["SYNTHETIC CREDENTIAL REFERENCE"])
    response = client.post("/config/notifications", data=data)
    assert response.status_code == 400
    _assert_linked_error(response, "g1_client_secret_env")
    _assert_exact_error_text(
        response,
        "notifications.email.client_secret_env must be an environment variable "
        "name, for example EXAMPLE_SECRET")
    assert "SYNTHETIC CREDENTIAL REFERENCE" not in _error_text(response.text)
    assert "SYNTHETIC CREDENTIAL REFERENCE" not in response.text

    page = client.get("/config/inventory")
    data = MultiDict(_form_pairs(page.text))
    heading_marker = "SYNTHETIC HEADING MARKER"
    data.setlist("g0_column_heading_0", [heading_marker])
    data.setlist("g0_header_row", ["0"])
    response = client.post("/config/inventory", data=data)
    assert response.status_code == 400
    _assert_linked_error(response, "g0_header_row")
    _assert_exact_error_text(
        response, "inventory.header_row must be an integer of at least 1")
    assert heading_marker not in _error_text(response.text)


def test_checkbox_edit_survives_validation_and_correction(accounts):
    path = _write_config(accounts)
    client = accounts[3]
    login(client, "admin")
    data = _form_data(client.get("/config/sources").text)
    assert data["g0_osv_enabled"] == ""
    assert data.pop("g0_osv_enabled_on") == "yes"
    data["g0_minimum_request_interval"] = "bad"
    response = client.post("/config/sources", data=data)
    _assert_linked_error(response, "g0_minimum_request_interval")
    retry = _form_data(response.text)
    assert retry["g0_osv_enabled"] == "false" and "g0_osv_enabled_on" not in retry
    retry["g0_minimum_request_interval"] = "3"
    review = client.post("/config/sources", data=retry)
    assert review.status_code == 200 and '+"osv_enabled" = false' in html.unescape(review.text)
    assert "osv_enabled" not in path.read_text(encoding="utf-8")


@pytest.mark.parametrize("preset", ["inventory-required-columns", "inventory-general-inventory"])
def test_checkbox_edits_survive_a_preset_with_an_unfinished_mapping(accounts, preset):
    _write_config(accounts)
    client = accounts[3]
    login(client, "admin")
    data = _form_data(client.get("/config/inventory").text)
    assert data.pop("g0_managed_on") == "yes" and "g0_web_snapshots_on" not in data
    for name, value in (("g0_web_snapshots_on", "yes"), ("g0_column_add_key", "vendor"),
                        ("g0_column_add_heading", ""), ("preset", preset)):
        data.setlist(name, [value])
    response = client.post("/config/inventory", data=data)
    assert response.status_code == 400
    retry = _form_data(response.text)
    assert retry["g0_managed"] == "false" and "g0_managed_on" not in retry
    assert retry["g0_web_snapshots"] == "true" and retry["g0_web_snapshots_on"] == "yes"


@pytest.mark.parametrize("key", ["secure_cookie", "client_contacts"])
def test_locked_boolean_cannot_be_checked_by_a_forged_form(accounts, key):
    from cvebeacon import dashboard

    path = _write_config(accounts)
    client = dashboard.create_app(load_config(path)).test_client()
    set_role(accounts[1], "dashboard-editor", {"view", "edit_dashboard"})
    login(client)
    data = _form_data(client.get("/config/dashboard").text)
    assert f"g0_{key}_on" not in data
    data[f"g0_{key}_on"] = "yes"
    assert client.post("/config/dashboard", data=data).status_code == 403


def test_disabled_checked_boolean_is_preserved_when_absent(accounts):
    from cvebeacon import dashboard

    path = _write_config(accounts, "[dashboard]\nsecure_cookie = true\n")
    users = accounts[1]
    client = dashboard.create_app(load_config(path)).test_client()
    set_role(users, "dashboard-editor", {"view", "edit_dashboard"})
    login(client)
    page = client.get("/config/dashboard").text
    tag = _control_tags(page, "g0_secure_cookie")[0]
    assert 'name="g0_secure_cookie_on"' in tag and "disabled" in tag and "checked" in tag
    data = _form_data(page)
    data.pop("g0_secure_cookie_on", None)
    review = client.post("/config/dashboard", data=data)
    assert review.status_code == 200 and "Nothing has changed" in review.text
