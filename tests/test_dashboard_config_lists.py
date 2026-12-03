"""Structured list controls keep their stored TOML values on no-op saves."""

import html
import re

import pytest
from werkzeug.datastructures import MultiDict

from cvebeacon.dashboard_config import groups_for
from test_dashboard_accounts import accounts as account_fixture, login
from test_dashboard import setup
from test_dashboard_config_fixes import set_role
from test_dashboard_config_structured import (
    _BASE,
    _confirm,
    _document,
    _write_config,
)


@pytest.fixture
def accounts(account_fixture):
    account_fixture[0].config_path.chmod(0o644)
    return account_fixture


_CHANNELS = '''[watch]
enabled = true
sources = ["nvd"]

[watch.channels.smtp]
type = "smtp"
host = "smtp.example.com"
from = "alerts@example.com"
to = ["Primary@example.com", "copy@example.com"]
cc = ["copy@example.com"]
bcc = ["hidden@example.com"]

[watch.channels.graph]
type = "graph"
tenant_id = "tenant-example"
client_id = "client-example"
client_secret_env = "EXAMPLE_GRAPH_SECRET"
sender = "alerts@example.com"
to = ["graph@example.com"]
cc = ["copy@example.com"]
bcc = []
'''

_RULES = '''[watch]
enabled = true
sources = ["nvd"]

[[watch.rules]]
name = "critical"
condition = { cvss_min = 9.0 }
channels = ["smtp"]
events = ["match"]
'''

_RULE_CHANNEL = '''[watch.channels.smtp]
type = "smtp"
host = "smtp.example.com"
from = "alerts@example.com"
to = ["alerts@example.com"]
'''

_BOT = '''[watch]
enabled = true
sources = ["nvd"]

[watch.channels.bot]
type = "teams_bot"
tenant_id = "123e4567-e89b-12d3-a456-426614174000"
app_id = "123e4567-e89b-12d3-a456-426614174001"
client_secret_file = "bot-secret.txt"
recipients = [" Agent@Example.com ", "second@example.com"]

[[watch.channels.bot.conversation_references]]
conversation_id = "conversation-one"

[[watch.channels.bot.conversation_references]]
conversation_id = "conversation-two"
service_url = "https://smba.trafficmanager.net/teams/"
'''


def _write_bot_config(accounts, extra=_BOT):
    path = _write_config(accounts, extra)
    secret = path.parent / "bot-secret.txt"
    secret.write_text("synthetic bot secret\n", encoding="utf-8", newline="\n")
    secret.chmod(0o600)
    return path


def _field(control_groups, key):
    return next(control for group in control_groups for control in group["controls"]
                if control["key"] == key)


def _post_pairs(client, section, pairs):
    return client.post("/config/" + section, data=MultiDict(pairs))


def _set(data, name, value):
    data.setlist(name, [value])


def _form_pairs(page, *, action="preview", click=None):
    forms = re.findall(r"<form\b[^>]*>(.*?)</form>", page, re.S)
    source = next(part for part in forms if f'name="action" value="{action}"' in part)
    pairs = []
    for tag in re.findall(r"<(?:input|button)\b[^>]*>", source):
        attrs = dict(re.findall(r'([\w-]+)="([^"]*)"', tag))
        name = attrs.get("name")
        if not name:
            continue
        if tag.startswith("<button"):
            if click == (name, attrs.get("value", "")):
                pairs.append((name, html.unescape(attrs.get("value", ""))))
            continue
        if attrs.get("type") == "checkbox" and "checked" not in tag:
            continue
        pairs.append((name, html.unescape(attrs.get("value", ""))))
    for name, contents in re.findall(r'<textarea name="([^"]+)"[^>]*>(.*?)</textarea>', source, re.S):
        pairs.append((name, html.unescape(contents)))
    for attrs_text, contents in re.findall(r"<select\b([^>]*)>(.*?)</select>", source, re.S):
        attrs = dict(re.findall(r'([\w-]+)="([^"]*)"', attrs_text))
        name = attrs.get("name")
        if not name:
            continue
        options = re.findall(r"<option([^>]*)>(.*?)</option>", contents, re.S)
        selected = next((item for item in options if "selected" in item[0]), options[0] if options else ("", ""))
        match = re.search(r'value="([^"]*)"', selected[0])
        pairs.append((name, html.unescape(match[1] if match else selected[1])))
    return pairs


def _browser_form(page, *, action="preview", click=None):
    return MultiDict(_form_pairs(page, action=action, click=click))


def _post_rendered(client, section, page, *, action="preview", click=None, changes=None):
    data = _browser_form(page, action=action, click=click)
    for key, value in (changes or {}).items():
        data.setlist(key, [value])
    return client.post("/config/" + section, data=data)


def _channel_document(path):
    return _document(path)["watch"]["channels"]


def _response_detail(response):
    start = response.text.find("Configuration could not be loaded or saved")
    if start >= 0:
        return response.text[start:start + 700]
    match = re.search(r"<pre>(.*?)</pre>", response.text, re.S)
    if match:
        return html.unescape(match[1])
    return response.text[:500]


def _confirmed_document(client, path, section, preview):
    assert preview.status_code == 200, _response_detail(preview)
    before_confirm = path.read_bytes()
    saved = _confirm(client, section, preview)
    assert saved.status_code == 303, saved.text
    return before_confirm, saved


def test_render_address_and_provider_list_controls(accounts):
    path = _write_config(accounts, _CHANNELS)
    path.write_text(
        '[notifications.email]\nrecipients = ["Ops Team", "ops@example.com"]\n\n'
        + path.read_text(encoding="utf-8"), encoding="utf-8", newline="\n",
    )
    _, _, _, client = accounts
    login(client, "admin")

    rules = client.get("/config/rules")
    notifications = client.get("/config/notifications")
    channels = client.get("/config/channels")

    assert rules.status_code == 200, rules.text
    assert 'name="g0_p_nvd"' in rules.text
    assert "Score providers" in rules.text
    assert notifications.status_code == 200, notifications.text
    assert 'name="g1_r_r0"' in notifications.text
    assert "legacy recipient names or addresses" in notifications.text.lower()
    assert channels.status_code == 200, channels.text
    for field in ("to", "cc", "bcc"):
        suffix = {"to": "t", "cc": "c", "bcc": "b"}[field]
        assert f'name="g0_{suffix}_r0"' in channels.text
    assert 'name="g1_t_r0"' in channels.text
    assert 'name="g1_c_r0"' in channels.text
    assert 'name="g1_b_count" value="0"' in channels.text
    assert "email addresses" in channels.text.lower()


def test_teams_lists_keep_main_text_controls(accounts):
    path = _write_bot_config(accounts)
    _, _, _, client = accounts
    login(client, "admin")
    before = _document(path)
    page = client.get("/config/channels")

    assert page.status_code == 200, page.text
    assert '<textarea name="g0_recipients"' in page.text
    assert '<textarea name="g0_conversation_references"' in page.text
    assert 'name="g0_r_mode"' not in page.text
    assert 'name="g0_q_mode"' not in page.text
    preview = _post_rendered(client, "channels", page.text)
    assert preview.status_code == 200, _response_detail(preview)
    _confirm(client, "channels", preview)
    assert _document(path) == before


@pytest.mark.parametrize(
    "extra,section,path,expected",
    [
        (_RULES + 'cvss_providers = ["euvd", "cna", "nvd"]\n' + _RULE_CHANNEL,
         "rules", "watch.rules.0.cvss_providers", ["euvd", "cna", "nvd"]),
        (_RULES + _RULE_CHANNEL, "rules", "watch.rules.0.cvss_providers", None),
        (_CHANNELS, "channels", "watch.channels.smtp.to", ["Primary@example.com", "copy@example.com"]),
        (_CHANNELS, "channels", "watch.channels.graph.bcc", []),
    ],
)
def test_untouched_list_controls_are_noop_saves(accounts, extra, section, path, expected):
    config_path = _write_config(accounts, extra)
    _, _, _, client = accounts
    login(client, "admin")
    before = _document(config_path)
    raw_before = config_path.read_bytes()
    page = client.get("/config/" + section)
    assert page.status_code == 200, page.text
    if section == "rules":
        assert 'name="g0_p_mode" value="checkboxes"' in page.text
    preview = _post_rendered(client, section, page.text)

    assert preview.status_code == 200, _response_detail(preview)
    if section == "rules":
        assert "Nothing has changed" in preview.text, _response_detail(preview)
    assert config_path.read_bytes() == raw_before
    saved = _confirm(client, section, preview)
    assert saved.status_code == 303, saved.text
    after = _document(config_path)
    assert after == before
    if expected is None:
        assert "cvss_providers" not in after["watch"]["rules"][0]
    else:
        value = after
        for part in path.split("."):
            value = value[int(part)] if part.isdigit() else value[part]
        assert value == expected


def test_noop_preserves_legacy_addresses_and_graph_rows(accounts):
    extra = '''[notifications.email]
recipients = [" Ops Team ", "Ops Team", "MiXeD@example.com"]

''' + _CHANNELS
    path = _write_config(accounts, extra)
    _, _, _, client = accounts
    login(client, "admin")
    before = _document(path)

    for section in ("notifications", "channels"):
        page = client.get("/config/" + section)
        assert page.status_code == 200, page.text
        preview = _post_rendered(client, section, page.text)
        assert preview.status_code == 200, preview.text
        if section == "notifications":
            assert "Nothing has changed" in preview.text
        _confirm(client, section, preview)
        after = _document(path)
        assert after["notifications"]["email"] == before["notifications"]["email"]
        assert after["watch"]["channels"] == before["watch"]["channels"]


@pytest.mark.parametrize(
    "extra,section,control_id",
    [
        (_RULES + 'cvss_providers = ["nvd", "nvd"]\n' + _RULE_CHANNEL,
         "rules", "g0_cvss_providers"),
        (_RULES + 'cvss_providers = [" NVD "]\n' + _RULE_CHANNEL,
         "rules", "g0_cvss_providers"),
        (_CHANNELS.replace(
            'to = ["Primary@example.com", "copy@example.com"]',
            'to = ["Doe, John <john@example.com>"]',
        ), "channels", "g0_to"),
    ],
)
def test_fallback_values_survive_untouched_preview_and_save(accounts, extra, section, control_id):
    path = _write_config(accounts, extra)
    _, _, _, client = accounts
    login(client, "admin")
    before = _document(path)
    page = client.get("/config/" + section)

    assert page.status_code == 200, page.text
    assert 'name="' + control_id + '"' in page.text
    assert "edit it as" in page.text
    preview = _post_rendered(client, section, page.text)

    assert preview.status_code == 200, _response_detail(preview)
    _confirm(client, section, preview)
    assert _document(path) == before


def test_provider_checkbox_edit_uses_metadata_order_and_scoped_preview(accounts):
    extra = _RULES + 'cvss_providers = ["euvd", "nvd"]\n' + _RULE_CHANNEL
    path = _write_config(accounts, extra)
    _, _, _, client = accounts
    login(client, "admin")
    before = _document(path)
    page = client.get("/config/rules")
    data = _browser_form(page.text)
    data.pop("g0_p_euvd")
    _set(data, "g0_p_cna", "cna")
    preview = client.post("/config/rules", data=data)

    assert preview.status_code == 200, preview.text
    diff = html.unescape(preview.text)
    assert '"cvss_providers" = ["nvd", "cna"]' in diff
    assert "inventory" not in diff and "watch.sources" not in diff
    assert _document(path) == before
    saved = _confirm(client, "rules", preview)
    assert saved.status_code == 303, saved.text
    assert _document(path)["watch"]["rules"][0]["cvss_providers"] == ["nvd", "cna"]


def test_address_add_and_remove_actions_keep_other_unsaved_fields(accounts):
    path = _write_config(accounts, _CHANNELS)
    _, _, _, client = accounts
    login(client, "admin")
    original = _channel_document(path)
    original_bytes = path.read_bytes()
    page = client.get("/config/channels")
    added = _post_rendered(
        client, "channels", page.text,
        click=("g0_c_add", "yes"),
        changes={"g0_c_add_value": "new-copy@example.com", "g0_host": "mail2.example.com"},
    )

    assert added.status_code == 200, added.text
    assert 'value="mail2.example.com"' in added.text
    assert 'value="new-copy@example.com"' in added.text
    assert path.read_bytes() == original_bytes
    removed = _post_rendered(client, "channels", added.text, click=("g0_t_remove", "0"))
    assert removed.status_code == 200, removed.text
    preview = _post_rendered(client, "channels", removed.text)

    assert preview.status_code == 200, preview.text
    assert '"host" = "mail2.example.com"' in html.unescape(preview.text)
    assert path.read_bytes() == original_bytes
    _confirm(client, "channels", preview)
    after = _channel_document(path)
    assert after["smtp"]["to"] == ["copy@example.com"]
    assert after["smtp"]["cc"] == ["copy@example.com", "new-copy@example.com"]
    assert after["smtp"]["host"] == "mail2.example.com"
    assert after["graph"] == original["graph"]


@pytest.mark.parametrize(
    "key,raw,reason",
    [
        ("cvss_providers", ["nvd", "future"], "unsupported"),
        ("cvss_providers", ["nvd", "nvd"], "repeated"),
        ("cvss_providers", [" NVD "], "unsupported"),
        ("cvss_providers", [], "empty"),
    ],
)
def test_nonrepresentable_lists_use_one_plain_text_fallback(key, raw, reason):
    document = {"watch": {"rules": [{"name": "rule", key: raw}]}}
    control = _field(groups_for("rules", document, count=1), key)

    view = control["structured"]
    assert view["mode"] == "text"
    assert view["reason"].count(".") == 1
    assert reason in view["reason"].lower()


@pytest.mark.parametrize("field", ["to", "cc", "bcc"])
def test_loader_rejects_bad_channel_email_addresses_with_control_error(accounts, field):
    path = _write_config(accounts, _CHANNELS)
    _, _, _, client = accounts
    login(client, "admin")
    page = client.get("/config/channels")
    prefix = {"to": "t", "cc": "c", "bcc": "b"}[field]
    response = _post_rendered(
        client, "channels", page.text,
        changes={f"g0_{prefix}_r0": "invalid-address-token"},
    )

    assert response.status_code == 400
    assert 'href="#control-g0_' + field + '"' in response.text
    assert 'aria-invalid="true"' in response.text
    error = re.search(r'<p class="field-error"[^>]*>(.*?)</p>', response.text, re.S)
    assert error and "invalid-address-token" not in html.unescape(error[1])
    assert path.read_bytes() == ( _CHANNELS + _BASE).encode("utf-8")


def test_legacy_recipient_loader_error_links_without_echoing_names(accounts):
    extra = '[notifications.email]\nrecipients = ["Ops Team"]\n\n'
    path = _write_config(accounts, extra)
    _, _, _, client = accounts
    login(client, "admin")
    page = client.get("/config/notifications")
    response = _post_rendered(
        client, "notifications", page.text,
        changes={"g1_r_r0": "   "},
    )

    assert response.status_code == 400
    assert 'href="#control-g1_recipients"' in response.text
    assert 'aria-invalid="true"' in response.text
    assert path.read_bytes() == (extra + _BASE).encode("utf-8")


def test_structured_and_fallback_fields_cannot_be_posted_together(accounts):
    path = _write_config(accounts, _CHANNELS)
    _, _, _, client = accounts
    login(client, "admin")
    page = client.get("/config/channels")
    assert 'name="g0_t_r0"' in page.text
    pairs = _form_pairs(page.text)
    pairs.append(("g0_to", '["forged@example.com"]'))
    before = path.read_bytes()

    response = _post_pairs(client, "channels", pairs)
    assert response.status_code == 400
    assert path.read_bytes() == before


def test_duplicate_extra_and_bad_count_list_fields_are_400_without_writes(accounts):
    path = _write_config(accounts, _CHANNELS)
    _, _, _, client = accounts
    login(client, "admin")
    page = client.get("/config/channels")
    assert 'name="g0_t_r0"' in page.text
    original = _form_pairs(page.text)
    cases = [
        [*original, ("g0_t_r0", "duplicate@example.com")],
        [*original, ("g0_t_r99", "extra@example.com")],
        [(name, "102" if name == "g0_t_count" else value) for name, value in original],
    ]
    before = path.read_bytes()
    for pairs in cases:
        response = _post_pairs(client, "channels", pairs)
        assert response.status_code == 400
        assert path.read_bytes() == before


@pytest.mark.parametrize(
    "extra,section",
    [
        (_RULES + "cvss_providers = []\n" + _RULE_CHANNEL, "rules"),
        (_RULES + 'cvss_providers = ["nvd", "INLINE-SYNTHETIC-PROVIDER"]\n' + _RULE_CHANNEL, "rules"),
        (_BOT + 'hidden = "INLINE-SYNTHETIC-SECRET"\n', "channels"),
    ],
)
def test_stored_list_values_the_loader_rejects_open_as_an_error_without_echo(accounts, extra, section):
    # Structured views are built only from documents that pass the existing
    # gate, so an invalid stored value is fixed in the file first.
    path = _write_bot_config(accounts, extra) if section == "channels" else _write_config(accounts, extra)
    _, _, _, client = accounts
    login(client, "admin")
    before = path.read_bytes()
    response = client.get("/config/" + section)

    assert response.status_code == 400
    assert "inline-synthetic" not in response.text.casefold()
    assert 'name="g0_' not in response.text
    assert path.read_bytes() == before


def test_fallback_for_unrepresentable_addresses_is_a_toml_textarea(accounts):
    extra = _CHANNELS.replace(
        'to = ["Primary@example.com", "copy@example.com"]',
        'to = ["Doe, John <john@example.com>"]',
    )
    path = _write_config(accounts, extra)
    _, _, _, client = accounts
    login(client, "admin")
    before = _document(path)
    page = client.get("/config/channels")

    assert page.status_code == 200, page.text
    assert '<textarea name="g0_to"' in page.text
    assert '<input type="text" name="g0_to"' not in page.text
    preview = _post_rendered(client, "channels", page.text)
    assert preview.status_code == 200, _response_detail(preview)
    _confirm(client, "channels", preview)
    assert _document(path) == before


def test_loader_error_keeps_pending_list_rows_and_other_fields(accounts):
    path = _write_config(accounts, _CHANNELS)
    _, _, _, client = accounts
    login(client, "admin")
    page = client.get("/config/channels")
    before = path.read_bytes()
    response = _post_rendered(
        client, "channels", page.text,
        changes={
            "g0_t_r0": "invalid-address-token",
            "g0_c_add_value": "pending-copy@example.com",
            "g0_host": "mail2.example.com",
        },
    )

    assert response.status_code == 400
    assert 'href="#control-g0_to"' in response.text
    assert 'value="invalid-address-token"' in response.text
    assert 'value="pending-copy@example.com"' in response.text
    assert 'value="mail2.example.com"' in response.text
    assert path.read_bytes() == before


def test_loader_error_hides_a_credential_shaped_address_row(accounts):
    path = _write_config(accounts, _CHANNELS)
    _, _, _, client = accounts
    login(client, "admin")
    before = path.read_bytes()
    marker = "https://example.invalid/synthetic-address"
    page = client.get("/config/channels")
    response = _post_rendered(
        client, "channels", page.text,
        changes={"g0_t_r0": marker, "g0_host": "mail2.example.com"},
    )

    assert response.status_code == 400
    assert marker not in response.text
    assert 'value="Primary@example.com"' in response.text
    assert 'value="mail2.example.com"' in response.text
    assert path.read_bytes() == before


def test_credential_shaped_legacy_recipient_is_hidden_in_the_review_diff(accounts):
    path = _write_config(accounts, '[notifications.email]\nrecipients = ["Ops Team"]\n\n')
    _, _, _, client = accounts
    login(client, "admin")
    before = path.read_bytes()
    marker = "https://example.invalid/synthetic-conversation"
    page = client.get("/config/notifications")
    preview = _post_rendered(
        client, "notifications", page.text,
        changes={"g1_r_r0": marker},
    )

    assert preview.status_code == 200, _response_detail(preview)
    assert marker not in preview.text
    assert "[redacted]" in html.unescape(preview.text)
    assert path.read_bytes() == before


@pytest.mark.parametrize("section,extra", [
    ("rules", _RULES + _RULE_CHANNEL),
    ("channels", _CHANNELS),
    ("notifications", '[notifications.email]\nrecipients = ["Ops Team"]\n\n'),
])
def test_enter_uses_the_preview_submitter_on_list_pages(accounts, section, extra):
    path = _write_config(accounts, extra)
    _, _, _, client = accounts
    login(client, "admin")
    before = path.read_bytes()
    page = client.get("/config/" + section)

    assert page.status_code == 200, page.text
    forms = re.findall(r"<form\b[^>]*>(.*?)</form>", page.text, re.S)
    markup = next(source for source in forms if 'name="action" value="preview"' in source)
    buttons = re.findall(r"<button\b(?=[^>]*\btype=\"submit\")[^>]*>.*?</button>", markup, re.S)
    assert buttons
    assert "Validate and preview" in buttons[0]
    assert 'class="visually-hidden"' in buttons[0]
    assert 'tabindex="-1"' in buttons[0]
    assert "name=" not in buttons[0]

    response = client.post("/config/" + section, data=_browser_form(page.text))
    assert response.status_code == 200, _response_detail(response)
    assert "Review changes" in response.text
    assert path.read_bytes() == before


def test_rule_error_keeps_provider_checkbox_edits(accounts):
    path = _write_config(accounts, _RULES + 'cvss_providers = ["nvd"]\n' + _RULE_CHANNEL)
    _, _, _, client = accounts
    login(client, "admin")
    before = path.read_bytes()
    page = client.get("/config/rules")
    data = _browser_form(page.text)
    data.pop("g0_p_nvd")
    _set(data, "g0_p_cna", "cna")
    for name in list(data):
        if name == "b0_channels":
            data.pop(name)

    response = client.post("/config/rules", data=data)

    assert response.status_code == 400
    assert 'name="g0_p_cna" value="cna" checked' in response.text
    assert 'name="g0_p_nvd" value="nvd" checked' not in response.text
    assert path.read_bytes() == before


def test_hidden_list_change_is_not_reported_as_nothing_changed(accounts):
    path = _write_config(
        accounts,
        '[notifications.email]\nrecipients = ["https://example.invalid/one"]\n\n',
    )
    _, _, _, client = accounts
    login(client, "admin")
    before = path.read_bytes()
    page = client.get("/config/notifications")
    marker = "https://example.invalid/two"
    preview = _post_rendered(
        client, "notifications", page.text,
        changes={"g1_r_r0": marker},
    )

    assert preview.status_code == 200, _response_detail(preview)
    assert "List values changed; credential-shaped entries are hidden." in preview.text
    assert "Nothing has changed" not in preview.text
    assert marker not in preview.text
    assert path.read_bytes() == before


def test_legacy_recipient_nul_survives_an_untouched_save(accounts):
    path = _write_config(
        accounts,
        '[notifications.email]\nrecipients = ["Ops\\u0000Team", "Second"]\n\n',
    )
    _, _, _, client = accounts
    login(client, "admin")
    before = _document(path)
    page = client.get("/config/notifications")

    assert page.status_code == 200, page.text
    assert "\x00" not in page.text
    assert "Ops\\u0000Team" in html.unescape(page.text)
    data = _browser_form(page.text)
    for name, values in list(data.lists()):
        data.setlist(name, [value.replace("\x00", "\ufffd") for value in values])
    preview = client.post("/config/notifications", data=data)

    assert preview.status_code == 200, _response_detail(preview)
    _confirm(client, "notifications", preview)
    assert _document(path)["notifications"]["email"]["recipients"] == before["notifications"]["email"]["recipients"]


def test_watch_address_surrounding_whitespace_survives_an_untouched_save(accounts):
    extra = _CHANNELS.replace(
        'to = ["Primary@example.com", "copy@example.com"]',
        'to = [" Primary@example.com ", "copy@example.com"]',
    )
    path = _write_config(accounts, extra)
    _, _, _, client = accounts
    login(client, "admin")
    before = _document(path)
    page = client.get("/config/channels")

    assert page.status_code == 200, page.text
    assert 'value=" Primary@example.com "' in page.text
    preview = _post_rendered(client, "channels", page.text)

    assert preview.status_code == 200, _response_detail(preview)
    _confirm(client, "channels", preview)
    assert _document(path) == before


def test_large_legacy_recipient_list_supports_preview_add_and_remove(accounts):
    names = [f"ops{index:03d}" for index in range(500)]
    extra = ('[notifications.email]\nrecipients = ['
             + ", ".join(f'"{name}"' for name in names) + "]\n\n")
    path = _write_config(accounts, extra)
    _, _, _, client = accounts
    login(client, "admin")
    before = path.read_bytes()
    page = client.get("/config/notifications")

    assert page.status_code == 200, page.text
    preview = _post_rendered(client, "notifications", page.text)
    assert preview.status_code == 200, _response_detail(preview)
    assert "Review changes" in preview.text

    added = _post_rendered(
        client, "notifications", page.text,
        click=("g1_r_add", "yes"),
        changes={"g1_r_add_value": "ops500"},
    )
    assert added.status_code == 200, _response_detail(added)
    assert 'value="ops500"' in added.text

    removed = _post_rendered(
        client, "notifications", page.text, click=("g1_r_remove", "0"))
    assert removed.status_code == 200, _response_detail(removed)
    assert 'name="g1_r_count" value="499"' in removed.text
    assert path.read_bytes() == before


def test_provider_fallback_text_is_retained_after_a_loader_error(accounts):
    path = _write_config(
        accounts, _RULES + 'cvss_providers = ["NVD", "NVD"]\n' + _RULE_CHANNEL)
    _, _, _, client = accounts
    login(client, "admin")
    before = path.read_bytes()
    page = client.get("/config/rules")

    assert page.status_code == 200, page.text
    assert '<textarea name="g0_cvss_providers"' in page.text
    data = _browser_form(page.text)
    _set(data, "g0_cvss_providers", '["example-provider"]')
    response = client.post("/config/rules", data=data)

    assert response.status_code == 400
    textarea = re.search(
        r'<textarea name="g0_cvss_providers".*?>(.*?)</textarea>',
        response.text, re.S,
    )
    assert textarea is not None
    assert html.unescape(textarea.group(1)) == '["example-provider"]'
    assert path.read_bytes() == before


def test_row_action_refuses_an_edited_credential_reference(accounts):
    path = _write_config(accounts, _CHANNELS)
    _, _, _, client = accounts
    login(client, "admin")
    before = path.read_bytes()
    page = client.get("/config/channels")
    data = _browser_form(page.text, click=("g0_c_add", "yes"))
    _set(data, "g1_client_secret_env", "PENDING_GRAPH_SECRET")

    response = client.post("/config/channels", data=data)

    assert response.status_code == 400
    assert "Validate and preview" in response.text
    assert 'href="#control-g1_client_secret_env"' in response.text
    assert "PENDING_GRAPH_SECRET" not in response.text
    assert path.read_bytes() == before


def test_duplicated_scalar_field_is_refused_for_a_row_action(accounts):
    path = _write_config(accounts, _CHANNELS)
    _, _, _, client = accounts
    login(client, "admin")
    before = path.read_bytes()
    page = client.get("/config/channels")
    data = _browser_form(page.text, click=("g0_t_remove", "0"))
    data.add("g0_host", "duplicate.example.com")

    response = client.post("/config/channels", data=data)

    assert response.status_code == 400
    assert path.read_bytes() == before


def test_read_only_row_action_is_refused(accounts):
    path = _write_config(accounts, _CHANNELS)
    _, users, _, client = accounts
    set_role(users, "channel-editor", {"view", "edit_channels"})
    login(client, "reader")
    before = path.read_bytes()
    page = client.get("/config/channels")

    assert page.status_code == 200, page.text
    assert re.search(r'name="g1_t_r0"[^>]*readonly', page.text)
    data = _browser_form(page.text, click=("g1_t_remove", "0"))
    response = client.post("/config/channels", data=data)

    assert response.status_code == 400
    assert path.read_bytes() == before


def test_loader_error_anchor_follows_the_edited_channel_after_a_removed_row(accounts):
    path = _write_config(accounts, _CHANNELS)
    _, _, _, client = accounts
    login(client, "admin")
    before = path.read_bytes()
    page = client.get("/config/channels")
    data = _browser_form(page.text)
    _set(data, "remove0", "yes")
    _set(data, "g1_t_r0", "invalid-address-token")

    response = client.post("/config/channels", data=data)

    assert response.status_code == 400
    assert 'href="#control-g1_to"' in response.text
    assert re.search(
        r'<fieldset id="control-g1_to"[^>]*aria-invalid="true"',
        response.text,
    )
    assert path.read_bytes() == before


def test_loader_error_anchor_follows_the_edited_rule_after_a_removed_row(accounts):
    extra = '''[watch]
enabled = true
sources = ["nvd"]

[[watch.rules]]
name = "first"
condition = { cvss_min = 9.0 }
channels = ["smtp"]
events = ["match"]
cvss_providers = ["nvd"]

[[watch.rules]]
name = "second"
condition = { cvss_min = 8.0 }
channels = ["smtp"]
events = ["match"]
cvss_providers = ["nvd", "cna"]
''' + _RULE_CHANNEL
    path = _write_config(accounts, extra)
    _, _, _, client = accounts
    login(client, "admin")
    before = path.read_bytes()
    page = client.get("/config/rules")
    data = _browser_form(page.text)
    _set(data, "remove0", "yes")
    data.pop("g1_p_nvd")
    data.pop("g1_p_cna")

    response = client.post("/config/rules", data=data)

    assert response.status_code == 400
    assert 'href="#control-g1_cvss_providers"' in response.text
    assert re.search(
        r'<fieldset id="control-g1_cvss_providers"[^>]*aria-invalid="true"',
        response.text,
    )
    assert path.read_bytes() == before


def test_provider_error_anchor_matches_the_trimmed_rule_name(accounts):
    extra = '''[watch]
enabled = true
sources = ["nvd"]

[[watch.rules]]
name = " second "
condition = { cvss_min = 8.0 }
channels = ["smtp"]
events = ["match"]
cvss_providers = ["nvd"]
''' + _RULE_CHANNEL
    path = _write_config(accounts, extra)
    _, _, _, client = accounts
    login(client, "admin")
    before = path.read_bytes()
    page = client.get("/config/rules")
    data = _browser_form(page.text)
    data.pop("g0_p_nvd")

    response = client.post("/config/rules", data=data)

    assert response.status_code == 400
    assert 'href="#control-g0_cvss_providers"' in response.text
    assert re.search(
        r'<fieldset id="control-g0_cvss_providers"[^>]*aria-invalid="true"',
        response.text,
    )
    assert path.read_bytes() == before


def test_unknown_scalar_field_is_refused_for_a_row_action(accounts):
    path = _write_config(accounts, _CHANNELS)
    _, _, _, client = accounts
    login(client, "admin")
    before = path.read_bytes()
    page = client.get("/config/channels")
    data = _browser_form(page.text, click=("g0_c_add", "yes"))
    data.add("unexpected_field", "value")

    response = client.post("/config/channels", data=data)

    assert response.status_code == 400
    assert path.read_bytes() == before
