"""Structured provider controls keep their stored TOML values on no-op saves."""

import html
import re
import tomllib

import pytest
from werkzeug.datastructures import MultiDict

from cvebeacon.dashboard_config import groups_for
from test_dashboard import setup
from test_dashboard_accounts import accounts as account_fixture, login
from test_dashboard_config_structured import (
    _confirm,
    _document,
    _write_config,
)


@pytest.fixture
def accounts(account_fixture):
    account_fixture[0].config_path.chmod(0o644)
    return account_fixture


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


def _field(control_groups, key):
    return next(control for group in control_groups for control in group["controls"]
                if control["key"] == key)


def _set(data, name, value):
    data.setlist(name, [value])


def _form_pairs(page, *, action="preview"):
    forms = re.findall(r"<form\b[^>]*>(.*?)</form>", page, re.S)
    source = next(part for part in forms if f'name="action" value="{action}"' in part)
    pairs = []
    for tag in re.findall(r"<(?:input|button)\b[^>]*>", source):
        if tag.startswith("<button"):
            continue
        attrs = dict(re.findall(r'([\w-]+)="([^"]*)"', tag))
        name = attrs.get("name")
        if not name:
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


def _browser_form(page, *, action="preview"):
    return MultiDict(_form_pairs(page, action=action))


def _post_rendered(client, section, page, *, changes=None):
    data = _browser_form(page)
    for key, value in (changes or {}).items():
        _set(data, key, value)
    return client.post("/config/" + section, data=data)


def _switch_provider_text(data, index, text):
    prefix = f"g{index}_p_"
    for name in list(data):
        if name.startswith(prefix):
            data.pop(name)
    _set(data, prefix + "mode", "text")
    _set(data, f"g{index}_cvss_providers", text)


def _response_detail(response):
    start = response.text.find("Configuration could not be loaded or saved")
    if start >= 0:
        return response.text[start:start + 700]
    match = re.search(r"<pre>(.*?)</pre>", response.text, re.S)
    if match:
        return html.unescape(match[1])
    return response.text[:500]


def test_render_provider_checkboxes(accounts):
    path = _write_config(accounts, _RULES + _RULE_CHANNEL)
    _, _, _, client = accounts
    login(client, "admin")

    page = client.get("/config/rules")

    assert page.status_code == 200, page.text
    assert 'name="g0_p_mode" value="checkboxes"' in page.text
    for provider in ("nvd", "cna", "cisa-adp", "euvd", "other"):
        assert f'name="g0_p_{provider}"' in page.text
    assert "Score providers" in page.text
    assert path.exists()


def test_render_provider_fallback_for_unrepresentable_value(accounts):
    _write_config(accounts, _RULES + 'cvss_providers = ["nvd", "nvd"]\n' + _RULE_CHANNEL)
    _, _, _, client = accounts
    login(client, "admin")

    page = client.get("/config/rules")

    assert page.status_code == 200, page.text
    assert '<textarea name="g0_cvss_providers"' in page.text
    assert 'name="g0_p_mode" value="text"' in page.text
    assert "repeated providers" in page.text


@pytest.mark.parametrize(
    "extra,expected",
    [
        (_RULES + 'cvss_providers = ["euvd", "cna", "nvd"]\n' + _RULE_CHANNEL,
         ["euvd", "cna", "nvd"]),
        (_RULES + _RULE_CHANNEL, None),
        (_RULES + 'cvss_providers = ["nvd", "nvd"]\n' + _RULE_CHANNEL,
         ["nvd", "nvd"]),
    ],
)
def test_untouched_provider_controls_are_noop_saves(accounts, extra, expected):
    config_path = _write_config(accounts, extra)
    _, _, _, client = accounts
    login(client, "admin")
    before = _document(config_path)
    raw_before = config_path.read_bytes()
    page = client.get("/config/rules")
    assert page.status_code == 200, page.text
    preview = _post_rendered(client, "rules", page.text)

    assert preview.status_code == 200, _response_detail(preview)
    assert "Nothing has changed" in preview.text, _response_detail(preview)
    assert config_path.read_bytes() == raw_before
    saved = _confirm(client, "rules", preview)
    assert saved.status_code == 303, saved.text
    after = _document(config_path)
    assert after == before
    if expected is None:
        assert "cvss_providers" not in after["watch"]["rules"][0]
    else:
        assert after["watch"]["rules"][0]["cvss_providers"] == expected


def test_fallback_values_survive_untouched_preview_and_save(accounts):
    extra = _RULES + 'cvss_providers = [" NVD "]\n' + _RULE_CHANNEL
    path = _write_config(accounts, extra)
    _, _, _, client = accounts
    login(client, "admin")
    before = _document(path)
    page = client.get("/config/rules")

    assert page.status_code == 200, page.text
    assert 'name="g0_cvss_providers"' in page.text
    assert "edit it as" in page.text.lower()
    preview = _post_rendered(client, "rules", page.text)

    assert preview.status_code == 200, _response_detail(preview)
    _confirm(client, "rules", preview)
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
    match = re.search(r"<pre>(.*?)</pre>", html.unescape(preview.text), re.S)
    assert match is not None
    diff = match.group(1)
    assert '"cvss_providers" = ["nvd", "cna"]' in diff
    assert "inventory" not in diff and "watch.sources" not in diff
    assert _document(path) == before
    saved = _confirm(client, "rules", preview)
    assert saved.status_code == 303, saved.text
    assert _document(path)["watch"]["rules"][0]["cvss_providers"] == ["nvd", "cna"]


@pytest.mark.parametrize(
    "raw,reason",
    [
        (["nvd", "future"], "unsupported"),
        (["nvd", "nvd"], "repeated"),
        ([" NVD "], "unsupported"),
        ([], "empty"),
    ],
)
def test_nonrepresentable_provider_lists_use_one_plain_text_fallback(raw, reason):
    document = {"watch": {"rules": [{"name": "rule", "cvss_providers": raw}]}}
    control = _field(groups_for("rules", document, count=1), "cvss_providers")

    view = control["structured"]
    assert view["mode"] == "text"
    assert view["reason"].count(".") == 1
    assert reason in view["reason"].lower()


def test_structured_and_fallback_fields_cannot_be_posted_together(accounts):
    path = _write_config(accounts, _RULES + 'cvss_providers = ["NVD", "NVD"]\n' + _RULE_CHANNEL)
    _, _, _, client = accounts
    login(client, "admin")
    page = client.get("/config/rules")
    assert 'name="g0_cvss_providers"' in page.text
    pairs = _form_pairs(page.text)
    pairs.append(("g0_p_nvd", "nvd"))
    before = path.read_bytes()

    response = client.post("/config/rules", data=MultiDict(pairs))
    assert response.status_code == 400
    assert path.read_bytes() == before


def test_duplicate_extra_and_bad_provider_fields_are_400_without_writes(accounts):
    path = _write_config(accounts, _RULES + _RULE_CHANNEL)
    _, _, _, client = accounts
    login(client, "admin")
    page = client.get("/config/rules")
    assert 'name="g0_p_nvd"' in page.text
    original = _form_pairs(page.text)
    cases = [
        [*original, ("g0_p_nvd", "nvd")],
        [*original, ("g0_p_future", "future")],
        [(name, "rows" if name == "g0_p_mode" else value) for name, value in original],
    ]
    before = path.read_bytes()
    for pairs in cases:
        response = client.post("/config/rules", data=MultiDict(pairs))
        assert response.status_code == 400
        assert path.read_bytes() == before


@pytest.mark.parametrize("extra", [
    _RULES + "cvss_providers = []\n" + _RULE_CHANNEL,
    _RULES + 'cvss_providers = ["nvd", "INLINE-SYNTHETIC-PROVIDER"]\n' + _RULE_CHANNEL,
])
def test_stored_provider_values_the_loader_rejects_open_as_an_error_without_echo(
        accounts, extra):
    # Structured views are built only from documents that pass the existing
    # gate, so an invalid stored value is fixed in the file first.
    path = _write_config(accounts, extra)
    _, _, _, client = accounts
    login(client, "admin")
    before = path.read_bytes()
    response = client.get("/config/rules")

    assert response.status_code == 400
    assert "inline-synthetic" not in response.text.casefold()
    assert 'name="g0_' not in response.text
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


def test_blank_provider_fallback_verifies_and_omits_the_key(accounts):
    path = _write_config(
        accounts, _RULES + 'cvss_providers = ["NVD", "NVD"]\n' + _RULE_CHANNEL)
    _, _, _, client = accounts
    login(client, "admin")
    page = client.get("/config/rules")
    assert page.status_code == 200, page.text
    data = _browser_form(page.text)
    _set(data, "g0_cvss_providers", "")

    preview = client.post("/config/rules", data=data)

    assert preview.status_code == 200, _response_detail(preview)
    saved = _confirm(client, "rules", preview)
    assert saved.status_code == 303, saved.text
    assert "cvss_providers" not in _document(path)["watch"]["rules"][0]


def test_provider_fallback_authorization_is_withheld(accounts):
    path = _write_config(
        accounts, _RULES + 'cvss_providers = ["NVD", "NVD"]\n' + _RULE_CHANNEL)
    _, _, _, client = accounts
    login(client, "admin")
    before = path.read_bytes()
    page = client.get("/config/rules")
    assert page.status_code == 200, page.text
    data = _browser_form(page.text)
    _set(data, "g0_cvss_providers", '["Authorization: Bearer SYNTHETIC"]')

    response = client.post("/config/rules", data=data)

    assert response.status_code == 400
    assert "SYNTHETIC" not in response.text
    assert "Bearer" not in response.text
    textarea = re.search(
        r'<textarea name="g0_cvss_providers".*?>(.*?)</textarea>',
        response.text, re.S,
    )
    assert textarea is not None
    assert html.unescape(textarea.group(1)) == '["NVD", "NVD"]'
    assert path.read_bytes() == before


def test_removed_rule_does_not_parse_its_provider_fallback(accounts):
    path = _write_config(
        accounts, _RULES + 'cvss_providers = ["NVD", "NVD"]\n' + _RULE_CHANNEL)
    _, _, _, client = accounts
    login(client, "admin")
    before = path.read_bytes()
    page = client.get("/config/rules")
    assert page.status_code == 200, page.text
    data = _browser_form(page.text)
    _set(data, "g0_cvss_providers", "[")
    _set(data, "remove0", "yes")

    preview = client.post("/config/rules", data=data)

    assert preview.status_code == 200, _response_detail(preview)
    saved = _confirm(client, "rules", preview)
    assert saved.status_code == 303, saved.text
    assert _document(path)["watch"].get("rules", []) == []
    assert before != path.read_bytes()


def test_early_provider_fallback_error_keeps_later_rule_edits(accounts):
    extra = '''[watch]
enabled = true
sources = ["nvd"]

[[watch.rules]]
name = "first"
condition = { cvss_min = 9.0 }
channels = ["smtp"]
events = ["match"]
cvss_providers = ["NVD", "NVD"]

[[watch.rules]]
name = "second"
condition = { cvss_min = 9.0 }
channels = ["smtp"]
events = ["match"]
cvss_providers = ["nvd"]
''' + _RULE_CHANNEL
    path = _write_config(accounts, extra)
    _, _, _, client = accounts
    login(client, "admin")
    before = path.read_bytes()
    page = client.get("/config/rules")
    assert page.status_code == 200, page.text
    data = _browser_form(page.text)
    _set(data, "g0_cvss_providers", "[")
    data.pop("g1_p_nvd")
    _set(data, "g1_p_cna", "cna")
    _set(data, "b1_cvss_min_value", "8.5")

    response = client.post("/config/rules", data=data)

    assert response.status_code == 400
    assert "must be a valid TOML array or table" in response.text
    assert 'name="g1_p_cna" value="cna" checked' in response.text
    assert 'name="g1_p_nvd" value="nvd" checked' not in response.text
    assert re.search(r'id="b1_cvss_min_value"[^>]*value="8\.5"', response.text)
    assert path.read_bytes() == before


def test_early_provider_fallback_does_not_block_rule_actions(accounts):
    extra = '''[watch]
enabled = true
sources = ["nvd"]

[[watch.rules]]
name = "first"
condition = { cvss_min = 9.0 }
channels = ["smtp"]
events = ["match"]
cvss_providers = ["NVD", "NVD"]

[[watch.rules]]
name = "second"
condition = { cvss_min = 9.0 }
channels = ["smtp"]
events = ["match"]
cvss_providers = ["nvd"]
''' + _RULE_CHANNEL
    path = _write_config(accounts, extra)
    _, _, _, client = accounts
    login(client, "admin")
    before = path.read_bytes()
    page = client.get("/config/rules")
    assert page.status_code == 200, page.text
    for button in ("match_rule", "edit_as_text"):
        data = _browser_form(page.text)
        _set(data, "g0_cvss_providers", "[")
        data.pop("g1_p_nvd")
        _set(data, "g1_p_cna", "cna")
        _set(data, "b1_cvss_min_value", "8.5")
        _set(data, button, "1")

        response = client.post("/config/rules", data=data)

        assert response.status_code == 200
        assert 'name="g1_p_cna" value="cna" checked' in response.text
        if button == "match_rule":
            assert re.search(r'id="b1_cvss_min_value"[^>]*value="8\.5"', response.text)
        else:
            condition = re.search(
                r'<textarea name="g1_condition"[^>]*>(.*?)</textarea>',
                response.text, re.S,
            )
            assert condition is not None
            assert tomllib.loads("condition = " + html.unescape(condition.group(1)))["condition"] == {
                "cvss_min": 8.5,
            }
        assert path.read_bytes() == before


def test_sole_euvd_loader_error_links_to_the_remapped_provider_control(accounts):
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
cvss_providers = ["nvd"]
''' + _RULE_CHANNEL
    path = _write_config(accounts, extra)
    _, _, _, client = accounts
    login(client, "admin")
    before = path.read_bytes()
    page = client.get("/config/rules")
    assert page.status_code == 200, page.text
    data = _browser_form(page.text)
    _set(data, "remove0", "yes")
    data.pop("g1_p_nvd")
    _set(data, "g1_p_euvd", "euvd")

    response = client.post("/config/rules", data=data)

    assert response.status_code == 400
    assert 'href="#control-g1_cvss_providers"' in response.text
    assert re.search(
        r'<fieldset id="control-g1_cvss_providers"[^>]*aria-invalid="true"',
        response.text,
    )
    assert "EUVD catalog" in response.text
    assert 'name="g1_p_euvd" value="euvd" checked' in response.text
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


_TWO_RULES = '''[watch]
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
cvss_providers = ["nvd"]
''' + _RULE_CHANNEL


def _provider_textarea(page, index):
    match = re.search(
        rf'<textarea name="g{index}_cvss_providers"[^>]*>(.*?)</textarea>',
        page, re.S,
    )
    return html.unescape(match.group(1)) if match else None


def test_edit_as_text_keeps_a_text_mode_provider_edit(accounts):
    path = _write_config(accounts, _TWO_RULES)
    _, _, _, client = accounts
    login(client, "admin")
    before = path.read_bytes()
    page = client.get("/config/rules")
    data = _browser_form(page.text)
    _switch_provider_text(data, 1, '["CNA"]')
    _set(data, "edit_as_text", "0")

    response = client.post("/config/rules", data=data)

    assert response.status_code == 200, _response_detail(response)
    assert 'name="g1_p_mode" value="text"' in response.text
    assert 'name="g1_p_nvd"' not in response.text
    assert _provider_textarea(response.text, 1) == '["CNA"]'
    assert ">None</p>" not in response.text
    assert "control-g1_cvss_providers-reason" not in response.text
    assert path.read_bytes() == before

    preview = _post_rendered(client, "rules", response.text)
    assert preview.status_code == 200, _response_detail(preview)
    assert '"cvss_providers" = ["CNA"]' in html.unescape(preview.text)
    saved = _confirm(client, "rules", preview)
    assert saved.status_code == 303, saved.text
    assert _document(path)["watch"]["rules"][1]["cvss_providers"] == ["CNA"]


def test_builder_error_keeps_a_text_mode_provider_edit(accounts):
    path = _write_config(accounts, _TWO_RULES)
    _, _, _, client = accounts
    login(client, "admin")
    before = path.read_bytes()
    page = client.get("/config/rules")
    data = _browser_form(page.text)
    _switch_provider_text(data, 1, '["CNA"]')
    for name in list(data):
        if name == "b0_channels":
            data.pop(name)

    response = client.post("/config/rules", data=data)

    assert response.status_code == 400
    assert "The rule was not saved" in response.text
    assert 'name="g1_p_mode" value="text"' in response.text
    assert 'name="g1_p_nvd"' not in response.text
    assert _provider_textarea(response.text, 1) == '["CNA"]'
    assert path.read_bytes() == before


def test_malformed_provider_text_links_to_the_submitted_row(accounts):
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
cvss_providers = ["NVD", "NVD"]
''' + _RULE_CHANNEL
    path = _write_config(accounts, extra)
    _, _, _, client = accounts
    login(client, "admin")
    before = path.read_bytes()
    page = client.get("/config/rules")
    data = _browser_form(page.text)
    _set(data, "remove0", "yes")
    _set(data, "g1_cvss_providers", "[")

    response = client.post("/config/rules", data=data)

    assert response.status_code == 400
    assert "must be a valid TOML array or table" in response.text
    assert 'href="#control-g1_cvss_providers"' in response.text
    assert re.search(
        r'<fieldset id="control-g1_cvss_providers"[^>]*aria-invalid="true"',
        response.text,
    )
    assert _provider_textarea(response.text, 1) == '["NVD", "NVD"]'
    assert path.read_bytes() == before


def test_document_provider_error_links_to_the_submitted_row(accounts):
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
cvss_providers = ["NVD", "NVD"]
''' + _RULE_CHANNEL
    path = _write_config(accounts, extra)
    _, _, _, client = accounts
    login(client, "admin")
    before = path.read_bytes()
    page = client.get("/config/rules")
    data = _browser_form(page.text)
    _set(data, "remove0", "yes")
    _set(data, "g1_cvss_providers", '{sample_env = "not a variable"}')

    response = client.post("/config/rules", data=data)

    assert response.status_code == 400
    assert "Credential references must be environment variable names" in response.text
    assert 'href="#control-g1_cvss_providers"' in response.text
    assert re.search(
        r'<fieldset id="control-g1_cvss_providers"[^>]*aria-invalid="true"',
        response.text,
    )
    assert _provider_textarea(response.text, 1) == '["NVD", "NVD"]'
    assert path.read_bytes() == before


_EUVD_ONLY_RULE = '''[watch]
enabled = true
sources = ["nvd", "euvd"]

[[watch.rules]]
name = "eu only"
condition = { cvss_min = 8.0 }
channels = ["smtp"]
events = ["match"]
cvss_providers = ["euvd"]
''' + _RULE_CHANNEL


def test_watch_page_keeps_the_loader_message_for_a_missing_rule_provider(accounts):
    path = _write_config(accounts, _EUVD_ONLY_RULE)
    _, _, _, client = accounts
    login(client, "admin")
    before = path.read_bytes()
    page = client.get("/config/watch")
    data = _browser_form(page.text)
    data.pop("g0_sources_euvd")

    response = client.post("/config/watch", data=data)

    assert response.status_code == 400
    assert "selects only the" in response.text
    assert "is not in watch.sources" in response.text
    assert "Enable the EUVD catalog" not in response.text
    assert 'href="#control-g0_cvss_providers"' not in response.text
    assert path.read_bytes() == before


def test_rules_page_links_a_missing_rule_provider(accounts):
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
cvss_providers = ["nvd"]
''' + _RULE_CHANNEL
    path = _write_config(accounts, extra)
    _, _, _, client = accounts
    login(client, "admin")
    before = path.read_bytes()
    page = client.get("/config/rules")
    data = _browser_form(page.text)
    _set(data, "remove0", "yes")
    data.pop("g1_p_nvd")
    _set(data, "g1_p_euvd", "euvd")

    response = client.post("/config/rules", data=data)

    assert response.status_code == 400
    assert "Enable the EUVD catalog" in response.text
    assert 'href="#control-g1_cvss_providers"' in response.text
    assert re.search(
        r'<fieldset id="control-g1_cvss_providers"[^>]*aria-invalid="true"',
        response.text,
    )
    assert path.read_bytes() == before
