"""Unicode line separator regressions for configuration review diffs."""

import html
import re
import tomllib

import pytest

from cvebeacon import dashboard_config as dc
from test_dashboard import setup  # noqa: F401 - registers the shared fixture
from test_dashboard_accounts import accounts as account_fixture, login
from test_dashboard_config import confirm, form, preview


_ESCAPED = {
    "\u0085": "\\u0085",
    "\u2028": "\\u2028",
    "\u2029": "\\u2029",
}


@pytest.fixture
def accounts(account_fixture):
    account_fixture[0].config_path.chmod(0o644)
    return account_fixture


def _write_http_user_agent(config, user_agent):
    document = tomllib.loads(config.config_path.read_text(encoding="utf-8"))
    document.setdefault("http", {})["user_agent"] = user_agent
    config.config_path.write_text(dc.dumps(document), encoding="utf-8", newline="\n")


def _write_legacy_webhook(config, endpoint):
    document = tomllib.loads(config.config_path.read_text(encoding="utf-8"))
    watch = document.setdefault("watch", {})
    watch["enabled"] = True
    watch["sources"] = ["nvd"]
    watch["channels"] = {"hook": {"type": "webhook", "url": endpoint}}
    config.config_path.write_text(dc.dumps(document), encoding="utf-8", newline="\n")


def _preview_diff(response):
    assert response.status_code == 200, response.text
    match = re.search(r"<pre>(.*?)</pre>", html.unescape(response.text), re.S)
    assert match is not None, response.text
    return match.group(1)


@pytest.mark.parametrize("stored,submitted", [
    ("\u0085", "\u2028"),
    ("\u2028", "\u2029"),
    ("\u2029", "\u0085"),
])
def test_normal_preview_shows_changed_unicode_line_separators(accounts, stored, submitted):
    config, _, _, client = accounts
    _write_http_user_agent(config, f"before{stored}after")
    login(client, "admin")
    before = config.config_path.read_bytes()

    response = preview(client, "http", g0_user_agent=f"before{submitted}after")

    assert config.config_path.read_bytes() == before
    assert "Nothing has changed" not in response.text
    diff = _preview_diff(response)
    assert f'-"user_agent" = "before{_ESCAPED[stored]}after"' in diff
    assert f'+"user_agent" = "before{_ESCAPED[submitted]}after"' in diff
    assert stored not in diff and submitted not in diff


@pytest.mark.parametrize("stored,submitted,stored_line,submitted_line", [
    (
        "before\\u2028after",
        "before\u2028after",
        '"user_agent" = "before\\\\u2028after"',
        '"user_agent" = "before\\u2028after"',
    ),
    (
        "before\u0085after",
        "before\\u0085after",
        '"user_agent" = "before\\u0085after"',
        '"user_agent" = "before\\\\u0085after"',
    ),
    (
        "before\\u2029after",
        "before\u2029after",
        '"user_agent" = "before\\\\u2029after"',
        '"user_agent" = "before\\u2029after"',
    ),
])
def test_preview_distinguishes_literal_backslash_u_from_line_separator(
        accounts, stored, submitted, stored_line, submitted_line):
    config, _, _, client = accounts
    _write_http_user_agent(config, stored)
    login(client, "admin")

    response = preview(client, "http", g0_user_agent=submitted)

    diff = _preview_diff(response)
    assert f"-{stored_line}" in diff
    assert f"+{submitted_line}" in diff
    assert all(separator not in diff for separator in _ESCAPED)


@pytest.mark.parametrize("separator", ["\u0085", "\u2028", "\u2029"])
def test_unchanged_line_separator_reports_no_changes(accounts, separator):
    config, _, _, client = accounts
    _write_http_user_agent(config, f"before{separator}after")
    login(client, "admin")
    before = config.config_path.read_bytes()

    response = preview(client, "http")

    assert response.status_code == 200, response.text
    assert config.config_path.read_bytes() == before
    assert "Nothing has changed" in response.text


def test_normal_review_redacts_urls_when_line_separator_support_is_active(accounts):
    config, _, _, client = accounts
    endpoint = "https://example.invalid/legacy-private-token"
    _write_legacy_webhook(config, endpoint)
    login(client, "admin")

    page = client.get("/config/channels")
    assert page.status_code == 200, page.text
    assert endpoint not in page.text
    data = form(page.text)
    data["g0_min_interval_seconds"] = "5"
    response = client.post("/config/channels", data=data)

    diff = _preview_diff(response)
    assert '"url" = "[redacted]"' in diff
    assert endpoint not in response.text


def test_saved_separators_round_trip_and_audit_changed_lines(accounts):
    config, users, _, client = accounts
    stored = "before\u0085after"
    submitted = "before\u2029after"
    _write_http_user_agent(config, stored)
    login(client, "admin")
    response = preview(client, "http", g0_user_agent=submitted)

    assert confirm(client, response, "http").status_code == 303

    saved = config.config_path.read_text(encoding="utf-8")
    assert tomllib.loads(saved)["http"]["user_agent"] == submitted
    assert dc.value(submitted) in saved
    audit = users.audit_entries()[-1]
    assert audit.action.startswith("config_save:http:changed_lines=2:secrets=0")


def test_plain_to_separator_audit_changed_lines(accounts):
    config, users, _, client = accounts
    stored = "beforeafter"
    submitted = "before\u2029after"
    _write_http_user_agent(config, stored)
    login(client, "admin")
    response = preview(client, "http", g0_user_agent=submitted)

    assert "Nothing has changed" not in response.text
    assert confirm(client, response, "http").status_code == 303

    saved = config.config_path.read_text(encoding="utf-8")
    assert tomllib.loads(saved)["http"]["user_agent"] == submitted
    audit = users.audit_entries()[-1]
    assert audit.action.startswith("config_save:http:changed_lines=2:secrets=0")


def test_rollback_preview_escapes_separators_and_restores_value(accounts):
    config, users, _, client = accounts
    original = "before\u2028after"
    changed = "before\u0085after"
    _write_http_user_agent(config, original)
    login(client, "admin")
    assert confirm(client, preview(client, "http", g0_user_agent=changed), "http").status_code == 303
    login(client, "admin")
    before = config.config_path.read_bytes()

    response = preview(client, "backups")

    assert config.config_path.read_bytes() == before
    assert "No differences to show" not in response.text
    diff = _preview_diff(response)
    assert f'-"user_agent" = "before{_ESCAPED[changed[6]]}after"' in diff
    assert f'+"user_agent" = "before{_ESCAPED[original[6]]}after"' in diff
    assert "\u0085" not in diff and "\u2028" not in diff
    assert confirm(client, response, "backups").status_code == 303
    assert tomllib.loads(config.config_path.read_text(encoding="utf-8"))["http"]["user_agent"] == original
    audit = users.audit_entries()[-1]
    assert audit.action.startswith("config_save:rollback:changed_lines=2:secrets=0")


def test_diff_lines_preserve_empty_document_trailing_newline_and_unicode_text():
    assert dc.dumps({}) == ""
    assert dc._serialized_lines({}) == []
    plain = {"http": {"user_agent": "caf\u00e9"}}
    serialized = dc.dumps(plain)
    assert serialized.endswith("\n")
    assert dc._serialized_lines(plain) == serialized.splitlines()
    assert dc._diff_lines(plain) == ["", '["http"]', '"user_agent" = "caf\u00e9"']
    separated = {"http": {"user_agent": "before\u2028after"}}
    assert dc._diff_lines(separated) == ["", '["http"]', '"user_agent" = "before\\u2028after"']
