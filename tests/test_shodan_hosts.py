"""Opt-in Shodan InternetDB host lookups and disclosure boundaries."""

from contextlib import closing
from dataclasses import replace
from datetime import datetime, timedelta, timezone
import copy
import html
import json
import os
from pathlib import Path
import re
import socket
import stat
import threading
import time

import httpx
import pytest

from cvebeacon import backup, dashboard, dashboard_exposure, shodan_internetdb, web_assets
from cvebeacon.config import HttpConfig, load_config
from cvebeacon.dashboard_jobs import Job, build_command
from cvebeacon.errors import ConfigurationError, SourceError, StateError
from cvebeacon.launching import child_environment
from cvebeacon.managed_inventory import client_key as managed_client_key
from cvebeacon.passwords import hash_password_value
from cvebeacon.private_storage import private_directory
from cvebeacon.state import StateStore
from cvebeacon.watch.users import BOOTSTRAP, UserStore
from test_dashboard_accounts import PASSWORD, csrf, login, submit

PUBLIC = "8.8.8.8"
PUBLIC_TWO = "1.1.1.1"
DISCLOSURE = shodan_internetdb.DISCLOSURE_TEXT
AUTHORIZED_AT = "2020-01-01T00:00:00Z"


def make_config(tmp_path, *, enabled, include_key=True):
    path = tmp_path / "config.toml"
    lines = [
        "[inventory]",
        "path='inventory.csv'",
        "[state]",
        "database='state.db'",
        "[output]",
        "directory='reports'",
        "[sources]",
        *[f"{name}_enabled=false" for name in ("nvd", "cve", "euvd", "cisa_kev", "eu_kev", "epss", "osv")],
    ]
    if include_key:
        lines.append(f"shodan_internetdb_enabled = {'true' if enabled else 'false'}")
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    (tmp_path / "inventory.csv").write_text(
        "asset_id,vendor,product,version\na,Acme,Widget,1\n", encoding="utf-8")
    return load_config(path)


def save_entries(config, entries, client="Acme"):
    path, _ = web_assets.paths(config, client)
    web_assets.save_allowlist(path, {"client": client, "assets": entries})
    return path


def save_sites(config, hosts=("example.invalid",), *, authorized_at=AUTHORIZED_AT, expires_at=None,
               client="Acme"):
    entries = []
    for host in hosts:
        entry = {
            "hostname": host, "scheme": "https", "port": 443, "path": "/",
            "authorized_by": "admin", "authorized_at": authorized_at,
        }
        if expires_at is not None:
            entry["expires_at"] = expires_at
        entries.append(entry)
    return save_entries(config, entries, client=client)


def make_client_profile(client, name="Acme", *, reuse=None):
    response = client.post("/watch/clients/add", data={
        "csrf": csrf(client), "name": name, "notes": "", "contact": "",
    })
    if reuse is not None:
        from test_client_archive import continue_with_removed_name
        response = continue_with_removed_name(client, response, reuse)
    assert response.status_code == 303, response.text
    return managed_client_key(name)


def ensure_admin(config):
    users = UserStore(config.watch.users_database)
    if not users.dashboard_accounts():
        users.add("admin", password=PASSWORD, is_admin=True, authorization=BOOTSTRAP)
    return users


def enable(config, client="Acme", *, acknowledged=True, now=None, version=None):
    ensure_admin(config)
    return shodan_internetdb.set_enabled(
        config, client, True, actor="admin", acknowledged=acknowledged, now=now,
        disclosure_version=version,
    )


def consent(config, client="Acme"):
    return UserStore(config.watch.users_database).exposure_consent(
        web_assets.client_key(client))


def set_global(config, enabled):
    path = config.config_path
    text = path.read_text(encoding="utf-8")
    replacement = f"shodan_internetdb_enabled = {'true' if enabled else 'false'}"
    if "shodan_internetdb_enabled" in text:
        text = re.sub(r"^shodan_internetdb_enabled\s*=.*$", replacement, text, flags=re.MULTILINE)
    else:
        text = text.rstrip("\n") + "\n" + replacement + "\n"
    path.write_text(text, encoding="utf-8")


class FakeHttp:
    """A bounded fake of HttpClient.stream_bytes; no real transport is used."""

    def __init__(self, responses=None, *, fail=None, oversize=False, slow=False,
                 before_request=None):
        self.responses = responses or {}
        self.fail = fail
        self.oversize = oversize
        self.slow = slow
        self.before_request = before_request
        self.requests = []

    def close(self):
        pass

    def stream_bytes(self, url, *, source, byte_cap, **kwargs):
        if self.before_request is not None:
            self.before_request()
        counter = kwargs.get("counter")
        if counter is not None:
            counter[0] += 1
        ip = url.rsplit("/", 1)[-1]
        self.requests.append(ip)
        if self.slow:
            raise SourceError(source, "request failed after bounded retries (ReadTimeout)")
        if self.fail is not None:
            raise self.fail
        status, body = self.responses.get(ip, (200, None))
        if status == 404:
            raise SourceError(source, "HTTP 404", status_code=404)
        if body is None:
            body = {"ip": ip, "ports": [80, 443], "cpes": ["cpe:/a:example:widget"],
                    "hostnames": ["example.invalid"], "tags": ["web"], "vulns": []}
        data = body if isinstance(body, bytes) else json.dumps(body).encode("utf-8")
        if self.oversize or len(data) > byte_cap:
            raise SourceError(source, "source response exceeded the size limit")
        for start in range(0, len(data), 7):
            yield data[start:start + 7]


def mock_http(handler, **overrides):
    settings = dict(connect_timeout=5.0, read_timeout=5.0, retries=1, backoff_seconds=0.0)
    settings.update(overrides)
    return shodan_internetdb.HttpClient(
        HttpConfig(**settings),
        client=httpx.Client(transport=httpx.MockTransport(handler)),
    )


def ok_body(ip=PUBLIC, **overrides):
    body = {"ip": ip, "ports": [443], "cpes": ["cpe:/a:example:widget"],
            "hostnames": ["example.invalid"], "tags": ["web"], "vulns": []}
    body.update(overrides)
    return body


def valid_result(ip=PUBLIC, **overrides):
    result = {
        "ip": ip, "queried_at": "2026-01-01T00:00:00+00:00", "status": "ok",
        "ports": [443], "cpes": ["cpe:/a:example:widget"],
        "hostnames": ["example.invalid"], "tags": ["web"], "vulns": [],
        "detail": "",
    }
    result.update(overrides)
    return result


def valid_state(client="Acme", *, hosts=None, results=None):
    return {
        "client": client,
        "last_run": "2026-01-01T00:00:00+00:00",
        "last_status": "ok",
        "last_error": "",
        "hosts": hosts if hosts is not None else [
            {"host": "example.invalid", "addresses": [PUBLIC]}
        ],
        "results": results if results is not None else [valid_result()],
    }


def write_state_document(config, document, client="Acme"):
    shodan_internetdb._write_state(config, client, document)


def write_raw_state(config, data: bytes, client="Acme"):
    """Write raw bytes through the product's private writer.

    Only the content is bad; the folder and file are owner-only on every
    platform, as the product writes them.
    """
    path = shodan_internetdb.state_path(config, client)
    private_directory(path.parent, owner_only=True)
    web_assets.replace_bytes(path, data)


@pytest.fixture
def off_app(tmp_path):
    config = make_config(tmp_path, enabled=False)
    users = UserStore(config.watch.users_database)
    users.add("admin", password=PASSWORD, is_admin=True, authorization=BOOTSTRAP)
    users.add("reader", password=PASSWORD)
    app = dashboard.create_app(config)
    client = app.test_client()
    login(client, "admin")
    save_sites(config)
    yield config, users, app, client
    app.extensions["dashboard_jobs"].shutdown()


@pytest.fixture
def on_app(tmp_path):
    config = make_config(tmp_path, enabled=True)
    users = UserStore(config.watch.users_database)
    users.add("admin", password=PASSWORD, is_admin=True, authorization=BOOTSTRAP)
    users.add("reader", password=PASSWORD)
    app = dashboard.create_app(config)
    client = app.test_client()
    login(client, "admin")
    save_sites(config)
    yield config, users, app, client
    app.extensions["dashboard_jobs"].shutdown()


def test_both_switches_default_off(tmp_path, monkeypatch):
    config = make_config(tmp_path, enabled=False, include_key=False)
    assert config.sources.shodan_internetdb_enabled is False
    called = []
    monkeypatch.setattr(shodan_internetdb, "resolve_addresses", lambda *a, **k: called.append("dns") or ())
    monkeypatch.setattr(shodan_internetdb, "HttpClient", lambda *a, **k: called.append("http"))
    with pytest.raises(ConfigurationError):
        shodan_internetdb.run_lookup(config, "Acme", resolver=lambda _: called.append("dns") or ())
    assert called == []


def test_global_off_hides_control_and_refuses_actions(off_app, monkeypatch):
    config, users, _, client = off_app
    web_key = web_assets.client_key("Acme")
    key = make_client_profile(client)
    calls = []
    monkeypatch.setattr(shodan_internetdb, "resolve_addresses", lambda *a, **k: calls.append("dns") or ())
    monkeypatch.setattr(shodan_internetdb, "HttpClient", lambda *a, **k: calls.append("http"))
    page = client.get(f"/web-assets/{web_key}/exposure")
    assert page.status_code == 200
    assert DISCLOSURE not in page.text
    assert 'id="acknowledge"' not in page.text
    assert "disabled by the operator" in page.text
    detail = client.get(f"/watch/clients/{key}?name=Acme")
    assert detail.status_code == 200
    assert "Host exposure" not in detail.text
    token = csrf(client)
    response = client.post(f"/web-assets/{web_key}/exposure", data={
        "csrf": token, "action": "enable", "acknowledge": "yes",
        "disclosure_version": shodan_internetdb.DISCLOSURE_VERSION})
    assert response.status_code == 400
    response = client.post(f"/web-assets/{web_key}/exposure", data={
        "csrf": token, "action": "run"})
    assert response.status_code == 400
    assert calls == []
    assert not shodan_internetdb.state_path(config, "Acme").exists()
    assert not any(entry.action.startswith("shodan_exposure_") for entry in users.audit_entries())


def test_on_shows_disclosure_and_link_but_per_client_off_sends_nothing(on_app, monkeypatch):
    _, _, _, client = on_app
    web_key = web_assets.client_key("Acme")
    key = make_client_profile(client)
    calls = []
    monkeypatch.setattr(shodan_internetdb, "resolve_addresses", lambda *a, **k: calls.append("dns") or ())
    monkeypatch.setattr(shodan_internetdb, "HttpClient", lambda *a, **k: calls.append("http"))
    page = client.get(f"/web-assets/{web_key}/exposure")
    assert page.status_code == 200
    assert DISCLOSURE in html.unescape(page.text)
    assert "Enable host lookups for this client" in page.text
    assert "Check Shodan" in page.text
    detail = client.get(f"/watch/clients/{key}?name=Acme")
    assert "Host exposure" in detail.text
    response = client.post(f"/web-assets/{web_key}/exposure", data={
        "csrf": csrf(client), "action": "run"})
    assert response.status_code == 400
    assert calls == []


def test_enable_requires_csrf_permission_acknowledgement_and_version(on_app, monkeypatch):
    config, users, _, client = on_app
    web_key = web_assets.client_key("Acme")
    url = f"/web-assets/{web_key}/exposure"
    token = csrf(client)
    assert client.post(url, data={"action": "enable", "acknowledge": "yes"}).status_code == 400
    assert not shodan_internetdb.state_path(config, "Acme").exists()
    proof = users.authenticate("admin", PASSWORD)
    users.save_role("web-view", {"view"}, authorization=proof)
    users.edit_user("reader", role="web-view", disabled=False, authorization=proof)
    login(client)
    assert client.post(url, data={
        "csrf": csrf(client), "action": "enable", "acknowledge": "yes",
        "disclosure_version": shodan_internetdb.DISCLOSURE_VERSION}).status_code == 403
    login(client, "admin")
    page = client.get(url)
    assert f'name="disclosure_version" value="{shodan_internetdb.DISCLOSURE_VERSION}"' in page.text
    response = client.post(url, data={"csrf": csrf(client), "action": "enable"})
    assert response.status_code == 400
    response = client.post(url, data={
        "csrf": csrf(client), "action": "enable", "acknowledge": "yes",
        "disclosure_version": "0"})
    assert response.status_code == 400
    assert "disclosure changed" in response.text
    assert consent(config) is None
    response = client.post(url, data={
        "csrf": csrf(client), "action": "enable",
        "disclosure_version": shodan_internetdb.DISCLOSURE_VERSION})
    assert response.status_code == 400
    assert "Acknowledge" in response.text
    assert consent(config) is None
    response = client.post(url, data={
        "csrf": csrf(client), "action": "enable", "acknowledge": "yes",
        "disclosure_version": shodan_internetdb.DISCLOSURE_VERSION})
    assert response.status_code == 303
    row = consent(config)
    assert row["enabled"] is True
    assert row["disclosure_version"] == shodan_internetdb.DISCLOSURE_VERSION
    assert row["actor"] == "admin"
    assert not shodan_internetdb.state_path(config, "Acme").exists()
    entries = users.audit_entries()
    entry = next(item for item in entries if item.action.startswith("shodan_exposure_enable:"))
    assert entry.username == "admin" and entry.actor == "admin" and entry.at
    assert '"disclosure": "1"' in entry.action
    assert not users.verify_audit()


def test_restore_generation_resets_consent_and_enabling_again_activates(on_app):
    config, _, _, client = on_app
    web_key = web_assets.client_key("Acme")
    enable(config)
    assert shodan_internetdb.is_enabled(config, "Acme") is True
    generation = shodan_internetdb.reset_restore_generation(config)
    assert shodan_internetdb.is_enabled(config, "Acme") is False
    row = consent(config)
    assert row["enabled"] is True and row["generation"] != generation
    page = client.get(f"/web-assets/{web_key}/exposure")
    assert page.status_code == 200
    assert (
        "Consent was reset by a restore. Review the disclosure and consent again."
        in page.text
    )
    assert "Enable host lookups for this client" in page.text
    response = client.post(f"/web-assets/{web_key}/exposure", data={
        "csrf": csrf(client), "action": "enable", "acknowledge": "yes",
        "disclosure_version": shodan_internetdb.DISCLOSURE_VERSION})
    assert response.status_code == 303
    assert consent(config)["generation"] == generation
    assert shodan_internetdb.is_enabled(config, "Acme") is True


def test_disabled_consent_does_not_show_the_restore_reset_banner(on_app):
    config, _, _, client = on_app
    web_key = web_assets.client_key("Acme")
    enable(config)
    shodan_internetdb.set_enabled(config, "Acme", False, actor="admin")
    created = backup.create(config)
    backup.restore(config, created.id)
    row = consent(config)
    assert row["enabled"] is False
    assert row["generation"] != shodan_internetdb.restore_generation(config)
    page = client.get(f"/web-assets/{web_key}/exposure")
    assert page.status_code == 200
    assert "Consent was reset by a restore" not in page.text


def test_unreadable_restore_generation_is_no_consent_and_sends_nothing(on_app, monkeypatch):
    config, _, _, _ = on_app
    enable(config)
    path = shodan_internetdb.restore_generation_path(config)
    shodan_internetdb.reset_restore_generation(config)
    path.write_bytes(b"x" * 32 + b"\n")
    calls = []
    monkeypatch.setattr(
        shodan_internetdb, "resolve_addresses",
        lambda *args, **kwargs: calls.append("dns") or (PUBLIC,),
    )
    monkeypatch.setattr(
        shodan_internetdb, "HttpClient",
        lambda *args, **kwargs: calls.append("http") or FakeHttp(),
    )
    assert shodan_internetdb.is_enabled(config, "Acme") is False
    with pytest.raises(shodan_internetdb.ExposureError) as caught:
        shodan_internetdb.run_lookup(config, "Acme")
    assert caught.value.code == "consent-required"
    assert calls == []


@pytest.mark.skipif(os.name != "posix", reason="POSIX directory permissions")
def test_symlinked_exposure_directory_is_no_consent_and_sends_nothing(on_app, monkeypatch):
    config, _, _, _ = on_app
    enable(config)
    directory = shodan_internetdb.exposure_directory(config)
    moved = directory.with_name("moved-exposure")
    directory.rename(moved)
    directory.symlink_to(moved, target_is_directory=True)
    calls = []
    monkeypatch.setattr(
        shodan_internetdb, "resolve_addresses",
        lambda *args, **kwargs: calls.append("dns") or (PUBLIC,),
    )
    monkeypatch.setattr(
        shodan_internetdb, "HttpClient",
        lambda *args, **kwargs: calls.append("http") or FakeHttp(),
    )
    assert shodan_internetdb.is_enabled(config, "Acme") is False
    with pytest.raises(shodan_internetdb.ExposureError) as caught:
        shodan_internetdb.run_lookup(config, "Acme")
    assert caught.value.code == "consent-required"
    assert calls == []


def test_consent_creates_a_restore_generation_file(on_app):
    config, _, _, _ = on_app
    path = shodan_internetdb.restore_generation_path(config)
    assert not path.exists()
    row = enable(config)
    assert path.exists()
    assert row["generation"] == shodan_internetdb.restore_generation(config)
    assert shodan_internetdb.is_enabled(config, "Acme") is True


@pytest.mark.skipif(os.name != "posix", reason="POSIX file permissions")
def test_consent_lock_is_owner_only_under_a_permissive_umask(on_app):
    config, _, _, _ = on_app
    previous = os.umask(0o022)
    try:
        enable(config)
    finally:
        os.umask(previous)
    lock = shodan_internetdb.consent_lock_path(config)
    assert stat.S_IMODE(lock.stat().st_mode) == 0o600
    assert stat.S_IMODE(lock.parent.stat().st_mode) == 0o700


@pytest.mark.skipif(os.name != "posix", reason="POSIX file permissions")
@pytest.mark.parametrize("mode", [0o644, 0o666])
def test_enabling_fails_closed_when_the_consent_lock_is_not_owner_only(on_app, mode):
    config, _, _, _ = on_app
    lock = shodan_internetdb.consent_lock_path(config)
    lock.parent.mkdir(mode=0o700, exist_ok=True)
    os.chmod(lock.parent, 0o700)
    lock.write_bytes(b"")
    os.chmod(lock, mode)
    with pytest.raises(StateError):
        enable(config)
    assert consent(config) is None
    assert not shodan_internetdb.restore_generation_path(config).exists()


@pytest.mark.skipif(os.name != "posix", reason="POSIX file permissions")
def test_enabling_fails_closed_when_the_exposure_directory_is_not_owner_only(on_app):
    config, _, _, _ = on_app
    directory = shodan_internetdb.exposure_directory(config)
    directory.mkdir(mode=0o755, exist_ok=True)
    os.chmod(directory, 0o755)
    with pytest.raises(StateError):
        shodan_internetdb.try_consent_lock(config)
    with pytest.raises(StateError):
        enable(config)
    assert consent(config) is None


def test_disabling_succeeds_with_a_corrupt_restore_generation(on_app):
    config, _, _, _ = on_app
    enable(config)
    shodan_internetdb.restore_generation_path(config).write_bytes(b"corrupt!\n")
    row = shodan_internetdb.set_enabled(config, "Acme", False, actor="admin")
    assert row["enabled"] is False
    assert row["generation"] == ""
    assert consent(config)["enabled"] is False


@pytest.mark.skipif(os.name != "posix", reason="POSIX symlinks")
def test_disabling_succeeds_when_the_exposure_directory_is_symlinked(on_app):
    config, _, _, _ = on_app
    enable(config)
    directory = shodan_internetdb.exposure_directory(config)
    moved = directory.with_name("moved-exposure")
    directory.rename(moved)
    directory.symlink_to(moved, target_is_directory=True)
    row = shodan_internetdb.set_enabled(config, "Acme", False, actor="admin")
    assert row["enabled"] is False
    assert row["generation"] == ""
    assert consent(config)["enabled"] is False


def test_missing_restore_generation_is_no_consent_and_sends_nothing(on_app, monkeypatch):
    config, _, _, _ = on_app
    enable(config)
    shodan_internetdb.restore_generation_path(config).unlink()
    calls = []
    monkeypatch.setattr(
        shodan_internetdb, "resolve_addresses",
        lambda *args, **kwargs: calls.append("dns") or (PUBLIC,),
    )
    monkeypatch.setattr(
        shodan_internetdb, "HttpClient",
        lambda *args, **kwargs: calls.append("http") or FakeHttp(),
    )
    assert shodan_internetdb.is_enabled(config, "Acme") is False
    with pytest.raises(shodan_internetdb.ExposureError) as caught:
        shodan_internetdb.run_lookup(config, "Acme")
    assert caught.value.code == "consent-required"
    assert calls == []


def test_consent_again_after_the_generation_file_was_deleted(on_app):
    config, _, _, _ = on_app
    first = enable(config)
    path = shodan_internetdb.restore_generation_path(config)
    path.unlink()
    assert shodan_internetdb.is_enabled(config, "Acme") is False
    second = enable(config)
    assert path.exists()
    assert second["generation"] == shodan_internetdb.restore_generation(config)
    assert second["generation"] != first["generation"]
    assert shodan_internetdb.is_enabled(config, "Acme") is True


def test_an_empty_stored_generation_never_activates(on_app):
    config, users, _, _ = on_app
    users.set_exposure_consent(
        web_assets.client_key("Acme"), "Acme", True, actor="admin",
        at="2026-01-01T00:00:00+00:00",
        disclosure_version=shodan_internetdb.DISCLOSURE_VERSION, generation="",
    )
    assert not shodan_internetdb.restore_generation_path(config).exists()
    assert shodan_internetdb.is_enabled(config, "Acme") is False
    assert shodan_internetdb.reset_restore_generation(config)
    assert shodan_internetdb.is_enabled(config, "Acme") is False


def test_disable_is_audited(on_app):
    config, users, _, client = on_app
    web_key = web_assets.client_key("Acme")
    enable(config)
    response = client.post(f"/web-assets/{web_key}/exposure", data={
        "csrf": csrf(client), "action": "disable"})
    assert response.status_code == 303
    assert consent(config)["enabled"] is False
    entry = next(item for item in users.audit_entries()
                 if item.action.startswith("shodan_exposure_disable:"))
    assert entry.actor == "admin"
    assert '"disclosure": "1"' in entry.action


def test_run_records_audit_without_addresses_and_creates_no_findings(on_app, monkeypatch):
    config, users, _, _ = on_app
    before = state_dump(config)
    enable(config)
    audits_seen = []
    fake = FakeHttp({PUBLIC: (200, {
        "ip": PUBLIC, "ports": [80, 443], "cpes": ["cpe:/a:example:widget"],
        "hostnames": ["example.invalid"], "tags": ["web"], "vulns": ["CVE-2025-1234"]})},
        before_request=lambda: audits_seen.append(
            [entry.action for entry in users.audit_entries()]))
    monkeypatch.setattr(shodan_internetdb, "resolve_addresses", lambda host, **kwargs: (PUBLIC,))
    summary = shodan_internetdb.run_lookup(config, "Acme", http=fake, actor="admin")
    assert summary.status == "ok"
    assert fake.requests == [PUBLIC]
    assert any(any(action.startswith("shodan_exposure_run_start:") for action in actions)
               for actions in audits_seen)
    assert state_dump(config) == before
    entries = [item for item in users.audit_entries()
               if item.action.startswith("shodan_exposure_")]
    starts = [item for item in entries if item.action.startswith("shodan_exposure_run_start:")]
    runs = [item for item in entries if item.action.startswith("shodan_exposure_run:")]
    assert len(starts) == 1 and len(runs) == 1
    assert '"status": "started"' in starts[0].action
    assert '"status": "ok"' in runs[0].action and '"addresses": 1' in runs[0].action
    assert '"results": 1' in runs[0].action and '"errors": 0' in runs[0].action
    for item in entries:
        columns = " ".join(str(value) for value in (
            item.action, item.username, item.actor or "", item.at,
            item.os_account or "", item.host or "", item.chain))
        assert PUBLIC not in columns and "example.invalid" not in columns
        assert item.chain
    key = web_assets.client_key("Acme")
    assert key in runs[0].action
    assert "Acme" not in runs[0].action


def test_run_post_starts_a_background_job_at_once(on_app, monkeypatch):
    config, _, app, client = on_app
    enable(config)
    manager = app.extensions["dashboard_jobs"]
    monkeypatch.setattr(manager, "start_thread", lambda: None)
    called = []
    monkeypatch.setattr(shodan_internetdb, "run_lookup", lambda *args, **kwargs: called.append(True))
    response = client.post(
        f"/web-assets/{web_assets.client_key('Acme')}/exposure",
        data={"csrf": csrf(client), "action": "run"})
    assert response.status_code == 303, response.text
    assert called == []
    jobs = manager.store.active()
    assert len(jobs) == 1
    job = jobs[0]
    assert job.operation == "web-exposure-lookup"
    assert job.status == "queued"
    assert list(job.argv) == build_command(
        config, job.operation, client="Acme", actor="admin")
    location = response.headers["Location"]
    assert "result=started" in location and f"job={job.id}" in location
    page = client.get(location)
    assert page.status_code == 200
    assert "Lookup running" in page.text
    assert 'name="action" value="run"' not in page.text
    assert 'name="action" value="disable"' in page.text


def test_lookup_job_uses_the_cli_command(on_app):
    from cvebeacon.cli import _parser, _reject_password_arguments

    config, _, _, _ = on_app
    for label in ("Acme", "--help", "--", "exposure-lookup", "-prod", "-p", "Mixed Case"):
        command = build_command(
            config, "web-exposure-lookup", client=label, actor="admin")
        assert command[-1] == "--actor=admin"
        assert f"--client={label}" in command
        assert command[command.index("--config") + 1] == str(config.config_path)
        arguments = command[command.index("--config") + 2:]
        _reject_password_arguments(arguments)
        parsed = _parser().parse_args(arguments)
        assert parsed.command == "web"
        assert parsed.web_command == "exposure-lookup"
        assert parsed.client == label
        assert parsed.actor == "admin"


@pytest.mark.parametrize(
    "label", ["--", "exposure-lookup", "-prod", "-p", "Acme", "Mixed Case"])
def test_lookup_jobs_identify_their_client_by_key(on_app, label):
    config, _, _, _ = on_app
    argv = build_command(
        config, "web-exposure-lookup", client=label, actor="admin")
    job = Job(
        1, "web-exposure-lookup", "queued", "admin",
        "2026-01-01T00:00:00+00:00", None, None, None, False,
        "job-1.log", None, tuple(argv),
    )

    class Store:
        def active(self):
            return (job,)

    class Manager:
        store = Store()

    assert dashboard_exposure._job_client(job) == web_assets.client_label(label)
    for variant in (label, label.upper(), f"  {label}  "):
        assert dashboard_exposure.active_lookup(Manager(), variant) is job
    assert dashboard_exposure.active_lookup(Manager(), "Other") is None


def test_exposure_docs_describe_caching_pacing_and_consent():
    docs = Path(__file__).resolve().parents[1] / "docs"

    def flat(name):
        return " ".join((docs / name).read_text(encoding="utf-8").split())

    dashboard = flat("DASHBOARD.md")
    user_guide = flat("USER_GUIDE.md")
    assert (
        "Successful and no-data results are cached for 24 hours per address "
        "(failed addresses are retried on the next run)"
    ) in dashboard
    assert (
        "Request starts are paced to at most one per second across addresses "
        "and retries."
    ) in dashboard
    assert "with at most four addresses per host" in dashboard
    assert "with at most four addresses per host" in user_guide
    assert "The queried count is the number of addresses queried" in dashboard
    assert "including the number of addresses actually queried" in user_guide
    limits = (
        "Shodan data can be weeks old and is not verified. Only public addresses "
        "of allowlisted hosts are checked, up to 64 per run. Hosts behind a CDN "
        "or shared hosting show the provider's servers, not yours."
    )
    assert limits in dashboard
    assert limits in user_guide
    assert "Deleting a client must revoke its consent" not in dashboard
    assert "Deleting a client must revoke its consent" not in user_guide


def test_exposure_lookup_lock_reports_its_operation(on_app):
    from cvebeacon.locking import OperationLock

    config, _, _, _ = on_app
    lock = OperationLock(config, "web-exposure-lookup")
    assert [item.command for item in lock.locks] == ["web exposure-lookup"]


def test_exposure_lookup_cli_runs_one_lookup(on_app, monkeypatch):
    from cvebeacon import cli

    config, _, _, _ = on_app
    enable(config)
    fake = FakeHttp()
    monkeypatch.setattr(
        shodan_internetdb, "resolve_addresses",
        lambda host, **kwargs: (PUBLIC,))
    monkeypatch.setattr(shodan_internetdb, "HttpClient", lambda *a, **k: fake)
    assert cli.main([
        "--config", str(config.config_path), "web", "exposure-lookup",
        "--client=Acme", "--actor=cli-user",
    ]) == 0
    assert fake.requests == [PUBLIC]
    entry = next(item for item in consent_store(config).audit_entries()
                 if item.action.startswith("shodan_exposure_run:"))
    assert entry.actor == "cli-user"


def test_second_lookup_for_the_same_client_is_refused(on_app, monkeypatch):
    config, _, app, client = on_app
    enable(config)
    manager = app.extensions["dashboard_jobs"]
    monkeypatch.setattr(manager, "start_thread", lambda: None)
    url = f"/web-assets/{web_assets.client_key('Acme')}/exposure"
    first = client.post(url, data={"csrf": csrf(client), "action": "run"})
    assert first.status_code == 303
    second = client.post(url, data={"csrf": csrf(client), "action": "run"})
    assert second.status_code == 409
    assert "already running" in second.text
    assert len(manager.store.active()) == 1


def test_concurrent_lookups_start_only_one_job(on_app, monkeypatch):
    config, _, app, _ = on_app
    enable(config)
    manager = app.extensions["dashboard_jobs"]
    monkeypatch.setattr(manager, "start_thread", lambda: None)
    barrier = threading.Barrier(2)
    original = manager.submit

    def synchronized(*args, **kwargs):
        barrier.wait(timeout=10)
        return original(*args, **kwargs)

    monkeypatch.setattr(manager, "submit", synchronized)
    url = f"/web-assets/{web_assets.client_key('Acme')}/exposure"
    clients = [app.test_client(), app.test_client()]
    for item in clients:
        login(item, "admin")
    tokens = [csrf(item) for item in clients]
    responses = []

    def post(client, token):
        responses.append(client.post(
            url, data={"csrf": token, "action": "run"}))

    threads = [
        threading.Thread(target=post, args=(client, token))
        for client, token in zip(clients, tokens)
    ]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=15)
    assert all(not thread.is_alive() for thread in threads)
    assert sorted(response.status_code for response in responses) == [303, 409]
    assert len(manager.store.active()) == 1


def test_lookup_paces_requests_to_at_most_one_per_second(on_app):
    config, _, _, _ = on_app
    enable(config)
    now = [100.0]
    sleeps, starts = [], []

    def monotonic():
        return now[0]

    def sleep(seconds):
        sleeps.append(seconds)
        now[0] += seconds

    def handler(request):
        starts.append(monotonic())
        ip = request.url.path.rsplit("/", 1)[-1]
        return httpx.Response(200, json=ok_body(ip=ip))

    http = shodan_internetdb.HttpClient(
        HttpConfig(connect_timeout=1.0, read_timeout=1.0, retries=0),
        client=httpx.Client(transport=httpx.MockTransport(handler)),
        sleep=sleep,
        monotonic=monotonic,
    )
    try:
        summary = shodan_internetdb.run_lookup(
            config, "Acme", http=http,
            resolver=lambda host: (PUBLIC, PUBLIC_TWO),
            monotonic=monotonic, sleep=sleep,
        )
    finally:
        http.close()
    assert summary.status == "ok" and summary.queried == 2
    assert starts == [100.0, 101.0]
    assert sleeps == [1.0]


def test_request_start_is_recorded_after_the_final_check(on_app, monkeypatch):
    config, _, _, _ = on_app
    enable(config)
    now = [0.0]
    starts, checks = [], [0]
    original = shodan_internetdb._guard

    def guard(*args, **kwargs):
        original(*args, **kwargs)
        checks[0] += 1
        if checks[0] == 4:
            # The last check before the first dispatch is slow.
            now[0] += 0.75

    def monotonic():
        return now[0]

    def sleep(seconds):
        now[0] += seconds

    def handler(request):
        starts.append(monotonic())
        ip = request.url.path.rsplit("/", 1)[-1]
        return httpx.Response(200, json=ok_body(ip=ip))

    monkeypatch.setattr(shodan_internetdb, "_guard", guard)
    http = shodan_internetdb.HttpClient(
        HttpConfig(connect_timeout=1.0, read_timeout=1.0, retries=0),
        client=httpx.Client(transport=httpx.MockTransport(handler)),
        sleep=sleep,
        monotonic=monotonic,
    )
    try:
        summary = shodan_internetdb.run_lookup(
            config, "Acme", http=http,
            resolver=lambda host: (PUBLIC, PUBLIC_TWO),
            monotonic=monotonic, sleep=sleep)
    finally:
        http.close()
    assert summary.status == "ok" and summary.queried == 2
    assert starts == [0.75, 1.75]


def test_switch_off_mid_run_stops_before_the_next_request(on_app):
    config, users, _, _ = on_app
    enable(config)
    requests = []

    def handler(request):
        requests.append(request)
        set_global(config, False)
        return httpx.Response(200, json=ok_body(ip=PUBLIC))

    http = shodan_internetdb.HttpClient(
        HttpConfig(connect_timeout=1.0, read_timeout=1.0, retries=0),
        client=httpx.Client(transport=httpx.MockTransport(handler)),
        sleep=lambda _: None,
    )
    try:
        summary = shodan_internetdb.run_lookup(
            config, "Acme", http=http,
            resolver=lambda host: (PUBLIC, PUBLIC_TWO),
            sleep=lambda _: None,
        )
    finally:
        http.close()
    assert len(requests) == 1
    assert summary.status == "cancelled"
    state = shodan_internetdb.read_state(config, "Acme")
    assert state["last_error"] == "switched-off"
    run = next(item for item in users.audit_entries()
               if item.action.startswith("shodan_exposure_run:"))
    assert '"codes": ["switched-off"]' in run.action


def test_http_module_has_no_deadline_machinery():
    import inspect

    from cvebeacon import http

    assert not hasattr(http, "DeadlineExceeded")
    assert not hasattr(http, "run_before_deadline")
    parameters = inspect.signature(http.HttpClient.stream_bytes).parameters
    assert "deadline" not in parameters
    assert "max_retries" not in parameters


def consent_store(config):
    return UserStore(config.watch.users_database)


def test_cache_second_run_within_a_day_makes_no_request(on_app, monkeypatch):
    config, _, _, _ = on_app
    enable(config)
    fake = FakeHttp()
    monkeypatch.setattr(shodan_internetdb, "resolve_addresses", lambda host, **kwargs: (PUBLIC,))
    first = shodan_internetdb.run_lookup(config, "Acme", http=fake,
                                         now=datetime(2026, 1, 1, 12, tzinfo=timezone.utc))
    assert first.queried == 1 and len(fake.requests) == 1
    second = shodan_internetdb.run_lookup(
        config, "Acme", http=fake,
        now=datetime(2026, 1, 2, 11, tzinfo=timezone.utc))
    assert second.queried == 0 and second.cached == 1
    assert len(fake.requests) == 1


def test_changed_dns_answer_is_queried_and_replaces_the_stored_address(on_app, monkeypatch):
    config, _, _, _ = on_app
    enable(config)
    fake = FakeHttp()
    answers = iter((PUBLIC, PUBLIC_TWO))
    monkeypatch.setattr(shodan_internetdb, "resolve_addresses", lambda host, **kwargs: (next(answers),))
    first = shodan_internetdb.run_lookup(config, "Acme", http=fake)
    second = shodan_internetdb.run_lookup(config, "Acme", http=fake)
    assert first.queried == 1 and second.queried == 1
    assert fake.requests == [PUBLIC, PUBLIC_TWO]
    state = shodan_internetdb.read_state(config, "Acme")
    assert state["hosts"][0]["addresses"] == [PUBLIC_TWO]
    assert [item["ip"] for item in state["results"]] == [PUBLIC_TWO]


@pytest.mark.parametrize("address", [
    "10.0.0.1", "172.16.0.1", "192.168.0.1", "127.0.0.1", "127.1.2.3",
    "169.254.1.1", "224.0.0.1", "239.1.1.1", "0.0.0.0", "240.0.0.1",
    "100.64.0.1", "100.127.255.254", "192.0.0.1", "192.0.2.1",
    "198.18.0.1", "198.51.100.1", "203.0.113.1",
    "::", "::1", "::ffff:8.8.8.8", "::8.8.8.8", "64:ff9b::808:808",
    "64:ff9b:1::808:808", "100::1", "2001:db8::1", "2001:10::1",
    "fe80::1", "fe80::1%eth0", "ff02::1",
    "fec0::1", "4000::1", "2001::1", "2001:0:4136:e378:8000:63bf:3fff:fdd2",
    "2002:0a00:0001::1",
])
def test_refused_addresses_are_never_sent(address):
    assert shodan_internetdb.public_address(address) is None


@pytest.mark.parametrize("address", ["8.8.8.8", "1.1.1.1", "2606:4700:4700::1111",
                                     "2002:808:808::1", "2a00:1450::1"])
def test_public_unicast_addresses_are_accepted(address):
    assert shodan_internetdb.public_address(address) is not None


@pytest.mark.parametrize("address", [
    "fe80::1%eth0", "fec0::1", "4000::1", "2001::1", "64:ff9b::808:808",
    "64:ff9b:1::808:808", "::ffff:8.8.8.8", "::8.8.8.8", "2002:0a00:0001::1",
])
def test_refused_resolved_addresses_make_no_request(tmp_path, monkeypatch, address):
    config = make_config(tmp_path, enabled=True)
    save_sites(config)
    enable(config)
    fake = FakeHttp()
    summary = shodan_internetdb.run_lookup(
        config, "Acme", http=fake, resolver=lambda host: (address,))
    assert fake.requests == []
    assert summary.addresses == 0
    state = shodan_internetdb.read_state(config, "Acme")
    assert state["hosts"][0]["addresses"] == []


@pytest.mark.parametrize("entry", [
    {"hostname": "example.invalid", "scheme": "https", "port": 443, "path": "/"},
    {"hostname": "example.invalid", "scheme": "https", "port": 443, "path": "/",
     "authorized_by": "admin"},
    {"hostname": "example.invalid", "scheme": "https", "port": 443, "path": "/",
     "authorized_by": "admin", "authorized_at": "2999-01-01T00:00:00Z"},
    {"hostname": "example.invalid", "scheme": "https", "port": 443, "path": "/",
     "authorized_by": "admin", "authorized_at": "2019-01-01T00:00:00Z",
     "expires_at": "2020-01-01T00:00:00Z"},
    {"hostname": "example.invalid", "scheme": "https", "port": 443, "path": "/",
     "authorized_by": "admin", "authorized_at": "2019-01-01T00:00:00Z",
     "expires_at": "2018-01-01T00:00:00Z"},
])
def test_missing_future_or_expired_attestation_makes_no_request(tmp_path, entry):
    config = make_config(tmp_path, enabled=True)
    save_entries(config, [entry])
    enable(config)
    calls = []
    fake = FakeHttp()
    summary = shodan_internetdb.run_lookup(
        config, "Acme", http=fake,
        resolver=lambda host, **kwargs: calls.append("dns") or (PUBLIC,))
    assert calls == [] and fake.requests == []
    assert summary.hosts == 0
    assert shodan_internetdb.read_state(config, "Acme")["hosts"] == []


def test_resolver_drops_scoped_and_nonzero_scope_addresses(monkeypatch):
    import socket as socket_module

    def getaddrinfo(host, port, type=None):
        return [
            (socket_module.AF_INET6, 1, 6, "", ("2001:4860::8888", 0, 0, 7)),
            (socket_module.AF_INET6, 1, 6, "", ("2001:4860::8844", 0, 0, 0)),
            (socket_module.AF_INET6, 1, 6, "", ("fe80::1%eth0", 0, 0, 1)),
            (socket_module.AF_INET, 1, 6, "", ("8.8.8.8", 0)),
        ]

    monkeypatch.setattr(socket_module, "getaddrinfo", getaddrinfo)
    assert shodan_internetdb.resolve_addresses("host.example") == (
        "2001:4860::8844", "8.8.8.8")
    with pytest.raises(SourceError):
        shodan_internetdb.resolve_addresses("fe80::1%eth0")


def test_mixed_resolution_sends_only_public_addresses(on_app):
    config, _, _, _ = on_app
    enable(config)
    fake = FakeHttp()
    shodan_internetdb.run_lookup(
        config, "Acme", http=fake,
        resolver=lambda host: ("10.0.0.1", PUBLIC, "fe80::1", "198.51.100.1", "1.1.1.1"))
    assert fake.requests == [PUBLIC, "1.1.1.1"]
    state = shodan_internetdb.read_state(config, "Acme")
    assert state["hosts"][0]["addresses"] == [PUBLIC, "1.1.1.1"]


def test_caps_bound_hosts_addresses_and_requests(tmp_path):
    config = make_config(tmp_path, enabled=True)
    save_entries(config, [
        {"hostname": f"host{i}.example.invalid", "scheme": "https", "port": 443,
         "path": "/", "authorized_by": "admin", "authorized_at": AUTHORIZED_AT}
        for i in range(40)
    ])
    enable(config)
    fake = FakeHttp()
    def resolve(host):
        number = int(re.search(r"\d+", host)[0])
        return tuple(f"8.8.{number}.{last}" for last in range(1, 13))
    summary = shodan_internetdb.run_lookup(config, "Acme", http=fake, resolver=resolve)
    assert summary.hosts == shodan_internetdb.MAX_HOSTS == 32
    assert summary.truncated_hosts == 8
    assert summary.addresses == shodan_internetdb.MAX_ADDRESSES == 64
    assert len(fake.requests) == 64
    assert len(set(fake.requests)) == 64


def test_fake_responses_404_malformed_oversize_and_slow_are_safe(on_app):
    config, _, _, _ = on_app
    enable(config)
    cases = [
        (FakeHttp({"8.8.8.1": (404, None)}), "no-data", "8.8.8.1"),
        (FakeHttp({"8.8.8.2": (200, b"{not json")}), "error", "8.8.8.2"),
        (FakeHttp(oversize=True), "error", "8.8.8.3"),
        (FakeHttp(slow=True), "error", "8.8.8.4"),
    ]
    for fake, expected, address in cases:
        summary = shodan_internetdb.run_lookup(
            config, "Acme", http=fake, resolver=lambda host, address=address: (address,))
        assert summary.errors == (1 if expected == "error" else 0)
        assert shodan_internetdb.read_state(config, "Acme")["results"][0]["status"] == expected


@pytest.mark.parametrize("body", [
    b'{"ip":"8.8.4.4","ports":[],"cpes":[],"hostnames":[],"tags":[],"vulns":[]}',
    b'{"ip":134744072,"ports":[],"cpes":[],"hostnames":[],"tags":[],"vulns":[]}',
    b'{"ip":"8.8.8.8","ports":[],"cpes":[],"hostnames":[],"tags":[]}',
    b'{"ip":"8.8.8.8","ports":[],"cpes":[],"hostnames":[],"tags":[],"vulns":[],"extra":1}',
    b'{"ip":"8.8.8.8","ports":[true],"cpes":[],"hostnames":[],"tags":[],"vulns":[]}',
    b'{"ip":"8.8.8.8","ports":[70000],"cpes":[],"hostnames":[],"tags":[],"vulns":[]}',
    b'{"ip":"8.8.8.8","ports":[],"cpes":["not-a-cpe"],"hostnames":[],"tags":[],"vulns":[]}',
    b'{"ip":"8.8.8.8","ports":[],"cpes":[],"hostnames":[],"tags":[],"vulns":["GHSA-test"]}',
    json.dumps({
        "ip": "8.8.8.8", "ports": [], "cpes": [], "hostnames": [], "tags": [],
        "vulns": ["CVE-\u0662\u0660\u0662\u0665-\u0661\u0662\u0663\u0664"],
    }, ensure_ascii=False).encode("utf-8"),
    json.dumps({
        "ip": "8.8.8.8", "ports": [], "cpes": [], "hostnames": [], "tags": [],
        "vulns": ["CVE-2025-" + "9" * 20],
    }).encode("utf-8"),
    b'{"ip":"8.8.8.8","ip":"8.8.8.8","ports":[],"cpes":[],"hostnames":[],"tags":[],"vulns":[]}',
    b'{"ip":"8.8.8.8","ports":[],"cpes":[],"hostnames":[],"tags":[],"vulns":[],"x":NaN}',
    b'[]',
])
def test_response_shape_is_strictly_validated(body):
    with pytest.raises(SourceError):
        shodan_internetdb.parse_response(PUBLIC, body)


def test_response_size_limit_is_enforced():
    with pytest.raises(SourceError):
        shodan_internetdb.parse_response(
            PUBLIC, b" " * (shodan_internetdb.MAX_RESPONSE_BYTES + 1))


def test_results_page_labels_escapes_and_links_known_cves(on_app, monkeypatch):
    config, _, _, client = on_app
    enable(config)
    fake = FakeHttp({PUBLIC: (200, {
        "ip": PUBLIC, "ports": [443], "cpes": ["cpe:/a:example:<script>alert(1)</script>"],
        "hostnames": ["example.invalid"], "tags": ["<b>web</b>"],
        "vulns": ["CVE-2025-1234"]})})
    monkeypatch.setattr(shodan_internetdb, "resolve_addresses", lambda host, **kwargs: (PUBLIC,))
    monkeypatch.setattr(shodan_internetdb, "HttpClient", lambda config, **_: fake)
    monkeypatch.setattr(dashboard_exposure, "known_cves", lambda config, ids: {"CVE-2025-1234"})
    shodan_internetdb.run_lookup(config, "Acme", http=fake, resolver=lambda host: (PUBLIC,))
    web_key = web_assets.client_key("Acme")
    page = client.get(f"/web-assets/{web_key}/exposure")
    assert page.status_code == 200
    assert "Reported by Shodan InternetDB; unverified" in page.text
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in page.text
    assert "<script>alert(1)</script>" not in page.text
    assert "&lt;b&gt;web&lt;/b&gt;" in page.text
    assert f'href="/watch/cve/CVE-2025-1234"' in page.text


def test_scheduled_run_requires_both_switches(on_app, monkeypatch):
    config, _, _, _ = on_app
    off_config = replace(config, sources=replace(config.sources, shodan_internetdb_enabled=False))
    calls = []
    monkeypatch.setattr(shodan_internetdb, "resolve_addresses",
                        lambda host, **kwargs: calls.append("dns") or (PUBLIC,))
    monkeypatch.setattr(shodan_internetdb, "HttpClient",
                        lambda config, **_: calls.append("http") or FakeHttp())
    assert shodan_internetdb.scheduled_run(off_config, "Acme") is None
    assert shodan_internetdb.scheduled_run(config, "Acme") is None
    assert calls == []
    enable(config)
    assert shodan_internetdb.scheduled_run(off_config, "Acme") is None
    assert calls == []
    summary = shodan_internetdb.scheduled_run(config, "Acme")
    assert summary is not None and summary.queried == 1
    assert calls == ["dns", "http"]


def test_web_detection_hook_runs_only_when_opted_in(monkeypatch, tmp_path):
    from cvebeacon import web_inventory_sync
    config = make_config(tmp_path, enabled=True)
    save_sites(config)
    enable(config)
    calls = []
    monkeypatch.setattr(shodan_internetdb, "scheduled_run",
                        lambda config, client, actor="web-detect": calls.append(client))
    monkeypatch.setattr(web_assets, "companion_command", lambda *a, **k: ["python", "-c", ""])
    class Child:
        def wait(self, timeout=None):
            return 0
    monkeypatch.setattr(web_assets.subprocess, "Popen", lambda *a, **k: Child())
    monkeypatch.setattr(web_inventory_sync, "detection_started", lambda *a, **k: None)
    monkeypatch.setattr(web_inventory_sync, "detection_finished", lambda *a, **k: None)
    assert web_assets.run_detection(config, "Acme") == 0
    assert calls == ["Acme"]


@pytest.mark.parametrize("error", [
    SourceError("shodan-internetdb", "failure"),
    RecursionError("nested"),
    RuntimeError("raw secret text"),
    ValueError("/private/path"),
])
def test_web_hook_maps_every_error_without_changing_detection(monkeypatch, tmp_path, error):
    from cvebeacon import web_inventory_sync
    config = make_config(tmp_path, enabled=True)
    save_sites(config)
    enable(config)
    finished = []
    monkeypatch.setattr(shodan_internetdb, "scheduled_run",
                        lambda config, client, actor="web-detect": (_ for _ in ()).throw(error))
    monkeypatch.setattr(web_assets, "companion_command", lambda *a, **k: ["python", "-c", ""])
    class Child:
        def wait(self, timeout=None):
            return 0
    monkeypatch.setattr(web_assets.subprocess, "Popen", lambda *a, **k: Child())
    monkeypatch.setattr(web_inventory_sync, "detection_started", lambda *a, **k: None)
    monkeypatch.setattr(web_inventory_sync, "detection_finished",
                        lambda *a, **k: finished.append(a))
    assert web_assets.run_detection(config, "Acme") == 0
    assert len(finished) == 1


def test_legacy_json_consent_is_ignored_and_cannot_enable(on_app, monkeypatch):
    config, _, _, _ = on_app
    document = valid_state()
    document.update(enabled=True, disclosure_version="1")
    write_state_document(config, document)
    assert shodan_internetdb.read_state(config, "Acme")["client"] == "Acme"
    calls = []
    monkeypatch.setattr(shodan_internetdb, "resolve_addresses",
                        lambda host, **kwargs: calls.append("dns") or (PUBLIC,))
    fake = FakeHttp()
    monkeypatch.setattr(shodan_internetdb, "HttpClient", lambda config, **_: fake)
    assert shodan_internetdb.is_enabled(config, "Acme") is False
    with pytest.raises(shodan_internetdb.ExposureError) as caught:
        shodan_internetdb.run_lookup(config, "Acme", http=fake)
    assert caught.value.code == "consent-required"
    assert calls == [] and fake.requests == []


def test_consent_requires_an_account_store(tmp_path):
    config = make_config(tmp_path, enabled=True)
    save_sites(config)
    assert shodan_internetdb.is_enabled(config, "Acme") is False
    with pytest.raises(shodan_internetdb.ExposureError) as caught:
        shodan_internetdb.set_enabled(
            config, "Acme", True, actor="admin", acknowledged=True,
            disclosure_version=shodan_internetdb.DISCLOSURE_VERSION)
    assert caught.value.code == "accounts-required"
    with pytest.raises(shodan_internetdb.ExposureError) as caught:
        shodan_internetdb.run_lookup(config, "Acme")
    assert caught.value.code == "accounts-required"


def test_consent_and_its_audit_row_share_one_transaction(on_app, monkeypatch):
    config, users, _, _ = on_app
    original = UserStore._append_audit

    def fail(*args, **kwargs):
        raise StateError("audit unavailable")

    monkeypatch.setattr(UserStore, "_append_audit", fail)
    with pytest.raises(StateError):
        shodan_internetdb.set_enabled(
            config, "Acme", True, actor="admin", acknowledged=True,
            disclosure_version=shodan_internetdb.DISCLOSURE_VERSION)
    monkeypatch.setattr(UserStore, "_append_audit", original)
    assert consent(config) is None


def test_consent_write_rechecks_permission_in_the_transaction(on_app):
    config, users, _, _ = on_app
    proof = users.authenticate("admin", PASSWORD)
    users.save_role("limited", {"view"}, authorization=proof)
    users.edit_user("reader", role="limited", disabled=False, authorization=proof)
    with pytest.raises(ConfigurationError):
        shodan_internetdb.set_enabled(
            config, "Acme", True, actor="reader", acknowledged=True,
            disclosure_version=shodan_internetdb.DISCLOSURE_VERSION)
    assert consent(config) is None


def test_older_disclosure_version_is_inactive_and_re_enableable(on_app, monkeypatch):
    config, _, _, _ = on_app
    enable(config)
    monkeypatch.setattr(shodan_internetdb, "DISCLOSURE_VERSION", "2")
    assert shodan_internetdb.is_enabled(config, "Acme") is False
    with pytest.raises(shodan_internetdb.ExposureError) as caught:
        shodan_internetdb.set_enabled(
            config, "Acme", True, actor="admin", acknowledged=True,
            disclosure_version="1")
    assert caught.value.code == "stale-disclosure"
    row = shodan_internetdb.set_enabled(
        config, "Acme", True, actor="admin", acknowledged=True,
        disclosure_version="2")
    assert row["enabled"] is True and row["disclosure_version"] == "2"
    assert shodan_internetdb.is_enabled(config, "Acme") is True


def test_switch_off_before_dns_stops_before_any_work(on_app, monkeypatch):
    config, _, _, _ = on_app
    enable(config)
    original = consent(config)
    set_global(config, False)
    calls = []
    monkeypatch.setattr(shodan_internetdb, "resolve_addresses",
                        lambda host, **kwargs: calls.append("dns") or (PUBLIC,))
    fake = FakeHttp()
    with pytest.raises(shodan_internetdb.ExposureError) as caught:
        shodan_internetdb.run_lookup(config, "Acme", http=fake)
    assert caught.value.code == "operator-disabled"
    assert calls == [] and fake.requests == []
    assert consent(config) == original


def test_revoke_before_run_stops_before_any_work(on_app, monkeypatch):
    config, _, _, _ = on_app
    enable(config)
    shodan_internetdb.set_enabled(config, "Acme", False, actor="admin")
    calls = []
    monkeypatch.setattr(shodan_internetdb, "resolve_addresses",
                        lambda host, **kwargs: calls.append("dns") or (PUBLIC,))
    fake = FakeHttp()
    with pytest.raises(shodan_internetdb.ExposureError) as caught:
        shodan_internetdb.run_lookup(config, "Acme", http=fake)
    assert caught.value.code == "consent-required"
    assert calls == [] and fake.requests == []


def test_switch_off_between_dns_and_http_cancels_the_run(on_app):
    config, users, _, client = on_app
    enable(config)
    fake = FakeHttp()
    seen = []

    def resolve(host):
        seen.append(consent(config))
        set_global(config, False)
        return (PUBLIC,)

    summary = shodan_internetdb.run_lookup(config, "Acme", http=fake, resolver=resolve)
    assert summary.status == "cancelled"
    assert fake.requests == []
    assert consent(config)["enabled"] is True
    state = shodan_internetdb.read_state(config, "Acme")
    assert state["last_status"] == "cancelled"
    assert state["last_error"] == "switched-off"
    page = client.get(f"/web-assets/{web_assets.client_key('Acme')}/exposure")
    assert page.status_code == 200
    assert "stopped: switched off" in page.text
    run = next(item for item in users.audit_entries()
               if item.action.startswith("shodan_exposure_run:"))
    assert '"status": "cancelled"' in run.action
    assert '"codes": ["switched-off"]' in run.action


def test_revoke_between_dns_and_http_cancels_the_run(on_app):
    config, _, _, _ = on_app
    enable(config)
    fake = FakeHttp()

    def resolve(host):
        shodan_internetdb.set_enabled(config, "Acme", False, actor="admin")
        return (PUBLIC,)

    summary = shodan_internetdb.run_lookup(config, "Acme", http=fake, resolver=resolve)
    assert summary.status == "cancelled"
    assert fake.requests == []
    assert consent(config)["enabled"] is False


def test_restore_generation_change_between_dns_and_http_cancels_the_run(on_app):
    config, _, _, _ = on_app
    enable(config)
    fake = FakeHttp()

    def resolve(host):
        shodan_internetdb.reset_restore_generation(config)
        return (PUBLIC,)

    summary = shodan_internetdb.run_lookup(config, "Acme", http=fake, resolver=resolve)
    assert summary.status == "cancelled"
    assert fake.requests == []
    state = shodan_internetdb.read_state(config, "Acme")
    assert state["last_error"] == "switched-off"


def test_switch_off_during_retry_makes_no_second_request(on_app):
    config, _, _, _ = on_app
    enable(config)
    requests = []

    def handler(request):
        requests.append(dict(request.headers))
        set_global(config, False)
        return httpx.Response(500, headers={"Retry-After": "0"})

    http = mock_http(handler)
    summary = shodan_internetdb.run_lookup(
        config, "Acme", http=http, resolver=lambda host: (PUBLIC,))
    assert summary.status == "cancelled"
    assert len(requests) == 1
    assert consent(config)["enabled"] is True


def test_request_headers_are_fixed_cookieless_and_retried_at_most_once(on_app):
    config, _, _, _ = on_app
    enable(config)
    requests = []

    def handler(request):
        requests.append(dict(request.headers))
        if len(requests) == 1:
            return httpx.Response(500, headers={"Set-Cookie": "session=leak; Path=/"})
        return httpx.Response(200, json=ok_body())

    transport = httpx.Client(
        transport=httpx.MockTransport(handler),
        cookies={"ambient": "cookie"},
        headers={"User-Agent": "deployment-identifying-agent"},
    )
    http = shodan_internetdb.HttpClient(
        HttpConfig(connect_timeout=5.0, read_timeout=5.0, retries=1, backoff_seconds=0.0),
        client=transport,
    )
    summary = shodan_internetdb.run_lookup(
        config, "Acme", http=http, resolver=lambda host: (PUBLIC,))
    assert summary.queried == 1 and summary.errors == 0
    assert len(requests) == 2
    for headers in requests:
        assert headers == {
            "host": "internetdb.shodan.io",
            "connection": "keep-alive",
            "user-agent": "CVEBeacon",
            "accept": "application/json",
            "accept-encoding": "identity",
        }
    assert "cookie" not in requests[1]


def test_owned_keyless_client_retries_a_transient_failure(on_app, monkeypatch):
    config, _, _, _ = on_app
    enable(config)
    calls, settings = [], []
    real = shodan_internetdb.HttpClient

    def handler(request):
        calls.append(request)
        if len(calls) == 1:
            return httpx.Response(500, headers={"Retry-After": "0"})
        ip = request.url.path.rsplit("/", 1)[-1]
        return httpx.Response(200, json=ok_body(ip=ip))

    def factory(http_config, **kwargs):
        settings.append(http_config)
        return real(
            http_config,
            client=httpx.Client(transport=httpx.MockTransport(handler)),
            **kwargs,
        )

    monkeypatch.setattr(shodan_internetdb, "HttpClient", factory)
    summary = shodan_internetdb.run_lookup(
        config, "Acme", resolver=lambda host: (PUBLIC,), sleep=lambda _: None)
    assert summary.status == "ok" and summary.queried == 1
    assert len(calls) == 2
    assert len(settings) == 1
    assert settings[0].retries == min(config.http.retries, shodan_internetdb.MAX_RETRIES)






def test_compressed_and_nested_and_integer_ip_responses_are_isolated(on_app):
    config, _, _, _ = on_app
    enable(config)
    nested = b"[" * 70 + b"]" * 70
    cases = [
        ({"Content-Encoding": "gzip"}, b"not actually gzip", "unsupported-encoding"),
        ({}, nested, "invalid-response"),
        ({}, json.dumps(ok_body(ip=134744072)).encode(), "invalid-response"),
    ]
    for index, (headers, body, code) in enumerate(cases):
        def handler(request, headers=headers, body=body):
            return httpx.Response(
                200,
                headers={"Content-Type": "application/json", **headers},
                stream=httpx.ByteStream(body),
            )
        http = mock_http(handler)
        summary = shodan_internetdb.run_lookup(
            config, "Acme", http=http,
            resolver=lambda host, address=f"8.8.8.{index + 1}": (address,))
        assert summary.errors == 1
        result = shodan_internetdb.read_state(config, "Acme")["results"][0]
        assert result["status"] == "error"
        assert result["detail"] == code







def test_run_start_audit_failure_blocks_dns_and_http(on_app, monkeypatch):
    config, users, _, _ = on_app
    enable(config)
    calls = []

    def fail():
        raise StateError("audit unavailable")

    monkeypatch.setattr(UserStore, "transaction", lambda self: fail())
    monkeypatch.setattr(shodan_internetdb, "resolve_addresses",
                        lambda host, **kwargs: calls.append("dns") or (PUBLIC,))
    fake = FakeHttp()
    with pytest.raises(StateError):
        shodan_internetdb.run_lookup(config, "Acme", http=fake)
    assert calls == [] and fake.requests == []


def test_results_file_lives_beside_the_allowlists_in_its_own_directory(on_app):
    config, _, _, _ = on_app
    enable(config)
    shodan_internetdb.run_lookup(
        config, "Acme", http=FakeHttp(), resolver=lambda host: (PUBLIC,))
    path = shodan_internetdb.state_path(config, "Acme")
    allowlist, _ = web_assets.paths(config, "Acme")
    assert path.parent.name == "web-exposure"
    assert allowlist.parent.name == "web-assets"
    assert path.exists() and allowlist.exists()
    assert path.parent != allowlist.parent
    if os.name == "posix":
        assert path.stat().st_mode & 0o777 == 0o600
        assert path.parent.stat().st_mode & 0o777 == 0o700


@pytest.mark.parametrize("mutate", [
    lambda document: document.update(last_status=[]),
    lambda document: document.update(last_status={"bad": "enum"}),
    lambda document: document.pop("last_status"),
    lambda document: document["results"][0].update(status=["ok"]),
    lambda document: document["results"][0].update(status="unknown"),
    lambda document: document["results"][0].update(ip="not-an-ip"),
    lambda document: document["results"][0].update(ip="10.0.0.1"),
    lambda document: document["results"][0].update(queried_at="2026-01-01T00:00:00"),
    lambda document: document["results"][0].update(detail="raw exception text"),
    lambda document: document["hosts"][0].update(addresses=["10.0.0.1"]),
    lambda document: document["results"][0].update(ip=PUBLIC_TWO),
    lambda document: document["results"].append(valid_result()),
    lambda document: document["results"][0].update(ports=list(range(1, 1026))),
    lambda document: document["hosts"][0].update(addresses=[PUBLIC, PUBLIC]),
    lambda document: document["hosts"].append(
        {"host": "Example.Invalid", "addresses": [PUBLIC_TWO]}),
    lambda document: document.update(last_error="Traceback /private/path"),
    lambda document: document.update(extra="field"),
    lambda document: document.update(client="Other"),
    lambda document: document.update(last_run=0),
    lambda document: document.update(last_status=[]),
    lambda document: document.update(last_error={}),
    lambda document: document.update(last_status="ok", last_error="request-failed"),
    lambda document: document.update(last_status="partial", last_error=""),
    lambda document: document["results"][0].update(queried_at="0001-01-01T00:00:00+01:00"),
    lambda document: document["results"][0].update(status="no-data", ports=[443]),
    lambda document: document["results"][0].update(
        status="error", detail="request-failed", ports=[443]),
    lambda document: document["results"][0].update(status="ok", detail="request-failed"),
])
def test_malformed_results_are_rejected(tmp_path, mutate):
    config = make_config(tmp_path, enabled=True)
    document = copy.deepcopy(valid_state())
    mutate(document)
    write_state_document(config, document)
    with pytest.raises(ConfigurationError):
        shodan_internetdb.read_state(config, "Acme")


def test_inconsistent_cache_document_is_rejected_before_freshness(tmp_path):
    config = make_config(tmp_path, enabled=True)
    document = valid_state()
    document.update(last_run=0, last_status=[], last_error={})
    document["results"][0].update(
        status="no-data", ports=[443], cpes=["cpe:/a:example:widget"],
        queried_at="0001-01-01T00:00:00+01:00",
    )
    write_state_document(config, document)
    with pytest.raises(ConfigurationError):
        shodan_internetdb.read_state(config, "Acme")


def test_full_cache_round_trip_stays_within_the_file_limit(tmp_path):
    config = make_config(tmp_path, enabled=True)
    results, hosts = [], []
    for number in range(64):
        ip = f"8.8.8.{number + 1}"
        cpes = [
            f"cpe:/a:example:product:{'é' * 300}{number:02d}-{index:03d}"
            for index in range(100)
        ]
        results.append(valid_result(
            ip=ip, ports=[], cpes=cpes, hostnames=[], tags=[], vulns=[]))
    for number in range(16):
        addresses = [f"8.8.8.{number * 4 + offset + 1}" for offset in range(4)]
        hosts.append({"host": f"host{number}.example.invalid", "addresses": addresses})
    document = valid_state(hosts=hosts, results=results)
    write_state_document(config, document)
    path = shodan_internetdb.state_path(config, "Acme")
    assert path.stat().st_size < shodan_internetdb.EXPOSURE_FILE_LIMIT
    state = shodan_internetdb.read_state(config, "Acme")
    assert len(state["results"]) == 64
    assert state["results"][0]["cpes"] == results[0]["cpes"]


@pytest.mark.parametrize("bad", [
    {"status": "ok", "ports": [0], "cpes": [], "hostnames": [],
     "tags": [], "vulns": [], "detail": ""},
    None,
])
def test_invalid_new_result_becomes_a_fixed_error(on_app, monkeypatch, bad):
    config, _, _, _ = on_app
    enable(config)

    def bad_fetch(http, ip, **kwargs):
        if ip == PUBLIC:
            return copy.deepcopy(bad)
        return valid_result(ip=ip, ports=[443], cpes=[], hostnames=[], tags=[], vulns=[])

    monkeypatch.setattr(shodan_internetdb, "fetch", bad_fetch)
    summary = shodan_internetdb.run_lookup(
        config, "Acme", http=FakeHttp(),
        resolver=lambda host: (PUBLIC, PUBLIC_TWO))
    assert summary.status == "partial" and summary.errors == 1
    state = shodan_internetdb.read_state(config, "Acme")
    rows = {item["ip"]: item for item in state["results"]}
    assert rows[PUBLIC]["status"] == "error"
    assert rows[PUBLIC]["detail"] == "invalid-response"
    assert rows[PUBLIC_TWO]["status"] == "ok"


def test_oversized_new_result_becomes_a_fixed_error(on_app, monkeypatch):
    config, _, _, _ = on_app
    enable(config)
    oversized = [
        f"cpe:/a:example:product:{'x' * 480}:{index:04d}" for index in range(300)
    ]

    def large_fetch(http, ip, **kwargs):
        if ip == PUBLIC:
            return {"status": "ok", "ports": [], "cpes": oversized,
                    "hostnames": [], "tags": [], "vulns": [], "detail": ""}
        return valid_result(ip=ip, ports=[443], cpes=[], hostnames=[], tags=[], vulns=[])

    monkeypatch.setattr(shodan_internetdb, "fetch", large_fetch)
    summary = shodan_internetdb.run_lookup(
        config, "Acme", http=FakeHttp(),
        resolver=lambda host: (PUBLIC, PUBLIC_TWO))
    assert summary.status == "partial" and summary.errors == 1
    state = shodan_internetdb.read_state(config, "Acme")
    rows = {item["ip"]: item for item in state["results"]}
    assert rows[PUBLIC]["status"] == "error"
    assert rows[PUBLIC]["detail"] == "response-too-large"
    assert rows[PUBLIC_TWO]["status"] == "ok"
    path = shodan_internetdb.state_path(config, "Acme")
    assert path.stat().st_size < shodan_internetdb.EXPOSURE_FILE_LIMIT


def test_unreadable_results_are_reported_and_do_not_block_a_fresh_run(on_app, monkeypatch):
    config, _, _, client = on_app
    enable(config)
    write_raw_state(config, b"{not json")
    web_key = web_assets.client_key("Acme")
    page = client.get(f"/web-assets/{web_key}/exposure")
    assert page.status_code == 200
    assert "stored results unreadable" in page.text
    fake = FakeHttp()
    monkeypatch.setattr(shodan_internetdb, "HttpClient", lambda config, **_: fake)
    monkeypatch.setattr(shodan_internetdb, "resolve_addresses", lambda host, **kwargs: (PUBLIC,))
    summary = shodan_internetdb.scheduled_run(config, "Acme")
    assert summary is not None and summary.queried == 1
    state = shodan_internetdb.read_state(config, "Acme")
    assert state["results"][0]["ip"] == PUBLIC


def test_oversized_results_file_is_unreadable_not_fatal(on_app):
    config, _, _, client = on_app
    enable(config)
    write_raw_state(config, b" " * (shodan_internetdb.EXPOSURE_FILE_LIMIT + 1))
    page = client.get(f"/web-assets/{web_assets.client_key('Acme')}/exposure")
    assert page.status_code == 200
    assert "stored results unreadable" in page.text


def test_last_run_stays_visible_while_the_global_switch_is_off(on_app):
    config, _, _, client = on_app
    enable(config)
    fake = FakeHttp()
    shodan_internetdb.run_lookup(
        config, "Acme", http=fake, resolver=lambda host: (PUBLIC,),
        now=datetime(2026, 5, 1, 12, tzinfo=timezone.utc))
    set_global(config, False)
    page = client.get(f"/web-assets/{web_assets.client_key('Acme')}/exposure")
    assert page.status_code == 200
    assert "Host lookups are off" in page.text
    assert "2026-05-01" in page.text
    assert PUBLIC in page.text


def test_client_page_reads_the_live_operator_switch(on_app):
    config, _, _, client = on_app
    key = make_client_profile(client, name="Acme")
    page = client.get(f"/watch/clients/{key}?name=Acme")
    assert page.status_code == 200
    assert "Host exposure" in page.text
    set_global(config, False)
    hidden = client.get(f"/watch/clients/{key}?name=Acme")
    assert hidden.status_code == 200
    assert "Host exposure" not in hidden.text


def test_client_page_hides_the_link_without_an_allowlist(on_app):
    config, _, _, client = on_app
    key = make_client_profile(client, name="Beta")
    page = client.get(f"/watch/clients/{key}?name=Beta")
    assert page.status_code == 200
    assert "Host exposure" not in page.text


def test_web_assets_overview_links_to_the_client_exposure_page(on_app):
    config, _, _, client = on_app
    save_sites(config, client="WebOnly")
    web_key = web_assets.client_key("WebOnly")
    chooser = client.get("/web-assets")
    assert chooser.status_code == 200
    assert 'href="/web-assets?client=WebOnly"' in chooser.text
    overview = client.get("/web-assets?client=WebOnly")
    assert overview.status_code == 200
    assert f'href="/web-assets/{web_key}/exposure"' in overview.text
    assert ">Host exposure<" in overview.text
    exposure = client.get(f"/web-assets/{web_key}/exposure")
    assert exposure.status_code == 200
    sidebar = exposure.text.split('<nav class="sidebar"', 1)[1].split("</nav>", 1)[0]
    assert '<a href="/web-assets" aria-current="page">' in sidebar
    assert 'href="/web-assets?client=WebOnly"' in exposure.text
    returned = client.get("/web-assets?client=WebOnly")
    assert returned.status_code == 200
    set_global(config, False)
    hidden = client.get("/web-assets?client=WebOnly")
    assert hidden.status_code == 200
    assert "Host exposure" not in hidden.text



def test_manage_only_account_cannot_render_results(on_app):
    config, users, _, client = on_app
    enable(config)
    proof = users.authenticate("admin", PASSWORD)
    users.save_role("manage-only", {"manage_web_assets"}, authorization=proof)
    users.edit_user("reader", role="manage-only", disabled=False, authorization=proof)
    login(client)
    url = f"/web-assets/{web_assets.client_key('Acme')}/exposure"
    assert client.get(url).status_code == 403
    response = client.post(url, data={"csrf": csrf(client), "action": "run"})
    assert response.status_code == 403
    assert PUBLIC not in response.text


def test_actions_never_render_raw_exception_text(on_app, monkeypatch):
    config, _, app, client = on_app
    enable(config)

    def fail(*args, **kwargs):
        raise ValueError("/private/path and a secret token")

    monkeypatch.setattr(app.extensions["dashboard_jobs"], "submit", fail)
    response = client.post(
        f"/web-assets/{web_assets.client_key('Acme')}/exposure",
        data={"csrf": csrf(client), "action": "run"})
    assert response.status_code == 400
    assert "/private/path" not in response.text
    assert "secret token" not in response.text
    assert "could not be completed" in response.text


def test_shared_password_mode_cannot_read_retained_results(tmp_path, monkeypatch):
    config = make_config(tmp_path, enabled=True)
    save_sites(config)
    write_state_document(config, valid_state())
    monkeypatch.setenv(config.dashboard.password_hash_env, hash_password_value(PASSWORD))
    app = dashboard.create_app(config)
    client = app.test_client()
    try:
        assert submit(client, "/login", password=PASSWORD).status_code == 303
        response = client.get(
            f"/web-assets/{web_assets.client_key('Acme')}/exposure")
        assert response.status_code == 403
        assert PUBLIC not in response.text
    finally:
        app.extensions["dashboard_jobs"].shutdown()


def test_child_environment_does_not_forward_all_proxy(tmp_path, monkeypatch):
    config = make_config(tmp_path, enabled=True)
    monkeypatch.setenv("ALL_PROXY", "http://proxy.example:8080")
    monkeypatch.setenv("all_proxy", "http://proxy.example:8080")
    environment = child_environment(config)
    assert "ALL_PROXY" not in environment
    assert "all_proxy" not in environment


def append_config(config, block):
    path = config.config_path
    path.write_text(
        path.read_text(encoding="utf-8").rstrip("\n") + "\n\n" + block + "\n",
        encoding="utf-8",
    )


def test_replaced_users_store_cancels_between_dns_and_http(tmp_path):
    config = make_config(tmp_path, enabled=True)
    save_sites(config)
    enable(config)
    before = consent(config)
    other = tmp_path / "other"
    other.mkdir(mode=0o700)
    if os.name == "posix":
        os.chmod(other, 0o700)
    stores = []

    def resolve(host):
        append_config(config, "[watch]\ndatabase='other/watch.db'")
        store = UserStore(other / "cvebeacon-users.db")
        store.add("admin", password=PASSWORD, is_admin=True, authorization=BOOTSTRAP)
        stores.append(store)
        return (PUBLIC,)

    fake = FakeHttp()
    summary = shodan_internetdb.run_lookup(config, "Acme", http=fake, resolver=resolve)
    assert summary.status == "cancelled"
    assert fake.requests == []
    assert consent(config) == before
    assert stores[0].exposure_consent(web_assets.client_key("Acme")) is None
    users = UserStore(config.watch.users_database)
    runs = [item for item in users.audit_entries()
            if item.action.startswith("shodan_exposure_run:")]
    assert len(runs) == 1
    assert '"status": "cancelled"' in runs[0].action
    assert shodan_internetdb.read_state(config, "Acme")["last_status"] == "cancelled"


def test_replaced_state_path_cancels_between_dns_and_http(tmp_path):
    config = make_config(tmp_path, enabled=True)
    append_config(config, "[watch]\ndatabase='watch.db'")
    config = load_config(config.config_path)
    save_sites(config)
    enable(config)

    def resolve(host):
        text = config.config_path.read_text(encoding="utf-8")
        text = text.replace("database='state.db'", "database='moved/state.db'")
        config.config_path.write_text(text, encoding="utf-8")
        return (PUBLIC,)

    fake = FakeHttp()
    summary = shodan_internetdb.run_lookup(config, "Acme", http=fake, resolver=resolve)
    assert summary.status == "cancelled"
    assert fake.requests == []


def test_allowlist_replacement_between_dns_and_http_cancels(tmp_path):
    config = make_config(tmp_path, enabled=True)
    save_sites(config)
    enable(config)
    expired = {
        "hostname": "example.invalid", "scheme": "https", "port": 443, "path": "/",
        "authorized_by": "admin", "authorized_at": AUTHORIZED_AT,
        "expires_at": "2021-01-01T00:00:00Z",
    }

    def resolve(host):
        save_entries(config, [expired])
        return (PUBLIC,)

    fake = FakeHttp()
    summary = shodan_internetdb.run_lookup(config, "Acme", http=fake, resolver=resolve)
    assert summary.status == "cancelled"
    assert fake.requests == []


def test_attestation_expiry_between_dns_and_http_cancels(tmp_path):
    config = make_config(tmp_path, enabled=True)
    now = datetime(2026, 1, 1, 12, tzinfo=timezone.utc)
    save_sites(
        config,
        authorized_at="2025-12-31T00:00:00+00:00",
        expires_at="2026-01-01T12:00:00.050000+00:00",
    )
    enable(config)

    def resolve(host):
        time.sleep(0.08)
        return (PUBLIC,)

    fake = FakeHttp()
    summary = shodan_internetdb.run_lookup(
        config, "Acme", http=fake, resolver=resolve, now=now)
    assert summary.status == "cancelled"
    assert fake.requests == []


def test_attestation_expiry_during_retry_backoff_cancels(tmp_path):
    config = make_config(tmp_path, enabled=True)
    now = datetime(2026, 1, 1, 12, tzinfo=timezone.utc)
    save_sites(
        config,
        authorized_at="2025-12-31T00:00:00+00:00",
        expires_at="2026-01-01T12:00:00.050000+00:00",
    )
    enable(config)
    requests = []
    # A fake clock keeps this independent of how fast the host runs: the
    # first attempt starts before the expiry and takes 80 ms, so the retry
    # check after it sees the attestation expired.
    ticks = [0.0]

    def advance(seconds):
        ticks[0] += seconds

    def handler(request):
        requests.append(request)
        advance(0.08)
        return httpx.Response(500, headers={"Retry-After": "0"})

    http = mock_http(handler, backoff_seconds=0.0)
    summary = shodan_internetdb.run_lookup(
        config, "Acme", http=http, resolver=lambda host: (PUBLIC,), now=now,
        monotonic=lambda: ticks[0], sleep=advance)
    assert summary.status == "cancelled"
    assert len(requests) == 1

























def test_unexpected_state_write_failure_still_appends_one_terminal_audit(
        on_app, monkeypatch):
    config, users, _, _ = on_app
    enable(config)

    def fail(*args, **kwargs):
        raise RuntimeError("synthetic state failure")

    monkeypatch.setattr(shodan_internetdb, "_write_state", fail)
    with pytest.raises(RuntimeError, match="synthetic state failure"):
        shodan_internetdb.run_lookup(
            config, "Acme", http=FakeHttp(), resolver=lambda host: (PUBLIC,))
    entries = [item for item in users.audit_entries()
               if item.action.startswith("shodan_exposure_")]
    starts = [item for item in entries
              if item.action.startswith("shodan_exposure_run_start:")]
    runs = [item for item in entries
            if item.action.startswith("shodan_exposure_run:")]
    assert len(starts) == 1 and len(runs) == 1
    assert '"status": "partial"' in runs[0].action
    assert '"queried": 1' in runs[0].action
    assert '"errors": 1' in runs[0].action
    assert '"codes": ["storage-failed"]' in runs[0].action


@pytest.mark.parametrize("label", ["example.invalid", "203.0.113.10"])
def test_run_audits_identify_the_client_by_key_not_label(on_app, label):
    config, users, _, _ = on_app
    save_sites(config, hosts=("example.invalid",))
    enable(config, client=label)
    fake = FakeHttp()
    shodan_internetdb.run_lookup(
        config, label, http=fake, resolver=lambda host: (PUBLIC,))
    key = web_assets.client_key(label)
    entries = [item for item in users.audit_entries()
               if item.action.startswith("shodan_exposure_run")]
    assert len(entries) == 2
    for item in entries:
        assert label not in item.action
        assert key in item.action
        assert item.host is not None


@pytest.mark.skipif(os.name != "posix", reason="POSIX directory permissions")
def test_results_write_failure_still_records_completion(on_app):
    config, users, _, _ = on_app
    enable(config)
    directory = shodan_internetdb.exposure_directory(config)
    directory.mkdir(mode=0o700, exist_ok=True)
    os.chmod(directory, 0o500)
    fake = FakeHttp()
    try:
        summary = shodan_internetdb.run_lookup(
            config, "Acme", http=fake, resolver=lambda host: (PUBLIC,))
    finally:
        os.chmod(directory, 0o700)
    assert fake.requests == [PUBLIC]
    assert summary.status == "partial"
    assert not shodan_internetdb.state_path(config, "Acme").exists()
    entries = [item for item in users.audit_entries()
               if item.action.startswith("shodan_exposure_")]
    starts = [item for item in entries
              if item.action.startswith("shodan_exposure_run_start:")]
    runs = [item for item in entries if item.action.startswith("shodan_exposure_run:")]
    assert len(starts) == 1 and len(runs) == 1
    assert '"status": "partial"' in runs[0].action
    assert '"errors": 1' in runs[0].action
    assert '"storage-failed"' in runs[0].action


def test_resolver_failure_is_audited_as_an_error(on_app, monkeypatch):
    config, users, _, _ = on_app
    enable(config)

    def fail(*args, **kwargs):
        raise socket.gaierror("synthetic resolution failure")

    monkeypatch.setattr(socket, "getaddrinfo", fail)
    summary = shodan_internetdb.run_lookup(config, "Acme", http=FakeHttp())
    assert summary.status == "partial"
    assert summary.errors == 1
    runs = [item for item in users.audit_entries()
            if item.action.startswith("shodan_exposure_run:")]
    assert len(runs) == 1
    assert '"status": "partial"' in runs[0].action
    assert '"errors": 1' in runs[0].action
    assert '"codes": ["lookup-failed"]' in runs[0].action


def test_http_client_setup_failure_is_audited_as_partial(on_app, monkeypatch):
    config, users, _, _ = on_app
    enable(config)

    def fail(*args, **kwargs):
        raise ValueError("invalid proxy scheme")

    monkeypatch.setattr(shodan_internetdb, "HttpClient", fail)
    with pytest.raises(ValueError):
        shodan_internetdb.run_lookup(
            config, "Acme", resolver=lambda host: (PUBLIC,))
    state = shodan_internetdb.read_state(config, "Acme")
    assert state["last_status"] == "partial"
    assert state["last_error"] == "lookup-failed"
    runs = [item for item in users.audit_entries()
            if item.action.startswith("shodan_exposure_run:")]
    assert len(runs) == 1
    assert '"status": "partial"' in runs[0].action
    assert '"queried": 0' in runs[0].action
    assert '"codes": ["lookup-failed"]' in runs[0].action


def test_switch_off_after_the_address_check_does_not_count_it_as_queried(
        on_app, monkeypatch):
    config, users, _, _ = on_app
    enable(config)
    original = shodan_internetdb._guard

    def guard(config_arg, client, users_arg, snapshot, address_hosts, clock,
              *, host=None, address=None):
        original(config_arg, client, users_arg, snapshot, address_hosts, clock,
                 host=host, address=address)
        if address is not None:
            set_global(config_arg, False)

    monkeypatch.setattr(shodan_internetdb, "_guard", guard)
    calls = []
    http = shodan_internetdb.HttpClient(
        HttpConfig(connect_timeout=1.0, read_timeout=1.0, retries=1,
                   backoff_seconds=0.0),
        client=httpx.Client(
            transport=httpx.MockTransport(lambda request: calls.append(request))),
        sleep=lambda _: None,
    )
    try:
        summary = shodan_internetdb.run_lookup(
            config, "Acme", http=http, resolver=lambda host: (PUBLIC,))
    finally:
        http.close()
    assert summary.status == "cancelled"
    assert summary.queried == 0
    assert calls == []
    assert http.requests == 0
    runs = [item for item in users.audit_entries()
            if item.action.startswith("shodan_exposure_run:")]
    assert len(runs) == 1
    assert '"status": "cancelled"' in runs[0].action
    assert '"queried": 0' in runs[0].action


def test_completion_audit_failure_returns_a_fixed_action_error(on_app, monkeypatch):
    config, _, _, _ = on_app
    enable(config)
    original = shodan_internetdb._audit_row

    def fail(config, event, actor, payload, **kwargs):
        if event == "shodan_exposure_run":
            raise StateError("audit unavailable")
        return original(config, event, actor, payload, **kwargs)

    monkeypatch.setattr(shodan_internetdb, "_audit_row", fail)
    with pytest.raises(shodan_internetdb.ExposureError) as caught:
        shodan_internetdb.run_lookup(
            config, "Acme", http=FakeHttp(), resolver=lambda host: (PUBLIC,))
    assert caught.value.code == "audit-failed"












def test_partial_run_retains_fresh_cache_without_duplicate_queries(tmp_path):
    config = make_config(tmp_path, enabled=True)
    save_sites(config, hosts=("one.example.invalid", "two.example.invalid"))
    enable(config)
    address = {"one.example.invalid": PUBLIC, "two.example.invalid": PUBLIC_TWO}
    responses = {PUBLIC: (200, ok_body(ip=PUBLIC)), PUBLIC_TWO: (404, None)}
    now = datetime(2026, 5, 1, 12, tzinfo=timezone.utc)

    first_http = FakeHttp(dict(responses))
    first = shodan_internetdb.run_lookup(
        config, "Acme", http=first_http,
        resolver=lambda host: (address[host],), now=now)
    assert first.queried == 2
    assert first_http.requests == [PUBLIC, PUBLIC_TWO]

    def interrupted(host):
        if host == "two.example.invalid":
            raise socket.gaierror("synthetic resolution failure")
        return (address[host],)

    second_http = FakeHttp(dict(responses))
    second = shodan_internetdb.run_lookup(
        config, "Acme", http=second_http, resolver=interrupted,
        now=now + timedelta(seconds=2))
    assert second.status == "partial"
    assert second.queried == 0
    assert second_http.requests == []
    state = shodan_internetdb.read_state(config, "Acme")
    assert {item["ip"] for item in state["results"]} == {PUBLIC, PUBLIC_TWO}
    assert {item["queried_at"] for item in state["results"]} == {now.isoformat()}
    assert [row["host"] for row in state["hosts"]] == [
        "one.example.invalid", "two.example.invalid"]

    third_http = FakeHttp(dict(responses))
    third = shodan_internetdb.run_lookup(
        config, "Acme", http=third_http,
        resolver=lambda host: (address[host],),
        now=now + timedelta(seconds=4))
    assert third_http.requests == []
    assert third.queried == 0
    assert third.cached == 2
    assert {item["status"] for item in state["results"]} == {"ok", "no-data"}






def state_dump(config):
    store = StateStore(config.database_path)
    store.initialize()
    with closing(store._connect()) as db:
        return list(db.iterdump())


def test_head_on_exposure_page_is_read_only_for_admin(on_app, monkeypatch):
    config, users, app, client = on_app
    make_client_profile(client, name="Acme")
    url = f"/web-assets/{web_assets.client_key('Acme')}/exposure"
    manager = app.extensions["dashboard_jobs"]
    monkeypatch.setattr(manager, "start_thread", lambda: None)
    page = client.get(url)
    assert page.status_code == 200
    response = client.head(url, data={
        "action": "enable", "acknowledge": "yes",
        "disclosure_version": shodan_internetdb.DISCLOSURE_VERSION,
    })
    assert response.status_code == page.status_code
    assert consent(config) is None
    assert not any(
        entry.action.startswith("shodan_exposure_")
        for entry in users.audit_entries()
    )
    enable(config)
    response = client.head(url, data={"action": "run"})
    assert response.status_code == page.status_code
    assert list(manager.store.active()) == []
    response = client.head(url, data={"action": "disable"})
    assert response.status_code == page.status_code
    assert shodan_internetdb.is_enabled(config, "Acme") is True


def test_head_on_exposure_page_is_read_only_for_viewer(on_app, monkeypatch):
    config, _, app, client = on_app
    make_client_profile(client, name="Acme")
    enable(config)
    url = f"/web-assets/{web_assets.client_key('Acme')}/exposure"
    manager = app.extensions["dashboard_jobs"]
    monkeypatch.setattr(manager, "start_thread", lambda: None)
    viewer = app.test_client()
    login(viewer, "reader")
    page = viewer.get(url)
    assert page.status_code == 200
    response = viewer.head(url, data={"action": "run"})
    assert response.status_code == page.status_code
    assert list(manager.store.active()) == []
    response = viewer.head(url, data={
        "action": "enable", "acknowledge": "yes",
        "disclosure_version": shodan_internetdb.DISCLOSURE_VERSION,
    })
    assert response.status_code == page.status_code


@pytest.mark.parametrize("dashboard", [False, True])
def test_deleting_a_client_turns_off_host_lookups(on_app, monkeypatch, dashboard):
    from cvebeacon import cli
    from cvebeacon.client_archive import list_archives, restore_client

    config, users, app, client = on_app
    key = make_client_profile(client, name="Acme")
    enable(config, "Acme")
    proof = users.authenticate("admin", PASSWORD)
    users.save_role(
        "client-remover",
        {"view", "manage_inventory", "manage_web_assets"},
        authorization=proof,
    )
    users.add(
        "remover", password=PASSWORD, role="client-remover", authorization=proof,
    )
    remover = app.test_client()
    login(remover, "remover")
    detail = f"/watch/clients/{key}"
    assert shodan_internetdb.is_enabled(config, "Acme") is True
    response = remover.post(f"{detail}/delete", data={
        "csrf": csrf(remover, detail), "confirm_name": "Acme",
    })
    assert response.status_code == 303
    assert shodan_internetdb.is_enabled(config, "Acme") is False
    row = consent(config)
    assert row is not None and row["enabled"] is False
    disabled = [
        entry for entry in users.audit_entries()
        if entry.action.startswith("shodan_exposure_disable:")
    ]
    assert len(disabled) == 1
    assert disabled[0].username == "remover" and disabled[0].actor == "remover"

    calls = []
    monkeypatch.setattr(
        shodan_internetdb, "resolve_addresses",
        lambda *args, **kwargs: calls.append("dns") or (PUBLIC,),
    )
    fake = FakeHttp()
    monkeypatch.setattr(
        shodan_internetdb, "HttpClient",
        lambda *args, **kwargs: calls.append("http") or fake,
    )
    assert shodan_internetdb.scheduled_run(config, "Acme") is None
    assert cli.main([
        "--config", str(config.config_path), "web", "exposure-lookup",
        "--client=Acme", "--actor=remover",
    ]) == 2
    assert calls == [] and fake.requests == []

    archive, = list_archives(config)
    if dashboard:
        page = remover.get(f"/watch/clients/removed/{archive.name}")
        assert page.status_code == 200
        form = {field: re.search(fr'name="{field}" value="([^"]+)"', page.text)[1]
                for field in ("token", "csrf")}
        assert remover.post("/watch/clients/removed/restore", data={**form, "confirm_name": "Acme"}).status_code == 303
    else:
        restore_client(config, archive.name, users=users, actor="admin")
    assert shodan_internetdb.is_enabled(config, "Acme") is False
    assert consent(config)["enabled"] is False
    assert shodan_internetdb.scheduled_run(config, "Acme") is None
    assert calls == [] and fake.requests == []


def test_deleting_needs_only_the_client_delete_permissions(on_app):
    config, users, app, _ = on_app
    admin = app.test_client()
    login(admin, "admin")
    key = make_client_profile(admin, name="Acme")
    enable(config, "Acme")
    proof = users.authenticate("admin", PASSWORD)
    users.save_role(
        "inventory-only", {"view", "manage_inventory"}, authorization=proof,
    )
    users.add(
        "remover", password=PASSWORD, role="inventory-only", authorization=proof,
    )
    remover = app.test_client()
    login(remover, "remover")
    detail = f"/watch/clients/{key}"
    response = remover.post(f"{detail}/delete", data={
        "csrf": csrf(remover, detail), "confirm_name": "Acme",
    })
    assert response.status_code == 303
    assert not (config.inventory_directory / f"{key}.client").exists()
    assert shodan_internetdb.is_enabled(config, "Acme") is False
    disabled = [
        entry for entry in users.audit_entries()
        if entry.action.startswith("shodan_exposure_disable:")
    ]
    assert len(disabled) == 1 and disabled[0].actor == "remover"
    # The delete permission only turns lookups off, never on.
    with pytest.raises(ConfigurationError):
        shodan_internetdb.set_enabled(
            config, "Acme", True, actor="admin", acknowledged=True,
            permission="manage_inventory",
        )
    assert shodan_internetdb.is_enabled(config, "Acme") is False


def test_recreating_a_deleted_client_keeps_host_lookups_off(on_app):
    from cvebeacon.client_archive import list_archives

    config, _, _, client = on_app
    key = make_client_profile(client, name="Acme")
    enable(config, "Acme")
    detail = f"/watch/clients/{key}"
    response = client.post(f"{detail}/delete", data={
        "csrf": csrf(client, detail), "confirm_name": "Acme",
    })
    assert response.status_code == 303
    assert not (config.inventory_directory / f"{key}.client").exists()
    archive, = list_archives(config)
    assert make_client_profile(client, name="ACME", reuse=archive.name) == key
    assert (config.inventory_directory / f"{key}.client").exists()
    assert shodan_internetdb.is_enabled(config, "ACME") is False
    row = consent(config)
    assert row is not None and row["enabled"] is False


def test_failed_host_lookup_disable_refuses_the_delete(on_app, monkeypatch):
    config, _, _, client = on_app
    key = make_client_profile(client, name="Acme")
    enable(config, "Acme")
    detail = f"/watch/clients/{key}"
    path = config.inventory_directory / f"{key}.client"
    assert path.exists()

    def fail(*args, **kwargs):
        raise StateError("consent store unavailable")

    monkeypatch.setattr(shodan_internetdb, "set_enabled", fail)
    response = client.post(f"{detail}/delete", data={
        "csrf": csrf(client, detail), "confirm_name": "Acme",
    })
    assert response.status_code == 503
    assert "The client could not be removed. Check storage and retry." in response.text
    assert path.exists()
    assert not (config.inventory_directory / ".archive").exists()
    assert shodan_internetdb.is_enabled(config, "Acme") is True


def test_user_guide_says_deleting_a_client_turns_off_host_lookups():
    guide = (
        Path(__file__).resolve().parents[1] / "docs" / "USER_GUIDE.md"
    ).read_text(encoding="utf-8")
    flat = " ".join(guide.split())
    assert (
        "Removing a client also turns off its host exposure lookups. Turn them "
        "on again from the client's exposure page if needed."
    ) in flat


def test_saved_exposure_links_local_matches_past_five_thousand(on_app):
    from cvebeacon.watch.records import WatchRecord
    from cvebeacon.watch.store import WatchStore

    config, _, _, client = on_app
    identifiers = [f"CVE-2025-{n}" for n in range(1000, 6001)]
    known = identifiers[::2500]
    WatchStore(config.watch.database).upsert_nvd([WatchRecord(key, "published") for key in known])
    state = shodan_internetdb.default_state("Acme")
    state.update(last_run=AUTHORIZED_AT, last_status="ok",
                 hosts=[{"host": "example.invalid", "addresses": [PUBLIC, PUBLIC_TWO]}],
                 results=[dict(ip=ip, vulns=identifiers[i::2], cpes=[], tags=[], hostnames=[], ports=[],
                               queried_at=AUTHORIZED_AT, detail="", status="ok")
                          for i, ip in enumerate((PUBLIC, PUBLIC_TWO))])
    shodan_internetdb._write_state(config, "Acme", state)
    page = client.get(f"/web-assets/{web_assets.client_key('Acme')}/exposure")
    assert sorted(re.findall(r'href="/watch/cve/(CVE-[\d-]+)"', page.text)) == known
