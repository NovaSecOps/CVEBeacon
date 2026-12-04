"""Opt-in Shodan InternetDB host lookups and disclosure boundaries."""

from contextlib import closing
from dataclasses import replace
from datetime import datetime, timedelta, timezone
import copy
import html
import json
import os
import re
import socket
import threading
import time

import httpcore
import httpx
import pytest

from cvebeacon import dashboard, dashboard_exposure, shodan_internetdb, web_assets
from cvebeacon.config import HttpConfig, load_config
from cvebeacon.errors import ConfigurationError, SourceError, StateError
from cvebeacon.launching import child_environment
from cvebeacon.managed_inventory import client_key as managed_client_key
from cvebeacon.passwords import hash_password_value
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


def make_client_profile(client, name="Acme"):
    response = client.post("/watch/clients/add", data={
        "csrf": csrf(client), "name": name, "notes": "", "contact": "",
    })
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
        client_factory=lambda: httpx.Client(transport=httpx.MockTransport(handler)),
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
    path = shodan_internetdb.state_path(config, client)
    path.parent.mkdir(mode=0o700, exist_ok=True)
    if os.name == "posix":
        os.chmod(path.parent, 0o700)
    path.write_bytes(data)
    if os.name == "posix":
        os.chmod(path, 0o600)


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
    config, users, _, client = on_app
    before = state_dump(config)
    enable(config)
    audits_seen = []
    fake = FakeHttp({PUBLIC: (200, {
        "ip": PUBLIC, "ports": [80, 443], "cpes": ["cpe:/a:example:widget"],
        "hostnames": ["example.invalid"], "tags": ["web"], "vulns": ["CVE-2025-1234"]})},
        before_request=lambda: audits_seen.append(
            [entry.action for entry in users.audit_entries()]))
    monkeypatch.setattr(shodan_internetdb, "resolve_addresses", lambda host, **kwargs: (PUBLIC,))
    monkeypatch.setattr(shodan_internetdb, "HttpClient", lambda config, **_: fake)
    web_key = web_assets.client_key("Acme")
    response = client.post(f"/web-assets/{web_key}/exposure", data={
        "csrf": csrf(client), "action": "run"})
    assert response.status_code == 303, response.text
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
    assert web_key in runs[0].action
    assert "Acme" not in runs[0].action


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
    web_key = web_assets.client_key("Acme")
    client.post(f"/web-assets/{web_key}/exposure", data={
        "csrf": csrf(client), "action": "run"})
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
    config, users, _, _ = on_app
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
    assert state["last_error"] == "cancelled"
    run = next(item for item in users.audit_entries()
               if item.action.startswith("shodan_exposure_run:"))
    assert '"status": "cancelled"' in run.action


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
        HttpConfig(connect_timeout=5.0, read_timeout=5.0, retries=3, backoff_seconds=0.0),
        client=transport,
        client_factory=lambda: httpx.Client(transport=httpx.MockTransport(handler)),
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


def test_slow_trickle_stops_at_the_absolute_deadline(on_app):
    config, _, _, _ = on_app
    enable(config)

    class Trickle(httpx.SyncByteStream):
        def __iter__(self):
            yield b'{"ip":"8.8.8.8",'
            time.sleep(0.2)
            yield b'"ports":[],"cpes":[],"hostnames":[],"tags":[],"vulns":[]}'

    def handler(request):
        return httpx.Response(200, stream=Trickle())

    http = mock_http(handler)
    started = time.monotonic()
    summary = shodan_internetdb.run_lookup(
        config, "Acme", http=http, resolver=lambda host: (PUBLIC,), timeout=0.05)
    assert time.monotonic() - started < 1.0
    assert summary.status == "partial"
    state = shodan_internetdb.read_state(config, "Acme")
    assert state["last_status"] == "partial"
    assert state["last_error"] == "deadline"


def test_retry_backoff_does_not_pass_the_deadline(on_app):
    config, _, _, _ = on_app
    enable(config)
    requests = []

    def handler(request):
        requests.append(request)
        return httpx.Response(500, headers={"Retry-After": "30"})

    http = mock_http(handler, backoff_seconds=30.0)
    started = time.monotonic()
    summary = shodan_internetdb.run_lookup(
        config, "Acme", http=http, resolver=lambda host: (PUBLIC,), timeout=0.05)
    assert time.monotonic() - started < 1.0
    assert len(requests) == 1
    assert summary.status == "partial"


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


def test_dns_slower_than_the_deadline_starts_no_http(on_app):
    config, _, _, _ = on_app
    enable(config)

    def resolve(host):
        time.sleep(0.2)
        return (PUBLIC,)

    fake = FakeHttp()
    summary = shodan_internetdb.run_lookup(
        config, "Acme", http=fake, resolver=resolve, timeout=0.05)
    assert summary.status == "partial"
    assert fake.requests == []


def test_dns_only_deadline_is_recorded_as_deadline(on_app, monkeypatch):
    config, users, _, _ = on_app
    enable(config)

    def slow_resolution(*args, **kwargs):
        time.sleep(0.2)
        return []

    monkeypatch.setattr(socket, "getaddrinfo", slow_resolution)
    fake = FakeHttp()
    started = time.monotonic()
    summary = shodan_internetdb.run_lookup(
        config, "Acme", http=fake, timeout=0.05)
    elapsed = time.monotonic() - started
    assert elapsed < 1.0
    assert summary.status == "partial"
    assert summary.queried == 0
    assert fake.requests == []
    state = shodan_internetdb.read_state(config, "Acme")
    assert state["last_status"] == "partial"
    assert state["last_error"] == "deadline"
    runs = [item for item in users.audit_entries()
            if item.action.startswith("shodan_exposure_run:")]
    assert len(runs) == 1
    assert '"status": "partial"' in runs[0].action
    assert '"codes": ["deadline"]' in runs[0].action
    assert "lookup-failed" not in runs[0].action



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



def test_manage_only_account_cannot_render_results(on_app, monkeypatch):
    config, users, _, client = on_app
    enable(config)
    proof = users.authenticate("admin", PASSWORD)
    users.save_role("manage-only", {"manage_web_assets"}, authorization=proof)
    users.edit_user("reader", role="manage-only", disabled=False, authorization=proof)
    monkeypatch.setattr(
        shodan_internetdb, "run_lookup",
        lambda *args, **kwargs: (_ for _ in ()).throw(
            shodan_internetdb.ExposureError("consent-required", "consent required")),
    )
    login(client)
    url = f"/web-assets/{web_assets.client_key('Acme')}/exposure"
    assert client.get(url).status_code == 403
    response = client.post(url, data={"csrf": csrf(client), "action": "run"})
    assert response.status_code == 403
    assert PUBLIC not in response.text


def test_actions_never_render_raw_exception_text(on_app, monkeypatch):
    config, _, _, client = on_app
    enable(config)

    def fail(*args, **kwargs):
        raise ValueError("/private/path and a secret token")

    monkeypatch.setattr(shodan_internetdb, "run_lookup", fail)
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


def test_proxy_environment_passes_all_proxy_to_the_child(tmp_path, monkeypatch):
    config = make_config(tmp_path, enabled=True)
    monkeypatch.setenv("ALL_PROXY", "http://proxy.example:8080")
    monkeypatch.setenv("all_proxy", "http://proxy.example:8080")
    environment = child_environment(config)
    assert environment["ALL_PROXY"] == "http://proxy.example:8080"
    assert environment["all_proxy"] == "http://proxy.example:8080"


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

    def handler(request):
        requests.append(request)
        time.sleep(0.08)
        return httpx.Response(500, headers={"Retry-After": "0"})

    http = mock_http(handler, backoff_seconds=0.0)
    summary = shodan_internetdb.run_lookup(
        config, "Acme", http=http, resolver=lambda host: (PUBLIC,), now=now)
    assert summary.status == "cancelled"
    assert len(requests) == 1


class _SlowChunkStream(httpcore.MockStream):
    """An in-memory network stream that delays each socket read."""

    def __init__(self, chunks):
        super().__init__([])
        self._chunks = list(chunks)

    def read(self, max_bytes, timeout=None):
        if self._closed:
            raise httpcore.ReadError("Connection closed")
        if not self._chunks:
            return b""
        delay, data = self._chunks.pop(0)
        if delay:
            if timeout is not None and delay > timeout:
                time.sleep(timeout)
                raise httpcore.ReadTimeout("timed out")
            time.sleep(delay)
        return data


class _SlowChunkBackend(httpcore.NetworkBackend):
    def __init__(self, chunks):
        self.chunks = chunks
        self.connections = 0

    def connect_tcp(self, host, port, timeout=None, local_address=None,
                    socket_options=None):
        self.connections += 1
        return _SlowChunkStream(self.chunks)

    def connect_unix_socket(self, *args, **kwargs):
        raise OSError("unix sockets are not used by these tests")

    def sleep(self, seconds):
        time.sleep(seconds)


def real_http(chunks, *, read_timeout=0.04):
    backend = _SlowChunkBackend(chunks)

    def build_transport():
        transport = httpx.HTTPTransport()
        transport._pool = httpcore.ConnectionPool(network_backend=backend)
        return transport

    return shodan_internetdb.HttpClient(
        HttpConfig(connect_timeout=5.0, read_timeout=read_timeout,
                   retries=1, backoff_seconds=0.0),
        client=httpx.Client(transport=build_transport()),
        client_factory=lambda: httpx.Client(transport=build_transport()),
    )


def test_split_header_404_after_the_deadline_is_partial(tmp_path):
    config = make_config(tmp_path, enabled=True)
    save_sites(config)
    enable(config)
    http = real_http([
        (0.02, b"HTTP/1.1 404 Not Found\r\n"),
        (0.02, b"Content-Length: 0\r\n"),
        (0.02, b"\r\n"),
    ])
    try:
        started = time.monotonic()
        summary = shodan_internetdb.run_lookup(
            config, "Acme", http=http, resolver=lambda host: (PUBLIC,), timeout=0.045)
        elapsed = time.monotonic() - started
    finally:
        http.close()
    assert elapsed < 0.5
    assert summary.status == "partial"
    assert http.requests == 1
    state = shodan_internetdb.read_state(config, "Acme")
    assert state["last_status"] == "partial"
    assert state["last_error"] == "deadline"


def test_repeated_header_reads_stop_at_the_deadline(tmp_path):
    config = make_config(tmp_path, enabled=True)
    save_sites(config)
    enable(config)
    raw = b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n"
    step = (len(raw) + 11) // 12
    chunks = [(0.02, raw[start:start + step]) for start in range(0, len(raw), step)]
    assert len(chunks) == 12
    http = real_http(chunks, read_timeout=5.0)
    try:
        started = time.monotonic()
        summary = shodan_internetdb.run_lookup(
            config, "Acme", http=http, resolver=lambda host: (PUBLIC,), timeout=0.045)
        elapsed = time.monotonic() - started
    finally:
        http.close()
    assert elapsed < 0.2
    assert summary.status == "partial"
    assert summary.queried == 1
    state = shodan_internetdb.read_state(config, "Acme")
    assert state["last_status"] == "partial"
    assert state["last_error"] == "deadline"



def test_stalled_body_after_split_headers_is_partial(tmp_path):
    config = make_config(tmp_path, enabled=True)
    save_sites(config)
    enable(config)
    http = real_http([
        (0.0, b"HTTP/1.1 200 OK\r\nContent-Length: 1000\r\n\r\n"),
        (0.02, b'{"ip":"8.8.8.8",'),
        (0.02, b'"ports":[],'),
        (10.0, b'"cpes":[]}'),
    ], read_timeout=5.0)
    try:
        started = time.monotonic()
        summary = shodan_internetdb.run_lookup(
            config, "Acme", http=http, resolver=lambda host: (PUBLIC,), timeout=0.045)
        elapsed = time.monotonic() - started
    finally:
        http.close()
    assert elapsed < 0.5
    assert summary.status == "partial"
    assert http.requests == 1
    state = shodan_internetdb.read_state(config, "Acme")
    assert state["last_status"] == "partial"
    assert state["last_error"] == "deadline"


def test_slow_dns_returns_at_the_deadline_and_starts_no_http(on_app):
    config, _, _, _ = on_app
    enable(config)
    release = threading.Event()

    def resolve(host):
        release.wait(2.0)
        return (PUBLIC,)

    fake = FakeHttp()
    started = time.monotonic()
    try:
        summary = shodan_internetdb.run_lookup(
            config, "Acme", http=fake, resolver=resolve, timeout=0.1)
    finally:
        release.set()
    elapsed = time.monotonic() - started
    assert elapsed <= 0.45
    assert summary.status == "partial"
    assert summary.queried == 0
    assert fake.requests == []
    state = shodan_internetdb.read_state(config, "Acme")
    assert state["last_status"] == "partial"
    assert state["last_error"] == "deadline"


def test_oversized_deadline_stream_stops_before_the_next_pull(on_app):
    config, _, _, _ = on_app
    enable(config)
    pulls = []

    class OverCap(httpx.SyncByteStream):
        def __iter__(self):
            pulls.append(1)
            yield b"x" * 65536
            pulls.append(2)
            yield b"x"
            pulls.append(3)
            raise httpx.ReadError("third pull")

    def handler(request):
        return httpx.Response(200, stream=OverCap())

    http = mock_http(handler)
    try:
        summary = shodan_internetdb.run_lookup(
            config, "Acme", http=http, resolver=lambda host: (PUBLIC,))
    finally:
        http.close()
    assert len(pulls) == 2
    assert summary.errors == 1
    result = shodan_internetdb.read_state(config, "Acme")["results"][0]
    assert result["status"] == "error"
    assert result["detail"] == "response-too-large"


class _Clock:
    def __init__(self, value=0.0):
        self.value = value

    def __call__(self):
        return self.value


def test_dns_expiry_records_deadline_without_constructing_a_client(on_app, monkeypatch):
    config, users, _, _ = on_app
    enable(config)
    clock = _Clock(1000.0)
    constructed = []

    def resolve(host):
        clock.value = 1001.0
        return ()

    def fail(*args, **kwargs):
        constructed.append(args)
        raise ValueError("synthetic client failure")

    monkeypatch.setattr(shodan_internetdb, "HttpClient", fail)
    summary = shodan_internetdb.run_lookup(
        config, "Acme", resolver=resolve, timeout=1.0, monotonic=clock)
    assert constructed == []
    assert summary.status == "partial"
    assert summary.queried == 0
    state = shodan_internetdb.read_state(config, "Acme")
    assert state["last_status"] == "partial"
    assert state["last_error"] == "deadline"
    runs = [item for item in users.audit_entries()
            if item.action.startswith("shodan_exposure_run:")]
    assert len(runs) == 1
    assert '"queried": 0' in runs[0].action
    assert '"codes": ["deadline"]' in runs[0].action


def test_injected_monotonic_clock_reaches_the_deadline_client(on_app, monkeypatch):
    from cvebeacon import http as http_module

    config, _, _, _ = on_app
    enable(config)
    clock = _Clock(1000.0)
    real_client = httpx.Client

    def handler(request):
        return httpx.Response(200, json=ok_body())

    def build(*args, **kwargs):
        return real_client(transport=httpx.MockTransport(handler))

    monkeypatch.setattr(http_module.httpx, "Client", build)
    summary = shodan_internetdb.run_lookup(
        config, "Acme", resolver=lambda host: (PUBLIC,), monotonic=clock)
    assert summary.status == "ok"
    assert summary.queried == 1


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
    directory.mkdir(mode=0o755, exist_ok=True)
    os.chmod(directory, 0o755)
    fake = FakeHttp()
    summary = shodan_internetdb.run_lookup(
        config, "Acme", http=fake, resolver=lambda host: (PUBLIC,))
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


def test_switch_off_during_dns_worker_start_cancels_before_resolution(on_app, monkeypatch):
    from cvebeacon import http as http_module

    config, users, _, _ = on_app
    enable(config)
    resolved = []
    real_thread = threading.Thread

    class RevokingStart(real_thread):
        def start(self):
            set_global(config, False)
            super().start()

    monkeypatch.setattr(http_module.threading, "Thread", RevokingStart)
    fake = FakeHttp()
    summary = shodan_internetdb.run_lookup(
        config, "Acme", http=fake,
        resolver=lambda host: resolved.append(host) or (PUBLIC,))
    assert summary.status == "cancelled"
    assert resolved == []
    assert fake.requests == []
    runs = [item for item in users.audit_entries()
            if item.action.startswith("shodan_exposure_run:")]
    assert len(runs) == 1
    assert '"status": "cancelled"' in runs[0].action
    assert '"queried": 0' in runs[0].action


def test_switch_off_during_client_factory_sends_no_request(on_app):
    config, users, _, _ = on_app
    enable(config)
    calls = []

    def handler(request):
        calls.append(request)
        return httpx.Response(200, json=ok_body())

    def factory():
        set_global(config, False)
        return httpx.Client(transport=httpx.MockTransport(handler))

    http = shodan_internetdb.HttpClient(
        HttpConfig(connect_timeout=1.0, read_timeout=1.0, retries=1,
                   backoff_seconds=0.0),
        client=httpx.Client(transport=httpx.MockTransport(handler)),
        client_factory=factory,
    )
    try:
        summary = shodan_internetdb.run_lookup(
            config, "Acme", http=http, resolver=lambda host: (PUBLIC,))
    finally:
        http.close()
    assert summary.status == "cancelled"
    assert calls == []
    assert http.requests == 0
    runs = [item for item in users.audit_entries()
            if item.action.startswith("shodan_exposure_run:")]
    assert len(runs) == 1
    assert '"status": "cancelled"' in runs[0].action
    assert '"queried": 0' in runs[0].action


def test_factory_released_after_the_terminal_audit_sends_no_request(on_app):
    config, users, _, _ = on_app
    enable(config)
    started = threading.Event()
    release = threading.Event()
    closed = threading.Event()
    requests = []

    class LateClient(httpx.Client):
        def close(self):
            closed.set()
            super().close()

    def handler(request):
        requests.append(request)
        return httpx.Response(200, json=ok_body())

    def factory():
        started.set()
        release.wait(5.0)
        return LateClient(transport=httpx.MockTransport(handler))

    http = shodan_internetdb.HttpClient(
        HttpConfig(connect_timeout=1.0, read_timeout=1.0, retries=1,
                   backoff_seconds=0.0),
        client=httpx.Client(transport=httpx.MockTransport(handler)),
        client_factory=factory,
    )
    try:
        summary = shodan_internetdb.run_lookup(
            config, "Acme", http=http, resolver=lambda host: (PUBLIC,),
            timeout=0.05)
        assert started.wait(1.0)
        runs = [item for item in users.audit_entries()
                if item.action.startswith("shodan_exposure_run:")]
        assert len(runs) == 1
        assert '"queried": 0' in runs[0].action
        release.set()
        assert closed.wait(2.0)
    finally:
        release.set()
        http.close()
    assert summary.status == "partial"
    assert requests == []
    assert http.requests == 0


def test_http_status_reply_after_the_deadline_is_not_saved_as_no_data(on_app):
    config, users, _, _ = on_app
    enable(config)
    clock = _Clock(1000.0)
    calls = []

    def handler(request):
        calls.append(request)
        clock.value = 1005.0
        return httpx.Response(404)

    http = shodan_internetdb.HttpClient(
        HttpConfig(connect_timeout=5.0, read_timeout=5.0, retries=1,
                   backoff_seconds=0.0),
        client_factory=lambda: httpx.Client(transport=httpx.MockTransport(handler)),
        monotonic=clock,
    )
    try:
        summary = shodan_internetdb.run_lookup(
            config, "Acme", http=http, resolver=lambda host: (PUBLIC,),
            timeout=1.0, monotonic=clock)
    finally:
        http.close()
    assert len(calls) == 1
    assert summary.status == "partial"
    assert summary.queried == 1
    state = shodan_internetdb.read_state(config, "Acme")
    assert state["last_status"] == "partial"
    assert state["last_error"] == "deadline"
    assert state["results"] == []
    runs = [item for item in users.audit_entries()
            if item.action.startswith("shodan_exposure_run:")]
    assert len(runs) == 1
    assert '"codes": ["deadline"]' in runs[0].action


def test_classified_response_failure_survives_a_later_deadline(on_app):
    config, users, _, _ = on_app
    enable(config)
    clock = _Clock(1000.0)

    class SizeFailure:
        def __init__(self):
            self.requests = []

        def close(self):
            pass

        def stream_bytes(self, url, *, source, byte_cap, **kwargs):
            counter = kwargs.get("counter")
            if counter is not None:
                counter[0] += 1
            self.requests.append(url)
            clock.value = 1005.0
            raise SourceError(source, "source response exceeded the size limit")

    http = SizeFailure()
    summary = shodan_internetdb.run_lookup(
        config, "Acme", http=http, resolver=lambda host: (PUBLIC,),
        timeout=1.0, monotonic=clock)
    assert len(http.requests) == 1
    assert summary.status == "partial"
    assert summary.errors == 1
    state = shodan_internetdb.read_state(config, "Acme")
    assert state["last_status"] == "partial"
    assert state["last_error"] == "deadline"
    assert len(state["results"]) == 1
    assert state["results"][0]["status"] == "error"
    assert state["results"][0]["detail"] == "response-too-large"
    runs = [item for item in users.audit_entries()
            if item.action.startswith("shodan_exposure_run:")]
    assert len(runs) == 1
    assert '"status": "partial"' in runs[0].action
    assert "response-too-large" in runs[0].action
    assert "deadline" in runs[0].action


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

    release = threading.Event()

    def interrupted(host):
        if host == "two.example.invalid":
            release.wait(2.0)
        return (address[host],)

    second_http = FakeHttp(dict(responses))
    try:
        second = shodan_internetdb.run_lookup(
            config, "Acme", http=second_http, resolver=interrupted,
            now=now + timedelta(seconds=2), timeout=0.05)
    finally:
        release.set()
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


def test_generator_resolver_iteration_stays_inside_the_deadline(on_app):
    config, _, _, _ = on_app
    enable(config)

    def resolve(host):
        time.sleep(0.28)
        yield PUBLIC

    fake = FakeHttp()
    started = time.monotonic()
    summary = shodan_internetdb.run_lookup(
        config, "Acme", http=fake, resolver=resolve, timeout=0.05)
    elapsed = time.monotonic() - started
    assert elapsed < 0.15
    assert summary.status == "partial"
    assert summary.queried == 0
    assert fake.requests == []
    state = shodan_internetdb.read_state(config, "Acme")
    assert state["last_error"] == "deadline"


def test_deadline_does_not_build_the_unused_shared_client(on_app, monkeypatch):
    from cvebeacon import http as http_module

    config, _, _, _ = on_app
    enable(config)
    built = threading.Event()
    closed = threading.Event()
    requests = []
    real_client = httpx.Client

    class TrackedClient(real_client):
        def close(self):
            closed.set()
            super().close()

    def slow_build(self):
        time.sleep(0.28)
        built.set()
        return TrackedClient(
            transport=httpx.MockTransport(
                lambda request: requests.append(request)
                or httpx.Response(200, json=ok_body())))

    monkeypatch.setattr(http_module.HttpClient, "_build_client", slow_build)
    started = time.monotonic()
    summary = shodan_internetdb.run_lookup(
        config, "Acme", resolver=lambda host: (PUBLIC,), timeout=0.05)
    elapsed = time.monotonic() - started
    assert elapsed < 0.2
    assert summary.status == "partial"
    assert summary.queried == 0
    assert built.wait(1.0)
    assert closed.wait(1.0)
    assert requests == []
    state = shodan_internetdb.read_state(config, "Acme")
    assert state["last_error"] == "deadline"


def state_dump(config):
    store = StateStore(config.database_path)
    store.initialize()
    with closing(store._connect()) as db:
        return list(db.iterdump())
