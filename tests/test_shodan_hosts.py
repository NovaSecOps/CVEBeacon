"""Opt-in Shodan InternetDB host lookups and disclosure boundaries."""

from contextlib import closing
from dataclasses import replace
from datetime import datetime, timedelta, timezone
import html
import json
import os
import re

import pytest

from cvebeacon import dashboard, dashboard_exposure, shodan_internetdb, web_assets
from cvebeacon.config import load_config
from cvebeacon.errors import ConfigurationError, SourceError
from cvebeacon.managed_inventory import client_key as managed_client_key
from cvebeacon.state import StateStore
from cvebeacon.watch.users import BOOTSTRAP, UserStore
from test_dashboard_accounts import PASSWORD, csrf, login

PUBLIC = "8.8.8.8"
PUBLIC_TWO = "1.1.1.1"
DISCLOSURE = shodan_internetdb.DISCLOSURE_TEXT


def make_config(tmp_path, *, enabled):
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
        f"shodan_internetdb_enabled = {'true' if enabled else 'false'}",
    ]
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    (tmp_path / "inventory.csv").write_text(
        "asset_id,vendor,product,version\na,Acme,Widget,1\n", encoding="utf-8")
    return load_config(path)


def save_sites(config, hosts=("example.invalid",)):
    path, _ = web_assets.paths(config, "Acme")
    web_assets.save_allowlist(path, {
        "client": "Acme",
        "assets": [
            {"hostname": host, "scheme": "https", "port": 443, "path": "/"}
            for host in hosts
        ],
    })
    return path


def make_client_profile(client, name="Acme"):
    response = client.post("/watch/clients/add", data={
        "csrf": csrf(client), "name": name, "notes": "", "contact": "",
    })
    assert response.status_code == 303, response.text
    return managed_client_key(name)


class FakeHttp:
    """A bounded fake of HttpClient.stream_bytes; no real transport is used."""

    def __init__(self, responses=None, *, fail=None, oversize=False, slow=False):
        self.responses = responses or {}
        self.fail = fail
        self.oversize = oversize
        self.slow = slow
        self.requests = []

    def close(self):
        pass

    def stream_bytes(self, url, *, source, byte_cap):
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


def enable(config, client, *, acknowledged=True, now=None):
    return shodan_internetdb.set_enabled(
        config, "Acme", True, actor="admin", acknowledged=acknowledged, now=now)


def test_both_switches_default_off(tmp_path, monkeypatch):
    config = make_config(tmp_path, enabled=False)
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
        "csrf": token, "action": "enable", "acknowledge": "yes"})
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


def test_enable_requires_csrf_permission_and_acknowledgement(on_app, monkeypatch):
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
    assert client.post(url, data={"csrf": csrf(client), "action": "enable", "acknowledge": "yes"}).status_code == 403
    login(client, "admin")
    response = client.post(url, data={"csrf": csrf(client), "action": "enable"})
    assert response.status_code == 400
    assert "Acknowledge" in response.text
    assert not shodan_internetdb.read_state(config, "Acme")["enabled"]
    response = client.post(url, data={"csrf": csrf(client), "action": "enable", "acknowledge": "yes"})
    assert response.status_code == 303
    state = shodan_internetdb.read_state(config, "Acme")
    assert state["enabled"] is True
    assert state["disclosure_version"] == shodan_internetdb.DISCLOSURE_VERSION
    assert state["enabled_by"] == "admin"
    if os.name == "posix":
        assert shodan_internetdb.state_path(config, "Acme").stat().st_mode & 0o777 == 0o600
    entries = users.audit_entries()
    entry = next(item for item in entries if item.action.startswith("shodan_exposure_enable:"))
    assert entry.username == "admin" and entry.actor == "admin" and entry.at
    assert '"disclosure": "1"' in entry.action
    assert not users.verify_audit()


def test_disable_is_audited(on_app):
    config, users, _, client = on_app
    web_key = web_assets.client_key("Acme")
    enable(config, client=None)
    response = client.post(f"/web-assets/{web_key}/exposure", data={
        "csrf": csrf(client), "action": "disable"})
    assert response.status_code == 303
    assert shodan_internetdb.read_state(config, "Acme")["enabled"] is False
    entry = next(item for item in users.audit_entries()
                 if item.action.startswith("shodan_exposure_disable:"))
    assert entry.actor == "admin"
    assert '"disclosure": "1"' in entry.action


def test_run_records_audit_without_addresses_and_creates_no_findings(on_app, monkeypatch):
    config, users, _, client = on_app
    before = state_dump(config)
    enable(config, client=None)
    fake = FakeHttp({PUBLIC: (200, {
        "ip": PUBLIC, "ports": [80, 443], "cpes": ["cpe:/a:example:widget"],
        "hostnames": ["example.invalid"], "tags": ["web"], "vulns": ["CVE-2025-1234"]})})
    monkeypatch.setattr(shodan_internetdb, "resolve_addresses", lambda host: (PUBLIC,))
    monkeypatch.setattr(shodan_internetdb, "HttpClient", lambda config: fake)
    web_key = web_assets.client_key("Acme")
    response = client.post(f"/web-assets/{web_key}/exposure", data={
        "csrf": csrf(client), "action": "run"})
    assert response.status_code == 303, response.text
    assert fake.requests == [PUBLIC]
    assert state_dump(config) == before
    entry = next(item for item in users.audit_entries()
                 if item.action.startswith("shodan_exposure_run:"))
    assert entry.actor == "admin"
    assert '"addresses": 1' in entry.action and '"results": 1' in entry.action
    assert PUBLIC not in entry.action and "example.invalid" not in entry.action


def test_cache_second_run_within_a_day_makes_no_request(on_app, monkeypatch):
    config, _, _, _ = on_app
    enable(config, client=None)
    fake = FakeHttp()
    monkeypatch.setattr(shodan_internetdb, "resolve_addresses", lambda host: (PUBLIC,))
    first = shodan_internetdb.run_lookup(config, "Acme", http=fake,
                                         now=datetime(2026, 1, 1, 12, tzinfo=timezone.utc))
    assert first.queried == 1 and len(fake.requests) == 1
    second = shodan_internetdb.run_lookup(
        config, "Acme", http=fake,
        now=datetime(2026, 1, 2, 11, tzinfo=timezone.utc))
    assert second.queried == 0 and second.cached == 1
    assert len(fake.requests) == 1


@pytest.mark.parametrize("address", [
    "10.0.0.1", "172.16.0.1", "192.168.0.1", "127.0.0.1", "127.1.2.3",
    "169.254.1.1", "224.0.0.1", "239.1.1.1", "0.0.0.0", "240.0.0.1",
    "100.64.0.1", "100.127.255.254", "192.0.0.1", "192.0.2.1",
    "198.18.0.1", "198.51.100.1", "203.0.113.1",
    "::", "::1", "::ffff:8.8.8.8", "::8.8.8.8", "64:ff9b::808:808",
    "64:ff9b:1::808:808", "100::1", "2001:db8::1", "2001:10::1",
    "fc00::1", "fd12:3456::1", "fe80::1", "ff02::1",
])
def test_refused_addresses_are_never_sent(address):
    assert shodan_internetdb.public_address(address) is None


@pytest.mark.parametrize("address", ["8.8.8.8", "1.1.1.1", "2606:4700:4700::1111",
                                     "2002:808:808::1"])
def test_public_unicast_addresses_are_accepted(address):
    assert shodan_internetdb.public_address(address) is not None


def test_mixed_resolution_sends_only_public_addresses(on_app):
    config, _, _, _ = on_app
    enable(config, client=None)
    fake = FakeHttp()
    shodan_internetdb.run_lookup(
        config, "Acme", http=fake,
        resolver=lambda host: ("10.0.0.1", PUBLIC, "fe80::1", "198.51.100.1", "1.1.1.1"))
    assert fake.requests == [PUBLIC, "1.1.1.1"]
    state = shodan_internetdb.read_state(config, "Acme")
    assert state["hosts"][0]["addresses"] == [PUBLIC, "1.1.1.1"]


def test_caps_bound_hosts_addresses_and_requests(tmp_path):
    config = make_config(tmp_path, enabled=True)
    save_sites(config, hosts=[f"host{i}.example.invalid" for i in range(40)])
    enable(config, client=None)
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
    enable(config, client=None)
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
    enable(config, client=None)
    fake = FakeHttp({PUBLIC: (200, {
        "ip": PUBLIC, "ports": [443], "cpes": ["cpe:/a:example:<script>alert(1)</script>"],
        "hostnames": ["example.invalid"], "tags": ["<b>web</b>"],
        "vulns": ["CVE-2025-1234"]})})
    monkeypatch.setattr(shodan_internetdb, "resolve_addresses", lambda host: (PUBLIC,))
    monkeypatch.setattr(shodan_internetdb, "HttpClient", lambda config: fake)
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
                        lambda host: calls.append("dns") or (PUBLIC,))
    monkeypatch.setattr(shodan_internetdb, "HttpClient",
                        lambda config: calls.append("http") or FakeHttp())
    assert shodan_internetdb.scheduled_run(off_config, "Acme") is None
    assert shodan_internetdb.scheduled_run(config, "Acme") is None
    assert calls == []
    enable(config, client=None)
    assert shodan_internetdb.scheduled_run(off_config, "Acme") is None
    assert calls == []
    summary = shodan_internetdb.scheduled_run(config, "Acme")
    assert summary is not None and summary.queried == 1
    assert calls == ["dns", "http"]


def test_web_detection_hook_runs_only_when_opted_in(monkeypatch, tmp_path):
    from cvebeacon import web_inventory_sync
    config = make_config(tmp_path, enabled=True)
    save_sites(config)
    enable(config, client=None)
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


def state_dump(config):
    store = StateStore(config.database_path)
    store.initialize()
    with closing(store._connect()) as db:
        return list(db.iterdump())
