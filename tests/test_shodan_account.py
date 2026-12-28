"""Account lookups use only synthetic answers, including the HTTP framing."""

from datetime import datetime, timedelta, timezone
import http.client
from io import BytesIO
import json
import logging
import os
import ssl
import tarfile
from urllib.parse import parse_qs, quote, quote_plus, urlsplit
from zipfile import ZipFile

import pytest

from cvebeacon import backup, cli, dashboard, dashboard_exposure, shodan_internetdb as exposure, web_assets
from cvebeacon.config import load_config
from cvebeacon.errors import ConfigurationError
from cvebeacon.launching import child_environment
from test_dashboard_accounts import csrf, login
from test_dashboard_config_structured import _confirm, _post_rendered
from test_shodan_hosts import (
    FakeHttp, PUBLIC, PUBLIC_TWO, append_config, consent, enable, ensure_admin,
    make_client_profile, make_config, save_sites, state_dump,
)

KEY = 'synthetic secret+"%&/\\'
URL = f"/web-assets/{web_assets.client_key('Acme')}/exposure"
WHEN = datetime(2030, 1, 2, 12, 0, tzinfo=timezone.utc)
IPS = (PUBLIC, PUBLIC_TWO, "9.9.9.9", "8.8.4.4")


def configured(tmp_path):
    config = make_config(tmp_path, enabled=True)
    if os.name == "posix":
        config.config_path.chmod(0o644)
    web_assets.replace_bytes(tmp_path / "secret", KEY.encode())
    append_config(config, "shodan_account_enabled = true\nshodan_api_key_file = 'secret'")
    return load_config(config.config_path)


@pytest.fixture
def account(tmp_path, monkeypatch):
    config = configured(tmp_path)
    save_sites(config)
    users = ensure_admin(config)
    app = dashboard.create_app(config)
    client = app.test_client()
    login(client, "admin")
    monkeypatch.setattr(app.extensions["dashboard_jobs"], "start_thread", lambda: None)
    monkeypatch.setattr(exposure, "resolve_addresses", lambda host: pytest.fail("unexpected DNS"))
    monkeypatch.setattr(http.client.HTTPSConnection, "connect", lambda self: pytest.fail("unexpected HTTP"))
    yield config, users, app, client
    app.extensions["dashboard_jobs"].shutdown()


def approve(client):
    response = client.post(URL, data={
        "csrf": csrf(client), "action": "enable-account",
        "disclosure_version": "account-1", "acknowledge_account": "yes",
    })
    assert response.status_code == 303


def run(config, addresses=IPS, **kwargs):
    kwargs.setdefault("monotonic", lambda: 0.0)
    return exposure.run_lookup(
        config, "Acme", account=True, actor="admin", now=WHEN, sleep=lambda _: None,
        resolver=lambda _: addresses, **kwargs,
    )


def answer(status=200, ip=PUBLIC, *, body=None, headers="", extra=0, **fields):
    if body is None:
        body = json.dumps({"ip_str": ip, "ports": [443], **fields}).encode()
    return (f"HTTP/1.1 {status} {KEY}\r\nX-Echo: {KEY}\r\n{headers}"
            f"Content-Length: {len(body) + extra}\r\n\r\n").encode() + body


def fake_https(monkeypatch, replies, *, after=None, connected=None, sent_at=None):
    """Keep the real request and response readers. Replace only the socket."""
    sent = []

    class Socket:
        def settimeout(self, timeout):
            pass

        def makefile(self, mode):
            if after:
                after()
            reply = replies.pop(0)
            if isinstance(reply, Exception):
                raise reply
            return BytesIO(reply)

        def sendall(self, data):
            sent.append(data)
            if sent_at:
                sent_at()

        def close(self):
            pass

    def connect(self):
        assert self.host == "api.shodan.io" and self.port == 443
        self.sock = Socket()
        if connected:
            connected()

    monkeypatch.setattr(http.client.HTTPSConnection, "connect", connect)
    for name in ("HTTPS_PROXY", "ALL_PROXY", "https_proxy", "all_proxy"):
        monkeypatch.delenv(name, raising=False)
    return sent


def test_default_off_and_no_credential_in_child_environment(tmp_path, monkeypatch):
    config = make_config(tmp_path, enabled=True)
    monkeypatch.setenv("SHODAN_API_KEY", KEY)
    assert not config.sources.shodan_account_enabled
    assert not config.shodan_api_key()
    assert KEY not in child_environment(config).values()
    with pytest.raises(ConfigurationError):
        enable(config, version="account-1")


def test_key_checks_and_switch(tmp_path):
    config = configured(tmp_path)
    assert config.shodan_api_key() == KEY
    path = tmp_path / "secret"
    for raw in (b"\xff", b" ", b"two\nlines", b"x" * 16385):
        web_assets.replace_bytes(path, raw)
        assert config.shodan_api_key() is None
    with pytest.raises(ConfigurationError, match="16384"):
        load_config(config.config_path)
    if os.name == "posix":
        path.write_bytes(KEY.encode())
        path.chmod(0o644)
        with pytest.raises(ConfigurationError, match="group or other"):
            load_config(config.config_path)
        assert config.shodan_api_key() is None


def test_settings_preview_and_secret_replacement(account):
    config, users, app, client = account
    source = client.get("/config/sources")
    assert source.status_code == 200, source.text
    assert 'name="g0_shodan_account_enabled"' in source.text
    assert "Shodan API key (file)" in source.text and KEY not in source.text
    preview = _post_rendered(client, "sources", source.text,
                             changes={"g0_shodan_api_key_file_new": "SYNTHETIC-REPLACEMENT"})
    assert "SYNTHETIC-REPLACEMENT" not in preview.text and KEY not in preview.text
    assert _confirm(client, "sources", preview).status_code == 303
    live = load_config(config.config_path)
    assert live.shodan_api_key() == "SYNTHETIC-REPLACEMENT"
    assert "SYNTHETIC-REPLACEMENT" not in config.config_path.read_text(encoding="utf-8")
    assert "SYNTHETIC-REPLACEMENT" not in str(users.audit_entries())


def test_secrets_and_restore_reset(tmp_path):
    config = configured(tmp_path)
    save_sites(config)
    enable(config, version="account-1")
    plain = backup.create(config)
    for path in plain.path.rglob("*"):
        if path.is_file():
            assert KEY.encode() not in path.read_bytes()
    copy = backup.create(config, include_secrets=True)
    row, = json.loads((copy.path / "manifest.json").read_text(encoding="utf-8"))["secrets"]
    assert row["reference"] == "sources.shodan_api_key_file"
    assert (copy.path / row["file"]).read_bytes() == KEY.encode()
    web_assets.replace_bytes(tmp_path / "secret", b"rotated")
    assert cli.main(["--config", str(config.config_path), "backup", "restore", copy.id, "--yes"]) == 0
    assert config.shodan_api_key() == KEY
    with pytest.raises(ConfigurationError):
        run(config)


def test_separate_approval_manual_job_and_no_fallback(account):
    config, users, app, client = account
    page = client.get(URL)
    assert "Check that your Shodan plan allows this use." in page.text
    assert "api.shodan.io" in page.text and "your Shodan account" in page.text
    enable(config)
    token = csrf(client)
    for action, version, field in (
        ("enable-account", "1", "acknowledge_account"),
        ("enable-account", "account-1", "acknowledge"),
        ("enable", "account-1", "acknowledge"),
    ):
        assert client.post(URL, data={"csrf": token, "action": action,
                                     "disclosure_version": version, field: "yes"}).status_code == 400
    assert client.post(URL, data={"csrf": token, "action": "run-account"}).status_code == 400
    with pytest.raises(ConfigurationError):
        run(config)
    approve(client)
    assert consent(config)["disclosure_version"] == "account-1"
    assert exposure.scheduled_run(config, "Acme") is None
    assert client.post(URL, data={"csrf": token, "action": "run"}).status_code == 400
    assert client.post(URL, data={"csrf": token, "action": "run-account"}).status_code == 303
    job, = app.extensions["dashboard_jobs"].store.active()
    assert "--shodan-account" in job.argv and KEY not in str(job)
    assert KEY not in child_environment(config).values()
    enable(config)
    assert cli.main(list(job.argv)[list(job.argv).index("--config"):]) == 2
    assert not users.verify_audit()


@pytest.mark.parametrize("status,reason", [
    (401, "Shodan refused the key"), (403, "Shodan refused the key"),
    (402, "Your Shodan plan does not allow this lookup"), (429, "Shodan limit reached"),
])
def test_stop_preserves_times_and_names_unqueried_addresses(account, monkeypatch, status, reason):
    config, users, app, client = account
    approve(client)
    before = state_dump(config)
    elapsed = [0]
    sent = fake_https(monkeypatch, [answer(), answer(404), answer(status)],
                      after=lambda: elapsed.__setitem__(0, elapsed[0] + 2))
    summary = run(config, monotonic=lambda: elapsed[0])
    assert summary.status == "partial" and summary.queried == len(sent) == 3
    state = exposure.read_state(config, "Acme", account=True)
    assert [row["status"] for row in state["results"]] == ["ok", "no-data", "error"]
    assert [row["queried_at"] for row in state["results"][:2]] == [
        (WHEN + timedelta(seconds=n)).isoformat() for n in (2, 4)]
    page = client.get(URL).text
    assert reason in page and IPS[-1] in page and "Not queried" in page
    assert "Reported by Shodan, not verified" in page and "no record" in page
    assert state_dump(config) == before
    assert KEY not in str(users.audit_entries()) and KEY not in page
    assert not users.verify_audit()


def test_fixed_destination_private_output_and_cache_isolation(account, monkeypatch, caplog, capsys):
    config, users, app, client = account
    enable(config)
    exposure.run_lookup(config, "Acme", resolver=lambda _: (PUBLIC,), http=FakeHttp(), now=WHEN)
    legacy = exposure.state_path(config, "Acme").read_bytes()
    approve(client)
    sent = fake_https(monkeypatch, [answer()])
    caplog.set_level(logging.DEBUG)
    for name in ("httpx", "httpcore.http11", "httpcore.connection"):
        caplog.set_level(logging.DEBUG, logger=name)
    summary = run(config, ("127.0.0.1", "10.1.1.1", "fe80::1", PUBLIC, PUBLIC))
    assert summary.status == "ok" and summary.queried == len(sent) == 1
    target = urlsplit(sent[0].decode().split()[1])
    assert target.path == f"/shodan/host/{PUBLIC}"
    assert parse_qs(target.query) == {"key": [KEY], "minify": ["true"]}
    assert b"example.invalid" not in sent[0] and b"Acme" not in sent[0] and b"Cookie:" not in sent[0]
    assert exposure.state_path(config, "Acme").read_bytes() == legacy
    first = exposure.read_state(config, "Acme", account=True)["results"]
    assert first[0]["ports"] == [443] and not first[0]["tags"] and not first[0]["hostnames"]
    assert run(config, (PUBLIC,)).cached == 1 and len(sent) == 1
    assert first == exposure.read_state(config, "Acme", account=True)["results"]
    for item in (caplog.text, str(capsys.readouterr()), str(users.audit_entries()), client.get(URL).text,
                 exposure.state_path(config, "Acme", account=True).read_text(encoding="utf-8")):
        assert "synthetic secret" not in item and "synthetic+secret" not in item


@pytest.mark.parametrize("as_object", [False, True])
def test_account_details_and_local_links(account, monkeypatch, as_object):
    config, users, app, client = account
    approve(client)
    before = state_dump(config)
    ids = ["CVE-2025-1234", "!CVE-2025-4567", "CVE-2025-6789"]
    sent = fake_https(monkeypatch, [answer(
        hostnames=["one.invalid", "one.invalid"], tags=["<b>web</b>", "<b>web</b>"],
        vulns=dict.fromkeys(ids, {"unused": "omit-me"}) if as_object else ids + ids,
        last_update="2026-12-20T23:59:01.123456", cpes=["cpe:/a:omit-me"],
        data=[{"hostnames": ["omit-me"], "banner": "omit-me"}],
    )])
    assert run(config, (PUBLIC,)).status == "ok"
    assert run(config, (PUBLIC,)).cached == len(sent) == 1
    row, = exposure.read_state(config, "Acme", account=True)["results"]
    assert row["hostnames"] == ["one.invalid"] and row["tags"] == ["<b>web</b>"]
    assert row["vulns"] == [ids[0], ids[2]] and row["cpes"] == []
    assert row["last_update"] == "2026-12-20" and row["queried_at"] == WHEN.isoformat()
    assert "omit-me" not in json.dumps(row) and "23:59" not in json.dumps(row)
    monkeypatch.setattr(dashboard_exposure, "known_cves", lambda config, ids: {"CVE-2025-1234"})
    page = client.get(URL).text
    assert "Reported by Shodan, not verified" in page and "Last seen by Shodan 2026-12-20" in page
    assert 'href="/watch/cve/CVE-2025-1234"' in page and "CVE-2025-4567" not in page
    assert "CVE-2025-6789" in page and "/watch/cve/CVE-2025-6789" not in page
    assert "one.invalid" in page and "&lt;b&gt;web&lt;/b&gt;" in page and "CPEs" not in page
    assert state_dump(config) == before
    path = exposure.state_path(config, "Acme", account=True)
    saved = json.loads(path.read_bytes())
    for bad_date in ("2026-02-29", "2026-12-20T23:59:00Z", "2026-12-20<script>", 123):
        saved["results"][0]["last_update"] = bad_date
        web_assets.replace_bytes(path, json.dumps(saved).encode())
        with pytest.raises(ConfigurationError):
            exposure.read_state(config, "Acme", account=True)


def test_account_missing_invalid_and_empty_fields(account, monkeypatch):
    config, users, app, client = account
    approve(client)
    fake_https(monkeypatch, [
        answer(),
        answer(ip=IPS[1], hostnames=["a" * 254], tags=["x" * 65], vulns="CVE-2025-1234",
               last_update="2026-02-29T12:00:00Z"),
        answer(ip=IPS[2], hostnames=["a"] * (exposure.MAX_HOSTNAMES + 1), tags=["usable"],
               vulns={"bad": {}}, last_update=["2026-01-01"]),
        answer(ip=IPS[3], hostnames=[], tags=[], vulns=["!CVE-2025-1234"], last_update="2026-12-20"),
    ])
    assert run(config).status == "ok"
    rows = exposure.read_state(config, "Acme", account=True)["results"]
    assert all(row["ports"] == [443] for row in rows)
    for row in rows[:3]:
        assert row["vulns"] is None and row["hostnames"] is None and "last_update" not in row
    assert [row["tags"] for row in rows] == [None, None, ["usable"], []]
    assert rows[-1]["vulns"] == [] and rows[-1]["last_update"] == "2026-12-20"
    page = client.get(URL).text
    assert page.count('data-label="CVE IDs"') == 4
    cells = [part.split("</td>")[0] for part in page.split('data-label="CVE IDs"')[1:]]
    assert all("Not supplied" in cell for cell in cells[:3]) and "None reported" in cells[-1]


def test_account_limits_apply_before_filtering_and_deduplication(account, monkeypatch):
    config, users, app, client = account
    approve(client)
    fake_https(monkeypatch, [answer(
        tags=["tag"] * (exposure.MAX_TAGS + 1), hostnames=["one.invalid"],
        vulns=["!"] * (exposure.MAX_VULNS + 1), last_update="2026-12-20T25:00:00Z",
    )])
    assert run(config, (PUBLIC,)).status == "ok"
    row, = exposure.read_state(config, "Acme", account=True)["results"]
    assert row["ports"] == [443] and row["hostnames"] == ["one.invalid"]
    assert row["tags"] is row["vulns"] is None and "last_update" not in row


def test_account_key_echo_in_raw_number(account, monkeypatch):
    config, users, app, client = account
    web_assets.replace_bytes(config.sources.shodan_api_key_file, b"32157")
    approve(client)
    fake_https(monkeypatch, [answer(unknown=32157)])
    assert run(config, (PUBLIC,)).status == "partial"
    row, = exposure.read_state(config, "Acme", account=True)["results"]
    assert row["detail"] == "invalid-response" and not row["ports"]


@pytest.mark.parametrize("fields", [
    {"hostnames": [f"prefix{KEY}.invalid"]}, {"tags": [KEY]},
    {"unexpected": [{"nested": KEY}]}, {"tags": [quote_plus(KEY)]},
    {"unknown": quote(KEY, safe="").replace("%2F", "%2f")}, {KEY: "ignored"},
], ids=["hostname", "tag", "nested", "form", "percent", "field-name"])
def test_entire_account_reply_rejected_on_key_echo(account, monkeypatch, fields, caplog, capsys):
    config, users, app, client = account
    approve(client)
    sent = fake_https(monkeypatch, [answer(**fields, vulns=["CVE-2025-1234"]), answer()])
    assert run(config, (PUBLIC,)).status == "partial"
    row, = exposure.read_state(config, "Acme", account=True)["results"]
    assert row["detail"] == "invalid-response" and not row["ports"] and not row["vulns"]
    assert not row["hostnames"] and not row["tags"]
    for item in (caplog.text, str(capsys.readouterr()), str(users.audit_entries()),
                 json.dumps(row), client.get(URL).text):
        assert "synthetic" not in item and "CVE-2025-1234" not in item
    assert run(config, (PUBLIC,)).status == "ok" and len(sent) == 2


@pytest.mark.parametrize("reply", [
    answer(extra=20), answer(302, headers="Location: https://example.invalid/\r\n"),
    answer(503), OSError(KEY), answer(ip=PUBLIC_TWO), answer(body=b"{}"),
    answer(headers="Content-Encoding: gzip\r\n"), answer(body=b"x" * 131073),
    answer(body=json.dumps({"ip_str": PUBLIC, "ports": [KEY]}).encode()),
], ids=["short", "redirect", "busy", "exception", "wrong-ip", "empty",
        "compressed", "too-large", "reflected"])
def test_bad_or_interrupted_reply_never_replayed(account, monkeypatch, caplog, capsys, reply):
    config, users, app, client = account
    approve(client)
    sent = fake_https(monkeypatch, [reply, answer()])
    monkeypatch.setattr(exposure, "resolve_addresses", lambda _: (PUBLIC,))
    caplog.set_level(logging.DEBUG)
    assert cli.main(["--config", str(config.config_path), "web", "exposure-lookup",
                     "--client=Acme", "--shodan-account"]) == 4
    result, = exposure.read_state(config, "Acme", account=True)["results"]
    assert result["status"] == "error" and len(sent) == 1
    for item in (caplog.text, str(capsys.readouterr()), str(users.audit_entries()),
                 json.dumps(result), client.get(URL).text):
        assert "synthetic secret" not in item and "synthetic+secret" not in item


def test_key_rotation_cancels_before_next_attempt(account, monkeypatch):
    config, users, app, client = account
    approve(client)
    sent = fake_https(monkeypatch, [answer()], after=lambda: web_assets.replace_bytes(
        config.sources.shodan_api_key_file, b"rotated"))
    assert run(config).status == "cancelled" and len(sent) == 1
    assert not exposure.is_enabled(config, "Acme")


def test_client_removal_revokes_account_consent(account):
    config, users, app, client = account
    key = make_client_profile(client)
    approve(client)
    detail = f"/watch/clients/{key}"
    response = client.post(f"{detail}/delete", data={
        "csrf": csrf(client, detail), "confirm_name": "Acme",
    })
    assert response.status_code == 303 and not consent(config)["enabled"]
    with pytest.raises(ConfigurationError):
        run(config)


def test_pacing_includes_slow_connection_and_all_selection_caps(account, monkeypatch):
    config, users, app, client = account
    save_sites(config, [f"site-{n}.invalid" for n in range(34)])
    approve(client)
    elapsed, starts, resolved = [0.0], [], []

    def advance(delta):
        elapsed[0] += delta

    def resolve(host):
        resolved.append(host)
        return tuple(f"8.8.{len(resolved)}.{n}" for n in range(1, 6))

    sent = fake_https(monkeypatch, [answer(404)] * 65,
                      connected=lambda: advance(2 if not starts else 0),
                      sent_at=lambda: starts.append(elapsed[0]))
    summary = exposure.run_lookup(
        config, "Acme", account=True, now=WHEN, actor="admin", sleep=advance,
        monotonic=lambda: elapsed[0], resolver=resolve,
    )
    assert len(resolved) == 32 and summary.queried == len(sent) == 64
    assert all(b".5?" not in request and b".invalid" not in request for request in sent)
    assert all(b - a >= 1 for a, b in zip(starts, starts[1:]))
    assert summary.status == "partial"
    assert "Some hosts or addresses were skipped" in client.get(URL).text


def test_revocation_during_connect_prevents_dispatch(account, monkeypatch):
    config, users, app, client = account
    approve(client)
    sent = fake_https(monkeypatch, [answer()], connected=lambda: exposure.set_enabled(
        config, "Acme", False, actor="admin"))
    assert run(config, (PUBLIC,)).status == "cancelled"
    assert sent == []


def test_missing_key_explains_unavailability_and_permits_disable(account):
    config, users, app, client = account
    approve(client)
    config.sources.shodan_api_key_file.unlink()
    page = client.get(URL)
    assert "Account lookups are unavailable" in page.text and "run-account" not in page.text
    assert 'value="disable"' in page.text
    with pytest.raises(ConfigurationError):
        run(config)
    assert client.post(URL, data={"csrf": csrf(client), "action": "disable"}).status_code == 303
    assert not consent(config)["enabled"]


def test_approval_is_rechecked_before_queued_job_starts(account, monkeypatch):
    config, users, app, client = account
    approve(client)
    assert client.post(URL, data={"csrf": csrf(client), "action": "run-account"}).status_code == 303
    job, = app.extensions["dashboard_jobs"].store.active()
    enable(config)
    enable(config, version="account-1", now=WHEN)
    assert cli.main(list(job.argv)[list(job.argv).index("--config"):]) == 2
    assert not any(row.action.startswith("shodan_exposure_run_start") for row in users.audit_entries())


def test_account_cli_distinguishes_stopped_and_skipped(account, monkeypatch, capsys):
    config, users, app, client = account
    approve(client)
    sent = fake_https(monkeypatch, [answer(429)])
    monkeypatch.setattr(exposure, "resolve_addresses", lambda _: IPS)
    assert cli.main(["--config", str(config.config_path), "web", "exposure-lookup",
                     "--client=Acme", "--shodan-account"]) == 4
    out = capsys.readouterr().out
    assert "Shodan limit reached" in out and "3 not queried" in out and len(sent) == 1


def test_revoke_while_waiting_does_not_open_a_connection(account, monkeypatch):
    config, users, app, client = account
    approve(client)
    connected = []
    sent = fake_https(monkeypatch, [answer()], connected=lambda: connected.append(True))
    summary = exposure.run_lookup(
        config, "Acme", account=True, now=WHEN, actor="admin", monotonic=lambda: 0,
        sleep=lambda _: exposure.set_enabled(config, "Acme", False, actor="admin"),
        resolver=lambda _: (PUBLIC,),
    )
    assert summary.status == "cancelled" and not connected and not sent


def test_reapproval_does_not_resume_a_running_account_lookup(account, monkeypatch):
    config, users, app, client = account
    approve(client)

    def replace_consent():
        enable(config)
        enable(config, version="account-1", now=WHEN - timedelta(days=1))

    sent = fake_https(monkeypatch, [answer(), answer(ip=PUBLIC_TWO)], after=replace_consent)
    assert run(config, IPS[:2]).status == "cancelled"
    assert len(sent) == 1


def test_account_data_absent_from_downloads(account, monkeypatch):
    config, users, app, client = account
    approve(client)
    sent = fake_https(monkeypatch, [answer(hostnames=["private.invalid"], tags=["private-tag"],
                                          vulns=["CVE-2025-1234"], last_update="2026-12-20")])
    assert run(config, (PUBLIC,)).status == "ok" and sent
    private = (b"synthetic secret", PUBLIC.encode(), b"private.invalid", b"private-tag", b"CVE-2025-1234")
    for kind in ("json", "csv", "xlsx"):
        response = client.get("/web-assets/report/export",
                              query_string={"client": "Acme", "format": kind, "window": "all"})
        assert response.status_code == 200
        data = response.data
        if kind == "xlsx":
            with ZipFile(BytesIO(data)) as archive:
                data = b"".join(archive.read(name) for name in archive.namelist())
        assert not any(value in data for value in private)
    plain = backup.create(config)
    with backup.build_archive(config, plain.id) as download:
        with tarfile.open(fileobj=download, mode="r:gz") as archive:
            for entry in archive:
                if entry.isfile():
                    data = archive.extractfile(entry).read()
                    assert not any(value in data for value in private)


def test_account_run_discloses_destination_and_plan_again(account):
    config, users, app, client = account
    approve(client)
    page = client.get(URL)
    assert "api.shodan.io" in page.text and "Check that your Shodan plan allows this use." in page.text
    assert "run-account" in page.text and "synthetic secret" not in page.text


IPV6 = "2606:4700:4700::1111"


@pytest.mark.parametrize("names", [
    {"ip_str": IPV6}, {"ip_str": IPV6, "ip": IPV6}, {"ipv6": IPV6, "ip": None, "ip_str": None},
    {"ip_str": "2606:4700:4700:0:0:0:0:1111"},
], ids=["compressed", "text-number", "ipv6-field", "long"])
def test_ipv6_answer_names_the_address_in_any_form(account, monkeypatch, names):
    config, users, app, client = account
    approve(client)
    fake_https(monkeypatch, [answer(body=json.dumps({"ports": [443], **names}).encode())])
    assert run(config, (IPV6,)).status == "ok"
    row, = exposure.read_state(config, "Acme", account=True)["results"]
    assert row["ip"] == IPV6 and row["ports"] == [443]


@pytest.mark.parametrize("ip,names", [
    (IPV6, {"ipv6": "2606:4700:4700::1001"}), (IPV6, {"ip_str": IPV6, "ipv6": "2606:4700:4700::1001"}),
    (IPV6, {"ip": 1}), (PUBLIC, {"ip_str": PUBLIC, "ip": 1}), (PUBLIC, {"ip": 134744072}),
], ids=["other", "conflict", "number-only", "other-number", "no-text"])
def test_answer_for_another_address_stays_refused(account, monkeypatch, ip, names):
    config, users, app, client = account
    approve(client)
    fake_https(monkeypatch, [answer(body=json.dumps({"ports": [443], **names}).encode())])
    assert run(config, (ip,)).status == "partial"
    row, = exposure.read_state(config, "Acme", account=True)["results"]
    assert row["detail"] == "invalid-response" and not row["ports"]


def test_host_with_many_ports_and_names_is_kept(account, monkeypatch):
    config, users, app, client = account
    approve(client)
    names = [f"customer-{n}.shared.example.invalid" for n in range(1000)]
    ports = list(range(1, 5001))
    fake_https(monkeypatch, [answer(ports=ports, hostnames=names, domains=names)])
    assert run(config, (PUBLIC,)).status == "ok"
    row, = exposure.read_state(config, "Acme", account=True)["results"]
    assert row["ports"] == ports and row["hostnames"] == names
    assert "<summary>5000 ports</summary>" in client.get(URL).text


@pytest.mark.parametrize("as_object", [False, True])
def test_other_vulnerability_ids_do_not_hide_cve_ids(account, monkeypatch, as_object):
    config, users, app, client = account
    approve(client)
    ids = ["MS17-010", "CVE-2017-0144"]
    fake_https(monkeypatch, [answer(vulns=dict.fromkeys(ids, {"verified": False}) if as_object else ids)])
    assert run(config, (PUBLIC,)).status == "ok"
    row, = exposure.read_state(config, "Acme", account=True)["results"]
    assert row["vulns"] == ["CVE-2017-0144"]


def test_refusal_also_names_the_plan(account, monkeypatch):
    config, users, app, client = account
    approve(client)
    fake_https(monkeypatch, [answer(403)])
    assert "what your Shodan plan allows" in run(config, (PUBLIC,)).message


def test_certificates_match_other_sources_without_key_log(account, monkeypatch, tmp_path):
    config, users, app, client = account
    approve(client)
    monkeypatch.setenv("SSLKEYLOGFILE", str(tmp_path / "tls.log"))
    for name in ("SSL_CERT_FILE", "SSL_CERT_DIR"):
        monkeypatch.delenv(name, raising=False)
    # A computer whose own certificate store is empty.
    monkeypatch.setattr(ssl.SSLContext, "load_default_certs", lambda self, *args: None)
    contexts = []
    fake_https(monkeypatch, [answer()])
    connect = http.client.HTTPSConnection.connect

    def record(self):
        contexts.append(self._context)
        connect(self)

    monkeypatch.setattr(http.client.HTTPSConnection, "connect", record)
    assert run(config, (PUBLIC,)).status == "ok"
    context, = contexts
    assert context.check_hostname and context.verify_mode == ssl.CERT_REQUIRED
    assert context.cert_store_stats()["x509_ca"] and context.keylog_filename is None
