"""Jira Cloud, Data Center and Server through an in-memory HTTP transport."""

import base64
import json
from datetime import timedelta

import httpx
import pytest

from cvebeacon import backup, cli, dashboard
from cvebeacon.config import load_config
from cvebeacon.errors import ConfigurationError
from cvebeacon.models import Applicability, Asset, Finding, QueryResult, Vulnerability
from cvebeacon.state import StateStore
from cvebeacon.watch.delivery import MAX_MESSAGES_PER_CHANNEL, send_test
from cvebeacon.watch.records import CVSSEntry, WatchRecord
from cvebeacon.watch.store import WatchStore
from test_backup import manifest
from test_dashboard_channel_test import fake_scheduler, login, make_accounts, script_builder, submit
from test_setup import run_watch
from test_watch_delivery import RULE, deliver, rows, seed
from watch_support import NOW, mock_client, write_config

SITE = "https://jira.example.test/jira"
SECRET = "synthetic-token"
CVE = "CVE-2026-0001"
LABEL = "cvebeacon-cve-2026-0001"
CHANNEL = f"""
[watch.channels.hook]
type = "jira"
site = "{SITE}/"
project = "OPS"
auth = "bearer"
token_env = "TEST_JIRA_TOKEN"
"""
SECOND = RULE.replace("critical", "second")


@pytest.fixture(autouse=True)
def token(monkeypatch):
    monkeypatch.setenv("TEST_JIRA_TOKEN", SECRET)


def config_at(path, channel=CHANNEL, rules=RULE):
    return write_config(path, inventory=False, channels=channel, extra=rules)


class Jira:
    def __init__(self):
        self.calls = []
        self.posts = []
        self.tickets = {}
        self.lag = False
        self.lost = False

    def __call__(self, request):
        self.calls.append(request)
        path = request.url.path.split("/rest/api/2/")[-1]
        if path in ("search", "search/jql"):
            jql = request.url.params["jql"]
            hits = [value for label, value in self.tickets.items() if label in jql and not self.lag]
            return httpx.Response(200, json={"issues": hits, "total": len(hits), "isLast": True})
        if path == "issue" and request.method == "POST":
            fields = json.loads(request.content)["fields"]
            self.posts.append(fields)
            ticket = {"key": f"OPS-{len(self.posts)}", "id": str(len(self.posts))}
            self.tickets[fields["labels"][0]] = ticket
            if self.lost:
                raise httpx.ReadTimeout("private reply")
            return httpx.Response(201, json=ticket)
        return httpx.Response(404)


@pytest.mark.parametrize("auth,user", [("cloud", "ops@example.test"), ("bearer", ""), ("basic", "ops")])
def test_new_ticket_with_no_scan(tmp_path, auth, user):
    channel = CHANNEL.replace("bearer", auth) + 'labels = ["triage", "security"]\n'
    if user:
        channel += f'username = "{user}"\n'
    config = config_at(tmp_path, channel)
    store = seed(config, description="h1. *heading* [~user] !image! {code} <b>\n" + "é" * 1000)
    jira = Jira()
    assert not deliver(config, store, jira).failed
    assert [r.method for r in jira.calls] == ["GET", "POST"]
    search = "search/jql" if auth == "cloud" else "search"
    assert [r.url.path for r in jira.calls] == ["/jira/rest/api/2/" + search, "/jira/rest/api/2/issue"]
    assert jira.calls[0].url.params["jql"] == f'project = "OPS" AND labels = "{LABEL}"'
    auth_header = ("Basic " + base64.b64encode(f"{user}:{SECRET}".encode()).decode()
                   if user else "Bearer " + SECRET)
    assert all(r.headers["authorization"] == auth_header for r in jira.calls)
    fields, = jira.posts
    assert fields["project"] == {"key": "OPS"} and fields["issuetype"] == {"name": "Task"}
    assert fields["labels"] == [LABEL, "triage", "security"]
    assert CVE in fields["summary"] and len(fields["summary"]) <= 255
    assert len(fields["summary"].splitlines()) == 1
    assert "9.8" in fields["description"] and "critical" in fields["description"]
    for raw in ("h1.", "*heading*", "[~user]", "!image!", "{code}", "<b>", SECRET):
        assert raw not in fields["description"]
    assert rows(store) == [("hook", "sent", 0, None)]


def test_two_rules_bulk_delivery_scan_and_backlog(tmp_path):
    config = config_at(tmp_path, rules=RULE + SECOND)
    store = seed(config, identifiers=tuple(f"CVE-2026-{n:04}" for n in range(1, 13)), initial=True)
    asset = Asset("a1", "Example", "Widget", "1", client="Studio")
    StateStore(config.database_path).record_scan([QueryResult(asset, (
        Finding(asset, Vulnerability(CVE), Applicability.AFFECTED, "high", "test"),), ())])
    jira = Jira()
    jira.lag = True
    assert not deliver(config, store, jira).failed
    assert len(jira.posts) == MAX_MESSAGES_PER_CHANNEL
    assert not deliver(config, store, jira).failed
    assert len(jira.posts) == len(jira.tickets) == 12
    assert rows(store) == [("hook", "sent", 0, None)] * 24
    text = next(f["description"] for f in jira.posts if LABEL in f["labels"])
    assert "Studio" in text and "second" in text and "critical" in text


def test_concurrent_distinct_alerts_and_later_rule_during_index_lag(tmp_path):
    config = config_at(tmp_path, rules=RULE + SECOND)
    store = seed(config)
    first, second = store.events()
    jira = Jira()
    jira.lag = True
    nested = []

    def competing(request):
        if request.method == "POST":
            nested.append(deliver(config, store, jira, event_ids=[second.id]))
        return jira(request)

    assert not deliver(config, store, competing, event_ids=[first.id]).failed
    assert nested and len(jira.posts) == 1
    assert not deliver(config, store, jira).failed
    assert len(jira.posts) == 1
    assert rows(store) == [("hook", "sent", 0, None)] * 2


def test_old_backup_and_closed_ticket_and_channel_recreation(tmp_path):
    config = config_at(tmp_path)
    store = seed(config)
    saved = backup.create(config)
    jira = Jira()
    assert not deliver(config, store, jira).failed
    backup.restore(config, saved.id)
    assert rows(store)[0][1] == "pending"
    jira.tickets[LABEL]["status"] = "Closed"
    config_at(tmp_path, "", "")
    config = config_at(tmp_path)
    assert not deliver(config, store, jira).failed
    assert len(jira.posts) == 1 and len(jira.calls) == 3
    assert rows(store)[0][1] == "sent"


def test_lost_create_reply_waits_for_index_and_blocks_second_rule(tmp_path):
    config = config_at(tmp_path, rules=RULE + SECOND)
    store = seed(config)
    jira = Jira()
    jira.lost = jira.lag = True
    report = deliver(config, store, jira, event_ids=[store.events()[0].id])
    assert report.channels[0].ambiguous == 1
    deliver(config, store, jira, retry_ambiguous=True)
    assert len(jira.calls) == 2 and len(jira.posts) == 1
    jira.lag = False
    later = lambda: NOW + timedelta(minutes=6)
    store = WatchStore(store.path, clock=later)
    assert not deliver(config, store, jira, retry_ambiguous=True, clock=later).failed
    assert len(jira.posts) == 1 and jira.calls[-1].method == "GET"
    assert [row[1] for row in rows(store)] == ["sent", "sent"]


@pytest.mark.parametrize("code,hint", [(401, "token"), (403, "permission"), (404, "project"),
                                       (400, "customfield_123"), (429, "429"), (307, "redirect")])
def test_errors_are_safe_and_throttling_survives_retries(tmp_path, code, hint):
    config = config_at(tmp_path)
    store = seed(config)
    calls = []

    def error(request):
        calls.append(request)
        return httpx.Response(code, headers={"Location": "https://other.invalid/", "Retry-After": "3600"},
                              json={"errors": {"customfield_123": SECRET, SITE: SECRET},
                                    "errorMessages": [SECRET]})

    result = deliver(config, store, error).channels[0]
    assert result.failed == 1 and hint in result.error.lower()
    assert rows(store)[0][3] == result.error
    assert all(s not in result.error for s in (SECRET, SITE, "other.invalid", "Authorization"))
    assert len(calls) == 1
    if code == 429:
        deliver(config, store, error, retry_failed=True, clock=lambda: NOW + timedelta(minutes=10))
        assert len(calls) == 1
        deliver(config, store, error, clock=lambda: NOW + timedelta(hours=2))
        assert len(calls) == 2


@pytest.mark.parametrize("body", [b"<html>", b'{"issues":[]}' + b" " * 1000000, b"{}",
                                  b'{"issues":[],"isLast":false}', b'{"issues":[{"key":"../x"}]}'])
@pytest.mark.parametrize("create", [False, True])
def test_unreadable_or_incomplete_reply_never_invents_success(tmp_path, body, create):
    config = config_at(tmp_path)
    store = seed(config)
    jira = Jira()

    def malformed(request):
        if create and request.method == "GET":
            return jira(request)
        jira.calls.append(request)
        return httpx.Response(201 if create else 200, content=body)

    assert deliver(config, store, malformed).failed
    assert rows(store)[0][1] == ("ambiguous" if create else "failed")
    assert len(jira.calls) == (2 if create else 1)


@pytest.mark.parametrize("invalid", [
    CHANNEL.replace("https:", "http:"), CHANNEL.replace(SITE, SITE + "?token=private"),
    CHANNEL.replace(SITE, SITE + "#fragment"), CHANNEL.replace("jira.example", "user@jira.example"),
    CHANNEL.replace("OPS", "OPS OR x"), CHANNEL.replace("bearer", "other"),
    CHANNEL.replace("bearer", "cloud"), CHANNEL.replace("bearer", "basic"),
    CHANNEL.replace("token_env", "token"), CHANNEL + 'labels = ["a b"]',
    CHANNEL + "allow_insecure = true", CHANNEL + "notify_reported = true",
    CHANNEL + 'link_site = "http://example.test"', CHANNEL + 'labels = ["cvebeacon-cve-2026-1234"]',
])
def test_invalid_config(tmp_path, invalid):
    with pytest.raises(ConfigurationError) as failure:
        config_at(tmp_path, invalid)
    assert "private" not in str(failure.value) and SITE not in str(failure.value)


class CheckJira:
    def __init__(self, auth, failure=""):
        self.calls = []
        self.auth = auth
        self.failure = failure

    def __call__(self, request):
        path = request.url.path.split("/rest/api/2/")[-1]
        self.calls.append((request.method, path))
        fields = [{"fieldId": name, "required": True} for name in ("summary", "description", "labels")]
        fields.append({"fieldId": "priority", "required": True, "hasDefaultValue": True})
        if self.failure == "customfield_234":
            fields.append({"fieldId": self.failure, "required": True})
        if self.failure == "labels":
            fields.pop(2)
        task = {"id": "42", "name": "Bug" if self.failure == "type" else "Task"}
        if path == "myself":
            result = {"accountId": "123", "name": "ops"} if self.failure != "sign" else {}
        elif path == "mypermissions":
            result = {"permissions": {k: {"havePermission": self.failure != "permission"}
                                      for k in ("BROWSE_PROJECTS", "CREATE_ISSUES")}}
        elif path == "project/OPS":
            result = {"key": "OPS", "issueTypes": [task]}
        elif path == "issue/createmeta":
            task["fields"] = {f["fieldId"]: f for f in fields}
            result = {"projects": [{"key": "OPS", "issuetypes": [task]}]}
        elif path.startswith("issue/createmeta/OPS/issuetypes"):
            if self.auth == "basic":
                return httpx.Response(404)
            if path.endswith("/42"):
                start = int(request.url.params.get("startAt", "0"))
                page = fields[start:start + 2]
                if self.auth == "bearer":
                    page = [dict(f, fieldId=None, key=f["fieldId"]) for f in page]
                result = {"values" if self.auth == "bearer" else "fields": page,
                          "startAt": start, "total": len(fields)}
            else:
                result = {"values" if self.auth == "bearer" else "issueTypes": [task], "total": 1}
        elif path.startswith("search"):
            result = {"issues": [], "isLast": True, "total": 0}
        else:
            return httpx.Response(404)
        return httpx.Response(200, json=result)


def check_config(tmp_path, auth):
    channel = CHANNEL.replace("bearer", auth)
    if auth != "bearer":
        channel += 'username = "ops@example.test"\n'
    return config_at(tmp_path, channel)


@pytest.mark.parametrize("auth", ["cloud", "bearer", "basic"])
def test_check_reads_metadata_and_never_creates(tmp_path, auth, monkeypatch, capsys):
    config = check_config(tmp_path, auth)
    jira = CheckJira(auth)
    monkeypatch.setattr(cli, "HttpClient", lambda _: mock_client(jira))
    assert cli.main(["--config", str(config.config_path), "watch", "notify", "test", "hook"]) == 0
    assert "No ticket was created" in capsys.readouterr().out
    assert all(method == "GET" for method, _ in jira.calls)
    assert {"myself", "mypermissions"} <= {path for _, path in jira.calls}
    assert any("createmeta" in path for _, path in jira.calls)


@pytest.mark.parametrize("reason", ["sign", "permission", "type", "labels", "customfield_234"])
def test_check_reports_setup_problems_including_page_two(tmp_path, reason):
    jira = CheckJira("cloud", reason)
    result = send_test(check_config(tmp_path, "cloud"), mock_client(jira), "hook")
    assert not result.ok and reason in result.error.lower()
    assert all(method == "GET" for method, _ in jira.calls)


def test_setup_file_and_backups(tmp_path, monkeypatch):
    assert run_watch(tmp_path, monkeypatch, channel=[
        "", "jira", SITE, "OPS", "", "bearer", "", "file", "n"], secrets=[SECRET]) == 0
    config = load_config(tmp_path / "cvebeacon.toml")
    channel, = config.watch.channels
    assert channel.type == "jira" and channel.secret("token").resolve() == SECRET
    assert SECRET not in config.config_path.read_text(encoding="utf-8")
    assert manifest(backup.create(config))["secrets"] == []
    included = backup.create(config, include_secrets=True)
    entry, = manifest(included)["secrets"]
    assert entry["reference"] == "watch.channels.alerts.token"
    assert (included.path / entry["file"]).read_text(encoding="utf-8") == SECRET


def test_ticket_links_follow_the_site_and_filter_not_a_reused_name(tmp_path):
    scoped = "https://api.atlassian.com/ex/jira/00000000-0000-0000-0000-000000000001"
    channel = CHANNEL.replace(SITE, scoped).replace("bearer", "cloud")
    channel += f'username = "ops@example.test"\nlink_site = "{SITE}"\n'
    config = config_at(tmp_path, channel)
    store = seed(config)
    jira = Jira()
    assert not deliver(config, store, jira).failed
    assert str(jira.calls[0].url).startswith(scoped + "/rest/api/2/")
    make_accounts(config)
    for current, visible in [(config, True), (config_at(tmp_path, "", ""), False),
                             (config_at(tmp_path, CHANNEL), False), (config_at(tmp_path, channel), True)]:
        app = dashboard.create_app(current)
        app.extensions["dashboard_schedule_runner"] = fake_scheduler()
        client = app.test_client()
        login(client)
        for url in ("/watch/events", "/watch/cve/" + CVE):
            page = client.get(url)
            assert page.status_code == 200
            assert (f'href="{SITE}/browse/OPS-1"' in page.text) == visible
            assert "api.atlassian.com" not in page.text
        assert "OPS-1" not in client.get("/watch/events?state=failed").text
        app.extensions["dashboard_jobs"].shutdown()


def test_dashboard_test_and_checklist_never_claim_a_ticket_was_sent(tmp_path):
    config = config_at(tmp_path)
    make_accounts(config)
    app = dashboard.create_app(config)
    app.extensions["dashboard_schedule_runner"] = fake_scheduler()
    manager = app.extensions["dashboard_jobs"]
    manager.command_builder = script_builder("print('Jira access checked. No ticket was created.')")
    client = app.test_client()
    login(client)
    url = "/operations/channels/hook/test"
    assert "Check Jira access" in client.get(url).text
    response = submit(client, url)
    job = manager.wait(int(response.location.rsplit("/", 1)[1]))
    assert job.status == "succeeded"
    result = client.get(response.location).text
    assert "No ticket was created" in result and "test message was accepted" not in result
    assert "No ticket was created" in client.get("/").text
    manager.shutdown()


@pytest.mark.parametrize("enabled", [False, True])
def test_follow_up_comments_are_opt_in_and_find_a_lost_reply(tmp_path, enabled):
    config = config_at(tmp_path, CHANNEL + ("comment_updates = true" if enabled else ""), RULE + SECOND)
    store = seed(config)
    jira = Jira()
    comments = []

    def updates(request):
        if request.url.path.endswith("/issue/OPS-1/comment"):
            if request.method == "GET":
                return httpx.Response(200, json={"comments": comments, "total": len(comments)})
            comments.append(json.loads(request.content))
            raise httpx.ReadTimeout("private reply")
        return jira(request)

    assert not deliver(config, store, updates).failed
    assert not comments
    seed(config, status="rejected")
    assert len(store.events()) == 4
    first = deliver(config, store, updates)
    assert first.failed is enabled
    if enabled:
        assert len(comments) == 1 and CVE in comments[0]["body"]
        assert first.channels[0].ambiguous == 2
        later = lambda: NOW + timedelta(minutes=6)
        retry = deliver(config, WatchStore(store.path, clock=later), updates,
                        retry_ambiguous=True, clock=later)
        assert not retry.failed
    assert len(comments) == int(enabled)
    assert len(jira.posts) == 1 and rows(store)[-1][1] == "sent"


def test_rejected_create_names_only_field_ids_and_never_echoes_credentials(tmp_path, monkeypatch):
    config = config_at(tmp_path)
    store = seed(config)
    jira = Jira()
    monkeypatch.setenv("TEST_JIRA_TOKEN", "SyntheticToken")

    def reject(request):
        if request.method == "POST":
            return httpx.Response(400, json={"errors": {
                "customfield_123": SECRET, "components": SITE, "SyntheticToken": "sensitive",
                "Authorization": "Bearer SyntheticToken", "first\nsecond": "error",
            }})
        return jira(request)

    result = deliver(config, store, reject).channels[0]
    assert result.failed == 1
    assert all(field in result.error for field in ("components", "customfield_123"))
    assert not any(term in result.error for term in (SITE, SECRET, "Authorization", "SyntheticToken", "first"))


def test_read_only_labels_cannot_pass_the_channel_check(tmp_path):
    jira = CheckJira("cloud")

    def check(request):
        response = jira(request)
        page = response.json()
        for field in page.get("fields", []):
            if field["fieldId"] == "labels":
                field["operations"] = []
        return httpx.Response(response.status_code, json=page)

    outcome = send_test(check_config(tmp_path, "cloud"), mock_client(check), "hook")
    assert not outcome.ok and "labels" in outcome.error


def test_cannot_send_on_partial_search_or_warning(tmp_path):
    config = config_at(tmp_path)
    store = seed(config)
    requests = []

    def partial(request):
        requests.append(request)
        return httpx.Response(200, json={"issues": [], "errorMessages": [SECRET]})

    assert deliver(config, store, partial).failed
    assert len(requests) == 1 and SECRET not in rows(store)[0][3]


HOOK = '\n[watch.channels.other]\ntype = "webhook"\nurl = "https://hook.example.test/x"\n'


def test_unsure_ticket_saved_while_the_clock_was_ahead_can_be_retried(tmp_path):
    config = config_at(tmp_path)
    ahead = NOW + timedelta(days=400)
    store = seed(config)
    jira = Jira()
    jira.lost = True
    assert deliver(config, WatchStore(store.path, clock=lambda: ahead), jira, clock=lambda: ahead).failed
    later = NOW + timedelta(hours=1)
    fixed = WatchStore(store.path, clock=lambda: later)
    assert not deliver(config, fixed, jira, retry_ambiguous=True, clock=lambda: later).failed
    assert len(jira.posts) == 1 and rows(store)[0][1] == "sent"


@pytest.mark.parametrize("header,start", [
    ("99999999999", NOW), ("Fri, 01 Jan 2100 00:00:00 GMT", NOW), ("3600", NOW + timedelta(days=400))])
def test_odd_retry_after_or_wrong_clock_pauses_at_most_a_day(tmp_path, header, start):
    config = config_at(tmp_path)
    store = seed(config)
    limited = lambda request: httpx.Response(429, headers={"Retry-After": header})
    assert deliver(config, WatchStore(store.path, clock=lambda: start), limited, clock=lambda: start).failed
    later = NOW + timedelta(days=1, minutes=1)
    jira = Jira()
    assert not deliver(config, WatchStore(store.path, clock=lambda: later), jira, clock=lambda: later).failed
    assert len(jira.posts) == 1


def test_slow_jira_leaves_time_for_other_channels_and_never_cuts_off_a_create(tmp_path):
    config = config_at(tmp_path, CHANNEL + HOOK, RULE.replace('["hook"]', '["hook", "other"]'))
    store = seed(config, identifiers=tuple(f"CVE-2026-{n:04}" for n in range(1, 11)))
    jira = Jira()
    clock = [0.0]
    others = []

    def slow(request):
        if request.url.host == "hook.example.test":
            others.append(request)
            return httpx.Response(200)
        needed = 3.7
        allowed = request.extensions["timeout"]["read"]
        clock[0] += min(needed, allowed)
        response = jira(request)
        if allowed < needed:
            raise httpx.ReadTimeout("cut off")
        return response

    deliver(config, store, slow, monotonic=lambda: clock[0])
    assert len(others) == 1
    states = [state for channel, state, *_ in rows(store) if channel == "hook"]
    assert "ambiguous" not in states and states.count("sent") >= 5


def test_new_alert_does_not_wait_for_a_large_first_digest(tmp_path):
    config = config_at(tmp_path)
    seed(config, identifiers=tuple(f"CVE-2026-{n:04}" for n in range(1, 1012)), initial=True)
    later = lambda: NOW + timedelta(hours=1)
    store = WatchStore(config.watch.database, clock=later)
    store.upsert_nvd([WatchRecord(cve_id="CVE-2026-5000", status="published", description="New",
                                  cvss=(CVSSEntry("nvd", "nvd@nist.gov", "3.1", 9.1),))],
                     catalogs=config.watch.sources)
    store.evaluate_touched(config.watch.rules, catalogs=config.watch.sources, initial=False)
    jira = Jira()
    assert not deliver(config, store, jira, clock=later).failed
    assert jira.posts[0]["labels"] == ["cvebeacon-cve-2026-5000"]


def test_check_accepts_long_lists_of_allowed_values(tmp_path):
    jira = CheckJira("cloud")

    def check(request):
        response = jira(request)
        page = response.json()
        for field in page.get("fields", []):
            if field["fieldId"] == "priority":
                field["allowedValues"] = [{"id": str(n), "name": "Component " + "x" * 200} for n in range(2000)]
        return httpx.Response(response.status_code, json=page)

    outcome = send_test(check_config(tmp_path, "cloud"), mock_client(check), "hook")
    assert outcome.ok, outcome.error


def test_documented_server_page_without_total(tmp_path):
    # The 9.1 reference names the end of a page "last" and leaves "total" optional.
    jira = CheckJira("bearer")

    def check(request):
        response = jira(request)
        page = response.json()
        if "values" in page:
            end = int(request.url.params["startAt"]) + len(page["values"]) >= page.pop("total")
            page = {"values": page["values"], "size": len(page["values"]), "last": end,
                    "start": page.get("startAt", 0)}
        return httpx.Response(response.status_code, json=page)

    outcome = send_test(check_config(tmp_path, "bearer"), mock_client(check), "hook")
    assert outcome.ok, outcome.error


def test_unsure_ticket_of_a_disabled_channel_does_not_hold_back_another(tmp_path):
    second = CHANNEL.replace("channels.hook", "channels.old")
    rules = RULE + SECOND.replace('"hook"', '"old"')
    config = config_at(tmp_path, CHANNEL + second, rules)
    store = seed(config)
    jira = Jira()
    jira.lost = True
    assert deliver(config, store, jira, channel_names=["old"]).failed
    config = config_at(tmp_path, CHANNEL + second + "enabled = false\n", rules)
    later = lambda: NOW + timedelta(hours=1)
    deliver(config, WatchStore(store.path, clock=later), jira, clock=later)
    assert len(jira.posts) == 1
    assert [(row[0], row[1]) for row in rows(store)] == [("hook", "sent"), ("old", "ambiguous")]


@pytest.mark.parametrize("gone", [False, True])
def test_comment_follows_a_moved_ticket_and_a_deleted_one_holds_up_nothing(tmp_path, gone):
    config = config_at(tmp_path, CHANNEL + "comment_updates = true")
    ids = (CVE, "CVE-2026-0002")
    store = seed(config, identifiers=ids)
    jira = Jira()
    assert not deliver(config, store, jira).failed
    del jira.tickets[LABEL]  # moved to another project, relabelled or deleted
    comments = []

    def updates(request):
        if request.url.path.endswith("/comment"):
            if gone and "/OPS-1/" in request.url.path:
                return httpx.Response(404)
            if request.method == "GET":
                return httpx.Response(200, json={"comments": [], "total": 0})
            comments.append(request.url.path.split("/")[-2])
            return httpx.Response(201, json={"id": "7"})
        return jira(request)

    seed(config, identifiers=ids, status="rejected")
    result = deliver(config, store, updates).channels[0]
    assert comments == (["OPS-2"] if gone else ["OPS-1", "OPS-2"])
    assert result.failed == int(gone) and len(jira.posts) == 2
    if gone:
        assert "deleted" in result.error


def test_renamed_project_key_is_named(tmp_path):
    # Jira keeps answering for the old key, with tickets under the new one.
    config = config_at(tmp_path)
    store = seed(config)
    jira = Jira()
    jira.tickets[LABEL] = {"key": "SEC-7"}
    result = deliver(config, store, jira).channels[0]
    assert not jira.posts and "another project key" in result.error
    config = config_at(tmp_path, CHANNEL.replace("OPS", "SEC"))
    assert not deliver(config, store, jira, retry_failed=True).failed
    assert not jira.posts


def test_same_site_written_differently_is_one_destination(tmp_path):
    second = CHANNEL.replace("channels.hook", "channels.other").replace("jira.example.test", "JIRA.example.test:443")
    config = config_at(tmp_path, CHANNEL + second, RULE.replace('["hook"]', '["hook", "other"]'))
    store = seed(config)
    jira = Jira()
    jira.lag = True
    assert not deliver(config, store, jira).failed
    assert len(jira.posts) == 1


def test_text_stays_readable_and_free_of_markup(tmp_path):
    config = config_at(tmp_path)
    text = ("Foo_bar: use after free in C++ before 1.2 (i) via my_file.php or (/) see https://evil.test/a_b?c=1 "
            "\U0001f600 [x|https://evil.test] [~admin] {color:red}x{color} *b* !p.png! :) ;) -s- ??c?? a\\\\b")
    store = seed(config, description=text)
    jira = Jira()
    assert not deliver(config, store, jira).failed
    fields, = jira.posts
    assert fields["summary"].startswith(f"{CVE} Foo_bar: use after free in C++ before 1.2")
    body = fields["description"]
    assert "Foo_bar: use after free in C＋＋ before 1.2" in body and "my_file.php" in body
    for raw in ("(i)", "(/)", "://evil", "[x", "[~", "{color", "*b*", "!p.png!", ":)", ";)", "-s-", "??c", "\\\\"):
        assert raw not in body, raw
    assert f"https://nvd.nist.gov/vuln/detail/{CVE}" in body
