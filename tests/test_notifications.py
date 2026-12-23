from __future__ import annotations

import httpx
import pytest

from cvebeacon.config import AppConfig, EmailConfig, HttpConfig, InventoryConfig, TeamsConfig
from cvebeacon.errors import NotificationError
from cvebeacon.http import HttpClient
from cvebeacon.models import Applicability, Asset, Finding, QueryResult, Vulnerability
from cvebeacon.notifications import AlertItem, GraphMailNotifier, TeamsNotifier, configured_channels, render_text
from cvebeacon.state import StateStore
from cvebeacon import cli


ITEM = AlertItem(1, "asset-1", "CVE-2026-0001", "new", "affected", 9.8, True, False)


def test_teams_accepts_non_json_success_and_does_not_retry_post():
    requests = []
    def handler(request):
        requests.append(request)
        return httpx.Response(200, text="1")
    http = HttpClient(HttpConfig(retries=3), client=httpx.Client(transport=httpx.MockTransport(handler)))
    TeamsNotifier(http, "https://workflow.example.test/secret").send([ITEM])
    assert len(requests) == 1
    assert "CISA KEV" in requests[0].content.decode()


def test_teams_failure_is_not_automatically_retried():
    requests = []
    def handler(request):
        requests.append(request); return httpx.Response(503)
    http = HttpClient(HttpConfig(retries=3), client=httpx.Client(transport=httpx.MockTransport(handler)))
    with pytest.raises(NotificationError): TeamsNotifier(http, "https://workflow.example.test/secret").send([ITEM])
    assert len(requests) == 1


@pytest.mark.parametrize("body", ["", "accepted"])
def test_graph_token_then_mail_202(body):
    requests = []
    def handler(request):
        requests.append(request)
        if "oauth2" in str(request.url): return httpx.Response(200, json={"access_token": "token"})
        return httpx.Response(202, text=body)
    http = HttpClient(HttpConfig(retries=1), client=httpx.Client(transport=httpx.MockTransport(handler)))
    GraphMailNotifier(http, tenant_id="tenant", client_id="client", client_secret="secret", sender="sender@example.invalid", recipients=("recipient@example.invalid",)).send([ITEM])
    assert len(requests) == 2
    assert requests[1].headers["Authorization"] == "Bearer token"


def test_render_is_consolidated():
    text = render_text([ITEM, ITEM])
    assert "2 material" in text and text.count("CVE-2026-0001") == 2


def test_non_cve_notification_preserves_group_labels():
    from dataclasses import replace
    item = replace(ITEM, cve_id="DSA-2099-1", category="library", system_id="example-system", ecosystem="Debian:11")
    text = render_text([item])
    assert all(value in text for value in ("DSA-2099-1", "category=library", "system_id=example-system", "ecosystem=Debian:11"))


def test_transport_errors_do_not_expose_webhook_secret():
    def handler(request): raise httpx.ConnectError("connection refused", request=request)
    http = HttpClient(HttpConfig(retries=0), client=httpx.Client(transport=httpx.MockTransport(handler)))
    with pytest.raises(NotificationError) as error:
        TeamsNotifier(http, "https://workflow.example.test/very-secret-token").send([ITEM])
    assert "very-secret-token" not in str(error.value)


@pytest.mark.parametrize("teams,email,expected", [(False, False, ()), (True, False, ("teams",)), (False, True, ("email",)), (True, True, ("teams", "email"))])
def test_notification_channel_matrix(tmp_path, teams, email, expected):
    config = AppConfig(tmp_path / "c.toml", InventoryConfig(tmp_path / "i.csv"), tmp_path / "s.db", tmp_path, teams=TeamsConfig(enabled=teams), email=EmailConfig(enabled=email))
    assert configured_channels(config) == expected


def test_delivery_is_accepted_only_after_remote_acceptance(tmp_path, monkeypatch):
    config = AppConfig(tmp_path / "c.toml", InventoryConfig(tmp_path / "i.csv"), tmp_path / "state.db", tmp_path, teams=TeamsConfig(enabled=True))
    asset = Asset("a", "Any", "Product", "1")
    finding = Finding(asset, Vulnerability("CVE-2026-0001"), Applicability.AFFECTED, "high", "exact")
    store = StateStore(config.database_path)
    _, event_ids = store.record_scan([QueryResult(asset, (finding,), ())], channels=("teams",))
    monkeypatch.setenv(config.teams.webhook_env, "https://workflow.example.test/secret")
    monkeypatch.setattr(TeamsNotifier, "send", lambda self, items: (_ for _ in ()).throw(NotificationError("offline")))
    with pytest.raises(NotificationError): cli._notify_pending(config, store, object(), "teams")
    assert [row["event_id"] for row in store.pending_events("teams")] == event_ids
    monkeypatch.setattr(TeamsNotifier, "send", lambda self, items: None)
    assert cli._notify_pending(config, store, object(), "teams") == 1
    assert store.pending_events("teams") == []


def version_result(asset, count):
    from cvebeacon.applicability import VERSION_UNKNOWN_REASON
    return QueryResult(asset, tuple(
        Finding(asset, Vulnerability(
            f"CVE-2026-{index:04d}", cvss_score=float(index % 10),
            cisa_kev=index in (1, 2, 3, 4), eu_kev=index in (1, 5),
            vulncheck_kev=index == 8, shodan_cvedb_kev=index == 9,
        ), Applicability.NEEDS_REVIEW, "limited", VERSION_UNKNOWN_REASON)
        for index in range(1, count + 1)
    ), ())


def test_version_summaries_distinct_clients_kev_ranking_and_other_reasons(tmp_path):
    from dataclasses import replace
    from cvebeacon.notifications import alert_items

    store = StateStore(tmp_path / "s.db")
    asset = Asset("a", "Acme", "Widget", client="Example")
    reviews = version_result(asset, 1234)
    other = replace(reviews.findings[0], reason="conflicting evidence",
                    vulnerability=Vulnerability("CVE-2026-8000"))
    exact = replace(asset, asset_id="exact", version="1.0")
    confirmed = replace(other, asset=exact, applicability=Applicability.AFFECTED,
                        vulnerability=Vulnerability("CVE-2026-9000"))
    store.record_scan([
        replace(reviews, findings=(*reviews.findings, other)),
        QueryResult(exact, (confirmed,), ()),
        version_result(replace(asset, asset_id="b", client="EXAMPLE"), 5),
        version_result(replace(asset, asset_id="c", client=""), 1),
        version_result(replace(asset, asset_id="d", product="Other"), 1),
    ], channels=("teams",))
    rows = store.pending_events("teams")
    text = render_text(alert_items(rows))
    assert "1243 material" in text
    assert text.index("9000") < text.index("no version") < text.index("8000")
    assert text.count("no version") == 3 and "No client" in text and "Other" in text
    line = next(line for line in text.splitlines() if "1,234 possible CVEs" in line)
    assert "Example" in line and "5 known exploited" in line
    assert line.endswith("CVE-2026-0005, CVE-2026-0004, CVE-2026-0003")
    assert "6 known exploited" in render_text(alert_items(rows, vulncheck=True))
    assert "7 known exploited" in render_text(alert_items(rows, vulncheck=True, cvedb=True))


@pytest.mark.parametrize("channel,limit", [("teams", 50), ("email", 100)])
def test_version_delivery_tracks_parts_and_new_events(tmp_path, monkeypatch, channel, limit):
    config = AppConfig(tmp_path / "c.toml", InventoryConfig(tmp_path / "i.csv"), tmp_path / "s.db",
                       tmp_path, email=EmailConfig(sender="a@example.com", recipients=("b@example.com",)))
    store = StateStore(config.database_path)
    for name in (config.email.tenant_id_env, config.email.client_id_env, config.email.client_secret_env):
        monkeypatch.setenv(name, "test")
    monkeypatch.setenv(config.teams.webhook_env, "https://example.com/test")
    asset = Asset("a", "Acme", "Widget")
    review = version_result(asset, 101)
    exact = Asset("b", "Acme", "Other", "1")
    confirmed = QueryResult(exact, tuple(
        Finding(exact, Vulnerability(f"CVE-2025-{i:04d}"), Applicability.AFFECTED, "high", "exact")
        for i in range(1, limit + 1)
    ), ())
    _, ids = store.record_scan([review, confirmed], channels=(channel,))
    calls = []

    def send(self, items):
        calls.append(render_text(items))
        if len(calls) == 2:
            raise NotificationError("offline")

    monkeypatch.setattr(TeamsNotifier if channel == "teams" else GraphMailNotifier, "send", send)
    with pytest.raises(NotificationError):
        cli._notify_pending(config, store, object(), channel)
    assert calls[0].count(", affected") == limit and "Widget" not in calls[0]
    assert "101 possible CVEs" in calls[1]
    pending = store.pending_events(channel)
    assert [row["event_id"] for row in pending] == ids[:101]
    assert all(row["state"] == "failed" and row["attempts"] == 1 for row in pending)
    assert cli._notify_pending(config, store, object(), channel) == 101
    assert calls[2] == calls[1] and not store.pending_events(channel)
    store.record_scan([version_result(asset, 102), confirmed], channels=(channel,))
    assert cli._notify_pending(config, store, object(), channel) == 1
    assert "1 possible CVE," in calls[-1] and "CVE-2026-0102" in calls[-1]
    assert "CVE-2026-0005" not in calls[-1]


def test_teams_respects_encoded_size_and_leaves_unsent_parts_pending(tmp_path, monkeypatch):
    config = AppConfig(tmp_path / "c.toml", InventoryConfig(tmp_path / "i.csv"), tmp_path / "s.db", tmp_path)
    store = StateStore(config.database_path)
    monkeypatch.setenv(config.teams.webhook_env, "https://example.com/test")
    asset = Asset("a", "Acme", "Other", "1", category="界" * 250)
    store.record_scan([QueryResult(asset, tuple(
        Finding(asset, Vulnerability(f"CVE-2025-{i:04d}"), Applicability.AFFECTED, "high", "exact")
        for i in range(1, 81)
    ), ())], channels=("teams",))
    calls = []

    def handler(request):
        calls.append(request.content)
        return httpx.Response(503)

    http = HttpClient(HttpConfig(), client=httpx.Client(transport=httpx.MockTransport(handler)))
    with pytest.raises(NotificationError):
        cli._notify_pending(config, store, http, "teams")
    assert len(calls) == 1 and len(calls[0]) <= 24000
    assert {row["state"] for row in store.pending_events("teams")} == {"failed", "pending"}


def test_disabled_discovery_only_event_stays_unreported(tmp_path, monkeypatch):
    from dataclasses import replace
    from cvebeacon.optional_sources import CVEDB_ONLY_REASON

    config = AppConfig(tmp_path / "c.toml", InventoryConfig(tmp_path / "i.csv"), tmp_path / "s.db", tmp_path)
    store = StateStore(config.database_path)
    asset = Asset("a", "Acme", "Widget")
    review = version_result(asset, 1)
    hidden = replace(review.findings[0], reason=CVEDB_ONLY_REASON, vulnerability=Vulnerability("CVE-2026-8000"))
    _, ids = store.record_scan([replace(review, findings=(*review.findings, hidden))], channels=("teams",))
    monkeypatch.setenv(config.teams.webhook_env, "https://example.com/test")
    sent = []
    monkeypatch.setattr(TeamsNotifier, "send", lambda self, items: sent.append(render_text(items)))
    assert cli._notify_pending(config, store, object(), "teams") == 1
    assert "8000" not in sent[0] and [row["event_id"] for row in store.pending_events("teams")] == ids[1:]


def test_three_products_send_six_thousand_events_in_one_card(tmp_path, monkeypatch):
    import json

    config = AppConfig(tmp_path / "c.toml", InventoryConfig(tmp_path / "i.csv"), tmp_path / "s.db", tmp_path)
    store = StateStore(config.database_path)
    monkeypatch.setenv(config.teams.webhook_env, "https://example.com/test")
    results = [version_result(Asset(name, "Acme", name), 2000) for name in ("One", "Two", "Three")]
    store.record_scan(results, channels=("teams",))
    calls = []

    def handler(request):
        calls.append(json.loads(request.content)["attachments"][0]["content"]["body"][1]["text"])
        return httpx.Response(200, text="1")

    http = HttpClient(HttpConfig(), client=httpx.Client(transport=httpx.MockTransport(handler)))
    assert cli._notify_pending(config, store, http, "teams") == 6000
    assert len(calls) == 1 and calls[0].count("2,000 possible CVEs, 5 known exploited") == 3
    assert not store.pending_events("teams") and len(store.history(limit=10000)) == 6000


@pytest.mark.parametrize("channel,limit", [("teams", 50), ("email", 100)])
def test_five_messages_reserve_groups_and_acknowledge_omissions_only_on_success(tmp_path, monkeypatch, channel, limit):
    from dataclasses import replace
    import json

    config = AppConfig(tmp_path / "c.toml", InventoryConfig(tmp_path / "i.csv"), tmp_path / "s.db",
                       tmp_path, email=EmailConfig(sender="a@example.com", recipients=("b@example.com",)))
    store = StateStore(config.database_path)
    for name in (config.email.tenant_id_env, config.email.client_id_env, config.email.client_secret_env):
        monkeypatch.setenv(name, "test")
    monkeypatch.setenv(config.teams.webhook_env, "https://example.com/test")
    asset = Asset("a", "Acme", "Exact", "1")
    findings = tuple(Finding(asset, Vulnerability(
        f"CVE-2025-{i:04d}", cisa_kev=i == 4998, eu_kev=i == 4999,
        cvss_score={4998: 2, 4999: 7, 5000: 10}.get(i, 1),
    ), Applicability.AFFECTED, "high", "exact") for i in range(1, 5001))
    other = tuple(Finding(asset, Vulnerability(f"CVE-2024-{i:04d}"), Applicability.NEEDS_REVIEW,
                          "limited", "conflict") for i in range(1, 4))
    groups = []
    for i in range(21):
        group = version_result(Asset(f"p{i}", "Acme", f"Product-{i:02d}"), 2)
        if i != 20:
            group = replace(group, findings=tuple(replace(f, vulnerability=Vulnerability(f.vulnerability.cve_id))
                                                  for f in group.findings))
        groups.append(group)
    _, ids = store.record_scan([*groups, QueryResult(asset, (*other, *findings), ())], channels=(channel,))
    calls = []

    def handler(request):
        if "oauth2" in str(request.url):
            return httpx.Response(200, json={"access_token": "test"})
        body = json.loads(request.content)
        calls.append(body["attachments"][0]["content"]["body"][1]["text"] if channel == "teams"
                     else body["message"]["body"]["content"])
        return httpx.Response(503 if len(calls) == 5 else 202)

    http = HttpClient(HttpConfig(), client=httpx.Client(transport=httpx.MockTransport(handler)))
    with pytest.raises(NotificationError):
        cli._notify_pending(config, store, http, channel)
    assert len(calls) == 5
    assert calls[0].index("4999") < calls[0].index("4998") < calls[0].index("5000") < calls[0].index("0001")
    assert all(text.count(", affected") == limit and "omitted" not in text for text in calls[:4])
    last = calls[4]
    assert last.count("no version") == 20
    assert last.index(", affected") < last.index("Product-20") < last.index("Product-00") < last.index("CVE-2024-")
    shown = sum(text.count(", affected") for text in calls)
    assert f"{5000 - shown} confirmed" in last and "4 other" in last
    assert "omitted from this message" in last
    pending = store.pending_events(channel)
    assert len(pending) == len(ids) - 4 * limit
    assert all(row["state"] == "failed" and row["attempts"] == 1 for row in pending)
    assert cli._notify_pending(config, store, http, channel) == len(pending)
    assert len(calls) == 10 and "omitted from this message" in calls[-1]
    assert not store.pending_events(channel)


def test_oversized_unicode_line_keeps_cve_and_later_items(tmp_path, monkeypatch):
    import json

    config = AppConfig(tmp_path / "c.toml", InventoryConfig(tmp_path / "i.csv"), tmp_path / "s.db", tmp_path)
    store = StateStore(config.database_path)
    monkeypatch.setenv(config.teams.webhook_env, "https://example.com/test")
    huge = "界🌏" * 5000
    asset = Asset(huge, "Acme", "Exact", "1", category=huge)
    finding = Finding(asset, Vulnerability("CVE-2025-1234"), Applicability.AFFECTED, "high", "exact")
    store.record_scan([QueryResult(asset, (finding,), ()), version_result(Asset("b", "Acme", "Another"), 2)],
                      channels=("teams",))
    calls = []

    def handler(request):
        assert len(request.content) <= 24000
        calls.append(json.loads(request.content)["attachments"][0]["content"]["body"][1]["text"])
        return httpx.Response(202)

    http = HttpClient(HttpConfig(), client=httpx.Client(transport=httpx.MockTransport(handler)))
    assert cli._notify_pending(config, store, http, "teams") == 3
    text = "\n".join(calls)
    assert "CVE-2025-1234" in text and "界🌏" in text and "…" in text and "�" not in text
    assert "2 possible CVEs, 2 known exploited" in text
    assert not store.pending_events("teams")


def test_only_hidden_pending_rows_scan_succeeds_without_sending(tmp_path, monkeypatch):
    from cvebeacon.optional_sources import CVEDB_ONLY_REASON

    config = tmp_path / "config.toml"
    config.write_text("[inventory]\npath='inventory.csv'\n[state]\ndatabase='state.db'\n"
                      "[notifications.teams]\nenabled=true\n", encoding="utf-8", newline="\n")
    (tmp_path / "inventory.csv").write_text("asset_id,vendor,product,version\na,Acme,Widget,1\n",
                                           encoding="utf-8", newline="\n")
    store = StateStore(tmp_path / "state.db")
    asset = Asset("a", "Acme", "Widget", "1")
    hidden = Finding(asset, Vulnerability("CVE-2025-1234"), Applicability.NEEDS_REVIEW, "limited", CVEDB_ONLY_REASON)
    store.record_scan([QueryResult(asset, (hidden,), ())], channels=("teams",))
    monkeypatch.setattr(cli, "_run_query", lambda *args, **kwargs: [QueryResult(asset, (), ())])
    monkeypatch.setattr(TeamsNotifier, "send", lambda *args: pytest.fail("hidden alert sent"))
    assert cli.main(["--config", str(config), "scan"]) == 0
    assert [row["attempts"] for row in store.pending_events("teams")] == [0]


def test_confirmed_backlog_stops_at_five_and_keeps_all_event_ids():
    from dataclasses import replace
    from cvebeacon.notifications import message_batches

    items = [replace(ITEM, event_id=i) for i in range(1, 5001)]
    parts = list(message_batches(items, "teams"))
    assert len(parts) == 5
    assert [i for part in parts for item in part for i in item.event_ids] == list(range(1, 5001))
    text = render_text(parts[-1], max_items=50)
    assert text.count("CVE-2026-0001") == 50
    assert "4750 confirmed" in text and "0 other" in text


def test_last_card_reservation_fits_long_unicode_summaries_and_review():
    import json
    from dataclasses import replace
    from cvebeacon.alert_groups import VersionSummary
    from cvebeacon.notifications import GroupedAlert, message_batches

    items = [replace(ITEM, event_id=i) for i in range(1, 252)]
    for i in range(20):
        summary = VersionSummary(f"{i:02d}" + "🌏" * 100, "🌏" * 115)
        summary.add("CVE-2025-1234", {"cisa_kev": True})
        items.append(GroupedAlert(summary, [300 + i]))
    big = "🌏" * 256
    items.append(replace(ITEM, event_id=400, applicability="needs_review", asset_id=big,
                         category=big, system_id=big, ecosystem=big))
    parts = list(message_batches(items, "teams"))
    text = render_text(parts[-1], max_items=50)
    assert len(parts) == 5 and text.count("1 possible CVE, 1 known exploited") == 20
    assert "needs_review" in text and ", affected" in text
    assert len(json.dumps(text, ensure_ascii=False).encode("utf-8")) <= 23_500


def test_long_advisory_labels_remain_distinct_in_a_summary(tmp_path):
    from cvebeacon.applicability import VERSION_UNKNOWN_REASON
    from cvebeacon.notifications import alert_items

    store = StateStore(tmp_path / "s.db")
    asset = Asset("a", "Acme", "Widget")
    findings = tuple(Finding(asset, Vulnerability(advisory_id="ADV-" + "界" * 8000 + str(i)),
                             Applicability.NEEDS_REVIEW, "limited", VERSION_UNKNOWN_REASON)
                     for i in range(2))
    store.record_scan([QueryResult(asset, findings, ())], channels=("teams",))
    text = render_text(alert_items(store.pending_events("teams")))
    assert "2 possible advisories" in text and "…" in text
    assert len(text.encode("utf-8")) < 1000


def test_teams_escapes_all_labels_and_keeps_plain_text_for_email():
    import json
    from dataclasses import replace
    from cvebeacon.alert_groups import VersionSummary
    from cvebeacon.notifications import GroupedAlert

    summary = VersionSummary.from_asset({"vendor": "<vendor>", "product": "**app**", "client": "[client](link)"})
    summary.add("<adv>", {})
    items = [replace(ITEM, asset_id="[asset](link)", category="**cat**", system_id="<at>",
                     ecosystem="a&b", cve_id="<id>"), GroupedAlert(summary, [2])]
    requests = []

    def handler(request):
        requests.append(json.loads(request.content))
        return httpx.Response(202)

    http = HttpClient(HttpConfig(), client=httpx.Client(transport=httpx.MockTransport(handler)))
    TeamsNotifier(http, "https://example.com/test").send(items)
    text = requests[0]["attachments"][0]["content"]["body"][1]["text"]
    for label in (r"\[asset\](link)", r"\*\*cat\*\*", "&lt;at&gt;", "a&amp;b", "&lt;id&gt;",
                  "&lt;vendor&gt;", r"\*\*app\*\*", r"\[client\](link)", "&lt;adv&gt;"):
        assert label in text
    assert "[asset](link): <id>" in render_text(items)
    assert "[client](link) · <vendor> / **app**" in render_text(items)


def test_teams_budget_includes_escaped_values_in_reserved_lines():
    from dataclasses import replace
    from cvebeacon.alert_groups import VersionSummary
    from cvebeacon.notifications import GroupedAlert, message_batches

    huge = '"' * 160
    item = replace(ITEM, asset_id=huge, cve_id=huge, category=huge, system_id=huge, ecosystem=huge)
    items = [replace(item, event_id=i) for i in range(100)]
    for i in range(20):
        summary = VersionSummary(huge, huge)
        for j in range(3):
            summary.add(huge + str(j), {})
        items.append(GroupedAlert(summary, [100 + i]))
    items.append(replace(item, event_id=120, applicability="needs_review"))
    requests = []

    def handler(request):
        requests.append(request.content)
        return httpx.Response(202)

    http = HttpClient(HttpConfig(), client=httpx.Client(transport=httpx.MockTransport(handler)))
    notifier = TeamsNotifier(http, "https://example.com/test")
    for part in message_batches(items, "teams"):
        notifier.send(part)
    assert len(requests) == 5 and max(map(len, requests)) <= 24_000
    assert requests[-1].count(b"no version") == 20 and b", affected" in requests[-1]
    assert b"needs\\\\_review" in requests[-1] and b"&quot;" in requests[-1]


def test_last_batch_stops_unreserved_lines_when_confirmed_does_not_fit():
    from dataclasses import replace
    from cvebeacon.notifications import Omitted, _last_batch

    large = replace(ITEM, asset_id="🌏" * 160)
    small = replace(ITEM, event_id=2, cisa_kev=False)
    review = replace(ITEM, event_id=3, applicability="coverage_unknown")
    other = replace(review, event_id=4, applicability="not_affected")
    batch = _last_batch([large, small, review, other], 50, 500)
    assert batch == [review, Omitted(2, [1, 2, 4])]
    assert "2 confirmed, 1 other" in render_text(batch)


def test_version_product_preserves_qualified_identity_and_labels():
    from dataclasses import asdict
    from cvebeacon.alert_groups import VersionSummary, version_product
    from cvebeacon.identity import normalize_asset

    packages = [asdict(normalize_asset(Asset("a", purl="pkg:" + value))) for value in (
        "docker/nginx", "oci/nginx", "pypi/widget?repo=a", "pypi/widget?repo=b",
        "pypi/widget#one", "pypi/widget#two",
    )]
    assert len({version_product(asset) for asset in packages}) == len(packages)
    assert VersionSummary.from_asset(packages[0]).product == "docker / nginx"
    assert version_product(dict(packages[2], purl="pkg:pypi/widget@latest?repo=a")) == version_product(packages[2])


@pytest.mark.parametrize("first,second", [
    ({"purl": "pkg:pypi/foo-bar", "vendor": "Acme"}, {"purl": "pkg:pypi/foo-bar"}),
    ({"purl": "pkg:pypi/foo-bar", "product": "Foo_Bar"}, {"purl": "pkg:pypi/foo-bar"}),
    ({"purl": "pkg:nuget/Example.Lib"}, {"purl": "pkg:nuget/example.lib@unknown"}),
    ({"ecosystem": "PyPI", "product": "Foo_Bar", "vendor": "Acme"}, {"ecosystem": "PyPI", "product": "foo-bar"}),
    ({"ecosystem": "NuGet", "product": "Example.Lib"}, {"ecosystem": "NuGet", "product": "example.lib"}),
])
def test_version_product_uses_package_identity_without_optional_labels(first, second):
    from dataclasses import asdict
    from cvebeacon.alert_groups import version_product
    from cvebeacon.identity import normalize_asset

    a, b = [asdict(normalize_asset(Asset("a", client="Alpha", **fields))) for fields in (first, second)]
    key = version_product(a)
    assert key is not None and key == version_product(b)
    assert key != version_product(dict(b, client="Beta"))
    assert key != version_product(dict(b, repository="https://example.com/other"))


def test_version_product_can_use_a_purl_without_a_product_label():
    from cvebeacon.alert_groups import VersionSummary, version_product

    asset = {"purl": "pkg:pypi/foo-bar", "client": "Alpha"}
    assert version_product(asset) == version_product(dict(asset, ecosystem="PyPI", product="Foo_Bar"))
    assert "foo-bar" in VersionSummary.from_asset(asset).product


def test_version_product_preserves_npm_case():
    from cvebeacon.alert_groups import version_product

    assert version_product({"product": "Foo", "purl": "pkg:npm/Foo"}) != version_product(
        {"product": "Foo", "purl": "pkg:npm/foo"})


def test_version_product_separates_cpe_parts_and_editions_but_ignores_updates():
    from dataclasses import asdict
    from cvebeacon.alert_groups import VersionSummary, version_product
    from cvebeacon.identity import normalize_asset

    products = [asdict(normalize_asset(Asset("a", cpe=f"cpe:2.3:{part}:acme:widget:*:*:{edition}:*:*:*:*:*")))
                for part, edition in (("a", "enterprise"), ("a", "community"), ("o", "community"))]
    assert len({version_product(asset) for asset in [*products, {"vendor": "acme", "product": "widget"}]}) == 4
    assert "enterprise" in VersionSummary.from_asset(products[0]).product
    updated = dict(products[0], cpe="cpe:2.3:a:acme:widget:latest:patch:enterprise:*:*:*:*:*")
    assert version_product(updated) == version_product(products[0])


def test_version_summary_validates_fallback_identifier():
    from cvebeacon.alert_groups import VersionSummary

    with pytest.raises(ValueError, match="identifier"):
        VersionSummary("App", "").add("", {"cve_id": "x" * 1025})


def test_version_review_trims_client_for_grouping_and_display():
    from cvebeacon.alert_groups import VersionSummary, version_product

    asset = {"product": "Widget", "client": "  "}
    assert version_product(asset) == version_product({"product": "Widget"})
    assert VersionSummary.from_asset(asset).text().startswith("No client ·")
    assert VersionSummary.from_asset(dict(asset, client=" Acme ")).client == "Acme"


@pytest.mark.parametrize("reason,applicability", [("saved", Applicability.AFFECTED),
                                                 ("unknown", Applicability.NEEDS_REVIEW)])
def test_equivalent_blank_npm_alerts_keep_every_event(tmp_path, reason, applicability):
    from cvebeacon.applicability import VERSION_UNKNOWN_REASON
    from cvebeacon.notifications import GroupedAlert, alert_items

    store = StateStore(tmp_path / "events.db")
    results = []
    for i, purl in enumerate(("pkg:npm/%40team/widget", "", "pkg:npm/%40team/widget?repo=private")):
        asset = Asset(str(i), product="@team/widget", client="Acme", system_id=f"{i}.test",
                      purl=purl, ecosystem="npm")
        vuln = Vulnerability(None, advisory_id="GHSA-2345-6789-cfgh")
        finding = Finding(asset, vuln, applicability, "low", VERSION_UNKNOWN_REASON if reason == "unknown" else reason)
        results.append(QueryResult(asset, (finding,), ()))
    _, ids = store.record_scan(results, channels=("teams",))
    groups = alert_items(store.pending_events("teams"))
    assert len(groups) == 2 and all(isinstance(group, GroupedAlert) for group in groups)
    assert groups[0].event_ids == ids[:2] and groups[1].event_ids == ids[2:]
    assert "1 possible advisory" in groups[0].summary.text()


@pytest.mark.parametrize("fields", [{"purl": "pkg:npm/widget@1.2"},
                                    {"cpe": "cpe:2.3:a:acme:widget:4.2:*:*:*:*:*:*:*"},
                                    {"repository": "https://example.com/widget", "commit": "a" * 40}])
def test_exact_embedded_or_commit_identity_is_not_a_blank_summary(fields):
    from cvebeacon.alert_groups import version_product

    assert version_product({"product": "widget", **fields}) is None
