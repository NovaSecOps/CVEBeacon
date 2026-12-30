"""A work-list decision must never change monitoring evidence."""

from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from html import unescape
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tarfile
from time import perf_counter
from zipfile import ZipFile

import pytest

from cvebeacon import backup, cli, dashboard, dashboard_setup, tech_report
from cvebeacon.models import Applicability as A, HealthStatus, utc_now
from cvebeacon.notifications import alert_items, render_text
from cvebeacon.private_storage import private_directory
from cvebeacon.reporting import write_json, write_xlsx
from cvebeacon.state import StateStore
from cvebeacon.stix import export_stix
from cvebeacon.web_assets import client_key
from cvebeacon.watch.store import WatchStore
from cvebeacon.watch.users import BOOTSTRAP, UserStore
from test_dashboard import dump, post, result, setup
from test_dashboard_accounts import PASSWORD, accounts, csrf, login

URL = "/findings/decision"
ASSET = "/asset?asset_id=a"
NOTE = "Private <evidence> reference"
CVE = "CVE-2026-1234"


@pytest.fixture(autouse=True)
def no_scheduler(monkeypatch):
    monkeypatch.setattr(dashboard_setup, "schedule_scan_state", lambda config: "none")


def observation(**changes):
    source = result()
    item = source.findings[0]
    asset = replace(item.asset, client="Example")
    vuln = replace(item.vulnerability, cisa_kev=False, eu_kev=False)
    return replace(source, asset=asset, findings=(
        replace(item, asset=asset, vulnerability=replace(vuln, **changes)),))


def inventory(config, version="1", client="Example", system=""):
    config.inventory.path.write_text(
        f"asset_id,vendor,product,version,client,system_id\na,Acme,Widget,{version},{client},{system}\n",
        encoding="utf-8", newline="\n")


@pytest.fixture
def ready(accounts):
    config, users, app, client = accounts
    inventory(config)
    store = StateStore(config.database_path)
    store.record_scan([observation()], channels=("teams",))
    login(client, "admin")
    yield config, store, users, client
    app.extensions["dashboard_jobs"].shutdown()


def form(page, action="preview"):
    assert page.status_code == 200
    forms = re.findall(r'<form\b[^>]*>(.*?)</form>', page.text, re.S)
    matches = [f for f in forms if f'name="action" value="{action}"' in f]
    assert matches, f"Missing {action} form"
    return {key: unescape(value) for key, value in
            re.findall(r'<input [^>]*name="(\w+)" value="([^"]*)"', matches[0])}


def detail(client, page=None):
    page = page or client.get("/findings")
    link = re.search(r'href="([^"]+)">(?:Dismiss(?:al)?|Decision details)</a>', page.text)
    assert link
    return client.get(unescape(link[1]))


def request_data(client, **changes):
    data = form(detail(client))
    data.update(reason="Feature unused", note=NOTE)
    data.update(changes)
    return data


def preview(client, **changes):
    return client.post(URL, data=request_data(client, **changes))


def dismiss(client, **changes):
    data = form(preview(client, **changes), "confirm")
    response = client.post(URL, data=data)
    assert response.status_code == 303 and "Private" not in response.location
    return data


def day(days):
    return (utc_now().date() + timedelta(days=days)).isoformat()


def active(client):
    return "Dismissed by admin" in client.get("/findings?work=dismissed").text


@pytest.fixture
def scan_clock(monkeypatch):
    class Clock(datetime):
        instant = utc_now()

        @classmethod
        def now(cls, tz):
            return cls.instant

    monkeypatch.setattr(dashboard, "datetime", Clock)
    monkeypatch.setattr("cvebeacon.state._timestamp", lambda: Clock.instant.isoformat())
    monkeypatch.setattr("test_dashboard.utc_now", lambda: Clock.instant)
    return Clock


def test_saved_finding_keeps_the_existing_dismissal(ready):
    config, store, _, _ = ready
    client = signed_in(replace(config, sources=replace(config.sources, cisa_kev_enabled=True)))
    answer = catalog_result("cisa_kev")
    run, _ = store.record_scan([answer])
    results = client.application.extensions["import_results"]
    sid = client.get_cookie(dashboard.ACCOUNT_COOKIE).value
    token = results.save(sid, "Example", "saved", [answer.asset])
    results.attach(sid, token, 1, run)
    scopes = ({"scan_client": "Example"}, {"successful": "yes", "exact_cve": CVE}, {"import_job": 1})
    dismiss(client)
    for scope in scopes:
        opened = client.get("/findings", query_string=dict(scope, scan_run=run, work="open"))
        link = unescape(re.search(r'href="([^"]+)">Show [^<]*dismissed', opened.text)[1])
        assert f"scan_run={run}" in link and all(f"{key}={value}" in link for key, value in scope.items())
        page = client.get(link)
        assert page.status_code == 200 and "Dismissed by admin" in page.text
    reopen = form(detail(client), "reopen")
    assert client.post(URL, data={**reopen, "note": "Feature enabled"}).status_code == 303
    for scope in scopes:
        page = client.get("/findings", query_string=dict(scope, scan_run=run, work="open"))
        assert page.status_code == 200 and "Reopened manually" in page.text
    dismiss(client)

    # A previous negative answer is not fresh evidence after a list is disabled.
    run, _ = store.record_scan([catalog_result("cisa_kev", HealthStatus.DISABLED)])
    page = client.get("/findings", query_string=dict(scan_client="Example", scan_run=run))
    assert "No answer from CISA KEV" in page.text and "Dismissed by admin" not in page.text


def test_saved_decision_survives_unrelated_partial_scan(ready):
    config, store, _, _ = ready
    client = signed_in(replace(config, sources=replace(config.sources, cisa_kev_enabled=True)))
    answer = catalog_result("cisa_kev")
    run, _ = store.record_scan([answer])
    dismiss(client)
    other = replace(answer.asset, asset_id="b")
    store.record_scan([replace(answer, asset=other, findings=())], inventory_incomplete=True)
    assert active(client)
    scope = dict(scan_client="Example", scan_run=run)
    page = client.get("/findings", query_string=dict(scope, work="dismissed"))
    assert page.status_code == 200 and "Dismissed by admin" in page.text
    assert "Check latest finding" in page.text
    assert "Dismissed by admin" not in client.get("/findings", query_string=dict(scope, work="open")).text
    reopen = form(detail(client), "reopen")
    assert client.post(URL, data={**reopen, "note": "Feature enabled"}).status_code == 303
    page = client.get("/findings", query_string=dict(scope, work="open"))
    assert "Reopened manually" in page.text and "Check latest finding" in page.text


@pytest.mark.parametrize("enabled", [False, True])
def test_saved_work_uses_the_current_decision_after_repeat_observation(ready, scan_clock, enabled):
    config, store, _, _ = ready
    client = signed_in(replace(config, sources=replace(config.sources, cisa_kev_enabled=enabled)))
    answer = catalog_result("cisa_kev")
    run, _ = store.record_scan([answer])
    dismiss(client)
    scan_clock.instant += timedelta(minutes=1)
    store.record_scan([answer], inventory_incomplete=True)
    assert active(client)
    scope = dict(scan_client="Example", scan_run=run)
    page = client.get("/findings", query_string=dict(scope, work="dismissed"))
    assert page.status_code == 200 and "Dismissed by admin" in page.text
    assert "Check latest finding" in page.text
    assert CVE not in client.get("/findings", query_string=dict(scope, work="open")).text
    updated = catalog_result("cisa_kev")
    item = updated.findings[0]
    risk = replace(item.vulnerability, cisa_kev=True)
    store.record_scan([replace(updated, findings=(replace(item, vulnerability=risk),))], inventory_incomplete=True)
    assert not active(client)
    page = client.get("/findings", query_string=dict(scope, work="open"))
    assert CVE in page.text and "Dismissal ended" in page.text
    assert "CISA: Not listed" in page.text  # The evidence remains the saved answer.


def test_saved_finding_keeps_the_scanned_system_after_a_move(ready):
    config, store, _, client = ready
    original = observation()
    asset = replace(original.asset, system_id="desk-before")
    run, _ = store.record_scan([replace(original, asset=asset, findings=(
        replace(original.findings[0], asset=asset),))])
    inventory(config, system="desk-after")
    page = client.get("/findings", query_string=dict(scan_client="Example", scan_run=run))
    assert page.status_code == 200
    heading = page.text.split('class="finding-asset-head"', 1)[1].split("</header>", 1)[0]
    assert "desk-before" in heading and "desk-after" not in heading
    assert "Historical observation" in page.text and "View current asset" in page.text


def test_saved_review_does_not_borrow_a_newer_answer_on_a_tied_clock(ready, scan_clock):
    config, store, _, _ = ready
    client = signed_in(replace(config, sources=replace(config.sources, cisa_kev_enabled=True)))
    answer = catalog_result("cisa_kev")
    run, _ = store.record_scan([answer])
    dismiss(client)
    store.record_scan([catalog_result("cisa_kev", HealthStatus.DISABLED)], inventory_incomplete=True)
    page = client.get("/findings", query_string=dict(scan_client="Example", scan_run=run, work="open"))
    assert page.status_code == 200 and "Cannot verify the dismissal" in page.text
    assert "Dismissed by admin" not in page.text


def test_decision_from_exact_findings_with_a_long_asset_id(ready):
    config, store, _, client = ready
    answer = observation()
    asset = replace(answer.asset, asset_id="a" * 8192)
    config.inventory.path.write_text("asset_id,vendor,product,version,client\n"
                                     f"{asset.asset_id},Acme,Widget,1,Example\n", encoding="utf-8")
    store.record_scan([replace(answer, asset=asset, findings=(replace(answer.findings[0], asset=asset),))])
    page = client.get("/findings", query_string=dict(exact_asset=asset.asset_id))
    data = form(detail(client, page))
    data.update(reason="Feature unused", note=NOTE)
    confirmation = client.post(URL, data=data)
    assert confirmation.status_code == 200
    response = client.post(URL, data=form(confirmation, "confirm"))
    assert response.status_code == 303 and "Dismissed by admin" in client.get(response.location).text


def test_saved_result_does_not_invent_a_change_after_an_incomplete_scan(ready):
    _, store, _, client = ready
    run = store.dashboard_snapshot()["successful"]["run_id"]
    store.record_scan([observation()], inventory_incomplete=True)
    page = client.get("/findings", query_string=dict(scan_client="Example", scan_run=run))
    assert page.status_code == 200
    assert "A later scan recorded a different result." not in page.text
    assert "A newer scan is incomplete." in page.text
    assert "Findings from the last successful scan" in page.text


def test_saved_client_uses_the_scanned_spelling(ready):
    config, store, _, client = ready
    run = store.dashboard_snapshot()["successful"]["run_id"]
    inventory(config, client="EXAMPLE")
    page = client.get("/findings", query_string=dict(scan_client="EXAMPLE", scan_run=run))
    assert page.status_code == 200 and CVE in page.text
    assert "Scanned for Example" not in page.text
    assert 'name="scan_client" value="Example"' in page.text


def test_decision_round_trip_and_privacy(ready, caplog):
    config, store, users, client = ready
    page = client.get("/findings")
    assert all(value in page.text for value in ("All", "Open work", "Dismissed"))
    page = detail(client, page)
    assert all(value in page.text for value in ("Risk accepted",
        "Vendor fix in this build", "Wrong product match", "Feature unused", day(30), day(90), day(1)))
    assert 'value="dismiss_findings"' in client.get("/roles").text
    page = preview(client)
    assert all(value in page.text for value in (CVE, "Widget", "Example", "Critical", "9.1", day(30),
        "Alerts and reports still include this finding."))
    data = form(page, "confirm")
    assert client.post(URL, data=data).status_code == 303
    assert client.post(URL, data=data).status_code == 409
    for url in (ASSET, "/findings", "/findings?work=dismissed&severity=critical"):
        text = client.get(url).text
        assert all(value in text for value in ("Dismissed by admin", day(30), ">Dismissal</a>", "Affected", "Critical", "CISA: Not listed"))
        assert not re.search(r'href="[^"]*Private', text)
    assert "1 dismissed" in client.get("/").text
    for query in ("work=open", "q=other", "work=dismissed&severity=low"):
        text = client.get("/findings?" + query).text
        assert "1 dismissed hidden" in text and "0 matching findings" in text
    assert client.get("/findings?work=bad").status_code == 400
    assert client.get("/findings?work=open&work=dismissed").status_code == 400
    reopen = form(detail(client, client.get(ASSET)), "reopen")
    assert client.post(URL, data={**reopen, "note": " "}).status_code == 400
    assert client.post(URL, data={**reopen, "note": "Feature enabled"}).status_code == 303
    assert not active(client) and "1 dismissed" not in client.get("/").text
    text = detail(client).text
    audit = client.get("/audit").text
    assert all(value in audit for value in ("Finding dismissed", "Finding reopened", "Asset a", CVE))
    assert "Private" not in audit and "Feature enabled" not in audit
    assert "Reopened by admin" in text and "Feature enabled" in text and "Private" in text
    assert "Private" not in caplog.text and "Private" not in str(users.audit_entries())
    assert users.verify_audit() is None
    with users.transaction() as db:
        assert [r[0] for r in db.execute("SELECT action FROM cb_finding_decision ORDER BY id")] == [
            "dismissed", "reopened"]
        assert db.execute("SELECT count(*) FROM cb_user_audit WHERE action LIKE 'finding_%'").fetchone()[0] == 2


@pytest.mark.parametrize("role,permissions,write,notes", [
    ("viewer", None, False, False), ("operator", None, False, False),
    ("audit", {"view", "view_audit"}, False, True),
    ("triage", {"view", "dismiss_findings"}, True, True),
    ("blind", {"dismiss_findings"}, False, False),
])
def test_role(ready, role, permissions, write, notes):
    _, _, users, client = ready
    dismiss(client)
    auth = users.authenticate("admin", PASSWORD)
    if permissions:
        users.save_role(role, permissions, authorization=auth)
    users.edit_user("reader", role=role, disabled=False, authorization=auth)
    other = client.application.test_client()
    login(other)
    page = other.get(ASSET)
    if role == "blind":
        assert page.status_code == 403
    else:
        assert "Dismissed by admin" in page.text and "Private" not in page.text
        page = detail(other, page)
        assert "Feature unused" in page.text
        assert ("Private" in page.text) == notes
        assert ('value="reopen"' in page.text) == write
    if write:
        data = form(page, "reopen")
        assert other.post(URL, data={**data, "note": "Recheck"}).status_code == 303
        dismiss(other)
        assert "Dismissed by reader" in client.get(ASSET).text
    else:
        assert other.post(URL, data={"csrf": csrf(other)}).status_code == 403


@pytest.mark.parametrize("shared", [False, True])
def test_local_and_shared_cannot_decide(setup, shared, monkeypatch):
    config, store, client = setup
    inventory(config)
    store.record_scan([observation()])
    if shared:
        from cvebeacon import passwords
        monkeypatch.setenv(config.dashboard.password_hash_env, passwords.hash_password_value(PASSWORD))
        client = dashboard.create_app(config).test_client()
        assert post(client, "/login", password=PASSWORD).status_code == 303
    assert "named account" in client.get("/findings").text
    assert "Cannot dismiss" not in detail(client).text
    store.record_scan([observation(cisa_kev=True)])
    assert "Cannot dismiss. Listed in CISA KEV." in detail(client).text
    with client.session_transaction() as session:
        token = session["csrf"]
    assert client.post(URL, data={"csrf": token}).status_code == 403


@pytest.mark.parametrize("change", [
    {"note": "  "}, {"note": "a\nb"}, {"note": "x\u2028"}, {"note": "x" * 501},
    {"note": ["x", "y"]}, {"reason": "other"}, {"end": "2027-02-31"}, {"end": 0}, {"end": 91},
])
def test_invalid_input(ready, scan_clock, change):
    if isinstance(change.get("end"), int):  # A fixed clock keeps 91 days from becoming 90 at midnight.
        change = {"end": (scan_clock.instant.date() + timedelta(days=change["end"])).isoformat()}
    assert preview(ready[-1], **change).status_code == 400


def test_product_lookup_does_not_consult_or_modify_dismissals(ready, monkeypatch):
    config, store, users, client = ready
    dismiss(client)
    assert active(client)
    before = dump(store)
    queries = []

    def trace(cls):
        connect = cls._connect

        def traced(*args, **kwargs):
            db = connect(*args, **kwargs)
            db.set_trace_callback(queries.append)
            return db

        monkeypatch.setattr(cls, "_connect", traced)

    def lookup(self, assets, *, known_findings):
        assert not known_findings
        asset, = assets
        result = observation()
        return [replace(result, asset=asset, findings=(replace(result.findings[0], asset=asset),))]

    trace(UserStore)
    trace(StateStore)
    monkeypatch.setattr(cli.QueryEngine, "scan", lookup)
    page = post(client, "/query", vendor="Acme", product="Widget", version="1")
    assert page.status_code == 200 and CVE in page.text
    assert NOTE not in page.text and "Dismissed by" not in page.text
    assert cli.main(["--config", str(config.config_path), "query", "--vendor", "Acme",
                     "--product", "Widget", "--version", "1"]) == 0
    assert not [sql for sql in queries if re.search(r"cb_finding_decision|review_changes", sql, re.I)]
    assert dump(store) == before and active(client)


def test_unknown_version(ready, scan_clock):
    config, store, users, client = ready
    inventory(config, version="")
    value = observation()
    asset = replace(value.asset, version="")
    item = replace(value.findings[0], asset=asset, applicability=A.NEEDS_REVIEW)
    unknown = replace(value, findings=(item,), asset=asset, coverage=A.NEEDS_REVIEW)
    store.record_scan([unknown])
    assert day(7) in detail(client, client.get(ASSET)).text
    assert preview(client, end=day(8)).status_code == 400
    dismiss(client, end=day(7), note="x" * 500)
    assert active(client)
    with users.transaction() as db:
        db.execute("UPDATE cb_finding_decision SET end_date=?", (day(30),))
    scan_clock.instant += timedelta(days=8)
    store.record_scan([unknown])
    assert not active(client) and "1 dismissed" not in client.get("/").text


@pytest.mark.parametrize("old,new,query", [
    ('"cvss_score": 6.3', '"cvss_score": 9.9', "severity=critical"),
    ('"cisa_kev": false', '"cisa_kev": true', "cisa=yes"),
    ('"applicability": "affected"', '"applicability": "needs_review"', "applicability=needs_review"),
])
def test_decision_and_filters_use_the_same_full_finding(ready, old, new, query):
    _, store, _, client = ready
    store.record_scan([observation(cvss_score=6.3)])
    dismiss(client)
    with store.transaction() as db:
        db.execute("UPDATE current_findings SET payload_json=replace(payload_json,?,?)", (old, old + ", " + new))
    assert CVE in client.get("/findings?work=open&" + query).text
    assert not active(client) and "1 dismissed" not in client.get("/").text
    assert "Dismissed by admin" not in client.get(ASSET).text


@pytest.mark.parametrize("case,why", [
    ("version", "identity"), ("client", "identity"),
    ("system", "identity"), ("stale", "confirmed"),
    ("rejected", "rejected"),
    ("conflicts", "disagree"), ("cisa_kev", "Listed in CISA KEV."), ("eu_kev", "Listed in EU KEV."),
    ("score", "higher"), ("inventory", "inventory"), ("unreadable", "unavailable"),
])
def test_open_and_return(ready, case, why):
    config, store, users, client = ready
    dismiss(client)
    assert active(client)
    original = observation()
    if case in {"version", "client", "system"}:
        inventory(config, **{case: "2"})
    elif case == "inventory":
        config.inventory.path.write_text("invalid", encoding="utf-8", newline="\n")
    elif case == "score":
        store.record_scan([observation(cvss_score=9.9)])
    elif case == "unreadable":
        with users.transaction() as db:
            db.execute("ALTER TABLE cb_finding_decision RENAME TO unreadable")
    elif case in {"cisa_kev", "eu_kev", "rejected", "conflicts"}:
        field = "conflicts" if case == "conflicts" else "vulnerability." + case
        with store.transaction() as db:
            db.execute("UPDATE current_findings SET payload_json=json_set(payload_json,?,json(?))",
                       ("$." + field, '["different"]' if case == "conflicts" else "true"))
    else:
        with store.transaction() as db:
            db.execute("UPDATE runs SET completed_at='2001-01-01T00:00:00+00:00'")
            db.execute("UPDATE current_findings SET last_seen='2001-01-01T00:00:00+00:00'")
    text = client.get("/findings?work=open").text
    assert CVE in text and why.lower() in text.lower() and "Dismissed by admin" not in text
    if case == "unreadable":
        with users.transaction() as db:
            db.execute("ALTER TABLE unreadable RENAME TO cb_finding_decision")
    inventory(config)
    store.record_scan([original])
    assert active(client) == (case != "score")


def test_midnight_without_scan(ready, monkeypatch):
    _, store, _, client = ready
    midnight = datetime.fromisoformat(day(1)).replace(tzinfo=timezone.utc)
    dismiss(client, end=day(1))
    class Clock(datetime):
        @classmethod
        def now(cls, tz):
            return instant
    monkeypatch.setattr(dashboard, "datetime", Clock)
    instant = midnight - timedelta(microseconds=1)
    assert active(client) and "1 dismissed" in client.get("/").text
    instant = midnight
    assert not active(client) and "1 dismissed" not in client.get("/").text
    assert f"Dismissal expired · {midnight:%Y-%m-%d %H:%M UTC}" in client.get(ASSET).text
    assert f"Open · Dismissal expired · {midnight:%Y-%m-%d %H:%M UTC}" in detail(client).text


def test_merged_primary_does_not_inherit(ready):
    _, store, _, client = ready
    first = observation(cve_id="CVE-2026-9000")
    store.record_scan([replace(first, findings=first.findings + observation().findings)])
    data = form(detail(client, client.get("/findings?cve=9000")))
    data.update(reason="Risk accepted", note=NOTE)
    assert client.post(URL, data=form(client.post(URL, data=data), "confirm")).status_code == 303
    store.record_scan([observation(aliases=("CVE-2026-9000",))])
    assert not active(client)
    assert "CVE-2026-9000" not in client.get("/findings?work=dismissed").text


@pytest.mark.parametrize("change", ["score", "active", "kev", "missing"])
def test_watch_alias_risk(ready, change):
    config, store, users, client = ready
    alias = "CVE-2026-9999"
    store.record_scan([observation(aliases=(alias,))])
    watch = WatchStore(config.watch.database)
    watch.initialize()
    config = replace(config, watch=replace(config.watch, enabled=True, sources=("nvd", "eu_kev")))
    client = dashboard.create_app(config).test_client()
    login(client, "admin")
    dismiss(client)
    with watch.transaction() as db:
        db.execute("INSERT INTO watch_explorer_metrics(cve_id,cve_list_score) VALUES (?,10)", (alias,))
    assert active(client)
    with watch.transaction() as db:
        if change == "missing":
            db.execute("DROP TABLE watch_explorer_metrics")
        elif change == "kev":
            db.execute("INSERT INTO watch_kev(catalog,cve_id) VALUES ('eu',?)", (alias,))
        else:
            db.execute("UPDATE watch_explorer_metrics SET nvd_score=?,nvd_exploitation=?",
                       (9.5 if change == "score" else 0, 3 if change == "active" else 0))
    assert active(client)
    assert "Watch reports" not in detail(client).text


@pytest.mark.parametrize("change", ["forged", "note", "end", "scan", "inventory", "account"])
def test_changed_confirmation(ready, change):
    config, store, users, client = ready
    data = form(preview(client), "confirm")
    if change == "scan":
        store.record_scan([observation(cvss_score=9.8)])
    elif change == "inventory":
        inventory(config, client="Other")
    elif change == "account":
        client = client.application.test_client()
        login(client, "admin")
        data["csrf"] = csrf(client)
    else:
        data[{"forged": "token"}.get(change, change)] = day(5)
    response = client.post(URL, data=data)
    assert response.status_code == 409 and "changed" in response.text.lower()
    assert not active(client)


@pytest.mark.parametrize("score", [0.0, 10.0])
def test_current_token_cannot_authorize_another_action(ready, score):
    _, store, users, client = ready
    store.record_scan([observation(cvss_score=score)])
    dismiss(client)
    for listed in (False, True):
        if listed:
            with store.transaction() as db:
                db.execute("UPDATE current_findings SET payload_json=json_set(payload_json,'$.vulnerability.cisa_kev',json('true'))")
        data = form(detail(client), "reopen")
        data.update(action="preview", reason="Risk accepted", note=NOTE, end=day(60))
        assert client.post(URL, data=data).status_code == 400
    # CISA was already set in the stored row. A new EU listing ends the decision.
    store.record_scan([observation(cisa_kev=True, eu_kev=True)])
    store.record_scan([observation()])
    data = form(detail(client))
    data.pop("end")
    data.update(action="reopen", note=NOTE)
    assert client.post(URL, data=data).status_code == 400


def test_concurrent_decisions(ready):
    _, _, users, client = ready
    users.add("second", password=PASSWORD, is_admin=True)
    other = client.application.test_client()
    login(other, "second")
    actions = [(c, form(preview(c), "confirm")) for c in (client, other)]
    with ThreadPoolExecutor(2) as pool:
        codes = list(pool.map(lambda p: p[0].post(URL, data=p[1]).status_code, actions))
    assert sorted(codes) == [303, 409]
    with users.transaction() as db:
        assert db.execute("SELECT count(*) FROM cb_finding_decision").fetchone()[0] == 1


@pytest.mark.parametrize("error", ["full", "readonly"])
def test_failed_account_write_is_atomic(ready, error, monkeypatch):
    _, _, users, client = ready
    data = form(preview(client), "confirm")
    before = len(users.audit_entries())
    if error == "full":
        with users.transaction() as db:
            db.execute("CREATE TABLE capacity_test(value BLOB)")
            db.execute("""CREATE TRIGGER stop_audit BEFORE INSERT ON cb_user_audit
                BEGIN INSERT INTO capacity_test VALUES(zeroblob(1048576)); END""")
    service = client.application.extensions["dashboard_users"]
    connect = service._connect

    def limited(**kwargs):
        db = connect(**kwargs)
        if error == "readonly":
            db.execute("PRAGMA query_only=ON")
        else:
            pages = db.execute("PRAGMA page_count").fetchone()[0]
            db.execute(f"PRAGMA max_page_count={pages + 2}")
        return db

    monkeypatch.setattr(service, "_connect", limited)
    assert client.post(URL, data=data).status_code == 503
    with users.transaction() as db:
        assert db.execute("SELECT count(*) FROM cb_finding_decision").fetchone()[0] == 0
    assert len(users.audit_entries()) == before


def test_outputs_unchanged(ready, tmp_path):
    config, store, _, client = ready
    value = observation()
    stamp = utc_now()

    def outputs():
        alerts = render_text(alert_items(store.pending_events("teams")))
        report = write_json([value], tmp_path / "out.json").read_bytes()
        with ZipFile(write_xlsx([value], tmp_path / "out.xlsx")) as archive:
            sheets = [archive.read(f) for f in archive.namelist() if f.startswith("xl/")]
        bundle = export_stix(store.path, tmp_path / "bundle.json", generated_at=stamp).read_bytes()
        technology = tech_report._read_findings(config.database_path, {"a": value.asset})
        assert all(CVE in str(output) for output in (alerts, report, sheets, bundle, technology))
        return alerts, report, sheets, bundle, technology, dump(store)

    before = outputs()
    dismiss(client)
    assert outputs() == before and "Private" not in str(before)


def test_restore_mismatch_then_matching_account_backup(ready, monkeypatch):
    config, store, users, client = ready
    store.record_scan([observation(cvss_score=9.9)])
    old = backup.create(config)
    store.record_scan([observation()])
    dismiss(client)
    matching = backup.create(config)
    with monkeypatch.context() as patch:
        patch.setattr(backup, "dashboard_job_id", lambda: 1)
        backup.restore(config, old.id)
    assert not active(client)
    assert "backup was restored" in client.get(ASSET).text
    assert store.latest_findings()[0]["vulnerability"]["cvss_score"] == 9.9
    backup.restore(config, matching.id)
    fresh = dashboard.create_app(config).test_client()
    login(fresh, "admin")
    assert not active(fresh) and "Private" in detail(fresh).text
    assert "backup was restored" in detail(fresh).text


@pytest.mark.real_password_scheme
def test_previous_release_round_trip(setup, tmp_path, caplog):
    if not shutil.which("git") or subprocess.run(
        ["git", "rev-parse", "--verify", "refs/tags/v0.3.0"], capture_output=True
    ).returncode:
        pytest.skip("release tag unavailable")
    archive, old = tmp_path / "release.tar", tmp_path / "release"
    subprocess.run(["git", "archive", "-o", str(archive), "v0.3.0"], check=True)
    with tarfile.open(archive) as source:
        source.extractall(old, filter="data")
    config, store, _ = setup
    inventory(config)
    store.record_scan([observation()])

    def previous(code):
        script = ("from cvebeacon.watch.users import UserStore, BOOTSTRAP\n"
                  "from pathlib import Path\nimport sys\n"
                  "users = UserStore(Path(sys.argv[1]))\n" + code)
        subprocess.run([sys.executable, "-c", script, str(config.watch.users_database)], cwd=old,
                       env={**os.environ, "PYTHONPATH": str(old / "src")}, check=True)

    previous(f"users.add('admin', password={PASSWORD!r}, is_admin=True, authorization=BOOTSTRAP)")
    store.record_scan([observation()])
    assert "dismiss" not in caplog.text.lower()
    client = dashboard.create_app(config).test_client()
    login(client, "admin")
    dismiss(client)
    previous(f"users.initialize(); assert users.authenticate('admin', {PASSWORD!r}); assert users.verify_audit() is None")
    assert active(client)
    store.record_scan([observation(cisa_kev=True)])
    previous(f"users.initialize(); assert users.authenticate('admin', {PASSWORD!r}); assert users.verify_audit() is None")
    assert not active(client) and "Dismissal ended" in detail(client).text
    assert UserStore(config.watch.users_database).verify_audit() is None


@pytest.mark.parametrize("change", ["cve_id", "aliases", "source_ids", "asset_id"])
def test_decision_cannot_follow_another_identifier(ready, change):
    _, store, _, client = ready
    dismiss(client)
    other = "CVE-2026-5678"
    if change == "asset_id":
        with store.transaction() as db:
            db.execute("UPDATE current_findings SET payload_json=json_set(payload_json,'$.asset.asset_id','b')")
    else:
        store.record_scan([observation(advisory_id=CVE, **{change: other if change == "cve_id" else (other,)})])
    assert not active(client)
    assert "1 dismissed" not in client.get("/").text
    assert "Dismissed by" not in client.get(ASSET).text
    assert CVE in client.get("/findings?work=open").text
    assert "Private" not in detail(client).text


@pytest.mark.parametrize("change", ["client", "system_id", "product", "version", "cve_id"])
def test_scan_ends_reused_binding_and_separates_notes(ready, change):
    config, store, users, client = ready
    dismiss(client)
    original = observation()
    if change == "cve_id":
        changed = observation(cve_id="CVE-2026-5678", advisory_id=CVE)
    else:
        asset = replace(original.asset, **{change: "different"})
        changed = replace(original, asset=asset, findings=(replace(original.findings[0], asset=asset),))
        config.inventory.path.write_text("asset_id,vendor,product,version,client,system_id\n"
            f"a,Acme,{asset.product},{asset.version},{asset.client},{asset.system_id}\n", encoding="utf-8", newline="\n")
    store.record_scan([changed])
    assert not active(client)
    assert "Private" not in detail(client).text
    inventory(config)
    store.record_scan([original])
    assert not active(client)
    assert "Dismissal ended" in detail(client).text
    assert users.verify_audit() is None


def test_reassigned_inventory_never_exposes_prior_explanation(ready):
    config, _, _, client = ready
    dismiss(client)
    inventory(config, client="New owner")
    page = client.get("/findings?client=New+owner&exact_asset=a&work=open")
    assert "Scanned for Example" in page.text and CVE in page.text
    assert "Private" not in detail(client, page).text


def test_exact_work_list_totals_and_coverage(ready):
    from test_dashboard_page_performance import _summary_values
    config, store, _, client = ready
    item = observation()
    twin = replace(item.asset, asset_id="ab", system_id="b.example", client="Example East")
    with config.inventory.path.open("a", encoding="utf-8", newline="\n") as out:
        out.write("ab,Acme,Widget,1,Example East,b.example\n")
    store.record_scan([replace(item, coverage=A.NEEDS_REVIEW),
                       replace(item, asset=twin, findings=(replace(item.findings[0], asset=twin),))])
    dismiss(client)
    home = client.get("/").text
    assert _summary_values(home)["Affected findings"] == "2"
    assert 'href="/findings?work=open&amp;current=yes"' in home and "1 dismissed finding" in home
    query = "work=open&current=yes&client=Example&exact_asset=a&exact_advisory=" + CVE
    page = client.get("/findings?" + query).text
    assert "1 dismissed hidden" in page and "0 matching findings" in page
    assert _summary_values(page)["Affected findings"] == "1"
    assert "Example East" not in page
    assert "Dismissed by admin" in client.get("/findings?" + query.replace("open", "dismissed")).text
    assert "1 matching finding" in client.get("/findings?work=open&exact_asset=ab").text
    assert "Dismissed by" not in client.get("/asset?asset_id=ab").text
    coverage = client.get("/findings?work=open&view=coverage&client=Example").text
    assert "1 coverage record" in coverage and "Work lists do not filter coverage" in coverage


@pytest.mark.parametrize("command", ["scan", "export"])
def test_report_help_includes_dismissals(command, capsys):
    with pytest.raises(SystemExit) as exc:
        cli._parser().parse_args([command, "--help"])
    assert exc.value.code == 0
    assert "dismissed findings" in " ".join(capsys.readouterr().out.split())


def test_report_notice_and_downloads(ready, monkeypatch):
    _, _, _, client = ready
    dismiss(client)
    monkeypatch.setattr(cli, "_run_query", lambda *args: [observation()])
    assert "dismissed findings" in client.get("/reports").text
    for kind in ("xlsx", "json"):
        response = post(client, "/reports", format=kind)
        assert response.status_code == 200
        if kind == "xlsx":
            from io import BytesIO
            with ZipFile(BytesIO(response.data)) as archive:
                payload = b"".join(archive.read(k) for k in archive.namelist())
        else:
            payload = response.data
        assert CVE.encode() in payload and b"Private" not in payload and b"dismissed" not in payload


def test_private_decisions_do_not_change_version_summaries_or_client_impacts(ready):
    from cvebeacon.applicability import VERSION_UNKNOWN_REASON
    from cvebeacon.clients import affected_clients, client_summaries, cve_findings
    config, store, _, client = ready
    inventory(config, version="")
    item = observation()
    asset = replace(item.asset, version="")
    findings = tuple(replace(f, asset=asset, applicability=A.NEEDS_REVIEW, reason=VERSION_UNKNOWN_REASON)
                     for f in (*item.findings, *observation(cve_id="CVE-2026-5678", eu_kev=True).findings))
    _, ids = store.record_scan([replace(item, asset=asset, findings=findings)], channels=("teams",))

    def outputs():
        rows = store.pending_events("teams")
        return (render_text(alert_items(rows)), [r["event_id"] for r in rows],
                affected_clients(store.path, [CVE]), client_summaries(store.path), cve_findings(store.path, CVE))

    before = outputs()
    assert "2 possible CVEs, 1 known exploited" in before[0] and CVE in before[0]
    assert "Example" in str(before[2:]) and set(ids) <= set(before[1])
    dismiss(client)
    assert before == outputs() and "Private" not in str(outputs())
    assert "2 possible CVEs, 1 on CISA / EU KEV" in client.get("/").text
    page = client.get("/findings?review_event=" + str(ids[0])).text
    assert "2 matching findings" in page and "Dismissed by admin" in page
    assert "Private" not in page


def test_page_budget_and_grouping(ready, monkeypatch):
    from cvebeacon.finding_decisions import decision_identity
    config, store, users, client = ready
    with store.transaction() as db:
        db.executemany("""INSERT INTO current_findings SELECT asset_id,?,first_seen,last_seen,fingerprint,
            json_set(payload_json,'$.vulnerability.advisory_id',?,'$.vulnerability.cve_id',?)
            FROM current_findings WHERE cve_id=?""", [
            (f"CVE-2026-{i}",) * 3 + (CVE,) for i in range(10000, 19999)])
        db.execute("""INSERT INTO scan_findings SELECT run_id,asset_id,cve_id,cve_id,'affected'
                      FROM runs CROSS JOIN current_findings WHERE cve_id<>?""", (CVE,))
    queries = []
    for cls in (UserStore, StateStore):
        original = cls._connect
        def traced(self, *args, original=original, **kwargs):
            db = original(self, *args, **kwargs)
            db.set_trace_callback(queries.append)
            return db
        monkeypatch.setattr(cls, "_connect", traced)

    def measure(query):
        queries.clear()
        start = perf_counter()
        page = client.get("/findings" + query)
        print(query, perf_counter() - start, "seconds")
        assert page.status_code == 200 and page.text.count('<details class="row-details">') == 100
        assert sum("FROM cb_finding_decision" in s for s in queries) <= 3
        return page.text

    measure("")
    measure("")
    dismiss(client)
    with users.transaction() as db:
        columns = [r[1] for r in db.execute("PRAGMA table_info(cb_finding_decision)") if r[1] != "id"]
        names = ",".join(columns)
        values = ",".join("?" if c in ("advisory", "identity") else c for c in columns)
        asset = observation().asset
        db.executemany(f"INSERT INTO cb_finding_decision({names}) SELECT {values} "
                       "FROM cb_finding_decision WHERE id=1",
                       [(f"CVE-2026-{i}", decision_identity(asset, {"cve_id": f"CVE-2026-{i}", "advisory_id": f"CVE-2026-{i}"}))
                        for i in range(10001, 12000)])
    text = measure("?q=Widget&work=dismissed")
    assert "of 2000 matching findings" in text and "Example" in text
    assert "work=dismissed" in text and "page=2" in text
    text = measure("?work=open&page=2")
    assert "101–200 of 8000" in text and "2000 dismissed hidden" in text
    assert "10000" in text


@pytest.mark.parametrize("change", ["applicability", "config", "watch"])
def test_confirmation_rechecks_context(ready, change):
    config, store, users, client = ready
    if change == "watch":
        watch = WatchStore(config.watch.database)
        watch.initialize()
        config = replace(config, watch=replace(config.watch, enabled=True))
        client = dashboard.create_app(config).test_client()
        login(client, "admin")
    data = form(preview(client), "confirm")
    if change == "applicability":
        with store.transaction() as db:
            db.execute("UPDATE current_findings SET payload_json=json_set(payload_json,'$.applicability','needs_review')")
    elif change == "config":
        with config.config_path.open("a", encoding="utf-8", newline="\n") as out:
            out.write("\n[watch]\nenabled=true\n")
    else:
        with watch.transaction() as db:
            db.execute("INSERT INTO watch_explorer_metrics(cve_id,nvd_score) VALUES (?,5)", (CVE,))
    assert client.post(URL, data=data).status_code == (303 if change == "watch" else 409)
    assert active(client) == (change == "watch")


@pytest.mark.parametrize("change", ["date", "identity", "future", "rejection"])
def test_unknown_decision_inputs_remain_open(ready, change):
    config, store, users, client = ready
    dismiss(client)
    if change == "identity":
        with store.transaction() as db:
            db.execute("UPDATE scan_assets SET payload_json=json_set(payload_json,'$.asset.client','Other')")
    elif change == "future":
        with store.transaction() as db:
            db.execute("UPDATE current_findings SET last_seen=?", ((utc_now() + timedelta(days=3)).isoformat(),))
    elif change == "rejection":
        with store.transaction() as db:
            db.execute("UPDATE current_findings SET payload_json=json_remove(payload_json,'$.vulnerability.rejected')")
    else:
        with users.transaction() as db:
            db.execute("UPDATE cb_finding_decision SET end_date='9999-12-31'")
    assert not active(client)
    page = client.get("/findings?work=open").text
    if change == "rejection":
        assert "Totals are incomplete" in page and CVE not in page
        assert client.get("/findings/dismissal?asset=a&advisory=" + CVE).status_code == 404
    else:
        assert CVE in page


def test_reopen_is_final_and_visible_after_evidence_returns(ready):
    config, store, users, client = ready
    dismiss(client)
    inventory(config, version="2")
    reopen = form(detail(client, client.get(ASSET)), "reopen")
    assert client.post(URL, data={**reopen, "note": "Recheck"}).status_code == 303
    inventory(config)
    assert not active(client)
    assert "Reopened by admin" in detail(client).text
    with users.transaction() as db:
        at = db.execute("SELECT at FROM cb_finding_decision WHERE action='reopened'").fetchone()[0]
    assert f"Open · Reopened manually · {datetime.fromisoformat(at):%Y-%m-%d %H:%M UTC}" in client.get("/findings").text
    assert "Dismissed by admin" not in client.get("/findings").text


def test_home_dismissal_count_and_link_follow_current_exposures(ready):
    from test_dashboard_page_performance import _summary_values

    config, store, _, client = ready
    dismiss(client)
    with config.inventory.path.open("a", encoding="utf-8", newline="\n") as out:
        out.write("b,Acme,Widget,1,Example,\n")
    value = observation()
    asset = replace(value.asset, asset_id="b")
    other = replace(value, asset=asset, findings=(replace(value.findings[0], asset=asset),))
    store.record_scan([other])
    assert active(client)
    assert "1 dismissed finding" not in client.get("/").text
    # Dismiss the current finding too. Only this one belongs to the Home totals.
    page = detail(client, client.get("/findings?current=yes"))
    data = dict(form(page), reason="Feature unused", note=NOTE)
    assert client.post(URL, data=form(client.post(URL, data=data), "confirm")).status_code == 303
    home = client.get("/").text
    assert _summary_values(home)["Affected findings"] == "1"
    link = re.search(r'href="([^"]+)">1 dismissed finding</a>', home)
    assert link and "1 matching finding" in client.get(unescape(link[1])).text
    open_link = re.search(r'href="([^"]+)">Open work</a>', home)
    assert open_link and "current=yes" in open_link[1] and "work=open" in open_link[1]
    assert "2 matching findings" in client.get("/findings?work=dismissed").text
    store.record_scan([value, other])
    assert "2 dismissed findings" in client.get("/").text


def test_other_assets_failure_cannot_change_one_asset_view(ready):
    config, store, users, client = ready
    dismiss(client)
    value = observation()
    other = replace(value, asset=replace(value.asset, asset_id="b"), findings=(),
                    source_health=(replace(value.source_health[0], status=HealthStatus.FAILED),))
    store.record_scan([value, other])
    assert active(client)
    assert "Dismissed by admin" in client.get(ASSET).text
    assert "1 dismissed" in client.get("/").text


def test_unknown_enabled_catalog_cannot_hide_a_finding(ready):
    config, store, users, client = ready
    dismiss(client)
    with store.transaction() as db:
        db.execute("UPDATE current_findings SET payload_json=json_set(payload_json,'$.vulnerability.eu_kev',null)")
    config = replace(config, sources=replace(config.sources, eu_kev_enabled=True))
    other = dashboard.create_app(config).test_client()
    login(other, "admin")
    assert not active(other)
    assert "KEV status" in other.get(ASSET).text


def test_first_watch_score_and_source_recovery(ready):
    config, store, users, client = ready
    store.record_scan([observation(cvss_score=None)])
    watch = WatchStore(config.watch.database)
    watch.initialize()
    config = replace(config, watch=replace(config.watch, enabled=True))
    client = dashboard.create_app(config).test_client()
    login(client, "admin")
    dismiss(client)
    with watch.transaction() as db:
        db.execute("INSERT INTO watch_explorer_metrics(cve_id,nvd_score) VALUES (?,0)", (CVE,))
    assert active(client)
    with watch.transaction() as db:
        db.execute("UPDATE watch_explorer_metrics SET nvd_score=-1")
    assert active(client)


def test_locked_recheck_after_permission_loss(ready):
    config, store, users, client = ready
    auth = users.authenticate("admin", PASSWORD)
    users.save_role("triage", {"view", "dismiss_findings"}, authorization=auth)
    users.edit_user("reader", role="triage", disabled=False, authorization=auth)
    other = client.application.test_client()
    login(other)
    data = form(preview(other), "confirm")
    users.save_role("triage", {"view"}, authorization=auth)
    assert other.post(URL, data=data).status_code == 403
    assert "0 matching findings" in client.get("/findings?work=dismissed").text


def test_unreadable_settings_do_not_hide_risk(ready):
    config, _, _, client = ready
    dismiss(client)
    config.config_path.unlink()
    assert not active(client)
    assert "Cannot read the configuration file config.toml." in client.get(ASSET).text


@pytest.mark.parametrize("damage", ["missing", "unknown", "invalid"])
def test_unreadable_watch_projection(ready, damage):
    config, store, users, client = ready
    watch = WatchStore(config.watch.database)
    watch.initialize()
    config = replace(config, watch=replace(config.watch, enabled=True))
    client = dashboard.create_app(config).test_client()
    login(client, "admin")
    dismiss(client)
    with watch.transaction() as db:
        db.execute("""INSERT INTO watch_cve(cve_id,status,cvss_json,cwes_json,products_json,
            references_json,first_seen,updated_at,ssvc_exploitation)
            VALUES (?,'published','[]','[]','[]','[]',?,?,'active')""",
            (CVE, day(0), day(0)))
        if damage == "missing":
            db.execute("DELETE FROM watch_explorer_metrics")
        else:
            db.execute("UPDATE watch_explorer_metrics SET nvd_exploitation=?,nvd_score=?",
                       (8 if damage == "unknown" else 0, "invalid" if damage == "invalid" else 0))
    assert active(client)
    assert "Watch data unavailable" not in detail(client).text


def signed_in(config):
    client = dashboard.create_app(config).test_client()
    login(client, "admin")
    return client


@pytest.mark.parametrize("field", ["version", "client", "system_id", "product", "commit"])
def test_rescan_changed_identity(ready, field):
    config, store, _, client = ready

    def scan(changed):
        value = observation()
        asset = value.asset
        if field == "commit":
            asset = replace(asset, version="", repository="https://example.com/repo", commit=("b" if changed else "a") * 40)
        elif changed:
            asset = replace(asset, **{field: "different"})
        config.inventory.path.write_text(
            "asset_id,vendor,product,version,client,system_id,repository,commit\n"
            f"a,Acme,{asset.product},{asset.version},{asset.client},{asset.system_id},{asset.repository},{asset.commit}\n",
            encoding="utf-8", newline="\n")
        store.record_scan([replace(value, asset=asset, findings=(replace(value.findings[0], asset=asset),))])

    scan(False)
    if field == "commit":
        assert f'max="{day(90)}"' in detail(client).text
    dismiss(client)
    scan(True)
    assert not active(client) and "identity changed" in client.get(ASSET).text
    scan(False)
    assert not active(client)


def test_configured_mapping(ready):
    config, store, _, client = ready
    original = config.config_path.read_text(encoding="utf-8")

    def mapping(product):
        config.config_path.write_text(original + "\n[[product_mappings]]\nvendor='ACME'\nproduct='Widget'\n"
            f"cpe='cpe:2.3:a:acme:{product}:*:*:*:*:*:*:*:*'\n", encoding="utf-8", newline="\n")

    mapping("other")
    dismiss(client, reason="Wrong product match")
    store.record_scan([observation()])
    assert "1 dismissed" in client.get("/").text
    mapping("widget")
    assert "1 dismissed" not in client.get("/").text
    assert not active(client)
    mapping("other")
    assert active(client)


def test_advisories_merged_into_dismissed(ready):
    _, store, _, client = ready
    def scan(*ids):
        store.record_scan([observation(source_ids=ids)])
    scan("AAA", "BBB")
    dismiss(client)
    scan("BBB", "AAA")
    assert active(client)
    scan("AAA", "BBB", "ZZZ")
    assert active(client)
    scan("AAA", "BBB")
    assert active(client)


@pytest.mark.parametrize("column,value", [
    ("identity", b"bad"), ("reason", "other"), ("score", "bad"), ("score", 10.1),
    ("end_date", 91), ("at", "future"), ("applicability", "bad"), ("note", "\u2002"), ("score", 1), ("score", None),
    ("username", b"name"), ("note", " "),
])
def test_invalid_action(ready, column, value):
    _, _, users, client = ready
    dismiss(client)
    with users.transaction() as db:
        row = db.execute("SELECT * FROM cb_finding_decision").fetchone()
        if column == "at":
            value = (datetime.fromisoformat(row["at"]) + timedelta(hours=1)).isoformat()
        elif column == "end_date":
            value = (datetime.fromisoformat(row["at"]).date() + timedelta(days=value)).isoformat()
        db.execute(f"UPDATE cb_finding_decision SET {column}=?", (value,))
    for url in (ASSET, "/findings"):
        page = client.get(url)
        assert page.status_code == 200 and CVE in page.text and "Dismissed by" not in page.text
        if column == "at":
            assert "The decision is dated in the future. Check the system clock." in page.text
    assert "1 dismissed" not in client.get("/").text
    assert detail(client).status_code == 200


@pytest.mark.parametrize("field,value", [
    ("applicability", "not_affected"), ("applicability", "coverage_unknown"),
    ("vulnerability.advisory_id", "different"), ("vulnerability.cvss_score", 11),
    ("vulnerability.vulncheck_kev", True), ("vulnerability.vulncheck_ransomware", True),
    ("vulnerability.shodan_cvedb_kev", True), ("vulnerability.shodan_cvedb_ransomware", True),
])
def test_invalid_or_exploited_finding(ready, field, value, monkeypatch):
    config, store, _, client = ready
    if "vulncheck" in field:
        monkeypatch.setenv(config.sources.vulncheck_api_key_env, "synthetic")
        config = replace(config, sources=replace(config.sources, vulncheck_enabled=True))
        store.record_scan([catalog_result("vulncheck")])
    else:
        config = replace(config, sources=replace(config.sources, shodan_cvedb_enabled=True))
        store.record_scan([replace(catalog_result("shodan_cvedb"),
                                   findings=observation(shodan_cvedb_kev=False).findings)])
    client = signed_in(config)
    dismiss(client)
    assert active(client)
    with store.transaction() as db:
        db.execute("UPDATE current_findings SET payload_json=json_set(payload_json,?,json(?))",
                   ("$." + field, json.dumps(value)))
    assert not active(client)
    assert 'value="preview"' not in detail(client).text


def catalog_result(source, status=HealthStatus.OK):
    field = source + "_kev" if source in {"vulncheck", "shodan_cvedb"} else source
    answer = False if status == HealthStatus.OK else None
    value = observation(**{field: answer}) if field.endswith("_kev") else observation()
    health = replace(value.source_health[0], source=source, status=status)
    return replace(value, source_health=(health,))


def health_reads(monkeypatch):
    queries = []
    connect = StateStore._connect

    def traced(store):
        db = connect(store)
        db.set_trace_callback(lambda sql: queries.append(sql) if "FROM source_health" in sql else None)
        return db

    monkeypatch.setattr(StateStore, "_connect", traced)
    return queries


def test_no_list_lookups_without_decisions(setup, monkeypatch):
    config, store, _ = setup
    inventory(config)
    client = dashboard.create_app(replace(config, sources=replace(config.sources, eu_kev_enabled=True))).test_client()
    store.record_scan([catalog_result("eu_kev")])
    queries = health_reads(monkeypatch)
    for path, expected in (("/findings", 0), ("/", 1), (ASSET, 1)):
        queries.clear()
        assert client.get(path).status_code == 200
        # Home and the asset page also show the latest source health.
        assert len(queries) == expected


def test_list_actions_do_not_query_asset_health(ready, monkeypatch):
    config, store, _, _ = ready
    store.record_scan([catalog_result("eu_kev")])
    config = replace(config, sources=replace(config.sources, eu_kev_enabled=True))
    admin = signed_in(config)
    reader = admin.application.test_client()
    login(reader)
    queries = health_reads(monkeypatch)
    assert ">Decision details</a>" in reader.get("/findings").text
    assert admin.get("/findings?q=absent").status_code == 200
    assert not queries
    assert ">Dismiss</a>" in admin.get("/findings").text
    assert not queries


def test_dismissal_uses_only_the_finding_even_when_health_is_missing(ready, monkeypatch):
    config, store, _, _ = ready
    client = signed_in(replace(config, sources=replace(config.sources, cisa_kev_enabled=True, eu_kev_enabled=True)))
    cisa, eu = catalog_result("cisa_kev"), catalog_result("eu_kev")
    both = replace(cisa, source_health=cisa.source_health + eu.source_health)
    store.record_scan([both])
    dismiss(client)
    store.record_scan([replace(eu, findings=observation(cisa_kev=None).findings)])
    with store.transaction() as db:
        db.execute("DELETE FROM source_health")
    queries = health_reads(monkeypatch)
    assert not active(client) and not queries
    store.record_scan([both])
    assert active(client) and not queries


@pytest.mark.parametrize("source,name", [("cisa_kev", "CISA KEV"), ("eu_kev", "EU KEV"),
                                         ("vulncheck", "VulnCheck KEV"), ("shodan_cvedb", "Shodan CVEDB")])
def test_missing_list_answer_and_recovery(ready, source, name, monkeypatch, scan_clock):
    config, store, _, _ = ready
    if source == "vulncheck":
        monkeypatch.setenv(config.sources.vulncheck_api_key_env, "synthetic")
    client = signed_in(replace(config, sources=replace(config.sources, **{source + "_enabled": True})))
    store.record_scan([catalog_result(source)])
    dismiss(client)
    scan_clock.instant += timedelta(days=7)
    store.record_scan([catalog_result(source, HealthStatus.FAILED)])
    assert not active(client)
    assert "1 dismissed" not in client.get("/").text
    for text in (client.get("/findings?work=open").text, client.get(ASSET).text, detail(client).text):
        assert text.count(f"No answer from {name} when this finding was last confirmed") == 1
        assert "dismissal returns automatically" in text
    scan_clock.instant += timedelta(days=1, seconds=1)
    assert not active(client)
    store.record_scan([catalog_result(source)])
    assert active(client)


def test_missing_answer_promises_nothing_when_the_risk_rose(ready):
    config, _, users, _ = ready
    client = signed_in(replace(config, sources=replace(config.sources, cisa_kev_enabled=True)))
    ready[1].record_scan([catalog_result("cisa_kev")])
    dismiss(client)
    ready[1].record_scan([catalog_result("cisa_kev", HealthStatus.FAILED)])
    assert "dismissal returns automatically" in detail(client).text
    with users.transaction() as db:
        db.execute("UPDATE cb_finding_decision SET score=score-1")
    assert "dismissal returns automatically" not in detail(client).text


def test_undetermined_vulncheck_cannot_be_dismissed(ready, monkeypatch):
    config, store, _, _ = ready
    monkeypatch.setenv(config.sources.vulncheck_api_key_env, "synthetic")
    client = signed_in(replace(config, sources=replace(config.sources, vulncheck_enabled=True)))
    value = catalog_result("vulncheck")
    store.record_scan([replace(value, findings=observation().findings)])
    assert "KEV status" in detail(client).text and 'value="preview"' not in detail(client).text
    store.record_scan([value])
    dismiss(client)


def test_another_package_advisory_cannot_answer_for_an_omitted_cve(accounts, tmp_path):
    from cvebeacon.models import Evidence
    from test_package_engine import engine, package, record

    config, _, _, client = accounts
    config.inventory.path.write_text("asset_id,purl,system_id\na,pkg:pypi/example@1.0.0,private-system\n",
                                     encoding="utf-8", newline="\n")
    store = StateStore(config.database_path)
    a, b = record(id="A-2026-1"), record(id="B-2026-1", aliases=["CVE-2026-5678"])

    def scan(sources, *records):
        with engine(tmp_path, records) as query:
            query.config = replace(query.config, sources=sources)
            query.kev.cisa = lambda: {CVE: Evidence("cisa_kev", "known_exploitation", "listed")}
            store.record_scan(query.scan([package()]))

    login(client, "admin")
    sources = replace(config.sources, vulncheck_enabled=False)
    scan(sources, a, b)
    dismiss(client)
    assert CVE in client.get("/findings?work=dismissed").text
    sources = replace(sources, cisa_kev_enabled=True)
    client = signed_in(replace(config, sources=sources))
    assert not active(client)
    scan(sources, b)
    assert CVE in client.get("/findings?work=open").text and not active(client)
    assert "1 dismissed" not in client.get("/").text
    scan(sources, a, b)
    assert not active(client) and "Dismissal ended" in detail(client).text


def test_failed_package_record_keeps_a_dismissal_of_the_same_cves(accounts, tmp_path):
    from test_package_engine import engine, package, record

    config, _, _, client = accounts
    config.inventory.path.write_text("asset_id,purl,system_id\na,pkg:pypi/example@1.0.0,private-system\n",
                                     encoding="utf-8", newline="\n")
    store = StateStore(config.database_path)

    def scan(*aliases, error=None):
        with engine(tmp_path, [record(id="A-2026-1", aliases=list(aliases))], error) as query:
            store.record_scan(query.scan([package()]))

    login(client, "admin")
    scan("CVE-2026-10002")
    scan("CVE-2026-10001", "CVE-2026-10002")
    dismiss(client)
    scan("CVE-2026-10001", "CVE-2026-10002", error="A record could not be read")
    assert active(client)
    scan("CVE-2026-10001", "CVE-2026-10002")
    assert active(client)
    scan("CVE-2026-10001", "CVE-2026-10002", "CVE-2026-10003")
    assert not active(client)


def test_removing_the_version_ends_a_longer_dismissal(ready):
    config, store, _, client = ready
    dismiss(client, end_date=day(30))
    inventory(config, version="")
    value = observation()
    asset = replace(value.asset, version="")
    store.record_scan([replace(value, asset=asset, findings=(replace(value.findings[0], asset=asset),))])
    text = detail(client).text
    assert "Dismissal ended" in text and "identity changed" in text and "history unavailable" not in text
    assert "work=ended" in client.get("/").text or "ended in the last scan" in client.get("/").text


@pytest.mark.parametrize("source", ["cisa_kev", "eu_kev", "vulncheck", "shodan_cvedb"])
def test_advisory_without_cve_stays_open(accounts, source, monkeypatch):
    config, _, _, client = accounts
    inventory(config)
    store = StateStore(config.database_path)
    a = observation(cve_id=None, advisory_id="AAA-1", cisa_kev=None, eu_kev=None)
    store.record_scan([a])
    login(client, "admin")
    dismiss(client)
    if source == "vulncheck":
        monkeypatch.setenv(config.sources.vulncheck_api_key_env, "synthetic")
    client = signed_in(replace(config, sources=replace(config.sources, **{source + "_enabled": True})))
    b = catalog_result(source)
    others = b.findings if source in {"cisa_kev", "eu_kev"} else ()
    store.record_scan([replace(b, findings=a.findings + others)])
    assert not active(client) and "1 dismissed" not in client.get("/").text
    page = detail(client).text
    assert "requires a CVE" in page and 'value="preview"' not in page
    assert "AAA-1" in client.get("/findings?work=open").text


def test_daily_cvedb_lookups_without_a_record_leave_work_open(ready, scan_clock):
    config, store, _, _ = ready
    client = signed_in(replace(config, sources=replace(config.sources, shodan_cvedb_enabled=True)))
    value = catalog_result("shodan_cvedb")
    store.record_scan([value])
    dismiss(client)
    for _ in range(9):
        scan_clock.instant += timedelta(days=1)
        health = replace(value.source_health[0], checked_at=scan_clock.instant, message="1/1 CVE lookups completed")
        store.record_scan([replace(observation(), source_health=(health,))])
        assert not active(client)
    assert "1 dismissed" not in client.get("/").text
    assert 'value="preview"' not in detail(client).text


def test_disabled_list_does_not_refresh_a_carried_negative(ready, scan_clock):
    config, store, _, client = ready
    store.record_scan([catalog_result("cisa_kev")])
    dismiss(client)
    scan_clock.instant += timedelta(days=7)
    store.record_scan([catalog_result("cisa_kev", HealthStatus.DISABLED)])
    assert store.latest_findings()[0]["vulnerability"]["cisa_kev"] is False
    enabled = signed_in(replace(config, sources=replace(config.sources, cisa_kev_enabled=True)))
    assert not active(enabled) and active(client)
    scan_clock.instant += timedelta(days=2)
    assert not active(enabled) and active(client)
    store.record_scan([catalog_result("cisa_kev")])
    assert active(enabled)


@pytest.mark.parametrize("missing", ["absent", "failed", "unknown"])
def test_shodan_needs_a_negative_for_every_cve(accounts, tmp_path, scan_clock, monkeypatch, missing):
    from cvebeacon.errors import SourceError
    from cvebeacon.sources.shodan_cvedb import CVEDBRecord, ShodanCVEDBSource
    from test_package_engine import engine, package, record

    config = accounts[0]
    config.inventory.path.write_text("asset_id,purl,system_id\na,pkg:pypi/example@1.0.0,private-system\n",
                                     encoding="utf-8", newline="\n")
    client = signed_in(replace(config, sources=replace(config.sources, shodan_cvedb_enabled=True)))
    store = StateStore(config.database_path)
    start = scan_clock.instant

    def scan(day, primary, other=False):
        def lookup(self, identifier):
            if identifier != CVE:
                return CVEDBRecord(identifier, kev=other)
            if primary == "failed":
                raise SourceError("shodan_cvedb", "unavailable")
            if primary == "absent":
                return None
            return CVEDBRecord(identifier, kev=None if primary == "unknown" else primary)

        scan_clock.instant = start + timedelta(days=day)
        monkeypatch.setattr(ShodanCVEDBSource, "lookup", lookup)
        with engine(tmp_path, [record(aliases=[CVE, "CVE-2026-5678"])]) as query:
            query.config = replace(query.config, sources=replace(query.config.sources, shodan_cvedb_enabled=True))
            results = query.scan([package()])
        store.record_scan(results)
        return results[0].findings[0].vulnerability.shodan_cvedb_kev

    assert scan(0, missing) is None
    assert 'value="preview"' not in detail(client).text
    assert scan(0, False) is False
    dismiss(client)
    for day_number in (1, 7, 9, 16):
        assert scan(day_number, missing) is None
        assert not active(client) and "1 dismissed" not in client.get("/").text
        assert "No answer from Shodan CVEDB" in detail(client).text
    assert scan(16, False) is False and active(client)
    assert scan(17, True) is True and not active(client)
    assert scan(18, missing, True) is True
    scan(19, False)
    assert not active(client) and "Dismissal ended" in detail(client).text


def test_unanswered_list_summary_counts_only_open_dismissals(ready):
    config, store, _, _ = ready
    client = signed_in(replace(config, sources=replace(config.sources, cisa_kev_enabled=True, eu_kev_enabled=True)))
    items = tuple(observation(cve_id=f"CVE-2026-{i}").findings[0] for i in range(1234, 1237))
    store.record_scan([replace(observation(), findings=items)])
    dismiss(client)
    page = client.get("/findings?work=open")
    data = form(detail(client, page))
    data.update(reason="Feature unused", note=NOTE)
    assert client.post(URL, data=form(client.post(URL, data=data), "confirm")).status_code == 303
    missing = tuple(replace(f, vulnerability=replace(f.vulnerability, cisa_kev=None,
                                                    eu_kev=False if f.vulnerability.cve_id == CVE else None))
                    for f in items)
    store.record_scan([replace(observation(), findings=missing)])
    text = client.get("/findings?work=open").text
    message = "2 dismissed findings are open"
    assert text.count(message) == 1
    summary = text.split(message)[1].split("</p>")[0]
    assert "No answer from CISA KEV for 2 findings." in summary and "No answer from EU KEV for 1 finding." in summary
    assert message not in client.get("/findings").text
    assert message not in client.get("/findings?work=open&cve=" + CVE).text
    store.record_scan([replace(observation(), findings=items)])
    assert message not in client.get("/findings?work=open").text
    assert "2 dismissed" in client.get("/").text


@pytest.mark.parametrize("package,interval", [(True, 7), (False, 2)])
def test_a_core_outage_does_not_supply_an_answer_for_the_next_scan(ready, scan_clock, package, interval):
    config, store, _, _ = ready
    asset = observation().asset
    if package:
        from test_package_engine import package as package_asset
        asset = package_asset()
        config.inventory.path.write_text("asset_id,purl,system_id\na,pkg:pypi/example@1.0.0,private-system\n",
                                         encoding="utf-8", newline="\n")
    client = signed_in(replace(config, sources=replace(config.sources, cisa_kev_enabled=True)))

    def scan(core, cisa):
        value = catalog_result("cisa_kev", cisa)
        store.record_scan([replace(value, asset=asset, findings=(replace(value.findings[0], asset=asset),),
                                   source_health=value.source_health + catalog_result("osv" if package else "nvd", core).source_health)])

    scan(HealthStatus.OK, HealthStatus.OK)
    dismiss(client)
    scan_clock.instant += timedelta(days=interval)
    scan(HealthStatus.FAILED, HealthStatus.OK)
    assert active(client)
    scan_clock.instant += timedelta(days=interval)
    scan(HealthStatus.OK, HealthStatus.FAILED)
    assert not active(client) and "No answer from CISA KEV" in detail(client).text
    scan(HealthStatus.OK, HealthStatus.OK)
    assert active(client)


def test_retained_legacy_row_cannot_start_a_dismissal_at_the_same_time(ready, scan_clock):
    _, store, _, client = ready
    store.record_scan([observation()])
    with store.transaction() as db:
        db.execute("DELETE FROM review_changes")
    store.record_scan([catalog_result("nvd", HealthStatus.FAILED)])
    assert 'value="preview"' not in detail(client).text
    store.record_scan([observation()])
    dismiss(client)
    store.record_scan([catalog_result("nvd", HealthStatus.FAILED)])
    assert active(client)


@pytest.mark.parametrize("marker", ["", "invalid", "[null]"])
def test_untracked_carried_false_cannot_hide_work_after_upgrade(ready, scan_clock, marker):
    config, store, _, client = ready
    enabled = signed_in(replace(config, sources=replace(config.sources, cisa_kev_enabled=True)))
    with store.transaction() as db:
        db.execute("DELETE FROM review_changes")
    assert 'value="preview"' not in detail(client).text
    scan_clock.instant += timedelta(days=1)
    store.record_scan([catalog_result("cisa_kev", HealthStatus.DISABLED)])
    dismiss(client)
    assert not active(enabled) and "No answer from CISA KEV" in detail(enabled).text
    store.record_scan([catalog_result("cisa_kev")])
    assert active(enabled)
    with store.transaction() as db:
        # Older or unreadable tracking cannot prove complete list answers.
        db.execute("UPDATE review_changes SET detail=? WHERE asset_id=''", (marker,))
    assert not active(enabled) and 'value="preview"' not in detail(enabled).text
    store.record_scan([catalog_result("cisa_kev")])
    assert not active(enabled)


def test_missing_answers_are_private_and_bound_to_the_observation(ready, scan_clock):
    _, store, _, _ = ready
    complete = observation(vulncheck_kev=False, shodan_cvedb_kev=False)

    def current():
        with store.reading() as db:
            row = db.execute("SELECT payload_json FROM current_findings").fetchone()
            for table in ("events", "scan_finding_details"):
                assert all("_unanswered" not in r[0] for r in db.execute(f"SELECT payload_json FROM {table}"))
        assert "_unanswered" not in str(store.dashboard_snapshot()) + str(store.latest_findings())
        assert "_negative" not in row[0]
        return json.loads(row[0])

    store.record_scan([complete])
    assert "_unanswered" not in current()
    for _ in range(2):
        scan_clock.instant += timedelta(days=1)
        store.record_scan([observation()])
        assert "_unanswered" not in current()
    for key in ("client", "system_id", "product", "version"):
        store.record_scan([complete])
        asset = replace(complete.asset, **{key: "changed"})
        store.record_scan([replace(complete, asset=asset, findings=(replace(observation().findings[0], asset=asset),))])
        assert "_unanswered" not in current()
        # A failed list keeps its old flag. Nothing confirmed it for the new observation.
        store.record_scan([complete])
        failed = catalog_result("cisa_kev", HealthStatus.FAILED)
        store.record_scan([replace(failed, asset=asset, findings=(replace(failed.findings[0], asset=asset),))])
        assert current()["vulnerability"]["cisa_kev"] is False and current()["_unanswered"] == ["cisa_kev"]
    store.record_scan([complete])
    store.record_scan([observation(aliases=("CVE-2026-5678",))])
    assert "_unanswered" not in current()
    store.record_scan([complete])
    assert "_unanswered" not in current()


def test_retention_keeps_the_note_and_risk_refresh_replaces_it(ready, scan_clock):
    from cvebeacon.models import Evidence
    _, store, _, _ = ready
    store.record_scan([catalog_result("eu_kev", HealthStatus.FAILED)])
    first = scan_clock.instant.isoformat()
    partial = catalog_result("nvd", HealthStatus.FAILED)
    scan_clock.instant += timedelta(days=1)
    store.record_scan([partial])
    assert store.dashboard_snapshot()["findings"][0]["last_seen"] == first
    with store.reading() as db:
        assert json.loads(db.execute("SELECT payload_json FROM current_findings").fetchone()[0])["_unanswered"] == ["eu_kev"]
    scan_clock.instant += timedelta(days=1)
    item = observation(eu_kev=True, cisa_kev=None).findings[0]
    listing = Evidence("eu_kev", "known_exploitation", "listed")
    health = partial.source_health + catalog_result("eu_kev").source_health
    _, events = store.record_scan([replace(partial, findings=(replace(item, evidence=(listing,)),), source_health=health)])
    assert events and "_unanswered" not in str(store.history_event(events[0]))
    with store.reading() as db:
        seen, payload = db.execute("SELECT last_seen,payload_json FROM current_findings").fetchone()
    assert seen == scan_clock.instant.isoformat()
    assert json.loads(payload)["_unanswered"] == ["cisa_kev"]


def test_cvss_only_disagreement(ready):
    _, store, users, client = ready
    value = observation(cvss_score=9.3, cvss_version="4.0")
    message = "CVSS claims differ; the highest reported base score is displayed; see source evidence"
    item = replace(value.findings[0], conflicts=(message,))
    store.record_scan([replace(value, findings=(item,), coverage=A.COVERAGE_UNKNOWN)])
    assert "9.3" in preview(client).text
    dismiss(client)
    assert active(client)
    with users.transaction() as db:
        assert db.execute("SELECT score FROM cb_finding_decision").fetchone()[0] == 9.3
    store.record_scan([replace(value, findings=(replace(item, conflicts=(message, "does not apply")),))])
    assert not active(client)


def test_grace_during_and_after_attempts(ready):
    _, store, _, client = ready
    dismiss(client)
    attempt = store.start_scan()
    assert active(client) and "1 dismissed" in client.get("/").text
    store.finish_scan(attempt, successful=False)
    assert active(client)
    for value in (replace(observation(), coverage=A.COVERAGE_UNKNOWN), catalog_result("cisa_kev", HealthStatus.FAILED)):
        store.record_scan([value], inventory_incomplete=True)
        assert active(client)
    for status in (HealthStatus.FAILED, HealthStatus.DEGRADED):
        store.record_scan([catalog_result("epss", status)])
        assert active(client)
    store.record_scan([replace(observation(), findings=(), coverage=A.COVERAGE_UNKNOWN)])
    assert active(client) and "Last confirmed" in client.get(ASSET).text


def test_eight_day_confirmation_boundary(ready, monkeypatch):
    from cvebeacon.dashboard_home import HOME_CACHE_EXTENSION, HomeContextCache
    _, store, _, client = ready
    seen = datetime.fromisoformat(store.dashboard_snapshot()["findings"][0]["last_seen"])
    class Clock(datetime):
        @classmethod
        def now(cls, tz):
            return instant
    instant = seen + timedelta(days=8)
    client.application.extensions[HOME_CACHE_EXTENSION] = HomeContextCache(clock=lambda: instant.timestamp())
    monkeypatch.setattr(dashboard, "datetime", Clock)
    dismiss(client, end=(instant.date() + timedelta(days=2)).isoformat())
    assert active(client) and "1 dismissed" in client.get("/").text
    instant += timedelta(microseconds=1)
    assert not active(client) and 'value="preview"' not in detail(client).text
    instant += timedelta(seconds=30)
    assert "1 dismissed" not in client.get("/").text


def test_watch_catalog_filter_and_embedded_cisa(ready):
    config, _, _, _ = ready
    watch = WatchStore(config.watch.database)
    watch.initialize()
    client = signed_in(replace(config, watch=replace(config.watch, enabled=True, sources=("nvd",))))
    dismiss(client)
    with watch.transaction() as db:
        db.execute("INSERT INTO watch_kev(catalog,cve_id) VALUES ('eu',?)", (CVE,))
    assert active(client)
    with watch.transaction() as db:
        db.execute("""INSERT INTO watch_cve(cve_id,status,cvss_json,cwes_json,products_json,
            references_json,first_seen,updated_at,cisa_kev_added)
            VALUES (?,'published','[]','[]','[]','[]',?,?,?)""", (CVE, day(0), day(0), day(0)))
        db.execute("INSERT OR IGNORE INTO watch_explorer_metrics(cve_id) VALUES (?)", (CVE,))
    assert active(client)


def test_lock_then_identical_scan(ready):
    from cvebeacon.locking import OperationLock
    config, store, _, client = ready
    data = form(preview(client), "confirm")
    lock = OperationLock(config, "run")
    assert lock.acquire()
    try:
        page = client.post(URL, data=data)
        assert page.status_code == 409 and not active(client)
        assert "Private &lt;evidence&gt;" in page.text
    finally:
        lock.release()
    store.record_scan([observation()])
    assert client.post(URL, data=data).status_code == 303


def test_home_cache_reused_and_invalidated(ready, monkeypatch):
    from cvebeacon import dashboard_decisions
    from cvebeacon.dashboard_home import HOME_CACHE_EXTENSION
    _, _, _, client = ready
    calls = []
    assess = dashboard_decisions.assess
    def count(*args, **kwargs):
        calls.append(True)
        return assess(*args, **kwargs)
    assert "1 dismissed" not in client.get("/").text
    dismiss(client)
    monkeypatch.setattr(dashboard_decisions, "assess", count)
    for _ in range(2):
        assert "1 dismissed" in client.get("/").text
    assert len(calls) == 1
    cached, _ = client.application.extensions[HOME_CACHE_EXTENSION]._value
    assert not {"identities", "settings", "answers", "changes", "runs"} & cached.keys()
    assert "Private" not in repr(cached)
    reopen = form(detail(client), "reopen")
    assert client.post(URL, data={**reopen, "note": "Recheck"}).status_code == 303
    assert "1 dismissed" not in client.get("/").text


def test_detail_history_limit_and_privacy(ready):
    _, _, users, client = ready
    dismiss(client)
    with users.transaction() as db:
        cols = ",".join(r[1] for r in db.execute("PRAGMA table_info(cb_finding_decision)") if r[1] != "id")
        for i in range(50):
            db.execute(f"INSERT INTO cb_finding_decision({cols}) SELECT {cols} FROM cb_finding_decision WHERE id=1")
            db.execute("UPDATE cb_finding_decision SET note=? WHERE id=?", (f"entry {i}", i+2))
    for url in (ASSET, "/findings"):
        page = client.get(url).text
        assert "Private" not in page and 'name="note"' not in page and "0 dismissed hidden" not in page
        assert ">Dismissal</a>" in page
    page = detail(client).text
    assert "50 of 51" in page and page.count("Dismissal recorded by") == 50
    assert "Private" not in page and page.index("entry 49") < page.index("entry 0")


def test_return_to_filtered_page_and_keep_input(ready):
    _, _, _, client = ready
    page = client.get("/findings?work=open&q=Widget&page=2")
    assert "0 dismissed hidden" not in page.text and 'name="note"' not in page.text
    data = form(detail(client, page))
    data.update(reason="Risk accepted", note=NOTE, end=day(91))
    error = client.post(URL, data=data)
    assert error.status_code == 400 and "Private &lt;evidence&gt;" in error.text
    assert "Explanation" in client.post(URL, data={**data, "note": " "}).text
    confirm = client.post(URL, data={**data, "end": day(10)})
    response = client.post(URL, data=form(confirm, "confirm"), follow_redirects=True)
    assert "Finding dismissed" in response.text and response.request.path == "/findings"
    assert dict(response.request.args) == {"work": "open", "q": "Widget", "page": "2"}
    assert "Private" not in response.request.url


def test_unavailable_package_score_is_not_new_evidence(ready):
    config, store, _, client = ready
    config.inventory.path.write_text("asset_id,client,vendor,purl\na,Example,Acme,pkg:pypi/example@1.0.0\n",
                                     encoding="utf-8", newline="\n")
    from cvebeacon.inventory import load_inventory
    asset, = load_inventory(config.inventory)

    def scan(score, status, changed=False):
        value = observation(cvss_score=score, cvss_version="3.1" if score else None,
                            cvss_vector="v" if score else None, source_ids=("AAA",))
        item = value.findings[0]
        evidence = replace(item.evidence[0], source="osv", details={"affected": [1 if changed else 0]})
        health = replace(value.source_health[0], source="nvd", status=status)
        store.record_scan([replace(value, asset=asset, source_health=(health,),
                                   findings=(replace(item, asset=asset, evidence=(evidence,)),))])

    scan(7.5, HealthStatus.OK)
    dismiss(client)
    with config.config_path.open("a", encoding="utf-8", newline="\n") as out:
        out.write("\n[[product_mappings]]\nvendor='Acme'\nproduct='example'\n"
                  "cpe='cpe:2.3:a:acme:example:*:*:*:*:*:*:*:*'\n")
    assert active(client)
    scan(None, HealthStatus.DEGRADED)
    assert active(client)
    store.record_scan([replace(observation(), asset=replace(asset, asset_id="b"), findings=())])
    assert active(client)
    scan(None, HealthStatus.DEGRADED, changed=True)
    assert active(client)
    scan(6.1, HealthStatus.DEGRADED)
    assert active(client)
    scan(7.5, HealthStatus.OK)
    assert active(client)
    scan(8.5, HealthStatus.DEGRADED)
    assert not active(client)
    scan(None, HealthStatus.OK)
    assert not active(client)


def test_latest_confirmation_required_only_to_start(ready):
    _, store, _, client = ready
    data = request_data(client)
    store.record_scan([replace(observation(), findings=())])
    assert 'value="preview"' not in detail(client).text
    page = client.post(URL, data=data)
    assert page.status_code == 409 and "Private &lt;evidence&gt;" in page.text
    store.record_scan([observation()])
    confirm = form(client.post(URL, data=data), "confirm")
    store.record_scan([replace(observation(), coverage=A.COVERAGE_UNKNOWN)])
    assert client.post(URL, data=confirm).status_code == 303
    store.record_scan([replace(observation(), findings=())])
    assert active(client)
    page = detail(client).text
    assert "Dismissed by admin" in page and "Cannot dismiss" not in page and 'value="reopen"' in page


def test_watch_damage_and_exploitation_do_not_change_decisions(ready):
    config, store, _, _ = ready
    alias = "CVE-2026-9999"
    store.record_scan([observation(aliases=(alias,))])
    watch = WatchStore(config.watch.database)
    watch.initialize()
    client = signed_in(replace(config, watch=replace(config.watch, enabled=True)))
    dismiss(client)
    with watch.transaction() as db:
        db.execute("INSERT INTO watch_explorer_metrics(cve_id,nvd_score) VALUES (?,11)", (alias,))
        db.execute("INSERT INTO watch_explorer_metrics(cve_id,nvd_exploitation) VALUES (?,3)", (CVE,))
    assert active(client)


def test_failed_list_cannot_start_dismissal(ready):
    config, store, _, _ = ready
    client = signed_in(replace(config, sources=replace(config.sources, cisa_kev_enabled=True)))
    store.record_scan([catalog_result("cisa_kev")])
    data = request_data(client)
    store.record_scan([catalog_result("cisa_kev", HealthStatus.FAILED)])
    assert 'value="preview"' not in detail(client).text
    assert client.post(URL, data=data).status_code == 409
    store.record_scan([catalog_result("cisa_kev")])
    dismiss(client)


def test_each_enabled_list_needs_its_own_answer(ready, scan_clock):
    config, store, _, _ = ready
    sources = replace(config.sources, cisa_kev_enabled=True, eu_kev_enabled=True)
    client = signed_in(replace(config, sources=sources))
    cisa, eu = catalog_result("cisa_kev"), catalog_result("eu_kev")
    store.record_scan([replace(cisa, source_health=cisa.source_health + eu.source_health)])
    dismiss(client)
    scan_clock.instant += timedelta(days=7)
    failed = catalog_result("cisa_kev", HealthStatus.FAILED)
    store.record_scan([replace(failed, source_health=failed.source_health + catalog_result("eu_kev").source_health)])
    assert not active(client)
    assert active(signed_in(replace(config, sources=replace(sources, cisa_kev_enabled=False))))
    assert "1 dismissed" not in client.get("/").text


def test_changed_form_and_invalid_back_target(ready):
    _, _, _, client = ready
    data = request_data(client)
    assert client.post(URL, data={**data, "back": "//example.com"}).status_code == 400
    assert client.post(URL, data={**data, "back": "/findings?page=2"}).status_code == 409
    assert client.post(URL, data={**data, "action": "confirm"}).status_code == 409
    assert not active(client)


def run_scan(config, monkeypatch, *results):
    monkeypatch.setattr(cli, "_run_query", lambda *args, **kwargs: list(results))
    return cli._run_scan(config)


def test_only_new_signals_explain_a_dismissal_change():
    from cvebeacon.finding_decisions import end_reason

    previous = observation(cisa_kev=True).findings[0].to_dict()
    fresh = observation(cisa_kev=True, eu_kev=True, vulncheck_ransomware=True).findings[0].to_dict()
    assert end_reason(fresh, previous=previous) == "Listed in EU KEV. Ransomware use reported by VulnCheck."
    assert end_reason(fresh, previous=fresh) == ""


def test_stored_dismissal_reason_is_not_inferred_from_current_listing(ready):
    _, store, _, client = ready
    dismiss(client)
    store.record_scan([observation(cisa_kev=True)])
    saved = "A KEV listing (CISA, EU, VulnCheck or Shodan CVEDB) or reported ransomware use prevents dismissal."
    with store.transaction() as db:
        db.execute("UPDATE review_changes SET detail=? WHERE asset_id='a' AND advisory=?", (saved, CVE))
    page = detail(client).text
    assert f" · {saved}" in page and "Cannot dismiss. Listed in CISA KEV." in page
    with store.reading() as db:
        assert db.execute("SELECT detail FROM review_changes WHERE asset_id='a' AND advisory=?", (CVE,)).fetchone()[0] == saved


@pytest.mark.parametrize("field,reason", [
    ("cisa_kev", "Listed in CISA KEV."), ("eu_kev", "Listed in EU KEV."),
    ("vulncheck_kev", "Listed in VulnCheck KEV."), ("shodan_cvedb_kev", "Listed in Shodan CVEDB KEV."),
    ("vulncheck_ransomware", "Ransomware use reported by VulnCheck."),
    ("shodan_cvedb_ransomware", "Ransomware use reported by Shodan CVEDB."), ("rejected", "rejected"),
    ("higher", "higher"), ("first", "first"), ("affected", "affected"),
    ("needs_review", "review"), ("conflicts", "disagree"),
])
def test_scan_ends_dismissal_without_account_writes(ready, monkeypatch, field, reason):
    config, store, users, client = ready
    original = observation(cvss_score=None if field == "first" else 9.1)
    if field == "affected":
        original = replace(original, findings=(replace(original.findings[0], applicability=A.NEEDS_REVIEW),))
    store.record_scan([original])
    dismiss(client)
    if field in {"affected", "needs_review", "conflicts"}:
        change = {"conflicts": ("conflicting versions",)} if field == "conflicts" else {"applicability": A(field)}
        value = replace(original, findings=(replace(original.findings[0], **change),))
    elif field in {"first", "higher"}:
        value = observation(cvss_score=0 if field == "first" else 9.9)
    else:
        value = observation(**{field: True})
    assert run_scan(config, monkeypatch, value) == 0
    assert not active(client)
    for path in ("/", "/findings"):
        page = client.get(path).text
        assert 'href="/findings?work=ended"' in page and "1 dismissal ended in the last scan" in page
    assert "1 matching finding" in client.get("/findings?work=ended").text
    page = detail(client).text
    assert "Dismissal ended" in page and reason in page and "ended by" not in page
    assert "Dismissal ended" not in client.get("/audit").text
    with store.reading() as db:
        end = db.execute("""SELECT completed_at,detail FROM review_changes JOIN runs USING(run_id)
                            WHERE asset_id='a' AND advisory=?""", (CVE,)).fetchone()
        stamp = datetime.fromisoformat(end[0]).strftime("%Y-%m-%d %H:%M UTC")
        assert reason in end[1]
        assert f"Dismissal ended · {stamp} · {end[1]}" in page
    assert run_scan(config, monkeypatch, value) == 0
    assert "ended in the last scan" not in client.get("/").text
    assert run_scan(config, monkeypatch, original) == 0
    assert not active(client)
    with users.transaction() as db:
        assert [r[0] for r in db.execute("SELECT action FROM cb_finding_decision")] == ["dismissed"]
        assert not db.execute("SELECT 1 FROM cb_user_audit WHERE action LIKE 'finding_ended:%'").fetchone()
    assert users.verify_audit() is None
    dismiss(client)
    assert active(client)


@pytest.mark.parametrize("change", [{"cisa_kev": True}, {"cvss_score": 9.9}])
def test_incomplete_scan_uses_fresh_results_and_persisted_alias(ready, monkeypatch, change):
    config, store, _, client = ready
    store.record_scan([observation(source_ids=("OSV-1",))])
    dismiss(client)
    value = observation(cve_id=None, advisory_id="OSV-1", **change)
    health = replace(value.source_health[0], source="euvd", status=HealthStatus.FAILED)
    assert run_scan(config, monkeypatch, replace(value, source_health=(health,))) == 4
    stored, = store.latest_findings()
    assert stored["vulnerability"]["cvss_score"] == 9.1 and not stored["vulnerability"]["cisa_kev"]
    assert not active(client) and "Dismissal ended" in detail(client).text


def test_scan_ignores_other_changes_and_missing_assets(ready, monkeypatch):
    config, store, users, client = ready
    dismiss(client)
    changed = observation(cvss_score=6.1, epss_score=.99, summary="updated", cvss_vector="changed")
    item = changed.findings[0]
    changed = replace(changed, findings=(replace(item, conflicts=("CVSS claims differ; ratings",),
        evidence=(replace(item.evidence[0], details={"products": ["new"]}),)),))
    other = observation(cisa_kev=True)
    asset = replace(other.asset, asset_id="b")
    other = replace(other, asset=asset, findings=(replace(other.findings[0], asset=asset),))
    for value in (changed, other, replace(changed, findings=()), observation(cvss_score=None)):
        assert run_scan(config, monkeypatch, value) == 0
        assert active(client)
    with users.transaction() as db:
        assert db.execute("SELECT count(*) FROM cb_finding_decision").fetchone()[0] == 1


def test_quiet_scan_needs_no_write_lock(ready, monkeypatch, caplog):
    config, _, users, client = ready
    dismiss(client)
    with users.transaction():
        assert run_scan(config, monkeypatch, observation()) == 0
    assert "dismiss" not in caplog.text.lower() and active(client)


@pytest.mark.parametrize("case", ["missing", "empty", "damaged", "locked", "audit"])
def test_account_failure_cannot_stop_scan(ready, monkeypatch, caplog, case):
    import sqlite3
    config, store, users, client = ready
    if case != "empty":
        dismiss(client)
    if case in {"missing", "damaged"}:
        config = replace(config, watch=replace(config.watch, database=users.path.parent / "other" / "watch.db"))
        path = config.watch.users_database
        path.parent.mkdir(mode=0o700)
        if case == "damaged":
            path.write_bytes(b"damaged")
            path.chmod(0o600)
    if case == "audit":
        with users.transaction() as db:
            db.execute("""CREATE TRIGGER audit_error BEFORE INSERT ON cb_user_audit
                BEGIN SELECT RAISE(ABORT,'private'); END""")
    connect = sqlite3.connect
    timeouts = []
    def traced(*args, **kwargs):
        if users.path.as_uri() in str(args[0]):
            timeouts.append(kwargs.get("timeout"))
            kwargs["timeout"] = 0
        return connect(*args, **kwargs)
    with users.transaction() as db:
        if case == "locked":
            db.execute("UPDATE cb_user SET username=username")
        else:
            db.commit()
        caplog.clear()
        with monkeypatch.context() as patch:
            patch.setattr(sqlite3, "connect", traced)
            assert run_scan(config, patch, observation(cvss_score=9.9)) == 0
        assert not timeouts
        warnings = [r for r in caplog.records if r.levelname == "WARNING" and "dismiss" in r.message.lower()]
        assert not warnings
        assert "private" not in caplog.text
        assert not db.execute("SELECT 1 FROM cb_finding_decision WHERE action='ended'").fetchone()
    if case == "missing":
        assert not path.exists()
    assert store.latest_findings()[0]["vulnerability"]["cvss_score"] == 9.9
    assert not active(client)


@pytest.mark.parametrize("field,value", [("aliases", None), ("source_ids", None), ("aliases", "bad")])
def test_invalid_identifiers(ready, field, value):
    _, store, _, client = ready
    dismiss(client)
    with store.transaction() as db:
        db.execute("UPDATE current_findings SET payload_json=json_set(payload_json,?,?)",
                   ("$.vulnerability." + field, value))
    assert "Totals are incomplete" in client.get(ASSET).text
    for path, status in ((ASSET, 200), ("/findings?q=widget", 503), ("/findings/dismissal?asset=a&advisory=" + CVE, 404)):
        page = client.get(path)
        assert page.status_code == status and CVE not in page.text and "Dismissed by" not in page.text
        assert "b, a, d" not in page.text
        assert 'value="preview"' not in page.text
    assert "1 dismissed" not in client.get("/").text


def test_exposure_counts_clear_work_but_list_switches_keep_it(ready):
    _, _, _, client = ready
    dismiss(client)
    page = client.get("/findings?work=open&q=widget").text
    for target in ("applicability=affected", "applicability=needs_review", "applicability=coverage_unknown",
                   "applicability=not_affected", "cisa=yes"):
        link, = [unescape(h) for h in re.findall(r'href="([^"]+)"', page) if target in h]
        assert "q=widget" in link
        if target == "applicability=affected":
            assert "work=" not in link
            assert CVE in client.get(link).text
        else:
            assert "work=open" in link


@pytest.mark.parametrize("case", ["not requested", "future", "two assets"])
def test_only_the_fresh_field_counts_as_an_answer(ready, case):
    config, store, _, _ = ready
    config.inventory.path.write_text("asset_id,vendor,product,version,client\na,Acme,Widget,1,Example\n"
                                     "b,Acme,Widget,1,Example\n", encoding="utf-8", newline="\n")
    client = signed_in(replace(config, sources=replace(config.sources, cisa_kev_enabled=True)))
    a = catalog_result("cisa_kev")
    health = a.source_health[0]
    if case == "not requested":
        health = replace(health, message="not requested; no CVEs")
    if case == "future":
        health = replace(health, checked_at=utc_now() + timedelta(days=2))
    b = replace(a.asset, asset_id="b")
    store.record_scan([replace(observation(cisa_kev=None if case == "two assets" else False), source_health=(health,)),
                       replace(a, asset=b, findings=(replace(a.findings[0], asset=b),))])
    for key in ("a", "b"):
        page = detail(client, client.get("/findings?asset=" + key))
        assert ('value="preview"' in page.text) == (key == "b" or case != "two assets")


def test_saved_flags_and_intervening_actions(ready):
    _, _, users, client = ready
    old = form(preview(client), "confirm")
    dismiss(client)
    assert client.post(URL, data={**form(detail(client), "reopen"), "note": "enabled"}).status_code == 303
    assert client.post(URL, data=old).status_code == 409
    dismiss(client)
    with users.transaction() as db:
        db.execute("ALTER TABLE cb_finding_decision ADD COLUMN flags TEXT")
        db.execute("UPDATE cb_finding_decision SET flags=?", ("[" * 200_000,))
    assert active(client)


@pytest.mark.parametrize("flag", [
    "vulncheck_kev", "vulncheck_ransomware", "shodan_cvedb_kev", "shodan_cvedb_ransomware",
])
def test_stored_risk_without_account_access(ready, monkeypatch, flag):
    config, store, _, client = ready
    dismiss(client)
    # Reading a committed scan needs no further work from the scanner.
    store.record_scan([observation(**{flag: True})])
    assert not active(client)
    assert 'value="preview"' not in detail(client).text
    assert run_scan(config, monkeypatch, observation(**{flag: True})) == 0
    assert run_scan(config, monkeypatch, observation()) == 0
    assert not active(client) and "Dismissal ended" in detail(client).text


@pytest.mark.parametrize("change", ["score", "exploited", "affected", "optional"])
def test_next_scan_remembers_an_earlier_risk_increase(ready, change):
    _, store, users, client = ready
    original = observation()
    higher = observation(cvss_score=9.9) if change == "score" else observation(eu_kev=True)
    if change == "affected":
        higher = original
        original = replace(original, findings=(replace(original.findings[0], applicability=A.NEEDS_REVIEW),))
        store.record_scan([original])
    elif change == "optional":
        from cvebeacon.models import SourceHealth
        higher = observation(vulncheck_ransomware=True)
        original = replace(original, source_health=(SourceHealth("nvd", HealthStatus.FAILED, utc_now(), "offline"),))
    dismiss(client)
    # The next scan must leave the preceding increase visible.
    store.record_scan([higher])
    assert not active(client)
    store.record_scan([original])
    assert not active(client) and "Dismissal ended" in detail(client).text
    assert users.verify_audit() is None


def test_new_score_baseline_ignores_prior_and_watch(ready, monkeypatch):
    config, store, users, _ = ready
    watch = WatchStore(config.watch.database)
    watch.initialize()
    client = signed_in(replace(config, watch=replace(config.watch, enabled=True)))
    dismiss(client)
    assert client.post(URL, data={**form(detail(client), "reopen"), "note": "enabled"}).status_code == 303
    with watch.transaction() as db:
        db.execute("INSERT INTO watch_explorer_metrics(cve_id,nvd_score) VALUES (?,6.1)", (CVE,))
    store.record_scan([observation(cvss_score=None)])
    assert "Unknown" in preview(client).text
    dismiss(client)
    assert active(client)
    with users.transaction() as db:
        assert db.execute("SELECT score FROM cb_finding_decision ORDER BY id DESC").fetchone()[0] is None
    assert run_scan(config, monkeypatch, observation(cvss_score=1)) == 0
    assert not active(client)


@pytest.mark.parametrize("message", ["on", "on; not requested; no resolved CPE; 1/1 CVE lookups completed"])
def test_cvedb_answer_and_failed_refresh(ready, monkeypatch, message, scan_clock):
    config, store, _, _ = ready
    client = signed_in(replace(config, sources=replace(config.sources, shodan_cvedb_enabled=True)))
    assert 'value="preview"' not in detail(client).text
    value = catalog_result("shodan_cvedb")
    store.record_scan([replace(value, source_health=(replace(value.source_health[0], message=message),))])
    dismiss(client)
    scan_clock.instant += timedelta(days=7)
    assert run_scan(config, monkeypatch, catalog_result("shodan_cvedb", HealthStatus.FAILED)) == 4
    assert not active(client)
    scan_clock.instant += timedelta(days=2)
    assert not active(client)


def test_concurrent_first_decision_table(ready):
    _, _, users, client = ready
    with users.transaction() as db:
        db.execute("DROP TABLE cb_finding_decision")
    code = ("from cvebeacon.watch.users import UserStore; from pathlib import Path; import sys; "
            "UserStore(Path(sys.argv[1])).initialize(create=False)")
    processes = [subprocess.Popen([sys.executable, "-c", code, str(users.path)]) for _ in range(4)]
    assert [p.wait() for p in processes] == [0] * 4
    with users.transaction() as db:
        tables = {r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        assert "cb_finding_decision" in tables and "cb_old_decision" not in tables
        columns = {r[1] for r in db.execute("PRAGMA table_info(cb_finding_decision)")}
        assert not columns.intersection({"fingerprint", "flags"})
    dismiss(client)
    assert active(client)


def test_scan_skips_reopened_dismissal(ready, monkeypatch):
    config, _, users, client = ready
    dismiss(client)
    assert client.post(URL, data={**form(detail(client), "reopen"), "note": "enabled"}).status_code == 303
    assert run_scan(config, monkeypatch, observation(cisa_kev=True)) == 0
    with users.transaction() as db:
        assert not db.execute("SELECT id FROM cb_finding_decision WHERE action='ended'").fetchall()


@pytest.mark.parametrize("offset", [timedelta(hours=-2), timedelta(days=40)])
@pytest.mark.parametrize("status", [HealthStatus.OK, HealthStatus.FAILED])
def test_scan_clock_cannot_hide_listing(ready, monkeypatch, offset, status):
    config, _, _, client = ready
    dismiss(client)
    value = replace(observation(cisa_kev=True), source_health=catalog_result("euvd", status).source_health)
    with monkeypatch.context() as patch:
        patch.setattr("cvebeacon.state._timestamp", lambda: (utc_now() + offset).isoformat())
        assert run_scan(config, patch, value) == (0 if status == HealthStatus.OK else 4)
    assert run_scan(config, monkeypatch, observation()) == 0
    assert not active(client) and "Dismissal ended" in detail(client).text


@pytest.mark.parametrize("source,status,ends", [
    ("nvd", HealthStatus.DISABLED, False), ("epss", HealthStatus.FAILED, True),
])
def test_changed_assessment_depends_on_core_sources(ready, monkeypatch, source, status, ends):
    config, _, _, client = ready
    dismiss(client)
    value = catalog_result(source, status)
    value = replace(value, findings=(replace(value.findings[0], applicability=A.NEEDS_REVIEW),))
    assert run_scan(config, monkeypatch, value) == (4 if status == HealthStatus.FAILED else 0)
    assert not active(client)
    assert ("Dismissal ended" in detail(client).text) == ends
    # Recovery changes the stored Needs review assessment to Affected.
    assert run_scan(config, monkeypatch, observation()) == 0
    assert "Dismissal ended" in detail(client).text and not active(client)


def test_incomplete_applicability_alone_is_not_a_new_judgment(ready, monkeypatch):
    config, _, _, client = ready
    dismiss(client)
    value = observation(cvss_score=None)
    health = replace(value.source_health[0], source="nvd", status=HealthStatus.FAILED)
    item = replace(value.findings[0], applicability=A.NEEDS_REVIEW, confidence="limited",
                   reason="core applicability sources are incomplete")
    partial = replace(value, source_health=(health,), findings=(item,))
    assert run_scan(config, monkeypatch, partial) == 4
    assert active(client)
    assert run_scan(config, monkeypatch, replace(partial, findings=(replace(item, conflicts=("conflict",)),))) == 4
    assert "Dismissal ended" in detail(client).text and not active(client)


def test_same_time_scans_do_not_end_a_newer_decision(ready, monkeypatch):
    _, store, users, client = ready
    stamp = utc_now().isoformat()
    monkeypatch.setattr("cvebeacon.state._timestamp", lambda: stamp)
    store.record_scan([observation()])
    dismiss(client)
    run, _ = store.record_scan([observation(cvss_score=9.9)])
    assert "1 dismissal ended in the last scan" in client.get("/").text
    assert "1 matching finding" in client.get("/findings?work=ended").text
    scoped = client.get("/findings", query_string=dict(scan_client="Example", scan_run=run))
    link = unescape(re.search(r'href="([^"]+)">1 dismissal ended in the last scan', scoped.text)[1])
    assert f"scan_run={run}" in link and "scan_client=Example" in link
    assert "1 matching finding" in client.get(link).text
    dismiss(client)
    assert active(client)
    with users.transaction() as db:
        assert db.execute("SELECT run_id FROM cb_finding_decision ORDER BY id DESC").fetchone()[0] == run
    store.record_scan([observation(cvss_score=9.9)])
    assert active(client) and "ended in the last scan" not in client.get("/").text


@pytest.mark.parametrize("other_asset", [False, True])
def test_latest_run_must_confirm_even_at_same_time(ready, scan_clock, other_asset):
    _, store, _, client = ready
    first = observation()
    asset = replace(first.asset, asset_id="b")
    other = replace(first, asset=asset, findings=(replace(first.findings[0], asset=asset),))
    store.record_scan([first, other] if other_asset else [first])
    data = request_data(client)
    store.record_scan([other if other_asset else replace(first, findings=())])
    assert 'value="preview"' not in detail(client, client.get(ASSET)).text
    assert ">Dismiss</a>" not in client.get(ASSET).text
    assert client.post(URL, data=data).status_code == 409


def test_stored_judgment_overrides_unchanged_alert_fingerprint(ready):
    _, store, _, client = ready
    dismiss(client)
    with store.transaction() as db:
        db.execute("UPDATE current_findings SET payload_json=json_set(payload_json,'$.applicability','needs_review')")
    assert not active(client) and "now needs review" in detail(client).text


def test_home_totals_survive_missing_decisions(ready):
    _, _, users, client = ready
    dismiss(client)

    def cards():
        return client.get("/").text.split('id="home-kpis"')[1].split('id="home-secondary-counts"')[0]

    before = cards()
    assert "Affected findings" in before and "Could not check" not in before
    with users.transaction() as db:
        db.execute("ALTER TABLE cb_finding_decision RENAME TO unreadable")
    assert before == cards() and "1 dismissed" not in client.get("/").text
    for path in ("/findings", ASSET):
        assert "Decision history unavailable. Findings stay open." in client.get(path).text


def test_restore_ended_dismissal(ready, monkeypatch):
    config, _, _, client = ready
    dismiss(client)
    assert run_scan(config, monkeypatch, observation(cisa_kev=True)) == 0
    assert run_scan(config, monkeypatch, observation()) == 0
    saved = backup.create(config)
    dismiss(client)
    assert active(client)
    backup.restore(config, saved.id)
    fresh = signed_in(config)
    assert not active(fresh)
    page = detail(fresh).text
    assert "Dismissal ended" in page and "backup was restored" in page and "Private" in page
    assert "Open · Dismissal ended" in page and page.count("backup was restored") == 1
    assert "Run a new scan" in page and page.index("Run a new scan") < page.index("Decision history")
    assert UserStore(config.watch.users_database).verify_audit() is None


@pytest.mark.parametrize("dashboard_restore", [True, False])
def test_restoring_accounts_cannot_reapply_a_dismissal(ready, monkeypatch, dashboard_restore):
    config, store, users, client = ready
    dismiss(client)
    saved = backup.create(config, include_managed=False)
    assert backup.verify(config, saved.id).valid
    if dashboard_restore:
        monkeypatch.setattr(backup, "dashboard_job_id", lambda: 1)
    result = backup.restore(config, saved.id, include_managed=False)
    assert ("users" in result["skipped"]) == dashboard_restore
    client = signed_in(config)
    assert not active(client)
    page = detail(client).text
    assert "backup was restored" in page and "Private" in page and 'value="preview"' not in page
    assert store.record_scan([observation()])[1] == []
    assert not active(client) and 'value="preview"' in detail(client).text
    assert UserStore(users.path).verify_audit() is None


@pytest.mark.parametrize("dashboard_restore", [True, False])
def test_restore_before_the_first_scan(accounts, monkeypatch, dashboard_restore):
    config, users, _, _ = accounts
    inventory(config)
    saved = backup.create(config)
    if dashboard_restore:
        monkeypatch.setattr(backup, "dashboard_job_id", lambda: 1)
    assert backup.restore(config, saved.id)["restored"] == saved.id
    assert UserStore(users.path).verify_audit() is None
    client = signed_in(config)
    store = StateStore(config.database_path)
    store.record_scan([observation()])
    dismiss(client)
    assert active(client)


@pytest.mark.parametrize("dashboard_restore", [True, False])
@pytest.mark.parametrize("saved_accounts", [True, False])
def test_restore_preserving_live_state_requires_a_new_scan(setup, monkeypatch, dashboard_restore, saved_accounts):
    config, store, _ = setup
    inventory(config)
    users = UserStore(config.watch.users_database)
    if saved_accounts:
        users.add("admin", password=PASSWORD, is_admin=True, authorization=BOOTSTRAP)
    assert not config.database_path.exists()
    saved = backup.create(config)
    if not saved_accounts:
        users.add("admin", password=PASSWORD, is_admin=True, authorization=BOOTSTRAP)
    store.record_scan([observation()])
    client = signed_in(config)
    dismiss(client)
    if dashboard_restore:
        monkeypatch.setattr(backup, "dashboard_job_id", lambda: 1)
    assert "state" in backup.restore(config, saved.id)["preserved"]
    client = signed_in(config)
    assert not active(client) and "1 dismissed" not in client.get("/").text
    assert "backup was restored" in detail(client).text and 'value="preview"' not in detail(client).text
    assert store.record_scan([observation()])[1] == []
    assert not active(client)
    dismiss(client)
    assert active(client) and users.verify_audit() is None


def test_restore_does_not_write_account_decisions(ready, monkeypatch):
    config, store, users, client = ready
    dismiss(client)
    saved = backup.create(config)
    store.record_scan([observation(cvss_score=8)])
    with users.transaction() as db:
        db.execute("""CREATE TRIGGER reject_end BEFORE INSERT ON cb_finding_decision
            BEGIN SELECT RAISE(ABORT,'unavailable'); END""")
    monkeypatch.setattr(backup, "dashboard_job_id", lambda: 1)
    backup.restore(config, saved.id)
    assert not active(client) and "backup was restored" in detail(client).text
    assert store.latest_findings()[0]["vulnerability"]["cvss_score"] == 9.1
    assert users.verify_audit() is None


def test_no_work_filter_without_decision_access(setup):
    config, store, client = setup
    inventory(config)
    store.record_scan([observation()])
    page = client.get("/findings?work=dismissed").text
    assert CVE in page and "named account" in page and "Work list:" not in page
    assert 'href="/findings?work=' not in page


def test_unreadable_history_does_not_filter_work_lists(ready):
    _, _, users, client = ready
    dismiss(client)
    with users.transaction() as db:
        db.execute("ALTER TABLE cb_finding_decision RENAME TO unreadable")
    page = client.get("/findings?work=dismissed").text
    assert CVE in page and "Decision history unavailable" in page
    assert "No findings match" not in page


def test_coverage_explains_work_list_scope(ready):
    _, store, _, client = ready
    store.record_scan([replace(observation(), coverage=A.NEEDS_REVIEW)])
    dismiss(client)
    page = client.get("/findings?work=open&view=coverage").text
    assert "1 coverage record" in page and "Work lists do not filter coverage" in page


def test_home_checks_full_evidence_only_for_decisions(ready, monkeypatch):
    from cvebeacon import state
    _, store, _, client = ready
    dismiss(client)
    other = observation(cve_id="CVE-2026-5678")
    store.record_scan([replace(other, findings=observation().findings + other.findings)])
    checked = []
    validate = state._valid_details

    def counted(finding):
        checked.append(finding["vulnerability"]["cve_id"])
        return validate(finding)

    monkeypatch.setattr(state, "_valid_details", counted)
    assert "1 dismissed" in client.get("/").text
    assert checked == [CVE]
    checked.clear()
    assert client.get("/findings?view=coverage").status_code == 200
    assert checked == [CVE]


@pytest.mark.parametrize("change", [
    "higher", "needs_review", "not_affected", "eu_kev", "cisa_kev", "conflict",
    "vulncheck_kev", "vulncheck_ransomware", "shodan_cvedb_kev", "shodan_cvedb_ransomware",
    "aliases", "source_ids", "cve_id",
])
def test_locked_scans_cannot_revive_a_dismissal(ready, change):
    from cvebeacon.models import Evidence, SourceHealth
    config, store, users, client = ready
    original = observation(cvss_score=6.3, shodan_cvedb_kev=False, shodan_cvedb_ransomware=False)
    store.record_scan([original])
    dismiss(client)
    item, = original.findings
    health = original.source_health
    if change in {"needs_review", "not_affected"}:
        item = replace(item, applicability=A(change))
    elif change == "conflict":
        item = replace(item, conflicts=("conflicting versions",))
    else:
        changes = {change: True}
        if change == "higher":
            changes = {"cvss_score": 9.9}
        elif change in {"aliases", "source_ids", "cve_id"}:
            other = "CVE-2026-5678"
            changes = {"advisory_id": CVE, change: other if change == "cve_id" else (other,)}
        elif change in {"eu_kev", "cisa_kev"}:
            health = (SourceHealth("nvd", HealthStatus.FAILED, utc_now(), "offline"),
                      SourceHealth(change, HealthStatus.OK, utc_now(), "loaded"))
            item = replace(item, evidence=(Evidence(change, "known_exploitation", "listed"),))
        item = replace(item, vulnerability=replace(item.vulnerability, **changes))
    with users.transaction():
        _, events = store.record_scan([replace(original, findings=(item,), source_health=health)])
        if change.startswith(("vulncheck", "shodan")):
            assert not events
        store.record_scan([original])
    assert CVE in client.get("/findings?work=open").text
    assert not active(client) and "Dismissal ended" in detail(client).text
    with users.transaction() as db:
        assert [r[0] for r in db.execute("SELECT action FROM cb_finding_decision")] == ["dismissed"]


@pytest.mark.parametrize("previous,ended", [({"cve_id": None}, True), ({"aliases": (CVE,)}, False),
                                            ({"source_ids": (CVE,)}, False)])
def test_only_a_different_set_of_cves_ends_a_dismissal(ready, previous, ended):
    _, store, _, client = ready
    before = observation(advisory_id=CVE, **previous)
    store.record_scan([before])
    dismiss(client)
    _, events = store.record_scan([observation()])
    assert not events
    assert ("1 dismissal ended in the last scan" in client.get("/").text) is ended
    assert ("identity changed" in detail(client).text) is ended and active(client) is not ended


@pytest.mark.parametrize("other", [True, False])
def test_identity_change_while_advisory_absent(ready, other):
    _, store, _, client = ready
    dismiss(client)
    value = observation(cve_id="CVE-2026-5678")
    asset = replace(value.asset, version="2")
    findings = (replace(value.findings[0], asset=asset),) if other else ()
    store.record_scan([replace(value, asset=asset, findings=findings)])
    assert "1 dismissal ended in the last scan" in client.get("/").text
    store.record_scan([observation()])
    assert CVE in client.get("/findings?work=open").text
    assert "identity changed" in detail(client).text


def test_unreadable_previous_observation_ends_dismissal(ready):
    _, store, _, client = ready
    original = observation(cvss_score=6.3)
    store.record_scan([original])
    dismiss(client)
    with store.transaction() as db:
        db.execute("UPDATE current_findings SET payload_json='{}'")
    store.record_scan([observation(cvss_score=9.9)])
    store.record_scan([original])
    assert not active(client) and "previous observation was unreadable" in detail(client).text


def test_asset_change_after_advisory_change_ends_dismissal(ready):
    _, store, _, client = ready
    store.record_scan([observation(cvss_score=5)])
    original = observation(cvss_score=6.3)
    store.record_scan([original])
    dismiss(client)
    store.record_scan([replace(original, asset=replace(original.asset, version="2"), findings=())])
    store.record_scan([original])
    assert not active(client) and "Asset identity changed" in detail(client).text


@pytest.mark.parametrize("offset", [0, -2])
def test_scan_without_review_tracking_breaks_continuity(ready, offset):
    _, store, _, client = ready
    store.record_scan([observation(cvss_score=6.3)])
    dismiss(client)
    # Older releases write observations and runs without updating the decision history.
    with store.transaction() as db:
        last = db.execute("SELECT completed_at FROM runs ORDER BY rowid DESC LIMIT 1").fetchone()[0]
        stamp = (datetime.fromisoformat(last) + timedelta(hours=offset)).isoformat()
        for score in (9.9, 6.3):
            db.execute("INSERT INTO runs VALUES (?,?,?,'completed',1,1,0)", (str(score), stamp, stamp))
            db.execute("""UPDATE current_findings SET last_seen=?,
                          payload_json=json_set(payload_json,'$.vulnerability.cvss_score',?)""", (stamp, score))
    assert not active(client) and "Run a new scan" in detail(client).text
    store.record_scan([observation(cvss_score=6.3)])
    assert not active(client)
    dismiss(client)
    assert active(client)


def test_unfinished_restore_suspends_decisions_even_on_cached_home(ready):
    from cvebeacon.restore_marker import MARKER
    config, _, _, client = ready
    dismiss(client)
    assert "1 dismissed" in client.get("/").text
    marker = config.database_path.parent / MARKER
    marker.touch()
    assert "1 dismissed" not in client.get("/").text
    assert not active(client) and CVE in client.get("/findings?work=open").text
    assert "Dismissed by" not in client.get(ASSET).text
    assert "restore" in detail(client).text and 'value="preview"' not in detail(client).text
    marker.unlink()
    assert active(client) and "1 dismissed" in client.get("/").text


def test_interrupted_restore_before_review_tracking(ready):
    from cvebeacon.restore_marker import MARKER
    config, store, _, client = ready
    dismiss(client)
    with store.transaction() as db:
        db.execute("DROP TABLE review_changes")
    (config.database_path.parent / MARKER).touch()
    for path in ("/findings?work=open", ASSET):
        page = client.get(path)
        assert page.status_code == 200 and CVE in page.text and "Dismissed by" not in page.text
    with store.reading() as db:
        assert not db.execute("PRAGMA table_info(review_changes)").fetchall()


def test_only_a_new_listing_updates_the_end(ready):
    _, store, _, client = ready
    dismiss(client)
    first, _ = store.record_scan([observation(eu_kev=True)])
    store.record_scan([observation(eu_kev=True)])
    with store.reading() as db:
        assert db.execute("SELECT run_id FROM review_changes WHERE advisory=?", (CVE,)).fetchone()[0] == first
    assert "1 dismissal ended" not in client.get("/findings").text
    store.record_scan([observation(eu_kev=True, cisa_kev=True)])
    assert "1 dismissal ended in the last scan" in client.get("/findings").text


def test_confirm_different_version_same_assessment(ready):
    config, store, _, client = ready
    data = form(preview(client), "confirm")
    inventory(config, version="2")
    value = observation()
    asset = replace(value.asset, version="2")
    store.record_scan([replace(value, asset=asset, findings=(replace(value.findings[0], asset=asset),))])
    assert client.post(URL, data=data).status_code == 409
    assert not active(client)


def test_missing_decision_run(ready):
    _, _, users, client = ready
    dismiss(client)
    with users.transaction() as db:
        db.execute("UPDATE cb_finding_decision SET run_id='missing'")
    assert CVE in client.get("/findings?work=open").text
    assert "scan" in detail(client).text.lower()


@pytest.mark.parametrize("damage", ["json_remove(payload_json,'$.evidence')",
                                     "json_set(payload_json,'$.evidence[0].details',0)"])
def test_damaged_evidence_cannot_be_silently_hidden(ready, damage):
    _, store, _, client = ready
    dismiss(client)
    with store.transaction() as db:
        db.execute(f"UPDATE current_findings SET payload_json={damage}")
    for path in ("/findings?work=open", "/findings?work=dismissed"):
        page = client.get(path)
        assert page.status_code == 200 and "Totals are incomplete" in page.text
        assert "1 dismissed hidden" not in page.text
    assert "1 dismissed" not in client.get("/").text


def test_decision_link_describes_available_action(ready):
    _, store, _, client = ready
    viewer = client.application.test_client()
    login(viewer)
    for url in (ASSET, "/findings"):
        assert ">Decision details</a>" in viewer.get(url).text
        page = client.get(url).text
        assert f'aria-label="Dismiss {CVE} on a"' in page and ">Dismiss</a>" in page
    value = observation()
    store.record_scan([replace(value, findings=(replace(value.findings[0], applicability=A.NOT_AFFECTED),))])
    for url in (ASSET, "/findings"):
        page = client.get(url).text
        assert ">Decision details</a>" in page and ">Open</p>" not in page


@pytest.mark.parametrize("dashboard_restore", [True, False])
def test_restore_without_accounts_requires_a_scan(setup, dashboard_restore, monkeypatch):
    config, store, _ = setup
    inventory(config)
    store.record_scan([observation()])
    saved = backup.create(config)
    if dashboard_restore:
        monkeypatch.setattr(backup, "dashboard_job_id", lambda: 1)
    backup.restore(config, saved.id)
    UserStore(config.watch.users_database).add("admin", password=PASSWORD, is_admin=True, authorization=BOOTSTRAP)
    client = signed_in(config)
    assert 'value="preview"' not in detail(client).text
    store.record_scan([observation()])
    dismiss(client)
    assert active(client)


def test_restore_with_moved_accounts(ready, monkeypatch):
    config, store, _, _ = ready
    saved = backup.create(config, include_managed=False)
    moved = replace(config, watch=replace(config.watch, database=config.database_path.parent / "moved" / "watch.db"))
    users = UserStore(moved.watch.users_database)
    users.add("admin", password=PASSWORD, is_admin=True, authorization=BOOTSTRAP)
    client = signed_in(moved)
    dismiss(client)
    monkeypatch.setattr(backup, "dashboard_job_id", lambda: 1)
    backup.restore(moved, saved.id, include_managed=False)
    assert not active(client) and 'value="preview"' not in detail(client).text
    store.record_scan([observation()])
    assert not active(client)
    dismiss(client)
    assert active(client)


@pytest.mark.parametrize("dashboard_restore", [False, True])
@pytest.mark.parametrize("with_state", [False, True])
def test_marker_failure_keeps_decision_and_audit(accounts, monkeypatch, dashboard_restore, with_state):
    config, users, _, client = accounts
    inventory(config)
    if not with_state:
        saved = backup.create(config)
    store = StateStore(config.database_path)
    store.record_scan([observation()])
    login(client, "admin")
    dismiss(client)
    if with_state:
        saved = backup.create(config)
    store.record_scan([observation(cvss_score=8)])
    before = users.audit_entries()
    if dashboard_restore:
        monkeypatch.setattr(backup, "dashboard_job_id", lambda: 1)
    finish = backup.folders.Folders.finish

    def fail_once(self, rollback=False):
        if not rollback:
            raise OSError("marker busy")
        return finish(self, rollback)

    monkeypatch.setattr(backup.folders.Folders, "finish", fail_once)
    with pytest.raises(backup.BackupError, match="rollback succeeded"):
        backup.restore(config, saved.id)
    assert users.audit_entries() == before and active(client)
    assert store.latest_findings()[0]["vulnerability"]["cvss_score"] == 8
    assert users.verify_audit() is None


@pytest.mark.parametrize("change", ["eu_kev", "score", "needs_review", "not_affected"])
def test_locked_cli_scan_and_recovery(ready, change, monkeypatch):
    from cvebeacon.models import Evidence, SourceHealth
    config, store, users, client = ready
    original = observation(cvss_score=6.3)
    store.record_scan([original])
    dismiss(client)
    if change == "eu_kev":
        value = observation(cvss_score=6.3, eu_kev=True)
        item = replace(value.findings[0], evidence=(Evidence("eu_kev", "known_exploitation", "listed"),))
        value = replace(value, findings=(item,), source_health=(
            SourceHealth("nvd", HealthStatus.FAILED, utc_now(), "offline"),
            SourceHealth("eu_kev", HealthStatus.OK, utc_now(), "loaded")))
    elif change == "score":
        value = observation(cvss_score=9.9)
    else:
        value = replace(original, findings=(replace(original.findings[0], applicability=A(change)),))
    with users.transaction():
        assert run_scan(config, monkeypatch, value) == (4 if change == "eu_kev" else 0)
    assert "1 dismissal ended in the last scan" in client.get("/").text
    if change == "not_affected":
        assert "not affected" in detail(client).text.lower()
    with users.transaction():
        assert run_scan(config, monkeypatch, original) == 0
    assert CVE in client.get("/findings?work=open").text
    assert not active(client)


def test_quiet_scans_leave_review_rows_alone_and_roll_back_together(ready):
    from cvebeacon.errors import StateError
    _, store, _, client = ready
    dismiss(client)

    def changes():
        with store.reading() as db:
            latest = db.execute("SELECT run_id FROM runs ORDER BY rowid DESC LIMIT 1").fetchone()[0]
            assert db.execute("SELECT run_id FROM review_changes WHERE asset_id=''").fetchone()[0] == latest
            return [tuple(row) for row in db.execute("SELECT * FROM review_changes WHERE asset_id<>''")]

    baseline = changes()
    assert len(baseline) == 1 and baseline[0][:2] == ("a", "")
    with store.transaction() as db:
        db.execute("""CREATE TRIGGER no_updates BEFORE UPDATE ON review_changes
                      BEGIN SELECT RAISE(ABORT,'unchanged identity'); END""")
    store.record_scan([observation()])
    assert changes() == baseline
    with store.transaction() as db:
        db.execute("""CREATE TRIGGER fail_scan BEFORE INSERT ON events
                      BEGIN SELECT RAISE(ABORT,'event write failed'); END""")
    with pytest.raises(StateError):
        store.record_scan([observation(cvss_score=10)])
    assert changes() == baseline and active(client)


def test_first_scan_after_migration_requires_new_decision(ready):
    _, store, _, client = ready
    dismiss(client)
    with store.transaction() as db:
        db.execute("DROP TABLE review_changes")
    assert not active(client) and 'value="preview"' not in detail(client).text
    store.record_scan([observation()])
    assert not active(client)
    dismiss(client)
    assert active(client)


def test_return_from_lower_or_missing_score_is_new_information(ready):
    _, store, _, client = ready
    for lower in (6.1, None):
        dismiss(client)
        store.record_scan([observation(cvss_score=lower)])
        assert active(client)
        store.record_scan([observation()])
        assert not active(client) and "Dismissal ended" in detail(client).text


def test_partial_source_failure_cannot_conclude_not_affected(ready):
    _, store, _, client = ready
    dismiss(client)
    partial = catalog_result("nvd", HealthStatus.FAILED)
    store.record_scan([replace(partial, findings=(replace(partial.findings[0], applicability=A.NOT_AFFECTED),))])
    store.record_scan([observation()])
    assert active(client)


def test_dismissal_reason_for_unreadable_inventory(ready):
    config, _, _, client = ready
    dismiss(client)
    config.inventory.path.unlink()
    text = client.get("/findings?work=open").text
    assert "Could not verify the asset in the current inventory." in text
    assert "Asset identity changed or removed" not in text
    inventory(config)
    assert active(client)


def test_changed_asset_keeps_its_reason_while_another_inventory_is_unreadable(ready):
    config, _, _, client = ready
    dismiss(client)
    private_directory(config.inventory_directory, owner_only=True)
    (config.inventory_directory / f"{client_key('Other')}.json").write_bytes(b"not json")
    assert active(client)
    inventory(config, version="2")
    text = client.get("/findings?work=open").text
    assert "Asset identity changed or removed from inventory." in text
    assert "Could not verify the asset" not in text
