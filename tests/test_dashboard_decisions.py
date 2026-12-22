"""A work-list decision must never change monitoring evidence."""

from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from html import unescape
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

from cvebeacon import backup, dashboard, dashboard_setup, tech_report
from cvebeacon.models import Applicability as A, HealthStatus, utc_now
from cvebeacon.notifications import alert_items, render_text
from cvebeacon.reporting import write_json, write_xlsx
from cvebeacon.state import StateStore
from cvebeacon.stix import export_stix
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


def request_data(client, **changes):
    data = form(client.get("/findings"))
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


def test_decision_round_trip_and_privacy(ready, caplog):
    config, store, users, client = ready
    page = client.get("/findings")
    assert all(value in page.text for value in ("All", "Open work", "Dismissed", "Risk accepted",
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
        assert all(value in text for value in ("Dismissed by admin", "Feature unused", day(30),
            "Private &lt;evidence&gt;", "Affected", "Critical", "CISA: No"))
        assert not re.search(r'href="[^"]*Private', text)
    assert "1 dismissed" in client.get("/").text
    for query in ("work=open", "q=other", "work=dismissed&severity=low"):
        text = client.get("/findings?" + query).text
        assert "1 dismissed hidden" in text and "0 matching findings" in text
    assert client.get("/findings?work=bad").status_code == 400
    assert client.get("/findings?work=open&work=dismissed").status_code == 400
    reopen = form(client.get(ASSET), "reopen")
    assert client.post(URL, data={**reopen, "note": " "}).status_code == 400
    assert client.post(URL, data={**reopen, "note": "Feature enabled"}).status_code == 303
    assert not active(client) and "1 dismissed" not in client.get("/").text
    text = client.get(ASSET).text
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
        assert "Dismissed by admin" in page.text and "Feature unused" in page.text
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
    with client.session_transaction() as session:
        token = session["csrf"]
    assert client.post(URL, data={"csrf": token}).status_code == 403


@pytest.mark.parametrize("change", [
    {"note": "  "}, {"note": "a\nb"}, {"note": "x\u2028"}, {"note": "x" * 501},
    {"note": ["x", "y"]}, {"reason": "other"}, {"end": "2027-02-31"}, {"end": 0}, {"end": 91},
])
def test_invalid_input(ready, change):
    if isinstance(change.get("end"), int):
        change = {"end": day(change["end"])}
    assert preview(ready[-1], **change).status_code == 400


def test_unknown_version(ready):
    config, store, _, client = ready
    inventory(config, version="")
    value = observation()
    asset = replace(value.asset, version="")
    item = replace(value.findings[0], asset=asset, applicability=A.NEEDS_REVIEW)
    store.record_scan([replace(value, findings=(item,), asset=asset, coverage=A.NEEDS_REVIEW)])
    assert day(7) in client.get(ASSET).text
    assert preview(client, end=day(8)).status_code == 400
    dismiss(client, end=day(7), note="x" * 500)
    assert active(client)


@pytest.mark.parametrize("case,why", [
    ("fingerprint", "Evidence changed"), ("version", "identity"), ("client", "identity"),
    ("system", "identity"), ("failed", "scan"), ("retained", "refreshed"), ("stale", "stale"),
    ("unknown", "coverage"), ("source", "coverage"), ("rejected", "rejected"),
    ("conflicts", "disagree"), ("cisa_kev", "exploited"), ("eu_kev", "exploited"),
    ("score", "score"), ("inventory", "inventory"), ("unreadable", "unavailable"),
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
    elif case == "failed":
        store.finish_scan(store.start_scan(), successful=False)
    elif case == "unknown":
        store.record_scan([replace(original, coverage=A.COVERAGE_UNKNOWN)])
    elif case == "source":
        store.record_scan([replace(original, source_health=(replace(original.source_health[0],
            source="cisa_kev", status=HealthStatus.FAILED),))])
    elif case == "unreadable":
        with users.transaction() as db:
            db.execute("ALTER TABLE cb_finding_decision RENAME TO unreadable")
    elif case in {"cisa_kev", "eu_kev", "rejected", "score", "conflicts"}:
        field = "conflicts" if case == "conflicts" else "vulnerability." + (
            "cvss_score" if case == "score" else case)
        with store.transaction() as db:
            db.execute("UPDATE current_findings SET payload_json=json_set(payload_json,?,json(?))",
                       ("$." + field, '["different"]' if case == "conflicts" else "9.9" if case == "score" else "true"))
    else:
        with store.transaction() as db:
            if case == "stale":
                db.execute("UPDATE runs SET completed_at='2001-01-01T00:00:00+00:00'")
            elif case == "retained":
                db.execute("UPDATE current_findings SET last_seen='2001-01-01T00:00:00+00:00'")
            else:
                db.execute("UPDATE current_findings SET fingerprint='different'")
    text = client.get("/findings?work=open").text
    assert CVE in text and why.lower() in text.lower() and "Dismissed by admin" not in text
    if case == "unreadable":
        with users.transaction() as db:
            db.execute("ALTER TABLE unreadable RENAME TO cb_finding_decision")
    inventory(config)
    store.record_scan([original])
    assert active(client)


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
    assert "expired" in client.get(ASSET).text.lower()


def test_merged_primary_does_not_inherit(ready):
    _, store, _, client = ready
    first = observation(cve_id="CVE-2026-9000")
    store.record_scan([replace(first, findings=first.findings + observation().findings)])
    data = form(client.get("/findings?cve=9000"))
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
    assert not active(client)
    assert "Watch" in client.get(ASSET).text


@pytest.mark.parametrize("change", ["forged", "note", "end", "scan", "inventory", "account"])
def test_changed_confirmation(ready, change):
    config, store, users, client = ready
    data = form(preview(client), "confirm")
    if change == "scan":
        store.record_scan([observation()])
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
        technology = tech_report._read_findings(config.database_path, "Example", ["a"])
        assert all(CVE in str(output) for output in (alerts, report, sheets, bundle, technology))
        return alerts, report, sheets, bundle, technology, dump(store)

    before = outputs()
    dismiss(client)
    assert outputs() == before and "Private" not in str(before)


def test_restore_mismatch_then_matching_account_backup(ready, monkeypatch):
    config, store, users, client = ready
    store.record_scan([observation(cvss_score=5)])
    old = backup.create(config)
    store.record_scan([observation()])
    dismiss(client)
    matching = backup.create(config)
    with monkeypatch.context() as patch:
        patch.setattr(backup, "dashboard_job_id", lambda: 1)
        backup.restore(config, old.id)
    assert not active(client)
    assert "Evidence changed" in client.get(ASSET).text
    backup.restore(config, matching.id)
    fresh = dashboard.create_app(config).test_client()
    login(fresh, "admin")
    assert active(fresh) and "Private" in fresh.get(ASSET).text


@pytest.mark.real_password_scheme
def test_previous_release_round_trip(setup, tmp_path):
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
    client = dashboard.create_app(config).test_client()
    login(client, "admin")
    dismiss(client)
    previous(f"users.initialize(); assert users.authenticate('admin', {PASSWORD!r}); assert users.verify_audit() is None")
    assert active(client)
    assert UserStore(config.watch.users_database).verify_audit() is None


def test_page_budget_and_grouping(ready, monkeypatch):
    config, store, users, client = ready
    with store.transaction() as db:
        db.executemany("""INSERT INTO current_findings SELECT asset_id,?,first_seen,last_seen,fingerprint,
            json_set(payload_json,'$.vulnerability.advisory_id',?,'$.vulnerability.cve_id',?)
            FROM current_findings WHERE cve_id=?""", [
            (f"CVE-2026-{i}",) * 3 + (CVE,) for i in range(10000, 19999)])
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
        values = ",".join("?" if c == "advisory" else c for c in columns)
        db.executemany(f"INSERT INTO cb_finding_decision({names}) SELECT {values} "
                       "FROM cb_finding_decision WHERE id=1",
                       [(f"CVE-2026-{i}",) for i in range(10001, 12000)])
    text = measure("?q=Widget&work=dismissed")
    assert "of 2000 matching findings" in text and "Example" in text
    assert "work=dismissed" in text and "page=2" in text
    text = measure("?work=open&page=2")
    assert "101–200 of 8000" in text and "2000 dismissed hidden" in text
    assert "10000" in text


@pytest.mark.parametrize("change", ["coverage", "config", "watch"])
def test_confirmation_rechecks_context(ready, change):
    config, store, users, client = ready
    if change == "watch":
        watch = WatchStore(config.watch.database)
        watch.initialize()
        config = replace(config, watch=replace(config.watch, enabled=True))
        client = dashboard.create_app(config).test_client()
        login(client, "admin")
    data = form(preview(client), "confirm")
    if change == "coverage":
        with store.transaction() as db:
            db.execute("UPDATE scan_assets SET payload_json=json_set(payload_json,'$.coverage','needs_review')")
    elif change == "config":
        with config.config_path.open("a", encoding="utf-8", newline="\n") as out:
            out.write("\n[watch]\nenabled=true\n")
    else:
        with watch.transaction() as db:
            db.execute("INSERT INTO watch_explorer_metrics(cve_id,nvd_score) VALUES (?,5)", (CVE,))
    assert client.post(URL, data=data).status_code == 409
    assert not active(client)


@pytest.mark.parametrize("change", ["flags", "date", "identity", "scan"])
def test_unknown_decision_inputs_remain_open(ready, change):
    config, store, users, client = ready
    dismiss(client)
    if change == "scan":
        store.record_scan([observation()], inventory_incomplete=True)
    elif change == "identity":
        with store.transaction() as db:
            db.execute("UPDATE scan_assets SET payload_json=json_set(payload_json,'$.asset.client','Other')")
    else:
        with users.transaction() as db:
            if change == "flags":
                db.execute("UPDATE cb_finding_decision SET flags='{}'")
            else:
                db.execute("UPDATE cb_finding_decision SET end_date='9999-12-31'")
    assert not active(client) and CVE in client.get("/findings?work=open").text


def test_reopen_is_final_and_visible_after_evidence_returns(ready):
    config, store, users, client = ready
    dismiss(client)
    inventory(config, version="2")
    reopen = form(client.get(ASSET), "reopen")
    assert client.post(URL, data={**reopen, "note": "Recheck"}).status_code == 303
    inventory(config)
    assert not active(client)
    assert "Reopened by admin" in client.get(ASSET).text
    assert "Open · Reopened manually" in client.get("/findings").text
    assert "Dismissed by admin" not in client.get("/findings").text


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
    assert "exploitation status" in other.get(ASSET).text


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
    assert not active(client)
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
    assert "Settings unavailable" in client.get(ASSET).text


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
    assert not active(client)
    assert "Watch data unavailable" in client.get(ASSET).text
