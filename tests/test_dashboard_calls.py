"""One contact covers the current matches for one named client and CVE."""

from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from datetime import UTC, date, datetime, timedelta
from io import BytesIO
from zipfile import ZipFile

import pytest
from werkzeug.datastructures import MultiDict

from cvebeacon import backup, cli, client_calls, dashboard, dashboard_setup, passwords
from cvebeacon.client_archive import delete_client, restore_client
from cvebeacon.client_reports import write_reports
from cvebeacon.config import load_config
from cvebeacon.locking import OperationLock
from cvebeacon.models import Applicability as A
from cvebeacon.private_storage import private_directory
from cvebeacon.state import StateStore
from cvebeacon.watch.store import WatchStore
from cvebeacon.watch.users import UserStore
from test_backup_create_managed import write
from test_client_archive import write_client
from test_dashboard import dashboard_config, dump, post, setup
from test_dashboard_accounts import PASSWORD, accounts, csrf, login
from test_dashboard_config import confirm, form as settings_form
from test_dashboard_decisions import CVE, form, inventory, observation, signed_in
from test_watch_store import KEVFields, euvd, record
from watch_support import write_config

URL = "/findings/contact"


@pytest.fixture
def default_dashboard(accounts, clock):
    config, _, app, client = accounts
    config.config_path.chmod(0o600)
    scan(config, StateStore(config.database_path), observation(), sample("b"))
    login(client, "admin")
    yield config, client
    app.extensions["dashboard_jobs"].shutdown()


def test_default_skips_contact_reads_and_route(default_dashboard, monkeypatch):
    from cvebeacon import dashboard_calls

    _, client = default_dashboard
    reads = []
    snapshot = StateStore.dashboard_snapshot

    def track(store, **kwargs):
        reads.append(kwargs.get("asset_id"))
        return snapshot(store, **kwargs)

    monkeypatch.setattr(StateStore, "dashboard_snapshot", track)
    monkeypatch.setattr(dashboard_calls, "attach", lambda *args: pytest.fail("contact lookup"))
    for path in ("/findings", "/findings?current=web&exact_asset=a"):
        page = client.get(path)
        assert page.status_code == 200 and "client-call" not in page.text and URL not in page.text
    assert reads == [None, "a"]
    assert URL not in {rule.rule for rule in client.application.url_map.iter_rules()}
    assert client.post(URL, data={"csrf": csrf(client)}).status_code == 404


def test_contact_setting_reloads_and_keeps_entries(default_dashboard):
    config, client = default_dashboard
    assert not load_config(config.config_path).dashboard.client_contacts
    for step, enabled in enumerate((True, False, True)):
        settings = client.get("/config/dashboard")
        assert settings.status_code == 200 and "Client contacts on Findings" in settings.text
        data = settings_form(settings.text)
        if enabled:
            data["g0_client_contacts_on"] = "yes"
        else:
            assert data.pop("g0_client_contacts_on") == "yes"
        review = client.post("/config/dashboard", data=data)
        saved = confirm(client, review, "dashboard", lockout="yes")
        assert saved.status_code == 303 and saved.location.endswith("/login")
        assert load_config(config.config_path).dashboard.client_contacts is enabled
        login(client, "admin")
        page = client.get("/findings").text
        if step == 0:
            assert "I&#39;ll contact the client" in page and "Client contacted" in page
            page = submit(client, "recorded")
        assert ("Contacted · admin" in page) is enabled
        if not enabled:
            assert URL not in page and "client-call" not in page
            assert client.post(URL, data={"csrf": csrf(client)}).status_code == 404
        assert "Client contacted" in client.get("/audit").text
    assert page.count("Contacted · admin") == 2


@pytest.fixture
def clock(monkeypatch):
    class Clock(datetime):
        instant = datetime(2026, 12, 21, 8, tzinfo=UTC)

        @classmethod
        def now(cls, tz):
            return cls.instant

    monkeypatch.setattr(dashboard, "datetime", Clock)
    monkeypatch.setattr("cvebeacon.state._timestamp", lambda: Clock.instant.isoformat())
    monkeypatch.setattr(dashboard_setup, "schedule_scan_state", lambda config: "none")
    return Clock


def with_contacts(config):
    return replace(config, dashboard=replace(config.dashboard, client_contacts=True))


@pytest.fixture
def team(accounts, clock):
    config, users, _, _ = accounts
    config = with_contacts(config)
    inventory(config)
    store = StateStore(config.database_path)
    store.record_scan([observation()], channels=("teams",))
    client = signed_in(config)
    yield config, store, users, client, clock
    client.application.extensions["dashboard_jobs"].shutdown()


def sample(key, name="Example", status=A.AFFECTED, **changes):
    item = observation(**changes)
    asset = replace(item.asset, asset_id=key, client=name)
    return replace(item, asset=asset, findings=(replace(item.findings[0], asset=asset, applicability=status),))


def scan(config, store, *items):
    config.inventory.path.write_text("asset_id,vendor,product,version,client\n" + "".join(
        f"{v.asset.asset_id},Acme,Widget,1,{v.asset.client}\n" for v in items), encoding="utf-8", newline="\n")
    store.record_scan(items)


def submit(client, action="taken", query=""):
    data = form(client.get("/findings" + query), action)
    response = client.post(URL, data=data)
    assert response.status_code == 303 and "#call-" in response.location
    return client.get(response.location).text


def test_contact_return_fits_a_long_inventory_identifier(team):
    config, store, _, client, _ = team
    identifier = "a" * 8192
    scan(config, store, sample(identifier))
    page = submit(client, query="?exact_asset=" + identifier)
    assert "Contacting · admin" in page


def test_scope_and_paged_return(team):
    config, store, _, client, _ = team
    scan(config, store, *(sample(f"a{i:03}") for i in range(100)), sample("b", status=A.NEEDS_REVIEW),
         sample("c", "No client", cisa_kev=True), sample("d", ""), sample("e", aliases=("CVE-2026-5678",)),
         sample("f", cve_id=None, advisory_id="GHSA-AAAA-BBBB-CCCC"))
    page = client.get("/findings?client=Example&page=1")
    assert page.text.count('name="action" value="taken"') == 1
    assert "101 matching assets" in page.text and "View all matches" in page.text
    data = form(page, "taken")
    saved = client.post(URL, data=data)
    assert saved.location.startswith("/findings?client=Example&page=1#call-")
    assert "Contacting · admin" in client.get("/findings?applicability=needs_review").text
    assert "Unclaimed" in client.get("/findings?exact_asset=c").text
    for key in "def":
        assert URL not in client.get("/findings?exact_asset=" + key).text
    inventory(config)
    assert URL not in client.get("/findings?exact_asset=a000").text


def test_latest_scan_changes_and_gap(team):
    config, store, _, client, _ = team
    old = form(client.get("/findings"), "taken")
    assert "Contacted · admin" in submit(client, "recorded")
    store.record_scan([observation()])
    page = client.get("/findings").text
    assert "Contacted · admin" in page and "A newer scan found the same matches" in page
    assert client.post(URL, data=old).status_code == 409
    store.record_scan([replace(observation(), findings=())])
    assert URL not in client.get("/findings").text
    store.record_scan([observation()])
    assert "Earlier contact · admin" in client.get("/findings").text
    submit(client)
    scan(config, store, observation(), sample("b"))
    page = client.get("/findings?exact_asset=a").text
    assert "Unclaimed" in page and "Earlier claim · admin" in page and "Matching assets changed" in page
    store.record_scan([observation()], inventory_incomplete=True)
    assert URL not in client.get("/findings").text


@pytest.mark.parametrize("left", ["a", "b"])
def test_earlier_call_survives_when_one_asset_is_fixed(team, left):
    config, store, _, client, _ = team
    scan(config, store, sample("a"), sample("b"))
    submit(client, "recorded")
    scan(config, store, sample(left))
    page = client.get("/findings").text
    assert "Unclaimed" in page and "Earlier contact · admin" in page and "Matching assets changed" in page


def test_entry_without_a_match_is_mentioned(team):
    config, store, _, client, _ = team
    page = client.get("/findings").text
    assert "Unclaimed" in page and client_calls.EARLIER not in page
    submit(client, "recorded")
    scan(config, store, sample("b"))
    page = client.get("/findings?exact_asset=b").text
    assert "Unclaimed" in page and client_calls.EARLIER in page and "· admin" not in page
    assert client_calls.EARLIER not in submit(client, "recorded", "?exact_asset=b")
    store.record_scan([sample("b")], inventory_incomplete=True)
    page = client.get("/findings?exact_asset=b").text
    assert client_calls.EARLIER in page and URL not in page
    store.record_scan([sample("b")])
    submit(client, "cleared", "?exact_asset=b")
    store.record_scan([sample("b")], inventory_incomplete=True)
    assert client_calls.EARLIER not in client.get("/findings").text


def test_running_scan_shows_calls_without_buttons(team):
    _, store, _, client, _ = team
    submit(client)
    old = form(client.get("/findings"), "cleared")
    attempt = store.start_scan()
    page = client.get("/findings").text
    assert "Contacting · admin" in page and URL not in page and "buttons return after the next completed scan" in page
    assert client.post(URL, data=old).status_code == 409
    store.record_scan([observation()], attempt_id=attempt)
    store.finish_scan(attempt, successful=True)
    assert "Contacting · admin" in client.get("/findings").text
    store.finish_scan(store.start_scan(), successful=False)
    store.start_scan()
    assert client_calls.EARLIER in client.get("/findings").text


def test_double_click_returns_to_the_saved_call(team):
    _, _, users, client, _ = team
    user = operator(client, users)
    for action in ("taken", "recorded"):
        data = form(user.get("/findings"), action)
        first, second = (user.post(URL, data=data) for _ in range(2))
        assert (first.status_code, second.status_code) == (303, 303) and first.location == second.location
    other = dict(data, csrf=csrf(client))
    assert client.post(URL, data=other).status_code == 409
    assert sum(e.action.startswith("contact_") for e in users.audit_entries()) == 2


def test_call_saved_while_the_page_is_read(team, monkeypatch):
    _, _, users, client, clock = team
    user = operator(client, users)
    data = form(client.get("/findings"), "taken")
    read, saved = StateStore.finding_payloads, []

    def save_first(*args):
        if not saved:
            clock.instant += timedelta(seconds=1)
            saved.append(client.post(URL, data=data).status_code)
        return read(*args)

    monkeypatch.setattr(StateStore, "finding_payloads", save_first)
    assert "Contacting · admin" in user.get("/findings").text and saved == [303]


def test_assignment_and_spelling(team):
    config, store, _, client, _ = team
    submit(client)
    scan(config, store, sample("a", "EXAMPLE"))
    assert "Contacting · admin" in client.get("/findings").text
    inventory(config, client="Birch")
    page = client.get("/findings").text
    assert "Scanned for EXAMPLE" in page and URL not in page and "Contacting ·" not in page
    for name in ("Birch", "Example"):
        scan(config, store, sample("a", name))
        page = client.get("/findings").text
        assert "Unclaimed" in page and "· admin" not in page


def test_reusing_archived_name_in_multi_client_upload(team, tmp_path):
    from cvebeacon.inventory import load_inventory
    from cvebeacon.managed_inventory import client_key
    from test_multi_client_import import general_paste, rows, split

    _, store, users, _, _ = team
    config = with_contacts(write_config(tmp_path, inventory=False))
    WatchStore(config.watch.database).apply_view_policy(config.watch.sources)
    client = signed_in(config)
    data = rows("East", "West")
    assert split(client, general_paste(client, data), create_clients="yes").status_code == 303
    items = []
    for asset in load_inventory(config.effective_inventory):
        item = observation()
        items.append(replace(item, asset=asset, findings=(replace(item.findings[0], asset=asset),)))
    store.record_scan(items)
    submit(client, "recorded", "?client=East")
    submit(client, "taken", "?client=West")
    old = form(client.get("/findings?client=East"), "cleared")
    archive = delete_client(config, client_key("East"), "East", users=users, actor="admin")
    saved = split(client, general_paste(client, data), create_clients="yes", mode="replace", reuse=archive)
    assert saved.status_code == 303
    assert "Contacted ·" not in client.get("/findings?client=East").text
    assert client.post(URL, data=old).status_code == 409
    store.record_scan(items)
    east = client.get("/findings?client=East").text
    assert "Unclaimed" in east and "· admin" not in east
    assert "Contacting · admin" in client.get("/findings?client=West").text
    assert "Contacting · admin" in submit(client, query="?client=East")


@pytest.mark.parametrize("source", ["cisa_kev", "eu_kev", "euvd"])
def test_watch_listing_before_base_record(team, source):
    config, _, _, _, _ = team
    sources = ("nvd", source)
    watch = WatchStore(config.watch.database)
    watch.apply_view_policy(sources)
    client = signed_in(replace(config, watch=replace(config.watch, enabled=True, sources=sources)))
    submit(client, "recorded")
    old = form(client.get("/findings"), "cleared")
    if source == "euvd":
        watch.replace_euvd_items([euvd("EUVD-2026-1", (CVE,), exploited="2026-12-21")], catalogs=sources)
    else:
        watch.replace_kev(source.removesuffix("_kev"), {CVE: KEVFields("2026-12-21")}, catalogs=sources)
    page = client.get("/findings").text
    assert "Earlier contact · admin" in page and "The CVE details changed" in page
    assert client.post(URL, data=old).status_code == 409
    assert "Contacting · admin" in submit(client)


@pytest.mark.parametrize("worse", [{"cisa_kev": True}, {"eu_kev": True}, {"vulncheck_kev": True}, {"cvss_score": 9.9}])
def test_scan_finds_a_higher_risk_without_watch(team, monkeypatch, worse):
    config, store, _, _, _ = team
    monkeypatch.setenv("VULNCHECK_API_TOKEN", "test")
    client = signed_in(config)
    submit(client, "recorded")
    store.record_scan([observation()])
    assert "Contacted · admin" in client.get("/findings").text
    store.record_scan([observation(**worse)])
    page = client.get("/findings").text
    assert "Earlier contact · admin" in page and "The CVE details changed" in page
    assert "Contacted · admin" in submit(client, "recorded")


def test_contact_keeps_the_original_risk_fields_without_watch(team):
    config, store, _, _, _ = team
    enabled = signed_in(replace(config, sources=replace(config.sources, shodan_cvedb_enabled=True)))
    assert not config.watch.enabled
    submit(enabled, "recorded")
    store.record_scan([observation(shodan_cvedb_kev=True)])
    page = enabled.get("/findings").text
    assert "Contacted · admin" in page and "The CVE details changed" not in page


def test_contact_can_be_recorded_after_disabling_cvedb(team):
    config, store, _, client, _ = team
    assert not config.cvedb_active()
    store.record_scan([observation(shodan_cvedb_kev=True)])
    assert "Contacted · admin" in submit(client, "recorded")


def test_watch_and_scan_do_not_report_one_change_twice(team, monkeypatch):
    config, store, _, _, _ = team
    monkeypatch.setenv("VULNCHECK_API_TOKEN", "test")
    sources = ("nvd", "cisa_kev")
    watch = WatchStore(config.watch.database)
    watch.apply_view_policy(sources)
    watch.replace_kev("cisa", {CVE: KEVFields("2026-12-21")}, catalogs=sources)
    client = signed_in(replace(config, watch=replace(config.watch, enabled=True, sources=sources)))
    submit(client, "recorded")
    store.record_scan([observation(cisa_kev=True)])
    assert "Contacted · admin" in client.get("/findings").text
    store.record_scan([observation(cisa_kev=True, vulncheck_kev=True)])  # Watch has no VulnCheck list.
    assert "Earlier contact · admin" in client.get("/findings").text


def test_only_untouched_calls_use_compact_controls(team):
    _, _, _, client, _ = team
    page = client.get("/findings").text
    assert "call-compact" in page and "Unclaimed" in page
    assert "call-compact" not in submit(client)
    assert "call-compact" not in submit(client, "recorded")


def test_session_ends_while_checking_matches(team, monkeypatch):
    _, _, users, client, _ = team
    data = form(client.get("/findings"), "taken")
    sessions = client.application.extensions["account_sessions"]
    user_id = users.find("admin").id
    snapshot = StateStore.dashboard_snapshot

    def finish(*args, **kwargs):
        result = snapshot(*args, **kwargs)
        sessions.logout_all(user_id)
        return result

    monkeypatch.setattr(StateStore, "dashboard_snapshot", finish)
    assert client.post(URL, data=data).status_code == 403
    assert not any(e.action.startswith("contact_") for e in users.audit_entries())


def test_watch_changes_and_unavailable(team):
    config, _, _, _, _ = team
    sources = ("nvd", "cisa_kev", "epss")
    config = replace(config, watch=replace(config.watch, enabled=True, sources=sources))
    client = signed_in(config)
    watch = WatchStore(config.watch.database)
    assert URL not in client.get("/findings").text and not watch.path.exists()
    watch.apply_view_policy(sources)
    submit(client, "recorded")
    watch.upsert_nvd([record(CVE, cvss=())], catalogs=sources)
    assert "The CVE details changed" in client.get("/findings").text
    submit(client)
    watch.replace_epss([(CVE, .7, .9, date(2026, 12, 21))])
    page = client.get("/findings")
    assert "Contacting · admin" in page.text
    old = form(page, "recorded")
    watch.upsert_nvd([record(CVE)], catalogs=sources)
    assert client.post(URL, data=old).status_code == 409
    assert "Earlier claim · admin" in client.get("/findings").text
    submit(client, "recorded")
    watch.replace_kev("cisa", {CVE: KEVFields("2026-12-21")}, catalogs=sources)
    assert "The CVE details changed" in client.get("/findings").text
    assert "Client contact" not in client.get("/watch/cve/" + CVE).text
    watch.apply_view_policy(("nvd",))
    assert URL not in client.get("/findings").text
    with watch.transaction() as db:
        db.execute("UPDATE watch_meta SET value='cisa_kev,epss' WHERE key='view_policy'")
        db.execute("DROP TABLE watch_view")
    assert URL not in client.get("/findings").text


def operator(client, users, name="mira"):
    users.add(name, password=PASSWORD, role="operator")
    other = client.application.test_client()
    login(other, name)
    return other


def test_two_writers_and_old_empty_tab(team):
    _, _, users, admin, _ = team
    people = [operator(admin, users, n) for n in ("mira", "owen")]
    requests = [(c, form(c.get("/findings"), "taken")) for c in people]
    with ThreadPoolExecutor(2) as pool:
        results = list(pool.map(lambda p: p[0].post(URL, data=p[1]).status_code, requests))
    assert sorted(results) == [303, 409]
    winner = ("mira", "owen")[results.index(303)]
    other, old = requests[results.index(409)]
    conflict = other.post(URL, data=old)
    assert conflict.status_code == 409 and f"{winner} is contacting the client" in conflict.text
    for client in (other, admin):
        page = client.get("/findings").text
        assert f"Contacting · {winner}" in page and "Client contacted" not in page
    assert URL not in other.get("/findings").text
    assert "Unclaimed" in submit(admin, "cleared")
    assert other.post(URL, data=old).status_code == 409
    submit(other, "recorded")
    assert "Undo entry" in admin.get("/findings").text
    assert "Unclaimed" in submit(admin, "cleared")
    assert users.verify_audit() is None


def test_guard_and_expiry(team, monkeypatch):
    config, store, users, client, clock = team
    user = operator(client, users)
    data = form(user.get("/findings"), "taken")
    duplicate = MultiDict(data)
    duplicate.add("action", "taken")
    for bad in (duplicate, dict(data, csrf=""), dict(data, action="other"), dict(data, back="//example.com")):
        assert user.post(URL, data=bad).status_code == 400
    assert user.post(URL, data=dict(data, action="recorded")).status_code == 409
    assert client.post(URL, data=dict(data, csrf=csrf(client))).status_code == 409
    lock = OperationLock(config, "run")
    assert lock.acquire()
    try:
        assert "Another change" in user.post(URL, data=data).text
    finally:
        lock.release()
    acquire = OperationLock.acquire

    def revoke(lock):
        users.save_role("operator", {"view"}, authorization=users.authenticate("admin", PASSWORD))
        return acquire(lock)

    with monkeypatch.context() as patch:
        patch.setattr(OperationLock, "acquire", revoke)
        assert user.post(URL, data=data).status_code == 403
    assert user.post(URL, data=data).status_code == 403
    submit(client)
    clock.instant += timedelta(hours=24, seconds=-1)
    assert "Contacting · admin" in user.get("/findings").text and URL not in user.get("/findings").text
    clock.instant += timedelta(seconds=1)
    assert "Earlier claim · admin" in client.get("/findings").text
    submit(client, "recorded")
    clock.instant += timedelta(days=2)
    assert "Contacted · admin" in client.get("/findings").text


def test_unreadable_pointer_is_local_and_writes_roll_back(team):
    config, store, users, client, _ = team
    scan(config, store, observation(), sample("b", "Birch"))
    data = form(client.get("/findings?client=Example"), "taken")
    before = users.audit_entries()
    with users.transaction() as db:
        db.execute("CREATE TRIGGER stop BEFORE INSERT ON cb_user_meta BEGIN SELECT RAISE(ABORT,'full'); END")
    assert client.post(URL, data=data).status_code == 503
    assert users.audit_entries() == before
    with users.transaction() as db:
        db.execute("DROP TRIGGER stop")
    submit(client, query="?client=Example")
    with users.transaction() as db:
        db.execute("""INSERT INTO cb_user_meta SELECT replace(key,'example','birch'),value
                      FROM cb_user_meta WHERE key LIKE 'contact:%'""")
    page = client.get("/findings").text
    assert "Could not check client contacts" in page and "Contacting · admin" in page and "2 matching findings" in page
    assert URL not in client.get("/findings?client=Birch").text
    with users.transaction() as db:
        db.execute("DELETE FROM cb_user_meta WHERE key LIKE 'contact:%birch%'")
        db.execute("UPDATE cb_user_audit SET action=CAST(x'FF' AS TEXT) WHERE action LIKE 'contact_%'")
    page = client.get("/findings").text
    assert "Could not check client contacts" in page and page.count(URL) == 2 and "Contacting · admin" not in page
    with users.transaction() as db:
        db.execute("UPDATE cb_user_meta SET value='99999' WHERE key LIKE 'contact:%'")
    assert URL not in client.get("/findings?client=Example").text


def test_audit_and_unchanged_outputs(team, tmp_path):
    config, store, users, client, clock = team
    clock.instant += timedelta(days=1)
    store.record_scan([observation(cisa_kev=True)], channels=("teams",))

    def outputs(name):
        folder = tmp_path / name
        assert write_reports(config, folder, "2026-12", date(2027, 1, 1)) == 0
        with ZipFile(next(folder.glob("*.zip"))) as archive, ZipFile(BytesIO(archive.read(archive.namelist()[0]))) as book:
            cells = [book.read(f) for f in book.namelist() if f.startswith("xl/worksheets/")]
        assert cells and CVE.encode() in b"".join(cells)
        return dump(store), cells, client.get("/findings").text.split("Latest known findings")[0]

    before = outputs("before")
    for action in ("taken", "recorded", "cleared"):
        submit(client, action)
        assert before == outputs(action)
    page = client.get("/audit")
    for label in ("Contact claimed", "Client contacted", "Contact entry cleared", "Example · " + CVE):
        assert label in page.text
    for kind in ("csv", "json"):
        data = {"csrf": csrf(client), "from": "2026-12-22", "to": "2026-12-22", "format": kind}
        text = client.post("/audit", data=data).text
        assert all("contact_" + action in text for action in ("taken", "recorded", "cleared"))
    assert users.verify_audit() is None


@pytest.mark.parametrize("compressed", [True, False])
def test_restore_and_import(team, tmp_path, monkeypatch, compressed):
    config, store, users, client, _ = team
    submit(client)
    saved = backup.create(config, compress_state=compressed)
    submit(client, "recorded")
    with monkeypatch.context() as patch:
        patch.setattr(backup, "dashboard_job_id", lambda: 1)
        backup.restore(config, saved.id)
    assert URL not in client.get("/findings").text and "Client contacted" in client.get("/audit").text
    directory = tmp_path / "other"
    private_directory(directory, owner_only=True)
    new = dashboard_config(directory)
    content = new.config_path.read_bytes()
    new.config_path.unlink()
    write(new.config_path, content)
    inventory(new)
    assert cli.main(["--config", str(new.config_path), "backup", "import", str(saved.path)]) == 0
    for target in (new, config):
        backup.restore(target, saved.id)
        fresh = signed_in(with_contacts(target))
        assert URL not in fresh.get("/findings").text and "Client contacted" not in fresh.get("/audit").text
        StateStore(target.database_path).record_scan([observation()])
        page = fresh.get("/findings").text
        assert "Unclaimed" in page and "Earlier claim" not in page and "Contact claimed" in fresh.get("/audit").text
        assert UserStore(target.watch.users_database).verify_audit() is None


def test_archive_and_restore(team, tmp_path):
    _, _, users, _, _ = team
    config = with_contacts(write_config(tmp_path, inventory=False))
    WatchStore(config.watch.database).apply_view_policy(config.watch.sources)
    key, _ = write_client(config, "Example", sync=0)
    item = sample("asset-" + key[:12])
    asset = replace(item.asset, vendor="Example")
    item = replace(item, asset=asset, findings=(replace(item.findings[0], asset=asset),))
    store = StateStore(config.database_path)
    store.record_scan([item])
    client = signed_in(config)
    submit(client)
    archive = delete_client(config, key, "Example", users=users, actor="admin")
    assert URL not in client.get("/findings").text
    restore_client(config, archive, users=users, actor="admin")
    assert URL not in client.get("/findings").text
    store.record_scan([item])
    page = client.get("/findings").text
    assert "Unclaimed" in page and "Earlier claim" not in page


def test_anonymous_and_shared_are_read_only(setup, monkeypatch):
    config, store, _ = setup
    config = with_contacts(config)
    inventory(config)
    store.record_scan([observation()])
    for shared in (False, True):
        if shared:
            monkeypatch.setenv(config.dashboard.password_hash_env, passwords.hash_password_value(PASSWORD))
        client = dashboard.create_app(config).test_client()
        if shared:
            assert post(client, "/login", password=PASSWORD).status_code == 303
        assert URL not in client.get("/findings").text
        with client.session_transaction() as session:
            assert client.post(URL, data={"csrf": session["csrf"]}).status_code == 403


def test_missing_off_page_proof_blocks_only_its_pair(team):
    config, store, _, client, _ = team
    scan(config, store, observation(), sample("b"), sample("c", "Birch"))
    with store.transaction() as db:
        db.execute("DELETE FROM scan_findings WHERE asset_id='b'")
    assert URL not in client.get("/findings?exact_asset=a").text
    assert URL in client.get("/findings?client=Birch").text


def test_bad_watch_record_is_local(team):
    config, store, _, _, _ = team
    scan(config, store, observation(), sample("b", cve_id="CVE-2026-5678"))
    watch = WatchStore(config.watch.database)
    watch.apply_view_policy(config.watch.sources)
    watch.upsert_nvd([record(CVE)], catalogs=config.watch.sources)
    client = signed_in(replace(config, watch=replace(config.watch, enabled=True)))
    with watch.transaction() as db:
        db.execute("UPDATE watch_view SET updated_at='unknown'")
    page = client.get("/findings").text
    assert "Could not check client contacts" in page and page.count(URL) == 2


def test_earlier_scans_are_compared_once(team, monkeypatch):
    _, store, _, client, _ = team
    submit(client, "recorded")
    for _ in range(3):
        store.record_scan([observation()])
    compared, gaps = [], client_calls._gaps
    monkeypatch.setattr(client_calls, "_gaps", lambda db, earlier, members: (
        compared.append([run for *_, run in earlier]) or gaps(db, earlier, members)))
    for _ in range(2):
        assert "A newer scan found the same matches" in client.get("/findings").text
    assert [len(runs) for runs in compared] == [1, 0]
    store.record_scan([replace(observation(), findings=())])
    store.record_scan([observation()])
    for _ in range(2):
        assert "Earlier contact · admin" in client.get("/findings").text
    assert compared[2] == compared[3] != compared[0]


def test_compared_scan_is_gone_after_a_restore(team, monkeypatch):
    _, store, _, client, _ = team
    submit(client, "recorded")
    store.record_scan([observation()])
    assert "A newer scan found the same matches" in client.get("/findings").text
    # The dashboard keeps running while an older backup replaces the scan history.
    monkeypatch.setattr(client_calls, "_compared", dict.fromkeys(client_calls._compared, "gone"))
    store.record_scan([replace(observation(), findings=())])
    store.record_scan([observation()])
    page = client.get("/findings").text
    assert "Earlier contact · admin" in page and "Matching assets changed." in page


def test_reused_name_does_not_grant_ownership(team):
    _, _, users, admin, _ = team
    user = operator(admin, users)
    submit(user)
    with users.transaction() as db:
        db.execute("UPDATE cb_user SET created_at='2001-01-01T00:00:00+00:00' WHERE username='mira'")
    page = user.get("/findings").text
    assert "Contacting · mira" in page and URL not in page
    assert "Release claim" in admin.get("/findings").text


def test_full_scope_includes_dismissed_and_requires_visible_sources(team):
    from test_dashboard_counts import scan_row
    from test_dashboard_decisions import dismiss
    config, store, _, client, clock = team
    scan(config, store, observation(), sample("b"))
    dismiss(client, end=(clock.instant.date() + timedelta(days=2)).isoformat())
    assert "2 matching assets" in submit(client, query="?work=open")
    assert "Contacting · admin" in client.get("/findings?work=dismissed").text
    scan(config, store, scan_row("a", (9, A.AFFECTED)), scan_row("b", (9, A.NEEDS_REVIEW)))
    assert URL not in client.get("/findings?exact_asset=a").text
    enabled = signed_in(replace(config, sources=replace(config.sources, shodan_cvedb_enabled=True)))
    assert "2 matching assets" in enabled.get("/findings?exact_asset=a").text


def test_call_reads_are_batched(team, monkeypatch):
    from test_dashboard_counts import scan_row
    config, store, _, _, _ = team
    checks = [(n, A.AFFECTED) for n in range(10, 20)]
    scan(config, store, *(scan_row(str(i), *checks, client=f"C{i}") for i in range(5000)))
    WatchStore(config.watch.database).apply_view_policy(config.watch.sources)
    client = signed_in(replace(config, watch=replace(config.watch, enabled=True)))
    queries = []

    def trace(connect):
        def read(*args, **kwargs):
            db = connect(*args, **kwargs)
            db.set_trace_callback(queries.append)
            return db
        return read

    for cls, attr in ((StateStore, "_connect"), (UserStore, "_connect"), (WatchStore, "_connect_readonly")):
        monkeypatch.setattr(cls, attr, trace(getattr(cls, attr)))
    page = client.get("/findings?current=yes").text
    assert "of 50000 matching findings" in page and page.count(URL) == 200
    for part in ("FROM scan_findings f", "FROM cb_user_meta m", "JOIN watch_view v"):
        assert sum(part in query for query in queries) == 1
