"""Small obstacles in daily work: destinations, carried values and links to the next step."""

from datetime import datetime, timedelta, timezone
from html import unescape
from importlib.resources import files
from io import BytesIO
import json
from pathlib import Path
import re
from urllib.parse import parse_qs, urlsplit

from openpyxl import Workbook
import pytest

from cvebeacon import dashboard_jobs
from cvebeacon.client_archive import delete_client, restore_client
from cvebeacon.dashboard_jobs import JobStore
from cvebeacon.managed_inventory import client_key
from cvebeacon.models import Applicability as A, Asset, Finding, QueryResult, Vulnerability
from cvebeacon.state import StateStore
from test_dashboard_accounts import PASSWORD, csrf, login
from test_dashboard_home_metrics import home_secondary, make_home
from test_dashboard_inventory import (
    _write_profile_less_inventory,
    add, current, deployment, general_paste, general_submit, general_upload, paste_upload,  # noqa: F401
)
from test_dashboard_operations import login as ops_login, ops  # noqa: F401
from test_web_assets_inventory import PRODUCTS, blank, page, seed  # noqa: F401


def text_of(html):
    return " ".join(unescape(re.sub(r"<[^>]*>", " ", html)).split())


def rows(*clients, header="client"):
    return f"asset_id,vendor,product,version,{header}\n" + "".join(
        f"asset-{number},Example,Widget,1,{client}\n" for number, client in enumerate(clients))


def saved(config, name):
    path = config.inventory_directory / (f"{client_key(name)}.json" if name else "unassigned.json")
    return [row["asset_id"] for row in json.loads(path.read_text(encoding="utf-8"))] if path.exists() else []


# Client column in an uploaded list


@pytest.mark.parametrize("partial", [False, True])
def test_removed_client_cannot_be_chosen_from_scan_or_switched_back(deployment, partial):
    from test_client_archive import Crash, _crash_after_moves

    config, users, _, browser = deployment
    name = "Maple House"
    add(browser, name)
    key, _ = _write_profile_less_inventory(config, name)
    asset = Asset("legacy-asset", "Example", "Widget", "1.0", client=name)
    StateStore(config.database_path).record_scan([QueryResult(asset, (), ())])
    preview = general_paste(browser, rows(name))
    declined = general_submit(browser, preview, action="switch")
    archive = delete_client(config, key, name, users=users, actor="manager")
    if partial:
        with pytest.raises(Crash):
            restore_client(config, archive, users=users, actor="manager", fault=_crash_after_moves(1))
        assert general_submit(browser, preview, review=False).status_code == 409
    assert f'value="{name}"' not in browser.get("/inventory/add").text
    fresh = general_paste(browser, rows(name))
    if partial:
        assert "Clients in the file are not used" in fresh.text
        assert 'value="create"' not in fresh.text
    else:
        assert "Create client “Maple House”" in fresh.text
    assert "Client taken from the file" not in fresh.text
    if partial:
        assert "Rows will be saved under No client" in text_of(fresh.text)
    else:
        assert "Choose where to save these rows" in fresh.text
    assert general_submit(browser, declined, action="switch").status_code == 409
    assert not (config.inventory_directory / f"{key}.client").exists()


@pytest.mark.parametrize("change", ["delete", "create"])
def test_profile_presence_is_rechecked_under_lock(deployment, monkeypatch, change):
    from cvebeacon import dashboard_inventory

    config, users, _, browser = deployment
    name = "Maple House"
    key = client_key(name)
    if change == "delete":
        add(browser, name)
    preview = general_paste(browser, rows(name), new_client=name if change == "create" else "")
    publish = dashboard_inventory.publish_managed_inventory

    def changed(*args, **kwargs):
        if change == "delete":
            delete_client(config, key, name, users=users, actor="manager")
        else:
            add(browser, name)
        return publish(*args, **kwargs)

    monkeypatch.setattr(dashboard_inventory, "publish_managed_inventory", changed)
    result = general_submit(browser, preview, review=False)
    assert result.status_code == 409 and "preview them again" in result.text
    assert (config.inventory_directory / f"{key}.client").exists() == (change == "create")
    assert not saved(config, name)


def test_unscanned_legacy_inventory_can_be_selected_and_switched_back(deployment):
    config, _, _, browser = deployment
    _write_profile_less_inventory(config)
    assert '<option value="Legacy client">' in browser.get("/inventory/add").text
    preview = general_upload(browser, rows("LEGACY CLIENT").encode())
    assert "Client taken from the file" in preview.text
    declined = general_submit(browser, preview, action="switch")
    again = general_submit(browser, declined, action="switch")
    assert general_submit(browser, again).status_code == 303
    assert saved(config, "Legacy client") == ["legacy-asset", "asset-0"]


@pytest.mark.parametrize("kind", ["json", "yaml"])
def test_client_field_spelling_per_row_and_ambiguous_row(deployment, kind):
    config, _, _, browser = deployment
    add(browser, "Maple House")
    first = dict(asset_id="a", vendor="Example", product="Widget", version="1", Client="Maple House")
    second = dict(asset_id="b", vendor="Example", product="Widget", version="1", cLiEnT="maple house")
    preview = general_paste(browser, json.dumps([first, second]), kind)
    assert "Client taken from the file" in preview.text
    assert general_submit(browser, preview).status_code == 303
    assert saved(config, "Maple House") == ["a", "b"]


def test_duplicate_client_keys_are_a_row_error(deployment):
    _, _, _, browser = deployment
    add(browser, "Maple House")
    first = dict(asset_id="a", vendor="Example", product="Widget", version="1", client="Maple House")
    bad = dict(first, asset_id="b", Client="Birch Works")
    page = general_upload(browser, json.dumps([first, bad]).encode(), "list.json")
    assert "First error at row 2" in page.text and "more than one Client" in page.text
    assert "1 ready to import" in page.text and "Client taken from the file" not in page.text
    assert general_submit(browser, page, review=False).status_code == 400


@pytest.mark.parametrize("value", [123, "=A2"])
def test_non_text_client_warns_without_choosing_an_owner(deployment, value):
    _, _, _, browser = deployment
    workbook = Workbook()
    workbook.active.append(["asset_id", "vendor", "product", "version", "Client"])
    workbook.active.append(["a", "Example", "Widget", "1", value])
    content = BytesIO()
    workbook.save(content)
    page = general_upload(browser, content.getvalue(), "list.xlsx")
    assert "Paste client names as text" in page.text
    assert "Rows will be saved under No client" in text_of(page.text)


def test_no_client_as_a_name_is_distinct_from_unassigned(deployment):
    _, _, _, browser = deployment
    add(browser, "No client")
    preview = general_paste(browser, rows("No client"))
    assert "Preview inventory for Client “No client”" in text_of(preview.text)
    assert "Rows will be saved under client “No client”" in text_of(preview.text)
    assert "Use No client instead" in preview.text
    declined = general_submit(browser, preview, action="switch")
    assert "Rows will be saved under No client" in text_of(declined.text)
    assert "Use client “No client” instead" in declined.text


def test_preview_wraps_names_and_keeps_significant_spaces(deployment):
    _, _, _, browser = deployment
    name = "Maple  House"
    add(browser, name)
    page = general_paste(browser, rows(name))
    assert name in page.text.split('id="destination"', 1)[1]
    css = files("cvebeacon").joinpath("static/dashboard.css").read_text(encoding="utf-8")
    rule = re.search(r"#destination > \* \{([^}]+)\}", css)
    assert rule and all(s in rule[1] for s in ("min-width: 0", "overflow-wrap: anywhere", "white-space: pre-wrap"))


@pytest.mark.parametrize("header", ["client", "Client"])
def test_file_naming_one_existing_client_selects_it(deployment, header):
    config, _, _, browser = deployment
    add(browser, "Maple House")
    preview = general_paste(browser, rows("maple house", " Maple House ", header=header))
    assert preview.status_code == 200
    text = text_of(preview.text)
    assert "Preview inventory for Maple House" in text
    assert "Client taken from the file" in text
    assert "Every row names Maple House, so that client is selected." in text
    assert "Rows will be saved under client “Maple House” ." in text
    assert not saved(config, "Maple House") and not saved(config, "")
    result = general_submit(browser, preview, product="2")
    assert result.status_code == 303 and "/watch/clients/" in result.location
    assert saved(config, "Maple House") == ["asset-0", "asset-1"] and not saved(config, "")


def test_client_from_the_file_can_be_declined_and_selected_again(deployment):
    config, _, _, browser = deployment
    add(browser, "Maple House")
    preview = general_paste(browser, rows("Maple House"))
    assert "Use No client instead" in preview.text
    declined = general_submit(browser, preview, action="switch")
    assert declined.status_code == 200
    text = text_of(declined.text)
    assert "Preview inventory for No client" in text and "Rows will be saved under No client ." in text
    assert "The Client column names Maple House. It is not used" in text
    assert "Use client “Maple House” instead" in text
    # The first preview still belongs to its own destination; nothing moved yet.
    assert not saved(config, "Maple House") and not saved(config, "")
    again = general_submit(browser, declined, action="switch")
    assert "Preview inventory for Maple House" in again.text
    declined = general_submit(browser, again, action="switch")
    assert general_submit(browser, declined).status_code == 303
    assert saved(config, "") == ["asset-0"] and not saved(config, "Maple House")


def test_switch_keeps_the_column_choices_and_save_mode(deployment):
    _, _, _, browser = deployment
    add(browser, "Maple House")
    data = rows("Maple House").replace("product", "title")
    declined = general_submit(browser, general_paste(browser, data), action="switch", mode="replace", product="2")
    select = re.search(r'<select id="column-product".*?</select>', declined.text, re.S)[0]
    assert '<option value="2" selected>title</option>' in select
    assert re.search(r'id="mode-replace"[^>]* checked', declined.text)


@pytest.mark.parametrize("clients,named", [
    (("Maple House", "Birch Works"), "Maple House, Birch Works"),
    (("Unknown site",), "Unknown site"),
    (("Maple House", ""), "Maple House"),
    (("A1", "A2", "A3", "A4", "A5"), "A1, A2, A3 and 2 more"),
], ids=["several", "unknown", "some-blank", "many"])
def test_other_client_columns_say_where_rows_go(deployment, clients, named):
    config, _, _, browser = deployment
    add(browser, "Maple House")
    add(browser, "Birch Works")
    before = sorted(config.inventory_directory.iterdir())
    preview = general_paste(browser, rows(*clients))
    text = text_of(preview.text)
    several = len(set(clients) - {""}) > 1
    if several:
        assert "Several clients in this file" in text
        assert "Save rows under the clients named in the file" in text
        assert 'value="single" checked' not in preview.text and 'value="split" checked' not in preview.text
        assert 'value="create"' not in preview.text
        assert all(client in text.split("Where should we save these rows?")[1] for client in clients)
    elif clients == ("Unknown site",):
        assert f"The Client column names {named}." in text and f"Create client “{named}”" in text
        assert 'href="#destination"' in preview.text and 'value="create"' in preview.text
    else:
        assert f"The Client column names {named}. It is not used: all rows will be saved under No client ." in text
        assert 'href="/inventory/add"' in preview.text and 'value="create"' not in preview.text
    if clients == ("Unknown site",):
        assert "Rows will be saved under No client" not in text
        preview = general_submit(browser, preview, action="unassigned")
    if several:
        assert "Save all rows under No client" in text
    else:
        assert "Preview inventory for No client" in text
        assert "Rows will be saved under No client ." in text_of(preview.text)
    assert 'value="switch"' not in preview.text
    assert general_submit(browser, preview, action="switch").status_code == 400
    assert sorted(config.inventory_directory.iterdir()) == before
    assert general_submit(browser, preview, **({"destination": "single"} if several else {})).status_code == 303
    assert len(saved(config, "")) == len(clients)
    assert not saved(config, "Maple House")


def test_a_chosen_client_wins_over_the_file_and_says_so(deployment):
    config, _, _, browser = deployment
    add(browser, "Maple House")
    detail = add(browser, "Birch Works")
    expected = "The Client column names Maple House. It is not used: all rows will be saved under Birch Works ."
    for preview in (general_paste(browser, rows("Maple House"), client="Birch Works"),
                    paste_upload(browser, detail, rows("Maple House"))):
        assert expected in text_of(preview.text)
        assert 'value="switch"' not in preview.text
    matching = general_paste(browser, rows("Birch works"), client="Birch Works")
    assert "The Client column names" not in matching.text
    assert "Rows will be saved under client “Birch Works” ." in text_of(matching.text)
    new = general_paste(browser, rows("Maple House"), new_client="New name")
    assert "all rows will be saved under New name ." in text_of(new.text)
    assert not (config.inventory_directory / f"{client_key('New name')}.client").exists()


def test_client_column_values_are_escaped_and_non_text_is_ignored(deployment):
    _, _, _, browser = deployment
    preview = general_paste(browser, rows("<b>Odd</b>"))
    assert "names &lt;b&gt;Odd&lt;/b&gt;." in preview.text and "<b>Odd</b>" not in preview.text
    record = {"asset_id": "a", "vendor": "Example", "product": "Widget", "version": "1"}
    preview = general_paste(browser, json.dumps([dict(record, client=["Maple"])]), "json")
    assert preview.status_code == 200 and "The Client column names" not in preview.text
    preview = general_paste(browser, json.dumps([dict(record, client="Maple")]), "json")
    assert "The Client column names Maple." in preview.text


def test_uploaded_file_with_a_client_column_is_treated_like_pasted_rows(deployment):
    config, _, _, browser = deployment
    add(browser, "Maple House")
    preview = general_upload(browser, rows("Maple House").encode())
    assert "Client taken from the file" in preview.text
    assert general_submit(browser, preview).status_code == 303
    assert saved(config, "Maple House") == ["asset-0"]


# Version typed on Products


def check_button(html):
    return unescape(re.search(r'<button [^>]*formaction="([^"]+)"[^>]*>Check</button>', html)[1])


def test_check_accepts_all_version_fields_on_a_large_page(blank):
    from cvebeacon.web_inventory import web_asset_id

    products = [dict(PRODUCTS[2], hostname=host,
                     asset_id=web_asset_id("Acme", "https", host, 443, "/", "wordpress", "wordpress"))
                for host in (f"site-{i}.example" for i in range(225))]
    client = seed(blank, products)
    page_html = page(client)
    action = check_button(page_html)
    fields = dict.fromkeys(re.findall(r'name="(v-[^"]+)"', page_html), "")
    assert len(fields) == len(products)
    fields["v-" + parse_qs(urlsplit(action).query)["asset"][0]] = "6.4.3"
    response = client.post(action, data=dict(fields, csrf=csrf(client)))
    assert response.status_code == 303 and "version=6.4.3" in response.location


@pytest.mark.parametrize("asset", ["missing", "neighbour"])
def test_check_rejects_a_version_from_a_different_row(blank, asset):
    client = seed(blank, [PRODUCTS[2], dict(PRODUCTS[2], hostname="z.example", asset_id="neighbour")])
    action = check_button(page(client))
    assert "asset=w-wp" in action
    response = client.post(action.replace("asset=w-wp", "asset=" + asset),
                           data={"csrf": csrf(client), "v-neighbour": "2"})
    assert response.status_code == 409 and "This detection has changed" in response.text
    assert "entries below" not in response.text and 'href="/web-assets/products?client=Acme"' in response.text


def test_typed_version_reaches_check(blank):
    client = seed(blank, [PRODUCTS[2]])
    products = page(client)
    action = check_button(products)
    typed = '6.4.3"><i>'
    fields = {"csrf": csrf(client), "client": "Acme", "v-w-wp": f"  {typed} ", "pick": "w-wp"}
    response = client.post(action, data=fields)
    assert response.status_code == 303
    opened = client.get(response.location)
    assert opened.status_code == 200
    assert 'name="version" type="text" value="6.4.3&#34;&gt;&lt;i&gt;"' in opened.text and "<i>" not in opened.text
    assert "csrf" not in response.location and "pick" not in response.location
    blank_version = client.post(action, data=dict(fields, **{"v-w-wp": ""}))
    assert blank_version.status_code == 303 and "version" not in blank_version.location
    assert 'name="version" type="text" value=""' in client.get(blank_version.location).text


def test_check_limits_the_typed_version_and_needs_permission(blank):
    _, users, app, _ = blank
    client = seed(blank, [PRODUCTS[2]])
    action = check_button(page(client))
    fields = {"csrf": csrf(client), "v-w-wp": "6.4.3"}
    assert client.post(action, data=dict(fields, csrf="")).status_code == 400
    for bad in ("9" * 101, "6\x074", "6\x7f4", "6\x854"):
        assert client.post(action, data=dict(fields, **{"v-w-wp": bad})).status_code == 400
    link = client.post(action, data=fields).location
    assert client.get(link.replace("6.4.3", "9" * 257)).status_code == 400
    assert client.get(link.replace("6.4.3", "6%074")).status_code == 400
    users.save_role("adder", {"view", "manage_inventory"}, authorization=users.authenticate("admin", PASSWORD))
    users.add("adder", password=PASSWORD, role="adder")
    other = app.test_client()
    login(other, "adder")
    assert ">Check</" not in page(other)
    assert other.post(action, data={"csrf": csrf(other), "v-w-wp": "1"}).status_code == 403


def test_enter_in_a_version_field_still_adds_the_selection(blank):
    products = page(seed(blank, [PRODUCTS[2]]))
    form = products[products.index("data-bulk-form"):]
    first = re.search(r'<button [^>]*type="submit"[^>]*>|<button (?![^>]*type=)[^>]*>', form)[0]
    assert 'name="action" value="selected"' in first and " hidden" in first
    from importlib.resources import files

    css = files("cvebeacon").joinpath("static/dashboard.css").read_text(encoding="utf-8")
    assert "button[hidden] { display: none; }" in css


# Operations shows what failed last


def finish(store, operation, status, code):
    job = store.create(operation, "admin", [operation])
    store.mark_running(job.id)
    store.finish(job.id, status, exit_code=code)
    return job


def recent_card(client):
    return client.get("/operations/").text.split("Current and recent jobs", 1)[1]


def test_operations_shows_the_last_failed_job_of_each_kind(ops):
    _, _, app, client = ops
    store = app.extensions["dashboard_jobs"].store
    ops_login(client, "viewer")
    assert "Last run failed" not in recent_card(client)
    assert recent_card(client).count('href="/operations/jobs"') == 1
    finish(store, "scan", "failed", 2)
    finish(store, "scan", "succeeded", 0)
    older = finish(store, "watch-notify", "failed", 3)
    mail = finish(store, "watch-notify", "failed", 3)
    finish(store, "watch-notify", "cancelled", 130)
    sync = finish(store, "watch-sync", "failed", 2)
    finish(store, "backup-create", "succeeded", 0)
    card = recent_card(client)
    text = text_of(card)
    assert "Last run failed" in text and "No job is queued or running" in text
    assert f'<a href="/operations/jobs/{mail.id}">Deliver pending alerts</a>' in card
    assert "Notification delivery failure" in text and "Validation or operational failure" in text
    assert f'/operations/jobs/{sync.id}"' in card and f'/operations/jobs/{older.id}"' not in card
    assert "Scan inventory" not in text and "Create backup" not in text
    finish(store, "watch-notify", "succeeded", 0)
    finish(store, "watch-sync", "succeeded", 0)
    assert "Last run failed" not in recent_card(client)


def test_operations_keeps_a_failure_visible_while_another_job_runs(ops):
    _, _, app, client = ops
    store = app.extensions["dashboard_jobs"].store
    ops_login(client)
    failed = finish(store, "watch-notify", "failed", None)
    store.create("watch-notify", "admin", ["watch-notify"])
    card = recent_card(client)
    assert f'/operations/jobs/{failed.id}"' in card and "Queued" in card
    assert "Open the job for details" in card


def test_last_failures_read_nothing_from_an_empty_history(tmp_path):
    store = JobStore(tmp_path / "jobs")
    store.initialize()
    assert store.last_failures() == ()


def test_pruned_success_does_not_revive_a_failure_pending_audit(tmp_path, monkeypatch):
    monkeypatch.setattr(dashboard_jobs, "MAX_JOBS", 2)
    store = JobStore(tmp_path / "jobs")
    store.initialize()
    failed = finish(store, "watch-notify", "failed", 3)
    store.clear_audit(finish(store, "watch-notify", "succeeded", 0).id)
    for _ in range(3):
        store.clear_audit(finish(store, "scan", "succeeded", 0).id)
    assert store.get(failed.id).audit_pending
    assert store.last_failures() == ()


# Finished scan to its findings


def record_scan(config, *, incomplete=False, run_id=None):
    asset = Asset("a", "Acme", "Widget", "1")
    vulnerability = Vulnerability("CVE-2026-9876", summary="Synthetic finding", cvss_score=8.0, cisa_kev=True)
    StateStore(config.database_path).record_scan([QueryResult(
        asset, (Finding(asset, vulnerability, A.AFFECTED, "high", "Synthetic evidence"),), (),
        coverage=A.COVERAGE_UNKNOWN if incomplete else None)], run_id=run_id)


@pytest.mark.parametrize("operation,status,code,shown", [
    ("scan", "succeeded", 0, True), ("run", "succeeded", 0, True),
    ("scan", "failed", 4, True), ("run", "failed", 3, True),
    ("scan", "failed", 2, True), ("run", "failed", 2, True),
    ("scan", "cancelled", 0, False), ("watch-sync", "succeeded", 0, False),
])
def test_finished_scan_links_to_its_findings(ops, operation, status, code, shown):
    config, _, app, client = ops
    store = app.extensions["dashboard_jobs"].store
    ops_login(client, "viewer")
    job = store.create(operation, "admin", [operation])
    store.mark_running(job.id)
    record_scan(config, incomplete=code == 4, run_id=job.scan_run_id)
    assert "View latest findings" not in client.get(f"/operations/jobs/{job.id}").text
    store.finish(job.id, status, exit_code=code)
    detail = client.get(f"/operations/jobs/{job.id}").text
    assert ("View latest findings" in detail) == shown
    assert "Back to job history" in detail
    if shown:
        assert 'href="/findings?current=yes"' in detail and "Latest recorded scan" in detail
        assert "Scan results are ready" in detail and "A later scan" not in detail
        assert ("Coverage is incomplete" in detail) == (code == 4)
        assert "CVE-2026-9876" in client.get("/findings?current=yes").text


@pytest.mark.parametrize("outcome,code,partial", [("failed", 2, False), ("succeeded", 0, True), ("failed", 3, True)])
def test_job_distinguishes_a_later_scan(ops, monkeypatch, outcome, code, partial):
    config, _, app, client = ops
    ops_login(client)
    monkeypatch.setattr(dashboard_jobs, "_utc_now", lambda: "2026-01-01T10:00:00.100000+00:00")
    job = finish(app.extensions["dashboard_jobs"].store, "scan", outcome, code)
    monkeypatch.setattr("cvebeacon.state._timestamp", lambda: "2026-01-01T10:00:00.200000+00:00")
    record_scan(config, incomplete=partial)
    detail = client.get(f"/operations/jobs/{job.id}").text
    assert "A different scan is available" in detail and "Scan results are ready" not in detail
    assert ("Coverage is incomplete" in detail) == partial
    assert "Latest recorded scan" in detail and "View latest findings" in detail


def test_matching_job_run_survives_a_clock_correction(ops, monkeypatch):
    config, _, app, client = ops
    ops_login(client)
    monkeypatch.setattr(dashboard_jobs, "_utc_now", lambda: "2026-01-01T12:00:00+00:00")
    job = finish(app.extensions["dashboard_jobs"].store, "scan", "succeeded", 0)
    monkeypatch.setattr("cvebeacon.state._timestamp", lambda: "2026-01-01T11:59:58+00:00")
    record_scan(config, run_id=job.scan_run_id)
    page = client.get(f"/operations/jobs/{job.id}")
    assert page.status_code == 200 and "Scan results are ready" in page.text


def test_earlier_scan_in_same_second_does_not_count(ops, monkeypatch):
    from cvebeacon import state

    class Clock(datetime):
        @classmethod
        def now(cls, tz=None):
            return cls(2026, 1, 1, 12, 0, 0, 780000, tzinfo=tz)

    config, _, app, client = ops
    ops_login(client)
    monkeypatch.setattr(state, "_timestamp", lambda: "2026-01-01T12:00:00.330000+00:00")
    record_scan(config)
    monkeypatch.setattr(dashboard_jobs, "datetime", Clock)
    job = finish(app.extensions["dashboard_jobs"].store, "run", "succeeded", 0)
    assert "View latest findings" not in client.get(f"/operations/jobs/{job.id}").text


def test_finished_job_without_a_new_scan_has_no_findings_link(ops, monkeypatch):
    config, _, app, client = ops
    store = app.extensions["dashboard_jobs"].store
    ops_login(client)
    job = finish(store, "run", "succeeded", 0)
    assert "View latest findings" not in client.get(f"/operations/jobs/{job.id}").text
    record_scan(config)
    later = (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat(timespec="seconds")
    monkeypatch.setattr("cvebeacon.dashboard_jobs._utc_now", lambda: later)
    job = finish(store, "run", "succeeded", 0)
    assert "View latest findings" not in client.get(f"/operations/jobs/{job.id}").text


# Home known exploited counts


def test_home_known_exploited_counts_link_to_the_same_findings(tmp_path):
    config, _, client = make_home(tmp_path)
    before = home_secondary(client.get("/").text)
    assert "cisa=yes" not in before and "eu=yes" not in before
    record_scan(config)
    counts = home_secondary(client.get("/").text)
    link = re.search(r'<a class="home-secondary-item" href="([^"]+)">(.*?)</a>', counts, re.S)
    assert unescape(link[1]) == "/findings?current=yes&cisa=yes"
    assert '<strong class="home-secondary-value">1</strong><span class="home-secondary-label">CISA KEV CVE</span>' in link[2]
    assert "1 affected asset" in link[2] and "1 affected assets" not in link[2]
    assert "Each primary CVE ID counts once. A match can come from an alias." in link[2]
    assert "CVE-2026-9876" in client.get(unescape(link[1])).text
    # Nothing to open behind a zero, and the inventory size is not a finding.
    assert counts.count('<a class="home-secondary-item"') == 1


# Backups, search and Watch


def test_backup_actions_follow_the_backup_id(tmp_path, monkeypatch):
    from cvebeacon import backup, dashboard, dashboard_backup, dashboard_ops
    from cvebeacon.watch.store import WatchStore
    from test_dashboard_operations import make_config, new_accounts

    config = make_config(tmp_path)
    StateStore(config.database_path).initialize()
    WatchStore(config.watch.database).initialize()
    backup.create(config, created_by="admin")
    new_accounts(config)
    monkeypatch.setattr(dashboard_ops.scheduling, "status", lambda **kwargs: "not installed")
    client = dashboard.create_app(config).test_client()
    ops_login(client)

    class Clock(datetime):
        @classmethod
        def now(cls, tz):
            return cls(2026, 12, 7, tzinfo=tz)

    with monkeypatch.context() as fixed:
        fixed.setattr(dashboard_backup, "datetime", Clock)
        fixed.setattr(dashboard_backup, "summary", lambda *a, **kw: {"count": 1, "last": "2026-11-01T00:00:00Z"})
        assert "36 days ago" in client.get("/backups/").text
    table = client.get("/backups/").text.split('aria-label="Retained backups"', 1)[1].split("</table>", 1)[0]
    assert re.findall(r"<th[^>]*>([^<]+)</th>", table)[:3] == ["Backup", "Actions", "Created"]
    cells = re.findall(r"<td.*?</td>", table, re.S)
    assert "<code>" in cells[0]
    for action in (">Verify</button>", ">Download</button>", ">Restore</a>"):
        assert action in cells[1]
    client.get("/logout")
    ops_login(client, "viewer")
    assert ">Restore</a>" not in client.get("/backups/").text


def test_inventory_and_operations_guides_describe_the_final_choice_and_stored_results():
    docs = Path(__file__).resolve().parents[1] / "docs"
    for guide in ("USER_GUIDE", "SETUP", "DASHBOARD"):
        text = " ".join((docs / f"{guide}.md").read_text(encoding="utf-8").split())
        assert "**Use No client instead**" in text
    assert "in the retained job history" in text and "when results were stored" in text
    assert "Each primary CVE ID counts once. A match can come from an alias." in text


def test_search_button_appears_on_keyboard_focus():
    css = files("cvebeacon").joinpath("static/dashboard.css").read_text(encoding="utf-8")
    rule = re.search(r"\.global-search button:focus \{(.*?)\}", css, re.S)[1]
    assert "clip: auto" in rule and "width: auto" in rule and "height: auto" in rule


@pytest.mark.parametrize("name,editor", [("admin", True), ("viewer", False)])
def test_watch_overview_says_how_to_watch_a_product(ops, name, editor):
    client = ops[3]
    ops_login(client, name)
    text = client.get("/watch").text
    assert "A watch rule creates an alert" not in text and "Deliver pending alerts" in text
    assert ('<a href="/config/rules?new=product">Watch a product</a>' in text) == editor
    assert ("Watch a product</a>" in text) == editor
    assert ("Ask someone who can edit alert rules" in text) == (not editor)
    assert (client.get("/config/rules").status_code == 403) == (not editor)


def test_single_column_cards_can_shrink_to_a_phone():
    css = files("cvebeacon").joinpath("static/dashboard.css").read_text(encoding="utf-8")
    narrow = css.split("@media (max-width: 900px)", 1)[1].split("@media", 1)[0]
    assert re.search(r"\.card-grid \{ grid-template-columns: minmax\(0, 1fr\); \}", narrow)
    assert "form.stack { flex-flow: column nowrap;" in css


@pytest.mark.parametrize("choice", ["create", "unassigned"])
def test_first_upload_requires_destination_before_save(deployment, choice):
    config, _, _, browser = deployment
    preview = general_paste(browser, rows("New client"))
    assert 'value="unassigned"' in preview.text
    assert 'value="save" disabled' in preview.text
    assert preview.text.count('formaction="/inventory/review#save-options"') == 2
    assert general_submit(browser, preview, review=False).status_code == 400
    assert not saved(config, "")
    chosen = general_submit(browser, preview, action=choice)
    assert 'value="save" disabled' not in chosen.text
    assert general_submit(browser, chosen).status_code == 303
    assert len(saved(config, "New client" if choice == "create" else "")) == 1
