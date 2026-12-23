"""Small obstacles in daily work: destinations, carried values and links to the next step."""

from datetime import datetime, timedelta, timezone
from html import unescape
import json
import re

import pytest

from cvebeacon.dashboard_jobs import JobStore
from cvebeacon.managed_inventory import client_key
from cvebeacon.models import Applicability as A, Asset, Finding, QueryResult, Vulnerability
from cvebeacon.state import StateStore
from test_dashboard_accounts import PASSWORD, csrf, login
from test_dashboard_home_metrics import home_secondary, make_home
from test_dashboard_inventory import (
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
    assert "Rows will be saved under Maple House ." in text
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
    assert "Use Maple House instead" in text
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
    assert "Preview inventory for No client" in text
    assert f"The Client column names {named}. It is not used: all rows will be saved under No client ." in text
    assert "Rows will be saved under No client ." in text
    assert 'href="/inventory/add"' in preview.text and 'value="switch"' not in preview.text
    assert general_submit(browser, preview, action="switch").status_code == 400
    assert sorted(config.inventory_directory.iterdir()) == before
    assert general_submit(browser, preview).status_code == 303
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
    assert "Rows will be saved under Birch Works ." in text_of(matching.text)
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
    for bad in ("9" * 101, "6\x074"):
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


# Finished scan to its findings


def record_scan(config):
    asset = Asset("a", "Acme", "Widget", "1")
    vulnerability = Vulnerability("CVE-2026-9876", summary="Synthetic finding", cvss_score=8.0, cisa_kev=True)
    StateStore(config.database_path).record_scan([QueryResult(
        asset, (Finding(asset, vulnerability, A.AFFECTED, "high", "Synthetic evidence"),), ())])


@pytest.mark.parametrize("operation,status,code,shown", [
    ("scan", "succeeded", 0, True), ("run", "succeeded", 0, True),
    ("scan", "failed", 4, True), ("run", "failed", 3, True),
    ("scan", "failed", 2, False), ("scan", "cancelled", 0, False), ("watch-sync", "succeeded", 0, False),
])
def test_finished_scan_links_to_its_findings(ops, operation, status, code, shown):
    config, _, app, client = ops
    store = app.extensions["dashboard_jobs"].store
    ops_login(client, "viewer")
    job = store.create(operation, "admin", [operation])
    store.mark_running(job.id)
    record_scan(config)
    assert "View latest findings" not in client.get(f"/operations/jobs/{job.id}").text
    store.finish(job.id, status, exit_code=code)
    detail = client.get(f"/operations/jobs/{job.id}").text
    assert ("View latest findings" in detail) == shown
    assert "Back to job history" in detail
    if shown:
        assert 'href="/findings?current=yes"' in detail and "Latest completed scan" in detail
        assert "CVE-2026-9876" in client.get("/findings?current=yes").text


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
    assert '<strong class="home-secondary-value">1</strong><span class="home-secondary-label">CISA KEV CVEs</span>' in link[2]
    assert "Each CVE counts once, even when it matches several assets." in link[2]
    assert "CVE-2026-9876" in client.get(unescape(link[1])).text
    # Nothing to open behind a zero, and the inventory size is not a finding.
    assert counts.count('<a class="home-secondary-item"') == 1


# Backups, search and Watch


def test_backup_actions_follow_the_backup_id(tmp_path, monkeypatch):
    from cvebeacon import backup, dashboard, dashboard_ops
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
    table = client.get("/backups/").text.split('aria-label="Retained backups"', 1)[1].split("</table>", 1)[0]
    assert re.findall(r"<th[^>]*>([^<]+)</th>", table)[:3] == ["Backup", "Actions", "Created"]
    cells = re.findall(r"<td.*?</td>", table, re.S)
    assert "<code>" in cells[0]
    for action in (">Verify</button>", ">Download</button>", ">Restore</a>"):
        assert action in cells[1]
    client.get("/logout")
    ops_login(client, "viewer")
    assert ">Restore</a>" not in client.get("/backups/").text


def test_search_button_appears_on_keyboard_focus():
    from importlib.resources import files

    css = files("cvebeacon").joinpath("static/dashboard.css").read_text(encoding="utf-8")
    rule = re.search(r"\.global-search button:focus \{(.*?)\}", css, re.S)[1]
    assert "clip: auto" in rule and "width: auto" in rule and "height: auto" in rule


@pytest.mark.parametrize("name,editor", [("admin", True), ("viewer", False)])
def test_watch_overview_says_how_to_watch_a_product(ops, name, editor):
    client = ops[3]
    ops_login(client, name)
    text = client.get("/watch").text
    assert ('<a href="/config/rules">Watch a product</a>' in text) == editor
    assert ("Ask someone who can edit alert rules" in text) == (not editor)
    assert (client.get("/config/rules").status_code == 403) == (not editor)


def test_single_column_cards_can_shrink_to_a_phone():
    from importlib.resources import files

    css = files("cvebeacon").joinpath("static/dashboard.css").read_text(encoding="utf-8")
    narrow = css.split("@media (max-width: 900px)", 1)[1].split("@media", 1)[0]
    assert re.search(r"\.card-grid \{ grid-template-columns: minmax\(0, 1fr\); \}", narrow)
    assert "form.stack { flex-flow: column nowrap;" in css
