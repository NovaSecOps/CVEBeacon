"""Outcomes of dashboard inventory imports, archive restores and related navigation."""

from html import unescape
import re
from urllib.parse import parse_qs, urlsplit

import pytest

from cvebeacon import backup, dashboard_inventory
from cvebeacon.dashboard import ACCOUNT_COOKIE
from cvebeacon.inventory import load_inventory
from cvebeacon.managed_inventory import client_key
from cvebeacon.models import Applicability, Finding, QueryResult, Vulnerability
from cvebeacon.state import StateStore
from test_client_archive import REMOVED, continue_with_removed_name, removed, write_client
from test_dashboard_accounts import login as web_login
from test_dashboard_daily_work import rows, saved, text_of
from test_dashboard_inventory import (
    PASSWORD, add, csrf, deployment, general_submit, general_upload, login, path_for, submit, upload,  # noqa: F401
)
from test_web_assets_inventory import (
    PRODUCTS, blank, managed_rows, page, preview, row, save_inventory, seed, write_managed,  # noqa: F401
)


NAME = "Maple House"


@pytest.fixture
def import_scans(deployment, monkeypatch):
    config, _, app, _ = deployment
    browser = app.test_client()
    login(browser)
    manager = app.extensions["dashboard_jobs"]
    monkeypatch.setattr(manager, "start_thread", lambda: None)
    stamps = (f"2026-02-01T10:00:{second:02d}+00:00" for second in range(60))
    monkeypatch.setattr("cvebeacon.dashboard_jobs._utc_now", lambda: next(stamps))
    monkeypatch.setattr("cvebeacon.state._timestamp", lambda: next(stamps))
    reader = app.test_client()
    login(reader, "reader")
    return config, browser, reader, manager.store


def scan_form(browser, location):
    form = browser.get(location).text.split('id="scan-inventory"', 1)[1].split("</form>", 1)[0]
    assert "Run a scan now for all clients" in form
    return {key: unescape(value) for key, value in re.findall(r'name="([^"]+)" value="([^"]*)"', form)}


def start_scan(browser, form):
    response = browser.post("/operations/run", data=form)
    assert response.status_code == 303
    queued = browser.get(response.location).text
    assert '<meta http-equiv="refresh" content="2">' in queued and "Results for " not in queued
    return response.location


def finish_scan(config, store, path, *, empty=False, failed=False, undelivered=False):
    job = int(urlsplit(path).path.rsplit("/", 1)[1])
    assert store.mark_running(job)
    results = []
    for asset in load_inventory(config.effective_inventory):
        finding = Finding(asset, Vulnerability("CVE-2026-1200"), Applicability.AFFECTED, "high", "Saved")
        results.append(QueryResult(asset, () if empty else (finding,), ()))
    StateStore(config.database_path).record_scan(results, inventory_incomplete=failed, run_id=store.get(job).scan_run_id)
    failed = failed or undelivered
    store.finish(job, "failed" if failed else "succeeded", exit_code=2 if failed else 0)


def result_link(page, label):
    link = re.search(r'<a [^>]*href="([^"]+)">' + re.escape(label) + "</a>", unescape(page))
    assert link
    return link[1]


def test_failed_import_never_claims_an_independent_scan(import_scans):
    config, browser, _, store = import_scans
    saved = general_submit(browser, general_upload(browser, rows("").encode(), new_client=NAME))
    path = start_scan(browser, scan_form(browser, saved.location))
    job = int(urlsplit(path).path.rsplit("/", 1)[1])
    assert store.mark_running(job)
    asset, = load_inventory(config.effective_inventory)
    StateStore(config.database_path).record_scan([QueryResult(asset, (), ())])
    store.finish(job, "failed", exit_code=2)
    page = browser.get(path).text
    assert "Findings for imported rows" not in page
    assert "Results for " not in page and "Scan results are ready" not in page
    assert browser.get(f"/findings?import_job={job}").status_code == 410


def test_imported_results_keep_only_the_saved_rows_for_this_session_and_scan(import_scans):
    config, browser, reader, store = import_scans
    detail = add(browser, NAME)
    submit(browser, detail, upload(browser, detail, rows(NAME).replace("asset-0", "older-device-42").encode()))
    saved = submit(browser, detail, upload(browser, detail, rows(NAME, NAME).encode()), mode="add")
    form = scan_form(browser, saved.location)
    path = start_scan(browser, form)
    finish_scan(config, store, path, undelivered=True)
    label = "Findings for imported rows"
    link = result_link(browser.get(path).text, label)
    assert "asset-0" not in link and "older-device-42" not in link
    run = store.get(1).scan_run_id
    assert parse_qs(urlsplit(link).query)["scan_run"] == [run]
    assert browser.get(link.replace(run, "different")).status_code == 410
    page = browser.get(link).text
    assert "asset-0" in page and "asset-1" in page and "older-device-42" not in page
    assert 'name="import_job"' in page and "Imported rows" in page
    assert label not in reader.get(path).text and reader.get(link).status_code == 410
    assert browser.get(link + "&current=yes").status_code == 400
    assert "older-device-42" in browser.get(result_link(browser.get(path).text, "Results for " + NAME)).text
    next_job = start_scan(browser, scan_form(browser, detail))
    finish_scan(config, store, next_job)
    assert label not in browser.get(path).text
    assert browser.get(link).status_code == 410


@pytest.mark.parametrize("name", [NAME, ""])
def test_identical_inventory_revisions_keep_each_save_separate(import_scans, name):
    config, browser, _, store = import_scans
    if name:
        add(browser, name)

    def publish(content, mode):
        result = general_submit(browser, general_upload(browser, content.encode()), mode=mode)
        assert result.status_code == 303
        return result.location

    publish(rows(name), "replace")
    addition = publish(rows(name).replace("asset-0", "asset-1"), "add")
    replacement = publish(rows(name, name), "replace")
    form = scan_form(browser, addition)
    assert form["import_receipt"] != scan_form(browser, replacement)["import_receipt"]
    path = start_scan(browser, form)
    finish_scan(config, store, path)
    page = browser.get(result_link(browser.get(path).text, "Findings for imported rows")).text
    assert "asset-1" in page and "asset-0" not in page


def test_superseded_job_client_link_never_opens_a_different_scan(import_scans):
    config, browser, _, store = import_scans
    saved = general_submit(browser, general_upload(browser, rows("").encode(), new_client=NAME))
    form = scan_form(browser, saved.location)
    path = start_scan(browser, form)
    finish_scan(config, store, path)
    link = result_link(browser.get(path).text, "Results for " + NAME)
    finish_scan(config, store, start_scan(browser, form))
    response = browser.get(link)
    assert response.status_code == 410 and "A newer scan" in response.text


def test_import_job_number_cannot_bind_to_another_run_before_first_view(import_scans, monkeypatch):
    from dataclasses import replace

    config, browser, _, store = import_scans
    saved = general_submit(browser, general_upload(browser, rows("").encode()))
    path = start_scan(browser, scan_form(browser, saved.location))
    finish_scan(config, store, path)
    original = store.get(1)
    other = replace(original, created_at="2025-12-01T10:00:00+00:00")
    assert original.scan_run_id != other.scan_run_id
    monkeypatch.setattr(store, "get", lambda job_id: other)
    asset, = load_inventory(config.effective_inventory)
    StateStore(config.database_path).record_scan([QueryResult(asset, (), ())], run_id=other.scan_run_id)
    page = browser.get(path)
    assert page.status_code == 200 and "Findings for imported rows" not in page.text
    assert browser.get("/findings?import_job=1").status_code == 410


@pytest.mark.parametrize("name", [NAME, ""])
def test_changed_single_import_cannot_confirm_or_offer_a_scan(import_scans, name):
    _, browser, _, _ = import_scans
    if name:
        add(browser, name)
    saved = general_submit(browser, general_upload(browser, rows(name).encode()))
    assert "Inventory saved." in browser.get(saved.location).text
    changed = rows(name).replace("Widget", "Changed").encode()
    assert general_submit(browser, general_upload(browser, changed), mode="replace").status_code == 303
    page = browser.get(saved.location).text
    assert "Import confirmation expired or changed" in page
    assert "Inventory saved." not in page and 'id="scan-inventory"' not in page


def test_import_links_follow_continuing_sessions_only(import_scans):
    from cvebeacon.dashboard import create_app

    config, browser, _, store = import_scans
    saved = general_submit(browser, general_upload(browser, rows("").encode()))
    path = start_scan(browser, scan_form(browser, saved.location))
    finish_scan(config, store, path)
    link = result_link(browser.get(path).text, "Findings for imported rows")
    prior = browser.application
    reloaded = create_app(config, jobs=prior.extensions["dashboard_jobs"], session_app=prior)
    tab = reloaded.test_client()
    tab.set_cookie(ACCOUNT_COOKIE, browser.get_cookie(ACCOUNT_COOKIE).value)
    assert tab.get(link).status_code == 200
    assert create_app(config).extensions["import_results"] is not prior.extensions["import_results"]


def test_import_job_keeps_status_and_log_when_inventory_is_unreadable(import_scans, monkeypatch):
    from cvebeacon.errors import StateError

    config, browser, _, store = import_scans
    saved = general_submit(browser, general_upload(browser, rows("").encode()))
    path = start_scan(browser, scan_form(browser, saved.location))
    finish_scan(config, store, path)
    label = "Findings for imported rows"
    link = result_link(browser.get(path).text, label)

    def unavailable(directory):
        raise StateError("Private inventory details")

    with monkeypatch.context() as patch:
        patch.setattr("cvebeacon.inventory_journal.pending_exists", unavailable)
        patch.setattr(store, "log_tail", lambda job: "Saved scan log")
        page = browser.get(path)
        assert page.status_code == 200 and "Succeeded" in page.text and "Saved scan log" in page.text
        assert result_link(page.text, "View latest findings") == "/findings?current=yes"
        assert label not in page.text and "Private inventory details" not in page.text
    assert result_link(browser.get(path).text, label) == link
    assert browser.get(link).status_code == 200


def test_job_skips_imported_results_when_the_scan_saw_different_rows(import_scans):
    config, browser, _, store = import_scans
    saved = general_submit(browser, general_upload(browser, rows("").encode()))
    path = start_scan(browser, scan_form(browser, saved.location))
    changed = rows("").replace("Widget", "Changed").encode()
    assert general_submit(browser, general_upload(browser, changed), mode="replace").status_code == 303
    finish_scan(config, store, path)
    page = browser.get(path)
    assert page.status_code == 200 and "View latest findings" in page.text
    assert "Findings for imported rows" not in page.text


def test_job_uses_saved_order_after_clock_correction(import_scans, monkeypatch):
    from datetime import datetime, timedelta, timezone

    config, browser, _, store = import_scans
    saved = general_submit(browser, general_upload(browser, rows("").encode(), new_client=NAME))
    path = start_scan(browser, scan_form(browser, saved.location))
    asset, = load_inventory(config.effective_inventory)
    now = datetime.now(timezone.utc) + timedelta(seconds=1)
    monkeypatch.setattr("cvebeacon.state._timestamp", lambda: now.isoformat())
    StateStore(config.database_path).record_scan([QueryResult(asset, (), ())])
    now -= timedelta(seconds=1)
    finish_scan(config, store, path)
    page = browser.get(path).text
    assert "Scan results are ready" in page and "A later scan is available" not in page
    assert "Results for " + NAME in page and "Client progress" not in page
    assert browser.get(result_link(page, "Findings for imported rows")).status_code == 200
    now -= timedelta(seconds=1)
    StateStore(config.database_path).record_scan([QueryResult(asset, (), ())])
    page = browser.get(path).text
    assert "A later scan is available" in page and "Findings for imported rows" not in page


def test_import_link_expires_on_a_later_save_even_if_the_clock_moves_back(import_scans, monkeypatch):
    config, browser, _, store = import_scans
    saved = general_submit(browser, general_upload(browser, rows("").encode()))
    path = start_scan(browser, scan_form(browser, saved.location))
    finish_scan(config, store, path)
    label = "Findings for imported rows"
    link = result_link(browser.get(path).text, label)
    assert browser.get(link).status_code == 200
    monkeypatch.setattr("cvebeacon.state._timestamp", lambda: "2026-02-01T09:59:00+00:00")
    asset, = load_inventory(config.effective_inventory)
    StateStore(config.database_path).record_scan([QueryResult(asset, (), ())], inventory_incomplete=True)
    assert browser.get(link).status_code == 410 and label not in browser.get(path).text


def test_imported_results_reject_changed_assets_and_incomplete_scans(import_scans):
    config, browser, _, store = import_scans
    saved = general_submit(browser, general_upload(browser, rows("").encode()))
    form = scan_form(browser, saved.location)
    path = start_scan(browser, form)
    finish_scan(config, store, path, failed=True)
    label = "Findings for imported rows"
    assert label not in browser.get(path).text
    failed_run = store.get(1).scan_run_id
    assert browser.get(f"/findings?import_job=1&scan_run={failed_run}").status_code == 410
    path = start_scan(browser, form)
    finish_scan(config, store, path)
    link = result_link(browser.get(path).text, label)
    assert "asset-0" in browser.get(link).text
    changed = rows("").replace("Widget", "Changed").encode()
    assert general_submit(browser, general_upload(browser, changed), mode="replace").status_code == 303
    assert browser.get(link).status_code == 410
    assert label not in browser.get(path).text


def test_split_import_links_all_saved_clients_and_no_client(import_scans):
    from test_multi_client_import import split

    config, browser, _, store = import_scans
    prior = general_submit(browser, general_upload(browser, rows("").replace("asset-0", "prior").encode()))
    assert prior.status_code == 303
    preview = general_upload(browser, rows("West", "East", "").encode())
    saved = split(browser, preview, create_clients="yes")
    assert saved.status_code == 303
    receipt = scan_form(browser, saved.location)["import_receipt"]
    assert scan_form(browser, saved.location)["import_receipt"] == receipt
    tab = browser.application.test_client()
    tab.set_cookie(ACCOUNT_COOKIE, browser.get_cookie(ACCOUNT_COOKIE).value)
    replay = split(tab, preview, create_clients="yes")
    assert replay.status_code == 303 and replay.location == saved.location
    form = scan_form(tab, replay.location)
    assert form["import_receipt"] == receipt
    path = start_scan(tab, form)
    finish_scan(config, store, path)
    page = browser.get(result_link(browser.get(path).text, "Findings for imported rows")).text
    assert all(f"asset-{n}" in page for n in range(3)) and "prior" not in page


def test_saved_split_replay_survives_a_session_preserving_reload(import_scans):
    from cvebeacon.dashboard import create_app
    from test_multi_client_import import split

    config, browser, _, _ = import_scans
    preview = general_upload(browser, rows("North", "South").encode())
    saved = split(browser, preview, create_clients="yes")
    prior = browser.application
    reloaded = create_app(config, jobs=prior.extensions["dashboard_jobs"], session_app=prior)
    tab = reloaded.test_client()
    tab.set_cookie(ACCOUNT_COOKIE, browser.get_cookie(ACCOUNT_COOKIE).value)
    replay = split(tab, preview, create_clients="yes")
    assert replay.status_code == 303 and replay.location == saved.location
    assert scan_form(tab, replay.location)["import_receipt"]


def test_split_confirmations_belong_to_one_save_and_session(import_scans, monkeypatch):
    from cvebeacon import dashboard_imports
    from test_multi_client_import import split

    config, browser, _, store = import_scans
    other = browser.application.test_client()
    login(other)
    first = split(browser, general_upload(browser, rows("West", "East").encode()), create_clients="yes")
    second_rows = rows("North", "South").replace("asset-", "other-")
    second = split(browser, general_upload(browser, second_rows.encode()), create_clients="yes")
    assert first.location != second.location
    for response, included, excluded in ((first, "asset-0", "other-0"), (second, "other-0", "asset-0")):
        path = start_scan(browser, scan_form(browser, response.location))
        finish_scan(config, store, path)
        page = browser.get(result_link(browser.get(path).text, "Findings for imported rows")).text
        assert included in page and excluded not in page

    def no_confirmation(client, url):
        response = client.get(url)
        assert response.status_code == 200 and "Inventory saved." not in response.text
        assert 'id="scan-inventory"' not in response.text

    no_confirmation(browser, "/inventory")
    no_confirmation(other, first.location)
    no_confirmation(browser, first.location + "&" + urlsplit(second.location).query)
    replacement = rows("West").replace("asset-0", "replacement")
    assert general_submit(browser, general_upload(browser, replacement.encode()), mode="replace").status_code == 303
    no_confirmation(browser, first.location)
    assert scan_form(browser, second.location)["import_receipt"]
    now = dashboard_imports.monotonic()
    monkeypatch.setattr(dashboard_imports, "monotonic", lambda: now + 3601)
    no_confirmation(browser, second.location)
    assert "Import confirmation expired or changed" in browser.get(second.location).text


def test_import_receipts_expire_and_evict_whole_saves(monkeypatch):
    from cvebeacon import dashboard_imports
    from cvebeacon.models import Asset

    monkeypatch.setattr(dashboard_imports, "monotonic", lambda: 100)
    monkeypatch.setattr(dashboard_imports, "MAX_CONTRACT_ROWS", 2)
    cache = dashboard_imports.ImportResults()
    token = cache.save("session", "key", "revision", [Asset("first"), Asset("second")])
    assert cache.receipt("session", "key", "stale", token) is None
    cache.attach("other", token, 1, "run")
    assert cache.rows("other", 1, "run") is None
    cache.attach("session", token, 2, "run")
    assert cache.rows("session", 2, "another") is None
    assert len(cache.rows("session", 2, "run")) == 2
    latest = cache.save("session", "new", "revision", [Asset("third")])
    assert cache.rows("session", 2, "run") is None
    cache.attach("session", latest, 3, "run")
    assert cache.rows("session", 3, "run")
    monkeypatch.setattr(dashboard_imports, "monotonic", lambda: 3700)
    assert cache.receipt("session", "new", "revision", latest) is None
    assert cache.rows("session", 3, "run") is None


def test_import_filters_coverage_and_paged_findings(import_scans, monkeypatch):
    config, browser, _, store = import_scans
    monkeypatch.setattr("cvebeacon.dashboard._FINDINGS_PAGE_SIZE", 1)
    detail = add(browser, NAME)
    submit(browser, detail, upload(browser, detail, rows(NAME).replace("asset-0", "outside-42").encode()))
    saved = submit(browser, detail, upload(browser, detail, rows(NAME, NAME).encode()), mode="add")
    path = start_scan(browser, scan_form(browser, saved.location))
    job = int(urlsplit(path).path.rsplit("/", 1)[1])
    assert store.mark_running(job)
    results = []
    for asset in load_inventory(config.effective_inventory):
        finding = Finding(asset, Vulnerability("CVE-2026-1200"), Applicability.AFFECTED, "high", "Saved")
        results.append(QueryResult(asset, (finding,), (), coverage=Applicability.NEEDS_REVIEW))
    StateStore(config.database_path).record_scan(results, run_id=store.get(job).scan_run_id)
    store.finish(job, "succeeded", exit_code=0)
    link = result_link(browser.get(path).text, "Findings for imported rows")
    for suffix in ("", "&view=coverage"):
        first = browser.get(link + suffix).text
        assert "asset-0" in first and "outside-42" not in first
        next_url = result_link(first, "Next")
        assert "import_job=" in next_url
        last = browser.get(next_url).text
        assert "asset-1" in last and "outside-42" not in last


def test_client_scan_address_works_after_import_and_from_client_page(import_scans):
    config, browser, reader, store = import_scans
    first = general_submit(browser, general_upload(browser, rows("", "").encode(), new_client=NAME))
    form = scan_form(browser, first.location)
    second = general_submit(browser, general_upload(
        browser, rows("").replace("asset-0", "oak").encode(), new_client="Oak & Elm"))
    oak = scan_form(browser, urlsplit(second.location).path)
    path = start_scan(browser, form)
    assert parse_qs(urlsplit(path).query) == {"client": [NAME]}
    finish_scan(config, store, path)
    page = reader.get(path).text
    assert "Client progress" not in page and 'href="/findings?current=yes"' in page
    link = result_link(page, "Results for " + NAME)
    assert parse_qs(urlsplit(link).query) == {"scan_client": [NAME], "scan_run": [store.get(1).scan_run_id]}
    findings = reader.get(link).text
    assert "asset-0" in findings and "asset-1" in findings and "oak" not in findings
    assert "oak" in reader.get("/findings?current=yes").text

    latest = start_scan(browser, oak)
    assert parse_qs(urlsplit(latest).query) == {"client": ["Oak & Elm"]}
    finish_scan(config, store, latest)
    assert "Results for " not in reader.get(path).text
    page = reader.get(latest).text
    findings = reader.get(result_link(page, "Results for Oak & Elm")).text
    assert "oak" in findings and "asset-0" not in findings
    progress = reader.get(result_link(page, "Client progress"))
    assert progress.status_code == 200 and "Oak &amp; Elm" in progress.text
    assert NAME not in progress.text and "No earlier successful scan" not in progress.text
    assert store.get(2).argv == store.get(1).argv and "Oak & Elm" not in str(store.get(2))
    assert "scan-inventory" not in reader.get(second.location).text


def test_job_client_must_be_named_and_in_the_scan(import_scans):
    config, browser, reader, store = import_scans
    first = general_submit(browser, general_upload(browser, rows("").encode(), new_client=NAME))
    blank = general_submit(browser, general_upload(browser, rows("").replace("asset-0", "blank").encode()))
    path = start_scan(browser, scan_form(browser, blank.location))
    assert not urlsplit(path).query
    finish_scan(config, store, path)
    assert "Results for " not in browser.get(path).text
    for name in (None, "", "Unknown", NAME.upper(), NAME + "\n", "x" * 121, "bad\u200fname", [NAME, NAME]):
        response = reader.get(path, query_string={"client": name} if name is not None else {})
        assert response.status_code == 200 and "View latest findings" in response.text
        assert "Results for " not in response.text and "Client progress" not in response.text
        assert "Unknown" not in response.text and "bad\u200fname" not in response.text
    assert "Results for " + NAME in reader.get(path, query_string={"client": NAME}).text
    pending = start_scan(browser, scan_form(browser, first.location))
    removed = browser.post(path_for(first.location, "delete"), data={
        "csrf": csrf(browser, "/account"), "confirm_name": NAME,
    })
    assert removed.status_code == 303
    finish_scan(config, store, pending)
    page = browser.get(pending).text
    assert "View latest findings" in page and "Results for " not in page and "Client progress" not in page


def test_failed_cancelled_and_empty_client_scans(import_scans):
    config, browser, _, store = import_scans
    detail = add(browser, NAME)
    submit(browser, detail, upload(browser, detail, rows(NAME).encode()), mode="replace")
    form = scan_form(browser, detail)
    failed = start_scan(browser, form)
    finish_scan(config, store, failed, failed=True)
    assert "Results for " not in browser.get(failed).text
    cancelled = start_scan(browser, form)
    browser.post(urlsplit(cancelled).path + "/cancel", data={"csrf": form["csrf"]})
    page = browser.get(cancelled).text
    assert "Cancelled" in page and "Results for " not in page
    path = start_scan(browser, form)
    finish_scan(config, store, path, empty=True)
    page = browser.get(path).text
    assert "Client progress" not in page
    link = result_link(page, "Results for " + NAME)
    assert "No findings match these filters" in browser.get(link).text
    undelivered = start_scan(browser, form)
    finish_scan(config, store, undelivered, undelivered=True)
    page = browser.get(undelivered).text
    assert "Failed" in page and result_link(page, "Results for " + NAME)


@pytest.mark.parametrize("destination", ["general", "client", "unassigned"])
def test_repeat_save_during_validation_and_after_expiry(deployment, monkeypatch, destination):
    config, users, app, browser = deployment
    data = rows(NAME if destination != "unassigned" else "").encode()
    detail = add(browser, NAME) if destination != "unassigned" else None
    direct = destination == "client"
    preview = upload(browser, detail, data) if direct else general_upload(browser, data)
    tab = app.test_client()
    tab.set_cookie(ACCOUNT_COOKIE, browser.get_cookie(ACCOUNT_COOKIE).value)

    def save(client):
        if direct:
            return submit(client, detail, preview, review=False)
        return general_submit(client, preview, review=False)

    # Submit the same form from another tab while the first holds the validation slot.
    validate = dashboard_inventory.preview_upload
    repeats = []

    def overlap(*args, **kwargs):
        repeats.append(save(tab))
        return validate(*args, **kwargs)

    monkeypatch.setattr(dashboard_inventory, "preview_upload", overlap)
    result = save(browser)
    assert result.status_code == 303
    busy, = repeats
    assert "A save is in progress" in busy.text and 'href="/inventory"' in busy.text
    assert "Nothing is saved" not in busy.text and "could not be saved" not in busy.text
    now = dashboard_inventory.monotonic()
    monkeypatch.setattr(dashboard_inventory, "monotonic", lambda: now + dashboard_inventory.PREVIEW_TTL + 1)
    assert save(tab).location == result.location
    assert "Inventory saved." in tab.get(result.location).text
    assert saved(config, NAME if detail else "") == ["asset-0"]
    assert sum(a.action.startswith("inventory_saved:") for a in users.audit_entries()) == 1


def test_saved_result_belongs_to_one_preview_and_session(deployment):
    config, _, app, browser = deployment
    add(browser, NAME)
    first, second = [general_upload(browser, rows(NAME).replace("asset-0", item).encode())
                     for item in ("one", "two")]
    result = general_submit(browser, first, review=False)
    assert result.status_code == 303
    assert general_submit(browser, second, review=False).status_code == 409
    assert general_submit(browser, first, review=False).location == result.location
    other = app.test_client()
    login(other, "manager")
    assert general_submit(other, first, csrf=csrf(other, "/account")).status_code == 409
    assert saved(config, NAME) == ["one"]


@pytest.mark.parametrize("change", ["choices", "list"])
def test_repeat_is_not_called_saved_after_the_choices_or_list_changed(deployment, change):
    config, _, _, browser = deployment
    add(browser, NAME)
    first = general_upload(browser, rows(NAME).encode())
    assert general_submit(browser, first, review=False).status_code == 303
    choices = {"mode": "replace"} if change == "choices" else {}
    if change == "list":
        later = general_upload(browser, rows(NAME).replace("asset-0", "other").encode())
        assert general_submit(browser, later, mode="replace", review=False).status_code == 303
    before = saved(config, NAME)
    repeat = general_submit(browser, first, review=False, **choices)
    assert repeat.status_code == 409 and "This preview was already saved." in text_of(repeat.text)
    assert "Inventory saved." not in repeat.text and saved(config, NAME) == before


@pytest.mark.parametrize("action", ["preview", "save"])
def test_file_that_could_not_be_checked_is_not_an_uncertain_save(deployment, monkeypatch, action):
    config, _, _, browser = deployment
    preview = general_upload(browser, rows("").encode())

    def full(*args, **kwargs):
        raise OSError()

    with monkeypatch.context() as patch:
        patch.setattr(dashboard_inventory, "preview_upload", full)
        result = general_submit(browser, preview, action=action, review=False)
    assert result.status_code == 503 and "Nothing was saved." in text_of(result.text)
    assert "could not be confirmed" not in result.text and not saved(config, "")
    assert general_submit(browser, preview, review=False).status_code == 303


def test_expired_preview_gives_no_assurance_about_an_earlier_save(deployment, monkeypatch):
    config, _, _, browser = deployment
    preview = general_upload(browser, rows("").encode())
    now = dashboard_inventory.monotonic()
    monkeypatch.setattr(dashboard_inventory, "monotonic", lambda: now + dashboard_inventory.PREVIEW_TTL)
    result = general_submit(browser, preview, review=False)
    assert result.status_code == 409 and "Check Inventory" in text_of(result.text)
    assert "Nothing is saved" not in result.text and not saved(config, "")


def test_uncertain_publication_cannot_be_submitted_again(deployment, monkeypatch):
    config, _, _, browser = deployment
    preview = general_upload(browser, rows("").encode())
    attempts = []

    def interrupted(*args, **kwargs):
        attempts.append(True)
        raise OSError()

    monkeypatch.setattr(dashboard_inventory, "publish_unassigned_inventory", interrupted)
    result = general_submit(browser, preview, review=False)
    assert result.status_code == 503 and "Check Inventory" in text_of(result.text)
    assert "could not be saved" not in result.text
    assert general_submit(browser, preview, review=False).status_code == 409
    assert attempts == [True] and not saved(config, "")


@pytest.mark.parametrize("direct,user", [(False, "manager"), (True, "manager"), (False, "reader")])
def test_session_ended_at_save_uses_only_a_fixed_get_after_login(deployment, direct, user):
    config, _, app, browser = deployment
    detail = add(browser, NAME)
    data = rows(NAME).encode()
    preview = upload(browser, detail, data) if direct else general_upload(browser, data)
    app.extensions["account_sessions"].logout(browser.get_cookie(ACCOUNT_COOKIE).value)
    result = (submit(browser, detail, preview, review=False) if direct
              else general_submit(browser, preview, review=False))
    assert result.status_code == 303 and result.location == "/login"
    page = browser.get(result.location)
    assert "Your session ended" in page.text and NAME not in page.text
    response = browser.post("/login?next=//example.com", data={
        "username": user, "password": PASSWORD, "csrf": csrf(browser, "/login"), "next": "//example.com",
    })
    assert response.status_code == 303 and not saved(config, NAME)
    assert response.location == ("/inventory/add" if user == "manager" else "/inventory")
    landed = browser.get(response.location)
    assert landed.status_code == 200 and "asset-0" not in landed.text
    assert "Your session ended" in landed.text
    assert ("preview the file again" in landed.text) == (user == "manager")
    assert "Your session ended" not in browser.get(response.location).text


@pytest.mark.parametrize("archived", [False, True])
def test_create_from_file_requires_choice_review_and_name_confirmation(deployment, archived):
    config, users, _, browser = deployment
    archive = removed(config, users, NAME) if archived else None
    preview = general_upload(browser, rows(NAME).replace("product", "app").encode())
    assert "Create client “Maple House”" in preview.text
    assert "Clients in the file are not used" not in preview.text
    assert "Choose where to save these rows" in text_of(preview.text)
    assert 'value="save" disabled' in preview.text
    selected = general_submit(browser, preview, action="create", product="2")
    assert "Preview inventory for Maple House" in selected.text and "1 ready to import" in selected.text
    assert not (config.inventory_directory / f"{client_key(NAME)}.client").exists()
    back = general_submit(browser, selected, action="switch")
    assert "Create client “Maple House”" in back.text
    assert "Rows will be saved under No client" in text_of(back.text)
    result = general_submit(browser, selected, review=False)
    if archived:
        assert not saved(config, NAME)
        result = continue_with_removed_name(browser, result, archive)
    assert result.status_code == 303 and saved(config, NAME) == ["asset-0"] and not saved(config, "")


def test_create_from_file_cannot_overwrite_a_client_created_in_another_tab(deployment):
    config, _, _, browser = deployment
    preview = general_upload(browser, rows(NAME).encode())
    add(browser, NAME)
    assert general_submit(browser, preview, action="create").status_code == 409
    assert not saved(config, NAME)


def test_first_sign_in_when_watch_is_enabled(deployment):
    _, _, app, _ = deployment
    for user in ("admin", "reader"):
        browser = app.test_client()
        login(browser, user)
        top = browser.get("/").text.split('id="getting-started"')[0]
        assert "Download the first Watch data" in top and "Turn on watching" not in top
        assert ('href="/inventory/add">Add inventory</a>' in top) == (user == "admin")


def test_archive_preview_warns_before_confirmation_and_blocks_an_occupied_name(deployment):
    config, users, _, browser = deployment
    path = f"{REMOVED}/{removed(config, users, NAME)}"
    page = browser.get(path).text
    assert page.index("dismissed findings") < page.index('name="confirm_name"')
    key, _ = write_client(config, NAME.upper())
    occupied = browser.get(path).text
    assert "Maple House already exists. Restore cannot overwrite it." in text_of(occupied)
    assert f'href="/watch/clients/{key}' in occupied and 'name="confirm_name"' not in occupied


def test_client_removal_and_readable_audit_keep_the_stored_record(deployment):
    config, users, app, browser = deployment
    detail = add(browser, NAME)
    assert "Remove client" in browser.get(detail).text
    result = browser.post(path_for(detail, "delete"), data={"csrf": csrf(browser, detail), "confirm_name": NAME})
    assert "Client removed" in browser.get(result.location).text
    assert any(a.action.startswith("client_deleted:") for a in users.audit_entries())
    admin = app.test_client()
    login(admin, "admin")
    row = admin.get("/audit").text.split("Client removed", 1)[1].split("</tr>", 1)[0]
    assert "Maple House · 1 file" in text_of(row)
    assert client_key(NAME) in row.split("<summary>Details</summary>")[1]


def test_backup_restore_warns_and_versions_are_in_details(deployment):
    config, _, app, _ = deployment
    admin = app.test_client()
    login(admin, "admin")
    identifier = backup.create(config).id
    page = admin.get("/backups/", query_string={"restore": identifier}).text
    assert page.index("all dismissed findings") < page.index('name="confirm"')
    assert "7 days, minimum 3 backups" in page and "day(s)" not in page
    table = page.split('aria-label="Retained backups"')[1].split("</table>")[0]
    assert "<th>Database versions" not in table and re.search(r"<summary>Details</summary>.*Database versions", table, re.S)


def test_unchecked_version_returns_to_product_with_typed_value(blank):
    browser = seed(blank)
    result = preview(browser, versions={"w-wp": "6.4.3"}, view="category", tech="WordPress")
    assert result.status_code == 400
    assert "Products · Web assets" in result.text and "Go to selection" in result.text
    assert 'id="product-w-nginx"' not in result.text
    group = result.text.split('id="product-w-wp"')[0].rsplit('<details class="product-group"', 1)[1]
    assert "open" in group.split(">")[0] and "cms" in group
    product = row(result.text, "WordPress")
    assert 'value="6.4.3"' in product and "autofocus" in product and "aria-describedby" in product
    assert "Select at least one product" in product and result.text.count("Select at least one product") == 1
    assert result.text.count("Pressing Enter in a version field previews the selected products.") == 1
    assert 'aria-describedby="version-help hint-' in product and 'aria-invalid="true"' in product
    assert 'value="w-wp" checked' not in product
    assert not blank[0].inventory_directory.exists()
    assert "6.4.3" in preview(browser, ["w-wp"], {"w-wp": "6.4.3"}).text


def test_saved_version_offers_client_scan_only_for_runners(blank, monkeypatch):
    import test_web_inventory_sync as sync

    monkeypatch.setattr(blank[2].extensions["dashboard_jobs"], "start_thread", lambda: None)
    config, _, browser = sync.setup(blank)
    write_managed(config, [sync.row("sample", "1")])
    changed = sync.product("sample", "2")
    sync.complete(config, 1, [changed])
    result = sync.post(browser, "update", **sync.selection(sync.page(browser), changed))
    assert result.status_code == 303 and managed_rows(config)[0].version == "2"
    text = browser.get(result.location).text
    assert "Version saved. Run an inventory scan to check it." in text_of(text)
    assert 'id="scan-inventory"' not in sync.page(browser)
    assert 'id="scan-inventory" action="/operations/run"' in text
    form = scan_form(browser, result.location)
    assert form["operation"] == "scan" and form["client"] == "Acme"
    assert parse_qs(urlsplit(start_scan(browser, form)).query) == {"client": ["Acme"]}
    other = blank[2].test_client()
    web_login(other, "webonly")
    other_page = other.get(result.location).text
    assert "Version saved." in other_page and "scan-inventory" not in other_page


def test_unknown_version_instruction_is_unduplicated_in_product_and_asset(blank):
    config, _, _, browser = blank
    browser = seed(blank, [PRODUCTS[2]])
    assert save_inventory(browser, preview(browser, without_version="w-wp")).status_code == 303
    asset, = managed_rows(config)
    finding = Finding(asset, Vulnerability("CVE-2026-1200"), Applicability.NEEDS_REVIEW, "high", "Saved")
    StateStore(config.database_path).record_scan([QueryResult(asset, (finding,), ())])
    product = row(page(browser), "WordPress")
    assert "Needs review" in product and "Possible matches need review" in product
    assert "Version not disclosed" not in product and product.count("Version unknown") == 1
    assert product.count("Check the installed version.") == 1
    detail = browser.get("/asset", query_string={"asset_id": asset.asset_id}).text
    summary = detail.split("Summary", 1)[1].split("</dl>")[0]
    assert "No version" not in detail and detail.count("Check the installed version.") == 1
    assert summary.count("Version unknown") == 1 and "Needs review" in detail
    listing = browser.get("/assets").text.split('<tbody role="rowgroup">')[1].split("</tbody>")[0]
    assert listing.count("Version unknown") == listing.count("Check the installed version.") == 1
