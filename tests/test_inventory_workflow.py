"""Outcomes of dashboard inventory imports, archive restores and related navigation."""

import re

import pytest

from cvebeacon import backup, dashboard_inventory
from cvebeacon.dashboard import ACCOUNT_COOKIE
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


def test_saved_version_links_to_scan_only_for_runners(blank, monkeypatch):
    import test_web_inventory_sync as sync

    monkeypatch.setattr(dashboard_inventory, "schedule_scan_state", lambda config: "none")
    config, _, browser = sync.setup(blank)
    write_managed(config, [sync.row("sample", "1")])
    changed = sync.product("sample", "2")
    sync.complete(config, 1, [changed])
    result = sync.post(browser, "update", **sync.selection(sync.page(browser), changed))
    assert result.status_code == 303 and managed_rows(config)[0].version == "2"
    text = browser.get(result.location).text
    assert "Version saved. Run an inventory scan to check it." in text_of(text)
    link = re.search(r'href="([^"]+#scan-inventory)"', text)
    assert link and 'id="scan-inventory"' in browser.get(link[1]).text
    other = blank[2].test_client()
    web_login(other, "webonly")
    assert "#scan-inventory" not in other.get(result.location).text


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
