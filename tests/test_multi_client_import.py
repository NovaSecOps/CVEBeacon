"""One reviewed upload can update several independent client inventories."""

from dataclasses import replace
from io import BytesIO
import json

from openpyxl import Workbook
import pytest

from cvebeacon import cli, dashboard_inventory, inventory_journal, web_inventory_sync
from cvebeacon.config import InventoryConfig
from cvebeacon.dashboard import create_app
from cvebeacon.inventory import load_inventory
from cvebeacon.managed_inventory import client_key, versions
from cvebeacon.web_assets import replace_bytes
from test_client_archive import removed
from test_dashboard_daily_work import rows, saved, text_of
from test_dashboard_inventory import (
    _write_profile_less_inventory, add, change, deployment, general_paste, general_submit,  # noqa: F401
    PASSWORD, csrf, general_upload, login, paste_upload,
)


def split(browser, preview, *, mode="add", **choices):
    return general_submit(browser, preview, destination="split", review=False, mode=mode, **choices)


def audits(users):
    return [json.loads(e.action.partition(":")[2]) for e in users.audit_entries()
            if e.action.startswith("inventory_saved:")]


def test_mapped_workbook_reviews_every_client_once_and_requires_creation(deployment):
    config, users, _, browser = deployment
    add(browser, "West")
    book = Workbook()
    for line in rows(" West ", "WEST", "East", "", header="Account").splitlines():
        book.active.append(line.split(","))
    stream = BytesIO()
    book.save(stream)
    page = general_upload(browser, stream.getvalue(), "clients.xlsx")
    assert 'id="column-client"' in page.text and 'value="split"' not in page.text
    page = split(browser, page, client="4")
    assert "Review the updated column mapping" in page.text
    assert "Save rows under the clients named in the file" in page.text
    assert "West 2 2 0 0" in text_of(page.text) and "No client 1 1 0 0" in text_of(page.text)
    assert "New clients" in page.text and "East 1" in text_of(page.text)
    assert split(browser, page, client="4").status_code == 400
    assert general_submit(browser, page, review=False, client="4", create_clients="yes").status_code == 400
    assert not audits(users) and not saved(config, "West")
    assert not (config.inventory_directory / f"{client_key('East')}.client").exists()
    for _ in range(2):
        response = split(browser, page, client="4", create_clients="yes")
        assert response.status_code == 303 and response.location == "/inventory"
    assert "Inventory saved." in browser.get(response.location).text
    assert saved(config, "West") == ["asset-0", "asset-1"]
    assert saved(config, "East") == ["asset-2"] and saved(config, "") == ["asset-3"]
    assert {a.client for a in load_inventory(config.effective_inventory)} == {"West", "East", ""}
    assert sorted((e["client"], e["row_count"], e["mode"]) for e in audits(users)) == [
        ("", 1, "add"), ("East", 1, "add"), ("West", 2, "add")]


def test_final_ownership_move_add_replace_counts_and_restore(deployment):
    config, users, _, browser = deployment
    _write_profile_less_inventory(config, "West", "asset-0")
    _write_profile_less_inventory(config, "East", "asset-1")
    _, absent = _write_profile_less_inventory(config, "Other", "kept")
    original = absent.read_bytes()
    page = general_paste(browser, rows("East", "WEST").replace("asset-1", "new"))
    assert 'value="add" checked' in page.text and "only the lists" in page.text
    assert "West 1 1 0 1" in text_of(page.text)
    refused = split(browser, page)
    assert refused.status_code == 400 and all(s in refused.text for s in ("Row 2", "West", "East"))
    assert saved(config, "West") == ["asset-0"] and not audits(users)
    assert split(browser, page, mode="replace").status_code == 303
    assert saved(config, "West") == ["new"] and saved(config, "East") == ["asset-0"]
    assert absent.read_bytes() == original and not versions(absent)
    assert len(audits(users)) == 2
    for name in ("East", "West"):
        key = client_key(name)
        history, = versions(config.inventory_directory / f"{key}.json")
        assert change(browser, f"/watch/clients/{key}", "restore", version=history.name.split(".")[1]).status_code == 303
    assert saved(config, "West") == ["asset-0"] and saved(config, "East") == ["asset-1"]


def test_untouched_client_collision_and_duplicate_in_file_identify_rows(deployment):
    config, users, _, browser = deployment
    _write_profile_less_inventory(config, "Absent", "ASSET-1")
    page = general_paste(browser, rows("East", "West"))
    response = split(browser, page, mode="replace", create_clients="yes")
    assert response.status_code == 400 and all(s in response.text for s in ("Row 3", "West", "Absent"))
    duplicate = general_paste(browser, rows("East", "West").replace("asset-1", "ASSET-0"))
    assert "row 2" in duplicate.text and "East" in duplicate.text.split("already used")[1].split("</td>")[0]
    assert not audits(users) and not saved(config, "East")


def test_split_is_bound_to_the_reviewed_lists_and_profiles(deployment):
    config, users, _, browser = deployment
    page = general_paste(browser, rows("East", "West"))
    add(browser, "West")
    assert split(browser, page, create_clients="yes").status_code == 409
    page = general_paste(browser, rows("East", "West"))
    _write_profile_less_inventory(config, "West", "another")
    assert split(browser, page, mode="replace", create_clients="yes").status_code == 409
    assert not saved(config, "East") and not audits(users)
    assert saved(config, "West") == ["another"]


def test_reuse_requires_confirmation_for_each_removed_name(deployment):
    config, users, _, browser = deployment
    archives = [removed(config, users, name) for name in ("East", "West")]
    page = general_paste(browser, rows("East", "West"))
    assert all(archive in page.text for archive in archives)
    assert split(browser, page, create_clients="yes", reuse=archives[:1]).status_code == 409
    assert not saved(config, "East") and not saved(config, "West")
    assert split(browser, page, create_clients="yes", reuse=archives).status_code == 303


def test_invalid_name_cannot_be_truncated_or_saved_by_split(deployment):
    config, _, _, browser = deployment
    page = general_paste(browser, rows("East", "x" * 121, "West"))
    assert "at most 120 characters" in page.text
    assert split(browser, page, create_clients="yes").status_code == 400
    assert not saved(config, "East") and not saved(config, "")
    assert general_submit(browser, page).status_code == 303
    assert len(saved(config, "")) == 3


def test_client_specific_and_single_name_cannot_be_split(deployment):
    config, _, _, browser = deployment
    detail = add(browser, "East")
    data = rows("East", "West")
    for page in (general_paste(browser, rows("East", "")), general_paste(browser, data, client="East"),
                 paste_upload(browser, detail, data)):
        assert 'value="split"' not in page.text
        assert split(browser, page, create_clients="yes").status_code == 400
    assert not saved(config, "East") and not saved(config, "")


def test_version_note_examples_are_bounded_and_do_not_change_data(deployment, capsys):
    config, _, _, browser = deployment
    labels = ["latest", "4.x", "all", "n/a", "UNKNOWN", "2.*", "1.2.3", "R2"]
    data = "asset_id,vendor,product,version\n\n" + "".join(
        f"item-{i},Example,Widget,{label}\n" for i, label in enumerate(labels))
    page = general_paste(browser, data)
    assert "6 rows with versions" in page.text and "row 3" in page.text
    assert general_submit(browser, page).status_code == 303
    assert [a.version for a in load_inventory(config.effective_inventory)] == labels
    assert cli.main(["--config", str(config.config_path), "inventory", "validate"]) == 0
    output = capsys.readouterr().out
    assert "6 rows with versions" in output and "item-0" in output
    assert all(value in output for value in ("latest", "4.x", "all", "literal"))
    assert "item-3" not in output and "n/a" not in output


@pytest.mark.parametrize("stop", ["staging", "profile", "archive", "current", "sync", "cleanup"])
def test_interrupted_save_recovers_the_whole_decision_once(deployment, monkeypatch, stop):
    config, users, _, browser = deployment
    _, old = _write_profile_less_inventory(config, "East", "old")
    previous = old.read_bytes()
    sync = web_inventory_sync.state_path(config, "East")
    state = dict(web_inventory_sync._empty_state("East"), binding="1" * 64)
    replace_bytes(sync, web_inventory_sync._encoded(state))
    page = general_paste(browser, rows("East", "West", ""))
    directory = config.inventory_directory
    method = "remove_file" if stop == "cleanup" else "replace_bytes"
    original = getattr(inventory_journal, method)
    seen = []

    def interrupt(path, *args):
        original(path, *args)
        if path.name == inventory_journal.MARKER:
            event = "cleanup" if not args else "staging"
        elif path.parent != directory:
            return
        elif path.suffix == ".client":
            event = "profile"
        elif path == sync:
            event = "sync"
        elif inventory_journal.ARCHIVE.fullmatch(path.name):
            event = "archive"
        else:
            event = "current"
        seen.append(event)
        if event == stop and seen.count(event) == (2 if event == "staging" else 1):
            raise OSError("interrupted")

    with monkeypatch.context() as fault:
        fault.setattr(inventory_journal, method, interrupt)
        assert split(browser, page, mode="replace", create_clients="yes").status_code == 503
    assert stop in seen
    assert split(browser, page, mode="replace", create_clients="yes").status_code == 409
    for _ in range(2):
        assets = load_inventory(config.effective_inventory)
        assert not inventory_journal.pending_exists(directory)
        assert json.loads(sync.read_bytes())["binding"] == (state["binding"] if stop == "staging" else "")
        if stop == "staging":
            assert [a.asset_id for a in assets] == ["old"] and old.read_bytes() == previous
            assert not list(directory.glob("*.client")) and not versions(old) and not audits(users)
        else:
            assert {a.client: a.asset_id for a in assets} == {"East": "asset-0", "West": "asset-1", "": "asset-2"}
            archive, = versions(old)
            assert archive.read_bytes() == previous and len(audits(users)) == 3


def test_split_keeps_session_permission_lock_and_expiry_checks(deployment, monkeypatch):
    config, users, app, browser = deployment
    page = general_paste(browser, rows("East", "West"))
    assert split(browser, page, csrf="wrong", create_clients="yes").status_code == 400
    for account, status in (("reader", 403), ("manager", 409)):
        other = app.test_client()
        login(other, account)
        assert split(other, page, csrf=csrf(other, "/account"), create_clients="yes").status_code == status
    lock = dashboard_inventory.inventory_lock(config)
    try:
        response = split(browser, page, create_clients="yes")
        assert response.status_code == 400 and "in progress" in response.text
    finally:
        lock.release()
    now = dashboard_inventory.monotonic()
    monkeypatch.setattr(dashboard_inventory, "monotonic", lambda: now + dashboard_inventory.PREVIEW_TTL + 1)
    assert split(browser, page, create_clients="yes").status_code == 409
    assert not audits(users) and not saved(config, "East")


def test_count_changes_across_pages_and_keep_other_lists_on_add(deployment):
    config, users, _, browser = deployment
    _write_profile_less_inventory(config, "West", "asset-0")
    _write_profile_less_inventory(config, "East", "asset-1")
    # The existing rows have version 1.0. Only West changes.
    data = rows("West", "East", *(["west"] * 50)).replace("1,East", "1.0,East")
    page = general_paste(browser, data)
    second = general_submit(browser, page, action="next", destination="split")
    table = text_of(second.text.split('aria-label="Current lists"')[1].split("</table>")[0])
    assert "West 51 50 1 0 East 1 0 0 0" in table
    assert 'value="split" checked' in second.text and "Page 2 of 2" in second.text
    data = rows("WEST", "East").replace("asset-", "more-")
    fresh = general_paste(browser, data)
    assert split(browser, fresh).status_code == 303
    assert saved(config, "West") == ["asset-0", "more-0"]
    assert saved(config, "East") == ["asset-1", "more-1"]
    assert len(audits(users)) == 2
    _write_profile_less_inventory(config, "East", "later")
    assert split(browser, fresh).status_code == 409 and saved(config, "East") == ["later"]


def test_large_preview_lists_all_clients_once_in_one_table(deployment):
    _, _, _, browser = deployment
    data = rows(*(f"Client {i % 50:02}" for i in range(20_000)))
    page = general_upload(browser, data.encode())
    assert "20000 ready to import" in page.text and "Page 1 of 400" in page.text
    table = page.text.split('aria-label="New clients"')[1].split("</table>")[0]
    assert table.count('<th scope="row"') == 50 and table.count(">400</td>") == 50
    assert "Client 00 400 Client 01 400" in text_of(table)


def test_add_duplicate_in_no_client_does_not_save_other_lists(deployment):
    config, users, _, browser = deployment
    assert general_submit(browser, general_paste(browser, rows("").replace("asset-0", "asset-2"))).status_code == 303
    page = general_paste(browser, rows("East", "West", ""))
    result = split(browser, page, create_clients="yes")
    assert result.status_code == 400 and "Row 4" in result.text and "already in No client" in result.text
    assert not saved(config, "East") and not saved(config, "West") and len(audits(users)) == 1


def test_invalid_client_cell_blocks_split_but_not_explicit_single_destination(deployment):
    config, users, _, browser = deployment
    data = [dict(asset_id=str(i), vendor="Example", product="Widget", version="1", client=name)
            for i, name in enumerate(("East", "West", 123))]
    page = general_paste(browser, json.dumps(data), "json")
    assert "Paste client names as text" in page.text
    assert split(browser, page, create_clients="yes").status_code == 400
    assert not audits(users)
    assert general_submit(browser, page, destination="single").status_code == 303
    assert saved(config, "") == ["0", "1", "2"]


def test_permission_lost_during_the_final_check_prevents_every_write(deployment, monkeypatch):
    config, users, _, browser = deployment
    page = general_paste(browser, rows("East", "West"))
    check = dashboard_inventory.check_candidates

    def revoke_after_check(*args):
        check(*args)
        users.save_role("inventory", {"view"}, authorization=users.authenticate("admin", PASSWORD))

    monkeypatch.setattr(dashboard_inventory, "check_candidates", revoke_after_check)
    assert split(browser, page, create_clients="yes").status_code == 403
    assert not audits(users) and not list(config.inventory_directory.iterdir())


def test_configured_file_collision_is_checked_before_creating_profiles(deployment, tmp_path):
    config, users, app, _ = deployment
    shared = tmp_path / "shared.csv"
    shared.write_text(rows("Elsewhere"), encoding="utf-8", newline="\n")
    scoped = create_app(replace(config, inventory=InventoryConfig(path=shared)))
    scoped.extensions["dashboard_schedule_runner"] = app.extensions["dashboard_schedule_runner"]
    browser = scoped.test_client()
    login(browser, "manager")
    page = general_paste(browser, rows("East", "West"))
    result = split(browser, page, mode="replace", create_clients="yes")
    assert result.status_code == 400
    error = text_of(result.text.split("Check this inventory")[1].split("Review this inventory")[0])
    assert all(value in error for value in ("Row 2", "Elsewhere", "East"))
    assert "asset-0" not in error and shared.read_text(encoding="utf-8") == rows("Elsewhere")
    assert not audits(users) and not list(config.inventory_directory.iterdir())
