"""One reviewed upload can update several independent client inventories."""

from dataclasses import replace
from io import BytesIO
import json
import re

from openpyxl import Workbook
import pytest

from cvebeacon import cli, dashboard_inventory, inventory_journal, managed_inventory, web_assets, web_inventory_sync
from cvebeacon.config import InventoryConfig
from cvebeacon.dashboard import ACCOUNT_COOKIE, create_app
from cvebeacon.inventory import load_inventory, version_note
from cvebeacon.managed_inventory import client_key, versions
from cvebeacon.models import Asset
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
    locations = []
    for _ in range(2):
        response = split(browser, page, client="4", create_clients="yes")
        assert response.status_code == 303 and re.fullmatch(r"/inventory\?saved=[0-9a-f]{32}", response.location)
        locations.append(response.location)
    assert locations[0] == locations[1]
    confirmation = browser.get(response.location).text
    assert "Inventory saved." in confirmation and 'id="scan-inventory"' not in confirmation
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
    assert general_submit(browser, page, destination="single").status_code == 303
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


def test_version_note_only_explains_the_kinds_of_versions_present():
    def note(*versions):
        return version_note([Asset(str(i), "Example", "Widget", v) for i, v in enumerate(versions)])

    assert note("4.x-dev", "2024.1", "1.0.x86_64", "v2", "R2", "SP1", "12c", "2024-01-03", "Build 812") is None
    unknown = note("", "n/a", "-")
    assert "3 rows" in unknown and "review" in unknown and "4.x" not in unknown
    literal = note("4.x")
    assert "literal" in literal and "blank or unknown" not in literal
    assert "literal" in note("", "n/a", "-", "4.x")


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
            for i, name in enumerate(("East", "West", 123, ""))]
    page = general_paste(browser, json.dumps(data), "json")
    assert "Paste client names as text" in page.text
    assert "1 row has no client name" in page.text
    assert split(browser, page, create_clients="yes").status_code == 400
    assert not audits(users)
    assert general_submit(browser, page, destination="single").status_code == 303
    assert saved(config, "") == ["0", "1", "2", "3"]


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


def test_several_names_need_a_destination_even_when_replacing(deployment):
    config, users, _, browser = deployment
    assert general_submit(browser, general_paste(browser, rows("").replace("asset-0", "keep"))).status_code == 303
    page = general_paste(browser, rows("East", "West"))
    result = general_submit(browser, page, review=False, mode="replace")
    assert result.status_code == 400
    choice = result.text.split('id="destination"', 1)[1].split("</fieldset>", 1)[0]
    assert "Choose where to save these rows." in choice and 'role="alert"' in choice
    assert 'aria-describedby="destination-error"' in choice and 'aria-invalid="true"' in choice
    assert 'value="single" checked' not in choice and 'value="split" checked' not in choice
    assert 'value="replace" checked' in result.text
    assert saved(config, "") == ["keep"] and len(audits(users)) == 1
    selected = general_submit(browser, result, action="preview", destination="single")
    assert 'value="single" checked' in selected.text
    assert general_submit(browser, selected, review=False, destination="single").status_code == 303
    assert saved(config, "") == ["keep", "asset-0", "asset-1"]


@pytest.mark.parametrize("last", ["East", "West"])
def test_merged_and_missing_client_cells_count_only_importable_blank_names(deployment, last):
    config, _, _, browser = deployment
    book = Workbook()
    sheet = book.active
    for line in rows("East", "", "", last).splitlines():
        sheet.append(line.split(","))
    sheet.merge_cells("E2:E3")
    sheet["E4"].value = None
    sheet.column_dimensions["E"].hidden = True
    sheet.auto_filter.ref = "A1:E5"
    sheet.row_dimensions[3].hidden = True
    sheet.append([None] * 5)
    stream = BytesIO()
    book.save(stream)
    page = general_upload(browser, stream.getvalue(), "clients.xlsx")
    assert "2 rows have no client name" in page.text and "merged" in page.text
    assert "hidden" in page.text and "filtered" in page.text
    if last == "East":
        assert 'value="split"' not in page.text
        assert "all rows will be saved under No client" in text_of(page.text)
    else:
        assert split(browser, page, create_clients="yes").status_code == 303
        assert saved(config, "") == ["asset-1", "asset-2"]
        assert saved(config, "East") == ["asset-0"] and saved(config, "West") == ["asset-3"]


def test_split_totals_include_new_lists_and_distinguish_the_client_named_no_client(deployment):
    config, _, _, browser = deployment
    _write_profile_less_inventory(config, "East", "asset-0")
    _write_profile_less_inventory(config, "No client", "old")
    page = general_paste(browser, rows("ＥＡＳＴ", " east ", "No client", "", "West"))
    choice = text_of(page.text.split('id="destination"', 1)[1].split("</fieldset>", 1)[0])
    assert "East 2 1 1 0" in choice and "Client “No client” 1 1 0 1" in choice
    assert "No client 1 1 0 0" in choice and "West 1" in choice
    assert "4 added, 1 changed, 1 removed" in choice
    assert "1 row has no client name" in page.text
    assert split(browser, page, mode="replace", create_clients="yes").status_code == 303
    assert saved(config, "East") == ["asset-0", "asset-1"] and saved(config, "West") == ["asset-4"]
    assert saved(config, "No client") == ["asset-2"] and saved(config, "") == ["asset-3"]
    assert "Client “No client”" in browser.get("/inventory").text


@pytest.mark.parametrize("destination", ["split", "single"])
@pytest.mark.parametrize("step", ["check_candidates", "stage_change"])
def test_logout_in_another_tab_before_commit_cancels_the_save(deployment, monkeypatch, destination, step):
    config, users, app, browser = deployment
    page = general_paste(browser, rows("East", "West"))
    module = dashboard_inventory if destination == "split" else managed_inventory
    original = getattr(module, step)
    sid = browser.get_cookie(ACCOUNT_COOKIE).value

    def logout(*args, **kwargs):
        original(*args, **kwargs)
        app.extensions["account_sessions"].logout(sid)

    monkeypatch.setattr(module, step, logout)
    options = {"create_clients": "yes"} if destination == "split" else {}
    assert general_submit(browser, page, review=False, destination=destination, **options).status_code == 403
    assert not audits(users) and not list(config.inventory_directory.iterdir())


@pytest.mark.parametrize("destination", ["split", "single"])
def test_repeat_checks_the_saved_revisions_even_if_another_writer_was_waiting(deployment, monkeypatch, destination):
    config, users, _, browser = deployment
    page = general_paste(browser, rows("East", "West"))
    release = dashboard_inventory.OperationLock.release
    name = "East" if destination == "split" else ""
    options = {"create_clients": "yes"} if name else {}

    def write_after_unlock(lock):
        release(lock)
        key = client_key(name) if name else "unassigned"
        data = managed_inventory.encode_records([Asset("later", "Example", "Widget", "1", client=name)])
        replace_bytes(config.inventory_directory / f"{key}.json", data)

    with monkeypatch.context() as patch:
        patch.setattr(dashboard_inventory.OperationLock, "release", write_after_unlock)
        assert general_submit(browser, page, review=False, destination=destination, **options).status_code == 303
    assert general_submit(browser, page, review=False, destination=destination, **options).status_code == 409
    assert len(audits(users)) == (2 if name else 1) and saved(config, name) == ["later"]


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


def test_duplicate_names_distinguish_a_named_client_from_blank(deployment):
    config, users, _, browser = deployment
    data = rows("No client", "", "West")
    duplicate = general_paste(browser, data.replace("asset-1", "ASSET-0"))
    assert "Client “No client” and No client" in text_of(duplicate.text)
    _write_profile_less_inventory(config, "No client", "asset-1")
    result = split(browser, general_paste(browser, data), create_clients="yes")
    error = text_of(result.text.split("Check this inventory")[1].split("Review this inventory")[0])
    assert result.status_code == 400 and "Row 3" in error and "Client “No client”" in error
    assert not audits(users) and not saved(config, "")


def test_add_all_to_no_client_identifies_conflicting_row_and_keeps_preview(deployment):
    config, users, _, browser = deployment
    assert general_submit(browser, general_paste(browser, rows(""))).status_code == 303
    page = general_paste(browser, rows("East", "West"))
    result = general_submit(browser, page, destination="single", review=False)
    assert result.status_code == 400 and "Row 2" in result.text and "already in No client" in result.text
    assert saved(config, "") == ["asset-0"] and len(audits(users)) == 1
    assert general_submit(browser, result, destination="single", mode="replace", review=False).status_code == 303
    assert saved(config, "") == ["asset-0", "asset-1"]


def test_interrupted_publication_cleans_up_only_its_own_temporary_files(deployment, monkeypatch):
    config, users, _, browser = deployment
    add(browser, "West")
    directory = config.inventory_directory
    other = directory / (".web-assets-" + "0" * 32 + ".tmp")
    replace_bytes(other, b"unrelated")
    page = general_paste(browser, rows("East", "West"))
    temporary = web_assets.temporary_bytes

    def interrupt(folder, data):
        path = temporary(folder, data)
        if len(list((directory / inventory_journal.MARKER).glob("*/.inventory-pending"))) == 2:
            raise OSError("stopped before the first replacement")
        return path

    with monkeypatch.context() as patch:
        patch.setattr(web_assets, "temporary_bytes", interrupt)
        assert split(browser, page, create_clients="yes").status_code == 503
    assert len(load_inventory(config.effective_inventory)) == len(audits(users)) == 2
    assert list(directory.rglob("*.tmp")) == [other] and other.read_bytes() == b"unrelated"


def test_validation_never_reports_a_mixture_of_two_lists_as_valid(deployment, monkeypatch, capsys):
    config, _, _, browser = deployment
    # The reader opens the receiving list first. A move before its second
    # read would make the asset disappear from both halves of the result.
    first, second = sorted(("East", "West"), key=client_key)
    _, path = _write_profile_less_inventory(config, first, "asset-0")
    _write_profile_less_inventory(config, second, "move")
    page = general_paste(browser, rows(first, first, second).replace("asset-1", "move"))
    read = managed_inventory.read_bytes
    results = []

    def move_after_first_read(file, *args, **kwargs):
        data = read(file, *args, **kwargs)
        if file == path and not results:
            monkeypatch.setattr(managed_inventory, "read_bytes", read)
            results.append(split(browser, page, mode="replace").status_code)
        return data

    monkeypatch.setattr(managed_inventory, "read_bytes", move_after_first_read)
    code = cli.main(["--config", str(config.config_path), "inventory", "validate"])
    assert results == [303]
    assert code == 2 and "changed" in capsys.readouterr().err
    assert saved(config, first) == ["asset-0", "move"] and saved(config, second) == ["asset-2"]
