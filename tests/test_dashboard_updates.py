"""Update permissions, request audit and escaped release status."""
from dataclasses import replace
import json
import os
import pytest

from cvebeacon import dashboard, dashboard_update, update_transaction, updater
from cvebeacon.private_storage import private_directory
from cvebeacon.config import UpdateConfig
from cvebeacon.errors import StateError
from cvebeacon.dashboard_config import check_document, dashboard_authority_changed
from test_dashboard_operations import PASSWORD, login, make_config, new_accounts, submit


@pytest.fixture
def updates(tmp_path, monkeypatch):
    config = replace(make_config(tmp_path), update=UpdateConfig(enabled=True))
    users = new_accounts(config)
    app = dashboard.create_app(config)
    monkeypatch.setattr(dashboard_update, "unsupported_reason", lambda: None)
    # The synthetic release checks in these tests start at 0.1.1.
    monkeypatch.setattr(dashboard_update, "version", lambda _: "0.1.0")
    return config, users, app.test_client()


@pytest.fixture
def feedback_updates(updates):
    return updates


def test_view_can_read_status_and_notes_are_escaped(updates):
    config, _, client = updates
    updater.atomic_json(config.watch.database.parent / updater.STATUS,
                        {"available": "0.1.1", "notes": "<!-- publishing checklist -->\n<script>alert(1)</script>", "last_check": "2026-01-01"})
    login(client, "viewer")
    page = client.get("/updates/")
    assert page.status_code == 200
    assert "0.1.1" in page.text and "&lt;script&gt;" in page.text
    assert "<script>alert" not in page.text and "Update now" not in page.text
    assert "publishing checklist" not in page.text
    assert submit(client, "/updates/request", version="0.1.1", confirm="0.1.1").status_code == 403
    assert submit(client, "/updates/check").status_code == 403
    assert not (config.watch.database.parent / updater.REQUEST).exists()


@pytest.mark.parametrize(
    ("reason", "expected"),
    [
        ("preflight-crontab-unreadable", "The crontab could not be read inside the update service."),
        ("preflight-unfinished-client-archive",
         "An unfinished client delete or restore must be finished with"),
        ("preflight-invalid-client-archive", "Ask an administrator to inspect client archive storage"),
        ("backup-database-busy", "A database stayed busy while the update backup was being created."),
    ],
)
def test_update_failure_distinguishes_diagnosis_from_installation(updates, reason, expected):
    config, _, client = updates
    updater.atomic_json(
        config.watch.database.parent / updater.STATUS,
        {"last_update": {"result": "refused", "version": "0.1.1", "time": updater.stamp(),
                         "reason": reason}},
    )
    login(client, "viewer")
    page = client.get("/updates/")
    assert expected in page.text
    if reason == "preflight-invalid-client-archive":
        assert "restore-client" not in page.text
    assert "Check the updater log for details." in page.text
    assert "Run <code>cvebeacon update apply</code> only when ready to install" in page.text
    assert "to see details" not in page.text


def test_every_update_reason_code_has_plain_language_text():
    assert updater.REASON_CODES <= set(dashboard_update.UPDATE_REASON_TEXT)


def test_admin_request_only_queues_version_and_audits(updates):
    config, users, client = updates
    updater.atomic_json(config.config_path.parent / updater.STATUS, {"available": "0.1.1"})
    login(client)
    assert submit(client, "/updates/request", version="0.1.1").status_code == 200
    result = submit(client, "/updates/request", version="0.1.1", confirm="0.1.1")
    assert result.status_code == 303
    payload = json.loads((config.watch.database.parent / updater.REQUEST).read_text())
    assert set(payload) == {"version", "user", "time"}
    assert payload["version"] == "0.1.1" and payload["user"] == "admin"
    assert updater.read_request(config.watch.database.parent / updater.REQUEST) == "0.1.1"
    assert any(entry.action == "update_request:0.1.1" for entry in users.audit_entries())


def test_update_check_is_attributed_to_the_administrator(updates, monkeypatch):
    config, users, client = updates
    login(client)
    monkeypatch.setattr(dashboard_update, "check", lambda *args: None)
    assert submit(client, "/updates/check").status_code == 303
    entry = users.audit_entries()[-1]
    assert entry.action == "update_check"
    assert entry.actor == "admin"


@pytest.mark.parametrize(
    ("check_result", "failure", "expected"),
    [
        ({"current": "0.1.0", "available": None}, None,
         "Checked just now. You have the latest release (0.1.0)."),
        ({"current": "0.1.0", "available": "0.1.1"}, None,
         "Version 0.1.1 is available."),
        (None, updater.UpdateError("release check unavailable"),
         "The release check failed. Try again later."),
    ],
)
def test_update_check_feedback_is_shown_on_updates_page(
    feedback_updates, monkeypatch, check_result, failure, expected
):
    _, _, client = feedback_updates
    login(client)

    def check(*args, **kwargs):
        if failure:
            raise failure
        return check_result

    monkeypatch.setattr(dashboard_update, "check", check)

    response = submit(client, "/updates/check")
    assert response.status_code == 303
    page = client.get("/updates/")
    assert expected in page.text


def test_disabled_update_check_does_not_use_cached_status_or_audit(
    tmp_path, monkeypatch
):
    config = replace(
        make_config(tmp_path), update=UpdateConfig(enabled=False)
    )
    users = new_accounts(config)
    app = dashboard.create_app(config)
    client = app.test_client()
    updater.atomic_json(
        config.watch.database.parent / updater.STATUS,
        {"current": "0.1.0", "available": "0.1.1", "last_check": "2026-11-24T00:00:00+00:00"},
    )

    def unexpected_check(*args, **kwargs):
        pytest.fail("a disabled release check must not call the updater")

    monkeypatch.setattr(dashboard_update, "check", unexpected_check)
    login(client)
    response = submit(client, "/updates/check")
    assert response.status_code == 303
    page = client.get("/updates/")
    assert "Release checks are turned off. An administrator can turn them on in the configuration." in page.text
    assert "Version 0.1.1 is available." not in page.text
    assert not any(entry.action == "update_check" for entry in users.audit_entries())


def test_request_needs_account_admin_and_valid_csrf(updates):
    config, _, client = updates
    login(client)
    assert client.post("/updates/request", data={"version": "0.1.1", "csrf": "0" * 64}).status_code == 400
    assert submit(client, "/updates/request", version="../../escape").status_code == 400
    assert not (config.watch.database.parent / updater.REQUEST).exists()


def test_shared_password_or_unauthenticated_dashboard_cannot_request(tmp_path):
    config = replace(make_config(tmp_path), update=UpdateConfig(enabled=True))
    client = dashboard.create_app(config).test_client()
    token = "a" * 64
    with client.session_transaction() as session:
        session["csrf"] = token
    assert client.post("/updates/request", data={"csrf": token, "version": "0.1.1"}).status_code == 403


def test_loopback_health_probe_needs_no_account_and_blocks_remote(updates):
    _, _, client = updates
    from importlib.metadata import version
    import os
    assert client.get("/healthz").json == {"status": "ok", "version": version("cvebeacon"), "pid": os.getpid()}
    assert client.get("/healthz", environ_base={"REMOTE_ADDR": "203.0.113.10"}).status_code == 403


def test_update_settings_are_preserved_by_existing_config_editor():
    check_document({"update": {"enabled": True, "repository": "NovaSecOps/CVEBeacon", "daily": False}})


def test_rollback_cannot_change_update_settings_without_admin(tmp_path):
    config = make_config(tmp_path)
    changed = replace(config, update=UpdateConfig(enabled=True))
    assert dashboard_authority_changed(changed, config, config)


def test_admin_revocation_after_request_guard_cannot_publish(updates, monkeypatch):
    config, users, client = updates
    updater.atomic_json(config.config_path.parent / updater.STATUS, {"available": "0.1.1"})
    login(client)
    original = dashboard_update.request_update
    def revoke_then_request(*args, **kwargs):
        proof = users.authenticate("admin", "Synthetic operations password 123")
        users.add("backup", password="Synthetic backup password 123", is_admin=True, authorization=proof)
        users.edit_user("admin", role="viewer", disabled=False, authorization=proof)
        return original(*args, **kwargs)
    monkeypatch.setattr(dashboard_update, "request_update", revoke_then_request)
    assert submit(client, "/updates/request", version="0.1.1").status_code == 200
    response = submit(client, "/updates/request", version="0.1.1", confirm="0.1.1")
    assert response.status_code == 400 and "Update request refused" in response.text
    assert "release service is not available" not in response.text
    assert not (config.watch.database.parent / updater.REQUEST).exists()


@pytest.mark.parametrize(("notes", "visible"), [
    ("before<!-- outer\n<!-- inner --> tail -->after", "beforeafter"),
    ("before<!-- outer\n--!>after", "beforeafter"),
    ("before<!-- outer\n<!-- unclosed", "before"),
    ("before<!-- multiline\ncomment -->after", "beforeafter"),
])
def test_release_notes_comment_scan(updates, monkeypatch, notes, visible):
    config, _, client = updates
    monkeypatch.setattr(dashboard_update, "read_status", lambda config: {"notes": notes + "<b>escaped</b>"})
    login(client, "viewer")
    page = client.get("/updates/")
    assert page.status_code == 200
    assert f'<pre class="break">{visible}' in page.text
    assert all(text not in page.text for text in ("outer", "inner", "tail --&gt;", "multiline", "<b>escaped"))
    if "after" in visible:
        assert "&lt;b&gt;escaped&lt;/b&gt;" in page.text


@pytest.mark.parametrize(("older", "latest", "expected"), [
    (("last_request", "busy", "lock-failed"), ("last_update", "updated", None), None),
    (("last_update", "refused", "probe-unhealthy"), ("last_request", "busy", "lock-failed"), "acquire the required locks"),
    (("last_request", "busy", "lock-failed"), ("last_attempt", "refused", "version-invalid"), "canonical release version"),
    (("last_request", "refused", "recovery-incomplete"), ("last_update", "rolled-back", "migrate-failed"), "state migration did not complete"),
])
def test_latest_attempt_controls_primary_callout(updates, monkeypatch, older, latest, expected):
    def attempt(row, time):
        _, result, reason = row
        return {"result": result, "reason": reason, "time": time}

    _, _, client = updates
    state = {older[0]: attempt(older, "2026-01-01T00:00:00+00:00"),
             latest[0]: attempt(latest, "2026-01-01T00:00:01+00:00")}
    monkeypatch.setattr(dashboard_update, "read_status", lambda config: state)
    login(client, "viewer")
    page = client.get("/updates/").text
    assert dashboard_update.UPDATE_REASON_TEXT[older[2]] not in page
    if expected is None:
        assert "The last update needs attention" not in page
    else:
        assert "The last update needs attention" in page
        assert expected in page.split("The last update needs attention", 1)[1]


@pytest.mark.parametrize("reason", [[], {"code": "check-network"}, "unknown-reason", None])
def test_malformed_reason_ignores_injected_text_and_preserves_legacy_result(updates, monkeypatch, reason):
    _, _, client = updates
    state = {"last_request": {"result": "refused", "reason": reason, "reason_text": "synthetic injected text"}}
    monkeypatch.setattr(dashboard_update, "read_status", lambda config: state)
    login(client, "viewer")
    page = client.get("/updates/")
    assert page.status_code == 200
    assert "Last request: refused" in page.text
    assert "synthetic injected text" not in page.text
    assert "The last update needs attention" not in page.text


@pytest.mark.parametrize("followup", ["recovery_reason", "finalization_reason"])
def test_incomplete_recovery_and_finalization_offer_recover_even_after_a_newer_request(updates, monkeypatch, followup):
    _, _, client = updates
    recovery = followup == "recovery_reason"
    state = {"last_update": {"time": "2026-01-01T00:00:00+00:00",
                              "result": "rollback-failed" if recovery else "updated",
                              followup: "probe-unhealthy" if recovery else "finalize-archive-failed"},
             "last_request": {"time": "2026-01-01T00:00:01+00:00", "result": "busy", "reason": "lock-failed"}}
    monkeypatch.setattr(dashboard_update, "read_status", lambda config: state)
    login(client, "viewer")
    page = client.get("/updates/").text
    assert "Run <code>cvebeacon update recover</code>" in page
    assert ("writes remain blocked" if recovery else "could not archive the completed transaction") in page


@pytest.mark.parametrize("bad_date", [False, True])
def test_recovery_uses_fixed_guidance_and_contains_out_of_range_dates(updates, bad_date):
    config, _, client = updates
    updater.atomic_json(config.config_path.parent / updater.STATUS, {"last_update": {
        "result": "updated", "version": "0.2.1",
        "time": "0001-01-01T00:00:00+01:00" if bad_date else "2026-01-01T00:00:00+00:00",
        "warning": "sample unrelated message", "recovery_reason": "probe-unhealthy"}})
    login(client, "viewer")
    page = client.get("/updates/")
    assert page.status_code == 200
    assert "Last update: updated" in page.text
    assert "The dashboard did not pass its health check after starting." in page.text
    assert "sample unrelated message" not in page.text
    assert ("2026-01-01 00:00 UTC" in page.text) is not bad_date


@pytest.mark.parametrize("role", ["viewer", "admin"])
@pytest.mark.parametrize("reason,expected", [
    ("update-busy", "Another update"), ("config-busy", "configuration change"), ("run-busy", "scan"),
    ("space-low", "876 MiB"), ("space-unknown", "estimate"), ("migrate-failed", "state migration"), ("release-exists", "already exists"),
    ("old-private-code", "could not complete"), (None, "could not complete"),
])
def test_safe_update_guidance_and_counts(updates, role, reason, expected):
    config, _, client = updates
    entry = {"result": "rolled-back" if reason == "migrate-failed" else "refused",
             "reason": reason, "storage": "snapshots", "needed_mib": 876, "free_mib": 123,
             "disk_full": reason == "migrate-failed", "snapshots": 3, "releases": 4, "error": "/private/path private-user raw error"}
    updater.atomic_json(config.config_path.parent / updater.STATUS, {"last_update": entry})
    login(client, role)
    page = client.get("/updates/").text
    assert expected in page and "Snapshots kept: 3" in page and "Release directories: 4" in page
    assert ("Administrator actions" in page) == (role == "admin")
    assert all(secret not in page for secret in ("/private/path", "private-user", "raw error", "old-private-code"))
    if reason == "space-low":
        assert "snapshots" in page and "123 MiB" in page
    if reason == "migrate-failed":
        assert page.count("The disk or quota was full. Free space first.") == 1
    if reason == "release-exists":
        assert "update recover only if no updater is running" in page


def test_update_space_fields_cannot_supply_display_text(updates):
    config, _, client = updates
    entry = {"result": "refused", "reason": "space-low", "storage": "/private/path",
             "free_mib": "private-user", "needed_mib": -1, "releases": "raw error", "snapshots": True}
    updater.atomic_json(config.config_path.parent / updater.STATUS, {"last_request": entry, "last_update": entry})
    login(client, "viewer")
    page = client.get("/updates/").text
    assert "Free space" in page
    assert all(secret not in page for secret in ("/private/path", "private-user", "raw error", "True MiB", "-1 MiB"))


@pytest.mark.parametrize("error,consumed", [(OSError, False), (OSError, True), (StateError, False)])
def test_uncertain_publication_tells_admin_to_check_before_retry(updates, monkeypatch, error, consumed):
    config, users, client = updates
    login(client)
    original = updater.atomic_json
    original(config.config_path.parent / updater.STATUS, {"available": "0.1.1"})

    def fail(*args, **kwargs):
        if consumed:
            original(*args, **kwargs)
            assert updater.consume_request(config.config_path) == "0.1.1"
        raise error("/private/path private-user raw error")

    monkeypatch.setattr(updater, "atomic_json", fail)
    assert submit(client, "/updates/request", version="0.1.1").status_code == 200
    response = submit(client, "/updates/request", version="0.1.1", confirm="0.1.1")
    assert response.status_code == 400
    assert "could not confirm" in response.text and "queued" in response.text and "before retrying" in response.text
    assert "wait for a result" in response.text.lower() and "updater log" in response.text
    assert "The release service is not available" not in response.text
    assert "/private/path" not in response.text and "raw error" not in response.text
    assert any(row.action == "update_request:0.1.1" for row in users.audit_entries())


@pytest.mark.parametrize("result", ["rolled-back", "updated"])
def test_full_finalization_never_recommends_another_apply(updates, result):
    config, _, client = updates
    entry = {"result": result, "finalization_reason": "finalize-archive-failed", "disk_full": True}
    updater.atomic_json(config.config_path.parent / updater.STATUS, {"last_update": entry})
    login(client, "viewer")
    page = client.get("/updates/").text
    assert "could not archive" in page and page.count("update recover") == 1 and "Free space first." in page
    assert "then retry" not in page and "update apply" not in page and "could not complete" not in page


def test_finalization_after_failed_migration_guides_recovery_only(updates):
    config, _, client = updates
    entry = {"result": "rolled-back", "reason": "migrate-failed", "finalization_reason": "finalize-timers-failed", "disk_full": True}
    updater.atomic_json(config.config_path.parent / updater.STATUS, {"last_update": entry})
    login(client, "viewer")
    page = client.get("/updates/").text
    assert "restart the timers" in page and "state migration" in page and "Free space first." in page
    assert "update recover" in page and "update apply" not in page


@pytest.mark.parametrize("entry", [
    {"result": "refused; administrator review required", "reason": "private-code"},
    {"result": "updated", "finalization_reason": "private-code", "warning": "private text"},
    {"result": "updated", "recovery_reason": "private-code"},
])
def test_unrecognized_failure_is_visible_without_details(updates, entry):
    config, _, client = updates
    updater.atomic_json(config.config_path.parent / updater.STATUS, {"last_update": entry})
    login(client, "viewer")
    page = client.get("/updates/").text
    assert "could not complete" in page and "private-code" not in page and "private text" not in page


@pytest.mark.parametrize("need,free", [(0, 0), (1, 9999), (3, 3), (True, 0)])
def test_inconsistent_shortage_uses_plain_advice(updates, need, free):
    config, _, client = updates
    entry = dict(result="refused", reason="space-low", storage="data", needed_mib=need, free_mib=free, disk_full=1)
    updater.atomic_json(config.config_path.parent / updater.STATUS, {"last_request": entry})
    login(client, "viewer")
    page = client.get("/updates/").text
    assert "Free space on" in page and "MiB" not in page and "Free space first." not in page


@pytest.mark.parametrize("request_only", [True, False])
def test_disk_hint_preserves_followup_guidance(updates, request_only):
    config, _, client = updates
    status = {"last_request": dict(result="refused", reason="migrate-failed", disk_full=True)}
    if not request_only:
        status["last_update"] = dict(result="rollback-failed", reason="migrate-failed",
                                     recovery_reason="probe-unhealthy", disk_full=True)
    updater.atomic_json(config.config_path.parent / updater.STATUS, status)
    login(client, "viewer")
    page = client.get("/updates/").text
    assert page.count("The disk or quota was full. Free space first.") == 1
    if request_only:
        assert "state migration" in page
    else:
        assert "health check" in page and "writes remain blocked" in page and page.count("update recover") == 1


def test_unknown_finalization_still_shows_legacy_warning(updates):
    config, _, client = updates
    entry = dict(result="rolled-back", reason="migrate-failed", finalization_reason="unknown", disk_full=True,
                 warning="update committed; run update recover to finish finalization")
    updater.atomic_json(config.config_path.parent / updater.STATUS, {"last_update": entry})
    login(client, "viewer")
    page = client.get("/updates/").text
    assert "finalization still needs to finish" in page and "update recover" in page and "Free space first." in page
    assert "update apply" not in page and "state migration" in page


def test_update_confirms_then_waits(updates):
    config, _, client = updates
    login(client)
    path, status = updater.control_paths(config.config_path)
    updater.atomic_json(status, {"available": "0.4.0"})
    preview = submit(client, "/updates/request", version="0.4.0")
    assert preview.status_code == 200 and "Confirm" in preview.text and "0.4.0" in preview.text
    assert not path.exists()
    assert submit(client, "/updates/request", version="0.4.0", confirm="0.4.0").status_code == 303
    page = client.get("/updates/").text
    assert "Update request for 0.4.0 is waiting" in page and "Update now" not in page


@pytest.mark.parametrize("damage", ["empty", "partial", "linked", "directory", "unreadable"])
def test_damaged_request_has_safe_instructions_and_stays_put(updates, damage, monkeypatch):
    config, users, client = updates
    login(client)
    path, status = updater.control_paths(config.config_path)
    updater.atomic_json(status, {"available": "0.5.0"})
    assert submit(client, "/updates/request", version="0.5.0").status_code == 200
    if damage == "directory":
        private_directory(path, owner_only=True)
    else:
        path.write_bytes(b"" if damage == "empty" else b'{"user":"private-user"')
        if damage == "linked":
            os.link(path, path.with_name("second"))
        if damage == "unreadable":
            read = updater.read_bounded

            def unavailable(file, limit):
                if file == path:
                    raise PermissionError("private-error")
                return read(file, limit)

            monkeypatch.setattr(updater, "read_bounded", unavailable)
    original = path.stat()
    page = client.get("/updates/").text
    assert "cannot read" in page and "update-request.json" in page
    assert "systemctl start cvebeacon-update.service" in page and "no updater is running" in page
    assert page.index("Starting the service can install a valid pending request") < page.index("systemctl start")
    assert "Request update" not in page and "private-user" not in page and "private-error" not in page
    response = submit(client, "/updates/request", version="0.5.0", confirm="0.5.0")
    assert "update-request.json" in (client.get(response.location) if response.status_code == 303 else response).text
    assert os.path.samestat(original, path.stat()) and path.stat().st_nlink == original.st_nlink
    assert not any(row.action.startswith("update_request:") for row in users.audit_entries())
    viewer = client.application.test_client()
    login(viewer, "viewer")
    assert "update-request.json" not in viewer.get("/updates/").text


def test_waiting_request_explains_retry_and_manual_upgrade_frees_next_version(updates, monkeypatch):
    config, users, client = updates
    login(client)
    path, status = updater.control_paths(config.config_path)
    updater.atomic_json(path, dict(version="0.5.0", user="admin", time=updater.stamp()), mode=0o600)
    original = path.read_bytes()
    updater.atomic_json(status, {"available": "0.5.1"})
    monkeypatch.setattr(dashboard_update, "version", lambda _: "0.4.0")
    page = client.get("/updates/").text
    assert "systemctl status cvebeacon-update.path" in page and "systemctl start cvebeacon-update.path" in page
    assert "Request update" not in page and "0.5.0 is waiting" in page
    assert "Check for updates" in page and "request that the available version is installed" not in page
    assert page.index("Starting the watcher can install a valid pending request") < page.index("systemctl start")
    monkeypatch.setattr(dashboard_update, "version", lambda _: "0.5.0")
    page = client.get("/updates/").text
    assert "Request update" in page and "is waiting" not in page and path.read_bytes() == original
    assert submit(client, "/updates/request", version="0.5.1").status_code == 200
    assert path.read_bytes() == original
    assert submit(client, "/updates/request", version="0.5.1", confirm="0.5.1").status_code == 303
    assert updater.read_request(path) == "0.5.1"
    assert sum(row.action == "update_request:0.5.1" for row in users.audit_entries()) == 1


def test_obsolete_request_cannot_be_removed(updates, monkeypatch):
    config, users, client = updates
    login(client)
    path, status = updater.control_paths(config.config_path)
    updater.atomic_json(path, dict(version="0.1.0", user="admin", time=updater.stamp()))
    updater.atomic_json(status, {"available": "0.5.0"})
    assert submit(client, "/updates/request", version="0.5.0").status_code == 200
    unlink = type(path).unlink

    def deny(file, *args, **kwargs):
        if file == path:
            raise PermissionError("private-error")
        return unlink(file, *args, **kwargs)

    monkeypatch.setattr(type(path), "unlink", deny)
    response = submit(client, "/updates/request", version="0.5.0", confirm="0.5.0")
    assert response.status_code == 303
    page = client.get(response.location).text
    assert "could not remove" in page and "update-request.json" in page and "permissions" in page
    assert "private-error" not in page and updater.read_request(path) == "0.1.0"
    assert not any(row.action.startswith("update_request:") for row in users.audit_entries())


@pytest.mark.parametrize("target", ["0.4.0", "0.5.0"])
def test_request_cannot_replace_waiting_file_with_non_newer_target(updates, target):
    config, users, _ = updates
    path, _ = updater.control_paths(config.config_path)
    updater.atomic_json(path, dict(version="0.3.0", user="admin", time=updater.stamp()))
    original = path.read_bytes()
    proof = users.authenticate("admin", PASSWORD)
    assert updater.request_update(config, target, proof, users, current="0.5.0") == "0.3.0"
    assert path.read_bytes() == original
    assert not any(row.action.startswith("update_request:") for row in users.audit_entries())


def test_stale_request_does_not_offer_the_installed_version(updates, monkeypatch):
    config, users, client = updates
    login(client)
    path, status = updater.control_paths(config.config_path)
    updater.atomic_json(path, dict(version="0.5.0", user="admin", time=updater.stamp()))
    updater.atomic_json(status, {"available": "0.5.0"})
    assert submit(client, "/updates/request", version="0.5.0").status_code == 200
    monkeypatch.setattr(dashboard_update, "version", lambda _: "0.5.0")
    page = client.get("/updates/").text
    assert "is waiting" not in page and "Request update" not in page
    assert submit(client, "/updates/request", version="0.5.0", confirm="0.5.0").status_code == 303
    assert "The available version changed" in client.get("/updates/").text
    assert updater.read_request(path) == "0.5.0"
    assert not any(row.action.startswith("update_request:") for row in users.audit_entries())


def test_pickup_during_stale_retry_keeps_claim_and_newer_request(updates, monkeypatch):
    config, _, client = updates
    login(client)
    path, status = updater.control_paths(config.config_path)
    claimed = path.with_name(".claimed-update-test")
    updater.atomic_json(path, dict(version="0.1.0", user="admin", time=updater.stamp()))
    updater.atomic_json(status, {"available": "0.5.0"})
    read = updater.read_request

    def pickup(file):
        waiting = read(file)
        if waiting == "0.1.0":
            path.rename(claimed)
            updater.atomic_json(path, dict(version="0.6.0", user="admin", time=updater.stamp()))
        return waiting

    monkeypatch.setattr(updater, "read_request", pickup)
    assert submit(client, "/updates/request", version="0.5.0").status_code == 200
    assert submit(client, "/updates/request", version="0.5.0", confirm="0.5.0").status_code == 303
    assert read(claimed) == "0.1.0" and read(path) == "0.6.0"


def test_confirmation_needs_review_in_this_session(updates):
    config, users, first = updates
    second = first.application.test_client()
    login(first)
    login(second)
    path, status = updater.control_paths(config.config_path)
    updater.atomic_json(status, {"available": "0.5.0"})
    assert submit(first, "/updates/request", version="0.5.0").status_code == 200
    response = submit(second, "/updates/request", version="0.5.0", confirm="0.5.0")
    assert response.status_code == 303
    page = second.get(response.location).text
    assert "in this session" in page and "review the version" in page and "confirm again" in page
    assert "This confirmation was not used" in page
    assert not path.exists() and not any(row.action.startswith("update_request:") for row in users.audit_entries())
    assert submit(first, "/updates/request", version="0.5.0", confirm="0.5.0").status_code == 303
    assert updater.read_request(path) == "0.5.0"


@pytest.mark.parametrize("entry", [{}, {"result": "updated", "finalization_reason": "finalize-timers-failed"},
                                   {"result": "rollback-failed", "recovery_reason": "recovery-incomplete"}])
def test_running_updater_only_recommends_recovery_if_stopped(updates, monkeypatch, entry):
    config, _, client = updates
    login(client)
    prefix = config.config_path.parent
    monkeypatch.setattr(update_transaction, "installation_prefix", lambda: prefix)
    updater.atomic_json(prefix / updater.STATUS, {"last_update": entry})
    (prefix / updater.JOURNAL).write_bytes(b"{}")
    page = client.get("/updates/").text
    assert "If the updater is running, wait" in page
    assert "Run <code>cvebeacon update recover</code> only if no updater is running" in page
    if not entry:
        assert "Update recovery needs attention" not in page


@pytest.mark.parametrize("waiting", [False, True])
def test_older_confirmation_cannot_replace_or_requeue_a_request(updates, waiting):
    config, users, first = updates
    second = first.application.test_client()
    login(first)
    login(second)
    path, status = updater.control_paths(config.config_path)
    updater.atomic_json(status, {"available": "0.4.1"})
    assert submit(first, "/updates/request", version="0.4.1").status_code == 200
    updater.atomic_json(status, {"available": "0.4.2"})
    if waiting:
        assert submit(second, "/updates/request", version="0.4.2").status_code == 200
        assert submit(second, "/updates/request", version="0.4.2", confirm="0.4.2").status_code == 303
        original = path.read_bytes()
    response = submit(first, "/updates/request", version="0.4.1", confirm="0.4.1")
    assert response.status_code == 303 and response.location == "/updates/"
    page = first.get(response.location).text
    assert "available version changed" in page.lower()
    if waiting:
        assert path.read_bytes() == original and "0.4.2 is waiting" in page
        assert updater.consume_request(config.config_path) == "0.4.2"
        assert submit(first, "/updates/request", version="0.4.1", confirm="0.4.1").status_code == 303
    assert not path.exists()
    assert not any(a.action == "update_request:0.4.1" for a in users.audit_entries())


@pytest.mark.parametrize("consumed", [False, True])
def test_double_confirmation_only_queues_and_audits_once(updates, consumed):
    config, users, client = updates
    login(client)
    path, status = updater.control_paths(config.config_path)
    updater.atomic_json(status, {"available": "0.4.1"})
    assert submit(client, "/updates/request", version="0.4.1").status_code == 200
    assert submit(client, "/updates/request", version="0.4.1", confirm="0.4.1").status_code == 303
    if consumed:
        assert updater.consume_request(config.config_path) == "0.4.1"
    assert submit(client, "/updates/request", version="0.4.1", confirm="0.4.1").status_code == 303
    page = client.get("/updates/").text
    assert "may have been sent" in page and "not sent" not in page
    assert sum(a.action == "update_request:0.4.1" for a in users.audit_entries()) == 1
    if consumed:
        assert not path.exists()
    assert submit(client, "/updates/request", version="0.4.1").status_code == 200
    assert submit(client, "/updates/request", version="0.4.1", confirm="0.4.1").status_code == 303
    assert sum(a.action == "update_request:0.4.1" for a in users.audit_entries()) == (2 if consumed else 1)
    assert updater.read_request(path) == "0.4.1"


def test_request_appearing_at_publication_wins(updates, monkeypatch):
    config, _, client = updates
    login(client)
    path, status = updater.control_paths(config.config_path)
    original = updater.atomic_json
    original(status, {"available": "0.4.1"})

    def competing(*args, **kwargs):
        original(path, dict(version="0.4.2", user="admin", time=updater.stamp()), mode=0o600)
        return original(*args, **kwargs)

    monkeypatch.setattr(updater, "atomic_json", competing)
    assert submit(client, "/updates/request", version="0.4.1").status_code == 200
    assert submit(client, "/updates/request", version="0.4.1", confirm="0.4.1").status_code == 303
    assert updater.read_request(path) == "0.4.2"
    assert "0.4.2 is waiting" in client.get("/updates/").text


@pytest.mark.parametrize("result", ["updated", "refused", None])
def test_journal_requires_recovery_even_without_main_result(updates, monkeypatch, result):
    config, _, client = updates
    prefix = config.config_path.parent
    monkeypatch.setattr(update_transaction, "installation_prefix", lambda: prefix)
    updater.atomic_json(prefix / updater.STATUS, {"available": "0.4.1"})
    if result:
        entry = dict(result=result, disk_full=True)
        if result == "refused":
            entry["reason"] = "migrate-failed"
        updater.atomic_json(prefix / updater.REQUEST_STATUS, entry)
    login(client)
    journal = prefix / updater.JOURNAL
    journal.write_bytes(b"private journal contents")
    page = client.get("/updates/").text
    assert page.count("cvebeacon update recover") == 1
    assert "Request update" not in page and "update apply" not in page and "private journal" not in page
    if result:
        assert updater.DISK_HINT in page
    journal.unlink()
    assert "Request update" in client.get("/updates/").text


@pytest.mark.parametrize("entry", [
    dict(result="rollback-failed", reason="migrate-failed", recovery_reason="recovery-incomplete"),
    dict(result="updated", finalization_reason="finalize-timers-failed"),
])
def test_saved_recovery_advice_does_not_hide_the_request(updates, monkeypatch, entry):
    config, _, client = updates
    prefix = config.config_path.parent
    monkeypatch.setattr(update_transaction, "installation_prefix", lambda: prefix)
    updater.atomic_json(prefix / updater.STATUS, {"available": "0.4.1", "last_update": entry})
    login(client)
    (prefix / updater.JOURNAL).write_bytes(b"{}")
    assert "Request update" not in client.get("/updates/").text
    # Recovery removed the journal but could not save its result.
    (prefix / updater.JOURNAL).unlink()
    assert "Request update" in client.get("/updates/").text


def test_newer_busy_request_keeps_timer_disk_advice(updates):
    config, _, client = updates
    updater.atomic_json(config.config_path.parent / updater.STATUS, {
        "last_update": dict(result="updated", time="2026-01-01T00:00:00+00:00", disk_full=True,
                            finalization_reason="finalize-timers-failed"),
        "last_request": dict(result="busy", time="2026-01-01T00:00:01+00:00", reason="update-busy"),
    })
    login(client)
    page = client.get("/updates/").text
    assert updater.DISK_HINT in page and "cvebeacon update recover" in page and "Another update" in page
