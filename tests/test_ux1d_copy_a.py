"""Plain-language copy for the monitoring and operations pages."""

from __future__ import annotations

import re
import sqlite3
from pathlib import Path

import pytest

from cvebeacon import __version__, dashboard, scheduling
from cvebeacon.locking import RunLock, run_lock_path
from cvebeacon.models import (
    Applicability,
    Asset,
    Finding,
    QueryResult,
    Vulnerability,
)
from cvebeacon.state import StateStore
from cvebeacon.watch.store import DELIVERY_MAX_ATTEMPTS
from cvebeacon.watch.users import BOOTSTRAP, UserStore
from watch_support import write_config

PASSWORD = "Synthetic copy pass password"

# Section 5.3: these technical words must stay inside a disclosure or code.
BANNED_OUTSIDE_DETAILS = (
    "SIGINT",
    "TOML",
    "cron",
    "watch notify",
    "cvebeacon users add",
    "[inventory]",
)
# Section 6: wording that must never imply a safer state than the data supports.
BANNED_WORDS = ("safe", "protected", "working", "healthy", "all set", "not affected")


class _Result:
    def __init__(self, returncode=0, stdout="", stderr=""):
        self.returncode = returncode
        self.stdout = stdout
        self.stderr = stderr


def fake_scheduler(text=""):
    def run(args, **kwargs):
        if args == ["crontab", "-l"]:
            return _Result(stdout=text)
        return _Result()

    return run


def visible(html: str) -> str:
    """Remove only the contents of the approved explain disclosures."""
    return re.sub(
        r'(<div\b(?=[^>]*\bclass=["\'][^"\']*\bexplain-body\b)[^>]*>).*?(</div>)',
        r"\1\2",
        html,
        flags=re.S | re.I,
    )


def assert_no_banned_technical_words(html: str) -> None:
    text = visible(html).casefold()
    for word in BANNED_OUTSIDE_DETAILS:
        assert word.casefold() not in text, word


def h1(html: str) -> str:
    match = re.search(r"<h1[^>]*>(.*?)</h1>", html, flags=re.S | re.I)
    assert match is not None
    return match.group(1).strip()


def login(client) -> None:
    page = client.get("/login")
    assert page.status_code == 200
    token = re.search(r'name="csrf" value="([^"]+)"', page.text)[1]
    response = client.post(
        "/login",
        data={"csrf": token, "username": "admin", "password": PASSWORD},
    )
    assert response.status_code == 303


def make_config(tmp_path, *, inventory: bool):
    config = write_config(
        tmp_path,
        sources=("nvd",),
        inventory=inventory,
    )
    if inventory:
        (tmp_path / "missing-inventory.csv").write_text(
            "asset_id,vendor,product,version\na,Acme,Widget,1\n",
            encoding="utf-8",
        )
    return config


@pytest.fixture
def signed_in(tmp_path):
    config = make_config(tmp_path, inventory=True)
    users = UserStore(config.watch.users_database)
    users.add("admin", password=PASSWORD, is_admin=True, authorization=BOOTSTRAP)
    app = dashboard.create_app(config)
    app.extensions["dashboard_schedule_runner"] = fake_scheduler()
    client = app.test_client()
    login(client)
    try:
        yield config, app, client
    finally:
        app.extensions["dashboard_jobs"].shutdown()


@pytest.fixture
def watch_only(tmp_path):
    config = make_config(tmp_path, inventory=False)
    app = dashboard.create_app(config)
    app.extensions["dashboard_schedule_runner"] = fake_scheduler()
    try:
        yield config, app, app.test_client()
    finally:
        app.extensions["dashboard_jobs"].shutdown()


def test_page_titles_match_navigation_labels(signed_in):
    _, _, client = signed_in
    for path, title in (
        ("/", "Home"),
        ("/watch", "Watch overview"),
        ("/watch/events", "Alerts"),
        ("/sources", "Sources"),
        ("/operations/", "Operations"),
        ("/operations/jobs", "Job history"),
    ):
        response = client.get(path)
        assert response.status_code == 200, path
        assert h1(response.text) == title, path


def test_banned_technical_words_stay_inside_disclosures(signed_in, tmp_path):
    config, app, client = signed_in
    job = app.extensions["dashboard_jobs"].store.create(
        "watch-refresh", "admin", ["cvebeacon", "watch", "refresh", "CVE-2026-0001"]
    )
    pages = (
        "/",
        "/watch",
        "/watch/events",
        "/sources",
        "/operations/",
        "/operations/jobs",
        f"/operations/jobs/{job.id}",
    )
    for path in pages:
        response = client.get(path)
        assert response.status_code == 200, path
        assert_no_banned_technical_words(response.text)


@pytest.mark.parametrize(
    "html",
    ("<code>cron</code>", "<pre>cron</pre>", "<details><code>cron</code></details>"),
)
def test_banned_technical_word_outside_explain_is_flagged(html):
    with pytest.raises(AssertionError, match="cron"):
        assert_no_banned_technical_words(html)


def test_home_uses_plain_names_for_changes_and_delivery(signed_in):
    config, _, client = signed_in
    store = StateStore(config.database_path)
    asset = Asset("a", "Acme", "Widget", "1")
    finding = Finding(
        asset,
        Vulnerability("CVE-2026-1234", summary="Example flaw"),
        Applicability.AFFECTED,
        "high",
        "Example evidence",
    )
    _, event_ids = store.record_scan(
        [QueryResult(asset, (finding,), ())], channels=("sink",)
    )
    store.mark_delivery("sink", event_ids, accepted=True)

    text = client.get("/").text
    assert "Assets with unknown coverage" in text
    assert "Assets with no recent scan result" not in text
    assert "Coverage unknown assets" not in text
    assert "Assets needing coverage review" in text
    assert "Assets to check" not in text
    assert "CISA KEV CVEs" in text
    assert "EU KEV CVEs" in text
    assert "Recent changes" in text
    assert "Recent material changes" not in text
    assert "New finding" in text
    assert " · new · " not in text
    assert "Accepted by the service" in text
    assert " · accepted:" not in text
    assert "<td>accepted</td>" not in text
    assert "Accepted means accepted" not in text
    assert "Accepted by the service does not confirm that a person received it." in text
    assert "Finished" in text
    assert " · completed" not in text


def test_home_inventory_notice_is_plain_language(watch_only):
    _, _, client = watch_only
    text = client.get("/").text
    copy = re.sub(r"<[^>]+>", "", text)
    assert "No inventory is set up yet." in text
    assert "Add a list on the Inventory page. Client is optional." in copy
    assert "Alerts about public flaws still work without an inventory." in text
    assert 'href="/inventory">Inventory page</a>' in text
    # The technical alternative is still available, but closed by default.
    assert "[inventory]" in text
    assert "[inventory]" not in visible(text)


def test_home_inventory_notice_keeps_the_application_url_prefix(watch_only):
    _, _, client = watch_only
    text = client.get("/", environ_overrides={"SCRIPT_NAME": "/monitor"}).text
    assert 'href="/monitor/inventory">Inventory page</a>' in text
    assert 'href="/inventory">Inventory page</a>' not in text


def test_operations_account_less_copy(watch_only, monkeypatch):
    # The fake scheduler output is cron output; read it as Linux on every runner.
    monkeypatch.setattr(scheduling.platform, "system", lambda: "Linux")
    _, _, client = watch_only
    response = client.get("/operations/")
    assert response.status_code == 200
    text = response.text
    assert "Operations need a user account" in text
    assert "Open the" in text and "setup page" in text
    assert "to create the first administrator." in text
    assert 'href="/bootstrap"' in text
    assert "cvebeacon users add" in text
    assert "cvebeacon users add" not in visible(text)
    assert "Not scheduled" in text


def test_watch_overview_alert_timing_and_operations_link(signed_in):
    _, _, client = signed_in
    text = client.get("/watch").text
    assert (
        "Alerts are queued when a rule matches. They go out the next time "
        "watch monitoring runs, or when you choose <strong>Deliver pending alerts</strong> "
        "on <a href=\"/operations/\">Operations</a>."
    ) in text
    assert 'href="/operations/">Operations</a>' in text


def test_watch_overview_backfill_copy(signed_in):
    config, _, client = signed_in
    from cvebeacon.watch.store import WatchStore

    watch_store = WatchStore(config.watch.database)
    watch_store.set_metadata(
        {
            "initial_mode": "backfill",
            "initial_window_start": "2026-10-27",
            "initialized_at": "2026-11-03T12:00:00+00:00",
            "initial_sync_completed_at": "2026-11-03T12:10:00+00:00",
            "initial_evaluated_at": "2026-11-03T12:11:00+00:00",
        }
    )
    text = client.get("/watch").text
    assert "First load" in text
    assert "Alerts for flaws in the window shown above" in text
    assert "Backfill</strong> sends alerts for flaws published in the window shown above." in text
    assert "last few days" not in text
    assert "backfill" in text
    assert '<summary>Technical details</summary>' in text
    assert '<dt>First load mode (stored value)</dt><dd>backfill</dd>' in text


def test_gave_up_is_counted_inside_failed(signed_in):
    config, _, client = signed_in
    from cvebeacon.watch.store import WatchStore

    watch_store = WatchStore(config.watch.database)
    watch_store.initialize()
    with watch_store.transaction() as db:
        cursor = db.execute(
            "INSERT INTO watch_event(rule,cve_id,kind,reasons_json,details_json,"
            "occurrence,initial,created_at) VALUES (?,?,?,?,?,?,0,?)",
            ("fixture", "CVE-2026-9999", "new", "[]", "{}", "fixture", "2026-11-03T12:00:00Z"),
        )
        db.execute(
            "INSERT INTO watch_delivery(event_id,channel,status,attempts,last_error,updated_at) "
            "VALUES (?, 'fixture', 'failed', ?, 'failure', '2026-11-03T12:00:00Z')",
            (cursor.lastrowid, DELIVERY_MAX_ATTEMPTS),
        )
    status = next(row for row in watch_store.delivery_status() if row.channel == "fixture")
    assert status.failed == 1 and status.given_up == 1
    text = client.get("/watch").text
    assert "Gave up is counted inside Failed." in text
    for label in ("Failed", "Gave up"):
        assert f'<td role="cell" class="num" data-label="{label}">1</td>' in text


def test_watch_overview_delivery_help(signed_in):
    _, _, client = signed_in
    text = client.get("/watch").text
    assert "Gave up" in text
    assert "Unsure" in text
    assert (
        "Unsure means the service may or may not have received the alert. "
        "Check the destination before sending again."
    ) in text


def test_watch_events_copy(signed_in):
    _, _, client = signed_in
    text = client.get("/watch/events").text
    assert h1(text) == "Alerts"
    assert "Type of alert" in text
    assert "From the first check" in text
    assert (
        "Raised during the first check after installation, not by a later change."
        in text
    )
    assert "<th scope=\"col\">Kind</th>" not in text


def test_sources_copy(signed_in):
    _, _, client = signed_in
    text = client.get("/sources").text
    assert h1(text) == "Sources"
    assert (
        "Public databases CVEBeacon reads, and whether the last read worked."
        in text
    )
    assert "cached observations" not in text.casefold()
    assert "catalogues" not in text.casefold()


def test_queued_job_cancel_copy(signed_in):
    _, app, client = signed_in
    store = app.extensions["dashboard_jobs"].store
    queued = store.create(
        "watch-refresh", "admin", ["cvebeacon", "watch", "refresh", "CVE-2026-0001"]
    )
    text = client.get(f"/operations/jobs/{queued.id}").text
    assert "Cancelling removes this queued job before it starts." in text
    assert 'data-confirm="Cancel this job? It will be removed before it starts."' in text
    assert "The job will be asked to stop." not in text
    assert "How cancellation works" not in text
    assert "SIGINT" not in text
    assert "Result</dt>" in text
    assert "Result code" not in text
    assert "Exit code" not in text


def test_running_job_cancellation_discloses_signal_and_cleanup(signed_in):
    _, app, client = signed_in
    store = app.extensions["dashboard_jobs"].store
    running = store.create(
        "watch-refresh", "admin", ["cvebeacon", "watch", "refresh", "CVE-2026-0001"]
    )
    assert store.mark_running(running.id)
    text = client.get(f"/operations/jobs/{running.id}").text
    assert (
        "Cancelling asks the job to stop and clean up. The result shows whether "
        "it finished cleanly."
    ) in text
    assert "SIGINT" in text
    assert "SIGINT" not in visible(text)
    assert 'data-confirm="Cancel this job? The job will be asked to stop."' in text


def test_job_result_codes_are_in_technical_details(signed_in):
    _, app, client = signed_in
    store = app.extensions["dashboard_jobs"].store
    failed = store.create("scan", "admin", ["cvebeacon", "scan"])
    store.finish(failed.id, "failed", exit_code=2, message="bad")
    detail = client.get(f"/operations/jobs/{failed.id}").text
    history = client.get("/operations/jobs").text
    for page in (detail, history):
        assert "Failed" in page
        assert "Validation or operational failure" in page
        assert "<summary>Technical details</summary>" in page
        assert "Result code: <code class=\"num\">2</code>" in page
        assert "Result code:" not in visible(page)
        assert re.search(r'<span class="num(?: nowrap)?">2</span>', visible(page)) is None


def test_job_page_alert_timing_copy(signed_in):
    _, app, client = signed_in
    job = app.extensions["dashboard_jobs"].store.create(
        "watch-refresh", "admin", ["cvebeacon", "watch", "refresh", "CVE-2026-0001"]
    )
    text = client.get(f"/operations/jobs/{job.id}").text
    assert "the next time watch monitoring runs" in text
    assert "when you choose <strong>Deliver pending alerts</strong> on Operations." in text


def test_operations_hides_raw_external_command_in_technical_details(signed_in):
    config, _, client = signed_in
    with RunLock(run_lock_path(config), command="watch run"):
        text = client.get("/operations/").text
    assert "Another task is running" in text
    assert "watch run" in text
    assert "watch run" not in visible(text)
    assert "<summary>Technical details</summary>" in text
    assert "Command: <code>watch run</code>" in text


def test_jobs_and_operations_tables_say_task(signed_in):
    _, app, client = signed_in
    app.extensions["dashboard_jobs"].store.create(
        "scan", "admin", ["cvebeacon", "scan"]
    )
    for path in ("/operations/", "/operations/jobs"):
        text = client.get(path).text
        assert '<th scope="col" role="columnheader">Task</th>' in text, path
        assert ">Operation</th>" not in text, path


def test_operations_shows_a_plain_schedule_summary(tmp_path, monkeypatch):
    monkeypatch.setattr(scheduling.platform, "system", lambda: "Linux")
    config = make_config(tmp_path, inventory=False)
    app = dashboard.create_app(config)
    plan = scheduling.make_plan(config.config_path, 4, command="watch")
    installed = "\n".join([scheduling.CRON_BEGIN, *scheduling._cron_lines(plan), scheduling.CRON_END])
    app.extensions["dashboard_schedule_runner"] = fake_scheduler(installed)
    client = app.test_client()
    try:
        response = client.get("/operations/")
        assert response.status_code == 200
        assert "Scheduled automatically" in response.text
        assert "cron" not in visible(response.text).casefold()
        assert "Not scheduled" not in response.text
    finally:
        app.extensions["dashboard_jobs"].shutdown()


def test_pages_do_not_use_overstated_wording(signed_in):
    _, app, client = signed_in
    job = app.extensions["dashboard_jobs"].store.create(
        "scan", "admin", ["cvebeacon", "scan"]
    )
    for path in (
        "/",
        "/watch",
        "/watch/events",
        "/sources",
        "/operations/",
        "/operations/jobs",
        f"/operations/jobs/{job.id}",
    ):
        text = visible(client.get(path).text).casefold()
        for word in BANNED_WORDS:
            assert not re.search(
                rf"\b{re.escape(word.casefold())}\b", text
            ), (path, word)


def test_footer_copy_is_plain_language(signed_in):
    _, _, client = signed_in
    text = client.get("/").text
    assert (
        "Data shows when it was last checked, not now. Scheduled and manual "
        "tasks run separately from this page."
    ) in text


def test_schedule_docs_describe_form_and_timer_limits():
    docs = Path(__file__).resolve().parents[1] / "docs"

    def flat(name):
        return " ".join((docs / name).read_text(encoding="utf-8").split())

    dashboard = flat("DASHBOARD.md")
    upgrading = flat("UPGRADING.md")
    user_guide = flat("USER_GUIDE.md")
    assert (
        "The **Both** command appears only on the **Install or update** form"
        in dashboard
    )
    assert "A monitoring timer's editor changes timing only." in dashboard
    assert "To start a scan from **Operations**, you need `run`." in dashboard
    assert "on the **Install or update** form" in upgrading
    assert (
        "when watch mode is enabled and managed inventory is on or an inventory "
        "source is configured"
    ) in upgrading
    assert "select **both** for a dashboard-managed schedule" not in upgrading
    assert "when the **Install or update** form is shown" in user_guide
    assert "the `run` permission" in user_guide


def test_inventory_recovery_docs_state_restore_requirements():
    docs = Path(__file__).resolve().parents[1] / "docs"

    def flat(name):
        return " ".join((docs / name).read_text(encoding="utf-8").split())

    assert (
        "Restoring needs a usable saved version and readable storage; if the "
        "storage cannot be read, ask an administrator."
    ) in flat("DASHBOARD.md")
    assert (
        "Restoring needs a usable saved version and readable storage; if the "
        "storage cannot be read or the page is not available, ask an administrator."
    ) in flat("USER_GUIDE.md")
    assert (
        "Restore an unreadable no-client list from `/inventory/unassigned`, or a "
        "client list from that client's page."
    ) in flat("USER_GUIDE.md")


def test_guides_explain_delivery_limits_and_optional_source_freshness():
    docs = Path(__file__).resolve().parents[1] / "docs"
    upgrading = " ".join((docs / "UPGRADING.md").read_text(encoding="utf-8").split())
    guide = " ".join((docs / "USER_GUIDE.md").read_text(encoding="utf-8").split())
    assert "32 delivery attempts" in upgrading
    assert "Repeat `cvebeacon-auto notify run` until `cvebeacon-auto notify status` shows nothing pending" in upgrading
    assert "Each scan replaces the previous VulnCheck and Shodan CVEDB answers" in guide


def test_upgrade_and_backup_docs_state_the_files_to_copy():
    docs = Path(__file__).resolve().parents[1] / "docs"

    def flat(name):
        return " ".join((docs / name).read_text(encoding="utf-8").split())

    upgrading = flat("UPGRADING.md")
    backup = flat("BACKUP.md")
    dashboard = flat("DASHBOARD.md")
    assert "Upgrading from 0.2.x to 0.3.0" in upgrading
    assert "Upgrading from 0.3.x to 0.4.0" in upgrading
    assert "the state and watch schemas are unchanged from 0.2.x" in upgrading
    assert "cvebeacon>=0.3.0,<0.4" in upgrading
    assert "Backup format version 2" in upgrading
    assert (
        "New backups include managed inventories, Web assets data and archived "
        "clients by default"
    ) in upgrading
    copies = upgrading.split("## Back up ", 1)[1].split("## Release signing key", 1)[0]
    assert "Back up first, including the inventory, Web assets and fingerprint files and folders that a backup does not contain." in copies
    assert "backup create --include-secrets" in copies
    assert "backup verify BACKUP_ID" in copies
    assert "managed data included" in copies
    common, omitted = copies.split("**0.3.x and earlier, or managed data omitted**")
    for item in (
        "configured inventory (`[inventory].path`)", "`inventories/*.web-sync`",
        "`web-fingerprints/`", "Web allowlist CA bundle",
        "custom snapshots with manifests, even inside managed folders",
    ):
        assert item in common
    extra, included = omitted.split("**Managed data included**")
    for item in (
        "only databases, configuration and selected secret files are in the backup",
        "copy the whole private `inventories/` directory beside the state database",
        "hidden files and history", "`web-inventory/` (saved Web snapshots)",
        "`web-assets/` (client allowlists and settings)",
    ):
        assert item in extra
    assert "the backup covers the managed folders" in included
    assert "Check that a backup shows managed data `included`. Format 2 alone does not prove it." in upgrading
    assert (
        "Before an upgrade, stop the scanner/dashboard and back up the state "
        "databases and the private `inventories/` directory."
    ) in dashboard
    assert (
        "Keep the inventory directory and its retained versions with the matching "
        "account database backup"
    ) in dashboard
    assert "Formats 2 and 3 can include the managed folders" in dashboard
    assert (
        "Always copy by hand the configured inventory file from `[inventory].path`, "
        "`web-fingerprints/`, any Web allowlist CA "
        "bundle, and custom snapshot files, wherever they are stored, including inside "
        "the managed folders."
    ) in dashboard
    assert "Check that a backup shows managed data `included`" in dashboard
    assert "Otherwise copy `inventories/`, `web-inventory/` and `web-assets/` by hand" in dashboard
    for sentence in (
        "`vulncheck_api_key_file` must name an existing, readable, owner-only file",
        "0.2.9 never creates that file. 0.3.0 reads it as the No client inventory",
        "Keep a verified copy of the pre-upgrade backup outside the data directory",
        "the installed 0.2.9 updater can rewrite backups stored inside it during a "
        "rollback",
        "Move the live inventory, Web assets and data folders aside",
        "Do not overlay them",
        "Restore the matching state, watch and account databases",
        "Automation also requires the matching Extensions package",
        "Earlier CVEBeacon versions cannot read version 2 backups and may remove them as expired",
    ):
        assert sentence in upgrading
    for sentence in (
        "managed data by default: managed inventory files",
        "the private `inventories/` directory",
        "`web-inventory/` snapshots",
        "`web-assets/` data",
        "the configured inventory file named by `[inventory].path`",
        "the `web-fingerprints/` directory beside the state database, if you use "
        "local Wappalyzer-format fingerprints",
        "any Web allowlist CA bundle file, wherever it is stored, including inside the "
        "managed folders",
        "custom snapshot files and their manifests, wherever they are stored, including "
        "inside `web-inventory/`",
        "Restore writes to the database paths recorded in the backup",
        "Restore with the configuration that names those same paths",
        "The `web-exposure/` directory holds informational host-exposure results",
        "It does not need to be copied for a complete backup",
        "do not copy or restore `restore-generation`",
    ):
        assert sentence in backup


def test_040_upgrade_setting_checks_come_before_downtime():
    docs = Path(__file__).resolve().parents[1] / "docs"
    upgrading = (docs / "UPGRADING.md").read_text(encoding="utf-8")
    section = upgrading.split("## Upgrading from 0.3.x to 0.4.0", 1)[1]
    preflight = " ".join(section.split("### Before the upgrade", 1)[0].split())
    for guidance in (
        "`inventories/.archive/`",
        "update `[inventory].path`",
        '`shodan_internetdb_enabled = "off"`',
        "`shodan_internetdb_enabled = false`",
        "exit 2",
    ):
        assert guidance in preflight


def test_release_notes_include_the_0100_operator_notes():
    root = Path(__file__).resolve().parents[1]
    notes = (root / ".github/release-notes.md").read_text(encoding="utf-8")
    assert "## What's new in 0.10.0" in notes
    backup = (root / "docs/BACKUP.md").read_text(encoding="utf-8")
    assert "CVEBeacon 0.8.0 or later" in backup.split("## What a backup contains")[0]
    for fact in (
        "Review 4000 inventory changes", "Off", "Auto", "Client progress", "Excel", "Home",
        "Findings", "update versions", "cannot be undone", "cron", "`current`",
        "`client_contacts`", "`[dashboard]`", "`false`", "0.9.0 or older",
        "docs/UPGRADING.md#upgrading-from-09x-to-0100",
        "docs/UPGRADING.md#upgrading-from-08x-to-090",
        "docs/UPGRADING.md#upgrading-from-07x-to-080", "docs/UPGRADING.md#upgrading-from-06x-to-070",
        "docs/UPGRADING.md#upgrading-from-05x-to-060",
        "docs/BACKUP.md", "docs/UPGRADING.md#upgrading-from-04x-to-050",
        "docs/UPGRADING.md#upgrading-from-03x-to-040", "docs/UPGRADING.md#upgrading-from-02x-to-030",
    ):
        assert fact in notes
    upgrading = (root / "docs/UPGRADING.md").read_text(encoding="utf-8")
    assert "| 0.9.x |" in upgrading.split("## Native updater")[0]
    target = " ".join(upgrading.split("## Upgrading from 0.9.x to 0.10.0")[1]
                      .split("## Upgrading from 0.8.x to 0.9.0")[0].split())
    for fact in (
        ">=0.10.0,<0.11", "Review 4000 inventory changes", "Off", "Auto", "Going back to 0.9.0",
        "`client_contacts`", "`[dashboard]`", "`client_contacts = false`", "cannot be undone", "cron", "`current`",
        "Incomplete comparisons:", "Shortened lists:", "Advisories", "source-status", "update versions",
    ):
        assert fact in target
    assert "| 0.8.x |" in upgrading.split("## Native updater")[0]
    release = " ".join(upgrading.split("## Upgrading from 0.8.x to 0.9.0")[1]
                       .split("## Upgrading from 0.7.x to 0.8.0")[0].split())
    for fact in (
        ">=0.9.0,<0.10", "Save rows under the clients named in the file", "Plain text for a ticket",
        "`inventory validate`", "`Note:`", "view.exploitation.sources", "view.kev.cisa", "view.kev.eu",
        "`added`", "`null`", "Listed in CISA or EU KEV", "Going back to 0.8.0",
        "`schedule.json`", "`*.web-sync`", "`cvebeacon --config CONFIG inventory validate`",
    ):
        assert fact in release
    assert "| 0.7.x |" in upgrading.split("## Native updater")[0]
    latest = " ".join(upgrading.split("## Upgrading from 0.7.x to 0.8.0")[1]
                      .split("## Upgrading from 0.6.x to 0.7.0")[0].split())
    for fact in (
        ">=0.8.0,<0.9", "`backup list`", "`backup import`", "`schedule status`", "cron",
        "systemd", "Windows", "Audit", "`users export`", "UTC", "Going back to 0.7.0",
        "uncompressed backup", "`--compress-state`", "format 3", "`schedule.json`", "`*.web-sync`",
    ):
        assert fact in latest
    assert "| 0.6.x |" in upgrading.split("## Native updater")[0]
    current = " ".join(upgrading.split("## Upgrading from 0.6.x to 0.7.0")[1]
                       .split("## Upgrading from 0.5.x to 0.6.0")[0].split())
    for fact in (
        ">=0.7.0,<0.8", "`watch status`", "Waiting", "Unsure", "Stored CVEs", "no request",
        "NVD", "`2`", "`3`", "`4`", "Unknown", "Could not check", "`--yes`", "Scan interrupted",
        "Going back to 0.6.0", "queued first summary", "`schedule.json`", "`*.web-sync`",
    ):
        assert fact in current
    previous = " ".join(upgrading.split("## Upgrading from 0.5.x to 0.6.0")[1]
                        .split("## Upgrading from 0.4.x to 0.5.0")[0].split())
    for fact in (
        ">=0.6.0,<0.7", "`run --if-due`", "`client-reports`", "Detections", "First stored in Watch",
        "Last successful scan", "Include older findings", "Nothing changed",
        "`paused_at`", "`schedule.json`", "`cvebeacon --config CONFIG schedule resume`", "cron", "Windows",
    ):
        assert fact in previous
    older = " ".join(upgrading.split("## Upgrading from 0.4.x to 0.5.0")[1]
                     .split("## Upgrading from 0.3.x to 0.4.0")[0].split())
    for fact in (
        "cvebeacon>=0.5.0,<0.6", "cvebeacon-extensions>=0.5.0,<0.6", "`dismiss_findings`",
        "`*.web-sync`", "Only administrators can dismiss", "code `4`", "`--reuse-archive ARCHIVE`",
        "after two successes", "sent again",
    ):
        assert fact in older
    section = " ".join(upgrading.split("## Upgrading from 0.3.x to 0.4.0")[1]
                       .split("## Upgrading from 0.2.x to 0.3.0")[0].split())
    for fact in (
        "cvebeacon>=0.4.0,<0.5", "cvebeacon-extensions>=0.4.0,<0.5", "cb_exposure_consent",
        "shodan_internetdb_enabled", "one new detection per client", "`web-exposure/`",
        "Web inventory sync state could not be read. No sync changes were made.",
        "0.3.0 does not honor the restore marker",
    ):
        assert fact in section
    rendered = (notes.replace("{{VERSION}}", "9.9.9")
                .replace("{{DATE}}", "2026-01-01")
                .replace("{{IMAGE_DIGEST}}", "sha256:0"))
    assert "{{" not in rendered


def test_direct_upgrade_with_the_026_release_list_limit():
    guide = (Path(__file__).resolve().parents[1] / "docs/UPGRADING.md").read_text(encoding="utf-8")
    older = guide.split("## Upgrading from 0.2.x to 0.3.0", 1)[1].split("\n## ", 1)[0]
    assert "release response exceeds the size limit" in older
    assert f"update apply --version {__version__}" in older
    assert "#manual-upgrades" in older


def test_legacy_updater_rollback_explains_how_to_recover_a_verified_copy():
    guide = (Path(__file__).resolve().parents[1] / "docs/UPGRADING.md").read_text(encoding="utf-8")
    older = guide.split("## Upgrading from 0.2.x to 0.3.0", 1)[1].split("\n## ", 1)[0]
    warning = older.split("Keep the [backup]", 1)[1].split("\n\n", 1)[0]
    assert "0.2.6" in warning and "0.2.9" in warning
    assert "backup file checksum differs" in warning
    assert "backup verify BACKUP_ID" in warning
    assert "migrate-failed" in older


def test_return_to_02x_restores_the_backup_and_managed_files_before_doctor():
    guide = (Path(__file__).resolve().parents[1] / "docs/UPGRADING.md").read_text(encoding="utf-8")
    assert "0.2.x and 0.3.0 have no top-level `--version`" in guide
    steps = guide.split("## Return to the previous release", 1)[1].split("\n## ", 1)[0]
    assert "#going-back-to-02x" in steps
    older = guide.split("### Going back to 0.2.x", 1)[1].split("\n## ", 1)[0]
    assert older.index("backup verify BACKUP_ID") < older.index("backup restore BACKUP_ID")
    for folder in ("inventories/", "web-assets/", "web-inventory/"):
        assert older.index("backup restore BACKUP_ID") < older.index(folder) < older.index("doctor")
    assert "users list" in older and "watch status" in older


def test_general_upgrade_steps_name_the_packaged_release():
    text = (Path(__file__).resolve().parents[1] / "docs/UPGRADING.md").read_text(encoding="utf-8")
    steps = text.split("## Native updater", 1)[1].split("\n## Upgrading from ", 1)[0]
    named = re.findall(r'(?:--version |==|release-|"available": "|"version": "|Expect `cvebeacon |and `cvebeacon )(\d+\.\d+\.\d+)', steps)
    assert len(named) >= 10 and set(named) == {__version__}
