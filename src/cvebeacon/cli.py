"""CVEBeacon command-line interface."""

from __future__ import annotations

import argparse
import getpass
import json
import logging
import os
import secrets
import signal
import sqlite3
import stat
import subprocess
import threading
import sys
import warnings
from contextlib import closing
from dataclasses import replace
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace

from . import __version__, scheduling
from .config import AppConfig, ConfigurationError, InventoryConfig, load_config
from .clients import (
    affected_clients_and_unassigned,
    format_affected_clients,
    inventory_note,
    unassigned_impacts_for,
)
from .engine import QueryEngine
from .errors import CVEBeaconError, InventoryValidationError, SchedulingError, SourceError
from .http import HttpClient
from .inventory import (
    PARTIAL_SNAPSHOT, EmptyInventoryError, configured_manifest_path, inspect_inventory, load_inventory,
    normalize_version, version_note,
)
from .identity import normalize_asset, identity_conflict
from .locking import OperationLock, RunInProgress, DASHBOARD_LOCK_CONFLICT_EXIT, dashboard_job_id, dashboard_scan_id
from .models import Applicability, Asset, HealthStatus
from .notifications import GraphMailNotifier, TeamsNotifier, alert_items, configured_channels, message_batches
from .reporting import write_json, write_xlsx
from .scheduling import default_command, describe, install, make_plan, remove, status
from .sources import CVEListSource, EPSSSource, KEVSource
from .sources.euvd import SEARCH_URL
from .sources.nvd import CVE_URL
from .optional_sources import lookup_failed
from .state import ASSET_WARNINGS, OPTIONAL_WARNINGS, STORED_FINDING_ERROR, AliasCollision, StateStore, scan_clock_warning

LOG = logging.getLogger("cvebeacon")


class _ArgumentParser(argparse.ArgumentParser):
    def error(self, message: str) -> None:
        if message.startswith("unrecognized arguments:"):
            message = "unrecognized arguments"
        super().error(message)


def _parser() -> argparse.ArgumentParser:
    parser = _ArgumentParser(prog="cvebeacon", description="Conservative vulnerability monitoring for component inventories")
    parser.add_argument("--version", action="version", version=f"cvebeacon {__version__}")
    parser.add_argument("--config", default="cvebeacon.toml", help="path to TOML configuration")
    parser.add_argument("--verbose", "--v", "--ve", "--ver", action="store_true")
    commands = parser.add_subparsers(dest="command", required=True)
    scan = commands.add_parser("scan", help="scan the configured inventory and commit monitoring state")
    scan.add_argument("--report", choices=("xlsx", "json"), help="write this scan's report, including dismissed findings")
    scan.add_argument("--partial-inventory", action="store_true",
                      help="record available observations and keep the last successful inventory scan")
    run_all = commands.add_parser("run", help="scan configured inventory, then run Watch if enabled")
    run_all.add_argument("--yes", action="store_true", help="skip the full-history confirmation")
    run_all.add_argument("--if-due", action="store_true", help="run only when the saved schedule is due")
    query = commands.add_parser(
        "query", help="check one component without an inventory or state changes",
        description="Check a product, package, PURL or CPE without an inventory. "
                    "Omit the version to check across versions. Results are not saved.",
    )
    for field in ("vendor", "product", "version", "ecosystem", "purl", "cpe", "repository", "commit"):
        query.add_argument("--" + field, default="")
    query.add_argument("--asset-id", default="manual-query")
    asset = commands.add_parser("asset", help="query one configured inventory asset")
    asset.add_argument("asset_id")
    inventory = commands.add_parser("inventory", help="inspect, validate or restore inventory input")
    inventory_sub = inventory.add_subparsers(dest="inventory_command", required=True)
    inspect = inventory_sub.add_parser("inspect"); inspect.add_argument("path", nargs="?")
    validate = inventory_sub.add_parser("validate"); validate.add_argument("path", nargs="?")
    validate.add_argument("--identities", action="store_true", help="show the selected identity path for each asset")
    inventory_sub.add_parser("archives", help="list client deletion archives")
    restore_client = inventory_sub.add_parser("restore-client", help="move an archived client's files back")
    restore_client.add_argument("archive")
    history = commands.add_parser("history", help="show material finding history")
    history.add_argument("--asset-id"); history.add_argument("--cve-id", "--advisory-id", dest="cve_id"); history.add_argument("--limit", type=int, default=100)
    reports = commands.add_parser("client-reports", help="write a ZIP of monthly client workbooks")
    reports.add_argument("--output-dir", required=True, type=Path)
    reports.add_argument("--month", metavar="YYYY-MM", help="finished month (default: last month in UTC)")
    export = commands.add_parser("export", help="run a current query and write a report without committing state")
    export.add_argument("--format", choices=("xlsx", "json"), default="xlsx",
                        help="report format for a fresh query, including dismissed findings")
    export.add_argument("--output")
    export_sub = export.add_subparsers(dest="export_command")
    stix = export_sub.add_parser("stix", help="export the latest successful scan as a STIX 2.1 bundle")
    stix.add_argument("--output", required=True, help="bundle JSON file to write")
    stix.add_argument("--client", help="only export findings for this client label")
    stix.add_argument("--include-clients", action="store_true", help="include client identity objects and labels")
    stix.add_argument("--since", help="only export findings first seen on or after this ISO date")
    notify = commands.add_parser("notify", help="test configured notification channels")
    notify_sub = notify.add_subparsers(dest="notify_command", required=True)
    notify_test = notify_sub.add_parser("test")
    notify_test.add_argument("--channel", choices=("teams", "email", "all"), default="all")
    doctor = commands.add_parser("doctor", help="validate configuration, inventory, and local state access")
    doctor.add_argument("--live", action="store_true", help="also test enabled public source connectivity")
    doctor.add_argument("--allow-watch-only", action="store_true", help="validate local watch state when no inventory is configured")
    doctor.add_argument("--local-state", action="store_true", help="validate local state without requiring notification environment variables")
    commands.add_parser("migrate", help="migrate and integrity-check local databases without network access")
    backup = commands.add_parser("backup", help="create, verify, download and restore local backups")
    backup_sub = backup.add_subparsers(dest="backup_command", required=True)
    backup_create = backup_sub.add_parser(
        "create", help="create a backup of state, configuration and managed data")
    backup_create.add_argument("--include-secrets", action="store_true", help="also copy referenced secret files")
    backup_create.add_argument("--compress-state", action="store_true",
                               help="compress scan history for this backup (requires CVEBeacon 0.6.0 or later)")
    backup_create.add_argument(
        "--no-managed", action="store_true",
        help="Leave out managed inventories, Web assets data and archived clients; "
             "a backup without managed data also counts for retention")
    backup_create.add_argument("--created-by", help="record who requested the backup")
    backup_sub.add_parser("list", help="list retained backups")
    backup_import = backup_sub.add_parser("import", help="copy a backup into the store using this configuration and its paths")
    backup_import.add_argument("folder", type=Path, help="private backup ID folder or unpacked dashboard download")
    backup_verify = backup_sub.add_parser("verify", help="check every file and manifest hash")
    backup_verify.add_argument("backup_id")
    backup_restore = backup_sub.add_parser("restore", help="restore databases, configuration, included keys and managed files")
    backup_restore.add_argument("backup_id")
    backup_restore.add_argument("--no-managed", action="store_true", help="restore only databases, configuration and included keys")
    backup_restore.add_argument("--yes", action="store_true", help="skip the confirmation prompt")
    backup_sub.add_parser("prune", help="apply backup retention while keeping the minimum")
    update = commands.add_parser("update", help="check or apply signed GitHub releases")
    update_sub = update.add_subparsers(dest="update_command", required=True)
    update_sub.add_parser("status", help="show the last recorded native update step without checking for releases")
    update_sub.add_parser("versions", help="list installed versions and space used")
    check_update = update_sub.add_parser("check")
    check_update.add_argument("--daily", action="store_true", help="check only when daily checks are enabled and due")
    guard_update = update_sub.add_parser("guard", help="refuse writer startup while update recovery is pending")
    guard_update.add_argument("--role", choices=("writer", "serve"), default="writer")
    apply_update = update_sub.add_parser("apply")
    target = apply_update.add_mutually_exclusive_group()
    target.add_argument("--version")
    target.add_argument("--from-request", action="store_true")
    for update_parser in (apply_update, update_sub.add_parser("adopt"), update_sub.add_parser("recover")):
        update_parser.add_argument("--policy", default="/etc/cvebeacon/update.toml")
    commands.add_parser("source-status", help="show source health from the most recent scan")
    web_detect = commands.add_parser("web-detect", help="observe a saved client web allowlist")
    web_detect.add_argument("client")
    web_detect.add_argument("--plan", action="store_true", help="show requests without sending them")
    web_detect.add_argument("--reuse-archive", metavar="ARCHIVE", help="confirm reuse of a removed client's name")
    web = commands.add_parser("web", help="manage saved web assets and host exposure")
    web_sub = web.add_subparsers(dest="web_command", required=True)
    exposure = web_sub.add_parser(
        "exposure-lookup", help="run one approved Shodan host lookup")
    exposure.add_argument("--client", required=True, metavar="LABEL")
    exposure.add_argument("--shodan-account", action="store_true",
                          help="use your Shodan account instead of InternetDB (separate consent required)")
    exposure.add_argument("--consent-at", help=argparse.SUPPRESS)
    exposure.add_argument("--actor", help="account to record in the audit log")
    serve = commands.add_parser("serve", help="serve the monitoring dashboard")
    serve.add_argument("--host", default="127.0.0.1")
    serve.add_argument("--port", type=int, default=8787)
    serve.add_argument("--allow-unauthenticated-remote", action="store_true", help="acknowledge remote access without built-in authentication")
    dashboard = commands.add_parser("dashboard", help="dashboard security helpers")
    dashboard.add_subparsers(dest="dashboard_command", required=True).add_parser("hash-password", help="prompt privately and emit a password hash")
    setup = commands.add_parser("setup", help="write a validated configuration interactively")
    setup.add_argument("--config", dest="setup_config", help="path to write the configuration")
    setup.add_argument("--force", action="store_true", help="overwrite an existing configuration after backing it up")
    schedule = commands.add_parser("schedule", help="manage the native recurring scan or watch")
    schedule_sub = schedule.add_subparsers(dest="schedule_command", required=True)
    add = schedule_sub.add_parser("install"); add.add_argument("--every", "--hours", dest="every"); add.add_argument("--times", help="comma-separated local times such as 07:00,19:00"); add.add_argument("--command", dest="schedule_target", choices=("scan", "watch", "both"), help="what the schedule runs"); add.add_argument("--platform", choices=("auto", "windows", "linux"), default="auto"); add.add_argument("--run-logged-out", action="store_true", help="Windows: run whether the account is logged on (stored password)"); add.add_argument("--account", help="Windows: account for the stored-password task; requires --run-logged-out"); add.add_argument("--password-stdin", action="store_true", help="read the Windows account password from one stdin line"); add.add_argument("--dry-run", action="store_true"); add.add_argument("--yes", action="store_true")
    schedule_status = schedule_sub.add_parser("status"); schedule_status.add_argument("--platform", choices=("auto", "windows", "linux"), default="auto")
    for action in ("pause", "resume"):
        change = schedule_sub.add_parser(action)
        change.add_argument("--platform", choices=("auto", "windows", "linux"), default="auto")
        change.add_argument("--yes", action="store_true")
        change.add_argument("--dry-run", action="store_true")
    delete = schedule_sub.add_parser("remove"); delete.add_argument("--platform", choices=("auto", "windows", "linux"), default="auto"); delete.add_argument("--yes", action="store_true")
    timer_control = schedule_sub.add_parser("timer-control", help="enable or inspect dashboard control of a systemd timer")
    timer_control.add_argument("action", choices=("enable", "disable", "status"))
    timer_control.add_argument("--data-dir", help="administrator-approved data directory for enable")
    watch = commands.add_parser("watch", help="keep a local database of recently changed CVEs")
    watch_sub = watch.add_subparsers(dest="watch_command", required=True)
    watch_refresh = watch_sub.add_parser("refresh", help="fetch or refresh exactly one CVE and evaluate its rules")
    watch_refresh.add_argument("cve_id")
    watch_sync = watch_sub.add_parser("sync", help="refresh the watch database from public sources")
    watch_sync.add_argument("--cve-list-initial", choices=("baseline", "backfill", "full"), help="explicitly restart CVE List initialization; history requires confirmation")
    watch_sync.add_argument("--yes", action="store_true", help="skip the full-history confirmation")
    watch_statement = watch_sub.add_parser("statement", help="render one stored CVE from a statement template")
    watch_statement.add_argument("cve_id")
    watch_statement.add_argument(
        "--template",
        help="template path (.md, .txt or .docx); default is the built-in Markdown template",
    )
    watch_statement.add_argument("--out", required=True, help="output file")
    watch_statement.add_argument(
        "--force", action="store_true", help="overwrite an existing output file"
    )
    watch_run = watch_sub.add_parser("run", help="refresh the watch database, evaluate rules and deliver alerts")
    watch_run.add_argument("--cve-list-initial", choices=("baseline", "backfill", "full"), help="explicitly restart CVE List initialization; history requires confirmation")
    watch_run.add_argument("--yes", action="store_true", help="skip the full-history confirmation")
    watch_notify = watch_sub.add_parser("notify", help="deliver pending watch alerts")
    watch_notify.add_argument("--channel", help="only deliver through this channel")
    watch_notify.add_argument(
        "--retry-ambiguous",
        action="store_true",
        help="also resend deliveries whose outcome is unknown",
    )
    watch_notify.add_argument(
        "--retry-failed",
        action="store_true",
        help="also retry failed deliveries and reset their attempt count",
    )
    notify_sub = watch_notify.add_subparsers(dest="notify_command")
    notify_test = notify_sub.add_parser("test", help="check Jira access or send one labelled test message")
    notify_test.add_argument("channel")
    watch_sub.add_parser("status", help="show watch database cursors and counts")
    watch_events = watch_sub.add_parser("events", help="list stored watch alert events")
    watch_events.add_argument("--limit", type=int, default=50)
    watch_events.add_argument("--rule")
    watch_events.add_argument("--pending", action="store_true", help="only events with pending deliveries")
    watch_report = watch_sub.add_parser("report", help="mark a CVE as reported to clients")
    watch_report.add_argument("cve_id")
    watch_report.add_argument("--by", help="who reported it; defaults to the OS login name")
    watch_report.add_argument("--user", help="CVEBeacon username for authenticated mode")
    watch_report.add_argument("--note", help="optional single-line note")
    watch_report.add_argument("--force", action="store_true", help="append another mark and notification")
    watch_unreport = watch_sub.add_parser("unreport", help="withdraw a CVE report mark")
    watch_unreport.add_argument("cve_id")
    watch_unreport.add_argument("--by", help="who withdrew it; defaults to the OS login name")
    watch_unreport.add_argument("--user", help="CVEBeacon username for authenticated mode")
    watch_unreport.add_argument("--note", help="optional single-line note")
    watch_reported = watch_sub.add_parser("reported", help="list CVEs marked as reported to clients")
    watch_reported.add_argument("--all", action="store_true", dest="all_history", help="print the full audit trail")
    watch_reported.add_argument("--verify", action="store_true", help="verify the report audit chain")
    watch_reported.add_argument(
        "--format",
        choices=("text", "csv", "json"),
        default="text",
        help="export format for --all",
    )
    watch_evaluate = watch_sub.add_parser("evaluate", help="re-evaluate stored CVEs against the current rules (creates events; deliver with watch notify or watch run)")
    watch_evaluate.add_argument("--all", action="store_true", required=True, dest="all_cves", help="evaluate every stored CVE")
    watch_evaluate.add_argument("--yes", action="store_true", help="skip the confirmation")
    watch_rules = watch_sub.add_parser("rules", help="inspect watch rules")
    watch_rules_sub = watch_rules.add_subparsers(dest="watch_rules_command", required=True)
    watch_rules_sub.add_parser("check", help="validate rules and print their conditions")
    users = commands.add_parser("users", help="manage CVEBeacon user accounts")
    users_sub = users.add_subparsers(dest="users_command", required=True)
    users_add = users_sub.add_parser("add", help="register a CVEBeacon user")
    users_add.add_argument("username")
    users_add.add_argument("--name", help="display name")
    users_add.add_argument("--email", help="optional email address")
    users_add.add_argument("--admin", action="store_true", help="mark the account as an administrator")
    users_add.add_argument("--no-password", action="store_true", help="register a name for registered mode only")
    users_add.add_argument("--admin-user", help="administrator username for authenticated mode")
    users_passwd = users_sub.add_parser("passwd", help="set a user's password")
    users_passwd.add_argument("username")
    users_passwd.add_argument("--admin-user", help="administrator username; omit to change your own password")
    users_disable = users_sub.add_parser("disable", help="disable a user")
    users_disable.add_argument("username")
    users_disable.add_argument("--admin-user", help="administrator username for authenticated mode")
    users_enable = users_sub.add_parser("enable", help="enable a user")
    users_enable.add_argument("username")
    users_enable.add_argument("--admin-user", help="administrator username for authenticated mode")
    users_unlock = users_sub.add_parser("unlock", help="clear a user's failed-login lockout")
    users_unlock.add_argument("username")
    users_unlock.add_argument("--admin-user", help="administrator username for authenticated mode")
    users_sub.add_parser("list", help="list users without password material")
    users_sub.add_parser("verify", help="verify the user-admin audit chain")
    audit = users_sub.add_parser("export", help="export account activity for whole UTC days")
    audit.add_argument("--from", dest="start", required=True, help="first UTC day (YYYY-MM-DD)")
    audit.add_argument("--to", required=True, help="last UTC day (YYYY-MM-DD), inclusive")
    audit.add_argument("--format", required=True, choices=("csv", "json"))
    audit.add_argument("--output", required=True, type=Path, help="new private file")
    return parser


def _notify_pending(config: AppConfig, store: StateStore, http: HttpClient, channel: str) -> int:
    rows = store.pending_events(channel)
    if not rows: return 0
    items = alert_items(rows, vulncheck=config.vulncheck_active(), cvedb=config.cvedb_active())
    delivered = 0
    for batch in message_batches(items, channel):
        ids = [identifier for item in batch for identifier in item.event_ids]
        try:
            if channel == "teams":
                TeamsNotifier(http, config.secret(config.teams.webhook_env, required=True) or "").send(batch)
            else:
                GraphMailNotifier(
                    http,
                    tenant_id=config.secret(config.email.tenant_id_env, required=True) or "",
                    client_id=config.secret(config.email.client_id_env, required=True) or "",
                    client_secret=config.secret(config.email.client_secret_env, required=True) or "",
                    sender=config.email.sender, recipients=config.email.recipients,
                ).send(batch)
        except CVEBeaconError as exc:
            store.mark_delivery(channel, ids, accepted=False, error=str(exc)[:500])
            raise
        store.mark_delivery(channel, ids, accepted=True)
        delivered += len(ids)
    return delivered


def _print_sync_report(report) -> None:
    if report.baseline:
        from .watch.sync import BASELINE_MESSAGE

        print(BASELINE_MESSAGE)
    for summary in report.summaries:
        line = (
            f"{summary.source}: {summary.requests} request(s), "
            f"{summary.records} record(s), {summary.new} new, "
            f"{summary.changed} changed"
        )
        if summary.ignored:
            line += f", {summary.ignored} score(s) ignored"
        if summary.lookup_failures:
            line += f", {summary.lookup_failures} lookup(s) failed"
        if summary.throttled:
            line += (
                f", throttled {summary.throttled}x, waited "
                f"{summary.throttle_wait:.0f}s"
            )
        if summary.error:
            line += f"; failed: {summary.error}"
        print(line)


def _print_evaluation(result) -> None:
    if result.by_kind:
        counts = ", ".join(f"{kind} {count}" for kind, count in result.by_kind)
        print(f"events: {result.events} new ({counts})")
    else:
        print(f"events: {result.events} new")


def _run_users(args, config: AppConfig) -> int:
    from . import passwords, restore_marker

    def ask(read, *options, **choices):
        # A restore can start while a person is typing.
        value = read(*options, **choices)
        if message := restore_marker.warning(config):
            raise CVEBeaconError(message)
        return value

    from .watch.users import (
        BOOTSTRAP,
        UserStore,
        audit_name,
        validate_display_name,
        validate_email,
        validate_username,
    )

    store = UserStore(config.watch.users_database)
    authenticated = config.watch.reporting_identity == "authenticated"

    def admin_login(name: str):
        password = ask(passwords.read_password, f"Admin password for {audit_name(name)}: ")
        proof = store.authenticate(name, password)
        if proof is None or not proof.user.is_admin:
            raise CVEBeaconError("administrator login required")
        return proof

    def require_admin():
        admin_user = getattr(args, "admin_user", None)
        if not authenticated:
            if admin_user is not None:
                raise CVEBeaconError(
                    "--admin-user is only available when "
                    "watch.reporting.identity = authenticated"
                )
            return None
        if admin_user is None:
            raise CVEBeaconError(
                "administrator login required; use --admin-user"
            )
        return admin_login(admin_user)

    command = args.users_command
    if command == "list":
        from .restore_marker import present
        users = store.users(readonly=present(config.database_path.parent))
        if not users:
            print("no CVEBeacon users")
            return 0
        current = datetime.now(timezone.utc)
        for user in users:
            if user.disabled:
                status = "disabled"
            else:
                status = "enabled"
            if user.locked_until:
                try:
                    locked = datetime.fromisoformat(str(user.locked_until))
                    if locked.tzinfo is None:
                        locked = locked.replace(tzinfo=timezone.utc)
                    if locked.astimezone(timezone.utc) > current:
                        status = "locked"
                except ValueError:
                    status = "locked"
            print(
                "  ".join(
                    (
                        user.username,
                        user.display_name or "-",
                        user.email or "-",
                        "admin" if user.is_admin else "member",
                        status,
                    )
                )
            )
        return 0
    if command == "export":
        from .audit_export import export_audit
        try:
            export_audit(store, args.start, args.to, args.format, path=args.output)
        except FileExistsError:
            raise CVEBeaconError("The audit file already exists. Choose a new name.") from None
        except (OSError, sqlite3.Error):
            raise CVEBeaconError("Cannot export the audit. Check the database and output directory.") from None
        print(f"Audit saved to {args.output}. Keep it private.")
        return 0
    if command == "verify":
        broken = store.verify_audit()
        if broken is not None:
            detail = "an unreadable row" if broken == -1 else f"row {broken}"
            raise CVEBeaconError(
                f"user audit trail is broken at {detail}"
            )
        print(
            f"user-admin audit log verified: {store.audit_count()} row(s)"
        )
        return 0
    if command == "add":
        username = validate_username(args.username)
        display = validate_display_name(args.name)
        email = validate_email(args.email)
        if authenticated and args.no_password:
            raise CVEBeaconError(
                "--no-password is not available when "
                "watch.reporting.identity = authenticated"
            )
        authorization = None
        if authenticated:
            if args.admin_user is not None:
                authorization = admin_login(args.admin_user)
            elif args.admin:
                authorization = BOOTSTRAP
            else:
                raise CVEBeaconError(
                    "administrator login required; use --admin-user"
                )
        elif getattr(args, "admin_user", None) is not None:
            raise CVEBeaconError(
                "--admin-user is only available when "
                "watch.reporting.identity = authenticated"
            )
        if store.find(username) is not None or (
            email is not None and store.resolve(email) is not None
        ):
            raise CVEBeaconError("username or email is already registered")
        password = None
        if not args.no_password:
            password = ask(
                passwords.read_new_password,
                f"Password for {username} (12–1024 characters): ",
                forbidden=(username, email),
            )
        user = store.add(
            username,
            password=password,
            display_name=display,
            email=email,
            is_admin=args.admin,
            authorization=authorization,
        )
        print(f"added {user.username}")
        return 0
    if command == "passwd":
        authorization = None
        if authenticated and args.admin_user is not None:
            authorization = admin_login(args.admin_user)
        elif authenticated:
            user = store.find(args.username)
            if user is None:
                raise CVEBeaconError("user not found")
            current = ask(
                passwords.read_password,
                f"Current password for {audit_name(user.username)}: "
            )
            proof = store.authenticate(user.username, current)
            if proof is None:
                raise CVEBeaconError("invalid username or password")
            authorization = proof
        else:
            if getattr(args, "admin_user", None) is not None:
                raise CVEBeaconError(
                    "--admin-user is only available when "
                    "watch.reporting.identity = authenticated"
                )
        user = store.find(args.username)
        if user is None:
            raise CVEBeaconError("user not found")
        password = ask(
            passwords.read_new_password,
            f"New password for {user.username} (12–1024 characters): ",
            forbidden=(user.username, user.email),
        )
        store.set_password(
            user.username, password, authorization=authorization
        )
        print(f"password changed for {user.username}")
        return 0
    if command == "disable":
        authorization = require_admin()
        user = store.disable(args.username, authorization=authorization)
        print(f"disabled {user.username}")
        return 0
    if command == "enable":
        authorization = require_admin()
        user = store.enable(args.username, authorization=authorization)
        print(f"enabled {user.username}")
        return 0
    if command == "unlock":
        authorization = require_admin()
        user = store.unlock(args.username, authorization=authorization)
        print(f"unlocked {user.username}")
        return 0
    raise CVEBeaconError("unsupported users command")


def _event_line(row, rule_name: str | None = None, reported=None, clients=None) -> str:
    from .watch.messages import date_phrase

    try:
        stamp = datetime.fromisoformat(row.created_at).astimezone(timezone.utc).strftime(
            "%Y-%m-%d %H:%MZ"
        )
    except ValueError:
        stamp = row.created_at
    reasons = "; ".join(row.reasons)
    line = f"{stamp}  {rule_name or row.rule}  {row.cve_id}  {row.kind}"
    if reasons:
        line += f"  {reasons}"
    line += f"  {date_phrase(row.published, row.first_seen)}"
    affected = format_affected_clients(
        (clients or {}).get(row.cve_id.strip().upper(), ()),
        language="en",
        limit=10,
    )
    if affected:
        line += f"  {affected}"
    if reported is not None:
        from .watch.reported import format_reported

        line += f"  {format_reported(reported)}"
    return line


def _require_watch(config: AppConfig) -> None:
    if not config.watch.enabled:
        raise CVEBeaconError("watch mode is disabled; set [watch] enabled = true")


def _password_prompt(username: str) -> str:
    from .passwords import read_password
    from .watch.users import audit_name

    return read_password(f"Password for {audit_name(username)}: ")


_REPORT_EXPORT_FIELDS = (
    "id",
    "cve_id",
    "action",
    "by",
    "user_id",
    "username",
    "identity_mode",
    "os_account",
    "host",
    "at",
    "note",
    "chain",
    "chain_version",
    "legacy",
)


def _report_export_record(entry) -> dict[str, object]:
    return {
        "id": entry.id,
        "cve_id": entry.cve_id,
        "action": entry.action,
        "by": entry.by,
        "user_id": entry.user_id,
        "username": entry.username,
        "identity_mode": entry.identity_mode,
        "os_account": entry.os_account,
        "host": entry.host,
        "at": entry.at,
        "note": entry.note,
        "chain": entry.chain,
        "chain_version": entry.chain_version,
        "legacy": entry.legacy,
    }


def _csv_cell(value: object) -> object:
    if value is None:
        return ""
    text = str(value)
    if text[:1] in {"=", "+", "-", "@", "\t", "\r"}:
        return "'" + text
    return text


def _run_watch(args, config: AppConfig) -> int:
    import csv

    from .watch.delivery import deliver_pending, delivery_label, send_test
    from .watch.reported import (
        format_timestamp,
        identity_label,
        normalize_cve_id,
    )
    from .watch.reporting import ReportService
    from .watch.rules import describe_condition
    from .watch.statements import write_statement
    from .watch.store import WatchStore
    from .watch.sync import sync_watch, watch_status

    if args.watch_command == "status":
        print(watch_status(config.watch))
        return 0
    if args.watch_command == "rules":
        if not config.watch.rules:
            print("no watch rules configured")
        for rule in config.watch.rules:
            suffix = "" if rule.enabled else " [disabled]"
            print(f"{rule.name}: {describe_condition(rule.condition)}{suffix}")
        return 0
    _require_watch(config)
    store = WatchStore(config.watch.database)
    reporting = ReportService(
        store,
        config.watch.users_database,
        config.watch.reporting_identity,
    )

    def notify_channels() -> tuple[str, ...]:
        return tuple(
            channel.name
            for channel in config.watch.channels
            if channel.enabled and channel.notify_reported
        )

    if args.watch_command == "report":
        outcome = reporting.report_cve(
            args.cve_id,
            by=args.by,
            user=getattr(args, "user", None),
            password_prompt=_password_prompt,
            note=args.note,
            force=args.force,
            notify_channels=notify_channels(),
        )
        entry = outcome.entry
        if not outcome.changed:
            print(
                f"{entry.cve_id} is already reported to clients by "
                f"{identity_label(entry.by, entry.username)} "
                f"at {format_timestamp(entry.at)}"
            )
            _print_notice_hint(
                store.notice_deliveries().get(("report", entry.id), ())
            )
            return 0
        print(
            f"{entry.cve_id}  reported to clients by "
            f"{identity_label(entry.by, entry.username)} "
            f"at {format_timestamp(entry.at)}"
        )
        return _deliver_report_notice(config, store, outcome)
    if args.watch_command == "unreport":
        identifier = normalize_cve_id(args.cve_id)
        outcome = reporting.unreport_cve(
            identifier,
            by=args.by,
            user=getattr(args, "user", None),
            password_prompt=_password_prompt,
            note=args.note,
            notify_channels=notify_channels(),
        )
        entry = outcome.entry
        if not outcome.changed or entry is None:
            print(f"{identifier} is not marked as reported to clients")
            return 0
        print(
            f"{entry.cve_id}  report withdrawn by "
            f"{identity_label(entry.by, entry.username)} "
            f"at {format_timestamp(entry.at)}"
        )
        return _deliver_report_notice(config, store, outcome)
    if args.watch_command == "reported":
        if getattr(args, "verify", False):
            broken = store.verify_reports()
            if broken is not None:
                detail = (
                    "an unreadable row"
                    if broken == -1
                    else f"row {broken}"
                )
                raise CVEBeaconError(
                    f"watch report audit trail is broken at {detail}"
                )
            chained, legacy = store.report_chain_counts()
            message = (
                f"watch report audit trail verified: "
                f"{chained} chained row(s)"
            )
            if legacy:
                message += f"; {legacy} legacy row(s) unchained"
            print(message)
            return 0
        export = getattr(args, "format", "text")
        if export != "text" and not args.all_history:
            raise CVEBeaconError("--format csv or json requires --all")
        entries = (
            store.reported_entries() if args.all_history else store.reported_cves()
        )
        if export in {"csv", "json"}:
            records = [_report_export_record(entry) for entry in entries]
            if export == "json":
                print(json.dumps(records, indent=2, ensure_ascii=False))
            else:
                writer = csv.writer(sys.stdout, lineterminator="\n")
                writer.writerow(_REPORT_EXPORT_FIELDS)
                for record in records:
                    writer.writerow(
                        [
                            _csv_cell(record[field])
                            for field in _REPORT_EXPORT_FIELDS
                        ]
                    )
            return 0
        if not entries:
            print("no CVEs are marked as reported to clients")
            return 0
        notice_states = store.notice_deliveries() if args.all_history else {}
        for entry in entries:
            label = identity_label(entry.by, entry.username)
            if args.all_history:
                action = "reported" if entry.action == "report" else "unreported"
                line = (
                    f"{format_timestamp(entry.at)}  {entry.cve_id}  "
                    f"{action} by {label}"
                )
            else:
                line = (
                    f"{entry.cve_id}  {label}  "
                    f"{format_timestamp(entry.at)}"
                )
            if entry.note:
                line += f"  {entry.note}"
            if entry.legacy:
                line += "  [legacy unchained]"
            if args.all_history:
                states = notice_states.get((entry.action, entry.id), ())
                if states:
                    line += "  notices: " + ", ".join(
                        f"{state.channel} {delivery_label(state.status)}" for state in states
                    )
                else:
                    line += "  notices: none"
            print(line)
        return 0
    if args.watch_command == "statement":
        # Client impacts and no-client counts come from the same scan run.
        status = {}
        client_impacts, unassigned = affected_clients_and_unassigned(
            config.database_path, (args.cve_id,), include_cvedb_only=config.cvedb_active(), filter_status=status
        )
        if status.get("incomplete") or status.get("unreadable"):
            raise CVEBeaconError("Could not verify scan details or client ownership. Run a complete scan before reporting.")
        warning = status.get("report_warning", "")
        print(
            write_statement(
                store,
                args.cve_id,
                catalogs=config.watch.sources,
                template=args.template,
                out=args.out,
                force=args.force,
                inventory_warning=warning,
                client_impacts=client_impacts.get(args.cve_id.upper(), ()),
                unassigned_impacts=unassigned_impacts_for(unassigned, args.cve_id),
            )
        )
        return 0
    if args.watch_command == "notify":
        with HttpClient(config.http) as http:
            if getattr(args, "notify_command", None) == "test":
                outcome = send_test(config, http, args.channel)
                from .watch.delivery import format_recipient_results, jira_test_result

                if outcome.type == "jira":
                    print(jira_test_result(outcome))
                    return 0 if outcome.ok else 3

                recipient_line = format_recipient_results(outcome.recipients)
                if outcome.ok:
                    print(f"{outcome.channel} ({outcome.type}): test message sent" + recipient_line)
                    return 0
                print(
                    f"{outcome.channel} ({outcome.type}): test message failed"
                    + (f"; {outcome.error}" if outcome.error else "")
                    + recipient_line
                )
                return 3
            delivery = deliver_pending(
                config,
                store,
                http,
                channel_names=[args.channel] if args.channel else None,
                retry_ambiguous=args.retry_ambiguous,
                retry_failed=args.retry_failed,
            )
        _print_delivery(delivery, only_selected=bool(args.channel))
        return 3 if delivery.failed else 0
    if args.watch_command == "events":
        display = {rule.name.casefold(): rule.name for rule in config.watch.rules}
        rows = store.events(limit=args.limit, rule=args.rule, pending=args.pending)
        marks = store.reported_marks(row.cve_id for row in rows)
        status = {}
        row_clients, _ = affected_clients_and_unassigned(
            config.database_path, (row.cve_id for row in rows),
            include_cvedb_only=config.cvedb_active(), filter_status=status,
        )
        if note := inventory_note(status):
            print(note)
        for row in rows:
            print(
                _event_line(
                    row,
                    display.get(row.rule.casefold(), row.rule),
                    marks.get(row.cve_id),
                    row_clients,
                )
            )
        return 0
    if args.watch_command == "evaluate":
        if not args.yes:
            try:
                confirmed = input(
                    "Evaluate every stored CVE against the current watch rules? [y/N] "
                ).strip().casefold() in {"y", "yes"}
            except EOFError:
                confirmed = False
            if not confirmed:
                print("cancelled")
                return 1
        result = store.evaluate_all(
            config.watch.rules, catalogs=config.watch.sources, initial=True
        )
        print(f"evaluated: {result.evaluated} CVE(s)")
        _print_evaluation(result)
        if result.initial_sync_pending:
            print("initialization stays open until the initial sync completes")
        return 0
    with HttpClient(config.http) as http:
        if args.watch_command == "refresh":
            from .watch.refresh import refresh_watch
            report, result = refresh_watch(config, http, args.cve_id)
            _print_sync_report(report)
            _print_evaluation(result)
            return 4 if report.failures else 0
        try:
            report = sync_watch(
                config, http, assume_yes=args.yes,
                cve_list_initial=getattr(args, "cve_list_initial", None),
            )
            if report.cancelled:
                print("cancelled")
                return 1
            _print_sync_report(report)
            code = 4 if report.failures else 0
            for summary in report.summaries:
                if summary.source == "nvd" and summary.error:
                    print(f"error: {summary.error}", file=sys.stderr)
                    code = 2
            if args.watch_command == "sync":
                return code
            result = store.evaluate_touched(
                config.watch.rules,
                catalogs=config.watch.sources,
                initial=report.initial_evaluation,
                complete=getattr(report, "initial_complete", not report.failures),
            )
            _print_evaluation(result)
        except SourceError as exc:
            # A failed source must not hold back alerts that are already queued.
            if args.watch_command == "sync":
                raise
            print(f"error: {exc}", file=sys.stderr)
            code = 2
        delivery = deliver_pending(config, store, http)
    _print_delivery(delivery)
    return 3 if delivery.failed else code


def _print_notice_hint(states) -> None:
    statuses = {state.status for state in states}
    if "failed" in statuses:
        print(
            "notice delivery failed earlier; run "
            "`cvebeacon watch notify --retry-failed`"
        )
    elif "ambiguous" in statuses:
        print(
            "notice delivery: Unsure. Check the destination before running "
            "`cvebeacon watch notify --retry-ambiguous`"
        )
    elif "pending" in statuses:
        print("notice delivery: Waiting. Run `cvebeacon watch notify`")


def _deliver_report_notice(config: AppConfig, store, outcome) -> int:
    if not outcome.channels or outcome.event_id is None:
        return 0
    from .watch.delivery import deliver_pending

    with HttpClient(config.http) as http:
        delivery = deliver_pending(
            config,
            store,
            http,
            channel_names=outcome.channels,
            event_ids=(outcome.event_id,),
        )
    _print_delivery(delivery, only_selected=True)
    return 3 if delivery.failed else 0


def _print_delivery(report, *, only_selected: bool = False) -> None:
    from .watch.delivery import format_channel_line

    if report.recovered:
        print(
            f"recovery: {report.recovered} sending delivery row(s) marked Unsure"
        )
    for summary in report.channels:
        if summary.skipped:
            if only_selected:
                print(f"{summary.channel} ({summary.type}): disabled")
            continue
        print(format_channel_line(summary))


def _inventory_config(config: AppConfig) -> InventoryConfig:
    inventory = config.effective_inventory
    if inventory is None:
        raise CVEBeaconError(
            "this command requires an inventory; set [inventory] path or add or restore an inventory from the Inventory page"
        )
    return inventory


def _load_inventory(config: AppConfig, inventory: InventoryConfig | None = None,
                    *, managed_warnings: list[str] | None = None) -> list[Asset]:
    selected = inventory if inventory is not None else _inventory_config(config)
    return load_inventory(
        selected, snapshot_directory=config.database_path.parent / "web-inventory",
        managed_warnings=managed_warnings,
    )


def _inventory_for(config: AppConfig, path: str | None) -> InventoryConfig:
    if not path:
        return _inventory_config(config)
    base = config.inventory or InventoryConfig(path=Path(path).expanduser().resolve())
    return replace(base, path=Path(path).expanduser().resolve(), managed_directory=None, managed_users_path=None)


def _run_query(config: AppConfig, assets: list[Asset], *, known_findings=()):
    LOG.info("querying %d asset record(s)", len(assets))
    with QueryEngine(config) as engine:
        results = engine.scan(assets, known_findings=known_findings)
    LOG.info("query complete: %d finding(s), %d asset(s) without a conclusive result", sum(len(x.findings) for x in results), sum(x.coverage is not None for x in results))
    return results


def _report_path(config: AppConfig, kind: str) -> Path:
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
    return config.output_dir / f"cvebeacon-{stamp}.{kind}"


def _run_stix_export(args, config: AppConfig) -> int:
    from .stix import export_stix

    destination = Path(args.output).expanduser().resolve()
    protected = {config.config_path}
    for database in (
        config.database_path,
        config.watch.database,
        config.watch.users_database,
    ):
        protected.add(database)
        protected.update(
            Path(str(database) + suffix)
            for suffix in ("-wal", "-shm", "-journal")
        )
    if config.inventory is not None and config.inventory.path is not None:
        protected.add(config.inventory.path)
        if manifest := configured_manifest_path(config.inventory):
            protected.add(manifest)
    if destination in protected or destination.is_relative_to(config.inventory_directory):
        raise CVEBeaconError(
            "STIX output cannot overwrite the configuration, inventory or "
            "local database, including SQLite sidecar files"
        )
    print(
        export_stix(
            config.database_path,
            destination,
            client=args.client,
            include_clients=args.include_clients,
            since=args.since,
            warning=lambda message: print(
                f"warning: {message}", file=sys.stderr
            ),
        )
    )
    return 0


def _source_status(store: StateStore) -> list[dict[str, object]]:
    with store.reading() as db:
        row = db.execute("SELECT run_id FROM runs ORDER BY rowid DESC LIMIT 1").fetchone()
        return [] if row is None else [dict(x) for x in db.execute("SELECT asset_id,source,status,checked_at,message,freshness_at FROM source_health WHERE run_id=? ORDER BY asset_id,source", (row[0],))]


def _live_source_checks(
    config: AppConfig, *, only: tuple[str, ...] | None = None
) -> dict[str, str]:
    target = "CVE-2021-44228"
    checks: dict[str, str] = {}
    wanted = (
        (lambda name, enabled: enabled)
        if only is None
        else (lambda name, enabled: name in only)
    )
    with HttpClient(config.http) as http:
        def nvd_check():
            api_key = config.nvd_api_key()
            payload = http.get_json(CVE_URL, source="nvd", params={"cveId": target}, headers={"apiKey": api_key} if api_key else None)
            if not isinstance(payload, dict) or not isinstance(payload.get("vulnerabilities"), list):
                raise SourceError("nvd", "connectivity response omitted vulnerabilities")
            return payload

        def euvd_check():
            payload = http.get_json(SEARCH_URL, source="euvd", params={"text": target, "page": 0, "size": 1})
            if not isinstance(payload, dict) or not isinstance(payload.get("items"), list):
                raise SourceError("euvd", "connectivity response omitted items")
            return payload

        operations = []
        if wanted("osv", config.sources.osv_enabled):
            from .sources.osv import OSVSource
            def osv_check():
                asset = Asset("connectivity", ecosystem="PyPI", product="requests", version="2.31.0")
                result = OSVSource(http).query_many([asset])[asset.target_key]
                if result.error:
                    raise SourceError("osv", result.error)
            operations.append(("osv", osv_check))
        if wanted("nvd", config.sources.nvd_enabled):
            operations.append(("nvd", nvd_check))
        if wanted("cve_list", config.sources.cve_enabled):
            operations.append(("cve_list", lambda: CVEListSource(http).record(target)))
        if wanted("euvd", config.sources.euvd_enabled):
            operations.append(("euvd", euvd_check))
        kev = KEVSource(http)
        if wanted("cisa_kev", config.sources.cisa_kev_enabled):
            operations.append(("cisa_kev", kev.cisa))
        if wanted("eu_kev", config.sources.eu_kev_enabled):
            operations.append(("eu_kev", kev.eu))
        if wanted("epss", config.sources.epss_enabled):
            operations.append(("epss", lambda: EPSSSource(http).scores([target])))
        if wanted("vulncheck", config.sources.vulncheck_enabled):
            token = config.vulncheck_api_key()
            if token:
                from .sources.vulncheck import VulnCheckSource
                operations.append(("vulncheck", lambda: VulnCheckSource(http).kev(token)))
            else:
                checks["vulncheck"] = "skipped: no token"
        if wanted("shodan_cvedb", config.sources.shodan_cvedb_enabled):
            from .sources.shodan_cvedb import fetch_cve
            operations.append(("shodan_cvedb", lambda: fetch_cve(http, target)))
        for name, operation in operations:
            try:
                operation()
                checks[name] = "ok"
            except CVEBeaconError as exc:
                checks[name] = f"failed: {exc}"
    return checks


def _watch_channel_check(config: AppConfig) -> str:
    from .watch.channels import CREDENTIAL_FIELDS

    enabled = [channel for channel in config.watch.channels if channel.enabled]
    missing: list[str] = []
    for channel in enabled:
        keys = {
            key.removesuffix("_env").removesuffix("_file")
            for key in CREDENTIAL_FIELDS.get(channel.type, ())
        }
        for key in sorted(keys):
            if (
                channel.type == "smtp"
                and key == "password"
                and not channel.options.get("username")
            ):
                continue
            reference = channel.secret(key)
            if reference is not None and reference.peek() is None:
                missing.append(f"{channel.name} ({key.replace('_', ' ')})")
        if (
            channel.type == "smtp"
            and channel.options.get("username")
            and channel.secret("password") is None
        ):
            missing.append(f"{channel.name} (password)")
        if (
            channel.type == "webhook"
            and channel.options.get("header_name")
            and channel.secret("header_value") is None
        ):
            missing.append(f"{channel.name} (header value)")
    if missing:
        return "missing: " + ", ".join(dict.fromkeys(missing))
    if not enabled:
        return "ok (no enabled channels)"
    names = ", ".join(channel.name for channel in enabled)
    return f"ok ({len(enabled)} enabled: {names})"


def _watch_source_check(config: AppConfig) -> str:
    key = "set" if config.nvd_api_key() else "not set (optional)"
    return f"ok ({', '.join(config.watch.sources)}; NVD API key {key})"


def _data_directory_check(directory: Path) -> str:
    target = directory
    try:
        while not target.exists():
            parent = target.parent
            if parent == target:
                break
            target = parent
        details = target.stat()
    except OSError:
        return f"not writable ({directory})"
    if not target.is_dir():
        return f"not a directory ({target})"
    mode = stat.S_IMODE(details.st_mode) if os.name == "posix" else 0
    if target != directory:
        if mode & 0o022 and not mode & stat.S_ISVTX:
            return f"unsafe (parent {target} is group or other writable: {directory})"
        if not os.access(target, os.W_OK | os.X_OK):
            return f"not writable ({directory}; {target} cannot create it)"
        return f"ok ({directory}; not created yet)"
    if not os.access(directory, os.W_OK | os.X_OK):
        return f"not writable ({directory})"
    if os.name == "posix" and mode & 0o022:
        return f"unsafe (group or other writable: {directory})"
    return f"ok ({directory})"


def _watch_schema_tables() -> tuple[str, ...]:
    from .watch.store import _SCHEMA

    prefix = "CREATE TABLE IF NOT EXISTS "
    return tuple(
        statement[len(prefix):].split("(", 1)[0].strip()
        for statement in _SCHEMA
        if statement.startswith(prefix)
    )


def _watch_schema_columns() -> dict[str, frozenset[str]]:
    from .watch.store import _SCHEMA

    connection = sqlite3.connect(":memory:")
    try:
        for statement in _SCHEMA:
            connection.execute(statement)
        return {
            table: frozenset(
                row[1]
                for row in connection.execute(f"PRAGMA table_info({table})")
            )
            for table in _watch_schema_tables()
        }
    finally:
        connection.close()


def _watch_table_columns(db: sqlite3.Connection, table: str) -> set[str]:
    return {row["name"] for row in db.execute(f"PRAGMA table_info({table})")}


def _watch_migration_problem(
    db: sqlite3.Connection, tables: set[str], version: int
) -> str | None:
    from .watch.store import _alert_columns_current

    if version >= 2 and not _alert_columns_current(db):
        return (
            "unreadable (watch database was created by a pre-release build; "
            "delete it and run `watch sync` again)"
        )
    for minimum, table, column in (
        (2, "watch_euvd_item", "vendors_json"),
        (3, "watch_event", "details_json"),
        (4, "watch_delivery", "first_attempt_at"),
    ):
        if (
            version >= minimum
            and table in tables
            and column not in _watch_table_columns(db, table)
        ):
            return (
                "unreadable (watch database cannot be migrated from schema "
                f"{version}: missing {table}.{column})"
            )
    if "watch_report" not in tables:
        return None
    report_columns = _watch_table_columns(db, "watch_report")
    boundary_row = db.execute(
        "SELECT value FROM watch_meta WHERE key='report_legacy_max_id' LIMIT 1"
    ).fetchone()
    boundary = None if boundary_row is None else boundary_row[0]
    if "chain" not in report_columns:
        if version != 5:
            return (
                "unreadable (watch database cannot be migrated from schema "
                f"{version}: watch_report has no chain column)"
            )
        if "chain_version" in report_columns:
            return (
                "unreadable (watch database cannot be migrated from schema "
                f"{version}: watch_report has chain_version without chain)"
            )
        if boundary is not None:
            return (
                "unreadable (watch database cannot be migrated from schema "
                f"{version}: report legacy boundary exists but the chain "
                "column is missing)"
            )
        return None
    if "chain_version" in report_columns and boundary is None:
        legacy = db.execute(
            "SELECT COUNT(*) FROM watch_report WHERE chain_version=0"
        ).fetchone()[0]
        if legacy:
            return (
                "unreadable (watch database cannot be migrated from schema "
                f"{version}: report legacy rows have no recorded boundary)"
            )
    return None


def _watch_database_check(config: AppConfig) -> str:
    from .watch.store import SCHEMA_VERSION

    path = config.watch.database
    if not path.exists():
        return "not created yet"
    if not os.access(path, os.W_OK):
        return f"not writable ({path})"
    expected_version = str(SCHEMA_VERSION)
    try:
        with closing(
            sqlite3.connect(f"{path.resolve().as_uri()}?mode=ro", uri=True, timeout=5)
        ) as db:
            db.row_factory = sqlite3.Row
            tables = {
                row[0]
                for row in db.execute(
                    "SELECT name FROM sqlite_master WHERE type='table'"
                )
            }
            schema = db.execute(
                "SELECT value FROM watch_meta WHERE key='schema_version' LIMIT 2"
            ).fetchall()
            if not schema:
                return "unreadable (watch database has no schema version)"
            if len(schema) > 1:
                return (
                    "unreadable (ambiguous watch schema metadata; expected one "
                    "version row)"
                )
            version = str(schema[0][0])
            try:
                number = int(version)
            except ValueError:
                return (
                    f"unreadable (unsupported watch schema version {version}; "
                    f"expected {expected_version} or an older supported schema)"
                )
            if str(number) != version or not 1 <= number <= SCHEMA_VERSION:
                return (
                    f"unreadable (unsupported watch schema version {version}; "
                    f"expected {expected_version} or an older supported schema)"
                )
            if number == SCHEMA_VERSION:
                missing = [
                    name for name in _watch_schema_tables() if name not in tables
                ]
                if missing:
                    return "unreadable (watch database is missing required tables)"
                for table, required in _watch_schema_columns().items():
                    if not required <= _watch_table_columns(db, table):
                        return (
                            "unreadable (watch database is missing required "
                            f"columns in {table})"
                        )
            else:
                problem = _watch_migration_problem(db, tables, number)
                if problem is not None:
                    return problem
            rows = (
                db.execute("SELECT COUNT(*) FROM watch_cve").fetchone()[0]
                if "watch_cve" in tables
                else 0
            )
    except (sqlite3.Error, OSError):
        return "unreadable (cannot read the watch database)"
    if number != SCHEMA_VERSION:
        return (
            f"ok ({rows} CVEs, schema {version}; will migrate to "
            f"{SCHEMA_VERSION} on the next write)"
        )
    return f"ok ({rows} CVEs, schema {version})"


def _schedule_check() -> str:
    try:
        text = status().strip()
    except OSError:
        return "not checked (crontab is unavailable)"
    except CVEBeaconError as exc:
        detail = str(exc).casefold()
        if "malformed" in detail or "managed cron" in detail:
            return "invalid (managed schedule is malformed)"
        return "not checked (schedule status failed)"
    if not text:
        return "not installed"
    first = text.splitlines()[0]
    if first.casefold().startswith("not installed"):
        return "not installed"
    return f"installed ({first})"


def _check_companion_versions() -> None:
    """A Core-only pip upgrade can leave incompatible companions installed."""
    from importlib import metadata
    from packaging.requirements import InvalidRequirement, Requirement

    for name in ("cvebeacon-extensions", "cvebeacon-automation"):
        try:
            dependencies = metadata.requires(name) or ()
        except metadata.PackageNotFoundError:
            continue
        try:
            for dependency in dependencies:
                requirement = Requirement(dependency)
                if requirement.name.lower() == "cvebeacon" and not requirement.specifier.contains(__version__, prereleases=True):
                    raise ConfigurationError(
                        f"{name} requires {requirement}, but Core is {__version__}. "
                        "Please upgrade all installed CVEBeacon packages together."
                    )
        except InvalidRequirement:
            raise ConfigurationError(f"Cannot read the installed requirements for {name}.") from None


def _watch_only_doctor_checks(config: AppConfig) -> dict[str, object]:
    directory = _data_directory_check(config.watch.database.parent)
    state_directory = _data_directory_check(config.database_path.parent)
    checks: dict[str, object] = {
        "configuration": "ok",
        "inventory": "skipped (watch-only deployment; KEV, critical and rule alerting work without one)",
        "data_directory": directory,
        "state_directory": state_directory,
        "watch_database": (
            _watch_database_check(config)
            if directory.startswith("ok")
            else "skipped (the data directory is not usable)"
        ),
        "watch_channels": _watch_channel_check(config),
        "watch_sources": _watch_source_check(config),
        "schedule": _schedule_check(),
    }
    return checks


class _ScanWarning(int):
    """Keep exit 4 while passing a completed scan's message through a combined run."""

    def __new__(cls, message: str):
        code = super().__new__(cls, 4)
        code.message = message
        return code


def _run_scan(config: AppConfig, *, report: str | None = None, partial_inventory: bool = False) -> int:
    store = StateStore(config.database_path)
    attempt_id = store.start_scan()
    args = SimpleNamespace(command="scan", report=report, partial_inventory=partial_inventory)
    try:
        code = _run_configured(args, config, store, attempt_id=attempt_id)
    except BaseException:
        try:
            store.finish_scan(attempt_id, successful=False)
        except CVEBeaconError:
            LOG.error("scan completion status could not be recorded")
        raise
    store.finish_scan(attempt_id, successful=code == 0 or isinstance(code, _ScanWarning))
    return code


def _run_all(config: AppConfig, *, yes: bool = False) -> int:
    parts: list[int] = []
    if config.effective_inventory is not None:
        try:
            parts.append(_run_scan(config))
        except CVEBeaconError as exc:
            print(f"error: {exc}", file=sys.stderr)
            parts.append(2)
    if config.watch.enabled:
        try:
            parts.append(
                _run_watch(
                    SimpleNamespace(watch_command="run", yes=yes),
                    config,
                )
            )
        except CVEBeaconError as exc:
            print(f"error: {exc}", file=sys.stderr)
            parts.append(2)
    if not parts:
        raise CVEBeaconError(
            "nothing to run; add an [inventory] path or set [watch] enabled = true"
        )
    if 2 in parts:
        return 2
    if 3 in parts:
        return 3
    if 4 in parts:
        # A combined job only gets the scan's warning marker if Watch also succeeded.
        return parts[0] if not any(parts[1:]) else 4
    if 1 in parts:
        return 1
    if any(code != 0 for code in parts):
        return 2
    return 0


def _lock_required(args: argparse.Namespace) -> bool:
    """Commands that change monitoring, delivery or report state."""
    if args.command in {"scan", "run", "web-detect"}:
        return True
    if args.command == "web":
        return getattr(args, "web_command", None) == "exposure-lookup"
    if args.command != "watch":
        return False
    if args.watch_command in {"sync", "refresh", "run", "evaluate", "report", "unreport"}:
        return True
    return (
        args.watch_command == "notify"
        and getattr(args, "notify_command", None) != "test"
    )


def _restore_reader(args, config):
    if args.command == "backup":
        return args.backup_command in {"list", "verify", "restore"}
    if args.command == "inventory":
        if args.inventory_command == "archives":
            return True
        if args.inventory_command in {"inspect", "validate"}:
            from .backup_managed import _pending_change
            return args.path or not config.managed_inventory or not _pending_change(config.inventory_directory)
    if args.command == "watch":
        return args.watch_command in {"status", "rules", "events", "reported"}
    if args.command == "users":
        return args.users_command in {"list", "verify"}
    return args.command in {"doctor", "serve", "history", "source-status"}


def _schedule_timer(args):
    if args.platform != "windows" and scheduling.platform.system().casefold() == "linux":
        timer = scheduling.systemd_timer_control_status(
            "cvebeacon.timer", "cvebeacon.service", args.config, run=subprocess.run,
        )
        if timer["matches"]:
            units = scheduling.systemd_timer_status(
                "cvebeacon.timer", "cvebeacon.service", args.config, run=subprocess.run,
            )
            if scheduling.timer_leaves_schedule_to_cron(units):
                return None
            if args.schedule_command == "status":
                return dict(timer, state=units["state"], boot=units["boot"])
            if not timer["enabled"]:
                verb = {"resume": "start", "install": "disable --now"}.get(args.schedule_command, "stop")
                raise SchedulingError(f"Administrator-managed timer. Use sudo systemctl {verb} cvebeacon.timer")
            return timer
    return None


def run(args: argparse.Namespace) -> int:
    from . import restore_marker

    # Some administrative commands can also run before a configuration exists.
    if args.command in {"update", "setup", "schedule"}:
        path = getattr(args, "setup_config", None) or args.config
        readonly = (args.command == "schedule" and (args.schedule_command == "status"
                    or getattr(args, "action", None) == "status")
                    or args.command == "update" and args.update_command in ("guard", "versions", "status"))
        if not readonly and Path(path).is_file():
            try:
                current = load_config(path, allow_state_only=True)
            except ConfigurationError:
                pass
            else:
                if message := restore_marker.warning(current):
                    raise CVEBeaconError(message)
    if args.command == "update":
        from .updater import cli as update_cli
        return update_cli(args)
    if args.command == "schedule" and args.schedule_command == "timer-control":
        if args.action == "enable":
            config_path = None if args.config == "cvebeacon.toml" else args.config
            print(scheduling.timer_control(
                "enable", config_path=config_path, data_directory=args.data_dir,
            ))
            print("If there is a saved pause, the schedule starts paused. Use schedule resume to restart automatic runs.")
        elif args.data_dir is not None:
            raise SchedulingError("--data-dir is only used with timer-control enable")
        else:
            print(scheduling.timer_control(args.action))
            if args.action == "disable":
                print("A service that runs with --if-due still follows the saved schedule and any pause. "
                      "Use schedule resume to restart automatic runs. Other services run on the timer's own schedule.")
        return 0
    from .update_transaction import ensure_ready
    transaction = ensure_ready(args.command)
    if args.command == "doctor":
        _check_companion_versions()
        # The 0.4.0 updater sets no marker. Its open transaction and flags identify the check.
        args.updating = os.environ.get("CVEBEACON_UPDATE_CHILD") == "1" or bool(
            transaction and transaction["phase"] == "health" and args.local_state and args.allow_watch_only)
    if args.command == "dashboard":
        from .dashboard_auth import hash_password
        print(hash_password())
        return 0
    if args.command == "setup":
        from .setup import run_setup
        return run_setup(args.setup_config or args.config, force=args.force)
    if args.command == "inventory" and args.inventory_command == "inspect" and args.path:
        print(json.dumps(inspect_inventory(args.path), indent=2))
        return 0
    if args.command == "schedule" and args.schedule_command == "status":
        timer = _schedule_timer(args)
        if timer:
            print(f"Systemd timer: {timer['state']}. Starts at boot: {timer['boot']}.")
            cron, text = scheduling.timer_cron(args.config, subprocess.run)
            paused = False
            if timer.get("uses_saved_schedule"):
                try:
                    saved = scheduling.load_timer_schedule(load_config(args.config).database_path.parent)
                except (CVEBeaconError, OSError):
                    if cron in {"scan", "watch"}:
                        print(scheduling.cron_notice(cron, timer["state"], False, unreadable=True))
                        print(text)
                    raise
                if saved.paused_at:
                    paused = True
                    print("Paused since", saved.paused_at.isoformat())
                print(scheduling._calendar_words(saved))
            if not timer["enabled"]:
                print(timer["calendar_words"])
            print("Commands:\n  " + timer["command"])
            if notice := scheduling.cron_notice(cron, timer["state"], paused):
                print(notice)
            if cron in {"scan", "watch"}:
                print(text)
        else:
            summary = status(system=args.platform, run=subprocess.run)
            _, other = scheduling.native_schedule(
                summary, Path(args.config).expanduser(), windows=scheduling.platform.system() == "Windows"
            )
            if other:
                print(f"The current schedule uses {other}.")
            print(summary)
        return 0
    if args.command == "schedule" and args.schedule_command == "remove":
        if not args.yes and input("Remove the CVEBeacon schedule? [y/N] ").strip().casefold() not in {"y", "yes"}: print("cancelled"); return 1
        print("removed" if remove(system=args.platform) else "not installed")
        return 0
    stix_export = (
        args.command == "export"
        and getattr(args, "export_command", None) == "stix"
    )
    state_only = stix_export or args.command in {"query", "client-reports"} or (
        args.command == "backup" and args.backup_command in {"restore", "list"}
    ) or (
        args.command == "inventory"
        and getattr(args, "inventory_command", None) in {"archives", "restore-client"}
    )
    try:
        config = load_config(args.config)
    except ConfigurationError:
        config = load_config(args.config, allow_state_only=True)
        if not (state_only or args.command in {"doctor", "serve"} or restore_marker.present(config.database_path.parent)):
            raise
    warning = restore_marker.warning(config)
    if warning and not _restore_reader(args, config):
        raise CVEBeaconError(warning)
    if args.command in {"doctor", "serve"}:
        if warning:
            print(warning, file=sys.stderr)
            if args.command == "doctor":
                print(json.dumps({"configuration": "ok", "state": "not checked during restore"}))
                return 0
        elif args.command == "doctor" and not (config.inventory or config.watch.enabled or config.has_managed_dashboard):
            raise ConfigurationError("inventory.path is required")
    if stix_export:
        return _run_stix_export(args, config)
    if args.command == "client-reports":
        from .client_reports import write_reports
        return write_reports(config, args.output_dir, args.month, datetime.now(timezone.utc).date())
    if args.command == "run":
        # Decide which stores this invocation uses before selecting its locks.
        # A first upload during a watch-only run joins the next invocation.
        config = replace(config, inventory=config.effective_inventory, managed_inventory=False)
    lock = None
    if _lock_required(args):
        label = " ".join(
            part
            for part in (
                args.command,
                getattr(args, "watch_command", None),
                getattr(args, "web_command", None),
            )
            if part
        )
        lock = OperationLock(config, label.replace(" ", "-"))
        if not lock.acquire():
            if getattr(args, "if_due", False):
                # The start is not recorded, so the next timer check tries again.
                LOG.info("scheduled run waits for the next check: %s", RunInProgress(lock.holder))
                return 0
            print(f"error: {RunInProgress(lock.holder)}", file=sys.stderr)
            # A supervised child distinguishes contention from validation errors
            # so its manager can preserve the original queued wait budget.
            return DASHBOARD_LOCK_CONFLICT_EXIT if dashboard_job_id() is not None else 2
    try:
        if lock is not None and (message := restore_marker.warning(config)):
            raise CVEBeaconError(message)
        if args.command == "scan" or (args.command == "run" and config.inventory is not None):
            try:
                latest = StateStore(config.database_path).recover_scan_attempts()
            except CVEBeaconError:
                # Let the normal scan handle missing tables or unavailable storage.
                LOG.warning("Could not check previous scan attempts")
            else:
                if message := scan_clock_warning(latest, datetime.now(timezone.utc)):
                    print(f"warning: {message}", file=sys.stderr)
        if args.command == "web":
            from .shodan_internetdb import run_lookup
            from .web_assets import client_label
            summary = run_lookup(
                config, client_label(args.client), actor=args.actor or "cli",
                account=args.shodan_account, consent_at=args.consent_at,
            )
            print(
                f"{summary.client}: {summary.status}; {summary.hosts} host(s), "
                f"{summary.addresses} address(es), {summary.queried} queried, "
                f"{summary.cached} cached, {summary.errors} error(s)"
            )
            if summary.message:
                skipped = max(0, summary.addresses - summary.queried - summary.cached)
                print(f"{summary.message} {skipped} not queried.")
            if summary.status == "cancelled":
                return 1
            return 4 if summary.status == "partial" else 0
        if args.command == "web-detect":
            from .client_archive import removed_client
            from .web_assets import run_detection
            if not args.plan and config.managed_inventory and dashboard_job_id() is None:
                archive = removed_client(config, args.client)
                if archive and args.reuse_archive != archive:
                    print(f"A removed client has this name. Run cvebeacon inventory restore-client {archive} "
                          f"or repeat with --reuse-archive {archive} to continue. Reusing the name creates "
                          "a .web-sync file that blocks a later restore while it is in place.", file=sys.stderr)
                    return 1
            return run_detection(config, args.client, plan=args.plan)
        if args.command == "backup":
            from .backup import cli as backup_cli
            return backup_cli(args, config)
        if args.command == "users":
            return _run_users(args, config)
        if args.command == "watch":
            return _run_watch(args, config)
        if args.command == "run":
            if args.if_due:
                try:
                    due = scheduling.should_run_scheduled(config.database_path.parent)
                except SchedulingError as exc:
                    LOG.error("scheduled run skipped: %s", exc)
                    return 2
                if not due:
                    return 0
                LOG.info("scheduled run due")
            return _run_all(config, yes=args.yes)
        if args.command == "migrate" or (args.command == "doctor" and config.effective_inventory is None and args.allow_watch_only):
            from .update_state import migrate
            migrate(config)
            print(json.dumps({"configuration": "ok", "state": "ok", "watch": "ok"}))
            return 0
        if args.command == "doctor" and config.effective_inventory is None:
            if config.watch.enabled:
                checks = _watch_only_doctor_checks(config)
            else:
                checks = {
                    "configuration": "ok",
                    "inventory": "skipped (add or restore an inventory from the Inventory page)",
                    "state_directory": _data_directory_check(config.database_path.parent),
                    "schedule": _schedule_check(),
                }
            if args.live and config.watch.enabled:
                checks["live_sources"] = _live_source_checks(
                    config, only=config.watch.sources
                )
            print(json.dumps(checks, indent=2))
            failed_live = any(
                value != "ok" for value in checks.get("live_sources", {}).values()
            )
            failed_local = any(
                isinstance(value, str)
                and value.startswith(
                    (
                        "missing",
                        "unsafe",
                        "not writable",
                        "not a directory",
                        "unreadable",
                        "invalid",
                        "failed",
                    )
                )
                for name, value in checks.items()
                if name != "live_sources"
            )
            return 2 if failed_local or failed_live else 0
        if args.command == "serve" and not warning and not config.can_serve:
            raise CVEBeaconError(
                "serve requires an inventory or watch mode; add [inventory] path "
                "or set [watch] enabled = true"
            )
        if args.command in {"scan", "export", "asset", "doctor"}:
            _inventory_config(config)
        if (args.command == "inventory"
                and args.inventory_command in {"inspect", "validate"}
                and not args.path):
            _inventory_config(config)
        if args.command == "scan":
            return _run_scan(config, report=args.report, partial_inventory=args.partial_inventory)
        store = StateStore(config.database_path)
        return _run_configured(args, config, store)
    except (CVEBeaconError, OSError, sqlite3.Error) as exc:
        if args.command in ("migrate", "doctor") and os.environ.get("CVEBEACON_UPDATE_CHILD") == "1":
            from .updater import disk_full
            if disk_full(exc):
                return 74
        raise
    finally:
        if lock is not None:
            lock.release()


def _normalize_password(value: str) -> str:
    try:
        normalized = value.encode("utf-16-le", "surrogatepass").decode("utf-16-le")
        normalized.encode("utf-8")
    except UnicodeError as exc:
        raise CVEBeaconError(
            "the account password contains an invalid Unicode sequence"
        ) from exc
    return normalized


def _read_schedule_password(account: str, *, from_stdin: bool) -> str:
    if from_stdin:
        line = sys.stdin.buffer.readline()
        if not line:
            raise CVEBeaconError("no password was provided on stdin")
        try:
            password = line.rstrip(b"\r\n").decode("utf-8")
        except UnicodeDecodeError as exc:
            raise CVEBeaconError(
                "the password on stdin is not valid UTF-8"
            ) from exc
        password = _normalize_password(password)
    else:
        with warnings.catch_warnings():
            warnings.simplefilter("error", getpass.GetPassWarning)
            try:
                password = getpass.getpass(f"Password for {account}: ")
                confirmation = getpass.getpass("Confirm password: ")
            except (getpass.GetPassWarning, EOFError) as exc:
                raise CVEBeaconError("could not read the account password") from exc
        password = _normalize_password(password)
        confirmation = _normalize_password(confirmation)
        if not secrets.compare_digest(
            password.encode("utf-8"), confirmation.encode("utf-8")
        ):
            raise CVEBeaconError("the account passwords do not match")
    if not password:
        raise CVEBeaconError("the account password cannot be empty")
    return password


def _run_configured(args, config: AppConfig, store: StateStore, *, attempt_id=None) -> int:
    if args.command == "serve":
        from .dashboard import serve
        serve(config, host=args.host, port=args.port, allow_unauthenticated_remote=args.allow_unauthenticated_remote)
        return 0
    if args.command == "inventory":
        if args.inventory_command == "archives":
            from .client_archive import list_archives
            found = list_archives(config)
            if not found:
                print("no archives")
            for entry in found:
                client = entry.client or "unknown"
                when = entry.created_at or "unknown"
                print(f"{entry.name}  {client}  {when}  {entry.files} file(s)  {entry.state}")
            return 0
        if args.inventory_command == "restore-client":
            from .client_archive import restore_client
            name = restore_client(config, args.archive)
            print(f"restored {name}" if name else "Cleared empty folder. Nothing was restored.")
            return 0
        inventory_config = _inventory_for(config, args.path)
        if args.inventory_command == "inspect":
            if inventory_config.path is None:
                raise CVEBeaconError("inventory inspect requires a file path; use inventory validate to check the merged inventory")
            print(json.dumps(inspect_inventory(inventory_config.path, header_row=inventory_config.header_row, encoding=inventory_config.encoding, delimiter=inventory_config.delimiter), indent=2))
        else:
            managed_warnings: list[str] = []
            assets = _load_inventory(config, inventory_config, managed_warnings=managed_warnings)
            print(f"{'partial' if managed_warnings else 'valid'}: {len(assets)} asset(s)")
            if note := version_note(assets):
                print(f"Note: {note}")
            if args.identities:
                for asset in assets:
                    print(f"{asset.asset_id}: {asset.identity_path}" + (" (conflicting identities require review)" if identity_conflict(asset) else ""))
            return 2 if managed_warnings else 0
        return 0
    if args.command == "asset":
        warnings: list[str] = []
        try:
            assets = _load_inventory(config, managed_warnings=warnings)
        except InventoryValidationError:
            if not warnings:
                raise
        if PARTIAL_SNAPSHOT in warnings:
            print(PARTIAL_SNAPSHOT, file=sys.stderr)
            return 4
        if warnings:
            print(
                "Inventory is incomplete. Run detection again if the warning names a "
                "saved web detection. Restore the no-client list from "
                "/inventory/unassigned or a client list from its client page, then "
                "retry. Restoring needs a usable saved version and readable storage; "
                "if the storage cannot be read or the page is not available, ask an "
                "administrator.",
                file=sys.stderr,
            )
            return 4
        asset = next((item for item in assets if item.asset_id.casefold() == args.asset_id.casefold()), None)
        if not asset: raise CVEBeaconError(f"asset not found: {args.asset_id}")
        result = _run_query(config, [asset])
        print(json.dumps(result[0].to_dict(), indent=2)); return 0
    if args.command == "query":
        try:
            values = {field: getattr(args, field).strip() for field in
                ("vendor", "product", "ecosystem", "purl", "cpe", "repository", "commit")}
            values["version"] = normalize_version(args.version)
            asset = normalize_asset(Asset(args.asset_id.strip(), **values))
        except ValueError as exc:
            raise CVEBeaconError(str(exc)) from exc
        result = _run_query(config, [asset])
        print(json.dumps(result[0].to_dict(), indent=2)); return 0
    if args.command in {"scan", "export"}:
        inventory_config = _inventory_config(config)
        managed_warnings: list[str] = []
        try:
            assets = _load_inventory(config, inventory_config, managed_warnings=managed_warnings)
        except InventoryValidationError:
            if args.command == "scan" and managed_warnings and args.report:
                print("Report not written because an inventory is unreadable.", file=sys.stderr)
            if args.command != "export" or not managed_warnings:
                raise
        if managed_warnings and args.command == "export":
            if PARTIAL_SNAPSHOT in managed_warnings:
                print(PARTIAL_SNAPSHOT, file=sys.stderr)
                return 4
            print(
                "Report unavailable because an inventory is unreadable. Run detection "
                "again if the warning names a saved web detection. Restore the "
                "no-client list from /inventory/unassigned or a client list from its "
                "client page. Restoring needs a usable saved version and readable "
                "storage; if the storage cannot be read or the page is not available, "
                "ask an administrator.",
                file=sys.stderr,
            )
            return 4
        if args.command == "scan":
            unreadable: dict[str, set[str]] = {}
            results = _run_query(config, assets, known_findings=store.latest_findings(unreadable=unreadable))
            # A complete search can leave an unreadable observation purely historical.
            stored_warning = bool(unreadable) and any(
                result.coverage is not None or any(
                    damaged_ids.intersection(f.vulnerability.identifiers) for f in result.findings)
                for result in results if (damaged_ids := unreadable.get(result.asset.asset_id))
            )
            channels = configured_channels(config)
            observations = list(results)
            partial_inventory = getattr(args, "partial_inventory", False) or PARTIAL_SNAPSHOT in managed_warnings
            incomplete = bool(managed_warnings or stored_warning or partial_inventory)
            while True:
                try:
                    run_id, events = store.record_scan(
                        observations, channels=channels, attempt_id=attempt_id,
                        inventory_incomplete=incomplete, run_id=dashboard_scan_id(),
                    )
                    break
                except AliasCollision as exc:
                    # The transaction rolled back. Retain the affected asset's
                    # baseline and report both claims, then save the other assets.
                    index = exc.index
                    incomplete = True
                    results[index] = replace(results[index], coverage=Applicability.COVERAGE_UNKNOWN,
                                             coverage_reason=str(exc))
                    observations[index] = replace(results[index], findings=())
                    LOG.warning("%s for asset %s; previous findings retained", exc, results[index].asset.asset_id)
            failures = []
            with HttpClient(config.http) as http:
                for channel in channels:
                    try:
                        delivered = _notify_pending(config, store, http, channel)
                        LOG.info("%s channel accepted %d pending event(s)", channel, delivered)
                    except CVEBeaconError as exc: failures.append(str(exc))
            if partial_inventory:
                print("Partial inventory. The last successful scan remains the comparison baseline.", file=sys.stderr)
            if args.report:
                if partial_inventory:
                    print("Report not written because the inventory is partial.", file=sys.stderr)
                elif managed_warnings:
                    print("Report not written because an inventory is unreadable.", file=sys.stderr)
                else:
                    path = _report_path(config, args.report)
                    (write_xlsx if args.report == "xlsx" else write_json)(
                        results, path,
                        vulncheck=config.vulncheck_active(),
                        cvedb=config.cvedb_active(),
                    )
                    print(path)
            warnings = sum(result.coverage is not None for result in results)
            failed = {h.source for result in results for h in result.source_health if h.status == HealthStatus.FAILED}
            partial = {h.source for result in results for h in result.source_health if h.status == HealthStatus.DEGRADED}
            summary = (f"run {run_id}: {len(assets)} assets, {sum(len(x.findings) for x in results)} findings, "
                       f"{len(events)} material changes, {warnings} asset{'s' if warnings != 1 else ''} without a conclusive result")
            if failed:
                summary += ", failed sources: " + ", ".join(sorted(failed))
            if partial - failed:
                summary += ", incomplete sources: " + ", ".join(sorted(partial - failed))
            print(summary)
            if stored_warning:
                print(f"warning: {STORED_FINDING_ERROR}", file=sys.stderr)
            if failures:
                for failure in failures: print(f"notification warning: {failure}", file=sys.stderr)
                return 3
            if incomplete or lookup_failed(results):
                return 4
            if warnings:
                return _ScanWarning(ASSET_WARNINGS)
            return _ScanWarning(OPTIONAL_WARNINGS) if failed or partial else 0
        path = Path(args.output).resolve() if args.output else _report_path(config, args.format)
        protected = {inventory_config.path, configured_manifest_path(inventory_config), config.config_path, config.database_path}
        if path in protected or path.is_relative_to(config.inventory_directory):
            raise CVEBeaconError("report output cannot overwrite inventory, configuration or state")
        results = _run_query(config, assets)
        (write_xlsx if args.format == "xlsx" else write_json)(
            results, path, vulncheck=config.vulncheck_active(),
            cvedb=config.cvedb_active(),
        ); print(path); return 0
    if args.command == "history":
        print(json.dumps(store.history(asset_id=args.asset_id, cve_id=args.cve_id, limit=args.limit), indent=2)); return 0
    if args.command == "notify":
        sample = [{"event_id": 0, "asset_id": "test-asset", "cve_id": "CVE-2099-9999", "event_type": "test", "payload_json": json.dumps({"applicability": "needs_review", "vulnerability": {"cvss_score": None, "cisa_kev": False, "eu_kev": False}})}]
        items = alert_items(sample, vulncheck=config.vulncheck_active())
        channels = configured_channels(config) if args.channel == "all" else (args.channel,)
        if not channels: raise CVEBeaconError("no notification channels are enabled")
        with HttpClient(config.http) as http:
            for channel in channels:
                if channel == "teams": TeamsNotifier(http, config.secret(config.teams.webhook_env, required=True) or "").send(items)
                else: GraphMailNotifier(http, tenant_id=config.secret(config.email.tenant_id_env, required=True) or "", client_id=config.secret(config.email.client_id_env, required=True) or "", client_secret=config.secret(config.email.client_secret_env, required=True) or "", sender=config.email.sender, recipients=config.email.recipients).send(items)
                print(f"{channel}: accepted by remote service")
        return 0
    if args.command == "doctor":
        from .backup import space_forecast
        from .update_state import migrate
        migrate(config)
        inventory_config = _inventory_config(config)
        managed_warnings: list[str] = []
        # The updater must be able to finish or roll back when a list was already damaged.
        # The dashboard is needed to repair it.
        try:
            assets = _load_inventory(config, inventory_config, managed_warnings=managed_warnings)
        except EmptyInventoryError:
            if not managed_warnings:
                raise
            assets = []
        store.initialize()
        checks = {"configuration": "ok", "inventory": f"ok ({len(assets)} assets)", "state": "ok", "teams_secret": "not required" if not config.teams.enabled else ("set" if config.secret(config.teams.webhook_env) else "missing"), "email_secrets": "not required" if not config.email.enabled else ("set" if all(config.secret(x) for x in (config.email.tenant_id_env, config.email.client_id_env, config.email.client_secret_env)) else "missing")}
        if managed_warnings:
            checks["inventory"] = f"incomplete ({len(assets)} readable assets)"
            checks["managed_inventory"] = managed_warnings
        if args.local_state:
            checks["teams_secret"] = checks["email_secrets"] = "not checked (local state only)"
        if args.live:
            checks["live_sources"] = _live_source_checks(config)
        checks["space"] = space_forecast(config)
        print(json.dumps(checks, indent=2))
        failed_live = any(value != "ok" for value in checks.get("live_sources", {}).values())
        return 2 if "missing" in checks.values() or failed_live or (managed_warnings and not args.updating) else 0
    if args.command == "source-status": print(json.dumps(_source_status(store), indent=2)); return 0
    if args.command == "schedule":
        action = args.schedule_command
        if action in {"pause", "resume"}:
            if args.dry_run and args.platform not in {"auto", scheduling.platform.system().casefold()}:
                print(f"would {action} the {args.platform} schedule for {config.config_path}")
                return 0
            timer = _schedule_timer(args)
            if not args.dry_run and not args.yes and input(
                f"{action.title()} the CVEBeacon schedule? [y/N] "
            ).strip().casefold() not in {"y", "yes"}:
                print("cancelled")
                return 1
            try:
                changed = scheduling.set_paused(config, action == "pause", timer=bool(timer), system=args.platform,
                                                run=subprocess.run, dry_run=args.dry_run)
            except OSError as exc:
                raise SchedulingError("cannot access the scheduler. Check the account and permissions") from exc
            state = "paused" if action == "pause" else "active"
            print(f"already {state}" if not changed else f"would {action}" if args.dry_run else action + "d")
            return 0
        default = default_command(
            inventory=config.effective_inventory is not None, watch=config.watch.enabled
        )
        target = args.schedule_target or default
        if target in {"watch", "both"} and not config.watch.enabled:
            raise CVEBeaconError("watch mode is disabled; set [watch] enabled = true")
        if config.effective_inventory is None and (target == "scan" or (
                target == "both" and not config.managed_inventory)):
            raise CVEBeaconError("this configuration has no inventory; use --command watch")
        if args.times is not None and args.every is not None:
            raise CVEBeaconError("--times and --every are mutually exclusive")
        if args.password_stdin and not args.run_logged_out:
            raise CVEBeaconError("--password-stdin requires --run-logged-out")
        if args.password_stdin and not args.dry_run:
            if not args.yes:
                raise CVEBeaconError("--password-stdin requires --yes")
            if args.times is None and args.every is None:
                raise CVEBeaconError(
                    "--password-stdin requires --times or --every"
                )
        every = None
        if args.times is None:
            if args.every is None:
                selected = input("Interval in hours [2/4/6/12/24, default 4]: ").strip() or "4"
            else:
                selected = args.every
            if selected.casefold().endswith("h"):
                selected = selected[:-1]
            try:
                every = int(selected)
            except ValueError as exc:
                raise CVEBeaconError("schedule interval must look like 4 or 4h") from exc
        timer = _schedule_timer(args)
        prompt = "Install this schedule?"
        if timer:
            if target != default or args.run_logged_out or args.account is not None:
                raise SchedulingError("the systemd service sets the command and account. Specify only the times or interval")
            cadence = scheduling.build_timer_schedule(every, times=args.times)
            print(scheduling._calendar_words(cadence), timer["command"], sep="\n")
        else:
            plan = make_plan(config.config_path, every, times=args.times, command=target, system=args.platform,
                             allow_incompatible=args.dry_run, run_logged_out=args.run_logged_out, account=args.account)
            print(describe(plan))
            if args.dry_run and plan.system != scheduling.platform.system().casefold():
                return 0
            try:
                current = status(system=plan.system)
            except (SchedulingError, OSError):
                if not args.dry_run:
                    raise
                print("The current schedule could not be checked.")
                return 0
            _, other = scheduling.native_schedule(current, plan.config_path, windows=plan.system == "windows")
            if other:
                prompt = f"Replace the schedule that uses {other}?"
                if args.yes or args.dry_run:
                    print(f"Installing will replace the schedule that uses {other}.")
        if args.dry_run: return 0
        if not args.yes and input(prompt + " [y/N] ").strip().casefold() not in {"y", "yes"}: print("cancelled"); return 1
        if timer:
            scheduling.change_timer_schedule(config.database_path.parent, cadence)
            print("installed")
            return 0
        password = None
        try:
            if plan.run_logged_out:
                password = _read_schedule_password(
                    plan.user_id, from_stdin=args.password_stdin
                )
            if plan.system == "linux":
                plan = replace(plan, expected_cron=current)
            elif not args.yes and status(system=plan.system) != current:
                raise SchedulingError("The schedule changed. Review it and try again.")
            if plan.run_logged_out:
                install(plan, password=password)
            else:
                install(plan)
        finally:
            password = None
        print("installed"); return 0
    raise CVEBeaconError("unsupported command")


def _reject_password_arguments(arguments: list[str]) -> None:
    for value in arguments:
        if value == "--password-stdin":
            continue
        token = value.split("=", 1)[0]
        # argparse expands any unique prefix of a long option, so an
        # abbreviation such as --pa or --pas also names a password option.
        abbreviates_password = token.startswith("--p") and (
            "--password-stdin".startswith(token) or "--password".startswith(token)
        )
        if (
            abbreviates_password
            or token in {"--pass", "--pwd", "--pw", "-p", "-pass", "-pwd", "-pw"}
            or token.startswith("--pass")
            or token.startswith("--pwd")
            or token.startswith("--pw")
            or token.startswith("-p")
        ):
            raise CVEBeaconError(
                "password input is not accepted on the command line; "
                "use the hidden prompt"
            )


def main(argv: list[str] | None = None) -> int:
    arguments = sys.argv[1:] if argv is None else list(argv)
    # Frozen interpreters may ignore PYTHONUNBUFFERED. Progress must still
    # reach a dashboard pipe before the command finishes.
    for stream in (sys.stdout, sys.stderr):
        if stream is not None and callable(getattr(stream, "reconfigure", None)):
            stream.reconfigure(line_buffering=True)
    break_signal = getattr(signal, "SIGBREAK", None)
    previous_break = None
    if break_signal is not None and threading.current_thread() is threading.main_thread():
        previous_break = signal.getsignal(break_signal)
        signal.signal(break_signal, signal.default_int_handler)
    try:
        _reject_password_arguments(arguments)
        parser = _parser(); args = parser.parse_args(arguments)
        logging.basicConfig(level=logging.DEBUG if args.verbose else logging.INFO, format="%(levelname)s %(message)s")
        # The HTTP library logs full request URLs at INFO. A Teams Workflow URL is a secret.
        logging.getLogger("httpx").setLevel(logging.WARNING)
        logging.getLogger("httpcore").setLevel(logging.WARNING)
        code = run(args)
        if isinstance(code, _ScanWarning) and dashboard_job_id() is not None:
            print(code.message)
        return int(code)
    except CVEBeaconError as exc:
        print(f"error: {exc}", file=sys.stderr); return 2
    except MemoryError:
        print("error: not enough memory to complete the command", file=sys.stderr); return 2
    except KeyboardInterrupt:
        print("cancelled", file=sys.stderr); return 130
    finally:
        if previous_break is not None:
            signal.signal(break_signal, previous_break)


if __name__ == "__main__":
    raise SystemExit(main())
