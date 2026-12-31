"""Server-rendered monitoring views over the existing scanner and state store."""

from __future__ import annotations

from collections import Counter
from dataclasses import asdict
from datetime import datetime, timezone
from functools import lru_cache
from io import BytesIO
from importlib.metadata import version as package_version
import ipaddress
import json
import logging
import math
import os
from pathlib import Path
import re
import secrets
import tempfile
from threading import Lock

from flask import Flask, abort, g, redirect, render_template, request, send_file, session, url_for
from werkzeug.exceptions import HTTPException, SecurityError

from . import restore_marker
from .inventory_journal import InventoryUnavailable, pending_exists
from .alert_groups import VersionSummary, version_group, version_product
from .applicability import VERSION_UNKNOWN_REASON
from .client_calls import finding_ids
from .clients import scan_is_old as _old, scanned_client_keys
from .config import AppConfig
from .dashboard_auth import AccountLoginThrottle, AccountSessions, DashboardAuth, password_hash
from .errors import CVEBeaconError, ConfigurationError, InventoryValidationError, PasswordCheckUnavailable, StateError
from .inventory import (
    MAX_CONTRACT_TEXT, PARTIAL_SNAPSHOT, configured_manifest_path, has_control_characters, load_inventory,
    validate_records,
)
from .managed_inventory import ManagedInventoryCollision, client_key, inventory_files
from .models import Applicability, Asset, QueryCVE, QueryResult
from .optional_sources import (
    filter_health,
    filter_payload,
    is_cvedb_only,
    off_health_rows,
)
from .reporting import write_json, write_xlsx
from .sources.common import cve_id, cve_ids
from .state import INTERRUPTED_SCAN, SNAPSHOT_PARTS, StateStore, scan_clock_warning
from .web_inventory import matches_target, unknown_release
from .watch.users import BOOTSTRAP, UserStore
from .watch.permissions import PERMISSIONS

LOG = logging.getLogger("cvebeacon")
ACCOUNT_COOKIE = "cvebeacon_account"
_QUERY_SLOT = Lock()
_QUERY_FIELDS = {
    "product": ("vendor", "product"), "package": ("ecosystem", "product"),
    "purl": ("purl",), "cpe": ("cpe",),
}


class DetectionChanged(Exception):
    """A submitted Check form no longer matches a saved detection."""


def requires(permission, *, post=None):
    """Declare route policy; the request guard enforces it centrally."""
    def decorate(function):
        function.dashboard_permissions = {"GET": permission, "POST": post or permission}
        return function
    return decorate


def _loopback(address):
    try:
        return ipaddress.ip_address(address or "").is_loopback
    except ValueError:
        return False


def _text(values, name: str, *, required=False, limit=256) -> str:
    if len(values.getlist(name)) > 1:
        abort(400)
    value = values.get(name, "").strip()
    if len(value) > limit or any(ord(char) < 32 for char in value) or (required and not value):
        abort(400)
    return value


def _cvss_severity(score: float | None) -> str:
    """Return the shared dashboard severity key for a CVSS score."""
    if score is None:
        return "unknown"
    if score >= 9:
        return "critical"
    if score >= 7:
        return "high"
    if score >= 4:
        return "medium"
    if score > 0:
        return "low"
    return "none"


def _query_form(web=None):
    """Validate one public identity, retaining the original text for redisplay."""
    posting = request.method == "POST"
    form = request.form if posting else request.args
    mode = form.get("mode", web["mode"] if web else "product")
    if web and mode != web["mode"]:
        abort(400)
    invalid = mode not in _QUERY_FIELDS or len(form.getlist("mode")) > 1
    if invalid:
        supplied = set(form) - {"mode", "version", "csrf"}
        mode = next((name for name, keys in _QUERY_FIELDS.items() if supplied <= set(keys)), "product")
    fields = _QUERY_FIELDS[mode]
    initial = web["fields"] if web else dict.fromkeys((*fields, "version"), "")
    if web and (typed := _text(request.args, "version")):
        initial = dict(initial, version=typed)
    values = {key: form.get(key, "") for key in initial} if posting else initial

    def error(key, message):
        return mode, values, None, {key: message}

    if invalid or (posting and set(form) - values.keys() - {"mode", "csrf"}):
        return error("mode", "Choose one query mode and enter only its fields.")
    if not posting:
        return mode, values, None, {}
    for key, value in values.items():
        limit = max(len(initial[key]), 2048 if key in {"purl", "cpe"} else 256)
        if len(form.getlist(key)) > 1:
            return error(key, "Enter just one value here.")
        if len(value) > limit:
            return error(key, f"Use at most {limit} characters.")
        if has_control_characters(value):
            return error(key, "Remove control characters from this field.")
        if key != "version" and not value.strip():
            return error(key, "Enter a value for this field.")
    try:
        target, = validate_records([dict(values, asset_id="manual-query")])
    except InventoryValidationError as exc:
        if "version contradict" in exc.issues[0].message:
            return error("version", f"Use the version in the {mode.upper()} or leave this field blank.")
        if mode == "cpe":
            return error("cpe", "Enter a complete CPE 2.3 name with a vendor and product.")
        if mode == "purl":
            return error("purl", "Enter a valid package URL such as pkg:npm/example.")
        return error(fields[0], "Check the name and remove invalid characters.")
    return mode, values, target, {}


def _query_result(scan: QueryResult) -> dict:
    """Count each CVE once, giving review priority over conflicting claims."""
    result = scan.to_dict()
    versioned = not unknown_release(scan.asset)
    catalogs = {"cisa_kev": "CISA KEV", "eu_kev": "EU KEV",
                "vulncheck_kev": "VulnCheck KEV", "shodan_cvedb_kev": "Shodan CVEDB"}
    unassigned = Counter()
    cves = {}
    for finding, row in zip(scan.findings, result["findings"]):
        vuln = finding.vulnerability
        if not versioned and finding.applicability != Applicability.NEEDS_REVIEW:
            row.update(applicability="needs_review", confidence="limited", reason="Compare the installed version.")
        ids = cve_ids(vuln)
        row["heading"] = cve_id(vuln.primary_id) or vuln.primary_id
        row["cves"] = ids
        if not ids:
            unassigned[row["applicability"]] += 1
        for key in ids:
            observed = scan.cves.get(key)
            if observed and observed.states:
                # Package assessments retain each alias's own state before a dispute flags the row.
                cves[key] = observed
                continue
            if key not in cves:
                cves[key] = QueryCVE(observed.best, observed.catalogs.copy()) if observed else QueryCVE()
            entry = cves[key]
            entry.states.add(Applicability(row["applicability"]))
            if len(ids) == 1:
                entry.consider(vuln)
                for source in catalogs:
                    if (flag := row["vulnerability"].get(source)) is not None:
                        entry.catalogs[source] = flag or entry.catalogs.get(source, False)

    for row in result["findings"]:
        ids = row.pop("cves")
        row["listings"] = [f"{key} · {catalogs[source]}" for key in ids
                           for source, listed in cves[key].catalogs.items() if listed]
        if row["applicability"] != "needs_review" and any(len(cves[key].states) > 1 for key in ids):
            row.update(applicability="needs_review", confidence="limited",
                       reason="Sources disagree on applicability. Check the evidence for this CVE.")

    active = [e for e in cves.values() if e.status != Applicability.NOT_AFFECTED]
    applies = sum(e.status == Applicability.AFFECTED for e in active)
    highest = max((e.best.cvss_score for e in active if e.best), default=None)
    enabled = {h.source for h in scan.source_health if h.status != "disabled"}
    required = {field for field in catalogs if field.removesuffix("_kev") in enabled or field in enabled}
    result["kev_lists"] = [label for field, label in catalogs.items()
                           if field in required or any(field in e.catalogs for e in active)]
    exploited = sum(any(e.catalogs.values()) for e in active)
    if not exploited and (not active or any(not e.catalogs or not required.issubset(e.catalogs) for e in active)):
        exploited = None
    result["findings"].sort(key=lambda row: (
        not row["listings"], row["vulnerability"]["cvss_score"] is None,
        -(row["vulnerability"]["cvss_score"] or 0), row["vulnerability"]["advisory_id"]))
    problems = {}
    for health in result["source_health"]:
        health.update(asset_id=scan.asset.asset_id, freshness="query observation")
        if health["status"] in {"failed", "degraded"}:
            label = "Failed" if health["status"] == "failed" else "Incomplete"
            if health["status"] == "degraded" and re.search(r"\b(limit|truncated|cap reached)\b", health["message"], re.I):
                label = "Cut off"
            problems.setdefault(label, []).append(health["source"])
    result.update(checked=datetime.now(timezone.utc).isoformat(), versioned=versioned,
                  applies=applies, review=len(active) - applies, exploited=exploited, cvedb_on="shodan_cvedb" in enabled,
                  highest=highest, severity=_cvss_severity(highest), unassigned=unassigned.total(),
                  other_affected=unassigned["affected"],
                  other_review=unassigned["needs_review"] + unassigned["coverage_unknown"],
                  unscored=sum(e.best is None for e in active), problems=problems)
    return result


def _unreadable_snapshot_directory(path: Path) -> bool:
    """Whether the Web snapshot folder cannot be checked; a missing one is empty."""
    from .dashboard_setup import _has_web_snapshot

    try:
        _has_web_snapshot(path)
    except OSError:
        return True
    return False


def _page_number(values, name="page") -> int:
    """Parse a bounded one-based page number the way the watch pages do."""
    raw = _text(values, name) or "1"
    if not raw.isascii() or not raw.isdigit() or not 1 <= int(raw) <= _FINDINGS_MAX_PAGE:
        abort(400)
    return int(raw)


def _asset_name(asset) -> str:
    """Prefer recognizable inventory labels. The ID remains the exact lookup key."""
    fields = asset.to_dict() if isinstance(asset, Asset) else asset
    product = (fields.get("product") or "").strip()
    vendor = (fields.get("vendor") or "").strip()
    if product:
        if vendor and not (product.casefold() + " ").startswith(vendor.casefold() + " "):
            return f"{vendor} {product}"
        return product
    if fields.get("commit"):
        repo = (fields.get("repository") or "").rstrip("/").rsplit("/", 1)[-1].removesuffix(".git")
        return f"{repo or 'Repository'} · commit {fields['commit'][:12]}"
    return (fields.get("purl") or fields.get("cpe") or fields.get("repository")
            or fields.get("system_id") or fields["asset_id"])


def _commit_only_identity(asset) -> bool:
    """An exact repository commit is identified without a release version."""
    fields = asdict(asset) if isinstance(asset, Asset) else asset
    return bool(fields.get("commit")) and not any(
        fields.get(name) for name in ("purl", "cpe", "ecosystem"))


_FINDING_BADGES = (
    ("affected", "Affected", "danger"),
    ("needs_review", "Needs review", "warning"),
    ("coverage_unknown", "Coverage unknown", "warning"),
    ("not_affected", "Not affected", "neutral"),
)
_FINDINGS_PAGE_SIZE = 100
_FINDINGS_MAX_PAGE = 100_000
_OBSERVATIONS = {"latest": "Confirmed in latest scan", "retained": "Retained observation",
                 "incomplete": "Check incomplete"}


def _observation_check(data, db, *, bulk):
    """A matching clock alone cannot prove that a scan observed this advisory."""
    latest = data["latest"]
    run = latest and latest["run_id"]
    attempt = data["attempt"]
    # Starting a retry does not restore coverage lost in a failed attempt.
    if attempt and attempt["status"] == "running" and not attempt["run_id"]:
        attempt = db.execute("SELECT * FROM scan_attempts WHERE status<>'running' OR run_id IS NOT NULL "
                             "ORDER BY rowid DESC LIMIT 1").fetchone()
    lost = (attempt and attempt["status"] == "failed" and not attempt["run_id"]
            and latest)
    keys = None
    if bulk:
        keys = {asset: set(json.loads(ids)) for asset, ids in db.execute(
            "SELECT asset_id, json_group_array(advisory_id) FROM scan_findings WHERE run_id=? GROUP BY asset_id", (run,))}

    def classify(row, check):
        asset, advisory = row["key"]
        advisory = advisory.strip().upper()
        observed = (latest and row["last_seen"] == latest["completed_at"] and not row.get("retained")
                    and row.get("scan_run", run) == run and (advisory in keys.get(asset, ()) if keys is not None else db.execute(
                        "SELECT 1 FROM scan_findings WHERE run_id=? AND asset_id=? AND advisory_id=?",
                        (run, asset, advisory)).fetchone()))
        if not observed:
            return "retained"
        if (not check or check.get("coverage") or lost or row["finding"]["applicability"] == "coverage_unknown"
                or check["asset"] != row["finding"]["asset"]):
            return "incomplete"
        return "latest"

    return classify, lost


def _mark_observations(rows, data, db):
    if not rows or "observation" in rows[0]:
        return
    classify, lost = _observation_check(data, db, bulk=len(rows) > _FINDINGS_PAGE_SIZE)
    checks = {item["asset"]["asset_id"]: item for item in data["assets"]}
    for row in rows:
        check = checks.get(row["key"][0])
        coverage = check and check.get("coverage")
        row["observation"] = classify(row, check)
        if row["observation"] == "retained":
            row["observation_reason"] = (
                "From the last successful scan. A newer scan is incomplete." if row.get("superseded") else
                "No matching scan for this inventory entry." if not row["current_inventory"] else
                "The latest check was incomplete. Current status is unknown." if coverage or lost else
                "The latest scan did not confirm this finding.")
        elif row["observation"] == "incomplete":
            row["observation_reason"] = ("Coverage needs review." if coverage == "needs_review" and not lost else
                                         "Current coverage is unknown.")
        if check and row["current_inventory"] and check.get("coverage_reason"):
            row["coverage_reason"] = check["coverage_reason"]
        row["observation_label"] = _OBSERVATIONS[row["observation"]]


def _finding_sort_key(row: dict) -> tuple:
    """Stable client and asset order; the state order stays inside each asset."""
    asset = row["finding"]["asset"]
    client = row["display_client"]
    asset_id = str(asset.get("asset_id") or "")
    return (client == "", client.casefold(), client, asset_id.casefold(), asset_id)


def _finding_badges(counts: Counter, limit: int | None = None) -> list[dict[str, str]]:
    """Applicability counts as text badges, in the page's reading order."""
    badges = [
        {"label": f"{counts[key]} " + ("need review" if key == "needs_review" and counts[key] > 1
                                      else label.lower()), "tone": tone}
        for key, label, tone in _FINDING_BADGES
        if counts[key]
    ]
    return badges[:limit] if limit is not None else badges


def _finding_groups(rows: list[dict], inventory: dict[str, Asset] | None = None) -> list[dict]:
    """Group filtered rows by client and asset without changing their order."""
    inventory = inventory or {}
    clients: dict[str | None, dict] = {}
    for row in rows:
        asset = row["finding"]["asset"]
        # Keep a disputed owner separate from an explicitly unassigned asset.
        name = "" if row.get("owner_conflict") else row["display_client"] or None
        client_group = clients.setdefault(name, {"assets": {}})
        asset_id = str(asset.get("asset_id") or "")
        asset_group = client_group["assets"].setdefault(
            asset_id, {"rows": []})
        asset_group["rows"].append(row)
    groups = []
    for name in sorted(
            clients, key=lambda value: (value is None, (value or "").casefold(), value or "")):
        source = clients[name]
        assets = []
        counts: Counter = Counter()
        for asset_id in sorted(source["assets"], key=lambda value: (value.casefold(), value)):
            asset_group = source["assets"][asset_id]
            asset_counts = Counter(
                row["finding"]["applicability"] for row in asset_group["rows"])
            counts.update(asset_counts)
            asset_group["count"] = len(asset_group["rows"])
            current_asset = inventory.get(asset_id)
            first = asset_group["rows"][0]
            if first.get("scan_run") and not matches_target(current_asset, first["finding"]["asset"]):
                # The live asset may have moved while its ID and software stayed the same.
                asset_group["changed"] = current_asset is not None
                current_asset = None
            observed = {
                Asset(**row["finding"]["asset"]).target_key
                for row in asset_group["rows"]
            }
            current_states = {bool(row.get("current_inventory")) for row in asset_group["rows"]}
            header_key = (current_asset.target_key if current_asset else
                          Asset(**asset_group["rows"][0]["finding"]["asset"]).target_key)
            asset_group["asset"] = (
                asdict(current_asset) if current_asset and not first.get("scan_run") else first["finding"]["asset"])
            asset_group["asset_id"] = asset_id
            asset_group["current"] = current_asset is not None
            asset_group["show_row_identity"] = (
                len(observed) > 1 or len(current_states) > 1 or
                any(key != header_key for key in observed))
            asset_group["show_section_history"] = (
                not asset_group["current"] and not asset_group["show_row_identity"])
            asset_group["badges"] = _finding_badges(asset_counts)
            assets.append(asset_group)
        groups.append({
            "name": name,
            "owner_conflict": name == "",
            "assets": assets,
            "asset_count": len(assets),
            "finding_count": sum(asset["count"] for asset in assets),
            "badges": _finding_badges(counts, limit=2),
        })
    return groups


def _report_inventory_stamp(inventory, snapshot_directory):
    """Identify inventory inputs without reading their contents."""
    paths = []
    if inventory.path is not None:
        paths.append(inventory.path)
        if manifest := configured_manifest_path(inventory):
            paths.append(manifest)
    if inventory.managed_directory is not None:
        paths.append(inventory.managed_directory)
        for path in inventory_files(inventory.managed_directory, configured=inventory.path):
            paths.extend((path, path.with_suffix(".client")))
    if inventory.web_snapshots:
        paths.append(snapshot_directory)
        paths.extend(sorted(snapshot_directory.glob("*.json")))
    stamps = []
    for path in paths:
        try:
            info = path.lstat()
        except FileNotFoundError:
            stamps.append((path, None))
        else:
            stamps.append((path, info.st_ino, info.st_dev, info.st_mode, info.st_size,
                           info.st_mtime_ns, info.st_ctime_ns, info.st_uid, info.st_nlink))
    return tuple(stamps)


def create_app(config: AppConfig, *, host: str = "127.0.0.1", jobs=None, session_app=None) -> Flask:
    running_version = package_version("cvebeacon")
    if not restore_marker.present(config.database_path.parent) and not config.can_serve:
        raise CVEBeaconError(
            "the dashboard requires an inventory or watch mode; add [inventory] path or set [watch] enabled = true"
        )
    users = UserStore(config.watch.users_database)
    account_mode = users.dashboard_accounts()
    if account_mode and not users.has_admin():
        LOG.error("Account store has no enabled administrator; recover locally with users add NAME --admin")
    encoded = None if account_mode else password_hash(config)
    auth = DashboardAuth(encoded, config.dashboard.session_lifetime_seconds) if encoded else None
    account_sessions = (session_app.extensions["account_sessions"] if session_app is not None else
                        AccountSessions(config.dashboard.session_lifetime_seconds, config.dashboard.session_idle_seconds))
    login_throttle = (session_app.extensions["account_login_throttle"] if session_app is not None else
                      AccountLoginThrottle())
    app = Flask(__name__)
    # Lets templates link to features that are not always registered.
    app.jinja_env.globals["has_endpoint"] = lambda name: name in app.view_functions
    @app.template_global()
    def system_name(asset):
        """Resolve saved web system keys locally, once per client per request."""
        fields = asset.to_dict() if isinstance(asset, Asset) else asset
        system = fields.get("system_id", "")
        client = fields.get("client")
        if not client or not re.fullmatch(r"web-[0-9a-f]{16}", system):
            return system
        from . import web_assets
        from .web_endpoints import canonical_endpoint
        from .web_inventory import web_system_id

        if not hasattr(g, "site_names"):
            g.site_names = {}
        if client not in g.site_names:
            hosts = g.site_names[client] = {}
            try:
                path, _ = web_assets.read_paths(config, client)
                document, _ = web_assets.read_allowlist(path, client)
                for entry in document["assets"]:
                    try:
                        _, host, _, _ = canonical_endpoint(entry)
                    except ValueError:
                        continue
                    hosts[web_system_id(document["client"], host)] = host
            except (CVEBeaconError, OSError, ValueError, UnicodeError):
                pass
        return g.site_names[client].get(system, system)

    app.jinja_env.globals["asset_name"] = _asset_name
    # Exact repository commits are assessed without a release version.
    app.jinja_env.globals["is_commit_only"] = _commit_only_identity
    app.jinja_env.globals["managed_inventory_enabled"] = config.managed_inventory
    # True only in account mode and with the named permission.
    app.jinja_env.globals["can"] = lambda permission: bool(
        getattr(g, "accounts", False)) and permission in (
            getattr(g, "permissions", None) or ())
    app.extensions["dashboard_auth"] = auth
    from .dashboard_imports import ImportResults
    app.extensions["import_results"] = (session_app.extensions["import_results"] if session_app is not None
                                        else ImportResults())
    app.extensions["account_sessions"] = account_sessions
    app.extensions["dashboard_users"] = users
    app.extensions["account_login_throttle"] = login_throttle
    wildcard = host in {"0.0.0.0", "::"}
    app.config.update(
        SECRET_KEY=session_app.secret_key if session_app is not None else secrets.token_bytes(32), DEBUG=False, TESTING=False,
        MAX_CONTENT_LENGTH=8192, MAX_FORM_MEMORY_SIZE=8192,
        SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Strict",
        SESSION_COOKIE_SECURE=config.dashboard.secure_cookie,
        SESSION_COOKIE_NAME="cvebeacon_session",
        TRUSTED_HOSTS=None if wildcard else list({host, "localhost", "127.0.0.1", "[::1]"}),
    )
    store = StateStore(config.database_path)
    from . import dashboard_calls, dashboard_decisions as decisions
    from .dashboard_home import HomeContextCache, _path_fingerprint
    from .dashboard_watch import register_watch
    app.extensions["client_asset_counts"] = HomeContextCache()
    finding_summaries = HomeContextCache()
    register_watch(app, config)

    @app.before_request
    def protect_request():
        g.restore_record = restore_marker.pending_restore(config)
        g.restore_warning = restore_marker.describe(config, g.restore_record)
        if g.restore_warning or request.endpoint == "query" or (
                request.endpoint == "client_inventory.inventory_add" and request.method == "POST"):
            g.read_only_storage = True
        if request.method in {"GET", "HEAD", "OPTIONS"} and (
                request.blueprint in {"web", "tech_report", "web_exposure"} or
                request.endpoint == "watch.client_progress" or
                request.path.startswith("/watch/clients/removed") or
                (request.endpoint is None and request.path.startswith("/web-assets/"))):
            # Permission failures and routing errors also render the shared navigation.
            g.read_only_storage = True
        writing = request.method not in {"GET", "HEAD", "OPTIONS"}
        restore_blocked = g.restore_warning and request.endpoint not in {"login", "logout", "backups.restore_backup"}
        if writing and not restore_blocked:
            from .update_transaction import ensure_ready
            try:
                ensure_ready("dashboard-write")
            except CVEBeaconError:
                return "Update recovery is in progress", 503
        nonlocal account_mode
        if isinstance(request.routing_exception, SecurityError):
            raise request.routing_exception
        if wildcard:
            from urllib.parse import urlsplit
            hostname = urlsplit("//" + request.host).hostname
            if hostname != "localhost":
                try:
                    ipaddress.ip_address(hostname or "")
                except ValueError:
                    abort(400)
        current_mode = users.dashboard_accounts()
        if account_mode and not current_mode:
            raise StateError("account store unavailable")
        account_mode = account_mode or current_mode
        g.accounts = account_mode
        g.user, g.permissions, g.entry, g.sid = None, frozenset(), None, None
        if account_mode:
            identifier = request.cookies.get(ACCOUNT_COOKIE)
            g.entry = account_sessions.get(identifier)
            if g.entry and g.entry.proof:
                try:
                    g.user, g.permissions = users.dashboard_identity(g.entry.proof)
                except ConfigurationError:
                    account_sessions.logout(identifier)
                    g.entry = None
            if g.entry:
                g.sid = identifier
            if request.endpoint not in {"login", "static", "bootstrap", "update_health"} and g.user is None:
                if writing and request.endpoint in {"client_inventory.review", "client_inventory.inventory_review"}:
                    session["interrupted_import"] = True
                return redirect(url_for("login"), code=303)
        else:
            if auth and request.endpoint not in {"login", "static", "update_health"}:
                if not auth.valid(session.get("auth_id")):
                    session.clear()
                    return redirect(url_for("login"), code=303)
        if writing and restore_blocked:
            return render_template("error.html", code=503, restore_blocked=True), 503
        if request.endpoint in {"client_inventory.upload", "client_inventory.inventory_upload"} and (
            not g.accounts or not {"view", "manage_inventory"} <= g.permissions
        ):
            abort(403)
        if writing:
            token = _text(request.form, "csrf", required=True)
            if account_mode:
                expected = g.entry.csrf if g.entry else ""
            else:
                expected = session.get("csrf", "")
            if not re.fullmatch(r"[0-9a-f]{64}", token) or not secrets.compare_digest(token, expected):
                abort(400)
        if request.endpoint and request.endpoint != "static":
            policy = getattr(app.view_functions[request.endpoint], "dashboard_permissions", {})
            permission = policy.get("GET" if request.method == "HEAD" else request.method)
            if permission is None and request.method != "OPTIONS":
                abort(403)
            if account_mode:
                if permission == "admin":
                    if g.user is None or not g.user.is_admin:
                        abort(403)
                elif permission not in {None, "public", "self"}:
                    needed = {permission} if isinstance(permission, str) else set(permission)
                    if not needed <= g.permissions:
                        abort(403)

    @app.context_processor
    def shared():
        if getattr(g, "accounts", False):
            if g.entry is None:
                g.sid, g.entry = account_sessions.issue()
                g.set_account_cookie = True
            return {"csrf": g.entry.csrf, "auth_enabled": True,
                    "authenticated": g.user is not None, "accounts": True,
                    "current_user": g.user, "permissions": g.permissions}
        if "csrf" not in session:
            session["csrf"] = secrets.token_hex(32)
        return {"csrf": session["csrf"], "auth_enabled": auth is not None,
                "authenticated": bool(auth and auth.valid(session.get("auth_id")))}

    @app.context_processor
    def inventory_state():
        try:
            if getattr(g, "read_only_storage", False):
                configured = config.inventory is not None or config.has_managed_dashboard
            else:
                configured = config.effective_inventory is not None
        except Exception as exc:
            # Pages that read the inventory report the failure themselves.
            LOG.error("inventory state could not be checked (%s)", type(exc).__name__)
            configured = config.inventory is not None or config.managed_inventory
        return {"inventory_configured": configured}

    @app.get("/healthz")
    @requires("public")
    def update_health():
        if not _loopback(request.remote_addr):
            abort(403)
        return {"status": "ok", "version": running_version, "pid": os.getpid()}

    @app.route("/login", methods=["GET", "POST"])
    @requires("public")
    def login():
        if g.accounts:
            failed = False
            if request.method == "POST":
                name = request.form.getlist("username")
                password = request.form.getlist("password")
                proof = login_throttle.authenticate(users, request.remote_addr or "unknown",
                                                    name[0] if len(name) == 1 else None,
                                           password[0] if len(password) == 1 else None)
                if proof:
                    try:
                        identifier, entry = account_sessions.issue(proof)
                    except ConfigurationError:
                        return render_template("login.html", failed=True), 401
                    account_sessions.logout(g.sid)
                    g.sid, g.entry = identifier, entry
                    g.set_account_cookie = True
                    interrupted = session.get("interrupted_import")
                    session.clear()
                    if interrupted:
                        _, permissions = users.dashboard_identity(proof)
                        if "view" in permissions:
                            session["review_import"] = True
                            if config.managed_inventory and "manage_inventory" in permissions:
                                return redirect(url_for("client_inventory.inventory_add"), code=303)
                            return redirect(url_for("client_inventory.index"), code=303)
                    return redirect(url_for("overview"), code=303)
                failed = True
            return render_template("login.html", failed=failed), 401 if failed else 200
        if auth is None:
            return redirect(url_for("overview"), code=303)
        failed = False
        if request.method == "POST":
            values = request.form.getlist("password")
            identifier = auth.login(request.remote_addr or "unknown", values[0] if len(values) == 1 else None)
            if identifier:
                auth.logout(session.get("auth_id"))
                session.clear()
                session["auth_id"] = identifier
                session["csrf"] = secrets.token_hex(32)
                return redirect(url_for("overview"), code=303)
            failed = True
        return render_template("login.html", failed=failed), 401 if failed else 200

    @app.post("/logout")
    @requires("self")
    def logout():
        if g.accounts:
            users.record_logout(g.entry.proof)
            account_sessions.logout(g.sid)
            g.sid = None
            g.set_account_cookie = True
            session.clear()
            return redirect(url_for("login"), code=303)
        if auth:
            auth.logout(session.get("auth_id"))
        session.clear()
        return redirect(url_for("login" if auth else "overview"), code=303)

    @app.after_request
    def headers(response):
        if getattr(g, "set_account_cookie", False):
            if g.sid:
                response.set_cookie(ACCOUNT_COOKIE, g.sid, httponly=True, samesite="Strict",
                                    secure=config.dashboard.secure_cookie)
            else:
                response.delete_cookie(ACCOUNT_COOKIE, httponly=True, samesite="Strict",
                                       secure=config.dashboard.secure_cookie)
        response.headers["Content-Security-Policy"] = "default-src 'none'; style-src 'self'; script-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Cache-Control"] = "no-store"
        return response

    @app.errorhandler(InventoryUnavailable)
    def unavailable_inventory(exc):
        return render_template("error.html", code=503, message=str(exc)), 503

    @app.errorhandler(DetectionChanged)
    def changed_detection(exc):
        # A manual retry must not inherit the obsolete site or client.
        mode, values, _, _ = _query_form()
        return render_template("query.html", changed_client=request.args["client"], mode=mode,
                               values=values, errors={}), 409

    @app.errorhandler(Exception)
    def error(exc):
        if isinstance(exc, SecurityError):
            return "Invalid request host.", 400
        code = exc.code if isinstance(exc, HTTPException) else 503
        if not isinstance(exc, HTTPException):
            LOG.error("dashboard request failed (%s)", type(exc).__name__)
        message = exc.MESSAGE if isinstance(exc, PasswordCheckUnavailable) else None
        return render_template("error.html", code=code, message=message), code

    def snapshot(*, home: bool = False, inventory_config=None, inventory_resolved: bool = False,
                 parts=SNAPSHOT_PARTS, summarize_findings: bool = False,
                 asset_id: str | None = None, now: datetime | None = None, db=None, prior=None,
                 reuse_summaries=False, pinned=None):
        vulncheck_on = config.vulncheck_active()
        cvedb_on = config.cvedb_active()
        now = now or datetime.now(timezone.utc)
        if "findings" in parts and (prior or (not home and "dismiss_findings" in g.permissions)):
            parts = parts | {"reviews"}
        if "findings" in parts:
            parts = parts | {"observations"}
        cache = None
        if reuse_summaries and not g.restore_warning:
            # Capture before the first read in this transaction. Never publish
            # a snapshot if a writer changed the database while we read it.
            stamp = _path_fingerprint(config.database_path)

            def cache(run_id, records):
                def key():
                    return (run_id, stamp) if stamp == _path_fingerprint(config.database_path) else object()

                return finding_summaries.get(key, lambda: tuple(records()))

        data = store.dashboard_snapshot(
            include_cvedb_only=cvedb_on,
            include_vulncheck=vulncheck_on,
            include_coverage_weeks=home,
            parts=parts - {"findings"} if pinned else parts,
            review_keys=prior or (),
            summarize_findings=summarize_findings,
            summary_cache=cache,
            summarize_health=home,
            asset_id=asset_id,
            now=now,
            db=db,
        )
        if pinned:
            if pinned["scan_run"] and (not data["successful"] or data["successful"]["run_id"] != pinned["scan_run"]):
                abort(410)
            # The current alert baseline can retain newer enrichment from a
            # different observation. Use the saved answer throughout this view.
            data["cvedb_on"] = cvedb_on
            data["findings"] = store.client_scan_findings(
                db, data, pinned["scan_client"], identifier=pinned["exact_cve"])
            for row in data["findings"]:
                if prior and row["key"] in prior:
                    saved = store.saved_review(db, row)
                    if saved is not None:
                        row["stored"] = saved
                    else:
                        row["finding"]["invalid_details"] = True
                        data["findings_incomplete"] = True
        data["health"] = filter_health(
            data["health"], vulncheck=vulncheck_on, cvedb=cvedb_on
        )
        inventory = inventory_config if inventory_resolved else config.effective_inventory
        data["inventory_warnings"] = []
        snapshot_unreadable = bool(
            home and inventory is not None and inventory.web_snapshots
            and _unreadable_snapshot_directory(config.database_path.parent / "web-inventory")
        )
        if inventory is not None and not snapshot_unreadable:
            try:
                if home:
                    stamp = _report_inventory_stamp(inventory, config.database_path.parent / "web-inventory")
                assets = {asset.asset_id: asset for asset in load_inventory(
                    inventory, snapshot_directory=config.database_path.parent / "web-inventory",
                    managed_warnings=data["inventory_warnings"],
                ) if asset_id in {None, asset.asset_id}}
                data["inventory_error"] = False
            except (CVEBeaconError, OSError, UnicodeError):
                assets = {}
                data["inventory_error"] = True
        else:
            assets = {}
            data["inventory_error"] = snapshot_unreadable
        data["partial_snapshot"] = PARTIAL_SNAPSHOT in data["inventory_warnings"]
        data["inventory_incomplete"] = bool(
            data["inventory_error"] or data["inventory_warnings"]
        )
        if home and inventory is not None and not data["inventory_incomplete"]:
            # The directory can reuse the counts from this exact inventory revision.
            app.extensions["client_asset_counts"].get(
                stamp, lambda: Counter(asset.client.casefold() for asset in assets.values())
            )
        if not home:
            data["inventory"] = assets
        data["categories"] = Counter(asset.category or "Uncategorized" for asset in assets.values())
        latest, attempt = data["latest"], data["attempt"]
        data["stale"] = bool(latest and _old(latest["completed_at"], now))
        data["failed"] = bool(latest and latest["status"] != "completed") or bool(attempt and attempt["status"] != "completed")
        data["unfinished"] = bool(attempt and attempt["status"] == "running")

        observed_assets = {}
        for item in data["assets"]:
            asset = item["asset"]
            if matches_target(assets.get(asset["asset_id"]), asset):
                observed_assets[asset["asset_id"]] = item

        coverage = []
        unknown_coverage = 0
        coverage_review = 0
        for identifier, asset in assets.items():
            observation = observed_assets.get(identifier)
            current_coverage = observation.get("coverage") if observation else None
            if current_coverage == "coverage_unknown" or observation is None:
                unknown_coverage += 1
            if current_coverage == "needs_review":
                coverage_review += 1
            if not home:
                coverage.append({
                    "asset": asset.to_dict(),
                    "observed": observation is not None,
                    "coverage": current_coverage if observation else "coverage_unknown",
                    "reason": (
                        observation.get("coverage_reason")
                        if observation else "No scan observation for this inventory identity/version"
                    ),
                })
        if not home:
            data["coverage"] = coverage

        affected = needs_review = 0
        if home:
            from .dashboard_home import Attention

            attention = Attention(vulncheck=vulncheck_on, cvedb=cvedb_on)
            classify, _ = _observation_check(data, db, bulk=True)
            data["observations"] = {"affected": Counter(), "needs_review": Counter()}
        affected_severity = Counter()
        kev_assets = {"cisa": set(), "eu": set(), "vulncheck": set()}
        kev_observations = {name: Counter() for name in kev_assets}
        cisa_kev = set()
        eu_kev = set()
        vulncheck_kev = set()
        unknown_cisa, unknown_eu, unknown_vulncheck = set(), set(), set()
        findings = []
        previous_asset = previous_id = None
        for row in data["findings"]:
            finding = row["finding"]
            if not cvedb_on and is_cvedb_only(finding):
                continue
            asset = finding["asset"]
            # Adjacent summaries share the decoded asset, even across many advisories.
            identifier = row["key"][0]
            if asset is not previous_asset or identifier != previous_id:
                previous_asset, previous_id = asset, identifier
                observed = observed_assets.get(identifier)
                live = assets.get(identifier)
                current = observed is not None and (
                    asset == observed["asset"] or matches_target(live, asset))
                version_missing = current and unknown_release(live)
                if not home:
                    # Group reassigned history with the same product, retaining the scanned owner.
                    owner = (asset.get("client") or "").strip()
                    if current or (live and live.client != owner and matches_target(live, asset, check_owner=False)):
                        owner = live.client
            if not pinned and version_missing and finding["applicability"] == "affected":
                finding["applicability"] = "needs_review"
                finding["reason"] = VERSION_UNKNOWN_REASON
            if not home or (prior and row["key"] in prior):
                row["current_inventory"] = current
                findings.append(row)
            if not home:
                if not summarize_findings:
                    row["stored"] = finding
                    row["finding"] = filter_payload(finding, vulncheck=vulncheck_on, cvedb=cvedb_on)
                if not pinned:
                    row["display_client"] = owner
            elif current:
                status = finding["applicability"]
                if status in data["observations"]:
                    observation = classify(row, observed)
                    data["observations"][status][observation] += 1
                    if prior and row["key"] in prior:
                        row["attention_observation"] = observation
                    else:
                        attention.add(row, observation)
                if finding["applicability"] == "affected":
                    affected += 1
                    affected_severity[_cvss_severity(finding["vulnerability"].get("cvss_score"))] += 1
                elif finding["applicability"] == "needs_review":
                    needs_review += 1
                vulnerability = finding["vulnerability"]
                cve_id = vulnerability.get("cve_id")
                if isinstance(cve_id, str) and cve_id.strip():
                    cve_id = cve_id.strip()
                    if vulnerability.get("cisa_kev") is True:
                        cisa_kev.add(cve_id)
                        if status == "affected":
                            kev_assets["cisa"].add(identifier)
                            kev_observations["cisa"][observation] += 1
                    elif vulnerability.get("cisa_kev") is None:
                        unknown_cisa.add(cve_id)
                    if vulnerability.get("eu_kev") is True:
                        eu_kev.add(cve_id)
                        if status == "affected":
                            kev_assets["eu"].add(identifier)
                            kev_observations["eu"][observation] += 1
                    elif vulnerability.get("eu_kev") is None:
                        unknown_eu.add(cve_id)
                    if vulncheck_on and vulnerability.get("vulncheck_kev") is True:
                        vulncheck_kev.add(cve_id)
                        if status == "affected":
                            kev_assets["vulncheck"].add(identifier)
                            kev_observations["vulncheck"][observation] += 1
                    elif vulncheck_on and vulnerability.get("vulncheck_kev") is None:
                        unknown_vulncheck.add(cve_id)
        for row in data["health"] if not home else ():
            row["freshness"] = "stale" if _old(row["checked_at"], now) else "cached observation"
        data["vulncheck_on"] = vulncheck_on
        data["cvedb_on"] = cvedb_on
        data["counts"] = {"Assets": len(assets), "Affected findings": affected, "Needs review": needs_review,
            "Coverage unknown assets": unknown_coverage,
            "Assets needing coverage review": coverage_review,
            "CISA KEV CVEs": len(cisa_kev),
            "EU KEV CVEs": len(eu_kev)}
        data["affected_severity"] = dict(affected_severity)
        data["kev_observations"] = kev_observations
        data["kev_assets"] = {name: len(ids) for name, ids in kev_assets.items()}
        data["kev_unknown"] = {
            "CISA KEV CVEs": len(unknown_cisa - cisa_kev),
            "EU KEV CVEs": len(unknown_eu - eu_kev),
            "VulnCheck KEV CVEs": len(unknown_vulncheck - vulncheck_kev),
        }
        if vulncheck_on:
            data["counts"]["VulnCheck KEV CVEs"] = len(vulncheck_kev)
        data["findings"] = findings
        if home:
            if prior:
                # Wait until decisions have been checked before ranking these rows.
                review = data.copy()
                # Ended decisions can refer to history, but the cards count current exposures only.
                decisions.assess(config, review, prior, now, assets, db)
                data["dismissed"] = sum(row["current_inventory"] and row["dismissed"] for row in findings)
                data["ended"] = review["ended"]
                data["findings_incomplete"] = review["findings_incomplete"]
                for row in findings:
                    if "attention_observation" in row and not row["dismissed"]:
                        attention.add(row, row["attention_observation"])
            data["attention"] = attention
            for key in ("changes", "runs"):
                data.pop(key)
            data["findings"] = []
            data["assets"] = []
        return data

    @app.template_global()
    def finding_counts(*, cve=None, client=None, scan_run=None):
        """Use the same visible rows and client assignments as the two Findings links."""
        from .clients import _read

        def read(db):
            data = snapshot(parts={"findings", "assets"}, summarize_findings=True, db=db,
                            reuse_summaries=True)
            rows = data["findings"]
            if client:
                if not data["successful"] or data["successful"]["run_id"] != scan_run:
                    return dict(replaced=True)
                total = sum(row["display_client"].casefold() == client.casefold() for row in rows)
                latest = store.client_scan_findings(db, data, client)
                return None if data["findings_incomplete"] else dict(latest=len(latest), total=total)
            owners = Counter(row["display_client"].casefold() for row in rows
                             if cve in {v.upper() for v in finding_ids(row["finding"]["vulnerability"])})
            return dict(total=owners.total(), unassigned=owners[""], clients=len(owners.keys() - {""}),
                        incomplete=data["findings_incomplete"])

        try:
            if getattr(g, "read_only_storage", False):
                return None
            if cve and not config.database_path.exists():
                return dict(total=0, incomplete=False)
            return _read(config.database_path, read, None)
        except CVEBeaconError:
            return None

    decisions.register(app, config, users, store, snapshot, lambda: datetime.now(timezone.utc))
    if config.dashboard.client_contacts:
        dashboard_calls.register(app, config, users, store, snapshot, lambda: datetime.now(timezone.utc))

    def mark_findings(rows, data, now, db):
        """Say which findings are for the current inventory and the latest scan."""
        _mark_observations(rows, data, db)
        for row in rows:
            if row.get("scan_run"):
                row["blocked"] = "Check the latest finding before making a decision."
            elif "dismiss_findings" in g.permissions:
                row["blocked"] = decisions.blocked(data, row, Asset(**row["finding"]["asset"]), confirm_in=db)
            observed = (row["finding"]["asset"].get("client") or "").strip()
            if row.get("owner_conflict"):
                row["current_inventory"] = False
            elif row["display_client"] != observed:
                row["scanned_for"] = observed or "No client"
            row["stale"] = _old(row["last_seen"], now)
        return rows

    def inventory_required(title: str, *, status: int = 200):
        return render_template("inventory_required.html", title=title), status

    @app.get("/")
    @requires("view")
    def overview():
        from .dashboard_setup import Viewer, gather
        from .dashboard_home import (
            build_home_context,
            cached_home_context,
            home_cache_key,
            unavailable_home_context,
        )

        inventory_config = None
        inventory_configured = config.inventory is not None or config.managed_inventory
        links = {
            "findings": url_for("findings", applicability="affected", current="yes"),
            "review": url_for("findings", applicability="needs_review", current="yes"),
            "coverage": url_for("findings", view="coverage", coverage="coverage_unknown"),
            "inventory": url_for("client_inventory.index"),
            "alerts": url_for("watch.events", state="attention"),
        }

        def build():
            now = datetime.now(timezone.utc)
            with store.reading() as db:
                prior = decisions.latest(users) if newest else {}
                data = snapshot(
                    home=True, prior=prior,
                    inventory_config=inventory_config,
                    inventory_resolved=True,
                    summarize_findings=True,
                    now=now, db=db,
                )
            if newest is None or prior is None or g.restore_warning:
                data["attention"] = None
            home = build_home_context(
                config,
                data,
                app.extensions["dashboard_watch"]["store"],
                inventory_configured=inventory_configured,
                links=links,
                now=now,
            )
            return data, home

        try:
            # Resolve inside the guard so an unreadable inventory directory
            # shows Could not check instead of an error page or a cached count.
            inventory_config = config.effective_inventory
            inventory_configured = inventory_config is not None
            newest = 0 if g.restore_warning else decisions.newest(users)
            now = datetime.now(timezone.utc)

            data, home = cached_home_context(app, lambda: (home_cache_key(config), newest, now.date()), build)
        except Exception as exc:
            LOG.error("home metrics could not be checked (%s)", type(exc).__name__)
            data = {
                "home_scan_error": True,
                "inventory_warnings": [],
                "inventory_error": False,
                "inventory_incomplete": False,
                "latest": None,
                "successful": None,
                "attempt": None,
                "stale": True,
                "failed": False,
                "unfinished": False,
                "inventory": {},
                "categories": {},
                "findings": [],
                "assets": [],
                "health": [],
                "coverage": [],
                "counts": {},
                "events": [],
                "deliveries": [],
                "delivery_counts": [],
            }
            home = unavailable_home_context(
                inventory_configured=inventory_configured,
                watch_enabled=config.watch.enabled,
                links=links,
            )
        return render_template(
            "overview.html",
            data=data,
            interrupted=data["attempt"] and data["attempt"]["message"] == INTERRUPTED_SCAN,
            clock_warning=scan_clock_warning(data.get("latest_scan_time"), datetime.now(timezone.utc)),
            home=home,
            setup=gather(config, viewer=Viewer.from_flask(app)),
        )

    def imported_assets(job_id, run_id, data=None):
        """Offer the job link only when Findings can verify every imported row."""
        from .dashboard_imports import fingerprint

        saved = app.extensions["import_results"].rows(g.sid, job_id, run_id)
        if not saved:
            return set()
        if data is None:
            from .clients import _read

            try:
                data = _read(config.database_path, lambda db: snapshot(parts={"assets"}, db=db), None)
            except CVEBeaconError:
                # The job status and log are still available without this optional link.
                return set()
            if data is None:
                return set()
        run = data["latest"]
        if not run or run["run_id"] != run_id or run["status"] != "completed":
            return set()
        imported = set()
        for check in data["assets"]:
            asset = check["asset"]
            current = data["inventory"].get(asset["asset_id"])
            if current and current.to_dict() == asset and fingerprint(asset) in saved:
                imported.add(asset["asset_id"])
        return imported if len(imported) == len(saved) else set()

    @app.get("/findings")
    @requires("view")
    def findings():
        if config.effective_inventory is None:
            from .clients import latest_successful_scan
            if latest_successful_scan(config.database_path) is None:
                return inventory_required("Findings")
        vulncheck_on = config.vulncheck_active()
        filter_keys = [
            "work", "review_event", "current", "successful", "scan_client", "import_job", "observation", "client", "exact_asset", "exact_advisory", "exact_cve",
            "q", "asset", "vendor", "product", "version", "category", "system_id", "ecosystem",
            "purl", "advisory", "cve", "applicability", "cvss", "severity", "cisa", "eu",
        ]
        if vulncheck_on:
            filter_keys.append("vulncheck")
        filters = {key: _text(request.args, key, limit=MAX_CONTRACT_TEXT if key == "exact_asset" else 256)
                   for key in filter_keys}
        if filters["work"] not in {"", "open", "dismissed", "ended"}:
            abort(400)
        if filters["observation"] and filters["observation"] not in _OBSERVATIONS:
            abort(400)
        if filters["successful"] not in {"", "yes", "unassigned"} or (filters["successful"] and filters["scan_client"]):
            abort(400)
        successful = filters["successful"] or filters["scan_client"]
        home_run = _text(request.args, "home_run", limit=64)
        scan_run = _text(request.args, "scan_run", limit=64)
        if scan_run and not (successful or filters["import_job"]):
            abort(400)
        filters["scan_run"] = scan_run
        if successful and filters["current"]:
            abort(400)
        import_job = filters["import_job"]
        if import_job and (filters["current"] or successful or not re.fullmatch(r"[1-9][0-9]{0,18}", import_job)):
            abort(400)
        if import_job and not scan_run:
            abort(410)
        review_key = None
        if anchor := filters["review_event"]:
            if not re.fullmatch(r"[1-9][0-9]{0,18}", anchor) or int(anchor) > 2**63 - 1:
                abort(400)
            event = store.history_event(int(anchor))
            if not event or (review_key := version_group(event["finding"])) is None:
                abort(404)
            summary = VersionSummary.from_asset(event["finding"]["asset"])
            review_label = f"{summary.product} · {summary.client or 'No client'}"
        view = _text(request.args, "view")
        web_asset = filters["exact_asset"] if filters["current"] == "web" else ""
        if view not in {"", "coverage"} or (filters["current"] not in {"", "yes"} and not web_asset):
            abort(400)
        page = _page_number(request.args)
        coverage = _text(request.args, "coverage")
        if coverage not in {"", "all", "needs_review", "coverage_unknown"}:
            abort(400)
        findings_page = _page_number(request.args, "findings_page") if "findings_page" in request.args else None
        if filters["applicability"] not in {"", *(item.value for item in Applicability)}:
            abort(400)
        if filters["severity"] not in {"", "critical", "high", "medium", "low", "none", "unknown"}:
            abort(400)
        kev_filters = (("cisa", "cisa_kev"), ("eu", "eu_kev")) + (
            (("vulncheck", "vulncheck_kev"),) if vulncheck_on else ()
        )
        if any(filters[key] not in {"", "yes", "no", "unknown"} for key, _ in kev_filters):
            abort(400)
        try:
            minimum = float(filters["cvss"]) if filters["cvss"] else None
            if minimum is not None and (not math.isfinite(minimum) or not 0 <= minimum <= 10):
                raise ValueError
        except ValueError:
            abort(400)
        asset_keys = ("asset", "vendor", "product", "version", "category", "system_id", "ecosystem", "purl")
        field_keys = (*asset_keys, "advisory", "cve")

        def kev_label(value):
            return "unknown" if value is None else "yes" if value else "no"

        wanted = {key: filters[key].casefold() for key in field_keys if filters[key]}
        query = filters["q"].casefold()
        advisory_query = re.match(r"(cve|euvd|ghsa)-", query)

        client = filters["client"].casefold()
        search = wanted or query or client or filters["exact_asset"] or filters["exact_advisory"] or filters["exact_cve"]

        @lru_cache(maxsize=512)
        def search_ids(identifiers):
            return (" ".join(identifiers), " ".join(value for value in identifiers if value.startswith("CVE-")))

        def text_matches(asset, vuln, label):
            if client and client != label.casefold():
                return False
            if filters["exact_asset"] and filters["exact_asset"] != asset["asset_id"]:
                return False
            if vuln and filters["exact_advisory"] and filters["exact_advisory"] != (vuln.get("advisory_id") or vuln.get("cve_id")):
                return False
            if vuln and not successful and filters["exact_cve"] and filters["exact_cve"].upper() not in {
                    value.upper() for value in finding_ids(vuln)}:
                return False
            if not (wanted or query):
                return True
            advisory, cve = search_ids(tuple(sorted(finding_ids(vuln))))
            fields = {"asset": asset["asset_id"], "client": label or "No client", **{key: asset.get(key, "") for key in asset_keys[1:]},
                      "advisory": advisory, "cve": cve}
            if fields["system_id"].startswith("web-") and (query or "system_id" in wanted):
                name = system_name(asset)
                if name != fields["system_id"]:
                    fields["system_id"] += " " + name
            return (all(value in str(fields[key]).casefold() for key, value in wanted.items()
                        if vuln or key in asset_keys)
                    and (not vuln and advisory_query
                         or query in " ".join(str(value) for value in fields.values()).casefold()))

        active_kev = [(filters[key], field) for key, field in kev_filters if filters[key]]

        def matches(row):
            finding = row["finding"]
            vuln = finding["vulnerability"]
            if row.get("owner_conflict") and (client or filters["successful"] == "unassigned"):
                return False
            if filters["successful"] == "unassigned" and row["display_client"].strip():
                return False
            if filters["current"] and not row["current_inventory"]:
                return False
            if filters["applicability"] and finding["applicability"] != filters["applicability"]:
                return False
            if review_key is not None and version_group(finding) != review_key:
                return False
            score = vuln["cvss_score"]
            if minimum is not None and (score is None or score < minimum):
                return False
            if filters["severity"] and _cvss_severity(score) != filters["severity"]:
                return False
            for expected, field in active_kev:
                if kev_label(vuln.get(field)) != expected:
                    return False
            return not search or text_matches(finding["asset"], vuln, row["display_client"])

        now = datetime.now(timezone.utc)
        with store.reading() as db:
            if filters["scan_client"]:
                from .clients import latest_successful_scan, scan_client_name

                scan = latest_successful_scan(db)
                if scan:
                    name = scan_client_name(db, scan.run_id, filters["scan_client"])
                    filters["scan_client"] = name or filters["scan_client"]
            prior = decisions.latest(users)
            data = snapshot(parts={"findings", "assets"}, summarize_findings=True, now=now, db=db, prior=prior,
                            asset_id=web_asset or None, reuse_summaries=not (web_asset or scan_run),
                            pinned=filters if scan_run or successful else None)
            if web_asset:
                from .tech_report import _read_findings

                # Follow the same target and source checks as the Products count,
                # in this page's read transaction, including equivalent npm forms.
                asset = data["inventory"].get(web_asset)
                results, capped = _read_findings(config.database_path, {web_asset: asset} if asset else {},
                                                 cvedb=data["cvedb_on"], db=db)
                if capped:
                    abort(503)
                included = {item["advisory_id"]: item["applicability"] for item in results.get(web_asset, ())}
                for row in data["findings"]:
                    advisory = row["key"][1]
                    row["current_inventory"] = advisory in included
                    if row["current_inventory"]:
                        row["finding"]["applicability"] = included[advisory]
            if prior is None:
                data["decision_error"] = decisions.UNAVAILABLE
            if not g.accounts or prior is None:
                filters["work"] = ""
            dismissed = decisions.assess(config, data, prior, now, data["inventory"], db)
            source = data["findings"]
            imported = None
            if import_job:
                imported = imported_assets(int(import_job), scan_run, data)
                if not imported:
                    abort(410)
                source = [row for row in source if row["key"][0] in imported]
                _mark_observations(source, data, db)
                source = [row for row in source if row["observation"] != "retained"]
            exposure = list(filter(matches, source))
            if home_run and (not data["latest"] or data["latest"]["run_id"] != home_run or not exposure):
                abort(410)
            if filters["observation"]:
                _mark_observations(exposure, data, db)
                exposure = [row for row in exposure if row["observation"] == filters["observation"]]
            work = filters["work"]

            def in_work_list(row):
                if work == "ended":
                    return row.get("ended")
                return row.get("dismissed", False) == (work == "dismissed")

            rows = sorted(filter(in_work_list, exposure) if work else exposure, key=_finding_sort_key)
            # Saved scan links stay within the same client, alert or import selection.
            if scan_run or successful:
                dismissed = sum(bool(row.get("dismissed")) for row in exposure)
                data["ended"] = sum(bool(row.get("ended")) for row in exposure)
            hidden = dismissed - sum(row.get("dismissed", False) for row in rows) if dismissed else 0
            total_pages = max(1, (len(rows) + _FINDINGS_PAGE_SIZE - 1) // _FINDINGS_PAGE_SIZE)
            start = (min(page, total_pages) - 1) * _FINDINGS_PAGE_SIZE
            selected = [] if view == "coverage" else rows[start:start + _FINDINGS_PAGE_SIZE]
            page_rows = []
            for row, payload in zip(selected, store.finding_payloads(db, selected)):
                if payload is None:
                    data["findings_incomplete"] = True
                    continue
                payload["applicability"] = row["finding"]["applicability"]
                payload["reason"] = row["finding"]["reason"]
                if successful and filters["exact_cve"] and filters["exact_cve"].upper() not in {
                        value.upper() for value in finding_ids(payload["vulnerability"])}:
                    row["saved_alias"] = filters["exact_cve"]
                row["stored"] = payload
                row["finding"] = filter_payload(payload, vulncheck=vulncheck_on, cvedb=data["cvedb_on"])
                page_rows.append(row)
            if len(page_rows) != len(selected):
                rows[start:start + len(selected)] = page_rows
            mark_findings(page_rows, data, now, db)
            if config.dashboard.client_contacts and g.accounts and page_rows:
                call_data = (snapshot(parts={"assets", "findings"}, summarize_findings=True, now=now, db=db)
                             if web_asset else data)
                # Another person can save an entry while this page is read. Take the time again.
                dashboard_calls.attach(config, users, db, call_data, page_rows, datetime.now(timezone.utc))
        summary_counts = Counter(row["finding"]["applicability"] for row in exposure)
        cisa = Counter(row["finding"]["vulnerability"].get("cisa_kev") for row in exposure)
        # Older Coverage links use applicability. Keep the finding filter separate on round trips.
        scope = coverage if view == "coverage" else ""
        if view == "coverage" and not scope and filters["applicability"] in {"coverage_unknown", "needs_review"}:
            scope = filters["applicability"]
        data["coverage"] = [row for row in data["coverage"] if row["coverage"] and
            (imported is None or row["asset"]["asset_id"] in imported) and
            (filters["successful"] != "unassigned" or not row["asset"]["client"].strip()) and
            (not filters["scan_client"] or row["asset"]["client"].casefold() == filters["scan_client"].casefold()) and
            (review_key is None or version_product(row["asset"]) == review_key) and
            scope in {"", "all", row["coverage"]} and
            (not search or text_matches(row["asset"], {}, row["asset"]["client"]))]

        def findings_url(**changes):
            values = {key: value for key, value in filters.items() if value}
            if changes.get("view") == "coverage" and view == "coverage":
                values.update(coverage=coverage or None, findings_page=findings_page)
            for key, value in changes.items():
                if value:
                    values[key] = value
                else:
                    values.pop(key, None)
            if not (values.get("scan_client") or values.get("successful") or values.get("import_job")):
                values.pop("scan_run", None)
            return url_for("findings", **values)

        back = findings_url(page=page if "page" in request.args else None)
        for row in page_rows:
            row["back"] = back if len(back) <= 16384 else url_for("findings")

        def summary_url(applicability=None):
            # Counts link to their matching rows. A zero offers a different list.
            key, value = ("applicability", applicability) if applicability else ("cisa", "yes")
            count = summary_counts[applicability] if applicability else cisa[True]
            if count:
                return findings_url(work="", **{key: value})
            if filters[key] == value:
                return findings_url()
            return findings_url(applicability=applicability, cisa="" if applicability else "yes")

        summary = [
            {"label": "Affected findings", "filter_label": "Affected", "value": summary_counts["affected"],
             "help": "", "tone": "critical",
             "url": summary_url("affected")},
            {"label": "Findings needing review", "filter_label": "Needs review", "value": summary_counts["needs_review"],
             "help": "A person must decide", "tone": "warning",
             "url": summary_url("needs_review")},
            {"label": "Findings with unknown coverage", "filter_label": "Coverage unknown", "value": summary_counts["coverage_unknown"],
             "help": "The scan could not check these", "tone": "warning",
             "url": summary_url("coverage_unknown")},
            {"label": "CISA KEV findings", "filter_label": "CISA KEV", "value": cisa[True],
             "help": f"CISA KEV · listed · {cisa[None]} unknown", "tone": None,
             "url": summary_url()},
            {"label": "Findings marked not affected", "filter_label": "Not affected", "value": summary_counts["not_affected"],
             "help": "Check the observation date", "tone": None,
             "url": summary_url("not_affected")},
        ]

        filter_labels = {
            "successful": "Last successful scan", "scan_client": "Last successful scan", "observation": "Observation", "import_job": "Imported rows from job",
            "work": "Work list",
            "client": "Client", "exact_asset": "Exact asset", "exact_advisory": "Exact advisory",
            "exact_cve": "Exact CVE", "review_event": "No version", "q": "Search", "asset": "Asset", "vendor": "Vendor", "product": "Product",
            "version": "Version", "category": "Category", "system_id": "System",
            "ecosystem": "Ecosystem", "purl": "PURL", "advisory": "Advisory",
            "cve": "CVE alias", "applicability": "Applies to", "cvss": "CVSS at least",
            "severity": "Severity", "cisa": "CISA KEV", "eu": "EU KEV",
            "vulncheck": "VulnCheck KEV",
        }
        filter_values = {
            **{key: {"no": "Not listed"} for key, _ in kev_filters},
            "observation": _OBSERVATIONS,
            "work": {"open": "Open work", "dismissed": "Dismissed", "ended": "Ended in the last scan"},
            "applicability": {"affected": "Affected", "not_affected": "Not affected",
                              "needs_review": "Needs review", "coverage_unknown": "Coverage unknown"},
            "severity": {"critical": "Critical", "high": "High", "medium": "Medium",
                         "low": "Low", "none": "None", "unknown": "Unknown"},
        }
        filter_chips = []
        if view == "coverage":
            filter_keys = ["client", "scan_client", "import_job", "review_event", "exact_asset", *([] if advisory_query else ["q"]), *asset_keys]
            filter_labels["scan_client"] = "Client"
            if filters["successful"] == "unassigned":
                filter_chips.append({"label": "Client: No client", "url": findings_url(view="coverage", successful="")})
            if scope in {"coverage_unknown", "needs_review"}:
                filter_chips.append({"label": "Coverage: Unknown" if scope == "coverage_unknown" else "Coverage: Needs review",
                                     "url": findings_url(view="coverage", coverage="all")})
        for key in filter_keys:
            value = filters[key]
            if not value:
                continue
            shown = filter_values.get(key, {}).get(value, value.title() if value in {"yes", "no", "unknown"} else value)
            if key == "exact_asset" and value in data["inventory"] and filters["current"]:
                current = data["inventory"][value]
                shown = f"{_asset_name(current)} · {system_name(current) or current.client or value}"
            if key == "review_event":
                shown = review_label
            changes = {"view": "coverage", key: ""} if view == "coverage" else {key: ""}
            if web_asset and key == "exact_asset":
                changes["current"] = ""
            label = "Current inventory only" if key == "current" else f"{filter_labels[key]}: {shown}"
            if key == "successful":
                label = "Last successful scan · " + ("No client" if value == "unassigned" else "All clients")
            if key == "current" and not filters["observation"]:
                label += " · includes retained findings"
            if web_asset and key == "current":
                label = "Current web results"
            filter_chips.append({"label": label,
                                 "url": findings_url(**changes)})
        clear_filters_url = url_for("findings")
        if view == "coverage":
            coverage_rows = sorted(
                data["coverage"],
                key=lambda row: (str(row["asset"].get("asset_id") or "").casefold(),
                                 str(row["asset"].get("asset_id") or "")),
            )
            coverage_pages = max(
                1, (len(coverage_rows) + _FINDINGS_PAGE_SIZE - 1) // _FINDINGS_PAGE_SIZE)
            page = min(page, coverage_pages)
            coverage_start = (page - 1) * _FINDINGS_PAGE_SIZE
            coverage_page = coverage_rows[coverage_start:coverage_start + _FINDINGS_PAGE_SIZE]
            return render_template(
                "findings_coverage.html", data=data, rows=coverage_page,
                total_coverage=len(coverage_rows),
                page=page, page_start=coverage_start + 1 if coverage_page else 0,
                page_end=coverage_start + len(coverage_page),
                previous_url=findings_url(view="coverage", page=str(page - 1)) if page > 1 else None,
                next_url=findings_url(view="coverage", page=str(page + 1)) if page < coverage_pages else None,
                filter_chips=filter_chips, active_filter_count=len(filter_chips),
                clear_filters_url=url_for("findings", view="coverage"),
                back_url=findings_url(page=findings_page),
            )
        page = min(page, total_pages)
        groups = _finding_groups(page_rows, data["inventory"])
        # A retained finding can outlive both the scanned client and its profile.
        names = [group["name"] for group in groups if group["name"]]
        scanned = (scanned_client_keys(config.database_path, data["successful"]["run_id"], names)
                   if names and data["successful"] else set())
        for group in groups:
            name = group["name"]
            if not name:
                continue
            try:
                key = client_key(name)
            except ConfigurationError:
                continue
            if name.casefold() in scanned or (
                config.managed_inventory and (config.inventory_directory / f"{key}.client").is_file()
            ):
                group["profile"] = url_for("client_inventory.detail", key=key, name=name)
        previous_url = findings_url(page=str(page - 1)) if page > 1 else None
        next_url = findings_url(page=str(page + 1)) if page < total_pages else None
        coverage_counts = Counter(row["coverage"] for row in data["coverage"])
        coverage_total = sum(coverage_counts.values())
        coverage_unknown = coverage_counts.get("coverage_unknown", 0)
        coverage_review = coverage_counts.get("needs_review", 0)
        if work == "open" and prior:
            waiting = [row["waiting"] for row in rows if row.get("waiting")]
            data["waiting"] = len(waiting)
            data["missing_lists"] = Counter(name for names in waiting for name in names)
        return render_template(
            "findings.html", data=data, rows=page_rows, total_findings=len(rows),
            filters=filters, summary=summary, hidden=hidden, findings_url=findings_url, current_url=findings_url(),
            filter_chips=filter_chips, active_filter_count=len(filter_chips),
            clear_filters_url=clear_filters_url, groups=groups,
            asset_count=len({str(row["finding"]["asset"].get("asset_id") or "") for row in rows}),
            page=page, page_start=start + 1 if page_rows else 0,
            page_end=start + len(page_rows), previous_url=previous_url, next_url=next_url,
            coverage_total=coverage_total, coverage_unknown=coverage_unknown,
            coverage_review=coverage_review,
            coverage_url_unknown=findings_url(coverage="coverage_unknown", view="coverage",
                                               findings_page=page if "page" in request.args else None),
            coverage_url_review=findings_url(coverage="needs_review", view="coverage",
                                              findings_page=page if "page" in request.args else None),
        )

    @app.get("/history")
    @requires("view")
    def history():
        if config.effective_inventory is None:
            return inventory_required("Finding history")
        asset_id, cve_id = _text(request.args, "asset", limit=MAX_CONTRACT_TEXT), _text(request.args, "cve")
        cursor = _text(request.args, "before")
        if cursor and (not cursor.isascii() or not cursor.isdigit() or not 1 <= int(cursor) <= 2**63 - 1):
            abort(400)
        rows = store.history(asset_id=asset_id or None, cve_id=cve_id or None, limit=201,
                             before_event_id=int(cursor) if cursor else None, include_asset=True)
        return render_template("history.html", rows=rows[:200], asset_id=asset_id, cve_id=cve_id,
                               next_cursor=rows[199]["event_id"] if len(rows) > 200 else None)

    @app.get("/event/<int:event_id>")
    @requires("view")
    def event(event_id):
        if not 1 <= event_id <= 2**63 - 1:
            abort(404)
        value = store.history_event(event_id)
        if value is None:
            abort(404)
        value["finding"] = filter_payload(
            value["finding"],
            vulncheck=config.vulncheck_active(),
            cvedb=config.cvedb_active(),
        )
        return render_template("event.html", event=value,
                               vulncheck_on=config.vulncheck_active())

    @app.get("/assets")
    @requires("view")
    def assets():
        if config.effective_inventory is None:
            return inventory_required("Inventory assets")
        data = snapshot(parts={"assets"})
        query = _text(request.args, "q")
        page = _page_number(request.args)
        client = _text(request.args, "client")
        needle = query.casefold()

        def matches(asset):
            if client and client.casefold() != asset["client"].casefold():
                return False
            if not needle or needle in " ".join(asset.values()).casefold():
                return True
            return asset.get("system_id", "").startswith("web-") and needle in system_name(asset).casefold()

        rows = [row for row in data["coverage"] if matches(row["asset"])]

        def assets_url(**changes):
            values = {key: value for key, value in (("q", query), ("client", client)) if value}
            for key, value in changes.items():
                if value:
                    values[key] = value
                else:
                    values.pop(key, None)
            return url_for("assets", **values)

        total_assets = len(rows)
        total_pages = max(1, (total_assets + _FINDINGS_PAGE_SIZE - 1) // _FINDINGS_PAGE_SIZE)
        page = min(page, total_pages)
        start = (page - 1) * _FINDINGS_PAGE_SIZE
        page_rows = rows[start:start + _FINDINGS_PAGE_SIZE]
        previous_url = assets_url(page=str(page - 1)) if page > 1 else None
        next_url = assets_url(page=str(page + 1)) if page < total_pages else None
        return render_template(
            "assets.html", data=data, rows=page_rows, query=query, client=client,
            clear_client=assets_url(client=""), clear_query=assets_url(q=""),
            total_assets=total_assets, page=page,
            page_start=start + 1 if page_rows else 0,
            page_end=start + len(page_rows),
            previous_url=previous_url, next_url=next_url,
        )

    @app.get("/asset")
    @requires("view")
    def asset():
        if config.effective_inventory is None:
            return inventory_required("Inventory asset")
        identifier = _text(request.args, "asset_id", required=True, limit=MAX_CONTRACT_TEXT)
        now = datetime.now(timezone.utc)
        prior = decisions.latest(users, asset=identifier)
        with store.reading() as db:
            data = snapshot(asset_id=identifier, parts={"findings", "assets", "health"}, now=now, db=db, prior=prior)
            if data["inventory_error"]:
                return redirect(url_for("assets"))
            if identifier not in data["inventory"]:
                abort(404)
            if prior is None:
                data["decision_error"] = decisions.UNAVAILABLE
            decisions.assess(config, data, prior, now, data["inventory"], db)
            rows = mark_findings(data["findings"], data, now, db)
        return render_template("asset.html", data=data, asset=data["inventory"][identifier],
                               rows=rows, coverage=data["coverage"][0])

    @app.route("/query", methods=["GET", "POST"])
    @requires("run", post=("run", "view"))
    def query():
        from .dashboard_web import query_product
        # A pending managed change needs its accounts. Never replay it from a lookup.
        if config.managed_inventory and not g.accounts and pending_exists(config.inventory_directory):
            abort(503)
        web = query_product(config)
        mode, values, target, errors = _query_form(web)

        def page(status=200, result=None, busy=False):
            return render_template("query.html", result=result, values=values, mode=mode, web=web,
                                   errors=errors, busy=busy, vulncheck_on=config.vulncheck_active(),
                                   can_add=config.managed_inventory and g.accounts
                                   and {"view", "manage_inventory"} <= g.permissions), status

        if target is None:
            return page(400 if errors else 200)
        if not _QUERY_SLOT.acquire(blocking=False):
            return page(429, busy=True)
        try:
            from .cli import _run_query
            return page(result=_query_result(_run_query(config, [target])[0]))
        finally:
            _QUERY_SLOT.release()

    report_cache = None
    report_cache_lock = Lock()
    report_snapshots = config.database_path.parent / "web-inventory"

    def report_inventory(inventory):
        warnings: list[str] = []
        try:
            assets = load_inventory(inventory, snapshot_directory=report_snapshots, managed_warnings=warnings)
        except ManagedInventoryCollision as exc:
            warnings.append(str(exc))
        except (CVEBeaconError, OSError):
            if not warnings:
                warnings.append("The inventory could not be read. Check inventory settings and try again.")
        return (None, warnings) if warnings else (assets, warnings)

    @app.route("/reports", methods=["GET", "POST"])
    @requires("run", post=("run", "view"))
    def reports():
        nonlocal report_cache
        inventory = config.effective_inventory
        is_post = request.method == "POST"
        if inventory is None:
            return inventory_required("Report export", status=400 if is_post else 200)
        if not is_post:
            # A standalone inventory only needs a preflight when a snapshot
            # manifest can change whether the report is available.
            warnings = []
            manifest = configured_manifest_path(inventory)
            if (inventory.managed_directory is not None or inventory.web_snapshots
                    or (manifest and os.path.lexists(manifest))):
                with report_cache_lock:
                    try:
                        stamp = _report_inventory_stamp(inventory, report_snapshots)
                        if report_cache is not None and report_cache[0] == stamp:
                            warnings = report_cache[1]
                        else:
                            _, warnings = report_inventory(inventory)
                            if stamp == _report_inventory_stamp(inventory, report_snapshots):
                                report_cache = (stamp, warnings)
                    except OSError:
                        _, warnings = report_inventory(inventory)
            return render_template("reports.html", inventory_warnings=warnings)
        kind = _text(request.form, "format", required=True)
        if kind not in {"json", "xlsx"}:
            abort(400)
        # Always recheck the actual inputs before an export.
        assets, warnings = report_inventory(inventory)
        if warnings:
            return render_template("reports.html", inventory_warnings=warnings), 409
        from .cli import _run_query
        results = _run_query(config, assets)
        with tempfile.TemporaryDirectory(prefix="cvebeacon-report-") as directory:
            path = Path(directory) / f"report.{kind}"
            (write_xlsx if kind == "xlsx" else write_json)(
                results, path, vulncheck=config.vulncheck_active(),
                cvedb=config.cvedb_active(),
            )
            payload = BytesIO(path.read_bytes())
        return send_file(payload, as_attachment=True, download_name=f"cvebeacon-report.{kind}",
                         mimetype="application/json" if kind == "json" else "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")

    @app.get("/sources")
    @requires("view")
    def sources():
        from .engine import AMBIGUOUS_CPE, NO_CPE_MATCH, QUALIFIED_CPE

        data = snapshot(parts={"health"})
        for row in data["health"]:
            if (row["source"] == "nvd" and row["status"] == "ok"
                    and row["message"] in {NO_CPE_MATCH, AMBIGUOUS_CPE, QUALIFIED_CPE}):
                row["unidentified"] = True
        data["health"] = list(data["health"]) + off_health_rows(config)
        return render_template("sources.html", data=data)

    @app.route("/bootstrap", methods=["GET", "POST"])
    @requires("public")
    def bootstrap():
        # Only the directly connected peer counts; forwarded headers are ignored.
        if not _loopback(request.remote_addr) or users.users():
            abort(403)
        error = None
        if request.method == "POST":
            try:
                users.add(_text(request.form, "username", required=True, limit=64),
                          password=_password("password"), is_admin=True,
                          authorization=BOOTSTRAP, empty_store_only=True)
                session.clear()
                return redirect(url_for("login"), code=303)
            except ConfigurationError as exc:
                error = str(exc)
        return render_template("bootstrap.html", error=error), 400 if error else 200

    def account_required():
        if not g.accounts:
            abort(403)

    def _password(name):
        values = request.form.getlist(name)
        if len(values) != 1 or len(values[0]) > 1024:
            abort(400)
        return values[0]

    def assignable_roles():
        return {name: values for name, values in users.roles().items()
                if g.user.is_admin or (name != "admin" and values <= g.permissions)}

    @app.route("/users", methods=["GET", "POST"])
    @requires("manage_users")
    def user_list():
        account_required()
        error = None
        if request.method == "POST":
            try:
                role = _text(request.form, "role", required=True, limit=32)
                users.add(_text(request.form, "username", required=True, limit=64),
                          password=_password("password"),
                          display_name=_text(request.form, "display_name", limit=100),
                          email=_text(request.form, "email", limit=254),
                          is_admin=role == "admin", role=role, authorization=g.entry.proof)
                return redirect(url_for("user_list"), code=303)
            except ConfigurationError as exc:
                error = str(exc)
        return render_template("users.html", users=users.users(), roles=assignable_roles(),
                               user_roles=users.user_roles(), error=error), 400 if error else 200

    @app.route("/users/<username>", methods=["GET", "POST"])
    @requires("manage_users")
    def user_edit(username):
        account_required()
        target = users.find(username)
        if target is None:
            abort(404)
        if target.is_admin and not g.user.is_admin:
            abort(403)
        error = None
        if request.method == "POST":
            action = _text(request.form, "action", required=True)
            try:
                if action == "save":
                    disabled = _text(request.form, "disabled")
                    if disabled not in {"", "yes"}:
                        abort(400)
                    users.edit_user(username, display_name=_text(request.form, "display_name", limit=100),
                                    email=_text(request.form, "email", limit=254),
                                    role=_text(request.form, "role", required=True, limit=32),
                                    disabled=disabled == "yes", authorization=g.entry.proof)
                elif action == "password":
                    users.set_password(username, _password("password"), authorization=g.entry.proof)
                elif action == "unlock":
                    users.unlock(username, authorization=g.entry.proof)
                else:
                    abort(400)
                return redirect(url_for("user_list"), code=303)
            except ConfigurationError as exc:
                error = str(exc)
        return render_template("user_edit.html", target=target, roles=assignable_roles(),
                               role=users.user_roles().get(target.id), error=error), 400 if error else 200

    @app.route("/roles", methods=["GET", "POST"])
    @requires("admin")
    def roles():
        account_required()
        error = None
        if request.method == "POST":
            action = _text(request.form, "action", required=True)
            name = _text(request.form, "name", required=action != "save", limit=32)
            try:
                if action == "save":
                    users.save_role(name, request.form.getlist("permission"), authorization=g.entry.proof)
                elif action == "delete":
                    users.delete_role(name, authorization=g.entry.proof)
                else:
                    abort(400)
                return redirect(url_for("roles"), code=303)
            except ConfigurationError as exc:
                error = str(exc)
        return render_template("roles.html", roles=users.roles(), capabilities=sorted(PERMISSIONS), error=error), 400 if error else 200

    @app.template_filter("audit_summary")
    def audit_summary(detail, action):
        from .dashboard_jobs import OPERATION_LABELS

        def count(n, noun):
            if type(n) is not int or n < 0:
                raise ValueError
            return f"{n} {noun}{'' if n == 1 else 's'}"

        try:
            if action in {"client_restore_started", "role_delete", "update_request", "remove_version", "cve_refresh_requested",
                          "finding_dismissed", "finding_reopened", "backup_download", "backup_download_requested"}:
                return detail
            if action == "audit_export":
                return detail.upper().replace(":", " · ")
            if action.startswith("job_"):
                job, operation = detail.split(":")
                return f"#{int(job)} · {OPERATION_LABELS[operation]}"
            if action == "role_save":
                role, permissions = detail.split(":")
                names = permissions.split(",") if permissions else []
                if not role or len(set(names)) != len(names) or not set(names) <= PERMISSIONS:
                    return ""
                return role + " · " + count(len(names), "permission")
            if action == "user_edit":
                return detail.replace(":", " · ")
            if action == "config_save":
                section, lines, secrets = detail.split(":")
                if not lines.startswith("changed_lines=") or not secrets.startswith("secrets="):
                    return ""
                name = {"http": "Network requests", "system": "Storage", "notifications": "Scan-report notifications"}
                return " · ".join((name.get(section, section.replace("-", " ").capitalize()),
                                   count(int(lines.removeprefix("changed_lines=")), "line") + " changed",
                                   count(int(secrets.removeprefix("secrets=")), "secret") + " written"))
            if action == "backup_prune":
                if not detail.startswith("removed="):
                    return ""
                return count(int(detail.removeprefix("removed=")), "backup") + " deleted"
            if action.startswith("backup_"):
                backup, *flags = detail.split(":")
                labels = {"secrets": "Include secrets", "omit-managed": "Omit managed data",
                          "compress-state": "Compressed scan history requested"}
                return " · ".join(["New backup" if backup == "new" else backup, *(labels[f] for f in flags)])
            data = json.loads(detail)
            if not isinstance(data, dict) or not isinstance(data.get("client", ""), str):
                return ""
            if action.startswith(("timer_schedule_", "schedule_")):
                parts = [data.get("command", "").capitalize()]
                parts.append(data["times"].replace(",", ", ") if data.get("times")
                             else "Every " + count(data["every"], "hour"))
            elif action.startswith("shodan_exposure_run"):
                parts = ["Complete" if data["status"] == "ok" else data["status"].capitalize(), count(data["hosts"], "host")]
                if action == "shodan_exposure_run":
                    parts.extend((count(data["results"], "result"), count(data["errors"], "error")))
            else:
                parts = [data["client"] or "Unassigned"]
                if action.startswith("contact_"):
                    parts.append(data["cve"])
                elif action in {"client_deleted", "client_restored"}:
                    parts.append(count(data["files"], "file"))
                elif action in {"inventory_saved", "inventory_removed"}:
                    rows = count(data["row_count"], "row")
                    parts.append(rows + " remaining" if action == "inventory_removed" else rows)
                elif action == "web_inventory_sync_mode":
                    from .web_inventory_sync import MODE_CHOICES, REMOVAL_CHOICES

                    mode, removal = data["mode"], data["auto_remove"]
                    if mode not in MODE_CHOICES or removal not in REMOVAL_CHOICES:
                        return ""
                    parts.append(mode.capitalize())
                    if removal == "default":
                        parts.append("Automatic removal uses the default")
                    elif mode == "auto":
                        parts.append("Automatic removal " + removal)
                    else:
                        parts.append("Automatic removal in Auto mode is " + removal)
                elif action == "web_inventory_sync_handover":
                    if not isinstance(data["asset_ids"], list):
                        return ""
                    parts.append(count(len(data["asset_ids"]), "asset"))
                elif action.startswith("web_inventory_sync_"):
                    parts.append(data["asset_id"])
                elif action == "web_asset_import" or action.startswith("web_report_"):
                    parts.append(count(data["count"], "site" if action == "web_asset_import" else "product"))
                elif action.startswith("web_asset_"):
                    parts.append(data["host"])
            summary = " · ".join(filter(None, parts))
            summary.encode("utf-8")  # JSON can decode an isolated surrogate from damaged text.
            return summary
        except (ValueError, KeyError, TypeError, AttributeError, RecursionError):
            return ""

    @app.route("/audit", methods=["GET", "POST"])
    @requires("view_audit")
    def audit():
        account_required()
        if request.method == "POST":
            from .audit_export import export_audit
            start, end, kind = (_text(request.form, key) for key in ("from", "to", "format"))
            try:
                payload = export_audit(users, start, end, kind, actor=g.user.username)
            except ConfigurationError as exc:
                return render_template("error.html", code=400, message=str(exc)), 400
            except StateError:
                return render_template("error.html", code=503, message=(
                    "No audit file was sent. Run cvebeacon users verify and check that the export can be recorded."
                )), 503
            return send_file(payload, as_attachment=True, download_name=f"audit-{start}-{end}.{kind}",
                             mimetype="text/csv" if kind == "csv" else "application/json")
        page = _page_number(request.args)
        entries = users.audit_entries(newest=101, offset=(page - 1) * 100)
        return render_template("audit.html", entries=entries[:100], broken=users.verify_audit(),
                               page=page, more=len(entries) > 100)

    @app.route("/account", methods=["GET", "POST"])
    @requires("self")
    def account():
        account_required()
        error = None
        if request.method == "POST":
            action = _text(request.form, "action", required=True)
            if action == "logout_all":
                users.record_logout(g.entry.proof, all_sessions=True)
            elif action == "password":
                proof = users.authenticate(g.user.username, _password("current_password"))
                if proof is None:
                    error = "Password change unsuccessful. Wait before trying again."
                else:
                    try:
                        users.set_password(g.user.username, _password("password"), authorization=proof)
                    except ConfigurationError as exc:
                        error = str(exc)
            else:
                abort(400)
            if not error:
                account_sessions.logout_all(g.user.id)
                g.sid, g.entry = None, None
                g.set_account_cookie = True
                session.clear()
                return redirect(url_for("login"), code=303)
        now = account_sessions.clock()
        sessions = [(int(now - created), int(now - touched)) for created, touched in account_sessions.own(g.entry.proof)]
        return render_template("account.html", sessions=sessions, error=error), 400 if error else 200

    from .dashboard_ops import create_blueprint as create_operations_blueprint
    app.register_blueprint(create_operations_blueprint(config, job_manager=jobs, imported_assets=imported_assets))
    from .dashboard_config import register_config
    register_config(app, config, host=host)
    from .dashboard_web import create_web_blueprint
    app.register_blueprint(create_web_blueprint(config))
    from .dashboard_tech_report import create_blueprint as create_tech_report_blueprint
    app.register_blueprint(create_tech_report_blueprint(config))
    from .dashboard_exposure import create_blueprint as create_exposure_blueprint
    app.register_blueprint(create_exposure_blueprint(config))
    from .dashboard_inventory import create_blueprint as create_inventory_blueprint
    app.register_blueprint(create_inventory_blueprint(config))
    from .dashboard_update import create_blueprint as create_update_blueprint
    app.register_blueprint(create_update_blueprint(config))
    from .dashboard_backup import create_blueprint as create_backup_blueprint
    app.register_blueprint(create_backup_blueprint(config))
    return app


def serve(config: AppConfig, *, host="127.0.0.1", port=8787, allow_unauthenticated_remote=False) -> None:
    if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
        raise CVEBeaconError("dashboard port must be from 1 through 65535")
    if not isinstance(host, str) or not host or len(host) > 253 or not re.fullmatch(r"[A-Za-z0-9.:-]+", host):
        raise CVEBeaconError("dashboard host must be a hostname or IP address")
    try:
        loopback = ipaddress.ip_address(host).is_loopback
    except ValueError:
        loopback = host.casefold() == "localhost"
    if not loopback:
        users = UserStore(config.watch.users_database)
        accounts = users.dashboard_accounts()
        if not accounts and not password_hash(config):
            if not allow_unauthenticated_remote:
                raise CVEBeaconError("remote dashboard without authentication requires --allow-unauthenticated-remote")
            LOG.warning("Dashboard has no built-in authentication; network and access control are the deployer's responsibility")
        else:
            LOG.warning("Remote password authentication requires browser-facing HTTPS to protect passwords and cookies from interception")
    from waitress import create_server
    from .web_sync_maintenance import Maintenance
    app = create_app(config, host=host)
    try:
        server = create_server(app, host=host, port=port, threads=4, expose_tracebacks=False, max_request_body_size=app.config["MAX_CONTENT_LENGTH"] or 8192)
    except OSError as exc:
        alternative = 8788 if port == 8787 else 8787
        raise CVEBeaconError(
            f"dashboard could not bind to {host} port {port}. Check the address and whether the port is in use. "
            f"To use another port on this computer, start it again with --port {alternative}."
        ) from exc
    address = f"[{host}]" if ":" in host else host
    print(f"CVEBeacon dashboard listening at http://{address}:{port}", flush=True)
    jobs = app.extensions["dashboard_jobs"]
    maintenance = Maintenance(jobs)
    try:
        maintenance.start()
        server.run()
    finally:
        try:
            server.close()
        finally:
            try:
                maintenance.shutdown()
            finally:
                jobs.shutdown()
