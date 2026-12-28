"""Dashboard controls and private results for opt-in Shodan lookups."""

from __future__ import annotations

import sqlite3

from flask import Blueprint, abort, current_app, g, redirect, render_template, request, url_for

from . import shodan_internetdb, web_assets
from .dashboard import _text, requires
from .dashboard_jobs import (
    EXPOSURE_LOOKUP_OPERATION,
    JobConflict,
    JobQueueFull,
    build_command,
)
from .dashboard_ops import require_accounts
from .errors import CVEBeaconError, ConfigurationError
from .watch.store import WatchStore

RESULT_MESSAGES = {
    "enabled": "Host lookups are enabled for this client.",
    "disabled": "Host lookups are disabled for this client.",
    "started": "The host lookup was started in the background.",
}
ERROR_MESSAGES = {
    "operator-disabled": "Host lookups are disabled by the operator.",
    "account-disabled": "Check the Shodan account switch and key in Sources.",
    "acknowledgement-required": (
        "Acknowledge the host lookup disclosure before enabling this client."
    ),
    "stale-disclosure": (
        "The disclosure changed. Review the current disclosure and acknowledge it again."
    ),
    "consent-busy": (
        "A restore or another consent change is in progress. Try again."
    ),
    "consent-required": (
        "This client has not approved this host lookup source. Review the disclosure."
    ),
    "accounts-required": (
        "Host lookups require the dashboard account store and an enabled account."
    ),
}
ACTION_ERROR = "The host lookup action could not be completed. Review the settings and try again."


def known_cves(config, identifiers):
    """Return the CVE IDs that already exist in the local watch database."""
    identifiers = sorted(set(identifiers))[:5000]
    if not identifiers:
        return set()
    found = set()
    try:
        with WatchStore(config.watch.database).read() as db:
            for start in range(0, len(identifiers), 500):
                chunk = identifiers[start:start + 500]
                placeholders = ",".join("?" for _ in chunk)
                rows = db.execute(
                    f"SELECT cve_id FROM watch_cve WHERE cve_id IN ({placeholders})",
                    chunk,
                )
                found.update(row["cve_id"] for row in rows)
    except (CVEBeaconError, OSError, sqlite3.Error, ValueError):
        return set()
    return found


def _job_client(job) -> str | None:
    """Return the client label a lookup job was started for."""
    argv = list(job.argv)
    for index in range(len(argv) - 1):
        if argv[index] == "web" and argv[index + 1] == "exposure-lookup":
            for value in argv[index + 2:]:
                if value.startswith("--client="):
                    label = value.split("=", 1)[1]
                    return label or None
            return None
    return None


def _client_key(label: str) -> str | None:
    try:
        return web_assets.client_key(label)
    except ConfigurationError:
        return None


def _active_lookup(jobs, client: str):
    key = _client_key(client)
    if key is None:
        return None
    for job in jobs:
        if job.operation != EXPOSURE_LOOKUP_OPERATION:
            continue
        label = _job_client(job)
        if label is not None and _client_key(label) == key:
            return job
    return None


def active_lookup(manager, client: str):
    """Return this client's queued or running lookup job, if any."""
    if manager is None:
        return None
    return _active_lookup(manager.store.active(), client)


def create_blueprint(config):
    blueprint = Blueprint("web_exposure", __name__, url_prefix="/web-assets")

    def client_for(key):
        try:
            return shodan_internetdb.resolve_client(config, key)
        except (CVEBeaconError, OSError, ValueError, KeyError):
            abort(404)

    def render(client, *, key, error=None, status=200, notice=None):
        require_accounts()
        if "view" not in g.permissions:
            abort(403)
        global_enabled = shodan_internetdb.live_global_enabled(config)
        accounts_available = False
        accounts_error = None
        consent = None
        consent_reset = False
        generation = None
        try:
            users = current_app.extensions["dashboard_users"]
            accounts_available = users.dashboard_accounts()
            if accounts_available:
                consent = users.exposure_consent(key)
                try:
                    generation = shodan_internetdb.restore_generation(config)
                except (CVEBeaconError, OSError, ValueError):
                    generation = None
                consent_reset = bool(
                    consent
                    and consent["enabled"]
                    and generation is not None
                    and consent["generation"] != generation
                )
        except (CVEBeaconError, OSError, ValueError):
            accounts_error = (
                "The dashboard account store is unavailable; host lookup consent "
                "cannot be read or changed."
            )
        account = bool(consent and consent["disclosure_version"] == shodan_internetdb.ACCOUNT_VERSION)
        enabled = bool(
            consent
            and consent["enabled"]
            and generation is not None
            and (account or consent["disclosure_version"] == shodan_internetdb.DISCLOSURE_VERSION)
            and consent["generation"] == generation
        )
        state_error = None
        try:
            state = shodan_internetdb.read_state(config, client, account=account)
        except (CVEBeaconError, OSError, ValueError):
            state = shodan_internetdb.default_state(client)
            state_error = (
                "The saved exposure state could not be read; stored results unreadable. "
                "Check the private files."
            )
        results = {item["ip"]: item for item in state["results"]}
        groups = [
            {"host": row["host"], "addresses": [
                {"ip": address, "result": results.get(address)} for address in row["addresses"]
            ]}
            for row in state["hosts"]
        ]
        cve_ids = {
            cve for item in state["results"] for cve in (item["vulns"] or [])
        }
        history_unavailable = False
        try:
            active_job = active_lookup(
                current_app.extensions.get("dashboard_jobs"), client)
        except (CVEBeaconError, OSError, ValueError):
            active_job, history_unavailable = None, True
        return render_template(
            "web_exposure.html",
            client=client,
            key=key,
            global_enabled=global_enabled,
            account=account,
            account_available=global_enabled and shodan_internetdb.account_available(config),
            account_version=shodan_internetdb.ACCOUNT_VERSION,
            stop_message=shodan_internetdb.ACCOUNT_MESSAGES.get(state["last_error"]),
            accounts_available=accounts_available,
            accounts_error=accounts_error,
            consent=consent,
            consent_reset=consent_reset,
            enabled=enabled,
            active_job=active_job,
            history_unavailable=history_unavailable,
            disclosure_text=shodan_internetdb.DISCLOSURE_TEXT,
            disclosure_version=shodan_internetdb.DISCLOSURE_VERSION,
            terms_url=shodan_internetdb.TERMS_URL,
            max_hosts=shodan_internetdb.MAX_HOSTS,
            max_addresses=shodan_internetdb.MAX_ADDRESSES,
            cache_hours=int(shodan_internetdb.CACHE_AGE.total_seconds() // 3600),
            state=state,
            groups=groups,
            state_error=state_error,
            known_cves=known_cves(config, cve_ids),
            can_manage=bool(g.accounts and "manage_web_assets" in g.permissions),
            error=error,
            notice=notice,
        ), status

    @blueprint.route("/<key>/exposure", methods=["GET", "POST"])
    @requires("view", post=("view", "manage_web_assets"))
    def index(key):
        require_accounts()
        if "view" not in g.permissions:
            abort(403)
        client = client_for(key)
        error = None
        notice = RESULT_MESSAGES.get(_text(request.args, "result", limit=20))
        if request.method != "POST":
            return render(client, key=key, notice=notice)
        action = _text(request.form, "action", required=True)
        try:
            account = action in ("enable-account", "run-account")
            if action in ("enable", "enable-account"):
                version = _text(request.form, "disclosure_version", required=True, limit=16)
                expected = shodan_internetdb.ACCOUNT_VERSION if account else shodan_internetdb.DISCLOSURE_VERSION
                if version != expected:
                    raise shodan_internetdb.ExposureError("stale-disclosure", ERROR_MESSAGES["stale-disclosure"])
                field = "acknowledge_account" if account else "acknowledge"
                if _text(request.form, field, limit=8) != "yes":
                    raise shodan_internetdb.ExposureError(
                        "acknowledgement-required",
                        "Acknowledge the host lookup disclosure before enabling this client",
                    )
                shodan_internetdb.set_enabled(
                    config, client, True, actor=g.user.username, acknowledged=True,
                    disclosure_version=version,
                )
                return redirect(url_for(".index", key=key, result="enabled"), code=303)
            if action == "disable":
                shodan_internetdb.set_enabled(config, client, False, actor=g.user.username)
                return redirect(url_for(".index", key=key, result="disabled"), code=303)
            if action in ("run", "run-account"):
                stamp = shodan_internetdb.account_consent_stamp(config, client) if account else None
                shodan_internetdb.require_enabled(config, client, account=account, consent_at=stamp)
                manager = current_app.extensions.get("dashboard_jobs")
                if manager is None:
                    raise CVEBeaconError("The dashboard job manager is unavailable.")
                argv = build_command(
                    config, EXPOSURE_LOOKUP_OPERATION, client=client,
                    actor=g.user.username, account_consent=stamp,
                )
                job = manager.submit(
                    EXPOSURE_LOOKUP_OPERATION, started_by=g.user.username,
                    argv=argv,
                    conflict=lambda active: (
                        "A host lookup is already running for this client."
                        if _active_lookup(active, client) is not None else None
                    ),
                )
                return redirect(
                    url_for(".index", key=key, result="started", job=job.id),
                    code=303,
                )
            abort(400)
        except shodan_internetdb.ExposureError as exc:
            error = ERROR_MESSAGES.get(exc.code, ACTION_ERROR)
        except (JobConflict, JobQueueFull) as exc:
            return render(client, key=key, error=str(exc), status=409)
        except (CVEBeaconError, OSError, ValueError):
            error = ACTION_ERROR
        return render(client, key=key, error=error, status=400)

    return blueprint
