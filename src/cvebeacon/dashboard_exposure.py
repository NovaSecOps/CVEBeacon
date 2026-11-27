"""Dashboard controls and private results for opt-in Shodan InternetDB lookups."""

from __future__ import annotations

import sqlite3

from flask import Blueprint, abort, g, redirect, render_template, request, url_for

from . import shodan_internetdb
from .dashboard import _text, requires
from .dashboard_ops import require_accounts
from .errors import CVEBeaconError, ConfigurationError
from .watch.store import WatchStore

RESULT_MESSAGES = {
    "enabled": "Shodan InternetDB host lookups are enabled for this client.",
    "disabled": "Shodan InternetDB host lookups are disabled for this client.",
    "ran": "The host lookup finished.",
}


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


def create_blueprint(config):
    blueprint = Blueprint("web_exposure", __name__, url_prefix="/web-assets")

    def client_for(key):
        try:
            return shodan_internetdb.resolve_client(config, key)
        except (CVEBeaconError, OSError, ValueError, KeyError):
            abort(404)

    def render(client, *, error=None, status=200, notice=None):
        global_enabled = config.sources.shodan_internetdb_enabled
        state = shodan_internetdb.default_state(client)
        state_error = None
        try:
            state = shodan_internetdb.read_state(config, client)
        except (CVEBeaconError, OSError, ValueError):
            state_error = "The saved Shodan exposure state could not be read. Check the private files."
        results = {item["ip"]: item for item in state["results"]}
        groups = [
            {"host": row["host"], "addresses": [
                {"ip": address, "result": results.get(address)} for address in row["addresses"]
            ]}
            for row in state["hosts"]
        ]
        cve_ids = {
            cve for item in state["results"] for cve in item["vulns"]
        }
        return render_template(
            "web_exposure.html",
            client=client,
            key=shodan_internetdb.client_key(client),
            global_enabled=global_enabled,
            enabled=state["enabled"],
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
    @requires("view", post="manage_web_assets")
    def index(key):
        client = client_for(key)
        error = None
        notice = RESULT_MESSAGES.get(_text(request.args, "result", limit=20))
        if request.method == "GET":
            return render(client, notice=notice)
        require_accounts()
        action = _text(request.form, "action", required=True)
        try:
            if action == "enable":
                if not config.sources.shodan_internetdb_enabled:
                    raise ConfigurationError(
                        "Shodan InternetDB host lookups are disabled by the operator"
                    )
                if _text(request.form, "acknowledge", limit=8) != "yes":
                    raise ConfigurationError(
                        "Acknowledge the host lookup disclosure before enabling this client"
                    )
                shodan_internetdb.set_enabled(
                    config, client, True, actor=g.user.username, acknowledged=True
                )
                return redirect(url_for(".index", key=key, result="enabled"), code=303)
            if action == "disable":
                shodan_internetdb.set_enabled(config, client, False, actor=g.user.username)
                return redirect(url_for(".index", key=key, result="disabled"), code=303)
            if action == "run":
                if not config.sources.shodan_internetdb_enabled:
                    raise ConfigurationError(
                        "Shodan InternetDB host lookups are disabled by the operator"
                    )
                shodan_internetdb.run_lookup(config, client, actor=g.user.username)
                return redirect(url_for(".index", key=key, result="ran"), code=303)
            abort(400)
        except (CVEBeaconError, OSError, ValueError) as exc:
            error = str(exc) or "The host lookup action could not be completed."
        return render(client, error=error, status=400)

    return blueprint
