"""Display scan decisions and confirm named account actions."""

from contextlib import closing, nullcontext
from datetime import date, datetime, timedelta
import hashlib
import hmac
import json
import sqlite3

from flask import abort, current_app, flash, g, redirect, render_template, request, url_for

from .applicability import identity_text, known_version
from .config import load_config
from .dashboard import _cvss_severity, _text, requires
from .errors import ConfigurationError, StateError
from .locking import OperationLock
from .models import Asset
from .finding_decisions import REASONS, UNAVAILABLE, asset_key, decision_identity, end_reason, inactive
from .watch.reported import validate_note
from .watch.users import append_audit_row

PERMISSIONS = {"view", "dismiss_findings"}


def newest(users):
    if not g.accounts:
        return 0
    try:
        with closing(users._connect(create=False)) as db:
            return db.execute("SELECT max(id) FROM cb_finding_decision").fetchone()[0] or 0
    except (StateError, sqlite3.Error, OSError):
        return None


def latest(users, db=None, asset=None, *, detail=None):
    if not g.accounts:
        return {}
    try:
        with closing(users._connect(create=False)) if db is None else nullcontext(db) as connection:
            if detail is not None and detail["latest"]:
                detail["restored"] = connection.execute(
                    "SELECT 1 FROM cb_user_meta WHERE key='restored_run' AND value=?",
                    (detail["latest"]["run_id"],)).fetchone() is not None
            rows = connection.execute("""
                SELECT d.*,e.run_id AS ended_run FROM (
                    SELECT max(id) AS newest,max(id) FILTER (WHERE action='ended') AS ended
                    FROM cb_finding_decision WHERE ? IS NULL OR asset_id=? GROUP BY asset_id,advisory
                ) h JOIN cb_finding_decision d ON d.id=h.newest
                LEFT JOIN cb_finding_decision e ON e.id=h.ended""", (asset, asset))
            return {(r["asset_id"], r["advisory"]): r for r in rows}
    except (StateError, sqlite3.Error, OSError):
        return None


def _blocked(data, row, asset):
    """Conditions that prevent showing or starting a dismissal."""
    finding = row.get("stored", row["finding"])
    vuln = finding["vulnerability"]
    key, advisory = row["key"]
    if data["settings"] is None:
        return "Settings unavailable."
    if data["identities"].get(key) != asset_key(asset):
        return "Asset identity changed or removed from inventory."
    try:
        if not timedelta() <= data["now"] - datetime.fromisoformat(row["last_seen"]) <= timedelta(days=8):
            return "Finding not confirmed within eight days."
    except (TypeError, ValueError):
        return "Last confirmation unavailable."
    if finding["applicability"] not in {"affected", "needs_review"}:
        return "Only affected findings and findings needing review can be dismissed."
    if vuln.get("rejected") is None or finding.get("conflicts") is None:
        return "Advisory or conflict information unavailable."
    if vuln.get("advisory_id") != advisory:
        return "Advisory identifiers unavailable."
    if finding.get("invalid_score"):
        return "Invalid score."
    if reason := end_reason(finding):
        return reason
    if any((key, source) not in data["answers"] for source in data["catalogs"]):
        return "Unknown exploitation status. No answer from an enabled list within eight days."
    return ""


def assess(config, data, decisions, now, inventory, *, detail=False):
    """Evaluate prior decisions before filtering. Require fresh answers for a new decision."""
    rows = data["findings"]
    data["now"] = now
    data["catalogs"] = {source: field for source, field, enabled in (
        ("cisa_kev", "cisa_kev", config.sources.cisa_kev_enabled),
        ("eu_kev", "eu_kev", config.sources.eu_kev_enabled),
        ("vulncheck", "vulncheck_kev", data["vulncheck_on"]),
        ("shodan_cvedb", "shodan_cvedb_kev", data["cvedb_on"])) if enabled}
    if decisions or detail:
        data["identities"] = {k: asset_key(a) for k, a in inventory.items()}
        for item in data["assets"]:
            asset = Asset(**item["asset"])
            if data["identities"].get(asset.asset_id) != asset_key(asset):
                data["identities"].pop(asset.asset_id, None)
        mappings = {}
        try:
            current = load_config(config.config_path, allow_state_only=True)
            mappings = {(identity_text(m.vendor), identity_text(m.product)): m.cpe
                        for m in reversed(current.product_mappings)}
            data["settings"] = hashlib.sha256(config.config_path.read_bytes()).hexdigest()
        except (ConfigurationError, OSError, ValueError, AttributeError):
            data["settings"] = None
    data["ended"] = 0
    count = 0
    for row in rows:
        prior = (decisions or {}).get(row["key"])
        if not prior and not detail:
            continue
        row.update(prior=None, dismissed=False, ended=False)
        finding = row.get("stored", row["finding"])
        asset = Asset(**finding["asset"])
        vuln = finding["vulnerability"]
        mapping = mappings.get((identity_text(asset.vendor), identity_text(asset.product))) if mappings else None
        row["identity"] = decision_identity(asset, vuln, mapping)
        if detail:
            row["limit"] = 90 if known_version(asset.version) or asset.commit else 7
            row["score"] = vuln.get("cvss_score")
        row["blocked"] = _blocked(data, row, asset)
        if prior:
            row["ended"] = bool(data["latest"] and prior["ended_run"] == data["latest"]["run_id"])
            data["ended"] += row["ended"]
            row["why"] = (inactive(prior, now) or row["blocked"]
                          or ("Asset identity changed." if prior["identity"] != row["identity"] else "")
                          or end_reason(finding, prior))
            row["prior"] = {k: prior[k] for k in ("id", "action", "username", "end_date")}
            row["dismissed"] = not row["why"]
            if row["dismissed"]:
                count += 1
                confirmations = [data["answers"][asset.asset_id, s][1] for s in data["catalogs"]]
                data["oldest_confirmation"] = min(row["last_seen"], *confirmations,
                                                   data.get("oldest_confirmation", row["last_seen"]))
        if detail and not row["blocked"]:
            if data.get("restored"):
                row["blocked"] = "Run a new scan after restoring a backup."
            elif not data["latest"] or row["last_seen"] != data["latest"]["completed_at"]:
                row["blocked"] = "Not confirmed by the latest completed scan."
            elif any(not data["answers"][asset.asset_id, s][0] or vuln.get(f) is not False
                     for s, f in data["catalogs"].items()):
                row["blocked"] = "Unknown exploitation status from an enabled list."
    return count


def _token(row, data, *fields):
    # Bind confirmation to the displayed assessment across identical scans.
    values = (g.sid, row["key"], row["identity"], row["finding"]["applicability"],
              row["score"], row["prior"] and row["prior"]["id"],
              data["settings"], row["blocked"], row["dismissed"], row["back"], fields)
    return hmac.new(current_app.secret_key, json.dumps(values, sort_keys=True).encode(), "sha256").hexdigest()


def register(app, config, users, snapshot, clock):
    app.jinja_env.globals["decision_reasons"] = REASONS

    @app.get("/findings/dismissal")
    @app.post("/findings/decision", endpoint="decide")
    @requires("view", post=("view", "dismiss_findings"))
    def dismissal():
        writing = request.method == "POST"
        if writing and not g.accounts:
            abort(403)
        form = request.form if writing else request.args
        if any(len(form.getlist(key)) != 1 for key in form):
            abort(400)
        key = _text(form, "asset", required=True), _text(form, "advisory", required=True)
        back = _text(form, "back", limit=16384) or url_for("findings")
        if back != url_for("findings") and not back.startswith(url_for("findings") + "?"):
            abort(400)
        action = _text(form, "action")
        lock = OperationLock(config, "run")
        acquired = writing and lock.acquire()
        try:
            with users.transaction() if acquired else nullcontext() as db:
                if acquired:
                    try:
                        for permission in PERMISSIONS:
                            actor = users.require_permission_in(db, g.entry.proof, permission)
                    except ConfigurationError:
                        abort(403)
                now = clock()
                data = snapshot(asset_id=key[0], parts={"assets", "findings"}, now=now)
                data["findings"] = [r for r in data["findings"] if r["key"] == key]
                if not data["findings"]:
                    return render_template("decision.html", error="Finding changed or no longer available."), 409 if writing else 404
                decisions = latest(users, db, key[0], detail=data)
                if decisions is None:
                    abort(503)
                assess(config, data, decisions, now, data["inventory"], detail=True)
                row = data["findings"][0]
                today, limit = now.date(), row["limit"]
                row.update(back=back, tomorrow=today + timedelta(days=1), maximum=today + timedelta(days=limit),
                           default=today + timedelta(days=min(limit, 30)))
                row["token"] = _token(row, data)

                def page(error="", status=200, **values):
                    if row["prior"] and data["identities"].get(key[0]) == asset_key(Asset(**row["finding"]["asset"])):
                        note = ",note" if {"view_audit", "dismiss_findings"} & g.permissions else ""
                        with closing(users._connect(create=False)) as history:
                            row["history"] = history.execute(f"""SELECT action,at,username,reason,end_date,
                                count(*) OVER () AS total{note} FROM cb_finding_decision
                                WHERE asset_id=? AND advisory=? AND identity=? AND id<=? ORDER BY id DESC LIMIT 50""",
                                (*key, row["identity"], row["prior"]["id"])).fetchall()
                    return render_template("decision.html", row=row, severity=_cvss_severity(row["score"]),
                                           error=error, **values), status

                if not writing:
                    return page()
                if not acquired:
                    return page("A scan or another change is in progress. Try again.", 409)
                try:
                    note = validate_note(form.get("note"))
                except ConfigurationError:
                    note = None
                if not note or not note.strip():
                    return page("Explanation must be one line of 1 to 500 characters.", 400)
                reason, end = form.get("reason", ""), form.get("end", "")
                fields = (reason, note, end) if action == "confirm" else ()
                if not hmac.compare_digest(_token(row, data, *fields).encode(), form.get("token", "").encode()):
                    return page("The finding, decision or form changed. Review it again.", 409)
                if action == "reopen":
                    if not row["prior"] or row["prior"]["action"] != "dismissed" or reason or end:
                        abort(400)
                else:
                    if action not in {"preview", "confirm"} or row["blocked"] or row["dismissed"] or reason not in REASONS:
                        return page("Check the reason and the current finding.", 400)
                    try:
                        first_open = date.fromisoformat(end)
                    except ValueError:
                        first_open = today
                    if first_open.isoformat() != end or not row["tomorrow"] <= first_open <= row["maximum"]:
                        return page("Invalid or changed end date.", 409 if action == "confirm" else 400)
                    if action == "preview":
                        return page(reason=reason, note=note, end=end, token=_token(row, data, reason, note, end))
                event = "reopened" if action == "reopen" else "dismissed"
                stamp = now.isoformat()
                cursor = db.execute("""INSERT INTO cb_finding_decision
                    (asset_id,advisory,action,username,at,reason,note,end_date,applicability,identity,score)
                    VALUES (?,?,?,?,?,?,?,?,?,?,?)""", (*key, event, actor.username, stamp, reason, note, end,
                        row["finding"]["applicability"], row["identity"], row["score"]))
                label = f"finding_{event}:Asset {key[0]} · {key[1]} · #{cursor.lastrowid}"
                append_audit_row(db, label, actor.username, stamp, actor=actor.username)
        finally:
            if acquired:
                lock.release()
        flash(f"Finding {event}.", "decision")
        return redirect(back, code=303)
