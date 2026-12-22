"""Private, reversible work-list decisions over current scan observations."""

from collections import defaultdict
from contextlib import closing, nullcontext
from datetime import date, datetime, timedelta
import hashlib
import hmac
import json
import sqlite3

from flask import abort, current_app, g, redirect, render_template, request, url_for

from .applicability import known_version
from .dashboard import _cvss_severity, _text, requires
from .errors import ConfigurationError, StateError
from .locking import OperationLock
from .models import Asset
from .watch import explorer_index
from .watch.reported import validate_note
from .watch.users import append_audit_row

REASONS = ("Feature unused", "Wrong product match", "Risk accepted", "Vendor fix in this build")
FLAGS = ("cisa_kev", "eu_kev", "vulncheck_kev", "vulncheck_ransomware",
         "shodan_cvedb_kev", "shodan_cvedb_ransomware")
PERMISSIONS = {"view", "dismiss_findings"}
UNAVAILABLE = "Decision history unavailable. Findings stay open."


def _identity(asset):
    fields = asset.target_key, asset.client.strip().casefold(), asset.system_id
    return hashlib.sha256(json.dumps(fields).encode()).hexdigest()


def latest(users, db=None, asset=None):
    if not g.accounts:
        return {}
    try:
        with closing(users._connect(create=False)) if db is None else nullcontext(db) as connection:
            rows = connection.execute("""
                SELECT id,asset_id,advisory,action,username,at,reason,end_date,fingerprint,identity,score,flags
                FROM cb_finding_decision WHERE id IN (
                    SELECT max(id) FROM cb_finding_decision WHERE ? IS NULL OR asset_id=?
                    GROUP BY asset_id,advisory)""", (asset, asset))
            return {(r["asset_id"], r["advisory"]): dict(r) for r in rows}
    except (StateError, sqlite3.Error, OSError):
        return None


def _cves(row):
    v = row["finding"]["vulnerability"]
    names = (row["key"][1], v.get("cve_id"), *v.get("aliases", ()), *v.get("source_ids", ()))
    return {name.upper() for name in names if name and name.upper().startswith("CVE-")}


def _watch(config, rows):
    """Read enabled Explorer projections in bulk, including CVE aliases."""
    if not config.watch.enabled:
        return {}
    active = config.watch.sources
    sources = [s for s in explorer_index.SOURCES if s == "nvd" or s in active]
    identifiers = json.dumps(list({cve for row in rows for cve in _cves(row)}))
    try:
        if not config.watch.database.is_file():
            return None
        with current_app.extensions["dashboard_watch"]["store"].read() as db:
            marker = db.execute("SELECT value FROM watch_meta WHERE key='explorer_storage'").fetchone()
            if not marker or marker[0] != explorer_index.STORAGE:
                return None
            risks = {}
            for r in db.execute("""SELECT m.*, c.cisa_kev_added FROM json_each(?) j
                    LEFT JOIN watch_explorer_metrics m ON m.cve_id=j.value
                    LEFT JOIN watch_cve c ON c.cve_id=j.value
                    WHERE m.cve_id IS NOT NULL OR c.cve_id IS NOT NULL""", (identifiers,)):
                if not r["cve_id"] or any(
                    r[s + "_exploitation"] not in explorer_index.EXPLOITATION_LEVELS.values()
                    or not -1 <= r[s + "_score"] <= 10 for s in sources
                ):
                    return None
                active_exploit = any(r[s + "_exploitation"] == 3 for s in sources)
                if "cisa_kev" not in active and r["cisa_kev_added"]:
                    active_exploit = True
                risks[r["cve_id"]] = (active_exploit, max(r[s + "_score"] for s in sources))
            for catalog, cve in db.execute("""SELECT catalog,cve_id FROM json_each(?) j
                    JOIN watch_kev k ON k.cve_id=j.value""", (identifiers,)):
                if catalog + "_kev" in active:
                    risks[cve] = (True, -1)
            return risks
    except (StateError, sqlite3.Error, OSError, TypeError):
        return None


def _blocked(data, row, watch):
    finding = row["finding"]
    vuln = finding["vulnerability"]
    key, advisory = row["key"]
    latest_run, attempt = data["latest"], data["attempt"]
    if data["settings"] is None:
        return "Settings unavailable."
    if data["inventory_incomplete"]:
        return "Current inventory unavailable or incomplete."
    if data["stale"]:
        return "The scan is stale."
    if attempt and attempt["status"] != "completed" and not attempt["run_id"] and (
            attempt["started_at"] >= latest_run["started_at"]):
        return "The latest scan did not finish successfully."
    if row["last_seen"] != latest_run["completed_at"]:
        return "Not refreshed by the latest scan."
    if data["identities"].get(key) != row["identity"]:
        return "Asset identity changed or removed from inventory."
    if (latest_run["status"] != "completed" and not latest_run["coverage_unknown_count"]
            and not data["failed_assets"]):
        return "The scan did not cover the full inventory."
    if key not in data["covered"] or key in data["failed_assets"]:
        return "Asset coverage failed or is unknown."
    if finding["applicability"] not in {"affected", "needs_review"}:
        return "Only affected findings and findings needing review can be dismissed."
    if vuln.get("rejected") is not False:
        return "Advisory rejected or status unknown."
    if finding.get("conflicts") != []:
        return "Sources disagree or conflict information is unavailable."
    if not row["fingerprint"] or vuln.get("advisory_id") != advisory:
        return "Evidence identity unavailable."
    if any(row["flags"].values()):
        return "Known exploited."
    if any(vuln.get(field) is None for field in data["catalogs"]) and _cves(row):
        return "Unknown exploitation status from an enabled source."
    if watch is None:
        return "Watch data unavailable."
    score = row["score"]
    if score is not None and (type(score) not in (int, float) or not 0 <= score <= 10):
        return "Invalid score."
    for cve in _cves(row) if watch else ():
        exploited, maximum = watch.get(cve, (False, -1))
        if exploited:
            return "Watch reports this CVE as exploited."
        if maximum > (-1 if score is None else score):
            return "Watch reports a higher score."
    return ""


def _expired(row, decision, today):
    try:
        if decision["action"] != "dismissed":
            return "Reopened manually."
        flags = json.loads(decision["flags"])
        start = datetime.fromisoformat(decision["at"])
        end = date.fromisoformat(decision["end_date"])
        if (decision["reason"] not in REASONS or not decision["username"] or flags.keys() != set(FLAGS)
                or any(value is not None and value is not False for value in flags.values())
                or start.utcoffset() != timedelta(0) or not 1 <= (end - start.date()).days <= row["limit"]):
            return UNAVAILABLE
        if today >= end:
            return "Dismissal expired."
        if decision["identity"] != row["identity"]:
            return "Asset identity changed."
        if decision["fingerprint"] != row["fingerprint"]:
            return "Evidence changed."
        if decision["score"] != row["score"]:
            return "Severity score changed."
    except (TypeError, ValueError, AttributeError):
        return UNAVAILABLE
    return ""


def assess(config, data, decisions, now, inventory):
    """Evaluate every prior action before filtering. Keep notes out of summaries."""
    rows = data["findings"]
    data["today"] = now.date()
    data["catalogs"] = [field for field, enabled in (
        ("cisa_kev", config.sources.cisa_kev_enabled), ("eu_kev", config.sources.eu_kev_enabled),
        ("vulncheck_kev", data["vulncheck_on"])) if enabled]
    data["identities"] = {key: _identity(asset) for key, asset in inventory.items()}
    data["observations"] = {a["asset"]["asset_id"]: a for a in data["assets"]}
    data["covered"] = {key for key, a in data["observations"].items()
                       if a.get("coverage", "unknown") in (None, "needs_review")
                       and _identity(Asset(**a["asset"])) == data["identities"].get(key)}
    data["watch_risks"] = _watch(config, rows) if decisions or PERMISSIONS <= g.permissions else {}
    if decisions or PERMISSIONS <= g.permissions:
        try:
            data["settings"] = hashlib.sha256(config.config_path.read_bytes()).hexdigest()
        except OSError:
            data["settings"] = None
    count = 0
    actions = decisions or {}
    for row in rows:
        prior = actions.get(row["key"])
        row.update(prior=prior, dismissed=False)
        if decisions is None:
            row["blocked"] = UNAVAILABLE
        elif prior:
            _prepare(row, data)
            row["why"] = row["blocked"] or _expired(row, prior, now.date())
            row["dismissed"] = not row["why"]
            count += row["dismissed"]
    return count


def _prepare(row, data):
    if "blocked" in row:
        return
    finding = row["finding"]
    asset = Asset(**finding["asset"])
    vuln = finding["vulnerability"]
    limit = 90 if known_version(asset.version) or asset.commit else 7
    row.update(identity=_identity(asset), score=vuln.get("cvss_score"), limit=limit,
               flags={name: vuln.get(name) for name in FLAGS})
    row["blocked"] = _blocked(data, row, data["watch_risks"])
    today = data["today"]
    row.update(tomorrow=today + timedelta(days=1), maximum=today + timedelta(days=limit),
               default=today + timedelta(days=min(limit, 30)))


def _token(row, data, *fields):
    # Bind the session, complete observation, scan and latest action to the displayed form.
    risks = data["watch_risks"]
    values = (g.sid, row["key"], row["finding"], row["fingerprint"], row["prior"],
              data["settings"], data["observations"].get(row["key"][0]),
              {cve: risks[cve] for cve in _cves(row) if risks and cve in risks},
              data["latest"], data["attempt"], row["blocked"], row["dismissed"], fields)
    return hmac.new(current_app.secret_key, json.dumps(values, sort_keys=True).encode(), "sha256").hexdigest()


def details(users, rows, data):
    history = defaultdict(list)
    ids = [row["prior"]["id"] for row in rows if row["prior"]]
    if ids:
        note = ",h.note" if {"view_audit", "dismiss_findings"} & g.permissions else ""
        try:
            with closing(users._connect(create=False)) as db:
                for r in db.execute(f"""SELECT h.asset_id,h.advisory,h.action,h.at,h.username,h.reason,h.end_date{note}
                        FROM cb_finding_decision d JOIN cb_finding_decision h ON h.asset_id=d.asset_id
                        AND h.advisory=d.advisory AND h.id<=d.id WHERE d.id IN (SELECT value FROM json_each(?))
                        ORDER BY h.id DESC""", (json.dumps(ids),)):
                    history[r["asset_id"], r["advisory"]].append(r)
        except (StateError, sqlite3.Error, OSError):
            data["decision_error"] = UNAVAILABLE
    for row in rows:
        row["history"] = history[row["key"]]
        if PERMISSIONS <= g.permissions and row.get("blocked") != UNAVAILABLE:
            _prepare(row, data)
            if data["settings"] is not None:
                row["token"] = _token(row, data)


def register(app, config, users, snapshot, clock):
    app.jinja_env.globals["decision_reasons"] = REASONS

    @app.post("/findings/decision")
    @requires(("view", "dismiss_findings"))
    def decide():
        if not g.accounts:
            abort(403)
        form = request.form
        if any(len(form.getlist(key)) != 1 for key in form):
            abort(400)
        action = _text(form, "action")
        if action not in {"preview", "confirm", "reopen"}:
            abort(400)
        key = _text(form, "asset", required=True), _text(form, "advisory", required=True)
        try:
            note = validate_note(form.get("note"))
        except ConfigurationError:
            abort(400)
        if not note or not note.strip():
            abort(400)
        reason, end = form.get("reason", ""), form.get("end", "")
        lock = OperationLock(config, "run")
        if not lock.acquire():
            return render_template("decision.html", error="A scan or another change is in progress. Try again."), 409
        try:
            with users.transaction() as db:
                try:
                    for permission in PERMISSIONS:
                        actor = users.require_permission_in(db, g.entry.proof, permission)
                except ConfigurationError:
                    abort(403)
                now = clock()
                data = snapshot(asset_id=key[0], parts={"assets", "findings"}, now=now)
                decisions = latest(users, db, key[0])
                if decisions is None:
                    abort(503)
                assess(config, data, decisions, now, data["inventory"])
                row = next((r for r in data["findings"] if r["key"] == key), None)
                if row:
                    _prepare(row, data)
                fields = (reason, note, end) if action == "confirm" else ()
                if not row or not hmac.compare_digest(_token(row, data, *fields).encode(),
                                                       form.get("token", "").encode()):
                    return render_template("decision.html", error="The finding, decision or form changed. Review it again."), 409
                if action == "reopen":
                    if not row["prior"] or row["prior"]["action"] != "dismissed" or reason or end:
                        abort(400)
                else:
                    if row["blocked"] or row["dismissed"] or reason not in REASONS:
                        abort(400)
                    try:
                        first_open = date.fromisoformat(end)
                    except ValueError:
                        abort(400)
                    if first_open.isoformat() != end or not row["tomorrow"] <= first_open <= row["maximum"]:
                        status = 409 if action == "confirm" else 400
                        return render_template("decision.html", error="Invalid or changed end date."), status
                    if action == "preview":
                        return render_template("decision.html", row=row, severity=_cvss_severity(row["score"]),
                            reason=reason, note=note, end=end, token=_token(row, data, reason, note, end))
                event = "reopened" if action == "reopen" else "dismissed"
                stamp = now.isoformat()
                cursor = db.execute("""INSERT INTO cb_finding_decision
                    (asset_id,advisory,action,username,at,reason,note,end_date,fingerprint,identity,score,flags)
                    VALUES (?,?,?,?,?,?,?,?,?,?,?,?)""", (*key, event, actor.username, stamp, reason, note, end,
                        row["fingerprint"], row["identity"], row["score"], json.dumps(row["flags"])))
                append_audit_row(db, f"finding_{event}:{cursor.lastrowid}", actor.username, stamp, actor=actor.username)
        finally:
            lock.release()
        return redirect(url_for("findings", asset=key[0], advisory=key[1]), code=303)
