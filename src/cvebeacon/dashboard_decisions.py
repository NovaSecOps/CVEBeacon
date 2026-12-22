"""Private, reversible work-list decisions over current scan observations."""

from contextlib import closing, nullcontext
from datetime import date, datetime, timedelta
import hashlib
import hmac
import json
import re
import sqlite3

from flask import abort, current_app, flash, g, redirect, render_template, request, url_for

from .applicability import identity_text, known_version
from .dashboard import _cvss_severity, _text, requires
from .errors import ConfigurationError, StateError
from .locking import OperationLock
from .models import Asset
from .state import _payload_fingerprint
from .watch import explorer_index
from .watch.reported import validate_note
from .watch.users import append_audit_row

REASONS = ("Feature unused", "Wrong product match", "Risk accepted", "Vendor fix in this build")
FLAGS = ("cisa_kev", "eu_kev", "vulncheck_kev", "vulncheck_ransomware",
         "shodan_cvedb_kev", "shodan_cvedb_ransomware")
PERMISSIONS = {"view", "dismiss_findings"}
UNAVAILABLE = "Decision history unavailable. Findings stay open."


def _asset_key(asset):
    return asset.target_key, asset.client.strip().casefold(), asset.system_id


def newest(users):
    if not g.accounts:
        return 0
    with closing(users._connect(create=False)) as db:
        return db.execute("SELECT max(id) FROM cb_finding_decision").fetchone()[0] or 0


def latest(users, db=None, asset=None):
    if not g.accounts:
        return {}
    try:
        with closing(users._connect(create=False)) if db is None else nullcontext(db) as connection:
            rows = connection.execute("""
                SELECT * FROM cb_finding_decision WHERE id IN (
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
            for r in db.execute("""SELECT j.value AS identifier,m.*,c.cisa_kev_added FROM json_each(?) j
                    LEFT JOIN watch_explorer_metrics m ON m.cve_id=j.value
                    LEFT JOIN watch_cve c ON c.cve_id=j.value
                    WHERE m.cve_id IS NOT NULL OR c.cve_id IS NOT NULL""", (identifiers,)):
                levels = [r[s + "_exploitation"] for s in sources]
                scores = [r[s + "_score"] for s in sources]
                valid = [s for s in scores if isinstance(s, (float, int)) and -1 <= s <= 10]
                unavailable = len(valid) != len(scores) or any(x not in explorer_index.EXPLOITATION_LEVELS.values() for x in levels)
                exploited = 3 in levels or ("cisa_kev" not in active and bool(r["cisa_kev_added"]))
                risks[r["identifier"]] = (exploited, max(valid, default=-1), unavailable)
            for catalog, cve in db.execute("""SELECT catalog,cve_id FROM json_each(?) j
                    JOIN watch_kev k ON k.cve_id=j.value""", (identifiers,)):
                if catalog + "_kev" in active:
                    risks[cve] = (True, -1, False)
            return risks
    except (StateError, sqlite3.Error, OSError, TypeError):
        return None


def _blocked(data, row, asset):
    """Reasons that also end an existing dismissal."""
    finding = row["finding"]
    vuln = finding["vulnerability"]
    key, advisory = row["key"]
    if data["settings"] is None:
        return "Settings unavailable."
    if data["identities"].get(key) != _asset_key(asset):
        return "Asset identity changed or removed from inventory."
    try:
        if not timedelta() <= data["now"] - datetime.fromisoformat(row["last_seen"]) <= timedelta(days=8):
            return "Finding not confirmed within eight days."
    except (TypeError, ValueError):
        return "Last confirmation unavailable."
    if finding["applicability"] not in {"affected", "needs_review"}:
        return "Only affected findings and findings needing review can be dismissed."
    if vuln.get("rejected") is not False:
        return "Advisory rejected or status unknown."
    conflicts = finding.get("conflicts")
    if not isinstance(conflicts, list) or any(not str(c).startswith("CVSS claims differ;") for c in conflicts):
        return "Sources disagree on applicability or conflict information is unavailable."
    if not row["fingerprint"] or vuln.get("advisory_id") != advisory:
        return "Evidence identity unavailable."
    if any(row["flags"].values()):
        return "Known exploited."
    if any((key, source) not in data["answers"] for source in data["catalogs"]):
        return "Unknown exploitation status. No answer from an enabled list within eight days."
    score = row["score"]
    if not _valid_score(score):
        return "Invalid score."
    if row["score_gap"] and row["prior"] and _valid_score(row["prior"]["score"]):
        score = row["prior"]["score"]
    for exploited, maximum, _ in row["risks"].values():
        if exploited:
            return "Watch reports this CVE as exploited."
        if maximum > (-1 if score is None else score):
            return "Watch reports a higher score."
    return ""


def _valid_score(score):
    return score is None or (type(score) in (int, float) and 0 <= score <= 10)


def _expired(row, decision, now):
    try:
        if decision["action"] != "dismissed":
            return "Reopened manually." if decision["action"] == "reopened" else UNAVAILABLE
        if not isinstance(decision["flags"], str) or not re.fullmatch(r"[a-f0-9]{64}(:[a-f0-9]{64})?", decision["fingerprint"]):
            return UNAVAILABLE
        flags = json.loads(decision["flags"])
        start = datetime.fromisoformat(decision["at"])
        end = date.fromisoformat(decision["end_date"])
        if (decision["reason"] not in REASONS or not isinstance(decision["username"], str)
                or not decision["username"].strip() or not _valid_score(decision["score"])
                or not isinstance(decision["note"], str) or not validate_note(decision["note"])
                or flags.keys() != set(FLAGS) or any(v is not None and v is not False for v in flags.values())
                or start.utcoffset() != timedelta(0) or start > now or end.isoformat() != decision["end_date"]
                or not 1 <= (end - start.date()).days <= row["limit"]):
            return UNAVAILABLE
        if now.date() >= end:
            return "Dismissal expired."
        if decision["identity"] != row["identity"]:
            return "Asset identity changed or advisories merged."
        reviewed, _, unscored = decision["fingerprint"].partition(":")
        if reviewed != row["fingerprint"] and not (row["score_gap"] and unscored == row["fingerprint"]):
            return "Evidence changed."
    except (TypeError, ValueError, AttributeError, ConfigurationError, RecursionError):
        return UNAVAILABLE
    return ""


def assess(config, data, decisions, now, inventory, *, detail=False):
    """Evaluate prior decisions before filtering. Require fresh answers for a new decision."""
    rows = data["findings"]
    data["now"] = now
    data["catalogs"] = {source: field for source, field, enabled in (
        ("cisa_kev", "cisa_kev", config.sources.cisa_kev_enabled),
        ("eu_kev", "eu_kev", config.sources.eu_kev_enabled),
        ("vulncheck", "vulncheck_kev", data["vulncheck_on"])) if enabled}
    if decisions or detail:
        data["identities"] = {k: _asset_key(a) for k, a in inventory.items()}
        for item in data["assets"]:
            asset = Asset(**item["asset"])
            if data["identities"].get(asset.asset_id) != _asset_key(asset):
                data["identities"].pop(asset.asset_id, None)
        mappings = {(identity_text(m.vendor), identity_text(m.product)): m.cpe
                    for m in reversed(config.product_mappings)}
        risks = _watch(config, rows if detail else (r for r in rows if r["key"] in decisions))
        try:
            data["settings"] = hashlib.sha256(config.config_path.read_bytes()).hexdigest()
        except OSError:
            data["settings"] = None
    count = 0
    for row in rows:
        prior = (decisions or {}).get(row["key"])
        row.update(prior=prior, dismissed=False)
        if not prior and not detail:
            continue
        finding = row["finding"]
        asset = Asset(**finding["asset"])
        vuln = finding["vulnerability"]
        mapping = mappings.get((identity_text(asset.vendor), identity_text(asset.product)))
        identity = (_asset_key(asset), mapping if asset.identity_path == "product" else None,
                    sorted(set(vuln.get("source_ids", ()))))
        row.update(identity=hashlib.sha256(json.dumps(identity).encode()).hexdigest(),
                   limit=90 if known_version(asset.version) or asset.commit else 7,
                   flags={name: vuln.get(name) for name in FLAGS}, score=vuln.get("cvss_score"),
                   score_gap=vuln.get("cvss_score") is None and asset.asset_id in data["score_gaps"],
                   risks={cve: risks[cve] for cve in _cves(row) if risks and cve in risks})
        row["blocked"] = _blocked(data, row, asset)
        if prior:
            row["why"] = row["blocked"] or _expired(row, prior, now)
            row["prior"] = {k: prior[k] for k in ("id", "action", "username", "end_date")}
            row["dismissed"] = not row["why"]
            count += row["dismissed"]
        if detail and not row["blocked"]:
            if not data["latest"] or row["last_seen"] != data["latest"]["completed_at"]:
                row["blocked"] = "Not confirmed by the latest completed scan."
            elif any(not data["answers"][asset.asset_id, s] or vuln.get(f) is not False
                     for s, f in data["catalogs"].items()):
                row["blocked"] = "Unknown exploitation status from an enabled list."
            elif risks is None or any(r[2] for r in row["risks"].values()):
                row["blocked"] = "Watch data unavailable."
    return count


def _token(row, data, *fields):
    # Sign the reviewed evidence, not the scan time or transient coverage.
    values = (g.sid, row["key"], row["identity"], row["fingerprint"], row["finding"]["applicability"],
              row["score"], row["flags"], row["risks"], row["prior"] and row["prior"]["id"],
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
                decisions = latest(users, db, key[0])
                if decisions is None:
                    abort(503)
                assess(config, data, decisions, now, data["inventory"], detail=True)
                row = data["findings"][0]
                today, limit = now.date(), row["limit"]
                row.update(back=back, tomorrow=today + timedelta(days=1), maximum=today + timedelta(days=limit),
                           default=today + timedelta(days=min(limit, 30)))
                row["token"] = _token(row, data)

                def page(error="", status=200, **values):
                    if row["prior"]:
                        note = ",note" if {"view_audit", "dismiss_findings"} & g.permissions else ""
                        with closing(users._connect(create=False)) as history:
                            row["history"] = history.execute(f"""SELECT action,at,username,reason,end_date,
                                count(*) OVER () AS total{note} FROM cb_finding_decision
                                WHERE asset_id=? AND advisory=? AND id<=? ORDER BY id DESC LIMIT 50""",
                                (*key, row["prior"]["id"])).fetchall()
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
                # Package enrichment can lose CVSS during an outage. Keep a second exact
                # match for that case, with every other part of the evidence unchanged.
                fingerprint = row["fingerprint"]
                finding = row["finding"]
                if row["score"] is not None and any(e["source"] == "osv" for e in finding["evidence"]):
                    vuln = dict(finding["vulnerability"], cvss_score=None, cvss_version=None, cvss_vector=None)
                    fingerprint += ":" + _payload_fingerprint(dict(finding, vulnerability=vuln))
                cursor = db.execute("""INSERT INTO cb_finding_decision
                    (asset_id,advisory,action,username,at,reason,note,end_date,fingerprint,identity,score,flags)
                    VALUES (?,?,?,?,?,?,?,?,?,?,?,?)""", (*key, event, actor.username, stamp, reason, note, end,
                        fingerprint, row["identity"], row["score"], json.dumps(row["flags"])))
                label = f"finding_{event}:Asset {key[0]} · {key[1]} · #{cursor.lastrowid}"
                append_audit_row(db, label, actor.username, stamp, actor=actor.username)
        finally:
            if acquired:
                lock.release()
        flash(f"Finding {event}.", "decision")
        return redirect(back, code=303)
