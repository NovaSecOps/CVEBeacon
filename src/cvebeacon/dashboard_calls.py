"""Read and update client calls on Findings."""

from contextlib import closing
import hmac
import sqlite3

from flask import abort, current_app, g, redirect, render_template, request, url_for

from . import client_calls as calls, restore_marker
from .dashboard import _text, requires
from .errors import CVEBeaconError, ConfigurationError
from .locking import OperationLock
from .sources.common import cve_id
from .watch.records import canonical_json

PERMISSIONS = ("view", "report")
READ_ERRORS = (CVEBeaconError, sqlite3.Error, OSError, ValueError, TypeError)


def attach(config, users, scan, data, rows, now):
    if not g.accounts:
        return
    groups = {}
    for row in rows:
        if target := calls.pair(row):
            groups.setdefault(target, []).append(row)
    if not groups:
        return
    if g.restore_warning:
        results = {p: dict(error=calls.CHECK_SCAN) for p in groups}
    else:
        try:
            with closing(users._connect(create=False)) as db:
                results = calls.calls(scan, data, config, db, groups, now)
        except READ_ERRORS:
            results = {p: dict(error=calls.UNAVAILABLE) for p in groups}
    for i, (target, matches) in enumerate(groups.items()):
        call = results[target]
        if "error" in call:
            for row in matches:
                row["call_error"] = call["error"]
            continue
        shown = set()
        call.update(cve=target[1], anchor=f"call-{i}", actions={})
        for row in matches:
            asset, advisory = row["key"]
            if (not row["current_inventory"] or row["observation"] != "latest"
                    or call["members"].get(asset, (None,))[0] != advisory.strip().upper()):
                row["call_error"] = call["check"]
                continue
            if not shown:
                call["client"] = row["finding"]["asset"]["client"]
            row.update(call=call, repeat=bool(shown))
            shown.add(asset)
        call["more"] = len(shown) < call["count"]
        if "report" in g.permissions:
            call["actions"] = calls.actions(call, g.user)


def _token(call, action, back):
    values = g.sid, action, call["client"], call["cve"], call["state"], call["proof"], back
    return hmac.new(current_app.secret_key, canonical_json(values).encode(), "sha256").hexdigest()


def register(app, config, users, store, snapshot, clock):
    app.jinja_env.globals["call_token"] = _token

    @app.post("/findings/contact")
    @requires(PERMISSIONS)
    def contact():
        if not g.accounts:
            abort(403)
        form = request.form
        if set(form) != {"csrf", "client", "cve", "action", "back", "token"} or request.files:
            abort(400)
        client = _text(form, "client", required=True, limit=120)
        cve = _text(form, "cve", required=True)
        action = _text(form, "action", required=True)
        back = _text(form, "back", required=True, limit=8192)
        token = _text(form, "token", required=True, limit=64)
        path = url_for("findings")
        if (action not in {"taken", "spoke", "cleared"} or cve != cve_id(cve)
                or not back.startswith((path + "?", path + "#"))):
            abort(400)

        def conflict(message="The call or scan changed. Reload Findings."):
            return render_template("error.html", code=409, call_error=message), 409

        lock = OperationLock(config, "run")
        if not lock.acquire():
            return conflict("Another change is in progress. Try again.")
        try:
            if restore_marker.present(config.database_path.parent):
                return render_template("error.html", code=503, restore_blocked=True), 503
            with users.transaction() as db:
                try:
                    for permission in PERMISSIONS:
                        actor = users.require_permission_in(db, g.entry.proof, permission)
                except ConfigurationError:
                    abort(403)
                now = clock()
                target = client.casefold(), cve
                with store.reading() as scan:
                    data = snapshot(parts={"assets", "findings"}, summarize_findings=True, now=now, db=scan)
                    try:
                        call = calls.calls(scan, data, config, db, [target], now)[target]
                    except READ_ERRORS:
                        return conflict(calls.UNAVAILABLE)
                if "error" in call:
                    return conflict(call["error"])
                call.update(client=client, cve=cve)
                if (action not in calls.actions(call, actor)
                        or not hmac.compare_digest(token.encode(), _token(call, action, back).encode())):
                    if call["state"] == action and calls.own(call["entry"], actor):
                        return redirect(back, code=303)  # A double click. The first one saved this entry.
                    if call["state"] == "taken":
                        name = call["entry"]["name"]
                        return conflict(f"{name} took this call. Check with {name} before calling.")
                    return conflict()
                if app.extensions["account_sessions"].get(g.sid) is not g.entry:
                    abort(403)
                calls.save(db, call, actor, action, client, cve, now)
        finally:
            lock.release()
        return redirect(back, code=303)
