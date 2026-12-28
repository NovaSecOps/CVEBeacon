"""Read-only release status and administrator-only update requests."""
from importlib.metadata import version
import os

from flask import Blueprint, abort, current_app, flash, g, redirect, render_template, request, url_for

from . import update_transaction, update_versions
from .dashboard_ops import _text, requires, require_accounts
from .errors import CVEBeaconError
from .updater import (
    ADVICE, DISK_HINT, EARLIEST, MAX_NOTES, Removal, check, control_paths, diagnostic_version, read_request,
    read_status, release_version, request_update, space_message, status_time, unsupported_reason,
)


UPDATE_REASON_TEXT = {
    **ADVICE,
    "preflight-crontab-unreadable": "The crontab could not be read inside the update service.",
    "preflight-managed-crontab": "A managed schedule must be removed before the updater can continue.",
    "preflight-unfinished-client-archive": "An unfinished client delete or restore must be finished with cvebeacon inventory restore-client before updating.",
    "preflight-invalid-client-archive": "Ask an administrator to inspect client archive storage before updating.",
    "preflight-doctor": "The installed version did not pass its health check. Run cvebeacon doctor, repair what it reports and retry.",
    "preflight-failed": "The updater could not complete its access checks.",
    "check-network": "The updater could not reach the release service.",
    "check-failed": "The release check could not be completed.",
    "verify-signature": "The release signature could not be verified.",
    "verify-artifact": "A release artifact could not be verified.",
    "probe-unhealthy": "The dashboard did not pass its health check after starting.",
    "quiesce-failed": "A running service could not be stopped cleanly.",
    "lock-failed": "The updater could not acquire the required locks.",
    "freeze-failed": "The dashboard could not be stopped for the update.",
    "backup-failed": "The pre-update backup could not be created.",
    "backup-database-busy": "A database stayed busy while the update backup was being created.",
    "install-failed": "The verified release could not be installed.",
    "migrate-failed": "The state migration did not complete.",
    "switch-failed": "The updater could not select the new release.",
    "start-failed": "The dashboard could not be started after the update.",
    "doctor-failed": "The local health checks did not pass after the update.",
    "recovery-incomplete": "Automatic recovery could not finish; writes remain blocked until recovery succeeds.",
    "adopt-failed": "The updater could not finish adopting the installation.",
    "finalize-timers-failed": "The updater could not restart the timers after committing the transaction.",
    "finalize-archive-failed": "The updater could not archive the completed transaction.",
    "finalize-cleanup-failed": "Update cleanup needs administrator review.",
    "policy-invalid": "The administrator's update policy could not be loaded.",
    "request-invalid": "The dashboard update request was invalid.",
    "request-claim-failed": "The updater could not claim the dashboard update request.",
    "version-invalid": "The updater requires a canonical release version.",
    "update-failed": "The updater could not complete the requested operation.",
}


def _strip_comments(notes):
    """Scan once and discard complete or unterminated nested comments."""
    notes = notes[:MAX_NOTES]
    parts = []
    cursor = depth = 0
    while cursor < len(notes):
        if depth == 0:
            opening = notes.find("<!--", cursor)
            if opening == -1:
                parts.append(notes[cursor:])
                break
            parts.append(notes[cursor:opening])
            cursor = opening
        if notes.startswith("<!--", cursor):
            cursor += 4
            if notes.startswith(">", cursor):
                cursor += 1
            elif notes.startswith("->", cursor):
                cursor += 2
            else:
                depth += 1
        elif notes.startswith(("-->", "--!>"), cursor):
            cursor += 4 if notes.startswith("--!>", cursor) else 3
            depth -= 1
        else:
            cursor += 1
    return "".join(parts).strip()


def _reason_text(code):
    return UPDATE_REASON_TEXT.get(code) if isinstance(code, str) else None


def _journal_present():
    prefix = update_transaction.installation_prefix()
    return prefix is not None and os.path.lexists(prefix / update_transaction.JOURNAL)


def _display_status(config):
    persisted = read_status(config)
    status = {key: persisted[key] for key in ("notes", "available", "last_check",
                                             "last_update", "last_request", "last_attempt") if key in persisted}
    notes = status.get("notes")
    status["notes"] = _strip_comments(notes) if isinstance(notes, str) else ""
    status["available"] = diagnostic_version(status.get("available"))
    checked = status_time(status, "last_check")
    status["last_check"] = checked.strftime("%Y-%m-%d %H:%M UTC") if checked is not None else ""
    attempts = []
    for key in ("last_update", "last_request", "last_attempt"):
        value = status.get(key)
        if not isinstance(value, dict):
            status.pop(key, None)
            continue
        entry = dict(value)
        entry["reason_text"] = _reason_text(entry.get("reason"))
        if entry.get("reason") == "space-low":
            entry["reason_text"] = space_message(entry)
        when = status_time(entry)
        entry["time_display"] = when.strftime("%Y-%m-%d %H:%M UTC") if when is not None else ""
        status[key] = entry
        attempts.append((when or EARLIEST, entry))

    _, latest = max(attempts, key=lambda item: item[0], default=(EARLIEST, {}))
    update = status.get("last_update", {})
    recovery = _reason_text(update.get("recovery_reason"))
    finalization = _reason_text(update.get("finalization_reason"))
    warning = update.get("warning")
    if recovery and update.get("result") == "rollback-failed":
        status["recovery_text"] = UPDATE_REASON_TEXT["recovery-incomplete"]
        if recovery != status["recovery_text"]:
            status["recovery_detail"] = recovery
    elif recovery:
        status["recovery_text"] = recovery
    elif update.get("reason") == "recovery-incomplete":
        status["recovery_text"] = update["reason_text"]
    elif not finalization and warning == "completed update recovery could not verify the selected release":
        status["recovery_text"] = "Recovery could not verify the selected release."

    if finalization:
        status["finalization_text"] = finalization
        status["finalization_recover"] = update.get("finalization_reason") in (
            "finalize-timers-failed", "finalize-archive-failed")
    elif not status.get("recovery_text"):
        if warning == "update committed; run update recover to finish finalization":
            status["finalization_text"] = "The update was committed and finalization still needs to finish."
            status["finalization_recover"] = True
        elif warning == "update committed; temporary-file cleanup needs administrator review":
            status["finalization_text"] = UPDATE_REASON_TEXT["finalize-cleanup-failed"]

    status["pending"] = _journal_present()
    if status["pending"] and not (status.get("recovery_text") or status.get("finalization_recover")):
        status["recovery_title"] = "An update is not finished"
        status["recovery_text"] = "The updater may still be working."
    followup = status.get("recovery_text") or status.get("finalization_text")
    if latest.get("reason_text") and not (
        status.get("recovery_text") and (latest is update or latest.get("reason") == "recovery-incomplete")
    ):
        status["failure"] = latest["reason_text"]
        if latest.get("reason") not in ADVICE and not followup:
            status["failure_action"] = "recover" if latest.get("reason") == "recovery-incomplete" else "apply"
    if latest.get("disk_full") or (followup and update.get("disk_full")):
        status["disk_hint"] = DISK_HINT
    failures = ("refused", "refused; administrator review required", "busy", "rolled-back", "rollback-failed", "recovery-refused")
    if not followup and (update.get("unknown_failure") or
                         (latest.get("result") in failures and not latest.get("reason_text"))):
        status["generic"] = UPDATE_REASON_TEXT["update-failed"]
    return status


def create_blueprint(config):
    bp = Blueprint("updates", __name__, url_prefix="/updates")

    @bp.get("/")
    @requires("view")
    def index():
        current = version("cvebeacon")
        status = _display_status(config)
        if status["available"] and release_version(status["available"]) <= release_version(current):
            status.update(available=None, notes="")
        waiting = None
        removal = None
        damaged = False
        if g.accounts and g.user.is_admin and config.update.enabled:
            try:
                waiting = read_request(control_paths(config.config_path)[0])
                if isinstance(waiting, Removal):
                    removal, waiting = waiting.version, None
                elif release_version(waiting) <= release_version(current):
                    waiting = None
            except FileNotFoundError:
                pass
            except (CVEBeaconError, OSError):
                damaged = True
        versions, warning = update_versions.inventory(config.config_path)
        return render_template("updates.html", status=status, current=current, damaged=damaged,
                               versions=versions, versions_warning=warning, removal=removal,
                               enabled=config.update.enabled, notice=unsupported_reason(), waiting=waiting)

    @bp.post("/remove")
    @requires("admin")
    def remove():
        require_accounts()
        name = diagnostic_version(request.form.get("version"))
        if not config.update.enabled or unsupported_reason() or request.form.getlist("version") != [name]:
            abort(400)
        row = update_versions.selected(config.config_path, name)
        if not row:
            abort(400)
        review = "remove:" + row["release_id"]
        with current_app.extensions["account_sessions"].lock:
            if "confirm" not in request.form:
                g.entry.pending_update = review
            elif g.entry.pending_update == review and request.form.getlist("confirm") == [name]:
                g.entry.pending_update = None
            else:
                abort(400)
        if "confirm" not in request.form:
            return render_template("remove_version.html", row=row)
        try:
            waiting = request_update(config, Removal(name, row["release_id"]), g.entry.proof,
                                     current_app.extensions["dashboard_users"])
            if waiting:
                flash("Another request is waiting. Check its result first.", "update_request_failed")
        except (CVEBeaconError, OSError):
            flash("Check Updates and the updater log before retrying removal.", "update_request_failed")
        return redirect(url_for("updates.index"), code=303)

    @bp.post("/check")
    @requires("admin")
    def check_now():
        require_accounts()
        if not config.update.enabled:
            flash(
                "Release checks are turned off. An administrator can turn them on in the configuration.",
                "update_check_failed",
            )
            return redirect(url_for("updates.index"), code=303)
        try:
            result = check(config)
            current_app.extensions["dashboard_users"].record_action("update_check", username=g.user.username, actor=g.user.username)
        except (CVEBeaconError, OSError):
            flash("The release check failed. Try again later.", "update_check_failed")
            return redirect(url_for("updates.index"), code=303)
        available = result.get("available") if isinstance(result, dict) else None
        if isinstance(available, str) and available:
            message = f"Version {available} is available."
        else:
            checked_version = result.get("current") if isinstance(result, dict) else None
            if not isinstance(checked_version, str) or not checked_version:
                checked_version = version("cvebeacon")
            message = f"Checked just now. You have the latest release ({checked_version})."
        flash(message, "update_check")
        return redirect(url_for("updates.index"), code=303)

    @bp.post("/request")
    @requires("admin")
    def queue():
        require_accounts()
        target = _text(request.form, "version", required=True, limit=96)
        if unsupported_reason() or not config.update.enabled or not diagnostic_version(target):
            abort(400)
        confirming = _text(request.form, "confirm") == target
        # A fast updater can consume the file between two clicks on the same form.
        with current_app.extensions["account_sessions"].lock:
            pending = g.entry.pending_update == target
            if not confirming:
                g.entry.pending_update = target
            elif pending:
                g.entry.pending_update = None
        if not confirming:
            return render_template(
                "confirm_action.html", title="Confirm update request", target=target,
                question=f"Request an update to version {target}?",
                explanation="The updater checks the release signature and makes a backup before installation.",
                fields={"version": target}, cancel=url_for("updates.index"),
            )
        if not pending:
            flash("There is no matching review in this session. If you already confirmed, your request may have been "
                  "sent. Wait for its result here. Otherwise choose Request update, review the version and confirm "
                  "again.", "update_request_failed")
            return redirect(url_for("updates.index"), code=303)
        current = version("cvebeacon")
        if read_status(config).get("available") != target or release_version(target) <= release_version(current):
            flash("The available version changed. Review Updates and confirm the current version.", "update_request_failed")
            return redirect(url_for("updates.index"), code=303)
        if _journal_present():
            return redirect(url_for("updates.index"), code=303)
        try:
            request_update(config, target, g.entry.proof, current_app.extensions["dashboard_users"], current=current)
        except (CVEBeaconError, OSError) as exc:
            if getattr(exc, "reason_code", None) == "request-remove-failed":
                flash("CVEBeacon could not remove the old update-request.json beside the configuration file. "
                      "Check the folder permissions before trying again.", "update_request_failed")
                return redirect(url_for("updates.index"), code=303)
            if getattr(exc, "reason_code", None) == "request-invalid":
                return redirect(url_for("updates.index"), code=303)
            if isinstance(exc, OSError) or getattr(exc, "reason_code", None) == "queue-uncertain":
                return render_template("error.html", code=400, queue_uncertain=True,
                                       message="We could not confirm the update was queued. Wait for a result on Updates "
                                               "or check the updater log before retrying."), 400
            return render_template("error.html", code=400, queue_refused=True), 400
        return redirect(url_for("updates.index"), code=303)

    return bp
