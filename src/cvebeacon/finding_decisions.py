"""Dismissal rules shared by scan completion and the dashboard."""

from contextlib import closing
from datetime import date, datetime, timedelta, timezone
import hashlib
import json
import logging
import re
import sqlite3

from .errors import ConfigurationError
from .models import Asset, score_or_none
from .watch.reported import validate_note
from .watch.users import UserStore, append_audit_row

REASONS = ("Feature unused", "Wrong product match", "Risk accepted", "Vendor fix in this build")
FLAGS = ("cisa_kev", "eu_kev", "vulncheck_kev", "vulncheck_ransomware",
         "shodan_cvedb_kev", "shodan_cvedb_ransomware")
UNAVAILABLE = "Decision history unavailable. Findings stay open."
LOG = logging.getLogger(__name__)


def asset_key(asset):
    return (asset.asset_id, asset.target_key, asset.vendor.strip().casefold(),
            asset.client.strip().casefold(), asset.system_id)


def binding(asset, vuln):
    # A stable primary advisory can acquire or change its CVEs.
    aliases = {v.upper() for k in ("aliases", "source_ids") for v in vuln.get(k, ())
               if v.upper().startswith("CVE-")}
    return asset_key(asset), vuln.get("cve_id"), sorted(aliases)


def decision_identity(asset, vuln, mapping=None):
    value = binding(asset, vuln), mapping if asset.identity_path == "product" else None
    return hashlib.sha256(json.dumps(value).encode()).hexdigest()


def inactive(decision, now):
    if decision["action"] == "ended":
        return decision["reason"] or UNAVAILABLE
    if decision["action"] == "reopened":
        return "Reopened manually."
    try:
        start = datetime.fromisoformat(decision["at"])
        end = date.fromisoformat(decision["end_date"])
        # A scan checks the decision itself even if its clock is wrong.
        now = now or start
        if (decision["action"] != "dismissed" or decision["reason"] not in REASONS
                or decision["applicability"] not in ("affected", "needs_review")
                or not re.fullmatch(r"[a-f0-9]{64}", decision["identity"])
                or not isinstance(decision["username"], str) or not decision["username"].strip()
                or (decision["score"] is not None and score_or_none(decision["score"]) is None)
                or not isinstance(decision["note"], str)
                or not decision["note"].strip() or not validate_note(decision["note"])
                or start.utcoffset() != timedelta(0) or start > now or end.isoformat() != decision["end_date"]
                or not 1 <= (end - start.date()).days <= 90):
            return UNAVAILABLE
        return "Dismissal expired." if now.date() >= end else ""
    except (TypeError, ValueError, AttributeError, ConfigurationError):
        return UNAVAILABLE


def end_reason(finding, prior=None, *, incomplete=False):
    """Only positive changes count. A missing or lower score is inconclusive."""
    vuln = finding["vulnerability"]
    if any(vuln.get(name) for name in FLAGS):
        return "The advisory is listed as exploited."
    if vuln.get("rejected"):
        return "The advisory was rejected or withdrawn."
    if any(not str(c).startswith("CVSS claims differ;") for c in finding["conflicts"]):
        return "Sources disagree on applicability."
    if prior:
        score = score_or_none(vuln.get("cvss_score"))
        if score is not None and prior["score"] is None:
            return "The first CVSS score is available."
        if score is not None and score > prior["score"]:
            return "The CVSS score is higher."
        state = finding["applicability"]
        if state != prior["applicability"]:
            if state == "affected":
                return "The scan now says the software is affected."
            # Losing an applicability source can itself force Needs review.
            # The positive signals above still apply to an incomplete refresh.
            if state == "needs_review" and not incomplete:
                return "The finding now needs review."
    return ""


def active_dismissals(users: UserStore) -> dict:
    try:
        if users.path.is_file():
            with closing(users._connect(create=False, timeout=0)) as db:
                if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='cb_finding_decision'").fetchone():
                    return {}
                rows = db.execute("""SELECT * FROM cb_finding_decision WHERE action='dismissed' AND id IN (
                    SELECT max(id) FROM cb_finding_decision GROUP BY asset_id,advisory)""")
                return {(r["asset_id"], r["advisory"]): r for r in rows if not inactive(r, None)}
    except Exception:
        LOG.warning("Could not read finding dismissals. Scan results are unchanged.")
    return {}


def _end(db, prior, reason, stamp, run_id):
    key = prior["asset_id"], prior["advisory"]
    cursor = db.execute("""INSERT INTO cb_finding_decision
        (asset_id,advisory,action,username,at,reason,note,end_date,identity,run_id)
        SELECT ?,?,'ended','',?,?,'','',?,?
        WHERE ?=(SELECT max(id) FROM cb_finding_decision WHERE asset_id=? AND advisory=?)""",
        (*key, stamp, reason, prior["identity"], run_id, prior["id"], *key))
    if cursor.rowcount:
        label = f"finding_ended:Asset {key[0]} · {key[1]} · #{cursor.lastrowid}"
        append_audit_row(db, label, "", stamp)


def after_restore(config):
    """A restored observation needs a new scan and a new human decision."""
    users = UserStore(config.watch.users_database)
    if not users.path.exists():
        return
    with closing(sqlite3.connect(config.database_path.as_uri() + "?mode=ro", uri=True)) as state:
        run = state.execute("SELECT run_id FROM runs ORDER BY completed_at DESC, rowid DESC LIMIT 1").fetchone()
    stamp = datetime.now(timezone.utc).isoformat()
    with users.transaction() as db:
        if run:
            db.execute("INSERT OR REPLACE INTO cb_user_meta VALUES ('restored_run',?)", run)
        rows = db.execute("""SELECT * FROM cb_finding_decision WHERE action='dismissed' AND id IN (
            SELECT max(id) FROM cb_finding_decision GROUP BY asset_id,advisory)""").fetchall()
        for prior in rows:
            _end(db, prior, "Backup restored.", stamp, None)


def finish_dismissals(users: UserStore, run_id: str, stamp: str, matches: list) -> None:
    """Commit the history and its audit together, independently of monitoring."""
    try:
        changes = []
        for prior, finding, incomplete, previous in matches:
            reason = end_reason(finding, prior, incomplete=incomplete)
            if not reason and previous:
                # The last scan may have committed before it could update accounts.
                # A previous Needs review alone can reflect a source outage.
                reason = end_reason(previous, prior, incomplete=True)
            if not reason and (not previous or
                    binding(Asset(**previous["asset"]), previous["vulnerability"]) !=
                    binding(Asset(**finding["asset"]), finding["vulnerability"])):
                reason = "Asset or CVE identity changed."
            changes.append((prior, reason))
        if not any(reason for _, reason in changes):
            return
        with closing(users._connect(create=False, _writable=True, timeout=0)) as db, db:
            db.execute("BEGIN IMMEDIATE")
            for prior, reason in changes:
                if reason:
                    _end(db, prior, reason, stamp, run_id)
    except Exception:
        LOG.warning("Could not record ended dismissals. Scan results are unchanged.")
