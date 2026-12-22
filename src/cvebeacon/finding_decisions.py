"""Dismissal rules shared by scan completion and the dashboard."""

from contextlib import closing
from datetime import date, datetime, timedelta
import json
import logging
import re

from .errors import ConfigurationError
from .watch.reported import validate_note
from .watch.users import UserStore, append_audit_row

REASONS = ("Feature unused", "Wrong product match", "Risk accepted", "Vendor fix in this build")
FLAGS = ("cisa_kev", "eu_kev", "vulncheck_kev", "vulncheck_ransomware",
         "shodan_cvedb_kev", "shodan_cvedb_ransomware")
UNAVAILABLE = "Decision history unavailable. Findings stay open."
LOG = logging.getLogger(__name__)


def valid_score(score):
    return score is None or (type(score) in (int, float) and 0 <= score <= 10)


def inactive(decision, now, limit=90):
    if decision["action"] == "ended":
        return decision["reason"] or UNAVAILABLE
    if decision["action"] == "reopened":
        return "Reopened manually."
    try:
        start = datetime.fromisoformat(decision["at"])
        end = date.fromisoformat(decision["end_date"])
        flags = json.loads(decision["flags"])
        if (decision["action"] != "dismissed" or decision["reason"] not in REASONS
                or decision["applicability"] not in ("affected", "needs_review")
                or not re.fullmatch(r"[a-f0-9]{64}", decision["identity"])
                or not isinstance(decision["username"], str) or not decision["username"].strip()
                or not valid_score(decision["score"]) or not isinstance(decision["note"], str)
                or not decision["note"].strip() or not validate_note(decision["note"])
                or not isinstance(decision["flags"], str) or flags.keys() != set(FLAGS)
                or any(v is not None and v is not False for v in flags.values())
                or start.utcoffset() != timedelta(0) or start > now or end.isoformat() != decision["end_date"]
                or not 1 <= (end - start.date()).days <= limit):
            return UNAVAILABLE
        return "Dismissal expired." if now.date() >= end else ""
    except (TypeError, ValueError, AttributeError, ConfigurationError, RecursionError):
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
        score = vuln.get("cvss_score")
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


def active_dismissals(users: UserStore, stamp: str) -> dict:
    try:
        if users.path.is_file():
            with closing(users._connect(create=False, timeout=0)) as db:
                now = datetime.fromisoformat(stamp)
                rows = db.execute("""SELECT * FROM cb_finding_decision WHERE action='dismissed' AND id IN (
                    SELECT max(id) FROM cb_finding_decision GROUP BY asset_id,advisory)""")
                return {(r["asset_id"], r["advisory"]): r for r in rows if not inactive(r, now)}
    except Exception:
        LOG.warning("Could not read finding dismissals. Scan results are unchanged.")
    return {}


def finish_dismissals(users: UserStore, run_id: str, stamp: str, matches: list) -> None:
    """Commit the history and its audit together, independently of monitoring."""
    try:
        changes = [(prior, end_reason(finding, prior, incomplete=incomplete))
                   for prior, finding, incomplete in matches]
        if not any(reason for _, reason in changes):
            return
        with closing(users._connect(create=False, _writable=True, timeout=0)) as db, db:
            db.execute("BEGIN IMMEDIATE")
            for prior, reason in changes:
                if not reason:
                    continue
                key = prior["asset_id"], prior["advisory"]
                cursor = db.execute("""INSERT INTO cb_finding_decision
                    (asset_id,advisory,action,username,at,reason,note,end_date,identity,flags,run_id)
                    SELECT ?,?,'ended','',?,?,'','','','{}',?
                    WHERE ?=(SELECT max(id) FROM cb_finding_decision WHERE asset_id=? AND advisory=?)""",
                    (*key, stamp, reason, run_id, prior["id"], *key))
                if cursor.rowcount:
                    label = f"finding_ended:Asset {key[0]} · {key[1]} · #{cursor.lastrowid}"
                    append_audit_row(db, label, "", stamp)
    except Exception:
        LOG.warning("Could not record ended dismissals. Scan results are unchanged.")
