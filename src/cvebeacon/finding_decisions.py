"""Dismissal rules shared by scan completion and the dashboard."""

from datetime import date, datetime, timedelta
import hashlib
import json
import re

from .errors import ConfigurationError
from .models import Asset, score_or_none
from .watch.reported import validate_note

REASONS = ("Feature unused", "Wrong product match", "Risk accepted", "Vendor fix in this build")
KEV = ("cisa_kev", "eu_kev", "vulncheck_kev", "shodan_cvedb_kev")
FLAGS = {
    "cisa_kev": "Listed in CISA KEV.",
    "eu_kev": "Listed in EU KEV.",
    "vulncheck_kev": "Listed in VulnCheck KEV.",
    "shodan_cvedb_kev": "Listed in Shodan CVEDB KEV.",
    "vulncheck_ransomware": "Ransomware use reported by VulnCheck.",
    "shodan_cvedb_ransomware": "Ransomware use reported by Shodan CVEDB.",
}
UNAVAILABLE = "Decision history unavailable. Findings stay open."


def asset_key(asset):
    return (asset.asset_id, asset.target_key, asset.vendor.strip().casefold(),
            asset.client.strip().casefold(), asset.system_id)


def binding(asset, vuln):
    # A stable primary advisory can acquire or change its CVEs. It may be a CVE that is not an alias of itself.
    names = (vuln.get("advisory_id") or "", *vuln.get("aliases", ()), *vuln.get("source_ids", ()))
    aliases = {v.upper() for v in names if v.upper().startswith("CVE-")}
    return asset_key(asset), vuln.get("cve_id"), sorted(aliases)


def decision_identity(asset, vuln, mapping=None):
    value = binding(asset, vuln), mapping if asset.identity_path == "product" else None
    return hashlib.sha256(json.dumps(value).encode()).hexdigest()


def inactive(decision, now, limit):
    try:
        start = datetime.fromisoformat(decision["at"])
        if start.utcoffset() != timedelta(0):
            return UNAVAILABLE
        if start > now:
            return "The decision is dated in the future. Check the system clock."
        if decision["action"] == "reopened":
            return f"Reopened manually · {start:%Y-%m-%d %H:%M UTC}"
        end = date.fromisoformat(decision["end_date"])
        if (decision["action"] != "dismissed" or decision["reason"] not in REASONS
                or decision["applicability"] not in ("affected", "needs_review")
                or not re.fullmatch(r"[a-f0-9]{64}", decision["identity"])
                or not isinstance(decision["username"], str) or not decision["username"].strip()
                or (decision["score"] is not None and score_or_none(decision["score"]) is None)
                or not isinstance(decision["note"], str)
                or not decision["note"].strip() or not validate_note(decision["note"])
                or end.isoformat() != decision["end_date"]
                or not 1 <= (end - start.date()).days <= limit):
            return UNAVAILABLE
        return f"Dismissal expired · {end} 00:00 UTC" if now.date() >= end else ""
    except (TypeError, ValueError, AttributeError, ConfigurationError):
        return UNAVAILABLE


def end_reason(finding, prior=None, *, incomplete=False, previous=None):
    """Only positive changes count. A missing or lower score is inconclusive."""
    vuln = finding["vulnerability"]
    before = previous["vulnerability"] if previous else {}
    reasons = [reason for name, reason in FLAGS.items() if vuln.get(name) and not before.get(name)]
    if reasons:
        return " ".join(reasons)
    if vuln.get("rejected") and not before.get("rejected"):
        return "The advisory was rejected or withdrawn."
    if any(not str(c).startswith("CVSS claims differ;") and (not previous or c not in previous["conflicts"])
           for c in finding["conflicts"]):
        return "Sources disagree on applicability."
    if prior:
        score = score_or_none(vuln.get("cvss_score"))
        if score is not None and prior["score"] is None:
            return "The first CVSS score is available."
        if score is not None and score > prior["score"]:
            return "The CVSS score is higher."
        state = finding["applicability"]
        if state != prior["applicability"]:
            if state == "not_affected" and not incomplete:
                return "The scan found the software is not affected."
            if state == "affected":
                return "The scan now says the software is affected."
            # Losing an applicability source can itself force Needs review.
            # The positive signals above still apply to an incomplete refresh.
            if state == "needs_review" and not incomplete:
                return "The finding now needs review."
    return ""


def review_observation(finding, asset, old, incomplete):
    """Compare the fresh result with the previous observation before carry-forward."""
    if old is None:
        return "The previous observation was unreadable."
    vuln = old["vulnerability"]
    prior = {"score": score_or_none(vuln.get("cvss_score")), "applicability": old["applicability"]}
    reason = end_reason(finding, prior, incomplete=incomplete, previous=old)
    if binding(asset, finding["vulnerability"]) != binding(Asset(**old["asset"]), vuln):
        return reason or "Asset or CVE identity changed."
    return reason
