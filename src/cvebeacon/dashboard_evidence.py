"""Presentation of stored signals. Record and retrieval times never date a signal."""

from datetime import datetime
from typing import NamedTuple

from .errors import SourceError
from .sources.epss import EPSS_URL
from .sources.euvd import SEARCH_URL
from .sources.kev import EU_URL
from .watch.cve_list import cisa_assessments, vulnrichment_assessments
from .watch.feeds import nvd_ssvc_assessment
from .watch.messages import KEV_URL
from .watch.records import SSVC_EXPLOITATION, euvd_datetime
from .watch.reported import format_timestamp


class Signal(NamedTuple):
    source: str
    statement: str
    date: str
    url: str


def evidence_date(value, prefix=""):
    """Convert instants to UTC. Preserve a source day without inventing a time zone."""
    if isinstance(value, str) and len(value) <= 64:
        try:
            stamp = datetime.fromisoformat(value)
            if stamp.tzinfo is None:
                return prefix + stamp.date().isoformat()
            return prefix + format_timestamp(value)
        except (ValueError, OverflowError):
            pass
    return "date not given"


def finding_ssvc(evidence):
    """Scan snapshots can retain the original metrics even when Watch is off."""
    for item in evidence:
        details = item.get("details")
        if not isinstance(details, dict) or not details.get("metrics"):
            continue
        metrics = details["metrics"]
        try:
            if item["source"] == "nvd" and isinstance(metrics, dict):
                status, when = nvd_ssvc_assessment(metrics)
                if status:
                    yield "NVD", status, evidence_date(when)
            elif item["source"] == "cve_list" and item.get("role") != "cna":
                for status, when in cisa_assessments(details.get("provider"), metrics):
                    yield "CISA Vulnrichment", status, evidence_date(when)
        except (AttributeError, TypeError, SourceError):
            continue


def evidence_rows(view, catalogs, presence, providers, nvd_url, cve_url, euvd_url):
    rows = []
    states = {item["source"]: item for item in presence}

    def add(key, source, statement, when, url):
        if states[key]["state"] == "present (last check absent)":
            statement += " (latest check found it absent)"
        elif states[key]["error"]:
            statement += " (latest sync failed)"
        rows.append(Signal(source, statement, evidence_date(when), url))

    # A catalog can contain a listing without an addition date. When enabled
    # it also owns removals, even if an old NVD record still mentions KEV.
    for key, label, added, url in (
        ("cisa_kev", "CISA KEV", view.cisa_kev_added, f"{KEV_URL}?search_api_fulltext={view.cve_id}"),
        ("eu_kev", "EU KEV", view.eu_kev_added, EU_URL),
    ):
        if key in catalogs and states[key]["state"].startswith("present"):
            add(key, label, "Listed", added, url)
    if "cisa_kev" not in catalogs and view.cisa_kev_added:
        add("nvd", "CISA KEV via NVD", "Listed", view.cisa_kev_added, nvd_url)

    euvd_search = f"{SEARCH_URL}?text={view.cve_id}"
    if view.euvd_exploited_since:
        add("euvd", "EUVD", "Exploited since", euvd_datetime(view.euvd_exploited_since), euvd_url or euvd_search)

    records = {item["source"]: item for item in providers}
    nvd = records.get("nvd", {})
    official = records.get("cve_list", {})
    for status in reversed(SSVC_EXPLOITATION):
        if "cve_list" in catalogs and official.get("ssvc") == status:
            dates = [when for value, when in vulnrichment_assessments(official["payload"]) if value == status]
            add("cve_list", "CISA Vulnrichment", f"SSVC {status}", dates[0] if len(dates) == 1 else None, cve_url)
        if nvd.get("ssvc") == status:
            add("nvd", "NVD", f"SSVC {status}", None, nvd_url)

    if view.epss is not None:
        add("epss", "FIRST", f"EPSS {view.epss}", view.epss_date, f"{EPSS_URL}?cve={view.cve_id}")

    nvd_scores = set(nvd.get("cvss", ()))
    for score in sorted(view.cvss_scores, key=lambda item: -item.score):
        label = score.provider.upper()
        if score.source and score.source.casefold() != score.provider.casefold():
            name = " ".join(score.source.split())
            label += " (" + (name[:120] + "…" if len(name) > 120 else name) + ")"
        if score.provider == "euvd":
            key, url = "euvd", euvd_url if euvd_url and score in view.cvss else euvd_search
        elif score in nvd_scores:
            key, url = "nvd", nvd_url
        else:
            key, url = "cve_list", cve_url
        add(key, label, f"CVSS {score.score} v{score.version}", None, url)
    return rows
