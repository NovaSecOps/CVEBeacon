"""Source dates belong to specific assessments, not the CVE or the last sync."""

from datetime import UTC, date, datetime

import pytest

from cvebeacon import dashboard
from cvebeacon.models import Applicability, Asset, Evidence, Finding, QueryResult, Vulnerability
from cvebeacon.state import StateStore
from cvebeacon.watch.records import CVSSEntry, EUVDUpdate, KEVFields, WatchRecord
from cvebeacon.watch.store import WatchStore
from test_cve_explorer import vulnrichment_record
from watch_support import write_config

ID = "CVE-2026-10001"
SOURCES = ("nvd", "cve_list", "euvd", "cisa_kev", "eu_kev", "epss")


@pytest.fixture
def page(tmp_path):
    config = write_config(tmp_path, sources=SOURCES, enabled=False)
    store = WatchStore(config.watch.database, clock=lambda: datetime(2026, 11, 3, 12, tzinfo=UTC))
    app = dashboard.create_app(config)
    client = app.test_client()

    def evidence():
        response = client.get("/watch/cve/" + ID)
        assert response.status_code == 200
        assert 'href="#evidence"' in response.text
        return response.text.split('id="evidence"', 1)[1].split("</section>", 1)[0]

    yield store, evidence
    app.extensions["dashboard_jobs"].shutdown()


def test_evidence_keeps_assessments_and_dates_together(page):
    store, evidence = page
    store.upsert_nvd([WatchRecord(ID, "published", ssvc_exploitation="none",
                                  cvss=(CVSSEntry("nvd", "NVD", "3.1", 6.0),))])
    payload = vulnrichment_record()
    metrics = payload["containers"]["adp"][0]["metrics"]
    metrics[0]["other"]["content"]["timestamp"] = "2026-10-28T01:00:00+02:00"
    metrics.append({"other": {"type": "ssvc", "content": {
        "options": [{"Exploitation": "poc"}], "timestamp": "2026-10-30T12:00:00Z"}}})
    store.upsert_cve_list([payload], catalogs=SOURCES)
    store.replace_kev("cisa", {ID: KEVFields("2026-10-25", "2026-12-01")})
    store.replace_kev("eu", {ID: KEVFields(None)})
    store.replace_euvd_items([EUVDUpdate((ID,), "EUVD-2026-1", "Oct 24, 2026, 12:00:00 AM")])
    store.replace_epss([(ID, 0.0, 0.01, date(2026, 11, 1))])
    section = evidence()
    assert "rel=\"noreferrer noopener\"" in section
    for target in ("cisa.gov/", "enisa.europa.eu/", "cve.org/", "nvd.nist.gov/", "api.first.org/"):
        assert target in section
    ticket = section.split('<pre class="break">')[1].split("</pre>")[0]
    assert ID in ticket and "CVE stored here since 2026-11-03 12:00 UTC" in ticket
    assert ticket.count("2026-11-03") == 1
    assert "CISA KEV · Listed · 2026-10-25" in ticket and "2026-12-01" not in ticket
    assert "EU KEV · Listed · date not given" in ticket
    assert "EUVD · Exploited since · 2026-10-24" in ticket
    assert "CISA Vulnrichment · SSVC active · 2026-10-27 23:00 UTC" in ticket
    assert "NVD · SSVC none · date not given" in ticket
    assert "FIRST · EPSS 0.0 · 2026-11-01" in ticket
    assert ticket.index("CISA KEV") < ticket.index("FIRST") < ticket.index("CVSS")
    assert "CNA (Example CNA) · CVSS 9.8 v3.1 · date not given" in ticket
    assert "NVD · CVSS 6.0 v3.1 · date not given" in ticket


def test_removed_and_retained_listings_and_rejected_record(page):
    store, evidence = page
    store.upsert_nvd([WatchRecord(ID, "rejected", cisa_kev_added="2020-01-01")])
    store.replace_kev("cisa", {ID: KEVFields("2026-09-10")})
    with store.transaction() as db:
        db.execute("INSERT INTO watch_source_check VALUES (?, 'cisa_kev', 0, ?, NULL)",
                   (ID, "2026-11-04T00:00:00Z"))
    section = evidence()
    assert "Rejected" in section and "latest check found it absent" in section
    assert "2020-01-01" not in section
    store.replace_kev("cisa", {})
    section = evidence()
    assert "CISA KEV" not in section and "2026-09-10" not in section
    assert "Exposure is still possible" in section.split("<pre")[1]


def test_nvd_fallback_and_disagreement_with_euvd(tmp_path):
    config = write_config(tmp_path, sources=("nvd", "euvd"), enabled=False)
    store = WatchStore(config.watch.database)
    store.upsert_nvd([WatchRecord(ID, "published", cisa_kev_added="2026-01-01", ssvc_exploitation="none")])
    store.upsert_cve_list([vulnrichment_record()])
    store.replace_euvd_items([EUVDUpdate((ID,), "EUVD-2026-2", "2026-02-01")])
    app = dashboard.create_app(config)
    page = app.test_client().get("/watch/cve/" + ID).text
    assert "active (EUVD) · none (NVD SSVC)" in page
    section = page.split('id="evidence"')[1].split("</section>")[0]
    assert "CISA KEV via NVD · Listed · 2026-01-01" in section
    assert "CISA Vulnrichment" not in section
    app.extensions["dashboard_jobs"].shutdown()


def test_bounded_record_and_escaped_source(page):
    store, evidence = page
    payload = vulnrichment_record()
    payload["containers"]["cna"]["descriptions"][0]["value"] = "x" * 100_000
    payload["containers"]["cna"]["providerMetadata"]["shortName"] = "<img>\n" + "a" * 5000
    store.upsert_cve_list([payload], catalogs=SOURCES)
    section = evidence()
    assert "SSVC active · date not given" in section and "2026-11-02" not in section
    assert "<img>" not in section and "&lt;img&gt;" in section
    assert "a" * 500 not in section


def test_finding_uses_listing_dates_without_watch(tmp_path):
    from test_dashboard import dashboard_config

    config = dashboard_config(tmp_path)
    asset = Asset("a", "Acme", "Widget", "1")
    vuln = Vulnerability(ID, cisa_kev=True, eu_kev=True, epss_score=0.1)
    evidence = (
        Evidence("cisa_kev", "known_exploitation", "Listed", source_timestamp="2026-07-01",
                 details={"dateAdded": "2026-05-01T23:15:00-03:00"}),
        Evidence("eu_kev", "known_exploitation", "Listed", details={"dateAdded": "<bad>"}),
        Evidence("nvd", "applicability_and_enrichment", "NVD", details={"metrics": {
            "ssvcV203": [{"ssvcData": {"timestamp": "2026-03-01T04:30:00Z",
                                       "options": [{"exploitation": "poc"}]}}]}}),
        Evidence("cve_list", "adp:CISA", "ADP", source_timestamp="2026-08-01",
                 details={"provider": {"shortName": "CISA-ADP"},
                          "metrics": vulnrichment_record()["containers"]["adp"][0]["metrics"]}),
    )
    finding = Finding(asset, vuln, Applicability.AFFECTED, "high", "Match", evidence)
    StateStore(config.database_path).record_scan([QueryResult(asset, (finding,), ())])
    app = dashboard.create_app(config)
    response = app.test_client().get("/findings")
    assert response.status_code == 200
    assert "CISA KEV added · 2026-05-02 02:15 UTC" in response.text
    assert "EU KEV added · date not given" in response.text
    assert "CISA KEV added · 2026-07-01" not in response.text
    assert "0.1" in response.text and "Percentile unknown · date not given" in response.text
    assert "NVD SSVC poc · 2026-03-01 04:30 UTC" in response.text
    assert "CISA Vulnrichment SSVC active · date not given" in response.text
    app.extensions["dashboard_jobs"].shutdown()
