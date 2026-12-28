"""Source dates belong to specific assessments, not the CVE or the last sync."""

from datetime import UTC, date, datetime
import re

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
    assert "CNA (Example CNA) · CVSS 9.8 v3.1 · https://www.cve.org/" in ticket
    assert "NVD · CVSS 6.0 v3.1 · https://nvd.nist.gov/" in ticket
    links = re.findall(r'<a href="([^"]+)"', section)
    assert len(links) == 9
    assert ticket.splitlines()[1:3] == ["All clients and assets without a client", "No successful inventory scan is available."]
    assert [line.rsplit(" · ", 1)[-1] for line in ticket.splitlines()[3:-1]] == links
    assert section.count("date not given") == 4  # EU KEV and NVD SSVC, twice each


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


def test_score_only_rows_have_no_date_label_or_placeholder(page):
    store, evidence = page
    scores = tuple(CVSSEntry("other", f"Provider {i}", "3.1", i / 10) for i in range(30))
    store.upsert_nvd([WatchRecord(ID, "published", cvss=scores)])
    section = evidence()
    assert section.count("CVSS ") == 60
    assert 'data-label="Source date"' not in section and "date not given" not in section


def test_newer_feed_failure_is_visible_after_a_targeted_lookup(page):
    store, evidence = page
    store.upsert_nvd([WatchRecord(ID, "published", ssvc_exploitation="active")])
    with store.transaction() as db:
        db.execute("INSERT INTO watch_source_check VALUES (?, 'nvd', 1, ?, NULL)",
                   (ID, "2026-11-04T00:00:00+00:00"))
    store.set_metadata({"sync_nvd_at": "2026-11-05T00:00:00+00:00", "sync_nvd_error": "failed"})
    assert "SSVC active (latest sync failed)" in evidence()
    store.set_metadata({"sync_nvd_at": "2026-11-02T00:00:00+00:00"})
    assert "latest sync failed" not in evidence()


def test_ticket_names_scope_and_scan_before_sources(tmp_path):
    from test_client_progress import result, scan
    from test_dashboard_watch import login, seeded

    config, _, _, app, client = seeded(tmp_path)
    cve = "CVE-2026-0001"
    scan(StateStore(config.database_path), "2026-02-03T11:25:00+01:00",
         result("first", cve, client="Été & Co"), result("second", cve, client=""),
         result("third", cve, client="Elsewhere"))
    login(client, "reader")

    def ticket(**query):
        page = client.get("/watch/cve/" + cve, query_string=query).text
        return page.split('<pre class="break">')[1].split("</pre>")[0]

    text = ticket(client=["Été & Co", "Missing"], unassigned="yes")
    assert "Selected clients only · “Été &amp; Co”, “Missing”" in text
    assert "Includes assets without a client" in text
    assert "Clients outside this selection may also be affected" in text
    assert text.index("2026-02-03 10:25 UTC") < text.index("first") < text.index("second") < text.index("https://")
    assert "Elsewhere" not in text
    assert "Only assets without a client" in ticket(unassigned="yes")
    empty = ticket(client="Missing")
    assert "“Missing”" in empty and "No matching assets. Exposure is still possible." in empty
    assert "Clients outside this selection" in empty
    all_clients = ticket()
    assert all_clients.index("All clients and assets without a client") < all_clients.index("third") < all_clients.index("https://")
    app.extensions["dashboard_jobs"].shutdown()


def test_ticket_only_includes_visible_matching_assets_for_selected_clients(tmp_path):
    from test_dashboard_watch import _insert_legacy_reports, login, seeded

    config, _, store, app, client = seeded(tmp_path)
    identifier = "CVE-2026-0001"
    path = "/watch/cve/" + identifier
    results = []
    for i in range(26):
        name = "Other" if i == 0 else "" if i == 1 else "Example & Co"
        asset = Asset(f"app-{i:02}", "Private vendor", "Private product", "1", client=name)
        status = {2: Applicability.NOT_AFFECTED, 3: Applicability.COVERAGE_UNKNOWN,
                  4: Applicability.NEEDS_REVIEW}.get(i, Applicability.AFFECTED)
        finding = Finding(asset, Vulnerability(identifier), status, "high", "Private reason")
        results.append(QueryResult(asset, (finding,), ()))
    StateStore(config.database_path).record_scan(results)
    login(client, "nobody")
    denied = client.get(path)
    assert denied.status_code == 403 and "app-00" not in denied.text
    login(client, "reader")

    def ticket(query):
        return client.get(path + query).text.split('<pre class="break">')[1].split("</pre>")[0]

    text = ticket("?client=example+%26+co")
    assert "Example &amp; Co · app-04 · Needs review" in text
    assert "Example &amp; Co · app-05 · Affected" in text
    assert "app-23" in text and "and 2 more" in text and text.count("app-") == 20
    assert not any(word in text for word in ("Private", "Other", "app-01", "app-02", "app-03", "app-24"))
    assert "app-" not in ticket("?client=Missing")
    unassigned = ticket("?unassigned=yes")
    assert "No client · app-01" in unassigned and unassigned.count("app-") == 1
    assert "Other · app-00" in ticket("") and "and 4 more" in ticket("")
    for route in ("/watch/events", "/watch/cves"):
        assert path + "?client=Other" in client.get(route + "?client=Other").text
    _insert_legacy_reports(store, identifier, 51)
    history = client.get(path + "?client=Other&unassigned=yes").text.split('id="history"')[1]
    link = re.search(r'href="([^"]+)">Older entries', history)[1]
    assert "client=Other" in link and "unassigned=yes" in link
    app.extensions["dashboard_jobs"].shutdown()


def test_ticket_counts_every_matching_asset_of_the_selected_client(tmp_path):
    from test_dashboard_watch import login, seeded

    config, _, _, app, client = seeded(tmp_path)
    identifier = "CVE-2026-0001"
    results = []
    for i in range(145):
        asset = Asset(f"app-{i:03}", "Vendor", "Product", "1", client="Zeta" if i >= 120 else "Acme" if i else " ")
        finding = Finding(asset, Vulnerability(identifier), Applicability.AFFECTED, "high", "Match")
        results.append(QueryResult(asset, (finding,), ()))
    StateStore(config.database_path).record_scan(results)
    login(client, "reader")

    def ticket(query):
        page = client.get(f"/watch/cve/{identifier}{query}").text
        return page.split('<pre class="break">')[1].split("</pre>")[0]

    text = ticket("?client=zeta")
    assert "Zeta · app-120 · Affected" in text and text.count("app-") == 20
    assert "Acme" not in text and "and 5 more" in text
    assert "and 125 more" in ticket("")
    unassigned = ticket("?unassigned=yes")
    assert "No client · app-000" in unassigned and unassigned.count("app-") == 1
    app.extensions["dashboard_jobs"].shutdown()


def test_undated_catalog_entries_and_conflicting_reports(tmp_path):
    from cvebeacon.watch.messages import webhook_payload
    from cvebeacon.watch.statements import build_fields
    from test_watch_messages import body_for, event
    from watch_support import NOW

    config = write_config(tmp_path, sources=SOURCES, enabled=False)
    store = WatchStore(config.watch.database, clock=lambda: NOW)
    store.upsert_nvd([WatchRecord(ID, "published", ssvc_exploitation="poc")])
    for catalog in ("eu", "cisa"):
        store.replace_kev(catalog, {ID: KEVFields(None)}, catalogs=SOURCES,
                          meta={f"sync_{catalog}_kev_success_at": NOW.isoformat()})
    store.replace_euvd_items([EUVDUpdate((ID,), "EUVD-2026-1", "2026-04-02T00:15:00+02:00")])
    view = store.view(ID, catalogs=SOURCES)
    fields = build_fields(view, first_seen=view.first_seen, generated_at=NOW, checked=frozenset(SOURCES))
    assert fields["kev"] == fields["eu_kev"] == "yes"
    item = event(current=view, cve_id=ID)
    assert "KEV: CISA ✓ EU ✓" in body_for(item)
    assert "active (EUVD, NVD SSVC)" not in body_for(item)
    payload = webhook_payload((item,), {item.rule: item.rule})["events"][0]["view"]
    assert payload["exploitation"] == {"status": "active", "sources": ["EUVD"]}
    assert payload["kev"]["eu"]["added"] is None and payload["kev"]["cisa"]["added"] is None
    app = dashboard.create_app(config)
    client = app.test_client()
    explorer = client.get("/watch/cves?kev=either").text
    assert "EU: Not listed" not in explorer and "CISA: Not listed" not in explorer
    assert "active (EUVD) · poc (NVD SSVC)" in explorer
    page = client.get("/watch/cve/" + ID).text
    assert "exploited since 2026-04-01 22:15 UTC" in page
    assert "KEV rules require an addition date" in page
    app.extensions["dashboard_jobs"].shutdown()


def test_record_and_evidence_use_one_snapshot(page, monkeypatch):
    store, evidence = page
    store.upsert_nvd([WatchRecord(ID, "published", ssvc_exploitation="poc")])
    store.replace_kev("cisa", {ID: KEVFields("2026-03-01")})
    original = WatchStore.view

    def refresh_after_read(self, *args, **kwargs):
        view = original(self, *args, **kwargs)
        store.replace_kev("cisa", {})
        store.upsert_nvd([WatchRecord(ID, "published", ssvc_exploitation="active")])
        return view

    with monkeypatch.context() as patch:
        patch.setattr(WatchStore, "view", refresh_after_read)
        section = evidence()
    assert "SSVC poc" in section and "Listed · 2026-03-01" in section
    section = evidence()
    assert "SSVC active" in section and "CISA KEV" not in section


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
