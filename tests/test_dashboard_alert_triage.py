"""Alerts and CVE pages name the software, clients, reason and next step."""

from __future__ import annotations

from dataclasses import replace
from html import unescape
from io import BytesIO
import re
import sqlite3

import pytest

from cvebeacon import dashboard, dashboard_watch
from cvebeacon.dashboard_watch import _alert_reason, _match_asset, _software
from cvebeacon.models import Applicability, Asset, Finding, QueryResult, Vulnerability
from cvebeacon.state import StateStore
from cvebeacon.stix import read_latest_successful_scan
from cvebeacon.watch.records import EUVDUpdate, KEVFields
from test_cve_explorer import official
from test_dashboard_clients import with_scan
from test_dashboard_watch import csrf, login, record, seeded

CVE = "CVE-2026-0001"


def plain(markup):
    return " ".join(unescape(re.sub(r"<[^>]+>", " ", markup)).split())


def context(browser, cve=CVE, **filters):
    page = browser.get("/watch/events", query_string={"cve": cve, **filters})
    assert page.status_code == 200
    blocks = re.findall(r'class="alert-context">(.*?)</th>', page.text, re.DOTALL)
    assert len(blocks) == page.text.count('data-label="CVE">') >= 1
    return blocks[0]


def block(client, path, name):
    page = client.get(path)
    assert page.status_code == 200
    return page.text.split(f'id="{name}"')[1].split("</section>")[0]


def scan(config, *assets, cve=CVE, status=Applicability.AFFECTED):
    StateStore(config.database_path).record_scan([
        QueryResult(asset, (Finding(asset, Vulnerability(cve), status, "high", "test"),), ()) for asset in assets])


@pytest.fixture
def scanned(tmp_path):
    config, users, store, app, client = with_scan(tmp_path)
    login(client, "reader")
    return config, store, client


@pytest.mark.parametrize("finished", [False, True])
def test_linked_delivery_is_not_a_newer_scan(scanned, finished, monkeypatch):
    config, _, browser = scanned
    store = StateStore(config.database_path)
    attempt = store.start_scan()
    asset = Asset("a", "Acme", "Mail", "1", client="North")
    finding = Finding(asset, Vulnerability(CVE), Applicability.AFFECTED, "high", "Recorded")
    store.record_scan([QueryResult(asset, (finding,), ())], attempt_id=attempt)
    if finished:
        monkeypatch.setattr("cvebeacon.state._timestamp", lambda: "2099-01-01T00:00:00+00:00")
        store.finish_scan(attempt, successful=False)
    for route in ("/watch/events", f"/watch/cve/{CVE}"):
        page = browser.get(route)
        assert page.status_code == 200 and "A newer scan" not in page.text
        assert ("Check delivery" in page.text) is finished
        assert "Check who is affected before reporting" not in page.text


@pytest.mark.parametrize("damage", ["key", "label", "owner", "asset_id", "detail_owner", "detail_id"])
def test_conflicting_ownership_stays_out_of_tickets_and_statements(tmp_path, damage):
    from cvebeacon.clients import affected_clients_and_unassigned

    config, _, _, _, browser = with_scan(tmp_path)
    login(browser, "ops")
    asset = Asset("private-id", "Acme", "SouthMail", "1", client="South", system_id="private-system")
    scan(config, asset)
    with StateStore(config.database_path).transaction() as db:
        if damage == "detail_owner":
            db.execute("UPDATE scan_finding_details SET payload_json=json_set(payload_json,'$.asset.client','North')")
        elif damage == "detail_id":
            db.execute("UPDATE scan_finding_details SET payload_json=json_set(payload_json,'$.asset.asset_id','another')")
        elif damage == "asset_id":
            db.execute("UPDATE scan_assets SET payload_json=json_set(payload_json,'$.asset.asset_id','another')")
        else:
            name = "South" if damage == "key" else "North"
            key = "south" if damage == "label" else "north"
            db.execute("UPDATE scan_asset_clients SET client=?,client_key=? WHERE asset_id='private-id'", (name, key))
    path = f"/watch/cve/{CVE}"
    choice = "South" if damage in {"label", "asset_id", "detail_owner", "detail_id"} else "North"
    page = browser.get(path, query_string={"client": choice})
    ticket = plain(page.text.split("Plain text for a ticket")[1].split("</pre>")[0])
    assert not any(value in ticket for value in ("private-id", "private-system", "SouthMail"))
    assert "Client ownership could not be verified" in ticket and "No matching assets" not in ticket
    assert "Assets in this ticket" not in page.text
    assert "could not verify client ownership" in plain(block(browser, path, "next"))
    status = {}
    assert affected_clients_and_unassigned(config.database_path, (CVE,), filter_status=status) == ({}, {})
    assert status["incomplete"]
    path += "/statement"
    response = browser.post(path, data={"csrf": csrf(browser, path), "template": "builtin"})
    assert response.status_code == 409 and "Content-Disposition" not in response.headers


@pytest.mark.parametrize("damage", ["key", "missing"])
def test_all_client_review_retains_disputed_details_without_using_index(scanned, damage):
    config, _, browser = scanned
    scan(config, Asset("a", "Acme", "MailPrivate", "1", client="North"))
    with StateStore(config.database_path).transaction() as db:
        if damage == "key":
            db.execute("UPDATE scan_asset_clients SET client_key='south' WHERE asset_id='a'")
        else:
            db.execute("DELETE FROM scan_asset_clients WHERE asset_id='a'")
    for suffix in ("", f"&exact_cve={CVE}"):
        review = browser.get("/findings?successful=yes" + suffix)
        assert review.status_code == 200 and "MailPrivate" in review.text
        assert "Ownership unknown" in review.text and "Totals are incomplete" in review.text
        for scope in ("scan_client=North", "scan_client=South", "successful=unassigned"):
            page = browser.get("/findings?" + scope + suffix)
            assert page.status_code == 200 and "MailPrivate" not in page.text


def test_whitespace_index_cannot_make_a_named_asset_unassigned(scanned):
    from cvebeacon.clients import explorer_cve_filter, unassigned_cve_filter

    config, _, browser = scanned
    scan(config, Asset("a", "Acme", "MailPrivate", "1", client="North"))
    with StateStore(config.database_path).transaction() as db:
        db.execute("UPDATE scan_asset_clients SET client_key=' ' WHERE asset_id='a'")
    status = {}
    assert explorer_cve_filter(config.database_path, unassigned=True, filter_status=status) == ((), False)
    assert status["ownership_unknown"] and unassigned_cve_filter(config.database_path) == ((), False)
    page = browser.get("/watch/cves?unassigned=yes")
    assert "Results incomplete" in page.text and f'/watch/cve/{CVE}' not in page.text


def test_mixed_results_share_one_ownership_warning_for_the_ticket_and_statement(tmp_path):
    config, _, _, _, browser = with_scan(tmp_path)
    login(browser, "ops")
    store = StateStore(config.database_path)
    mail = Asset("a", "Acme", "Mail", "1", client="North")
    docs = Asset("b", "Acme", "Docs", "2", client="West")
    store.record_scan([
        QueryResult(mail, (Finding(mail, Vulnerability(CVE), Applicability.AFFECTED, "high", "test"),), ()),
        QueryResult(docs, (Finding(docs, Vulnerability(CVE), Applicability.NOT_AFFECTED, "high", "test"),), ()),
    ])
    with store.transaction() as db:
        db.execute("UPDATE scan_asset_clients SET client='South',client_key='south' WHERE asset_id='b'")
    path = f"/watch/cve/{CVE}"
    for selection in ("", "?client=North"):
        page = browser.get(path + selection)
        assert page.status_code == 200 and "No client matched" not in page.text
        assert "No matching assets" not in page.text and "Client ownership could not be verified" in page.text
        assert "could not verify client ownership" in plain(block(browser, path + selection, "next"))
        assert "Generate statement" not in page.text
    statement = path + "/statement"
    response = browser.post(statement, data={"csrf": csrf(browser, statement), "template": "builtin"})
    assert response.status_code == 409 and "Content-Disposition" not in response.headers


def test_filtered_alert_keeps_a_verified_client_outside_another_dispute(scanned):
    config, _, browser = scanned
    scan(config, Asset("a", "Acme", "MailPrivate", "1", client="North"),
         Asset("b", "Acme", "DocsVerified", "2", client="West"))
    with StateStore(config.database_path).transaction() as db:
        db.execute("UPDATE scan_asset_clients SET client='South',client_key='south' WHERE asset_id='a'")
    west = plain(context(browser, client="West"))
    assert "DocsVerified" in west and "MailPrivate" not in west
    assert "could not verify client ownership" not in west
    assert "could not verify client ownership" in plain(context(browser))


def test_negative_finding_does_not_show_a_disputed_owner(scanned):
    from cvebeacon.clients import cve_scan

    config, _, browser = scanned
    scan(config, Asset("a", "Acme", "Mail", "1", client="North"), status=Applicability.NOT_AFFECTED)
    with StateStore(config.database_path).transaction() as db:
        db.execute("UPDATE scan_asset_clients SET client='South',client_key='south' WHERE asset_id='a'")
    status = {}
    _, _, clients, findings, ticket = cve_scan(config.database_path, CVE, filter_status=status)
    assert status.get("ownership_unknown") and not clients and not ticket
    assert findings[0]["applicability"] == "not_affected" and findings[0]["client"] is None
    table = plain(block(browser, f"/watch/cve/{CVE}", "findings"))
    assert "Ownership unknown" in table and "South" not in table


def test_all_client_review_never_attributes_a_finding_to_another_asset(scanned):
    config, _, browser = scanned
    scan(config, Asset("indexed-id", "Acme", "Mail", "1", client="North"))
    with StateStore(config.database_path).transaction() as db:
        db.execute("UPDATE scan_finding_details SET payload_json=json_set(payload_json, "
                   "'$.asset.asset_id','other-id','$.asset.product','OtherSoftware',"
                   "'$.asset.system_id','other-host')")
    steps = block(browser, f"/watch/cve/{CVE}", "next")
    link = unescape(re.search(r'href="(/findings[^"]+)">Review findings for all clients', steps)[1])
    review = browser.get(link)
    assert review.status_code == 200 and "Ownership unknown" in review.text
    assert "ID · indexed-id" in plain(review.text) and "Saved asset IDs disagree" in review.text
    assert not any(word in review.text for word in ("other-id", "OtherSoftware", "other-host"))
    assert "ID · indexed-id" in plain(browser.get(link + "&exact_asset=indexed-id").text)
    assert "ID · indexed-id" not in plain(browser.get(link + "&exact_asset=other-id").text)


def test_disputed_cve_links_to_the_same_all_client_review(scanned):
    config, _, browser = scanned
    scan(config, Asset("a", "Acme", "MailPrivate", "1", client="North"))
    with StateStore(config.database_path).transaction() as db:
        db.execute("UPDATE scan_asset_clients SET client_key='south' WHERE asset_id='a'")
    steps = block(browser, f"/watch/cve/{CVE}?client=North", "next")
    link = unescape(re.search(r'href="(/findings[^"]+)">Review findings for all clients', steps)[1])
    assert "scan_run=" in link and f"exact_cve={CVE}" in link and "successful=yes" in link
    clients = block(browser, f"/watch/cve/{CVE}?client=North", "clients")
    assert f'href="{link}">View stored findings for all clients' in unescape(clients)
    review = browser.get(link)
    assert "scan_client=" not in link and review.status_code == 200 and "Ownership unknown" in review.text
    scan(config, Asset("b", "Other", "Replacement", "1"))
    assert browser.get(link).status_code == 410


def test_disputed_alert_client_is_distinct_from_an_invalid_selection(scanned):
    config, _, browser = scanned
    scan(config, Asset("a", "Acme", "MailPrivate", "1", client="North"))
    with StateStore(config.database_path).transaction() as db:
        db.execute("UPDATE scan_asset_clients SET client_key='south' WHERE asset_id='a'")
    for client in ("North", "South"):
        page = browser.get("/watch/events", query_string={"client": client})
        assert page.status_code == 200 and "Results incomplete" in page.text
        assert "client ownership" in page.text and "MailPrivate" not in page.text
    assert browser.get("/watch/events?client=Unrelated").status_code == 400


def test_hidden_disputed_detail_does_not_mark_visible_findings_incomplete(scanned):
    from cvebeacon.optional_sources import CVEDB_ONLY_REASON

    config, _, browser = scanned
    asset = Asset("a", "Acme", "HiddenMail", "1", client="North")
    item = Finding(asset, Vulnerability(CVE), Applicability.NEEDS_REVIEW, "limited", CVEDB_ONLY_REASON)
    store = StateStore(config.database_path)
    store.record_scan([QueryResult(asset, (item,), ())])
    with store.transaction() as db:
        db.execute("UPDATE scan_asset_clients SET client_key='south' WHERE asset_id='a'")
    review = browser.get("/findings?successful=yes")
    assert review.status_code == 200 and "HiddenMail" not in review.text
    assert "Totals are incomplete" not in review.text and "Could not check all findings" not in review.text


def test_detail_conflict_uses_visible_mixed_case_advisory_for_all_filters(scanned):
    from cvebeacon.clients import affected_clients_and_unassigned, client_cve_filter
    from cvebeacon.optional_sources import CVEDB_ONLY_REASON

    config, _, _ = scanned
    asset = Asset("a", "Acme", "Mail", "1", client="North")
    item = Finding(asset, Vulnerability(CVE, advisory_id="Pkg-Mixed"), Applicability.NEEDS_REVIEW, "limited", CVEDB_ONLY_REASON)
    store = StateStore(config.database_path)
    store.record_scan([QueryResult(asset, (item,), ())])
    with store.transaction() as db:
        db.execute("UPDATE scan_finding_details SET advisory_id='Pkg-Mixed', "
                   "payload_json=json_set(payload_json,'$.asset.client','South') WHERE asset_id='a'")
        db.execute("UPDATE scan_findings SET advisory_id='PKG-MIXED' WHERE asset_id='a'")
    for visible in (False, True):
        status = {}
        assert affected_clients_and_unassigned(config.database_path, (CVE,), include_cvedb_only=visible,
                                               filter_status=status) == ({}, {})
        assert bool(status.get("ownership_unknown")) == visible
        for chosen in ("North", "South", "Other"):
            for exact in (None, CVE):
                status = {}
                assert client_cve_filter(config.database_path, chosen, cve_id=exact, include_cvedb_only=visible,
                                         filter_status=status) == ((), False)
                assert bool(status.get("ownership_unknown")) == (visible and chosen != "Other")


def test_filtered_findings_keep_one_client_spelling(scanned):
    config, _, _ = scanned
    scan(config, Asset("a", "Acme", "Mail", "1", client="North"),
         Asset("b", "Acme", "Web", "1", client="north"))
    store = StateStore(config.database_path)
    with store.reading() as db:
        data = store.dashboard_snapshot(db=db)
        data["cvedb_on"] = False
        rows = store.client_scan_findings(db, data, "North", identifier=CVE)
    assert len(rows) == 2 and {row["display_client"] for row in rows} == {"North"}


def test_ticket_distinguishes_named_and_unassigned_assets(scanned):
    config, _, browser = scanned
    scan(config, Asset("one", "Acme", "Mail", "1", client="No client"), Asset("two", "Acme", "Docs", "2"))
    page = browser.get(f"/watch/cve/{CVE}")
    assert page.status_code == 200
    ticket = plain(page.text.split("Plain text for a ticket")[1].split("</pre>")[0])
    review = plain(page.text.split("Assets in this ticket")[1].split("</details>")[0])
    for text in (ticket, review):
        assert "Client “No client” · one" in text and "No client · two" in text
    for section in ("clients", "findings"):
        assert "Client “No client”" in plain(block(browser, f"/watch/cve/{CVE}", section))
    groups = browser.get("/findings?successful=yes").text
    assert "Client “No client”" in groups and ">No client</span>" in groups


def test_ticket_names_only_selected_software_beyond_the_findings_page(tmp_path):
    config, _, _, _, browser = with_scan(tmp_path)
    login(browser, "ops")
    others = [Asset(f"a{i}", "Other", "OutOfScope", "9", client="South") for i in range(100)]
    target = Asset("z-182", "Acme", "Mail & Files", "1.5", client="North", system_id="mail-central")
    scan(config, *others, target)
    page = browser.get(f"/watch/cve/{CVE}", query_string={"client": "North"})
    ticket = plain(page.text.split("Plain text for a ticket")[1].split("</pre>")[0])
    assert "North · z-182 · Affected" in ticket
    assert not any(word in ticket for word in ("South", "OutOfScope", "Mail & Files", "mail-central"))
    review = plain(page.text.split("Assets in this ticket")[1].split("</details>")[0])
    assert "Acme Mail & Files 1.5 · mail-central · North · z-182" in review
    assert "South" not in review and "OutOfScope" not in review


def test_ticket_keeps_exact_id_when_software_is_unknown(tmp_path):
    config, _, _, _, browser = with_scan(tmp_path)
    login(browser, "ops")
    scan(config, Asset("asset-7", "Acme", "Mail", "", system_id="asset-7"))
    page = browser.get(f"/watch/cve/{CVE}")
    ticket = plain(page.text.split("Plain text for a ticket")[1].split("</pre>")[0])
    assert "No client · asset-7 · Affected" in ticket and "Acme Mail" not in ticket
    review = plain(page.text.split("Assets in this ticket")[1].split("</details>")[0])
    assert "Acme Mail (version unknown) · No client · asset-7" in review
    assert review.count("asset-7") == 1


@pytest.mark.parametrize("prior,damage", [("", False), ("North", False), ("North", True)])
def test_saved_owner_agrees_across_findings_alerts_and_export(scanned, prior, damage):
    from cvebeacon.clients import affected_clients_and_unassigned
    config, _, browser = scanned
    scan(config, Asset("unique-test", "Sample", "TrackedWidget", "1", client=prior))
    if damage:
        with StateStore(config.database_path).transaction() as db:
            db.execute("UPDATE scan_asset_clients SET client='',client_key='' WHERE asset_id='unique-test'")
    by_client, unassigned = affected_clients_and_unassigned(config.database_path, (CVE,))
    snapshot = read_latest_successful_scan(config.database_path)
    assert len(snapshot.findings) == 1
    assert (snapshot.findings[0].client == "") == (damage or not prior)
    assert (CVE in unassigned) == (not damage and not prior)
    if damage:
        assert not by_client
    response = browser.get("/findings", query_string=dict(successful="unassigned", scan_run=snapshot.run_id))
    assert response.status_code == 200
    assert ("TrackedWidget" in response.text) == (not damage and not prior)
    if damage:
        assert "Scanned for North" not in response.text and "Could not check all findings" in response.text
        review = browser.get("/findings", query_string=dict(successful="yes", scan_run=snapshot.run_id))
        assert "TrackedWidget" in review.text and "Saved client details disagree" in review.text
        assert "Ownership unknown" in review.text and "Totals are incomplete" in review.text


def test_alert_names_software_clients_reason_and_next_step(scanned):
    _, _, client = scanned
    markup = context(client)
    text = plain(markup)
    assert "Acme Widget 1, 2" in text and "Critical" in text and "Actively exploited" in text
    assert "1 affected" in text and "1 needs review" in text
    assert "Clients: Acme, Globex (needs review)" in text and "Initech" not in text
    assert "Next: Fix or mitigate 1 affected asset." in text
    link = unescape(re.search(r'<a href="(/findings[^"]+)">Open findings', markup)[1])
    assert f"exact_cve={CVE}" in link and "applicability=affected" in link and "scan_client" not in link
    assert client.get(link).status_code == 200


def test_client_filter_scopes_software_counts_and_links(scanned):
    _, _, client = scanned
    markup = context(client, client="Globex")
    text = plain(markup)
    assert "Acme Widget 2" in text and "Widget 1" not in text
    assert "1 needs review" in text and "1 affected" not in text
    assert "Client: Globex. Other clients may also be affected." in text
    assert "Next: Confirm 1 asset that needs review." in text and "not a clean result" in text
    link = unescape(re.search(r'<a href="(/findings[^"]+)">Open findings', markup)[1])
    assert "scan_client=Globex" in link and "applicability=needs_review" in link


def test_no_scan_and_no_match_stay_separate_and_never_clean(tmp_path):
    config, _, _, _, client = seeded(tmp_path)
    login(client, "reader")
    text = plain(context(client))
    assert "widget (acme) · from the CVE record, not your inventory" in text
    assert "No successful inventory scan is available, so exposure is unknown." in text
    scan(config, Asset("z", "Other", "Tool", "1", client="Acme"), cve="CVE-2026-0999")
    text = plain(context(client))
    assert "No match in the last successful scan. Exposure is still possible." in text
    assert "No successful inventory scan" not in text and "not affected" not in text.lower()
    todo = plain(block(client, f"/watch/cve/{CVE}", "next"))
    assert "No match in the last successful scan. Exposure is still possible." in todo


def test_unreadable_scan_rows_are_not_shown_as_no_match(scanned, monkeypatch):
    _, _, client = scanned
    monkeypatch.setattr(dashboard_watch, "_scan_matches", lambda *args, **kwargs: None)
    for text in (plain(context(client)), plain(block(client, f"/watch/cve/{CVE}", "next"))):
        assert "The last successful scan could not be read. Exposure is still possible." in text
        assert "No match" not in text


def test_assets_without_a_client_or_version_stay_visible(tmp_path):
    config, _, _, _, client = seeded(tmp_path)
    login(client, "reader")
    scan(config, Asset("n1", "Acme", "Widget", ""), Asset("n2", purl="pkg:npm/widget@1"),
         status=Applicability.NEEDS_REVIEW)
    text = plain(context(client))
    assert "Acme Widget (version unknown)" in text and "pkg:npm/widget@1" in text
    assert "2 assets without a client" in text and "2 need review" in text
    findings = block(client, f"/watch/cve/{CVE}", "findings")
    assert 'data-label="Software">Acme Widget (version unknown)</td>' in findings


@pytest.mark.parametrize("enabled", [False, True])
def test_alerts_and_cve_follow_visible_scan_sources(tmp_path, enabled):
    from cvebeacon.optional_sources import CVEDB_ONLY_REASON

    config, _, _, _, _ = seeded(tmp_path)
    config = replace(config, sources=replace(config.sources, shodan_cvedb_enabled=enabled))
    browser = dashboard.create_app(config).test_client()
    login(browser, "reader")

    def observation(key, client, reason):
        asset = Asset(key, "Acme", key, "1", client=client)
        finding = Finding(asset, Vulnerability(CVE), Applicability.NEEDS_REVIEW, "limited", reason)
        return QueryResult(asset, (finding,), ())

    hidden = observation("Optional", "North", CVEDB_ONLY_REASON)
    unassigned = observation("UnknownOwner", "", CVEDB_ONLY_REASON)
    store = StateStore(config.database_path)
    store.record_scan([hidden, unassigned])
    path = f"/watch/cve/{CVE}"
    for text in (plain(context(browser)), plain(block(browser, path, "next"))):
        assert ("Confirm 2 assets" in text) is enabled
        assert ("No match in the last successful scan" in text) is not enabled
    filtered = browser.get("/watch/events", query_string={"client": "North", "cve": CVE})
    assert filtered.status_code == 200 and ('class="alert-context"' in filtered.text) is enabled

    store.record_scan([hidden, unassigned, observation("Visible", "South", "Version needed")])
    text = plain(context(browser))
    assert "South" in text and "Acme Visible" in text
    assert ("North" in text and "1 asset without a client" in text) is enabled
    assert ("Confirm 3 assets" if enabled else "Confirm 1 asset") in text
    assert ("North" in block(browser, path, "clients")) is enabled
    for name in ("findings", "evidence"):
        section = block(browser, path, name)
        assert "Visible" in section
        assert ("Optional" in section) is enabled and ("UnknownOwner" in section) is enabled


@pytest.mark.parametrize("enabled", [False, True])
def test_explorer_and_statement_share_the_cve_source_setting(tmp_path, enabled):
    from cvebeacon.optional_sources import CVEDB_ONLY_REASON

    config, _, _, _, _ = seeded(tmp_path)
    config = replace(config, sources=replace(config.sources, shodan_cvedb_enabled=enabled))
    browser = dashboard.create_app(config).test_client()
    login(browser, "ops")

    def observation(key, client, reason):
        asset = Asset(key, "Acme", key, "1", client=client)
        finding = Finding(asset, Vulnerability(CVE), Applicability.NEEDS_REVIEW, "limited", reason)
        return QueryResult(asset, (finding,), ())

    StateStore(config.database_path).record_scan([
        observation("only", "North", CVEDB_ONLY_REASON), observation("blank", "", CVEDB_ONLY_REASON),
        observation("common", "South", "Check version")])
    path = f"/watch/cve/{CVE}/statement"
    template = BytesIO(b"Clients [${affected_clients}] Unassigned [${unassigned_assets}]")
    statement = browser.post(path, data={"csrf": csrf(browser, path), "template": "upload",
                                         "template_file": (template, "clients.md")})
    assert statement.status_code == 200 and "South" in statement.text
    assert ("North" in statement.text) is enabled
    assert ("Unassigned [1 needs review]" in statement.text) is enabled
    for selection in ("client=North", "unassigned=yes", "client=North&unassigned=yes", "client=South"):
        page = browser.get("/watch/cves?" + selection)
        assert page.status_code == 200 and (CVE in page.text) is (enabled or selection == "client=South")
        assert "Results incomplete" not in page.text, selection


def test_alert_lookup_uses_the_advisory_index_and_preserves_package_aliases(tmp_path, monkeypatch):
    from cvebeacon.optional_sources import CVEDB_ONLY_REASON

    path = tmp_path / "scan.db"
    StateStore(path).initialize()
    stamp = "2026-12-01T00:00:00+00:00"
    keys = [f"CVE-2026-{i:05}" for i in range(3000)]
    with sqlite3.connect(path) as db:
        db.execute("INSERT INTO scan_asset_clients VALUES('r','a','North','north')")
        db.executemany("INSERT INTO scan_findings VALUES ('r','a',?,?,'needs_review')",
                       ((key, key) for key in keys))
        db.executemany("INSERT INTO scan_finding_details VALUES ('r','a',?,?,?,?)",
                       ((key, stamp, stamp, '{}') for key in keys))
        db.execute("INSERT INTO scan_findings VALUES ('r','a',?,'PKG-ABC','needs_review')", (CVE,))
        db.execute("INSERT INTO scan_finding_details VALUES ('r','a','Pkg-AbC',?,?,json_object('reason',?))",
                   (stamp, stamp, CVEDB_ONLY_REASON))
    work = []

    def read(_, fn, default):
        with sqlite3.connect(path) as db:
            db.row_factory = sqlite3.Row
            db.set_progress_handler(lambda: work.append(1) or len(work) > 1000, 1000)
            return fn(db)

    monkeypatch.setattr(dashboard_watch, "_read", read)
    sample = keys[-49:]
    result = dashboard_watch._scan_matches(path, "r", [CVE, *sample], owners=True, include_cvedb_only=False)
    assert not result[CVE]["needs_review"] and not result[CVE]["clients"]
    assert all(result[key]["needs_review"] == 1 for key in sample)
    assert len(work) < 1000


@pytest.mark.parametrize("state", ["affected", "needs_review"])
def test_explicit_impact_batch_normalizes_only_requested_asset_aliases_once(state):
    from cvebeacon.clients import affected_clients_and_unassigned
    from cvebeacon.optional_sources import CVEDB_ONLY_REASON

    db = sqlite3.connect(":memory:")
    db.row_factory = sqlite3.Row
    try:
        StateStore._initialize(db)
        db.execute("INSERT INTO runs VALUES ('r','2026-01-01','2026-01-01','completed',2,2000,0)")
        db.execute("INSERT INTO scan_asset_clients VALUES('r','a','North','north')")
        db.execute("""INSERT INTO scan_assets VALUES('r','a',
                   json_object('asset',json_object('asset_id','a','client','North')))""")
        names = [f"CVE-2026-{i:05}" for i in range(2000)]
        db.executemany("INSERT INTO scan_findings VALUES ('r','a',?,?,?)",
                       ((name, f"PACKAGE-{i}", state) for i, name in enumerate(names)))
        db.executemany("""INSERT INTO scan_finding_details VALUES ('r','a',?,'','',
                       json_object('reason',?,'asset',json_object('asset_id','a','client',?)))""",
                       ((f"Package-{i}", CVEDB_ONLY_REASON if i == 1500 else "Check version",
                         "South" if i == 1501 else "North") for i in range(2000)))
        db.executemany("INSERT INTO scan_finding_details VALUES ('r','unrelated',?,'','','{}')",
                       ((str(i),) for i in range(20000)))
        work, status = [], {}
        db.set_progress_handler(lambda: work.append(1) or len(work) > 1000, 1000)
        impacts, blank = affected_clients_and_unassigned(db, names[1000:], include_cvedb_only=False,
                                                         filter_status=status)
        assert not blank and not status.get("unreadable") and status["ownership_unknown"]
        assert names[1501] not in impacts and (names[1500] in impacts) == (state == "affected")
        assert len(impacts) == (999 if state == "affected" else 998)
        assert len(work) < 1000
    finally:
        db.close()


def test_bulk_owner_check_matches_mixed_case_advisories_once():
    from cvebeacon.clients import filter_ownership
    from cvebeacon.optional_sources import CVEDB_ONLY_REASON

    db = sqlite3.connect(":memory:")
    try:
        StateStore._initialize(db)
        db.execute("INSERT INTO scan_asset_clients VALUES('r','a','North','north')")
        db.execute("""INSERT INTO scan_assets VALUES('r','a',
                   json_object('asset',json_object('asset_id','a','client','South')))""")
        db.executemany("INSERT INTO scan_findings VALUES ('r','a',?,?,'needs_review')",
                       ((f"CVE-2026-{i:05}", f"PACKAGE-{i}") for i in range(2000)))
        db.executemany("""INSERT INTO scan_finding_details VALUES ('r','a',?,'','',json_object('reason',?))""",
                       ((f"Package-{i}", CVEDB_ONLY_REASON if i else "Check version") for i in range(2000)))
        work = []
        db.set_progress_handler(lambda: work.append(1) or len(work) > 1000, 1000)
        assert filter_ownership(db, "r", ("south",), False) == {"CVE-2026-00000"}
        assert len(work) < 1000
    finally:
        db.close()


def test_cve_guidance_uses_the_same_scan_as_findings(scanned, monkeypatch):
    from cvebeacon.optional_sources import CVEDB_ONLY_REASON

    config, _, browser = scanned
    asset = Asset("a", "Acme", "Optional", "1")
    finding = Finding(asset, Vulnerability(CVE), Applicability.NEEDS_REVIEW, "limited", CVEDB_ONLY_REASON)
    state = StateStore(config.database_path)
    state.record_scan([QueryResult(asset, (finding,), ())])
    original = dashboard_watch.cve_scan

    def replace_scan(*args, **kwargs):
        result = original(*args, **kwargs)
        state.record_scan([QueryResult(asset, (), ())])
        return result

    monkeypatch.setattr(dashboard_watch, "cve_scan", replace_scan)
    assert "No match in the last successful scan" in plain(block(browser, f"/watch/cve/{CVE}", "next"))


def test_alert_membership_and_guidance_use_one_scan(scanned, monkeypatch):
    config, _, browser = scanned
    original = dashboard_watch.client_cve_filter

    def replace_scan(*args, **kwargs):
        result = original(*args, **kwargs)
        scan(config, Asset("b", "Other", "New", "1", client="Elsewhere"))
        return result

    monkeypatch.setattr(dashboard_watch, "client_cve_filter", replace_scan)
    assert "Fix or mitigate 1 affected asset" in plain(context(browser, client="Acme"))


@pytest.mark.parametrize("detail", ["{", "{}", '{"reason":false}', None])
def test_unverifiable_source_is_visible_on_every_surface(tmp_path, detail):
    config, _, _, _, browser = seeded(tmp_path)
    login(browser, "ops")
    scan(config, Asset("x", "Acme", "Unknown", "1"), Asset("y", "Acme", "Visible", "2", client="South"),
         status=Applicability.NEEDS_REVIEW)
    with StateStore(config.database_path).transaction() as db:
        if detail is None:
            db.execute("DELETE FROM scan_finding_details WHERE asset_id='x'")
        else:
            db.execute("UPDATE scan_finding_details SET payload_json=? WHERE asset_id='x'", (detail,))
    for path in ("/watch/events", f"/watch/cve/{CVE}", "/watch/cves?unassigned=yes"):
        page = browser.get(path)
        assert page.status_code == 200 and "Results incomplete" in page.text and CVE in page.text
    assert "Visible" in plain(context(browser))
    assert "Verify the source of the review" in plain(context(browser))
    for selection in ("", "?client=South"):
        page = browser.get(f"/watch/cve/{CVE}" + selection)
        ticket = plain(page.text.split("Plain text for a ticket")[1].split("</pre>")[0])
        assert ("Verify the source of the review" in ticket) is (not selection)
    selected = plain(block(browser, f"/watch/cve/{CVE}?client=South", "next"))
    assert "Confirm 1 asset" in selected and "Verify the source" not in selected
    for path in ("/watch/events?client=South", "/watch/cves?client=South"):
        assert "Results incomplete" not in browser.get(path).text
    path = f"/watch/cve/{CVE}/statement"
    statement = browser.post(path, data={"csrf": csrf(browser, path), "template": "upload",
                                         "template_file": (BytesIO(b"${unassigned_assets}"), "clients.md")})
    assert statement.status_code == 409 and "scan details" in statement.text
    assert "Check the template" not in statement.text


def alert_action(browser):
    markup = context(browser)
    assert "Fix or mitigate 1 affected asset" in plain(markup)
    return unescape(re.search(r'<a href="(/findings[^"]+)">Open findings', markup)[1])


def test_replaced_scan_link_explains_why_the_results_changed(scanned):
    config, _, browser = scanned
    link = alert_action(browser)
    scan(config, Asset("n", "Other", "Replacement", "1"))
    page = browser.get(link)
    assert page.status_code == 410 and "A newer scan" in page.text
    assert "Replacement" not in page.text and "Imported results" not in page.text


@pytest.mark.parametrize("surface", ["action", "ticket", "statement"])
def test_verify_owners_when_a_newer_scan_is_partial(tmp_path, surface):
    config, _, _, _, browser = with_scan(tmp_path)
    login(browser, "ops")
    asset = Asset("a", "Acme", "Mail", "1", client="North")
    cve = "CVE-2026-0002"
    scan(config, asset, cve=cve)
    moved = replace(asset, client="South")
    item = Finding(moved, Vulnerability(cve), Applicability.AFFECTED, "high", "Partial observation")
    StateStore(config.database_path).record_scan([QueryResult(moved, (item,), ())], inventory_incomplete=True)
    path = f"/watch/cve/{cve}"
    if surface == "action":
        todo = plain(block(browser, path, "next"))
        assert "Verify current owners" in todo and "tell the affected clients" not in todo.casefold()
        return
    if surface == "ticket":
        text = plain(browser.get(path).text.split("Plain text for a ticket")[1].split("</pre>")[0])
    else:
        path += "/statement"
        statement = browser.post(path, data={"csrf": csrf(browser, path), "template": "upload",
            "template_file": (BytesIO(b"Clients: ${affected_clients}"), "clients.md")})
        assert statement.status_code == 200
        text = statement.text
    assert "North" in text and "South" not in text
    assert "A newer scan is incomplete" in text and "Verify current owners" in text


def test_partial_evidence_does_not_replace_the_successful_observation(scanned):
    config, _, browser = scanned
    asset = Asset("a", "Acme", "Original", "1", client="North")
    state = StateStore(config.database_path)
    for partial, reason, score in [(False, "Saved observation", 6.1), (True, "Partial evidence", 9.8)]:
        item = Finding(asset, Vulnerability(CVE, cvss_score=score), Applicability.AFFECTED, "high", reason)
        state.record_scan([QueryResult(asset, (item,), ())], inventory_incomplete=partial)
    page = browser.get(alert_action(browser))
    assert page.status_code == 200 and "Saved observation" in page.text and "Partial evidence" not in page.text
    assert "Check latest finding" in page.text
    for selection in ("scan_client=North", "successful=yes"):
        page = browser.get("/findings?" + selection)
        assert page.status_code == 200 and "Findings from the last successful scan" in page.text
        assert "Saved observation" in page.text and "Partial evidence" not in page.text
        assert "6.1" in page.text and "Check latest finding" in page.text
    assert "A newer scan is incomplete" in browser.get(f"/watch/cve/{CVE}").text
    assert "A newer scan is incomplete" in browser.get("/watch/events").text


@pytest.mark.parametrize("second", [0, -60])
def test_partial_scan_order_does_not_depend_on_the_clock(scanned, monkeypatch, second):
    from datetime import UTC, datetime, timedelta

    config, _, browser = scanned
    now = datetime.now(UTC) + timedelta(seconds=1)
    monkeypatch.setattr("cvebeacon.state._timestamp", lambda: now.isoformat())
    asset = Asset("a", "Acme", "Mail", "1", client="North")
    state = StateStore(config.database_path)
    attempt = state.start_scan()
    state.record_scan([QueryResult(asset, (), ())], attempt_id=attempt)
    now += timedelta(microseconds=1)
    state.finish_scan(attempt, successful=True)
    now += timedelta(seconds=second, microseconds=-1)
    state.record_scan([QueryResult(asset, (), ())], inventory_incomplete=True)
    for route in ("/watch/events", f"/watch/cve/{CVE}"):
        assert "A newer scan is incomplete" in browser.get(route).text


@pytest.mark.parametrize("field", ["affected_clients", "unassigned_assets"])
def test_first_partial_scan_warns_in_each_statement_field(tmp_path, field):
    config, _, _, _, browser = seeded(tmp_path)
    login(browser, "ops")
    asset = Asset("a", "Acme", "Mail", "1", client="North")
    StateStore(config.database_path).record_scan([QueryResult(asset, (), ())], inventory_incomplete=True)
    path = f"/watch/cve/{CVE}/statement"
    statement = browser.post(path, data={"csrf": csrf(browser, path), "template": "upload",
        "template_file": (BytesIO(("${" + field + "}").encode()), "clients.md")})
    assert statement.status_code == 200
    assert "No successful inventory scan" in statement.text and "exposure is unknown" in statement.text


def test_latest_saved_client_and_evidence_survive_clock_correction(tmp_path, monkeypatch):
    from datetime import UTC, datetime, timedelta

    config, _, _, _, browser = seeded(tmp_path)
    login(browser, "ops")
    state = StateStore(config.database_path)
    now = datetime.now(UTC)
    monkeypatch.setattr("cvebeacon.state._timestamp", lambda: now.isoformat())
    for owner in ("North", "South"):
        asset = Asset("a", "Acme", "Mail", "1", client=owner)
        item = Finding(asset, Vulnerability(CVE), Applicability.AFFECTED, "high", owner + " result")
        run, _ = state.record_scan([QueryResult(asset, (item,), ())])
        now -= timedelta(milliseconds=400)
    ticket = plain(browser.get(f"/watch/cve/{CVE}").text.split("Plain text for a ticket")[1].split("</pre>")[0])
    assert "South" in ticket and "North" not in ticket
    data = state.dashboard_snapshot()
    assert data["latest"]["run_id"] == data["successful"]["run_id"] == run
    page = browser.get("/findings", query_string=dict(scan_client="South", scan_run=run))
    assert page.status_code == 200 and "South result" in page.text
    exported = read_latest_successful_scan(config.database_path)
    assert exported.run_id == run and len(exported.findings) == 1


def test_alert_opens_advisory_matched_through_a_saved_alias(scanned):
    config, _, browser = scanned
    asset = Asset("a", "Acme", "Original", "1", client="North")
    for aliases in [(CVE,), ()]:
        vuln = Vulnerability(advisory_id="GHSA-aaaa-bbbb-cccc", aliases=aliases)
        item = Finding(asset, vuln, Applicability.AFFECTED, "high", "Advisory")
        StateStore(config.database_path).record_scan([QueryResult(asset, (item,), ())])
    page = browser.get(alert_action(browser))
    assert page.status_code == 200 and "GHSA-aaaa-bbbb-cccc" in page.text
    assert "previously recorded alias" in page.text


def test_missing_client_record_is_not_a_blank_client(tmp_path):
    config, _, _, _, browser = seeded(tmp_path)
    login(browser, "ops")
    scan(config, Asset("a", "Acme", "Mail", "1", client="North"))
    original = alert_action(browser)
    with sqlite3.connect(config.database_path) as db:
        db.execute("DELETE FROM scan_asset_clients WHERE asset_id='a'")
    assert "Totals are incomplete" in browser.get(original).text
    path = f"/watch/cve/{CVE}/statement"
    response = browser.post(path, data={"csrf": csrf(browser, path), "template": "builtin"})
    assert response.status_code == 409 and "Content-Disposition" not in response.headers
    for route in ("/watch/events", f"/watch/cve/{CVE}"):
        page = browser.get(route)
        assert page.status_code == 200 and "could not verify client ownership" in page.text
        assert "Review scanned assets" not in page.text and "No client matched" not in page.text


def test_exact_saved_details_do_not_scan_unrelated_advisories(scanned):
    config, _, browser = scanned
    asset = Asset("a", "Acme", "Original", "1", client="North")
    scan(config, asset)
    store = StateStore(config.database_path)
    store.record_scan([QueryResult(asset, (), ())], inventory_incomplete=True)
    with store.transaction() as db:
        run, stamp = db.execute("SELECT run_id,completed_at FROM runs WHERE status='completed' ORDER BY rowid DESC").fetchone()
        db.executemany("INSERT INTO scan_finding_details VALUES (?,?,?,?,?,?)",
                       ((run, "a", f"other-{i}", stamp, stamp, "{}") for i in range(3000)))
    with store.reading() as db:
        data = store.dashboard_snapshot(db=db)
        data["cvedb_on"] = False
        work = []
        db.set_progress_handler(lambda: work.append(1) or 0, 1000)
        rows = store.client_scan_findings(db, data, "", identifier=CVE)
        assert len(rows) == 1 and rows[0]["key"] == ("a", CVE)
        assert len(work) < 10


def test_saved_evidence_survives_unreadable_current_payload(scanned):
    config, _, browser = scanned
    scan(config, Asset("a", "Acme", "Saved software", "1", client="North"))
    link = alert_action(browser)
    with sqlite3.connect(config.database_path) as db:
        db.execute("UPDATE current_findings SET payload_json='{'")
    page = browser.get(link)
    assert page.status_code == 200 and "Saved software" in page.text


def test_unreadable_inventory_refuses_statement_and_warns_on_cve(tmp_path, monkeypatch):
    from cvebeacon import clients

    config, _, _, _, browser = seeded(tmp_path)
    login(browser, "ops")
    scan(config, Asset("a", "Acme", "Original", "1", client="North"))
    path = f"/watch/cve/{CVE}/statement"
    token = csrf(browser, path)
    monkeypatch.setattr(clients, "_connect", lambda path: None)
    response = browser.post(path, data={"csrf": token, "template": "builtin"})
    assert response.status_code == 409 and "scan details" in response.text
    filtered = browser.get("/watch/events?client=North")
    assert filtered.status_code == 200 and "Results incomplete" in filtered.text
    assert "No matching events" not in filtered.text
    assert "Content-Disposition" not in response.headers
    page = browser.get(f"/watch/cve/{CVE}")
    assert "could not be read" in page.text and "No successful inventory scan" not in page.text


def test_alert_findings_keep_the_successful_scan_after_a_partial_update(scanned):
    config, _, browser = scanned
    asset = Asset("a", "Acme", "Original", "1", client="North")
    scan(config, asset)
    changed = Finding(asset, Vulnerability(CVE), Applicability.NOT_AFFECTED, "high", "New observation")
    StateStore(config.database_path).record_scan([QueryResult(asset, (changed,), ())], inventory_incomplete=True)
    markup = context(browser)
    assert "Fix or mitigate 1 affected asset" in plain(markup)
    link = unescape(re.search(r'<a href="(/findings[^"]+)">Open findings', markup)[1])
    page = browser.get(link)
    assert page.status_code == 200 and "Original" in page.text and "No findings match" not in page.text


def test_explorer_client_filters_distinguish_no_scan_from_no_matches(tmp_path):
    config, _, _, _, browser = seeded(tmp_path)
    login(browser, "reader")
    store = StateStore(config.database_path)
    for setup in (None, store.initialize):
        if setup:
            setup()
        for selection in ("client=North", "unassigned=yes"):
            page = browser.get("/watch/cves?" + selection)
            assert page.status_code == 200 and "No successful inventory scan is available." in page.text
            assert "No CVEs match" not in page.text and "0 CVEs · Page" not in page.text
            assert "Results incomplete" not in page.text
        assert "No successful inventory scan" not in browser.get("/watch/cves").text
    store.record_scan([QueryResult(Asset("a", "Acme", "Mail", "1", client="North"), (), ())])
    for selection in ("client=North", "unassigned=yes"):
        page = browser.get("/watch/cves?" + selection)
        assert "No CVEs match these filters" in page.text and "No successful inventory scan" not in page.text


def test_explorer_does_not_describe_failed_inventory_reads_as_empty(scanned, monkeypatch):
    from cvebeacon import clients

    _, _, browser = scanned
    monkeypatch.setattr(clients, "_connect", lambda path: None)
    for selection in ("client=Acme", "unassigned=yes"):
        page = browser.get("/watch/cves?" + selection)
        assert page.status_code == 200 and "Results incomplete" in page.text
        assert "No CVEs match these filters" not in page.text


@pytest.mark.parametrize("enabled", [False, True])
def test_findings_name_the_source_of_known_exploitation(tmp_path, enabled):
    config, _, _, _, _ = seeded(tmp_path)
    config = replace(config, sources=replace(config.sources, shodan_cvedb_enabled=enabled))
    browser = dashboard.create_app(config).test_client()
    login(browser, "reader")
    asset = Asset("a", "Acme", "Widget", "1")
    vuln = Vulnerability(CVE, shodan_cvedb_kev=True, cisa_kev=False, eu_kev=False)
    finding = Finding(asset, vuln, Applicability.AFFECTED, "high", "Version matches")
    StateStore(config.database_path).record_scan([QueryResult(asset, (finding,), ())])
    cell = browser.get("/findings").text.split('data-label="KEV lists">')[1].split("</td>")[0]
    assert ("Known exploitation" in cell) is enabled
    assert ("Shodan CVEDB: Yes" in cell) is enabled
    detail = browser.get("/findings").text.split('class="row-details"')[1].split("</details>")[0]
    assert ("Shodan CVEDB: Yes" in detail) is enabled


@pytest.mark.parametrize("index", ["South", ""])
def test_conflicting_index_cannot_assign_or_hide_an_alert(scanned, index):
    from cvebeacon.stix import select_findings

    config, _, browser = scanned
    asset = Asset("a", "Acme", "MailPrivate", "1", client="North")
    other = replace(asset, asset_id="b", product="Other")
    item = Finding(asset, Vulnerability(CVE), Applicability.AFFECTED, "high", "Saved")
    store = StateStore(config.database_path)
    run, _ = store.record_scan([QueryResult(asset, (item,), ()), QueryResult(other, (), ())])
    with store.transaction() as db:
        db.execute("UPDATE scan_asset_clients SET client=?,client_key=? WHERE run_id=? AND asset_id='a'",
                   (index, index.casefold(), run))
    for selection in ("client=North", "client=South" if index else "unassigned=yes"):
        routes = ["/watch/cves?" + selection]
        if index or selection == "client=North":
            routes.extend(["/watch/events?" + selection, f"/watch/events?cve={CVE}&" + selection])
        for route in routes:
            page = browser.get(route)
            assert page.status_code == 200 and "Results incomplete" in page.text, route
            assert "client ownership" in page.text and "MailPrivate" not in page.text
            assert 'class="alert-context"' not in page.text and f'/watch/cve/{CVE}' not in page.text
    for selection in ("scan_client=North", "scan_client=South" if index else "successful=unassigned"):
        for suffix in ("", f"&exact_cve={CVE}"):
            page = browser.get("/findings?" + selection + suffix)
            assert page.status_code == 200 and "Could not check all findings" in page.text
            assert "MailPrivate" not in page.text and "No findings match these filters" not in page.text
    review = browser.get("/findings?successful=yes").text
    assert "Ownership unknown" in review and "Saved client details disagree" in review and "MailPrivate" in review
    snapshot = read_latest_successful_scan(config.database_path)
    for name in ("North", "South"):
        assert not select_findings(snapshot.findings, client=name)
        assert not select_findings(snapshot.run_history, client=name)


@pytest.mark.parametrize("enabled", [False, True])
def test_filtered_ownership_check_uses_only_visible_review_sources(tmp_path, enabled):
    from cvebeacon.optional_sources import CVEDB_ONLY_REASON

    config, _, _, _, _ = seeded(tmp_path)
    config = replace(config, sources=replace(config.sources, shodan_cvedb_enabled=enabled))
    browser = dashboard.create_app(config).test_client()
    login(browser, "reader")
    asset = Asset("a", "Acme", "Mail", "1", client="North")
    item = Finding(asset, Vulnerability(CVE), Applicability.NEEDS_REVIEW, "limited", CVEDB_ONLY_REASON)
    store = StateStore(config.database_path)
    store.record_scan([QueryResult(asset, (item,), ()), QueryResult(replace(asset, asset_id="b"), (), ())])
    with store.transaction() as db:
        db.execute("UPDATE scan_asset_clients SET client='South',client_key='south' WHERE asset_id='a'")
    for route in ("/watch/cves?client=North", "/watch/events?client=North",
                  f"/watch/events?client=North&cve={CVE}"):
        page = browser.get(route)
        assert ("Results incomplete" in page.text) is enabled, route
    page = browser.get("/findings?scan_client=North")
    assert ("Could not check all findings" in page.text) is enabled


def test_missing_owner_warns_in_client_filters_without_assigning_an_asset(scanned):
    config, _, browser = scanned
    asset = Asset("a", "Acme", "Mail", "1", client="North")
    other = replace(asset, asset_id="b")
    item = Finding(asset, Vulnerability(CVE), Applicability.AFFECTED, "high", "Recorded")
    store = StateStore(config.database_path)
    store.record_scan([QueryResult(asset, (item,), ()), QueryResult(other, (), ())])
    with store.transaction() as db:
        db.execute("DELETE FROM scan_asset_clients WHERE asset_id='a'")
    for route in ("/watch/events?client=North", f"/watch/events?client=North&cve={CVE}",
                  "/watch/cves?client=North", "/watch/cves?unassigned=yes"):
        page = browser.get(route)
        assert page.status_code == 200 and "Results incomplete" in page.text
        assert "client ownership" in page.text and "No matching events" not in page.text
        assert "No CVEs match" not in page.text and 'class="alert-context"' not in page.text
    page = browser.get("/findings?scan_client=North")
    assert "Findings from the last successful scan" in page.text
    assert "Could not check all findings" in page.text and "No findings match these filters" not in page.text
    unrelated = browser.get("/watch/events?client=North&cve=CVE-2026-0002")
    assert "Results incomplete" not in unrelated.text


def test_alert_client_filter_reports_read_errors(scanned, monkeypatch):
    from cvebeacon import clients

    def unavailable(*args, **kwargs):
        raise OSError("read failed")

    monkeypatch.setattr(clients, "_client_cves_from_run", unavailable)
    response = scanned[2].get("/watch/events?client=Acme")
    assert response.status_code == 200 and "The inventory scan could not be read" in response.text
    assert "Some reviews may come from a disabled source" not in response.text


def test_unreadable_client_filter_does_not_claim_no_alerts(scanned):
    config, _, browser = scanned
    with StateStore(config.database_path).transaction() as db:
        db.execute("UPDATE scan_finding_details SET payload_json='{' WHERE asset_id='g1'")
    response = browser.get("/watch/events?client=Globex")
    assert response.status_code == 200 and "Could not verify this client" in response.text
    assert "No matching events" not in response.text


def test_one_damaged_detail_preserves_other_client_matches(scanned):
    config, _, browser = scanned
    with StateStore(config.database_path).transaction() as db:
        db.execute("UPDATE scan_finding_details SET payload_json='{' WHERE asset_id='g1' AND advisory_id=?", (CVE,))
    for path in ("/watch/events", "/watch/cves"):
        page = browser.get(path + "?client=Globex")
        assert page.status_code == 200 and "Results incomplete" in page.text
        assert 'href="/watch/cve/CVE-2026-0002?client=Globex"' in page.text
        assert page.text.index("<h1") < page.text.index("Results incomplete")


def test_find_the_owner_before_reporting_an_unassigned_asset(tmp_path):
    config, _, _, _, client = seeded(tmp_path)
    login(client, "reader")
    scan(config, Asset("a", "Acme", "Mail", "1"))
    todo = plain(block(client, f"/watch/cve/{CVE}", "next"))
    assert "Identify who owns the affected asset" in todo
    assert "tell the affected clients" not in todo.casefold()


def test_owner_action_reaches_the_unassigned_asset_beyond_the_sample(scanned):
    config, _, browser = scanned
    assets = [Asset(f"a{i:03}", "Acme", "Managed", "1", client="North") for i in range(150)]
    scan(config, *assets, Asset("z", "Acme", "Unassigned product", "1"))
    todo = block(browser, f"/watch/cve/{CVE}", "next")
    assert "151 affected assets" in todo
    link = unescape(re.search(r'href="([^"]+)">Review scanned assets', todo)[1])
    page = browser.get(link)
    assert page.status_code == 200 and "Unassigned product" in page.text and "Managed" not in page.text


def test_old_scan_warning_travels_with_the_client_fields(tmp_path, monkeypatch):
    config, _, _, _, browser = seeded(tmp_path)
    login(browser, "ops")
    monkeypatch.setattr("cvebeacon.state._timestamp", lambda: "2020-01-01T12:00:00+00:00")
    scan(config, Asset("a", "Acme", "Mail", "1", client="North"), cve="CVE-2026-0002")
    path = "/watch/cve/CVE-2026-0002"
    assert "tell the affected clients" not in block(browser, path, "next").casefold()
    assert "Verify current owners" in block(browser, path, "report")
    path += "/statement"
    response = browser.post(path, data={"csrf": csrf(browser, path), "template": "builtin"})
    assert response.status_code == 200 and "scan may be out of date" in response.text


def test_scoped_report_guidance_checks_all_clients_first(tmp_path):
    _, _, _, _, browser = with_scan(tmp_path)
    login(browser, "ops")
    todo = block(browser, "/watch/cve/CVE-2026-0002?client=Globex", "next")
    assert "Review all matching clients" in todo and "#clients" in todo and "#report" not in todo
    assert "Generate statement for all clients" in browser.get("/watch/cve/CVE-2026-0002?client=Globex").text


def test_large_matches_are_bounded_and_say_so(tmp_path, monkeypatch):
    config, _, _, _, client = seeded(tmp_path)
    login(client, "reader")
    monkeypatch.setattr(dashboard_watch, "MATCH_SAMPLE", 4)
    scan(config, *(Asset(f"a{i}", "Acme", f"Part {i}", "1", client=f"Client {i}") for i in range(6)))
    text = plain(context(client))
    assert "6 affected" in text and "more assets not listed here" in text
    assert re.search(r"Acme Part 0 1; Acme Part 1 1; Acme Part 2 1; 1 more product\b", text)
    assert "Client 0, Client 1, Client 2 and 3 more" in text


def test_inventory_and_reason_text_is_escaped(tmp_path):
    config, _, store, _, client = seeded(tmp_path)
    login(client, "reader")
    scan(config, Asset("x", "Acme", "<b>Widget</b>", "1", client="<i>Acme</i>"))
    with store.transaction() as db:
        db.execute("UPDATE watch_event SET reasons_json=?", ('["keyword <u>x</u>"]',))
    for page in (client.get("/watch/events").text, client.get(f"/watch/cve/{CVE}").text):
        assert "&lt;b&gt;Widget" in page and "&lt;u&gt;x" in page
        assert not re.search(r"<b>Widget|<i>Acme|<u>x|&amp;lt;", page)


@pytest.mark.parametrize(("status", "attempts", "note"), [
    ("failed", 1, "Watch can try again on a later delivery run."),
    ("failed", 10, "Automatic retries have stopped."),
    ("ambiguous", 1, "Receipt is uncertain."),
    ("pending", 0, None), ("sending", 1, None), ("sent", 1, None),
])
def test_delivery_note_only_appears_when_someone_must_act(scanned, status, attempts, note):
    _, store, client = scanned
    with store.transaction() as db:
        db.execute("UPDATE watch_delivery SET status=?, attempts=?", (status, attempts))
    text = plain(context(client))
    assert (note in text) if note else ("Delivery:" not in text)


@pytest.mark.parametrize(("raw", "text"), [
    ("cvss 9.8 v3.1 (nvd)", "CVSS 9.8 (v3.1, nvd)"),
    ("epss 0.7", "EPSS 0.7"),
    ("kev cisa", "Listed in CISA KEV"),
    ("kev eu false -> true", "Listed in EU KEV"),
    ("exploitation poc -> active (SSVC)", "Active exploitation reported (SSVC)"),
    ("exploitation poc (SSVC)", "Proof of concept reported (SSVC)"),
    ("severity high -> critical", "Severity rose from high to critical"),
    ("epss <0.1 -> 0.5", "EPSS rose from <0.1 to 0.5"),
    ("status published -> rejected", "CVE status changed from published to rejected"),
    ("status published", "CVE status is published"),
    ("NOT (kev any)", "NOT (kev any)"),
    ("something new", "something new"),
])
def test_reasons_are_plain_and_unknown_ones_stay_as_recorded(raw, text):
    assert _alert_reason(raw) == text


def test_cve_page_keeps_the_recorded_reason(scanned):
    _, store, client = scanned
    with store.transaction() as db:
        db.execute("UPDATE watch_event SET reasons_json=?", ('["severity high -> critical"]',))
    assert "Why: Severity rose from high to critical" in plain(context(client))
    events = block(client, f"/watch/cve/{CVE}", "events")
    assert 'Severity rose from high to critical <span class="muted">(severity high -&gt; critical)</span>' in events


def test_cve_page_starts_with_the_work_and_keeps_every_section(scanned):
    _, _, client = scanned
    page = client.get(f"/watch/cve/{CVE}").text
    assert '<p class="lead">In the last successful scan: Acme Widget 1, 2</p>' in page
    todo = plain(block(client, f"/watch/cve/{CVE}", "next"))
    assert "Fix or mitigate 1 affected asset" in todo and "Confirm 1 asset that needs review" in todo
    names = ["next", "clients", "findings", "evidence", "events", "history", "rules", "sources", "scores",
             "exploitation", "references", "records"]
    places = [page.index(f'id="{name}"') for name in names]
    assert places == sorted(places) and all(page.count(f'id="{name}"') == 1 for name in names)
    clients = plain(block(client, f"/watch/cve/{CVE}", "clients"))
    assert re.search(r"Acme · 1 matching asset .*? Affected Globex", clients)


def test_cve_page_scope_follows_the_selected_clients(scanned):
    _, _, client = scanned
    todo = block(client, f"/watch/cve/{CVE}?client=Globex", "next")
    assert "Selected clients only: Globex." in todo and "may also be affected" in todo
    assert "Confirm 1 asset" in todo and "affected asset<" not in todo and "scan_client=Globex" in todo
    both = block(client, f"/watch/cve/{CVE}?client=Globex&client=Acme", "next")
    assert "Open findings for all clients" in both and "scan_client" not in both
    no_match = block(client, f"/watch/cve/{CVE}?unassigned=yes", "next")
    assert "Search older findings for all clients" in no_match


@pytest.mark.parametrize("surface", ["action", "ticket", "affected_clients", "unassigned_assets"])
def test_reporting_preserves_coverage_gaps_in_a_completed_scan(tmp_path, surface):
    config, _, _, _, browser = with_scan(tmp_path)
    login(browser, "ops")
    cve = "CVE-2026-0002"
    asset = Asset("a", "Acme", "Mail", "1", client="North")
    gap = Asset("b", "Acme", "Package", "1", client="South")
    item = Finding(asset, Vulnerability(cve), Applicability.AFFECTED, "high", "Recorded")
    StateStore(config.database_path).record_scan([
        QueryResult(asset, (item,), ()), QueryResult(gap, (), (), coverage=Applicability.COVERAGE_UNKNOWN)])
    path = f"/watch/cve/{cve}"
    if surface == "action":
        text = plain(block(browser, path, "next"))
        assert "tell the affected clients" not in text.casefold() and "Fix or mitigate" in text
    elif surface == "ticket":
        text = plain(browser.get(path).text.split("Plain text for a ticket")[1].split("</pre>")[0])
        assert "North" in text and "South" not in text
    else:
        path += "/statement"
        template = BytesIO(("$" + "{" + surface + "}").encode())
        statement = browser.post(path, data={"csrf": csrf(browser, path), "template": "upload",
            "template_file": (template, "clients.md")})
        assert statement.status_code == 200
        text = statement.text
    assert "1 asset could not be fully checked" in text and "Verify current owners" in text


def test_recent_scan_still_requires_owner_verification_before_reporting(tmp_path):
    config, _, _, _, browser = with_scan(tmp_path)
    login(browser, "ops")
    cve = "CVE-2026-0002"
    scan(config, Asset("a", "Acme", "Mail", "1", client="North"), cve=cve)
    config.inventory.path.write_text("asset_id,vendor,product,version,client\na,Acme,Mail,1,South\n", encoding="utf-8")
    path = f"/watch/cve/{cve}"
    page = browser.get(path)
    ticket = plain(page.text.split("Plain text for a ticket")[1].split("</pre>")[0])
    path += "/statement"
    statement = browser.post(path, data={"csrf": csrf(browser, path), "template": "upload",
        "template_file": (BytesIO(b"Clients: ${affected_clients}"), "clients.md")})
    assert statement.status_code == 200
    for text in (ticket, statement.text):
        assert "North" in text and "South" not in text and "Verify current owners" in text
    assert "Verify current owners" in plain(block(browser, f"/watch/cve/{cve}", "next"))


@pytest.mark.parametrize("seconds", [0, -60])
def test_later_attempt_without_results_uses_attempt_order(scanned, monkeypatch, seconds):
    from datetime import UTC, datetime, timedelta

    config, _, browser = scanned
    now = datetime.now(UTC) + timedelta(seconds=1)
    monkeypatch.setattr("cvebeacon.state._timestamp", lambda: now.isoformat())
    state = StateStore(config.database_path)
    first = state.start_scan()
    state.record_scan([QueryResult(Asset("a", "Acme", "Mail", "1"), (), ())], attempt_id=first)
    state.finish_scan(first, successful=True)
    now += timedelta(seconds=seconds)
    later = state.start_scan()
    for route in (f"/watch/cve/{CVE}", "/watch/events"):
        text = browser.get(route).text
        assert "A newer scan has no recorded completion" in text
        assert "A newer scan is still running" not in text
    state.finish_scan(later, successful=False)
    assert "A newer scan is incomplete" in browser.get(f"/watch/cve/{CVE}").text


def test_report_step_follows_the_permission_and_the_mark(tmp_path):
    _, _, store, app, reader = with_scan(tmp_path)
    cve = "CVE-2026-0002"
    path = f"/watch/cve/{cve}"
    assert cve not in store.reported_marks({cve})
    login(reader, "reader")
    todo = block(reader, path, "next")
    assert "Verify current owners" in todo and "tell the affected clients" in todo and "#report" not in todo
    ops = app.test_client()
    login(ops, "ops")
    assert "#report" in block(ops, path, "next")
    assert ops.post(f"{path}/report", data={
        "csrf": csrf(ops, path), "note": "", "confirm": cve}).status_code == 303
    todo = block(ops, path, "next")
    assert "Verify current owners" not in todo and "Reported to clients" in todo
    assert "Fix or mitigate 1 affected asset" in todo


def test_rejected_cve_supersedes_remediation_and_reporting(tmp_path):
    _, _, store, _, client = with_scan(tmp_path)
    login(client, "reader")
    store.upsert_nvd([record(CVE, status="rejected", last_modified="2026-11-04T00:00:00.000")],
                     catalogs=("nvd", "euvd", "epss"))
    assert "Next: Check why this CVE was rejected." in plain(context(client))
    todo = block(client, f"/watch/cve/{CVE}", "next")
    assert "Check why this CVE was rejected" in todo
    assert "Fix or mitigate" not in todo and "tell the affected clients" not in todo.casefold()
    assert "CISA required action" not in todo and "CISA due date" not in todo


def test_exact_commits_and_distinct_package_identities_are_preserved():
    commits = [_match_asset('{"repository":"org/widgets.git","commit":"' + char * 40 + '"}', char)
               for char in "ab"]
    assert _software(commits) == [
        {"name": "widgets · commit " + char * 12, "versions": [], "unknown": False} for char in "ab"]
    packages = [_match_asset('{"product":"Tools","ecosystem":"' + name + '","version":"2"}', name)
                for name in ("npm", "PyPI")]
    assert [group["name"] for group in _software(packages)] == ["Tools (npm)", "Tools (PyPI)"]


def test_damaged_asset_rows_fall_back_to_the_asset_id():
    for payload in (None, "{", "[]", '{"product": 5}'):
        assert _software([_match_asset(payload, "a1")]) == [{"name": "a1", "versions": [], "unknown": True}]


@pytest.mark.parametrize("sources", [
    ("nvd",), ("nvd", "euvd"), ("nvd", "cve_list", "euvd", "cisa_kev", "eu_kev", "epss")])
def test_alert_facts_agree_with_the_stored_view(tmp_path, sources):
    """Alerts read only what they show. The result must match the full CVE view."""
    _, _, store, _, _ = seeded(tmp_path, sources=sources)
    ids = {name: f"CVE-2026-100{number}" for number, name in enumerate(
        ("rejected", "sparse", "listed", "nvd_listed", "exploited", "official_only"))}
    empty = {"description": None, "products": (), "ssvc_exploitation": None}
    store.upsert_nvd([
        record(ids["rejected"], status="rejected"), record(ids["sparse"], **empty),
        record(ids["listed"], ssvc_exploitation="poc"),
        record(ids["nvd_listed"], cisa_kev_added="2026-11-01", ssvc_exploitation="none"),
        record(ids["exploited"], **empty),
    ], catalogs=sources)
    store.upsert_cve_list([official(ids["sparse"]), official(ids["official_only"])], catalogs=sources)
    store.replace_kev("eu", {ids["listed"]: KEVFields("2026-11-01"), ids["sparse"]: KEVFields(None)}, catalogs=sources)
    store.upsert_euvd_cve(ids["exploited"], [EUVDUpdate((ids["exploited"],), "EUVD-2026-1", "2026-11-01")],
                          catalogs=sources)
    with store.read() as db:
        facts = dashboard_watch._record_facts(db, ids.values(), sources)
        for name, identifier in ids.items():
            view = store.view(identifier, catalogs=sources, db=db)
            assert facts[identifier] == {
                "status": view.status, "description": view.description, "vendors": view.vendors,
                "products": view.products, "kev": view.cisa_listed or view.eu_listed,
                "active": view.exploitation[0] == "active"}, name
    assert facts[ids["rejected"]]["status"] == "rejected"
    assert facts[ids["exploited"]]["active"] is ("euvd" in sources)
    assert facts[ids["listed"]]["kev"] is ("eu_kev" in sources)
