"""Regression checks for the Findings page review fixes."""

import html
import re
from urllib.parse import parse_qs, urlparse

from cvebeacon.models import (
    Applicability as A,
    Asset,
    Finding,
    QueryResult,
    Vulnerability,
)
from cvebeacon.state import StateStore

from test_dashboard import setup  # noqa: F401
from test_dashboard_accounts import accounts, login  # noqa: F401


def write_inventory(config, rows):
    config.inventory.path.write_text(
        "asset_id,vendor,product,version,client\n" + "\n".join(rows) + "\n",
        encoding="utf-8",
    )


def observation(asset, cve, applicability=A.AFFECTED, **values):
    vulnerability = Vulnerability(
        cve,
        summary=values.pop("summary", f"{cve} summary"),
        cvss_score=values.pop("cvss_score", 5.0),
        **values,
    )
    finding = Finding(
        asset, vulnerability, applicability, "high", f"{cve} reason"
    )
    return QueryResult(asset, (finding,), ())


def add_finding(store, asset, cve, applicability=A.AFFECTED, **values):
    store.record_scan([observation(asset, cve, applicability, **values)])


def link_for(text, label):
    match = re.search(r'<a href="([^"]+)">' + re.escape(label) + "</a>", text)
    assert match, label
    return html.unescape(match.group(1))


def test_coverage_callout_lists_unscanned_assets_and_keeps_filters(setup):
    config, store, client = setup
    write_inventory(config, ["a,Acme,Widget,1,", "b,Beta,Server,2,"])
    add_finding(store, Asset("b", "Beta", "Server", "2"), "CVE-2026-9999")

    page = client.get("/findings")
    assert "1 asset has unresolved coverage." in page.text
    target = link_for(page.text, "Review 1 asset with unknown coverage")
    query = parse_qs(urlparse(target).query)
    assert query == {
        "coverage": ["coverage_unknown"],
        "view": ["coverage"],
    }

    filtered_url = link_for(client.get("/findings?vendor=Acme").text,
                            "Review 1 asset with unknown coverage")
    query = parse_qs(urlparse(filtered_url).query)
    assert query["vendor"] == ["Acme"]
    assert query["coverage"] == ["coverage_unknown"]
    assert query["view"] == ["coverage"]

    page = client.get(filtered_url)
    assert page.status_code == 200
    assert "/asset?asset_id=a" in page.text
    assert "Version 1" in page.text
    assert "No scan observation for this inventory identity/version" in page.text
    assert "/asset?asset_id=b" not in page.text
    assert "Beta" not in page.text

    empty = client.get("/findings?view=coverage&applicability=coverage_unknown&asset=absent")
    assert empty.status_code == 200
    assert "No coverage records match these filters" in empty.text

    assert client.get("/findings?view=bogus").status_code == 400


def finding_section(text, asset_id):
    marker = f"/asset?asset_id={asset_id}"
    matches = [part.split("</section>", 1)[0]
               for part in text.split('<section class="finding-asset"')[1:]
               if marker in part]
    assert len(matches) == 1
    return matches[0]


def finding_rows(section):
    return [part.split("</tr>", 1)[0]
            for part in section.split('<tr class="finding-row"')[1:]]


def test_mixed_observations_keep_current_header_and_per_row_history(setup):
    config, store, client = setup
    write_inventory(config, ["a,Acme,Widget,1,", "b,Acme,Widget,1,"])
    add_finding(store, Asset("a", "Acme", "Widget", "1"), "CVE-2026-1002")
    add_finding(store, Asset("b", "Acme", "Widget", "1"), "CVE-2026-0000")
    write_inventory(config, ["a,Acme,Widget,2,", "b,Acme,Widget,2,"])
    store.record_scan([
        observation(Asset("a", "Acme", "Widget", "2"), "CVE-2026-1001"),
        observation(Asset("b", "Acme", "Widget", "2"), "CVE-2026-0009"),
    ])

    text = client.get("/findings").text
    for asset_id, old_cve, current_cve in (
            ("a", "CVE-2026-1002", "CVE-2026-1001"),
            ("b", "CVE-2026-0000", "CVE-2026-0009")):
        section = finding_section(text, asset_id)
        header = section.split("</header>", 1)[0]
        assert "Version 2" in header
        assert "Version 1" not in header
        rows = finding_rows(section)
        assert len(rows) == 2
        old = next(row for row in rows if old_cve in row)
        current = next(row for row in rows if current_cve in row)
        assert "Version 1" in old and "Historical observation" in old
        assert "Version 2" in current and "Historical observation" not in current
        first, second = sorted((old_cve, current_cve))
        assert section.index(first) < section.index(second)

    detail = client.get("/asset?asset_id=a").text
    rows = [part.split("</tr>", 1)[0]
            for part in detail.split('<tr class="finding-row"')[1:]]
    old = next(row for row in rows if "CVE-2026-1002" in row)
    current = next(row for row in rows if "CVE-2026-1001" in row)
    assert "Version 1" in old and "Historical observation" in old
    assert "Version 2" in current and "Historical observation" not in current


def stat_value(client, text, label):
    match = re.search(
        r'<(?:a class="stat[^"]*" href="([^"]+)"|div class="stat[^"]*")><span class="stat-value">(\d+)</span>'
        r'<span class="stat-label">' + re.escape(label) + "</span>",
        text,
    )
    assert match, label
    href, count = match.groups()
    if int(count):
        assert href
        destination = client.get(html.unescape(href))
        assert destination.status_code == 200
        assert f"of {count} matching finding" in destination.text
    return count


def test_summary_tiles_count_only_rows_that_pass_active_filters(setup):
    config, store, client = setup
    write_inventory(config, ["a,Acme,Widget,1,", "b,Acme,Gadget,1,"])
    add_finding(store, Asset("a", "Acme", "Widget", "1"), "CVE-2026-0001",
                cisa_kev=False)
    add_finding(store, Asset("b", "Acme", "Gadget", "1"), "CVE-2026-0002",
                applicability=A.NOT_AFFECTED, cisa_kev=True)

    text = client.get("/findings?applicability=not_affected&cisa=no").text
    assert "0 matching findings in 0 assets" in text
    assert stat_value(client, text, "Affected findings") == "0"
    assert stat_value(client, text, "CISA KEV findings") == "0"
    assert link_for(text, "Switch to Affected") == "/findings?applicability=affected"
    assert link_for(text, "Switch to CISA KEV") == "/findings?cisa=yes"


def test_empty_client_group_uses_the_no_client_label(setup):
    config, store, client = setup
    write_inventory(config, ["u,Acme,Widget,1,", "n,Acme,Widget,2,No client"])
    add_finding(store, Asset("u", "Acme", "Widget", "1"), "CVE-2026-0001")
    add_finding(store, Asset("n", "Acme", "Widget", "2", client="No client"),
                "CVE-2026-0002")

    text = client.get("/findings").text
    assert text.count('<details class="product-group finding-group" open>') == 2
    assert text.count('<span class="group-title">No client</span>') == 2
    assert "Unassigned" not in text


def test_findings_result_counts_distinct_assets_across_clients(setup):
    config, store, client = setup
    write_inventory(config, ["x,Acme,Widget,1,Beta"])
    add_finding(store, Asset("x", "Acme", "Widget", "1", client="Acme"),
                "CVE-2026-0001")
    add_finding(store, Asset("x", "Acme", "Widget", "1", client="Beta"),
                "CVE-2026-0002")

    text = client.get("/findings").text
    assert "2 matching findings in 1 asset" in text
    assert text.count('<span class="group-title">') == 1
    assert '<span class="group-title">Beta</span>' in text
    assert text.count("Scanned for Acme") == 1


def test_findings_paginate_server_side_with_full_totals(setup):
    config, store, client = setup
    inventory = []
    results = []
    for index in range(150):
        asset_id = f"a{index:03d}"
        inventory.append(f"{asset_id},Acme,Widget,1.0,Acme")
        asset = Asset(asset_id, "Acme", "Widget", "1.0", client="Acme")
        vulnerability = Vulnerability(f"CVE-2026-{index:04d}", cvss_score=5.0)
        finding = Finding(asset, vulnerability, A.AFFECTED, "high", "reason")
        results.append(QueryResult(asset, (finding,), ()))
    write_inventory(config, inventory)
    store.record_scan(results)

    first = client.get("/findings").text
    assert first.count('<tr class="finding-row"') == 100
    assert first.count('<tr class="finding-detail-row"') == 100
    assert "Showing 1–100 of 150 matching findings in 150 assets" in first
    assert stat_value(client, first, "Affected findings") == "150"
    assert 'href="/findings?page=2"' in first
    assert "a000" in first and "a099" in first and "a149" not in first

    second = client.get("/findings?page=2").text
    assert second.count('<tr class="finding-row"') == 50
    assert "Showing 101–150 of 150 matching findings in 150 assets" in second
    assert stat_value(client, second, "Affected findings") == "150"
    assert 'href="/findings?page=1"' in second
    assert "a149" in second and "a000" not in second

    filtered = client.get("/findings?severity=medium&page=2").text
    assert 'href="/findings?severity=medium&amp;page=1"' in filtered

    for page in ("0", "-1", "abc", "100001"):
        assert client.get("/findings?page=" + page).status_code == 400
    clamped = client.get("/findings?page=999")
    assert clamped.status_code == 200
    assert "Page 2" in clamped.text
    assert clamped.text.count('<tr class="finding-row"') == 50


def test_findings_asset_sections_collapse_and_show_last_observed_once(setup):
    config, store, client = setup
    write_inventory(config, ["a,Acme,Widget,1,Acme", "b,Beta,Server,2,Beta"])
    add_finding(store, Asset("a", "Acme", "Widget", "1", client="Acme"),
                "CVE-2026-0001")
    add_finding(store, Asset("b", "Beta", "Server", "2", client="Beta"),
                "CVE-2026-0002")

    text = client.get("/findings").text
    assert text.count('<details class="finding-asset-collapse" open>') == 2
    assert text.count(">Findings (1)</summary>") == 2
    assert text.count('<summary aria-label="Findings (1) for ') == 2
    assert text.count(">Last observed</th>") == 2
    rows = [part.split("</tr>", 1)[0]
            for part in text.split('<tr class="finding-row"')[1:]]
    assert len(rows) == 2
    assert all(">Last observed " not in row for row in rows)


def test_filtered_counts_do_not_link_to_replacement_filters(setup):
    config, store, client = setup
    write_inventory(config, ["a,Acme,Widget,1,", "b,Acme,Gadget,1,", "c,Acme,Server,1,"])
    add_finding(store, Asset("a", "Acme", "Widget", "1"), "CVE-2026-0001", cisa_kev=False)
    add_finding(store, Asset("b", "Acme", "Gadget", "1"), "CVE-2026-0002",
                applicability=A.NEEDS_REVIEW, cisa_kev=True)
    add_finding(store, Asset("c", "Acme", "Server", "1"), "CVE-2026-0003",
                applicability=A.NEEDS_REVIEW, cisa_kev=True)
    text = client.get("/findings?applicability=affected&cisa=no").text
    assert "Findings matching all active filters" in text
    assert 'href="/findings?applicability=needs_review&amp;cisa=no"><span class="stat-value">' not in text
    assert 'href="/findings?applicability=affected&amp;cisa=yes"><span class="stat-value">' not in text
    assert '>Switch to Needs review</a>' in text
    assert '>Switch to CISA KEV</a>' in text
    filtered = client.get("/findings?applicability=affected").text
    assert stat_value(client, filtered, "Affected findings") == "1"
    switch = re.search(r'href="([^"]+)">Switch to Needs review</a>', filtered)
    switched = client.get(html.unescape(switch[1]))
    assert "of 2 matching findings" in switched.text and "CVE-2026-0002" in switched.text
    assert "CVE-2026-0001" not in switched.text


def test_switch_replaces_the_list_and_keeps_other_filters(accounts):
    config, _, _, client = accounts
    store = StateStore(config.database_path)
    login(client, "admin")
    write_inventory(config, ["a,Acme,Widget,1,", "b,Acme,Gadget,1,"])
    add_finding(store, Asset("a", "Acme", "Widget", "1"), "CVE-2026-0001", cisa_kev=False)
    add_finding(store, Asset("b", "Acme", "Gadget", "1"), "CVE-2026-0002",
                applicability=A.NEEDS_REVIEW, cisa_kev=True)
    page = client.get("/findings?vendor=Acme&work=open&applicability=affected").text
    for label, key, value, cve in (("CISA KEV", "cisa", "yes", "CVE-2026-0002"),
                                   ("Affected", "applicability", "affected", "CVE-2026-0001")):
        target = link_for(page, "Switch to " + label)
        assert parse_qs(urlparse(target).query) == {"vendor": ["Acme"], "work": ["open"], key: [value]}
        page = client.get(target).text
        assert cve in page and "of 1 matching finding" in page


def test_zero_count_switches_omit_already_selected_filters(setup):
    _, _, client = setup
    page = client.get("/findings?q=absent&applicability=affected&cisa=yes").text
    for label in ("Affected findings", "CISA KEV findings"):
        assert stat_value(client, page, label) == "0"
        assert f">Switch to {label.removesuffix(' findings')}</a>" not in page
    assert "Recorded as affected" not in page and 'for="f-cisa">CISA KEV</label>' in page
    assert '>Switch to Needs review</a>' in page


def test_coverage_precedes_results_once_and_evidence_names_both_identifiers(setup):
    config, store, client = setup
    write_inventory(config, ["a,Acme,Widget,1,", "b,Acme,Gadget,1,"])
    add_finding(store, Asset("b", "Acme", "Gadget", "1"), "CVE-2026-0099")
    page = client.get("/findings").text
    link = "Review 1 asset with unknown coverage"
    assert page.count(link) == 1
    assert page.index(link) < page.index("Latest known findings")
    assert 'aria-label="Evidence and assessment for b · CVE-2026-0099"' in page
    assert 'aria-label="Findings (1) for b"' in page


def test_unknown_coverage_before_first_scan(setup):
    config, _, client = setup
    write_inventory(config, ["a,Acme,Widget,1,", "b,Beta,Server,2,"])
    text = client.get("/findings").text
    # Also true for assets that earlier scans checked fully.
    assert "The latest scan could not fully check them, or they have not been scanned yet." in text
