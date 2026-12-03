"""Regression checks for the Findings page review fixes."""

from dataclasses import replace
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

from test_dashboard import setup  # noqa: F401


def write_inventory(config, rows):
    config.inventory.path.write_text(
        "asset_id,vendor,product,version,client\n" + "\n".join(rows) + "\n",
        encoding="utf-8",
    )


def add_finding(store, asset, cve, applicability=A.AFFECTED, **values):
    vulnerability = Vulnerability(
        cve,
        summary=values.pop("summary", f"{cve} summary"),
        cvss_score=values.pop("cvss_score", 5.0),
        **values,
    )
    finding = Finding(
        asset, vulnerability, applicability, "high", f"{cve} reason"
    )
    store.record_scan([QueryResult(asset, (finding,), ())])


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
        "applicability": ["coverage_unknown"],
        "view": ["coverage"],
    }

    filtered_url = link_for(client.get("/findings?vendor=Acme").text,
                            "Review 1 asset with unknown coverage")
    query = parse_qs(urlparse(filtered_url).query)
    assert query["vendor"] == ["Acme"]
    assert query["applicability"] == ["coverage_unknown"]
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
    add_finding(store, Asset("a", "Acme", "Widget", "2"), "CVE-2026-1001")
    add_finding(store, Asset("b", "Acme", "Widget", "2"), "CVE-2026-0009")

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


def stat_value(text, label):
    match = re.search(
        r'<a class="stat[^"]*" href="[^"]*"><span class="stat-value">(\d+)</span>'
        r'<span class="stat-label">' + re.escape(label) + "</span>",
        text,
    )
    assert match, label
    return match.group(1)


def test_summary_tiles_count_only_rows_that_pass_active_filters(setup):
    config, store, client = setup
    write_inventory(config, ["a,Acme,Widget,1,", "b,Acme,Gadget,1,"])
    add_finding(store, Asset("a", "Acme", "Widget", "1"), "CVE-2026-0001",
                cisa_kev=False)
    add_finding(store, Asset("b", "Acme", "Gadget", "1"), "CVE-2026-0002",
                applicability=A.NOT_AFFECTED, cisa_kev=True)

    text = client.get("/findings?applicability=not_affected&cisa=no").text
    assert "0 matching findings in 0 assets" in text
    assert stat_value(text, "Affected") == "0"
    assert stat_value(text, "KEV") == "0"
    assert 'href="/findings?applicability=affected&amp;cisa=no"' in text
    assert 'href="/findings?applicability=not_affected&amp;cisa=yes"' in text


def test_unassigned_group_is_distinct_from_a_client_named_no_client(setup):
    config, store, client = setup
    write_inventory(config, ["u,Acme,Widget,1,", "n,Acme,Widget,2,No client"])
    add_finding(store, Asset("u", "Acme", "Widget", "1"), "CVE-2026-0001")
    add_finding(store, Asset("n", "Acme", "Widget", "2", client="No client"),
                "CVE-2026-0002")

    text = client.get("/findings").text
    assert text.count('<details class="product-group finding-group" open>') == 2
    assert '<span class="group-title">Unassigned</span>' in text
    assert '<span class="group-title">No client</span>' in text


def test_findings_result_counts_distinct_assets_across_clients(setup):
    config, store, client = setup
    write_inventory(config, ["x,Acme,Widget,1,Beta"])
    add_finding(store, Asset("x", "Acme", "Widget", "1", client="Acme"),
                "CVE-2026-0001")
    add_finding(store, Asset("x", "Acme", "Widget", "1", client="Beta"),
                "CVE-2026-0002")

    text = client.get("/findings").text
    assert "2 matching findings in 1 asset" in text
    assert text.count('<span class="group-title">') == 2
