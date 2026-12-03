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
