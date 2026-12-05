"""Regression checks for the coverage view pagination and back link."""

import html
import re
from urllib.parse import parse_qs, urlparse

from test_dashboard import setup  # noqa: F401


def write_inventory(config, rows):
    config.inventory.path.write_text(
        "asset_id,vendor,product,version,client\n" + "\n".join(rows) + "\n",
        encoding="utf-8",
    )


def link_for(text, label):
    match = re.search(r'<a [^>]*href="([^"]+)">' + re.escape(label) + "</a>", text)
    assert match, label
    return html.unescape(match.group(1))


def coverage_asset_ids(text):
    return re.findall(r'href="/asset\?asset_id=([^"]+)"', text)


def test_coverage_view_paginates_filtered_assets(setup):
    config, _, client = setup
    rows = [f"a{index:03d},Acme,Widget,1,Acme" for index in range(149, -1, -1)]
    rows.append("zzz,Beta,Server,2,Beta")
    write_inventory(config, rows)

    url = "/findings?view=coverage&applicability=coverage_unknown&vendor=Acme"
    first = client.get(url)
    assert first.status_code == 200
    assert "Current inventory assets with unresolved coverage" in first.text
    assert "Showing 1–100 of 150 coverage records for current inventory assets." in first.text
    assert "Page 1" in first.text
    assert coverage_asset_ids(first.text) == [f"a{index:03d}" for index in range(100)]
    assert "zzz" not in first.text

    next_url = link_for(first.text, "Next")
    assert parse_qs(urlparse(next_url).query) == {
        "applicability": ["coverage_unknown"],
        "vendor": ["Acme"],
        "view": ["coverage"],
        "page": ["2"],
    }

    second = client.get(next_url)
    assert second.status_code == 200
    assert "Showing 101–150 of 150 coverage records for current inventory assets." in second.text
    assert "Page 2" in second.text
    assert coverage_asset_ids(second.text) == [f"a{index:03d}" for index in range(100, 150)]

    previous_url = link_for(second.text, "Previous")
    assert parse_qs(urlparse(previous_url).query) == {
        "applicability": ["coverage_unknown"],
        "vendor": ["Acme"],
        "view": ["coverage"],
        "page": ["1"],
    }

    clamped = client.get(url + "&page=999")
    assert clamped.status_code == 200
    assert "Showing 101–150 of 150 coverage records for current inventory assets." in clamped.text
    assert "Page 2" in clamped.text
    assert coverage_asset_ids(clamped.text) == [f"a{index:03d}" for index in range(100, 150)]

    for page in ("0", "-1", "abc", "100001"):
        assert client.get(url + "&page=" + page).status_code == 400


def test_coverage_back_link_keeps_filters_and_drops_view_and_page(setup):
    config, _, client = setup
    write_inventory(config, ["a,Acme,Widget,1,", "b,Beta,Server,2,"])

    page = client.get(
        "/findings?view=coverage&applicability=coverage_unknown&vendor=Acme&page=2")
    assert page.status_code == 200
    back_url = link_for(page.text, "Back to findings")
    assert urlparse(back_url).path == "/findings"
    assert parse_qs(urlparse(back_url).query) == {
        "applicability": ["coverage_unknown"],
        "vendor": ["Acme"],
    }

    empty = client.get(
        "/findings?view=coverage&applicability=coverage_unknown&vendor=Absent")
    assert empty.status_code == 200
    assert "No coverage records match these filters" in empty.text
    back_url = link_for(empty.text, "Back to findings")
    assert urlparse(back_url).path == "/findings"
    assert parse_qs(urlparse(back_url).query) == {
        "applicability": ["coverage_unknown"],
        "vendor": ["Absent"],
    }
