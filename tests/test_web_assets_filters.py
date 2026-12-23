"""Filters, summary chips and the by-technology view on the Web assets page."""
import html
import json
import re
from pathlib import Path

import pytest

from cvebeacon import web_assets
from cvebeacon.web_assets import paths
from cvebeacon.web_inventory import web_asset_id

from test_dashboard import setup  # noqa: F401
from test_dashboard_accounts import accounts  # noqa: F401
from test_dashboard_web import save, web  # noqa: F401


def product(host, name, *, versions=(), confidence="high", category="framework", **extra):
    vendor = extra.get("vendor", name.lower())
    return {"asset_id": web_asset_id("Acme", "https", host, 443, "/", vendor, name.lower()),
            "hostname": host, "vendor": vendor, "product": name.lower(), "name": name,
            "category": category, "confidence": confidence, "versions": list(versions),
            "evidence_types": ["header"], **extra}


def seed(web, products):
    config, _, _, client = web
    assert save(client).status_code == 303
    _, output = paths(config, "Acme")
    detail = {"client": "Acme", "products": products, "reviews": []}
    web_assets.replace_bytes(Path(str(output) + ".review.json"), json.dumps(detail).encode("utf-8"))
    return client


def results(client, **query):
    page = client.get("/web-assets/products", query_string={"client": "Acme", **query})
    assert page.status_code == 200, page.text
    return page.text.split('id="detected-products"', 1)[1].split("</main>", 1)[0]


SAMPLE = [
    product("a.example", "Alpha", versions=["1.0"], confidence="high", category="framework"),
    product("b.example", "Alpha", versions=["1.0"], confidence="low", category="framework"),
    product("c.example", "Alpha", versions=["2.0"], confidence="medium", category="framework"),
    product("a.example", "Beta", confidence="medium", category="server"),
    product("b.example", "Gamma", confidence="low", category="js-library"),
    product("b.example", "Delta", versions=["9"], confidence="low", category="js-library"),
]


def names(table):
    return re.findall(r"<strong>([^<]+)</strong>", table)


def test_each_filter_alone_and_combined(web):
    client = seed(web, SAMPLE)
    assert len(names(results(client))) == 6
    assert sorted(names(results(client, conf="high"))) == ["Alpha"]
    assert sorted(names(results(client, conf=["high", "low"]))) == ["Alpha", "Alpha", "Delta", "Gamma"]
    assert sorted(names(results(client, version="with"))) == ["Alpha", "Alpha", "Alpha", "Delta"]
    assert sorted(names(results(client, version="without"))) == ["Beta", "Gamma"]
    assert sorted(names(results(client, inv="review"))) == ["Beta", "Gamma"]
    assert len(names(results(client, inv="ready"))) == 4
    assert names(results(client, inv="monitored")) == []
    assert sorted(names(results(client, category="server"))) == ["Beta"]
    assert sorted(names(results(client, site="b.example"))) == ["Alpha", "Delta", "Gamma"]
    assert sorted(names(results(client, tech="ALP"))) == ["Alpha"] * 3
    assert names(results(client, conf="low", version="with", site="b.example", tech="del")) == ["Delta"]
    assert "Showing 1 of 6 products." in client.get(
        "/web-assets/products", query_string={"client": "Acme", "category": "server"}).text


def test_unknown_and_oversized_parameters_are_ignored_and_escaped(web):
    client = seed(web, SAMPLE)
    assert len(names(results(client, conf="bogus", version="x", inv="y", category="nope", site="nope", view="zzz"))) == 6
    assert len(names(results(client, tech="x" * 81))) == 6
    assert len(names(results(client, tech="a\x01b"))) == 6
    page = client.get("/web-assets/products", query_string={"client": "Acme", "tech": "<script>alert(1)</script>"})
    assert page.status_code == 200
    assert "<script>alert(1)" not in page.text
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in page.text
    assert names(results(client, tech="<script>")) == []
    assert "No products match these filters" in client.get(
        "/web-assets/products", query_string={"client": "Acme", "tech": "zzz"}).text


def test_by_technology_view(web):
    client = seed(web, SAMPLE)
    table = results(client, view="tech")
    assert "6 detections · 4 technologies · 3 sites" in client.get("/web-assets/products?client=Acme&view=tech").text
    assert names(table) == ["Alpha", "Beta", "Delta", "Gamma"]
    assert table.count("<details class=\"product-group web-tech-group\">") == 4
    assert 'class="table-wrap web-tech-table-wrap"' in table
    assert "web-tech-detail" in table
    alpha = table.split("<tr>")[2]
    assert '<td class="num" data-label="Sites">3</td>' in alpha
    assert 'web-version-badge">1.0</span> <span class="muted">x2</span>' in alpha
    assert 'web-version-badge">2.0</span> <span class="muted">x1</span>' in alpha
    assert 'badge-conf-high">High</span>' in alpha
    assert "Sites (3)" in alpha
    beta = table.split("<tr>")[3]
    assert "version not disclosed x1" in beta and "badge-conf-medium" in beta
    assert "Sites (1)" in beta
    assert len(names(results(client, view="tech", conf="low"))) == 3


def test_summary_tiles_active_filters_and_clear(web):
    client = seed(web, SAMPLE)
    page = client.get("/web-assets/products", query_string={"client": "Acme", "conf": "high"})
    text = page.text
    assert "Showing 1 of 6 products." in text
    tiles = dict((label, value) for value, label in re.findall(
        r'<span class="stat-value">([^<]*)</span><span class="stat-label">([^<]*)</span>', text))
    assert tiles == {"Detected products": "6", "Monitored": "0", "Ready to add": "4",
                     "Products needing review": "2", "Third-party services": "0"}
    assert "High confidence" in text and "(1 active)" in text
    combined = client.get("/web-assets/products", query_string={
        "client": "Acme", "conf": ["high", "medium"]}).text
    chip = re.search(r'<a class="filter-chip" href="([^"]+)">High confidence', combined)[1]
    assert "conf=medium" in chip and "conf=high" not in chip
    assert re.search(r'href="/web-assets/products\?client=Acme&amp;view=tech&amp;conf=high"', text)
    assert re.search(r'href="/web-assets/products\?client=Acme&amp;view=category&amp;conf=high"', text)
    assert "Clear all" in text and "1 site group, all collapsed." in text
    clear = re.search(r'<a href="([^"]+)">Clear filters</a>', text)[1].replace("&amp;", "&")
    cleared = client.get(clear)
    assert "Showing 6 of 6 products." in cleared.text
    assert "Clear filters</a></p>" not in cleared.text.split("Showing 6 of 6")[1][:60]
    assert 'name="client" value="Acme"' in text and 'value="Acme"' in cleared.text


def test_product_pages_keep_groups_and_filters(web):
    many = [product(f"h{i % 40}.example", f"Tech{i}", versions=["1"]) for i in range(700)]
    client = seed(web, many)
    for view in ("site", "tech", "category"):
        query = {"client": "Acme", "view": view, "tech": "Tech", "version": "with",
                 "conf": ["high", "medium"], "category": "framework", "inv": "ready", "rep": "not"}
        text = client.get("/web-assets/products", query_string=query).text
        assert "Page 1 of 2" in text
        assert text.count("<strong>Tech") == 500
        link = html.unescape(re.search(r'href="([^"]+)">Next</a>', text)[1])
        assert all(f"{k}={v}" in link for k, v in query.items() if k != "conf")
        assert "conf=high" in link and "conf=medium" in link
        last = client.get(link).text
        assert "Page 2 of 2" in last and last.count("<strong>Tech") == 200
        assert len(set(names(text) + names(last)) & {p["name"] for p in many}) == 700
        back = html.unescape(re.search(r'href="([^"]+)">Previous</a>', last)[1])
        assert names(client.get(back).text) == names(text)
        if view == "category":
            for result in (text, last):
                summary = result.split('class="group-title">framework</span>', 1)[1].split("</summary>", 1)[0]
                assert "700 products</span>" in summary and ">700 ready</span>" in summary
            assert "500 on this page" in text and "200 on this page" in last
    assert "Page 1 of 2" not in client.get(
        "/web-assets/products", query_string={"client": "Acme", "tech": "Tech69"}).text


def test_markup_has_no_inline_code_and_disclosures_are_closed(web):
    client = seed(web, SAMPLE)
    for view in ("site", "tech"):
        text = client.get("/web-assets/products", query_string={"client": "Acme", "view": view}).text
        assert not re.search(r"(?i)\sstyle\s*=", text)
        assert not re.search(r"(?is)<style\b", text)
        assert not re.search(r"(?is)<script\b(?![^>]*\bsrc=)[^>]*>", text)
        assert not re.search(r'<details class="product-group"[^>]*\bopen', text)
        assert not re.search(r'<details class="web-evidence"[^>]*\bopen', text)


def test_explicit_inventory_status_and_older_files(web):
    client = seed(web, [
        product("a.example", "Swiper", versions=["8.4.5"], confidence="low", inventory=False, vendor="file-name"),
        product("a.example", "Widget", versions=["2.0"], inventory=True),
        product("a.example", "Legacy", versions=["3.0"]),
    ])
    table = results(client)
    rows = {name: next(row for row in table.split("</tr>") if f"<strong>{name}</strong>" in row)
            for name in ("Swiper", "Widget", "Legacy")}
    assert "Needs review" in rows["Swiper"] and "Ready to add" not in rows["Swiper"]
    assert 'web-version-badge">8.4.5</span>' in rows["Swiper"]
    assert "Ready to add" in rows["Widget"]
    assert "Ready to add" in rows["Legacy"]
    assert names(results(client, inv="ready")) == ["Legacy", "Widget"]
    assert names(results(client, inv="review")) == ["Swiper"]
    assert "Needs review" in results(client, view="tech", inv="review")


def test_versions_of_one_technology_group_into_a_single_row(web):
    client = seed(web, [
        product("a.example", "Swiper", versions=["8.4.5"], confidence="low", inventory=False),
        product("b.example", "Swiper", versions=["8.4.6"], confidence="low", inventory=False),
    ])
    table = results(client, view="tech")
    assert "2 detections · 1 technology · 2 sites" in client.get("/web-assets/products?client=Acme&view=tech").text
    assert names(table) == ["Swiper"]
    assert 'web-version-badge">8.4.5</span>' in table and 'web-version-badge">8.4.6</span>' in table
    assert '<td class="num" data-label="Sites">2</td>' in table


def test_technology_pages_count_site_rows_and_keep_whole_groups(web, monkeypatch):
    from cvebeacon import dashboard_web

    monkeypatch.setattr(dashboard_web, "_ROW_LIMIT", 4)
    client = seed(web, [product(f"h{i}.example", name, versions=["1"]) for name, count in
                        (("Alpha", 5), ("Beta", 3), ("Gamma", 2), ("Delta", 1)) for i in range(count)])
    page = client.get("/web-assets/products?client=Acme&view=tech&version=with").text
    for number, expected in enumerate((["Alpha"], ["Beta"], ["Gamma", "Delta"]), 1):
        assert f"Page {number} of 3" in page
        assert names(page.split('id="detected-products"', 1)[1]) == expected
        assert "11 detections · 4 technologies · 5 sites" in page
        if number < 3:
            link = html.unescape(re.search(r'href="([^"]+)">Next</a>', page)[1])
            assert "view=tech" in link and "version=with" in link
            page = client.get(link).text
