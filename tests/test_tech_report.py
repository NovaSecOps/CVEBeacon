"""Client technology exposure reports use saved inventory and local state."""

from contextlib import closing
import csv
from dataclasses import replace
from datetime import date, datetime, timedelta, timezone
from html import unescape
from io import BytesIO, StringIO
import json
from pathlib import Path
import re
import sqlite3
from types import SimpleNamespace
from urllib.parse import parse_qs, urlsplit

from openpyxl import load_workbook
import pytest
from werkzeug.datastructures import MultiDict

from cvebeacon import inventory_journal, tech_report, web_assets
from cvebeacon.dashboard import create_app
from cvebeacon.managed_inventory import client_key as managed_client_key, encode_records
from cvebeacon.models import Applicability, Asset, Finding, QueryResult, Vulnerability
from cvebeacon.optional_sources import CVEDB_ONLY_REASON
from cvebeacon.private_storage import private_directory
from cvebeacon.state import StateStore
from cvebeacon.watch.store import WatchStore
from cvebeacon.watch.users import BOOTSTRAP, UserStore

from test_dashboard_accounts import PASSWORD, login
from test_web_assets_inventory import PRODUCTS, blank, save_snapshot, snapshot_system_id, snapshots_on, write_managed
from test_web_inventory import snapshot
from watch_support import write_config

PAGE = "/web-assets/report"
EXPORT = PAGE + "/export"
CLIENT = "Ácme / Q2"
TODAY = datetime.now(timezone.utc).date()


@pytest.fixture(autouse=True)
def frozen_utc_today(monkeypatch):
    """Keep saved findings and the report clock on the collected date."""
    moment = datetime.combine(TODAY, datetime.max.time(), tzinfo=timezone.utc)

    class Clock(datetime):
        @classmethod
        def now(cls, tz=None):
            return moment.astimezone(tz) if tz else moment.replace(tzinfo=None)

    monkeypatch.setattr(tech_report, "datetime", Clock)


def day(days=0):
    return (TODAY - timedelta(days=days)).isoformat()


def id_for(number):
    return f"CVE-2024-{number:04}"


def save_review(config, products, client=CLIENT):
    allowlist, snapshot = web_assets.paths(config, client)
    web_assets.replace_bytes(allowlist, json.dumps({"client": client, "assets": []}).encode("utf-8"))
    review = {"client": client, "products": products, "reviews": []}
    web_assets.replace_bytes(Path(str(snapshot) + ".review.json"), json.dumps(review).encode("utf-8"))


def write_finding(db, number, *, asset_id="w-nginx-m", client=CLIENT, published=10, site="",
                  modified=40, first_seen=40, version="1.25.3", product="nginx", applicability=Applicability.AFFECTED, **vuln):
    asset = Asset(asset_id, vendor="nginx", product=product, version=version, client=client, system_id=site)
    vulnerability = Vulnerability(cve_id=id_for(number), published=None if published is None else day(published),
                                  modified=day(modified), **vuln)
    finding = Finding(asset, vulnerability, applicability, "high", "Saved finding")
    db.execute("INSERT INTO current_findings VALUES (?,?,?,?,?,?)",
               (asset_id, vulnerability.primary_id, day(first_seen) + "T23:59:59Z",
                day() + "T00:00:00Z", "", json.dumps(finding.to_dict())))


def observed_inventory(config, assets, client=CLIENT):
    write_managed(config, assets, client)
    StateStore(config.database_path).record_scan([QueryResult(asset, (), ()) for asset in assets])


@pytest.fixture
def seeded(tmp_path):
    config = write_config(tmp_path, inventory=False)
    products = [dict(p) for p in PRODUCTS]
    products[0]["name"] = "=nginx"
    products[0]["versions"] = ["+1.25.3"]
    products += [dict(products[0], asset_id="w-other", hostname="c.example"),
                 dict(products[0], asset_id="w-extra-path", versions=["1.25.4"]),
                 dict(products[2], asset_id="w-service", category="analytics",
                      categories=["analytics"], name="Analytics", product="analytics")]
    save_review(config, products)
    observed_inventory(config, [
        Asset("w-nginx-m", vendor="nginx", product="nginx", version="+1.25.3", system_id="a.example", client=CLIENT),
        Asset("w-extra-path-m", vendor="nginx", product="nginx", version="1.25.4", system_id="a.example", client=CLIENT),
        Asset(f"web-{'0' * 32}-m", vendor="nginx", product="nginx", version="+1.25.3",
              system_id="archived.example", client=CLIENT),
    ], CLIENT)
    state = StateStore(config.database_path)
    with state.transaction() as db:
        write_finding(db, 1, version="+1.25.3", site="a.example", cvss_score=9.8, epss_score=0.72, cisa_kev=True, fixed_versions=("1.26",))
        write_finding(db, 2, site="a.example", published=29, version="+1.25.3", cvss_score=7.5, epss_score=0.91, eu_kev=True, first_seen=2)
        write_finding(db, 3, site="a.example", published=0, version="+1.25.3", cvss_score=2.3, epss_score=0.15, modified=1)
        write_finding(db, 4, site="a.example", version="+1.25.3", published=40, modified=0, first_seen=0)
        write_finding(db, 5, site="a.example", version="+1.25.3", published=None, modified=40)
        write_finding(db, 6, site="a.example", applicability=Applicability.NOT_AFFECTED, version="+1.25.3", cvss_score=10)
        write_finding(db, 7, site="a.example", version="+1.25.3", cvss_score=10)
        db.execute("INSERT INTO advisory_aliases VALUES (?,?,?)", ("w-nginx-m", id_for(7), id_for(1)))
        write_finding(db, 8, site="a.example", client="Different Client", cvss_score=10)
        write_finding(db, 9, site="a.example", asset_id="unrelated", cvss_score=10)
        write_finding(db, 10, site="a.example", asset_id=f"web-{'0' * 32}-m", cvss_score=10)
        write_finding(db, 1, site="a.example", asset_id="w-extra-path-m", version="1.25.4", cvss_score=9.2, first_seen=35)
    app = create_app(config)
    try:
        yield config, app.test_client()
    finally:
        app.extensions["dashboard_jobs"].shutdown()


@pytest.fixture
def watch_views(seeded, monkeypatch):
    config, _ = seeded
    WatchStore(config.watch.database).initialize()
    views = {
        id_for(1): SimpleNamespace(ssvc_exploitation="active", ssvc_source="CISA ADP", euvd_exploited_since=None),
        id_for(2): SimpleNamespace(ssvc_exploitation="none", ssvc_source="SSVC", euvd_exploited_since=day()),
        id_for(3): SimpleNamespace(ssvc_exploitation="poc", ssvc_source=None, euvd_exploited_since=None),
        id_for(4): SimpleNamespace(ssvc_exploitation="none", ssvc_source=None, euvd_exploited_since=None),
    }
    monkeypatch.setattr(WatchStore, "_view", lambda self, db, identifier, catalogs: views.get(identifier))


def page(seeded, **query):
    response = seeded[1].get(PAGE, query_string={"client": CLIENT, **query})
    assert response.status_code == 200, response.text
    return response


def export(seeded, kind="json", **query):
    response = seeded[1].get(EXPORT, query_string={"client": CLIENT, "format": kind, **query})
    assert response.status_code == 200, response.text
    return response


def technology(report, site="a.example"):
    return next(row for row in report["technologies"] if row["technology"] == "=nginx" and row["site"] == site)


def cve_ids(response):
    return {cve["cve_id"] for cve in technology(response.json)["cves"]}


def test_unknown_client_has_an_empty_report(tmp_path):
    app = create_app(write_config(tmp_path, inventory=False))
    try:
        client = app.test_client()
        chooser = client.get(PAGE)
        assert chooser.status_code == 200
        assert "Choose a client" in chooser.text
        assert 'action="/web-assets/report"' in chooser.text
        assert "Export XLSX" not in chooser.text
        response = client.get(PAGE, query_string={"client": "Unknown"})
        assert response.status_code == 200
        assert "No saved detections" in response.text
        assert client.get(EXPORT, query_string={"client": "Unknown", "format": "bin"}).status_code == 400
    finally:
        app.extensions["dashboard_jobs"].shutdown()


def test_windows(seeded):
    assert cve_ids(export(seeded)) == {id_for(i) for i in (1, 2, 3)}
    assert cve_ids(export(seeded, window="days", days="11")) == {id_for(1), id_for(3)}
    assert cve_ids(export(seeded, window="days", days="1")) == {id_for(3)}
    assert cve_ids(export(seeded, window="range", **{"from": day(29), "to": day(10)})) == {id_for(1), id_for(2)}
    assert cve_ids(export(seeded, field="first_seen")) == {id_for(2), id_for(4)}
    assert cve_ids(export(seeded, field="modified")) == {id_for(3), id_for(4)}
    assert cve_ids(export(seeded, window="all")) == {id_for(i) for i in range(1, 6)}
    for n in (7, 30, 60, 90):
        window = export(seeded, window=str(n)).json["window"]
        assert window == {"kind": str(n), "field": "published", "from": day(n - 1), "to": day()}


def test_window_uses_utc_days_and_maximum_inclusive_span():
    today = date(2026, 1, 1)
    assert tech_report._timestamp("2026-01-02T00:30:00+01:00").startswith("2026-01-01T")
    window, invalid = tech_report.read_window(MultiDict({"window": "days", "days": "3650"}), today)
    assert not invalid and (window.end - window.start).days == 3649
    query = {"window": "range", "from": window.start.isoformat(), "to": window.end.isoformat()}
    assert not tech_report.read_window(MultiDict(query), today)[1]
    query["from"] = (window.start - timedelta(days=1)).isoformat()
    assert tech_report.read_window(MultiDict(query), today)[1]


@pytest.mark.parametrize("query", [
    {"window": "days", "days": "0"},
    {"window": "days", "days": "99999"},
    {"window": "days", "days": "1" * 4000},
    {"window": "range", "from": day(), "to": day(1)},
    {"window": "range", "from": "2024-02-30", "to": day()},
    {"window": "range", "from": day(), "to": day(-1)},
    {"window": "<script>invalid()</script>"},
    {"window": "range", "from": "<script>invalid()</script>", "to": day()},
    {"field": "first_seen" * 50},
    {"field": ["first_seen", "modified"]},
])
def test_invalid_window_resets_safely(seeded, query):
    response = page(seeded, **query)
    assert "Invalid time window. Showing the last 30 days by CVE published date." in response.text
    assert '<option value="30" selected>' in response.text
    assert '<option value="published" selected>' in response.text
    assert "invalid()" not in response.text
    assert cve_ids(export(seeded, **query)) == {id_for(i) for i in (1, 2, 3)}


@pytest.mark.parametrize(("query", "kind", "field", "span"), [
    ({}, "30", "published", 30),
    ({"window": "7"}, "7", "published", 7),
    ({"window": "days", "days": "11", "field": "first_seen"}, "days", "first_seen", 11),
])
def test_relative_exports_keep_the_page_window_across_utc_midnight(seeded, monkeypatch, query, kind, field, span):
    current = datetime.combine(TODAY, datetime.max.time(), tzinfo=timezone.utc)

    class Clock(datetime):
        @classmethod
        def now(cls, tz):
            return current.astimezone(tz)

    monkeypatch.setattr(tech_report, "datetime", Clock)
    rendered = page(seeded, **query).text
    assert f"{day(span - 1)} to {day()} UTC" in rendered
    current += timedelta(microseconds=1)
    window = {"kind": kind, "field": field, "from": day(span - 1), "to": day()}
    for fmt in ("json", "xlsx", "csv"):
        href = re.search(r'href="([^"]+/export\?[^"]+)"[^>]*>Export ' + fmt.upper(), rendered)[1]
        response = seeded[1].get(unescape(href))
        assert response.status_code == 200
        if fmt == "json":
            assert response.json["window"] == window
        elif fmt == "csv":
            assert json.loads(response.headers["X-CVEBeacon-Report-Window"]) == window
        else:
            book = load_workbook(BytesIO(response.data))
            try:
                sheet = book["Technologies"]
                assert sheet["B2"].value == f"{day(span - 1)} to {day()} UTC · {tech_report.FIELDS[field]}"
                assert sheet["B3"].value == kind
            finally:
                book.close()
        assert f"-{day(span - 1)}-{day()}.{fmt}" in response.headers["Content-Disposition"]


def test_relative_window_anchor_validation():
    today = date(2026, 1, 1)
    valid_end = today - timedelta(days=3650)
    window, invalid = tech_report.read_window(MultiDict({"window": "7", "end": valid_end.isoformat()}), today)
    assert not invalid and window.end == valid_end and (window.end - window.start).days == 6
    for value in ([(valid_end - timedelta(days=1)).isoformat()], ["2026-01-02"], ["2025-02-30"],
                  ["2026-01-01 "], ["2026-01-01", "2026-01-01"]):
        args = MultiDict({"window": "7", "end": value})
        assert tech_report.read_window(args, today)[1]


@pytest.mark.parametrize("route", [PAGE, EXPORT])
@pytest.mark.parametrize("query", [
    {"conf": ["high"] * 4},
    {"conf": "h" * 1024},
    {"conf": ["high", " LOW "]},
    {"filters": ["1", "1"]},
    {"filters": ["1", "0"]},
    {"filters": "0"},
    {"filters": "1 "},
    {"filters": "1" * 1024},
    {"client": CLIENT + " " * 256},
])
def test_malformed_report_filters_are_rejected(seeded, route, query):
    response = seeded[1].get(route, query_string={"client": CLIENT, "format": "json", **query})
    assert response.status_code == 400


def test_report_query_size_and_raw_format_length(seeded):
    for route in (PAGE, EXPORT):
        response = seeded[1].get(route, query_string={"client": CLIENT, "format": "json", "extra": "x" * 8192})
        assert response.status_code == 414
        assert "Report query string exceeds 8 KiB." in response.text
    assert seeded[1].get(EXPORT, query_string={"client": CLIENT, "format": "json "}).status_code == 400


def test_confidence_filters_deduplicate_valid_choices(seeded):
    result = export(seeded, conf=["medium", "high", "medium"]).json
    assert result["filters"]["conf"] == ["high", "medium"]


def test_correlation_and_status(seeded):
    report = export(seeded).json
    row = technology(report)
    assert row["status"] == "monitored"
    assert row["asset_ids"] == ["w-extra-path", "w-nginx"]
    assert row["versions"] == ["+1.25.3", "1.25.4"]
    assert row["window_count"] == 3 and row["current_count"] == 5
    assert row["severity"] == "critical" and row["max_cvss"] == 9.8
    assert row["cisa_kev"] and row["eu_kev"] and row["max_epss"] == 0.91
    assert row["newest_published"].startswith(day())
    assert row["first_found"].startswith(day(40))
    assert all(cve["exploitation"] == "unknown" for cve in row["cves"])
    other = technology(report, "c.example")
    assert other["status"] == "ready" and other["cves"] == [] and other["current_count"] is None
    rendered = page(seeded).text
    assert "5 detections are not covered by CVE scans" in rendered
    assert "CVEs (3)" in rendered and "91.00%" in rendered and "Fixed versions" in rendered
    assert f'/watch/cve/{id_for(1)}' in rendered
    assert re.search(r'stat-value">1</span><span class="stat-label">Critical', rendered)
    assert "High · 1" in rendered


@pytest.mark.parametrize("saved_client", ["", "Other Client", "ＡＣＭＥ"])
def test_findings_require_the_saved_web_client_key(seeded, saved_client):
    config, client = seeded
    save_review(config, [PRODUCTS[0]], "ACME")
    observed_inventory(config, [Asset("w-nginx-m", vendor="nginx", product="nginx",
                                      version="1.25.3", client="ACME")], "ACME")
    with StateStore(config.database_path).transaction() as db:
        write_finding(db, 20, client=saved_client)
        write_finding(db, 21, client="acme")
    row = export((config, client), client="ACME").json["technologies"][0]
    assert row["covered_ids"] == ["w-nginx-m"]
    assert {cve["cve_id"] for cve in row["cves"]} == {id_for(21)}


def test_managed_inventory_owner_must_match_the_web_client_key(seeded):
    config, client = seeded
    save_review(config, [PRODUCTS[0]], "ACME")
    write_managed(config, [Asset("w-nginx-m", vendor="nginx", product="nginx",
                                 version="1.25.3", client="ＡＣＭＥ")], "ACME")
    with StateStore(config.database_path).transaction() as db:
        write_finding(db, 20, client="ACME")
    result = export((config, client), client="ACME").json
    assert result["technologies"][0]["covered_ids"] == []
    assert result["technologies"][0]["cves"] == []
    assert any("managed inventory could not be read" in notice for notice in result["notices"])


def test_managed_identity_matches_require_the_detection_site(seeded):
    config, _ = seeded
    product = PRODUCTS[0]
    save_review(config, [product, dict(product, asset_id="w-second-nginx", hostname="b.example"),
                         {key: value for key, value in dict(product, asset_id="w-unknown").items()
                          if key != "hostname"}])
    observed_inventory(config, [
        Asset(asset_id, vendor="nginx", product="nginx", version="1.25.3", system_id=site, client=CLIENT)
        for asset_id, site in (("w-nginx-m", "different.example"), ("imported-widget", "a.example"),
                               ("other-site", "c.example"), ("unknown-site", ""))
    ], CLIENT)
    with StateStore(config.database_path).transaction() as db:
        for number, asset_id in enumerate(("imported-widget", "other-site", "unknown-site"), start=20):
            write_finding(db, number, asset_id=asset_id, site={"imported-widget": "a.example",
                                                               "other-site": "c.example"}.get(asset_id, ""))
    rows = {row["site"]: row for row in export(seeded).json["technologies"]}
    assert rows["a.example"]["covered_ids"] == ["imported-widget", "unknown-site"]
    assert {cve["cve_id"] for cve in rows["a.example"]["cves"]} == {id_for(20), id_for(22)}
    assert rows["b.example"]["covered_ids"] == rows["Site not recorded"]["covered_ids"] == ["unknown-site"]


@pytest.mark.parametrize("snapshot_id", ["w-nginx", "w-lodash", "foreign", None])
def test_snapshot_coverage_requires_a_saved_snapshot_row(seeded, snapshot_id):
    config, _ = seeded
    asset = Asset("w-nginx", "nginx", "nginx", "1.25.3", client=CLIENT, system_id=snapshot_system_id(CLIENT, "a.example"))
    write_managed(config, [replace(asset, asset_id="unrelated", product="other")], CLIENT)
    StateStore(config.database_path).record_scan([QueryResult(asset, (), ())])
    with StateStore(config.database_path).transaction() as db:
        write_finding(db, 19, asset_id="w-nginx", site=asset.system_id, cvss_score=6)
    config.config_path.write_text("[inventory]\nweb_snapshots = true\n\n"
                                  + config.config_path.read_text(encoding="utf-8"),
                                  encoding="utf-8", newline="\n")
    if snapshot_id == "foreign":
        _, output = web_assets.paths(config, CLIENT)
        snapshot(output.parent, name=output.stem, asset_id="w-nginx", client="Other Client")
    elif snapshot_id:
        save_snapshot(config, snapshot_id, client=CLIENT)
    products = [dict(product) for product in PRODUCTS]
    if snapshot_id == "w-nginx":
        for product in products:
            product.pop("inventory")
    save_review(config, products)
    from cvebeacon.config import load_config
    app = create_app(load_config(config.config_path))
    try:
        row = next(row for row in export((config, app.test_client())).json["technologies"]
                   if row["technology"] == "nginx")
        present = snapshot_id == "w-nginx"
        assert ("w-nginx" in row["covered_ids"]) == present
        assert (id_for(19) in {cve["cve_id"] for cve in row["cves"]}) == present
    finally:
        app.extensions["dashboard_jobs"].shutdown()


def test_watch_exploitation_and_sources(seeded, watch_views):
    row = technology(export(seeded, window="all").json)
    assert row["exploitation"] == "active"
    by_id = {cve["cve_id"]: (cve["exploitation"], cve["exploitation_sources"]) for cve in row["cves"]}
    assert by_id == {
        id_for(1): ("active", ["CISA ADP"]),
        id_for(2): ("active", ["SSVC", "euvd"]),
        id_for(3): ("poc", ["SSVC"]),
        id_for(4): ("none", ["SSVC"]),
        id_for(5): ("unknown", []),
    }
    text = page(seeded).text
    assert "CISA ADP" in text and "SSVC, euvd" in text and ">PoC<" in text
    assert "Actively exploited · 2" in text


def test_unreadable_watch_database_is_unknown(seeded):
    seeded[0].watch.database.write_bytes(b"invalid database")
    assert technology(export(seeded).json)["exploitation"] == "unknown"
    assert "Unknown" in page(seeded).text


def test_unreadable_findings_are_reported_as_unavailable(seeded):
    seeded[0].database_path.write_bytes(b"invalid database")
    response = page(seeded, show_empty="0")
    assert "Current CVE findings could not be read" in response.text
    row = technology(export(seeded, show_empty="0").json)
    assert row["coverage"] == "unavailable"
    assert row["window_count"] is row["current_count"] is None


@pytest.mark.parametrize(("query", "expected"), [
    ({"site": "b.example"}, {"WordPress", "jQuery", "Analytics"}),
    ({"category": "js-library"}, {"Lodash", "jQuery"}),
    ({"conf": ["medium", "low"]}, {"Lodash", "WordPress", "jQuery", "Analytics"}),
    ({"status": "ready"}, {"Lodash", "=nginx"}),
    ({"status": "monitored"}, {"=nginx"}),
    ({"status": "review"}, {"WordPress", "jQuery"}),
    ({"status": "service"}, {"Analytics"}),
    ({"filters": "1"}, {"=nginx"}),
    ({"show_empty": "0"}, {"=nginx"}),
])
def test_technology_filters(seeded, query, expected):
    assert {row["technology"] for row in export(seeded, **query).json["technologies"]} == expected


@pytest.mark.parametrize(("query", "numbers"), [
    ({"severity": "low"}, (1, 2, 3)),
    ({"severity": "medium"}, (1, 2)),
    ({"severity": "high"}, (1, 2)),
    ({"severity": "critical"}, (1,)),
    ({"kev": "cisa"}, (1,)),
    ({"kev": "eu"}, (2,)),
    ({"kev": "either"}, (1, 2)),
    ({"exploited": "active"}, (1, 2)),
    ({"exploited": "poc"}, (1, 2, 3)),
    ({"severity": "high", "kev": "eu", "exploited": "active"}, (2,)),
])
def test_cve_filters(seeded, watch_views, query, numbers):
    response = export(seeded, **query)
    assert cve_ids(response) == {id_for(i) for i in numbers}
    assert technology(response.json)["current_count"] == 5


def test_exports_match_page_and_keep_spreadsheet_values_literal(seeded):
    query = {"window": "range", "from": day(29), "to": day(), "severity": "high", "site": "a.example"}
    page_text = page(seeded, **query).text
    assert id_for(1) in page_text and id_for(2) in page_text and id_for(3) not in page_text
    responses = {}
    for kind in ("xlsx", "csv", "json"):
        href = re.search(r'href="([^"]+/export\?[^"]+)"[^>]*>Export ' + kind.upper(), page_text)[1]
        response = seeded[1].get(unescape(href))
        assert response.status_code == 200
        assert response.headers["Content-Disposition"] == (
            f"attachment; filename=cvebeacon-acme-q2-{day(29)}-{day()}.{kind}"
        )
        responses[kind] = response

    result = responses["json"].json
    assert set(result) == {"client", "window", "generated_at", "filters", "technologies"}
    assert result["client"] == CLIENT and result["filters"]["severity"] == "high"
    assert result["window"] == {"kind": "range", "field": "published", "from": day(29), "to": day()}
    assert cve_ids(responses["json"]) == {id_for(1), id_for(2)}
    assert technology(result)["technology"] == "=nginx"
    assert responses["json"].headers["Cache-Control"] == "no-store"

    book = load_workbook(BytesIO(responses["xlsx"].data))
    try:
        assert book.sheetnames == ["Technologies", "By site", "CVEs"]
        for sheet in book:
            assert sheet["A1"].value == "Client" and sheet["B1"].value == CLIENT
            assert sheet["A2"].value == "Window" and day(29) in sheet["B2"].value
            assert sheet["A4"].value == "Generated at (UTC)"
            assert json.loads(sheet["B5"].value)["site"] == "a.example"
        assert book["Technologies"]["B8"].value == "'=nginx"
        assert book["Technologies"]["B8"].data_type == "s"
        assert book["Technologies"]["C8"].value == "'+1.25.3, 1.25.4"
        site_sheet = book["By site"]
        assert [cell.value for cell in site_sheet[7]] == [
            "Site", "Technologies", "Technology rows", "Monitored", "CVEs in window",
            "Total current CVEs", "Critical CVEs in window", "High CVEs in window",
            "CISA KEV", "EU KEV", "Actively exploited", "Highest severity",
        ]
        assert [site_sheet.cell(8, column).value for column in range(1, 13)] == [
            "a.example", "'=nginx, Lodash", 2, 1, 2, 5, 1, 1, 1, 1, None, "critical",
        ]
        assert book["CVEs"]["F8"].value == id_for(1)
        assert book["CVEs"]["F9"].value == id_for(2)
    finally:
        book.close()

    reader = csv.DictReader(StringIO(responses["csv"].text))
    assert reader.fieldnames[:7] == ["Site", "Technology", "Versions", "Confidence", "Status", "CVE ID", "Advisory ID"]
    rows = list(reader)
    assert [(row["Technology"], row["CVE ID"]) for row in rows] == [
        ("'=nginx", id_for(1)), ("'=nginx", id_for(2)), ("Lodash", ""),
    ]
    assert rows[0]["Versions"] == "'+1.25.3, 1.25.4"
    assert rows[0]["EPSS (%)"] == "72.0"
    assert rows[2]["Exploitation"] == ""
    assert "Lodash" not in export(seeded, "csv", **query, show_empty="0").text


@pytest.mark.parametrize("prefix", ("=", "+", "-", "@", "\t", "\r"))
def test_spreadsheet_prefixes_are_literal(seeded, prefix):
    config, _ = seeded
    save_review(config, [dict(PRODUCTS[2], name=prefix + "technology")])
    row = next(csv.DictReader(StringIO(export(seeded, "csv").text)))
    assert row["Technology"] == "'" + prefix + "technology"
    book = load_workbook(BytesIO(export(seeded, "xlsx").data))
    try:
        cell = book["Technologies"]["B8"]
        assert cell.value.replace("\r", "\n") == "'" + prefix.replace("\r", "\n") + "technology"
        assert cell.data_type == "s"
    finally:
        book.close()


def test_report_limits_keep_counts_and_export_all_technologies(seeded, monkeypatch):
    assert (tech_report.PAGE_ROWS, tech_report.PAGE_CVES_PER_ROW, tech_report.EXPORT_CVES) == (1000, 200, 50000)
    monkeypatch.setattr(tech_report, "PAGE_ROWS", 2)
    monkeypatch.setattr(tech_report, "PAGE_CVES_PER_ROW", 1)
    monkeypatch.setattr(tech_report, "EXPORT_CVES", 2)
    response = page(seeded)
    assert "Showing the first" in response.text and "Counts include all matching CVEs" in response.text
    assert response.text.count('scope="row"') == 2 and "CVEs (3)" in response.text
    assert "Showing 2 of 6 detections." in response.text
    assert "Showing the first 2 of 6 matching detections at 3 sites." in response.text
    assert id_for(1) in response.text and id_for(2) not in response.text
    result = export(seeded)
    assert result.headers["X-CVEBeacon-Report-Truncated"] == "true"
    assert len(result.json["technologies"]) == 6
    capped = technology(result.json)
    assert capped["window_count"] == 3 and len(capped["cves"]) == 2 and capped["cves_capped"]


def test_report_stops_at_the_scoped_findings_cap(seeded, monkeypatch):
    config, _ = seeded
    with StateStore(config.database_path).transaction() as db:
        write_finding(db, 0, asset_id="w-extra-path-m", client="Other Client")
    assert tech_report.FINDINGS_CAP == 200_000
    monkeypatch.setattr(tech_report, "FINDINGS_CAP", 2)
    decoded = []
    original = tech_report._finding

    def record_decode(record):
        decoded.append(record["cve_id"])
        return original(record)

    monkeypatch.setattr(tech_report, "_finding", record_decode)
    notice = "Showing results from 2 of 6 findings. Narrow the site or technology filters."
    assert notice in page(seeded, window="all").text
    assert decoded == [id_for(1), id_for(1)]
    result = export(seeded, window="all")
    assert result.headers["X-CVEBeacon-Report-Truncated"] == "true"
    assert notice in result.json["notices"]
    assert technology(result.json)["current_count"] == 1
    assert result.json["technologies"][0]["cves_capped"] is False
    assert export(seeded, "csv").headers["X-CVEBeacon-Report-Notices"] == notice
    book = load_workbook(BytesIO(export(seeded, "xlsx").data))
    try:
        assert ("Notices", notice) in book["Technologies"].iter_rows(max_col=2, values_only=True)
    finally:
        book.close()


def test_watch_cache_retains_only_cves_in_the_output(seeded, monkeypatch):
    config, _ = seeded
    first = dict(PRODUCTS[0], name="=nginx", versions=["+1.25.3"])
    other = dict(first, name="Second technology", product="other", asset_id="second")
    save_review(config, [first, other])
    observed_inventory(config, [
        Asset(asset_id, vendor="nginx", product=product, version="+1.25.3", client=CLIENT, system_id="a.example")
        for asset_id, product in (("w-nginx-m", "nginx"), ("second-m", "other"))
    ], CLIENT)
    with StateStore(config.database_path).transaction() as db:
        write_finding(db, 1, asset_id="second-m", product="other", version="+1.25.3", site="a.example", cvss_score=9.8)
        write_finding(db, 2, asset_id="second-m", product="other", version="+1.25.3", site="a.example", cvss_score=7.5)
    WatchStore(config.watch.database).initialize()
    calls = []

    def view(self, db, identifier, catalogs):
        calls.append(identifier)
        return None

    monkeypatch.setattr(WatchStore, "_view", view)
    monkeypatch.setattr(tech_report, "PAGE_CVES_PER_ROW", 1)
    page(seeded)
    assert calls.count(id_for(1)) == 1
    assert calls.count(id_for(2)) == 2


def test_links_csp_and_table_header_widths(seeded):
    response = page(seeded)
    assert "default-src 'none'" in response.headers["Content-Security-Policy"]
    assert not re.search(r"<style\b|\sstyle=|<script(?![^>]*\ssrc=)", response.text)
    classes = set(re.findall(r'<th scope="col" class="([^"]+)">', response.text))
    assert len(classes) == 9
    assert len(re.findall(r'<table class="tech-report-table tech-report-site-table">', response.text)) == 3
    flat = page(seeded, view="tech").text
    flat_classes = set(re.findall(r'<th scope="col" class="([^"]+)" role="columnheader">', flat))
    assert len(flat_classes) == 14
    css = seeded[1].get("/static/tech_report.css").text
    assert "nth-child" not in css
    assert all(re.search(rf"th\.{name}\s*{{\s*width:", css) for name in classes)
    assert '<div class="table-wrap" role="region" aria-label="Technology exposure for a.example"' in response.text
    assert '<div class="table-wrap" role="region" aria-label="Technology exposure"' in flat
    web = seeded[1].get("/web-assets", query_string={"client": CLIENT})
    assert re.search(r'href="/web-assets/report\?client=[^"]+">Report', web.text)


def test_requests_respect_login_and_view_permission(tmp_path):
    config = write_config(tmp_path, inventory=False)
    users = UserStore(config.watch.users_database)
    users.add("admin", password=PASSWORD, is_admin=True, authorization=BOOTSTRAP)
    admin = users.authenticate("admin", PASSWORD)
    users.save_role("run-only", {"run"}, authorization=admin)
    users.save_role("view-only", {"view"}, authorization=admin)
    users.add("runner", password=PASSWORD, role="run-only")
    users.add("viewer", password=PASSWORD, role="view-only")
    app = create_app(config)
    try:
        for username, expected in ((None, 303), ("runner", 403), ("viewer", 200)):
            client = app.test_client()
            if username:
                login(client, username)
            for url in (PAGE, EXPORT):
                response = client.get(url, query_string={"client": "Unknown", "format": "json"})
                assert response.status_code == expected
                if username is None:
                    assert response.location == "/login"
    finally:
        app.extensions["dashboard_jobs"].shutdown()


def test_printable_view_expands_cve_lists_and_drops_controls(seeded):
    normal = page(seeded)
    assert normal.status_code == 200
    link = re.search(r'href="([^"]*print=1[^"]*)">Printable view', normal.text)
    assert link is not None
    assert 'class="tech-report-cves">' in normal.text and "tech-report-filters" in normal.text
    printable = page(seeded, print="1", filters="1")
    assert printable.status_code == 200
    assert 'class="tech-report-cves" open>' in printable.text
    assert "tech-report-filters" not in printable.text and "Printable view" not in printable.text
    assert "Save as PDF" in printable.text and "Back to the report" in printable.text
    assert not re.search(r"<style\b|\sstyle=|<script(?![^>]*\ssrc=)", printable.text)


def test_report_page_shows_the_same_section_tab_counts(seeded):
    def tabs(text):
        nav = re.search(r'<nav class="section-tabs"[^>]*>.*?</nav>', text, re.S).group(0)
        return re.sub(r' aria-current="page"', "", nav)

    products = seeded[1].get("/web-assets/products", query_string={"client": CLIENT})
    assert products.status_code == 200
    assert tabs(page(seeded).text) == tabs(products.text)


def test_report_page_uses_the_web_assets_section_shell(seeded):
    text = page(seeded).text
    tabs = re.search(r'<nav class="section-tabs"[^>]*>.*?</nav>', text, re.S).group(0)
    assert tabs.count('aria-current="page"') == 1
    assert re.search(r'href="/web-assets/report\?client=[^"]+" aria-current="page">Report', tabs)
    assert 'aria-label="Breadcrumb"' in text
    assert '<h1>Web assets</h1>' in text
    assert '<h2 class="report-title">Technology report · Ácme / Q2</h2>' in text
    switcher = text.split('<details class="client-switcher">', 1)[1].split("</details>", 1)[0]
    assert 'action="/web-assets/report"' in switcher
    assert 'href="/web-assets/report?client=' in switcher
    assert "Back to Web assets" not in text


def test_report_header_has_one_primary_and_three_secondary_actions(seeded):
    text = page(seeded).text
    header = text.split('<nav class="section-tabs"', 1)[0]
    assert header.count('class="btn"') == 1
    assert re.search(r'<a class="btn" href="[^"]*format=xlsx[^"]*">Export XLSX</a>', header)
    actions = text.split('<div class="page-actions report-actions">', 1)[1].split("</div>", 1)[0]
    assert re.search(r'format=csv[^"]*">Export CSV</a>', actions)
    assert re.search(r'format=json[^"]*">Export JSON</a>', actions)
    assert re.search(r'print=1[^"]*">Printable view</a>', actions)
    xlsx = re.search(r'<a class="btn" href="([^"]*format=xlsx[^"]*)">Export XLSX</a>', header)[1]
    csv = re.search(r'href="([^"]*format=csv[^"]*)">Export CSV</a>', actions)[1]
    xlsx_query = parse_qs(urlsplit(unescape(xlsx)).query)
    csv_query = parse_qs(urlsplit(unescape(csv)).query)
    xlsx_query.pop("format")
    csv_query.pop("format")
    assert xlsx_query == csv_query
    assert "view" not in xlsx_query


def test_read_only_account_gets_printable_primary_and_keeps_exports(tmp_path):
    config = write_config(tmp_path, inventory=False)
    users = UserStore(config.watch.users_database)
    users.add("admin", password=PASSWORD, is_admin=True, authorization=BOOTSTRAP)
    admin = users.authenticate("admin", PASSWORD)
    users.save_role("view-only", {"view"}, authorization=admin)
    users.save_role("web-editor", {"view", "manage_web_assets"}, authorization=admin)
    users.add("viewer", password=PASSWORD, role="view-only")
    users.add("editor", password=PASSWORD, role="web-editor")
    app = create_app(config)
    try:
        client = app.test_client()
        login(client, "viewer")
        text = client.get(PAGE, query_string={"client": "Unknown"}).text
        header = text.split('<nav class="section-tabs"', 1)[0]
        assert header.count('class="btn"') == 1
        assert re.search(r'<a class="btn" href="[^"]*print=1[^"]*">Printable view</a>', header)
        assert "Export XLSX" in text and "Export CSV" in text and "Export JSON" in text

        login(client, "editor")
        text = client.get(PAGE, query_string={"client": "Unknown"}).text
        header = text.split('<nav class="section-tabs"', 1)[0]
        assert header.count('class="btn"') == 1
        assert re.search(r'<a class="btn" href="[^"]*format=xlsx[^"]*">Export XLSX</a>', header)
    finally:
        app.extensions["dashboard_jobs"].shutdown()


def test_grouped_report_has_site_summaries_and_row_details(seeded):
    text = page(seeded).text
    groups = re.findall(r'<details class="product-group report-site-group"([^>]*)>', text)
    assert len(groups) == 3
    assert groups[0].strip() == "open" and groups[1:] == ["", ""]
    assert "a.example" in text and "2 detections" in text and "3 CVEs in window" in text
    assert text.count('<table class="tech-report-table tech-report-site-table">') == 3
    assert text.count("<summary>Row details</summary>") == 6
    assert "Total current CVEs" in text and "Max CVSS" in text
    assert "Newest published" in text and "First found" in text
    assert ">5<" in text


def test_view_switch_preserves_the_active_filters(seeded):
    query = {"site": "a.example", "severity": "high", "conf": "medium"}
    text = page(seeded, **query).text
    switch = text.split('<p class="web-view-switch"', 1)[1].split("</p>", 1)[0]
    site_href = re.search(r'href="([^"]+)"[^>]*>By site</a>', switch)[1]
    tech_href = re.search(r'href="([^"]+)"[^>]*>By technology</a>', switch)[1]
    site_query = parse_qs(urlsplit(unescape(site_href)).query)
    tech_query = parse_qs(urlsplit(unescape(tech_href)).query)
    assert "view" not in site_query
    assert tech_query.pop("view") == ["tech"]
    assert site_query == tech_query
    assert site_query["site"] == ["a.example"]
    assert site_query["severity"] == ["high"]
    assert site_query["conf"] == ["medium"]
    flat = page(seeded, view="tech", **query).text
    assert '<table class="tech-report-table tech-report-flat-table compact-table" role="table">' in flat
    assert len(re.findall(r'<th scope="col" class="', flat)) == 14
    assert 'aria-current="page">By technology</a>' in flat
    assert "report-site-group" not in flat


def test_filter_chips_remove_one_filter_and_keep_exports(seeded):
    query = {"site": "a.example", "severity": "high", "window": "all", "field": "first_seen"}
    text = page(seeded, **query).text
    chips = dict((unescape(label).split('<span')[0].strip(), unescape(href)) for href, label in re.findall(
        r'<a class="filter-chip" href="([^"]+)">(.*?)</a>', text))
    assert set(chips) == {
        "Window: All time", "Dates: First found by CVEBeacon", "Site: a.example",
        "Minimum severity: High", "Clear all",
    }
    window_query = parse_qs(urlsplit(chips["Window: All time"]).query)
    assert "window" not in window_query and "end" not in window_query
    assert window_query["field"] == ["first_seen"]
    assert window_query["site"] == ["a.example"] and window_query["severity"] == ["high"]
    field_query = parse_qs(urlsplit(chips["Dates: First found by CVEBeacon"]).query)
    assert "field" not in field_query and field_query["window"] == ["all"]
    site_query = parse_qs(urlsplit(chips["Site: a.example"]).query)
    assert "site" not in site_query and site_query["window"] == ["all"]
    severity_query = parse_qs(urlsplit(chips["Minimum severity: High"]).query)
    assert "severity" not in severity_query and severity_query["site"] == ["a.example"]
    assert parse_qs(urlsplit(chips["Clear all"]).query) == {"client": [CLIENT]}
    for kind in ("xlsx", "csv", "json"):
        href = re.search(r'href="([^"]*format=' + kind + r'[^"]*)"[^>]*>Export '
                         + kind.upper(), text)[1]
        export_query = parse_qs(urlsplit(unescape(href)).query)
        assert export_query["window"] == ["all"]
        assert export_query["field"] == ["first_seen"]
        assert export_query["site"] == ["a.example"]
        assert export_query["severity"] == ["high"]
        assert "view" not in export_query


def test_filter_chip_keeps_the_current_view(seeded):
    text = page(seeded, view="tech", site="a.example", severity="high").text
    chips = dict((unescape(label).split('<span')[0].strip(), unescape(href)) for href, label in re.findall(
        r'<a class="filter-chip" href="([^"]+)">(.*?)</a>', text))
    site_url = chips["Site: a.example"]
    query = parse_qs(urlsplit(site_url).query)
    assert query["view"] == ["tech"]
    assert "site" not in query and query["severity"] == ["high"]
    followed = seeded[1].get(site_url)
    assert followed.status_code == 200
    assert '<table class="tech-report-table tech-report-flat-table compact-table" role="table">' in followed.text
    assert '<option value="high" selected>' in followed.text
    assert "report-site-group" not in followed.text


def test_xlsx_by_site_counts_all_matching_cves_before_the_detail_cap(seeded, monkeypatch):
    monkeypatch.setattr(tech_report, "EXPORT_CVES", 2)
    book = load_workbook(BytesIO(export(seeded, "xlsx", site="a.example").data))
    try:
        rows = list(book["Technologies"].iter_rows(values_only=True))
        technology_header = next(index for index, row in enumerate(rows) if row[0] == "Site")
        assert rows[technology_header + 1][5] == 3
        rows = list(book["By site"].iter_rows(values_only=True))
        site_header = next(index for index, row in enumerate(rows) if row[0] == "Site")
        assert rows[site_header + 1][:8] == (
            "a.example", "'=nginx, Lodash", 2, 1, 3, 5, 1, 1,
        )
    finally:
        book.close()


def test_xlsx_by_site_keeps_one_highest_severity_per_site_and_cve(seeded):
    config, _ = seeded
    products = [dict(PRODUCTS[0], asset_id="alpha", name="Alpha", product="alpha", versions=["1.0"]),
                dict(PRODUCTS[0], asset_id="beta", name="Beta", product="beta", versions=["1.0"])]
    save_review(config, products)
    observed_inventory(config, [
        Asset("alpha-m", vendor="nginx", product="alpha", version="1.0", client=CLIENT),
        Asset("beta-m", vendor="nginx", product="beta", version="1.0", client=CLIENT),
    ], CLIENT)
    with StateStore(config.database_path).transaction() as db:
        write_finding(db, 30, asset_id="alpha-m", product="alpha", version="1.0", cvss_score=9.8)
        write_finding(db, 30, asset_id="beta-m", product="beta", version="1.0", cvss_score=7.5)
    book = load_workbook(BytesIO(export(seeded, "xlsx", window="all").data))
    try:
        sheet = book["By site"]
        row = next(row for row in sheet.iter_rows(min_row=8, values_only=True)
                   if row[0] == "a.example")
        assert row[4] == 1 and row[6] == 1 and row[7] == 0
    finally:
        book.close()


def test_xlsx_by_site_sheet_has_one_row_per_site(seeded):
    book = load_workbook(BytesIO(export(seeded, "xlsx", window="all").data))
    try:
        assert book.sheetnames == ["Technologies", "By site", "CVEs"]
        sheet = book["By site"]
        assert [sheet.cell(7, column).value for column in (1, 2, 5, 12)] == [
            "Site", "Technologies", "CVEs in window", "Highest severity",
        ]
        rows = list(sheet.iter_rows(min_row=8, values_only=True))
        assert [row[0] for row in rows] == ["a.example", "b.example", "c.example"]
        assert all(row[1] for row in rows)
    finally:
        book.close()


def test_printable_view_hides_the_shell_and_expands_groups(seeded):
    printable = page(seeded, print="1", filters="1", show_empty="1", window="all").text
    assert "section-tabs" not in printable and 'class="breadcrumb"' not in printable
    assert "filter-panel" not in printable and "tech-report-filters" not in printable
    assert "<h1>Technology report · Ácme / Q2</h1>" in printable
    assert printable.count('class="tech-report-cves" open>') >= 1
    assert printable.count('<details class="product-group report-site-group" open>') == 3
    assert printable.count('class="tech-report-row-details" open>') == 6
    assert "Printable view" not in printable and "Back to the report" in printable
    assert not re.search(r"<style\b|\sstyle=|<script(?![^>]*\ssrc=)", printable)


def test_empty_report_keeps_export_actions(seeded):
    text = seeded[1].get(PAGE, query_string={"client": "Unknown"}).text
    assert "No saved detections yet" in text
    assert "Export XLSX" in text and "Export CSV" in text and "Export JSON" in text
    assert "Printable view" in text


def test_valid_long_saved_label_renders_without_a_managed_key(tmp_path):
    config = write_config(tmp_path, inventory=True)
    label = "\ufb03" * 41
    save_review(config, [dict(PRODUCTS[0])], client=label)
    app = create_app(config)
    try:
        client = app.test_client()
        for query in ({}, {"print": "1", "filters": "1"}):
            response = client.get(PAGE, query_string={"client": label, **query})
            assert response.status_code == 200
            assert label in response.text
            assert "/watch/clients/" not in response.text
            if not query:
                breadcrumb = response.text.split('<nav class="breadcrumb"', 1)[1].split("</nav>", 1)[0]
                assert f"<span>{label}</span>" in breadcrumb
        response = client.get(EXPORT, query_string={"client": label, "format": "json"})
        assert response.status_code == 200
        assert response.json["client"] == label
    finally:
        app.extensions["dashboard_jobs"].shutdown()


def test_printable_empty_states_are_text_only(seeded):
    filtered = page(seeded, print="1", filters="1", site="b.example", category="web-server").text
    assert "No detections match this report" in filtered
    state = filtered.split('<div class="empty-state">', 1)[1].split("</div>", 1)[0]
    assert "<a " not in state and "Clear filters" not in state

    empty = seeded[1].get(PAGE, query_string={"client": "Unknown", "print": "1"}).text
    assert "No saved detections yet" in empty
    state = empty.split('<div class="empty-state">', 1)[1].split("</div>", 1)[0]
    assert "<a " not in state and "Open Detection" not in state


def test_report_chooser_get_does_not_create_web_storage(tmp_path):
    config = write_config(tmp_path, inventory=False)
    app = create_app(config)
    try:
        client = app.test_client()
        page = client.get(PAGE)
        assert page.status_code == 200 and "Choose a client" in page.text
        data = config.database_path.parent
        assert not (data / "web-assets").exists()
        assert not (data / "web-inventory").exists()
    finally:
        app.extensions["dashboard_jobs"].shutdown()


def test_report_chooser_requires_view_before_it_renders(tmp_path):
    config = write_config(tmp_path, inventory=False)
    users = UserStore(config.watch.users_database)
    users.add("admin", password=PASSWORD, is_admin=True, authorization=BOOTSTRAP)
    admin = users.authenticate("admin", PASSWORD)
    users.save_role("run-only", {"run"}, authorization=admin)
    users.save_role("view-only", {"view"}, authorization=admin)
    users.add("runner", password=PASSWORD, role="run-only")
    users.add("viewer", password=PASSWORD, role="view-only")
    app = create_app(config)
    try:
        anonymous = app.test_client()
        response = anonymous.get(PAGE)
        assert response.status_code == 303 and response.location == "/login"

        client = app.test_client()
        login(client, "runner")
        assert client.get(PAGE).status_code == 403

        client = app.test_client()
        login(client, "viewer")
        response = client.get(PAGE)
        assert response.status_code == 200 and "Choose a client" in response.text
    finally:
        app.extensions["dashboard_jobs"].shutdown()


def _tree(directory):
    if not directory.exists():
        return {}
    return {
        path.relative_to(directory): None if path.is_dir() else path.read_bytes()
        for path in sorted(directory.rglob("*"))
    }


def _stage_pending_current(config, name, data):
    users = UserStore(config.watch.users_database)
    users.initialize()
    directory = config.inventory_directory
    private_directory(directory, owner_only=True)
    key = managed_client_key(name)
    current = directory / f"{key}.json"
    with users.transaction() as db:
        inventory_journal.stage_change(
            directory, db, users, "example-operator", "inventory_saved", key,
            {"client": name, "row_count": 1, "mode": "replace"},
            {"current": (current, data)},
        )
    return users, key, current


@pytest.mark.parametrize(("method", "target", "query"), [
    ("get", PAGE, {}),
    ("head", PAGE, {}),
    ("get", PAGE, {"client": "Unknown"}),
    ("head", PAGE, {"client": "Unknown"}),
    ("get", PAGE, {"client": "Unknown", "print": "1"}),
    ("head", PAGE, {"client": "Unknown", "print": "1"}),
    ("get", EXPORT, {"client": "Unknown", "format": "json"}),
    ("head", EXPORT, {"client": "Unknown", "format": "json"}),
    ("get", EXPORT, {"client": "Unknown", "format": "csv"}),
    ("head", EXPORT, {"client": "Unknown", "format": "xlsx"}),
])
def test_report_routes_leave_missing_storage_and_orphan_parts_untouched(tmp_path, method, target, query):
    config = write_config(tmp_path, inventory=False)
    app = create_app(config)
    try:
        UserStore(config.watch.users_database).initialize()
        directory = config.inventory_directory
        private_directory(directory, owner_only=True)
        orphan = directory / inventory_journal.PARTS["current"]
        orphan_data = b'[{"asset_id":"orphan"}]\n'
        web_assets.replace_bytes(orphan, orphan_data)
        data = config.database_path.parent
        assert not (data / "web-assets").exists()
        assert not (data / "web-inventory").exists()

        response = getattr(app.test_client(), method)(target, query_string=query)
        assert response.status_code == 200, response.text
        assert not (data / "web-assets").exists()
        assert not (data / "web-inventory").exists()
        assert orphan.read_bytes() == orphan_data
        assert not inventory_journal.pending_exists(directory)
    finally:
        app.extensions["dashboard_jobs"].shutdown()


@pytest.mark.parametrize(("method", "target", "query", "expected"), [
    ("get", PAGE, {"client": CLIENT}, 503),
    ("head", PAGE, {"client": CLIENT}, 503),
    ("get", PAGE, {"client": CLIENT, "print": "1"}, 503),
    ("head", PAGE, {"client": CLIENT, "print": "1"}, 503),
    ("get", EXPORT, {"client": CLIENT, "format": "json"}, 503),
    ("head", EXPORT, {"client": CLIENT, "format": "json"}, 503),
    ("get", EXPORT, {"client": CLIENT, "format": "csv"}, 503),
    ("head", EXPORT, {"client": CLIENT, "format": "xlsx"}, 503),
])
def test_report_does_not_consume_or_recover_a_pending_journal(seeded, method, target, query, expected):
    config, client = seeded
    pending = encode_records([Asset(
        "pending-current", vendor="nginx", product="nginx", version="1.25.3", client=CLIENT)])
    users, _, current = _stage_pending_current(config, CLIENT, pending)
    directory = config.inventory_directory
    marker = directory / inventory_journal.MARKER
    part = directory / inventory_journal.PARTS["current"]
    data = config.database_path.parent
    assets_dir, inventory_dir = data / "web-assets", data / "web-inventory"
    before = (_tree(assets_dir), _tree(inventory_dir), _tree(directory))
    marker_before, part_before = marker.read_bytes(), part.read_bytes()
    current_before = current.read_bytes()
    audit_before = len(users.audit_entries())

    response = getattr(client, method)(target, query_string=query)
    assert response.status_code == expected, response.text
    assert response.headers.get("Retry-After")
    if method == "get":
        assert "managed inventory change is pending" in response.text
        assert "Ready to add" not in response.text

    assert marker.exists() and marker.read_bytes() == marker_before
    assert part.exists() and part.read_bytes() == part_before
    assert current.read_bytes() == current_before
    assert (_tree(assets_dir), _tree(inventory_dir), _tree(directory)) == before
    assert len(users.audit_entries()) == audit_before


def test_report_chooser_does_not_recover_a_pending_journal(tmp_path):
    config = write_config(tmp_path, inventory=False)
    app = create_app(config)
    try:
        UserStore(config.watch.users_database).initialize()
        directory = config.inventory_directory
        private_directory(directory, owner_only=True)
        orphan = directory / inventory_journal.PARTS["current"]
        orphan_data = b'[{"asset_id":"orphan"}]\n'
        web_assets.replace_bytes(orphan, orphan_data)
        marker = directory / inventory_journal.MARKER
        web_assets.replace_bytes(marker, b"{}")
        data = config.database_path.parent

        for method in ("get", "head"):
            response = getattr(app.test_client(), method)(PAGE)
            assert response.status_code == 200, response.text
            assert not (data / "web-assets").exists()
            assert not (data / "web-inventory").exists()
            assert orphan.read_bytes() == orphan_data
            assert marker.read_bytes() == b"{}"
    finally:
        app.extensions["dashboard_jobs"].shutdown()


def test_report_scanned_client_fallback_does_not_create_web_storage(tmp_path):
    config = write_config(tmp_path, inventory=False)
    StateStore(config.database_path).record_scan([QueryResult(
        Asset("inventory-asset", vendor="Example", product="Widget", version="1", client="Acme Corp"),
        (), ())])
    app = create_app(config)
    try:
        client = app.test_client()
        response = client.get(PAGE, query_string={"client": "acme corp"})
        assert response.status_code == 200, response.text
        assert "Acme Corp" in response.text
        exported = client.get(EXPORT, query_string={"client": "acme corp", "format": "json"})
        assert exported.status_code == 200, exported.text
        assert exported.json["client"] == "Acme Corp"
        data = config.database_path.parent
        assert not (data / "web-assets").exists()
        assert not (data / "web-inventory").exists()
    finally:
        app.extensions["dashboard_jobs"].shutdown()


def test_report_keeps_an_existing_allowlist_label_without_forking_a_file(tmp_path):
    config = write_config(tmp_path, inventory=False)
    app = create_app(config)
    try:
        label = "Ａcme"
        save_review(config, [dict(PRODUCTS[0])], client=label)
        data = config.database_path.parent
        before = _tree(data / "web-assets")
        client = app.test_client()
        response = client.get(PAGE, query_string={"client": label})
        assert response.status_code == 200, response.text
        assert f"Technology report · {label}" in response.text
        exported = client.get(EXPORT, query_string={"client": label, "format": "json"})
        assert exported.status_code == 200, exported.text
        assert exported.json["client"] == label
        assert _tree(data / "web-assets") == before
        assert len(list((data / "web-assets").glob("*.json"))) == 1
    finally:
        app.extensions["dashboard_jobs"].shutdown()


def test_report_valid_exports_keep_their_output(seeded):
    for kind in ("json", "csv", "xlsx"):
        response = seeded[1].get(EXPORT, query_string={"client": CLIENT, "format": kind})
        assert response.status_code == 200, response.text
        assert f".{kind}" in response.headers["Content-Disposition"]
    assert cve_ids(seeded[1].get(
        EXPORT, query_string={"client": CLIENT, "format": "json"})) == {id_for(i) for i in (1, 2, 3)}
    assert "managed inventory could not be read" not in seeded[1].get(
        PAGE, query_string={"client": CLIENT}).text.lower()


def test_report_head_keeps_permissions_and_query_limit(tmp_path):
    config = write_config(tmp_path, inventory=False)
    users = UserStore(config.watch.users_database)
    users.add("admin", password=PASSWORD, is_admin=True, authorization=BOOTSTRAP)
    admin = users.authenticate("admin", PASSWORD)
    users.save_role("run-only", {"run"}, authorization=admin)
    users.save_role("view-only", {"view"}, authorization=admin)
    users.add("runner", password=PASSWORD, role="run-only")
    users.add("viewer", password=PASSWORD, role="view-only")
    app = create_app(config)
    try:
        anonymous = app.test_client()
        assert anonymous.head(PAGE).status_code == 303
        runner = app.test_client()
        login(runner, "runner")
        assert runner.head(PAGE).status_code == 403
        viewer = app.test_client()
        login(viewer, "viewer")
        assert viewer.head(PAGE).status_code == 200
        assert viewer.head(EXPORT, query_string={"client": "Unknown", "format": "json"}).status_code == 200
        for method in (viewer.get, viewer.head):
            response = method(PAGE, query_string={"client": "Unknown", "extra": "x" * 8192})
            assert response.status_code == 414
        assert "Report query string exceeds 8 KiB." in viewer.get(
            PAGE, query_string={"client": "Unknown", "extra": "x" * 8192}).text
    finally:
        app.extensions["dashboard_jobs"].shutdown()


@pytest.mark.parametrize("pending", [False, True])
def test_report_denied_reads_leave_orphans_and_pending_journals_untouched(tmp_path, pending):
    config = write_config(tmp_path, inventory=False)
    users = UserStore(config.watch.users_database)
    users.add("admin", password=PASSWORD, is_admin=True, authorization=BOOTSTRAP)
    admin = users.authenticate("admin", PASSWORD)
    users.save_role("run-only", {"run"}, authorization=admin)
    users.add("runner", password=PASSWORD, role="run-only")
    app = create_app(config)
    try:
        client = app.test_client()
        login(client, "runner")
        directory = config.inventory_directory
        private_directory(directory, owner_only=True)
        if pending:
            _, _, current = _stage_pending_current(
                config, CLIENT, encode_records([Asset(
                    "pending-current", vendor="nginx", product="nginx", version="1.25.3", client=CLIENT)]),
            )
        else:
            current = None
        orphan = directory / inventory_journal.PARTS["profile"]
        orphan_data = b'{"name":"orphan"}'
        web_assets.replace_bytes(orphan, orphan_data)
        marker = directory / inventory_journal.MARKER
        part = directory / inventory_journal.PARTS["current"]
        marker_before = marker.read_bytes() if pending else None
        part_before = part.read_bytes() if pending else None
        data = config.database_path.parent
        for method, target, query in (
                ("get", PAGE, {"client": CLIENT}),
                ("head", PAGE, {"client": CLIENT}),
                ("get", EXPORT, {"client": CLIENT, "format": "json"}),
                ("head", EXPORT, {"client": CLIENT, "format": "json"})):
            response = getattr(client, method)(target, query_string=query)
            assert response.status_code == 403, response.text
            assert not (data / "web-assets").exists()
            assert not (data / "web-inventory").exists()
            assert orphan.read_bytes() == orphan_data
            if pending:
                assert marker.exists() and marker.read_bytes() == marker_before
                assert part.exists() and part.read_bytes() == part_before
                assert not current.exists()
    finally:
        app.extensions["dashboard_jobs"].shutdown()


def test_report_profile_and_scanned_fallback_avoid_bulk_lookups(tmp_path, monkeypatch):
    from cvebeacon import clients, dashboard_tech_report, managed_inventory

    config = write_config(tmp_path, inventory=False)
    write_managed(config, [Asset("zero-m", vendor="nginx", product="nginx", version="1", client="Client Zero")],
                  "Client Zero")
    write_managed(config, [Asset("other-m", vendor="nginx", product="nginx", version="1", client="Other Client")],
                  "Other Client")
    state = StateStore(config.database_path)
    state.record_scan([QueryResult(
        Asset("acme-asset", vendor="Example", product="Widget", version="1", client="Acme Corp"), (), ())])
    app = create_app(config)
    try:
        def unexpected(*args, **kwargs):
            raise AssertionError("unrelated client scan")

        calls = []
        original_read_profile = managed_inventory.read_profile

        def tracked_read_profile(directory, key):
            calls.append(key)
            return original_read_profile(directory, key)

        monkeypatch.setattr(managed_inventory, "read_profiles", unexpected)
        monkeypatch.setattr(clients, "client_page", unexpected)
        monkeypatch.setattr(managed_inventory, "read_profile", tracked_read_profile)
        client = app.test_client()
        data = config.database_path.parent

        response = client.get(PAGE, query_string={"client": "client zero"})
        assert response.status_code == 200, response.text
        assert "Technology report · Client Zero" in response.text
        assert calls == [managed_client_key("Client Zero")]
        assert not (data / "web-assets").exists()
        assert not (data / "web-inventory").exists()

        calls.clear()
        response = client.get(PAGE, query_string={"client": "acme corp"})
        assert response.status_code == 200, response.text
        assert "Technology report · Acme Corp" in response.text
        assert calls == []
        exported = client.get(EXPORT, query_string={"client": "acme corp", "format": "json"})
        assert exported.status_code == 200, exported.text
        assert exported.json["client"] == "Acme Corp"
        assert calls == []
        assert not (data / "web-assets").exists()
        assert not (data / "web-inventory").exists()

        save_review(config, [dict(PRODUCTS[0])], client="Client Zero")
        calls.clear()
        saved = client.get(PAGE, query_string={"client": "Client Zero"})
        assert saved.status_code == 200, saved.text
        assert calls == []
        monkeypatch.setattr(dashboard_tech_report, "_saved_clients", unexpected)
        printed = client.get(PAGE, query_string={"client": "Client Zero", "print": "1"})
        assert printed.status_code == 200, printed.text
        exported = client.get(EXPORT, query_string={"client": "Client Zero", "format": "json"})
        assert exported.status_code == 200, exported.text
    finally:
        app.extensions["dashboard_jobs"].shutdown()


@pytest.mark.parametrize("change", [{"version": "2.0"}, {"product": "new"}, {"client": "Other"}])
def test_report_requires_current_observation(seeded, change):
    config, _ = seeded
    asset = Asset("w-nginx-m", "nginx", "nginx", "1.25.3", client=CLIENT)
    save_review(config, [dict(PRODUCTS[0], name="=nginx")])
    write_managed(config, [asset], CLIENT)
    state = StateStore(config.database_path)
    old = Asset(**{**asset.to_dict(), **change})
    finding = Finding(old, Vulnerability(id_for(50)), Applicability.AFFECTED, "high", "Saved")
    state.record_scan([QueryResult(old, (finding,), ())])
    row = technology(export(seeded, window="all").json)
    assert row["coverage"] == "awaiting_scan" and row["current_count"] is None
    assert row["window_count"] is None and not row["cves"]
    for response in (page(seeded), page(seeded, print="1"), export(seeded, "csv")):
        assert "Awaiting scan" in response.text and id_for(50) not in response.text
    book = load_workbook(BytesIO(export(seeded, "xlsx").data))
    assert "Awaiting scan" in {cell.value for row in book["Technologies"] for cell in row}
    book.close()
    state.record_scan([QueryResult(asset, (), ())])
    row = technology(export(seeded, window="all").json)
    assert row["coverage"] == "monitored" and row["current_count"] == 0


def test_print_uses_full_width_cards(seeded):
    css = seeded[1].get("/static/tech_report.css").text.split("@media print")[-1]
    assert re.search(r"\.report-tech-cards\s*\{[^}]*display: block", css)
    assert re.search(r"\.tech-report-cves li\s*\{[^}]*break-inside: avoid", css)
    assert "report-tech-cards" in page(seeded, print="1", view="tech").text


def test_never_scanned_inventory_is_waiting(tmp_path):
    config = write_config(tmp_path, inventory=False)
    save_review(config, [PRODUCTS[0]])
    write_managed(config, [Asset("w-nginx-m", "nginx", "nginx", "1.25.3", client=CLIENT)], CLIENT)
    result = tech_report.build_report(config, CLIENT, MultiDict())
    row, = result["technologies"]
    assert row["coverage"] == "awaiting_scan" and row["current_count"] is None


def products_page(seeded, client=CLIENT, view="site"):
    response = seeded[1].get("/web-assets/products", query_string={"client": client, "view": view})
    assert response.status_code == 200, response.text
    return response.text.split('id="detected-products"', 1)[1]


def scan_result(asset, *numbers):
    findings = tuple(Finding(asset, Vulnerability(id_for(n), published=day(), cvss_score=9.8),
                             Applicability.AFFECTED, "high", "Saved") for n in numbers)
    return QueryResult(asset, findings, ())


def assert_unchecked(seeded, coverage, label, *, client=CLIENT, versions=()):
    query = {"client": client, "window": "all"}
    row, = export(seeded, **query).json["technologies"]
    assert row["coverage"] == coverage
    assert row["window_count"] is row["current_count"] is row["max_cvss"] is None
    assert row["cves"] == [] and row["cisa_kev"] is row["eu_kev"] is None
    for options in ({}, {"print": "1"}, {"view": "tech"}):
        text = page(seeded, **query, **options).text
        assert label in text and all(version in text for version in versions)
        assert "0 CVEs in window" not in text and id_for(50) not in text
    for view in ("site", "category", "tech"):
        text = products_page(seeded, client, view)
        assert label in text and all(version in text for version in versions)
        assert "No CVEs" not in text and "Critical" not in text
        if versions:
            assert ">Monitored<" not in text and "Unavailable" in text
    entry, = csv.DictReader(StringIO(export(seeded, "csv", **query).text))
    assert label in entry["Status"] and not entry["CVE ID"]
    assert all(version in entry["Status"] + entry["Versions"] for version in versions)
    book = load_workbook(BytesIO(export(seeded, "xlsx", **query).data))
    try:
        technology, = book["Technologies"].iter_rows(min_row=8, values_only=True)
        assert label in technology[4] and technology[5:7] == (None, None)
        assert all(version in technology[2] + technology[4] for version in versions)
        assert technology[9:11] == (None, None)
        site, = book["By site"].iter_rows(min_row=8, values_only=True)
        assert site[4:11] == (None,) * 7
        assert not list(book["CVEs"].iter_rows(min_row=8))
    finally:
        book.close()
    return row


def test_pending_review_never_credits_the_new_version(blank):
    from test_web_inventory_sync import complete, page as changes, product, row, setup

    config, _, client = setup(blank)
    old = row("relay", "1.4")
    write_managed(config, [old])
    complete(config, 1, [product("relay", "1.4")])
    result = scan_result(old, 50, 51, 52)
    review = replace(result.findings[-1], applicability=Applicability.NEEDS_REVIEW)
    StateStore(config.database_path).record_scan([replace(result, findings=(*result.findings[:2], review))])
    assert "3 CVEs" in products_page((config, client), "Acme")
    complete(config, 2, [product("relay", "2.6")])
    assert "Version changed · 1.4 → 2.6" in changes(client)
    pending = assert_unchecked((config, client), "version_change_pending", "Version change pending",
                               client="Acme", versions=("1.4", "2.6"))
    assert pending["versions"] == ["2.6"] and pending["inventory_versions"] == ["1.4"]
    assert pending["covered_ids"] == []


@pytest.mark.parametrize("change", [{"product": "other"}, {"system_id": "elsewhere.example"},
                                    {"version": "2.6"}, {"purl": "pkg:npm/nginx@1.25.3", "ecosystem": "npm"}])
def test_manual_id_alone_cannot_cover_a_detection(seeded, change):
    config, _ = seeded
    save_review(config, [PRODUCTS[0]])
    asset = replace(Asset("w-nginx-m", "nginx", "nginx", "1.25.3", client=CLIENT), **change)
    write_managed(config, [asset], CLIENT)
    StateStore(config.database_path).record_scan([scan_result(asset, 50)])
    row, = export(seeded).json["technologies"]
    assert not row["cves"] and row["current_count"] is None and not row["covered_ids"]
    assert "Critical" not in products_page(seeded)


def test_changed_version_of_same_site_inventory_is_pending(seeded):
    config, _ = seeded
    save_review(config, [dict(PRODUCTS[0], versions=["2.6"])])
    asset = Asset("imported", "nginx", "nginx", "1.4", system_id="a.example", client=CLIENT)
    write_managed(config, [asset], CLIENT)
    StateStore(config.database_path).record_scan([scan_result(asset, 50)])
    assert_unchecked(seeded, "version_change_pending", "Version change pending", versions=("1.4", "2.6"))


def test_products_wait_for_the_updated_target(seeded):
    config, _ = seeded
    asset = Asset("relay-m", "relay", "relay", "2.6", client=CLIENT)
    write_managed(config, [asset], CLIENT)
    save_review(config, [dict(PRODUCTS[0], asset_id="relay", vendor="relay", product="relay", versions=["2.6"])])
    state = StateStore(config.database_path)
    state.record_scan([scan_result(replace(asset, version="1.4"), 50)])
    assert "Awaiting scan" in products_page(seeded)
    assert_unchecked(seeded, "awaiting_scan", "Awaiting scan")
    state.record_scan([scan_result(asset, 51)])
    assert "1 CVE</a>" in products_page(seeded)
    assert [item["cve_id"] for item in export(seeded).json["technologies"][0]["cves"]] == [id_for(51)]


@pytest.mark.parametrize("warning", [Applicability.COVERAGE_UNKNOWN, Applicability.NEEDS_REVIEW])
def test_inconclusive_scan_is_not_a_checked_zero(seeded, warning):
    config, _ = seeded
    asset = Asset("new-m", "nginx", "nginx", "1.25.3", client=CLIENT)
    write_managed(config, [asset], CLIENT)
    save_review(config, [dict(PRODUCTS[0], asset_id="new")])
    state = StateStore(config.database_path)
    state.record_scan([QueryResult(asset, (), (), warning, "Incomplete coverage")])
    assert_unchecked(seeded, "coverage_unknown", "Coverage unknown")
    state.record_scan([scan_result(asset)])
    row, = export(seeded).json["technologies"]
    assert row["window_count"] == row["current_count"] == 0
    assert "0 CVEs in window" in page(seeded, print="1").text
    assert "No CVEs found yet" in products_page(seeded, view="tech")


def two_technologies(config):
    names = ("alpha", "beta")
    save_review(config, [dict(PRODUCTS[0], name=name, product=name, asset_id=name) for name in names])
    assets = [Asset(name + "-m", "nginx", name, "1.25.3", client=CLIENT) for name in names]
    write_managed(config, assets, CLIENT)
    StateStore(config.database_path).record_scan([scan_result(assets[0], 50, 51), scan_result(assets[1], 51, 52)])


@pytest.mark.parametrize("show_empty", ["0", "1"])
def test_unreadable_findings_leave_one_unavailable_csv_row_per_technology(seeded, show_empty):
    config, _ = seeded
    two_technologies(config)
    with StateStore(config.database_path).transaction() as db:
        db.execute("UPDATE current_findings SET payload_json='{' WHERE asset_id='alpha-m'")
    rows = list(csv.DictReader(StringIO(export(seeded, "csv", show_empty=show_empty).text)))
    assert [(row["Technology"], row["Status"], row["CVE ID"]) for row in rows] == [
        ("alpha", "Unavailable", ""), ("beta", "Unavailable", "")]


@pytest.mark.parametrize("limit", [1, 2])
def test_distinct_site_totals_before_page_limits(seeded, monkeypatch, limit):
    two_technologies(seeded[0])
    monkeypatch.setattr(tech_report, "PAGE_ROWS", limit)
    monkeypatch.setattr(tech_report, "PAGE_CVES_PER_ROW", 1)
    for response in (page(seeded), page(seeded, print="1")):
        assert '<span class="group-meta">3 CVEs in window</span>' in response.text
    book = load_workbook(BytesIO(export(seeded, "xlsx").data))
    try:
        assert [cell.value for cell in book["By site"][8]][4:7] == [3, 3, 3]
    finally:
        book.close()


def test_products_follow_active_sources(seeded, monkeypatch):
    config, _ = seeded
    save_review(config, [dict(PRODUCTS[0], asset_id="fresh")])
    asset = Asset("fresh-m", "nginx", "nginx", "1.25.3", client=CLIENT)
    write_managed(config, [asset], CLIENT)
    result = scan_result(asset, 50, 51)
    hidden = replace(result.findings[1], applicability=Applicability.NEEDS_REVIEW, reason=CVEDB_ONLY_REASON)
    StateStore(config.database_path).record_scan([replace(result, findings=(result.findings[0], hidden))])
    monkeypatch.setattr(type(config), "cvedb_active", lambda self: active)
    for active, count in ((True, 2), (False, 1), (True, 2)):
        assert export(seeded).json["technologies"][0]["current_count"] == count
        assert f">{count} CVE{'s' if count > 1 else ''}</a>" in products_page(seeded)


def test_unmonitored_is_not_a_checked_zero(seeded):
    row = technology(export(seeded).json, "c.example")
    assert row["coverage"] == "unmonitored" and row["window_count"] is row["current_count"] is None


@pytest.mark.parametrize("change", [{"version": "2.6"}, {"asset_id": "unrelated"}])
def test_matching_finding_needs_a_current_observation(seeded, change):
    config, _ = seeded
    save_review(config, [dict(PRODUCTS[0], asset_id="fresh")])
    asset = Asset("fresh-m", "nginx", "nginx", "1.25.3", client=CLIENT)
    write_managed(config, [asset], CLIENT)
    state = StateStore(config.database_path)
    state.record_scan([scan_result(asset, 50)])
    state.record_scan([scan_result(replace(asset, **change))])
    assert_unchecked(seeded, "awaiting_scan", "Awaiting scan")


@pytest.mark.parametrize("managed", [True, False])
def test_mixed_versions_keep_known_results_without_claiming_full_coverage(seeded, managed):
    config, _ = seeded
    save_review(config, [dict(PRODUCTS[0], asset_id="first"),
                         dict(PRODUCTS[0], asset_id="second", versions=["2.6"])])
    asset = Asset("first-m", "nginx", "nginx", "1.25.3", client=CLIENT)
    assets = [asset, replace(asset, asset_id="second-m", version="2.6")] if managed else [asset]
    write_managed(config, assets, CLIENT)
    StateStore(config.database_path).record_scan([scan_result(asset, 50)])
    row, = export(seeded).json["technologies"]
    assert row["coverage"] == "coverage_unknown" and row["current_count"] == 1
    assert [cve["cve_id"] for cve in row["cves"]] == [id_for(50)]
    assert row["versions"] == ["1.25.3"]
    line, = csv.DictReader(StringIO(export(seeded, "csv").text))
    assert line["Versions"] == "1.25.3"
    tech = products_page(seeded, view="tech")
    assert "Coverage unknown" in tech and "Critical" in tech and "1 CVE</a>" in tech
    assert "Scanned 1.25.3" in tech
    endpoints = products_page(seeded)
    first = endpoints.split('id="product-first"')[1].split("</tr>")[0]
    second = endpoints.split('id="product-second"')[1].split("</tr>")[0]
    assert "1 CVE</a>" in first and "Critical" in first
    assert "1 CVE</a>" not in second and "Critical" not in second
    if managed:
        assert "Awaiting scan" in second
    else:
        assert "Ready to add" in second and "Version change pending" not in second


def test_partial_results_keep_the_count_and_the_warning(seeded):
    config, _ = seeded
    save_review(config, [dict(PRODUCTS[0], asset_id="new")])
    asset = Asset("new-m", "nginx", "nginx", "1.25.3", client=CLIENT)
    write_managed(config, [asset], CLIENT)
    partial = replace(scan_result(asset, 50), coverage=Applicability.COVERAGE_UNKNOWN)
    finding, = partial.findings
    partial = replace(partial, findings=(replace(finding, vulnerability=replace(finding.vulnerability, cisa_kev=True)),))
    StateStore(config.database_path).record_scan([partial])
    row, = export(seeded).json["technologies"]
    assert row["coverage"] == "coverage_unknown" and row["current_count"] == row["window_count"] == 1
    assert row["cisa_kev"] is True and row["eu_kev"] is None
    filtered, = export(seeded, kev="eu").json["technologies"]
    assert filtered["current_count"] == 1 and filtered["window_count"] is None
    assert id_for(50) in page(seeded, print="1").text
    assert "Coverage unknown" in products_page(seeded) and ">1 CVE</a>" in products_page(seeded)
    entry, = csv.DictReader(StringIO(export(seeded, "csv").text))
    assert entry["CVE ID"] == id_for(50) and entry["Status"] == "Coverage unknown"


def test_limit_does_not_turn_unread_findings_into_zero(seeded, monkeypatch):
    two_technologies(seeded[0])
    monkeypatch.setattr(tech_report, "FINDINGS_CAP", 2)
    rows = export(seeded).json["technologies"]
    assert rows[1]["coverage"] == "unavailable" and rows[1]["current_count"] is None
    assert rows[0]["coverage"] == "coverage_unknown" and rows[0]["current_count"] == 2
    for view in ("site", "tech"):
        text = products_page(seeded, view=view)
        assert "Coverage unknown" in text and "2 CVEs" in text and "Unavailable" in text


def test_saved_snapshot_id_cannot_credit_a_different_version(seeded):
    from cvebeacon.config import InventoryConfig

    config = replace(seeded[0], inventory=InventoryConfig(path=None, web_snapshots=True))
    save_snapshot(config, "snapshot", client=CLIENT)
    save_review(config, [dict(PRODUCTS[0], asset_id="snapshot", versions=["2.6"])])
    asset = Asset("snapshot", "nginx", "nginx", "1.25.3", client=CLIENT, system_id="a.example")
    StateStore(config.database_path).record_scan([scan_result(asset, 50)])
    app = create_app(config)
    try:
        browser = (config, app.test_client())
        assert_unchecked(browser, "version_change_pending", "Version change pending", versions=("1.25.3", "2.6"))
    finally:
        app.extensions["dashboard_jobs"].shutdown()


@pytest.mark.parametrize("other", ["unchecked", "waiting", "source_off"])
def test_one_technology_cannot_hide_counts_of_another(seeded, other):
    config, _ = seeded
    names = ("nginx", "php", "httpd", "lodash")
    save_review(config, [dict(PRODUCTS[0], product=name, vendor=name, name=name, asset_id=name,
                              versions=["1.4"]) for name in names])
    assets = [Asset(name + "-m", name, name, "1.4", system_id="a.example", client=CLIENT) for name in names]
    write_managed(config, assets, CLIENT)
    known = scan_result(assets[0], 50)
    if other == "source_off":
        known = replace(known, coverage=Applicability.COVERAGE_UNKNOWN)
    results = [known]
    if other != "waiting":
        results.extend(QueryResult(asset, (), (), Applicability.COVERAGE_UNKNOWN) for asset in assets[1:])
    StateStore(config.database_path).record_scan(results)
    assert "1 CVEs in window · 1 critical · — high" in page(seeded, print="1").text
    text = page(seeded).text
    assert re.search(r'stat-value">1</span><span class="stat-label">Critical', text)
    assert "1 CVE in window" in text
    book = load_workbook(BytesIO(export(seeded, "xlsx").data))
    try:
        assert tuple(c.value for c in book["By site"][8][4:8]) == (1, 1, 1, None)
    finally:
        book.close()


@pytest.mark.parametrize("other", ["hidden", "imported", "snapshot"])
def test_another_endpoint_or_old_manual_row_does_not_hide_a_match(seeded, other):
    from cvebeacon.config import InventoryConfig

    config, _ = seeded
    matched = Asset("w-nginx", "nginx", "nginx", "1.25.3", system_id="a.example", client=CLIENT)
    old = replace(matched, asset_id="w-nginx-m", version="1.4")
    products = [PRODUCTS[0]]
    if other == "hidden":
        products.append(dict(PRODUCTS[0], asset_id="hidden", versions=[], inventory=False))
        write_managed(config, [matched], CLIENT)
    elif other == "imported":
        write_managed(config, [old, matched], CLIENT)
    else:
        config = replace(config, inventory=InventoryConfig(path=None, web_snapshots=True))
        write_managed(config, [old], CLIENT)
        _, output = web_assets.paths(config, CLIENT)
        matched = replace(matched, system_id=snapshot_system_id(CLIENT, "a.example"))
        snapshot(output.parent, name=output.stem, client=CLIENT, rows=[matched.to_dict()])
    save_review(config, products)
    StateStore(config.database_path).record_scan([scan_result(matched, 50)])
    app = create_app(config)
    try:
        browser = (config, app.test_client())
        row, = export(browser).json["technologies"]
        assert row["status"] == row["coverage"] == "monitored" and row["current_count"] == 1
        assert not row["inventory_versions"] and row["covered_ids"] == ["w-nginx"]
        text = products_page(browser, view="tech")
        assert ">Monitored<" in text and "1 CVE</a>" in text and "pending" not in text and "Coverage unknown" not in text
    finally:
        app.extensions["dashboard_jobs"].shutdown()


@pytest.mark.parametrize("second", ["duplicate", "distinct", "unknown"])
def test_products_technology_links_all_known_sites_once(seeded, second):
    config, client = seeded
    sites = ("a.example", "b.example")
    save_review(config, [dict(PRODUCTS[0], asset_id=site, hostname=site) for site in sites])
    assets = [Asset(site + "-m", "nginx", "nginx", "1.25.3", system_id=site, client=CLIENT) for site in sites]
    write_managed(config, assets, CLIENT)
    other = {"distinct": scan_result(assets[1], 51), "duplicate": scan_result(assets[1], 50),
             "unknown": QueryResult(assets[1], (), (), Applicability.COVERAGE_UNKNOWN)}
    StateStore(config.database_path).record_scan([scan_result(assets[0], 50), other[second]])
    text = products_page(seeded, view="tech").split("</tr></tbody>")[0]
    assert ("2 CVEs" if second == "distinct" else "1 CVE") in text
    assert ("Coverage unknown" in text) == (second == "unknown")
    links = set(re.findall(r'href="(/findings\?[^"]+)"', text))
    assert len(links) == (1 if second == "unknown" else 2)
    for link in links:
        asset = parse_qs(urlsplit(unescape(link)).query)["exact_asset"][0]
        assert asset in {a.asset_id for a in assets}
        assert id_for(51 if second == "distinct" and asset == "b.example-m" else 50) in client.get(unescape(link)).text


def test_package_advisory_without_cve_has_its_own_link_and_count(seeded):
    config, client = seeded
    advisory = "GHSA-aaaa-bbbb-cccc"
    save_review(config, [dict(PRODUCTS[1], versions=["4.17.20"])])
    asset = Asset("w-lodash-m", product="lodash", version="4.17.20", system_id="a.example",
                  ecosystem="npm", purl="pkg:npm/lodash@4.17.20", client=CLIENT)
    write_managed(config, [asset], CLIENT)
    finding = Finding(asset, Vulnerability(advisory_id=advisory, cvss_score=9.8, published=day()),
                      Applicability.AFFECTED, "high", "Saved")
    StateStore(config.database_path).record_scan([QueryResult(asset, (finding,), ())])
    row, = export(seeded).json["technologies"]
    assert row["current_count"] == row["window_count"] == 1 and row["cves"][0]["cve_id"] == advisory
    assert "Critical" in products_page(seeded) and "1 CVE</a>" in products_page(seeded)
    for response in (page(seeded), page(seeded, print="1")):
        link = re.search(r'href="([^"]+)">' + advisory + r'</a>', response.text)[1]
        assert "exact_advisory=" in link and advisory in client.get(unescape(link)).text
    entry, = csv.DictReader(StringIO(export(seeded, "csv").text))
    assert entry["CVE ID"] == entry["Advisory ID"] == advisory
    book = load_workbook(BytesIO(export(seeded, "xlsx").data))
    try:
        assert book["Technologies"]["F8"].value == 1 and book["CVEs"]["F8"].value == advisory
    finally:
        book.close()


@pytest.mark.parametrize("sites", [1, 2])
@pytest.mark.parametrize("scan", ["complete", "off", "failed", "waiting"])
def test_detection_inventory_and_scan_matrix(tmp_path, sites, scan):
    """Each scan covers the same 8 inventory cases x 4 detection cases in every output."""
    from cvebeacon import web_inventory_actions as actions
    from cvebeacon.web_inventory import WebCoverage
    from cvebeacon.config import InventoryConfig
    from cvebeacon.web_inventory import web_asset_id

    config = replace(write_config(tmp_path, inventory=False), inventory=InventoryConfig(path=None, web_snapshots=True))
    products, managed, snapshots, results, expected = [], [], [], [], {}
    detections = {"one": ["1.4"], "two": ["1.0", "1.4"], "none": [], "endpoints": ["1.4"]}
    for kind in ("same", "other", "blank", "global", "package", "cpe", "snapshot", "added"):
        for detection, versions in detections.items():
            name = f"{kind}-{detection}"
            number = 100 + len(expected)
            for site in ("a.example", "b.example")[:sites]:
                key = web_asset_id(CLIENT, "https", site, 443, "/", "nginx", name)
                product = dict(PRODUCTS[0], name=name, product=name, asset_id=key, hostname=site,
                               versions=versions, inventory=len(versions) == 1)
                version = {"other": "2.6", "blank": ""}.get(kind, "1.4")
                asset = Asset(key, "nginx", name, version, system_id=site, client=CLIENT)
                if kind == "added":
                    # Add with the version undisclosed, then replay each later detection.
                    initial = dict(product, versions=[], inventory=False)
                    tech_report.match_products(CLIENT, [initial], {}, [])
                    pairs, skipped, unknown = actions.plan_rows(
                        [initial], [key], {}, CLIENT, coverage=WebCoverage(CLIENT), without_version={key})
                    assert not skipped and not unknown
                    (_, asset), = pairs
                    assert asset.version == "" and asset.asset_id == key + "-m" and asset.system_id == site
                if kind == "package":
                    product.update(ecosystem="npm", package=name)
                    asset = replace(asset, ecosystem="npm", purl=f"pkg:npm/{name}@1.4")
                if kind == "cpe":
                    asset = replace(asset, cpe=f"cpe:2.3:a:nginx:{name}:1.4:*:*:*:*:*:*:*")
                products.append(product)
                if detection == "endpoints":
                    extra = web_asset_id(CLIENT, "https", site, 443, "/other", "nginx", name)
                    products.append(dict(product, asset_id=extra, versions=["3.0"]))
                label = {"complete": "Monitored", "off": "Coverage unknown",
                         "failed": "Coverage unknown", "waiting": "Awaiting scan"}[scan]
                found = scan in {"complete", "off"}
                if kind == "snapshot" and detection == "two":
                    # The detector keeps conflicting versions in review only.
                    expected[site, name] = ("Needs review", None, "")
                    continue
                if kind in {"blank", "other", "added"} and versions:
                    found = False
                    label = ("Version change pending" if kind == "other" else
                             "Needs review" if detection == "two" or (kind == "added" and detection == "one")
                             else "Ready to add")
                elif ((detection == "endpoints" and kind != "snapshot") or
                      (detection == "none" and kind in {"blank", "added", "snapshot"} and scan != "waiting")):
                    label = "Coverage unknown"
                expected[site, name] = (label, 1 if found else None, id_for(number) if found else "")
                if kind == "global":
                    if site != "a.example":
                        continue
                    asset = replace(asset, system_id="")
                assets = [asset]
                if kind == "snapshot":
                    assets = [replace(asset, asset_id=key, system_id=snapshot_system_id(CLIENT, site))]
                    if detection == "endpoints":
                        assets.append(replace(assets[0], asset_id=extra, version="3.0"))
                    if detection == "none":
                        product.update(cpe=f"cpe:2.3:a:nginx:{name}:*:*:*:*:*:*:*:*", inventory=True)
                        assets = [replace(assets[0], cpe=product["cpe"], version="")]
                    snapshots.extend(a.to_dict() for a in assets)
                else:
                    managed.append(asset)
                for asset in assets if scan != "waiting" else ():
                    result = scan_result(asset, number) if scan != "failed" else scan_result(asset)
                    if scan != "complete":
                        result = replace(result, coverage=Applicability.COVERAGE_UNKNOWN)
                    results.append(result)
    _, output = web_assets.paths(config, CLIENT)
    snapshot(output.parent, name=output.stem, client=CLIENT, rows=snapshots)
    save_review(config, products)
    write_managed(config, managed, CLIENT)
    if results:
        StateStore(config.database_path).record_scan(results)
    app = create_app(config)
    try:
        browser = (config, app.test_client())
        data = export(browser).json["technologies"]
        rows = list(csv.DictReader(StringIO(export(browser, "csv").text)))
        book = load_workbook(BytesIO(export(browser, "xlsx").data))
        try:
            sheet = list(book["Technologies"].iter_rows(min_row=8, values_only=True))
            details = {(r[0], r[1]): r for r in book["CVEs"].iter_rows(min_row=8, values_only=True)}
        finally:
            book.close()
        screen = re.findall(r'<tr>\s*<th scope="row" class="tech-report-name".*?</tr>', page(browser).text, re.S)
        cards = re.findall(r'<article class="report-tech-card">.*?</article>', page(browser, print="1").text, re.S)
        tech = {match[1]: row for row in products_page(browser, view="tech").split("</tr>")
                if (match := re.search(r"<strong>([a-z-]+)</strong>", row))}
        assert len(data) == len(rows) == len(sheet) == len(screen) == len(cards) == len(expected)
        assert len(tech) == 32
        labels = {"coverage_unknown": "Coverage unknown", "version_change_pending": "Version change pending",
                  "awaiting_scan": "Awaiting scan", "monitored": "Monitored", "ready": "Ready to add",
                  "review": "Needs review"}
        errors = []
        for row, line, cells, table, card in zip(data, rows, sheet, screen, cards):
            key = row["site"], row["technology"]
            label, count, identifier = expected[key]
            status = row["coverage"] if row["coverage"] != "unmonitored" else row["status"]
            product = tech[key[1]]
            checks = {
                "JSON": (labels.get(status), row["window_count"], row["current_count"],
                         [c["cve_id"] for c in row["cves"]]) == (label, count, count, [identifier] if count else []),
                "CSV": (line["Site"], line["Technology"]) == key and label in line["Status"]
                       and line["CVE ID"] == identifier,
                "XLSX": cells[:2] == key and label in cells[4] and cells[5:7] == (count, count)
                        and (details[key][5] if key in details else "") == identifier,
                "Products": label in product and ("1 CVE" in product) == bool(count)
                            and ("Critical" in product) == bool(count) and "No CVEs" not in product,
            }
            for view, html in (("screen", table), ("print", card)):
                checks[view] = (key[1] in html and label in html and
                                ("CVEs (1)" in html and identifier in html if count
                                 else "CVE-" not in html and ("Unavailable" in html or "Awaiting scan" in html)))
            if row["cves"] and key[1] in {"blank-none", "added-none", "snapshot-none"}:
                checks["review"] = (row["cves"][0]["applicability"] == line["Applicability"]
                                    == details[key][8] == "needs_review"
                                    and all("Needs review" in view for view in (table, card, product))
                                    and "Possible matches need review" in product)
            errors.extend((key, view, label, count) for view, ok in checks.items() if not ok)
        assert not errors, errors
    finally:
        app.extensions["dashboard_jobs"].shutdown()


@pytest.mark.parametrize("versions,version,extra", [
    ([], "1.4", {}), (["1.0", "2.0"], "2.0", {}), ([], "", {}),
    (["1.4"], "1.4", {"cpe": "cpe:2.3:a:nginx:nginx:1.4:*:*:*:*:*:*:*"}),
])
def test_confirmed_inventory_identity_is_used_on_both_pages(seeded, versions, version, extra):
    config, _ = seeded
    save_review(config, [dict(PRODUCTS[0], versions=versions)])
    asset = Asset("imported", "nginx", "nginx", version, system_id="a.example", client=CLIENT, **extra)
    write_managed(config, [asset], CLIENT)
    StateStore(config.database_path).record_scan([scan_result(asset, 50)])
    row, = export(seeded).json["technologies"]
    assert row["current_count"] == 1 and row["covered_ids"] == ["imported"]
    assert row["cves"][0]["applicability"] == ("affected" if version else "needs_review")
    text = products_page(seeded)
    assert "Monitored" in text and "1 CVE</a>" in text and "Critical" in text
    if not version:
        assert "Needs review" in text


def test_import_without_a_site_covers_each_site_of_its_client(seeded):
    config, _ = seeded
    save_review(config, [PRODUCTS[0], dict(PRODUCTS[0], hostname="b.example", asset_id="second")])
    asset = Asset("imported", "nginx", "nginx", "1.25.3", client=CLIENT)
    write_managed(config, [asset], CLIENT)
    StateStore(config.database_path).record_scan([scan_result(asset, 50)])
    text = products_page(seeded)
    assert text.count("1 CVE</a>") == 2 and "Not monitored" not in text
    assert [row["current_count"] for row in export(seeded).json["technologies"]] == [1, 1]


def test_other_endpoint_explains_only_its_own_site_version(seeded):
    config, _ = seeded
    save_review(config, [dict(PRODUCTS[0], asset_id="old", versions=["1.4"]),
                         dict(PRODUCTS[0], asset_id="new", versions=["2.6"]),
                         dict(PRODUCTS[0], asset_id="other", hostname="b.example", versions=["2.6"])])
    assets = [Asset(site, "nginx", "nginx", "1.4", system_id=site, client=CLIENT)
              for site in ("a.example", "b.example")]
    write_managed(config, assets, CLIENT)
    StateStore(config.database_path).record_scan([scan_result(asset, 50) for asset in assets])
    a, b = export(seeded).json["technologies"]
    assert (a["coverage"], a["current_count"]) == ("coverage_unknown", 1)
    assert b["coverage"] == "version_change_pending" and b["inventory_versions"] == ["1.4"]
    second = products_page(seeded).split('id="product-new"')[1].split("</tr>")[0]
    assert "Ready to add" in second and "Version change pending" not in second


@pytest.mark.parametrize("detected,inventory,matched", [
    ("f5", "", True), ("f5", "f5", True), ("f5", "other", False),
])
def test_compare_cpes_when_both_are_present(seeded, detected, inventory, matched):
    config, _ = seeded
    cpe = "cpe:2.3:a:{}:nginx:*:*:*:*:*:*:*:*"
    save_review(config, [dict(PRODUCTS[0], cpe=cpe.format(detected))])
    asset = Asset("imported", "nginx", "nginx", "1.25.3", system_id="a.example", client=CLIENT,
                  cpe=cpe.format(inventory) if inventory else "")
    write_managed(config, [asset], CLIENT)
    StateStore(config.database_path).record_scan([scan_result(asset, 50)])
    row, = export(seeded).json["technologies"]
    assert row["current_count"] == (1 if matched else None)
    assert ("Critical" in products_page(seeded)) == matched


@pytest.mark.parametrize("printable", [False, True])
def test_dismissed_site_keeps_product_and_report_counts(tmp_path, printable, monkeypatch):
    from test_dashboard_decisions import dismiss
    monkeypatch.setattr("cvebeacon.dashboard_setup.schedule_scan_state", lambda config: "none")
    config = write_config(tmp_path, inventory=False, extra="[sources]\ncisa_kev_enabled=false\neu_kev_enabled=false")
    UserStore(config.watch.users_database).add("admin", password=PASSWORD, is_admin=True, authorization=BOOTSTRAP)
    sites = ("a.example", "b.example")
    assets = [Asset(site + "-m", "nginx", "nginx", "1.25.3", system_id=site, client=CLIENT) for site in sites]
    save_review(config, [dict(PRODUCTS[0], asset_id=site, hostname=site) for site in sites])
    write_managed(config, assets, CLIENT)
    StateStore(config.database_path).record_scan([scan_result(a, 50) for a in assets])
    app = create_app(config)
    client = app.test_client()
    try:
        login(client, "admin")
        dismiss(client)
        seeded = config, client
        assert "1 dismissed finding" in client.get("/").text
        products = products_page(seeded, view="tech")
        assert "1 CVE" in products and "Critical" in products
        for index, asset in enumerate(assets):
            assert f"exact_asset={asset.asset_id}" in products
            result = client.get("/findings", query_string={"exact_asset": asset.asset_id}).text
            assert id_for(50) in result and ("Dismissed by admin" in result) == (index == 0)
        text = page(seeded, print=int(printable)).text
        assert id_for(50) in text and "Critical" in text
        rows = export(seeded).json["technologies"]
        assert len(rows) == 2 and all(r["current_count"] == r["window_count"] == 1 for r in rows)
        csv_text = export(seeded, "csv").text
        assert csv_text.count(id_for(50)) == 4
        book = load_workbook(BytesIO(export(seeded, "xlsx").data))
        sheets = {sheet.title: list(sheet.values) for sheet in book}
        book.close()
        assert sum(id_for(50) in row for row in sheets["CVEs"]) == 2
        for output in (text, products, rows, csv_text, sheets):
            assert "Private" not in str(output) and "Dismissed by" not in str(output)
        notice = "Work lists do not change the totals of this report."
        assert (notice in text) == (not printable)
        assert "dismissed findings" not in text
        for output in (rows, csv_text, sheets):
            assert "dismissed findings" not in str(output) and notice not in str(output)
    finally:
        app.extensions["dashboard_jobs"].shutdown()


def test_web_coverage_report_splits_blanks_and_rejects_stale_findings(seeded):
    config, _ = seeded
    exact = Asset("exact", "nginx", "nginx", "1.25.3", client=CLIENT, system_id="a.example")
    blank = Asset("blank", "nginx", "nginx", "", client=CLIENT, system_id="b.example")
    save_review(config, [PRODUCTS[0], dict(PRODUCTS[0], asset_id="unknown", hostname="b.example", versions=[])])
    write_managed(config, [exact, blank], CLIENT)
    state = StateStore(config.database_path)
    state.record_scan([QueryResult(asset, (Finding(asset, Vulnerability(id_for(number), cvss_score=score),
                                                   Applicability.AFFECTED, "high", "saved"),), ())
                       for asset, number, score in [(exact, 41, 5.0), (blank, 42, 9.8)]])
    rows = {tuple(r["versions"]): r for r in export(seeded, window="all").json["technologies"]}
    assert rows[("1.25.3",)]["severity"] == "medium" and rows[("Version not disclosed",)]["severity"] == "critical"
    with state.transaction() as db:
        db.execute("UPDATE current_findings SET payload_json=json_set(payload_json,'$.asset.version','9')")
    for view in ("site", "tech"):
        assert id_for(41) not in page(seeded, view=view, print="1", window="all").text
    checked, possible = export(seeded, window="all").json["technologies"]
    assert checked["current_count"] == 0 and possible["current_count"] is None
    assert checked["cves"] == possible["cves"] == []
    csv_text = export(seeded, "csv", window="all").text
    assert id_for(41) not in csv_text and id_for(42) not in csv_text
    book = load_workbook(BytesIO(export(seeded, "xlsx", window="all").data))
    try:
        assert next(book["Technologies"].iter_rows(min_row=8, values_only=True))[6] == 0
        assert not any(id_for(41) in row for row in book["CVEs"].values)
    finally:
        book.close()


def test_spreadsheet_escapes_contributing_version_and_report_shows_embedded_release(seeded):
    config, _ = seeded
    save_review(config, [dict(PRODUCTS[0], versions=["+1.25.3"]),
                         dict(PRODUCTS[2], cpe="cpe:2.3:a:wordpress:wordpress:6.7.2:*:*:*:*:*:*:*")])
    exact = Asset("w-nginx-m", "nginx", "nginx", "+1.25.3", client=CLIENT, system_id="a.example")
    write_managed(config, [exact], CLIENT)
    nginx, wordpress = export(seeded).json["technologies"]
    assert nginx["versions"] == ["+1.25.3"] and nginx["severity"] == "critical"
    assert wordpress["versions"] == ["6.7.2"] and wordpress["technology"] == "WordPress"
    csv_rows = list(csv.DictReader(StringIO(export(seeded, "csv").text)))
    assert {r["CVE ID"] for r in csv_rows if r["Versions"] == "'+1.25.3"} == {id_for(i) for i in (1, 2, 3)}


@pytest.mark.parametrize("table", ["scan_assets", "current_findings"])
def test_report_rejects_another_product_at_same_id(seeded, table):
    config, _ = seeded
    with StateStore(config.database_path).transaction() as db:
        db.execute(f"UPDATE {table} SET payload_json=json_set(payload_json,'$.asset.product','other')")
    result = technology(export(seeded).json)
    assert not result["cves"]
    assert result["coverage"] == ("awaiting_scan" if table == "scan_assets" else "monitored")
    assert result["current_count"] == (None if table == "scan_assets" else 0)


def test_snapshot_scans_use_verified_stored_owner(snapshots_on):
    from cvebeacon_extensions.contract import write_snapshot

    config, _, _, client = snapshots_on
    label = "ＡＣＭＥ"
    save_review(config, [PRODUCTS[0]], label)
    _, output = web_assets.paths(config, label)
    asset = Asset("w-nginx", "nginx", "nginx", "1.25.3", client="ACME", system_id="a.example")
    write_snapshot(output, [asset.to_dict()], source_id="web-" + web_assets.client_key(label),
                   collector="web-detect")
    finding = Finding(asset, Vulnerability(id_for(50), cvss_score=9.9), Applicability.AFFECTED, "high", "saved")
    StateStore(config.database_path).record_scan([QueryResult(asset, (finding,), ())])
    result = export((config, client), client=label, window="all").json["technologies"][0]
    assert result["severity"] == "critical"
    assert "Critical" in client.get("/web-assets/products", query_string={"client": label}).text


def test_blank_version_results_are_only_possible_matches(seeded):
    config, _ = seeded
    item = dict(PRODUCTS[0], versions=[], inventory=False)
    save_review(config, [item, dict(item, hostname="b.example", asset_id="uncovered")])
    blank = Asset("blank", "nginx", "nginx", system_id="a.example", client=CLIENT)
    write_managed(config, [blank], CLIENT)
    StateStore(config.database_path).record_scan([scan_result(blank, 50)])
    checked, other = export(seeded).json["technologies"]
    assert checked["status"] == "monitored" and checked["coverage"] == "coverage_unknown"
    assert checked["current_count"] == checked["window_count"] == 1
    assert checked["cves"][0]["applicability"] == "needs_review"
    assert not other["cves"] and other["status"] == "review"
    for text in (page(seeded).text, page(seeded, print="1").text, export(seeded, "csv").text,
                 products_page(seeded), products_page(seeded, view="tech")):
        assert "Possible matches need review" in text
        assert "No CVEs found yet" not in text
    tech = products_page(seeded, view="tech")
    assert tech.count("<strong>nginx</strong>") == 1 and "Critical" in tech and "Needs review" in tech
    book = load_workbook(BytesIO(export(seeded, "xlsx").data))
    try:
        assert "Possible matches need review" in book["Technologies"]["E8"].value
        assert book["CVEs"]["I8"].value == "needs_review"
        assert book["By site"]["G8"].value == 1
    finally:
        book.close()


@pytest.mark.parametrize("snapshot", [False, True])
def test_blank_inventory_cannot_explain_or_block_a_detected_version(snapshots_on, snapshot):
    from cvebeacon_extensions.contract import write_snapshot

    config, _, _, client = snapshots_on
    save_review(config, [PRODUCTS[0]])
    asset = Asset("w-nginx", "nginx", "nginx", system_id="a.example", client=CLIENT)
    if snapshot:
        write_snapshot(web_assets.paths(config, CLIENT)[1], [asset.to_dict()],
                       source_id="test-web", collector="web-detect")
    else:
        write_managed(config, [asset], CLIENT)
    StateStore(config.database_path).record_scan([scan_result(asset, 50)])
    data = config, client
    row = assert_unchecked(data, "unmonitored", "Ready to add")
    assert not row["inventory_versions"] and not row["covered_ids"]
    assert "Version change pending" not in products_page(data)


@pytest.mark.parametrize("field", ["asset_id", "system_id"])
def test_saved_observation_checks_embedded_id_and_site(seeded, field):
    config, _ = seeded
    save_review(config, [PRODUCTS[0]])
    asset = Asset("test", "nginx", "nginx", "1.25.3", system_id="a.example", client=CLIENT)
    write_managed(config, [asset], CLIENT)
    state = StateStore(config.database_path)
    state.record_scan([scan_result(asset, 50)])
    with state.transaction() as db:
        db.execute("UPDATE scan_assets SET payload_json=json_set(payload_json,?,'wrong')", ("$.asset." + field,))
    assert_unchecked(seeded, "awaiting_scan", "Awaiting scan")


def test_report_preserves_site_headers_beyond_detail_limit(seeded, monkeypatch):
    config, _ = seeded
    save_review(config, [PRODUCTS[0], dict(PRODUCTS[0], asset_id="next", hostname="z.example")])
    first = Asset("one", "nginx", "nginx", "1.25.3", system_id="a.example", client=CLIENT)
    second = replace(first, asset_id="two", system_id="z.example")
    write_managed(config, [first, second], CLIENT)
    StateStore(config.database_path).record_scan([scan_result(first), scan_result(second, 50)])
    monkeypatch.setattr(tech_report, "PAGE_ROWS", 1)
    for response in (page(seeded), page(seeded, print="1")):
        summary = response.text.partition('class="group-title">z.example</span>')[2].split("</summary>")[0]
        assert "1 detection" in summary and "1 CVE in window" in summary and "Critical" in summary
        assert id_for(50) not in response.text


def test_saved_expanded_label_keeps_web_pages_readable(seeded):
    config, client = seeded
    label = "㍿" * 31
    save_review(config, [PRODUCTS[0]], label)
    for section in ("products", "overview", "sites", "changes", "detection"):
        response = client.get("/web-assets/" + section, query_string={"client": label}, follow_redirects=True)
        assert response.status_code == 200 and label in response.text
        if section == "products":
            assert "nginx" in response.text and "Managed inventory coverage is unavailable" in response.text


def test_snapshot_paths_keep_known_results_and_warn_about_missing_scans(snapshots_on):
    config, _, _, client = snapshots_on
    save_snapshot(config, "one", "two", "three", client=CLIENT)
    save_review(config, [dict(PRODUCTS[0], asset_id=key) for key in ("one", "two", "three")])
    asset = Asset("one", "nginx", "nginx", "1.25.3", system_id=snapshot_system_id(CLIENT, "a.example"), client=CLIENT)
    StateStore(config.database_path).record_scan([scan_result(asset, 50),
                                                 scan_result(replace(asset, asset_id="two"), 50)])
    data = config, client
    rows = export(data).json["technologies"]
    known, = rows
    assert known["asset_ids"] == known["covered_ids"] == ["one", "three", "two"]
    assert known["window_count"] == 1 and known["coverage"] == "coverage_unknown"
    tech = products_page(data, view="tech")
    assert tech.count("<strong>nginx</strong>") == 1 and "Coverage unknown" in tech and "Critical" in tech
    assert "1 CVE in window" in page(data, print="1").text


def test_disabled_source_cannot_charge_the_limit_or_raise_severity(seeded, monkeypatch):
    config, _ = seeded
    save_review(config, [PRODUCTS[0]])
    asset = Asset("fresh", "nginx", "nginx", "1.25.3", system_id="a.example", client=CLIENT)
    write_managed(config, [asset], CLIENT)
    result = scan_result(asset, 50, 51)
    hidden = replace(result.findings[0], applicability=Applicability.NEEDS_REVIEW, reason=CVEDB_ONLY_REASON)
    visible = replace(result.findings[1], vulnerability=Vulnerability(id_for(51), published=day(), cvss_score=5.1))
    StateStore(config.database_path).record_scan([replace(result, findings=(hidden, visible))])
    monkeypatch.setattr(type(config), "cvedb_active", lambda self: False)
    monkeypatch.setattr(tech_report, "FINDINGS_CAP", 2)
    for text in (products_page(seeded), page(seeded, print="1").text):
        assert 'badge-medium">Medium' in text and 'badge-critical">Critical' not in text
    assert id_for(50) not in export(seeded, "csv").text
    monkeypatch.setattr(tech_report, "FINDINGS_CAP", 1)
    row, = export(seeded).json["technologies"]
    assert [finding["cve_id"] for finding in row["cves"]] == [id_for(51)]


def test_display_label_does_not_mask_exact_cpe_version(seeded):
    config, _ = seeded
    cpe = "cpe:2.3:a:acme:widget:4.2:*:*:*:*:*:*:*"
    item = dict(PRODUCTS[0], vendor="acme", product="widget", name="Widget", versions=["GA4"], cpe=cpe)
    save_review(config, [item])
    asset = Asset("widget", "acme", "widget", "4.2", cpe=cpe, system_id="a.example", client=CLIENT)
    write_managed(config, [asset], CLIENT)
    StateStore(config.database_path).record_scan([scan_result(asset, 50)])
    result, = export(seeded).json["technologies"]
    assert result["versions"] == ["4.2"] and result["current_count"] == 1
    text = products_page(seeded)
    assert "Version change pending" not in text and "1 CVE" in text and "GA4" in text


def test_site_totals_deduplicate_current_ids_before_window_filter(seeded):
    config, _ = seeded
    first = PRODUCTS[0]
    second = dict(first, asset_id="two", product="second", name="Second")
    save_review(config, [first, second])
    a = Asset("one", "nginx", "nginx", "1.25.3", system_id="a.example", client=CLIENT)
    b = replace(a, asset_id="two", product="second")
    write_managed(config, [a, b], CLIENT)
    StateStore(config.database_path).record_scan([scan_result(a, 50), scan_result(b, 50)])
    for args, count in [({"window": "all"}, 1), ({"window": "range", "from": day(8), "to": day(2)}, 0)]:
        book = load_workbook(BytesIO(export(seeded, "xlsx", **args).data))
        try:
            assert book["By site"]["E8"].value == count
            assert book["By site"]["F8"].value == 1
        finally:
            book.close()


_CPE = "cpe:2.3:a:nginx:nginx:*:*:*:*:*:*:*:*"
_NPM = {"ecosystem": "npm", "package": "nginx"}


@pytest.mark.parametrize("detection,inventory,expected", [
    ({}, {}, "monitored"),
    ({}, {"client": "Acme East"}, "ready"),
    ({}, {"client": "ACME"}, "monitored"),
    ({}, {"system_id": "A.EXAMPLE"}, "monitored"),
    ({}, {"system_id": "b.example"}, "ready"),
    ({}, {"system_id": ""}, "monitored"),
    ({}, {"system_id": "web01"}, "ready"),
    ({}, {"vendor": "NGINX", "product": "Nginx"}, "monitored"),
    ({}, {"vendor": "other"}, "ready"),
    ({}, {"product": "other"}, "ready"),
    ({"vendor": "banner"}, {}, "monitored"),
    ({"vendor": "file-name"}, {}, "monitored"),
    ({"cpe": _CPE}, {}, "monitored"),
    ({}, {"cpe": _CPE}, "monitored"),
    ({"cpe": _CPE}, {"cpe": _CPE, "vendor": "other"}, "monitored"),
    ({"cpe": _CPE}, {"cpe": _CPE.replace(":a:", ":o:")}, "ready"),
    ({"cpe": _CPE}, {"cpe": _CPE.replace("nginx:", "other:", 1)}, "ready"),
    (_NPM, {}, "monitored"),
    (_NPM, {"cpe": _CPE}, "monitored"),
    (_NPM, {"ecosystem": "npm", "vendor": "other"}, "monitored"),
    (_NPM, {"purl": "pkg:npm/nginx@1.25.3"}, "monitored"),
    (_NPM, {"ecosystem": "PyPI"}, "ready"),
    (_NPM, {"ecosystem": "npm", "product": "other"}, "ready"),
    ({}, {"ecosystem": "npm"}, "ready"),
    (dict(_NPM, package="@scope/pkg"), {"purl": "pkg:npm/%40scope/pkg@1.25.3", "product": ""}, "monitored"),
    (dict(_NPM, package="@scope/pkg"), {}, "monitored"),
    ({}, {"version": ""}, "ready"),
    ({"versions": [], "inventory": False}, {"version": ""}, "monitored"),
    ({"versions": ["GA4"]}, {}, "monitored"),
    ({"versions": ["1.25"]}, {}, "monitored"),
    ({"versions": ["1.25"]}, {"version": "1.25-rc1"}, "monitored"),
    ({"versions": ["1.25"]}, {"version": "1.250"}, "review"),
    ({}, {"version": "1.25"}, "review"),
    ({}, {"commit": "a" * 40, "repository": "https://example.com/repo"}, "ready"),
])
def test_product_matching(detection, inventory, expected):
    from cvebeacon.identity import normalize_asset

    product = dict(PRODUCTS[0], **detection)
    asset = Asset("imported", "nginx", "nginx", "1.25.3", system_id="a.example", client="Acme")
    asset = normalize_asset(replace(asset, **inventory))
    targets = tech_report.match_products("Acme", [product], {}, [asset])
    assert product["status"] == expected
    assert product["inventory_versions"] == ([asset.version] if expected == "review" else [])
    assert targets == ({"imported": asset} if expected == "monitored" else {})


def test_snapshot_must_be_enabled_and_have_a_site_in_this_detection():
    asset = Asset("w-nginx", "nginx", "nginx", "1.25.3", system_id=snapshot_system_id("Acme", "a.example"),
                  client="Acme")
    for enabled, key, matched in ((False, "w-nginx", False), (True, "unknown", False), (True, "w-nginx", True)):
        first = dict(PRODUCTS[0])
        other = dict(first, asset_id="second", hostname="b.example")
        tech_report.match_products("Acme", [first, other], {key: replace(asset, asset_id=key)} if enabled else {}, [])
        assert first["covered_ids"] == (["w-nginx"] if matched else [])
        assert not other["covered_ids"]


@pytest.mark.parametrize("hidden", [[], ["v3"]])
def test_endpoint_uses_only_releases_seen_for_its_product_on_its_site(hidden):
    items = [dict(PRODUCTS[0], asset_id=str(i), versions=versions)
             for i, versions in enumerate((hidden, ["1.4"], ["2.0"]))]
    items.extend([dict(items[0], asset_id="extra", hostname="b.example", versions=["3.0"]),
                  dict(items[0], asset_id="different", product="other", versions=["3.0"])])
    assets = [Asset(v, "nginx", "nginx", v, client="Acme") for v in ("1.4.3", "2.0", "3.0")]
    tech_report.match_products("Acme", items, {}, assets)
    assert sorted(items[0]["covered_ids"]) == ["1.4.3", "2.0"]
    assert items[1]["covered_ids"] == ["1.4.3"]
    assert items[2]["covered_ids"] == ["2.0"]
    assert items[3]["covered_ids"] == ["3.0"]


@pytest.mark.parametrize("first,second", [
    ({"cpe": _CPE}, {"cpe": _CPE.replace(":a:", ":o:")}),
    (_NPM, dict(_NPM, package="other")),
])
def test_distinct_identities_do_not_share_endpoint_versions(first, second):
    hidden = dict(PRODUCTS[0], versions=[], **first)
    other = dict(PRODUCTS[0], asset_id="second", versions=["2.6"], **second)
    asset = Asset("imported", "nginx", "nginx", "1.4", client="Acme")
    tech_report.match_products("Acme", [hidden, other], {}, [asset])
    assert hidden["covered_ids"] == ["imported"]
    assert other["inventory_versions"] == ["1.4"]


def test_products_read_findings_only_for_displayed_rows_and_all_their_sites(seeded, monkeypatch):
    from cvebeacon import dashboard_web

    config, _ = seeded
    items = [dict(PRODUCTS[0], asset_id=key, hostname=site, name=name, product=name)
             for key, site, name in (("x", "a.example", "alpha"), ("y", "b.example", "alpha"),
                                     ("z", "c.example", "beta"))]
    save_review(config, items)
    assets = [Asset(p["asset_id"], "nginx", p["name"], "1.25.3", system_id=p["hostname"], client=CLIENT)
              for p in items]
    write_managed(config, assets, CLIENT)
    StateStore(config.database_path).record_scan([scan_result(a, i) for i, a in enumerate(assets, 50)])
    monkeypatch.setattr(dashboard_web, "_ROW_LIMIT", 1)
    selected = []
    read = tech_report._read_findings

    def observe(path, targets, **kwargs):
        selected.append(set(targets))
        return read(path, targets, **kwargs)

    monkeypatch.setattr(tech_report, "_read_findings", observe)
    assert "1 CVE</a>" in products_page(seeded)
    assert "2 CVEs" in products_page(seeded, view="tech")
    assert selected == [{"x"}, {"x", "y"}]


@pytest.mark.parametrize("count", [1000, 1001])
def test_products_count_every_detection_across_pages(seeded, count):
    config, browser = seeded
    save_review(config, [dict(PRODUCTS[0], asset_id=f"p{i}", name=f"product {i}", product=f"product {i}")
                         for i in range(count)])
    for view in ("site", "category", "tech"):
        text = browser.get("/web-assets/products", query_string={"client": CLIENT, "view": view}).text
        if view == "tech":
            assert f"{count} detections · {count} technologies · 1 site." in text
        else:
            assert f"Showing {count} of {count} products." in text
        assert "only the first 1,000" not in text


@pytest.mark.parametrize("found", [(), (50,)])
def test_technology_view_names_the_sites_that_are_not_monitored(seeded, found):
    config, _ = seeded
    save_review(config, [dict(PRODUCTS[0], asset_id="a", hostname="a.example"),
                         dict(PRODUCTS[0], asset_id="b", hostname="b.example", versions=[])])
    asset = Asset("current", "nginx", "nginx", "1.25.3", system_id="a.example", client=CLIENT)
    write_managed(config, [asset], CLIENT)
    text = products_page(seeded, view="tech")
    assert "Awaiting scan · Not monitored on 1 of 2 sites" in text
    StateStore(config.database_path).record_scan([scan_result(asset, *found)])
    text = products_page(seeded, view="tech")
    assert "Coverage unknown · Not monitored on 1 of 2 sites" in text and "No CVEs found yet" not in text
    assert ("1 CVE</a>" in text) == bool(found)
    text = products_page(seeded)
    assert "Not monitored on" not in text and ("No CVEs found yet" in text) != bool(found)


def test_products_ignore_an_impossible_stored_score(seeded):
    config, _ = seeded
    save_review(config, [PRODUCTS[0]])
    asset = Asset("current", "nginx", "nginx", "1.25.3", client=CLIENT)
    write_managed(config, [asset], CLIENT)
    StateStore(config.database_path).record_scan([scan_result(asset, 50, 51)])
    with closing(sqlite3.connect(config.database_path)) as db, db:
        for number, score in ((50, 12), (51, 5.0)):
            db.execute("UPDATE current_findings SET payload_json=json_set(payload_json,'$.vulnerability.cvss_score',?) "
                       "WHERE cve_id=?", (score, id_for(number)))
    found = tech_report._read_findings(config.database_path, {"current": asset}, summary=True)[0]
    assert found["current"].top == 5.0 and len(found["current"]) == 2


def test_matched_group_keeps_only_scanned_versions_with_its_results(seeded):
    config, _ = seeded
    save_review(config, [PRODUCTS[0], dict(PRODUCTS[0], asset_id="extra", versions=["2.6"])])
    matched = Asset("current", "nginx", "nginx", "1.25.3", client=CLIENT)
    old = replace(matched, asset_id="old", version="1.4")
    write_managed(config, [matched, old], CLIENT)
    StateStore(config.database_path).record_scan([scan_result(matched, 50), scan_result(old, 51)])
    row, = export(seeded).json["technologies"]
    assert row["coverage"] == "coverage_unknown" and not row["inventory_versions"]
    assert row["versions"] == ["1.25.3"] and [c["cve_id"] for c in row["cves"]] == [id_for(50)]
    assert "detected 2.6, inventory 1.4" in products_page(seeded)


def test_by_technology_pages_keep_cve_details_filters_and_totals(seeded, monkeypatch):
    from cvebeacon import dashboard_web

    monkeypatch.setattr(dashboard_web, "_ROW_LIMIT", 2)
    query = dict(view="tech", window="all", show_empty="1")
    text = page(seeded, **query).text
    rows = []
    totals = []
    for number in range(1, 7):
        visible = re.findall(r'<th role="rowheader" scope="row" class="tech-report-name"[^>]*>(.*?)</th>', text)
        noun = "detection" if len(visible) == 1 else "detections"
        totals.append(int(re.search(rf"Page {number} of (\d+) · {len(visible)} {noun} on this page", text)[1]))
        assert 'Showing 6 of 6 detections' not in text and '6 detections at 3 sites' in text
        rows.extend(visible)
        link = re.search(r'href="([^"]+)">Next</a>', text)
        if not link:
            break
        url = unescape(link[1])
        values = parse_qs(urlsplit(url).query)
        assert values["view"] == ["tech"] and values["window"] == ["all"]
        assert values["client"] == [CLIENT] and values["page"] == [str(number + 1)]
        text = seeded[1].get(url).text
        assert ">Previous</a>" in text
    assert len(totals) > 1 and set(totals) == {len(totals)}
    for value in ("1000000", "9" * 5000):
        assert f"Page {len(totals)} of {len(totals)}" in page(seeded, **query, page=value).text
    for value in ("-2", "1e9", "２", "0000001"):
        assert f"Page 1 of {len(totals)}" in page(seeded, **query, page=value).text
    last = re.search(r'href="([^"]+)">Last</a>', page(seeded, **query).text)
    assert last and len(totals) > 2
    end = seeded[1].get(unescape(last[1])).text
    assert f"Page {len(totals)} of {len(totals)}" in end
    first = re.search(r'href="([^"]+)">First</a>', end)
    assert first and f"Page 1 of {len(totals)}" in seeded[1].get(unescape(first[1])).text
    assert parse_qs(urlsplit(unescape(last[1])).query) == values
    exported = export(seeded, **query).json["technologies"]
    assert [unescape(row) for row in rows] == [item["technology"] for item in exported]
    assert page(seeded, **query, print="1").text.count('class="report-tech-card"') == len(rows)


def test_confidence_uses_product_colours_and_whole_heading(seeded):
    assert "badge-conf-high" in page(seeded).text
    css = seeded[1].get("/static/tech_report.css").text
    for view in ("site", "flat"):
        rule = re.search(rf"\.tech-report-{view}-table thead th\.tech-report-confidence-col {{([^}}]+)}}", css)
        assert rule and "white-space: nowrap" in rule[1]
    badges = re.search(r"\.tech-report-table \.badge \{([^}]+)\}", css)
    assert badges and "max-width: 100%" in badges[1] and "white-space: normal" in badges[1]


def test_detection_counts_keep_export_fields(seeded):
    assert "6 detections at 3 sites" in page(seeded, window="all").text
    assert "6 detections · 3 sites" in page(seeded, window="all", print="1").text
    assert len(export(seeded, window="all").json["technologies"]) == 6
    book = load_workbook(BytesIO(export(seeded, "xlsx", window="all").data))
    assert book["Technologies"]["A6"].value == "Detections"
    assert book["Technologies"]["B6"].value == 6
    assert book["By site"]["C7"].value == "Technology rows"


def test_report_distinguishes_hidden_detections(seeded):
    assert "Before hiding detections with no CVEs" in page(seeded, show_empty="0").text
    assert "Before hiding detections" not in page(seeded).text


@pytest.mark.parametrize("printable", ["0", "1"])
def test_report_with_unreadable_managed_inventory(seeded, printable):
    config, _ = seeded
    path = config.inventory_directory / f"{managed_client_key(CLIENT)}.json"
    web_assets.replace_bytes(path, b"invalid")
    text = page(seeded, print=printable, status="ready").text
    assert "Managed inventory coverage is unavailable." in text and "=nginx" in text
    for claim in ("Not monitored ·", " not monitored", "Ready to add", "not covered by CVE scans",
                  "add technologies to inventory"):
        assert claim not in text


@pytest.mark.parametrize("view", ["site", "tech"])
def test_scoped_limit_is_inclusive_for_reports_and_products(seeded, monkeypatch, view):
    two_technologies(seeded[0])
    full = export(seeded, window="all")
    total = sum(row["current_count"] for row in full.json["technologies"])
    monkeypatch.setattr(tech_report, "FINDINGS_CAP", total)
    result = export(seeded, window="all")
    assert "X-CVEBeacon-Report-Truncated" not in result.headers
    assert result.json["technologies"] == full.json["technologies"]
    assert "Coverage unknown" not in products_page(seeded, view=view)
    monkeypatch.setattr(tech_report, "FINDINGS_CAP", total - 1)
    expected = f"Showing results from {total - 1} of {total} findings."
    assert expected in products_page(seeded, view=view)
    assert expected in page(seeded, window="all", view=view).text
    assert expected in export(seeded, "csv", window="all").headers["X-CVEBeacon-Report-Notices"]


def test_export_detail_limit_is_counted_in_every_format(seeded, monkeypatch):
    monkeypatch.setattr(tech_report, "EXPORT_CVES", 2)
    assert "Exports include the first 2 of 3 matching CVE entries." in page(seeded).text
    notice = "Showing 2 of 3 matching CVE entries."
    assert notice in export(seeded).json["notices"]
    assert notice in export(seeded, "csv").headers["X-CVEBeacon-Report-Notices"]
    book = load_workbook(BytesIO(export(seeded, "xlsx").data))
    try:
        assert ("Notices", notice) in book["Technologies"].iter_rows(max_col=2, values_only=True)
    finally:
        book.close()
