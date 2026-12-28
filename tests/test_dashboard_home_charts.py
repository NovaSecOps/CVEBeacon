"""Home severity and coverage chart counts, states and accessible markup."""

from dataclasses import asdict
from datetime import datetime, timedelta, timezone
from html.parser import HTMLParser
import hashlib
import json
import os
import re

import pytest

from cvebeacon import dashboard, dashboard_setup
from cvebeacon.config import load_config
from cvebeacon.errors import StateError
from cvebeacon.models import Applicability as A, Asset, Finding, QueryResult, Vulnerability, utc_now
from cvebeacon.private_storage import private_directory
from cvebeacon.state import StateStore
from cvebeacon.web_assets import save_allowlist


@pytest.fixture(autouse=True)
def _no_host_scheduler(monkeypatch):
    monkeypatch.setattr(dashboard_setup, "schedule_scan_state", lambda config: "none")


def make_home(tmp_path, *, inventory=True, web_snapshots=False, watch_enabled=False):
    config_path = tmp_path / "config.toml"
    text = "[state]\ndatabase = 'state.db'\n[output]\ndirectory = 'reports'\n"
    if inventory:
        text += "[inventory]\npath = 'inventory.csv'\n"
        if web_snapshots:
            text += "web_snapshots = true\n"
    if watch_enabled:
        text += "[watch]\nenabled = true\n"
    text += "[sources]\n" + "\n".join(
        f"{name}_enabled = false"
        for name in ("nvd", "cve", "euvd", "cisa_kev", "eu_kev", "epss")
    ) + "\n"
    config_path.write_text(text, encoding="utf-8", newline="\n")
    if inventory:
        (tmp_path / "inventory.csv").write_text(
            "asset_id,vendor,product,version\na,Acme,Widget,1\n",
            encoding="utf-8",
            newline="\n",
        )
    config = load_config(config_path)
    app = dashboard.create_app(config)
    return config, app.test_client()


def make_finding(asset, identifier, score, applicability=A.AFFECTED):
    vulnerability = Vulnerability(
        cve_id=identifier,
        summary="Synthetic finding",
        cvss_score=score,
    )
    return Finding(asset, vulnerability, applicability, "high", "Synthetic evidence")


def record_scan(config, grouped_findings):
    results = [
        QueryResult(asset, tuple(findings), ())
        for asset, findings in grouped_findings
    ]
    StateStore(config.database_path).record_scan(results)


def chart_fragment(page):
    marker = 'id="home-severity-chart-card"'
    if marker not in page:
        return ""
    start = page.rfind("<section", 0, page.index(marker))
    end = page.find("</section>", page.index(marker)) + len("</section>")
    return page[start:end]


class ChartMarkup(HTMLParser):
    def __init__(self):
        super().__init__()
        self.ids = []
        self.images = []
        self.title_ids = set()
        self.desc_ids = set()
        self.bar_values = []
        self.tables = []
        self.table_rows = None
        self.in_tbody = False
        self.current_row = None
        self.current_cell = None
        self.capture_class = None
        self.capture_text = []
        self.style_attribute = False
        self.style_element = False
        self.inline_scripts = []

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if "id" in attrs:
            self.ids.append(attrs["id"])
        if tag == "svg" and attrs.get("role") == "img":
            self.images.append(attrs)
        if tag == "title" and attrs.get("id"):
            self.title_ids.add(attrs["id"])
        if tag == "desc" and attrs.get("id"):
            self.desc_ids.add(attrs["id"])
        if any(name.lower() == "style" for name, _ in attrs.items()):
            self.style_attribute = True
        if tag == "style":
            self.style_element = True
        if tag == "script" and "src" not in attrs:
            self.inline_scripts.append(attrs)
        if tag == "text" and "home-chart-bar-value" in attrs.get("class", "").split():
            self.capture_class = "bar-value"
            self.capture_text = []
        if tag == "table":
            self.table_rows = []
        elif tag == "tbody":
            self.in_tbody = True
        elif tag == "tr" and self.in_tbody:
            self.current_row = []
        elif tag in {"td", "th"} and self.current_row is not None:
            self.current_cell = []

    def handle_data(self, data):
        if self.capture_class:
            self.capture_text.append(data)
        if self.current_cell is not None:
            self.current_cell.append(data)

    def handle_endtag(self, tag):
        if tag == "text" and self.capture_class:
            self.bar_values.append("".join(self.capture_text).strip())
            self.capture_class = None
        elif tag in {"td", "th"} and self.current_cell is not None:
            self.current_row.append("".join(self.current_cell).strip())
            self.current_cell = None
        elif tag == "tr" and self.current_row is not None:
            self.table_rows.append(self.current_row)
            self.current_row = None
        elif tag == "tbody":
            self.in_tbody = False
        elif tag == "table" and self.table_rows is not None:
            self.tables.append(self.table_rows)
            self.table_rows = None


def test_severity_bands_count_only_affected_current_findings_and_sum_to_card(tmp_path):
    config, client = make_home(tmp_path)
    asset = Asset("a", "Acme", "Widget", "1")
    changed = Asset("changed", "Acme", "Other", "1")
    (tmp_path / "inventory.csv").write_text(
        "asset_id,vendor,product,version\na,Acme,Widget,1\nchanged,Acme,Other,2\n",
        encoding="utf-8",
        newline="\n",
    )
    findings = [
        make_finding(asset, "CVE-2026-0001", 9.0),
        make_finding(asset, "CVE-2026-0002", 7.0),
        make_finding(asset, "CVE-2026-0003", 4.0),
        make_finding(asset, "CVE-2026-0004", 0.1),
        make_finding(asset, "CVE-2026-0005", 0),
        make_finding(asset, "CVE-2026-0006", None),
        make_finding(asset, "CVE-2026-0007", 9.8, A.NEEDS_REVIEW),
        make_finding(asset, "CVE-2026-0008", 9.8, A.NOT_AFFECTED),
    ]
    record_scan(config, [(asset, findings), (changed, [make_finding(changed, "CVE-2026-0009", 9.8)])])

    # This is an obsolete alias row. StateStore.dashboard_snapshot() excludes it.
    superseded = make_finding(asset, "CVE-2026-0010", 9.9).to_dict()
    store = StateStore(config.database_path)
    timestamp = utc_now().isoformat()
    with store.transaction() as db:
        db.execute(
            "INSERT INTO current_findings VALUES (?,?,?,?,?,?)",
            ("a", "CVE-2026-0010", timestamp, timestamp, "superseded", json.dumps(superseded)),
        )
        db.execute(
            "INSERT INTO advisory_aliases(asset_id,alias,primary_id) VALUES (?,?,?)",
            ("a", "CVE-2026-0010", "CVE-2026-0001"),
        )

    page = client.get("/").text
    chart = chart_fragment(page)
    assert chart
    parser = ChartMarkup()
    parser.feed(chart)
    expected_bands = [
        ("Critical", "1"),
        ("High", "1"),
        ("Medium", "1"),
        ("Low", "1"),
        ("None", "1"),
        ("Unknown score", "1"),
    ]
    assert parser.bar_values == [value for _label, value in expected_bands]
    assert parser.tables == [[list(pair) for pair in expected_bands]]
    assert sum(map(int, parser.bar_values)) == 6
    assert '<span class="stat-value">6</span><span class="stat-label">Affected findings</span>' in page


def test_valid_empty_severity_chart_keeps_six_zero_bands_and_explains_empty(tmp_path):
    config, client = make_home(tmp_path)
    asset = Asset("a", "Acme", "Widget", "1")
    record_scan(config, [(asset, [])])
    chart = chart_fragment(client.get("/").text)
    assert chart
    parser = ChartMarkup()
    parser.feed(chart)
    assert parser.bar_values == ["0"] * 6
    assert "No affected findings recorded for this inventory." in chart


@pytest.mark.parametrize(
    ("state", "expected"),
    [
        ("no_inventory", "No inventory is set up yet."),
        ("unreadable", "Could not check."),
        ("no_scan", "No scan results recorded"),
    ],
)
def test_uncheckable_severity_chart_reuses_inventory_states_without_bars_or_zero(
    tmp_path, state, expected
):
    _config, client = make_home(
        tmp_path,
        inventory=state != "no_inventory",
        watch_enabled=state == "no_inventory",
    )
    if state == "unreadable":
        (tmp_path / "inventory.csv").write_text("not a valid inventory\n", encoding="utf-8", newline="\n")

    page = client.get("/").text
    chart = chart_fragment(page)
    if state == "unreadable":
        assert expected in chart
    else:
        assert page.count(expected) == 1 and not chart
    assert "<rect" not in chart
    assert not re.search(r">\s*0\s*</(?:text|td|span)>|\bCount:? 0\b", chart)


def test_stale_chart_leaves_the_warning_at_the_top_and_says_where_its_counts_come_from(tmp_path):
    config, client = make_home(tmp_path)
    asset = Asset("a", "Acme", "Widget", "1")
    record_scan(config, [(asset, [make_finding(asset, "CVE-2026-0200", 8.0)])])
    old = (utc_now() - timedelta(days=2)).isoformat()
    with StateStore(config.database_path).transaction() as db:
        db.execute("UPDATE runs SET completed_at=?", (old,))
    chart = chart_fragment(client.get("/").text)
    assert chart
    parser = ChartMarkup()
    parser.feed(chart)
    labels = ["Critical", "High", "Medium", "Low", "None", "Unknown score"]
    values = ["Not known", "1", "Not known", "Not known", "Not known", "Not known"]
    assert re.findall(r'<text class="home-chart-category"[^>]*>([^<]+)</text>', chart) == labels
    assert parser.bar_values == values
    assert parser.tables == [[[label, value] for label, value in zip(labels, values)]]
    assert "From the last stored result. It may be incomplete." in chart
    assert "Stale scan data" not in chart
    assert client.get("/").text.count("Stale scan data") == 1


def test_readable_partial_web_snapshot_counts_findings_in_the_chart(tmp_path):
    config, client = make_home(tmp_path, web_snapshots=True)
    asset = Asset("a", "Acme", "Widget", "1")
    record_scan(config, [(asset, [make_finding(asset, "CVE-2026-0300", 9.0)])])
    snapshots = config.database_path.parent / "web-inventory"
    private_directory(snapshots, owner_only=True)
    snapshot = snapshots / "partial.json"
    save_allowlist(snapshot, [dict(asset_id="web-item", vendor="Acme", product="Part", version="1")])
    timestamp = utc_now().isoformat()
    save_allowlist(snapshot.with_name(snapshot.name + ".manifest.json"), {
        "contract": "cvebeacon.inventory.v1",
        "collector": "web-detect",
        "collector_version": "0.1.0",
        "source_id": "test-web",
        "generated_at": timestamp,
        "observed_at": timestamp,
        "sha256": hashlib.sha256(snapshot.read_bytes()).hexdigest(),
        "record_count": 1,
        "status": "partial",
        "omissions": ["blocked"],
    })

    page = client.get("/").text
    chart = chart_fragment(page)
    assert chart
    parser = ChartMarkup()
    parser.feed(chart)
    assert parser.bar_values == ["1", "0", "0", "0", "0", "0"]
    assert "Could not check" not in chart


def test_severity_chart_svg_ids_accessibility_table_and_no_inline_markup(tmp_path):
    config, client = make_home(tmp_path)
    asset = Asset("a", "Acme", "Widget", "1")
    record_scan(config, [(asset, [make_finding(asset, "CVE-2026-0400", None)])])
    page = client.get("/").text
    chart = chart_fragment(page)
    parser = ChartMarkup()
    parser.feed(chart)
    assert len(parser.images) == 1
    image = parser.images[0]
    assert image.get("id") == "home-severity-chart"
    assert image.get("aria-labelledby", "").split() == [
        "home-severity-chart-title", "home-severity-chart-desc"
    ]
    assert "home-severity-chart-title" in parser.title_ids
    assert "home-severity-chart-desc" in parser.desc_ids
    page_parser = ChartMarkup()
    page_parser.feed(page)
    assert len(page_parser.ids) == len(set(page_parser.ids))
    assert "Severity band" in chart and "Affected findings (count)" in chart
    assert parser.tables == [[
        ["Critical", "0"],
        ["High", "0"],
        ["Medium", "0"],
        ["Low", "0"],
        ["None", "0"],
        ["Unknown score", "1"],
    ]]
    assert "<details" in chart and "<details open" not in chart
    assert "<caption>" in chart
    assert not parser.style_attribute
    assert not parser.style_element
    assert not parser.inline_scripts
    assert "default-src 'none'; style-src 'self'; script-src 'self'" in client.get("/").headers[
        "Content-Security-Policy"
    ]


_POSIX_PERMISSIONS = pytest.mark.skipif(
    os.name == "nt" or (hasattr(os, "geteuid") and os.geteuid() == 0),
    reason="needs POSIX permission checks as a non-root user",
)


def _assert_chart_is_could_not_check(page):
    chart = chart_fragment(page)
    assert chart
    assert "Could not check." in chart
    assert "<rect" not in chart
    assert not re.search(r">\s*0\s*</(?:text|td|span)>|\bCount:? 0\b", chart)
    assert (
        '<span class="stat-value">Could not check</span>'
        '<span class="stat-label">Affected findings</span>'
    ) in page


@_POSIX_PERMISSIONS
def test_unsearchable_web_snapshot_folder_shows_could_not_check_in_chart(tmp_path):
    config, client = make_home(tmp_path, web_snapshots=True)
    asset = Asset("a", "Acme", "Widget", "1")
    record_scan(config, [(asset, [make_finding(asset, "CVE-2026-0500", 9.0)])])
    snapshots = config.database_path.parent / "web-inventory"
    snapshots.mkdir()
    snapshots.chmod(0)
    try:
        page = client.get("/").text
    finally:
        snapshots.chmod(0o700)
    _assert_chart_is_could_not_check(page)


@_POSIX_PERMISSIONS
def test_unreadable_managed_inventory_shows_could_not_check_in_chart(tmp_path):
    config, client = make_home(tmp_path)
    asset = Asset("a", "Acme", "Widget", "1")
    record_scan(config, [(asset, [make_finding(asset, "CVE-2026-0600", 9.0)])])
    private_directory(config.inventory_directory, owner_only=True)
    managed = config.inventory_directory / "unassigned.json"
    managed.write_text(
        json.dumps([asdict(Asset("managed", "Acme", "Widget", "1"))]),
        encoding="utf-8",
        newline="\n",
    )
    managed.chmod(0)
    try:
        page = client.get("/").text
    finally:
        managed.chmod(0o600)
    _assert_chart_is_could_not_check(page)


def test_unreadable_scan_data_shows_could_not_check_in_chart(tmp_path, monkeypatch):
    _config, client = make_home(tmp_path)

    def unreadable(_store, **_kwargs):
        raise StateError("private scan database detail")

    monkeypatch.setattr(StateStore, "dashboard_snapshot", unreadable)
    page = client.get("/").text
    _assert_chart_is_could_not_check(page)
    assert "private scan database detail" not in page


def insert_run(
    database_path,
    *,
    run_id,
    completed_at,
    status="completed",
    asset_count=1,
    coverage_unknown_count=0,
):
    store = StateStore(database_path)
    store.initialize()
    with store.transaction() as db:
        db.execute(
            "INSERT INTO runs"
            "(run_id,started_at,completed_at,status,asset_count,finding_count,coverage_unknown_count)"
            " VALUES (?,?,?,?,?,?,?)",
            (
                run_id,
                completed_at,
                completed_at,
                status,
                asset_count,
                0,
                coverage_unknown_count,
            ),
        )


def coverage_chart_fragment(page):
    marker = 'id="home-coverage-chart-card"'
    if marker not in page:
        return ""
    start = page.rfind("<section", 0, page.index(marker))
    end = page.find("</section>", page.index(marker)) + len("</section>")
    return page[start:end]


class CoverageChartMarkup(HTMLParser):
    def __init__(self):
        super().__init__()
        self.ids = []
        self.images = []
        self.title_ids = set()
        self.desc_ids = set()
        self.point_values = []
        self.point_cx = []
        self.point_classes = []
        self.point_count = 0
        self.key_marker_count = 0
        self.titles = []
        self.title_parts = None
        self.week_labels = []
        self.week_label_x = []
        self.texts = []
        self.text_attrs = None
        self.text_parts = []
        self.line_paths = []
        self.tables = []
        self.table_rows = None
        self.in_tbody = False
        self.current_row = None
        self.current_cell = None
        self.capture_class = None
        self.capture_text = []
        self.style_attribute = False
        self.style_element = False
        self.inline_scripts = []

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if "id" in attrs:
            self.ids.append(attrs["id"])
        if tag == "svg" and attrs.get("role") == "img":
            self.images.append(attrs)
        if tag == "title" and attrs.get("id"):
            self.title_ids.add(attrs["id"])
        if tag == "title":
            self.title_parts = []
        if tag == "desc" and attrs.get("id"):
            self.desc_ids.add(attrs["id"])
        if any(name.lower() == "style" for name, _ in attrs.items()):
            self.style_attribute = True
        if tag == "style":
            self.style_element = True
        if tag == "script" and "src" not in attrs:
            self.inline_scripts.append(attrs)
        classes = attrs.get("class", "").split()
        if tag == "text":
            self.text_attrs = attrs
            self.text_parts = []
        if tag == "text" and {"home-chart-point-value", "home-chart-incomplete"} & set(classes):
            self.capture_class = "point"
            self.capture_text = []
        if tag == "text" and "home-chart-week" in classes:
            self.capture_class = "week"
            self.capture_text = []
            self.week_label_x.append(attrs.get("x"))
        if tag == "circle" and "home-chart-point" in classes:
            self.point_count += 1
            self.point_cx.append(attrs.get("cx"))
            self.point_classes.append(attrs.get("class", ""))
        if tag == "circle" and "home-chart-key-marker" in classes:
            self.key_marker_count += 1
        if tag == "path" and "home-chart-line" in classes:
            self.line_paths.append(attrs.get("d", ""))
        if tag == "table":
            self.table_rows = []
        elif tag == "tbody":
            self.in_tbody = True
        elif tag == "tr" and self.in_tbody:
            self.current_row = []
        elif tag in {"td", "th"} and self.current_row is not None:
            self.current_cell = []

    def handle_data(self, data):
        if self.text_attrs is not None:
            self.text_parts.append(data)
        if self.title_parts is not None:
            self.title_parts.append(data)
        if self.capture_class:
            self.capture_text.append(data)
        if self.current_cell is not None:
            self.current_cell.append(data)

    def handle_endtag(self, tag):
        if tag == "title" and self.title_parts is not None:
            self.titles.append("".join(self.title_parts).strip())
            self.title_parts = None
        elif tag == "text":
            if self.text_attrs is not None:
                self.texts.append({
                    "attrs": self.text_attrs,
                    "text": "".join(self.text_parts).strip(),
                })
                self.text_attrs = None
                self.text_parts = []
            if self.capture_class == "point":
                self.point_values.append("".join(self.capture_text).strip())
                self.capture_class = None
            elif self.capture_class == "week":
                self.week_labels.append("".join(self.capture_text).strip())
                self.capture_class = None
        elif tag in {"td", "th"} and self.current_cell is not None:
            self.current_row.append("".join(self.current_cell).strip())
            self.current_cell = None
        elif tag == "tr" and self.current_row is not None:
            self.table_rows.append(self.current_row)
            self.current_row = None
        elif tag == "tbody":
            self.in_tbody = False
        elif tag == "table" and self.table_rows is not None:
            self.tables.append(self.table_rows)
            self.table_rows = None


def text_extent(node):
    """Approximate an SVG text node's horizontal extent at 8 units per character."""
    width = len(node["text"]) * 8
    x = float(node["attrs"]["x"])
    anchor = node["attrs"].get("text-anchor", "start")
    if anchor == "middle":
        return x - width / 2, x + width / 2
    if anchor == "end":
        return x - width, x
    return x, x + width


def text_box(node):
    """Approximate an SVG text node's box: 8 units per character, 13 units tall."""
    left, right = text_extent(node)
    baseline = float(node["attrs"]["y"])
    return left, right, baseline - 13, baseline


def test_coverage_weeks_choose_latest_run_in_each_week_and_leave_gaps(tmp_path):
    database = tmp_path / "state.db"
    insert_run(database, run_id="week-older", completed_at="2026-11-23T08:00:00+00:00",
               coverage_unknown_count=5)
    insert_run(database, run_id="week-newer", completed_at="2026-11-25T08:00:00+00:00",
               coverage_unknown_count=2)
    insert_run(database, run_id="tie-a", completed_at="2026-11-18T08:00:00+00:00",
               coverage_unknown_count=4)
    insert_run(database, run_id="tie-b", completed_at="2026-11-18T08:00:00+00:00",
               coverage_unknown_count=6)

    now = datetime(2026, 11, 26, 12, 0, tzinfo=timezone.utc)
    rows = StateStore(database).dashboard_snapshot(
        include_coverage_weeks=True, now=now
    )["coverage_weeks"]

    assert [row["week"] for row in rows] == ["2026-11-16", "2026-11-23"]
    assert rows[0]["completed_at"] == "2026-11-18T08:00:00+00:00"
    assert rows[0]["status"] == "completed"
    assert rows[0]["asset_count"] == 1
    assert rows[0]["coverage_unknown_count"] == 6
    assert rows[1]["coverage_unknown_count"] == 2
    # The week of 9 November had no run, so it is absent rather than zero.
    assert "2026-11-09" not in {row["week"] for row in rows}


def test_coverage_weeks_choose_the_later_run_within_the_same_second(tmp_path):
    database = tmp_path / "state.db"
    insert_run(
        database,
        run_id="zzzz-earlier",
        completed_at="2026-11-25T10:00:00.100000+00:00",
        coverage_unknown_count=1,
    )
    insert_run(
        database,
        run_id="aaaa-later",
        completed_at="2026-11-25T10:00:00.900000+00:00",
        coverage_unknown_count=9,
    )

    now = datetime(2026, 11, 26, 12, 0, tzinfo=timezone.utc)
    rows = StateStore(database).dashboard_snapshot(
        include_coverage_weeks=True, now=now
    )["coverage_weeks"]

    assert len(rows) == 1
    assert rows[0]["week"] == "2026-11-23"
    assert rows[0]["completed_at"] == "2026-11-25T10:00:00.900000+00:00"
    assert rows[0]["coverage_unknown_count"] == 9


def test_coverage_weeks_exclude_a_run_after_now_in_the_same_second(tmp_path):
    database = tmp_path / "state.db"
    insert_run(
        database,
        run_id="future",
        completed_at="2026-11-26T12:00:00.900000+00:00",
        coverage_unknown_count=1,
    )

    now = datetime(2026, 11, 26, 12, 0, 0, 100000, tzinfo=timezone.utc)
    rows = StateStore(database).dashboard_snapshot(
        include_coverage_weeks=True, now=now
    )["coverage_weeks"]

    assert rows == []


def test_coverage_weeks_exclude_a_run_thirteen_weeks_old(tmp_path):
    database = tmp_path / "state.db"
    now = datetime(2026, 11, 26, 12, 0, tzinfo=timezone.utc)
    for offset in range(12):
        insert_run(
            database,
            run_id=f"week-{offset}",
            completed_at=(now - timedelta(weeks=offset)).isoformat(),
            coverage_unknown_count=offset,
        )
    insert_run(
        database,
        run_id="too-old",
        completed_at=(now - timedelta(weeks=13)).isoformat(),
        coverage_unknown_count=99,
    )

    rows = StateStore(database).dashboard_snapshot(
        include_coverage_weeks=True, now=now
    )["coverage_weeks"]

    assert len(rows) == 12
    assert rows[0]["week"] == "2026-09-07"
    assert rows[-1]["week"] == "2026-11-23"
    assert "2026-08-31" not in {row["week"] for row in rows}
    assert 99 not in {row["coverage_unknown_count"] for row in rows}


def test_coverage_weeks_do_not_split_at_new_year(tmp_path):
    database = tmp_path / "state.db"
    insert_run(database, run_id="new-year-eve", completed_at="2026-12-31T23:00:00+00:00",
               coverage_unknown_count=2)
    insert_run(database, run_id="new-year-day", completed_at="2027-01-01T00:30:00+00:00",
               coverage_unknown_count=5)
    insert_run(database, run_id="sunday", completed_at="2027-01-03T23:00:00+00:00",
               coverage_unknown_count=7)
    insert_run(database, run_id="monday", completed_at="2027-01-04T00:30:00+00:00",
               coverage_unknown_count=3)

    now = datetime(2027, 1, 7, 12, 0, tzinfo=timezone.utc)
    rows = StateStore(database).dashboard_snapshot(
        include_coverage_weeks=True, now=now
    )["coverage_weeks"]

    assert [row["week"] for row in rows] == ["2026-12-28", "2027-01-04"]
    assert rows[0]["completed_at"] == "2027-01-03T23:00:00+00:00"
    assert rows[0]["coverage_unknown_count"] == 7
    assert rows[1]["completed_at"] == "2027-01-04T00:30:00+00:00"
    assert rows[1]["coverage_unknown_count"] == 3


def test_coverage_chart_plots_a_failed_run_with_warnings_as_incomplete(tmp_path):
    config, client = make_home(tmp_path)
    now = utc_now()
    insert_run(config.database_path, run_id="current", completed_at=now.isoformat(),
               coverage_unknown_count=3)
    insert_run(config.database_path, run_id="failed", completed_at=(now - timedelta(weeks=1)).isoformat(),
               status="failed", coverage_unknown_count=7)
    insert_run(config.database_path, run_id="older", completed_at=(now - timedelta(weeks=3)).isoformat(),
               coverage_unknown_count=1)

    chart = coverage_chart_fragment(client.get("/").text)
    parser = CoverageChartMarkup()
    parser.feed(chart)

    assert parser.point_values == ["3"]
    assert parser.point_count == 3
    assert parser.key_marker_count == 1
    assert any("home-chart-point-incomplete" in classes for classes in parser.point_classes)
    rows = [row for row in parser.tables[0] if row[1] != "No scan"]
    assert [row[-1] for row in rows] == ["1", "7 (incomplete run)", "3"]
    failed_row = next(row for row in rows if row[-1] == "7 (incomplete run)")
    assert failed_row[1:] == ["Incomplete", "7 (incomplete run)"]


@pytest.mark.parametrize("coverage", [A.COVERAGE_UNKNOWN, A.NEEDS_REVIEW])
def test_coverage_chart_plots_warnings_independently_of_scan_status(tmp_path, coverage):
    config, client = make_home(tmp_path)
    asset = Asset("a", "Acme", "Widget", "1")
    result = QueryResult(asset, (), (), coverage=coverage, coverage_reason="synthetic coverage warning")
    for failed in (False, True):
        StateStore(config.database_path).record_scan([result], inventory_incomplete=failed)
        chart = coverage_chart_fragment(client.get("/").text)
        parser = CoverageChartMarkup()
        parser.feed(chart)

        value = "1 (incomplete run)" if failed else "1"
        assert parser.point_values == [value]
        assert parser.point_count == 1
        assert any("home-chart-point-incomplete" in classes for classes in parser.point_classes) == failed
        rows = [row for row in parser.tables[0] if row[1] != "No scan"]
        assert len(rows) == 1
        assert rows[0][1:] == ["Incomplete" if failed else "Finished", value]


def test_coverage_chart_marks_a_real_failed_scan_without_warnings_incomplete(tmp_path):
    config, client = make_home(tmp_path)
    asset = Asset("a", "Acme", "Widget", "1")
    StateStore(config.database_path).record_scan(
        [QueryResult(asset, (), ())], inventory_incomplete=True
    )

    chart = coverage_chart_fragment(client.get("/").text)
    parser = CoverageChartMarkup()
    parser.feed(chart)

    assert parser.point_values == ["Incomplete"]
    assert parser.point_count == 0
    assert parser.key_marker_count == 0
    assert not any(
        "home-chart-key" in node["attrs"].get("class", "") for node in parser.texts
    )
    rows = [row for row in parser.tables[0] if row[1] != "No scan"]
    assert len(rows) == 1
    assert rows[0][1:] == ["Incomplete", "Incomplete"]
    assert "0" not in rows[0]


def test_coverage_chart_uses_sparse_week_labels_and_keeps_text_inside_view_box(tmp_path):
    config, client = make_home(tmp_path)
    now = utc_now()
    for weeks_ago in range(12):
        insert_run(
            config.database_path,
            run_id=f"layout-{weeks_ago}",
            completed_at=(now - timedelta(weeks=weeks_ago)).isoformat(),
            coverage_unknown_count=12345 if weeks_ago == 11 else 1,
        )

    chart = coverage_chart_fragment(client.get("/").text)
    parser = CoverageChartMarkup()
    parser.feed(chart)

    assert parser.point_values == ["1"]
    assert len(parser.tables[0]) == 12
    assert len(parser.week_labels) < 12
    label_x = [float(value) for value in parser.week_label_x]
    assert all(later - earlier >= 90 for earlier, later in zip(label_x, label_x[1:]))
    view_width = float(parser.images[0]["viewbox"].split()[2])
    for node in parser.texts:
        if "transform" in node["attrs"]:
            continue
        left, right = text_extent(node)
        assert 0 <= left and right <= view_width, node
    axis_title = next(
        node for node in parser.texts if node["text"] == "Warnings (count)"
    )
    point_value = next(
        node for node in parser.texts
        if "home-chart-point-value" in node["attrs"].get("class", "")
    )
    assert float(point_value["attrs"]["y"]) - float(axis_title["attrs"]["y"]) >= 20


def test_coverage_chart_labels_only_the_latest_point_and_keeps_text_clear(tmp_path):
    config, client = make_home(tmp_path)
    now = utc_now()
    for weeks_ago in range(12):
        insert_run(
            config.database_path,
            run_id=f"warning-{weeks_ago}",
            completed_at=(now - timedelta(weeks=weeks_ago)).isoformat(),
            status="failed",
            coverage_unknown_count=12345 if weeks_ago == 0 else 4,
        )

    chart = coverage_chart_fragment(client.get("/").text)
    parser = CoverageChartMarkup()
    parser.feed(chart)

    view = parser.images[0]["viewbox"].split()
    view_width, view_height = float(view[2]), float(view[3])
    boxes = [
        text_box(node) for node in parser.texts if "transform" not in node["attrs"]
    ]
    for index, box in enumerate(boxes):
        assert 0 <= box[0] and box[1] <= view_width, box
        assert 0 <= box[2] and box[3] <= view_height, box
        for other in boxes[index + 1:]:
            assert not (
                box[0] < other[1] and other[0] < box[1]
                and box[2] < other[3] and other[2] < box[3]
            ), (box, other)

    assert parser.point_values == ["12345 (incomplete run)"]
    assert parser.point_count == 12
    point_label = next(
        node for node in parser.texts
        if "home-chart-point-value" in node["attrs"].get("class", "")
    )
    assert float(point_label["attrs"]["x"]) == float(parser.point_cx[-1])
    key_text = next(
        node for node in parser.texts
        if node["text"] == "Count from an incomplete run"
    )
    assert "home-chart-key" in key_text["attrs"].get("class", "")
    assert parser.key_marker_count == 1

    rows = parser.tables[0]
    assert len(rows) == 12
    assert all(row[1] == "Incomplete" for row in rows)
    assert all(row[2].endswith(" (incomplete run)") for row in rows)
    assert [row[2] for row in rows].count("12345 (incomplete run)") == 1
    values_by_week = {row[0]: row[2] for row in rows}

    point_titles = [title for title in parser.titles if title.startswith("Week of ")]
    assert len(point_titles) == 12
    for title in point_titles:
        week, value = title.split(": ", 1)
        assert value == values_by_week[week]
        assert value.endswith(" (incomplete run)")
    assert point_titles[-1].endswith(": 12345 (incomplete run)")


def test_coverage_chart_omits_the_incomplete_key_with_only_completed_runs(tmp_path):
    config, client = make_home(tmp_path)
    now = utc_now()
    for weeks_ago, count in ((0, 2), (1, 0), (2, 4)):
        insert_run(
            config.database_path,
            run_id=f"completed-{weeks_ago}",
            completed_at=(now - timedelta(weeks=weeks_ago)).isoformat(),
            coverage_unknown_count=count,
        )

    chart = coverage_chart_fragment(client.get("/").text)
    parser = CoverageChartMarkup()
    parser.feed(chart)

    assert parser.point_values == ["2"]
    assert parser.key_marker_count == 0
    assert not any(
        "home-chart-key" in node["attrs"].get("class", "") for node in parser.texts
    )
    point_titles = [title for title in parser.titles if title.startswith("Week of ")]
    assert len(point_titles) == 3
    assert [title.rsplit(": ", 1)[1] for title in point_titles] == ["4", "0", "2"]


def test_coverage_chart_leaves_a_visible_gap_for_a_week_without_a_run(tmp_path):
    config, client = make_home(tmp_path)
    now = utc_now()
    insert_run(config.database_path, run_id="current", completed_at=now.isoformat(),
               coverage_unknown_count=2)
    insert_run(config.database_path, run_id="two-weeks", completed_at=(now - timedelta(weeks=2)).isoformat(),
               coverage_unknown_count=4)

    chart = coverage_chart_fragment(client.get("/").text)
    parser = CoverageChartMarkup()
    parser.feed(chart)

    assert parser.point_values == ["2"]
    assert parser.point_count == 2
    assert 0 < len(parser.week_labels) < 12
    assert len(parser.tables[0]) == 12
    assert sum(row[1] == "No scan" for row in parser.tables[0]) == 10
    assert parser.line_paths == []
    assert float(parser.point_cx[1]) - float(parser.point_cx[0]) > 50
    assert "0" not in parser.point_values


def test_coverage_chart_empty_window_says_no_scan_in_the_last_twelve_weeks(tmp_path):
    config, client = make_home(tmp_path)
    insert_run(config.database_path, run_id="older", completed_at=(utc_now() - timedelta(weeks=13)).isoformat())
    chart = coverage_chart_fragment(client.get("/").text)

    assert "No scan recorded in the last 12 weeks." in chart
    assert "<svg" not in chart
    assert "home-chart-point-value" not in chart
    assert "<circle" not in chart


def test_coverage_chart_database_error_says_could_not_check_without_points_or_zeros(
    tmp_path, monkeypatch
):
    _config, client = make_home(tmp_path)

    def unreadable(_store, **_kwargs):
        raise StateError("private coverage database detail")

    monkeypatch.setattr(StateStore, "dashboard_snapshot", unreadable)
    page = client.get("/")

    assert page.status_code == 200
    chart = coverage_chart_fragment(page.text)
    assert "Could not check" in chart
    assert "<svg" not in chart
    assert "home-chart-point-value" not in chart
    assert "<circle" not in chart
    assert "private coverage database detail" not in page.text


def test_coverage_chart_inventory_read_error_says_could_not_check(tmp_path):
    _config, client = make_home(tmp_path)
    (tmp_path / "inventory.csv").write_text(
        "not a valid inventory\n", encoding="utf-8", newline="\n"
    )

    chart = coverage_chart_fragment(client.get("/").text)

    assert "Could not check." in chart
    assert "<svg" not in chart
    assert "home-chart-point-value" not in chart


def test_coverage_chart_without_inventory_uses_the_home_inventory_state(tmp_path):
    _, client = make_home(tmp_path, inventory=False, watch_enabled=True)

    page = client.get("/").text
    chart = coverage_chart_fragment(page)
    assert page.count("No inventory is set up yet.") == 1
    assert not chart
    assert "<svg" not in chart
    assert "home-chart-point-value" not in chart


def test_coverage_chart_svg_ids_table_and_no_inline_markup(tmp_path):
    config, client = make_home(tmp_path)
    now = utc_now()
    for weeks_ago, count in ((0, 3), (1, 2), (2, 1)):
        insert_run(
            config.database_path,
            run_id=f"run-{weeks_ago}",
            completed_at=(now - timedelta(weeks=weeks_ago)).isoformat(),
            coverage_unknown_count=count,
        )

    page = client.get("/").text
    chart = coverage_chart_fragment(page)
    parser = CoverageChartMarkup()
    parser.feed(chart)

    assert page.index('id="home-severity-chart-card"') < page.index(
        'id="home-coverage-chart-card"'
    )
    assert len(parser.images) == 1
    image = parser.images[0]
    assert image.get("id") == "home-coverage-chart"
    assert image.get("aria-labelledby", "").split() == [
        "home-coverage-chart-title",
        "home-coverage-chart-desc",
    ]
    assert "home-coverage-chart-title" in parser.title_ids
    assert "home-coverage-chart-desc" in parser.desc_ids
    page_parser = CoverageChartMarkup()
    page_parser.feed(page)
    assert len(page_parser.ids) == len(set(page_parser.ids))
    assert "home-severity-chart" in page_parser.ids
    assert "home-coverage-chart" in page_parser.ids
    assert "Week" in chart and "Coverage warnings (count)" in chart
    assert parser.point_values == ["3"]
    rows = [row for row in parser.tables[0] if row[1] != "No scan"]
    assert [row[-1] for row in rows] == ["1", "2", "3"]
    assert len(parser.tables[0]) == 12
    assert len(parser.line_paths) == 1
    assert 0 < len(parser.week_labels) < 12
    assert "Each point is the latest scan recorded in that week; the count includes " \
        "assets marked needs review or coverage unknown. A completed run plots its " \
        "count with a solid marker. A failed run with coverage warnings plots the count with a " \
        "hollow marker, and a key says Count from an incomplete run; a failed run with " \
        "no warnings is labelled Incomplete and is not plotted. Only the latest plotted " \
        "week shows its count on the chart. Every point names its week and value on " \
        "hover and in the data table." in chart
    assert "Weeks without a scan are left as gaps, and failed runs without coverage " \
        "warnings are not plotted. A change to the inventory can change these counts." in chart
    assert "%" not in chart
    assert "<details" in chart and "<details open" not in chart
    assert "<caption>" in chart
    assert not parser.style_attribute
    assert not parser.style_element
    assert not parser.inline_scripts


def test_coverage_chart_data_uses_the_cached_home_snapshot(tmp_path, monkeypatch):
    config, client = make_home(tmp_path)
    insert_run(
        config.database_path,
        run_id="cached",
        completed_at=utc_now().isoformat(),
        coverage_unknown_count=3,
    )
    original = StateStore.dashboard_snapshot
    calls = []

    def counted(store, **kwargs):
        calls.append(kwargs.get("include_coverage_weeks"))
        return original(store, **kwargs)

    monkeypatch.setattr(StateStore, "dashboard_snapshot", counted)
    first = client.get("/")
    second = client.get("/")
    assert first.status_code == second.status_code == 200
    assert calls == [True]
    assert "home-coverage-chart" in first.text
    assert "home-coverage-chart" in second.text


def test_coverage_week_uses_scan_order_for_equal_timestamps(tmp_path):
    database = tmp_path / "state.db"
    for name, count in (("z", 1), ("a", 2)):
        insert_run(database, run_id=name, completed_at="2026-11-18T08:00:00+00:00",
                   coverage_unknown_count=count)
    snapshot = StateStore(database).dashboard_snapshot(
        include_coverage_weeks=True, now=datetime(2026, 11, 19, tzinfo=timezone.utc))
    assert snapshot["coverage_weeks"][0]["coverage_unknown_count"] == 2
