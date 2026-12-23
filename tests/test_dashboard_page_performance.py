"""Performance and page-shape regressions for the dashboard pages."""

import html
import json
import re
import sqlite3
from contextlib import closing
from datetime import datetime, timedelta, timezone

import pytest

from cvebeacon import dashboard, dashboard_setup, optional_sources
from cvebeacon.config import load_config
from cvebeacon.models import (
    Applicability as A,
    Asset,
    Evidence,
    Finding,
    HealthStatus as H,
    QueryResult,
    SourceHealth,
    Vulnerability,
    utc_now,
)
from cvebeacon.state import StateStore


@pytest.fixture(autouse=True)
def _no_host_scheduler(monkeypatch):
    monkeypatch.setattr(dashboard_setup, "schedule_scan_state", lambda config: "none")


def _stamp(value):
    return value.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")


def _cell_text(value):
    return html.unescape(re.sub(r"<[^>]+>", "", value)).strip()


def _table_rows(fragment):
    rows = []
    for row in re.findall(r'<tr(?: role="row")?>(.*?)</tr>', fragment, re.S):
        cells = [_cell_text(cell) for cell in re.findall(r"<t[dh][^>]*>(.*?)</t[dh]>", row, re.S)]
        if cells:
            rows.append(cells)
    return rows


def _card(page, title):
    found = re.search(
        r'<h2 class="card-title"[^>]*>' + re.escape(title) + r"</h2>", page
    )
    assert found, title
    start = page.rfind('<section class="card"', 0, found.start())
    assert start >= 0, title
    end = page.index("</section>", found.end()) + len("</section>")
    return page[start:end]


def _make_client(tmp_path, inventory_rows, *, source_lines=""):
    config_path = tmp_path / "config.toml"
    config_path.write_text(
        "[inventory]\npath = 'inventory.csv'\n"
        "[state]\ndatabase = 'state.db'\n"
        "[output]\ndirectory = 'reports'\n"
        "[sources]\n"
        + "\n".join(
            f"{name}_enabled = false"
            for name in ("nvd", "cve", "euvd", "cisa_kev", "eu_kev", "epss")
        )
        + "\n"
        + "vulncheck_enabled = false\n"
        + "shodan_cvedb_enabled = false\n"
        + source_lines,
        encoding="utf-8",
        newline="\n",
    )
    (tmp_path / "inventory.csv").write_text(
        "asset_id,vendor,product,version,client\n" + "\n".join(inventory_rows) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    config = load_config(config_path)
    app = dashboard.create_app(config)
    return config, app, app.test_client()


def _mixed_source_health(tmp_path):
    config, app, client = _make_client(
        tmp_path,
        ["asset-alpha,Acme,Widget,1,Acme", "asset-beta,Beta,Server,2,Beta"],
    )
    base = utc_now().replace(microsecond=0)
    t_oldest = base - timedelta(hours=4)
    t_failed_old = base - timedelta(hours=3)
    t_degraded = base - timedelta(hours=2)
    t_failed_new = base - timedelta(hours=2, minutes=30)
    t_newest = base - timedelta(hours=1)
    asset_a = Asset("asset-alpha", "Acme", "Widget", "1", client="Acme")
    asset_b = Asset("asset-beta", "Beta", "Server", "2", client="Beta")
    vulnerability = Vulnerability(
        "CVE-2026-0001", summary="Synthetic finding", cvss_score=9.0
    )
    finding = Finding(
        asset_a,
        vulnerability,
        A.AFFECTED,
        "high",
        "Synthetic reason",
        (
            Evidence("cve_list", "cna", "Core evidence"),
            Evidence("vulncheck", "known_exploitation", "VulnCheck optional statement"),
            Evidence("shodan_cvedb", "independent_enrichment", "Shodan optional statement"),
        ),
    )
    StateStore(config.database_path).record_scan([
        QueryResult(asset_a, (finding,), (
            SourceHealth("cve_list", H.OK, t_oldest, "Core cve_list ok"),
            SourceHealth("nvd", H.FAILED, t_failed_old, "Core nvd failed"),
            SourceHealth("vulncheck", H.OK, t_degraded, "VulnCheck optional ok"),
            SourceHealth("shodan_cvedb", H.DEGRADED, t_degraded, "Shodan optional degraded"),
        )),
        QueryResult(asset_b, (), (
            SourceHealth("cve_list", H.OK, t_newest, "Core cve_list ok"),
            SourceHealth("nvd", H.FAILED, t_failed_new, "Core nvd failed"),
            SourceHealth("euvd", H.DEGRADED, t_degraded, "Core euvd degraded"),
        )),
    ])
    return config, app, client, asset_a, asset_b


def _payload():
    return {
        "asset": {"asset_id": "a", "vendor": "Acme", "product": "Widget", "version": "1"},
        "vulnerability": {
            "cve_id": "CVE-2026-0001",
            "advisory_id": "CVE-2026-0001",
            "summary": "Synthetic finding",
            "cisa_kev": True,
            "eu_kev": False,
            "vulncheck_kev": True,
            "vulncheck_date_added": "2026-01-02",
            "shodan_cvedb_kev": True,
            "shodan_cvedb_ransomware": False,
        },
        "applicability": "affected",
        "confidence": "high",
        "reason": "Synthetic reason",
        "evidence": [
            {"source": "cve_list", "role": "cna", "statement": "Core evidence", "details": {}},
            {"source": "vulncheck", "role": "known_exploitation", "statement": "Optional evidence", "details": {}},
            {"source": "shodan_cvedb", "role": "independent_enrichment", "statement": "Optional evidence", "details": {}},
        ],
        "conflicts": [],
    }


def test_filter_payload_returns_the_payload_without_copying_when_nothing_is_hidden(monkeypatch):
    def forbidden(*_args, **_kwargs):
        raise AssertionError("filter_payload must not deep copy")

    monkeypatch.setattr(optional_sources.copy, "deepcopy", forbidden)
    payload = _payload()
    for field in list(payload["vulnerability"]):
        if field.startswith(("vulncheck", "shodan_cvedb")):
            payload["vulnerability"].pop(field)
    payload["evidence"] = payload["evidence"][:1]

    assert optional_sources.filter_payload(payload, vulncheck=True, cvedb=True) is payload
    assert optional_sources.filter_payload(payload, vulncheck=False, cvedb=False) is payload


def test_filter_payload_hides_optional_fields_without_deepcopy_or_mutating_the_caller(monkeypatch):
    def forbidden(*_args, **_kwargs):
        raise AssertionError("filter_payload must not deep copy")

    payload = _payload()
    before = json.loads(json.dumps(payload))
    monkeypatch.setattr(optional_sources.copy, "deepcopy", forbidden)

    filtered = optional_sources.filter_payload(payload, vulncheck=False, cvedb=False)
    assert payload == before
    assert filtered is not payload
    assert filtered["vulnerability"] is not payload["vulnerability"]
    assert "vulncheck_kev" not in filtered["vulnerability"]
    assert "shodan_cvedb_kev" not in filtered["vulnerability"]
    assert filtered["evidence"] == [payload["evidence"][0]]

    only_vulncheck = optional_sources.filter_payload(payload, vulncheck=True, cvedb=False)
    assert payload == before
    assert "vulncheck_kev" in only_vulncheck["vulnerability"]
    assert "shodan_cvedb_kev" not in only_vulncheck["vulnerability"]
    assert {item["source"] for item in only_vulncheck["evidence"]} == {"cve_list", "vulncheck"}

    only_cvedb = optional_sources.filter_payload(payload, vulncheck=False, cvedb=True)
    assert payload == before
    assert "vulncheck_kev" not in only_cvedb["vulnerability"]
    assert "shodan_cvedb_kev" in only_cvedb["vulnerability"]
    assert {item["source"] for item in only_cvedb["evidence"]} == {"cve_list", "shodan_cvedb"}


def test_filter_payload_copies_only_the_hidden_vulnerability_when_evidence_is_unchanged(monkeypatch):
    payload = _payload()
    payload["evidence"] = payload["evidence"][:1]
    before = json.loads(json.dumps(payload))

    def forbidden(*_args, **_kwargs):
        raise AssertionError("filter_payload must not deep copy")

    monkeypatch.setattr(optional_sources.copy, "deepcopy", forbidden)
    filtered = optional_sources.filter_payload(payload, vulncheck=False, cvedb=False)
    assert payload == before
    assert filtered["vulnerability"] is not payload["vulnerability"]
    assert filtered["evidence"] is payload["evidence"]


def test_home_source_summary_matches_old_per_asset_rows_on_mixed_fixture(tmp_path):
    config, app, client, asset_a, asset_b = _mixed_source_health(tmp_path)
    try:
        old_rows = optional_sources.filter_health(
            StateStore(config.database_path).dashboard_snapshot()["health"],
            vulncheck=False,
            cvedb=False,
        )
        expected = {}
        for row in old_rows:
            key = (row["source"], row["status"])
            entry = expected.setdefault(
                key, {"count": 0, "oldest": row["checked_at"], "newest": row["checked_at"]}
            )
            entry["count"] += 1
            entry["oldest"] = min(entry["oldest"], row["checked_at"])
            entry["newest"] = max(entry["newest"], row["checked_at"])
        order = {"failed": 0, "degraded": 1, "disabled": 2, "ok": 3}
        label = {"failed": "Failed", "degraded": "Degraded", "disabled": "Disabled", "ok": "OK"}
        expected_rows = [
            [
                source,
                label[status],
                str(values["count"]),
                _stamp(datetime.fromisoformat(values["oldest"])),
                _stamp(datetime.fromisoformat(values["newest"])),
            ]
            for (source, status), values in sorted(
                expected.items(), key=lambda item: (order[item[0][1]], item[0][0])
            )
        ]

        page = client.get("/").text
        card = _card(page, "Source observations")
        rows = _table_rows(card)
        assert rows[0] == ["Source", "Last check result", "Assets", "Oldest check", "Newest check"]
        assert rows[1:] == expected_rows
        assert len(old_rows) == 5
        assert sum(int(row[2]) for row in rows[1:]) == len(old_rows)
        assert asset_a.asset_id not in " ".join(" ".join(row) for row in rows[1:])
        assert asset_b.asset_id not in " ".join(" ".join(row) for row in rows[1:])
        assert "VulnCheck optional" not in card and "Shodan optional" not in card
    finally:
        app.extensions["dashboard_jobs"].shutdown()


def _link_for(text, label):
    match = re.search(r'<a [^>]*href="([^"]+)"[^>]*>' + re.escape(label) + "</a>", text)
    assert match, label
    return html.unescape(match.group(1))


def _finding_cves(page):
    values = []
    for row in re.findall(r'<tr class="finding-row"[^>]*>(.*?)</tr>', page, re.S):
        first = re.search(r"<td[^>]*>(.*?)</td>", row, re.S)
        match = re.search(r"CVE-\d{4}-\d{4}", _cell_text(first.group(1)))
        values.append(match.group(0) if match else "")
    return values


def _summary_values(page):
    return {
        label: value
        for value, label in re.findall(
            r'<span class="stat-value">([^<]*)</span><span class="stat-label">([^<]+)</span>',
            page,
        )
    }


def _mixed_findings(tmp_path):
    config, app, client = _make_client(
        tmp_path,
        [
            "a1,Acme,Widget,1,ClientA",
            "a2,Acme,Widget,1,ClientA",
            "b1,Beta,Server,2,ClientB",
            "nc,Gamma,Gadget,1,",
        ],
    )

    def asset(asset_id, vendor, product, version, client=""):
        return Asset(asset_id, vendor, product, version, client=client)

    def item(owner, cve_id, applicability, score, *, cisa=False, eu=False):
        vulnerability = Vulnerability(
            cve_id, summary=f"Summary for {cve_id}", cvss_score=score,
            cisa_kev=cisa, eu_kev=eu,
        )
        finding = Finding(
            owner, vulnerability, applicability, "high", f"Reason for {cve_id}",
            (Evidence("cve_list", "cna", f"Evidence for {cve_id}"),),
        )
        return finding

    a1 = asset("a1", "Acme", "Widget", "1", "ClientA")
    a2 = asset("a2", "Acme", "Widget", "1", "ClientA")
    b1 = asset("b1", "Beta", "Server", "2", "ClientB")
    nc = asset("nc", "Gamma", "Gadget", "1")
    StateStore(config.database_path).record_scan([
        QueryResult(a1, (
            item(a1, "CVE-2026-0001", A.AFFECTED, 9.5, cisa=True, eu=False),
            item(a1, "CVE-2026-0002", A.NEEDS_REVIEW, 5.0, cisa=False, eu=True),
        ), ()),
        QueryResult(a2, (
            item(a2, "CVE-2026-0003", A.NOT_AFFECTED, 0, cisa=False, eu=False),
            item(a2, "CVE-2026-0004", A.AFFECTED, 7.0, cisa=True, eu=None),
        ), ()),
        QueryResult(b1, (
            item(b1, "CVE-2026-0005", A.COVERAGE_UNKNOWN, 4.0, cisa=None, eu=None),
        ), ()),
        QueryResult(nc, (
            item(nc, "CVE-2026-0006", A.NEEDS_REVIEW, None, cisa=True, eu=True),
        ), ()),
    ])
    return config, app, client


def _many_affected_findings(tmp_path, count=120):
    inventory = []
    results = []
    for index in range(count):
        asset_id = f"asset-{index:03d}"
        inventory.append(f"{asset_id},Acme,Widget,1,ClientA")
        owner = Asset(asset_id, "Acme", "Widget", "1", client="ClientA")
        vulnerability = Vulnerability(
            f"CVE-2026-{index:04d}", summary="Synthetic finding", cvss_score=5.0
        )
        finding = Finding(
            owner, vulnerability, A.AFFECTED, "high", "Synthetic reason",
            (Evidence("cve_list", "cna", "Synthetic evidence"),),
        )
        results.append(QueryResult(owner, (finding,), ()))
    config, app, client = _make_client(tmp_path, inventory)
    StateStore(config.database_path).record_scan(results)
    return config, app, client


def _asset_ids(page):
    return re.findall(r'href="/asset\?asset_id=([^"]+)"', page)


def test_findings_filters_summary_and_rows_match_old_output_on_mixed_fixture(tmp_path):
    _, app, client = _mixed_findings(tmp_path)
    try:
        page = client.get("/findings")
        assert page.status_code == 200
        assert _finding_cves(page.text) == [
            f"CVE-2026-{index:04d}" for index in range(1, 7)
        ]
        assert _summary_values(page.text) == {
            "Affected findings": "2",
            "Findings needing review": "2",
            "Findings with unknown coverage": "1",
            "CISA KEV findings": "3",
            "Findings marked not affected": "1",
        }
        assert "Showing 1–6 of 6 matching findings in 4 assets" in page.text
        assert '<span class="group-title">ClientA</span>' in page.text
        assert '<span class="group-title">ClientB</span>' in page.text
        assert '<span class="group-title">No client</span>' in page.text

        filtered = client.get("/findings?q=Acme")
        assert _finding_cves(filtered.text) == [
            "CVE-2026-0001",
            "CVE-2026-0002",
            "CVE-2026-0003",
            "CVE-2026-0004",
        ]
        assert _summary_values(filtered.text) == {
            "Affected findings": "2",
            "Findings needing review": "1",
            "Findings with unknown coverage": "0",
            "CISA KEV findings": "2",
            "Findings marked not affected": "1",
        }
        assert "Showing 1–4 of 4 matching findings in 2 assets" in filtered.text
        assert "No client" not in filtered.text
    finally:
        app.extensions["dashboard_jobs"].shutdown()


def test_findings_summary_counts_use_one_pass_over_rows(tmp_path, monkeypatch):
    _, app, client = _many_affected_findings(tmp_path, count=120)
    calls = 0
    original = dashboard._cvss_severity

    def counted(score):
        nonlocal calls
        calls += 1
        return original(score)

    monkeypatch.setattr(dashboard, "_cvss_severity", counted)
    try:
        page = client.get("/findings?q=Widget&severity=medium")
        assert page.status_code == 200
        assert len(_finding_cves(page.text)) == 100
        assert _summary_values(page.text)["Affected findings"] == "120"
        assert calls == 120
    finally:
        app.extensions["dashboard_jobs"].shutdown()


def test_findings_page_builds_details_only_for_rows_shown(tmp_path, monkeypatch):
    _, app, client = _many_affected_findings(tmp_path, count=120)
    requested = []
    original = StateStore.finding_payloads

    def counted(store, db, keys):
        requested.extend(keys)
        return original(store, db, keys)

    monkeypatch.setattr(StateStore, "finding_payloads", counted)
    try:
        first = client.get("/findings")
        assert first.status_code == 200
        assert len(requested) == 100
        assert first.text.count('<details class="row-details">') == 100
        requested.clear()
        second = client.get("/findings?page=2")
        assert second.status_code == 200
        assert len(requested) == 20
        assert second.text.count('<details class="row-details">') == 20
    finally:
        app.extensions["dashboard_jobs"].shutdown()


@pytest.mark.parametrize("change", [
    "DELETE FROM current_findings",
    "UPDATE current_findings SET payload_json=json_set(payload_json,'$.applicability','needs_review',"
    f"'$.reason','{optional_sources.CVEDB_ONLY_REASON}','$.vulnerability.summary','Changed by a scan')",
])
def test_findings_page_shows_one_state_while_a_scan_changes_it(tmp_path, monkeypatch, change):
    config, app, client = _many_affected_findings(tmp_path, count=3)
    original = StateStore.finding_payloads

    def changed_first(store, db, keys):
        with closing(sqlite3.connect(config.database_path)) as other, other:
            other.execute(change)
        return original(store, db, keys)

    try:
        before = client.get("/findings?applicability=affected").text
        monkeypatch.setattr(StateStore, "finding_payloads", changed_first)
        during = client.get("/findings?applicability=affected").text
        assert _finding_cves(during) == _finding_cves(before) and len(_finding_cves(during)) == 3
        assert _summary_values(during) == _summary_values(before)
        assert "Changed by a scan" not in during
        monkeypatch.undo()
        assert not _finding_cves(client.get("/findings?applicability=affected").text)
    finally:
        app.extensions["dashboard_jobs"].shutdown()


@pytest.mark.parametrize("damage", ["'{}'", "'null'", "json_set(payload_json,'$.vulnerability',NULL)",
                                    "json_set(payload_json,'$.vulnerability',json('[]'))",
                                    "json_set(payload_json,'$.asset',NULL)"])
def test_damaged_finding_is_reported_instead_of_counted(tmp_path, damage):
    config, app, client = _many_affected_findings(tmp_path, count=1)
    try:
        with closing(sqlite3.connect(config.database_path)) as db, db:
            db.execute(f"UPDATE current_findings SET payload_json={damage}")
        assert "Could not check" in client.get("/").text
        for query in ("", "?severity=high", "?cvss=5", "?q=CVE"):
            assert client.get("/findings" + query).status_code == 503
    finally:
        app.extensions["dashboard_jobs"].shutdown()


def test_asset_page_says_when_source_results_are_for_an_earlier_version(tmp_path):
    config, app, client, asset, _ = _mixed_source_health(tmp_path)
    note = "These results are for an earlier version or identity of this asset."
    try:
        assert note not in client.get("/asset", query_string={"asset_id": asset.asset_id}).text
        inventory = config.inventory.path
        inventory.write_text(inventory.read_text(encoding="utf-8").replace("Widget,1,", "Widget,2,"), encoding="utf-8")
        assert note in client.get("/asset", query_string={"asset_id": asset.asset_id}).text
    finally:
        app.extensions["dashboard_jobs"].shutdown()


def test_asset_page_builds_coverage_only_for_the_requested_asset(tmp_path, monkeypatch):
    inventory = [f"asset-{index:03d},Acme,Widget,1,ClientA" for index in range(40)]
    config, app, client = _make_client(tmp_path, inventory)
    try:
        calls = 0
        original = dashboard.asdict

        def counted(asset):
            nonlocal calls
            calls += 1
            return original(asset)

        monkeypatch.setattr(dashboard, "asdict", counted)
        page = client.get("/asset?asset_id=asset-020")
        assert page.status_code == 200
        assert "asset-020" in page.text
        assert calls <= 2
    finally:
        app.extensions["dashboard_jobs"].shutdown()


def test_findings_hides_disabled_optional_source_fields_and_evidence(tmp_path):
    config, app, client = _make_client(
        tmp_path, ["asset-alpha,Acme,Widget,1,Acme"]
    )
    try:
        owner = Asset("asset-alpha", "Acme", "Widget", "1", client="Acme")
        vulnerability = Vulnerability(
            "CVE-2026-0001", summary="Core finding", cvss_score=9.0,
            vulncheck_kev=True, vulncheck_date_added="2026-01-02",
            shodan_cvedb_kev=True, shodan_cvedb_ransomware=False,
        )
        finding = Finding(
            owner, vulnerability, A.AFFECTED, "high", "Core reason",
            (
                Evidence("cve_list", "cna", "Core evidence"),
                Evidence("vulncheck", "known_exploitation", "Hidden VulnCheck statement"),
                Evidence("shodan_cvedb", "independent_enrichment", "Hidden Shodan statement"),
            ),
        )
        StateStore(config.database_path).record_scan([QueryResult(
            owner, (finding,),
            (
                SourceHealth("cve_list", H.OK, utc_now(), "Core source ok"),
                SourceHealth("vulncheck", H.OK, utc_now(), "Hidden VulnCheck source"),
                SourceHealth("shodan_cvedb", H.OK, utc_now(), "Hidden Shodan source"),
            ),
        )])
        page = client.get("/findings?q=Acme")
        assert page.status_code == 200
        assert "CVE-2026-0001" in page.text
        assert _summary_values(page.text)["Affected findings"] == "1"
        assert _summary_values(page.text)["CISA KEV findings"] == "0"
        assert "Hidden VulnCheck" not in page.text
        assert "Hidden Shodan" not in page.text
        assert "VulnCheck" not in page.text
        assert "shodan_cvedb" not in page.text
        assert "vulncheck_kev" not in page.text
    finally:
        app.extensions["dashboard_jobs"].shutdown()


def test_assets_page_paginates_like_findings_and_keeps_search_totals(tmp_path):
    from urllib.parse import parse_qs, urlparse

    inventory = []
    results = []
    for index in range(205):
        asset_id = f"asset-{index:03d}"
        client = "ClientA" if index % 2 == 0 else ("ClientB" if index % 3 == 0 else "")
        product = "Gadget" if index >= 75 else "Widget"
        inventory.append(f"{asset_id},Acme,{product},1,{client}")
        asset = Asset(asset_id, "Acme", product, "1", client=client)
        coverage = A.NEEDS_REVIEW if index % 7 == 0 else None
        reason = "Coverage needs review" if coverage else None
        results.append(QueryResult(asset, (), (), coverage, reason))
    config, app, client = _make_client(tmp_path, inventory)
    try:
        StateStore(config.database_path).record_scan(results)
        ids = [f"asset-{index:03d}" for index in range(205)]

        first = client.get("/assets")
        assert first.status_code == 200
        assert _asset_ids(first.text) == ids[:100]
        assert "Showing 1–100 of 205 assets." in first.text
        assert 'href="/assets?page=2"' in first.text
        assert "No client" in first.text

        second = client.get("/assets?page=2")
        assert second.status_code == 200
        assert _asset_ids(second.text) == ids[100:200]
        assert "Showing 101–200 of 205 assets." in second.text
        assert 'href="/assets?page=1"' in second.text
        assert 'href="/assets?page=3"' in second.text

        third = client.get("/assets?page=3")
        assert _asset_ids(third.text) == ids[200:]
        assert "Showing 201–205 of 205 assets." in third.text
        assert "Next" not in third.text

        clamped = client.get("/assets?page=999")
        assert clamped.status_code == 200
        assert _asset_ids(clamped.text) == ids[200:]
        assert "Page 3" in clamped.text
        assert "Showing 201–205 of 205 assets." in clamped.text
        for page in ("0", "-1", "abc", "100001"):
            assert client.get("/assets?page=" + page).status_code == 400

        search_first = client.get("/assets?q=Gadget")
        search_ids = _asset_ids(search_first.text)
        assert len(search_ids) == 100
        assert "Showing 1–100 of 130 assets matching “Gadget”." in search_first.text
        next_url = _link_for(search_first.text, "Next")
        assert parse_qs(urlparse(next_url).query) == {"q": ["Gadget"], "page": ["2"]}
        search_second = client.get(next_url)
        assert _asset_ids(search_second.text) == ids[175:]
        assert "Showing 101–130 of 130 assets matching “Gadget”." in search_second.text
        previous_url = _link_for(search_second.text, "Previous")
        assert parse_qs(urlparse(previous_url).query) == {"q": ["Gadget"], "page": ["1"]}

        empty = client.get("/assets?q=absent")
        assert empty.status_code == 200
        assert "0 assets matching “absent”." in empty.text
        assert "Page 1" not in empty.text
    finally:
        app.extensions["dashboard_jobs"].shutdown()


def test_assets_page_hides_disabled_optional_source_data_from_search_and_counts(tmp_path):
    _, app, client, asset_a, asset_b = _mixed_source_health(tmp_path)
    try:
        hidden_search = client.get("/assets?q=Shodan%20optional%20statement")
        assert hidden_search.status_code == 200
        assert "0 assets" in hidden_search.text
        assert "VulnCheck" not in hidden_search.text
        assert "shodan_cvedb" not in hidden_search.text

        page = client.get("/assets?q=asset-alpha")
        assert page.status_code == 200
        assert _asset_ids(page.text) == [asset_a.asset_id]
        assert "Showing 1–1 of 1 asset matching “asset-alpha”." in page.text
        assert "VulnCheck" not in page.text and "shodan_cvedb" not in page.text
        assert asset_b.asset_id not in page.text
    finally:
        app.extensions["dashboard_jobs"].shutdown()


def test_asset_page_keeps_per_asset_source_observations(tmp_path):
    _, app, client, asset_a, asset_b = _mixed_source_health(tmp_path)
    try:
        page = client.get(f"/asset?asset_id={asset_a.asset_id}").text
        card = _card(page, "Source observations")
        rows = _table_rows(card)
        assert rows[0] == [
            "Asset", "Source", "Last check result", "Freshness", "Checked / source timestamp", "Detail"
        ]
        details = [row for row in rows[1:]]
        assert {row[0] for row in details} == {"asset-alpha"}
        assert {row[1] for row in details} == {"cve_list", "nvd"}
        assert any("Core nvd failed" in row[5] for row in details)
        assert "VulnCheck optional" not in page
        assert "Shodan optional" not in page
        assert "vulncheck_kev" not in page and "shodan_cvedb" not in page
        assert asset_b.asset_id not in page
    finally:
        app.extensions["dashboard_jobs"].shutdown()
