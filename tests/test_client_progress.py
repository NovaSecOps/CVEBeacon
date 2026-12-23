"""Client progress uses only dated observations from completed scans."""

from contextlib import closing
import json
import random
import re
import sqlite3

import pytest

from cvebeacon import dashboard
from cvebeacon.clients import client_page
from cvebeacon.models import Applicability, Asset, Finding, QueryResult, Vulnerability
from cvebeacon.optional_sources import CVEDB_ONLY_REASON
from cvebeacon.state import StateStore
from test_dashboard_watch import login, seeded
from watch_support import write_config

URL = "/watch/clients/progress"
THEN = "2026-10-01T23:59:49+00:00"
NOW = "2026-10-31T12:15:00+00:00"


@pytest.fixture
def page(tmp_path):
    config = write_config(tmp_path, inventory=False)
    app = dashboard.create_app(config)
    app.testing = True
    return config.database_path, app.test_client()


def result(asset, *identifiers, client="Alder", version="1"):
    item = Asset(asset, product="Example", version=version, client=client)
    return QueryResult(item, tuple(
        Finding(item, Vulnerability(name.lstrip("?")), Applicability.NEEDS_REVIEW
                if name.startswith("?") else Applicability.AFFECTED, "high", "test")
        for name in identifiers
    ), ())


def scan(store, stamp, *results, failed=False):
    run, _ = store.record_scan(results, inventory_incomplete=failed)
    with store.transaction() as db:
        db.execute("UPDATE runs SET completed_at=? WHERE run_id=?", (stamp, run))
        db.execute("UPDATE scan_finding_details SET first_seen=? WHERE run_id=?", (stamp, run))
    return run


def body(browser, **query):
    response = browser.get(URL, query_string=query)
    assert response.status_code == 200
    return response.text.split('<main id="content"', 1)[1].split("</main>")[0]


def plain(text):
    return " ".join(re.sub("<[^>]+>", " ", text).split())


def overview(text):
    rows = re.findall(r"<tr[^>]*>(.*?)</tr>", text, re.S)[1:]
    return [tuple(plain(cell) for cell in re.findall(r"<td[^>]*>(.*?)</td>", row, re.S))
            for row in rows]


def test_view_get_only_and_entry_points(tmp_path):
    config, _, _, app, browser = seeded(tmp_path)
    assert browser.get(URL).status_code == 303
    login(browser, "reader")
    for path in ("/", "/watch/clients"):
        assert f'href="{URL}"' in browser.get(path).text
    assert "Client progress" in body(browser)
    assert app.view_functions["watch.client_progress"].dashboard_permissions["GET"] == "view"
    assert next(r.methods for r in app.url_map.iter_rules() if r.rule == URL) == {"GET", "HEAD", "OPTIONS"}
    assert browser.post(URL).status_code in (400, 405)
    forbidden = app.test_client()
    login(forbidden, "nobody")
    assert forbidden.get(URL + "?print=yes").status_code == 403


def test_absent_database_empty_scan_and_oldest_offer(page):
    path, browser = page
    before = set(path.parent.iterdir())
    assert "No successful scan" in body(browser)
    assert set(path.parent.iterdir()) == before
    store = StateStore(path)
    scan(store, THEN, result("a", "FAILED"), failed=True)
    assert "No successful scan" in body(browser)
    scan(store, "2026-10-30T09:00:00+00:00", result("x", client=""))
    assert "No clients" in body(browser)
    scan(store, NOW, result("b", "ONE"))
    text = body(browser)
    assert "No earlier successful scan" in text and "oldest=yes" in text
    assert "ONE" in text and "FAILED" not in text
    assert "2026-10-30 09:00 UTC" in body(browser, oldest="yes")
    assert "No earlier successful scan" in body(browser, days=7)


def test_dates_ties_failed_attempts_and_input_validation(page):
    path, browser = page
    store = StateStore(path)
    for stamp, code in [("2026-08-01", "OLD"), (THEN, "TIE"), (THEN, "LAST"),
                        ("2026-10-24", "WEEK"), (NOW, "CURRENT"), ("2026-11-01", "FAILED")]:
        scan(store, stamp, result("a", code), failed=code == "FAILED")
    text = body(browser)
    assert "LAST" in text and "TIE" not in text and "CURRENT" in text
    assert "2026-10-01 23:59 UTC" in text and "2026-10-31 12:15 UTC" in text
    assert "failed" in text.lower() and "FAILED" not in text
    assert 'type="date"' in text and 'value="2026-10-01"' in text
    for days, expected in [(7, "WEEK"), (30, "LAST"), (90, "OLD")]:
        assert f"days={days}" in text and expected in body(browser, days=days)
    assert "LAST" in body(browser, date="2026-10-02")
    assert "WEEK" in body(browser, date="2026-10-31")
    for args in ("date=bad", "days=2", "days=7&days=30", "days=7&date=2026-10-10",
                 "date=2026-02-29", "print=maybe", "client=", "page=-1"):
        assert browser.get(URL + "?" + args).status_code == 400
    assert browser.get(URL + "?client=Missing&print=yes").status_code == 404


def test_reasons_mixed_status_and_private_print(page):
    path, browser = page
    store = StateStore(path)
    scan(store, THEN, result("a", "VERSION", "BOTH"), result("b", "REMOVED"),
         result("c", "MOVED"), result("d", "ABSENT"), result("e", "?BOTH"),
         result("other", "PRIVATE", client="Birch"))
    now = scan(store, NOW, result("a", "BOTH", "?NEW", version="2"),
               result("c", "MOVED", client="Birch"), result("d"), result("e", "?BOTH"),
               result("other", "PRIVATE", client="Birch"))
    with store.transaction() as db:
        db.execute("UPDATE scan_finding_details SET first_seen=? WHERE run_id=? AND advisory_id='BOTH'",
                   (THEN, now))
        db.execute("UPDATE current_findings SET payload_json='{}'")
    initial = path.read_bytes()
    text = body(browser)
    assert "Printable view" in text and "print=yes" in text
    assert "fixed" not in text.lower()
    assert "2026-10-01" in plain(text).split("First seen", 1)[1]
    assert "also needs review" in text.lower()
    one = body(browser, client="ALDER", print="yes")
    assert "Birch" not in one and "PRIVATE" not in one and "<form" not in one
    for words in ("Version changed", "1 → 2", "Asset removed", "Moved to another client",
                  "Scan no longer reports it", "No longer found", "Still open", "New", "not recorded"):
        assert words in plain(one)
    for name in ("Alder", "Birch"):
        assert name in body(browser, print="yes")
    assert path.read_bytes() == initial


def test_legacy_and_limited_details_and_clients_unit(page):
    path, browser = page
    store = StateStore(path)
    scan(store, THEN, result("one", "CVE-2026-1234"))
    a = Asset("one", client="Alder", version="1")
    findings = tuple(Finding(a, Vulnerability(f"CVE-2026-{n}", cvss_score=score,
                            cisa_kev=kev, eu_kev=False, advisory_id=f"adv-{n}"),
                            Applicability.AFFECTED, "high", "test")
                     for n, score, kev in [(2010, 9.0, False), (2011, 2.0, True), (2012, 9.9, False)])
    hidden = Finding(a, Vulnerability("HIDDEN"), Applicability.NEEDS_REVIEW, "low", CVEDB_ONLY_REASON)
    scan(store, NOW, QueryResult(a, (*findings, hidden), ()))
    text = body(browser)
    assert text.index("2011") < text.index("2012") < text.index("2010")
    assert "HIDDEN" not in text
    summary = client_page(path, include_cvedb_only=False)[1][0]
    assert overview(text)[0][1:4] == ("1 → 3", "not recorded → 1", "0 → 0")
    assert summary.affected == 3 and summary.needs_review == 0
    with store.transaction() as db:
        db.execute("DROP TABLE scan_finding_details")
    assert "not recorded" in body(browser)
    assert not any(row[0] == "scan_finding_details" for row in store_tables(path))


def store_tables(path):
    with closing(sqlite3.connect(path)) as db:
        return db.execute("SELECT name FROM sqlite_master").fetchall()


def test_totals_and_limits(page):
    path, browser = page
    store = StateStore(path)
    scan(store, THEN, result("one"))
    scan(store, NOW, result("one", *(f"ID-{n:04}" for n in range(125))),
         *(result(f"asset-{i}", client=f"Name-{i:02}") for i in range(51)))
    text = body(browser)
    assert "of 125" in text and "ID-0000" in text and "ID-0124" not in text
    assert len(overview(text)) == 50 and "Name-50" in body(browser, page=2)
    assert "Name-50" in body(browser, print="yes")


def test_partial_checks_and_absent_clients(page):
    path, browser = page
    store = StateStore(path)
    old = scan(store, THEN, result("a", "BLIND"), result("b", "OUTAGE"), result("c", "UNCERTAIN"),
               result("gone", "GONE", client="Earlier"))
    now = scan(store, NOW, result("a"), result("b"), result("c"), result("new", "NEW", client="Later"))
    with store.transaction() as db:
        db.execute("UPDATE scan_assets SET payload_json='{}' WHERE asset_id='a' AND run_id=?", (old,))
        db.execute("INSERT INTO source_health VALUES (?, 'b', 'nvd', 'failed', ?, 'PRIVATE', NULL)", (now, NOW))
        db.execute("UPDATE scan_assets SET payload_json=json_set(payload_json,'$.coverage','coverage_unknown') "
                   "WHERE asset_id='c' AND run_id=?", (now,))
    text = body(browser)
    assert "PRIVATE" not in text and "nvd" in text
    assert "Earlier scan" in text and "Latest scan" in text
    assert overview(text)[0][-3:] == ("0", "0", "3")
    assert "Not compared" in text and "No longer found · 3" not in text
    assert "No earlier results for this client" in text and "No latest results for this client" in text
    assert all(name in text for name in ["BLIND", "OUTAGE", "UNCERTAIN", "GONE", "NEW"])


def test_missing_version_and_hidden_review_are_not_evidence_of_a_change(page):
    path, browser = page
    store = StateStore(path)
    scan(store, THEN, result("a", "UNVERIFIED"), result("b", "ONLY"))
    hidden = result("b", "?ONLY")
    item = Finding(hidden.asset, Vulnerability("ONLY"), Applicability.NEEDS_REVIEW, "low", CVEDB_ONLY_REASON)
    scan(store, NOW, result("a", version="unknown"), QueryResult(hidden.asset, (item,), ()))
    text = body(browser)
    assert overview(text)[0][-2] == "0"
    assert "Version not recorded" in text and "Version changed" not in text
    assert "Not compared · 2" in text


def test_ambiguous_aliases_and_changed_status(page):
    path, browser = page
    store = StateStore(path)
    old = scan(store, THEN, result("a", "PRIOR", "OPEN"))
    now = scan(store, NOW, result("a", "NEXT", "?OPEN"), result("b", "OTHER"))
    with store.transaction() as db:
        for run, asset, advisory in [(old, "a", "PRIOR"), (now, "a", "NEXT"), (now, "b", "OTHER")]:
            db.execute("INSERT INTO scan_findings VALUES (?,?,'SHARED',?,'affected')", (run, asset, advisory))
    text = body(browser)
    assert "Not compared · 3" in text and "Still open · 1" in text
    assert "Affected → Needs review" in plain(text)
    assert overview(text)[0][-3:] == ("0", "0", "0")


def test_shared_non_cve_alias_does_not_override_conflicting_cves(page):
    from cvebeacon.client_progress import client_progress

    path, _ = page
    store = StateStore(path)
    old = scan(store, THEN, result("a", "CVE-2026-9201"))
    now = scan(store, NOW, result("b", "CVE-2026-9202"))
    with store.transaction() as db:
        for run, asset, advisory in [(old, "a", "CVE-2026-9201"), (now, "b", "CVE-2026-9202")]:
            db.execute("INSERT INTO scan_findings VALUES (?,?,'SHARED',?,'affected')", (run, asset, advisory))
    client = client_progress(path)["clients"][0]
    assert [(s["title"], s["total"]) for s in client["sections"]] == [("Not compared", 2)]


def test_assignment_removed_and_tied_first_scan(page):
    path, browser = page
    store = StateStore(path)
    scan(store, THEN, result("a", "FIRST"), result("b", "UNCHANGED"))
    scan(store, THEN, result("a", "SECOND"), result("b", "UNCHANGED"))
    scan(store, NOW, result("a", "FIRST", client=""), result("b", "UNCHANGED"))
    text = body(browser, oldest="yes", print="yes")
    assert "FIRST" in text and "SECOND" not in text and "Client assignment removed" in text
    assert "SECOND" in body(browser)


def test_mixed_and_missing_metadata_and_unknown_applicability(page):
    path, browser = page
    store = StateStore(path)
    scan(store, THEN, result("a", "A"), result("b", "B"))
    now = scan(store, NOW, result("a", "A"), result("b", "B"))
    with store.transaction() as db:
        db.execute("UPDATE scan_finding_details SET payload_json='bad' WHERE asset_id='a'")
        db.execute("UPDATE scan_findings SET applicability='coverage_unknown' WHERE run_id=? AND asset_id='b'", (now,))
    text = body(browser)
    assert "not recorded" in text and "Coverage unknown" in text
    assert "Still open · 1" in text and "Not compared · 1" in text
    with store.transaction() as db:
        db.execute("DELETE FROM scan_asset_clients WHERE run_id=? AND asset_id='a'", (now,))
    assert "Scan history unavailable" in body(browser)


def save_snapshot(db, run, stamp, assets):
    db.execute("INSERT INTO runs VALUES (?,?,?,'completed',?,?,0)",
               (run, stamp, stamp, len(assets), sum(len(row[3]) for row in assets.values())))
    for key, (client, version, failed, findings) in assets.items():
        db.execute("INSERT INTO scan_assets VALUES (?,?,?)", (run, key, json.dumps(
            {"asset": {"version": version}, "coverage": None})))
        db.execute("INSERT INTO scan_asset_clients VALUES (?,?,?,?)", (run, key, client, client.casefold()))
        if failed:
            db.execute("INSERT INTO source_health VALUES (?,?,?,'failed',?,'',NULL)", (run, key, "vulncheck", stamp))
        for number, affected in findings.items():
            cve = f"CVE-2026-{1000 + number}"
            advisory = f"ADV-{number}" if run == "old" else cve
            for name in {advisory, cve}:
                db.execute("INSERT INTO scan_findings VALUES (?,?,?,?,?)",
                           (run, key, name, advisory, "affected" if affected else "needs_review"))
            if run == "new":
                payload = {"vulnerability": {"eu_kev": number % 3 == 0, "cisa_kev": False}}
                db.execute("INSERT INTO scan_finding_details VALUES (?,?,?,?,?,?)",
                           (run, key, advisory, stamp, stamp, json.dumps(payload)))


def expected(client, old, new):
    # Compute sets directly from the generated observations, before alias expansion.
    def counts(assets):
        owned = {a for a in assets if assets[a][0] == client}
        opened = {n for a in owned for n in assets[a][3]}
        affected = {n for a in owned for n, flag in assets[a][3].items() if flag}
        return owned, opened, affected

    before, prior, confirmed = counts(old)
    after, current, affected = counts(new)
    partial = {a for a in before | after if any(a in scan and scan[a][2] for scan in (old, new))}
    groups = {"New": set(), "Still open": set(), "No longer found": set(), "Not compared": set()}
    for n in prior | current:
        uncertain = any(n in scan[a][3] for scan, owned in [(old, before), (new, after)] for a in owned & partial)
        if not before or not after or uncertain:
            label = "Not compared"
        elif n in prior & current:
            label = "Still open"
        else:
            label = "New" if n in current else "No longer found"
        groups[label].add(f"CVE-2026-{1000 + n}")

    def pair(left, right):
        return f"{left if before else '—'} → {right if after else '—'}"

    row = (client + (" Partial checks" if partial else ""), pair(len(confirmed), len(affected)),
           pair("not recorded" if confirmed else 0, sum(n % 3 == 0 for n in affected)),
           pair(len(prior - confirmed), len(current - affected)),
           *(str(len(groups[label])) if before and after else "—" for label in ("New", "No longer found")),
           str(len(partial)))
    return row, groups


def test_random_histories_against_rendered_page(page):
    path, browser = page
    StateStore(path).initialize()
    rng = random.Random(14237)

    def snapshot(names):
        return {f"asset-{i}": (rng.choice(names), str(rng.randint(1, 3)), rng.random() < .15,
                               {n: rng.choice([True, False]) for n in rng.sample(range(10), rng.randrange(5))})
                for i in range(15) if rng.random() < .85}

    with closing(sqlite3.connect(path)) as db:
        for history in range(320):
            old = snapshot(["Alder", "Birch", "Cedar", "Dismissed"])
            new = snapshot(["Alder", "Birch", "Cedar", "Joined"])
            with db:
                for table in ("scan_finding_details", "scan_findings", "source_health",
                              "scan_asset_clients", "scan_assets", "runs"):
                    db.execute(f"DELETE FROM {table}")
                save_snapshot(db, "old", THEN, old)
                save_snapshot(db, "new", NOW, new)
            text = body(browser)
            names = sorted({row[0] for row in (*old.values(), *new.values())})
            articles = re.findall(r"<article[^>]*>(.*?)</article>", text, re.S)
            assert len(articles) == len(names) == len(overview(text))
            for name, row, detail in zip(names, overview(text), articles):
                counts, groups = expected(name, old, new)
                assert row == counts, history
                assert name in detail
                for title, identifiers in groups.items():
                    section = re.search(rf"<h3>{title} · (\d+)</h3>(.*?)(?=<h3>|$)", detail, re.S)
                    actual = re.findall(r"CVE-2026-\d+", section[2]) if section else []
                    assert sorted(actual) == sorted(identifiers), (history, name, title)
                    if title == "No longer found" and identifiers:
                        for item in re.findall(r"<li>(.*?)</li>", section[2], re.S):
                            n = int(re.search(r"CVE-2026-(\d+)", item)[1]) - 1000
                            assets = sorted(a for a, fields in old.items() if fields[0] == name and n in fields[3])
                            for asset in assets[:3]:
                                if asset not in new:
                                    why = "Asset removed"
                                elif new[asset][0] != name:
                                    why = "Moved to another client"
                                elif new[asset][1] != old[asset][1]:
                                    why = "Version changed"
                                else:
                                    why = "Scan no longer reports it"
                                assert f"{asset} · {why}" in item
