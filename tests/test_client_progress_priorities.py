"""Bounded client priorities reuse the selected progress comparison."""

from html import unescape
import re
from urllib.parse import parse_qs, urlsplit

import pytest

from cvebeacon import client_progress as progress
from cvebeacon.state import StateStore
from test_client_progress import NOW, THEN, body, overview, page, plain, result, risk, scan  # noqa: F401


def section(text):
    found = re.search(r'<section class="progress-priorities progress-screen".*?</section>', text, re.S)
    assert found
    return found[0]


def row(name, *, then=(0, 0, 0, 0, 0, 0, 0), now=(0, 0, 0, 0, 0, 0, 0), added=0,
        gaps=0, held=0):
    return dict(name=name, then=then, now=now, comparable=then is not None and now is not None,
                added=added, gaps=gaps, held=held)


def priorities(rows, lists=True):
    return progress._priorities(rows, "CISA or EU KEV", lists)


@pytest.mark.parametrize("selection", [{"date": "2026-10-02"}, {"month": "2026-10"}])
def test_priorities_span_pages_keep_links_and_leave_table_and_print_alone(page, monkeypatch, selection):
    path, browser = page
    store = StateStore(path)
    monkeypatch.setattr(progress, "PAGE_SIZE", 2)
    before = [result(f"asset-{n}", client=f"Client-{n}") for n in range(6)]
    after = [result(f"asset-{n}", f"CVE-2026-{2000+n}", client=f"Client-{n}") for n in range(6)]
    known = risk("known", cisa=True, client="Client-6")
    scan(store, THEN, *before, known)
    scan(store, NOW, *after, known, risk("extra", "CVE-2026-3000", cisa=True, client="Client-6"))
    first, second = (body(browser, page=n, **selection) for n in (1, 2))
    summary = section(first)
    assert summary == section(second)
    links = re.findall(r'<a href="([^"]+)">([^<]+)</a>', summary)
    assert [name for _, name in links] == ["Client-6", "Client-0", "Client-1", "Client-2", "Client-3"]
    assert "Showing 5 of 7 clients" in plain(summary)
    assert "2 affected advisories in CISA or EU KEV" in plain(summary)
    assert "1 new advisory" in plain(summary)
    for url, name in links:
        query = parse_qs(urlsplit(unescape(url)).query)
        assert query == {**{key: [value] for key, value in selection.items()}, "client": [name]}
        assert "progress-priorities" not in browser.get(unescape(url)).text
    assert [entry[0].split()[0] for entry in overview(first)] == ["Client-0", "Client-1", "All"]
    assert [entry[0].split()[0] for entry in overview(second)] == ["Client-2", "Client-3", "All"]
    printed = body(browser, print="yes", **selection)
    assert "progress-priorities" not in printed
    assert printed.count('<article class="card progress-client break"') == 7


def test_departed_priority_shows_same_inventory_notice_as_table(tmp_path):
    from cvebeacon import dashboard
    from watch_support import write_config
    config = write_config(tmp_path)
    config.inventory.path.write_text("asset_id,vendor,product,version,client\nb,Acme,Example,1,Birch\n")
    app = dashboard.create_app(config)
    store = StateStore(config.database_path)
    scan(store, THEN, result("a", client="Alder"), result("b", client="Birch"))
    scan(store, NOW, result("a", "CVE-2026-1234", client="Alder"), result("b", client="Birch"))
    text = body(app.test_client(), date="2026-10-02")
    assert "Alder No longer in the inventory" in plain(overview(text)[0][0])
    assert "Birch No longer in the inventory" not in plain(text)
    assert "Alder" in plain(section(text))
    assert "No longer in the inventory" in plain(section(text))


def test_priority_order_is_bounded_and_deterministic_without_reordering_rows():
    rows = [row("Zulu", now=(1, 1, 0, 0, 0, 0, 0)), row("New", added=2),
            row("Affected", now=(3, 0, 0, 3, 0, 0, 0)),
            row("Review", now=(0, 0, 2, 0, 0, 0, 2)),
            row("Coverage", now=(0, 0, 0, 0, 2, 0, 0)),
            row("alpha", now=(1, 1, 0, 0, 0, 0, 0)), row("Quiet")]
    original = list(rows)
    items, total = priorities(rows)
    assert [item["name"] for item in items] == ["alpha", "Zulu", "New", "Affected", "Review"]
    assert total == 6 and rows == original


def test_known_positives_keep_unknowns_missing_baselines_and_incomplete_notes():
    current = (2, 1, 0, 1, 1, 0, 0)
    items, total = priorities([row("No baseline", then=None, now=current, added=9, gaps=1, held=2)])
    assert total == 1
    item, = items
    assert item["reasons"] == ["1 affected advisory in CISA or EU KEV (known exploited)"]
    assert item["notes"] == ["No earlier results. Changes cannot be measured.",
                             "KEV status not recorded for 1 affected advisory.",
                             "Partial checks.", "2 advisories not compared."]


def test_unknown_disabled_missing_and_falling_counts_do_not_become_priority_signals():
    rows = [row("Unknown", then=(2, 0, 0, 2, 0, 0, 0), now=(2, 0, 0, 2, 0, 0, 0)),
            row("Gone", now=None, added=5),
            row("No baseline", then=None, now=(5, 0, 0, 5, 0, 0, 0), added=5),
            row("Falling", then=(5, 0, 2, 5, 2, 0, 2), now=(1, 0, 0, 1, 0, 0, 0))]
    assert priorities(rows) == ([], 0)
    assert priorities([row("Disabled", then=(1, 1, 0, 0, 0, 0, 0), now=(1, 1, 0, 0, 0, 0, 0))],
                      lists=False) == ([], 0)


def test_count_increases_explain_review_and_coverage_without_claiming_comparison():
    items, _ = priorities([row("Changes", now=(2, 0, 1, 2, 3, 0, 4), added=1, gaps=2, held=3)])
    item, = items
    assert item["reasons"] == ["1 new advisory", "Affected advisories 0 → 2",
                               "Advisories needing review 0 → 1", "Inconclusive assets 0 → 3",
                               "Assets needing review 0 → 4"]
    assert item["notes"] == ["KEV status not recorded for 2 affected advisories.",
                             "Partial checks.", "3 advisories not compared."]


def test_empty_priorities_never_claim_complete_coverage(page):
    path, browser = page
    store = StateStore(path)
    for stamp in (THEN, NOW):
        scan(store, stamp, result("a", client="Alder"), result("b", client="Birch"))
    summary = plain(section(body(browser)))
    assert "No known exploitation, new advisories or increases recorded" in summary
    assert "Unknown or incomplete checks can hide findings" in summary
    assert "all clear" not in summary.lower()


def test_missing_baseline_partial_checks_and_failed_attempt_keep_their_limits(page):
    path, browser = page
    store = StateStore(path)
    scan(store, NOW, risk(cisa=True), result("unknown", "CVE-2026-4567", version="unknown"),
         result("quiet", client="Birch"))
    summary = plain(section(body(browser)))
    assert "1 affected advisory in CISA or EU KEV" in summary
    assert "No earlier results. Changes cannot be measured." in summary
    assert "KEV status not recorded for 1 affected advisory." in summary
    assert "Partial checks." in summary and "2 advisories not compared." in summary
    assert "new advisory" not in summary and "→" not in summary
    scan(store, "2026-11-01T12:15:00+00:00", result("failed", "FAILED"), failed=True)
    text = body(browser)
    assert "The latest attempt failed. Current coverage is unknown." in plain(text)
    assert plain(section(text)) == summary
