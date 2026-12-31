"""Headless browser checks for the Products page's progressive enhancement.

The pages are rendered by the Flask test app, with the stylesheet and scripts
inlined the same way as the screenshot fixture, then loaded from a local file.
These tests skip when no Chromium-family browser is installed, unless the
lane requires them to fail with CVEBEACON_REQUIRE_BROWSER=1.
"""
import html
import json
from pathlib import Path
import os
import re
import shutil
import subprocess

import pytest

from cvebeacon import dashboard_web, web_assets
from cvebeacon.models import Applicability, Asset, Finding, QueryResult, Vulnerability
from cvebeacon.web_assets import paths

from test_dashboard import result as scan_result, setup  # noqa: F401
from test_dashboard_accounts import accounts, csrf  # noqa: F401
from test_dashboard_web import save, web  # noqa: F401

BROWSERS = ("chromium", "chromium-browser", "google-chrome", "google-chrome-stable", "msedge")
REQUIRE_BROWSER_ENV = "CVEBEACON_REQUIRE_BROWSER"


def browser_path():
    for name in BROWSERS:
        found = shutil.which(name)
        if found:
            return found
    if os.environ.get(REQUIRE_BROWSER_ENV) == "1":
        pytest.fail("no Chromium-family browser is installed; this lane requires browser layout tests")
    pytest.skip("no Chromium-family browser is installed")


def test_browser_discovery_still_skips_locally_when_unavailable(monkeypatch):
    monkeypatch.delenv(REQUIRE_BROWSER_ENV, raising=False)
    monkeypatch.setattr(shutil, "which", lambda name: None)
    with pytest.raises(pytest.skip.Exception, match="no Chromium-family browser is installed"):
        browser_path()


def test_browser_discovery_fails_clearly_when_required_but_unavailable(monkeypatch):
    monkeypatch.setenv(REQUIRE_BROWSER_ENV, "1")
    monkeypatch.setattr(shutil, "which", lambda name: None)
    with pytest.raises(BaseException) as error:
        browser_path()
    assert isinstance(error.value, pytest.fail.Exception), (
        f"required browser discovery must fail rather than skip: {error.value!r}")
    assert "no Chromium-family browser is installed" in str(error.value)


def test_browser_discovery_returns_available_browser_when_required(monkeypatch):
    monkeypatch.setenv(REQUIRE_BROWSER_ENV, "1")
    monkeypatch.setattr(shutil, "which", lambda name: "chromium-from-path" if name == "chromium" else None)
    assert browser_path() == "chromium-from-path"


def seed(config, products, reviews=()):
    _, output = paths(config, "Acme")
    detail = {"client": "Acme", "products": products, "reviews": list(reviews)}
    web_assets.replace_bytes(Path(str(output) + ".review.json"),
                             json.dumps(detail).encode("utf-8"))


def product(asset_id, hostname, name, category="framework", confidence="high", versions=("1.0",)):
    return {"asset_id": asset_id, "hostname": hostname, "vendor": name.casefold(),
            "product": name.casefold(), "name": name, "category": category,
            "categories": [category], "confidence": confidence, "versions": list(versions),
            "evidence_types": ["header"]}


def render_page(tmp_path, client, query, harness, fragment="", *, path="/web-assets/products",
                name="browser-page.html", harness_name="browser-harness.js", return_path=False):
    defaults = {} if path == "/findings" else {"client": "Acme"}
    response = client.get(path, query_string={**defaults, **query})
    assert response.status_code == 200, response.text
    static = Path(dashboard_web.__file__).parent / "static"
    text = response.text
    text = re.sub(r'<link rel="stylesheet" href="[^"]*dashboard\.css">',
                  lambda match: "<style>\n" + (static / "dashboard.css").read_text(encoding="utf-8")
                  + "\n</style>", text, count=1)
    text = re.sub(r'<script src="[^"]*ui\.js"></script>',
                  lambda match: "<script>\n" + (static / "ui.js").read_text(encoding="utf-8")
                  + "\n</script>", text, count=1)
    text = re.sub(r'<script src="[^"]*web-assets\.js" defer></script>',
                  lambda match: "<script defer>\n"
                  + (static / "web-assets.js").read_text(encoding="utf-8")
                  + "\n</script>", text, count=1)
    harness_path = tmp_path / harness_name
    harness_path.write_text(harness, encoding="utf-8", newline="\n")
    text = text.replace("</body>", '<script src="' + harness_name + '"></script></body>', 1)
    page_path = tmp_path / name
    page_path.write_text(text, encoding="utf-8", newline="\n")
    url = page_path.as_uri() + fragment
    return (page_path, url) if return_path else url


def dump_dom(url, *, width, height):
    result = subprocess.run(
        [browser_path(), "--headless=new", "--no-sandbox", "--disable-gpu",
         "--disable-dev-shm-usage", "--hide-scrollbars", "--force-device-scale-factor=1",
         "--allow-file-access-from-files",
         f"--window-size={width},{height}", "--virtual-time-budget=5000", "--dump-dom", url],
        capture_output=True, text=True, timeout=90, check=False)
    assert result.returncode == 0, result.stderr
    return result.stdout


def report(dom):
    match = re.search(r'<pre id="browser-check">(.*?)</pre>', dom, re.S)
    assert match, dom[-2000:]
    return json.loads(html.unescape(match.group(1)))


def finish_script(body):
    return ("(function () {\n"
            "  function finish(value) {\n"
            "    var pre = document.createElement('pre');\n"
            "    pre.id = 'browser-check';\n"
            "    pre.textContent = JSON.stringify(value);\n"
            "    document.body.appendChild(pre);\n"
            "  }\n"
            + body + "\n})();\n")


@pytest.mark.parametrize("storage", ["available", "blocked"])
def test_home_shortcuts_change_only_the_links(tmp_path, setup, storage):
    _, store, client = setup
    store.record_scan([scan_result()])
    harness = finish_script("""
      var key = "cvebeacon-home-shortcuts";
      var blocked = BLOCKED;
      if (blocked) {
        Object.defineProperty(window, "localStorage", {get: function () { throw Error(); }});
      } else {
        localStorage.setItem(key, "business");
      }
      document.addEventListener("DOMContentLoaded", function () {
        var menu = document.getElementById("home-shortcuts");
        function links(value) {
          if (value) {
            menu.value = value;
            menu.dispatchEvent(new Event("change"));
          }
          return Array.from(document.querySelectorAll("[data-shortcuts] a"))
            .filter(function (a) { return a.offsetWidth; }).map(function (a) { return a.textContent; });
        }
        menu.focus();
        var result = {visible: !!menu.offsetWidth, initial: links(), personal: links("personal"),
                      business: links("business"), clients: links("clients")};
        result.focused = document.activeElement === menu;
        if (!blocked) result.saved = localStorage.getItem(key);
        result.reset = links("default");
        if (!blocked) {
          result.cleared = localStorage.getItem(key) === null;
          localStorage.setItem(key, "invalid");
          window.dispatchEvent(new PageTransitionEvent("pageshow", {persisted: true}));
          result.invalid = links();
        }
        result.finding = document.querySelector(".attention-item").innerText;
        finish(result);
      });
    """.replace("BLOCKED", json.dumps(storage == "blocked")))
    url = render_page(tmp_path, client, {}, harness, path="/")
    result = report(dump_dom(url, width=540, height=800))
    assert result["visible"] and result["focused"]
    assert result["personal"] == ["View assets", "Check coverage"]
    assert result["business"] == ["Current findings", "Reports"]
    assert result["clients"] == ["Client progress", "Reported to clients"]
    assert result["reset"] == ["Client progress"]
    assert "CVE-2026-1234" in result["finding"]
    if storage == "available":
        assert result["initial"] == result["business"]
        assert result["saved"] == "clients" and result["cleared"]
        assert result["invalid"] == result["reset"]
    else:
        assert result["initial"] == result["reset"]


BULK_HARNESS = finish_script("""
  function state() {
    var form = document.querySelector('form[data-bulk-form]');
    var picks = Array.prototype.slice.call(form.querySelectorAll('input[name="pick"]'));
    var submitted = new FormData(form).getAll('pick');
    var count = form.querySelector('[data-bulk-count]').textContent.trim();
    return {count: count, submitted: submitted.length,
      closedChecked: picks.filter(function (box) {
        var group = box.closest('details.product-group');
        return Boolean(group) && !group.open && box.checked;
      }).length};
  }
  document.addEventListener('DOMContentLoaded', function () {
    var form = document.querySelector('form[data-bulk-form]');
    var choose = form.querySelector('[data-bulk-select-all]');
    var clear = form.querySelector('[data-bulk-clear]');
    var groups = document.querySelectorAll('details.product-group');
    var out = {initial: state()};
    choose.click();
    out.closed = state();
    groups[0].open = true;
    choose.click();
    out.open = state();
    groups[0].open = false;
    clear.click();
    out.clearedClosed = state();
    groups[1].open = true;
    clear.click();
    out.clearedOpen = state();
    var disabled = document.createElement('input');
    disabled.type = 'checkbox';
    disabled.name = 'pick';
    disabled.value = 'disabled';
    disabled.disabled = true;
    disabled.checked = true;
    groups[1].querySelector('tbody').appendChild(disabled);
    var hidden = document.createElement('input');
    hidden.type = 'checkbox';
    hidden.name = 'pick';
    hidden.value = 'hidden';
    hidden.style.display = 'none';
    groups[1].querySelector('tbody').appendChild(hidden);
    choose.click();
    out.extra = state();
    out.disabledChecked = disabled.checked;
    out.hiddenChecked = hidden.checked;
    clear.click();
    out.extraClear = state();
    out.disabledAfterClear = disabled.checked;
    finish(out);
  });
""")


def test_select_all_and_clear_only_change_visible_enabled_picks(tmp_path, web):
    config, _, _, client = web
    assert save(client).status_code == 303
    seed(config, [
        product("web-a1", "a.example", "Alpha"),
        product("web-a2", "a.example", "Beta"),
        product("web-b1", "b.example", "Gamma"),
        product("web-b2", "b.example", "Delta"),
    ])
    dom = dump_dom(render_page(tmp_path, client, {}, BULK_HARNESS), width=1400, height=900)
    result = report(dom)
    assert 'data-bulk-ready="true"' in dom
    assert result["initial"] == {"count": "0 selected", "submitted": 0, "closedChecked": 0}
    # Two closed site groups: Select all must not pick rows the user cannot see
    # and the count must match the submitted picks (none).
    assert result["closed"] == {"count": "0 selected", "submitted": 0, "closedChecked": 0}
    # One group open: Select all picks its two rows, never the closed group.
    assert result["open"] == {"count": "2 selected", "submitted": 2, "closedChecked": 0}
    # Closing the group keeps its selections; Clear leaves them and the count
    # still matches what the form would submit.
    assert result["clearedClosed"] == {"count": "2 selected", "submitted": 2, "closedChecked": 2}
    assert result["clearedOpen"] == {"count": "2 selected", "submitted": 2, "closedChecked": 2}
    # A disabled checked pick is not submitted and not counted; a layout-hidden
    # pick is not selected by Select all.
    assert result["extra"] == {"count": "4 selected", "submitted": 4, "closedChecked": 2}
    assert result["disabledChecked"] is True
    assert result["hiddenChecked"] is False
    assert result["extraClear"] == {"count": "2 selected", "submitted": 2, "closedChecked": 2}
    assert result["disabledAfterClear"] is True


ANCHOR_HARNESS = finish_script("""
  function metrics() {
    var target = document.getElementById('product-w-target');
    var group = target.closest('details.product-group');
    var others = Array.prototype.filter.call(
      document.querySelectorAll('details.product-group'),
      function (item) { return item !== group; });
    var rect = target.getBoundingClientRect();
    return {open: group.open,
            otherOpen: others.filter(function (item) { return item.open; }).length,
            scrollY: window.scrollY,
            inView: rect.top >= 0 && rect.bottom <= window.innerHeight};
  }
  document.addEventListener('DOMContentLoaded', function () {
    window.addEventListener('hashchange', function () {
      setTimeout(function () { finish(metrics()); }, 50);
    });
    window.location.hash = '#product-w-target';
  });
""")


def anchor_products():
    products = [product(f"web-a{index:02d}", "a.example", f"A{index:02d}") for index in range(25)]
    products.extend(product(f"web-b{index:02d}", "b.example", f"B{index:02d}") for index in range(12))
    products.append(product("w-target", "b.example", "ZTarget"))
    return products


def test_a_product_link_opens_only_its_closed_group_on_load(tmp_path, web):
    config, _, _, client = web
    assert save(client).status_code == 303
    seed(config, anchor_products())
    load_harness = finish_script("""
      document.addEventListener('DOMContentLoaded', function () {
        var target = document.getElementById('product-w-target');
        var group = target.closest('details.product-group');
        var others = Array.prototype.filter.call(
          document.querySelectorAll('details.product-group'),
          function (item) { return item !== group; });
        var rect = target.getBoundingClientRect();
        finish({open: group.open,
                otherOpen: others.filter(function (item) { return item.open; }).length,
                scrollY: window.scrollY,
                inView: rect.top >= 0 && rect.bottom <= window.innerHeight});
      });
    """)
    url = render_page(tmp_path, client, {}, load_harness, fragment="#product-w-target")
    result = report(dump_dom(url, width=1400, height=900))
    assert result["open"] is True
    assert result["otherOpen"] == 0
    assert result["scrollY"] > 0
    assert result["inView"] is True


def test_a_product_link_opens_its_group_after_hashchange(tmp_path, web):
    config, _, _, client = web
    assert save(client).status_code == 303
    seed(config, anchor_products())
    url = render_page(tmp_path, client, {}, ANCHOR_HARNESS)
    result = report(dump_dom(url, width=1400, height=900))
    assert result["open"] is True
    assert result["otherOpen"] == 0
    assert result["scrollY"] > 0
    assert result["inView"] is True


STICKY_HARNESS = finish_script("""
  document.addEventListener('DOMContentLoaded', function () {
    var panel = document.querySelector('details[data-filter-panel]');
    Array.prototype.forEach.call(document.querySelectorAll('details.product-group'), function (group) {
      group.open = true;
    });
    var out = {open: panel.open,
               position: getComputedStyle(panel).position,
               cssTop: getComputedStyle(panel).top,
               zIndex: getComputedStyle(panel).zIndex,
               pageHeight: document.documentElement.scrollHeight};
    window.scrollTo(0, 700);
    out.scrollY = window.scrollY;
    out.stickyTop = panel.getBoundingClientRect().top;
    finish(out);
  });
""")


def sticky_products():
    products = []
    for site in ("a.example", "b.example"):
        for index in range(12):
            products.append(product(f"web-{site[0]}{index:02d}", site, f"{site[0].upper()}Tech{index:02d}"))
    return products


def test_filter_panel_is_sticky_on_desktop_and_static_on_mobile(tmp_path, web):
    config, _, _, client = web
    assert save(client).status_code == 303
    seed(config, sticky_products())
    desktop = report(dump_dom(render_page(tmp_path, client, {}, STICKY_HARNESS),
                              width=1400, height=900))
    assert desktop["open"] is True
    assert desktop["position"] == "sticky"
    assert desktop["zIndex"] == "20"
    assert desktop["scrollY"] > 0
    assert desktop["stickyTop"] == float(desktop["cssTop"].removesuffix("px"))
    assert desktop["stickyTop"] == 56
    mobile = report(dump_dom(render_page(tmp_path, client, {}, STICKY_HARNESS),
                             width=380, height=800))
    assert mobile["open"] is False
    assert mobile["position"] == "static"
    active = report(dump_dom(render_page(tmp_path, client, {"tech": "ATech00"}, STICKY_HARNESS),
                             width=380, height=800))
    assert active["open"] is True
    assert active["position"] == "static"


BULK_BAR_HARNESS = finish_script("""
  document.addEventListener('DOMContentLoaded', function () {
    var bar = document.querySelector('.bulk-bar');
    window.scrollTo(0, 300);
    var rect = bar.getBoundingClientRect();
    var overlaps = 0;
    Array.prototype.forEach.call(
      document.querySelectorAll('.product-group > summary'), function (summary) {
        var other = summary.getBoundingClientRect();
        var vertical = Math.min(rect.bottom, other.bottom) - Math.max(rect.top, other.top);
        var horizontal = Math.min(rect.right, other.right) - Math.max(rect.left, other.left);
        if (vertical > 0 && horizontal > 0) overlaps += 1;
      });
    finish({position: getComputedStyle(bar).position,
            scrollY: window.scrollY, overlaps: overlaps});
  });
""")


NARROW_FINDINGS_SCRIPT = finish_script("""
  document.addEventListener('DOMContentLoaded', function () {
    var frame = document.createElement('iframe');
    frame.style.width = '380px';
    frame.style.height = '1600px';
    frame.style.border = '0';
    frame.addEventListener('load', function () {
      setTimeout(function () {
        var doc = frame.contentDocument;
        var win = frame.contentWindow;
        var panel = doc.querySelector('details[data-filter-panel]');
        finish({width: win.innerWidth,
                scrollWidth: Math.max(doc.documentElement.scrollWidth, doc.body.scrollWidth),
                groups: doc.querySelectorAll('details.finding-group').length,
                panelOpen: panel.open,
                panelPosition: win.getComputedStyle(panel).position});
      }, 100);
    });
    frame.src = 'findings-narrow.html';
    document.body.appendChild(frame);
  });
""")


def test_selection_toolbar_does_not_cover_product_summaries(tmp_path, web):
    config, _, _, client = web
    assert save(client).status_code == 303
    seed(config, sticky_products())
    result = report(dump_dom(render_page(tmp_path, client, {}, BULK_BAR_HARNESS),
                              width=1400, height=900))
    assert result["position"] == "static"
    assert result["scrollY"] > 0
    assert result["overlaps"] == 0


def frame_report(tmp_path, url, script, width=390):
    wrapper = tmp_path / "frame.html"
    harness = finish_script("""
      window.addEventListener('load', function () {
        const doc = document.querySelector('iframe').contentDocument;
        const width = doc.defaultView.innerWidth;
    """ + script + "});")
    wrapper.write_text(
        f'<iframe width="{width}" height="1600" src="{html.escape(url)}"></iframe>'
        f'<script>{harness}</script>', encoding="utf-8", newline="\n")
    measurements = report(dump_dom(wrapper.as_uri(), width=1400, height=1800))
    assert measurements["width"] == width
    return measurements


def test_home_without_scripts_keeps_default_action_and_attention_list(tmp_path, setup):
    _, store, client = setup
    store.record_scan([scan_result()])
    path, url = render_page(tmp_path, client, {}, "", path="/", return_path=True)
    policy = """<meta http-equiv="Content-Security-Policy" content="script-src 'none'">"""
    path.write_text(path.read_text(encoding="utf-8").replace("<head>", "<head>" + policy, 1),
                    encoding="utf-8", newline="\n")
    result = frame_report(tmp_path, url, """
        finish({width, menu: !!doc.getElementById('home-shortcuts').offsetWidth,
                links: Array.from(doc.querySelectorAll('[data-shortcuts] a'))
                  .filter(a => a.offsetWidth).map(a => a.textContent),
                attention: doc.querySelector('.attention-item').innerText,
                page: doc.documentElement.scrollWidth});
    """, width=320)
    assert not result["menu"] and result["links"] == ["Client progress"]
    assert "CVE-2026-1234" in result["attention"]
    assert result["page"] == result["width"]


def test_cve_ticket_and_selected_client_fit_phone(tmp_path):
    from test_dashboard_alert_triage import CVE, scan
    from test_dashboard_watch import login, seeded

    config, _, _, app, client = seeded(tmp_path)
    try:
        login(client, "ops")
        asset = Asset("unit-" + "x" * 100, "Acme", "Mail" + "W" * 96, "1",
                      client="North" + "C" * 60, system_id="system-" + "S" * 100)
        scan(config, asset)
        url = render_page(tmp_path, client, {"client": asset.client}, "", path=f"/watch/cve/{CVE}")
        result = frame_report(tmp_path, url, """
            const ticket = doc.querySelector('#evidence details');
            ticket.open = true;
            const text = ticket.querySelector('pre');
            const review = ticket.querySelector('ul');
            finish({width, page: doc.documentElement.scrollWidth,
                    fits: text.scrollWidth <= text.clientWidth && review.scrollWidth <= review.clientWidth,
                    text: text.innerText, review: review.innerText});
        """, width=320)
        assert result["page"] == result["width"] and result["fits"]
        assert asset.client in result["text"] and asset.asset_id in result["text"]
        for name in (asset.product, asset.system_id):
            assert name in result["review"] and name not in result["text"]
    finally:
        app.extensions["dashboard_jobs"].shutdown()


def test_long_site_filter_fits_phone(tmp_path, web):
    config, _, _, client = web
    assert save(client).status_code == 303
    site = "a" * 58 + ".example.org"
    seed(config, [product("web-a1", site, "Alpha")])
    url = render_page(tmp_path, client, {"site": site}, "")
    layout = frame_report(tmp_path, url, """
        const site = doc.getElementById('f-site');
        const rect = site.getBoundingClientRect();
        finish({width, value: site.value, left: rect.left, right: rect.right,
                page: doc.documentElement.scrollWidth});
    """)
    assert layout["value"] == site
    assert 0 <= layout["left"] < layout["right"] <= layout["width"]
    assert layout["page"] == layout["width"]


def test_filter_controls_share_top_and_bottom_edges(tmp_path, web):
    url = render_page(tmp_path, web[3], {}, "", path="/audit")
    layout = frame_report(tmp_path, url, """
        const controls = doc.querySelectorAll('form.filters :is(input[type=date], select, button)');
        finish({width, edges: Array.from(controls, control => {
            const rect = control.getBoundingClientRect();
            return [rect.top, rect.bottom];
        })});
    """, width=1280)
    assert len(layout["edges"]) == 4
    assert len(set(map(tuple, layout["edges"]))) == 1


def test_inventory_preview_keeps_case_sensitive_headings(tmp_path, web):
    from test_dashboard_inventory import general_paste

    client = web[3]
    sample = [{"version": "1", "Version": "2", 'Name <"&>': "3", "x" * 250: "4"}]
    preview = general_paste(client, json.dumps(sample), format="json")
    assert preview.status_code == 200
    path = tmp_path / "preview.html"
    css = client.get("/static/dashboard.css").text
    path.write_text(re.sub(r'<link rel="stylesheet" href="[^"]*dashboard\.css">',
                           lambda _: f"<style>{css}</style>", preview.text), encoding="utf-8", newline="\n")
    for width in (390, 1280):
        layout = frame_report(tmp_path, path.as_uri(), """
            const table = doc.querySelector('.compact-table');
            const headings = table.querySelectorAll('thead th');
            const cells = table.querySelectorAll('tbody td');
            finish({width, fields: Array.from(cells, (cell, i) => [
                headings[i+1].textContent, cell.dataset.label, cell.textContent,
                (width < 640 ? getComputedStyle(cell, '::before') : getComputedStyle(headings[i+1])).textTransform
            ]), fits: table.parentNode.scrollWidth <= table.parentNode.clientWidth});
        """, width=width)
        assert layout["fields"] == [[key, key, value, "none"] for key, value in sample[0].items()]
        assert layout["fits"]


def test_alert_dates_and_identifiers_stay_together_with_long_names(tmp_path):
    from test_dashboard_watch import login, seeded

    _, _, store, _, client = seeded(tmp_path)
    login(client, "reader")
    channel = "support-" + "operations" * 10
    with store.transaction() as db:
        db.execute("UPDATE watch_event SET rule=? WHERE rule='all'", ("platform-" + "x" * 54,))
        db.execute("UPDATE watch_delivery SET channel=?", (channel,))
    url = render_page(tmp_path, client, {"client": "", "channel": channel}, "", path="/watch/events")
    layout = frame_report(tmp_path, url, """
        const table = doc.querySelector('.alert-table');
        const cells = table.querySelectorAll('tbody td:first-child a, tbody td:nth-last-child(-n+2)');
        const lines = Array.from(cells, cell => {
            const range = doc.createRange();
            range.selectNodeContents(cell);
            return range.getClientRects().length;
        });
        table.querySelectorAll('details').forEach(item => item.open = true);
        const wrap = table.closest('.table-wrap');
        finish({width, lines, channel: doc.querySelector('.filter-chips').innerText,
                fits: wrap.scrollWidth <= wrap.clientWidth && doc.documentElement.scrollWidth <= width});
    """, width=1280)
    assert channel in layout["channel"] and layout["fits"]
    assert len(layout["lines"]) >= 3 and set(layout["lines"]) == {1}


def test_asset_source_observations_stack_only_on_phone(tmp_path, setup):
    _, store, client = setup
    store.record_scan([scan_result()])
    url = render_page(tmp_path, client, {"asset_id": "a"}, "", path="/asset")
    script = """
        const region = doc.querySelector('[aria-label="Source observations"]');
        const cells = Array.from(region.querySelectorAll('tbody td'));
        finish({width, overflow: region.scrollWidth - region.clientWidth,
                tops: cells.map(cell => cell.getBoundingClientRect().top),
                labels: cells.map(cell => doc.defaultView.getComputedStyle(cell, '::before').content)});
    """
    desktop = frame_report(tmp_path, url, script, width=1280)
    assert len(set(desktop["tops"])) == 1
    phone = frame_report(tmp_path, url, script)
    assert phone["overflow"] == 0
    assert len(set(phone["tops"])) == 6 and phone["tops"] == sorted(phone["tops"])
    assert phone["labels"][2:5] == ['"Last check result"', '"Freshness"', '"Checked / source timestamp"']


def test_filter_fields_stay_on_one_row_at_1400(tmp_path, web):
    config, _, _, client = web
    assert save(client).status_code == 303
    seed(config, [product("web-a1", "a.example", "Alpha")])
    harness = finish_script("""
      document.addEventListener('DOMContentLoaded', function () {
        var fields = Array.prototype.slice.call(
          document.querySelectorAll('.filter-fields > *'));
        var tops = fields.map(function (field) {
          return Math.round(field.getBoundingClientRect().top);
        });
        finish({count: fields.length,
                rows: new Set(tops).size,
                width: document.documentElement.scrollWidth,
                client: document.documentElement.clientWidth});
      });
    """)
    result = report(dump_dom(render_page(tmp_path, client, {}, harness),
                              width=1400, height=900))
    assert result["count"] == 7
    assert result["rows"] == 1
    assert result["width"] == result["client"] == 1400


FILTER_TEXT_HARNESS = finish_script("""
  document.addEventListener('DOMContentLoaded', function () {
    function fit(selector, optionRoom) {
      var field = document.querySelector(selector);
      var style = getComputedStyle(field);
      var context = document.createElement('canvas').getContext('2d');
      context.font = style.font;
      var text = selector === '#f-tech' ? field.placeholder
                                        : field.options[field.selectedIndex].text;
      var width = field.clientWidth - parseFloat(style.paddingLeft)
                  - parseFloat(style.paddingRight) - optionRoom;
      return {selector: selector, text: text, width: width,
                textWidth: context.measureText(text).width};
    }
    var confidence = document.querySelector('.filter-confidence');
    finish({fields: [fit('#f-category', 20), fit('#f-site', 20), fit('#f-tech', 0)],
            confidenceOverflow: confidence.scrollWidth - confidence.clientWidth});
  });
""")


@pytest.mark.parametrize("width", [1200, 1400])
def test_filter_text_is_not_clipped_at_desktop_widths(tmp_path, web, width):
    config, _, _, client = web
    assert save(client).status_code == 303
    seed(config, [product("web-a1", "a.example", "Alpha")])
    result = report(dump_dom(render_page(tmp_path, client, {}, FILTER_TEXT_HARNESS),
                              width=width, height=900))
    assert result["confidenceOverflow"] <= 0
    for field in result["fields"]:
        assert field["width"] >= field["textWidth"], (width, field)


FINDINGS_GRID_HARNESS = finish_script("""
  document.addEventListener('DOMContentLoaded', function () {
    document.querySelector('details[data-filter-panel]').open = true;
    var fields = Array.prototype.slice.call(
      document.querySelectorAll('.filter-fields > *'));
    var rects = fields.map(function (field) {
      var rect = field.getBoundingClientRect();
      return {top: Math.round(rect.top), left: Math.round(rect.left),
              width: rect.width};
    });
    var firstTop = rects[0].top;
    var firstRow = rects.filter(function (rect) { return rect.top === firstTop; });
    finish({count: fields.length,
            columns: new Set(rects.map(function (rect) { return rect.left; })).size,
            firstRow: firstRow.length,
            widths: firstRow.map(function (rect) { return rect.width; })});
  });
""")


def test_findings_keeps_five_equal_filter_columns_at_1400(tmp_path, setup):
    _, _, client = setup
    result = report(dump_dom(
        render_page(tmp_path, client, {}, FINDINGS_GRID_HARNESS, path="/findings",
                    name="findings-grid.html", harness_name="findings-grid.js"),
        width=1400, height=900))
    assert result["columns"] == 5
    assert result["firstRow"] == 5
    assert max(result["widths"]) - min(result["widths"]) <= 1


def test_opening_a_technology_shows_a_scrollable_list_of_sites_on_mobile(tmp_path, web):
    config, _, _, client = web
    assert save(client).status_code == 303
    seed(config, [product(f"web-a{i}", f"site{i:02}.example", "Alpha") for i in range(25)])
    harness = finish_script("""
      const group = document.querySelector('.web-tech-group');
      group.querySelector('summary').click();
      const panel = group.querySelector('.web-evidence-panel');
      const sites = panel.querySelectorAll('li');
      const firstVisible = panel.getBoundingClientRect().height > 0 &&
          !panel.closest('details:not([open])') && group.querySelector('dd') === panel;
      panel.scrollTop = panel.scrollHeight;
      finish({firstVisible, count: sites.length, scrolled: panel.scrollTop > 0,
              last: sites[sites.length-1].innerText.includes('site24.example'),
              desktopClosed: !document.querySelector('.web-tech-table details.web-evidence').open});
    """)
    url = render_page(tmp_path, client, {"view": "tech"}, harness)
    assert report(dump_dom(url, width=390, height=800)) == {
        "firstVisible": True, "count": 25, "scrolled": True, "last": True, "desktopClosed": True}


def test_by_technology_collapses_each_technology_to_its_summary_on_mobile(tmp_path, web):
    config, _, _, client = web
    assert save(client).status_code == 303
    seed(config, [
        product("web-a1", "a.example", "Alpha", category="web-server"),
        product("web-a2", "a.example", "Beta", category="language"),
        product("web-b1", "b.example", "Gamma", category="js-library"),
    ])
    harness = finish_script("""
      document.addEventListener('DOMContentLoaded', function () {
        var groups = Array.prototype.slice.call(
          document.querySelectorAll('details.web-tech-group'));
        finish({groups: groups.length,
                open: groups.filter(function (group) { return group.open; }).length,
                table: getComputedStyle(document.querySelector('.web-tech-table-wrap')).display,
                cards: getComputedStyle(document.querySelector('.web-tech-groups')).display,
                width: document.documentElement.scrollWidth,
                client: document.documentElement.clientWidth});
      });
    """)
    mobile = report(dump_dom(render_page(tmp_path, client, {"view": "tech"}, harness),
                             width=380, height=800))
    assert mobile["groups"] == 3
    assert mobile["open"] == 0
    assert mobile["table"] == "none"
    assert mobile["cards"] == "grid"
    assert mobile["width"] == mobile["client"]
    desktop = report(dump_dom(render_page(tmp_path, client, {"view": "tech"}, harness),
                              width=1400, height=900))
    assert desktop["table"] == "block"
    assert desktop["cards"] == "none"


LONG_SITE_HARNESS = finish_script("""
  document.addEventListener('DOMContentLoaded', function () {
    var name = document.querySelector('.site-name');
    var identity = document.querySelector('.site-identity');
    finish({width: document.documentElement.scrollWidth,
            client: document.documentElement.clientWidth,
            nameRight: name.getBoundingClientRect().right,
            identityRight: identity.getBoundingClientRect().right});
  });
""")


def test_long_hostname_wraps_without_page_scroll_on_mobile(tmp_path, web):
    _, _, _, client = web
    hostname = ".".join(["a" * 60, "b" * 60, "c" * 60, "example"])
    assert save(client, hostname=hostname).status_code == 303
    result = report(dump_dom(
        render_page(tmp_path, client, {}, LONG_SITE_HARNESS, path="/web-assets/sites"),
        width=380, height=800))
    assert result["width"] == result["client"]
    assert result["nameRight"] <= result["identityRight"] + 1


CHANGES_FORM_HARNESS = finish_script("""
  document.addEventListener('DOMContentLoaded', function () {
    var select = document.querySelector('#web-sync-removal');
    var button = Array.prototype.find.call(
      document.querySelectorAll('form.sync-settings-form button[type="submit"]'),
      function (item) { return item.textContent.trim() === 'Save sync settings'; });
    finish({gap: Math.round(button.getBoundingClientRect().top
                            - select.getBoundingClientRect().bottom),
            width: document.documentElement.scrollWidth,
            client: document.documentElement.clientWidth});
  });
""")


def test_changes_sync_settings_have_no_large_gap_at_1400(tmp_path, web):
    _, _, _, client = web
    assert save(client).status_code == 303
    result = report(dump_dom(
        render_page(tmp_path, client, {}, CHANGES_FORM_HARNESS, path="/web-assets/changes"),
        width=1400, height=900))
    assert result["width"] == result["client"] == 1400
    assert result["gap"] < 56



def narrow_findings_page(tmp_path, client, query=None):
    render_page(tmp_path, client, query or {}, "", path="/findings",
                name="findings-narrow.html", harness_name="findings-narrow-empty.js")
    wrapper = tmp_path / "findings-narrow-wrapper.html"
    wrapper.write_text("<!doctype html><body><script>" + NARROW_FINDINGS_SCRIPT
                       + "</script></body>", encoding="utf-8", newline="\n")
    return wrapper.as_uri()


def finding_result(asset_id, client, product, cve_id, applicability=Applicability.AFFECTED):
    asset = Asset(asset_id, "Acme", product, "1.0", client=client)
    vulnerability = Vulnerability(cve_id, cvss_score=9.1, cisa_kev=True)
    return QueryResult(
        asset,
        (Finding(asset, vulnerability, applicability, "high", f"reason for {product}"),),
        (),
    )


def test_findings_filters_stay_in_flow_and_the_page_fits_mobile(tmp_path, setup):
    config, store, client = setup
    config.inventory.path.write_text(
        "asset_id,vendor,product,version,client\n"
        "a,Acme,Widget,1.0,Acme\n"
        "b,Acme,Gadget,1.0,Acme\n"
        "c,Beta,Server,2.0,Beta\n"
        "d,Beta,Library,3.0,Beta\n",
        encoding="utf-8",
    )
    store.record_scan([
        finding_result("a", "Acme", "Widget", "CVE-2026-0001"),
        finding_result("b", "Acme", "Gadget", "CVE-2026-0002", Applicability.NEEDS_REVIEW),
        finding_result("c", "Beta", "Server", "CVE-2026-0003"),
        finding_result("d", "Beta", "Library", "CVE-2026-0004", Applicability.COVERAGE_UNKNOWN),
    ])
    desktop = report(dump_dom(
        render_page(tmp_path, client, {}, STICKY_HARNESS, path="/findings",
                    name="findings-desktop.html", harness_name="findings-desktop.js"),
        width=1400, height=900))
    assert desktop["open"] is False
    assert desktop["position"] == "static"
    assert desktop["zIndex"] == "auto"
    assert desktop["scrollY"] > 0

    mobile = report(dump_dom(
        render_page(tmp_path, client, {}, STICKY_HARNESS, path="/findings",
                    name="findings-mobile.html", harness_name="findings-mobile.js"),
        width=380, height=800))
    assert mobile["open"] is False
    assert mobile["position"] == "static"

    width = report(dump_dom(narrow_findings_page(tmp_path, client), width=500, height=900))
    assert width["width"] == 380
    assert width["scrollWidth"] <= width["width"]
    assert width["groups"] == 2
    assert width["panelOpen"] is False
    assert width["panelPosition"] == "static"


FINDINGS_FILTER_HARNESS = finish_script("""
  document.addEventListener('DOMContentLoaded', function () {
    var panel = document.querySelector('details[data-filter-panel]');
    var summary = panel.querySelector('summary');
    var form = panel.querySelector('form');
    var out = {initialOpen: panel.open,
               summaryDisplay: window.getComputedStyle(summary).display,
               summaryText: summary.textContent.trim(),
               formHeight: Math.round(form.getBoundingClientRect().height)};
    summary.click();
    out.open = panel.open;
    out.openFormHeight = Math.round(form.getBoundingClientRect().height);
    out.position = window.getComputedStyle(panel).position;
    out.cssTop = window.getComputedStyle(panel).top;
    window.scrollTo(0, 700);
    out.scrollY = window.scrollY;
    out.stickyTop = panel.getBoundingClientRect().top;
    finish(out);
  });
""")




def render_report_page(tmp_path, client, query, harness):
    response = client.get("/web-assets/report", query_string={"client": "Acme", **query})
    assert response.status_code == 200, response.text
    static = Path(dashboard_web.__file__).parent / "static"
    text = response.text
    text = re.sub(r'<link rel="stylesheet" href="[^"]*tech_report\.css">',
                  lambda match: "<style>\n" + (static / "tech_report.css").read_text(encoding="utf-8")
                  + "\n</style>", text, count=1)
    text = re.sub(r'<link rel="stylesheet" href="[^"]*dashboard\.css">',
                  lambda match: "<style>\n" + (static / "dashboard.css").read_text(encoding="utf-8")
                  + "\n</style>", text, count=1)
    text = re.sub(r'<script src="[^"]*ui\.js"></script>',
                  lambda match: "<script>\n" + (static / "ui.js").read_text(encoding="utf-8")
                  + "\n</script>", text, count=1)
    text = re.sub(r'<script src="[^"]*web-assets\.js" defer></script>',
                  lambda match: "<script defer>\n"
                  + (static / "web-assets.js").read_text(encoding="utf-8")
                  + "\n</script>", text, count=1)
    harness_path = tmp_path / "report-browser-harness.js"
    harness_path.write_text(harness, encoding="utf-8", newline="\n")
    text = text.replace("</body>", '<script src="report-browser-harness.js"></script></body>', 1)
    page_path = tmp_path / "report-browser-page.html"
    page_path.write_text(text, encoding="utf-8", newline="\n")
    return page_path.as_uri()


REPORT_HARNESS = finish_script("""
  document.addEventListener('DOMContentLoaded', function () {
    var panel = document.querySelector('details[data-filter-panel]');
    var groups = document.querySelectorAll('details.report-site-group');
    var table = groups[0].querySelector('.tech-report-site-table-wrap');
    var cards = groups[0].querySelector('.report-tech-cards');
    var out = {
      width: document.documentElement.scrollWidth,
      client: document.documentElement.clientWidth,
      panelOpen: panel.open,
      panelPosition: getComputedStyle(panel).position,
      groups: groups.length,
      firstOpen: groups[0].open,
      secondOpen: groups[1].open,
      columns: groups[0].querySelectorAll('thead th').length,
      tableDisplay: getComputedStyle(table).display,
      cardsDisplay: getComputedStyle(cards).display,
      cards: groups[0].querySelectorAll('.report-tech-card').length
    };
    groups[1].open = true;
    var wrap = groups[1].querySelector('.tech-report-site-table-wrap');
    out.tableScroll = wrap.scrollWidth > wrap.clientWidth;
    out.after = document.documentElement.scrollWidth;
    finish(out);
  });
""")


def seed_findings(config, store):
    config.inventory.path.write_text(
        "asset_id,vendor,product,version,client\n"
        "a,Acme,Widget,1.0,Acme\n"
        "b,Acme,Gadget,1.0,Acme\n"
        "c,Beta,Server,2.0,Beta\n"
        "d,Beta,Library,3.0,Beta\n",
        encoding="utf-8",
    )
    store.record_scan([
        finding_result("a", "Acme", "Widget", "CVE-2026-0001"),
        finding_result("b", "Acme", "Gadget", "CVE-2026-0002", Applicability.NEEDS_REVIEW),
        finding_result("c", "Beta", "Server", "CVE-2026-0003"),
        finding_result("d", "Beta", "Library", "CVE-2026-0004", Applicability.COVERAGE_UNKNOWN),
    ])


def test_findings_filter_disclosure_toggles_on_desktop_and_starts_closed_mobile(
        tmp_path, setup):
    config, store, client = setup
    seed_findings(config, store)

    desktop = report(dump_dom(
        render_page(tmp_path, client, {}, FINDINGS_FILTER_HARNESS, path="/findings",
                    name="findings-panel-desktop.html",
                    harness_name="findings-panel-desktop.js"),
        width=1400, height=900))
    assert desktop["initialOpen"] is False
    assert desktop["summaryDisplay"] != "none"
    assert desktop["summaryText"].startswith("Filters")
    assert desktop["formHeight"] == 0
    assert desktop["open"] is True
    assert desktop["openFormHeight"] > 0
    assert desktop["position"] == "static"
    assert desktop["scrollY"] > 0
    assert desktop["stickyTop"] < 0

    mobile = report(dump_dom(
        render_page(tmp_path, client, {"applicability": "affected"},
                    FINDINGS_FILTER_HARNESS, path="/findings",
                    name="findings-panel-mobile.html",
                    harness_name="findings-panel-mobile.js"),
        width=380, height=800))
    assert mobile["initialOpen"] is False
    assert mobile["summaryDisplay"] != "none"
    assert "Filters (1 active)" in mobile["summaryText"]
    assert mobile["formHeight"] == 0
    assert mobile["position"] == "static"


def test_findings_long_values_fit_the_mobile_page(tmp_path, setup):
    config, store, client = setup
    long_asset = "x" * 256
    long_client = "C" * 60
    purl = "pkg:maven/org.springframework.security/spring-security-core@6.2.1"
    config.inventory.path.write_text(
        "asset_id,client,purl\n" + f"{long_asset},{long_client},{purl}\n",
        encoding="utf-8",
    )
    asset = Asset(long_asset, purl=purl, client=long_client)
    vulnerability = Vulnerability("CVE-2026-1234", cvss_score=9.1)
    store.record_scan([QueryResult(
        asset, (Finding(asset, vulnerability, Applicability.AFFECTED, "high", "reason"),), ()
    )])

    width = report(dump_dom(
        narrow_findings_page(tmp_path, client, {"purl": purl}), width=500, height=900))
    assert width["width"] == 380
    assert width["scrollWidth"] <= width["width"]
    assert width["groups"] == 1


def test_report_groups_do_not_scroll_the_page_and_filters_stay_usable(tmp_path, web):
    config, _, _, client = web
    assert save(client).status_code == 303
    seed(config, [
        product(f"web-a{index:02d}", "a.example", f"Alpha{index:02d}") for index in range(8)
    ] + [
        product(f"web-b{index:02d}", "b.example", f"Beta{index:02d}") for index in range(8)
    ])
    desktop = report(dump_dom(render_report_page(tmp_path, client, {}, REPORT_HARNESS),
                              width=1400, height=900))
    assert desktop["panelOpen"] is True
    assert desktop["panelPosition"] == "sticky"
    assert desktop["groups"] == 2
    assert desktop["firstOpen"] is True and desktop["secondOpen"] is False
    assert desktop["columns"] == 9
    assert desktop["tableDisplay"] == "block" and desktop["cardsDisplay"] == "none"
    assert desktop["cards"] == 8
    assert desktop["width"] == desktop["client"] == 1400
    assert desktop["after"] == desktop["client"]
    mobile = report(dump_dom(render_report_page(tmp_path, client, {}, REPORT_HARNESS),
                             width=380, height=800))
    assert mobile["panelOpen"] is False
    assert mobile["panelPosition"] == "static"
    assert mobile["groups"] == 2
    assert mobile["columns"] == 9
    assert mobile["tableDisplay"] == "none" and mobile["cardsDisplay"] == "grid"
    assert mobile["cards"] == 8
    assert mobile["width"] == mobile["client"]
    assert mobile["client"] <= 640
    assert mobile["after"] == mobile["client"]
    assert mobile["tableScroll"] is False


FLAT_WIDTH_HARNESS = finish_script("""
  document.addEventListener('DOMContentLoaded', function () {
    var wrap = document.querySelector('.tech-report-flat-table').closest('.table-wrap');
    finish({width: document.documentElement.scrollWidth,
            client: document.documentElement.clientWidth,
            fields: Array.from(wrap.querySelectorAll('tbody tr:first-child > *'))
              .filter(cell => cell.getClientRects().length && getComputedStyle(cell, '::before').content !== 'none')
              .map(cell => cell.dataset.label),
            tableScroll: wrap.scrollWidth > wrap.clientWidth});
  });
""")


LONG_WIDTH_HARNESS = finish_script("""
  document.addEventListener('DOMContentLoaded', function () {
    function longest(selector) {
      var lengths = Array.prototype.map.call(document.querySelectorAll(selector), function (item) {
        return item.textContent.length;
      });
      return Math.max.apply(null, lengths);
    }
    finish({width: document.documentElement.scrollWidth,
            client: document.documentElement.clientWidth,
            site: longest('.report-site-group .group-title'),
            technology: longest('.report-tech-card-head strong')});
  });
""")


def test_report_page_does_not_scroll_with_long_unbroken_values(tmp_path, web):
    config, _, _, client = web
    assert save(client).status_code == 303
    name = "W" * 200
    site = "S" * 200 + ".example"
    seed(config, [product("web-long", site, name, versions=("W" * 200,))])
    result = report(dump_dom(render_report_page(tmp_path, client, {}, LONG_WIDTH_HARNESS),
                             width=380, height=800))
    assert result["site"] == len(site)
    assert result["technology"] == len(name)
    assert result["client"] <= 640
    assert result["width"] == result["client"]


def test_report_flat_view_keeps_all_fields_without_sideways_scrolling_on_mobile(tmp_path, web):
    config, _, _, client = web
    assert save(client).status_code == 303
    seed(config, [
        product(f"web-a{index:02d}", "a.example", f"Alpha{index:02d}") for index in range(8)
    ])
    result = report(dump_dom(render_report_page(tmp_path, client, {"view": "tech"}, FLAT_WIDTH_HARNESS),
                             width=380, height=800))
    assert result["width"] == result["client"]
    assert result["client"] <= 640
    assert result["tableScroll"] is False
    assert len(result["fields"]) == 14
    assert result["fields"][:2] == ["Site", "Technology"]


def test_printed_technology_table_fits_the_page(tmp_path, web):
    config, _, _, client = web
    assert save(client).status_code == 303
    seed(config, [product("web-a1", "a.example", "Alpha")])
    url = render_report_page(tmp_path, client, {"view": "tech"}, "")
    layout = frame_report(tmp_path, url, """
        // Apply print rules at a paper width without a printer or a PDF reader.
        for (const sheet of doc.styleSheets) {
            for (const rule of sheet.cssRules) {
                if (rule.media) rule.media.mediaText = rule.media.mediaText
                    .replaceAll("screen", "not all").replaceAll("print", "all");
            }
        }
        const table = doc.querySelector('.tech-report-flat-table');
        finish({width, fits: table.parentNode.scrollWidth <= table.parentNode.clientWidth,
                visible: Array.from(table.tBodies[0].rows[0].cells).filter(c => c.offsetHeight).length});
    """, width=794)
    assert layout["fits"] and layout["visible"] == 14


TAB_VISIBILITY_HARNESS = finish_script("""
  document.addEventListener('DOMContentLoaded', function () {
    var tabs = document.querySelector('.section-tabs');
    var wrap = document.querySelector('.section-tabs-wrap');
    var current = tabs.querySelector('[aria-current="page"]');
    var tabsRect = tabs.getBoundingClientRect();
    var currentRect = current.getBoundingClientRect();
    var fadeStyle = getComputedStyle(wrap, '::after');
    var fadeWidth = fadeStyle.display === 'none' ? 0 : parseFloat(fadeStyle.width) || 0;
    finish({label: current.textContent.trim(),
            current: current.getAttribute('aria-current'),
            visible: currentRect.left >= tabsRect.left - 1
                     && currentRect.right <= tabsRect.right + 1,
            right: currentRect.right,
            rightLimit: tabsRect.right - fadeWidth,
            fade: fadeStyle.content,
            breadcrumb: document.querySelector('.breadcrumb').getClientRects().length,
            eyebrow: document.querySelectorAll('.page-header .eyebrow').length,
            scrollLeft: tabs.scrollLeft,
            scrollWidth: tabs.scrollWidth,
            clientWidth: tabs.clientWidth});
  });
""")


@pytest.mark.parametrize("path,label", [
    ("/web-assets", "Overview"),
    ("/web-assets/sites", "Sites"),
    ("/web-assets/detection", "Detection"),
    ("/web-assets/products", "Products"),
    ("/web-assets/changes", "Changes"),
    ("/web-assets/report", "Report"),
])
def test_active_section_tab_is_visible_at_380_px(tmp_path, web, path, label):
    _, _, _, client = web
    assert save(client).status_code == 303
    assert client.post("/web-assets/inventory/sync", data={
        "csrf": csrf(client), "client": "Acme", "action": "mode", "mode": "review",
        "auto_remove": "default",
    }).status_code == 303
    result = report(dump_dom(
        render_page(tmp_path, client, {}, TAB_VISIBILITY_HARNESS, path=path),
        width=380, height=800))
    assert result["current"] == "page"
    assert result["label"].startswith(label)
    assert result["scrollWidth"] <= result["clientWidth"]
    assert not result["breadcrumb"] and not result["eyebrow"]
    assert result["visible"] is True
    assert result["right"] <= result["rightLimit"] + 1
    if label == "Report":
        assert result["fade"] == "none"


@pytest.mark.parametrize("width", [380, 1400])
def test_keyboard_focus_starts_at_the_first_asset(tmp_path, setup, width):
    config, _, client = setup
    config.inventory.path.write_text("asset_id,vendor,product,version\n" + "".join(
        f"item-{number:03d},Example,Widget,1\n" for number in range(60)), encoding="utf-8", newline="\n")
    harness = finish_script("""
      window.addEventListener('load', function () {
        var region = document.querySelector('.table-wrap');
        region.focus();
        finish({focused: document.activeElement === region,
                bar: document.querySelector('.topbar').getBoundingClientRect().bottom,
                start: region.querySelector(matchMedia('(max-width: 640px)').matches
                    ? 'tbody tr' : 'th').getBoundingClientRect().top,
                first: region.querySelector('tbody tr').getBoundingClientRect().bottom,
                wide: region.scrollWidth > region.clientWidth});
      });
    """)
    url = render_page(tmp_path, client, {"client": ""}, harness, path="/assets")
    result = report(dump_dom(url, width=width, height=800))
    assert result["focused"] and not result["wide"]
    assert result["bar"] <= result["start"] < result["first"] <= 800


@pytest.mark.parametrize("width", [380, 1400])
def test_backup_details_fit_beside_visible_actions(tmp_path, accounts, width):
    from cvebeacon import backup
    from test_dashboard_accounts import login

    config, _, _, client = accounts
    login(client, "admin")
    backup.create(config)
    harness = finish_script("""
      window.addEventListener('load', function () {
        var region = document.querySelector('.table-wrap');
        var details = region.querySelector('details');
        details.open = true;
        var word = document.createRange();
        word.setStart(details.querySelector('strong').firstChild, 0);
        word.setEnd(details.querySelector('strong').firstChild, 'Database'.length);
        finish({fits: region.scrollWidth <= region.clientWidth,
                actions: region.querySelector('td:nth-child(2)').getBoundingClientRect().right
                         <= region.getBoundingClientRect().right,
                lines: word.getClientRects().length});
      });
    """)
    url = render_page(tmp_path, client, {}, harness, path="/backups/")
    result = report(dump_dom(url, width=width, height=800))
    assert width == 380 or result["fits"]
    assert result["actions"] and result["lines"] == 1


REVIEW_ANCHOR_HARNESS = finish_script("""
  window.addEventListener('load', function () {
    window.setTimeout(function () {
      var heading = document.querySelector('#reviews .card-title');
      var bar = document.querySelector('.topbar').getBoundingClientRect();
      var rect = heading.getBoundingClientRect();
      finish({top: Math.round(rect.top),
              barBottom: Math.round(bar.bottom),
              hash: window.location.hash});
    }, 100);
  });
""")


def test_review_anchor_clears_the_sticky_header_at_380(tmp_path, web):
    config, _, _, client = web
    assert save(client).status_code == 303
    seed(config, [], reviews=[{
        "asset_id": "web-a1", "reason": "version-conflict", "product": "jQuery",
        "detail": "Two versions were seen on the same page.", "versions": ["1.0", "2.0"],
    }])
    result = report(dump_dom(render_page(
        tmp_path, client, {}, REVIEW_ANCHOR_HARNESS, fragment="#reviews",
        path="/web-assets/detection"), width=380, height=800))
    assert result["hash"] == "#reviews"
    assert result["top"] >= result["barBottom"]


REVIEW_HEADERS_HARNESS = finish_script("""
  document.addEventListener('DOMContentLoaded', function () {
    finish(Array.prototype.map.call(
      document.querySelectorAll('.review-table thead th'), function (cell) {
        return {text: cell.textContent.trim(),
                overflow: cell.scrollWidth - cell.clientWidth};
      }));
  });
""")


def test_review_headers_fit_their_cells_at_960(tmp_path, web):
    config, _, _, client = web
    assert save(client).status_code == 303
    seed(config, [], reviews=[{
        "asset_id": "web-a1", "reason": "version-conflict", "product": "jQuery",
        "detail": "Two versions were seen on the same page.", "versions": ["1.0", "2.0"],
        "status": 200, "retry_after": 120,
    }])
    result = report(dump_dom(render_page(
        tmp_path, client, {}, REVIEW_HEADERS_HARNESS,
        path="/web-assets/detection"), width=960, height=900))
    assert {item["text"]: item["overflow"] for item in result} == {
        "Asset": 0, "Reason": 0, "Detail": 0, "Product": 0,
        "Conflicting versions": 0, "HTTP status": 0, "Retry after (seconds)": 0,
    }


def test_legacy_inventory_sync_bookmark_opens_changes(tmp_path, web):
    _, _, _, client = web
    assert save(client).status_code == 303
    assert client.post("/web-assets/inventory/sync", data={
        "csrf": csrf(client), "client": "Acme", "action": "mode", "mode": "review",
        "auto_remove": "default",
    }).status_code == 303
    changes = client.get("/web-assets/changes", query_string={"client": "Acme"})
    assert changes.status_code == 200
    (tmp_path / "changes-target.html").write_text(changes.text, encoding="utf-8", newline="\n")

    page_path, url = render_page(
        tmp_path, client, {}, "", fragment="#inventory-sync", path="/web-assets",
        name="overview-page.html", harness_name="overview-harness.js", return_path=True)
    text = page_path.read_text(encoding="utf-8")
    assert 'href="/web-assets/changes?client=Acme" data-inventory-sync-link' in text
    text = re.sub(r'(<a[^>]*data-inventory-sync-link[^>]*>)',
                  lambda match: re.sub(r'href="[^"]*"', 'href="changes-target.html"', match.group(1)),
                  text, count=1)
    page_path.write_text(text, encoding="utf-8", newline="\n")
    dom = dump_dom(url, width=1400, height=900)
    assert "Changes since the last scan" in dom
    assert "Mode: Review (client override)" in dom

    other = render_page(
        tmp_path, client, {}, "", fragment="#inventory-sync-extra", path="/web-assets",
        name="overview-other.html", harness_name="overview-other-harness.js")
    dom = dump_dom(other, width=1400, height=900)
    assert "Next steps" in dom
    assert "Changes since the last scan" not in dom


def test_expanded_findings_filters_scroll_away_from_focused_rows(tmp_path, setup):
    config, store, client = setup
    seed_findings(config, store)
    harness = finish_script("""
      const panel = document.querySelector('.findings-filter-panel');
      const control = panel.querySelector('summary');
      function visible(node) {
        const rect = node.getBoundingClientRect();
        return document.activeElement === node && rect.bottom <= innerHeight &&
               rect.top >= document.querySelector('.topbar').getBoundingClientRect().bottom;
      }
      control.focus();
      scrollTo(0, document.body.scrollHeight);
      if (control.getBoundingClientRect().top < 0) control.scrollIntoView({block:'center'});
      control.click();
      const opened = panel.open && visible(control);
      const second = document.querySelectorAll('.finding-asset-collapse')[1]
                             .querySelector('.row-details > summary');
      second.focus();
      second.scrollIntoView({block:'center'});
      finish({opened, focused:visible(second),
              clear:panel.getBoundingClientRect().bottom <= second.getBoundingClientRect().top});
    """)
    url = render_page(tmp_path, client, {}, harness, path="/findings")
    for width in (1280, 391, 360):
        assert report(dump_dom(url, width=width, height=800)) == {
            "opened": True, "focused": True, "clear": True}


EXPANDED_BOUNDS = finish_script("""
  document.querySelectorAll('main details').forEach(item => item.open = true);
  const root = document.documentElement;
  const overflow = [...document.querySelectorAll('main .home-charts, main .table-wrap, main tbody td, main tbody th')]
    .filter(cell => cell.scrollWidth > cell.clientWidth + 1)
    .map(cell => cell.getAttribute('aria-label') || cell.textContent.trim().slice(0, 30));
  for (const id of document.querySelectorAll("#saved-inventory tbody th")) {
    if (id.innerText.trim() !== id.textContent.trim()) overflow.push("asset ID changed case");
  }
  if (innerWidth >= 1280) {
    for (const badge of document.querySelectorAll(".alert-table .cvss-score-list .badge")) {
      if (badge.clientHeight > 2 * parseFloat(getComputedStyle(badge).lineHeight)) overflow.push(badge.textContent);
    }
    for (const badge of document.querySelectorAll(".alert-table td > .badge")) {
      const word = document.createRange();
      word.setStart(badge.firstChild, 0);
      word.setEnd(badge.firstChild, "Reported".length);
      if (word.getClientRects().length > 1) overflow.push(badge.textContent);
    }
    for (const rule of document.querySelectorAll('.alert-table td[data-label="Rule"]')) {
      const word = document.createRange();
      word.selectNodeContents(rule);
      if (word.getClientRects().length > 1) overflow.push(rule.textContent);
    }
  }
  finish({page:root.scrollWidth - root.clientWidth, overflow});
""")


def check_bounds(url, widths):
    for width in widths:
        assert report(dump_dom(url, width=width, height=800)) == {"page": 0, "overflow": []}, width


def test_assets_stack_with_all_labels_on_phones_only(tmp_path, setup):
    config, _, client = setup
    config.inventory.path.write_text(
        "asset_id,vendor,product,version\n" + "x" * 116 + ",Acme,Widget,1\n",
        encoding="utf-8", newline="\n")
    harness = finish_script("""
      const wrap = document.querySelector('main .table-wrap');
      const cells = [...wrap.querySelectorAll('tbody td')];
      finish({overflow: wrap.scrollWidth - wrap.clientWidth,
              product: cells[0].querySelector('a').textContent,
              identity: cells[0].querySelector('.asset-ref').textContent,
              labels: cells.map(cell => getComputedStyle(cell, '::before').content),
              display: getComputedStyle(cells[0]).display});
    """)
    url = render_page(tmp_path, client, {"client": ""}, harness, path="/assets")
    phone = report(dump_dom(url, width=390, height=800))
    assert phone["overflow"] == 0
    assert phone["display"] == "block"
    assert [json.loads(label) for label in phone["labels"]] == [
        "Asset", "Client", "System", "Version", "Last scan coverage"]
    assert phone["product"] == "Acme Widget" and "x" * 116 in phone["identity"]
    desktop = report(dump_dom(url, width=1280, height=800))
    assert desktop["display"] == "table-cell" and desktop["labels"] == ["none"] * 5
    assert desktop["product"] == phone["product"] and desktop["identity"] == phone["identity"]
    assert desktop["overflow"] == 0


def test_expanded_home_tables_fit_and_long_asset_ids_wrap(tmp_path, setup, monkeypatch):
    from cvebeacon import dashboard_setup
    from test_dashboard import result

    monkeypatch.setattr(dashboard_setup, "schedule_scan_state", lambda config: "none")
    _, store, client = setup
    store.record_scan([result(), finding_result("x" * 116, "Acme", "Gadget", "CVE-2026-0011")])
    page, url = render_page(tmp_path, client, {}, EXPANDED_BOUNDS, path="/", return_path=True)
    text = page.read_text(encoding="utf-8")
    assert text.count("View data table") == 2 and "x" * 116 in text
    check_bounds(url, (360, 390, 1280))


def test_findings_badges_fit_their_cells(tmp_path, setup):
    config, store, client = setup
    seed_findings(config, store)
    check_bounds(render_page(tmp_path, client, {}, EXPANDED_BOUNDS, path="/findings"), (1280, 1920))


@pytest.mark.parametrize("path", ["/", "/watch/events", "/watch/cve/CVE-2026-0001", "/watch/clients"])
def test_long_names_and_expanded_scores_fit(tmp_path, monkeypatch, path):
    from cvebeacon import dashboard_ops
    from cvebeacon.state import StateStore
    from test_dashboard_inventory import _write_profile_less_inventory
    from test_dashboard_watch import login, seeded

    monkeypatch.setattr(dashboard_ops, "_schedule_overview", lambda config: ("None", "none"))
    config, _, store, _, client = seeded(tmp_path)
    login(client)
    name = "M" * 120
    key, _ = _write_profile_less_inventory(config, name, "x" * 116)
    StateStore(config.database_path).record_scan([finding_result("a", name, "Widget", "CVE-2026-0001")])
    with store.transaction() as db:
        db.execute("UPDATE watch_delivery SET status='failed', channel=?", ("m" * 64,))
        db.execute("UPDATE watch_event SET rule='critical'")
    if path == "/watch/clients":
        path += "/" + key
    page, url = render_page(tmp_path, client, {"client": "", "name": name}, EXPANDED_BOUNDS,
                            path=path, return_path=True)
    text = page.read_text(encoding="utf-8")
    if path == "/watch/events":
        assert "cvss-score-list" in text and "CVSS:3.1/" in text
    elif path.startswith("/watch/clients/"):
        assert "x" * 116 in text
    else:
        assert "m" * 64 in text
    check_bounds(url, (360, 960, 1280))


def test_blank_choice_selects_product_and_clear_resets_both(tmp_path, web):
    config, _, _, client = web
    assert save(client).status_code == 303
    seed(config, [product("web-a", "a.example", "Alpha", versions=())])
    harness = finish_script("""
      document.addEventListener('DOMContentLoaded', function () {
        var option = document.querySelector('[name="without_version"]');
        var pick = document.querySelector('[name="pick"]');
        option.closest('details.product-group').open = true;
        option.click();
        var selected = pick.checked;
        document.querySelector('[data-bulk-clear]').click();
        finish([selected, pick.checked, option.checked]);
      });
    """)
    assert report(dump_dom(render_page(tmp_path, client, {}, harness), width=1400, height=900)) == [True, False, False]
