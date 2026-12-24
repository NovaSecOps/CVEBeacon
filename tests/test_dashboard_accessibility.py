"""Check rendered dashboard pages, including controls inside closed disclosures."""

from html.parser import HTMLParser
from xml.etree.ElementTree import TreeBuilder

from cvebeacon import dashboard
from cvebeacon.client_archive import delete_client
from cvebeacon.managed_inventory import client_key
from cvebeacon.state import StateStore
from cvebeacon.watch.store import WatchStore
from test_dashboard import dashboard_config, result
from test_dashboard_inventory import add, general_paste
from test_dashboard_operations import csrf, login, ops  # noqa: F401
from test_dashboard_watch import record


class Page(HTMLParser):
    def __init__(self, html):
        super().__init__()
        self.tree = TreeBuilder()
        self.feed(html)
        self.close()
        self.root = self.tree.close()

    def handle_starttag(self, tag, attrs):
        self.tree.start(tag, dict(attrs))
        if tag in {"br", "hr", "img", "input", "link", "meta", "wbr", "col"}:
            self.tree.end(tag)

    def handle_endtag(self, tag):
        self.tree.end(tag)

    def handle_data(self, data):
        self.tree.data(data)


def text(element):
    return " ".join("".join(element.itertext()).split())


def problems(html):
    root = Page(html).root
    ids = {e.get("id"): e for e in root.iter() if e.get("id")}
    labels = {e.get("for"): text(e) for e in root.iter("label") if e.get("for")}
    for label in root.iter("label"):
        if not label.get("for"):
            for field in label:
                labels[field] = " ".join([label.text or "", *(child.tail or "" for child in label)])
    levels = [int(e.tag[1]) for e in root.iter() if e.tag in ("h1", "h2", "h3", "h4", "h5", "h6")]
    if root.find(".//a[@href='#content']") is None or "content" not in ids:
        yield "skip link"
    if root.get("lang") != "en" or levels.count(1) != 1 or any(
        level > previous + 1 for previous, level in zip([0] + levels, levels)
    ):
        yield "language or heading order"
    for e in root.iter():
        if e.tag not in ("a", "button", "summary", "table", "input", "textarea", "select"):
            continue
        if e.get("type") == "hidden" or (e.tag == "a" and not e.get("href")):
            continue
        name = e.get("aria-label") or " ".join(text(ids[key]) for key in e.get("aria-labelledby", "").split())
        if e.tag == "table":
            name = name or e.findtext("caption", "")
        elif e.tag in ("input", "select", "textarea"):
            name = name or labels.get(e.get("id")) or labels.get(e, "")
        else:
            name = name or text(e)
        if not name.strip() or name in {"Open", "Edit", "Check", "Verify", "Remove", "Save role", "Delete role"}:
            yield f"{e.tag} {e.get('name', '')}: {name!r}"
        if e.get("aria-invalid") == "true":
            if not any("error" in key and key in ids and text(ids[key]) for key in e.get("aria-describedby", "").split()):
                yield f"missing error for {name}"


def test_phone_rows_keep_their_column_names(ops):
    config, _, _, client = ops
    StateStore(config.database_path).record_scan([result()])
    WatchStore(config.watch.database).upsert_nvd([record()], catalogs=config.watch.sources)
    login(client)
    for path in ("/audit", "/users", "/history", "/sources", "/watch", "/watch/cves"):
        tables = Page(client.get(path).text).root.findall(".//main//table")
        assert tables, path
        for table in tables:
            headers = [text(cell) for cell in table.findall("./thead/tr/th")]
            assert table.get("role") == "table" and headers, path
            for row in table.findall("./tbody/tr"):
                if len(row) == 1 and row[0].get("colspan"):
                    continue
                assert [cell.get("data-label") for cell in row] == headers, path


def test_dashboard_page_accessibility(ops, tmp_path):
    config, users, app, client = ops
    config.config_path.chmod(0o600)
    StateStore(config.database_path).record_scan([result()])
    WatchStore(config.watch.database).upsert_nvd([record()], catalogs=config.watch.sources)
    jobs = app.extensions["dashboard_jobs"].store
    job = jobs.create("notify-test", "admin", ["demo", "watch", "notify", "test", "sink"])
    jobs.mark_running(job.id)
    jobs.finish(job.id, "succeeded", exit_code=0, message="Test complete")
    initial = tmp_path / "initial"
    initial.mkdir(mode=0o700)
    fresh = dashboard.create_app(dashboard_config(initial))
    fresh.extensions["dashboard_schedule_runner"] = app.extensions["dashboard_schedule_runner"]
    pages = {"/bootstrap": fresh.test_client().get("/bootstrap"), "/login": client.get("/login")}
    login(client)
    detail = add(client, "Example")
    add(client, "Archived")
    archive = delete_client(config, client_key("Archived"), "Archived", users=users, actor="admin")
    samples = {
        "/watch/clients/removed/<archive>": f"/watch/clients/removed/{archive}",
        "/asset": "/asset?asset_id=a",
        "/findings/dismissal": "/findings/dismissal?asset=a&advisory=CVE-2026-1234",
        "/watch/clients/<key>": detail,
        "/web-assets/<key>/exposure": f"/web-assets/{client_key('Example')}/exposure",
    }
    for rule in app.url_map.iter_rules():
        path = rule.rule
        if "GET" not in rule.methods or path in pages or path in {
            "/web-assets/import-template", "/healthz", "/watch/clients/inventory-template",
        }:
            continue
        if rule.endpoint == "static" or path.endswith(("/download", "/export")):
            continue
        path = samples.get(path, path).replace("<username>", "viewer").replace("<int:event_id>", "1")
        path = path.replace("<int:job_id>", str(job.id)).replace("<name>", "sink").replace("<kind>", "smtp")
        path = path.replace("<cve_id>", "CVE-2026-0001")
        pages[path] = client.get(path, follow_redirects=True)
    pages["preview"] = general_paste(client, "asset_id,vendor,product,version\nb,Example,Tablet,1\n")
    for path in ("/web-assets", "/web-assets/sites", "/web-assets/products", "/web-assets/changes",
                 "/web-assets/detection", "/web-assets/report"):
        pages[path + "?client=Example"] = client.get(path + "?client=Example")
    viewer = app.test_client()
    login(viewer, "viewer")
    for path in list(pages):
        if path not in ("/bootstrap", "/login", "preview"):
            response = viewer.get(path, follow_redirects=True)
            assert response.status_code in (200, 403), path
            assert not list(problems(response.text)), path
    for field in ("since", "until", "cve"):
        response = client.get("/watch/events", query_string={field: "invalid"})
        assert response.status_code == 400
        control = Page(response.text).root.find(f".//input[@name='{field}']")
        assert control.get("aria-invalid") == "true" and not list(problems(response.text))
    invalid = client.post("/query", data={"csrf": csrf(client), "mode": "purl", "purl": "invalid"})
    assert invalid.status_code == 400 and not list(problems(invalid.text))
    # With accounts enabled a refused login describes both fields with the same message.
    refused = app.test_client()
    response = refused.post("/login", data={"csrf": csrf(refused, "/login"), "username": "absent", "password": "invalid"})
    assert response.status_code == 401 and not list(problems(response.text))
    assert response.text.count('aria-invalid="true"') == 2
    errors = {}
    for path, response in pages.items():
        issues = set(problems(response.text)) if response.mimetype == "text/html" else {response.mimetype}
        if response.status_code != 200:
            issues.add(response.status_code)
        if issues:
            errors[path] = issues
    assert not errors, "\n".join(f"{key} {value}" for key, value in errors.items())
