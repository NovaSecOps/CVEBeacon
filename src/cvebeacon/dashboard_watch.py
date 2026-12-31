"""Dashboard pages and actions over the watch database.

The routes live in a separate blueprint so the inventory dashboard and the
watch views can evolve independently.  They reuse the watch store, status
helpers, report service and statement renderer rather than defining a second
set of queries or a second identity system.
"""

from __future__ import annotations

from collections import Counter
import csv
from datetime import UTC, date, datetime, timedelta
from io import BytesIO, StringIO
import json
from pathlib import Path
import re
import tempfile
from urllib.parse import quote

from flask import (
    Blueprint,
    Response,
    abort,
    current_app,
    g,
    redirect,
    render_template,
    request,
    send_file,
    session,
    stream_with_context,
    url_for,
)

from .applicability import known_version
from .config import AppConfig
from .clients import (
    MAX_IMPACT_CLIENTS,
    OWNER_CHECK,
    _affected_from_run,
    _read,
    _scan_source,
    _unassigned_from_run,
    affected_clients_and_unassigned,
    cve_scan,
    client_cve_filter,
    client_name,
    client_options,
    explorer_cve_filter,
    impacts_for,
    inventory_snapshot,
    latest_successful_scan,
    unverified_owners,
    newer_scan_attempt,
    scan_report_warning,
    scanned_client_keys,
    unassigned_impacts_for,
)
from .dashboard import _asset_name, _commit_only_identity, _old, _text, requires
from .dashboard_evidence import evidence_date, evidence_rows, finding_ssvc
from .errors import CVEBeaconError, ConfigurationError, StateError
from .locking import RunInProgress, RunLock, run_lock_path
from .watch.explorer import EXPLOITATION_FILTERS, KEV_FILTERS, SEVERITY_BANDS, SOURCES, _name_filter
from .watch.messages import CVE_URL, EUVD_URL, NVD_URL
from .watch.jira import ticket_links
from .watch.records import CVSS_PROVIDERS, CVSS_VERSIONS, _names, euvd_datetime
from .watch.reported import format_timestamp, identity_label, normalize_cve_id
from .watch.reporting import ReportService
from .watch.rules import EVENT_KINDS, evaluate_condition
from .watch.statements import (
    default_template_text,
    template_kind,
    write_statement,
)
from .watch.store import DELIVERY_MAX_ATTEMPTS, EventDeliveries, WatchStore
from .watch.sync import BASELINE_MESSAGE, euvd_progress, kev_counts, last_sync_was_baseline

STATE_KEY = "dashboard_watch"
# The 262,014-byte quote-heavy TOML fixture posts 1,461,491 URL-encoded bytes.
# Keep about 43% headroom for the rules editor alone.
RULES_REQUEST_BYTES = 2 * 1024 * 1024
MAX_STATEMENT_UPLOAD_BYTES = 5 * 1024 * 1024
MAX_REQUEST_BYTES = MAX_STATEMENT_UPLOAD_BYTES + 64 * 1024
EVENT_PAGE_SIZE = 50
REPORT_PAGE_SIZE = 100
TRAIL_PAGE_SIZE = 50
EXPORT_BATCH = 1000
MAX_PAGE = 100_000
# One CVE can match thousands of assets. Name its software from the first ones.
MATCH_SAMPLE = 100
_ASSET_FIELDS = ("asset_id", "vendor", "product", "version", "category", "system_id", "ecosystem",
                 "purl", "cpe", "repository", "commit", "client")
EXPLORER_CHOICES = {
    "source": SOURCES,
    "kev": KEV_FILTERS,
    "exploitation": EXPLOITATION_FILTERS,
    "severity": tuple(SEVERITY_BANDS),
    "cvss_version": tuple(reversed(CVSS_VERSIONS)),
    "cvss_provider": CVSS_PROVIDERS,
}
EXPLORER_BOUNDS = ("epss_min", "epss_max", "cvss_min", "cvss_max")
EXPLORER_DATES = ("since", "until", "modified_since", "modified_until")
MARKS = {
    "reported": "The report was recorded.",
    "unreported": "The report was withdrawn.",
    "already": "This CVE was already reported to clients.",
    "not_reported": "This CVE is not currently reported to clients.",
}

bp = Blueprint("watch", __name__, url_prefix="/watch")
WEB_INVENTORY_REQUEST_BYTES = 512 * 1024


def register_watch(app, config: AppConfig) -> None:
    """Attach the watch blueprint and its per-application state."""
    from .dashboard_config import CONFIG_PRESET_REQUEST_BYTES
    from .dashboard_inventory import UPLOAD_REQUEST_BYTES
    from .web_assets_import import IMPORT_REQUEST_BYTES, ImportFormDataParser

    app.config["MAX_CONTENT_LENGTH"] = max(
        int(app.config.get("MAX_CONTENT_LENGTH") or 0), MAX_REQUEST_BYTES, UPLOAD_REQUEST_BYTES,
        WEB_INVENTORY_REQUEST_BYTES, IMPORT_REQUEST_BYTES,
    )

    def limit_request_body():
        # Statement uploads stream to a temporary file and are bounded by the
        # view. Every other route keeps the original small form limits. The
        # multipart decoder applies max_form_memory_size to its whole buffer,
        # file parts included, so the statement request needs the larger value
        # before the shared CSRF guard parses the form.
        if request.endpoint == "watch.statement":
            request.max_content_length = MAX_REQUEST_BYTES
            request.max_form_memory_size = MAX_REQUEST_BYTES
        elif request.endpoint == "decide" and request.mimetype == "application/x-www-form-urlencoded":
            # An encoded asset ID (up to 12 bytes per character), return URL and note.
            request.max_content_length = request.max_form_memory_size = 160 * 1024
        elif request.endpoint in {"query", "client_inventory.inventory_add"} and request.method == "POST":
            # A URL-encoded character may take twelve bytes, plus version and CSRF.
            limit = WEB_INVENTORY_REQUEST_BYTES if "web" in request.args else 32 * 1024
            request.max_content_length = request.max_form_memory_size = limit
            if (request.content_length or 0) > 8192 and not {"product", "purl", "cpe"}.intersection(request.form):
                abort(413)
        elif request.endpoint in {"client_inventory.upload", "client_inventory.inventory_upload"}:
            request.max_content_length = UPLOAD_REQUEST_BYTES
            request.max_form_memory_size = 128 * 1024
            request.max_form_parts = 8
        elif request.endpoint in {"web.inventory_preview", "web.inventory_save", "web.reported", "web.check_version"}:
            # Up to 2,000 picked products and their typed versions travel as plain form fields.
            request.max_content_length = WEB_INVENTORY_REQUEST_BYTES
            request.max_form_memory_size = WEB_INVENTORY_REQUEST_BYTES
        elif request.endpoint in {"web.import_preview", "web.import_save"}:
            # A bounded CSV file or pasted text, carried again as one hidden field on save.
            if request.mimetype != "multipart/form-data" and (request.mimetype or request.content_length):
                abort(400)
            request.max_content_length = IMPORT_REQUEST_BYTES
            request.max_form_memory_size = IMPORT_REQUEST_BYTES
            request.max_form_parts = 8
            request.form_data_parser_class = ImportFormDataParser
        elif request.endpoint == "config_editor.rules" and request.method == "POST":
            # Reject before the shared CSRF guard reads the body.
            if not app.extensions["dashboard_users"].dashboard_accounts():
                abort(403)
            # A body-less request still reaches the shared sign-in and CSRF guards.
            if (request.mimetype != "application/x-www-form-urlencoded"
                    and (request.mimetype or request.content_length)):
                abort(400, "Use the configuration form to submit rules.")
            request.max_content_length = RULES_REQUEST_BYTES
            request.max_form_memory_size = RULES_REQUEST_BYTES
        elif (request.endpoint in {"config_editor.watch", "config_editor.backup",
                                   "config_editor.inventory"}
              and request.method == "POST"):
            # A preset submitter adds one encoded field to the ordinary form.
            request.max_content_length = CONFIG_PRESET_REQUEST_BYTES
            request.max_form_memory_size = CONFIG_PRESET_REQUEST_BYTES
        else:
            request.max_content_length = 8192
            request.max_form_memory_size = 8192

    # This runs before the shared request guard and its CSRF form read,
    # because the blueprint is registered before that guard is defined.
    app.before_request(limit_request_body)
    app.extensions[STATE_KEY] = {
        "config": config,
        "store": WatchStore(config.watch.database),
    }
    app.jinja_env.globals["watch_enabled"] = config.watch.enabled
    app.jinja_env.globals["watch_stamp"] = _stamp
    app.jinja_env.globals["alert_time"] = _alert_time
    app.jinja_env.globals["source_stamp"] = _source_stamp
    app.jinja_env.globals["evidence_date"] = evidence_date
    app.jinja_env.globals["finding_ssvc"] = finding_ssvc
    app.jinja_env.globals["scan_stamps"] = _scan_stamps
    app.jinja_env.globals["watch_identity"] = identity_label
    app.jinja_env.globals["delivery_label"] = _delivery_label
    app.jinja_env.globals["alert_reason"] = _alert_reason
    app.register_blueprint(bp)


def _state():
    state = current_app.extensions.get(STATE_KEY)
    if not isinstance(state, dict):
        raise StateError("watch dashboard state is unavailable")
    return state["config"], state["store"]


def _stamp(value: str | None, *, seconds: bool = False) -> str:
    try:
        return format_timestamp(value, seconds=seconds) if value else ""
    except OverflowError:
        return value


def _alert_time(value):
    """Split a stored alert time only when it can be read as a UTC instant."""
    try:
        stamp = datetime.fromisoformat(value)
        if stamp.tzinfo is not None:
            stamp = stamp.astimezone(UTC)
    except (TypeError, ValueError, OverflowError):
        return None, value or "Not recorded"
    return stamp.date().isoformat(), stamp.strftime("%H:%M UTC")


def _source_stamp(value):
    """Keep local source times unzoned and show their midnight as a date."""
    try:
        parsed = datetime.fromisoformat(value)
        if parsed.tzinfo is not None:
            return _stamp(value)
        return parsed.isoformat(" ", "minutes") if parsed.time() != datetime.min.time() else parsed.date().isoformat()
    except (TypeError, ValueError, OverflowError):
        return value or "Unknown"


def _scan_stamps(values):
    """Use seconds only for scans sharing a displayed UTC minute in this list."""
    stamps = [(value, _stamp(value)) for value in values if value]
    counts = Counter(minute for _, minute in stamps)
    return {value: format_timestamp(value, seconds=True) if counts[minute] > 1 else minute
            for value, minute in stamps}


def _page_number(name: str = "page") -> int:
    raw = _text(request.args, name) or "1"
    if not raw.isascii() or not raw.isdigit() or not 1 <= int(raw) <= MAX_PAGE:
        abort(400)
    return int(raw)


def _filter_date(raw: str) -> date | None:
    if not raw:
        return None
    parsed = date.fromisoformat(raw)
    if parsed == date.max:
        raise ValueError
    return parsed


def _date_filter(name: str) -> date | None:
    try:
        return _filter_date(_text(request.args, name))
    except ValueError:
        abort(400)


def _cve_from_path(value: str) -> str:
    try:
        return normalize_cve_id(value)
    except ConfigurationError:
        abort(404)


def _reporting(config: AppConfig, store: WatchStore) -> ReportService:
    return ReportService(
        store,
        config.watch.users_database,
        config.watch.reporting_identity,
    )


def _notify_channels(config: AppConfig) -> tuple[str, ...]:
    return tuple(
        channel.name
        for channel in config.watch.channels
        if channel.enabled and channel.notify_reported
    )


def _identity_arguments(config: AppConfig) -> dict[str, object]:
    """Bind a report to the authenticated browser session, never a form field."""
    if g.user is None or g.entry is None or g.entry.proof is None:
        abort(403)
    if config.watch.reporting_identity == "authenticated":
        return {"session": g.entry.proof}
    # Open and registered modes record a name, but the session proof still
    # authorizes the write and is rechecked inside the report transaction.
    return {"by": g.user.username, "session": g.entry.proof}


def _can_report() -> bool:
    return g.user is not None and "report" in g.permissions


def _can_statement() -> bool:
    return not g.accounts or "statement" in g.permissions


def _can_export() -> bool:
    return not g.accounts or "view_audit" in g.permissions


def _client_selection():
    client_lines = request.args.getlist("client_names")
    if len(client_lines) > 1:
        abort(400)
    names = [*request.args.getlist("client"), *(client_lines[0].split("\n") if client_lines else ())]
    if len(names) > 10 or any(len(name.strip()) > 256 or any(ord(ch) < 32 for ch in name.strip()) for name in names):
        abort(400, description="Enter up to 10 client names of at most 256 characters each")
    unassigned = request.args.getlist("unassigned")
    if len(unassigned) > 1 or (unassigned and unassigned[0] not in {"", "yes"}):
        abort(400)
    return tuple(dict.fromkeys(name.strip() for name in names if name.strip())), unassigned[0] if unassigned else ""


def _match_asset(payload, asset_id):
    """Keep only text fields, so a damaged scan row still shows its asset ID."""
    try:
        stored = json.loads(payload) if payload else {}
    except (ValueError, RecursionError):
        stored = {}
    stored = stored if isinstance(stored, dict) else {}
    asset = {name: value.strip() if isinstance(value := stored.get(name), str) else "" for name in _ASSET_FIELDS}
    return {**asset, "asset_id": asset_id}


def _software(assets):
    """Group versions by software identity within the sampled matches."""
    groups = {}
    for asset in assets:
        name = _asset_name(asset)
        commit_only = _commit_only_identity(asset)
        if asset["product"]:
            key = (asset["vendor"], asset["product"], asset["ecosystem"], asset["commit"])
            if asset["ecosystem"]:
                name += f" ({asset['ecosystem']})"
            if commit_only:
                name += f" · commit {asset['commit'][:12]}"
        else:
            key = (name, asset["repository"], asset["commit"])
        group = groups.setdefault(key, {"name": name, "versions": [], "unknown": False})
        if not known_version(asset["version"]):
            group["unknown"] |= not commit_only
        elif asset["version"] not in group["versions"]:
            group["versions"].append(asset["version"])
    return list(groups.values())


def _scan_assets(path, run_id, asset_ids):
    """Read the software behind the listed findings from the same scan."""
    def read(db):
        return {row["asset_id"]: _match_asset(row["asset"], row["asset_id"]) for row in db.execute(
            "SELECT asset_id,CASE WHEN json_valid(payload_json) THEN json_extract(payload_json,'$.asset') END AS asset "
            "FROM scan_assets WHERE run_id=? AND asset_id IN (SELECT value FROM json_each(?))",
            (run_id, json.dumps(list(asset_ids))))}

    return _read(path, read, {})


def _scan_matches(path, run_id, identifiers, *, include_cvedb_only, clients=(), unassigned=False, owners=False,
                  filter_status=None, ticket=False):
    """Describe the software behind each CVE in one successful scan.

    Counts and software follow the selected clients. ``owners`` also lists every
    matching client. ``None`` means the rows could not be read, which is not the
    same as finding no match.
    """
    names = {value: value for value in identifiers}
    keys = [*(name.strip().casefold() for name in clients), *([""] if unassigned else ())]
    scope = ("AND trim(sac.client_key) IN (" + ",".join("?" for _ in keys) + ") ") if keys else ""

    def read(db):
        source = _scan_source(db, include_cvedb_only, filter_status, clients=keys, batch=len(names) > 1)
        # A ticket includes the all-client table. A filtered alert names only
        # the selected client, even if another client has the same advisory.
        unknown = unverified_owners(db, run_id, names, source, selected=() if ticket else set(keys))
        matches = {key: {"affected": 0, "needs_review": 0, "assets": [], "ownership_unknown": key in unknown}
                   for key in names}
        for row in db.execute(
            "SELECT m.*,CASE WHEN json_valid(a.payload_json) THEN json_extract(a.payload_json,'$.asset') END AS asset "
            "FROM (SELECT sf.identifier,sf.asset_id,"
            "SUM(sf.applicability='affected') OVER (PARTITION BY sf.identifier) AS affected,"
            "SUM(sf.applicability='needs_review') OVER (PARTITION BY sf.identifier) AS needs_review,"
            "SUM(sf.applicability='affected' AND trim(sac.client_key)='') "
            "OVER (PARTITION BY sf.identifier) AS owner_missing,"
            "ROW_NUMBER() OVER (PARTITION BY sf.identifier ORDER BY sf.applicability,sf.asset_id) AS position "
            f"FROM {source.table} sf LEFT JOIN scan_asset_clients sac "
            "ON sac.run_id=sf.run_id AND sac.asset_id=sf.asset_id "
            "WHERE sf.run_id=? AND sf.identifier IN (SELECT value FROM json_each(?)) "
            "AND sf.applicability IN ('affected','needs_review') " + scope +
            ") m LEFT JOIN scan_assets a ON a.run_id=? AND a.asset_id=m.asset_id "
            "WHERE m.position<=? ORDER BY m.identifier,m.position",
            (*source.parameters, run_id, json.dumps(list(names)), *keys, run_id, MATCH_SAMPLE),
        ):
            match = matches[row["identifier"]]
            if keys and match["ownership_unknown"]:
                continue
            match.update(affected=row["affected"], needs_review=row["needs_review"],
                         owner_missing=row["owner_missing"])
            if not match["ownership_unknown"]:
                match["assets"].append(_match_asset(row["asset"], row["asset_id"]))
        verified = {key: key for key in names if key not in unknown}
        impacts = _affected_from_run(db, run_id, verified, source=source) if owners else {}
        unowned = _unassigned_from_run(db, run_id, verified, source=source) if owners else {}
        for key, match in matches.items():
            found = impacts.get(key, ())
            assets = match.pop("assets")
            match.update(
                unverified=key in (filter_status or {}).get("uncertain", ()),
                software=_software(assets), partial=match["affected"] + match["needs_review"] > len(assets),
                clients=sorted(found, key=lambda item: item.status),
                client_total=len(found) + found.omitted if found else 0,
                unassigned=unowned.get(key),
            )
        return matches

    return _read(path, read, None)


def _record_names(value, field):
    try:
        items = json.loads(value) if isinstance(value, str) else []
    except (ValueError, RecursionError):
        return ()
    names = (item.get(field) or "" for item in items if isinstance(item, dict)) if isinstance(items, list) else ()
    return _names(names)


def _record_facts(db, identifiers, sources):
    """Read what an alert row needs to know about its CVE, without full CVE views.

    Source precedence follows the stored views: NVD first, then the CVE List. A
    CVE that NVD does not hold uses the first configured source that has it.
    Product names that only EUVD supplies are left to the CVE page.
    """
    selected = json.dumps(sorted(identifiers))
    priority = [name for name in ("cve_list", "euvd", "cisa_kev", "eu_kev") if name in sources]
    providers = {}
    for row in db.execute(
        "SELECT cve_id,source,json_extract(record,'$.status') AS status,"
        "substr(json_extract(record,'$.description'),1,400) AS description,"
        "json_extract(record,'$.products_json') AS products,"
        "json_extract(record,'$.ssvc_exploitation') AS ssvc FROM ("
        "SELECT cve_id,source,CASE WHEN json_valid(record_json) THEN record_json ELSE '{}' END AS record "
        "FROM watch_provider WHERE cve_id IN (SELECT value FROM json_each(?)))", (selected,)):
        if row["source"] in priority:
            providers.setdefault(row["cve_id"], {})[row["source"]] = row
    cisa = "k.catalog='cisa'" if "cisa_kev" in sources else "0"
    eu = "k.catalog='eu'" if "eu_kev" in sources else "0"
    # A scoped EUVD observation replaces the shared one, as it does in the explorer.
    exploited = (
        "EXISTS(SELECT 1 FROM watch_euvd_alias a JOIN watch_euvd_item i USING(euvd_id) WHERE a.cve_id=c.cve_id "
        "AND NULLIF(i.exploited_since,'') IS NOT NULL "
        "AND NOT EXISTS(SELECT 1 FROM watch_euvd_override o WHERE o.cve_id=c.cve_id)) "
        "OR EXISTS(SELECT 1 FROM watch_euvd_override o,json_each(CASE WHEN json_valid(o.items_json) "
        "THEN o.items_json ELSE '[]' END) j WHERE o.cve_id=c.cve_id "
        "AND NULLIF(json_extract(j.value,'$.exploited_since'),'') IS NOT NULL)"
    ) if "euvd" in sources else "0"
    facts = {}
    for row in db.execute(
        "SELECT c.cve_id,c.status,substr(c.description,1,400) AS description,c.products_json AS products,"
        "c.ssvc_exploitation AS ssvc,c.cisa_kev_added AS nvd_kev,"
        "EXISTS(SELECT 1 FROM watch_origin o WHERE o.cve_id=c.cve_id) AS provider_only,"
        f"EXISTS(SELECT 1 FROM watch_kev k WHERE k.cve_id=c.cve_id AND ({cisa} OR {eu})) AS kev,"
        f"({exploited}) AS exploited FROM watch_cve c WHERE c.cve_id IN (SELECT value FROM json_each(?))",
        (selected,)):
        found = providers.get(row["cve_id"], {})
        if row["provider_only"]:
            records = [found[name] for name in priority if name in found][:1]
        else:
            records = [row, *([found["cve_list"]] if "cve_list" in found else [])]
        products = next((item["products"] for item in records if _record_names(item["products"], "product")), None)
        facts[row["cve_id"]] = {
            "status": records[0]["status"] if records else "reserved",
            "description": next((item["description"] for item in records if item["description"]), None),
            "vendors": _record_names(products, "vendor"), "products": _record_names(products, "product"),
            "kev": bool(row["kev"] or ("cisa_kev" not in sources and not row["provider_only"] and row["nvd_kev"])),
            "active": bool(row["exploited"] or any(item["ssvc"] == "active" for item in records)),
        }
    return facts


_REASONS = (
    (r"cvss (\S+) v(\S+) \((.+)\)", r"CVSS \1 (v\2, \3)"),
    (r"epss (\S+)", r"EPSS \1"),
    (r"kev cisa(?: false -> true)?", "Listed in CISA KEV"),
    (r"kev eu(?: false -> true)?", "Listed in EU KEV"),
    (r"exploitation (?:\S+ -> )?active(.*)", r"Active exploitation reported\1"),
    (r"exploitation poc(.*)", r"Proof of concept reported\1"),
    (r"vendor (.+)", r"Vendor \1"),
    (r"product (.+)", r"Product \1"),
    (r"keyword (.+)", r"Description mentions \1"),
    (r"cwe (.+)", r"Weakness \1"),
    (r"cna (.+)", r"Published by \1"),
    (r"nvd score absent -> present", "NVD added its first score"),
    (r"severity (.+) -> (.+)", r"Severity rose from \1 to \2"),
    (r"epss (.+) -> (.+)", r"EPSS rose from \1 to \2"),
    (r"status (.+) -> (.+)", r"CVE status changed from \1 to \2"),
    (r"status (.+)", r"CVE status is \1"),
)


def _alert_reason(reason):
    """Put a stored rule reason in plain words. Unknown wording stays as recorded."""
    for pattern, text in _REASONS:
        if match := re.fullmatch(pattern, reason):
            return match.expand(text)
    return reason


def _count(total, noun):
    return f"{total} {noun}{'' if total == 1 else 's'}"


def _next_steps(identifier, status, scan, match, mark, *, clients=(), unassigned=False, unreadable=False,
                report_warning=""):
    """List the work one CVE still needs, most urgent first.

    A missing scan, an unreadable scan and a scan without a match stay separate.
    None of them proves that a system is unaffected.
    """
    steps = []
    # For a combined selection, say when a link has to show all clients.
    client = clients[0] if len(clients) == 1 and not unassigned else None
    findings_label = "Open findings for all clients" if clients and not client else "Open findings"
    scope = "unassigned" if unassigned and not clients else "yes"

    def add(state, title, detail, url=None, label="Open"):
        steps.append({"state": state, "title": title, "detail": detail, "url": url, "action_label": label})

    def findings(**extra):
        return url_for("findings", exact_cve=identifier, scan_client=client,
                       successful=None if client else scope, scan_run=scan.run_id, **extra)

    if status == "rejected":
        add("attention", "Check why this CVE was rejected",
            "Its earlier alerts and reports may need a correction.",
            url_for("watch.cve", cve_id=identifier, client=clients, unassigned="yes" if unassigned else None,
                    _anchor="evidence"), "Open evidence")
    elif unreadable:
        add("attention", "Check the stored findings",
            "The inventory scan could not be read. Exposure is still possible.")
    elif scan is None:
        add("todo", "Check whether you use this software",
            "No successful inventory scan is available, so exposure is unknown.",
            url_for("client_inventory.index") if "client_inventory.index" in current_app.view_functions else None,
            "Open Inventory")
    elif match is None:
        add("attention", "Check the stored findings",
            "The last successful scan could not be read. Exposure is still possible.", findings(), findings_label)
    elif match.get("ownership_unknown"):
        add("attention", "Check the stored findings",
            "The scan could not verify client ownership. Run a complete scan before reporting this CVE.",
            url_for("findings", exact_cve=identifier, successful="yes", scan_run=scan.run_id),
            "Review findings for all clients")
    elif not match["affected"] and not match["needs_review"]:
        add("todo", "Check whether you use this software",
            "No match in the last successful scan. Exposure is still possible.",
            url_for("findings", exact_cve=identifier, client=client),
            "Search older findings for all clients" if not client and (clients or unassigned) else "Search older findings")
    else:
        if match["affected"]:
            add("todo", f"Fix or mitigate {_count(match['affected'], 'affected asset')}",
                "Open the findings for the installed versions and the evidence.",
                findings(applicability="affected"), findings_label)
        if match.get("unverified"):
            add("attention", "Verify the source of the review",
                "Some scan details are missing or unreadable. Run a complete scan before reporting these matches.")
        elif total := match["needs_review"]:
            add("attention", f"Confirm {_count(total, 'asset')} that {'needs' if total == 1 else 'need'} review",
                "Check the installed version. This is not a clean result.",
                findings(applicability="needs_review"), findings_label)
        if match["affected"] and match["owner_missing"]:
            add("attention", "Identify who owns the affected asset" + ("s" if match["owner_missing"] > 1 else ""),
                f"Without a client in the last successful scan: {match['owner_missing']}.",
                url_for("findings", exact_cve=identifier, successful="unassigned", scan_run=scan.run_id,
                        applicability="affected"), "Review scanned assets")
        if match["affected"] and match["affected"] > match["owner_missing"] and mark is None:
            if report_warning:
                add("attention", "Check who is affected before reporting", OWNER_CHECK,
                    url_for("watch.cve", cve_id=identifier, _anchor="clients"), "Review all clients")
            elif clients or unassigned:
                add("todo", "Review all matching clients before reporting",
                    "The mark covers this CVE for all clients.",
                    url_for("watch.cve", cve_id=identifier, _anchor="clients"), "Review all clients")
            else:
                add("todo", "Verify current owners before contacting clients",
                    "Check the installed versions, then tell the affected clients. The report covers all clients.",
                    "#report" if _can_report() else None,
                    "Open report")
    if mark is not None:
        add("done", "Reported to clients",
            f"Recorded by {identity_label(mark.by, mark.username)} at {_stamp(mark.at)} for all clients.")
    return steps


def _cve_context(
    identifier: str,
    *,
    error: str | None = None,
    status: int = 200,
):
    config, store = _state()
    with store.read() as db:
        view = store.view(identifier, catalogs=config.watch.sources, db=db)
        presence = store.source_presence(identifier, db=db)
        if view is not None:
            providers = store.provider_records(identifier, db=db)
            events, event_count = store.cve_events(db, identifier, EVENT_PAGE_SIZE)
    if view is None:
        return render_template(
            "watch_missing.html", cve_id=identifier, presence=presence,
            client=_text(request.args, "client"),
        ), 404 if status == 200 else status
    trail_page = _page_number("trail_page")
    trail = store.report_trail(
        identifier,
        limit=TRAIL_PAGE_SIZE + 1,
        offset=(trail_page - 1) * TRAIL_PAGE_SIZE,
    )
    trail_has_next = len(trail) > TRAIL_PAGE_SIZE
    trail = trail[:TRAIL_PAGE_SIZE]
    deliveries = store.event_deliveries(
        (event.id for event in events), per_event=20
    )
    notices = store.notice_deliveries_for(
        identifier,
        (f"{entry.action}:{entry.id}" for entry in trail),
        per_notice=20,
    )
    mark = store.reported_marks((identifier,)).get(identifier)
    clients, unassigned = _client_selection()
    clients_page = _page_number("clients_page")
    client_offset = (clients_page - 1) * MAX_IMPACT_CLIENTS
    filter_status = {}
    with inventory_snapshot(config.database_path, status=filter_status) as inventory:
        scan, attempt, impacts, findings, ticket_assets = cve_scan(
            inventory, identifier, clients=clients, unassigned=bool(unassigned),
            client_offset=client_offset, include_cvedb_only=config.cvedb_active(), filter_status=filter_status)
        if client_offset and not impacts:
            abort(404)
        # The table lists every client. Keep its warnings separate from the selected actions.
        selected_status = {} if clients or unassigned else filter_status
        matches = _scan_matches(inventory, scan.run_id, (identifier,),
                                include_cvedb_only=config.cvedb_active(), clients=clients,
                                unassigned=bool(unassigned), filter_status=selected_status, ticket=True) if scan else None
        # A filtered ticket may list assets beyond the first page of findings.
        asset_ids = {row["asset_id"] for row in (*findings, *ticket_assets)}
        assets = _scan_assets(inventory, scan.run_id, asset_ids) if asset_ids else {}
        software = {key: _software([asset]) for key, asset in assets.items()}
        for row in ticket_assets:
            asset = assets.get(row["asset_id"])
            if asset and row["client"] is not None and asset["client"].casefold() == row["client"].strip().casefold():
                row["system"] = asset["system_id"]
                if asset["product"] or asset["commit"]:
                    row["software"] = software[row["asset_id"]]
    match = matches[identifier] if matches else None
    report_warning = scan_report_warning(scan, attempt)
    banner_key = _text(request.args, "mark")
    banner = MARKS.get(banner_key)
    if banner_key in {"reported", "already"} and mark is None:
        banner = None
    if banner_key in {"unreported", "not_reported"} and mark is not None:
        banner = None
    nvd_url = NVD_URL.format(cve_id=identifier)
    cve_url = CVE_URL.format(cve_id=identifier)
    euvd_url = EUVD_URL.format(euvd_id=quote(view.euvd_id, safe="-_.")) if view.euvd_id else None
    evidence = evidence_rows(view, config.watch.sources, presence, providers, nvd_url, cve_url, euvd_url)
    return render_template(
        "watch_cve.html",
        cve_id=identifier,
        presence=presence, checked={row["source"] for row in presence
                                    if row["source"] in config.watch.sources and row["state"] == "absent"},
        scan_findings=findings,
        finding_software=software,
        client_filter_warning=filter_status.get("incomplete"),
        match=match,
        scan_unreadable=filter_status.get("unreadable"),
        report_warning=report_warning,
        owner_check=OWNER_CHECK,
        steps=_next_steps(identifier, view.status, scan, match, mark, clients=clients, report_warning=report_warning,
                          unassigned=bool(unassigned), unreadable=filter_status.get("unreadable")),
        provider_records=providers,
        evidence=evidence,
        euvd_since=evidence_date(euvd_datetime(view.euvd_exploited_since)),
        ticket_assets=ticket_assets,
        ticket_filters={"client": clients or None, "unassigned": unassigned or None},
        rule_matches=[{"name": rule.name, "matched": evaluate_condition(view, rule.condition, rule)[0],
                       "enabled": rule.enabled} for rule in config.watch.rules],
        view=view,
        event_count=event_count,
        event_rows=[
            {
                "event": row,
                "deliveries": deliveries[row.id],
                "tickets": ticket_links(config.watch.channels, row),
            }
            for row in events
        ],
        trail_rows=[
            {
                "entry": entry,
                "notices": notices.get(
                    (entry.action, entry.id), EventDeliveries()
                ),
            }
            for entry in trail
        ],
        mark_entry=mark,
        affected_clients=impacts,
        clients_page=clients_page,
        more_clients=impacts.omitted - client_offset if impacts else 0,
        inventory_scan=scan, scan_attempt=attempt,
        scan_stale=bool(scan and _old(scan.completed_at, datetime.now(UTC))),
        trail_page=trail_page,
        trail_page_size=TRAIL_PAGE_SIZE,
        trail_has_previous=trail_page > 1,
        trail_has_next=trail_has_next,
        banner=banner,
        error=error,
        can_report=_can_report(),
        can_statement=_can_statement() and not filter_status.get("ownership_unknown"),
        nvd_url=nvd_url, cve_org_url=cve_url, euvd_url=euvd_url,
    ), status


@bp.get("")
@requires("view")
def overview():
    config, store = _state()
    status = store.status(catalogs=config.watch.sources)
    meta = status["meta"]
    sources = []
    for name in config.watch.sources:
        prefix = f"sync_{name}_"
        at = meta.get(f"{prefix}at")
        sources.append(
            {
                "source": name,
                "at": _stamp(at),
                "requests": meta.get(f"{prefix}requests", ""),
                "records": meta.get(f"{prefix}records", ""),
                "new": meta.get(f"{prefix}new", ""),
                "changed": meta.get(f"{prefix}changed", ""),
                "error": meta.get(f"{prefix}error", ""),
            }
        )
    initial_mode = meta.get("initial_mode", "")
    channels = {channel.name: channel.enabled for channel in config.watch.channels}
    return render_template(
        "watch_overview.html",
        status=status,
        meta=meta,
        sources=sources,
        deliveries=store.delivery_status(channels),
        channels=channels,
        euvd_progress=euvd_progress(meta),
        initial={
            "mode": initial_mode or "not initialized",
            "window_start": meta.get("initial_window_start", ""),
            "initialized_at": _stamp(meta.get("initialized_at")),
            "sync_completed_at": _stamp(meta.get("initial_sync_completed_at")),
            "evaluated_at": _stamp(meta.get("initial_evaluated_at")),
            "sync_pending": bool(initial_mode and not meta.get("initial_sync_completed_at")),
            "evaluation_pending": bool(initial_mode and not meta.get("initial_evaluated_at")),
        },
        last_sync_at=_stamp(meta.get("last_sync_at")),
        baseline_message=BASELINE_MESSAGE if last_sync_was_baseline(meta) else None,
        failures=meta.get("last_sync_failures", ""),
        kev=kev_counts(status, config.watch.sources),
    )


_DELIVERY_LABELS = {
    "failed": "Failed", "given_up": "Gave up", "ambiguous": "Unsure",
    "sending": "Sending", "pending": "Waiting", "sent": "Sent",
    "accepted": "Accepted by the service",
}


# Waiting, sending and sent need no action, so they have no note.
_DELIVERY_NOTES = {
    "given_up": "Automatic retries have stopped. Fix the channel, then retry from Operations.",
    "ambiguous": "Receipt is uncertain. Check the destination before a retry, because a message may arrive twice.",
    "failed": "A delivery failed. Watch can try again on a later delivery run.",
}


def _delivery_label(status: str, attempts: int = 0) -> str:
    if status == "failed" and attempts >= DELIVERY_MAX_ATTEMPTS:
        status = "given_up"
    return _DELIVERY_LABELS.get(status, "Unsure")


def _alert_delivery(groups):
    counts = {row["outcome"]: row["total"] for row in groups}
    total = sum(counts.values())
    if not counts:
        summary = "No deliveries recorded."
    elif len(counts) == 1:
        summary = _delivery_label(next(iter(counts)))
    else:
        summary = " · ".join(
            f"{counts[key]} of {total} {label.lower()}"
            for key, label in _DELIVERY_LABELS.items() if key in counts
        )
    latest = max((row["latest"] for row in groups if row["latest"]), default=None)
    return dict(summary=summary, latest=latest, details=bool({"failed", "given_up", "pending"} & counts.keys()),
                note=next((text for key, text in _DELIVERY_NOTES.items() if key in counts), None))


@bp.get("/events")
@requires("view")
def events():
    config, store = _state()
    filter_status = {}
    with inventory_snapshot(config.database_path, status=filter_status) as inventory:
        return _events(config, store, inventory, filter_status)


def _events(config, store, inventory, filter_status):
    filters = {
        key: _text(request.args, key)
        for key in (
            "rule",
            "kind",
            "initial",
            "since",
            "until",
            "cve",
            "pending",
            "state",
            "channel",
            "client",
        )
    }
    available_clients, clients_incomplete = client_options(inventory)
    available_clients = tuple(name for name in available_clients if name.strip())
    states = {"attention": "Needs attention", **_DELIVERY_LABELS}
    del states["accepted"]  # Scan deliveries only.
    options = dict(states=states, kinds=EVENT_KINDS, rule_names=[rule.name for rule in config.watch.rules],
                   filters=filters, clients_incomplete=clients_incomplete)

    def invalid(message, field=None):
        return render_template("watch_events.html", **options, client_names=available_clients,
                               error=message, error_field=field), 400

    if filters["kind"] and filters["kind"] not in EVENT_KINDS:
        return invalid("Choose a type of alert from the list.")
    if filters["initial"] not in {"", "yes", "no"}:
        return invalid("Choose Any, Yes or No for From the first check.")
    if filters["state"] and filters["state"] not in states:
        return invalid("Choose a delivery state from the list.")
    if filters["pending"] not in {"", "yes", "no"}:
        return invalid("Choose Any, Yes or No for Queued delivery.")
    try:
        since = _filter_date(filters["since"])
    except ValueError:
        return invalid("From date must be a valid date in YYYY-MM-DD format.", "since")
    try:
        until = _filter_date(filters["until"])
    except ValueError:
        return invalid("To date must be a valid date in YYYY-MM-DD format.", "until")
    if since is not None and until is not None and since > until:
        return invalid("From date must be on or before To date.", "since")
    cve = None
    if filters["cve"]:
        try:
            cve = normalize_cve_id(filters["cve"])
        except ConfigurationError:
            return invalid("Enter a CVE ID such as CVE-2026-1234.", "cve")
    client_cves_filter: tuple[str, ...] | None = None
    results_incomplete = False
    if filters["client"]:
        chosen = client_name(inventory, filters["client"], status=filter_status)
        selection = chosen or filters["client"]
        client_cves_filter, results_incomplete = client_cve_filter(
            inventory, selection, cve_id=cve, include_cvedb_only=config.cvedb_active(),
            filter_status=filter_status,
        )
        if chosen is None:
            if not (filter_status.get("unreadable") or filter_status.get("ownership_unknown")):
                return invalid("Choose a client from the list.")
            filter_status["incomplete"] = True
        filters["client"] = selection
        if selection not in available_clients:
            available_clients = (*available_clients, selection)
    pending = (
        None
        if filters["pending"] == "no"
        else True
        if filters["pending"] == "yes"
        else False
    )
    initial = (
        None
        if filters["initial"] not in {"yes", "no"}
        else filters["initial"] == "yes"
    )
    page = _page_number()
    rows = (
        ()
        if client_cves_filter == ()
        else store.events(
            limit=EVENT_PAGE_SIZE + 1,
            rule=filters["rule"] or None,
            pending=pending,
            state=filters["state"],
            channel=filters["channel"],
            kind=filters["kind"] or None,
            initial=initial,
            cve=cve,
            cve_ids=client_cves_filter,
            since=since,
            until=until,
            offset=(page - 1) * EVENT_PAGE_SIZE,
            catalogs=config.watch.sources,
        )
    )
    has_next = len(rows) > EVENT_PAGE_SIZE
    rows = rows[:EVENT_PAGE_SIZE]
    with store.read() as db:
        deliveries = store.delivery_counts(
            db, (row.id for row in rows), state=filters["state"], channel=filters["channel"],
        )
        cves = {row.cve_id for row in rows}
        marks = store.reported_marks(cves, db=db)
        records = _record_facts(db, cves, config.watch.sources) if cves else {}
    scan = latest_successful_scan(inventory, status=filter_status)
    selected = (filters["client"],) if filters["client"] else ()
    matches = _scan_matches(inventory, scan.run_id, cves, clients=selected,
                            include_cvedb_only=config.cvedb_active(), owners=not selected,
                            filter_status=filter_status) if scan and cves else None
    active = {key: value for key, value in filters.items() if value}
    return render_template(
        "watch_events.html",
        delivery={row.id: _alert_delivery(deliveries[row.id]) for row in rows},
        tickets={row.id: ticket_links(config.watch.channels, row, state=filters["state"],
                                      channel=filters["channel"]) for row in rows},
        remove_urls={
            key: url_for("watch.events", **{k: v for k, v in active.items() if k != key})
            for key in active
        },
        rows=rows,
        marks=marks,
        records=records,
        inventory_scan=scan,
        scan_stale=bool(scan and _old(scan.completed_at, datetime.now(UTC))),
        scan_attempt=_read(inventory, lambda db: newer_scan_attempt(db, scan), None) if scan else None,
        scan_unreadable=filter_status.get("unreadable"),
        matches=matches or {},
        next_steps={key: _next_steps(key, records.get(key, {}).get("status"), scan,
                                     matches[key] if matches else None, marks.get(key),
                                     clients=selected, unreadable=filter_status.get("unreadable"))[0] for key in cves},
        **options,
        client_names=available_clients,
        results_incomplete=results_incomplete,
        ownership_unknown=filter_status.get("ownership_unknown"),
        client_filter_warning=filter_status.get("incomplete") or (results_incomplete and not client_cves_filter),
        page=page,
        has_previous=page > 1,
        has_next=has_next,
    )


@bp.get("/clients/progress")
@requires("view")
def client_progress():
    from .client_progress import client_progress as compare, count
    from .dashboard_inventory import current_client_counts

    config, _ = _state()
    days = _text(request.args, "days") or "30"
    day = _date_filter("date")
    current_month = datetime.now(UTC).date().replace(day=1)
    last_month = (current_month - timedelta(days=1)).isoformat()[:7]
    client = _text(request.args, "client", required="client" in request.args, limit=120)
    month = None
    if "month" in request.args:
        try:
            month = date.fromisoformat(_text(request.args, "month") + "-01")
            if month.isoformat()[:7] != request.args["month"] or month > current_month:
                raise ValueError
        except ValueError:
            return render_template("client_progress.html", report=None, selection={}, client=client,
                                   current_month=current_month.isoformat()[:7], last_month=last_month,
                                   month_error="Choose the current month or an earlier one (YYYY-MM)."), 400
    oldest = _text(request.args, "oldest")
    printing = _text(request.args, "print")
    excel = _text(request.args, "excel")
    if excel and (excel != "yes" or not client or not month or month == current_month or printing):
        abort(400)
    if (days not in {"7", "30", "90"} or printing not in {"", "yes"} or oldest not in {"", "yes"}
            or len({"days", "date", "oldest", "month"}.intersection(request.args)) > 1
            or (day and day.isoformat() != request.args["date"])):
        abort(400)
    page = _page_number()
    vulncheck = config.vulncheck_active()
    in_progress = month == current_month
    report = compare(config.database_path, day=day, days=int(days), oldest=bool(oldest), month=month,
                     current_month=in_progress,
                     client=client, page=page, printable=bool(printing),
                     cvedb=config.cvedb_active(), vulncheck=vulncheck)
    if client and report == {}:
        abort(404)
    if excel:
        from .client_reports import workbook
        if report and report.get("ownership_unknown"):
            abort(503, description="Check client ownership in the selected scans before exporting.")
        if not report or not report["clients"]:
            abort(503 if report is None else 404)
        name, data = workbook(report, report["clients"][0])
        # Python 3.11 on Windows does not know this file type.
        return send_file(BytesIO(data), as_attachment=True, download_name=name,
                         mimetype="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")
    if month:
        selection = {"month": month.isoformat()[:7]}
    else:
        selection = {"oldest": "yes"} if oldest else {"date": report.get("target") if report else None}
    return render_template("client_progress.html", report=report, selection=selection, count=count,
                           month_name=f"{month:%B %Y}" if month else "", in_progress=in_progress,
                           current_month=current_month.isoformat()[:7], last_month=last_month,
                           current_counts=current_client_counts(config) if report and not month else None,
                           page=page, client=client, printable=bool(printing), vulncheck=vulncheck)


@bp.get("/clients")
@requires("view")
def clients():
    config, _ = _state()
    page = _page_number()
    limit = 50
    from .dashboard_inventory import client_results
    scan, summaries, total, status, counts = client_results(config, limit=limit, offset=(page - 1) * limit)
    from .managed_inventory import client_key, profiles
    managed = {}
    if config.managed_inventory and page == 1:
        managed = {
            client_key(item["name"]): item
            for item in profiles(config.inventory_directory, config.watch.users_database)
        }
        if scan and managed:
            scanned = {item.name.casefold() for item in summaries}
            if total > limit or status.get("incomplete"):
                scanned.update(scanned_client_keys(
                    config.database_path, scan.run_id, [item["name"] for item in managed.values()],
                ))
            managed = {key: item for key, item in managed.items() if item["name"].casefold() not in scanned}
    # Several clients can share the same CVE. Build each path once per page.
    cve_paths = {}
    findings = {}
    for client in summaries:
        groups = {"affected": [], "needs_review": []}
        for item in client.findings:
            groups[item.status].append(item.cve_id)
            if item.is_cve and item.cve_id not in cve_paths:
                cve_paths[item.cve_id] = url_for("watch.cve", cve_id=item.cve_id)
        findings[client.name] = groups
    return render_template(
        "watch_clients.html",
        scan=scan, scan_status=status, current_counts=counts, expanded=request.args.get("expand") == "yes",
        clients=summaries, findings=findings, cve_paths=cve_paths,
        managed_clients=managed,
        notice=session.pop("client_notice", {}),
        managed_enabled=config.managed_inventory,
        client_links={client.name: client_key(client.name) for client in summaries
                      if client.name.strip()},
        page=page,
        has_previous=page > 1,
        has_next=page * limit < total,
        total=total,
    )


@bp.get("/cves")
@requires("view")
def explorer():
    if len(request.query_string) > 8192:
        abort(400, description="Explorer filters are too long")
    config, store = _state()
    filters = {
        name: _text(request.args, name)
        for name in ("q", "has_events", "reported", "sort")
    }
    filters["client"], filters["unassigned"] = _client_selection()
    for field, choices in EXPLORER_CHOICES.items():
        selected_values = request.args.getlist(field)
        if len(selected_values) > len(choices) + (2 if field == "kev" else 0):
            abort(400, description=f"Too many {field} selections")
        if field == "kev":
            aliases = {"yes": "either", "no": "neither"}
            selected_values = [aliases.get(value, value) for value in selected_values]
        filters[field] = tuple(dict.fromkeys(value for value in selected_values if value))
    bounds = {}
    for field in EXPLORER_BOUNDS:
        text = _text(request.args, field, limit=32)
        filters[field] = text
        try:
            bounds[field] = float(text) if text else None
        except ValueError:
            abort(400, description=f"Invalid {field} bound")
    dates = {field: _date_filter(field) for field in EXPLORER_DATES}
    filters.update({field: value.isoformat() if value else "" for field, value in dates.items()})

    for field in ("vendor_names", "product_names"):
        lines = [line for value in request.args.getlist(field) for line in value.split("\n")]
        label = "vendor" if field == "vendor_names" else "product"
        try:
            filters[field] = _name_filter(lines, label)
        except StateError as exc:
            abort(400, description=str(exc))

    selected = None
    filter_status = {}
    if filters["client"] or filters["unassigned"]:
        selected, overflow = explorer_cve_filter(
            config.database_path,
            filters["client"],
            unassigned=bool(filters["unassigned"]),
            include_cvedb_only=config.cvedb_active(), filter_status=filter_status,
        )
        if overflow:
            abort(400, description="Client filter exceeds the local result limit")
    page = _page_number()
    from .sources.common import cve_id
    identifier = cve_id(filters["q"])
    missing = identifier if identifier and store.view(identifier, catalogs=config.watch.sources) is None else None
    if identifier and not missing and request.args.get("header") == "1" and set(request.args) == {"q", "header"}:
        return redirect(url_for("watch.cve", cve_id=identifier))
    try:
        result = store.search(query=filters["q"], **{field: filters[field] for field in EXPLORER_CHOICES},
                              has_events=filters["has_events"],
                              reported=filters["reported"], sort=filters["sort"] or "modified",
                              client_ids=selected, vendor_names=filters["vendor_names"],
                              product_names=filters["product_names"],
                              limit=50, offset=(page - 1) * 50,
                              catalogs=config.watch.sources, **bounds, **dates)
    except StateError as exc:
        abort(400, description=str(exc))
    links = {key: value for key, value in filters.items() if value}
    return render_template("watch_explorer.html", result=result, filters=filters, page=page,
                           choices=EXPLORER_CHOICES, client_filter_warning=filter_status.get("incomplete"),
                           no_scan=filter_status.get("no_scan"), ownership_unknown=filter_status.get("ownership_unknown"),
                           next_url=url_for("watch.explorer", **links, page=page + 1) if page * 50 < result.total else None,
                           previous_url=url_for("watch.explorer", **links, page=page - 1) if page > 1 else None,
                           missing=missing, presence=store.source_presence(identifier) if missing else ())


@bp.post("/cve/<cve_id>/refresh")
@requires("run")
def refresh_cve(cve_id):
    from .dashboard_jobs import build_command, JobQueueFull
    from .dashboard_ops import require_accounts
    require_accounts()
    identifier = _cve_from_path(cve_id)
    config, _ = _state()
    try:
        argv = build_command(config, "watch-refresh", cve_id=identifier)
        current_app.extensions["dashboard_users"].record_action(
            "cve_refresh_requested", username=g.user.username, actor=g.user.username, detail=identifier)
        job = current_app.extensions["dashboard_jobs"].submit(
            "watch-refresh", started_by=g.user.username, argv=argv)
    except (RunInProgress, JobQueueFull) as exc:
        abort(409, description=str(exc))
    except CVEBeaconError:
        abort(400, description="The refresh could not be started")
    return redirect(url_for("operations.job_detail", job_id=job.id), code=303)


@bp.get("/cve/<cve_id>")
@requires("view")
def cve(cve_id):
    return _cve_context(_cve_from_path(cve_id))


@bp.post("/cve/<cve_id>/report")
@requires("report")
def report_cve(cve_id):
    config, store = _state()
    identifier = _cve_from_path(cve_id)
    note = _text(request.form, "note", limit=500)
    if _text(request.form, "confirm") != identifier:
        if not _can_report():
            abort(403)
        if store.view(identifier, catalogs=config.watch.sources) is None:
            abort(404)
        return render_template(
            "confirm_action.html", title="Confirm mark for all clients", target=identifier,
            question=f"Mark {identifier} as reported for all clients?",
            explanation="Client filters do not limit this mark. Configured channels may receive a notice. "
                        "The mark does not confirm that clients received it.",
            fields={"note": note}, cancel=url_for("watch.cve", cve_id=identifier),
        )
    try:
        with RunLock(run_lock_path(config), command="watch report"):
            if store.view(identifier, catalogs=config.watch.sources) is None:
                abort(404)
            outcome = _reporting(config, store).report_cve(
                identifier,
                note=note,
                notify_channels=_notify_channels(config),
                **_identity_arguments(config),
            )
    except RunInProgress as exc:
        return _cve_context(identifier, error=str(exc), status=409)
    except ConfigurationError as exc:
        return _cve_context(identifier, error=str(exc), status=400)
    except StateError:
        abort(404)
    return redirect(
        url_for(
            "watch.cve",
            cve_id=identifier,
            mark="reported" if outcome.changed else "already",
        ),
        code=303,
    )


@bp.post("/cve/<cve_id>/unreport")
@requires("report")
def unreport_cve(cve_id):
    config, store = _state()
    identifier = _cve_from_path(cve_id)
    try:
        with RunLock(run_lock_path(config), command="watch unreport"):
            if store.view(identifier, catalogs=config.watch.sources) is None:
                abort(404)
            note = _text(request.form, "note", limit=500)
            outcome = _reporting(config, store).unreport_cve(
                identifier,
                note=note,
                notify_channels=_notify_channels(config),
                **_identity_arguments(config),
            )
    except RunInProgress as exc:
        return _cve_context(identifier, error=str(exc), status=409)
    except ConfigurationError as exc:
        return _cve_context(identifier, error=str(exc), status=400)
    except StateError:
        abort(404)
    return redirect(
        url_for(
            "watch.cve",
            cve_id=identifier,
            mark="unreported" if outcome.changed else "not_reported",
        ),
        code=303,
    )


@bp.get("/reported")
@requires("view")
def reported():
    _, store = _state()
    page = _page_number()
    rows = store.reported_cves(
        limit=REPORT_PAGE_SIZE + 1,
        offset=(page - 1) * REPORT_PAGE_SIZE,
    )
    has_next = len(rows) > REPORT_PAGE_SIZE
    return render_template(
        "watch_reported.html",
        rows=rows[:REPORT_PAGE_SIZE],
        page=page,
        has_previous=page > 1,
        has_next=has_next,
        can_export=_can_export(),
    )


@bp.get("/reported/export")
@requires("view_audit")
def export_reported():
    _, store = _state()
    kind = _text(request.args, "format") or "csv"
    if kind not in {"csv", "json"}:
        abort(400)
    from .cli import (
        _REPORT_EXPORT_FIELDS,
        _csv_cell,
        _report_export_record,
    )

    def rows():
        offset = 0
        while True:
            batch = store.reported_entries(limit=EXPORT_BATCH, offset=offset)
            if not batch:
                return
            yield from batch
            if len(batch) < EXPORT_BATCH:
                return
            offset += len(batch)

    if kind == "json":
        def generate():
            yield "["
            first = True
            for entry in rows():
                record = _report_export_record(entry)
                yield ("" if first else ",") + json.dumps(
                    record, ensure_ascii=False
                )
                first = False
            yield "]\n"

        response = Response(
            stream_with_context(generate()), mimetype="application/json"
        )
        filename = "cvebeacon-reported.json"
    else:
        def generate():
            buffer = StringIO()
            writer = csv.writer(buffer, lineterminator="\n")
            writer.writerow(_REPORT_EXPORT_FIELDS)
            yield buffer.getvalue()
            for entry in rows():
                record = _report_export_record(entry)
                buffer.seek(0)
                buffer.truncate(0)
                writer.writerow(
                    [
                        _csv_cell(record[field])
                        for field in _REPORT_EXPORT_FIELDS
                    ]
                )
                yield buffer.getvalue()

        response = Response(
            stream_with_context(generate()), mimetype="text/csv"
        )
        filename = "cvebeacon-reported.csv"
    response.headers["Content-Disposition"] = (
        f'attachment; filename="{filename}"'
    )
    return response


def _statement_error(exc: CVEBeaconError, directory: str) -> str:
    """Keep template feedback but never echo a temporary filesystem path."""
    message = str(exc)
    if directory and directory in message:
        return (
            "The statement could not be generated because a temporary file "
            "could not be read or written."
        )
    return message


def _save_upload(upload, path: Path) -> None:
    total = 0
    try:
        with open(path, "xb") as handle:
            while True:
                chunk = upload.stream.read(64 * 1024)
                if not chunk:
                    break
                total += len(chunk)
                if total > MAX_STATEMENT_UPLOAD_BYTES:
                    abort(413)
                handle.write(chunk)
    except OSError as exc:
        raise CVEBeaconError(
            "could not read the uploaded statement template"
        ) from exc
    if total == 0:
        raise CVEBeaconError("the uploaded statement template is empty")


def _statement_page(identifier: str, *, error: str | None = None, status: int = 200):
    config, store = _state()
    view = store.view(identifier, catalogs=config.watch.sources)
    if view is None:
        abort(404)
    return render_template(
        "watch_statement.html",
        cve_id=identifier,
        view=view,
        builtin=default_template_text(),
        error=error,
        max_upload=MAX_STATEMENT_UPLOAD_BYTES,
        mark_entry=store.reported_marks((identifier,)).get(identifier),
    ), status


@bp.route("/cve/<cve_id>/statement", methods=["GET", "POST"])
@requires("statement")
def statement(cve_id):
    config, store = _state()
    identifier = _cve_from_path(cve_id)
    if request.method != "POST":
        return _statement_page(identifier)
    if store.view(identifier, catalogs=config.watch.sources) is None:
        abort(404)
    choice = _text(request.form, "template", required=True)
    if choice not in {"builtin", "upload"}:
        abort(400)
    template_path: Path | None = None
    output_suffix = ".md"
    with tempfile.TemporaryDirectory(prefix="cvebeacon-statement-") as directory:
        if choice == "upload":
            uploads = request.files.getlist("template_file")
            if len(uploads) != 1 or not uploads[0].filename:
                return _statement_page(
                    identifier,
                    error="Choose one .md, .txt, or .docx template.",
                    status=400,
                )
            upload = uploads[0]
            try:
                kind = template_kind(Path(upload.filename))
            except CVEBeaconError as exc:
                return _statement_page(
                    identifier, error=str(exc), status=400
                )
            suffix = Path(upload.filename).suffix.casefold()
            template_path = Path(directory) / f"template{suffix}"
            output_suffix = ".docx" if kind == "docx" else ".md"
            try:
                _save_upload(upload, template_path)
            except CVEBeaconError as exc:
                return _statement_page(
                    identifier, error=str(exc), status=400
                )
        output = Path(directory) / f"statement{output_suffix}"
        filter_status = {}
        clients, unassigned = affected_clients_and_unassigned(
            config.database_path, (identifier,), include_cvedb_only=config.cvedb_active(), filter_status=filter_status
        )
        if filter_status.get("incomplete") or filter_status.get("unreadable"):
            return _statement_page(identifier, status=409, error=(
                "Some scan details could not be verified. Run a complete scan before generating this statement."
            ))
        statement_args = {
            "catalogs": config.watch.sources,
            "template": template_path,
            "out": output,
            "inventory_warning": filter_status.get("report_warning", ""),
            "client_impacts": impacts_for(clients, identifier),
            "unassigned_impacts": unassigned_impacts_for(unassigned, identifier),
        }
        try:
            write_statement(
                store,
                identifier,
                **statement_args,
            )
            payload = output.read_bytes()
        except CVEBeaconError as exc:
            return _statement_page(
                identifier,
                error=_statement_error(exc, directory),
                status=400,
            )
    return send_file(
        BytesIO(payload),
        as_attachment=True,
        download_name=f"{identifier}-statement{output_suffix}",
        mimetype=(
            "application/vnd.openxmlformats-officedocument."
            "wordprocessingml.document"
            if output_suffix == ".docx"
            else "text/markdown"
        ),
    )
