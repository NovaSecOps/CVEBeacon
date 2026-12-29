"""Forms and results for explicitly authorised client web assets."""

from base64 import urlsafe_b64encode
from copy import deepcopy
from datetime import datetime, timedelta, timezone
import hmac
import json
import math
import re
import stat
import unicodedata
from urllib.parse import urlsplit

from flask import Blueprint, abort, current_app, g, has_request_context, redirect, render_template, request, url_for

from .client_archive import removed_client
from .clients import client_name, client_page
from .dashboard import DetectionChanged, _text, requires
from .dashboard_inventory import MANAGE, _changes_allowed, _current, _publish, _revision, confirm_client_name, inventory_lock
from .dashboard_jobs import JobHistoryUnavailable, JobQueueFull, build_command
from .dashboard_ops import require_accounts
from .errors import CVEBeaconError, ConfigurationError, InventoryValidationError, StateError
from .inventory import MAX_CONTRACT_ROWS, has_control_characters, validate_records
from .inventory_journal import pending_exists
from .locking import OperationLock, RunInProgress
from .managed_inventory import (
    ManagedInventoryCollision, client_key as inventory_client_key, normalized_client, profiles,
    read_inventory, read_profile, read_profiles,
)
from .private_storage import private_directory
from .publication import PublicationTimeout
from . import shodan_internetdb
from . import web_assets
from . import web_inventory_actions as actions
from . import web_inventory_sync as sync
from . import web_reported
from .web_assets import (COMPANION_NOTICE, client_label,
                         paths, read_allowlist, read_paths, save_allowlist, validate_allowlist)
from .web_assets_import import register as register_import
from .web_inventory import (WebCoverage, decode_json, inferred_only, read_bytes, read_web_snapshot,
                            technology_key, unknown_release, valid_npm_name, valid_web_text, web_decision)

_RUN_STATUSES = {"success", "partial", "failed", "no-usable-versions"}
_RUN_STATE_LABELS = {
    "success": ("Succeeded", "success"),
    "partial": ("Partial", "warning"),
    "failed": ("Failed", "danger"),
    "no-usable-versions": ("No usable versions", "warning"),
}
_LEGACY_QUERY_LIMITS = {
    "view": 8, "version": 16, "inv": 16, "rep": 16, "category": 80, "site": 256,
    "tech": 80, "sync_page": 6, "sync_result": 20, "added": 6, "marked": 6,
    "withdrawn": 6, "imported": 6, "prefill_url": 2048,
}
_EVIDENCE_KINDS = frozenset({
    "header", "cookie", "meta", "url", "html", "script", "style", "manifest",
    "robots", "icon", "implied", "dom", "text",
})
# Mirror the optional detector's category vocabulary without importing Extensions into Core.
_CATEGORY_ORDER = (
    "web-server", "application-server", "language", "framework", "cms", "js-library",
    "css-library", "edge", "ops-tool", "hosted-platform", "application", "reverse-proxy",
    "analytics",
)
_WEB_PRODUCT_CATEGORIES = frozenset(_CATEGORY_ORDER)
_FETCH_FAILURE_REASONS = {
    "unreachable", "tls-error", "blocked", "redirect-blocked", "timeout", "too-large",
    "unsupported-encoding",
}
_REASON_LABELS = {
    "unreachable": "Could not reach site",
    "tls-error": "TLS certificate or handshake problem",
    "blocked": "Request blocked",
    "redirect-blocked": "Too many redirects or redirect not allowed",
    "timeout": "Request timed out",
    "too-large": "Page too large",
    "unsupported-encoding": "Unsupported response encoding",
    "no-technologies": "No products recognised",
    "version-unknown": "Version not disclosed",
    "version-conflict": "Conflicting versions",
}


_ROW_LIMIT = 500


def _sync_page_number(values, name="sync_page"):
    value = values.get(name, "")
    if not 1 <= len(value) <= 6 or not value.isascii() or not value.isdecimal():
        return 1
    return max(1, int(value))


def _file_revision(path):
    try:
        info = path.lstat()
    except FileNotFoundError:
        return None
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns


def _handover_token(current, page, selection=None):
    data = [g.sid, current.client, page, _revision(current.previous), _revision(current.before),
            _file_revision(current.path), _file_revision(current.state_file),
            current.evidence and current.evidence.revision,
            current.settings.mode, current.settings.removal_override, current.config.web.inventory_auto_remove,
            current.config.web.removal_grace_days, selection]
    return hmac.digest(current_app.secret_key, json.dumps(data).encode(), "sha256").hex()


def _client_sync_mode(config, client):
    """The client's effective sync mode, or an empty string when it cannot be read."""
    try:
        path, _ = read_paths(config, client)
        return sync.mode(config, path).mode
    except (CVEBeaconError, OSError, ValueError):
        return ""


def section_tab_counts(config, client, *, output=None, document=None, ready_count=None, reviews=None):
    """The section tab badges every Web assets page shows, from the caller's reads.

    Callers pass the output path and validated allowlist document they already
    resolved, so a page render never validates or creates paths a second time.
    Only the Detection review table is capped at 1,000 entries.
    """
    counts = {"sites": 0, "detection": 0, "products": 0}
    if not client or output is None or not document:
        return counts
    counts["sites"] = len(document.get("assets", []))
    if ready_count is None or reviews is None:
        products, file_reviews = [], []
        try:
            review_path = output.with_name(output.name + ".review.json")
            products, file_reviews, _ = _review_metadata(
                decode_json(read_bytes(review_path)), document.get("client", client))
        except (CVEBeaconError, ValueError, OSError, KeyError, TypeError):
            pass
        if reviews is None:
            reviews = file_reviews
        if ready_count is None:
            ready_count = _ready_product_count(
                config, document.get("client", client), output, products)
    counts["detection"] = len(reviews or [])
    counts["products"] = ready_count
    return counts


def section_show_changes(config, allowlist, document):
    """Whether the Changes tab belongs to this validated allowlist and its sync mode."""
    if not document or not config.managed_inventory:
        return False
    try:
        return sync.mode(config, allowlist).mode in {"review", "auto"}
    except (CVEBeaconError, OSError, ValueError):
        return False


def _ready_product_count(config, client, output, products):
    """Ready products among raw saved rows, using the Products page's snapshot and inventory match."""
    from .tech_report import match_products

    snapshots = {}
    if config.inventory is not None and config.inventory.web_snapshots:
        try:
            snapshots = actions.snapshot_index(client, *read_web_snapshot(output, preserve_client=True))
        except (CVEBeaconError, ValueError, OSError):
            pass
    managed_assets = []
    if config.managed_inventory:
        try:
            managed_assets = _read_managed(config, client)[1]
        except ConfigurationError:
            return None
    match_products(client, products, snapshots, managed_assets)
    return actions.ready_count(products)


def _passthrough_query(values):
    """Known legacy query values for a redirect; unknown or malformed values are ignored."""
    result = {}
    for name, limit in _LEGACY_QUERY_LIMITS.items():
        entries = values.getlist(name)
        if len(entries) != 1:
            continue
        value = entries[0].strip()
        if not value or len(value) > limit or any(ord(char) < 32 for char in value):
            continue
        result[name] = value
    confidence = _confidence_choices(values)
    if confidence:
        result["conf"] = confidence
    return result


_PRODUCT_QUERY_KEYS = frozenset(("view", "conf", "version", "inv", "rep", "category", "site", "tech"))
_NOTICE_QUERY_KEYS = ("added", "marked", "withdrawn")


def _first_query_value(values, name, limit):
    """The first bounded scalar value for a filter, matching the Products parser."""
    entries = values.getlist(name)
    if not entries:
        return ""
    value = entries[0].strip()
    if len(value) > limit or any(ord(char) < 32 for char in value):
        return ""
    return value


def _legacy_product_params(values):
    """Map the old product query values to Products parameters; invalid values are left out."""
    params = {}
    for name, allowed in (("view", _PRODUCT_VIEWS), ("version", {"with", "without"}),
                          ("inv", _STATUS_CHOICES), ("rep", _REP_CHOICES)):
        value = _first_query_value(values, name, _LEGACY_QUERY_LIMITS[name])
        if value in allowed:
            params[name] = value
    for name in ("category", "site", "tech"):
        value = _first_query_value(values, name, _LEGACY_QUERY_LIMITS[name])
        if value:
            params[name] = value
    confidence = _confidence_choices(values)
    if confidence:
        params["conf"] = confidence
    return params


def _site_url(entry):
    """The saved target as a display URL; malformed entries show what was stored."""
    try:
        scheme = str(entry.get("scheme", "https")).casefold()
        if scheme not in {"http", "https"}:
            scheme = "https"
        host = entry.get("hostname") or urlsplit(entry.get("url", "")).hostname or ""
        port = int(entry.get("port") or (443 if scheme == "https" else 80))
        path = entry.get("path") or "/"
        if ":" in host and not host.startswith("["):
            host = f"[{host}]"
        return f"{scheme}://{host}:{port}{path}" if host else str(entry.get("url", ""))
    except (TypeError, ValueError, AttributeError):
        return str(entry.get("url", "") or entry.get("hostname", ""))


def _expiry_state(value, now):
    """Server-side expiry state: none, active, soon (30 days), expired or invalid."""
    if not value:
        return "none"
    try:
        moment = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        moment = moment.replace(tzinfo=timezone.utc) if moment.tzinfo is None else moment.astimezone(timezone.utc)
    except (TypeError, ValueError, OverflowError):
        return "invalid"
    if moment <= now:
        return "expired"
    if moment <= now + timedelta(days=30):
        return "soon"
    return "active"


def _short_date(value):
    try:
        moment = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        moment = moment.replace(tzinfo=timezone.utc) if moment.tzinfo is None else moment.astimezone(timezone.utc)
    except (TypeError, ValueError, OverflowError):
        return ""
    return moment.strftime("%d %b")


def _run_is_stale(value, now):
    try:
        moment = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        moment = moment.replace(tzinfo=timezone.utc) if moment.tzinfo is None else moment.astimezone(timezone.utc)
    except (TypeError, ValueError, OverflowError):
        return True
    return now - moment > timedelta(days=7)


_CONFIDENCE_RANK = {"high": 3, "medium": 2, "low": 1}
_CONFIDENCE_CHOICES = ("high", "medium", "low")
_NO_SITE = "Site not recorded"
_INVENTORY_UNREADABLE = ("The saved inventory for this client could not be read. "
                         "Open the client's Inventory page to check it.")
_STATUS_CHOICES = ("monitored", "ready", "review", "service")
_REP_CHOICES = ("any", "reported", "not", "changed")
_PRODUCT_VIEWS = ("site", "category", "tech")
_CATEGORY_NOT_RECORDED = "Category not recorded"
_REPORTED_LABELS = {"reported": "Reported", "not": "Not reported", "changed": "Changed since reported"}
_CONFIDENCE_NAMES = {"high": "High", "medium": "Medium", "low": "Low"}
_SYNC_MESSAGES = {
    "mode": "Inventory sync setting saved.",
    "confirm-handover": "Auto can manage the selected rows after the next complete detection.",
    "ignore": "Product ignored until it changes.",
    "keep-version": "Kept the inventory version. Auto can no longer change this row.",
    "remove": "Removed the product from the inventory.",
    "keep-removal": "Kept the product in the inventory. Auto can no longer change this row.",
    "reconsider": "The product is eligible for removal again after complete detection. It stays under manual control.",
}


def _site_label(item):
    return item.get("hostname") or _NO_SITE


def _confidence_choices(values):
    return list(dict.fromkeys(value for value in values.getlist("conf") if value in _CONFIDENCE_CHOICES))


def _filter_args(args, categories, sites):
    """Read the product filters from the query string; invalid values reset to the default."""
    def single(name, limit=80):
        value = args.get(name, "")
        if not isinstance(value, str) or len(value) > limit or any(ord(c) < 32 for c in value):
            return ""
        return value.strip()

    chosen = _confidence_choices(args)
    conf = set(chosen) if chosen else set(_CONFIDENCE_CHOICES)
    version = single("version", 16)
    inventory = single("inv", 16)
    category = single("category")
    site = single("site", 256)
    reported = single("rep", 16)
    view = single("view", 8)
    return {
        "conf": conf,
        "version": version if version in {"with", "without"} else "any",
        "inv": inventory if inventory in _STATUS_CHOICES else "any",
        "category": category if category in categories else "",
        "site": site if site in sites else "",
        "tech": single("tech"),
        "rep": reported if reported in _REP_CHOICES else "any",
        "view": view if view in _PRODUCT_VIEWS else "site",
    }


def _filter_params(flt):
    """The active product filters as GET parameters; defaults are omitted."""
    params = {name: flt[name] for name in ("category", "site", "tech") if flt[name]}
    params.update((name, flt[name]) for name in ("version", "inv", "rep") if flt[name] != "any")
    if flt["conf"] != set(_CONFIDENCE_CHOICES):
        params["conf"] = [level for level in _CONFIDENCE_CHOICES if level in flt["conf"]]
    return params


def _product_url(client, flt, view=None, **changes):
    """A Products URL that keeps the active filters and changes or removes one value."""
    params = {"view": view or flt["view"]}
    params.update(_filter_params(flt))
    for name, value in changes.items():
        if value is None or value == "" or value == []:
            params.pop(name, None)
        else:
            params[name] = value
    return url_for("web.products", client=client, **params)


def _primary_category(item):
    category = item.get("category")
    labels = item["category_labels"]
    if category and category in labels:
        return category
    return labels[0] if labels else _CATEGORY_NOT_RECORDED


def _category_sort_key(name):
    if name in _CATEGORY_ORDER:
        return (0, _CATEGORY_ORDER.index(name), "")
    if name == _CATEGORY_NOT_RECORDED:
        return (1, 0, "")
    return (2, 0, name.casefold())


def _status_badges(items):
    ready = actions.ready_count(items)
    review = sum(1 for item in items if item["status"] == "review")
    badges = []
    if ready:
        badges.append({"label": f"{ready} ready", "tone": "info"})
    if review:
        badges.append({"label": f"{review} needs review", "tone": "warning"})
    return badges


def _matches(item, flt):
    """Whether a decorated product passes the filters. The page and the add actions share this."""
    needle = flt["tech"].casefold()
    return bool(
        (item["confidence_class"] in flt["conf"] or (
            item["confidence_class"] == "neutral" and flt["conf"] == set(_CONFIDENCE_CHOICES)))
        and (flt["version"] == "any" or item["has_version"] == (flt["version"] == "with"))
        and (flt["inv"] == "any" or item["status"] == flt["inv"])
        and (flt["rep"] == "any" or item["rep"] == flt["rep"])
        and (not flt["category"] or flt["category"] in item["category_labels"])
        and (not flt["site"] or _site_label(item) == flt["site"])
        and (not needle or needle in item["display_name"].casefold()))


def _filter_text(flt):
    """Plain words for the confirmation page: which filter produced the list."""
    parts = []
    if flt["conf"] != set(_CONFIDENCE_CHOICES):
        names = [_CONFIDENCE_NAMES[level] for level in _CONFIDENCE_CHOICES if level in flt["conf"]]
        parts.append(" or ".join(names) + " confidence")
    if flt["version"] != "any":
        parts.append("a detected version" if flt["version"] == "with" else "no detected version")
    if flt["category"]:
        parts.append("category " + flt["category"])
    if flt["site"]:
        parts.append("site " + flt["site"])
    if flt["tech"]:
        parts.append("a name containing \u201c" + flt["tech"] + "\u201d")
    if flt["rep"] != "any":
        parts.append({"reported": "a report mark", "not": "no report mark",
                      "changed": "a version changed since it was reported"}[flt["rep"]])
    if flt["inv"] != "any":
        parts.append("status " + actions.STATUS_LABELS[flt["inv"]])
    return "Ready products with " + ", ".join(parts) if parts else "All ready products"


def _decorate_product(item):
    """Display fields derived from one saved product; shared by the page and the add actions."""
    item["display_name"] = item.get("name") or f"{item.get('vendor', '')}/{item.get('product', '')}"
    item["site_label"] = _site_label(item)
    versions = item["shown_versions"]
    item["has_version"] = bool(versions)
    item["display_version"] = ", ".join(versions) or "Version not disclosed"
    confidence = item.get("confidence", "").casefold()
    item["confidence_label"] = confidence.title() if confidence in _CONFIDENCE_NAMES else "Unknown"
    item["confidence_class"] = confidence if confidence in _CONFIDENCE_NAMES else "neutral"
    item["category_labels"] = item.get("categories", [item.get("category") or "Category not recorded"])


def _check_fields(item):
    """Keep the saved public identity separate from local inventory labels."""
    decision = web_decision(item)
    if decision.version is None or decision.conflict or (
            not decision.version and any(v.strip() for v in item.get("versions", ()))):
        return None
    fields = {k: item[k] for k in ("vendor", "product", "ecosystem", "cpe") if item.get(k)}
    if item.get("package"):
        fields["product"] = item["package"]
    fields["version"] = decision.version
    if any(has_control_characters(v) or (k != "version" and not v.strip()) for k, v in fields.items()):
        return None
    try:
        validate_records([dict(fields, asset_id="manual-query")])
    except InventoryValidationError:
        return None
    return fields


def _check_key(client, item):
    # Keep long names out of the URL and never open a different detection after a refresh.
    identity = [item.get(k) for k in ("hostname", "vendor", "product", "ecosystem", "package", "cpe", "versions")]
    data = json.dumps(["check", g.user.id, client, identity]).encode()
    digest = hmac.digest(current_app.secret_key, data, "sha256")
    return urlsafe_b64encode(digest[:16]).rstrip(b"=").decode("ascii")


def query_product(config, *, asset=None):
    """Resolve a Products link read-only, including on query and inventory prefill POSTs."""
    if "web" not in request.args:
        return None
    if not g.accounts or not {"view", "run"} <= g.permissions:
        abort(403)
    key = _text(request.args, "web", required=True, limit=64)
    client = _text(request.args, "client", required=True, limit=120)
    try:
        _, output = read_paths(config, client)
        review = decode_json(read_bytes(output.with_name(output.name + ".review.json")))
        products, _, _ = _review_metadata(review, client)
    except (CVEBeaconError, OSError, ValueError):
        products = ()
    for item in products:
        if asset is not None and item.get("asset_id") != asset:
            continue
        if _check_key(client, item) == key and (fields := _check_fields(item)):
            mode = "package" if "ecosystem" in fields else "cpe" if "cpe" in fields else "product"
            return dict(client=client, site=item.get("hostname", ""), key=key, mode=mode,
                        product=item.get("product", ""), fields=fields)
    if request.method == "POST":
        raise DetectionChanged
    abort(404)


def _product_row(item, number):
    """Prepare the controls and evidence for a visible product."""
    words = {"header": "header", "cookie": "cookie", "meta": "meta", "html": "markup", "url": "link",
             "script": "script", "style": "stylesheet", "manifest": "manifest", "robots": "robots.txt"}
    kinds = item.get("evidence_types", [])
    labels = [words[kind] for kind in kinds if kind in words]
    labels.extend(f"Inferred from {source}" for source in item.get("implied_by", []))
    if not labels and "implied" in kinds:
        labels.append("Inferred")
    item["evidence_labels"] = list(dict.fromkeys(labels))
    item["row_no"] = number
    item["status_label"] = actions.STATUS_LABELS[item["status"]]
    if item["plain_match"]:
        item["status_label"] += f" · Existing inventory row {item['plain_match']}"
    item["pickable"] = (bool(item.get("asset_id")) and item["status"] in {"ready", "review"}
                        and not inferred_only(item) and not item["inventory_versions"] and not item["id_in_use"])
    item["allow_blank"] = item["pickable"] and actions.can_add_without_version(item)
    distinct = list(dict.fromkeys(item["shown_versions"] or item.get("versions", ())))
    item["prefill"] = distinct[0] if len(distinct) == 1 else ""


def _report_state(item, marks):
    """not, reported, or changed (the version shown now differs from the marked one)."""
    mark = marks.get(item.get("asset_id"))
    item["mark"] = mark
    if mark is None:
        return "not"
    return "reported" if mark["version"] == web_reported.shown_version(item) else "changed"


def _technology_rows(rows, products):
    """Keep the monitoring badge across all sites while filtering the displayed rows."""
    coverage = {}
    for item in products:
        coverage.setdefault(technology_key(item), set()).add(bool(item["covered_ids"]))
    groups = {}
    for item in rows:
        group = groups.setdefault(technology_key(item), {
            "name": item["display_name"], "sites": {}, "versions": {}, "categories": [],
            "rank": 0, "label": "Unknown", "class": "neutral", "items": [],
        })
        group["items"].append(item)
        site = _site_label(item)
        versions = item["shown_versions"]
        group["sites"].setdefault(site, []).append((", ".join(versions), item))
        for version in versions or [""]:
            group["versions"][version] = group["versions"].get(version, 0) + 1
        for category in item["category_labels"]:
            if category not in group["categories"]:
                group["categories"].append(category)
        rank = _CONFIDENCE_RANK.get(item.get("confidence", "").casefold(), 0)
        if rank > group["rank"] or (rank == group["rank"] == 0):
            group["rank"], group["label"], group["class"] = rank, item["confidence_label"], item["confidence_class"]
    result = []
    for key, group in groups.items():
        group["partial"] = len(coverage[key]) > 1
        group["status"] = actions.best_status(entry["status"] for entry in group["items"])
        group["site_count"] = len(group["sites"])
        marked = [entry for entry in group["items"] if entry["mark"] is not None]
        group["reported_sites"] = len({_site_label(entry) for entry in marked})
        group["reported_changed"] = any(entry["rep"] == "changed" for entry in marked)
        group["reported_at"] = max((entry["mark"]["reported_at"] for entry in marked), default="")
        group["version_counts"] = sorted(
            ((v, n) for v, n in group["versions"].items() if v), key=lambda pair: (-pair[1], pair[0]))
        group["undisclosed"] = group["versions"].get("", 0)
        group["site_rows"] = [
            (site, version, entry)
            for site, entries in sorted(group["sites"].items(), key=lambda pair: pair[0].casefold())
            for version, entry in entries
        ]
        result.append(group)
    result.sort(key=lambda g: (-g["site_count"], g["name"].casefold()))
    return result


def _technology_pages(groups, details):
    """Count nested sites or CVEs, keeping each technology and its totals together."""
    pages = [[]]
    size = 0
    for group in groups:
        count = max(1, len(group[details]))
        if size and size + count > _ROW_LIMIT:
            pages.append([])
            size = 0
        pages[-1].append(group)
        size += count
    return pages


def _severity_level(score):
    if score is None:
        return "unknown"
    return "critical" if score >= 9 else "high" if score >= 7 else "medium" if score >= 4 else "low" if score > 0 else "none"


def _cve_cell(items, findings, *, inventory_unavailable=False):
    """Count distinct findings and keep a link to each contributing inventory row."""
    from .tech_report import UNDISCLOSED, coverage_label

    ids = {key for item in items for key in item["covered_ids"]}
    if inventory_unavailable and not ids:
        return {"label": "Unavailable"}
    if not ids:
        item = next((item for item in items if item["inventory_versions"]), items[0])
        label = coverage_label(item, pending="Unavailable")
        if not label and all(item["id_in_use"] for item in items):
            label = actions.ID_IN_USE
        if not label and all(item["status"] == "service" for item in items):
            label = actions.SERVICE_REASON
        if not label and not any(item.get("asset_id") for item in items):
            label = "The saved detection has no asset ID."
        return {"state": item["coverage"], "label": label}
    partial = any(not item["covered_ids"] for item in items)
    states = {item["coverage"] for item in items if item["covered_ids"] or item["releases"]}
    sites = {_site_label(item) for item in items}
    missing = len(sites - {_site_label(item) for item in items if item["covered_ids"]})
    state = states.pop() if len(states) == 1 else "coverage_unknown"
    if partial and state == "monitored":
        state = "coverage_unknown"
    assets = sorted(key for key in ids if findings and findings.get(key))
    label = coverage_label({"coverage": state, "possible": any(item["possible"] for item in items)})
    if missing and not inventory_unavailable:
        label = " · ".join(filter(None, (label, f"Not monitored on {missing} of {len(sites)} sites")))
    scanned = {findings[key].version for key in assets if findings[key].version}
    shown = {v for item in items for v in item["shown_versions"]} or {UNDISCLOSED}
    if scanned and scanned != shown:
        label = " · ".join(filter(None, (label, "Scanned " + ", ".join(sorted(scanned)))))
    results = [findings[key] for key in assets]
    top = max((result.top for result in results if result.top is not None), default=None)
    locations = {}
    if len(assets) > 1:
        for item in items:
            for key in item["covered_ids"]:
                locations.setdefault(key, set()).add(_site_label(item))
    asset_labels = {}
    for key, names in locations.items():
        if key in findings and findings[key]:
            site = min(names)
            if len(names) > 1:
                site += f" + {len(names) - 1} more"
            asset_labels[key] = f"{site} · {findings[key].version}"
    return {"state": state, "label": label, "assets": assets, "asset_labels": asset_labels,
            "count": len({identifier for result in results for identifier in result}), "level": _severity_level(top),
            "review": any(result.review for result in results)}


def _managed_client(config, client):
    """The managed-inventory key and profile presence, resolved only when enabled."""
    if not client or not config.managed_inventory:
        return "", False
    try:
        key = inventory_client_key(client)
        return key, (config.inventory_directory / f"{key}.client").is_file()
    except (CVEBeaconError, OSError, ValueError):
        return "", False


def _read_managed(config, client):
    """The client's managed inventory as (raw bytes or None, rows). A missing file is empty."""
    directory = config.inventory_directory
    try:
        if directory.is_symlink():
            raise ValueError("inventory storage is a symbolic link")
        data = _current(directory / f"{inventory_client_key(client)}.json")
        assets = [] if data is None else read_inventory(data, preserve_client=True)
    except (OSError, ValueError, CVEBeaconError):
        raise ConfigurationError(_INVENTORY_UNREADABLE) from None
    if assets and web_assets.client_key(assets[0].client) != web_assets.client_key(client):
        raise sync.OwnerMismatch
    return data, assets


def _client_profile(config, client):
    """The saved client details, or the details a first add will create."""
    directory = config.inventory_directory
    key = inventory_client_key(client)
    path = directory / f"{key}.client"
    if directory.is_symlink():
        raise ConfigurationError(_INVENTORY_UNREADABLE)
    if path.exists() or path.is_symlink():
        try:
            return read_profile(directory, key)
        except FileNotFoundError:
            pass
        except (OSError, ValueError, CVEBeaconError):
            raise ConfigurationError(_INVENTORY_UNREADABLE) from None
    return {"name": normalized_client(client), "notes": "", "contact": ""}


def _owned_inventory(config, client):
    profile = _client_profile(config, client)
    if web_assets.client_key(profile["name"]) != web_assets.client_key(client):
        raise sync.OwnerMismatch
    data, assets = _read_managed(config, client)
    # read_inventory enforces a single stored owner across all rows.
    if assets and assets[0].client != profile["name"]:
        raise sync.OwnerMismatch
    return profile, data, assets


def _host(entry):
    try:
        host = entry.get("hostname") or urlsplit(entry.get("url", "")).hostname or ""
        host.encode("utf-8")
        return host
    except (ValueError, TypeError, AttributeError):
        return ""


def _editable_entry(entry):
    try:
        json.dumps(entry, ensure_ascii=False).encode("utf-8")
    except UnicodeError:
        # Reject corrupt display values without disabling removal/recovery.
        return {"hostname": "Invalid saved asset; remove it or review the local file"}
    result = dict(entry)
    if "url" in entry:
        try:
            parsed = urlsplit(entry["url"])
            result.update(hostname=parsed.hostname or "", scheme=parsed.scheme,
                          port=parsed.port or (443 if parsed.scheme == "https" else 80),
                          path=parsed.path or "/")
        except (ValueError, TypeError, AttributeError):
            pass  # Keep recovery controls available for malformed local entries.
    return result


def _audit_detail(client, host, *, stored=False):
    detail = json.dumps({"client": client, "host": host}, ensure_ascii=False)
    if stored and len(detail) > 1024:
        # Corrupt saved hosts must remain removable without unbounded audit data.
        detail = json.dumps({"client": client, "host": "invalid"}, ensure_ascii=False)
    return detail


def _review_metadata(detail, client):
    if not isinstance(detail, dict) or detail.get("client") != client:
        raise ValueError("invalid review")
    products, reviews, run = detail.get("products", []), detail.get("reviews", []), detail.get("run")
    if (not isinstance(products, list) or not isinstance(reviews, list)
            or any(not isinstance(item, dict) for item in products + reviews)
            or (run is not None and not isinstance(run, dict))):
        raise ValueError("invalid review metadata")
    def text(value):
        return valid_web_text(value, 8192)
    for item in products + reviews:
        for field in ("asset_id", "hostname", "vendor", "product", "category", "confidence",
                      "reason", "detail", "name", "ecosystem", "package", "cpe"):
            if field in item and not text(item[field]):
                raise ValueError("invalid review text")
        if "name" in item and (not item["name"].strip() or len(item["name"]) > 256):
            raise ValueError("invalid review name")
        if ("ecosystem" in item) != ("package" in item):
            raise ValueError("incomplete review package identity")
        if "package" in item and (item.get("ecosystem") != "npm"
                or not valid_npm_name(item["package"])):
            raise ValueError("invalid review package identity")
        for field in ("versions", "evidence_types", "implied_by"):
            if field in item and (not isinstance(item[field], list)
                                  or any(not text(value) for value in item[field])):
                raise ValueError("invalid review list")
        if "categories" in item:
            categories = item["categories"]
            if (not isinstance(categories, list) or len(categories) > 64
                    or any(not text(value) or value not in _WEB_PRODUCT_CATEGORIES
                           for value in categories)):
                raise ValueError("invalid review categories")
        if "evidence_types" in item and any(kind not in _EVIDENCE_KINDS
                                             for kind in item["evidence_types"]):
            raise ValueError("invalid review evidence kind")
        if "evidence" in item:
            evidence = item["evidence"]
            if not isinstance(evidence, list) or len(evidence) > 20:
                raise ValueError("invalid review evidence")
            for entry in evidence:
                if (not isinstance(entry, dict)
                        or any(field not in entry or not text(entry[field])
                               for field in ("kind", "source", "excerpt"))
                        or len(entry["excerpt"]) > 160
                        or entry["kind"] not in _EVIDENCE_KINDS):
                    raise ValueError("invalid review evidence text")
                if ("sha256" in entry) != ("bytes" in entry):
                    raise ValueError("incomplete review file metadata")
                if ("sha256" in entry and (not isinstance(entry["sha256"], str)
                        or re.fullmatch(r"[0-9a-fA-F]{64}", entry["sha256"]) is None)):
                    raise ValueError("invalid review evidence hash")
                if "bytes" in entry and (type(entry["bytes"]) is not int or entry["bytes"] < 0):
                    raise ValueError("invalid review evidence size")
        for field in ("status", "retry_after", "redirects_followed"):
            if field in item and (type(item[field]) is not int or item[field] < 0):
                raise ValueError("invalid review number")
        if "redirect_target" in item:
            target = item["redirect_target"]
            if (not isinstance(target, dict) or set(target) != {"scheme", "host", "port"}
                    or target.get("scheme") not in {"http", "https"}
                    or not text(target.get("host")) or type(target.get("port")) is not int
                    or not 1 <= target["port"] <= 65535):
                raise ValueError("invalid redirect target")
    if run is not None:
        for field in ("started_at", "ended_at", "status"):
            if field in run and not text(run[field]):
                raise ValueError("invalid run text")
        if "status" in run and run["status"] not in _RUN_STATUSES:
            raise ValueError("invalid run status")
        for field in ("asset_count", "fetched_count", "products_recognized", "products_with_version",
                      "resources_fetched", "resources_skipped", "fingerprint_technologies",
                      "fingerprint_stopped", "analysis_stopped"):
            if field in run and (type(run[field]) is not int or run[field] < 0):
                raise ValueError("invalid run count")
        if (run.get("asset_count", 0) < run.get("fetched_count", 0)
                or run.get("products_recognized", 0) < run.get("products_with_version", 0)):
            raise ValueError("invalid run counts")
        if "saved_snapshot_generated_at" in run and not text(run["saved_snapshot_generated_at"]):
            raise ValueError("invalid saved snapshot timestamp")
        for field in ("snapshot_updated", "review_truncated", "fingerprint_error"):
            if field in run and type(run[field]) is not bool:
                raise ValueError("invalid run flag")
        if "request_count" in run and (type(run["request_count"]) is not int or run["request_count"] < 0):
            raise ValueError("invalid run request count")
        if "resources_skipped_by_reason" in run:
            skipped = run["resources_skipped_by_reason"]
            if (not isinstance(skipped, dict) or len(skipped) > 100
                    or "resources_skipped" not in run
                    or any(not text(reason) or not reason or len(reason) > 128
                           or type(count) is not int or count < 0
                           for reason, count in skipped.items())
                    or sum(skipped.values()) != run["resources_skipped"]):
                raise ValueError("invalid resource skip counts")
        if "duration_seconds" in run and (type(run["duration_seconds"]) not in (int, float)
                or (type(run["duration_seconds"]) is float and not math.isfinite(run["duration_seconds"]))
                or run["duration_seconds"] < 0):
            raise ValueError("invalid run duration")
    return products, reviews, run


def _inventory_clients(config, *, replay=True):
    """Use the names shown on Clients, including dashboard-managed profiles."""
    if has_request_context() and getattr(g, "read_only_storage", False):
        replay = False
    names = {}
    if config.managed_inventory:
        try:
            found = (profiles(config.inventory_directory, config.watch.users_database)
                     if replay else read_profiles(config.inventory_directory))
            for profile in found:
                name = normalized_client(profile["name"])
                names.setdefault(inventory_client_key(name), name)
        except (CVEBeaconError, OSError, ValueError):
            pass
    try:
        _, summaries, _ = client_page(config.database_path, limit=1000)
        for summary in summaries:
            if summary.name.strip():
                name = normalized_client(summary.name)
                names.setdefault(inventory_client_key(name), name)
    except (CVEBeaconError, OSError, ValueError):
        pass
    return sorted(names.values(), key=str.casefold)


def _canonical_client(config, value, candidates=None):
    # An allowlist saved before names were matched to inventory clients stays
    # reachable under the label it was saved with; never fork it into a new file.
    try:
        existing, _ = read_paths(config, value)
        if existing.exists() or existing.is_symlink():
            return value
    except (CVEBeaconError, OSError, ValueError):
        pass
    name = normalized_client(value)
    wanted = inventory_client_key(name)
    for candidate in candidates if candidates is not None else _inventory_clients(config):
        if inventory_client_key(candidate) == wanted:
            return candidate
    scanned = client_name(config.database_path, name)
    return normalized_client(scanned) if scanned is not None else name


def _redirect_target_urls(target):
    if not isinstance(target, dict):
        return None, None
    scheme, host, port = target.get("scheme"), target.get("host"), target.get("port")
    if (scheme not in {"http", "https"} or not isinstance(host, str)
            or type(port) is not int or not 1 <= port <= 65535):
        return None, None
    if not host or any(character not in "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.-:" for character in host):
        return None, None
    authority = f"[{host}]" if ":" in host else host
    display = f"{scheme}://{authority}:{port}"
    return display, display + "/"


def _prefill_entry(value):
    if not value:
        return {}
    try:
        parsed = urlsplit(value)
        scheme, hostname = parsed.scheme.casefold(), parsed.hostname
        port = parsed.port or (443 if scheme == "https" else 80)
        if (scheme not in {"http", "https"} or not hostname or parsed.username is not None
                or parsed.password is not None or parsed.query or parsed.fragment
                or parsed.path not in {"", "/"} or not 1 <= port <= 65535):
            raise ValueError("invalid prefill URL")
        return {"hostname": hostname, "scheme": scheme, "port": port, "path": "/"}
    except (TypeError, ValueError):
        raise ValueError("invalid prefill URL") from None


def create_web_blueprint(config):
    blueprint = Blueprint("web", __name__, url_prefix="/web-assets")

    def storage_revision():
        # Directory changes catch a complete journal cycle. Check the selected
        # client's inputs too, including edits in place, without listing other files.
        try:
            revision = [_file_revision(path) for path in g.web_inputs]
            if not pending_exists(config.inventory_directory):
                return revision
        except OSError:
            pass
        return None

    @blueprint.before_request
    def begin_read():
        if request.method in {"GET", "HEAD"}:
            directory = config.inventory_directory
            try:
                if pending_exists(directory):
                    abort(503)
                g.web_inputs = [directory, *web_assets.read_directories(config)]
                label = _text(request.args, "client", limit=256)
                g.web_client = _canonical_client(config, client_label(label)) if label else ""
                if g.web_client:
                    client = g.web_client
                    allowlist, output = read_paths(config, client)
                    key, _ = _managed_client(config, client)
                    g.web_inputs.extend((
                        allowlist, sync.mode_path(allowlist), output,
                        output.with_name(output.name + ".review.json"),
                        output.with_name(output.name + ".manifest.json"),
                        web_reported.marks_path(output), output.with_name(output.name + ".removed"),
                    ))
                    if key:
                        g.web_inputs.extend((directory / f"{key}.client", directory / f"{key}.json",
                                             directory / f"{key}.web-sync", sync.state_path(config, client)))
            except (ConfigurationError, ValueError):
                abort(400)
            except (CVEBeaconError, OSError):
                abort(503)
            g.web_revision = storage_revision()
            if g.web_revision is None:
                abort(503)

    @blueprint.after_request
    def finish_read(response):
        if (response.status_code < 400 and getattr(g, "web_revision", None) is not None
                and storage_revision() != g.web_revision):
            return current_app.make_response((render_template("error.html", code=503), 503))
        return response

    def manager():
        return current_app.extensions["dashboard_jobs"]

    def read_marks(output, client):
        """The client's report marks; a missing file is FileNotFoundError, a bad one ValueError."""
        return web_reported.parse(read_bytes(web_reported.marks_path(output)), web_assets.client_key, client)

    def render(client="", *, page="overview", error=None, status=200, prefill_url="", added=0, marked=None,
               withdrawn=None, sync_notice=None):
        g.read_only_storage = True
        clients, document, version = [], None, "new"
        products, reviews, run, snapshot, snapshot_rows = [], [], None, None, []
        reason_counts = []
        last_job, truncated, removed = None, False, False
        history_unavailable = False
        site_rows, site_summary = [], {}
        output = None
        inventory_clients = _inventory_clients(config)
        prefill_entry = _prefill_entry(prefill_url) if prefill_url else {}
        versions_hidden = False
        available = web_assets.companion_available()
        sync_settings, sync_view, sync_warning = None, None, None
        now = datetime.now(timezone.utc)
        try:
            assets_dir, _ = web_assets.read_directories(config)
            for path in sorted(assets_dir.glob("*.json"))[:1000]:
                try:
                    item = decode_json(read_bytes(path))
                    name = client_label(item["client"])
                    if read_paths(config, name)[0] == path:
                        clients.append(name)
                except (CVEBeaconError, ValueError, OSError, KeyError, TypeError):
                    error = error or "A saved allowlist could not be read; review the local file"
            if client:
                path, output = read_paths(config, client)
                document, version = read_allowlist(path, client)
                client = document["client"]
                try:
                    sync_settings = sync.mode(config, path)
                    if page in {"overview", "changes"} and status == 200 and config.managed_inventory:
                        sync_view = sync.inspect(config, client)
                except ConfigurationError as exc:
                    sync_warning = str(exc)
                except (CVEBeaconError, OSError, ValueError):
                    sync_warning = sync.WRITE_WARNING
                document = {**document, "assets": [_editable_entry(row) for row in document["assets"]]}
                ca = document.get("ca_bundle", "")
                if not isinstance(ca, str) or any(0xD800 <= ord(char) <= 0xDFFF for char in ca):
                    document["ca_bundle"] = ""
                site_rows = [
                    {"entry": entry, "index": index, "url": _site_url(entry),
                     "expiry": _expiry_state(entry.get("expires_at"), now)}
                    for index, entry in enumerate(document["assets"])
                ]
                site_summary = {
                    "redirects": sum(1 for entry in document["assets"]
                                     if entry.get("allow_redirects", True)),
                    "private": sum(1 for entry in document["assets"]
                                   if entry.get("allow_private_address", False)),
                    "soon": sum(1 for row in site_rows if row["expiry"] == "soon"),
                    "expired": sum(1 for row in site_rows if row["expiry"] == "expired"),
                }
                removed = output.with_name(output.name + ".removed").exists()
                if output.exists() or output.is_symlink():
                    try:
                        snapshot_rows, snapshot = read_web_snapshot(output, preserve_client=True)
                    except (CVEBeaconError, ValueError, OSError):
                        error = error or (
                            "The saved detection could not be read. Run detection again, or remove all sites and "
                            "results. Scans that include web snapshots stay incomplete until then.")
                review_path = output.with_name(output.name + ".review.json")
                if review_path.exists() or review_path.is_symlink():
                    detail = decode_json(read_bytes(review_path))
                    products, reviews, run = _review_metadata(detail, client)
                    truncated = len(reviews) > 1000
                    versions_hidden = any(item.get("reason") == "version-unknown" for item in reviews)
                    for item in reviews:
                        display, target_url = _redirect_target_urls(item.get("redirect_target"))
                        if display is not None:
                            item["redirect_display"] = display
                            item["redirect_url"] = target_url
                    if run is not None:
                        run = dict(run)
                        failed_assets = {item.get("asset_id") for item in reviews
                                         if item.get("reason") in _FETCH_FAILURE_REASONS and item.get("asset_id")}
                        asset_count = len(document["assets"])
                        run.setdefault("asset_count", asset_count)
                        run.setdefault("fetched_count", max(0, asset_count - len(failed_assets)))
                        run.setdefault("products_recognized", len(products))
                        run.setdefault("products_with_version", sum(bool(item.get("versions")) for item in products))
                        run.setdefault("saved_snapshot_generated_at", snapshot["generated_at"] if snapshot else "")
                        run.setdefault("snapshot_updated", False)
                        if run.get("status") == "failed":
                            counts = {}
                            for item in reviews:
                                reason = item.get("reason")
                                if reason in _FETCH_FAILURE_REASONS:
                                    counts[reason] = counts.get(reason, 0) + 1
                            reason_counts = [(reason, _REASON_LABELS[reason], counts[reason])
                                             for reason in _REASON_LABELS if reason in counts]
                if page == "detection":
                    last_job = next((job for job in manager().store.recent(200)
                                     if job.operation in {"web-detect", "web-plan"}
                                     and "web-detect" in job.argv
                                     and (job.argv[job.argv.index("web-detect") + 1:][:1] == (client,)
                                          or (client.startswith("-") and job.argv[-2:] == ("--", client)))), None)
        except JobHistoryUnavailable:
            history_unavailable = True
        except (CVEBeaconError, ValueError, OSError, TypeError, KeyError):
            error = error or "Web asset storage could not be read; review the local files"
        marks, reported_warning = {}, None
        if client and products:
            try:
                marks = read_marks(read_paths(config, client)[1], client)
            except FileNotFoundError:
                pass
            except (CVEBeaconError, ValueError, OSError):
                reported_warning = web_reported.INVALID
        snapshots_on = config.inventory is not None and config.inventory.web_snapshots
        managed_warning = None
        managed_assets = []
        if client and products and config.managed_inventory:
            try:
                managed_assets = _read_managed(config, client)[1]
            except ConfigurationError:
                managed_warning = ("The inventory saved for this client could not be read. "
                                   "Managed inventory coverage is unavailable.")
        snapshots = actions.snapshot_index(client, snapshot_rows, snapshot) if snapshots_on and snapshot else {}
        if products:
            from .tech_report import match_products

            targets = match_products(client, products, snapshots, managed_assets)
        for item in products:
            _decorate_product(item)
            item["rep"] = _report_state(item, marks)
        products.sort(key=lambda item: (
            item.get("hostname", "").casefold(), item.get("category", "").casefold(),
            item["display_name"].casefold(),
        ))
        categories = sorted({c for item in products for c in item["category_labels"]}, key=str.casefold)
        site_names = sorted({_site_label(item) for item in products}, key=str.casefold)
        retry = page == "products" and request.method == "POST"
        filters = request.form if retry else request.args
        flt = _filter_args(filters, set(categories), set(site_names))
        if managed_warning:
            flt["inv"] = "any"
        chips = dict.fromkeys((*_STATUS_CHOICES, *_REPORTED_LABELS, "with_version"), 0)
        matched = []
        other_filters = dict(flt, rep="any")
        for item in products:
            chips["with_version"] += item["has_version"]
            chips[item["status"]] += 1
            if _matches(item, other_filters):
                chips[item["rep"]] += 1
                if flt["rep"] in ("any", item["rep"]):
                    matched.append(item)
        active_filters = _filter_params(flt)
        flt["active"] = bool(active_filters)
        can_add = bool(not (managed_warning and page == "products") and g.accounts and config.managed_inventory
                       and {"view", "manage_inventory"} <= g.permissions)
        can_report = bool(g.accounts and "report" in g.permissions)
        ready_total = chips["ready"] = 0 if managed_warning else actions.ready_count(products)
        ready_shown = actions.ready_count(matched) if active_filters else ready_total
        quick = []
        for levels, label in (
                (("high",), "Add all High confidence ready products"),
                (("high", "medium"), "Add all except Low confidence")):
            count = actions.ready_count(item for item in products if item["confidence_class"] in levels)
            if count:
                quick.append({"levels": levels, "label": label, "count": count})
        tech_rows, product_groups, visible = [], [], []
        group_count = matched_sites = 0
        product_page = product_pages = 1
        findings_notice = None
        if page == "products" and matched:
            from .tech_report import findings_limit_notice, read_results

            by_category = flt["view"] == "category"
            by_tech = flt["view"] == "tech"
            if by_tech:
                groups = _technology_rows(matched, products)
                group_count = len(groups)
                matched_sites = len({_site_label(item) for item in matched})
                pages = _technology_pages(groups, "items")
                product_pages = len(pages)
            else:
                product_pages = math.ceil(len(matched) / _ROW_LIMIT)
            product_page = min(_sync_page_number(filters, "page"), product_pages)
            if by_tech:
                tech_rows = pages[product_page - 1]
                visible = [item for group in tech_rows for item in group["items"]]
            else:
                start = (product_page - 1) * _ROW_LIMIT
                buckets = {}
                for item in matched:
                    key = _primary_category(item) if by_category else _site_label(item)
                    buckets.setdefault(key, []).append(item)
                group_count = len(buckets)
                offset = 0
                for name in sorted(buckets, key=_category_sort_key) if by_category else buckets:
                    items = buckets[name]
                    first = max(0, start - offset)
                    last = start + _ROW_LIMIT - offset
                    offset += len(items)
                    if first >= len(items) or last <= 0:
                        continue
                    if by_category:
                        items.sort(key=lambda i: (i["display_name"].casefold(), i["site_label"].casefold()))
                    page_items = items[first:last]
                    product_groups.append(dict(title=name, primary=name if by_category else "",
                                               items=page_items, count=len(items),
                                               badges=[] if managed_warning else _status_badges(items),
                                               open=name == flt["category" if by_category else "site"]))
                    visible.extend(page_items)
                if by_category and not any(group["open"] for group in product_groups):
                    first = next((group for status in ("review", "ready") for group in product_groups
                                  if any(i["status"] == status for i in group["items"])), product_groups[0])
                    first["open"] = True
                for number, item in enumerate(visible, start + 1):
                    _product_row(item, number)
                if retry:
                    for group in product_groups:
                        for item in group["items"]:
                            if not item["pickable"] or item["status"] != "review":
                                continue
                            typed = request.form.get("v-" + item["asset_id"])
                            if typed is None or len(typed) > 100 or has_control_characters(typed):
                                continue
                            if error and typed.strip() and typed != item["prefill"]:
                                group["open"] = True
                                item["selection_error"], error = error, None
                            item["prefill"] = typed
            can_check = g.accounts and {"view", "run"} <= g.permissions and not g.restore_warning
            for item in visible:
                item["check_url"] = None
                if can_check and item["status"] in {"ready", "review"} and _check_fields(item):
                    item["check_key"] = _check_key(client, item)
                    item["check_url"] = url_for("query", client=client, web=item["check_key"])
            findings, overflow_total = read_results(config, visible, targets, summary=True)
            if overflow_total:
                findings_notice = findings_limit_notice(overflow_total)
            for row in tech_rows or visible:
                row["cve"] = _cve_cell(row["items"] if by_tech else [row], findings,
                                       inventory_unavailable=bool(managed_warning))
            for group in product_groups:
                matches = [item["cve"]["level"] for item in group["items"] if item["cve"].get("count")]
                if matches:
                    levels = ("critical", "high", "medium", "low", "none", "unknown")
                    group["top_level"] = min(matches, key=levels.index)
                    group["with_cves"] = len(matches)
        filter_chips = []
        if flt["conf"] != set(_CONFIDENCE_CHOICES):
            for level in _CONFIDENCE_CHOICES:
                if level in flt["conf"]:
                    remaining = [item for item in _CONFIDENCE_CHOICES
                                 if item in flt["conf"] and item != level]
                    filter_chips.append({
                        "label": f"{_CONFIDENCE_NAMES[level]} confidence",
                        "url": _product_url(client, flt, conf=remaining),
                    })
        labels = {
            "version": "With version" if flt["version"] == "with" else "Without version",
            "inv": "Status: " + actions.STATUS_LABELS.get(flt["inv"], ""),
            "rep": _REPORTED_LABELS.get(flt["rep"]),
            "category": "Category: " + flt["category"],
            "site": "Site: " + flt["site"],
            "tech": "Technology: " + flt["tech"],
        }
        for name, label in labels.items():
            if name in active_filters:
                filter_chips.append({"label": label, "url": _product_url(client, flt, **{name: None})})
        product_urls = {view: _product_url(client, flt, view=view) for view in _PRODUCT_VIEWS}
        clear_filters_url = url_for("web.products", client=client, view=flt["view"])
        reported_counts = [
            {"label": "Reported", "count": chips["reported"],
             "url": _product_url(client, flt, rep="reported")},
            {"label": "Not reported", "count": chips["not"],
             "url": _product_url(client, flt, rep="not")},
        ]
        if chips["changed"]:
            reported_counts.append({
                "label": "Changed since reported", "count": chips["changed"],
                "url": _product_url(client, flt, rep="changed")})
        add_selected = can_add and not tech_rows and any(item["pickable"] for item in visible)
        selectable_any = add_selected or (can_report and any(item.get("asset_id") for item in visible))
        manual = sync_view.manual_rows if page == "changes" and sync_view else []
        manual_page = min(_sync_page_number(request.args, "manual_page"), max(1, math.ceil(len(manual) / 100)))
        manual_items = [(key, row, sync_view.handover_issue(key, row))
                        for key, row in manual[(manual_page - 1) * 100:manual_page * 100]]
        sync_changes = [] if sync_view is None else sorted(
            ((identity, change) for identity, change in sync_view.proposals.items()
             if sync_settings.mode == "review" or change.kind == "remove" or change.manual),
            key=lambda item: (item[1].product.casefold(), item[1].site.casefold(), item[0]),
        )
        change_counts = {"add": 0, "update": 0, "remove": 0}
        for _, change in sync_changes:
            change_counts[change.kind] = change_counts.get(change.kind, 0) + 1
        sync_pages = max(1, (len(sync_changes) + _ROW_LIMIT - 1) // _ROW_LIMIT)
        sync_page = min(_sync_page_number(request.args), sync_pages)
        sync_start = (sync_page - 1) * _ROW_LIMIT
        sync_page_items = sync_changes[sync_start:sync_start + _ROW_LIMIT]
        sync_groups = []
        for kind, title in (("add", "New products"), ("update", "Version changes"),
                            ("remove", "Not detected")):
            items = [(identity, change) for identity, change in sync_page_items
                     if change.kind == kind]
            sync_groups.append({
                "kind": kind, "title": title, "items": items, "count": change_counts[kind],
                "page_count": len(items), "open": bool(items),
            })
        site_count = len(document["assets"]) if document else 0
        show_changes = bool(document and config.managed_inventory and sync_settings
                            and sync_settings.mode in {"review", "auto"})
        run_label, run_badge = _RUN_STATE_LABELS.get((run or {}).get("status"), ("Not run yet", "neutral"))
        last_run_short = _short_date(run.get("started_at")) if run else ""
        last_run_help = (
            f"{run.get('fetched_count', 0)} of {run.get('asset_count', site_count)} sites fetched"
            if run else "No detection run yet")
        run_tone = ""
        if run:
            run_tone = "success" if run.get("status") == "success" else "warning"
            if _run_is_stale(run.get("started_at"), now):
                run_tone = "warning"
        can_manage = bool(g.accounts and "manage_web_assets" in g.permissions)
        section_primary_action, section_primary_url, section_primary_label = "", "", ""
        if page == "products":
            if client and can_add and flt["view"] != "tech" and selectable_any:
                section_primary_url = "#bulk-actions"
                section_primary_label = "Go to selection"
            elif client and can_add and flt["view"] == "tech" and ready_total and matched:
                section_primary_url = "#bulk-actions"
                section_primary_label = "Go to selection"
            elif client and not products and site_count and g.accounts and "run" in g.permissions and available:
                section_primary_action = "run"
                section_primary_label = "Run detection"
        else:
            if (page in {"overview", "detection"} and client and document and document["assets"]
                    and g.accounts and "run" in g.permissions and available):
                section_primary_action = "run"
            if page != "changes" and client and can_manage:
                section_primary_url = url_for("web.sites", client=client, _anchor="add-asset")
                section_primary_label = "Add site"
            if section_primary_action:
                section_primary_label = ("Detect web technologies" if page == "detection" else "Run detection")
        if page == "sites":
            section_description = ("Add, change and remove the sites this client has authorised you to check."
                                   if client else "Record the websites a client has authorised you to check.")
        elif page == "detection":
            section_description = (
                "Run detection, check what the last run saved and review entries that need a person."
                if client else "Run detection for a client and review saved detection entries.")
        elif page == "products":
            section_description = (
                "Filter detected products, add them to inventory and record report marks."
                if client and not managed_warning else "Inspect detected products for a client.")
        elif page == "changes":
            section_description = (
                "Configure inventory sync and review the changes detection proposes."
                if client else "Configure inventory sync and review proposed inventory changes.")
        elif client:
            section_description = (
                f"{site_count} authorised site{'' if site_count == 1 else 's'}, "
                f"{len(products)} detected product{'' if len(products) == 1 else 's'}, "
                f"{'last checked ' + last_run_short if run else 'no detection run yet'}.")
        else:
            section_description = "Record the websites a client has authorised you to check."
        next_steps = []
        if client and document:
            if not site_count:
                next_steps.append({
                    "state": "todo", "title": "Add the first authorised site",
                    "detail": "No sites are authorised for this client yet.",
                    "url": url_for("web.sites", client=client, _anchor="add-asset"),
                    "action_label": "Add site"})
            else:
                if site_summary["expired"] or site_summary["soon"]:
                    next_steps.append({
                        "state": "attention", "title": "Check site authorisation",
                        "detail": f"{site_summary['expired']} expired, {site_summary['soon']} due within 30 days.",
                        "url": url_for("web.sites", client=client), "action_label": "Open Sites"})
                if not run:
                    next_steps.append({
                        "state": "todo", "title": "Run the first detection",
                        "detail": "Detection is manual and has not run for this client.",
                        "url": url_for("web.detection", client=client),
                        "action_label": "Run detection"})
                elif run_tone == "warning":
                    next_steps.append({
                        "state": "attention", "title": "Check the last detection",
                        "detail": run_label if run.get("status") != "success" else "The results may be out of date.",
                        "url": url_for("web.detection", client=client), "action_label": "Open Detection"})
                if reviews:
                    next_steps.append({
                        "state": "attention",
                        "title": f"Review {len(reviews)} detection entr{'y' if len(reviews) == 1 else 'ies'}",
                        "detail": "Saved results include entries that need a person to decide.",
                        "url": url_for("web.detection", client=client, _anchor="reviews"),
                        "action_label": "Review"})
                if chips["review"] and not managed_warning:
                    next_steps.append({
                        "state": "attention",
                        "title": f"{chips['review']} product{'' if chips['review'] == 1 else 's'} to review",
                        "url": url_for("web.products", client=client, inv="review"),
                        "action_label": "Review products"})
                if chips["ready"] and config.managed_inventory:
                    next_steps.append({
                        "state": "todo",
                        "title": f"Add {chips['ready']} product{'' if chips['ready'] == 1 else 's'} to inventory",
                        "detail": "Ready products can be added to this client's inventory for CVE checks.",
                        "url": url_for("web.products", client=client),
                        "action_label": "Open"})
                if show_changes and sync_changes:
                    next_steps.append({
                        "state": "todo",
                        "title": f"Review {len(sync_changes)} inventory change{'' if len(sync_changes) == 1 else 's'}",
                        "detail": "Detection proposes additions, updates or removals in the inventory.",
                        "url": url_for("web.changes", client=client),
                        "action_label": "Open"})
            if not show_changes and change_counts["remove"]:
                missing = change_counts["remove"]
                next_steps.append({
                    "state": "attention", "title": f"Review {missing} missing product{'' if missing == 1 else 's'}",
                    "url": "#missing-products", "action_label": "Review"})
            if not next_steps and sync_warning:
                next_steps.append({
                    "state": "attention", "title": "Inventory sync unavailable",
                    "detail": sync_warning, "url": url_for("web.changes", client=client),
                    "action_label": "Open Changes"})
            if not next_steps:
                next_steps.append({
                    "state": "done", "title": "Open the technology report",
                    "detail": "No outstanding work for this client.",
                    "url": url_for("tech_report.index", client=client),
                    "action_label": "Open report"})
        tab_counts = section_tab_counts(
            config, client, output=output, document=document, ready_count=ready_total,
            reviews=reviews)
        if page in {"overview", "products"}:
            missing = [item for item in products if not item["releases"]
                       and (inferred_only(item) or actions.can_add_without_version(item))
                       # A version saved in inventory answers the question.
                       and (not item["covered_ids"]
                            or any(unknown_release(targets[key]) for key in item["covered_ids"]))]
            tab_counts["unknown"] = len({technology_key(item) for item in missing})
            tab_counts["unmonitored"] = any(not item["covered_ids"] for item in missing)
            tab_counts["blank_candidates"] = any(item["status"] == "review" and actions.blank_candidate(item)
                                                 for item in missing)
        key, has_client_inventory = _managed_client(config, client)
        archive = None
        if (page == "products" and can_add and (ready_total or add_selected) and not has_client_inventory
                and not managed_assets and not managed_warning and not g.restore_warning):
            try:
                archive = removed_client(config, client)
            except (CVEBeaconError, OSError, ValueError):
                pass  # The save still checks for a removed name before writing.
        exposure_url = ""
        if (page == "overview" and client and site_count
                and g.accounts and "view" in g.permissions
                and shodan_internetdb.live_global_enabled(config)):
            exposure_url = url_for(
                "web_exposure.index", key=web_assets.client_key(client))
        template = {"sites": "web_assets_sites.html", "detection": "web_assets_detection.html",
                    "products": "web_assets_products.html",
                    "changes": "web_assets_changes.html"}.get(page, "web_assets.html")
        return render_template(template, clients=sorted(clients, key=str.casefold),
                               inventory_clients=inventory_clients, client=client,
                               document=document, version=version, products=products, reviews=reviews,
                               run=run, reason_counts=reason_counts, snapshot=snapshot,
                               available=available, notice=COMPANION_NOTICE,
                               last_job=last_job, history_unavailable=history_unavailable,
                               truncated=truncated, removed=removed, error=error,
                               versions_hidden=versions_hidden, reason_labels=_REASON_LABELS,
                               prefill_entry=prefill_entry, prefill_url=prefill_url, flt=flt, chips=chips,
                               categories=categories, site_names=site_names, matched_count=len(matched),
                               total_products=len(products), tech_rows=tech_rows, row_limit=_ROW_LIMIT, visible_count=len(visible),
                               product_page=product_page, product_pages=product_pages, product_url=_product_url,
                               confidence_choices=_CONFIDENCE_CHOICES, findings_notice=findings_notice,
                               can_add=can_add, can_report=can_report, ready_shown=ready_shown,
                               quick_actions=quick, reported_warning=reported_warning,
                               product_groups=product_groups, group_count=group_count, matched_sites=matched_sites,
                               groups_label="site" if flt["view"] == "site" else "category",
                               groups_collapsed=not any(group["open"] for group in product_groups), product_urls=product_urls,
                               filter_chips=filter_chips, active_filter_count=len(active_filters),
                               clear_filters_url=clear_filters_url, reported_counts=reported_counts,
                               selectable_any=selectable_any, add_selected=add_selected,
                               marked=marked, withdrawn=withdrawn, managed_enabled=config.managed_inventory,
                               ready_total=ready_total, managed_warning=managed_warning,
                               sync_settings=sync_settings, sync_view=sync_view,
                               manual=manual, manual_page=manual_page, manual_items=manual_items,
                               handover_token=_handover_token(sync_view, manual_page) if can_add and manual else "",
                               sync_changes=sync_page_items,
                               sync_groups=sync_groups, sync_total=len(sync_changes),
                               sync_page=sync_page, sync_pages=sync_pages,
                               sync_warning=sync_warning, sync_choices=sync.MODE_CHOICES,
                               sync_coverage_warning=sync.COVERAGE_WARNING,
                               sync_removal_choices=sync.REMOVAL_CHOICES,
                               sync_notice=sync_notice, sync_waiting=sync.WAITING,
                               added=added, client_key=key, archive=archive,
                               status_labels=actions.STATUS_LABELS, status_badges=actions.STATUS_BADGES,
                               page=page, section_page=page, site_rows=site_rows, site_count=site_count,
                               site_summary=site_summary, tab_counts=tab_counts, show_changes=show_changes,
                               next_steps=next_steps, run_label=run_label, run_badge=run_badge,
                               run_tone=run_tone, last_run_short=last_run_short,
                               last_run_help=last_run_help, change_counts=change_counts,
                               has_client_inventory=has_client_inventory,
                               exposure_url=exposure_url,
                               section_description=section_description,
                               section_primary_action=section_primary_action,
                               section_primary_url=section_primary_url,
                               section_primary_label=section_primary_label), status

    def render_sites(client="", *, error=None, status=200, prefill_url=""):
        """Render Sites from reads only: allowlist, sync mode and result-file presence."""
        g.read_only_storage = True
        clients, document, version = [], None, "new"
        site_rows, site_summary = [], {}
        output = None
        removed = saved_results = False
        sync_settings = None
        inventory_clients = _inventory_clients(config)
        prefill_entry = _prefill_entry(prefill_url) if prefill_url else {}
        available = web_assets.companion_available()
        now = datetime.now(timezone.utc)
        try:
            assets_dir, _ = web_assets.read_directories(config)
            for path in sorted(assets_dir.glob("*.json"))[:1000]:
                try:
                    item = decode_json(read_bytes(path))
                    name = client_label(item["client"])
                    if read_paths(config, name)[0] == path:
                        clients.append(name)
                except (CVEBeaconError, ValueError, OSError, KeyError, TypeError):
                    error = error or "A saved allowlist could not be read; review the local file"
            if client:
                path, output = read_paths(config, client)
                document, version = read_allowlist(path, client)
                client = document["client"]
                try:
                    sync_settings = sync.mode(config, path)
                except (CVEBeaconError, OSError, ValueError):
                    pass
                document = {**document, "assets": [_editable_entry(row) for row in document["assets"]]}
                ca = document.get("ca_bundle", "")
                if not isinstance(ca, str) or any(0xD800 <= ord(char) <= 0xDFFF for char in ca):
                    document["ca_bundle"] = ""
                site_rows = [
                    {"entry": entry, "index": index, "url": _site_url(entry),
                     "expiry": _expiry_state(entry.get("expires_at"), now)}
                    for index, entry in enumerate(document["assets"])
                ]
                site_summary = {
                    "redirects": sum(1 for entry in document["assets"]
                                     if entry.get("allow_redirects", True)),
                    "private": sum(1 for entry in document["assets"]
                                   if entry.get("allow_private_address", False)),
                    "soon": sum(1 for row in site_rows if row["expiry"] == "soon"),
                    "expired": sum(1 for row in site_rows if row["expiry"] == "expired"),
                }
                removed = output.with_name(output.name + ".removed").exists()
                review_path = output.with_name(output.name + ".review.json")
                saved_results = (output.exists() or output.is_symlink()
                                 or review_path.exists() or review_path.is_symlink())
        except (CVEBeaconError, ValueError, OSError, TypeError, KeyError):
            error = error or "Web asset storage could not be read; review the local files"
        site_count = len(document["assets"]) if document else 0
        show_changes = bool(document and config.managed_inventory and sync_settings
                            and sync_settings.mode in {"review", "auto"})
        can_manage = bool(g.accounts and "manage_web_assets" in g.permissions)
        section_description = ("Add, change and remove the sites this client has authorised you to check."
                               if client else "Record the websites a client has authorised you to check.")
        section_primary_url, section_primary_label = "", ""
        if client and can_manage:
            section_primary_url = url_for("web.sites", client=client, _anchor="add-asset")
            section_primary_label = "Add site"
        key, has_client_inventory = _managed_client(config, client)
        return render_template(
            "web_assets_sites.html", clients=sorted(clients, key=str.casefold),
            inventory_clients=inventory_clients, client=client, document=document, version=version,
            prefill_entry=prefill_entry, prefill_url=prefill_url, site_rows=site_rows,
            site_count=site_count, site_summary=site_summary, removed=removed,
            saved_results=saved_results, available=available, notice=COMPANION_NOTICE, error=error,
            tab_counts=section_tab_counts(config, client, output=output, document=document),
            show_changes=show_changes, has_client_inventory=has_client_inventory, client_key=key,
            section_description=section_description, section_primary_url=section_primary_url,
            section_primary_label=section_primary_label, added=0, marked=None, withdrawn=None), status

    @blueprint.get("")
    @requires("view")
    def index():
        client = g.web_client
        prefill_url = _text(request.args, "prefill_url", limit=2048)
        def count(name):
            value = _text(request.args, name, limit=6)
            return int(value) if value.isascii() and value.isdecimal() else None
        try:
            _prefill_entry(prefill_url)
        except (ConfigurationError, ValueError):
            abort(400)
        imported = count("imported")
        if client and imported:
            return redirect(url_for("web.sites", client=client, imported=imported), code=302)
        if client and prefill_url:
            return redirect(url_for("web.sites", client=client, prefill_url=prefill_url,
                                    _anchor="add-asset"), code=302)
        params = _passthrough_query(request.args)
        if client and ({"sync_page", "sync_result"} & set(params)):
            sync_params = {name: params[name] for name in ("sync_page", "sync_result")
                           if name in params}
            if _client_sync_mode(config, client) != "off":
                return redirect(url_for("web.changes", client=client, **sync_params), code=302)
        if client:
            if set(request.args) & (_PRODUCT_QUERY_KEYS | set(_NOTICE_QUERY_KEYS)):
                product_params = _legacy_product_params(request.args)
                for name in _NOTICE_QUERY_KEYS:
                    value = _text(request.args, name, limit=_LEGACY_QUERY_LIMITS[name])
                    if value.isascii() and value.isdecimal():
                        product_params[name] = value
                return redirect(url_for("web.products", client=client, **product_params), code=302)
        return render(client, prefill_url=prefill_url, added=count("added") or 0,
                      marked=count("marked"), withdrawn=count("withdrawn"),
                      sync_notice=_SYNC_MESSAGES.get(_text(request.args, "sync_result", limit=20)))

    @blueprint.get("/overview")
    @requires("view")
    def overview():
        client = g.web_client
        params = _passthrough_query(request.args)
        params.pop("client", None)
        return redirect(url_for("web.index", client=client, **params) if client
                        else url_for("web.index", **params), code=302)

    @blueprint.get("/sites")
    @requires("view")
    def sites():
        prefill_url = _text(request.args, "prefill_url", limit=2048)
        try:
            return render_sites(g.web_client, prefill_url=prefill_url)
        except (ConfigurationError, ValueError):
            abort(400)

    @blueprint.get("/detection")
    @requires("view")
    def detection():
        try:
            return render(g.web_client, page="detection")
        except (ConfigurationError, ValueError):
            abort(400)

    @blueprint.get("/products")
    @requires("view")
    def products():
        def count(name):
            value = _text(request.args, name, limit=6)
            return int(value) if value.isascii() and value.isdecimal() else None

        try:
            return render(g.web_client, page="products", added=count("added") or 0,
                          marked=count("marked"), withdrawn=count("withdrawn"))
        except (ConfigurationError, ValueError):
            abort(400)

    @blueprint.get("/changes")
    @requires("view")
    def changes():
        def count(name):
            value = _text(request.args, name, limit=6)
            return int(value) if value.isascii() and value.isdecimal() else None

        try:
            return render(g.web_client, page="changes", added=count("added") or 0,
                          sync_notice=_SYNC_MESSAGES.get(
                              _text(request.args, "sync_result", limit=20)))
        except (ConfigurationError, ValueError):
            abort(400)

    @blueprint.post("/save")
    @requires("manage_web_assets")
    def save():
        require_accounts()
        try:
            client = client_label(_canonical_client(
                config, _text(request.form, "client", required=True)))
        except ConfigurationError:
            abort(400)
        action = _text(request.form, "action", required=True)
        if action not in {"add", "change", "remove", "remove-all"}:
            abort(400)
        lock = OperationLock(config, "web-assets")
        if not lock.acquire():
            return render_sites(client, error=str(RunInProgress(lock.holder)), status=409)
        try:
            extra_changes = []
            path, output = paths(config, client)
            current, version = read_allowlist(path, client)
            client = current["client"]
            if _text(request.form, "version", required=True) != version:
                raise ConfigurationError("This allowlist changed; reload before saving")
            candidate = deepcopy(current)
            index = len(candidate["assets"])
            if action not in {"add", "remove-all"}:
                try:
                    index = int(_text(request.form, "index", required=True, limit=5))
                except ValueError:
                    abort(400)
                if not 0 <= index < len(candidate["assets"]):
                    abort(400)
            if action == "remove-all":
                if _text(request.form, "confirm") != "yes":
                    abort(400)
                candidate["assets"] = []
                host = ""
            elif action == "remove":
                entry = candidate["assets"].pop(index)
                host = _host(entry)
            else:
                if _text(request.form, "attest") != "yes":
                    raise ConfigurationError("Attest authorisation before saving this asset")
                try:
                    port = int(_text(request.form, "port", required=True, limit=5))
                    redirects = int(_text(request.form, "max_redirects", required=True, limit=2))
                except ValueError:
                    abort(400)
                entry = {"hostname": _text(request.form, "hostname", required=True),
                         "scheme": _text(request.form, "scheme", required=True, limit=5),
                         "port": port, "path": _text(request.form, "path", required=True, limit=2048),
                         "allow_redirects": _text(request.form, "allow_redirects") == "yes",
                         "max_redirects": redirects,
                         "allow_private_address": _text(request.form, "allow_private_address") == "yes",
                         "authorized_by": g.user.username,
                         "authorized_at": datetime.now(timezone.utc).isoformat()}
                expiry = _text(request.form, "expires_at", limit=64)
                if expiry:
                    entry["expires_at"] = expiry
                host = entry["hostname"]
                if action == "add":
                    candidate["assets"].append(entry)
                else:
                    candidate["assets"][index] = entry
                ca = _text(request.form, "ca_bundle", limit=2048)
                if ca != current.get("ca_bundle", ""):
                    if not g.user.is_admin:
                        abort(403)
                    if ca:
                        candidate["ca_bundle"] = ca
                    else:
                        candidate.pop("ca_bundle", None)
                    for position, row in enumerate(candidate["assets"]):
                        if position != index:
                            extra_changes.append(_audit_detail(client, _host(row), stored=True))
                        row.update(authorized_by=g.user.username, authorized_at=entry["authorized_at"])
            validate_allowlist(config, path, candidate)
            if action == "add":
                confirm_client_name(config, client)
            details = [_audit_detail(client, _host(row), stored=True)
                       for row in current["assets"]] if action == "remove-all" else [
                           _audit_detail(client, host, stored=action == "remove")]
            event = "web_asset_" + ("remove" if action == "remove-all" else action)
            users = current_app.extensions["dashboard_users"]
            targets = [path]
            marker = output.with_name(output.name + ".removed")
            if action == "remove-all":
                targets += [output, output.with_name(output.name + ".manifest.json"),
                            output.with_name(output.name + ".review.json"),
                            web_reported.marks_path(output), marker]
            elif action == "remove":
                targets.append(marker)
            if action == "remove-all":
                for target in targets[1:]:
                    try:
                        info = target.lstat()
                    except FileNotFoundError:
                        continue
                    if stat.S_ISDIR(info.st_mode):
                        raise ConfigurationError(
                            "A saved result path is a directory; move it out of "
                            "web-inventory and retry removal"
                        )
            originals = {}
            for target in targets:
                try:
                    originals[target] = read_bytes(target) if target.exists() or target.is_symlink() else None
                except (CVEBeaconError, ValueError, OSError):
                    if action != "remove-all" or target == path:
                        raise
                    # Bad results must not block recovery. Retire them without
                    # keeping an unsafe/unbounded copy to restore on rollback.
            writing = False
            try:
                # Account writers cannot revoke the proof or authority between
                # this check, the audit and the final filesystem replacement.
                with users.transaction() as db:
                    actor = users.require_permission_in(db, g.entry.proof, "manage_web_assets")
                    if candidate.get("ca_bundle", "") != current.get("ca_bundle", "") and not actor.is_admin:
                        abort(403)
                    stamp = datetime.now(timezone.utc).isoformat()
                    def audit(name, detail):
                        if len(detail) > 1024 or any(ord(char) < 32 for char in detail):
                            raise ConfigurationError("invalid audit detail")
                        users._append_audit(db, name + ":" + detail, actor.username, stamp, actor=actor.username)
                    for detail in details:
                        audit(event, detail)
                    for detail in extra_changes:
                        audit("web_asset_change", detail)
                    if action == "change" and _host(current["assets"][index]) != host:
                        audit("web_asset_replaced", _audit_detail(
                            client, _host(current["assets"][index]), stored=True))
                    if action == "remove-all":
                        audit("web_snapshot_remove", json.dumps({"client": client}, ensure_ascii=False))
                    writing = True
                    save_allowlist(path, candidate)
                    if action == "remove-all":
                        for target in targets[1:]:
                            try:
                                target.unlink(missing_ok=True)
                            except OSError as exc:
                                raise ConfigurationError(
                                    "Saved results could not be removed; close open readers, "
                                    "check file permissions and retry"
                                ) from exc
                    elif action == "remove":
                        save_allowlist(marker, {"client": client})
            except BaseException:
                if writing:
                    for target, data in originals.items():
                        if data is None:
                            target.unlink(missing_ok=True)
                        else:
                            web_assets.replace_bytes(target, data)
                raise
        except (CVEBeaconError, ValueError, OSError) as exc:
            message = (str(exc) if isinstance(exc, (ConfigurationError, PublicationTimeout))
                       else "The web allowlist could not be saved")
            return render_sites(client, error=message, status=400)
        finally:
            lock.release()
        return redirect(url_for("web.sites", client=client), code=303)

    def saved_products(client):
        """The client's detected products, re-read from the saved review (never from the form)."""
        path, output = paths(config, client)
        client = read_allowlist(path, client)[0]["client"]
        review_path = output.with_name(output.name + ".review.json")
        if not (review_path.exists() or review_path.is_symlink()):
            return [], {}
        snapshots = {}
        if config.inventory is not None and config.inventory.web_snapshots:
            try:
                snapshots = actions.snapshot_index(client, *read_web_snapshot(output, preserve_client=True))
            except (CVEBeaconError, ValueError, OSError):
                pass
        try:
            products = _review_metadata(decode_json(read_bytes(review_path)), client)[0]
        except (CVEBeaconError, ValueError, OSError):
            raise ConfigurationError("The saved detection results could not be read.") from None
        return products, snapshots

    def filtered_picks(client, products):
        """Asset IDs of the ready products that pass the posted filters, from saved data only."""
        for item in products:
            _decorate_product(item)
        try:
            marks = read_marks(paths(config, client)[1], client)
        except FileNotFoundError:
            marks = {}
        except (CVEBeaconError, ValueError, OSError):
            marks = {}  # The page shows no marks for an unreadable file; the action agrees.
        for item in products:
            item["rep"] = _report_state(item, marks)
        categories = {c for item in products for c in item["category_labels"]}
        sites = {_site_label(item) for item in products}
        flt = _filter_args(request.form, categories, sites)
        return actions.ready_picks(item for item in products if _matches(item, flt)), flt

    class NoProductSelected(ConfigurationError):
        """Keep the selection error beside the editable version."""

    def plan(client, *, preview=False):
        """Rebuild everything to add from saved data plus the asset IDs and versions typed."""
        from .tech_report import match_products

        mode = _text(request.form, "action", required=True)
        if mode not in {"selected", "all", "filtered", "without-version"}:
            abort(400)
        picks = request.form.getlist("pick")
        blank_picks = request.form.getlist("without_version") if mode == "selected" else []
        selected = list(dict.fromkeys([*picks, *blank_picks]))
        if max(len(picks), len(blank_picks), len(selected)) > actions.MAX_PICKS:
            raise ConfigurationError(
                "Too many products were selected at once. Select at most 2,000, or use Add all ready products.")
        picks = selected
        if mode == "selected" and not picks:
            raise NoProductSelected("Select at least one product to add.")
        versions = {pick: request.form.get("v-" + pick, "") for pick in set(picks)}
        profile, data, assets = _owned_inventory(config, client)
        products, snapshots = saved_products(client)
        match_products(client, products, snapshots, assets)
        flt = None
        if mode == "filtered":
            picks, flt = filtered_picks(client, products)
            if not picks:
                raise ConfigurationError("No ready products match those filters.")
        elif mode == "all":
            picks = actions.ready_picks(products)
        elif mode == "without-version":
            ignored = sync.ignored_products(config, client)
            picks = blank_picks = actions.blank_picks(products, ignored)
            versions = {}
        batch = picks[:actions.MAX_PICKS]
        rows, skipped, unknown = actions.plan_rows(
            products, batch, versions, profile["name"], coverage=WebCoverage(client, assets),
            without_version=set(blank_picks))
        remaining = 0
        if preview:
            # One saved row can cover other releases. Preserve the original status
            # so the confirmation form still submits versions entered by hand.
            projected = [item.copy() for item in products]
            match_products(client, projected, snapshots, assets + [asset for _, asset in rows])
            if mode == "without-version":
                remaining = len(actions.blank_picks(projected, ignored))
            else:
                remaining = actions.ready_count(item for item in projected if not flt or _matches(item, flt))
        return profile, data, assets, rows, skipped, unknown, flt, remaining

    def form_client():
        _changes_allowed(config)
        try:
            return client_label(_canonical_client(config, _text(request.form, "client", required=True)))
        except ConfigurationError:
            abort(400)

    def sync_add_plan(client):
        current = sync.session(config, client)
        picks = request.form.getlist("pick")
        token = _text(request.form, "sync_token", required=True, limit=64)
        if current is None or current.settings.mode != "review" or len(picks) != 1:
            raise ConfigurationError(sync.STALE)
        identity = picks[0]
        proposal = current.require(identity, token)
        if proposal.kind != "add":
            raise ConfigurationError(sync.STALE)
        return current, identity, proposal, token

    @blueprint.post("/inventory/sync")
    @requires(MANAGE)
    def inventory_sync():
        client = form_client()
        action = _text(request.form, "action", required=True, limit=20)
        if action not in {"mode", "ignore", "keep-version", "update", "remove", "keep-removal", "reconsider",
                          "handover", "confirm-handover"}:
            abort(400)
        lock = None
        active_mode = ""
        try:
            lock = inventory_lock(config)
            if action == "mode":
                path, _ = paths(config, client)
                document, _ = read_allowlist(path, client)
                sync.save_mode(config, path, document["client"],
                               _text(request.form, "mode", required=True, limit=12),
                               _text(request.form, "auto_remove", limit=12) or "default",
                               current_app.extensions["dashboard_users"], g.entry.proof)
            else:
                current = sync.session(config, client)
                if current is None:
                    raise ConfigurationError(sync.STALE)
                active_mode = current.settings.mode
                if action in {"handover", "confirm-handover"}:
                    page = _sync_page_number(request.form, "manual_page")
                    rows = {key: row for key, row in current.manual_rows[(page - 1) * 100:page * 100]
                            if not current.handover_issue(key, row)}
                    picks = request.form.getlist("manual")
                    confirm = action == "confirm-handover"
                    if not confirm and "all_manual" in request.form:
                        picks = list(rows)
                    token = _text(request.form, "handover_token", required=True, limit=64)
                    expected = _handover_token(current, page, picks if confirm else None)
                    if (not picks or len(picks) > 100 or len(set(picks)) != len(picks)
                            or not set(picks).issubset(rows) or not hmac.compare_digest(token.encode(), expected.encode())
                            or not sync.settled_revision(config)):
                        raise ConfigurationError(sync.STALE)
                    if not confirm:
                        return render_template("web_handover.html", client=client, picks=picks, page=page,
                                               settings=current.settings, web=config.web,
                                               token=_handover_token(current, page, picks))
                    current.handover({key: rows[key] for key in picks})
                else:
                    current.decide(_text(request.form, "asset_id", required=True, limit=64),
                                   _text(request.form, "sync_token", required=True, limit=64), action)
        except PermissionError:
            abort(403)
        except ConfigurationError as exc:
            return render(client, error=str(exc), status=409)
        except (CVEBeaconError, OSError, ValueError):
            return render(client, error=sync.WRITE_WARNING, status=503)
        finally:
            if lock is not None:
                lock.release()
        sync_page = _sync_page_number(request.form)
        if action != "mode" and active_mode == "off":
            return redirect(url_for("web.index", client=client, sync_result=action,
                                    sync_page=sync_page if sync_page > 1 else None), code=303)
        return redirect(url_for("web.changes", client=client, sync_result=action,
                                sync_page=sync_page if sync_page > 1 else None), code=303)

    @blueprint.post("/products/check")
    @requires(("view", "run"))
    def check_version():
        """Carry the version from the matching saved detection into Check."""
        asset = _text(request.args, "asset", required=True)
        version = _text(request.form, "v-" + asset, limit=100)
        if has_control_characters(version):
            abort(400)
        product = query_product(config, asset=asset)
        if not product:
            abort(400)
        return redirect(url_for("query", client=product["client"], web=product["key"], version=version or None), code=303)

    @blueprint.post("/inventory/preview")
    @requires(MANAGE)
    def inventory_preview():
        client = form_client()
        token, lock = "", None
        sync_page = _sync_page_number(request.form)
        try:
            if request.form.get("action") == "sync-add":
                lock = inventory_lock(config)
                current, identity, proposal, token = sync_add_plan(client)
                profile, data = current.profile, current.previous
                rows = [(current.evidence.products[identity], proposal.new)]
                skipped, unknown, flt, remaining = [], 0, None, 0
            else:
                profile, data, _, rows, skipped, unknown, flt, remaining = plan(client, preview=True)
        except NoProductSelected as exc:
            return render(client, page="products", error=str(exc), status=400)
        except (ConfigurationError, ValueError, OSError, StateError, InventoryValidationError) as exc:
            return render(client, error=str(exc) if isinstance(exc, ConfigurationError)
                          else "The products could not be checked. Check storage and retry.", status=400)
        finally:
            if lock is not None:
                lock.release()
        new_assets = [asset for _, asset in rows]
        return render_template(
            "web_inventory_preview.html", client=client, rows=rows, skipped=skipped, unknown=unknown,
            revision=_revision(data), digest=actions.digest(new_assets),
            new_inventory=data is None, label=profile["name"], description=_filter_text(flt) if flt else "",
            remaining=remaining, filters=_filter_params(flt) if flt else {},
            sync_token=token, sync_page=sync_page), 200

    @blueprint.post("/inventory/save")
    @requires(MANAGE)
    def inventory_save():
        client = form_client()
        revision = _text(request.form, "revision", required=True, limit=64)
        digest = _text(request.form, "digest", required=True, limit=64)
        try:
            lock = inventory_lock(config)
        except ConfigurationError as exc:
            return render(client, error=str(exc), status=409)
        try:
            confirm_client_name(config, client)
            if request.form.get("action") == "sync-add":
                current, identity, proposal, _ = sync_add_plan(client)
                if _revision(current.previous) != revision or actions.digest([proposal.new]) != digest:
                    raise ConfigurationError(sync.STALE)
                current.commit({identity: proposal}, "web-sync-add")
                sync_page = _sync_page_number(request.args)
                return redirect(url_for("web.changes", client=client, added=1,
                                        sync_page=sync_page if sync_page > 1 else None), code=303)
            profile, data, assets, rows, *_ = plan(client)
            new_assets = [asset for _, asset in rows]
            if _revision(data) != revision or actions.digest(new_assets) != digest or not new_assets:
                raise ConfigurationError(
                    "The inventory or the detection results changed since you checked them. "
                    "Nothing was added. Select the products again.")
            directory = config.inventory_directory
            private_directory(directory, owner_only=True)
            if len(assets) + len(new_assets) > MAX_CONTRACT_ROWS:
                raise ConfigurationError("This inventory would exceed 100,000 rows. Add fewer products.")
            path = directory / f"{inventory_client_key(profile['name'])}.json"
            _publish(config, path, profile, data, assets + new_assets, "add",
                     sync=sync.manual_additions(config, client, rows), sync_client=client)
        except (ConfigurationError, ManagedInventoryCollision) as exc:
            return render(client, error=str(exc), status=409)
        except (OSError, ValueError, StateError, InventoryValidationError):
            return render(client, error="The inventory could not be saved. Check storage and retry.", status=503)
        finally:
            lock.release()
        return redirect(url_for("web.products", client=client, added=len(new_assets),
                                **_legacy_product_params(request.args)), code=303)

    @blueprint.post("/reported")
    @requires("report")
    def reported():
        require_accounts()
        try:
            client = client_label(_canonical_client(
                config, _text(request.form, "client", required=True)))
        except ConfigurationError:
            abort(400)
        action = _text(request.form, "action", required=True)
        if action not in {"mark", "withdraw"}:
            abort(400)
        note = _text(request.form, "note", limit=web_reported.MAX_NOTE) if action == "mark" else ""
        if any(unicodedata.category(char) in {"Cf", "Cs", "Zl", "Zp"} for char in note):
            abort(400)
        picks = request.form.getlist("pick")
        if len(picks) > web_reported.MAX_PICKS:
            return render(client, error="Too many products were selected at once. Select at most 2,000.",
                          status=400)
        if not picks:
            return render(client, error="Select at least one product first.", status=400)
        lock = OperationLock(config, "web-assets")
        if not lock.acquire():
            return render(client, error=str(RunInProgress(lock.holder)), status=409)
        try:
            products, _ = saved_products(client)
            known = {item["asset_id"]: item for item in products
                     if web_reported.ASSET_ID.fullmatch(item.get("asset_id") or "")}
            chosen = [asset_id for asset_id in dict.fromkeys(picks) if asset_id in known]
            path, output = paths(config, client)
            client = read_allowlist(path, client)[0]["client"]
            target = web_reported.marks_path(output)
            try:
                marks = read_marks(output, client)
            except FileNotFoundError:
                marks = {}
            if action == "mark":
                stamp = datetime.now(timezone.utc).isoformat()
                for asset_id in chosen:
                    marks[asset_id] = {"version": web_reported.shown_version(known[asset_id]),
                                       "reported_at": stamp, "by": g.user.username[:web_reported.MAX_BY],
                                       "note": note}
                count = len(chosen)
            else:
                count = sum(marks.pop(asset_id, None) is not None for asset_id in chosen)
            if not chosen:
                raise ConfigurationError("None of the selected products are in the saved detection results.")
            if len(marks) > web_reported.MAX_MARKS:
                raise ConfigurationError("Too many report marks are saved for this client.")
            detail = json.dumps({"client": client, "action": action, "count": count,
                                 "user": g.user.username}, ensure_ascii=False)
            users = current_app.extensions["dashboard_users"]
            with users.transaction() as db:
                actor = users.require_permission_in(db, g.entry.proof, "report")
                users._append_audit(db, "web_report_" + action + ":" + detail, actor.username,
                                    datetime.now(timezone.utc).isoformat(), actor=actor.username)
                web_assets.replace_bytes(target, web_reported.encode(client, marks))
        except (CVEBeaconError, ValueError, OSError) as exc:
            if isinstance(exc, ConfigurationError):
                message = str(exc)
            elif isinstance(exc, FileNotFoundError):
                message = "The saved detection results could not be read."
            else:
                message = web_reported.INVALID if isinstance(exc, ValueError) else (
                    "The report marks could not be saved. Check storage and retry.")
            return render(client, error=message, status=400)
        finally:
            lock.release()
        return redirect(url_for("web.products", client=client,
                                **{"marked" if action == "mark" else "withdrawn": count}), code=303)

    @blueprint.post("/run")
    @requires("run")
    def run_job():
        require_accounts()
        try:
            client = client_label(_canonical_client(
                config, _text(request.form, "client", required=True)))
        except ConfigurationError:
            abort(400)
        action = _text(request.form, "action", required=True)
        if action not in {"web-detect", "web-plan"}:
            abort(400)
        try:
            path, _ = paths(config, client)
            document, _ = read_allowlist(path, client)
            if not document["assets"]:
                raise ConfigurationError("Save an attested web asset before running detection")
            if action == "web-detect":
                confirm_client_name(config, document["client"])
            argv = build_command(config, action, client=document["client"])
            job = manager().submit(action, started_by=g.user.username, argv=argv)
        except (RunInProgress, JobQueueFull) as exc:
            return render(client, page="detection", error=str(exc), status=409)
        except (CVEBeaconError, ValueError, OSError) as exc:
            return render(client, page="detection", error=str(exc) if isinstance(exc, ConfigurationError)
                          else "The web detection job could not be started", status=400)
        return redirect(url_for("operations.job_detail", job_id=job.id), code=303)

    register_import(blueprint, config, lambda client, **kwargs: render_sites(client, **kwargs))
    return blueprint
