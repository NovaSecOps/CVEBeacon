"""Pure helpers that turn saved web detections into inventory status and inventory rows."""

from __future__ import annotations

from dataclasses import asdict
import hashlib
import json

from .applicability import known_version
from .errors import ConfigurationError, InventoryValidationError
from .identity import normalize_asset
from .inventory import normalize_version
from .managed_inventory import encode_records, normalized_client, read_inventory
from .models import Asset
from .web_assets import client_key
from .web_inventory import (GENERIC_VENDORS, MANUAL_SUFFIX, assignable_versions, inventory_vendor, npm_purl,
                            ready_version, web_decision, web_product_key)

MAX_PICKS = 2000
MAX_VERSION = 100
STATUS_ORDER = {"monitored": 0, "ready": 1, "review": 2, "service": 3}
STATUS_LABELS = {"monitored": "Monitored", "ready": "Ready to add", "review": "Needs review",
                 "service": "Third-party service"}
STATUS_BADGES = {"monitored": "success", "ready": "info", "review": "warning", "service": "neutral"}
ID_IN_USE = "An inventory entry already uses this asset ID."
SERVICE_REASON = "A third-party service has no installed version to scan."


class RowRefused(ValueError):
    """A product cannot become an inventory row; the message is safe to show."""


def shown_versions(item, decision=None):
    """Compare assignable observations, falling back to an exact embedded version."""
    versions = assignable_versions(v.strip() for v in item.get("versions", ()))
    if not versions and (version := (decision or web_decision(item)).version):
        return [version]
    return versions


def snapshot_index(client, rows, manifest):
    """Index only verified snapshot rows whose owner is the observed web client."""
    source = manifest["source_id"]
    try:
        owner = normalized_client(client)
    except ConfigurationError:
        return {}
    if (owner != client or source.startswith("web-")) and source != "web-" + client_key(client):
        return {}
    return {row.asset_id: row for row in rows if row.client.casefold() == owner.casefold()}


def best_status(statuses):
    return min(statuses, key=STATUS_ORDER.__getitem__, default="review")


def typed_version(text):
    try:
        value = normalize_version(text)
    except ValueError:
        raise RowRefused("The version contains an unsupported character.") from None
    if not known_version(value):
        raise RowRefused("Enter a version for this product.")
    if len(value) > MAX_VERSION:
        raise RowRefused("Enter a version of at most 100 characters.")
    return value


def can_add_without_version(item):
    """Only direct product evidence with no disclosed or embedded version qualifies."""
    return bool(item.get("hostname", "").strip() and not any(v.strip() for v in item.get("versions", ()))
                and web_decision(item).version == "")


def build_row(item, client, version):
    """Build one validated inventory row from a saved detection, never from form data."""
    if not version and (version != "" or not can_add_without_version(item)):
        raise RowRefused("Enter a version for this product.")
    try:
        if item.get("cpe") and item.get("package"):
            raise ValueError
        purl = npm_purl(item["package"], version) if item.get("ecosystem") == "npm" else ""
        cpe = item.get("cpe") if isinstance(item.get("cpe"), str) and not purl else ""
        asset = normalize_asset(Asset(
            asset_id=str(item["asset_id"]) + MANUAL_SUFFIX,
            vendor=inventory_vendor(item),
            product=item.get("package") if purl else str(item.get("product", "")),
            version=version,
            category=str(item.get("category", "")),
            system_id=str(item.get("hostname", "")),
            ecosystem="npm" if purl else "",
            purl=purl,
            cpe=cpe or "",
            client=client,
        ))
        validated, = read_inventory(encode_records([asset]), client=client)
        if not validated.system_id or validated.system_id != asset.system_id:
            raise ValueError
    except (ValueError, InventoryValidationError, KeyError):
        raise RowRefused("These details cannot be saved as an inventory row.") from None
    return asset


def product_key(item):
    """The same product on different start pages shares a site and identity."""
    vendor, product = item.get("vendor", ""), item.get("product") or item.get("name", "")
    identity = web_product_key(product if vendor in GENERIC_VENDORS else vendor, product,
                               cpe=item.get("cpe", ""), ecosystem=item.get("ecosystem", ""),
                               package=item.get("package", ""))
    return item.get("hostname", "").casefold(), identity


def ready_count(items):
    return len({(product_key(item), ready_version(item)) for item in items if item["status"] == "ready"})


def plan_rows(products, picks, versions, client, *, coverage, everything=False, without_version=()):
    """Decide what to add. Returns (rows, skipped, unknown) from the saved products only.

    ``picks`` are asset IDs and ``versions`` maps an asset ID to the text typed for it.
    Each row is a (product, asset) pair; each skipped entry is (label, reason).
    """
    by_id = {}
    for item in products:
        if item.get("asset_id"):
            by_id.setdefault(item["asset_id"], item)
    wanted = ([asset_id for asset_id, item in by_id.items() if item["status"] == "ready"]
              if everything else list(dict.fromkeys(picks)))
    rows, skipped, unknown = [], [], 0
    for asset_id in wanted:
        item = by_id.get(asset_id)
        if item is None:
            unknown += 1
            continue
        name = item.get("name") or f"{item.get('vendor', '')}/{item.get('product', '')}"
        label = f"{name} on {item.get('hostname') or 'a site not recorded'}"
        status = item["status"]
        if status == "monitored":
            skipped.append((label, "Already monitored."))
            continue
        if item["inventory_versions"] or item["id_in_use"]:
            skipped.append((label, ID_IN_USE if item["id_in_use"] else "Check the existing inventory version."))
            continue
        if status == "service":
            skipped.append((label, SERVICE_REASON))
            continue
        try:
            typed = versions.get(asset_id, "")
            if asset_id in without_version:
                if typed.strip() or status != "review":
                    raise RowRefused("Choose either a version or Add without a version.")
                version = ""
            else:
                version = ready_version(item) if status == "ready" else typed_version(typed)
            asset = build_row(item, client, version)
            if coverage.reserve(item, asset):
                raise RowRefused("This version is already in inventory or selected for this site.")
            rows.append((item, asset))
        except RowRefused as exc:
            skipped.append((label, str(exc)))
    return rows, skipped, unknown


def digest(assets):
    data = json.dumps([asdict(asset) for asset in assets], sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(data.encode("utf-8")).hexdigest()
