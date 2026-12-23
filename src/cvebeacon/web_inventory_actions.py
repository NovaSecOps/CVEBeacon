"""Pure helpers that turn saved web detections into inventory status and inventory rows."""

from __future__ import annotations

from dataclasses import asdict
import hashlib
import json
import re
import unicodedata

from packageurl import PackageURL

from .errors import InventoryValidationError
from .identity import normalize_asset, purl_string
from .managed_inventory import encode_records, read_inventory
from .models import Asset
from .web_inventory import web_product_key

# A row added by hand never reuses the ID of the row a web snapshot would create for the
# same product. If web snapshots are switched on later, both rows can coexist in one scan
# instead of stopping it with an asset ID collision.
MANUAL_SUFFIX = "-m"
GENERIC_VENDORS = frozenset({"banner", "file-name"})
# Match the detector's display-only labels, such as GA4, which are not versions.
DISPLAY_LABEL = re.compile(r"[A-Za-z][A-Za-z0-9]{0,15}")
MAX_PICKS = 2000
MAX_VERSION = 100
STATUS_ORDER = {"monitored": 0, "ready": 1, "review": 2, "service": 3}
STATUS_LABELS = {"monitored": "Monitored", "ready": "Ready to add", "review": "Needs review",
                 "service": "Third-party service"}
STATUS_BADGES = {"monitored": "success", "ready": "info", "review": "warning", "service": "neutral"}
# Hosted services, analytics and CDNs run elsewhere: there is no installed version to confirm.
SERVICE_CATEGORIES = frozenset({"hosted-platform", "analytics", "edge"})
ID_IN_USE = "An inventory entry already uses this asset ID."
SERVICE_REASON = "A third-party service has no installed version to scan."


class RowRefused(ValueError):
    """A product cannot become an inventory row; the message is safe to show."""


def detected_versions(item):
    return [version.strip() for version in item.get("versions", []) if version.strip()]


def release_versions(item):
    return [v for v in detected_versions(item) if not DISPLAY_LABEL.fullmatch(v)]


def preferred_version(versions):
    """The most specific version when every other one is a prefix of it, else None."""
    if not versions:
        return ""
    ordered = sorted(versions, key=lambda value: (value.count("."), len(value), value))
    longest = ordered[-1]
    for value in ordered[:-1]:
        if longest != value and not longest.startswith(value + ".") and not longest.startswith(value + "-"):
            return None
    return longest


def _implied_only(item):
    return bool(item.get("implied_by")) and set(item.get("evidence_types", [])) <= {"implied"}


def ready_version(item):
    """The version a ready product is added with, or None when the product needs review.

    Only a product whose detection produced an inventory row is ready. Labels such as
    "GA4", conflicting versions and low-confidence generic results need a person to
    confirm the version first.
    """
    if _implied_only(item) or not item.get("in_inventory"):
        return None
    return preferred_version(release_versions(item)) or None


def _package_purl(item, version):
    package = item.get("package")
    if item.get("ecosystem") != "npm" or not isinstance(package, str) or not package or not version:
        return ""
    namespace, _, name = package.rpartition("/")
    return purl_string(PackageURL(type="npm", namespace=namespace or None, name=name, version=version))


def _identity_keys(item):
    keys = set()
    vendor = str(item.get("vendor", "")).casefold()
    names = {str(item.get(field, "")).casefold() for field in ("product", "package")} - {""}
    cpe = item.get("cpe") if isinstance(item.get("cpe"), str) else ""
    for version in detected_versions(item):
        keys.update(("vpv", vendor, name, version) for name in names)
        if cpe:
            keys.add(("cpe", cpe, version))
        try:
            purl = _package_purl(item, version)
        except ValueError:
            purl = ""
        if purl:
            keys.add(("purl", purl))
    return keys


def _row_keys(asset):
    keys = set()
    if asset.purl:
        keys.add(("purl", asset.purl))
    if asset.cpe:
        keys.add(("cpe", asset.cpe, asset.version))
    if asset.vendor and asset.product and asset.version:
        keys.add(("vpv", asset.vendor.casefold(), asset.product.casefold(), asset.version))
    return keys


class ManagedIndex:
    """Find which rows of a client's managed inventory already cover a detected product."""

    def __init__(self, assets=()):
        self.ids = {}
        self.keys = {}
        for asset in assets:
            self.ids.setdefault(asset.asset_id.casefold(), asset.asset_id)
            for key in _row_keys(asset):
                self.keys.setdefault(key, []).append(asset.asset_id)

    def covering(self, item):
        found = []
        if asset_id := item.get("asset_id"):
            manual = self.ids.get((asset_id + MANUAL_SUFFIX).casefold())
            if manual:
                found.append(manual)
        for key in _identity_keys(item):
            found.extend(self.keys.get(key, ()))
        return found


def classify(item, *, snapshots_on, snapshot_ids, managed):
    """Return (status, asset IDs whose scans cover the product)."""
    covered = []
    if snapshots_on and item.get("asset_id") in snapshot_ids:
        covered.append(item["asset_id"])
    covered.extend(managed.covering(item))
    covered = list(dict.fromkeys(covered))
    return ("monitored" if covered else unmonitored_status(item)), covered


def unmonitored_status(item):
    if ready_version(item) is not None:
        return "ready"
    return "service" if is_service(item) else "review"


def is_service(item):
    """A third-party service with no package or CPE identity, such as an analytics tag."""
    return (item.get("category") in SERVICE_CATEGORIES and not item.get("package")
            and not item.get("cpe"))


def best_status(statuses):
    return min(statuses, key=STATUS_ORDER.__getitem__, default="review")


def typed_version(text):
    value = text.strip() if isinstance(text, str) else ""
    if not value:
        raise RowRefused("Enter a version for this product.")
    if len(value) > MAX_VERSION:
        raise RowRefused("Enter a version of at most 100 characters.")
    if any(unicodedata.category(char) in {"Cc", "Cs"} for char in value):
        raise RowRefused("The version contains an unsupported character.")
    return value


def build_row(item, client, version):
    """Build one validated inventory row from a saved detection, never from form data."""
    try:
        purl = _package_purl(item, version)
        cpe = item.get("cpe") if isinstance(item.get("cpe"), str) and not purl else ""
        asset = normalize_asset(Asset(
            asset_id=str(item["asset_id"]) + MANUAL_SUFFIX,
            # A generic banner or file-name result names no vendor; the product stands in.
            vendor=str(item.get("product", "") if item.get("vendor") in GENERIC_VENDORS
                       else item.get("vendor", "")),
            product=item.get("package") if purl else str(item.get("product", "")),
            version=version,
            category=str(item.get("category", "")),
            system_id=str(item.get("hostname", "")),
            ecosystem="npm" if purl else "",
            purl=purl,
            cpe=cpe or "",
            client=client,
        ))
        read_inventory(encode_records([asset]), client=client)
    except (ValueError, InventoryValidationError, KeyError):
        if not version:
            raise RowRefused("Enter a version for this product.") from None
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


def plan_rows(products, picks, versions, client, *, everything=False):
    """Return (rows, skipped, unknown) from the freshly matched saved products.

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
    seen = set()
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
            version = ready_version(item) if status == "ready" else typed_version(versions.get(asset_id, ""))
            key = product_key(item), version
            if key not in seen:
                rows.append((item, build_row(item, client, version)))
                seen.add(key)
        except RowRefused as exc:
            skipped.append((label, str(exc)))
    return rows, skipped, unknown


def digest(assets):
    data = json.dumps([asdict(asset) for asset in assets], sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(data.encode("utf-8")).hexdigest()
