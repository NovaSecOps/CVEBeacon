"""Read saved web inventory using the public exchange contract and core validator."""

from __future__ import annotations

from dataclasses import dataclass, replace
from datetime import datetime, timezone
import hashlib
import json
import logging
import os
from pathlib import Path
import re

from packageurl import PackageURL

from .applicability import known_version
from .config import CANONICAL_FIELDS, OPTIONAL_FIELDS
from .errors import CVEBeaconError, InventoryValidationError, ValidationIssue
from .identity import identity_conflict, normalize_asset, parse_purl, purl_string, validate_client_name
from .inventory import MAX_CONTRACT_ROWS, MAX_CONTRACT_TEXT, normalize_version, validate_records
from .models import Asset
from .private_storage import private_directory, private_file
from .sources.nvd import split_cpe23

LOG = logging.getLogger("cvebeacon")
MAX_BYTES = 32 * 1024 * 1024
_CONTRACT_FIELDS = frozenset(CANONICAL_FIELDS + OPTIONAL_FIELDS)
_SURROGATE = re.compile(r"[\ud800-\udfff]")
MANIFEST_KEYS = {"contract", "collector", "collector_version", "source_id", "generated_at",
                 "observed_at", "sha256", "record_count", "status", "omissions"}
WEB_ASSET_ID = re.compile(r"web-[0-9a-f]{32}")
WEB_SYNC_SCHEMA = 2
UNSAFE_ID_TEXT = re.compile(r"[\x00-\x1f\x7f\ud800-\udfff]")
# A row added by hand never reuses the ID of the row a web snapshot would create for the
# same product. If web snapshots are switched on later, both rows can coexist in one scan
# instead of stopping it with an asset ID collision.
MANUAL_SUFFIX = "-m"
GENERIC_VENDORS = frozenset({"banner", "file-name"})
SERVICE_CATEGORIES = frozenset({"hosted-platform", "analytics", "edge"})
_DISPLAY_LABEL = re.compile(r"[A-Za-z][A-Za-z0-9]{0,15}")


def web_system_id(client, hostname):
    return "web-" + hashlib.sha256(f"{client}\0{hostname}".encode("utf-8")).hexdigest()[:16]


def preferred_version(versions):
    """Prefer a more specific version only when every other value is its prefix."""
    if len(versions) < 2:
        return versions[0] if versions else ""
    longest = max(versions, key=lambda value: (value.count("."), len(value), value))
    if all(v == longest or longest.startswith((v + ".", v + "-")) for v in versions):
        return longest
    return None


@dataclass(frozen=True, slots=True)
class WebDecision:
    # None means the evidence cannot identify an inventory version, even a blank.
    version: str | None
    conflict: bool = False
    service: bool = False


def assignable_versions(versions):
    return [v for v in versions if known_version(v) and not _DISPLAY_LABEL.fullmatch(v)]


def inferred_only(item):
    kinds = set(item.get("evidence_types", ()))
    return kinds == {"implied"} or (not kinds and bool(item.get("implied_by")))


def web_decision(item):
    """Interpret one detection independently of whether its row was published."""
    if inferred_only(item):
        return WebDecision(None)
    try:
        versions = [normalize_version(v) for v in item.get("versions", ())]
    except ValueError:
        return WebDecision(None)
    if any(v and not known_version(v) for v in versions):
        return WebDecision(None)
    version = preferred_version(assignable_versions(versions))
    if item.get("vendor") in GENERIC_VENDORS:
        return WebDecision(None, conflict=version is None)
    if cpe := item.get("cpe"):
        fields = web_cpe_fields(cpe)
        if not fields or item.get("package"):
            return WebDecision(None)
        if fields[3] not in {"*", "-"}:
            if not known_version(fields[3]) or version not in ("", fields[3]):
                return WebDecision(None, conflict=True)
            version = fields[3]
    if version:
        return WebDecision(version)
    service = (item.get("category") in SERVICE_CATEGORIES and not item.get("package")
               and not item.get("cpe"))
    direct = set(item.get("evidence_types", ())) - {"implied", "url"}
    return WebDecision("" if direct and not service else None, version is None, service)


def web_asset_id(client, scheme, hostname, port, path, vendor="", product=""):
    """Derive the stable ID of a web observation or one of its products."""
    value = "\0".join((client, scheme, hostname, str(port), path, vendor, product)).encode("utf-8")
    return "web-" + hashlib.sha256(value).hexdigest()[:32]


def valid_sync_identity(inputs):
    """Validate the two bounded hash inputs serialized by the web detector."""
    if (not isinstance(inputs, list) or len(inputs) != 2
            or any(not isinstance(part, str) or len(part) > 8192 for part in inputs)):
        return False
    vendor, product = inputs
    if "\0" not in vendor:
        return bool(vendor and not any(UNSAFE_ID_TEXT.search(part) for part in inputs))
    if product:
        return False
    # Scoped CPEs and disambiguated products use the detector's NUL-delimited
    # identity key as the first input and an empty second input.
    parts = vendor.split("\0")
    length = len(parts)
    if length not in (2, 3, 11) or any(not part or UNSAFE_ID_TEXT.search(part) for part in parts):
        return False
    if length == 2:
        return parts[0] in {"npm", "name"}
    return parts[0] == "product" and (length == 3 or parts[3] in {"a", "o", "h"})


def valid_npm_name(value: str) -> bool:
    if len(value) > 214:
        return False
    if value.startswith("@"):
        parts = value[1:].split("/", 1)
        return (len(parts) == 2 and bool(parts[0]) and bool(parts[1])
                and re.fullmatch(r"[a-z0-9][a-z0-9._~-]{0,213}", parts[0]) is not None
                and re.fullmatch(r"[a-z0-9][a-z0-9._~-]{0,213}", parts[1]) is not None)
    return re.fullmatch(r"[a-z0-9][a-z0-9._~-]*", value) is not None


REVIEWED_ALIASES = {
    # Each value is the preferred vendor/product, including for emitted CPEs.
    # Prefer established built-in CPEs, then reviewed published CPEs where the
    # built-in has none (for example f5/nginx). Name-only matches add no CPE.
    ("apache_http_server", "apache_http_server"): ("apache", "http_server"),
    ("apache-http-server", "apache-http-server"): ("apache", "http_server"),
    ("microsoft", "iis"): ("microsoft", "internet_information_services"),
    ("microsoft_iis", "internet_information_services"): ("microsoft", "internet_information_services"),
    ("nginx", "nginx"): ("f5", "nginx"),
    ("nginxinc", "nginx"): ("f5", "nginx"),
    ("apache_tomcat", "apache_tomcat"): ("apache", "tomcat"),
    ("eclipse_jetty", "jetty"): ("eclipse", "jetty"),
    ("oracle", "weblogic"): ("oracle", "weblogic_server"),
    ("ibm", "websphere"): ("ibm", "websphere_application_server"),
    ("websphere", "websphere"): ("ibm", "websphere_application_server"),
    ("php_language", "php"): ("php", "php"),
    ("microsoft", "asp_net"): ("microsoft", "asp.net"),
    ("microsoft_asp_net", "asp_net"): ("microsoft", "asp.net"),
    ("ruby_on_rails", "rails"): ("rubyonrails", "rails"),
    ("symfony", "symfony"): ("sensiolabs", "symfony"),
    ("wordpress", "wordpress_cms"): ("wordpress", "wordpress"),
    ("drupal", "drupal_cms"): ("drupal", "drupal"),
    ("joomla", "joomla"): ("joomla", "joomla!"),
    ("joomla", "joomla_cms"): ("joomla", "joomla!"),
    ("adobe", "magento"): ("magento", "magento"),
    ("adobe", "magento_commerce"): ("magento", "magento"),
    ("prestashop", "prestashop_ecommerce"): ("prestashop", "prestashop"),
    ("typo3_cms", "typo3"): ("typo3", "typo3"),
    ("microsoft", "sharepoint"): ("microsoft", "sharepoint_server"),
    ("umbraco_cms", "umbraco"): ("umbraco", "umbraco"),
    ("sitecore", "sitecore"): ("sitecore", "sitecore_experience_platform"),
    ("sitecore_experience_platform", "sitecore_experience_platform"): ("sitecore", "sitecore_experience_platform"),
    ("elasticsearch", "kibana"): ("elastic", "kibana"),
    ("paypal", "paypal-sdk"): ("paypal", "paypal"),
    ("recaptcha", "recaptcha"): ("google", "recaptcha"),
    ("microsoft_clarity", "microsoft_clarity"): ("microsoft", "clarity"),
}


def web_cpe_fields(cpe: str, *, keep_escapes: bool = False) -> tuple[str, ...]:
    fields = split_cpe23(cpe, keep_escapes=keep_escapes)
    if (len(fields) == 11 and fields[0] in {"a", "o", "h"}
            and all(fields) and all(field not in {"*", "-"} for field in fields[1:3])):
        return fields
    return ()


def web_cpe_scope(fields: tuple[str, ...]) -> tuple[str, ...]:
    # The unqualified application identity also matches a reviewed detection
    # with no CPE. Keep the scope of OS, hardware and qualified CPEs explicit.
    if not fields or (fields[0] == "a" and all(field == "*" for field in fields[4:])):
        return ()
    return fields[0], *(field.casefold() for field in fields[4:])


def web_product_key(vendor: str, product: str, *, cpe: str = "", ecosystem: str = "",
                    package: str = "", name: str = "", name_only: bool = False) -> tuple[str, ...]:
    """Return the strongest reviewed identity available for a detection."""
    if (ecosystem == "npm" and isinstance(package, str)
            and valid_npm_name(package)):
        return "npm", package
    fields = web_cpe_fields(cpe)
    if fields:
        pair = (fields[1].casefold(), fields[2].casefold())
        if fields[0] == "a":
            pair = REVIEWED_ALIASES.get(pair, pair)
        return "product", *pair, *web_cpe_scope(web_cpe_fields(cpe, keep_escapes=True))
    pair = (vendor.casefold(), product.casefold())
    if name_only and name and pair not in REVIEWED_ALIASES:
        return "name", name.casefold()
    return "product", *REVIEWED_ALIASES.get(pair, pair)


def ready_version(item, decision=None):
    # Older reviews have no publication flag. Exact evidence remains addable.
    if item.get("inventory", True) is True:
        return (decision or web_decision(item)).version or None
    return None


def npm_purl(package, version):
    namespace, _, name = package.rpartition("/")
    return purl_string(PackageURL(type="npm", namespace=namespace or None, name=name, version=version))


def _identity(vendor, product, version, cpe="", ecosystem="", package=""):
    if ecosystem or package:
        if ecosystem != "npm" or cpe or not valid_npm_name(package):
            return None
        return npm_purl(package, "")
    if cpe:
        key = web_product_key(vendor, product, cpe=cpe)
        # Only exact versions can bridge plain names and application CPEs.
        return key if version else ("cpe", *key)
    if vendor and product:
        return web_product_key(vendor, product)
    return None


def inventory_vendor(item):
    vendor = item.get("vendor", "")
    return item.get("product", "") if vendor in GENERIC_VENDORS else vendor


def observation_key(item, version):
    if version is None:
        return None
    identity = _identity(inventory_vendor(item), item.get("product", ""), version,
                         item.get("cpe", ""), item.get("ecosystem", ""), item.get("package", ""))
    return (identity, version) if identity else None


def technology_key(item):
    """Group endpoints of a technology while keeping package and CPE identities distinct."""
    return (item.get("vendor", "").casefold(), (item.get("product") or item.get("name", "")).casefold(),
            item.get("ecosystem", ""), item.get("package", ""), item.get("cpe", ""))


def row_key(asset):
    """Use the validator's effective version, including a version outside a PURL."""
    if asset.commit or identity_conflict(asset):
        return None
    if asset.purl:
        parsed = parse_purl(asset.purl)
        if parsed.version and asset.version and parsed.version != asset.version:
            return None
        return purl_string(parsed._replace(version=None)), asset.version or parsed.version or ""
    if asset.cpe:
        fields = web_cpe_fields(asset.cpe)
        if not fields or (asset.version and fields[3] not in {"*", "-", asset.version}):
            return None
        if not asset.version and fields[3] not in {"*", "-"}:
            asset = normalize_asset(asset)
    identity = _identity(asset.vendor, asset.product, asset.version, asset.cpe, asset.ecosystem,
                         asset.product if asset.ecosystem else "")
    return (identity, asset.version) if identity else None


def matches_target(expected, stored, *, check_owner=True):
    """Compare a saved observation or finding with its validated inventory row."""
    try:
        if (expected is None or stored["asset_id"] != expected.asset_id
                or stored.get("system_id", "") != expected.system_id
                or (check_owner and stored.get("client", "").strip().casefold() != expected.client.strip().casefold())):
            return False
        asset = Asset(**stored)
        if asset.target_key == expected.target_key:
            return True
        if asset.purl or asset.cpe:
            asset = normalize_asset(asset)
        if asset.purl or expected.purl or asset.ecosystem or expected.ecosystem:
            key = row_key(expected)
            return key is not None and asset.repository == expected.repository and row_key(asset) == key
        return asset.target_key == expected.target_key
    except (AttributeError, KeyError, TypeError, ValueError):
        return False


def unknown_release(asset):
    """Validated inventory already includes any embedded CPE or package version."""
    return not asset.commit and not known_version(asset.version)


def web_associated(item, asset):
    """An update may change the version, never the site or product."""
    key = row_key(asset)
    return bool(key and asset.system_id == item.get("hostname")
                and key == observation_key(item, key[1]))


def shown_versions(item, decision=None):
    """Compare assignable observations, falling back to an exact embedded version."""
    versions = assignable_versions(v.strip() for v in item.get("versions", ()))
    if not versions and (version := (decision or web_decision(item)).version):
        return [version]
    return versions


def product_key(item):
    """The same product on different start pages shares a site and identity."""
    vendor, product = item.get("vendor", ""), item.get("product") or item.get("name", "")
    identity = web_product_key(product if vendor in GENERIC_VENDORS else vendor, product,
                               cpe=item.get("cpe", ""), ecosystem=item.get("ecosystem", ""),
                               package=item.get("package", ""))
    return item.get("hostname", "").casefold(), identity


def matches_version(version, detected):
    return not detected or any(version == v or version.startswith((v + ".", v + "-")) for v in detected)


def plain_keys(item, version):
    """Also reserve the package spelling when the display name is different."""
    if item.get("package") and version:
        names = item.get("product", ""), item["package"]
        yield from dict.fromkeys((web_product_key(item.get("vendor", ""), name), version) for name in names)


class WebCoverage:
    """One client's rows, indexed by site, strongest identity and effective version."""

    def __init__(self, client, assets=(), snapshots=None, *, products=(), require_same_site=False):
        self.require_same_site = require_same_site
        self.ids = set()
        self.keys = {}
        self.rows = {}
        self.reserved = {}
        self.package_names = {}
        self.releases = {}
        owner = client.strip().casefold()
        for asset in assets:
            if asset.client.strip().casefold() == owner:
                self.ids.add(asset.asset_id.casefold())
                self._index(asset.system_id.casefold(), asset)
        for item in products:
            self.releases.setdefault(product_key(item), set()).update(shown_versions(item))
            if snapshots and (row := snapshots.get(item.get("asset_id"))):
                host = item.get("hostname", "")
                if (host and row.asset_id.casefold() not in self.ids and row.asset_id not in self.rows
                        and row.system_id.casefold() in (host.casefold(), web_system_id(client, host))):
                    self._index(host.casefold(), row)

    def _index(self, site, asset):
        key = row_key(asset)
        if not key:
            return
        self.rows[asset.asset_id] = asset
        if asset.cpe:
            self.keys.setdefault((site, ("cpe", *web_product_key("", "", cpe=asset.cpe))), []).append(asset)
            if not asset.vendor or not asset.product:
                return
            identity = web_product_key(asset.vendor, asset.product)
        else:
            identity = key[0]
        self.keys.setdefault((site, identity), []).append(asset)

    def _at_site(self, site, key):
        if site:
            yield from self.keys.get((site, key), ())
        if not self.require_same_site:
            yield from self.keys.get(("", key), ())

    def _candidates(self, item, site):
        if item.get("package"):
            yield from self._at_site(site, npm_purl(item["package"], ""))
        if cpe := item.get("cpe"):
            yield from self._at_site(site, ("cpe", *web_product_key("", "", cpe=cpe)))
        identity = web_product_key(inventory_vendor(item), item.get("product", ""))
        for asset in self._at_site(site, identity):
            if not (cpe and asset.cpe):
                yield asset

    def covering(self, item, decision):
        key = product_key(item)
        seen = self.releases.get(key, ())
        item["shown_versions"] = shown_versions(item, decision)
        versions = item["releases"] = item["shown_versions"] or sorted(seen)
        covered, pending = [], set()
        for asset in self._candidates(item, key[0]):
            if self.require_same_site:
                # Displacing a monitored row requires proof of the exact scan target.
                if row_key(asset) == observation_key(item, decision.version):
                    covered.append(asset.asset_id)
            elif matches_version(asset.version, versions):
                covered.append(asset.asset_id)
            elif asset.version and not matches_version(asset.version, seen or versions):
                pending.add(asset.version)
        item["inventory_versions"] = [] if covered else sorted(pending)
        return covered

    def occupied(self, item):
        return (item.get("asset_id", "") + MANUAL_SUFFIX).casefold() in self.ids

    def plain_match(self, item, version):
        site = item.get("hostname", "").casefold()
        for key in plain_keys(item, version):
            for asset in self._at_site(site, key[0]):
                if not asset.cpe and asset.version == version and asset.asset_id.casefold() in self.ids:
                    return asset.asset_id
            selected = self.reserved.get((site, key))
            if selected and not selected.cpe:
                return selected.asset_id
        return None

    def reserve(self, item, asset, moving=()):
        """Return the conflicting ID, or reserve this site, identity and version."""
        site, key = asset.system_id.casefold(), row_key(asset)
        if existing := self.plain_match(item, asset.version):
            return existing
        for existing in self._candidates(item, site):
            if (existing.asset_id.casefold() in self.ids and existing.asset_id not in moving
                    and matches_version(existing.version, [asset.version])):
                return existing.asset_id
        if (site, key) in self.reserved:
            return self.reserved[site, key].asset_id
        if not asset.cpe and (site, key) in self.package_names:
            return self.package_names[site, key]
        self.reserved[site, key] = asset
        self.ids.add(asset.asset_id.casefold())
        for alias in plain_keys(item, asset.version):
            self.package_names[site, alias] = asset.asset_id
        return None

    def classify(self, item, decision=None):
        decision = decision or web_decision(item)
        item["id_in_use"] = self.occupied(item)
        item["plain_match"] = None
        covered = self.covering(item, decision)
        if covered:
            return "monitored", covered
        if item["inventory_versions"] or item["id_in_use"] or not item.get("asset_id"):
            return "review", []
        if ready_version(item, decision):
            item["ready_key"] = product_key(item), decision.version
            item["plain_match"] = self.plain_match(item, decision.version)
            return ("review" if item["plain_match"] else "ready"), []
        return ("service" if decision.service else "review"), []


def sync_identity_matches(inputs, item):
    """Bind the serialized ID inputs to the product identity in the review."""
    if not valid_sync_identity(inputs):
        return False
    vendor, product = item["vendor"], item["product"]
    scoped = "\0" in inputs[0]
    key = web_product_key(vendor, product, cpe=item.get("cpe", ""),
                          ecosystem=item.get("ecosystem", ""), package=item.get("package", ""),
                          name=item.get("name", ""), name_only=inputs[0].startswith("name\0"))
    if scoped:
        return inputs == ["\0".join(key), ""]
    # Scoped CPEs always have a separate ID, even if the unscoped ID is unused.
    return len(key) != 11 and inputs == [vendor, product]


def read_bytes(path: Path, limit: int = MAX_BYTES, *, linked_to: Path | None = None) -> bytes:
    descriptor = private_file(path, readonly=True, share_delete=True, linked_to=linked_to)
    with os.fdopen(descriptor, "rb") as handle:
        if os.fstat(handle.fileno()).st_size > limit:
            raise ValueError("file exceeds size limit")
        data = handle.read(limit + 1)
    if len(data) > limit:
        raise ValueError("file exceeds size limit")
    return data


def _unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON key")
        result[key] = value
    return result


def decode_json(data: bytes, *, max_items: int | None = None):
    # Bound depth before entering the recursive decoder, including when a caller
    # has raised the process recursion limit. Delimiters in strings do not count.
    depth, items, quoted, escaped = 0, 0, False, False
    for byte in data:
        if quoted:
            if escaped:
                escaped = False
            elif byte == 92:
                escaped = True
            elif byte == 34:
                quoted = False
        elif byte == 34:
            quoted = True
        elif byte in (44, 91, 123):
            if max_items is not None:
                items += 1
                if items > max_items:
                    raise ValueError("JSON has too many items")
            if byte != 44:
                depth += 1
                if depth > 64:
                    raise ValueError("JSON nesting exceeds 64 levels")
        elif byte in (93, 125):
            depth -= 1
    def invalid(_):
        raise ValueError("invalid JSON number")
    try:
        return json.loads(data.decode("utf-8-sig"), object_pairs_hook=_unique, parse_constant=invalid)
    except (UnicodeError, RecursionError) as exc:
        raise ValueError("invalid JSON") from exc


def _label(value):
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}", value):
        raise ValueError("invalid manifest label")


def _timestamp(value):
    if not isinstance(value, str):
        raise ValueError("invalid timestamp")
    stamp = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if stamp.tzinfo is None or stamp.utcoffset().total_seconds() != 0:
        raise ValueError("timestamp must be UTC")
    return stamp


def _check_manifest(data, manifest):
    if (not isinstance(manifest, dict) or set(manifest) != MANIFEST_KEYS
            or manifest["contract"] != "cvebeacon.inventory.v1"):
        raise ValueError("invalid snapshot manifest")
    for field in ("collector", "collector_version", "source_id"):
        _label(manifest[field])
    if manifest["sha256"] != hashlib.sha256(data).hexdigest():
        raise ValueError("snapshot hash does not match manifest")
    if manifest["status"] not in ("success", "partial"):
        raise ValueError("snapshot collection did not succeed")
    omissions = manifest["omissions"]
    if not isinstance(omissions, list) or len(omissions) > 100000:
        raise ValueError("invalid omissions")
    for value in omissions:
        _label(value)
    if bool(omissions) != (manifest["status"] == "partial"):
        raise ValueError("status contradicts omissions")
    generated, observed = (_timestamp(manifest[key]) for key in ("generated_at", "observed_at"))
    if observed > generated or generated > datetime.now(timezone.utc):
        raise ValueError("invalid future timestamp")
    if type(manifest["record_count"]) is not int:
        raise ValueError("invalid snapshot record count")


def configured_snapshot_partial(path: Path, data: bytes, count: int) -> bool:
    """Check a configured JSON inventory against its optional exchange manifest."""
    sidecar = path.with_name(path.name + ".manifest.json")
    try:
        try:
            descriptor = private_file(sidecar, readonly=True, owner_only=False)
        except FileNotFoundError:
            return False
        with os.fdopen(descriptor, "rb") as stream:
            raw = stream.read(65537)
        if len(raw) > 65536:
            raise ValueError("manifest exceeds size limit")
        manifest = decode_json(raw)
        if (isinstance(manifest, dict) and "omissions" not in manifest and manifest.get("status") != "partial"
                and not str(manifest.get("contract", "")).startswith("cvebeacon.inventory.")):
            return False  # A different tool can use the same sidecar name.
        _check_manifest(data, manifest)
        if manifest["record_count"] != count:
            raise ValueError("snapshot record count mismatch")
        return manifest["status"] == "partial"
    except (OSError, ValueError, CVEBeaconError) as exc:
        raise InventoryValidationError([ValidationIssue(
            "Cannot verify the inventory manifest. Publish the snapshot and its manifest together."
        )]) from exc


def read_web_snapshot(path: Path, *, preserve_client=False):
    data = read_bytes(path)
    manifest = decode_json(read_bytes(Path(str(path) + ".manifest.json"), 65536))
    _check_manifest(data, manifest)
    if manifest["collector"] != "web-detect":
        raise ValueError("invalid web snapshot manifest")
    assets = read_contract(data, preserve_client=preserve_client)
    if manifest["record_count"] != len(assets):
        raise ValueError("snapshot record count mismatch")
    return assets, manifest


def valid_web_text(value, limit):
    return (isinstance(value, str) and len(value) <= limit
            and (value.isascii() or not _SURROGATE.search(value)))


def read_contract(data: bytes, *, preserve_client=False):
    """Validate the canonical record list used by the inventory exchange contract."""
    rows = decode_json(data)
    if not isinstance(rows, list) or not 0 < len(rows) <= MAX_CONTRACT_ROWS:
        raise ValueError("snapshot must contain 1–100000 records")
    for row in rows:
        if (not isinstance(row, dict) or not _CONTRACT_FIELDS.issuperset(row)
                or not all(valid_web_text(value, MAX_CONTRACT_TEXT) for value in row.values())):
            raise ValueError("invalid snapshot row")
    assets = validate_records(rows)
    if len(assets) != len(rows) or any(identity_conflict(asset) for asset in assets):
        raise ValueError("invalid snapshot identity")
    if preserve_client:
        for index, (asset, row) in enumerate(zip(assets, rows)):
            original = row.get("client", "")
            if asset.client != original:
                assets[index] = replace(asset, client=validate_client_name(original))
    if any(len(value) > MAX_CONTRACT_TEXT for asset in assets for value in asset.to_dict().values()):
        raise ValueError("normalized inventory value exceeds text limit")
    return assets


class UnreadableSnapshot(CVEBeaconError):
    """A required detection failed validation before a restore."""


def _unreadable_snapshot(path):
    """Name the client where possible, because the file name is only a hash."""
    from .web_assets import client_key, client_label

    try:
        allowlist = decode_json(read_bytes(path.parent.parent / "web-assets" / path.name))
        client = client_label(allowlist["client"])
        if client_key(client) == path.stem:
            return (f"The saved web detection for {client!r} could not be read. Open this client in Web assets "
                    "and run detection again, or remove all its sites and results.")
    except (CVEBeaconError, OSError, ValueError, KeyError, TypeError):
        pass
    return (f"The saved web detection {path.name} could not be read. Run detection again, or ask an "
            "administrator to move this file out of web-inventory.")


def append_snapshots(assets, directory: Path, *, require_all=False, warnings=None):
    from .errors import StateError
    try:
        directory.lstat()
    except FileNotFoundError:
        return assets
    private_directory(directory, owner_only=True, create=False)
    seen = {asset.asset_id.casefold() for asset in assets}
    merged = list(assets)
    # glob would silently skip a folder it cannot enumerate, and its assets would vanish.
    try:
        paths = sorted(path for path in directory.iterdir() if path.match("*.json"))
    except OSError:
        if require_all:
            raise
        raise StateError("The folder with saved web detections could not be read. Check its permissions.") from None
    for path in paths:
        if path.name.endswith((".manifest.json", ".review.json", ".reported.json")):
            continue
        try:
            rows, manifest = read_web_snapshot(path)
        except (OSError, ValueError, InventoryValidationError, StateError):
            message = _unreadable_snapshot(path)
            if require_all:
                raise UnreadableSnapshot(message) from None
            LOG.warning("Skipping invalid web snapshot %s. %s", path.name, message)
            if warnings is not None:
                warnings.append(message)
            continue
        for asset in rows:
            if asset.asset_id.casefold() in seen:
                raise InventoryValidationError([ValidationIssue(
                    f"web snapshot asset_id collision: {asset.asset_id}", path.name)])
            seen.add(asset.asset_id.casefold())
        if manifest["status"] == "partial":
            LOG.warning("Using partial web snapshot %s; review its detection results", path.name)
        merged.extend(rows)
    return merged
