"""Explicit component identities, without guessing registry/CPE equivalence."""

from __future__ import annotations

from dataclasses import replace
import re
import unicodedata
from urllib.parse import quote, unquote, urlsplit

from packaging.utils import canonicalize_name
from packageurl import PackageURL, ValidationSeverity

from .models import Asset
from .sources.nvd import split_cpe23

PURL_ECOSYSTEMS = {"pypi": "PyPI", "npm": "npm", "maven": "Maven", "golang": "Go",
                   "cargo": "crates.io", "nuget": "NuGet", "gem": "RubyGems", "composer": "Packagist"}


def parse_purl(value: str) -> PackageURL:
    if re.search(r"%(?![0-9a-fA-F]{2})", value) or any(ord(c) < 32 for c in value):
        raise ValueError("invalid PURL encoding")
    decoded = unquote(value, errors="strict")
    if any(ord(char) < 32 or ord(char) == 127 for char in decoded):
        raise ValueError("invalid PURL control character")
    # Validate components before the library drops dot segments, empty values,
    # or duplicate qualifiers. Such repairs can change the lookup identity.
    original = PackageURL.from_string(value, normalize_purl=False)
    if original.namespace and any("/" in unquote(part) for part in original.namespace.split("/")):
        raise ValueError("invalid PURL namespace segment")
    if original.subpath:
        segments = original.subpath.strip("/").split("/")
        if any(unquote(part) in {"", ".", ".."} or "/" in unquote(part) for part in segments):
            raise ValueError("invalid PURL subpath segment")
    qualifiers = value.partition("#")[0].partition("?")[2]
    keys = set()
    for qualifier in qualifiers.split("&") if qualifiers else ():
        key, separator, _ = qualifier.partition("=")
        if not separator or not re.fullmatch(r"[a-z][a-z0-9._-]*", key) or key in keys:
            raise ValueError("invalid or duplicate PURL qualifier")
        keys.add(key)
    parsed = PackageURL.from_string(value)
    errors = [message for message in parsed.validate() if message.severity == ValidationSeverity.ERROR]
    if errors:
        raise ValueError("invalid PURL type components: " + "; ".join(item.message for item in errors))
    if parsed.type == "npm":
        # packageurl-python 0.17.x still lowercases npm names; the registered
        # type preserves grandfathered mixed-case names. Keep library parsing
        # and encoding, but retain the original name here.
        parsed = parsed._replace(name=unquote(original.name))
    elif parsed.type == "pypi":
        parsed = parsed._replace(name=canonicalize_name(parsed.name))
    return parsed


def purl_string(value: PackageURL) -> str:
    # Serialize decoded components once. Library 0.17.x leaves '/' in names
    # unescaped and normalizes npm case, changing identity on the next parse.
    encode = lambda part: quote(part, safe=":")
    namespace = "/".join(encode(part) for part in (value.namespace or "").split("/"))
    result = f"pkg:{value.type}/" + (namespace + "/" if namespace else "") + encode(value.name)
    if value.version:
        result += "@" + encode(value.version)
    if value.qualifiers:
        result += "?" + "&".join(f"{key}={encode(item)}" for key, item in sorted(value.qualifiers.items()))
    if value.subpath:
        result += "#" + "/".join(encode(part) for part in value.subpath.split("/"))
    return result


def package_name(value: PackageURL) -> str:
    if value.type == "maven":
        return f"{value.namespace}:{value.name}"
    return "/".join(part for part in (value.namespace, value.name) if part)


def name_key(ecosystem: str, value: str) -> str:
    if ecosystem == "PyPI":
        return canonicalize_name(value)
    if ecosystem == "NuGet":
        return value.casefold()
    return value


MAX_CLIENT_LENGTH = 120
_CONTROL_31 = re.compile(r"[\x00-\x1f]")
_CLIENT_ASCII_CONTROL = re.compile(r"[\x00-\x1f\x7f]")


def validate_client_name(value: object) -> str:
    """Validate a client label at ingestion and stored-value boundaries."""
    if not isinstance(value, str):
        raise ValueError("client must be text")
    if len(value) > MAX_CLIENT_LENGTH:
        raise ValueError(
            f"client must be at most {MAX_CLIENT_LENGTH} characters"
        )
    if value.isascii():
        if _CLIENT_ASCII_CONTROL.search(value):
            raise ValueError(
                "client must be text without control or format characters"
            )
    elif any(
        unicodedata.category(character) in {"Cc", "Cf", "Cs", "Zl", "Zp"}
        for character in value
    ):
        raise ValueError(
            "client must be text without control or format characters"
        )
    return value


def normalize_asset(asset: Asset) -> Asset:
    for name in asset.__dataclass_fields__:
        value = getattr(asset, name)
        if not isinstance(value, str) or (value and _CONTROL_31.search(value)):
            raise ValueError(f"{name} must be text without control characters")
    validate_client_name(asset.client)
    if not asset.asset_id:
        raise ValueError("blank required field: asset_id")
    if asset.purl:
        purl = parse_purl(asset.purl)
        ecosystem = PURL_ECOSYSTEMS.get(purl.type, "")
        if asset.ecosystem and ecosystem and asset.ecosystem != ecosystem:
            raise ValueError("PURL and ecosystem contradict each other")
        if asset.version and purl.version and asset.version != purl.version:
            raise ValueError("PURL and version contradict each other")
        if asset.product and name_key(ecosystem, asset.product) != name_key(ecosystem, package_name(purl)):
            raise ValueError("PURL and package/product contradict each other")
        asset = replace(asset, purl=purl_string(purl), product=asset.product or package_name(purl),
                        ecosystem=asset.ecosystem or ecosystem, version=asset.version or purl.version or "")
    if asset.cpe:
        fields = split_cpe23(asset.cpe)
        if len(fields) != 11 or fields[0] not in {"a", "o", "h"} or any(not x for x in fields):
            raise ValueError("cpe must be a complete CPE 2.3 name")
        if any(x in {"*", "-"} or "*" in x or "?" in x for x in fields[1:3]):
            raise ValueError("explicit cpe must identify a vendor and product")
        if fields[3] not in {"*", "-"} and asset.version and fields[3] != asset.version:
            raise ValueError("CPE and version contradict each other")
        asset = replace(asset, vendor=asset.vendor or fields[1], product=asset.product or fields[2],
                        version=asset.version or (fields[3] if fields[3] not in {"*", "-"} else ""))
    if asset.repository:
        url = urlsplit(asset.repository)
        if url.scheme != "https" or not url.hostname or url.username or url.password or url.query or url.fragment:
            raise ValueError("repository must be an HTTPS URL without credentials, query or fragment")
    if asset.commit:
        if not asset.repository or not re.fullmatch(r"[0-9a-fA-F]{40}|[0-9a-fA-F]{64}", asset.commit):
            raise ValueError("commit requires repository and an exact full-length Git hash")
        asset = replace(asset, commit=asset.commit.lower())
    # A version is optional on every identity path. An explicit package or CPE
    # can still supply it, and the scan treats a missing version as unknown
    # rather than rejecting the row.
    required = ("vendor", "product") if asset.identity_path == "product" else ("product",) if asset.identity_path == "ecosystem" else ()
    for name in required:
        if not getattr(asset, name):
            raise ValueError(f"blank required field: {name}")
    return asset


def identity_conflict(asset: Asset) -> bool:
    # Similar strings are not evidence that different identity systems refer to
    # the same component. Require review until a source establishes equivalence.
    return bool((asset.cpe and (asset.purl or asset.ecosystem)) or
                (asset.commit and (asset.purl or asset.cpe or asset.ecosystem)))
