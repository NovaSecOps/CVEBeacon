"""Core and Extensions accept and reject the same attestation cases."""

from __future__ import annotations

from datetime import datetime, timezone
import json

import pytest

from cvebeacon.web_attestation import validate_attestation

web = pytest.importorskip("cvebeacon_extensions.web")

NOW = datetime(2026, 1, 1, tzinfo=timezone.utc)
BASE = {
    "hostname": "example.com",
    "scheme": "https",
    "port": 443,
    "path": "/",
    "authorized_by": "admin",
    "authorized_at": "2025-01-01T00:00:00Z",
}
_REMOVE = object()


def entry(**changes):
    value = dict(BASE)
    for name, item in changes.items():
        if item is _REMOVE:
            value.pop(name, None)
        else:
            value[name] = item
    return value


CASES = {
    "valid": (entry(), True),
    "stripped": (entry(authorized_by="  admin  "), True),
    "authorised-at-now": (entry(authorized_at="2026-01-01T00:00:00Z"), True),
    "future-expiry": (entry(expires_at="2026-06-01T00:00:00Z"), True),
    "missing-authorised-by": (entry(authorized_by=_REMOVE), False),
    "blank-authorised-by": (entry(authorized_by="   "), False),
    "numeric-authorised-by": (entry(authorized_by=5), False),
    "long-authorised-by": (entry(authorized_by="x" * 257), False),
    "control-authorised-by": (entry(authorized_by="a\u0001b"), False),
    "surrogate-authorised-by": (entry(authorized_by="a\ud800b"), False),
    "missing-authorised-at": (entry(authorized_at=_REMOVE), False),
    "naive-authorised-at": (entry(authorized_at="2025-01-01T00:00:00"), False),
    "offset-authorised-at": (entry(authorized_at="2025-01-01T00:00:00+01:00"), False),
    "numeric-authorised-at": (entry(authorized_at=5), False),
    "malformed-authorised-at": (entry(authorized_at="soon"), False),
    "future-authorised-at": (entry(authorized_at="2027-01-01T00:00:00Z"), False),
    "malformed-expiry": (entry(expires_at="soon"), False),
    "expiry-before-authorisation": (entry(expires_at="2024-12-31T00:00:00Z"), False),
    "expiry-equals-authorisation": (entry(expires_at="2025-01-01T00:00:00Z"), False),
    "expired": (entry(expires_at="2025-12-31T00:00:00Z"), False),
}


def core_result(item):
    try:
        authorized_by, authorized_at, expires_at = validate_attestation(item, 0, NOW)
    except ValueError:
        return None
    return authorized_by, authorized_at, expires_at


def extension_result(tmp_path, item):
    path = tmp_path / "allowlist.json"
    path.write_text(
        json.dumps({"client": "Acme", "assets": [item]}),
        encoding="utf-8", newline="\n",
    )
    try:
        allowlist = web.load_allowlist(path, client="Acme", now=NOW)
    except web.ExtensionError:
        return None
    asset = allowlist.assets[0]
    return asset.authorized_by, asset.authorized_at, asset.expires_at


@pytest.mark.parametrize("name", sorted(CASES))
def test_core_and_extensions_agree_on_attestations(tmp_path, name):
    item, accepted = CASES[name]
    core = core_result(item)
    extension = extension_result(tmp_path, item)
    assert (core is not None) == accepted
    assert (extension is not None) == accepted
    assert core == extension
