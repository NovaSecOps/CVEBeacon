"""Opt-in Shodan host exposure lookups for allowlisted web hosts.

The feature is off unless the operator enables ``sources.shodan_internetdb_enabled``
and each client explicitly acknowledges the disclosure. It sends only public
unicast addresses resolved from that client's saved web allowlist. The live
operator switch and the authoritative account-store consent are re-read before
every DNS lookup and every HTTP attempt.
"""

from __future__ import annotations

from dataclasses import dataclass, replace
from datetime import datetime, timedelta, timezone
from http.client import HTTPSConnection
import ipaddress
import json
import logging
from pathlib import Path
import re
import secrets
import socket
import threading
import time
from urllib.parse import quote, unquote, unquote_plus, urlencode
from urllib.request import getproxies_environment, proxy_bypass_environment

import httpx

from .config import AppConfig, load_config
from .errors import CVEBeaconError, ConfigurationError, SourceError
from .http import HttpClient
from .locking import RunLock
from .private_storage import private_directory
from .web_assets import client_key, directories, read_allowlist, read_directories, replace_bytes
from .web_attestation import validate_attestation
from .web_endpoints import canonical_endpoint
from .web_inventory import decode_json, read_bytes
from .watch.users import UserStore

LOG = logging.getLogger("cvebeacon")

SOURCE = "shodan-internetdb"
DISCLOSURE_VERSION = "1"
ACCOUNT_VERSION = "account-1"
ACCOUNT_STOPS = {401: "key-refused", 403: "key-refused", 402: "plan-refused", 429: "limit-reached"}
ACCOUNT_MESSAGES = {
    "key-refused": "Shodan refused the key. Check the key in Sources and what your Shodan plan allows.",
    "plan-refused": "Your Shodan plan does not allow this lookup. Check your plan.",
    "limit-reached": "Shodan limit reached. Try again later.",
    "proxy-required": "Account lookups need a direct HTTPS connection. Check your proxy settings.",
    "selection-limited": "Some hosts or addresses were skipped because the lookup reached its limit.",
}
DISCLOSURE_TEXT = (
    "The public IP addresses of this client's allowlisted web hosts are sent to "
    "internetdb.shodan.io (Shodan). Hostnames are resolved locally; client names and "
    "inventory are never sent. Shodan returns open ports, product CPEs, tags and CVE IDs "
    "it has recorded for each IP. Check Shodan's terms of use for your use case."
)
TERMS_URL = "https://www.shodan.io/terms"
USER_AGENT = "CVEBeacon"
REQUEST_HEADERS = {
    "User-Agent": USER_AGENT,
    "Accept": "application/json",
    "Accept-Encoding": "identity",
}
MAX_HOSTS = 32
MAX_ADDRESSES_PER_HOST = 4
MAX_ADDRESSES = 64
RESOLVER_RESULTS = 16
DNS_TIMEOUT = 5.0
PACE_SECONDS = 1.0
MAX_RETRIES = 1
CACHE_AGE = timedelta(hours=24)
MAX_RESPONSE_BYTES = 64 * 1024
# A minified account answer repeats names and can list thousands of ports.
MAX_ACCOUNT_BYTES = 256 * 1024
MAX_RESPONSE_ITEMS = 20_000
EXPOSURE_DIRECTORY = "web-exposure"
RESTORE_GENERATION_FILE = "restore-generation"
RESTORE_GENERATION_BYTES = 64
CONSENT_LOCK_FILE = "consent.lock"
CONSENT_LOCK_TIMEOUT = 5.0
EXPOSURE_FILE_LIMIT = 8 * 1024 * 1024
EXPOSURE_ITEM_LIMIT = 1_000_000
# Leave room in the state file for host mappings, run metadata and JSON
# overhead when every address holds a result.
EXPOSURE_METADATA_BYTES = 1 * 1024 * 1024
MAX_RESULT_BYTES = (EXPOSURE_FILE_LIMIT - EXPOSURE_METADATA_BYTES) // MAX_ADDRESSES
RESPONSE_FIELDS = {"ip", "ports", "cpes", "hostnames", "tags", "vulns"}
MAX_PORTS = 1024
MAX_ACCOUNT_PORTS = 65535
MAX_CPES = 1024
MAX_HOSTNAMES = 1024
MAX_TAGS = 1024
MAX_VULNS = 4096
STATUSES = ("ok", "cancelled", "partial")
RESULT_STATUSES = ("ok", "no-data", "error")
RESULT_ERROR_CODES = frozenset({
    "request-failed", "invalid-response", "response-too-large",
    "unsupported-encoding", "lookup-failed", *ACCOUNT_MESSAGES,
})
CANCELLED_CODES = frozenset({
    "cancelled", "switched-off", "authorisation-changed",
})
# "deadline" is accepted only in state files written by an older release.
LAST_ERROR_CODES = (
    RESULT_ERROR_CODES | CANCELLED_CODES | {"storage-failed", "deadline"}
)
_CONTROL = re.compile(r"[\x00-\x1f\x7f\ud800-\udfff]")
_CVE = re.compile(r"CVE-[0-9]{4}-[0-9]{4,19}\Z")

_NAT64 = (ipaddress.ip_network("64:ff9b::/96"), ipaddress.ip_network("64:ff9b:1::/48"))
_GLOBAL_UNICAST = ipaddress.ip_network("2000::/3")
_REFUSED = (
    # IPv4 private, loopback, link-local, carrier-grade NAT, documentation,
    # benchmarking, multicast and reserved space.
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("100.64.0.0/10"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.0.0.0/24"),
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("198.18.0.0/15"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
    ipaddress.ip_network("224.0.0.0/4"),
    ipaddress.ip_network("240.0.0.0/4"),
    # IPv6 loopback, site-local, Teredo, documentation, unique-local,
    # link-local and multicast space. Global unicast is checked separately.
    ipaddress.ip_network("::/128"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fec0::/10"),
    ipaddress.ip_network("2001::/32"),
    ipaddress.ip_network("2001:db8::/32"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("ff00::/8"),
)

_STATE_REQUIRED = {"client", "hosts", "results"}
_STATE_OPTIONAL = {"last_run", "last_status", "last_error"}
_LEGACY_STATE_KEYS = {
    "enabled", "enabled_at", "enabled_by", "disabled_at", "disabled_by",
    "disclosure_version",
}
_RESULT_KEYS = {"ip", "queried_at", "status", "ports", "cpes", "hostnames", "tags", "vulns", "detail"}


class ExposureError(ConfigurationError):
    """A host-exposure action refused with a fixed, displayable code."""

    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code


class _LookupFailure(Exception):
    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


class _Cancelled(Exception):
    """A live authorisation check stopped the run before the next request."""

    def __init__(self, code: str = "switched-off"):
        super().__init__(code)
        self.code = code


@dataclass(frozen=True, slots=True)
class LookupSummary:
    client: str
    hosts: int
    addresses: int
    queried: int
    cached: int
    results: int
    errors: int
    truncated_hosts: int
    truncated_addresses: int
    status: str = "ok"
    message: str = ""


def exposure_directory(config: AppConfig) -> Path:
    return config.database_path.parent / EXPOSURE_DIRECTORY


def state_path(config: AppConfig, client: str, *, account=False) -> Path:
    suffix = ".account.json" if account else ".json"
    return exposure_directory(config) / (client_key(client) + suffix)


def restore_generation_path(config: AppConfig) -> Path:
    return exposure_directory(config) / RESTORE_GENERATION_FILE


def consent_lock_path(config: AppConfig) -> Path:
    return exposure_directory(config) / CONSENT_LOCK_FILE


def try_consent_lock(
    config: AppConfig, *, wait: float = 0.0,
    monotonic=time.monotonic, sleep=time.sleep,
) -> RunLock | None:
    """Take the exposure consent lock, waiting at most ``wait`` seconds.

    A restore holds this lock for its whole publication and rollback. Consent
    changes use an empty wait so they never block the dashboard for long.
    """
    lock = RunLock(consent_lock_path(config), owner_only=True)
    deadline = monotonic() + max(0.0, wait)
    delay = 0.05
    while True:
        if lock.acquire():
            return lock
        remaining = deadline - monotonic()
        if remaining <= 0:
            return None
        sleep(min(delay, remaining))
        delay = min(delay * 2, 0.25)


def restore_generation(config: AppConfig) -> str | None:
    """Return the current restore generation, or None when the file is missing.

    The generation file lives beside the result files, never in a backup, so a
    restore or rollback cannot bring an older generation back. A missing file
    cannot prove any consent, so it never grants one.
    """
    try:
        path = restore_generation_path(config)
        if path.parent.exists() or path.parent.is_symlink():
            private_directory(path.parent, owner_only=True)
        data = read_bytes(
            path, RESTORE_GENERATION_BYTES
        )
    except FileNotFoundError:
        return None
    try:
        value = data.decode("ascii").strip()
    except UnicodeDecodeError as exc:
        raise ConfigurationError(
            "The restore generation could not be read"
        ) from exc
    if len(value) != 32 or any(
        character not in "0123456789abcdef" for character in value
    ):
        raise ConfigurationError("The restore generation could not be read")
    return value


def reset_restore_generation(config: AppConfig) -> str:
    """Write a new restore generation before a restore changes anything."""
    path = restore_generation_path(config)
    private_directory(path.parent, owner_only=True)
    generation = secrets.token_hex(16)
    replace_bytes(path, generation.encode("ascii") + b"\n")
    return generation


def default_state(client: str) -> dict:
    return {
        "client": client,
        "last_run": "",
        "last_status": "",
        "last_error": "",
        "hosts": [],
        "results": [],
    }


def _text(value, limit: int) -> bool:
    return (isinstance(value, str) and len(value) <= limit
            and _CONTROL.search(value) is None)


def _nonempty_text(value, limit: int) -> bool:
    return _text(value, limit) and bool(value)


def _optional_text(value) -> bool:
    return isinstance(value, str) and len(value) <= 256 and _CONTROL.search(value) is None


def _aware_timestamp(value) -> bool:
    if not _text(value, 64) or not value:
        return False
    try:
        moment = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if moment.tzinfo is None:
            return False
        moment.astimezone(timezone.utc)
    except (TypeError, ValueError, OverflowError, OSError):
        return False
    return True


def _canonical_public_ip(value) -> str | None:
    if not isinstance(value, str):
        return None
    canonical = public_address(value)
    return canonical if canonical == value else None


def _unique_valid(values, validator, limit: int) -> bool:
    return (isinstance(values, list) and len(values) <= limit
            and len(set(map(_hashable, values))) == len(values)
            and all(validator(value) for value in values))


def _hashable(value):
    try:
        hash(value)
    except TypeError:
        return object()
    return value


def _wire_size(item: dict) -> int:
    """UTF-8 size of the six InternetDB wire fields for one cached result."""
    payload = {name: item[name] for name in RESPONSE_FIELDS}
    try:
        data = json.dumps(
            payload, ensure_ascii=False, allow_nan=False, sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
    except (TypeError, ValueError, UnicodeError):
        return MAX_RESULT_BYTES + 1
    return len(data)


def _seen_date(value):
    if isinstance(value, str) and re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}(?:T[0-9:.+-]+Z?)?", value):
        try:
            return datetime.fromisoformat(value).date().isoformat()
        except ValueError:
            pass
    return None


def _valid_result(item, *, account=False) -> bool:
    if account and isinstance(item, dict) and item.get("status") == "ok":
        item = item.copy()
        if "last_update" in item:
            seen = item.pop("last_update")
            if not seen or seen != _seen_date(seen):
                return False
        for field in ("hostnames", "tags", "vulns"):
            if field in item and item[field] is None:
                item[field] = []
    if not isinstance(item, dict) or set(item) != _RESULT_KEYS:
        return False
    if _canonical_public_ip(item["ip"]) is None or not _aware_timestamp(item["queried_at"]):
        return False
    if item["status"] not in RESULT_STATUSES or not _optional_text(item["detail"]):
        return False
    populated = any(item[name] for name in RESPONSE_FIELDS - {"ip"})
    if item["status"] == "error":
        if item["detail"] not in RESULT_ERROR_CODES or populated:
            return False
    elif item["status"] == "no-data":
        if item["detail"] or populated:
            return False
    elif item["detail"]:
        return False
    if not (
        _unique_valid(item["ports"], lambda value: type(value) is int and 1 <= value <= 65535,
                      MAX_ACCOUNT_PORTS if account else MAX_PORTS)
        and _unique_valid(item["cpes"], _valid_cpe, MAX_CPES)
        and _unique_valid(item["hostnames"], lambda value: _valid_text(value, 253), MAX_HOSTNAMES)
        and _unique_valid(item["tags"], lambda value: _valid_text(value, 64), MAX_TAGS)
        and _unique_valid(item["vulns"], _valid_vuln, MAX_VULNS)
    ):
        return False
    return _wire_size(item) <= MAX_RESULT_BYTES


def _valid_host(item) -> bool:
    return (isinstance(item, dict) and set(item) == {"host", "addresses"}
            and _nonempty_text(item["host"], 253)
            and isinstance(item["addresses"], list)
            and len(item["addresses"]) <= MAX_ADDRESSES_PER_HOST
            and len(set(item["addresses"])) == len(item["addresses"])
            and all(_canonical_public_ip(address) is not None for address in item["addresses"]))


def _valid_state(document: dict, client: str, *, account=False) -> bool:
    keys = set(document)
    if not _STATE_REQUIRED <= keys or keys - (_STATE_REQUIRED | _STATE_OPTIONAL | _LEGACY_STATE_KEYS):
        return False
    if (not _nonempty_text(document.get("client"), 253)
            or client_key(document["client"]) != client_key(client)):
        return False
    hosts = document["hosts"]
    results = document["results"]
    if (not isinstance(hosts, list) or len(hosts) > MAX_HOSTS
            or not all(_valid_host(item) for item in hosts)
            or not isinstance(results, list) or len(results) > MAX_ADDRESSES
            or not all(_valid_result(item, account=account) for item in results)):
        return False
    host_names = [host["host"].casefold() for host in hosts]
    addresses = {address for host in hosts for address in host["addresses"]}
    result_ips = [item["ip"] for item in results]
    if (len(set(host_names)) != len(host_names)
            or len(set(result_ips)) != len(result_ips)
            or not set(result_ips) <= addresses):
        return False
    last_run = document.get("last_run", "")
    last_status = document.get("last_status", "")
    last_error = document.get("last_error", "")
    if (not isinstance(last_run, str) or not isinstance(last_status, str)
            or not isinstance(last_error, str) or not _optional_text(last_status)
            or not _optional_text(last_error)):
        return False
    if last_run:
        if not _aware_timestamp(last_run) or last_status not in STATUSES:
            return False
    elif last_status or last_error:
        return False
    if last_error and last_error not in LAST_ERROR_CODES:
        return False
    if last_status == "ok" and last_error:
        return False
    if last_status == "cancelled" and last_error not in CANCELLED_CODES:
        return False
    if last_status == "partial" and (
        last_error not in LAST_ERROR_CODES
        or last_error in CANCELLED_CODES
    ):
        return False
    if last_status == "" and last_error:
        return False
    return True


def read_state(config: AppConfig, client: str, *, account=False) -> dict:
    path = state_path(config, client, account=account)
    try:
        data = read_bytes(path, EXPOSURE_FILE_LIMIT)
    except FileNotFoundError:
        return default_state(client)
    except (ValueError, CVEBeaconError, OSError) as exc:
        raise ConfigurationError("The saved Shodan exposure state could not be read") from exc
    try:
        document = decode_json(data, max_items=EXPOSURE_ITEM_LIMIT)
    except (ValueError, CVEBeaconError) as exc:
        raise ConfigurationError("The saved Shodan exposure state could not be read") from exc
    try:
        valid = _valid_state(document, client, account=account)
    except (TypeError, ValueError, CVEBeaconError):
        valid = False
    if not valid:
        raise ConfigurationError("The saved Shodan exposure state is invalid")
    for name in _LEGACY_STATE_KEYS:
        document.pop(name, None)
    for name in _STATE_OPTIONAL:
        document.setdefault(name, "")
    return document


def _write_state(config: AppConfig, client: str, document: dict, *, account=False) -> None:
    path = state_path(config, client, account=account)
    private_directory(path.parent, owner_only=True)
    data = json.dumps(
        document, ensure_ascii=False, allow_nan=False, sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    if len(data) > EXPOSURE_FILE_LIMIT:
        raise ConfigurationError(
            "The saved Shodan exposure state would exceed the size limit"
        )
    replace_bytes(path, data)


def _utc(now: datetime | None) -> datetime:
    if now is None:
        return datetime.now(timezone.utc)
    if now.tzinfo is None:
        return now.replace(tzinfo=timezone.utc)
    return now.astimezone(timezone.utc)


def _users(config: AppConfig) -> UserStore:
    return UserStore(config.watch.users_database)


def _require_accounts(users: UserStore) -> None:
    if not users.dashboard_accounts():
        raise ExposureError(
            "accounts-required",
            "Host lookups require the dashboard account store and an enabled account",
        )


def consent_for(config: AppConfig, client: str, *, users: UserStore | None = None) -> dict | None:
    store = users or _users(config)
    _require_accounts(store)
    return store.exposure_consent(client_key(client))


def account_consent_stamp(config: AppConfig, client: str) -> str:
    """Pin each manual run to one approval, even across a queue or a slow request."""
    row = consent_for(config, client)
    if not row or not row["at"] or row["disclosure_version"] != ACCOUNT_VERSION:
        raise ExposureError("consent-required", "This client has not approved Shodan account lookups.")
    return row["at"]


def consent_active(config: AppConfig, client: str, *, users: UserStore | None = None,
                   account=False, consent_at=None) -> bool:
    row = consent_for(config, client, users=users)
    try:
        generation = restore_generation(config)
    except (CVEBeaconError, OSError, ValueError):
        return False
    return bool(
        generation
        and row
        and row["enabled"]
        and row["disclosure_version"] == (ACCOUNT_VERSION if account else DISCLOSURE_VERSION)
        and (consent_at is None or row["at"] == consent_at)
        and row["generation"] == generation
        and client_key(row["client"]) == client_key(client)
    )


def live_global_enabled(config: AppConfig) -> bool:
    """Read the operator switch from the config file that is on disk now."""
    try:
        return bool(load_config(config.config_path).sources.shodan_internetdb_enabled)
    except (CVEBeaconError, OSError, ValueError):
        return False


def account_available(config: AppConfig) -> bool:
    try:
        live = load_config(config.config_path)
        return bool(live.sources.shodan_internetdb_enabled and live.sources.shodan_account_enabled
                    and live.shodan_api_key())
    except (CVEBeaconError, OSError, ValueError):
        return False


def is_enabled(config: AppConfig, client: str) -> bool:
    if not config.sources.shodan_internetdb_enabled or not live_global_enabled(config):
        return False
    try:
        return consent_active(config, client)
    except (CVEBeaconError, OSError, ValueError):
        return False


def require_enabled(config: AppConfig, client: str, *, users: UserStore | None = None,
                    account=False, consent_at=None) -> UserStore:
    """Refuse a lookup unless the live operator switch and consent allow it."""
    store = users or _users(config)
    _require_accounts(store)
    if not live_global_enabled(config):
        raise ExposureError(
            "operator-disabled",
            "Shodan host lookups are disabled by the operator",
        )
    if account and not account_available(config):
        raise ExposureError("account-disabled", "Check the Shodan account switch and key in Sources.")
    if not consent_active(config, client, users=store, account=account, consent_at=consent_at):
        raise ExposureError(
            "consent-required",
            "This client has not approved this host lookup source.",
        )
    return store


def _audit_row(config: AppConfig, event: str, actor: str, payload: dict,
               *, users: UserStore | None = None, required: bool = True) -> None:
    """Append a chained audit row; no address or hostname is ever included."""
    store = users or _users(config)
    stamp = _utc(None).isoformat()
    text = json.dumps(payload, ensure_ascii=False, sort_keys=True)
    try:
        with store.transaction() as db:
            store._append_audit(db, f"{event}:{text}", actor, stamp, actor=actor)
    except (CVEBeaconError, OSError, ValueError):
        if required:
            raise
        LOG.warning("Could not record the Shodan exposure audit entry")


def set_enabled(config: AppConfig, client: str, enabled: bool, *, actor: str,
                acknowledged: bool = False, now: datetime | None = None,
                disclosure_version: str | None = None,
                permission: str = "manage_web_assets") -> dict | None:
    """Turn host lookups on or off for one client.

    ``permission`` is the one rechecked for ``actor`` when the row is written.
    Turning lookups on always needs ``manage_web_assets``; client delete turns
    them off with ``manage_inventory``.
    """
    if enabled and permission != "manage_web_assets":
        raise ConfigurationError("turning host lookups on needs manage_web_assets")
    lock = None
    if enabled:
        # The lock is first so every check, the generation read or creation,
        # and the consent commit cannot interleave with a restore.
        lock = try_consent_lock(config)
        if lock is None:
            raise ExposureError(
                "consent-busy",
                "A restore or another consent change is in progress. Try again.",
            )
    try:
        users = _users(config)
        _require_accounts(users)
        submitted = DISCLOSURE_VERSION if disclosure_version is None else disclosure_version
        if enabled:
            if not live_global_enabled(config):
                raise ExposureError(
                    "operator-disabled",
                    "Shodan host lookups are disabled by the operator",
                )
            if not acknowledged:
                raise ExposureError(
                    "acknowledgement-required",
                    "Acknowledge the host lookup disclosure before enabling this client",
                )
            if submitted == ACCOUNT_VERSION and not account_available(config):
                raise ExposureError("account-disabled", "Check the Shodan account switch and key in Sources.")
            if submitted not in (DISCLOSURE_VERSION, ACCOUNT_VERSION):
                raise ExposureError(
                    "stale-disclosure",
                    "Review the current host lookup disclosure and acknowledge it again",
                )
        key = client_key(client)
        current = users.exposure_consent(key)
        if not enabled and (current is None or not current["enabled"]):
            return current
        generation = ""
        if enabled:
            generation = restore_generation(config)
            if generation is None:
                # Consent needs a generation to belong to. Write the private file
                # before the consent row, so a failure leaves no active consent.
                generation = reset_restore_generation(config)
        if (
            enabled
            and current
            and current["enabled"]
            and current["disclosure_version"] == submitted
            and current["generation"] == generation
        ):
            return current
        stamp = _utc(now).isoformat()
        version = submitted if enabled else (
            current["disclosure_version"] if current else DISCLOSURE_VERSION
        )
        return users.set_exposure_consent(
            key, client, enabled, actor=actor, at=stamp, disclosure_version=version,
            generation=generation or "", permission=permission,
        )
    finally:
        if lock is not None:
            lock.release()


def _literal(value: str):
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        return None


def _drop_scope(value: object) -> bool:
    return isinstance(value, str) and "%" in value


def resolve_addresses(host: str, timeout: float = DNS_TIMEOUT) -> tuple[str, ...]:
    """Resolve one allowlisted host with a bounded wait and result count."""
    if _drop_scope(host):
        raise SourceError(SOURCE, "DNS resolution failed")
    literal = _literal(host)
    if literal is not None:
        return (literal,)
    results: list[str] = []
    errors: list[bool] = []

    def worker():
        try:
            for family, _, _, _, address in socket.getaddrinfo(host, None, type=socket.SOCK_STREAM):
                if family not in {socket.AF_INET, socket.AF_INET6}:
                    continue
                raw = address[0]
                if not isinstance(raw, str) or _drop_scope(raw):
                    continue
                if family == socket.AF_INET6 and len(address) > 3 and address[3] not in (0, None):
                    # A nonzero scope ID is not a public unicast endpoint.
                    continue
                if raw not in results:
                    results.append(raw)
                    if len(results) >= RESOLVER_RESULTS:
                        break
        except OSError:
            errors.append(True)

    thread = threading.Thread(target=worker, daemon=True)
    thread.start()
    thread.join(timeout)
    if thread.is_alive():
        raise SourceError(SOURCE, "DNS resolution timed out")
    if errors or not results:
        raise SourceError(SOURCE, "DNS resolution failed")
    return tuple(results)


def public_address(value: str) -> str | None:
    """Return the canonical public unicast address, or None when it must not be sent."""
    if not isinstance(value, str):
        return None
    text = value.strip()
    if not text or len(text) > 128 or "%" in text:
        return None
    try:
        address = ipaddress.ip_address(text)
    except ValueError:
        return None
    if isinstance(address, ipaddress.IPv6Address):
        if any(address in network for network in _NAT64):
            return None
        if address.ipv4_mapped is not None:
            return None
        if int(address) >> 32 == 0:
            return None
        if address.sixtofour is not None:
            return str(address) if public_address(str(address.sixtofour)) else None
        if address not in _GLOBAL_UNICAST:
            return None
        if any(address in network for network in _REFUSED):
            return None
        if not address.is_global:
            return None
        return str(address)
    if any(address in network for network in _REFUSED):
        return None
    if not address.is_global:
        return None
    return str(address)


@dataclass(frozen=True)
class _AllowlistSnapshot:
    revision: str
    expiries: dict[str, datetime | None]


def _allowlisted_hosts(
    config: AppConfig, client: str, now: datetime,
) -> tuple[list[str], int, _AllowlistSnapshot]:
    allowlist, revision = read_allowlist(_allowlist_path(config, client), client)
    hosts, expiries, seen = [], {}, set()
    for index, entry in enumerate(allowlist["assets"]):
        try:
            _, host, _, _ = canonical_endpoint(entry)
            _, _, expires_at = validate_attestation(entry, index, now)
        except (ValueError, TypeError):
            continue
        key = host.casefold()
        if key in seen:
            continue
        seen.add(key)
        hosts.append(host)
        expiries[key] = expires_at
    selected = hosts[:MAX_HOSTS]
    snapshot = _AllowlistSnapshot(
        revision,
        {host.casefold(): expiries[host.casefold()] for host in selected},
    )
    return selected, max(0, len(hosts) - MAX_HOSTS), snapshot


def _allowlist_path(config: AppConfig, client: str) -> Path:
    assets, _ = directories(config)
    return assets / f"{client_key(client)}.json"


def resolve_client(config: AppConfig, key: str) -> str:
    """Return the client label for a web-assets key, from the allowlist or profiles, changing nothing."""
    if not isinstance(key, str) or not re.fullmatch(r"[0-9a-f]{64}", key):
        raise KeyError(key)
    assets, _ = read_directories(config)
    path = assets / f"{key}.json"
    if path.exists() or path.is_symlink():
        document = decode_json(read_bytes(path))
        if (isinstance(document, dict) and _nonempty_text(document.get("client"), 253)
                and client_key(document["client"]) == key):
            from .web_assets import client_label
            return client_label(document["client"])
    from .managed_inventory import read_profiles
    for profile in read_profiles(config.inventory_directory):
        if client_key(profile["name"]) == key:
            return profile["name"]
    raise KeyError(key)


def _bounded_list(document: dict, name: str, limit: int, validator) -> list:
    value = document[name]
    if not isinstance(value, list) or len(value) > limit:
        raise SourceError(SOURCE, "InternetDB returned an invalid response")
    result, seen = [], set()
    for item in value:
        if not validator(item):
            raise SourceError(SOURCE, "InternetDB returned an invalid response")
        if item not in seen:
            seen.add(item)
            result.append(item)
    return result


def _valid_text(value, limit: int) -> bool:
    return isinstance(value, str) and 0 < len(value) <= limit and _CONTROL.search(value) is None


def _valid_cpe(value) -> bool:
    return _valid_text(value, 512) and value.startswith("cpe:")


def _valid_vuln(value) -> bool:
    return isinstance(value, str) and _CVE.fullmatch(value) is not None


def parse_response(ip: str, body: bytes) -> dict:
    if len(body) > MAX_RESPONSE_BYTES:
        raise SourceError(SOURCE, "InternetDB response exceeded the size limit")
    try:
        document = decode_json(body, max_items=MAX_RESPONSE_ITEMS)
    except (ValueError, CVEBeaconError) as exc:
        raise SourceError(SOURCE, "InternetDB returned invalid JSON") from exc
    if not isinstance(document, dict) or set(document) != RESPONSE_FIELDS:
        raise SourceError(SOURCE, "InternetDB returned an invalid response")
    if not isinstance(document["ip"], str) or document["ip"] != ip:
        raise SourceError(SOURCE, "InternetDB returned a different address")
    ports = _bounded_list(document, "ports", MAX_PORTS,
                          lambda value: type(value) is int and 1 <= value <= 65535)
    cpes = _bounded_list(document, "cpes", MAX_CPES, _valid_cpe)
    hostnames = _bounded_list(document, "hostnames", MAX_HOSTNAMES,
                              lambda value: _valid_text(value, 253))
    tags = _bounded_list(document, "tags", MAX_TAGS, lambda value: _valid_text(value, 64))
    vulns = _bounded_list(document, "vulns", MAX_VULNS, _valid_vuln)
    return {"status": "ok", "ports": sorted(ports), "cpes": cpes, "hostnames": hostnames,
            "tags": tags, "vulns": vulns, "detail": ""}


def _request_failure_code(exc: SourceError) -> str:
    message = str(exc).casefold()
    if "compressed response" in message or "unsupported content encoding" in message:
        return "unsupported-encoding"
    if "size limit" in message:
        return "response-too-large"
    return "request-failed"


def fetch(http, ip: str, *, before_attempt=None, counter: list[int] | None = None) -> dict:
    url = f"https://internetdb.shodan.io/{quote(ip, safe=':')}"
    try:
        body = b"".join(http.stream_bytes(
            url,
            source=SOURCE,
            byte_cap=MAX_RESPONSE_BYTES,
            headers=REQUEST_HEADERS,
            before_attempt=before_attempt,
            identity_only=True,
            counter=counter,
        ))
    except SourceError as exc:
        if exc.status_code == 404:
            return {"status": "no-data", "ports": [], "cpes": [], "hostnames": [],
                    "tags": [], "vulns": [], "detail": ""}
        raise _LookupFailure(_request_failure_code(exc)) from exc
    try:
        return parse_response(ip, body)
    except SourceError as exc:
        code = "response-too-large" if "size limit" in str(exc).casefold() else "invalid-response"
        raise _LookupFailure(code) from exc


def _echoes_key(value, key):
    if isinstance(value, dict):
        return any(_echoes_key(k, key) or _echoes_key(v, key) for k, v in value.items())
    if isinstance(value, list):
        return any(_echoes_key(v, key) for v in value)
    return isinstance(value, str) and (key in value or key in unquote(value) or key in unquote_plus(value))


def _answers_for(data, ip) -> bool:
    """IPv6 answers may name the address in ``ipv6`` and write it in another form."""
    want = ipaddress.ip_address(ip)
    names = [data[field] for field in ("ip_str", "ipv6") if data.get(field) is not None]
    return (bool(names) and all(isinstance(name, str) and ipaddress.ip_address(name) == want for name in names)
            and (want.version == 6 or data.get("ip") in (None, int(want))))


def _account_fetch(config, ip, key, before_attempt, counter):
    """Keep the secret request target out of URL logs and transport diagnostics."""
    host = "api.shodan.io"
    proxies = getproxies_environment()
    if (proxies.get("https") or proxies.get("all")) and not proxy_bypass_environment(host, proxies):
        raise _LookupFailure("proxy-required")
    empty = dict(ports=[], cpes=[], hostnames=[], tags=[], vulns=[], detail="")
    failure = "request-failed"
    try:
        # Trust the same certificates as every other source, but never log TLS secrets.
        context = httpx.create_ssl_context()
        context.keylog_filename = None
        connection = HTTPSConnection(host, timeout=config.http.connect_timeout, context=context)
        connection.set_debuglevel(0)
        try:
            target = f"/shodan/host/{ip}?" + urlencode({"key": key, "minify": "true"})
            before_attempt(connection.connect)
            connection.sock.settimeout(config.http.read_timeout)
            counter[0] += 1
            connection.request("GET", target, headers=REQUEST_HEADERS)
            with connection.getresponse() as response:
                if response.status == 404:
                    return dict(empty, status="no-data")
                if response.status != 200:
                    raise _LookupFailure(ACCOUNT_STOPS.get(response.status, failure))
                if response.getheader("Content-Encoding", "identity").lower() != "identity":
                    raise _LookupFailure("unsupported-encoding")
                if response.length is None and not response.chunked:
                    raise _LookupFailure(failure)
                body = response.read(MAX_ACCOUNT_BYTES + 1)
                if len(body) > MAX_ACCOUNT_BYTES:
                    raise _LookupFailure("response-too-large")
                if response.length:
                    raise _LookupFailure(failure)
        finally:
            connection.close()
        failure = "invalid-response"
        data = decode_json(body, max_items=MAX_RESPONSE_ITEMS)
        # Check the whole wire body and JSON escapes, including unused fields.
        if (_echoes_key(body.decode("utf-8"), key) or _echoes_key(data, key)
                or not isinstance(data, dict) or not _answers_for(data, ip)):
            raise _LookupFailure(failure)
        ports = _bounded_list(data, "ports", MAX_ACCOUNT_PORTS, lambda p: type(p) is int and 1 <= p <= 65535)
        result = dict(empty, status="ok", ports=sorted(ports))
        if seen := _seen_date(data.get("last_update")):
            result["last_update"] = seen
        for name, limit, validator in (
            ("hostnames", MAX_HOSTNAMES, lambda v: _valid_text(v, 253)),
            ("tags", MAX_TAGS, lambda v: _valid_text(v, 64)),
            ("vulns", MAX_VULNS, _valid_vuln),
        ):
            value = data.get(name)
            if name == "vulns" and isinstance(value, (list, dict)) and len(value) <= limit:
                value = [v for v in value if not (isinstance(v, str) and v.startswith("!"))]
                # Shodan also uses other IDs, such as MS17-010. They must not hide the CVE IDs.
                value = [v for v in value if _valid_vuln(v)] or value
            try:
                result[name] = _bounded_list({name: value}, name, limit, validator)
            except SourceError:
                result[name] = None
        return result
    except (_LookupFailure, _Cancelled):
        raise
    except Exception:
        pass
    # Do not chain an exception containing request or response bytes.
    raise _LookupFailure(failure)


def _fresh(value: str, now: datetime) -> bool:
    try:
        moment = datetime.fromisoformat(value)
        if moment.tzinfo is None:
            moment = moment.replace(tzinfo=timezone.utc)
        age = now - moment.astimezone(timezone.utc)
    except (TypeError, ValueError, OverflowError, OSError):
        return False
    return timedelta(0) <= age <= CACHE_AGE


class _Pacer:
    """Space request starts at least ``interval`` seconds apart.

    ``wait`` only sleeps; the caller records the start with ``started`` after
    its final authorisation check and immediately before dispatch.
    """

    def __init__(self, interval: float, *, monotonic, sleep) -> None:
        self.interval = interval
        self._monotonic = monotonic
        self._sleep = sleep
        self._last: float | None = None

    def wait(self) -> None:
        if self.interval <= 0:
            return
        now = self._monotonic()
        if self._last is not None:
            remaining = self.interval - (now - self._last)
            if remaining > 0:
                self._sleep(remaining)

    def started(self) -> None:
        if self.interval > 0:
            self._last = self._monotonic()


def _clear_cookies(http) -> None:
    """Drop any cookie set by an earlier attempt; the lookup sends none."""
    client = getattr(http, "_client", None)
    cookies = getattr(client, "cookies", None)
    if cookies is not None:
        cookies.clear()


def _guard(
    config: AppConfig,
    client: str,
    users: UserStore,
    snapshot: _AllowlistSnapshot,
    address_hosts: dict[str, list[str]],
    clock,
    *,
    host: str | None = None,
    address: str | None = None,
    account_key=None,
    consent_at=None,
) -> None:
    """Fail closed unless every live authorisation still permits this dispatch."""
    try:
        live = load_config(config.config_path)
        if not live.sources.shodan_internetdb_enabled:
            raise _Cancelled("switched-off")
        if Path(live.watch.users_database).resolve() != Path(config.watch.users_database).resolve():
            raise _Cancelled("authorisation-changed")
        if state_path(live, client).resolve() != state_path(config, client).resolve():
            raise _Cancelled("authorisation-changed")
        if account_key is not None and (
            not live.sources.shodan_account_enabled
            or live.sources.shodan_api_key_file != config.sources.shodan_api_key_file
            or live.shodan_api_key() != account_key
        ):
            raise _Cancelled("authorisation-changed")
        if not consent_active(config, client, users=users, account=account_key is not None,
                              consent_at=consent_at):
            raise _Cancelled("switched-off")
        _, revision = read_allowlist(_allowlist_path(config, client), client)
        if revision != snapshot.revision:
            raise _Cancelled("authorisation-changed")
        keys = ()
        if host is not None:
            keys = (host.casefold(),)
        elif address is not None:
            keys = address_hosts.get(address, ())
        moment = clock()
        if any(
            snapshot.expiries.get(key) is not None
            and snapshot.expiries[key] <= moment
            for key in keys
        ):
            raise _Cancelled("authorisation-changed")
    except _Cancelled:
        raise
    except (CVEBeaconError, OSError, ValueError, TypeError):
        raise _Cancelled("authorisation-changed") from None


def _merge_fresh_cache(
    hosts: list[str],
    host_rows: list[dict],
    document: dict,
    results: list[dict],
    cached: int,
    moment: datetime,
) -> tuple[list[dict], list[dict], int]:
    """Keep fresh cached rows for attested hosts a partial run did not finish.

    Completed resolutions keep their new address mapping. A host whose
    resolution was interrupted keeps the mapping from the prior state, and its
    fresh ``ok`` or ``no-data`` rows are copied with their original query
    timestamps. Hosts no longer on the attested allowlist are dropped.
    """
    selected = {host.casefold(): host for host in hosts}
    merged_hosts = [row for row in host_rows if row["host"].casefold() in selected]
    known = {row["host"].casefold() for row in merged_hosts}
    for row in document["hosts"]:
        key = row["host"].casefold()
        if key in selected and key not in known:
            merged_hosts.append(
                {"host": selected[key], "addresses": list(row["addresses"])}
            )
            known.add(key)
    addresses = {address for row in merged_hosts for address in row["addresses"]}
    merged_results = list(results)
    present = {item["ip"] for item in merged_results}
    for item in document["results"]:
        if len(merged_results) >= MAX_ADDRESSES:
            break
        if (
            item["ip"] in addresses
            and item["ip"] not in present
            and item["status"] in {"ok", "no-data"}
            and _fresh(item["queried_at"], moment)
        ):
            merged_results.append(item)
            present.add(item["ip"])
            cached += 1
    return merged_hosts[:MAX_HOSTS], merged_results[:MAX_ADDRESSES], cached


def run_lookup(config: AppConfig, client: str, *, resolver=None, http=None,
               now: datetime | None = None, actor: str = "web-detect",
               account=False, consent_at=None,
               monotonic=time.monotonic,
               sleep=time.sleep) -> LookupSummary:
    """Resolve, filter, cache and query the allowlisted hosts for one client."""
    if account and consent_at is None:
        consent_at = account_consent_stamp(config, client)
    users = require_enabled(config, client, account=account, consent_at=consent_at)
    version = ACCOUNT_VERSION if account else DISCLOSURE_VERSION
    account_key = config.shodan_api_key() if account else None
    if account and not account_key:
        raise ExposureError("account-disabled", "Check the Shodan account key in Sources.")
    try:
        document = read_state(config, client, account=account)
    except ConfigurationError:
        # Corrupt cached results must never block a fresh permitted run.
        document = default_state(client)
    moment = _utc(now)
    started = monotonic()

    def clock() -> datetime:
        return moment + timedelta(seconds=max(0.0, monotonic() - started))

    hosts, truncated_hosts, snapshot = _allowlisted_hosts(config, client, moment)
    _audit_row(config, "shodan_exposure_run_start", actor, {
        "key": client_key(client),
        "hosts": len(hosts),
        "disclosure": version,
        "status": "started",
    }, users=users, required=True)

    resolve = resolver or resolve_addresses
    pacer = _Pacer(PACE_SECONDS, monotonic=monotonic, sleep=sleep)
    if account:
        pacer.started()  # Leave a gap after a previous job released the shared lock.
    host_rows, unique, seen = [], [], set()
    address_hosts: dict[str, list[str]] = {}
    truncated_addresses = 0
    status = "ok"
    results, queried, cached, errors = [], 0, 0, 0
    codes: set[str] = set()
    stop_code = ""
    previous = {item["ip"]: item for item in document["results"]}

    def guard(host=None, address=None):
        authority = {"account_key": account_key, "consent_at": consent_at} if account else {}
        _guard(
            config, client, users, snapshot, address_hosts, clock,
            host=host, address=address, **authority,
        )

    def before_attempt(ip: str):
        def check(connect=None) -> None:
            # Check before waiting so a switched-off run stops at once, and
            # again after the wait so no request is sent after it changed.
            # The start is recorded only after the final check, just before
            # dispatch, so a slow check cannot shorten the next interval.
            guard(address=ip)
            pacer.wait()
            if connect is not None:
                guard(address=ip)
                pacer.started()
                connect()
            _clear_cookies(client_http)
            guard(address=ip)
            pacer.started()
        return check

    owned = http is None
    client_http = None
    try:
        try:
            for host in hosts:
                guard(host=host)
                try:
                    values = tuple(resolve(host))
                except _Cancelled:
                    raise
                except Exception:
                    errors += 1
                    codes.add("lookup-failed")
                    continue
                addresses = []
                for value in values:
                    canonical = public_address(value)
                    if canonical is None:
                        continue
                    if canonical not in addresses:
                        addresses.append(canonical)
                        owners = address_hosts.setdefault(canonical, [])
                        if host.casefold() not in owners:
                            owners.append(host.casefold())
                    if len(addresses) >= MAX_ADDRESSES_PER_HOST:
                        break
                if (len(addresses) >= MAX_ADDRESSES_PER_HOST
                        and len(values) > MAX_ADDRESSES_PER_HOST):
                    truncated_addresses += 1
                host_rows.append({"host": host, "addresses": addresses})
                for address in addresses:
                    if address not in seen:
                        if len(unique) >= MAX_ADDRESSES:
                            truncated_addresses += 1
                            continue
                        seen.add(address)
                        unique.append(address)

            if account and (truncated_hosts or truncated_addresses):
                errors += 1
                codes.add("selection-limited")
            for ip in unique:
                guard(address=ip)
                old = previous.get(ip)
                if (old is not None and old["status"] in {"ok", "no-data"}
                        and _fresh(old["queried_at"], moment)):
                    results.append(old)
                    cached += 1
                    continue
                if not account and client_http is None:
                    if owned:
                        client_http = HttpClient(
                            replace(
                                config.http,
                                retries=min(config.http.retries, MAX_RETRIES),
                            ),
                            monotonic=monotonic,
                            sleep=sleep,
                        )
                    else:
                        client_http = http
                attempts = [0]
                try:
                    if account:
                        result = _account_fetch(config, ip, account_key, before_attempt(ip), attempts)
                    else:
                        result = fetch(client_http, ip, before_attempt=before_attempt(ip), counter=attempts)
                except _Cancelled:
                    raise
                except _LookupFailure as exc:
                    errors += 1
                    codes.add(exc.code)
                    if account and exc.code in ACCOUNT_MESSAGES:
                        stop_code = exc.code
                    result = {"status": "error", "ports": [], "cpes": [], "hostnames": [],
                              "tags": [], "vulns": [], "detail": exc.code}
                except Exception:
                    errors += 1
                    codes.add("lookup-failed")
                    result = {"status": "error", "ports": [], "cpes": [], "hostnames": [],
                              "tags": [], "vulns": [], "detail": "lookup-failed"}
                finally:
                    if attempts[0]:
                        queried += 1
                if isinstance(result, dict):
                    result.update(ip=ip, queried_at=(clock() if account else moment).isoformat())
                else:
                    result = {"ip": ip, "queried_at": moment.isoformat()}
                if not _valid_result(result, account=account):
                    try:
                        oversized = _wire_size(result) > MAX_RESULT_BYTES
                    except (KeyError, TypeError, ValueError):
                        oversized = False
                    code = "response-too-large" if oversized else "invalid-response"
                    errors += 1
                    codes.add(code)
                    result = {
                        "status": "error", "ports": [], "cpes": [], "hostnames": [],
                        "tags": [], "vulns": [], "detail": code,
                        "ip": ip, "queried_at": moment.isoformat(),
                    }
                results.append(result)
                if stop_code:
                    break
        finally:
            if owned and client_http is not None:
                client_http.close()
    except _Cancelled as exc:
        status = "cancelled"
        codes = {exc.code}
    except BaseException:
        status = "partial"
        errors += 1
        codes.add("lookup-failed")
        raise
    else:
        if errors:
            status = "partial"
    finally:
        if status == "partial":
            host_rows, results, cached = _merge_fresh_cache(
                hosts, host_rows, document, results, cached, moment,
            )
        last_error = ""
        if status == "cancelled":
            last_error = next(iter(codes), "switched-off")
        elif errors:
            last_error = stop_code or (sorted(codes)[0] if codes else "lookup-failed")
        document.update(
            client=client,
            hosts=host_rows,
            results=results,
            last_run=moment.isoformat(),
            last_status=status,
            last_error=last_error,
        )
        storage_failed = False
        publication_error: BaseException | None = None
        try:
            try:
                _write_state(config, client, document, account=account)
            except (CVEBeaconError, OSError, ValueError, TypeError):
                storage_failed = True
                errors += 1
                codes.add("storage-failed")
                if status != "cancelled":
                    status = "partial"
            except BaseException as exc:
                storage_failed = True
                errors += 1
                codes.add("storage-failed")
                status = "partial"
                publication_error = exc
        finally:
            summary = LookupSummary(
                client=client, hosts=len(hosts), addresses=len(unique), queried=queried,
                cached=cached, results=sum(item["status"] == "ok" for item in results),
                errors=errors, truncated_hosts=truncated_hosts,
                truncated_addresses=truncated_addresses, status=status,
                message=ACCOUNT_MESSAGES.get(last_error, ""),
            )
            try:
                _audit_row(config, "shodan_exposure_run", actor, {
                    "key": client_key(client),
                    "status": summary.status,
                    "hosts": summary.hosts,
                    "addresses": summary.addresses,
                    "queried": summary.queried,
                    "cached": summary.cached,
                    "results": summary.results,
                    "errors": summary.errors,
                    "codes": sorted(codes),
                    "disclosure": version,
                }, users=users, required=True)
            except (CVEBeaconError, OSError, ValueError, TypeError) as exc:
                raise ExposureError(
                    "audit-failed",
                    "The host lookup could not be recorded",
                ) from exc
            if storage_failed:
                LOG.warning("Could not write the Shodan exposure results for this run")
        if publication_error is not None:
            raise publication_error
    return summary

def scheduled_run(config: AppConfig, client: str, *, actor: str = "web-detect") -> LookupSummary | None:
    """Run after a web detection only when both switches allow it."""
    if not is_enabled(config, client):
        return None
    return run_lookup(config, client, actor=actor)
