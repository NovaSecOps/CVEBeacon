"""Reconcile client inventory against completed, saved web observations."""

from dataclasses import dataclass, replace
from datetime import datetime, timedelta, timezone
import hashlib
import json
import logging
import os
from pathlib import Path
import re
import stat

from . import web_assets
from . import web_inventory_actions as actions
from .applicability import exact_cpe_version
from .config import WEB_SYNC_MODES, AppConfig, load_config
from .dashboard_inventory import _commit_change, _current, _publish, _revision
from .errors import CVEBeaconError, ConfigurationError, StateError
from .identity import normalize_asset, parse_purl, purl_string
from .inventory import MAX_CONTRACT_ROWS
from .inventory_journal import PARTS, pending_exists, recover, remove_file
from .managed_inventory import client_key, encode_records
from .models import Asset
from .private_storage import private_directory
from .sources.nvd import split_cpe23
from .web_endpoints import canonical_endpoint
from .web_inventory import (GENERIC_VENDORS, MAX_BYTES, UNSAFE_ID_TEXT, WEB_ASSET_ID, WEB_SYNC_SCHEMA,
                            WebCoverage, _timestamp, decode_json, matches_version, npm_purl, read_bytes, read_web_snapshot,
                            row_key, shown_versions, sync_identity_matches, valid_sync_identity, web_asset_id, web_associated,
                            web_decision)

LOG = logging.getLogger("cvebeacon")
MISSES_REQUIRED = 2
MODE_CHOICES = ("default", *WEB_SYNC_MODES)
REMOVAL_CHOICES = ("default", "off", "on")
STATE_WARNING = "Web inventory sync state could not be read. No sync changes were made."
SETTINGS_WARNING = "The client’s web inventory sync setting could not be read. No sync changes were made."
COVERAGE_WARNING = "Automatic changes are waiting for confirmed coverage of detected products."
RESULTS_WARNING = "Web inventory sync could not read the latest detection. No sync changes were made."
WRITE_WARNING = "Web inventory sync could not finish. Check storage and try again."
WAITING = "Run detection to check for inventory changes using the current web assets."
STALE = "The proposed change is no longer available. Review the latest inventory changes."
_RUN_ID = re.compile(r"[a-f0-9]{32}")
_DIGEST = re.compile(r"[a-f0-9]{64}")


class OwnerMismatch(ConfigurationError):
    def __init__(self):
        super().__init__("The managed inventory owner does not match this web client. No sync changes were made.")


def _now():
    return datetime.now(timezone.utc)


def _matches(pattern, value):
    return isinstance(value, str) and pattern.fullmatch(value) is not None


def mode_path(allowlist):
    return allowlist.with_suffix(".sync-mode")


@dataclass(frozen=True)
class Settings:
    mode_override: str
    removal_override: str
    mode: str
    remove_in_auto: bool

    @property
    def auto_remove(self):
        return self.mode == "auto" and self.remove_in_auto


def mode(config, allowlist):
    try:
        saved = decode_json(read_bytes(mode_path(allowlist), 128))
    except FileNotFoundError:
        saved = {}
    except (CVEBeaconError, OSError, ValueError):
        raise ConfigurationError(SETTINGS_WARNING) from None
    if (not isinstance(saved, dict) or set(saved) - {"mode", "auto_remove"}
            or saved.get("mode", "off") not in WEB_SYNC_MODES
            or type(saved.get("auto_remove", False)) is not bool):
        raise ConfigurationError(SETTINGS_WARNING)
    active = saved.get("mode", config.web.inventory_sync)
    remove = saved.get("auto_remove", config.web.inventory_auto_remove)
    return Settings(saved.get("mode", "default"),
                    ("on" if remove else "off") if "auto_remove" in saved else "default",
                    active, remove)


def _require_writable(config, client):
    from .client_archive import require_no_unfinished_archive

    require_no_unfinished_archive(config, client_key(client))


def save_mode(config, allowlist, client, value, removal, users, proof):
    if value not in MODE_CHOICES or removal not in REMOVAL_CHOICES:
        raise ConfigurationError("Select a valid sync mode and automatic removal setting.")
    _require_writable(config, client)
    path = mode_path(allowlist)
    old = mode(config, allowlist)
    if (old.mode_override, old.removal_override) == (value, removal):
        return
    def write(mode_value, removal_value):
        document = {}
        if mode_value != "default":
            document["mode"] = mode_value
        if removal_value != "default":
            document["auto_remove"] = removal_value == "on"
        if document:
            web_assets.replace_bytes(path, json.dumps(document).encode("ascii"))
        else:
            remove_file(path)

    changed = False
    previous_state = None
    try:
        with users.transaction() as db:
            try:
                actor = users.require_permission_in(db, proof, "manage_inventory")
                users.require_permission_in(db, proof, "view")
            except ConfigurationError as exc:
                raise PermissionError from exc
            detail = json.dumps({"client": client, "mode": value, "auto_remove": removal}, ensure_ascii=True)
            users._append_audit(db, "web_inventory_sync_mode:" + detail, actor.username,
                                _now().isoformat(), actor=actor.username)
            changed = True
            write(value, removal)
            new_mode = config.web.inventory_sync if value == "default" else value
            if old.mode != new_mode:
                # Returning to Auto must not revive work from a previous mode.
                state_file = state_path(config, client)
                try:
                    state = _read_state(state_file, client)
                    if state:
                        _encoded(state)
                except ConfigurationError:
                    if new_mode == "auto":
                        raise
                    # Corrupt state cannot authorize retries. Leave it for recovery
                    # without preventing the operator from disabling Auto.
                    state = None
                if state and state["binding"]:
                    previous_state = read_bytes(state_file)
                    _revoke_binding(state_file, state)
    except BaseException:
        if changed:
            write(old.mode_override, old.removal_override)
        if previous_state is not None:
            web_assets.replace_bytes(state_file, previous_state)
        raise


def state_path(config, client):
    return config.inventory_directory / f"{client_key(client)}.{web_assets.client_key(client)}.web-sync"


def _inventory_path(config, client):
    path = config.inventory_directory / f"{client_key(client)}.json"
    configured = config.inventory.path if config.inventory is not None else None
    try:
        if configured is not None and (path == configured or path.resolve() == configured.resolve()):
            raise ConfigurationError("Inventory sync is unavailable for a configured inventory file.")
    except (OSError, RuntimeError):
        raise ConfigurationError("The inventory path could not be resolved.") from None
    return path


def _empty_state(client):
    return _initial_state(web_assets.client_key(client))


def _initial_state(web_key):
    return {"client": web_key, "run": "", "blocked": "",
            "detecting": False, "confirmed": "", "binding": "", "applied": False, "entries": {}, "summary": None}


def _empty_entry(site, identity=None):
    return {"site": site, "identity": identity, "misses": 0, "since": None,
            "decision": "", "signature": "", "digest": ""}


def _read_state(path, client=None, *, legacy=False, raw=None):
    web_key = web_assets.client_key(client) if client is not None else path.stem.rsplit(".", 1)[-1]
    initial = _initial_state(web_key)
    try:
        state = decode_json(read_bytes(path) if raw is None else raw, max_items=MAX_CONTRACT_ROWS * 11 + 32)
        # Undo also revokes the staged copy. Its filename carries no client key.
        if client is None and path.name == PARTS["sync"] and isinstance(state, dict):
            if not _matches(_DIGEST, state.get("client")):
                raise ValueError
            initial["client"] = state["client"]
        if legacy and isinstance(state, dict) and _matches(_DIGEST, state.get("client")):
            if state["client"] != initial["client"]:
                return None
        if isinstance(state, dict):
            state.setdefault("binding", "")
        if isinstance(state, dict) and not state["binding"] and set(state) in (
                set(initial) - {"confirmed"}, set(initial) - {"confirmed", "detecting"}):
            state.setdefault("detecting", False)
            state["confirmed"] = ""
        if isinstance(state, dict) and "confirmed_at" in state:
            if not state.get("confirmed") or state["binding"]:
                raise ValueError
            _timestamp(state["confirmed_at"])
        if (not isinstance(state, dict) or set(state) - {"confirmed_at"} != set(initial)
                or state["client"] != initial["client"] or type(state["applied"]) is not bool
                or type(state["detecting"]) is not bool
                or (state["binding"] != "" and not _matches(_DIGEST, state["binding"]))
                or any(state[key] != "" and not _matches(_RUN_ID, state[key])
                       for key in ("run", "blocked", "confirmed"))
                or not isinstance(state["entries"], dict) or len(state["entries"]) > MAX_CONTRACT_ROWS):
            raise ValueError
        for identity, entry in state["entries"].items():
            older_entry = isinstance(entry, dict) and set(entry) == set(_empty_entry("")) - {"identity", "digest"}
            if older_entry:
                entry["identity"] = None
            if (not _matches(WEB_ASSET_ID, identity) or not isinstance(entry, dict)
                    or set(entry) | {"digest"} != set(_empty_entry(""))
                    or (entry.get("digest", "") != "" and not _matches(_DIGEST, entry["digest"]))
                    or not _matches(WEB_ASSET_ID, entry["site"])
                    or (entry["identity"] is not None and not valid_sync_identity(entry["identity"]))
                    or type(entry["misses"]) is not int or not 0 <= entry["misses"] <= MISSES_REQUIRED
                    or entry["decision"] not in ("", "ignore", "keep-version", "keep-removal")
                    or (entry["decision"] in ("ignore", "keep-version")
                        and not _matches(_DIGEST, entry["signature"]))
                    or (entry["decision"] in ("", "keep-removal") and entry["signature"] != "")
                    or (entry["since"] is None
                        and (entry["misses"] == MISSES_REQUIRED or entry["decision"] == "keep-removal"))):
                raise ValueError
            if entry["since"] is not None:
                _timestamp(entry["since"])
            if older_entry:
                # Retain the flag and decision while establishing a fresh streak.
                entry["misses"] = 0
        summary = state["summary"]
        if summary is not None:
            if (not isinstance(summary, dict) or set(summary) != {"at", "added", "updated", "removed"}
                    or any(type(summary[key]) is not int or not 0 <= summary[key] <= MAX_CONTRACT_ROWS
                           for key in ("added", "updated", "removed"))):
                raise ValueError
            _timestamp(summary["at"])
        if legacy:
            # Migrating an old inventory-wide file must not grant unattended publication.
            state["binding"] = ""
        return state
    except FileNotFoundError:
        return None
    except (CVEBeaconError, OSError, ValueError):
        raise ConfigurationError(STATE_WARNING) from None


def _revoke_binding(path, state):
    state["binding"] = ""
    if state["confirmed"]:
        state["confirmed_at"] = _now().isoformat()
    web_assets.replace_bytes(path, _encoded(state))


def _revoke_writes(state, untouched=()):
    # Only an append has rows that the person did not write.
    changed = bool(state["binding"])
    state["binding"] = ""
    retained = _web_rows(untouched)
    for identity, entry in state["entries"].items():
        if identity not in retained and entry.get("digest"):
            entry["digest"] = ""
            changed = True
    return changed


def personal_write(config, client, untouched):
    """Return the sync bytes for the same journal as a human inventory write."""
    path = state_path(config, client)
    state, _ = _load_state(path, client)
    if _revoke_writes(state, untouched):
        return path, _encoded(state)


def clear_restored_binding(path, *, staged=False):
    """Revoke both run and row authority inside the client or backup restore."""
    raw = read_bytes(path) if staged else None
    try:
        # Read before decoding so a transient failure cannot look like rejected state.
        state = _read_state(path, raw=raw if staged else read_bytes(path))
        if not state:
            return
        # A sync session must be able to encode the original state before applying it.
        _encoded(state)
    except OSError as exc:
        raise StateError("Web sync state could not be read. Restore is unfinished.") from exc
    except (ConfigurationError, StateError, ValueError):
        # Rejected state cannot authorize a retry. Preserve it for recovery.
        return
    if _revoke_writes(state):
        _revoke_binding(path, state)


def _load_state(path, client):
    state = _read_state(path, client)
    if state is not None:
        return state, None
    old_path = path.parent / f"{client_key(client)}.web-sync"
    state = _read_state(old_path, client, legacy=True)
    return (_empty_state(client), None) if state is None else (state, old_path)


def _encoded(state):
    data = json.dumps(state, ensure_ascii=True, separators=(",", ":")).encode("ascii")
    if len(data) > MAX_BYTES or len(state["entries"]) > MAX_CONTRACT_ROWS:
        raise ConfigurationError("Web inventory sync reached its storage limit.")
    return data


def manual_additions(config, client, rows):
    """Journal Products additions as personal, even before the first confirmed run."""
    manual = {}
    for item, _ in rows:
        identity = item["asset_id"]
        if not _matches(WEB_ASSET_ID, identity):
            continue
        site = item.get("site_id")
        # Older reviews without an endpoint need a positive observation before
        # counting misses. A product ID cannot also be its endpoint ID.
        if not _matches(WEB_ASSET_ID, site) or not valid_sync_identity(item.get("sync_identity")):
            manual[identity] = _empty_entry(identity)
        else:
            manual[identity] = _empty_entry(site, _association_inputs(item))
    path = state_path(config, client)
    state, _ = _load_state(path, client)
    if not manual and not state["binding"] and not state["entries"]:
        return None
    state["binding"] = ""
    state["entries"].update(manual)
    return path, _encoded(state)


@dataclass(frozen=True)
class Observation:
    id: str
    previous: str
    sites: dict
    products: dict
    failed: bool
    revision: str

    @property
    def complete(self):
        return not self.failed and all(site[-1] for site in self.sites.values())


def _observation(output, client, allowlist_revision, allowlisted, *, require_completion=False):
    from .dashboard_web import _review_metadata

    review_file = output.with_name(output.name + ".review.json")
    try:
        data = read_bytes(review_file)
        detail = decode_json(data)
        products, _, run = _review_metadata(detail, client)
        metadata = run and run.get("inventory_sync")
        if metadata is None or (run and run.get("review_truncated")):
            return None
        if require_completion and _timestamp(run.get("ended_at")) < _timestamp(run.get("started_at")):
            raise ValueError
        if isinstance(metadata, dict) and ("schema" not in metadata
                                          or type(metadata["schema"]) is int and metadata["schema"] == 1):
            return None  # Earlier producers could mark incomplete pages complete.
        if (not isinstance(metadata, dict)
                or set(metadata) != {"schema", "id", "previous", "allowlist", "sites"}
                or type(metadata["schema"]) is not int or metadata["schema"] != WEB_SYNC_SCHEMA
                or not _matches(_RUN_ID, metadata["id"])
                or (metadata["previous"] != "" and not _matches(_RUN_ID, metadata["previous"]))
                or metadata["previous"] == metadata["id"] or not _matches(_DIGEST, metadata["allowlist"])
                or not isinstance(metadata["sites"], dict) or not 1 <= len(metadata["sites"]) <= 1000):
            raise ValueError
        if metadata["allowlist"] != allowlist_revision:
            return None
        sites = metadata["sites"]
        asset_count = len(allowlisted)
        if (asset_count != len(sites) or run.get("asset_count") != asset_count
                or run.get("products_recognized") != len(products)):
            raise ValueError
        for identity, endpoint in sites.items():
            if (not isinstance(endpoint, list) or len(endpoint) != 5
                    or endpoint[0] not in ("http", "https")
                    or not isinstance(endpoint[1], str) or not 0 < len(endpoint[1]) <= 253
                    or UNSAFE_ID_TEXT.search(endpoint[1])
                    or type(endpoint[2]) is not int or not 1 <= endpoint[2] <= 65535
                    or not isinstance(endpoint[3], str) or not endpoint[3].startswith("/")
                    or len(endpoint[3]) > 2048 or UNSAFE_ID_TEXT.search(endpoint[3])
                    or type(endpoint[4]) is not bool
                    or identity != web_asset_id(client, *endpoint[:4])):
                raise ValueError
        if {tuple(endpoint[:4]) for endpoint in sites.values()} != {
                canonical_endpoint(entry) for entry in allowlisted}:
            raise ValueError
        failed = run["status"] == "failed"
        complete_count = sum(site[-1] for site in sites.values())
        if (complete_count > min(run["fetched_count"], asset_count - run.get("analysis_stopped", 0),
                                 asset_count - run.get("fingerprint_stopped", 0))
                or (complete_count and failed)
                or (complete_count == asset_count and run.get("fingerprint_error"))):
            raise ValueError
        by_id = {}
        for item in products:
            identity, site = item.get("asset_id"), item.get("site_id")
            inputs = item.get("sync_identity")
            if (not _matches(WEB_ASSET_ID, identity) or not _matches(WEB_ASSET_ID, site)
                    or identity == site or identity in by_id or site not in sites
                    or item.get("hostname") != sites[site][1] or type(item.get("inventory")) is not bool
                    or not isinstance(item.get("vendor"), str) or not item["vendor"]
                    or not isinstance(item.get("product"), str)
                    or not sync_identity_matches(inputs, item)
                    or identity != web_asset_id(client, *sites[site][:4], *inputs)):
                raise ValueError
            by_id[identity] = item
        return Observation(metadata["id"], metadata["previous"], sites, by_id, failed, _revision(data))
    except FileNotFoundError:
        return None
    except (CVEBeaconError, OSError, ValueError, KeyError):
        raise ConfigurationError(RESULTS_WARNING) from None


def _config_revision(config):
    # Include file identity and edit time, so restoring the same settings after
    # a mode change does not restore permission to publish an older detection.
    # Large and linked files are fine here. The settings editor is stricter.
    # Never wait on a pipe: this also runs inside the account transaction.
    def opener(path, flags):
        return os.open(path, flags | getattr(os, "O_NONBLOCK", 0))

    with open(config.config_path, "rb", opener=opener) as handle:
        info = os.fstat(handle.fileno())
        if not stat.S_ISREG(info.st_mode):
            raise OSError("The configuration is not a regular file")
        content = hashlib.sha256(handle.read()).hexdigest()
    return f"{content}:{info.st_dev}:{info.st_ino}:{info.st_mtime_ns}:{info.st_ctime_ns}"


def settled_revision(config):
    """Return the revision of the settings on disk, or "" if they differ from the loaded ones."""
    from .dashboard_config import _VALIDATING

    try:
        revision = _config_revision(config)
        token = _VALIDATING.set(True)
        try:
            current = load_config(config.config_path)
        finally:
            _VALIDATING.reset(token)
        if current != config or _config_revision(config) != revision:
            return ""
        return revision
    except (CVEBeaconError, OSError, ValueError):
        return ""


def _binding(state, observation, inventory, profile, config_revision):
    """Bind the parent decision to the exact review, inventory (including absence) and sync state."""
    digest = hashlib.sha256(b"web-matching-v3\0")
    digest.update(_encoded({**state, "binding": ""}))
    digest.update(observation.revision.encode("ascii"))
    digest.update(_revision(inventory).encode("ascii"))
    digest.update(config_revision.encode("ascii"))
    digest.update(profile["name"].encode("utf-8"))
    return digest.hexdigest()


def _legacy_association(client, identity, row, endpoints):
    # Old managed rows saved the hostname only. Recompute the full product ID
    # before treating any of those rows as belonging to a particular endpoint.
    vendors = {row.vendor}
    if row.vendor == row.product:
        vendors.update(GENERIC_VENDORS)
    for site, endpoint in endpoints.get(row.system_id, ()):
        for vendor in vendors:
            inputs = [vendor, row.product]
            if valid_sync_identity(inputs) and identity == web_asset_id(client, *endpoint[:4], *inputs):
                return site, inputs
    return None


def _association_inputs(item):
    # A legacy vendor/product ID alone cannot establish npm scope on a later miss.
    if item.get("package"):
        return ["npm\0" + item["package"], ""]
    return item["sync_identity"]


def _verified_association(client, identity, row, entry, endpoint):
    inputs = entry["identity"]
    if not endpoint or endpoint[1] != row.system_id or not inputs:
        return False
    vendor, product = inputs
    if "\0" not in vendor:
        return (identity == web_asset_id(client, *endpoint[:4], *inputs)
                and web_associated(dict(hostname=endpoint[1], vendor=vendor, product=product), row))
    parts = vendor.split("\0")
    key = row_key(row)
    if not key:
        return False
    if parts[0] == "npm":
        if key[0] != npm_purl(parts[1], ""):
            return False
        if identity == web_asset_id(client, *endpoint[:4], row.vendor, row.product):
            return True
    elif tuple(parts) != key[0]:
        return False
    return identity == web_asset_id(client, *endpoint[:4], *inputs)


def _web_rows(assets):
    return {base: row for row in assets
            if row.asset_id.endswith(actions.MANUAL_SUFFIX)
            and _matches(WEB_ASSET_ID, base := row.asset_id[:-len(actions.MANUAL_SUFFIX)])}


def _advance(state, observation, client, web_rows, applied_at):
    repeated = observation.id == state["run"]
    endpoints = {}
    for site, endpoint in observation.sites.items():
        endpoints.setdefault(endpoint[1], []).append((site, endpoint))
    entries = state["entries"]
    confirmed = not repeated and state["confirmed"] == observation.id
    continuity = observation.previous == state["run"]
    for identity in entries.keys() | web_rows.keys():
        entry = entries.get(identity)
        item = observation.products.get(identity)
        row = web_rows.get(identity)
        # Only an unchanged Auto write or explicitly handed-over row carries authority forward.
        digest = entry.get("digest", "") if entry and row else ""
        if digest and digest != actions.digest([row]):
            digest = ""
        if item is not None:
            site = item["site_id"]
            if row is not None and not web_associated(item, row):
                if entry and entry["decision"] and _verified_association(
                        client, identity, row, entry, observation.sites[site]):
                    entry.update(misses=0, digest=digest)
                else:
                    entries[identity] = _empty_entry(site)
                continue
            if entry is None or entry["site"] != site:
                entry = entries[identity] = _empty_entry(site)
            entry.update(identity=_association_inputs(item), misses=0, digest=digest)
            if entry["decision"] != "keep-removal":
                entry["since"] = None
            continue
        if repeated and (row is None or entry is None):
            continue
        if row is None:
            if not entry["decision"]:
                entries.pop(identity)
            else:
                entry["digest"] = ""
            continue
        # A cleared association needs positive evidence. Reconstructing it from
        # the replacement's display names would restart misses on the wrong row.
        if entry is not None and entry["identity"] is None and entry["since"] is None:
            continue
        if entry is None or entry["identity"] is None:
            association = _legacy_association(client, identity, row, endpoints)
            if association is None or (entry is not None and entry["site"] != association[0]):
                continue
            site, inputs = association
            entry = entries.setdefault(identity, _empty_entry(site))
            entry["identity"] = inputs
            if confirmed:
                entry["misses"] = 0
        endpoint = observation.sites.get(entry["site"])
        if endpoint and not _verified_association(client, identity, row, entry, endpoint):
            entries[identity] = _empty_entry(entry["site"])
            continue
        # A filename or generic banner could only have been added by hand.
        entry["digest"] = "" if entry["identity"][0] in GENERIC_VENDORS else digest
        if not observation.failed and endpoint and endpoint[-1]:
            if confirmed:
                misses = entry["misses"] if continuity else 0
                entry["misses"] = min(MISSES_REQUIRED, misses + 1)
                if entry["misses"] == MISSES_REQUIRED and entry["since"] is None:
                    entry["since"] = applied_at.isoformat()
        elif confirmed:
            entry["misses"] = 0
    if repeated:
        return
    state.update(blocked="", confirmed="", binding="", applied=False)
    if confirmed:
        state["run"] = observation.id


@dataclass(frozen=True)
class Proposal:
    kind: str
    product: str
    site: str
    old: Asset | None
    new: Asset | None
    site_id: str
    signature: str
    token: str
    since: datetime | None = None
    due: datetime | None = None
    kept: bool = False
    can_remove: bool = False
    manual: bool = False


def _proposal(run_id, kind, identity, site_id, product, site, old=None, new=None, *,
              since=None, due=None, kept=False, can_remove=False, manual=False):
    signature = actions.digest([asset for asset in (old, new) if asset is not None])
    token = hashlib.sha256(json.dumps(
        [run_id, kind, identity, signature, kept, can_remove],
        separators=(",", ":")).encode("ascii")).hexdigest()
    return Proposal(kind, product, site, old, new, site_id, signature, token, since, due, kept, can_remove, manual)


def _version_update(item, old):
    decision = web_decision(item)
    version = decision.version
    if not version or matches_version(old.version, [version]) or len(set(shown_versions(item, decision))) != 1:
        return None
    try:
        version = actions.typed_version(version)
        purl = purl_string(parse_purl(old.purl)._replace(version=version)) if old.purl else ""
        cpe = old.cpe
        if cpe and split_cpe23(cpe)[3] not in {"*", "-"}:
            cpe = exact_cpe_version(cpe, version)
        return normalize_asset(replace(old, version=version, purl=purl, cpe=cpe))
    except ValueError:
        return None


def ignored_products(config, client):
    state, _ = _load_state(state_path(config, client), client)
    return {key for key, entry in state["entries"].items() if entry["decision"] == "ignore"}


def _addition(observation, identity, item, client, coverage, decision, *, review=False):
    status = coverage.classify(item, decision)[0]
    if status != "ready" and not (review and status == "review" and actions.blank_candidate(item)):
        return None
    try:
        new = actions.build_row(item, client, decision.version)
    except actions.RowRefused:
        return None
    return _proposal(observation.id, "add", identity, item["site_id"],
                     item.get("name") or item["product"], item["hostname"], new=new)


def _snapshots(client, output):
    try:
        return actions.snapshot_index(client, *read_web_snapshot(output, preserve_client=True))
    except (CVEBeaconError, OSError, ValueError):
        return {}


def _site_product(change):
    asset = change.new or change.old
    return asset.system_id.casefold(), row_key(asset)[0]


def _product_changes(observation, entries, profile, coverage, web_rows, automatic, conflicts):
    if observation.failed:
        return {}
    proposals = {}
    for identity, item in observation.products.items():
        row = web_rows.get(identity)
        entry = entries.get(identity)
        name = item.get("name") or item.get("product") or identity
        if row is not None:
            if not web_associated(item, row):
                continue
            updated = _version_update(item, row)
            if updated is None:
                continue
            proposal = _proposal(observation.id, "update", identity, item["site_id"],
                                 name, item["hostname"], row, updated, manual=not entry["digest"])
            decision = "keep-version"
        else:
            observed = web_decision(item)
            proposal = _addition(observation, identity, item, profile["name"], coverage, observed,
                                 review=not automatic)
            if proposal is None:
                if existing := item["plain_match"]:
                    conflicts.add(existing)
                continue
            decision = "ignore"
        if entry and entry["decision"]:
            if (not observation.complete or (entry["decision"], entry["signature"]) == (decision, proposal.signature)
                    or decision == entry["decision"] == "ignore" and not proposal.new.version):
                continue
        proposals[identity] = proposal

    # Auto can move a chain of versions together. Manual decisions move just one row.
    moving = {p.old.asset_id for p in proposals.values() if automatic and p.old and not p.manual}
    blocked = set()
    for identity, change in sorted(proposals.items(), key=lambda pair: pair[1].kind == "add"):
        duplicate = coverage.reserve(observation.products[identity], change.new, () if change.manual else moving)
        if duplicate:
            if change.old:
                conflicts.add(duplicate)
                blocked.add(_site_product(change))
            del proposals[identity]
    for identity, change in list(proposals.items()):
        if change.old and _site_product(change) in blocked:
            del proposals[identity]
        elif identity in entries and entries[identity]["decision"]:
            entries[identity].update(decision="", signature="", since=None)
    return proposals


def _missing_products(observation, state, web_rows, grace, client):
    proposals = {}
    for identity, row in web_rows.items():
        entry = state["entries"].get(identity)
        if entry is None or entry["since"] is None or (observation and identity in observation.products):
            continue
        site = entry["site"]
        endpoint = observation.sites.get(site) if observation else None
        kept = entry["decision"] == "keep-removal"
        can_remove = bool(_verified_association(client, identity, row, entry, endpoint) and observation.complete
                          and entry["misses"] == MISSES_REQUIRED)
        since = _timestamp(entry["since"])
        try:
            due = since + timedelta(days=grace)
        except OverflowError:
            raise ConfigurationError(STATE_WARNING) from None
        proposals[identity] = _proposal(
            observation.id if observation else state["run"], "remove", identity, site, row.product, row.system_id, old=row,
            since=since, due=due, kept=kept, can_remove=can_remove, manual=not entry.get("digest"))
    return proposals


@dataclass
class Session:
    config: AppConfig
    settings: Settings
    client: str
    path: Path
    state_file: Path
    legacy_path: Path | None
    profile: dict
    previous: bytes | None
    assets: list[Asset]
    state: dict
    evidence: Observation | None
    proposals: dict
    before: bytes
    now: datetime
    coverage_deferred: bool = False
    conflicts: tuple = ()
    bound: bool = False
    config_revision: str = ""

    @property
    def manual_rows(self):
        entries = self.state["entries"]
        return [(key, row) for key, row in _web_rows(self.assets).items()
                if not (digest := entries.get(key, {}).get("digest")) or digest != actions.digest([row])]

    def handover_issue(self, key, row):
        if not self.evidence or not self.evidence.complete:
            return "Run a complete detection first."
        item = self.evidence.products.get(key)
        if not item or not web_associated(item, row):
            return "Not detected at the original site with this product identity."

    def handover(self, rows):
        if not rows or any(self.handover_issue(key, row) for key, row in rows.items()):
            raise ConfigurationError(STALE)
        for key, row in rows.items():
            self.state["entries"][key].update(digest=actions.digest([row]), decision="", signature="", since=None)
        self.state["binding"] = ""  # Wait for the next detection before any automatic change.
        self._save_decision("handover", asset_ids=list(rows))

    def _refresh_binding(self):
        self.state["binding"] = (
            _binding(self.state, self.evidence, self.previous, self.profile, self.config_revision)
            if self.bound else "")

    def save_observations(self):
        self._refresh_binding()
        data = _encoded(self.state)
        if data != self.before or self.legacy_path is not None:
            _require_writable(self.config, self.client)
            private_directory(self.path.parent, owner_only=True)
            web_assets.replace_bytes(self.state_file, data)
            self.finish_migration()

    def finish_migration(self):
        if self.legacy_path is not None:
            remove_file(self.legacy_path)

    def removal_due(self, change):
        return (self.settings.auto_remove and change.kind == "remove" and change.can_remove and not change.manual
                and not change.kept and change.due <= self.now)

    def require(self, identity, token):
        proposal = self.proposals.get(identity)
        if proposal is None or proposal.token != token:
            raise ConfigurationError(STALE)
        return proposal

    def _require_current_settings(self):
        """Refuse an automatic change once other settings have been saved.

        This runs inside the account transaction that also covers a settings
        save, so either the save or this change comes first, never both at once.
        """
        try:
            current = _config_revision(self.config)
        except OSError:
            current = ""
        if not self.config_revision or current != self.config_revision:
            raise ConfigurationError(STALE)

    def commit(self, selected, operation, *, automatic=False):
        """Publish selected inventory changes and their state in the same journal."""
        current = {asset.asset_id: asset for asset in self.assets}
        counts = {"added": 0, "updated": 0, "removed": 0}
        for identity, change in selected.items():
            if change.kind == "remove":
                current.pop(change.old.asset_id)
                self.state["entries"].pop(identity)
                counts["removed"] += 1
            else:
                current[change.new.asset_id] = change.new
                item = self.evidence.products[identity]
                entry = self.state["entries"][identity] = _empty_entry(change.site_id, _association_inputs(item))
                if automatic:
                    entry["digest"] = actions.digest([change.new])
                counts["added" if change.kind == "add" else "updated"] += 1
        if len(current) > MAX_CONTRACT_ROWS:
            raise ConfigurationError("This inventory would exceed 100,000 rows. Select fewer products.")
        detail = {"sync": counts} if automatic else {"asset_id": next(iter(selected))}
        if automatic:
            self.state["summary"] = {"at": self.now.isoformat(), **counts}
        # Stage the new revision alongside the inventory. Manual edits require fresh detection.
        self.state["binding"] = ""
        if automatic and self.bound:
            data = encode_records(current.values()) if current else None
            self.state["binding"] = _binding(self.state, self.evidence, data, self.profile, self.config_revision)
        private_directory(self.path.parent, owner_only=True)
        _publish(self.config, self.path, self.profile, self.previous, list(current.values()), operation,
                 sync=(self.state_file, _encoded(self.state)), sync_client=self.client,
                 detail=detail, system=automatic,
                 before_commit=self._require_current_settings if automatic else None)
        self.finish_migration()

    def automatic_changes(self):
        """Project coverage and eligible changes without publishing them."""
        selected = {identity: change for identity, change in self.proposals.items()
                    if self.removal_due(change) or (change.kind == "update" and not change.manual
                                                    and not self.state["applied"])}
        if selected:
            self.select_additions(selected)
        elif not self.state["applied"] and not (self.config.inventory and self.config.inventory.web_snapshots):
            # Nothing displaced a row. The original reservations are still valid.
            selected = {key: change for key, change in self.proposals.items() if change.kind == "add"}
        return selected

    def apply_auto(self):
        if not self.bound or self.evidence is None or not self.evidence.complete:
            raise ConfigurationError(STALE)
        selected = self.automatic_changes()
        if selected and not self.state["applied"]:
            # A newer detection may start before a failed publication can retry.
            # Keep this observation and its original grace date across that gap.
            self.save_observations()
        self.state["applied"] = not self.coverage_deferred
        if selected:
            self.commit(selected, "web-sync-auto", automatic=True)
            for identity in selected:
                self.proposals.pop(identity, None)
        else:
            self.save_observations()

    def select_additions(self, selected):
        projected = {asset.asset_id: asset for asset in self.assets}
        for change in selected.values():
            if change.kind == "remove":
                projected.pop(change.old.asset_id)
            else:
                projected[change.new.asset_id] = change.new
        # Auto never substitutes a managed Add for an expected snapshot.
        # Review can still offer that explicit choice when proof is missing.
        if self.config.inventory is not None and self.config.inventory.web_snapshots:
            self.defer_uncovered_changes(selected, projected)
            return
        coverage = WebCoverage(self.client, projected.values(), products=self.evidence.products.values())
        previous = WebCoverage(self.client, self.assets, products=self.evidence.products.values()) if self.state["applied"] else None
        for identity, item in self.evidence.products.items():
            decision = web_decision(item)
            if previous is not None and not previous.covering(item, decision):
                continue  # This run already applied additions unrelated to the due removals.
            proposal = _addition(self.evidence, identity, item, self.profile["name"], coverage, decision)
            entry = self.state["entries"].get(identity)
            if proposal and (entry is None or (entry["decision"], entry["signature"])
                             != ("ignore", proposal.signature)) and not coverage.reserve(item, proposal.new):
                selected[identity] = proposal

    def defer_uncovered_changes(self, selected, projected):
        _, output = web_assets.read_paths(self.config, self.client)
        coverage = WebCoverage(self.client, projected.values(), _snapshots(self.client, output),
                               products=self.evidence.products.values(), require_same_site=True)
        displaced = WebCoverage(self.client, (change.old for change in selected.values()),
                                require_same_site=True)
        # Updates of the same product at a site may depend on one another.
        # A deferred update cannot serve as the replacement for another version.
        blocked = set()
        uncovered = False
        for item in self.evidence.products.values():
            decision = web_decision(item)
            if not item["inventory"] or coverage.covering(item, decision):
                continue
            uncovered = True
            for asset_id in displaced.covering(item, decision):
                blocked.add(_site_product(selected[asset_id.removesuffix(actions.MANUAL_SUFFIX)]))
        if uncovered:
            for key, change in list(selected.items()):
                if change.kind == "remove" or _site_product(change) in blocked:
                    selected.pop(key)
                    self.coverage_deferred = True

    def decide(self, identity, token, action):
        proposal = self.require(identity, token)
        if action == "keep-removal":
            allowed = proposal.kind == "remove" and not proposal.kept
        elif action == "reconsider":
            allowed = proposal.kind == "remove" and proposal.kept
        elif action == "remove":
            allowed = proposal.kind == "remove" and proposal.can_remove
        else:
            allowed = (self.settings.mode == "review" or proposal.manual) and (proposal.kind, action) in {
                ("add", "ignore"), ("update", "keep-version"), ("update", "update"),
            }
        if not allowed:
            raise ConfigurationError(STALE)
        if action in {"update", "remove"}:
            self.commit({identity: proposal}, "web-sync-" + action)
            return
        item = self.evidence.products.get(identity) if self.evidence is not None else None
        entry = self.state["entries"].setdefault(
            identity, _empty_entry(proposal.site_id, _association_inputs(item) if item else None))
        entry.update(decision="" if action == "reconsider" else action,
                     signature=proposal.signature if action in {"ignore", "keep-version"} else "")
        if action in {"keep-version", "keep-removal"}:
            entry["digest"] = ""
        self._refresh_binding()
        self._save_decision(action, asset_id=identity)

    def _save_decision(self, action, **detail):
        private_directory(self.path.parent, owner_only=True)
        _commit_change(self.config, "web_inventory_sync_" + action.replace("-", "_"), self.path.stem,
                       {"client": self.profile["name"], **detail},
                       {"sync": (self.state_file, _encoded(self.state))}, sync_client=self.client)
        self.finish_migration()


def session(config, client, *, confirmed_only=False):
    """Build a view of saved evidence. Publishing it requires the operation lock."""
    from .dashboard_web import _owned_inventory

    if confirmed_only:
        state = _read_state(state_path(config, client), client)
        if not state or not state["binding"] or state["detecting"] or state["blocked"]:
            return None
        legacy_path = None
    allowlist, output = web_assets.read_paths(config, client)
    document, revision = web_assets.read_allowlist(allowlist, client)
    client = document["client"]
    settings = mode(config, allowlist)
    if not config.managed_inventory or (confirmed_only and (settings.mode != "auto" or not document["assets"])):
        return None
    path = _inventory_path(config, client)
    try:
        profile, previous, assets = _owned_inventory(config, client)
    except OwnerMismatch:
        if confirmed_only:
            return None
        raise
    state_file = state_path(config, client)
    if not confirmed_only:
        state, legacy_path = _load_state(state_file, client)
    before = _encoded(state)
    observation = None
    if not state["detecting"]:
        observation = _observation(output, client, revision, document["assets"])
    now = _now()
    proposals = {}
    web_rows = _web_rows(assets)
    conflicts = set()
    if observation is not None and (observation.id == state["blocked"]
                                    or (state["confirmed"] and observation.id != state["confirmed"])):
        observation = None
    config_revision = _config_revision(config) if settings.mode == "auto" and state["binding"] else ""
    bound = bool(config_revision and not legacy_path and not state["blocked"]
                 and observation and observation.complete
                 and observation.id == (state["confirmed"] or state["run"])
                 and state["binding"] == _binding(state, observation, previous, profile, config_revision))
    if confirmed_only and not bound:
        return None
    if observation is not None:
        confirmed_at = state.pop("confirmed_at", None)
        flag_time = _timestamp(confirmed_at) if confirmed_at else now
        _advance(state, observation, client, web_rows, flag_time)
        snapshots_on = config.inventory is not None and config.inventory.web_snapshots
        if settings.mode in {"review", "auto"}:
            snapshots = _snapshots(client, output) if snapshots_on else {}
            coverage = WebCoverage(client, assets, snapshots, products=observation.products.values())
            proposals = _product_changes(observation, state["entries"], profile, coverage, web_rows,
                                         settings.mode == "auto", conflicts)
        conflicts.update(row.asset_id for key, row in web_rows.items()
                         if not state["entries"].get(key, {}).get("identity"))
    proposals.update(_missing_products(observation, state, web_rows, config.web.removal_grace_days, client))
    return Session(config, settings, client, path, state_file, legacy_path, profile, previous, assets,
                   state, observation, proposals, before, now, conflicts=tuple(sorted(conflicts)), bound=bound,
                   config_revision=config_revision)


def inspect(config, client):
    """Project saved evidence for display, including deferred snapshot coverage."""
    if pending_exists(config.inventory_directory):
        raise ConfigurationError(STATE_WARNING)
    current = session(config, client)
    if current and current.settings.mode == "auto" and current.evidence:
        changes = current.proposals.values()
        if any(current.removal_due(change) or change.kind == "update" for change in changes):
            current.automatic_changes()
        if config.inventory and config.inventory.web_snapshots and any(p.kind == "add" for p in changes):
            current.coverage_deferred = True
    if pending_exists(config.inventory_directory):
        raise ConfigurationError(STATE_WARNING)
    return current


def detection_started(config, client, run_id):
    """Prevent an interrupted detection from making an older review actionable."""
    from .dashboard_web import _owned_inventory

    _require_writable(config, client)
    try:
        recover(config.inventory_directory, config.watch.users_database)
        if config.managed_inventory:
            try:
                _inventory_path(config, client)
                _owned_inventory(config, client)
            except OwnerMismatch:
                return None
            except ConfigurationError:
                # Still disarm pending work if inventory is temporarily unreadable.
                pass
        path = state_path(config, client)
        state, legacy_path = _load_state(path, client)
        if state["detecting"] or state["blocked"] or state["confirmed"]:
            for entry in state["entries"].values():
                entry["misses"] = 0
        revision = settled_revision(config)
        state.pop("confirmed_at", None)
        state.update(detecting=True, blocked=run_id, confirmed="", binding="")
        private_directory(path.parent, owner_only=True)
        web_assets.replace_bytes(path, _encoded(state))
        if legacy_path is not None:
            remove_file(legacy_path)
        return revision
    except (CVEBeaconError, OSError, ValueError):
        raise ConfigurationError(WRITE_WARNING) from None


def reconcile_locked(config, client):
    """Retry a confirmed Auto publication or due removal under the caller's operation lock."""
    _require_writable(config, client)
    recover(config.inventory_directory, config.watch.users_database)
    if not config.managed_inventory:
        return
    current = session(config, client, confirmed_only=True)
    if (current is not None and current.evidence.complete
            and (not current.state["applied"] or any(map(current.removal_due, current.proposals.values())))):
        current.apply_auto()


def detection_finished(config, client, run_id, revision):
    """Record detection completion while the caller holds the inventory operation lock."""
    from .dashboard_web import _client_profile

    if revision is None:
        return
    _require_writable(config, client)
    try:
        recover(config.inventory_directory, config.watch.users_database)
        allowlist, output = web_assets.paths(config, client)
        document, allowlist_revision = web_assets.read_allowlist(allowlist, client)
        observation = _observation(output, client, allowlist_revision, document["assets"], require_completion=True)
        path = state_path(config, client)
        state = _read_state(path, client)
        if not (state and state["detecting"] and state["blocked"] == run_id and state["run"] != run_id
                and observation is not None and observation.id == run_id):
            raise ConfigurationError(RESULTS_WARNING)
        # Save the parent-confirmed review before attempting the separate inventory transaction.
        state.update(detecting=False, blocked="", confirmed=run_id, binding="")
        if (config.managed_inventory and observation.complete and revision
                and mode(config, allowlist).mode == "auto"):
            try:
                current_revision = _config_revision(config)
            except (CVEBeaconError, OSError, ValueError):
                current_revision = ""
            if current_revision == revision:
                inventory = _inventory_path(config, client)
                profile = _client_profile(config, client)
                state["binding"] = _binding(state, observation, _current(inventory), profile, revision)
        if not state["binding"]:
            # A failed observation save must leave a stable manual deadline.
            # Bound Auto retries still start grace when they apply the observation.
            state["confirmed_at"] = _now().isoformat()
        web_assets.replace_bytes(path, _encoded(state))
        if state["binding"]:
            reconcile_locked(config, client)
            return
        current = session(config, client)
        if current is not None:
            current.save_observations()
    except (CVEBeaconError, OSError, ValueError):
        LOG.warning(WRITE_WARNING)
