"""Private client profiles and inventories shared by dashboard and scans."""

from __future__ import annotations

from dataclasses import asdict
from datetime import datetime, timezone
import hashlib
import json
import logging
from pathlib import Path
import re
import unicodedata

from .errors import ConfigurationError, InventoryValidationError, StateError, ValidationIssue
from .private_storage import private_directory
from .inventory_journal import (
    ARCHIVE, MARKER, PARTS, SYNC_STATE_NAME, UNASSIGNED_KEY, UNREADABLE_LISTS,
    pending_exists, recover, stage_change, sync_directory,
)
from .web_assets import client_key as web_client_key, client_label
from .web_inventory import MAX_BYTES, decode_json, read_bytes, read_contract

LOG = logging.getLogger("cvebeacon")
KEY = re.compile(r"[0-9a-f]{64}")
MANAGED_FILE = re.compile(
    r"(?:[0-9a-f]{64}(?:\.client|(?:\.[0-9]{8}T[0-9]{12}Z)?\.json)"
    r"|unassigned(?:\.[0-9]{8}T[0-9]{12}Z)?\.json)"
)
VERSION = re.compile(r"[0-9]{8}T[0-9]{12}Z")
HISTORY_LIMIT = 5


class ManagedInventoryCollision(InventoryValidationError):
    """An asset ID belongs to multiple inventory files."""

    def __init__(self, issues, asset_id=None):
        super().__init__(issues)
        self.asset_id = asset_id


class InventoryRevisionConflict(ConfigurationError):
    """The inventory changed after the caller prepared its candidate."""

    def __init__(self, message="This inventory changed. Review the current inventory before continuing."):
        super().__init__(message)


class InventoryPermissionDenied(ConfigurationError):
    """The writer lost inventory permissions before publication."""


def normalized_client(value):
    client_label(value)
    return client_label(unicodedata.normalize("NFKC", value).strip())


def client_key(value):
    """Normalize managed names without changing existing web asset filenames."""
    return web_client_key(normalized_client(value))


def inventory_owner(name):
    """Distinguish a client named No client from the unassigned list."""
    return f"Client “{name}”" if name.casefold() == "no client" else name or "No client"


def _names(directory):
    try:
        if directory.is_symlink():
            LOG.warning("Skipping managed inventory storage because it is a symbolic link.")
            return ()
        return tuple(directory.iterdir())
    except PermissionError:
        raise StateError(UNREADABLE_LISTS) from None
    except FileNotFoundError:
        return ()
    except NotADirectoryError:
        LOG.warning("Skipping managed inventory storage because the inventory storage is not a directory.")
        return ()


def is_managed_file(path):
    return MANAGED_FILE.fullmatch(path.name) is not None or is_web_sync_file(path)


def is_managed_storage_name(name, *, ignore_case=False):
    """Whether managed storage reads, writes, archives, prunes or recovers this file name."""
    if ignore_case:
        # A case-insensitive filesystem aliases these names, so reserve every
        # ASCII spelling without changing how stored files are enumerated.
        flags = re.IGNORECASE | re.ASCII
        return (
            re.fullmatch(MANAGED_FILE.pattern, name, flags) is not None
            or re.fullmatch(SYNC_STATE_NAME.pattern, name, flags) is not None
            or any(re.fullmatch(re.escape(value), name, flags) is not None
                   for value in (MARKER, *PARTS.values()))
        )
    return is_managed_file(Path(name)) or name == MARKER or name in PARTS.values()


def is_web_sync_file(path):
    return SYNC_STATE_NAME.fullmatch(path.name) is not None


def inventory_files(directory, *, configured=None):
    return sorted(
        path for path in _names(directory)
        if (path != configured and path.suffix == ".json"
            and (KEY.fullmatch(path.stem) or path.name == f"{UNASSIGNED_KEY}.json"))
    )


def has_managed_inventory(directory):
    return bool(inventory_files(directory))


def has_managed_storage(directory):
    return pending_exists(directory) or any(MANAGED_FILE.fullmatch(path.name) for path in _names(directory))


def read_inventory(data, *, client=None, preserve_client=False):
    assets = read_contract(data, preserve_client=preserve_client)
    label = assets[0].client
    if not label or any(asset.client != label for asset in assets) or (client is not None and label != client):
        raise ValueError("inventory rows must belong to the same client")
    return assets


def read_unassigned_inventory(data, *, blank_only=False):
    """Validate the reserved inventory's blank-or-uniform client assignment."""
    assets = read_contract(data)
    labels = {asset.client for asset in assets}
    named = {label for label in labels if label}
    if len(named) > 1 or (named and "" in labels):
        raise ValueError("inventory rows must be blank or belong to the same client")
    if named:
        normalized_client(next(iter(named)))
        if blank_only:
            raise ValueError("inventory rows must not have a client label")
    return assets


def _read_managed_file(path, data):
    if path.name == f"{UNASSIGNED_KEY}.json":
        return read_unassigned_inventory(data)
    rows = read_inventory(data)
    if client_key(rows[0].client) != path.stem:
        raise ValueError("file key does not match the client label")
    return rows


def _list_revisions(directory, configured):
    # A reader without the scan lock can overlap publication of several lists.
    revisions = {}
    for path in inventory_files(directory, configured=configured):
        try:
            info = path.lstat()
        except OSError:
            raise StateError(UNREADABLE_LISTS) from None
        revisions[path] = info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns
    return revisions


def append_managed_inventory(assets, directory, *, configured=None, users_path=None, warnings=None, candidate=None):
    merged = list(assets)
    seen = {asset.asset_id.casefold(): asset.client for asset in assets}
    recover(directory, users_path)
    paths = _list_revisions(directory, configured)
    if paths:
        private_directory(directory, owner_only=True)

    def merge(rows):
        for asset in rows:
            key = asset.asset_id.casefold()
            if key in seen:
                raise ManagedInventoryCollision([ValidationIssue(
                    f"An asset ID is shared by clients {inventory_owner(seen[key])!r} and "
                    f"{inventory_owner(asset.client)!r} in different inventory files. "
                    "Give each asset a unique ID."
                )], key)
            seen[key] = asset.client
        merged.extend(rows)

    candidates = {candidate[0]: candidate[1]} if isinstance(candidate, tuple) else candidate or {}
    for path in paths:
        if path in candidates:
            continue
        try:
            rows = _read_managed_file(path, read_bytes(path))
        except (OSError, ValueError, InventoryValidationError, StateError):
            if path.name == f"{UNASSIGNED_KEY}.json":
                message = "Skipping invalid no-client inventory. Check the inventory file before scanning."
            else:
                try:
                    label = read_profile(directory, path.stem)["name"]
                except (OSError, ValueError, ConfigurationError, StateError):
                    label = None
                subject = f" for {label!r}" if label else " for an unidentified client"
                message = f"Skipping invalid client inventory{subject}. Upload a replacement from the Clients page."
            LOG.warning("%s", message)
            if warnings is not None:
                warnings.append(message)
            continue
        merge(rows)
    if not candidate and (pending_exists(directory) or paths != _list_revisions(directory, configured)):
        raise StateError("The client lists changed while being read. Try again.")
    for path, rows in candidates.items():
        merge(_read_managed_file(path, encode_records(rows)))
    return merged


def read_profile(directory: Path, key: str):
    if not KEY.fullmatch(key):
        raise ValueError("invalid client key")
    private_directory(directory, owner_only=True)
    data = decode_json(read_bytes(directory / f"{key}.client", 16384))
    if (not isinstance(data, dict) or set(data) != {"name", "notes", "contact"}
            or not all(isinstance(value, str) for value in data.values())
            or client_key(data["name"]) != key):
        raise ValueError("invalid client profile")
    return {**data, "name": normalized_client(data["name"])}


def profiles(directory, users_path=None):
    recover(directory, users_path)
    return read_profiles(directory)


def read_profiles(directory):
    """Client profiles without replaying or cleaning up the inventory journal."""
    paths = [path for path in _names(directory) if path.suffix == ".client" and KEY.fullmatch(path.stem)]
    if not paths:
        return ()
    private_directory(directory, owner_only=True)
    found = []
    for path in sorted(paths):
        try:
            found.append(read_profile(directory, path.stem))
        except (OSError, ValueError, ConfigurationError, StateError):
            LOG.warning("Skipping invalid client profile")
    return tuple(sorted(found, key=lambda item: item["name"].casefold()))


def encode_records(assets):
    data = bytearray(b"[")
    for asset in assets:
        if len(data) > 1:
            data.extend(b",")
        data.extend(json.dumps(asdict(asset), ensure_ascii=True, separators=(",", ":")).encode("ascii"))
        if len(data) + 2 > MAX_BYTES:
            raise ConfigurationError("The saved inventory would be too large. Import fewer rows.")
    data.extend(b"]\n")
    return bytes(data)


def encode_profile(profile):
    """Encode the client profile stored beside a managed inventory."""
    return (json.dumps(profile, ensure_ascii=True) + "\n").encode("ascii")


def versions(path):
    found = []
    for item in path.parent.glob(f"{path.stem}.*.json"):
        match = ARCHIVE.fullmatch(item.name)
        if match is not None and match.group("key") == path.stem:
            found.append(item)
    return sorted(found, reverse=True)


def archive_path(path):
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
    return path.with_name(f"{path.stem}.{stamp}.json")


def prune(path):
    excess = versions(path)[HISTORY_LIMIT:]
    for item in excess:
        try:
            item.unlink(missing_ok=True)
        except OSError:
            LOG.warning("Could not remove an old client inventory version")
    if excess:
        sync_directory(path.parent)


def publish_managed_inventory(
    config,
    path,
    assets,
    *,
    expected_revision,
    users,
    proof,
    mode,
    client=None,
    profile=None,
    restore_stamp=None,
    precondition=None,
    before_commit=None,
    after_publish=None,
    sync=None,
    sync_client=None,
    system=False,
    extra_detail=None,
    audit_mode=None,
):
    """Publish a client or no-client inventory through one journal transaction.

    This public entry point always takes the canonical inventory lock, so callers
    that already hold it use :func:`_publish_locked` instead.
    """
    from .locking import OperationLock

    lock = OperationLock(config, "client-inventory")
    if not lock.acquire():
        raise ConfigurationError("A scan or inventory change is in progress. Try again when it finishes.")
    try:
        return _publish_locked(
            config, path, assets, expected_revision=expected_revision, users=users, proof=proof,
            mode=mode, client=client, profile=profile, restore_stamp=restore_stamp,
            precondition=precondition, after_publish=after_publish, sync=sync, sync_client=sync_client,
            system=system, extra_detail=extra_detail, audit_mode=audit_mode, before_commit=before_commit,
        )
    finally:
        lock.release()


def check_candidates(config, candidates):
    from .inventory import load_inventory

    try:
        load_inventory(
            config.inventory_for_management(),
            snapshot_directory=config.database_path.parent / "web-inventory",
            managed_candidate=candidates,
        )
    except ManagedInventoryCollision:
        raise
    except (InventoryValidationError, OSError, ValueError, StateError) as exc:
        raise ConfigurationError(
            "The other inventories could not be checked. Ask an administrator to run "
            "cvebeacon inventory validate and fix any errors before you save again."
        ) from exc


def _publish_locked(
    config,
    path,
    assets,
    *,
    expected_revision,
    users,
    proof,
    mode,
    client=None,
    profile=None,
    restore_stamp=None,
    precondition=None,
    after_publish=None,
    sync=None,
    sync_client=None,
    system=False,
    extra_detail=None,
    audit_mode=None,
    blank_only=False,
    before_commit=None,
    batch=None,
):
    """Publish through the journal; the caller holds the inventory operation lock.

    ``client`` selects client-name validation; omitting it selects the reserved
    blank-or-one-label rule. ``blank_only`` narrows the reserved rule for the
    no-client dashboard pages, which must not change rows that name a client.
    Client profiles and web sync state are staged only for client targets.
    ``before_commit`` runs inside the account transaction and may raise to cancel.
    With a batch, collect changes for joint validation and staging under the same lock.
    """
    from .client_archive import require_no_unfinished_archive
    from .inventory import MAX_CONTRACT_ROWS

    if system:
        from .watch.users import UserStore
        users = UserStore(config.watch.users_database)
        if not users.path.is_file():
            raise StateError("The account database is required to audit inventory sync.")
    directory = config.inventory_directory
    is_unassigned = path == directory / f"{UNASSIGNED_KEY}.json"
    if sync is not None and (is_unassigned or sync_client is None):
        raise StateError("Invalid inventory change target.")
    allowed_modes = (
        {"add", "replace", "restore"} if is_unassigned and not blank_only else
        {"add", "replace", "restore", "remove"}
    )
    if mode not in allowed_modes:
        if is_unassigned:
            raise ConfigurationError("Choose Add, Replace or Restore for this inventory.")
        raise ConfigurationError("Choose Add, Replace, Restore or Remove for this inventory.")
    if (path.parent != directory
            or (is_unassigned and (client is not None or profile is not None))
            or (not is_unassigned and (
                path.suffix != ".json" or not KEY.fullmatch(path.stem)
                or client is None or client_key(client) != path.stem
            ))):
        raise StateError("Invalid inventory change target.")
    if is_unassigned:
        try:
            target = path.resolve()
            configured = config.inventory.path if config.inventory is not None else None
            configured_target = configured.resolve() if configured is not None else None
        except (OSError, RuntimeError) as exc:
            raise StateError("The inventory path could not be resolved. Check the inventory directory.") from exc
        if path.is_symlink() and not path.exists():
            raise StateError("The inventory path could not be resolved. Check the inventory directory.")
        if configured_target is not None and target == configured_target:
            raise ConfigurationError("The no-client inventory cannot use the configured inventory file.")
    if restore_stamp is not None and (mode != "restore" or (is_unassigned and not blank_only)):
        raise ConfigurationError("That saved version cannot be used. Choose another version or upload the file again.")
    if not config.managed_inventory:
        raise ConfigurationError("Managed inventory is disabled.")
    if not is_unassigned:
        try:
            require_no_unfinished_archive(config, path.stem)
        except ConfigurationError as exc:
            raise InventoryRevisionConflict(str(exc)) from exc
    # Readers skip a current file that is still linked in its archive, so its asset IDs look free.
    if not batch:
        for other in directory.glob("*.json"):
            if other.lstat().st_nlink > 1:
                require_no_unfinished_archive(config, other.stem)
        recover(directory, users.path)
        private_directory(directory, owner_only=True)
    try:
        previous = read_bytes(path)
    except FileNotFoundError:
        previous = None
    revision = hashlib.sha256(previous).hexdigest() if previous is not None else "empty"
    if revision != expected_revision:
        raise InventoryRevisionConflict()
    if precondition is not None and not precondition(previous):
        raise InventoryRevisionConflict()

    # A client can be created after an upload is previewed. Its profile fixes the
    # canonical label for this key, so refuse to write rows labeled differently.
    if not is_unassigned:
        profile_path = path.with_suffix(".client")
        if profile_path.exists() or profile_path.is_symlink():
            try:
                existing_name = read_profile(directory, path.stem)["name"]
            except (OSError, ValueError, ConfigurationError, StateError) as exc:
                raise InventoryRevisionConflict() from exc
            if existing_name != normalized_client(client):
                raise InventoryRevisionConflict()
        elif previous is not None:
            # A profile-less keyed inventory fixes its label in the file. A
            # preview prepared before that label was known must be reviewed again.
            try:
                existing_name = normalized_client(read_inventory(previous)[0].client)
                if client_key(existing_name) != path.stem:
                    raise ValueError("file key does not match the client label")
            except (InventoryValidationError, ValueError, ConfigurationError):
                pass
            else:
                if existing_name != normalized_client(client):
                    raise InventoryRevisionConflict()

    # A caller may pass a reader so the version is read and validated only
    # after the lock is held and the revision matches. Only the no-client
    # dashboard pages reject named rows; the public publisher keeps the
    # blank-or-uniform rule for its other callers.
    if is_unassigned and blank_only and previous is not None:
        try:
            current_rows = read_contract(previous)
        except (InventoryValidationError, ValueError):
            current_rows = None
        if current_rows is not None and any(asset.client for asset in current_rows):
            raise ConfigurationError(
                "The no-client inventory contains rows for a client and cannot be changed from the no-client page."
            )
    if callable(restore_stamp):
        restore_stamp = restore_stamp()
    if restore_stamp is not None:
        if not VERSION.fullmatch(restore_stamp):
            raise ConfigurationError("That version is no longer available.")
        version = path.with_name(f"{path.stem}.{restore_stamp}.json")
        if version not in versions(path)[:HISTORY_LIMIT]:
            raise ConfigurationError("That version is no longer available.")
        try:
            proposed = (
                read_unassigned_inventory(read_bytes(version)) if is_unassigned
                else read_inventory(read_bytes(version), client=client)
            )
        except (InventoryValidationError, ValueError) as exc:
            raise ConfigurationError(
                "That saved version cannot be used. Choose another version or upload the file again."
            ) from exc
        if is_unassigned and blank_only and any(asset.client for asset in proposed):
            raise ConfigurationError(
                "That saved version contains rows for a client and cannot be restored from the no-client page."
            )
    else:
        proposed = list(assets or ())

    previous_assets = None
    if mode == "add" and previous is not None:
        try:
            previous_assets = (
                read_unassigned_inventory(previous) if is_unassigned
                else read_inventory(previous, client=client)
            )
        except (InventoryValidationError, ValueError) as exc:
            message = (
                "The current no-client inventory is unreadable. Choose Replace only if you intend to discard it."
                if is_unassigned else
                "The current inventory is unreadable. Choose Replace only if you intend to discard it."
            )
            raise ConfigurationError(message) from exc
        except ConfigurationError as exc:
            if not is_unassigned:
                raise
            raise ConfigurationError(
                "The current no-client inventory is unreadable. Choose Replace only if you intend to discard it."
            ) from exc
    if mode == "add" and previous_assets is not None:
        if not is_unassigned or blank_only:
            seen = {asset.asset_id.casefold() for asset in previous_assets}
            duplicate = next((a.asset_id.casefold() for a in proposed if a.asset_id.casefold() in seen), None)
            if duplicate and (batch is not None or is_unassigned):
                raise ManagedInventoryCollision([ValidationIssue(
                    f"This asset ID is already in {inventory_owner(client or '')}. Use unique IDs or choose Replace."
                )], duplicate)
            if duplicate:
                raise ConfigurationError(
                    "An uploaded asset ID is already in this client's inventory. "
                    "Use unique IDs to add rows, or choose Replace if you intend to remove assets not in this file."
                )
        proposed = [*previous_assets, *proposed]
    if is_unassigned and blank_only and any(asset.client for asset in proposed):
        raise ConfigurationError("The no-client inventory cannot contain rows for a client.")
    if not proposed and is_unassigned and mode != "remove":
        raise ConfigurationError("Save at least one inventory row.")
    if len(proposed) > MAX_CONTRACT_ROWS:
        raise ConfigurationError("This inventory would exceed 100,000 rows. Import fewer rows.")

    data = encode_records(proposed) if proposed else None
    if data is None:
        rows = []
    else:
        rows = read_unassigned_inventory(data) if is_unassigned else read_inventory(data, client=client)
        if batch is None:
            check_candidates(config, (path, rows))

    changes = {"current": (path, data)}
    if not is_unassigned and sync is None and not system:
        from .web_inventory_sync import personal_write

        sync_client = normalized_client(client)
        sync = personal_write(config, sync_client, previous_assets or ())
        if sync is None:
            sync_client = None
    if sync is not None:
        changes["sync"] = sync
    if not is_unassigned and profile is not None:
        profile_path = path.with_suffix(".client")
        if not profile_path.exists() and not profile_path.is_symlink():
            changes["profile"] = (profile_path, encode_profile(profile))
    if previous is not None:
        try:
            if is_unassigned:
                read_unassigned_inventory(previous)
            else:
                read_inventory(previous, client=client)
        except (InventoryValidationError, ValueError):
            pass  # An unreadable current file is replaceable without archiving it.
        except ConfigurationError:
            if not is_unassigned:
                raise
        else:
            changes["archive"] = (archive_path(path), previous)

    label = (rows[0].client if rows else "") if is_unassigned else client
    detail = {"client": label, "row_count": len(rows), "mode": audit_mode or mode,
              **(extra_detail or {})}
    if data is not None:
        detail["revision"] = hashlib.sha256(data).hexdigest()
    if batch is not None:
        batch[path.stem] = detail, changes, sync_client
        return rows
    sync_directory(directory.parent)
    try:
        with users.transaction() as db:
            if system:
                actor = "system (inventory sync)"
            else:
                try:
                    actor = users.require_permission_in(db, proof, "manage_inventory")
                    users.require_permission_in(db, proof, "view")
                except ConfigurationError as exc:
                    raise InventoryPermissionDenied() from exc
            event = "inventory_saved" if data is not None else "inventory_removed"
            sync_arguments = {"sync_client": sync_client} if sync_client is not None else {}
            stage_change(directory, db, users, actor, event, path.stem, detail, changes, **sync_arguments)
            if before_commit is not None:
                before_commit()
    finally:
        recover(directory, users.path)
    if after_publish is not None:
        after_publish()
    return rows


def publish_unassigned_inventory(
    config,
    assets,
    *,
    expected_revision,
    users,
    proof,
    mode="replace",
    restore_stamp=None,
    precondition=None,
    before_commit=None,
    after_publish=None,
    blank_only=False,
):
    """Publish the reserved inventory, taking the canonical inventory lock.

    ``blank_only`` is for the no-client dashboard pages and refuses rows that
    name a client. Callers that already hold the lock use
    :func:`_publish_unassigned_locked`.
    """
    from .locking import OperationLock

    lock = OperationLock(config, "client-inventory")
    if not lock.acquire():
        raise ConfigurationError("A scan or inventory change is in progress. Try again when it finishes.")
    try:
        return _publish_unassigned_locked(
            config, assets, expected_revision=expected_revision, users=users, proof=proof, mode=mode,
            restore_stamp=restore_stamp, precondition=precondition, after_publish=after_publish,
            blank_only=blank_only, before_commit=before_commit,
        )
    finally:
        lock.release()


def _publish_unassigned_locked(
    config,
    assets,
    *,
    expected_revision,
    users,
    proof,
    mode="replace",
    restore_stamp=None,
    precondition=None,
    before_commit=None,
    after_publish=None,
    blank_only=False,
):
    """Publish the reserved inventory; the caller holds the inventory operation lock.

    Default calls report a stale revision as the original configuration error.
    The no-client dashboard pages keep the typed conflict for their 409 response.
    """
    path = config.inventory_directory / f"{UNASSIGNED_KEY}.json"
    try:
        return _publish_locked(
            config, path, assets, expected_revision=expected_revision, users=users, proof=proof, mode=mode,
            restore_stamp=restore_stamp, precondition=precondition, after_publish=after_publish,
            blank_only=blank_only, before_commit=before_commit,
        )
    except InventoryRevisionConflict as exc:
        if blank_only:
            raise
        raise ConfigurationError(
            "This inventory changed. Review the current inventory before continuing."
        ) from exc
