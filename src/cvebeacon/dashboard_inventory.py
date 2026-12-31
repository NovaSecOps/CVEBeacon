"""Guided and permission-checked management of client inventories."""

from __future__ import annotations

from collections import Counter, OrderedDict
import csv
from dataclasses import dataclass, replace
from datetime import datetime, timezone
import hashlib
import json
from io import BytesIO, StringIO
from pathlib import Path
import re
import secrets
from threading import BoundedSemaphore, Lock
from time import monotonic
import unicodedata

from flask import Blueprint, abort, current_app, g, redirect, render_template, request, send_file, session, url_for

from . import shodan_internetdb, web_assets
from .client_archive import (
    ARCHIVES_PER_PAGE, ArchiveConflict, ArchiveEntry, ArchiveLimit, RestoreWarning,
    archive_detail, archive_page, blocked_client_keys, client_file_names, delete_client, removed_client, restore_client,
)
from .clients import client_highlights, client_name, client_page
from .dashboard import _old, _query_form, _report_inventory_stamp, _text, requires
from .dashboard_home import HomeContextCache, _path_fingerprint
from .dashboard_ops import require_accounts, schedule_scan_state
from .errors import CVEBeaconError, ConfigurationError, InventoryValidationError, StateError
from .inventory import SUPPORTED_FORMATS, load_inventory
from .inventory_preview import FIELDS, FIELD_LABELS, preview_upload
from .inventory_journal import recover, stage_change, sync_directory
from .locking import OperationLock
from .managed_inventory import (
    HISTORY_LIMIT, KEY, InventoryPermissionDenied, InventoryRevisionConflict, ManagedInventoryCollision, VERSION,
    UNASSIGNED_KEY, _publish_locked, check_candidates, client_key, encode_profile, inventory_files, inventory_owner,
    normalized_client, profiles, publish_managed_inventory, publish_unassigned_inventory, read_inventory, read_profile,
    read_profiles, read_unassigned_inventory, versions,
)
from .private_storage import private_directory
from .version_warnings import inventory_warnings
from .web_inventory import MAX_BYTES, _unreadable_snapshot, decode_json, read_bytes, read_web_snapshot
from .watch.users import UserStore

UPLOAD_REQUEST_BYTES = MAX_BYTES + 64 * 1024
MAX_PASTE_BYTES = 100_000
DETAIL_PAGE_SIZE = 100
PREVIEW_TTL = 10 * 60
_PREVIEW_SLOT = BoundedSemaphore(1)
MANAGE = ("view", "manage_inventory")


@dataclass(frozen=True, slots=True)
class Destination:
    name: str
    size: int
    key: str = ""
    previous: str = "empty"
    profile_revision: str = "empty"
    counts: tuple | None = None
    archive: str | None = None
    error: str = ""

    @property
    def new(self):
        return bool(self.name and self.key and self.previous == self.profile_revision == "empty")


@dataclass(frozen=True, slots=True)
class PendingUpload:
    session: str
    key: str
    data: bytes
    suffix: str
    previous: str
    expires: float
    client: str = ""
    profile: dict | None = None
    profile_revision: str = "empty"
    mapping: tuple[tuple[str, str], ...] = ()
    pasted: bool = False
    new_client: str = ""
    file_client: str = ""
    proposed: str = ""
    chose_unassigned: bool = False
    destinations: tuple[Destination, ...] = ()

    @property
    def needs_choice(self):
        return self.key == UNASSIGNED_KEY and bool(self.proposed) and not self.chose_unassigned


@dataclass(frozen=True, slots=True)
class PendingRestore:
    session: str
    archive: ArchiveEntry
    expires: float
    data: bytes = b""


class PendingPreviews:
    """Keep unfinished previews in bounded memory with no durable draft files."""

    def __init__(self):
        self.lock = Lock()
        self.items = OrderedDict()

    def _expire(self):
        for token, pending in list(self.items.items()):
            if pending.expires <= monotonic():
                self.items.pop(token)

    def add(self, pending):
        with self.lock:
            self._expire()
            size = sum(len(item.data) for item in self.items.values())
            while size + len(pending.data) > MAX_BYTES or len(self.items) >= 32:
                _, oldest = self.items.popitem(last=False)
                size -= len(oldest.data)
            token = secrets.token_urlsafe(24)
            self.items[token] = pending
            return token

    def get(self, token, key=None):
        with self.lock:
            self._expire()
            item = self.items.get(token)
            if item and item.session == g.sid and (key is None or item.key == key):
                return item
        return None

    def remove(self, token):
        with self.lock:
            self.items.pop(token, None)


def _current(path):
    try:
        return read_bytes(path)
    except FileNotFoundError:
        return None


def _revision(data):
    return hashlib.sha256(data).hexdigest() if data is not None else "empty"


def _saved_at(path):
    try:
        return datetime.fromtimestamp(path.stat().st_mtime, timezone.utc).isoformat()
    except (OSError, OverflowError, ValueError):
        return None


def _replacement_counts(previous, client, assets):
    if previous is None:
        return len(assets), 0, 0
    rows = (read_inventory(previous, client=client) if client
            else read_unassigned_inventory(previous, blank_only=True))
    remaining = {row.asset_id.casefold(): row for row in rows}
    added = changed = 0
    for asset in assets:
        old = remaining.pop(asset.asset_id.casefold(), None)
        if old is None:
            added += 1
        elif old != asset:
            changed += 1
    return added, changed, len(remaining)


def _same_client(name, client):
    try:
        return bool(client) and client_key(name) == client_key(client)
    except (ConfigurationError, ValueError):
        return False


def _users():
    return current_app.extensions["dashboard_users"]


def _changes_allowed(config):
    require_accounts()
    if not config.managed_inventory or not set(MANAGE) <= g.permissions:
        abort(403)


def confirm_client_name(config, client):
    """Pause the original POST before writing, including inside the inventory lock."""
    archive = removed_client(config, client) if config.managed_inventory and set(MANAGE) <= g.permissions else None
    if archive and request.args.getlist("reuse_archive") != [archive]:
        args = request.args.copy()
        args["reuse_archive"] = archive
        page = render_template("reuse_client.html", client=client, archive=archive, query=args.items(multi=True))
        abort(current_app.response_class(page, status=409))
    return True


def _preview(*args, **kwargs):
    if not _PREVIEW_SLOT.acquire(blocking=False):
        raise ConfigurationError("Another inventory is being checked. Try again in a moment.")
    try:
        return preview_upload(*args, **kwargs)
    finally:
        _PREVIEW_SLOT.release()


def _notes():
    value = request.form.get("notes", "").replace("\r\n", "\n").replace("\r", "\n").strip(" ")
    if len(request.form.getlist("notes")) > 1 or len(value) > 1000:
        raise ConfigurationError("Enter up to 1,000 characters in Notes.")
    if any(unicodedata.category(char) in {"Cc", "Cs"} and char != "\n" for char in value):
        raise ConfigurationError("Notes contain an unsupported character.")
    return value


def _commit_change(config, event, key, detail, changes, *, system=False, sync_client=None):
    if key != UNASSIGNED_KEY:
        from .client_archive import require_no_unfinished_archive

        require_no_unfinished_archive(config, key)
    users = UserStore(config.watch.users_database) if system else _users()
    if system and not users.path.is_file():
        raise StateError("The account database is required to audit inventory sync.")
    sync_directory(config.inventory_directory.parent)
    try:
        with users.transaction() as db:
            actor = "system (inventory sync)" if system else _require_writer(db)
            sync_target = {"sync_client": sync_client} if sync_client is not None else {}
            stage_change(config.inventory_directory, db, users, actor, event, key, detail, changes,
                         **sync_target)
    finally:
        recover(config.inventory_directory, users.path)


def _publish(config, path, profile, previous, assets, mode, *, sync=None, sync_client=None,
             detail=None, system=False, before_commit=None):
    """Publish a client change while the caller holds the inventory operation lock."""
    users = UserStore(config.watch.users_database) if system else _users()
    try:
        return _publish_locked(
            config, path, assets, expected_revision=_revision(previous), users=users,
            proof=None if system else g.entry.proof,
            mode="replace", client=profile["name"], profile=profile, sync=sync, sync_client=sync_client,
            system=system, extra_detail=detail, audit_mode=mode, before_commit=before_commit,
        )
    except InventoryPermissionDenied:
        if system:
            raise
        abort(403)


def inventory_lock(config):
    """Take the inventory lock and finish any interrupted change; the caller releases it."""
    lock = OperationLock(config, "client-inventory")
    if not lock.acquire():
        raise ConfigurationError("A scan or inventory change is in progress. Try again when it finishes.")
    try:
        recover(config.inventory_directory, config.watch.users_database)
    except BaseException:
        lock.release()
        raise
    return lock


def _require_writer(db):
    try:
        actor = _users().require_permission_in(db, g.entry.proof, "manage_inventory")
        _users().require_permission_in(db, g.entry.proof, "view")
        return actor
    except ConfigurationError:
        abort(403)


def client_results(config, **selection):
    """Keep live asset counts separate from the last successful scan."""
    status = {}
    scan, summaries, total = client_page(
        config.database_path, include_cvedb_only=config.cvedb_active(), scan_status=status, **selection,
    )
    status["stale"] = bool(scan and _old(scan.completed_at, datetime.now(timezone.utc)))
    counts = current_client_counts(config)
    status["inventory_error"] = counts is None
    return scan, summaries, total, status, counts


def current_client_counts(config):
    try:
        inventory = config.effective_inventory
        if inventory is None:
            return Counter()
        else:
            snapshots = config.database_path.parent / "web-inventory"
            stamp = _report_inventory_stamp(inventory, snapshots)

            def read_counts():
                warnings = []
                assets = load_inventory(inventory, snapshot_directory=snapshots, managed_warnings=warnings)
                return None if warnings else Counter(asset.client.casefold() for asset in assets)

            return current_app.extensions["client_asset_counts"].get(stamp, read_counts)
    except (OSError, CVEBeaconError, ValueError, RecursionError):
        return None


def create_blueprint(config):
    bp = Blueprint("client_inventory", __name__)
    bp.add_app_template_filter(inventory_owner)

    pending_uploads = PendingPreviews()
    warning_cache = HomeContextCache()
    highlight_cache = HomeContextCache()
    pending_restores = PendingPreviews()
    directory = config.inventory_directory

    def active_path(key):
        path = directory / f"{key}.json"
        return None if config.inventory and path == config.inventory.path else path

    def profile_for(key):
        if not KEY.fullmatch(key):
            abort(404)
        path = directory / f"{key}.client"
        if config.managed_inventory:
            recover(directory, config.watch.users_database)
        if config.managed_inventory and not directory.is_symlink() and (path.exists() or path.is_symlink()):
            try:
                return read_profile(directory, key)
            except FileNotFoundError:
                pass
            except (ValueError, ConfigurationError):
                abort(404)
        hint = _text(request.args, "name", limit=120)
        if hint:
            try:
                if client_key(normalized_client(hint)) == key:
                    name = client_name(config.database_path, hint)
                    if name is not None:
                        return {"name": normalized_client(name), "notes": "", "contact": ""}
            except ConfigurationError:
                pass
        inventory_path = active_path(key)
        if (config.managed_inventory and inventory_path is not None and not directory.is_symlink()
                and (inventory_path.exists() or inventory_path.is_symlink())):
            try:
                private_directory(directory, owner_only=True)
                data = _current(inventory_path)
                if data is not None:
                    rows = read_inventory(data)
                    if rows and client_key(rows[0].client) == key:
                        return {"name": normalized_client(rows[0].client), "notes": "", "contact": ""}
            except (OSError, ValueError, ConfigurationError, InventoryValidationError, StateError):
                pass
        abort(404)

    def locked():
        return inventory_lock(config)

    def detail_url(key, profile, **kwargs):
        return url_for(".detail", key=key, name=profile["name"], **kwargs)

    def version_warnings(client, assets, revision, scan):
        from .dashboard_web import _file_revision, _review_metadata
        from .tech_report import match_products
        from .web_inventory_actions import snapshot_index

        try:
            allowlist, output = web_assets.read_paths(config, client)
            # The saved sites can spell the client with other capitals than the inventory.
            owner = web_assets.read_allowlist(allowlist, client)[0]["client"]
        except (CVEBeaconError, OSError, ValueError):
            return inventory_warnings(config, client, assets, [], {}, scan)
        review = output.with_name(output.name + ".review.json")
        manifest = output.with_name(output.name + ".manifest.json")
        snapshots_on = config.inventory is not None and config.inventory.web_snapshots

        def stamp():
            return (client, owner, revision, scan and scan.run_id, config.vulncheck_active(), config.cvedb_active(),
                    _file_revision(review), snapshots_on and (_file_revision(output), _file_revision(manifest)))

        def build():
            products, targets = [], {}
            try:
                products, _, _ = _review_metadata(decode_json(read_bytes(review)), owner)
            except (CVEBeaconError, OSError, TypeError, ValueError, KeyError):
                pass
            if products:
                snapshots = {}
                if snapshots_on:
                    try:
                        snapshots = snapshot_index(owner, *read_web_snapshot(output, preserve_client=True))
                    except (CVEBeaconError, OSError, ValueError):
                        pass
                targets = match_products(owner, products, snapshots, assets)
            return inventory_warnings(config, client, assets, products, targets, scan)

        try:
            return warning_cache.get(stamp, build)
        except (CVEBeaconError, OSError, TypeError, ValueError, KeyError):
            return inventory_warnings(config, client, assets, [], {}, scan)

    def render_detail(
        key, profile, *, error=None, notice=None, status=200, pasted_text="", paste_format="csv",
        unassigned=False,
    ):
        path = active_path(key)
        can_delete = False
        if not unassigned:
            try:
                can_delete = bool(client_file_names(directory, key))
            except (ConfigurationError, OSError, StateError):
                can_delete = False
        warning = None
        read_only = False
        data = None
        count = None
        assets = []
        web_asset_count = None
        if not unassigned:
            try:
                allowlist_path = (config.database_path.parent / "web-assets" /
                                  (web_assets.client_key(profile["name"]) + ".json"))
                allowlist, _ = web_assets.read_allowlist(allowlist_path, profile["name"])
                web_asset_count = len(allowlist["assets"])
            except (OSError, ValueError, ConfigurationError, StateError):
                pass
        try:
            if path is not None and config.managed_inventory and not directory.is_symlink() and (
                    path.exists() or path.is_symlink()):
                private_directory(directory, owner_only=True)
                data = _current(path)
                if data is not None:
                    if unassigned:
                        rows = read_unassigned_inventory(data)
                        if any(asset.client for asset in rows):
                            # A uniformly labelled reserved inventory belongs to
                            # its client and is not changeable from the no-client page.
                            read_only = True
                        else:
                            assets = rows
                            count = len(rows)
                    else:
                        assets = read_inventory(data, client=profile["name"])
                        count = len(assets)
        except (OSError, ValueError, InventoryValidationError, StateError):
            warning = "The current inventory could not be read. Upload a replacement or ask an administrator to check storage."
        if unassigned:
            scan, summaries, status_info, counts = None, (), {}, None
        else:
            scan, summaries, _, status_info, counts = client_results(config, limit=1, name=profile["name"])
        highlights = []
        if scan and summaries and summaries[0].findings:
            vulncheck, cvedb = config.vulncheck_active(), config.cvedb_active()
            highlights = highlight_cache.get(
                lambda: (scan.run_id, profile["name"], vulncheck, cvedb, _path_fingerprint(config.database_path)),
                lambda: client_highlights(config.database_path, scan, profile["name"],
                                          vulncheck=vulncheck, cvedb=cvedb),
            )
        revision = _revision(data)
        reminders, reminder_count = ([], 0) if unassigned else version_warnings(
            profile["name"], assets, revision, scan)
        last_saved = _saved_at(path) if count is not None else None
        upload = (_users().latest_inventory_upload(key, "" if unassigned else profile["name"], revision)
                  if last_saved and g.accounts else None)
        # A backup restore rewrites managed files but can preserve the live account audit.
        generation = _saved_at(shodan_internetdb.restore_generation_path(config)) if last_saved else None
        restored = bool(generation and last_saved >= generation and (not upload or upload[1] < generation))
        if restored:
            upload = None
        if unassigned:
            detail_href = url_for(".unassigned_detail")
            download_href = url_for(".unassigned_download")
            change_href = url_for(".unassigned_change")
            upload_href = url_for(".inventory_add")
        else:
            detail_href = detail_url(key, profile)
            download_href = url_for(".download", key=key, name=profile["name"])
            change_href = url_for(".change", key=key, name=profile["name"])
            # The server opens the section, so the link also works in browsers
            # that do not open a closed section for a link target inside it.
            upload_href = url_for(".detail", key=key, name=profile["name"], update=1) + "#upload-inventory"
        row_page_text = _text(request.args, "rows_page", limit=6)
        if row_page_text and (not row_page_text.isascii() or not row_page_text.isdecimal()):
            abort(400)
        row_pages = max(1, (count + DETAIL_PAGE_SIZE - 1) // DETAIL_PAGE_SIZE) if count is not None else 1
        row_page = min(max(1, int(row_page_text or "1")), row_pages)
        row_start = (row_page - 1) * DETAIL_PAGE_SIZE
        display_assets = assets[row_start:row_start + DETAIL_PAGE_SIZE]
        if row_page > 1:
            row_previous = (
                url_for(".unassigned_detail", rows_page=row_page - 1) if unassigned else
                url_for(".detail", key=key, name=profile["name"], rows_page=row_page - 1)
            )
        else:
            row_previous = None
        if row_page < row_pages:
            row_next = (
                url_for(".unassigned_detail", rows_page=row_page + 1) if unassigned else
                url_for(".detail", key=key, name=profile["name"], rows_page=row_page + 1)
            )
        else:
            row_next = None
        history = []
        if path is not None and config.managed_inventory and not directory.is_symlink() and not read_only:
            for item in versions(path)[:HISTORY_LIMIT]:
                if unassigned:
                    try:
                        read_unassigned_inventory(read_bytes(item), blank_only=True)
                    except (OSError, ValueError, InventoryValidationError, StateError):
                        continue
                history.append(item.name.split(".")[1])
        receipt = None
        confirmation = request.args.get("result") == "saved"
        if confirmation:
            tokens = request.args.getlist("saved")
            if g.accounts and count and len(tokens) == 1:
                receipt = current_app.extensions["import_results"].receipt(g.sid, key, revision, tokens[0])
        return render_template(
            "client_inventory.html", key=key, profile=profile, scan=scan, scan_status=status_info,
            import_receipt=receipt, expired_import=confirmation and not receipt, highlights=highlights,
            current_count=counts[profile["name"].casefold()] if counts is not None else None,
            summary=summaries[0] if summaries else None, count=count, assets=display_assets, upload=upload,
            last_saved=upload[1] if upload else last_saved, restored=restored or (upload and upload[2]),
            web_asset_count=web_asset_count, reminders=reminders, reminder_count=reminder_count,
            web_key=web_assets.client_key(profile["name"]),
            exposure_link=bool(
                shodan_internetdb.live_global_enabled(config)
                and g.accounts and "view" in g.permissions and web_asset_count
            ),
            enabled=config.managed_inventory and path is not None, error=error, notice=notice, warning=warning,
            pasted_text=pasted_text, paste_format=paste_format,
            scan_schedule=schedule_scan_state(config),
            rows_open=unassigned or bool(row_page_text),
            upload_open=count is None or "update" in request.args or request.endpoint in {
                "client_inventory.upload", "client_inventory.review", "client_inventory.inventory_review",
            },
            revision=revision, present=data is not None and not read_only, read_only=read_only,
            is_unassigned=unassigned, detail_href=detail_href, download_href=download_href,
            change_href=change_href, upload_href=upload_href, all_inventory_url=url_for(".index"),
            row_page=row_page, row_pages=row_pages,
            row_start=row_start + 1 if count else 0,
            row_end=min(row_start + len(display_assets), count or 0),
            row_previous=row_previous, row_next=row_next, history=history,
            can_delete=can_delete,
        ), status

    @bp.app_template_global()
    def version_stamp(value):
        try:
            return datetime.strptime(value, "%Y%m%dT%H%M%S%fZ").strftime("%Y-%m-%d %H:%M:%S UTC")
        except ValueError:
            return value

    @bp.app_template_global()
    def inventory_timestamp(value):
        try:
            stamp = datetime.fromisoformat(value.replace("Z", "+00:00"))
            if stamp.tzinfo is None:
                return value
            return stamp.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
        except (AttributeError, TypeError, ValueError):
            return value

    def web_results():
        directory = config.database_path.parent / "web-inventory"
        total = 0
        last_saved = None
        warnings = []
        try:
            for path in sorted(directory.iterdir()):
                if not path.match("*.json") or path.name.endswith((".manifest.json", ".review.json", ".reported.json")):
                    continue
                try:
                    assets, _ = read_web_snapshot(path)
                except (OSError, ValueError, ConfigurationError, InventoryValidationError, StateError):
                    if config.inventory and config.inventory.web_snapshots:
                        warnings.append(_unreadable_snapshot(path))
                    continue
                total += len(assets)
                saved = _saved_at(path)
                if saved and (not last_saved or saved > last_saved):
                    last_saved = saved
        except FileNotFoundError:
            pass
        except OSError:
            warnings.append("The folder with saved web detections could not be read. Check its permissions.")
        return total, last_saved, warnings

    @bp.get("/inventory")
    @requires("view")
    def index():
        can_manage = bool(
            config.managed_inventory and g.accounts and {"view", "manage_inventory"} <= g.permissions
        )
        tokens = request.args.getlist("saved")
        receipt = tokens[0] if len(tokens) == 1 and can_manage else None
        expected = current_app.extensions["import_results"].split_revisions(g.sid, receipt) if receipt else {}
        observed = {}
        no_client = None
        clients = []
        configured = None
        storage_warning = False
        if config.managed_inventory:
            try:
                recover(directory, config.watch.users_database)
            except (OSError, StateError):
                storage_warning = True
            try:
                by_key = {client_key(item["name"]): item for item in profiles(
                    directory, config.watch.users_database,
                )}
            except (OSError, ValueError, ConfigurationError, StateError):
                by_key = {}
                storage_warning = True
            if not storage_warning:
                for path in inventory_files(directory, configured=config.inventory.path if config.inventory else None):
                    try:
                        data = _current(path)
                        if data is None:
                            continue
                        if path.stem in expected:
                            observed[path.stem] = _revision(data)
                        if path.name == f"{UNASSIGNED_KEY}.json":
                            rows = read_unassigned_inventory(data)
                            label = rows[0].client if rows else ""
                            if label:
                                clients.append({
                                    "name": normalized_client(label), "key": "", "count": len(rows), "url": None,
                                    "last_saved": _saved_at(path),
                                })
                            else:
                                no_client = {
                                    "count": len(rows),
                                    "last_saved": _saved_at(path),
                                }
                            continue
                        profile = by_key.get(path.stem)
                        if profile is None:
                            rows = read_inventory(data)
                            if client_key(rows[0].client) != path.stem:
                                raise ValueError("file key does not match the client label")
                            profile = {
                                "name": normalized_client(rows[0].client), "notes": "", "contact": "",
                            }
                        else:
                            rows = read_inventory(data, client=profile["name"])
                        clients.append({
                            "name": profile["name"], "key": path.stem, "count": len(rows),
                            "url": detail_url(path.stem, profile),
                            "last_saved": _saved_at(path),
                        })
                    except (OSError, ValueError, ConfigurationError, InventoryValidationError, StateError):
                        storage_warning = True
                        continue
        if config.inventory and config.inventory.path is not None:
            try:
                from dataclasses import replace as replace_dataclass
                configured_inventory = replace_dataclass(
                    config.inventory, web_snapshots=False, managed_directory=None, managed_users_path=None,
                )
                warnings = []
                rows = load_inventory(configured_inventory, managed_warnings=warnings)
                configured = {"count": len(rows), "readable": True, "warnings": warnings}
            except (OSError, ValueError, ConfigurationError, InventoryValidationError, StateError):
                configured = {"count": None, "readable": False}
            configured["last_saved"] = _saved_at(config.inventory.path)
        web_count, web_saved, web_warnings = web_results()
        has_inventory = bool(no_client or clients or configured or web_count or storage_warning or web_warnings)
        return render_template(
            "inventory.html", no_client=no_client,
            import_receipt=receipt if expected and observed == expected else None,
            clients=sorted(clients, key=lambda item: item["name"].casefold()),
            web_snapshots=config.inventory and config.inventory.web_snapshots,
            configured=configured, web_count=web_count, web_saved=web_saved, has_inventory=has_inventory,
            can_manage=can_manage, storage_warning=storage_warning, web_warnings=web_warnings,
        )

    def inventory_client_names():
        """Only live managed destinations. Query prefill must remain read-only."""
        try:
            if request.endpoint != "client_inventory.inventory_add" or request.method != "POST":
                recover(directory, config.watch.users_database)
            names = {client_key(p["name"]): p["name"] for p in read_profiles(directory)}
            for path in inventory_files(directory, configured=config.inventory.path if config.inventory else None):
                if path.stem == UNASSIGNED_KEY or path.stem in names or path.with_suffix(".client").exists():
                    continue
                try:
                    private_directory(directory, owner_only=True)
                    name = normalized_client(read_inventory(read_bytes(path))[0].client)
                    if client_key(name) == path.stem:
                        names[path.stem] = name
                except (OSError, ValueError, ConfigurationError, InventoryValidationError, StateError):
                    continue
            blocked = set(blocked_client_keys(config, names))
            return sorted((name for key, name in names.items()
                           if key not in blocked and active_path(key) is not None), key=str.casefold)
        except (OSError, ValueError, ConfigurationError, StateError):
            return []

    def render_inventory_add(*, error=None, status=200, client="", new_client="", pasted_text="", paste_format="csv",
                             web=None):
        clients = inventory_client_names()
        if web:
            client = next((name for name in clients if name.casefold() == web["client"].casefold()), "")
            if not client:
                new_client = web["client"]
        return render_template(
            "inventory.html", add_page=True, error=error, clients=clients,
            selected_client=client, new_client_name=new_client, pasted_text=pasted_text,
            paste_format=paste_format,
        ), status

    @bp.route("/inventory/add", methods=["GET", "POST"])
    @requires(MANAGE)
    def inventory_add():
        _changes_allowed(config)
        if request.method == "POST":
            from .dashboard_web import query_product
            web = query_product(config)
            _, values, target, _ = _query_form(web)
            if target is None:
                abort(400)
            row = {"asset_id": "asset-" + secrets.token_hex(6), **{key: getattr(target, key) for key in values}}
            if web:
                row["system_id"] = web["site"]
            return render_inventory_add(web=web,
                                        pasted_text=json.dumps([row], ensure_ascii=False, indent=2), paste_format="json")
        return render_inventory_add()

    def resolve_inventory_target(selected, typed_name):
        if selected and typed_name:
            raise ConfigurationError("Choose an existing client or enter a new client name, not both.")
        if not selected and not typed_name:
            return UNASSIGNED_KEY, "", None
        candidates = inventory_client_names()
        if selected:
            wanted_key = client_key(normalized_client(selected))
            name = next((candidate for candidate in candidates
                         if client_key(normalized_client(candidate)) == wanted_key), None)
            if name is None:
                raise ConfigurationError("Choose a client from the list, or leave Client set to No client.")
        elif typed_name:
            normalized = normalized_client(typed_name)
            wanted_key = client_key(normalized)
            name = next((candidate for candidate in candidates
                         if client_key(normalized_client(candidate)) == wanted_key), normalized)
        name = normalized_client(name)
        key = client_key(name)
        profile_path = directory / f"{key}.client"
        if profile_path.exists() or profile_path.is_symlink():
            try:
                profile = read_profile(directory, key)
            except (OSError, ValueError, ConfigurationError, StateError) as exc:
                raise ConfigurationError("That client profile could not be read. Check storage and retry.") from exc
        else:
            profile = {"name": name, "notes": "", "contact": ""}
        return key, name, profile

    def file_target(preview):
        """Only select existing clients. A new name needs a separate choice."""
        if len(preview.clients) != 1 or preview.unnamed:
            return None, ""
        try:
            name = normalized_client(preview.clients[0])
            key = client_key(name)
            if active_path(key) is not None:
                if not client_file_names(directory, key) and not any(blocked_client_keys(config, {key})):
                    return None, name
                return resolve_inventory_target(name, ""), ""
        except (CVEBeaconError, OSError, ValueError):
            pass
        return None, ""

    def read_target(key, client, profile, *, existing=False):
        """Read the current list, keeping the label of one saved before profiles existed."""
        path = active_path(key)
        if directory.exists() or directory.is_symlink():
            private_directory(directory, owner_only=True)
        previous_data = _current(path)
        revision = _revision(_current(path.with_suffix(".client"))) if key != UNASSIGNED_KEY else "empty"
        if existing and revision == "empty" and previous_data is None:
            raise InventoryRevisionConflict()
        if key != UNASSIGNED_KEY and previous_data is not None:
            profile_path = path.with_suffix(".client")
            if not profile_path.exists() and not profile_path.is_symlink():
                # A keyed inventory saved before profiles existed fixes its
                # label in the file. Preview and profile use that label from
                # the same bytes that produce the preview revision.
                try:
                    stored = normalized_client(read_inventory(previous_data)[0].client)
                    if client_key(stored) != key:
                        raise ValueError("file key does not match the client label")
                except (ValueError, InventoryValidationError):
                    pass
                else:
                    client = stored
                    profile = {"name": stored, "notes": "", "contact": ""}
        return client, profile, previous_data, revision

    def destinations(preview):
        if len(preview.clients) < 2 or preview.errors:
            return ()
        recover(directory, config.watch.users_database)
        result = []
        for label, rows in preview.groups.items():
            try:
                name = normalized_client(label) if label else ""
                key = client_key(name) if name else UNASSIGNED_KEY
                if active_path(key) is None or any(blocked_client_keys(config, {key})):
                    raise ConfigurationError("This client is unavailable. Check removed clients first.")
                name, _, data, revision = read_target(key, name, None)
                if revision != "empty":
                    name = read_profile(directory, key)["name"]
                archive = removed_client(config, name) if name and revision == "empty" and data is None else None
                try:
                    counts = _replacement_counts(data, name, [replace(a, client=name) for a in rows] if data else rows)
                except (ValueError, InventoryValidationError, ConfigurationError):
                    counts = None
                result.append(Destination(name, len(rows), key, _revision(data), revision, counts, archive))
            except (CVEBeaconError, OSError, ValueError) as exc:
                message = str(exc) if isinstance(exc, ConfigurationError) else "Check this client's saved files."
                result.append(Destination(label[:120].encode(errors="replace").decode(), len(rows), error=message))
        return tuple(result)

    def require_live_upload(token):
        if current_app.extensions["account_sessions"].get(g.sid) is not g.entry:
            abort(403)
        if pending_uploads.get(token) is None:
            raise InventoryRevisionConflict()

    def remember_save(token, target, revision):
        # A waiting writer can replace a list as soon as we release the lock.
        g.saved_inventory = target, revision
        pending_uploads.remove(token)

    def save_destinations(pending, preview, token, mode):
        targets = pending.destinations
        if not targets or any(t.error for t in targets) or preview.non_text_client:
            raise ConfigurationError("Check the Client column and preview again before saving by client.")
        if any(t.new for t in targets) and _text(request.form, "create_clients") != "yes":
            raise ConfigurationError("Confirm that you want to create the new clients.")
        if set(request.form.getlist("reuse")) != {t.archive for t in targets if t.archive}:
            return preview_page(UNASSIGNED_KEY, None, "", preview, token, mode, general=True, unassigned=True,
                                status=409, error="Confirm each removed name before saving.", conflict=False)
        lock = locked()
        try:
            batch, candidates = {}, {}
            for target, rows in zip(targets, preview.groups.values(), strict=True):
                path, name = active_path(target.key), target.name
                if name and (_revision(_current(path.with_suffix(".client"))) != target.profile_revision
                             or (target.new and removed_client(config, name) != target.archive)):
                    raise InventoryRevisionConflict()
                profile = {"name": name, "notes": "", "contact": ""} if name else None
                candidates[path] = _publish_locked(
                    config, path, [replace(a, client=name) for a in rows], expected_revision=target.previous,
                    users=_users(), proof=g.entry.proof, mode=mode, client=name or None, profile=profile,
                    blank_only=not name, batch=batch,
                )
            check_candidates(config, candidates)
            sync_directory(directory.parent)
            try:
                with _users().transaction() as db:
                    actor = _require_writer(db)
                    require_live_upload(token)
                    for key, (detail, changes, sync_client) in batch.items():
                        stage_change(directory, db, _users(), actor, "inventory_saved", key, detail, changes,
                                     sync_client=sync_client, batch=True)
                    require_live_upload(token)
            finally:
                recover(directory, _users().path)
            remember_save(token, tuple(batch), tuple(detail["revision"] for detail, _, _ in batch.values()))
            g.import_rows = (replace(asset, client=t.name) for t, group in zip(
                targets, preview.groups.values(), strict=True) for asset in group)
            return redirect(url_for(".index"), code=303)
        finally:
            lock.release()

    def read_upload_payload():
        files = request.files.getlist("inventory")
        pasted_values = request.form.getlist("pasted_rows")
        format_values = request.form.getlist("paste_format")
        pasted_text = pasted_values[0] if len(pasted_values) == 1 else ""
        pasted_data = None
        paste_encoding_error = False
        paste_too_large = False
        try:
            encoded_values = [value.encode("utf-8") for value in pasted_values]
        except UnicodeEncodeError:
            paste_encoding_error = True
        else:
            paste_too_large = sum(map(len, encoded_values)) > MAX_PASTE_BYTES
            if len(pasted_values) == 1:
                pasted_data = encoded_values[0]
        if paste_too_large:
            raise ConfigurationError(
                "Your pasted text was not kept because it is over 100 KB. Paste less, or upload a file."
            )
        if paste_encoding_error:
            raise ConfigurationError("Paste rows as UTF-8 text.")
        if len(files) > 1 or len(pasted_values) > 1:
            raise ConfigurationError("Choose a file or paste rows, not both.")
        has_file = len(files) == 1 and bool(files[0].filename)
        has_paste = bool(pasted_text.strip())
        if has_file and has_paste:
            raise ConfigurationError("Choose a file or paste rows, not both.")
        if not has_file and not has_paste:
            raise ConfigurationError("Choose a file or paste rows.")
        display_format = "csv"
        if len(format_values) == 1 and format_values[0].strip().casefold() in {"csv", "json", "yaml"}:
            display_format = format_values[0].strip().casefold()
        if has_file:
            suffix = Path(files[0].filename).suffix.casefold()
            if suffix.removeprefix(".") not in SUPPORTED_FORMATS and suffix != ".yml":
                raise ConfigurationError("Choose a CSV, XLSX, JSON or YAML file.")
            data = files[0].stream.read(MAX_BYTES + 1)
            if len(data) > MAX_BYTES:
                raise ConfigurationError("That file is too large. Choose a file up to 32 MiB.")
        else:
            if len(format_values) != 1:
                raise ConfigurationError("Choose CSV, JSON or YAML for pasted rows.")
            chosen_format = format_values[0].strip().casefold()
            suffix = {"csv": ".csv", "json": ".json", "yaml": ".yaml"}.get(chosen_format)
            if suffix is None:
                raise ConfigurationError("Choose CSV, JSON or YAML for pasted rows.")
            data = pasted_data
            display_format = chosen_format
        return data, suffix, pasted_text if has_paste else "", display_format

    @bp.route("/watch/clients/add", methods=["GET", "POST"])
    @requires(MANAGE)
    def add():
        _changes_allowed(config)
        if request.method != "POST":
            return render_template("client_add.html")
        profile = {
            "name": request.form.get("name", ""),
            "notes": request.form.get("notes", ""),
            "contact": _text(request.form, "contact", limit=200),
        }
        try:
            if len(request.form.getlist("name")) != 1:
                abort(400)
            profile["name"] = normalized_client(profile["name"])
            profile["notes"] = _notes()
            key = client_key(profile["name"])
            lock = locked()
            try:
                private_directory(directory, owner_only=True)
                path = directory / f"{key}.client"
                if path.exists() or path.is_symlink():
                    raise ConfigurationError("That client already exists. Open it from the Clients page.")
                confirm_client_name(config, profile["name"])
                _commit_change(config, "client_added", key, {"client": profile["name"]},
                               {"profile": (path, encode_profile(profile))})
            finally:
                lock.release()
        except ConfigurationError as exc:
            return render_template("client_add.html", error=str(exc), profile=profile), 400
        except (OSError, StateError):
            return render_template("client_add.html", error="The client could not be saved. Check storage and retry.",
                                   profile=profile), 503
        return redirect(detail_url(key, profile), code=303)

    @bp.get("/watch/clients/<key>")
    @requires("view")
    def detail(key):
        profile = profile_for(key)
        notices = {
            "saved": "Inventory saved.",
            "restored": "Inventory restored.",
            "removed": ("Inventory removed. Your next scan will use the remaining inventories."
                        if config.effective_inventory is not None else
                        "Inventory removed. You can upload or restore an inventory to run scans."),
        }
        return render_detail(key, profile, notice=notices.get(request.args.get("result")))

    @bp.post("/watch/clients/<key>/delete")
    @requires(MANAGE)
    def delete(key):
        _changes_allowed(config)
        if not KEY.fullmatch(key):
            abort(404)
        profile = profile_for(key)
        typed = _text(request.form, "confirm_name", required=True, limit=120)
        try:
            typed = normalized_client(typed)
        except ConfigurationError:
            typed = None
        if typed != profile["name"]:
            return render_detail(
                key, profile, error="Type the client name exactly to remove it.", status=400,
            )
        try:
            shodan_internetdb.set_enabled(
                config, profile["name"], False, actor=g.user.username,
                permission="manage_inventory",
            )
        except (CVEBeaconError, OSError, ValueError):
            return render_detail(
                key, profile,
                error="The client could not be removed. Check storage and retry.",
                status=503,
            )
        try:
            archived = delete_client(
                config, key, profile["name"], users=_users(), actor=g.user.username,
            )
        except ArchiveConflict as exc:
            return render_detail(key, profile, error=str(exc), status=409)
        except ConfigurationError as exc:
            return render_detail(key, profile, error=str(exc), status=400)
        except (OSError, StateError):
            return render_detail(
                key, profile,
                error="The client could not be removed. Check storage and retry.",
                status=503,
            )
        session["client_notice"] = {"deleted": archived}
        return redirect(url_for("watch.clients"), code=303)

    def archive_error(message, status):
        return render_template("removed_clients.html", error=message), status

    @bp.get("/watch/clients/removed")
    @requires(MANAGE)
    def removed():
        from .dashboard_watch import _page_number

        _changes_allowed(config)
        page = _page_number()
        try:
            entries, total, skipped = archive_page(config, page)
        except ArchiveLimit:
            return archive_error("The archive listing exceeds the dashboard limit. Check archives on the command line.", 503)
        except (CVEBeaconError, OSError):
            return archive_error("Archive storage is unavailable. Check storage and try again.", 503)
        return render_template("removed_clients.html", entries=entries, page=page, skipped=skipped,
                               has_next=page * ARCHIVES_PER_PAGE < total)

    @bp.get("/watch/clients/removed/<archive>")
    @requires(MANAGE)
    def removed_detail(archive):
        _changes_allowed(config)
        try:
            entry = archive_detail(config, archive)
            occupied = client_file_names(directory, entry.key) if entry.state == "complete" else ()
        except (ArchiveConflict, FileNotFoundError):
            return archive_error("This archive is no longer available. Check the list again.", 409)
        except ConfigurationError:
            abort(400)
        except (CVEBeaconError, OSError):
            return archive_error("Archive storage is unavailable. Check storage and try again.", 503)
        token = None
        if entry.state == "complete" and not occupied and not g.restore_warning:
            token = pending_restores.add(PendingRestore(g.sid, entry, monotonic() + PREVIEW_TTL))
        live = any(name in occupied for name in (f"{entry.key}.client", f"{entry.key}.json"))
        return render_template("removed_clients.html", entry=entry, token=token, occupied=occupied, live=live)

    @bp.post("/watch/clients/removed/restore")
    @requires(MANAGE)
    def restore_removed():
        _changes_allowed(config)
        if request.args or request.files or set(request.form) != {"token", "csrf", "confirm_name"}:
            abort(400)
        token = _text(request.form, "token", required=True)
        if not re.fullmatch(r"[A-Za-z0-9_-]{32}", token):
            abort(400)
        pending = pending_restores.get(token)
        if pending is None:
            return archive_error("This preview expired. Open the archive again.", 409)
        try:
            typed = normalized_client(_text(request.form, "confirm_name", required=True, limit=120))
        except ConfigurationError:
            typed = None
        if typed != pending.archive.client:
            return render_template("removed_clients.html", entry=pending.archive, token=token,
                                   name_error="Type the client name exactly as shown."), 400
        try:
            restore_client(config, pending.archive.name, users=_users(), preview=pending.archive,
                           authorize=_require_writer)
        except ArchiveLimit:
            return archive_error("The archive check exceeds the dashboard limit. Check archives on the command line.", 409)
        except RestoreWarning as exc:
            return archive_error(str(exc), 409)
        except ArchiveConflict:
            return archive_error("The archive or inventory changed. Check for a client with the same name.", 409)
        except (CVEBeaconError, OSError, ValueError):
            return archive_error("Restore may be incomplete. Check the client and archive.", 503)
        pending_restores.remove(token)
        session["client_notice"] = {"restored": pending.archive.client}
        return redirect(url_for("watch.clients"), code=303)

    @bp.get("/watch/clients/inventory-template")
    @requires("view")
    def inventory_template():
        example = {
            "asset_id": "example-asset-001",
            "vendor": "Example Vendor",
            "product": "Example Product",
            "version": "1.0.0",
            "category": "example-software",
            "system_id": "example-system",
        }
        output = StringIO(newline="")
        writer = csv.writer(output, lineterminator="\r\n")
        writer.writerow(FIELDS)
        writer.writerow([example.get(field, "") for field in FIELDS])
        response = send_file(
            BytesIO(output.getvalue().encode("utf-8")), mimetype="text/csv",
            as_attachment=True, download_name="inventory-template.csv", max_age=0,
        )
        return response

    def preview_page(
        key, profile, client, preview, token, mode, *, error=None, status=200,
        general=False, unassigned=False, previous_data=None, conflict=None, destination_error=False,
    ):
        counts = None
        pending = pending_uploads.get(token, key)
        if preview.assets and not preview.errors:
            try:
                if previous_data is None and (directory.exists() or directory.is_symlink()):
                    private_directory(directory, owner_only=True)
                    previous_data = _current(active_path(key))
                if pending and _revision(previous_data) == pending.previous:
                    counts = _replacement_counts(previous_data, client, preview.assets)
            except (OSError, ValueError, ConfigurationError, InventoryValidationError, StateError):
                # An unreadable inventory may still be replaced after review.
                pass
        target_name = inventory_owner(client)
        targets = pending.destinations if pending else ()
        totals = None
        if targets and all(t.counts for t in targets):
            totals = tuple(map(sum, zip(*(t.counts for t in targets))))
        fields = FIELD_LABELS
        if general and unassigned and "client" in preview.mapping and not (pending and (pending.file_client or pending.proposed)):
            fields = {**fields, "client": "Client"}
        ignored = [name for name in preview.clients if not _same_client(name, client)]
        if general:
            back_url = url_for(".index")
            back_label = "Back to Inventory"
            review_url = url_for(".inventory_review")
        else:
            back_url = detail_url(key, profile)
            back_label = "Back to client inventory"
            review_url = url_for(".review", key=key, name=profile["name"])
        return render_template(
            "client_inventory_preview.html", key=key, profile=profile, preview=preview,
            client=client, target_name=target_name, back_url=back_url, back_label=back_label,
            review_url=review_url, general=general, is_unassigned=unassigned,
            token=token, fields=fields, mode=mode, error=error, counts=counts,
            pasted=pending and pending.pasted, conflict=status == 409 if conflict is None else conflict,
            targets=sorted(targets, key=lambda t: (t.new, not any(t.counts or ()), t.name.casefold())),
            destination=request.form.get("destination") if request.form.get("token") == token else None,
            destination_error=destination_error, totals=totals, workbook=pending and pending.suffix == ".xlsx",
            proposed=pending.proposed if pending else "", needs_choice=pending and pending.needs_choice,
            file_client=pending.file_client if pending else "", file_names=preview.clients if ignored else (),
        ), status

    def handle_upload(key, client, profile, *, general=False, selected_client="", new_client=""):
        if active_path(key) is None:
            abort(409)
        keep_pasted_text = ""
        paste_format = "csv"
        pasted_values = request.form.getlist("pasted_rows")
        format_values = request.form.getlist("paste_format")
        if len(pasted_values) == 1:
            try:
                if len(pasted_values[0].encode("utf-8")) <= MAX_PASTE_BYTES:
                    keep_pasted_text = pasted_values[0]
            except UnicodeEncodeError:
                pass
        if len(format_values) == 1 and format_values[0].strip().casefold() in {"csv", "json", "yaml"}:
            paste_format = format_values[0].strip().casefold()
        try:
            data, suffix, keep_pasted_text, paste_format = read_upload_payload()
            client, profile, previous_data, revision = read_target(key, client, profile, existing=bool(selected_client))
            preview = _preview(data, suffix, client)
            found, proposed = file_target(preview) if key == UNASSIGNED_KEY else (None, "")
            if found:
                key = found[0]
                client, profile, previous_data, revision = read_target(*found, existing=True)
                preview = _preview(data, suffix, client)
            token = pending_uploads.add(PendingUpload(
                g.sid, key, data, suffix, _revision(previous_data), monotonic() + PREVIEW_TTL,
                client=client, profile=profile, profile_revision=revision, mapping=tuple(preview.mapping.items()),
                pasted=bool(keep_pasted_text), new_client=new_client, file_client=client if found else "", proposed=proposed,
                destinations=destinations(preview) if general and key == UNASSIGNED_KEY else (),
            ))
            return preview_page(
                key, profile, client, preview, token, "add", general=general, unassigned=key == UNASSIGNED_KEY,
                previous_data=previous_data,
            )
        except ConfigurationError as exc:
            if general:
                return render_inventory_add(
                    error=str(exc), status=400, client=selected_client, new_client=new_client,
                    pasted_text=keep_pasted_text, paste_format=paste_format,
                )
            return render_detail(key, profile, error=str(exc), status=400,
                                 pasted_text=keep_pasted_text, paste_format=paste_format)
        except (OSError, StateError, ValueError):
            message = "The upload could not be read. Check storage and retry."
            if general:
                return render_inventory_add(error=message, status=503, client=selected_client,
                                            new_client=new_client, pasted_text=keep_pasted_text,
                                            paste_format=paste_format)
            return render_detail(key, profile, error=message, status=503,
                                 pasted_text=keep_pasted_text, paste_format=paste_format)

    @bp.post("/watch/clients/<key>/upload")
    @requires(MANAGE)
    def upload(key):
        _changes_allowed(config)
        profile = profile_for(key)
        return handle_upload(key, profile["name"], profile)

    @bp.post("/inventory/upload")
    @requires(MANAGE)
    def inventory_upload():
        _changes_allowed(config)
        try:
            if len(request.form.getlist("client")) != 1 or len(request.form.getlist("new_client")) != 1:
                abort(400)
            selected = _text(request.form, "client", limit=128)
            typed_name = _text(request.form, "new_client", limit=128)
            key, client, profile = resolve_inventory_target(selected, typed_name)
        except ConfigurationError as exc:
            return render_inventory_add(error=str(exc), status=400,
                                        client=request.form.get("client", ""),
                                        new_client=request.form.get("new_client", ""))
        return handle_upload(key, client, profile, general=True,
                             selected_client=selected, new_client=typed_name)

    def review_flow(key, profile, token, action, *, general=False):
        unassigned = key == UNASSIGNED_KEY
        path = active_path(key)
        if path is None:
            abort(409)
        pending = pending_uploads.get(token, key)
        if pending is None:
            return render_template("inventory.html", save_notice="This preview has expired."), 409
        if action == "save" and pending.needs_choice:
            abort(400)
        if action == "edit" and pending.pasted:
            pending_uploads.remove(token)
            paste = dict(pasted_text=pending.data.decode("utf-8"), paste_format=pending.suffix[1:])
            if general:
                return render_inventory_add(client="" if pending.new_client else pending.client,
                                            new_client=pending.new_client, **paste)
            return render_detail(key, profile, **paste)
        mode = _text(request.form, "mode", required=True)
        if mode not in {"replace", "add"} or action not in {
                "preview", "previous", "next", "jump", "save", *(("switch", "create") if general else ())}:
            abort(400)
        page_text = _text(request.form, "jump_page" if action == "jump" else "page", limit=6)
        if not page_text.isascii() or not page_text.isdecimal():
            abort(400)
        page = max(1, int(page_text) + {"previous": -1, "next": 1}.get(action, 0))
        choices = {field: _text(request.form, field, limit=4) for field in FIELDS}
        destination = _text(request.form, "destination")
        if destination not in {"", "single", "split"} or destination == "split" and not (general and unassigned):
            abort(400)
        if general and unassigned and "client" in request.form and not (pending.file_client or pending.proposed):
            choices["client"] = _text(request.form, "client", limit=4)
        preview = None
        try:
            preview = _preview(pending.data, pending.suffix, pending.client, choices, page=page)
            mapping = tuple(preview.mapping.items())
            if mapping != pending.mapping:
                targets = destinations(preview) if general and unassigned else ()
                token = pending_uploads.add(replace(pending, expires=monotonic() + PREVIEW_TTL, mapping=mapping,
                                                    destinations=targets))
                if action == "save":
                    return preview_page(
                        key, profile, pending.client, preview, token, mode,
                        general=general, unassigned=unassigned,
                        error="Review the updated column mapping, then save again.",
                    )
            if action != "save":
                return preview_page(
                    key, profile, pending.client, preview, token, mode,
                    general=general, unassigned=unassigned,
                )
            if preview.errors or not preview.assets:
                return preview_page(
                    key, profile, pending.client, preview, token, mode, general=general,
                    unassigned=unassigned, status=400,
                    error="Fix the errors and make sure at least one row is ready before saving.",
                )
            if pending.destinations and not destination:
                return preview_page(key, profile, pending.client, preview, token, mode, general=general,
                                    unassigned=unassigned, status=400, destination_error=True)
            if destination == "split":
                return save_destinations(pending, preview, token, mode)
            if pending.destinations and ("create_clients" in request.form or "reuse" in request.form):
                raise ConfigurationError("Choose Save rows under the clients named in the file to create clients.")
            g.import_rows = preview.assets
            publisher = publish_unassigned_inventory if unassigned else publish_managed_inventory
            if unassigned:
                publisher(
                    config, preview.assets, expected_revision=pending.previous, users=_users(),
                    proof=g.entry.proof, mode=mode, blank_only=True,
                    precondition=lambda previous: pending_uploads.get(token, key) is not None,
                    before_commit=lambda: require_live_upload(token),
                    after_publish=lambda: remember_save(token, key, saved_revision(key)),
                )
                return redirect(url_for(".unassigned_detail", result="saved"), code=303)
            publisher(
                config, path, preview.assets, expected_revision=pending.previous, users=_users(),
                proof=g.entry.proof, mode=mode, client=pending.client, profile=pending.profile,
                precondition=lambda previous: pending_uploads.get(token, key) is not None
                and _revision(_current(path.with_suffix(".client"))) == pending.profile_revision
                and confirm_client_name(config, pending.client),
                before_commit=lambda: require_live_upload(token),
                after_publish=lambda: remember_save(token, key, saved_revision(key)),
            )
            return redirect(detail_url(key, profile, result="saved"), code=303)
        except InventoryRevisionConflict:
            if pending.pasted:
                return preview_page(key, profile, pending.client, preview, token, mode, general=general,
                                    unassigned=unassigned, status=409,
                                    error="This inventory changed. Edit the pasted rows and preview them again.")
            return render_detail(key, profile, error="This inventory changed. Upload the file again.",
                                 status=409, unassigned=unassigned)
        except InventoryPermissionDenied:
            abort(403)
        except (ConfigurationError, ManagedInventoryCollision) as exc:
            if preview is None:
                return render_detail(key, profile, error=str(exc), status=400, unassigned=unassigned)
            number = preview.numbers.get(exc.asset_id) if isinstance(exc, ManagedInventoryCollision) else None
            error = f"Row {number}. {exc}" if number and pending.destinations else str(exc)
            return preview_page(key, profile, pending.client, preview, token, mode, error=error, status=400,
                                general=general, unassigned=unassigned)
        except (OSError, ValueError, StateError, InventoryValidationError):
            if preview is None:  # Nothing was published, so the draft can be tried again.
                return render_template("inventory.html", save_notice="The file could not be checked. Nothing was saved."), 503
            pending_uploads.remove(token)
            return render_template("inventory.html", save_notice="The save could not be confirmed."), 503

    def saved_revision(key):
        try:
            if isinstance(key, tuple):
                revisions = tuple(saved_revision(k) for k in key)
                return revisions if all(revisions) else None
            return _revision(_current(active_path(key)))
        except (OSError, StateError):
            return None

    @bp.post("/inventory/review", endpoint="inventory_review")
    @bp.post("/watch/clients/<key>/review")
    @requires(MANAGE)
    def review(key=None):
        _changes_allowed(config)
        token = _text(request.form, "token", required=True, limit=64)
        action = _text(request.form, "action", required=True)
        if action != "save":
            return review_upload(key, token, action)

        # Claim before validation. Keep the redirect, choices and list revision after a
        # successful publish, independently of draft expiry, so a second tab can recover
        # the same result. Other choices or a list changed since then are not that result.
        identity = (g.sid, token)
        choices = {name: values for name, values in request.form.lists()
                   if name not in {"csrf", "page", "jump_page"}}
        results = current_app.extensions["import_results"]
        with results.lock:
            saved = results.replays.get(identity)
            busy = identity in results.saving
            if not busy and not saved:
                results.saving.add(identity)
        if saved:
            location, target, submitted, revision = saved
            if submitted == choices and revision and saved_revision(target) == revision:
                return redirect(location, code=303)
            return render_template("inventory.html", save_notice="This preview was already saved."), 409
        if busy:
            return render_template("inventory.html", save_notice="A save is in progress."), 409
        try:
            result = review_upload(key, token, action)
            if getattr(result, "status_code", None) == 303:
                target, revision = g.saved_inventory
                receipt = results.save(g.sid, target, revision, g.import_rows)
                if isinstance(target, tuple):
                    result.location = url_for(".index", saved=receipt)
                else:
                    # Identical final bytes can come from different sets of imported rows.
                    result.location += "&saved=" + receipt
                saved = result.location, target, choices, revision
                with results.lock:
                    results.replays[identity] = saved
                    if len(results.replays) > 32:
                        results.replays.popitem(last=False)
            return result
        finally:
            with results.lock:
                results.saving.remove(identity)

    def review_upload(key, token, action):
        if key is not None:
            return review_flow(key, profile_for(key), token, action)
        pending = pending_uploads.get(token)
        if pending is None:
            return render_template("inventory.html", save_notice="This preview has expired."), 409
        if action == "unassigned":
            if not pending.needs_choice:
                abort(400)
            token = pending_uploads.add(replace(pending, chose_unassigned=True))
            action = "preview"
        elif action in {"switch", "create"}:
            create = action == "create"
            if not (pending.file_client or pending.proposed):
                abort(400)
            if create != (pending.key == UNASSIGNED_KEY and bool(pending.proposed)):
                abort(400)
            try:
                target = (resolve_inventory_target(pending.file_client, pending.proposed)
                          if pending.key == UNASSIGNED_KEY else (UNASSIGNED_KEY, "", None))
                client, profile, previous_data, revision = read_target(
                    *target, existing=not create and target[0] != UNASSIGNED_KEY)
                if create and (previous_data is not None or revision != "empty"):
                    raise ConfigurationError("That client now exists. Choose it on Add inventory and preview again.")
            except ConfigurationError as exc:
                return render_inventory_add(error=str(exc), status=409)
            except (OSError, StateError):
                return render_inventory_add(error="The upload could not be read. Check storage and retry.", status=503)
            pending = replace(pending, key=target[0], client=client, profile=profile, new_client=client if create else "",
                              chose_unassigned=target[0] == UNASSIGNED_KEY,
                              previous=_revision(previous_data), profile_revision=revision, expires=monotonic() + PREVIEW_TTL)
            token = pending_uploads.add(pending)
        profile = pending.profile or {"name": "No client", "notes": "", "contact": ""}
        return review_flow(pending.key, profile, token, action, general=True)

    def download_inventory(key, profile=None, *, unassigned=False):
        path = active_path(key)
        if path is None or not config.managed_inventory or directory.is_symlink():
            abort(404)
        if unassigned:
            try:
                recover(directory, config.watch.users_database)
            except (OSError, StateError):
                abort(409)
        try:
            if not directory.exists():
                abort(404)
            private_directory(directory, owner_only=True, create=False)
            data = _current(path)
            if data is None:
                abort(404)
            if unassigned:
                read_unassigned_inventory(data, blank_only=True)
            else:
                read_inventory(data, client=profile["name"])
        except (OSError, ValueError, StateError, InventoryValidationError):
            abort(409)
        return send_file(BytesIO(data), mimetype="application/json", as_attachment=True,
                         download_name="inventory.json", max_age=0)

    @bp.get("/watch/clients/<key>/download")
    @requires("view")
    def download(key):
        return download_inventory(key, profile_for(key))

    def change_inventory(key, profile, *, unassigned=False):
        path = active_path(key)
        if path is None:
            abort(409)
        action = _text(request.form, "action", required=True)
        if action not in {"restore", "remove"}:
            abort(403)
        expected = _text(request.form, "revision", required=True, limit=64)
        try:
            restore_stamp = None
            precondition = None
            if action == "restore":
                def restore_stamp():
                    stamp = _text(request.form, "version", required=True, limit=32)
                    if not VERSION.fullmatch(stamp):
                        abort(400)
                    return stamp
            else:
                def confirm_remove(previous):
                    if previous is None or _text(request.form, "confirm") != "remove":
                        raise ConfigurationError("Confirm that you want to remove this inventory.")
                    return True

                precondition = confirm_remove
            if unassigned:
                publish_unassigned_inventory(
                    config, [], expected_revision=expected, users=_users(), proof=g.entry.proof,
                    mode=action, restore_stamp=restore_stamp, precondition=precondition, blank_only=True,
                )
            else:
                publish_managed_inventory(
                    config, path, [], expected_revision=expected, users=_users(), proof=g.entry.proof,
                    mode=action, client=profile["name"], profile=profile, restore_stamp=restore_stamp,
                    precondition=precondition,
                )
        except InventoryRevisionConflict:
            return render_detail(
                key, profile, error="This inventory changed. Review the current inventory before continuing.",
                status=409, unassigned=unassigned,
            )
        except InventoryPermissionDenied:
            abort(403)
        except (ConfigurationError, ManagedInventoryCollision) as exc:
            return render_detail(key, profile, error=str(exc), status=409, unassigned=unassigned)
        except (OSError, ValueError, StateError, InventoryValidationError):
            return render_detail(key, profile, error="The inventory change failed. Check storage and retry.",
                                 status=503, unassigned=unassigned)
        if unassigned:
            return redirect(url_for(".unassigned_detail", result="restored" if action == "restore" else "removed"),
                            code=303)
        return redirect(detail_url(key, profile, result="restored" if action == "restore" else "removed"), code=303)

    @bp.post("/watch/clients/<key>/inventory")
    @requires(MANAGE)
    def change(key):
        _changes_allowed(config)
        return change_inventory(key, profile_for(key))

    @bp.get("/inventory/unassigned")
    @requires("view")
    def unassigned_detail():
        profile = {"name": "No client", "notes": "", "contact": ""}
        notices = {
            "saved": "Inventory saved.",
            "restored": "Inventory restored.",
            "removed": ("Inventory removed. Your next scan will use the remaining inventories."
                        if config.effective_inventory is not None else
                        "Inventory removed. You can upload or restore an inventory to run scans."),
        }
        return render_detail(
            UNASSIGNED_KEY, profile, unassigned=True,
            notice=notices.get(request.args.get("result")),
        )

    @bp.get("/inventory/unassigned/download")
    @requires("view")
    def unassigned_download():
        return download_inventory(UNASSIGNED_KEY, unassigned=True)

    @bp.post("/inventory/unassigned/inventory")
    @requires(MANAGE)
    def unassigned_change():
        _changes_allowed(config)
        profile = {"name": "No client", "notes": "", "contact": ""}
        return change_inventory(UNASSIGNED_KEY, profile, unassigned=True)

    return bp
