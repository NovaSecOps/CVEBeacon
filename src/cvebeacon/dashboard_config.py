"""Permission-scoped forms and validated, reversible configuration replacement."""

from __future__ import annotations

from contextlib import contextmanager
from contextvars import ContextVar
from copy import deepcopy
from dataclasses import MISSING, dataclass, field, fields, replace
from datetime import date, datetime, time, timezone
import difflib
import errno
import hashlib
from importlib.util import find_spec
import json
import logging
import os
import re
from pathlib import Path
import secrets
import stat
import tempfile
import threading
import time as clock
import tomllib
from weakref import WeakSet

from flask import (Blueprint, abort, g, has_request_context, redirect, render_template,
                   request, url_for)
from werkzeug.datastructures import MultiDict
from werkzeug.exceptions import HTTPException

from .config import (CANONICAL_FIELDS, CREDENTIAL_TEXT as _CREDENTIAL_TEXT,
                     MAPPING_CREDENTIAL as _MAPPING_CREDENTIAL, OPTIONAL_FIELDS, BackupConfig, DashboardConfig,
                     EmailConfig, HttpConfig, InventoryConfig, SourceConfig,
                     TeamsConfig, WatchConfig, WATCH_SOURCES, WebConfig, load_config,
                     notification_recipients)
from .dashboard_config_fields import metadata
from .errors import CVEBeaconError, ConfigurationError, StateError
from .locking import (LOCK_NAME, run_lock_path, owner_storage_paths,
                      is_owner_record_path, validate_lock_storage)
from .private_storage import private_file
from .watch.channels import (CREDENTIAL_FIELDS, ChannelConfig, COMMON_KEYS, TYPE_KEYS,
                             ENV_NAME_PATTERN, SECRET_FILE_LIMIT, SecretRef, SMTP_DEFAULT_PORTS, _email_addresses)
from .watch.directories import ensure_private_directory
from .watch.rules import Rule, EVENT_KINDS, LEAF_KEYS, CONDITION_SCHEMA
from .watch.users import UserStore

MAX_CONFIG = 256 * 1024
RULES_ROW_LIMIT = 101
INVENTORY_COLUMN_ROW_LIMIT = len(CANONICAL_FIELDS) + len(OPTIONAL_FIELDS)
KEEP_BACKUPS = 10
PREVIEW_SECONDS = 600
MAX_PENDING_PER_SESSION = 32
ABSENT_VERSION = "missing-configuration"
SECRET_PREFIX = ".dashboard-secret-"
STAGE_PREFIX = ".dashboard-staged-"
_VALIDATING = ContextVar("config_validation", default=False)
_RELOADING = ContextVar("config_reload", default=None)
_CONFIG_LOCKS = {}
_CONFIG_LOCKS_GUARD = threading.Lock()
_EDITORS = {}
_STRUCTURED_ABSENT = object()


def _config_thread_lock(path):
    key = str(path.resolve())
    with _CONFIG_LOCKS_GUARD:
        return _CONFIG_LOCKS.setdefault(key, threading.RLock())


@contextmanager
def _config_writer_lock(path, *, blocking=True, allow_read_only=False):
    """Serialize configuration writers in this process and across processes."""
    thread_lock = _config_thread_lock(path)
    if not thread_lock.acquire(blocking=blocking):
        raise BlockingIOError
    descriptor = None
    acquired = False
    try:
        if allow_read_only and path.resolve(strict=True) != path:
            raise ConfigurationError("Configuration path changed")
        lock_path = path.with_name(".config-" + path.name + ".lock")
        flags = os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
        try:
            descriptor = os.open(lock_path, flags | os.O_CREAT, 0o600)
        except OSError as exc:
            if not (allow_read_only and os.name == "posix" and exc.errno in {errno.EROFS, errno.EACCES}
                    and not os.access(path.parent, os.W_OK)):
                raise ConfigurationError("Cannot acquire the configuration writer lock") from exc
            # The editor cannot replace configuration here. Keep its process
            # mutex and still validate and lock any existing regular lock file.
            UserStore._trusted_directory_chain(path.parent)
            try:
                descriptor = os.open(lock_path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            except FileNotFoundError:
                yield
                return
        try:
            details = os.fstat(descriptor)
            if not stat.S_ISREG(details.st_mode) or details.st_nlink != 1:
                raise ConfigurationError("Configuration writer lock is unsafe")
            if os.name == "posix":
                if details.st_uid != os.geteuid():
                    raise ConfigurationError("Configuration writer lock is unsafe")
                if stat.S_IMODE(details.st_mode) & 0o077:
                    raise ConfigurationError("Configuration writer lock must be private")
            try:
                config_details = path.stat(follow_symlinks=False)
            except OSError:
                config_details = None
            if config_details is not None and (
                    config_details.st_dev, config_details.st_ino
            ) == (details.st_dev, details.st_ino):
                raise ConfigurationError("Configuration writer lock must not be the configuration file")
            if os.name == "posix":
                import fcntl
                fcntl.flock(descriptor, fcntl.LOCK_EX if blocking else fcntl.LOCK_EX | fcntl.LOCK_NB)
            else:
                import msvcrt
                os.lseek(descriptor, 0, os.SEEK_SET)
                try:
                    msvcrt.locking(descriptor, msvcrt.LK_LOCK if blocking else msvcrt.LK_NBLCK, 1)
                except PermissionError as exc:
                    if not blocking:
                        raise BlockingIOError from exc
                    raise
            acquired = True
        except ConfigurationError:
            raise
        except OSError as exc:
            if not blocking and isinstance(exc, BlockingIOError):
                raise
            raise ConfigurationError("Cannot acquire the configuration writer lock") from exc
        yield
    finally:
        try:
            try:
                if acquired:
                    try:
                        if os.name == "posix":
                            import fcntl
                            fcntl.flock(descriptor, fcntl.LOCK_UN)
                        else:
                            import msvcrt
                            os.lseek(descriptor, 0, os.SEEK_SET)
                            msvcrt.locking(descriptor, msvcrt.LK_UNLCK, 1)
                    except Exception:
                        logging.getLogger("cvebeacon").warning(
                            "Configuration writer lock release failed; continuing"
                        )
            finally:
                try:
                    if descriptor is not None:
                        os.close(descriptor)
                except Exception:
                    logging.getLogger("cvebeacon").warning(
                        "Configuration writer lock descriptor close failed; continuing"
                    )
        finally:
            try:
                thread_lock.release()
            except Exception:
                logging.getLogger("cvebeacon").warning(
                    "Configuration writer mutex release failed; continuing"
                )


class _ValidationLogFilter(logging.Filter):
    def filter(self, record):
        # Loader warnings can include user-controlled rule/channel labels.
        return not _VALIDATING.get()


logging.getLogger("cvebeacon").addFilter(_ValidationLogFilter())


def value(item):
    """Serialize a TOML value, including inline condition tables."""
    if isinstance(item, bool):
        return "true" if item else "false"
    if isinstance(item, str):
        return json.dumps(item, ensure_ascii=False).replace("\x7f", "\\u007f")
    if isinstance(item, int):
        # tomllib (and therefore load_config) accepts arbitrary-size integers.
        # Rejecting them here would make accepted live configurations unreadable.
        return str(item)
    if isinstance(item, float):
        return repr(item)
    if isinstance(item, (datetime, date, time)):
        return item.isoformat()
    if isinstance(item, list):
        return "[" + ", ".join(value(child) for child in item) + "]"
    if isinstance(item, dict):
        return "{ " + ", ".join(f"{value(key)} = {value(child)}" for key, child in item.items()) + " }"
    raise ValueError("Unsupported TOML value")


def dumps(document):
    """Write tables and arrays of tables; quote every key unambiguously."""
    lines = []

    def table(data, path=(), header=None):
        if header:
            lines.append(header)
        nested = []
        for key, item in data.items():
            child = (*path, key)
            name = ".".join(value(part) for part in child)
            if isinstance(item, dict):
                nested.append((item, child, f"[{name}]"))
            elif isinstance(item, list) and item and all(isinstance(row, dict) for row in item):
                nested.extend((row, child, f"[[{name}]]") for row in item)
            else:
                lines.append(f"{value(key)} = {value(item)}")
        lines.append("")
        for args in nested:
            table(*args)

    table(document)
    return "\n".join(lines)


_DIFF_ESCAPES = str.maketrans({
    "\u0085": "\\u0085",
    "\u2028": "\\u2028",
    "\u2029": "\\u2029",
})


def _serialized_lines(document):
    """Split serializer output only at the LF boundaries it generates."""
    lines = dumps(document).split("\n")
    if lines and lines[-1] == "":
        lines.pop()
    return lines


def _diff_lines(document):
    """Serialize diff lines with line separators shown as visible escapes."""
    return [line.translate(_DIFF_ESCAPES) for line in _serialized_lines(document)]


def defaults(cls, **overrides):
    result = {}
    for field in fields(cls):
        result[field.name] = (field.default if field.default is not MISSING else
                              field.default_factory() if field.default_factory is not MISSING else None)
    return {**result, **overrides}


WATCH_FIELDS = {key: item for key, item in defaults(WatchConfig).items()
                if key not in {"rules", "channels", "reporting_identity"}}
INVENTORY_FIELDS = {
    key: item for key, item in defaults(InventoryConfig, managed=True).items()
    if key not in {"managed_directory", "managed_users_path"}
}
SCHEMAS = {
    "watch": [("watch", WATCH_FIELDS)],
    "sources": [("sources", defaults(SourceConfig))],
    "reporting": [("watch.reporting", {"identity": "open"})],
    "inventory": [("inventory", INVENTORY_FIELDS), ("web", defaults(WebConfig))],
    "dashboard": [("dashboard", defaults(DashboardConfig))],
    "http": [("http", defaults(HttpConfig))],
    "system": [("state", {"database": ".cvebeacon/state.db"}), ("output", {"directory": "reports"})],
    "backup": [("backup", defaults(BackupConfig))],
    "notifications": [("notifications.teams", defaults(TeamsConfig)),
                      ("notifications.email", defaults(EmailConfig))],
}
SECTIONS = {
    "watch": "edit_watch", "sources": "edit_sources", "rules": "edit_rules",
    "channels": "edit_channels", "reporting": "edit_reporting",
    "inventory": "edit_inventory", "dashboard": "edit_dashboard",
    "http": "edit_http", "system": "edit_system", "backup": "edit_system",
    "notifications": "edit_channels", "product-mappings": "edit_inventory",
}
RULE_FIELDS = defaults(Rule)
MAPPING_FIELDS = dict.fromkeys(("vendor", "product", "cpe"))
BOOLEAN_FIELDS = {"managed", "web_snapshots", "enabled", "secure_cookie", "allow_insecure", "notify_reported",
                  "compress", "inventory_auto_remove", "shodan_internetdb_enabled", "shodan_account_enabled",
                  "client_contacts", "comment_updates"}
NUMBER_FIELDS = {"port", "max_items", "priority", "min_interval_seconds", "timeout_seconds",
                 "connect_timeout", "read_timeout", "retries", "backoff_seconds", "header_row",
                 "minimum_request_interval", "backfill_days", "overlap_minutes",
                 "session_lifetime_seconds", "session_idle_seconds", "retention_days", "keep_min",
                 "removal_grace_days"}
COMPLEX_FIELDS = {"sources", "channels", "events", "cvss_providers", "condition", "columns", "labels",
                  "to", "cc", "bcc", "recipients", "conversation_references"}
_PRESET_REQUIRED_COLUMNS = {key: key for key in CANONICAL_FIELDS}
_PRESET_GENERAL_COLUMNS = {key: key for key in (*CANONICAL_FIELDS, *OPTIONAL_FIELDS)}
_CONFIG_PRESETS = {
    "watch-nvd-only": ("watch", "watch-sources", ["nvd"]),
    "watch-all-catalogs": ("watch", "watch-sources", list(WATCH_SOURCES)),
    "inventory-required-columns": ("inventory", "columns", _PRESET_REQUIRED_COLUMNS),
    "inventory-general-inventory": ("inventory", "columns", _PRESET_GENERAL_COLUMNS),
    "watch-quiet-baseline": ("watch", "fields", {"initial": "baseline"}),
    "watch-backfill-7-days": ("watch", "fields", {"initial": "backfill", "backfill_days": 7}),
    "watch-full-history": ("watch", "fields", {"initial": "full"}),
    "backup-7-days": ("backup", "fields", {"retention_days": 7}),
    "backup-30-days": ("backup", "fields", {"retention_days": 30}),
    "backup-90-days": ("backup", "fields", {"retention_days": 90}),
}
# The ordinary form limit plus the encoded preset submitter it may carry.
CONFIG_PRESET_REQUEST_BYTES = 8192 + max(
    len(f"&preset={name}") for name in _CONFIG_PRESETS
)


# This security allowlist is deliberately independent of presentation metadata.
# New settings must be reviewed here before their changes preserve sessions.
_SESSION_SAFE_TABLES = {
    "watch": {"enabled", "sources", "initial", "backfill_days", "overlap_minutes", "language"},
    "sources": {"osv_enabled", "nvd_enabled", "cve_enabled", "euvd_enabled", "cisa_kev_enabled",
                "eu_kev_enabled", "epss_enabled", "vulncheck_enabled", "vulncheck_api_key_env",
                "vulncheck_api_key_file", "shodan_cvedb_enabled", "shodan_internetdb_enabled",
                "shodan_account_enabled", "shodan_api_key_file",
                "nvd_api_key_env", "nvd_api_key_file", "minimum_request_interval"},
    "inventory": {"path", "format", "worksheet", "header_row", "records_path", "delimiter", "encoding", "web_snapshots", "managed"},
    "web": {"inventory_sync", "removal_grace_days", "inventory_auto_remove"},
    "http": {"connect_timeout", "read_timeout", "retries", "backoff_seconds", "user_agent"},
    "state": {"database"}, "output": {"directory"},
    "backup": {"directory", "retention_days", "keep_min", "compress"},
    "notifications.teams": {"enabled", "webhook_env"},
    "notifications.email": {"enabled", "tenant_id_env", "client_id_env", "client_secret_env", "sender", "recipients"},
    "rule": {"name", "condition", "channels", "events", "cvss_providers", "enabled", "old_cves"},
    "mapping": {"vendor", "product", "cpe"},
    "columns": {"asset_id", "vendor", "product", "version", "category", "system_id", "ecosystem",
                "purl", "cpe", "repository", "commit", "client"},
}
_SESSION_CHANNEL_COMMON = {"type", "enabled", "grouping", "max_items", "min_interval_seconds",
                           "timeout_seconds", "allow_insecure", "notify_reported", "language"}
_SESSION_CHANNEL_TYPES = {
    "smtp": {"host", "port", "security", "username", "password_env", "password_file", "from", "to", "cc", "bcc", "format"},
    "graph": {"tenant_id", "client_id", "client_secret_env", "client_secret_file", "sender", "to", "cc", "bcc", "format"},
    "teams": {"webhook_url_env", "webhook_url_file"},
    "teams_bot": {"tenant_id", "app_id", "client_secret_file", "recipients",
                  "conversation_references", "service_url", "format"},
    "slack": {"webhook_url_env", "webhook_url_file"},
    "discord": {"webhook_url_env", "webhook_url_file"},
    "telegram": {"bot_token_env", "bot_token_file", "chat_id"},
    "matrix": {"homeserver", "room_id", "access_token_env", "access_token_file"},
    "ntfy": {"server", "topic", "token_env", "token_file", "priority"},
    "gotify": {"server", "app_token_env", "app_token_file", "priority"},
    "jira": {"site", "link_site", "project", "issue_type", "auth", "username",
             "token_env", "token_file", "labels", "comment_updates"},
    "webhook": {"url", "url_env", "url_file", "header_name", "header_value_env", "header_value_file"},
}
_SESSION_ABSENT = object()


def _toml_equal(left, right):
    """Python equality alone conflates TOML booleans, integers and floats."""
    if type(left) is not type(right):
        return False
    if isinstance(left, dict):
        return left.keys() == right.keys() and all(_toml_equal(left[key], right[key]) for key in left)
    if isinstance(left, list):
        return len(left) == len(right) and all(_toml_equal(a, b) for a, b in zip(left, right))
    return left == right


def _known_cvss_condition(key, value):
    qualifiers = CONDITION_SCHEMA.get(key, {}).get("qualifiers")
    return (
        qualifiers is not None
        and value.keys() <= {"score", *qualifiers}
        and type(value.get("score")) in (int, float)
        and all(isinstance(value[name], list)
                and all(isinstance(entry, str) and entry.strip().casefold() in choices
                        for entry in value[name])
                for name, choices in qualifiers.items() if name in value)
    )


def _session_condition_known(value):
    if not isinstance(value, dict):
        return False
    for key, child in value.items():
        if key in {"any", "all"}:
            if not isinstance(child, list) or not all(_session_condition_known(row) for row in child):
                return False
        elif key == "not":
            if not _session_condition_known(child):
                return False
        elif key not in LEAF_KEYS:
            return False
        elif isinstance(child, dict):
            if not _known_cvss_condition(key, child):
                return False
        elif isinstance(child, list) and any(isinstance(item, (dict, list)) for item in child):
            return False
    return True


def _session_table_changed(before, after, allowed, nested=None):
    before = {} if before is _SESSION_ABSENT else before
    after = {} if after is _SESSION_ABSENT else after
    if not isinstance(before, dict) or not isinstance(after, dict):
        return True
    for key in before.keys() | after.keys():
        old, new = before.get(key, _SESSION_ABSENT), after.get(key, _SESSION_ABSENT)
        if _toml_equal(old, new):
            continue
        if nested and key in nested:
            if nested[key](old, new):
                return True
        elif key not in allowed:
            return True
        else:
            for item in (old, new):
                if item is _SESSION_ABSENT:
                    continue
                if key == "condition":
                    if not _session_condition_known(item):
                        return True
                elif isinstance(item, dict) or isinstance(item, list) and any(isinstance(child, (dict, list)) for child in item):
                    return True
    return False


def _session_rows_changed(before, after, schema):
    before = [] if before is _SESSION_ABSENT else before
    after = [] if after is _SESSION_ABSENT else after
    if not isinstance(before, list) or not isinstance(after, list):
        return True
    for index in range(max(len(before), len(after))):
        old = before[index] if index < len(before) else _SESSION_ABSENT
        new = after[index] if index < len(after) else _SESSION_ABSENT
        if not _toml_equal(old, new) and _session_table_changed(old, new, _SESSION_SAFE_TABLES[schema]):
            return True
    return False


def _session_channels_changed(before, after):
    before = {} if before is _SESSION_ABSENT else before
    after = {} if after is _SESSION_ABSENT else after
    if not isinstance(before, dict) or not isinstance(after, dict):
        return True
    for name in before.keys() | after.keys():
        old, new = before.get(name, _SESSION_ABSENT), after.get(name, _SESSION_ABSENT)
        if _toml_equal(old, new):
            continue
        for row in (old, new):
            if row is not _SESSION_ABSENT:
                if not isinstance(row, dict):
                    return True
                kind = row.get("type")
                if not isinstance(kind, str) or kind.strip().casefold() not in _SESSION_CHANNEL_TYPES:
                    return True
        allowed = _SESSION_CHANNEL_COMMON.copy()
        # A type transition must classify removals and additions separately.
        for row in (old, new):
            if row is not _SESSION_ABSENT:
                allowed.update(_SESSION_CHANNEL_TYPES[row["type"].strip().casefold()])
        if _session_table_changed(old, new, allowed):
            return True
    return False


def session_settings_changed(before, after):
    """End sessions for every changed setting without an explicit classification."""
    nested = {
        "watch": lambda old, new: _session_table_changed(old, new, _SESSION_SAFE_TABLES["watch"], {
            "rules": lambda a, b: _session_rows_changed(a, b, "rule"),
            "channels": _session_channels_changed,
        }),
        "notifications": lambda old, new: _session_table_changed(old, new, set(), {
            key: lambda a, b, key=key: _session_table_changed(a, b, _SESSION_SAFE_TABLES["notifications." + key])
            for key in ("teams", "email")
        }),
        "inventory": lambda old, new: _session_table_changed(old, new, _SESSION_SAFE_TABLES["inventory"], {
            "columns": lambda a, b: _session_table_changed(a, b, _SESSION_SAFE_TABLES["columns"]),
        }),
        "product_mappings": lambda old, new: _session_rows_changed(old, new, "mapping"),
    }
    for section in ("sources", "http", "state", "output", "web"):
        nested[section] = lambda a, b, section=section: _session_table_changed(a, b, _SESSION_SAFE_TABLES[section])
    nested["backup"] = lambda a, b: _session_table_changed(a, b, _SESSION_SAFE_TABLES["backup"])
    return _session_table_changed(before, after, set(), nested)


def access_settings_changed(before, after, updated, baseline, running):
    return (before is None or session_settings_changed(before, after)
            or updated.dashboard != baseline.dashboard or updated.dashboard != running.dashboard
            or updated.watch.users_database != baseline.watch.users_database
            or updated.watch.users_database != running.watch.users_database
            or updated.watch.reporting_identity != baseline.watch.reporting_identity
            or updated.watch.reporting_identity != running.watch.reporting_identity)


def get_table(document, path):
    result = document
    for key in path.split("."):
        result = result.get(key, {})
        if not isinstance(result, dict):
            raise ConfigurationError("Configuration section must be a table")
    return result


def set_table(document, path, data):
    parts = path.split(".")
    result = document
    for key in parts[:-1]:
        result = result.setdefault(key, {})
    if path == "watch":
        data = {**data, **{key: item for key, item in result.get("watch", {}).items()
                          if key in {"rules", "channels", "reporting"}}}
    result[parts[-1]] = data


def check_document(document):
    """Never carry unknown inline credential fields into a preview or rewrite."""
    allowed = {"watch", "product_mappings", "notifications", "update"}
    allowed.update(path for specs in SCHEMAS.values() for path, _ in specs if "." not in path)
    if set(document) - allowed:
        raise ConfigurationError("Unrecognized configuration fields; review the file before editing")
    if set(get_table(document, "update")) - {"enabled", "daily", "repository", "allow_prereleases"}:
        raise ConfigurationError("Unrecognized update fields; privileged policy is administrator-owned")
    for specs in SCHEMAS.values():
        for path, schema in specs:
            extra = {"rules", "channels", "reporting"} if path == "watch" else set()
            if set(get_table(document, path)) - set(schema) - extra:
                raise ConfigurationError("Unrecognized configuration fields; review the file before editing")
    if set(get_table(document, "notifications")) - {"teams", "email"}:
        raise ConfigurationError("Unrecognized notification fields")
    inventory = get_table(document, "inventory")
    columns = inventory.get("columns")
    if columns is not None:
        if not isinstance(columns, dict):
            raise ConfigurationError("inventory.columns must be a table")
        allowed_columns = set(CANONICAL_FIELDS) | set(OPTIONAL_FIELDS)
        if set(columns) - allowed_columns:
            raise ConfigurationError("Unrecognized inventory column keys; review the file before editing")
        if any(isinstance(item, (dict, list)) for item in columns.values()):
            raise ConfigurationError("Inventory column mappings must not be arrays or tables")
        # The loader stringifies scalar headings. The row editor cannot
        # represent them faithfully, so those tables use the TOML fallback.
    rules = get_table(document, "watch").get("rules", [])
    mappings = document.get("product_mappings", [])
    for rows, schema in ((rules, RULE_FIELDS), (mappings, MAPPING_FIELDS)):
        if not isinstance(rows, list) or any(not isinstance(row, dict) or set(row) - set(schema) for row in rows):
            raise ConfigurationError("Unrecognized configuration row fields")
    for row in get_table(document, "watch.channels").values():
        kind = row.get("type") if isinstance(row, dict) else None
        folded = kind.strip().casefold() if isinstance(kind, str) else None
        if not isinstance(row, dict) or folded not in TYPE_KEYS:
            raise ConfigurationError("Unknown channel type")
        if set(row) - COMMON_KEYS - TYPE_KEYS[folded]:
            raise ConfigurationError("Unrecognized channel fields; use secret references")
    # The core loader accepts older env names more liberally. The editor only
    # permits names, never pasted URLs or credential assignments. A channel
    # may itself be named something like data_env, so only string values of
    # credential fields are references.
    def references(item, path=()):
        if isinstance(item, dict):
            for key, child in item.items():
                if (key.endswith("_env") and isinstance(child, str)
                        and child.strip() and ENV_NAME_PATTERN.fullmatch(child.strip()) is None):
                    error = ConfigurationError(
                        "Credential references must be environment variable names")
                    if (len(path) >= 4 and path[0] == "watch" and path[1] == "rules"
                            and path[3] == "cvss_providers"):
                        # The provider text control owns this value; the
                        # ".references" suffix keeps the document-check message
                        # while naming the rule field for the form link.
                        error.field_key = f"watch.rules[{path[2]}].cvss_providers.references"
                    raise error
                references(child, (*path, key))
        elif isinstance(item, list):
            for index, child in enumerate(item):
                references(child, (*path, index))
    references(document)


def _hide_inventory_headings(document):
    """Mask credential-shaped inventory headings on an already-copied document."""
    inventory = document.get("inventory") if isinstance(document, dict) else None
    columns = inventory.get("columns") if isinstance(inventory, dict) else None
    if isinstance(columns, dict):
        for key, heading in list(columns.items()):
            if isinstance(heading, str) and _CREDENTIAL_TEXT.search(heading):
                columns[key] = "[redacted]"
    return document


def redacted(document):
    if isinstance(document, dict):
        result = {key: ("[redacted]" if isinstance(child, str)
                        and (key == "url" or key.endswith("_url")) else redacted(child))
                  for key, child in document.items()}
        return _hide_inventory_headings(result)
    if isinstance(document, list):
        return [redacted(child) for child in document]
    return document


def safe_error(error, document, path):
    message = str(error).replace(str(path), "configuration").replace(str(path.parent), "configuration directory")
    strings = []
    labels = []
    known = {"any", "all", "not", *LEAF_KEYS, *COMMON_KEYS, *RULE_FIELDS, *MAPPING_FIELDS}
    for leaf in CONDITION_SCHEMA.values():
        known.update(leaf.get("qualified_example", {}))
        known.update(leaf.get("qualifiers", {}))
    known.update(SECTIONS)
    known.update({"state", "output", "product_mappings", "notifications", "teams", "email"})
    for specs in SCHEMAS.values():
        for path, schema in specs:
            known.update(path.split("."))
            known.update(schema)
    known.update(key for keys in TYPE_KEYS.values() for key in keys)
    def collect(item, field=None):
        if isinstance(item, dict):
            for key, child in item.items():
                if field in {"channels", "roles"}:
                    labels.append(key)
                    collect(child)
                else:
                    if key not in known:
                        strings.append(key)
                    collect(child, key)
        elif isinstance(item, list):
            for child in item:
                collect(child, field)
        elif isinstance(item, str) and item:
            if field in {"name", "role", "channels"}:
                labels.append(item)
            else:
                strings.append(item)
    collect(document)
    # Loader guidance can interpolate values with repr() or JSON quoting, so
    # redact the escaped representations as well as the literal strings.
    variants = set()
    for text in labels:
        if _CREDENTIAL_TEXT.search(text) or "@" in text:
            strings.append(text)
        for value in {text, text.strip(), text.casefold(), text.strip().casefold()} - {""}:
            variants.update((repr(value), json.dumps(value, ensure_ascii=False)))
    for text in strings:
        normalized = {text, text.strip(), text.casefold(), text.strip().casefold()}
        for value in normalized:
            variants.add(value)
            variants.add(repr(value))
            variants.add(repr(value)[1:-1])
            variants.add(json.dumps(value, ensure_ascii=False))
            variants.add(json.dumps(value, ensure_ascii=False)[1:-1])
    # Preserve loader guidance, but never repeat submitted values or unknown
    # keys (including labels and URLs) in error output.
    for text in sorted((item for item in variants if item), key=len, reverse=True):
        if len(text) > 2:
            message = message.replace(text, "[value]")
        else:
            message = re.sub(r"(?<![\w])" + re.escape(text) + r"(?![\w])", "[value]", message)
    return message


def _channel_loader_field(error, document):
    """Identify the channel and field referenced by a loader error."""
    channels = get_table(document, "watch.channels")
    message = str(error)
    for name, row in channels.items():
        if not isinstance(name, str) or not isinstance(row, dict):
            continue
        marker = f"watch channel {name!r} "
        if not message.startswith(marker):
            continue
        field = re.match(r"([a-z_]+)(?:\[\d+\])? ", message[len(marker):])
        if field:
            return name, field[1]
    return None


def _config_loader_field_key(error, document):
    """Map loader-owned errors to structured controls without exposing values."""
    message = str(error)
    if message.startswith(("watch.sources ", "unknown watch source:")):
        return "watch.sources"
    if message.startswith(("inventory.columns ", "Inventory column mappings")):
        return "inventory.columns"
    rules = get_table(document, "watch").get("rules", [])
    if isinstance(rules, list):
        indexed = re.match(r"watch\.rules\[(\d+)\]\.([a-z_]+) ", message)
        if indexed:
            return f"watch.rules[{indexed.group(1)}].{indexed.group(2)}"
        duplicate = re.match(r"watch\.rules\[(\d+)\] duplicate watch rule name ", message)
        if duplicate:
            return f"watch.rules[{duplicate.group(1)}].name"
        for index, row in enumerate(rules):
            if not isinstance(row, dict) or not isinstance(row.get("name"), str):
                continue
            prefix = f"watch rule {row['name'].strip()!r} cvss_providers"
            if message.startswith(prefix):
                return f"watch.rules[{index}].cvss_providers"
            sole_euvd = (f"watch rule {row['name'].strip()!r} selects only "
                         "the euvd CVSS provider")
            if message.startswith(sole_euvd):
                return f"watch.rules[{index}].cvss_providers.euvd"
    mappings = document.get("product_mappings")
    if isinstance(mappings, list):
        entry = re.match(r"product_mappings entry (\d+) must use a CPE 2\.3 name", message)
        if entry:
            return f"product_mappings[{int(entry.group(1)) - 1}].cpe"
        entry = re.match(r"product_mappings entry (\d+) requires ", message)
        if entry:
            return f"product_mappings[{int(entry.group(1)) - 1}].vendor"
    for identity in _LOADER_FIELD_IDENTITIES:
        if message.startswith(identity + " "):
            return identity
    return None


def _remap_form_row(index, attribute):
    if not has_request_context():
        return index
    indices = getattr(g, attribute, None)
    if not indices or index >= len(indices):
        return index
    return indices[index]


def _remap_loader_field_key(identity):
    """Translate a candidate row index back to the submitted form row."""
    if not identity or not has_request_context():
        return identity
    for prefix, attribute in (("watch.rules", "config_rule_indices"),
                              ("product_mappings", "config_mapping_indices")):
        match = re.fullmatch(re.escape(prefix) + r"\[(\d+)\]\.(.+)", identity)
        if match is not None:
            return f"{prefix}[{_remap_form_row(int(match.group(1)), attribute)}].{match.group(2)}"
    return identity


def _field_error_control_id(section, identity, groups=None, document=None):
    if section == "watch" and identity == "watch.sources":
        return "g0_sources"
    if section == "inventory" and identity == "inventory.columns":
        return "g0_columns"
    if section == "rules":
        match = re.fullmatch(r"watch\.rules\[(\d+)\]\.cvss_providers(?:\.(?:euvd|references))?", identity or "")
        if match:
            return f"g{match.group(1)}_cvss_providers"
    if identity and groups:
        indexed = re.fullmatch(r"(?:watch\.rules|product_mappings)\[(\d+)\]\.([A-Za-z_]+)(?:\.(?:euvd|references))?",
                               identity)
        if indexed:
            index = int(indexed.group(1))
            if index < len(groups):
                for control in groups[index]["controls"]:
                    if control["key"] == indexed.group(2) and not control["readonly"]:
                        editable = _editable_rendered_control(
                            section, groups, control["id"], document)
                        if editable is not None:
                            return editable["id"]
        exact = [control for group in groups for control in group["controls"]
                 if control["identity"] == identity and not control["readonly"]]
        if len(exact) == 1:
            editable = _editable_rendered_control(
                section, groups, exact[0]["id"], document)
            if editable is not None:
                return editable["id"]
    return None


def _control_rendered(section, index, control, groups, document):
    """Whether the page renders this control with its ordinary control ID."""
    if section != "rules" or control["key"] not in {"condition", "channels", "events"}:
        return True
    if has_request_context():
        state = getattr(g, "rule_builder", None)
        rows = state.get("rows") if isinstance(state, dict) else None
        if isinstance(rows, dict) and isinstance(rows.get(index), dict):
            return rows[index].get("mode") == "text"
    if document is None:
        return False
    try:
        from .dashboard_rule_builder import render_rule_builder_rows
    except ModuleNotFoundError as error:
        if error.name != f"{__package__}.dashboard_rule_builder":
            raise
        return False
    try:
        stored = render_rule_builder_rows(document, len(groups))
    except Exception:
        # A stored row that cannot be presented gets no link; the message
        # stays at page level.
        return False
    return stored.get(index, {}).get("mode") == "text"


def _editable_rendered_control(section, groups, control_id, document=None):
    """Return the rendered control when that control accepts edits."""
    if groups is None or not control_id:
        return None
    for index, group in enumerate(groups):
        for control in group["controls"]:
            if control["id"] == control_id:
                if control["readonly"] or not _control_rendered(
                        section, index, control, groups, document):
                    return None
                return control
    return None


def _field_error_message(identity, fallback):
    if identity == "watch.sources":
        return "Watch catalog settings are invalid. Include NVD and choose supported catalog names."
    if identity == "inventory.columns":
        return "Inventory column mappings are invalid. Include the required asset_id mapping and use a valid table."
    if re.fullmatch(r"watch\.rules\[\d+\]\.cvss_providers\.euvd", identity or ""):
        return ("CVSS provider settings are invalid. Enable the EUVD catalog "
                "or choose an additional provider.")
    if identity == "watch.rules" or re.fullmatch(r"watch\.rules\[\d+\]\.cvss_providers", identity or ""):
        return "CVSS provider settings are invalid. Choose supported providers."
    return fallback


def _private_directory(path):
    if path.is_symlink():
        raise ConfigurationError("Protected directory must not be a symbolic link")
    ensure_private_directory(path)
    if os.name == "posix":
        UserStore._trusted_directory_chain(path)
        if stat.S_IMODE(path.stat().st_mode) != 0o700:
            raise ConfigurationError("Protected directory must have owner-only permissions")
    return path


def read_regular(path, *, private=False):
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    fd = os.open(path, flags)
    try:
        info = os.fstat(fd)
        current = path.lstat()
        # Compare identity, not whole stat results: Windows fills fstat and
        # lstat fields differently for the same file.
        if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
                or not stat.S_ISREG(current.st_mode)
                or getattr(current, "st_file_attributes", 0) & 0x400
                or (current.st_dev, current.st_ino) != (info.st_dev, info.st_ino)):
            raise ConfigurationError("Configuration must be a regular file with one link")
        if os.name == "posix" and (info.st_uid != os.geteuid() or info.st_mode & (0o077 if private else 0o022)):
            raise ConfigurationError("Unsafe configuration ownership or permissions")
        with os.fdopen(fd, "rb", closefd=False) as handle:
            content = handle.read(MAX_CONFIG + 1)
        if len(content) > MAX_CONFIG:
            raise ConfigurationError("Configuration exceeds the size limit")
        signature = hashlib.sha256(content + repr((info.st_dev, info.st_ino, info.st_mtime_ns,
                                                    info.st_mode, info.st_uid, info.st_gid)).encode()).hexdigest()
        return content, info, signature
    finally:
        os.close(fd)


def write_temp(directory, content, *, info=None, prefix=".config-"):
    if os.name == "nt" and prefix in (STAGE_PREFIX, SECRET_PREFIX):
        # A renamed file retains its ACL. Protect the contents from the first write.
        path = Path(directory) / (prefix + secrets.token_hex(8))
        try:
            fd = private_file(path, create=True, exclusive=True)
        except StateError as exc:
            raise OSError("Cannot create a private settings file") from exc
    else:
        fd, name = tempfile.mkstemp(prefix=prefix, dir=directory)
        path = Path(name)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(content)
            if info is not None:
                if os.name == "posix":
                    current = os.fstat(handle.fileno())
                    if (current.st_uid, current.st_gid) != (info.st_uid, info.st_gid):
                        os.fchown(handle.fileno(), info.st_uid, info.st_gid)
                os.fchmod(handle.fileno(), stat.S_IMODE(info.st_mode)) if hasattr(os, "fchmod") else None
            handle.flush()
            os.fsync(handle.fileno())
        return path
    except BaseException:
        path.unlink(missing_ok=True)
        raise


def sync_directory(path):
    if os.name == "posix":
        descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
        try:
            os.fsync(descriptor)
        finally:
            os.close(descriptor)


def project_document(document, section):
    """Return only the selected section's editable values for its diff."""
    if section in SCHEMAS:
        projected = {}
        for path, schema in SCHEMAS[section]:
            source = get_table(document, path)
            set_table(projected, path, {key: source[key] for key in schema if key in source})
        return projected
    if section == "rules":
        return {"watch": {"rules": get_table(document, "watch").get("rules", [])}}
    if section == "product-mappings":
        return {"product_mappings": document.get("product_mappings", [])}
    if section == "channels":
        return {"watch": {"channels": get_table(document, "watch.channels")}}
    return document


def _rendered_heading(heading):
    """The heading value the review diff displays."""
    return "[redacted]" if isinstance(heading, str) and _CREDENTIAL_TEXT.search(heading) else heading


def diff_projection(document, section):
    """Project a section for display and hide credential-shaped headings."""
    return redacted(project_document(document, section))


INVENTORY_HIDDEN_HEADING_NOTICE = (
    "Inventory column mapping changed; credential-shaped heading values are hidden.")


def inventory_heading_change_hidden(document, candidate):
    """Whether a key's heading changed but its rendered value did not."""
    stored = get_table(document, "inventory").get("columns")
    submitted = get_table(candidate, "inventory").get("columns")
    stored = stored if isinstance(stored, dict) else {}
    submitted = submitted if isinstance(submitted, dict) else {}
    missing = object()
    for key in set(stored) | set(submitted):
        before = stored.get(key, missing)
        after = submitted.get(key, missing)
        if before is missing or after is missing:
            # A mapping added or removed is visible in the diff.
            continue
        if value(before) == value(after):
            # An untouched non-text scalar such as nan serializes identically.
            continue
        if _rendered_heading(before) == _rendered_heading(after):
            return True
    return False


def document_get(document, path, default=None):
    result = document
    for key in path:
        try:
            result = result[key]
        except (KeyError, IndexError, TypeError):
            return default
    return result


def document_set(document, path, value):
    result = document
    for key in path[:-1]:
        result = result[key]
    result[path[-1]] = value


def replacement_document(document, replacements, config):
    """Point every consumer of a replaced target at its staged bytes."""
    result = deepcopy(document)
    staged = {replacement.target: str(replacement.staged) for replacement in replacements}
    for path, value in secret_references(result).items():
        if not path[-1].endswith("_file") or not value:
            continue
        target = effective_reference_path(config, path)
        if target in staged:
            document_set(result, path, staged[target])
            # The paired environment reference would mask the staged bytes for
            # this consumer during validation. Leave the document being saved
            # untouched; only the validation copy drops the environment key.
            parent = document_get(result, path[:-1])
            if isinstance(parent, dict):
                parent.pop(path[-1][:-5] + "_env", None)
    for replacement in replacements:
        document_set(result, replacement.reference, str(replacement.staged))
    return result


def effective_environment(document, path):
    """Return the environment reference the loaded configuration would use."""
    value = document_get(document, path)
    if isinstance(value, str) and value.strip():
        return value.strip()
    if path == ("sources", "nvd_api_key_env"):
        return defaults(SourceConfig)["nvd_api_key_env"]
    if path == ("sources", "vulncheck_api_key_env"):
        return defaults(SourceConfig)["vulncheck_api_key_env"]
    return None


def effective_environment_row(row, key, prefix):
    value = row.get(key)
    if isinstance(value, str) and value.strip():
        return value.strip()
    if prefix == ("sources",) and key == "nvd_api_key_env":
        return defaults(SourceConfig)["nvd_api_key_env"]
    if prefix == ("sources",) and key == "vulncheck_api_key_env":
        return defaults(SourceConfig)["vulncheck_api_key_env"]
    return None


def environment_precedence(name):
    try:
        value = os.environ.get(name, "")
    except (TypeError, ValueError):
        return False
    return bool(value and value.strip())


def source_effective_states(config):
    """The configured state shown in Settings; never includes a secret value."""
    sources = config.sources
    return {
        "vulncheck": (
            "on" if sources.vulncheck_enabled and config.vulncheck_api_key()
            else "off: no token" if sources.vulncheck_enabled
            else "off: disabled"
        ),
        "vulncheck_env": sources.vulncheck_api_key_env,
        "shodan_cvedb": "on" if sources.shodan_cvedb_enabled else "off: disabled",
        "shodan_account": (
            "off: disabled" if not (sources.shodan_internetdb_enabled and sources.shodan_account_enabled)
            else "on" if config.shodan_api_key() else "off: no key"
        ),
    }


def generated_file_paths(config, current_config):
    """Effective references to editor-generated secret files."""
    directory = _secret_directory(current_config).resolve()
    return {path.resolve() for path in effective_paths(config).values()
            if path.name.startswith(SECRET_PREFIX) and _inside(path.resolve(), directory)}


def _database_paths(path):
    return {
        path,
        path.with_name(path.name + "-wal"),
        path.with_name(path.name + "-shm"),
        path.with_name(path.name + "-journal"),
        Path(str(path) + ".lock"),
    }


def _config_reference_paths(configs):
    result = set()
    for config in configs:
        if config.sources is not None and config.sources.nvd_api_key_file is not None:
            result.add(config.sources.nvd_api_key_file.resolve())
        if config.sources is not None and config.sources.vulncheck_api_key_file is not None:
            result.add(config.sources.vulncheck_api_key_file.resolve())
        if config.sources is not None and config.sources.shodan_api_key_file is not None:
            result.add(config.sources.shodan_api_key_file.resolve())
        for channel in config.watch.channels:
            for key in CREDENTIAL_FIELDS.get(channel.type, ()):
                if not key.endswith("_file"):
                    continue
                reference = channel.secret(key[:-5])
                if reference is not None and reference.file is not None:
                    result.add(reference.file.resolve())
    return result


def _operation_storage_paths(config):
    """Files and private directory used by dashboard operations."""
    job_directory = (Path(config.database_path).parent / "dashboard-jobs").resolve()
    files = {(job_directory / "dashboard-jobs.db").resolve()}
    try:
        files.update(path.resolve() for path in job_directory.glob("job-*.log"))
    except OSError:
        pass
    files.add(Path(config.database_path).resolve().parent / LOCK_NAME)
    files.add(run_lock_path(config).resolve())
    for lock_path in (Path(config.database_path).resolve().parent / LOCK_NAME, run_lock_path(config)):
        files.update(owner_storage_paths(lock_path))
    return files, {job_directory, config.database_path.parent / "web-assets",
                   config.database_path.parent / "web-inventory", config.inventory_directory}


def _candidate_derived_paths(updated, configs):
    """Candidate sidecars, job storage and run locks for changed storage roots."""
    state_changed = not any(_same_path(updated.database_path.resolve(),
                                       config.database_path.resolve())
                            for config in configs)
    state_parent_changed = not any(
        _same_path(updated.database_path.resolve().parent,
                   config.database_path.resolve().parent)
        for config in configs)
    watch_changed = not any(_same_path(updated.watch.database.resolve(),
                                       config.watch.database.resolve())
                            for config in configs)
    watch_parent_changed = not any(
        _same_path(updated.watch.database.resolve().parent,
                   config.watch.database.resolve().parent)
        for config in configs)
    files = set()
    directories = set()
    if state_parent_changed:
        directories.update({updated.database_path.parent / "web-assets",
                            updated.database_path.parent / "web-inventory", updated.inventory_directory})
        files.add(Path(updated.database_path).resolve().parent / LOCK_NAME)
        files.update(owner_storage_paths(Path(updated.database_path).resolve().parent / LOCK_NAME))
        job_directory = (Path(updated.database_path).parent / "dashboard-jobs").resolve()
        directories.add(job_directory)
        files.add((job_directory / "dashboard-jobs.db").resolve())
        try:
            files.update(path.resolve() for path in job_directory.glob("job-*.log"))
        except OSError:
            pass
    if state_changed:
        files.update(path.resolve() for path in _database_paths(updated.database_path)
                     if path != updated.database_path)
    if watch_changed:
        files.update(path.resolve() for path in _database_paths(updated.watch.database)
                     if path != updated.watch.database)
    if watch_parent_changed:
        files.update(path.resolve() for path in _database_paths(updated.watch.users_database))
        files.add(Path(updated.watch.database).resolve().parent / LOCK_NAME)
        files.update(owner_storage_paths(run_lock_path(updated)))
    candidate_backup = (updated.backup.directory
                        or Path(updated.database_path).parent / "backups")
    if not any(_same_path(candidate_backup.resolve(),
                          (config.backup.directory
                           or Path(config.database_path).parent / "backups").resolve())
               for config in configs):
        directories.add(candidate_backup.resolve())
    return files, directories


def _protected_paths(configs, backup_dir, documents=(), *, base=None, reference_target=None):
    """Files and directories that operational or secret writes must not touch."""
    files = set()
    references = set()
    directories = set()
    directories.add(backup_dir.resolve())
    for config in configs:
        files.add(config.config_path.resolve())
        files.add(config.config_path.with_name(
            ".config-" + config.config_path.name + ".lock").resolve())
        files.update(path.resolve() for path in _database_paths(config.watch.database))
        files.update(path.resolve() for path in _database_paths(config.database_path))
        files.update(path.resolve() for path in _database_paths(config.watch.users_database))
        directories.add((config.backup.directory or Path(config.database_path).parent / "backups").resolve())
        if config.inventory is not None and config.inventory.path is not None:
            files.add(config.inventory.path.resolve())
        secret_directory = _secret_directory(config).resolve()
        directories.add(secret_directory)
        try:
            if secret_directory.is_dir() and not secret_directory.is_symlink():
                references.update(path.resolve() for path in secret_directory.iterdir()
                                  if path.is_file() and not path.is_symlink())
        except OSError:
            pass
        operation_files, operation_directories = _operation_storage_paths(config)
        files.update(operation_files)
        directories.update(operation_directories)
    references.update(_config_reference_paths(configs))
    for document in documents:
        for path, value in secret_references(document).items():
            if not path[-1].endswith("_file") or not value:
                continue
            try:
                references.add(resolve_reference(value, base))
            except (OSError, RuntimeError, ValueError):
                raise ConfigurationError("Secret file reference is not a valid path") from None
    if reference_target is not None:
        references = {path for path in references
                      if not _same_path(path, reference_target)}
    files.update(references)
    return files, directories


def secret_target(reference, base, configs, backup_dir, *, documents=()):
    """Resolve a writable existing secret file inside the current data directory."""
    if not isinstance(configs, (tuple, list)):
        configs = [configs]
    raw = Path(reference).expanduser()
    if not raw.is_absolute():
        raw = base / raw
    if raw.is_symlink():
        raise ConfigurationError("Secret file reference must not be a symbolic link")
    try:
        target = raw.resolve()
    except (OSError, RuntimeError, ValueError):
        raise ConfigurationError("Secret file reference is not a valid path") from None
    if is_owner_record_path(raw.absolute()) or is_owner_record_path(target):
        raise ConfigurationError("Secret file reference must not alias operation holder storage")
    data_directory = configs[0].watch.users_database.parent.resolve()
    if target == data_directory or not _inside(target, data_directory):
        raise ConfigurationError(
            "Secret file content rotation must stay inside the protected data directory"
        )
    protected_files, protected_dirs = _protected_paths(
        configs, backup_dir, documents, base=base, reference_target=target)
    if any(_same_path(target, item) for item in protected_files):
        raise ConfigurationError(
            "Secret file reference must not alias configuration, account, operational or backup data"
        )
    backup_root = backup_dir.resolve()
    if target == backup_root or _inside(target, backup_root):
        raise ConfigurationError("Secret file reference must not alias a backup store")
    secret_directories = {_secret_directory(config).resolve() for config in configs}
    for directory in protected_dirs:
        if target == directory:
            raise ConfigurationError("Secret file reference must not alias a protected directory")
        if _inside(target, directory) and directory not in secret_directories:
            raise ConfigurationError("Secret file reference must not alias a protected directory")
    if not any(_inside(target, directory) for directory in secret_directories):
        for config in configs:
            if _inside(target, config.output_dir.resolve()):
                raise ConfigurationError("Secret file reference must not alias report output files")
    safe_secret_target(target)
    return target


@dataclass
class Pending:
    owner: str
    section: str
    version: str
    document: dict
    expires: float
    staged: tuple[Path, ...]
    replacements: tuple["Replacement", ...]
    lockout: bool
    references: tuple[Path, ...] = ()
    created: float = field(default_factory=clock.time)
    origin: tuple[str, str | None] = ("full", None)
    baseline_document: dict | None = None


@dataclass(frozen=True)
class Replacement:
    target: Path
    staged: Path
    reference: tuple[str, ...]
    environment: tuple[str, ...]


class Editor:
    def __init__(self, app, config, host):
        self.path = config.config_path
        self.config = config
        self.host = host
        self.lock = threading.RLock()
        self.pending = {}
        self.temporary = set()
        self.target = app.wsgi_app
        self.active_app = app
        self.jobs = app.extensions.get("dashboard_jobs")
        self.backup_dir = self.path.parent / ("." + self.path.name + ".backups")
        self.secret_dir = config.watch.users_database.parent / "dashboard-secrets"
        with _CONFIG_LOCKS_GUARD:
            _EDITORS.setdefault(str(self.path.resolve()), WeakSet()).add(self)

    def __call__(self, environ, start_response):
        # Select an immutable generation without serializing unrelated requests
        # (password hashing and queries may take time).
        with self.lock:
            target = self.target
        return target(environ, start_response)

    def read_only(self):
        """Whether the configuration directory permits atomic replacement."""
        return not os.access(self.path.parent, os.W_OK | os.X_OK)

    def snapshot(self):
        """Read raw bytes, version signature and the TOML document if parseable."""
        if os.name == "posix":
            UserStore._trusted_directory_chain(self.path.parent)
        try:
            content, info, version = read_regular(self.path)
        except FileNotFoundError:
            return None, b"", None, ABSENT_VERSION
        try:
            document = tomllib.loads(content.decode("utf-8"))
        except (ValueError, UnicodeError, RecursionError):
            document = None
        return document, content, info, version

    def current_version(self):
        try:
            return read_regular(self.path)[2]
        except FileNotFoundError:
            return ABSENT_VERSION

    def read(self):
        document, content, info, version = self.snapshot()
        if document is None:
            if info is None:
                raise ConfigurationError(
                    "Configuration is missing; restore a retained backup or repair the file")
            raise ConfigurationError(
                "Configuration cannot be decoded; restore a retained backup or repair the file")
        # Refuse to render malformed/unknown fields, including nested condition
        # content. Validate the live file directly so a read-only directory can
        # still be viewed without writing a temporary file.
        check_document(document)
        token = _VALIDATING.set(True)
        try:
            config = load_config(self.path)
        except ConfigurationError:
            raise ConfigurationError(
                "Configuration is invalid; restore a retained backup or repair the file") from None
        finally:
            _VALIDATING.reset(token)
        self.secret_dir = config.watch.users_database.parent / "dashboard-secrets"
        return document, content, info, version, config

    def validate(self, document):
        try:
            check_document(document)
        except ConfigurationError as error:
            field_key = _remap_loader_field_key(getattr(error, "field_key", None))
            if field_key is not None:
                error.field_key = field_key
            raise
        try:
            content = dumps(document).encode("utf-8")
        except (TypeError, ValueError, RecursionError):
            raise ConfigurationError("Cannot serialize this configuration value") from None
        if len(content) > MAX_CONFIG:
            raise ConfigurationError("Configuration exceeds the size limit")
        temporary = write_temp(self.path.parent, content)
        token = _VALIDATING.set(True)
        try:
            config = replace(load_config(temporary), config_path=self.path)
            if config.effective_inventory is None and not (config.watch.enabled or config.has_managed_dashboard):
                raise ConfigurationError("The dashboard requires inventory.path or watch.enabled")
            return config, content
        except ConfigurationError as error:
            sanitized = ConfigurationError(safe_error(error, document, temporary))
            channel_field = _channel_loader_field(error, document)
            if channel_field is not None:
                sanitized.channel_name, sanitized.field_key = channel_field
            field_key = _remap_loader_field_key(_config_loader_field_key(error, document))
            if field_key is not None:
                sanitized.field_key = field_key
            raise sanitized from None
        except (TypeError, ValueError, AttributeError):
            raise ConfigurationError("Invalid configuration value type") from None
        finally:
            _VALIDATING.reset(token)
            temporary.unlink(missing_ok=True)

    def _live_staged_paths(self):
        """Effective staged-secret references in current, running and backups.

        Returns None when discovery is incomplete for any reason, so callers
        retain files instead of deleting them and requests never fail here.
        """
        try:
            return self._discover_staged_paths()
        except Exception:  # noqa: BLE001 - discovery must fail closed, quietly
            return None

    def _discover_staged_paths(self):
        live = set()
        configs = [self.config]
        if self.path.exists() or self.path.is_symlink():
            # Only a regular, unlinked live file is loaded; anything else
            # (FIFO, symlink, directory) makes discovery incomplete.
            if self.path.is_symlink() or not self.path.is_file():
                return None
            try:
                read_regular(self.path)
                configs.append(load_config(self.path))
            except (OSError, CVEBeaconError, ValueError, TypeError):
                return None
        for config in configs:
            live.update(path.resolve() for path in effective_paths(config).values())
        if self.backup_dir.exists():
            if self.backup_dir.is_symlink() or not self.backup_dir.is_dir():
                return None
            try:
                entries = list(self.backup_dir.iterdir())
            except OSError:
                return None
            for entry in entries:
                if not _backup_name(entry.name):
                    continue
                try:
                    document = tomllib.loads(
                        read_regular(entry, private=True)[0].decode("utf-8"))
                except (OSError, ValueError, UnicodeError, RecursionError, CVEBeaconError):
                    return None
                for path, value in secret_references(document).items():
                    if not path[-1].endswith("_file") or not isinstance(value, str):
                        continue
                    text = value.strip()
                    if not text:
                        continue
                    try:
                        live.add(resolve_reference(text, self.path.parent))
                    except (OSError, RuntimeError, ValueError):
                        return None
        return live

    def _cleanup_orphans(self):
        live = self._live_staged_paths()
        if live is None:
            return
        active = self._active_temporary_paths()
        if active is None:
            return
        now = clock.time()
        data_directory = self.config.watch.users_database.parent
        directories = {
            self.secret_dir,
            data_directory / "dashboard-secrets",
            data_directory,
        }
        for directory in directories:
            try:
                if not directory.is_dir() or directory.is_symlink():
                    continue
                if (directory != data_directory and os.name == "posix"
                        and stat.S_IMODE(directory.stat().st_mode) & 0o077):
                    continue
                for path in directory.iterdir():
                    if not path.name.startswith(STAGE_PREFIX):
                        continue
                    resolved = _resolved_regular_temp(path)
                    if resolved is None or resolved in active or resolved in live:
                        continue
                    try:
                        age = now - path.lstat().st_mtime
                    except OSError:
                        continue
                    if age > PREVIEW_SECONDS:
                        _unlink_regular_temp(path, resolved)
            except OSError:
                continue

    def _active_temporary_paths(self):
        active = set()
        key = str(self.path.resolve())
        with _CONFIG_LOCKS_GUARD:
            editors = tuple(_EDITORS.get(key, ()))
        now = clock.monotonic()
        for editor in editors:
            for pending in editor.pending.values():
                if pending.expires < now:
                    continue
                for path in (*pending.staged, *pending.references):
                    resolved = _resolved_regular_temp(path)
                    if resolved is not None:
                        active.add(resolved)
                    elif path.exists() or path.is_symlink():
                        # An unexpected active path makes deletion unsafe.
                        return None
        return active

    def cleanup(self):
        with _config_writer_lock(self.path):
            for identifier, pending in list(self.pending.items()):
                if pending.expires < clock.monotonic():
                    self._discard_locked(identifier)
            self._cleanup_owned_temporaries()
            self._cleanup_orphans()

    def discard(self, identifier, *, committed=False):
        with _config_writer_lock(self.path):
            self._discard_locked(identifier)

    def discard_staged(self, paths):
        """Remove newly written temporary secrets without touching references."""
        paths = tuple(paths)
        if not paths:
            return
        with _config_writer_lock(self.path):
            # Track first: when reference discovery is incomplete the removal
            # is skipped, and a later cleanup must retry it.
            self.temporary.update(paths)
            self._remove_temporary_paths(paths)

    def _discard_locked(self, identifier):
        pending = self.pending.pop(identifier, None)
        if not pending:
            return
        self._remove_temporary_paths(pending.staged, tracked_only=True)

    def _remove_temporary_paths(self, paths, *, tracked_only=False):
        active = self._active_temporary_paths()
        live = self._live_staged_paths()
        if live is None or active is None:
            return
        for path in paths:
            if tracked_only and path not in self.temporary:
                continue
            if not path.name.startswith((STAGE_PREFIX, SECRET_PREFIX)):
                continue
            resolved = _resolved_regular_temp(path)
            if resolved is None:
                continue
            if resolved in live:
                self.temporary.discard(path)
                continue
            if resolved in active:
                continue
            _unlink_regular_temp(path, resolved)
            if _resolved_regular_temp(path) is None:
                self.temporary.discard(path)

    def _cleanup_owned_temporaries(self):
        active = self._active_temporary_paths()
        live = self._live_staged_paths()
        if active is None or live is None:
            return
        key = str(self.path.resolve())
        with _CONFIG_LOCKS_GUARD:
            editors = tuple(_EDITORS.get(key, ()))
        for editor in editors:
            for path in tuple(editor.temporary):
                resolved = _resolved_regular_temp(path)
                if resolved is None:
                    continue
                if resolved in live:
                    editor.temporary.discard(path)
                    continue
                if resolved in active:
                    continue
                _unlink_regular_temp(path, resolved)
                if _resolved_regular_temp(path) is None:
                    editor.temporary.discard(path)

    def _check_direct_urls(self, current, candidate, *, rollback):
        if rollback:
            return
        old_channels = get_table(current, "watch.channels")
        new_channels = get_table(candidate, "watch.channels")
        for name, row in old_channels.items():
            if not isinstance(row, dict) or "url" not in row:
                continue
            replacement = new_channels.get(name)
            if isinstance(replacement, dict) and replacement.get("url") != row["url"]:
                if ("url" not in replacement and
                        (replacement.get("url_env") or replacement.get("url_file"))):
                    # Converting a legacy direct URL to a reference is allowed;
                    # the reference change itself still needs manage_secrets.
                    continue
                raise ConfigurationError(
                    "Existing generic webhook endpoints are read-only; use url_env or url_file for a replacement channel"
                )
        for name, row in new_channels.items():
            if not isinstance(row, dict) or "url" not in row:
                continue
            legacy = old_channels.get(name)
            if isinstance(legacy, dict) and legacy.get("url") == row["url"]:
                continue
            if any(isinstance(item, dict) and item.get("url") == row["url"]
                   for item in old_channels.values()):
                # A renamed channel keeps the same direct endpoint.
                continue
            raise ConfigurationError(
                "Inline generic webhook URLs are only retained unchanged from an existing channel; "
                "use url_env or url_file for new or changed endpoints"
            )

    def _check_replacement(self, current, candidate, replacement,
                           current_config, candidate_config):
        old_target = effective_reference_path(current_config, replacement.reference)
        new_target = effective_reference_path(candidate_config, replacement.reference)
        return old_target is not None and old_target == new_target == replacement.target

    def preview(self, section, document, version, staged=(), replacements=(), *,
                current_document, current_config, origin=("full", None)):
        if self.read_only():
            raise ConfigurationError("The configuration directory is read-only")
        self.cleanup()
        mine = sum(1 for pending in self.pending.values() if pending.owner == g.sid)
        if mine >= MAX_PENDING_PER_SESSION:
            raise ConfigurationError("Too many pending previews for this session; try again later")
        invalid_current = current_document is None or current_config is None
        unparseable = current_document is None
        checks_config = current_config or self.config
        if unparseable and section == "rollback" and "manage_secrets" not in g.permissions:
            abort(403)
        file_changed, env_changed = raw_reference_changes(
            current_document, document, self.config, self.path.parent,
            current_valid=current_config is not None)
        if file_changed and not g.user.is_admin:
            abort(403)
        if env_changed and "manage_secrets" not in g.permissions:
            abort(403)
        if replacements:
            candidate_config = self.validate(document)[0]
            validation_document = replacement_document(
                document, replacements, candidate_config)
        else:
            candidate_config = None
            validation_document = document
        updated, _ = self.validate(validation_document)
        authority_config = candidate_config or updated
        if ((path_authority_changed(authority_config, checks_config, self.config)
                or dashboard_authority_changed(authority_config, checks_config, self.config))
                and not g.user.is_admin):
            abort(403)
        if (credential_authority_changed(authority_config, checks_config, self.config)
                and "manage_secrets" not in g.permissions):
            abort(403)
        if current_document is not None:
            self._check_direct_urls(current_document, document, rollback=section == "rollback")
        for replacement in replacements:
            if not self._check_replacement(current_document or {}, document, replacement,
                                           checks_config, authority_config):
                raise ConfigurationError("Secret reference changed; create a new preview")
            explicit_environment = document_get(document, replacement.environment)
            environment = effective_environment(document, replacement.environment)
            if (isinstance(explicit_environment, str) and explicit_environment) or (
                    environment and environment_precedence(environment)):
                raise ConfigurationError(
                    f"Cannot stage new file contents while {environment} is set; "
                    "the environment value would take precedence, so unset it or keep using the environment reference"
                )
        check_protected_paths(updated, self.path, self.backup_dir,
                              [checks_config, self.config],
                              [document] if invalid_current else
                              [item for item in (current_document, document) if item is not None])
        lockout = invalid_current or access_settings_changed(
            current_document, document, updated, checks_config, self.config)
        if lockout:
            if updated.watch.users_database != self.config.watch.users_database or \
                    updated.watch.users_database != checks_config.watch.users_database:
                if not g.user.is_admin:
                    abort(403)
                users = UserStore(updated.watch.users_database)
                if not users.dashboard_accounts() or not users.has_admin():
                    raise ConfigurationError("The destination account database needs an enabled administrator")
        references = generated_file_paths(authority_config, checks_config)
        owned = {replacement.staged for replacement in replacements}
        for path in references - owned:
            try:
                os.utime(path, None)
            except OSError:
                raise ConfigurationError(
                    "Cannot renew the shared protection for a staged secret; try the preview again"
                ) from None
        identifier = secrets.token_hex(32)
        self.pending[identifier] = Pending(g.sid, section, version, document,
                                          clock.monotonic() + PREVIEW_SECONDS, tuple(staged),
                                          tuple(replacements), lockout, tuple(references),
                                          origin=origin,
                                          baseline_document=(deepcopy(current_document)
                                                            if origin[0] == "wizard"
                                                            and current_document is not None else None))
        self.temporary.update(staged)
        return identifier, lockout

    def pending_review(self, identifier, section, origin):
        """Return an unexpired review only to its owner and originating flow."""
        pending = self.pending.get(identifier) if identifier else None
        if pending is None or pending.owner != g.sid or pending.section != section:
            return None
        if pending.expires < clock.monotonic():
            self.discard(identifier)
            return None
        if pending.origin != origin:
            return None
        return pending

    def backups(self):
        if not self.backup_dir.exists():
            return []
        _private_directory(self.backup_dir)
        return sorted((path.name for path in self.backup_dir.iterdir()
                       if _backup_name(path.name)), reverse=True)[:KEEP_BACKUPS]

    def commit(self, identifier, section, users, permission, confirmed, *,
               origin=("full", None)):
        """Return whether sessions ended, or None for an unchanged configuration."""
        self.cleanup()
        with _config_writer_lock(self.path):
            pending = self.pending.get(identifier)
            # A wrong flow is a bad request, but does not consume the review.
            if (pending is not None and pending.owner == g.sid
                    and pending.section == section and pending.origin != origin):
                abort(400)
            retryable_lockout = bool(
                pending is not None and pending.owner == g.sid
                and pending.section == section and pending.origin == origin
                and pending.lockout and not confirmed
            )
            try:
                if self.read_only():
                    raise ConfigurationError("The configuration directory is read-only")
                return self._commit_locked(identifier, section, users, permission,
                                           confirmed, origin=origin)
            except BaseException:
                current = self.pending.get(identifier)
                if (not retryable_lockout and current is pending and pending is not None
                        and pending.owner == g.sid and pending.section == section
                        and pending.origin == origin):
                    self._discard_locked(identifier)
                raise

    def _commit_locked(self, identifier, section, users, permission, confirmed, *, origin):
        pending = self.pending.get(identifier)
        if not pending or pending.owner != g.sid or pending.section != section:
            abort(400)
        if pending.origin != origin:
            abort(400)
        if pending.lockout and not confirmed:
            raise ConfigurationError("Confirm the access and session changes before saving")
        original = recovery = temporary = backup = backup_temp = None
        prepared = []
        applied = []
        replaced = False
        committed = False
        transition = None
        try:
            # Prepare against a stable raw snapshot. A live file that fails the
            # loader may still be replaced through a retained backup, but a
            # normal section save cannot be composed from unparseable bytes.
            old, original, info, version = self.snapshot()
            if old is None and section != "rollback":
                raise ConfigurationError(
                    "Current configuration is missing or invalid; restore a retained backup")
            if version != pending.version:
                abort(409, "Configuration changed; reload the form")
            if old is not None and section != "rollback":
                check_document(old)
            current_config = None
            current_content = None
            if old is not None:
                try:
                    current_config, current_content = self.validate(old)
                except ConfigurationError:
                    current_config = None
            checks_config = current_config or self.config
            invalid_current = old is None or current_config is None
            unparseable = old is None
            # Permission checks precede any read of a new reference target.
            with users.transaction() as db:
                probe = None
                for needed in {"view", *permission}:
                    probe = users.require_permission_in(db, g.entry.proof, needed)
                early_permissions = users.permissions_in(db, probe)
            if ((unparseable and section == "rollback"
                    and "manage_secrets" not in early_permissions)):
                abort(403)
            if pending.replacements and "manage_secrets" not in early_permissions:
                abort(403)
            file_changed, env_changed = raw_reference_changes(
                old, pending.document, self.config, self.path.parent,
                current_valid=current_config is not None)
            if file_changed and not probe.is_admin:
                abort(403)
            if env_changed and "manage_secrets" not in early_permissions:
                abort(403)
            updated, content = self.validate(pending.document)
            if updated.web != checks_config.web or updated.web != self.config.web:
                if "manage_inventory" not in early_permissions:
                    abort(403)
                permission = {*permission, "manage_inventory"}
            if ((path_authority_changed(updated, checks_config, self.config)
                    or dashboard_authority_changed(updated, checks_config, self.config))
                    and not probe.is_admin):
                abort(403)
            if (credential_authority_changed(updated, checks_config, self.config)
                    and "manage_secrets" not in early_permissions):
                abort(403)
            for replacement in pending.replacements:
                if not self._check_replacement(old or {}, pending.document, replacement,
                                               checks_config, updated):
                    raise ConfigurationError("Secret reference changed; create a new preview")
                explicit_environment = document_get(pending.document, replacement.environment)
                environment = effective_environment(pending.document, replacement.environment)
                if (isinstance(explicit_environment, str) and explicit_environment) or (
                        environment and environment_precedence(environment)):
                    raise ConfigurationError(
                        f"Cannot stage new file contents while {environment} is set; "
                        "the environment value would take precedence, so unset it or keep using the environment reference"
                    )
                target_info = safe_secret_target(replacement.target)
                try:
                    new_bytes = replacement.staged.read_bytes()
                except OSError:
                    raise ConfigurationError("Staged secret cannot be read") from None
                if len(new_bytes) > SECRET_FILE_LIMIT:
                    raise ConfigurationError("Secret must contain 1–16384 bytes of text")
                secret_directory = _private_directory(_secret_directory(checks_config))
                secret_temp = write_temp(secret_directory, new_bytes, info=target_info,
                                         prefix=SECRET_PREFIX)
                prepared.append((replacement, target_info, secret_temp))
            self.validate(replacement_document(pending.document, pending.replacements, updated))
            # The reloaded application uses final references; SecretRef resolves
            # file contents dynamically, so preparation does not touch live files.
            from .dashboard import create_app
            token = _RELOADING.set(self)
            try:
                end_sessions = pending.lockout or invalid_current or access_settings_changed(
                    old, pending.document, updated, checks_config, self.config)
                replacement_app = create_app(updated, host=self.host, jobs=self.jobs,
                                             session_app=None if end_sessions else self.active_app)
            finally:
                _RELOADING.reset(token)
            destination_users = replacement_app.extensions["dashboard_users"]
            if not destination_users.dashboard_accounts():
                raise ConfigurationError("Configuration changes cannot turn off account authentication")
            if not destination_users.has_admin():
                raise ConfigurationError("The destination account database needs an enabled administrator")
            # Compare the same TOML serialization used by the preview. A secret
            # replacement, a live access change or a file edited outside the
            # dashboard can still require a commit.
            unchanged = (content == current_content and updated == self.config and not end_sessions
                         and not pending.staged and not prepared)
            if self.jobs is not None and not unchanged:
                transition = self.jobs.reserve_reconfigure(updated, destination_users)
            # The shared writer guard covers the account transaction, every
            # permission/credential check, target capture and live writes, the
            # transaction exit, and compensation below.
            with users.transaction() as db:
                for needed in {"view", *permission}:
                    actor = users.require_permission_in(db, g.entry.proof, needed)
                if self.current_version() != version:
                    abort(409, "Configuration changed; reload the form")
                if ((unparseable and section == "rollback"
                        and "manage_secrets" not in users.permissions_in(db, actor))):
                    abort(403)
                if ((path_authority_changed(updated, checks_config, self.config)
                        or dashboard_authority_changed(updated, checks_config, self.config))
                        and not actor.is_admin):
                    abort(403)
                if pending.replacements and "manage_secrets" not in users.permissions_in(db, actor):
                    abort(403)
                if (credential_authority_changed(updated, checks_config, self.config)
                        and "manage_secrets" not in users.permissions_in(db, actor)):
                    abort(403)
                if old is not None:
                    self._check_direct_urls(old, pending.document, rollback=section == "rollback")
                if end_sessions and not confirmed:
                    raise ConfigurationError("Confirm the access and session changes before saving")
                if (updated.watch.users_database != self.config.watch.users_database or
                        updated.watch.users_database != checks_config.watch.users_database):
                    if not actor.is_admin:
                        abort(403)
                    destination = UserStore(updated.watch.users_database)
                    if not destination.dashboard_accounts() or not destination.has_admin():
                        raise ConfigurationError("The destination account database needs an enabled administrator")
                check_protected_paths(updated, self.path, self.backup_dir,
                                      [checks_config, self.config],
                                      [pending.document] if invalid_current else
                                      [item for item in (old, pending.document) if item is not None])
                if unchanged:
                    if self.current_version() != version:
                        abort(409, "Configuration changed; reload the form")
                    self._discard_locked(identifier)
                    return None
                for replacement, target_info, secret_temp in prepared:
                    if not self._check_replacement(old or {}, pending.document, replacement,
                                                   checks_config, updated):
                        raise ConfigurationError("Secret reference changed; create a new preview")
                    target_info = safe_secret_target(replacement.target)
                    try:
                        old_bytes = read_regular(replacement.target, private=True)[0]
                    except OSError:
                        raise ConfigurationError("Secret file cannot be read") from None
                    os.replace(secret_temp, replacement.target)
                    # Record recovery immediately after the live replacement.
                    applied.append((replacement.target, old_bytes, target_info))
                    sync_directory(replacement.target.parent)
                # Backup and prepare both replacement and recovery bytes before
                # the final version check and atomic replacement. A missing live
                # file has nothing to back up or restore.
                if info is not None:
                    backup_dir = _private_directory(self.backup_dir)
                    backup = backup_dir / (datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ-") + secrets.token_hex(8) + ".toml")
                    backup_temp = write_temp(backup_dir, original)
                    os.replace(backup_temp, backup)
                    sync_directory(backup_dir)
                temporary = write_temp(self.path.parent, content, info=info)
                if info is not None:
                    recovery = write_temp(self.path.parent, original, info=info)
                if self.current_version() != version:
                    abort(409, "Configuration changed; reload the form")
                changed = sum(1 for line in difflib.ndiff(
                    _serialized_lines(old) if old is not None else [],
                    _serialized_lines(pending.document))
                              if line.startswith(("+ ", "- ")))
                new_references = {value for value in secret_references(pending.document).values()
                                  if isinstance(value, str)}
                secret_writes = len(prepared) + sum(
                    1 for path in pending.staged
                    if path.name.startswith(SECRET_PREFIX) and str(path) in new_references)
                users._append_audit(db, f"config_save:{section}:changed_lines={changed}:secrets={secret_writes}",
                                    actor.username, datetime.now(timezone.utc).isoformat(), actor=actor.username)
                os.replace(temporary, self.path)
                replaced = True
                sync_directory(self.path.parent)
            if transition is not None:
                transition.publish()
                transition = None
            committed = True
            self.config = updated
            self.target = replacement_app.wsgi_app
            self.active_app = replacement_app
            self.secret_dir = updated.watch.users_database.parent / "dashboard-secrets"
        except BaseException:
            if transition is not None:
                try:
                    transition.abort()
                except Exception:
                    logging.getLogger("cvebeacon").warning(
                        "Job manager reservation cleanup failed; continuing")
            if not committed:
                for target, old_bytes, target_info in reversed(applied):
                    try:
                        restore = write_temp(target.parent, old_bytes, info=target_info, prefix=SECRET_PREFIX)
                        os.replace(restore, target)
                        sync_directory(target.parent)
                    except OSError:
                        logging.getLogger("cvebeacon").error("Secret file recovery failed")
                recovered = not replaced
                if replaced:
                    try:
                        if recovery is not None:
                            os.replace(recovery, self.path)
                        else:
                            self.path.unlink(missing_ok=True)
                        sync_directory(self.path.parent)
                        recovered = True
                    except OSError:
                        logging.getLogger("cvebeacon").error(
                            "Configuration recovery failed; inspect the live file and retained backups")
                if backup and recovered:
                    backup.unlink(missing_ok=True)
            raise
        finally:
            cleanup_paths = [temporary, recovery, backup_temp]
            cleanup_paths.extend(item[2] for item in prepared)
            for path in cleanup_paths:
                if not path:
                    continue
                try:
                    path.unlink(missing_ok=True)
                except OSError:
                    logging.getLogger("cvebeacon").warning(
                        "Configuration temporary cleanup failed; continuing"
                    )
        # Backup retention is maintenance, not part of the committed change.
        try:
            if self.backup_dir.exists():
                for name in sorted(path.name for path in self.backup_dir.iterdir() if _backup_name(path.name))[:-KEEP_BACKUPS]:
                    (self.backup_dir / name).unlink(missing_ok=True)
        except OSError:
            logging.getLogger("cvebeacon").warning("Configuration saved; backup retention cleanup failed")
        # Cleanup after the commit cannot undo a successful save.
        try:
            self._discard_locked(identifier)
        except OSError:
            logging.getLogger("cvebeacon").warning("Configuration saved; staged secret cleanup failed")

        return end_sessions


def _backup_name(name):
    import re
    return re.fullmatch(r"[0-9]{8}T[0-9]{12}Z-[0-9a-f]{16}\.toml", name) is not None


def _walk(document):
    if isinstance(document, dict):
        for key, child in document.items():
            yield (key,), child
            for path, value in _walk(child):
                yield (key, *path), value
    elif isinstance(document, list):
        for index, child in enumerate(document):
            for path, value in _walk(child):
                yield (index, *path), value


def secret_references(document):
    """Map each *reference* location to its configured string value."""
    return {path: item for path, item in _walk(document)
            if isinstance(path[-1], str) and path[-1].endswith(("_env", "_file"))
            and isinstance(item, str)}


def _channel_kind(row):
    kind = row.get("type") if isinstance(row, dict) else None
    return kind.strip().casefold() if isinstance(kind, str) else None


def channel_has_credentials(row):
    """Whether a raw channel row carries a secret reference or direct URL."""
    if not isinstance(row, dict):
        return False
    if isinstance(row.get("url"), str) and row.get("url").strip():
        return True
    kind = _channel_kind(row)
    if kind not in CREDENTIAL_FIELDS:
        return False
    # Whitespace-only values are absent, as the loader treats them.
    return any(isinstance(row.get(key), str) and row.get(key).strip()
               for key in CREDENTIAL_FIELDS[kind])


def _config_channel_has_credentials(channel):
    if isinstance(channel.options.get("url"), str) and channel.options.get("url"):
        return True
    return any(isinstance(item, SecretRef) for item in channel.options.values())


def effective_reference_path(config, reference):
    """Resolve a raw TOML reference position through the loader's config."""
    if reference == ("sources", "nvd_api_key_file"):
        return config.sources.nvd_api_key_file
    if reference == ("sources", "vulncheck_api_key_file"):
        return config.sources.vulncheck_api_key_file
    if reference == ("sources", "shodan_api_key_file"):
        return config.sources.shodan_api_key_file
    if (len(reference) >= 4 and reference[0] == "watch"
            and reference[1] == "channels" and reference[-1].endswith("_file")):
        channel = next((item for item in config.watch.channels
                        if item.name == reference[2]), None)
        if channel is None:
            return None
        secret = channel.secret(reference[-1][:-5])
        return secret.file if secret is not None else None
    return None


def credential_identities(config):
    """Loader-resolved credential-bearing rows and their effective references."""
    identities = {
        ("source", "nvd_api_key"): (
            "source", config.sources.nvd_api_key_env,
            config.sources.nvd_api_key_file,
        ),
        ("source", "vulncheck_api_key"): (
            "source", config.sources.vulncheck_api_key_env,
            config.sources.vulncheck_api_key_file,
        ),
        ("source", "shodan_api_key"): ("source", None, config.sources.shodan_api_key_file),
        ("notifications", "teams"): config.teams,
        ("notifications", "email"): config.email,
    }
    for channel in config.watch.channels:
        if _config_channel_has_credentials(channel):
            identities[("channel", channel.name)] = channel
    return identities


def credential_authority_changed(candidate, baseline, running):
    """Whether a credential-bearing row differs from either baseline."""
    candidate_rows = credential_identities(candidate)
    baseline_rows = credential_identities(baseline)
    running_rows = credential_identities(running)
    for identity, value in candidate_rows.items():
        if identity not in baseline_rows or baseline_rows[identity] != value:
            return True
        if identity not in running_rows or running_rows[identity] != value:
            return True
    candidate_info = _config_channel_info(candidate)
    for rows, other in ((baseline_rows, baseline), (running_rows, running)):
        other_info = _config_channel_info(other)
        for identity in rows:
            if (identity[0] == "channel" and identity not in candidate_rows
                    and _channel_owner_replaced(candidate_info, other_info, identity[1])):
                return True
    return False


def _raw_channel_info(document, base):
    if not isinstance(document, dict):
        return None
    watch = document.get("watch")
    if watch is not None and not isinstance(watch, dict):
        return None
    channels = (watch or {}).get("channels") if isinstance(watch, dict) else None
    if channels is None:
        return {}
    if not isinstance(channels, dict):
        return None
    result = {}
    for name, row in channels.items():
        if not isinstance(row, dict):
            return None
        kind = _channel_kind(row)
        files = {}
        for key, value in row.items():
            if not isinstance(key, str) or not key.endswith("_file"):
                continue
            if value is None:
                continue
            if not isinstance(value, str):
                return None
            if value.strip():
                try:
                    files[key] = str(resolve_reference(value.strip(), base))
                except (OSError, RuntimeError, ValueError):
                    return None
        result[name] = (kind, files)
    return result


def _config_channel_info(config):
    result = {}
    for channel in config.watch.channels:
        files = {key: str(reference.file)
                 for key in CREDENTIAL_FIELDS.get(channel.type, ())
                 if key.endswith("_file")
                 for reference in (channel.secret(key[:-5]),)
                 if reference is not None and reference.file is not None}
        result[channel.name] = (channel.type, files)
    return result


def _channel_info_renames(candidate_info, baseline_info):
    if candidate_info is None or baseline_info is None:
        return {}
    candidate_names = set(candidate_info)
    deleted = set(baseline_info) - candidate_names
    pairs = {}
    used = set()
    for name in candidate_names - set(baseline_info):
        kind, files = candidate_info[name]
        for old in sorted(deleted - used):
            if baseline_info[old] == (kind, files):
                pairs[name] = old
                used.add(old)
                break
    return pairs


def _channel_owner_replaced(candidate_info, baseline_info, name):
    """Whether a vanished channel is replaced by a same-type channel rename."""
    if candidate_info is None or baseline_info is None:
        return True
    if name in candidate_info:
        return True
    old = baseline_info.get(name)
    if old is None:
        return False
    old_type = old[0]
    return any(candidate_name not in baseline_info and info[0] == old_type
               for candidate_name, info in candidate_info.items())


DEFAULT_REFERENCES = {
    ("sources", "nvd_api_key_env"): defaults(SourceConfig)["nvd_api_key_env"],
    ("sources", "vulncheck_api_key_env"): defaults(SourceConfig)["vulncheck_api_key_env"],
    ("dashboard", "password_hash_env"): defaults(DashboardConfig)["password_hash_env"],
    ("notifications", "teams", "webhook_env"): defaults(TeamsConfig)["webhook_env"],
    ("notifications", "email", "tenant_id_env"): defaults(EmailConfig)["tenant_id_env"],
    ("notifications", "email", "client_id_env"): defaults(EmailConfig)["client_id_env"],
    ("notifications", "email", "client_secret_env"): defaults(EmailConfig)["client_secret_env"],
}


def _raw_reference_map(document, base):
    if not isinstance(document, dict):
        return None
    for table in ("sources", "notifications", "dashboard", "watch"):
        if table in document and not isinstance(document[table], dict):
            return None
    notifications = document.get("notifications")
    if isinstance(notifications, dict):
        for key in ("teams", "email"):
            if key in notifications and not isinstance(notifications[key], dict):
                return None
    values = dict(DEFAULT_REFERENCES)
    for path, value in secret_references(document).items():
        text = value.strip()
        if path[-1].endswith("_file"):
            if not text:
                continue
            try:
                values[path] = str(resolve_reference(text, base))
            except (OSError, RuntimeError, ValueError):
                return None
        elif text:
            values[path] = text
    return values


def _config_reference_map(config):
    values = dict(DEFAULT_REFERENCES)
    values[("sources", "nvd_api_key_env")] = config.sources.nvd_api_key_env
    values[("sources", "vulncheck_api_key_env")] = config.sources.vulncheck_api_key_env
    values[("dashboard", "password_hash_env")] = config.dashboard.password_hash_env
    values[("notifications", "teams", "webhook_env")] = config.teams.webhook_env
    values[("notifications", "email", "tenant_id_env")] = config.email.tenant_id_env
    values[("notifications", "email", "client_id_env")] = config.email.client_id_env
    values[("notifications", "email", "client_secret_env")] = config.email.client_secret_env
    if config.sources.nvd_api_key_file is not None:
        values[("sources", "nvd_api_key_file")] = str(config.sources.nvd_api_key_file)
    if config.sources.vulncheck_api_key_file is not None:
        values[("sources", "vulncheck_api_key_file")] = str(config.sources.vulncheck_api_key_file)
    if config.sources.shodan_api_key_file is not None:
        values[("sources", "shodan_api_key_file")] = str(config.sources.shodan_api_key_file)
    for channel in config.watch.channels:
        for key in CREDENTIAL_FIELDS.get(channel.type, ()):
            if not key.endswith("_file"):
                continue
            reference = channel.secret(key[:-5])
            if reference is None:
                continue
            if reference.env is not None:
                values[("watch", "channels", channel.name, key[:-5] + "_env")] = reference.env
            if reference.file is not None:
                values[("watch", "channels", channel.name, key)] = str(reference.file)
    return values


def _mapped_reference_key(path, renames):
    if (len(path) >= 4 and path[0] == "watch" and path[1] == "channels"
            and path[2] in renames):
        return (*path[:2], renames[path[2]], *path[3:])
    return path


def raw_reference_changes(current_document, candidate, running_config, base, *, current_valid=True):
    """Cheap pre-validation check for changed environment and file references."""
    candidate_map = _raw_reference_map(candidate, base)
    if candidate_map is None:
        return True, True
    baselines = []
    current_map = (_raw_reference_map(current_document, base)
                   if current_valid and current_document is not None else None)
    candidate_info = _raw_channel_info(candidate, base)
    if current_map is not None:
        current_info = _raw_channel_info(current_document, base)
        baselines.append((current_map, _channel_info_renames(
            candidate_info, current_info), current_info))
    running_map = _config_reference_map(running_config)
    running_info = _config_channel_info(running_config)
    baselines.append((running_map, _channel_info_renames(
        candidate_info, running_info), running_info))
    file_changed = env_changed = False
    for baseline_map, renames, baseline_info in baselines:
        translated = {_mapped_reference_key(key, renames): value
                      for key, value in candidate_map.items()}
        for key, value in translated.items():
            if baseline_map.get(key) == value:
                continue
            if key[-1].endswith("_file"):
                file_changed = True
            else:
                env_changed = True
        for key in baseline_map:
            if key in translated:
                continue
            if (len(key) >= 3 and key[0] == "watch" and key[1] == "channels"
                    and not _channel_owner_replaced(candidate_info, baseline_info, key[2])):
                continue
            if key[-1].endswith("_file"):
                file_changed = True
            else:
                env_changed = True
    return file_changed, env_changed


def effective_paths(config):
    """The loader's resolved filesystem identities for an AppConfig."""
    values = {
        ("state",): config.database_path,
        ("watch",): config.watch.database,
        ("users",): config.watch.users_database,
        ("output",): config.output_dir,
        ("backup",): config.backup.directory or (Path(config.database_path).parent / "backups"),
    }
    if config.inventory is not None and config.inventory.path is not None:
        values[("inventory",)] = config.inventory.path
    if config.sources.nvd_api_key_file is not None:
        values[("source", "nvd_api_key_file")] = config.sources.nvd_api_key_file
    if config.sources.vulncheck_api_key_file is not None:
        values[("source", "vulncheck_api_key_file")] = config.sources.vulncheck_api_key_file
    if config.sources.shodan_api_key_file is not None:
        values[("source", "shodan_api_key_file")] = config.sources.shodan_api_key_file
    for channel in config.watch.channels:
        for key in CREDENTIAL_FIELDS.get(channel.type, ()):
            if not key.endswith("_file"):
                continue
            reference = channel.secret(key[:-5])
            if reference is not None and reference.file is not None:
                values[("channel", channel.name, key)] = reference.file
    return values


def _channel_file_paths(channel):
    return {key: reference.file for key in CREDENTIAL_FIELDS.get(channel.type, ())
            if key.endswith("_file")
            for reference in (channel.secret(key[:-5]),)
            if reference is not None and reference.file is not None}


def _channel_renames(candidate, other):
    """Map candidate channel names to matching deleted channels in ``other``."""
    other_names = {channel.name for channel in other.watch.channels}
    candidate_names = {channel.name for channel in candidate.watch.channels}
    deleted = other_names - candidate_names
    pairs = {}
    used = set()
    other_by_name = {channel.name: channel for channel in other.watch.channels}
    for name, channel in ((item.name, item) for item in candidate.watch.channels):
        if name in other_names:
            continue
        for old in sorted(deleted - used):
            previous = other_by_name[old]
            if (previous.type == channel.type
                    and _channel_file_paths(previous) == _channel_file_paths(channel)):
                pairs[name] = old
                used.add(old)
                break
    return pairs


def _mapped_identity(identity, renames):
    if identity[0] == "channel" and identity[1] in renames:
        return (identity[0], renames[identity[1]], *identity[2:])
    return identity


def path_authority_changed(candidate, baseline, running):
    """Whether a candidate changes effective filesystem paths as the loader sees them."""
    candidate_paths = effective_paths(candidate)
    baseline_paths = effective_paths(baseline)
    running_paths = effective_paths(running)
    baseline_renames = _channel_renames(candidate, baseline)
    running_renames = _channel_renames(candidate, running)
    candidate_info = _config_channel_info(candidate)
    for identity, path in candidate_paths.items():
        baseline_identity = _mapped_identity(identity, baseline_renames)
        if baseline_paths.get(baseline_identity) != path:
            return True
        running_identity = _mapped_identity(identity, running_renames)
        if running_paths.get(running_identity) != path:
            return True
    baseline_present = {_mapped_identity(identity, baseline_renames)
                        for identity in candidate_paths}
    running_present = {_mapped_identity(identity, running_renames)
                       for identity in candidate_paths}
    for identity in baseline_paths:
        if identity in baseline_present:
            continue
        if (identity[0] == "channel"
                and not _channel_owner_replaced(candidate_info,
                                                _config_channel_info(baseline),
                                                identity[1])):
            continue
        return True
    for identity in running_paths:
        if identity in running_present:
            continue
        if (identity[0] == "channel"
                and not _channel_owner_replaced(candidate_info,
                                                _config_channel_info(running),
                                                identity[1])):
            continue
        return True
    return False


def dashboard_authority_changed(candidate, baseline, running):
    return (candidate.dashboard != baseline.dashboard
            or candidate.dashboard != running.dashboard
            or candidate.update != baseline.update
            or candidate.update != running.update)

def resolve_reference(value, base):
    path = Path(value).expanduser()
    if not path.is_absolute():
        path = base / path
    return path.resolve()


def safe_secret_target(path):
    """Validate the existing file behind a secret reference before rewriting it."""
    if path.is_symlink():
        raise ConfigurationError("Secret file must not be a symbolic link")
    try:
        details = path.lstat()
    except OSError:
        raise ConfigurationError("Secret file cannot be read") from None
    if not stat.S_ISREG(details.st_mode) or details.st_nlink != 1:
        raise ConfigurationError("Secret file must be a regular file with one link")
    if os.name == "posix":
        if details.st_uid != os.geteuid() or stat.S_IMODE(details.st_mode) & 0o077:
            raise ConfigurationError("Secret file must be owned by this account and private")
    if os.name == "posix":
        try:
            UserStore._trusted_directory_chain(path.parent)
        except CVEBeaconError:
            raise ConfigurationError("Secret file directory is not trusted") from None
    elif getattr(path.parent.lstat(), "st_file_attributes", 0) & 0x400:
        # Windows: the directory must not be a junction or other reparse point.
        raise ConfigurationError("Secret file directory is not trusted")
    return details


def _same_path(left, right):
    if left == right:
        return True
    try:
        return left.exists() and right.exists() and left.samefile(right)
    except OSError:
        return False


def _resolved_regular_temp(path):
    """Resolve an editor temporary file without following symbolic links."""
    try:
        details = path.lstat()
        if (not stat.S_ISREG(details.st_mode) or details.st_nlink != 1
                or getattr(details, "st_file_attributes", 0) & 0x400):
            return None
        return path.resolve(strict=True)
    except (OSError, RuntimeError, ValueError):
        return None


def _unlink_regular_temp(path, resolved):
    if not path.name.startswith((STAGE_PREFIX, SECRET_PREFIX)):
        return
    # Re-check immediately before unlinking so a replaced path or symlink is
    # retained. Comparing the resolved path protects aliases in every store.
    if _resolved_regular_temp(path) != resolved:
        return
    try:
        path.unlink()
    except FileNotFoundError:
        pass


def _inside(path, directory):
    try:
        path.relative_to(directory)
    except ValueError:
        return False
    return True


def check_protected_paths(updated, config_path, backup_dir, configs, documents=()):
    """Reject settings that would place operational data in a protected store."""
    validate_lock_storage(updated)
    protected_files, protected_dirs = _protected_paths(
        configs, backup_dir, documents, base=config_path.parent)
    existing_files = set(protected_files)
    existing_dirs = set(protected_dirs)
    # The candidate's own primary paths are the values under test. Protect
    # their sidecars and the account store, but allow an unchanged primary path.
    for path in _database_paths(updated.watch.database) - {updated.watch.database}:
        protected_files.add(path.resolve())
    for path in _database_paths(updated.database_path) - {updated.database_path}:
        protected_files.add(path.resolve())
    protected_files.update(path.resolve() for path in
                           _database_paths(updated.watch.users_database))
    operation_files, operation_directories = _operation_storage_paths(updated)
    protected_files.update(operation_files)
    protected_dirs.update(operation_directories)
    protected_dirs.add(_secret_directory(updated).resolve())

    def aliases_protected_file(path, unchanged):
        resolved = path.resolve()
        if any(_same_path(resolved, item) for item in unchanged):
            return False
        if any(_same_path(resolved, item) for item in protected_files):
            return True
        return any(any(_same_path(parent, item) for item in protected_files)
                   for parent in resolved.parents)

    def aliases_protected_directory(path):
        resolved = path.resolve()
        return any(resolved == directory or _inside(resolved, directory)
                   for directory in protected_dirs)

    watch_unchanged = {config.watch.database.resolve() for config in configs}
    state_unchanged = {config.database_path.resolve() for config in configs}
    output_unchanged = {config.output_dir.resolve() for config in configs}
    inventory_unchanged = {config.inventory.path.resolve() for config in configs
                           if config.inventory is not None and config.inventory.path is not None}
    operations = [("watch.database", updated.watch.database, watch_unchanged),
                  ("state.database", updated.database_path, state_unchanged),
                  ("output.directory", updated.output_dir, output_unchanged)]
    if updated.inventory is not None and updated.inventory.path is not None:
        operations.append(("inventory.path", updated.inventory.path, inventory_unchanged))
    backup_unchanged = {
        (config.backup.directory or Path(config.database_path).parent / "backups").resolve()
        for config in configs
    }
    if updated.backup.directory is not None:
        operations.append(("backup.directory", updated.backup.directory, backup_unchanged))
    for label, path, unchanged in operations:
        if aliases_protected_file(path, unchanged):
            raise ConfigurationError(f"{label} must not alias the configuration, account, secret or operational store")
        if label == "backup.directory" and any(_same_path(path.resolve(), item) for item in backup_unchanged):
            continue
        if aliases_protected_directory(path):
            raise ConfigurationError(f"{label} must not alias a protected directory")
    for index, (label, path, _) in enumerate(operations):
        for other_label, other, _ in operations[index + 1:]:
            if _same_path(path.resolve(), other.resolve()):
                raise ConfigurationError(f"{label} and {other_label} must not use the same path")

    derived_files, derived_dirs = _candidate_derived_paths(updated, configs)
    for path in derived_files:
        resolved = path.resolve()
        if (any(_same_path(resolved, item) for item in existing_files)
                or any(resolved == directory or _inside(resolved, directory)
                       for directory in existing_dirs)
                or any(any(_same_path(parent, item) for item in existing_files)
                       for parent in resolved.parents)):
            raise ConfigurationError(
                "A derived dashboard storage path must not overlap protected data")
    for directory in derived_dirs:
        resolved = directory.resolve()
        if (any(_same_path(resolved, item) for item in existing_files)
                or any(resolved == item or _inside(resolved, item) for item in existing_dirs)
                or any(any(_same_path(parent, item) for item in existing_files)
                       for parent in resolved.parents)):
            raise ConfigurationError(
                "A derived dashboard storage path must not overlap protected data")
        if (any(_inside(item, resolved) for item in existing_files)
                or any(_inside(item, resolved) for item in existing_dirs)):
            raise ConfigurationError(
                "A derived dashboard storage path must not contain protected data")



class FieldValidationError(ConfigurationError):
    """Build field errors only from known metadata and fixed guidance templates."""

    def __init__(self, control=None, reason=None):
        # Callers that build their own form (the guided setup wizard) need to
        # attach the message to the control that failed.  The text stays fixed.
        self.key = control.get("key") if isinstance(control, dict) else None
        self.identity = control.get("identity") if isinstance(control, dict) else None
        self.control_id = control.get("id") if isinstance(control, dict) else None
        self.reason = reason
        if not isinstance(control, dict) or control.get("identity") not in FIELD_METADATA:
            super().__init__("Invalid configuration field; use the expected format")
            return
        identity = control["identity"]
        spec = FIELD_METADATA[identity]
        label = control.get("error_identity", identity)
        if label != identity and re.fullmatch(re.escape(identity) + r" \(row [1-9][0-9]{0,2}\)", label) is None:
            label = identity
        expected = {"number": "a TOML number", "boolean": "true or false",
                    "toml": "a valid TOML array or table"}.get(spec.kind, "plain text")
        required = {"toml": "a nonempty TOML array or table",
                    "addresses": "at least one email address"}.get(spec.kind, "nonempty plain text")
        address_format = ("comma-separated recipient names or a TOML array of nonempty strings"
                          if identity == "notifications.email.recipients" else
                          "comma-separated email addresses or a TOML array of email addresses")
        enabled_format = "a recipient list" if identity == "notifications.email.recipients" else "an email address"
        guidance = {
            "environment": "must be an environment variable name, for example EXAMPLE_SECRET",
            "enum": "must be one of " + ", ".join(map(str, spec.choices)),
            "addresses": "must be " + address_format,
            "value": "must be " + expected,
            "required": "is required; expected " + required,
            "enabled_required": "is required when enabled; expected " + enabled_format,
            "duplicate_mapping": "must map each canonical inventory field only once",
            "missing_asset_id": "must include the required asset_id mapping",
            "mapping_field": "must select a canonical field for the new mapping",
            "mapping_heading": "must enter a source heading for the new mapping",
            "mismatched_mapping": "has a stale or mismatched heading marker; reload the form or enter a replacement heading",
        }.get(reason, "must use the expected format")
        super().__init__(label + " " + guidance)


class _StructuredDraftError(FieldValidationError):
    """A structured-control error that keeps the submitted inventory draft."""

    def __init__(self, control, reason, *, draft, groups=None):
        super().__init__(control, reason)
        self.structured_draft = draft
        self.groups = groups


def form_row_count(form=None):
    form = request.form if form is None else form
    text = form.get("row_count", "1")
    try:
        if len(text) > 3:
            raise ValueError
        count = int(text)
        if not 1 <= count <= RULES_ROW_LIMIT:
            raise ValueError
    except ValueError:
        abort(400, f"row_count must be an integer from 1 to {RULES_ROW_LIMIT}")
    return count


def _kind(key):
    if key in BOOLEAN_FIELDS or key.endswith("_enabled"):
        return "boolean"
    if key in NUMBER_FIELDS:
        return "number"
    if key in COMPLEX_FIELDS:
        return "toml"
    return "string"


def _field_metadata():
    result = {}
    for specs in SCHEMAS.values():
        for path, schema in specs:
            for key, default in schema.items():
                result[f"{path}.{key}"] = metadata(path, key, default, _kind(key))
    for path, schema in (("watch.rules", RULE_FIELDS), ("product_mappings", MAPPING_FIELDS)):
        for key, default in schema.items():
            result[f"{path}.{key}"] = metadata(path, key, default, _kind(key))
    for kind, keys in TYPE_KEYS.items():
        common = defaults(ChannelConfig)
        if kind == "telegram":
            common["min_interval_seconds"] = 3.0
        for key in {"name", *COMMON_KEYS, *keys}:
            result[f"watch.channels.{kind}.{key}"] = metadata(
                "channel", key, common.get(key), _kind(key), channel_type=kind)
    return result


FIELD_METADATA = _field_metadata()
# Longest first so a dotted setting name cannot be shadowed by a shorter one.
_LOADER_FIELD_IDENTITIES = tuple(sorted(FIELD_METADATA, key=len, reverse=True))


def _display(item):
    if item is None:
        return ""
    return item if isinstance(item, str) else value(item)


def _secret_directory(config):
    return config.watch.users_database.parent / "dashboard-secrets"


def _watch_sources_view(raw):
    present = raw is not _SESSION_ABSENT
    item = raw if present else list(WATCH_SOURCES)
    if not isinstance(item, (list, tuple)) or not all(isinstance(source, str) for source in item):
        return {"kind": "sources", "mode": "text", "present": present,
                "reason": "This value is not a list of catalog names. Edit it as TOML text.",
                "selected": (), "raw": deepcopy(item) if present else None}
    selected = []
    for source in item:
        normalized = source.strip().casefold()
        if normalized not in WATCH_SOURCES:
            return {"kind": "sources", "mode": "text", "present": present,
                    "reason": "This list contains an unsupported catalog name. Edit it as TOML text.",
                    "selected": (), "raw": deepcopy(item) if present else None}
        if normalized in selected:
            return {"kind": "sources", "mode": "text", "present": present,
                    "reason": "This list contains a repeated catalog name. Edit it as TOML text.",
                    "selected": (), "raw": deepcopy(item) if present else None}
        selected.append(normalized)
    if "nvd" not in selected:
        return {"kind": "sources", "mode": "text", "present": present,
                "reason": "NVD is required. Edit this list as TOML text.",
                "selected": (), "raw": deepcopy(item) if present else None}
    return {"kind": "sources", "mode": "checkboxes", "present": present,
            "reason": None, "selected": tuple(selected),
            "raw": deepcopy(item) if present else None}


def _column_heading_representable(heading):
    """Whether the single-line row input can round-trip a stored heading."""
    return isinstance(heading, str) and not any(
        ord(character) <= 0x1F or ord(character) == 0x7F or character == "\ufffd"
        for character in heading)


def _column_mask_version(document, version):
    if version is not None:
        return str(version)
    return hashlib.sha256(dumps(document).encode("utf-8")).hexdigest()


def _column_heading_mask(key, version):
    digest = hashlib.sha256(f"{version}\0{key}".encode("utf-8")).hexdigest()[:24]
    return f"[hidden-inventory-column-heading:{key}:{digest}]"


def _masked_column_heading(key, heading, version):
    if (isinstance(key, str) and isinstance(heading, str)
            and _CREDENTIAL_TEXT.search(heading) is not None):
        return _column_heading_mask(key, version)
    return heading


def _masked_inventory_columns(columns, version):
    if not isinstance(columns, dict):
        return deepcopy(columns)
    return {key: _masked_column_heading(key, heading, version)
            for key, heading in columns.items()}


_COLUMN_HEADING_MASK_PATTERN = re.compile(
    r"^\[hidden-inventory-column-heading:[a-z][a-z0-9_]*:[0-9a-f]{24}\]$")


def _is_column_heading_mask(heading):
    return isinstance(heading, str) and _COLUMN_HEADING_MASK_PATTERN.fullmatch(heading) is not None


def _resolve_masked_inventory_headings(document, candidate, version, *, control=None):
    """Resolve valid masks and reject stale or mismatched generated markers."""
    stored = get_table(document, "inventory").get("columns")
    submitted = get_table(candidate, "inventory").get("columns")
    if not isinstance(submitted, dict):
        return
    stored = stored if isinstance(stored, dict) else {}
    mask_version = _column_mask_version(document, version)
    missing = object()
    for key, heading in list(submitted.items()):
        if not isinstance(key, str) or not isinstance(heading, str):
            continue
        if not _is_column_heading_mask(heading):
            continue
        original = stored.get(key, missing)
        if heading == original:
            # A literal marker-looking heading is not a generated mask.
            continue
        if (isinstance(original, str)
                and _CREDENTIAL_TEXT.search(original) is not None
                and heading == _column_heading_mask(key, mask_version)):
            submitted[key] = original
            continue
        if control is not None:
            raise FieldValidationError(control, "mismatched_mapping")
        raise ConfigurationError(
            "Inventory column heading marker is stale or does not match its field; "
            "reload the form or enter a replacement heading")


def _inventory_columns_view(raw, version=None):
    present = raw is not _SESSION_ABSENT
    item = raw if present else {name: name for name in CANONICAL_FIELDS}
    if not isinstance(item, dict):
        return {"kind": "columns", "mode": "text", "present": present,
                "reason": "This value is not a mapping table. Edit it as TOML text.",
                "rows": [], "raw": deepcopy(item) if present else None,
                "add_key": "", "add_heading": ""}
    allowed = {*CANONICAL_FIELDS, *OPTIONAL_FIELDS}
    if set(item) - allowed:
        return {"kind": "columns", "mode": "text", "present": present,
                "reason": "This mapping has field names the row editor cannot represent. Edit it as TOML text.",
                "rows": [], "raw": _masked_inventory_columns(item, version) if present else None,
                "add_key": "", "add_heading": ""}
    if any(not isinstance(heading, str) for heading in item.values()):
        return {"kind": "columns", "mode": "text", "present": present,
                "reason": "This mapping has non-text headings. Edit it as TOML text.",
                "rows": [], "raw": _masked_inventory_columns(item, version) if present else None,
                "add_key": "", "add_heading": ""}
    if any(not _column_heading_representable(heading) for heading in item.values()):
        return {"kind": "columns", "mode": "text", "present": present,
                "reason": "This mapping has headings with characters a single-line input cannot represent. Edit it as TOML text.",
                "rows": [], "raw": _masked_inventory_columns(item, version) if present else None,
                "add_key": "", "add_heading": ""}
    return {"kind": "columns", "mode": "rows", "present": present,
            "reason": None,
            "rows": [{"key": key, "heading": _masked_column_heading(key, heading, version)}
                     for key, heading in item.items()],
            "raw": _masked_inventory_columns(item, version) if present else None,
            "add_key": "", "add_heading": "",
            "field_keys": (*CANONICAL_FIELDS, *OPTIONAL_FIELDS),
            "limit": INVENTORY_COLUMN_ROW_LIMIT}


def _list_text_view(kind, raw, present, reason):
    return {"kind": kind, "mode": "text", "present": present,
            "reason": reason, "raw": deepcopy(raw) if present else None}


def _cvss_providers_view(raw, choices):
    present = raw is not _SESSION_ABSENT
    item = raw if present else list(choices)
    kind = "providers"
    if not isinstance(item, list) or not all(isinstance(provider, str) for provider in item):
        return _list_text_view(
            kind, raw, present,
            "This value is not a list of provider names; edit it as TOML text.",
        )
    if not item:
        return _list_text_view(
            kind, raw, present,
            "This list is empty; edit it as TOML text.",
        )
    if any(provider not in choices for provider in item):
        return _list_text_view(
            kind, raw, present,
            "This list contains an unsupported provider name; edit it as TOML text.",
        )
    if len(set(item)) != len(item):
        return _list_text_view(
            kind, raw, present,
            "This list contains repeated providers; edit it as TOML text.",
        )
    return {"kind": kind, "mode": "checkboxes", "present": present,
            "reason": None, "selected": tuple(item),
            "raw": deepcopy(item) if present else None,
            "choices": tuple(choices)}


def groups_for(section, document, *, new_type="smtp", row_types=None, count=None,
               can_manage=False, can_admin=False, version=None):
    groups = []
    mask_version = _column_mask_version(document, version) if section == "inventory" else None
    if section in SCHEMAS:
        for path, schema in SCHEMAS[section]:
            groups.append((path, schema, get_table(document, path), tuple(path.split("."))))
    elif section in {"rules", "product-mappings"}:
        rows = get_table(document, "watch").get("rules", []) if section == "rules" else document.get("product_mappings", [])
        schema = RULE_FIELDS if section == "rules" else MAPPING_FIELDS
        prefix = ("watch", "rules") if section == "rules" else ("product_mappings",)
        if count is None and section == "rules":
            row_count = len(rows) if len(rows) >= RULES_ROW_LIMIT else len(rows) + 1
        else:
            row_count = count if count is not None else len(rows) + 1
        for index in range(row_count):
            groups.append((f"{section} {index + 1}", schema, rows[index] if index < len(rows) else {}, (*prefix, index)))
    else:
        rows = list(get_table(document, "watch.channels").items())
        if row_types is None:
            row_types = [row["type"] for _, row in rows] + [new_type]
        for index, kind in enumerate(row_types):
            folded = kind.strip().casefold() if isinstance(kind, str) else kind
            if folded not in TYPE_KEYS:
                abort(400)
            name = rows[index][0] if index < len(rows) else ""
            data = {"name": name, **rows[index][1]} if index < len(rows) else {"type": kind}
            common_defaults = defaults(ChannelConfig)
            if folded == "telegram":
                common_defaults["min_interval_seconds"] = 3.0
            if folded == "teams_bot":
                common_defaults["format"] = "adaptive_card"
            schema = {key: common_defaults.get(key) for key in ["name", *sorted(COMMON_KEYS | TYPE_KEYS[folded])]}
            groups.append((f"{kind} channel {index + 1}", schema, data,
                           ("watch", "channels", name)))
    output = []
    for index, (label, schema, data, prefix) in enumerate(groups):
        credential_bearing = section == "channels" and channel_has_credentials(data)
        readonly_channel = credential_bearing and not can_manage
        readonly_dashboard = section == "dashboard" and not can_admin
        readonly_notifications = section == "notifications" and not can_manage
        controls = []
        for key in schema:
            item = data.get(key)
            reference = key.endswith(("_env", "_file"))
            direct_url = key == "url"
            path = ("watch.channels." + label.split(" channel ", 1)[0].strip().casefold() if section == "channels" else
                    "watch.rules" if section == "rules" else
                    "product_mappings" if section == "product-mappings" else label)
            spec = FIELD_METADATA[f"{path}.{key}"]
            text = ("" if item is None or direct_url else
                    (value(item) if any("," in address for address in item) or ", ".join(item).lstrip().startswith("[") else ", ".join(item))
                    if spec.kind == "addresses" and isinstance(item, list) else
                    str(item) if spec.kind in {"string", "enum"} else value(item))
            if section == "inventory" and key == "columns":
                text = (value(_masked_inventory_columns(item, mask_version))
                        if isinstance(item, dict) else text)
            hint = _display(spec.default)
            if section == "channels" and path == "watch.channels.smtp" and key == "port":
                security = data.get("security", "starttls")
                hint = str(SMTP_DEFAULT_PORTS.get(str(security).strip().casefold(), 587))
            if label == "watch" and key == "database":
                hint = "cvebeacon-watch.db beside the state database"
            if direct_url and item is not None:
                hint = "Existing endpoint is hidden and retained"
            help_text = ""
            if section == "channels" and data.get("type", "").casefold() == "teams_bot":
                help_text = {
                    "tenant_id": "Single-tenant Azure Bot directory UUID",
                    "app_id": "Azure Bot application UUID",
                    "recipients": '["alerts@example.com"] or a list of Entra object UUIDs',
                    "conversation_references": '[{ conversation_id = "conversation-id", service_url = "https://smba.trafficmanager.net/teams/" }]',
                    "service_url": "Microsoft Bot Connector HTTPS URL on smba.trafficmanager.net; defaults to the public Teams endpoint",
                    "format": "adaptive_card",
                    "client_secret_file": "Owner-only file containing the app secret",
                }.get(key, "")
            path_value = key in {"database", "directory", "path"} or key.endswith("_file")
            control = {"key": key, "id": f"g{index}_{key}", "value": text, "default": hint,
                       "kind": spec.kind, "choices": spec.choices, "required": spec.required,
                       "help": help_text or spec.help, "example": _display(spec.example), "requirement": spec.requirement,
                       "minimum": spec.minimum, "maximum": spec.maximum, "step": spec.step,
                       "checked": item is True or item is None and spec.default is True,
                       "identity": f"{path}.{key}", "spec": spec,
                       "error_identity": f"{path}.{key}" + (f" (row {index + 1})" if section == "channels" else ""),
                       "secret": key.endswith("_file"),
                       "existing": bool(item),
                       "readonly": (readonly_channel or readonly_dashboard
                                    or readonly_notifications or direct_url) or
                       (reference and not can_manage) or
                       (path_value and not can_admin),
                       "allow_new_secret": (
                           key.endswith("_file") and can_manage
                           and (can_admin or bool(item)))}
            if section == "watch" and key == "sources":
                control["structured"] = _watch_sources_view(
                    data[key] if key in data else _SESSION_ABSENT)
            elif section == "inventory" and key == "columns":
                control["structured"] = _inventory_columns_view(
                    data[key] if key in data else _SESSION_ABSENT,
                    mask_version)
            elif section == "rules" and key == "cvss_providers":
                control["structured"] = _cvss_providers_view(
                    data[key] if key in data else _SESSION_ABSENT,
                    spec.item_choices,
                )
                control["form_prefix"] = f"g{index}_p"
            controls.append(control)
        group_data = data
        if section == "inventory" and isinstance(data.get("columns"), dict):
            group_data = {**data,
                          "columns": _masked_inventory_columns(data["columns"], mask_version)}
        output.append({"label": label, "controls": controls, "data": group_data, "prefix": prefix,
                       "readonly_reason": (
                           "This channel carries a credential or secret reference. "
                           "Editing or replacing it requires manage_secrets; you may delete it."
                           if readonly_channel else
                           ("Dashboard settings are administrator-only."
                            if readonly_dashboard else
                            ("Legacy notification channels are credential-bearing; "
                             "changing them requires manage_secrets."
                             if readonly_notifications else None)))})
    return output


def _posted_one(form, name):
    values = form.getlist(name)
    if len(values) != 1:
        abort(400)
    return values[0]


def _copy_form(form):
    copied = MultiDict()
    for name, values in form.lists():
        copied.setlist(name, list(values))
    return copied


def _checked(control, text):
    return text == "true" or text == "" and control["spec"].default is True


def _checkbox_form(groups, form):
    """Translate browser checkboxes once, before any action can retain a draft."""
    copied = _copy_form(form)
    if copied.poplist("checkboxes") != ["1"]:
        abort(400, "This form is out of date. Reload the section and try again.")
    for group in groups:
        for control in group["controls"]:
            if control["kind"] != "boolean":
                continue
            name = control["id"]
            original = _posted_one(form, name)
            checked = copied.poplist(name + "_on")
            if checked and checked != ["yes"]:
                abort(400)
            if original not in {"", "true", "false"}:
                raise FieldValidationError(control, "value")
            if control["readonly"]:
                if original != control["value"] or checked and not control["checked"]:
                    abort(403)
                continue
            # An error page may show a pending edit instead of the disk value.
            if bool(checked) != _checked(control, original):
                copied[name] = "true" if checked else "false"
    return copied


def _preset_definition(section, form):
    if "preset" not in form:
        return None
    if form.get("action") != "preview":
        abort(400)
    name = _posted_one(form, "preset")
    definition = _CONFIG_PRESETS.get(name)
    if definition is None or definition[0] != section:
        abort(400)
    return name, definition


def _apply_source_preset(document, form, copied, sources):
    groups = groups_for("watch", document, count=1)
    view = _structured_control(groups, "sources")["structured"]
    mode = _posted_one(form, "g0_sources_mode")
    if mode != view["mode"]:
        abort(400)
    if mode == "checkboxes":
        for source in WATCH_SOURCES:
            name = f"g0_sources_{source}"
            values = form.getlist(name)
            if len(values) > 1 or values and values[0] != source:
                abort(400)
            copied.pop(name, None)
        for source in sources:
            copied.setlist(f"g0_sources_{source}", [source])
    elif mode == "text":
        _posted_one(form, "g0_sources")
    else:
        abort(400)


def _apply_column_preset(document, form, copied, patch, *, count,
                         can_manage=False, can_admin=False, version=None):
    groups = groups_for("inventory", document, count=count,
                        can_manage=can_manage, can_admin=can_admin,
                        version=version)
    control = _structured_control(groups, "columns")
    view = control["structured"]
    mode = _posted_one(form, "g0_columns_mode")
    if mode != view["mode"]:
        abort(400)
    if mode == "text":
        _posted_one(form, "g0_columns")
        return
    if mode != "rows":
        abort(400)

    rows, add_key, add_heading, action = _parse_column_rows(form, view)
    if action is not None:
        abort(400)
    old_count = int(_posted_one(form, "g0_columns_count"))
    if add_key or add_heading:
        rows = _column_add_rows(
            control, view, rows, add_key, add_heading, groups=groups,
        )
    rows_by_key = {row["key"]: row for row in rows}
    for key, heading in patch.items():
        if key in rows_by_key:
            rows_by_key[key]["heading"] = heading
        else:
            row = {"key": key, "heading": heading}
            rows.append(row)
            rows_by_key[key] = row
    if len(rows) > INVENTORY_COLUMN_ROW_LIMIT:
        abort(400)

    for index in range(old_count):
        copied.pop(f"g0_column_key_{index}", None)
        copied.pop(f"g0_column_heading_{index}", None)
    copied.setlist("g0_columns_count", [str(len(rows))])
    for index, row in enumerate(rows):
        copied.setlist(f"g0_column_key_{index}", [row["key"]])
        copied.setlist(f"g0_column_heading_{index}", [row["heading"]])
    if len(rows) < INVENTORY_COLUMN_ROW_LIMIT:
        copied.setlist("g0_column_add_key", [""])
        copied.setlist("g0_column_add_heading", [""])
    else:
        copied.pop("g0_column_add_key", None)
        copied.pop("g0_column_add_heading", None)


def _apply_config_preset(section, document, form, definition, *,
                         can_manage=False, can_admin=False, version=None):
    if definition is None:
        return form
    _, (target_section, kind, patch) = definition
    if target_section != section:
        abort(400)
    count = form_row_count(form)
    if count != len(SCHEMAS[section]):
        abort(400)
    copied = _copy_form(form)
    copied.pop("preset", None)
    if kind == "watch-sources":
        _apply_source_preset(document, form, copied, patch)
    elif kind == "columns":
        _apply_column_preset(
            document, form, copied, patch, count=count,
            can_manage=can_manage, can_admin=can_admin, version=version,
        )
    else:
        for key, item in patch.items():
            name = "g0_" + key
            if name not in form:
                abort(400)
            _posted_one(form, name)
            copied.setlist(name, [str(item)])
    return copied


def _preset_uses_text_fallback(definition, form):
    if definition is None:
        return False
    _, (section, kind, _) = definition
    if kind == "watch-sources":
        return section == "watch" and _posted_one(form, "g0_sources_mode") == "text"
    if kind == "columns":
        return section == "inventory" and _posted_one(form, "g0_columns_mode") == "text"
    return False


def _apply_text_fallback_preset(document, definition):
    _, (_, kind, patch) = definition
    if kind == "watch-sources":
        document.setdefault("watch", {})["sources"] = deepcopy(patch)
    elif kind == "columns":
        inventory = document.setdefault("inventory", {})
        columns = inventory.setdefault("columns", {})
        if not isinstance(columns, dict):
            abort(400)
        for key, heading in patch.items():
            columns[key] = deepcopy(heading)


def _structured_control(groups, key):
    return next(control for group in groups for control in group["controls"]
                if control["key"] == key and "structured" in control)


def _list_control_post(form, control):
    """Validate the exact checkbox or text contract for one provider list."""
    view = control["structured"]
    control_id = control["id"]
    prefix = control.get("form_prefix", control_id)
    mode_name = prefix + "_mode"
    mode = _posted_one(form, mode_name)
    if mode == "text":
        # The ordinary TOML parser owns text mode: blank input is unset, a
        # removed row skips its payload, and loader errors use its redisplay.
        if control_id in form:
            _posted_one(form, control_id)
        if any(name.startswith(prefix + "_") and name != mode_name for name in form):
            abort(400)
        return {"draft": {**view, "mode": "text"}, "value": None}
    if mode != "checkboxes" or view["mode"] != "checkboxes":
        abort(400)
    if control_id in form:
        abort(400)
    expected = {mode_name}
    selected = []
    for choice in view["choices"]:
        name = f"{prefix}_{choice}"
        expected.add(name)
        values = form.getlist(name)
        if len(values) > 1 or values and values[0] != choice:
            abort(400)
        if values:
            selected.append(choice)
    if any(name.startswith(prefix + "_") and name not in expected for name in form):
        abort(400)
    unchanged = set(selected) == set(view["selected"])
    structured_value = (
        deepcopy(view["raw"]) if view["present"] else _STRUCTURED_ABSENT
    ) if unchanged else [choice for choice in view["choices"] if choice in selected]
    return {"draft": {**view, "mode": "checkboxes", "selected": tuple(selected)},
            "value": structured_value}


def _prepare_list_controls(groups, form):
    copied = _copy_form(form)
    drafts, values = {}, {}
    for group in groups:
        for control in group["controls"]:
            if control.get("structured", {}).get("kind") != "providers":
                continue
            result = _list_control_post(form, control)
            if result["draft"] is not None:
                drafts[control["id"]] = result["draft"]
            if result["value"] is not None:
                values[control["id"]] = result["value"]
            prefix = control.get("form_prefix", control["id"])
            for name in list(copied.keys()):
                if name.startswith(prefix + "_"):
                    copied.pop(name, None)
    return copied, drafts, values


def _parse_column_rows(form, view):
    mode = _posted_one(form, "g0_columns_mode")
    if mode != "rows" or view["mode"] != "rows":
        abort(400)
    count_text = _posted_one(form, "g0_columns_count")
    if re.fullmatch(r"(?:0|[1-9][0-9]{0,2})", count_text) is None:
        abort(400)
    count = int(count_text)
    if count > INVENTORY_COLUMN_ROW_LIMIT:
        abort(400)
    expected = {"g0_columns_mode", "g0_columns_count"}
    rows = []
    allowed = {*CANONICAL_FIELDS, *OPTIONAL_FIELDS}
    for index in range(count):
        key_name = f"g0_column_key_{index}"
        heading_name = f"g0_column_heading_{index}"
        expected.update((key_name, heading_name))
        key = _posted_one(form, key_name)
        heading = _posted_one(form, heading_name)
        if key not in allowed:
            abort(400)
        rows.append({"key": key, "heading": heading})
    at_limit = count >= INVENTORY_COLUMN_ROW_LIMIT
    add_names = ("g0_column_add_key", "g0_column_add_heading")
    add_present = [name for name in add_names if name in form]
    if at_limit:
        if add_present or "g0_columns_add" in form:
            abort(400)
        add_key = add_heading = ""
    else:
        expected.update(add_names)
        add_key = _posted_one(form, "g0_column_add_key")
        add_heading = _posted_one(form, "g0_column_add_heading")
        if add_key and add_key not in allowed:
            abort(400)
    add_values = form.getlist("g0_columns_add")
    remove_values = form.getlist("g0_columns_remove")
    if len(add_values) > 1 or len(remove_values) > 1 or add_values and remove_values:
        abort(400)
    action = None
    if add_values:
        if add_values[0] != "yes":
            abort(400)
        action = "add"
        expected.add("g0_columns_add")
    elif remove_values:
        if re.fullmatch(r"(?:0|[1-9][0-9]{0,2})", remove_values[0]) is None:
            abort(400)
        action = ("remove", int(remove_values[0]))
        expected.add("g0_columns_remove")
    if any(name not in expected for name in form if name.startswith(("g0_columns", "g0_column_"))):
        abort(400)
    for name in expected:
        values = form.getlist(name)
        if name in {"g0_columns_add", "g0_columns_remove"}:
            continue
        if len(values) != 1:
            abort(400)
    return rows, add_key, add_heading, action


def _mapping_from_rows(rows, control):
    mapping = {}
    for row in rows:
        key, heading = row["key"], row["heading"]
        if key not in {*CANONICAL_FIELDS, *OPTIONAL_FIELDS} or not isinstance(heading, str):
            abort(400)
        if key in mapping:
            raise FieldValidationError(control, "duplicate_mapping")
        mapping[key] = heading
    if not mapping.get("asset_id"):
        raise FieldValidationError(control, "missing_asset_id")
    return mapping


def _column_draft(view, rows, add_key, add_heading):
    """Keep submitted rows without redisplaying credential-shaped headings."""
    previous = {row["key"]: row["heading"] for row in view["rows"]}
    retained = []
    for row in rows:
        heading = row["heading"]
        if _CREDENTIAL_TEXT.search(heading) is not None:
            heading = previous.get(row["key"], "")
        retained.append({"key": row["key"], "heading": heading})
    if _CREDENTIAL_TEXT.search(add_heading) is not None:
        add_heading = ""
    return {**view, "rows": retained, "add_key": add_key, "add_heading": add_heading}


def _column_add_rows(control, view, rows, add_key, add_heading, *, groups=None):
    """Validate a pending mapping row and append it when both halves are set."""
    if not add_key or not add_heading:
        draft = _column_draft(view, rows, add_key, add_heading)
        if groups is not None:
            control["structured"] = draft
        raise _StructuredDraftError(
            control, "mapping_field" if not add_key else "mapping_heading",
            draft={"g0_columns": draft}, groups=groups) from None
    if len(rows) >= INVENTORY_COLUMN_ROW_LIMIT:
        abort(400)
    return [*rows, {"key": add_key, "heading": add_heading}]


def _prepare_structured_config_form(section, document, form, *, count,
                                    preset_intent=None, version=None):
    """Translate the two structured controls before the existing parser runs."""
    if section not in {"watch", "inventory"}:
        return form, None
    if count != len(SCHEMAS[section]):
        abort(400)
    groups = groups_for(section, document, count=count, version=version)
    copied = _copy_form(form)
    preset_kind = preset_intent[1][1] if preset_intent is not None else None
    if section == "watch":
        control = _structured_control(groups, "sources")
        view = control["structured"]
        mode = _posted_one(form, "g0_sources_mode")
        checkbox_names = {f"g0_sources_{source}": source for source in WATCH_SOURCES}
        if mode == "checkboxes":
            if view["mode"] != "checkboxes" or "g0_sources" in form:
                abort(400)
            selected = []
            for name, source in checkbox_names.items():
                values = form.getlist(name)
                if len(values) > 1 or values and values[0] != source:
                    abort(400)
                if values:
                    selected.append(source)
            if set(selected) == set(view["selected"]) and preset_kind != "watch-sources":
                replacement = value(view["raw"]) if view["present"] else ""
            else:
                replacement = value([source for source in WATCH_SOURCES if source in selected])
            draft = {**view, "selected": tuple(selected)}
            for name in checkbox_names:
                copied.pop(name, None)
            copied.setlist("g0_sources", [replacement])
        elif mode == "text":
            if view["mode"] != "text" or any(name in form for name in checkbox_names):
                abort(400)
            _posted_one(form, "g0_sources")
            draft = None
        else:
            abort(400)
        copied.pop("g0_sources_mode", None)
        return copied, {"g0_sources": draft} if draft is not None else None

    control = _structured_control(groups, "columns")
    view = control["structured"]
    mode = _posted_one(form, "g0_columns_mode")
    if mode == "text":
        if view["mode"] != "text" or any(
                name.startswith(("g0_column_", "g0_columns_")) and name != "g0_columns_mode"
                for name in form):
            abort(400)
        _posted_one(form, "g0_columns")
        copied.pop("g0_columns_mode", None)
        return copied, None
    if mode != "rows" or view["mode"] != "rows":
        abort(400)
    if "g0_columns" in form:
        abort(400)
    rows, add_key, add_heading, action = _parse_column_rows(form, view)
    if action is not None:
        abort(400)
    if add_key or add_heading:
        rows = _column_add_rows(control, view, rows, add_key, add_heading)
        add_key, add_heading = "", ""
    draft = _column_draft(view, rows, add_key, add_heading)
    original_rows = view["rows"]
    unchanged = rows == original_rows
    if unchanged and preset_kind != "columns":
        # Pass an untouched mapping through even when it is incomplete. The
        # loader decides whether the current file may keep it.
        replacement = value(view["raw"]) if view["present"] else ""
    else:
        try:
            mapping = _mapping_from_rows(rows, control)
        except FieldValidationError as exc:
            raise _StructuredDraftError(
                control, exc.reason, draft={"g0_columns": draft}) from None
        replacement = value(mapping)
    copied.pop("g0_columns_mode", None)
    for name in list(copied.keys()):
        if name.startswith(("g0_columns_", "g0_column_")):
            copied.pop(name, None)
    copied.setlist("g0_columns", [replacement])
    return copied, {"g0_columns": draft}


def _inventory_columns_action(form):
    present = [name for name in ("g0_columns_add", "g0_columns_remove") if name in form]
    if len(present) > 1:
        abort(400)
    if not present:
        return None
    return present[0]


def _handle_inventory_columns_action(document, form, *, can_manage=False, can_admin=False,
                                     version=None):
    if form_row_count(form) != len(SCHEMAS["inventory"]) or form.get("action") != "preview":
        abort(400)
    groups = groups_for("inventory", document, count=len(SCHEMAS["inventory"]),
                        can_manage=can_manage, can_admin=can_admin, version=version)
    control = _structured_control(groups, "columns")
    view = control["structured"]
    rows, add_key, add_heading, action = _parse_column_rows(form, view)
    if action is None:
        abort(400)
    posted_row_count = len(rows)
    at_limit = posted_row_count >= INVENTORY_COLUMN_ROW_LIMIT
    expected = {"csrf", "version", "action", "row_count",
                "g0_columns_mode", "g0_columns_count"}
    if not at_limit:
        expected.update(("g0_column_add_key", "g0_column_add_heading"))
    for group in groups:
        expected.update(item["id"] for item in group["controls"] if item is not control)
    for index in range(posted_row_count):
        expected.update((f"g0_column_key_{index}", f"g0_column_heading_{index}"))
    if isinstance(action, tuple):
        expected.add("g0_columns_remove")
    else:
        expected.add("g0_columns_add")
    if set(form) - expected or any(len(form.getlist(name)) != 1 for name in form):
        abort(400)
    required = {"csrf", "version", "action", "row_count",
                "g0_columns_mode", "g0_columns_count"}
    if not at_limit:
        required.update(("g0_column_add_key", "g0_column_add_heading"))
    required.update(item["id"] for group in groups for item in group["controls"] if item is not control)
    required.update((f"g0_column_key_{index}" for index in range(posted_row_count)))
    required.update((f"g0_column_heading_{index}" for index in range(posted_row_count)))
    if not required <= set(form):
        abort(400)
    if isinstance(action, tuple):
        _, remove_index = action
        if remove_index >= len(rows):
            abort(400)
        rows = [row for index, row in enumerate(rows) if index != remove_index]
    else:
        if not add_key or not add_heading:
            draft = _column_draft(view, rows, add_key, add_heading)
            control["structured"] = draft
            _retain_action_controls(groups, form, "inventory")
            raise _StructuredDraftError(
                control, "mapping_field" if not add_key else "mapping_heading",
                draft={"g0_columns": draft}, groups=groups) from None
        if len(rows) >= INVENTORY_COLUMN_ROW_LIMIT:
            abort(400)
        rows = [*rows, {"key": add_key, "heading": add_heading}]
        add_key, add_heading = "", ""
    draft = _column_draft(view, rows, add_key, add_heading)
    control["structured"] = draft
    _retain_action_controls(groups, form, "inventory")
    try:
        mapping = _mapping_from_rows(rows, control)
        _resolve_masked_inventory_headings(
            document, {"inventory": {"columns": mapping}}, version, control=control)
    except FieldValidationError as exc:
        raise _StructuredDraftError(
            control, exc.reason, draft={"g0_columns": draft}, groups=groups) from None
    return groups


def _retain_action_controls(groups, form, section):
    for group in groups:
        for control in group["controls"]:
            if "structured" in control:
                continue
            submitted = form.get(control["id"], control["value"])
            retained = retained_form_value(control, submitted, section)
            if retained is not None:
                control["value"] = retained
                control["checked"] = _checked(control, submitted)


def parse_form(editor, section, document, current_config, permissions, *, can_admin=False, count=None,
               form=None, append_channels=False, structured_values=None):
    form = request.form if form is None else form
    structured_values = structured_values or {}
    if append_channels and section != "channels":
        abort(400)
    can_manage = "manage_secrets" in permissions
    if append_channels:
        count = 1
        parse_document = {"watch": {"channels": {}}}
    else:
        parse_document = document
    if count is None:
        count = form_row_count(form)
    row_types = ([form.get("g0_type")] if append_channels else
                 [form.get(f"g{index}_type") for index in range(count)]) if section == "channels" else None
    groups = groups_for(section, parse_document, count=count, row_types=row_types,
                        can_manage=can_manage, can_admin=can_admin)
    rows, staged, replacements, secret_requests = [], [], [], []
    expected = {"csrf", "version", "action", "row_count"}
    try:
        for index, group in enumerate(groups):
            row = {}
            prefix = group["prefix"]
            expected.add(f"remove{index}")
            remove = form.get(f"remove{index}") == "yes"
            for control in group["controls"]:
                key, name = control["key"], control["id"]
                expected.add(name)
                if name in structured_values:
                    parsed_value = structured_values[name]
                    if not remove and parsed_value is not _STRUCTURED_ABSENT:
                        row[key] = deepcopy(parsed_value)
                    continue
                text = form.get(name, "")
                if not remove and (text != "" if control["kind"] == "string" else text.strip() != ""):
                    if control["kind"] in {"string", "enum"}:
                        row[key] = text
                        if key.endswith("_env") and text.strip() and ENV_NAME_PATTERN.fullmatch(text.strip()) is None:
                            raise FieldValidationError(control, "environment")
                        if control["kind"] == "enum":
                            choices = control["choices"]
                            if choices and isinstance(choices[0], int):
                                try:
                                    row[key] = int(text)
                                except ValueError:
                                    raise FieldValidationError(control, "enum") from None
                            normalized = row[key].strip().casefold() if isinstance(row[key], str) else row[key]
                            if normalized not in [choice.casefold() if isinstance(choice, str) else choice for choice in choices]:
                                # Preserve the loader's legacy inventory format aliases.
                                if control["identity"] != "inventory.format" or normalized.lstrip(".") not in {*choices, "yml"}:
                                    raise FieldValidationError(control, "enum")
                    elif control["kind"] == "addresses":
                        try:
                            if text.lstrip().startswith("["):
                                parsed = tomllib.loads("value = " + text)
                                if set(parsed) != {"value"}:
                                    raise ValueError
                                addresses = parsed["value"]
                            else:
                                addresses = [address.strip() for address in text.split(",")]
                            row[key] = (list(notification_recipients(addresses))
                                        if control["identity"] == "notifications.email.recipients" else
                                        list(_email_addresses({key: addresses}, key, control["identity"].rsplit(".", 1)[0], required=control["required"])))
                        except (ValueError, RecursionError, ConfigurationError):
                            raise FieldValidationError(control, "addresses") from None
                    else:
                        try:
                            parsed = tomllib.loads("value = " + text)
                            if set(parsed) != {"value"}:
                                raise ValueError
                            row[key] = parsed["value"]
                            if control["kind"] == "boolean" and not isinstance(row[key], bool):
                                raise ValueError
                            if control["kind"] == "number" and (isinstance(row[key], bool) or not isinstance(row[key], (int, float))):
                                raise ValueError
                        except (ValueError, RecursionError):
                            error = FieldValidationError(control, "value")
                            if control.get("structured", {}).get("kind") == "providers":
                                error.control_id = control["id"]
                            raise error from None
                if control["secret"]:
                    secret_name = name + "_new"
                    expected.add(secret_name)
                    secret = form.get(secret_name, "")
                    if secret and not remove:
                        if not can_manage:
                            raise ConfigurationError(
                                "Staging new secret file contents requires manage_secrets")
                        secret_requests.append((index, group["data"], row, key, secret, prefix))
            if ("url" in group["data"] and "url" not in row
                    and not row.get("url_env") and not row.get("url_file") and not remove):
                # Keep a legacy direct endpoint only when no reference replaces it.
                row["url"] = group["data"]["url"]
            rows.append(None if remove else row)
        if set(form) - expected or any(len(form.getlist(key)) != 1 for key in form):
            abort(400)
        for group, row in zip(groups, rows):
            if row is None or section in {"rules", "channels"} and not row.get("name"):
                continue
            if section == "product-mappings" and not row:
                continue
            for control in group["controls"]:
                submitted = row.get(control["key"])
                if section == "product-mappings" and submitted:
                    submitted = submitted.strip()
                if control["required"] and not submitted:
                    raise FieldValidationError(control, "required")
        if section == "notifications":
            for group, row in zip(groups, rows):
                if group["prefix"] == ("notifications", "email") and row is not None and row.get("enabled"):
                    for key in ("sender", "recipients"):
                        if not row.get(key):
                            control = next(control for control in group["controls"] if control["key"] == key)
                            raise FieldValidationError(control, "enabled_required")
        if section == "rules":
            from .watch.rules import parse_condition
            for index, row in enumerate(rows):
                if row is not None and row.get("name"):
                    try:
                        parse_condition(row.get("condition"), path=f"watch.rules[{index}].condition")
                    except ConfigurationError as error:
                        sanitized = ConfigurationError(safe_error(
                            error, {"condition": row.get("condition")}, editor.path))
                        sanitized.field_key = f"watch.rules[{index}].condition"
                        raise sanitized from None
        directory = None
        for index, data, row, key, secret, prefix in secret_requests:
            if row is None:
                continue
            if section == "channels" and not row.get("name"):
                continue
            if section == "channels":
                old_name = data.get("name")
                new_name = row.get("name")
                if old_name and new_name and old_name != new_name:
                    raise ConfigurationError(
                        "Rename the channel and rotate its secret file in separate saves"
                    )
            if directory is None:
                directory = _private_directory(_secret_directory(current_config))
            if not secret.strip() or len(secret.encode("utf-8")) > SECRET_FILE_LIMIT:
                raise ConfigurationError(f"{section} row {index + 1}.{key} new contents must contain 1–16384 bytes of text")
            paired_env = key[:-5] + "_env"
            explicit_environment = row.get(paired_env)
            environment_key = effective_environment_row(row, paired_env, prefix)
            if (isinstance(explicit_environment, str) and explicit_environment) or (
                    environment_key and environment_precedence(environment_key)):
                raise ConfigurationError(
                    f"Cannot stage new file contents while {environment_key} is set; "
                    "the environment value would take precedence, so unset it or keep using the environment reference"
                )
            current_reference = data.get(key)
            submitted_reference = row.get(key)
            reference_path = (*prefix, key)
            environment_path = (*prefix, paired_env)
            if (isinstance(current_reference, str) and current_reference
                    and submitted_reference == current_reference):
                target = effective_reference_path(current_config, reference_path)
                if target is None:
                    raise ConfigurationError("Secret file reference is not a configured file")
                target = secret_target(str(target), editor.path.parent,
                                       [current_config, editor.config], editor.backup_dir,
                                       documents=[document])
                staged_path = write_temp(directory, secret.encode("utf-8"), prefix=STAGE_PREFIX)
                staged.append(staged_path)
                replacements.append(Replacement(target, staged_path, reference_path, environment_path))
            else:
                if not can_admin:
                    raise ConfigurationError(
                        "Creating or changing a file secret path requires an administrator")
                staged_path = write_temp(directory, secret.encode("utf-8"), prefix=SECRET_PREFIX)
                staged.append(staged_path)
                row[key] = str(staged_path)
        coalesced = {}
        for replacement in replacements:
            existing = coalesced.get(replacement.target)
            if existing is None:
                coalesced[replacement.target] = replacement
                continue
            try:
                same = existing.staged.read_bytes() == replacement.staged.read_bytes()
            except OSError:
                raise ConfigurationError("Staged secret cannot be read") from None
            if not same:
                raise ConfigurationError(
                    "Conflicting new contents were supplied for one shared secret file"
                )
            replacement.staged.unlink(missing_ok=True)
            staged.remove(replacement.staged)
        replacements = list(coalesced.values())
        candidate = deepcopy(document)
        if section in SCHEMAS:
            for (path, _), row in zip(SCHEMAS[section], rows):
                set_table(candidate, path, row if row is not None else {})
            if section == "inventory" and get_table(document, "inventory").get("path"):
                inventory = candidate["inventory"]
                if not (inventory.get("path") or inventory.get("web_snapshots")):
                    # Keep uploads available even if Watch is turned off before the first upload.
                    inventory.setdefault("managed", True)
        elif section == "rules":
            candidate.setdefault("watch", {})["rules"] = [
                row for row in rows if row is not None and row.get("name")
            ]
        elif section == "product-mappings":
            candidate["product_mappings"] = [
                row for row in rows if row is not None and row.get("vendor")
            ]
        else:
            if append_channels:
                if len(rows) != 1 or rows[0] is None:
                    abort(400)
                row = dict(rows[0])
                name = row.pop("name", "")
                channels = candidate.setdefault("watch", {}).setdefault("channels", {})
                if (not name or any(existing.casefold() == name.casefold()
                                    for existing in channels)):
                    raise ConfigurationError(
                        "watch.channels.name must be unique; duplicate channel name"
                    )
                channels[name] = row
            else:
                channels = {}
                for row in rows:
                    if row is None:
                        continue
                    row = dict(row)
                    name = row.pop("name", "")
                    if name:
                        if name in channels:
                            raise ConfigurationError("watch.channels.name must be unique; duplicate channel name")
                        channels[name] = row
                candidate.setdefault("watch", {})["channels"] = channels
        referenced = {value for value in secret_references(candidate).values() if isinstance(value, str)}
        for path in list(staged):
            if path.name.startswith(SECRET_PREFIX) and str(path) not in referenced:
                editor.discard_staged((path,))
                staged.remove(path)
        if has_request_context() and section == "rules":
            g.config_rule_indices = [
                index for index, row in enumerate(rows)
                if row is not None and row.get("name")
            ]
        if has_request_context() and section == "product-mappings":
            g.config_mapping_indices = [
                index for index, row in enumerate(rows)
                if row is not None and row.get("vendor")
            ]
        return candidate, staged, replacements
    except BaseException:
        editor.discard_staged(staged)
        raise


def _mapping_resets(groups, form):
    """Reject whole rows, including both sides of a duplicate vendor/product."""
    seen = {}
    resets = set()
    for index, group in enumerate(groups):
        if form.get(f"remove{index}") == "yes":
            continue
        controls = group["controls"]
        row = {c["key"]: form.get(c["id"], "") for c in controls}
        if not any(row.values()):
            continue
        if not all(retainable_form_value(c, row[c["key"]], "product-mappings") for c in controls):
            resets.add(index)
            continue
        key = (row["vendor"].strip().casefold(), row["product"].strip().casefold())
        if key in seen:
            resets.update((seen[key], index))
        seen[key] = index
    return resets


def retainable_form_value(control, submitted, section):
    """Retain safe ordinary input, without treating rejected text as validated."""
    key, spec = control["key"], control["spec"]
    if control["readonly"] or key in {"url", "name"} or key.endswith(("_env", "_file")):
        return False
    if section == "product-mappings":
        if not submitted.strip() or _MAPPING_CREDENTIAL.search(submitted):
            return False
        if key == "cpe":
            from .applicability import wildcard_cpe_version
            try:
                wildcard_cpe_version(submitted.strip())
            except ValueError:
                return False
    if spec.kind == "boolean":
        return submitted in {"", "true", "false"}
    if spec.kind == "enum":
        if not submitted.strip():
            return True
        if spec.choices and isinstance(spec.choices[0], int):
            try:
                return int(submitted) in spec.choices
            except ValueError:
                return False
        normalized = submitted.strip().casefold()
        if control["identity"] == "inventory.format":
            normalized = normalized.lstrip(".")
            normalized = "yaml" if normalized == "yml" else normalized
        return normalized in [str(choice).casefold() for choice in spec.choices]
    if spec.kind not in {"toml", "addresses"}:
        return _CREDENTIAL_TEXT.search(submitted) is None
    if not submitted.strip():
        return True
    if spec.kind == "addresses" and not submitted.lstrip().startswith("["):
        return _CREDENTIAL_TEXT.search(submitted) is None
    try:
        parsed = tomllib.loads("value = " + submitted)
        if set(parsed) != {"value"}:
            return False
        item = parsed["value"]
        if any(_CREDENTIAL_TEXT.search(text) for text in _form_strings(item)):
            return False
        if spec.item_choices:
            return isinstance(item, list) and all(isinstance(child, str) and child.strip().casefold() in spec.item_choices for child in item)
        if key == "condition":
            if not isinstance(item, dict):
                return False
            for identity, child in _walk(item):
                parent = identity[-2] if len(identity) > 1 else None
                if parent in CONDITION_SCHEMA and CONDITION_SCHEMA[parent].get("qualifiers"):
                    # The enclosing CVSS table is checked as a whole.
                    continue
                if any(isinstance(part, str) and part not in {*LEAF_KEYS, "any", "all", "not"} for part in identity):
                    return False
                key = identity[-1]
                if key in {"any", "all"} and (not isinstance(child, list) or any(not isinstance(row, dict) for row in child)):
                    return False
                if key == "not" and not isinstance(child, dict):
                    return False
                leaf = CONDITION_SCHEMA.get(key, {})
                if leaf.get("kind") in {"strings", "cwe"}:
                    types = (str, int) if leaf["kind"] == "cwe" else (str,)
                    if not isinstance(child, list) or any(isinstance(entry, bool) or not isinstance(entry, types) for entry in child):
                        return False
                if leaf.get("kind") == "enum":
                    if isinstance(child, str):
                        if child.strip().casefold() not in leaf["choices"]:
                            return False
                    elif not isinstance(child, bool):
                        return False
                if leaf.get("kind") == "number" and not isinstance(child, (int, float)):
                    if not isinstance(child, dict) or not _known_cvss_condition(key, child):
                        return False
        return True
    except (ValueError, RecursionError):
        # Malformed structured text has no trustworthy leaf boundaries.
        return False


def retained_form_value(control, submitted, section):
    """Return only inspected text; TOML comments are not part of parsed values."""
    if not retainable_form_value(control, submitted, section):
        return None
    if control["kind"] == "toml" or control["kind"] == "addresses" and submitted.lstrip().startswith("["):
        return _without_toml_comments(submitted)
    return submitted


def _without_toml_comments(text):
    """Strip comments from parsed TOML while preserving quoted hashes and layout."""
    result, quote, index = [], None, 0
    while index < len(text):
        character = text[index]
        if quote:
            if quote[0] == '"' and character == "\\":
                result.append(text[index:index + 2])
                index += 2
            elif text.startswith(quote, index):
                end = index + len(quote)
                if len(quote) == 3:
                    while end < len(text) and text[end] == quote[0]:
                        end += 1
                result.append(text[index:end])
                index, quote = end, None
            else:
                result.append(character)
                index += 1
        elif character in {"'", '"'}:
            quote = character * (3 if text.startswith(character * 3, index) else 1)
            result.append(quote)
            index += len(quote)
        elif character == "#":
            end = text.find("\n", index)
            index = len(text) if end < 0 else end
        else:
            result.append(character)
            index += 1
    return "".join(result)


def _form_strings(item):
    if isinstance(item, str):
        yield item
    elif isinstance(item, dict):
        for key, child in item.items():
            yield key
            yield from _form_strings(child)
    elif isinstance(item, list):
        for child in item:
            yield from _form_strings(child)


def match_request(form):
    """Whether this POST asks for the read-only recent-CVE rule check."""
    return "match_rule" in form and form.get("action") in {None, "", "preview"}


def _rule_form_action(form):
    return match_request(form) or (
        form.get("action") == "preview" and ("edit_as_text" in form or "use_builder" in form)
    )


def _rule_builder_render_context(section, document, count):
    if section != "rules":
        return {}
    try:
        from .dashboard_rule_builder import render_rule_builder_rows
    except ModuleNotFoundError as error:
        if error.name != f"{__package__}.dashboard_rule_builder":
            raise
        return {}
    rules = get_table(document, "watch").get("rules", [])
    return {
        "rule_builder_rows": render_rule_builder_rows(document, count),
        "rules_over_limit": len(rules) > RULES_ROW_LIMIT,
        "rules_row_limit": RULES_ROW_LIMIT,
    }


def _field_labels_render_context():
    from .dashboard_config_fields import FIELD_LABELS

    return {"field_labels": FIELD_LABELS}


def _section_states(editor, permissions):
    """Summarize saved settings without exposing names or references."""
    visible = [key for key, permission in SECTIONS.items() if permission in permissions]
    if not visible:
        return {}
    try:
        document, _, _, _, config = editor.read()
    except (ConfigurationError, OSError, TypeError, ValueError, RuntimeError):
        # Invalid paths and deeply nested TOML can fail before validation.
        return dict.fromkeys(visible, "Unavailable")

    def counts(items, noun):
        off = sum(not item.enabled for item in items)
        return f"{len(items)} {noun}{'' if len(items) == 1 else 's'}" + (f", {off} off" if off else "")

    watch = config.watch
    sources = sum(getattr(config.sources, f.name) for f in fields(SourceConfig) if f.name.endswith("_enabled"))
    locations = ("database" in get_table(document, "state"), "directory" in get_table(document, "output"))
    mappings = len(config.product_mappings)
    retries = config.http.retries
    days = config.backup.retention_days
    states = {
        "watch": "On" if watch.enabled else "Off",
        "sources": f"{sources} selected",
        "rules": counts(watch.rules, "rule"),
        "channels": counts(watch.channels, "channel"),
        "reporting": {"open": "Open", "registered": "Registered names",
                      "authenticated": "Signed-in accounts"}[watch.reporting_identity],
        "inventory": "Managed lists on" if config.managed_inventory else "Managed lists off",
        "dashboard": "Secure cookies on" if config.dashboard.secure_cookie else "Secure cookies off",
        "http": "1 retry" if retries == 1 else f"{retries} retries",
        "system": ("Default locations", "1 location set", "Both locations set")[sum(locations)],
        "backup": f"{days} day{'' if days == 1 else 's'}, keep at least {config.backup.keep_min}",
        "notifications": counts((config.teams, config.email), "channel"),
        "product-mappings": f"{mappings} mapping{'' if mappings == 1 else 's'}",
    }
    return {key: states[key] for key in visible}


def register_config(app, config, *, host):
    """Register isolated routes and a dispatcher for immutable reloads."""
    from .dashboard import requires
    editor = _RELOADING.get() or Editor(app, config, host)
    app.extensions["dashboard_config"] = editor
    blueprint = Blueprint("config_editor", __name__, url_prefix="/config")

    @blueprint.before_request
    def accounts_only():
        if not g.accounts or g.user is None:
            abort(403)
        editor.lock.acquire()
        g.config_lock = True
        if app is not editor.active_app:
            return render_template(
                "config_error.html",
                error="Configuration changed; reload the configuration page",
                read_only=editor.read_only(),
            ), 409
        # Rule checks and mode switches leave staged files and the writer lock alone.
        if not editor.read_only() and not (
                request.method == "POST" and request.endpoint == "config_editor.rules"
                and _rule_form_action(request.form)):
            editor.cleanup()

    @blueprint.teardown_request
    def release_lock(error):
        if g.pop("config_lock", False):
            editor.lock.release()

    @blueprint.get("/")
    @requires("view")
    def index():
        return render_template("config_index.html", sections=SECTIONS,
                               states=_section_states(editor, g.permissions),
                               read_only=editor.read_only())

    def page(section, permission):
        error, preview, diff, lockout, staged = None, None, None, False, []
        document = None
        groups = None
        version = None
        match = None
        retained_form = None
        structured_draft = None
        structured_values = {}
        field_error_control = None
        preset_definition = None
        posted = None
        preset_form = None
        rules_over_limit = False
        status = 400
        try:
            document, _, _, version, current_config = editor.read()
            rules_over_limit = (
                section == "rules"
                and len(get_table(document, "watch").get("rules", [])) > RULES_ROW_LIMIT
            )
            if request.method == "POST":
                if rules_over_limit:
                    abort(400, f"This page can edit up to {RULES_ROW_LIMIT} rules. "
                          "This configuration has more; edit the file directly.")
                if editor.read_only():
                    raise ConfigurationError(
                        "The configuration directory is read-only. Ask the operator to enable "
                        "editing for the dashboard service, then reload this page.")
                action = request.form.get("action")
                preset_definition = _preset_definition(section, request.form)
                rule_action = section == "rules" and _rule_form_action(request.form)
                if action == "confirm":
                    ended = editor.commit(request.form.get("preview"), section, app.extensions["dashboard_users"],
                                          {permission}, request.form.get("lockout") == "yes",
                                          origin=("full", None))
                    return redirect(url_for("login") if ended else
                                    url_for("config_editor." + section, saved=0 if ended is None else 1), code=303)
                if action != "preview" and not rule_action:
                    abort(400, "Unsupported configuration action; reload the form")
                if request.form.get("version") != version:
                    abort(409, "The configuration changed. Reload and try again."
                          if section == "rules" else "Configuration changed; reload the form")
                count = form_row_count()
                row_types = [request.form.get(f"g{index}_type") for index in range(count)] if section == "channels" else None
                groups = groups_for(section, document, count=count, row_types=row_types,
                                    can_manage="manage_secrets" in g.permissions,
                                    can_admin=g.user.is_admin, version=version)
                posted = _checkbox_form(groups, request.form)
                preset_form = _apply_config_preset(
                    section, document, posted, preset_definition,
                    can_manage="manage_secrets" in g.permissions,
                    can_admin=g.user.is_admin, version=version,
                )
                if section == "inventory" and _inventory_columns_action(request.form):
                    groups = _handle_inventory_columns_action(
                        document, posted,
                        can_manage="manage_secrets" in g.permissions,
                        can_admin=g.user.is_admin, version=version,
                    )
                    return render_template(
                        "config_section.html", section=section, groups=groups,
                        **_field_labels_render_context(),
                        **_rule_builder_render_context(section, document, len(groups)),
                        version=version, preview=None, diff=None, lockout=False,
                        match=None, channel_types=sorted(TYPE_KEYS), events=EVENT_KINDS,
                        leaves=LEAF_KEYS, condition_schema=CONDITION_SCHEMA,
                        channel_names=[channel.name for channel in current_config.watch.channels],
                        toml_value=value, saved=False,
                        read_only=editor.read_only() or rules_over_limit,
                    ), 200
                if rule_action:
                    from .dashboard_rule_builder import match_preview, retain_rule_action_form

                    prepared, structured_draft, structured_values = _prepare_list_controls(
                        groups, posted)
                    retained_form, error = retain_rule_action_form(
                        prepared, document, current_config, count)
                    if match_request(request.form):
                        match = match_preview(posted, document, current_config)
                    status = 200
                else:
                    prepared = preset_form
                    if section in {"watch", "inventory"}:
                        prepared, structured_draft = _prepare_structured_config_form(
                            section, document, prepared, count=count,
                            preset_intent=preset_definition, version=version)
                    prepared, list_draft, structured_values = _prepare_list_controls(
                        groups, prepared)
                    if structured_draft is None:
                        structured_draft = {}
                    structured_draft.update(list_draft)
                    if section == "rules":
                        # The visual builder rewrites its posted fields into the
                        # same values the text form sends, before the checks run.
                        from .dashboard_rule_builder import prepare_rules_form
                        prepared = prepare_rules_form(prepared, document, current_config, count)
                    candidate, staged, replacements = parse_form(
                        editor, section, document, current_config, g.permissions,
                        can_admin=g.user.is_admin, count=count, form=prepared,
                        structured_values=structured_values,
                    )
                    if _preset_uses_text_fallback(preset_definition, request.form):
                        try:
                            editor.validate(candidate)
                        except ConfigurationError as exc:
                            if getattr(exc, "field_key", None) is None:
                                field_key = _config_loader_field_key(exc, candidate)
                                if field_key is not None:
                                    exc.field_key = field_key
                            raise
                        _apply_text_fallback_preset(candidate, preset_definition)
                    if section == "inventory":
                        _resolve_masked_inventory_headings(
                            document, candidate, version,
                            control=_structured_control(groups, "columns"))
                    preview, lockout = editor.preview(
                        section, candidate, version, staged, replacements,
                        current_document=document, current_config=current_config,
                        origin=("full", None),
                    )
                    staged = []
                    if editor.pending_review(preview, section, ("full", None)) is None:
                        abort(400)
                    diff = "\n".join(difflib.unified_diff(
                        _diff_lines(diff_projection(document, section)),
                        _diff_lines(diff_projection(candidate, section)),
                        fromfile="current", tofile="proposed", lineterm=""))
                    if (section == "inventory"
                            and inventory_heading_change_hidden(document, candidate)):
                        diff = (INVENTORY_HIDDEN_HEADING_NOTICE + "\n\n" + diff if diff
                                else INVENTORY_HIDDEN_HEADING_NOTICE)
            if retained_form is None:
                new_type = request.args.get("new_type", "smtp")
                groups = groups_for(section, document, new_type=new_type,
                                    can_manage="manage_secrets" in g.permissions,
                                    can_admin=g.user.is_admin, version=version)
                read_only = editor.read_only() or rules_over_limit
                return render_template("config_section.html", section=section,
                                       groups=groups,
                                       **_field_labels_render_context(),
                                       **_rule_builder_render_context(
                                           section, document, len(groups)),
                                       version=version, preview=preview, diff=diff, lockout=lockout,
                                       match=match, channel_types=sorted(TYPE_KEYS), events=EVENT_KINDS,
                                       leaves=LEAF_KEYS, condition_schema=CONDITION_SCHEMA,
                                       channel_names=[channel.name for channel in current_config.watch.channels],
                                       toml_value=value, saved=request.args.get("saved") == "1",
                                       source_states=source_effective_states(current_config),
                                       read_only=read_only)
        except FieldValidationError as exc:
            error = str(exc)
            if getattr(exc, "groups", None) is not None:
                groups = exc.groups
            control = _editable_rendered_control(
                section, groups, getattr(exc, "control_id", None), document)
            if control is not None:
                field_error_control = control["id"]
            elif getattr(exc, "control_id", None) is None:
                field_error_control = _field_error_control_id(
                    section, exc.identity, groups, document)
            if getattr(exc, "structured_draft", None) is not None:
                structured_draft = exc.structured_draft
        except ConfigurationError as exc:
            credential_inputs = [text for key, text in request.form.items()
                                 if key.endswith(("_env", "_file", "_new"))]
            field_key = getattr(exc, "field_key", None)
            if (section != "rules" and isinstance(field_key, str)
                    and field_key.startswith("watch.rules[")):
                field_key = None
            field_error_control = _field_error_control_id(
                section, field_key, groups, document)
            error = _field_error_message(
                field_key, safe_error(exc, [document or {}, credential_inputs], editor.path))
        except HTTPException as exc:
            if exc.code not in {400, 409}:
                raise
            error, status = exc.description, exc.code
        finally:
            editor.discard_staged(staged)
        if error is not None and preset_definition is not None and preset_form is not None:
            retained_form = preset_form
        directory_read_only = editor.read_only()
        read_only = directory_read_only or rules_over_limit
        if read_only:
            field_error_control = None
        if groups is not None and (
                retained_form is not None or status == 400 and request.form.get("action") == "preview"):
            if retained_form is not None:
                from .watch.rules import NAME_PATTERN
            form = retained_form if retained_form is not None else preset_form or posted or request.form
            if section == "product-mappings":
                resets = _mapping_resets(groups, form)
                if len(resets) > 1:
                    error = f"{len(resets)} mapping rows were reset. {error}"
            for index, group in enumerate(groups):
                group["removed"] = form.get(f"remove{index}") == "yes"
                if section == "product-mappings":
                    if index not in resets and not group["removed"]:
                        for control in group["controls"]:
                            control["value"] = form.get(control["id"], "")
                    continue
                for control in group["controls"]:
                    if structured_draft and control["id"] in structured_draft:
                        draft = structured_draft[control["id"]]
                        control["structured"] = draft
                        if draft.get("mode") != "text":
                            continue
                    submitted = form.get(control["id"], control["value"])
                    if retained_form is not None and control["key"] == "name":
                        # Rule actions keep valid labels without redisplaying unvalidated ones.
                        retained = submitted if not submitted.strip() or NAME_PATTERN.fullmatch(submitted.strip()) else None
                    else:
                        retained = retained_form_value(control, submitted, section)
                    if retained is None:
                        continue
                    control["value"] = retained
                    control["checked"] = _checked(control, submitted)
            return render_template("config_section.html", section=section, groups=groups,
                                   **_field_labels_render_context(),
                                   **_rule_builder_render_context(
                                       section, document, len(groups)),
                                   version=version, error=error, events=EVENT_KINDS,
                                   leaves=LEAF_KEYS, condition_schema=CONDITION_SCHEMA, toml_value=value,
                                       field_error_control=field_error_control,
                                   match=match, channel_types=sorted(TYPE_KEYS),
                                   channel_names=[channel.name for channel in current_config.watch.channels],
                                   source_states=source_effective_states(current_config),
                                   read_only=read_only), status
        return render_template("config_error.html", error=error,
                               read_only=directory_read_only), status

    for section, permission in SECTIONS.items():
        def route(section=section, permission=permission):
            return page(section, permission)
        blueprint.add_url_rule("/" + section, endpoint=section, view_func=requires(("view", permission))(route),
                               methods=["GET", "POST"])

    @blueprint.route("/backups", methods=["GET", "POST"])
    @requires(("view", *sorted(set(SECTIONS.values()))))
    def backups():
        preview, diff, lockout = None, None, False
        status = 400
        try:
            document, _, _, version = editor.snapshot()
            if request.method == "POST":
                if editor.read_only():
                    raise ConfigurationError(
                        "The configuration directory is read-only, so rollback is disabled. "
                        "Ask the operator to enable editing for the dashboard service.")
                if request.form.get("action") == "confirm":
                    ended = editor.commit(request.form.get("preview"), "rollback", app.extensions["dashboard_users"],
                                          set(SECTIONS.values()), request.form.get("lockout") == "yes")
                    return redirect(url_for("login") if ended else
                                    url_for("config_editor.backups", saved=0 if ended is None else 1), code=303)
                if request.form.get("action") != "preview":
                    abort(400, "Unsupported rollback action; reload the form")
                if request.form.get("version") != version:
                    abort(409, "Configuration changed; reload the form")
                name = request.form.get("backup", "")
                if name not in editor.backups():
                    abort(400, "Choose a retained backup")
                raw = read_regular(editor.backup_dir / name, private=True)[0]
                try:
                    candidate = tomllib.loads(raw.decode("utf-8"))
                except (ValueError, UnicodeError, RecursionError):
                    raise ConfigurationError("Backup cannot be decoded") from None
                current_config = None
                if document is not None:
                    try:
                        current_config = editor.validate(document)[0]
                    except ConfigurationError:
                        current_config = None
                current_invalid = document is None or current_config is None
                preview, lockout = editor.preview(
                    "rollback", candidate, version,
                    current_document=document, current_config=current_config,
                    origin=("full", None),
                )
                if editor.pending_review(preview, "rollback", ("full", None)) is None:
                    abort(400)
                if not current_invalid:
                    diff = "\n".join(difflib.unified_diff(_diff_lines(redacted(document)),
                                                         _diff_lines(redacted(candidate)),
                                                         fromfile="current", tofile="backup", lineterm=""))
                    if inventory_heading_change_hidden(document, candidate):
                        diff = (INVENTORY_HIDDEN_HEADING_NOTICE + "\n\n" + diff if diff
                                else INVENTORY_HIDDEN_HEADING_NOTICE)
                else:
                    diff = ""
            else:
                if document is None:
                    current_invalid = True
                else:
                    try:
                        editor.read()
                        current_invalid = False
                    except ConfigurationError:
                        current_invalid = True
            return render_template("config_backups.html", backups=editor.backups(), version=version,
                                   preview=preview, diff=diff, lockout=lockout,
                                   current_invalid=current_invalid,
                                   read_only=editor.read_only())
        except ConfigurationError as exc:
            return render_template("config_error.html", error=safe_error(exc, {}, editor.path),
                                   read_only=editor.read_only()), 400
        except HTTPException as exc:
            if exc.code not in {400, 409}:
                raise
            return render_template("config_error.html", error=exc.description,
                                   read_only=editor.read_only()), exc.code

    if find_spec(".dashboard_channel_wizard", __package__) is not None:
        from .dashboard_channel_wizard import register_channel_wizard
        register_channel_wizard(blueprint, editor)
    app.register_blueprint(blueprint)
    if _RELOADING.get() is None:
        app.wsgi_app = editor
