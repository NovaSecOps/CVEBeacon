"""Small TOML configuration model."""

from __future__ import annotations

import os
import math
import re
import stat
import tomllib
from dataclasses import dataclass, field, fields, is_dataclass, replace
from pathlib import Path
from typing import Any

from . import __version__
from .errors import ConfigurationError, CVEBeaconError
from .release_repository import valid_repository
from .watch.catalog import DEFAULT_LANGUAGE, canonical_language
from .watch.channels import ChannelConfig, parse_channels, validate_rule_channels
from .watch.reported import IDENTITY_MODES
from .watch.rules import Rule, parse_rules, validate_rule_sources

CANONICAL_FIELDS = ("asset_id", "vendor", "product", "version")
OPTIONAL_FIELDS = ("category", "system_id", "ecosystem", "purl", "cpe", "repository", "commit", "client")
WATCH_SOURCES = ("nvd", "euvd", "cisa_kev", "eu_kev", "epss", "cve_list")
INVENTORY_FORMATS = ("auto", "xlsx", "csv", "json", "yaml")
CREDENTIAL_TEXT = re.compile(r"[a-z][a-z0-9+.-]*://|\b[A-Za-z_][A-Za-z0-9_]*\s*=", re.I)
MAPPING_CREDENTIAL = re.compile(r"\S@\S|\bauthorization\s*:|\b(?:basic|bearer)\s+\S", re.I)
WATCH_INITIAL_MODES = ("baseline", "backfill", "full")
WATCH_SETTINGS = {
    "enabled",
    "database",
    "sources",
    "initial",
    "backfill_days",
    "overlap_minutes",
    "language",
    "rules",
    "channels",
    "reporting",
}


UPDATE_STATUS_DIR = "update-status"


def _resolve(base: Path, value: str | Path, setting: str = "configured path") -> Path:
    try:
        path = base / Path(value).expanduser()
        if "\0" in str(path):  # Windows does not refuse it here from Python 3.14 on.
            raise ValueError("null character")
        resolved = path.resolve()
    except (TypeError, ValueError, RuntimeError):
        raise ConfigurationError(f"{setting} must be a valid path") from None
    reserved = base / UPDATE_STATUS_DIR
    if (Path(os.path.abspath(path)).is_relative_to(reserved)
            or resolved.is_relative_to(reserved.resolve())):
        raise ConfigurationError("configured paths must not use update status storage")
    return resolved


def _validate_status_paths(config):
    def paths(value):
        if isinstance(value, Path):
            yield value
        elif is_dataclass(value):
            for member in fields(value):
                yield from paths(getattr(value, member.name))
        elif isinstance(value, (list, tuple)):
            for item in value:
                yield from paths(item)

    directories = {parent / UPDATE_STATUS_DIR
                   for parent in (config.config_path.parent, config.watch.database.parent)}
    reserved = directories | {path.resolve() for path in directories}
    if any(path.is_relative_to(directory) for path in paths(config) for directory in reserved):
        raise ConfigurationError("configured paths must not use update status storage")


def _validate_managed_inventory_path(config):
    """Reject a configured source that would collide with managed inventory storage."""
    inventory = config.inventory
    if inventory is None or inventory.path is None:
        return
    from .managed_inventory import is_managed_storage_name

    folder = config.inventory_directory
    try:
        managed = folder.resolve()
    except (OSError, RuntimeError):
        # A looping folder has no destination to collide with. Managed storage
        # reports its own failure when it is used.
        return
    if folder.is_symlink():
        try:
            folder.stat()
        except OSError:
            # A dangling or looping symlink has no managed storage behind it.
            return
    path = inventory.path.resolve()
    from .client_archive import path_inside_archive

    if path_inside_archive(path, folder):
        raise ConfigurationError(
            f"inventory.path {path} must not be inside the client archive "
            f"{folder / '.archive'}. Move the inventory file out of the archive "
            "or choose a different name."
        )
    if not is_managed_storage_name(path.name, ignore_case=True):
        return
    try:
        same_parent = os.path.samefile(path.parent, managed)
    except OSError:
        same_parent = str(path.parent).casefold() == str(managed).casefold()
    if same_parent:
        raise ConfigurationError(
            f"inventory.path {path} must not use a managed file name in the managed inventory folder {managed}. "
            "Move the inventory file out of the managed folder or choose a different name."
        )


@dataclass(frozen=True, slots=True)
class InventoryConfig:
    path: Path | None
    format: str = "auto"
    worksheet: str | None = None
    header_row: int = 1
    records_path: str | None = None
    delimiter: str = ","
    encoding: str = "utf-8-sig"
    columns: dict[str, str] = field(
        default_factory=lambda: {name: name for name in CANONICAL_FIELDS}
    )
    web_snapshots: bool = False
    managed_directory: Path | None = None
    managed_users_path: Path | None = None


@dataclass(frozen=True, slots=True)
class HttpConfig:
    connect_timeout: float = 10.0
    read_timeout: float = 30.0
    retries: int = 3
    backoff_seconds: float = 1.0
    user_agent: str = f"CVEBeacon/{__version__}"


@dataclass(frozen=True, slots=True)
class SourceConfig:
    osv_enabled: bool = True
    nvd_enabled: bool = True
    cve_enabled: bool = True
    euvd_enabled: bool = True
    cisa_kev_enabled: bool = True
    eu_kev_enabled: bool = True
    epss_enabled: bool = True
    vulncheck_enabled: bool = True
    vulncheck_api_key_env: str = "VULNCHECK_API_TOKEN"
    vulncheck_api_key_file: Path | None = None
    shodan_cvedb_enabled: bool = False
    shodan_internetdb_enabled: bool = False
    shodan_account_enabled: bool = False
    shodan_api_key_file: Path | None = None
    nvd_api_key_env: str = "NVD_API_KEY"
    nvd_api_key_file: Path | None = None
    minimum_request_interval: float = 6.0


@dataclass(frozen=True, slots=True)
class ProductMapping:
    vendor: str
    product: str
    cpe: str


@dataclass(frozen=True, slots=True)
class TeamsConfig:
    enabled: bool = False
    webhook_env: str = "CVEBEACON_TEAMS_WEBHOOK_URL"


@dataclass(frozen=True, slots=True)
class EmailConfig:
    enabled: bool = False
    tenant_id_env: str = "CVEBEACON_M365_TENANT_ID"
    client_id_env: str = "CVEBEACON_M365_CLIENT_ID"
    client_secret_env: str = "CVEBEACON_M365_CLIENT_SECRET"
    sender: str = ""
    recipients: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class DashboardConfig:
    password_hash_env: str = "CVEBEACON_DASHBOARD_PASSWORD_HASH"
    session_lifetime_seconds: int = 3600
    secure_cookie: bool = False
    session_idle_seconds: int = 900
    client_contacts: bool = False


@dataclass(frozen=True, slots=True)
class WatchConfig:
    enabled: bool = False
    database: Path = Path("cvebeacon-watch.db")
    sources: tuple[str, ...] = WATCH_SOURCES
    initial: str = "baseline"
    backfill_days: int = 7
    overlap_minutes: int = 15
    language: str = DEFAULT_LANGUAGE
    rules: tuple[Rule, ...] = ()
    channels: tuple[ChannelConfig, ...] = ()
    reporting_identity: str = "open"

    @property
    def users_database(self) -> Path:
        return self.database.parent / "cvebeacon-users.db"


@dataclass(frozen=True, slots=True)
class UpdateConfig:
    enabled: bool = False
    daily: bool = False
    repository: str = "NovaSecOps/CVEBeacon"
    allow_prereleases: bool = False


@dataclass(frozen=True, slots=True)
class BackupConfig:
    """Optional local backup policy; the default directory follows the data."""
    directory: Path | None = None
    retention_days: int = 7
    keep_min: int = 3
    compress: bool = True


WEB_SYNC_MODES = ("off", "review", "auto")


@dataclass(frozen=True, slots=True)
class WebConfig:
    inventory_sync: str = "off"
    removal_grace_days: int = 30
    inventory_auto_remove: bool = False


@dataclass(frozen=True, slots=True)
class AppConfig:
    config_path: Path
    inventory: InventoryConfig | None
    database_path: Path
    output_dir: Path
    http: HttpConfig = field(default_factory=HttpConfig)
    sources: SourceConfig = field(default_factory=SourceConfig)
    product_mappings: tuple[ProductMapping, ...] = ()
    teams: TeamsConfig = field(default_factory=TeamsConfig)
    email: EmailConfig = field(default_factory=EmailConfig)
    dashboard: DashboardConfig = field(default_factory=DashboardConfig)
    watch: WatchConfig = field(default_factory=WatchConfig)
    update: UpdateConfig = field(default_factory=UpdateConfig)
    backup: BackupConfig = field(default_factory=BackupConfig)
    managed_inventory: bool = True
    managed_inventory_explicit: bool = False
    web: WebConfig = field(default_factory=WebConfig)

    @property
    def inventory_directory(self) -> Path:
        return self.database_path.parent / "inventories"

    @property
    def has_managed_dashboard(self) -> bool:
        from .managed_inventory import has_managed_storage
        return self.managed_inventory and (
            self.managed_inventory_explicit or has_managed_storage(self.inventory_directory)
        )

    @property
    def can_serve(self) -> bool:
        from .client_archive import has_archived_client
        return (self.effective_inventory is not None or self.watch.enabled or self.has_managed_dashboard
                or (self.managed_inventory and has_archived_client(self.inventory_directory)))

    def inventory_for_management(self) -> InventoryConfig:
        return replace(
            self.inventory or InventoryConfig(path=None), managed_directory=self.inventory_directory,
            managed_users_path=self.watch.users_database,
        )

    @property
    def effective_inventory(self) -> InventoryConfig | None:
        if not self.managed_inventory:
            return self.inventory
        from .inventory_journal import recover
        from .managed_inventory import has_managed_inventory
        recover(self.inventory_directory, self.watch.users_database)
        if has_managed_inventory(self.inventory_directory):
            return self.inventory_for_management()
        return self.inventory

    def secret(self, env_name: str, *, required: bool = False) -> str | None:
        value = os.environ.get(env_name)
        if required and not value:
            raise ConfigurationError(f"required environment variable is not set: {env_name}")
        return value

    def _api_key(self, env_name: str, path: Path | None) -> str | None:
        value = self.secret(env_name)
        if value and value.strip():
            return value.strip()
        if path is None:
            return None
        try:
            return path.read_text(encoding="utf-8").strip() or None
        except (OSError, UnicodeError):
            return None

    def nvd_api_key(self) -> str | None:
        return self._api_key(self.sources.nvd_api_key_env, self.sources.nvd_api_key_file)

    def vulncheck_api_key(self) -> str | None:
        return self._api_key(
            self.sources.vulncheck_api_key_env, self.sources.vulncheck_api_key_file
        )

    def vulncheck_active(self) -> bool:
        """Whether the effective scan and display state has a usable token."""
        return bool(self.sources.vulncheck_enabled and self.vulncheck_api_key())

    def shodan_api_key(self) -> str | None:
        # A child process's environment can be visible in process listings.
        from .web_inventory import read_bytes
        path = self.sources.shodan_api_key_file
        if path is None:
            return None
        try:
            key = read_bytes(path, 16 * 1024).decode("utf-8").strip()
        except (CVEBeaconError, OSError, ValueError):
            return None
        return key if key and key.isprintable() else None

    def cvedb_active(self) -> bool:
        return bool(self.sources.shodan_cvedb_enabled)


def _table(data: dict[str, Any], key: str) -> dict[str, Any]:
    value = data.get(key, {})
    if not isinstance(value, dict):
        raise ConfigurationError(f"[{key}] must be a table")
    return value


def _positive_number(value: Any, name: str, *, minimum: float = 0) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ConfigurationError(f"{name} must be a number")
    try:
        number = float(value)
    except OverflowError as exc:
        raise ConfigurationError(f"{name} must be greater than {minimum}") from exc
    if not math.isfinite(number) or number <= minimum:
        raise ConfigurationError(f"{name} must be greater than {minimum}")
    return number


def _boolean(table: dict[str, Any], key: str, default: bool, name: str) -> bool:
    value = table.get(key, default)
    if not isinstance(value, bool):
        raise ConfigurationError(f"{name} must be true or false")
    return value


def _bounded_int(value: Any, name: str, minimum: int, maximum: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not minimum <= value <= maximum:
        raise ConfigurationError(f"{name} must be an integer from {minimum} to {maximum}")
    return value


def notification_recipients(value):
    """Validate legacy recipients without imposing watch-channel restrictions."""
    if not isinstance(value, list) or not all(isinstance(item, str) and item.strip() for item in value):
        raise ConfigurationError("notifications.email.recipients must be a list of strings")
    return tuple(item.strip() for item in value)


def state_database_path(base: Path, data: dict) -> Path:
    return _resolve(base, _table(data, "state").get("database", ".cvebeacon/state.db"), "state.database")


def load_config(
    path: str | Path, *, allow_state_only: bool = False
) -> AppConfig:
    config_path = Path(path).expanduser().resolve()
    try:
        text = config_path.read_bytes().decode("utf-8")
        if text.startswith("\ufeff"):
            raise UnicodeError("unexpected byte order mark")
        data = tomllib.loads(text)
    except FileNotFoundError as exc:
        raise ConfigurationError(f"configuration file not found: {config_path}") from exc
    except tomllib.TOMLDecodeError as exc:
        raise ConfigurationError(f"invalid TOML in {config_path}: {exc}") from exc
    except UnicodeError:
        raise ConfigurationError(f"Save {config_path} as UTF-8 without a byte order mark.") from None
    except RecursionError:
        raise ConfigurationError(f"invalid TOML in {config_path}: nesting is too deep") from None
    except OSError as exc:
        raise ConfigurationError(f"cannot read configuration {config_path}: {exc}") from exc

    base = config_path.parent
    state_database = state_database_path(base, data)
    web = _table(data, "web")
    if set(web) - {"inventory_sync", "removal_grace_days", "inventory_auto_remove"}:
        raise ConfigurationError("unknown web setting")
    sync_mode = web.get("inventory_sync", "off")
    if sync_mode not in WEB_SYNC_MODES:
        raise ConfigurationError("web.inventory_sync must be off, review, or auto")
    watch_data = _table(data, "watch")
    unknown_watch = sorted(set(watch_data) - WATCH_SETTINGS)
    if unknown_watch:
        raise ConfigurationError("unknown watch setting: " + ", ".join(unknown_watch))
    watch_enabled = _boolean(watch_data, "enabled", False, "watch.enabled")
    raw_watch_sources = watch_data.get("sources", list(WATCH_SOURCES))
    if not isinstance(raw_watch_sources, list) or not all(
        isinstance(value, str) and value.strip() for value in raw_watch_sources
    ):
        raise ConfigurationError("watch.sources must be a list of source names")
    watch_sources = tuple(dict.fromkeys(value.strip().casefold() for value in raw_watch_sources))
    unknown_sources = sorted(set(watch_sources) - set(WATCH_SOURCES))
    if unknown_sources:
        raise ConfigurationError("unknown watch source: " + ", ".join(unknown_sources))
    if "nvd" not in watch_sources:
        raise ConfigurationError("watch.sources must include nvd")
    watch_initial = str(watch_data.get("initial", "baseline")).strip().casefold()
    if watch_initial not in WATCH_INITIAL_MODES:
        raise ConfigurationError("watch.initial must be baseline, backfill, or full")
    watch_language = canonical_language(
        watch_data.get("language", DEFAULT_LANGUAGE), label="watch.language"
    )
    raw_watch_database = watch_data.get("database")
    if raw_watch_database is None:
        watch_database = (state_database.parent / "cvebeacon-watch.db").resolve()
    elif not isinstance(raw_watch_database, str) or not raw_watch_database.strip():
        raise ConfigurationError("watch.database must be a nonempty path")
    else:
        watch_database = _resolve(base, raw_watch_database.strip())
    watch_rules = parse_rules(watch_data.get("rules"))
    validate_rule_sources(watch_rules, watch_sources)
    watch_channels = parse_channels(watch_data.get("channels"), base=base)
    validate_rule_channels(watch_rules, watch_channels)
    reporting_data = watch_data.get("reporting", {})
    if not isinstance(reporting_data, dict):
        raise ConfigurationError("watch.reporting must be a table")
    unknown_reporting = sorted(set(reporting_data) - {"identity"})
    if unknown_reporting:
        raise ConfigurationError(
            "unknown watch.reporting setting: " + ", ".join(unknown_reporting)
        )
    reporting_identity = str(reporting_data.get("identity", "open")).strip().casefold()
    if reporting_identity not in IDENTITY_MODES:
        raise ConfigurationError(
            "watch.reporting.identity must be open, registered, or authenticated"
        )

    inv = _table(data, "inventory")
    inventory_config: InventoryConfig | None = None
    web_snapshots = inv.get("web_snapshots", False)
    if type(web_snapshots) is not bool:
        raise ConfigurationError("inventory.web_snapshots must be a boolean")
    managed = inv.get("managed", True)
    if type(managed) is not bool:
        raise ConfigurationError("inventory.managed must be a boolean")
    if inv.get("path") or web_snapshots:
        columns = inv.get("columns", {name: name for name in CANONICAL_FIELDS})
        if not isinstance(columns, dict):
            raise ConfigurationError("inventory.columns must be a table")
        missing = [name for name in columns if name in CANONICAL_FIELDS + OPTIONAL_FIELDS and not columns.get(name)]
        if not columns.get("asset_id"):
            missing.append("asset_id")
        if missing:
            raise ConfigurationError(
                "inventory.columns is missing mappings for: " + ", ".join(missing)
            )
        header_row = inv.get("header_row", 1)
        if not isinstance(header_row, int) or isinstance(header_row, bool) or header_row < 1:
            raise ConfigurationError("inventory.header_row must be an integer of at least 1")
        delimiter = inv.get("delimiter", ",")
        if not isinstance(delimiter, str) or len(delimiter) != 1:
            raise ConfigurationError("inventory.delimiter must be one character")
        inventory_format = str(inv.get("format", "auto")).casefold().lstrip(".")
        if inventory_format == "yml":
            inventory_format = "yaml"
        if inventory_format not in INVENTORY_FORMATS:
            raise ConfigurationError("inventory.format must be auto, xlsx, csv, json, or yaml")
        inventory_config = InventoryConfig(
            path=_resolve(base, inv["path"], "inventory.path") if inv.get("path") else None,
            web_snapshots=web_snapshots,
            format=inventory_format,
            worksheet=inv.get("worksheet"),
            header_row=header_row,
            records_path=inv.get("records_path"),
            delimiter=delimiter,
            encoding=str(inv.get("encoding", "utf-8-sig")),
            columns={name: str(value) for name, value in columns.items() if name in CANONICAL_FIELDS + OPTIONAL_FIELDS},
        )
    elif not watch_enabled and not allow_state_only:
        from .managed_inventory import has_managed_storage
        if not managed or not (inv.get("managed") is True or has_managed_storage(state_database.parent / "inventories")):
            raise ConfigurationError("inventory.path is required")

    output = _table(data, "output")
    http_data = _table(data, "http")
    source_data = _table(data, "sources")
    dashboard_data = _table(data, "dashboard")
    update_data = _table(data, "update")
    if set(update_data) - {"enabled", "daily", "repository", "allow_prereleases"}:
        raise ConfigurationError("unknown update setting; privileged policy belongs in the administrator-owned update policy")
    backup_data = _table(data, "backup")
    if set(backup_data) - {"directory", "retention_days", "keep_min", "compress"}:
        raise ConfigurationError("unknown backup setting: " + ", ".join(sorted(set(backup_data) - {"directory", "retention_days", "keep_min", "compress"})))
    raw_backup_directory = backup_data.get("directory")
    backup_directory: Path | None = None
    if raw_backup_directory is not None:
        if not isinstance(raw_backup_directory, str) or not raw_backup_directory.strip():
            raise ConfigurationError("backup.directory must be a nonempty path")
        backup_directory = _resolve(base, raw_backup_directory.strip())
    backup_retention = _bounded_int(backup_data.get("retention_days", 7), "backup.retention_days", 1, 3650)
    backup_keep_min = _bounded_int(backup_data.get("keep_min", 3), "backup.keep_min", 0, 1000)
    backup_compress = _boolean(backup_data, "compress", True, "backup.compress")
    repository = update_data.get("repository", "NovaSecOps/CVEBeacon")
    if not valid_repository(repository):
        raise ConfigurationError("update.repository must be an owner/repository name")
    if set(dashboard_data) - {"password_hash_env", "session_lifetime_seconds", "secure_cookie",
                              "session_idle_seconds", "client_contacts"}:
        raise ConfigurationError("unknown dashboard setting; supply the password hash only through its environment variable")
    hash_env = dashboard_data.get("password_hash_env", "CVEBEACON_DASHBOARD_PASSWORD_HASH")
    if not isinstance(hash_env, str) or not hash_env.strip():
        raise ConfigurationError("dashboard.password_hash_env must be a nonempty environment variable name")
    lifetime = dashboard_data.get("session_lifetime_seconds", 3600)
    if isinstance(lifetime, bool) or not isinstance(lifetime, int) or not 60 <= lifetime <= 86400:
        raise ConfigurationError("dashboard.session_lifetime_seconds must be an integer from 60 to 86400")
    idle = dashboard_data.get("session_idle_seconds", 900)
    if isinstance(idle, bool) or not isinstance(idle, int) or not 60 <= idle <= 86400:
        raise ConfigurationError("dashboard.session_idle_seconds must be an integer from 60 to 86400")
    notification_data = _table(data, "notifications")
    teams_data = notification_data.get("teams", {})
    email_data = notification_data.get("email", {})
    if not isinstance(teams_data, dict) or not isinstance(email_data, dict):
        raise ConfigurationError("notification channel settings must be tables")
    teams_enabled = _boolean(
        teams_data, "enabled", False, "notifications.teams.enabled")
    email_enabled = _boolean(
        email_data, "enabled", False, "notifications.email.enabled")

    retries = http_data.get("retries", 3)
    if not isinstance(retries, int) or isinstance(retries, bool) or not 0 <= retries <= 10:
        raise ConfigurationError("http.retries must be an integer from 0 to 10")
    user_agent = str(http_data.get("user_agent", HttpConfig().user_agent)).strip()
    if not user_agent:
        raise ConfigurationError("http.user_agent cannot be blank")
    nvd_api_key_env = source_data.get("nvd_api_key_env", "NVD_API_KEY")
    if not isinstance(nvd_api_key_env, str) or not nvd_api_key_env.strip():
        raise ConfigurationError("sources.nvd_api_key_env cannot be blank")

    def secret_file(key: str) -> Path | None:
        raw = source_data.get(key)
        if raw is None:
            return None
        if not isinstance(raw, str) or not raw.strip():
            raise ConfigurationError(f"sources.{key} must be a nonempty path")
        path = _resolve(base, raw.strip())
        try:
            details = path.stat()
        except OSError as exc:
            raise ConfigurationError(f"sources.{key} cannot be read") from exc
        if not path.is_file():
            raise ConfigurationError(f"sources.{key} must be a file")
        if details.st_size > 16 * 1024:
            raise ConfigurationError(f"sources.{key} must be at most 16384 bytes")
        if os.name == "posix" and stat.S_IMODE(details.st_mode) & 0o077:
            raise ConfigurationError(
                f"sources.{key} must not be group or other accessible"
            )
        return path

    nvd_api_key_file = secret_file("nvd_api_key_file")
    vulncheck_api_key_env = source_data.get(
        "vulncheck_api_key_env", "VULNCHECK_API_TOKEN"
    )
    if not isinstance(vulncheck_api_key_env, str) or not vulncheck_api_key_env.strip():
        raise ConfigurationError("sources.vulncheck_api_key_env cannot be blank")
    vulncheck_api_key_file = secret_file("vulncheck_api_key_file")
    raw_recipients = notification_recipients(email_data.get("recipients", []))
    sender = str(email_data.get("sender", "")).strip()
    if email_enabled and (not sender or not raw_recipients):
        raise ConfigurationError("enabled email notifications require sender and at least one recipient")
    env_values = {
        "notifications.teams.webhook_env": teams_data.get("webhook_env", "CVEBEACON_TEAMS_WEBHOOK_URL"),
        "notifications.email.tenant_id_env": email_data.get("tenant_id_env", "CVEBEACON_M365_TENANT_ID"),
        "notifications.email.client_id_env": email_data.get("client_id_env", "CVEBEACON_M365_CLIENT_ID"),
        "notifications.email.client_secret_env": email_data.get("client_secret_env", "CVEBEACON_M365_CLIENT_SECRET"),
    }
    if any(not isinstance(value, str) or not value.strip() for value in env_values.values()):
        raise ConfigurationError("notification credential environment-variable names cannot be blank")

    mappings: list[ProductMapping] = []
    mapping_keys: set[tuple[str, str]] = set()
    raw_mappings = data.get("product_mappings", [])
    if not isinstance(raw_mappings, list):
        raise ConfigurationError("product_mappings must be an array of tables")
    for index, item in enumerate(raw_mappings, start=1):
        if not isinstance(item, dict) or not all(
            isinstance(item.get(k), str) and item[k] for k in ("vendor", "product", "cpe")
        ):
            raise ConfigurationError(
                f"product_mappings entry {index} requires vendor, product, and cpe"
            )
        vendor, product, cpe = item["vendor"].strip(), item["product"].strip(), item["cpe"].strip()
        key = (vendor.casefold(), product.casefold())
        if key in mapping_keys:
            raise ConfigurationError(f"duplicate product_mappings entry for {vendor} / {product}")
        if not cpe.startswith("cpe:2.3:"):
            raise ConfigurationError(f"product_mappings entry {index} must use a CPE 2.3 name")
        mapping_keys.add(key)
        mappings.append(ProductMapping(vendor, product, cpe))

    config = AppConfig(
        config_path=config_path,
        inventory=inventory_config,
        managed_inventory=managed,
        managed_inventory_explicit=inv.get("managed") is True,
        database_path=state_database,
        output_dir=_resolve(base, output.get("directory", "reports"), "output.directory"),
        web=WebConfig(sync_mode, _bounded_int(web.get("removal_grace_days", 30),
                                              "web.removal_grace_days", 0, 365),
                      _boolean(web, "inventory_auto_remove", False,
                               "web.inventory_auto_remove")),
        http=HttpConfig(
            connect_timeout=_positive_number(
                http_data.get("connect_timeout", 10), "http.connect_timeout"
            ),
            read_timeout=_positive_number(
                http_data.get("read_timeout", 30), "http.read_timeout"
            ),
            retries=retries,
            backoff_seconds=_positive_number(
                http_data.get("backoff_seconds", 1), "http.backoff_seconds"
            ),
            user_agent=user_agent,
        ),
        sources=SourceConfig(
            osv_enabled=_boolean(source_data, "osv_enabled", True,
                                 "sources.osv_enabled"),
            nvd_enabled=_boolean(source_data, "nvd_enabled", True,
                                 "sources.nvd_enabled"),
            cve_enabled=_boolean(source_data, "cve_enabled", True,
                                 "sources.cve_enabled"),
            euvd_enabled=_boolean(source_data, "euvd_enabled", True,
                                  "sources.euvd_enabled"),
            cisa_kev_enabled=_boolean(source_data, "cisa_kev_enabled", True,
                                      "sources.cisa_kev_enabled"),
            eu_kev_enabled=_boolean(source_data, "eu_kev_enabled", True,
                                    "sources.eu_kev_enabled"),
            epss_enabled=_boolean(source_data, "epss_enabled", True,
                                  "sources.epss_enabled"),
            vulncheck_enabled=_boolean(source_data, "vulncheck_enabled", True,
                                       "sources.vulncheck_enabled"),
            vulncheck_api_key_env=vulncheck_api_key_env.strip(),
            vulncheck_api_key_file=vulncheck_api_key_file,
            shodan_cvedb_enabled=_boolean(
                source_data, "shodan_cvedb_enabled", False,
                "sources.shodan_cvedb_enabled"),
            shodan_internetdb_enabled=_boolean(
                source_data, "shodan_internetdb_enabled", False,
                "sources.shodan_internetdb_enabled"),
            shodan_account_enabled=_boolean(
                source_data, "shodan_account_enabled", False, "sources.shodan_account_enabled"),
            shodan_api_key_file=secret_file("shodan_api_key_file"),
            nvd_api_key_env=nvd_api_key_env.strip(),
            nvd_api_key_file=nvd_api_key_file,
            minimum_request_interval=_positive_number(
                source_data.get("minimum_request_interval", 6),
                "sources.minimum_request_interval",
            ),
        ),
        product_mappings=tuple(mappings),
        dashboard=DashboardConfig(
            hash_env.strip(), lifetime,
            _boolean(dashboard_data, "secure_cookie", False,
                     "dashboard.secure_cookie"), idle,
            _boolean(dashboard_data, "client_contacts", False, "dashboard.client_contacts")),
        update=UpdateConfig(
            _boolean(update_data, "enabled", False, "update.enabled"),
            _boolean(update_data, "daily", False, "update.daily"), repository,
            _boolean(update_data, "allow_prereleases", False,
                     "update.allow_prereleases")),
        backup=BackupConfig(backup_directory, backup_retention, backup_keep_min, backup_compress),
        teams=TeamsConfig(
            enabled=teams_enabled,
            webhook_env=str(
                teams_data.get("webhook_env", "CVEBEACON_TEAMS_WEBHOOK_URL")
            ),
        ),
        email=EmailConfig(
            enabled=email_enabled,
            tenant_id_env=str(
                email_data.get("tenant_id_env", "CVEBEACON_M365_TENANT_ID")
            ),
            client_id_env=str(
                email_data.get("client_id_env", "CVEBEACON_M365_CLIENT_ID")
            ),
            client_secret_env=str(
                email_data.get("client_secret_env", "CVEBEACON_M365_CLIENT_SECRET")
            ),
            sender=sender,
            recipients=raw_recipients,
        ),
        watch=WatchConfig(
            enabled=watch_enabled,
            database=watch_database,
            sources=watch_sources,
            initial=watch_initial,
            backfill_days=_bounded_int(
                watch_data.get("backfill_days", 7), "watch.backfill_days", 1, 120
            ),
            overlap_minutes=_bounded_int(
                watch_data.get("overlap_minutes", 15), "watch.overlap_minutes", 0, 1440
            ),
            language=watch_language,
            rules=watch_rules,
            channels=watch_channels,
            reporting_identity=reporting_identity,
        ),
    )
    _validate_status_paths(config)
    _validate_managed_inventory_path(config)
    return config
