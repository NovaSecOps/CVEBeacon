"""Presentation metadata checked against the configuration validators."""

from dataclasses import dataclass
from pathlib import Path

from .config import WATCH_INITIAL_MODES, WATCH_SOURCES, INVENTORY_FORMATS, WEB_SYNC_MODES
from .watch.catalog import SUPPORTED_LANGUAGES
from .watch.channels import (CHANNEL_TYPES, COMMON_KEYS, GROUPING_MODES, JIRA_AUTH, MESSAGE_FORMATS,
                             SMTP_SECURITY, SMTP_DEFAULT_PORTS, TEAMS_BOT_FORMATS, TYPE_KEYS)
from .watch.records import CVSS_PROVIDERS
from .watch.reported import IDENTITY_MODES
from .watch.rules import EVENT_KINDS, OLD_CVES_MODES


@dataclass(frozen=True)
class FieldMetadata:
    kind: str
    default: object = None
    choices: tuple = ()
    required: bool = False
    help: str = ""
    example: object = "example"
    minimum: float | None = None
    maximum: float | None = None
    step: str = "1"
    item_choices: tuple = ()
    requirement: str = ""
    minimum_exclusive: bool = False


ENUMS = {
    "watch.initial": WATCH_INITIAL_MODES,
    "watch.language": SUPPORTED_LANGUAGES,
    "watch.reporting.identity": IDENTITY_MODES,
    "inventory.format": INVENTORY_FORMATS,
    "web.inventory_sync": WEB_SYNC_MODES,
    "watch.rules.old_cves": OLD_CVES_MODES,
    "channel.type": CHANNEL_TYPES,
    "channel.grouping": GROUPING_MODES,
    "channel.format": MESSAGE_FORMATS,
    "channel.security": SMTP_SECURITY,
    "channel.auth": JIRA_AUTH,
    "channel.language": SUPPORTED_LANGUAGES,
}
LIST_ENUMS = {"watch.sources": WATCH_SOURCES, "watch.rules.events": EVENT_KINDS,
              "watch.rules.cvss_providers": CVSS_PROVIDERS}
# None means there is no upper bound in the loader.
BOUNDS = {
    "http.connect_timeout": (0, None, "any"),
    "http.read_timeout": (0, None, "any"),
    "http.backoff_seconds": (0, None, "any"),
    "http.retries": (0, 10, "1"),
    "sources.minimum_request_interval": (0, None, "any"),
    "inventory.header_row": (1, None, "1"),
    "web.removal_grace_days": (0, 365, "1"),
    "watch.backfill_days": (1, 120, "1"),
    "watch.overlap_minutes": (0, 1440, "1"),
    "dashboard.session_lifetime_seconds": (60, 86400, "1"),
    "dashboard.session_idle_seconds": (60, 86400, "1"),
    "backup.retention_days": (1, 3650, "1"),
    "backup.keep_min": (0, 1000, "1"),
    "channel.port": (1, 65535, "1"),
    "channel.max_items": (1, 100, "1"),
    "channel.timeout_seconds": (1, 300, "any"),
    "channel.min_interval_seconds": (0, 3600, "any"),
}
CHANNEL_DEFAULTS = {"allow_insecure": False, "security": "starttls", "port": SMTP_DEFAULT_PORTS["starttls"],
                    "cc": (), "bcc": (), "labels": (), "issue_type": "Task", "comment_updates": False,
                    "server": "https://ntfy.sh"}
CHANNEL_REQUIRED = {
    "smtp": {"host", "from", "to"},
    "graph": {"tenant_id", "client_id", "sender", "to"},
    "teams_bot": {"tenant_id", "app_id", "client_secret_file"},
    "telegram": {"chat_id"}, "matrix": {"homeserver", "room_id"},
    "ntfy": {"topic"}, "gotify": {"server"},
    "jira": {"site", "project", "auth"},
}
HELP = {
    "initial": "First-run handling: baseline records existing CVEs silently; backfill covers recent days; full covers all stored CVEs.",
    "old_cves": "Handle older CVEs as a digest, individual alerts, or ignore them.",
    "format": "Choose the input or message format.",
    "security": "SMTP transport security. Unencrypted SMTP also requires allow_insecure.",
    "grouping": "Group notifications per run or per event.",
    "priority": "Notification priority; higher numbers are more urgent.",
    "condition": "Describe the conditions this rule should match.",
    "identity": "Who may record reporting: open, registered users, or authenticated users.",
    "enabled": "Enable this section or row.",
    "shodan_cvedb_enabled": "Sends product CPE identifiers and CVE IDs to cvedb.shodan.io. No client names, hostnames or IP addresses.",
    "vulncheck_enabled": "VulnCheck KEV needs an API token. Without a token this source stays off and the scan continues.",
    "allow_insecure": "Allow unencrypted transport only on a trusted connection.",
    "notify_reported": "Include CVEs already marked as reported.",
    "language": "Language used for delivered messages.",
    "sources": "Select watch catalogs. NVD is required. This list does not change the separate scan-source toggles.",
    "channels": "List of existing channel names.",
    "events": "List of event triggers.",
    "cvss_providers": "List of accepted score providers.",
    "columns": "Match each canonical inventory field to a heading in the input file.",
    "managed": "Include current client inventories saved from the dashboard.",
    "inventory_sync": "Default for Web assets clients. Off tracks missing products, review proposes other changes, and auto adds and updates automatically.",
    "inventory_auto_remove": "Allow automatic removal in Auto mode. Disabled by default, so products that go missing stay in the inventory.",
    "removal_grace_days": "Days to wait after two complete misses when automatic removal is enabled. Use zero for immediate removal.",
    "shodan_internetdb_enabled": "Send allowlisted public web host addresses to internetdb.shodan.io for clients that opt in. Off by default.",
    "to": "Comma-separated email addresses or a list. Spaces and duplicate addresses are removed.",
    "cc": "Optional copy recipients, separated by commas or entered as a list.",
    "bcc": "Optional hidden-copy recipients, separated by commas or entered as a list.",
    "recipients": "Comma-separated email addresses or a list.",
    "session_lifetime_seconds": "Absolute session lifetime in seconds.",
    "session_idle_seconds": "End sessions after this many seconds without a request.",
    "secure_cookie": "Send session cookies only over HTTPS.",
    "client_contacts": "Show who is contacting each client about a CVE and who has already contacted them. Requires named accounts.",
    "port": "SMTP port. The default follows security: starttls 587, tls 465, none 25.",
    "database": "Database location. Only administrators may change filesystem paths.",
    "directory": "Report output directory. Only administrators may change filesystem paths.",
    "path": "For dashboard uploads only, leave this blank and keep “Include client lists saved in the dashboard” checked. If you enter a file, it must be readable before you can save uploads.",
}
EXAMPLES = {"path": "inventory.csv", "condition": {"kev": "cisa"}, "channels": ["email"],
            "site": "https://jira.example.org/jira", "link_site": "https://jira.example.org",
            "project": "OPS", "labels": ["triage"],
            "events": ["match"], "cvss_providers": ["nvd"], "sources": ["nvd"],
            "columns": {"asset_id": "asset_id"}, "host": "smtp.example.com",
            "from": "alerts@example.com", "sender": "alerts@example.com",
            "to": "alerts@example.com, security@example.com", "cc": "copy@example.com",
            "bcc": "copy@example.com", "recipients": "alerts@example.com",
            "name": "example", "cpe": "cpe:2.3:a:example:widget:*:*:*:*:*:*:*:*"}

# Plain-language labels for every field identity in dashboard_config.FIELD_METADATA.
# The raw setting key stays visible separately where these labels are rendered.
_BASE_FIELD_LABELS = {
    "watch.enabled": "Watch for new flaws",
    "watch.database": "Watch data file",
    "watch.sources": "Watch catalogs",
    "watch.initial": "First run",
    "watch.backfill_days": "Days to look back on the first run",
    "watch.overlap_minutes": "Overlap between checks (minutes)",
    "watch.language": "Message language",
    "sources.osv_enabled": "OSV",
    "sources.nvd_enabled": "NVD",
    "sources.cve_enabled": "CVE list",
    "sources.euvd_enabled": "EU vulnerability database",
    "sources.cisa_kev_enabled": "CISA known-exploited list",
    "sources.eu_kev_enabled": "EU known-exploited list",
    "sources.epss_enabled": "EPSS exploit scores",
    "sources.vulncheck_enabled": "VulnCheck known-exploited list",
    "sources.vulncheck_api_key_env": "VulnCheck API token (environment variable)",
    "sources.vulncheck_api_key_file": "VulnCheck API token (file)",
    "sources.shodan_cvedb_enabled": "Shodan CVE database (CVEDB)",
    "sources.shodan_internetdb_enabled": "Shodan host exposure lookups",
    "sources.shodan_account_enabled": "Allow manual lookups with your Shodan account",
    "sources.shodan_api_key_file": "Shodan API key (file)",
    "sources.nvd_api_key_env": "NVD API key (environment variable)",
    "sources.nvd_api_key_file": "NVD API key (file)",
    "sources.minimum_request_interval": "Minimum time between requests (seconds)",
    "watch.reporting.identity": "Who may mark a CVE as reported",
    "inventory.path": "Inventory file",
    "inventory.format": "Inventory file format",
    "inventory.worksheet": "Worksheet name",
    "inventory.header_row": "Header row",
    "inventory.records_path": "Records path",
    "inventory.delimiter": "Column separator",
    "inventory.encoding": "Text encoding",
    "inventory.columns": "Inventory column mappings",
    "inventory.web_snapshots": "Include saved web snapshots in scans",
    "inventory.managed": "Include client lists saved in the dashboard",
    "web.inventory_sync": "Web inventory sync default",
    "web.inventory_auto_remove": "Automatically remove missing web products in Auto mode",
    "web.removal_grace_days": "Web inventory removal grace days",
    "dashboard.password_hash_env": "Password hash (environment variable)",
    "dashboard.session_lifetime_seconds": "Maximum sign-in age (seconds)",
    "dashboard.secure_cookie": "Secure sign-in cookie only",
    "dashboard.session_idle_seconds": "Sign out after idle time (seconds)",
    "dashboard.client_contacts": "Client contacts on Findings",
    "http.connect_timeout": "Connection timeout (seconds)",
    "http.read_timeout": "Read timeout (seconds)",
    "http.retries": "Retries",
    "http.backoff_seconds": "Wait between retries (seconds)",
    "http.user_agent": "User agent",
    "state.database": "State database file",
    "output.directory": "Reports folder",
    "backup.directory": "Backup folder",
    "backup.retention_days": "Keep backups for (days)",
    "backup.keep_min": "Always keep newest backups",
    "backup.compress": "Compress dashboard downloads",
    "notifications.teams.enabled": "Teams scan reports",
    "notifications.teams.webhook_env": "Teams webhook (environment variable)",
    "notifications.email.enabled": "Email scan reports",
    "notifications.email.tenant_id_env": "Microsoft 365 tenant ID (environment variable)",
    "notifications.email.client_id_env": "Microsoft 365 application ID (environment variable)",
    "notifications.email.client_secret_env": "Microsoft 365 application secret (environment variable)",
    "notifications.email.sender": "Send scan reports from",
    "notifications.email.recipients": "Send scan reports to",
    "watch.rules.name": "Rule name",
    "watch.rules.condition": "Alert condition",
    "watch.rules.channels": "Send alerts to",
    "watch.rules.events": "Alert types",
    "watch.rules.cvss_providers": "Score providers",
    "watch.rules.enabled": "Rule enabled",
    "watch.rules.old_cves": "Older CVEs",
    "product_mappings.vendor": "Vendor name",
    "product_mappings.product": "Product name",
    "product_mappings.cpe": "CPE name",
}
_CHANNEL_KEY_LABELS = {
    "type": "Channel type",
    "name": "Name",
    "enabled": "Enabled",
    "grouping": "Group messages",
    "max_items": "Maximum items per message",
    "min_interval_seconds": "Minimum seconds between messages",
    "timeout_seconds": "Request timeout (seconds)",
    "allow_insecure": "Allow an unencrypted connection",
    "notify_reported": "Include CVEs already marked as reported",
    "language": "Message language",
}
_CHANNEL_TYPE_LABELS = {
    "jira": {
        "site": "Jira site address", "link_site": "Site address for ticket links",
        "project": "Project key", "issue_type": "Issue type name", "auth": "Sign-in method",
        "username": "Email address or user name", "labels": "Extra labels",
        "comment_updates": "Add a comment when a CVE changes",
        "token_env": "Token or password (environment variable)",
        "token_file": "Token or password (file)",
    },
    "smtp": {
        "host": "Mail server address",
        "port": "Mail server port",
        "security": "Connection security",
        "username": "Mail account username",
        "password_env": "Mail password (environment variable)",
        "password_file": "Mail password (file)",
        "from": "Send from",
        "to": "Send to",
        "cc": "Copy to",
        "bcc": "Hidden copy to",
        "format": "Message format",
    },
    "graph": {
        "tenant_id": "Directory (tenant) ID",
        "client_id": "Application (client) ID",
        "client_secret_env": "Application secret (environment variable)",
        "client_secret_file": "Application secret (file)",
        "sender": "Send from",
        "to": "Send to",
        "cc": "Copy to",
        "bcc": "Hidden copy to",
        "format": "Message format",
    },
    "teams": {
        "webhook_url_env": "Teams webhook address (environment variable)",
        "webhook_url_file": "Teams webhook address (file)",
    },
    "teams_bot": {
        "tenant_id": "Directory (tenant) ID",
        "app_id": "Application (client) ID",
        "client_secret_file": "Application secret (file)",
        "recipients": "Recipients",
        "conversation_references": "Conversation references",
        "service_url": "Teams service address",
        "format": "Message format",
    },
    "slack": {
        "webhook_url_env": "Webhook address (environment variable)",
        "webhook_url_file": "Webhook address (file)",
    },
    "discord": {
        "webhook_url_env": "Webhook address (environment variable)",
        "webhook_url_file": "Webhook address (file)",
    },
    "telegram": {
        "bot_token_env": "Bot token (environment variable)",
        "bot_token_file": "Bot token (file)",
        "chat_id": "Chat ID",
    },
    "matrix": {
        "homeserver": "Server address",
        "room_id": "Room ID",
        "access_token_env": "Access token (environment variable)",
        "access_token_file": "Access token (file)",
    },
    "ntfy": {
        "server": "Server address",
        "topic": "Topic",
        "token_env": "Access token (environment variable)",
        "token_file": "Access token (file)",
        "priority": "Priority",
    },
    "gotify": {
        "server": "Server address",
        "app_token_env": "Application token (environment variable)",
        "app_token_file": "Application token (file)",
        "priority": "Priority",
    },
    "webhook": {
        "url": "Webhook address",
        "url_env": "Webhook address (environment variable)",
        "url_file": "Webhook address (file)",
        "header_name": "Extra header name",
        "header_value_env": "Extra header value (environment variable)",
        "header_value_file": "Extra header value (file)",
    },
}
FIELD_LABELS = {
    **_BASE_FIELD_LABELS,
    **{
        f"watch.channels.{kind}.{key}": _CHANNEL_TYPE_LABELS.get(kind, {}).get(
            key, _CHANNEL_KEY_LABELS.get(key, key.replace("_", " ").capitalize()))
        for kind in CHANNEL_TYPES
        for key in COMMON_KEYS | TYPE_KEYS[kind] | {"name"}
    },
}


def metadata(path, key, default, kind, *, channel_type=None):
    identity = f"{'channel' if channel_type else path}.{key}"
    choices = ENUMS.get(identity, ())
    required = (path == "watch.rules" and key in {"name", "condition", "channels"}
                or path == "product_mappings"
                or channel_type is not None and key in {"name", "type", *CHANNEL_REQUIRED.get(channel_type, ())})
    requirement = ""
    if path == "inventory" and key == "path":
        requirement = "required when there is no other inventory source or watch mode"
    if path == "notifications.email" and key in {"sender", "recipients"}:
        requirement = "required when email notifications are enabled"
    if channel_type and key.endswith(("_env", "_file")):
        if channel_type in {"graph", "teams", "slack", "discord", "telegram", "matrix", "gotify", "jira"} or channel_type == "webhook" and key.startswith("url_"):
            requirement = "one of the paired environment or file references is required"
    if channel_type:
        default = CHANNEL_DEFAULTS.get(key, default)
        if key == "server" and channel_type != "ntfy":
            default = None
        if key == "priority":
            choices = tuple(range(1, 6)) if channel_type == "ntfy" else tuple(range(-2, 11))
            default = 3 if channel_type == "ntfy" else 5
        if channel_type == "teams_bot" and key == "format":
            choices = TEAMS_BOT_FORMATS
            default = "adaptive_card"
        elif channel_type == "teams_bot" and key in {"recipients", "conversation_references"}:
            default = ()
        elif channel_type == "teams_bot" and key == "service_url":
            default = "https://smba.trafficmanager.net/teams/"
    if isinstance(default, Path):
        default = str(default)
    if isinstance(default, tuple):
        default = list(default)
    minimum, maximum, step = BOUNDS.get(identity, (None, None, "1"))
    if channel_type == "telegram" and key == "min_interval_seconds":
        minimum = 3
    if key in {"to", "cc", "bcc", "recipients"}:
        kind = "addresses"
    if channel_type == "teams_bot" and key == "recipients":
        # Bot recipients are object IDs or UPNs, not only email addresses.
        kind = "toml"
    if choices:
        kind = "enum"
    help_text = HELP.get(key, "")
    if channel_type == "jira":
        help_text = {
            "auth": "Use cloud for Cloud, bearer for a personal access token or basic for a Server password.",
            "site": "Enter the HTTPS address, including any site path. Scoped Cloud tokens use the API address.",
            "link_site": "For scoped Cloud tokens, enter the HTTPS address where you open tickets.",
            "username": "Use your Cloud email or Server user name. Leave blank for a personal access token.",
            "notify_reported": "Leave off. Jira skips report notices.",
            "allow_insecure": "Leave off. Jira requires HTTPS.",
            "grouping": "Jira always uses one ticket per CVE.",
            "max_items": "Jira processes each CVE separately, including the first digest.",
            "labels": "Enter a list of labels without spaces. CVEBeacon adds the CVE label.",
            "comment_updates": "Post later changes on the ticket. This requires Add Comments permission.",
        }.get(key, help_text)
    if path == "dashboard" and key.endswith("_env"):
        help_text = "Environment variable name, never its secret contents. Dashboard changes require an administrator."
    elif path == "backup" and key == "directory":
        help_text = "Backup directory. Defaults to the backups directory beside the state database. Only administrators may change filesystem paths."
    elif path == "backup" and key == "compress":
        help_text = "Compress dashboard downloads. Stored backups stay as plain files."
    elif path == "backup" and key == "retention_days":
        help_text = "Delete backups older than this many days, keeping the retained minimum."
    elif path == "backup" and key == "keep_min":
        help_text = "Never delete the newest this many backups, even when they are past retention."
    elif key.endswith("_env"):
        help_text = "Environment variable name, never its secret contents. Changing references requires manage_secrets."
    elif key.endswith("_file"):
        help_text = "Owner-only secret file reference. Path changes require an administrator; contents are never displayed."
    elif key == "shodan_internetdb_enabled":
        help_text = ("Allow lookups of public IP addresses for clients that opt in. "
                     "InternetDB uses internetdb.shodan.io. Turning this off stops both sources.")
    elif key == "shodan_account_enabled":
        help_text = ("Also allow api.shodan.io with the key below and separate consent for each client. "
                     "Check that your Shodan plan allows this use.")
    elif key.endswith("_enabled"):
        help_text = "Enable this vulnerability source."
    elif not help_text:
        help_text = ("Number of seconds." if key.endswith(("_seconds", "_timeout"))
                     else "Enter " + key.replace("_", " ") + " as " + ("a list or table, as in the example." if kind == "toml" else "plain text."))
    minimum_exclusive = identity in {"http.connect_timeout", "http.read_timeout", "http.backoff_seconds", "sources.minimum_request_interval"}
    if minimum_exclusive:
        help_text += " Must be greater than zero."
    if identity == "notifications.email.recipients":
        help_text = "Legacy recipient names or addresses, separated by commas or entered as a list. Existing ordering and duplicates are retained."
    example = EXAMPLES.get(key, choices[0] if choices else default if default is not None else "example")
    if path == "backup" and key == "directory":
        example = "backups"
    if key.endswith("_env"):
        example = "EXAMPLE_SECRET"
    elif key.endswith("_file"):
        example = "secrets/channel.txt"
    return FieldMetadata(kind, default, choices, bool(required), help_text, example,
                         minimum, maximum, step, LIST_ENUMS.get(identity, ()), requirement, minimum_exclusive)
