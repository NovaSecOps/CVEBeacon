"""Independent Microsoft Teams and Graph mail notification channels."""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Iterable, Mapping, Any
from urllib.parse import quote

from .alert_groups import VersionSummary, display_label, risk, version_group
from .config import AppConfig
from .errors import ConfigurationError, NotificationError, SourceError
from .http import HttpClient
from .models import display_vulnerability
from .optional_sources import is_cvedb_only
from .watch.messages import _teams_client as escape_teams


@dataclass(frozen=True, slots=True)
class AlertItem:
    event_id: int
    asset_id: str
    cve_id: str
    event_type: str
    applicability: str
    cvss_score: float | None
    cisa_kev: bool
    eu_kev: bool
    category: str = ""
    system_id: str = ""
    ecosystem: str = ""
    vulncheck_kev: bool = False

    @property
    def event_ids(self) -> tuple[int]:
        return (self.event_id,)


@dataclass
class GroupedAlert:
    summary: VersionSummary
    event_ids: list[int]


@dataclass
class Omitted:
    confirmed: int
    event_ids: list[int]


Alert = AlertItem | GroupedAlert
MAX_MESSAGES = 5
RESERVED_GROUPS = 20
TEAMS_BUDGET = 23_000
EMAIL_BUDGET = 990_000
# Leave 7,000 bytes for a confirmed line and another review, even when
# the last card needs all 20 summary slots.
SUMMARY_BUDGET = (TEAMS_BUDGET - 7_000) // RESERVED_GROUPS


def alert_items(rows: Iterable[Mapping[str, Any]], *, vulncheck: bool = False, cvedb: bool = False) -> list[Alert]:
    confirmed, other = [], []
    groups = {}
    for row in rows:
        payload = json.loads(str(row["payload_json"]))
        if not cvedb and is_cvedb_only(payload):
            continue
        vuln = display_vulnerability(payload["vulnerability"])
        key = version_group(payload)
        if key is not None:
            if key not in groups:
                groups[key] = GroupedAlert(VersionSummary.from_asset(payload["asset"]), [])
            group = groups[key]
            group.summary.add(row["cve_id"], vuln, vulncheck=vulncheck, cvedb=cvedb)
            group.event_ids.append(int(row["event_id"]))
            continue
        item = AlertItem(
            int(row["event_id"]), str(row["asset_id"]), str(row["cve_id"]), str(row["event_type"]),
            str(payload["applicability"]), vuln.get("cvss_score"), bool(vuln.get("cisa_kev")), bool(vuln.get("eu_kev")),
            *(str(payload.get("asset", {}).get(key, "")) for key in ("category", "system_id", "ecosystem")),
            vulncheck_kev=bool(vuln.get("vulncheck_kev")) if vulncheck else False,
        )
        if item.applicability == "affected":
            confirmed.append((risk(vuln, vulncheck=vulncheck, cvedb=cvedb), item))
        else:
            other.append(item)
    confirmed.sort(key=lambda pair: pair[0], reverse=True)
    summaries = sorted(groups.values(), key=lambda group: not group.summary.exploited)
    return [item for _, item in confirmed] + summaries + other


def _size(line: str) -> int:
    # The JSON quotes budget two bytes for the escaped newline between lines.
    return len(json.dumps(line, ensure_ascii=False).encode("utf-8"))


def _line(item: Alert | Omitted, *, teams: bool) -> str:
    if isinstance(item, Omitted):
        count = len(item.event_ids)
        return (f"- {count} additional change(s) omitted from this message "
                f"({item.confirmed} confirmed, {count - item.confirmed} other); "
                "use history or export for the complete set.")
    escape = escape_teams if teams else str
    if isinstance(item, GroupedAlert):
        line = "- " + escape(item.summary.text())
        if _size(line) > SUMMARY_BUDGET:
            line = "- " + escape(item.summary.text(label_limit=36))
        # Five labels can expand to six bytes per character as HTML entities.
        if _size(line) > SUMMARY_BUDGET:
            line = "- " + escape(item.summary.text(label_limit=22))
        return line
    priority = []
    if item.cisa_kev: priority.append("CISA KEV")
    if item.eu_kev: priority.append("EU KEV")
    if item.vulncheck_kev: priority.append("VulnCheck KEV")
    score = f" CVSS {item.cvss_score:g}" if item.cvss_score is not None else ""
    suffix = f" [{', '.join(priority)}]" if priority else ""

    # Keep each of the five labels within 640 bytes after Teams escaping.
    def label(value):
        text = escape(display_label(value, 160))
        return escape(display_label(value, 106)) if teams and _size(text) > 642 else text

    labels = ", ".join(
        f"{key}={label(value)}"
        for key in ("category", "system_id", "ecosystem") if (value := getattr(item, key))
    )
    if labels:
        suffix += f" ({labels})"
    return (f"- {label(item.asset_id)}: {label(item.cve_id)} — "
            f"{escape(item.event_type)}, {escape(item.applicability)}{score}{suffix}")


def _count(items: Iterable[Alert | Omitted]) -> int:
    return sum(len(item.event_ids) for item in items)


def _last_batch(items: list[Alert], limit: int, budget: int, *, teams: bool = False) -> list[Alert | Omitted]:
    # Reserve both lines and bytes. Emit the selected lines in priority order.
    reserved = set()
    for index, item in enumerate(items):
        if isinstance(item, GroupedAlert):
            if len(reserved) < min(RESERVED_GROUPS, limit - 1):
                reserved.add(index)
        elif item.applicability != "affected":
            if len(reserved) < limit - 1:
                reserved.add(index)
            break
    budget -= sum(_size(_line(items[index], teams=teams)) for index in reserved)
    slots = limit - len(reserved)
    batch, omitted = [], Omitted(0, [])
    for index, item in enumerate(items):
        if index in reserved:
            batch.append(item)
            continue
        if slots:
            size = _size(_line(item, teams=teams))
            if size <= budget:
                batch.append(item)
                slots -= 1
                budget -= size
                continue
        if isinstance(item, AlertItem) and item.applicability == "affected":
            slots = 0
            omitted.confirmed += 1
        omitted.event_ids.extend(item.event_ids)
    if omitted.event_ids:
        batch.append(omitted)
    return batch


def render_text(items: Iterable[Alert | Omitted], *, max_items: int = 100, teams: bool = False) -> str:
    values = list(items)
    if len(values) > max_items and not isinstance(values[-1], Omitted):
        values = _last_batch(values, max_items, TEAMS_BUDGET if max_items == 50 else EMAIL_BUDGET, teams=teams)
    lines = [f"CVEBeacon detected {_count(values)} material vulnerability change(s)."]
    lines.extend(_line(item, teams=teams) for item in values)
    return "\n".join(lines)


def message_batches(items: Iterable[Alert], channel: str):
    # Leave space for the heading, omission counts and channel envelope.
    limit, budget = (50, TEAMS_BUDGET) if channel == "teams" else (100, EMAIL_BUDGET)
    remaining = list(items)
    for _ in range(MAX_MESSAGES - 1):
        if not remaining:
            return
        size = 0
        batch = []
        for item in remaining[:limit]:
            size += _size(_line(item, teams=channel == "teams"))
            if size > budget:
                break
            batch.append(item)
        yield batch
        remaining = remaining[len(batch):]
    if remaining:
        yield _last_batch(remaining, limit, budget, teams=channel == "teams")


class TeamsNotifier:
    def __init__(self, http: HttpClient, webhook_url: str) -> None:
        if not webhook_url.startswith("https://"):
            raise ConfigurationError("Teams webhook URL must use HTTPS")
        self.http = http
        self.webhook_url = webhook_url

    def send(self, items: list[Alert | Omitted]) -> None:
        body = {
            "type": "message",
            "attachments": [{
                "contentType": "application/vnd.microsoft.card.adaptive",
                "content": {
                    "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
                    "type": "AdaptiveCard", "version": "1.4",
                    "body": [{"type": "TextBlock", "weight": "Bolder", "text": "CVEBeacon alert"},
                             {"type": "TextBlock", "wrap": True, "text": render_text(items, max_items=50, teams=True)}],
                },
            }],
        }
        try:
            self.http.post_json(self.webhook_url, source="teams", json=body, expected=(200, 202), max_retries=0, decode_json=False)
        except SourceError as exc:
            raise NotificationError(f"Teams channel did not accept the alert: {exc}") from exc


class GraphMailNotifier:
    def __init__(self, http: HttpClient, *, tenant_id: str, client_id: str, client_secret: str, sender: str, recipients: tuple[str, ...]) -> None:
        if not all((tenant_id, client_id, client_secret, sender, recipients)):
            raise ConfigurationError("Graph mail requires tenant, client, secret, sender, and recipients")
        self.http, self.tenant_id, self.client_id, self.client_secret = http, tenant_id, client_id, client_secret
        self.sender, self.recipients = sender, recipients

    def send(self, items: list[Alert | Omitted]) -> None:
        token_url = f"https://login.microsoftonline.com/{quote(self.tenant_id, safe='')}/oauth2/v2.0/token"
        try:
            token = self.http.request_json("POST", token_url, source="graph_token", data={
                "client_id": self.client_id, "client_secret": self.client_secret,
                "scope": "https://graph.microsoft.com/.default", "grant_type": "client_credentials",
            })
            access_token = token.get("access_token") if isinstance(token, dict) else None
            if not access_token:
                raise NotificationError("Graph token response did not contain an access token")
            message = {
                "message": {
                    "subject": f"CVEBeacon: {_count(items)} material change(s)",
                    "body": {"contentType": "Text", "content": render_text(items)},
                    "toRecipients": [{"emailAddress": {"address": value}} for value in self.recipients],
                },
                "saveToSentItems": False,
            }
            self.http.post_json(
                f"https://graph.microsoft.com/v1.0/users/{quote(self.sender, safe='')}/sendMail",
                source="graph_mail", headers={"Authorization": f"Bearer {access_token}"},
                json=message, expected=(202,), max_retries=0,
                decode_json=False,
            )
        except SourceError as exc:
            raise NotificationError(f"Graph mail channel did not accept the alert: {exc}") from exc


def configured_channels(config: AppConfig) -> tuple[str, ...]:
    return tuple(name for name, enabled in (("teams", config.teams.enabled), ("email", config.email.enabled)) if enabled)
