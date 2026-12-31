"""Reliable delivery of watch alert messages to configured channels."""

from __future__ import annotations

import hashlib
import json
import smtplib
import ssl
import time
from dataclasses import dataclass, replace
from datetime import datetime, timezone
from email.message import EmailMessage
from email.utils import formatdate, make_msgid
from typing import TYPE_CHECKING, Any, Callable, Iterable, Mapping, Sequence
from urllib.parse import quote

import httpx

from ..config import AppConfig
from ..clients import (
    ClientImpacts,
    UnassignedAssetImpacts,
    affected_clients_and_unassigned,
    inventory_note,
    unassigned_impacts_for,
)
from ..errors import ConfigurationError, StateError
from ..http import HttpClient, HttpResult
from .channels import ChannelConfig, channel_map, validate_webhook_url
from .messages import (
    CHANNEL_LIMITS,
    EMAIL_CHANNELS,
    MESSAGE_TOO_LARGE,
    WEBHOOK_VERSION,
    MessageTooLarge,
    OutgoingMessage,
    build_messages,
    rule_display_names,
    simple_html,
    test_message,
    webhook_payload,
)
from .records import DeliveryEvent, InitialDigest
from .reported import NOTICE_KINDS
from .store import (
    DeliveryClaim,
    DeliveryStatusRow,
    WatchStore,
)

DELIVERY_BUDGET_SECONDS = 60.0
JIRA_RESERVE_SECONDS = 15.0
MAX_MESSAGES_PER_CHANNEL = 10
AUTH_MAX_ATTEMPTS = 3
INITIAL_WEBHOOK_CHUNK = 1000

if TYPE_CHECKING:
    from .teams_bot import RecipientResult


class DeliveryFailure(Exception):
    """A channel did not accept a message.

    ``ambiguous`` means the request or SMTP DATA may have reached the provider.
    ``attempts_limit`` stops automatic retries earlier than the default cap,
    which keeps repeated authentication failures from locking an account.
    ``one_ticket`` means that the channel can go on with other CVEs.
    """

    def __init__(
        self,
        category: str,
        *,
        ambiguous: bool = False,
        attempts_limit: int | None = None,
        retry_after: float = 0,
        deferred: bool = False,
        one_ticket: bool = False,
    ) -> None:
        self.category = category
        self.ambiguous = ambiguous
        self.attempts_limit = attempts_limit
        self.retry_after = retry_after
        self.deferred = deferred
        self.one_ticket = one_ticket
        super().__init__(category)


@dataclass(frozen=True, slots=True)
class ChannelSummary:
    channel: str
    type: str
    messages: int = 0
    events: int = 0
    failed: int = 0
    ambiguous: int = 0
    ambiguous_total: int = 0
    given_up: int = 0
    error: str | None = None
    skipped: bool = False
    recipients: tuple[RecipientResult, ...] = ()

    @property
    def ok(self) -> bool:
        return not self.failed and not self.ambiguous and self.error is None


@dataclass(frozen=True, slots=True)
class DeliveryReport:
    channels: tuple[ChannelSummary, ...] = ()
    recovered: int = 0

    @property
    def failed(self) -> bool:
        return self.recovered > 0 or any(not channel.ok for channel in self.channels)


@dataclass(frozen=True, slots=True)
class TestOutcome:
    channel: str
    type: str
    ok: bool
    error: str | None = None
    recipients: tuple[RecipientResult, ...] = ()


def jira_test_result(outcome: TestOutcome) -> str:
    result = "Jira access checked." if outcome.ok else f"Jira check failed. {outcome.error}"
    return f"{outcome.channel} (jira): {result} No ticket was created."


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def delivery_label(status: str) -> str:
    return {"pending": "Waiting", "ambiguous": "Unsure"}.get(status, status)


def format_channel_line(summary: ChannelSummary) -> str:
    messages = f"{summary.messages} message{'' if summary.messages == 1 else 's'}"
    events = f"{summary.events} event{'' if summary.events == 1 else 's'}"
    line = f"{summary.channel} ({summary.type}): {messages}, {events} sent"
    if summary.failed:
        line += f"; {summary.failed} failed"
    ambiguous = summary.ambiguous_total or summary.ambiguous
    if ambiguous:
        line += f"; {ambiguous} Unsure"
    if summary.given_up:
        line += (
            f"; {summary.given_up} given up "
            "(run cvebeacon watch notify --retry-failed)"
        )
    if summary.error:
        line += f"; {summary.error}"
    return line + format_recipient_results(summary.recipients)


def format_recipient_results(results: Sequence[RecipientResult]) -> str:
    if not results:
        return ""
    from collections import Counter

    counts = Counter(result.status for result in results)
    total = ", ".join(f"{count} {delivery_label(status)}" for status, count in sorted(counts.items()))
    details = ", ".join(f"destination {result.destination_index + 1} part {result.part_index + 1}: {delivery_label(result.status)}"
                        for result in results[:10])
    omitted = f", +{len(results) - 10} more" if len(results) > 10 else ""
    return f"; recipients: {total} [{details}{omitted}]"


def _http_call(
    http: HttpClient,
    method: str,
    url: str,
    *,
    headers: Mapping[str, str] | None = None,
    json_body: Any = None,
    data: Mapping[str, Any] | None = None,
    content: bytes | str | None = None,
    timeout: float,
    body_limit: int = 65536,
) -> HttpResult:
    try:
        return http.request_once(
            method,
            url,
            headers=headers,
            json=json_body,
            data=data,
            content=content,
            timeout=timeout,
            body_limit=body_limit,
        )
    except (
        httpx.ConnectError,
        httpx.ConnectTimeout,
        httpx.PoolTimeout,
        httpx.UnsupportedProtocol,
    ):
        raise DeliveryFailure("connection failed") from None
    except (httpx.LocalProtocolError, httpx.InvalidURL):
        # Raised while building the request, before anything leaves the host.
        raise DeliveryFailure("invalid request") from None
    except (httpx.TimeoutException, httpx.TransportError):
        raise DeliveryFailure("connection interrupted", ambiguous=True) from None
    except ValueError:
        raise DeliveryFailure("invalid request") from None
    except Exception:
        # Unknown third-party transport failures may follow a partial send.
        raise DeliveryFailure("request failed", ambiguous=True) from None


def _json_body(result: HttpResult) -> Any:
    try:
        return json.loads(result.body.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, TypeError, RecursionError):
        return None


def _accepted(result: HttpResult, expected: Iterable[int], category: str) -> None:
    if result.status_code not in set(expected):
        raise DeliveryFailure(f"{category}: HTTP {result.status_code}")


def _secret(channel: ChannelConfig, key: str) -> str:
    reference = channel.secret(key)
    if reference is None:
        raise DeliveryFailure("missing secret")
    try:
        return reference.resolve()
    except ConfigurationError as exc:
        raise DeliveryFailure(str(exc)) from None


def _send_webhook_channel(
    channel: ChannelConfig, message: OutgoingMessage, http: HttpClient, timeout: float
) -> None:
    url = _secret(channel, "webhook_url")
    try:
        # The secret may have been set after configuration was loaded.
        validate_webhook_url(
            url, channel.type, f"watch channel {channel.name!r} webhook_url"
        )
    except ConfigurationError as exc:
        raise DeliveryFailure(str(exc)) from None
    if channel.type == "teams":
        from .messages import teams_adaptive_card

        body = teams_adaptive_card(message)
        result = _http_call(http, "POST", url, json_body=body, timeout=timeout)
        _accepted(result, (200, 202), "Teams rejected the message")
        return
    if channel.type == "slack":
        result = _http_call(
            http, "POST", url, json_body={"text": message.text}, timeout=timeout
        )
        _accepted(result, (200,), "Slack rejected the message")
        return
    if channel.type == "discord":
        separator = "&" if "?" in url else "?"
        result = _http_call(
            http,
            "POST",
            url + separator + "wait=true",
            json_body={
                "content": message.text,
                "allowed_mentions": {"parse": []},
                "tts": False,
                "flags": 4,
            },
            timeout=timeout,
        )
        _accepted(result, (200, 204), "Discord rejected the message")
        return
    raise DeliveryFailure("unsupported webhook channel")


def _send_telegram(
    channel: ChannelConfig, message: OutgoingMessage, http: HttpClient, timeout: float
) -> None:
    token = _secret(channel, "bot_token")
    url = f"https://api.telegram.org/bot{token}/sendMessage"
    result = _http_call(
        http,
        "POST",
        url,
        json_body={
            "chat_id": channel.options["chat_id"],
            "text": message.text,
            "disable_web_page_preview": True,
        },
        timeout=timeout,
    )
    if result.status_code != 200:
        raise DeliveryFailure(f"Telegram rejected the message: HTTP {result.status_code}")
    body = _json_body(result)
    if not isinstance(body, dict) or not isinstance(body.get("ok"), bool):
        # The provider answered with its success status, so the message may
        # have arrived even though the confirmation cannot be read.
        raise DeliveryFailure(
            "Telegram confirmation was unreadable", ambiguous=True
        )
    if body["ok"] is not True:
        raise DeliveryFailure("Telegram rejected the message")


def _send_matrix(
    channel: ChannelConfig, message: OutgoingMessage, http: HttpClient, timeout: float
) -> None:
    token = _secret(channel, "access_token")
    homeserver = str(channel.options["homeserver"])
    room = quote(str(channel.options["room_id"]), safe="")
    headers = {"Authorization": f"Bearer {token}"}
    state_url = (
        f"{homeserver}/_matrix/client/v3/rooms/{room}/state/m.room.encryption"
    )
    try:
        state = http.request_once(
            "GET", state_url, headers=headers, timeout=timeout
        )
    except (httpx.ConnectError, httpx.ConnectTimeout, httpx.UnsupportedProtocol):
        raise DeliveryFailure("Matrix encryption check failed") from None
    except (httpx.TimeoutException, httpx.TransportError):
        raise DeliveryFailure("Matrix encryption check failed") from None
    except Exception:
        raise DeliveryFailure("Matrix encryption check failed") from None
    if state.status_code == 200:
        raise DeliveryFailure("Matrix encrypted rooms are not supported")
    if state.status_code == 404:
        body = _json_body(state)
        if not isinstance(body, dict) or body.get("errcode") != "M_NOT_FOUND":
            raise DeliveryFailure("Matrix encryption state is unknown")
    else:
        raise DeliveryFailure(
            f"Matrix encryption check failed: HTTP {state.status_code}"
        )
    transaction = hashlib.sha256(
        (
            "cvebeacon:"
            + channel.name
            + ":"
            + ",".join(str(value) for value in sorted(message.event_ids))
            + f":{message.part_index}/{message.part_count}"
        ).encode("utf-8")
    ).hexdigest()[:32]
    send_url = (
        f"{homeserver}/_matrix/client/v3/rooms/{room}/send/"
        f"m.room.message/{transaction}"
    )
    result = _http_call(
        http,
        "PUT",
        send_url,
        headers=headers,
        json_body={
            "msgtype": "m.text",
            "body": message.text,
            "m.mentions": {},
        },
        timeout=timeout,
    )
    if result.status_code != 200:
        raise DeliveryFailure(f"Matrix rejected the message: HTTP {result.status_code}")
    body = _json_body(result)
    if not isinstance(body, dict) or not isinstance(body.get("event_id"), str):
        # A 200 without an event id may still have created the event.
        raise DeliveryFailure("Matrix confirmation was unreadable", ambiguous=True)


def _send_ntfy(
    channel: ChannelConfig, message: OutgoingMessage, http: HttpClient, timeout: float
) -> None:
    token = channel.secret("token")
    headers = {
        "Title": message.subject.encode("ascii", "replace").decode("ascii"),
        "Priority": str(channel.options["priority"]),
    }
    if token is not None:
        try:
            headers["Authorization"] = "Bearer " + token.resolve()
        except ConfigurationError as exc:
            raise DeliveryFailure(str(exc)) from None
    url = f"{channel.options['server']}/{channel.options['topic']}"
    result = _http_call(
        http,
        "POST",
        url,
        headers=headers,
        content=message.content.encode("utf-8"),
        timeout=timeout,
    )
    _accepted(result, (200,), "ntfy rejected the message")


def _send_gotify(
    channel: ChannelConfig, message: OutgoingMessage, http: HttpClient, timeout: float
) -> None:
    token = _secret(channel, "app_token")
    result = _http_call(
        http,
        "POST",
        f"{channel.options['server']}/message",
        headers={"X-Gotify-Key": token},
        json_body={
            "title": message.subject,
            "message": message.content,
            "priority": channel.options["priority"],
        },
        timeout=timeout,
    )
    _accepted(result, (200,), "Gotify rejected the message")


def _inventory_context(config, events, language):
    """Attach transient scan context without modifying stored events or delivery identities."""
    status = {}
    clients, unassigned = affected_clients_and_unassigned(
        config.database_path, (event.cve_id for event in events),
        include_cvedb_only=config.cvedb_active(), filter_status=status,
    )
    disputed = status.get("unverified_identifiers", set())
    uncertain = status.get("uncertain", set())

    def annotate(event):
        # The lookup batches several outgoing messages. Only scan-wide
        # warnings apply to every event in the batch.
        scope = status
        if disputed or uncertain:
            owner = event.cve_id in disputed
            scope = dict(status, ownership_unknown=owner, incomplete=owner or event.cve_id in uncertain)
        warning = bool(scope.get("report_warning") or scope.get("incomplete") or scope.get("unreadable"))
        if not warning and event.cve_id not in clients and event.cve_id not in unassigned:
            return event
        return replace(event, inventory_note=inventory_note(scope, language), inventory_warning=warning)

    return tuple(map(annotate, events)), clients, unassigned


def _webhook_body(
    events: Sequence[DeliveryEvent],
    names: Mapping[str, str],
    clients: Mapping[str, ClientImpacts] | None,
    unassigned_assets: Mapping[str, UnassignedAssetImpacts] | None = None,
) -> bytes:
    def serialize(document) -> bytes:
        return json.dumps(
            document, ensure_ascii=False, separators=(",", ":"), allow_nan=False
        ).encode("utf-8")

    payload = webhook_payload(events, names, clients)
    warnings = dict.fromkeys(event.inventory_note for event in events if event.inventory_warning and event.inventory_note)
    if warnings:
        # A longer note can already contain the scan-wide warning.
        note = " ".join(line for line in warnings
                        if not any(other != line and other.startswith(line) for other in warnings))
    else:
        note = next((event.inventory_note for event in events if event.inventory_note), "")
    warning = bool(warnings)
    if clients or warning:
        bare = webhook_payload(events, names)
        base = serialize(bare)
        if len(base) > CHANNEL_LIMITS["webhook"]:
            # Preserve the existing oversized document policy for verified results.
            # Historical names must never travel without their warning.
            return base if warning else serialize(payload)
    if warning:
        payload["inventory_note"] = note
    while True:
        body = serialize(payload)
        if len(body) <= CHANNEL_LIMITS["webhook"]:
            break
        entries = [entry for entry in payload["events"] if entry.get("affected_clients")]
        if not entries:
            break
        # Reduce details across the document in at most six rounds. Counts
        # survive even if all names must be omitted to fit the request budget.
        cap = max(len(entry["affected_clients"]) for entry in entries) // 2
        for entry in entries:
            details = entry["affected_clients"]
            omitted = len(details) - min(cap, len(details))
            if omitted:
                entry["affected_clients_omitted"] = entry.get("affected_clients_omitted", 0) + omitted
                if cap:
                    entry["affected_clients"] = details[:cap]
                else:
                    del entry["affected_clients"]
    if unassigned_assets:
        # No-client counts are optional extras. They take no part in the size
        # probe or client trimming above; add them only while the final body
        # still fits the budget.
        for entry in payload["events"]:
            if entry["kind"] in NOTICE_KINDS:
                continue
            impacts = unassigned_impacts_for(
                unassigned_assets, entry["cve_id"]
            )
            if impacts:
                entry["unassigned_assets"] = {
                    "affected": impacts.affected,
                    "needs_review": impacts.needs_review,
                }
        candidate = serialize(payload)
        if len(candidate) <= CHANNEL_LIMITS["webhook"]:
            body = candidate
    if warning and len(body) > CHANNEL_LIMITS["webhook"]:
        # Drop even the omission counts before dropping a coverage warning.
        warning_only = serialize(dict(bare, inventory_note=note))
        return warning_only if len(warning_only) <= CHANNEL_LIMITS["webhook"] else base
    if note and not warning:
        candidate = serialize(dict(payload, inventory_note=note))
        if len(candidate) <= CHANNEL_LIMITS["webhook"]:
            return candidate
    return body


def _webhook_url(channel: ChannelConfig) -> str:
    reference = channel.secret("url")
    if reference is not None:
        value = _secret(channel, "url")
    else:
        value = str(channel.options["url"])
    try:
        # A reference may be populated or changed after the configuration loaded.
        validate_webhook_url(
            value,
            channel.type,
            f"watch channel {channel.name!r} webhook_url",
            allow_insecure=bool(channel.options.get("allow_insecure")),
        )
    except ConfigurationError as exc:
        raise DeliveryFailure(str(exc)) from None
    return value


class _WebhookDeadline(Exception):
    """The request was prepared but never sent."""


def _send_webhook(
    channel: ChannelConfig,
    events: Sequence[DeliveryEvent],
    http: HttpClient,
    timeout: float,
    names: Mapping[str, str],
    clients: Mapping[str, ClientImpacts] | None = None,
    unassigned_assets: Mapping[str, UnassignedAssetImpacts] | None = None,
    *,
    deadline: float | None = None,
    monotonic: Callable[[], float] = time.monotonic,
) -> None:
    url = _webhook_url(channel)
    body = _webhook_body(events, names, clients, unassigned_assets)
    headers: dict[str, str] = {"Content-Type": "application/json"}
    header_name = channel.options.get("header_name")
    if header_name:
        headers[str(header_name)] = _secret(channel, "header_value")
    if deadline is not None:
        remaining = deadline - monotonic()
        if remaining <= 0:
            raise _WebhookDeadline
        timeout = min(timeout, remaining)
    result = _http_call(
        http,
        "POST",
        url,
        headers=headers,
        content=body,
        timeout=timeout,
    )
    if not 200 <= result.status_code < 300:
        raise DeliveryFailure(f"webhook rejected the message: HTTP {result.status_code}")


def _email_message(
    channel: ChannelConfig, message: OutgoingMessage
) -> EmailMessage:
    email = EmailMessage()
    email["Subject"] = message.subject
    email["From"] = str(channel.options["sender"])
    email["To"] = ", ".join(channel.options["to"])
    cc = channel.options.get("cc") or ()
    if cc:
        email["Cc"] = ", ".join(cc)
    email["Date"] = formatdate(localtime=False, usegmt=True)
    email["Auto-Submitted"] = "auto-generated"
    domain = str(channel.options["sender"]).rsplit("@", 1)[-1]
    email["Message-ID"] = make_msgid(domain=domain or None)
    # A 7-bit safe body works with relays that do not offer 8BITMIME.
    email.set_content(message.body, cte="quoted-printable")
    if message.html:
        # The plain-text part stays first for clients that prefer it.
        email.add_alternative(
            message.html, subtype="html", cte="quoted-printable"
        )
    return email


class _SmtpDeadline(Exception):
    """The delivery deadline expired between SMTP phases."""


class _TrackedSMTP(smtplib.SMTP):
    data_sent = False

    def data(self, msg):
        self.data_sent = True
        return super().data(msg)


class _TrackedSMTP_SSL(smtplib.SMTP_SSL):
    data_sent = False

    def data(self, msg):
        self.data_sent = True
        return super().data(msg)


def _smtp_client(channel: ChannelConfig, timeout: float):
    security = str(channel.options["security"])
    context = ssl.create_default_context()
    host = str(channel.options["host"])
    port = int(channel.options["port"])
    if security == "tls":
        return _TrackedSMTP_SSL(host, port, timeout=timeout, context=context)
    return _TrackedSMTP(host, port, timeout=timeout)


def _send_smtp(
    channel: ChannelConfig,
    message: OutgoingMessage,
    timeout: float,
    *,
    deadline: float | None = None,
    monotonic: Callable[[], float] | None = None,
) -> None:
    if monotonic is None:
        monotonic = time.monotonic

    def remaining() -> float:
        if deadline is None:
            return timeout
        return deadline - monotonic()

    def phase_timeout() -> float:
        left = remaining()
        if deadline is not None and left <= 0:
            raise _SmtpDeadline
        return max(0.01, min(timeout, left))

    def set_phase_timeout() -> None:
        sock = getattr(client, "sock", None)
        if sock is not None:
            sock.settimeout(phase_timeout())

    security = str(channel.options["security"])
    try:
        client = _smtp_client(channel, phase_timeout())
    except _SmtpDeadline:
        raise DeliveryFailure("delivery budget exhausted") from None
    except ssl.SSLCertVerificationError:
        raise DeliveryFailure("SMTP certificate verification failed") from None
    except (OSError, ssl.SSLError, smtplib.SMTPException):
        raise DeliveryFailure("SMTP connection failed") from None
    try:
        try:
            set_phase_timeout()
            client.ehlo()
            if security == "starttls":
                try:
                    set_phase_timeout()
                    client.starttls(context=ssl.create_default_context())
                except smtplib.SMTPNotSupportedError:
                    raise DeliveryFailure(
                        "server does not offer STARTTLS"
                    ) from None
                set_phase_timeout()
                client.ehlo()
            username = channel.options.get("username")
            if username:
                password = _secret(channel, "password")
                set_phase_timeout()
                client.login(str(username), password)
        except _SmtpDeadline:
            raise DeliveryFailure("delivery budget exhausted") from None
        except DeliveryFailure:
            raise
        except smtplib.SMTPAuthenticationError:
            raise DeliveryFailure(
                "SMTP authentication failed", attempts_limit=AUTH_MAX_ATTEMPTS
            ) from None
        except smtplib.SMTPResponseException:
            raise DeliveryFailure("SMTP rejected the message") from None
        except ssl.SSLCertVerificationError:
            raise DeliveryFailure("SMTP certificate verification failed") from None
        except (OSError, ssl.SSLError, smtplib.SMTPException):
            raise DeliveryFailure("SMTP session failed") from None
        recipients = [
            *channel.options["to"],
            *(channel.options.get("cc") or ()),
            *(channel.options.get("bcc") or ()),
        ]
        try:
            set_phase_timeout()
            refused = client.send_message(
                _email_message(channel, message), to_addrs=recipients
            )
        except _SmtpDeadline:
            raise DeliveryFailure("delivery budget exhausted") from None
        except ssl.SSLCertVerificationError:
            raise DeliveryFailure("SMTP certificate verification failed") from None
        except smtplib.SMTPAuthenticationError:
            raise DeliveryFailure(
                "SMTP authentication failed", attempts_limit=AUTH_MAX_ATTEMPTS
            ) from None
        except (
            smtplib.SMTPRecipientsRefused,
            smtplib.SMTPSenderRefused,
            smtplib.SMTPHeloError,
        ):
            raise DeliveryFailure("SMTP rejected the message") from None
        except smtplib.SMTPResponseException:
            raise DeliveryFailure("SMTP rejected the message") from None
        except (OSError, ssl.SSLError, smtplib.SMTPException, TimeoutError):
            if client.data_sent:
                raise DeliveryFailure("SMTP outcome unknown", ambiguous=True) from None
            raise DeliveryFailure("SMTP session failed") from None
        if refused:
            raise DeliveryFailure(
                "SMTP refused some recipients", ambiguous=True
            )
    finally:
        try:
            set_phase_timeout()
            client.quit()
        except (_SmtpDeadline, OSError, smtplib.SMTPException):
            try:
                client.close()
            except OSError:
                pass


def _graph_token(channel: ChannelConfig, http: HttpClient, timeout: float) -> str:
    tenant = quote(str(channel.options["tenant_id"]), safe="")
    secret = _secret(channel, "client_secret")
    result = _http_call(
        http,
        "POST",
        f"https://login.microsoftonline.com/{tenant}/oauth2/v2.0/token",
        data={
            "client_id": channel.options["client_id"],
            "client_secret": secret,
            "scope": "https://graph.microsoft.com/.default",
            "grant_type": "client_credentials",
        },
        timeout=timeout,
    )
    if result.status_code in (401, 403):
        raise DeliveryFailure(
            f"Graph authentication failed: HTTP {result.status_code}",
            attempts_limit=AUTH_MAX_ATTEMPTS,
        )
    if result.status_code != 200:
        raise DeliveryFailure(f"Graph token request failed: HTTP {result.status_code}")
    body = _json_body(result)
    token = body.get("access_token") if isinstance(body, dict) else None
    if not isinstance(token, str) or not token:
        raise DeliveryFailure("Graph token response did not contain an access token")
    return token


def _send_graph(
    channel: ChannelConfig, message: OutgoingMessage, http: HttpClient, timeout: float
) -> None:
    try:
        token = _graph_token(channel, http, timeout)
    except DeliveryFailure as exc:
        # No mail has been sent yet, even if the token request was interrupted.
        raise DeliveryFailure(
            exc.category, attempts_limit=exc.attempts_limit
        ) from None
    recipients = [
        {"emailAddress": {"address": address}}
        for address in channel.options["to"]
    ]
    message_body: dict[str, Any] = {
        "subject": message.subject,
        "body": (
            {"contentType": "HTML", "content": message.html}
            if message.html
            else {"contentType": "Text", "content": message.body}
        ),
        "toRecipients": recipients,
    }
    cc = channel.options.get("cc") or ()
    if cc:
        message_body["ccRecipients"] = [
            {"emailAddress": {"address": address}} for address in cc
        ]
    bcc = channel.options.get("bcc") or ()
    if bcc:
        message_body["bccRecipients"] = [
            {"emailAddress": {"address": address}} for address in bcc
        ]
    sender = quote(str(channel.options["sender"]), safe="")
    result = _http_call(
        http,
        "POST",
        f"https://graph.microsoft.com/v1.0/users/{sender}/sendMail",
        headers={"Authorization": f"Bearer {token}"},
        json_body={"message": message_body, "saveToSentItems": False},
        timeout=timeout,
    )
    if result.status_code in (401, 403):
        raise DeliveryFailure(
            f"Graph authentication failed: HTTP {result.status_code}",
            attempts_limit=AUTH_MAX_ATTEMPTS,
        )
    _accepted(result, (202,), "Graph mail rejected the message")


def _send(
    channel: ChannelConfig,
    message: OutgoingMessage,
    events: Sequence[DeliveryEvent],
    http: HttpClient,
    timeout: float,
    names: Mapping[str, str],
    *,
    clients: Mapping[str, ClientImpacts] | None = None,
    unassigned_assets: Mapping[str, UnassignedAssetImpacts] | None = None,
    deadline: float | None = None,
    monotonic: Callable[[], float] | None = None,
    store: WatchStore | None = None,
    retry_ambiguous: bool = False,
    recipient_results: list[RecipientResult] | None = None,
    sleep: Callable[[float], None] = time.sleep,
    wall_time: Callable[[], float] = time.time,
) -> tuple[str, str] | None:
    if channel.type == "jira":
        from .jira import Jira

        assert store is not None and deadline is not None
        return Jira(channel, http, deadline, monotonic).send(store, events, message)
    if channel.type == "teams_bot":
        from .teams_bot import send_bot

        if store is None and (channel.options["recipients"] or message.event_ids or message.initial):
            raise DeliveryFailure("Teams bot requires a watch database")
        results = send_bot(
            channel, message, http, timeout, store, deadline=deadline,
            monotonic=monotonic or time.monotonic, sleep=sleep,
            retry_ambiguous=retry_ambiguous, wall_time=wall_time,
        )
        if recipient_results is not None:
            recipient_results.extend(results)
        failures = [result for result in results if result.status != "sent"]
        if failures:
            raise DeliveryFailure(
                failures[0].error or "Teams bot delivery failed",
                deferred=all(result.status == "deferred" for result in failures),
                ambiguous=any(result.status == "ambiguous" for result in failures),
                attempts_limit=min(
                    (result.attempts_limit for result in failures if result.attempts_limit),
                    default=None,
                ),
            )
    elif channel.type in {"teams", "slack", "discord"}:
        _send_webhook_channel(channel, message, http, timeout)
    elif channel.type == "telegram":
        _send_telegram(channel, message, http, timeout)
    elif channel.type == "matrix":
        _send_matrix(channel, message, http, timeout)
    elif channel.type == "ntfy":
        _send_ntfy(channel, message, http, timeout)
    elif channel.type == "gotify":
        _send_gotify(channel, message, http, timeout)
    elif channel.type == "webhook":
        _send_webhook(
            channel, events, http, timeout, names, clients, unassigned_assets,
            deadline=deadline, monotonic=monotonic or time.monotonic,
        )
    elif channel.type == "graph":
        _send_graph(channel, message, http, timeout)
    elif channel.type == "smtp":
        _send_smtp(
            channel,
            message,
            timeout,
            deadline=deadline,
            monotonic=monotonic,
        )
    else:
        raise DeliveryFailure("unsupported channel type")


def _group_messages(
    messages: Sequence[OutgoingMessage],
) -> list[list[OutgoingMessage]]:
    groups: list[list[OutgoingMessage]] = []
    for message in messages:
        if groups and groups[-1][0].event_ids == message.event_ids:
            groups[-1].append(message)
        else:
            groups.append([message])
    return groups


def _event_index(events: Sequence[DeliveryEvent]) -> dict[int, DeliveryEvent]:
    return {event.event_id: event for event in events}


def _channel_status(store: WatchStore, name: str) -> DeliveryStatusRow:
    rows = store.delivery_status([name])
    for row in rows:
        if row.channel == name:
            return row
    raise ConfigurationError(f"unknown watch channel {name!r}")


def _channel_messages(
    channel: ChannelConfig,
    events: Sequence[DeliveryEvent],
    *,
    names: Mapping[str, str],
    since: str | None,
    language: str,
    clients: Mapping[str, ClientImpacts] | None = None,
    unassigned_assets: Mapping[str, UnassignedAssetImpacts] | None = None,
    store: WatchStore | None = None,
    initial: InitialDigest | None = None,
) -> tuple[OutgoingMessage, ...]:
    if initial and initial.saved_messages:
        # Retry and count the original cards even when inventory context changed.
        return initial.saved_messages
    saved = ()
    if initial is None and channel.type == "teams_bot" and store is not None:
        try:
            saved = store.teams_bot_saved_messages(
                channel.name, channel.options["tenant_id"], channel.options["app_id"],
                (event.event_id for event in events),
            )
        except Exception:
            raise DeliveryFailure("Teams bot batch state could not be read") from None
        covered = {identifier for message in saved for identifier in message.event_ids}
        events = tuple(event for event in events if event.event_id not in covered)
    return saved + build_messages(
        () if initial else events,
        initial=initial,
        channel_type=channel.type,
        grouping=channel.grouping,
        max_items=channel.max_items,
        names=names,
        since=since,
        language=language,
        format=channel.format,
        clients=clients,
        unassigned_assets=unassigned_assets,
    )


def deliver_pending(
    config: AppConfig,
    store: WatchStore,
    http: HttpClient,
    *,
    channel_names: Iterable[str] | None = None,
    event_ids: Iterable[int] | None = None,
    retry_ambiguous: bool = False,
    retry_failed: bool = False,
    clock: Callable[[], datetime] = _utc_now,
    monotonic: Callable[[], float] | None = None,
    sleep: Callable[[float], None] | None = None,
    budget_seconds: float = DELIVERY_BUDGET_SECONDS,
) -> DeliveryReport:
    if monotonic is None:
        monotonic = time.monotonic
    if sleep is None:
        sleep = time.sleep
    selected_events: tuple[int, ...] | None = None
    if event_ids is not None:
        selected_events = tuple(sorted({int(value) for value in event_ids}))
        if not selected_events:
            return DeliveryReport()
    selected_names = set(channel_names) if channel_names is not None else None
    channels = tuple(
        channel
        for channel in config.watch.channels
        if selected_names is None or channel.name in selected_names
    )
    if selected_names is not None:
        missing = sorted(selected_names - {channel.name for channel in channels})
        if missing:
            raise ConfigurationError(
                "unknown watch channel: " + ", ".join(missing)
            )
    store.initialize()
    recovered = store.recover_sending()
    started = monotonic()
    deadline = started + max(1.0, budget_seconds)
    names = rule_display_names(config.watch.rules)
    metadata = store.metadata()
    # An earlier sync or manual evaluation may already have queued the first digest.
    hold_initial = (
        metadata.get("initial_mode", config.watch.initial) in ("backfill", "full")
        and "initial_evaluated_at" not in metadata
        and (bool(metadata.get("sync_nvd_error"))
             or ("initial_mode" in metadata and "initialized_at" not in metadata))
    )
    since = (
        metadata.get("initial_window_start")
        or metadata.get("initialized_at")
        or ""
    )[:10] or None
    summaries: list[ChannelSummary] = []
    # Jira needs several requests per CVE and must not use up the time of other channels.
    for channel in sorted(channels, key=lambda item: item.type == "jira"):
        if not channel.enabled:
            summaries.append(
                ChannelSummary(channel.name, channel.type, skipped=True)
            )
            continue
        jira_channels = ()
        now = clock()
        if channel.type == "jira":
            from .jira import MAX_PAUSE_SECONDS, destination, retry_key

            jira_channels = tuple(item.name for item in config.watch.channels
                                  if item.type == "jira" and item.enabled
                                  and destination(item) == destination(channel))
            # A longer pause was saved while the clock was ahead.
            if 0 < float(metadata.get(retry_key(channel), 0)) - now.timestamp() <= MAX_PAUSE_SECONDS:
                summaries.append(ChannelSummary(channel.name, channel.type,
                                                error="Jira is waiting for Retry-After."))
                continue
        if retry_failed:
            store.reset_failed(channel.name)
        jira_ticket = None
        include_ambiguous = retry_ambiguous
        messages_sent = 0
        events_sent = 0
        failed = 0
        ambiguous = 0
        error: str | None = None
        pace_needed = False
        stop_channel = False
        recipient_results = []
        interval = channel.min_interval_seconds
        language = channel.language or config.watch.language

        def send_messages(
            messages: Sequence[OutgoingMessage],
            covered: Sequence[DeliveryEvent],
            sent: int,
            pace: bool,
            client_impacts: Mapping[str, ClientImpacts] | None = None,
            unassigned_impacts: Mapping[str, UnassignedAssetImpacts] | None = None,
        ) -> tuple[int, int, DeliveryFailure | None, bool, bool]:
            nonlocal jira_ticket
            try:
                if channel.type == "teams_bot":
                    store.save_teams_bot_messages(
                        channel.name, channel.options["tenant_id"], channel.options["app_id"], messages,
                    )
            except Exception:
                return 0, sent, DeliveryFailure("Teams bot batch state could not be saved"), False, pace
            delivered = 0
            failure: DeliveryFailure | None = None
            expired = False
            for message in messages:
                if delivered and pace and interval > 0:
                    remaining = deadline - monotonic()
                    if interval > remaining:
                        failure = DeliveryFailure(
                            "delivery budget exhausted", ambiguous=True
                        )
                        break
                    sleep(interval)
                    if monotonic() >= deadline:
                        failure = DeliveryFailure(
                            "delivery budget exhausted", ambiguous=True
                        )
                        break
                remaining = deadline - monotonic()
                if remaining <= 0:
                    if delivered == 0:
                        expired = True
                    else:
                        failure = DeliveryFailure(
                            "delivery budget exhausted", ambiguous=True
                        )
                    break
                timeout = max(0.5, min(channel.timeout_seconds, remaining))
                try:
                    jira_ticket = _send(
                        channel,
                        message,
                        covered,
                        http,
                        timeout,
                        names,
                        clients=client_impacts,
                        unassigned_assets=unassigned_impacts,
                        deadline=deadline,
                        monotonic=monotonic,
                        store=store,
                        retry_ambiguous=retry_ambiguous,
                        sleep=sleep,
                        recipient_results=recipient_results,
                        wall_time=lambda: now.timestamp(),
                    )
                except _WebhookDeadline:
                    expired = True
                    break
                except DeliveryFailure as exc:
                    failure = exc
                    if jira_channels and exc.retry_after:
                        key = retry_key(channel)
                        metadata[key] = str(clock().timestamp() + exc.retry_after)
                        store.set_metadata({key: metadata[key]})
                    if delivered and not exc.deferred:
                        failure = DeliveryFailure(
                            exc.category,
                            ambiguous=True,
                            attempts_limit=exc.attempts_limit,
                        )
                    break
                except ConfigurationError as exc:
                    failure = DeliveryFailure(str(exc))
                    break
                except Exception:
                    failure = DeliveryFailure(
                        "unexpected delivery failure",
                        ambiguous=delivered > 0,
                    )
                    break
                delivered += 1
                sent += 1
                pace = True
            return delivered, sent, failure, expired, pace

        if not jira_channels and selected_events is None and not hold_initial and monotonic() < deadline:
            if channel.type == "webhook":
                # Initial events are JSON documents of at most 1,000 rows.
                while (
                    not stop_channel
                    and messages_sent < MAX_MESSAGES_PER_CHANNEL
                ):
                    if messages_sent and pace_needed and interval > 0:
                        remaining = deadline - monotonic()
                        if interval > remaining:
                            stop_channel = True
                            break
                        sleep(interval)
                        if monotonic() >= deadline:
                            stop_channel = True
                            break
                    if monotonic() >= deadline:
                        stop_channel = True
                        break
                    chunk = store.claim_initial_chunk(
                        channel.name,
                        catalogs=config.watch.sources,
                        now=now,
                        include_ambiguous=include_ambiguous,
                        limit=INITIAL_WEBHOOK_CHUNK,
                    )
                    if not chunk:
                        break
                    remaining = deadline - monotonic()
                    if remaining <= 0:
                        store.release_initial(channel.name, now=now)
                        stop_channel = True
                        break
                    failure: DeliveryFailure | None = None
                    try:
                        chunk, chunk_clients, chunk_unassigned = _inventory_context(config, chunk, "en")
                        remaining = deadline - monotonic()
                        if remaining <= 0:
                            store.release_initial(channel.name, now=now)
                            stop_channel = True
                            break
                        timeout = max(0.5, min(channel.timeout_seconds, remaining))
                        _send_webhook(
                            channel,
                            chunk,
                            http,
                            timeout,
                            names,
                            chunk_clients,
                            chunk_unassigned,
                            deadline=deadline,
                            monotonic=monotonic,
                        )
                    except _WebhookDeadline:
                        store.release_initial(channel.name, now=now)
                        stop_channel = True
                        break
                    except DeliveryFailure as exc:
                        failure = exc
                    except ConfigurationError as exc:
                        failure = DeliveryFailure(str(exc))
                    except Exception:
                        failure = DeliveryFailure("unexpected delivery failure")
                    if failure is not None:
                        store.mark_initial_failed(
                            channel.name,
                            now=now,
                            error=failure.category,
                            attempts_limit=failure.attempts_limit,
                            ambiguous=failure.ambiguous,
                        )
                        prior_ambiguous = sum(
                            event.status == "ambiguous" for event in chunk
                        )
                        if failure.ambiguous:
                            ambiguous += len(chunk)
                        else:
                            ambiguous += prior_ambiguous
                            failed += len(chunk) - prior_ambiguous
                        error = failure.category
                        stop_channel = True
                        break
                    store.mark_initial_sent(channel.name, now=now)
                    messages_sent += 1
                    events_sent += len(chunk)
                    pace_needed = True
            else:
                try:
                    digest = store.claim_initial_digest(
                        channel.name,
                        catalogs=config.watch.sources,
                        now=now,
                        max_items=channel.max_items,
                        include_ambiguous=include_ambiguous,
                        **({"bot_identity": (channel.options["tenant_id"], channel.options["app_id"])}
                           if channel.type == "teams_bot" else {}),
                    )
                except StateError:
                    if channel.type != "teams_bot":
                        raise
                    error = "Teams bot batch state could not be read"
                    stop_channel = True
                    digest = None
                if digest is not None:
                    sample, digest_clients, digest_unassigned = _inventory_context(config, digest.events, language)
                    digest = replace(digest, events=sample)
                    try:
                        initial_messages = _channel_messages(
                            channel, digest.events, initial=digest, store=store,
                            names=names, since=since, language=language,
                            clients=digest_clients, unassigned_assets=digest_unassigned,
                        )
                    except (MessageTooLarge, DeliveryFailure) as exc:
                        error = exc.category if isinstance(exc, DeliveryFailure) else MESSAGE_TOO_LARGE
                        store.mark_initial_failed(channel.name, now=now, error=error)
                        ambiguous += digest.ambiguous
                        failed += digest.total - digest.ambiguous
                        stop_channel = True
                    else:
                        if len(initial_messages) > MAX_MESSAGES_PER_CHANNEL:
                            store.release_initial(channel.name, now=now)
                            stop_channel = True
                        else:
                            (
                                delivered,
                                messages_sent,
                                failure,
                                expired,
                                pace_needed,
                            ) = send_messages(
                                initial_messages,
                                digest.events,
                                messages_sent,
                                pace_needed,
                                digest_clients,
                                digest_unassigned,
                            )
                            if expired:
                                store.release_initial(channel.name, now=now)
                                stop_channel = True
                            elif failure is not None and failure.deferred:
                                store.release_initial(channel.name, now=now)
                                error = failure.category
                                stop_channel = True
                            elif failure is not None:
                                store.mark_initial_failed(
                                    channel.name,
                                    now=now,
                                    error=failure.category,
                                    attempts_limit=failure.attempts_limit,
                                    ambiguous=failure.ambiguous,
                                )
                                if failure.ambiguous:
                                    ambiguous += digest.total
                                else:
                                    ambiguous += digest.ambiguous
                                    failed += digest.total - digest.ambiguous
                                error = failure.category
                                stop_channel = True
                            elif delivered == len(initial_messages):
                                store.mark_initial_sent(channel.name, now=now)
                                events_sent += digest.total
                            else:
                                store.release_initial(channel.name, now=now)
                                stop_channel = True

        if not stop_channel and monotonic() < deadline:
            events = store.delivery_events(
                channel.name,
                catalogs=config.watch.sources,
                now=now,
                include_ambiguous=include_ambiguous,
                event_ids=selected_events,
                include_initial=bool(jira_channels) and not hold_initial and selected_events is None,
            )
            notices = tuple(
                sorted(
                    (
                        event
                        for event in events
                        if event.kind in NOTICE_KINDS
                    ),
                    key=lambda event: event.event_id,
                )
            )
            alerts = tuple(
                event for event in events if event.kind not in NOTICE_KINDS
            )
            batches: list[tuple[DeliveryEvent, ...]] = []
            if notices:
                # Notices are one message each and follow the audit order.
                batches.append(notices)
            if include_ambiguous:
                ambiguous_events = tuple(
                    event for event in alerts if event.status == "ambiguous"
                )
                other_events = tuple(
                    event for event in alerts if event.status != "ambiguous"
                )
                if ambiguous_events:
                    batches.append(ambiguous_events)
                if other_events:
                    batches.append(other_events)
            elif alerts:
                batches.append(alerts)
            for batch in batches:
                batch, batch_clients, batch_unassigned = _inventory_context(
                    config, batch, "en" if channel.type == "webhook" else language)
                index = _event_index(batch)
                claim_statuses = (
                    ("ambiguous",)
                    if batch
                    and all(event.status == "ambiguous" for event in batch)
                    else ("pending", "failed")
                )
                try:
                    channel_messages = _channel_messages(
                        channel,
                        batch,
                        names=names,
                        since=since,
                        language=language,
                        clients=batch_clients,
                        unassigned_assets=batch_unassigned,
                        store=store,
                    )
                except DeliveryFailure as exc:
                    # No group could be selected from the saved cards. Leave all
                    # rows due, including those beyond this run's message cap.
                    error = exc.category
                    stop_channel = True
                    break
                except MessageTooLarge:
                    error = MESSAGE_TOO_LARGE
                    identifiers = tuple(event.event_id for event in batch)
                    was_ambiguous = any(
                        event.status == "ambiguous" for event in batch
                    )
                    if identifiers and store.claim_delivery(
                        identifiers,
                        channel.name,
                        statuses=claim_statuses,
                    ):
                        if was_ambiguous:
                            store.mark_delivery(
                                identifiers,
                                channel.name,
                                "ambiguous",
                                error=error,
                            )
                            ambiguous += len(identifiers)
                        else:
                            store.mark_delivery(
                                identifiers,
                                channel.name,
                                "failed",
                                error=error,
                            )
                            failed += len(identifiers)
                    stop_channel = True
                    break
                for group in _group_messages(channel_messages):
                    if stop_channel or messages_sent >= MAX_MESSAGES_PER_CHANNEL:
                        stop_channel = True
                        break
                    if messages_sent + len(group) > MAX_MESSAGES_PER_CHANNEL:
                        break
                    # A create that is cut off by the deadline would end as Unsure.
                    if monotonic() >= deadline - (JIRA_RESERVE_SECONDS if jira_channels else 0):
                        break
                    if pace_needed and interval > 0:
                        remaining = deadline - monotonic()
                        if interval > remaining:
                            stop_channel = True
                            break
                        sleep(interval)
                        if monotonic() >= deadline:
                            stop_channel = True
                            break
                    event_ids = group[0].event_ids
                    covered = [index[value] for value in event_ids if value in index]
                    if not covered:
                        continue
                    claim = DeliveryClaim()
                    if (
                        len(event_ids) == 1
                        and covered[0].kind in NOTICE_KINDS
                    ):
                        claim_statuses = (
                            ("ambiguous",)
                            if covered[0].status == "ambiguous"
                            else ("pending", "failed")
                        )
                        claimed = store.claim_notice(
                            event_ids[0],
                            channel.name,
                            statuses=claim_statuses, claim=claim,
                        )
                    else:
                        claim_statuses = (
                            ("ambiguous",)
                            if batch and batch[0].status == "ambiguous"
                            else ("pending", "failed")
                        )
                        claimed = store.claim_delivery(
                            event_ids, channel.name, statuses=claim_statuses, claim=claim,
                            jira_cve=covered[0].cve_id if jira_channels else None,
                            jira_channels=jira_channels,
                        )
                    if not claimed:
                        # Another run owns these rows, or an earlier notice
                        # for this CVE and channel is still unresolved.
                        continue
                    (
                        delivered,
                        messages_sent,
                        failure,
                        expired,
                        pace_needed,
                    ) = send_messages(
                        group,
                        covered,
                        messages_sent,
                        pace_needed,
                        batch_clients,
                        batch_unassigned,
                    )
                    if expired:
                        # Nothing left this run: undo the claim without an
                        # attempt or a failure.
                        store.release_delivery(claim)
                        stop_channel = True
                        break
                    if failure is not None and failure.deferred:
                        store.release_delivery(claim)
                        error = failure.category
                        stop_channel = True
                        break
                    if failure is not None:
                        # A row that was ambiguous before this attempt may
                        # already have been delivered; a later failure cannot
                        # clear that.
                        was_ambiguous = any(
                            event.status == "ambiguous" for event in covered
                        )
                        if failure.ambiguous or delivered or was_ambiguous:
                            store.mark_delivery(
                                event_ids,
                                channel.name,
                                "ambiguous",
                                error=failure.category,
                                attempts_limit=failure.attempts_limit,
                            )
                            ambiguous += len(event_ids)
                        else:
                            store.mark_delivery(
                                event_ids,
                                channel.name,
                                "failed",
                                error=failure.category,
                                attempts_limit=failure.attempts_limit,
                            )
                            failed += len(event_ids)
                        error = failure.category
                        if failure.one_ticket:
                            continue
                        stop_channel = True
                        break
                    store.mark_delivery(event_ids, channel.name, "sent", jira_ticket=jira_ticket)
                    events_sent += len(event_ids)
        if channel.type == "teams_bot":
            try:
                store.prune_teams_bot_batches(channel.name, channel.options["tenant_id"], channel.options["app_id"])
            except (StateError, ValueError, TypeError, KeyError, AttributeError, RecursionError):
                # Cleanup rolls back separately. Preserve prior outcomes and
                # let other channels continue without replaying sent cards.
                error = error or "Teams bot batch cleanup failed"
        final_status = _channel_status(store, channel.name)
        summaries.append(
            ChannelSummary(
                channel.name,
                channel.type,
                messages=messages_sent,
                events=events_sent,
                failed=failed,
                ambiguous=ambiguous,
                ambiguous_total=final_status.ambiguous,
                given_up=final_status.given_up,
                error=error,
                recipients=tuple(recipient_results),
            )
        )
    return DeliveryReport(tuple(summaries), recovered)


def send_test(
    config: AppConfig,
    http: HttpClient,
    channel_name: str,
    *,
    clock: Callable[[], datetime] = _utc_now,
    timeout_seconds: float = DELIVERY_BUDGET_SECONDS,
) -> TestOutcome:
    channel = channel_map(config.watch.channels).get(channel_name)
    if channel is None:
        raise ConfigurationError(f"unknown watch channel {channel_name!r}")
    if not channel.enabled:
        return TestOutcome(
            channel.name, channel.type, False, "channel is disabled"
        )
    language = channel.language or config.watch.language
    subject, body = test_message(language)
    html = (
        simple_html(language, subject, body)
        if channel.format == "html" and channel.type in EMAIL_CHANNELS
        else ""
    )
    message = OutgoingMessage(
        (int(clock().timestamp() * 1000),) if channel.type == "matrix" else (),
        subject,
        body,
        body,
        html=html,
        content=body,
    )
    recipient_results = []
    try:
        if channel.type == "jira":
            from .jira import Jira

            Jira(channel, http, time.monotonic() + timeout_seconds, time.monotonic).check()
        elif channel.type == "webhook":
            headers: dict[str, str] = {}
            header_name = channel.options.get("header_name")
            if header_name:
                headers[str(header_name)] = _secret(channel, "header_value")
            result = _http_call(
                http,
                "POST",
                _webhook_url(channel),
                headers=headers,
                json_body={
                    "version": WEBHOOK_VERSION,
                    "test": True,
                    "message": body,
                    "events": [],
                },
                timeout=min(timeout_seconds, channel.timeout_seconds),
            )
            if not 200 <= result.status_code < 300:
                raise DeliveryFailure(
                    f"webhook rejected the message: HTTP {result.status_code}"
                )
        else:
            store = None
            if channel.type == "teams_bot":
                if channel.options["recipients"]:
                    store = WatchStore(config.watch.database)
                    store.initialize()
            _send(
                channel,
                message,
                (),
                http,
                min(timeout_seconds, channel.timeout_seconds),
                {},
                store=store,
                deadline=(time.monotonic() + max(1, timeout_seconds)
                          if channel.type == "teams_bot" else None),
                recipient_results=recipient_results,
            )
    except (DeliveryFailure, ConfigurationError) as exc:
        category = exc.category if isinstance(exc, DeliveryFailure) else str(exc)
        return TestOutcome(channel.name, channel.type, False, category, tuple(recipient_results))
    except Exception:
        return TestOutcome(
            channel.name, channel.type, False, "unexpected delivery failure"
        )
    return TestOutcome(channel.name, channel.type, True, recipients=tuple(recipient_results))
