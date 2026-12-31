"""Bounded schema-3 read-only material-event projection, without StateStore."""

from contextlib import contextmanager
import math
from pathlib import Path
import sqlite3
import unicodedata
import uuid

from cvebeacon_extensions.contract import decode_json
from cvebeacon.clients import ClientImpact, ClientImpacts, format_affected_clients
from cvebeacon.identity import MAX_CLIENT_LENGTH
from ..common import AutomationError, digest, regular
from ._sqlite import BoundedConnection


MAX_PAYLOAD = 65536
# Products with hundreds of affected versions carry far more source evidence than
# a message needs. Read a larger stored event, but pass on only what is used.
MAX_STORED = 32 * 1024 * 1024
UNUSED = ("$.evidence", "$.conflicts", "$.vulnerability.summary", "$.vulnerability.references",
          "$.vulnerability.aliases", "$.vulnerability.source_ids", "$.vulnerability.fixed_versions")
EVENT_COLUMNS = {"event_id", "run_id", "occurred_at", "asset_id", "cve_id", "event_type", "fingerprint", "payload_json"}
EVENT_TYPES = {name: "INTEGER" if name == "event_id" else "TEXT" for name in EVENT_COLUMNS}


@contextmanager
def core_reader(filename: Path):
    connection = None
    try:
        regular(filename)
        connection = sqlite3.connect(filename.absolute().as_uri() + "?mode=ro", uri=True, timeout=2, factory=BoundedConnection)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA query_only=ON")
        connection.execute("PRAGMA trusted_schema=OFF")
        connection.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, MAX_STORED)
        connection.setlimit(sqlite3.SQLITE_LIMIT_SQL_LENGTH, MAX_PAYLOAD * 2)
        connection.execute("BEGIN")  # Schema checks and event reads share one read-only snapshot.
        version = connection.execute("SELECT version FROM schema_info LIMIT 2").fetchall()
        if len(version) != 1 or type(version[0][0]) is not int or version[0][0] != 3:
            raise AutomationError("unsupported_core_schema")
        tables = connection.execute("SELECT name,type FROM sqlite_master WHERE name IN ('schema_info','events','runs') LIMIT 4").fetchall()
        if {tuple(row) for row in tables} != {("schema_info", "table"), ("events", "table"), ("runs", "table")}:
            raise AutomationError("unsupported_core_schema")
        columns = connection.execute("PRAGMA table_info(events)").fetchall()
        if ({row[1]: row[2].upper() for row in columns} != EVENT_TYPES
                or [(row[1], row[2].upper(), row[5]) for row in columns if row[5]] != [("event_id", "INTEGER", 1)]):
            raise AutomationError("unsupported_core_schema")
        yield connection
    except (sqlite3.Error, OSError, ValueError) as exc:
        if isinstance(exc, AutomationError):
            raise
        raise AutomationError("core_events_unreadable") from None
    finally:
        if connection is not None:
            connection.close()


def _label(value, maximum=160):
    if not isinstance(value, str):
        return "unknown"
    # Flatten untrusted controls/line breaks; labels cannot inject new alert fields.
    text = "".join(c if unicodedata.category(c)[0] != "C" and unicodedata.category(c) not in {"Zl", "Zp"} else " " for c in value)
    return text[:maximum] or "unknown"


def decode_event(row) -> tuple[str, dict, dict]:
    try:
        row = dict(row)
        for field in ("run_id", "asset_id", "cve_id", "event_type"):
            if row[field] is None:
                raise ValueError()
            row[field] = row[field].decode("utf-8")
        run = str(uuid.UUID(row["run_id"]))
        if run != row["run_id"] or type(row["event_id"]) is not int or row["event_id"] <= 0:
            raise ValueError()
        if row["event_type"] not in {"new", "changed"} or row["payload"] is None:
            raise ValueError()
        payload = decode_json(row["payload"])
        if not isinstance(payload, dict) or not isinstance(payload.get("asset"), dict) or not isinstance(payload.get("vulnerability"), dict):
            raise ValueError()
        applicability = payload.get("applicability")
        if applicability not in {"affected", "not_affected", "needs_review", "coverage_unknown"}:
            raise ValueError()
        return digest((run + ":" + str(row["event_id"])).encode("ascii")), row, payload
    except (ValueError, TypeError, UnicodeError, RecursionError, OverflowError):
        raise AutomationError("invalid_core_event") from None


def render_event(row, client_impacts=None) -> tuple[str, str]:
    key, row, payload = decode_event(row)
    return key, event_text(row, payload, client_impacts)


def event_text(row, payload, client_impacts):
    try:
        applicability = payload["applicability"]
        vulnerability, asset = payload["vulnerability"], payload["asset"]
        score = vulnerability.get("cvss_score")
        cvss = str(score) if type(score) in (int, float) and 0 <= score <= 10 and math.isfinite(score) else "unknown"
        def flag(value):
            return "yes" if value is True else "no" if value is False else "unknown"
        text = ("CVEBeacon vulnerability alert\n"
                + "Asset: " + _label(row["asset_id"]) + "\n"
                + "Component: " + _label(asset.get("product")) + " " + _label(asset.get("version"), 80) + "\n"
                + "Advisory: " + _label(row["cve_id"]) + "\n"
                + "Event: " + row["event_type"] + "\nApplicability: " + applicability + "\nCVSS: " + cvss
                + "\nKEV: CISA=" + flag(vulnerability.get("cisa_kev")) + "; EU=" + flag(vulnerability.get("eu_kev")))
        return with_clients(text, client_impacts) if client_impacts else text
    except (ValueError, TypeError, UnicodeError, RecursionError, OverflowError):
        raise AutomationError("invalid_core_event") from None


def waiting_event(text):
    """Read the fixed, single-line fields saved by this and earlier ledgers."""
    # Labels are flattened before deferral. Discard any old client lines and
    # warnings after KEV, even when retention has removed the original event.
    if not isinstance(text, str):
        raise AutomationError("invalid_waiting_event")
    lines = text.split("\n", 8)
    if len(lines) < 8 or not lines[3].startswith("Advisory: ") or not lines[7].startswith("KEV: "):
        raise AutomationError("invalid_waiting_event")
    identifier = lines[3].removeprefix("Advisory: ")
    return "\n".join(lines[:8]), identifier


def with_clients(text, impacts, warning="", *, limit=None):
    """Optional context must fit alongside the event without adding another part."""
    def fits(value):
        return limit is None or len(value.encode("utf-16-le")) <= 2 * limit

    if warning:
        if not fits(text + "\n" + warning):
            return text.replace("CVEBeacon vulnerability alert", "CVEBeacon · Verify owners", 1)
        text += "\n" + warning
    if not impacts:
        return text
    safe = ClientImpacts(
        tuple(ClientImpact(_label(item.name, MAX_CLIENT_LENGTH), item.assets, item.status) for item in impacts),
        getattr(impacts, "omitted", 0),
    )
    for count in range(min(10, len(safe)), 0, -1):
        message = text + "\n" + format_affected_clients(safe, limit=count)
        if fits(message):
            return message
    return text


def event_batch(connection, cursor_id=0, cursor_run="", limit=64):
    if type(cursor_id) is not int or cursor_id < 0 or not 1 <= limit <= 256:
        raise AutomationError("invalid_notification_cursor")
    if cursor_id:
        anchor = connection.execute("""SELECT 1 FROM events WHERE event_id=? AND run_id=?
            AND typeof(run_id)='text' AND length(CAST(run_id AS BLOB))=36""",
            (cursor_id, cursor_run)).fetchone()
        if anchor is None:
            cursor_id = 0  # Replacement/retention: stable run UUID + event ID still deduplicate known rows.
    # Decode all text one event at a time so invalid UTF-8 cannot abort the page.
    sql = f"""SELECT event_id,run_id,asset_id,cve_id,event_type,
        CASE WHEN length(payload)<=? THEN payload END AS payload FROM (SELECT event_id,
        CASE WHEN typeof(run_id)='text' AND length(CAST(run_id AS BLOB))=36 THEN CAST(run_id AS BLOB) END AS run_id,
        CAST(substr(asset_id,1,161) AS BLOB) AS asset_id,CAST(substr(cve_id,1,161) AS BLOB) AS cve_id,
        CASE WHEN typeof(event_type)='text' AND length(CAST(event_type AS BLOB))<=16
             THEN CAST(event_type AS BLOB) END AS event_type,
        CASE WHEN typeof(payload_json)='text' AND json_valid(payload_json)
             THEN CAST(json_remove(payload_json,{",".join("?" * len(UNUSED))}) AS BLOB) END AS payload
        FROM events WHERE event_id>? ORDER BY event_id LIMIT ?)"""
    while True:
        try:
            return connection.execute(sql, (MAX_PAYLOAD, *UNUSED, cursor_id, limit)).fetchall()
        except sqlite3.DataError:
            # A row above SQLite's own length limit can fail before the CASE.
            # Return a readable prefix without raising the connection limit.
            if limit == 1:
                raise AutomationError("invalid_core_event") from None
            limit //= 2
