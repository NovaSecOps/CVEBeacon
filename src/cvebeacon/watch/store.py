"""Transactional SQLite storage for recently changed CVEs.

Each source keeps its own raw table.  The alert-relevant view of a CVE is
derived from those tables and only its fingerprint is stored in ``watch_view``.
"""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Callable, Iterable, Mapping, Sequence
from contextlib import closing, contextmanager, nullcontext
from dataclasses import dataclass, field, replace
from datetime import date, datetime, timedelta, timezone
from itertools import islice
from pathlib import Path
from typing import Any, Iterator

from ..errors import SourceError, StateError
from . import explorer_index
from .directories import ensure_private_directory
from .chain import (
    chain_hash,
    chain_matches,
    decode_text,
    decoded_row,
    row_id,
)
from .identity import ReportIdentity
from .records import (
    EPSS_BANDS,
    CVSSEntry,
    DeliveryEvent,
    EUVDUpdate,
    InitialDigest,
    KEVFields,
    Product,
    ReportedMark,
    WatchRecord,
    build_view,
    canonical_json,
    cvss_severity_differs,
    display_cvss,
    normalized_cvss,
)
from .reported import (
    NOTICE_KINDS,
    NOTICE_RULE,
    REPORT_CHAIN_FIELDS,
    NoticeDelivery,
    ReportedEntry,
    host_name,
    identity_label,
    normalize_cve_id,
    os_account,
    validate_note,
)
from .rules import (
    EVENT_KINDS,
    AlertSnapshot,
    AlertState,
    Rule,
    evaluate,
    providers_hash,
    rebase_severity,
    rule_hash,
)


SCHEMA_VERSION = 10
_CVE_LIST_SSVC = "CISA Vulnrichment (CVE List SSVC)"
EUVD_MAX_AGE_DAYS = 30
NVD_BATCH = 500
EPSS_WRITE_BATCH = 5000
KEV_CATALOGS = ("cisa", "eu")
VIEW_POLICY_SOURCES = ("cisa_kev", "eu_kev", "euvd", "epss", "cve_list")
VIEW_POLICY_BATCH = 5000
EVALUATION_BATCH = 5000
LOOKUP_RETRY_CAP_HOURS = 168
DELIVERY_MAX_ATTEMPTS = 10
DELIVERY_STATE_SQL = "CASE WHEN d.status='failed' AND d.attempts >= ? THEN 'given_up' ELSE d.status END"
DELIVERY_SELECT_LIMIT = 1000
DELIVERY_RECOVERY_SECONDS = 600
DELIVERY_RETRY_FLOOR = "1970-01-01T00:00:00+00:00"
_LATEST_REPORT_SQL = (
    "SELECT r.id,r.cve_id,r.action,r.by,r.note,r.at,r.user_id,r.username,"
    "r.identity_mode,r.os_account,r.host,r.chain,r.chain_version "
    "FROM watch_report r "
    "WHERE r.action='report' AND NOT EXISTS ("
    "SELECT 1 FROM watch_report x WHERE x.cve_id=r.cve_id AND x.id > r.id)"
)
# The claim uses ``last_error`` to remember that a row was ambiguous before
# this attempt, so a bulk failure can keep it ambiguous without an id list.
_INITIAL_AMBIGUOUS = "__ambiguous_before_retry__"
_RETRY_SECONDS_SQL = (
    "CASE WHEN d.attempts <= 1 THEN 300 "
    "WHEN d.attempts = 2 THEN 600 "
    "WHEN d.attempts = 3 THEN 1200 "
    "WHEN d.attempts = 4 THEN 2400 "
    "WHEN d.attempts = 5 THEN 4800 "
    "WHEN d.attempts = 6 THEN 9600 "
    "WHEN d.attempts = 7 THEN 19200 "
    "ELSE 21600 END"
)
# A failure dated well ahead was saved while the clock was ahead. It is due now.
# The margin keeps the wait for a failure that another run saved after this one started.
_RETRY_DUE_SQL = (
    "(julianday(d.updated_at) + (" + _RETRY_SECONDS_SQL + ")/86400.0 <= julianday(?) "
    f"OR julianday(d.updated_at) > julianday(?) + {DELIVERY_RECOVERY_SECONDS}/86400.0)"
)

# Previous statuses from which each target is allowed. ``sent`` is final and an
# ``ambiguous`` row may only become ``sent`` or stay ``ambiguous``. A claim goes
# to ``sending`` through ``claim_delivery`` rather than ``mark_delivery``.
DELIVERY_PREDECESSORS = {
    "pending": ("sending", "failed"),
    "sending": ("pending", "failed"),
    "sent": ("pending", "sending", "failed", "ambiguous"),
    "failed": ("pending", "sending", "failed"),
    "ambiguous": ("pending", "sending", "failed", "ambiguous"),
}


class _ClaimConflict(Exception):
    """Another run already owns at least one row in this claim."""


@dataclass(slots=True)
class DeliveryClaim:
    """Previous delivery state for a bounded group, captured inside the claim transaction."""

    rows: list[sqlite3.Row] = field(default_factory=list, repr=False)

    def capture(self, db, channel, identifiers, stamp):
        self.rows = db.execute(
            "SELECT status,last_error,first_attempt_at,updated_at,channel,event_id,? "
            "FROM watch_delivery WHERE channel=? AND event_id IN (SELECT value FROM json_each(?))",
            (stamp, channel, json.dumps(identifiers)),
        ).fetchall()


_NVD_CONTENT_COLUMNS = (
    "published",
    "last_modified",
    "status",
    "description",
    "source_identifier",
    "cvss_json",
    "cwes_json",
    "products_json",
    "references_json",
    "ssvc_exploitation",
    "cisa_kev_added",
    "cisa_kev_due",
    "cisa_required_action",
    "cisa_ransomware",
)

_NVD_INSERT_COLUMNS = ("cve_id", *_NVD_CONTENT_COLUMNS, "first_seen", "updated_at")
_NVD_INSERT = (
    f"INSERT INTO watch_cve({','.join(_NVD_INSERT_COLUMNS)}) "
    f"VALUES ({','.join('?' for _ in _NVD_INSERT_COLUMNS)})"
)
# Updating either score column fires the explorer projection trigger.
_NVD_DETAILS = tuple(key for key in _NVD_CONTENT_COLUMNS if key not in ("cvss_json", "ssvc_exploitation"))
_NVD_VIEW_COLUMNS = (
    "status", "cvss_json", "ssvc_exploitation", "cisa_kev_added", "cisa_kev_due",
    "cisa_required_action", "cisa_ransomware",
)


def _nvd_update(columns):
    return "UPDATE watch_cve SET " + ",".join(f"{key}=?" for key in columns) + ",updated_at=? WHERE cve_id=?"


_SCHEMA_THROUGH_8 = (
    """CREATE TABLE IF NOT EXISTS watch_origin (
        cve_id TEXT PRIMARY KEY, source TEXT NOT NULL
    )""",
    """CREATE TABLE IF NOT EXISTS watch_euvd_override (
        cve_id TEXT PRIMARY KEY, items_json TEXT NOT NULL, checked_at TEXT NOT NULL
    )""",
    """CREATE TABLE IF NOT EXISTS watch_initial_cve (
        cve_id TEXT PRIMARY KEY, source TEXT NOT NULL
    )""",

    """CREATE TABLE IF NOT EXISTS watch_source_check (
        cve_id TEXT NOT NULL, source TEXT NOT NULL, present INTEGER,
        checked_at TEXT NOT NULL, error TEXT,
        PRIMARY KEY(cve_id,source)
    )""",
    """CREATE TABLE IF NOT EXISTS watch_provider (
        cve_id TEXT NOT NULL, source TEXT NOT NULL,
        record_json TEXT NOT NULL, payload_json TEXT NOT NULL,
        source_updated TEXT, checked_at TEXT NOT NULL,
        PRIMARY KEY(cve_id,source)
    )""",
    """CREATE TABLE IF NOT EXISTS watch_search (
        cve_id TEXT NOT NULL, source TEXT NOT NULL, text TEXT NOT NULL,
        PRIMARY KEY(cve_id,source)
    )""",
    """CREATE TABLE IF NOT EXISTS watch_meta (
        key TEXT PRIMARY KEY,
        value TEXT NOT NULL
    )""",
    """CREATE TABLE IF NOT EXISTS watch_cve (
        cve_id TEXT PRIMARY KEY,
        published TEXT,
        last_modified TEXT,
        status TEXT NOT NULL CHECK(status IN ('published','rejected','reserved')),
        description TEXT,
        source_identifier TEXT,
        cvss_json TEXT NOT NULL,
        cwes_json TEXT NOT NULL,
        products_json TEXT NOT NULL,
        references_json TEXT NOT NULL,
        ssvc_exploitation TEXT CHECK(ssvc_exploitation IN ('none','poc','active') OR ssvc_exploitation IS NULL),
        cisa_kev_added TEXT,
        cisa_kev_due TEXT,
        cisa_required_action TEXT,
        cisa_ransomware TEXT,
        first_seen TEXT NOT NULL,
        updated_at TEXT NOT NULL
    )""",
    "CREATE INDEX IF NOT EXISTS watch_cve_ssvc ON watch_cve(ssvc_exploitation)",
    """CREATE TABLE IF NOT EXISTS watch_euvd_item (
        euvd_id TEXT PRIMARY KEY,
        cve_ids_json TEXT NOT NULL,
        date_updated TEXT,
        score REAL,
        version TEXT,
        vector TEXT,
        exploited_since TEXT,
        vendors_json TEXT NOT NULL,
        seen_at TEXT NOT NULL
    )""",
    """CREATE TABLE IF NOT EXISTS watch_euvd_alias (
        cve_id TEXT NOT NULL,
        euvd_id TEXT NOT NULL,
        PRIMARY KEY(cve_id, euvd_id),
        FOREIGN KEY(euvd_id) REFERENCES watch_euvd_item(euvd_id) ON DELETE CASCADE
    )""",
    "CREATE INDEX IF NOT EXISTS watch_euvd_alias_euvd ON watch_euvd_alias(euvd_id)",
    """CREATE TABLE IF NOT EXISTS watch_euvd_scan (
        euvd_id TEXT PRIMARY KEY,
        page INTEGER NOT NULL
    )""",
    "CREATE INDEX IF NOT EXISTS watch_euvd_scan_page ON watch_euvd_scan(page)",
    """CREATE TABLE IF NOT EXISTS watch_kev (
        catalog TEXT NOT NULL CHECK(catalog IN ('cisa','eu')),
        cve_id TEXT NOT NULL,
        date_added TEXT,
        due_date TEXT,
        required_action TEXT,
        ransomware TEXT,
        PRIMARY KEY(catalog, cve_id)
    )""",
    "CREATE INDEX IF NOT EXISTS watch_kev_cve ON watch_kev(cve_id)",
    """CREATE TABLE IF NOT EXISTS watch_epss (
        cve_id TEXT PRIMARY KEY,
        epss REAL NOT NULL,
        percentile REAL NOT NULL,
        score_date TEXT NOT NULL
    )""",
    """CREATE TABLE IF NOT EXISTS watch_view (
        cve_id TEXT PRIMARY KEY,
        fingerprint TEXT NOT NULL,
        updated_at TEXT NOT NULL
    )""",
    """CREATE TABLE IF NOT EXISTS watch_touched (
        cve_id TEXT PRIMARY KEY,
        touched_at TEXT NOT NULL
    )""",
    """CREATE TABLE IF NOT EXISTS watch_lookup (
        cve_id TEXT PRIMARY KEY,
        attempts INTEGER NOT NULL DEFAULT 0,
        next_attempt_at TEXT NOT NULL,
        last_error TEXT
    )""",
    "CREATE INDEX IF NOT EXISTS watch_lookup_due ON watch_lookup(next_attempt_at)",
    """CREATE TABLE IF NOT EXISTS watch_alert_state (
        rule TEXT NOT NULL,
        cve_id TEXT NOT NULL,
        first_matched_at TEXT NOT NULL,
        snapshot_json TEXT NOT NULL,
        rule_hash TEXT NOT NULL,
        providers_hash TEXT NOT NULL,
        PRIMARY KEY(rule, cve_id)
    )""",
    """CREATE TABLE IF NOT EXISTS watch_event (
        id INTEGER PRIMARY KEY,
        rule TEXT NOT NULL,
        cve_id TEXT NOT NULL,
        kind TEXT NOT NULL,
        reasons_json TEXT NOT NULL,
        details_json TEXT NOT NULL DEFAULT '{}',
        occurrence TEXT NOT NULL,
        initial INTEGER NOT NULL,
        created_at TEXT NOT NULL,
        UNIQUE(rule, cve_id, kind, occurrence)
    )""",
    """CREATE TABLE IF NOT EXISTS watch_delivery (
        event_id INTEGER NOT NULL,
        channel TEXT NOT NULL,
        status TEXT NOT NULL CHECK(status IN ('pending','sending','sent','failed','ambiguous')),
        attempts INTEGER NOT NULL DEFAULT 0,
        last_error TEXT,
        first_attempt_at TEXT,
        updated_at TEXT NOT NULL,
        PRIMARY KEY(event_id, channel)
    )""",
    """CREATE TABLE IF NOT EXISTS watch_report (
        id INTEGER PRIMARY KEY,
        cve_id TEXT NOT NULL,
        action TEXT NOT NULL CHECK(action IN ('report','unreport')),
        by TEXT NOT NULL,
        user_id INTEGER,
        username TEXT,
        identity_mode TEXT CHECK(identity_mode IN ('open','registered','authenticated') OR identity_mode IS NULL),
        os_account TEXT,
        host TEXT,
        note TEXT,
        at TEXT NOT NULL,
        chain TEXT,
        chain_version INTEGER NOT NULL DEFAULT 1 CHECK(chain_version IN (0,1))
    )""",
    "CREATE INDEX IF NOT EXISTS watch_event_created ON watch_event(created_at, id)",
    "CREATE INDEX IF NOT EXISTS watch_delivery_status ON watch_delivery(status)",
    "CREATE INDEX IF NOT EXISTS watch_report_cve ON watch_report(cve_id, id)",
)
_SCHEMA_9 = (
    """CREATE TABLE IF NOT EXISTS watch_teams_bot_conversation (
        tenant_id TEXT NOT NULL, app_id TEXT NOT NULL, recipient TEXT NOT NULL,
        service_url TEXT NOT NULL, conversation_id TEXT NOT NULL,
        PRIMARY KEY(tenant_id, app_id, recipient, service_url)
    )""",
    """CREATE TABLE IF NOT EXISTS watch_teams_bot_delivery (
        channel TEXT NOT NULL, tenant_id TEXT NOT NULL, app_id TEXT NOT NULL,
        recipient TEXT NOT NULL, message_key TEXT NOT NULL,
        status TEXT NOT NULL CHECK(status IN ('pending','sending','sent','failed','ambiguous')),
        attempts INTEGER NOT NULL DEFAULT 0, last_error TEXT,
        not_before REAL NOT NULL DEFAULT 0, updated_at TEXT NOT NULL,
        PRIMARY KEY(channel, tenant_id, app_id, recipient, message_key)
    )""",
    "CREATE INDEX IF NOT EXISTS watch_teams_bot_delivery_status ON watch_teams_bot_delivery(status, updated_at)",
    """CREATE TABLE IF NOT EXISTS watch_teams_bot_batch (
        channel TEXT NOT NULL, tenant_id TEXT NOT NULL, app_id TEXT NOT NULL,
        batch_key TEXT NOT NULL, event_ids_json TEXT NOT NULL, messages_json TEXT NOT NULL,
        PRIMARY KEY(channel, tenant_id, app_id, batch_key)
    )""",
    "CREATE INDEX IF NOT EXISTS watch_teams_bot_batch_scope ON watch_teams_bot_batch(channel, tenant_id, app_id)",
)
_SCHEMA_10 = (
    """CREATE TABLE IF NOT EXISTS watch_initial_ssvc (
        cve_id TEXT PRIMARY KEY, status TEXT NOT NULL CHECK(status IN ('poc','active'))
    )""",
) + explorer_index.SCHEMA
_SCHEMA = _SCHEMA_THROUGH_8 + _SCHEMA_9 + _SCHEMA_10


_TEAMS_BOT_COLUMNS = {
    "watch_teams_bot_conversation": {"tenant_id", "app_id", "recipient", "service_url", "conversation_id"},
    "watch_teams_bot_delivery": {"channel", "tenant_id", "app_id", "recipient", "message_key", "status",
                                "attempts", "last_error", "not_before", "updated_at"},
    "watch_teams_bot_batch": {"channel", "tenant_id", "app_id", "batch_key", "event_ids_json", "messages_json"},
}


@dataclass(frozen=True, slots=True)
class StepCounts:
    new: int = 0
    changed: int = 0
    unchanged: int = 0
    new_ids: tuple[str, ...] = ()
    changed_ids: tuple[str, ...] = ()
    touched_ids: tuple[str, ...] = ()

    @property
    def total(self) -> int:
        return self.new + self.changed + self.unchanged


@dataclass(frozen=True, slots=True)
class EpssLoadResult:
    rows: int = 0
    batches: int = 0
    changed_ids: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class LookupRow:
    cve_id: str
    attempts: int
    next_attempt_at: str
    last_error: str | None = None


@dataclass(frozen=True, slots=True)
class EvaluationResult:
    evaluated: int = 0
    events: int = 0
    by_kind: tuple[tuple[str, int], ...] = ()
    initial_sync_pending: bool = False


@dataclass(frozen=True, slots=True)
class WatchEventRow:
    id: int
    rule: str
    cve_id: str
    kind: str
    reasons: tuple[str, ...]
    initial: bool
    created_at: str
    details: Mapping[str, Any] = field(default_factory=dict)
    published: str | None = None
    first_seen: str | None = None
    cvss_scores: tuple[CVSSEntry, ...] = ()

    @property
    def cvss_severity_differs(self) -> bool:
        return cvss_severity_differs(self.cvss_scores)


@dataclass(frozen=True, slots=True)
class DeliveryStatusRow:
    channel: str
    pending: int = 0
    sending: int = 0
    failed: int = 0
    given_up: int = 0
    ambiguous: int = 0
    last_success: str | None = None


@dataclass(frozen=True, slots=True)
class DeliveryRow:
    event_id: int
    channel: str
    status: str
    attempts: int
    last_error: str | None = None
    updated_at: str | None = None


@dataclass(frozen=True, slots=True)
class EventDeliveries:
    rows: tuple[DeliveryRow, ...] = ()
    total: int = 0

    @property
    def truncated(self) -> bool:
        return self.total > len(self.rows)


@dataclass(frozen=True, slots=True)
class ReportOutcome:
    """The result of recording or withdrawing one client-report mark."""

    entry: ReportedEntry | None = None
    changed: bool = False
    event_id: int | None = None
    channels: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class _ViewCounts:
    new: int = 0
    changed: int = 0
    unchanged: int = 0
    new_ids: tuple[str, ...] = ()
    changed_ids: tuple[str, ...] = ()


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _timestamp(clock: Callable[[], datetime]) -> str:
    value = clock()
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc).isoformat()


def _clock_value(clock: Callable[[], datetime]) -> datetime:
    value = clock()
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def _nvd_content(record: WatchRecord) -> dict[str, Any]:
    return {
        "published": record.published,
        "last_modified": record.last_modified,
        "status": record.status,
        "description": record.description,
        "source_identifier": record.source_identifier,
        "cvss_json": record.cvss_json,
        "cwes_json": record.cwes_json,
        "products_json": record.products_json,
        "references_json": record.references_json,
        "ssvc_exploitation": record.ssvc_exploitation,
        "cisa_kev_added": record.cisa_kev_added,
        "cisa_kev_due": record.cisa_kev_due,
        "cisa_required_action": record.cisa_required_action,
        "cisa_ransomware": record.cisa_ransomware,
    }


def _vendors_json(vendors: Iterable[Product]) -> str:
    unique: dict[tuple[str, str], Product] = {}
    for item in vendors:
        vendor = item.vendor.strip()
        product = item.product.strip()
        if vendor or product:
            unique.setdefault(
                (vendor.casefold(), product.casefold()), Product(vendor, product)
            )
    return canonical_json(
        [unique[key].as_dict() for key in sorted(unique)[:50]]
    )


def _euvd_from_row(row: Mapping[str, Any]) -> EUVDUpdate:
    try:
        cve_ids = tuple(json.loads(row["cve_ids_json"]))
        vendors = tuple(Product(**item) for item in json.loads(row["vendors_json"]))
        version = row["version"]
        score = row["score"]
        cvss = None
        if score is not None and version is not None:
            cvss = CVSSEntry("euvd", "euvd", version, score, row["vector"])
        return EUVDUpdate(
            cve_ids,
            row["euvd_id"],
            row["exploited_since"],
            cvss,
            row["date_updated"],
            vendors,
        )
    except (TypeError, ValueError, KeyError) as exc:
        raise StateError("watch database contains an invalid EUVD item") from exc


def _kev_tuple(row: Mapping[str, Any]) -> tuple[str | None, ...]:
    return (
        row["date_added"],
        row["due_date"],
        row["required_action"],
        row["ransomware"],
    )


def _alert_columns_current(db: sqlite3.Connection) -> bool:
    alert = {row["name"] for row in db.execute("PRAGMA table_info(watch_alert_state)")}
    event = {row["name"] for row in db.execute("PRAGMA table_info(watch_event)")}
    return {"rule_hash", "providers_hash"} <= alert and "occurrence" in event


def _euvd_covers_observation(updated, scoped_updated, checked_at):
    if not updated:
        return False
    def timestamp(value):
        parsed = datetime.fromisoformat(value.replace('Z', '+00:00'))
        return parsed.replace(tzinfo=parsed.tzinfo or timezone.utc).astimezone(timezone.utc)
    try:
        return timestamp(updated) >= timestamp(scoped_updated or checked_at)
    except (TypeError, ValueError, AttributeError):
        return False


class WatchStore:
    def __init__(self, path: str | Path, *, clock: Callable[[], datetime] = _utc_now) -> None:
        self.path = Path(path)
        self._clock = clock

    def _connect(self, *, create: bool = True) -> sqlite3.Connection:
        try:
            if create:
                ensure_private_directory(self.path.parent)
            connection = sqlite3.connect(
                f"{self.path.resolve().as_uri()}?mode={'rwc' if create else 'rw'}",
                uri=True,
                timeout=30,
            )
            connection.row_factory = sqlite3.Row
            connection.execute("PRAGMA journal_mode = WAL")
            connection.execute("PRAGMA foreign_keys = ON")
            return connection
        except (sqlite3.Error, OSError, ValueError) as exc:
            raise StateError(f"cannot open watch database {self.path}: {exc}") from exc

    def _connect_readonly(self) -> sqlite3.Connection:
        try:
            connection = sqlite3.connect(
                f"{self.path.resolve().as_uri()}?mode=ro",
                uri=True,
                timeout=30,
            )
            connection.row_factory = sqlite3.Row
            return connection
        except (sqlite3.Error, OSError, ValueError) as exc:
            raise StateError(
                f"cannot read watch database {self.path}: {exc}"
            ) from exc

    @contextmanager
    def transaction(self, *, create: bool = True) -> Iterator[sqlite3.Connection]:
        connection = self._connect(create=create)
        try:
            connection.execute("BEGIN IMMEDIATE")
            yield connection
            connection.commit()
        except sqlite3.Error as exc:
            connection.rollback()
            raise StateError(f"watch transaction failed: {exc}") from exc
        except Exception:
            connection.rollback()
            raise
        finally:
            connection.close()

    @contextmanager
    def read(self) -> Iterator[sqlite3.Connection]:
        """Read a snapshot without migration, disk creation or a writer lock.

        Schema-7 reads get empty TEMP overlays for the newly added tables.
        Existing tables and data are never shadowed or repaired by a page.
        """
        missing = not self.path.exists()
        db = sqlite3.connect(":memory:") if missing else self._connect_readonly()
        db.row_factory = sqlite3.Row
        try:
            if missing:
                self._ensure_schema(db, _timestamp(self._clock))
                db.commit()
                db.execute("BEGIN")
            else:
                db.execute("BEGIN")
                existing = {row[0] for row in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
                meta = dict(db.execute("SELECT key,value FROM watch_meta WHERE key IN ('schema_version','provider_storage')")) if 'watch_meta' in existing else {}
                if meta.get('provider_storage') != 'sparse-v1':
                    overlays = {'watch_origin','watch_provider','watch_search','watch_source_check',
                                'watch_euvd_override','watch_initial_cve'}
                    for statement in _SCHEMA:
                        if statement.startswith("CREATE TABLE IF NOT EXISTS "):
                            name = statement.split()[5]
                            if name in overlays and name not in existing:
                                db.execute(statement.replace("CREATE TABLE", "CREATE TEMP TABLE", 1))
            yield db
        except sqlite3.Error as exc:
            raise StateError(f"watch read failed: {exc}") from exc
        finally:
            db.rollback()
            db.close()

    def initialize(self, *, create: bool = True) -> None:
        if self.path.is_file():
            with closing(self._connect_readonly()) as db:
                try:
                    meta = dict(db.execute(
                        "SELECT key,value FROM watch_meta WHERE key IN "
                        "('schema_version','provider_storage','teams_bot_storage','explorer_storage')"
                    ))
                except sqlite3.Error:
                    meta = {}
                if (
                    meta.get("schema_version") == str(SCHEMA_VERSION)
                    and meta.get("provider_storage") == "sparse-v1"
                    and meta.get("teams_bot_storage") == "durable-v1"
                    and meta.get("explorer_storage") == explorer_index.STORAGE
                    and self._storage_columns_present(db, _TEAMS_BOT_COLUMNS)
                ):
                    if not _alert_columns_current(db):
                        raise StateError("watch database was created by a pre-release build; delete it and run `watch sync` again")
                    return
        with self.transaction(create=create) as db:
            self._ensure_schema(db, _timestamp(self._clock))

    @classmethod
    def _ensure_schema(cls, db: sqlite3.Connection, now: str) -> None:
        db.execute(
            "CREATE TABLE IF NOT EXISTS watch_meta ("
            "key TEXT PRIMARY KEY, value TEXT NOT NULL)"
        )
        rows = db.execute("SELECT value FROM watch_meta WHERE key='schema_version'").fetchall()
        if len(rows) > 1:
            raise StateError("ambiguous watch schema metadata; expected one version row")
        if not rows:
            for statement in _SCHEMA:
                db.execute(statement)
            cls._ensure_teams_bot_schema(db)
            db.execute(
                "INSERT INTO watch_meta(key,value) VALUES ('schema_version',?)",
                (str(SCHEMA_VERSION),),
            )
            db.execute(
                "INSERT INTO watch_meta(key,value) VALUES "
                "('report_legacy_max_id','0')"
            )
            cls._ensure_search(db)
            explorer_index.initialize(db)
            cls._set_meta(db, {"provider_storage": "sparse-v1"})
            return
        version = rows[0]["value"]
        if version not in {"1", "2", "3", "4", "5", "6", "7", "8", "9", "10"}:
            raise StateError(f"unsupported watch schema version {version}")
        if version != "1" and not _alert_columns_current(db):
            # Pre-release builds wrote schema 2 without these columns. They are
            # not migrated; the operator deletes the file and resyncs.
            raise StateError(
                "watch database was created by a pre-release build; "
                "delete it and run `watch sync` again"
            )
        version_number = int(version)
        for minimum, table, column in (
            (2, "watch_euvd_item", "vendors_json"),
            (3, "watch_event", "details_json"),
            (4, "watch_delivery", "first_attempt_at"),
        ):
            if version_number < minimum:
                continue
            columns = {
                row["name"]
                for row in db.execute(f"PRAGMA table_info({table})")
            }
            if columns and column not in columns:
                raise StateError(
                    "watch database cannot be migrated from schema "
                    f"{version}: missing {table}.{column}"
                )
        for statement in _SCHEMA_THROUGH_8:
            db.execute(statement)
        if version == "1":
            columns = {
                row["name"]
                for row in db.execute("PRAGMA table_info(watch_euvd_item)")
            }
            if "vendors_json" not in columns:
                db.execute(
                    "ALTER TABLE watch_euvd_item ADD COLUMN "
                    "vendors_json TEXT NOT NULL DEFAULT '[]'"
                )
            # P1a stored its touch queue but never evaluated it. No rules
            # existed, so there is no evaluation obligation to carry forward.
            db.execute("DELETE FROM watch_touched")
            meta = {
                row["key"]: row["value"]
                for row in db.execute("SELECT key,value FROM watch_meta")
            }
            if "initial_mode" in meta and "initial_evaluated_at" not in meta:
                db.execute(
                    "INSERT INTO watch_meta(key,value) VALUES ('initial_evaluated_at',?)",
                    (meta.get("initialized_at") or now,),
                )
            # P1a stored EUVD items without vendor names and never re-read them.
            # Rewinding the cursor makes the next sync re-read the initial window.
            if meta.get("initial_window_start") and meta.get("euvd_cursor"):
                db.execute(
                    "UPDATE watch_meta SET value=? WHERE key='euvd_cursor'",
                    (meta["initial_window_start"],),
                )
        if version in {"1", "2"}:
            cls._migrate_event_details(db)
            cls._migrate_delivery_statuses(db)
        elif version == "3":
            columns = {
                row["name"]
                for row in db.execute("PRAGMA table_info(watch_delivery)")
            }
            if "first_attempt_at" not in columns:
                db.execute(
                    "ALTER TABLE watch_delivery ADD COLUMN first_attempt_at TEXT"
                )
        if version in {"1", "2", "3", "4", "5", "6"}:
            cls._migrate_report_identity(db, version)
        # Existing NVD and EUVD data stay in their original tables. No row
        # rebuild, JSON validation, provider copy or search backfill is needed.
        # Extra legacy columns are deliberately left untouched.
        storage = db.execute("SELECT value FROM watch_meta WHERE key='provider_storage'").fetchone()
        if version == "8" and (storage is None or storage[0] != 'sparse-v1'):
            # Recover the pre-release provider-copy layout without retaining
            # duplicated NVD payloads. Normal schema-7 upgrades skip this path.
            for provider in db.execute("SELECT cve_id,record_json FROM watch_provider WHERE source='nvd'"):
                identifier = provider['cve_id']
                try:
                    content = json.loads(provider['record_json'])
                    record = cls._record({'cve_id': identifier, **content})
                except (TypeError, ValueError, StateError) as exc:
                    raise StateError(f"invalid pre-release NVD provider for {identifier}; restore or repair it before upgrading") from exc
                restored = _nvd_content(record)
                assignments = ','.join(name + '=?' for name in _NVD_CONTENT_COLUMNS)
                db.execute(f"UPDATE watch_cve SET {assignments} WHERE cve_id=?", (*[restored[name] for name in _NVD_CONTENT_COLUMNS], identifier))
            db.execute("INSERT OR IGNORE INTO watch_origin SELECT c.cve_id,min(p.source) FROM watch_cve c JOIN watch_provider p ON p.cve_id=c.cve_id WHERE NOT EXISTS(SELECT 1 FROM watch_provider n WHERE n.cve_id=c.cve_id AND n.source='nvd') GROUP BY c.cve_id")
            db.execute("DELETE FROM watch_provider WHERE source='nvd'")
            db.execute("DELETE FROM watch_search WHERE cve_id NOT IN (SELECT cve_id FROM watch_provider)")
        if "source" not in {row["name"] for row in db.execute("PRAGMA table_info(watch_search)")}:
            for name in ("insert", "delete", "update"):
                db.execute(f"DROP TRIGGER IF EXISTS watch_search_{name}")
            db.execute("DROP TABLE IF EXISTS watch_fts")
            db.execute("DROP TABLE watch_search")
            db.execute(next(item for item in _SCHEMA if "CREATE TABLE IF NOT EXISTS watch_search (" in item))
            from .cve_list import description_text
            for row in db.execute("SELECT cve_id,source,payload_json FROM watch_provider"):
                payload = json.loads(row["payload_json"])
                text = description_text(payload) if row["source"] == "cve_list" else payload.get("description") or ""
                db.execute("INSERT INTO watch_search VALUES (?,?,?)", (row["cve_id"], row["source"], text))
        cls._ensure_search(db)
        for statement in _SCHEMA_9:
            db.execute(statement)
        cls._ensure_teams_bot_schema(db)
        for statement in _SCHEMA_10:
            db.execute(statement)
        if version_number < 10:
            cls._backfill_vulnrichment(db, now)
        explorer_index.initialize(db)
        cls._set_meta(db, {"schema_version": str(SCHEMA_VERSION), "provider_storage": "sparse-v1"})

    @staticmethod
    def _backfill_vulnrichment(db, now):
        from .cve_list import vulnrichment_exploitation

        db.execute("CREATE TEMP TABLE recovered_ssvc(cve_id TEXT PRIMARY KEY, status TEXT NOT NULL)")
        for row in db.execute(
            "SELECT cve_id,payload_json FROM watch_provider WHERE source='cve_list' "
            "AND json_extract(record_json,'$.ssvc_exploitation') IS NULL "
            "AND instr(lower(payload_json), '\"ssvc\"') > 0 ORDER BY cve_id"
        ):
            status = vulnrichment_exploitation(json.loads(row["payload_json"]))
            if status is not None:
                db.execute("INSERT INTO recovered_ssvc VALUES (?,?)", (row["cve_id"], status))
        db.execute(
            "UPDATE watch_provider AS p SET record_json=json_set(record_json,'$.ssvc_exploitation',"
            "(SELECT status FROM recovered_ssvc WHERE cve_id=p.cve_id)) "
            "WHERE p.source='cve_list' AND p.cve_id IN (SELECT cve_id FROM recovered_ssvc)"
        )
        db.execute("INSERT OR IGNORE INTO watch_initial_ssvc SELECT cve_id,status FROM recovered_ssvc "
                   "WHERE status IN ('poc','active')")
        db.execute("INSERT OR IGNORE INTO watch_touched SELECT cve_id,? FROM recovered_ssvc "
                   "WHERE status IN ('poc','active')", (now,))
        db.execute("DROP TABLE recovered_ssvc")

    @staticmethod
    def _ensure_search(db: sqlite3.Connection) -> None:
        existed = db.execute("SELECT 1 FROM sqlite_master WHERE name='watch_fts'").fetchone() is not None
        try:
            db.execute("CREATE VIRTUAL TABLE IF NOT EXISTS watch_fts USING fts5(cve_id UNINDEXED,text,content='watch_search',content_rowid='rowid')")
        except sqlite3.OperationalError as exc:
            if "no such module" in str(exc).lower():
                return
            raise
        for name, event, action in (
            ("insert", "INSERT", "INSERT INTO watch_fts(rowid,cve_id,text) VALUES (new.rowid,new.cve_id,new.text);"),
            ("delete", "DELETE", "INSERT INTO watch_fts(watch_fts,rowid,cve_id,text) VALUES ('delete',old.rowid,old.cve_id,old.text);"),
            ("update", "UPDATE", "INSERT INTO watch_fts(watch_fts,rowid,cve_id,text) VALUES ('delete',old.rowid,old.cve_id,old.text); INSERT INTO watch_fts(rowid,cve_id,text) VALUES (new.rowid,new.cve_id,new.text);"),
        ):
            db.execute(f"CREATE TRIGGER IF NOT EXISTS watch_search_{name} AFTER {event} ON watch_search BEGIN {action} END")
        if not existed and db.execute("SELECT 1 FROM watch_search LIMIT 1").fetchone():
            db.execute("INSERT INTO watch_fts(watch_fts) VALUES ('rebuild')")

    @staticmethod
    def _storage_columns_present(db: sqlite3.Connection, required: Mapping[str, set[str]]) -> bool:
        return all(
            expected <= {row["name"] for row in db.execute(f"PRAGMA table_info({table})")}
            for table, expected in required.items()
        )

    @classmethod
    def _ensure_teams_bot_schema(cls, db: sqlite3.Connection) -> None:
        """Validate bot tables after the schema 8 to 9 migration."""
        if not cls._storage_columns_present(db, _TEAMS_BOT_COLUMNS):
            raise StateError("unsupported Teams bot storage layout; refusing to skip migration")
        db.execute(
            "INSERT INTO watch_meta(key,value) VALUES ('teams_bot_storage','durable-v1') "
            "ON CONFLICT(key) DO UPDATE SET value=excluded.value"
        )

    @staticmethod
    def _migrate_event_details(db: sqlite3.Connection) -> None:
        columns = {
            row["name"] for row in db.execute("PRAGMA table_info(watch_event)")
        }
        if "details_json" not in columns:
            db.execute(
                "ALTER TABLE watch_event ADD COLUMN "
                "details_json TEXT NOT NULL DEFAULT '{}'"
            )

    @staticmethod
    def _migrate_delivery_statuses(db: sqlite3.Connection) -> None:
        """Rebuild the delivery table with the version 3 status set."""
        db.execute("DROP TABLE IF EXISTS watch_delivery_v3")
        db.execute(
            "CREATE TABLE watch_delivery_v3 ("
            "event_id INTEGER NOT NULL,"
            "channel TEXT NOT NULL,"
            "status TEXT NOT NULL CHECK(status IN "
            "('pending','sending','sent','failed','ambiguous')),"
            "attempts INTEGER NOT NULL DEFAULT 0,"
            "last_error TEXT,"
            "first_attempt_at TEXT,"
            "updated_at TEXT NOT NULL,"
            "PRIMARY KEY(event_id, channel))"
        )
        db.execute(
            "INSERT OR IGNORE INTO watch_delivery_v3"
            "(event_id,channel,status,attempts,last_error,first_attempt_at,updated_at) "
            "SELECT event_id,channel,status,attempts,last_error,NULL,updated_at "
            "FROM watch_delivery"
        )
        db.execute("DROP TABLE watch_delivery")
        db.execute("ALTER TABLE watch_delivery_v3 RENAME TO watch_delivery")
        db.execute(
            "CREATE INDEX IF NOT EXISTS watch_delivery_status "
            "ON watch_delivery(status)"
        )

    @staticmethod
    def _migrate_report_identity(
        db: sqlite3.Connection, version: str
    ) -> None:
        """Add identity/chain columns without ever rewriting a stored chain.

        The legacy boundary is recorded once in ``watch_meta``. A genuine
        pre-identity table has no ``chain`` column; its rows become
        ``chain_version=0`` and the boundary is their maximum id. A table that
        already has a chain column is identity-era: it gains
        ``chain_version=1`` and missing or empty hashes are damage, never a
        legacy exemption. If a boundary exists but the chain column does not,
        the migration refuses rather than recreating legacy history.
        """
        columns = {
            row["name"] for row in db.execute("PRAGMA table_info(watch_report)")
        }
        boundary_row = db.execute(
            "SELECT value FROM watch_meta WHERE key='report_legacy_max_id'"
        ).fetchone()
        boundary = None if boundary_row is None else boundary_row["value"]
        had_chain = "chain" in columns
        for name, definition in (
            ("user_id", "INTEGER"),
            ("username", "TEXT"),
            ("identity_mode", "TEXT"),
            ("os_account", "TEXT"),
            ("host", "TEXT"),
        ):
            if name not in columns:
                db.execute(f"ALTER TABLE watch_report ADD COLUMN {name} {definition}")
        if not had_chain:
            if version != "5":
                raise StateError(
                    "watch_report has no chain column on schema version "
                    f"{version}; refusing to guess its history"
                )
            if boundary is not None:
                raise StateError(
                    "report legacy boundary exists but the chain column is "
                    "missing; refusing to recreate legacy history"
                )
            db.execute("ALTER TABLE watch_report ADD COLUMN chain TEXT")
            db.execute(
                "ALTER TABLE watch_report ADD COLUMN "
                "chain_version INTEGER NOT NULL DEFAULT 0"
            )
            maximum = db.execute(
                "SELECT COALESCE(MAX(id),0) FROM watch_report"
            ).fetchone()[0]
            db.execute(
                "INSERT INTO watch_meta(key,value) VALUES "
                "('report_legacy_max_id',?)",
                (str(int(maximum)),),
            )
            return
        if "chain_version" not in columns:
            db.execute(
                "ALTER TABLE watch_report ADD COLUMN "
                "chain_version INTEGER NOT NULL DEFAULT 1"
            )
        if boundary is None:
            legacy = db.execute(
                "SELECT COUNT(*) FROM watch_report WHERE chain_version=0"
            ).fetchone()[0]
            if legacy:
                raise StateError(
                    "report legacy rows have no recorded boundary; refusing to "
                    "guess their history"
                )
            db.execute(
                "INSERT INTO watch_meta(key,value) VALUES "
                "('report_legacy_max_id','0')"
            )

    def metadata(self) -> dict[str, str]:
        with self.read() as db:
            return {row["key"]: row["value"] for row in db.execute("SELECT key,value FROM watch_meta")}

    @staticmethod
    def _set_meta(db: sqlite3.Connection, values: Mapping[str, str]) -> None:
        for key, value in values.items():
            db.execute(
                "INSERT INTO watch_meta(key,value) VALUES (?,?) "
                "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                (key, value),
            )

    def record_baseline(
        self,
        *,
        nvd_cursor: str,
        initialized_at: str,
        euvd_cursor: str | None = None,
        initial_mode: str = "baseline",
        initial_window_start: str | None = None,
    ) -> None:
        self.initialize()
        values = {
            "nvd_cursor": nvd_cursor,
            "initialized_at": initialized_at,
            "initial_mode": initial_mode,
        }
        if euvd_cursor is not None:
            values["euvd_cursor"] = euvd_cursor
        if initial_window_start is not None:
            values["initial_window_start"] = initial_window_start
        with self.transaction() as db:
            self._set_meta(db, values)

    def set_metadata(self, values: Mapping[str, str]) -> None:
        self.initialize()
        with self.transaction() as db:
            self._set_meta(db, values)

    def euvd_scan_ids(self) -> set[str]:
        """Return every identifier accepted so far in the active EUVD scan."""
        with self.read() as db:
            return {
                row["euvd_id"]
                for row in db.execute("SELECT euvd_id FROM watch_euvd_scan")
            }

    def euvd_scan_page_ids(self, page: int) -> set[str]:
        """Return the identifiers accepted for one page of the active scan."""
        with self.read() as db:
            return {
                row["euvd_id"]
                for row in db.execute(
                    "SELECT euvd_id FROM watch_euvd_scan WHERE page=?", (page,)
                )
            }

    def clear_euvd_scan(self) -> None:
        """Discard the active-scan identifier ledger."""
        self.initialize()
        with self.transaction() as db:
            db.execute("DELETE FROM watch_euvd_scan")

    def pending_evaluations(self, limit: int = 1000) -> tuple[str, ...]:
        """Return queued CVE ids in the order they were first touched."""
        with self.read() as db:
            rows = db.execute(
                "SELECT cve_id FROM watch_touched "
                "ORDER BY touched_at, cve_id LIMIT ?",
                (limit,),
            ).fetchall()
        return tuple(row["cve_id"] for row in rows)

    def acknowledge(self, identifiers: Iterable[str]) -> None:
        """Remove evaluation obligations that a consumer has completed."""
        self.initialize()
        with self.transaction() as db:
            db.executemany(
                "DELETE FROM watch_touched WHERE cve_id=?",
                ((identifier,) for identifier in sorted(set(identifiers))),
            )

    @staticmethod
    def _view_policy(catalogs):
        return ",".join(sorted(set(catalogs).intersection(VIEW_POLICY_SOURCES)))

    def view_revisions(self, identifiers, catalogs):
        """Only a synchronized policy can distinguish a scan-only CVE from missing data."""
        with self.read() as db:
            db.text_factory = decode_text
            rows = db.execute("""SELECT j.value,c.cve_id,v.fingerprint,v.updated_at
                FROM json_each(?) j JOIN watch_meta m ON m.key='view_policy' AND m.value=?
                LEFT JOIN watch_cve c ON c.cve_id=j.value LEFT JOIN watch_view v ON v.cve_id=j.value""",
                (canonical_json(list(identifiers)), self._view_policy(catalogs)))
            revisions, missing = {}, []
            sources = sorted(catalogs)
            for key, known, fingerprint, stamp in rows:
                if known is None and fingerprint is None:
                    missing.append(key)
                elif (known and isinstance(fingerprint, str) and len(fingerprint) == 64
                      and all(c in "0123456789abcdef" for c in fingerprint) and self._parse_timestamp(stamp)):
                    revisions[key] = sources, fingerprint, stamp
            # KEV and EUVD can arrive before a CVE has a stored view. Use the same
            # batch merge, preserving the scan-only revision when it adds nothing.
            if missing:
                # Identifiers are excluded from fingerprints.
                base = WatchRecord("", "published")
                records = dict.fromkeys(missing, (base, _nvd_content(base)))
                empty = build_view(base).fingerprint()
                for key, value in self._nvd_fingerprints(db, records, catalogs).items():
                    revisions[key] = sources, None if value == empty else value
            return revisions

    def apply_view_policy(self, catalogs: Sequence[str]) -> tuple[str, ...]:
        """Recompute stored views when the configured source selection changes."""
        policy = self._view_policy(catalogs)
        self.initialize()
        now = _timestamp(self._clock)
        touched_ids: list[str] = []
        with self.transaction() as db:
            row = db.execute(
                "SELECT value FROM watch_meta WHERE key='view_policy'"
            ).fetchone()
            current = row["value"] if row is not None else None
            if current == policy:
                return ()
            changed_policy = set((current or "").split(",")) ^ set(policy.split(","))
            cve_only = current is not None and changed_policy == {"cve_list"}
            last = ""
            while True:
                rows = db.execute(
                    ("SELECT p.cve_id FROM watch_provider p JOIN watch_cve c ON c.cve_id=p.cve_id WHERE p.source='cve_list' AND p.cve_id > ? ORDER BY p.cve_id LIMIT ?"
                     if cve_only else "SELECT cve_id FROM watch_cve WHERE cve_id > ? ORDER BY cve_id LIMIT ?"),
                    (last, VIEW_POLICY_BATCH),
                ).fetchall()
                if not rows:
                    break
                identifiers = [item["cve_id"] for item in rows]
                self._refresh_views(db, identifiers, catalogs, now)
                # Vendor and product names are not in the view fingerprint,
                # so every CVE is queued when the derivation policy changes.
                self._mark_touched(db, identifiers, now)
                touched_ids.extend(identifiers)
                last = identifiers[-1]
            self._set_meta(db, {"view_policy": policy})
        return tuple(sorted(set(touched_ids)))

    @staticmethod
    def _record(row: Mapping[str, Any]) -> WatchRecord:
        try:
            return WatchRecord.from_row(row)
        except (TypeError, ValueError, KeyError) as exc:
            raise StateError(f"watch database contains an invalid CVE record: {row['cve_id']}") from exc

    @staticmethod
    def _row(db: sqlite3.Connection, identifier: str) -> sqlite3.Row | None:
        return db.execute(
            "SELECT * FROM watch_cve WHERE cve_id=?", (identifier,)
        ).fetchone()

    @staticmethod
    def _euvd_candidates(db: sqlite3.Connection, identifier: str) -> tuple[EUVDUpdate, ...]:
        override = db.execute("SELECT items_json FROM watch_euvd_override WHERE cve_id=?", (identifier,)).fetchone()
        if override is not None:
            return tuple(_euvd_from_row(item) for item in json.loads(override[0]))
        rows = db.execute(
            "SELECT i.* FROM watch_euvd_item i "
            "JOIN watch_euvd_alias a ON a.euvd_id=i.euvd_id "
            "WHERE a.cve_id=?",
            (identifier,),
        ).fetchall()
        return tuple(_euvd_from_row(row) for row in rows)

    @staticmethod
    def _kev_row(
        db: sqlite3.Connection, catalog: str, identifier: str
    ) -> KEVFields | None:
        row = db.execute(
            "SELECT date_added,due_date,required_action,ransomware FROM watch_kev "
            "WHERE catalog=? AND cve_id=?",
            (catalog, identifier),
        ).fetchone()
        if row is None:
            return None
        return KEVFields(
            row["date_added"],
            row["due_date"],
            row["required_action"],
            row["ransomware"],
        )

    @staticmethod
    def _epss_row(
        db: sqlite3.Connection, identifier: str
    ) -> tuple[float, float, str] | None:
        row = db.execute(
            "SELECT epss,percentile,score_date FROM watch_epss WHERE cve_id=?",
            (identifier,),
        ).fetchone()
        if row is None:
            return None
        return row["epss"], row["percentile"], row["score_date"]

    def _view(
        self, db: sqlite3.Connection, identifier: str, catalogs: Sequence[str]
    ) -> Any | None:
        row = self._row(db, identifier)
        if row is None:
            return None
        record, additional_cvss, ssvc_source = self._merged_record(db, identifier, catalogs)
        euvd_candidates = self._euvd_candidates(db, identifier) if "euvd" in catalogs else ()
        return self._combined_view(
            record, additional_cvss, ssvc_source, catalogs, euvd_candidates,
            self._kev_row(db, "cisa", identifier), self._kev_row(db, "eu", identifier),
            self._epss_row(db, identifier) if "epss" in catalogs else None, row["first_seen"],
        )

    @staticmethod
    def _combined_view(record, additional_cvss, ssvc_source, catalogs, euvd_candidates,
                       cisa, eu, epss=None, first_seen=None):
        euvd = max(euvd_candidates, key=EUVDUpdate.rank, default=None)
        extra_euvd = tuple(item.cvss for item in euvd_candidates
                           if item.cvss is not None and item is not euvd and item.cvss != euvd.cvss)
        return build_view(
            record,
            euvd=euvd,
            cisa_kev=cisa,
            eu_kev=eu,
            cisa_catalog="cisa_kev" in catalogs,
            eu_catalog="eu_kev" in catalogs,
            epss=epss,
            first_seen=first_seen,
            additional_cvss=normalized_cvss((*additional_cvss, *extra_euvd)),
            ssvc_source=ssvc_source,
        )

    def _refresh_views(
        self,
        db: sqlite3.Connection,
        identifiers: Iterable[str],
        catalogs: Sequence[str],
        now: str,
    ) -> _ViewCounts:
        new = changed = unchanged = 0
        new_ids: list[str] = []
        changed_ids: list[str] = []
        for identifier in dict.fromkeys(identifiers):
            view = self._view(db, identifier, catalogs)
            if view is None:
                db.execute("DELETE FROM watch_view WHERE cve_id=?", (identifier,))
                continue
            fingerprint = view.fingerprint()
            row = db.execute(
                "SELECT fingerprint FROM watch_view WHERE cve_id=?", (identifier,)
            ).fetchone()
            if row is None:
                db.execute(
                    "INSERT INTO watch_view(cve_id,fingerprint,updated_at) VALUES (?,?,?)",
                    (identifier, fingerprint, now),
                )
                new += 1
                new_ids.append(identifier)
            elif row["fingerprint"] == fingerprint:
                unchanged += 1
            else:
                db.execute(
                    "UPDATE watch_view SET fingerprint=?,updated_at=? WHERE cve_id=?",
                    (fingerprint, now, identifier),
                )
                changed += 1
                changed_ids.append(identifier)
        return _ViewCounts(
            new,
            changed,
            unchanged,
            tuple(new_ids),
            tuple(changed_ids),
        )

    @staticmethod
    def _known_identifiers(
        db: sqlite3.Connection, identifiers: Iterable[str]
    ) -> tuple[str, ...]:
        values = sorted(set(identifiers))
        known: set[str] = set()
        for start in range(0, len(values), 500):
            chunk = values[start : start + 500]
            marks = ",".join("?" for _ in chunk)
            known.update(
                row["cve_id"]
                for row in db.execute(
                    f"SELECT cve_id FROM watch_cve WHERE cve_id IN ({marks})",
                    chunk,
                )
            )
        return tuple(sorted(known))

    @classmethod
    def _mark_touched(
        cls, db: sqlite3.Connection, identifiers: Iterable[str], now: str
    ) -> tuple[str, ...]:
        """Queue evaluation for CVEs that already have a watch row."""
        known = cls._known_identifiers(db, identifiers)
        db.executemany(
            "INSERT OR IGNORE INTO watch_touched(cve_id,touched_at) VALUES (?,?)",
            ((identifier, now) for identifier in known),
        )
        return known

    def _upsert_provider(self, source, records, *, meta=None, catalogs=(), initial=False) -> StepCounts:
        from .cve_list import description_text
        self.initialize()
        now = _timestamp(self._clock)
        written = []
        unchanged = 0
        with self.transaction() as db:
            for record, payload in records:
                content, raw = canonical_json(_nvd_content(record)), canonical_json(payload)
                previous = db.execute("SELECT record_json,payload_json,source_updated FROM watch_provider WHERE cve_id=? AND source=?",
                                      (record.cve_id, source)).fetchone()
                updated = None
                source_updated = record.last_modified
                if source == "cve_list":
                    metadata = payload.get("cveMetadata") if isinstance(payload, dict) else None
                    raw_updated = metadata.get("dateUpdated") if isinstance(metadata, dict) else None
                    updated = self._parse_timestamp(raw_updated)
                    stored = None
                    if previous is not None:
                        try:
                            previous_payload = json.loads(previous["payload_json"])
                        except (TypeError, ValueError):
                            previous_payload = None
                        previous_metadata = (previous_payload.get("cveMetadata")
                                             if isinstance(previous_payload, dict) else None)
                        previous_updated = (previous_metadata.get("dateUpdated")
                                            if isinstance(previous_metadata, dict) else None)
                        stored = self._parse_timestamp(previous_updated)
                    if updated is not None and stored is not None and updated < stored:
                        # Both observations carry a valid date: the newer one
                        # wins.
                        unchanged += 1
                        continue
                    if updated is None:
                        # With no usable incoming date, the observation fetched
                        # now wins. Retain the last known valid revision for
                        # display.
                        source_updated = None
                        if previous is not None and previous["source_updated"]:
                            if self._parse_timestamp(previous["source_updated"]) is not None:
                                source_updated = previous["source_updated"]
                db.execute("INSERT INTO watch_provider VALUES (?,?,?,?,?,?) ON CONFLICT(cve_id,source) DO UPDATE SET record_json=excluded.record_json,payload_json=excluded.payload_json,source_updated=excluded.source_updated,checked_at=excluded.checked_at",
                           (record.cve_id, source, content, raw, source_updated, now))
                if previous and previous["record_json"] == content and previous["payload_json"] == raw:
                    unchanged += 1
                    continue
                if self._row(db, record.cve_id) is None:
                    # Identity/first-seen placeholder only. Provider fields stay
                    # independent; legacy status constraints need no rebuild.
                    placeholder = _nvd_content(WatchRecord(record.cve_id, "published"))
                    db.execute(_NVD_INSERT, (record.cve_id, *placeholder.values(), now, now))
                    db.execute("INSERT INTO watch_origin VALUES (?,?)", (record.cve_id, source))
                written.append(record.cve_id)
                text = description_text(payload) if source == "cve_list" else payload.get("description") or ""
                db.execute("INSERT INTO watch_search VALUES (?,?,?) ON CONFLICT(cve_id,source) DO UPDATE SET text=excluded.text", (record.cve_id, source, text))
                if source == "cve_list" and initial:
                    db.execute("INSERT OR IGNORE INTO watch_initial_cve VALUES (?,'cve_list')", (record.cve_id,))
            views = self._refresh_views(db, written, catalogs, now)
            queued = self._mark_touched(db, written, now)
            if meta:
                self._set_meta(db, meta)
        return StepCounts(new=views.new, changed=views.changed, unchanged=unchanged,
                          new_ids=views.new_ids, changed_ids=views.changed_ids, touched_ids=queued)

    def _merged_record(self, db, identifier, catalogs=()):
        row = self._row(db, identifier)
        origin = db.execute("SELECT source FROM watch_origin WHERE cve_id=?", (identifier,)).fetchone()
        allowed = set(catalogs) if catalogs else {"nvd", "cve_list", origin[0] if origin else "nvd"}
        providers = {item["source"]: self._record({"cve_id": identifier, **json.loads(item["record_json"])})
                     for item in db.execute("SELECT source,record_json FROM watch_provider WHERE cve_id=?", (identifier,))
                     if item["source"] in allowed}
        official = providers.get("cve_list")
        if origin is not None:
            record = next((providers[name] for name in ("cve_list", "euvd", "cisa_kev", "eu_kev") if name in providers), WatchRecord(identifier, "reserved"))
            return record, (), _CVE_LIST_SSVC if official and official.ssvc_exploitation else None
        return self._merge_nvd(self._record(row), official)

    @staticmethod
    def _merge_nvd(primary, official):
        nvd_ssvc = "NVD SSVC" if primary.ssvc_exploitation else None
        if official is None:
            return primary, (), nvd_ssvc
        additional_cvss = tuple(entry for entry in official.cvss if primary.cvss and entry not in primary.cvss)
        strengths = {None: 0, "none": 1, "poc": 2, "active": 3}
        use_official_ssvc = strengths[official.ssvc_exploitation] > strengths[primary.ssvc_exploitation]
        # Keep NVD precedence for legacy scoring and stable descriptive fields.
        merged = replace(primary,
                       published=primary.published or official.published,
                       last_modified=primary.last_modified or official.last_modified,
                       description=primary.description or official.description,
                       source_identifier=primary.source_identifier or official.source_identifier,
                       cvss=primary.cvss or official.cvss, cwes=primary.cwes or official.cwes,
                       products=primary.products or official.products,
                       references=primary.references or official.references,
                       ssvc_exploitation=official.ssvc_exploitation if use_official_ssvc else primary.ssvc_exploitation)
        return merged, additional_cvss, _CVE_LIST_SSVC if use_official_ssvc else nvd_ssvc

    def _nvd_fingerprints(self, db, records, catalogs):
        """Use the parsed rows and fetch only supplemental fingerprint inputs."""
        if not records:
            return {}
        ids = tuple(records)
        marks = ",".join("?" for _ in ids)
        official, kev, euvd = {}, {}, {}
        if not catalogs or "cve_list" in catalogs:
            for key, raw in db.execute(
                "SELECT cve_id,record_json FROM watch_provider "
                f"WHERE source='cve_list' AND cve_id IN ({marks})", ids
            ):
                official[key] = self._record({"cve_id": key, **json.loads(raw)})
        for source in KEV_CATALOGS:
            if f"{source}_kev" in catalogs:
                for row in db.execute(
                    f"SELECT * FROM watch_kev WHERE catalog=? AND cve_id IN ({marks})", (source, *ids)
                ):
                    kev[source, row["cve_id"]] = KEVFields(*_kev_tuple(row))
        if "euvd" in catalogs:
            overrides = dict(db.execute(
                f"SELECT cve_id,items_json FROM watch_euvd_override WHERE cve_id IN ({marks})", ids
            ))
            for row in db.execute(
                "SELECT a.cve_id,i.* FROM watch_euvd_alias a JOIN watch_euvd_item i USING(euvd_id) "
                f"WHERE a.cve_id IN ({marks})", ids
            ):
                key = row["cve_id"]
                if key not in overrides:
                    euvd.setdefault(key, []).append(_euvd_from_row(row))
            for key, raw in overrides.items():
                euvd[key] = [_euvd_from_row(item) for item in json.loads(raw)]

        fingerprints, cache = {}, {}
        for key, (record, content) in records.items():
            cisa, eu = kev.get(("cisa", key)), kev.get(("eu", key))
            # Reuse equal alert inputs within this batch, including identical
            # scores on different CVEs. Keep richer merges per identifier.
            inputs = None
            if key not in official and key not in euvd:
                inputs = tuple(content[k] for k in _NVD_VIEW_COLUMNS), cisa, eu
                if inputs in cache:
                    fingerprints[key] = cache[inputs]
                    continue
            view = self._combined_view(
                *self._merge_nvd(record, official.get(key)), catalogs, euvd.get(key, ()), cisa, eu
            )
            fingerprints[key] = view.fingerprint()
            if inputs is not None:
                cache[inputs] = fingerprints[key]
        return fingerprints

    def _write_nvd_batch(
        self, db, batch, now, catalogs, new_ids, changed_ids, pending
    ):
        ids = tuple(dict.fromkeys(record.cve_id for record in batch))
        marks = ",".join("?" for _ in ids)
        origins = {row[0] for row in db.execute(
            f"SELECT cve_id FROM watch_origin WHERE cve_id IN ({marks})", ids
        )}
        if origins:
            db.execute(f"DELETE FROM watch_origin WHERE cve_id IN ({marks})", ids)
        db.execute(f"DELETE FROM watch_lookup WHERE cve_id IN ({marks})", ids)
        db.execute(f"DELETE FROM watch_source_check WHERE source='nvd' AND cve_id IN ({marks})", ids)
        old = {row["cve_id"]: row for row in db.execute(
            f"SELECT * FROM watch_cve WHERE cve_id IN ({marks})", ids
        )}
        views = dict(db.execute(
            f"SELECT cve_id,fingerprint FROM watch_view WHERE cve_id IN ({marks})", ids
        ))
        # Count each observation in order, but persist only the final value per ID.
        written = {}
        unchanged = 0
        origin_only = set()
        for record in batch:
            key = record.cve_id
            content = _nvd_content(record)
            previous = written[key][1] if key in written else old.get(key)
            if previous is not None and all(previous[k] == v for k, v in content.items()):
                if key not in origins or key in written:
                    unchanged += 1
                    continue
                # Taking over an identical placeholder changes the view alone.
                origin_only.add(key)
            else:
                origin_only.discard(key)
            (new_ids if previous is None else changed_ids).append(key)
            written[key] = record, content

        inserts, updates, details, refresh = [], [], [], {}
        for key, (record, content) in written.items():
            before = old.get(key)
            if key in origin_only:
                refresh[key] = record, content
                continue
            if before is None:
                inserts.append((key, *content.values(), now, now))
            elif (before["cvss_json"] == content["cvss_json"]
                  and before["ssvc_exploitation"] == record.ssvc_exploitation):
                details.append((*(content[k] for k in _NVD_DETAILS), now, key))
            else:
                updates.append((*content.values(), now, key))
            refresh[key] = record, content
        if inserts:
            db.executemany(_NVD_INSERT, inserts)
        if updates:
            db.executemany(_nvd_update(_NVD_CONTENT_COLUMNS), updates)
        if details:
            db.executemany(_nvd_update(_NVD_DETAILS), details)
        # A later batch can revert an earlier observation. Compare with the
        # pre-window view and leave its timestamp alone on a net zero change.
        for key, value in self._nvd_fingerprints(db, refresh, catalogs).items():
            if views.get(key) == value:
                pending.pop(key, None)
            else:
                pending[key] = value, key not in views
        return unchanged

    def upsert_nvd(self, records, *, meta=None, catalogs=()) -> StepCounts:
        self.initialize()
        now = _timestamp(self._clock)
        new_ids, changed_ids, pending = [], [], {}
        unchanged = 0
        with self.transaction() as db:
            iterator = iter(records)
            while batch := list(islice(iterator, NVD_BATCH)):
                unchanged += self._write_nvd_batch(
                    db, batch, now, catalogs, new_ids, changed_ids, pending
                )
            db.executemany(
                "INSERT INTO watch_view(cve_id,fingerprint,updated_at) VALUES (?,?,?) "
                "ON CONFLICT(cve_id) DO UPDATE SET fingerprint=excluded.fingerprint,updated_at=excluded.updated_at",
                ((key, value, now) for key, (value, _) in pending.items()),
            )
            new = sum(is_new for _, is_new in pending.values())
            changed = len(pending) - new
            queued = tuple(sorted(set(new_ids).union(changed_ids)))
            db.executemany(
                "INSERT OR IGNORE INTO watch_touched(cve_id,touched_at) VALUES (?,?)",
                ((key, now) for key in queued),
            )
            if meta:
                self._set_meta(db, meta)
        return StepCounts(new, changed, unchanged, tuple(new_ids), tuple(changed_ids), queued)

    def upsert_cve_list(self, records, *, meta=None, catalogs=(), initial=False) -> StepCounts:
        from .cve_list import parse_record
        return self._upsert_provider("cve_list", ((parse_record(item), item) for item in records), meta=meta, catalogs=catalogs, initial=initial)

    def upsert_discovered(self, source, record, *, payload, catalogs=()):
        """Keep a targeted EUVD/KEV discovery without inventing NVD presence.

        EUVD scores and products continue to come from its normal enrichment
        table, so a later lookup cannot pin an obsolete severity in this row.
        """
        if source not in {"euvd", "cisa_kev", "eu_kev"}:
            raise StateError("unsupported discovery provider")
        return self._upsert_provider(source, [(record, payload)], catalogs=catalogs)

    def search(self, **kwargs):
        from .explorer import search
        return search(self, **kwargs)

    def provider_records(self, identifier, *, db=None):
        """Bound the disclosure before decoding or pretty-printing payloads."""
        cap = 65536
        with self.read() if db is None else nullcontext(db) as db:
            rows = [dict(item) for item in db.execute(
                "SELECT source,substr(CAST(payload_json AS BLOB),1,?) AS raw,"
                "length(CAST(payload_json AS BLOB))>? AS truncated,"
                "json_extract(record_json,'$.ssvc_exploitation') AS ssvc "
                "FROM watch_provider WHERE cve_id=? ORDER BY source", (cap, cap, identifier))]
            row = self._row(db, identifier)
            if row is not None and not db.execute("SELECT 1 FROM watch_origin WHERE cve_id=?", (identifier,)).fetchone():
                record = self._record(row)
                raw = canonical_json(_nvd_content(record)).encode("utf-8")
                rows.append({"source": "nvd", "raw": raw[:cap], "truncated": len(raw) > cap,
                             "ssvc": record.ssvc_exploitation, "cvss": record.cvss})
        output = []
        for item in rows:
            payload = None if item["truncated"] else json.loads(item["raw"])
            output.append({"source": item["source"], "payload": payload,
                           "ssvc": item["ssvc"], "cvss": item.get("cvss", ()),
                           "display": item["raw"].decode("utf-8", errors="ignore"), "truncated": bool(item["truncated"])})
        return tuple(sorted(output, key=lambda item: item["source"]))

    def source_presence(self, identifier, *, db=None):
        from .explorer import source_presence
        return source_presence(self, identifier, db=db)

    def evaluate_one(self, identifier, rules, *, catalogs=()):
        identifier = normalize_cve_id(identifier)
        self.initialize()
        with self.transaction() as db:
            present = self._row(db, identifier) is not None
            self._refresh_views(db, [identifier], catalogs, _timestamp(self._clock))
            counts = self._evaluate_batch(db, [identifier] if present else [], rules, catalogs,
                                          _clock_value(self._clock), False)
            db.execute("DELETE FROM watch_touched WHERE cve_id=?", (identifier,))
        return self._evaluation_result(int(present), counts)

    def upsert_euvd_cve(self, identifier, updates, *, catalogs=()):
        self.initialize()
        now = _timestamp(self._clock)
        items = [{"euvd_id": item.euvd_id, "cve_ids_json": canonical_json([identifier]),
                  "date_updated": item.date_updated, "exploited_since": item.exploited_since,
                  "vendors_json": _vendors_json(item.vendors),
                  "score": item.cvss.score if item.cvss else None,
                  "version": item.cvss.version if item.cvss else None,
                  "vector": item.cvss.vector if item.cvss else None} for item in updates]
        with self.transaction() as db:
            db.execute("INSERT OR REPLACE INTO watch_euvd_override VALUES (?,?,?)", (identifier, canonical_json(items), now))
            counts = self._refresh_views(db, [identifier], catalogs, now)
            queued = self._mark_touched(db, [identifier], now)
        return StepCounts(new=counts.new, changed=counts.changed, touched_ids=queued)

    def replace_euvd_items(
        self,
        updates: Sequence[EUVDUpdate],
        *,
        meta: Mapping[str, str] | None = None,
        catalogs: Sequence[str] = (),
        scan_page: int | None = None,
        scan_reset: bool = False,
        scan_complete: bool = False,
    ) -> StepCounts:
        self.initialize()
        now = _timestamp(self._clock)
        by_id: dict[str, EUVDUpdate] = {}
        for update in updates:
            if not update.euvd_id:
                raise StateError("EUVD item has no identifier")
            by_id[update.euvd_id] = update
        outcomes: list[tuple[str, str]] = []
        touched: set[str] = set()
        with self.transaction() as db:
            if scan_reset:
                db.execute("DELETE FROM watch_euvd_scan")
            for euvd_id in sorted(by_id):
                update = by_id[euvd_id]
                cve_ids = tuple(sorted(set(update.cve_ids)))
                cve_ids_json = canonical_json(list(cve_ids))
                vendors_json = _vendors_json(update.vendors)
                score = update.cvss.score if update.cvss is not None else None
                version = update.cvss.version if update.cvss is not None else None
                vector = update.cvss.vector if update.cvss is not None else None
                desired = (
                    cve_ids_json,
                    update.date_updated,
                    score,
                    version,
                    vector,
                    update.exploited_since,
                    vendors_json,
                )
                row = db.execute(
                    "SELECT * FROM watch_euvd_item WHERE euvd_id=?", (euvd_id,)
                ).fetchone()
                old_aliases = {
                    alias["cve_id"]
                    for alias in db.execute(
                        "SELECT cve_id FROM watch_euvd_alias WHERE euvd_id=?", (euvd_id,)
                    )
                }
                current = (
                    (
                        row["cve_ids_json"],
                        row["date_updated"],
                        row["score"],
                        row["version"],
                        row["vector"],
                        row["exploited_since"],
                        row["vendors_json"],
                    )
                    if row is not None
                    else None
                )
                if current == desired:
                    db.execute(
                        "UPDATE watch_euvd_item SET seen_at=? WHERE euvd_id=?",
                        (now, euvd_id),
                    )
                    outcomes.append((euvd_id, "unchanged"))
                    continue
                # Reconcile this advisory only, including aliases it removed.
                # A later observation of unchanged/older data must not erase a
                # newer scoped refresh (or other advisories in that refresh).
                for identifier in old_aliases | set(cve_ids):
                    override = db.execute("SELECT items_json,checked_at FROM watch_euvd_override WHERE cve_id=?", (identifier,)).fetchone()
                    if override is None:
                        continue
                    items = json.loads(override[0])
                    retained = [
                        item for item in items
                        if item['euvd_id'] != euvd_id
                        or not _euvd_covers_observation(update.date_updated, item.get('date_updated'), override['checked_at'])
                    ]
                    if len(retained) == len(items):
                        continue
                    if retained:
                        db.execute("UPDATE watch_euvd_override SET items_json=? WHERE cve_id=?", (canonical_json(retained), identifier))
                    else:
                        db.execute("DELETE FROM watch_euvd_override WHERE cve_id=?", (identifier,))
                    touched.add(identifier)
                if row is None:
                    db.execute(
                        "INSERT INTO watch_euvd_item("
                        "euvd_id,cve_ids_json,date_updated,score,version,vector,"
                        "exploited_since,vendors_json,seen_at) VALUES (?,?,?,?,?,?,?,?,?)",
                        (euvd_id, *desired, now),
                    )
                    outcomes.append((euvd_id, "new"))
                else:
                    db.execute(
                        "UPDATE watch_euvd_item SET cve_ids_json=?,date_updated=?,"
                        "score=?,version=?,vector=?,exploited_since=?,vendors_json=?,"
                        "seen_at=? WHERE euvd_id=?",
                        (*desired, now, euvd_id),
                    )
                    outcomes.append((euvd_id, "changed"))
                db.execute("DELETE FROM watch_euvd_alias WHERE euvd_id=?", (euvd_id,))
                for identifier in cve_ids:
                    db.execute(
                        "INSERT INTO watch_euvd_alias(cve_id,euvd_id) VALUES (?,?)",
                        (identifier, euvd_id),
                    )
                touched.update(old_aliases)
                touched.update(cve_ids)
            if scan_page is not None:
                db.executemany(
                    "INSERT OR IGNORE INTO watch_euvd_scan(euvd_id,page) VALUES (?,?)",
                    ((euvd_id, scan_page) for euvd_id in sorted(by_id)),
                )
            if scan_complete:
                db.execute("DELETE FROM watch_euvd_scan")
            views = self._refresh_views(db, sorted(touched), catalogs, now)
            queued = self._mark_touched(db, touched, now)
            if meta:
                self._set_meta(db, meta)
        new_items = tuple(identifier for identifier, outcome in outcomes if outcome == "new")
        changed_items = tuple(
            identifier for identifier, outcome in outcomes if outcome == "changed"
        )
        return StepCounts(
            new=len(new_items),
            changed=views.changed,
            unchanged=sum(outcome == "unchanged" for _, outcome in outcomes),
            new_ids=new_items,
            changed_ids=changed_items,
            touched_ids=queued,
        )

    def replace_kev(
        self,
        catalog: str,
        fields: Mapping[str, KEVFields],
        *,
        meta: Mapping[str, str] | None = None,
        catalogs: Sequence[str] = (),
    ) -> StepCounts:
        if catalog not in KEV_CATALOGS:
            raise StateError(f"unknown KEV catalog {catalog}")
        self.initialize()
        now = _timestamp(self._clock)
        with self.transaction() as db:
            old = {
                row["cve_id"]: _kev_tuple(row)
                for row in db.execute(
                    "SELECT cve_id,date_added,due_date,required_action,ransomware "
                    "FROM watch_kev WHERE catalog=?",
                    (catalog,),
                )
            }
            new = {
                identifier: (
                    entry.added,
                    entry.due,
                    entry.required_action,
                    entry.ransomware,
                )
                for identifier, entry in fields.items()
            }
            touched = {
                identifier
                for identifier in set(old) | set(new)
                if old.get(identifier) != new.get(identifier)
            }
            db.execute("DELETE FROM watch_kev WHERE catalog=?", (catalog,))
            db.executemany(
                "INSERT INTO watch_kev("
                "catalog,cve_id,date_added,due_date,required_action,ransomware) "
                "VALUES (?,?,?,?,?,?)",
                (
                    (catalog, identifier, *new[identifier])
                    for identifier in sorted(new)
                ),
            )
            views = self._refresh_views(db, sorted(touched), catalogs, now)
            queued = self._mark_touched(db, touched, now)
            if meta:
                self._set_meta(db, meta)
        added = set(new) - set(old)
        common = set(old) & set(new)
        return StepCounts(
            new=len(added),
            changed=views.changed,
            unchanged=len(common - touched),
            new_ids=tuple(sorted(added)),
            changed_ids=tuple(sorted(touched)),
            touched_ids=queued,
        )

    def replace_epss(
        self,
        rows: Iterable[tuple[str, float, float, date]],
        *,
        meta: Mapping[str, str] | None = None,
        thresholds: Iterable[float] = EPSS_BANDS,
    ) -> EpssLoadResult:
        self.initialize()
        now = _timestamp(self._clock)
        with self.transaction() as db:
            old_rows = db.execute("SELECT COUNT(*) FROM watch_epss").fetchone()[0]
            db.execute(
                "CREATE TEMP TABLE watch_epss_load ("
                "cve_id TEXT PRIMARY KEY, epss REAL NOT NULL, "
                "percentile REAL NOT NULL, score_date TEXT NOT NULL)"
            )
            batch: list[tuple[str, float, float, str]] = []
            total = batches = 0
            for identifier, score, percentile, score_date in rows:
                batch.append(
                    (identifier, score, percentile, score_date.isoformat())
                )
                if len(batch) >= EPSS_WRITE_BATCH:
                    db.executemany(
                        "INSERT OR REPLACE INTO watch_epss_load"
                        "(cve_id,epss,percentile,score_date) VALUES (?,?,?,?)",
                        batch,
                    )
                    total += len(batch)
                    batches += 1
                    batch.clear()
            if batch:
                db.executemany(
                    "INSERT OR REPLACE INTO watch_epss_load"
                    "(cve_id,epss,percentile,score_date) VALUES (?,?,?,?)",
                    batch,
                )
                total += len(batch)
                batches += 1
            if old_rows and total < old_rows / 2:
                raise SourceError("epss", "source returned too few EPSS scores")
            clauses = []
            parameters: list[float] = []
            for threshold in sorted(set(thresholds)):
                clauses.append(
                    "((o.epss < ? AND n.epss >= ?) OR (o.epss >= ? AND n.epss < ?))"
                )
                parameters.extend(
                    (threshold, threshold, threshold, threshold)
                )
            crossing = " OR ".join(clauses) if clauses else "0"
            changed = {
                row["cve_id"]
                for row in db.execute(
                    "SELECT n.cve_id FROM watch_epss_load n "
                    "JOIN watch_cve c ON c.cve_id=n.cve_id "
                    "LEFT JOIN watch_epss o ON o.cve_id=n.cve_id "
                    f"WHERE o.cve_id IS NULL OR ({crossing}) "
                    "UNION "
                    "SELECT o.cve_id FROM watch_epss o "
                    "JOIN watch_cve c ON c.cve_id=o.cve_id "
                    "LEFT JOIN watch_epss_load n ON n.cve_id=o.cve_id "
                    "WHERE n.cve_id IS NULL",
                    parameters,
                )
            }
            file_day = db.execute(
                "SELECT MAX(score_date) FROM watch_epss_load"
            ).fetchone()[0]
            db.execute("DELETE FROM watch_epss")
            db.execute(
                "INSERT INTO watch_epss(cve_id,epss,percentile,score_date) "
                "SELECT cve_id,epss,percentile,score_date FROM watch_epss_load"
            )
            db.execute("DROP TABLE watch_epss_load")
            values = {"epss_file_day": file_day} if file_day else {}
            values.update(meta or {})
            if values:
                self._set_meta(db, values)
            self._mark_touched(db, changed, now)
        return EpssLoadResult(total, batches, tuple(sorted(changed)))

    @staticmethod
    def _alert_state(
        db: sqlite3.Connection, rule: str, identifier: str
    ) -> tuple[AlertState, str] | None:
        row = db.execute(
            "SELECT first_matched_at,snapshot_json,providers_hash FROM watch_alert_state "
            "WHERE rule=? AND cve_id=?",
            (rule, identifier),
        ).fetchone()
        if row is None:
            return None
        try:
            snapshot = AlertSnapshot.from_dict(json.loads(row["snapshot_json"]))
            stored_providers = str(row["providers_hash"])
        except (TypeError, ValueError, KeyError) as exc:
            raise StateError(
                f"watch alert state for rule {rule!r} and CVE {identifier} "
                "is invalid"
            ) from exc
        return AlertState(row["first_matched_at"], snapshot), stored_providers

    @staticmethod
    def _backlog_before(db: sqlite3.Connection) -> date | None:
        rows = {
            row["key"]: row["value"]
            for row in db.execute(
                "SELECT key,value FROM watch_meta "
                "WHERE key IN ('initial_window_start','initialized_at','initial_mode')"
            )
        }
        if rows.get("initial_mode") == "baseline":
            value = rows.get("initialized_at") or rows.get("initial_window_start")
        else:
            value = rows.get("initial_window_start") or rows.get("initialized_at")
        if not value:
            return None
        try:
            return date.fromisoformat(str(value)[:10])
        except ValueError:
            return None

    def _evaluate_batch(
        self,
        db: sqlite3.Connection,
        identifiers: Sequence[str],
        rules: Sequence[Rule],
        catalogs: Sequence[str],
        now: datetime,
        initial: bool,
    ) -> dict[str, int]:
        created: dict[str, int] = {}
        stamp = _timestamp(lambda: now)
        backlog_before = self._backlog_before(db)
        active_rules = [(rule, rule.name.casefold(), rule_hash(rule), providers_hash(rule))
                        for rule in rules if rule.enabled]
        for identifier in identifiers:
            source_initial = db.execute("SELECT 1 FROM watch_initial_cve WHERE cve_id=?", (identifier,)).fetchone() is not None
            source_backlog = backlog_before
            if source_initial:
                meta = dict(db.execute("SELECT key,value FROM watch_meta WHERE key IN ('cve_list_start','cve_list_initial_mode')"))
                if meta.get('cve_list_initial_mode') == 'full':
                    source_backlog = date(1999,1,1)
                elif meta.get('cve_list_start'):
                    try:
                        source_backlog = date.fromisoformat(meta['cve_list_start'][:10])
                    except ValueError:
                        source_backlog = None
            view = self._view(db, identifier, catalogs)
            if view is None:
                continue
            recovered = db.execute("SELECT status FROM watch_initial_ssvc WHERE cve_id=?", (identifier,)).fetchone()
            initial_exploitation = bool(recovered and recovered[0] == view.ssvc_exploitation
                                        and view.ssvc_source == _CVE_LIST_SSVC)
            for rule, key, current_hash, current_providers in active_rules:
                stored = self._alert_state(db, key, identifier)
                previous = None
                if stored is not None:
                    previous, stored_providers = stored
                    # Only a CVSS provider change moves the stored severity bands.
                    # Other edits keep the old marks, so escalations that arrive
                    # with the edit still fire.
                    if stored_providers != current_providers:
                        previous = rebase_severity(previous, view, rule)
                state, events = evaluate(
                    view,
                    previous,
                    rule,
                    now=now,
                    backlog_before=source_backlog,
                    initial_exploitation=initial_exploitation,
                )
                if state is None:
                    continue
                db.execute(
                    "INSERT INTO watch_alert_state("
                    "rule,cve_id,first_matched_at,snapshot_json,rule_hash,providers_hash) "
                    "VALUES (?,?,?,?,?,?) "
                    "ON CONFLICT(rule,cve_id) DO UPDATE SET "
                    "snapshot_json=excluded.snapshot_json,"
                    "rule_hash=excluded.rule_hash,"
                    "providers_hash=excluded.providers_hash",
                    (
                        key,
                        identifier,
                        state.first_matched_at,
                        canonical_json(state.snapshot.as_dict()),
                        current_hash,
                        current_providers,
                    ),
                )
                for event in events:
                    reasons_json = canonical_json(list(event.reasons))
                    details_json = canonical_json(dict(event.details))
                    cursor = db.execute(
                        "INSERT OR IGNORE INTO watch_event("
                        "rule,cve_id,kind,reasons_json,details_json,occurrence,"
                        "initial,created_at) "
                        "VALUES (?,?,?,?,?,?,?,?)",
                        (
                            event.rule.casefold(),
                            event.cve_id,
                            event.kind,
                            reasons_json,
                            details_json,
                            event.occurrence,
                            1 if event.initial or source_initial or (initial and event.kind == "match") else 0,
                            stamp,
                        ),
                    )
                    if cursor.rowcount == 0:
                        continue
                    event_id = cursor.lastrowid
                    db.executemany(
                        "INSERT OR IGNORE INTO watch_delivery("
                        "event_id,channel,status,attempts,last_error,updated_at) "
                        "VALUES (?,?,'pending',0,NULL,?)",
                        ((event_id, channel, stamp) for channel in rule.channels),
                    )
                    created[event.kind] = created.get(event.kind, 0) + 1
        db.executemany("DELETE FROM watch_initial_cve WHERE cve_id=?", ((value,) for value in identifiers))
        db.executemany("DELETE FROM watch_initial_ssvc WHERE cve_id=?", ((value,) for value in identifiers))
        return created

    @staticmethod
    def _evaluation_result(
        evaluated: int,
        created: dict[str, int],
        *,
        initial_sync_pending: bool = False,
    ) -> EvaluationResult:
        by_kind = tuple(
            (kind, created[kind]) for kind in EVENT_KINDS if created.get(kind)
        )
        return EvaluationResult(
            evaluated=evaluated,
            events=sum(created.values()),
            by_kind=by_kind,
            initial_sync_pending=initial_sync_pending,
        )

    def evaluate_touched(
        self,
        rules: Sequence[Rule],
        *,
        catalogs: Sequence[str] = (),
        initial: bool = False,
        complete: bool = True,
        limit: int = EVALUATION_BATCH,
    ) -> EvaluationResult:
        """Evaluate and acknowledge the durable touched queue in batches.

        ``complete`` is false when the originating sync had source failures, so
        an initial evaluation is repeated before the initial window is closed.
        """
        if limit < 1:
            raise StateError("watch evaluation batch size must be positive")
        self.initialize()
        evaluated = 0
        created: dict[str, int] = {}
        while True:
            with self.transaction() as db:
                rows = db.execute(
                    "SELECT cve_id FROM watch_touched "
                    "ORDER BY touched_at, cve_id LIMIT ?",
                    (limit,),
                ).fetchall()
                if not rows:
                    break
                identifiers = [row["cve_id"] for row in rows]
                now = _clock_value(self._clock)
                counts = self._evaluate_batch(
                    db, identifiers, rules, catalogs, now, initial
                )
                for kind, count in counts.items():
                    created[kind] = created.get(kind, 0) + count
                db.executemany(
                    "DELETE FROM watch_touched WHERE cve_id=?",
                    ((identifier,) for identifier in identifiers),
                )
                evaluated += len(identifiers)
        metadata = self.metadata()
        only_cve_failure = metadata.get("last_sync_failures") == "cve_list" and metadata.get("initial_sync_completed_at")
        if initial and (complete or only_cve_failure):
            self.set_metadata(
                {"initial_evaluated_at": _timestamp(self._clock)}
            )
        with self.transaction() as db:
            if metadata.get("cve_list_initial_sync_completed_at") and not db.execute("SELECT 1 FROM watch_initial_cve LIMIT 1").fetchone():
                self._set_meta(db, {"cve_list_initial_evaluated_at": _timestamp(self._clock)})
        return self._evaluation_result(evaluated, created)

    def evaluate_all(
        self,
        rules: Sequence[Rule],
        *,
        catalogs: Sequence[str] = (),
        initial: bool = True,
        limit: int = EVALUATION_BATCH,
    ) -> EvaluationResult:
        """Evaluate every stored CVE, in batches, without consuming the queue.

        When a ``backfill`` or ``full`` database has finished a failure-free
        initial sync and still owes the initial evaluation, this pass closes
        initialization the same way ``watch run`` does: it acknowledges each
        evaluated batch inside that batch's transaction and records
        ``initial_evaluated_at`` after the whole pass succeeds. While the
        initial sync is unproven or incomplete, initialization stays open and
        the queue is kept.
        """
        if limit < 1:
            raise StateError("watch evaluation batch size must be positive")
        self.initialize()
        metadata = self.metadata()
        initial_pending = (
            initial
            and metadata.get("initial_mode") in ("backfill", "full")
            and "initial_evaluated_at" not in metadata
        )
        close_initial = (
            initial_pending and "initial_sync_completed_at" in metadata
            and not metadata.get("sync_nvd_error")
        )
        evaluated = 0
        created: dict[str, int] = {}
        last = ""
        while True:
            with self.transaction() as db:
                rows = db.execute(
                    "SELECT cve_id FROM watch_cve WHERE cve_id > ? "
                    "ORDER BY cve_id LIMIT ?",
                    (last, limit),
                ).fetchall()
                if not rows:
                    break
                identifiers = [row["cve_id"] for row in rows]
                now = _clock_value(self._clock)
                counts = self._evaluate_batch(
                    db, identifiers, rules, catalogs, now, initial
                )
                for kind, count in counts.items():
                    created[kind] = created.get(kind, 0) + count
                if close_initial:
                    db.executemany(
                        "DELETE FROM watch_touched WHERE cve_id=?",
                        ((identifier,) for identifier in identifiers),
                    )
                evaluated += len(identifiers)
                last = identifiers[-1]
        if close_initial:
            self.set_metadata(
                {"initial_evaluated_at": _timestamp(self._clock)}
            )
        return self._evaluation_result(
            evaluated,
            created,
            initial_sync_pending=initial_pending and not close_initial,
        )

    @staticmethod
    def _event_scores(db, rows, catalogs):
        if not rows:
            return {}
        ids = canonical_json(list(dict.fromkeys(row["cve_id"] for row in rows)))
        base = (
            "SELECT c.cve_id,c.cvss_json FROM selected s JOIN watch_cve c USING(cve_id) "
            "WHERE NOT EXISTS(SELECT 1 FROM watch_origin o WHERE o.cve_id=s.cve_id)"
        )
        if "cve_list" in catalogs or not catalogs:
            base += (
                " UNION ALL SELECT p.cve_id,json_extract(p.record_json,'$.cvss_json') "
                "FROM selected s JOIN watch_provider p USING(cve_id) WHERE p.source='cve_list'"
            )
        selected = "WITH selected(cve_id) AS (SELECT value FROM json_each(?)) "
        scores = {}
        try:
            for identifier, cvss_json in db.execute(selected + base, (ids,)):
                scores.setdefault(identifier, []).extend(CVSSEntry(**item) for item in json.loads(cvss_json))
            if "euvd" in catalogs:
                euvd = db.execute(
                    selected + "SELECT s.cve_id,i.version,i.score,i.vector FROM selected s "
                    "JOIN watch_euvd_alias a USING(cve_id) JOIN watch_euvd_item i USING(euvd_id) "
                    "WHERE NOT EXISTS(SELECT 1 FROM watch_euvd_override o WHERE o.cve_id=s.cve_id) "
                    "UNION ALL SELECT s.cve_id,json_extract(j.value,'$.version'),"
                    "json_extract(j.value,'$.score'),json_extract(j.value,'$.vector') FROM selected s "
                    "JOIN watch_euvd_override o USING(cve_id),json_each(o.items_json) j",
                    (ids,),
                )
                for identifier, version, score, vector in euvd:
                    if version is not None and score is not None:
                        scores.setdefault(identifier, []).append(CVSSEntry("euvd", "euvd", version, score, vector))
        except (TypeError, ValueError) as exc:
            raise StateError("watch database contains an invalid CVSS entry") from exc
        return {identifier: display_cvss(normalized_cvss(entries)) for identifier, entries in scores.items()}

    @staticmethod
    def _delivery_filter(state, channel):
        sql, values = "", []
        if channel:
            sql += " AND d.channel=?"
            values.append(channel)
        if state == "attention":
            sql += " AND d.status!='sent'"
        elif state:
            sql += f" AND {DELIVERY_STATE_SQL}=?"
            values.extend((DELIVERY_MAX_ATTEMPTS, state))
        return sql, values

    def events(
        self,
        *,
        limit: int = 50,
        rule: str | None = None,
        pending: bool | None = False,
        state: str | None = None,
        channel: str | None = None,
        kind: str | None = None,
        initial: bool | None = None,
        cve: str | None = None,
        cve_ids: Iterable[str] | None = None,
        since: date | None = None,
        until: date | None = None,
        offset: int = 0,
        catalogs: Sequence[str] | None = None,
        db: sqlite3.Connection | None = None,
    ) -> tuple[WatchEventRow, ...]:
        if limit < 1:
            raise StateError("event limit must be positive")
        if offset < 0:
            raise StateError("event offset must not be negative")
        if kind is not None and kind not in EVENT_KINDS:
            raise StateError("unknown watch event kind")
        clauses = [
            "e.kind NOT IN (" + ",".join("?" for _ in NOTICE_KINDS) + ")"
        ]
        parameters: list[Any] = list(NOTICE_KINDS)
        if rule is not None:
            clauses.append("e.rule = ?")
            parameters.append(rule.casefold())
        if state or channel:
            match, values = self._delivery_filter(state, channel)
            clauses.append("EXISTS (SELECT 1 FROM watch_delivery d WHERE d.event_id=e.id" + match + ")")
            parameters.extend(values)
        if pending is True or pending is None:
            match, values = self._delivery_filter(None, channel)
            predicate = "EXISTS" if pending else "NOT EXISTS"
            clauses.append(f"{predicate} (SELECT 1 FROM watch_delivery d "
                           "WHERE d.event_id=e.id AND d.status='pending'" + match + ")")
            parameters.extend(values)
        if kind is not None:
            clauses.append("e.kind = ?")
            parameters.append(kind)
        if initial is not None:
            clauses.append("e.initial = ?")
            parameters.append(1 if initial else 0)
        if cve is not None:
            clauses.append("e.cve_id = ?")
            parameters.append(cve)
        if cve_ids is not None:
            selected_cves = tuple(sorted({str(value) for value in cve_ids if value}))
            if not selected_cves:
                return ()
            if len(selected_cves) > 100_000:
                raise StateError("too many event CVEs selected")
            clauses.append(
                "e.cve_id IN (SELECT value FROM json_each(?))"
            )
            parameters.append(
                json.dumps(list(selected_cves), separators=(",", ":"))
            )
        if since is not None:
            clauses.append("e.created_at >= ?")
            parameters.append(since.isoformat())
        if until is not None:
            try:
                upper = (until + timedelta(days=1)).isoformat()
            except OverflowError as exc:
                raise StateError("event date is out of range") from exc
            clauses.append("e.created_at < ?")
            parameters.append(upper)
        where = " WHERE " + " AND ".join(clauses) if clauses else ""
        parameters.extend((limit, offset))
        with self.read() if db is None else nullcontext(db) as db:
            rows = db.execute(
                "SELECT e.id,e.rule,e.cve_id,e.kind,e.reasons_json,"
                "e.details_json,e.initial,e.created_at,"
                "c.published AS published,c.first_seen AS first_seen "
                "FROM watch_event e LEFT JOIN watch_cve c ON c.cve_id=e.cve_id"
                + where
                + " ORDER BY e.created_at DESC, e.id DESC LIMIT ? OFFSET ?",
                parameters,
            ).fetchall()
            scores = self._event_scores(db, rows, catalogs) if catalogs is not None else {}
        output: list[WatchEventRow] = []
        for row in rows:
            try:
                reasons = tuple(str(item) for item in json.loads(row["reasons_json"]))
                details = json.loads(row["details_json"] or "{}")
            except (TypeError, ValueError) as exc:
                raise StateError("watch database contains an invalid event") from exc
            if not isinstance(details, dict):
                raise StateError("watch database contains an invalid event")
            output.append(
                WatchEventRow(
                    row["id"],
                    row["rule"],
                    row["cve_id"],
                    row["kind"],
                    reasons,
                    bool(row["initial"]),
                    row["created_at"],
                    details,
                    row["published"],
                    row["first_seen"],
                    scores.get(row["cve_id"], ()),
                )
            )
        return tuple(output)

    def cve_events(self, db, identifier, limit):
        """Return the recent alerts and count for one CVE, excluding report notices."""
        rows = self.events(cve=identifier, limit=limit, db=db)
        total = len(rows)
        if total == limit:
            marks = ",".join("?" for _ in NOTICE_KINDS)
            total = db.execute(
                f"SELECT count(*) FROM watch_event WHERE cve_id=? AND kind NOT IN ({marks})",
                (identifier, *NOTICE_KINDS),
            ).fetchone()[0]
        return rows, total

    def delivery_counts(self, db, event_ids, *, state=None, channel=None):
        """Group every matching channel for each alert without loading error details."""
        identifiers = sorted(set(event_ids))
        groups = {key: [] for key in identifiers}
        if identifiers:
            marks = ",".join("?" for _ in identifiers)
            match, values = self._delivery_filter(state, channel)
            for row in db.execute(
                f"SELECT event_id, {DELIVERY_STATE_SQL} AS outcome, count(*) AS total, "
                "max(CASE WHEN status='failed' THEN nullif(updated_at,?) END) AS latest "
                f"FROM watch_delivery d WHERE event_id IN ({marks}){match} GROUP BY event_id, outcome",
                (DELIVERY_MAX_ATTEMPTS, DELIVERY_RETRY_FLOOR, *identifiers, *values),
            ):
                groups[row["event_id"]].append(row)
        return groups

    def event_deliveries(
        self, event_ids: Iterable[int], *, per_event: int = 20, db: sqlite3.Connection | None = None,
        state: str | None = None, channel: str | None = None,
    ) -> dict[int, EventDeliveries]:
        """Return capped per-channel deliveries for the selected events.

        Every event has its own channel cap, so one chatty event cannot hide
        deliveries for another. ``truncated`` marks an event whose channel list
        exceeded the cap.
        """
        if per_event < 1:
            raise StateError("delivery limit must be positive")
        identifiers = sorted({int(value) for value in event_ids})
        if not identifiers:
            return {}
        if len(identifiers) > 500:
            raise StateError("too many delivery events selected")
        marks = ",".join("?" for _ in identifiers)
        match, values = self._delivery_filter(state, channel)
        with self.read() if db is None else nullcontext(db) as db:
            rows = db.execute(
                "SELECT event_id,channel,status,attempts,last_error,updated_at,"
                "total FROM ("
                "SELECT d.event_id,d.channel,d.status,d.attempts,d.last_error,"
                "d.updated_at,COUNT(*) OVER (PARTITION BY d.event_id) AS total,ROW_NUMBER() OVER ("
                "PARTITION BY d.event_id ORDER BY d.channel) AS row_number "
                "FROM watch_delivery d WHERE d.event_id IN (" + marks + ")" + match +
                ") WHERE row_number <= ? ORDER BY event_id, channel",
                (*identifiers, *values, per_event),
            ).fetchall()
        output = {
            identifier: EventDeliveries() for identifier in identifiers
        }
        grouped: dict[int, list[DeliveryRow]] = {
            identifier: [] for identifier in identifiers
        }
        totals = {}
        for row in rows:
            event_id = int(row["event_id"])
            totals[event_id] = row["total"]
            grouped[event_id].append(
                DeliveryRow(
                    event_id,
                    str(row["channel"]),
                    str(row["status"]),
                    int(row["attempts"]),
                    row["last_error"],
                    row["updated_at"],
                )
            )
        for identifier in identifiers:
            output[identifier] = EventDeliveries(
                tuple(grouped[identifier]), totals.get(identifier, 0)
            )
        return output

    def notice_deliveries_for(
        self,
        cve_id: str,
        occurrences: Iterable[str],
        *,
        per_notice: int = 20,
    ) -> dict[tuple[str, int], EventDeliveries]:
        """Return capped notice deliveries for the selected report rows."""
        values = sorted({str(value) for value in occurrences if value})
        if not values:
            return {}
        if len(values) > 500:
            raise StateError("too many notice occurrences selected")
        marks = ",".join("?" for _ in values)
        with self.read() as db:
            rows = db.execute(
                "SELECT id,kind,occurrence FROM watch_event "
                "WHERE rule=? AND cve_id=? AND occurrence IN (" + marks + ")",
                (NOTICE_RULE, cve_id, *values),
            ).fetchall()
        events: dict[tuple[str, int], int] = {}
        for row in rows:
            action = "report" if row["kind"] == "reported" else "unreport"
            _, _, raw_id = str(row["occurrence"]).partition(":")
            try:
                key = (action, int(raw_id))
            except ValueError:
                continue
            events[key] = int(row["id"])
        deliveries = self.event_deliveries(
            events.values(), per_event=per_notice
        )
        return {
            key: deliveries.get(event_id, EventDeliveries())
            for key, event_id in events.items()
        }

    @staticmethod
    def _report_entry(row: Mapping[str, Any]) -> ReportedEntry:
        decoded = decoded_row(row)
        if decoded is None:
            raise StateError(
                f"watch_report row {row_id(row)} is invalid"
            )
        row = decoded
        try:
            user_id = row["user_id"]
            chain_version = row["chain_version"]
            return ReportedEntry(
                int(row["id"]),
                str(row["cve_id"]),
                str(row["action"]),
                str(row["by"]),
                row["note"],
                str(row["at"]),
                None if user_id is None else int(user_id),
                row["username"],
                row["identity_mode"],
                row["os_account"],
                row["host"],
                row["chain"],
                1 if chain_version is None else int(chain_version),
            )
        except (KeyError, IndexError, TypeError, ValueError) as exc:
            raise StateError(
                f"watch_report row {row_id(row)} is invalid"
            ) from exc

    @staticmethod
    def _latest_report_row(
        db: sqlite3.Connection, identifier: object
    ) -> sqlite3.Row | None:
        db.text_factory = decode_text
        return db.execute(
            "SELECT id,cve_id,action,by,note,at,user_id,username,identity_mode,"
            "os_account,host,chain,chain_version FROM watch_report "
            "WHERE cve_id=? ORDER BY id DESC LIMIT 1",
            (identifier,),
        ).fetchone()

    @staticmethod
    def _latest_report(
        db: sqlite3.Connection, identifier: str
    ) -> ReportedEntry | None:
        row = WatchStore._latest_report_row(db, identifier)
        return None if row is None else WatchStore._report_entry(row)

    @staticmethod
    def _record_report_notice(
        db: sqlite3.Connection,
        entry: ReportedEntry,
        channels: Sequence[str],
        now: str,
        *,
        email: str | None = None,
    ) -> int | None:
        """Queue the optional notice through the normal delivery ledger."""
        if not channels:
            return None
        label = identity_label(entry.by, entry.username)
        if entry.action == "report":
            kind = "reported"
            reason = f"reported to clients by {label}"
        else:
            kind = "unreported"
            reason = f"report withdrawn by {label}"
        details: dict[str, object] = {"by": entry.by, "note": entry.note}
        if entry.username:
            details["username"] = entry.username
        if email:
            details["email"] = email
        cursor = db.execute(
            "INSERT INTO watch_event("
            "rule,cve_id,kind,reasons_json,details_json,occurrence,initial,created_at) "
            "VALUES (?,?,?,?,?,?,0,?)",
            (
                NOTICE_RULE,
                entry.cve_id,
                kind,
                canonical_json([reason]),
                canonical_json(details),
                f"{entry.action}:{entry.id}",
                now,
            ),
        )
        event_id = int(cursor.lastrowid)
        db.executemany(
            "INSERT INTO watch_delivery("
            "event_id,channel,status,attempts,last_error,updated_at) "
            "VALUES (?,?,'pending',0,NULL,?)",
            ((event_id, channel, now) for channel in channels),
        )
        return event_id

    @staticmethod
    def _insert_report(
        db: sqlite3.Connection,
        identifier: str,
        action: str,
        identity: ReportIdentity,
        text: str | None,
        now: str,
    ) -> ReportedEntry:
        account = os_account()
        host = host_name()
        cursor = db.execute(
            "INSERT INTO watch_report(cve_id,action,by,note,at,user_id,username,"
            "identity_mode,os_account,host,chain,chain_version) "
            "VALUES (?,?,?,?,?,?,?,?,?,?,'',1)",
            (
                identifier,
                action,
                identity.display,
                text,
                now,
                identity.user_id,
                identity.username,
                identity.mode,
                account,
                host,
            ),
        )
        row_id = int(cursor.lastrowid)
        values = {
            "id": row_id,
            "cve_id": identifier,
            "action": action,
            "by": identity.display,
            "user_id": identity.user_id,
            "username": identity.username,
            "identity_mode": identity.mode,
            "os_account": account,
            "host": host,
            "note": text,
            "at": now,
        }
        previous = db.execute(
            "SELECT chain FROM watch_report WHERE id<? AND chain_version=1 "
            "ORDER BY id DESC LIMIT 1",
            (row_id,),
        ).fetchone()
        chain = chain_hash(previous["chain"] if previous else "", values)
        db.execute(
            "UPDATE watch_report SET chain=? WHERE id=?", (chain, row_id)
        )
        return ReportedEntry(
            row_id,
            identifier,
            action,
            identity.display,
            text,
            now,
            identity.user_id,
            identity.username,
            identity.mode,
            account,
            host,
            chain,
            1,
        )

    def _report_cve(
        self,
        cve_id: object,
        *,
        identity: ReportIdentity,
        recheck: Callable[[], None],
        note: object | None = None,
        force: bool = False,
        notify_channels: Iterable[str] = (),
    ) -> ReportOutcome:
        """Persist one report mark behind a resolved identity boundary.

        ``recheck`` runs inside the write transaction, so a deleted, disabled
        or otherwise changed account cannot be recorded from a stale object.
        """
        if not isinstance(identity, ReportIdentity):
            raise TypeError("a resolved report identity is required")
        identifier = normalize_cve_id(cve_id)
        text = validate_note(note)
        channels = tuple(sorted({str(name) for name in notify_channels if name}))
        self.initialize()
        now = _timestamp(self._clock)
        with self.transaction() as db:
            known = db.execute(
                "SELECT 1 FROM watch_cve WHERE cve_id=?", (identifier,)
            ).fetchone()
            if known is None:
                raise StateError(f"{identifier} is not in the watch database")
            latest = self._latest_report(db, identifier)
            if latest is not None and latest.action == "report" and not force:
                return ReportOutcome(latest, False)
            recheck()
            entry = self._insert_report(
                db, identifier, "report", identity, text, now
            )
            event_id = self._record_report_notice(
                db, entry, channels, now, email=identity.email
            )
        return ReportOutcome(entry, True, event_id, channels)

    def _unreport_cve(
        self,
        cve_id: object,
        *,
        identity: ReportIdentity,
        recheck: Callable[[], None],
        note: object | None = None,
        notify_channels: Iterable[str] = (),
    ) -> ReportOutcome:
        """Withdraw the current report mark behind the same boundary."""
        if not isinstance(identity, ReportIdentity):
            raise TypeError("a resolved report identity is required")
        identifier = normalize_cve_id(cve_id)
        text = validate_note(note)
        channels = tuple(sorted({str(name) for name in notify_channels if name}))
        self.initialize()
        now = _timestamp(self._clock)
        with self.transaction() as db:
            latest = self._latest_report(db, identifier)
            if latest is None or latest.action != "report":
                return ReportOutcome(None, False)
            recheck()
            entry = self._insert_report(
                db, identifier, "unreport", identity, text, now
            )
            event_id = self._record_report_notice(
                db, entry, channels, now, email=identity.email
            )
        return ReportOutcome(entry, True, event_id, channels)

    def reported_entries(
        self, *, limit: int | None = None, offset: int = 0
    ) -> tuple[ReportedEntry, ...]:
        """Return the append-only audit trail, oldest first, optionally paged."""
        if offset < 0:
            raise StateError("report offset must not be negative")
        if limit is None and offset:
            raise StateError("a report offset requires a limit")
        if limit is not None and limit < 1:
            raise StateError("report limit must be positive")
        sql = (
            "SELECT id,cve_id,action,by,note,at,user_id,username,"
            "identity_mode,os_account,host,chain,chain_version "
            "FROM watch_report ORDER BY id"
        )
        parameters: tuple[Any, ...] = ()
        if limit is not None:
            sql += " LIMIT ? OFFSET ?"
            parameters = (limit, offset)
        with self.read() as db:
            db.text_factory = decode_text
            rows = db.execute(sql, parameters).fetchall()
        return tuple(self._report_entry(row) for row in rows)

    def report_trail(
        self, cve_id: str, *, limit: int = 100, offset: int = 0
    ) -> tuple[ReportedEntry, ...]:
        """Return the newest report and unreport rows for one CVE."""
        if limit < 1:
            raise StateError("report limit must be positive")
        if offset < 0:
            raise StateError("report offset must not be negative")
        with self.read() as db:
            db.text_factory = decode_text
            rows = db.execute(
                "SELECT id,cve_id,action,by,note,at,user_id,username,"
                "identity_mode,os_account,host,chain,chain_version "
                "FROM watch_report WHERE cve_id=? "
                "ORDER BY id DESC LIMIT ? OFFSET ?",
                (cve_id, limit, offset),
            ).fetchall()
        return tuple(self._report_entry(row) for row in rows)

    def verify_reports(self) -> int | None:
        """Return the first broken report row id, or ``None`` when valid.

        The check never creates a missing database or table. Legacy rows are
        marked ``chain_version=0`` and skipped; the chain covers the rows
        written after the upgrade.
        """
        if not self.path.is_file():
            raise StateError("watch database not found")
        version = None
        with closing(self._connect_readonly()) as db:
            tables = {
                row[0]
                for row in db.execute(
                    "SELECT name FROM sqlite_master WHERE type='table'"
                )
            }
            if "watch_report" not in tables:
                raise StateError("watch_report table is missing")
            meta = {
                row["key"]: row["value"]
                for row in db.execute("SELECT key,value FROM watch_meta")
            } if "watch_meta" in tables else {}
            if "schema_version" not in meta:
                raise StateError("watch schema metadata is missing")
            version = meta["schema_version"]
        if version != str(SCHEMA_VERSION):
            self.initialize(create=False)
        with closing(self._connect_readonly()) as db:
            meta = {
                row["key"]: row["value"]
                for row in db.execute("SELECT key,value FROM watch_meta")
            }
            boundary = meta.get("report_legacy_max_id")
            if boundary is None:
                raise StateError("report legacy boundary is missing")
            try:
                boundary_id = int(boundary)
            except (TypeError, ValueError) as exc:
                raise StateError(
                    "report legacy boundary is invalid"
                ) from exc
            columns = {
                row["name"]
                for row in db.execute("PRAGMA table_info(watch_report)")
            }
            required = {
                "id", "cve_id", "action", "by", "note", "at", "user_id",
                "username", "identity_mode", "os_account", "host", "chain",
                "chain_version",
            }
            if not required <= columns:
                raise StateError("watch_report is missing required columns")
            db.text_factory = decode_text
            rows = db.execute(
                "SELECT * FROM watch_report ORDER BY id"
            ).fetchall()
        return self._verify_report_rows(rows, boundary_id)

    @staticmethod
    def _verify_report_rows(
        rows: Sequence[Mapping[str, object]], legacy_max_id: int
    ) -> int | None:
        previous = ""
        seen_chained = False
        for row in rows:
            original = row
            try:
                decoded = decoded_row(original)
                if decoded is None:
                    return row_id(original)
                row = decoded
                version = row["chain_version"]
                if version == 0:
                    if (
                        seen_chained
                        or row["id"] > legacy_max_id
                        or row["chain"] not in (None, "")
                        or any(
                            row[field] is not None
                            for field in (
                                "user_id",
                                "username",
                                "identity_mode",
                                "os_account",
                                "host",
                            )
                        )
                    ):
                        return row_id(row)
                    continue
                if version != 1 or row["id"] <= legacy_max_id:
                    return row_id(row)
                seen_chained = True
                values = {field: row[field] for field in REPORT_CHAIN_FIELDS}
                expected = chain_hash(previous, values)
            except (KeyError, IndexError, TypeError, ValueError, UnicodeError, OverflowError):
                return row_id(original)
            if not chain_matches(expected, row["chain"]):
                return row_id(original)
            previous = expected
        return None

    def report_chain_counts(self) -> tuple[int, int]:
        """Return ``(chained, legacy)`` report row counts."""
        if not self.path.is_file():
            raise StateError("watch database not found")
        with closing(self._connect_readonly()) as db:
            columns = {
                row["name"]
                for row in db.execute("PRAGMA table_info(watch_report)")
            }
            if "chain_version" not in columns:
                raise StateError("watch report chain is not migrated")
            rows = db.execute(
                "SELECT chain_version,COUNT(*) FROM watch_report "
                "GROUP BY chain_version"
            ).fetchall()
        chained = legacy = 0
        for version, count in rows:
            if version == 1:
                chained = int(count)
            elif version == 0:
                legacy = int(count)
            else:
                raise StateError(
                    "watch report chain has an invalid version marker"
                )
        return chained, legacy

    def reported_cves(
        self, *, limit: int | None = None, offset: int = 0
    ) -> tuple[ReportedEntry, ...]:
        """Return the latest ``report`` row of every currently reported CVE."""
        if offset < 0:
            raise StateError("report offset must not be negative")
        if limit is None and offset:
            raise StateError("a report offset requires a limit")
        if limit is not None and limit < 1:
            raise StateError("report limit must be positive")
        sql = _LATEST_REPORT_SQL + " ORDER BY r.at, r.id"
        parameters: tuple[Any, ...] = ()
        if limit is not None:
            sql += " LIMIT ? OFFSET ?"
            parameters = (limit, offset)
        with self.read() as db:
            db.text_factory = decode_text
            rows = db.execute(sql, parameters).fetchall()
        return tuple(self._report_entry(row) for row in rows)

    @staticmethod
    def _reported_marks_in(
        db: sqlite3.Connection, identifiers: Iterable[str]
    ) -> dict[str, ReportedMark]:
        values = sorted({str(value) for value in identifiers if value})
        if not values:
            return {}
        output: dict[str, ReportedMark] = {}
        for start in range(0, len(values), 500):
            chunk = values[start : start + 500]
            marks = ",".join("?" for _ in chunk)
            rows = db.execute(
                "SELECT r.cve_id,r.by,r.note,r.at,r.username FROM watch_report r "
                "JOIN (SELECT cve_id,MAX(id) AS id FROM watch_report "
                f"WHERE cve_id IN ({marks}) GROUP BY cve_id) m ON m.id=r.id "
                "WHERE r.action='report'",
                chunk,
            ).fetchall()
            for row in rows:
                output[str(row["cve_id"])] = ReportedMark(
                    str(row["cve_id"]),
                    str(row["by"]),
                    row["note"],
                    str(row["at"]),
                    row["username"],
                )
        return output

    def reported_marks(
        self, identifiers: Iterable[str], *, db: sqlite3.Connection | None = None
    ) -> dict[str, ReportedMark]:
        """Return the current mark for each of ``identifiers`` that has one."""
        with self.read() if db is None else nullcontext(db) as db:
            db.text_factory = decode_text
            return self._reported_marks_in(db, identifiers)

    def notice_deliveries(
        self, *, cve_id: str | None = None
    ) -> dict[tuple[str, int], tuple[NoticeDelivery, ...]]:
        """Return notice delivery states keyed by (action, report id)."""
        sql = (
            "SELECT e.kind,e.occurrence,d.channel,d.status,d.attempts,"
            "d.last_error FROM watch_event e "
            "JOIN watch_delivery d ON d.event_id=e.id "
            "WHERE e.rule=?"
        )
        parameters: tuple[Any, ...] = (NOTICE_RULE,)
        if cve_id is not None:
            sql += " AND e.cve_id=?"
            parameters = (NOTICE_RULE, cve_id)
        with self.read() as db:
            rows = db.execute(
                sql + " ORDER BY e.id, d.channel",
                parameters,
            ).fetchall()
        output: dict[tuple[str, int], list[NoticeDelivery]] = {}
        for row in rows:
            action = "report" if row["kind"] == "reported" else "unreport"
            _, _, raw_id = str(row["occurrence"]).partition(":")
            try:
                key = (action, int(raw_id))
            except ValueError:
                continue
            output.setdefault(key, []).append(
                NoticeDelivery(
                    str(row["channel"]),
                    str(row["status"]),
                    int(row["attempts"]),
                    row["last_error"],
                )
            )
        return {key: tuple(value) for key, value in output.items()}

    @staticmethod
    def _reported_mark(
        db: sqlite3.Connection, identifier: object
    ) -> ReportedMark | None:
        row = WatchStore._latest_report_row(db, identifier)
        if row is None or row["action"] != "report":
            return None
        return ReportedMark(
            str(row["cve_id"]),
            str(row["by"]),
            row["note"],
            str(row["at"]),
            row["username"],
        )

    @staticmethod
    def _parse_timestamp(value: str | None) -> datetime | None:
        if not value:
            return None
        try:
            parsed = datetime.fromisoformat(str(value))
        except ValueError:
            return None
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed.astimezone(timezone.utc)

    def teams_bot_conversation(
        self, tenant: str, app: str, recipient: str, service_url: str,
        conversation_id: str | None = None,
    ) -> str | None:
        """Read or save a DM reference scoped to its tenant, bot and service."""
        key = (tenant, app, recipient, service_url)
        if conversation_id is None:
            with closing(self._connect_readonly()) as db:
                row = db.execute(
                    "SELECT conversation_id FROM watch_teams_bot_conversation "
                    "WHERE tenant_id=? AND app_id=? AND recipient=? AND service_url=?", key,
                ).fetchone()
                return row[0] if row else None
        with self.transaction() as db:
            db.execute(
                "INSERT INTO watch_teams_bot_conversation VALUES (?,?,?,?,?) "
                "ON CONFLICT(tenant_id,app_id,recipient,service_url) DO UPDATE "
                "SET conversation_id=excluded.conversation_id",
                (*key, conversation_id),
            )
            return conversation_id

    def teams_bot_saved_messages(
        self, channel: str, tenant: str, app: str, event_ids: Iterable[int], *, db=None,
    ) -> tuple[Any, ...]:
        """Restore immutable card batches so new pending events cannot merge into retries."""
        from .messages import OutgoingMessage

        selected = set(event_ids)
        if not selected:
            return ()
        output = []
        with (nullcontext(db) if db is not None else closing(self._connect_readonly())) as db:
            rows = db.execute(
                "SELECT b.event_ids_json,b.messages_json FROM watch_teams_bot_batch b "
                "WHERE b.channel=? AND b.tenant_id=? AND b.app_id=? AND EXISTS ("
                "SELECT 1 FROM json_each(b.event_ids_json) ids JOIN watch_delivery d "
                "ON d.event_id=ids.value WHERE d.channel=b.channel AND d.status!='sent') "
                "ORDER BY b.rowid", (channel, tenant, app),
            )
            for row in rows:
                identifiers = set(json.loads(row[0]))
                values = json.loads(row[1])
                initial = bool(values and values[0]["initial"])
                if identifiers and (identifiers <= selected or (initial and identifiers & selected)):
                    for value in values:
                        value["event_ids"] = tuple(value["event_ids"])
                        output.append(OutgoingMessage(**value))
                    selected -= identifiers
        return tuple(output)

    def save_teams_bot_messages(
        self, channel: str, tenant: str, app: str, messages: Sequence[Any],
    ) -> None:
        """Freeze every part before the first recipient receives any part."""
        from dataclasses import asdict

        groups: dict[tuple[int, ...], list] = {}
        for message in messages:
            groups.setdefault(message.event_ids, []).append(asdict(message))
        with self.transaction() as db:
            for identifiers, values in groups.items():
                if values[0]["initial"]:
                    db.execute(
                        "UPDATE watch_teams_bot_batch SET messages_json=? "
                        "WHERE channel=? AND tenant_id=? AND app_id=? AND batch_key LIKE 'initial:%' "
                        "AND messages_json='[]' AND EXISTS (SELECT 1 FROM json_each(event_ids_json) WHERE value=?)",
                        (json.dumps(values), channel, tenant, app, identifiers[0]),
                    )
                    continue
                encoded_ids = json.dumps(sorted(identifiers))
                db.execute(
                    "INSERT OR IGNORE INTO watch_teams_bot_batch VALUES (?,?,?,?,?,?)",
                    (channel, tenant, app, encoded_ids, encoded_ids, json.dumps(values)),
                )

    def prune_teams_bot_batches(self, channel: str, tenant: str, app: str) -> None:
        """Discard card copies and destination outcomes once their events are sent."""
        from .messages import OutgoingMessage
        from .teams_bot import message_key

        with self.transaction() as db:
            batches = db.execute(
                "SELECT batch_key,messages_json FROM watch_teams_bot_batch b "
                "WHERE channel=? AND tenant_id=? AND app_id=? AND NOT EXISTS ("
                "SELECT 1 FROM json_each(b.event_ids_json) ids LEFT JOIN watch_delivery d "
                "ON d.event_id=ids.value AND d.channel=b.channel WHERE d.status IS NULL OR d.status!='sent')",
                (channel, tenant, app),
            ).fetchall()
            for batch in batches:
                keys = []
                for value in json.loads(batch["messages_json"]):
                    value["event_ids"] = tuple(value["event_ids"])
                    keys.append(message_key(OutgoingMessage(**value)))
                if any(db.execute(
                    "SELECT 1 FROM watch_teams_bot_delivery WHERE channel=? AND tenant_id=? AND app_id=? "
                    "AND message_key=? AND status!='sent' LIMIT 1", (channel, tenant, app, key),
                ).fetchone() for key in keys):
                    continue
                for key in keys:
                    db.execute(
                        "DELETE FROM watch_teams_bot_delivery WHERE channel=? AND tenant_id=? AND app_id=? AND message_key=?",
                        (channel, tenant, app, key),
                    )
                db.execute(
                    "DELETE FROM watch_teams_bot_batch WHERE channel=? AND tenant_id=? AND app_id=? AND batch_key=?",
                    (channel, tenant, app, batch["batch_key"]),
                )

    def claim_teams_bot_recipient(
        self, key: tuple[str, str, str, str, str], *, retry_ambiguous: bool,
        now: float,
    ) -> str:
        """Claim one rendered message for a destination before any activity send."""
        with self.transaction() as db:
            db.execute(
                "INSERT OR IGNORE INTO watch_teams_bot_delivery "
                "(channel,tenant_id,app_id,recipient,message_key,status,updated_at) "
                "VALUES (?,?,?,?,?,'pending',?)", (*key, _timestamp(self._clock)),
            )
            row = db.execute(
                "SELECT status,not_before,updated_at FROM watch_teams_bot_delivery WHERE "
                "channel=? AND tenant_id=? AND app_id=? AND recipient=? AND message_key=?", key,
            ).fetchone()
            if row["status"] == "sent":
                return "sent"
            if row["status"] == "sending" or (row["status"] == "ambiguous" and not retry_ambiguous):
                return "ambiguous"
            if row["not_before"] > now and row["updated_at"] <= _timestamp(self._clock):
                return "deferred"  # A later save time means the clock was ahead.
            db.execute(
                "UPDATE watch_teams_bot_delivery SET status='sending', attempts=attempts+1, "
                "updated_at=? WHERE channel=? AND tenant_id=? AND app_id=? AND recipient=? "
                "AND message_key=?", (_timestamp(self._clock), *key),
            )
            return "retrying_ambiguous" if row["status"] == "ambiguous" else "sending"

    def finish_teams_bot_recipient(
        self, key: tuple[str, str, str, str, str], status: str, *,
        error: str | None = None, not_before: float = 0,
    ) -> None:
        with self.transaction() as db:
            db.execute(
                "UPDATE watch_teams_bot_delivery SET status=?,last_error=?,not_before=?,updated_at=? "
                "WHERE channel=? AND tenant_id=? AND app_id=? AND recipient=? AND message_key=? "
                "AND status='sending'",
                (status, error, not_before, _timestamp(self._clock), *key),
            )

    def recover_sending(
        self, *, older_than_seconds: float = DELIVERY_RECOVERY_SECONDS
    ) -> int:
        """Treat deliveries left in ``sending`` by a crash as ambiguous.

        A newer ``sending`` row belongs to a live run and is left alone.
        A row dated further ahead was saved while the clock was ahead.
        """
        self.initialize()
        current = _clock_value(self._clock)
        age = timedelta(seconds=max(0.0, older_than_seconds))
        limits = (current - age).isoformat(), (current + age).isoformat()
        with self.transaction() as db:
            db.execute(
                "UPDATE watch_teams_bot_delivery SET status='ambiguous', "
                "last_error='interrupted before confirmation', updated_at=? "
                "WHERE status='sending' AND (updated_at < ? OR updated_at > ?)",
                (_timestamp(self._clock), *limits),
            )
            cursor = db.execute(
                "UPDATE watch_delivery SET status='ambiguous', "
                "first_attempt_at=COALESCE(first_attempt_at, updated_at), "
                "updated_at=?, last_error='interrupted before confirmation' "
                "WHERE status='sending' AND (updated_at < ? OR updated_at > ?)",
                (_timestamp(self._clock), *limits),
            )
            return cursor.rowcount

    @staticmethod
    def _initial_condition(
        channel: str, include_ambiguous: bool, now: str
    ) -> tuple[str, tuple[Any, ...]]:
        """Rows one initial digest may cover, including the retry backoff."""
        return (
            "d.channel=? AND e.initial=1 AND ("
            "d.status='pending' OR "
            "(d.status='failed' AND d.attempts < ? AND " + _RETRY_DUE_SQL + ") OR "
            "(d.status='ambiguous' AND ?))",
            (channel, DELIVERY_MAX_ATTEMPTS, now, now, 1 if include_ambiguous else 0),
        )

    @staticmethod
    def _initial_order(
        catalogs: Sequence[str],
    ) -> tuple[tuple[str, ...], tuple[str, ...], str]:
        """Order initial rows in SQL without building a view for each one.

        This is a close approximation of ``messages.sort_events``. KEV entries
        and active exploitation come first, then the highest CVSS score and
        EPSS. The sampled rows are sorted exactly before rendering.

        The first tuple orders rows, the second orders distinct CVEs for the
        sample, and the last value is the optional EPSS join.
        """
        kev = []
        if "cisa_kev" in catalogs:
            kev.append(
                "EXISTS (SELECT 1 FROM watch_kev k "
                "WHERE k.catalog='cisa' AND k.cve_id=e.cve_id)"
            )
        else:
            kev.append("c.cisa_kev_added IS NOT NULL")
        if "eu_kev" in catalogs:
            kev.append(
                "EXISTS (SELECT 1 FROM watch_kev k "
                "WHERE k.catalog='eu' AND k.cve_id=e.cve_id)"
            )
        exploitation = ["c.ssvc_exploitation='active'"]
        if "euvd" in catalogs:
            exploitation.append(
                "EXISTS (SELECT 1 FROM watch_euvd_alias a "
                "JOIN watch_euvd_item i ON i.euvd_id=a.euvd_id "
                "WHERE a.cve_id=e.cve_id AND i.exploited_since IS NOT NULL)"
            )
        modern = (
            "(SELECT MAX(CAST(json_extract(value,'$.score') AS REAL)) "
            "FROM json_each(c.cvss_json) "
            "WHERE json_extract(value,'$.version') <> '2.0')"
        )
        any_score = (
            "(SELECT MAX(CAST(json_extract(value,'$.score') AS REAL)) "
            "FROM json_each(c.cvss_json))"
        )
        cvss = f"COALESCE({modern}, {any_score}, -1)"
        if "euvd" in catalogs:
            euvd_score = (
                "(SELECT MAX(i.score) FROM watch_euvd_alias a "
                "JOIN watch_euvd_item i ON i.euvd_id=a.euvd_id "
                "WHERE a.cve_id=e.cve_id)"
            )
            cvss = f"MAX({cvss}, COALESCE({euvd_score}, -1))"
        join = ""
        if "epss" in catalogs:
            join = "LEFT JOIN watch_epss p ON p.cve_id=e.cve_id"
            epss = "COALESCE(p.epss, -1)"
        else:
            epss = "(-1.0)"
        kev_case = f"CASE WHEN ({' OR '.join(kev)}) THEN 0 ELSE 1 END"
        exploitation_case = (
            f"CASE WHEN ({' OR '.join(exploitation)}) THEN 0 ELSE 1 END"
        )
        order = (
            kev_case,
            exploitation_case,
            f"{cvss} DESC",
            f"{epss} DESC",
            "e.created_at",
            "e.id",
        )
        # Every sort key except the row identity is constant for one CVE, so
        # the aggregate picks the same top CVEs as the row order would.
        grouped = (
            f"MIN({kev_case})",
            f"MIN({exploitation_case})",
            f"MAX({cvss}) DESC",
            f"MAX({epss}) DESC",
            "MIN(e.created_at)",
            "MIN(e.id)",
        )
        return order, grouped, join

    def _delivery_event(
        self,
        db: sqlite3.Connection,
        row: Mapping[str, Any],
        catalogs: Sequence[str],
        marks: Mapping[str, ReportedMark] | None = None,
    ) -> DeliveryEvent | None:
        view = self._view(db, row["cve_id"], catalogs)
        if view is None:
            return None
        try:
            reasons = tuple(str(item) for item in json.loads(row["reasons_json"]))
            details = json.loads(row["details_json"] or "{}")
        except (TypeError, ValueError) as exc:
            raise StateError("watch database contains an invalid event") from exc
        if not isinstance(details, dict):
            raise StateError("watch database contains an invalid event")
        mark = (
            marks.get(str(row["cve_id"]))
            if marks is not None
            else self._reported_mark(db, row["cve_id"])
        )
        return DeliveryEvent(
            row["id"],
            row["rule"],
            row["cve_id"],
            row["kind"],
            reasons,
            bool(row["initial"]),
            row["created_at"],
            view,
            details,
            str(row["status"]),
            mark,
        )

    def delivery_events(
        self,
        channel: str,
        *,
        catalogs: Sequence[str] = (),
        now: datetime | None = None,
        include_ambiguous: bool = False,
        limit: int = DELIVERY_SELECT_LIMIT,
        event_ids: Iterable[int] | None = None,
        include_initial: bool = False,
    ) -> tuple[DeliveryEvent, ...]:
        """Return deliveries one channel may send now, oldest first.

        Initial rows are handled by :meth:`claim_initial_digest` and
        :meth:`claim_initial_chunk`, which keep the backlog out of memory.
        ``event_ids`` limits the result to those events, which the report and
        unreport commands use to attempt only their own notice.
        """
        if limit < 1:
            raise StateError("delivery batch size must be positive")
        selected: tuple[int, ...] | None = None
        if event_ids is not None:
            selected = tuple(sorted({int(value) for value in event_ids}))
            if not selected:
                return ()
            if len(selected) > DELIVERY_SELECT_LIMIT:
                raise StateError("too many delivery events selected")
        current = _clock_value(lambda: now) if now is not None else _clock_value(self._clock)
        base = (
            "SELECT e.id,e.rule,e.cve_id,e.kind,e.reasons_json,e.details_json,"
            "e.initial,e.created_at,d.status "
            "FROM watch_event e JOIN watch_delivery d ON d.event_id=e.id "
            "WHERE d.channel=? AND (e.initial=0 OR ?) AND ("
            "d.status='pending' OR "
            "(d.status='failed' AND d.attempts < ? AND " + _RETRY_DUE_SQL + ") OR "
            "(d.status='ambiguous' AND ?))"
        )
        parameters: list[Any] = [
            channel,
            include_initial,
            DELIVERY_MAX_ATTEMPTS,
            current.isoformat(),
            current.isoformat(),
            1 if include_ambiguous else 0,
        ]
        if selected is not None:
            base += " AND e.id IN (" + ",".join("?" for _ in selected) + ")"
            parameters.extend(selected)
        with self.read() as db:
            found = db.execute(
                base + (" ORDER BY e.initial, e.created_at, e.id LIMIT ?" if include_initial
                        else " ORDER BY e.created_at, e.id LIMIT ?"),
                (*parameters, limit),
            ).fetchall()
            marks = self._reported_marks_in(
                db, (row["cve_id"] for row in found)
            )
            output: list[DeliveryEvent] = []
            for row in found:
                event = self._delivery_event(db, row, catalogs, marks)
                if event is not None:
                    output.append(event)
        return tuple(output)

    def claim_initial_digest(
        self,
        channel: str,
        *,
        catalogs: Sequence[str] = (),
        now: datetime | None = None,
        max_items: int,
        include_ambiguous: bool = False,
        bot_identity: tuple[str, str] | None = None,
    ) -> InitialDigest | None:
        """Count and claim every selected initial row, sampling only the top ones.

        Counts come from SQL, and only ``max_items`` rows get a full view. The
        whole selected set moves to ``sending`` in the same transaction, so no
        event id list for the backlog is kept in Python.
        """
        if max_items < 1:
            raise StateError("initial digest sample size must be positive")
        self.initialize()
        current = _clock_value(lambda: now) if now is not None else _clock_value(self._clock)
        stamp = current.isoformat()
        try:
            with self.transaction() as db:
                condition, parameters = self._initial_condition(
                    channel, include_ambiguous, stamp
                )
                frozen = None
                if bot_identity is not None:
                    frozen = db.execute(
                        "SELECT batch_key,event_ids_json FROM watch_teams_bot_batch b "
                        "WHERE channel=? AND tenant_id=? AND app_id=? AND batch_key LIKE 'initial:%' "
                        "AND EXISTS (SELECT 1 FROM json_each(b.event_ids_json) ids "
                        "JOIN watch_delivery d ON d.event_id=ids.value "
                        "WHERE d.channel=b.channel AND d.status!='sent') ORDER BY b.rowid LIMIT 1",
                        (channel, *bot_identity),
                    ).fetchone()
                    if frozen:
                        condition += " AND e.id IN (SELECT value FROM json_each(?))"
                        parameters = (*parameters, frozen["event_ids_json"])
                        # Resume the complete obligation, never a subset of its members.
                        ready = db.execute(
                            "SELECT COUNT(*) FROM watch_event e JOIN watch_delivery d ON d.event_id=e.id WHERE " + condition,
                            parameters,
                        ).fetchone()[0]
                        if ready != db.execute("SELECT json_array_length(?)", (frozen["event_ids_json"],)).fetchone()[0]:
                            return None
                counts = db.execute(
                    "SELECT e.rule,e.kind,COUNT(*) AS count,"
                    "SUM(CASE WHEN d.status='ambiguous' THEN 1 ELSE 0 END) "
                    "AS ambiguous FROM watch_event e "
                    "JOIN watch_delivery d ON d.event_id=e.id "
                    "WHERE " + condition + " GROUP BY e.rule,e.kind "
                    "ORDER BY e.rule,e.kind",
                    parameters,
                ).fetchall()
                total = sum(int(row["count"]) for row in counts)
                if total == 0:
                    return None
                prior_ambiguous = sum(
                    int(row["ambiguous"] or 0) for row in counts
                )
                cves = int(
                    db.execute(
                        "SELECT COUNT(DISTINCT e.cve_id) FROM watch_event e "
                        "JOIN watch_delivery d ON d.event_id=e.id "
                        "WHERE " + condition,
                        parameters,
                    ).fetchone()[0]
                )
                order, grouped, join = self._initial_order(catalogs)
                sampled_cves = [
                    row["cve_id"]
                    for row in db.execute(
                        "SELECT e.cve_id FROM watch_event e "
                        "JOIN watch_delivery d ON d.event_id=e.id "
                        "JOIN watch_cve c ON c.cve_id=e.cve_id " + join +
                        " WHERE " + condition +
                        " GROUP BY e.cve_id ORDER BY " + ", ".join(grouped) +
                        " LIMIT ?",
                        (*parameters, max_items),
                    )
                ]
                if not sampled_cves:
                    return None
                placeholders = ",".join("?" for _ in sampled_cves)
                sampled = db.execute(
                    "SELECT e.id,e.rule,e.cve_id,e.kind,e.reasons_json,"
                    "e.details_json,e.initial,e.created_at,d.status,d.attempts "
                    "FROM watch_event e JOIN watch_delivery d ON d.event_id=e.id "
                    "JOIN watch_cve c ON c.cve_id=e.cve_id " + join +
                    " WHERE " + condition +
                    f" AND e.cve_id IN ({placeholders}) ORDER BY " +
                    ", ".join(order),
                    (*parameters, *sampled_cves),
                ).fetchall()
                # Read saved cards before claiming the digest. A read failure
                # rolls back the transaction without spending any retry attempts.
                saved_messages = ()
                if bot_identity is not None:
                    try:
                        saved_messages = self.teams_bot_saved_messages(
                            channel, *bot_identity, (row["id"] for row in sampled), db=db,
                        )
                    except Exception:
                        raise StateError("Teams bot batch state could not be read") from None
                if bot_identity is not None and frozen is None:
                    # SQL owns the full backlog; only the display sample becomes views.
                    db.execute(
                        "INSERT INTO watch_teams_bot_batch "
                        "SELECT ?,?,?, 'initial:' || MIN(e.id), json_group_array(e.id), '[]' "
                        "FROM watch_event e JOIN watch_delivery d ON d.event_id=e.id WHERE " + condition,
                        (channel, *bot_identity, *parameters),
                    )
                cursor = db.execute(
                    "UPDATE watch_delivery SET status='sending', "
                    "first_attempt_at=COALESCE(first_attempt_at, ?), updated_at=?, "
                    "last_error=CASE WHEN status='ambiguous' THEN ? ELSE NULL END "
                    "WHERE channel=? AND status IN ('pending','failed','ambiguous') "
                    "AND event_id IN ("
                    "SELECT e.id FROM watch_event e "
                    "JOIN watch_delivery d ON d.event_id=e.id "
                    "WHERE " + condition + ")",
                    (stamp, stamp, _INITIAL_AMBIGUOUS, channel, *parameters),
                )
                if cursor.rowcount != total:
                    raise _ClaimConflict
                marks = self._reported_marks_in(
                    db, (row["cve_id"] for row in sampled)
                )
                events = tuple(
                    event
                    for row in sampled
                    if (event := self._delivery_event(db, row, catalogs, marks))
                    is not None
                )
                return InitialDigest(
                    events,
                    tuple(
                        (row["rule"], row["kind"], int(row["count"]))
                        for row in counts
                    ),
                    cves,
                    total,
                    prior_ambiguous,
                    saved_messages,
                )
        except _ClaimConflict:
            return None

    def claim_initial_chunk(
        self,
        channel: str,
        *,
        catalogs: Sequence[str] = (),
        now: datetime | None = None,
        include_ambiguous: bool = False,
        limit: int = DELIVERY_SELECT_LIMIT,
        claim: DeliveryClaim | None = None,
    ) -> tuple[DeliveryEvent, ...]:
        """Claim and return one bounded chunk of initial rows for a webhook."""
        if limit < 1:
            raise StateError("initial delivery chunk size must be positive")
        self.initialize()
        current = _clock_value(lambda: now) if now is not None else _clock_value(self._clock)
        stamp = current.isoformat()
        try:
            with self.transaction() as db:
                condition, parameters = self._initial_condition(
                    channel, include_ambiguous, stamp
                )
                rows = db.execute(
                    "SELECT e.id,e.rule,e.cve_id,e.kind,e.reasons_json,"
                    "e.details_json,e.initial,e.created_at,d.status,d.attempts "
                    "FROM watch_event e JOIN watch_delivery d ON d.event_id=e.id "
                    "JOIN watch_cve c ON c.cve_id=e.cve_id "
                    "WHERE " + condition + " ORDER BY e.created_at, e.id LIMIT ?",
                    (*parameters, limit),
                ).fetchall()
                if not rows:
                    return ()
                identifiers = [int(row["id"]) for row in rows]
                if claim is not None:
                    claim.capture(db, channel, identifiers, stamp)
                placeholders = ",".join("?" for _ in identifiers)
                cursor = db.execute(
                    "UPDATE watch_delivery SET status='sending', "
                    "first_attempt_at=COALESCE(first_attempt_at, ?), updated_at=?, "
                    "last_error=CASE WHEN status='ambiguous' THEN ? ELSE NULL END "
                    "WHERE channel=? AND status IN ('pending','failed','ambiguous') "
                    f"AND event_id IN ({placeholders})",
                    (stamp, stamp, _INITIAL_AMBIGUOUS, channel, *identifiers),
                )
                if cursor.rowcount != len(identifiers):
                    raise _ClaimConflict
                marks = self._reported_marks_in(
                    db, (row["cve_id"] for row in rows)
                )
                return tuple(
                    event
                    for row in rows
                    if (event := self._delivery_event(db, row, catalogs, marks))
                    is not None
                )
        except _ClaimConflict:
            return ()

    def _initial_claim_stamp(self, now: datetime) -> str:
        """Return the ``updated_at`` value the claim wrote for ``now``."""
        return _clock_value(lambda: now).isoformat()

    def mark_initial_sent(self, channel: str, *, now: datetime) -> int:
        """Mark the initial rows this run claimed for ``channel`` as sent."""
        self.initialize()
        stamp = self._initial_claim_stamp(now)
        with self.transaction() as db:
            cursor = db.execute(
                "UPDATE watch_delivery SET status='sent', last_error=NULL, "
                "updated_at=? WHERE channel=? AND status='sending' "
                "AND updated_at=? "
                "AND event_id IN (SELECT id FROM watch_event WHERE initial=1)",
                (_timestamp(self._clock), channel, stamp),
            )
            return cursor.rowcount

    def mark_initial_failed(
        self,
        channel: str,
        *,
        now: datetime,
        error: str,
        attempts_limit: int | None = None,
        ambiguous: bool = False,
    ) -> int:
        """Mark the claimed initial rows failed, keeping prior ambiguity."""
        self.initialize()
        stamp = self._initial_claim_stamp(now)
        marked = _timestamp(self._clock)
        if attempts_limit is None:
            attempts_sql = "attempts=attempts+1"
            attempts_parameters: tuple[Any, ...] = ()
        else:
            attempts_sql = (
                "attempts=CASE WHEN attempts + 1 >= ? THEN ? "
                "ELSE attempts + 1 END"
            )
            attempts_parameters = (attempts_limit, DELIVERY_MAX_ATTEMPTS)
        with self.transaction() as db:
            cursor = db.execute(
                "UPDATE watch_delivery SET "
                "status=CASE WHEN ? OR last_error=? THEN 'ambiguous' "
                "ELSE 'failed' END, "
                + attempts_sql
                + ", last_error=?, updated_at=?, "
                "first_attempt_at=COALESCE(first_attempt_at, ?) "
                "WHERE channel=? AND status='sending' AND updated_at=? "
                "AND event_id IN (SELECT id FROM watch_event WHERE initial=1)",
                (
                    1 if ambiguous else 0,
                    _INITIAL_AMBIGUOUS,
                    *attempts_parameters,
                    (error or "")[:500],
                    marked,
                    marked,
                    channel,
                    stamp,
                ),
            )
            return cursor.rowcount

    def release_initial(self, channel: str, *, now: datetime) -> int:
        """Return claimed initial rows to pending (or their prior ambiguity)."""
        self.initialize()
        stamp = self._initial_claim_stamp(now)
        with self.transaction() as db:
            cursor = db.execute(
                "UPDATE watch_delivery SET "
                "status=CASE WHEN last_error=? THEN 'ambiguous' ELSE 'pending' END, "
                "last_error=NULL, updated_at=? WHERE channel=? AND status='sending' "
                "AND updated_at=? "
                "AND event_id IN (SELECT id FROM watch_event WHERE initial=1)",
                (_INITIAL_AMBIGUOUS, _timestamp(self._clock), channel, stamp),
            )
            return cursor.rowcount

    def release_delivery(self, claim: DeliveryClaim) -> int:
        """Undo an unsent claim without changing a previous failure or its retry time."""
        with self.transaction() as db:
            cursor = db.executemany(
                "UPDATE watch_delivery SET status=?,last_error=?,first_attempt_at=?,updated_at=? "
                "WHERE channel=? AND event_id=? AND status='sending' AND updated_at=?",
                claim.rows,
            )
            return cursor.rowcount

    def claim_notice(
        self,
        event_id: int,
        channel: str,
        *,
        statuses: Sequence[str] = ("pending", "failed", "ambiguous"),
        claim: DeliveryClaim | None = None,
    ) -> bool:
        """Claim one notice after earlier notices for the CVE are resolved.

        A notice for a CVE and channel waits while an earlier notice for the
        same pair is pending, sending, ambiguous, or failed below the attempt
        cap. A notice that reached the cap no longer blocks. Ambiguous rows stay
        blocking even during an explicit ambiguous retry; once an earlier notice
        completes in this run, the successor can follow it in audit order.
        """
        allowed = tuple(
            status
            for status in statuses
            if status in {"pending", "failed", "ambiguous"}
        )
        if not allowed:
            raise StateError("a delivery claim needs a retryable status")
        self.initialize()
        now = _timestamp(self._clock)
        allowed_placeholders = ",".join("?" for _ in allowed)
        notice_placeholders = ",".join("?" for _ in NOTICE_KINDS)
        with self.transaction() as db:
            event = db.execute(
                "SELECT kind,cve_id FROM watch_event WHERE id=?", (event_id,)
            ).fetchone()
            if event is None or event["kind"] not in NOTICE_KINDS:
                raise StateError("notice claim requires a notice event")
            blocking = db.execute(
                "SELECT 1 FROM watch_event p "
                "JOIN watch_delivery d ON d.event_id=p.id "
                "WHERE p.cve_id=? AND d.channel=? "
                f"AND p.kind IN ({notice_placeholders}) AND p.id < ? AND ("
                "d.status IN ('pending','sending','ambiguous') OR "
                "(d.status='failed' AND d.attempts < ?)) "
                "LIMIT 1",
                (
                    event["cve_id"],
                    channel,
                    *NOTICE_KINDS,
                    event_id,
                    DELIVERY_MAX_ATTEMPTS,
                ),
            ).fetchone()
            if blocking is not None:
                return False
            if claim is not None:
                claim.capture(db, channel, [event_id], now)
            cursor = db.execute(
                "UPDATE watch_delivery SET status='sending', "
                "first_attempt_at=COALESCE(first_attempt_at, ?), updated_at=? "
                "WHERE event_id=? AND channel=? "
                f"AND status IN ({allowed_placeholders})",
                (now, now, event_id, channel, *allowed),
            )
            return cursor.rowcount == 1

    def jira_key(self, cve_id: str, destination: str) -> str | None:
        """Keep a confirmed key even while Jira's search index is catching up."""
        with self.read() as db:
            row = db.execute(
                "SELECT json_extract(j.value, '$[1]') FROM watch_event e, "
                "json_each(e.details_json, '$.jira') j WHERE e.cve_id=? "
                "AND json_extract(j.value, '$[0]')=? ORDER BY e.id DESC LIMIT 1",
                (cve_id, destination),
            ).fetchone()
        return row[0] if row else None

    def claim_delivery(
        self,
        event_ids: Iterable[int],
        channel: str,
        *,
        statuses: Sequence[str] = ("pending", "failed", "ambiguous"),
        jira_cve: str | None = None,
        jira_channels: Sequence[str] = (),
        claim: DeliveryClaim | None = None,
    ) -> bool:
        """Atomically move this run's rows to ``sending``.

        The update is conditional on the current status, so two runs that
        selected the same rows cannot both send them. A partial claim is
        rolled back and reported as a loss.
        """
        identifiers = sorted({int(value) for value in event_ids})
        if not identifiers:
            return False
        allowed = tuple(
            status
            for status in statuses
            if status in {"pending", "failed", "ambiguous"}
        )
        if not allowed:
            raise StateError("a delivery claim needs a retryable status")
        now = _timestamp(self._clock)
        allowed_placeholders = ",".join("?" for _ in allowed)
        try:
            with self.transaction() as db:
                if jira_cve:
                    # Different rules can claim different events for the same ticket.
                    # Don't race another sender or bypass an unresolved create.
                    waiting = db.execute(
                        "SELECT d.status,d.updated_at FROM watch_delivery d "
                        "JOIN watch_event e ON e.id=d.event_id WHERE e.cve_id=? "
                        "AND d.status IN ('sending','ambiguous') AND d.channel IN ("
                        + ",".join("?" for _ in jira_channels) + ")",
                        (jira_cve, *jira_channels),
                    )
                    current = _clock_value(self._clock)
                    cutoff = current - timedelta(minutes=5)
                    # A later time was saved while the clock was ahead.
                    ahead = current + timedelta(seconds=DELIVERY_RECOVERY_SECONDS)
                    if any(row["status"] == "sending" or "ambiguous" not in allowed
                           or cutoff < datetime.fromisoformat(row["updated_at"]) <= ahead for row in waiting):
                        return False
                if claim is not None:
                    claim.capture(db, channel, identifiers, now)
                changed = 0
                # Keep each statement well below SQLite's variable limit while
                # still claiming the whole group in one transaction.
                for start in range(0, len(identifiers), 500):
                    chunk = identifiers[start : start + 500]
                    placeholders = ",".join("?" for _ in chunk)
                    cursor = db.execute(
                        "UPDATE watch_delivery SET status='sending', "
                        "first_attempt_at=COALESCE(first_attempt_at, ?), updated_at=? "
                        f"WHERE channel=? AND event_id IN ({placeholders}) "
                        f"AND status IN ({allowed_placeholders})",
                        (now, now, channel, *chunk, *allowed),
                    )
                    changed += cursor.rowcount
                if changed != len(identifiers):
                    raise _ClaimConflict
        except _ClaimConflict:
            return False
        return True

    def reset_failed(self, channel: str) -> int:
        """Make every failed row eligible for an explicit retry."""
        self.initialize()
        with self.transaction() as db:
            cursor = db.execute(
                "UPDATE watch_delivery SET attempts=0, first_attempt_at=NULL, "
                "updated_at=? WHERE channel=? AND status='failed'",
                (DELIVERY_RETRY_FLOOR, channel),
            )
            return cursor.rowcount

    def mark_delivery(
        self,
        event_ids: Iterable[int],
        channel: str,
        status: str,
        *,
        error: str | None = None,
        attempts_limit: int | None = None,
        jira_ticket: tuple[str, str] | None = None,
    ) -> int:
        """Move delivery rows through the state machine in one transaction.

        ``sent`` is final. An ``ambiguous`` row may only become ``sent`` or
        stay ``ambiguous`` (plus the internal claim to ``sending``), so a stale
        or retried attempt can never downgrade it to ``failed``.
        """
        if status not in DELIVERY_PREDECESSORS:
            raise StateError(f"unknown delivery status {status!r}")
        identifiers = sorted({int(value) for value in event_ids})
        if not identifiers:
            return 0
        now = _timestamp(self._clock)
        retryable = status in {"failed", "ambiguous"}
        allowed = DELIVERY_PREDECESSORS[status]
        allowed_placeholders = ",".join("?" for _ in allowed)
        changed = 0
        with self.transaction() as db:
            for identifier in identifiers:
                if retryable:
                    if attempts_limit is not None:
                        cursor = db.execute(
                            "UPDATE watch_delivery SET status=?, "
                            "attempts=CASE WHEN attempts + 1 >= ? THEN ? "
                            "ELSE attempts + 1 END, last_error=?, updated_at=?, "
                            "first_attempt_at=COALESCE(first_attempt_at, ?) "
                            "WHERE event_id=? AND channel=? "
                            f"AND status IN ({allowed_placeholders})",
                            (
                                status,
                                attempts_limit,
                                DELIVERY_MAX_ATTEMPTS,
                                (error or "")[:500],
                                now,
                                now,
                                identifier,
                                channel,
                                *allowed,
                            ),
                        )
                    else:
                        cursor = db.execute(
                            "UPDATE watch_delivery SET status=?, "
                            "attempts=attempts+1, last_error=?, updated_at=?, "
                            "first_attempt_at=COALESCE(first_attempt_at, ?) "
                            "WHERE event_id=? AND channel=? "
                            f"AND status IN ({allowed_placeholders})",
                            (
                                status,
                                (error or "")[:500],
                                now,
                                now,
                                identifier,
                                channel,
                                *allowed,
                            ),
                        )
                else:
                    cursor = db.execute(
                        "UPDATE watch_delivery SET status=?, last_error=NULL, "
                        "updated_at=?, first_attempt_at=COALESCE(first_attempt_at, ?) "
                        "WHERE event_id=? AND channel=? "
                        f"AND status IN ({allowed_placeholders})",
                        (status, now, now, identifier, channel, *allowed),
                    )
                changed += cursor.rowcount
                if cursor.rowcount and status == "sent" and jira_ticket:
                    db.execute(
                        "UPDATE watch_event SET details_json=json_set(details_json, ?, json(?)) WHERE id=?",
                        (f'$.jira."{channel}"', canonical_json(jira_ticket), identifier),
                    )
        return changed

    def delivery_status(
        self, channels: Iterable[str] = ()
    ) -> tuple[DeliveryStatusRow, ...]:
        """Return per-channel delivery counts for status output."""
        with self.read() as db:
            rows = db.execute(
                "SELECT channel,status,COUNT(*) AS count,"
                "MAX(CASE WHEN status='sent' THEN updated_at END) AS last_success,"
                "SUM(CASE WHEN status='failed' AND attempts >= ? THEN 1 ELSE 0 END) "
                "AS given_up "
                "FROM watch_delivery GROUP BY channel,status",
                (DELIVERY_MAX_ATTEMPTS,),
            ).fetchall()
        values: dict[str, dict[str, Any]] = {}
        for row in rows:
            entry = values.setdefault(
                row["channel"],
                {
                    "pending": 0,
                    "sending": 0,
                    "failed": 0,
                    "given_up": 0,
                    "ambiguous": 0,
                    "last_success": None,
                },
            )
            if row["status"] in {"pending", "sending", "failed", "ambiguous"}:
                entry[row["status"]] = int(row["count"])
            if row["status"] == "failed" and row["given_up"]:
                entry["given_up"] = int(row["given_up"])
            if row["last_success"] and (
                entry["last_success"] is None
                or row["last_success"] > entry["last_success"]
            ):
                entry["last_success"] = row["last_success"]
        for channel in channels:
            values.setdefault(
                channel,
                {
                    "pending": 0,
                    "sending": 0,
                    "failed": 0,
                    "given_up": 0,
                    "ambiguous": 0,
                    "last_success": None,
                },
            )
        return tuple(
            DeliveryStatusRow(channel, **values[channel])
            for channel in sorted(values)
        )

    def prune_euvd(self, *, now: datetime) -> int | None:
        """Delete old, non-exploited items that no stored CVE refers to."""
        self.initialize()
        today = now.date().isoformat()
        with self.transaction() as db:
            row = db.execute(
                "SELECT value FROM watch_meta WHERE key='euvd_prune_date'"
            ).fetchone()
            if row is not None and row["value"] == today:
                return None
            cutoff = (now - timedelta(days=EUVD_MAX_AGE_DAYS)).isoformat()
            cursor = db.execute(
                "DELETE FROM watch_euvd_item "
                "WHERE exploited_since IS NULL AND seen_at < ? "
                "AND NOT EXISTS ("
                "SELECT 1 FROM watch_euvd_alias a "
                "JOIN watch_cve c ON c.cve_id=a.cve_id "
                "WHERE a.euvd_id=watch_euvd_item.euvd_id)",
                (cutoff,),
            )
            self._set_meta(db, {"euvd_prune_date": today})
            return cursor.rowcount

    def sync_lookups(
        self,
        catalogs: Sequence[str],
        *,
        initial_window_start: str | None,
        now: datetime,
        include_euvd: bool = True,
    ) -> int:
        """Create, keep and remove lookup entries from current triggers."""
        self.initialize()
        stamp = _timestamp(lambda: now)
        catalog_names = {"cisa_kev": "cisa", "eu_kev": "eu"}
        with self.transaction() as db:
            candidates: set[str] = set()
            if initial_window_start is not None:
                for source_name in catalogs:
                    catalog = catalog_names.get(source_name, source_name)
                    if catalog not in KEV_CATALOGS:
                        continue
                    candidates.update(
                        row["cve_id"]
                        for row in db.execute(
                            "SELECT k.cve_id FROM watch_kev k "
                            "WHERE k.catalog=? AND k.date_added IS NOT NULL "
                            "AND substr(k.date_added,1,10) >= ? "
                            "AND NOT EXISTS ("
                            "SELECT 1 FROM watch_cve c WHERE c.cve_id=k.cve_id)",
                            (catalog, initial_window_start[:10]),
                        )
                    )
            if include_euvd:
                candidates.update(
                    row["cve_id"]
                    for row in db.execute(
                        "SELECT DISTINCT a.cve_id FROM watch_euvd_item i "
                        "JOIN watch_euvd_alias a ON a.euvd_id=i.euvd_id "
                        "WHERE i.exploited_since IS NOT NULL "
                        "AND NOT EXISTS ("
                        "SELECT 1 FROM watch_cve c WHERE c.cve_id=a.cve_id)"
                    )
                )
            existing = {
                row["cve_id"] for row in db.execute("SELECT cve_id FROM watch_lookup")
            }
            for identifier in sorted(candidates - existing):
                db.execute(
                    "INSERT INTO watch_lookup(cve_id,attempts,next_attempt_at,last_error) "
                    "VALUES (?,0,?,NULL)",
                    (identifier, stamp),
                )
            for identifier in sorted(existing - candidates):
                db.execute("DELETE FROM watch_lookup WHERE cve_id=?", (identifier,))
            return len(candidates)

    def due_lookups(self, *, now: datetime, limit: int = 25) -> tuple[LookupRow, ...]:
        # No retry waits longer than this. A later one was saved while the clock was ahead.
        latest = _timestamp(lambda: now + timedelta(hours=LOOKUP_RETRY_CAP_HOURS))
        with self.read() as db:
            rows = db.execute(
                "SELECT cve_id,attempts,next_attempt_at,last_error FROM watch_lookup "
                "WHERE next_attempt_at <= ? OR next_attempt_at > ? "
                "ORDER BY next_attempt_at, cve_id LIMIT ?",
                (_timestamp(lambda: now), latest, limit),
            ).fetchall()
        return tuple(
            LookupRow(
                row["cve_id"],
                row["attempts"],
                row["next_attempt_at"],
                row["last_error"],
            )
            for row in rows
        )

    def lookup_failed(self, identifier: str, *, error: str, now: datetime) -> None:
        self.initialize()
        stamp = _timestamp(lambda: now)
        with self.transaction() as db:
            row = db.execute(
                "SELECT attempts FROM watch_lookup WHERE cve_id=?", (identifier,)
            ).fetchone()
            if row is None:
                return
            attempts = row["attempts"] + 1
            hours = min(2 ** min(attempts - 1, 10), LOOKUP_RETRY_CAP_HOURS)
            following = _timestamp(lambda: now + timedelta(hours=hours))
            db.execute(
                "UPDATE watch_lookup SET attempts=?,next_attempt_at=?,last_error=? "
                "WHERE cve_id=?",
                (attempts, following, error[:500], identifier),
            )

    def view(self, identifier: str, *, catalogs: Sequence[str] = (),
             db: sqlite3.Connection | None = None) -> Any | None:
        with self.read() if db is None else nullcontext(db) as db:
            return self._view(db, identifier, catalogs)

    def status(self, *, catalogs: Sequence[str] = ()) -> dict[str, Any]:
        with self.read() as db:
            try:
                meta = {
                    row["key"]: row["value"]
                    for row in db.execute("SELECT key,value FROM watch_meta")
                }
                row_count = db.execute("SELECT COUNT(*) FROM watch_cve").fetchone()[0]
                euvd_items = db.execute(
                    "SELECT COUNT(*) FROM watch_euvd_item"
                ).fetchone()[0]
                cisa_kev = db.execute(
                    "SELECT COUNT(*) FROM watch_kev WHERE catalog='cisa'"
                ).fetchone()[0]
                eu_kev = db.execute(
                    "SELECT COUNT(*) FROM watch_kev WHERE catalog='eu'"
                ).fetchone()[0]
                any_kev = db.execute(
                    "SELECT COUNT(DISTINCT cve_id) FROM watch_kev"
                ).fetchone()[0]
                if "cisa_kev" in catalogs:
                    cisa_watched = {
                        row["cve_id"]
                        for row in db.execute(
                            "SELECT DISTINCT k.cve_id FROM watch_kev k "
                            "JOIN watch_cve c ON c.cve_id=k.cve_id "
                            "WHERE k.catalog='cisa'"
                        )
                    }
                else:
                    cisa_watched = {
                        row["cve_id"]
                        for row in db.execute(
                            "SELECT cve_id FROM watch_cve "
                            "WHERE cisa_kev_added IS NOT NULL "
                            "OR cisa_kev_due IS NOT NULL "
                            "OR cisa_required_action IS NOT NULL "
                            "OR cisa_ransomware IS NOT NULL"
                        )
                    }
                if "eu_kev" in catalogs:
                    eu_watched = {
                        row["cve_id"]
                        for row in db.execute(
                            "SELECT DISTINCT k.cve_id FROM watch_kev k "
                            "JOIN watch_cve c ON c.cve_id=k.cve_id "
                            "WHERE k.catalog='eu'"
                        )
                    }
                else:
                    eu_watched = set()
                active_query = "SELECT cve_id FROM watch_cve WHERE ssvc_exploitation='active'"
                if "cve_list" in catalogs:
                    active_query += (
                        " UNION SELECT p.cve_id FROM watch_provider p JOIN watch_cve c USING(cve_id) "
                        "WHERE p.source='cve_list' AND json_extract(p.record_json,'$.ssvc_exploitation')='active'"
                    )
                active_ssvc = db.execute(f"SELECT COUNT(*) FROM ({active_query})").fetchone()[0]
                epss_rows = db.execute("SELECT COUNT(*) FROM watch_epss").fetchone()[0]
                epss_date = db.execute(
                    "SELECT MAX(score_date) FROM watch_epss"
                ).fetchone()[0]
                lookups = db.execute("SELECT COUNT(*) FROM watch_lookup").fetchone()[0]
                reported = db.execute(
                    "SELECT COUNT(*) FROM (" + _LATEST_REPORT_SQL + ")"
                ).fetchone()[0]
            finally:
                db.rollback()
        return {
            "database": self.path,
            "meta": meta,
            "rows": row_count,
            "euvd_items": euvd_items,
            "cisa_kev": cisa_kev,
            "eu_kev": eu_kev,
            "any_kev": any_kev,
            "cisa_watched": len(cisa_watched),
            "eu_watched": len(eu_watched),
            "any_watched": len(cisa_watched | eu_watched),
            "active_ssvc": active_ssvc,
            "epss_rows": epss_rows,
            "epss_date": epss_date,
            "lookups": lookups,
            "reported": reported,
        }
