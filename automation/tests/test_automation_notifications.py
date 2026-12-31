from collections import deque
from dataclasses import replace
import json
from pathlib import Path
import sqlite3
from types import SimpleNamespace
import uuid

import pytest

from cvebeacon_automation.common import AutomationError, Secret, digest
from cvebeacon_automation.config import Config
from cvebeacon_automation.http import Response, TransportError
from cvebeacon_automation.notifications import service
from cvebeacon_automation.notifications.adapters import bind, retry_delay, split_message, validate_channels
from cvebeacon_automation.notifications.ledger import destination, ledger, prepare
from cvebeacon_automation.notifications.reader import core_reader, event_batch, render_event

from cvebeacon.clients import affected_clients_on_connection
from cvebeacon.models import (
    Applicability,
    Asset, Evidence,
    Finding,
    QueryResult,
    Vulnerability,
)
from cvebeacon.state import StateStore


TOKEN = "1234:SYNTHETIC_NOTIFICATION_CANARY_ONLY_000"
HOOK = "https://discord.com/api/webhooks/1234/SYNTHETIC_NOTIFICATION_CANARY_ONLY_000"
SLACK = "https://hooks.slack.com/services/TFAKE/BFAKE/SYNTHETICCANARYONLY00000000"


class Clock:
    def __init__(self):
        self.value = 2000000000.0

    def now(self):
        return self.value

    def sleep(self, seconds):
        self.value += seconds


class Wire:
    def __init__(self, responses=()):
        self.calls = []
        self.responses = deque(responses)
        self.bounds = []

    def factory(self, url, **bounds):
        self.bounds.append(bounds)
        return self

    def request(self, method, url, *, headers=None, body=b""):
        self.calls.append((method, url, headers or {}, body))
        if method == "GET":
            return Response(404, {}, b'{"errcode":"M_NOT_FOUND","error":"absent"}')
        if self.responses:
            result = self.responses.popleft()
            if isinstance(result, BaseException):
                raise result
            return result
        if "telegram.org" in url:
            return Response(200, {}, b'{"ok":true,"result":{"message_id":1}}')
        if "discord.com" in url:
            return Response(200, {}, b'{"id":"1234"}')
        if "slack.com" in url:
            return Response(200, {}, b"ok")
        return Response(200, {}, b'{"event_id":"$synthetic"}')


def channel(provider, name=None, **extra):
    item = {"id": name or provider, "provider": provider}
    if provider == "telegram":
        item.update(token={"env": "NOTIFY_TELEGRAM"}, chat_id="-1001234")
    elif provider in {"discord", "slack"}:
        item.update(webhook={"env": "NOTIFY_" + provider.upper()})
    else:
        item.update(token={"env": "NOTIFY_MATRIX"}, homeserver="https://matrix.example.invalid", room_id="!synthetic:example.invalid")
    return {**item, **extra}


@pytest.fixture
def secrets(monkeypatch):
    monkeypatch.setenv("NOTIFY_TELEGRAM", TOKEN)
    monkeypatch.setenv("NOTIFY_DISCORD", HOOK)
    monkeypatch.setenv("NOTIFY_SLACK", SLACK)
    monkeypatch.setenv("NOTIFY_MATRIX", "SYNTHETIC_MATRIX_CANARY_ONLY")


def config(tmp_path, providers=("telegram", "discord", "slack", "matrix")):
    return Config(tmp_path / "auto.toml", tmp_path / "state", tmp_path / "staging", tmp_path / "merged.json",
                  tmp_path / "core.toml", (), notifications=tuple(channel(p) for p in providers))


def core(tmp_path, *, version=3, payload=None, count=1, run=None):
    filename = tmp_path / "core.db"
    db = sqlite3.connect(filename)
    db.executescript("""CREATE TABLE schema_info(version INTEGER NOT NULL);
        CREATE TABLE runs(run_id TEXT PRIMARY KEY);
        CREATE TABLE events(event_id INTEGER PRIMARY KEY AUTOINCREMENT,run_id TEXT NOT NULL,
          occurred_at TEXT NOT NULL,asset_id TEXT NOT NULL,cve_id TEXT NOT NULL,event_type TEXT NOT NULL,
          fingerprint TEXT NOT NULL,payload_json TEXT NOT NULL);
        CREATE TABLE deliveries(event_id INTEGER,channel TEXT,state TEXT);""")
    db.execute("INSERT INTO schema_info VALUES (?)", (version,))
    run = run or str(uuid.uuid4())
    db.execute("INSERT INTO runs VALUES (?)", (run,))
    if payload is None:
        payload = {"asset": {"product": "sample", "version": "1.0", "system_id": "PRIVATE-SOURCE-CANARY"},
                   "vulnerability": {"cvss_score": 8.1, "cisa_kev": True, "eu_kev": None,
                                     "references": ["SECRET-METADATA-CANARY"]}, "applicability": "needs_review",
                   "reason": "INTERNAL-PATH-CANARY", "evidence": [{"source": "PRIVATE-SOURCE-CANARY"}]}
    encoded = payload if isinstance(payload, str) else json.dumps(payload)
    for index in range(count):
        db.execute("INSERT INTO events(run_id,occurred_at,asset_id,cve_id,event_type,fingerprint,payload_json) VALUES (?,?,?,?,?,?,?)",
                   (run, "2026-10-04T00:00:00Z", "asset-a", "CVE-2026-1234", "new", str(index), encoded))
    db.execute("INSERT INTO deliveries VALUES (1,'teams','pending')")
    db.commit()
    db.close()
    return filename


def dispatch(cfg, filename, wire, clock):
    return service.dispatch(cfg, filename, transport_factory=wire.factory, clock=clock.now,
                            sleeper=clock.sleep, random_value=lambda: 0)


def test_configuration_is_finite_without_secret_reads(tmp_path, monkeypatch):
    monkeypatch.setattr(Secret, "resolve", lambda self: pytest.fail("validation must not read credentials"))
    parsed = validate_channels(tuple(channel(p) for p in ("telegram", "discord", "slack", "matrix")), tmp_path)
    assert len(parsed) == 4
    assert "NOTIFY_" not in repr(parsed)


@pytest.mark.parametrize("update", [{"provider": "unknown"}, {"arbitrary": "CANARY"}, {"max_attempts": True},
                                  {"timeout_seconds": float("nan")}, {"max_parts": 0}, {"batch_size": 1000},
                                  {"webhook": "https://secret.invalid"}, {"retry_base_seconds": 60, "retry_max_seconds": 30}])
def test_bad_configuration_fails_safely(tmp_path, update):
    with pytest.raises(AutomationError) as caught:
        validate_channels(({**channel("discord"), **update},), tmp_path)
    assert "CANARY" not in str(caught.value)


@pytest.mark.parametrize("value", ["http://discord.com/api/webhooks/1234/" + "x" * 32,
    "https://discord.com.attacker.invalid/api/webhooks/1234/" + "x" * 32,
    HOOK + "?redirect=secret", HOOK + "/extra", HOOK.replace("discord.com", "discord.com:444"),
    HOOK.replace("discord.com", "secret@discord.com"), HOOK.replace("/webhooks/", "/%77ebhooks/")])
def test_resolved_webhook_restricted(tmp_path, monkeypatch, value):
    monkeypatch.setenv("NOTIFY_DISCORD", value)
    with pytest.raises(AutomationError):
        bind(validate_channels((channel("discord"),), tmp_path)[0])


@pytest.mark.parametrize("home", ["http://localhost", "https://secret@matrix.invalid", "https://matrix.invalid/path", "https://matrix.invalid/?secret=yes"])
def test_matrix_origin_is_explicit(tmp_path, home):
    with pytest.raises(AutomationError):
        validate_channels((channel("matrix", homeserver=home),), tmp_path)


def test_all_provider_wire_contracts_and_core_readonly(tmp_path, secrets):
    cfg, filename, wire, clock = config(tmp_path), core(tmp_path), Wire(), Clock()
    before = filename.read_bytes()
    result = dispatch(cfg, filename, wire, clock)
    assert not result["unhealthy"]
    assert result["attempted"] == 4
    assert len(wire.calls) == 5
    assert filename.read_bytes() == before
    original = sqlite3.connect(filename).execute("SELECT state FROM deliveries").fetchone()[0]
    assert original == "pending"
    bodies = [(method, url, headers, json.loads(body)) for method, url, headers, body in wire.calls if body]
    telegram = next(item for item in bodies if "telegram.org" in item[1])
    assert telegram[0] == "POST" and telegram[1].endswith("/sendMessage")
    assert "parse_mode" not in telegram[3] and telegram[3]["chat_id"] == "-1001234"
    discord = next(item for item in bodies if "discord.com" in item[1])
    assert discord[1].endswith("?wait=true") and "/api/v10/" in discord[1]
    assert discord[3]["allowed_mentions"] == {"parse": []}
    slack = next(item for item in bodies if "slack.com" in item[1])
    assert slack[3]["blocks"][0]["text"]["type"] == "plain_text"
    matrix = next(item for item in bodies if item[0] == "PUT")
    assert "/%21synthetic%3Aexample.invalid/send/m.room.message/cveb-" in matrix[1]
    assert matrix[2]["Authorization"] == "Bearer SYNTHETIC_MATRIX_CANARY_ONLY"
    assert matrix[3]["m.mentions"] == {}
    for item in bodies:
        text = json.dumps(item[3])
        assert "needs_review" in text.replace("\\", "")
        assert "INTERNAL-PATH-CANARY" not in text and "PRIVATE-SOURCE-CANARY" not in text and "SECRET-METADATA-CANARY" not in text
    assert dispatch(cfg, filename, wire, clock)["attempted"] == 0
    public = json.dumps(result) + json.dumps(service.delivery_status(cfg))
    assert TOKEN not in public and HOOK not in public and "SYNTHETIC_MATRIX_CANARY_ONLY" not in public
    raw = (cfg.state_dir / "notification-ledger.sqlite3").read_bytes()
    assert TOKEN.encode() not in raw and HOOK.encode() not in raw and SLACK.encode() not in raw


@pytest.mark.parametrize("problem", [TransportError("CANARY", True), Response(200, {}, b'{"ok":"true"}'),
                                   Response(204, {}, b""), Response(500, {}, b"SECRET-CANARY"),
                                   Response(302, {"location": "https://SECRET-CANARY.invalid"}, b"")])
def test_nonidempotent_ambiguity_does_not_replay(tmp_path, secrets, problem):
    cfg, filename, wire, clock = config(tmp_path, ("discord",)), core(tmp_path), Wire((problem,)), Clock()
    result = dispatch(cfg, filename, wire, clock)
    assert result["channels"]["discord"]["states"]["ambiguous"] == 1
    clock.value += 100000
    assert dispatch(cfg, filename, wire, clock)["attempted"] == 0
    assert len(wire.calls) == 1
    assert "CANARY" not in json.dumps(result)


def test_definite_pretransmission_failure_retries(tmp_path, secrets):
    cfg, filename, clock = config(tmp_path, ("telegram",)), core(tmp_path), Clock()
    wire = Wire((TransportError("SECRET", False),))
    first = dispatch(cfg, filename, wire, clock)
    assert first["channels"]["telegram"]["states"]["retryable"] == 1
    clock.value += 31
    assert dispatch(cfg, filename, wire, clock)["channels"]["telegram"]["states"]["accepted"] == 1


@pytest.mark.parametrize("provider,response,delay", [
    ("telegram", Response(429, {}, b'{"ok":false,"parameters":{"retry_after":500000}}'), 500000),
    ("discord", Response(429, {"retry-after": "500000"}, b'{"retry_after":0.25}'), 500000),
    ("slack", Response(429, {"retry-after": "500000"}, b"secret"), 500000),
    ("matrix", Response(429, {}, b'{"errcode":"M_LIMIT_EXCEEDED","retry_after_ms":500000000}'), 500000)])
def test_rate_limit_units_and_no_downward_clamp(tmp_path, secrets, provider, response, delay):
    cfg, filename, clock = config(tmp_path, (provider,)), core(tmp_path), Clock()
    wire = Wire((response,))
    result = dispatch(cfg, filename, wire, clock)
    assert result["channels"][provider]["states"]["retryable"] == 1
    with ledger(cfg, readonly=True) as db:
        due_at = db.execute("SELECT next_retry FROM deliveries").fetchone()[0]
    assert due_at >= clock.value + delay
    clock.value += delay - 4  # The dispatcher may wait up to three seconds for a due part.
    assert dispatch(cfg, filename, wire, clock)["attempted"] == 0
    clock.value += 3
    assert dispatch(cfg, filename, wire, clock)["attempted"] == 1
    assert clock.value >= due_at


def test_matrix_retries_identical_transaction_and_body(tmp_path, secrets):
    cfg, filename, clock = config(tmp_path, ("matrix",)), core(tmp_path), Clock()
    wire = Wire((TransportError("SYNTHETIC_MATRIX_CANARY_ONLY", True),))
    assert dispatch(cfg, filename, wire, clock)["channels"]["matrix"]["states"]["retryable"] == 1
    clock.value += 31
    assert not dispatch(cfg, filename, wire, clock)["unhealthy"]
    puts = [item for item in wire.calls if item[0] == "PUT"]
    assert len(puts) == 2 and puts[0][1:] == puts[1][1:]


@pytest.mark.parametrize("response", [Response(200, {}, b'{"algorithm":"m.megolm.v1.aes-sha2"}'),
    Response(403, {}, b'{"errcode":"M_FORBIDDEN"}'), Response(404, {}, b"bad-json")])
def test_matrix_refuses_encrypted_or_unknown_rooms(tmp_path, secrets, response):
    class Encrypted(Wire):
        def request(self, method, url, **kwargs):
            self.calls.append((method, url, kwargs))
            return response
    cfg, filename, wire, clock = config(tmp_path, ("matrix",)), core(tmp_path), Encrypted(), Clock()
    assert dispatch(cfg, filename, wire, clock)["channels"]["matrix"]["states"]["permanent"] == 1
    assert len(wire.calls) == 1 and wire.calls[0][0] == "GET"


@pytest.mark.parametrize("provider,state", [("discord", "ambiguous"), ("matrix", "accepted")])
def test_inflight_process_death_recovery(tmp_path, secrets, provider, state):
    cfg, filename, clock = config(tmp_path, (provider,)), core(tmp_path), Clock()
    target = bind(validate_channels(cfg.notifications, tmp_path)[0])
    with core_reader(filename) as db:
        row = event_batch(db)[0]
        key, text = render_event(row)
    with ledger(cfg) as db:
        destination(db, target)
        prepare(db, target, key, split_message(text, target.channel), clock.value)
        with db:
            db.execute("UPDATE deliveries SET state='sending',attempts=1")
    wire = Wire()
    result = dispatch(cfg, filename, wire, clock)
    assert result["channels"][provider]["states"][state] == 1
    assert len(wire.calls) == (2 if provider == "matrix" else 0)


def test_run_uuid_prevents_replaced_database_event_id_collision(tmp_path, secrets):
    cfg, filename, wire, clock = config(tmp_path, ("discord",)), core(tmp_path), Wire(), Clock()
    assert dispatch(cfg, filename, wire, clock)["attempted"] == 1
    db = sqlite3.connect(filename)
    run = str(uuid.uuid4())
    db.execute("UPDATE events SET run_id=?", (run,))
    db.commit()
    db.close()
    clock.value += 1
    assert dispatch(cfg, filename, wire, clock)["attempted"] == 1


@pytest.mark.parametrize("version", [1, 4, "3"])
def test_unknown_core_schema_fails_without_send(tmp_path, secrets, version):
    cfg, filename, wire, clock = config(tmp_path, ("slack",)), core(tmp_path, version=version), Wire(), Clock()
    if version == "3":
        # INTEGER affinity coerces ordinary strings; force a genuine wrong SQLite type.
        db = sqlite3.connect(filename)
        db.execute("UPDATE schema_info SET version='future'")
        db.commit()
        db.close()
    result = dispatch(cfg, filename, wire, clock)
    assert result["unhealthy"] and result["errors"] and not wire.calls


def test_oversized_core_payload_is_not_materialized_or_sent(tmp_path, secrets):
    cfg, filename, wire, clock = config(tmp_path, ("discord",)), core(tmp_path, payload="x" * 200000), Wire(), Clock()
    result = dispatch(cfg, filename, wire, clock)
    assert result["unhealthy"] and not wire.calls


def test_readonly_connection_rejects_writes(tmp_path):
    filename = core(tmp_path)
    with core_reader(filename) as db:
        assert db.execute("PRAGMA query_only").fetchone()[0] == 1
        assert db.in_transaction
        with pytest.raises(sqlite3.OperationalError):
            db.execute("UPDATE schema_info SET version=4")


def test_all_alert_channels_share_one_core_read_snapshot(tmp_path, secrets, monkeypatch):
    cfg, filename, clock, wire = config(tmp_path), core(tmp_path), Clock(), Wire()
    reads = []
    def counted_reader(path):
        reads.append(path)
        return core_reader(path)
    monkeypatch.setattr(service, "core_reader", counted_reader)
    assert dispatch(cfg, filename, wire, clock)["attempted"] == 4
    assert reads == [filename]


def test_long_unicode_safe_wire_budget(tmp_path, secrets):
    text = "😀_*[]<&" * 700
    for provider in ("telegram", "discord", "slack", "matrix"):
        item = validate_channels((channel(provider),), tmp_path)[0]
        parts = split_message(text, item)
        assert len(parts) > 1
        wire = Wire()
        bound = bind(item)
        for index, part in enumerate(parts):
            assert bound.send(part, "txn" + str(index), transport_factory=wire.factory).state == "accepted"
        for _, _, _, body in wire.calls:
            if not body:
                continue
            payload = json.loads(body)
            assert len(body) <= 32768
            if provider == "discord":
                assert len(payload["content"].encode("utf-16-le")) // 2 <= 2000
            if provider == "telegram":
                assert len(payload["text"].encode("utf-16-le")) // 2 <= 4096
            if provider == "slack":
                assert len(payload["blocks"][0]["text"]["text"]) <= 3000
                assert "<" not in payload["text"]


def test_explicit_test_only_sends_test_not_real_backlog(tmp_path, secrets):
    cfg, clock, wire = config(tmp_path, ("discord",)), Clock(), Wire()
    target = bind(validate_channels(cfg.notifications, tmp_path)[0])
    with ledger(cfg) as db:
        destination(db, target)
        prepare(db, target, digest(b"real-backlog"), ("REAL VULNERABILITY BACKLOG",), clock.value)
    result = service.test_channel(cfg, "discord", transport_factory=wire.factory, clock=clock.now, sleeper=clock.sleep)
    assert result["attempted"] == 1 and len(wire.calls) == 1
    assert "TEST" in json.loads(wire.calls[0][3])["content"]
    with ledger(cfg, readonly=True) as db:
        assert db.execute("SELECT state FROM deliveries WHERE text='REAL VULNERABILITY BACKLOG'").fetchone()[0] == "pending"


def test_operational_digest_failure_and_recovery_are_not_vulnerability_truth(tmp_path, secrets):
    cfg = replace(config(tmp_path, ("slack",)), operations={"enabled": True, "failures": True, "recovery": True, "interval_seconds": 60})
    clock, wire = Clock(), Wire()
    failed = {"status": "failed", "started_at": "t1", "core_exit": 4, "sources": {"SECRET-SOURCE-CANARY": {"error": "SECRET"}}}
    first = service.operational(cfg, failed, {}, transport_factory=wire.factory, clock=clock.now, sleeper=clock.sleep)
    assert first["attempted"] == 2
    same = service.operational(cfg, failed, {}, transport_factory=wire.factory, clock=clock.now, sleeper=clock.sleep)
    assert same["attempted"] == 0
    healthy = {"status": "operational", "started_at": "t2", "core_exit": 0, "sources": {}}
    service.operational(cfg, healthy, failed, transport_factory=wire.factory, clock=clock.now, sleeper=clock.sleep)
    emitted = " ".join(json.loads(item[3])["text"] for item in wire.calls)
    assert "FAILURE" in emitted and "RECOVERY" in emitted and "does not mean vulnerability-free" in emitted
    assert "SECRET" not in emitted
    clock.value += 61
    assert service.operational(cfg, healthy, healthy, transport_factory=wire.factory, clock=clock.now, sleeper=clock.sleep)["attempted"] == 1


def test_bad_provider_does_not_prevent_other_provider_attempt(tmp_path, secrets, monkeypatch):
    cfg, filename, clock, wire = config(tmp_path), core(tmp_path), Clock(), Wire()
    monkeypatch.setenv("NOTIFY_TELEGRAM", "SECRET-CANARY-BAD-TOKEN")
    result = dispatch(cfg, filename, wire, clock)
    assert result["unhealthy"] and result["attempted"] == 3
    assert result["channels"]["slack"]["states"]["accepted"] == 1
    assert "CANARY" not in json.dumps(result)


def test_unexpected_provider_failure_is_safe_and_isolated(tmp_path, secrets):
    cfg, filename, clock = config(tmp_path), core(tmp_path), Clock()
    wire = Wire((RuntimeError("PROVIDER-SECRET-CANARY"),))
    result = dispatch(cfg, filename, wire, clock)
    assert result["attempted"] == 4 and result["unhealthy"]
    assert result["channels"]["telegram"]["states"]["ambiguous"] == 1
    assert result["channels"]["slack"]["states"]["accepted"] == 1
    assert "CANARY" not in json.dumps(result)


def test_hostile_retry_hints_are_bounded():
    assert retry_delay({}, {"retry_after": 10**1000}, "discord", 1) == 0
    assert retry_delay({"retry-after": "NaN"}, {}, "slack", 1) == 0
    assert retry_delay({"retry-after": "1.25"}, {}, "discord", 1) == 1.25
    assert retry_delay({"retry-after": "Thu, 01 Jan 1970 00:00:05 GMT"}, {}, "matrix", 1) == 4


def test_missing_status_does_not_resolve_secrets(tmp_path, monkeypatch):
    cfg = config(tmp_path)
    monkeypatch.setattr(Secret, "resolve", lambda self: pytest.fail("status must not resolve secrets"))
    result = service.delivery_status(cfg)
    assert not result["unhealthy"] and not cfg.state_dir.exists()


def test_changed_matrix_token_pauses_an_attempted_transaction(tmp_path, secrets, monkeypatch):
    cfg, filename, clock = config(tmp_path, ("matrix",)), core(tmp_path), Clock()
    wire = Wire((TransportError("SYNTHETIC", True),))
    assert dispatch(cfg, filename, wire, clock)["channels"]["matrix"]["states"]["retryable"] == 1
    monkeypatch.setenv("NOTIFY_MATRIX", "DIFFERENT_SYNTHETIC_DEVICE_CONTEXT")
    clock.value += 31
    result = dispatch(cfg, filename, wire, clock)
    assert result["attempted"] == 0 and result["channels"]["matrix"]["states"]["ambiguous"] == 1
    with ledger(cfg, readonly=True) as db:
        assert db.execute("SELECT error FROM deliveries").fetchone()[0] == "matrix_credential_context_changed"
    assert len(wire.calls) == 2


@pytest.mark.parametrize("enabled", [False, True])
def test_only_visible_reviews_contribute_client_names_to_notifications(tmp_path, secrets, enabled):
    from cvebeacon.optional_sources import CVEDB_ONLY_REASON

    cfg = config(tmp_path, ("discord",))
    path = tmp_path / "core.db"
    results = []
    for owner, state, reason in (("North", Applicability.AFFECTED, "Test"),
                                 ("South", Applicability.NEEDS_REVIEW, CVEDB_ONLY_REASON)):
        asset = Asset(owner.lower(), "Acme", "Widget", "1", client=owner)
        finding = Finding(asset, Vulnerability("CVE-2026-1234"), state, "high", reason)
        results.append(QueryResult(asset, (finding,), ()))
    StateStore(path).record_scan(results)
    wire, clock = Wire(), Clock()
    result = service.dispatch(cfg, path, SimpleNamespace(cvedb_active=lambda: enabled),
                              transport_factory=wire.factory, clock=clock.now, sleeper=clock.sleep)
    assert not result["unhealthy"]
    bodies = [call[3].decode() for call in wire.calls]
    assert any("Affected clients: North" in body for body in bodies)
    assert any("South" in body for body in bodies) is enabled
    if not enabled:
        result = service.dispatch(cfg, path, SimpleNamespace(cvedb_active=lambda: True),
                                  transport_factory=wire.factory, clock=clock.now, sleeper=clock.sleep)
        assert result["attempted"] == 1
        assert "Affected clients: North, South" in json.loads(wire.calls[-1][3])["content"]


def test_legacy_incomplete_warning_survives_suppression_of_another_label(monkeypatch):
    from cvebeacon.clients import ClientImpact, ClientImpacts

    def legacy(reader, identifiers, *, include_cvedb_only, filter_status):
        # Earlier versions reported missing owners only for the whole batch.
        filter_status["incomplete"] = True
        return {"TWO": ClientImpacts((ClientImpact("North", 1, "affected"),))}, {}

    monkeypatch.setattr(service, "affected_clients_and_unassigned", legacy)
    context = service._client_context(None, ("ONE", "TWO"), False)
    assert all(owners is None and "could not be verified" in note for owners, note in context.values())


def test_legacy_warning_still_applies_with_another_uncertain_advisory(monkeypatch):
    from cvebeacon.clients import ClientImpact, ClientImpacts

    def legacy(reader, identifiers, *, include_cvedb_only, filter_status):
        filter_status.update(uncertain={"TWO"}, incomplete=True)
        return {"ONE": ClientImpacts((ClientImpact("North", 1, "affected"),))}, {}

    monkeypatch.setattr(service, "affected_clients_and_unassigned", legacy)
    context = service._client_context(None, ("ONE", "TWO", "THREE"), False)
    assert context["ONE"][0] is None
    assert "could not be verified" in context["ONE"][1]
    assert "could not be verified" in context["TWO"][1]
    assert context["THREE"] == (None, "")


@pytest.mark.parametrize("damaged", ["bad", b"bad"])
def test_valid_held_alert_precedes_unreadable_alert_without_replay(tmp_path, secrets, damaged):
    from cvebeacon.optional_sources import CVEDB_ONLY_REASON

    cfg = replace(config(tmp_path), notifications=(channel("discord", batch_size=2),))
    path, clock, wire = core(tmp_path, count=2), Clock(), Wire()
    with sqlite3.connect(path) as db:
        db.execute("UPDATE events SET cve_id='CVE-2026-120'||event_id, "
                   "payload_json=json_set(payload_json,'$.reason',?)", (CVEDB_ONLY_REASON,))
    assert dispatch(cfg, path, wire, clock)["channels"]["discord"]["waiting_for_source"] == 2
    with ledger(cfg) as db, db:
        row, saved = db.execute("SELECT rowid,text FROM deliveries ORDER BY rowid DESC LIMIT 1").fetchone()
        db.execute("UPDATE deliveries SET text=? WHERE rowid=?", (damaged, row))

    def resume():
        enabled = SimpleNamespace(cvedb_active=lambda: True)
        return service.dispatch(cfg, path, enabled, transport_factory=wire.factory, clock=clock.now, sleeper=clock.sleep)

    for attempts in (1, 0):
        result = resume()
        assert result["attempted"] == attempts
        assert result["errors"] == {"discord": "event_preparation_failed"}
        assert result["channels"]["discord"]["waiting_for_source"] == 1
    with ledger(cfg) as db, db:
        assert db.execute("SELECT text FROM deliveries WHERE rowid=?", (row,)).fetchone()[0] == damaged
        db.execute("UPDATE deliveries SET text=? WHERE rowid=?", (saved, row))
    result = resume()
    assert result["attempted"] == 1 and not result["errors"]
    assert resume()["attempted"] == 0
    assert len(wire.calls) == 2
    for index, call in enumerate(wire.calls, 1):
        assert f"CVE-2026-120{index}" in json.loads(call[3])["content"]


def test_held_alert_omits_labels_from_core_without_owner_verification(tmp_path, secrets, monkeypatch):
    from cvebeacon.clients import ClientImpact, ClientImpacts
    from cvebeacon.optional_sources import CVEDB_ONLY_REASON

    cfg, clock, wire = config(tmp_path, ("discord",)), Clock(), Wire()
    path = tmp_path / "core.db"
    asset = Asset("a", "Acme", "Mail", "1", client="North")
    finding = Finding(asset, Vulnerability("CVE-2026-1234"), Applicability.NEEDS_REVIEW, "high", CVEDB_ONLY_REASON)
    StateStore(path).record_scan([QueryResult(asset, (finding,), ())])
    assert dispatch(cfg, path, wire, clock)["channels"]["discord"]["waiting_for_source"] == 1

    def legacy(reader, identifiers, *, include_cvedb_only, filter_status):
        assert include_cvedb_only
        filter_status["report_warning"] = ""
        return {identifiers[0]: ClientImpacts((ClientImpact("South", 1, "needs_review"),))}, {}

    monkeypatch.setattr(service, "affected_clients_and_unassigned", legacy)
    enabled = SimpleNamespace(cvedb_active=lambda: True)
    sent = service.dispatch(cfg, path, enabled, transport_factory=wire.factory, clock=clock.now, sleeper=clock.sleep)
    assert sent["attempted"] == 1
    text = json.loads(wire.calls[0][3])["content"]
    assert "South" not in text and "Client impact could not be verified" in text


@pytest.mark.parametrize("change", ["same", "moved", "legacy"])
def test_waiting_alert_refreshes_owners_before_first_attempt(tmp_path, secrets, change):
    from cvebeacon.optional_sources import CVEDB_ONLY_REASON

    cfg, clock, wire = config(tmp_path, ("discord",)), Clock(), Wire()
    path = tmp_path / "core.db"
    store = StateStore(path)

    def save(owner):
        asset = Asset("a", "Acme", "Mail", "1", client=owner)
        finding = Finding(asset, Vulnerability("CVE-2026-1234"), Applicability.NEEDS_REVIEW, "high", CVEDB_ONLY_REASON)
        store.record_scan([QueryResult(asset, (finding,), ())])

    save("North")
    assert dispatch(cfg, path, wire, clock)["channels"]["discord"]["waiting_for_source"] == 1
    if change != "same":
        save("South")
    if change == "legacy":
        with ledger(cfg) as db, db:
            db.execute("UPDATE deliveries SET text=text || char(10) || 'Affected clients: North'")
    with sqlite3.connect(path) as db:
        db.execute("DELETE FROM events")
    enabled = SimpleNamespace(cvedb_active=lambda: True)
    for count in (1, 0):
        result = service.dispatch(cfg, path, enabled, transport_factory=wire.factory, clock=clock.now, sleeper=clock.sleep)
        assert not result["errors"] and result["attempted"] == count
    text = json.loads(wire.calls[0][3])["content"]
    assert ("Affected clients: North" in text) == (change == "same")
    assert ("Affected clients: South" in text) == (change != "same")


@pytest.mark.parametrize("max_parts", [1, 4])
def test_long_client_list_keeps_warning_and_whole_names_in_first_message(tmp_path, secrets, max_parts):
    cfg = replace(config(tmp_path), notifications=(channel("discord", batch_size=1, max_parts=max_parts),))
    path = tmp_path / "core.db"
    store = StateStore(path)
    results = []
    for i in range(10):
        asset = Asset(f"a{i}", "Acme", "Mail", "1", client=f"North{i}" + "🌏" * 90)
        finding = Finding(asset, Vulnerability("CVE-2026-1234"), Applicability.AFFECTED, "high", "Match")
        results.append(QueryResult(asset, (finding,), ()))
    store.record_scan(results)
    store.record_scan([], inventory_incomplete=True)
    clock, wire = Clock(), Wire()
    for _ in range(2):
        result = dispatch(cfg, path, wire, clock)
        assert not result["errors"] and result["attempted"] == 1
        text = json.loads(wire.calls[-1][3])["content"]
        assert text.index("Verify current owners") < text.index("Affected clients: North0")
        assert "🌏" * 90 in text and "more" in text and "[1/" not in text
    assert "Asset: a0" in json.loads(wire.calls[0][3])["content"]
    assert "Asset: a1" in json.loads(wire.calls[1][3])["content"]


def test_warning_cannot_block_a_previously_fitting_alert_or_its_successor(tmp_path, secrets):
    cfg = replace(config(tmp_path), notifications=(channel("discord", max_parts=1),))
    path = tmp_path / "core.db"
    store = StateStore(path)
    asset = Asset("a", "Acme", "Mail", "1")
    findings = tuple(Finding(asset, Vulnerability(cve), Applicability.AFFECTED, "high", "Match")
                     for cve in ("CVE-2026-1234", "CVE-2026-1235"))
    store.record_scan([QueryResult(asset, findings, ())])
    store.record_scan([], inventory_incomplete=True)
    with sqlite3.connect(path) as db:
        db.execute("UPDATE events SET asset_id=?,payload_json=json_set(payload_json,'$.asset.product',?,"
                   "'$.asset.version',?) WHERE event_id=1", ("🌏" * 160, "🌏" * 160, "1" * 70))
    with core_reader(path) as db:
        _, body = render_event(event_batch(db)[0])
    assert 830 < len(body.encode("utf-16-le")) // 2 <= 900
    wire = Wire()
    result = dispatch(cfg, path, wire, Clock())
    assert result["attempted"] == 2 and not result["errors"]
    assert "Verify" in json.loads(wire.calls[0][3])["content"]
    assert "Verify current owners" in json.loads(wire.calls[1][3])["content"]


def test_client_lookup_batches_distinct_alerts_and_scopes_ownership_warnings(tmp_path, secrets, monkeypatch):
    cfg = replace(config(tmp_path), notifications=tuple(channel(p, batch_size=256) for p in ("slack", "discord")))
    path = tmp_path / "core.db"
    asset = Asset("a", "Acme", "Mail", "1", client="North")
    names = [f"CVE-2026-{i}" for i in range(1000, 1256)]
    findings = tuple(Finding(asset, Vulnerability(name), Applicability.AFFECTED, "high", "exact") for name in names)
    StateStore(path).record_scan([QueryResult(asset, findings, ())])
    with sqlite3.connect(path) as db:
        db.execute("UPDATE scan_finding_details SET advisory_id=lower(advisory_id)")
        db.execute("UPDATE scan_finding_details SET payload_json=json_set(payload_json,'$.asset.client','Other') "
                   "WHERE advisory_id='cve-2026-1111'")
    calls = []
    original = service.affected_clients_and_unassigned

    def counted(reader, identifiers, **kwargs):
        calls.append(identifiers)
        return original(reader, identifiers, **kwargs)

    monkeypatch.setattr(service, "affected_clients_and_unassigned", counted)
    result = dispatch(cfg, path, Wire(), Clock())
    assert result["attempted"] == service.MAX_ATTEMPTS_PER_RUN and not result["errors"]
    assert len(calls) == 1 and sorted(calls[0]) == names
    with ledger(cfg, readonly=True) as db:
        messages = [row[0] for row in db.execute("SELECT text FROM deliveries")]
    assert len(messages) == 512
    assert sum("could not be verified" in text for text in messages) == 2
    for text in messages:
        assert ("Affected clients: North" in text) == ("CVE-2026-1111" not in text)
        assert "Other" not in text


def test_repeated_events_share_one_client_lookup_per_read_snapshot(tmp_path, secrets, monkeypatch):
    cfg, clock, wire = config(tmp_path, ("discord", "slack")), Clock(), Wire()
    path = core(tmp_path, count=3)
    calls = []
    original = service.affected_clients_and_unassigned

    def counted(*args, **kwargs):
        calls.append(args[1])
        return original(*args, **kwargs)

    monkeypatch.setattr(service, "affected_clients_and_unassigned", counted)
    assert dispatch(cfg, path, wire, clock)["attempted"] == 6
    assert calls == [("CVE-2026-1234",)]


def test_automation_marks_historical_client_names_after_incomplete_scan(tmp_path, secrets):
    cfg = config(tmp_path, ("discord",))
    path = tmp_path / "core.db"
    asset = Asset("a1", "Acme", "Mail", "1", client="North")
    finding = Finding(asset, Vulnerability("CVE-2026-1234"), Applicability.AFFECTED, "high", "Saved")
    store = StateStore(path)
    store.record_scan([QueryResult(asset, (finding,), ())])
    store.record_scan([], inventory_incomplete=True)
    wire = Wire()
    assert dispatch(cfg, path, wire, Clock())["attempted"] == 1
    text = wire.calls[-1][3].decode()
    assert "Affected clients: North" in text and "A newer scan is incomplete" in text
    assert "Verify current owners" in text


def test_render_event_includes_affected_clients(tmp_path):
    path = tmp_path / "core.db"
    store = StateStore(path)
    asset = Asset("a1", "Acme", "Widget", "1", client="Acme")
    review = Asset("g1", "Acme", "Widget", "2", client="Globex")
    store.record_scan(
        [
            QueryResult(
                asset,
                (
                    Finding(
                        asset,
                        Vulnerability("CVE-2026-1234"),
                        Applicability.AFFECTED,
                        "high",
                        "test",
                    ),
                ),
                (),
            ),
            QueryResult(
                review,
                (
                    Finding(
                        review,
                        Vulnerability("CVE-2026-1234"),
                        Applicability.NEEDS_REVIEW,
                        "limited",
                        "test",
                    ),
                ),
                (),
            ),
        ]
    )
    with core_reader(path) as db:
        row = event_batch(db)[0]
        cve_id = row["cve_id"].decode("utf-8")
        impacts = affected_clients_on_connection(db, (cve_id,)).get(cve_id.strip().upper())
        _, text = render_event(row, impacts)
    assert "Affected clients: Acme, Globex (review)" in text


def test_dispatch_sends_affected_clients_to_automation_channels(
    tmp_path, secrets
):
    cfg = config(tmp_path, ("discord",))
    path = tmp_path / "core.db"
    store = StateStore(path)
    asset = Asset("a1", "Acme", "Widget", "1", client="Acme")
    store.record_scan(
        [
            QueryResult(
                asset,
                (
                    Finding(
                        asset,
                        Vulnerability("CVE-2026-1234"),
                        Applicability.AFFECTED,
                        "high",
                        "test",
                    ),
                ),
                (),
            )
        ]
    )
    wire = Wire()
    result = dispatch(cfg, path, wire, Clock())
    assert result["attempted"] == 1
    body = wire.calls[-1][3].decode("utf-8")
    assert "Affected clients: Acme" in body


@pytest.mark.parametrize("status", (Applicability.AFFECTED, Applicability.NEEDS_REVIEW))
def test_maximum_client_name_keeps_status_through_render_and_dispatch(tmp_path, secrets, status):
    cfg = config(tmp_path, ("discord",))
    path = tmp_path / "core.db"
    name = "x" * 120
    asset = Asset("a1", "Acme", "Widget", "1", client=name)
    item = Finding(asset, Vulnerability("CVE-2026-1234"), status, "high", "test")
    StateStore(path).record_scan([QueryResult(asset, (item,), ())])
    suffix = " (review)" if status == Applicability.NEEDS_REVIEW else ""
    expected = "Affected clients: " + name + suffix
    with core_reader(path) as db:
        row = event_batch(db)[0]
        cve_id = row["cve_id"].decode("utf-8")
        impacts = affected_clients_on_connection(db, (cve_id,))[cve_id]
        assert render_event(row, impacts)[1].endswith(expected)
    wire = Wire()
    assert dispatch(cfg, path, wire, Clock())["attempted"] == 1
    assert expected in wire.calls[-1][3].decode("utf-8")


def test_matrix_token_change_before_first_attempt_is_safe(tmp_path, secrets, monkeypatch):
    cfg, filename, clock = config(tmp_path, ("matrix",)), core(tmp_path), Clock()
    target = bind(validate_channels(cfg.notifications, tmp_path)[0])
    with core_reader(filename) as db:
        key, text = render_event(event_batch(db)[0])
    with ledger(cfg) as db:
        destination(db, target)
        prepare(db, target, key, (text,), clock.value)
    monkeypatch.setenv("NOTIFY_MATRIX", "DIFFERENT_SYNTHETIC_DEVICE_CONTEXT")
    wire = Wire()
    assert not dispatch(cfg, filename, wire, clock)["unhealthy"]
    assert len(wire.calls) == 2


def test_persistent_global_cooldown_covers_a_new_destination(tmp_path, secrets, monkeypatch):
    cfg, filename, clock = config(tmp_path, ("slack",)), core(tmp_path), Clock()
    wire = Wire((Response(429, {"retry-after": "500000"}, b""),))
    assert dispatch(cfg, filename, wire, clock)["attempted"] == 1
    monkeypatch.setenv("NOTIFY_SLACK_SECOND", "https://hooks.slack.com/services/T222/B222/" + "X" * 32)
    new = channel("slack", "second", webhook={"env": "NOTIFY_SLACK_SECOND"})
    expanded = replace(cfg, notifications=cfg.notifications + (new, channel("discord")))
    result = dispatch(expanded, filename, wire, clock)
    assert result["attempted"] == 1 and result["channels"]["discord"]["states"]["accepted"] == 1
    assert result["channels"]["second"]["states"]["pending"] == 1
    assert len(wire.calls) == 2


def test_schema_rejection_blocks_prepared_alerts_and_operational_drain(tmp_path, secrets):
    cfg = replace(config(tmp_path, ("slack",)), operations={"enabled": True})
    filename, clock = core(tmp_path), Clock()
    wire = Wire((TransportError("SYNTHETIC", False),))
    assert dispatch(cfg, filename, wire, clock)["channels"]["slack"]["states"]["retryable"] == 1
    with sqlite3.connect(filename) as db:
        db.execute("UPDATE schema_info SET version=4")
    clock.value += 31
    assert dispatch(cfg, filename, wire, clock)["attempted"] == 0
    prior = len(wire.calls)
    state = {"status": "failed", "core_exit": 2, "sources": {}}
    result = service.operational(cfg, state, {}, transport_factory=wire.factory, clock=clock.now, sleeper=clock.sleep)
    assert result["attempted"] == 1
    assert all("vulnerability alert" not in json.loads(item[3])["text"] for item in wire.calls[prior:])
    with ledger(cfg, readonly=True) as db:
        assert db.execute("SELECT state FROM deliveries WHERE purpose='event'").fetchone()[0] == "retryable"


@pytest.mark.parametrize("provider,terminal", [("discord", "permanent"), ("matrix", "ambiguous")])
def test_attempt_cap_prevents_infinite_retries(tmp_path, secrets, provider, terminal):
    cfg = replace(config(tmp_path, (provider,)), notifications=(channel(provider, max_attempts=1),))
    filename, clock = core(tmp_path), Clock()
    wire = Wire((TransportError("SYNTHETIC", False),))
    result = dispatch(cfg, filename, wire, clock)
    assert result["attempted"] == 1 and result["channels"][provider]["states"][terminal] == 1
    clock.value += 100000
    assert dispatch(cfg, filename, wire, clock)["attempted"] == 0


def test_ambiguous_first_part_does_not_send_later_parts(tmp_path, secrets):
    cfg, filename, clock = config(tmp_path, ("discord",)), core(tmp_path, count=0), Clock()
    target = bind(validate_channels(cfg.notifications, tmp_path)[0])
    with ledger(cfg) as db:
        destination(db, target)
        prepare(db, target, digest(b"long-event"), ("[1/2] first", "[2/2] second"), clock.value)
    wire = Wire((Response(500, {}, b"SYNTHETIC"),))
    result = dispatch(cfg, filename, wire, clock)
    assert result["attempted"] == 1
    assert result["channels"]["discord"]["states"]["pending"] == 1
    clock.value += 100000
    assert dispatch(cfg, filename, wire, clock)["attempted"] == 0 and len(wire.calls) == 1


@pytest.mark.parametrize("owned", ["notification-ledger.sqlite3", "notifications.lock"])
def test_core_database_state_path_collision_is_rejected_before_mutation(tmp_path, secrets, owned):
    cfg, filename, clock, wire = replace(config(tmp_path), state_dir=tmp_path), core(tmp_path), Clock(), Wire()
    colliding = tmp_path / owned
    colliding.write_bytes(filename.read_bytes())
    before = colliding.read_bytes()
    with pytest.raises(AutomationError, match="notification_state_path_collision"):
        dispatch(cfg, colliding, wire, clock)
    assert colliding.read_bytes() == before and not wire.calls


def test_pending_body_and_transaction_are_durable_before_transmission(tmp_path, secrets):
    cfg, filename, clock = config(tmp_path, ("matrix",)), core(tmp_path), Clock()
    class InspectingWire(Wire):
        def request(self, method, url, *, headers=None, body=b""):
            with ledger(cfg, readonly=True) as db:
                row = db.execute("SELECT state,text,transaction_id FROM deliveries").fetchone()
                assert row[0] == "sending" and row[1] and row[2].startswith("cveb-")
                if body:
                    assert json.loads(body)["body"] == row[1] and url.endswith(row[2])
            return super().request(method, url, headers=headers, body=body)
    assert dispatch(cfg, filename, InspectingWire(), clock)["attempted"] == 1


def test_large_event_history_has_a_finite_preparation_and_send_batch(tmp_path, secrets):
    cfg = replace(config(tmp_path, ("slack",)), notifications=(channel("slack", batch_size=256),))
    filename, clock, wire = core(tmp_path, count=300), Clock(), Wire()
    result = dispatch(cfg, filename, wire, clock)
    assert result["attempted"] == service.MAX_ATTEMPTS_PER_RUN == 32
    assert result["channels"]["slack"]["states"]["accepted"] == 32
    assert result["channels"]["slack"]["states"]["pending"] == 224
    with ledger(cfg, readonly=True) as db:
        assert db.execute("SELECT cursor_id FROM destinations").fetchone()[0] == 256


def test_corrupt_or_future_ledger_cannot_be_interpreted_as_current(tmp_path):
    cfg = config(tmp_path)
    cfg.state_dir.mkdir()
    with sqlite3.connect(cfg.state_dir / "notification-ledger.sqlite3") as db:
        db.execute("PRAGMA user_version=1")
        db.execute("CREATE TABLE deliveries(channel TEXT, state TEXT)")
    with pytest.raises(AutomationError, match="unsupported_notification_ledger"):
        service.delivery_status(cfg)


def test_version_summaries_across_reads_keep_per_event_delivery(tmp_path, secrets):
    from cvebeacon.applicability import VERSION_UNKNOWN_REASON

    cfg, filename, clock, wire = config(tmp_path), tmp_path / "core.db", Clock(), Wire()
    asset = Asset("a", "Acme", "Widget", client="Example")
    reviews = tuple(Finding(asset, Vulnerability(
        f"CVE-2026-{i:04d}", eu_kev=i == 1, cvss_score=i / 10, vulncheck_kev=i == 2,
    ), Applicability.NEEDS_REVIEW, "limited", VERSION_UNKNOWN_REASON) for i in range(1, 81))
    exact = replace(asset, asset_id="b", version="1.0")
    confirmed = replace(reviews[0], asset=exact, applicability=Applicability.AFFECTED, reason="exact",
                        vulnerability=Vulnerability("CVE-2026-9999"))
    StateStore(filename).record_scan([QueryResult(asset, reviews, ()), QueryResult(exact, (confirmed,), ())])
    result = dispatch(cfg, filename, wire, clock)
    assert result["attempted"] == 8
    for name, channel_result in result["channels"].items():
        assert channel_result["states"]["accepted"] == 81
        with ledger(cfg, readonly=True) as db:
            rows = db.execute("SELECT text,transaction_id FROM deliveries WHERE channel=? ORDER BY rowid",
                              (name,)).fetchall()
        assert "9999" in rows[0][0]
        assert len({tuple(row) for row in rows[1:]}) == 1
        assert "80 possible CVEs, 1 known exploited" in rows[1][0]
        assert "Example" in rows[1][0] and "CVE-2026-0001, CVE-2026-0080" in rows[1][0]
    assert dispatch(cfg, filename, wire, clock)["attempted"] == 0


def test_version_summary_retries_as_one_transaction(tmp_path, secrets):
    from cvebeacon.applicability import VERSION_UNKNOWN_REASON

    cfg, clock = config(tmp_path, ("matrix",)), Clock()
    filename = core(tmp_path, count=3, payload={
        "asset": {"product": "Widget", "version": ""}, "vulnerability": {},
        "applicability": "needs_review", "reason": VERSION_UNKNOWN_REASON,
    })
    wire = Wire((TransportError("offline", True),))
    assert dispatch(cfg, filename, wire, clock)["channels"]["matrix"]["states"]["retryable"] == 3
    clock.value += 31
    assert dispatch(cfg, filename, wire, clock)["channels"]["matrix"]["states"]["accepted"] == 3
    puts = [call for call in wire.calls if call[0] == "PUT"]
    assert len(puts) == 2 and puts[0] == puts[1]
    assert "No client" in json.loads(puts[0][3])["body"]


def test_disabled_discovery_waits_per_destination_across_pages_and_restart(tmp_path, secrets):
    from cvebeacon.optional_sources import CVEDB_ONLY_REASON

    cfg = replace(config(tmp_path), notifications=tuple(channel(p, batch_size=1) for p in ("slack", "discord")))
    clock, wire = Clock(), Wire()
    path = core(tmp_path, count=3)
    with sqlite3.connect(path) as db:
        db.execute("UPDATE events SET cve_id='CVE-2026-1000',payload_json=json_set(payload_json,'$.reason',?) "
                   "WHERE event_id=1", (CVEDB_ONLY_REASON,))
        db.execute("UPDATE events SET payload_json=json_set(payload_json,'$.applicability','affected') WHERE event_id>1")
    for _ in range(2):
        result = dispatch(cfg, path, wire, clock)
        assert result["attempted"] == 2 and not result["unhealthy"] and not result["errors"]
        assert all(item["waiting_for_source"] == 1 for item in result["channels"].values())
    assert all(b"1000" not in call[3] for call in wire.calls)
    with ledger(cfg, readonly=True) as db:
        assert [row[0] for row in db.execute("SELECT cursor_id FROM destinations")] == [3, 3]
    assert dispatch(cfg, path, wire, clock)["attempted"] == 0
    for provider in ("slack", "discord"):
        restarted = config(tmp_path, (provider,))
        assert service.delivery_status(restarted)["channels"][provider]["waiting_for_source"] == 1
        for expected in (1, 0):
            result = service.dispatch(restarted, path, SimpleNamespace(cvedb_active=lambda: True),
                                      transport_factory=wire.factory, clock=clock.now, sleeper=clock.sleep)
            assert result["attempted"] == expected
            assert result["channels"][provider]["waiting_for_source"] == 0
            assert result["channels"][provider]["states"]["accepted"] == 3
            assert b"CVE-2026-1000" in wire.calls[-1][3]


def test_waiting_event_survives_part_limit_and_core_retention(tmp_path, secrets, monkeypatch):
    from cvebeacon_automation.notifications import ledger as ledger_module
    from cvebeacon.optional_sources import CVEDB_ONLY_REASON

    cfg = replace(config(tmp_path), notifications=(channel("discord", max_parts=1),))
    clock, wire = Clock(), Wire()
    path = core(tmp_path, count=2)
    with sqlite3.connect(path) as db:
        db.execute("UPDATE events SET asset_id=?,cve_id=?,payload_json=json_set(payload_json,"
                   "'$.asset.product',?,'$.reason',?) WHERE event_id=1", ("🌏" * 160,) * 3 + (CVEDB_ONLY_REASON,))
    result = dispatch(cfg, path, wire, clock)
    assert result["attempted"] == 1 and not result["unhealthy"]
    with sqlite3.connect(path) as db:
        db.execute("DELETE FROM events WHERE event_id=1")
    enabled = SimpleNamespace(cvedb_active=lambda: True)
    result = service.dispatch(cfg, path, enabled, transport_factory=wire.factory, clock=clock.now, sleeper=clock.sleep)
    assert result["errors"] == {"discord": "event_preparation_failed"}
    assert result["channels"]["discord"]["waiting_for_source"] == 1
    cfg = config(tmp_path, ("discord",))
    with monkeypatch.context() as patch:
        patch.setattr(ledger_module, "MAX_ROWS", 2)
        result = service.dispatch(cfg, path, enabled, transport_factory=wire.factory, clock=clock.now, sleeper=clock.sleep)
        assert "full (2/2 rows)" in result["errors"]["discord"]
        assert result["channels"]["discord"]["waiting_for_source"] == 1
    result = service.dispatch(cfg, path, enabled, transport_factory=wire.factory, clock=clock.now, sleeper=clock.sleep)
    assert result["attempted"] == 2 and not result["unhealthy"]
    assert result["channels"]["discord"]["waiting_for_source"] == 0


def test_group_fits_single_part_when_long_labels_would_exhaust_ledger(tmp_path, secrets, monkeypatch):
    from cvebeacon.applicability import VERSION_UNKNOWN_REASON
    from cvebeacon_automation.notifications import ledger as ledger_module

    cfg = replace(config(tmp_path), notifications=(channel("discord", max_parts=1),))
    clock, wire = Clock(), Wire()
    path = core(tmp_path, count=3, payload={
        "asset": {"product": "🌏" * 120, "client": "🌏" * 120, "vendor": "🌏" * 40,
                  "cpe": "cpe:2.3:a:v:p:*:*:" + "🌏" * 40 + ":*:*:*:*:*"},
        "vulnerability": {}, "applicability": "needs_review", "reason": VERSION_UNKNOWN_REASON,
    })
    with sqlite3.connect(path) as db:
        db.executemany("UPDATE events SET cve_id=? WHERE event_id=?", [(chr(0x1F300 + i) * 32, i) for i in range(1, 4)])
    monkeypatch.setattr(ledger_module, "MAX_ROWS", 3)
    result = dispatch(cfg, path, wire, clock)
    assert result["attempted"] == 1 and not result["errors"]
    assert result["channels"]["discord"]["states"]["accepted"] == 3
    assert b"3 possible advisories" in wire.calls[0][3]


def test_group_fills_remaining_rows_and_replays_only_unprepared_members(tmp_path, secrets, monkeypatch):
    from cvebeacon.applicability import VERSION_UNKNOWN_REASON
    from cvebeacon_automation.notifications import ledger as ledger_module

    cfg = replace(config(tmp_path), notifications=(channel("slack", batch_size=2),))
    path, clock, wire = tmp_path / "core.db", Clock(), Wire()
    asset = Asset("a", "Acme", "Widget")
    reviews = tuple(Finding(asset, Vulnerability(f"CVE-2026-{i}", cisa_kev=i == 1004),
                            Applicability.NEEDS_REVIEW, "limited", VERSION_UNKNOWN_REASON)
                    for i in range(1000, 1005))
    StateStore(path).record_scan([QueryResult(asset, reviews, ())])
    with monkeypatch.context() as patch:
        patch.setattr(ledger_module, "MAX_ROWS", 3)
        for expected in (1, 0):
            result = dispatch(cfg, path, wire, clock)
            assert result["attempted"] == expected and result["unhealthy"]
            assert result["channels"]["slack"]["states"]["accepted"] == 3
            assert result["errors"] == {"slack": "Notification ledger full (3/3 rows). Back up and archive accepted deliveries."}
        text = json.loads(wire.calls[0][3])["text"]
        assert "3 possible CVEs, 0 known exploited" in text
        assert "1003" not in text and "1004" not in text
    result = dispatch(cfg, path, wire, clock)
    assert result["attempted"] == 1 and not result["errors"]
    assert result["channels"]["slack"]["states"]["accepted"] == 5
    text = json.loads(wire.calls[-1][3])["text"]
    assert "2 possible CVEs, 1 known exploited" in text and "1003" in text and "1004" in text
    assert dispatch(cfg, path, wire, clock)["attempted"] == 0


def test_group_cursor_replay_excludes_known_members_and_hidden_discovery(tmp_path, secrets):
    from cvebeacon.applicability import VERSION_UNKNOWN_REASON
    from cvebeacon.optional_sources import CVEDB_ONLY_REASON

    cfg, clock, wire = config(tmp_path, ("slack",)), Clock(), Wire()
    path = tmp_path / "core.db"
    asset = Asset("a", "Acme", "Widget")
    review = Finding(asset, Vulnerability("CVE-2026-1234"), Applicability.NEEDS_REVIEW, "limited",
                     VERSION_UNKNOWN_REASON)
    hidden = replace(review, reason=CVEDB_ONLY_REASON, vulnerability=Vulnerability("CVE-2026-5678"))
    store = StateStore(path)
    store.record_scan([QueryResult(asset, (review, hidden), ())])
    assert dispatch(cfg, path, wire, clock)["attempted"] == 1
    with ledger(cfg) as db, db:
        db.execute("UPDATE destinations SET cursor_id=0,cursor_run=''")
    new = replace(review, vulnerability=Vulnerability("CVE-2026-9012"))
    store.record_scan([QueryResult(asset, (review, new), ())])
    assert dispatch(cfg, path, wire, clock)["attempted"] == 1
    text = json.loads(wire.calls[-1][3])["text"]
    assert "1 possible CVE," in text and "9012" in text and "1234" not in text


def test_one_send_limit_keeps_confirmed_ahead_of_multiple_groups(tmp_path, secrets):
    from cvebeacon.applicability import VERSION_UNKNOWN_REASON

    cfg = replace(config(tmp_path), notifications=(channel("slack", batch_size=1),))
    path, clock, wire = tmp_path / "core.db", Clock(), Wire()
    results = []
    for index in range(3):
        asset = Asset(f"a{index}", "Acme", f"Product-{index}")
        review = Finding(asset, Vulnerability(f"CVE-2026-000{index}"), Applicability.NEEDS_REVIEW,
                         "limited", VERSION_UNKNOWN_REASON)
        results.append(QueryResult(asset, (review,), ()))
    asset = Asset("b", "Acme", "Exact", "1")
    confirmed = Finding(asset, Vulnerability("CVE-2026-1234"), Applicability.AFFECTED, "high", "exact")
    StateStore(path).record_scan([*results, QueryResult(asset, (confirmed,), ())])
    for _ in range(4):
        assert dispatch(cfg, path, wire, clock)["attempted"] == 1
    assert "1234" in json.loads(wire.calls[0][3])["text"]
    assert len({json.loads(call[3])["text"] for call in wire.calls[1:]}) == 3
    assert dispatch(cfg, path, wire, clock)["attempted"] == 0


def test_invalid_version_summary_label_fails_closed(tmp_path, secrets):
    from cvebeacon.applicability import VERSION_UNKNOWN_REASON

    cfg, clock, wire = config(tmp_path, ("slack",)), Clock(), Wire()
    path = core(tmp_path, payload={
        "asset": {"product": "Widget", "client": ["invalid"]}, "vulnerability": {},
        "applicability": "needs_review", "reason": VERSION_UNKNOWN_REASON,
    })
    result = dispatch(cfg, path, wire, clock)
    assert result["errors"] == {"slack": "event_preparation_failed"} and not wire.calls


@pytest.mark.parametrize("failure", ["capacity", "malformed", "oversize", "sqlite_limit", "invalid_utf8", "invalid_label"])
def test_preparation_failure_sends_earlier_alerts_and_retries_from_failed_event(tmp_path, secrets, monkeypatch, failure):
    from cvebeacon.applicability import VERSION_UNKNOWN_REASON
    from cvebeacon_automation.notifications import ledger as ledger_module, reader as reader_module

    cfg, clock, wire = config(tmp_path, ("slack",)), Clock(), Wire()
    path = tmp_path / "core.db"
    asset = Asset("a", "Acme", "Widget")
    exact = replace(asset, asset_id="exact", version="1.0")
    confirmed = Finding(exact, Vulnerability("CVE-2026-1000"), Applicability.AFFECTED, "high", "exact")
    reviews = tuple(Finding(asset, Vulnerability(f"CVE-2026-{i}"), Applicability.NEEDS_REVIEW,
                            "limited", VERSION_UNKNOWN_REASON) for i in range(1001, 1004))
    StateStore(path).record_scan([QueryResult(exact, (confirmed,), ()), QueryResult(asset, reviews, ())])
    capacity = ledger_module.MAX_ROWS
    with sqlite3.connect(path) as db:
        original = db.execute("SELECT payload_json FROM events WHERE event_id=3").fetchone()[0]
        damaged = json.loads(original)
        damaged["asset"]["client"] = []
        oversize = json.loads(original)
        oversize["asset"]["client"] = "x" * 65536
        if failure == "sqlite_limit":
            monkeypatch.setattr(reader_module, "MAX_STORED", 200000)
        if failure == "capacity":
            monkeypatch.setattr(ledger_module, "MAX_ROWS", 2)
        elif failure == "invalid_utf8":
            db.execute("UPDATE events SET payload_json=CAST(x'FF' AS TEXT) WHERE event_id=3")
        else:
            bad = {"malformed": "{", "oversize": json.dumps(oversize),
                   "sqlite_limit": original + " " * 200000, "invalid_label": json.dumps(damaged)}
            db.execute("UPDATE events SET payload_json=? WHERE event_id=3", (bad[failure],))
    result = dispatch(cfg, path, wire, clock)
    error = ("Notification ledger full (2/2 rows). Back up and archive accepted deliveries."
             if failure == "capacity" else "event_preparation_failed")
    assert result["errors"] == {"slack": error} and result["unhealthy"]
    expected = 2
    assert result["attempted"] == result["channels"]["slack"]["states"]["accepted"] == expected
    assert "CVE-2026-1000" in json.loads(wire.calls[0][3])["text"]
    with ledger(cfg, readonly=True) as db:
        assert db.execute("SELECT cursor_id FROM destinations").fetchone()[0] <= expected
    assert dispatch(cfg, path, wire, clock)["attempted"] == 0
    monkeypatch.setattr(ledger_module, "MAX_ROWS", capacity)
    with sqlite3.connect(path) as db:
        db.execute("UPDATE events SET payload_json=? WHERE event_id=3", (original,))
    result = dispatch(cfg, path, wire, clock)
    assert not result["errors"] and result["attempted"] == 1
    assert result["channels"]["slack"]["states"]["accepted"] == 4
    assert f"{4 - expected} possible CVEs" in json.loads(wire.calls[-1][3])["text"]


@pytest.mark.parametrize("applicability", [Applicability.AFFECTED, Applicability.NEEDS_REVIEW])
def test_products_with_many_versions_do_not_block_later_alerts(tmp_path, secrets, applicability):
    from cvebeacon.applicability import VERSION_UNKNOWN_REASON

    cfg, clock, wire = config(tmp_path, ("slack",)), Clock(), Wire()
    path = tmp_path / "core.db"
    versions = [{"vulnerable": True, "criteria": f"cpe:2.3:o:example:router:{i}:*:*:*:*:*:*:*"} for i in range(5000)]
    evidence = Evidence("nvd", "applicability", "affected", details={"configurations": versions})
    asset = Asset("router", "Example", "Router", "" if applicability is Applicability.NEEDS_REVIEW else "1.0")
    reason = VERSION_UNKNOWN_REASON if applicability is Applicability.NEEDS_REVIEW else "exact"
    large = Finding(asset, Vulnerability("CVE-2026-2000", summary="x" * 90000, cvss_score=9.8, cisa_kev=True,
                                         references=("https://example.org/" + "x" * 90000,)),
                    applicability, "high", reason, (evidence,))
    small = Asset("small", "Example", "Tool", "1.0")
    later = Finding(small, Vulnerability("CVE-2026-2001"), Applicability.AFFECTED, "high", "exact")
    StateStore(path).record_scan([QueryResult(asset, (large,), ()), QueryResult(small, (later,), ())])
    with sqlite3.connect(path) as db:
        assert db.execute("SELECT max(length(payload_json)) FROM events").fetchone()[0] > 400000
    result = dispatch(cfg, path, wire, clock)
    assert not result["errors"] and not result["unhealthy"] and result["attempted"] == 2
    messages = " ".join(json.loads(call[3])["text"] for call in wire.calls)
    assert "CVE-2026-2000" in messages and "CVE-2026-2001" in messages
    assert "9.8" in messages or applicability is Applicability.NEEDS_REVIEW
    assert dispatch(cfg, path, wire, clock)["attempted"] == 0


def test_unparseable_package_sends_individual_review(tmp_path, secrets):
    from cvebeacon.applicability import VERSION_UNKNOWN_REASON

    cfg, clock, wire = config(tmp_path, ("slack",)), Clock(), Wire()
    path = core(tmp_path, payload={
        "asset": {"product": "Widget", "purl": "pkg:pypi/%ZZ@unknown"}, "vulnerability": {},
        "applicability": "needs_review", "reason": VERSION_UNKNOWN_REASON,
    })
    result = dispatch(cfg, path, wire, clock)
    assert not result["errors"] and result["attempted"] == 1
    assert "Asset: asset-a" in json.loads(wire.calls[0][3])["text"]
    assert dispatch(cfg, path, wire, clock)["attempted"] == 0


@pytest.mark.parametrize("column", ["asset_id", "cve_id", "event_type", "run_id"])
def test_invalid_event_text_preserves_retry_and_valid_prefix(tmp_path, secrets, column):
    cfg, clock = config(tmp_path, ("matrix",)), Clock()
    wire = Wire((TransportError("offline", True),))
    path = core(tmp_path)
    assert dispatch(cfg, path, wire, clock)["channels"]["matrix"]["states"]["retryable"] == 1
    clock.value += 31
    with sqlite3.connect(path) as db:
        db.executemany("INSERT INTO events SELECT ?,run_id,occurred_at,asset_id,cve_id,event_type,fingerprint,"
                       "payload_json FROM events WHERE event_id=1", [(2,), (3,), (4,)])
        db.execute(f"UPDATE events SET {column}=CAST(? AS TEXT) WHERE event_id=3",
                   (b"\xff" * (36 if column == "run_id" else 1),))
    result = dispatch(cfg, path, wire, clock)
    assert result["errors"] == {"matrix": "event_preparation_failed"}
    assert result["attempted"] == result["channels"]["matrix"]["states"]["accepted"] == 2
    with ledger(cfg, readonly=True) as db:
        assert db.execute("SELECT cursor_id FROM destinations").fetchone()[0] < 3
    with sqlite3.connect(path) as db:
        db.execute(f"UPDATE events SET {column}=(SELECT {column} FROM events WHERE event_id=1) WHERE event_id=3")
    result = dispatch(cfg, path, wire, clock)
    assert not result["errors"] and result["attempted"] == 2
    assert result["channels"]["matrix"]["states"]["accepted"] == 4


@pytest.mark.parametrize("oversized,confirmed", [(3, (2,)), (3, (2, 3)), (2, (3,))])
def test_part_limit_preserves_earlier_summary_and_confirmation(tmp_path, secrets, oversized, confirmed):
    from cvebeacon.applicability import VERSION_UNKNOWN_REASON

    cfg = replace(config(tmp_path), notifications=(channel("discord", max_parts=1),))
    clock, wire = Clock(), Wire()
    path = core(tmp_path, count=3)
    with sqlite3.connect(path) as db:
        db.execute("UPDATE events SET payload_json=? WHERE event_id=1", (json.dumps({
            "asset": {"product": "Widget"}, "vulnerability": {"cisa_kev": True},
            "applicability": "needs_review", "reason": VERSION_UNKNOWN_REASON,
        }),))
        db.executemany("UPDATE events SET payload_json=json_set(payload_json,'$.applicability','affected') "
                       "WHERE event_id=?", [(i,) for i in confirmed])
        db.execute("UPDATE events SET asset_id=?,cve_id=?,payload_json=json_set(payload_json,'$.asset.product',?) "
                   "WHERE event_id=?", ("🌏" * 160,) * 3 + (oversized,))
    result = dispatch(cfg, path, wire, clock)
    assert result["errors"] == {"discord": "event_preparation_failed"}
    assert result["attempted"] == oversized - 1
    assert b"1 known exploited" in wire.calls[-1][3]
    if oversized == 3:
        assert b"Applicability: affected" in wire.calls[0][3]
    with ledger(cfg, readonly=True) as db:
        assert db.execute("SELECT cursor_id FROM destinations").fetchone()[0] < oversized
    assert dispatch(cfg, path, wire, clock)["attempted"] == 0
    result = dispatch(config(tmp_path, ("discord",)), path, wire, clock)
    assert not result["errors"] and result["attempted"] == 5 - oversized
    assert result["channels"]["discord"]["states"]["accepted"] == 4


def test_version_advisories_count_full_identifiers(tmp_path, secrets):
    from cvebeacon.applicability import VERSION_UNKNOWN_REASON

    cfg, clock, wire = config(tmp_path, ("slack",)), Clock(), Wire()
    path = tmp_path / "core.db"
    asset = Asset("a", "Acme", "Widget")
    reviews = tuple(Finding(asset, Vulnerability(advisory_id="ADV-" + "X" * 200 + str(i)),
                            Applicability.NEEDS_REVIEW, "limited", VERSION_UNKNOWN_REASON) for i in range(2))
    StateStore(path).record_scan([QueryResult(asset, reviews, ())])
    assert dispatch(cfg, path, wire, clock)["attempted"] == 1
    assert "2 possible advisories" in json.loads(wire.calls[0][3])["text"]


@pytest.mark.parametrize("capacity", [2, 3, 4])
def test_confirmed_then_exploited_groups_then_plain_groups_then_other_reviews(tmp_path, secrets, monkeypatch, capacity):
    from cvebeacon.applicability import VERSION_UNKNOWN_REASON
    from cvebeacon_automation.notifications import ledger as ledger_module

    cfg, clock, wire = config(tmp_path, ("slack",)), Clock(), Wire()
    path = tmp_path / "core.db"
    results = []
    for product in ("Other", "Plain", "Exploited", "Confirmed"):
        asset = Asset(product, "Acme", product, "1.0" if product == "Confirmed" else "")
        finding = Finding(asset, Vulnerability("CVE-2026-1000", cisa_kev=product == "Exploited"),
                          Applicability.AFFECTED if product == "Confirmed" else Applicability.NEEDS_REVIEW,
                          "limited", VERSION_UNKNOWN_REASON if product in ("Plain", "Exploited") else "other")
        results.append(QueryResult(asset, (finding,), ()))
    StateStore(path).record_scan(results)
    with monkeypatch.context() as patch:
        patch.setattr(ledger_module, "MAX_ROWS", capacity)
        result = dispatch(cfg, path, wire, clock)
        assert result["attempted"] == capacity and bool(result["errors"]) == (capacity < 4)
    assert dispatch(cfg, path, wire, clock)["attempted"] == 4 - capacity
    texts = [json.loads(call[3])["text"] for call in wire.calls]
    assert "Confirmed" in texts[0] and "Exploited" in texts[1] and "Plain" in texts[2] and "Other" in texts[3]
