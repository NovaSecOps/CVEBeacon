"""One-shot delivery, operational messages and safe independent ledger health."""

from __future__ import annotations

from contextlib import ExitStack
from functools import lru_cache, partial
import math
import random
import time
import uuid

from ..common import AutomationError, digest, lock
from ..http import HTTPS
from cvebeacon.alert_groups import VersionSummary, version_group
from cvebeacon.clients import affected_clients_and_unassigned
from cvebeacon.optional_sources import cvedb_active, is_cvedb_only, vulncheck_active
from .adapters import Outcome, bind, message_limit, split_message, validate_channels
from .ledger import (
    LedgerFull, available_rows, check_paths, claim, defer, destination, due, enforce_replay_scope,
    finish, ledger, next_due, prepare, recover, summary, waiting,
)
from .reader import core_reader, decode_event, event_batch, event_text, waiting_event, with_clients


MAX_ATTEMPTS_PER_RUN = 32
RUN_BUDGET_SECONDS = 30


def _channels(config):
    return validate_channels(config.notifications, config.config_path.parent)


def _timestamp(clock):
    value = clock()
    if type(value) not in (int, float) or not 0 <= value <= 10**12 or not math.isfinite(value):
        raise AutomationError("invalid_notification_clock")
    return float(value)


def _send_due(connection, targets, *, transport_factory, clock, sleeper, random_value, event_key=None, purpose=None):
    """Round-robin isolation, finite time/attempts, durable provider pacing."""
    attempts = dict.fromkeys((item.channel.id for item in targets), 0)
    deadline = time.monotonic() + RUN_BUDGET_SECONDS
    count = 0
    ordered = list(targets)
    while count < MAX_ATTEMPTS_PER_RUN and time.monotonic() < deadline:
        progressed = False
        for bound in ordered:
            if count >= MAX_ATTEMPTS_PER_RUN or time.monotonic() >= deadline:
                break
            if attempts[bound.channel.id] >= bound.channel.batch_size:
                continue
            timestamp = _timestamp(clock)
            row = due(connection, bound, timestamp, event_key, purpose)
            if row is None:
                continue
            if row["attempts"] >= bound.channel.max_attempts:
                with connection:
                    connection.execute("""UPDATE deliveries SET state='ambiguous',error='attempts_exhausted',updated_at=?
                        WHERE channel=? AND destination=? AND transaction_id=? AND state IN ('pending','retryable')""",
                        (timestamp, row["channel"], row["destination"], row["transaction_id"]))
                progressed = True
                continue
            # Reserve time for every other configured channel before retrying this one.
            timeout = min(bound.channel.timeout, (deadline - time.monotonic()) / len(ordered))
            if timeout <= 0:
                break
            claim(connection, row, timestamp)  # Commit before entering credential-bearing transport.
            try:
                outcome = bound.send(row["text"], row["transaction_id"], transport_factory=transport_factory,
                                     timestamp=timestamp, timeout=timeout)
            except Exception:
                # No exception text/provider data may cross this boundary. Unknown send phase fails closed.
                outcome = Outcome("retryable" if bound.channel.provider == "matrix" else "ambiguous", "adapter_failure")
            jitter = random_value()
            if type(jitter) not in (int, float) or not 0 <= jitter <= 1:
                jitter = 0.5
            finish(connection, bound, row, outcome, _timestamp(clock), jitter)
            count += 1
            attempts[bound.channel.id] += 1
            progressed = True
        if progressed:
            ordered = ordered[1:] + ordered[:1]
            continue
        timestamp = _timestamp(clock)
        future = [value for target in targets if attempts[target.channel.id] < target.channel.batch_size
                  if (value := next_due(connection, target, event_key, purpose)) is not None]
        if not future:
            break
        wait = max(0, min(future) - timestamp)
        left = deadline - time.monotonic()
        # Waiting for a distant backoff/429 belongs to the next scheduler run.
        if wait > min(3, left) or wait <= 0:
            break
        sleeper(wait)
    return count


def _prepare_group(connection, target, summary, members, clock):
    space = available_rows(connection)
    if space <= 0:
        raise LedgerFull(space)
    partial = len(members) > space
    if partial:
        members = members[:space]
        # Each priority includes earlier occurrences of the same advisory,
        # but never a later member that did not fit.
        summary.priorities = {cve: priority for _, cve, priority in members}
    keys = [key for key, _, _ in members]
    try:
        parts = split_message(summary.text(), target.channel)
    except AutomationError as exc:
        if exc.category != "notification_parts_limit":
            raise
        parts = ()
    if not parts or len(parts) * len(keys) > space:
        # Shorter labels keep even a non-BMP Discord summary in one part.
        parts = split_message(summary.text(label_limit=96), target.channel)
    key = digest("".join(keys).encode("ascii"))
    prepare(connection, target, key, parts, _timestamp(clock), members=keys, exploited=bool(summary.exploited))
    if partial:
        raise LedgerFull(0)


def _client_context(reader, identifiers, cvedb):
    """Keep warnings scoped to each advisory in this bounded group."""
    status = {}
    clients, _ = affected_clients_and_unassigned(
        reader, identifiers, include_cvedb_only=cvedb, filter_status=status)
    disputed = status.get("unverified_identifiers", set())
    uncertain = disputed | status.get("uncertain", set())
    # An unscoped warning still applies to missing owners after labels are removed.
    incomplete_batch = status.get("incomplete") and not uncertain
    # Older Core versions supplied labels without checking saved ownership.
    if clients and not (status.get("ownership_verified") or disputed):
        uncertain.update(clients)
        clients = {}
    result = {}
    for identifier in identifiers:
        warnings = [status.get("report_warning") or ""]
        if status.get("unreadable") or identifier in uncertain or incomplete_batch:
            warnings.append("Client impact could not be verified. Check the inventory before reporting.")
        result[identifier] = (None if identifier in disputed else clients.get(identifier),
                              "\n".join(filter(None, warnings)))
    return result


def _prepare_events(reader, connection, target, cursor, clock, core_config, client_context):
    """Read bounded pages, charging ordinary messages separately from summaries."""
    channel = target.channel
    vulncheck, cvedb = vulncheck_active(core_config), cvedb_active(core_config)

    def with_parts(items):
        # A truncated label cannot identify an advisory reliably.
        names = tuple(dict.fromkeys(value.strip().upper() for _, _, value in items if len(value) < 160))
        context = client_context(names, cvedb) if names else {}
        for key, text, identifier in items:
            clients, warning = (context[identifier.strip().upper()] if len(identifier) < 160
                                else (None, "Verify current owners."))
            yield key, split_message(with_clients(text, clients, warning, limit=message_limit(channel)), channel)

    if cvedb:
        held = []
        failure = None
        try:
            for row in waiting(connection, target):
                held.append((row, *waiting_event(row["text"])))
        except AutomationError as exc:
            # Release the valid prefix and leave the damaged row untouched.
            failure = exc
        for row, parts in with_parts(held):
            prepare(connection, target, row["event_key"], parts, _timestamp(clock),
                    other=True, waiting_row=row["rowid"])
        if failure:
            raise failure
    position = (cursor["cursor_id"], cursor["cursor_run"])
    resume = None
    confirmed, other, deferred, groups = [], [], [], {}
    remaining = 10_000
    failure = None
    try:
        while remaining and len(confirmed) + len(other) < channel.batch_size:
            rows = event_batch(reader, *position, min(remaining, 256 if groups else channel.batch_size))
            if not rows:
                break
            for row in rows:
                key, row, payload = decode_event(row)
                previous = position
                position = (row["event_id"], row["run_id"])
                remaining -= 1
                if connection.execute("""SELECT 1 FROM deliveries WHERE event_key=? AND channel=?
                        AND destination=? LIMIT 1""", (key, channel.id, target.destination)).fetchone():
                    continue
                group = version_group(payload)
                if group is not None:
                    if group not in groups and len(groups) >= channel.batch_size:
                        # Keep looking for individual alerts without advancing the
                        # durable cursor past the first deferred product.
                        resume = resume or previous
                        continue
                    if group not in groups:
                        groups[group] = (VersionSummary.from_asset(payload["asset"]), [])
                    summary, members = groups[group]
                    vuln = payload["vulnerability"]
                    cve = summary.add(vuln.get("advisory_id") or row["cve_id"], vuln, vulncheck=vulncheck, cvedb=cvedb)
                    members.append((key, cve, summary.priorities[cve]))
                else:
                    text = event_text(row, payload, None)
                    if not cvedb and is_cvedb_only(payload):
                        deferred.append((key, text))
                        continue
                    # Validate in event order before prioritizing the valid prefix.
                    # Optional client context never adds another part.
                    split_message(text, channel)
                    queue = confirmed if payload["applicability"] == "affected" else other
                    queue.append((key, text, row["cve_id"]))
                    if len(confirmed) + len(other) == channel.batch_size:
                        break
    except (ValueError, TypeError) as exc:
        # Keep the valid prefix, but never move the cursor beyond a damaged event.
        failure = exc

    for key, parts in with_parts(confirmed):
        prepare(connection, target, key, parts, _timestamp(clock))
    for summary, members in sorted(groups.values(), key=lambda pair: not pair[0].exploited):
        if members:
            _prepare_group(connection, target, summary, members, clock)
    for key, parts in with_parts(other):
        prepare(connection, target, key, parts, _timestamp(clock), other=True)
    if deferred:
        defer(connection, target, deferred, _timestamp(clock))
    if failure:
        raise failure
    # Advance only after every message is durable. A restart during preparation
    # excludes already prepared event keys, including every member of a group.
    with connection:
        connection.execute("UPDATE destinations SET cursor_id=?,cursor_run=? WHERE channel=? AND destination=?",
                           (*(resume or position), channel.id, target.destination))


def _deliver(config, *, core_db=None, core_config=None, messages=(), selected=None, only_event=None, transport_factory=HTTPS,
             clock=time.time, sleeper=time.sleep, random_value=random.random):
    channels = _channels(config)
    check_paths(config, core_db)
    if selected is not None:
        channels = tuple(item for item in channels if item.id == selected)
        if not channels:
            raise AutomationError("notification_channel_not_found")
        if not channels[0].enabled:
            raise AutomationError("notification_channel_disabled")
    errors, targets, seen = {}, [], set()
    for channel in channels:
        if not channel.enabled:
            continue
        try:
            bound = bind(channel)
            identity = (channel.provider, bound.destination)
            if identity in seen:
                raise AutomationError("duplicate_notification_destination")
            seen.add(identity)
            targets.append(bound)
        except (AutomationError, OSError, ValueError, TypeError):
            errors[channel.id] = "channel_unavailable"
    with lock(config.state_dir / "notifications.lock"):
        with ledger(config, core_db=core_db) as connection:
            recover(connection, _timestamp(clock))
            prepared = []
            try:
                with ExitStack() as resources:
                    reader = resources.enter_context(core_reader(core_db)) if core_db is not None else None
                    # A lookup is valid only inside this read-only Core snapshot.
                    # Reuse the two most recent batches across destinations.
                    client_context = lru_cache(maxsize=2)(partial(_client_context, reader))
                    for target in targets:
                        cursor = destination(connection, target)
                        enforce_replay_scope(connection, target, _timestamp(clock))
                        try:
                            if reader is not None:
                                _prepare_events(reader, connection, target, cursor, clock, core_config, client_context)
                            for event_key, text in messages:
                                prepare(connection, target, event_key, split_message(text, target.channel), _timestamp(clock),
                                        purpose="test" if selected is not None else "operational")
                        except (AutomationError, OSError, ValueError, TypeError) as exc:
                            errors[target.channel.id] = exc.category if isinstance(exc, LedgerFull) else "event_preparation_failed"
                            if reader is None:
                                continue
                        # Durable event messages remain due even if a later group failed.
                        prepared.append(target)
            except (AutomationError, OSError, ValueError, TypeError):
                # The shared read snapshot is an integrity gate for every alert channel.
                errors.update((target.channel.id, "event_preparation_failed") for target in targets)
                prepared = []
            sent = _send_due(connection, prepared, transport_factory=transport_factory, clock=clock,
                             sleeper=sleeper, random_value=random_value, event_key=only_event,
                             purpose="event" if core_db is not None else "test" if selected is not None else "operational")
            result = summary(connection, channels)
            result.update(attempted=sent, errors=errors)
            result["unhealthy"] |= bool(errors)
            return result


def dispatch(config, core_db, core_config=None, *, transport_factory=HTTPS, clock=time.time, sleeper=time.sleep, random_value=random.random):
    return _deliver(config, core_db=core_db, core_config=core_config, transport_factory=transport_factory, clock=clock,
                    sleeper=sleeper, random_value=random_value)


def delivery_status(config):
    channels = _channels(config)
    with ledger(config, readonly=True) as connection:
        return summary(connection, channels)


def test_channel(config, channel_id, *, transport_factory=HTTPS, clock=time.time, sleeper=time.sleep, random_value=random.random):
    key = digest(("notification-test:" + str(uuid.uuid4())).encode("ascii"))
    text = "CVEBeacon notification TEST\nThis is an explicitly requested test message. No vulnerability assertion is made."
    return _deliver(config, selected=channel_id, only_event=key, messages=((key, text),), transport_factory=transport_factory,
                    clock=clock, sleeper=sleeper, random_value=random_value)


def operational(config, state, previous, *, transport_factory=HTTPS, clock=time.time,
                sleeper=time.sleep, random_value=random.random):
    if not config.operations.get("enabled", False):
        return {"version": 1, "channels": {}, "unhealthy": False, "attempted": 0}
    if not isinstance(state, dict) or not isinstance(previous, dict):
        raise AutomationError("invalid_operational_state")
    timestamp = _timestamp(clock)
    interval = config.operations.get("interval_seconds", 86400)
    if type(interval) is not int or not 60 <= interval <= 604800:
        raise AutomationError("invalid_operational_interval")
    status = state.get("status")
    allowed = {"operational", "degraded", "failed", "coverage_warning"}
    if status not in allowed:
        raise AutomationError("invalid_operational_status")
    # Only fixed operational status and aggregate counts cross the privacy boundary.
    sources = state.get("sources", {})
    total = min(len(sources), 128) if isinstance(sources, dict) else 0
    core_exit = state.get("core_exit")
    core_status = "coverage warning" if core_exit == 4 else "completed" if core_exit == 0 else "not successful"
    text = ("CVEBeacon Automation operational digest / heartbeat\nPipeline: " + status
            + "\nConfigured sources reported: " + str(total) + "\nCore scan: " + core_status
            + "\nPipeline operational does not mean vulnerability-free. Review Core findings separately.")
    messages = [(digest(f"operation:interval:{int(timestamp // interval)}:{interval}".encode("ascii")), text)]
    was_bad = previous.get("status") in allowed - {"operational"}
    bad = status != "operational"
    transition = "failure" if bad and not was_bad and config.operations.get("failures", False) else (
                 "recovery" if not bad and was_bad and config.operations.get("recovery", False) else None)
    if transition:
        stamp = state.get("started_at", state.get("ended_at", ""))
        if not isinstance(stamp, str) or len(stamp) > 64:
            raise AutomationError("invalid_operational_timestamp")
        messages.append((digest(("operation:" + transition + ":" + stamp).encode("utf-8")),
                         "CVEBeacon Automation operational " + transition.upper() + "\n" + text))
    if config.operations.get("discovery", False) and isinstance(state.get("discovery"), dict):
        changes, changed_jobs, scope_changes = 0, 0, 0
        for item in list(state["discovery"].values())[:16]:
            if not isinstance(item, dict) or item.get("status") != "success" or item.get("changed") is not True:
                continue
            changes += sum(value for key in ("added", "not_observed", "service_changes")
                           if type(value := item.get(key)) is int and 0 <= value <= 10**12)
            changed_jobs += 1
            scope_changes += item.get("scope_changed") is True
        if changed_jobs:
            key = digest(("operation:discovery:" + str(int(timestamp // interval)) + ":"
                          + str(changes) + ":" + str(changed_jobs) + ":" + str(scope_changes)).encode("ascii"))
            messages.append((key, "CVEBeacon Automation DISCOVERY observation changes: " + str(changes)
                             + "\nChanged jobs: " + str(changed_jobs) + "; changed scopes: " + str(scope_changes)
                             + "\nObservations require review; they are not authoritative vulnerability inventory."))
    return _deliver(config, messages=tuple(messages), transport_factory=transport_factory, clock=clock,
                    sleeper=sleeper, random_value=random_value)
