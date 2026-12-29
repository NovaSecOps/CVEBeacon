"""A client contact belongs to one verified scan scope and Watch revision."""

from collections import defaultdict
from datetime import datetime, timedelta
import hashlib
import json
import re

from .client_archive import archive_versions
from .errors import ConfigurationError, StateError
from .finding_decisions import decision_identity
from .sources.common import cve_id
from .state import StateStore
from .watch.chain import chain_hash, decode_text
from .watch.records import canonical_json
from .watch.store import WatchStore
from .watch.users import AUDIT_CHAIN_FIELDS, append_audit_row, validate_username
from .web_assets import client_key

UNAVAILABLE = "Could not check client contacts. Ask your team before contacting the client."
CHECK_SCAN = "Check the latest scan before recording a contact."
EARLIER = "An earlier entry for this client and CVE cannot be matched to the latest scan. Ask your team before contacting the client."

# These ordered fields are part of the stored contact:v1 proof. Dashboard
# ranking can use additional fields without reopening an existing contact.
_CONTACT_FLAGS = ("cisa_kev", "eu_kev", "vulncheck_kev")

_compared = {}  # The newest scan already compared for each entry. Saved scans never change.


def finding_ids(vuln):
    return {value for value in (vuln.get("advisory_id"), vuln.get("cve_id"),
                                *vuln.get("aliases", []), *vuln.get("source_ids", [])) if value}


def pair(row):
    finding = row["finding"]
    client = finding["asset"].get("client", "")
    if client.strip() and finding["applicability"] in ("affected", "needs_review"):
        ids = {key for value in finding_ids(finding["vulnerability"]) if (key := cve_id(value))}
        if len(ids) == 1:
            return client.casefold(), ids.pop()


def _digest(value):
    return hashlib.sha256(canonical_json(value).encode()).hexdigest()


def scopes(scan, data, pairs, config):
    """Match the indexed scan rows against unfiltered, source-visible summaries."""
    latest, attempt = data["latest"], data["attempt"]
    if (not latest or latest["status"] != "completed" or data["inventory_incomplete"]
            or data["findings_incomplete"] or StateStore._tracked_run(scan) is None
            or (attempt and attempt["status"] == "failed" and not attempt["run_id"]
                and attempt["completed_at"] >= latest["completed_at"])):
        return {}
    run = latest["run_id"]
    if scan.execute("SELECT run_id FROM runs ORDER BY rowid DESC LIMIT 1").fetchone()[0] != run:
        return {}
    ids = {cve for _, cve in pairs}
    owners = {key for key, _ in pairs}
    checks = {a["asset"]["asset_id"]: a for a in data["assets"] if not a.get("coverage")}
    candidates = {}
    expected = defaultdict(set)
    for row in data["findings"]:
        asset, advisory = row["key"]
        if (row["current_inventory"] and not row.get("retained") and row["last_seen"] == latest["completed_at"]
                and row["display_client"].casefold() in owners):
            candidates[asset, advisory.strip().upper()] = row
            if (target := pair(row)) in pairs:
                expected[target].add(asset)
    members = defaultdict(dict)
    blocked = set()
    archives = archive_versions(config.inventory_directory)
    rows = scan.execute(f"""SELECT f.identifier,f.asset_id,f.advisory_id,f.applicability,
           c.client_key,c.client,r.run_id,r.detail FROM scan_findings f
        LEFT JOIN scan_asset_clients c USING(run_id,asset_id)
        LEFT JOIN review_changes r ON r.asset_id=f.asset_id AND r.advisory=''
        WHERE f.run_id=? AND f.identifier IN ({','.join('?' for _ in ids)})
          AND f.applicability IN ('affected','needs_review')""", (run, *ids))
    for cve, asset, advisory, status, key, label, continuity, identity in rows:
        if not isinstance(label, str) or label.casefold() != key:
            return {}
        target = key, cve
        if target not in pairs:
            continue
        row = candidates.get((asset, advisory))
        live = data["inventory"].get(asset)
        if row and pair(row) != target:
            continue  # Alias closure can include an old CVE or an ambiguous advisory.
        if (not row or not continuity or not live or live.client.casefold() != key
                or row["finding"]["applicability"] != status
                or checks.get(asset, {}).get("asset") != row["finding"]["asset"]
                or decision_identity(live, {}) != identity or row["finding"].get("invalid_details")):
            blocked.add(target)
            continue
        # A new upload can reuse a removed name and all its asset IDs without a restore.
        archive = archives.get(client_key(label), "") if archives else ""
        # Watch checks its own lists and scores. Add what only the scan knows.
        vuln = row["finding"]["vulnerability"]
        listed = [name for name in (("vulncheck_kev",) if config.watch.enabled else _CONTACT_FLAGS) if vuln.get(name)]
        risk = canonical_json([listed, None if config.watch.enabled else vuln.get("cvss_score")])
        members[target][asset] = advisory, status, continuity, archive, risk
    return {p: m for p, m in members.items() if p not in blocked and m.keys() == expected[p]}


def _revisions(config, ids):
    if not config.watch.enabled:
        return dict.fromkeys(ids, "off")
    return WatchStore(config.watch.database).view_revisions(ids, config.watch.sources)


def _key(target):
    return "contact:v1:" + canonical_json(target)


def _entry(row, target, now):
    """Check the referenced event and its own checksum without replaying the log."""
    action, encoded = row["action"].split(":", 1)
    detail = json.loads(encoded)
    at = datetime.fromisoformat(row["at"])
    fields = {k: row[k] for k in (*AUDIT_CHAIN_FIELDS, "actor")}
    if (row["pointer"] != str(row["id"]) or row["id"] <= 0
            or action not in {"contact_taken", "contact_recorded", "contact_cleared"}
            or validate_username(row["actor"]) != row["username"]
            or at.utcoffset() != timedelta() or at > now
            or detail["v"] != 1 or (detail["client"].casefold(), detail["cve"]) != target
            or type(detail["user"]) is not int or not datetime.fromisoformat(detail["created"]).tzinfo
            or not 0 <= detail["prior"] < row["id"]
            or not all(isinstance(detail[k], str) for k in ("run", "archive"))
            or not all(re.fullmatch("[a-f0-9]{64}", detail[k]) for k in ("scope", "watch"))
            or chain_hash(row["previous"], fields) != row["chain"]):
        raise ValueError
    return dict(detail, id=row["id"], state=action.removeprefix("contact_"),
                name=row["actor"], at=row["at"], age=now - at)


def _entries(db, pairs, now):
    keys = {_key(p): p for p in pairs}
    found = {}
    db.text_factory = decode_text
    rows = db.execute(f"""SELECT m.key,m.value AS pointer,a.*,
        (SELECT chain FROM cb_user_audit WHERE id<a.id ORDER BY id DESC LIMIT 1) AS previous
        FROM cb_user_meta m LEFT JOIN cb_user_audit a ON a.id=m.value
        WHERE m.key IN ({','.join('?' for _ in keys)})""", tuple(keys))
    for row in rows:
        target = keys[row["key"]]
        try:
            found[target] = _entry(row, target, now)
        except (ValueError, KeyError, TypeError, AttributeError, RecursionError, ConfigurationError):
            found[target] = None
    return found


def _gaps(scan, earlier, members):
    """Equal endpoints can conceal a disappearance. Compare intervening successful runs by insertion order."""
    changed = set()
    if earlier:
        rows = scan.execute("""SELECT json_extract(j.value,'$[0]'),json_extract(j.value,'$[1]'),
                f.asset_id,f.advisory_id,f.applicability,r.rowid
            FROM json_each(?) j JOIN runs old ON old.run_id=json_extract(j.value,'$[2]')
            JOIN runs r ON r.rowid>old.rowid AND r.rowid<(SELECT max(rowid) FROM runs) AND r.status='completed'
            LEFT JOIN scan_asset_clients c ON c.run_id=r.run_id AND c.client_key=json_extract(j.value,'$[0]')
            LEFT JOIN scan_findings f ON f.run_id=r.run_id AND f.asset_id=c.asset_id
                AND f.identifier=json_extract(j.value,'$[1]') AND f.applicability IN ('affected','needs_review')""",
            (canonical_json(earlier),))
        counts = defaultdict(int)
        for key, cve, asset, advisory, status, run in rows:
            p = key, cve
            counts[p, run] += int(asset is not None)
            if asset is not None and members[p].get(asset, ())[:2] != (advisory, status):
                changed.add(p)
        changed.update(p for (p, _), n in counts.items() if n != len(members[p]))
    return changed


def calls(scan, data, config, db, pairs, now):
    entries = _entries(db, pairs, now)
    # Say that an entry exists even while the scan cannot confirm its matches.
    result = {p: dict(error=EARLIER if (e := entries.get(p)) and e["state"] != "cleared" else CHECK_SCAN) for p in pairs}
    members = scopes(scan, data, pairs, config)
    if not members:
        return result
    revisions = _revisions(config, {cve for _, cve in members})
    run = data["latest"]["run_id"]
    order = dict(tuple(row) for row in scan.execute("SELECT run_id,rowid FROM runs"))
    earlier = []
    for p, assets in members.items():
        entry = entries.get(p, {})
        if entry is None or p[1] not in revisions:
            result[p] = dict(error=UNAVAILABLE)
            continue
        archive = next(iter(assets.values()))[3]
        proof = dict(run=run, scope=_digest({a: m[:4] for a, m in assets.items()}), archive=archive,
                     watch=_digest([revisions[p[1]], sorted({m[4] for m in assets.values()})]), prior=entry.get("id", 0))
        call = result[p] = dict(proof=proof, state="empty", count=len(assets), members=assets,
                                check=result[p]["error"], paused=data["unfinished"])
        if not entry or entry["state"] == "cleared":
            continue
        # One asset kept since the entry shows that this is still the same client.
        # Otherwise a name was reused or restored. Leave the attribution in Audit.
        then = order.get(entry["run"], 0)
        if entry["archive"] != archive or not any(order.get(a[2], then + 1) <= then for a in assets.values()):
            call["reason"] = EARLIER
            continue
        call["entry"] = entry
        if entry["scope"] != proof["scope"]:
            call["reason"] = "Matching assets changed."
        elif entry["watch"] != proof["watch"]:
            call["reason"] = "The CVE details changed. Check them before contacting the client again."
        elif entry["state"] == "taken" and entry["age"] >= timedelta(days=1):
            call["reason"] = "The claim expired after 24 hours."
        else:
            call["state"] = entry["state"]
            if entry["run"] != run:
                call["reason"] = "A newer scan found the same matches."
                since = _compared.get((p, entry["id"], entry["scope"]), entry["run"])
                if since not in order:  # A restore replaced the scan history.
                    since = entry["run"]
                if since != run:
                    earlier.append((*p, since))
    gaps = _gaps(scan, earlier, members)
    for key, cve, _ in earlier:
        p, entry = (key, cve), result[key, cve]["entry"]
        if p in gaps:
            result[p].update(state="empty", reason="Matching assets changed.")
        else:
            _compared[p, entry["id"], entry["scope"]] = run
    return result


def own(entry, user):
    return (entry["user"], entry["created"]) == (user.id, user.created_at)


def actions(call, user):
    if call["paused"]:
        return {}
    recorded = "Client contacted"
    if call["state"] == "empty":
        return {"taken": "I'll contact the client", "recorded": recorded}
    mine = own(call["entry"], user)
    allowed = {}
    if mine and call["state"] == "taken":
        allowed["recorded"] = recorded
    if mine or user.is_admin:
        allowed["cleared"] = "Release claim" if call["state"] == "taken" else "Undo entry"
    return allowed


def save(db, call, user, action, client, cve, now):
    detail = dict(call["proof"], v=1, client=client, cve=cve, user=user.id, created=user.created_at)
    label = "contact_" + action + ":" + canonical_json(detail)
    if len(label) > 16384:
        raise StateError("Client contact entry too large")
    pointer = append_audit_row(db, label, user.username, now.isoformat(), actor=user.username)
    db.execute("INSERT INTO cb_user_meta VALUES (?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
               (_key((client.casefold(), cve)), str(pointer)))
