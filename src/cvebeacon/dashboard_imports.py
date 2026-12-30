"""Short-lived, session-specific pointers from an inventory save to a scan."""

from collections import OrderedDict
from dataclasses import dataclass
from hashlib import sha256
import json
import secrets
from threading import Lock
from time import monotonic

from .inventory import MAX_CONTRACT_ROWS


def fingerprint(asset):
    return sha256(json.dumps(asset, sort_keys=True).encode()).digest()


@dataclass(frozen=True)
class _Receipt:
    sid: str
    target: str | tuple
    revision: str | tuple | None
    rows: frozenset[bytes]
    expires: float

    def available(self, sid):
        return self.sid == sid and monotonic() < self.expires


class ImportResults:
    """Keep row fingerprints out of URLs, job storage and session cookies."""

    def __init__(self):
        self.lock = Lock()
        self.saves = OrderedDict()
        self.jobs = OrderedDict()
        self.saving = set()
        self.replays = OrderedDict()

    def save(self, sid, target, revision, assets):
        rows = frozenset(fingerprint(asset.to_dict()) for asset in assets)
        token = secrets.token_hex(16)
        with self.lock:
            self.saves[token] = _Receipt(sid, target, revision, rows, monotonic() + 3600)
            while len(self.saves) > 32 or sum(len(s.rows) for s in self.saves.values()) > MAX_CONTRACT_ROWS:
                self.saves.popitem(last=False)
        return token

    def receipt(self, sid, key, revision, token):
        with self.lock:
            saved = self.saves.get(token)
            if saved and saved.available(sid) and saved.target == key and saved.revision == revision:
                return token

    def split_revisions(self, sid, token):
        with self.lock:
            saved = self.saves.get(token)
            if saved and saved.available(sid) and isinstance(saved.target, tuple):
                return dict(zip(saved.target, saved.revision, strict=True))
        return {}

    def attach(self, sid, token, job):
        with self.lock:
            saved = self.saves.get(token)
            if saved and saved.available(sid):
                self.jobs[job] = (token, None)
                if len(self.jobs) > 32:
                    self.jobs.popitem(last=False)

    def rows(self, sid, job, run_id, *, bind=False):
        with self.lock:
            token, run = self.jobs.get(job, (None, None))
            saved = self.saves.get(token)
            if not saved or not saved.available(sid):
                return None
            if run is None and bind:
                self.jobs[job] = (token, run_id)
                run = run_id
            return saved.rows if run and run == run_id else None
