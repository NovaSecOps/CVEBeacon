"""Optional single-password authentication and bounded process-local state."""

from collections import OrderedDict
import getpass
import secrets
from threading import BoundedSemaphore, Lock
import time
from dataclasses import dataclass

from .errors import ConfigurationError
from .passwords import (
    hash_password_value,
    read_new_password,
    valid_stored_hash,
    verify_password,
)


def password_hash(config):
    value = config.secret(config.dashboard.password_hash_env)
    if value is None:
        return None
    # Accept the maintained Werkzeug default, and reject plaintext/weak or
    # unbounded-work parameters before accepting any network requests.
    if not valid_stored_hash(value):
        raise ConfigurationError("invalid dashboard password hash; regenerate with dashboard hash-password")
    return value


def hash_password():
    # The shared helper converts the hidden-input warning into an error, so a
    # terminal without a usable hidden prompt never echoes the value.
    password = read_new_password(
        "Dashboard password (12–1024 characters): ", getpass_module=getpass
    )
    return hash_password_value(password)


class DashboardAuth:
    """One server process; never trust forwarded IP headers or client expiry."""

    def __init__(self, encoded, lifetime, *, clock=None):
        self.encoded = encoded
        self.lifetime = lifetime
        self.clock = clock or time.monotonic
        self.lock = Lock()
        self.attempts = {}
        self.pending = set()
        self.sessions = OrderedDict()
        self.max_origins = 4096
        self.max_sessions = 256

    def _expire(self, now):
        self.attempts = {
            key: value for key, value in self.attempts.items() if value[2] > now
        }

    def reserve(self, origin):
        """Take an in-flight slot; failures are recorded only after a rejection."""
        now = self.clock()
        with self.lock:
            self._expire(now)
            if origin in self.pending or len(self.pending) >= self.max_origins:
                return False
            _, next_try, _ = self.attempts.get(origin, (0, 0, 0))
            if now < next_try:
                return False
            self.pending.add(origin)
        return True

    def release(self, origin):
        with self.lock:
            self.pending.discard(origin)

    def record_failure(self, origin):
        now = self.clock()
        with self.lock:
            self._expire(now)
            if origin not in self.attempts and len(self.attempts) >= self.max_origins:
                # A full table must not lock out all unrelated clients for
                # fifteen minutes. Evict the least recently attempted origin.
                oldest = min(self.attempts, key=lambda key: self.attempts[key][2])
                self.attempts.pop(oldest)
            failures, _, _ = self.attempts.get(origin, (0, 0, 0))
            failures = min(failures + 1, 7)
            # Keep the delay after a completed rejection. No sleeps occupy the
            # server's worker threads.
            self.attempts[origin] = (
                failures,
                now + min(2 ** (failures - 1), 60),
                now + 900,
            )

    def record_success(self, origin):
        with self.lock:
            self.attempts.pop(origin, None)

    def login(self, origin, password):
        if not self.reserve(origin):
            return None
        try:
            if not verify_password(self.encoded, password):
                self.record_failure(origin)
                return None
            self.record_success(origin)
            with self.lock:
                now = self.clock()
                self.sessions = OrderedDict((key, expiry) for key, expiry in self.sessions.items() if expiry > now)
                while len(self.sessions) >= self.max_sessions:
                    self.sessions.popitem(last=False)
                identifier = secrets.token_hex(32)
                self.sessions[identifier] = now + self.lifetime
                return identifier
        finally:
            self.release(origin)

    def valid(self, identifier):
        with self.lock:
            expiry = self.sessions.get(identifier, 0)
            if expiry <= self.clock():
                self.sessions.pop(identifier, None)
                return False
            return True

    def logout(self, identifier):
        with self.lock:
            self.sessions.pop(identifier, None)


@dataclass
class AccountSession:
    proof: object
    csrf: str
    created: float
    touched: float
    pending_update: str | None = None


class AccountSessions:
    """Bounded, single-process sessions. The browser holds only an opaque id."""

    def __init__(self, lifetime, idle, *, clock=None):
        self.lifetime, self.idle = lifetime, idle
        self.clock = clock or time.monotonic
        self.sessions = OrderedDict()
        self.anonymous = OrderedDict()
        self.max_per_user = 16
        self.lock = Lock()
        self.max_sessions = 256

    def _prune(self, now):
        for pool in (self.sessions, self.anonymous):
            for key, value in list(pool.items()):
                if now - value.created >= self.lifetime or now - value.touched >= self.idle:
                    pool.pop(key, None)

    def issue(self, proof=None):
        with self.lock:
            now = self.clock()
            self._prune(now)
            pool = self.sessions if proof else self.anonymous
            if proof:
                own = [key for key, entry in pool.items() if entry.proof.id == proof.id]
                if len(own) >= self.max_per_user:
                    pool.pop(own[0])
                if len(pool) >= self.max_sessions:
                    raise ConfigurationError("account session capacity reached; try again later")
            else:
                while len(pool) >= self.max_sessions:
                    pool.popitem(last=False)
            identifier = secrets.token_hex(32)
            value = AccountSession(proof, secrets.token_hex(32), now, now)
            pool[identifier] = value
            return identifier, value

    def get(self, identifier):
        with self.lock:
            self._prune(self.clock())
            value = self.sessions.get(identifier) or self.anonymous.get(identifier)
            if value:
                value.touched = self.clock()
            return value

    def logout(self, identifier):
        with self.lock:
            self.sessions.pop(identifier, None)
            self.anonymous.pop(identifier, None)

    def own(self, proof):
        with self.lock:
            self._prune(self.clock())
            # Never render bearer identifiers or CSRF values.
            return [(entry.created, entry.touched) for entry in self.sessions.values()
                    if entry.proof and entry.proof.id == proof.id
                    and entry.proof.credential_version == proof.credential_version]

    def logout_all(self, user_id):
        with self.lock:
            for key, value in list(self.sessions.items()):
                if value.proof and value.proof.id == user_id:
                    self.sessions.pop(key, None)


class AccountLoginThrottle(DashboardAuth):
    """Bound origins and concurrent hash work without waiting in a worker."""

    def __init__(self):
        super().__init__(None, 0)
        self.hash_slots = BoundedSemaphore(2)

    def authenticate(self, users, origin, username, password):
        if not self.reserve(origin):
            return None
        if not self.hash_slots.acquire(blocking=False):
            self.release(origin)
            return None
        try:
            proof = users.authenticate(username, password)
            if proof:
                self.record_success(origin)
            else:
                self.record_failure(origin)
            return proof
        finally:
            self.release(origin)
            self.hash_slots.release()
