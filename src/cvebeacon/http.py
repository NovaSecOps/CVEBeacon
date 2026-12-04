"""Bounded HTTP transport shared by all remote-source adapters."""

from __future__ import annotations

import email.utils
import logging
import math
import queue
import threading
import time
from collections.abc import Callable, Iterator, Mapping
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

import httpx

from .config import HttpConfig
from .errors import SourceError

RETRYABLE_STATUS = {429, 500, 502, 503, 504}
THROTTLE_STATUS = {403, 429}
DEADLINE_MESSAGE = "source deadline exceeded"


class DeadlineExceeded(SourceError):
    """A bounded operation stopped at its absolute deadline."""

    def __init__(self, source: str):
        super().__init__(source, DEADLINE_MESSAGE)


@dataclass(slots=True)
class Throttle:
    """Bounded backoff shared by requests to one upstream host per run.

    The first successful response marks the host as reachable. Later HTTP 403
    or 429 responses then count as throttling instead of a permanent rejection.
    Waits are bounded per retry and in total, and the caller's ``sleep`` keeps
    the wait interruptible.
    """

    sleep: Callable[[float], None] = time.sleep
    delays: tuple[float, ...] = (60.0, 120.0, 240.0)
    maximum_delay: float = 240.0
    budget_seconds: float = 600.0
    maximum_retries: int = 20
    succeeded: bool = False
    count: int = 0
    waited: float = 0.0

    def wait(self, retry_after: float | None = None) -> bool:
        """Wait when the budget allows another retry, and report whether to retry."""
        if self.count >= self.maximum_retries:
            return False
        remaining = self.budget_seconds - self.waited
        if remaining <= 0:
            return False
        if retry_after is None:
            delay = self.delays[min(self.count, len(self.delays) - 1)]
            delay = min(max(delay, 0.0), self.maximum_delay, remaining)
        else:
            delay = min(max(retry_after, 0.0), self.maximum_delay)
            if delay > remaining:
                return False
        self.sleep(delay)
        self.count += 1
        self.waited += delay
        return True


@dataclass(frozen=True, slots=True)
class HttpResult:
    """One bounded HTTP response, with a body that is never logged."""

    status_code: int
    headers: Mapping[str, str]
    body: bytes


@dataclass(frozen=True, slots=True)
class _StreamReply:
    """One completed deadline attempt, buffered so its thread can finish."""

    status_code: int
    headers: httpx.Headers
    body: bytes = b""
    redirect: str | None = None


class _Attempt:
    """One bounded operation's deadline, guard and abandonment state.

    The caller abandons the attempt when it stops waiting. A worker calls
    ``checkpoint`` before every dispatch boundary, so it never starts DNS
    resolution, an HTTP request or another response read after the switch,
    consent, attestation or deadline has refused it.
    """

    def __init__(
        self,
        deadline: float,
        *,
        monotonic: Callable[[], float],
        source: str,
        guard: Callable[[], None] | None = None,
        events: queue.Queue | None = None,
    ) -> None:
        self.deadline = deadline
        self.monotonic = monotonic
        self.source = source
        self.guard = guard
        self.events = events
        self.abandoned = threading.Event()
        self._lock = threading.Lock()

    def _closed(self) -> bool:
        return self.abandoned.is_set() or self.monotonic() >= self.deadline

    def checkpoint(self, *, dispatch: bool = False) -> None:
        """Refuse unless the live guard and the absolute deadline still allow it."""
        if self.guard is not None:
            self.guard()
        with self._lock:
            if self._closed():
                raise DeadlineExceeded(self.source)
            if dispatch and self.events is not None:
                self.events.put(("dispatch",))

    def abandon(self) -> None:
        """Stop the worker before its next dispatch boundary."""
        with self._lock:
            self.abandoned.set()


def _drain_dispatches(
    events: queue.Queue, on_dispatch: Callable[[], None] | None,
) -> None:
    """Count every dispatch a worker reported before it was abandoned."""
    while True:
        try:
            event = events.get_nowait()
        except queue.Empty:
            return
        if event[0] == "dispatch" and on_dispatch is not None:
            on_dispatch()


def run_before_deadline(
    func: Callable[[_Attempt], Any],
    deadline: float,
    *,
    monotonic: Callable[[], float],
    source: str,
    guard: Callable[[], None] | None = None,
    on_dispatch: Callable[[], None] | None = None,
) -> Any:
    """Run one blocking operation and give up when the absolute deadline passes.

    The operation runs on a daemon thread so a blocked socket read, connection
    attempt or name resolution cannot hold the caller past its budget. The
    worker calls ``func`` with an attempt context and checks it before every
    dispatch; the caller abandons that context when it stops waiting, so an
    operation still under way never dispatches after the caller has returned.
    A late result is discarded and its thread is left to finish on its own.
    Counters are charged only for dispatches the worker reported through the
    queue, which the caller drains even when it abandons the attempt.
    """
    remaining = deadline - monotonic()
    if remaining <= 0:
        raise DeadlineExceeded(source)
    events: queue.Queue = queue.Queue()
    attempt = _Attempt(
        deadline, monotonic=monotonic, source=source, guard=guard, events=events,
    )

    def worker() -> None:
        try:
            attempt.checkpoint()
            events.put(("result", True, func(attempt)))
        except BaseException as exc:  # re-raised in the calling thread
            events.put(("result", False, exc))

    thread = threading.Thread(target=worker, daemon=True)
    thread.start()
    # Thread start-up can consume the whole budget; measure it again before
    # waiting so the caller never adds a second stale interval to the bound.
    remaining = deadline - monotonic()
    if remaining <= 0:
        attempt.abandon()
        _drain_dispatches(events, on_dispatch)
        raise DeadlineExceeded(source)
    while True:
        try:
            event = events.get(timeout=remaining)
        except queue.Empty:
            attempt.abandon()
            _drain_dispatches(events, on_dispatch)
            raise DeadlineExceeded(source) from None
        if event[0] == "dispatch":
            if on_dispatch is not None:
                on_dispatch()
            remaining = deadline - monotonic()
            if remaining <= 0:
                attempt.abandon()
                _drain_dispatches(events, on_dispatch)
                raise DeadlineExceeded(source)
            continue
        _, succeeded, value = event
        if succeeded:
            # A result that crossed the deadline is not an observation.
            if monotonic() >= deadline:
                attempt.abandon()
                raise DeadlineExceeded(source)
            return value
        raise value


class HttpClient:
    def __init__(
        self,
        config: HttpConfig,
        *,
        client: httpx.Client | None = None,
        client_factory: Callable[[], httpx.Client] | None = None,
        sleep: Callable[[float], None] = time.sleep,
        monotonic: Callable[[], float] = time.monotonic,
        lazy_client: bool = False,
    ) -> None:
        # httpx INFO records include full URLs; some configured URLs are credentials.
        logging.getLogger("httpx").setLevel(logging.WARNING)
        logging.getLogger("httpcore").setLevel(logging.WARNING)
        self.config = config
        self._sleep = sleep
        self._monotonic = monotonic
        self._last_request: dict[str, float] = {}
        self.requests = 0
        self._owned = client is None
        self._lazy = lazy_client and client is None
        self._client_factory = client_factory
        self._client = client if client is not None else (
            None if self._lazy else self._build_client()
        )

    def close(self) -> None:
        if self._owned and self._client is not None:
            self._client.close()

    def _shared_client(self) -> httpx.Client:
        """Return the shared client, allocating an owned one on first use."""
        if self._client is None:
            self._client = self._build_client()
        return self._client

    def __enter__(self) -> "HttpClient":
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def _bounded_timeout(self, remaining: float) -> httpx.Timeout:
        """Every HTTPX phase may use no more time than the absolute budget."""
        return httpx.Timeout(
            connect=min(self.config.connect_timeout, remaining),
            read=min(self.config.read_timeout, remaining),
            write=min(self.config.read_timeout, remaining),
            pool=min(self.config.connect_timeout, remaining),
        )

    def _build_client(self) -> httpx.Client:
        """Build a client with this instance's fixed configuration and headers."""
        return httpx.Client(
            timeout=httpx.Timeout(
                connect=self.config.connect_timeout,
                read=self.config.read_timeout,
                write=self.config.read_timeout,
                pool=self.config.connect_timeout,
            ),
            headers={"User-Agent": self.config.user_agent, "Accept": "application/json"},
            follow_redirects=True,
        )

    def _new_deadline_client(self) -> httpx.Client:
        """Build the isolated client used for one attempt with a deadline."""
        if self._client_factory is not None:
            return self._client_factory()
        return self._build_client()

    def _deadline_attempt(
        self,
        *,
        attempt: _Attempt,
        url: str,
        params: Mapping[str, Any] | None,
        headers: Mapping[str, str] | None,
        timeout: httpx.Timeout,
        byte_cap: int,
        source: str,
        identity_only: bool,
        redirect_hosts: tuple[str, ...],
        redirect_limit: int,
        clear_cookies: bool,
    ) -> _StreamReply:
        """Run one request in its own client and buffer its capped body.

        The caller stops waiting at the deadline; this thread keeps ownership of
        the client and closes it here, so a blocked read cannot corrupt the
        shared client. Every dispatch boundary checks the shared attempt first.
        """
        client = self._new_deadline_client()
        try:
            if clear_cookies:
                client.cookies.clear()
            attempt.checkpoint(dispatch=True)
            with client.stream(
                "GET",
                url,
                params=params,
                headers=headers,
                follow_redirects=False,
                timeout=timeout,
            ) as response:
                received = httpx.Headers(response.headers)
                status_code = response.status_code
                if (
                    status_code in (301, 302, 303, 307, 308)
                    and redirect_hosts
                    and redirect_limit > 0
                ):
                    from urllib.parse import urljoin, urlsplit

                    target = urljoin(url, response.headers.get("location", ""))
                    parsed = urlsplit(target)
                    try:
                        port_ok = parsed.port in (None, 443)
                    except ValueError:
                        port_ok = False
                    if (
                        parsed.scheme != "https"
                        or parsed.hostname not in redirect_hosts
                        or parsed.username
                        or parsed.password
                        or not port_ok
                    ):
                        raise SourceError(source, "source returned an unsafe redirect")
                    return _StreamReply(status_code, received, redirect=target)
                if status_code != 200:
                    return _StreamReply(status_code, received)
                if identity_only:
                    encoding = response.headers.get(
                        "content-encoding", ""
                    ).strip().casefold()
                    if encoding not in {"", "identity"}:
                        raise SourceError(
                            source, "source returned an unsupported content encoding"
                        )
                    chunks = (
                        response.iter_bytes(chunk_size=65536)
                        if response.is_stream_consumed
                        else response.iter_raw(chunk_size=None)
                    )
                else:
                    chunks = response.iter_bytes(chunk_size=None)
                body = bytearray()
                iterator = iter(chunks)
                while True:
                    attempt.checkpoint()
                    try:
                        chunk = next(iterator)
                    except StopIteration:
                        break
                    if len(chunk) > byte_cap - len(body):
                        raise SourceError(
                            source, "source response exceeded the size limit"
                        )
                    body.extend(chunk)
                return _StreamReply(status_code, received, body=bytes(body))
        finally:
            client.close()

    def _pace(
        self,
        key: str,
        interval: float,
        *,
        deadline: float | None = None,
        source: str = "",
    ) -> None:
        if interval <= 0:
            return
        now = self._monotonic()
        previous = self._last_request.get(key)
        if previous is not None:
            wait = interval - (now - previous)
            if wait > 0:
                if deadline is not None and now + wait > deadline:
                    raise DeadlineExceeded(source)
                self._sleep(wait)
        self._last_request[key] = self._monotonic()

    @staticmethod
    def _retry_after_value(value: str | None, ceiling: float = 120.0) -> float | None:
        """Parse a usable Retry-After, or return None for a missing or invalid one."""
        if not value:
            return None
        text = value.strip()
        if not text:
            return None
        try:
            number = float(text)
        except (TypeError, ValueError, OverflowError):
            number = None
        if number is not None:
            if not math.isfinite(number):
                return None
            return min(max(number, 0.0), ceiling)
        try:
            parsed = email.utils.parsedate_to_datetime(text)
        except (TypeError, ValueError, OverflowError):
            return None
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return min(
            max((parsed - datetime.now(timezone.utc)).total_seconds(), 0.0),
            ceiling,
        )

    @staticmethod
    def _retry_after(value: str | None, fallback: float, ceiling: float = 120.0) -> float:
        parsed = HttpClient._retry_after_value(value, ceiling)
        return min(fallback, ceiling) if parsed is None else parsed

    def request_json(
        self,
        method: str,
        url: str,
        *,
        source: str,
        params: Mapping[str, Any] | None = None,
        headers: Mapping[str, str] | None = None,
        data: Mapping[str, Any] | None = None,
        json: Any = None,
        minimum_interval: float = 0,
        expected: tuple[int, ...] = (200,),
        max_retries: int | None = None,
        decode_json: bool = True,
        throttle: Throttle | None = None,
    ) -> Any:
        last_error: Exception | None = None
        retry_count = self.config.retries if max_retries is None else max_retries
        requests_before = self.requests
        attempt = 0
        client = self._shared_client()
        while True:
            self.requests += 1
            self._pace(source, minimum_interval)
            try:
                response = client.request(
                    method, url, params=params, headers=headers, data=data, json=json,
                    follow_redirects=False,
                )
            except (httpx.TimeoutException, httpx.TransportError) as exc:
                last_error = exc
                if attempt >= retry_count:
                    break
                self._sleep(min(self.config.backoff_seconds * (2**attempt), 120))
                attempt += 1
                continue
            if response.status_code in expected:
                if not decode_json:
                    if throttle is not None:
                        throttle.succeeded = True
                    return None
                if response.status_code == 204 or not response.content:
                    if throttle is not None:
                        throttle.succeeded = True
                    return None
                try:
                    payload = response.json()
                except ValueError as exc:
                    raise SourceError(source, "source returned invalid JSON") from exc
                if throttle is not None:
                    throttle.succeeded = True
                return payload
            if (
                throttle is not None
                and response.status_code in THROTTLE_STATUS
                and throttle.succeeded
            ):
                retry_after = self._retry_after_value(
                    response.headers.get("Retry-After"),
                    throttle.maximum_delay,
                )
                if throttle.wait(retry_after):
                    continue
                raise SourceError(
                    source,
                    f"HTTP {response.status_code}",
                    status_code=response.status_code,
                    requests=self.requests - requests_before,
                )
            if response.status_code not in RETRYABLE_STATUS or attempt >= retry_count:
                # Upstream headers/reason phrases can echo secret URLs or tokens.
                raise SourceError(
                    source,
                    f"HTTP {response.status_code}",
                    status_code=response.status_code,
                    requests=self.requests - requests_before,
                )
            delay = self.config.backoff_seconds * (2**attempt)
            self._sleep(self._retry_after(response.headers.get("Retry-After"), delay))
            attempt += 1
        failure_type = type(last_error).__name__ if last_error else "transport failure"
        raise SourceError(
            source,
            f"request failed after bounded retries ({failure_type})",
            requests=self.requests - requests_before,
        )

    def stream_bytes(
        self,
        url: str,
        *,
        source: str,
        byte_cap: int,
        params: Mapping[str, Any] | None = None,
        headers: Mapping[str, str] | None = None,
        minimum_interval: float = 0,
        counter: list[int] | None = None,
        response_headers: dict[str, str] | None = None,
        allow_not_modified: bool = False,
        redirect_hosts: tuple[str, ...] = (),
        redirect_limit: int = 3,
        max_retries: int | None = None,
        before_attempt: Callable[[], None] | None = None,
        deadline: float | None = None,
        clear_cookies: bool = False,
        identity_only: bool = False,
    ) -> Iterator[bytes]:
        """Stream a bounded response body without holding it in memory.

        Redirects are never followed and the byte count is capped while
        reading, so an oversized file cannot be buffered first.
        ``before_attempt`` runs before every attempt, including retries, and
        may abort the run. ``deadline`` is an absolute monotonic limit for the
        whole stream; the attempt runs on its own client and the caller stops
        waiting when the budget ends. ``clear_cookies`` prevents a session
        cookie set by one attempt from being sent on the next. With
        ``identity_only`` the request requires an uncompressed reply so the cap
        applies to the wire bytes before any decoding; other callers keep the
        client's normal content-encoding negotiation.
        """
        if deadline is not None:
            yield from self._stream_before_deadline(
                url, source=source, byte_cap=byte_cap, params=params,
                headers=headers, minimum_interval=minimum_interval,
                counter=counter, response_headers=response_headers,
                allow_not_modified=allow_not_modified,
                redirect_hosts=redirect_hosts, redirect_limit=redirect_limit,
                max_retries=max_retries, before_attempt=before_attempt,
                deadline=deadline, clear_cookies=clear_cookies,
                identity_only=identity_only,
            )
            return
        last_error: Exception | None = None
        retry_count = self.config.retries if max_retries is None else max(0, max_retries)
        request_headers: Mapping[str, str] | None = headers
        if identity_only:
            identity_headers = httpx.Headers(headers or {})
            identity_headers["Accept-Encoding"] = "identity"
            request_headers = identity_headers
        client = self._shared_client()
        for attempt in range(retry_count + 1):
            if before_attempt is not None:
                before_attempt()
            self.requests += 1
            self._pace(source, minimum_interval)
            if counter is not None:
                counter[0] += 1
            if clear_cookies:
                client.cookies.clear()
            yielded = False
            try:
                with client.stream(
                    "GET",
                    url,
                    params=params,
                    headers=request_headers,
                    follow_redirects=False,
                ) as response:
                    if response_headers is not None:
                        response_headers.update(dict(response.headers))
                    if response.status_code == 304 and allow_not_modified:
                        return
                    if response.status_code in (301, 302, 303, 307, 308) and redirect_hosts and redirect_limit > 0:
                        from urllib.parse import urljoin, urlsplit
                        target = urljoin(url, response.headers.get("location", ""))
                        parsed = urlsplit(target)
                        try:
                            port_ok = parsed.port in (None, 443)
                        except ValueError:
                            port_ok = False
                        if parsed.scheme != "https" or parsed.hostname not in redirect_hosts or parsed.username or parsed.password or not port_ok:
                            raise SourceError(source, "source returned an unsafe redirect")
                        yield from self.stream_bytes(
                            target, source=source, byte_cap=byte_cap,
                            headers=headers, counter=counter,
                            response_headers=response_headers,
                            redirect_hosts=redirect_hosts, redirect_limit=redirect_limit - 1,
                            max_retries=max_retries, before_attempt=before_attempt,
                            clear_cookies=clear_cookies,
                            identity_only=identity_only,
                        )
                        return
                    if response.status_code == 200:
                        if identity_only:
                            encoding = response.headers.get("content-encoding", "").strip().casefold()
                            if encoding not in {"", "identity"}:
                                raise SourceError(
                                    source, "source returned an unsupported content encoding"
                                )
                            # Count wire bytes so the cap applies before decoding.
                            # Buffer to a 64 KiB chunk like the default path so a
                            # stream that fails after a few bytes is retried
                            # rather than treated as already delivered.
                            chunks = (
                                response.iter_bytes(chunk_size=65536)
                                if response.is_stream_consumed
                                else response.iter_raw(chunk_size=65536)
                            )
                        else:
                            chunks = response.iter_bytes(chunk_size=65536)
                        total = 0
                        for chunk in chunks:
                            total += len(chunk)
                            if total > byte_cap:
                                raise SourceError(
                                    source, "source response exceeded the size limit"
                                )
                            yielded = True
                            yield chunk
                        return
                    if (
                        response.status_code not in RETRYABLE_STATUS
                        or attempt >= retry_count
                    ):
                        raise SourceError(
                            source,
                            f"HTTP {response.status_code}",
                            status_code=response.status_code,
                            requests=counter[0] if counter is not None else 0,
                        )
                    retry_after = response.headers.get("Retry-After")
            except (httpx.TimeoutException, httpx.TransportError) as exc:
                last_error = exc
                if yielded:
                    raise SourceError(
                        source,
                        f"request failed after a partial response ({type(exc).__name__})",
                        requests=counter[0] if counter is not None else 0,
                    ) from exc
                if attempt >= retry_count:
                    break
                self._sleep(min(self.config.backoff_seconds * (2**attempt), 120))
                continue
            self._sleep(
                self._retry_after(
                    retry_after, self.config.backoff_seconds * (2**attempt)
                )
            )
        failure_type = type(last_error).__name__ if last_error else "transport failure"
        raise SourceError(
            source,
            f"request failed after bounded retries ({failure_type})",
            requests=counter[0] if counter is not None else 0,
        )

    def _stream_before_deadline(
        self,
        url: str,
        *,
        source: str,
        byte_cap: int,
        params: Mapping[str, Any] | None,
        headers: Mapping[str, str] | None,
        minimum_interval: float,
        counter: list[int] | None,
        response_headers: dict[str, str] | None,
        allow_not_modified: bool,
        redirect_hosts: tuple[str, ...],
        redirect_limit: int,
        max_retries: int | None,
        before_attempt: Callable[[], None] | None,
        deadline: float,
        clear_cookies: bool,
        identity_only: bool,
    ) -> Iterator[bytes]:
        """Serve one deadline-bounded stream from isolated per-attempt clients."""
        last_error: Exception | None = None
        retry_count = self.config.retries if max_retries is None else max(0, max_retries)
        request_headers: Mapping[str, str] | None = headers
        if identity_only:
            identity_headers = httpx.Headers(headers or {})
            identity_headers["Accept-Encoding"] = "identity"
            request_headers = identity_headers
        for attempt in range(retry_count + 1):
            if before_attempt is not None:
                before_attempt()
            remaining = deadline - self._monotonic()
            if remaining <= 0:
                raise DeadlineExceeded(source)
            self._pace(source, minimum_interval, deadline=deadline, source=source)
            remaining = deadline - self._monotonic()
            if remaining <= 0:
                raise DeadlineExceeded(source)
            timeout = self._bounded_timeout(remaining)

            def dispatched(counter=counter) -> None:
                if counter is not None:
                    counter[0] += 1
                self.requests += 1

            try:
                reply = run_before_deadline(
                    lambda attempt: self._deadline_attempt(
                        attempt=attempt, url=url, params=params,
                        headers=request_headers, timeout=timeout,
                        byte_cap=byte_cap, source=source,
                        identity_only=identity_only, redirect_hosts=redirect_hosts,
                        redirect_limit=redirect_limit, clear_cookies=clear_cookies,
                    ),
                    deadline,
                    monotonic=self._monotonic,
                    source=source,
                    guard=before_attempt,
                    on_dispatch=dispatched,
                )
            except DeadlineExceeded:
                raise
            except SourceError:
                raise
            except (httpx.TimeoutException, httpx.TransportError) as exc:
                # An exception already delivered by the worker keeps its own
                # classification, even when the clock has passed the deadline.
                last_error = exc
                if attempt >= retry_count:
                    break
                remaining = deadline - self._monotonic()
                if remaining <= 0:
                    raise DeadlineExceeded(source) from exc
                delay = min(self.config.backoff_seconds * (2**attempt), 120, remaining)
                self._sleep(delay)
                continue
            if response_headers is not None:
                response_headers.update(reply.headers)
            if reply.redirect is not None:
                yield from self._stream_before_deadline(
                    reply.redirect, source=source, byte_cap=byte_cap,
                    params=None, headers=headers, minimum_interval=0,
                    counter=counter, response_headers=response_headers,
                    allow_not_modified=allow_not_modified,
                    redirect_hosts=redirect_hosts, redirect_limit=redirect_limit - 1,
                    max_retries=max_retries, before_attempt=before_attempt,
                    deadline=deadline, clear_cookies=clear_cookies,
                    identity_only=identity_only,
                )
                return
            if reply.status_code == 304 and allow_not_modified:
                return
            if reply.status_code == 200:
                for start in range(0, len(reply.body), 65536):
                    yield reply.body[start:start + 65536]
                return
            if (
                reply.status_code not in RETRYABLE_STATUS
                or attempt >= retry_count
            ):
                raise SourceError(
                    source,
                    f"HTTP {reply.status_code}",
                    status_code=reply.status_code,
                    requests=counter[0] if counter is not None else 0,
                )
            delay = self._retry_after(
                reply.headers.get("Retry-After"),
                self.config.backoff_seconds * (2**attempt),
            )
            remaining = deadline - self._monotonic()
            if remaining <= 0:
                raise DeadlineExceeded(source)
            self._sleep(min(delay, remaining))
        failure_type = type(last_error).__name__ if last_error else "transport failure"
        raise SourceError(
            source,
            f"request failed after bounded retries ({failure_type})",
            requests=counter[0] if counter is not None else 0,
        )

    def get_json(self, url: str, **kwargs: Any) -> Any:
        return self.request_json("GET", url, **kwargs)

    def post_json(self, url: str, **kwargs: Any) -> Any:
        return self.request_json("POST", url, **kwargs)

    def request_once(
        self,
        method: str,
        url: str,
        *,
        headers: Mapping[str, str] | None = None,
        params: Mapping[str, Any] | None = None,
        data: Mapping[str, Any] | None = None,
        json: Any = None,
        content: bytes | str | None = None,
        timeout: float | None = None,
        body_limit: int = 65536,
    ) -> HttpResult:
        """Send one request without retries and without following redirects.

        Delivery code classifies transport failures itself: a connect failure
        is definitely unsent, while a read failure may follow an accepted
        request. The response body is bounded, is never included in an error,
        and is read only until the per-send wall-clock deadline.
        """
        if body_limit < 0:
            raise ValueError("body limit must not be negative")
        self.requests += 1
        started = self._monotonic()
        request_headers = dict(headers or {})
        # Count wire bytes rather than an expanded compressed body.
        request_headers["Accept-Encoding"] = "identity"
        client = self._shared_client()
        request = client.build_request(
            method,
            url,
            headers=request_headers,
            params=params,
            data=data,
            json=json,
            content=content,
            timeout=timeout,
        )
        response = client.send(request, follow_redirects=False, stream=True)
        try:
            status_code = response.status_code
            body = bytearray()
            try:
                # A test transport may hand back an already-read response;
                # real sends stay on the raw stream so ``body_limit`` counts
                # wire bytes rather than decoded content.
                chunks = (
                    response.iter_bytes()
                    if response.is_stream_consumed
                    else response.iter_raw()
                )
                for chunk in chunks:
                    if timeout is not None and self._monotonic() - started > timeout:
                        break
                    remaining = body_limit - len(body)
                    if remaining <= 0:
                        break
                    body.extend(chunk[:remaining])
            except (httpx.TimeoutException, httpx.TransportError):
                # The status line arrived, so the request was accepted even if
                # the optional response body was not read completely.
                pass
            return HttpResult(status_code, dict(response.headers), bytes(body))
        finally:
            response.close()
