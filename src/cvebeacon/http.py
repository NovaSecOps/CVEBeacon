"""Bounded HTTP transport shared by all remote-source adapters."""

from __future__ import annotations

import email.utils
import logging
import math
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


class HttpClient:
    def __init__(
        self,
        config: HttpConfig,
        *,
        client: httpx.Client | None = None,
        sleep: Callable[[float], None] = time.sleep,
        monotonic: Callable[[], float] = time.monotonic,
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
        self._client = client or httpx.Client(
            timeout=httpx.Timeout(
                connect=config.connect_timeout,
                read=config.read_timeout,
                write=config.read_timeout,
                pool=config.connect_timeout,
            ),
            headers={"User-Agent": config.user_agent, "Accept": "application/json"},
            follow_redirects=True,
        )

    def close(self) -> None:
        if self._owned:
            self._client.close()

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

    def _close_on_deadline(self, in_flight: dict[str, Any]) -> None:
        """Close the response and the client connection when the deadline passes.

        The per-phase timeout is renewed for every underlying socket read, so a
        server that trickles headers can outlive the absolute budget. Closing
        the in-flight response and the connection makes a blocked read return.
        """
        response = in_flight.get("response")
        if response is not None:
            try:
                response.close()
            except Exception:
                pass
        try:
            self._client.close()
        except Exception:
            pass

    def _pace(self, key: str, interval: float) -> None:
        if interval <= 0:
            return
        now = self._monotonic()
        previous = self._last_request.get(key)
        if previous is not None:
            remaining = interval - (now - previous)
            if remaining > 0:
                self._sleep(remaining)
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
        while True:
            self.requests += 1
            self._pace(source, minimum_interval)
            try:
                response = self._client.request(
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
        whole stream. ``clear_cookies`` prevents a session cookie set by one
        attempt from being sent on the next. With ``identity_only`` the request
        requires an uncompressed reply so the cap applies to the wire bytes
        before any decoding; other callers keep the client's normal
        content-encoding negotiation.
        """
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
            remaining = None if deadline is None else deadline - self._monotonic()
            if remaining is not None and remaining <= 0:
                raise SourceError(source, "source deadline exceeded")
            self.requests += 1
            self._pace(source, minimum_interval)
            remaining = None if deadline is None else deadline - self._monotonic()
            if remaining is not None and remaining <= 0:
                raise SourceError(source, "source deadline exceeded")
            timeout = None if remaining is None else self._bounded_timeout(remaining)
            if counter is not None:
                counter[0] += 1
            if clear_cookies:
                self._client.cookies.clear()
            yielded = False
            in_flight: dict[str, Any] = {"response": None}
            timer = None
            if remaining is not None:
                timer = threading.Timer(
                    remaining, self._close_on_deadline, args=(in_flight,))
                timer.daemon = True
                timer.start()
            try:
                try:
                    with self._client.stream(
                        "GET",
                        url,
                        params=params,
                        headers=request_headers,
                        follow_redirects=False,
                        **({} if timeout is None else {"timeout": timeout}),
                    ) as response:
                        in_flight["response"] = response
                        if deadline is not None and self._monotonic() >= deadline:
                            raise SourceError(source, "source deadline exceeded")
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
                                deadline=deadline, clear_cookies=clear_cookies,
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
                                if deadline is not None and self._monotonic() >= deadline:
                                    raise SourceError(source, "source deadline exceeded")
                                total += len(chunk)
                                if total > byte_cap:
                                    raise SourceError(
                                        source, "source response exceeded the size limit"
                                    )
                                yielded = True
                                yield chunk
                            if deadline is not None and self._monotonic() >= deadline:
                                raise SourceError(source, "source deadline exceeded")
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
                    if deadline is not None and self._monotonic() >= deadline:
                        raise SourceError(source, "source deadline exceeded") from exc
                    if yielded:
                        raise SourceError(
                            source,
                            f"request failed after a partial response ({type(exc).__name__})",
                            requests=counter[0] if counter is not None else 0,
                        ) from exc
                    if attempt >= retry_count:
                        break
                    delay = min(self.config.backoff_seconds * (2**attempt), 120)
                    if deadline is not None:
                        remaining = deadline - self._monotonic()
                        if remaining <= 0:
                            raise SourceError(source, "source deadline exceeded") from exc
                        delay = min(delay, remaining)
                    self._sleep(delay)
                    continue
                except Exception as exc:
                    if deadline is not None and self._monotonic() >= deadline:
                        raise SourceError(source, "source deadline exceeded") from exc
                    raise
                delay = self._retry_after(
                    retry_after, self.config.backoff_seconds * (2**attempt)
                )
                if deadline is not None:
                    remaining = deadline - self._monotonic()
                    if remaining <= 0:
                        raise SourceError(source, "source deadline exceeded")
                    delay = min(delay, remaining)
                self._sleep(delay)
            finally:
                if timer is not None:
                    timer.cancel()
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
        request = self._client.build_request(
            method,
            url,
            headers=request_headers,
            params=params,
            data=data,
            json=json,
            content=content,
            timeout=timeout,
        )
        response = self._client.send(request, follow_redirects=False, stream=True)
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
