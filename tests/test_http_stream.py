import gzip
import json
import threading
import time

import httpcore
import httpx
import pytest

from cvebeacon.config import HttpConfig
from cvebeacon.errors import SourceError
from cvebeacon.http import HttpClient
from cvebeacon.sources.shodan_cvedb import ShodanCVEDBSource
from cvebeacon.sources.vulncheck import VulnCheckSource

CPE = "cpe:2.3:a:acme:widget:1.0:*:*:*:*:*:*:*"


def make_http(handler) -> HttpClient:
    return HttpClient(
        HttpConfig(retries=0),
        client=httpx.Client(transport=httpx.MockTransport(handler)),
        sleep=lambda _: None,
    )


def test_default_stream_keeps_caller_headers_and_accepts_encoded_reply():
    seen = {}
    body = b'{"ok": true}'

    def handler(request):
        seen["headers"] = dict(request.headers)
        return httpx.Response(
            200,
            content=gzip.compress(body),
            headers={"Content-Encoding": "gzip"},
        )

    http = make_http(handler)
    chunks = b"".join(http.stream_bytes(
        "https://example.test/data",
        source="test",
        byte_cap=1024,
        headers={"X-Test": "kept", "Accept-Encoding": "gzip"},
    ))
    assert chunks == body
    assert seen["headers"]["x-test"] == "kept"
    assert seen["headers"]["accept-encoding"] == "gzip"


@pytest.mark.parametrize("header", ["Accept-Encoding", "accept-encoding", "AcCePt-EnCoDiNg"])
def test_identity_only_forces_identity_and_rejects_encoded_reply(header):
    seen = {}

    def handler(request):
        seen["headers"] = dict(request.headers)
        return httpx.Response(
            200,
            content=gzip.compress(b'{"ok": true}'),
            headers={"Content-Encoding": "gzip"},
        )

    http = make_http(handler)
    with pytest.raises(SourceError, match="unsupported content encoding"):
        list(http.stream_bytes(
            "https://example.test/data",
            source="test",
            byte_cap=1024,
            headers={header: "gzip"},
            identity_only=True,
        ))
    assert seen["headers"]["accept-encoding"] == "identity"


class RecordingHttp:
    def __init__(self, payloads):
        self.payloads = list(payloads)
        self.calls = []

    def stream_bytes(self, url, **kwargs):
        self.calls.append((url, kwargs))
        return iter([json.dumps(self.payloads.pop(0)).encode("utf-8")])


def test_optional_sources_request_identity_encoding():
    vulncheck = RecordingHttp([{
        "data": [{
            "cve": ["CVE-2026-0001"],
            "date_added": "2026-01-02",
            "knownRansomwareCampaignUse": "Known",
        }],
        "_meta": {"limit": 100, "total_documents": 1},
    }])
    VulnCheckSource(vulncheck).kev("SYNTHETIC-TOKEN")
    assert vulncheck.calls[0][1]["identity_only"] is True

    cvedb = RecordingHttp([{"total": 0}])
    ShodanCVEDBSource(cvedb).discover(CPE)
    assert cvedb.calls[0][1]["identity_only"] is True

    detail = RecordingHttp([{"cve_id": "CVE-2026-0001"}])
    assert ShodanCVEDBSource(detail).lookup("CVE-2026-0001") is not None
    assert detail.calls[0][1]["identity_only"] is True


class _InterruptedStream(httpx.SyncByteStream):
    """A live stream that fails after a short fragment."""

    def __iter__(self):
        yield b'{"'
        raise httpx.ReadError("synthetic interrupted stream")


class _ScriptedTransport(httpx.BaseTransport):
    def __init__(self, responses):
        self.responses = list(responses)
        self.calls = 0

    def handle_request(self, request):
        self.calls += 1
        return self.responses.pop(0)


def streaming_http(*responses):
    transport = _ScriptedTransport(responses)
    http = HttpClient(
        HttpConfig(retries=1, backoff_seconds=0.0),
        client=httpx.Client(transport=transport),
        sleep=lambda _: None,
    )
    return http, transport


def test_interrupted_identity_stream_is_retried_for_vulncheck():
    payload = {
        "data": [{
            "cve": ["CVE-2026-0001"],
            "date_added": "2026-01-02",
            "knownRansomwareCampaignUse": "Known",
        }],
        "_meta": {"limit": 100, "total_documents": 1},
    }
    http, transport = streaming_http(
        httpx.Response(200, stream=_InterruptedStream()),
        httpx.Response(
            200, stream=httpx.ByteStream(json.dumps(payload).encode("utf-8"))),
    )
    try:
        found = VulnCheckSource(http).kev("test-token")
    finally:
        http.close()
    assert "CVE-2026-0001" in found
    assert transport.calls == 2


def test_interrupted_identity_stream_is_retried_for_cvedb_budget():
    http, transport = streaming_http(
        httpx.Response(200, stream=_InterruptedStream()),
        httpx.Response(200, stream=httpx.ByteStream(b'{"total": 0}')),
    )
    try:
        source = ShodanCVEDBSource(http)
        discovery = source.discover(CPE)
    finally:
        http.close()
    assert discovery.records == {}
    assert discovery.degraded is False
    assert transport.calls == 2
    assert source.discovery_requests == 2


def test_identity_pre_read_response_uses_the_64_kib_chunk():
    body = b"x" * (65536 + 3)

    def handler(request):
        return httpx.Response(200, content=body)

    http = make_http(handler)
    try:
        chunks = list(http.stream_bytes(
            "https://example.test/data",
            source="test",
            byte_cap=2 * 65536,
            identity_only=True,
        ))
    finally:
        http.close()
    assert [len(chunk) for chunk in chunks] == [65536, 3]


class _BlockingStream(httpcore.MockStream):
    """A network stream that blocks inside a read, like a stalled socket."""

    def __init__(self, release, script):
        super().__init__([])
        self._release = release
        self._script = list(script)

    def read(self, max_bytes, timeout=None):
        if self._closed:
            raise httpcore.ReadError("Connection closed")
        if not self._script:
            return b""
        item = self._script.pop(0)
        if item is None:
            self._release.wait(2.0)
            raise httpcore.ReadTimeout("synthetic blocked read")
        return item

    def write(self, buffer, timeout=None):
        pass


class _BlockingBackend(httpcore.NetworkBackend):
    def __init__(self, release, scripts=(), *, block_connect=False):
        self.release = release
        self.scripts = [list(script) for script in scripts]
        self.block_connect = block_connect
        self.connections = 0

    def connect_tcp(self, host, port, timeout=None, local_address=None,
                    socket_options=None):
        self.connections += 1
        if self.block_connect:
            self.release.wait(2.0)
            raise httpcore.ConnectTimeout("synthetic blocked connect")
        script = self.scripts.pop(0) if self.scripts else []
        return _BlockingStream(self.release, script)

    def connect_unix_socket(self, *args, **kwargs):
        raise OSError("unix sockets are not used by these tests")

    def sleep(self, seconds):
        time.sleep(seconds)


def _transport(backend):
    transport = httpx.HTTPTransport()
    transport._pool = httpcore.ConnectionPool(network_backend=backend)
    return transport


@pytest.mark.parametrize("mode", ["header", "body", "connect"])
def test_deadline_wait_is_bounded_and_leaves_the_shared_client_usable(mode):
    release = threading.Event()
    shared_backend = _BlockingBackend(
        release, [[b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}"]])
    if mode == "header":
        deadline_backend = _BlockingBackend(release, [[None]])
    elif mode == "body":
        deadline_backend = _BlockingBackend(
            release, [[b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n", None]])
    else:
        deadline_backend = _BlockingBackend(release, block_connect=True)
    http = HttpClient(
        HttpConfig(connect_timeout=5.0, read_timeout=5.0, retries=0),
        client=httpx.Client(transport=_transport(shared_backend)),
        client_factory=lambda: httpx.Client(transport=_transport(deadline_backend)),
    )
    started = time.monotonic()
    try:
        with pytest.raises(SourceError, match="source deadline exceeded"):
            list(http.stream_bytes(
                "https://example.test/blocked",
                source="test",
                byte_cap=1024,
                deadline=started + 0.1,
            ))
        elapsed = time.monotonic() - started
        assert elapsed <= 0.45
        assert b"".join(http.stream_bytes(
            "https://example.test/ok", source="test", byte_cap=1024)) == b"{}"
        assert shared_backend.connections == 1
    finally:
        release.set()
        http.close()


def test_clipped_retry_after_backoff_keeps_the_shared_client_usable():
    shared_requests = []
    deadline_requests = []
    sleeps = []

    def shared_handler(request):
        shared_requests.append(request)
        return httpx.Response(200, content=b"{}")

    def deadline_handler(request):
        deadline_requests.append(request)
        return httpx.Response(503, headers={"Retry-After": "30"})

    def sleep(seconds):
        sleeps.append(seconds)
        # Leave a little scheduling slack after the requested wait.
        time.sleep(seconds + 0.02)

    http = HttpClient(
        HttpConfig(connect_timeout=5.0, read_timeout=5.0, retries=1,
                   backoff_seconds=30.0),
        client=httpx.Client(transport=httpx.MockTransport(shared_handler)),
        client_factory=lambda: httpx.Client(
            transport=httpx.MockTransport(deadline_handler)),
        sleep=sleep,
    )
    started = time.monotonic()
    try:
        with pytest.raises(SourceError, match="source deadline exceeded"):
            list(http.stream_bytes(
                "https://example.test/limited",
                source="test",
                byte_cap=1024,
                deadline=started + 0.1,
            ))
        elapsed = time.monotonic() - started
        assert elapsed <= 0.45
        assert sleeps and sleeps[0] <= 0.1
        assert len(deadline_requests) == 1
        assert b"".join(http.stream_bytes(
            "https://example.test/ok", source="test", byte_cap=1024)) == b"{}"
        assert len(shared_requests) == 1
    finally:
        http.close()


def test_deadline_thread_start_delay_gets_a_fresh_budget(monkeypatch):
    from cvebeacon import http as http_module

    release = threading.Event()
    real_thread = threading.Thread

    class DelayedStart(real_thread):
        def start(self):
            time.sleep(0.3)
            super().start()

    def blocked(*_args):
        release.wait(5.0)
        return b""

    monkeypatch.setattr(http_module.threading, "Thread", DelayedStart)
    try:
        started = time.monotonic()
        with pytest.raises(SourceError, match="source deadline exceeded"):
            http_module.run_before_deadline(
                blocked,
                started + 0.2,
                monotonic=time.monotonic,
                source="test",
            )
        elapsed = time.monotonic() - started
    finally:
        release.set()
    assert elapsed < 0.45


def test_success_after_the_deadline_is_rejected_on_the_injected_clock():
    now = [1000.0]

    def handler(request):
        now[0] = 1005.0
        return httpx.Response(200, content=b"{}")

    http = HttpClient(
        HttpConfig(retries=0),
        client_factory=lambda: httpx.Client(transport=httpx.MockTransport(handler)),
        monotonic=lambda: now[0],
    )
    try:
        with pytest.raises(SourceError, match="source deadline exceeded"):
            b"".join(http.stream_bytes(
                "https://example.test/late",
                source="test",
                byte_cap=1024,
                deadline=1001.0,
            ))
    finally:
        http.close()


def test_deadline_pacing_fails_before_a_dispatch_after_the_deadline():
    requests = []

    def handler(request):
        requests.append(request)
        return httpx.Response(200, content=b"{}")

    http = HttpClient(
        HttpConfig(retries=0),
        client=httpx.Client(transport=httpx.MockTransport(handler)),
        client_factory=lambda: httpx.Client(transport=httpx.MockTransport(handler)),
    )
    try:
        first = time.monotonic()
        assert b"".join(http.stream_bytes(
            "https://example.test/paced",
            source="paced",
            byte_cap=1024,
            minimum_interval=0.28,
            deadline=first + 1.0,
        )) == b"{}"
        second = time.monotonic()
        with pytest.raises(SourceError, match="source deadline exceeded"):
            list(http.stream_bytes(
                "https://example.test/paced",
                source="paced",
                byte_cap=1024,
                minimum_interval=0.28,
                deadline=second + 0.05,
            ))
        elapsed = time.monotonic() - second
    finally:
        http.close()
    assert elapsed < 0.15
    assert len(requests) == 1


def test_deadline_retry_after_is_read_case_insensitively():
    sleeps, calls = [], []

    def handler(request):
        calls.append(request)
        if len(calls) == 1:
            return httpx.Response(503, headers={"Retry-After": "30"})
        return httpx.Response(200, content=b"{}")

    def sleep(seconds):
        sleeps.append(seconds)
        time.sleep(seconds + 0.02)

    http = HttpClient(
        HttpConfig(connect_timeout=5.0, read_timeout=5.0, retries=1,
                   backoff_seconds=0.0),
        client_factory=lambda: httpx.Client(transport=httpx.MockTransport(handler)),
        sleep=sleep,
    )
    started = time.monotonic()
    try:
        with pytest.raises(SourceError, match="source deadline exceeded"):
            list(http.stream_bytes(
                "https://example.test/limited",
                source="test",
                byte_cap=1024,
                deadline=started + 0.1,
            ))
    finally:
        http.close()
    assert len(calls) == 1
    assert sleeps and sleeps[0] > 0.05


def test_abandoned_trickle_body_stops_and_closes_its_client():
    closed = threading.Event()
    chunks_read = []

    class Trickle(httpx.SyncByteStream):
        def __iter__(self):
            for _ in range(40):
                time.sleep(0.02)
                chunks_read.append(1)
                yield b"a"

    class TrackedClient(httpx.Client):
        def close(self):
            closed.set()
            super().close()

    http = HttpClient(
        HttpConfig(connect_timeout=5.0, read_timeout=5.0, retries=0),
        client_factory=lambda: TrackedClient(
            transport=httpx.MockTransport(
                lambda request: httpx.Response(200, stream=Trickle()))),
    )
    started = time.monotonic()
    try:
        with pytest.raises(SourceError, match="source deadline exceeded"):
            list(http.stream_bytes(
                "https://example.test/trickle",
                source="test",
                byte_cap=1024,
                deadline=started + 0.05,
                identity_only=True,
            ))
        elapsed = time.monotonic() - started
    finally:
        http.close()
    assert elapsed < 0.4
    assert closed.wait(1.0)
    assert len(chunks_read) < 10
