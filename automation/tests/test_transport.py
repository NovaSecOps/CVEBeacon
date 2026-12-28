import ssl
from unittest.mock import Mock

import pytest

from cvebeacon_automation import __version__, http
from cvebeacon_automation.common import AutomationError
from cvebeacon_automation.http import HTTPS, TransportError, endpoint, tls_context


@pytest.mark.parametrize("url", ["http://example.invalid", "https://user:secret@example.invalid", "https://example.invalid/#fragment", "https://example.invalid\\evil", "https://example.invalid\nX: bad", "https://example.invalid:99999", "https://[fe80::1%eth0]/"])
def test_https_strict(url):
    with pytest.raises(AutomationError):
        endpoint(url)


def test_no_env_tls_keylogging(monkeypatch, tmp_path):
    canary = tmp_path / "keys.txt"
    monkeypatch.setenv("SSLKEYLOGFILE", str(canary))
    context = tls_context()
    assert context.verify_mode == ssl.CERT_REQUIRED
    assert context.check_hostname
    assert context.keylog_filename is None
    assert not canary.exists()


def test_origin_allowlist_rejects_without_network():
    transport = HTTPS("https://approved.invalid")
    with pytest.raises(TransportError, match="endpoint_outside_allowlist"):
        transport.request("POST", "https://attacker.invalid", body=b"secret")


def test_bounded_request_rejects_before_network():
    transport = HTTPS("https://approved.invalid", max_body=8)
    with pytest.raises(TransportError, match="http_body_limit"):
        transport.request("POST", "https://approved.invalid", body=b"123456789")


def test_default_user_agent_follows_automation_version(monkeypatch):
    transport = HTTPS("https://approved.invalid")
    connection = Mock()
    response = connection.getresponse.return_value
    response.getheaders.return_value = []
    response.read.return_value = b""
    monkeypatch.setattr(http, "resolve", lambda *args: [(0, 0, 0, "", ())])
    monkeypatch.setattr(http.socket, "socket", Mock())
    monkeypatch.setattr(transport.context, "wrap_socket", Mock())
    monkeypatch.setattr("http.client.HTTPConnection", Mock(return_value=connection))
    transport.request("GET", "https://approved.invalid")
    headers = connection.request.call_args.kwargs["headers"]
    assert headers["User-Agent"] == f"CVEBeacon-Automation/{__version__}"
