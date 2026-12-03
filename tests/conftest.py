from __future__ import annotations

import socket

import pytest


@pytest.fixture(autouse=True)
def deterministic_tests_do_not_use_network(monkeypatch):
    def blocked(*args, **kwargs):
        raise AssertionError("deterministic tests must not access the network")

    monkeypatch.setattr(socket.socket, "connect", blocked)
    monkeypatch.setattr(socket.socket, "connect_ex", blocked)
    monkeypatch.setattr(socket, "getaddrinfo", blocked)


@pytest.fixture(autouse=True)
def loaded_companion_validation_has_room(request, monkeypatch):
    """A busy host must not turn the short child deadline into a save failure."""
    if request.node.get_closest_marker("real_validation_timeout"):
        return
    from cvebeacon import web_assets

    monkeypatch.setattr(web_assets, "VALIDATION_TIMEOUT", 300)


def pytest_configure(config):
    config.addinivalue_line(
        "markers",
        "real_password_scheme: keep the production scrypt parameters in this test",
    )
    config.addinivalue_line(
        "markers",
        "real_validation_timeout: keep the production child deadline in this test",
    )


@pytest.fixture(autouse=True)
def low_memory_password_hash(request, monkeypatch):
    """Keep test account hashing below a transient host memory spike.

    The login path, lockout counters and CSRF flow are unchanged. One test
    pins the production scheme and opts out with the marker.
    """
    if request.node.get_closest_marker("real_password_scheme"):
        return
    from cvebeacon import passwords
    from cvebeacon.watch import users

    dummy = (
        "scrypt:1024:8:1$0tiktiGc2vcrJ8WS$"
        "ba8fbb1ce191d5d98140c41611ee7f376297b450f64d6e5a0a93bb38fa65df1f"
        "29f541c69e7ec0e0585cdaa7ad9ee34493c4b0f90fbe3570324b336f4ca72221"
    )
    monkeypatch.setattr(passwords, "SCHEME", "scrypt:1024:8:1")
    monkeypatch.setattr(passwords, "DUMMY_HASH", dummy)
    monkeypatch.setattr(users, "DUMMY_HASH", dummy)
