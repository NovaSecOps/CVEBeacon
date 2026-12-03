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
        "real_validation_timeout: keep the production child deadline in this test",
    )
