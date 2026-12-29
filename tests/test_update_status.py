"""Read the native update phase without opening application state."""
import json

import pytest

from cvebeacon import cli, update_transaction, updater


@pytest.fixture
def journal(tmp_path, monkeypatch):
    monkeypatch.setattr(updater, "unsupported_reason", lambda: None)
    monkeypatch.setattr(update_transaction, "installation_prefix", lambda: tmp_path)
    return tmp_path / update_transaction.JOURNAL


@pytest.mark.parametrize("phase", sorted(update_transaction.PHASES))
def test_status_during_update(journal, phase, capsys, monkeypatch):
    record = {"format": 1, "id": "a" * 32, "kind": "adopt" if phase == "adopting" else "apply",
              "phase": phase, "old": "0.5.0", "new": "0.6.0", "snapshot_ready": False,
              "config": "private-value", "user": "private-account"}
    if phase == "complete":
        record["result"] = "rolled-back"
    raw = json.dumps(record).encode()
    journal.write_bytes(raw)
    config = journal.with_name("config.toml")
    config.write_text("", encoding="utf-8")
    monkeypatch.setattr(cli, "load_config", lambda *a, **kw: pytest.fail("read configuration"))
    monkeypatch.setattr(updater, "check", lambda *a, **kw: pytest.fail("checked releases"))
    before = journal.stat()
    assert cli.main(["--config", str(config), "update", "status"]) == 0
    captured = capsys.readouterr()
    assert not captured.err and "private-" not in captured.out
    status = json.loads(captured.out)
    assert status["phase"] == phase and status["description"]
    assert "still running" in status["notice"]
    if phase == "complete":
        assert status["result"] == "rolled-back"
        assert "finalization" in status["description"]
    assert journal.read_bytes() == raw and journal.stat().st_mtime_ns == before.st_mtime_ns
    assert set(journal.parent.iterdir()) == {config, journal}


def test_status_without_journal_is_not_success(journal, capsys):
    try:
        journal.with_name("current").symlink_to("releases/0.6.0", target_is_directory=True)
    except OSError:
        pytest.skip("directory links unavailable")
    assert cli.main(["update", "status"]) == 0
    status = json.loads(capsys.readouterr().out)
    assert status["phase"] is None and "result" not in status
    assert "No update journal" in status["description"]
    assert not journal.exists()


@pytest.mark.parametrize("raw", [b"private-value", b'{"format":1,"phase":["private-value"]}', b"x" * 32769])
def test_unreadable_status_is_not_idle(journal, capsys, raw):
    journal.write_bytes(raw)
    assert cli.main(["update", "status"]) == 2
    captured = capsys.readouterr()
    assert not captured.out and "Cannot read" in captured.err
    assert str(journal.parent) not in captured.err and "private-value" not in captured.err
    assert journal.read_bytes() == raw


def test_status_outside_native_installation(monkeypatch, capsys):
    monkeypatch.setattr(update_transaction, "installation_prefix", lambda: None)
    assert cli.main(["update", "status"]) == 2
    assert "native updater" in capsys.readouterr().err
