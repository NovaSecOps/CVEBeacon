"""An update health check must cover existing watch-only installations."""
import json

from cvebeacon import backup, cli, updater as u
from watch_support import write_config


def test_doctor_accepts_watch_only_and_migrates_existing_stores(tmp_path):
    config = write_config(tmp_path, inventory=False)
    assert cli.main(["--config", str(config.config_path), "doctor", "--allow-watch-only"]) == 0
    assert config.watch.database.is_file()


def test_inventory_doctor_reports_space_without_changing_exit_status(tmp_path, monkeypatch, capsys):
    config = write_config(tmp_path)
    config.inventory.path.write_text("asset_id,vendor,product,version\na,Example,Widget,1\n",
                                     encoding="utf-8", newline="\n")
    monkeypatch.setattr(backup, "_volume", lambda path: (1, 0))
    args = ["--config", str(config.config_path), "doctor"]
    assert cli.main(args) == 0
    space = json.loads(capsys.readouterr().out)["space"]
    assert space == backup.space_forecast(config)
    assert "next full backup" in space["warning"]
    assert "two backups at least seven days apart" in space["estimate"]

    def denied(config, *, page):
        assert page
        raise backup.BackupError("cannot read the backup directory")

    monkeypatch.setattr(backup, "list_backups", denied)
    assert cli.main(args + ["--local-state"]) == 0
    assert "unavailable" in json.loads(capsys.readouterr().out)["space"]["estimate"].lower()


def test_windows_check_status_uses_portable_atomic_publication(tmp_path, monkeypatch):
    monkeypatch.setattr(u.platform, "system", lambda: "Windows")
    path = tmp_path / u.STATUS
    u.atomic_json(path, {"available": "0.1.1"})
    assert json.loads(path.read_text()) == {"available": "0.1.1"}
    assert not list(tmp_path.glob(".update-*"))
    assert "Windows" in u.unsupported_reason()


def test_update_health_checks_local_state_without_notification_environment(tmp_path, monkeypatch):
    config = write_config(tmp_path, inventory=True)
    (tmp_path / "missing-inventory.csv").write_text("asset_id,vendor,product,version\na,Example,Widget,1\n")
    config.config_path.write_text(config.config_path.read_text() + '\n[notifications.teams]\nenabled=true\nwebhook_env="CVEBEACON_TEST_UPDATE_HOOK"\n')
    monkeypatch.delenv("CVEBEACON_TEST_UPDATE_HOOK", raising=False)
    assert cli.main(["--config", str(config.config_path), "doctor"]) == 2
    assert cli.main(["--config", str(config.config_path), "doctor", "--local-state"]) == 0
