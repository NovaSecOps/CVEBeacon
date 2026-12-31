from __future__ import annotations

import os
from pathlib import Path
import subprocess
import sys
import tomllib

import cvebeacon
from cvebeacon import cli
from cvebeacon.models import Applicability, Asset, QueryResult
import pytest


def test_manual_query_does_not_create_monitoring_state(tmp_path, monkeypatch, capsys):
    config = tmp_path / "config.toml"
    config.write_text(
        """[inventory]\npath='inventory.csv'\n[inventory.columns]\nasset_id='asset_id'\nvendor='vendor'\nproduct='product'\nversion='version'\n[state]\ndatabase='state.db'\n[output]\ndirectory='reports'\n""",
        encoding="utf-8",
    )
    def fake_query(app_config, assets):
        return [QueryResult(assets[0], (), (), Applicability.COVERAGE_UNKNOWN, "test")]
    monkeypatch.setattr(cli, "_run_query", fake_query)
    assert cli.main(["--config", str(config), "query", "--vendor", "Any Vendor", "--product", "Any Product", "--version", "v1"]) == 0
    assert not (tmp_path / "state.db").exists()
    assert '"coverage": "coverage_unknown"' in capsys.readouterr().out


def test_inventory_inspect_with_explicit_path_needs_no_configuration(tmp_path, capsys):
    inventory = tmp_path / "inventory.csv"
    inventory.write_text("asset_id,vendor,product,version\na,Any,Thing,1\n", encoding="utf-8")
    missing_config = tmp_path / "does-not-exist.toml"
    assert cli.main(["--config", str(missing_config), "inventory", "inspect", str(inventory)]) == 0
    assert '"format": "csv"' in capsys.readouterr().out


def test_inspect_explains_how_to_use_configured_encoding(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    Path("inventory.csv").write_bytes("asset_id,vendor,product\na,Café,Widget\n".encode("cp1252"))
    assert cli.main(["inventory", "inspect", "inventory.csv"]) == 2
    message = capsys.readouterr().err
    assert "CSV UTF-8" in message and 'encoding = "cp1252"' in message
    assert "inventory inspect without a file name" in message
    Path("cvebeacon.toml").write_bytes(b'[inventory]\npath="inventory.csv"\nencoding="cp1252"\n')
    assert cli.main(["inventory", "inspect"]) == 0
    assert r"Caf\u00e9" in capsys.readouterr().out


def test_missing_headings_distinguish_an_alternate_file_from_the_configured_one(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    Path("inventory.csv").write_bytes(b"asset_id,vendor,product\na,Example,Widget\n")
    Path("other.csv").write_bytes(b"Asset,Maker,Application\nb,Example,Widget\n")
    Path("cvebeacon.toml").write_bytes(b'[inventory]\npath="inventory.csv"\n')
    assert cli.main(["inventory", "validate", "other.csv"]) == 2
    message = capsys.readouterr().err
    assert "configured" in message and "another file" in message
    assert cli.main(["inventory", "inspect", "other.csv"]) == 0
    assert '"Maker"' in capsys.readouterr().out


def test_schedule_interactive_default_is_four_hours(tmp_path, monkeypatch, capsys):
    inventory = tmp_path / "inventory.csv"
    inventory.write_text("asset_id,vendor,product,version\na,Any,Thing,1\n", encoding="utf-8")
    config = tmp_path / "config.toml"
    config.write_text(
        """[inventory]\npath='inventory.csv'\n[inventory.columns]\nasset_id='asset_id'\nvendor='vendor'\nproduct='product'\nversion='version'\n[state]\ndatabase='state.db'\n[output]\ndirectory='reports'\n""",
        encoding="utf-8",
    )
    answers = iter(["", "yes"])
    monkeypatch.setattr("builtins.input", lambda _message: next(answers))
    installed = []
    monkeypatch.setattr(cli, "install", lambda plan: installed.append(plan))
    monkeypatch.setattr("cvebeacon.scheduling.platform.system", lambda: "Windows")
    assert cli.main(["--config", str(config), "schedule", "install"]) == 0
    assert installed[0].every_hours == 4
    assert "Interval: every 4 hours" in capsys.readouterr().out


@pytest.fixture
def local_config(tmp_path):
    config = tmp_path / "config.toml"
    config.write_text("[inventory]\npath='inventory.csv'\n[state]\ndatabase='state.db'\n[output]\ndirectory='reports'\n", encoding="utf-8")
    (tmp_path / "inventory.csv").write_text("asset_id,vendor,product,version\na,Acme,Widget,1\n", encoding="utf-8")
    return config


@pytest.mark.parametrize("target", ["config.toml", "inventory.csv", "state.db"])
def test_export_cannot_overwrite_operational_files(local_config, monkeypatch, target):
    monkeypatch.setattr(cli, "_run_query", lambda config, assets: [])
    path = local_config.parent / target
    if not path.exists(): path.write_bytes(b"preserved")
    original = path.read_bytes()
    assert cli.main(["--config", str(local_config), "export", "--format", "json", "--output", str(path)]) == 2
    assert path.read_bytes() == original


@pytest.mark.parametrize("suffix", ["json", "yaml"])
@pytest.mark.parametrize("command", [["stix"], ["--format", "json"]])
def test_export_protects_the_configured_inventory_manifest(local_config, monkeypatch, suffix, command):
    from cvebeacon.state import StateStore
    from test_web_inventory import snapshot

    root = local_config.parent
    source = snapshot(root / "input", name="assets", partial=command == ["stix"])
    target = source.with_suffix("." + suffix)
    manifest = target.with_name(target.name + ".manifest.json")
    if target != source:
        target.write_bytes(source.read_bytes())
        manifest.write_bytes(source.with_name(source.name + ".manifest.json").read_bytes())
    original = manifest.read_bytes()
    settings = local_config.read_text(encoding="utf-8")
    local_config.write_text(settings.replace("inventory.csv", "input/" + target.name), encoding="utf-8")
    StateStore(root / "state.db").record_scan([QueryResult(Asset("a", "Acme", "Mail", "1"), (), ())])
    monkeypatch.setattr(cli, "_run_query", lambda config, assets: [])
    assert cli.main(["--config", str(local_config), "export", *command, "--output", str(manifest)]) == 2
    assert manifest.read_bytes() == original


def test_live_doctor_failure_exits_nonzero(local_config, monkeypatch):
    monkeypatch.setattr(cli, "_live_source_checks", lambda config: {"nvd": "failed: timeout"})
    assert cli.main(["--config", str(local_config), "doctor", "--live"]) == 2


@pytest.mark.parametrize("args,path", [(["--ecosystem", "PyPI", "--product", "requests", "--version", "2.31.0"], "ecosystem"),
    (["--ecosystem", "PyPI", "--product", "requests"], "ecosystem"),
    (["--purl", "pkg:npm/%40scope/MixedCase@1.2.3"], "purl"),
    (["--purl", "pkg:npm/%40scope/MixedCase"], "purl"),
    (["--cpe", "cpe:2.3:a:acme:widget:1:*:*:*:*:*:*:*"], "cpe"),
    (["--cpe", "cpe:2.3:a:acme:widget:*:*:*:*:*:*:*:*"], "cpe")])
def test_explicit_queries_are_normalized_without_state(local_config, monkeypatch, capsys, args, path):
    def query(config, assets):
        assert assets[0].identity_path == path
        return [QueryResult(assets[0], (), (), Applicability.COVERAGE_UNKNOWN)]
    monkeypatch.setattr(cli, "_run_query", query)
    assert cli.main(["--config", str(local_config), "query", *args]) == 0
    assert not (local_config.parent / "state.db").exists()


@pytest.mark.parametrize("args", [["--purl", "not-a-purl"], ["--purl", "pkg:pypi/requests@1", "--version", "2"],
    ["--vendor", " ", "--product", "a", "--version", "1"]])
def test_invalid_queries_fail_before_network(local_config, args):
    assert cli.main(["--config", str(local_config), "query", *args]) == 2


@pytest.mark.parametrize("identity", [
    ["--vendor", "Acme", "--product", "Widget"],
    ["--ecosystem", "npm", "--product", "widget"],
])
def test_control_only_query_version_never_reaches_the_query(local_config, monkeypatch, identity):
    def forbidden(*args):
        raise AssertionError("a control-only version reached the query")
    monkeypatch.setattr(cli, "_run_query", forbidden)
    assert cli.main(["--config", str(local_config), "query", *identity, "--version", "\t"]) == 2


@pytest.mark.parametrize("identity", [
    ["--vendor", "Acme", "--product", "Widget"],
    ["--ecosystem", "npm", "--product", "widget"],
])
@pytest.mark.parametrize("version,expected", [(None, ""), ("   ", ""), ("\t2.1\n", "2.1")])
def test_query_version_stays_optional_and_is_stripped(local_config, monkeypatch, identity, version, expected):
    seen = []

    def query(config, assets):
        seen.append(assets[0].version)
        return [QueryResult(assets[0], (), (), Applicability.COVERAGE_UNKNOWN)]

    monkeypatch.setattr(cli, "_run_query", query)
    arguments = ["--config", str(local_config), "query", *identity]
    if version is not None:
        arguments.extend(["--version", version])
    assert cli.main(arguments) == 0
    assert seen == [expected]


def test_validate_explains_identity(local_config, capsys):
    assert cli.main(["--config", str(local_config), "inventory", "validate", "--identities"]) == 0
    assert "a: product" in capsys.readouterr().out


def test_timer_control_disable_works_without_runtime_config(monkeypatch, capsys):
    from cvebeacon import scheduling

    monkeypatch.setattr(cli, "load_config", lambda *args, **kwargs: pytest.fail("root must not load runtime config"))
    called = []

    def control(action, **kwargs):
        called.append((action, kwargs))
        return "dashboard schedule control disabled"

    monkeypatch.setattr(scheduling, "timer_control", control)
    assert cli.main(["--config", "missing.toml", "schedule", "timer-control", "disable"]) == 0
    assert called == [("disable", {})]
    output = capsys.readouterr().out
    assert "dashboard schedule control disabled" in output
    assert "--if-due" in output and "any pause" in output and "schedule resume" in output


def test_timer_control_enable_passes_explicit_data_dir_without_loading_config(tmp_path, monkeypatch, capsys):
    from cvebeacon import scheduling

    monkeypatch.setattr(cli, "load_config", lambda *args, **kwargs: pytest.fail("root must not load runtime config"))
    config_path = tmp_path / "config.toml"
    called = []

    def control(action, **kwargs):
        called.append((action, kwargs))
        return "dashboard schedule control enabled"

    monkeypatch.setattr(scheduling, "timer_control", control)
    assert cli.main([
        "--config", str(config_path), "schedule", "timer-control", "enable", "--data-dir", str(tmp_path),
    ]) == 0
    assert called == [("enable", {"config_path": str(config_path), "data_directory": str(tmp_path)})]
    output = capsys.readouterr().out
    assert "saved pause" in output and "schedule resume" in output


@pytest.mark.parametrize("flag", ["--v", "--ve", "--ver"])
def test_verbose_prefixes_remain_unambiguous(flag):
    assert cli._parser().parse_args([flag, "inventory", "validate"]).verbose


def test_cli_package_version_matches_project_version():
    root = Path(__file__).parents[1]
    project = tomllib.loads((root / "pyproject.toml").read_text(encoding="utf-8"))
    assert cvebeacon.__version__ == project["project"]["version"]


def test_version_option_prints_version_without_config_state_or_logging(
    tmp_path, monkeypatch, capsys
):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(
        cli, "load_config", lambda *args, **kwargs: pytest.fail("version loaded configuration")
    )
    monkeypatch.setattr(
        cli.logging, "basicConfig", lambda *args, **kwargs: pytest.fail("version configured logging")
    )
    with pytest.raises(SystemExit) as exc:
        cli.main(["--version"])
    assert exc.value.code == 0
    captured = capsys.readouterr()
    assert captured.out == f"cvebeacon {cvebeacon.__version__}\n"
    assert captured.err == ""
    assert list(tmp_path.iterdir()) == []


def test_version_option_real_entry_point_without_config(tmp_path, monkeypatch):
    # Keep the same import paths when the child starts in an empty directory.
    if paths := os.environ.get("PYTHONPATH"):
        monkeypatch.setenv("PYTHONPATH", os.pathsep.join(os.path.abspath(p) for p in paths.split(os.pathsep)))
    result = subprocess.run(
        [sys.executable, "-m", "cvebeacon", "--version"],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert result.returncode == 0
    assert result.stdout == f"cvebeacon {cvebeacon.__version__}\n"
    assert result.stderr == ""
    assert list(tmp_path.iterdir()) == []


@pytest.mark.parametrize(
    "arguments,command,version",
    [
        (["query", "--version", "1.2.3"], "query", "1.2.3"),
        (["update", "apply", "--version", "1.2.3"], "update", "1.2.3"),
    ],
)
def test_subcommand_version_options_remain_value_arguments(arguments, command, version):
    args = cli._parser().parse_args(arguments)
    assert args.command == command
    assert args.version == version


@pytest.mark.parametrize("old", ["cvebeacon-extensions", "cvebeacon-automation"])
def test_doctor_refuses_a_companion_left_behind_by_an_upgrade(local_config, monkeypatch, capsys, old):
    from importlib import metadata

    def requires(name):
        if name == old:
            return ["cvebeacon>=0.1.0,<0.2"]
        raise metadata.PackageNotFoundError(name)

    monkeypatch.setattr(metadata, "requires", requires)
    assert cli.main(["--config", str(local_config), "doctor", "--local-state"]) == 2
    message = capsys.readouterr().err
    assert old in message and "upgrade" in message and "together" in message
    assert not (local_config.parent / "state.db").exists()
