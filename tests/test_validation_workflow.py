"""Checks for the validation workflow wiring."""

from __future__ import annotations

from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = ROOT / ".github" / "workflows" / "validation.yml"
LANE = "matrix.os == 'ubuntu-24.04' && matrix.python == '3.12'"
SMOKE_COMMANDS = [
    "python tools/dashboard_config_smoke.py",
    "python tools/dashboard_config_ux_smoke.py",
    "python tools/dashboard_web_smoke.py",
]


@pytest.fixture(scope="module")
def jobs():
    return yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))["jobs"]


def step_with(steps, *, name):
    for step in steps:
        if step.get("name") == name:
            return step
    raise AssertionError(f"step not found: {name}")


def test_dashboard_browser_and_smoke_checks_run_on_one_ubuntu_lane(jobs):
    steps = jobs["tests"]["steps"]
    install = step_with(steps, name="Install extensions package for dashboard checks")
    verify = step_with(steps, name="Verify extensions import for dashboard checks")
    browser = step_with(steps, name="Dashboard browser layout tests")
    smoke = step_with(steps, name="Dashboard smoke checks")

    assert install["if"] == LANE
    assert verify["if"] == LANE
    assert browser["if"] == LANE
    assert smoke["if"] == LANE
    assert steps.index(install) < steps.index(verify) < steps.index(browser) < steps.index(smoke)

    install_lines = [line.strip() for line in install["run"].splitlines() if line.strip()]
    assert install_lines == [
        "python -m pip install ./extensions",
        "python -m pip check",
    ]
    assert verify["run"].strip() == 'python -c "import cvebeacon_extensions"'

    assert browser["env"]["CVEBEACON_REQUIRE_BROWSER"] == "1"
    assert "python tools/test_offline.py -q tests/test_web_assets_browser.py" in browser["run"]

    commands = [line.strip() for line in smoke["run"].splitlines() if line.strip()]
    assert commands == SMOKE_COMMANDS


def test_dashboard_checks_are_not_added_to_other_jobs_or_repeated_matrix_lanes():
    workflow = yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))
    checked_paths = (
        "tests/test_web_assets_browser.py",
        "import cvebeacon_extensions",
        *SMOKE_COMMANDS,
    )
    for job_name, job in workflow["jobs"].items():
        for step in job["steps"]:
            run = step.get("run", "")
            if any(path in run for path in checked_paths):
                assert job_name == "tests"
                assert step.get("if") == LANE
