"""Regression checks for scheduled fuzzing and informational coverage."""

from __future__ import annotations

import re
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
WORKFLOWS = ROOT / ".github" / "workflows"


def _workflow(name: str) -> dict:
    return yaml.load(
        (WORKFLOWS / name).read_text(encoding="utf-8"),
        Loader=yaml.BaseLoader,
    )


def test_fuzz_workflow_is_scheduled_and_remains_manually_dispatchable():
    workflow = _workflow("fuzz-nightly.yml")
    assert workflow["on"]["schedule"] == [{"cron": "17 3 * * *"}]
    assert "workflow_dispatch" in workflow["on"]

    c_fuzz = workflow["jobs"]["c-fuzz"]
    failure_check = next(
        step
        for step in c_fuzz["steps"]
        if step["name"] == "Verify pipeline failure propagation"
    )
    assert "set -euo pipefail" in failure_check["run"]
    assert "exit 23" in failure_check["run"]

    for job in (workflow["jobs"]["go-fuzz-long"], c_fuzz):
        for step in job["steps"]:
            if step.get("shell") == "bash":
                assert "set -euo pipefail" in step["run"]


def test_coverage_is_explicitly_informational_and_runs_on_pr_and_master():
    workflow = _workflow("coverage.yml")
    assert set(workflow["on"]) == {"pull_request", "push", "workflow_dispatch"}
    run_step = next(
        step
        for step in workflow["jobs"]["coverage"]["steps"]
        if step["name"] == "Run pytest with coverage (informational)"
    )
    assert "--cov-fail-under" not in run_step["run"]

    codecov = next(
        step
        for step in workflow["jobs"]["coverage"]["steps"]
        if step["name"] == "Upload coverage to Codecov"
    )
    assert codecov["with"]["fail_ci_if_error"] == "false"

    artifact = next(
        step
        for step in workflow["jobs"]["coverage"]["steps"]
        if step["name"] == "Preserve coverage report"
    )
    assert re.fullmatch(r"actions/upload-artifact@v[1-9][0-9]*", artifact["uses"])
