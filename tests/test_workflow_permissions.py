"""Regression checks for least-privilege GitHub Actions permissions."""

from __future__ import annotations

from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
WORKFLOWS = ROOT / ".github" / "workflows"


def _workflow(name: str) -> dict:
    return yaml.load(
        (WORKFLOWS / name).read_text(encoding="utf-8"),
        Loader=yaml.BaseLoader,
    )


def test_docker_publish_permission_is_isolated_to_tag_job():
    workflow = _workflow("docker.yml")
    assert workflow["permissions"] == {"contents": "read"}
    assert workflow["jobs"]["build"]["permissions"] == {"contents": "read"}
    publish = workflow["jobs"]["publish"]
    assert publish["permissions"] == {
        "contents": "read",
        "packages": "write",
    }
    assert "refs/tags/v" in publish["if"]


def test_release_write_permissions_are_not_granted_to_build_matrix():
    workflow = _workflow("release.yml")
    assert workflow["permissions"] == {"contents": "read"}
    assert workflow["jobs"]["build-artifacts"]["permissions"] == {"contents": "read"}
    assert workflow["jobs"]["release"]["permissions"] == {
        "actions": "read",
        "contents": "write",
        "id-token": "write",
        "attestations": "write",
    }


def test_security_workflow_runs_on_pr_and_master_without_broad_write_access():
    workflow = _workflow("security.yml")
    assert set(workflow["on"]) == {"pull_request", "push", "workflow_dispatch"}
    assert workflow["permissions"] == {"contents": "read"}

    codeql = workflow["jobs"]["codeql"]["permissions"]
    trivy = workflow["jobs"]["trivy-scan"]["permissions"]
    dependency_review = workflow["jobs"]["dependency-review"]
    scorecards = workflow["jobs"]["scorecards"]

    assert codeql["security-events"] == "write"
    assert "id-token" not in codeql
    assert trivy["security-events"] == "write"
    assert "id-token" not in trivy
    trivy_steps = workflow["jobs"]["trivy-scan"]["steps"]
    setup_python = next(
        step
        for step in trivy_steps
        if step["name"] == "Set up Python dependency inventory"
    )
    install_deps = next(
        step
        for step in trivy_steps
        if step["name"]
        == "Install declared Python dependencies for filesystem scanning"
    )
    pip_audit = next(
        step for step in trivy_steps if step["name"] == "Audit Python dependency tree"
    )
    trivy_step = next(
        step
        for step in trivy_steps
        if step["name"] == "Run Trivy vulnerability scanner (fs)"
    )
    upload_sarif = next(
        step
        for step in trivy_steps
        if step["name"] == "Upload Trivy SARIF to GitHub Security"
    )
    assert setup_python["uses"] == "actions/setup-python@v7"
    assert "python -m pip install -r requirements-dev.txt" in install_deps["run"]
    assert 'python -m pip install -e ".[distributed]"' in install_deps["run"]
    assert "pip-audit" in pip_audit["run"]
    assert "requirements-dev.txt" not in pip_audit["run"]
    assert trivy_step["id"] == "trivy-scan"
    assert trivy_step["with"]["exit-code"] == "1"
    assert trivy_step["with"]["severity"] == "CRITICAL,HIGH,MEDIUM"
    assert trivy_step["with"]["ignore-unfixed"] == "true"
    assert "steps.trivy-scan.outcome == 'success'" in upload_sarif["if"]
    assert "steps.trivy-scan.outcome == 'failure'" in upload_sarif["if"]
    dependency_review = workflow["jobs"]["dependency-review"]
    assert dependency_review["permissions"]["pull-requests"] == "read"
    assert dependency_review["steps"][-1]["with"]["comment-summary-in-pr"] == "never"
    assert scorecards["permissions"]["id-token"] == "write"
    assert scorecards["if"] == "github.event_name != 'pull_request'"
