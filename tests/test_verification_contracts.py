"""Offline tests for immutable conditional-verification contracts."""

import pytest

from engine.verification_contracts import (
    EvidenceObservation,
    ObservationContext,
    VerificationExecution,
    VerificationResult,
)


def context(worker="worker-a", source="resolver-a", vantage="region-a"):
    return ObservationContext(
        observed_at="2026-12-09T16:00:00Z",
        worker_id=worker,
        source_id=source,
        vantage_id=vantage,
        method="dns-a-aaaa",
        address_family="dns",
        scope_fingerprint="scope-sha256",
    )


def test_observations_keep_worker_and_source_provenance():
    first = EvidenceObservation("obs-1", "task-1", context(), "digest-a")
    second = EvidenceObservation(
        "obs-2", "task-1", context("worker-b", "resolver-b", "region-b"), "digest-b"
    )
    assert first != second
    assert first.context.worker_id != second.context.worker_id
    assert first.context.source_id != second.context.source_id


def test_verification_execution_is_a_distinct_fenced_child():
    execution = VerificationExecution(
        execution_id="verify-1",
        parent_task_id="task-1",
        attempt_id="attempt-2",
        worker_id="worker-c",
        lease_id="lease-2",
        fencing_generation=2,
        scope_fingerprint="scope-sha256",
        trigger="material_conflict",
        source_observation_ids=("obs-1", "obs-2"),
    )
    assert execution.parent_task_id == "task-1"
    assert execution.fencing_generation == 2
    assert execution.source_observation_ids == ("obs-1", "obs-2")


def test_verification_rejects_duplicate_source_observations():
    with pytest.raises(ValueError, match="unique"):
        VerificationExecution(
            execution_id="verify-1",
            parent_task_id="task-1",
            attempt_id="attempt-2",
            worker_id="worker-c",
            lease_id="lease-2",
            fencing_generation=2,
            scope_fingerprint="scope-sha256",
            trigger="material_conflict",
            source_observation_ids=("obs-1", "obs-1"),
        )


def test_verification_cannot_silently_change_authorization_scope():
    original = "scope-original"
    execution = VerificationExecution(
        execution_id="verify-1",
        parent_task_id="task-1",
        attempt_id="attempt-2",
        worker_id="worker-c",
        lease_id="lease-2",
        fencing_generation=2,
        scope_fingerprint=original,
        trigger="low_confidence",
        source_observation_ids=("obs-1",),
    )
    assert execution.scope_fingerprint == original


def test_unresolved_result_does_not_claim_confirmation():
    result = VerificationResult(
        execution_id="verify-1",
        source_observation_ids=("obs-1", "obs-2"),
        verification_observation_id=None,
        status="unresolved",
        rationale_code="insufficient_independent_evidence",
    )
    assert result.status == "unresolved"


def test_resolved_result_requires_new_verification_observation():
    with pytest.raises(ValueError, match="require a verification observation"):
        VerificationResult(
            execution_id="verify-1",
            source_observation_ids=("obs-1", "obs-2"),
            verification_observation_id=None,
            status="confirmed",
            rationale_code="independent_probe_matches",
        )


def test_context_requires_timezone_aware_timestamp():
    with pytest.raises(ValueError, match="timezone offset"):
        ObservationContext(
            observed_at="2026-12-09T16:00:00",
            worker_id="worker-a",
            source_id="resolver-a",
            vantage_id="region-a",
            method="dns",
            address_family="dns",
            scope_fingerprint="scope",
        )
