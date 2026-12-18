"""Offline tests for the independent conditional-verification queue."""

from __future__ import annotations

import hashlib

import pytest

from core.scope import ScopeEnforcer
from engine.graph.model import TypedAssetGraph
from engine.monitoring import build_snapshot
from engine.monitoring_runs import MonitoringRunQueue, _timestamp
from engine.monitoring_store import MonitoringStore
from engine.verification_queue import VerificationQueue


def _scope():
    return ScopeEnforcer(
        allowed_cidrs=["10.0.0.0/8"],
        allowed_domains=["example.test"],
        ports=[443],
    )


def _parent(tmp_path):
    store = MonitoringStore(tmp_path)
    scope = _scope()
    graph = TypedAssetGraph()
    graph.add_asset("host", "app.example.test")
    snapshot = build_snapshot(
        monitoring_id="verify-lab",
        sequence=1,
        observed_at="2026-01-01T00:00:00Z",
        target="app.example.test",
        graph=graph,
        scope=scope,
    )
    store.create_baseline(snapshot, scope=scope)
    parent_queue = MonitoringRunQueue(store)
    parent = parent_queue.enqueue(
        "verify-lab",
        "parent-once",
        {"target": "app.example.test"},
        now_epoch=1767225600,
    )
    lease = store.acquire_lease(
        "verify-lab", "parent-worker", now_epoch=1767225601, lease_seconds=60
    )
    claimed = parent_queue.claim_next(
        "verify-lab", "parent-worker", lease["lease_token"], now_epoch=1767225602
    )
    assert claimed is not None
    with store._session() as connection:
        fingerprint = connection.execute(
            "SELECT scope_fingerprint FROM monitoring_state WHERE monitoring_id = ?",
            ("verify-lab",),
        ).fetchone()["scope_fingerprint"]
    return store, parent_queue, parent, lease, fingerprint


def _enqueue(
    queue,
    parent,
    lease,
    fingerprint,
    *,
    key="verify:1",
    now=1767225603,
    request=None,
):
    return queue.enqueue(
        parent_run_id=parent["run_id"],
        monitoring_id="verify-lab",
        idempotency_key=key,
        scope_fingerprint=fingerprint,
        request=request
        or {
            "source_observation_ids": ["obs-a", "obs-b"],
            "trigger": "material_conflict",
        },
        parent_owner_id="parent-worker",
        parent_lease_token=lease["lease_token"],
        now_epoch=now,
    )


def test_verification_enqueue_is_idempotent_and_capacity_bounded(tmp_path):
    store, _, parent, lease, fingerprint = _parent(tmp_path)
    queue = VerificationQueue(store, max_pending_per_monitoring=1)
    first = _enqueue(queue, parent, lease, fingerprint)
    replay = _enqueue(queue, parent, lease, fingerprint, now=1767225604)
    assert replay["task_id"] == first["task_id"]
    with pytest.raises(OverflowError, match="at capacity"):
        # Use a timestamp at or after the replay call: every successful
        # enqueue advances the lease watermark (last_now), and reusing the
        # earlier default would trip the monotonic-clock guard instead.
        _enqueue(queue, parent, lease, fingerprint, key="verify:2", now=1767225605)


def test_verification_enqueue_rejects_inline_credentials_before_persistence(tmp_path):
    store, _, parent, lease, fingerprint = _parent(tmp_path)
    queue = VerificationQueue(store)

    with pytest.raises(ValueError, match="inline credential material"):
        _enqueue(
            queue,
            parent,
            lease,
            fingerprint,
            request={"headers": {"Authorization": "Bearer top-secret-value"}},
        )

    with store._session() as connection:
        count = connection.execute(
            "SELECT COUNT(*) FROM verification_tasks"
        ).fetchone()[0]
    assert count == 0


def test_verification_enqueue_rejects_credentials_in_idempotency_key(tmp_path):
    store, _, parent, lease, fingerprint = _parent(tmp_path)
    queue = VerificationQueue(store)

    with pytest.raises(ValueError, match="inline credential material"):
        _enqueue(
            queue,
            parent,
            lease,
            fingerprint,
            key="Authorization: Bearer top-secret-value",
        )

    with store._session() as connection:
        count = connection.execute(
            "SELECT COUNT(*) FROM verification_tasks"
        ).fetchone()[0]
    assert count == 0


def test_global_pending_capacity_applies_across_queue_instances(tmp_path):
    store, _, parent, lease, fingerprint = _parent(tmp_path)
    queue = VerificationQueue(
        store, max_pending_per_monitoring=10, max_pending_global=1
    )
    first = _enqueue(queue, parent, lease, fingerprint, key="verify:global:1")
    assert first["state"] == "queued"
    second_queue = VerificationQueue(
        store, max_pending_per_monitoring=10, max_pending_global=1
    )
    replay = _enqueue(
        second_queue,
        parent,
        lease,
        fingerprint,
        key="verify:global:1",
        now=1767225604,
    )
    assert replay["task_id"] == first["task_id"]
    with pytest.raises(OverflowError, match="global verification queue"):
        _enqueue(
            second_queue,
            parent,
            lease,
            fingerprint,
            key="verify:global:2",
            now=1767225605,
        )


def test_per_monitoring_capacity_retires_inactive_parent_tasks_first(tmp_path):
    store, parent_queue, parent, lease, fingerprint = _parent(tmp_path)
    queue = VerificationQueue(store, max_pending_per_monitoring=1)
    stale = _enqueue(queue, parent, lease, fingerprint, key="verify:stale")

    parent_queue.finish(
        parent["run_id"],
        "verify-lab",
        "parent-worker",
        lease["lease_token"],
        "cancelled",
        "none",
        {"reason": "test_parent_terminated"},
        now_epoch=1767225604,
    )
    next_parent = parent_queue.enqueue(
        "verify-lab",
        "parent-after-termination",
        {"target": "app.example.test"},
        now_epoch=1767225605,
    )
    assert (
        parent_queue.claim_next(
            "verify-lab",
            "parent-worker",
            lease["lease_token"],
            now_epoch=1767225606,
        )
        is not None
    )

    accepted = _enqueue(
        queue,
        next_parent,
        lease,
        fingerprint,
        key="verify:after-stale",
        now=1767225607,
    )

    assert accepted["state"] == "queued"
    assert queue.get_task(stale["task_id"])["state"] == "cancelled"


def test_global_capacity_retires_orphan_tasks_from_other_monitorings(tmp_path):
    store, parent_queue, parent, lease, fingerprint = _parent(tmp_path)
    scope = _scope()
    graph = TypedAssetGraph()
    graph.add_asset("host", "other.example.test")
    snapshot = build_snapshot(
        monitoring_id="other-lab",
        sequence=1,
        observed_at="2026-01-01T00:00:00Z",
        target="other.example.test",
        graph=graph,
        scope=scope,
    )
    store.create_baseline(snapshot, scope=scope)
    other_parent = parent_queue.enqueue(
        "other-lab",
        "other-parent",
        {"target": "other.example.test"},
        now_epoch=1767225600,
    )
    other_lease = store.acquire_lease(
        "other-lab", "other-worker", now_epoch=1767225601, lease_seconds=60
    )
    assert (
        parent_queue.claim_next(
            "other-lab",
            "other-worker",
            other_lease["lease_token"],
            now_epoch=1767225602,
        )
        is not None
    )
    with store._session() as connection:
        other_fingerprint = connection.execute(
            "SELECT scope_fingerprint FROM monitoring_state WHERE monitoring_id = ?",
            ("other-lab",),
        ).fetchone()["scope_fingerprint"]

    queue = VerificationQueue(store, max_pending_global=1)
    orphan = queue.enqueue(
        parent_run_id=other_parent["run_id"],
        monitoring_id="other-lab",
        idempotency_key="verify:orphan",
        scope_fingerprint=other_fingerprint,
        request={"trigger": "material_conflict"},
        parent_owner_id="other-worker",
        parent_lease_token=other_lease["lease_token"],
        now_epoch=1767225603,
    )
    parent_queue.finish(
        other_parent["run_id"],
        "other-lab",
        "other-worker",
        other_lease["lease_token"],
        "cancelled",
        "none",
        {"reason": "test_parent_terminated"},
        now_epoch=1767225604,
    )

    accepted = _enqueue(
        queue,
        parent,
        lease,
        fingerprint,
        key="verify:live-after-orphan",
        now=1767225605,
    )

    assert accepted["state"] == "queued"
    assert queue.get_task(orphan["task_id"])["state"] == "cancelled"


def test_global_active_worker_cap_and_single_lease_per_worker(tmp_path):
    store, _, parent, lease, fingerprint = _parent(tmp_path)
    queue = VerificationQueue(store)
    for index in range(5):
        _enqueue(
            queue,
            parent,
            lease,
            fingerprint,
            key=f"verify:worker-cap:{index}",
        )

    claims = [
        queue.claim_next(
            "verify-lab", f"verifier-{index}", now_epoch=1767225604 + index
        )
        for index in range(4)
    ]
    assert all(claim is not None for claim in claims)
    assert queue.claim_next("verify-lab", "verifier-e", now_epoch=1767225608) is None
    assert queue.claim_next("verify-lab", "verifier-a", now_epoch=1767225608) is None

    reclaimed = queue.claim_next("verify-lab", "verifier-e", now_epoch=1767225638)
    assert reclaimed is not None
    assert reclaimed["state"] == "running"


def test_terminal_observation_retention_is_dry_run_by_default(tmp_path):
    store, parent_queue, parent, lease, fingerprint = _parent(tmp_path)
    queue = VerificationQueue(store)
    tasks = [
        _enqueue(queue, parent, lease, fingerprint, key="verify:retention:1"),
        _enqueue(
            queue,
            parent,
            lease,
            fingerprint,
            key="verify:retention:2",
            now=1767225604,
        ),
    ]
    for index, task in enumerate(tasks):
        worker_id = f"verifier-{index}"
        claimed = queue.claim_next(
            "verify-lab", worker_id, now_epoch=1767225605 + index
        )
        assert claimed is not None
        completed = queue.complete(
            task["task_id"],
            worker_id,
            claimed["lease_token"],
            claimed["fencing_generation"],
            {"status": "unresolved"},
            now_epoch=1767225606 + index,
        )
        assert completed["state"] == "completed"
    parent_queue.finish(
        parent["run_id"],
        "verify-lab",
        "parent-worker",
        lease["lease_token"],
        "cancelled",
        "none",
        {"reason": "retention_test"},
        now_epoch=1767225608,
    )

    observation_ids = ["retention-observation-a", "retention-observation-b"]
    payload = "{}"
    digest = hashlib.sha256(payload.encode("utf-8")).hexdigest()
    with store._session() as connection:
        for index, (task, observation_id) in enumerate(zip(tasks, observation_ids)):
            connection.execute(
                """
                INSERT INTO verification_observations (
                    observation_id, task_id, parent_run_id, monitoring_id,
                    attempt_id, execution_id, evidence_digest, observation_json,
                    created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    observation_id,
                    task["task_id"],
                    parent["run_id"],
                    "verify-lab",
                    f"{task['task_id']}:1",
                    f"retention-execution-{index}",
                    digest,
                    payload,
                    _timestamp(1767225606 + index),
                ),
            )
        connection.commit()

    dry_run = queue.prune_terminal_observations(before_epoch=1767225610)
    assert dry_run == {
        "dry_run": True,
        "eligible_observations": 2,
        "deleted_observations": 0,
        "batch_size": 1000,
        "cutoff": _timestamp(1767225610),
    }
    assert all(queue.get_observation(item) is not None for item in observation_ids)

    applied = queue.prune_terminal_observations(
        before_epoch=1767225610, dry_run=False, batch_size=1
    )
    assert applied["eligible_observations"] == 2
    assert applied["deleted_observations"] == 1
    assert applied["batch_size"] == 1
    assert sum(queue.get_observation(item) is None for item in observation_ids) == 1

    remaining = queue.prune_terminal_observations(
        before_epoch=1767225610, dry_run=False, batch_size=1
    )
    assert remaining["eligible_observations"] == 1
    assert remaining["deleted_observations"] == 1
    assert all(queue.get_observation(item) is None for item in observation_ids)

    with pytest.raises(ValueError, match="batch_size"):
        queue.prune_terminal_observations(
            before_epoch=1767225610, dry_run=False, batch_size=0
        )


def test_verification_enqueue_requires_parent_lease_and_exact_scope(tmp_path):
    store, _, parent, lease, fingerprint = _parent(tmp_path)
    queue = VerificationQueue(store)
    with pytest.raises(ValueError, match="scope does not match"):
        _enqueue(queue, parent, lease, "different-scope")
    with pytest.raises(ValueError, match="lease ownership changed"):
        queue.enqueue(
            parent_run_id=parent["run_id"],
            monitoring_id="verify-lab",
            idempotency_key="unauthorized",
            scope_fingerprint=fingerprint,
            request={},
            parent_owner_id="other-worker",
            parent_lease_token=lease["lease_token"],
            now_epoch=1767225603,
        )


def test_two_child_tasks_receive_independent_leases(tmp_path):
    store, _, parent, lease, fingerprint = _parent(tmp_path)
    queue = VerificationQueue(store)
    first = _enqueue(queue, parent, lease, fingerprint, key="verify:1")
    second = _enqueue(queue, parent, lease, fingerprint, key="verify:2")
    claim_a = queue.claim_next("verify-lab", "verifier-a", now_epoch=1767225604)
    claim_b = queue.claim_next("verify-lab", "verifier-b", now_epoch=1767225605)
    assert claim_a is not None and claim_b is not None
    assert {claim_a["task_id"], claim_b["task_id"]} == {
        first["task_id"],
        second["task_id"],
    }
    assert claim_a["lease_token"] != claim_b["lease_token"]
    assert claim_a["fencing_generation"] == claim_b["fencing_generation"] == 1
    assert (
        queue.assert_active(
            claim_a["task_id"],
            "verifier-a",
            claim_a["lease_token"],
            claim_a["fencing_generation"],
            now_epoch=1767225606,
        )
        == 1767225634
    )


def test_active_child_budget_is_capped_by_parent_lease(tmp_path):
    store, _, parent, lease, fingerprint = _parent(tmp_path)
    queue = VerificationQueue(store)
    task = _enqueue(queue, parent, lease, fingerprint)
    claimed = queue.claim_next(
        "verify-lab", "verifier-a", now_epoch=1767225604, lease_seconds=300
    )
    assert claimed is not None
    assert claimed["task_id"] == task["task_id"]
    # Parent lease expires at 1767225661, before the child lease at 1767225904.
    assert (
        queue.assert_active(
            claimed["task_id"],
            "verifier-a",
            claimed["lease_token"],
            claimed["fencing_generation"],
            now_epoch=1767225605,
        )
        == 1767225661
    )


def test_expired_child_lease_is_refenced_and_stale_worker_is_rejected(tmp_path):
    store, _, parent, lease, fingerprint = _parent(tmp_path)
    queue = VerificationQueue(store)
    task = _enqueue(queue, parent, lease, fingerprint)
    old = queue.claim_next(
        "verify-lab", "verifier-a", now_epoch=1767225604, lease_seconds=2
    )
    assert old is not None
    fresh = queue.claim_next(
        "verify-lab", "verifier-b", now_epoch=1767225607, lease_seconds=10
    )
    assert fresh is not None
    assert fresh["task_id"] == task["task_id"]
    assert fresh["fencing_generation"] == old["fencing_generation"] + 1
    with pytest.raises(ValueError, match="lease or fencing generation changed"):
        queue.complete(
            old["task_id"],
            "verifier-a",
            old["lease_token"],
            old["fencing_generation"],
            {"status": "confirmed"},
            now_epoch=1767225608,
        )


def test_child_completion_does_not_finalize_parent_monitoring_run(tmp_path):
    store, parent_queue, parent, lease, fingerprint = _parent(tmp_path)
    queue = VerificationQueue(store)
    task = _enqueue(queue, parent, lease, fingerprint)
    claimed = queue.claim_next("verify-lab", "verifier-a", now_epoch=1767225604)
    assert claimed is not None
    completed = queue.complete(
        task["task_id"],
        "verifier-a",
        claimed["lease_token"],
        claimed["fencing_generation"],
        {"status": "unresolved"},
        now_epoch=1767225605,
    )
    assert completed["state"] == "completed"
    assert completed["result"] == {"status": "unresolved"}
    assert parent_queue.get_run(parent["run_id"])["state"] == "running"
    assert store.get_checkpoint("verify-lab")["last_sequence"] == 1


def test_claim_limits_lease_duration_and_attempts(tmp_path):
    store, _, parent, lease, fingerprint = _parent(tmp_path)
    queue = VerificationQueue(store)
    _enqueue(queue, parent, lease, fingerprint)
    with pytest.raises(ValueError, match="between 1 and 300"):
        queue.claim_next(
            "verify-lab", "verifier-a", now_epoch=1767225604, lease_seconds=301
        )


def test_child_claim_is_cancelled_when_parent_run_is_terminal(tmp_path):
    store, parent_queue, parent, lease, fingerprint = _parent(tmp_path)
    queue = VerificationQueue(store)
    task = _enqueue(queue, parent, lease, fingerprint)
    parent_queue.finish(
        parent["run_id"],
        "verify-lab",
        "parent-worker",
        lease["lease_token"],
        "cancelled",
        "none",
        {"reason": "parent_cancelled"},
        now_epoch=1767225604,
    )

    assert queue.claim_next("verify-lab", "verifier-a", now_epoch=1767225605) is None
    assert queue.get_task(task["task_id"])["state"] == "cancelled"


def test_child_claim_is_blocked_after_parent_lease_expiry(tmp_path):
    store, _, parent, lease, fingerprint = _parent(tmp_path)
    queue = VerificationQueue(store)
    task = _enqueue(queue, parent, lease, fingerprint)

    assert queue.claim_next("verify-lab", "verifier-a", now_epoch=1767225662) is None
    assert queue.get_task(task["task_id"])["state"] == "cancelled"


def test_child_completion_is_rejected_after_parent_termination(tmp_path):
    store, parent_queue, parent, lease, fingerprint = _parent(tmp_path)
    queue = VerificationQueue(store)
    task = _enqueue(queue, parent, lease, fingerprint)
    claimed = queue.claim_next("verify-lab", "verifier-a", now_epoch=1767225604)
    assert claimed is not None

    parent_queue.finish(
        parent["run_id"],
        "verify-lab",
        "parent-worker",
        lease["lease_token"],
        "cancelled",
        "none",
        {"reason": "parent_cancelled"},
        now_epoch=1767225605,
    )

    with pytest.raises(ValueError, match="parent monitoring run is no longer active"):
        queue.assert_active(
            task["task_id"],
            "verifier-a",
            claimed["lease_token"],
            claimed["fencing_generation"],
            now_epoch=1767225606,
        )
    with pytest.raises(ValueError, match="parent monitoring run is no longer active"):
        queue.complete(
            task["task_id"],
            "verifier-a",
            claimed["lease_token"],
            claimed["fencing_generation"],
            {"status": "confirmed"},
            now_epoch=1767225606,
        )
    assert queue.get_task(task["task_id"])["state"] == "running"
