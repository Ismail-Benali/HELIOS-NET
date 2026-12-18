"""Durable monitoring run-queue tests; all execution remains offline."""

from __future__ import annotations

import pytest

from core.scope import ScopeEnforcer
from engine.graph.model import Evidence, TypedAssetGraph
from engine.monitoring import build_snapshot, compare_snapshots
from engine.monitoring_runs import MonitoringRunQueue
from engine.monitoring_store import MonitoringStore


def _scope() -> ScopeEnforcer:
    return ScopeEnforcer(
        allowed_cidrs=["10.0.0.0/8"],
        allowed_domains=["example.test"],
        ports=[443],
    )


def _baseline(store: MonitoringStore) -> None:
    graph = TypedAssetGraph()
    host_id = graph.add_asset("host", "app.example.test")
    service_id = graph.add_asset(
        "service",
        "tcp/443/https",
        evidence=Evidence(
            source="fixture",
            observed_at="2026-01-01T00:00:00Z",
            reference="fixture:service",
            attributes={"open": True},
        ),
    )
    graph.add_relationship(host_id, service_id, "hosts_service")
    snapshot = build_snapshot(
        monitoring_id="lab-monitor-01",
        sequence=1,
        observed_at="2026-01-01T00:00:00Z",
        target="app.example.test",
        graph=graph,
        scope=_scope(),
    )
    store.create_baseline(snapshot, scope=_scope())


def _lease(store: MonitoringStore, owner: str, now: int, seconds: int = 30):
    return store.acquire_lease(
        "lab-monitor-01", owner, now_epoch=now, lease_seconds=seconds
    )


def test_enqueue_is_idempotent_and_rejects_conflicting_reuse(tmp_path):
    store = MonitoringStore(tmp_path)
    _baseline(store)
    queue = MonitoringRunQueue(store)
    first = queue.enqueue(
        "lab-monitor-01",
        "scheduled:2026-01-01T00:00Z",
        {"target": "app.example.test", "mode": "inventory"},
        now_epoch=1767225600,
    )
    replay = queue.enqueue(
        "lab-monitor-01",
        "scheduled:2026-01-01T00:00Z",
        {"mode": "inventory", "target": "app.example.test"},
        now_epoch=1767225601,
    )
    assert replay["run_id"] == first["run_id"]
    assert replay["state"] == "queued"
    with pytest.raises(ValueError, match="different run content"):
        queue.enqueue(
            "lab-monitor-01",
            "scheduled:2026-01-01T00:00Z",
            {"target": "other.example.test"},
            now_epoch=1767225602,
        )


@pytest.mark.parametrize(
    "payload",
    [
        {"headers": {"Authorization": "Bearer top-secret-value"}},
        {"target": "https://operator:secret@app.example.test"},
        {"seeds": ["https://app.example.test/?access_token=top-secret"]},
        {"nested": {"X-API-Key": "top-secret"}},
        {"note": "Authorization: Bearer abcdefghijklmnopqrstuvwxyz"},
    ],
)
def test_enqueue_rejects_inline_credentials_before_persistence(tmp_path, payload):
    store = MonitoringStore(tmp_path)
    _baseline(store)
    queue = MonitoringRunQueue(store)

    with pytest.raises(ValueError, match="inline credential material"):
        queue.enqueue(
            "lab-monitor-01",
            "credential-test",
            payload,
            now_epoch=1767225600,
        )

    with store._session() as connection:
        count = connection.execute("SELECT COUNT(*) FROM monitoring_runs").fetchone()[0]
    assert count == 0


def test_enqueue_rejects_credentials_in_idempotency_key(tmp_path):
    store = MonitoringStore(tmp_path)
    _baseline(store)
    queue = MonitoringRunQueue(store)

    with pytest.raises(ValueError, match="inline credential material"):
        queue.enqueue(
            "lab-monitor-01",
            "Authorization: Bearer top-secret-value",
            {},
            now_epoch=1767225600,
        )

    with store._session() as connection:
        count = connection.execute("SELECT COUNT(*) FROM monitoring_runs").fetchone()[0]
    assert count == 0


def test_retry_schedule_is_durable_and_not_claimed_before_due_time(tmp_path):
    store = MonitoringStore(tmp_path)
    _baseline(store)
    queue = MonitoringRunQueue(store)
    queued = queue.enqueue("lab-monitor-01", "retry-once", {}, now_epoch=1767225600)
    lease = _lease(store, "worker-a", 1767225601)
    claimed = queue.claim_next(
        "lab-monitor-01", "worker-a", lease["lease_token"], now_epoch=1767225602
    )
    assert claimed["attempt_count"] == 1

    deferred = queue.defer_retry(
        queued["run_id"],
        "lab-monitor-01",
        "worker-a",
        lease["lease_token"],
        now_epoch=1767225603,
        retry_after_seconds=5,
        error_type="TransientMonitoringError",
    )
    assert deferred["state"] == "queued"
    assert deferred["available_at"] == 1767225608

    assert (
        queue.claim_next(
            "lab-monitor-01", "worker-a", lease["lease_token"], now_epoch=1767225607
        )
        is None
    )
    retried = queue.claim_next(
        "lab-monitor-01", "worker-a", lease["lease_token"], now_epoch=1767225608
    )
    assert retried is not None
    assert retried["run_id"] == queued["run_id"]
    assert retried["attempt_count"] == 2


def test_retry_budget_exhaustion_is_terminal_and_non_actionable(tmp_path):
    store = MonitoringStore(tmp_path)
    _baseline(store)
    queue = MonitoringRunQueue(store)
    queued = queue.enqueue(
        "lab-monitor-01", "retry-exhausted", {}, now_epoch=1767225600, max_attempts=1
    )
    lease = _lease(store, "worker-a", 1767225601)
    queue.claim_next(
        "lab-monitor-01", "worker-a", lease["lease_token"], now_epoch=1767225602
    )
    failed = queue.defer_retry(
        queued["run_id"],
        "lab-monitor-01",
        "worker-a",
        lease["lease_token"],
        now_epoch=1767225603,
        retry_after_seconds=5,
        error_type="TransientMonitoringError",
    )
    assert failed["state"] == "failed"
    assert failed["outcome"]["reason"] == "retry_budget_exhausted"
    assert failed["outcome"]["removals_actionable"] is False


def test_queue_requires_existing_baseline_and_bounds_pending_work(tmp_path):
    store = MonitoringStore(tmp_path)
    queue = MonitoringRunQueue(store, max_queued_per_monitoring=1)
    with pytest.raises(KeyError, match="no baseline"):
        queue.enqueue("missing", "once", {}, now_epoch=1767225600)
    _baseline(store)
    queue.enqueue("lab-monitor-01", "first", {}, now_epoch=1767225600)
    with pytest.raises(OverflowError, match="at capacity"):
        queue.enqueue("lab-monitor-01", "second", {}, now_epoch=1767225601)


def test_claim_requires_current_unexpired_lease(tmp_path):
    store = MonitoringStore(tmp_path)
    _baseline(store)
    queue = MonitoringRunQueue(store)
    queue.enqueue("lab-monitor-01", "once", {}, now_epoch=1767225600)
    with pytest.raises(ValueError, match="lease does not exist"):
        queue.claim_next("lab-monitor-01", "worker-a", "0" * 32, now_epoch=1767225601)


def test_run_progress_is_ordered_durable_and_lease_bound(tmp_path):
    store = MonitoringStore(tmp_path)
    _baseline(store)
    queue = MonitoringRunQueue(store)
    queued = queue.enqueue("lab-monitor-01", "once", {}, now_epoch=1767225600)
    lease = _lease(store, "worker-a", 1767225601)
    claimed = queue.claim_next(
        "lab-monitor-01",
        "worker-a",
        lease["lease_token"],
        now_epoch=1767225602,
    )
    assert claimed is not None
    assert claimed["run_id"] == queued["run_id"]
    assert claimed["attempt_count"] == 1
    assert claimed["current_step"] == "preflight"

    progressed = queue.update_progress(
        queued["run_id"],
        "lab-monitor-01",
        "worker-a",
        lease["lease_token"],
        ["preflight", "discovery"],
        {"assets_observed": 12},
        now_epoch=1767225603,
    )
    assert progressed["completed_steps"] == ["preflight", "discovery"]
    assert progressed["current_step"] == "normalization"
    assert progressed["progress"] == {"assets_observed": 12}
    merged = queue.update_progress(
        queued["run_id"],
        "lab-monitor-01",
        "worker-a",
        lease["lease_token"],
        ["preflight", "discovery"],
        {"normalized": True},
        now_epoch=1767225604,
    )
    assert merged["progress"] == {"assets_observed": 12, "normalized": True}
    with pytest.raises(ValueError, match="cannot move backwards"):
        queue.update_progress(
            queued["run_id"],
            "lab-monitor-01",
            "worker-a",
            lease["lease_token"],
            ["preflight"],
            {},
            now_epoch=1767225604,
        )
    reopened = MonitoringRunQueue(MonitoringStore(tmp_path))
    assert reopened.get_run(queued["run_id"])["completed_steps"] == [
        "preflight",
        "discovery",
    ]


def test_expired_worker_run_is_resumed_under_new_lease(tmp_path):
    store = MonitoringStore(tmp_path)
    _baseline(store)
    queue = MonitoringRunQueue(store)
    queued = queue.enqueue(
        "lab-monitor-01", "once", {}, now_epoch=1767225600, max_attempts=2
    )
    first_lease = _lease(store, "worker-a", 1767225601, seconds=5)
    first_claim = queue.claim_next(
        "lab-monitor-01",
        "worker-a",
        first_lease["lease_token"],
        now_epoch=1767225602,
    )
    assert first_claim is not None
    queue.update_progress(
        queued["run_id"],
        "lab-monitor-01",
        "worker-a",
        first_lease["lease_token"],
        ["preflight", "discovery"],
        {"cursor": "discovery-complete"},
        now_epoch=1767225603,
    )

    second_lease = _lease(store, "worker-b", 1767225606)
    resumed = queue.claim_next(
        "lab-monitor-01",
        "worker-b",
        second_lease["lease_token"],
        now_epoch=1767225607,
    )
    assert resumed is not None
    assert resumed["run_id"] == queued["run_id"]
    assert resumed["resumed"] is True
    assert resumed["attempt_count"] == 2
    assert resumed["completed_steps"] == ["preflight", "discovery"]
    assert resumed["progress"] == {"cursor": "discovery-complete"}


def test_recovery_attempt_budget_exhaustion_fails_closed(tmp_path):
    store = MonitoringStore(tmp_path)
    _baseline(store)
    queue = MonitoringRunQueue(store)
    queued = queue.enqueue(
        "lab-monitor-01", "once", {}, now_epoch=1767225600, max_attempts=1
    )
    first_lease = _lease(store, "worker-a", 1767225601, seconds=2)
    assert (
        queue.claim_next(
            "lab-monitor-01",
            "worker-a",
            first_lease["lease_token"],
            now_epoch=1767225602,
        )
        is not None
    )
    second_lease = _lease(store, "worker-b", 1767225604)
    assert (
        queue.claim_next(
            "lab-monitor-01",
            "worker-b",
            second_lease["lease_token"],
            now_epoch=1767225605,
        )
        is None
    )
    failed = queue.get_run(queued["run_id"])
    assert failed["state"] == "failed"
    assert failed["outcome"]["reason"] == "attempt_budget_exhausted"
    assert failed["outcome"]["completeness"] == "none"
    assert failed["outcome"]["removals_actionable"] is False


def test_partial_collection_is_never_marked_removal_actionable(tmp_path):
    store = MonitoringStore(tmp_path)
    _baseline(store)
    queue = MonitoringRunQueue(store)
    queued = queue.enqueue("lab-monitor-01", "once", {}, now_epoch=1767225600)
    lease = _lease(store, "worker-a", 1767225601)
    queue.claim_next(
        "lab-monitor-01",
        "worker-a",
        lease["lease_token"],
        now_epoch=1767225602,
    )
    partial = queue.finish(
        queued["run_id"],
        "lab-monitor-01",
        "worker-a",
        lease["lease_token"],
        "partial",
        "partial",
        {"collector_errors": ["dns-timeout"], "observed_assets": 4},
        now_epoch=1767225603,
    )
    assert partial["state"] == "partial"
    assert partial["outcome"]["completeness"] == "partial"
    assert partial["outcome"]["removals_actionable"] is False
    with pytest.raises(ValueError, match="does not match"):
        queue.finish(
            queued["run_id"],
            "lab-monitor-01",
            "worker-a",
            lease["lease_token"],
            "succeeded",
            "partial",
            {},
            now_epoch=1767225604,
        )


def test_run_operations_reject_stale_lease_token(tmp_path):
    store = MonitoringStore(tmp_path)
    _baseline(store)
    queue = MonitoringRunQueue(store)
    queued = queue.enqueue("lab-monitor-01", "once", {}, now_epoch=1767225600)
    lease = _lease(store, "worker-a", 1767225601)
    queue.claim_next(
        "lab-monitor-01",
        "worker-a",
        lease["lease_token"],
        now_epoch=1767225602,
    )
    with pytest.raises(ValueError, match="ownership changed"):
        queue.update_progress(
            queued["run_id"],
            "lab-monitor-01",
            "worker-a",
            "f" * 32,
            ["preflight"],
            {},
            now_epoch=1767225603,
        )


def test_success_requires_committed_candidate_and_recovers_after_commit_crash(tmp_path):
    store = MonitoringStore(tmp_path)
    _baseline(store)
    queue = MonitoringRunQueue(store)
    queued = queue.enqueue("lab-monitor-01", "once", {}, now_epoch=1767225600)
    first_lease = _lease(store, "worker-a", 1767225601, seconds=3)
    queue.claim_next(
        "lab-monitor-01",
        "worker-a",
        first_lease["lease_token"],
        now_epoch=1767225602,
    )

    graph = TypedAssetGraph()
    host_id = graph.add_asset("host", "app.example.test")
    service_id = graph.add_asset(
        "service",
        "tcp/443/https",
        evidence=Evidence(
            source="fixture",
            observed_at="2026-01-01T00:00:01Z",
            reference="fixture:service:cycle-2",
            attributes={"open": True},
        ),
    )
    graph.add_relationship(host_id, service_id, "hosts_service")
    graph.add_asset("host", "api.example.test")
    snapshot = build_snapshot(
        monitoring_id="lab-monitor-01",
        sequence=2,
        observed_at="2026-01-01T00:00:01Z",
        target="app.example.test",
        graph=graph,
        scope=_scope(),
    )
    previous = store.load_snapshot("lab-monitor-01", 1)
    diff = compare_snapshots(previous, snapshot, scope=_scope())
    candidate = {"complete": True, "snapshot": snapshot, "diff": diff}
    staged = queue.stage_candidate(
        queued["run_id"],
        "lab-monitor-01",
        "worker-a",
        first_lease["lease_token"],
        candidate,
        now_epoch=1767225603,
    )
    assert staged["staged"] is True
    repeated_stage = queue.stage_candidate(
        queued["run_id"],
        "lab-monitor-01",
        "worker-a",
        first_lease["lease_token"],
        candidate,
        now_epoch=1767225603,
    )
    assert repeated_stage["already_staged"] is True
    with pytest.raises(ValueError, match="only a complete candidate"):
        queue.stage_candidate(
            queued["run_id"],
            "lab-monitor-01",
            "worker-a",
            first_lease["lease_token"],
            {"complete": False, "snapshot": snapshot, "diff": diff},
            now_epoch=1767225603,
        )
    conflicting_candidate = {
        **candidate,
        "diff": {**diff, "events": [{"kind": "tampered"}]},
    }
    with pytest.raises(ValueError, match="different immutable candidate"):
        queue.stage_candidate(
            queued["run_id"],
            "lab-monitor-01",
            "worker-a",
            first_lease["lease_token"],
            conflicting_candidate,
            now_epoch=1767225603,
        )

    with pytest.raises(ValueError, match="pre-commit lifecycle steps"):
        queue.commit_staged_candidate(
            queued["run_id"],
            "lab-monitor-01",
            "worker-a",
            first_lease["lease_token"],
            scope=_scope(),
            now_epoch=1767225603,
            result={"observed_assets": 4},
        )

    pre_commit_progress = queue.update_progress(
        queued["run_id"],
        "lab-monitor-01",
        "worker-a",
        first_lease["lease_token"],
        ["preflight", "discovery", "normalization", "analysis"],
        {"analysis_complete": True},
        now_epoch=1767225603,
    )
    assert pre_commit_progress["current_step"] == "commit"

    with pytest.raises(ValueError, match="durably committed staged candidate"):
        queue.update_progress(
            queued["run_id"],
            "lab-monitor-01",
            "worker-a",
            first_lease["lease_token"],
            ["preflight", "discovery", "normalization", "analysis", "commit"],
            {"checkpoint_committed": True},
            now_epoch=1767225603,
        )

    with pytest.raises(ValueError, match="lease ownership changed"):
        store.commit_cycle(
            snapshot,
            diff,
            scope=_scope(),
            run_id=queued["run_id"],
            owner_id="worker-a",
            lease_token="f" * 32,
            now_epoch=1767225603,
            candidate_digest=staged["candidate_digest"],
        )

    with pytest.raises(ValueError, match="lease has expired"):
        store.commit_cycle(
            snapshot,
            diff,
            scope=_scope(),
            run_id=queued["run_id"],
            owner_id="worker-a",
            lease_token=first_lease["lease_token"],
            now_epoch=1767225604,
            candidate_digest=staged["candidate_digest"],
        )

    committed = store.commit_cycle(
        snapshot,
        diff,
        scope=_scope(),
        run_id=queued["run_id"],
        owner_id="worker-a",
        lease_token=first_lease["lease_token"],
        now_epoch=1767225603,
        candidate_digest=staged["candidate_digest"],
    )
    assert committed == {"committed": True, "already_committed": False}

    # Simulate a process crash after the cycle transaction commits but before
    # progress/finish are written. A new lease must reuse the exact candidate.
    second_lease = _lease(store, "worker-b", 1767225605)
    resumed = queue.claim_next(
        "lab-monitor-01",
        "worker-b",
        second_lease["lease_token"],
        now_epoch=1767225606,
    )
    assert resumed is not None
    assert resumed["run_id"] == queued["run_id"]
    assert resumed["resumed"] is True
    with pytest.raises(ValueError, match="ownership changed"):
        queue.load_candidate(
            queued["run_id"],
            "lab-monitor-01",
            "worker-a",
            first_lease["lease_token"],
            now_epoch=1767225606,
        )

    recovered = queue.load_candidate(
        queued["run_id"],
        "lab-monitor-01",
        "worker-b",
        second_lease["lease_token"],
        now_epoch=1767225607,
    )
    assert recovered is not None
    assert recovered["snapshot"] == snapshot
    assert recovered["diff"] == diff
    assert recovered["candidate_digest"] == staged["candidate_digest"]
    assert recovered["committed"] is True

    recovered_run = queue.commit_staged_candidate(
        queued["run_id"],
        "lab-monitor-01",
        "worker-b",
        second_lease["lease_token"],
        scope=_scope(),
        now_epoch=1767225608,
        result={"observed_assets": 4},
    )
    assert recovered_run["cycle"] == {
        "committed": False,
        "already_committed": True,
    }
    assert recovered_run["progress"]["current_step"] is None
    assert recovered_run["run"]["state"] == "succeeded"
    assert recovered_run["run"]["outcome"]["removals_actionable"] is True

    # Retrying the exact terminal write is safe and does not duplicate audit state.
    retried = queue.finish(
        queued["run_id"],
        "lab-monitor-01",
        "worker-b",
        second_lease["lease_token"],
        "succeeded",
        "complete",
        {"observed_assets": 4},
        now_epoch=1767225611,
    )
    assert retried["state"] == "succeeded"


def test_one_lease_cannot_claim_multiple_active_runs(tmp_path):
    store = MonitoringStore(tmp_path)
    _baseline(store)
    queue = MonitoringRunQueue(store)
    first = queue.enqueue("lab-monitor-01", "first", {}, now_epoch=1767225600)
    second = queue.enqueue("lab-monitor-01", "second", {}, now_epoch=1767225601)
    lease = _lease(store, "worker-a", 1767225601)
    claimed = queue.claim_next(
        "lab-monitor-01",
        "worker-a",
        lease["lease_token"],
        now_epoch=1767225602,
    )
    assert claimed is not None
    assert claimed["run_id"] == first["run_id"]
    assert (
        queue.claim_next(
            "lab-monitor-01",
            "worker-a",
            lease["lease_token"],
            now_epoch=1767225603,
        )
        is None
    )


def test_assert_lease_rejects_expiry_at_the_exact_boundary(tmp_path):
    store = MonitoringStore(tmp_path)
    _baseline(store)
    queue = MonitoringRunQueue(store)
    lease = _lease(store, "worker-a", 1767225601, seconds=5)

    assert (
        queue.assert_lease(
            "lab-monitor-01",
            "worker-a",
            lease["lease_token"],
            now_epoch=1767225605,
        )
        == 1767225606
    )
    with pytest.raises(ValueError, match="lease has expired"):
        queue.assert_lease(
            "lab-monitor-01",
            "worker-a",
            lease["lease_token"],
            now_epoch=1767225606,
        )


def test_commit_boundary_rechecks_lease_and_recovers_after_cycle_commit(
    tmp_path, monkeypatch
):
    store = MonitoringStore(tmp_path)
    _baseline(store)
    queue = MonitoringRunQueue(store)
    queued = queue.enqueue("lab-monitor-01", "commit-clock", {}, now_epoch=1767225600)
    first_lease = _lease(store, "worker-a", 1767225601, seconds=5)
    queue.claim_next(
        "lab-monitor-01",
        "worker-a",
        first_lease["lease_token"],
        now_epoch=1767225602,
    )

    graph = TypedAssetGraph()
    graph.add_asset("host", "app.example.test")
    graph.add_asset("ip", "10.0.0.5")
    previous = store.load_snapshot("lab-monitor-01", 1)
    snapshot = build_snapshot(
        monitoring_id="lab-monitor-01",
        sequence=2,
        observed_at="2026-01-01T00:00:03Z",
        target="app.example.test",
        graph=graph,
        scope=_scope(),
    )
    diff = compare_snapshots(previous, snapshot, scope=_scope())
    queue.update_progress(
        queued["run_id"],
        "lab-monitor-01",
        "worker-a",
        first_lease["lease_token"],
        ["preflight", "discovery", "normalization", "analysis"],
        {"analysis_complete": True},
        now_epoch=1767225603,
    )
    queue.stage_candidate(
        queued["run_id"],
        "lab-monitor-01",
        "worker-a",
        first_lease["lease_token"],
        {"complete": True, "snapshot": snapshot, "diff": diff},
        now_epoch=1767225603,
    )

    clock_state = {"value": 0.0}
    original_commit = store.commit_cycle

    def slow_commit(*args, **kwargs):
        result = original_commit(*args, **kwargs)
        clock_state["value"] += 6.0
        return result

    monkeypatch.setattr(store, "commit_cycle", slow_commit)
    with pytest.raises(ValueError, match="lease has expired"):
        queue.commit_staged_candidate(
            queued["run_id"],
            "lab-monitor-01",
            "worker-a",
            first_lease["lease_token"],
            scope=_scope(),
            now_epoch=1767225603,
            clock=lambda: clock_state["value"],
            result={"target": "app.example.test"},
        )

    assert store.get_checkpoint("lab-monitor-01")["last_sequence"] == 2
    assert queue.get_run(queued["run_id"])["state"] == "running"

    second_lease = _lease(store, "worker-b", 1767225609, seconds=30)
    resumed = queue.claim_next(
        "lab-monitor-01",
        "worker-b",
        second_lease["lease_token"],
        now_epoch=1767225610,
    )
    assert resumed is not None and resumed["resumed"] is True

    committed = queue.commit_staged_candidate(
        queued["run_id"],
        "lab-monitor-01",
        "worker-b",
        second_lease["lease_token"],
        scope=_scope(),
        now_epoch=1767225610,
        clock=lambda: clock_state["value"],
        result={"target": "app.example.test"},
    )
    assert committed["run"]["state"] == "succeeded"
    assert store.get_checkpoint("lab-monitor-01")["last_sequence"] == 2


def test_store_rolls_back_if_lease_expires_before_sqlite_commit(tmp_path, monkeypatch):
    store = MonitoringStore(tmp_path)
    _baseline(store)
    queue = MonitoringRunQueue(store)
    queued = queue.enqueue("lab-monitor-01", "commit-expiry", {}, now_epoch=1767225600)
    first_lease = _lease(store, "worker-a", 1767225601, seconds=5)
    queue.claim_next(
        "lab-monitor-01",
        "worker-a",
        first_lease["lease_token"],
        now_epoch=1767225602,
    )

    graph = TypedAssetGraph()
    graph.add_asset("host", "app.example.test")
    graph.add_asset("ip", "10.0.0.6")
    previous = store.load_snapshot("lab-monitor-01", 1)
    snapshot = build_snapshot(
        monitoring_id="lab-monitor-01",
        sequence=2,
        observed_at="2026-01-01T00:00:04Z",
        target="app.example.test",
        graph=graph,
        scope=_scope(),
    )
    diff = compare_snapshots(previous, snapshot, scope=_scope())
    queue.update_progress(
        queued["run_id"],
        "lab-monitor-01",
        "worker-a",
        first_lease["lease_token"],
        ["preflight", "discovery", "normalization", "analysis"],
        {"analysis_complete": True},
        now_epoch=1767225603,
    )
    queue.stage_candidate(
        queued["run_id"],
        "lab-monitor-01",
        "worker-a",
        first_lease["lease_token"],
        {"complete": True, "snapshot": snapshot, "diff": diff},
        now_epoch=1767225603,
    )

    clock_state = {"value": 0.0}
    original_audit = store._audit

    def advancing_audit(
        connection, monitoring_id, sequence, action, payload, timestamp
    ):
        original_audit(connection, monitoring_id, sequence, action, payload, timestamp)
        if action == "cycle_committed":
            clock_state["value"] += 6.0

    monkeypatch.setattr(store, "_audit", advancing_audit)
    with pytest.raises(ValueError, match="lease has expired"):
        queue.commit_staged_candidate(
            queued["run_id"],
            "lab-monitor-01",
            "worker-a",
            first_lease["lease_token"],
            scope=_scope(),
            now_epoch=1767225603,
            clock=lambda: clock_state["value"],
            result={"target": "app.example.test"},
        )

    assert store.get_checkpoint("lab-monitor-01")["last_sequence"] == 1
    assert queue.get_run(queued["run_id"])["state"] == "running"

    second_lease = _lease(store, "worker-b", 1767225609, seconds=30)
    resumed = queue.claim_next(
        "lab-monitor-01",
        "worker-b",
        second_lease["lease_token"],
        now_epoch=1767225610,
    )
    assert resumed is not None and resumed["resumed"] is True
    committed = queue.commit_staged_candidate(
        queued["run_id"],
        "lab-monitor-01",
        "worker-b",
        second_lease["lease_token"],
        scope=_scope(),
        now_epoch=1767225610,
        clock=lambda: clock_state["value"],
        result={"target": "app.example.test"},
    )
    assert committed["run"]["state"] == "succeeded"
    assert store.get_checkpoint("lab-monitor-01")["last_sequence"] == 2
