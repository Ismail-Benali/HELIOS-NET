"""Offline tests for the bounded independent verification executor."""

from __future__ import annotations

import pytest

from core.scope import ScopeEnforcer
from engine.graph.model import Evidence, TypedAssetGraph
from engine.monitoring import build_snapshot, compare_snapshots
from engine.monitoring_runs import MonitoringRunQueue
from engine.monitoring_store import MonitoringStore
from engine.verification_queue import VerificationQueue
from engine.verification_worker import run_next_verification_task


def _scope() -> ScopeEnforcer:
    return ScopeEnforcer(
        allowed_cidrs=["10.0.0.0/8"],
        allowed_domains=["example.test"],
        ports=[80, 443],
    )


def _parent_with_candidate(tmp_path, *, source_observation_ids=None):
    store = MonitoringStore(tmp_path)
    scope = _scope()
    baseline_graph = TypedAssetGraph()
    baseline_graph.add_asset("host", "app.example.test")
    baseline = build_snapshot(
        monitoring_id="verify-lab",
        sequence=1,
        observed_at="2026-01-01T00:00:00Z",
        target="app.example.test",
        graph=baseline_graph,
        scope=scope,
    )
    store.create_baseline(baseline, scope=scope)
    parent_queue = MonitoringRunQueue(store)
    parent = parent_queue.enqueue(
        "verify-lab",
        "parent-run-1",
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

    candidate_graph = TypedAssetGraph()
    source_evidence_a = Evidence(
        source="fixture:primary-resolver",
        observed_at="2026-01-01T00:00:03Z",
        reference="fixture:source-a",
        attributes={"answer": "10.0.0.5"},
    )
    source_evidence_b = Evidence(
        source="fixture:secondary-resolver",
        observed_at="2026-01-01T00:00:03Z",
        reference="fixture:source-b",
        attributes={"answer": "10.0.0.6"},
    )
    candidate_graph.add_asset(
        "host", "app.example.test", evidence=source_evidence_a
    )
    candidate_graph.add_asset("ip", "10.0.0.5", evidence=source_evidence_b)
    candidate = build_snapshot(
        monitoring_id="verify-lab",
        sequence=2,
        observed_at="2026-01-01T00:00:03Z",
        target="app.example.test",
        graph=candidate_graph,
        scope=scope,
    )
    diff = compare_snapshots(baseline, candidate, scope=scope)
    staged = parent_queue.stage_candidate(
        parent["run_id"],
        "verify-lab",
        "parent-worker",
        lease["lease_token"],
        {"complete": True, "snapshot": candidate, "diff": diff},
        now_epoch=1767225603,
    )
    verification_queue = VerificationQueue(store)
    request = {
        "target": "app.example.test",
        "candidate_digest": staged["candidate_digest"],
        "source_observation_ids": (
            source_observation_ids
            if source_observation_ids is not None
            else [source_evidence_a.evidence_id, source_evidence_b.evidence_id]
        ),
        "trigger": "material_conflict",
        "source_id": "resolver:independent-1",
        "vantage_id": "region:lab-a",
        "method": "dns_http_recheck",
        "address_family": "dns",
        "web_ports": [80],
        "max_hosts": 2,
        "max_requests": 4,
        "deadline_seconds": 5.0,
    }
    task = verification_queue.enqueue(
        parent_run_id=parent["run_id"],
        monitoring_id="verify-lab",
        idempotency_key="verify:material-conflict:1",
        scope_fingerprint=candidate["scope_fingerprint"],
        request=request,
        parent_owner_id="parent-worker",
        parent_lease_token=lease["lease_token"],
        now_epoch=1767225604,
    )
    return (
        store,
        parent_queue,
        parent,
        lease,
        verification_queue,
        task,
        candidate,
        scope,
    )


def _collector(scope_fingerprint: str, *, complete: bool = True):
    def collect(*, scope, target, pace, **kwargs):
        assert target == "app.example.test"
        assert scope_fingerprint
        pace()
        graph = TypedAssetGraph()
        graph.add_asset("host", target)
        graph.add_asset("ip", "10.0.0.9")
        return {
            "scope_fingerprint": scope_fingerprint,
            "observed_at": "2026-01-01T00:00:05Z",
            "complete": complete,
            "completeness": "complete" if complete else "partial",
            "termination_reasons": [] if complete else ["dns_resolution_incomplete"],
            "dns_observations": {},
            "graph": graph,
        }

    return collect


def test_verification_worker_persists_immutable_observation_and_returns_unresolved(
    tmp_path,
):
    (
        store,
        _,
        parent,
        _,
        queue,
        task,
        candidate,
        scope,
    ) = _parent_with_candidate(tmp_path)

    result = run_next_verification_task(
        queue=queue,
        monitoring_id="verify-lab",
        worker_id="verifier-a",
        scope=scope,
        now_epoch=1767225605,
        clock=lambda: 0.0,
        collector=_collector(candidate["scope_fingerprint"]),
        pace=lambda: None,
    )

    assert result is not None
    assert result["state"] == "completed"
    assert result["result"]["status"] == "unresolved"
    assert result["result"]["rationale_code"] == "awaiting_parent_aggregation"
    observation_id = result["result"]["verification_observation_id"]
    observation = queue.get_observation(observation_id)
    assert observation is not None
    assert observation["task_id"] == task["task_id"]
    assert observation["parent_run_id"] == parent["run_id"]
    assert (
        observation["observation"]["candidate_digest"]
        == task["request"]["candidate_digest"]
    )
    assert observation["observation"]["context"]["worker_id"] == "verifier-a"
    assert observation["observation"]["execution"]["source_observation_ids"] == [
        source_evidence_a.evidence_id,
        source_evidence_b.evidence_id,
    ]
    assert [
        item["id"] for item in observation["observation"]["source_evidence_refs"]
    ] == [source_evidence_a.evidence_id, source_evidence_b.evidence_id]
    assert observation["observation"]["collection"]["complete"] is True
    assert result["result"]["evidence_digest"] == observation["evidence_digest"]
    assert (
        queue.list_observations(parent["run_id"])[0]["observation_id"] == observation_id
    )
    assert store.get_checkpoint("verify-lab")["last_sequence"] == 1


def test_partial_verification_is_stored_but_never_confirmed(tmp_path):
    (
        _,
        _,
        parent,
        _,
        queue,
        _,
        candidate,
        scope,
    ) = _parent_with_candidate(tmp_path)

    result = run_next_verification_task(
        queue=queue,
        monitoring_id="verify-lab",
        worker_id="verifier-a",
        scope=scope,
        now_epoch=1767225605,
        clock=lambda: 0.0,
        collector=_collector(candidate["scope_fingerprint"], complete=False),
        pace=lambda: None,
    )

    assert result is not None
    assert result["result"]["status"] == "unresolved"
    assert (
        result["result"]["rationale_code"]
        == "partial_observation_requires_parent_review"
    )
    observation = queue.get_observation(result["result"]["verification_observation_id"])
    assert observation is not None
    assert observation["observation"]["collection"]["complete"] is False
    assert observation["observation"]["collection"]["termination_reasons"] == [
        "dns_resolution_incomplete"
    ]
    assert parent["run_id"] == observation["parent_run_id"]


def test_verification_worker_rejects_unlinked_source_ids_before_collection(
    tmp_path,
):
    (
        _,
        _,
        _,
        _,
        queue,
        _,
        candidate,
        scope,
    ) = _parent_with_candidate(
        tmp_path, source_observation_ids=["ev:not-in-parent-candidate"]
    )
    collector_called = False

    def forbidden_collector(**kwargs):
        nonlocal collector_called
        collector_called = True
        raise AssertionError("collector must not run for unlinked evidence IDs")

    result = run_next_verification_task(
        queue=queue,
        monitoring_id="verify-lab",
        worker_id="verifier-a",
        scope=scope,
        now_epoch=1767225605,
        clock=lambda: 0.0,
        collector=forbidden_collector,
        pace=lambda: None,
    )

    assert result is not None
    assert result["state"] == "completed"
    assert result["result"]["status"] == "unresolved"
    assert result["result"]["rationale_code"] == (
        "verification_request_or_collection_invalid"
    )
    assert result["result"]["error_type"] == "ValueError"
    assert collector_called is False
    assert queue.list_observations(result["parent_run_id"]) == []


def test_verification_worker_rejects_candidate_digest_mismatch_before_collection(
    tmp_path, monkeypatch
):
    (
        _,
        _,
        _,
        _,
        queue,
        task,
        candidate,
        scope,
    ) = _parent_with_candidate(tmp_path)
    original_loader = queue.load_parent_candidate

    def mismatched_candidate(*args, **kwargs):
        loaded = original_loader(*args, **kwargs)
        loaded["candidate_digest"] = "0" * 64
        return loaded

    monkeypatch.setattr(queue, "load_parent_candidate", mismatched_candidate)

    def unexpected_collection(**kwargs):
        pytest.fail("candidate digest mismatch must fail before collection")

    result = run_next_verification_task(
        queue=queue,
        monitoring_id="verify-lab",
        worker_id="verifier-a",
        scope=scope,
        now_epoch=1767225605,
        clock=lambda: 0.0,
        collector=unexpected_collection,
        pace=lambda: None,
    )

    assert result is not None
    assert result["result"]["status"] == "unresolved"
    assert (
        result["result"]["rationale_code"]
        == "verification_request_or_collection_invalid"
    )
    assert queue.list_observations(task["parent_run_id"]) == []
    assert candidate["scope_fingerprint"] == task["scope_fingerprint"]


def test_verification_worker_rejects_unbounded_request_before_collection(
    tmp_path, monkeypatch
):
    (
        _,
        _,
        _,
        _,
        queue,
        _,
        _,
        scope,
    ) = _parent_with_candidate(tmp_path)
    original_claim = queue.claim_next

    def oversized_claim(*args, **kwargs):
        claimed = original_claim(*args, **kwargs)
        assert claimed is not None
        claimed["request"]["max_requests"] = 101
        return claimed

    monkeypatch.setattr(queue, "claim_next", oversized_claim)

    def unexpected_collection(**kwargs):
        pytest.fail("an oversized verification request must not start collection")

    result = run_next_verification_task(
        queue=queue,
        monitoring_id="verify-lab",
        worker_id="verifier-a",
        scope=scope,
        now_epoch=1767225605,
        clock=lambda: 0.0,
        collector=unexpected_collection,
        pace=lambda: None,
    )

    assert result is not None
    assert result["result"]["status"] == "unresolved"
    assert (
        result["result"]["rationale_code"]
        == "verification_request_or_collection_invalid"
    )


def test_child_claim_is_blocked_after_parent_candidate_commit(tmp_path):
    (
        store,
        _,
        parent,
        _,
        queue,
        task,
        _,
        _,
    ) = _parent_with_candidate(tmp_path)
    with store._session() as connection:
        connection.execute(
            "UPDATE monitoring_run_candidates SET committed = 1 WHERE run_id = ?",
            (parent["run_id"],),
        )
        connection.commit()

    assert queue.claim_next("verify-lab", "verifier-a", now_epoch=1767225605) is None
    assert queue.get_task(task["task_id"])["state"] == "cancelled"


def test_active_child_revalidation_stops_after_parent_candidate_commit(tmp_path):
    (
        store,
        _,
        parent,
        _,
        queue,
        task,
        _,
        _,
    ) = _parent_with_candidate(tmp_path)
    claimed = queue.claim_next("verify-lab", "verifier-a", now_epoch=1767225605)
    assert claimed is not None
    with store._session() as connection:
        connection.execute(
            "UPDATE monitoring_run_candidates SET committed = 1 WHERE run_id = ?",
            (parent["run_id"],),
        )
        connection.commit()

    with pytest.raises(ValueError, match="parent monitoring run is no longer active"):
        queue.assert_active(
            task["task_id"],
            "verifier-a",
            claimed["lease_token"],
            claimed["fencing_generation"],
            now_epoch=1767225606,
        )


def test_parent_termination_during_collection_prevents_observation_write(tmp_path):
    (
        _,
        parent_queue,
        parent,
        lease,
        queue,
        _,
        candidate,
        scope,
    ) = _parent_with_candidate(tmp_path)

    def terminate_parent(*, pace, **kwargs):
        parent_queue.finish(
            parent["run_id"],
            "verify-lab",
            "parent-worker",
            lease["lease_token"],
            "cancelled",
            "none",
            {"reason": "cancelled during verification"},
            now_epoch=1767225606,
        )
        pace()
        pytest.fail("a child must not continue after parent termination")

    with pytest.raises(ValueError, match="parent monitoring run is no longer active"):
        run_next_verification_task(
            queue=queue,
            monitoring_id="verify-lab",
            worker_id="verifier-a",
            scope=scope,
            now_epoch=1767225605,
            clock=lambda: 0.0,
            collector=terminate_parent,
            pace=lambda: None,
        )

    assert queue.list_observations(parent["run_id"]) == []
