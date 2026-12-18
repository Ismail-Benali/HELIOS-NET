"""Offline integration tests for the explicit monitoring worker."""

from __future__ import annotations

import sqlite3

import pytest

from core.scope import ScopeEnforcer
from engine.graph.model import Evidence, TypedAssetGraph
from engine.monitoring import build_snapshot, compare_snapshots
from engine.monitoring_retry import TransientMonitoringError
from engine.monitoring_runs import MonitoringRunQueue
from engine.monitoring_store import MonitoringStore
from engine.monitoring_worker import run_next_monitoring_cycle
from engine.verification_queue import VerificationQueue


def _scope() -> ScopeEnforcer:
    return ScopeEnforcer(
        allowed_cidrs=["10.0.0.0/8"],
        allowed_domains=["example.test"],
        ports=[80, 443],
    )


def _baseline(store: MonitoringStore) -> dict:
    graph = TypedAssetGraph()
    host_id = graph.add_asset("host", "app.example.test")
    service_id = graph.add_asset(
        "service",
        "tcp/443/https",
        evidence=Evidence(
            source="fixture",
            observed_at="2026-01-01T00:00:00Z",
            reference="fixture:baseline-service",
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
    return snapshot


def _enqueue_and_lease(
    store: MonitoringStore, *, seconds: int = 30, max_requests: int = 10
):
    queue = MonitoringRunQueue(store)
    queued = queue.enqueue(
        "lab-monitor-01",
        "operator:one-shot:1",
        {
            "target": "app.example.test",
            "max_hosts": 10,
            "max_requests": max_requests,
            "web_ports": [80],
        },
        now_epoch=1767225600,
    )
    lease = store.acquire_lease(
        "lab-monitor-01",
        "operator-a",
        now_epoch=1767225601,
        lease_seconds=seconds,
    )
    assert lease["acquired"] is True
    return queue, queued, lease


def test_complete_one_shot_run_commits_snapshot_and_finishes(tmp_path):
    store = MonitoringStore(tmp_path)
    _baseline(store)
    queue, queued, lease = _enqueue_and_lease(store)

    result = run_next_monitoring_cycle(
        queue=queue,
        monitoring_id="lab-monitor-01",
        owner_id="operator-a",
        lease_token=lease["lease_token"],
        scope=_scope(),
        now_epoch=1767225602,
        resolve=lambda name: ["10.0.0.5"],
        probe=lambda *args, **kwargs: {"open": False},
        pace=lambda: None,
        observed_at="2026-01-01T00:00:03Z",
    )

    assert result is not None
    assert result["run"]["run_id"] == queued["run_id"]
    assert result["run"]["state"] == "succeeded"
    assert result["run"]["outcome"]["removals_actionable"] is True
    assert store.get_checkpoint("lab-monitor-01")["last_sequence"] == 2
    assert store.load_snapshot("lab-monitor-01", 2)["target"] == "app.example.test"

    with sqlite3.connect(store.db_path) as connection:
        gated_hosts = {
            row[0]
            for row in connection.execute("SELECT host_key FROM host_request_slots")
        }
    assert gated_hosts == {"app.example.test", "10.0.0.5"}


def test_parent_worker_executes_explicit_child_verification_before_commit(tmp_path):
    store = MonitoringStore(tmp_path)
    baseline = _baseline(store)
    queue = MonitoringRunQueue(store)
    source_evidence = Evidence(
        source="fixture:parent-resolver",
        observed_at="2026-01-01T00:00:03Z",
        reference="fixture:parent-observation",
        attributes={"answer": "10.0.0.5", "open": False},
    )
    request = {
        "target": "app.example.test",
        "verification_worker_id": "verifier-child-a",
        "verification_requests": [
            {
                "idempotency_key": "verification:material-conflict:1",
                "request": {
                    "source_observation_ids": [source_evidence.evidence_id],
                    "trigger": "material_conflict",
                    "source_id": "resolver:independent-a",
                    "vantage_id": "region:lab-a",
                    "method": "dns_http_recheck",
                    "address_family": "dns",
                    "web_ports": [80],
                    "max_hosts": 2,
                    "max_requests": 4,
                    "deadline_seconds": 5.0,
                },
            }
        ],
    }
    queued = queue.enqueue(
        "lab-monitor-01",
        "operator:one-shot:verification",
        request,
        now_epoch=1767225600,
    )
    lease = store.acquire_lease(
        "lab-monitor-01",
        "operator-a",
        now_epoch=1767225601,
        lease_seconds=60,
    )
    assert lease["acquired"] is True

    def parent_collector(*, scope, target, pace, **kwargs):
        pace()
        graph = TypedAssetGraph()
        graph.add_asset("host", target, evidence=source_evidence)
        graph.add_asset("ip", "10.0.0.5")
        graph.add_asset("service", "tcp/443/https", evidence=source_evidence)
        return {
            "scope_fingerprint": baseline["scope_fingerprint"],
            "observed_at": "2026-01-01T00:00:03Z",
            "complete": True,
            "completeness": "complete",
            "termination_reasons": [],
            "dns_observations": {},
            "graph": graph,
        }

    child_evidence = Evidence(
        source="fixture:child-verifier",
        observed_at="2026-01-01T00:00:05Z",
        reference="fixture:child-verification",
        attributes={"answer": "10.0.0.5", "open": True},
    )

    def child_collector(*, scope, target, pace, **kwargs):
        pace()
        graph = TypedAssetGraph()
        graph.add_asset("host", target, evidence=child_evidence)
        graph.add_asset("ip", "10.0.0.5")
        graph.add_asset("service", "tcp/443/https", evidence=child_evidence)
        return {
            "scope_fingerprint": baseline["scope_fingerprint"],
            "observed_at": "2026-01-01T00:00:05Z",
            "complete": True,
            "completeness": "complete",
            "termination_reasons": [],
            "dns_observations": {
                target: {
                    "resolver_id": "test-resolver",
                    "complete": True,
                    "a": {"outcome": "resolved", "addresses": ["10.0.0.5"]},
                    "aaaa": {"outcome": "nodata", "addresses": []},
                }
            },
            "graph": graph,
        }

    result = run_next_monitoring_cycle(
        queue=queue,
        monitoring_id="lab-monitor-01",
        owner_id="operator-a",
        lease_token=lease["lease_token"],
        scope=_scope(),
        now_epoch=1767225602,
        clock=lambda: 0.0,
        collector=parent_collector,
        verification_collector=child_collector,
        pace=lambda: None,
    )

    assert result is not None
    assert result["run"]["run_id"] == queued["run_id"]
    assert result["run"]["state"] == "succeeded"
    verification = result["run"]["outcome"]["verification"]
    assert verification["status"] == "unresolved"
    assert verification["task_count"] == 1
    assert verification["completed_task_count"] == 1
    assert verification["pending_task_count"] == 0
    assert verification["observation_count"] == 1
    assert verification["complete_observation_count"] == 1
    assert verification["adjudication"] == "parent_policy_required"
    assert verification["source_independence"] == "not_inferred_from_labels"
    observation = verification["observations"][0]
    assert observation["worker_id"] == "verifier-child-a"
    assert observation["source_observation_ids"] == [source_evidence.evidence_id]
    assert observation["source_evidence_refs"][0]["id"] == source_evidence.evidence_id
    assert observation["source_evidence_refs"][0]["occurrences"][0]["asset_ids"]
    assert observation["complete"] is True
    assert store.get_checkpoint("lab-monitor-01")["last_sequence"] == 2

    from engine.campaign_pipeline import build_campaign_risk_report

    baseline_evidence = next(
        evidence
        for asset in baseline["graph"]["assets"]
        for evidence in asset["evidence"]
        if evidence["reference"] == "fixture:baseline-service"
    )

    def report_observation(evidence, *, is_open):
        return {
            "observed_at": evidence["observed_at"],
            "reference": evidence["reference"],
            "summary": {
                "source": evidence["source"],
                "findings": [
                    {
                        "host": "app.example.test",
                        "ip": "10.0.0.5",
                        "port": 443,
                        "protocol": "tcp",
                        "service": "https",
                        "open": is_open,
                        "source": evidence["source"],
                    }
                ],
            },
        }

    report = build_campaign_risk_report(
        campaign_id="e" * 32,
        target="app.example.test",
        scope=_scope(),
        findings=[
            {
                "host": "app.example.test",
                "ip": "10.0.0.5",
                "port": 443,
                "protocol": "tcp",
                "service": "https",
                "open": True,
                "confidence": 1.0,
            }
        ],
        observation_summaries=[
            report_observation(baseline_evidence, is_open=True),
            report_observation(
                {
                    "source": source_evidence.source,
                    "observed_at": source_evidence.observed_at,
                    "reference": source_evidence.reference,
                },
                is_open=False,
            ),
            report_observation(
                {
                    "source": child_evidence.source,
                    "observed_at": child_evidence.observed_at,
                    "reference": child_evidence.reference,
                },
                is_open=True,
            ),
        ],
    )
    anomalies = report["analysis"]["anomaly_result"]["anomalies"]
    assert any(item["rule"] == "service_state_flapping" for item in anomalies)
    assert report["analysis"]["observation_count"] == 3
    assert report["analysis"]["evidence_correlation"]["evidence_records"] >= 3
    assessment = report["risk_assessments"][0]["assessment"]
    assert assessment["score"] > 0
    assert any(factor.get("anomaly_ids") for factor in assessment["factors"])
    assert verification["status"] == "unresolved"
    import json

    json.dumps(report)


def test_parent_worker_rejects_unlinked_source_reference_before_enqueue(tmp_path):
    store = MonitoringStore(tmp_path)
    baseline = _baseline(store)
    queue = MonitoringRunQueue(store)
    queued = queue.enqueue(
        "lab-monitor-01",
        "operator:one-shot:invalid-source-reference",
        {
            "target": "app.example.test",
            "verification_worker_id": "verifier-child-invalid",
            "verification_requests": [
                {
                    "idempotency_key": "verification:invalid-source:1",
                    "request": {
                        "source_observation_ids": ["ev:not-in-parent"],
                        "trigger": "material_conflict",
                        "source_id": "resolver:independent-a",
                        "vantage_id": "region:lab-a",
                        "method": "dns_http_recheck",
                        "address_family": "dns",
                        "web_ports": [80],
                        "max_hosts": 2,
                        "max_requests": 4,
                        "deadline_seconds": 5.0,
                    },
                }
            ],
        },
        now_epoch=1767225600,
    )
    lease = store.acquire_lease(
        "lab-monitor-01", "operator-a", now_epoch=1767225601, lease_seconds=60
    )
    assert lease["acquired"] is True

    def parent_collector(*, scope, target, pace, **kwargs):
        pace()
        graph = TypedAssetGraph()
        graph.add_asset("host", target)
        graph.add_asset("ip", "10.0.0.5")
        return {
            "scope_fingerprint": baseline["scope_fingerprint"],
            "observed_at": "2026-01-01T00:00:03Z",
            "complete": True,
            "completeness": "complete",
            "termination_reasons": [],
            "dns_observations": {},
            "graph": graph,
        }

    child_collector_called = False

    def forbidden_child_collector(**kwargs):
        nonlocal child_collector_called
        child_collector_called = True
        raise AssertionError("unlinked source evidence must not reach child collection")

    with pytest.raises(ValueError, match="not present in parent baseline/candidate"):
        run_next_monitoring_cycle(
            queue=queue,
            monitoring_id="lab-monitor-01",
            owner_id="operator-a",
            lease_token=lease["lease_token"],
            scope=_scope(),
            now_epoch=1767225602,
            clock=lambda: 0.0,
            collector=parent_collector,
            verification_collector=forbidden_child_collector,
            pace=lambda: None,
        )

    assert child_collector_called is False
    assert VerificationQueue(store).list_tasks(queued["run_id"]) == []
    assert store.get_checkpoint("lab-monitor-01")["last_sequence"] == 1


def test_worker_defers_explicit_transient_failure_without_committing(tmp_path):
    store = MonitoringStore(tmp_path)
    _baseline(store)
    queue, queued, lease = _enqueue_and_lease(store)

    def transient_collector(**kwargs):
        raise TransientMonitoringError("fixture transient failure")

    result = run_next_monitoring_cycle(
        queue=queue,
        monitoring_id="lab-monitor-01",
        owner_id="operator-a",
        lease_token=lease["lease_token"],
        scope=_scope(),
        now_epoch=1767225602,
        clock=lambda: 0.0,
        collector=transient_collector,
    )

    assert result["run_id"] == queued["run_id"]
    assert result["state"] == "queued"
    assert result["attempt_count"] == 1
    assert result["available_at"] > 1767225602
    assert store.get_checkpoint("lab-monitor-01")["last_sequence"] == 1


def test_partial_collection_finishes_without_committing_or_removing_assets(tmp_path):
    store = MonitoringStore(tmp_path)
    _baseline(store)
    queue, queued, lease = _enqueue_and_lease(store, max_requests=1)

    result = run_next_monitoring_cycle(
        queue=queue,
        monitoring_id="lab-monitor-01",
        owner_id="operator-a",
        lease_token=lease["lease_token"],
        scope=_scope(),
        now_epoch=1767225602,
        resolve=lambda name: ["10.0.0.5"],
        probe=lambda *args, **kwargs: {
            "open": True,
            "scheme": "http",
            "status": 200,
        },
        pace=lambda: None,
        observed_at="2026-01-01T00:00:03Z",
    )

    assert result is not None
    assert result["run_id"] == queued["run_id"]
    assert result["state"] == "partial"
    assert result["outcome"]["completeness"] == "partial"
    assert result["outcome"]["removals_actionable"] is False
    assert store.get_checkpoint("lab-monitor-01")["last_sequence"] == 1


def test_recovery_reuses_staged_candidate_without_recollecting(tmp_path):
    store = MonitoringStore(tmp_path)
    previous = _baseline(store)
    queue, queued, first_lease = _enqueue_and_lease(store, seconds=3)
    graph = TypedAssetGraph()
    graph.add_asset("host", "app.example.test")
    graph.add_asset("ip", "10.0.0.5")
    snapshot = build_snapshot(
        monitoring_id="lab-monitor-01",
        sequence=2,
        observed_at="2026-01-01T00:00:03Z",
        target="app.example.test",
        graph=graph,
        scope=_scope(),
    )
    diff = compare_snapshots(previous, snapshot, scope=_scope())
    claimed = queue.claim_next(
        "lab-monitor-01",
        "operator-a",
        first_lease["lease_token"],
        now_epoch=1767225602,
    )
    assert claimed is not None
    queue.stage_candidate(
        queued["run_id"],
        "lab-monitor-01",
        "operator-a",
        first_lease["lease_token"],
        {"complete": True, "snapshot": snapshot, "diff": diff},
        now_epoch=1767225602,
    )
    queue.update_progress(
        queued["run_id"],
        "lab-monitor-01",
        "operator-a",
        first_lease["lease_token"],
        ["preflight", "discovery", "normalization", "analysis"],
        {"analysis_complete": True},
        now_epoch=1767225602,
    )

    second_lease = store.acquire_lease(
        "lab-monitor-01",
        "operator-b",
        now_epoch=1767225605,
        lease_seconds=30,
    )
    assert second_lease["acquired"] is True

    def unexpected_collection(**kwargs):
        pytest.fail("a staged candidate must be reused instead of recollected")

    result = run_next_monitoring_cycle(
        queue=queue,
        monitoring_id="lab-monitor-01",
        owner_id="operator-b",
        lease_token=second_lease["lease_token"],
        scope=_scope(),
        now_epoch=1767225606,
        collector=unexpected_collection,
    )

    assert result is not None
    assert result["run"]["state"] == "succeeded"
    assert result["run"]["run_id"] == queued["run_id"]
    assert result["cycle"]["already_committed"] is False
    assert store.get_checkpoint("lab-monitor-01")["last_sequence"] == 2


def test_scope_mismatch_fails_before_invoking_collector(tmp_path):
    store = MonitoringStore(tmp_path)
    _baseline(store)
    queue, queued, lease = _enqueue_and_lease(store)
    calls: list[str] = []

    def collector(**kwargs):
        calls.append("called")
        raise AssertionError("collector must not run under a mismatched scope")

    mismatched_scope = ScopeEnforcer(
        allowed_cidrs=["10.0.0.0/8"],
        allowed_domains=["other.example"],
        ports=[80, 443],
    )
    result = run_next_monitoring_cycle(
        queue=queue,
        monitoring_id="lab-monitor-01",
        owner_id="operator-a",
        lease_token=lease["lease_token"],
        scope=mismatched_scope,
        now_epoch=1767225602,
        collector=collector,
    )

    assert calls == []
    assert result is not None
    assert result["run_id"] == queued["run_id"]
    assert result["state"] == "failed"
    assert result["outcome"]["removals_actionable"] is False
    assert store.get_checkpoint("lab-monitor-01")["last_sequence"] == 1


def test_worker_stops_at_lease_expiry_before_next_collection_operation(tmp_path):
    store = MonitoringStore(tmp_path)
    _baseline(store)
    queue, queued, lease = _enqueue_and_lease(store, seconds=15)
    clock_state = {"value": 0.0}

    def clock():
        return clock_state["value"]

    def collector(**kwargs):
        assert 0 < kwargs["deadline_seconds"] < 10
        kwargs["pace"]()
        clock_state["value"] += 16.0
        kwargs["pace"]()
        pytest.fail("the worker must stop before the next collection operation")

    with pytest.raises(ValueError, match="lease has expired"):
        run_next_monitoring_cycle(
            queue=queue,
            monitoring_id="lab-monitor-01",
            owner_id="operator-a",
            lease_token=lease["lease_token"],
            scope=_scope(),
            now_epoch=1767225602,
            clock=clock,
            collector=collector,
        )

    assert queue.get_run(queued["run_id"])["state"] == "running"
    assert store.get_checkpoint("lab-monitor-01")["last_sequence"] == 1
