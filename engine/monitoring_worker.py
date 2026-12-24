"""Explicit one-shot bridge between the authorized collector and run queue.

This worker claims at most one already-enqueued run. It never creates a
schedule, loops over pending work, or starts recurring collection.
"""

from __future__ import annotations  # noqa: I001

import hashlib
import math
from collections.abc import Callable
from time import monotonic, sleep
from typing import Any

import core.scope as core_scope
import engine.monitoring as monitoring
import engine.monitoring_collector as monitoring_collector
import engine.monitoring_runs as monitoring_runs
import engine.monitoring_store as monitoring_store
import engine.verification_queue as verification_queue
import engine.verification_worker as verification_worker
from engine.dns_resolution import DNSResolution
from engine.monitoring_retry import TransientMonitoringError, retry_delay_seconds
from engine.request_governance import (
    RequestBudget,
    RequestGovernanceBackend,
    SQLiteRequestGovernance,
    make_reservation_id,
)
from engine.verification_lineage import validate_source_observation_ids
from engine.worker_budgets import WorkerCancelledError, WorkerCancellationToken
from modules.discovery.assets import CollectionDeadlineExceeded


Collector = Callable[..., dict[str, Any]]


def run_next_monitoring_cycle(
    *,
    queue: monitoring_runs.MonitoringRunQueue,
    monitoring_id: str,
    owner_id: str,
    lease_token: str,
    scope: core_scope.ScopeEnforcer,
    now_epoch: int | float,
    clock: Callable[[], float] = monotonic,
    collector: Collector = monitoring_collector.collect_authorized_assets,
    resolve: Callable[[str], list[str] | DNSResolution] | None = None,
    probe: Callable[..., dict[str, Any]] | None = None,
    pace: Callable[[], None] | None = None,
    observed_at: str | None = None,
    verification_collector: Collector | None = None,
    verification_resolve: Callable[[str], list[str] | DNSResolution] | None = None,
    verification_probe: Callable[..., dict[str, Any]] | None = None,
    boot_id: str | None = None,
    cancellation: WorkerCancellationToken | None = None,
    request_governance: RequestGovernanceBackend | None = None,
    request_budget: RequestBudget | None = None,
) -> dict[str, Any] | None:
    """Claim and execute no more than one explicitly queued monitoring run.

    A complete collection is normalized into a versioned snapshot, compared
    with the durable checkpoint, staged immutably, and committed through the
    queue's lease-fenced recovery boundary. Partial collection is terminally
    recorded without committing a snapshot or making removals actionable.

    The caller must supply an existing lease and the exact authorization
    policy. This function does not acquire leases, renew credentials, schedule
    work, or perform another run after the claimed run finishes.

    When an OS boot identifier is supplied, it is registered on the shared
    ledger first: a reboot since the last persisted epoch recovers earlier-boot
    leases and requeues interrupted runs before any claim is attempted.

    When a cancellation token is supplied it is checked before every pacing
    and host-request boundary. After cancellation no DNS/probe callback runs;
    the claimed run, its staged candidate, and any child verification task stay
    recoverable under their lease fences instead of being recorded as failed.
    """
    if not isinstance(queue, monitoring_runs.MonitoringRunQueue):
        raise TypeError("queue must be a MonitoringRunQueue")
    if not isinstance(scope, core_scope.ScopeEnforcer):
        raise TypeError("scope must be an explicit ScopeEnforcer")
    if not callable(collector):
        raise TypeError("collector must be callable")
    if not callable(clock):
        raise TypeError("clock must be callable")
    if cancellation is not None and not isinstance(
        cancellation, WorkerCancellationToken
    ):
        raise TypeError("cancellation must be a WorkerCancellationToken")
    if (
        isinstance(now_epoch, bool)
        or not isinstance(now_epoch, (int, float))
        or not math.isfinite(now_epoch)
    ):
        raise ValueError("now_epoch must be a finite Unix timestamp")
    if (
        request_governance is not None
        and collector is not monitoring_collector.collect_authorized_assets
    ):
        raise ValueError(
            "distributed request governance requires the standard scope-bound collector"
        )
    if (request_governance is None) != (request_budget is None):
        raise ValueError(
            "request_governance and request_budget must be supplied together"
        )
    if request_governance is None:
        request_governance = SQLiteRequestGovernance(queue.store)
        request_budget = RequestBudget(
            namespace=f"local-{hashlib.sha256(str(monitoring_id).encode()).hexdigest()[:16]}",
            global_min_interval_seconds=0.0,
            host_min_interval_seconds=0.1,
        )
    if not callable(getattr(request_governance, "reserve", None)) or not isinstance(
        request_budget, RequestBudget
    ):
        raise TypeError("request governance requires a backend and RequestBudget")
    reservation_counts: dict[str, int] = {}

    if boot_id is not None:
        queue.store.register_boot_epoch(boot_id, now_epoch=now_epoch)

    clock_started = clock()

    def current_epoch() -> float:
        elapsed = clock() - clock_started
        if not math.isfinite(elapsed) or elapsed < 0:
            raise ValueError("monotonic clock moved backwards")
        return float(now_epoch) + elapsed

    last_pace = [clock_started]

    def guarded_host_request(host: str, deadline: float) -> None:
        if cancellation is not None:
            cancellation.raise_if_cancelled()
        queue.assert_lease(
            monitoring_id,
            owner_id,
            lease_token,
            now_epoch=current_epoch(),
        )
        ordinal = reservation_counts.get(host, 0)
        reservation_counts[host] = ordinal + 1
        reservation_id = make_reservation_id(
            "monitoring", monitoring_id, run_id, "resolver", host, ordinal
        )
        if request_governance is None or request_budget is None:
            raise RuntimeError("request governance was not configured")
        reservation = request_governance.reserve(
            reservation_id,
            host,
            request_budget,
            now_monotonic=clock(),
        )
        delay = reservation.wait_seconds
        remaining = deadline - clock()
        if delay >= remaining:
            raise CollectionDeadlineExceeded(
                "request governance reservation exceeds collection deadline"
            )
        if delay > 0:
            sleep(delay)
        if clock() >= deadline:
            raise CollectionDeadlineExceeded(
                "collection deadline exceeded while waiting for request reservation"
            )
        if cancellation is not None:
            cancellation.raise_if_cancelled()
        queue.assert_lease(
            monitoring_id,
            owner_id,
            lease_token,
            now_epoch=current_epoch(),
        )

    def guarded_pace() -> None:
        if cancellation is not None:
            cancellation.raise_if_cancelled()
        queue.assert_lease(
            monitoring_id,
            owner_id,
            lease_token,
            now_epoch=current_epoch(),
        )
        if pace is not None:
            pace()
        else:
            delay = 0.1 - (clock() - last_pace[0])
            if delay > 0:
                sleep(delay)
        last_pace[0] = clock()
        queue.assert_lease(
            monitoring_id,
            owner_id,
            lease_token,
            now_epoch=current_epoch(),
        )

    run = queue.claim_next(
        monitoring_id, owner_id, lease_token, now_epoch=current_epoch()
    )
    if run is None:
        return None

    run_id = run["run_id"]
    payload = run["payload"]
    store: monitoring_store.MonitoringStore = queue.store

    # A staged candidate is the recovery checkpoint. Never collect again when
    # one exists: its exact bytes must be reused after an interrupted commit.
    staged = queue.load_candidate(
        run_id,
        monitoring_id,
        owner_id,
        lease_token,
        now_epoch=current_epoch(),
    )

    if staged is None:
        try:
            checkpoint = store.get_checkpoint(monitoring_id)
            if checkpoint is None:
                raise KeyError("monitoring baseline does not exist")
            previous = store.load_snapshot(
                monitoring_id, int(checkpoint["last_sequence"])
            )
            monitoring.validate_snapshot(previous, scope=scope)

            target = payload.get("target")
            if not isinstance(target, str) or not target.strip():
                raise ValueError("run payload requires a non-empty target")
            if target.strip() != checkpoint["target"]:
                raise ValueError("run target differs from the durable baseline")

            queue.update_progress(
                run_id,
                monitoring_id,
                owner_id,
                lease_token,
                ["preflight"],
                {"baseline_sequence": checkpoint["last_sequence"]},
                now_epoch=current_epoch(),
            )

            lease_expires_at = queue.assert_lease(
                monitoring_id,
                owner_id,
                lease_token,
                now_epoch=current_epoch(),
            )
            requested_deadline = payload.get("deadline_seconds", 45.0)
            if (
                isinstance(requested_deadline, bool)
                or not isinstance(requested_deadline, (int, float))
                or not math.isfinite(requested_deadline)
                or not 0.1 <= requested_deadline <= 3600
            ):
                raise ValueError(
                    "deadline_seconds must be between 0.1 and 3600 seconds"
                )
            lease_remaining = lease_expires_at - current_epoch()
            collection_budget = min(float(requested_deadline), lease_remaining - 5.0)
            if collection_budget < 0.1:
                raise ValueError(
                    "lease does not leave enough time for collection and commit reserve"
                )

            collector_kwargs: dict[str, Any] = {
                "scope": scope,
                "target": target,
                "seeds": payload.get("seeds"),
                "max_hosts": payload.get("max_hosts", 50),
                "max_requests": payload.get("max_requests", 200),
                "web_ports": payload.get("web_ports"),
                "timeout": payload.get("timeout", 3.0),
                "deadline_seconds": collection_budget,
                "clock": clock,
                "resolve": resolve,
                "probe": probe,
                "pace": guarded_pace,
                "observed_at": observed_at,
                "reference": f"monitoring:{monitoring_id}:{run_id}",
            }
            if collector is monitoring_collector.collect_authorized_assets:
                collector_kwargs["host_request_gate"] = guarded_host_request
            collection = collector(**collector_kwargs)
            queue.update_progress(
                run_id,
                monitoring_id,
                owner_id,
                lease_token,
                ["preflight", "discovery"],
                {
                    "collection_completeness": collection.get("completeness"),
                    "termination_reasons": collection.get("termination_reasons", []),
                },
                now_epoch=current_epoch(),
            )

            if collection.get("complete") is not True:
                partial_graph = collection.get("graph")
                queue.update_progress(
                    run_id,
                    monitoring_id,
                    owner_id,
                    lease_token,
                    ["preflight", "discovery", "normalization"],
                    {"snapshot_committed": False},
                    now_epoch=current_epoch(),
                )
                return queue.finish(
                    run_id,
                    monitoring_id,
                    owner_id,
                    lease_token,
                    "partial",
                    "partial",
                    {
                        "target": target,
                        "termination_reasons": collection.get(
                            "termination_reasons", []
                        ),
                        "observed_assets": len(partial_graph.assets)
                        if partial_graph is not None
                        else 0,
                    },
                    now_epoch=current_epoch(),
                )

            graph = collection.get("graph")
            if graph is None:
                raise ValueError("complete collection did not return an asset graph")
            if collection.get("scope_fingerprint") != previous["scope_fingerprint"]:
                raise ValueError("collector authorization differs from baseline")

            snapshot = monitoring.build_snapshot(
                monitoring_id=monitoring_id,
                sequence=int(checkpoint["last_sequence"]) + 1,
                observed_at=collection["observed_at"],
                target=target,
                graph=graph,
                scope=scope,
            )
            diff = monitoring.compare_snapshots(previous, snapshot, scope=scope)
            queue.update_progress(
                run_id,
                monitoring_id,
                owner_id,
                lease_token,
                ["preflight", "discovery", "normalization", "analysis"],
                {
                    "snapshot_sequence": snapshot["sequence"],
                    "graph_asset_count": len(snapshot["graph"]["assets"]),
                    "graph_relationship_count": len(snapshot["graph"]["relationships"]),
                    "diff_event_count": len(diff["events"]),
                },
                now_epoch=current_epoch(),
            )
            queue.stage_candidate(
                run_id,
                monitoring_id,
                owner_id,
                lease_token,
                {"complete": True, "snapshot": snapshot, "diff": diff},
                now_epoch=current_epoch(),
            )
            staged = queue.load_candidate(
                run_id,
                monitoring_id,
                owner_id,
                lease_token,
                now_epoch=current_epoch(),
            )
            if staged is None:
                raise RuntimeError("staged candidate could not be reloaded")
        except WorkerCancelledError:
            # Operator cancellation is not a run failure: the claimed run and
            # any staged candidate stay recoverable under the existing lease
            # fence until the lease expires or reboot recovery requeues them.
            raise
        except Exception as exc:
            # Fail terminally only if no immutable candidate exists. Once a
            # candidate is staged, leave the run recoverable under a new lease.
            try:
                staged_after_error = queue.load_candidate(
                    run_id,
                    monitoring_id,
                    owner_id,
                    lease_token,
                    now_epoch=current_epoch(),
                )
            except Exception:
                raise exc
            if staged_after_error is not None:
                raise exc
            current_run = queue.get_run(run_id)
            if isinstance(exc, TransientMonitoringError) and current_run[
                "completed_steps"
            ] in ([], ["preflight"]):
                return queue.defer_retry(
                    run_id,
                    monitoring_id,
                    owner_id,
                    lease_token,
                    now_epoch=current_epoch(),
                    retry_after_seconds=retry_delay_seconds(run["attempt_count"]),
                    error_type=type(exc).__name__,
                )
            return queue.finish(
                run_id,
                monitoring_id,
                owner_id,
                lease_token,
                "failed",
                "none",
                {"error_type": type(exc).__name__, "stage": "collection_or_analysis"},
                now_epoch=current_epoch(),
            )

    # Candidate presence proves that discovery, normalization, and analysis
    # completed. Reconstructing progress is safe and monotonic after a crash.
    active = queue.get_run(run_id)
    pre_commit_steps = ["preflight", "discovery", "normalization", "analysis"]
    if active["completed_steps"] not in (
        pre_commit_steps,
        [*pre_commit_steps, "commit"],
    ):
        queue.update_progress(
            run_id,
            monitoring_id,
            owner_id,
            lease_token,
            pre_commit_steps,
            {
                "candidate_digest": staged["candidate_digest"],
                "recovered_staged_candidate": bool(run.get("resumed")),
            },
            now_epoch=current_epoch(),
        )

    verification_summary: dict[str, Any] | None = None
    verification_requests = payload.get("verification_requests", [])
    if verification_requests is None:
        verification_requests = []
    if not isinstance(verification_requests, list) or len(verification_requests) > 5:
        raise ValueError("verification_requests must contain at most five tasks")

    if verification_requests:
        child_queue = verification_queue.VerificationQueue(store)
        checkpoint = store.get_checkpoint(monitoring_id)
        if checkpoint is None:
            raise ValueError("parent monitoring baseline does not exist")
        baseline_snapshot = store.load_snapshot(
            monitoring_id, int(checkpoint["last_sequence"])
        )
        monitoring.validate_snapshot(baseline_snapshot, scope=scope)
        parent_snapshots = [baseline_snapshot, staged["snapshot"]]
        candidate_digest = staged["candidate_digest"]
        idempotency_keys: set[str] = set()
        candidate_target = staged["snapshot"]["target"]
        candidate_scope = staged["snapshot"]["scope_fingerprint"]
        for spec in verification_requests:
            if not isinstance(spec, dict):
                raise ValueError("each verification request must be an object")
            idempotency_key = spec.get("idempotency_key")
            request = spec.get("request")
            if (
                not isinstance(idempotency_key, str)
                or not idempotency_key.strip()
                or not isinstance(request, dict)
            ):
                raise ValueError(
                    "each verification request requires idempotency_key and request"
                )
            child_request = dict(request)
            supplied_digest = child_request.get("candidate_digest")
            if supplied_digest not in (None, candidate_digest):
                raise ValueError(
                    "verification request candidate_digest differs from "
                    "staged candidate"
                )
            supplied_target = child_request.get("target", candidate_target)
            if supplied_target != candidate_target:
                raise ValueError(
                    "verification request target differs from staged parent target"
                )
            validate_source_observation_ids(
                parent_snapshots, child_request.get("source_observation_ids")
            )
            child_request["candidate_digest"] = candidate_digest
            child_request["target"] = candidate_target
            if idempotency_key in idempotency_keys:
                raise ValueError("verification request idempotency keys must be unique")
            idempotency_keys.add(idempotency_key)
            max_attempts = spec.get("max_attempts", 1)
            if (
                isinstance(max_attempts, bool)
                or not isinstance(max_attempts, int)
                or not 1 <= max_attempts <= 2
            ):
                raise ValueError("parent verification max_attempts must be 1 or 2")
            child_queue.enqueue(
                parent_run_id=run_id,
                monitoring_id=monitoring_id,
                idempotency_key=idempotency_key,
                scope_fingerprint=candidate_scope,
                request=child_request,
                parent_owner_id=owner_id,
                parent_lease_token=lease_token,
                max_attempts=max_attempts,
                now_epoch=current_epoch(),
            )

        verification_worker_id = payload.get(
            "verification_worker_id", f"verify:{run_id[:16]}"
        )
        if (
            not isinstance(verification_worker_id, str)
            or not verification_worker_id.strip()
            or len(verification_worker_id) > 128
        ):
            raise ValueError("verification_worker_id must be 1 to 128 characters")
        child_collector = (
            verification_collector
            if verification_collector is not None
            else monitoring_collector.collect_authorized_assets
        )
        child_resolver = (
            verification_resolve if verification_resolve is not None else resolve
        )
        child_probe = verification_probe if verification_probe is not None else probe

        for _ in range(len(verification_requests)):
            child_result = verification_worker.run_next_verification_task(
                queue=child_queue,
                monitoring_id=monitoring_id,
                worker_id=verification_worker_id,
                scope=scope,
                now_epoch=current_epoch(),
                clock=clock,
                collector=child_collector,
                resolve=child_resolver,
                probe=child_probe,
                pace=guarded_pace,
                host_request_gate=guarded_host_request,
                parent_run_id=run_id,
                cancellation=cancellation,
            )
            if child_result is None:
                break

        verification_summary = verification_worker.summarize_parent_verification(
            queue=child_queue,
            parent_run_id=run_id,
            candidate_digest=candidate_digest,
            scope_fingerprint=candidate_scope,
            parent_snapshots=parent_snapshots,
        )
        if verification_summary["pending_task_count"]:
            raise RuntimeError(
                "parent verification tasks remain pending; staged candidate "
                "is recoverable"
            )
        if active["completed_steps"] == pre_commit_steps:
            queue.update_progress(
                run_id,
                monitoring_id,
                owner_id,
                lease_token,
                pre_commit_steps,
                {
                    "verification_status": verification_summary["status"],
                    "verification_task_count": verification_summary["task_count"],
                    "verification_observation_count": verification_summary[
                        "observation_count"
                    ],
                },
                now_epoch=current_epoch(),
            )

    result_payload = {
        "target": staged["snapshot"]["target"],
        "snapshot_sequence": staged["snapshot"]["sequence"],
        "observed_assets": len(staged["snapshot"]["graph"]["assets"]),
        "diff_events": len(staged["diff"]["events"]),
    }
    if verification_summary is not None:
        result_payload["verification"] = verification_summary

    return queue.commit_staged_candidate(
        run_id,
        monitoring_id,
        owner_id,
        lease_token,
        scope=scope,
        now_epoch=current_epoch(),
        clock=clock,
        result=result_payload,
    )
