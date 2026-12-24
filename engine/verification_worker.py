"""One-shot, scope-bound executor for independently attributable verification.

This module executes at most one already-enqueued child task. It never creates
verification requests, changes parent snapshots, adjudicates conflicts, or
schedules recurring work. The parent remains the sole aggregation authority.
"""

from __future__ import annotations  # noqa: I001

import hashlib
import math
import uuid
from collections.abc import Callable
from dataclasses import asdict
from time import monotonic, sleep
from typing import Any

import core.scope as core_scope
import engine.monitoring as monitoring
from engine.monitoring_collector import collect_authorized_assets
from engine.monitoring_store import _canonical_json
from engine.verification_contracts import (
    EvidenceObservation,
    ObservationContext,
    VerificationExecution,
    VerificationResult,
)
from engine.request_governance import (
    RequestBudget,
    RequestGovernanceBackend,
    SQLiteRequestGovernance,
    make_reservation_id,
)
from engine.verification_lineage import validate_source_observation_ids
from engine.verification_queue import VerificationQueue
from engine.worker_budgets import WorkerCancelledError, WorkerCancellationToken
from modules.discovery.assets import CollectionDeadlineExceeded


Collector = Callable[..., dict[str, Any]]


def _required_text(request: dict[str, Any], name: str) -> str:
    value = request.get(name)
    if not isinstance(value, str) or not value.strip() or len(value.strip()) > 256:
        raise ValueError(
            f"verification request requires a non-empty {name} "
            "of at most 256 characters"
        )
    return value.strip()


def _bounded_int(
    request: dict[str, Any], name: str, default: int, minimum: int, maximum: int
) -> int:
    value = request.get(name, default)
    if (
        isinstance(value, bool)
        or not isinstance(value, int)
        or not minimum <= value <= maximum
    ):
        raise ValueError(f"{name} must be between {minimum} and {maximum}")
    return value


def _bounded_timeout(request: dict[str, Any]) -> float:
    value = request.get("timeout", 2.0)
    if (
        isinstance(value, bool)
        or not isinstance(value, (int, float))
        or not math.isfinite(value)
        or not 0.1 <= value <= 5.0
    ):
        raise ValueError("timeout must be between 0.1 and 5 seconds")
    return float(value)


def _bounded_web_ports(request: dict[str, Any]) -> list[int] | None:
    value = request.get("web_ports")
    if value is None:
        return None
    if (
        not isinstance(value, list)
        or not value
        or len(value) > 16
        or any(
            isinstance(port, bool)
            or not isinstance(port, int)
            or not 1 <= port <= 65535
            for port in value
        )
    ):
        raise ValueError("web_ports must contain 1 to 16 valid TCP ports")
    if len(set(value)) != len(value):
        raise ValueError("web_ports must not contain duplicates")
    return value


def _source_ids(request: dict[str, Any]) -> tuple[str, ...]:
    values = request.get("source_observation_ids")
    if (
        not isinstance(values, list)
        or not values
        or any(not isinstance(value, str) or not value.strip() for value in values)
    ):
        raise ValueError("source_observation_ids must be a non-empty list of IDs")
    if len(values) > 10 or any(len(value.strip()) > 128 for value in values):
        raise ValueError(
            "source_observation_ids is limited to 10 IDs of at most 128 characters"
        )
    normalized = tuple(value.strip() for value in values)
    if len(set(normalized)) != len(normalized):
        raise ValueError("source_observation_ids must be unique")
    return normalized


def run_next_verification_task(
    *,
    queue: VerificationQueue,
    monitoring_id: str,
    worker_id: str,
    scope: core_scope.ScopeEnforcer,
    now_epoch: int | float,
    clock: Callable[[], float] = monotonic,
    collector: Collector = collect_authorized_assets,
    resolve: Callable[..., Any] | None = None,
    probe: Callable[..., dict[str, Any]] | None = None,
    pace: Callable[[], None] | None = None,
    host_request_gate: Callable[[str, float], None] | None = None,
    parent_run_id: str | None = None,
    cancellation: WorkerCancellationToken | None = None,
    request_governance: RequestGovernanceBackend | None = None,
    request_budget: RequestBudget | None = None,
) -> dict[str, Any] | None:
    """Claim and execute no more than one explicitly queued verification task.

    The exact staged parent candidate and its digest are mandatory inputs.
    Scope, child lease, parent lease, and fencing generation are revalidated
    before collection, at every pacing/network boundary, and before evidence
    persistence/completion. The observation is append-only and the returned
    status remains UNRESOLVED for parent-owned aggregation.

    When a cancellation token is supplied it is checked before every pacing
    and host-request boundary. After cancellation no DNS/probe callback runs;
    the claimed task stays recoverable under its lease fence instead of being
    completed as an error or consuming an attempt.
    """
    if not isinstance(queue, VerificationQueue):
        raise TypeError("queue must be a VerificationQueue")
    if not isinstance(scope, core_scope.ScopeEnforcer):
        raise TypeError("scope must be an explicit ScopeEnforcer")
    if not callable(clock) or not callable(collector):
        raise TypeError("clock and collector must be callable")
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
    if request_governance is not None and collector is not collect_authorized_assets:
        raise ValueError(
            "distributed request governance requires the standard scope-bound collector"
        )
    if (request_governance is None) != (request_budget is None):
        raise ValueError(
            "request_governance and request_budget must be supplied together"
        )
    if request_governance is not None and host_request_gate is not None:
        raise ValueError(
            "custom host_request_gate cannot be combined with request_governance"
        )
    if request_governance is None and host_request_gate is None:
        request_governance = SQLiteRequestGovernance(queue.store)
        request_budget = RequestBudget(
            namespace=f"local-{hashlib.sha256(str(monitoring_id).encode()).hexdigest()[:16]}",
            global_min_interval_seconds=0.0,
            host_min_interval_seconds=0.1,
        )
    if request_governance is not None and (
        not callable(getattr(request_governance, "reserve", None))
        or not isinstance(request_budget, RequestBudget)
    ):
        raise TypeError("request governance requires a backend and RequestBudget")

    clock_started = clock()

    def current_epoch() -> float:
        elapsed = clock() - clock_started
        if not math.isfinite(elapsed) or elapsed < 0:
            raise ValueError("monotonic clock moved backwards")
        return float(now_epoch) + elapsed

    task = queue.claim_next(
        monitoring_id,
        worker_id,
        now_epoch=current_epoch(),
        parent_run_id=parent_run_id,
    )
    if task is None:
        return None

    task_id = task["task_id"]
    lease_token = task["lease_token"]
    generation = int(task["fencing_generation"])
    attempt_id = f"{task_id}:{task['attempt_count']}"
    last_pace = [clock_started]
    reservation_counts: dict[str, int] = {}

    def guarded_pace() -> None:
        if cancellation is not None:
            cancellation.raise_if_cancelled()
        queue.assert_active(
            task_id,
            worker_id,
            lease_token,
            generation,
            now_epoch=current_epoch(),
        )
        if pace is not None:
            pace()
        else:
            delay = 0.1 - (clock() - last_pace[0])
            if delay > 0:
                sleep(delay)
        last_pace[0] = clock()
        queue.assert_active(
            task_id,
            worker_id,
            lease_token,
            generation,
            now_epoch=current_epoch(),
        )

    def finish_unresolved(
        rationale: str, error_type: str | None = None
    ) -> dict[str, Any]:
        queue.assert_active(
            task_id,
            worker_id,
            lease_token,
            generation,
            now_epoch=current_epoch(),
        )
        result = {
            "status": "unresolved",
            "rationale_code": rationale,
            "source_observation_ids": task["request"].get("source_observation_ids", []),
            "verification_observation_id": None,
        }
        if error_type is not None:
            result["error_type"] = error_type
        return queue.complete(
            task_id,
            worker_id,
            lease_token,
            generation,
            result,
            now_epoch=current_epoch(),
        )

    try:
        request = task["request"]
        if not isinstance(request, dict):
            raise ValueError("verification request must be an object")
        candidate_digest = _required_text(request, "candidate_digest")
        if len(candidate_digest) != 64 or any(
            char not in "0123456789abcdef" for char in candidate_digest
        ):
            raise ValueError("candidate_digest must be a lowercase SHA-256 digest")
        target = _required_text(request, "target")
        source_ids = _source_ids(request)
        trigger = _required_text(request, "trigger")
        source_id = _required_text(request, "source_id")
        vantage_id = _required_text(request, "vantage_id")
        method = _required_text(request, "method")
        address_family = _required_text(request, "address_family")
        if trigger not in {"material_conflict", "low_confidence", "high_risk_policy"}:
            raise ValueError("unsupported verification trigger")
        if address_family not in {"ipv4", "ipv6", "dns", "http", "tls", "other"}:
            raise ValueError("unsupported address_family")

        candidate = queue.load_parent_candidate(
            task_id,
            worker_id,
            lease_token,
            generation,
            now_epoch=current_epoch(),
        )
        if candidate["candidate_digest"] != candidate_digest:
            raise ValueError(
                "verification request references a different parent candidate"
            )
        snapshot = candidate["snapshot"]
        monitoring.validate_snapshot(snapshot, scope=scope)
        if (
            snapshot["scope_fingerprint"] != task["scope_fingerprint"]
            or snapshot["target"] != target
        ):
            raise ValueError(
                "verification target or scope differs from parent candidate"
            )
        scope.check(target)
        checkpoint = queue.store.get_checkpoint(monitoring_id)
        if checkpoint is None:
            raise ValueError("parent monitoring baseline does not exist")
        baseline_snapshot = queue.store.load_snapshot(
            monitoring_id, int(checkpoint["last_sequence"])
        )
        monitoring.validate_snapshot(baseline_snapshot, scope=scope)
        source_evidence_refs = validate_source_observation_ids(
            [baseline_snapshot, snapshot], source_ids
        )

        max_hosts = _bounded_int(request, "max_hosts", 10, 1, 20)
        max_requests = _bounded_int(request, "max_requests", 40, 1, 100)
        timeout = _bounded_timeout(request)
        web_ports = _bounded_web_ports(request)
        seeds = request.get("seeds")
        if seeds is not None and (
            not isinstance(seeds, list)
            or len(seeds) > max_hosts
            or any(not isinstance(seed, str) or not seed.strip() for seed in seeds)
        ):
            raise ValueError(
                "seeds must be a list of at most max_hosts non-empty names"
            )

        expiry = queue.assert_active(
            task_id,
            worker_id,
            lease_token,
            generation,
            now_epoch=current_epoch(),
        )
        requested_deadline = request.get("deadline_seconds", 15.0)
        if (
            isinstance(requested_deadline, bool)
            or not isinstance(requested_deadline, (int, float))
            or not math.isfinite(requested_deadline)
            or not 0.1 <= requested_deadline <= 30
        ):
            raise ValueError("deadline_seconds must be between 0.1 and 30 seconds")
        remaining = expiry - current_epoch()
        collection_budget = min(float(requested_deadline), remaining - 2.0)
        if collection_budget < 0.1:
            raise ValueError(
                "child and parent leases leave insufficient verification time"
            )

        collector_kwargs: dict[str, Any] = {
            "scope": scope,
            "target": target,
            "seeds": seeds,
            "max_hosts": max_hosts,
            "max_requests": max_requests,
            "web_ports": web_ports,
            "timeout": timeout,
            "deadline_seconds": collection_budget,
            "clock": clock,
            "resolve": resolve,
            "probe": probe,
            "pace": guarded_pace,
            "reference": f"verification:{monitoring_id}:{task_id}:{attempt_id}",
        }
        if collector is collect_authorized_assets:

            def guarded_host_request(host: str, deadline: float) -> None:
                if cancellation is not None:
                    cancellation.raise_if_cancelled()
                queue.assert_active(
                    task_id,
                    worker_id,
                    lease_token,
                    generation,
                    now_epoch=current_epoch(),
                )
                if host_request_gate is not None:
                    host_request_gate(host, deadline)
                else:
                    if request_governance is None or request_budget is None:
                        raise RuntimeError("request governance was not configured")
                    ordinal = reservation_counts.get(host, 0)
                    reservation_counts[host] = ordinal + 1
                    reservation_id = make_reservation_id(
                        "verification", monitoring_id, task_id, host, ordinal
                    )
                    reservation = request_governance.reserve(
                        reservation_id,
                        host,
                        request_budget,
                        now_monotonic=clock(),
                    )
                    delay = reservation.wait_seconds
                    if delay >= deadline - clock():
                        raise CollectionDeadlineExceeded(
                            "request governance reservation exceeds collection deadline"
                        )
                    if delay > 0:
                        sleep(delay)
                if clock() >= deadline:
                    raise CollectionDeadlineExceeded(
                        "collection deadline exceeded while waiting for host request slot"
                    )
                if cancellation is not None:
                    cancellation.raise_if_cancelled()
                queue.assert_active(
                    task_id,
                    worker_id,
                    lease_token,
                    generation,
                    now_epoch=current_epoch(),
                )

            collector_kwargs["host_request_gate"] = guarded_host_request
        collection = collector(**collector_kwargs)
        if not isinstance(collection, dict):
            raise TypeError("verification collector must return an object")
        if collection.get("scope_fingerprint") != task["scope_fingerprint"]:
            raise ValueError("verification collector returned a different scope")
        graph = collection.get("graph")
        if graph is None:
            raise ValueError("verification collector returned no graph")
        graph_document = (
            graph.to_dict() if callable(getattr(graph, "to_dict", None)) else graph
        )
        if not isinstance(graph_document, dict):
            raise TypeError("verification graph must serialize to an object")
        observed_at = collection.get("observed_at")
        if not isinstance(observed_at, str) or not observed_at.strip():
            raise ValueError("verification collector did not return observed_at")

        execution_id = uuid.uuid4().hex
        observation_id = uuid.uuid4().hex
        lease_id = hashlib.sha256(lease_token.encode("ascii")).hexdigest()
        context = ObservationContext(
            observed_at=observed_at,
            worker_id=worker_id,
            source_id=source_id,
            vantage_id=vantage_id,
            method=method,
            address_family=address_family,
            scope_fingerprint=task["scope_fingerprint"],
        )
        execution = VerificationExecution(
            execution_id=execution_id,
            parent_task_id=task_id,
            attempt_id=attempt_id,
            worker_id=worker_id,
            lease_id=lease_id,
            fencing_generation=generation,
            scope_fingerprint=task["scope_fingerprint"],
            trigger=trigger,
            source_observation_ids=source_ids,
        )
        collection_document = {
            "observed_at": observed_at,
            "complete": collection.get("complete") is True,
            "completeness": collection.get("completeness", "partial"),
            "termination_reasons": collection.get("termination_reasons", []),
            "dns_observations": collection.get("dns_observations", {}),
            "graph": graph_document,
        }
        observation_core = {
            "task_id": task_id,
            "parent_run_id": task["parent_run_id"],
            "monitoring_id": monitoring_id,
            "candidate_digest": candidate_digest,
            "scope_fingerprint": task["scope_fingerprint"],
            "execution_id": execution_id,
            "attempt_id": attempt_id,
            "execution": asdict(execution),
            "context": asdict(context),
            "source_evidence_refs": source_evidence_refs,
            "collection": collection_document,
        }
        evidence_digest = hashlib.sha256(
            _canonical_json(observation_core).encode("utf-8")
        ).hexdigest()
        evidence = EvidenceObservation(
            observation_id=observation_id,
            parent_task_id=task_id,
            context=context,
            evidence_digest=evidence_digest,
        )
        observation_document = {
            **observation_core,
            "evidence": asdict(evidence),
        }
        recorded = queue.record_observation(
            task_id,
            worker_id,
            lease_token,
            generation,
            attempt_id=attempt_id,
            execution_id=execution_id,
            observation_id=observation_id,
            observation=observation_document,
            now_epoch=current_epoch(),
        )
        complete = collection.get("complete") is True
        result = VerificationResult(
            execution_id=execution_id,
            source_observation_ids=source_ids,
            verification_observation_id=observation_id,
            status="unresolved",
            rationale_code=(
                "awaiting_parent_aggregation"
                if complete
                else "partial_observation_requires_parent_review"
            ),
        )
        return queue.complete(
            task_id,
            worker_id,
            lease_token,
            generation,
            {
                **asdict(result),
                "candidate_digest": candidate_digest,
                "evidence_digest": recorded["evidence_digest"],
                "content_digest": evidence_digest,
                "observation_recorded": recorded["already_recorded"] is False,
                "collection_complete": complete,
            },
            now_epoch=current_epoch(),
        )
    except WorkerCancelledError:
        # Cancellation preserves the lease fence: the claimed task stays
        # recoverable under its lease instead of being completed as an error
        # or consuming an attempt.
        raise
    except (KeyError, TypeError, ValueError, OverflowError) as exc:
        return finish_unresolved(
            "verification_request_or_collection_invalid", type(exc).__name__
        )
    except Exception as exc:
        # Preserve the lease fence: if the parent or child lease has gone stale,
        # finish_unresolved() will itself reject the write rather than masking it.
        return finish_unresolved("verification_execution_failed", type(exc).__name__)


def summarize_parent_verification(
    *,
    queue: VerificationQueue,
    parent_run_id: str,
    candidate_digest: str,
    scope_fingerprint: str,
    parent_snapshots: list[dict[str, Any]],
) -> dict[str, Any]:
    """Build a parent-owned, non-adjudicating summary of child task outcomes.

    Every observation is checked against the exact staged candidate and scope.
    Conflicts and provenance are preserved as references; this function never
    chooses a winner or upgrades an UNRESOLVED child result.
    """
    tasks = queue.list_tasks(parent_run_id)
    task_by_id = {task["task_id"]: task for task in tasks}
    for task_record in tasks:
        if (
            task_record["parent_run_id"] != parent_run_id
            or task_record["scope_fingerprint"] != scope_fingerprint
            or task_record["request"].get("candidate_digest") != candidate_digest
        ):
            raise ValueError("child task is not bound to the current parent candidate")

    observation_summaries: list[dict[str, Any]] = []
    for stored in queue.list_observation_metadata(parent_run_id):
        document = stored["observation"]
        task_id = stored["task_id"]
        matched_task = task_by_id.get(task_id)
        if (
            matched_task is None
            or document.get("candidate_digest") != candidate_digest
            or document.get("scope_fingerprint") != scope_fingerprint
        ):
            raise ValueError(
                "child observation is not bound to the current parent candidate"
            )
        context = document.get("context")
        execution = document.get("execution")
        collection = document.get("collection")
        if (
            not isinstance(context, dict)
            or not isinstance(execution, dict)
            or not isinstance(collection, dict)
        ):
            raise ValueError("child observation is missing required provenance")
        observation_evidence = document.get("evidence")
        if not isinstance(observation_evidence, dict):
            raise ValueError("child observation is missing its evidence contract")
        expected_source_ids = _source_ids(matched_task["request"])
        expected_source_refs = validate_source_observation_ids(
            parent_snapshots, expected_source_ids
        )
        if (
            tuple(execution.get("source_observation_ids", ())) != expected_source_ids
            or document.get("source_evidence_refs") != expected_source_refs
        ):
            raise ValueError(
                "child source evidence lineage differs from the parent candidate"
            )
        observation_summaries.append(
            {
                "observation_id": stored["observation_id"],
                "task_id": task_id,
                "attempt_id": stored["attempt_id"],
                "evidence_digest": stored["evidence_digest"],
                "content_digest": observation_evidence.get("evidence_digest"),
                "observed_at": context.get("observed_at"),
                "worker_id": context.get("worker_id"),
                "source_id": context.get("source_id"),
                "vantage_id": context.get("vantage_id"),
                "method": context.get("method"),
                "address_family": context.get("address_family"),
                "source_observation_ids": execution.get("source_observation_ids", []),
                "source_evidence_refs": expected_source_refs,
                "complete": collection.get("complete") is True,
                "completeness": collection.get("completeness", "partial"),
                "termination_reasons": collection.get("termination_reasons", []),
            }
        )

    pending_states = {"queued", "running"}
    pending_count = sum(task["state"] in pending_states for task in tasks)
    completed_count = sum(task["state"] == "completed" for task in tasks)
    if not tasks:
        status = "not_requested"
    elif pending_count:
        status = "pending"
    else:
        status = "unresolved"
    return {
        "status": status,
        "task_count": len(tasks),
        "completed_task_count": completed_count,
        "pending_task_count": pending_count,
        "observation_count": len(observation_summaries),
        "complete_observation_count": sum(
            item["complete"] for item in observation_summaries
        ),
        "partial_observation_count": sum(
            not item["complete"] for item in observation_summaries
        ),
        "tasks": [
            {
                "task_id": task["task_id"],
                "state": task["state"],
                "attempt_count": task["attempt_count"],
                "max_attempts": task["max_attempts"],
                "result_status": (
                    task["result"].get("status")
                    if isinstance(task["result"], dict)
                    else None
                ),
                "rationale_code": (
                    task["result"].get("rationale_code")
                    if isinstance(task["result"], dict)
                    else None
                ),
            }
            for task in tasks
        ],
        "observations": observation_summaries,
        "adjudication": "parent_policy_required",
        "source_independence": "not_inferred_from_labels",
    }
