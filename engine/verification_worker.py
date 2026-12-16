"""One-shot, scope-bound executor for independently attributable verification.

This module executes at most one already-enqueued child task. It never creates
verification requests, changes parent snapshots, adjudicates conflicts, or
schedules recurring work. The parent remains the sole aggregation authority.
"""

from __future__ import annotations

import hashlib
import math
import uuid
from collections.abc import Callable
from dataclasses import asdict
from time import monotonic, sleep
from typing import Any

from core.scope import ScopeEnforcer
from engine import monitoring
from engine.monitoring_collector import collect_authorized_assets
from engine.monitoring_store import _canonical_json
from engine.verification_contracts import (
    EvidenceObservation,
    ObservationContext,
    VerificationExecution,
    VerificationResult,
)
from engine.verification_queue import VerificationQueue


Collector = Callable[..., dict[str, Any]]


def _required_text(request: dict[str, Any], name: str) -> str:
    value = request.get(name)
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"verification request requires {name}")
    return value.strip()


def _source_ids(request: dict[str, Any]) -> tuple[str, ...]:
    values = request.get("source_observation_ids")
    if (
        not isinstance(values, list)
        or not values
        or any(not isinstance(value, str) or not value.strip() for value in values)
    ):
        raise ValueError("source_observation_ids must be a non-empty list of IDs")
    normalized = tuple(value.strip() for value in values)
    if len(set(normalized)) != len(normalized):
        raise ValueError("source_observation_ids must be unique")
    return normalized


def run_next_verification_task(
    *,
    queue: VerificationQueue,
    monitoring_id: str,
    worker_id: str,
    scope: ScopeEnforcer,
    now_epoch: int | float,
    clock: Callable[[], float] = monotonic,
    collector: Collector = collect_authorized_assets,
    resolve: Callable[..., Any] | None = None,
    probe: Callable[..., dict[str, Any]] | None = None,
    pace: Callable[[], None] | None = None,
) -> dict[str, Any] | None:
    """Claim and execute no more than one explicitly queued verification task.

    The exact staged parent candidate and its digest are mandatory inputs.
    Scope, child lease, parent lease, and fencing generation are revalidated
    before collection, at every pacing/network boundary, and before evidence
    persistence/completion. The observation is append-only and the returned
    status remains UNRESOLVED for parent-owned aggregation.
    """
    if not isinstance(queue, VerificationQueue):
        raise TypeError("queue must be a VerificationQueue")
    if not isinstance(scope, ScopeEnforcer):
        raise TypeError("scope must be an explicit ScopeEnforcer")
    if not callable(clock) or not callable(collector):
        raise TypeError("clock and collector must be callable")
    if (
        isinstance(now_epoch, bool)
        or not isinstance(now_epoch, (int, float))
        or not math.isfinite(now_epoch)
    ):
        raise ValueError("now_epoch must be a finite Unix timestamp")

    clock_started = clock()

    def current_epoch() -> float:
        elapsed = clock() - clock_started
        if not math.isfinite(elapsed) or elapsed < 0:
            raise ValueError("monotonic clock moved backwards")
        return float(now_epoch) + elapsed

    last_pace = [clock_started]

    def guarded_pace() -> None:
        queue.assert_active(
            task["task_id"],
            worker_id,
            task["lease_token"],
            task["fencing_generation"],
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
            task["task_id"],
            worker_id,
            task["lease_token"],
            task["fencing_generation"],
            now_epoch=current_epoch(),
        )

    task = queue.claim_next(
        monitoring_id, worker_id, now_epoch=current_epoch()
    )
    if task is None:
        return None

    task_id = task["task_id"]
    lease_token = task["lease_token"]
    generation = int(task["fencing_generation"])
    attempt_id = f"{task_id}:{task['attempt_count']}"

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
            "source_observation_ids": task["request"].get(
                "source_observation_ids", []
            ),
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

        collection = collector(
            scope=scope,
            target=target,
            seeds=request.get("seeds"),
            max_hosts=request.get("max_hosts", 10),
            max_requests=request.get("max_requests", 40),
            web_ports=request.get("web_ports"),
            timeout=request.get("timeout", 2.0),
            deadline_seconds=collection_budget,
            clock=clock,
            resolve=resolve,
            probe=probe,
            pace=guarded_pace,
            reference=f"verification:{monitoring_id}:{task_id}:{attempt_id}",
        )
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
            "execution": asdict(execution),
            "context": asdict(context),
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
                "evidence_digest": evidence_digest,
                "observation_recorded": recorded["already_recorded"] is False,
                "collection_complete": complete,
            },
            now_epoch=current_epoch(),
        )
    except (KeyError, TypeError, ValueError, OverflowError) as exc:
        return finish_unresolved(
            "verification_request_or_collection_invalid", type(exc).__name__
        )
    except Exception as exc:
        # Preserve the lease fence: if the parent or child lease has gone stale,
        # finish_unresolved() will itself reject the write rather than masking it.
        return finish_unresolved("verification_execution_failed", type(exc).__name__)
