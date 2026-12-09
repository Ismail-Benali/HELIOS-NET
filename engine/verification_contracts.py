"""Immutable contracts for conditional multi-worker evidence verification.

This module defines data boundaries only. It deliberately does not decide
whether observations conflict or which observation is correct.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime


@dataclass(frozen=True, slots=True)
class ObservationContext:
    """Provenance needed to compare observations without losing their context."""

    observed_at: str
    worker_id: str
    source_id: str
    vantage_id: str
    method: str
    address_family: str
    scope_fingerprint: str

    def __post_init__(self) -> None:
        for name in (
            "worker_id",
            "source_id",
            "vantage_id",
            "method",
            "scope_fingerprint",
        ):
            value = getattr(self, name)
            if not isinstance(value, str) or not value.strip():
                raise ValueError(f"{name} must be a non-empty string")
        if self.address_family not in {"ipv4", "ipv6", "dns", "http", "tls", "other"}:
            raise ValueError("unsupported address_family")
        try:
            parsed = datetime.fromisoformat(self.observed_at.replace("Z", "+00:00"))
        except (AttributeError, ValueError) as exc:
            raise ValueError("observed_at must be an ISO-8601 timestamp") from exc
        if parsed.tzinfo is None or parsed.utcoffset() is None:
            raise ValueError("observed_at must include a timezone offset")


@dataclass(frozen=True, slots=True)
class EvidenceObservation:
    """An immutable worker observation; payload is represented by a stable digest."""

    observation_id: str
    parent_task_id: str
    context: ObservationContext
    evidence_digest: str

    def __post_init__(self) -> None:
        for name in ("observation_id", "parent_task_id", "evidence_digest"):
            value = getattr(self, name)
            if not isinstance(value, str) or not value.strip():
                raise ValueError(f"{name} must be a non-empty string")


@dataclass(frozen=True, slots=True)
class VerificationExecution:
    """A child execution; it never replaces or mutates its parent observations."""

    execution_id: str
    parent_task_id: str
    attempt_id: str
    worker_id: str
    lease_id: str
    fencing_generation: int
    scope_fingerprint: str
    trigger: str
    source_observation_ids: tuple[str, ...]

    def __post_init__(self) -> None:
        for name in (
            "execution_id",
            "parent_task_id",
            "attempt_id",
            "worker_id",
            "lease_id",
            "scope_fingerprint",
        ):
            value = getattr(self, name)
            if not isinstance(value, str) or not value.strip():
                raise ValueError(f"{name} must be a non-empty string")
        if self.trigger not in {"material_conflict", "low_confidence", "high_risk_policy"}:
            raise ValueError("unsupported verification trigger")
        if (
            isinstance(self.fencing_generation, bool)
            or not isinstance(self.fencing_generation, int)
            or self.fencing_generation < 1
        ):
            raise ValueError("fencing_generation must be a positive integer")
        if not self.source_observation_ids:
            raise ValueError("verification must reference source observations")
        if len(set(self.source_observation_ids)) != len(self.source_observation_ids):
            raise ValueError("source observation IDs must be unique")


@dataclass(frozen=True, slots=True)
class VerificationResult:
    """Outcome references originals and new evidence; it does not overwrite them."""

    execution_id: str
    source_observation_ids: tuple[str, ...]
    verification_observation_id: str | None
    status: str
    rationale_code: str

    def __post_init__(self) -> None:
        if not self.execution_id.strip():
            raise ValueError("execution_id must be non-empty")
        if self.status not in {"confirmed", "contradicted", "unresolved"}:
            raise ValueError("status must be confirmed, contradicted, or unresolved")
        if not self.rationale_code.strip():
            raise ValueError("rationale_code must be non-empty")
        if not self.source_observation_ids:
            raise ValueError("source observations are required")
        if self.status == "unresolved" and self.verification_observation_id is not None:
            raise ValueError("unresolved results cannot claim a confirming observation")
        if self.status != "unresolved" and not self.verification_observation_id:
            raise ValueError("resolved results require a verification observation")
