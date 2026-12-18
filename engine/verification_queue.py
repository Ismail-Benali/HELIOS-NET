"""Durable, bounded child queue for conditional evidence verification.

Verification work has its own task leases and fencing generations. It shares
the monitoring SQLite database, but never borrows or mutates the parent
monitoring lease, snapshot, checkpoint, or commit state. This module schedules
work only; it performs no network operations and makes no evidence decision.
"""

from __future__ import annotations

import hashlib
import json
import math
import secrets
import uuid
from typing import Any

from engine.monitoring_runs import MonitoringRunQueue, _timestamp
from engine.monitoring_store import (
    MonitoringStore,
    _canonical_json,
    _reject_inline_credentials,
    _validate_monitoring_id,
)

_MAX_REQUEST_BYTES = 65536
_MAX_RESULT_BYTES = 65536
_MAX_ATTEMPTS = 5
_MAX_ACTIVE_CHILD_WORKERS = 4


def _digest(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


class VerificationQueue:
    """A bounded child-task queue with per-task leases and stale-worker fencing.

    The parent run must be actively claimed under its current monitoring lease
    when a task is enqueued. Child claims use independent random lease tokens
    and monotonically increasing fencing generations. A SQLite transaction
    enforces a global pending ceiling and at most four active child workers;
    each worker may own only one live child lease. Observation retention is
    operator-invoked and dry-run by default.
    """

    def __init__(
        self,
        store: MonitoringStore,
        *,
        max_pending_per_monitoring: int = 100,
        max_pending_global: int = 500,
    ) -> None:
        if (
            isinstance(max_pending_per_monitoring, bool)
            or not isinstance(max_pending_per_monitoring, int)
            or not 1 <= max_pending_per_monitoring <= 10000
        ):
            raise ValueError("max_pending_per_monitoring must be between 1 and 10000")
        if (
            isinstance(max_pending_global, bool)
            or not isinstance(max_pending_global, int)
            or not 1 <= max_pending_global <= 500
        ):
            raise ValueError("max_pending_global must be between 1 and 500")
        self.store = store
        # Ensure the parent run table exists before creating its foreign key.
        MonitoringRunQueue(store)
        self.max_pending_per_monitoring = max_pending_per_monitoring
        self.max_pending_global = max_pending_global
        with self.store._session() as connection:
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS verification_tasks (
                    task_id TEXT PRIMARY KEY,
                    monitoring_id TEXT NOT NULL,
                    parent_run_id TEXT NOT NULL,
                    idempotency_key TEXT NOT NULL,
                    scope_fingerprint TEXT NOT NULL,
                    request_json TEXT NOT NULL,
                    state TEXT NOT NULL CHECK (
                        state IN ('queued', 'running', 'completed', 'failed', 'cancelled')
                    ),
                    attempt_count INTEGER NOT NULL DEFAULT 0 CHECK (attempt_count >= 0),
                    max_attempts INTEGER NOT NULL CHECK (max_attempts BETWEEN 1 AND 5),
                    lease_owner TEXT,
                    lease_token_hash TEXT,
                    lease_expires_at REAL,
                    fencing_generation INTEGER NOT NULL DEFAULT 0
                        CHECK (fencing_generation >= 0),
                    result_json TEXT,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    UNIQUE (parent_run_id, idempotency_key),
                    FOREIGN KEY (monitoring_id)
                        REFERENCES monitoring_state(monitoring_id),
                    FOREIGN KEY (parent_run_id)
                        REFERENCES monitoring_runs(run_id)
                )
                """
            )
            connection.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_verification_tasks_queue
                ON verification_tasks(monitoring_id, state, created_at, task_id)
                """
            )

            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS verification_observations (
                    observation_id TEXT PRIMARY KEY,
                    task_id TEXT NOT NULL,
                    parent_run_id TEXT NOT NULL,
                    monitoring_id TEXT NOT NULL,
                    attempt_id TEXT NOT NULL,
                    execution_id TEXT NOT NULL,
                    evidence_digest TEXT NOT NULL,
                    observation_json TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    UNIQUE (task_id, attempt_id),
                    FOREIGN KEY (task_id) REFERENCES verification_tasks(task_id)
                )
                """
            )
            connection.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_verification_observations_parent
                ON verification_observations(parent_run_id, created_at, observation_id)
                """
            )

    def _retire_inactive_parent_tasks(
        self, connection: Any, now_text: str, now_epoch: int | float
    ) -> int:
        """Retire orphaned work across every monitoring before global accounting.

        The global queue/worker limits span the shared database, so cleanup
        must span it too; otherwise stale tasks from another monitoring can
        consume global capacity indefinitely.
        """
        rows = connection.execute(
            """
            SELECT * FROM verification_tasks
            WHERE state IN ('queued', 'running')
            """
        ).fetchall()
        retired = 0
        for row in rows:
            if self._parent_is_active(connection, row, float(now_epoch)):
                continue
            cursor = connection.execute(
                """
                UPDATE verification_tasks
                SET state = 'cancelled', updated_at = ?, lease_owner = NULL,
                    lease_token_hash = NULL, lease_expires_at = NULL
                WHERE task_id = ? AND state IN ('queued', 'running')
                """,
                (now_text, row["task_id"]),
            )
            retired += max(0, int(cursor.rowcount))
        return retired

    def enqueue(
        self,
        *,
        parent_run_id: str,
        monitoring_id: str,
        idempotency_key: str,
        scope_fingerprint: str,
        request: dict[str, Any],
        parent_owner_id: str,
        parent_lease_token: str,
        now_epoch: int | float,
        max_attempts: int = 3,
    ) -> dict[str, Any]:
        """Create an idempotent child request under a currently owned parent run."""
        monitoring_id = _validate_monitoring_id(monitoring_id)
        if not isinstance(parent_run_id, str) or not parent_run_id.strip():
            raise ValueError("parent_run_id must be non-empty")
        if not isinstance(idempotency_key, str) or not idempotency_key.strip():
            raise ValueError("idempotency_key must be non-empty")
        _reject_inline_credentials(idempotency_key)
        if not isinstance(scope_fingerprint, str) or not scope_fingerprint.strip():
            raise ValueError("scope_fingerprint must be non-empty")
        if not isinstance(request, dict):
            raise TypeError("request must be an object")
        _reject_inline_credentials(request)
        if (
            isinstance(max_attempts, bool)
            or not isinstance(max_attempts, int)
            or not 1 <= max_attempts <= _MAX_ATTEMPTS
        ):
            raise ValueError(f"max_attempts must be between 1 and {_MAX_ATTEMPTS}")
        request_json = _canonical_json(request)
        if len(request_json.encode("utf-8")) > _MAX_REQUEST_BYTES:
            raise ValueError("verification request exceeds the 64 KiB limit")
        now_text = _timestamp(now_epoch)
        queue = MonitoringRunQueue(self.store)
        with self.store._session() as connection:
            connection.execute("BEGIN IMMEDIATE")
            try:
                queue._require_lease(
                    connection,
                    monitoring_id,
                    parent_owner_id,
                    parent_lease_token,
                    now_epoch,
                )
                parent = connection.execute(
                    """
                    SELECT state, claimed_owner, claimed_lease_hash
                    FROM monitoring_runs
                    WHERE run_id = ? AND monitoring_id = ?
                    """,
                    (parent_run_id, monitoring_id),
                ).fetchone()
                if parent is None:
                    raise KeyError("parent monitoring run does not exist")
                if (
                    parent["state"] != "running"
                    or parent["claimed_owner"] != parent_owner_id.strip()
                    or parent["claimed_lease_hash"] != _digest(parent_lease_token)
                ):
                    raise ValueError("parent run is not owned by the supplied lease")
                state = connection.execute(
                    "SELECT scope_fingerprint FROM monitoring_state WHERE monitoring_id = ?",
                    (monitoring_id,),
                ).fetchone()
                if state is None or state["scope_fingerprint"] != scope_fingerprint:
                    raise ValueError("verification scope does not match parent scope")
                existing = connection.execute(
                    """
                    SELECT * FROM verification_tasks
                    WHERE parent_run_id = ? AND idempotency_key = ?
                    """,
                    (parent_run_id, idempotency_key.strip()),
                ).fetchone()
                if existing is not None:
                    if (
                        existing["request_json"] != request_json
                        or existing["scope_fingerprint"] != scope_fingerprint
                    ):
                        raise ValueError(
                            "idempotency key reused with different request"
                        )
                    connection.commit()
                    return self._row_to_dict(existing)
                self._retire_inactive_parent_tasks(
                    connection, now_text, float(now_epoch)
                )
                count = connection.execute(
                    """
                    SELECT COUNT(*) AS count FROM verification_tasks
                    WHERE monitoring_id = ? AND state IN ('queued', 'running')
                    """,
                    (monitoring_id,),
                ).fetchone()["count"]
                if count >= self.max_pending_per_monitoring:
                    raise OverflowError("verification queue is at capacity")
                global_count = connection.execute(
                    """
                    SELECT COUNT(*) AS count FROM verification_tasks
                    WHERE state IN ('queued', 'running')
                    """
                ).fetchone()["count"]
                if global_count >= self.max_pending_global:
                    raise OverflowError("global verification queue is at capacity")
                task_id = uuid.uuid4().hex
                connection.execute(
                    """
                    INSERT INTO verification_tasks (
                        task_id, monitoring_id, parent_run_id, idempotency_key,
                        scope_fingerprint, request_json, state, attempt_count,
                        max_attempts, created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, 'queued', 0, ?, ?, ?)
                    """,
                    (
                        task_id,
                        monitoring_id,
                        parent_run_id,
                        idempotency_key.strip(),
                        scope_fingerprint,
                        request_json,
                        max_attempts,
                        now_text,
                        now_text,
                    ),
                )
                row = connection.execute(
                    "SELECT * FROM verification_tasks WHERE task_id = ?", (task_id,)
                ).fetchone()
                connection.commit()
                return self._row_to_dict(row)
            except Exception:
                connection.rollback()
                raise

    @staticmethod
    def _row_to_dict(row: Any) -> dict[str, Any]:
        return {
            "task_id": row["task_id"],
            "monitoring_id": row["monitoring_id"],
            "parent_run_id": row["parent_run_id"],
            "idempotency_key": row["idempotency_key"],
            "scope_fingerprint": row["scope_fingerprint"],
            "request": json.loads(row["request_json"]),
            "state": row["state"],
            "attempt_count": row["attempt_count"],
            "max_attempts": row["max_attempts"],
            "lease_owner": row["lease_owner"],
            "lease_expires_at": row["lease_expires_at"],
            "fencing_generation": row["fencing_generation"],
            "result": json.loads(row["result_json"])
            if row["result_json"] is not None
            else None,
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
        }

    @staticmethod
    def _parent_lease_expiry(
        connection: Any, task_row: Any, now_epoch: int | float
    ) -> float | None:
        """Return the live parent lease expiry, or None when the parent is inactive."""
        parent = connection.execute(
            """
            SELECT r.state, r.claimed_owner, r.claimed_lease_hash,
                   l.owner_id AS lease_owner, l.lease_token AS lease_token,
                   l.expires_at AS lease_expires_at
            FROM monitoring_runs AS r
            LEFT JOIN monitoring_leases AS l
              ON l.monitoring_id = r.monitoring_id
            WHERE r.run_id = ? AND r.monitoring_id = ?
            """,
            (task_row["parent_run_id"], task_row["monitoring_id"]),
        ).fetchone()
        if parent is None or parent["state"] != "running":
            return None
        candidate = connection.execute(
            """
            SELECT committed FROM monitoring_run_candidates
            WHERE run_id = ? AND monitoring_id = ?
            """,
            (task_row["parent_run_id"], task_row["monitoring_id"]),
        ).fetchone()
        if candidate is not None and bool(candidate["committed"]):
            return None
        token = parent["lease_token"]
        if not isinstance(token, str):
            return None
        if (
            parent["claimed_owner"] is None
            or parent["claimed_owner"] != parent["lease_owner"]
            or parent["claimed_lease_hash"]
            != hashlib.sha256(token.encode("ascii")).hexdigest()
            or parent["lease_expires_at"] is None
            or float(parent["lease_expires_at"]) <= float(now_epoch)
        ):
            return None
        return float(parent["lease_expires_at"])

    @classmethod
    def _parent_is_active(
        cls, connection: Any, task_row: Any, now_epoch: int | float
    ) -> bool:
        return cls._parent_lease_expiry(connection, task_row, now_epoch) is not None

    def _require_active_child_lease(
        self,
        connection: Any,
        row: Any,
        worker_id: str,
        lease_token: str,
        fencing_generation: int,
        now_epoch: int | float,
    ) -> None:
        if (
            row["state"] != "running"
            or row["lease_owner"] != worker_id.strip()
            or row["lease_token_hash"] != _digest(lease_token)
            or row["fencing_generation"] != fencing_generation
            or row["lease_expires_at"] is None
            or float(row["lease_expires_at"]) <= float(now_epoch)
        ):
            raise ValueError("verification lease or fencing generation changed")
        if not self._parent_is_active(connection, row, float(now_epoch)):
            raise ValueError(
                "parent monitoring run is no longer active under its current lease"
            )

    def load_parent_candidate(
        self,
        task_id: str,
        worker_id: str,
        lease_token: str,
        fencing_generation: int,
        *,
        now_epoch: int | float,
    ) -> dict[str, Any]:
        """Load the exact immutable parent candidate under the child lease."""
        _timestamp(now_epoch)
        with self.store._session() as connection:
            connection.execute("BEGIN IMMEDIATE")
            try:
                task = connection.execute(
                    "SELECT * FROM verification_tasks WHERE task_id = ?",
                    (task_id,),
                ).fetchone()
                if task is None:
                    raise KeyError("verification task does not exist")
                self._require_active_child_lease(
                    connection,
                    task,
                    worker_id,
                    lease_token,
                    fencing_generation,
                    now_epoch,
                )
                candidate = connection.execute(
                    """
                    SELECT candidate_digest, candidate_json, sequence, committed
                    FROM monitoring_run_candidates
                    WHERE run_id = ? AND monitoring_id = ?
                    """,
                    (task["parent_run_id"], task["monitoring_id"]),
                ).fetchone()
                if candidate is None:
                    raise ValueError("parent run has no immutable staged candidate")
                payload = json.loads(candidate["candidate_json"])
                canonical = _canonical_json(payload)
                actual = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
                if actual != candidate["candidate_digest"]:
                    raise ValueError("parent candidate digest verification failed")
                if (
                    bool(candidate["committed"])
                    or payload.get("complete") is not True
                    or not isinstance(payload.get("snapshot"), dict)
                    or payload["snapshot"].get("scope_fingerprint")
                    != task["scope_fingerprint"]
                ):
                    raise ValueError(
                        "parent candidate is committed, incomplete, or scope-mismatched"
                    )
                connection.commit()
                return {
                    **payload,
                    "candidate_digest": actual,
                    "sequence": candidate["sequence"],
                    "committed": bool(candidate["committed"]),
                }
            except Exception:
                connection.rollback()
                raise

    def record_observation(
        self,
        task_id: str,
        worker_id: str,
        lease_token: str,
        fencing_generation: int,
        *,
        attempt_id: str,
        execution_id: str,
        observation_id: str,
        observation: dict[str, Any],
        now_epoch: int | float,
    ) -> dict[str, Any]:
        """Append one immutable child observation while both leases remain live."""
        for name, value in (
            ("attempt_id", attempt_id),
            ("execution_id", execution_id),
            ("observation_id", observation_id),
        ):
            if not isinstance(value, str) or not value.strip():
                raise ValueError(f"{name} must be non-empty")
        if not isinstance(observation, dict):
            raise TypeError("observation must be an object")
        observation_json = _canonical_json(observation)
        encoded = observation_json.encode("utf-8")
        if len(encoded) > 4 * 1024 * 1024:
            raise ValueError("verification observation exceeds the 4 MiB limit")
        evidence_digest = hashlib.sha256(encoded).hexdigest()
        now_text = _timestamp(now_epoch)
        with self.store._session() as connection:
            connection.execute("BEGIN IMMEDIATE")
            try:
                task = connection.execute(
                    "SELECT * FROM verification_tasks WHERE task_id = ?",
                    (task_id,),
                ).fetchone()
                if task is None:
                    raise KeyError("verification task does not exist")
                self._require_active_child_lease(
                    connection,
                    task,
                    worker_id,
                    lease_token,
                    fencing_generation,
                    now_epoch,
                )
                request = json.loads(task["request_json"])
                execution = observation.get("execution")
                context = observation.get("context")
                evidence = observation.get("evidence")
                execution_sources = (
                    tuple(execution.get("source_observation_ids", ()))
                    if isinstance(execution, dict)
                    else ()
                )
                evidence_core = {
                    key: value
                    for key, value in observation.items()
                    if key != "evidence"
                }
                expected_evidence_digest = hashlib.sha256(
                    _canonical_json(evidence_core).encode("utf-8")
                ).hexdigest()
                if (
                    observation.get("task_id") != task_id
                    or observation.get("parent_run_id") != task["parent_run_id"]
                    or observation.get("monitoring_id") != task["monitoring_id"]
                    or observation.get("scope_fingerprint") != task["scope_fingerprint"]
                    or observation.get("candidate_digest")
                    != request.get("candidate_digest")
                    or observation.get("execution_id") != execution_id
                    or observation.get("attempt_id") != attempt_id
                    or attempt_id != f"{task_id}:{task['attempt_count']}"
                    or not isinstance(execution, dict)
                    or execution.get("execution_id") != execution_id
                    or execution.get("parent_task_id") != task_id
                    or execution.get("attempt_id") != attempt_id
                    or execution.get("worker_id") != worker_id.strip()
                    or execution.get("lease_id") != _digest(lease_token)
                    or execution.get("fencing_generation") != fencing_generation
                    or execution.get("scope_fingerprint") != task["scope_fingerprint"]
                    or execution.get("trigger") != request.get("trigger")
                    or execution_sources
                    != tuple(request.get("source_observation_ids", ()))
                    or not isinstance(context, dict)
                    or context.get("worker_id") != worker_id.strip()
                    or context.get("scope_fingerprint") != task["scope_fingerprint"]
                    or context.get("source_id") != request.get("source_id")
                    or context.get("vantage_id") != request.get("vantage_id")
                    or context.get("method") != request.get("method")
                    or context.get("address_family") != request.get("address_family")
                    or not isinstance(evidence, dict)
                    or evidence.get("observation_id") != observation_id
                    or evidence.get("parent_task_id") != task_id
                    or evidence.get("evidence_digest") != expected_evidence_digest
                ):
                    raise ValueError(
                        "observation provenance, identity, or scope does not match task"
                    )
                existing = connection.execute(
                    """
                    SELECT observation_id, evidence_digest
                    FROM verification_observations
                    WHERE task_id = ? AND attempt_id = ?
                    """,
                    (task_id, attempt_id),
                ).fetchone()
                if existing is not None:
                    if (
                        existing["observation_id"] != observation_id
                        or existing["evidence_digest"] != evidence_digest
                    ):
                        raise ValueError(
                            "attempt already has a different immutable observation"
                        )
                    connection.commit()
                    return {
                        "observation_id": observation_id,
                        "evidence_digest": evidence_digest,
                        "attempt_id": attempt_id,
                        "already_recorded": True,
                    }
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
                        task_id,
                        task["parent_run_id"],
                        task["monitoring_id"],
                        attempt_id,
                        execution_id,
                        evidence_digest,
                        observation_json,
                        now_text,
                    ),
                )
                connection.commit()
                return {
                    "observation_id": observation_id,
                    "evidence_digest": evidence_digest,
                    "attempt_id": attempt_id,
                    "already_recorded": False,
                }
            except Exception:
                connection.rollback()
                raise

    def get_observation(self, observation_id: str) -> dict[str, Any] | None:
        """Return one immutable child observation by its stable ID."""
        with self.store._session() as connection:
            row = connection.execute(
                "SELECT * FROM verification_observations WHERE observation_id = ?",
                (observation_id,),
            ).fetchone()
            if row is None:
                return None
            payload = json.loads(row["observation_json"])
            actual = hashlib.sha256(
                _canonical_json(payload).encode("utf-8")
            ).hexdigest()
            if actual != row["evidence_digest"]:
                raise ValueError("stored verification observation digest mismatch")
            return {
                "observation_id": row["observation_id"],
                "task_id": row["task_id"],
                "parent_run_id": row["parent_run_id"],
                "monitoring_id": row["monitoring_id"],
                "attempt_id": row["attempt_id"],
                "execution_id": row["execution_id"],
                "evidence_digest": actual,
                "observation": payload,
                "created_at": row["created_at"],
            }

    def list_observations(self, parent_run_id: str) -> list[dict[str, Any]]:
        """List immutable child observations for parent-owned aggregation."""
        if not isinstance(parent_run_id, str) or not parent_run_id.strip():
            raise ValueError("parent_run_id must be non-empty")
        with self.store._session() as connection:
            rows = connection.execute(
                """
                SELECT observation_id FROM verification_observations
                WHERE parent_run_id = ?
                ORDER BY created_at, observation_id
                """,
                (parent_run_id,),
            ).fetchall()
        return [
            observation
            for row in rows
            if (observation := self.get_observation(row["observation_id"])) is not None
        ]

    def list_tasks(self, parent_run_id: str) -> list[dict[str, Any]]:
        """List all child tasks owned by one parent run in creation order."""
        if not isinstance(parent_run_id, str) or not parent_run_id.strip():
            raise ValueError("parent_run_id must be non-empty")
        with self.store._session() as connection:
            rows = connection.execute(
                """
                SELECT * FROM verification_tasks
                WHERE parent_run_id = ?
                ORDER BY created_at, task_id
                """,
                (parent_run_id,),
            ).fetchall()
        return [self._row_to_dict(row) for row in rows]

    def list_observation_metadata(self, parent_run_id: str) -> list[dict[str, Any]]:
        """Stream-verify child observations and return compact parent metadata."""
        if not isinstance(parent_run_id, str) or not parent_run_id.strip():
            raise ValueError("parent_run_id must be non-empty")
        summaries: list[dict[str, Any]] = []
        with self.store._session() as connection:
            cursor = connection.execute(
                """
                SELECT observation_id, task_id, attempt_id, evidence_digest,
                       observation_json, created_at
                FROM verification_observations
                WHERE parent_run_id = ?
                ORDER BY created_at, observation_id
                """,
                (parent_run_id,),
            )
            for row in cursor:
                payload = json.loads(row["observation_json"])
                actual = hashlib.sha256(
                    _canonical_json(payload).encode("utf-8")
                ).hexdigest()
                if actual != row["evidence_digest"]:
                    raise ValueError("stored verification observation digest mismatch")
                summaries.append(
                    {
                        "observation_id": row["observation_id"],
                        "task_id": row["task_id"],
                        "parent_run_id": parent_run_id,
                        "attempt_id": row["attempt_id"],
                        "evidence_digest": actual,
                        "created_at": row["created_at"],
                        "observation": {
                            "candidate_digest": payload.get("candidate_digest"),
                            "scope_fingerprint": payload.get("scope_fingerprint"),
                            "context": payload.get("context"),
                            "execution": payload.get("execution"),
                            "source_evidence_refs": payload.get("source_evidence_refs"),
                            "collection": payload.get("collection"),
                            "evidence": payload.get("evidence"),
                        },
                    }
                )
        return summaries

    def prune_terminal_observations(
        self,
        *,
        before_epoch: int | float,
        dry_run: bool = True,
        batch_size: int = 1000,
    ) -> dict[str, Any]:
        """Preview or prune a bounded batch of old, terminal observations.

        The default is a read-only dry run. Applying retention is explicitly
        operator-invoked and deletes at most batch_size rows per call.
        """
        if not isinstance(dry_run, bool):
            raise TypeError("dry_run must be a boolean")
        if (
            isinstance(batch_size, bool)
            or not isinstance(batch_size, int)
            or not 1 <= batch_size <= 10000
        ):
            raise ValueError("batch_size must be between 1 and 10000")
        cutoff = _timestamp(before_epoch)
        with self.store._session() as connection:
            if not dry_run:
                connection.execute("BEGIN IMMEDIATE")
            try:
                count = connection.execute(
                    """
                    SELECT COUNT(*) AS count
                    FROM verification_observations AS o
                    JOIN monitoring_runs AS r
                      ON r.run_id = o.parent_run_id
                     AND r.monitoring_id = o.monitoring_id
                    JOIN verification_tasks AS t
                      ON t.task_id = o.task_id
                    WHERE o.created_at < ?
                      AND r.state IN ('succeeded', 'partial', 'failed', 'cancelled')
                      AND t.state IN ('completed', 'failed', 'cancelled')
                    """,
                    (cutoff,),
                ).fetchone()["count"]
                deleted = 0
                if not dry_run and count:
                    cursor = connection.execute(
                        """
                        DELETE FROM verification_observations
                        WHERE observation_id IN (
                            SELECT o.observation_id
                            FROM verification_observations AS o
                            JOIN monitoring_runs AS r
                              ON r.run_id = o.parent_run_id
                             AND r.monitoring_id = o.monitoring_id
                            JOIN verification_tasks AS t
                              ON t.task_id = o.task_id
                            WHERE o.created_at < ?
                              AND r.state IN (
                                  'succeeded', 'partial', 'failed', 'cancelled'
                              )
                              AND t.state IN ('completed', 'failed', 'cancelled')
                            ORDER BY o.created_at, o.observation_id
                            LIMIT ?
                        )
                        """,
                        (cutoff, batch_size),
                    )
                    deleted = max(0, int(cursor.rowcount))
                    connection.commit()
                elif not dry_run:
                    connection.commit()
                return {
                    "dry_run": dry_run,
                    "eligible_observations": int(count),
                    "deleted_observations": deleted,
                    "batch_size": batch_size,
                    "cutoff": cutoff,
                }
            except Exception:
                if not dry_run:
                    connection.rollback()
                raise

    def claim_next(
        self,
        monitoring_id: str,
        worker_id: str,
        *,
        now_epoch: int | float,
        lease_seconds: int = 30,
        parent_run_id: str | None = None,
    ) -> dict[str, Any] | None:
        """Claim one child task only while its parent run and lease are active."""
        monitoring_id = _validate_monitoring_id(monitoring_id)
        if (
            not isinstance(worker_id, str)
            or not worker_id.strip()
            or len(worker_id) > 128
        ):
            raise ValueError("worker_id must be non-empty and at most 128 characters")
        if (
            isinstance(lease_seconds, bool)
            or not isinstance(lease_seconds, int)
            or not 1 <= lease_seconds <= 300
        ):
            raise ValueError("lease_seconds must be between 1 and 300")
        now_text = _timestamp(now_epoch)
        if (
            isinstance(now_epoch, bool)
            or not isinstance(now_epoch, (int, float))
            or not math.isfinite(now_epoch)
        ):
            raise ValueError("now_epoch must be a finite Unix timestamp")
        if parent_run_id is not None and (
            not isinstance(parent_run_id, str) or not parent_run_id.strip()
        ):
            raise ValueError("parent_run_id must be non-empty when supplied")
        token = secrets.token_hex(16)
        with self.store._session() as connection:
            connection.execute("BEGIN IMMEDIATE")
            try:
                # Global accounting requires stale work from every monitoring
                # to be retired, not only tasks in the requested monitoring.
                self._retire_inactive_parent_tasks(
                    connection, now_text, float(now_epoch)
                )
                # Terminal parents permanently retire their outstanding child
                # work. The transaction serializes this with parent completion.
                connection.execute(
                    """
                    UPDATE verification_tasks
                    SET state = 'cancelled', updated_at = ?, lease_owner = NULL,
                        lease_token_hash = NULL, lease_expires_at = NULL
                    WHERE monitoring_id = ? AND state IN ('queued', 'running')
                      AND parent_run_id IN (
                          SELECT r.run_id
                          FROM monitoring_runs AS r
                          LEFT JOIN monitoring_leases AS l
                            ON l.monitoring_id = r.monitoring_id
                          LEFT JOIN monitoring_run_candidates AS c
                            ON c.run_id = r.run_id
                           AND c.monitoring_id = r.monitoring_id
                          WHERE r.monitoring_id = ?
                            AND (
                                r.state != 'running'
                                OR c.committed = 1
                                OR r.claimed_owner IS NULL
                                OR r.claimed_owner != l.owner_id
                                OR l.expires_at IS NULL
                                OR l.expires_at <= ?
                            )
                      )
                    """,
                    (now_text, monitoring_id, monitoring_id, float(now_epoch)),
                )
                stale_tasks = connection.execute(
                    """
                    SELECT * FROM verification_tasks
                    WHERE monitoring_id = ? AND state IN ('queued', 'running')
                    """,
                    (monitoring_id,),
                ).fetchall()
                for stale_task in stale_tasks:
                    if not self._parent_is_active(
                        connection, stale_task, float(now_epoch)
                    ):
                        connection.execute(
                            """
                            UPDATE verification_tasks
                            SET state = 'cancelled', updated_at = ?,
                                lease_owner = NULL, lease_token_hash = NULL,
                                lease_expires_at = NULL
                            WHERE task_id = ? AND state IN ('queued', 'running')
                            """,
                            (now_text, stale_task["task_id"]),
                        )
                connection.execute(
                    """
                    UPDATE verification_tasks
                    SET state = 'failed', updated_at = ?, lease_owner = NULL,
                        lease_token_hash = NULL, lease_expires_at = NULL
                    WHERE monitoring_id = ? AND state IN ('queued', 'running')
                      AND attempt_count >= max_attempts
                      AND (state = 'queued' OR lease_expires_at <= ?)
                    """,
                    (now_text, monitoring_id, float(now_epoch)),
                )
                if parent_run_id is None:
                    rows = connection.execute(
                        """
                        SELECT * FROM verification_tasks
                        WHERE monitoring_id = ? AND attempt_count < max_attempts
                          AND (state = 'queued' OR
                               (state = 'running' AND lease_expires_at <= ?))
                        ORDER BY created_at, task_id
                        """,
                        (monitoring_id, float(now_epoch)),
                    ).fetchall()
                else:
                    rows = connection.execute(
                        """
                        SELECT * FROM verification_tasks
                        WHERE monitoring_id = ? AND parent_run_id = ?
                          AND attempt_count < max_attempts
                          AND (state = 'queued' OR
                               (state = 'running' AND lease_expires_at <= ?))
                        ORDER BY created_at, task_id
                        """,
                        (monitoring_id, parent_run_id, float(now_epoch)),
                    ).fetchall()
                row = next(
                    (
                        candidate
                        for candidate in rows
                        if self._parent_is_active(
                            connection, candidate, float(now_epoch)
                        )
                    ),
                    None,
                )
                active_count = connection.execute(
                    """
                    SELECT COUNT(*) AS count FROM verification_tasks
                    WHERE state = 'running' AND lease_expires_at > ?
                    """,
                    (float(now_epoch),),
                ).fetchone()["count"]
                worker_active = connection.execute(
                    """
                    SELECT COUNT(*) AS count FROM verification_tasks
                    WHERE state = 'running' AND lease_owner = ?
                      AND lease_expires_at > ?
                    """,
                    (worker_id.strip(), float(now_epoch)),
                ).fetchone()["count"]
                if (
                    row is None
                    or active_count >= _MAX_ACTIVE_CHILD_WORKERS
                    or worker_active > 0
                ):
                    connection.commit()
                    return None
                generation = int(row["fencing_generation"]) + 1
                expires = float(now_epoch) + lease_seconds
                connection.execute(
                    """
                    UPDATE verification_tasks
                    SET state = 'running', attempt_count = attempt_count + 1,
                        lease_owner = ?, lease_token_hash = ?, lease_expires_at = ?,
                        fencing_generation = ?, updated_at = ?
                    WHERE task_id = ?
                    """,
                    (
                        worker_id.strip(),
                        _digest(token),
                        expires,
                        generation,
                        now_text,
                        row["task_id"],
                    ),
                )
                claimed = connection.execute(
                    "SELECT * FROM verification_tasks WHERE task_id = ?",
                    (row["task_id"],),
                ).fetchone()
                result = self._row_to_dict(claimed)
                result["lease_token"] = token
                connection.commit()
                return result
            except Exception:
                connection.rollback()
                raise

    def assert_active(
        self,
        task_id: str,
        worker_id: str,
        lease_token: str,
        fencing_generation: int,
        *,
        now_epoch: int | float,
    ) -> float:
        """Revalidate child and parent leases before each verification operation.

        Executors must call this at every network-operation boundary. It does
        not renew either lease; it only returns the current child lease expiry.
        """
        if not isinstance(task_id, str) or not task_id.strip():
            raise ValueError("task_id must be non-empty")
        if not isinstance(worker_id, str) or not worker_id.strip():
            raise ValueError("worker_id must be non-empty")
        if not isinstance(lease_token, str) or len(lease_token) != 32:
            raise ValueError("lease_token must be a 32-character token")
        if (
            isinstance(fencing_generation, bool)
            or not isinstance(fencing_generation, int)
            or fencing_generation < 1
        ):
            raise ValueError("fencing_generation must be a positive integer")
        _timestamp(now_epoch)
        with self.store._session() as connection:
            connection.execute("BEGIN IMMEDIATE")
            try:
                row = connection.execute(
                    "SELECT * FROM verification_tasks WHERE task_id = ?",
                    (task_id,),
                ).fetchone()
                if row is None:
                    raise KeyError("verification task does not exist")
                if (
                    row["state"] != "running"
                    or row["lease_owner"] != worker_id.strip()
                    or row["lease_token_hash"] != _digest(lease_token)
                    or row["fencing_generation"] != fencing_generation
                    or row["lease_expires_at"] is None
                    or row["lease_expires_at"] <= float(now_epoch)
                ):
                    raise ValueError("verification lease or fencing generation changed")
                parent_expires_at = self._parent_lease_expiry(
                    connection, row, float(now_epoch)
                )
                if parent_expires_at is None:
                    raise ValueError(
                        "parent monitoring run is no longer active under its current lease"
                    )
                expires_at = min(float(row["lease_expires_at"]), parent_expires_at)
                connection.commit()
                return expires_at
            except Exception:
                connection.rollback()
                raise

    def complete(
        self,
        task_id: str,
        worker_id: str,
        lease_token: str,
        fencing_generation: int,
        result: dict[str, Any],
        *,
        now_epoch: int | float,
    ) -> dict[str, Any]:
        """Persist a result only if the child lease and fencing generation remain current."""
        if not isinstance(task_id, str) or not task_id.strip():
            raise ValueError("task_id must be non-empty")
        if not isinstance(worker_id, str) or not worker_id.strip():
            raise ValueError("worker_id must be non-empty")
        if not isinstance(lease_token, str) or len(lease_token) != 32:
            raise ValueError("lease_token must be a 32-character token")
        if (
            isinstance(fencing_generation, bool)
            or not isinstance(fencing_generation, int)
            or fencing_generation < 1
        ):
            raise ValueError("fencing_generation must be a positive integer")
        if not isinstance(result, dict):
            raise TypeError("result must be an object")
        result_json = _canonical_json(result)
        if len(result_json.encode("utf-8")) > _MAX_RESULT_BYTES:
            raise ValueError("verification result exceeds the 64 KiB limit")
        now_text = _timestamp(now_epoch)
        with self.store._session() as connection:
            connection.execute("BEGIN IMMEDIATE")
            try:
                row = connection.execute(
                    "SELECT * FROM verification_tasks WHERE task_id = ?", (task_id,)
                ).fetchone()
                if row is None:
                    raise KeyError("verification task does not exist")
                if row["state"] != "running":
                    raise ValueError("verification task is not running")
                if not self._parent_is_active(connection, row, float(now_epoch)):
                    raise ValueError(
                        "parent monitoring run is no longer active under its current lease"
                    )
                if (
                    row["lease_owner"] != worker_id.strip()
                    or row["lease_token_hash"] != _digest(lease_token)
                    or row["fencing_generation"] != fencing_generation
                ):
                    raise ValueError("verification lease or fencing generation changed")
                if row["lease_expires_at"] is None or row["lease_expires_at"] <= float(
                    now_epoch
                ):
                    raise ValueError("verification lease has expired")
                observation_id = result.get("verification_observation_id")
                if observation_id is not None:
                    if (
                        not isinstance(observation_id, str)
                        or not observation_id.strip()
                    ):
                        raise ValueError(
                            "verification_observation_id must be non-empty"
                        )
                    observation = connection.execute(
                        """
                        SELECT task_id, attempt_id, evidence_digest
                        FROM verification_observations
                        WHERE observation_id = ?
                        """,
                        (observation_id,),
                    ).fetchone()
                    if (
                        observation is None
                        or observation["task_id"] != task_id
                        or observation["attempt_id"]
                        != f"{task_id}:{row['attempt_count']}"
                        or (
                            result.get("evidence_digest") is not None
                            and result["evidence_digest"]
                            != observation["evidence_digest"]
                        )
                    ):
                        raise ValueError(
                            "verification result must reference this task's "
                            "current observation"
                        )
                connection.execute(
                    """
                    UPDATE verification_tasks
                    SET state = 'completed', result_json = ?, updated_at = ?,
                        lease_owner = NULL, lease_token_hash = NULL, lease_expires_at = NULL
                    WHERE task_id = ?
                    """,
                    (result_json, now_text, task_id),
                )
                completed = connection.execute(
                    "SELECT * FROM verification_tasks WHERE task_id = ?", (task_id,)
                ).fetchone()
                connection.commit()
                return self._row_to_dict(completed)
            except Exception:
                connection.rollback()
                raise

    def get_task(self, task_id: str) -> dict[str, Any] | None:
        """Return a persisted task without exposing its lease token."""
        with self.store._session() as connection:
            row = connection.execute(
                "SELECT * FROM verification_tasks WHERE task_id = ?", (task_id,)
            ).fetchone()
            return self._row_to_dict(row) if row is not None else None
