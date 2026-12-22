"""Durable, lease-bound run lifecycle for continuous monitoring.

This queue persists work intent and step progress only. It does not schedule
jobs, invoke collectors, resolve DNS, open sockets, or enable recurring scans.
"""

from __future__ import annotations

import hashlib
import json
import math
import re
import uuid
from collections.abc import Callable
from datetime import UTC, datetime
from time import monotonic
from typing import Any

from core.scope import ScopeEnforcer
from engine.monitoring_store import (
    MonitoringStore,
    _canonical_json,
    _reject_inline_credentials,
    _validate_monitoring_id,
)

_STEPS = ("preflight", "discovery", "normalization", "analysis", "commit")
_OUTCOMES = {
    "succeeded": "complete",
    "partial": "partial",
    "failed": "none",
    "cancelled": "none",
}
_MAX_PAYLOAD_BYTES = 65536
_MAX_RESULT_BYTES = 65536
_MAX_CANDIDATE_BYTES = 4 * 1024 * 1024
_MAX_PROGRESS_BYTES = 16384
_MAX_ATTEMPTS = 5
_RUN_ID_RE = re.compile(r"[0-9a-f]{32}", re.ASCII)
_LEASE_TOKEN_RE = re.compile(r"[0-9a-f]{32}", re.ASCII)


def _timestamp(now_epoch: int | float) -> str:
    if isinstance(now_epoch, bool) or not isinstance(now_epoch, (int, float)):
        raise ValueError("now_epoch must be a finite Unix timestamp")
    try:
        if not math.isfinite(now_epoch):
            raise ValueError("now_epoch must be a finite Unix timestamp")
        return (
            datetime.fromtimestamp(now_epoch, tz=UTC).isoformat().replace("+00:00", "Z")
        )
    except (OverflowError, OSError, ValueError) as exc:
        raise ValueError("now_epoch is outside the supported timestamp range") from exc


def _token_digest(token: str) -> str:
    return hashlib.sha256(token.encode("ascii")).hexdigest()


class MonitoringRunQueue:
    """Durable run queue sharing the monitoring ledger's SQLite transaction boundary.

    Every worker mutation requires the current, unexpired monitoring lease.
    Reclaiming a running row is permitted only after a different lease token
    has been acquired, which makes a crashed worker's progress resumable while
    preventing a second worker from concurrently advancing the same run.
    """

    def __init__(
        self, store: MonitoringStore, *, max_queued_per_monitoring: int = 100
    ) -> None:
        if (
            isinstance(max_queued_per_monitoring, bool)
            or not isinstance(max_queued_per_monitoring, int)
            or not 1 <= max_queued_per_monitoring <= 10000
        ):
            raise ValueError("max_queued_per_monitoring must be between 1 and 10000")
        self.store = store
        self.max_queued_per_monitoring = max_queued_per_monitoring
        with self.store._session() as connection:
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS monitoring_runs (
                    run_id TEXT PRIMARY KEY,
                    monitoring_id TEXT NOT NULL,
                    idempotency_key TEXT NOT NULL,
                    payload_digest TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    state TEXT NOT NULL CHECK (
                        state IN ('queued', 'running', 'succeeded', 'partial',
                                  'failed', 'cancelled')
                    ),
                    attempt_count INTEGER NOT NULL DEFAULT 0
                        CHECK (attempt_count >= 0),
                    max_attempts INTEGER NOT NULL CHECK (max_attempts BETWEEN 1 AND 5),
                    current_step TEXT,
                    completed_steps_json TEXT NOT NULL,
                    progress_json TEXT NOT NULL,
                    outcome_json TEXT,
                    claimed_owner TEXT,
                    claimed_lease_hash TEXT,
                    boot_id TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    available_at REAL NOT NULL DEFAULT 0,
                    UNIQUE (monitoring_id, idempotency_key),
                    FOREIGN KEY (monitoring_id)
                        REFERENCES monitoring_state(monitoring_id)
                )
                """
            )
            columns = {
                row["name"]
                for row in connection.execute("PRAGMA table_info(monitoring_runs)")
            }
            if "available_at" not in columns:
                connection.execute(
                    "ALTER TABLE monitoring_runs ADD COLUMN available_at REAL NOT NULL DEFAULT 0"
                )
            if "boot_id" not in columns:
                connection.execute(
                    "ALTER TABLE monitoring_runs ADD COLUMN boot_id TEXT NOT NULL DEFAULT ''"
                )
            connection.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_monitoring_runs_queue
                ON monitoring_runs(monitoring_id, state, created_at, run_id)
                """
            )
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS monitoring_run_candidates (
                    run_id TEXT PRIMARY KEY,
                    monitoring_id TEXT NOT NULL,
                    candidate_digest TEXT NOT NULL,
                    candidate_json TEXT NOT NULL,
                    sequence INTEGER NOT NULL CHECK (sequence >= 1),
                    committed INTEGER NOT NULL DEFAULT 0 CHECK (committed IN (0, 1)),
                    created_at TEXT NOT NULL,
                    FOREIGN KEY (run_id) REFERENCES monitoring_runs(run_id),
                    FOREIGN KEY (monitoring_id)
                        REFERENCES monitoring_state(monitoring_id)
                )
                """
            )

    @staticmethod
    def _validate_owner_token(owner_id: str, lease_token: str) -> str:
        if (
            not isinstance(owner_id, str)
            or not owner_id.strip()
            or len(owner_id.strip()) > 128
        ):
            raise ValueError("owner_id must be a non-empty string of at most 128 chars")
        if not isinstance(lease_token, str) or not _LEASE_TOKEN_RE.fullmatch(
            lease_token
        ):
            raise ValueError("lease_token must be a 32-character lowercase hex token")
        return owner_id.strip()

    def _require_lease(
        self,
        connection: Any,
        monitoring_id: str,
        owner_id: str,
        lease_token: str,
        now_epoch: int | float,
    ) -> tuple[str, str, int]:
        owner = self._validate_owner_token(owner_id, lease_token)
        now_text = _timestamp(now_epoch)
        lease = connection.execute(
            """
            SELECT owner_id, lease_token, expires_at, last_now, boot_id
            FROM monitoring_leases WHERE monitoring_id = ?
            """,
            (monitoring_id,),
        ).fetchone()
        if lease is None:
            raise ValueError("monitoring lease does not exist")
        if lease["owner_id"] != owner or lease["lease_token"] != lease_token:
            raise ValueError("monitoring lease ownership changed")
        self.store.enforce_lease_boot_epoch(connection, lease["boot_id"])
        accepted_now = self.store._accepted_wall_now(now_epoch, lease["last_now"])
        if lease["expires_at"] <= accepted_now:
            raise ValueError("monitoring lease has expired")
        connection.execute(
            "UPDATE monitoring_leases SET last_now = ? WHERE monitoring_id = ?",
            (accepted_now, monitoring_id),
        )
        state = connection.execute(
            "SELECT last_sequence FROM monitoring_state WHERE monitoring_id = ?",
            (monitoring_id,),
        ).fetchone()
        if state is None:
            raise KeyError(f"monitoring identity {monitoring_id!r} has no baseline")
        return now_text, _token_digest(lease_token), int(state["last_sequence"])

    def assert_lease(
        self,
        monitoring_id: str,
        owner_id: str,
        lease_token: str,
        *,
        now_epoch: int | float,
    ) -> float:
        """Check the lease, advance its clock watermark, and return its expiry."""
        monitoring_id = _validate_monitoring_id(monitoring_id)
        with self.store._session() as connection:
            connection.execute("BEGIN IMMEDIATE")
            try:
                self._require_lease(
                    connection, monitoring_id, owner_id, lease_token, now_epoch
                )
                lease = connection.execute(
                    "SELECT expires_at FROM monitoring_leases WHERE monitoring_id = ?",
                    (monitoring_id,),
                ).fetchone()
                if lease is None:
                    raise ValueError("monitoring lease does not exist")
                expires_at = float(lease["expires_at"])
                connection.commit()
                return expires_at
            except Exception:
                connection.rollback()
                raise

    @staticmethod
    def _row_to_dict(row: Any) -> dict[str, Any]:
        return {
            "run_id": row["run_id"],
            "monitoring_id": row["monitoring_id"],
            "idempotency_key": row["idempotency_key"],
            "payload_digest": row["payload_digest"],
            "payload": json.loads(row["payload_json"]),
            "state": row["state"],
            "attempt_count": row["attempt_count"],
            "max_attempts": row["max_attempts"],
            "current_step": row["current_step"],
            "completed_steps": json.loads(row["completed_steps_json"]),
            "progress": json.loads(row["progress_json"]),
            "outcome": json.loads(row["outcome_json"])
            if row["outcome_json"] is not None
            else None,
            "claimed_owner": row["claimed_owner"],
            "boot_id": row["boot_id"],
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
            "available_at": float(row["available_at"]),
        }

    def enqueue(
        self,
        monitoring_id: str,
        idempotency_key: str,
        payload: dict[str, Any],
        *,
        now_epoch: int | float,
        max_attempts: int = 3,
        boot_id: str | None = None,
    ) -> dict[str, Any]:
        """Persist a run request; identical idempotency retries return the same run."""
        monitoring_id = _validate_monitoring_id(monitoring_id)
        created_at = _timestamp(now_epoch)
        run_boot_id = (
            self.store._validate_boot_id(boot_id) if boot_id is not None else ""
        )
        if (
            not isinstance(idempotency_key, str)
            or not idempotency_key.strip()
            or len(idempotency_key.strip()) > 200
        ):
            raise ValueError(
                "idempotency_key must be a non-empty string of at most 200 chars"
            )
        _reject_inline_credentials(idempotency_key)
        if not isinstance(payload, dict):
            raise TypeError("payload must be an object")
        _reject_inline_credentials(payload)
        if (
            isinstance(max_attempts, bool)
            or not isinstance(max_attempts, int)
            or not 1 <= max_attempts <= _MAX_ATTEMPTS
        ):
            raise ValueError(f"max_attempts must be between 1 and {_MAX_ATTEMPTS}")
        payload_json = _canonical_json(payload)
        if len(payload_json.encode("utf-8")) > _MAX_PAYLOAD_BYTES:
            raise ValueError("run payload exceeds the 64 KiB limit")
        payload_digest = hashlib.sha256(payload_json.encode("utf-8")).hexdigest()
        key = idempotency_key.strip()
        run_id = uuid.uuid4().hex
        with self.store._session() as connection:
            connection.execute("BEGIN IMMEDIATE")
            try:
                baseline = connection.execute(
                    "SELECT last_sequence FROM monitoring_state "
                    "WHERE monitoring_id = ?",
                    (monitoring_id,),
                ).fetchone()
                if baseline is None:
                    raise KeyError(
                        f"monitoring identity {monitoring_id!r} has no baseline"
                    )
                existing = connection.execute(
                    """
                    SELECT * FROM monitoring_runs
                    WHERE monitoring_id = ? AND idempotency_key = ?
                    """,
                    (monitoring_id, key),
                ).fetchone()
                if existing is not None:
                    if (
                        existing["payload_digest"] != payload_digest
                        or existing["max_attempts"] != max_attempts
                    ):
                        raise ValueError(
                            "idempotency key was already used with different "
                            "run content"
                        )
                    connection.commit()
                    return self._row_to_dict(existing)
                queued = connection.execute(
                    """
                    SELECT COUNT(*) FROM monitoring_runs
                    WHERE monitoring_id = ? AND state IN ('queued', 'running')
                    """,
                    (monitoring_id,),
                ).fetchone()[0]
                if queued >= self.max_queued_per_monitoring:
                    raise OverflowError("monitoring run queue is at capacity")
                self.store._check_capacity(payload_json)
                connection.execute(
                    """
                    INSERT INTO monitoring_runs
                        (run_id, monitoring_id, idempotency_key, payload_digest,
                         payload_json, state, attempt_count, max_attempts,
                         completed_steps_json, progress_json, boot_id,
                         created_at, updated_at)
                    VALUES (?, ?, ?, ?, ?, 'queued', 0, ?, '[]', '{}', ?, ?, ?)
                    """,
                    (
                        run_id,
                        monitoring_id,
                        key,
                        payload_digest,
                        payload_json,
                        max_attempts,
                        run_boot_id,
                        created_at,
                        created_at,
                    ),
                )
                self.store._audit(
                    connection,
                    monitoring_id,
                    int(baseline["last_sequence"]),
                    "monitoring_run_enqueued",
                    {
                        "run_id": run_id,
                        "idempotency_key": key,
                        "payload_digest": payload_digest,
                        "max_attempts": max_attempts,
                    },
                    created_at,
                )
                connection.commit()
                row = connection.execute(
                    "SELECT * FROM monitoring_runs WHERE run_id = ?", (run_id,)
                ).fetchone()
                return self._row_to_dict(row)
            except Exception:
                connection.rollback()
                raise

    def claim_next(
        self,
        monitoring_id: str,
        owner_id: str,
        lease_token: str,
        *,
        now_epoch: int | float,
    ) -> dict[str, Any] | None:
        """Claim queued work or resume a run abandoned under an older lease."""
        monitoring_id = _validate_monitoring_id(monitoring_id)
        with self.store._session() as connection:
            connection.execute("BEGIN IMMEDIATE")
            try:
                now_text, token_hash, sequence = self._require_lease(
                    connection, monitoring_id, owner_id, lease_token, now_epoch
                )
                active = connection.execute(
                    """
                    SELECT run_id FROM monitoring_runs
                    WHERE monitoring_id = ? AND state = 'running'
                      AND claimed_lease_hash = ?
                    LIMIT 1
                    """,
                    (monitoring_id, token_hash),
                ).fetchone()
                if active is not None:
                    connection.commit()
                    return None
                row = connection.execute(
                    """
                    SELECT * FROM monitoring_runs
                    WHERE monitoring_id = ?
                      AND ((state = 'queued' AND available_at <= ?)
                           OR (state = 'running' AND claimed_lease_hash != ?))
                    ORDER BY CASE state WHEN 'running' THEN 0 ELSE 1 END,
                             created_at, run_id
                    LIMIT 1
                    """,
                    (monitoring_id, float(now_epoch), token_hash),
                ).fetchone()
                if row is None:
                    connection.commit()
                    return None
                if row["attempt_count"] >= row["max_attempts"]:
                    failure = {
                        "reason": "attempt_budget_exhausted",
                        "completeness": "none",
                        "removals_actionable": False,
                    }
                    connection.execute(
                        """
                        UPDATE monitoring_runs
                        SET state = 'failed', outcome_json = ?, updated_at = ?
                        WHERE run_id = ?
                        """,
                        (_canonical_json(failure), now_text, row["run_id"]),
                    )
                    self.store._audit(
                        connection,
                        monitoring_id,
                        sequence,
                        "monitoring_run_failed",
                        {"run_id": row["run_id"], **failure},
                        now_text,
                    )
                    connection.commit()
                    return None
                resumed = row["state"] == "running"
                attempts = int(row["attempt_count"]) + 1
                completed = json.loads(row["completed_steps_json"])
                current_step = (
                    _STEPS[len(completed)] if len(completed) < len(_STEPS) else None
                )
                claim_boot_id = self.store._registered_boot_epoch(connection) or ""
                connection.execute(
                    """
                    UPDATE monitoring_runs
                    SET state = 'running', attempt_count = ?, claimed_owner = ?,
                        claimed_lease_hash = ?, current_step = ?, boot_id = ?,
                        updated_at = ?
                    WHERE run_id = ?
                    """,
                    (
                        attempts,
                        owner_id.strip(),
                        token_hash,
                        current_step,
                        claim_boot_id,
                        now_text,
                        row["run_id"],
                    ),
                )
                self.store._audit(
                    connection,
                    monitoring_id,
                    sequence,
                    "monitoring_run_resumed" if resumed else "monitoring_run_claimed",
                    {
                        "run_id": row["run_id"],
                        "owner_id": owner_id.strip(),
                        "attempt": attempts,
                        "resumed": resumed,
                    },
                    now_text,
                )
                connection.commit()
                claimed = connection.execute(
                    "SELECT * FROM monitoring_runs WHERE run_id = ?",
                    (row["run_id"],),
                ).fetchone()
                return {**self._row_to_dict(claimed), "resumed": resumed}
            except Exception:
                connection.rollback()
                raise

    def defer_retry(
        self,
        run_id: str,
        monitoring_id: str,
        owner_id: str,
        lease_token: str,
        *,
        now_epoch: int | float,
        retry_after_seconds: float,
        error_type: str,
        max_elapsed_seconds: float = 3600.0,
    ) -> dict[str, Any]:
        """Return an explicitly transient, unstaged run to the bounded queue."""
        monitoring_id = _validate_monitoring_id(monitoring_id)
        if not isinstance(run_id, str) or not _RUN_ID_RE.fullmatch(run_id):
            raise ValueError("run_id must be a 32-character lowercase hex identifier")
        if (
            isinstance(retry_after_seconds, bool)
            or not isinstance(retry_after_seconds, (int, float))
            or not math.isfinite(retry_after_seconds)
            or not 0.1 <= retry_after_seconds <= 3600
        ):
            raise ValueError("retry_after_seconds must be between 0.1 and 3600")
        if (
            isinstance(max_elapsed_seconds, bool)
            or not isinstance(max_elapsed_seconds, (int, float))
            or not math.isfinite(max_elapsed_seconds)
            or not 1 <= max_elapsed_seconds <= 86400
        ):
            raise ValueError("max_elapsed_seconds must be between 1 and 86400")
        if not isinstance(error_type, str) or not re.fullmatch(
            r"[A-Za-z][A-Za-z0-9_.]{0,79}", error_type
        ):
            raise ValueError("error_type must be a short identifier")
        with self.store._session() as connection:
            connection.execute("BEGIN IMMEDIATE")
            try:
                now_text, token_hash, sequence = self._require_lease(
                    connection, monitoring_id, owner_id, lease_token, now_epoch
                )
                row = connection.execute(
                    "SELECT * FROM monitoring_runs WHERE run_id = ? AND monitoring_id = ?",
                    (run_id, monitoring_id),
                ).fetchone()
                if row is None:
                    raise KeyError(f"monitoring run {run_id!r} does not exist")
                if (
                    row["state"] != "running"
                    or row["claimed_owner"] != owner_id.strip()
                    or row["claimed_lease_hash"] != token_hash
                ):
                    raise ValueError("monitoring run is owned by another lease")
                completed_steps = json.loads(row["completed_steps_json"])
                if completed_steps not in ([], ["preflight"]):
                    raise ValueError(
                        "automatic retry is limited to failures before discovery completes"
                    )
                candidate = connection.execute(
                    "SELECT 1 FROM monitoring_run_candidates WHERE run_id = ?",
                    (run_id,),
                ).fetchone()
                if candidate is not None:
                    raise ValueError(
                        "a staged candidate must be recovered, not retried"
                    )
                created_epoch = datetime.fromisoformat(
                    row["created_at"].replace("Z", "+00:00")
                ).timestamp()
                elapsed_seconds = max(0.0, float(now_epoch) - created_epoch)
                if (
                    int(row["attempt_count"]) >= int(row["max_attempts"])
                    or elapsed_seconds > max_elapsed_seconds
                ):
                    failure = {
                        "reason": (
                            "retry_budget_exhausted"
                            if int(row["attempt_count"]) >= int(row["max_attempts"])
                            else "retry_elapsed_budget_exhausted"
                        ),
                        "elapsed_seconds": elapsed_seconds,
                        "last_error_type": error_type,
                        "completeness": "none",
                        "removals_actionable": False,
                    }
                    connection.execute(
                        """
                        UPDATE monitoring_runs
                        SET state = 'failed', outcome_json = ?, current_step = NULL,
                            claimed_owner = NULL, claimed_lease_hash = NULL,
                            updated_at = ?
                        WHERE run_id = ?
                        """,
                        (_canonical_json(failure), now_text, run_id),
                    )
                    self.store._audit(
                        connection,
                        monitoring_id,
                        sequence,
                        "monitoring_run_retry_exhausted",
                        {"run_id": run_id, **failure},
                        now_text,
                    )
                else:
                    available_at = float(now_epoch) + float(retry_after_seconds)
                    connection.execute(
                        """
                        UPDATE monitoring_runs
                        SET state = 'queued', available_at = ?, current_step = NULL,
                            claimed_owner = NULL, claimed_lease_hash = NULL,
                            updated_at = ?
                        WHERE run_id = ?
                        """,
                        (available_at, now_text, run_id),
                    )
                    self.store._audit(
                        connection,
                        monitoring_id,
                        sequence,
                        "monitoring_run_retry_scheduled",
                        {
                            "run_id": run_id,
                            "attempt": int(row["attempt_count"]),
                            "retry_after_seconds": float(retry_after_seconds),
                            "error_type": error_type,
                        },
                        now_text,
                    )
                connection.commit()
                updated = connection.execute(
                    "SELECT * FROM monitoring_runs WHERE run_id = ?", (run_id,)
                ).fetchone()
                return self._row_to_dict(updated)
            except Exception:
                connection.rollback()
                raise

    def update_progress(
        self,
        run_id: str,
        monitoring_id: str,
        owner_id: str,
        lease_token: str,
        completed_steps: list[str],
        details: dict[str, Any],
        *,
        now_epoch: int | float,
    ) -> dict[str, Any]:
        """Persist monotonic, ordered step progress for the current lease holder."""
        monitoring_id = _validate_monitoring_id(monitoring_id)
        if not isinstance(run_id, str) or not _RUN_ID_RE.fullmatch(run_id):
            raise ValueError("run_id must be a 32-character lowercase hex identifier")
        if not isinstance(completed_steps, list) or any(
            not isinstance(step, str) for step in completed_steps
        ):
            raise TypeError("completed_steps must be a list of step names")
        if completed_steps != list(_STEPS[: len(completed_steps)]):
            raise ValueError("completed_steps must be an ordered prefix of run steps")
        if len(completed_steps) > len(_STEPS):
            raise ValueError("completed_steps contains too many steps")
        if not isinstance(details, dict):
            raise TypeError("details must be an object")
        details_json = _canonical_json(details)
        if len(details_json.encode("utf-8")) > _MAX_PROGRESS_BYTES:
            raise ValueError("progress details exceed the 16 KiB limit")
        with self.store._session() as connection:
            connection.execute("BEGIN IMMEDIATE")
            try:
                now_text, token_hash, sequence = self._require_lease(
                    connection, monitoring_id, owner_id, lease_token, now_epoch
                )
                row = connection.execute(
                    "SELECT * FROM monitoring_runs WHERE run_id = ? "
                    "AND monitoring_id = ?",
                    (run_id, monitoring_id),
                ).fetchone()
                if row is None:
                    raise KeyError(f"monitoring run {run_id!r} does not exist")
                if row["state"] != "running":
                    raise ValueError(
                        "only a running monitoring run can advance progress"
                    )
                if (
                    row["claimed_owner"] != owner_id.strip()
                    or row["claimed_lease_hash"] != token_hash
                ):
                    raise ValueError("monitoring run is owned by another lease")
                previous = json.loads(row["completed_steps_json"])
                if completed_steps[: len(previous)] != previous:
                    raise ValueError("run progress cannot move backwards")
                if "commit" in completed_steps:
                    candidate = connection.execute(
                        "SELECT committed FROM monitoring_run_candidates "
                        "WHERE run_id = ?",
                        (run_id,),
                    ).fetchone()
                    if candidate is None or not candidate["committed"]:
                        raise ValueError(
                            "commit step requires a durably committed staged candidate"
                        )
                previous_details = json.loads(row["progress_json"])
                merged_details = {**previous_details, **details}
                merged_details_json = _canonical_json(merged_details)
                if len(merged_details_json.encode("utf-8")) > _MAX_PROGRESS_BYTES:
                    raise ValueError("progress details exceed the 16 KiB limit")
                current_step = (
                    _STEPS[len(completed_steps)]
                    if len(completed_steps) < len(_STEPS)
                    else None
                )
                self.store._check_capacity(merged_details_json)
                connection.execute(
                    """
                    UPDATE monitoring_runs
                    SET completed_steps_json = ?, current_step = ?,
                        progress_json = ?, updated_at = ?
                    WHERE run_id = ?
                    """,
                    (
                        _canonical_json(completed_steps),
                        current_step,
                        merged_details_json,
                        now_text,
                        run_id,
                    ),
                )
                self.store._audit(
                    connection,
                    monitoring_id,
                    sequence,
                    "monitoring_run_progress",
                    {
                        "run_id": run_id,
                        "completed_steps": completed_steps,
                        "current_step": current_step,
                    },
                    now_text,
                )
                connection.commit()
                updated = connection.execute(
                    "SELECT * FROM monitoring_runs WHERE run_id = ?", (run_id,)
                ).fetchone()
                return self._row_to_dict(updated)
            except Exception:
                connection.rollback()
                raise

    def stage_candidate(
        self,
        run_id: str,
        monitoring_id: str,
        owner_id: str,
        lease_token: str,
        candidate: dict[str, Any],
        *,
        now_epoch: int | float,
    ) -> dict[str, Any]:
        """Durably stage one complete snapshot/diff before committing the cycle.

        The immutable candidate is keyed by run_id. A retry may reuse the exact
        bytes, but it cannot replace them with a fresh collection or new diff.
        """
        monitoring_id = _validate_monitoring_id(monitoring_id)
        if not isinstance(run_id, str) or not _RUN_ID_RE.fullmatch(run_id):
            raise ValueError("run_id must be a 32-character lowercase hex identifier")
        if not isinstance(candidate, dict) or candidate.get("complete") is not True:
            raise ValueError("only a complete candidate can be staged")
        snapshot = candidate.get("snapshot")
        diff = candidate.get("diff")
        if not isinstance(snapshot, dict) or not isinstance(diff, dict):
            raise ValueError("candidate must contain snapshot and diff objects")
        if snapshot.get("monitoring_id") != monitoring_id:
            raise ValueError("candidate monitoring identity does not match run")
        sequence = snapshot.get("sequence")
        if isinstance(sequence, bool) or not isinstance(sequence, int) or sequence < 1:
            raise ValueError("candidate snapshot sequence must be a positive integer")
        if (
            diff.get("monitoring_id") != monitoring_id
            or diff.get("to_sequence") != sequence
        ):
            raise ValueError("candidate diff envelope does not match snapshot")
        candidate_json = _canonical_json(
            {"complete": True, "diff": diff, "snapshot": snapshot}
        )
        if len(candidate_json.encode("utf-8")) > _MAX_CANDIDATE_BYTES:
            raise ValueError("staged candidate exceeds the 4 MiB limit")
        digest = hashlib.sha256(candidate_json.encode("utf-8")).hexdigest()
        with self.store._session() as connection:
            connection.execute("BEGIN IMMEDIATE")
            try:
                now_text, token_hash, _ = self._require_lease(
                    connection, monitoring_id, owner_id, lease_token, now_epoch
                )
                run = connection.execute(
                    "SELECT * FROM monitoring_runs "
                    "WHERE run_id = ? AND monitoring_id = ?",
                    (run_id, monitoring_id),
                ).fetchone()
                if run is None:
                    raise KeyError(f"monitoring run {run_id!r} does not exist")
                if run["state"] != "running":
                    raise ValueError("only a running run can stage a candidate")
                if (
                    run["claimed_owner"] != owner_id.strip()
                    or run["claimed_lease_hash"] != token_hash
                ):
                    raise ValueError("monitoring run is owned by another lease")
                existing = connection.execute(
                    "SELECT * FROM monitoring_run_candidates WHERE run_id = ?",
                    (run_id,),
                ).fetchone()
                if existing is not None:
                    if (
                        existing["candidate_digest"] != digest
                        or existing["candidate_json"] != candidate_json
                    ):
                        raise ValueError(
                            "run already has a different immutable candidate"
                        )
                    connection.commit()
                    return {
                        "staged": False,
                        "already_staged": True,
                        "candidate_digest": digest,
                        "sequence": sequence,
                        "committed": bool(existing["committed"]),
                    }
                self.store._check_capacity(candidate_json)
                connection.execute(
                    """
                    INSERT INTO monitoring_run_candidates
                        (run_id, monitoring_id, candidate_digest, candidate_json,
                         sequence, committed, created_at)
                    VALUES (?, ?, ?, ?, ?, 0, ?)
                    """,
                    (run_id, monitoring_id, digest, candidate_json, sequence, now_text),
                )
                self.store._audit(
                    connection,
                    monitoring_id,
                    sequence,
                    "monitoring_candidate_staged",
                    {"run_id": run_id, "candidate_digest": digest},
                    now_text,
                )
                connection.commit()
                return {
                    "staged": True,
                    "already_staged": False,
                    "candidate_digest": digest,
                    "sequence": sequence,
                    "committed": False,
                }
            except Exception:
                connection.rollback()
                raise

    def load_candidate(
        self,
        run_id: str,
        monitoring_id: str,
        owner_id: str,
        lease_token: str,
        *,
        now_epoch: int | float,
    ) -> dict[str, Any] | None:
        """Load the exact staged candidate after validating current lease ownership."""
        monitoring_id = _validate_monitoring_id(monitoring_id)
        if not isinstance(run_id, str) or not _RUN_ID_RE.fullmatch(run_id):
            raise ValueError("run_id must be a 32-character lowercase hex identifier")
        with self.store._session() as connection:
            connection.execute("BEGIN IMMEDIATE")
            try:
                _, token_hash, _ = self._require_lease(
                    connection, monitoring_id, owner_id, lease_token, now_epoch
                )
                run = connection.execute(
                    "SELECT state, claimed_owner, claimed_lease_hash "
                    "FROM monitoring_runs WHERE run_id = ? AND monitoring_id = ?",
                    (run_id, monitoring_id),
                ).fetchone()
                if run is None:
                    raise KeyError(f"monitoring run {run_id!r} does not exist")
                if (
                    run["state"] != "running"
                    or run["claimed_owner"] != owner_id.strip()
                    or run["claimed_lease_hash"] != token_hash
                ):
                    raise ValueError("monitoring run is owned by another lease")
                row = connection.execute(
                    "SELECT * FROM monitoring_run_candidates WHERE run_id = ?",
                    (run_id,),
                ).fetchone()
                connection.commit()
                if row is None:
                    return None
                payload = json.loads(row["candidate_json"])
                actual = hashlib.sha256(
                    _canonical_json(payload).encode("utf-8")
                ).hexdigest()
                if actual != row["candidate_digest"]:
                    raise ValueError("staged candidate digest verification failed")
                return {
                    **payload,
                    "candidate_digest": actual,
                    "sequence": row["sequence"],
                    "committed": bool(row["committed"]),
                }
            except Exception:
                connection.rollback()
                raise

    def commit_staged_candidate(
        self,
        run_id: str,
        monitoring_id: str,
        owner_id: str,
        lease_token: str,
        *,
        scope: ScopeEnforcer,
        now_epoch: int | float,
        result: dict[str, Any],
        clock: Callable[[], float] = monotonic,
    ) -> dict[str, Any]:
        """Commit and finish a run using its immutable staged candidate.

        This is the recovery-safe worker boundary. If the process stops after
        the cycle transaction, a later lease holder can call this method again:
        the same candidate is loaded, the cycle commit is replayed idempotently,
        progress is advanced, and the terminal run write is retried.
        """
        clock_started = clock()

        def current_epoch() -> float:
            elapsed = clock() - clock_started
            if not math.isfinite(elapsed) or elapsed < 0:
                raise ValueError("monotonic clock moved backwards")
            return float(now_epoch) + elapsed

        # Validate the run lifecycle before loading the staged candidate.
        # load_candidate advances the lease clock watermark; a rejected
        # pre-commit call must not mutate that watermark as a side effect.
        run = self.get_run(run_id)
        if run["monitoring_id"] != monitoring_id or run["state"] != "running":
            raise ValueError("candidate run is not active for this monitoring identity")
        completed_steps = run["completed_steps"]
        if completed_steps not in (list(_STEPS[:-1]), list(_STEPS)):
            raise ValueError(
                "pre-commit lifecycle steps must be completed before cycle commit"
            )
        candidate = self.load_candidate(
            run_id,
            monitoring_id,
            owner_id,
            lease_token,
            now_epoch=current_epoch(),
        )
        if candidate is None:
            raise ValueError("run has no staged candidate to commit")
        cycle = self.store.commit_cycle(
            candidate["snapshot"],
            candidate["diff"],
            scope=scope,
            run_id=run_id,
            owner_id=owner_id,
            lease_token=lease_token,
            now_epoch=current_epoch(),
            candidate_digest=candidate["candidate_digest"],
            clock=clock,
        )
        progress = self.update_progress(
            run_id,
            monitoring_id,
            owner_id,
            lease_token,
            list(_STEPS),
            {
                "checkpoint_committed": True,
                "candidate_digest": candidate["candidate_digest"],
            },
            now_epoch=current_epoch(),
        )
        finished = self.finish(
            run_id,
            monitoring_id,
            owner_id,
            lease_token,
            "succeeded",
            "complete",
            result,
            now_epoch=current_epoch(),
        )
        return {
            "cycle": cycle,
            "progress": progress,
            "run": finished,
            "candidate_digest": candidate["candidate_digest"],
        }

    def finish(
        self,
        run_id: str,
        monitoring_id: str,
        owner_id: str,
        lease_token: str,
        outcome: str,
        completeness: str,
        result: dict[str, Any],
        *,
        now_epoch: int | float,
    ) -> dict[str, Any]:
        """Finish a run with explicit completeness and safe removal semantics."""
        monitoring_id = _validate_monitoring_id(monitoring_id)
        if not isinstance(run_id, str) or not _RUN_ID_RE.fullmatch(run_id):
            raise ValueError("run_id must be a 32-character lowercase hex identifier")
        if outcome not in _OUTCOMES:
            raise ValueError("outcome must be succeeded, partial, failed, or cancelled")
        if completeness != _OUTCOMES[outcome]:
            raise ValueError("completeness does not match the terminal outcome")
        if not isinstance(result, dict):
            raise TypeError("result must be an object")
        result_value = {
            **result,
            "completeness": completeness,
            "removals_actionable": outcome == "succeeded",
        }
        result_json = _canonical_json(result_value)
        if len(result_json.encode("utf-8")) > _MAX_RESULT_BYTES:
            raise ValueError("run result exceeds the 64 KiB limit")
        with self.store._session() as connection:
            connection.execute("BEGIN IMMEDIATE")
            try:
                now_text, token_hash, sequence = self._require_lease(
                    connection, monitoring_id, owner_id, lease_token, now_epoch
                )
                row = connection.execute(
                    "SELECT * FROM monitoring_runs "
                    "WHERE run_id = ? AND monitoring_id = ?",
                    (run_id, monitoring_id),
                ).fetchone()
                if row is None:
                    raise KeyError(f"monitoring run {run_id!r} does not exist")
                if (
                    row["claimed_owner"] != owner_id.strip()
                    or row["claimed_lease_hash"] != token_hash
                ):
                    raise ValueError("monitoring run is owned by another lease")
                if row["state"] != "running":
                    if row["state"] == outcome and row["outcome_json"] == result_json:
                        connection.commit()
                        return self._row_to_dict(row)
                    raise ValueError("only a running monitoring run can be completed")
                if outcome == "succeeded":
                    if json.loads(row["completed_steps_json"]) != list(_STEPS):
                        raise ValueError(
                            "successful run requires every lifecycle "
                            "step to be completed"
                        )
                    candidate = connection.execute(
                        "SELECT committed, sequence FROM monitoring_run_candidates "
                        "WHERE run_id = ? AND monitoring_id = ?",
                        (run_id, monitoring_id),
                    ).fetchone()
                    checkpoint = connection.execute(
                        "SELECT last_sequence FROM monitoring_state "
                        "WHERE monitoring_id = ?",
                        (monitoring_id,),
                    ).fetchone()
                    if (
                        candidate is None
                        or not candidate["committed"]
                        or checkpoint is None
                        or candidate["sequence"] != checkpoint["last_sequence"]
                    ):
                        raise ValueError(
                            "successful run requires its staged candidate "
                            "to be committed"
                        )
                self.store._check_capacity(result_json)
                connection.execute(
                    """
                    UPDATE monitoring_runs
                    SET state = ?, outcome_json = ?, current_step = NULL,
                        updated_at = ?
                    WHERE run_id = ?
                    """,
                    (outcome, result_json, now_text, run_id),
                )
                self.store._audit(
                    connection,
                    monitoring_id,
                    sequence,
                    f"monitoring_run_{outcome}",
                    {"run_id": run_id, **result_value},
                    now_text,
                )
                connection.commit()
                updated = connection.execute(
                    "SELECT * FROM monitoring_runs WHERE run_id = ?", (run_id,)
                ).fetchone()
                return self._row_to_dict(updated)
            except Exception:
                connection.rollback()
                raise

    def get_run(self, run_id: str) -> dict[str, Any]:
        if not isinstance(run_id, str) or not _RUN_ID_RE.fullmatch(run_id):
            raise ValueError("run_id must be a 32-character lowercase hex identifier")
        with self.store._session() as connection:
            row = connection.execute(
                "SELECT * FROM monitoring_runs WHERE run_id = ?", (run_id,)
            ).fetchone()
        if row is None:
            raise KeyError(f"monitoring run {run_id!r} does not exist")
        return self._row_to_dict(row)

    def list_runs(
        self, monitoring_id: str, *, limit: int = 100
    ) -> list[dict[str, Any]]:
        monitoring_id = _validate_monitoring_id(monitoring_id)
        if (
            isinstance(limit, bool)
            or not isinstance(limit, int)
            or not 1 <= limit <= 1000
        ):
            raise ValueError("limit must be between 1 and 1000")
        with self.store._session() as connection:
            rows = connection.execute(
                """
                SELECT * FROM monitoring_runs WHERE monitoring_id = ?
                ORDER BY created_at DESC, run_id DESC LIMIT ?
                """,
                (monitoring_id, limit),
            ).fetchall()
        return [self._row_to_dict(row) for row in rows]
