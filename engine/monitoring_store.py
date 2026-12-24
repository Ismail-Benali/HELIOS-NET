"""Transactional SQLite ledger for offline continuous-monitoring state.

This module persists snapshots, verified diffs, deduplicated alerts, and audit
records. It does not collect data, schedule work, or perform network I/O.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import math
import re
import sqlite3
import uuid
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from time import monotonic
from typing import Any, cast
from urllib.parse import parse_qsl, urlsplit

from core.scope import ScopeEnforcer
from engine.monitoring import (
    _verify_snapshot,
    compare_snapshots,
    validate_snapshot,
)

_ALERT_ID_RE = re.compile(r"alert:[0-9a-f]{24}", re.ASCII)
_DB_SCHEMA_VERSION = 8
_DEFAULT_MAX_DB_BYTES = 256 * 1024 * 1024
_MAX_EVENTS_PER_CYCLE = 5000
_INLINE_CREDENTIAL_FIELDS = {
    "auth",
    "authentication",
    "authorization",
    "proxyauthorization",
    "header",
    "headers",
    "cookie",
    "cookies",
    "setcookie",
    "password",
    "passwd",
    "passphrase",
    "username",
    "secret",
    "clientsecret",
    "apikey",
    "accesstoken",
    "refreshtoken",
    "bearertoken",
    "token",
    "credential",
    "credentials",
    "privatekey",
    "clientkey",
    "clientcertificate",
    "certificatekey",
    "proxy",
    "proxyurl",
}
_INLINE_CREDENTIAL_QUERY_KEYS = {
    "auth",
    "authorization",
    "token",
    "accesstoken",
    "refreshtoken",
    "apikey",
    "clientsecret",
    "password",
    "secret",
    "credential",
    "credentials",
    "signature",
    "session",
    "cookie",
    "key",
}
_INLINE_CREDENTIAL_TEXT_RE = re.compile(
    r"(?:\b(?:authorization|proxy-authorization|cookie|set-cookie|"
    r"x-api-key|api-key|x-auth-token)\s*:"
    r"|\b(?:bearer|basic)\s+[A-Za-z0-9._~+/-]{1,}={0,2}"
    r"|\b(?:API_KEY|ACCESS_TOKEN|CLIENT_SECRET|PASSWORD)\s*=)",
    re.IGNORECASE,
)


def _is_inline_credential_key(normalized: str) -> bool:
    markers = (
        "authorization",
        "cookie",
        "password",
        "passwd",
        "passphrase",
        "secret",
        "apikey",
        "accesstoken",
        "refreshtoken",
        "token",
        "credential",
        "privatekey",
        "clientkey",
        "clientcertificate",
        "certificatekey",
        "auth",
        "session",
    )
    return normalized in _INLINE_CREDENTIAL_FIELDS or any(
        marker in normalized for marker in markers
    )


def _reject_inline_credentials(value: Any) -> None:
    """Reject secret material before monitoring request data reaches SQLite.

    Credentialed collection is not supported by this API. Callers must not put
    secrets in request objects, URL userinfo, credential-bearing query strings,
    or serialized header text; a future credential manager must use references.
    """
    pending = [value]
    seen_containers: set[int] = set()
    while pending:
        current = pending.pop()
        if isinstance(current, (dict, list, tuple)):
            identity = id(current)
            if identity in seen_containers:
                continue
            seen_containers.add(identity)
        if isinstance(current, dict):
            for key, child in current.items():
                if isinstance(key, str):
                    normalized = re.sub(r"[^a-z0-9]", "", key.casefold())
                    if _is_inline_credential_key(normalized):
                        raise ValueError(
                            "inline credential material is not supported in monitoring requests"
                        )
                pending.append(child)
        elif isinstance(current, (list, tuple)):
            pending.extend(current)
        elif isinstance(current, str):
            if _INLINE_CREDENTIAL_TEXT_RE.search(current):
                raise ValueError(
                    "inline credential material is not supported in monitoring requests"
                )
            try:
                parsed = urlsplit(current.strip())
            except ValueError:
                continue
            if parsed.scheme and parsed.netloc:
                if parsed.username is not None or parsed.password is not None:
                    raise ValueError(
                        "inline credential material is not supported in monitoring requests"
                    )
                query_keys = {
                    re.sub(r"[^a-z0-9]", "", key.casefold())
                    for component in (parsed.query, parsed.fragment)
                    for key, _ in parse_qsl(component, keep_blank_values=True)
                }
                if any(
                    key in _INLINE_CREDENTIAL_QUERY_KEYS
                    or _is_inline_credential_key(key)
                    for key in query_keys
                ):
                    raise ValueError(
                        "inline credential material is not supported in monitoring requests"
                    )


def _canonical_json(value: Any) -> str:
    return json.dumps(
        value,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
    )


def _digest(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _validate_monitoring_id(value: Any) -> str:
    if not isinstance(value, str) or not value.strip() or len(value) > 200:
        raise ValueError(
            "monitoring_id must be a non-empty string of at most 200 chars"
        )
    return value.strip()


def _validate_snapshot(snapshot: dict[str, Any], scope: ScopeEnforcer) -> str:
    validate_snapshot(snapshot, scope=scope)
    if snapshot["monitoring_id"] != _validate_monitoring_id(snapshot["monitoring_id"]):
        raise ValueError("snapshot monitoring_id is not normalized")
    return _canonical_json(snapshot)


class MonitoringStore:
    """Durable, bounded, single-writer monitoring ledger backed by SQLite.

    SQLite transactions serialize writers and make snapshot, checkpoint, alert,
    and audit updates atomic. The database has a configurable hard size ceiling;
    no automatic pruning is performed because audit history must not be silently
    discarded.
    """

    def __init__(
        self,
        data_dir: str | Path,
        *,
        max_db_bytes: int = _DEFAULT_MAX_DB_BYTES,
        busy_timeout_ms: int = 5000,
        wall_clock_backward_tolerance: int | float = 0.0,
    ) -> None:
        if (
            isinstance(max_db_bytes, bool)
            or not isinstance(max_db_bytes, int)
            or max_db_bytes < 1024 * 1024
        ):
            raise ValueError("max_db_bytes must be an integer of at least 1 MiB")
        if (
            isinstance(busy_timeout_ms, bool)
            or not isinstance(busy_timeout_ms, int)
            or busy_timeout_ms < 1
            or busy_timeout_ms > 120000
        ):
            raise ValueError("busy_timeout_ms must be between 1 and 120000")
        if (
            isinstance(wall_clock_backward_tolerance, bool)
            or not isinstance(wall_clock_backward_tolerance, (int, float))
            or not math.isfinite(wall_clock_backward_tolerance)
            or not 0 <= wall_clock_backward_tolerance <= 60
        ):
            raise ValueError(
                "wall_clock_backward_tolerance must be between 0 and 60 seconds"
            )
        root = Path(data_dir)
        root.mkdir(parents=True, exist_ok=True)
        self.data_dir = root.resolve()
        self.db_path = self.data_dir / "monitoring.sqlite3"
        if self.db_path.is_symlink():
            raise ValueError("monitoring database path must not be a symlink")
        if self.db_path.resolve(strict=False).parent != self.data_dir:
            raise ValueError("monitoring database path escapes data directory")
        self.max_db_bytes = max_db_bytes
        self.busy_timeout_ms = busy_timeout_ms
        self.wall_clock_backward_tolerance = float(wall_clock_backward_tolerance)
        self._initialize()

    def _connect(self) -> sqlite3.Connection:
        if self.db_path.is_symlink():
            raise ValueError("monitoring database path must not be a symlink")
        connection = sqlite3.connect(
            self.db_path,
            timeout=self.busy_timeout_ms / 1000,
            isolation_level=None,
        )
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys = ON")
        connection.execute(f"PRAGMA busy_timeout = {self.busy_timeout_ms}")
        connection.execute("PRAGMA synchronous = FULL")
        page_size = connection.execute("PRAGMA page_size").fetchone()[0]
        max_pages = self.max_db_bytes // page_size
        page_count = connection.execute("PRAGMA page_count").fetchone()[0]
        if page_count > max_pages:
            connection.close()
            raise OSError("existing monitoring database exceeds configured size limit")
        actual_limit = connection.execute(
            f"PRAGMA max_page_count = {max_pages}"
        ).fetchone()[0]
        if actual_limit > max_pages:
            connection.close()
            raise OSError("SQLite could not apply the configured database size limit")
        return connection

    @contextmanager
    def _session(self) -> Iterator[sqlite3.Connection]:
        connection = self._connect()
        try:
            yield connection
        finally:
            connection.close()

    def _initialize(self) -> None:
        with self._session() as connection:
            version = connection.execute("PRAGMA user_version").fetchone()[0]
            if version not in (0, 1, 2, 3, 4, 5, 6, 7, _DB_SCHEMA_VERSION):
                raise RuntimeError(
                    f"unsupported monitoring database schema version: {version}"
                )
            try:
                connection.executescript(
                    """
                    BEGIN IMMEDIATE;
                    CREATE TABLE IF NOT EXISTS monitoring_state (
                        monitoring_id TEXT PRIMARY KEY,
                        target TEXT NOT NULL,
                        scope_fingerprint TEXT NOT NULL,
                        last_sequence INTEGER NOT NULL CHECK(last_sequence >= 0),
                        last_observed_at TEXT NOT NULL,
                        last_snapshot_json TEXT NOT NULL,
                        updated_at TEXT NOT NULL
                    );
                    CREATE TABLE IF NOT EXISTS snapshots (
                        monitoring_id TEXT NOT NULL,
                        sequence INTEGER NOT NULL CHECK(sequence >= 0),
                        observed_at TEXT NOT NULL,
                        graph_digest TEXT NOT NULL,
                        snapshot_json TEXT NOT NULL,
                        PRIMARY KEY (monitoring_id, sequence),
                        FOREIGN KEY (monitoring_id)
                            REFERENCES monitoring_state(monitoring_id)
                    );
                    CREATE TABLE IF NOT EXISTS cycles (
                        monitoring_id TEXT NOT NULL,
                        sequence INTEGER NOT NULL,
                        diff_digest TEXT NOT NULL,
                        diff_json TEXT NOT NULL,
                        committed_at TEXT NOT NULL,
                        PRIMARY KEY (monitoring_id, sequence),
                        FOREIGN KEY (monitoring_id, sequence)
                            REFERENCES snapshots(monitoring_id, sequence)
                    );
                    CREATE TABLE IF NOT EXISTS alerts (
                        monitoring_id TEXT NOT NULL,
                        alert_id TEXT NOT NULL,
                        kind TEXT NOT NULL,
                        subject_id TEXT NOT NULL,
                        first_seen_sequence INTEGER NOT NULL,
                        last_seen_sequence INTEGER NOT NULL,
                        occurrence_count INTEGER NOT NULL CHECK(occurrence_count >= 1),
                        payload_json TEXT NOT NULL,
                        first_seen_at TEXT NOT NULL,
                        last_seen_at TEXT NOT NULL,
                        PRIMARY KEY (monitoring_id, alert_id),
                        FOREIGN KEY (monitoring_id)
                            REFERENCES monitoring_state(monitoring_id)
                    );
                    CREATE TABLE IF NOT EXISTS audit_events (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        monitoring_id TEXT NOT NULL,
                        sequence INTEGER NOT NULL,
                        event_type TEXT NOT NULL,
                        event_json TEXT NOT NULL,
                        created_at TEXT NOT NULL,
                        FOREIGN KEY (monitoring_id)
                            REFERENCES monitoring_state(monitoring_id)
                    );
                    CREATE TABLE IF NOT EXISTS monitoring_leases (
                        monitoring_id TEXT PRIMARY KEY,
                        owner_id TEXT NOT NULL,
                        lease_token TEXT NOT NULL,
                        expires_at REAL NOT NULL,
                        last_now REAL NOT NULL,
                        boot_id TEXT NOT NULL DEFAULT '',
                        FOREIGN KEY (monitoring_id)
                            REFERENCES monitoring_state(monitoring_id)
                    );
                    CREATE TABLE IF NOT EXISTS monitoring_boot_epoch (
                        singleton INTEGER PRIMARY KEY CHECK(singleton = 1),
                        boot_id TEXT NOT NULL
                    );
                    CREATE TABLE IF NOT EXISTS host_request_slots (
                        host_key TEXT PRIMARY KEY,
                        next_allowed_at REAL NOT NULL
                    );
                    CREATE TABLE IF NOT EXISTS host_request_clock (
                        singleton INTEGER PRIMARY KEY CHECK(singleton = 1),
                        last_now REAL NOT NULL
                    );
                    CREATE TABLE IF NOT EXISTS request_reservations (
                        reservation_id TEXT PRIMARY KEY,
                        request_fingerprint TEXT NOT NULL,
                        host_key TEXT NOT NULL,
                        scheduled_at REAL NOT NULL,
                        expires_at REAL NOT NULL
                    );
                    CREATE INDEX IF NOT EXISTS idx_request_reservations_expiry
                        ON request_reservations(expires_at);
                    CREATE TABLE IF NOT EXISTS request_governance_policies (
                        policy_key TEXT PRIMARY KEY,
                        policy_fingerprint TEXT NOT NULL
                    );
                    CREATE TABLE IF NOT EXISTS temporal_graph_state (
                        monitoring_id TEXT PRIMARY KEY,
                        sequence INTEGER NOT NULL CHECK(sequence >= 0),
                        projection_digest TEXT NOT NULL,
                        projection_json TEXT NOT NULL,
                        complete INTEGER NOT NULL CHECK(complete IN (0, 1)),
                        updated_at TEXT NOT NULL,
                        FOREIGN KEY (monitoring_id)
                            REFERENCES monitoring_state(monitoring_id)
                    );
                    CREATE TABLE IF NOT EXISTS temporal_graph_cycles (
                        monitoring_id TEXT NOT NULL,
                        sequence INTEGER NOT NULL CHECK(sequence >= 0),
                        projection_digest TEXT NOT NULL,
                        complete INTEGER NOT NULL CHECK(complete IN (0, 1)),
                        committed_at TEXT NOT NULL,
                        PRIMARY KEY (monitoring_id, sequence),
                        FOREIGN KEY (monitoring_id, sequence)
                            REFERENCES snapshots(monitoring_id, sequence)
                    );
                    CREATE INDEX IF NOT EXISTS idx_lease_expiry
                        ON monitoring_leases(expires_at);
                    DROP INDEX IF EXISTS idx_alerts_recent;
                    CREATE INDEX IF NOT EXISTS idx_alerts_recent_v2
                        ON alerts(
                            monitoring_id,
                            last_seen_sequence DESC,
                            alert_id ASC
                        );
                    CREATE INDEX IF NOT EXISTS idx_audit_monitoring
                        ON audit_events(monitoring_id, id);
                    PRAGMA user_version = 8;
                    COMMIT;
                    """
                )
            except Exception:
                connection.rollback()
                raise
            self._migrate_boot_columns(connection)
        try:
            self.db_path.chmod(0o600)
        except OSError:
            # Permission hardening is best-effort on platforms without POSIX modes.
            pass

    def _check_capacity(self, *documents: str) -> None:
        current_size = self.db_path.stat().st_size if self.db_path.exists() else 0
        incoming = sum(len(item.encode("utf-8")) for item in documents)
        # Reserve page/index overhead; SQLite max_page_count is the hard backstop.
        reserve = 65536 + (len(documents) * 4096)
        if current_size + incoming + reserve > self.max_db_bytes:
            raise OSError(
                "monitoring database size limit reached; archive before retrying"
            )

    @staticmethod
    def _audit(
        connection: sqlite3.Connection,
        monitoring_id: str,
        sequence: int,
        event_type: str,
        payload: dict[str, Any],
        created_at: str,
    ) -> None:
        connection.execute(
            """
            INSERT INTO audit_events
                (monitoring_id, sequence, event_type, event_json, created_at)
            VALUES (?, ?, ?, ?, ?)
            """,
            (monitoring_id, sequence, event_type, _canonical_json(payload), created_at),
        )

    def create_baseline(
        self, snapshot: dict[str, Any], *, scope: ScopeEnforcer
    ) -> dict[str, Any]:
        """Persist the first authorized snapshot and initialize its checkpoint."""
        snapshot_json = _validate_snapshot(snapshot, scope)
        monitoring_id = snapshot["monitoring_id"]
        sequence = snapshot["sequence"]
        observed_at = snapshot["observed_at"]
        with self._session() as connection:
            connection.execute("BEGIN IMMEDIATE")
            try:
                existing = connection.execute(
                    "SELECT last_sequence, last_snapshot_json FROM monitoring_state "
                    "WHERE monitoring_id = ?",
                    (monitoring_id,),
                ).fetchone()
                if existing is not None:
                    if (
                        existing["last_sequence"] == sequence
                        and existing["last_snapshot_json"] == snapshot_json
                    ):
                        connection.commit()
                        return {"created": False, "already_committed": True}
                    raise ValueError(
                        "monitoring identity already has a different baseline"
                    )
                self._check_capacity(snapshot_json)
                connection.execute(
                    """
                    INSERT INTO monitoring_state
                        (monitoring_id, target, scope_fingerprint, last_sequence,
                         last_observed_at, last_snapshot_json, updated_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        monitoring_id,
                        snapshot["target"],
                        snapshot["scope_fingerprint"],
                        sequence,
                        observed_at,
                        snapshot_json,
                        observed_at,
                    ),
                )
                connection.execute(
                    """
                    INSERT INTO snapshots
                        (monitoring_id, sequence, observed_at, graph_digest, snapshot_json)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (
                        monitoring_id,
                        sequence,
                        observed_at,
                        snapshot["graph_digest"],
                        snapshot_json,
                    ),
                )
                self._audit(
                    connection,
                    monitoring_id,
                    sequence,
                    "baseline_created",
                    {
                        "sequence": sequence,
                        "graph_digest": snapshot["graph_digest"],
                        "scope_fingerprint": snapshot["scope_fingerprint"],
                    },
                    observed_at,
                )
                connection.commit()
                return {"created": True, "already_committed": False}
            except Exception:
                connection.rollback()
                raise

    def commit_cycle(
        self,
        snapshot: dict[str, Any],
        diff: dict[str, Any],
        *,
        scope: ScopeEnforcer,
        run_id: str | None = None,
        owner_id: str | None = None,
        lease_token: str | None = None,
        now_epoch: int | float | None = None,
        candidate_digest: str | None = None,
        clock: Callable[[], float] = monotonic,
    ) -> dict[str, Any]:
        """Atomically persist a verified diff, snapshot, checkpoint, alerts and audit.

        Retrying the exact same committed sequence is idempotent. When run
        fencing arguments are supplied, the exact immutable staged candidate,
        current lease, and claimed run are verified in this transaction.
        Reusing a sequence with different content, skipping the checkpoint, or
        changing the active authorization policy fails closed.
        """
        snapshot_json = _validate_snapshot(snapshot, scope)
        if not isinstance(diff, dict):
            raise TypeError("diff must be an object")
        events = diff.get("events")
        if not isinstance(events, list):
            raise ValueError("diff.events must be a list")
        diff_json = _canonical_json(diff)
        monitoring_id = snapshot["monitoring_id"]
        sequence = snapshot["sequence"]
        observed_at = snapshot["observed_at"]
        if len(events) > _MAX_EVENTS_PER_CYCLE:
            raise ValueError("diff exceeds the maximum events per cycle")
        event_documents = [_canonical_json(event) for event in events]
        fenced = any(
            value is not None
            for value in (run_id, owner_id, lease_token, now_epoch, candidate_digest)
        )
        if fenced:
            if (
                not isinstance(run_id, str)
                or re.fullmatch(r"[0-9a-f]{32}", run_id) is None
                or not isinstance(owner_id, str)
                or not owner_id.strip()
                or len(owner_id.strip()) > 128
                or not isinstance(lease_token, str)
                or re.fullmatch(r"[0-9a-f]{32}", lease_token) is None
                or isinstance(now_epoch, bool)
                or not isinstance(now_epoch, (int, float))
                or not math.isfinite(now_epoch)
                or not isinstance(candidate_digest, str)
                or re.fullmatch(r"[0-9a-f]{64}", candidate_digest) is None
            ):
                raise ValueError("complete run-fencing arguments are required")
            self._lease_timestamp(now_epoch)
        candidate_json = _canonical_json(
            {"complete": True, "diff": diff, "snapshot": snapshot}
        )
        if fenced:
            if candidate_digest is None:
                raise ValueError("candidate digest is required for a fenced cycle")
            if _digest(candidate_json) != candidate_digest:
                raise ValueError("candidate digest does not match cycle content")
        clock_started = clock() if fenced else 0.0

        def check_fenced_lease_at_commit(connection: sqlite3.Connection) -> None:
            if not fenced:
                return
            if (
                run_id is None
                or owner_id is None
                or lease_token is None
                or now_epoch is None
            ):
                raise ValueError("complete run-fencing arguments are required")
            elapsed = clock() - clock_started
            if not math.isfinite(elapsed) or elapsed < 0:
                raise ValueError("monotonic clock moved backwards")
            lease = connection.execute(
                "SELECT owner_id, lease_token, expires_at, last_now, boot_id "
                "FROM monitoring_leases WHERE monitoring_id = ?",
                (monitoring_id,),
            ).fetchone()
            if (
                lease is None
                or lease["owner_id"] != owner_id.strip()
                or lease["lease_token"] != lease_token
            ):
                raise ValueError("monitoring lease ownership changed")
            self.enforce_lease_boot_epoch(connection, lease["boot_id"])
            commit_base = self._accepted_wall_now(now_epoch, lease["last_now"])
            commit_epoch = commit_base + elapsed
            if lease["expires_at"] <= commit_epoch:
                raise ValueError("monitoring lease has expired")
            run = connection.execute(
                "SELECT state, claimed_owner, claimed_lease_hash "
                "FROM monitoring_runs WHERE run_id = ? AND monitoring_id = ?",
                (run_id, monitoring_id),
            ).fetchone()
            if (
                run is None
                or run["state"] != "running"
                or run["claimed_owner"] != owner_id.strip()
                or run["claimed_lease_hash"] != _digest(lease_token)
            ):
                raise ValueError("monitoring run is owned by another lease")
            connection.execute(
                "UPDATE monitoring_leases SET last_now = ? WHERE monitoring_id = ?",
                (commit_epoch, monitoring_id),
            )

        with self._session() as connection:
            connection.execute("BEGIN IMMEDIATE")
            try:
                state = connection.execute(
                    "SELECT * FROM monitoring_state WHERE monitoring_id = ?",
                    (monitoring_id,),
                ).fetchone()
                if state is None:
                    raise ValueError(
                        "monitoring baseline must be created before cycles"
                    )
                if fenced:
                    if (
                        run_id is None
                        or owner_id is None
                        or lease_token is None
                        or now_epoch is None
                        or candidate_digest is None
                    ):
                        raise ValueError("complete run-fencing arguments are required")
                    lease = connection.execute(
                        "SELECT owner_id, lease_token, expires_at, last_now, boot_id "
                        "FROM monitoring_leases WHERE monitoring_id = ?",
                        (monitoring_id,),
                    ).fetchone()
                    if (
                        lease is None
                        or lease["owner_id"] != owner_id.strip()
                        or lease["lease_token"] != lease_token
                    ):
                        raise ValueError("monitoring lease ownership changed")
                    self.enforce_lease_boot_epoch(connection, lease["boot_id"])
                    accepted_now = self._accepted_wall_now(now_epoch, lease["last_now"])
                    if lease["expires_at"] <= accepted_now:
                        raise ValueError("monitoring lease has expired")
                    run = connection.execute(
                        "SELECT state, claimed_owner, claimed_lease_hash "
                        "FROM monitoring_runs WHERE run_id = ? AND monitoring_id = ?",
                        (run_id, monitoring_id),
                    ).fetchone()
                    if (
                        run is None
                        or run["state"] != "running"
                        or run["claimed_owner"] != owner_id.strip()
                        or run["claimed_lease_hash"] != _digest(lease_token)
                    ):
                        raise ValueError("monitoring run is owned by another lease")
                    candidate = connection.execute(
                        "SELECT candidate_digest, candidate_json, sequence, committed "
                        "FROM monitoring_run_candidates WHERE run_id = ? "
                        "AND monitoring_id = ?",
                        (run_id, monitoring_id),
                    ).fetchone()
                    if (
                        candidate is None
                        or candidate["candidate_digest"] != candidate_digest
                        or candidate["candidate_json"] != candidate_json
                        or candidate["sequence"] != sequence
                    ):
                        raise ValueError(
                            "matching immutable staged candidate is required"
                        )
                    connection.execute(
                        "UPDATE monitoring_leases SET last_now = ? "
                        "WHERE monitoring_id = ?",
                        (accepted_now, monitoring_id),
                    )
                prior_cycle = connection.execute(
                    "SELECT diff_json FROM cycles WHERE monitoring_id = ? AND sequence = ?",
                    (monitoring_id, sequence),
                ).fetchone()
                if prior_cycle is not None:
                    stored = connection.execute(
                        "SELECT snapshot_json FROM snapshots "
                        "WHERE monitoring_id = ? AND sequence = ?",
                        (monitoring_id, sequence),
                    ).fetchone()
                    if (
                        stored is not None
                        and stored["snapshot_json"] == snapshot_json
                        and prior_cycle["diff_json"] == diff_json
                    ):
                        if fenced:
                            connection.execute(
                                "UPDATE monitoring_run_candidates SET committed = 1 "
                                "WHERE run_id = ? AND candidate_digest = ?",
                                (run_id, candidate_digest),
                            )
                        check_fenced_lease_at_commit(connection)
                        connection.commit()
                        return {"committed": False, "already_committed": True}
                    raise ValueError(
                        "sequence replay contains conflicting cycle content"
                    )
                if sequence <= state["last_sequence"]:
                    raise ValueError(
                        "cycle sequence must advance beyond the durable checkpoint"
                    )
                if snapshot["target"] != state["target"]:
                    raise ValueError("monitoring target changed; create a new baseline")
                if snapshot["scope_fingerprint"] != state["scope_fingerprint"]:
                    raise ValueError("monitoring scope changed; create a new baseline")
                previous = json.loads(state["last_snapshot_json"])
                expected_diff = compare_snapshots(previous, snapshot, scope=scope)
                if _canonical_json(expected_diff) != diff_json:
                    raise ValueError(
                        "diff does not match the durable checkpoint and snapshot"
                    )
                if (
                    diff.get("monitoring_id") != monitoring_id
                    or diff.get("from_sequence") != state["last_sequence"]
                    or diff.get("to_sequence") != sequence
                ):
                    raise ValueError("diff sequence envelope does not match checkpoint")
                self._check_capacity(
                    snapshot_json, diff_json, *event_documents, *event_documents
                )
                connection.execute(
                    """
                    INSERT INTO snapshots
                        (monitoring_id, sequence, observed_at, graph_digest, snapshot_json)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (
                        monitoring_id,
                        sequence,
                        observed_at,
                        snapshot["graph_digest"],
                        snapshot_json,
                    ),
                )
                connection.execute(
                    """
                    INSERT INTO cycles
                        (monitoring_id, sequence, diff_digest, diff_json, committed_at)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (
                        monitoring_id,
                        sequence,
                        _digest(diff_json),
                        diff_json,
                        observed_at,
                    ),
                )
                connection.execute(
                    """
                    UPDATE monitoring_state
                    SET last_sequence = ?, last_observed_at = ?,
                        last_snapshot_json = ?, updated_at = ?
                    WHERE monitoring_id = ?
                    """,
                    (sequence, observed_at, snapshot_json, observed_at, monitoring_id),
                )
                for event in diff["events"]:
                    if (
                        not isinstance(event, dict)
                        or not isinstance(event.get("alert_id"), str)
                        or _ALERT_ID_RE.fullmatch(event["alert_id"]) is None
                        or not isinstance(event.get("kind"), str)
                        or not isinstance(event.get("subject_id"), str)
                    ):
                        raise ValueError("diff contains an invalid alert event")
                    existing_alert = connection.execute(
                        """
                        SELECT first_seen_sequence FROM alerts
                        WHERE monitoring_id = ? AND alert_id = ?
                        """,
                        (monitoring_id, event["alert_id"]),
                    ).fetchone()
                    if existing_alert is None:
                        connection.execute(
                            """
                            INSERT INTO alerts
                                (monitoring_id, alert_id, kind, subject_id,
                                 first_seen_sequence, last_seen_sequence,
                                 occurrence_count, payload_json, first_seen_at, last_seen_at)
                            VALUES (?, ?, ?, ?, ?, ?, 1, ?, ?, ?)
                            """,
                            (
                                monitoring_id,
                                event["alert_id"],
                                event["kind"],
                                event["subject_id"],
                                sequence,
                                sequence,
                                _canonical_json(event),
                                observed_at,
                                observed_at,
                            ),
                        )
                        self._audit(
                            connection,
                            monitoring_id,
                            sequence,
                            "alert_first_seen",
                            event,
                            observed_at,
                        )
                    else:
                        connection.execute(
                            """
                            UPDATE alerts
                            SET last_seen_sequence = ?, occurrence_count = occurrence_count + 1,
                                payload_json = ?, last_seen_at = ?
                            WHERE monitoring_id = ? AND alert_id = ?
                            """,
                            (
                                sequence,
                                _canonical_json(event),
                                observed_at,
                                monitoring_id,
                                event["alert_id"],
                            ),
                        )
                        self._audit(
                            connection,
                            monitoring_id,
                            sequence,
                            "alert_reobserved",
                            event,
                            observed_at,
                        )
                self._audit(
                    connection,
                    monitoring_id,
                    sequence,
                    "cycle_committed",
                    {
                        "from_sequence": state["last_sequence"],
                        "to_sequence": sequence,
                        "event_count": len(diff["events"]),
                        "diff_digest": _digest(diff_json),
                    },
                    observed_at,
                )
                if fenced:
                    connection.execute(
                        "UPDATE monitoring_run_candidates SET committed = 1 "
                        "WHERE run_id = ? AND candidate_digest = ?",
                        (run_id, candidate_digest),
                    )
                check_fenced_lease_at_commit(connection)
                connection.commit()
                return {"committed": True, "already_committed": False}
            except Exception:
                connection.rollback()
                raise

    def save_temporal_projection(
        self,
        snapshot: dict[str, Any],
        projection: dict[str, Any],
        *,
        complete: bool,
        scope: ScopeEnforcer,
    ) -> dict[str, Any]:
        """Persist the latest temporal projection against an exact durable snapshot.

        The projection is a materialized view over the monitoring ledger. Its
        cycle marker and latest state are committed atomically. Replaying the
        same projection is idempotent; conflicting or stale projections fail
        closed. Partial projections are persisted but never upgraded to complete.
        """
        snapshot_json = _validate_snapshot(snapshot, scope)
        if not isinstance(complete, bool):
            raise TypeError("complete must be an explicit boolean")
        if not isinstance(projection, dict):
            raise TypeError("projection must be an object")
        if (
            projection.get("schema_version") != "1.0"
            or projection.get("monitoring_id") != snapshot["monitoring_id"]
            or projection.get("target") != snapshot["target"]
            or projection.get("scope_fingerprint") != snapshot["scope_fingerprint"]
            or projection.get("last_sequence") != snapshot["sequence"]
            or not isinstance(projection.get("subjects"), list)
            or not isinstance(projection.get("events"), list)
            or not isinstance(projection.get("limits"), dict)
        ):
            raise ValueError(
                "temporal projection does not match the authorized snapshot"
            )
        projection_json = _canonical_json(projection)
        projection_digest = _digest(projection_json)
        monitoring_id = snapshot["monitoring_id"]
        sequence = snapshot["sequence"]
        observed_at = snapshot["observed_at"]

        with self._session() as connection:
            connection.execute("BEGIN IMMEDIATE")
            try:
                state = connection.execute(
                    "SELECT target, scope_fingerprint, last_sequence "
                    "FROM monitoring_state WHERE monitoring_id = ?",
                    (monitoring_id,),
                ).fetchone()
                if state is None:
                    raise ValueError(
                        "monitoring baseline must exist before temporal persistence"
                    )
                stored_snapshot = connection.execute(
                    "SELECT snapshot_json FROM snapshots "
                    "WHERE monitoring_id = ? AND sequence = ?",
                    (monitoring_id, sequence),
                ).fetchone()
                if (
                    stored_snapshot is None
                    or stored_snapshot["snapshot_json"] != snapshot_json
                ):
                    raise ValueError(
                        "temporal projection requires the exact durable snapshot"
                    )

                prior = connection.execute(
                    "SELECT projection_digest, complete FROM temporal_graph_cycles "
                    "WHERE monitoring_id = ? AND sequence = ?",
                    (monitoring_id, sequence),
                ).fetchone()
                if prior is not None:
                    if (
                        prior["projection_digest"] == projection_digest
                        and bool(prior["complete"]) is complete
                    ):
                        connection.commit()
                        return {"saved": False, "already_saved": True}
                    raise ValueError("conflicting temporal projection replay")

                if (
                    state["target"] != snapshot["target"]
                    or state["scope_fingerprint"] != snapshot["scope_fingerprint"]
                ):
                    raise ValueError("monitoring identity or scope changed")
                if state["last_sequence"] != sequence:
                    raise ValueError(
                        "temporal projection must match the latest durable checkpoint"
                    )

                current = connection.execute(
                    "SELECT sequence FROM temporal_graph_state WHERE monitoring_id = ?",
                    (monitoring_id,),
                ).fetchone()
                if current is not None and sequence <= current["sequence"]:
                    raise ValueError("temporal projection sequence must advance")

                self._check_capacity(projection_json)
                connection.execute(
                    """
                    INSERT INTO temporal_graph_cycles
                        (monitoring_id, sequence, projection_digest, complete, committed_at)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (
                        monitoring_id,
                        sequence,
                        projection_digest,
                        int(complete),
                        observed_at,
                    ),
                )
                connection.execute(
                    """
                    INSERT INTO temporal_graph_state
                        (monitoring_id, sequence, projection_digest, projection_json,
                         complete, updated_at)
                    VALUES (?, ?, ?, ?, ?, ?)
                    ON CONFLICT(monitoring_id) DO UPDATE SET
                        sequence = excluded.sequence,
                        projection_digest = excluded.projection_digest,
                        projection_json = excluded.projection_json,
                        complete = excluded.complete,
                        updated_at = excluded.updated_at
                    """,
                    (
                        monitoring_id,
                        sequence,
                        projection_digest,
                        projection_json,
                        int(complete),
                        observed_at,
                    ),
                )
                self._audit(
                    connection,
                    monitoring_id,
                    sequence,
                    "temporal_projection_saved",
                    {
                        "projection_digest": projection_digest,
                        "complete": complete,
                        "subject_count": len(projection["subjects"]),
                        "event_count": len(projection["events"]),
                    },
                    observed_at,
                )
                connection.commit()
                return {"saved": True, "already_saved": False}
            except Exception:
                connection.rollback()
                raise

    def load_temporal_projection(self, monitoring_id: str) -> dict[str, Any] | None:
        """Load and integrity-check the latest durable temporal projection."""
        normalized_id = _validate_monitoring_id(monitoring_id)
        with self._session() as connection:
            row = connection.execute(
                "SELECT sequence, projection_digest, projection_json, complete "
                "FROM temporal_graph_state WHERE monitoring_id = ?",
                (normalized_id,),
            ).fetchone()
        if row is None:
            return None
        if _digest(row["projection_json"]) != row["projection_digest"]:
            raise ValueError("temporal projection digest mismatch")
        projection = json.loads(row["projection_json"])
        if (
            projection.get("monitoring_id") != normalized_id
            or projection.get("last_sequence") != row["sequence"]
        ):
            raise ValueError("temporal projection checkpoint mismatch")
        return {
            "sequence": row["sequence"],
            "complete": bool(row["complete"]),
            "projection_digest": row["projection_digest"],
            "projection": projection,
        }

    def load_temporal_recovery_records(
        self, monitoring_id: str, *, scope: ScopeEnforcer
    ) -> dict[str, Any]:
        """Load a complete, verified snapshot/completeness ledger for explicit replay.

        Recovery is intentionally fail-closed: every durable snapshot must have
        a temporal cycle marker, sequences must be contiguous, and the latest
        materialized projection must agree with its marker and checkpoint.
        """
        normalized_id = _validate_monitoring_id(monitoring_id)
        with self._session() as connection:
            state = connection.execute(
                "SELECT monitoring_id, target, scope_fingerprint, last_sequence "
                "FROM monitoring_state WHERE monitoring_id = ?",
                (normalized_id,),
            ).fetchone()
            if state is None:
                raise KeyError(f"monitoring identity {normalized_id!r} has no baseline")
            rows = connection.execute(
                """
                SELECT s.sequence, s.snapshot_json, c.projection_digest, c.complete
                FROM snapshots AS s
                LEFT JOIN temporal_graph_cycles AS c
                  ON c.monitoring_id = s.monitoring_id AND c.sequence = s.sequence
                WHERE s.monitoring_id = ?
                ORDER BY s.sequence ASC
                """,
                (normalized_id,),
            ).fetchall()
            latest = connection.execute(
                """
                SELECT sequence, projection_digest, projection_json, complete
                FROM temporal_graph_state WHERE monitoring_id = ?
                """,
                (normalized_id,),
            ).fetchone()
            marker_count = connection.execute(
                "SELECT COUNT(*) FROM temporal_graph_cycles WHERE monitoring_id = ?",
                (normalized_id,),
            ).fetchone()[0]

        if not rows:
            raise ValueError("temporal recovery requires a durable baseline snapshot")
        if len(rows) != marker_count or any(
            row["projection_digest"] is None for row in rows
        ):
            raise ValueError(
                "temporal recovery is incomplete: every snapshot needs "
                "a persisted completeness marker"
            )

        records: list[dict[str, Any]] = []
        previous_sequence: int | None = None
        previous_time: datetime | None = None
        for row in rows:
            sequence = row["sequence"]
            if previous_sequence is not None and sequence != previous_sequence + 1:
                raise ValueError("temporal recovery snapshot sequence gap")
            snapshot = cast(dict[str, Any], json.loads(row["snapshot_json"]))
            _verify_snapshot(snapshot, "stored recovery snapshot")
            _validate_snapshot(snapshot, scope)
            if (
                snapshot["monitoring_id"] != normalized_id
                or snapshot["target"] != state["target"]
                or snapshot["scope_fingerprint"] != state["scope_fingerprint"]
                or snapshot["sequence"] != sequence
            ):
                raise ValueError(
                    "temporal recovery snapshot identity or scope mismatch"
                )
            observed_at = datetime.fromisoformat(
                snapshot["observed_at"].replace("Z", "+00:00")
            )
            if previous_time is not None and observed_at <= previous_time:
                raise ValueError("temporal recovery snapshot time did not advance")
            complete_value = row["complete"]
            if complete_value not in (0, 1):
                raise ValueError("temporal recovery completeness marker is invalid")
            records.append({"snapshot": snapshot, "complete": bool(complete_value)})
            previous_sequence = sequence
            previous_time = observed_at

        if previous_sequence != state["last_sequence"]:
            raise ValueError("temporal recovery does not reach the durable checkpoint")
        if latest is None or latest["sequence"] != previous_sequence:
            raise ValueError("latest temporal projection is missing or stale")
        if (
            latest["projection_digest"] != rows[-1]["projection_digest"]
            or latest["complete"] != rows[-1]["complete"]
            or _digest(latest["projection_json"]) != latest["projection_digest"]
        ):
            raise ValueError("latest temporal projection integrity mismatch")
        projection = cast(dict[str, Any], json.loads(latest["projection_json"]))
        if (
            projection.get("monitoring_id") != normalized_id
            or projection.get("target") != state["target"]
            or projection.get("scope_fingerprint") != state["scope_fingerprint"]
            or projection.get("last_sequence") != previous_sequence
        ):
            raise ValueError("latest temporal projection checkpoint mismatch")
        return {
            "checkpoint": dict(state),
            "records": records,
            "latest_projection": projection,
            "latest_complete": bool(latest["complete"]),
            "latest_sequence": latest["sequence"],
        }

    def reserve_host_request_slot(
        self,
        host: str,
        *,
        now_monotonic: int | float,
        min_interval_seconds: int | float = 0.1,
        reservation_id: str | None = None,
        reservation_fingerprint: str | None = None,
        idempotency_retention_seconds: int = 3600,
        policy_key: str | None = None,
        policy_fingerprint: str | None = None,
    ) -> float:
        """Reserve a per-host slot in this SQLite ledger.

        Optional reservation identity makes the operation idempotent across
        process restarts and lost responses. This remains a single-ledger
        limiter; it does not coordinate independent SQLite databases.
        """
        if not isinstance(host, str) or not host.strip() or len(host.strip()) > 253:
            raise ValueError("host must be a non-empty hostname or IP address")
        raw_host = host.strip().lower().rstrip(".")
        if not raw_host or any(char.isspace() for char in raw_host):
            raise ValueError("host must be a valid hostname or IP address")
        address_text = raw_host.split("%", 1)[0]
        try:
            host_key = str(ipaddress.ip_address(address_text))
        except ValueError:
            try:
                host_key = raw_host.encode("idna").decode("ascii").lower()
            except UnicodeError as exc:
                raise ValueError("host must be a valid hostname or IP address") from exc
            if len(host_key) > 253 or any(
                re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label) is None
                for label in host_key.split(".")
            ):
                raise ValueError("host must be a valid hostname or IP address")

        if isinstance(now_monotonic, bool) or not isinstance(
            now_monotonic, (int, float)
        ):
            raise ValueError("now_monotonic must be a finite monotonic timestamp")
        try:
            now = float(now_monotonic)
            interval = float(min_interval_seconds)
            finite = math.isfinite(now) and math.isfinite(interval)
        except (OverflowError, TypeError, ValueError):
            finite = False
            now = 0.0
            interval = 0.0
        if not finite or now < 0:
            raise ValueError("now_monotonic must be a finite non-negative timestamp")
        if isinstance(min_interval_seconds, bool) or not 0.01 <= interval <= 60.0:
            raise ValueError("min_interval_seconds must be between 0.01 and 60")

        if reservation_id is None:
            if reservation_fingerprint is not None:
                raise ValueError("reservation_fingerprint requires reservation_id")
        else:
            if not isinstance(reservation_id, str) or not re.fullmatch(
                r"[A-Za-z0-9][A-Za-z0-9._:-]{15,127}", reservation_id
            ):
                raise ValueError("reservation_id must be 16-128 safe ASCII characters")
            if (
                not isinstance(reservation_fingerprint, str)
                or re.fullmatch(r"[0-9a-f]{64}", reservation_fingerprint) is None
            ):
                raise ValueError("reservation_fingerprint must be a SHA-256 digest")
            if (
                isinstance(idempotency_retention_seconds, bool)
                or not isinstance(idempotency_retention_seconds, int)
                or not 60 <= idempotency_retention_seconds <= 86400
            ):
                raise ValueError(
                    "idempotency_retention_seconds must be between 60 and 86400"
                )

        if policy_key is None:
            if policy_fingerprint is not None:
                raise ValueError("policy_fingerprint requires policy_key")
        elif (
            not isinstance(policy_key, str)
            or re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}", policy_key) is None
            or not isinstance(policy_fingerprint, str)
            or re.fullmatch(r"[0-9a-f]{64}", policy_fingerprint) is None
        ):
            raise ValueError("policy key and fingerprint must be valid")

        with self._session() as connection:
            connection.execute("BEGIN IMMEDIATE")
            try:
                clock_row = connection.execute(
                    "SELECT last_now FROM host_request_clock WHERE singleton = 1"
                ).fetchone()
                if clock_row is None:
                    connection.execute(
                        "INSERT INTO host_request_clock (singleton, last_now) VALUES (1, ?)",
                        (now,),
                    )
                elif now < float(clock_row["last_now"]):
                    # time.monotonic() resets only when the OS boot epoch resets.
                    # No request from the previous boot can still be in flight.
                    connection.execute("DELETE FROM host_request_slots")
                    connection.execute("DELETE FROM request_reservations")
                    connection.execute(
                        "UPDATE host_request_clock SET last_now = ? WHERE singleton = 1",
                        (now,),
                    )
                else:
                    connection.execute(
                        "UPDATE host_request_clock SET last_now = ? WHERE singleton = 1",
                        (now,),
                    )

                if policy_key is not None:
                    policy_row = connection.execute(
                        "SELECT policy_fingerprint FROM request_governance_policies "
                        "WHERE policy_key = ?",
                        (policy_key,),
                    ).fetchone()
                    if policy_row is None:
                        connection.execute(
                            "INSERT INTO request_governance_policies "
                            "(policy_key, policy_fingerprint) VALUES (?, ?)",
                            (policy_key, policy_fingerprint),
                        )
                    elif policy_row["policy_fingerprint"] != policy_fingerprint:
                        raise ValueError(
                            "request governance policy changed for this SQLite ledger"
                        )

                if reservation_id is not None:
                    connection.execute(
                        "DELETE FROM request_reservations WHERE expires_at <= ?",
                        (now,),
                    )
                    existing = connection.execute(
                        "SELECT request_fingerprint, host_key, scheduled_at "
                        "FROM request_reservations WHERE reservation_id = ?",
                        (reservation_id,),
                    ).fetchone()
                    if existing is not None:
                        if (
                            existing["request_fingerprint"] != reservation_fingerprint
                            or existing["host_key"] != host_key
                        ):
                            raise ValueError(
                                "reservation ID was reused for a different request or budget"
                            )
                        delay = max(0.0, float(existing["scheduled_at"]) - now)
                        connection.commit()
                        return delay
                    count = connection.execute(
                        "SELECT COUNT(*) FROM request_reservations"
                    ).fetchone()[0]
                    if count >= 100000:
                        raise OverflowError(
                            "global request reservation idempotency capacity reached"
                        )

                row = connection.execute(
                    "SELECT next_allowed_at FROM host_request_slots WHERE host_key = ?",
                    (host_key,),
                ).fetchone()
                if row is None:
                    count = connection.execute(
                        "SELECT COUNT(*) FROM host_request_slots"
                    ).fetchone()[0]
                    if count >= 100000:
                        raise OverflowError("global host request-slot capacity reached")
                    scheduled_at = now
                    next_allowed = scheduled_at + interval
                    connection.execute(
                        "INSERT INTO host_request_slots (host_key, next_allowed_at) "
                        "VALUES (?, ?)",
                        (host_key, next_allowed),
                    )
                else:
                    scheduled_at = max(now, float(row["next_allowed_at"]))
                    connection.execute(
                        "UPDATE host_request_slots SET next_allowed_at = ? "
                        "WHERE host_key = ?",
                        (scheduled_at + interval, host_key),
                    )
                delay = scheduled_at - now
                if reservation_id is not None:
                    connection.execute(
                        "INSERT INTO request_reservations "
                        "(reservation_id, request_fingerprint, host_key, scheduled_at, expires_at) "
                        "VALUES (?, ?, ?, ?, ?)",
                        (
                            reservation_id,
                            reservation_fingerprint,
                            host_key,
                            scheduled_at,
                            now + idempotency_retention_seconds,
                        ),
                    )
                connection.commit()
                return delay
            except Exception:
                connection.rollback()
                raise

    @staticmethod
    def _lease_timestamp(now_epoch: int | float) -> str:
        if isinstance(now_epoch, bool) or not isinstance(now_epoch, (int, float)):
            raise ValueError("now_epoch must be a finite Unix timestamp")
        try:
            finite = math.isfinite(now_epoch)
        except OverflowError:
            finite = False
        if not finite:
            raise ValueError("now_epoch must be a finite Unix timestamp")
        try:
            return (
                datetime.fromtimestamp(now_epoch, tz=UTC)
                .isoformat()
                .replace("+00:00", "Z")
            )
        except (OverflowError, OSError, ValueError) as exc:
            raise ValueError(
                "now_epoch is outside the supported timestamp range"
            ) from exc

    @staticmethod
    def _validate_lease_request(
        owner_id: str, lease_seconds: int | float
    ) -> tuple[str, float]:
        if (
            not isinstance(owner_id, str)
            or not owner_id.strip()
            or len(owner_id.strip()) > 128
        ):
            raise ValueError("owner_id must be a non-empty string of at most 128 chars")
        if isinstance(lease_seconds, bool) or not isinstance(
            lease_seconds, (int, float)
        ):
            raise ValueError("lease_seconds must be between 1 and 3600")
        try:
            finite = math.isfinite(lease_seconds)
        except OverflowError:
            finite = False
        if not finite or not 1 <= lease_seconds <= 3600:
            raise ValueError("lease_seconds must be between 1 and 3600")
        return owner_id.strip(), float(lease_seconds)

    def _migrate_boot_columns(self, connection: sqlite3.Connection) -> None:
        """Add the schema-v6 boot-epoch columns to pre-existing tables."""
        connection.execute("BEGIN IMMEDIATE")
        try:
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS monitoring_boot_epoch (
                    singleton INTEGER PRIMARY KEY CHECK(singleton = 1),
                    boot_id TEXT NOT NULL
                )
                """
            )
            for table in ("monitoring_leases", "monitoring_runs"):
                columns = {
                    row["name"]
                    for row in connection.execute(f"PRAGMA table_info({table})")
                }
                if columns and "boot_id" not in columns:
                    connection.execute(
                        f"ALTER TABLE {table} "
                        "ADD COLUMN boot_id TEXT NOT NULL DEFAULT ''"
                    )
            connection.commit()
        except Exception:
            connection.rollback()
            raise

    @staticmethod
    def _validate_boot_id(boot_id: str) -> str:
        if (
            not isinstance(boot_id, str)
            or not boot_id.strip()
            or len(boot_id.strip()) > 128
            or re.fullmatch(r"[0-9A-Za-z][0-9A-Za-z._-]{0,127}", boot_id.strip())
            is None
        ):
            raise ValueError(
                "boot_id must be a non-empty identifier of at most 128 characters"
            )
        return boot_id.strip()

    def _accepted_wall_now(
        self, now_epoch: int | float, last_now: int | float
    ) -> float:
        """Return the accepted wall-clock now against the persisted watermark.

        A backward wall-clock jump within the configured tolerance clamps to
        the watermark so the watermark never moves backwards. A larger jump
        fails closed. Forward jumps are accepted as-is: they can only shorten
        remaining lease validity, never extend it.
        """
        now = float(now_epoch)
        watermark = float(last_now)
        if now >= watermark:
            return now
        representational_tolerance = max(math.ulp(now), math.ulp(watermark))
        if watermark - now <= max(
            self.wall_clock_backward_tolerance, representational_tolerance
        ):
            return watermark
        raise ValueError("scheduler clock moved backwards")

    @staticmethod
    def _registered_boot_epoch(connection: sqlite3.Connection) -> str | None:
        row = connection.execute(
            "SELECT boot_id FROM monitoring_boot_epoch WHERE singleton = 1"
        ).fetchone()
        return None if row is None else str(row["boot_id"])

    def enforce_lease_boot_epoch(
        self, connection: sqlite3.Connection, lease_boot_id: Any
    ) -> None:
        """Fail closed when a lease belongs to another OS boot epoch."""
        registered = self._registered_boot_epoch(connection)
        if registered is not None and str(lease_boot_id) != registered:
            raise ValueError("monitoring lease belongs to another OS boot epoch")

    def _ensure_boot_epoch(
        self, connection: sqlite3.Connection, boot_id: str, now_text: str
    ) -> dict[str, Any]:
        """Register the OS boot epoch and recover earlier-boot state in place.

        Recovery is required only when the persisted epoch changes: leases
        from another boot epoch are reset with an audit record, interrupted
        runs are returned to the queue, staged candidates survive untouched,
        and global host request slots from the old monotonic epoch are
        cleared. Re-registering the same epoch is a no-op.
        """
        epoch = self._registered_boot_epoch(connection)
        if epoch == boot_id:
            return {"registered": False, "recovered_leases": 0, "recovered_runs": 0}

        def _sequence(monitoring_id: str) -> int:
            state = connection.execute(
                "SELECT last_sequence FROM monitoring_state WHERE monitoring_id = ?",
                (monitoring_id,),
            ).fetchone()
            return int(state["last_sequence"]) if state is not None else 0

        if epoch is None:
            connection.execute(
                "INSERT INTO monitoring_boot_epoch (singleton, boot_id) VALUES (1, ?)",
                (boot_id,),
            )
        else:
            connection.execute(
                "UPDATE monitoring_boot_epoch SET boot_id = ? WHERE singleton = 1",
                (boot_id,),
            )
        recovered_leases = 0
        stale_leases = connection.execute(
            "SELECT monitoring_id, owner_id, boot_id FROM monitoring_leases "
            "WHERE boot_id != ?",
            (boot_id,),
        ).fetchall()
        for lease in stale_leases:
            self._audit(
                connection,
                lease["monitoring_id"],
                _sequence(lease["monitoring_id"]),
                "scheduler_lease_boot_reset",
                {
                    "old_boot_id": str(lease["boot_id"]),
                    "old_owner_id": str(lease["owner_id"]),
                    "new_boot_id": boot_id,
                },
                now_text,
            )
            recovered_leases += 1
        connection.execute(
            "DELETE FROM monitoring_leases WHERE boot_id != ?", (boot_id,)
        )
        recovered_runs = 0
        runs_table = connection.execute(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?",
            ("monitoring_runs",),
        ).fetchone()
        if runs_table is not None:
            stale_runs = connection.execute(
                "SELECT run_id, monitoring_id, boot_id FROM monitoring_runs "
                "WHERE state = 'running' AND boot_id != ?",
                (boot_id,),
            ).fetchall()
            for run in stale_runs:
                self._audit(
                    connection,
                    run["monitoring_id"],
                    _sequence(run["monitoring_id"]),
                    "monitoring_run_boot_recovered",
                    {
                        "run_id": str(run["run_id"]),
                        "old_boot_id": str(run["boot_id"]),
                        "new_boot_id": boot_id,
                    },
                    now_text,
                )
                recovered_runs += 1
            connection.execute(
                """
                UPDATE monitoring_runs
                SET state = 'queued', available_at = 0, current_step = NULL,
                    claimed_owner = NULL, claimed_lease_hash = NULL,
                    boot_id = ?, updated_at = ?
                WHERE state = 'running' AND boot_id != ?
                """,
                (boot_id, now_text, boot_id),
            )
            connection.execute(
                "UPDATE monitoring_runs SET boot_id = ? "
                "WHERE state = 'queued' AND boot_id != ?",
                (boot_id, boot_id),
            )
        connection.execute("DELETE FROM host_request_slots")
        connection.execute("DELETE FROM host_request_clock")
        return {
            "registered": True,
            "recovered_leases": recovered_leases,
            "recovered_runs": recovered_runs,
        }

    def register_boot_epoch(
        self, boot_id: str, *, now_epoch: int | float
    ) -> dict[str, Any]:
        """Register the current OS boot epoch and recover earlier-boot state.

        Reboot recovery is explicit, transactional, and auditable. Wall-clock
        timestamps in the audit trail are records only; they never extend or
        preserve lease validity across boot epochs. A lease from another boot
        epoch is dead regardless of any wall-clock reading because no process
        from that boot can still hold it.
        """
        boot_id = self._validate_boot_id(boot_id)
        now_text = self._lease_timestamp(now_epoch)
        with self._session() as connection:
            connection.execute("BEGIN IMMEDIATE")
            try:
                report = self._ensure_boot_epoch(connection, boot_id, now_text)
                connection.commit()
                return report
            except Exception:
                connection.rollback()
                raise

    def acquire_lease(
        self,
        monitoring_id: str,
        owner_id: str,
        *,
        now_epoch: int | float,
        lease_seconds: int | float = 60,
        boot_id: str | None = None,
    ) -> dict[str, Any]:
        """Atomically acquire or take over an expired per-monitoring lease.

        Time is injected by the caller for deterministic tests. A clock value
        earlier than the last accepted value is rejected; callers must not
        interpret an active lease as permission to start a second run. When a
        boot identifier is supplied, the OS boot epoch is registered first and
        any earlier-boot lease is recovered before acquisition.
        """
        monitoring_id = _validate_monitoring_id(monitoring_id)
        owner_id, duration = self._validate_lease_request(owner_id, lease_seconds)
        now_text = self._lease_timestamp(now_epoch)
        token = uuid.uuid4().hex
        with self._session() as connection:
            connection.execute("BEGIN IMMEDIATE")
            try:
                if boot_id is not None:
                    normalized_boot = self._validate_boot_id(boot_id)
                    self._ensure_boot_epoch(connection, normalized_boot, now_text)
                lease_boot = self._registered_boot_epoch(connection) or ""
                state = connection.execute(
                    "SELECT last_sequence FROM monitoring_state WHERE monitoring_id = ?",
                    (monitoring_id,),
                ).fetchone()
                if state is None:
                    raise KeyError(
                        f"monitoring identity {monitoring_id!r} has no baseline"
                    )
                lease = connection.execute(
                    "SELECT owner_id, lease_token, expires_at, last_now "
                    "FROM monitoring_leases WHERE monitoring_id = ?",
                    (monitoring_id,),
                ).fetchone()
                if lease is not None:
                    accepted_now = self._accepted_wall_now(now_epoch, lease["last_now"])
                    if lease["expires_at"] > accepted_now:
                        denied = {
                            "requesting_owner": owner_id,
                            "current_owner": lease["owner_id"],
                            "expires_at": lease["expires_at"],
                        }
                        self._check_capacity(_canonical_json(denied))
                        connection.execute(
                            "UPDATE monitoring_leases SET last_now = ? "
                            "WHERE monitoring_id = ?",
                            (accepted_now, monitoring_id),
                        )
                        self._audit(
                            connection,
                            monitoring_id,
                            state["last_sequence"],
                            "scheduler_lease_denied",
                            denied,
                            now_text,
                        )
                        connection.commit()
                        return {
                            "acquired": False,
                            "owner_id": lease["owner_id"],
                            "expires_at": lease["expires_at"],
                        }
                    connection.execute(
                        "UPDATE monitoring_leases SET owner_id = ?, lease_token = ?, "
                        "expires_at = ?, last_now = ?, boot_id = ? "
                        "WHERE monitoring_id = ?",
                        (
                            owner_id,
                            token,
                            accepted_now + duration,
                            accepted_now,
                            lease_boot,
                            monitoring_id,
                        ),
                    )
                    action = "scheduler_lease_recovered"
                else:
                    connection.execute(
                        "INSERT INTO monitoring_leases "
                        "(monitoring_id, owner_id, lease_token, expires_at, "
                        "last_now, boot_id) "
                        "VALUES (?, ?, ?, ?, ?, ?)",
                        (
                            monitoring_id,
                            owner_id,
                            token,
                            float(now_epoch) + duration,
                            float(now_epoch),
                            lease_boot,
                        ),
                    )
                    action = "scheduler_lease_acquired"
                payload = {
                    "owner_id": owner_id,
                    "expires_at": (
                        accepted_now + duration
                        if lease is not None
                        else float(now_epoch) + duration
                    ),
                    "lease_action": action,
                }
                self._check_capacity(_canonical_json(payload))
                self._audit(
                    connection,
                    monitoring_id,
                    state["last_sequence"],
                    action,
                    payload,
                    now_text,
                )
                connection.commit()
                return {
                    "acquired": True,
                    "owner_id": owner_id,
                    "lease_token": token,
                    "expires_at": payload["expires_at"],
                    "recovered": action == "scheduler_lease_recovered",
                }
            except Exception:
                connection.rollback()
                raise

    def renew_lease(
        self,
        monitoring_id: str,
        owner_id: str,
        lease_token: str,
        *,
        now_epoch: int | float,
        lease_seconds: int | float = 60,
    ) -> dict[str, Any]:
        """Renew only the current, unexpired lease; stale owners fail closed."""
        monitoring_id = _validate_monitoring_id(monitoring_id)
        owner_id, duration = self._validate_lease_request(owner_id, lease_seconds)
        now_text = self._lease_timestamp(now_epoch)
        if not isinstance(lease_token, str) or not re.fullmatch(
            r"[0-9a-f]{32}", lease_token
        ):
            raise ValueError("lease_token must be a 32-character lowercase hex token")
        expires_at = float(now_epoch) + duration
        with self._session() as connection:
            connection.execute("BEGIN IMMEDIATE")
            try:
                state = connection.execute(
                    "SELECT last_sequence FROM monitoring_state WHERE monitoring_id = ?",
                    (monitoring_id,),
                ).fetchone()
                lease = connection.execute(
                    "SELECT owner_id, lease_token, expires_at, last_now, boot_id "
                    "FROM monitoring_leases WHERE monitoring_id = ?",
                    (monitoring_id,),
                ).fetchone()
                if state is None or lease is None:
                    raise ValueError("monitoring lease does not exist")
                if lease["owner_id"] != owner_id or lease["lease_token"] != lease_token:
                    raise ValueError("monitoring lease ownership changed")
                self.enforce_lease_boot_epoch(connection, lease["boot_id"])
                accepted_now = self._accepted_wall_now(now_epoch, lease["last_now"])
                if lease["expires_at"] <= accepted_now:
                    raise ValueError("expired monitoring lease cannot be renewed")
                expires_at = accepted_now + duration
                connection.execute(
                    "UPDATE monitoring_leases SET expires_at = ?, last_now = ? "
                    "WHERE monitoring_id = ? AND owner_id = ? AND lease_token = ?",
                    (
                        expires_at,
                        accepted_now,
                        monitoring_id,
                        owner_id,
                        lease_token,
                    ),
                )
                payload = {"owner_id": owner_id, "expires_at": expires_at}
                self._check_capacity(_canonical_json(payload))
                self._audit(
                    connection,
                    monitoring_id,
                    state["last_sequence"],
                    "scheduler_lease_renewed",
                    payload,
                    now_text,
                )
                connection.commit()
                return {"renewed": True, "expires_at": expires_at}
            except Exception:
                connection.rollback()
                raise

    def release_lease(
        self,
        monitoring_id: str,
        owner_id: str,
        lease_token: str,
        *,
        now_epoch: int | float,
    ) -> bool:
        """Release the lease only when both owner and opaque token still match."""
        monitoring_id = _validate_monitoring_id(monitoring_id)
        owner_id = self._validate_lease_request(owner_id, 1)[0]
        now_text = self._lease_timestamp(now_epoch)
        if not isinstance(lease_token, str) or not re.fullmatch(
            r"[0-9a-f]{32}", lease_token
        ):
            raise ValueError("lease_token must be a 32-character lowercase hex token")
        with self._session() as connection:
            connection.execute("BEGIN IMMEDIATE")
            try:
                state = connection.execute(
                    "SELECT last_sequence FROM monitoring_state WHERE monitoring_id = ?",
                    (monitoring_id,),
                ).fetchone()
                lease = connection.execute(
                    "SELECT owner_id, lease_token, last_now, boot_id "
                    "FROM monitoring_leases "
                    "WHERE monitoring_id = ?",
                    (monitoring_id,),
                ).fetchone()
                if state is None or lease is None:
                    connection.commit()
                    return False
                if lease["owner_id"] != owner_id or lease["lease_token"] != lease_token:
                    connection.commit()
                    return False
                self.enforce_lease_boot_epoch(connection, lease["boot_id"])
                accepted_now = self._accepted_wall_now(now_epoch, lease["last_now"])
                payload = {"owner_id": owner_id}
                self._check_capacity(_canonical_json(payload))
                # Keep the row as a per-monitoring clock watermark. Deleting it
                # would let a later process reacquire with a rolled-back clock.
                connection.execute(
                    "UPDATE monitoring_leases SET owner_id = '', lease_token = '', "
                    "expires_at = 0, last_now = ? WHERE monitoring_id = ?",
                    (accepted_now, monitoring_id),
                )
                self._audit(
                    connection,
                    monitoring_id,
                    state["last_sequence"],
                    "scheduler_lease_released",
                    payload,
                    now_text,
                )
                connection.commit()
                return True
            except Exception:
                connection.rollback()
                raise

    def get_checkpoint(self, monitoring_id: str) -> dict[str, Any] | None:
        monitoring_id = _validate_monitoring_id(monitoring_id)
        with self._session() as connection:
            row = connection.execute(
                "SELECT monitoring_id, target, scope_fingerprint, last_sequence, "
                "last_observed_at, updated_at FROM monitoring_state WHERE monitoring_id = ?",
                (monitoring_id,),
            ).fetchone()
        return dict(row) if row is not None else None

    def load_snapshot(self, monitoring_id: str, sequence: int) -> dict[str, Any]:
        monitoring_id = _validate_monitoring_id(monitoring_id)
        if isinstance(sequence, bool) or not isinstance(sequence, int) or sequence < 0:
            raise ValueError("sequence must be a non-negative integer")
        with self._session() as connection:
            row = connection.execute(
                "SELECT snapshot_json FROM snapshots WHERE monitoring_id = ? AND sequence = ?",
                (monitoring_id, sequence),
            ).fetchone()
        if row is None:
            raise KeyError(f"snapshot {monitoring_id!r}/{sequence} does not exist")
        snapshot = cast(dict[str, Any], json.loads(row["snapshot_json"]))
        _verify_snapshot(snapshot, "stored snapshot")
        return snapshot

    def list_alerts(
        self, monitoring_id: str, *, limit: int = 100
    ) -> list[dict[str, Any]]:
        monitoring_id = _validate_monitoring_id(monitoring_id)
        if (
            isinstance(limit, bool)
            or not isinstance(limit, int)
            or not 1 <= limit <= 1000
        ):
            raise ValueError("limit must be between 1 and 1000")
        with self._session() as connection:
            rows = connection.execute(
                """
                SELECT alert_id, kind, subject_id, first_seen_sequence,
                       last_seen_sequence, occurrence_count, payload_json,
                       first_seen_at, last_seen_at
                FROM alerts WHERE monitoring_id = ?
                ORDER BY last_seen_sequence DESC, alert_id LIMIT ?
                """,
                (monitoring_id, limit),
            ).fetchall()
        return [
            {
                "alert_id": row["alert_id"],
                "kind": row["kind"],
                "subject_id": row["subject_id"],
                "first_seen_sequence": row["first_seen_sequence"],
                "last_seen_sequence": row["last_seen_sequence"],
                "occurrence_count": row["occurrence_count"],
                "first_seen_at": row["first_seen_at"],
                "last_seen_at": row["last_seen_at"],
                "payload": json.loads(row["payload_json"]),
            }
            for row in rows
        ]

    def read_audit_events(
        self,
        monitoring_id: str,
        *,
        after_id: int = 0,
        limit: int = 100,
    ) -> list[dict[str, Any]]:
        monitoring_id = _validate_monitoring_id(monitoring_id)
        if isinstance(after_id, bool) or not isinstance(after_id, int) or after_id < 0:
            raise ValueError("after_id must be a non-negative integer")
        if (
            isinstance(limit, bool)
            or not isinstance(limit, int)
            or not 1 <= limit <= 1000
        ):
            raise ValueError("limit must be between 1 and 1000")
        with self._session() as connection:
            rows = connection.execute(
                """
                SELECT id, sequence, event_type, event_json, created_at
                FROM audit_events
                WHERE monitoring_id = ? AND id > ?
                ORDER BY id LIMIT ?
                """,
                (monitoring_id, after_id, limit),
            ).fetchall()
        return [
            {
                "id": row["id"],
                "sequence": row["sequence"],
                "event_type": row["event_type"],
                "payload": json.loads(row["event_json"]),
                "created_at": row["created_at"],
            }
            for row in rows
        ]

    def database_size_bytes(self) -> int:
        """Return the current main database file size (not transient journal size)."""
        return self.db_path.stat().st_size if self.db_path.exists() else 0
