"""Boot-epoch lease fencing, clock-skew, and reboot-recovery contract tests."""

from __future__ import annotations

import hashlib
import math
import sqlite3

import pytest

from core.scope import ScopeEnforcer
from engine.graph.model import Evidence, TypedAssetGraph
from engine.monitoring import build_snapshot, compare_snapshots
from engine.monitoring_runs import MonitoringRunQueue
from engine.monitoring_store import MonitoringStore, _canonical_json
from engine.monitoring_worker import run_next_monitoring_cycle

_BOOT_A = "11111111-1111-1111-1111-111111111111"
_BOOT_B = "22222222-2222-2222-2222-222222222222"


def _candidate_digest(candidate: dict) -> str:
    payload = _canonical_json(
        {
            "complete": True,
            "diff": candidate["diff"],
            "snapshot": candidate["snapshot"],
        }
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _scope() -> ScopeEnforcer:
    return ScopeEnforcer(
        allowed_cidrs=["10.0.0.0/8"],
        allowed_domains=["example.test"],
        ports=[443],
    )


def _graph(*, open_state=True):
    graph = TypedAssetGraph()
    host_id = graph.add_asset("host", "app.example.test")
    graph.add_asset("ip", "10.2.3.4")
    service_id = graph.add_asset(
        "service",
        "tcp/443/https",
        evidence=Evidence(
            source="fixture",
            observed_at="2026-01-01T00:00:00Z",
            reference="fixture:service",
            attributes={"open": open_state},
        ),
    )
    graph.add_relationship(host_id, service_id, "hosts_service")
    return graph


def _snapshot(sequence: int, minute: int, *, open_state=True):
    return build_snapshot(
        monitoring_id="lab-monitor-01",
        sequence=sequence,
        observed_at=f"2026-01-01T00:{minute:02d}:00Z",
        target="app.example.test",
        graph=_graph(open_state=open_state),
        scope=_scope(),
    )


def _baseline(store: MonitoringStore) -> None:
    store.create_baseline(_snapshot(1, 0), scope=_scope())


def _candidate():
    snapshot = _snapshot(2, 30, open_state=False)
    previous = _snapshot(1, 0)
    diff = compare_snapshots(previous, snapshot, scope=_scope())
    return {"complete": True, "snapshot": snapshot, "diff": diff}


def test_register_boot_epoch_is_idempotent_and_rejects_invalid_ids(tmp_path):
    store = MonitoringStore(tmp_path)
    _baseline(store)
    report = store.register_boot_epoch(_BOOT_A, now_epoch=1767225600)
    assert report == {
        "registered": True,
        "recovered_leases": 0,
        "recovered_runs": 0,
    }
    replay = store.register_boot_epoch(_BOOT_A, now_epoch=1767225601)
    assert replay == {
        "registered": False,
        "recovered_leases": 0,
        "recovered_runs": 0,
    }
    for invalid in ("", "   ", "bad boot", "x" * 129, 42, None):
        with pytest.raises(ValueError, match="boot_id"):
            store.register_boot_epoch(invalid, now_epoch=1767225602)


def test_boot_epoch_change_resets_leases_and_requeues_interrupted_runs(tmp_path):
    store = MonitoringStore(tmp_path)
    _baseline(store)
    queue = MonitoringRunQueue(store)
    queue.enqueue("lab-monitor-01", "once", {}, now_epoch=1767225600, boot_id=_BOOT_A)
    lease = store.acquire_lease(
        "lab-monitor-01",
        "worker-a",
        now_epoch=1767225601,
        lease_seconds=600,
        boot_id=_BOOT_A,
    )
    claimed = queue.claim_next(
        "lab-monitor-01", "worker-a", lease["lease_token"], now_epoch=1767225602
    )
    assert claimed is not None
    assert claimed["boot_id"] == _BOOT_A

    report = store.register_boot_epoch(_BOOT_B, now_epoch=1767225700)
    assert report == {
        "registered": True,
        "recovered_leases": 1,
        "recovered_runs": 1,
    }
    recovered = queue.get_run(claimed["run_id"])
    assert recovered["state"] == "queued"
    assert recovered["claimed_owner"] is None
    assert recovered["current_step"] is None
    assert recovered["available_at"] == 0.0
    assert recovered["boot_id"] == _BOOT_B
    assert recovered["completed_steps"] == []

    events = [
        event["event_type"] for event in store.read_audit_events("lab-monitor-01")
    ]
    assert "scheduler_lease_boot_reset" in events
    assert "monitoring_run_boot_recovered" in events

    # A zombie holder from the previous boot fails closed on every boundary.
    with pytest.raises(ValueError, match="monitoring lease does not exist"):
        queue.assert_lease(
            "lab-monitor-01",
            "worker-a",
            lease["lease_token"],
            now_epoch=1767225701,
        )
    with pytest.raises(ValueError, match="monitoring lease does not exist"):
        store.renew_lease(
            "lab-monitor-01",
            "worker-a",
            lease["lease_token"],
            now_epoch=1767225701,
        )
    with pytest.raises(ValueError, match="ownership changed"):
        store.commit_cycle(
            _snapshot(2, 30, open_state=False),
            _candidate()["diff"],
            scope=_scope(),
            run_id=claimed["run_id"],
            owner_id="worker-a",
            lease_token=lease["lease_token"],
            now_epoch=1767225701,
            candidate_digest=_candidate_digest(_candidate()),
        )


def test_reboot_recovery_preserves_staged_candidate_and_commits_idempotently(tmp_path):
    store = MonitoringStore(tmp_path)
    _baseline(store)
    queue = MonitoringRunQueue(store)
    queue.enqueue(
        "lab-monitor-01", "boot-recovery", {}, now_epoch=1767225600, boot_id=_BOOT_A
    )
    lease = store.acquire_lease(
        "lab-monitor-01",
        "worker-a",
        now_epoch=1767225601,
        lease_seconds=600,
        boot_id=_BOOT_A,
    )
    claimed = queue.claim_next(
        "lab-monitor-01", "worker-a", lease["lease_token"], now_epoch=1767225602
    )
    assert claimed is not None
    run_id = claimed["run_id"]
    queue.update_progress(
        run_id,
        "lab-monitor-01",
        "worker-a",
        lease["lease_token"],
        ["preflight", "discovery", "normalization", "analysis"],
        {"staged_before_reboot": True},
        now_epoch=1767225603,
    )
    candidate = _candidate()
    staged = queue.stage_candidate(
        run_id,
        "lab-monitor-01",
        "worker-a",
        lease["lease_token"],
        candidate,
        now_epoch=1767225604,
    )
    assert staged["staged"] is True

    # Reboot: a new process opens the same ledger under a new OS boot epoch.
    store2 = MonitoringStore(tmp_path)
    report = store2.register_boot_epoch(_BOOT_B, now_epoch=1767225700)
    assert report["recovered_leases"] == 1
    assert report["recovered_runs"] == 1
    queue2 = MonitoringRunQueue(store2)

    lease2 = store2.acquire_lease(
        "lab-monitor-01",
        "worker-b",
        now_epoch=1767225701,
        lease_seconds=600,
        boot_id=_BOOT_B,
    )
    reclaimed = queue2.claim_next(
        "lab-monitor-01", "worker-b", lease2["lease_token"], now_epoch=1767225702
    )
    assert reclaimed is not None
    assert reclaimed["run_id"] == run_id
    assert reclaimed["attempt_count"] == 2

    # The immutable candidate survives the reboot byte-for-byte.
    restaged = queue2.stage_candidate(
        run_id,
        "lab-monitor-01",
        "worker-b",
        lease2["lease_token"],
        candidate,
        now_epoch=1767225703,
    )
    assert restaged["already_staged"] is True
    assert restaged["candidate_digest"] == staged["candidate_digest"]

    result = queue2.commit_staged_candidate(
        run_id,
        "lab-monitor-01",
        "worker-b",
        lease2["lease_token"],
        scope=_scope(),
        now_epoch=1767225704,
        result={"target": "app.example.test"},
    )
    assert result["cycle"]["committed"] is True
    assert result["run"]["state"] == "succeeded"
    assert store2.get_checkpoint("lab-monitor-01")["last_sequence"] == 2
    assert store2.load_snapshot("lab-monitor-01", 2)["sequence"] == 2

    # Sequence replay of the same committed cycle is idempotent.
    replay = store2.commit_cycle(
        candidate["snapshot"],
        candidate["diff"],
        scope=_scope(),
    )
    assert replay == {"committed": False, "already_committed": True}


def test_lease_operations_fail_closed_on_foreign_boot_epoch_rows(tmp_path):
    store = MonitoringStore(tmp_path)
    _baseline(store)
    store.register_boot_epoch(_BOOT_A, now_epoch=1767225600)
    lease = store.acquire_lease(
        "lab-monitor-01", "worker-a", now_epoch=1767225601, lease_seconds=600
    )
    queue = MonitoringRunQueue(store)

    # A tampered or foreign-boot lease row must never be usable.
    with store._session() as connection:
        connection.execute(
            "UPDATE monitoring_leases SET boot_id = 'boot-x' WHERE monitoring_id = ?",
            ("lab-monitor-01",),
        )
        connection.commit()

    with pytest.raises(ValueError, match="another OS boot epoch"):
        store.renew_lease(
            "lab-monitor-01",
            "worker-a",
            lease["lease_token"],
            now_epoch=1767225602,
        )
    with pytest.raises(ValueError, match="another OS boot epoch"):
        store.release_lease(
            "lab-monitor-01",
            "worker-a",
            lease["lease_token"],
            now_epoch=1767225602,
        )
    with pytest.raises(ValueError, match="another OS boot epoch"):
        queue.assert_lease(
            "lab-monitor-01",
            "worker-a",
            lease["lease_token"],
            now_epoch=1767225602,
        )
    with pytest.raises(ValueError, match="another OS boot epoch"):
        store.commit_cycle(
            _snapshot(2, 30, open_state=False),
            _candidate()["diff"],
            scope=_scope(),
            run_id="0" * 32,
            owner_id="worker-a",
            lease_token=lease["lease_token"],
            now_epoch=1767225602,
            candidate_digest=_candidate_digest(_candidate()),
        )


def test_wall_clock_sub_ulp_rounding_is_not_a_clock_rollback(tmp_path):
    store = MonitoringStore(tmp_path / "strict")
    watermark = 1767225608.0310001
    rounded_down = math.nextafter(watermark, -math.inf)

    assert rounded_down < watermark
    assert store._accepted_wall_now(rounded_down, watermark) == watermark

    # A real rollback beyond the representational quantum still fails closed
    # when the configured policy tolerance is zero.
    with pytest.raises(ValueError, match="clock moved backwards"):
        store._accepted_wall_now(
            watermark - (10 * math.ulp(watermark)), watermark
        )


def test_wall_clock_backward_tolerance_is_explicit_and_bounded(tmp_path):
    strict = MonitoringStore(tmp_path / "strict")
    _baseline(strict)
    strict.acquire_lease("lab-monitor-01", "worker-a", now_epoch=1000, lease_seconds=60)
    with pytest.raises(ValueError, match="clock moved backwards"):
        strict.acquire_lease(
            "lab-monitor-01", "worker-b", now_epoch=999, lease_seconds=60
        )

    tolerant = MonitoringStore(tmp_path / "tolerant", wall_clock_backward_tolerance=5)
    _baseline(tolerant)
    first = tolerant.acquire_lease(
        "lab-monitor-01", "worker-a", now_epoch=1000, lease_seconds=60
    )
    # A tolerated backward jump is denied but never errors and never lowers
    # the persisted watermark.
    blocked = tolerant.acquire_lease(
        "lab-monitor-01", "worker-b", now_epoch=997, lease_seconds=60
    )
    assert blocked["acquired"] is False
    assert blocked["owner_id"] == "worker-a"
    blocked_again = tolerant.acquire_lease(
        "lab-monitor-01", "worker-c", now_epoch=998, lease_seconds=60
    )
    assert blocked_again["acquired"] is False

    # Renewing during a tolerated backward jump clamps to the watermark, so
    # the lease lifetime is computed from the accepted clock, never extended.
    renewed = tolerant.renew_lease(
        "lab-monitor-01",
        "worker-a",
        first["lease_token"],
        now_epoch=996,
        lease_seconds=60,
    )
    assert renewed == {"renewed": True, "expires_at": 1060.0}

    # A backward jump beyond the configured tolerance fails closed.
    with pytest.raises(ValueError, match="clock moved backwards"):
        tolerant.acquire_lease(
            "lab-monitor-01", "worker-d", now_epoch=990, lease_seconds=60
        )
    with pytest.raises(ValueError, match="between 0 and 60"):
        MonitoringStore(tmp_path / "bad", wall_clock_backward_tolerance=61)


def test_forward_wall_clock_jump_cannot_extend_lease_lifetime(tmp_path):
    store = MonitoringStore(tmp_path)
    _baseline(store)
    store.acquire_lease("lab-monitor-01", "worker-a", now_epoch=1000, lease_seconds=60)
    # A forward jump consumes the old lease; takeover is the only path.
    takeover = store.acquire_lease(
        "lab-monitor-01", "worker-b", now_epoch=2000, lease_seconds=60
    )
    assert takeover["acquired"] is True
    assert takeover["recovered"] is True
    assert takeover["expires_at"] == 2060.0
    # The denied path after the forward jump keeps reporting the new clock.
    denied = store.acquire_lease(
        "lab-monitor-01", "worker-c", now_epoch=2010, lease_seconds=60
    )
    assert denied["acquired"] is False
    assert denied["owner_id"] == "worker-b"
    assert denied["expires_at"] == 2060.0


def test_schema_v5_database_migrates_and_recovers_legacy_rows(tmp_path):
    legacy_dir = tmp_path / "legacy"
    legacy_dir.mkdir()
    db_path = legacy_dir / "monitoring.sqlite3"
    with sqlite3.connect(db_path) as connection:
        connection.execute(
            """
            CREATE TABLE monitoring_state (
                monitoring_id TEXT PRIMARY KEY,
                target TEXT NOT NULL,
                scope_fingerprint TEXT NOT NULL,
                last_sequence INTEGER NOT NULL,
                last_observed_at TEXT NOT NULL,
                last_snapshot_json TEXT NOT NULL,
                updated_at TEXT NOT NULL
            )
            """
        )
        connection.execute(
            """
            CREATE TABLE monitoring_leases (
                monitoring_id TEXT PRIMARY KEY,
                owner_id TEXT NOT NULL,
                lease_token TEXT NOT NULL,
                expires_at REAL NOT NULL,
                last_now REAL NOT NULL,
                FOREIGN KEY (monitoring_id)
                    REFERENCES monitoring_state(monitoring_id)
            )
            """
        )
        connection.execute(
            """
            CREATE TABLE monitoring_runs (
                run_id TEXT PRIMARY KEY,
                monitoring_id TEXT NOT NULL,
                idempotency_key TEXT NOT NULL,
                payload_digest TEXT NOT NULL,
                payload_json TEXT NOT NULL,
                state TEXT NOT NULL,
                attempt_count INTEGER NOT NULL,
                max_attempts INTEGER NOT NULL,
                current_step TEXT,
                completed_steps_json TEXT NOT NULL,
                progress_json TEXT NOT NULL,
                outcome_json TEXT,
                claimed_owner TEXT,
                claimed_lease_hash TEXT,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                available_at REAL NOT NULL DEFAULT 0,
                FOREIGN KEY (monitoring_id)
                    REFERENCES monitoring_state(monitoring_id)
            )
            """
        )
        connection.execute(
            """
            INSERT INTO monitoring_state VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                "lab-monitor-01",
                "app.example.test",
                "scope-fingerprint",
                1,
                "2026-01-01T00:00:00Z",
                "{}",
                "2026-01-01T00:00:00Z",
            ),
        )
        connection.execute(
            """
            INSERT INTO monitoring_leases VALUES (?, ?, ?, ?, ?)
            """,
            ("lab-monitor-01", "legacy-worker", "f" * 32, 1767226200.0, 1767225600.0),
        )
        connection.execute(
            """
            INSERT INTO monitoring_runs (
                run_id, monitoring_id, idempotency_key, payload_digest,
                payload_json, state, attempt_count, max_attempts,
                completed_steps_json, progress_json, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, 'running', 1, 3, '[]', '{}', ?, ?)
            """,
            (
                "a" * 32,
                "lab-monitor-01",
                "legacy-key",
                "0" * 64,
                "{}",
                "2026-01-01T00:00:00Z",
                "2026-01-01T00:00:00Z",
            ),
        )
        connection.execute("PRAGMA user_version = 5")

    store = MonitoringStore(legacy_dir)
    with sqlite3.connect(store.db_path) as connection:
        version = connection.execute("PRAGMA user_version").fetchone()[0]
        lease_columns = {
            row[1] for row in connection.execute("PRAGMA table_info(monitoring_leases)")
        }
        run_columns = {
            row[1] for row in connection.execute("PRAGMA table_info(monitoring_runs)")
        }
    assert version == 6
    assert "boot_id" in lease_columns
    assert "boot_id" in run_columns

    # Populated v5 leases and runs are foreign to any registered boot epoch
    # and are recovered on the first registration.
    report = store.register_boot_epoch(_BOOT_A, now_epoch=1767225700)
    assert report == {
        "registered": True,
        "recovered_leases": 1,
        "recovered_runs": 1,
    }
    queue = MonitoringRunQueue(store)
    legacy_run = queue.get_run("a" * 32)
    assert legacy_run["state"] == "queued"
    assert legacy_run["claimed_owner"] is None
    assert legacy_run["boot_id"] == _BOOT_A
    events = [
        event["event_type"] for event in store.read_audit_events("lab-monitor-01")
    ]
    assert "scheduler_lease_boot_reset" in events
    assert "monitoring_run_boot_recovered" in events


def test_host_request_slots_are_cleared_across_boot_epochs(tmp_path):
    store = MonitoringStore(tmp_path)
    store.register_boot_epoch(_BOOT_A, now_epoch=1767225600)
    store.reserve_host_request_slot("app.example.test", now_monotonic=100.0)
    with store._session() as connection:
        slots = connection.execute(
            "SELECT COUNT(*) FROM host_request_slots"
        ).fetchone()[0]
    assert slots == 1

    store.register_boot_epoch(_BOOT_B, now_epoch=1767225700)
    with store._session() as connection:
        slots_after = connection.execute(
            "SELECT COUNT(*) FROM host_request_slots"
        ).fetchone()[0]
    assert slots_after == 0
    # The new monotonic epoch starts without the stale slot backlog even
    # though its values are far smaller than the old epoch's.
    delay = store.reserve_host_request_slot("app.example.test", now_monotonic=1.0)
    assert delay == 0.0


def test_worker_registers_boot_epoch_before_claiming(tmp_path):
    store = MonitoringStore(tmp_path)
    _baseline(store)
    queue = MonitoringRunQueue(store)
    lease = store.acquire_lease(
        "lab-monitor-01",
        "worker-a",
        now_epoch=1767225601,
        lease_seconds=600,
        boot_id=_BOOT_A,
    )
    result = run_next_monitoring_cycle(
        queue=queue,
        monitoring_id="lab-monitor-01",
        owner_id="worker-a",
        lease_token=lease["lease_token"],
        scope=_scope(),
        now_epoch=1767225602,
        boot_id=_BOOT_A,
    )
    assert result is None  # no queued run; the epoch was still registered
    with store._session() as connection:
        epoch = connection.execute(
            "SELECT boot_id FROM monitoring_boot_epoch WHERE singleton = 1"
        ).fetchone()
    assert epoch is not None
    assert epoch["boot_id"] == _BOOT_A

    # A reboot between cycles recovers the queue before the worker claims;
    # the zombie holder from the previous boot fails closed on its stale token.
    store.register_boot_epoch(_BOOT_B, now_epoch=1767225700)
    lease2 = store.acquire_lease(
        "lab-monitor-01",
        "worker-b",
        now_epoch=1767225701,
        lease_seconds=600,
        boot_id=_BOOT_B,
    )
    assert lease2["acquired"] is True
    with pytest.raises(ValueError, match="ownership changed"):
        run_next_monitoring_cycle(
            queue=queue,
            monitoring_id="lab-monitor-01",
            owner_id="worker-a",
            lease_token=lease["lease_token"],
            scope=_scope(),
            now_epoch=1767225702,
            boot_id=_BOOT_B,
        )
