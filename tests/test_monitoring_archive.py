"""HELIOS-NET :: tests/test_monitoring_archive.py
Quiesce, backup, verification, and restore tests for the monitoring ledger."""

import hashlib
import multiprocessing
import os
import sqlite3
from pathlib import Path

import pytest

from core.scope import ScopeEnforcer
from engine.graph.model import Evidence, TypedAssetGraph
from engine.monitoring import build_snapshot, compare_snapshots
from engine.monitoring_archive import (
    ArchiveVerificationError,
    LedgerNotQuiescedError,
    archive_ledger,
    check_quiesce,
    create_consistent_backup,
    restore_archive,
    verify_archive,
    wait_for_quiesce,
)
from engine.monitoring_runs import MonitoringRunQueue
from engine.monitoring_store import MonitoringStore, _canonical_json

_BOOT_A = "11111111-1111-1111-1111-111111111111"

_ALERT_INSERT = (
    "INSERT INTO alerts (monitoring_id, alert_id, kind, subject_id, "
    "first_seen_sequence, last_seen_sequence, occurrence_count, payload_json, "
    "first_seen_at, last_seen_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
)
_ALERT_VALUES = (
    "lab-monitor-01",
    "alert:0123456789abcdef01234567",
    "asset_changed",
    "subject-1",
    1,
    1,
    1,
    "{}",
    "2026-01-01T00:00:00Z",
    "2026-01-01T00:00:00Z",
)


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


def _candidate():
    snapshot = _snapshot(2, 30, open_state=False)
    previous = _snapshot(1, 0)
    diff = compare_snapshots(previous, snapshot, scope=_scope())
    return {"complete": True, "snapshot": snapshot, "diff": diff}


def _candidate_digest(candidate: dict) -> str:
    import hashlib as _hashlib

    payload = _canonical_json(
        {
            "complete": True,
            "diff": candidate["diff"],
            "snapshot": candidate["snapshot"],
        }
    )
    return _hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _file_sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _populated_store(root) -> MonitoringStore:
    store = MonitoringStore(root)
    store.create_baseline(_snapshot(1, 0), scope=_scope())
    candidate = _candidate()
    store.commit_cycle(candidate["snapshot"], candidate["diff"], scope=_scope())
    return store


def _sqlite_crash_child(db_path: str) -> None:
    """Top-level child: die with a write transaction in flight."""
    connection = sqlite3.connect(db_path)
    connection.execute("BEGIN IMMEDIATE")
    connection.execute(_ALERT_INSERT, _ALERT_VALUES)
    os._exit(1)


def test_check_quiesce_reports_lease_and_run_blockers(tmp_path):
    store = _populated_store(tmp_path / "live")

    report = check_quiesce(store.db_path, 1767225601.0)
    assert report["quiesced"] is True
    assert report["active_leases"] == []
    assert report["active_runs"] == []

    lease = store.acquire_lease(
        "lab-monitor-01", "worker-a", now_epoch=1767225601, lease_seconds=600
    )
    assert lease["acquired"] is True
    blocked = check_quiesce(store.db_path, 1767225602.0)
    assert blocked["quiesced"] is False
    assert blocked["active_leases"] == [
        {
            "monitoring_id": "lab-monitor-01",
            "owner_id": "worker-a",
            "expires_at": 1767226201.0,
        }
    ]
    expired = check_quiesce(store.db_path, 1767226202.0)
    assert expired["quiesced"] is True

    queue = MonitoringRunQueue(store)
    queue.enqueue(
        "lab-monitor-01", "once", {}, now_epoch=1767225600, boot_id=_BOOT_A
    )
    queued = check_quiesce(store.db_path, 1767226202.0)
    assert queued["quiesced"] is False
    assert queued["active_runs"][0]["run_id"]
    assert queued["active_runs"][0]["state"] == "queued"


def test_wait_for_quiesce_returns_immediately_when_already_quiesced(tmp_path):
    store = _populated_store(tmp_path / "live")
    slept = []

    report = wait_for_quiesce(
        store.db_path,
        timeout_seconds=5.0,
        wall_clock=lambda: 1767225601.0,
        sleep=lambda seconds: slept.append(seconds),
    )

    assert report["quiesced"] is True
    assert slept == []


def test_wait_for_quiesce_returns_after_lease_expiry(tmp_path):
    store = _populated_store(tmp_path / "live")
    store.acquire_lease(
        "lab-monitor-01", "worker-a", now_epoch=1767225600, lease_seconds=60
    )
    wall = iter([1767225601.0, 1767225661.0])

    report = wait_for_quiesce(
        store.db_path,
        timeout_seconds=120.0,
        clock=lambda: 0.0,
        wall_clock=lambda: next(wall),
        sleep=lambda seconds: None,
    )

    assert report["quiesced"] is True


def test_wait_for_quiesce_times_out_fail_closed(tmp_path):
    store = _populated_store(tmp_path / "live")
    store.acquire_lease(
        "lab-monitor-01", "worker-a", now_epoch=1767225600, lease_seconds=600
    )

    with pytest.raises(LedgerNotQuiescedError, match="timed out"):
        wait_for_quiesce(
            store.db_path,
            timeout_seconds=0.0,
            clock=lambda: 0.0,
            wall_clock=lambda: 1767225601.0,
            sleep=lambda seconds: None,
        )


def test_archive_ledger_refuses_active_lease_and_creates_no_backup(tmp_path):
    store = _populated_store(tmp_path / "live")
    store.acquire_lease(
        "lab-monitor-01", "worker-a", now_epoch=1767225601, lease_seconds=600
    )
    backup_path = tmp_path / "archive" / "monitoring-backup.sqlite3"

    with pytest.raises(LedgerNotQuiescedError, match="not quiesced"):
        archive_ledger(store.db_path, backup_path, now_epoch=1767225602.0)

    assert not backup_path.exists()


def test_archive_ledger_creates_verified_backup(tmp_path):
    store = _populated_store(tmp_path / "live")
    source_sha = _file_sha256(store.db_path)
    backup_path = tmp_path / "archive" / "monitoring-2026-12-24.sqlite3"

    report = archive_ledger(store.db_path, backup_path, now_epoch=1767225600.0)

    assert report["verified"] is True
    assert backup_path.exists()
    verification = report["verification"]
    assert verification["integrity_check"] == "ok"
    assert verification["schema_version"] == 6
    assert verification["row_counts"]["monitoring_state"] == 1
    assert verification["row_counts"]["cycles"] >= 1
    assert verification["checkpoints"] == {"lab-monitor-01": 2}
    assert verification["foreign_key_violations"] == 0
    assert _file_sha256(store.db_path) == source_sha


def test_backup_during_uncommitted_writes_excludes_them(tmp_path):
    store = _populated_store(tmp_path / "live")
    db = str(store.db_path)
    with sqlite3.connect(db) as connection:
        before = connection.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]

    writer = sqlite3.connect(db)
    writer.execute("BEGIN IMMEDIATE")
    writer.execute(_ALERT_INSERT, _ALERT_VALUES)
    backup_path = tmp_path / "mid-write.sqlite3"

    created = create_consistent_backup(store.db_path, backup_path)

    assert created["backup_path"] == str(backup_path)
    with sqlite3.connect(backup_path) as connection:
        during = connection.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]
    assert during == before

    writer.rollback()
    writer.close()
    report = verify_archive(backup_path)
    assert report["verified"] is True


def test_verify_archive_detects_power_loss_page_corruption(tmp_path):
    store = _populated_store(tmp_path / "live")
    backup_path = tmp_path / "torn.sqlite3"
    create_consistent_backup(store.db_path, backup_path)

    raw = backup_path.read_bytes()
    backup_path.write_bytes(raw[: len(raw) - 137])

    with pytest.raises(ArchiveVerificationError):
        verify_archive(backup_path)


def test_verify_archive_rejects_schema_version_mismatch(tmp_path):
    store = _populated_store(tmp_path / "live")
    backup_path = tmp_path / "wrong-version.sqlite3"
    create_consistent_backup(store.db_path, backup_path)
    with sqlite3.connect(backup_path) as connection:
        connection.execute("PRAGMA user_version = 99")

    with pytest.raises(ArchiveVerificationError, match="schema version"):
        verify_archive(backup_path)


def test_verify_archive_against_reference_detects_row_loss(tmp_path):
    store = _populated_store(tmp_path / "live")
    backup_path = tmp_path / "missing-rows.sqlite3"
    create_consistent_backup(store.db_path, backup_path)
    with sqlite3.connect(backup_path) as connection:
        connection.execute(
            "DELETE FROM monitoring_state WHERE monitoring_id = 'lab-monitor-01'"
        )

    with pytest.raises(ArchiveVerificationError, match="row counts"):
        verify_archive(backup_path, reference_db_path=store.db_path)


def test_restore_to_new_directory_is_verified_and_refuses_existing_target(tmp_path):
    store = _populated_store(tmp_path / "live")
    backup_path = tmp_path / "archive" / "monitoring.sqlite3"
    archive_ledger(store.db_path, backup_path, now_epoch=1767225600.0)
    source_sha = _file_sha256(store.db_path)

    target = tmp_path / "restored-001"
    report = restore_archive(backup_path, target)

    restored = target / "monitoring.sqlite3"
    assert report["verified"] is True
    assert report["restored_path"] == str(restored)
    recovered_store = MonitoringStore(target)
    assert recovered_store.get_checkpoint("lab-monitor-01")["last_sequence"] == 2
    snapshot = recovered_store.load_snapshot("lab-monitor-01", 2)
    assert snapshot["sequence"] == 2

    with pytest.raises(ValueError, match="refusing to overwrite"):
        restore_archive(backup_path, target)

    assert store.db_path.exists()
    assert backup_path.exists()
    assert _file_sha256(store.db_path) == source_sha


def test_create_consistent_backup_refuses_to_overwrite_existing_backup(tmp_path):
    store = _populated_store(tmp_path / "live")
    sentinel = tmp_path / "sentinel.sqlite3"
    sentinel.write_bytes(b"sentinel")

    with pytest.raises(ValueError, match="refusing to overwrite"):
        create_consistent_backup(store.db_path, sentinel)

    assert sentinel.read_bytes() == b"sentinel"


def test_disk_full_during_backup_cleans_up_partial_copy(tmp_path, monkeypatch):
    import engine.monitoring_archive as archive

    store = _populated_store(tmp_path / "live")
    source_sha = _file_sha256(store.db_path)

    def fail_after_backup(source_connection, destination_connection):
        source_connection.backup(destination_connection)
        raise sqlite3.OperationalError("database or disk is full")

    monkeypatch.setattr(archive, "_backup_database", fail_after_backup)
    with pytest.raises(sqlite3.OperationalError, match="disk is full"):
        create_consistent_backup(store.db_path, tmp_path / "partial.sqlite3")

    assert not (tmp_path / "partial.sqlite3").exists()
    assert _file_sha256(store.db_path) == source_sha


def test_process_kill_mid_write_leaves_recoverable_ledger(tmp_path):
    store = _populated_store(tmp_path / "live")
    db = str(store.db_path)
    with sqlite3.connect(db) as connection:
        before = connection.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]

    context = multiprocessing.get_context("spawn")
    process = context.Process(target=_sqlite_crash_child, args=(db,))
    process.start()
    process.join(timeout=60)
    if process.is_alive():
        process.terminate()
        process.join()
        pytest.fail("SQLite crash child did not exit")
    assert process.exitcode == 1

    # The first read-write open completes SQLite's hot-journal rollback.
    with sqlite3.connect(db) as connection:
        after = connection.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]
    assert after == before

    backup_path = tmp_path / "post-crash.sqlite3"
    report = archive_ledger(store.db_path, backup_path, now_epoch=1767225600.0)
    assert report["verified"] is True


def test_check_quiesce_fails_closed_on_a_non_ledger_database(tmp_path):
    stray = tmp_path / "strange.sqlite3"
    with sqlite3.connect(stray) as connection:
        connection.execute("CREATE TABLE junk (value TEXT)")

    with pytest.raises(ArchiveVerificationError, match="cannot inspect"):
        check_quiesce(stray, 1767225600.0)


def test_quiesce_and_archive_inputs_fail_closed_on_invalid_types(tmp_path):
    store = _populated_store(tmp_path / "live")

    with pytest.raises(TypeError, match="now_epoch"):
        check_quiesce(store.db_path, True)
    with pytest.raises(TypeError, match="now_epoch"):
        check_quiesce(store.db_path, "1767225600")
    with pytest.raises(TypeError, match="timeout_seconds"):
        wait_for_quiesce(store.db_path, timeout_seconds=True)
    with pytest.raises(ValueError, match="timeout_seconds"):
        wait_for_quiesce(store.db_path, timeout_seconds=-1.0)
    with pytest.raises(TypeError, match="now_epoch"):
        archive_ledger(
            store.db_path, tmp_path / "never.sqlite3", now_epoch=True
        )
