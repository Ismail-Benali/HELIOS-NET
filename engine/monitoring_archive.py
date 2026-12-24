"""HELIOS-NET :: engine/monitoring_archive.py
Operator-invoked archive, verification, restore, and quiesce tooling for the
monitoring SQLite ledger.

This module implements the Issue #188 ledger half of the archive/recovery
contract:

- ``check_quiesce`` / ``wait_for_quiesce``: quiesce new work and drain
  leases before archival, with a bounded, injectable-clock wait that fails
  closed on timeout.
- ``create_consistent_backup``: consistent snapshots through SQLite's online
  backup API. The main database file is never copied ad hoc, so an active
  rollback journal cannot produce a torn snapshot. Existing destinations
  are never overwritten and a failed copy is removed.
- ``verify_archive``: integrity_check, foreign_key_check, schema version,
  per-table row counts, and checkpoint continuity; optionally compared
  against a reference ledger. ``archive_ledger`` composes quiesce + backup
  + verification into the operator procedure.
- ``restore_archive``: restore-to-new-directory with verification against
  the backup before the restore is reported.

Nothing in this module deletes, prunes, or rewrites ledger history, and no
archive or restore step runs automatically. Retention of the source and
the backup is the operator's documented decision (see
``docs/OPERATIONS-ARCHIVE-RECOVERY.md``). The encrypted WAL format and
key handling in ``core/wal.py`` are untouched.
"""

from __future__ import annotations

import sqlite3
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

from engine.monitoring_store import _DB_SCHEMA_VERSION

_LEDGER_FILENAME = "monitoring.sqlite3"


class LedgerNotQuiescedError(RuntimeError):
    """Raised when the monitoring ledger still has active leases or runs."""


class ArchiveVerificationError(RuntimeError):
    """Raised when a backup or restored database fails verification."""


def _require_number(value: Any, name: str, *, minimum: float | None = None) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise TypeError(f"{name} must be a number, got {type(value).__name__}")
    if minimum is not None and value < minimum:
        raise ValueError(f"{name} must be >= {minimum}, got {value}")
    return float(value)


def _connect_read_only(path: Path) -> sqlite3.Connection:
    uri = path.resolve().as_uri() + "?mode=ro"
    return sqlite3.connect(uri, uri=True)


def check_quiesce(db_path: str | Path, now_epoch: float) -> dict[str, Any]:
    """Report active lease and run blockers without writing to the ledger.

    A lease that has expired counts as drained; a lease still within its
    window, or any queued/running monitoring run, blocks archival. Databases
    that are not monitoring ledgers fail closed.
    """
    _require_number(now_epoch, "now_epoch")
    path = Path(db_path)
    if not path.exists():
        raise FileNotFoundError(f"monitoring ledger not found: {path}")
    connection = _connect_read_only(path)
    try:
        tables = {
            row[0]
            for row in connection.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table'"
            )
        }
        if "monitoring_leases" not in tables:
            raise ArchiveVerificationError(
                f"cannot inspect ledger {path}: not a monitoring ledger"
            )
        active_leases = connection.execute(
            "SELECT monitoring_id, owner_id, expires_at FROM monitoring_leases "
            "WHERE expires_at > ?",
            (now_epoch,),
        ).fetchall()
        if "monitoring_runs" in tables:
            active_runs = connection.execute(
                "SELECT run_id, monitoring_id, state FROM monitoring_runs "
                "WHERE state IN ('queued', 'running')"
            ).fetchall()
        else:
            # The runs table is created lazily by the run queue; a ledger
            # that has never enqueued a run has no run blockers.
            active_runs = []
    except sqlite3.Error as exc:
        raise ArchiveVerificationError(f"cannot inspect ledger {path}: {exc}") from exc
    finally:
        connection.close()
    leases = [
        {"monitoring_id": row[0], "owner_id": row[1], "expires_at": row[2]}
        for row in active_leases
    ]
    runs = [
        {"run_id": row[0], "monitoring_id": row[1], "state": row[2]}
        for row in active_runs
    ]
    return {
        "db_path": str(path),
        "now_epoch": now_epoch,
        "quiesced": not leases and not runs,
        "active_leases": leases,
        "active_runs": runs,
    }


def wait_for_quiesce(
    db_path: str | Path,
    timeout_seconds: float,
    poll_seconds: float = 1.0,
    clock: Callable[[], float] = time.monotonic,
    wall_clock: Callable[[], float] = time.time,
    sleep: Callable[[float], None] = time.sleep,
) -> dict[str, Any]:
    """Poll for a quiesced ledger within a bounded budget; fail closed.

    Wall time feeds lease expiry; the injected monotonic clock bounds the
    wait. On timeout the blocker counts are raised, never ignored.
    """
    _require_number(timeout_seconds, "timeout_seconds", minimum=0)
    _require_number(poll_seconds, "poll_seconds", minimum=0)
    deadline = clock() + timeout_seconds
    while True:
        report = check_quiesce(db_path, now_epoch=wall_clock())
        if report["quiesced"]:
            return report
        if clock() >= deadline:
            raise LedgerNotQuiescedError(
                "timed out waiting for the ledger to quiesce: "
                f"{len(report['active_leases'])} active lease(s) and "
                f"{len(report['active_runs'])} queued/running run(s); stop "
                "workers and let leases expire before archiving"
            )
        sleep(poll_seconds)


def _backup_database(
    source_connection: sqlite3.Connection,
    destination_connection: sqlite3.Connection,
) -> None:
    """Single seam over the online backup API (module level for tests)."""
    source_connection.backup(destination_connection)


def create_consistent_backup(
    db_path: str | Path, backup_path: str | Path
) -> dict[str, Any]:
    """Create a consistent backup through SQLite's online backup API.

    The source is opened read-only and the destination must not exist. A
    failed copy (for example disk-full) is removed; nothing ever overwrites
    the source ledger or an existing file.
    """
    source = Path(db_path)
    destination = Path(backup_path)
    if not source.exists():
        raise FileNotFoundError(f"database not found: {source}")
    if destination.exists():
        raise ValueError(f"refusing to overwrite existing backup {destination}")
    destination.parent.mkdir(parents=True, exist_ok=True)
    source_connection = _connect_read_only(source)
    destination_connection = sqlite3.connect(str(destination))
    try:
        _backup_database(source_connection, destination_connection)
    except BaseException:
        destination_connection.close()
        source_connection.close()
        try:
            destination.unlink()
        except OSError:
            pass
        raise
    destination_connection.close()
    source_connection.close()
    return {
        "backup_path": str(destination),
        "backup_bytes": destination.stat().st_size,
        "created_via": "sqlite3 online backup api",
    }


def _table_names(connection: sqlite3.Connection) -> list[str]:
    return [
        row[0]
        for row in connection.execute(
            "SELECT name FROM sqlite_master WHERE type = 'table' "
            "AND name NOT LIKE 'sqlite_%' ORDER BY name"
        )
    ]


def _row_counts(connection: sqlite3.Connection, tables: list[str]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for table in tables:
        counts[table] = connection.execute(
            f"SELECT COUNT(*) FROM {table}"  # nosec B608 - table names come from sqlite_master
        ).fetchone()[0]
    return counts


def _checkpoints(connection: sqlite3.Connection, tables: list[str]) -> dict[str, int]:
    if "monitoring_state" not in tables:
        return {}
    return {
        monitoring_id: last_sequence
        for monitoring_id, last_sequence in connection.execute(
            "SELECT monitoring_id, last_sequence FROM monitoring_state "
            "ORDER BY monitoring_id"
        )
    }


def _reference_facts(path: Path) -> dict[str, Any]:
    """Read row counts and checkpoints from the reference ledger read-only."""
    if not path.exists():
        raise FileNotFoundError(f"reference database not found: {path}")
    connection = _connect_read_only(path)
    try:
        tables = _table_names(connection)
        facts = {
            "row_counts": _row_counts(connection, tables),
            "checkpoints": _checkpoints(connection, tables),
        }
    except sqlite3.DatabaseError as exc:
        raise ArchiveVerificationError(
            f"cannot read reference database {path}: {exc}"
        ) from exc
    finally:
        connection.close()
    return facts


def verify_archive(
    db_path: str | Path,
    expected_schema_version: int | None = _DB_SCHEMA_VERSION,
    reference_db_path: str | Path | None = None,
) -> dict[str, Any]:
    """Verify integrity, schema version, row counts, and checkpoints.

    When ``reference_db_path`` is given, the archive's per-table row counts
    and monitoring checkpoints must match the reference ledger exactly, so
    row loss or checkpoint regression cannot pass verification.
    """
    if expected_schema_version is not None and (
        isinstance(expected_schema_version, bool)
        or not isinstance(expected_schema_version, int)
    ):
        raise TypeError("expected_schema_version must be an int or None")
    path = Path(db_path)
    if not path.exists():
        raise FileNotFoundError(f"database not found: {path}")
    connection = _connect_read_only(path)
    try:
        integrity = [row[0] for row in connection.execute("PRAGMA integrity_check")]
        foreign_key_violations = connection.execute(
            "PRAGMA foreign_key_check"
        ).fetchall()
        user_version = connection.execute("PRAGMA user_version").fetchone()[0]
        journal_mode = connection.execute("PRAGMA journal_mode").fetchone()[0]
        tables = _table_names(connection)
        row_counts = _row_counts(connection, tables)
        checkpoints = _checkpoints(connection, tables)
    except sqlite3.DatabaseError as exc:
        raise ArchiveVerificationError(f"cannot verify database {path}: {exc}") from exc
    finally:
        connection.close()

    failures: list[str] = []
    if integrity != ["ok"]:
        failures.append(f"integrity_check reported: {integrity}")
    if foreign_key_violations:
        failures.append(
            f"foreign_key_check returned {len(foreign_key_violations)} row(s)"
        )
    if expected_schema_version is not None and user_version != expected_schema_version:
        failures.append(
            f"schema version is {user_version}, expected {expected_schema_version}"
        )
    if reference_db_path is not None:
        reference = _reference_facts(Path(reference_db_path))
        if row_counts != reference["row_counts"]:
            failures.append("row counts differ from the reference ledger")
        if checkpoints != reference["checkpoints"]:
            failures.append("checkpoints differ from the reference ledger")
    if failures:
        raise ArchiveVerificationError("; ".join(failures))
    return {
        "db_path": str(path),
        "verified": True,
        "integrity_check": "ok",
        "schema_version": user_version,
        "journal_mode": journal_mode,
        "row_counts": row_counts,
        "checkpoints": checkpoints,
        "foreign_key_violations": 0,
    }


def archive_ledger(
    db_path: str | Path,
    backup_path: str | Path,
    *,
    now_epoch: float | None = None,
) -> dict[str, Any]:
    """Operator procedure: quiesce gate, backup-API snapshot, verification.

    Refuses to start while leases or queued/running work exist, creates the
    backup through the online backup API, and verifies it against the source
    ledger (integrity, schema version, row counts, checkpoints) before the
    archive is reported. The source ledger is never modified or deleted.
    """
    if now_epoch is None:
        now_epoch = time.time()
    _require_number(now_epoch, "now_epoch")
    path = Path(db_path)
    quiesce = check_quiesce(path, now_epoch)
    if not quiesce["quiesced"]:
        raise LedgerNotQuiescedError(
            f"ledger {path} is not quiesced: "
            f"{len(quiesce['active_leases'])} active lease(s) and "
            f"{len(quiesce['active_runs'])} queued/running run(s); stop "
            "workers and let leases expire before archiving"
        )
    created = create_consistent_backup(path, backup_path)
    verification = verify_archive(Path(backup_path), reference_db_path=path)
    return {
        "db_path": str(path),
        "now_epoch": now_epoch,
        "backup_path": created["backup_path"],
        "backup_bytes": created["backup_bytes"],
        "created_via": created["created_via"],
        "quiesce": quiesce,
        "verification": verification,
        "verified": True,
    }


def restore_archive(
    backup_path: str | Path, target_directory: str | Path
) -> dict[str, Any]:
    """Restore a verified backup into a new, isolated directory.

    The backup is copied through the online backup API into
    ``<target>/monitoring.sqlite3`` and verified against the backup (row
    counts and checkpoints) before the restore is reported. Existing target
    directories are refused; the source ledger and the backup file are never
    deleted or overwritten by this module.
    """
    backup = Path(backup_path)
    target = Path(target_directory)
    if not backup.exists():
        raise FileNotFoundError(f"backup not found: {backup}")
    if target.exists():
        raise ValueError(f"refusing to overwrite existing target {target}")
    target.mkdir(parents=True)
    restored = target / _LEDGER_FILENAME
    created = create_consistent_backup(backup, restored)
    verification = verify_archive(restored, reference_db_path=backup)
    return {
        "backup_path": str(backup),
        "restored_path": created["backup_path"],
        "restored_bytes": created["backup_bytes"],
        "verification": verification,
        "verified": True,
    }
