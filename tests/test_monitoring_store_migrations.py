"""Schema migration and query-plan regression tests for SQLite alert ordering."""

from __future__ import annotations  # noqa: I001

import sqlite3

from engine.monitoring_store import MonitoringStore


_ALERT_QUERY = """
    SELECT alert_id, kind, subject_id, first_seen_sequence,
           last_seen_sequence, occurrence_count, payload_json,
           first_seen_at, last_seen_at
    FROM alerts WHERE monitoring_id = ?
    ORDER BY last_seen_sequence DESC, alert_id LIMIT ?
"""


def _plan(database: str) -> list[str]:
    with sqlite3.connect(database) as connection:
        return [
            row[3]
            for row in connection.execute(
                f"EXPLAIN QUERY PLAN {_ALERT_QUERY}", ("monitoring", 100)
            )
        ]


def test_alert_index_covers_full_deterministic_ordering(tmp_path):
    store = MonitoringStore(tmp_path)

    details = _plan(str(store.db_path))
    assert any("idx_alerts_recent_v2" in detail for detail in details)
    assert not any("USE TEMP B-TREE" in detail for detail in details)

    with sqlite3.connect(store.db_path) as connection:
        index_columns = connection.execute(
            "PRAGMA index_xinfo('idx_alerts_recent_v2')"
        ).fetchall()

    key_columns = [(row[2], row[3]) for row in index_columns if row[5] == 1]
    assert key_columns == [
        ("monitoring_id", 0),
        ("last_seen_sequence", 1),
        ("alert_id", 0),
    ]


def test_schema_v3_migrates_recent_alert_index_without_data_loss(tmp_path):
    original = MonitoringStore(tmp_path)
    with sqlite3.connect(original.db_path) as connection:
        connection.execute("DROP INDEX IF EXISTS idx_alerts_recent_v2")
        connection.execute(
            """
            CREATE INDEX idx_alerts_recent
            ON alerts(monitoring_id, last_seen_sequence DESC)
            """
        )
        connection.execute(
            """
            INSERT INTO monitoring_state
                (monitoring_id, target, scope_fingerprint, last_sequence,
                 last_observed_at, last_snapshot_json, updated_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                "migration-fixture",
                "app.example.test",
                "scope-fingerprint",
                2,
                "2026-01-01T00:02:00Z",
                "{}",
                "2026-01-01T00:02:00Z",
            ),
        )
        connection.execute(
            """
            INSERT INTO alerts
                (monitoring_id, alert_id, kind, subject_id,
                 first_seen_sequence, last_seen_sequence, occurrence_count,
                 payload_json, first_seen_at, last_seen_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                "migration-fixture",
                "alert:0123456789abcdef01234567",
                "asset_changed",
                "subject-1",
                1,
                2,
                2,
                "{}",
                "2026-01-01T00:01:00Z",
                "2026-01-01T00:02:00Z",
            ),
        )
        connection.execute("DROP TABLE IF EXISTS host_request_slots")
        connection.execute("DROP TABLE IF EXISTS host_request_clock")
        connection.execute("PRAGMA user_version = 3")

    migrated = MonitoringStore(tmp_path)

    with sqlite3.connect(migrated.db_path) as connection:
        version = connection.execute("PRAGMA user_version").fetchone()[0]
        names = {
            row[0]
            for row in connection.execute(
                "SELECT name FROM sqlite_master WHERE type = 'index'"
            )
        }
        retained_alert = connection.execute(
            "SELECT alert_id, occurrence_count FROM alerts WHERE monitoring_id = ?",
            ("migration-fixture",),
        ).fetchone()

    assert retained_alert == ("alert:0123456789abcdef01234567", 2)
    assert version == 6
    assert "idx_alerts_recent" not in names
    assert "idx_alerts_recent_v2" in names
    with sqlite3.connect(migrated.db_path) as connection:
        tables = {
            row[0]
            for row in connection.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table'"
            )
        }
    assert "host_request_slots" in tables
    assert "host_request_clock" in tables
    lease_columns = {
        row[1] for row in connection.execute("PRAGMA table_info(monitoring_leases)")
    }
    assert "boot_id" in lease_columns
    boot_epoch = connection.execute(
        "SELECT boot_id FROM monitoring_boot_epoch WHERE singleton = 1"
    ).fetchone()
    assert boot_epoch is None
    details = _plan(str(migrated.db_path))
    assert any("idx_alerts_recent_v2" in detail for detail in details)
    assert not any("USE TEMP B-TREE" in detail for detail in details)
