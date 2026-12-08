"""Offline A/B benchmark for alert-index write and storage overhead."""

from __future__ import annotations

import argparse
import json
import sqlite3
import statistics
import tempfile
import time
from pathlib import Path
from typing import Any

_INDEXES = {
    "baseline": "CREATE INDEX idx_alerts_recent ON alerts "
    "(monitoring_id, last_seen_sequence DESC)",
    "candidate": "CREATE INDEX idx_alerts_recent_v2 ON alerts "
    "(monitoring_id, last_seen_sequence DESC, alert_id ASC)",
}


def _summary(values: list[float]) -> dict[str, float | int]:
    ordered = sorted(values)
    p95_rank = max(1, int(0.95 * len(ordered) + 0.999999))
    return {
        "samples": len(values),
        "median_ms": statistics.median(values),
        "p95_ms": ordered[min(len(ordered) - 1, p95_rank - 1)],
        "mean_ms": statistics.fmean(values),
    }


def _connect(path: Path) -> sqlite3.Connection:
    connection = sqlite3.connect(path)
    connection.execute("PRAGMA synchronous = FULL")
    connection.execute("PRAGMA journal_mode = DELETE")
    return connection


def _create_database(path: Path, index_kind: str, seed_rows: int) -> dict[str, Any]:
    connection = _connect(path)
    try:
        connection.execute(
            """
            CREATE TABLE alerts (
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
                PRIMARY KEY (monitoring_id, alert_id)
            )
            """
        )
        connection.execute(_INDEXES[index_kind])
        connection.executemany(
            """
            INSERT INTO alerts (
                monitoring_id, alert_id, kind, subject_id,
                first_seen_sequence, last_seen_sequence, occurrence_count,
                payload_json, first_seen_at, last_seen_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                (
                    "benchmark",
                    f"alert:{index:024x}",
                    "asset_changed",
                    f"subject-{index % 500}",
                    max(1, index // 10),
                    index % 1000,
                    1 + index % 7,
                    '{"evidence":["synthetic"]}',
                    "2026-01-01T00:00:00Z",
                    "2026-01-01T00:01:00Z",
                )
                for index in range(seed_rows)
            ),
        )
        connection.commit()
        database_bytes = path.stat().st_size
        index_bytes = None
        try:
            row = connection.execute(
                "SELECT SUM(pgsize) FROM dbstat WHERE name = ?",
                (
                    "idx_alerts_recent"
                    if index_kind == "baseline"
                    else "idx_alerts_recent_v2",
                ),
            ).fetchone()
            index_bytes = row[0] if row else None
        except sqlite3.OperationalError:
            pass
        return {
            "database_bytes_before_mutation": database_bytes,
            "index_bytes_before_mutation": index_bytes,
            "journal_mode": connection.execute("PRAGMA journal_mode").fetchone()[0],
            "synchronous": connection.execute("PRAGMA synchronous").fetchone()[0],
        }
    finally:
        connection.close()


def _measure_trial(
    path: Path, index_kind: str, seed_rows: int, insert_rows: int
) -> dict[str, Any]:
    setup = _create_database(path, index_kind, seed_rows)
    connection = _connect(path)
    insert_values = [
        (
            "benchmark",
            f"alert:{seed_rows + index:024x}",
            "asset_changed",
            f"subject-{index % 500}",
            seed_rows + index,
            seed_rows + index,
            1,
            '{"evidence":["insert"]}',
            "2026-01-02T00:00:00Z",
            "2026-01-02T00:01:00Z",
        )
        for index in range(insert_rows)
    ]
    try:
        started = time.perf_counter_ns()
        connection.execute("BEGIN IMMEDIATE")
        connection.executemany(
            """
            INSERT INTO alerts (
                monitoring_id, alert_id, kind, subject_id,
                first_seen_sequence, last_seen_sequence, occurrence_count,
                payload_json, first_seen_at, last_seen_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            insert_values,
        )
        connection.commit()
        insert_ms = (time.perf_counter_ns() - started) / 1_000_000

        started = time.perf_counter_ns()
        connection.execute("BEGIN IMMEDIATE")
        connection.execute(
            """
            UPDATE alerts
            SET last_seen_sequence = last_seen_sequence + 1,
                occurrence_count = occurrence_count + 1,
                last_seen_at = '2026-01-03T00:00:00Z'
            WHERE monitoring_id = ?
            """,
            ("benchmark",),
        )
        connection.commit()
        update_ms = (time.perf_counter_ns() - started) / 1_000_000

        count = connection.execute(
            "SELECT COUNT(*) FROM alerts WHERE monitoring_id = ?",
            ("benchmark",),
        ).fetchone()[0]
        expected = seed_rows + insert_rows
        if count != expected:
            raise AssertionError(f"expected {expected} alert rows, got {count}")
        return {
            **setup,
            "insert_ms": insert_ms,
            "update_ms": update_ms,
            "database_bytes_after_mutation": path.stat().st_size,
            "inserted_rows": insert_rows,
            "updated_rows": expected,
            "final_rows": count,
        }
    finally:
        connection.close()


def run_benchmark(
    data_dir: str | Path,
    *,
    seed_rows: int = 10000,
    insert_rows: int = 1000,
    trials: int = 5,
) -> dict[str, Any]:
    for name, value, minimum, maximum in (
        ("seed_rows", seed_rows, 100, 1_000_000),
        ("insert_rows", insert_rows, 1, 100_000),
        ("trials", trials, 3, 25),
    ):
        if (
            isinstance(value, bool)
            or not isinstance(value, int)
            or not minimum <= value <= maximum
        ):
            raise ValueError(
                f"{name} must be an integer between {minimum} and {maximum}"
            )

    root = Path(data_dir)
    root.mkdir(parents=True, exist_ok=True)
    results: dict[str, list[dict[str, Any]]] = {"baseline": [], "candidate": []}
    for trial in range(trials):
        order = (
            ("baseline", "candidate")
            if trial % 2 == 0
            else ("candidate", "baseline")
        )
        for index_kind in order:
            path = root / f"{index_kind}-{trial}.sqlite3"
            if path.exists():
                path.unlink()
            results[index_kind].append(
                _measure_trial(path, index_kind, seed_rows, insert_rows)
            )

    summaries = {}
    for index_kind, samples in results.items():
        summaries[index_kind] = {
            "insert_latency": _summary([item["insert_ms"] for item in samples]),
            "update_latency": _summary([item["update_ms"] for item in samples]),
            "database_bytes_before_mutation_median": statistics.median(
                [item["database_bytes_before_mutation"] for item in samples]
            ),
            "database_bytes_after_mutation_median": statistics.median(
                [item["database_bytes_after_mutation"] for item in samples]
            ),
            "index_bytes_before_mutation_median": (
                statistics.median(
                    [item["index_bytes_before_mutation"] for item in samples]
                )
                if all(
                    item["index_bytes_before_mutation"] is not None
                    for item in samples
                )
                else None
            ),
        }

    return {
        "schema_version": 1,
        "workload": {
            "synthetic": True,
            "network_access": False,
            "seed_rows": seed_rows,
            "insert_rows_per_trial": insert_rows,
            "trials_per_index": trials,
            "transaction_model": (
                "one explicit IMMEDIATE transaction per mutation phase"
            ),
            "durability": "synchronous=FULL",
            "journal_mode": "DELETE",
        },
        "summaries": summaries,
        "trials": results,
        "limitations": [
            "Synthetic local SQLite workload; not a production guarantee.",
            "Setup and seed insertion are excluded from measured mutation latency.",
            "Insert and update phases each use a single batch transaction.",
            (
                "Does not model concurrent readers, multiple writer processes "
                "or filesystem variance."
            ),
        ],
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--seed-rows", type=int, default=10000)
    parser.add_argument("--insert-rows", type=int, default=1000)
    parser.add_argument("--trials", type=int, default=5)
    parser.add_argument("--data-dir", type=Path)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()

    if args.data_dir is None:
        with tempfile.TemporaryDirectory(prefix="helios-alert-write-ab-") as temp:
            result = run_benchmark(
                temp,
                seed_rows=args.seed_rows,
                insert_rows=args.insert_rows,
                trials=args.trials,
            )
    else:
        result = run_benchmark(
            args.data_dir,
            seed_rows=args.seed_rows,
            insert_rows=args.insert_rows,
            trials=args.trials,
        )

    rendered = json.dumps(result, indent=2, sort_keys=True) + "\n"
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered, encoding="utf-8")
    print(rendered, end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
