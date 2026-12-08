"""Offline A/B microbenchmark for the recent-alert SQLite index.

Compares the existing two-key index with the covering three-key index on the
same synthetic rows and SQLite connection. No network access is performed.
"""

from __future__ import annotations

import argparse
import json
import sqlite3
import statistics
import tempfile
import time
from pathlib import Path
from typing import Any

_BASELINE_INDEX = "idx_alerts_recent"
_CANDIDATE_INDEX = "idx_alerts_recent_v2"


def _query(index_name: str) -> str:
    if index_name not in {_BASELINE_INDEX, _CANDIDATE_INDEX}:
        raise ValueError("unsupported benchmark index")
    return f"""
        SELECT alert_id, kind, subject_id, first_seen_sequence,
               last_seen_sequence, occurrence_count, payload_json,
               first_seen_at, last_seen_at
        FROM alerts INDEXED BY {index_name}
        WHERE monitoring_id = ?
        ORDER BY last_seen_sequence DESC, alert_id ASC
        LIMIT ?
    """


def _summary(samples: list[float]) -> dict[str, float | int]:
    ordered = sorted(samples)
    rank = max(1, int(0.95 * len(ordered) + 0.999999))
    return {
        "samples": len(samples),
        "median_ms": statistics.median(samples),
        "p95_ms": ordered[min(len(ordered) - 1, rank - 1)],
        "mean_ms": statistics.fmean(samples),
    }


def _plan(connection: sqlite3.Connection, sql: str, limit: int) -> list[str]:
    return [
        row[3]
        for row in connection.execute(
            f"EXPLAIN QUERY PLAN {sql}", ("benchmark", limit)
        )
    ]


def run_benchmark(
    database_path: str | Path, *, rows: int = 10000, rounds: int = 100, limit: int = 100
) -> dict[str, Any]:
    for name, value, minimum, maximum in (
        ("rows", rows, 100, 1_000_000),
        ("rounds", rounds, 5, 10_000),
        ("limit", limit, 1, 1000),
    ):
        if (
            isinstance(value, bool)
            or not isinstance(value, int)
            or not minimum <= value <= maximum
        ):
            raise ValueError(
                f"{name} must be an integer between {minimum} and {maximum}"
            )

    path = Path(database_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists():
        path.unlink()

    connection = sqlite3.connect(path)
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
                occurrence_count INTEGER NOT NULL,
                payload_json TEXT NOT NULL,
                first_seen_at TEXT NOT NULL,
                last_seen_at TEXT NOT NULL,
                PRIMARY KEY (monitoring_id, alert_id)
            )
            """
        )
        connection.executemany(
            """
            INSERT INTO alerts
                (monitoring_id, alert_id, kind, subject_id,
                 first_seen_sequence, last_seen_sequence, occurrence_count,
                 payload_json, first_seen_at, last_seen_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                (
                    "benchmark",
                    f"alert:{i:024x}",
                    "asset_changed",
                    f"subject-{i % 250}",
                    max(1, i // 10),
                    i % 1000,
                    1 + i % 7,
                    "{}",
                    "2026-01-01T00:00:00Z",
                    "2026-01-01T00:01:00Z",
                )
                for i in range(rows)
            ),
        )
        connection.execute(
            "CREATE INDEX idx_alerts_recent ON alerts"
            "(monitoring_id, last_seen_sequence DESC)"
        )
        connection.execute(
            "CREATE INDEX idx_alerts_recent_v2 ON alerts"
            "(monitoring_id, last_seen_sequence DESC, alert_id ASC)"
        )
        connection.commit()

        baseline_sql = _query(_BASELINE_INDEX)
        candidate_sql = _query(_CANDIDATE_INDEX)
        baseline_plan = _plan(connection, baseline_sql, limit)
        candidate_plan = _plan(connection, candidate_sql, limit)
        baseline_result = connection.execute(
            baseline_sql, ("benchmark", limit)
        ).fetchall()
        candidate_result = connection.execute(
            candidate_sql, ("benchmark", limit)
        ).fetchall()
        if baseline_result != candidate_result:
            raise AssertionError("baseline and candidate alert ordering differs")

        # Warm both plans before measuring; alternate order to reduce systematic
        # bias from cache temperature and scheduler drift.
        for _ in range(10):
            connection.execute(baseline_sql, ("benchmark", limit)).fetchall()
            connection.execute(candidate_sql, ("benchmark", limit)).fetchall()

        baseline_samples: list[float] = []
        candidate_samples: list[float] = []
        for iteration in range(rounds):
            order = (
                ((_BASELINE_INDEX, baseline_sql), (_CANDIDATE_INDEX, candidate_sql))
                if iteration % 2 == 0
                else (
                    (_CANDIDATE_INDEX, candidate_sql),
                    (_BASELINE_INDEX, baseline_sql),
                )
            )
            for index_name, sql in order:
                started = time.perf_counter_ns()
                connection.execute(sql, ("benchmark", limit)).fetchall()
                elapsed = (time.perf_counter_ns() - started) / 1_000_000
                if index_name == _BASELINE_INDEX:
                    baseline_samples.append(elapsed)
                else:
                    candidate_samples.append(elapsed)

        baseline = _summary(baseline_samples)
        candidate = _summary(candidate_samples)
        speedup = baseline["median_ms"] / candidate["median_ms"]
        return {
            "schema_version": 1,
            "workload": {
                "rows": rows,
                "rounds_per_index": rounds,
                "result_limit": limit,
                "synthetic": True,
                "network_access": False,
            },
            "environment": {
                "sqlite": sqlite3.sqlite_version,
            },
            "parity": {
                "identical_ordered_rows": True,
                "returned_rows": len(baseline_result),
            },
            "query_plans": {
                "baseline": baseline_plan,
                "candidate": candidate_plan,
            },
            "baseline": baseline,
            "candidate": candidate,
            "comparison": {
                "median_speedup": speedup,
                "median_latency_reduction_percent": (
                    (1 - candidate["median_ms"] / baseline["median_ms"]) * 100
                ),
            },
        }
    finally:
        connection.close()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rows", type=int, default=10000)
    parser.add_argument("--rounds", type=int, default=100)
    parser.add_argument("--limit", type=int, default=100)
    parser.add_argument("--database", type=Path)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()

    if args.database is None:
        with tempfile.TemporaryDirectory(prefix="helios-alert-index-") as temp:
            result = run_benchmark(
                Path(temp) / "alerts.sqlite3",
                rows=args.rows,
                rounds=args.rounds,
                limit=args.limit,
            )
    else:
        result = run_benchmark(
            args.database,
            rows=args.rows,
            rounds=args.rounds,
            limit=args.limit,
        )

    rendered = json.dumps(result, indent=2, sort_keys=True) + "\n"
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered, encoding="utf-8")
    print(rendered, end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
