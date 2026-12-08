"""Reproducible, offline SQLite persistence baseline for HELIOS-NET.

Measures setup separately from steady-state ledger writes and recovery. The
workload is synthetic and never performs DNS, socket, or network collection.
"""

from __future__ import annotations

import argparse
import json
import platform
import sqlite3
import statistics
import sys
import tempfile
import time
import tracemalloc
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from core.scope import ScopeEnforcer  # noqa: E402
from engine.graph.model import TypedAssetGraph  # noqa: E402
from engine.monitoring import build_snapshot, compare_snapshots  # noqa: E402
from engine.monitoring_store import MonitoringStore  # noqa: E402
from engine.temporal_graph import TemporalAssetGraph  # noqa: E402
from engine.temporal_graph_recovery import recover_temporal_graph  # noqa: E402

MONITORING_ID = "sqlite-benchmark"
TARGET = "app.example.test"


def _scope() -> ScopeEnforcer:
    return ScopeEnforcer(
        allowed_cidrs=["10.0.0.0/8"],
        allowed_domains=["example.test"],
        ports=[443],
    )


def _snapshot(sequence: int, scope: ScopeEnforcer) -> dict[str, Any]:
    graph = TypedAssetGraph()
    host_id = graph.add_asset("host", f"node-{sequence}.example.test")
    ip_id = graph.add_asset("ip", "10.2.3.4")
    service_id = graph.add_asset("service", "tcp/443/https")
    graph.add_relationship(host_id, ip_id, "resolves_to")
    graph.add_relationship(host_id, service_id, "hosts_service")
    observed = datetime(2026, 1, 1, tzinfo=UTC) + timedelta(minutes=sequence)
    stamp = observed.isoformat(timespec="seconds").replace("+00:00", "Z")
    return build_snapshot(
        monitoring_id=MONITORING_ID,
        sequence=sequence,
        observed_at=stamp,
        target=TARGET,
        graph=graph,
        scope=scope,
    )


def _summary(values: list[float]) -> dict[str, float]:
    ordered = sorted(values)
    nearest_rank = max(1, int(0.95 * len(ordered) + 0.999999))
    p95 = ordered[min(len(ordered) - 1, nearest_rank - 1)]
    return {
        "samples": len(values),
        "median_ms": statistics.median(values),
        "p95_ms": p95,
        "mean_ms": statistics.fmean(values),
    }


def _timed(callable_: Any) -> tuple[Any, float]:
    started = time.perf_counter_ns()
    result = callable_()
    return result, (time.perf_counter_ns() - started) / 1_000_000


def _explain(
    connection: sqlite3.Connection, sql: str, parameters: tuple[Any, ...]
) -> list[dict[str, Any]]:
    rows = connection.execute(f"EXPLAIN QUERY PLAN {sql}", parameters).fetchall()
    return [
        {
            "id": row[0],
            "parent": row[1],
            "notused": row[2],
            "detail": row[3],
        }
        for row in rows
    ]


def run_profile(data_dir: str | Path, *, cycles: int) -> dict[str, Any]:
    if isinstance(cycles, bool) or not isinstance(cycles, int) or cycles < 2:
        raise ValueError("cycles must be an integer >= 2")
    root = Path(data_dir)
    root.mkdir(parents=True, exist_ok=True)
    scope = _scope()

    store, initialization_ms = _timed(lambda: MonitoringStore(root))
    first = _snapshot(1, scope)
    _, baseline_ms = _timed(lambda: store.create_baseline(first, scope=scope))

    timeline = TemporalAssetGraph()
    timeline.ingest(first, complete=True, scope=scope)
    _, first_projection_ms = _timed(
        lambda: store.save_temporal_projection(
            first, timeline.to_dict(), complete=True, scope=scope
        )
    )

    commit_samples: list[float] = []
    projection_samples: list[float] = []
    checkpoint_samples: list[float] = []
    audit_samples: list[float] = []
    event_counts: list[int] = []
    previous = first

    tracemalloc.start()
    try:
        for sequence in range(2, cycles + 1):
            current = _snapshot(sequence, scope)
            diff = compare_snapshots(previous, current, scope=scope)
            event_counts.append(len(diff["events"]))
            _, elapsed = _timed(
                lambda current=current, diff=diff: store.commit_cycle(
                    current, diff, scope=scope
                )
            )
            commit_samples.append(elapsed)

            timeline.ingest(current, complete=True, scope=scope)
            projection = timeline.to_dict()
            _, elapsed = _timed(
                lambda current=current, projection=projection: (
                    store.save_temporal_projection(
                        current, projection, complete=True, scope=scope
                    )
                )
            )
            projection_samples.append(elapsed)
            previous = current

            _, elapsed = _timed(lambda: store.get_checkpoint(MONITORING_ID))
            checkpoint_samples.append(elapsed)
            _, elapsed = _timed(
                lambda: store.read_audit_events(MONITORING_ID, limit=1000)
            )
            audit_samples.append(elapsed)

        _, recovery_ms = _timed(
            lambda: recover_temporal_graph(store, MONITORING_ID, scope=scope)
        )
        _, recovery_records_ms = _timed(
            lambda: store.load_temporal_recovery_records(MONITORING_ID, scope=scope)
        )
        _, peak_bytes = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()

    with store._session() as connection:
        journal_mode = connection.execute("PRAGMA journal_mode").fetchone()[0]
        synchronous = connection.execute("PRAGMA synchronous").fetchone()[0]
        page_size = connection.execute("PRAGMA page_size").fetchone()[0]
        page_count = connection.execute("PRAGMA page_count").fetchone()[0]
        wal_autocheckpoint = connection.execute("PRAGMA wal_autocheckpoint").fetchone()[
            0
        ]
        query_plans = {
            "audit_events": _explain(
                connection,
                """
                SELECT id, sequence, event_type, event_json, created_at
                FROM audit_events
                WHERE monitoring_id = ? AND id > ?
                ORDER BY id LIMIT ?
                """,
                (MONITORING_ID, 0, 100),
            ),
            "alerts_recent": _explain(
                connection,
                """
                SELECT alert_id, kind, subject_id, first_seen_sequence,
                       last_seen_sequence, occurrence_count, payload_json,
                       first_seen_at, last_seen_at
                FROM alerts WHERE monitoring_id = ?
                ORDER BY last_seen_sequence DESC, alert_id LIMIT ?
                """,
                (MONITORING_ID, 100),
            ),
            "temporal_recovery_join": _explain(
                connection,
                """
                SELECT s.sequence, s.snapshot_json, c.projection_digest, c.complete
                FROM snapshots AS s
                LEFT JOIN temporal_graph_cycles AS c
                  ON c.monitoring_id = s.monitoring_id AND c.sequence = s.sequence
                WHERE s.monitoring_id = ?
                ORDER BY s.sequence ASC
                """,
                (MONITORING_ID,),
            ),
            "temporal_projection_latest": _explain(
                connection,
                """
                SELECT sequence, projection_digest, projection_json, complete
                FROM temporal_graph_state WHERE monitoring_id = ?
                """,
                (MONITORING_ID,),
            ),
            "temporal_cycle_count": _explain(
                connection,
                "SELECT COUNT(*) FROM temporal_graph_cycles WHERE monitoring_id = ?",
                (MONITORING_ID,),
            ),
        }

    database_bytes = store.database_size_bytes()
    wal_path = Path(f"{store.db_path}-wal")
    wal_bytes = wal_path.stat().st_size if wal_path.exists() else 0
    shm_path = Path(f"{store.db_path}-shm")
    shm_bytes = shm_path.stat().st_size if shm_path.exists() else 0

    return {
        "schema_version": 1,
        "workload": {
            "monitoring_id": MONITORING_ID,
            "cycles": cycles,
            "assets_per_snapshot": 3,
            "relationships_per_snapshot": 2,
            "diff_events_per_cycle": event_counts[0] if event_counts else 0,
            "network_access": False,
            "synthetic": True,
        },
        "environment": {
            "python": sys.version.split()[0],
            "platform": platform.platform(),
            "sqlite": sqlite3.sqlite_version,
        },
        "setup": {
            "store_initialization_ms": initialization_ms,
            "baseline_creation_ms": baseline_ms,
            "first_temporal_projection_ms": first_projection_ms,
        },
        "steady_state": {
            "commit_cycle": _summary(commit_samples),
            "save_temporal_projection": _summary(projection_samples),
            "get_checkpoint": _summary(checkpoint_samples),
            "read_audit_events": _summary(audit_samples),
            "recovery_full_ms": recovery_ms,
            "recovery_records_load_ms": recovery_records_ms,
        },
        "query_plans": query_plans,
        "storage": {
            "journal_mode": journal_mode,
            "synchronous": synchronous,
            "wal_autocheckpoint_pages": wal_autocheckpoint,
            "page_size_bytes": page_size,
            "page_count": page_count,
            "database_bytes": database_bytes,
            "wal_bytes": wal_bytes,
            "shm_bytes": shm_bytes,
        },
        "memory": {
            "peak_tracemalloc_bytes": peak_bytes,
            "measurement_scope": "steady-state writes, reads and recovery",
            "rss_included": False,
        },
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cycles", type=int, default=50)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--data-dir", type=Path)
    args = parser.parse_args()

    if args.data_dir is None:
        with tempfile.TemporaryDirectory(prefix="helios-sqlite-bench-") as temp:
            result = run_profile(temp, cycles=args.cycles)
    else:
        result = run_profile(args.data_dir, cycles=args.cycles)

    rendered = json.dumps(result, indent=2, sort_keys=True) + "\n"
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered, encoding="utf-8")
    print(rendered, end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
