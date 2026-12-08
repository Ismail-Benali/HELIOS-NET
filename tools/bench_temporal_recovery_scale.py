"""Offline temporal projection and recovery scaling benchmark for HELIOS-NET."""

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
from engine.graph.model import Evidence, TypedAssetGraph  # noqa: E402
from engine.monitoring import build_snapshot, compare_snapshots  # noqa: E402
from engine.monitoring_store import MonitoringStore  # noqa: E402
from engine.temporal_graph import TemporalAssetGraph  # noqa: E402
from engine.temporal_graph_recovery import recover_temporal_graph  # noqa: E402

MONITORING_ID = "temporal-recovery-scale-benchmark"
TARGET = "app.example.test"
REPEATS = 5


def _scope() -> ScopeEnforcer:
    return ScopeEnforcer(
        allowed_cidrs=["10.0.0.0/8"],
        allowed_domains=["example.test"],
        ports=[443],
    )


def _snapshot(sequence: int, scope: ScopeEnforcer) -> dict[str, Any]:
    graph = TypedAssetGraph()
    observed = datetime(2026, 1, 1, tzinfo=UTC) + timedelta(minutes=sequence)
    stamp = observed.isoformat(timespec="seconds").replace("+00:00", "Z")
    evidence = Evidence(
        source="synthetic-temporal-benchmark",
        observed_at=stamp,
        reference=f"cycle:{sequence}",
        attributes={"sequence": sequence},
    )
    host_id = graph.add_asset(
        "host", f"node-{sequence}.example.test", evidence=evidence
    )
    ip_id = graph.add_asset("ip", "10.2.3.4")
    service_id = graph.add_asset("service", "tcp/443/https")
    graph.add_relationship(host_id, ip_id, "resolves_to")
    graph.add_relationship(host_id, service_id, "hosts_service")
    return build_snapshot(
        monitoring_id=MONITORING_ID,
        sequence=sequence,
        observed_at=stamp,
        target=TARGET,
        graph=graph,
        scope=scope,
    )


def _summary(values: list[float]) -> dict[str, float | int]:
    ordered = sorted(values)
    rank = max(1, int(0.95 * len(ordered) + 0.999999))
    return {
        "samples": len(values),
        "median_ms": statistics.median(values),
        "p95_ms": ordered[min(len(ordered) - 1, rank - 1)],
        "mean_ms": statistics.fmean(values),
    }


def _timed(callable_: Any) -> tuple[Any, float]:
    started = time.perf_counter_ns()
    result = callable_()
    return result, (time.perf_counter_ns() - started) / 1_000_000


def _rebuild_projection(
    records: list[dict[str, Any]],
    limits: dict[str, Any],
    scope: ScopeEnforcer,
) -> dict[str, Any]:
    timeline = TemporalAssetGraph(
        max_history_per_subject=limits["max_history_per_subject"],
        max_events=limits["max_events"],
    )
    for record in records:
        timeline.ingest(
            record["snapshot"],
            complete=record["complete"],
            scope=scope,
        )
    return timeline.to_dict()


def run_profile(data_dir: str | Path, *, cycles: int) -> dict[str, Any]:
    if isinstance(cycles, bool) or not isinstance(cycles, int) or cycles < 2:
        raise ValueError("cycles must be an integer >= 2")
    root = Path(data_dir)
    root.mkdir(parents=True, exist_ok=True)
    scope = _scope()
    store = MonitoringStore(root)
    timeline = TemporalAssetGraph()
    save_samples: list[float] = []
    expected_evidence_ids: set[str] = set()

    first = _snapshot(1, scope)
    expected_evidence_ids.add(
        Evidence(
            source="synthetic-temporal-benchmark",
            observed_at=first["observed_at"],
            reference="cycle:1",
            attributes={"sequence": 1},
        ).evidence_id
    )
    store.create_baseline(first, scope=scope)
    timeline.ingest(first, complete=True, scope=scope)
    _, first_save_ms = _timed(
        lambda: store.save_temporal_projection(
            first, timeline.to_dict(), complete=True, scope=scope
        )
    )
    previous = first

    for sequence in range(2, cycles + 1):
        current = _snapshot(sequence, scope)
        expected_evidence_ids.add(
            Evidence(
                source="synthetic-temporal-benchmark",
                observed_at=current["observed_at"],
                reference=f"cycle:{sequence}",
                attributes={"sequence": sequence},
            ).evidence_id
        )
        diff = compare_snapshots(previous, current, scope=scope)
        store.commit_cycle(current, diff, scope=scope)
        timeline.ingest(current, complete=True, scope=scope)
        projection = timeline.to_dict()
        _, elapsed = _timed(
            lambda current=current, projection=projection: (
                store.save_temporal_projection(
                    current, projection, complete=True, scope=scope
                )
            )
        )
        save_samples.append(elapsed)
        previous = current

    # Keep wall-clock timings free of tracemalloc instrumentation overhead.
    load_samples: list[float] = []
    snapshot_decode_samples: list[float] = []
    rebuild_samples: list[float] = []
    replay_samples: list[float] = []
    decode_samples: list[float] = []
    expected_projection = timeline.to_dict()
    projection_json = json.dumps(
        expected_projection,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
    )
    for _ in range(REPEATS):
        ledger, elapsed = _timed(
            lambda: store.load_temporal_recovery_records(MONITORING_ID, scope=scope)
        )
        load_samples.append(elapsed)

        def read_decode_snapshots() -> list[tuple[int, dict[str, Any]]]:
            with store._session() as connection:
                rows = connection.execute(
                    "SELECT sequence, snapshot_json FROM snapshots "
                    "WHERE monitoring_id = ? ORDER BY sequence ASC",
                    (MONITORING_ID,),
                ).fetchall()
            return [
                (row["sequence"], json.loads(row["snapshot_json"]))
                for row in rows
            ]

        decoded_snapshots, elapsed = _timed(read_decode_snapshots)
        snapshot_decode_samples.append(elapsed)
        if [sequence for sequence, _ in decoded_snapshots] != list(
            range(1, cycles + 1)
        ):
            raise AssertionError("snapshot JSON rows are not contiguous and ordered")

        _, elapsed = _timed(lambda: json.loads(projection_json))
        decode_samples.append(elapsed)
        recovered, elapsed = _timed(
            lambda: recover_temporal_graph(store, MONITORING_ID, scope=scope)
        )
        replay_samples.append(elapsed)
        rebuilt, elapsed = _timed(
            lambda records=ledger["records"], limits=expected_projection["limits"]: (
                _rebuild_projection(records, limits, scope)
            )
        )
        rebuild_samples.append(elapsed)
        if rebuilt != expected_projection:
            raise AssertionError("standalone temporal graph rebuild differs")
        if recovered["projection"] != expected_projection:
            raise AssertionError("recovered projection differs from source graph")
        if recovered["records_replayed"] != cycles:
            raise AssertionError("recovery record count differs from cycle count")
        if recovered["sequence"] != cycles:
            raise AssertionError("recovered sequence does not reach checkpoint")
        if len(ledger["records"]) != cycles:
            raise AssertionError("loaded record count differs from cycle count")
        sequences = [record["snapshot"]["sequence"] for record in ledger["records"]]
        if sequences != list(range(1, cycles + 1)):
            raise AssertionError("recovery records are not contiguous and ordered")
        recovered_evidence_ids = {
            evidence_id
            for subject in recovered["projection"]["subjects"]
            for evidence_id in subject["evidence_ids"]
        }
        if not expected_evidence_ids.issubset(recovered_evidence_ids):
            raise AssertionError("recovered temporal graph lost evidence identity")

    # Measure peak allocations in a separate pass so it cannot distort latency.
    tracemalloc.start()
    try:
        recover_temporal_graph(store, MONITORING_ID, scope=scope)
        _, peak_bytes = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()

    with store._session() as connection:
        journal_mode = connection.execute("PRAGMA journal_mode").fetchone()[0]
        synchronous = connection.execute("PRAGMA synchronous").fetchone()[0]
        page_size = connection.execute("PRAGMA page_size").fetchone()[0]
        page_count = connection.execute("PRAGMA page_count").fetchone()[0]
        cycle_count = connection.execute(
            "SELECT COUNT(*) FROM temporal_graph_cycles WHERE monitoring_id = ?",
            (MONITORING_ID,),
        ).fetchone()[0]
        snapshot_count = connection.execute(
            "SELECT COUNT(*) FROM snapshots WHERE monitoring_id = ?",
            (MONITORING_ID,),
        ).fetchone()[0]

    return {
        "cycles": cycles,
        "records_verified": cycles,
        "snapshot_rows": snapshot_count,
        "temporal_cycle_rows": cycle_count,
        "save_temporal_projection": _summary(save_samples),
        "first_projection_save_ms": first_save_ms,
        "load_temporal_recovery_records": _summary(load_samples),
        "snapshot_json_read_decode": _summary(snapshot_decode_samples),
        "projection_json_decode": _summary(decode_samples),
        "temporal_graph_rebuild": _summary(rebuild_samples),
        "full_recovery_replay": _summary(replay_samples),
        "projection_json_bytes": len(projection_json.encode("utf-8")),
        "peak_tracemalloc_bytes": peak_bytes,
        "database_bytes": store.database_size_bytes(),
        "sqlite": {
            "version": sqlite3.sqlite_version,
            "journal_mode": journal_mode,
            "synchronous": synchronous,
            "page_size_bytes": page_size,
            "page_count": page_count,
        },
        "correctness": {
            "projection_exact_match": True,
            "sequence_contiguous_and_at_checkpoint": True,
            "all_records_replayed": True,
            "evidence_ids_preserved": True,
        },
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cycles", default="50,250,500")
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    sizes = [int(value.strip()) for value in args.cycles.split(",") if value.strip()]
    if not sizes or any(size < 2 for size in sizes) or len(set(sizes)) != len(sizes):
        parser.error("--cycles must contain unique integers >= 2")
    results = []
    with tempfile.TemporaryDirectory(prefix="helios-temporal-recovery-") as temp:
        root = Path(temp)
        for size in sizes:
            result = run_profile(root / str(size), cycles=size)
            results.append(result)
    report = {
        "schema_version": 1,
        "benchmark": "offline-temporal-projection-recovery-scale",
        "environment": {
            "python": sys.version.split()[0],
            "platform": platform.platform(),
            "sqlite": sqlite3.sqlite_version,
        },
        "repeats": REPEATS,
        "network_access": False,
        "synthetic": True,
        "results": results,
    }
    rendered = json.dumps(report, indent=2, sort_keys=True) + "\n"
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered, encoding="utf-8")
    print(rendered, end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
