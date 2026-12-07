"""Deterministic, offline performance and reliability benchmarks for HELIOS-NET.

Examples:
    python tools/bench_pipeline.py --assets 250 --cycles 8 --repeat 5 --json
    python tools/bench_pipeline.py --assets 1000 --cycles 16 --repeat 7 --output artifacts/pipeline-benchmark.json

Synthetic fixtures use only the explicitly authorized example.test domain and
RFC1918 10.0.0.0/8 addresses. No DNS, sockets, probing, or external requests occur.
Peak memory is Python tracemalloc peak, not whole-process RSS or native allocations.
"""

from __future__ import annotations

import argparse
import json
import math
import os
import platform
import statistics
import sys
import tempfile
import time
import tracemalloc
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from core.scope import ScopeEnforcer  # noqa: E402
from engine.anomalies import BehavioralAnomalyEngine  # noqa: E402
from engine.evidence_correlation import EvidenceCorrelationEngine  # noqa: E402
from engine.graph.model import Evidence, TypedAssetGraph  # noqa: E402
from engine.monitoring import build_snapshot, compare_snapshots  # noqa: E402
from engine.monitoring_store import MonitoringStore  # noqa: E402
from engine.risk import RiskScorer  # noqa: E402
from engine.temporal_graph import TemporalAssetGraph  # noqa: E402
from engine.temporal_graph_recovery import recover_temporal_graph  # noqa: E402

BASE_TIME = datetime(2026, 1, 1, tzinfo=UTC)
SCHEMA_VERSION = "1.0"


@dataclass(frozen=True)
class BenchmarkCase:
    name: str
    backend: str
    items: int
    unit: str
    run: Callable[[], None]
    note: str


def _scope() -> ScopeEnforcer:
    return ScopeEnforcer(
        allowed_cidrs=["10.0.0.0/8"],
        allowed_domains=["example.test"],
        ports=[443],
    )


def _graph(asset_count: int, cycle: int) -> TypedAssetGraph:
    graph = TypedAssetGraph()
    observed_at = (
        (BASE_TIME + timedelta(minutes=cycle)).isoformat().replace("+00:00", "Z")
    )
    for index in range(asset_count):
        hostname = f"node-{index:06d}.example.test"
        address = f"10.{(index // 65536) % 256}.{(index // 256) % 256}.{index % 256}"
        attributes = {"port": 443, "state": "open", "service": "https"}
        host_id = ""
        for source in ("http-observer", "tls-observer"):
            evidence = Evidence(
                source=source,
                observed_at=observed_at,
                reference=f"cycle-{cycle}:asset-{index}",
                attributes=attributes,
            )
            host_id = graph.add_asset("host", hostname, evidence=evidence)
        ip_id = graph.add_asset(
            "ip",
            address,
            evidence=Evidence(
                source="address-inventory",
                observed_at=observed_at,
                reference=f"cycle-{cycle}:address-{index}",
                attributes={"address_family": "ipv4"},
            ),
        )
        graph.add_relationship(host_id, ip_id, "resolves_to")
    return graph


def _snapshot(
    asset_count: int,
    sequence: int,
    *,
    monitoring_id: str = "pipeline-benchmark",
    scope: ScopeEnforcer | None = None,
) -> dict:
    active_scope = scope or _scope()
    graph = _graph(asset_count, sequence)
    observed_at = (
        (BASE_TIME + timedelta(minutes=sequence)).isoformat().replace("+00:00", "Z")
    )
    return build_snapshot(
        monitoring_id=monitoring_id,
        sequence=sequence,
        observed_at=observed_at,
        target="example.test",
        graph=graph,
        scope=active_scope,
    )


def _anomaly_input(asset_count: int) -> dict:
    observations = []
    for index in range(asset_count):
        hostname = f"node-{index:06d}.example.test"
        for offset, state in enumerate(("open", "closed", "open")):
            observed_at = (
                (BASE_TIME + timedelta(minutes=offset))
                .isoformat()
                .replace("+00:00", "Z")
            )
            observations.append(
                {
                    "target": hostname,
                    "port": 443,
                    "protocol": "tcp",
                    "service": "https",
                    "state": state,
                    "observed_at": observed_at,
                    "source": f"collector-{offset % 2}",
                    "evidence_ref": f"anomaly-evidence:{index}:{offset}",
                }
            )
    return {"schema_version": "1.0", "observations": observations}


def _prepare_recovery_store(
    snapshots: list[dict], scope: ScopeEnforcer, directory: Path
) -> MonitoringStore:
    store = MonitoringStore(directory)
    asset_count = len(snapshots[0]["graph"]["assets"])
    timeline = TemporalAssetGraph(
        max_history_per_subject=max(1, len(snapshots)),
        max_events=max(100, len(snapshots) * asset_count * 2),
    )
    first = snapshots[0]
    store.create_baseline(first, scope=scope)
    timeline.ingest(first, complete=True, scope=scope)
    store.save_temporal_projection(
        first, timeline.to_dict(), complete=True, scope=scope
    )
    previous = first
    for current in snapshots[1:]:
        diff = compare_snapshots(previous, current, scope=scope)
        store.commit_cycle(current, diff, scope=scope)
        timeline.ingest(current, complete=True, scope=scope)
        store.save_temporal_projection(
            current, timeline.to_dict(), complete=True, scope=scope
        )
        previous = current
    return store


def _percentile_95(values: list[float]) -> float:
    ordered = sorted(values)
    return ordered[max(0, math.ceil(0.95 * len(ordered)) - 1)]


def _measure(case: BenchmarkCase, repeat: int) -> dict:
    case.run()  # one warm-up, excluded from samples
    wall_samples: list[float] = []
    cpu_samples: list[float] = []
    peak_samples: list[int] = []
    for _ in range(repeat):
        tracemalloc.start()
        wall_start = time.perf_counter()
        cpu_start = time.process_time()
        case.run()
        cpu_samples.append((time.process_time() - cpu_start) * 1000)
        wall_samples.append((time.perf_counter() - wall_start) * 1000)
        _, peak = tracemalloc.get_traced_memory()
        tracemalloc.stop()
        peak_samples.append(peak)

    median_ms = statistics.median(wall_samples)
    return {
        "case": case.name,
        "backend": case.backend,
        "items": case.items,
        "unit": case.unit,
        "runs": repeat,
        "median_wall_ms": round(median_ms, 3),
        "p95_wall_ms": round(_percentile_95(wall_samples), 3),
        "median_cpu_ms": round(statistics.median(cpu_samples), 3),
        "peak_traced_memory_bytes": max(peak_samples),
        "throughput_per_second": round(case.items / (median_ms / 1000), 2)
        if median_ms > 0
        else None,
        "note": case.note,
    }


def build_cases(
    asset_count: int, cycle_count: int, scope: ScopeEnforcer
) -> tuple[list[BenchmarkCase], dict]:
    snapshots = [
        _snapshot(asset_count, sequence, scope=scope)
        for sequence in range(1, cycle_count + 1)
    ]
    graph = _graph(asset_count, 1)
    soak_count = max(12, cycle_count + 1)
    soak_snapshots = [
        _snapshot(asset_count, sequence, monitoring_id="pipeline-soak", scope=scope)
        for sequence in range(1, soak_count + 1)
    ]
    correlation = EvidenceCorrelationEngine()
    anomaly_engine = BehavioralAnomalyEngine()
    anomaly_input = _anomaly_input(asset_count)
    anomaly_result = anomaly_engine.analyze(anomaly_input)
    scorer = RiskScorer()
    findings = [
        {
            "host": f"node-{index:06d}.example.test",
            "port": 443,
            "protocol": "tcp",
            "service": "https",
            "open": True,
            "confidence": 0.8,
        }
        for index in range(asset_count)
    ]

    def correlate() -> None:
        correlation.correlate(graph)

    def analyze_anomalies() -> None:
        anomaly_engine.analyze(anomaly_input)

    def score_single_assess_baseline() -> None:
        for finding in findings:
            scorer.assess(finding, anomaly_result=anomaly_result)

    def score_batch_indexed() -> None:
        scorer.assess_all(findings, anomaly_result=anomaly_result)

    def temporal_ingest() -> None:
        timeline = TemporalAssetGraph(
            max_history_per_subject=max(1, cycle_count),
            max_events=max(100, asset_count * cycle_count * 2),
        )
        for snapshot in snapshots:
            timeline.ingest(snapshot, complete=True, scope=scope)

    def persistence() -> None:
        with tempfile.TemporaryDirectory(prefix="helios-pipeline-write-") as temp:
            _prepare_recovery_store(snapshots, scope, Path(temp))

    def bounded_temporal_soak() -> None:
        timeline = TemporalAssetGraph(max_history_per_subject=8, max_events=64)
        for snapshot in soak_snapshots:
            timeline.ingest(snapshot, complete=True, scope=scope)
        projection = timeline.to_dict()
        if len(projection["events"]) > 64 or any(
            len(subject["history"]) > 8 for subject in projection["subjects"]
        ):
            raise RuntimeError(
                "temporal graph exceeded its configured retention bounds"
            )

    recovery_temp = tempfile.TemporaryDirectory(prefix="helios-pipeline-recovery-")
    recovery_store = _prepare_recovery_store(snapshots, scope, Path(recovery_temp.name))

    def recovery() -> None:
        recovered = recover_temporal_graph(
            recovery_store, "pipeline-benchmark", scope=scope
        )
        if recovered["records_replayed"] != cycle_count:
            raise RuntimeError("recovery returned an unexpected record count")

    writer_count = min(4, max(2, asset_count))
    concurrent_snapshots = [
        (
            _snapshot(
                min(asset_count, 32),
                1,
                monitoring_id=f"concurrent-benchmark-{worker}",
                scope=scope,
            ),
            _snapshot(
                min(asset_count, 32),
                2,
                monitoring_id=f"concurrent-benchmark-{worker}",
                scope=scope,
            ),
        )
        for worker in range(writer_count)
    ]

    def concurrent_sqlite_writes() -> None:
        with tempfile.TemporaryDirectory(prefix="helios-pipeline-concurrency-") as temp:
            store = MonitoringStore(Path(temp), busy_timeout_ms=15000)

            def writer(pair: tuple[dict, dict]) -> None:
                first, second = pair
                store.create_baseline(first, scope=scope)
                diff = compare_snapshots(first, second, scope=scope)
                store.commit_cycle(second, diff, scope=scope)

            with ThreadPoolExecutor(max_workers=writer_count) as executor:
                list(executor.map(writer, concurrent_snapshots))

    cases = [
        BenchmarkCase(
            "evidence-correlation",
            "python",
            asset_count * 3,
            "evidence records",
            correlate,
            f"{asset_count} hosts with two independent observations and one address observation each",
        ),
        BenchmarkCase(
            "behavioral-anomaly-analysis",
            "python",
            asset_count * 3,
            "observations",
            analyze_anomalies,
            "Three time-ordered endpoint observations per host to exercise state-flapping detection",
        ),
        BenchmarkCase(
            "risk-scoring-single-assess-baseline",
            "python",
            asset_count,
            "findings",
            score_single_assess_baseline,
            "Reference path: each finding independently sorts and scans the complete anomaly payload",
        ),
        BenchmarkCase(
            "risk-scoring-batch-indexed",
            "python",
            asset_count,
            "findings",
            score_batch_indexed,
            "Optimized path: build one endpoint index and assess the full findings batch",
        ),
        BenchmarkCase(
            "temporal-graph-ingest",
            "python",
            asset_count * 2 * cycle_count,
            "asset observations",
            temporal_ingest,
            f"{cycle_count} complete snapshots; {asset_count} hosts plus {asset_count} IP assets",
        ),
        BenchmarkCase(
            "temporal-bounded-soak",
            "python",
            asset_count * 2 * soak_count,
            "asset observations",
            bounded_temporal_soak,
            f"{soak_count} complete cycles with history capped at 8 and events capped at 64",
        ),
        BenchmarkCase(
            "sqlite-monitoring-persistence",
            "sqlite",
            cycle_count,
            "durable snapshots",
            persistence,
            "Baseline, diffs, checkpoints, temporal projections and audit writes",
        ),
        BenchmarkCase(
            "temporal-graph-recovery",
            "python+sqlite",
            asset_count * 2 * cycle_count,
            "replayed asset observations",
            recovery,
            "Verified replay from an existing durable ledger; no collection",
        ),
        BenchmarkCase(
            "sqlite-concurrent-writers",
            "sqlite",
            writer_count * 2,
            "snapshot commits",
            concurrent_sqlite_writes,
            f"{writer_count} independent monitoring identities writing concurrently",
        ),
    ]
    metadata = {
        "asset_count": asset_count,
        "cycle_count": cycle_count,
        "concurrent_writers": writer_count,
        "synthetic_only": True,
        "network_io": False,
        "recovery_database_bytes": recovery_store.db_path.stat().st_size,
        "_recovery_temp": recovery_temp,
    }
    return cases, metadata


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--assets", type=int, default=250)
    parser.add_argument("--cycles", type=int, default=8)
    parser.add_argument("--repeat", type=int, default=5)
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--output", type=Path)
    args = parser.parse_args(argv)

    for name, value in (
        ("assets", args.assets),
        ("cycles", args.cycles),
        ("repeat", args.repeat),
    ):
        if isinstance(value, bool) or value < 1:
            raise SystemExit(f"--{name} must be >= 1")
    if (
        args.assets > 10_000
        or args.cycles > 64
        or args.repeat > 25
        or args.assets * args.cycles > 50_000
    ):
        raise SystemExit(
            "workload exceeds safety limits: max 10,000 assets, 64 cycles, "
            "25 repeats and 50,000 asset-cycles"
        )

    cases, metadata = build_cases(args.assets, args.cycles, _scope())
    try:
        results = [_measure(case, args.repeat) for case in cases]
        document = {
            "schema_version": SCHEMA_VERSION,
            "benchmark": "helios-pipeline-performance-v1",
            "host": {
                "platform": platform.platform(),
                "python": platform.python_version(),
                "machine": platform.machine(),
                "processor": platform.processor() or "unknown",
                "cpu_count": os.cpu_count(),
            },
            "workload": {
                key: value for key, value in metadata.items() if not key.startswith("_")
            },
            "measurement": {
                "warmups": 1,
                "repeat": args.repeat,
                "wall_clock": "time.perf_counter",
                "cpu_time": "time.process_time",
                "memory": "tracemalloc peak; excludes native allocations and process RSS",
                "statistics": "median and nearest-rank p95",
            },
            "results": results,
        }
        rendered = json.dumps(document, indent=2, sort_keys=True)
        if args.output:
            args.output.parent.mkdir(parents=True, exist_ok=True)
            args.output.write_text(rendered + "\n", encoding="utf-8")
        if args.json:
            print(rendered)
        else:
            print(f"HELIOS-NET pipeline benchmark v{SCHEMA_VERSION}")
            print(
                f"Host: {document['host']['platform']} | Python {document['host']['python']}"
            )
            print(
                f"Workload: {args.assets} hosts, {args.cycles} cycles, "
                f"{args.repeat} measured runs"
            )
            print()
            print(
                f"{'case':<38} {'median ms':>11} {'p95 ms':>10} "
                f"{'CPU ms':>10} {'peak MiB':>10} {'items/s':>12}"
            )
            for row in results:
                print(
                    f"{row['case']:<38} {row['median_wall_ms']:>11.3f} "
                    f"{row['p95_wall_ms']:>10.3f} {row['median_cpu_ms']:>10.3f} "
                    f"{row['peak_traced_memory_bytes'] / (1024 * 1024):>10.2f} "
                    f"{row['throughput_per_second']:>12,.2f}"
                )
            print()
            print(f"Recovery database: {metadata['recovery_database_bytes']:,} bytes")
            if args.output:
                print(f"JSON report: {args.output}")
        return 0
    finally:
        metadata["_recovery_temp"].cleanup()


if __name__ == "__main__":
    raise SystemExit(main())
