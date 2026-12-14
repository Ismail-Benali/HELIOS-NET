"""Profile temporal graph reconciliation on synthetic offline workloads."""

from __future__ import annotations

import argparse
import cProfile
import json
import pstats
import statistics
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from core.scope import ScopeEnforcer
from engine.graph.model import Evidence, TypedAssetGraph
from engine.monitoring import build_snapshot
from engine.temporal_graph import TemporalAssetGraph


def _scope() -> ScopeEnforcer:
    return ScopeEnforcer(
        allowed_cidrs=["10.0.0.0/8"],
        allowed_domains=["example.test"],
        ports=[443],
    )


def _snapshot(sequence: int, shape: str, scope: ScopeEnforcer) -> dict[str, Any]:
    graph = TypedAssetGraph()
    observed = datetime(2026, 1, 1, tzinfo=UTC) + timedelta(minutes=sequence)
    stamp = observed.isoformat(timespec="seconds").replace("+00:00", "Z")
    host = (
        f"node-{sequence}.example.test"
        if shape == "growing"
        else "node-stable.example.test"
    )
    evidence = Evidence(
        source="synthetic-temporal-reconciliation-profile",
        observed_at=stamp,
        reference=f"cycle:{sequence}",
        attributes={"sequence": sequence},
    )
    host_id = graph.add_asset("host", host, evidence=evidence)
    ip_id = graph.add_asset("ip", "10.2.3.4")
    service_id = graph.add_asset("service", "tcp/443/https")
    graph.add_relationship(host_id, ip_id, "resolves_to")
    graph.add_relationship(host_id, service_id, "hosts_service")
    return build_snapshot(
        monitoring_id=f"temporal-reconciliation-{shape}",
        sequence=sequence,
        observed_at=stamp,
        target="app.example.test",
        graph=graph,
        scope=scope,
    )


def _one_pass(cycles: int, shape: str, *, profile: bool = False) -> dict[str, Any]:
    scope = _scope()
    snapshots = [_snapshot(i, shape, scope) for i in range(1, cycles + 1)]
    timeline = TemporalAssetGraph()
    samples: list[float] = []
    profiler = cProfile.Profile() if profile else None
    if profiler:
        profiler.enable()
    for snapshot in snapshots:
        started = time.perf_counter_ns()
        timeline.ingest(snapshot, complete=True, scope=scope)
        samples.append((time.perf_counter_ns() - started) / 1_000_000)
    if profiler:
        profiler.disable()
    result: dict[str, Any] = {
        "cycles": cycles,
        "shape": shape,
        "subjects": len(timeline.subjects),
        "events_retained": len(timeline.events),
        "ingest_median_ms": statistics.median(samples),
        "ingest_p95_ms": sorted(samples)[
            max(0, int(0.95 * len(samples) + 0.999999) - 1)
        ],
    }
    if profiler:
        stats = pstats.Stats(profiler)
        rows = []
        for (filename, line, function), (
            primitive,
            calls,
            self_time,
            cumulative,
            _callers,
        ) in stats.stats.items():
            if filename.replace("\\", "/").endswith(
                "engine/temporal_graph.py"
            ) and function in {
                "ingest",
                "_reconcile_disappearances",
                "_event",
                "_canonical",
            }:
                rows.append(
                    {
                        "function": function,
                        "calls": calls,
                        "self_seconds": self_time,
                        "cumulative_seconds": cumulative,
                    }
                )
        result["profiled_functions"] = sorted(
            rows, key=lambda item: item["cumulative_seconds"], reverse=True
        )
    return result


def run(cycles: int, repeats: int) -> dict[str, Any]:
    output: dict[str, Any] = {"cycles": cycles, "repeats": repeats, "workloads": {}}
    for shape in ("stable", "growing"):
        passes = [_one_pass(cycles, shape) for _ in range(repeats)]
        profiled = _one_pass(cycles, shape, profile=True)
        output["workloads"][shape] = {
            "subjects": profiled["subjects"],
            "events_retained": profiled["events_retained"],
            "ingest_median_ms": statistics.median(
                x["ingest_median_ms"] for x in passes
            ),
            "ingest_p95_ms": statistics.median(x["ingest_p95_ms"] for x in passes),
            "profiled_functions": profiled["profiled_functions"],
        }
    return output


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cycles", default="50,250,500")
    parser.add_argument("--repeats", type=int, default=5)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    sizes = [int(value) for value in args.cycles.split(",") if value]
    if not sizes or any(value < 2 for value in sizes) or args.repeats < 1:
        parser.error("cycles must be >= 2 and repeats must be >= 1")
    report = {
        "schema_version": 1,
        "benchmark": "temporal-complete-snapshot-reconciliation-profile",
        "synthetic": True,
        "network_access": False,
        "results": [run(size, args.repeats) for size in sizes],
    }
    rendered = json.dumps(report, indent=2, sort_keys=True) + "\n"
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered, encoding="utf-8")
    print(rendered, end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
