"""Offline A/B scale benchmark for RiskScorer's repeated and indexed paths.

The anomaly payload is held at 250 records for every profile. This deliberate
fixed-density workload keeps the legacy per-finding full-sort baseline bounded
while scaling findings through 1k/5k/10k. The first 250 findings have one
matching anomaly each; remaining findings are valid unmatched endpoints.
No network, DNS, sockets, or target probing is performed.

Example:
    python tools/bench_risk_scaling.py --repeat 3 --json \
      --output artifacts/risk-scorer-scale.json
"""

from __future__ import annotations

import argparse
import json
import math
import os
import platform
import statistics
import sys
import time
import tracemalloc
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from engine.risk import RiskScorer  # noqa: E402

PROFILES = (1_000, 5_000, 10_000)
ANOMALY_COUNT = 250


def build_workload(finding_count: int) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Build deterministic, offline inputs with stable endpoint matching."""
    if finding_count not in PROFILES:
        raise ValueError(f"finding_count must be one of {PROFILES}")

    findings = [
        {
            "host": f"node-{index:06d}.example.test",
            "port": 443,
            "protocol": "tcp",
            "service": "https",
            "open": True,
            "confidence": 0.8,
        }
        for index in range(finding_count)
    ]
    anomalies = []
    for index in range(min(finding_count, ANOMALY_COUNT)):
        anomalies.append(
            {
                "id": f"anomaly:scale-{index:06d}",
                "rule": "service_state_flapping",
                "target": f"node-{index:06d}.example.test",
                "port": 443,
                "protocol": "tcp",
                "score": 65,
                "severity": "medium",
                "confidence": 0.8,
                "rationale": "Synthetic state transition used by offline benchmark.",
                "evidence_refs": [
                    f"evidence:{index}:open",
                    f"evidence:{index}:closed",
                ],
                "analysis_version": "1.0",
            }
        )
    return findings, {"schema_version": "1.0", "anomalies": anomalies}


def percentile_95(values: list[float]) -> float:
    ordered = sorted(values)
    return ordered[max(0, math.ceil(0.95 * len(ordered)) - 1)]


def measure(
    name: str,
    operation,
    *,
    findings: int,
    repeat: int,
) -> dict[str, Any]:
    operation()  # warm-up excluded from samples
    wall: list[float] = []
    cpu: list[float] = []
    for _ in range(repeat):
        wall_start = time.perf_counter()
        cpu_start = time.process_time()
        operation()
        cpu.append((time.process_time() - cpu_start) * 1000)
        wall.append((time.perf_counter() - wall_start) * 1000)

    # Measure allocation separately: tracemalloc materially perturbs the
    # allocation-heavy legacy path, so it must not contaminate latency/CPU.
    tracemalloc.start()
    operation()
    _, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    median = statistics.median(wall)
    return {
        "path": name,
        "runs": repeat,
        "median_wall_ms": round(median, 3),
        "p95_wall_ms": round(percentile_95(wall), 3),
        "median_cpu_ms": round(statistics.median(cpu), 3),
        "peak_traced_memory_bytes": peak,
        "throughput_findings_per_second": round(findings / (median / 1000), 2)
        if median > 0
        else None,
        "samples_wall_ms": [round(value, 3) for value in wall],
    }


def run_profile(finding_count: int, repeat: int) -> dict[str, Any]:
    findings, anomaly_result = build_workload(finding_count)
    scorer = RiskScorer()

    def baseline() -> None:
        for finding in findings:
            scorer.assess(finding, anomaly_result=anomaly_result)

    def batch() -> None:
        scorer.assess_all(findings, anomaly_result=anomaly_result)

    # Verify semantic parity before timing; never publish a speedup for a
    # workload whose output differs between the two public execution paths.
    expected = [
        scorer.assess(item, anomaly_result=anomaly_result).to_dict()
        for item in findings
    ]
    actual = [
        item.to_dict()
        for item in scorer.assess_all(findings, anomaly_result=anomaly_result)
    ]
    if actual != expected:
        raise RuntimeError(
            f"RiskScorer output parity failed at {finding_count} findings"
        )

    baseline_result = measure(
        "repeated_single_assess_baseline",
        baseline,
        findings=finding_count,
        repeat=repeat,
    )
    batch_result = measure(
        "batch_indexed",
        batch,
        findings=finding_count,
        repeat=repeat,
    )
    speedup = (
        baseline_result["median_wall_ms"] / batch_result["median_wall_ms"]
        if batch_result["median_wall_ms"] > 0
        else None
    )
    return {
        "findings": finding_count,
        "anomaly_records": len(anomaly_result["anomalies"]),
        "matched_findings": len(anomaly_result["anomalies"]),
        "unmatched_findings": finding_count - len(anomaly_result["anomalies"]),
        "output_parity": True,
        "baseline": baseline_result,
        "batch": batch_result,
        "speedup": round(speedup, 2) if speedup is not None else None,
        "latency_reduction_percent": round(
            (1 - batch_result["median_wall_ms"] / baseline_result["median_wall_ms"])
            * 100,
            2,
        )
        if baseline_result["median_wall_ms"] > 0
        else None,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repeat", type=int, default=3)
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--output", type=Path)
    args = parser.parse_args(argv)
    if isinstance(args.repeat, bool) or not 1 <= args.repeat <= 5:
        raise SystemExit("--repeat must be between 1 and 5")

    results = [run_profile(size, args.repeat) for size in PROFILES]
    document = {
        "schema_version": "1.0",
        "benchmark": "helios-risk-scorer-scale-v1",
        "measured_at_utc": datetime.now(UTC).isoformat(),
        "host": {
            "platform": platform.platform(),
            "python": platform.python_version(),
            "machine": platform.machine(),
            "processor": platform.processor() or "unknown",
            "cpu_count": os.cpu_count(),
        },
        "methodology": {
            "warmups_per_path": 1,
            "measured_repetitions": args.repeat,
            "statistics": "median and nearest-rank p95",
            "memory": "separate tracemalloc run; excluded from latency/CPU samples; excludes native allocations and process RSS",
            "network_io": False,
            "synthetic_only": True,
            "scope": "example.test only; no DNS, sockets, probing, or external requests",
            "anomaly_density": (
                "Fixed 250 anomaly records per profile to bound the legacy "
                "full-sort baseline; the first 250 findings match and the rest "
                "are valid unmatched endpoints."
            ),
            "parity": "Full serialized RiskAssessment equality checked before timing.",
        },
        "profiles": results,
    }
    rendered = json.dumps(document, indent=2, sort_keys=True)
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered + "\n", encoding="utf-8")
    if args.json:
        print(rendered)
    else:
        print("HELIOS-NET RiskScorer scale benchmark")
        print(
            f"Host: {document['host']['platform']} | Python {document['host']['python']}"
        )
        print(
            "Findings | anomalies | baseline ms | batch ms | speedup | baseline/s | batch/s"
        )
        for row in results:
            print(
                f"{row['findings']:>8,} | {row['anomaly_records']:>8,} | "
                f"{row['baseline']['median_wall_ms']:>11.3f} | "
                f"{row['batch']['median_wall_ms']:>8.3f} | "
                f"{row['speedup']:>7.2f}x | "
                f"{row['baseline']['throughput_findings_per_second']:>10,.2f} | "
                f"{row['batch']['throughput_findings_per_second']:>8,.2f}"
            )
        if args.output:
            print(f"JSON report: {args.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
