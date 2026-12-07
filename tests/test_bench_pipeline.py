"""Regression tests for the deterministic pipeline benchmark harness."""

from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]


def _load_benchmark():
    spec = importlib.util.spec_from_file_location(
        "helios_pipeline_benchmark", ROOT / "tools" / "bench_pipeline.py"
    )
    module = importlib.util.module_from_spec(spec)
    sys.modules["helios_pipeline_benchmark"] = module
    spec.loader.exec_module(module)
    return module


benchmark = _load_benchmark()


def test_synthetic_graph_generation_is_deterministic():
    assert benchmark._graph(5, 2).to_json() == benchmark._graph(5, 2).to_json()


def test_benchmark_cases_cover_pipeline_and_reliability_paths():
    cases, metadata = benchmark.build_cases(3, 2, benchmark._scope())
    try:
        assert {case.name for case in cases} == {
            "evidence-correlation",
            "behavioral-anomaly-analysis",
            "risk-scoring-single-assess-baseline",
            "risk-scoring-batch-indexed",
            "temporal-graph-ingest",
            "temporal-bounded-soak",
            "sqlite-monitoring-persistence",
            "temporal-graph-recovery",
            "sqlite-concurrent-writers",
        }
        assert metadata["synthetic_only"] is True
        assert metadata["network_io"] is False
        for case in cases:
            assert case.items > 0
            case.run()
    finally:
        metadata["_recovery_temp"].cleanup()


def test_benchmark_json_output_contains_measurement_metadata(capsys):
    result = benchmark.main(
        ["--assets", "2", "--cycles", "2", "--repeat", "1", "--json"]
    )
    assert result == 0
    document = json.loads(capsys.readouterr().out)
    assert document["benchmark"] == "helios-pipeline-performance-v1"
    assert document["workload"]["synthetic_only"] is True
    assert document["measurement"]["memory"].startswith("tracemalloc")
    assert len(document["results"]) == 9
    for result in document["results"]:
        assert result["median_wall_ms"] >= 0
        assert result["peak_traced_memory_bytes"] >= 0
        assert result["runs"] == 1


@pytest.mark.parametrize(
    "arguments",
    [
        ["--assets", "0"],
        ["--cycles", "0"],
        ["--repeat", "0"],
        ["--assets", "10001"],
        ["--assets", "1000", "--cycles", "51"],
        ["--cycles", "257"],
        ["--repeat", "26"],
    ],
)
def test_benchmark_rejects_invalid_or_excessive_workloads(arguments):
    with pytest.raises(SystemExit):
        benchmark.main(arguments)
