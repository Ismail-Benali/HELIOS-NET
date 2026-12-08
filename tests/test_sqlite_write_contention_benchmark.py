"""Contract tests for real MonitoringStore write-contention profiling."""

from __future__ import annotations

import pytest

from tools.bench_sqlite_write_contention import run_benchmark


def test_write_contention_commits_all_cycles(tmp_path):
    result = run_benchmark(
        tmp_path / "contention",
        workers=(1, 2),
        cycles=2,
        busy_timeout_ms=5000,
    )
    assert result["schema_version"] == 1
    assert result["workload"]["synthetic"] is True
    assert result["workload"]["network_access"] is False
    assert [item["workers"] for item in result["scenarios"]] == [1, 2]
    for item in result["scenarios"]:
        assert item["actual_committed_cycles"] == item["expected_committed_cycles"]
        assert item["failures"] == 0
        assert item["complete"] is True
        assert item["incomplete_cycles"] == 0
        assert item["commit_latency"]["samples"] == item["expected_committed_cycles"]
        assert item["commit_latency"]["median_ms"] >= 0
        assert item["throughput_cycles_per_second"] > 0
        assert item["storage"]["database_bytes"] > 0
        assert item["storage"]["busy_timeout_ms"] == 5000


@pytest.mark.parametrize(
    ("kwargs", "message"),
    [
        ({"workers": ()}, "workers"),
        ({"workers": (0,)}, "workers"),
        ({"cycles": 0}, "cycles"),
        ({"busy_timeout_ms": 0}, "busy_timeout_ms"),
    ],
)
def test_write_contention_rejects_invalid_parameters(tmp_path, kwargs, message):
    with pytest.raises(ValueError, match=message):
        run_benchmark(tmp_path / "invalid", **kwargs)
