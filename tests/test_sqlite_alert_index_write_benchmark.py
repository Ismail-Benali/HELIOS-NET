"""Tests for the alert-index write and storage A/B benchmark."""

from __future__ import annotations

import pytest

from tools.bench_sqlite_alert_index_write import run_benchmark


def test_alert_index_write_benchmark_preserves_rows_and_settings(tmp_path):
    result = run_benchmark(
        tmp_path / "write-ab", seed_rows=100, insert_rows=10, trials=3
    )
    assert result["schema_version"] == 1
    assert result["workload"]["network_access"] is False
    assert result["workload"]["durability"] == "synchronous=FULL"
    for index_kind in ("baseline", "candidate"):
        assert len(result["trials"][index_kind]) == 3
        for trial in result["trials"][index_kind]:
            assert trial["final_rows"] == 110
            assert trial["inserted_rows"] == 10
            assert trial["updated_rows"] == 110
            assert (
                trial["database_bytes_after_mutation"]
                >= trial["database_bytes_before_mutation"]
            )
        assert result["summaries"][index_kind]["insert_latency"]["samples"] == 3
        assert result["summaries"][index_kind]["update_latency"]["samples"] == 3


@pytest.mark.parametrize(
    ("kwargs", "message"),
    [
        ({"seed_rows": 99}, "seed_rows"),
        ({"insert_rows": 0}, "insert_rows"),
        ({"trials": 2}, "trials"),
    ],
)
def test_alert_index_write_benchmark_rejects_invalid_parameters(
    tmp_path, kwargs, message
):
    with pytest.raises(ValueError, match=message):
        run_benchmark(tmp_path / "invalid", **kwargs)
