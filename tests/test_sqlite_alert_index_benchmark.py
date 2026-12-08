"""Tests for the recent-alert index A/B benchmark."""

from __future__ import annotations

import pytest

from tools.bench_sqlite_alert_index import run_benchmark


def test_alert_index_ab_preserves_rows_and_removes_temporary_sort(tmp_path):
    result = run_benchmark(
        tmp_path / "alerts.sqlite3",
        rows=500,
        rounds=5,
        limit=50,
    )

    assert result["parity"]["identical_ordered_rows"] is True
    assert result["parity"]["returned_rows"] == 50
    assert result["baseline"]["samples"] == 5
    assert result["candidate"]["samples"] == 5
    assert any(
        "USE TEMP B-TREE" in detail
        for detail in result["query_plans"]["baseline"]
    )
    assert not any(
        "USE TEMP B-TREE" in detail
        for detail in result["query_plans"]["candidate"]
    )
    assert result["comparison"]["median_speedup"] > 0


def test_alert_index_benchmark_rejects_invalid_parameters(tmp_path):
    with pytest.raises(ValueError, match="rows"):
        run_benchmark(tmp_path / "alerts.sqlite3", rows=1)
