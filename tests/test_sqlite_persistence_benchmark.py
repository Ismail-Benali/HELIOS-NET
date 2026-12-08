"""Contract tests for the offline SQLite persistence benchmark."""

from __future__ import annotations

import pytest

from tools.bench_sqlite_persistence import run_profile


def test_sqlite_profile_separates_setup_steady_state_and_storage(tmp_path):
    result = run_profile(tmp_path / "profile", cycles=3)

    assert result["schema_version"] == 1
    assert result["workload"]["network_access"] is False
    assert result["workload"]["synthetic"] is True
    assert result["workload"]["cycles"] == 3
    assert result["workload"]["diff_events_per_cycle"] > 0
    assert result["setup"]["store_initialization_ms"] >= 0
    assert result["setup"]["baseline_creation_ms"] >= 0
    assert result["steady_state"]["commit_cycle"]["samples"] == 2
    assert result["steady_state"]["save_temporal_projection"]["samples"] == 2
    assert result["steady_state"]["recovery_full_ms"] >= 0
    assert result["steady_state"]["recovery_records_load_ms"] >= 0
    assert result["storage"]["database_bytes"] > 0
    assert result["storage"]["page_count"] > 0
    assert result["query_plans"]["audit_events"]
    assert result["query_plans"]["alerts_recent"]
    assert result["query_plans"]["temporal_recovery_join"]
    assert result["query_plans"]["temporal_projection_latest"]
    assert result["query_plans"]["temporal_cycle_count"]
    alert_plan = [
        row["detail"] for row in result["query_plans"]["alerts_recent"]
    ]
    assert any("idx_alerts_recent_v2" in detail for detail in alert_plan)
    assert not any("USE TEMP B-TREE" in detail for detail in alert_plan)
    assert result["memory"]["peak_tracemalloc_bytes"] > 0


def test_sqlite_profile_rejects_too_small_workloads(tmp_path):
    with pytest.raises(ValueError, match="cycles"):
        run_profile(tmp_path / "profile", cycles=1)
