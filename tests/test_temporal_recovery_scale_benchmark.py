"""Contract tests for the offline temporal recovery scale benchmark."""

from __future__ import annotations

import pytest

from tools.bench_temporal_recovery_scale import run_profile


def test_temporal_recovery_scale_profile_preserves_projection(tmp_path):
    result = run_profile(tmp_path, cycles=3)
    assert result["records_verified"] == 3
    assert result["snapshot_rows"] == 3
    assert result["temporal_cycle_rows"] == 3
    assert result["correctness"] == {
        "projection_exact_match": True,
        "sequence_contiguous_and_at_checkpoint": True,
        "all_records_replayed": True,
        "evidence_ids_preserved": True,
    }
    assert result["load_temporal_recovery_records"]["samples"] == 5
    assert result["snapshot_json_read_decode"]["samples"] == 5
    assert result["temporal_graph_rebuild"]["samples"] == 5
    assert result["full_recovery_replay"]["samples"] == 5


@pytest.mark.parametrize("cycles", [0, 1, -1, True, 2.5, "3"])
def test_temporal_recovery_scale_profile_rejects_invalid_cycle_count(tmp_path, cycles):
    with pytest.raises(ValueError, match="cycles must be an integer"):
        run_profile(tmp_path, cycles=cycles)
