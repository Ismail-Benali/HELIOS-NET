"""Tests for the offline temporal reconciliation profiler."""

from tools.bench_temporal_reconciliation import run


def test_stable_and_growing_workloads_preserve_expected_subject_cardinality():
    result = run(8, 1)
    stable = result["workloads"]["stable"]
    growing = result["workloads"]["growing"]
    assert stable["subjects"] == 5
    assert growing["subjects"] == 2 + 3 * 8
    assert stable["events_retained"] > 0
    assert growing["events_retained"] > 0
    assert any(
        row["function"] == "_reconcile_disappearances"
        for row in stable["profiled_functions"]
    )
    assert any(
        row["function"] == "_reconcile_disappearances"
        for row in growing["profiled_functions"]
    )
