"""Linux cgroup integration acceptance; run inside a resource-bounded container."""

from __future__ import annotations

import sys

import pytest

from engine.worker_budgets import (
    HardLimitsUnavailableError,
    WorkerBudgets,
    create_hard_limited_process,
    detect_hard_limit_capability,
    validate_startup_budgets,
)


@pytest.mark.skipif(
    not sys.platform.startswith("linux"),
    reason="Linux cgroup integration requires a Linux container",
)
def test_bounded_cgroup_is_detected_and_worker_startup_fails_closed():
    capability = detect_hard_limit_capability()
    if not capability.hard_cpu_enforceable or not capability.hard_memory_enforceable:
        pytest.skip("runner does not expose bounded cgroup CPU and memory limits")

    assert capability.mechanism == "cgroup_v2"
    assert capability.cpu_limit is not None
    assert 0 < capability.cpu_limit <= 1.0
    assert capability.memory_limit is not None
    assert 0 < capability.memory_limit <= 1 << 30

    budgets = WorkerBudgets(
        cpu_budget=1.0,
        rss_ceiling_bytes=1 << 30,
        cancellation_grace_seconds=1.0,
    )
    decision = validate_startup_budgets(budgets, capability)
    assert decision.enforceable is True
    assert decision.enforced_limits == ("cpu", "memory")

    worker = create_hard_limited_process([sys.executable, "-c", "pass"], budgets)
    assert worker.wait(timeout=30) == 0
    assert worker.enforcement["hard_limit_status"] == "enforced"
    assert worker.enforcement["cpu_limit_cores"] == capability.cpu_limit
    assert worker.enforcement["memory_limit_bytes"] == capability.memory_limit

    with pytest.raises(
        HardLimitsUnavailableError, match="tighter than the platform cap"
    ):
        validate_startup_budgets(
            WorkerBudgets(cpu_budget=0.5),
            capability,
        )
    with pytest.raises(
        HardLimitsUnavailableError, match="tighter than the platform cap"
    ):
        validate_startup_budgets(
            WorkerBudgets(rss_ceiling_bytes=512 * 1024 * 1024),
            capability,
        )
