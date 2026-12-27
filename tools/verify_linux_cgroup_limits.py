"""Verify Linux cgroup enforcement in an explicitly resource-bounded CI container."""

from __future__ import annotations

import sys

from engine.worker_budgets import (
    HardLimitsUnavailableError,
    WorkerBudgets,
    create_hard_limited_process,
    detect_hard_limit_capability,
    validate_startup_budgets,
)


def main() -> None:
    if not sys.platform.startswith("linux"):
        raise RuntimeError("Linux cgroup acceptance must run on Linux")

    capability = detect_hard_limit_capability()
    if not capability.hard_cpu_enforceable or not capability.hard_memory_enforceable:
        raise RuntimeError(
            "bounded container did not expose enforceable cgroup CPU and memory limits: "
            f"{capability.detail}"
        )

    if capability.mechanism != "cgroup_v2":
        raise RuntimeError(f"expected cgroup_v2, got {capability.mechanism!r}")
    if capability.cpu_limit is None or not 0 < capability.cpu_limit <= 1.0:
        raise RuntimeError(f"unexpected cgroup CPU limit: {capability.cpu_limit!r}")
    if capability.memory_limit is None or not 0 < capability.memory_limit <= 1 << 30:
        raise RuntimeError(
            f"unexpected cgroup memory limit: {capability.memory_limit!r}"
        )

    budgets = WorkerBudgets(
        cpu_budget=1.0,
        rss_ceiling_bytes=1 << 30,
        cancellation_grace_seconds=1.0,
    )
    decision = validate_startup_budgets(budgets, capability)
    if not decision.enforceable or decision.enforced_limits != ("cpu", "memory"):
        raise RuntimeError(f"unexpected startup budget decision: {decision!r}")

    worker = create_hard_limited_process([sys.executable, "-c", "pass"], budgets)
    if worker.wait(timeout=30) != 0:
        raise RuntimeError("worker did not exit successfully under bounded cgroup")
    if worker.enforcement["hard_limit_status"] != "enforced":
        raise RuntimeError(f"worker enforcement not active: {worker.enforcement!r}")
    if worker.enforcement["cpu_limit_cores"] != capability.cpu_limit:
        raise RuntimeError("worker CPU enforcement metadata does not match cgroup")
    if worker.enforcement["memory_limit_bytes"] != capability.memory_limit:
        raise RuntimeError("worker memory enforcement metadata does not match cgroup")

    for tighter_budget in (
        WorkerBudgets(cpu_budget=0.5),
        WorkerBudgets(rss_ceiling_bytes=512 * 1024 * 1024),
    ):
        try:
            validate_startup_budgets(tighter_budget, capability)
        except HardLimitsUnavailableError:
            continue
        raise RuntimeError(
            f"startup accepted a budget tighter than the cgroup cap: {tighter_budget!r}"
        )

    print(
        "Linux cgroup acceptance passed: "
        f"cpu_limit={capability.cpu_limit} cores, "
        f"memory_limit={capability.memory_limit} bytes"
    )


if __name__ == "__main__":
    main()
