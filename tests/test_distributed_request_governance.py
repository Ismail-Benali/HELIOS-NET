from __future__ import annotations

import multiprocessing
import os
import queue as queue_module
import uuid
from collections import defaultdict
from typing import Any

import pytest

from engine.request_governance import (
    RedisRequestGovernance,
    RequestBudget,
    RequestGovernanceConfigurationError,
    RequestGovernanceConflict,
    RequestGovernanceStateError,
    make_reservation_id,
)

REDIS_URL = os.environ.get("HELIOS_REDIS_URL")
pytestmark = [
    pytest.mark.redis_integration,
    pytest.mark.skipif(
        not REDIS_URL, reason="HELIOS_REDIS_URL is not configured"
    ),
]


def _reserve_from_independent_ledger(
    redis_url: str,
    namespace: str,
    epoch: str,
    data_dir: str,
    worker_id: str,
    start_event: Any,
    output: Any,
) -> None:
    from time import monotonic, sleep
    from time import time as wall_time

    from engine.monitoring_store import MonitoringStore
    from engine.request_governance import (
        RedisRequestGovernance,
        RequestBudget,
        make_reservation_id,
    )

    # The local ledger is deliberately distinct for each process. Only Redis
    # is shared, proving the coordinator is independent of SQLite file sharing.
    MonitoringStore(data_dir)
    provider = RedisRequestGovernance.from_url(
        redis_url, namespace=namespace, coordinator_epoch=epoch
    )
    budget = RequestBudget(
        namespace=namespace,
        global_min_interval_seconds=0.025,
        host_min_interval_seconds=0.045,
        idempotency_retention_seconds=600,
    )
    if not start_event.wait(10):
        output.put(("error", "start barrier timed out"))
        return
    for index in range(4):
        host = f"target-{index % 2}.example.test"
        reservation = provider.reserve(
            make_reservation_id(namespace, worker_id, index),
            host,
            budget,
            now_monotonic=monotonic(),
        )
        if reservation.wait_seconds > 0:
            sleep(reservation.wait_seconds)
        output.put((host, reservation.scheduled_at, wall_time()))


def _new_provider(
    namespace: str, budget: RequestBudget | None = None
) -> tuple[RedisRequestGovernance, str]:
    assert REDIS_URL is not None
    epoch = f"epoch-{uuid.uuid4().hex}"
    provider = RedisRequestGovernance.from_url(
        REDIS_URL, namespace=namespace, coordinator_epoch=epoch
    )
    provider.initialize_namespace(budget or RequestBudget(namespace=namespace))
    return provider, epoch


def test_redis_reservation_is_idempotent_and_conflicts_fail_closed():
    namespace = f"idem-{uuid.uuid4().hex[:16]}"
    provider, _ = _new_provider(namespace)
    budget = RequestBudget(namespace=namespace)
    reservation_id = make_reservation_id("stable-logical-request")

    first = provider.reserve(reservation_id, "app.example.test", budget)
    replay = provider.reserve(reservation_id, "app.example.test", budget)
    assert first.scheduled_at == replay.scheduled_at
    assert replay.replayed is True

    with pytest.raises(RequestGovernanceConflict):
        provider.reserve(reservation_id, "other.example.test", budget)
    changed = RequestBudget(namespace=namespace, host_min_interval_seconds=0.2)
    with pytest.raises(RequestGovernanceConfigurationError, match="pacing policy"):
        provider.reserve(
            make_reservation_id("policy-change-request"),
            "app.example.test",
            changed,
        )


def test_redis_rounds_fractional_millisecond_intervals_up():
    namespace = f"ceil-{uuid.uuid4().hex[:16]}"
    budget = RequestBudget(
        namespace=namespace,
        global_min_interval_seconds=0.0101,
        host_min_interval_seconds=0.01,
    )
    provider, _ = _new_provider(namespace, budget)
    first = provider.reserve(
        make_reservation_id("ceil-first-request"), "first.example.test", budget
    )
    second = provider.reserve(
        make_reservation_id("ceil-second-request"), "second.example.test", budget
    )
    assert round((second.scheduled_at - first.scheduled_at) * 1000) >= 11


def test_redis_requires_operator_initialized_namespace_and_expected_epoch():
    namespace = f"uninit-{uuid.uuid4().hex[:16]}"
    epoch = f"epoch-{uuid.uuid4().hex}"
    provider = RedisRequestGovernance.from_url(
        REDIS_URL, namespace=namespace, coordinator_epoch=epoch
    )
    budget = RequestBudget(namespace=namespace)
    with pytest.raises(RequestGovernanceStateError, match="not initialized"):
        provider.reserve(
            make_reservation_id("uninitialized-request"), "app.example.test", budget
        )

    provider.initialize_namespace(budget)
    wrong_epoch = RedisRequestGovernance.from_url(
        REDIS_URL,
        namespace=namespace,
        coordinator_epoch=f"wrong-{uuid.uuid4().hex}",
    )
    with pytest.raises(RequestGovernanceStateError):
        wrong_epoch.reserve(
            make_reservation_id("wrong-epoch-request"), "app.example.test", budget
        )


def test_redis_process_identity_change_requires_explicit_reconciliation():
    namespace = f"identity-{uuid.uuid4().hex[:16]}"
    provider, epoch = _new_provider(namespace)

    class ChangedIdentityClient:
        def __init__(self, client: Any) -> None:
            self.client = client

        def info(self, section: str) -> dict[str, Any]:
            if section == "server":
                return {"run_id": "simulated-new-redis-process-id"}
            return self.client.info(section)

        def get(self, key: str) -> Any:
            return self.client.get(key)

        def set(self, key: str, value: str, *, nx: bool = False) -> Any:
            return self.client.set(key, value, nx=nx)

        def eval(self, script: str, numkeys: int, *args: Any) -> Any:
            return self.client.eval(script, numkeys, *args)

        def config_get(self, name: str) -> dict[str, str]:
            return self.client.config_get(name)

    changed = RedisRequestGovernance(
        ChangedIdentityClient(provider._client),
        namespace=namespace,
        coordinator_epoch=epoch,
    )
    budget = RequestBudget(namespace=namespace)
    with pytest.raises(RequestGovernanceStateError):
        changed.reserve(
            make_reservation_id("pre-reconcile-identity"), "app.example.test", budget
        )
    with pytest.raises(ValueError, match="operator_approval"):
        changed.reconcile_namespace()
    assert changed.reconcile_namespace(operator_approval=True) is True
    assert (
        changed.reserve(
            make_reservation_id("post-reconcile-identity"), "app.example.test", budget
        ).backend
        == "redis-single-primary"
    )


def test_redis_rejects_eviction_policy_that_can_drop_budget_keys():
    namespace = f"eviction-{uuid.uuid4().hex[:16]}"
    provider, epoch = _new_provider(namespace)

    class EvictingClient:
        def __init__(self, client: Any) -> None:
            self.client = client

        def info(self, section: str) -> dict[str, Any]:
            return self.client.info(section)

        def config_get(self, name: str) -> dict[str, str]:
            if name == "maxmemory-policy":
                return {"maxmemory-policy": "allkeys-lru"}
            return self.client.config_get(name)

        def eval(self, script: str, numkeys: int, *args: Any) -> Any:
            return self.client.eval(script, numkeys, *args)

    unsafe = RedisRequestGovernance(
        EvictingClient(provider._client),
        namespace=namespace,
        coordinator_epoch=epoch,
    )
    with pytest.raises(RequestGovernanceStateError, match="noeviction"):
        unsafe.reserve(
            make_reservation_id("eviction-policy-request"),
            "app.example.test",
            RequestBudget(namespace=namespace),
        )


def test_two_processes_with_distinct_sqlite_ledgers_share_atomic_global_and_host_budget(
    tmp_path,
):
    assert REDIS_URL is not None
    namespace = f"fleet-{uuid.uuid4().hex[:16]}"
    budget = RequestBudget(
        namespace=namespace,
        global_min_interval_seconds=0.025,
        host_min_interval_seconds=0.045,
        idempotency_retention_seconds=600,
    )
    _, epoch = _new_provider(namespace, budget)
    context = multiprocessing.get_context("spawn")
    start_event = context.Event()
    output = context.Queue()
    processes = [
        context.Process(
            target=_reserve_from_independent_ledger,
            args=(
                REDIS_URL,
                namespace,
                epoch,
                str(tmp_path / f"ledger-{index}"),
                f"worker-{index}",
                start_event,
                output,
            ),
        )
        for index in range(2)
    ]
    for process in processes:
        process.start()
    start_event.set()

    records: list[tuple[str, float, float]] = []
    try:
        for _ in range(8):
            item = output.get(timeout=20)
            if item[0] == "error":
                raise AssertionError(item[1])
            records.append((str(item[0]), float(item[1]), float(item[2])))
    except queue_module.Empty as exc:
        raise AssertionError("distributed reservation workers did not finish") from exc
    finally:
        for process in processes:
            process.join(timeout=5)
            if process.is_alive():
                process.terminate()
                process.join(timeout=5)

    assert all(process.exitcode == 0 for process in processes)
    assert len(records) == 8
    ordered_slots = sorted(slot for _, slot, _ in records)
    assert all(
        round((later - earlier) * 1000) >= 25
        for earlier, later in zip(ordered_slots, ordered_slots[1:])
    )
    by_host: dict[str, list[float]] = defaultdict(list)
    for host, slot, started_at in records:
        assert started_at >= slot - 0.005
        by_host[host].append(slot)
    for slots in by_host.values():
        ordered_host = sorted(slots)
        assert all(
            round((later - earlier) * 1000) >= 45
            for earlier, later in zip(ordered_host, ordered_host[1:])
        )
