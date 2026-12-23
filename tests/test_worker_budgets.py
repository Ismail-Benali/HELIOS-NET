"""Offline and platform tests for worker CPU/RSS budgets (Issue #186).

Platform behavior runs where CI actually executes it: the Linux branch
validates real cgroup-limited process spawning, and the Windows branch
proves Job Object memory enforcement by spawning a child that must fail to
allocate beyond the ceiling. No test is skipped: each platform executes the
path it supports and fails closed on the others.
"""

from __future__ import annotations

import sys
import threading
import time

import pytest

from core.scope import ScopeEnforcer
from engine.graph.model import Evidence, TypedAssetGraph
from engine.monitoring import build_snapshot
from engine.monitoring_runs import MonitoringRunQueue
from engine.monitoring_store import MonitoringStore
from engine.monitoring_worker import run_next_monitoring_cycle
from engine.verification_queue import VerificationQueue
from engine.worker_budgets import (
    HardLimitCapability,
    HardLimitsUnavailableError,
    WorkerAdmissionGate,
    WorkerAdmissionRejectedError,
    WorkerBudgets,
    WorkerCancellationToken,
    WorkerCancelledError,
    WorkerResourceTelemetry,
    cancellation_guarded_host_request,
    cancellation_guarded_pace,
    create_hard_limited_process,
    detect_hard_limit_capability,
    parse_cpu_max,
    parse_cpu_quota,
    parse_memory_limit,
    validate_startup_budgets,
)


def _cgroup_capability(
    cpu_limit: float | None, memory_limit: int | None
) -> HardLimitCapability:
    return HardLimitCapability(
        platform="linux",
        mechanism="cgroup_v2",
        hard_cpu_enforceable=cpu_limit is not None,
        hard_memory_enforceable=memory_limit is not None,
        cpu_limit=cpu_limit,
        memory_limit=memory_limit,
        detail="fixture",
    )


_WINDOWS_CAPABILITY = HardLimitCapability(
    platform="win32",
    mechanism="windows_job_object",
    hard_cpu_enforceable=True,
    hard_memory_enforceable=True,
    cpu_limit=None,
    memory_limit=None,
    detail="fixture",
)

_UNSUPPORTED_CAPABILITY = HardLimitCapability(
    platform="darwin",
    mechanism="unsupported",
    hard_cpu_enforceable=False,
    hard_memory_enforceable=False,
    cpu_limit=None,
    memory_limit=None,
    detail="fixture",
)


def test_worker_budgets_defaults_and_from_config():
    budgets = WorkerBudgets()
    assert budgets.max_worker_processes == 1
    assert budgets.cpu_budget is None
    assert budgets.rss_ceiling_bytes is None
    assert budgets.queue_backpressure == 16
    assert budgets.cancellation_grace_seconds == 5.0
    assert budgets.non_production_override is False

    parsed = WorkerBudgets.from_config(
        {
            "max_worker_processes": 4,
            "cpu_budget": 0.5,
            "rss_ceiling_bytes": 512 * 1024 * 1024,
            "queue_backpressure": 100,
            "cancellation_grace_seconds": 2.0,
        }
    )
    assert parsed == WorkerBudgets(
        max_worker_processes=4,
        cpu_budget=0.5,
        rss_ceiling_bytes=512 * 1024 * 1024,
        queue_backpressure=100,
        cancellation_grace_seconds=2.0,
    )
    assert WorkerBudgets.from_config({}) == WorkerBudgets()
    with pytest.raises(ValueError, match="unknown worker budget keys"):
        WorkerBudgets.from_config({"max_workers": 2})
    with pytest.raises(TypeError):
        WorkerBudgets.from_config("not-an-object")


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("max_worker_processes", 0),
        ("max_worker_processes", 65),
        ("max_worker_processes", True),
        ("max_worker_processes", 2.5),
        ("cpu_budget", 0.0),
        ("cpu_budget", 64.5),
        ("cpu_budget", "fast"),
        ("rss_ceiling_bytes", 1024),
        ("rss_ceiling_bytes", (1 << 41)),
        ("rss_ceiling_bytes", True),
        ("queue_backpressure", 0),
        ("queue_backpressure", 10001),
        ("cancellation_grace_seconds", 0.0),
        ("cancellation_grace_seconds", 900.5),
        ("cancellation_grace_seconds", "soon"),
        ("non_production_override", "yes"),
    ],
)
def test_worker_budgets_reject_invalid_configuration(field, value):
    with pytest.raises((TypeError, ValueError)):
        WorkerBudgets(**{field: value})


def test_cgroup_limit_parsers():
    assert parse_cpu_max("max 100000") is None
    assert parse_cpu_max("50000 100000") == 0.5
    assert parse_memory_limit("max") is None
    assert parse_memory_limit("536870912") == 536870912
    assert parse_cpu_quota("-1", "100000") is None
    assert parse_cpu_quota("50000", "100000") == 0.5
    for bad_cpu_max in ("max", "0 100000", "-5 100000", "x 100000", "50000 y", ""):
        with pytest.raises(ValueError):
            parse_cpu_max(bad_cpu_max)
    for bad_memory in ("0", "-1", "bytes", ""):
        with pytest.raises(ValueError):
            parse_memory_limit(bad_memory)
    with pytest.raises(TypeError):
        parse_cpu_max(50000)  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        parse_cpu_quota("0", "100000")


def test_detect_capability_reports_the_current_platform():
    capability = detect_hard_limit_capability()
    assert capability.platform == sys.platform
    assert capability.mechanism in {
        "cgroup_v2",
        "cgroup_v1",
        "windows_job_object",
        "unsupported",
    }
    assert isinstance(capability.hard_cpu_enforceable, bool)
    assert isinstance(capability.hard_memory_enforceable, bool)
    if capability.memory_limit is not None:
        assert capability.memory_limit > 0
    if capability.cpu_limit is not None:
        assert capability.cpu_limit > 0
    assert capability.detail


def test_validate_startup_budgets_accepts_enforceable_limits():
    cgroup = _cgroup_capability(0.5, 512 * 1024 * 1024)
    decision = validate_startup_budgets(
        WorkerBudgets(cpu_budget=0.5, rss_ceiling_bytes=1 << 30), cgroup
    )
    assert decision.enforceable is True
    assert decision.hard_limit_status == "enforced"
    assert decision.enforced_limits == ("cpu", "memory")
    assert decision.unenforced_limits == ()

    windows = validate_startup_budgets(
        WorkerBudgets(cpu_budget=1.0, rss_ceiling_bytes=64 * 1024 * 1024),
        _WINDOWS_CAPABILITY,
    )
    assert windows.enforceable is True
    assert windows.enforced_limits == ("cpu", "memory")


def test_validate_startup_budgets_fails_closed_when_not_enforceable():
    unlimited = _cgroup_capability(None, None)
    with pytest.raises(HardLimitsUnavailableError, match="cpu"):
        validate_startup_budgets(WorkerBudgets(cpu_budget=1.0), unlimited)
    with pytest.raises(HardLimitsUnavailableError, match="rss"):
        validate_startup_budgets(
            WorkerBudgets(rss_ceiling_bytes=512 * 1024 * 1024), unlimited
        )
    looser = _cgroup_capability(2.0, 8 << 30)
    with pytest.raises(HardLimitsUnavailableError, match="tighter"):
        validate_startup_budgets(WorkerBudgets(cpu_budget=1.0), looser)
    with pytest.raises(HardLimitsUnavailableError, match="tighter"):
        validate_startup_budgets(WorkerBudgets(rss_ceiling_bytes=1 << 30), looser)
    with pytest.raises(HardLimitsUnavailableError, match="cannot be enforced"):
        validate_startup_budgets(WorkerBudgets(cpu_budget=1.0), _UNSUPPORTED_CAPABILITY)


def test_validate_startup_budgets_requires_explicit_override():
    decision = validate_startup_budgets(
        WorkerBudgets(cpu_budget=1.0, non_production_override=True),
        _UNSUPPORTED_CAPABILITY,
    )
    assert decision.enforceable is False
    assert decision.hard_limit_status == "unenforced_non_production_override"
    assert decision.unenforced_limits == ("cpu",)
    assert decision.enforced_limits == ()


def test_create_hard_limited_process_enforces_the_platform_boundary():
    budgets = WorkerBudgets(
        cpu_budget=1.0,
        rss_ceiling_bytes=64 * 1024 * 1024,
        cancellation_grace_seconds=1.0,
    )
    if sys.platform.startswith("linux"):
        # The synthetic platform cap must be at least as tight as the request:
        # a looser cgroup cannot enforce the requested ceiling and fails closed.
        capability = _cgroup_capability(0.5, 32 * 1024 * 1024)
        worker = create_hard_limited_process(
            [sys.executable, "-c", "pass"], budgets, capability=capability
        )
        assert worker.wait(timeout=60) == 0
        assert worker.enforcement["mechanism"] == "cgroup_v2"
        assert worker.enforcement["hard_limit_status"] == "enforced"
        assert worker.enforcement["cpu_limit_cores"] == 0.5
        assert worker.enforcement["memory_limit_bytes"] == 32 * 1024 * 1024
    elif sys.platform == "win32":
        allocation = (
            "import sys; data = bytearray(256 * 1024 * 1024); "
            "print('allocated', len(data), file=sys.stdout, flush=True)"
        )
        worker = create_hard_limited_process(
            [sys.executable, "-c", allocation], budgets
        )
        exit_code = worker.wait(timeout=120)
        assert exit_code != 0
        assert worker.enforcement["mechanism"] == "windows_job_object"
        assert worker.enforcement["hard_limit_status"] == "enforced"
        assert worker.enforcement["memory_limit_bytes"] == 64 * 1024 * 1024
    else:
        pytest.fail(f"unexpected test platform {sys.platform!r}")


def test_create_hard_limited_process_fails_closed_off_mechanism_platform():
    budgets = WorkerBudgets(cpu_budget=1.0, rss_ceiling_bytes=64 * 1024 * 1024)
    if sys.platform.startswith("linux"):
        with pytest.raises(
            HardLimitsUnavailableError, match="only enforceable on Windows"
        ):
            create_hard_limited_process(
                [sys.executable, "-c", "pass"], budgets, capability=_WINDOWS_CAPABILITY
            )
    elif sys.platform == "win32":
        # The cgroup fixture must validate against the request so the failure
        # reaches the mechanism dispatch guard, not startup validation.
        with pytest.raises(HardLimitsUnavailableError, match="Linux deployments"):
            create_hard_limited_process(
                [sys.executable, "-c", "pass"],
                budgets,
                capability=_cgroup_capability(0.5, 32 * 1024 * 1024),
            )
    with pytest.raises(HardLimitsUnavailableError):
        create_hard_limited_process(
            [sys.executable, "-c", "pass"],
            budgets,
            capability=_UNSUPPORTED_CAPABILITY,
        )
    with pytest.raises(TypeError):
        create_hard_limited_process(
            "python -c pass", budgets, capability=_WINDOWS_CAPABILITY
        )


def test_terminate_with_grace_bounds_the_hard_kill(tmp_path):
    marker = tmp_path / "worker-ready"
    script = (
        "import pathlib, signal, time; "
        "signal.signal(signal.SIGTERM, signal.SIG_IGN); "
        f"pathlib.Path({str(marker)!r}).write_text('ready'); "
        "time.sleep(30)"
    )
    worker = create_hard_limited_process(
        [sys.executable, "-c", script], WorkerBudgets(cancellation_grace_seconds=0.2)
    )
    deadline = time.monotonic() + 30
    while not marker.exists() and time.monotonic() < deadline:
        assert worker.poll() is None
        time.sleep(0.01)
    assert marker.exists()

    started = time.monotonic()
    graceful = worker.terminate_with_grace()
    elapsed = time.monotonic() - started
    if sys.platform == "win32":
        # TerminateProcess is immediate: the child exits within the grace.
        assert graceful is True
    else:
        # SIGTERM is ignored: the grace period expires and a hard kill follows.
        assert graceful is False
        assert elapsed >= 0.2
    assert elapsed < 30
    assert worker.poll() is not None


def test_cancellation_token_is_idempotent_and_stops_callbacks():
    token = WorkerCancellationToken()
    assert token.cancelled is False
    assert token.cancel() is True
    assert token.cancel() is False
    assert token.cancelled is True
    assert token.cancelled_at is not None
    with pytest.raises(WorkerCancelledError):
        token.raise_if_cancelled()

    live = WorkerCancellationToken()
    pace_calls: list[int] = []
    guarded_pace = cancellation_guarded_pace(live, pace=lambda: pace_calls.append(1))
    guarded_pace()
    assert pace_calls == [1]
    live.cancel()
    with pytest.raises(WorkerCancelledError):
        guarded_pace()
    assert pace_calls == [1]

    gate_calls: list[str] = []
    guarded_gate = cancellation_guarded_host_request(
        token, gate=lambda host, deadline: gate_calls.append(host)
    )
    with pytest.raises(WorkerCancelledError):
        guarded_gate("app.example.test", 1.0)
    assert gate_calls == []


def _scope() -> ScopeEnforcer:
    return ScopeEnforcer(
        allowed_cidrs=["10.0.0.0/8"],
        allowed_domains=["example.test"],
        ports=[80, 443],
    )


def _baseline(store: MonitoringStore) -> dict:
    graph = TypedAssetGraph()
    host_id = graph.add_asset("host", "app.example.test")
    service_id = graph.add_asset(
        "service",
        "tcp/443/https",
        evidence=Evidence(
            source="fixture",
            observed_at="2026-01-01T00:00:00Z",
            reference="fixture:baseline-service",
            attributes={"open": True},
        ),
    )
    graph.add_relationship(host_id, service_id, "hosts_service")
    snapshot = build_snapshot(
        monitoring_id="lab-monitor-01",
        sequence=1,
        observed_at="2026-01-01T00:00:00Z",
        target="app.example.test",
        graph=graph,
        scope=_scope(),
    )
    store.create_baseline(snapshot, scope=_scope())
    return snapshot


def test_worker_cancellation_stops_collection_and_keeps_run_recoverable(tmp_path):
    store = MonitoringStore(tmp_path)
    _baseline(store)
    queue = MonitoringRunQueue(store)
    queued = queue.enqueue(
        "lab-monitor-01",
        "operator:one-shot:cancel",
        {"target": "app.example.test"},
        now_epoch=1767225600,
    )
    lease = store.acquire_lease(
        "lab-monitor-01",
        "operator-a",
        now_epoch=1767225601,
        lease_seconds=60,
    )
    assert lease["acquired"] is True
    cancellation = WorkerCancellationToken()

    def collector(**kwargs):
        kwargs["pace"]()
        cancellation.cancel()
        kwargs["pace"]()
        pytest.fail("no network operation may run after cancellation")

    with pytest.raises(WorkerCancelledError):
        run_next_monitoring_cycle(
            queue=queue,
            monitoring_id="lab-monitor-01",
            owner_id="operator-a",
            lease_token=lease["lease_token"],
            scope=_scope(),
            now_epoch=1767225602,
            clock=lambda: 0.0,
            collector=collector,
            cancellation=cancellation,
        )

    # Cancellation is not a run failure: the claimed run stays recoverable
    # under its lease fence and the baseline checkpoint is untouched.
    run = queue.get_run(queued["run_id"])
    assert run["state"] == "running"
    assert store.get_checkpoint("lab-monitor-01")["last_sequence"] == 1


def test_verification_cancellation_preserves_child_lease_fencing(tmp_path):
    store = MonitoringStore(tmp_path)
    baseline = _baseline(store)
    queue = MonitoringRunQueue(store)
    source_evidence = Evidence(
        source="fixture:parent-resolver",
        observed_at="2026-01-01T00:00:03Z",
        reference="fixture:parent-observation",
        attributes={"answer": "10.0.0.5", "open": False},
    )
    queued = queue.enqueue(
        "lab-monitor-01",
        "operator:one-shot:cancel-verification",
        {
            "target": "app.example.test",
            "verification_worker_id": "verifier-cancelled",
            "verification_requests": [
                {
                    "idempotency_key": "verification:cancel:1",
                    "request": {
                        "source_observation_ids": [source_evidence.evidence_id],
                        "trigger": "material_conflict",
                        "source_id": "resolver:independent-a",
                        "vantage_id": "region:lab-a",
                        "method": "dns_http_recheck",
                        "address_family": "dns",
                        "web_ports": [80],
                        "max_hosts": 2,
                        "max_requests": 4,
                        "deadline_seconds": 5.0,
                    },
                }
            ],
        },
        now_epoch=1767225600,
    )
    lease = store.acquire_lease(
        "lab-monitor-01",
        "operator-a",
        now_epoch=1767225601,
        lease_seconds=60,
    )
    assert lease["acquired"] is True
    cancellation = WorkerCancellationToken()

    def parent_collector(*, scope, target, pace, **kwargs):
        pace()
        graph = TypedAssetGraph()
        graph.add_asset("host", target, evidence=source_evidence)
        graph.add_asset("ip", "10.0.0.5")
        return {
            "scope_fingerprint": baseline["scope_fingerprint"],
            "observed_at": "2026-01-01T00:00:03Z",
            "complete": True,
            "completeness": "complete",
            "termination_reasons": [],
            "dns_observations": {},
            "graph": graph,
        }

    def child_collector(**kwargs):
        kwargs["pace"]()
        cancellation.cancel()
        kwargs["pace"]()
        pytest.fail("no child network operation may run after cancellation")

    with pytest.raises(WorkerCancelledError):
        run_next_monitoring_cycle(
            queue=queue,
            monitoring_id="lab-monitor-01",
            owner_id="operator-a",
            lease_token=lease["lease_token"],
            scope=_scope(),
            now_epoch=1767225602,
            clock=lambda: 0.0,
            collector=parent_collector,
            verification_collector=child_collector,
            cancellation=cancellation,
        )

    # The claimed child task stays recoverable under its own lease fence
    # instead of consuming an attempt; the parent run never commits.
    tasks = VerificationQueue(store).list_tasks(queued["run_id"])
    assert len(tasks) == 1
    assert tasks[0]["state"] == "running"
    assert tasks[0]["attempt_count"] == 1
    run = queue.get_run(queued["run_id"])
    assert run["state"] == "running"
    assert store.get_checkpoint("lab-monitor-01")["last_sequence"] == 1


def test_admission_gate_bounds_concurrency_and_backpressure():
    gate = WorkerAdmissionGate(
        WorkerBudgets(
            max_worker_processes=1,
            queue_backpressure=2,
            cancellation_grace_seconds=5.0,
        )
    )
    first = gate.admit()
    assert gate.active == 1
    granted: list[int] = []

    def wait_for_admission() -> None:
        try:
            admission = gate.admit()
        except WorkerAdmissionRejectedError:
            return
        granted.append(round(admission.queue_wait_seconds, 6))
        admission.release()

    threads = [threading.Thread(target=wait_for_admission) for _ in range(2)]
    for thread in threads:
        thread.start()
    deadline = time.monotonic() + 5
    while gate.waiting < 2 and time.monotonic() < deadline:
        time.sleep(0.005)
    assert gate.waiting == 2

    # The queue is at its backpressure bound: the next request is rejected.
    with pytest.raises(WorkerAdmissionRejectedError, match="queue is full"):
        gate.admit()

    first.release()
    for thread in threads:
        thread.join(10)
    assert len(granted) == 2
    assert gate.active == 0
    assert gate.waiting == 0
    assert all(value >= 0 for value in granted)


def test_admission_gate_rejects_after_the_bounded_wait():
    gate = WorkerAdmissionGate(
        WorkerBudgets(
            max_worker_processes=1,
            queue_backpressure=5,
            cancellation_grace_seconds=0.2,
        )
    )
    held = gate.admit()
    rejection: dict[str, str] = {}

    def wait_for_admission() -> None:
        try:
            gate.admit()
        except WorkerAdmissionRejectedError as exc:
            rejection["message"] = str(exc)

    thread = threading.Thread(target=wait_for_admission)
    thread.start()
    thread.join(10)
    assert "timed out after 0.2 seconds" in rejection["message"]
    held.release()
    assert gate.active == 0


def test_admission_gate_context_manager_releases_slots():
    gate = WorkerAdmissionGate(WorkerBudgets(max_worker_processes=2))
    with gate.admit() as first:
        assert gate.active == 1
        with gate.admit() as second:
            assert gate.active == 2
            second.release()
        # Releasing twice must not underflow the active count.
        second.release()
        assert gate.active == 1
    assert gate.active == 0
    with pytest.raises(TypeError):
        WorkerAdmissionGate("not-budgets")  # type: ignore[arg-type]


def test_resource_telemetry_reports_measurements_not_limits():
    telemetry = WorkerResourceTelemetry()
    snapshot = telemetry.snapshot()
    assert snapshot["peak_rss_bytes"] > 0
    assert snapshot["cpu_time_seconds"] >= 0
    telemetry.record_queue_wait(0.25)
    telemetry.record_cancellation_latency(0.5)
    summary = telemetry.summary()
    assert summary["peak_rss_bytes"] > 0
    assert summary["cpu_time_seconds"] >= 0
    assert summary["queue_wait_event_count"] == 1
    assert summary["max_queue_wait_seconds"] == 0.25
    assert summary["cancellation_latency_event_count"] == 1
    assert summary["max_cancellation_latency_seconds"] == 0.5
    assert summary["hard_limit"] is False
    with pytest.raises(ValueError):
        telemetry.record_queue_wait(-0.1)
    with pytest.raises(TypeError):
        telemetry.record_cancellation_latency("soon")  # type: ignore[arg-type]
