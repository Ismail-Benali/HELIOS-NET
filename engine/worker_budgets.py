"""Runtime worker CPU/RSS budgets, hard limits, admission, and cancellation.

Issue #186 separates hard deployment enforcement from in-process telemetry:

- Linux: the deployment cgroup is the hard boundary. This module detects the
  cgroup v1/v2 CPU and memory limits and validates the requested budgets
  against them; it never presents sampled RSS as a hard cap.
- Windows: Job Objects enforce the requested per-process memory ceiling and
  CPU rate for spawned worker processes.
- Other platforms: hard enforcement is explicitly unsupported and fails
  closed unless the operator sets a non-production override.

No scheduler, recurring collection, or analysis algorithm is authorized by
this module. Cancellation stops subsequent network callbacks while lease
fencing and staged-candidate recovery remain authoritative in the one-shot
workers.
"""

from __future__ import annotations  # noqa: I001

import ctypes
import math
import os
import pathlib
import subprocess
import sys
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from types import TracebackType
from typing import Any

_LINUX_CGROUP_ROOT = pathlib.Path("/sys/fs/cgroup")
_PROC_STATUS = pathlib.Path("/proc/self/status")
_PROC_STAT = pathlib.Path("/proc/self/stat")

_MIN_RSS_CEILING_BYTES = 16 * 1024 * 1024
_MAX_RSS_CEILING_BYTES = 1 << 40

# Windows Job Object limit flags and information classes.
_JOB_OBJECT_LIMIT_PROCESS_MEMORY = 0x00000100
_JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x00002000
_JOB_OBJECT_EXTENDED_LIMIT_INFORMATION = 9
_JOB_OBJECT_CPU_RATE_CONTROL_INFORMATION = 15
_JOB_OBJECT_CPU_RATE_CONTROL_ENABLE = 0x00000001
_JOB_OBJECT_CPU_RATE_CONTROL_HARD_CAP = 0x00000004
_PROCESS_TERMINATE = 0x00000001
_PROCESS_SET_QUOTA = 0x00000100
_SYNCHRONIZE = 0x00100000


class WorkerBudgetsError(Exception):
    """Base error for worker runtime budget enforcement."""


class HardLimitsUnavailableError(WorkerBudgetsError):
    """A requested hard limit cannot be enforced on this platform."""


class WorkerAdmissionRejectedError(WorkerBudgetsError):
    """Worker admission was rejected by concurrency or backpressure bounds."""


class WorkerCancelledError(WorkerBudgetsError):
    """Operator cancellation; no further network work may be executed."""


def _validated_int(value: Any, name: str, minimum: int, maximum: int) -> None:
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError(f"{name} must be an integer")
    if not minimum <= value <= maximum:
        raise ValueError(f"{name} must be between {minimum} and {maximum}")


def _validated_float(value: Any, name: str, minimum: float, maximum: float) -> None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise TypeError(f"{name} must be a number")
    number = float(value)
    if not math.isfinite(number) or not minimum <= number <= maximum:
        raise ValueError(f"{name} must be between {minimum} and {maximum}")


def _validated_seconds(value: Any, name: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise TypeError(f"{name} must be a number")
    seconds = float(value)
    if not math.isfinite(seconds) or seconds < 0:
        raise ValueError(f"{name} must be a non-negative finite number")
    return seconds


@dataclass(frozen=True)
class WorkerBudgets:
    """Portable configuration for worker runtime budgets.

    cpu_budget is expressed in CPU cores (0.5 is half a core).
    rss_ceiling_bytes is the maximum resident set size for a worker process.
    A requested hard limit that the platform cannot enforce fails startup
    unless non_production_override is set explicitly.
    """

    max_worker_processes: int = 1
    cpu_budget: float | None = None
    rss_ceiling_bytes: int | None = None
    queue_backpressure: int = 16
    cancellation_grace_seconds: float = 5.0
    non_production_override: bool = False

    def __post_init__(self) -> None:
        _validated_int(self.max_worker_processes, "max_worker_processes", 1, 64)
        if self.cpu_budget is not None:
            _validated_float(self.cpu_budget, "cpu_budget", 0.01, 64.0)
        if self.rss_ceiling_bytes is not None:
            _validated_int(
                self.rss_ceiling_bytes,
                "rss_ceiling_bytes",
                _MIN_RSS_CEILING_BYTES,
                _MAX_RSS_CEILING_BYTES,
            )
        _validated_int(self.queue_backpressure, "queue_backpressure", 1, 10_000)
        _validated_float(
            self.cancellation_grace_seconds,
            "cancellation_grace_seconds",
            0.1,
            900.0,
        )
        if not isinstance(self.non_production_override, bool):
            raise TypeError("non_production_override must be a boolean")

    @classmethod
    def from_config(cls, config: dict[str, Any]) -> WorkerBudgets:
        """Build budgets from a strict configuration object.

        Unknown keys are rejected so a deployment typo cannot silently
        disable a limit.
        """
        if not isinstance(config, dict):
            raise TypeError("worker budget configuration must be an object")
        allowed_keys = {
            "max_worker_processes",
            "cpu_budget",
            "rss_ceiling_bytes",
            "queue_backpressure",
            "cancellation_grace_seconds",
            "non_production_override",
        }
        unknown_keys = set(config) - allowed_keys
        if unknown_keys:
            raise ValueError(f"unknown worker budget keys: {sorted(unknown_keys)}")
        return cls(
            max_worker_processes=config.get("max_worker_processes", 1),
            cpu_budget=config.get("cpu_budget"),
            rss_ceiling_bytes=config.get("rss_ceiling_bytes"),
            queue_backpressure=config.get("queue_backpressure", 16),
            cancellation_grace_seconds=config.get(
                "cancellation_grace_seconds", 5.0
            ),
            non_production_override=config.get(
                "non_production_override", False
            ),
        )


@dataclass(frozen=True)
class HardLimitCapability:
    """The hard-limit enforcement capability of the current platform."""

    platform: str
    mechanism: str
    hard_cpu_enforceable: bool
    hard_memory_enforceable: bool
    cpu_limit: float | None
    memory_limit: int | None
    detail: str


def parse_cpu_max(value: str) -> float | None:
    """Parse a cgroup v2 cpu.max value into cores; None when unlimited."""
    if not isinstance(value, str):
        raise TypeError("cpu.max value must be text")
    parts = value.split()
    if len(parts) != 2:
        raise ValueError("cpu.max must be '<quota> <period>' or 'max <period>'")
    quota_text, period_text = parts
    try:
        period = int(period_text)
    except ValueError as exc:
        raise ValueError("cpu.max period must be an integer") from exc
    if period <= 0:
        raise ValueError("cpu.max period must be positive")
    if quota_text == "max":
        return None
    try:
        quota = int(quota_text)
    except ValueError as exc:
        raise ValueError("cpu.max quota must be 'max' or an integer") from exc
    if quota <= 0:
        raise ValueError("cpu.max quota must be positive")
    return quota / period


def parse_memory_limit(value: str) -> int | None:
    """Parse a cgroup memory limit into bytes; None when unlimited."""
    if not isinstance(value, str):
        raise TypeError("memory limit value must be text")
    text = value.strip()
    if text == "max":
        return None
    try:
        limit = int(text)
    except ValueError as exc:
        raise ValueError("memory limit must be 'max' or a byte count") from exc
    if limit <= 0:
        raise ValueError("memory limit must be positive")
    return limit


def parse_cpu_quota(quota_text: str, period_text: str) -> float | None:
    """Parse cgroup v1 cpu.cfs_quota_us/cfs_period_us into cores."""
    if not isinstance(quota_text, str) or not isinstance(period_text, str):
        raise TypeError("cgroup v1 cpu quota inputs must be text")
    try:
        quota = int(quota_text.strip())
        period = int(period_text.strip())
    except ValueError as exc:
        raise ValueError("cgroup v1 cpu quota inputs must be integers") from exc
    if period <= 0:
        raise ValueError("cgroup v1 cpu period must be positive")
    if quota == -1:
        return None
    if quota <= 0:
        raise ValueError("cgroup v1 cpu quota must be positive or -1")
    return quota / period


def _read_optional_text(path: pathlib.Path) -> str | None:
    try:
        return path.read_text(encoding="ascii").strip()
    except OSError:
        return None


def _detect_linux_cgroup_capability() -> HardLimitCapability:
    controllers = _read_optional_text(_LINUX_CGROUP_ROOT / "cgroup.controllers")
    if controllers is not None:
        cpu_text = _read_optional_text(_LINUX_CGROUP_ROOT / "cpu.max")
        memory_text = _read_optional_text(_LINUX_CGROUP_ROOT / "memory.max")
        cpu_limit = parse_cpu_max(cpu_text) if cpu_text is not None else None
        memory_limit = (
            parse_memory_limit(memory_text) if memory_text is not None else None
        )
        return HardLimitCapability(
            platform=sys.platform,
            mechanism="cgroup_v2",
            hard_cpu_enforceable=cpu_limit is not None,
            hard_memory_enforceable=memory_limit is not None,
            cpu_limit=cpu_limit,
            memory_limit=memory_limit,
            detail=(
                f"cgroup v2 detected: cpu.max={cpu_text!r}, "
                f"memory.max={memory_text!r}"
            ),
        )
    memory_text = _read_optional_text(
        _LINUX_CGROUP_ROOT / "memory" / "memory.limit_in_bytes"
    )
    quota_text = _read_optional_text(
        _LINUX_CGROUP_ROOT / "cpu" / "cpu.cfs_quota_us"
    )
    period_text = _read_optional_text(
        _LINUX_CGROUP_ROOT / "cpu" / "cpu.cfs_period_us"
    )
    if memory_text is not None or quota_text is not None:
        memory_limit = (
            parse_memory_limit(memory_text) if memory_text is not None else None
        )
        cpu_limit = (
            parse_cpu_quota(quota_text, period_text or "100000")
            if quota_text is not None
            else None
        )
        return HardLimitCapability(
            platform=sys.platform,
            mechanism="cgroup_v1",
            hard_cpu_enforceable=cpu_limit is not None,
            hard_memory_enforceable=memory_limit is not None,
            cpu_limit=cpu_limit,
            memory_limit=memory_limit,
            detail=(
                f"cgroup v1 detected: cpu.cfs_quota_us={quota_text!r}, "
                f"cpu.cfs_period_us={period_text!r}, "
                f"memory.limit_in_bytes={memory_text!r}"
            ),
        )
    return HardLimitCapability(
        platform=sys.platform,
        mechanism="unsupported",
        hard_cpu_enforceable=False,
        hard_memory_enforceable=False,
        cpu_limit=None,
        memory_limit=None,
        detail="no cgroup v1/v2 limit view is available; hard limits are not enforceable",
    )


def _detect_windows_capability() -> HardLimitCapability:
    return HardLimitCapability(
        platform=sys.platform,
        mechanism="windows_job_object",
        hard_cpu_enforceable=True,
        hard_memory_enforceable=True,
        cpu_limit=None,
        memory_limit=None,
        detail=(
            "Windows Job Objects enforce the requested per-process "
            "CPU-rate and memory limits"
        ),
    )


def detect_hard_limit_capability() -> HardLimitCapability:
    """Report the current platform's hard-limit enforcement capability."""
    if sys.platform.startswith("linux"):
        return _detect_linux_cgroup_capability()
    if sys.platform == "win32":
        return _detect_windows_capability()
    return HardLimitCapability(
        platform=sys.platform,
        mechanism="unsupported",
        hard_cpu_enforceable=False,
        hard_memory_enforceable=False,
        cpu_limit=None,
        memory_limit=None,
        detail=f"hard worker limits are unsupported on platform {sys.platform!r}",
    )


@dataclass(frozen=True)
class StartupBudgetDecision:
    """The validated startup decision for requested hard limits."""

    capability: HardLimitCapability
    hard_limit_status: str
    enforced_limits: tuple[str, ...]
    unenforced_limits: tuple[str, ...]
    detail: str

    @property
    def enforceable(self) -> bool:
        return not self.unenforced_limits


def validate_startup_budgets(
    budgets: WorkerBudgets, capability: HardLimitCapability
) -> StartupBudgetDecision:
    """Validate requested hard limits against the platform capability.

    A cgroup limit is a hard cap only when it is at least as tight as the
    request; a cgroup looser than the request cannot enforce the requested
    ceiling. Windows Job Objects enforce exact requested limits. A requested
    limit that cannot be enforced raises HardLimitsUnavailableError unless
    the operator set non_production_override explicitly; sampled telemetry is
    never accepted as a substitute for a hard limit.
    """
    if not isinstance(budgets, WorkerBudgets):
        raise TypeError("budgets must be a WorkerBudgets")
    if not isinstance(capability, HardLimitCapability):
        raise TypeError("capability must be a HardLimitCapability")

    enforced: list[str] = []
    unenforced: list[str] = []
    reasons: list[str] = []

    if budgets.cpu_budget is not None:
        if not capability.hard_cpu_enforceable:
            unenforced.append("cpu")
            reasons.append(
                f"cpu budget {budgets.cpu_budget} cores cannot be enforced "
                f"({capability.mechanism}: {capability.detail})"
            )
        elif capability.cpu_limit is not None and (
            capability.cpu_limit > budgets.cpu_budget
        ):
            unenforced.append("cpu")
            reasons.append(
                f"requested cpu budget {budgets.cpu_budget} cores is tighter "
                f"than the platform cap {capability.cpu_limit} cores"
            )
        else:
            enforced.append("cpu")

    if budgets.rss_ceiling_bytes is not None:
        if not capability.hard_memory_enforceable:
            unenforced.append("memory")
            reasons.append(
                f"rss ceiling {budgets.rss_ceiling_bytes} bytes cannot be "
                f"enforced ({capability.mechanism}: {capability.detail})"
            )
        elif capability.memory_limit is not None and (
            capability.memory_limit > budgets.rss_ceiling_bytes
        ):
            unenforced.append("memory")
            reasons.append(
                f"requested rss ceiling {budgets.rss_ceiling_bytes} bytes is "
                f"tighter than the platform cap {capability.memory_limit} bytes"
            )
        else:
            enforced.append("memory")

    status = "enforced"
    if unenforced:
        if not budgets.non_production_override:
            raise HardLimitsUnavailableError("; ".join(reasons))
        status = "unenforced_non_production_override"
    return StartupBudgetDecision(
        capability=capability,
        hard_limit_status=status,
        enforced_limits=tuple(enforced),
        unenforced_limits=tuple(unenforced),
        detail=(
            "; ".join(reasons)
            if reasons
            else "all requested hard limits are enforceable"
        ),
    )


class HardLimitedProcess:
    """A spawned worker process under the platform's hard limits."""

    def __init__(
        self,
        process: subprocess.Popen[bytes],
        enforcement: dict[str, Any],
        budgets: WorkerBudgets,
        job_handle: int | None = None,
    ) -> None:
        self.process = process
        self.enforcement = enforcement
        self.budgets = budgets
        self.job_handle = job_handle

    def wait(self, timeout: float | None = None) -> int:
        return self.process.wait(timeout=timeout)

    def poll(self) -> int | None:
        return self.process.poll()

    def terminate_with_grace(self) -> bool:
        """Terminate, allow the cancellation grace period, then hard kill.

        Returns True when the process exited by itself within the grace
        period; False when a hard kill was required after the grace period.
        """
        self.process.terminate()
        try:
            self.process.wait(timeout=self.budgets.cancellation_grace_seconds)
            return True
        except subprocess.TimeoutExpired:
            self.process.kill()
            self.process.wait(timeout=30)
            return False


def create_hard_limited_process(
    command: list[str],
    budgets: WorkerBudgets,
    *,
    capability: HardLimitCapability | None = None,
) -> HardLimitedProcess:
    """Spawn a worker process under the requested hard limits.

    Linux: the deployment cgroup is the hard boundary; the detected cgroup
    limits must validate against the request before the process is spawned.
    Windows: the process is assigned to a Job Object enforcing the requested
    memory ceiling and CPU rate. Any other mechanism fails closed, including
    a Windows/cgroup capability used on the wrong platform.
    """
    if (
        not isinstance(command, list)
        or not command
        or not all(isinstance(item, str) for item in command)
    ):
        raise TypeError("command must be a non-empty list of argument strings")
    if not isinstance(budgets, WorkerBudgets):
        raise TypeError("budgets must be a WorkerBudgets")
    resolved = capability if capability is not None else detect_hard_limit_capability()
    decision = validate_startup_budgets(budgets, resolved)

    mechanism = resolved.mechanism
    if mechanism == "windows_job_object":
        if sys.platform != "win32":
            raise HardLimitsUnavailableError(
                "Windows Job Object limits are only enforceable on Windows"
            )
        process = subprocess.Popen(command)
        job_handle, enforcement = _assign_windows_job_limits(
            process.pid, budgets, decision
        )
        return HardLimitedProcess(process, enforcement, budgets, job_handle)
    if mechanism.startswith("cgroup"):
        if not sys.platform.startswith("linux"):
            raise HardLimitsUnavailableError(
                "cgroup limits are only enforceable on Linux deployments"
            )
        process = subprocess.Popen(command)
        enforcement = {
            "mechanism": mechanism,
            "platform": sys.platform,
            "hard_limit_status": decision.hard_limit_status,
            "enforced_limits": list(decision.enforced_limits),
            "unenforced_limits": list(decision.unenforced_limits),
            "cpu_limit_cores": resolved.cpu_limit,
            "memory_limit_bytes": resolved.memory_limit,
            "cancellation_grace_seconds": budgets.cancellation_grace_seconds,
            "detail": (
                "the deployment cgroup is the hard boundary; sampled RSS "
                "telemetry is not a hard cap"
            ),
        }
        return HardLimitedProcess(process, enforcement, budgets)

    raise HardLimitsUnavailableError(
        f"hard worker limits are unsupported via mechanism {mechanism!r}"
    )


def _assign_windows_job_limits(
    pid: int,
    budgets: WorkerBudgets,
    decision: StartupBudgetDecision,
) -> tuple[int | None, dict[str, Any]]:
    if sys.platform != "win32":
        raise HardLimitsUnavailableError("Windows Job Objects require Windows")

    class _IOCounters(ctypes.Structure):
        _fields_ = [
            (name, ctypes.c_ulonglong)
            for name in (
                "ReadOperationCount",
                "WriteOperationCount",
                "OtherOperationCount",
                "ReadTransferCount",
                "WriteTransferCount",
                "OtherTransferCount",
            )
        ]

    class _BasicLimits(ctypes.Structure):
        _fields_ = [
            ("PerProcessUserTimeLimit", ctypes.c_longlong),
            ("PerJobUserTimeLimit", ctypes.c_longlong),
            ("LimitFlags", ctypes.c_uint32),
            ("MinimumWorkingSetSize", ctypes.c_size_t),
            ("MaximumWorkingSetSize", ctypes.c_size_t),
            ("ActiveProcessLimit", ctypes.c_uint32),
            ("Affinity", ctypes.c_size_t),
            ("PriorityClass", ctypes.c_uint32),
            ("SchedulingClass", ctypes.c_uint32),
        ]

    class _ExtendedLimits(ctypes.Structure):
        _fields_ = [
            ("BasicLimitInformation", _BasicLimits),
            ("IoInfo", _IOCounters),
            ("ProcessMemoryLimit", ctypes.c_size_t),
            ("JobMemoryLimit", ctypes.c_size_t),
            ("PeakProcessMemoryUsed", ctypes.c_size_t),
            ("PeakJobMemoryUsed", ctypes.c_size_t),
        ]

    class _CpuRateMinMax(ctypes.Structure):
        _fields_ = [
            ("MinRate", ctypes.c_uint16),
            ("MaxRate", ctypes.c_uint16),
        ]

    class _CpuRateValue(ctypes.Union):
        _fields_ = [
            ("CpuRate", ctypes.c_uint32),
            ("Weight", ctypes.c_uint16),
            ("MinMax", _CpuRateMinMax),
        ]

    class _CpuRateControl(ctypes.Structure):
        _fields_ = [
            ("ControlFlags", ctypes.c_uint32),
            ("Value", _CpuRateValue),
        ]

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.CreateJobObjectW.argtypes = [ctypes.c_void_p, ctypes.c_wchar_p]
    kernel32.CreateJobObjectW.restype = ctypes.c_void_p
    job = kernel32.CreateJobObjectW(None, None)
    if not job:
        raise HardLimitsUnavailableError(
            f"CreateJobObjectW failed: {ctypes.get_last_error()}"
        )

    def _fail(job_handle: int, reason: str) -> HardLimitsUnavailableError:
        kernel32.CloseHandle(ctypes.c_void_p(job_handle))
        return HardLimitsUnavailableError(reason)

    limits = _ExtendedLimits()
    limit_flags = _JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
    if budgets.rss_ceiling_bytes is not None:
        limit_flags |= _JOB_OBJECT_LIMIT_PROCESS_MEMORY
        limits.ProcessMemoryLimit = budgets.rss_ceiling_bytes
    limits.BasicLimitInformation.LimitFlags = limit_flags

    kernel32.SetInformationJobObject.argtypes = [
        ctypes.c_void_p,
        ctypes.c_int,
        ctypes.c_void_p,
        ctypes.c_uint32,
    ]
    kernel32.SetInformationJobObject.restype = ctypes.c_int
    if (
        kernel32.SetInformationJobObject(
            job,
            _JOB_OBJECT_EXTENDED_LIMIT_INFORMATION,
            ctypes.byref(limits),
            ctypes.sizeof(limits),
        )
        == 0
    ):
        raise _fail(job, f"SetInformationJobObject failed: {ctypes.get_last_error()}")

    if budgets.cpu_budget is not None:
        rate = _CpuRateControl()
        rate.ControlFlags = (
            _JOB_OBJECT_CPU_RATE_CONTROL_ENABLE
            | _JOB_OBJECT_CPU_RATE_CONTROL_HARD_CAP
        )
        rate.Value.CpuRate = int(round(budgets.cpu_budget * 10_000))
        if (
            kernel32.SetInformationJobObject(
                job,
                _JOB_OBJECT_CPU_RATE_CONTROL_INFORMATION,
                ctypes.byref(rate),
                ctypes.sizeof(rate),
            )
            == 0
        ):
            raise _fail(
                job,
                f"CPU rate control failed: {ctypes.get_last_error()}",
            )

    kernel32.OpenProcess.argtypes = [
        ctypes.c_uint32,
        ctypes.c_int,
        ctypes.c_uint32,
    ]
    kernel32.OpenProcess.restype = ctypes.c_void_p
    process_handle = kernel32.OpenProcess(
        _PROCESS_SET_QUOTA | _PROCESS_TERMINATE | _SYNCHRONIZE,
        0,
        pid,
    )
    if not process_handle:
        raise _fail(job, f"OpenProcess failed: {ctypes.get_last_error()}")

    kernel32.AssignProcessToJobObject.argtypes = [
        ctypes.c_void_p,
        ctypes.c_void_p,
    ]
    kernel32.AssignProcessToJobObject.restype = ctypes.c_int
    if kernel32.AssignProcessToJobObject(job, process_handle) == 0:
        kernel32.CloseHandle(process_handle)
        raise _fail(
            job,
            f"AssignProcessToJobObject failed: {ctypes.get_last_error()}",
        )
    kernel32.CloseHandle(process_handle)

    job_id: int | None = job
    enforcement = {
        "mechanism": "windows_job_object",
        "platform": sys.platform,
        "hard_limit_status": decision.hard_limit_status,
        "enforced_limits": list(decision.enforced_limits),
        "unenforced_limits": list(decision.unenforced_limits),
        "memory_limit_bytes": budgets.rss_ceiling_bytes,
        "cpu_limit_cores": budgets.cpu_budget,
        "cancellation_grace_seconds": budgets.cancellation_grace_seconds,
        "detail": "Windows Job Object enforces the requested per-process limits",
    }
    return job_id, enforcement


class WorkerCancellationToken:
    """Operator cancellation signal for one-shot worker execution."""

    def __init__(self, *, clock: Callable[[], float] = time.monotonic) -> None:
        if not callable(clock):
            raise TypeError("clock must be callable")
        self._clock = clock
        self._lock = threading.Lock()
        self._cancelled = False
        self._cancelled_at: float | None = None

    @property
    def cancelled(self) -> bool:
        with self._lock:
            return self._cancelled

    @property
    def cancelled_at(self) -> float | None:
        with self._lock:
            return self._cancelled_at

    def cancel(self) -> bool:
        """Cancel once; return True only on the first call."""
        with self._lock:
            if self._cancelled:
                return False
            self._cancelled = True
            self._cancelled_at = self._clock()
            return True

    def raise_if_cancelled(self) -> None:
        if self.cancelled:
            raise WorkerCancelledError(
                "worker execution was cancelled; no further network work may run"
            )


def cancellation_guarded_pace(
    cancellation: WorkerCancellationToken,
    pace: Callable[[], None] | None = None,
) -> Callable[[], None]:
    """Wrap a collector pacing callback with a pre-network cancel check.

    The cancellation is checked before the wrapped pacing callback runs, so
    no further network operation is dispatched after cancellation. Lease
    checks inside the wrapped callback remain authoritative.
    """

    def guarded() -> None:
        cancellation.raise_if_cancelled()
        if pace is not None:
            pace()

    return guarded


def cancellation_guarded_host_request(
    cancellation: WorkerCancellationToken,
    gate: Callable[[str, float], None],
) -> Callable[[str, float], None]:
    """Wrap a host-request gate with a pre-network cancellation check."""

    def guarded(host: str, deadline: float) -> None:
        cancellation.raise_if_cancelled()
        gate(host, deadline)

    return guarded


class WorkerAdmission:
    """One granted worker execution slot from WorkerAdmissionGate."""

    def __init__(
        self,
        gate: WorkerAdmissionGate,
        requested_at: float,
        granted_at: float,
    ) -> None:
        self._gate = gate
        self.requested_at = requested_at
        self.granted_at = granted_at
        self._released = False

    @property
    def queue_wait_seconds(self) -> float:
        return self.granted_at - self.requested_at

    def release(self) -> None:
        if not self._released:
            self._released = True
            self._gate._release_admission(self)

    def __enter__(self) -> WorkerAdmission:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        self.release()


class WorkerAdmissionGate:
    """Bounded admission for concurrent worker executions.

    Grants at most budgets.max_worker_processes concurrent admissions. When
    full, further requests wait up to `wait_seconds` (default: the
    cancellation grace period); once `queue_backpressure` requests are
    already waiting, the next request is rejected instead of queued.
    """

    def __init__(
        self,
        budgets: WorkerBudgets,
        *,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if not isinstance(budgets, WorkerBudgets):
            raise TypeError("budgets must be a WorkerBudgets")
        if not callable(clock):
            raise TypeError("clock must be callable")
        self._budgets = budgets
        self._clock = clock
        self._condition = threading.Condition()
        self._active = 0
        self._waiting = 0

    @property
    def active(self) -> int:
        with self._condition:
            return self._active

    @property
    def waiting(self) -> int:
        with self._condition:
            return self._waiting

    def admit(self, wait_seconds: float | None = None) -> WorkerAdmission:
        """Grant an admission, waiting within bounds, or fail closed."""
        if wait_seconds is None:
            wait_seconds = self._budgets.cancellation_grace_seconds
        bounded_wait = _validated_seconds(wait_seconds, "wait_seconds")
        with self._condition:
            requested_at = self._clock()
            if self._active < self._budgets.max_worker_processes:
                return self._grant_locked(requested_at)
            if self._waiting >= self._budgets.queue_backpressure:
                raise WorkerAdmissionRejectedError(
                    f"worker admission queue is full: {self._waiting} waiting, "
                    f"backpressure bound {self._budgets.queue_backpressure}"
                )
            self._waiting += 1
            try:
                deadline = requested_at + bounded_wait
                while self._active >= self._budgets.max_worker_processes:
                    remaining = deadline - self._clock()
                    if remaining <= 0:
                        break
                    self._condition.wait(remaining)
                if self._active >= self._budgets.max_worker_processes:
                    raise WorkerAdmissionRejectedError(
                        f"worker admission timed out after {bounded_wait} seconds"
                    )
                return self._grant_locked(requested_at)
            finally:
                self._waiting -= 1
                self._condition.notify_all()

    def _grant_locked(self, requested_at: float) -> WorkerAdmission:
        self._active += 1
        return WorkerAdmission(self, requested_at, self._clock())

    def _release_admission(self, admission: WorkerAdmission) -> None:
        with self._condition:
            if self._active > 0:
                self._active -= 1
            self._condition.notify_all()


def _linux_clock_ticks_per_second() -> int:
    sysconf = getattr(os, "sysconf", None)
    if callable(sysconf):
        try:
            ticks = int(sysconf("SC_CLK_TCK"))
            if ticks > 0:
                return ticks
        except (OSError, ValueError):
            pass
    return 100


def _linux_self_snapshot() -> dict[str, Any]:
    if not sys.platform.startswith("linux"):
        raise RuntimeError("the /proc snapshot is only available on Linux")
    peak_rss_bytes: int | None = None
    status_text = _read_optional_text(_PROC_STATUS)
    if status_text is not None:
        for line in status_text.splitlines():
            if line.startswith("VmHWM:"):
                parts = line.split()
                if len(parts) >= 2:
                    peak_rss_bytes = int(parts[1]) * 1024
                break
    if peak_rss_bytes is None:
        raise RuntimeError("peak RSS is unavailable from /proc/self/status")
    cpu_seconds = 0.0
    stat_text = _read_optional_text(_PROC_STAT)
    if stat_text is not None:
        remainder = stat_text[stat_text.rfind(")") + 1 :].split()
        if len(remainder) > 12:
            ticks = int(remainder[11]) + int(remainder[12])
            cpu_seconds = ticks / _linux_clock_ticks_per_second()
    return {
        "peak_rss_bytes": peak_rss_bytes,
        "cpu_time_seconds": cpu_seconds,
    }


def _windows_self_snapshot() -> dict[str, Any]:
    if sys.platform != "win32":
        raise RuntimeError("the Win32 snapshot is only available on Windows")

    class _FileTime(ctypes.Structure):
        _fields_ = [
            ("low", ctypes.c_uint32),
            ("high", ctypes.c_uint32),
        ]

    class _MemoryCounters(ctypes.Structure):
        _fields_ = [
            ("cb", ctypes.c_uint32),
            ("PageFaultCount", ctypes.c_uint32),
            ("PeakWorkingSetSize", ctypes.c_size_t),
            ("WorkingSetSize", ctypes.c_size_t),
            ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
            ("QuotaPagedPoolUsage", ctypes.c_size_t),
            ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
            ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
            ("PagefileUsage", ctypes.c_size_t),
            ("PeakPagefileUsage", ctypes.c_size_t),
        ]

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    psapi = ctypes.WinDLL("psapi", use_last_error=True)
    kernel32.GetCurrentProcess.argtypes = []
    kernel32.GetCurrentProcess.restype = ctypes.c_void_p
    process = kernel32.GetCurrentProcess()
    memory = _MemoryCounters()
    memory.cb = ctypes.sizeof(_MemoryCounters)
    psapi.GetProcessMemoryInfo.argtypes = [
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.c_uint32,
    ]
    psapi.GetProcessMemoryInfo.restype = ctypes.c_int
    if psapi.GetProcessMemoryInfo(process, ctypes.byref(memory), memory.cb) == 0:
        raise RuntimeError(
            f"GetProcessMemoryInfo failed: {ctypes.get_last_error()}"
        )
    created = _FileTime()
    exited = _FileTime()
    kernel_time = _FileTime()
    user_time = _FileTime()
    kernel32.GetProcessTimes.argtypes = [ctypes.c_void_p] * 5
    kernel32.GetProcessTimes.restype = ctypes.c_int
    if (
        kernel32.GetProcessTimes(
            process,
            ctypes.byref(created),
            ctypes.byref(exited),
            ctypes.byref(kernel_time),
            ctypes.byref(user_time),
        )
        == 0
    ):
        raise RuntimeError(f"GetProcessTimes failed: {ctypes.get_last_error()}")
    user_seconds = (
        (user_time.high << 32 | user_time.low) / 10_000_000
    )
    kernel_seconds = (
        (kernel_time.high << 32 | kernel_time.low) / 10_000_000
    )
    return {
        "peak_rss_bytes": int(memory.PeakWorkingSetSize),
        "cpu_time_seconds": user_seconds + kernel_seconds,
    }


class WorkerResourceTelemetry:
    """In-process resource measurements; explicitly not a hard limit."""

    def __init__(self) -> None:
        self._queue_wait_events: list[float] = []
        self._cancellation_latency_events: list[float] = []

    def snapshot(self) -> dict[str, Any]:
        """Return peak RSS and CPU time of the current process."""
        if sys.platform.startswith("linux"):
            return _linux_self_snapshot()
        if sys.platform == "win32":
            return _windows_self_snapshot()
        raise RuntimeError(
            f"worker resource telemetry is unsupported on platform {sys.platform!r}"
        )

    def record_queue_wait(self, seconds: float) -> None:
        self._queue_wait_events.append(_validated_seconds(seconds, "queue wait"))

    def record_cancellation_latency(self, seconds: float) -> None:
        self._cancellation_latency_events.append(
            _validated_seconds(seconds, "cancellation latency")
        )

    def summary(self) -> dict[str, Any]:
        """Summarize measurements; hard_limit stays False by contract."""
        current = self.snapshot()
        return {
            "peak_rss_bytes": current["peak_rss_bytes"],
            "cpu_time_seconds": current["cpu_time_seconds"],
            "queue_wait_event_count": len(self._queue_wait_events),
            "max_queue_wait_seconds": max(self._queue_wait_events, default=0.0),
            "cancellation_latency_event_count": len(
                self._cancellation_latency_events
            ),
            "max_cancellation_latency_seconds": max(
                self._cancellation_latency_events, default=0.0
            ),
            "hard_limit": False,
        }
