"""
HELIOS-NET :: modules/discovery/goscan_bridge.py
Go-Powered High-Performance Port Scanner Bridge with Asynchronous NDJSON Streaming.

Delegates heavy port discovery to the compiled Go binary (goscan.exe) using
non-blocking asynchronous stream readers to prevent OS pipe buffer saturation.

Failure policy
--------------
An empty result set is a real answer ("nothing was open"), so it must never be
returned for a different reason. The previous version of this bridge returned
`[]` for a missing binary, a crashed process, a timeout, and a genuine
all-closed sweep alike. That ambiguity is exactly what allowed a Go core that
deadlocked on every call to pass unnoticed for the life of the project.

So a failure is now recorded in `LAST_ERROR` and, when `strict=True`, raised.
Callers that legitimately want best-effort behaviour pass `strict=False`.
"""

from __future__ import annotations

import asyncio
import atexit
import ipaddress
import json
import os
import subprocess  # nosec B404 - the native core is a project-built binary at a fixed path
import threading
from pathlib import Path
from typing import Any

from core.envelope import parse_envelope
from core.input_guard import sanitize_banner
from core.scope import ScopeEnforcer, ScopeError

ROOT = Path(__file__).resolve().parents[2]
_EXE = ".exe" if os.name == "nt" else ""
_CHECKOUT_BIN = ROOT / "transport" / "goscan" / f"goscan{_EXE}"
_BUNDLED_BIN = ROOT / "core" / "native" / f"goscan{_EXE}"
# A checkout binary wins while it exists; a wheel has no transport tree, so the
# bundled copy is the only one left. Tests replace this name directly.
GOSCAN_BIN = _CHECKOUT_BIN if _CHECKOUT_BIN.exists() else _BUNDLED_BIN

_IO_ENCODING = "utf-8"

# Optional hook so the broker can feed native error envelopes into MutationEngine.
mutation_engine = None

#: Reason the most recent scan could not be performed, or None on success.
#: An empty list from `run_go_scan` is trustworthy only when this is None.
LAST_ERROR: str | None = None

#: Per-sweep account from the Go core, including closed ports: attempted, open,
#: refused, timeout, unreachable, errors, plus the target and port spec. An
#: empty result list says nothing about *why* a port was closed; this does.
LAST_SUMMARY: dict[str, Any] | None = None

_SUMMARY_KEYS = ("attempted", "open", "refused", "timeout", "unreachable", "errors")
_COMMON_PORTS = (21, 22, 23, 25, 53, 80, 110, 443, 445, 3306, 3389, 5432, 8080)
_MAX_BRIDGE_PORTS = 4096


def _parse_port_spec(port_arg: str) -> tuple[list[int], str]:
    """Parse a Go port specification strictly before it reaches the worker."""
    spec = (port_arg or "common").strip().lower()
    if spec in {"", "common", "default"}:
        ports = list(_COMMON_PORTS)
    elif spec in {"all", "full", "1-65535"}:
        raise ScopeError(
            f"Go bridge scans are limited to {_MAX_BRIDGE_PORTS} ports per request"
        )
    else:
        ports = []
        for token in spec.split(","):
            token = token.strip()
            if not token:
                raise ScopeError("port specification contains an empty token")
            if "-" in token:
                parts = token.split("-", 1)
                if len(parts) != 2 or not all(part.isdecimal() for part in parts):
                    raise ScopeError(f"invalid port range {token!r}")
                start, end = (int(part) for part in parts)
                if not 1 <= start <= end <= 65535:
                    raise ScopeError(f"invalid port range {token!r}")
                ports.extend(range(start, end + 1))
            else:
                if not token.isdecimal():
                    raise ScopeError(f"invalid TCP port {token!r}")
                port = int(token)
                if not 1 <= port <= 65535:
                    raise ScopeError(f"TCP port {port} is outside 1..65535")
                ports.append(port)

    unique = list(dict.fromkeys(ports))
    if not unique:
        raise ScopeError("port specification contains no valid ports")
    if len(unique) > _MAX_BRIDGE_PORTS:
        raise ScopeError(
            f"Go bridge scans are limited to {_MAX_BRIDGE_PORTS} ports per request"
        )
    return unique, ",".join(str(port) for port in unique)


def _authorize_scan_request(
    target: str,
    port_arg: str,
    scope: ScopeEnforcer | None,
) -> tuple[list[str], list[int], str]:
    """Resolve and authorize every destination before starting the Go worker."""
    if scope is None:
        raise ScopeError("Go scan bridge requires an explicit ScopeEnforcer")
    ports, normalized_spec = _parse_port_spec(port_arg)
    scope.check_ports(ports)
    authorized_ips = scope.resolve_authorized_ips(target)
    if not authorized_ips:
        raise ScopeError(f"target {target!r} has no authorized IP addresses")
    return authorized_ips, ports, normalized_spec


def _validate_worker_request(
    target: str,
    port_arg: str,
    scope: ScopeEnforcer | None,
) -> None:
    """Defence in depth for the private bridge-to-worker boundary."""
    if scope is None:
        raise ScopeError("Go worker requests require an explicit ScopeEnforcer")
    if "%" in target:
        raise ScopeError("Go worker does not accept scoped IPv6 zone identifiers")
    try:
        ipaddress.ip_address(target)
    except ValueError as exc:
        raise ScopeError("Go worker accepts only pre-resolved IP literals") from exc
    ports, _ = _parse_port_spec(port_arg)
    scope.check(target)
    scope.check_ports(ports)
    if not scope.networks:
        raise ScopeError("Go worker requires at least one authorized CIDR")


def _validated_summary(raw: Any) -> dict[str, int] | None:
    """Returns a fully-populated count dict, or None for a malformed summary.

    Partial acceptance would be worse than none: a missing "timeout" key would
    read as zero timeouts, which is a claim the core never made.
    """
    if not isinstance(raw, dict):
        return None
    counts: dict[str, int] = {}
    for key in _SUMMARY_KEYS:
        value = raw.get(key)
        if isinstance(value, bool) or not isinstance(value, int) or value < 0:
            return None
        counts[key] = value
    return counts


def attach_mutation_engine(engine: Any) -> None:
    """Allows the orchestrator to bind a MutationEngine for tactical adaptation."""
    global mutation_engine
    mutation_engine = engine


def core_available() -> bool:
    """True when the Go binary exists on disk."""
    return GOSCAN_BIN.exists()


def core_version() -> str:
    """Returns the binary's version string, or "unavailable"."""
    if not core_available():
        return "unavailable"
    try:
        proc = subprocess.run(  # nosec B603 - fixed argv against a project-built binary, shell=False
            [str(GOSCAN_BIN), "version"],
            capture_output=True,
            text=True,
            encoding=_IO_ENCODING,
            errors="replace",
            timeout=20.0,
        )
    except (OSError, subprocess.SubprocessError):
        return "unavailable"
    if proc.returncode != 0:
        return "unknown"
    return proc.stdout.strip() or "unknown"


def selftest() -> dict[str, Any] | None:
    """Runs the binary's offline self test.

    Returns the parsed report, or None when the core ran but produced nothing
    usable. This is the only way to prove the Go core actually runs without
    touching the network.

    An `OSError` is deliberately NOT swallowed. WinError 4551 means the host
    application-control policy refused to execute the image, which is an
    environment condition, not a broken core. Swallowing it here returned None,
    and `core.cores.check_go` then reported FAILED, so a policy refusal failed
    the build as if the code were at fault. Letting the error propagate is what
    lets the caller separate BLOCKED from FAILED.
    """
    if not core_available():
        return None
    try:
        proc = subprocess.run(  # nosec B603 - fixed argv against a project-built binary, shell=False
            [str(GOSCAN_BIN), "selftest"],
            capture_output=True,
            text=True,
            encoding=_IO_ENCODING,
            errors="replace",
            timeout=120.0,
        )
    except subprocess.SubprocessError:
        return None
    if not proc.stdout.strip():
        return None
    try:
        report = json.loads(proc.stdout.strip().splitlines()[-1])
    except (ValueError, IndexError):
        return None
    return report if isinstance(report, dict) else None


class GoscanError(RuntimeError):
    """Raised in strict mode when the native core could not be used."""


class _ServeWorker:
    """A long-lived `goscan serve` process.

    Starting the native core per sweep costs process creation and loses the
    worker pool between calls. This keeps one process and speaks the documented
    NDJSON protocol, with a per-request deadline so a wedged worker is killed and
    replaced instead of hanging the campaign.
    """

    def __init__(self) -> None:
        self._proc: subprocess.Popen[str] | None = None
        self._bin = ""
        self._lock = threading.Lock()
        self._seq = 0
        self.last_summary: dict[str, Any] | None = None

    def _drain_errors(self, proc: subprocess.Popen[str]) -> None:
        if proc.stderr is None:
            return
        for line in proc.stderr:
            envelope = parse_envelope(line.strip())
            if envelope and mutation_engine:
                mutation_engine.adapt_to_envelope(envelope)

    def _start(self) -> None:
        proc = subprocess.Popen(  # nosec B603 - fixed argv against a project-built binary, shell=False
            [str(GOSCAN_BIN), "serve"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding=_IO_ENCODING,
            errors="replace",
            bufsize=1,
        )
        self._proc = proc
        self._bin = str(GOSCAN_BIN)
        self._seq = 0
        threading.Thread(target=self._drain_errors, args=(proc,), daemon=True).start()

    def _stop(self) -> None:
        proc = self._proc
        self._proc = None
        if proc is None:
            return
        try:
            proc.terminate()
            proc.wait(timeout=2.0)
        except (OSError, subprocess.SubprocessError):
            try:
                proc.kill()
            except OSError:
                pass

    def close(self) -> None:
        """Stops the worker; safe to call when it was never started."""
        with self._lock:
            self._stop()

    def scan(
        self,
        target: str,
        port_arg: str,
        timeout: float,
        *,
        dial_timeout_ms: int = 0,
        retries: int = 0,
        rate_per_sec: int = 0,
        scope: ScopeEnforcer | None = None,
    ) -> list[dict[str, Any]]:
        _validate_worker_request(target, port_arg, scope)
        with self._lock:
            self.last_summary = None
            if (
                self._proc is None
                or self._proc.poll() is not None
                or self._bin != str(GOSCAN_BIN)
            ):
                self._stop()
                self._start()
            proc = self._proc
            if proc is None or proc.stdin is None or proc.stdout is None:
                raise GoscanError("Go serve worker did not start")
            stdout = proc.stdout

            self._seq += 1
            payload: dict[str, Any] = {
                "id": self._seq,
                "target": target,
                "ports": port_arg,
                "scope_cidrs": [str(network) for network in scope.networks],
                "scope_ports": list(scope.ports),
            }
            if dial_timeout_ms > 0:
                payload["timeout_ms"] = dial_timeout_ms
            if retries > 0:
                payload["retries"] = retries
            if rate_per_sec > 0:
                payload["rate_per_sec"] = rate_per_sec
            request = json.dumps(payload)
            try:
                proc.stdin.write(request + "\n")
                proc.stdin.flush()
            except (OSError, ValueError) as exc:
                self._stop()
                raise GoscanError(
                    f"Go serve worker refused the request: {exc}"
                ) from exc

            box: list[str] = []
            reader = threading.Thread(
                target=lambda: box.append(stdout.readline()), daemon=True
            )
            reader.start()
            reader.join(timeout)
            if reader.is_alive():
                self._stop()
                raise GoscanError(f"Go serve worker timed out after {timeout:.0f}s")
            line = box[0] if box else ""
            if not line:
                self._stop()
                raise GoscanError("Go serve worker exited without a response")
            try:
                reply = json.loads(line)
            except json.JSONDecodeError as exc:
                self._stop()
                raise GoscanError(f"Go serve worker sent invalid JSON: {exc}") from exc
            if not isinstance(reply, dict):
                self._stop()
                raise GoscanError("Go serve worker sent a non-object response")
            if reply.get("id") != self._seq:
                self._stop()
                raise GoscanError("Go serve worker answered a different request")
            if reply.get("error"):
                raise GoscanError(f"Go serve worker failed: {reply['error']}")

            raw_results = reply.get("results")
            if not isinstance(raw_results, list):
                self._stop()
                raise GoscanError("Go serve worker sent a non-list results field")
            summary = _validated_summary(reply.get("summary"))
            if summary is None:
                self._stop()
                raise GoscanError("Go serve worker sent a missing or invalid summary")
            self.last_summary = summary

            results: list[dict[str, Any]] = []
            for data in raw_results:
                if not isinstance(data, dict) or not data.get("open"):
                    continue
                port = data.get("port")
                if not isinstance(port, int) or not 1 <= port <= 65535:
                    # A record without a valid port cannot be acted on; keeping
                    # it would invent a destination the core never reported.
                    continue
                banner = data.get("banner", "")
                if not isinstance(banner, str):
                    banner = ""
                results.append(
                    {
                        "module": "discovery",
                        "host": target,
                        "port": port,
                        "service": data.get("service") or "",
                        "banner": sanitize_banner(banner),
                        "latency_ms": data.get("latency_ms"),
                        "time": data.get("time", ""),
                        "open": True,
                        "source": "native(Go-Goroutines-NDJSON)",
                    }
                )
            return results


_WORKER = _ServeWorker()
atexit.register(_WORKER.close)


def shutdown_worker() -> None:
    """Stops the persistent scanner process, if one is running."""
    _WORKER.close()


def _scan_with_options(
    target: str,
    port_arg: str,
    timeout: float,
    *,
    scope: ScopeEnforcer,
    dial_timeout_ms: int,
    retries: int,
    rate_per_sec: int,
) -> list[dict[str, Any]]:
    """Pass the pinned target and explicit scope envelope to the Go worker."""
    return _WORKER.scan(
        target,
        port_arg,
        timeout,
        scope=scope,
        dial_timeout_ms=dial_timeout_ms,
        retries=retries,
        rate_per_sec=rate_per_sec,
    )


def _record_summary(target: str, port_arg: str) -> None:
    global LAST_SUMMARY
    raw = getattr(_WORKER, "last_summary", None)
    LAST_SUMMARY = None if raw is None else {**raw, "target": target, "ports": port_arg}


def run_go_scan_persistent(
    target: str,
    port_arg: str = "common",
    strict: bool = False,
    timeout: float = 300.0,
    *,
    scope: ScopeEnforcer | None = None,
    dial_timeout_ms: int = 0,
    retries: int = 0,
    rate_per_sec: int = 0,
) -> list[dict[str, Any]]:
    """Scan only scope-authorized IP literals through the persistent Go worker."""
    global LAST_ERROR, LAST_SUMMARY
    LAST_ERROR = None
    LAST_SUMMARY = None
    if scope is None:
        raise ScopeError("Go scan bridge requires an explicit ScopeEnforcer")
    if not GOSCAN_BIN.exists():
        LAST_ERROR = f"Go core binary not found at {GOSCAN_BIN}"
        if strict:
            raise GoscanError(LAST_ERROR)
        return []

    authorized_ips, _ports, normalized_spec = _authorize_scan_request(
        target, port_arg, scope
    )
    results: list[dict[str, Any]] = []
    summaries: list[dict[str, int]] = []
    try:
        for address in authorized_ips:
            rows = _scan_with_options(
                address,
                normalized_spec,
                timeout,
                dial_timeout_ms=dial_timeout_ms,
                retries=retries,
                rate_per_sec=rate_per_sec,
                scope=scope,
            )
            summary = _validated_summary(getattr(_WORKER, "last_summary", None))
            if summary is None:
                raise GoscanError("Go worker returned a missing or invalid summary")
            summaries.append(summary)
            for row in rows:
                row["host"] = target
                row["ip"] = address
                results.append(row)

        LAST_SUMMARY = {
            key: sum(summary[key] for summary in summaries)
            for key in _SUMMARY_KEYS
        }
        LAST_SUMMARY.update({"target": target, "ips": authorized_ips, "ports": port_arg})
        return results
    except GoscanError as exc:
        LAST_ERROR = str(exc)
        if strict:
            raise
        return []
    except (OSError, subprocess.SubprocessError) as exc:
        LAST_ERROR = f"Go serve worker could not be executed: {exc}"
        if strict:
            raise GoscanError(LAST_ERROR) from exc
        return []


async def _run_go_scan_async_ip(
    target: str,
    port_arg: str = "common",
    strict: bool = False,
    *,
    scope: ScopeEnforcer,
) -> list[dict[str, Any]]:
    """One-shot invocation of the same internal NDJSON worker protocol."""
    global LAST_ERROR, LAST_SUMMARY
    LAST_ERROR = None
    LAST_SUMMARY = None
    _validate_worker_request(target, port_arg, scope)
    if not GOSCAN_BIN.exists():
        LAST_ERROR = f"Go core binary not found at {GOSCAN_BIN}"
        if strict:
            raise GoscanError(LAST_ERROR)
        return []

    proc: asyncio.subprocess.Process | None = None
    try:
        proc = await asyncio.create_subprocess_exec(
            str(GOSCAN_BIN),
            "serve",
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        if proc.stdin is None or proc.stdout is None:
            raise GoscanError("Go serve worker did not expose its NDJSON pipes")

        payload = {
            "id": 1,
            "target": target,
            "ports": port_arg,
            "scope_cidrs": [str(network) for network in scope.networks],
            "scope_ports": list(scope.ports),
        }
        proc.stdin.write((json.dumps(payload) + "\n").encode(_IO_ENCODING))
        await proc.stdin.drain()
        proc.stdin.close()

        line = await asyncio.wait_for(proc.stdout.readline(), timeout=300.0)
        returncode = await asyncio.wait_for(proc.wait(), timeout=5.0)
        stderr_text = ""
        if proc.stderr is not None:
            stderr_text = (await proc.stderr.read()).decode(
                _IO_ENCODING, errors="replace"
            ).strip()

        if not line:
            raise GoscanError(
                f"Go serve worker exited without a response (code {returncode})"
            )
        try:
            reply = json.loads(line.decode(_IO_ENCODING, errors="replace"))
        except json.JSONDecodeError as exc:
            raise GoscanError(f"Go serve worker sent invalid JSON: {exc}") from exc
        if not isinstance(reply, dict):
            raise GoscanError("Go serve worker sent a non-object response")
        if reply.get("id") != 1:
            raise GoscanError("Go serve worker answered a different request")
        if reply.get("error"):
            raise GoscanError(f"Go serve worker failed: {reply['error']}")
        if returncode != 0:
            raise GoscanError(
                f"Go serve worker exited {returncode}: {stderr_text}"
            )
        raw_results = reply.get("results")
        if not isinstance(raw_results, list):
            raise GoscanError("Go serve worker sent a non-list results field")
        summary = _validated_summary(reply.get("summary"))
        if summary is None:
            raise GoscanError("Go serve worker sent a missing or invalid summary")
        LAST_SUMMARY = {**summary, "target": target, "ports": port_arg}

        results: list[dict[str, Any]] = []
        for data in raw_results:
            if not isinstance(data, dict) or not data.get("open"):
                continue
            port = data.get("port")
            if not isinstance(port, int) or isinstance(port, bool) or not 1 <= port <= 65535:
                continue
            banner = data.get("banner", "")
            if not isinstance(banner, str):
                banner = ""
            results.append(
                {
                    "module": "discovery",
                    "host": target,
                    "ip": target,
                    "port": port,
                    "service": data.get("service") or "",
                    "banner": sanitize_banner(banner),
                    "latency_ms": data.get("latency_ms"),
                    "time": data.get("time", ""),
                    "open": True,
                    "source": "native(Go-Goroutines-NDJSON)",
                }
            )
        return results
    except GoscanError as exc:
        LAST_ERROR = str(exc)
        if strict:
            raise
        return []
    except (OSError, asyncio.TimeoutError, asyncio.CancelledError) as exc:
        LAST_ERROR = f"Go core could not be executed: {exc}"
        if strict:
            raise GoscanError(LAST_ERROR) from exc
        return []
    except Exception as exc:  # noqa: BLE001 - surfaced through LAST_ERROR
        LAST_ERROR = f"Go core failed: {type(exc).__name__}: {exc}"
        if strict:
            raise GoscanError(LAST_ERROR) from exc
        return []
    finally:
        if proc is not None and proc.returncode is None:
            proc.kill()
            await proc.wait()


async def run_go_scan_async(
    target: str,
    port_arg: str = "common",
    strict: bool = False,
    *,
    scope: ScopeEnforcer | None = None,
) -> list[dict[str, Any]]:
    """Run Go scans only against IPs authorized and pinned by the supplied scope."""
    global LAST_ERROR, LAST_SUMMARY
    LAST_ERROR = None
    LAST_SUMMARY = None
    if scope is None:
        raise ScopeError("Go scan bridge requires an explicit ScopeEnforcer")
    if not GOSCAN_BIN.exists():
        LAST_ERROR = f"Go core binary not found at {GOSCAN_BIN}"
        if strict:
            raise GoscanError(LAST_ERROR)
        return []

    authorized_ips, _ports, normalized_spec = _authorize_scan_request(
        target, port_arg, scope
    )
    results: list[dict[str, Any]] = []
    errors: list[str] = []
    summaries: list[dict[str, int]] = []
    for address in authorized_ips:
        rows = await _run_go_scan_async_ip(
            address, normalized_spec, strict=strict, scope=scope
        )
        if LAST_ERROR:
            errors.append(LAST_ERROR)
        summary = _validated_summary(LAST_SUMMARY)
        if summary is not None:
            summaries.append(summary)
        for row in rows:
            row["host"] = target
            row["ip"] = address
            results.append(row)

    LAST_ERROR = "; ".join(errors) if errors else None
    if summaries:
        LAST_SUMMARY = {
            key: sum(summary[key] for summary in summaries)
            for key in _SUMMARY_KEYS
        }
        LAST_SUMMARY.update({"target": target, "ips": authorized_ips, "ports": port_arg})
    return results



def run_go_scan(
    target: str,
    port_arg: str = "common",
    strict: bool = False,
    timeout: float = 300.0,
    *,
    scope: ScopeEnforcer | None = None,
    dial_timeout_ms: int = 0,
    retries: int = 0,
    rate_per_sec: int = 0,
) -> list[dict[str, Any]]:
    """Synchronous scoped wrapper for the internal Go worker."""
    global LAST_ERROR, LAST_SUMMARY
    if scope is None:
        raise ScopeError("Go scan bridge requires an explicit ScopeEnforcer")

    try:
        return run_go_scan_persistent(
            target,
            port_arg,
            strict=True,
            timeout=timeout,
            scope=scope,
            dial_timeout_ms=dial_timeout_ms,
            retries=retries,
            rate_per_sec=rate_per_sec,
        )
    except ScopeError:
        raise
    except GoscanError as persistent_error:
        LAST_ERROR = None
        LAST_SUMMARY = None
        try:
            rows = asyncio.run(
                run_go_scan_async(
                    target,
                    port_arg,
                    strict=strict,
                    scope=scope,
                )
            )
            if LAST_ERROR:
                LAST_ERROR = (
                    f"{LAST_ERROR}; persistent worker: {persistent_error}"
                )
            return rows
        except ScopeError:
            raise
        except GoscanError:
            raise
        except Exception as exc:  # noqa: BLE001 - surfaced through LAST_ERROR
            LAST_ERROR = (
                f"Go core failed: {type(exc).__name__}: {exc}; "
                f"persistent worker: {persistent_error}"
            )
            if strict:
                raise GoscanError(LAST_ERROR) from exc
            LAST_SUMMARY = None
            return []
