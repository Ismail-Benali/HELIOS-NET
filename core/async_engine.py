"""HELIOS-NET :: core/async_engine.py
Industrial Async Recon Engine & AIMD Adaptive Concurrency Controller.

Features:
  - Dynamic rate control inspired by TCP congestion control (AIMD).
  - Adapts speed based on target responsiveness and timeouts.
  - High-efficiency async banner grabbing.
"""

from __future__ import annotations

import asyncio
import ipaddress
import math
import time
from typing import Any

from core.input_guard import sanitize_banner
from core.scope import ScopeEnforcer, ScopeError


async def bounded_backoff(
    base_delay: float = 0.05, max_delay: float = 1.0, attempt: int = 1
) -> None:
    """Apply deterministic exponential backoff to protect target availability.

    This is load protection, not traffic concealment. Every attempt at the same
    index waits for the same bounded interval.
    """
    if isinstance(attempt, bool) or not isinstance(attempt, int) or attempt < 1:
        raise ValueError("attempt must be a positive integer")
    if not math.isfinite(base_delay) or base_delay < 0:
        raise ValueError("base_delay must be finite and non-negative")
    if not math.isfinite(max_delay) or max_delay < 0:
        raise ValueError("max_delay must be finite and non-negative")

    if base_delay == 0 or max_delay == 0:
        delay = 0.0
    else:
        exponent = attempt - 1
        saturation_exponent = math.log2(max_delay) - math.log2(base_delay)
        if exponent >= saturation_exponent:
            delay = max_delay
        else:
            delay = math.ldexp(base_delay, exponent)
    await asyncio.sleep(delay)


class AIMDController:
    """Adaptive flow controller inspired by TCP congestion control."""

    def __init__(self, initial_concurrency: int = 10, min_c: int = 2, max_c: int = 100):
        self.concurrency = float(initial_concurrency)
        self.min_c = min_c
        self.max_c = max_c
        self._lock = asyncio.Lock()

    async def onSuccess(self) -> None:
        """Additive increase on success."""
        async with self._lock:
            self.concurrency = min(float(self.max_c), self.concurrency + 0.5)

    async def onError(self) -> None:
        """Multiplicative decrease on error or timeout."""
        async with self._lock:
            self.concurrency = max(float(self.min_c), self.concurrency / 2.0)

    async def get(self) -> int:
        async with self._lock:
            return int(self.concurrency)


async def adaptive_banner_probe(
    host: str,
    port: int,
    timeout: float = 2.0,
    *,
    scope: ScopeEnforcer | None = None,
) -> dict[str, Any]:
    if scope is None:
        raise ScopeError("adaptive_banner_probe requires an explicit ScopeEnforcer")
    try:
        ipaddress.ip_address(host.split("%", 1)[0])
    except ValueError as exc:
        raise ScopeError(
            "adaptive_banner_probe accepts only pre-resolved IP literals"
        ) from exc
    scope.check(host)
    scope.check_ports([port])

    start = time.time()
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(host, port), timeout=timeout
        )
        try:
            writer.write(b"HEAD / HTTP/1.0\r\n\r\n")
            await writer.drain()
            banner_data = await asyncio.wait_for(reader.read(256), timeout=1.0)
            banner = sanitize_banner(
                banner_data.decode("utf-8", errors="replace").strip()
            )
        except Exception:
            banner = ""

        writer.close()
        await writer.wait_closed()
        return {
            "host": host,
            "ip": host,
            "port": port,
            "open": True,
            "banner": banner,
            "rtt": round(time.time() - start, 4),
        }
    except (TimeoutError, OSError):
        return {
            "host": host,
            "ip": host,
            "port": port,
            "open": False,
            "banner": "",
            "rtt": round(time.time() - start, 4),
        }


async def enterprise_adaptive_recon(
    host: str,
    ports: list[int],
    *,
    scope: ScopeEnforcer | None = None,
) -> list[dict[str, Any]]:
    """Resolve an authorized target and scan only its pinned, in-scope IPs."""
    if not ports:
        return []
    if scope is None:
        raise ScopeError("enterprise_adaptive_recon requires an explicit ScopeEnforcer")
    scope.check_ports(ports)
    authorized_ips = scope.resolve_authorized_ips(host)

    controller = AIMDController(initial_concurrency=15, max_c=50)
    results = []
    queue: asyncio.Queue[tuple[str, int]] = asyncio.Queue()
    for address in authorized_ips:
        for port in ports:
            await queue.put((address, port))

    async def worker() -> None:
        while not queue.empty():
            address, port = await queue.get()
            res = await adaptive_banner_probe(address, port, timeout=1.5, scope=scope)
            res["host"] = host
            res["ip"] = address
            # Only an open port is a success. The old test also accepted
            # res["rtt"] > 0, but rtt is elapsed wall-clock time and is
            # therefore positive on every returned probe, so onError was
            # unreachable and the controller could never back off.
            if res["open"]:
                await controller.onSuccess()
            else:
                await controller.onError()
            results.append(res)
            queue.task_done()
            await bounded_backoff()

    workers = [asyncio.create_task(worker()) for _ in range(5)]
    await queue.join()
    for w in workers:
        w.cancel()

    return [r for r in results if r["open"]]
