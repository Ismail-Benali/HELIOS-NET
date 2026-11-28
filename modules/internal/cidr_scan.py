"""HELIOS-NET :: modules/internal/cidr_scan.py
Asynchronous CIDR Subnet Sweeper & Port Discovery Module.
Uses Python stdlib ipaddress and asyncio for high-speed network reconnaissance.
"""

from __future__ import annotations

import asyncio
import ipaddress
import time
from typing import Any

from core.scope import ScopeEnforcer, ScopeError


def _usable_host_count(network: ipaddress.IPv4Network | ipaddress.IPv6Network) -> int:
    """Return the number of addresses yielded by ipaddress.Network.hosts()."""
    count = network.num_addresses
    if network.version == 4 and network.prefixlen < 31:
        return count - 2
    if network.version == 6 and network.prefixlen < 127:
        return count - 1
    return count


async def probe_host_port(
    host: str,
    port: int,
    timeout: float = 1.0,
    *,
    scope: ScopeEnforcer | None = None,
) -> dict[str, Any]:
    """Probe one pre-resolved IP and port after an explicit scope check."""
    if scope is None:
        raise ScopeError("probe_host_port requires an explicit ScopeEnforcer")
    try:
        ipaddress.ip_address(host)
    except ValueError as exc:
        raise ScopeError("probe_host_port accepts only pre-resolved IP literals") from exc
    scope.check(host)
    scope.check_ports([port])

    start = time.time()
    try:
        _, writer = await asyncio.wait_for(
            asyncio.open_connection(host, port), timeout=timeout
        )
        writer.close()
        await writer.wait_closed()
        return {
            "host": host,
            "ip": host,
            "port": port,
            "open": True,
            "latency": round(time.time() - start, 4),
        }
    except (TimeoutError, OSError):
        return {
            "host": host,
            "ip": host,
            "port": port,
            "open": False,
            "latency": round(time.time() - start, 4),
        }


async def scan_cidr(
    cidr_str: str,
    ports: list[int],
    concurrency: int = 100,
    *,
    scope: ScopeEnforcer | None = None,
    max_hosts: int = 4096,
    max_tasks: int = 16384,
) -> list[dict[str, Any]]:
    """Scan a CIDR only when fully authorized and within explicit work budgets."""
    if scope is None:
        raise ScopeError("scan_cidr requires an explicit ScopeEnforcer")
    try:
        network = ipaddress.ip_network(cidr_str, strict=False)
    except ValueError as exc:
        return [{"error": f"Invalid CIDR: {exc}"}]

    scope.check_network(cidr_str)
    scope.check_ports(ports)
    if (
        not isinstance(concurrency, int)
        or isinstance(concurrency, bool)
        or not 1 <= concurrency <= 256
    ):
        raise ValueError("concurrency must be an integer between 1 and 256")
    if (
        not isinstance(max_hosts, int)
        or isinstance(max_hosts, bool)
        or not isinstance(max_tasks, int)
        or isinstance(max_tasks, bool)
        or max_hosts < 1
        or max_tasks < 1
    ):
        raise ValueError("max_hosts and max_tasks must be positive integers")

    host_count = _usable_host_count(network)
    task_count = host_count * len(ports)
    if host_count > max_hosts:
        raise ValueError(
            f"CIDR expands to {host_count} hosts; limit is {max_hosts}"
        )
    if task_count > max_tasks:
        raise ValueError(
            f"CIDR scan requires {task_count} tasks; limit is {max_tasks}"
        )
    if not ports:
        return []

    sem = asyncio.Semaphore(concurrency)
    tasks = []

    async def bounded_probe(host: str, port: int) -> dict[str, Any]:
        async with sem:
            return await probe_host_port(host, port, scope=scope)

    for ip in network.hosts():
        host = str(ip)
        for port in ports:
            tasks.append(bounded_probe(host, port))

    results = await asyncio.gather(*tasks, return_exceptions=True)
    return [
        result
        for result in results
        if isinstance(result, dict) and result.get("open")
    ]
