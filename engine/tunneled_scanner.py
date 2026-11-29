"""HELIOS-NET :: engine/tunneled_scanner.py

Scope-bound TCP tunnel probes.

The tunnel protocol forwards a literal destination IP and port to an explicitly
authorized proxy. Both the proxy endpoint and the final destination must be
inside the caller's ScopeEnforcer. No DNS resolution is delegated to the proxy.
"""

from __future__ import annotations

import asyncio
import ipaddress
import time
from typing import Any

from core.scope import ScopeEnforcer, ScopeError

MAX_TUNNEL_HOSTS = 4096
MAX_TUNNEL_CONCURRENCY = 256
MAX_TUNNEL_TASKS = 65536


def _authorized_proxy(proxy_host: str, proxy_port: int, scope: ScopeEnforcer) -> str:
    scope.check_ports([proxy_port])
    addresses = scope.resolve_authorized_ips(proxy_host)
    if not addresses:
        raise ScopeError("proxy endpoint has no authorized IP addresses")
    return addresses[0]


def _authorized_target(target_host: str, target_port: int, scope: ScopeEnforcer) -> str:
    scope.check_ports([target_port])
    try:
        if "%" in target_host:
            raise ValueError("scoped IPv6 literals are not supported")
        address = ipaddress.ip_address(target_host)
    except ValueError as exc:
        raise ScopeError(
            "tunnel target must be a pre-resolved IP literal; resolve it "
            "through ScopeEnforcer before calling tunneled_tcp_probe"
        ) from exc
    scope.check(str(address))
    return str(address)


async def tunneled_tcp_probe(
    target_host: str,
    target_port: int,
    proxy_host: str,
    proxy_port: int,
    timeout: float = 3.0,
    *,
    scope: ScopeEnforcer | None = None,
) -> dict[str, Any]:
    """Probe one authorized IP through one authorized proxy endpoint.

    Missing scope is deny-by-default. The connection is made only to the
    scope-resolved proxy IP, and the proxy receives only a literal target IP.
    """
    if scope is None:
        raise ScopeError("tunneled_tcp_probe requires an explicit ScopeEnforcer")

    target_ip = _authorized_target(target_host, target_port, scope)
    proxy_ip = _authorized_proxy(proxy_host, proxy_port, scope)
    start = time.time()
    writer: asyncio.StreamWriter | None = None
    try:
        _reader, connected_writer = await asyncio.wait_for(
            asyncio.open_connection(proxy_ip, proxy_port), timeout=timeout
        )
        writer = connected_writer
        destination = (
            f"[{target_ip}]:{target_port}"
            if ipaddress.ip_address(target_ip).version == 6
            else f"{target_ip}:{target_port}"
        )
        connected_writer.write(f"{destination}\n".encode("ascii"))
        await connected_writer.drain()
        return {
            "target": target_ip,
            "port": target_port,
            "proxy": proxy_ip,
            "tunneled": True,
            "open": True,
            "latency": round(time.time() - start, 4),
        }
    except (TimeoutError, OSError):
        return {
            "target": target_ip,
            "port": target_port,
            "proxy": proxy_ip,
            "tunneled": True,
            "open": False,
            "latency": round(time.time() - start, 4),
        }
    finally:
        if writer is not None:
            writer.close()
            try:
                await writer.wait_closed()
            except OSError:
                pass


async def tunneled_subnet_scan(
    subnet: str,
    ports: list[int],
    proxy_host: str,
    proxy_port: int,
    concurrency: int = 50,
    *,
    scope: ScopeEnforcer | None = None,
) -> list[dict[str, Any]]:
    """Scan a bounded CIDR only after authorizing the entire network.

    The proxy and every target port are checked before tasks are created.
    """
    if scope is None:
        raise ScopeError("tunneled_subnet_scan requires an explicit ScopeEnforcer")
    if (
        isinstance(concurrency, bool)
        or not isinstance(concurrency, int)
        or not 1 <= concurrency <= MAX_TUNNEL_CONCURRENCY
    ):
        raise ValueError(f"concurrency must be between 1 and {MAX_TUNNEL_CONCURRENCY}")
    if not ports:
        return []

    try:
        network = ipaddress.ip_network(subnet, strict=False)
    except ValueError as exc:
        raise ValueError(f"invalid CIDR: {subnet}") from exc

    scope.check_network(str(network))
    scope.check_ports(ports)
    _authorized_proxy(proxy_host, proxy_port, scope)

    # Bound before expansion: a /64 IPv6 network must never be materialized
    # into a Python list merely to discover that it is too large.
    if network.num_addresses > MAX_TUNNEL_HOSTS + 2:
        raise ValueError(
            f"CIDR contains {network.num_addresses} addresses; "
            f"limit is {MAX_TUNNEL_HOSTS} hosts"
        )
    hosts = list(network.hosts())
    if len(hosts) > MAX_TUNNEL_HOSTS:
        raise ValueError(
            f"CIDR expands to {len(hosts)} hosts; limit is {MAX_TUNNEL_HOSTS}"
        )
    if len(hosts) * len(ports) > MAX_TUNNEL_TASKS:
        raise ValueError(
            f"tunnel sweep creates {len(hosts) * len(ports)} tasks; "
            f"limit is {MAX_TUNNEL_TASKS}"
        )

    semaphore = asyncio.Semaphore(concurrency)

    async def bounded_scan(host: str, port: int) -> dict[str, Any]:
        async with semaphore:
            return await tunneled_tcp_probe(
                host,
                port,
                proxy_host,
                proxy_port,
                scope=scope,
            )

    tasks = [bounded_scan(str(host), port) for host in hosts for port in ports]
    results = await asyncio.gather(*tasks)
    return [result for result in results if result["open"]]
