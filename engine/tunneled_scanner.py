"""Deprecated tunnel scanner entry points.

The previous implementation sent an unverified custom destination header to a
proxy and treated a successful write as proof that the remote target port was
open. It also allowed the proxy and final destination to be selected without a
scope check. There is no in-repository proxy response protocol to verify the
final connection, so tunneled scanning is disabled until one is specified and
tested end-to-end.
"""

from __future__ import annotations

from core.scope import ScopeEnforcer, ScopeError


_DISABLED = (
    "tunneled scanning is disabled: the proxy response protocol does not "
    "verify the final target connection"
)


async def tunneled_tcp_probe(
    target_host: str,
    target_port: int,
    proxy_host: str = "127.0.0.1",
    proxy_port: int = 1080,
    timeout: float = 3.0,
    *,
    scope: ScopeEnforcer | None = None,
) -> dict[str, object]:
    """Reject tunnel requests; no proxy connection is made by this helper."""
    if scope is None:
        raise ScopeError("tunneled_tcp_probe requires an explicit ScopeEnforcer")
    scope.check(proxy_host)
    scope.check(target_host)
    scope.check_ports([proxy_port, target_port])
    raise ScopeError(_DISABLED)


async def tunneled_subnet_scan(
    cidr: str,
    ports: list[int],
    proxy_host: str = "127.0.0.1",
    proxy_port: int = 1080,
    concurrency: int = 50,
    *,
    scope: ScopeEnforcer | None = None,
    max_hosts: int = 256,
    max_tasks: int = 4096,
) -> list[dict[str, object]]:
    """Reject tunnel sweeps until a verifiable proxy protocol is implemented."""
    if scope is None:
        raise ScopeError("tunneled_subnet_scan requires an explicit ScopeEnforcer")
    scope.check_network(cidr)
    scope.check(proxy_host)
    scope.check_ports([proxy_port, *ports])
    if (
        not isinstance(concurrency, int)
        or isinstance(concurrency, bool)
        or not 1 <= concurrency <= 64
    ):
        raise ValueError("concurrency must be an integer between 1 and 64")
    if (
        not isinstance(max_hosts, int)
        or isinstance(max_hosts, bool)
        or not isinstance(max_tasks, int)
        or isinstance(max_tasks, bool)
        or max_hosts < 1
        or max_tasks < 1
    ):
        raise ValueError("max_hosts and max_tasks must be positive integers")
    raise ScopeError(_DISABLED)
