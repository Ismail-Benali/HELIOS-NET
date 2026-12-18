"""Scope-bound adapter from discovery runners to monitoring-ready observations.

This module performs one explicitly requested collection pass. It does not
schedule recurring work, acquire leases, or commit snapshots. The caller owns
the monitoring lifecycle and must reject partial results for removal analysis.
"""

from __future__ import annotations

import asyncio
import ipaddress
import math
from collections.abc import Callable
from datetime import UTC, datetime
from time import monotonic, sleep
from typing import Any

from core.scope import ScopeEnforcer, ScopeError
from engine.dns_resolution import AAAAResult, AResult, DNSOutcome, DNSResolution
from engine.graph.model import AssetType, Evidence, RelationshipType
from engine.monitoring import _scope_document, _scope_fingerprint, _timestamp
from modules.discovery.assets import (
    WEB_PORTS,
    CollectionDeadlineExceeded,
    Probe,
    discover_assets,
    probe_http,
)
from modules.discovery.dns_resolver import EliteDNSResolver
from modules.discovery.graph_ingest import ingest_discovery_summary

_DEFAULT_DNS_RESOLVER = EliteDNSResolver(timeout=1.5)


def _resolve_dual_stack(
    name: str,
    *,
    deadline: float | None = None,
    clock: Callable[[], float] = monotonic,
) -> DNSResolution:
    """Synchronous adapter over the existing cancellable async DNS engine."""
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return asyncio.run(
            _DEFAULT_DNS_RESOLVER.resolve_typed(name, deadline=deadline, clock=clock)
        )
    timestamp = datetime.now(UTC).isoformat()
    return DNSResolution(
        hostname=name.strip().lower().rstrip("."),
        observed_at=timestamp,
        resolver_id="elite-dns:unavailable",
        a=AResult(DNSOutcome.RESOLVER_ERROR, error_code="running_event_loop"),
        aaaa=AAAAResult(DNSOutcome.RESOLVER_ERROR, error_code="running_event_loop"),
    )


def _copy_scope(scope: ScopeEnforcer) -> ScopeEnforcer:
    """Freeze the authorization policy for the duration of this collection."""
    if not isinstance(scope, ScopeEnforcer):
        raise TypeError("scope must be an explicit ScopeEnforcer")
    return ScopeEnforcer(
        allowed_cidrs=[str(network) for network in scope.networks],
        allowed_domains=list(scope.domains),
        ports=list(scope.ports),
        source=scope.source,
    )


def _validate_limits(
    max_hosts: int,
    max_requests: int,
    timeout: float,
    web_ports: list[int] | tuple[int, ...] | None,
    scope: ScopeEnforcer,
) -> list[int] | None:
    if (
        isinstance(max_hosts, bool)
        or not isinstance(max_hosts, int)
        or not 1 <= max_hosts <= 250
    ):
        raise ValueError("max_hosts must be an integer between 1 and 250")
    if (
        isinstance(max_requests, bool)
        or not isinstance(max_requests, int)
        or not 1 <= max_requests <= 2000
    ):
        raise ValueError("max_requests must be an integer between 1 and 2000")
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)):
        raise ValueError("timeout must be a finite number between 0.1 and 10 seconds")
    if not math.isfinite(timeout) or not 0.1 <= timeout <= 10:
        raise ValueError("timeout must be a finite number between 0.1 and 10 seconds")
    ports = (
        [port for port in WEB_PORTS if not scope.ports or port in scope.ports]
        if web_ports is None
        else list(web_ports)
    )
    if not ports:
        raise ValueError("no authorized web ports are available for asset discovery")
    if len(ports) > 64:
        raise ValueError("web_ports must contain at most 64 entries")
    scope.check_ports(ports)
    return ports


def collect_authorized_assets(
    *,
    scope: ScopeEnforcer,
    target: str,
    seeds: list[str] | None = None,
    max_hosts: int = 50,
    max_requests: int = 200,
    web_ports: list[int] | tuple[int, ...] | None = None,
    timeout: float = 3.0,
    deadline_seconds: float = 45.0,
    clock: Callable[[], float] = monotonic,
    resolve: Callable[[str], list[str] | DNSResolution] | None = None,
    probe: Probe | None = None,
    pace: Callable[[], None] | None = None,
    host_request_gate: Callable[[str, float], None] | None = None,
    observed_at: str | None = None,
    reference: str = "monitoring:asset-discovery",
) -> dict[str, Any]:
    """Collect one bounded, authorized asset snapshot candidate.

    All seed names are checked before invoking DNS or a probe. The adapter
    copies the scope policy, disables CT expansion and deep document crawling,
    and never sends unresolved or out-of-CIDR addresses to a probe. Its result
    includes a typed graph even when a resolved host has no open HTTP service.
    A partial result is not suitable for removal analysis or snapshot commit.
    """
    if not callable(clock):
        raise TypeError("clock must be callable")
    if (
        isinstance(deadline_seconds, bool)
        or not isinstance(deadline_seconds, (int, float))
        or not math.isfinite(deadline_seconds)
        or not 0.1 <= deadline_seconds <= 3600
    ):
        raise ValueError("deadline_seconds must be between 0.1 and 3600 seconds")
    collection_deadline = clock() + float(deadline_seconds)

    active_scope = _copy_scope(scope)
    if not isinstance(target, str) or not target.strip():
        raise ValueError("target must be a non-empty scoped name")
    active_scope.check(target)

    if seeds is not None and not isinstance(seeds, list):
        raise TypeError("seeds must be a list of host names")
    if seeds is not None and len(seeds) > max_hosts:
        raise ValueError("seeds cannot exceed the max_hosts limit")
    requested_seeds = [target] if seeds is None else list(seeds)
    if not requested_seeds:
        requested_seeds = [target]
    normalized_seeds: list[str] = []
    for seed in [target, *requested_seeds]:
        if not isinstance(seed, str) or not seed.strip():
            raise ValueError("every seed must be a non-empty string")
        normalized = seed.strip().lower().rstrip(".")
        active_scope.check(normalized)
        if normalized not in normalized_seeds:
            normalized_seeds.append(normalized)
    if len(normalized_seeds) > max_hosts:
        raise ValueError("target plus unique seeds cannot exceed max_hosts")

    selected_ports = _validate_limits(
        max_hosts, max_requests, timeout, web_ports, active_scope
    )
    timestamp = observed_at or datetime.now(UTC).isoformat()
    _timestamp(timestamp, "observed_at")
    if not isinstance(reference, str) or len(reference) > 256:
        raise ValueError("reference must be a string of at most 256 characters")
    policy_before = _scope_fingerprint(_scope_document(active_scope))

    if host_request_gate is not None and not callable(host_request_gate):
        raise TypeError("host_request_gate must be callable")

    def gate_host(host: str) -> None:
        if host_request_gate is not None:
            host_request_gate(host, collection_deadline)

    if pace is None:
        last_request = [0.0]

        def default_pace() -> None:
            now = clock()
            delay = 0.1 - (now - last_request[0])
            if delay > 0:
                sleep(delay)
            last_request[0] = clock()

        pace = default_pace

    resolver: Callable[[str], list[str] | DNSResolution]
    if resolve is None:

        def resolver(name: str) -> DNSResolution:
            return _resolve_dual_stack(name, deadline=collection_deadline, clock=clock)
    else:
        resolver = resolve
    dns_queries = 0
    address_budget_exhausted = False
    invalid_dns_answers = False
    incomplete_dns = False
    dns_observations: dict[str, dict[str, Any]] = {}
    max_addresses_per_host = 64

    def paced_resolver(name: str) -> list[str]:
        nonlocal address_budget_exhausted, dns_queries
        nonlocal invalid_dns_answers, incomplete_dns
        if clock() >= collection_deadline:
            raise CollectionDeadlineExceeded("collection deadline exceeded")
        pace()
        gate_host(name)
        if clock() >= collection_deadline:
            raise CollectionDeadlineExceeded("collection deadline exceeded")
        dns_queries += 1
        raw_result = resolver(name)
        if isinstance(raw_result, DNSResolution):
            if raw_result.hostname.strip().lower().rstrip(".") != name:
                raise ValueError("typed DNS result hostname does not match query")
            dns_observations[name] = {
                "resolver_id": raw_result.resolver_id,
                "observed_at": raw_result.observed_at,
                "retry_count": raw_result.retry_count,
                "a": {
                    "outcome": raw_result.a.outcome.value,
                    "addresses": list(raw_result.a.addresses),
                    "ttl_seconds": raw_result.a.ttl_seconds,
                    "error_code": raw_result.a.error_code,
                    "elapsed_seconds": raw_result.a.elapsed_seconds,
                    "stale_addresses": list(raw_result.a.stale_addresses),
                    "stale_observed_at": raw_result.a.stale_observed_at,
                    "stale_ttl_seconds": raw_result.a.stale_ttl_seconds,
                },
                "aaaa": {
                    "outcome": raw_result.aaaa.outcome.value,
                    "addresses": list(raw_result.aaaa.addresses),
                    "ttl_seconds": raw_result.aaaa.ttl_seconds,
                    "error_code": raw_result.aaaa.error_code,
                    "elapsed_seconds": raw_result.aaaa.elapsed_seconds,
                    "stale_addresses": list(raw_result.aaaa.stale_addresses),
                    "stale_observed_at": raw_result.aaaa.stale_observed_at,
                    "stale_ttl_seconds": raw_result.aaaa.stale_ttl_seconds,
                },
                "complete": raw_result.is_complete,
            }
            if not raw_result.is_complete:
                incomplete_dns = True
            raw_addresses = list(raw_result.addresses)
        elif isinstance(raw_result, list):
            # Backwards compatibility for existing resolver callbacks.
            raw_addresses = raw_result
        else:
            raise TypeError("resolver must return list[str] or a typed DNSResolution")
        addresses: list[str] = []
        seen_addresses: set[str] = set()
        for raw_address in raw_addresses:
            if not isinstance(raw_address, str):
                invalid_dns_answers = True
                continue
            try:
                address = ipaddress.ip_address(raw_address.split("%", 1)[0])
            except ValueError:
                invalid_dns_answers = True
                continue
            normalized = str(address)
            if normalized not in seen_addresses:
                seen_addresses.add(normalized)
                addresses.append(normalized)
        if len(addresses) > max_addresses_per_host:
            address_budget_exhausted = True
            addresses = addresses[:max_addresses_per_host]
        return addresses

    def terminal_empty_resolution(name: str) -> str | None:
        observation = dns_observations.get(name)
        if not observation or observation.get("complete") is not True:
            return None
        outcomes = [
            observation.get("a", {}).get("outcome"),
            observation.get("aaaa", {}).get("outcome"),
        ]
        if all(outcome in {"nxdomain", "nodata"} for outcome in outcomes):
            return "nxdomain" if "nxdomain" in outcomes else "nodata"
        return None

    # CT and deep crawling are deliberately disabled: their external lookups
    # are not covered by discover_assets()'s HTTP request counter.
    selected_probe = probe or probe_http

    def host_gated_probe(
        host: str, ip: str, port: int, **kwargs: Any
    ) -> dict[str, Any]:
        gate_host(host)
        if ip != host:
            gate_host(ip)
        return selected_probe(host, ip, port, **kwargs)

    summary = discover_assets(
        active_scope,
        normalized_seeds,
        ct=False,
        depth=0,
        max_hosts=max_hosts,
        max_requests=max_requests,
        web_ports=selected_ports,
        timeout=float(timeout),
        resolve=paced_resolver,
        probe=host_gated_probe,
        pace=pace,
        deep=False,
        deadline=collection_deadline,
        clock=clock,
        terminal_empty_resolution=terminal_empty_resolution,
    )

    policy_after = _scope_fingerprint(_scope_document(active_scope))
    if policy_after != policy_before:
        raise ScopeError("authorization policy changed during collection")

    graph, skipped = ingest_discovery_summary(
        summary,
        observed_at=timestamp,
        reference=reference,
        scope=active_scope,
    )

    # Preserve resolved hosts and authorized addresses even when every service
    # probe is closed. Otherwise an empty findings list could falsely imply
    # that previously known hosts disappeared.
    for host in summary.get("resolved_hosts", []):
        if not isinstance(host, dict):
            skipped += 1
            continue
        name = host.get("host")
        addresses = host.get("addresses")
        if not isinstance(name, str) or not active_scope.is_target_allowed(name):
            skipped += 1
            continue
        if not isinstance(addresses, list):
            skipped += 1
            continue
        evidence = Evidence(
            source="asset-discovery",
            observed_at=timestamp,
            reference=reference,
            attributes={"depth": host.get("depth", 0), "collector": "monitoring"},
        )
        host_id = graph.add_asset(AssetType.HOST, name, evidence=evidence)
        for address in addresses:
            if not isinstance(address, str) or not active_scope.is_target_allowed(
                address
            ):
                skipped += 1
                continue
            ip_id = graph.add_asset(AssetType.IP, address, evidence=evidence)
            graph.add_relationship(
                host_id, ip_id, RelationshipType.RESOLVES_TO, evidence=evidence
            )

    termination_reasons = list(summary.get("termination_reasons", []))
    blocked_reasons = {
        item.get("reason")
        for item in summary.get("blocked", [])
        if isinstance(item, dict)
    }
    if "resolved-outside-scope" in blocked_reasons:
        termination_reasons.append("resolved_addresses_outside_scope")
    if address_budget_exhausted:
        termination_reasons.append("dns_address_budget_exhausted")
    if invalid_dns_answers:
        termination_reasons.append("invalid_dns_answers")
    if incomplete_dns:
        termination_reasons.append("dns_resolution_incomplete")
    if skipped:
        termination_reasons.append("graph_ingest_skipped_observations")
    if clock() >= collection_deadline:
        termination_reasons.append("collection_deadline_exceeded")
    termination_reasons = sorted(set(termination_reasons))
    complete = (
        summary.get("completeness") == "complete"
        and summary.get("complete") is True
        and not termination_reasons
    )

    return {
        "target": target.strip(),
        "observed_at": timestamp,
        "scope_fingerprint": policy_before,
        "scope_policy": _scope_document(active_scope),
        "dns_queries": dns_queries,
        "deadline_seconds": float(deadline_seconds),
        "dns_observations": dns_observations,
        "completeness": "complete" if complete else "partial",
        "complete": complete,
        "termination_reasons": termination_reasons,
        "summary": summary,
        "graph": graph,
        "graph_skipped": skipped,
        "removals_actionable": complete,
    }
