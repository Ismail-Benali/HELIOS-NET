"""HELIOS-NET :: modules/registry.py
Links the executable modules to the orchestrator's registry.

Each runner receives (step, ctx) and emits a finding dict. Here we surface the
core modules under a stable public contract - ready for registration in
core/orchestrator without touching the core.

The runners use the same cores the tests and fuzzers cover, not a parallel
implementation:

  * discovery routes every requested port through `core.accel.scan_ports`,
    which prefers the Go scanner and falls back to the socket probe. The old
    runner scanned with sockets and then re-confirmed a single port with Go, so
    the "high-performance" core was decoration on the critical path.
  * recon grabs a banner per open port and matches it through
    `core.accel.match_signatures`, so the C/Rust/Python matcher actually
    identifies services instead of only running in tests.
  * both report the engine that answered, so a degraded run is visible in the
    finding rather than inferred from a log.
"""

from __future__ import annotations

import asyncio
import ipaddress
import os
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, cast

from core import accel
from core.planner import PlanStep
from core.scope import ScopeEnforcer, ScopeError
from engine.dns_resolution import AAAAResult, AResult, DNSOutcome, DNSResolution
from modules.core import discover, list_modules
from modules.discovery import goscan_bridge
from modules.discovery.assets import WEB_PORTS, discover_assets
from modules.discovery.dns_resolver import EliteDNSResolver
from modules.discovery.service import COMMON_PORTS
from modules.exfil.collector import Collector
from modules.recon.fingerprint import banner_grab
from modules.stealth.pacer import Pacer

#: Shipped signature file: one `name<TAB>pattern` per line, parsed by the same
#: parser the native core uses. Overridable for private signature sets.
DEFAULT_SIGNATURES = Path(__file__).resolve().parents[1] / "config" / "signatures.txt"
SIGNATURES_ENV_VAR = "HELIOS_SIGNATURES"


def _pacer(ctx: dict[str, Any]) -> Pacer | None:
    pacer = ctx.get("pacer")
    return pacer if isinstance(pacer, Pacer) else None


def _pace(ctx: dict[str, Any]) -> None:
    """Applies the configured inter-probe dwell, if pacing is active."""
    pacer = _pacer(ctx)
    if pacer is not None:
        pacer.wait("uniform")


def _signature_pairs() -> list[tuple[str, str]]:
    path = Path(os.environ.get(SIGNATURES_ENV_VAR, DEFAULT_SIGNATURES))
    from core.c_core_bridge import load_signatures

    return load_signatures(path)


_ASSET_DNS_RESOLVER = EliteDNSResolver(timeout=1.5)


def _asset_dns_error(name: str, error_code: str) -> DNSResolution:
    observed_at = datetime.now(UTC).isoformat()
    return DNSResolution(
        hostname=name,
        observed_at=observed_at,
        resolver_id="elite-dns:unavailable",
        a=AResult(DNSOutcome.RESOLVER_ERROR, error_code=error_code),
        aaaa=AAAAResult(DNSOutcome.RESOLVER_ERROR, error_code=error_code),
    )


def _resolve_asset_dns(
    name: str,
    *,
    deadline: float,
    clock: Any = time.monotonic,
    resolver: Any = None,
) -> DNSResolution:
    """Resolve both address families without falling back to blocking getaddrinfo."""
    normalized = name.strip().lower().rstrip(".")
    try:
        literal = ipaddress.ip_address(normalized.split("%", 1)[0])
    except ValueError:
        literal = None
    if literal is not None:
        observed_at = datetime.now(UTC).isoformat()
        if literal.version == 4:
            return DNSResolution(
                hostname=normalized,
                observed_at=observed_at,
                resolver_id="literal-ip",
                a=AResult(DNSOutcome.RESOLVED, (str(literal),)),
                aaaa=AAAAResult(DNSOutcome.NODATA),
            )
        return DNSResolution(
            hostname=normalized,
            observed_at=observed_at,
            resolver_id="literal-ip",
            a=AResult(DNSOutcome.NODATA),
            aaaa=AAAAResult(DNSOutcome.RESOLVED, (str(literal),)),
        )
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        pass
    else:
        # asset_runner is a synchronous orchestration contract. Do not block or
        # spawn an unmanaged thread when invoked from an active event loop.
        return _asset_dns_error(normalized, "running_event_loop")
    try:
        backend = cast(
            EliteDNSResolver,
            resolver if resolver is not None else _ASSET_DNS_RESOLVER,
        )
        return asyncio.run(
            backend.resolve_typed(normalized, deadline=deadline, clock=clock)
        )
    except (OSError, RuntimeError, ValueError) as exc:
        return _asset_dns_error(normalized, type(exc).__name__.lower())


def _dns_observation(result: DNSResolution) -> dict[str, Any]:
    def family(value: AResult | AAAAResult) -> dict[str, Any]:
        return {
            "outcome": value.outcome.value,
            "addresses": list(value.addresses),
            "ttl_seconds": value.ttl_seconds,
            "error_code": value.error_code,
            "elapsed_seconds": value.elapsed_seconds,
            "stale_addresses": list(value.stale_addresses),
            "stale_observed_at": value.stale_observed_at,
            "stale_ttl_seconds": value.stale_ttl_seconds,
        }

    return {
        "resolver_id": result.resolver_id,
        "observed_at": result.observed_at,
        "retry_count": result.retry_count,
        "a": family(result.a),
        "aaaa": family(result.aaaa),
        "complete": result.is_complete,
    }


def discovery_runner(step: PlanStep, ctx: dict[str, Any]) -> dict[str, Any]:
    """Scans only IP addresses pinned by the campaign's authorized scope."""
    scope = ctx.get("scope")
    if not isinstance(scope, ScopeEnforcer):
        return {
            "module": "discovery",
            "host": step.target,
            "open_ports": [],
            "count": 0,
            "engine": "none",
            "reason": "scope unavailable; network discovery refused",
            "error": "scope unavailable",
        }

    ports = step.params.get("ports") or ctx.get("scope_ports") or sorted(COMMON_PORTS)
    try:
        scope.check_ports(ports)
        port_list = [int(port) for port in ports]
    except ScopeError as exc:
        return {
            "module": "discovery",
            "host": step.target,
            "open_ports": [],
            "count": 0,
            "engine": "none",
            "reason": str(exc),
            "error": str(exc),
        }

    authorized_ips: list[str] = []
    for candidate in ctx.get("authorized_ips", []):
        address = str(candidate)
        try:
            ipaddress.ip_address(address.split("%", 1)[0])
            scope.check(address)
        except (ValueError, ScopeError):
            continue
        authorized_ips.append(address)
    if not authorized_ips:
        try:
            authorized_ips = scope.resolve_authorized_ips(step.target)
        except ScopeError as exc:
            return {
                "module": "discovery",
                "host": step.target,
                "open_ports": [],
                "count": 0,
                "engine": "none",
                "reason": str(exc),
                "error": str(exc),
            }

    outcomes = [
        (address, accel.scan_ports(address, port_list, scope=scope))
        for address in sorted(set(authorized_ips))
    ]
    engines = sorted({outcome.engine for _, outcome in outcomes})
    engine = engines[0] if len(engines) == 1 else "mixed"
    reasons = list(
        dict.fromkeys(outcome.reason for _, outcome in outcomes if outcome.reason)
    )
    reason = "; ".join(reasons)

    findings: list[dict[str, Any]] = []
    for address, outcome in outcomes:
        for row in outcome.rows:
            port = int(row["port"])
            finding: dict[str, Any] = {
                "module": "discovery",
                "host": step.target,
                "ip": address,
                "port": port,
                "open": True,
                "state": row.get("state", "open"),
                "service": row.get("service") or COMMON_PORTS.get(port, ""),
                "engine": outcome.engine,
                "source": "go-native"
                if outcome.engine == "go-native"
                else "socket-probe",
            }
            for key in ("banner", "latency_ms", "time"):
                if row.get(key) not in (None, ""):
                    finding[key] = row[key]
            findings.append(finding)

    ctx.setdefault("findings", []).extend(findings)
    return {
        "module": "discovery",
        "host": step.target,
        "authorized_ips": sorted(set(authorized_ips)),
        "open_ports": sorted({finding["port"] for finding in findings}),
        "count": len(findings),
        "engine": engine,
        "reason": reason,
    }


def _match_banner(banner: str, pairs: list[tuple[str, str]]) -> list[dict[str, Any]]:
    pattern_to_name: dict[str, str] = {}
    for name, pattern in pairs:
        if pattern:
            pattern_to_name.setdefault(pattern, name)
    if not pattern_to_name:
        return []

    outcome = accel.match_signatures(banner, list(pattern_to_name))
    matches = []
    for hit in outcome.matches:
        matches.append(
            {
                "signature": pattern_to_name.get(hit.signature, hit.signature),
                "position": hit.position,
            }
        )
    matches.sort(key=lambda match: (match["position"], match["signature"]))
    return matches


def recon_runner(step: PlanStep, ctx: dict[str, Any]) -> dict[str, Any]:
    """Grabs banners only from the IPs authorized and pinned by discovery."""
    scope = ctx.get("scope")
    if not isinstance(scope, ScopeEnforcer):
        return {
            "module": "recon",
            "host": step.target,
            "probes": [],
            "error": "scope unavailable; banner connections refused",
        }

    discovered: list[dict[str, Any]] = []
    for finding in ctx.get("findings", []):
        if (
            not finding.get("open")
            or finding.get("port") is None
            or not finding.get("ip")
        ):
            continue
        address = str(finding["ip"])
        try:
            ipaddress.ip_address(address.split("%", 1)[0])
            scope.check(address)
            scope.check_ports([int(finding["port"])])
        except (ValueError, ScopeError):
            continue
        discovered.append(finding)
    targets = sorted(
        {(str(finding["ip"]), int(finding["port"])) for finding in discovered}
    )
    pairs = _signature_pairs()

    probes: list[dict[str, Any]] = []
    engines: set[str] = set()
    for address, port in targets:
        existing = next(
            (
                finding
                for finding in discovered
                if str(finding["ip"]) == address
                and int(finding["port"]) == port
                and finding.get("banner")
            ),
            None,
        )
        if existing is not None:
            banner = str(existing["banner"])
        else:
            _pace(ctx)
            grabbed = banner_grab(address, port, scope=scope)
            banner = str(grabbed.get("banner", ""))

        if not banner or banner.startswith("<error:"):
            probes.append(
                {"ip": address, "port": port, "banner": banner, "matches": []}
            )
            continue
        matches = _match_banner(banner, pairs)
        probes.append(
            {
                "ip": address,
                "port": port,
                "banner": banner,
                "matches": matches,
                "service": matches[0]["signature"] if matches else "",
            }
        )
        if matches:
            engines.add("signature-core")

    result: dict[str, Any] = {
        "module": "recon",
        "host": step.target,
        "source": "banner-signature",
        "method": "banner-signature",
        "probes": probes,
        "signature_matches": sum(len(probe["matches"]) for probe in probes),
        "engines": sorted(engines),
    }
    if not targets:
        result["note"] = (
            "no IP-pinned open ports were reported by authorized discovery; "
            "no banner connections were attempted"
        )

    ctx.setdefault("findings", []).append(result)
    ctx["fingerprint_source"] = result["source"]
    return result


def asset_runner(step: PlanStep, ctx: dict[str, Any]) -> dict[str, Any]:
    """Expands the authorized surface from names into scoped asset findings.

    The runner refuses to fall back to a permissive scope: without the
    campaign's enforcer it reports why it did nothing instead of probing.
    """
    scope = ctx.get("scope")
    if not isinstance(scope, ScopeEnforcer):
        return {
            "module": "asset",
            "host": step.target,
            "assets": 0,
            "hosts": [],
            "blocked": [],
            "error": "scope unavailable; asset discovery not attempted",
        }

    seeds = [step.target]
    seeds.extend(str(seed) for seed in step.params.get("seeds", []) if seed)
    seeds.extend(str(seed) for seed in ctx.get("seeds", []) if seed)

    web_ports = step.params.get("web_ports")
    if web_ports is None:
        web_ports = [
            port for port in WEB_PORTS if not scope.ports or port in scope.ports
        ]

    clock = time.monotonic
    deadline_seconds = float(step.params.get("deadline_seconds", 45.0))
    if not 0.1 <= deadline_seconds <= 3600:
        raise ValueError("deadline_seconds must be between 0.1 and 3600 seconds")
    collection_deadline = clock() + deadline_seconds
    dns_results: dict[str, DNSResolution] = {}
    dns_resolver = ctx.get("dns_resolver")
    if dns_resolver is not None and not callable(
        getattr(dns_resolver, "resolve_typed", None)
    ):
        raise TypeError("ctx['dns_resolver'] must provide async resolve_typed()")

    def resolve(name: str) -> list[str]:
        result = _resolve_asset_dns(
            name,
            deadline=collection_deadline,
            clock=clock,
            resolver=dns_resolver,
        )
        dns_results[name] = result
        return list(result.addresses)

    def terminal_empty_resolution(name: str) -> str | None:
        result = dns_results.get(name)
        if result is None or not result.is_complete or result.has_any_address:
            return None
        outcomes = (result.a.outcome, result.aaaa.outcome)
        if all(outcome is DNSOutcome.NXDOMAIN for outcome in outcomes):
            return DNSOutcome.NXDOMAIN.value
        if all(
            outcome in {DNSOutcome.NXDOMAIN, DNSOutcome.NODATA} for outcome in outcomes
        ):
            return DNSOutcome.NODATA.value
        return None

    summary = discover_assets(
        scope,
        list(dict.fromkeys(seeds)),
        ct=bool(step.params.get("ct", False)),
        depth=int(step.params.get("depth", 1)),
        max_hosts=int(step.params.get("max_hosts", 50)),
        max_requests=int(step.params.get("max_requests", 200)),
        web_ports=[int(port) for port in web_ports],
        timeout=float(step.params.get("timeout", 2.0)),
        resolve=resolve,
        pace=lambda: _pace(ctx),
        deep=bool(step.params.get("deep", False)),
        deadline=collection_deadline,
        clock=clock,
        terminal_empty_resolution=terminal_empty_resolution,
    )
    summary["dns_observations"] = {
        name: _dns_observation(result) for name, result in dns_results.items()
    }
    if any(not result.is_complete for result in dns_results.values()):
        reasons = summary.setdefault("termination_reasons", [])
        if "dns_resolution_incomplete" not in reasons:
            reasons.append("dns_resolution_incomplete")
        summary["complete"] = False
        summary["completeness"] = "partial"
    findings = summary.pop("findings", [])
    ctx.setdefault("findings", []).extend(findings)
    ctx["discovered_hosts"] = summary["hosts"]
    summary["module"] = "asset"
    summary["host"] = step.target
    return summary


def stealth_runner(step: PlanStep, ctx: dict[str, Any]) -> dict[str, Any]:
    """Installs the pacing policy that network-facing runners must honour.

    The pacing is not a report: the pacer is placed in the context and
    `discovery_runner`/`recon_runner` wait on it between probes. The planner
    schedules this step first so the policy exists before any scan starts.
    """
    pacer = Pacer(
        mean_dwell=step.params.get("base_dwell", 0.2),
        jitter=step.params.get("jitter", 0.1),
    )
    plan = ctx.get("plan", [])
    dwells = pacer.schedule(len(plan))
    ctx["pacer"] = pacer
    ctx["pace"] = dwells
    return {
        "module": "stealth",
        "pace_samples": dwells[:5],
        "count": len(dwells),
        "enforced": True,
    }


def collector_runner(step: PlanStep, ctx: dict[str, Any]) -> dict[str, Any]:
    """Collects every finding into a deduplicating Collector."""
    col = Collector()
    added = col.extend(ctx.get("findings", []))
    ctx["collected"] = added
    return {
        "module": "collector",
        "collected": added,
        "total": len(ctx.get("findings", [])),
    }


# Backwards-compatible alias. The module used to be called "exfil", which
# described data exfiltration; it only ever collected findings in memory.
exfil_runner = collector_runner

CORE_MODULES = ("asset", "discovery", "recon", "stealth", "collector")


# Unified registry - passed to Orchestrator.register per module.
def default_registry() -> dict[str, Any]:
    reg = {
        "asset": asset_runner,
        "discovery": discovery_runner,
        "recon": recon_runner,
        "stealth": stealth_runner,
        "collector": collector_runner,
    }
    reg.update(discovered_plugins())
    return reg


def discovered_plugins() -> dict[str, Any]:
    """Discovers the extension modules in plugins/ and exposes their runners.

    Every module registered via @module() is added automatically - no more manual
    edits. If one module fails it does not drop the rest.
    """
    out: dict[str, Any] = {}
    plugins_dir = Path(__file__).resolve().parent / "plugins"
    try:
        discover(plugins_dir)
    except Exception:
        return out
    for spec in list_modules():
        if spec.name in CORE_MODULES or spec.name == "exfil":
            continue  # don't replace core modules - only add new ones.
        out[spec.name] = spec.runner
    return out


# Imported for callers that gate on the Go core before running a campaign.
__all__ = [
    "DEFAULT_SIGNATURES",
    "collector_runner",
    "asset_runner",
    "default_registry",
    "discovery_runner",
    "goscan_bridge",
    "recon_runner",
    "stealth_runner",
]
