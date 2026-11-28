"""HELIOS-NET :: modules/discovery/service.py
Reconnaissance: service and port discovery.

Contract:
  - Probes the (authorized/owned) target and emits a unified service sheet.
  - Relies on nothing but the standard socket in the core - no external tools.
  - Any extension (nmap-parser...) is added as a side module, not a branch of this.
"""

from __future__ import annotations

import ipaddress
import socket
from concurrent.futures import ThreadPoolExecutor
from typing import Any

from core.scope import ScopeEnforcer, ScopeError

# Common ports for a quick observation pass - extensible from outside.
COMMON_PORTS = {
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    143: "IMAP",
    443: "HTTPS",
    445: "SMB",
    3306: "MySQL",
    3389: "RDP",
    5432: "PostgreSQL",
    8080: "HTTP-alt",
}


def discover_ports(
    host: str,
    ports: list[int] | None = None,
    timeout: float = 2.0,
    max_workers: int = 64,
    *,
    scope: ScopeEnforcer | None = None,
) -> list[dict[str, Any]]:
    """Discover open ports only on IPs resolved and authorized by the scope."""
    if scope is None:
        raise ScopeError("discover_ports requires an explicit ScopeEnforcer")
    selected_ports = list(COMMON_PORTS) if ports is None else list(ports)
    scope.check_ports(selected_ports)
    if not selected_ports:
        return []
    if not 1 <= max_workers <= 256:
        raise ValueError("max_workers must be between 1 and 256")

    authorized_ips = scope.resolve_authorized_ips(host)
    results: list[dict[str, Any]] = []
    lock = __import__("threading").Lock()

    def probe(target: tuple[str, int]) -> None:
        address, port = target
        parsed = ipaddress.ip_address(address)
        family = socket.AF_INET6 if parsed.version == 6 else socket.AF_INET
        sock = socket.socket(family, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        try:
            destination = (
                (address, port, 0, 0)
                if family == socket.AF_INET6
                else (address, port)
            )
            sock.connect(destination)
            open_port = True
        except OSError:
            open_port = False
        finally:
            sock.close()
        if open_port:
            with lock:
                results.append(
                    {
                        "module": "discovery",
                        "host": host,
                        "ip": address,
                        "port": port,
                        "service": COMMON_PORTS.get(port, "unknown"),
                        "open": True,
                    }
                )

    targets = [(address, port) for address in authorized_ips for port in selected_ports]
    with ThreadPoolExecutor(max_workers=max_workers) as pool:
        list(pool.map(probe, targets))

    results.sort(key=lambda finding: (finding["port"], finding["ip"]))
    return results

def _go_close_state(host: str) -> tuple[str, str | None]:
    """Reads the Go sweep summary for the one port that was just probed.

    The summary is used only when it demonstrably belongs to this probe: same
    target and exactly one attempted port. A missing or stale summary falls back
    to "closed", which is what an empty Go answer meant before summaries existed.
    """
    from modules.discovery import goscan_bridge

    summary = goscan_bridge.LAST_SUMMARY
    if (
        not isinstance(summary, dict)
        or summary.get("target") != host
        or summary.get("attempted") != 1
    ):
        return "closed", None
    for key, state in (
        ("timeout", "filtered"),
        ("refused", "closed"),
        ("unreachable", "unreachable"),
        ("errors", "unknown"),
    ):
        if summary.get(key, 0) > 0:
            return state, key
    return "closed", None


def native_connect_probe(
    host: str,
    port: int,
    timeout: float = 5.0,
    *,
    scope: ScopeEnforcer | None = None,
) -> dict[str, Any]:
    """Probes a single port through the Go core's concurrent scanner.

    Truth about the method: the Go core performs a full TCP connect, not a raw
    SYN probe. Raw-socket SYN scanning is not implemented in this codebase, and
    it would need elevated privileges, so this function does not claim to do it.
    The state is reported honestly:

      - open:        the connect completed.
      - closed:      the peer actively refused the connection.
      - filtered:    the connection timed out.
      - unreachable: the network or host reported it cannot reach the target.
      - unknown:     the core ran but could not classify the failure.

    This low-level helper requires an explicit `ScopeEnforcer` and a
    pre-resolved IP literal. Resolve hostnames through the scope before calling
    it; the dialer will not perform a second DNS lookup.

    If the Go core cannot run, `core.accel` serves this from the socket probe and
    the answer says which one produced it in `source` and `engine`, because a
    caller must be able to tell how the result was obtained.
    """
    from core.accel import scan_ports

    if scope is None:
        raise ScopeError("native_connect_probe requires an explicit ScopeEnforcer")
    try:
        ipaddress.ip_address(host.split("%", 1)[0])
    except ValueError as exc:
        raise ScopeError(
            "native_connect_probe accepts only pre-resolved IP literals"
        ) from exc
    scope.check(host)
    scope.check_ports([port])
    outcome = scan_ports(host, [port], timeout=timeout, scope=scope)
    native = outcome.engine == "go-native"

    if not outcome.rows:
        # No backend could run at all: nothing was probed, so nothing is known.
        if outcome.engine == "none":
            return {
                "module": "discovery",
                "host": host,
                "ip": host,
                "port": port,
                "open": False,
                "state": "unknown",
                "source": "none",
                "engine": "none",
                "note": outcome.reason,
            }
        # A backend ran and reported the port closed. That is only a real
        # verdict when the Go core said so: a socket probe returning nothing
        # proves less, so it stays "unknown" with the reason attached.
        state, close_reason = "closed", None
        if native:
            state, close_reason = _go_close_state(host)
        return {
            "module": "discovery",
            "host": host,
            "ip": host,
            "port": port,
            "open": False,
            "state": state if native else "unknown",
            "source": "native(Go)" if native else "fallback(socket)",
            "engine": outcome.engine,
            "engine_reason": outcome.reason,
            **({} if close_reason is None else {"close_reason": close_reason}),
            **({} if native else {"note": outcome.reason}),
        }

    row = dict(outcome.rows[0])
    return {
        "module": "discovery",
        "host": host,
        "ip": host,
        "port": port,
        "open": True,
        # `open` is the factual claim and holds whichever core observed it. The
        # `state` field is the qualified one, and only the Go core can tell a
        # refused connection from a timed-out one, so a socket-probe hit stays
        # "unknown": a connect says the port answered, not how it answered.
        "state": row.get("state", "open") if native else "unknown",
        "service": row.get("service"),
        "banner": row.get("banner", ""),
        "latency_ms": row.get("latency_ms"),
        "source": row.get("source", "native(Go)" if native else "fallback(socket)"),
        "engine": outcome.engine,
        "engine_reason": outcome.reason,
        **({} if native else {"note": outcome.reason}),
    }


def native_syn_probe(
    host: str,
    port: int,
    timeout: float = 5.0,
    *,
    scope: ScopeEnforcer | None = None,
) -> dict[str, Any]:
    """Deprecated alias for :func:`native_connect_probe`.

    The old name promised a raw SYN probe, which this project does not
    implement. Callers that switch to the new name stop advertising a method
    they were never getting.
    """
    return native_connect_probe(host, port, timeout, scope=scope)
