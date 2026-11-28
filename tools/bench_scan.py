"""Reproducible throughput measurement for the discovery path.

The README makes performance claims, so there has to be a command that
produces the number on the machine in front of you rather than a number copied
from an old run. This measures `core.accel.scan_ports` end to end: argument
marshalling, the chosen native backend, and result parsing.

    python tools/bench_scan.py --host 127.0.0.1 --scope-cidr 127.0.0.1/32 --ports 1-1024
    python tools/bench_scan.py --scope-cidr 127.0.0.1/32 --ports 22,80,443 --repeat 5

Ports are whatever you ask for. Closed ports are fine and are the default
target of convenience, but they measure refusal handling; point it at a host
you own to measure real service responses.
"""

from __future__ import annotations

import argparse
import statistics
import sys
import time
from typing import Any
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from core import accel  # noqa: E402
from core.scope import ScopeEnforcer, ScopeError  # noqa: E402


def parse_ports(spec: str) -> list[int]:
    ports: list[int] = []
    for chunk in spec.split(","):
        chunk = chunk.strip()
        if not chunk:
            continue
        if "-" in chunk:
            start, _, end = chunk.partition("-")
            first, last = int(start), int(end)
            if first > last:
                raise SystemExit(f"invalid range {chunk!r}: start is after end")
            ports.extend(range(first, last + 1))
        else:
            ports.append(int(chunk))
    if not ports:
        raise SystemExit("no ports requested")
    for port in ports:
        if not 1 <= port <= 65535:
            raise SystemExit(f"port {port} is out of range")
    return ports


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument(
        "--scope-cidr",
        action="append",
        default=[],
        help="authorized CIDR; repeat for multiple ranges",
    )
    parser.add_argument(
        "--scope-domain",
        action="append",
        default=[],
        help="authorized domain; repeat for multiple names",
    )
    parser.add_argument(
        "--scope-port",
        action="append",
        type=int,
        default=[],
        help="authorized TCP port; omit to allow any valid port in the supplied CIDRs",
    )
    parser.add_argument("--ports", default="1-512", help="e.g. '22,80,443' or '1-1024'")
    parser.add_argument(
        "--repeat", type=int, default=3, help="number of timed runs (median reported)"
    )
    args = parser.parse_args(argv)

    ports = parse_ports(args.ports)
    if args.repeat < 1:
        raise SystemExit("--repeat must be >= 1")
    if not args.scope_cidr and not args.scope_domain:
        raise SystemExit("at least one --scope-cidr or --scope-domain is required")

    scope = ScopeEnforcer(
        allowed_cidrs=args.scope_cidr,
        allowed_domains=args.scope_domain,
        ports=args.scope_port,
    )
    try:
        scope.check_ports(ports)
        authorized_ips = scope.resolve_authorized_ips(args.host)
    except ScopeError as exc:
        raise SystemExit(f"scope refused benchmark target: {exc}") from exc

    total_attempts = len(ports) * len(authorized_ips)
    samples: list[float] = []
    open_ports = 0
    engine = "unknown"
    for run in range(args.repeat):
        started = time.perf_counter()
        rows: list[dict[str, Any]] = []
        engines: set[str] = set()
        for address in authorized_ips:
            outcome = accel.scan_ports(address, ports, scope=scope)
            engines.add(outcome.engine)
            rows.extend(outcome.rows)
        elapsed = time.perf_counter() - started
        samples.append(elapsed)
        engine = next(iter(engines)) if len(engines) == 1 else "mixed"
        open_ports = len(rows)
        print(
            f"run {run + 1}/{args.repeat}: {elapsed * 1000:.1f} ms  "
            f"({total_attempts / elapsed:,.0f} ports/s)"
        )

    median = statistics.median(samples)
    print()
    print(f"host      : {args.host}")
    print(f"authorized: {', '.join(authorized_ips)}")
    print(f"ports     : {len(ports)} x {len(authorized_ips)} IP(s)")
    print(f"open      : {open_ports}")
    print(f"engine    : {engine}")
    print(f"median    : {median * 1000:.1f} ms")
    print(f"throughput: {total_attempts / median:,.0f} ports/s")
    if args.repeat > 1:
        spread = max(samples) - min(samples)
        print(f"spread    : {spread * 1000:.1f} ms across {args.repeat} runs")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
