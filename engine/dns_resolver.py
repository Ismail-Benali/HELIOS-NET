"""Bounded DNS A/AAAA resolver backend using dnspython.

This synchronous adapter enforces a per-query network lifetime. It does not
promise cancellation of an in-flight synchronous query; callers can stop
between family queries via the optional cancellation event.
"""

from __future__ import annotations

from datetime import UTC, datetime
from threading import Event
from time import monotonic
from typing import Any

from engine.dns_resolution import AResult, AAAAResult, DNSOutcome, DNSResolution


def resolve_dns(
    hostname: str,
    *,
    timeout: float = 2.0,
    resolver: Any | None = None,
    cancel_event: Event | None = None,
    resolver_id: str = "dnspython-system",
) -> DNSResolution:
    """Resolve A and AAAA independently with a bounded lifetime per query.

    dnspython is an optional dependency. Missing it raises an actionable
    RuntimeError rather than silently falling back to getaddrinfo().
    """
    if not isinstance(hostname, str) or not hostname.strip():
        raise ValueError("hostname must be a non-empty string")
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)):
        raise ValueError("timeout must be a finite positive number")
    if timeout <= 0:
        raise ValueError("timeout must be a finite positive number")
    try:
        import dns.exception
        import dns.resolver
    except ImportError as exc:
        raise RuntimeError(
            "DNS resolver support requires the optional 'dns' extra: pip install helios-net[dns]"
        ) from exc

    active_resolver = resolver or dns.resolver.Resolver(configure=True)
    started = monotonic()
    retry_count = 0

    def query(record_type: str, result_type: type[AResult] | type[AAAAResult]):
        nonlocal retry_count
        family_started = monotonic()
        if cancel_event is not None and cancel_event.is_set():
            return result_type(
                DNSOutcome.CANCELLED,
                error_code="cancelled_before_query",
                elapsed_seconds=0.0,
            )
        try:
            answer = active_resolver.resolve(
                hostname,
                record_type,
                lifetime=float(timeout),
                raise_on_no_answer=False,
            )
            elapsed = monotonic() - family_started
            if answer.rrset is None:
                return result_type(
                    DNSOutcome.NODATA,
                    ttl_seconds=None,
                    elapsed_seconds=elapsed,
                )
            addresses = tuple(str(item) for item in answer)
            ttl = int(answer.rrset.ttl)
            return result_type(
                DNSOutcome.RESOLVED,
                addresses,
                ttl_seconds=ttl,
                elapsed_seconds=elapsed,
            )
        except dns.resolver.NXDOMAIN:
            return result_type(
                DNSOutcome.NXDOMAIN,
                elapsed_seconds=monotonic() - family_started,
            )
        except dns.resolver.NoAnswer:
            return result_type(
                DNSOutcome.NODATA,
                elapsed_seconds=monotonic() - family_started,
            )
        except dns.resolver.LifetimeTimeout as exc:
            retry_count += 1
            return result_type(
                DNSOutcome.TIMEOUT,
                error_code=type(exc).__name__,
                elapsed_seconds=monotonic() - family_started,
            )
        except dns.exception.Timeout as exc:
            retry_count += 1
            return result_type(
                DNSOutcome.TIMEOUT,
                error_code=type(exc).__name__,
                elapsed_seconds=monotonic() - family_started,
            )
        except dns.resolver.NoNameservers as exc:
            return result_type(
                DNSOutcome.RESOLVER_ERROR,
                error_code=type(exc).__name__,
                elapsed_seconds=monotonic() - family_started,
            )
        except Exception as exc:
            return result_type(
                DNSOutcome.RESOLVER_ERROR,
                error_code=type(exc).__name__,
                elapsed_seconds=monotonic() - family_started,
            )

    a_result = query("A", AResult)
    aaaa_result = query("AAAA", AAAAResult)
    if cancel_event is not None and cancel_event.is_set():
        # A completed first-family result remains intact; only the family that
        # was not queried is marked cancelled.
        if aaaa_result.outcome is DNSOutcome.NODATA and aaaa_result.elapsed_seconds == 0:
            aaaa_result = AAAAResult(
                DNSOutcome.CANCELLED,
                error_code="cancelled_before_query",
                elapsed_seconds=0.0,
            )
    return DNSResolution(
        hostname=hostname.strip().lower().rstrip("."),
        observed_at=datetime.now(UTC).isoformat(),
        resolver_id=resolver_id,
        a=a_result,
        aaaa=aaaa_result,
        retry_count=retry_count,
    )
