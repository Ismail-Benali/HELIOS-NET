"""Deadline-bounded asynchronous A/AAAA resolver for monitoring.

The optional dnspython backend uses asyncio transports, so a timed-out query
can be cancelled without leaving a blocking getaddrinfo thread behind. The
module performs DNS only; callers remain responsible for ScopeEnforcer checks
before invoking it and before probing any returned address.
"""

from __future__ import annotations

import asyncio
from collections.abc import Callable
from datetime import UTC, datetime
from time import monotonic
from typing import Any

from engine.dns_resolution import AResult, AAAAResult, DNSOutcome, DNSResolution


class BoundedDNSResolver:
    """Resolve A and AAAA concurrently under one per-host absolute deadline.

    dnspython is an optional runtime dependency installed with the dns extra.
    If it is unavailable, the resolver returns an explicit RESOLVER_ERROR;
    it never silently falls back to unbounded system getaddrinfo.
    """

    def __init__(
        self,
        *,
        timeout: float = 3.0,
        attempt_timeout: float = 1.0,
        retries: int = 1,
        backoff: float = 0.1,
        resolver_factory: Callable[[], Any] | None = None,
        clock: Callable[[], float] = monotonic,
        sleep: Callable[[float], Any] = asyncio.sleep,
    ) -> None:
        if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or not 0.1 <= timeout <= 30:
            raise ValueError("timeout must be between 0.1 and 30 seconds")
        if isinstance(attempt_timeout, bool) or not isinstance(attempt_timeout, (int, float)) or not 0.05 <= attempt_timeout <= timeout:
            raise ValueError("attempt_timeout must be between 0.05 and timeout")
        if isinstance(retries, bool) or not isinstance(retries, int) or not 0 <= retries <= 3:
            raise ValueError("retries must be an integer between 0 and 3")
        if isinstance(backoff, bool) or not isinstance(backoff, (int, float)) or not 0 <= backoff <= 2:
            raise ValueError("backoff must be between 0 and 2 seconds")
        self.timeout = float(timeout)
        self.attempt_timeout = float(attempt_timeout)
        self.retries = retries
        self.backoff = float(backoff)
        self._resolver_factory = resolver_factory
        self._clock = clock
        self._sleep = sleep

    def _new_resolver(self) -> Any:
        if self._resolver_factory is not None:
            return self._resolver_factory()
        try:
            import dns.asyncresolver
        except ImportError as exc:
            raise RuntimeError("dnspython_optional_extra_not_installed") from exc
        return dns.asyncresolver.Resolver(configure=True)

    @staticmethod
    def _classify_error(exc: Exception) -> DNSOutcome:
        name = type(exc).__name__
        if name == "NXDOMAIN":
            return DNSOutcome.NXDOMAIN
        if name in {"NoAnswer", "NoData"}:
            return DNSOutcome.NODATA
        if name in {"LifetimeTimeout", "Timeout", "TimeoutError"} or isinstance(
            exc, TimeoutError
        ):
            return DNSOutcome.TIMEOUT
        if name == "NoNameservers":
            details = getattr(exc, "kwargs", {}).get("errors", [])
            codes: list[int] = []
            for entry in details if isinstance(details, (list, tuple)) else ():
                values = entry if isinstance(entry, (list, tuple)) else (entry,)
                for value in values:
                    rcode = getattr(value, "rcode", None)
                    if callable(rcode):
                        try:
                            codes.append(int(rcode()))
                        except Exception:
                            continue
            if codes and all(code == 2 for code in codes):
                return DNSOutcome.SERVFAIL
            if codes and all(code == 5 for code in codes):
                return DNSOutcome.REFUSED
            message = str(exc).upper()
            if "SERVFAIL" in message and "REFUSED" not in message:
                return DNSOutcome.SERVFAIL
            if "REFUSED" in message and "SERVFAIL" not in message:
                return DNSOutcome.REFUSED
        return DNSOutcome.RESOLVER_ERROR

    async def _resolve_family(
        self,
        resolver: Any,
        hostname: str,
        rdtype: str,
        *,
        deadline: float,
    ) -> tuple[AResult | AAAAResult, int]:
        started = self._clock()
        retries_used = 0
        result_type = AResult if rdtype == "A" else AAAAResult

        for attempt in range(self.retries + 1):
            remaining = deadline - self._clock()
            if remaining <= 0:
                return (
                    result_type(
                        DNSOutcome.DEADLINE_EXCEEDED,
                        error_code="host_deadline_exceeded",
                        elapsed_seconds=max(0.0, self._clock() - started),
                    ),
                    retries_used,
                )
            attempt_budget = min(self.attempt_timeout, remaining)
            try:
                query = resolver.resolve(
                    hostname,
                    rdtype,
                    search=False,
                    lifetime=attempt_budget,
                    raise_on_no_answer=False,
                )
                answer = await asyncio.wait_for(query, timeout=attempt_budget)
                rrset = getattr(answer, "rrset", None)
                if rrset is None:
                    return (
                        result_type(
                            DNSOutcome.NODATA,
                            elapsed_seconds=max(0.0, self._clock() - started),
                        ),
                        retries_used,
                    )
                addresses: list[str] = []
                for item in rrset:
                    address = getattr(item, "address", None)
                    if isinstance(address, str):
                        addresses.append(address)
                if not addresses:
                    return (
                        result_type(
                            DNSOutcome.NODATA,
                            elapsed_seconds=max(0.0, self._clock() - started),
                        ),
                        retries_used,
                    )
                return (
                    result_type(
                        DNSOutcome.RESOLVED,
                        tuple(addresses),
                        ttl_seconds=getattr(rrset, "ttl", None),
                        elapsed_seconds=max(0.0, self._clock() - started),
                    ),
                    retries_used,
                )
            except asyncio.CancelledError:
                return (
                    result_type(
                        DNSOutcome.CANCELLED,
                        error_code="query_cancelled",
                        elapsed_seconds=max(0.0, self._clock() - started),
                    ),
                    retries_used,
                )
            except Exception as exc:
                if isinstance(exc, TimeoutError):
                    outcome = (
                        DNSOutcome.DEADLINE_EXCEEDED
                        if remaining <= self.attempt_timeout
                        else DNSOutcome.TIMEOUT
                    )
                else:
                    outcome = self._classify_error(exc)
                if outcome not in {
                    DNSOutcome.TIMEOUT,
                    DNSOutcome.SERVFAIL,
                    DNSOutcome.RESOLVER_ERROR,
                } or attempt >= self.retries:
                    return (
                        result_type(
                            outcome,
                            error_code=type(exc).__name__,
                            elapsed_seconds=max(0.0, self._clock() - started),
                        ),
                        retries_used,
                    )
                retries_used += 1
                remaining = deadline - self._clock()
                if remaining <= 0:
                    return (
                        result_type(
                            DNSOutcome.DEADLINE_EXCEEDED,
                            error_code="host_deadline_exceeded",
                            elapsed_seconds=max(0.0, self._clock() - started),
                        ),
                        retries_used,
                    )
                delay = min(self.backoff * (2**attempt), remaining)
                if delay:
                    await self._sleep(delay)

        return (
            result_type(
                DNSOutcome.RESOLVER_ERROR,
                error_code="retry_loop_exhausted",
                elapsed_seconds=max(0.0, self._clock() - started),
            ),
            retries_used,
        )

    async def resolve(self, hostname: str) -> DNSResolution:
        """Return independently classified A/AAAA results for one hostname."""
        normalized = hostname.strip().lower().rstrip(".") if isinstance(hostname, str) else ""
        observed_at = datetime.now(UTC).isoformat()
        if not normalized:
            return DNSResolution(
                hostname="invalid.invalid",
                observed_at=observed_at,
                resolver_id="dnspython:unavailable",
                a=AResult(DNSOutcome.RESOLVER_ERROR, error_code="invalid_hostname"),
                aaaa=AAAAResult(DNSOutcome.RESOLVER_ERROR, error_code="invalid_hostname"),
            )

        started = self._clock()
        deadline = started + self.timeout
        try:
            resolver = self._new_resolver()
        except RuntimeError as exc:
            code = str(exc) or "resolver_initialization_failed"
            return DNSResolution(
                hostname=normalized,
                observed_at=observed_at,
                resolver_id="dnspython:unavailable",
                a=AResult(DNSOutcome.RESOLVER_ERROR, error_code=code),
                aaaa=AAAAResult(DNSOutcome.RESOLVER_ERROR, error_code=code),
            )

        nameservers = getattr(resolver, "nameservers", ())
        resolver_id = "dnspython:" + ",".join(str(item) for item in nameservers)
        if resolver_id == "dnspython:":
            resolver_id = "dnspython:system-configured"

        try:
            (a_result, a_retries), (aaaa_result, aaaa_retries) = await asyncio.gather(
                self._resolve_family(resolver, normalized, "A", deadline=deadline),
                self._resolve_family(resolver, normalized, "AAAA", deadline=deadline),
            )
        except asyncio.CancelledError:
            elapsed = max(0.0, self._clock() - started)
            a_result = AResult(
                DNSOutcome.CANCELLED,
                error_code="collection_cancelled",
                elapsed_seconds=elapsed,
            )
            aaaa_result = AAAAResult(
                DNSOutcome.CANCELLED,
                error_code="collection_cancelled",
                elapsed_seconds=elapsed,
            )
            a_retries = aaaa_retries = 0

        return DNSResolution(
            hostname=normalized,
            observed_at=observed_at,
            resolver_id=resolver_id,
            a=a_result,
            aaaa=aaaa_result,
            retry_count=a_retries + aaaa_retries,
        )

    def __call__(self, hostname: str) -> DNSResolution:
        """Synchronous adapter for the existing collector callback contract."""
        try:
            asyncio.get_running_loop()
        except RuntimeError:
            return asyncio.run(self.resolve(hostname))
        normalized = hostname.strip().lower().rstrip(".")
        return DNSResolution(
            hostname=normalized,
            observed_at=datetime.now(UTC).isoformat(),
            resolver_id="dnspython:unavailable",
            a=AResult(DNSOutcome.RESOLVER_ERROR, error_code="running_event_loop"),
            aaaa=AAAAResult(DNSOutcome.RESOLVER_ERROR, error_code="running_event_loop"),
        )
