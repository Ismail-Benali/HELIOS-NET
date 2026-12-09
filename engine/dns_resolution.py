"""Typed DNS and dual-stack observation contracts.

This module is deliberately transport-agnostic: it describes resolver outcomes
without performing DNS or network I/O. Resolver backends can implement this
contract while legacy list-based resolver call sites are migrated separately.
"""

from __future__ import annotations

import ipaddress
import math
from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum
from typing import TypeAlias

IPAddress: TypeAlias = ipaddress.IPv4Address | ipaddress.IPv6Address


class DNSOutcome(StrEnum):
    """A per-address-family DNS outcome; absence is never inferred from timeout."""

    RESOLVED = "resolved"
    NXDOMAIN = "nxdomain"
    NODATA = "nodata"
    SERVFAIL = "servfail"
    REFUSED = "refused"
    TIMEOUT = "timeout"
    CANCELLED = "cancelled"
    DEADLINE_EXCEEDED = "deadline_exceeded"
    RESOLVER_ERROR = "resolver_error"


@dataclass(frozen=True, slots=True)
class DNSFamilyResult:
    """Immutable result for one DNS address family (A or AAAA)."""

    outcome: DNSOutcome
    addresses: tuple[str, ...] = ()
    ttl_seconds: int | None = None
    error_code: str | None = None
    elapsed_seconds: float = 0.0

    def __post_init__(self) -> None:
        if not isinstance(self.outcome, DNSOutcome):
            raise TypeError("outcome must be a DNSOutcome")
        if self.ttl_seconds is not None and (
            isinstance(self.ttl_seconds, bool)
            or not isinstance(self.ttl_seconds, int)
            or self.ttl_seconds < 0
        ):
            raise ValueError("ttl_seconds must be a non-negative integer or None")
        if (
            isinstance(self.elapsed_seconds, bool)
            or not isinstance(self.elapsed_seconds, (int, float))
            or not math.isfinite(self.elapsed_seconds)
            or self.elapsed_seconds < 0
        ):
            raise ValueError("elapsed_seconds must be a finite non-negative number")
        normalized: list[str] = []
        seen: set[str] = set()
        for raw in self.addresses:
            if not isinstance(raw, str):
                raise TypeError("DNS addresses must be strings")
            address = ipaddress.ip_address(raw)
            if address.version != (4 if self._is_ipv4 else 6):
                raise ValueError("address family does not match DNS result")
            value = str(address)
            if value not in seen:
                seen.add(value)
                normalized.append(value)
        if self.outcome is DNSOutcome.RESOLVED and not normalized:
            raise ValueError("RESOLVED requires at least one address")
        if self.outcome is not DNSOutcome.RESOLVED and normalized:
            raise ValueError("non-resolved DNS outcomes cannot contain addresses")
        object.__setattr__(self, "addresses", tuple(normalized))

    @property
    def _is_ipv4(self) -> bool:
        # The family is inferred from the DNS RR type represented by the
        # concrete result subclass below.
        return isinstance(self, AResult)


@dataclass(frozen=True, slots=True)
class AResult(DNSFamilyResult):
    """Result of an A query (IPv4)."""


@dataclass(frozen=True, slots=True)
class AAAAResult(DNSFamilyResult):
    """Result of an AAAA query (IPv6)."""


@dataclass(frozen=True, slots=True)
class DNSResolution:
    """Combined, independently classified A and AAAA observations."""

    hostname: str
    observed_at: str
    resolver_id: str
    a: AResult
    aaaa: AAAAResult
    retry_count: int = 0

    def __post_init__(self) -> None:
        if not isinstance(self.hostname, str) or not self.hostname.strip():
            raise ValueError("hostname must be a non-empty string")
        if not isinstance(self.resolver_id, str) or not self.resolver_id.strip():
            raise ValueError("resolver_id must be a non-empty string")
        if not isinstance(self.observed_at, str) or not self.observed_at.strip():
            raise ValueError("observed_at must be a non-empty timestamp")
        try:
            parsed = datetime.fromisoformat(self.observed_at.replace("Z", "+00:00"))
        except ValueError as exc:
            raise ValueError("observed_at must be an ISO-8601 timestamp") from exc
        if parsed.tzinfo is None or parsed.utcoffset() is None:
            raise ValueError("observed_at must include a timezone offset")
        if not isinstance(self.a, AResult) or not isinstance(self.aaaa, AAAAResult):
            raise TypeError("a and aaaa must be AResult and AAAAResult")
        if (
            isinstance(self.retry_count, bool)
            or not isinstance(self.retry_count, int)
            or self.retry_count < 0
        ):
            raise ValueError("retry_count must be a non-negative integer")

    @property
    def addresses(self) -> tuple[str, ...]:
        """Return the current successful answers without conflating family status."""
        return (*self.a.addresses, *self.aaaa.addresses)

    @property
    def has_any_address(self) -> bool:
        return bool(self.addresses)

    @property
    def is_complete(self) -> bool:
        """Both family queries must have terminal, non-transient outcomes."""
        transient = {
            DNSOutcome.TIMEOUT,
            DNSOutcome.CANCELLED,
            DNSOutcome.DEADLINE_EXCEEDED,
            DNSOutcome.SERVFAIL,
            DNSOutcome.REFUSED,
            DNSOutcome.RESOLVER_ERROR,
        }
        return self.a.outcome not in transient and self.aaaa.outcome not in transient
