"""Offline tests for the deadline-bounded asynchronous DNS backend."""

from __future__ import annotations

import asyncio
from types import SimpleNamespace

from engine.dns_backend import BoundedDNSResolver
from engine.dns_resolution import DNSOutcome


class RRset(list):
    ttl = 42


class FakeResolver:
    nameservers = ["192.0.2.53"]

    async def resolve(self, hostname, rdtype, **kwargs):
        assert kwargs["search"] is False
        assert kwargs["raise_on_no_answer"] is False
        if rdtype == "A":
            return SimpleNamespace(
                rrset=RRset([SimpleNamespace(address="192.0.2.10")])
            )
        return SimpleNamespace(rrset=None)


def test_resolves_a_and_aaaa_independently_with_ttl():
    result = BoundedDNSResolver(
        resolver_factory=FakeResolver, timeout=0.5, attempt_timeout=0.2
    )("app.example.test")

    assert result.a.outcome is DNSOutcome.RESOLVED
    assert result.a.addresses == ("192.0.2.10",)
    assert result.a.ttl_seconds == 42
    assert result.aaaa.outcome is DNSOutcome.NODATA
    assert result.is_complete
    assert result.resolver_id == "dnspython:192.0.2.53"


def test_nxdomain_is_terminal_and_not_retried():
    class NXDOMAIN(Exception):
        pass

    class Resolver:
        calls = 0

        async def resolve(self, hostname, rdtype, **kwargs):
            self.calls += 1
            raise NXDOMAIN()

    resolver = Resolver()
    result = BoundedDNSResolver(
        resolver_factory=lambda: resolver,
        timeout=0.5,
        attempt_timeout=0.2,
        retries=2,
    )("missing.example.test")

    assert result.a.outcome is DNSOutcome.NXDOMAIN
    assert resolver.calls == 2
    assert result.retry_count == 0


def test_servfail_is_classified_and_retried():
    class Response:
        def rcode(self):
            return 2

    class NoNameservers(Exception):
        def __init__(self):
            self.kwargs = {"errors": [("192.0.2.53", False, 53, "response", Response())]}

    class Resolver:
        def __init__(self):
            self.calls = {"A": 0, "AAAA": 0}

        async def resolve(self, hostname, rdtype, **kwargs):
            self.calls[rdtype] += 1
            if self.calls[rdtype] == 1:
                raise NoNameservers()
            if rdtype == "A":
                return SimpleNamespace(
                    rrset=RRset([SimpleNamespace(address="192.0.2.11")])
                )
            return SimpleNamespace(rrset=None)

    resolver = Resolver()
    result = BoundedDNSResolver(
        resolver_factory=lambda: resolver,
        timeout=0.8,
        attempt_timeout=0.2,
        retries=1,
        backoff=0,
    )("retry.example.test")

    assert result.a.outcome is DNSOutcome.RESOLVED
    assert result.aaaa.outcome is DNSOutcome.NODATA
    assert result.retry_count == 2


def test_stalled_resolver_hits_absolute_deadline():
    class Resolver:
        async def resolve(self, hostname, rdtype, **kwargs):
            await asyncio.Event().wait()

    result = BoundedDNSResolver(
        resolver_factory=Resolver,
        timeout=0.1,
        attempt_timeout=0.1,
        retries=0,
    )("slow.example.test")

    assert result.a.outcome is DNSOutcome.DEADLINE_EXCEEDED
    assert result.aaaa.outcome is DNSOutcome.DEADLINE_EXCEEDED
    assert not result.is_complete


def test_explicit_task_cancellation_is_preserved():
    class Resolver:
        async def resolve(self, hostname, rdtype, **kwargs):
            await asyncio.Event().wait()

    async def run():
        resolver = BoundedDNSResolver(
            resolver_factory=Resolver, timeout=1.0, attempt_timeout=0.5
        )
        task = asyncio.create_task(resolver.resolve("cancel.example.test"))
        await asyncio.sleep(0)
        task.cancel()
        return await task

    result = asyncio.run(run())
    assert result.a.outcome is DNSOutcome.CANCELLED
    assert result.aaaa.outcome is DNSOutcome.CANCELLED
