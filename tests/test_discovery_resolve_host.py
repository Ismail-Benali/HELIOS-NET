"""Regression tests for dual-stack seed resolution."""

import socket

from modules.discovery.assets import resolve_host


def test_resolve_host_requests_both_families_and_deduplicates(monkeypatch):
    calls = []

    def fake_getaddrinfo(name, port, *, family, type):
        calls.append((name, port, family, type))
        return [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.0.2.10", 0)),
            (socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("2001:db8::10", 0, 0, 0)),
            (socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("2001:db8::10", 0, 0, 0)),
        ]

    monkeypatch.setattr(socket, "getaddrinfo", fake_getaddrinfo)

    assert resolve_host("dual.example.test") == [
        "192.0.2.10",
        "2001:db8::10",
    ]
    assert calls == [
        ("dual.example.test", None, socket.AF_UNSPEC, socket.SOCK_STREAM)
    ]


def test_resolve_host_returns_empty_on_system_resolver_error(monkeypatch):
    def fail(*args, **kwargs):
        raise socket.gaierror("temporary resolver failure")

    monkeypatch.setattr(socket, "getaddrinfo", fail)

    assert resolve_host("unavailable.example.test") == []


def test_resolve_host_rejects_empty_name_without_dns_call(monkeypatch):
    def unexpected(*args, **kwargs):
        raise AssertionError("DNS should not be called for an empty hostname")

    monkeypatch.setattr(socket, "getaddrinfo", unexpected)

    assert resolve_host(" ") == []
