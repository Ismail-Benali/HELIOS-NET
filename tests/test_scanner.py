"""HELIOS-NET :: tests/test_scanner.py
Pytest suite for Scanner and load-balancing engine.
"""

from __future__ import annotations

import socket
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import pytest

from core.scope import ScopeEnforcer, ScopeError
from engine.scanner import Scanner, ScanTask


def test_scanner_load_balancing():
    s = Scanner(max_workers=3)
    tasks = [
        ScanTask(name=f"t{i}", fn=lambda i=i: {"i": i}, weight=float(i + 1))
        for i in range(5)
    ]
    batches = s.balanced_batches(tasks, 3)
    assert len(batches) == 3
    results = s.scan(tasks)
    assert len(results) == 5
    assert all(r["ok"] for r in results)



def test_tcp_probe_requires_scope_before_opening_a_socket(monkeypatch):
    calls = []
    monkeypatch.setattr(socket, "socket", lambda *args, **kwargs: calls.append(args))

    with pytest.raises(ScopeError, match="explicit ScopeEnforcer"):
        Scanner.tcp_probe("10.0.0.1", 22)

    assert calls == []


def test_tcp_probe_rejects_hostname_even_when_domain_is_allowlisted(monkeypatch):
    calls = []
    monkeypatch.setattr(socket, "socket", lambda *args, **kwargs: calls.append(args))
    scope = ScopeEnforcer(
        allowed_domains=["app.example.test"],
        allowed_cidrs=["10.0.0.0/8"],
    )

    with pytest.raises(ScopeError, match="pre-resolved IP literals"):
        Scanner.tcp_probe("app.example.test", 22, scope=scope)

    assert calls == []


def test_tcp_probe_rejects_out_of_scope_ip_before_opening_a_socket(monkeypatch):
    calls = []
    monkeypatch.setattr(socket, "socket", lambda *args, **kwargs: calls.append(args))
    scope = ScopeEnforcer(allowed_cidrs=["10.0.0.0/8"])

    with pytest.raises(ScopeError):
        Scanner.tcp_probe("192.0.2.10", 22, scope=scope)

    assert calls == []
