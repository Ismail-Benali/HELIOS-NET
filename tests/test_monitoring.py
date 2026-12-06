"""Offline contract tests for scope-bound monitoring snapshots and drift."""

from __future__ import annotations

import copy
import socket

import pytest

from core.scope import ScopeEnforcer, ScopeError
from engine.graph.model import Evidence, TypedAssetGraph
from engine.monitoring import (
    build_snapshot,
    compare_snapshots,
    deduplicate_alerts,
)


def _scope() -> ScopeEnforcer:
    return ScopeEnforcer(
        allowed_cidrs=["10.0.0.0/8"],
        allowed_domains=["example.test"],
        ports=[443],
    )


def _graph(*, host="app.example.test", address="10.2.3.4", open_state=True):
    graph = TypedAssetGraph()
    host_id = graph.add_asset("host", host)
    graph.add_asset("ip", address)
    service_id = graph.add_asset(
        "service",
        "tcp/443/https",
        evidence=Evidence(
            source="fixture",
            observed_at="2026-01-01T00:00:00Z",
            reference="fixture:service",
            attributes={"open": open_state},
        ),
    )
    graph.add_relationship(host_id, service_id, "hosts_service")
    return graph


def _snapshot(sequence, minute, graph=None, *, scope=None):
    return build_snapshot(
        monitoring_id="lab-monitor-01",
        sequence=sequence,
        observed_at=f"2026-01-01T00:{minute:02d}:00Z",
        target="app.example.test",
        graph=graph or _graph(),
        scope=scope or _scope(),
    )


def test_snapshot_is_versioned_deterministic_and_network_free(monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("snapshot creation must never perform network activity")

    monkeypatch.setattr(socket, "getaddrinfo", forbidden)
    first = _snapshot(1, 0)
    second = _snapshot(1, 0)
    assert first == second
    assert first["schema_version"] == "1.0"
    assert first["graph_digest"] == second["graph_digest"]
    assert first["scope_fingerprint"] == second["scope_fingerprint"]


def test_out_of_scope_target_is_rejected_without_dns_or_socket(monkeypatch):
    calls = []

    def forbidden(*args, **kwargs):
        calls.append("network")
        raise AssertionError("out-of-scope target must be rejected offline")

    monkeypatch.setattr(socket, "getaddrinfo", forbidden)
    monkeypatch.setattr(socket, "socket", forbidden)
    with pytest.raises(ScopeError):
        build_snapshot(
            monitoring_id="lab-monitor-01",
            sequence=1,
            observed_at="2026-01-01T00:00:00Z",
            target="outside.example.net",
            graph=TypedAssetGraph(),
            scope=_scope(),
        )
    assert calls == []


def test_out_of_scope_graph_asset_is_rejected():
    with pytest.raises(ScopeError):
        _snapshot(1, 0, _graph(address="192.0.2.10"))


def test_diff_detects_added_and_removed_assets_and_relationships():
    before = _snapshot(1, 0, _graph())
    changed = _graph()
    changed.add_asset("host", "new.example.test")
    after = _snapshot(2, 1, changed)
    diff = compare_snapshots(before, after, scope=_scope())
    assert diff["summary"]["by_kind"]["asset_added"] == 1
    assert diff["summary"]["by_kind"]["asset_removed"] == 1
    assert diff["summary"]["by_kind"]["relationship_added"] == 1
    assert diff["summary"]["by_kind"]["relationship_removed"] == 1
    assert diff["events"][0]["alert_id"].startswith("alert:")


def test_diff_detects_service_state_change():
    before = _snapshot(1, 0, _graph(open_state=True))
    after = _snapshot(2, 1, _graph(open_state=False))
    diff = compare_snapshots(before, after, scope=_scope())
    assert any(event["kind"] == "service_state_changed" for event in diff["events"])


def test_unchanged_graph_has_no_drift_events():
    before = _snapshot(1, 0)
    after = _snapshot(2, 1)
    assert compare_snapshots(before, after, scope=_scope())["events"] == []


def test_alert_ids_are_stable_and_deduplication_is_idempotent():
    before = _snapshot(1, 0)
    after = _snapshot(2, 1, _graph(host="new.example.test"))
    first = compare_snapshots(before, after, scope=_scope())["events"]
    replay = compare_snapshots(before, after, scope=_scope())["events"]
    assert first == replay
    assert deduplicate_alerts(first, replay) == first
    assert deduplicate_alerts(first, first) == first


def test_scope_widening_requires_a_new_monitoring_identity():
    before = _snapshot(1, 0)
    wider = ScopeEnforcer(
        allowed_cidrs=["10.0.0.0/8", "192.0.2.0/24"],
        allowed_domains=["example.test"],
        ports=[443],
    )
    after = _snapshot(2, 1, scope=wider)
    with pytest.raises(ValueError, match="scope changed"):
        compare_snapshots(before, after, scope=_scope())


@pytest.mark.parametrize(
    ("sequence", "timestamp", "message"),
    [
        (1, "2026-01-01T00:01:00Z", "sequence"),
        (2, "2025-12-31T23:59:00Z", "timestamp"),
    ],
)
def test_replayed_sequence_or_clock_rollback_is_rejected(sequence, timestamp, message):
    before = _snapshot(1, 0)
    after = build_snapshot(
        monitoring_id="lab-monitor-01",
        sequence=sequence,
        observed_at=timestamp,
        target="app.example.test",
        graph=_graph(),
        scope=_scope(),
    )
    with pytest.raises(ValueError, match=message):
        compare_snapshots(before, after, scope=_scope())


def test_snapshot_integrity_tampering_is_rejected():
    before = _snapshot(1, 0)
    after = _snapshot(2, 1)
    tampered = copy.deepcopy(after)
    tampered["graph"]["assets"].clear()
    with pytest.raises(ValueError, match="digest mismatch"):
        compare_snapshots(before, tampered, scope=_scope())


def test_different_monitoring_ids_cannot_be_compared():
    before = _snapshot(1, 0)
    after = _snapshot(2, 1)
    after["monitoring_id"] = "another-monitor"
    with pytest.raises(ValueError, match="different monitoring"):
        compare_snapshots(before, after, scope=_scope())
