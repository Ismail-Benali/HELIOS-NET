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
from engine.monitoring_store import MonitoringStore
from engine.temporal_graph import TemporalAssetGraph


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
    changed = _graph(host="new.example.test")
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


def test_durable_ledger_persists_baseline_cycle_alerts_and_checkpoint(tmp_path):
    store = MonitoringStore(tmp_path)
    before = _snapshot(1, 0)
    assert store.create_baseline(before, scope=_scope()) == {
        "created": True,
        "already_committed": False,
    }
    after = _snapshot(2, 1, _graph(host="new.example.test"))
    diff = compare_snapshots(before, after, scope=_scope())
    assert store.commit_cycle(after, diff, scope=_scope()) == {
        "committed": True,
        "already_committed": False,
    }

    reopened = MonitoringStore(tmp_path)
    checkpoint = reopened.get_checkpoint("lab-monitor-01")
    assert checkpoint["last_sequence"] == 2
    assert reopened.load_snapshot("lab-monitor-01", 1) == before
    assert reopened.load_snapshot("lab-monitor-01", 2) == after
    assert len(reopened.list_alerts("lab-monitor-01")) == len(diff["events"])
    audit = reopened.read_audit_events("lab-monitor-01")
    assert [item["event_type"] for item in audit].count("baseline_created") == 1
    assert [item["event_type"] for item in audit].count("cycle_committed") == 1


def test_durable_ledger_cycle_retry_is_idempotent(tmp_path):
    store = MonitoringStore(tmp_path)
    before = _snapshot(1, 0)
    after = _snapshot(2, 1, _graph(host="new.example.test"))
    diff = compare_snapshots(before, after, scope=_scope())
    store.create_baseline(before, scope=_scope())

    first = store.commit_cycle(after, diff, scope=_scope())
    second = store.commit_cycle(after, diff, scope=_scope())

    assert first["committed"] is True
    assert second["already_committed"] is True
    assert store.get_checkpoint("lab-monitor-01")["last_sequence"] == 2
    assert len(store.read_audit_events("lab-monitor-01")) == 6


def test_durable_ledger_rejects_forged_diff_without_advancing_checkpoint(tmp_path):
    store = MonitoringStore(tmp_path)
    before = _snapshot(1, 0)
    after = _snapshot(2, 1, _graph(host="new.example.test"))
    diff = compare_snapshots(before, after, scope=_scope())
    store.create_baseline(before, scope=_scope())
    forged = copy.deepcopy(diff)
    forged["summary"]["total"] += 1

    with pytest.raises(ValueError, match="diff does not match"):
        store.commit_cycle(after, forged, scope=_scope())

    assert store.get_checkpoint("lab-monitor-01")["last_sequence"] == 1
    assert (
        store.read_audit_events("lab-monitor-01")[-1]["event_type"]
        == "baseline_created"
    )


def test_durable_ledger_rejects_scope_change_and_conflicting_sequence(tmp_path):
    store = MonitoringStore(tmp_path)
    before = _snapshot(1, 0)
    store.create_baseline(before, scope=_scope())
    wider = ScopeEnforcer(
        allowed_cidrs=["10.0.0.0/8", "192.0.2.0/24"],
        allowed_domains=["example.test"],
        ports=[443],
    )
    changed_policy_snapshot = _snapshot(2, 1, scope=wider)

    with pytest.raises(ValueError, match="active authorization policy"):
        store.commit_cycle(changed_policy_snapshot, {}, scope=_scope())

    assert store.get_checkpoint("lab-monitor-01")["last_sequence"] == 1


def test_durable_ledger_enforces_database_size_ceiling(tmp_path):
    store = MonitoringStore(tmp_path, max_db_bytes=1024 * 1024)
    snapshot = _snapshot(1, 0)
    store.create_baseline(snapshot, scope=_scope())
    store.max_db_bytes = store.database_size_bytes()
    next_snapshot = _snapshot(2, 1)
    diff = compare_snapshots(snapshot, next_snapshot, scope=_scope())

    with pytest.raises(OSError, match="size limit"):
        store.commit_cycle(next_snapshot, diff, scope=_scope())

    assert store.get_checkpoint("lab-monitor-01")["last_sequence"] == 1


def test_durable_ledger_rejects_symlink_database_path(tmp_path):
    import os

    if not hasattr(os, "symlink"):
        pytest.skip("symlinks are unavailable on this platform")
    target = tmp_path / "target.sqlite3"
    target.write_bytes(b"not a database")
    link_dir = tmp_path / "linked"
    link_dir.mkdir()
    try:
        (link_dir / "monitoring.sqlite3").symlink_to(target)
    except OSError as exc:
        pytest.skip(f"symlink creation is unavailable: {exc}")
    with pytest.raises(ValueError, match="must not be a symlink"):
        MonitoringStore(link_dir)


def test_durable_ledger_tracks_repeated_alert_occurrences(tmp_path):
    store = MonitoringStore(tmp_path)
    baseline = _snapshot(1, 0, _graph())
    store.create_baseline(baseline, scope=_scope())

    sequence = 1
    previous = baseline
    for minute, host in (
        (1, "new.example.test"),
        (2, "app.example.test"),
        (3, "new.example.test"),
    ):
        sequence += 1
        current = _snapshot(sequence, minute, _graph(host=host))
        diff = compare_snapshots(previous, current, scope=_scope())
        store.commit_cycle(current, diff, scope=_scope())
        previous = current

    added_host = next(
        alert
        for alert in store.list_alerts("lab-monitor-01", limit=100)
        if alert["kind"] == "asset_added"
        and alert["payload"]["after"]["value"] == "new.example.test"
    )
    assert added_host["first_seen_sequence"] == 2
    assert added_host["last_seen_sequence"] == 4
    assert added_host["occurrence_count"] == 2
    audit_types = [
        item["event_type"] for item in store.read_audit_events("lab-monitor-01")
    ]
    assert "alert_reobserved" in audit_types


def test_durable_ledger_verifies_snapshot_integrity_on_read(tmp_path):
    import json
    import sqlite3

    store = MonitoringStore(tmp_path)
    snapshot = _snapshot(1, 0)
    store.create_baseline(snapshot, scope=_scope())
    tampered = copy.deepcopy(snapshot)
    tampered["graph"]["assets"].clear()
    with sqlite3.connect(store.db_path) as connection:
        connection.execute(
            "UPDATE snapshots SET snapshot_json = ? "
            "WHERE monitoring_id = ? AND sequence = ?",
            (json.dumps(tampered), "lab-monitor-01", 1),
        )

    with pytest.raises(ValueError, match="digest mismatch"):
        store.load_snapshot("lab-monitor-01", 1)


def test_durable_ledger_retry_succeeds_when_database_is_at_capacity(tmp_path):
    store = MonitoringStore(tmp_path)
    before = _snapshot(1, 0)
    after = _snapshot(2, 1, _graph(host="new.example.test"))
    diff = compare_snapshots(before, after, scope=_scope())
    store.create_baseline(before, scope=_scope())
    store.commit_cycle(after, diff, scope=_scope())
    store.max_db_bytes = store.database_size_bytes()

    assert store.commit_cycle(after, diff, scope=_scope()) == {
        "committed": False,
        "already_committed": True,
    }


def test_monitoring_lease_is_exclusive_and_recovers_after_expiry(tmp_path):
    store = MonitoringStore(tmp_path)
    store.create_baseline(_snapshot(1, 0), scope=_scope())

    first = store.acquire_lease(
        "lab-monitor-01", "worker-a", now_epoch=1000, lease_seconds=30
    )
    assert first["acquired"] is True
    assert first["recovered"] is False

    blocked = store.acquire_lease(
        "lab-monitor-01", "worker-b", now_epoch=1010, lease_seconds=30
    )
    assert blocked["acquired"] is False
    assert blocked["owner_id"] == "worker-a"
    assert any(
        event["event_type"] == "scheduler_lease_denied"
        for event in store.read_audit_events("lab-monitor-01")
    )
    with pytest.raises(ValueError, match="clock moved backwards"):
        store.acquire_lease(
            "lab-monitor-01", "worker-c", now_epoch=1009, lease_seconds=30
        )

    recovered = store.acquire_lease(
        "lab-monitor-01", "worker-b", now_epoch=1031, lease_seconds=30
    )
    assert recovered["acquired"] is True
    assert recovered["recovered"] is True
    assert recovered["lease_token"] != first["lease_token"]

    with pytest.raises(ValueError, match="ownership changed"):
        store.renew_lease(
            "lab-monitor-01",
            "worker-a",
            first["lease_token"],
            now_epoch=1032,
            lease_seconds=30,
        )


def test_monitoring_lease_renewal_and_release_require_current_token(tmp_path):
    store = MonitoringStore(tmp_path)
    store.create_baseline(_snapshot(1, 0), scope=_scope())
    lease = store.acquire_lease(
        "lab-monitor-01", "worker-a", now_epoch=2000, lease_seconds=20
    )

    renewed = store.renew_lease(
        "lab-monitor-01",
        "worker-a",
        lease["lease_token"],
        now_epoch=2010,
        lease_seconds=40,
    )
    assert renewed == {"renewed": True, "expires_at": 2050.0}
    assert (
        store.release_lease(
            "lab-monitor-01", "worker-b", lease["lease_token"], now_epoch=2011
        )
        is False
    )
    assert (
        store.release_lease(
            "lab-monitor-01", "worker-a", lease["lease_token"], now_epoch=2012
        )
        is True
    )

    # The released row remains as a clock watermark.
    with pytest.raises(ValueError, match="clock moved backwards"):
        store.acquire_lease(
            "lab-monitor-01", "worker-b", now_epoch=2011, lease_seconds=30
        )
    next_lease = store.acquire_lease(
        "lab-monitor-01", "worker-b", now_epoch=2013, lease_seconds=30
    )
    assert next_lease["acquired"] is True


def test_expired_monitoring_lease_cannot_be_renewed(tmp_path):
    store = MonitoringStore(tmp_path)
    store.create_baseline(_snapshot(1, 0), scope=_scope())
    lease = store.acquire_lease(
        "lab-monitor-01", "worker-a", now_epoch=3000, lease_seconds=5
    )
    with pytest.raises(ValueError, match="expired"):
        store.renew_lease(
            "lab-monitor-01",
            "worker-a",
            lease["lease_token"],
            now_epoch=3005,
            lease_seconds=30,
        )


@pytest.mark.parametrize(
    ("owner", "duration"),
    [("", 10), ("worker", 0), ("worker", 3601), ("worker", float("nan"))],
)
def test_monitoring_lease_rejects_invalid_owner_or_duration(tmp_path, owner, duration):
    store = MonitoringStore(tmp_path)
    store.create_baseline(_snapshot(1, 0), scope=_scope())
    with pytest.raises(ValueError):
        store.acquire_lease(
            "lab-monitor-01", owner, now_epoch=4000, lease_seconds=duration
        )


def test_temporal_projection_is_durable_and_idempotent(tmp_path):
    store = MonitoringStore(tmp_path)
    snapshot = _snapshot(1, 0)
    store.create_baseline(snapshot, scope=_scope())
    timeline = TemporalAssetGraph()
    timeline.ingest(snapshot, complete=True, scope=_scope())
    projection = timeline.to_dict()

    assert store.save_temporal_projection(
        snapshot, projection, complete=True, scope=_scope()
    ) == {"saved": True, "already_saved": False}
    assert store.save_temporal_projection(
        snapshot, projection, complete=True, scope=_scope()
    ) == {"saved": False, "already_saved": True}

    reopened = MonitoringStore(tmp_path)
    loaded = reopened.load_temporal_projection("lab-monitor-01")
    assert loaded is not None
    assert loaded["sequence"] == 1
    assert loaded["complete"] is True
    assert loaded["projection"] == projection


def test_temporal_projection_rejects_conflicting_replay_and_wrong_checkpoint(tmp_path):
    store = MonitoringStore(tmp_path)
    first = _snapshot(1, 0)
    store.create_baseline(first, scope=_scope())
    timeline = TemporalAssetGraph()
    timeline.ingest(first, complete=True, scope=_scope())
    projection = timeline.to_dict()
    store.save_temporal_projection(first, projection, complete=True, scope=_scope())

    with pytest.raises(ValueError, match="conflicting temporal projection"):
        store.save_temporal_projection(
            first, projection, complete=False, scope=_scope()
        )

    second = _snapshot(2, 1, _graph(host="new.example.test"))
    diff = compare_snapshots(first, second, scope=_scope())
    store.commit_cycle(second, diff, scope=_scope())
    timeline.ingest(second, complete=False, scope=_scope())
    updated = timeline.to_dict()
    assert store.save_temporal_projection(
        second, updated, complete=False, scope=_scope()
    ) == {"saved": True, "already_saved": False}
    loaded = store.load_temporal_projection("lab-monitor-01")
    assert loaded is not None
    assert loaded["sequence"] == 2
    assert loaded["complete"] is False

    stale_store = MonitoringStore(tmp_path / "stale")
    stale_store.create_baseline(first, scope=_scope())
    stale_store.commit_cycle(second, diff, scope=_scope())
    with pytest.raises(ValueError, match="latest durable checkpoint"):
        stale_store.save_temporal_projection(
            first, projection, complete=True, scope=_scope()
        )


def test_temporal_projection_rejects_identity_and_scope_mismatch(tmp_path):
    store = MonitoringStore(tmp_path)
    snapshot = _snapshot(1, 0)
    store.create_baseline(snapshot, scope=_scope())
    timeline = TemporalAssetGraph()
    timeline.ingest(snapshot, complete=True, scope=_scope())
    projection = timeline.to_dict()
    altered = copy.deepcopy(projection)
    altered["scope_fingerprint"] = "0" * 64

    with pytest.raises(ValueError, match="does not match"):
        store.save_temporal_projection(
            snapshot, altered, complete=True, scope=_scope()
        )


def test_temporal_projection_read_detects_tampering(tmp_path):
    import sqlite3

    store = MonitoringStore(tmp_path)
    snapshot = _snapshot(1, 0)
    store.create_baseline(snapshot, scope=_scope())
    timeline = TemporalAssetGraph()
    timeline.ingest(snapshot, complete=True, scope=_scope())
    store.save_temporal_projection(
        snapshot, timeline.to_dict(), complete=True, scope=_scope()
    )
    with sqlite3.connect(store.db_path) as connection:
        connection.execute(
            "UPDATE temporal_graph_state SET projection_json = ? "
            "WHERE monitoring_id = ?",
            ("{}", "lab-monitor-01"),
        )

    with pytest.raises(ValueError, match="digest mismatch"):
        store.load_temporal_projection("lab-monitor-01")
