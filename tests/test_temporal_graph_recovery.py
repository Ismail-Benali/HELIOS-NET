"""Crash/restart and fail-closed tests for temporal graph recovery."""

from __future__ import annotations

import hashlib
import json
import sqlite3

import pytest

from core.scope import ScopeEnforcer
from engine.graph.model import Evidence, TypedAssetGraph
from engine.monitoring import build_snapshot, compare_snapshots
from engine.monitoring_store import MonitoringStore
from engine.temporal_graph import TemporalAssetGraph
from engine.temporal_graph_recovery import recover_temporal_graph


def _scope():
    return ScopeEnforcer(
        allowed_cidrs=["10.0.0.0/8"],
        allowed_domains=["example.test"],
        ports=[443],
    )


def _snapshot(sequence, minute, *, include_assets=True):
    graph = TypedAssetGraph()
    if include_assets:
        host_id = graph.add_asset(
            "host",
            "app.example.test",
            evidence=Evidence(
                source="fixture",
                observed_at=f"2026-01-01T00:{minute:02d}:00Z",
                reference=f"host-observation-{sequence}",
            ),
        )
        ip_id = graph.add_asset("ip", "10.2.3.4")
        graph.add_relationship(host_id, ip_id, "resolves_to")
    return build_snapshot(
        monitoring_id="recovery-test",
        sequence=sequence,
        observed_at=f"2026-01-01T00:{minute:02d}:00Z",
        target="app.example.test",
        graph=graph,
        scope=_scope(),
    )


def _persist_cycle(store, timeline, previous, current, *, complete):
    diff = compare_snapshots(previous, current, scope=_scope())
    store.commit_cycle(current, diff, scope=_scope())
    timeline.ingest(current, complete=complete, scope=_scope())
    store.save_temporal_projection(
        current, timeline.to_dict(), complete=complete, scope=_scope()
    )


def test_recovery_replays_complete_and_partial_cycles_after_store_reopen(tmp_path):
    store = MonitoringStore(tmp_path)
    first = _snapshot(1, 0)
    store.create_baseline(first, scope=_scope())
    timeline = TemporalAssetGraph()
    timeline.ingest(first, complete=True, scope=_scope())
    store.save_temporal_projection(
        first, timeline.to_dict(), complete=True, scope=_scope()
    )

    partial = _snapshot(2, 1, include_assets=False)
    _persist_cycle(store, timeline, first, partial, complete=False)
    complete = _snapshot(3, 2, include_assets=False)
    _persist_cycle(store, timeline, partial, complete, complete=True)

    reopened = MonitoringStore(tmp_path)
    recovered = recover_temporal_graph(reopened, "recovery-test", scope=_scope())
    assert recovered["records_replayed"] == 3
    assert recovered["sequence"] == 3
    assert recovered["complete"] is True
    assert recovered["projection"] == timeline.to_dict()
    assert all(
        subject["status"] == "disappeared"
        for subject in recovered["projection"]["subjects"]
    )


def test_recovery_preserves_partial_collection_and_does_not_infer_removal(tmp_path):
    store = MonitoringStore(tmp_path)
    first = _snapshot(1, 0)
    store.create_baseline(first, scope=_scope())
    timeline = TemporalAssetGraph()
    timeline.ingest(first, complete=True, scope=_scope())
    store.save_temporal_projection(
        first, timeline.to_dict(), complete=True, scope=_scope()
    )

    partial = _snapshot(2, 1, include_assets=False)
    _persist_cycle(store, timeline, first, partial, complete=False)
    recovered = recover_temporal_graph(store, "recovery-test", scope=_scope())
    assert all(
        subject["status"] == "present"
        for subject in recovered["projection"]["subjects"]
    )


def test_recovery_fails_closed_when_any_snapshot_lacks_completeness_marker(tmp_path):
    store = MonitoringStore(tmp_path)
    first = _snapshot(1, 0)
    store.create_baseline(first, scope=_scope())
    timeline = TemporalAssetGraph()
    timeline.ingest(first, complete=True, scope=_scope())
    store.save_temporal_projection(
        first, timeline.to_dict(), complete=True, scope=_scope()
    )
    second = _snapshot(2, 1)
    store.commit_cycle(
        second, compare_snapshots(first, second, scope=_scope()), scope=_scope()
    )

    with pytest.raises(ValueError, match="every snapshot needs"):
        recover_temporal_graph(store, "recovery-test", scope=_scope())


def test_recovery_rejects_a_changed_authorization_scope(tmp_path):
    store = MonitoringStore(tmp_path)
    first = _snapshot(1, 0)
    store.create_baseline(first, scope=_scope())
    timeline = TemporalAssetGraph()
    timeline.ingest(first, complete=True, scope=_scope())
    store.save_temporal_projection(
        first, timeline.to_dict(), complete=True, scope=_scope()
    )
    changed_scope = ScopeEnforcer(
        allowed_cidrs=["10.0.0.0/8", "192.0.2.0/24"],
        allowed_domains=["example.test"],
        ports=[443],
    )
    with pytest.raises(ValueError):
        recover_temporal_graph(store, "recovery-test", scope=changed_scope)


def test_recovery_detects_projection_tampering(tmp_path):
    import sqlite3

    store = MonitoringStore(tmp_path)
    first = _snapshot(1, 0)
    store.create_baseline(first, scope=_scope())
    timeline = TemporalAssetGraph()
    timeline.ingest(first, complete=True, scope=_scope())
    store.save_temporal_projection(
        first, timeline.to_dict(), complete=True, scope=_scope()
    )
    with sqlite3.connect(store.db_path) as connection:
        connection.execute(
            "UPDATE temporal_graph_state SET projection_json = '{}' "
            "WHERE monitoring_id = 'recovery-test'"
        )
    with pytest.raises(ValueError, match="integrity mismatch"):
        recover_temporal_graph(store, "recovery-test", scope=_scope())



def _rewrite_latest_projection(store, mutate):
    with sqlite3.connect(store.db_path) as connection:
        row = connection.execute(
            "SELECT projection_json FROM temporal_graph_state "
            "WHERE monitoring_id = 'recovery-test'"
        ).fetchone()
        projection = json.loads(row[0])
        mutate(projection)
        projection_json = json.dumps(
            projection,
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
            allow_nan=False,
        )
        digest = hashlib.sha256(projection_json.encode("utf-8")).hexdigest()
        connection.execute(
            "UPDATE temporal_graph_state SET projection_json = ?, "
            "projection_digest = ? WHERE monitoring_id = 'recovery-test'",
            (projection_json, digest),
        )
        connection.execute(
            "UPDATE temporal_graph_cycles SET projection_digest = ? "
            "WHERE monitoring_id = 'recovery-test' AND sequence = 1",
            (digest,),
        )


def test_recovery_rejects_invalid_persisted_retention_limits(tmp_path):
    store = MonitoringStore(tmp_path)
    first = _snapshot(1, 0)
    store.create_baseline(first, scope=_scope())
    timeline = TemporalAssetGraph()
    timeline.ingest(first, complete=True, scope=_scope())
    store.save_temporal_projection(
        first, timeline.to_dict(), complete=True, scope=_scope()
    )
    _rewrite_latest_projection(
        store, lambda projection: projection.update({"limits": []})
    )

    with pytest.raises(ValueError, match="limits are invalid"):
        recover_temporal_graph(store, "recovery-test", scope=_scope())


def test_recovery_rejects_projection_that_does_not_match_replay(tmp_path):
    store = MonitoringStore(tmp_path)
    first = _snapshot(1, 0)
    store.create_baseline(first, scope=_scope())
    timeline = TemporalAssetGraph()
    timeline.ingest(first, complete=True, scope=_scope())
    store.save_temporal_projection(
        first, timeline.to_dict(), complete=True, scope=_scope()
    )
    _rewrite_latest_projection(
        store, lambda projection: projection.update({"subjects": []})
    )

    with pytest.raises(ValueError, match="does not match"):
        recover_temporal_graph(store, "recovery-test", scope=_scope())


def test_recovery_rejects_an_empty_replay_ledger(tmp_path, monkeypatch):
    store = MonitoringStore(tmp_path)
    empty = TemporalAssetGraph().to_dict()
    monkeypatch.setattr(
        store,
        "load_temporal_recovery_records",
        lambda monitoring_id, *, scope: {
            "records": [],
            "latest_projection": empty,
            "latest_sequence": 0,
            "latest_complete": True,
        },
    )

    with pytest.raises(ValueError, match="produced no replay result"):
        recover_temporal_graph(store, "recovery-test", scope=_scope())
