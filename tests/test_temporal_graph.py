"""Temporal graph safety and lifecycle tests."""

from __future__ import annotations

import pytest

from core.scope import ScopeEnforcer
from engine.graph.model import Evidence, TypedAssetGraph
from engine.monitoring import build_snapshot
from engine.temporal_graph import TemporalAssetGraph


def scope():
    return ScopeEnforcer(
        allowed_cidrs=["10.0.0.0/8"],
        allowed_domains=["example.test"],
        ports=[443],
    )


def snapshot(sequence, minute, *, address="10.2.3.4"):
    graph = TypedAssetGraph()
    host_id = graph.add_asset(
        "host",
        "app.example.test",
        evidence=Evidence(
            source="fixture",
            observed_at=f"2026-01-01T00:{minute:02d}:00Z",
            reference="host-observation",
        ),
    )
    ip_id = graph.add_asset("ip", address)
    graph.add_relationship(host_id, ip_id, "resolves_to")
    return build_snapshot(
        monitoring_id="temporal-test",
        sequence=sequence,
        observed_at=f"2026-01-01T00:{minute:02d}:00Z",
        target="app.example.test",
        graph=graph,
        scope=scope(),
    )


def empty_snapshot(sequence, minute, active_scope=None):
    return build_snapshot(
        monitoring_id="temporal-test",
        sequence=sequence,
        observed_at=f"2026-01-01T00:{minute:02d}:00Z",
        target="app.example.test",
        graph=TypedAssetGraph(),
        scope=active_scope or scope(),
    )


def test_stable_host_identity_survives_ip_change_and_keeps_history():
    timeline = TemporalAssetGraph()
    timeline.ingest(snapshot(1, 0), complete=True, scope=scope())
    timeline.ingest(snapshot(2, 1, address="10.2.3.5"), complete=True, scope=scope())
    host = next(
        item
        for item in timeline.to_dict()["subjects"]
        if item["descriptor"].get("value") == "app.example.test"
    )
    assert host["first_seen_sequence"] == 1
    assert host["last_seen_sequence"] == 2
    assert host["status"] == "present"
    assert len(host["history"]) == 2


def test_partial_collection_does_not_infer_disappearance():
    timeline = TemporalAssetGraph()
    timeline.ingest(snapshot(1, 0), complete=True, scope=scope())
    timeline.ingest(empty_snapshot(2, 1), complete=False, scope=scope())
    assert len(timeline.subjects) == 3
    assert all(item["status"] == "present" for item in timeline.subjects.values())


def test_complete_collection_marks_absent_subjects_disappeared_without_deleting():
    timeline = TemporalAssetGraph()
    timeline.ingest(snapshot(1, 0), complete=True, scope=scope())
    result = timeline.ingest(empty_snapshot(2, 1), complete=True, scope=scope())
    assert result["summary"]["disappeared"] == 3
    assert len(timeline.subjects) == 3
    assert all(item["status"] == "disappeared" for item in timeline.subjects.values())


def test_scope_change_requires_a_new_temporal_projection():
    timeline = TemporalAssetGraph()
    timeline.ingest(snapshot(1, 0), complete=True, scope=scope())
    changed = ScopeEnforcer(
        allowed_cidrs=["10.0.0.0/8", "192.0.2.0/24"],
        allowed_domains=["example.test"],
        ports=[443],
    )
    with pytest.raises(ValueError, match="scope changed"):
        timeline.ingest(empty_snapshot(2, 1, changed), complete=True, scope=changed)


def test_exact_latest_replay_is_idempotent_and_conflicting_replay_fails():
    timeline = TemporalAssetGraph()
    first = snapshot(1, 0)
    result = timeline.ingest(first, complete=True, scope=scope())
    assert timeline.ingest(first, complete=True, scope=scope()) == result
    with pytest.raises(ValueError, match="conflicting replay"):
        timeline.ingest(first, complete=False, scope=scope())


def test_disappeared_subject_can_reappear_without_new_identity():
    timeline = TemporalAssetGraph()
    timeline.ingest(snapshot(1, 0), complete=True, scope=scope())
    timeline.ingest(empty_snapshot(2, 1), complete=True, scope=scope())
    result = timeline.ingest(snapshot(3, 2), complete=True, scope=scope())
    assert any(event["kind"] == "subject_reappeared" for event in result["events"])
    assert len(timeline.subjects) == 3


def test_history_and_event_storage_are_bounded():
    timeline = TemporalAssetGraph(max_history_per_subject=2, max_events=3)
    for sequence in range(1, 5):
        timeline.ingest(snapshot(sequence, sequence - 1), complete=True, scope=scope())
    assert all(len(item["history"]) <= 2 for item in timeline.subjects.values())
    assert len(timeline.events) <= 3


@pytest.mark.parametrize(
    "kwargs",
    [
        {"max_events": 0},
        {"max_history_per_subject": True},
    ],
)
def test_invalid_retention_limits_are_rejected(kwargs):
    with pytest.raises(ValueError):
        TemporalAssetGraph(**kwargs)

def test_active_subject_index_tracks_partial_disappearance_and_reappearance():
    timeline = TemporalAssetGraph()
    first = snapshot(1, 0)
    timeline.ingest(first, complete=True, scope=scope())
    all_keys = set(timeline.subjects)
    assert timeline._present_subject_keys == all_keys

    timeline.ingest(empty_snapshot(2, 1), complete=False, scope=scope())
    assert timeline._present_subject_keys == all_keys

    timeline.ingest(empty_snapshot(3, 2), complete=True, scope=scope())
    assert timeline._present_subject_keys == set()
    assert all(
        item["status"] == "disappeared" for item in timeline.subjects.values()
    )

    timeline.ingest(snapshot(4, 3), complete=True, scope=scope())
    assert timeline._present_subject_keys == all_keys
    assert all(item["status"] == "present" for item in timeline.subjects.values())

