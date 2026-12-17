"""Tests for binding verification source IDs to parent graph evidence."""

from __future__ import annotations

from typing import Any

import pytest

from core.scope import ScopeEnforcer
from engine.graph.model import Evidence, TypedAssetGraph
from engine.monitoring import build_snapshot
from engine.verification_lineage import validate_source_observation_ids


def _snapshot(evidence: Evidence, *, sequence: int = 1) -> dict[str, Any]:
    scope = ScopeEnforcer(
        allowed_cidrs=["10.0.0.0/8"],
        allowed_domains=["example.test"],
        ports=[80, 443],
    )
    graph = TypedAssetGraph()
    graph.add_asset("host", "app.example.test", evidence=evidence)
    return build_snapshot(
        monitoring_id="lineage-lab",
        sequence=sequence,
        observed_at="2026-01-01T00:00:00Z",
        target="app.example.test",
        graph=graph,
        scope=scope,
    )


def test_source_id_resolves_to_parent_evidence_and_graph_occurrence():
    evidence = Evidence(
        source="fixture:resolver-a",
        observed_at="2026-01-01T00:00:00Z",
        reference="fixture:observation-1",
        attributes={"answer": "10.0.0.5"},
    )
    snapshot = _snapshot(evidence)

    refs = validate_source_observation_ids(snapshot, [evidence.evidence_id])

    assert refs == [
        {
            "id": evidence.evidence_id,
            "source": "fixture:resolver-a",
            "observed_at": "2026-01-01T00:00:00Z",
            "reference": "fixture:observation-1",
            "occurrences": [
                {
                    "monitoring_id": "lineage-lab",
                    "sequence": 1,
                    "asset_ids": [snapshot["graph"]["assets"][0]["id"]],
                    "relationship_ids": [],
                }
            ],
        }
    ]


def test_source_ids_can_resolve_from_baseline_and_candidate_snapshots():
    baseline_evidence = Evidence(
        source="fixture:baseline-resolver",
        observed_at="2026-01-01T00:00:00Z",
        reference="fixture:baseline-observation",
    )
    candidate_evidence = Evidence(
        source="fixture:candidate-resolver",
        observed_at="2026-01-01T00:01:00Z",
        reference="fixture:candidate-observation",
    )
    baseline = _snapshot(baseline_evidence, sequence=1)
    candidate = _snapshot(candidate_evidence, sequence=2)

    refs = validate_source_observation_ids(
        [baseline, candidate],
        [baseline_evidence.evidence_id, candidate_evidence.evidence_id],
    )

    assert refs[0]["occurrences"][0]["sequence"] == 1
    assert refs[1]["occurrences"][0]["sequence"] == 2


def test_unlinked_source_id_is_rejected():
    evidence = Evidence(
        source="fixture:resolver-a",
        observed_at="2026-01-01T00:00:00Z",
        reference="fixture:observation-1",
    )

    with pytest.raises(ValueError, match="not present in parent baseline/candidate"):
        validate_source_observation_ids(
            _snapshot(evidence), ["ev:not-in-parent-candidate"]
        )


def test_forged_evidence_id_is_rejected():
    evidence = Evidence(
        source="fixture:resolver-a",
        observed_at="2026-01-01T00:00:00Z",
        reference="fixture:observation-1",
    )
    snapshot = _snapshot(evidence)
    snapshot["graph"]["assets"][0]["evidence"][0]["id"] = "ev:forged"

    with pytest.raises(ValueError, match="ID does not match its content"):
        validate_source_observation_ids(snapshot, [evidence.evidence_id])


def test_duplicate_source_ids_are_rejected():
    evidence = Evidence(
        source="fixture:resolver-a",
        observed_at="2026-01-01T00:00:00Z",
        reference="fixture:observation-1",
    )

    with pytest.raises(ValueError, match="must be unique"):
        validate_source_observation_ids(
            _snapshot(evidence), [evidence.evidence_id, evidence.evidence_id]
        )
