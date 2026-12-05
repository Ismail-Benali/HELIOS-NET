"""Tests for deterministic, conservative evidence correlation."""

from __future__ import annotations

import json

import pytest

from engine.evidence_correlation import EvidenceCorrelationEngine
from engine.graph.model import Evidence, TypedAssetGraph


def _evidence(
    source: str,
    observed_at: str,
    *,
    reference: str,
    attributes: dict,
) -> Evidence:
    return Evidence(
        source=source,
        observed_at=observed_at,
        reference=reference,
        attributes=attributes,
    )


def test_cross_source_observations_corroborate_same_canonical_asset():
    graph = TypedAssetGraph()
    graph.add_asset(
        "host",
        "APP.EXAMPLE.TEST.",
        evidence=_evidence(
            "http-probe",
            "2026-12-05T12:00:00Z",
            reference="campaign:one",
            attributes={"port": 443, "state": "open"},
        ),
    )
    graph.add_asset(
        "host",
        "app.example.test",
        evidence=_evidence(
            "tls-probe",
            "2026-12-05T12:02:00Z",
            reference="campaign:two",
            attributes={"port": 443, "state": "open"},
        ),
    )

    result = EvidenceCorrelationEngine().correlate(graph)
    subject = result["correlations"][0]
    assert subject["subject"]["value"] == "app.example.test"
    assert len(subject["evidence"]) == 2
    assert subject["links"][0]["kind"] == "cross_source_corroboration"
    assert subject["links"][0]["attribute_keys"] == ["port", "state"]
    assert {item["source"] for item in subject["evidence"]} == {
        "http-probe",
        "tls-probe",
    }


def test_conflicting_observations_remain_visible():
    graph = TypedAssetGraph()
    graph.add_asset(
        "host",
        "app.example.test",
        evidence=_evidence(
            "collector-a",
            "2026-12-05T12:00:00Z",
            reference="campaign:a",
            attributes={"state": "open"},
        ),
    )
    graph.add_asset(
        "host",
        "app.example.test",
        evidence=_evidence(
            "collector-b",
            "2026-12-05T12:00:00+00:00",
            reference="campaign:b",
            attributes={"state": "closed"},
        ),
    )

    result = EvidenceCorrelationEngine().correlate(graph)
    link = result["correlations"][0]["links"][0]
    assert link["kind"] == "conflicting_observations"
    assert link["attribute_keys"] == ["state"]
    assert len(result["correlations"][0]["evidence"]) == 2


def test_exact_evidence_reuse_is_reported_without_mutating_sources():
    graph = TypedAssetGraph()
    shared = _evidence(
        "dns",
        "2026-12-05T12:00:00Z",
        reference="campaign:shared",
        attributes={"record_type": "A", "value": "192.0.2.10"},
    )
    graph.add_asset("domain", "example.test", evidence=shared)
    graph.add_asset("ip", "192.0.2.10", evidence=shared)

    before = graph.to_json()
    result = EvidenceCorrelationEngine().correlate(graph)

    assert graph.to_json() == before
    assert len(result["exact_duplicates"]) == 1
    assert result["exact_duplicates"][0]["evidence_ref"] == shared.evidence_id
    assert len(result["exact_duplicates"][0]["occurrences"]) == 2


def test_same_hostname_across_different_asset_types_is_not_a_false_join():
    graph = TypedAssetGraph()
    graph.add_asset(
        "host",
        "app.example.test",
        evidence=_evidence(
            "collector-a",
            "2026-12-05T12:00:00Z",
            reference="one",
            attributes={"banner": "same"},
        ),
    )
    graph.add_asset(
        "domain",
        "app.example.test",
        evidence=_evidence(
            "collector-b",
            "2026-12-05T12:00:30Z",
            reference="two",
            attributes={"banner": "same"},
        ),
    )

    result = EvidenceCorrelationEngine().correlate(graph)
    assert len(result["correlations"]) == 2
    assert all(item["links"] == [] for item in result["correlations"])


def test_same_source_does_not_count_as_independent_corroboration():
    graph = TypedAssetGraph()
    for reference, timestamp in [
        ("first", "2026-12-05T12:00:00Z"),
        ("second", "2026-12-05T12:01:00Z"),
    ]:
        graph.add_asset(
            "host",
            "app.example.test",
            evidence=_evidence(
                "same-collector",
                timestamp,
                reference=reference,
                attributes={"port": 443},
            ),
        )

    result = EvidenceCorrelationEngine().correlate(graph)
    assert result["correlations"][0]["links"] == []


def test_time_window_is_enforced_and_output_is_idempotent():
    graph = TypedAssetGraph()
    for source, timestamp, reference in [
        ("collector-a", "2026-12-05T12:00:00Z", "a"),
        ("collector-b", "2026-12-05T12:10:00Z", "b"),
    ]:
        graph.add_asset(
            "host",
            "app.example.test",
            evidence=_evidence(
                source,
                timestamp,
                reference=reference,
                attributes={"port": 443},
            ),
        )

    engine = EvidenceCorrelationEngine()
    first = engine.correlate(graph, window_seconds=60)
    second = engine.correlate(graph, window_seconds=60)
    assert first == second
    assert first["correlations"][0]["links"] == []
    assert json.loads(json.dumps(first))["schema_version"] == "1.0"


def test_correlation_is_independent_of_graph_insertion_order():
    def build(reverse: bool) -> TypedAssetGraph:
        graph = TypedAssetGraph()
        items = [
            ("host", "app.example.test", "collector-a", "2026-12-05T12:00:00Z", "a"),
            ("domain", "example.test", "collector-b", "2026-12-05T12:00:30Z", "b"),
        ]
        for kind, value, source, timestamp, reference in (
            reversed(items) if reverse else items
        ):
            graph.add_asset(
                kind,
                value,
                evidence=_evidence(
                    source,
                    timestamp,
                    reference=reference,
                    attributes={"value": "stable"},
                ),
            )
        return graph

    engine = EvidenceCorrelationEngine()
    assert engine.correlate(build(False)) == engine.correlate(build(True))


@pytest.mark.parametrize("window", [-1, 2.5, True, 2_592_001])
def test_invalid_time_window_is_rejected(window):
    with pytest.raises(ValueError, match="window_seconds"):
        EvidenceCorrelationEngine().correlate(TypedAssetGraph(), window_seconds=window)
