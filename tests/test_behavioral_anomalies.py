"""Tests for deterministic, evidence-backed behavioral anomaly analysis."""

from __future__ import annotations

import json
import socket
from pathlib import Path

import pytest

from core.scope import ScopeEnforcer, ScopeError
from engine.anomalies import (
    BehavioralAnomalyEngine,
    observations_from_graph,
)
from engine.graph.model import Evidence, TypedAssetGraph
from engine.scanner import Scanner
from engine.verdict import Rule

FIXTURES = Path(__file__).parent / "fixtures" / "behavioral_anomalies"


def fixture(name: str) -> dict:
    return json.loads((FIXTURES / name).read_text(encoding="utf-8"))


def test_normal_fixture_does_not_produce_anomalies():
    result = BehavioralAnomalyEngine().analyze(fixture("normal.json"))
    assert result["observations_analyzed"] == 3
    assert result["observations_skipped"] == 0
    assert result["anomalies"] == []


def test_flapping_fixture_produces_explainable_deterministic_anomaly():
    payload = fixture("flapping.json")
    engine = BehavioralAnomalyEngine()
    first = engine.analyze(payload)
    second = engine.analyze(payload)

    assert first == second
    assert len(first["anomalies"]) == 1
    anomaly = first["anomalies"][0]
    assert anomaly["rule"] == "service_state_flapping"
    assert anomaly["score"] == 65
    assert anomaly["severity"] == "medium"
    assert anomaly["confidence"] == 0.8
    assert anomaly["rationale"]
    assert anomaly["severity_rationale"] == "Medium: score is between 40 and 69."
    assert anomaly["confidence_rationale"]
    assert anomaly["evidence_refs"] == [
        "ev-flap-1",
        "ev-flap-2",
        "ev-flap-3",
    ]


def test_incomplete_fixture_is_skipped_with_diagnostics_not_guessed():
    result = BehavioralAnomalyEngine().analyze(fixture("incomplete.json"))
    assert result["observations_analyzed"] == 1
    assert result["observations_skipped"] == 2
    assert result["anomalies"] == []
    assert [item["index"] for item in result["diagnostics"]] == [1, 2]
    assert all(item["reason"] for item in result["diagnostics"])


def test_contradictory_fixture_is_reported_with_both_evidence_refs():
    result = BehavioralAnomalyEngine().analyze(fixture("contradictory.json"))
    assert len(result["anomalies"]) == 1
    anomaly = result["anomalies"][0]
    assert anomaly["rule"] == "contradictory_endpoint_observations"
    assert anomaly["severity"] == "high"
    assert anomaly["evidence_refs"] == [
        "ev-conflict-closed",
        "ev-conflict-open",
    ]


def test_exact_duplicate_observations_do_not_inflate_evidence():
    payload = fixture("flapping.json")
    payload["observations"].append(dict(payload["observations"][0]))
    result = BehavioralAnomalyEngine().analyze(payload)
    assert result["observations_received"] == 4
    assert result["observations_analyzed"] == 3
    assert len(result["anomalies"][0]["evidence_refs"]) == 3


def test_timestamp_offsets_are_normalized_before_comparison():
    payload = {
        "schema_version": "1.0",
        "observations": [
            {
                "target": "192.0.2.10",
                "port": 443,
                "protocol": "tcp",
                "service": "https",
                "state": "open",
                "observed_at": "2026-12-01T10:00:00Z",
                "source": "probe-a",
                "evidence_ref": "ev-a",
            },
            {
                "target": "192.0.2.10",
                "port": 443,
                "protocol": "tcp",
                "service": "https",
                "state": "closed",
                "observed_at": "2026-12-01T12:00:00+02:00",
                "source": "probe-b",
                "evidence_ref": "ev-b",
            },
        ],
    }
    result = BehavioralAnomalyEngine().analyze(payload)
    assert result["anomalies"][0]["rule"] == "contradictory_endpoint_observations"


def test_input_schema_version_is_required():
    with pytest.raises(ValueError, match="schema_version"):
        BehavioralAnomalyEngine().analyze({"observations": []})


def test_malformed_hostname_is_skipped_instead_of_becoming_an_empty_target():
    payload = {
        "schema_version": "1.0",
        "observations": [
            {
                "target": ".",
                "port": 443,
                "protocol": "tcp",
                "service": "https",
                "state": "open",
                "observed_at": "2026-12-01T10:00:00Z",
                "source": "asset-discovery",
                "evidence_ref": "ev-invalid-target",
            }
        ],
    }
    result = BehavioralAnomalyEngine().analyze(payload)
    assert result["observations_analyzed"] == 0
    assert result["observations_skipped"] == 1


def test_custom_existing_rule_contract_can_be_used():
    custom = Rule(
        name="operator_defined_signal",
        weight=0.4,
        test=lambda group: len(group["observations"]) >= 2,
        note="Operator-defined deterministic test rule.",
    )
    result = BehavioralAnomalyEngine([custom]).analyze(fixture("normal.json"))
    assert [item["rule"] for item in result["anomalies"]] == ["operator_defined_signal"]
    assert result["anomalies"][0]["evidence_refs"] == [
        "ev-normal-1",
        "ev-normal-2",
        "ev-normal-3",
    ]


def test_duplicate_rule_names_are_rejected():
    rule = Rule(name="duplicate", weight=0.5, test=lambda group: True)
    with pytest.raises(ValueError, match="unique"):
        BehavioralAnomalyEngine([rule, rule])


def test_graph_adapter_reuses_typed_asset_evidence_without_network_calls():
    graph = TypedAssetGraph()
    host = graph.add_asset("host", "API.EXAMPLE.TEST.")
    service = graph.add_asset(
        "service",
        "tcp/443/https",
        metadata={"protocol": "tcp", "port": 443, "name": "https"},
    )
    for day, state in ((1, True), (2, False), (3, True)):
        evidence = Evidence(
            source="asset-discovery",
            observed_at=f"2026-12-0{day}T10:00:00Z",
            reference="campaign:test",
            attributes={"open": state, "port": 443, "service": "https"},
        )
        graph.add_relationship(host, service, "hosts_service", evidence=evidence)

    payload = observations_from_graph(graph)
    assert payload["schema_version"] == "1.0"
    result = BehavioralAnomalyEngine().analyze(payload)
    assert result["anomalies"][0]["rule"] == "service_state_flapping"
    assert len(result["anomalies"][0]["evidence_refs"]) == 3


def test_discovery_graph_evidence_preserves_open_state_for_adapter():
    from modules.discovery.graph_ingest import ingest_discovery_summary

    graph, skipped = ingest_discovery_summary(
        {
            "findings": [
                {
                    "module": "asset",
                    "host": "api.example.test",
                    "ip": "192.0.2.10",
                    "port": 443,
                    "open": True,
                    "service": "https",
                }
            ]
        },
        observed_at="2026-12-01T10:00:00Z",
    )
    assert skipped == 0
    payload = observations_from_graph(graph)
    assert payload["observations"][0]["state"] == "open"


def test_out_of_scope_target_is_rejected_before_socket_creation(monkeypatch):
    def forbidden_socket(*args, **kwargs):
        raise AssertionError(
            "socket creation must not occur for an out-of-scope target"
        )

    monkeypatch.setattr(socket, "socket", forbidden_socket)
    scope = ScopeEnforcer(allowed_cidrs=["192.0.2.0/24"], ports=[443])
    with pytest.raises(ScopeError, match="outside the authorized scope"):
        Scanner.tcp_probe("203.0.113.8", 443, scope=scope)


def test_unknown_state_is_not_promoted_to_open_or_closed():
    payload = {
        "schema_version": "1.0",
        "observations": [
            {
                "target": "api.example.test",
                "port": 443,
                "protocol": "tcp",
                "service": "https",
                "state": "unknown",
                "observed_at": "2026-12-01T10:00:00Z",
                "source": "asset-discovery",
                "evidence_ref": "ev-unknown",
            }
        ],
    }
    result = BehavioralAnomalyEngine().analyze(payload)
    assert result["anomalies"] == []
    assert result["observations_analyzed"] == 1
