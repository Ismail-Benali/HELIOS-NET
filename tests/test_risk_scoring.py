"""Regression tests for explainable risk scoring."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from engine.anomalies import BehavioralAnomalyEngine
from engine.risk import DEFAULT_CONFIDENCE, RiskScorer
from engine.verdict import Rule


def test_empty_finding_has_zero_low_score_and_no_factors():
    result = RiskScorer().assess({"module": "discovery"}).to_dict()
    assert result["score"] == 0
    assert result["severity"] == "low"
    assert result["factors"] == []


def test_score_is_deterministic_and_explains_each_matched_rule():
    finding = {
        "module": "discovery",
        "host": "192.0.2.10",
        "port": 23,
        "service": "telnet",
        "open": True,
        "confidence": 1.0,
    }
    first = RiskScorer().assess(finding).to_dict()
    assert first == RiskScorer().assess(finding).to_dict()
    assert first["score"] == 90
    assert first["severity"] == "critical"
    assert {factor["rule"] for factor in first["factors"]} == {
        "open_service",
        "plaintext_telnet_risk",
    }
    assert first["evidence"]["host"] == "192.0.2.10"
    assert "port" in first["factors"][0]["evidence_refs"]


def test_missing_confidence_uses_documented_default():
    result = RiskScorer().assess({"port": 23, "service": "telnet"}).to_dict()
    assert result["confidence"] == DEFAULT_CONFIDENCE
    assert result["score"] == 72


def test_custom_rules_are_supported():
    rule = Rule(
        name="observed_tls_issue",
        weight=0.8,
        test=lambda finding: finding.get("tls_issue") is True,
        note="TLS evidence explicitly records an issue.",
    )
    result = (
        RiskScorer([rule])
        .assess(
            {
                "tls_issue": True,
                "host": "example.test",
                "confidence": 1.0,
            }
        )
        .to_dict()
    )
    assert result["score"] == 80
    assert result["severity"] == "high"
    assert result["factors"][0]["evidence_refs"] == ["host"]


@pytest.mark.parametrize("confidence", [-0.1, 1.1, float("nan"), "unknown"])
def test_invalid_confidence_is_rejected(confidence):
    with pytest.raises(ValueError):
        RiskScorer().assess({"confidence": confidence})


def test_invalid_rule_weight_is_rejected_when_rule_matches():
    scorer = RiskScorer([Rule(name="invalid", weight=1.5, test=lambda finding: True)])
    with pytest.raises(ValueError, match="weight"):
        scorer.assess({"host": "example.test"})


def test_duplicate_rule_names_are_rejected():
    rule = Rule(name="same", weight=0.2, test=lambda finding: True)
    with pytest.raises(ValueError, match="unique"):
        RiskScorer([rule, rule])


def _anomaly_payload(*, target="192.0.2.10", evidence_refs=None):
    refs = evidence_refs or ["ev-flap-a", "ev-flap-b", "ev-flap-c"]
    anomaly = {
        "id": "anomaly:flapping-001",
        "rule": "service_state_flapping",
        "target": target,
        "port": 443,
        "protocol": "tcp",
        "score": 65,
        "severity": "medium",
        "confidence": 0.8,
        "rationale": "Endpoint state changed repeatedly.",
        "evidence_refs": refs,
        "analysis_version": "1.0",
    }
    return {"schema_version": "1.0", "anomalies": [anomaly]}


def test_anomaly_factor_is_integrated_with_original_evidence_provenance():
    finding = {
        "host": "192.0.2.10",
        "port": 443,
        "protocol": "tcp",
        "confidence": 1.0,
    }
    result = RiskScorer([]).assess(finding, anomaly_result=_anomaly_payload()).to_dict()
    assert result["score"] == 52
    assert result["severity"] == "medium"
    factor = result["factors"][0]
    assert factor["rule"] == "behavioral_anomaly:service_state_flapping"
    assert factor["anomaly_ids"] == ["anomaly:flapping-001"]
    assert factor["analysis_version"] == "1.0"
    assert factor["signal_severity"] == "medium"
    assert factor["evidence_refs"] == ["ev-flap-a", "ev-flap-b", "ev-flap-c"]


def test_duplicate_anomaly_records_do_not_inflate_risk():
    payload = _anomaly_payload()
    payload["anomalies"].append(dict(payload["anomalies"][0]))
    scorer = RiskScorer([])
    finding = {"host": "192.0.2.10", "port": 443, "protocol": "tcp"}
    first = scorer.assess(finding, anomaly_result=payload).to_dict()
    second = scorer.assess(finding, anomaly_result=payload).to_dict()
    assert first == second
    assert len(first["factors"]) == 1
    assert first["score"] == 52


def test_same_rule_and_evidence_are_deduplicated_even_with_distinct_ids():
    payload = _anomaly_payload()
    duplicate = dict(payload["anomalies"][0], id="anomaly:duplicate-id")
    payload["anomalies"].append(duplicate)
    result = (
        RiskScorer([])
        .assess(
            {"host": "192.0.2.10", "port": 443, "protocol": "tcp"},
            anomaly_result=payload,
        )
        .to_dict()
    )
    assert len(result["factors"]) == 1


def test_anomalies_for_other_endpoints_do_not_affect_finding_score():
    result = (
        RiskScorer([])
        .assess(
            {"host": "192.0.2.11", "port": 443, "protocol": "tcp"},
            anomaly_result=_anomaly_payload(),
        )
        .to_dict()
    )
    assert result["score"] == 0
    assert result["factors"] == []


def test_anomaly_matching_requires_explicit_protocol():
    result = (
        RiskScorer([])
        .assess(
            {"host": "192.0.2.10", "port": 443},
            anomaly_result=_anomaly_payload(),
        )
        .to_dict()
    )
    assert result["score"] == 0
    assert result["factors"] == []


def test_anomaly_payload_schema_is_version_checked():
    with pytest.raises(ValueError, match="schema_version"):
        RiskScorer([]).assess(
            {"host": "192.0.2.10", "port": 443, "protocol": "tcp"},
            anomaly_result={"schema_version": "2.0", "anomalies": []},
        )


def test_legacy_finding_only_factor_shape_is_unchanged():
    result = RiskScorer([]).assess({"host": "192.0.2.10"}).to_dict()
    assert result["factors"] == []
    assert set(result) == {
        "score",
        "severity",
        "confidence",
        "factors",
        "evidence",
        "scoring_version",
    }


def test_risk_scorer_accepts_real_anomaly_engine_output():
    fixture_path = (
        Path(__file__).parent / "fixtures" / "behavioral_anomalies" / "flapping.json"
    )
    observations = json.loads(fixture_path.read_text(encoding="utf-8"))
    anomaly_result = BehavioralAnomalyEngine().analyze(observations)
    finding = {
        "host": "API.EXAMPLE.TEST.",
        "port": 443,
        "protocol": "TCP",
        "confidence": 1.0,
    }

    result = RiskScorer([]).assess(finding, anomaly_result=anomaly_result).to_dict()

    assert result["score"] == 52
    assert result["factors"][0]["evidence_refs"] == [
        "ev-flap-1",
        "ev-flap-2",
        "ev-flap-3",
    ]


def test_assess_all_batch_index_matches_repeated_single_assessments():
    scorer = RiskScorer()
    findings = [
        {"host": "192.0.2.10", "port": 443, "protocol": "tcp", "confidence": 0.9},
        {"target": "API.EXAMPLE.TEST.", "port": 443, "protocol": "TCP"},
        {"ip": "192.0.2.11", "port": 443, "protocol": "tcp"},
        {"host": "192.0.2.10", "port": 53, "protocol": "udp"},
        {"host": "192.0.2.10", "port": 443},
    ]
    first = _anomaly_payload()
    second = dict(
        first["anomalies"][0],
        id="anomaly:other-endpoint",
        target="api.example.test",
        rule="tls_configuration_change",
        score=42,
        evidence_refs=["ev-tls-1"],
    )
    third = dict(
        first["anomalies"][0],
        id="anomaly:other-host",
        target="192.0.2.11",
        score=35,
        evidence_refs=["ev-other-1"],
    )
    payload = {
        "schema_version": "1.0",
        "anomalies": [third, second, first["anomalies"][0]],
    }
    expected = [
        scorer.assess(finding, anomaly_result=payload).to_dict() for finding in findings
    ]
    actual = [
        item.to_dict() for item in scorer.assess_all(findings, anomaly_result=payload)
    ]
    assert actual == expected


def test_assess_all_builds_anomaly_index_once(monkeypatch):
    scorer = RiskScorer([])
    findings = [
        {"host": f"node-{index}.example.test", "port": 443, "protocol": "tcp"}
        for index in range(20)
    ]
    payload = {
        "schema_version": "1.0",
        "anomalies": [
            dict(
                _anomaly_payload()["anomalies"][0],
                id=f"anomaly:{index}",
                target=f"node-{index}.example.test",
            )
            for index in range(20)
        ],
    }
    original = scorer._build_anomaly_index
    calls = 0

    def counted(anomalies):
        nonlocal calls
        calls += 1
        return original(anomalies)

    monkeypatch.setattr(scorer, "_build_anomaly_index", counted)
    results = scorer.assess_all(findings, anomaly_result=payload)
    assert calls == 1
    assert len(results) == len(findings)
    assert all(result.factors for result in results)


def test_batch_index_keeps_malformed_unmatched_payloads_non_actionable():
    payload = _anomaly_payload()
    unmatched = dict(
        payload["anomalies"][0],
        id="anomaly:unmatched-malformed-score",
        target="192.0.2.99",
        score=float("nan"),
    )
    payload["anomalies"].append(unmatched)
    results = RiskScorer([]).assess_all(
        [{"host": "192.0.2.10", "port": 443, "protocol": "tcp"}],
        anomaly_result=payload,
    )
    assert len(results[0].factors) == 1


def test_batch_index_rejects_malformed_matching_anomaly():
    payload = _anomaly_payload()
    payload["anomalies"][0]["score"] = float("nan")
    with pytest.raises(ValueError, match="score"):
        RiskScorer([]).assess_all(
            [{"host": "192.0.2.10", "port": 443, "protocol": "tcp"}],
            anomaly_result=payload,
        )


def test_batch_index_does_not_validate_anomaly_records_without_matchable_findings():
    payload = {
        "schema_version": "1.0",
        "anomalies": [{"not": "a valid anomaly record"}],
    }
    results = RiskScorer([]).assess_all(
        [{"host": "192.0.2.10", "port": 443}],
        anomaly_result=payload,
    )
    assert results[0].score == 0


def test_assess_all_without_anomaly_payload_keeps_legacy_behavior():
    findings = [{"host": "192.0.2.10", "port": 23}, {"service": "telnet"}]
    scorer = RiskScorer()
    assert [item.to_dict() for item in scorer.assess_all(findings)] == [
        scorer.assess(finding).to_dict() for finding in findings
    ]
