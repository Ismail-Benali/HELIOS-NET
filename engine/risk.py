"""Explainable, evidence-backed risk scoring for HELIOS-NET.

This scorer is a deterministic prioritisation heuristic, not a CVSS calculator
or a claim that a vulnerability has been exploited. It consumes existing
VerdictEngine rules and preserves the rule-level explanation in every result.
"""

from __future__ import annotations

import ipaddress
import json
import math
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Any

from engine.verdict import Rule, default_rules

SCORING_VERSION = "1.0"
DEFAULT_CONFIDENCE = 0.75
DEFAULT_EVIDENCE_FIELDS = (
    "host",
    "ip",
    "target",
    "port",
    "service",
    "version",
    "status",
    "finding_note",
)


@dataclass(frozen=True)
class RiskFactor:
    """One matched rule and the evidence that supports it."""

    rule: str
    weight: float
    confidence: float
    contribution: float
    note: str
    evidence_refs: tuple[str, ...]
    anomaly_ids: tuple[str, ...] = ()
    analysis_version: str | None = None
    signal_severity: str | None = None

    def to_dict(self) -> dict[str, Any]:
        result = {
            "rule": self.rule,
            "weight": round(self.weight, 3),
            "confidence": round(self.confidence, 3),
            "contribution": round(self.contribution, 4),
            "note": self.note,
            "evidence_refs": list(self.evidence_refs),
        }
        # Optional provenance fields are emitted only for anomaly-derived factors,
        # preserving the serialized shape of legacy finding-only assessments.
        if self.anomaly_ids:
            result["anomaly_ids"] = list(self.anomaly_ids)
            result["analysis_version"] = self.analysis_version
            result["signal_severity"] = self.signal_severity
        return result


@dataclass(frozen=True)
class RiskAssessment:
    """Stable risk result with traceable factors."""

    score: int
    severity: str
    confidence: float
    factors: tuple[RiskFactor, ...]
    evidence: dict[str, Any]
    scoring_version: str = SCORING_VERSION

    def to_dict(self) -> dict[str, Any]:
        return {
            "score": self.score,
            "severity": self.severity,
            "confidence": round(self.confidence, 3),
            "factors": [factor.to_dict() for factor in self.factors],
            "evidence": dict(self.evidence),
            "scoring_version": self.scoring_version,
        }


class RiskScorer:
    """Score findings with bounded noisy-OR aggregation of matched rules.

    Rule weights and confidence values are in [0, 1]. A finding without an
    explicit confidence value uses DEFAULT_CONFIDENCE (0.75).
    """

    def __init__(
        self,
        rules: Iterable[Rule] | None = None,
        *,
        evidence_fields: Iterable[str] = DEFAULT_EVIDENCE_FIELDS,
        default_confidence: float = DEFAULT_CONFIDENCE,
    ) -> None:
        self._rules = tuple(default_rules() if rules is None else rules)
        self._evidence_fields = tuple(dict.fromkeys(evidence_fields))
        self._default_confidence = self._unit_interval(
            default_confidence, "default_confidence"
        )
        names = [rule.name for rule in self._rules]
        if len(names) != len(set(names)):
            raise ValueError("risk rule names must be unique")

    @staticmethod
    def _unit_interval(value: Any, name: str) -> float:
        try:
            number = float(value)
        except (TypeError, ValueError) as exc:
            raise ValueError(f"{name} must be a finite number in [0, 1]") from exc
        if not math.isfinite(number) or not 0.0 <= number <= 1.0:
            raise ValueError(f"{name} must be a finite number in [0, 1]")
        return number

    @staticmethod
    def _severity(score: int) -> str:
        if score >= 85:
            return "critical"
        if score >= 70:
            return "high"
        if score >= 40:
            return "medium"
        return "low"

    @staticmethod
    def _canonical_target(value: Any) -> str | None:
        if not isinstance(value, str) or not value.strip():
            return None
        raw = value.strip().rstrip(".")
        if not raw:
            return None
        try:
            return ipaddress.ip_address(raw).compressed
        except ValueError:
            try:
                return raw.encode("idna").decode("ascii").lower()
            except UnicodeError:
                return None

    @staticmethod
    def _validate_anomaly_result(anomaly_result: dict[str, Any]) -> list[Any]:
        if not isinstance(anomaly_result, dict):
            raise TypeError("anomaly_result must be a dictionary")
        if anomaly_result.get("schema_version") != "1.0":
            raise ValueError("unsupported anomaly result schema_version")
        anomalies = anomaly_result.get("anomalies")
        if not isinstance(anomalies, list):
            raise ValueError("anomaly_result.anomalies must be a list")
        return anomalies

    def _finding_endpoint_key(
        self, finding: dict[str, Any]
    ) -> tuple[str, int, str] | None:
        target_value = finding.get("target") or finding.get("host") or finding.get("ip")
        target = self._canonical_target(target_value)
        port = finding.get("port")
        protocol = finding.get("protocol")
        if (
            target is None
            or isinstance(port, bool)
            or not isinstance(port, int)
            or not 1 <= port <= 65535
            or not isinstance(protocol, str)
            or protocol.strip().lower() not in {"tcp", "udp"}
        ):
            return None
        return target, port, protocol.strip().lower()

    def _build_anomaly_index(
        self, anomalies: list[Any]
    ) -> dict[tuple[str, int, str], tuple[dict[str, Any], ...]]:
        """Validate endpoint identity once and retain deterministic candidate order."""
        ordered_anomalies = sorted(
            anomalies,
            key=lambda item: (
                json.dumps(item, sort_keys=True, separators=(",", ":"), default=str)
                if isinstance(item, dict)
                else repr(item)
            ),
        )
        grouped: dict[tuple[str, int, str], list[dict[str, Any]]] = {}
        required = (
            "id",
            "rule",
            "target",
            "port",
            "protocol",
            "score",
            "severity",
            "confidence",
            "evidence_refs",
            "analysis_version",
        )
        for anomaly in ordered_anomalies:
            if not isinstance(anomaly, dict):
                raise ValueError("each anomaly must be an object")
            missing = [key for key in required if key not in anomaly]
            if missing:
                raise ValueError(
                    "anomaly is missing required fields: " + ", ".join(missing)
                )
            anomaly_id = anomaly["id"]
            rule_name = anomaly["rule"]
            if not isinstance(anomaly_id, str) or not anomaly_id.strip():
                raise ValueError("anomaly id must be a non-empty string")
            if not isinstance(rule_name, str) or not rule_name.strip():
                raise ValueError("anomaly rule must be a non-empty string")
            target = self._canonical_target(anomaly["target"])
            port = anomaly["port"]
            protocol = anomaly["protocol"]
            if (
                target is None
                or isinstance(port, bool)
                or not isinstance(port, int)
                or not 1 <= port <= 65535
                or not isinstance(protocol, str)
                or protocol.strip().lower() not in {"tcp", "udp"}
            ):
                continue
            grouped.setdefault((target, port, protocol.strip().lower()), []).append(
                anomaly
            )
        return {key: tuple(records) for key, records in grouped.items()}

    def _anomaly_factors_from_candidates(
        self, candidates: Iterable[dict[str, Any]]
    ) -> list[RiskFactor]:
        factors: list[RiskFactor] = []
        seen_ids: set[str] = set()
        seen_rule_evidence: set[tuple[str, tuple[str, ...]]] = set()
        for anomaly in candidates:
            score = anomaly["score"]
            if (
                isinstance(score, bool)
                or not isinstance(score, (int, float))
                or not 0 <= score <= 100
                or not math.isfinite(score)
            ):
                raise ValueError("anomaly score must be a finite number in [0, 100]")
            confidence = self._unit_interval(
                anomaly["confidence"], "anomaly confidence"
            )
            refs = anomaly["evidence_refs"]
            if (
                not isinstance(refs, list)
                or not refs
                or any(not isinstance(ref, str) or not ref.strip() for ref in refs)
            ):
                raise ValueError(
                    "anomaly evidence_refs must be a non-empty list of strings"
                )
            evidence_refs = tuple(sorted(set(ref.strip() for ref in refs)))
            anomaly_id = anomaly["id"]
            rule_name = anomaly["rule"]
            identity = (rule_name, evidence_refs)
            if anomaly_id in seen_ids or identity in seen_rule_evidence:
                continue
            seen_ids.add(anomaly_id)
            seen_rule_evidence.add(identity)
            weight = float(score) / 100.0
            contribution = weight * confidence
            if contribution <= 0:
                continue
            severity = anomaly["severity"]
            analysis_version = anomaly["analysis_version"]
            if not isinstance(severity, str) or not isinstance(analysis_version, str):
                raise ValueError(
                    "anomaly severity and analysis_version must be strings"
                )
            factors.append(
                RiskFactor(
                    rule=f"behavioral_anomaly:{rule_name}",
                    weight=weight,
                    confidence=confidence,
                    contribution=contribution,
                    note=str(anomaly.get("rationale", "Behavioral anomaly detected.")),
                    evidence_refs=evidence_refs,
                    anomaly_ids=(anomaly_id,),
                    analysis_version=analysis_version,
                    signal_severity=severity,
                )
            )
        return factors

    def _anomaly_factors(
        self, finding: dict[str, Any], anomaly_result: dict[str, Any]
    ) -> list[RiskFactor]:
        anomalies = self._validate_anomaly_result(anomaly_result)
        key = self._finding_endpoint_key(finding)
        if key is None:
            return []
        index = self._build_anomaly_index(anomalies)
        return self._anomaly_factors_from_candidates(index.get(key, ()))

    def assess(
        self,
        finding: dict[str, Any],
        *,
        anomaly_result: dict[str, Any] | None = None,
    ) -> RiskAssessment:
        return self._assess(finding, anomaly_result=anomaly_result)

    def _assess(
        self,
        finding: dict[str, Any],
        *,
        anomaly_result: dict[str, Any] | None = None,
        anomaly_index: dict[tuple[str, int, str], tuple[dict[str, Any], ...]]
        | None = None,
    ) -> RiskAssessment:
        if not isinstance(finding, dict):
            raise TypeError("finding must be a dictionary")
        confidence = self._unit_interval(
            finding.get("confidence", self._default_confidence), "confidence"
        )
        evidence = {
            key: finding[key]
            for key in self._evidence_fields
            if key in finding and isinstance(finding[key], (str, int, float, bool))
        }
        factors: list[RiskFactor] = []
        for rule in self._rules:
            if not rule.applies(finding):
                continue
            weight = self._unit_interval(rule.weight, f"rule {rule.name} weight")
            contribution = weight * confidence
            if contribution <= 0:
                continue
            refs = tuple(key for key in self._evidence_fields if key in evidence)
            factors.append(
                RiskFactor(
                    rule=rule.name,
                    weight=weight,
                    confidence=confidence,
                    contribution=contribution,
                    note=rule.note,
                    evidence_refs=refs,
                )
            )

        if anomaly_result is not None:
            if anomaly_index is None:
                factors.extend(self._anomaly_factors(finding, anomaly_result))
            else:
                key = self._finding_endpoint_key(finding)
                if key is not None:
                    factors.extend(
                        self._anomaly_factors_from_candidates(
                            anomaly_index.get(key, ())
                        )
                    )

        # A bounded heuristic, not a calibrated probability.
        remaining = 1.0
        for factor in factors:
            remaining *= 1.0 - factor.contribution
        score = round((1.0 - remaining) * 100)
        return RiskAssessment(
            score=score,
            severity=self._severity(score),
            confidence=confidence,
            factors=tuple(factors),
            evidence=evidence,
        )

    def assess_all(
        self,
        findings: Iterable[dict[str, Any]],
        *,
        anomaly_result: dict[str, Any] | None = None,
    ) -> list[RiskAssessment]:
        batch = list(findings)
        if anomaly_result is None:
            return [self.assess(finding) for finding in batch]

        anomalies = self._validate_anomaly_result(anomaly_result)
        has_endpoint = any(
            isinstance(finding, dict)
            and self._finding_endpoint_key(finding) is not None
            for finding in batch
        )
        # Missing endpoint identity means no anomaly factor. Do not validate
        # individual anomaly records unless at least one finding can match.
        anomaly_index = self._build_anomaly_index(anomalies) if has_endpoint else {}
        return [
            self._assess(
                finding,
                anomaly_result=anomaly_result,
                anomaly_index=anomaly_index,
            )
            for finding in batch
        ]
