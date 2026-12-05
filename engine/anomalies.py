"""Deterministic, evidence-backed analysis of repeated service observations.

This module is deliberately offline. It consumes observations already collected
inside an authorized campaign; it never resolves names, opens sockets, mutates
targets, or makes vulnerability/exploitation claims.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import re
from collections import defaultdict
from datetime import UTC, datetime
from typing import Any

from engine.verdict import Rule

INPUT_SCHEMA_VERSION = "1.0"
OUTPUT_SCHEMA_VERSION = "1.0"
ANALYSIS_VERSION = "1.0"
DEFAULT_CONFIDENCE = 0.8
_ALLOWED_STATES = frozenset({"open", "closed", "unknown"})
_REQUIRED_FIELDS = (
    "target",
    "port",
    "protocol",
    "service",
    "state",
    "observed_at",
    "source",
    "evidence_ref",
)


def _canonical_json(value: Any) -> str:
    return json.dumps(
        value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), default=str
    )


def _timestamp(value: Any) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError("observed_at must be a non-empty ISO-8601 timestamp")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ValueError("observed_at must be an ISO-8601 timestamp") from exc
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise ValueError("observed_at must include a timezone")
    return (
        parsed.astimezone(UTC).isoformat(timespec="microseconds").replace("+00:00", "Z")
    )


def _target(value: Any) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError("target must be a non-empty string")
    raw = value.strip().rstrip(".")
    if not raw:
        raise ValueError("target must be a valid IP address or hostname")
    try:
        return ipaddress.ip_address(raw).compressed
    except ValueError:
        try:
            hostname = raw.encode("idna").decode("ascii").lower()
        except UnicodeError as exc:
            raise ValueError("target must be a valid IP address or hostname") from exc
        labels = hostname.split(".")
        if (
            len(hostname) > 253
            or any(
                not label
                or len(label) > 63
                or label.startswith("-")
                or label.endswith("-")
                or re.fullmatch(r"[a-z0-9-]+", label) is None
                for label in labels
            )
        ):
            raise ValueError("target must be a valid IP address or hostname")
        return hostname


def _normalize_observation(
    raw: Any, index: int
) -> tuple[dict[str, Any] | None, str | None]:
    if not isinstance(raw, dict):
        return None, "observation must be an object"
    missing = [key for key in _REQUIRED_FIELDS if key not in raw]
    if missing:
        return None, "missing required fields: " + ", ".join(missing)

    try:
        target = _target(raw["target"])
        port = raw["port"]
        if (
            isinstance(port, bool)
            or not isinstance(port, int)
            or not 1 <= port <= 65535
        ):
            raise ValueError("port must be an integer from 1 to 65535")
        protocol = raw["protocol"]
        if not isinstance(protocol, str) or protocol.strip().lower() not in {
            "tcp",
            "udp",
        }:
            raise ValueError("protocol must be tcp or udp")
        service = raw["service"]
        if not isinstance(service, str) or not service.strip():
            raise ValueError("service must be a non-empty string")
        state = raw["state"]
        if state not in _ALLOWED_STATES:
            raise ValueError("state must be open, closed, or unknown")
        source = raw["source"]
        evidence_ref = raw["evidence_ref"]
        if not isinstance(source, str) or not source.strip():
            raise ValueError("source must be a non-empty string")
        if not isinstance(evidence_ref, str) or not evidence_ref.strip():
            raise ValueError("evidence_ref must be a non-empty string")
        observed_at = _timestamp(raw["observed_at"])
    except (TypeError, ValueError) as exc:
        return None, str(exc)

    return {
        "target": target,
        "port": port,
        "protocol": protocol.strip().lower(),
        "service": service.strip().lower(),
        "state": state,
        "observed_at": observed_at,
        "source": source.strip(),
        "evidence_ref": evidence_ref.strip(),
    }, None


def _endpoint_key(observation: dict[str, Any]) -> tuple[str, int, str]:
    return (
        observation["target"],
        observation["port"],
        observation["protocol"],
    )


def _has_state_flapping(group: dict[str, Any]) -> bool:
    by_time: dict[str, set[str]] = defaultdict(set)
    for item in group["observations"]:
        if item["state"] in {"open", "closed"}:
            by_time[item["observed_at"]].add(item["state"])
    timeline: list[str] = []
    for timestamp in sorted(by_time):
        states = by_time[timestamp]
        # A same-time disagreement is a contradiction, not temporal flapping.
        if len(states) != 1:
            continue
        timeline.append(next(iter(states)))
    transitions = sum(
        previous != current for previous, current in zip(timeline, timeline[1:])
    )
    return len(timeline) >= 3 and transitions >= 2


def _has_contradiction(group: dict[str, Any]) -> bool:
    by_time: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for item in group["observations"]:
        by_time[item["observed_at"]].append(item)
    for items in by_time.values():
        states = {item["state"] for item in items if item["state"] != "unknown"}
        services = {item["service"] for item in items}
        if len(states) > 1 or len(services) > 1:
            return True
    return False


def default_anomaly_rules() -> list[Rule]:
    """Return deterministic rules compatible with the existing Rule contract."""
    return [
        Rule(
            name="contradictory_endpoint_observations",
            weight=0.75,
            test=_has_contradiction,
            note=(
                "Independent observations for the same endpoint and timestamp "
                "disagree on service identity or open/closed state."
            ),
        ),
        Rule(
            name="service_state_flapping",
            weight=0.65,
            test=_has_state_flapping,
            note=(
                "The endpoint changed between open and closed at least twice "
                "across three or more distinct observation timestamps."
            ),
        ),
    ]


class BehavioralAnomalyEngine:
    """Analyze normalized, scope-bound observations without network activity.

    Input contract:
      {"schema_version": "1.0", "observations": [
        {"target": "host-or-IP", "port": 443, "protocol": "tcp",
         "service": "https", "state": "open|closed|unknown",
         "observed_at": "timezone-aware ISO-8601", "source": "module",
         "evidence_ref": "stable evidence identifier"}
      ]}

    Invalid/incomplete observations are excluded and reported in diagnostics.
    """

    def __init__(
        self,
        rules: list[Rule] | None = None,
        *,
        confidence: float = DEFAULT_CONFIDENCE,
    ) -> None:
        if (
            isinstance(confidence, bool)
            or not isinstance(confidence, (int, float))
            or not 0.0 <= confidence <= 1.0
        ):
            raise ValueError("confidence must be a number in [0, 1]")
        self._confidence = float(confidence)
        self._rules = tuple(default_anomaly_rules() if rules is None else rules)
        names = [rule.name for rule in self._rules]
        if len(names) != len(set(names)):
            raise ValueError("anomaly rule names must be unique")

    def analyze(self, payload: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(payload, dict):
            raise TypeError("anomaly input must be an object")
        version = payload.get("schema_version")
        if version != INPUT_SCHEMA_VERSION:
            raise ValueError(f"unsupported anomaly input schema_version: {version!r}")
        raw_observations = payload.get("observations")
        if not isinstance(raw_observations, list):
            raise ValueError("observations must be a list")

        normalized: list[dict[str, Any]] = []
        diagnostics: list[dict[str, Any]] = []
        for index, raw in enumerate(raw_observations):
            item, reason = _normalize_observation(raw, index)
            if reason is not None:
                diagnostics.append(
                    {"index": index, "status": "skipped", "reason": reason}
                )
            elif item is not None:
                normalized.append(item)

        # Exact duplicate records add no evidence and must not inflate a result.
        unique = {_canonical_json(item): item for item in normalized}
        observations = sorted(
            unique.values(),
            key=lambda item: (
                *_endpoint_key(item),
                item["observed_at"],
                item["state"],
                item["service"],
                item["source"],
                item["evidence_ref"],
            ),
        )
        groups: dict[tuple[str, int, str], list[dict[str, Any]]] = defaultdict(list)
        for item in observations:
            groups[_endpoint_key(item)].append(item)

        anomalies: list[dict[str, Any]] = []
        for endpoint in sorted(groups):
            group_observations = groups[endpoint]
            context = {
                "target": endpoint[0],
                "port": endpoint[1],
                "protocol": endpoint[2],
                "observations": group_observations,
            }
            evidence_refs = sorted(
                {item["evidence_ref"] for item in group_observations}
            )
            observed_at = sorted({item["observed_at"] for item in group_observations})
            for rule in self._rules:
                if not rule.applies(context):
                    continue
                weight = rule.weight
                if (
                    isinstance(weight, bool)
                    or not isinstance(weight, (int, float))
                    or not 0.0 <= weight <= 1.0
                ):
                    raise ValueError(
                        f"anomaly rule {rule.name!r} weight must be in [0, 1]"
                    )
                score = round(float(weight) * 100)
                severity = "high" if score >= 70 else "medium" if score >= 40 else "low"
                severity_rationale = (
                    "High: score is at least 70."
                    if severity == "high"
                    else "Medium: score is between 40 and 69."
                    if severity == "medium"
                    else "Low: score is below 40."
                )
                identity = {
                    "analysis_version": ANALYSIS_VERSION,
                    "rule": rule.name,
                    "endpoint": endpoint,
                    "observed_at": observed_at,
                    "evidence_refs": evidence_refs,
                }
                anomaly_id = (
                    "anomaly:"
                    + hashlib.sha256(
                        _canonical_json(identity).encode("utf-8")
                    ).hexdigest()[:24]
                )
                anomalies.append(
                    {
                        "id": anomaly_id,
                        "rule": rule.name,
                        "target": endpoint[0],
                        "port": endpoint[1],
                        "protocol": endpoint[2],
                        "score": score,
                        "severity": severity,
                        "severity_rationale": severity_rationale,
                        "confidence": round(self._confidence, 3),
                        "rationale": rule.note,
                        "confidence_rationale": (
                            "Fixed rule-based confidence; not a calibrated probability. "
                            "It is not adjusted for sample count, collector independence, "
                            "or environmental context."
                        ),
                        "observed_at": observed_at,
                        "evidence_refs": evidence_refs,
                        "analysis_version": ANALYSIS_VERSION,
                    }
                )

        anomalies.sort(
            key=lambda item: (
                item["target"],
                item["port"],
                item["protocol"],
                item["rule"],
            )
        )
        diagnostics.sort(key=lambda item: item["index"])
        return {
            "schema_version": OUTPUT_SCHEMA_VERSION,
            "analysis_version": ANALYSIS_VERSION,
            "observations_received": len(raw_observations),
            "observations_analyzed": len(observations),
            "observations_skipped": len(diagnostics),
            "anomalies": anomalies,
            "diagnostics": diagnostics,
        }


def observations_from_graph(graph: Any) -> dict[str, Any]:
    """Adapt existing TypedAssetGraph service evidence to the v1 input contract."""
    from engine.graph.model import AssetType, RelationshipType

    if not hasattr(graph, "assets") or not hasattr(graph, "relationships"):
        raise TypeError("graph must be a TypedAssetGraph-compatible object")
    observations: list[dict[str, Any]] = []
    for relationship in graph.relationships.values():
        if relationship.type is not RelationshipType.HOSTS_SERVICE:
            continue
        host = graph.assets[relationship.source]
        service = graph.assets[relationship.target]
        if host.type is not AssetType.HOST or service.type is not AssetType.SERVICE:
            continue
        port = service.metadata.get("port")
        protocol = service.metadata.get("protocol", "tcp")
        service_name = service.metadata.get("name", service.canonical_value)
        for evidence in relationship.evidence.values():
            attrs = evidence.attributes
            open_value = attrs.get("open")
            state = (
                "open"
                if open_value is True
                else "closed"
                if open_value is False
                else "unknown"
            )
            observations.append(
                {
                    "target": host.canonical_value,
                    "port": port,
                    "protocol": protocol,
                    "service": service_name,
                    "state": state,
                    "observed_at": evidence.observed_at,
                    "source": evidence.source,
                    "evidence_ref": evidence.evidence_id,
                }
            )
    observations.sort(
        key=lambda item: (
            str(item["target"]),
            str(item["port"]),
            str(item["protocol"]),
            str(item["observed_at"]),
            str(item["evidence_ref"]),
        )
    )
    return {"schema_version": INPUT_SCHEMA_VERSION, "observations": observations}
