"""Deterministic offline campaign analysis and report assembly."""

from __future__ import annotations

from typing import Any

from core.scope import ScopeEnforcer
from engine.anomalies import BehavioralAnomalyEngine, observations_from_graph
from engine.evidence_correlation import EvidenceCorrelationEngine
from engine.graph.model import TypedAssetGraph
from engine.risk import RiskScorer
from modules.discovery.graph_ingest import ingest_discovery_summary

REPORT_SCHEMA_VERSION = "1.0"


def build_campaign_risk_report(
    *,
    campaign_id: str,
    target: str,
    findings: list[dict[str, Any]],
    observation_summaries: list[dict[str, Any]],
    scope: ScopeEnforcer,
) -> dict[str, Any]:
    """Build a serializable evidence-backed report without network activity.

    Each observation summary contains a discovery summary plus an explicit
    timezone-aware observed_at timestamp and optional source reference.
    The summaries describe observations already collected by an authorized
    campaign; this function never resolves or contacts targets.
    """
    if not isinstance(campaign_id, str) or not campaign_id.strip():
        raise ValueError("campaign_id must be a non-empty string")
    if not isinstance(target, str) or not target.strip():
        raise ValueError("target must be a non-empty string")
    if not isinstance(findings, list) or any(
        not isinstance(item, dict) for item in findings
    ):
        raise TypeError("findings must be a list of objects")
    if not isinstance(observation_summaries, list) or any(
        not isinstance(item, dict) for item in observation_summaries
    ):
        raise TypeError("observation_summaries must be a list of objects")
    if not isinstance(scope, ScopeEnforcer):
        raise TypeError("scope must be a ScopeEnforcer")
    scope.check(target)

    def enforce_finding_scope(finding: dict[str, Any]) -> None:
        host = finding.get("host") or finding.get("target")
        address = finding.get("ip")
        port = finding.get("port")
        if isinstance(host, str) and host.strip():
            scope.check(host)
        if isinstance(address, str) and address.strip():
            scope.check(address)
        if isinstance(port, int) and not isinstance(port, bool):
            scope.check_ports([port])

    for finding in findings:
        enforce_finding_scope(finding)

    graph = TypedAssetGraph()
    skipped_observations = 0
    for index, item in enumerate(observation_summaries):
        summary = item.get("summary")
        observed_at = item.get("observed_at")
        reference = item.get("reference", f"campaign:{campaign_id}:observation:{index}")
        if not isinstance(summary, dict):
            raise ValueError(
                f"observation_summaries[{index}].summary must be an object"
            )
        if not isinstance(observed_at, str) or not observed_at.strip():
            raise ValueError(
                f"observation_summaries[{index}].observed_at must be explicit"
            )
        rows = summary.get("findings", [])
        if isinstance(rows, list):
            for row in rows:
                if isinstance(row, dict):
                    enforce_finding_scope(row)
        partial, skipped = ingest_discovery_summary(
            summary,
            observed_at=observed_at,
            reference=str(reference),
        )
        graph.merge(partial)
        skipped_observations += skipped

    observation_payload = observations_from_graph(graph)
    anomaly_result = BehavioralAnomalyEngine().analyze(observation_payload)
    evidence_correlation = EvidenceCorrelationEngine().correlate(graph)
    scorer = RiskScorer()
    assessments: list[dict[str, Any]] = []
    for finding in findings:
        assessment = scorer.assess(finding, anomaly_result=anomaly_result).to_dict()
        assessments.append({"finding": finding, "assessment": assessment})

    return {
        "schema_version": REPORT_SCHEMA_VERSION,
        "campaign_id": campaign_id,
        "target": target,
        "analysis": {
            "graph_schema_version": graph.schema_version,
            "graph_assets": len(graph.assets),
            "graph_relationships": len(graph.relationships),
            "observation_count": len(observation_payload["observations"]),
            "observations_skipped_during_ingest": skipped_observations,
            "anomaly_result": anomaly_result,
            "evidence_correlation": evidence_correlation,
        },
        "risk_assessments": assessments,
        "limitations": [
            "Risk scores are deterministic prioritization heuristics, not calibrated probabilities.",
            "Collector source labels do not establish statistical independence.",
            "Evidence correlation links provenance on an already-established typed subject; it does not merge asset identities.",
            "Analysis is offline and only reflects supplied campaign evidence.",
        ],
    }
