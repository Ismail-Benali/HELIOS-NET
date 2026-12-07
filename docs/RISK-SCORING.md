# Explainable Risk Scoring

Canonical serialized schema: [risk-assessment-v1.schema.json](../schemas/risk-assessment-v1.schema.json). The existing `scoring_version: "1.0"` field is the risk payload's explicit contract version.

The engine.risk.RiskScorer entry point evaluates existing Rule objects and
returns a deterministic RiskAssessment with matched factors, rule weights,
confidence, and references to recorded evidence.

## Contract

- Rule weights and finding confidence must be finite values in [0, 1].
- Missing confidence uses 0.75. This is an engineering default, not a
  statistically calibrated confidence estimate.
- Each matched rule contributes weight multiplied by confidence.
- Contributions use noisy-OR aggregation and produce an integer score from
  0 to 100. This is a prioritisation heuristic, not CVSS, exploit probability,
  or proof of compromise.
- Severity bands: low 0-39, medium 40-69, high 70-84, critical 85-100.
- Evidence references identify recorded finding fields; they do not imply
  independent validation.
- scoring_version is included so reports can preserve the scoring contract.

## Example

    from engine.risk import RiskScorer

    assessment = RiskScorer().assess({
        "module": "discovery",
        "host": "192.0.2.10",
        "port": 23,
        "service": "telnet",
        "open": True,
        "confidence": 1.0,
    })
    print(assessment.to_dict())

## Behavioral anomaly integration (additive)

`RiskScorer.assess(finding, anomaly_result=...)` accepts the versioned
output from `BehavioralAnomalyEngine.analyze()`. The anomaly envelope must
carry `schema_version: "1.0"` and an `anomalies` array. Only records
whose canonical target, port, and explicit TCP/UDP protocol match the finding
are considered. Missing endpoint identity or protocol means no anomaly factor
is applied; the scorer does not guess an endpoint match.

Each accepted anomaly becomes a `behavioral_anomaly:<rule>` factor. Its
weight is the anomaly score divided by 100, and its confidence is the anomaly's
rule-engine confidence. The factor retains the anomaly ID, analysis version,
source severity, and original evidence references. These values remain
provenance metadata; confidence is not a calibrated probability.

Duplicate anomaly IDs and repeated (rule, evidence_refs) pairs are counted
once. Anomaly-derived contributions join the existing bounded noisy-OR
aggregation. The scorer does not merge distinct rules merely because they
refer to the same endpoint. The existing `assess(finding)` path and its
serialized payload remain unchanged when no anomaly result is supplied.

The legacy `engine.verdict.VerdictEngine` remains unchanged. Consumers can
adopt the richer scorer incrementally without changing existing verdict
payloads.


## Batch assessment and endpoint indexing

For workloads that score many findings against the same behavioral anomaly payload, use assess_all(findings, anomaly_result=...). It validates and sorts the shared anomaly payload once, builds an endpoint index keyed by canonical (target, port, protocol), and evaluates only candidates matching each finding.

The single-finding assess(finding, anomaly_result=...) API remains supported. The batch API preserves deterministic ordering, evidence provenance, anomaly IDs, and duplicate suppression.

Measured A/B results for 250 findings on the same CI runner: the repeated single-assessment baseline took 6,417.300 ms median; indexed batch assessment took 51.512 ms median (124.58× faster, 99.20% lower latency). The full trilingual report and exact CI JSON are available in [RiskScorer Batch Index — Performance Comparison](RISK-SCORER-BATCH-BENCHMARK-2026-12-07.md) and [the JSON result](data/risk-scorer-batch-comparison-2026-12-07.json).
