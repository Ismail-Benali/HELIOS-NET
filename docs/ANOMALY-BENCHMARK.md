# Behavioral Anomaly Quality Benchmark

This benchmark evaluates the current deterministic anomaly rules against a
versioned, labeled synthetic corpus. It is a controlled quality check, not a
field-accuracy estimate.

## Reproduce the report

From the repository root:

```bash
python tools/benchmark_anomalies.py
python tools/benchmark_anomalies.py --output artifacts/anomaly-benchmark.json
```

The command reads
`tests/fixtures/anomaly_benchmark/v1.json` and emits JSON containing the
benchmark and analysis versions, per-rule metrics, aggregate metrics, confusion
matrices, denominators, and scenario-level expected/predicted labels.

## Corpus

Version 1.0.0 contains seven synthetic scenarios:

| Scenario | Ground-truth anomaly labels | Purpose |
|---|---|---|
| Normal | none | Stable endpoint baseline |
| Flapping | service_state_flapping | Positive temporal state-change case |
| Contradictory | contradictory_endpoint_observations | Positive same-time disagreement case |
| Maintenance | none | Exposes missing maintenance-window context |
| Failover | none | Distinguishes separate primary and backup endpoints |
| Clock skew | none | Exposes timestamp uncertainty and stale observations |
| Fingerprint ambiguity | none | Exposes service-name disagreement without state disagreement |

All hostnames use the reserved .test namespace. Observations, evidence references,
maintenance windows, and collector clock offsets are synthetic. No third-party
target data is included.

## Metric definitions

The evaluation unit is a scenario-rule pair. For every scenario and every rule:

- True positive: the rule is labeled expected and the engine predicts it.
- False positive: the rule is not expected but the engine predicts it.
- False negative: the rule is expected but the engine does not predict it.
- True negative: the rule is neither expected nor predicted.

Precision is TP / (TP + FP); recall is TP / (TP + FN); F1 is the harmonic mean
of precision and recall; false-positive rate is FP / (FP + TN); false-negative
rate is FN / (FN + TP). A metric is null when its denominator is zero. The
report publishes denominators and confusion matrices so these values are
auditable.

## Baseline interpretation

The current rule set is expected to identify the explicit flapping and
contradiction positives. The maintenance, clock-skew, and fingerprint-ambiguity
scenarios are intentionally labeled as non-anomalous and may be reported as
false positives by the current engine. These are known limitations exposed by
the benchmark, not hidden or relabeled to inflate scores.

The corpus is synthetic, small, and deliberately constructed. Its metrics do
not establish statistical generalization, production precision/recall, or
independent collector reliability. Any future corpus expansion must retain
scenario provenance, label rationale, and version metadata. Synthetic
rule-correctness tests and empirical/field quality evaluation must remain
separate.
