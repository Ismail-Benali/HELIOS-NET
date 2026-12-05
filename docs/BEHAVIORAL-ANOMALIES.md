# Behavioral Anomaly Analysis

## Purpose and boundary

`engine.anomalies.BehavioralAnomalyEngine` analyzes repeated observations already
collected by authorized discovery. It is a deterministic, offline analysis
layer. It does not resolve DNS, open sockets, execute probes, change target
state, exploit vulnerabilities, or claim that a target is compromised.

The engine is additive. It reuses the existing `engine.verdict.Rule` contract
and the evidence attached to `engine.graph.model.TypedAssetGraph`. The existing
`VerdictEngine` and `RiskScorer` payloads are unchanged.

## Versioned input contract (1.0)

Canonical schema: [observations-v1.schema.json](../schemas/observations-v1.schema.json).

The top-level input is an object with `schema_version: "1.0"` and an
`observations` array. Each observation contains:

| Field | Type | Meaning |
|---|---|---|
| `target` | string | Previously observed host name or IP |
| `port` | integer | TCP/UDP port in 1..65535 |
| `protocol` | string | `tcp` or `udp` |
| `service` | string | Observed service label |
| `state` | string | `open`, `closed`, or `unknown` |
| `observed_at` | ISO-8601 string | Timestamp with an explicit timezone |
| `source` | string | Collector/module that supplied the observation |
| `evidence_ref` | string | Stable reference to the original evidence record |

Hostnames are lower-cased and trailing dots removed; IP addresses are
canonicalized. Timestamps are normalized to UTC before comparison. Exact
duplicate records are de-duplicated. Incomplete or invalid records are skipped
and returned in `diagnostics`; the engine does not infer missing values.

## Versioned output contract (1.0)

Canonical schema: [anomaly-result-v1.schema.json](../schemas/anomaly-result-v1.schema.json).

The result contains `schema_version`, `analysis_version`, counts for received,
analyzed and skipped observations, a deterministic `anomalies` list, and
indexed diagnostics. Each anomaly includes a stable ID, rule name, endpoint,
score, severity, confidence, rationale, confidence rationale, normalized
observation timestamps, evidence references and analysis version.

The score is the rule's configured weight multiplied by 100. Severity bands
are low (0-39), medium (40-69), and high (70-100); each result includes the
band rationale. The score is a prioritization value, not CVSS, a calibrated
probability, or proof of a vulnerability. Confidence is a fixed, documented rule-engine confidence
(default 0.8), not a statistical estimate. Consumers must not interpret it as
a probability of compromise.

## Built-in rules (analysis version 1.0)

### `service_state_flapping`

Emits when the same target/port/protocol has at least three distinct
timezone-normalized observation times and changes between `open` and
`closed` at least twice. Weight: 0.65 (medium).

This can indicate an unstable service, transient network conditions, load
balancing, a firewall/policy change, or inconsistent measurement. It is not
proof of malicious activity. Same-time disagreements are excluded from the
temporal sequence and handled by the contradiction rule instead.

### `contradictory_endpoint_observations`

Emits when observations for the same endpoint and exact normalized timestamp
disagree on open/closed state or service identity. Weight: 0.75 (high).

This can be caused by independent collectors, stale caches, service
fingerprinting ambiguity, or a race between observations. It is a data-quality
or measurement conflict requiring review, not proof of an attack.

## Extending the rule set

Pass a list of existing `Rule` objects to `BehavioralAnomalyEngine(rules=...)`.
Each rule receives a deterministic endpoint-group dictionary containing
`target`, `port`, `protocol`, and sorted normalized `observations`.
Rule names must be unique and weights must be in [0, 1]. Rule output is
deterministically ordered.

## Typed graph adapter

`observations_from_graph(graph)` converts existing `HOSTS_SERVICE` edges and
their attached `Evidence` into the v1 input contract. The discovery graph
adapter preserves the explicit `open` boolean in evidence attributes; missing
state becomes `unknown`, never an inferred open/closed result. Evidence IDs
are used as references, retaining traceability to the source observation.

## False-positive and data limitations

- Repeated state changes may be caused by ordinary maintenance, autoscaling,
  failover, rate limiting, or measurement instability.
- Same-time contradictions may reflect collector clock skew or different
  observation semantics. Timestamp normalization cannot correct inaccurate
  clocks.
- A service label conflict can reflect protocol negotiation or banner
  fingerprinting differences.
- Sparse observations can miss short-lived changes; the engine requires
  explicit minimum evidence before emitting a temporal anomaly.
- An `unknown` state is retained as an observation but is not treated as open
  or closed.
- A finding's evidence reference establishes provenance, not independent
  verification. Analysts should inspect the referenced source records.

## CLI usage

Analyze a saved typed graph (exported by `helios assets --graph-output`) or a
versioned observations bundle without network activity:

```console
helios anomalies --input assets.json --json-output anomalies.json
```

For a raw observations bundle, the same command accepts the v1 JSON input
contract described above. The command prints a concise terminal summary and
can write the complete versioned result to a JSON file.

## Scope enforcement

Scope authorization remains the responsibility of the existing campaign
control plane and `ScopeEnforcer`. This module accepts only already-collected
observations and contains no network APIs. It cannot authorize a target and
must not be used as a scanner entry point. Network-facing code must continue
to call the scope enforcer before DNS resolution or socket creation; an
out-of-scope target must be rejected before any network activity.
