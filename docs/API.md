# HELIOS-NET :: Internal API and Module Contracts

This guide describes the contracts implemented by the current source tree. The
polyglot component map and native-core health model are documented in
[Architecture](Architecture.md). Deterministic behavioral analysis is specified in
[Behavioral Anomaly Analysis](BEHAVIORAL-ANOMALIES.md). The scope boundary is specified in
[Scope Enforcement](SCOPE-ENFORCEMENT.md), and the byte-level process protocol
is specified in [IPC Contract](IPC-CONTRACT.md).

## Architectural boundaries

| Component | Responsibility | Boundary |
|---|---|---|
| `core/` | Campaign lifecycle, policy checks, planning, state, WAL, bridges | Owns orchestration and policy decisions |
| `engine/` | Asset graph, algorithms, verdicts, behavioral analysis, scanning utilities | Consumes findings and recorded evidence; analysis itself is network-free |
| `modules/` | Discovery, asset metadata, recon, collection and extension runners | Must receive the campaign scope context before network work |
| `transport/goscan/` | Go TCP discovery worker | Process boundary; UTF-8 NDJSON |
| `transport/c_core/` | C signature/fingerprint core | Line-oriented JSON process interface or in-process shared-library FFI |
| `rust-core/` | Native graph and signature operations | In-process C ABI via `ctypes`, not an NDJSON process |

Python core logic uses the standard library. Native components are optional at
runtime: bridges report backend availability and use documented Python
fallbacks where available. A fallback must not disguise a failed native
execution as a valid empty result.

## Campaign and module interface

The in-process module interface is:

```python
runner(step: PlanStep, context: dict[str, Any]) -> dict[str, Any]
```

A `PlanStep` carries `step_id`, `module`, `action`, `target`,
`priority`, `depends_on`, and a `params` mapping. The orchestrator passes a
shared campaign context containing findings, reports, the active
`ScopeEnforcer`, and the configured scope ports.

Rules for module authors:

1. Network-facing runners must use the supplied scope context and must not
   create a permissive scope when it is missing.
2. Target authorization is checked before the campaign executes its plan.
3. Requested `ports`, `web_ports`, and singular `port` parameters are checked
   against the campaign port allowlist before any planned step is run.
4. Asset expansion must independently verify each resolved address and each
   redirect destination; authorization of a DNS name does not authorize every
   address to which it resolves.
5. Keep findings and machine-readable results separate from diagnostics.
6. Add deterministic tests for both allowed and denied cases.

This in-process runner contract is not a claim that every Python module is an
independent stdin/stdout executable. Native process protocols are defined
separately below.

## Behavioral anomaly analysis

`engine.anomalies.BehavioralAnomalyEngine` consumes versioned, timestamped
observations with stable evidence references. It reuses the existing
`engine.verdict.Rule` contract and can adapt service observations from the
typed asset graph through `observations_from_graph()`. It is offline and does
not authorize targets or perform network operations. See
[BEHAVIORAL-ANOMALIES.md](BEHAVIORAL-ANOMALIES.md) for the input/output
contract, built-in rules, confidence semantics, and false-positive limitations.

## Risk assessment and anomaly integration

`engine.risk.RiskScorer.assess(finding)` preserves the legacy finding-only
contract. Consumers may optionally pass the versioned output of
`BehavioralAnomalyEngine.analyze()` through the keyword-only
`anomaly_result` parameter. The scorer validates schema version 1.0,
requires an explicit endpoint/protocol match, and retains anomaly/evidence
provenance in additive factor fields. Duplicate anomaly IDs and duplicate
(rule, evidence-reference) pairs do not increase the score. See
[Risk Scoring](RISK-SCORING.md) for aggregation semantics and examples.

## Evidence correlation

`engine.evidence_correlation.EvidenceCorrelationEngine.correlate(graph, window_seconds=300)`
accepts an existing `TypedAssetGraph` and returns a versioned `schema_version: "1.0"`
correlation document. It compares evidence only after typed asset or relationship
identity has already been established by the graph; it does not join separate
subjects from matching hostnames, timestamps, or banner attributes.

Output preserves original evidence IDs, sources, timestamps, references, and
attributes. It reports exact evidence IDs reused across graph subjects,
cross-source corroboration when distinct source labels agree on shared attributes
inside the configured UTC time window, and conflicting observations when
shared attributes disagree at the same UTC instant. Different source labels do not prove statistical independence; they only identify
separate collectors in the supplied provenance. The engine does not mutate the
input graph and performs no network activity. `window_seconds` is bounded to
0–2,592,000 seconds.

## Standardized Error Envelope (SEE)

A native component reports a machine-readable failure on stderr as one JSON
object per line:

```json
{"status":"error","code":"EDR_BLOCKED","message":"execution was blocked","component":"transport/goscan"}
```

The parser requires `status`, `code`, and `message`, and accepts only
objects whose status is `error`. The `component` field is recommended for
attribution. Human-readable diagnostics that are not SEE objects may coexist
on stderr and are ignored by the SEE parser.

Do not put findings, successful results, or protocol replies on stderr. Do not
emit diagnostics on stdout, because stdout is the machine protocol channel.

## Canonical serialized contracts (v1)

The JSON Schema registry is the source of truth for serialized public interfaces.
Schemas use JSON Schema Draft 2020-12 and are checked in CI with valid and
invalid producer/consumer fixtures.

| Contract | Canonical schema | Version field |
|---|---|---|
| Behavioral observations input | [observations-v1.schema.json](../schemas/observations-v1.schema.json) | schema_version = 1.0 |
| Behavioral anomaly result | [anomaly-result-v1.schema.json](../schemas/anomaly-result-v1.schema.json) | schema_version = 1.0; analysis_version identifies rule semantics |
| Typed asset graph | [typed-asset-graph-v1.schema.json](../schemas/typed-asset-graph-v1.schema.json) | schema_version = 1.0 |
| Evidence correlation result | [evidence-correlation-v1.schema.json](../schemas/evidence-correlation-v1.schema.json) | schema_version = 1.0; correlation_version identifies correlation semantics |
| Risk assessment | [risk-assessment-v1.schema.json](../schemas/risk-assessment-v1.schema.json) | scoring_version = 1.0 |
| Campaign risk report | [campaign-risk-report-v1.schema.json](../schemas/campaign-risk-report-v1.schema.json) | schema_version = 1.0 |
| Monitoring snapshot | [monitoring-snapshot-v1.schema.json](../schemas/monitoring-snapshot-v1.schema.json) | schema_version = 1.0 |
| Monitoring drift report | [monitoring-diff-v1.schema.json](../schemas/monitoring-diff-v1.schema.json) | schema_version = 1.0 |

The risk assessment intentionally retains scoring_version rather than adding a
second schema_version property: this is the existing serialized v1.0 contract
and changing its required key set would break current consumers. The schema
documents this compatibility choice explicitly.

### Required and optional fields

Fields listed in each schema's required array are mandatory. Optional fields
may be absent; null is accepted only where the schema explicitly includes
null. Unknown additive properties are accepted in v1 so a consumer can ignore
fields introduced by a compatible producer. Producers must not change the
meaning, type, normalization, or units of an existing field within v1.

Observation input requires target, port, protocol, service, state, timezone-aware
observed_at, source, and evidence_ref. Ports are integers in 1..65535;
protocol is tcp or udp (case-insensitive and normalized to lower-case); state is open, closed, or unknown. Hostnames and IPs
are canonicalized by the anomaly engine, and timestamps are normalized to UTC.
Invalid individual observations are skipped with indexed diagnostics; an
invalid top-level envelope or unsupported schema version raises an error.

Anomaly output carries observation counters, anomalies, and diagnostics.
Each anomaly preserves endpoint identity, score, severity and rationale,
confidence semantics, normalized timestamps, and evidence references.
Confidence is a fixed rule-engine value, not a calibrated probability.

Correlation output preserves the typed subject, evidence records, links, and
exact evidence-ID reuse occurrences. Its time window is an integer in
0..2,592,000 seconds. It does not join different subjects from matching names
or attributes.

Risk assessment output keeps score, severity, confidence, factors, evidence,
and scoring_version. Anomaly-derived factors add anomaly_ids, analysis_version,
and signal_severity; legacy finding-only factors omit those fields. A finding
without an explicit canonical target, port, and TCP/UDP protocol receives no
anomaly-derived factor. Malformed anomaly envelopes raise TypeError or
ValueError; endpoint mismatches are ignored rather than guessed.

Campaign risk reports carry their own schema_version and embed the anomaly
result plus risk assessments. The campaign orchestrator stores this report in
CampaignState.meta and exports it through the existing JSON campaign export.
Scope violations fail analysis and persist the campaign as failed; incomplete
discovery rows are skipped and counted.

### Compatibility and migration policy

- Additive optional properties are compatible within the v1 contract. Consumers
  must ignore unknown properties; producers should not make new fields required
  in an existing v1 schema.
- Removing or renaming a required property, changing its type/nullability,
  tightening its accepted range, changing units or normalization, or changing
  field semantics is breaking and requires a new v2 schema and version constant.
- A v2 migration must document field mappings and error behavior, keep v1
  consumers supported during a declared migration window, and include fixtures
  proving both v1 and v2 behavior. No silent in-place v1 rewrite is permitted.
- Internal Python dataclasses and graph classes are implementation details;
  only their documented to_dict/to_json envelopes are serialized contracts.
- Schema changes must update producer tests, consumer tests, valid/invalid
  fixtures, and the compatibility matrix in this document.

## Continuous monitoring contracts

`engine.monitoring.build_snapshot()` creates an offline, scope-bound snapshot
from an existing `TypedAssetGraph`. `compare_snapshots(previous, current, scope=...)` requires the active explicit
`ScopeEnforcer`, rechecks both snapshot targets and every serialized graph host,
IP, URL port, and parseable service port against that policy, then checks
monitoring identity, exact scope fingerprint, monotonic sequence, timestamp
progression, and graph digest before reporting drift.
`engine.monitoring_store.MonitoringStore` persists baseline snapshots, verified cycles,
checkpoints, deduplicated alert occurrences, and append-only audit events in SQLite.
It validates each diff against the stored checkpoint and active `ScopeEnforcer`,
commits the cycle atomically, and supports exact retry idempotency. Schema v2 also
provides durable per-monitoring lease acquisition, renewal, expiry takeover, and
owner/token-checked release with a persisted clock watermark. The store has a
configurable database-size ceiling and does not prune audit history. Lease
primitives are not a run scheduler: no run queue, collector progress, retry
policy, or network collection is enabled.
See [Continuous Monitoring](CONTINUOUS-MONITORING.md) for limitations and
operational requirements.

## Change control

A change to a shared contract must update its canonical document, bridge tests,
and every affected producer/consumer. Avoid introducing a second representation
of an existing field or silently changing fallback semantics.
