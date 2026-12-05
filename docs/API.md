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

## Change control

A change to a shared contract must update its canonical document, bridge tests,
and every affected producer/consumer. Avoid introducing a second representation
of an existing field or silently changing fallback semantics.
