# Continuous Asset Monitoring (v1 contracts)

## Scope and execution boundary

The first monitoring increment is an **offline snapshot and drift contract**.
It consumes an already-collected `TypedAssetGraph`; it does not schedule jobs,
resolve DNS, open sockets, or invoke discovery runners. Collection remains a
separate operation and must use the normal campaign `ScopeEnforcer`, pinned
addresses, and configured rate limits.

`build_snapshot()` requires an explicit `ScopeEnforcer`, a target, a
monitoring identity, a monotonically increasing sequence, and a timezone-aware
observation timestamp. It checks the target and every graph host/domain/IP,
URL hostname/explicit port, and parseable TCP/UDP service port against that
scope before returning a snapshot. A missing scope is a type error; an
out-of-scope asset fails closed.

## Snapshot contract

A v1 snapshot contains:

- `monitoring_id` and caller-supplied monotonic `sequence`;
- `observed_at` and the authorized `target`;
- a normalized copy of the allowlist (domains, CIDRs, ports) and its SHA-256
  fingerprint;
- the typed asset graph and a SHA-256 digest of its canonical JSON.

The graph retains stable typed asset/relationship identities and the existing
evidence provenance. Repeated identical input produces the same scope and
graph fingerprints. Snapshot creation is deterministic apart from values
explicitly supplied by the caller.

The digest detects accidental or unsynchronized modification; it is **not a
digital signature or an authenticity guarantee**. Store snapshots in an
access-controlled, append-only or versioned store and use a trusted external
signature/key-management layer if tamper evidence against a malicious writer
is required.

## Drift semantics

`compare_snapshots(previous, current, scope=...)` requires the active explicit
`ScopeEnforcer`. It rechecks both targets and serialized graph host/IP/URL/service
endpoints against that live policy, then requires the same monitoring identity,
target, and exact scope fingerprint; a scope change requires a new monitoring
identity and baseline. The sequence and UTC timestamp must both advance.
Sequence replay, duplicate sequence numbers, and clock rollback are rejected
rather than interpreted as asset changes.

The deterministic diff currently reports:

- asset additions and removals;
- typed relationship additions and removals (including endpoint/IP drift);
- service state changes when service evidence carries a boolean `open` or
  explicit `state` attribute with a timezone-aware timestamp.

Each event has a stable alert ID derived from its kind, typed subject, before
and after values, and evidence references. `deduplicate_alerts()` provides
stable in-memory de-duplication across caller-supplied event batches. It is not
a persistent alert ledger: durable alert history, transactional checkpoints,
and crash-safe scheduling are intentionally not enabled by this increment.

## Operational limits and non-goals

- No scheduled execution or automatic retries are enabled.
- No concurrency, request-rate, retention, or storage policy is activated by
  this offline layer; those limits must be enforced by a future scheduler and
  persistent store before recurring collection is enabled.
- A missing observation is not proof that an asset was removed. Operators
  should distinguish a complete successful snapshot from a partial/failed
  collection before treating removals as actionable.
- Risk scores remain deterministic prioritization heuristics, not calibrated
  probabilities. Collector labels do not establish statistical independence.
- No stealth, evasion, exploitation, or scope expansion is implemented.

## Validation

Run:

```bash
python -m pytest tests/test_monitoring.py tests/test_scope.py tests/test_typed_asset_graph.py
```

The fixture tests exercise deterministic baselines, authorized and denied
scope, no-network rejection, additions, service-state changes, unchanged
snapshots, alert deduplication, scope changes, sequence replay, clock rollback,
and digest tampering.
