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
stable in-memory de-duplication across caller-supplied event batches. For durable
storage, engine.monitoring_store.MonitoringStore provides a transactional SQLite
ledger for snapshots, verified diffs, checkpoints, alert occurrences, and audit
history.

## Durable ledger

MonitoringStore(data_dir, max_db_bytes=256*1024*1024) creates a local SQLite
ledger. The default database ceiling is 256 MiB; deployments can set a lower or
higher explicit ceiling (minimum 1 MiB). Writers use SQLite BEGIN IMMEDIATE,
a bounded busy timeout, foreign keys, and synchronous=FULL. A cycle transaction
persists the snapshot, canonical diff, checkpoint, alert updates, and audit
records together. A process restart therefore sees either the complete prior
checkpoint or the complete committed cycle, never a partially advanced state.

The intended offline sequence is:

1. Call create_baseline(snapshot, scope=scope) once for a new monitoring ID.
2. Load the durable checkpoint with get_checkpoint() and its snapshot with
   load_snapshot().
3. Build the next authorized snapshot and compute compare_snapshots(..., scope=scope).
4. Commit with commit_cycle(snapshot, diff, scope=scope).
5. Read deduplicated current alert state with list_alerts() and audit history
   with read_audit_events().

The store independently revalidates the current authorization policy and
recomputes the supplied diff from the durable previous snapshot before commit.
A cycle retry with byte-equivalent canonical content is idempotent; conflicting
replay, skipped checkpoint, target change, or scope change fails closed.
SQLite serializes concurrent writers. The configurable database ceiling is
checked inside the writer transaction before changes; when reached, writes fail
without deleting history. Operators must archive and provision a new ledger
under a documented retention policy before resuming. Audit rows are append-only
through this API; direct database editing is outside the integrity guarantee.
The graph digest is not a cryptographic signature.

The ledger does not create run schedules, invoke discovery, retry collectors,
or make partial observations look like removals. Schema v2 adds durable,
per-monitoring lease primitives: `acquire_lease()`, `renew_lease()`, and
`release_lease()`. Acquisition is serialized in SQLite; an unexpired lease blocks
other owners, an expired lease can be taken over, and renewal/release require the
current owner and opaque token. A persisted clock watermark rejects backward
time movement, including after a lease is released. The caller supplies the
Unix timestamp so lease behavior can be tested deterministically.

These primitives do not yet constitute a scheduler: they do not persist a run
queue or step-level progress, enforce a retry policy, classify partial collector
results, or invoke any runner. A trusted scheduler must still define collection
completeness, credential expiry behavior, bounded retries, request/concurrency
budgets, and operator-controlled archive/retention procedures before recurring
network collection is enabled.

## Operational limits and non-goals

- Lease ownership primitives are available, but no run scheduler, automatic retry, or collector execution is enabled.
- No recurring network collection is activated. The store serializes writes and
  bounds its database size, but recurring collection still needs a scheduler,
  request-rate/concurrency budgets, and an operator-controlled archive/retention policy.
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
digest tampering, durable restart/checkpoint behavior, transaction rollback,
idempotent cycle retries, symlink rejection, and database-size limits.
