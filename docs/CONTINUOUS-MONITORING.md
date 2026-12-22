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

## Boot-epoch lease fencing and clock semantics (schema v6)

Schema v6 adds OS boot-epoch fencing to the durable ledger. The operating-system
boot identifier comes from the merged clock foundation: Linux reads
`/proc/sys/kernel/random/boot_id`, Windows reads the native boot identifier via
`NtQuerySystemInformation`, and unsupported platforms or invalid identifiers
fail closed. Boot identity is never synthesized from wall-clock time minus
uptime, because that is invalid under wall-clock jumps.

`MonitoringStore.register_boot_epoch(boot_id, now_epoch=...)` persists the
boot identifier in a `monitoring_boot_epoch` singleton table; the
`monitoring_leases` and `monitoring_runs` tables carry a `boot_id` column.
Populated schema-v5 databases are migrated in place when the epoch is first
registered, and registering the already-persisted epoch is an idempotent no-op.

Every fenced boundary — acquire, renew, release, claim, and `commit_cycle()` —
verifies the lease owner, the opaque token, and the persisted boot epoch
together. A holder from a previous OS boot therefore fails closed at every
boundary: a zombie worker cannot renew, release, claim, or commit with a
pre-reboot token, and a fenced commit additionally revalidates the run claim,
the immutable staged candidate digest, and the lease boot epoch in one
transaction.

Wall-clock audit timestamps remain separate from deadline watermarks.
Backward wall-clock jumps beyond the configured `wall_clock_backward_tolerance`
(0-60 seconds, default strict zero) fail closed; jumps within the tolerance
clamp to the persisted watermark and never extend lease lifetime. Forward
jumps are accepted as-is — they can only shorten lease validity.

Registering a changed epoch performs transactional reboot recovery:
earlier-boot leases are deleted (audit `scheduler_lease_boot_reset`),
interrupted runs are requeued with their immutable staged candidates preserved
(audit `monitoring_run_boot_recovered`), and stale global host request slots
are cleared. Recovery is idempotent, and the one-shot worker registers the
epoch before claiming so a reboot between queue operations is reconciled
first.

## Durable run lifecycle (offline queue contract)

`engine.monitoring_runs.MonitoringRunQueue` adds a durable queue on the same
SQLite ledger. It persists idempotent run requests, a bounded attempt budget,
the active lifecycle step, completed steps, progress details, terminal outcome,
and audit events. Queue capacity defaults to 100 pending/running runs per
monitoring identity and is configurable. Payloads and progress/result documents
have explicit size ceilings.

Asset discovery results now carry explicit `completeness`, a boolean
`complete`, and `termination_reasons`. The `requests` counter covers HTTP probes,
redirects, and well-known-document probes; it does not count DNS resolution or
Certificate Transparency API fetches. Hitting the HTTP request budget is
conservatively partial; reaching the host cap while queued hosts remain is
partial; unresolved names are partial. A monitoring collector must keep CT
expansion disabled until it has a unified budget for those external lookups. Out-of-scope names remain visible in
`blocked` but are not treated as a collection failure because they are outside
the authorized collection boundary. A `complete` result means the configured
in-scope work completed; it is not a statement about targets excluded by scope.
Consumers must not use partial results to infer removals.

The lifecycle is ordered:

1. `preflight` — validate the run request and its authorization context.
2. `discovery` — collection stage executed by the operator-invoked one-shot
   worker through `engine.monitoring_collector.collect_authorized_assets()`
   under the current lease, with per-host request-slot pacing and collection
   deadline enforcement. Partial collection is recorded terminally and never
   committed as a snapshot.
3. `normalization` — normalize collected observations.
4. `analysis` — graph, evidence, anomaly, and risk analysis.
5. `commit` — persist the verified snapshot/diff checkpoint.

A worker must hold the current, unexpired monitoring lease to claim work,
advance progress, stage a candidate, commit a cycle, or finish a run. Long
operations must renew the lease with `MonitoringStore.renew_lease()`; if renewal
fails or ownership is lost, the worker must stop collection immediately and
must not stage, commit, or finish with the stale token. Lease-token hashes are
stored with claims; raw lease tokens are not copied into run rows. A new lease
holder can reclaim a run left in `running` by a prior lease, retaining its
completed-step prefix and progress document. Claim attempts are bounded
(1–5, default 3). Exhausted recovery attempts transition to `failed` and are
audited. Idempotency keys are unique per monitoring identity; reusing a key with
different payload or attempt budget is rejected.

Before the `commit` step, a worker must persist an immutable complete candidate
with `stage_candidate(run_id, ..., candidate=...)`. The candidate contains the
exact `snapshot`, `diff`, and `complete: true` marker; its canonical JSON and
SHA-256 digest are stored durably and capped at 4 MiB. Re-staging byte-equivalent
content is idempotent; changing the candidate for the same run is rejected.
After a crash, the next lease holder calls `load_candidate()` and must reuse
those exact bytes rather than recollecting a new snapshot. Partial candidates
cannot be staged. The staged candidate also survives an OS reboot: registering a
changed boot epoch requeues the interrupted run without discarding it, and
committing the same staged candidate after recovery is idempotent.

The worker then calls `MonitoringStore.commit_cycle()` with the run ID, current
owner/token, injected timestamp, and candidate digest. The store verifies the
current unexpired lease, run claim, immutable staged content, candidate digest,
snapshot/diff, and checkpoint inside the same SQLite transaction that commits
the snapshot, diff, alerts, checkpoint, and audit events. The candidate's
committed marker is written in that transaction. Thus a crash after the cycle
commit but before queue progress/finish can safely retry the same candidate:
the cycle commit is idempotent and the new lease holder does not recollect.
Lost or expired lease ownership fails closed at staging and commit boundaries.

Workers can use `MonitoringRunQueue.commit_staged_candidate()` as the recovery-safe
commit boundary. It requires `preflight`, `discovery`, `normalization`, and
`analysis` to be recorded as complete before committing. It then loads the
immutable candidate, invokes the fenced cycle transaction, advances the
`commit` progress step, and records the successful terminal outcome. If the
process stops between those operations, a new lease
holder can call the same method again; the cycle commit is replayed idempotently
and the remaining lifecycle writes are completed without recollection.

The `commit` progress step is rejected until the staged candidate is durably
committed. A `succeeded` terminal outcome additionally requires that the
committed candidate sequence equals the durable checkpoint sequence. Repeating
an identical terminal finish write is idempotent. These checks prevent a queue
row from claiming success merely because a caller marked all steps complete.

Terminal outcomes explicitly distinguish `succeeded/complete`,
`partial/partial`, `failed/none`, and `cancelled/none`. Partial or failed
observations are never marked as safe to interpret missing assets as removals.
The run queue remains a persistence/state-machine contract only: it does not
start a scheduler or enable recurring collection, and it performs no network I/O
itself. The operator-invoked one-shot worker bridges the queue to the authorized
collector; transient pre-discovery failures may be deferred for a bounded retry
(capped exponential backoff with injectable jitter, attempt and elapsed-time
ceilings), which is worker-invoked and never a background loop. All other
failures remain terminal.

The one-shot monitoring worker now reserves per-host request slots in the
shared SQLite ledger. Reservations serialize DNS and HTTP probes (including
redirect probes) across workers and processes that use the same ledger; the
default minimum interval is 100 ms per normalized hostname/IP. Each reservation
is lease-checked before and after waiting, and the wait is bounded by the active
collection deadline. The limiter uses the OS monotonic clock, so wall-clock
adjustments do not change request spacing. If the monotonic epoch resets after
an OS reboot, stale slots are cleared because no pre-reboot request can remain
in flight. DNS is gated per resolver invocation, not per underlying A/AAAA wire
query or resolver retry. Standalone collector calls and workers using different
databases do not share this limit.

The monitoring run and child-verification queues are credential-free. Before
serialization or SQLite persistence they reject inline authentication/header/
cookie/password/token/API-key/private-key fields, credential-bearing
idempotency keys, URL userinfo, known credential-bearing query/fragment
parameters, and serialized Authorization/Bearer/Basic material. Credentialed collection is unsupported and no credential renewal is
attempted. Future support must use opaque secret references and define provider,
expiry, rotation, revocation, and audit behavior without persisting raw secrets.

A production scheduler still needs a reviewed trigger policy, credential
lifecycle/expiry handling, deployment CPU/RSS governance, and
operator-controlled archive/retention operations. The bounded retry/backoff
policy and the partial-failure/clock-skew/watermark semantics are now
implemented (merged PRs #190 and #196); they cover pre-discovery transient
retry deferral, wall-clock tolerance clamping, and boot-epoch fencing, and they
do not activate any automatic scheduler. Scheduled network collection remains
disabled until the remaining controls are implemented and tested.

## Scope-bound asset collector adapter

`engine.monitoring_collector.collect_authorized_assets()` is the first
single-pass bridge from the existing asset-discovery runner to monitoring
observations. It requires an explicit `ScopeEnforcer`, checks the target and
all seeds before DNS or probe callbacks run, copies the allowlist for the
collection, and rechecks its fingerprint before returning. Its default resolver
collects both IPv4 and IPv6 answers. DNS answers outside the authorized CIDRs
are never probed; a seed with no authorized address makes the result partial.

The adapter is deliberately conservative: it disables Certificate
Transparency expansion and deep document crawling because those lookups are
not yet included in the shared HTTP request budget. It runs probes sequentially,
uses a default minimum interval of 100 ms between requests (10 requests/second),
and bounds hosts, HTTP requests, and per-request timeout. DNS lookups are
paced separately and reported as `dns_queries`; they are bounded by the host
limit, not included in the HTTP `requests` counter. Each host is capped at 64
unique valid DNS addresses; malformed answers or truncation make the result
partial. A caller may inject resolver, probe, pacing, and host-request-gate
callbacks for offline tests.

The return value includes a typed asset graph and explicit
`complete`/`completeness`/`termination_reasons` fields. Resolved hosts and
authorized IPs are retained even when no HTTP service is open, preventing an
empty service list from erasing known host inventory. A partial result must not
be passed to removal analysis or committed as a successful snapshot.

This adapter is the collector actually executed by the one-shot worker during
the `discovery` lifecycle step; it is no longer reserved for a future runner
integration. It still does not enqueue or execute durable runs, create
baselines, or schedule recurring collection; those lifecycle operations remain
explicit, and scheduled network collection stays disabled.

## Operational limits and non-goals

- The queue alone does not invoke work. An operator-invoked one-shot worker
  executes the built-in collector under a valid parent lease; recurring
  scheduling remains disabled. Transient pre-discovery failures may be deferred
  for a bounded, worker-invoked retry; all other failures remain terminal, and
  partial collection is never actionable. Custom injected collectors must
  enforce equivalent host-request gating themselves.
- No recurring network collection is activated. The store serializes writes,
  bounds its database size, fences leases by OS boot epoch, and provides a
  shared per-host request-slot ledger for one-shot workers using the same
  SQLite database. It does not impose a deployment CPU/RSS ceiling or
  coordinate request limits across separate monitoring databases. An
  operator-controlled archive/retention policy remains required.
- A missing observation is not proof that an asset was removed. Operators
  should distinguish a complete successful snapshot from a partial/failed
  collection before treating removals as actionable.
- Risk scores remain deterministic prioritization heuristics, not calibrated
  probabilities. Collector labels do not establish statistical independence.
- No stealth, evasion, exploitation, or scope expansion is implemented.

## Validation

Run:

```bash
python -m pytest tests/test_monitoring.py tests/test_monitoring_worker.py tests/test_monitoring_boot_epoch.py tests/test_monitoring_store_migrations.py tests/test_scope.py tests/test_typed_asset_graph.py
```

The fixture tests exercise deterministic baselines, authorized and denied
scope, no-network rejection, additions, service-state changes, unchanged
snapshots, alert deduplication, scope changes, sequence replay, clock rollback,
digest tampering, durable restart/checkpoint behavior, transaction rollback,
idempotent cycle retries, symlink rejection, and database-size limits. The
monitoring worker tests also cover parent/child verification, source-evidence
lineage, unresolved summaries, and offline campaign risk-report integration.
The boot-epoch suite covers idempotent registration, epoch-change lease reset
with run requeue, staged-candidate survival across a simulated reboot with
idempotent commit replay, foreign-boot fail-closed boundaries, clock-skew
tolerance semantics, populated v5-to-v6 migration, host-slot clearing, and
worker registration order. The migration suite asserts schema version 6, the
`boot_id` columns, and the `monitoring_boot_epoch` table.
