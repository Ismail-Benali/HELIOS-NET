# Monitoring Stability Contracts

**Status:** Design baseline for Issues #185–#188. This document is not evidence that the controls are implemented. Recurring monitoring remains disabled.

## Goals and invariants

- Every network action remains behind the exact active `ScopeEnforcer` and a valid lease/fencing token.
- A denied or malformed target must be rejected before DNS, reservation, or socket activity.
- Partial collection, transient DNS failure, cancellation, or retry exhaustion must never advance a complete checkpoint or make removals actionable.
- Wall-clock timestamps are for audit/display. Deadlines, pacing, and elapsed durations use monotonic clocks.
- No automatic destructive recovery, silent history pruning, scheduler activation, or WAL format/cryptography change is part of this work.
- Existing RiskScorer, TemporalAssetGraph, anomaly, ranking, and evidence-correlation algorithms remain unchanged.

## 1. Fleet-wide request governance — Issue #185

### Contract

Introduce a reservation-provider protocol with an atomic operation over:
- a deployment namespace;
- a normalized destination identity (hostname and, where relevant, destination IP);
- a configured minimum interval and optional global token budget;
- a bounded reservation TTL and caller deadline.

The existing SQLite reservation implementation remains the local/shared-ledger backend. A distributed backend is optional and must use an atomic server-side primitive (for example Redis Lua or an equivalent transactional compare-and-set). It must not be implemented as a read-then-write client sequence.

### Failure policy

- If fleet-wide enforcement is configured as required and the provider is unavailable, timed out, or cannot prove the reservation, fail closed before the network request.
- Never silently downgrade to per-process or per-SQLite limits.
- A deployment that explicitly selects local mode must be clearly reported as single-ledger scope, not fleet-wide protection.
- Reservation wait must fit within both the collection deadline and the current lease budget.
- DNS accounting must state whether the unit is resolver invocation or individual A/AAAA wire query/retry. The first implementation may count resolver invocations, but must not claim wire-query-level enforcement.

### Acceptance

Two independent workers using distinct SQLite files but one distributed provider cannot exceed the configured host/global rate. Tests cover duplicate reservations, provider outage, timeout, expiry, clock skew, process restart, and no request after failed reservation.

**Implementation status (2026-12-24):** Implemented in the distributed-governance work branch. `engine/request_governance.py` provides the backend protocol, validated fixed-spacing budgets, deterministic idempotency IDs, a schema-v8 SQLite adapter, and an optional Redis Lua adapter. Redis requires explicit namespace initialization, a healthy AOF-backed primary with appendfsync=always and maxmemory-policy=noeviction, and pins the namespace to both an operator epoch and the Redis process `run_id`; restart/promotion or clock uncertainty fails closed until an operator verifies persistence continuity and explicitly reconciles. Both one-shot monitoring and verification workers accept the same injected backend/budget while retaining scope, lease, cancellation, and deadline checks around waits. The new Redis CI workflow runs two independent processes with distinct SQLite files against one Redis service and checks global and per-host atomic admission-slot spacing. The Redis adapter is single-primary only; it does not promise strict global caps across asynchronous failover. Exact-head CI is still required before this implementation is treated as delivered. SQLite remains the default, pins one host-pacing/idempotency policy per ledger, and explicitly rejects a non-zero global budget. Redis initialization pins the complete namespace policy; workers with mismatched intervals or retention fail closed.

## 2. Runtime CPU/RSS governance — Issue #186

### Contract

Separate hard enforcement from telemetry:
- Linux: container/cgroup limits are the hard deployment boundary; report detected cgroup v1/v2 CPU and memory limits.
- Windows: use Job Objects for process memory/CPU controls where supported.
- Other environments: report unsupported hard enforcement explicitly. Do not present sampled RSS checks as a hard cap.
- Bound worker/process concurrency and queue admission before spawning work.
- Cancellation must stop future DNS/probe callbacks, release or expire leases safely, and preserve staged-candidate recovery.

Configuration must validate positive finite CPU/memory limits, process count, and cancellation grace period. A requested hard limit that cannot be enforced must fail startup or require an explicit non-production override; no silent best-effort mode.

### Acceptance

Platform integration tests prove a child process cannot exceed the configured hard memory/CPU policy (or prove the capability is unavailable and startup fails closed). Offline tests cover configuration, queue backpressure, cancellation, no post-cancel network callback, and lease fencing. Benchmarks record CPU time, peak RSS, queue wait, and cancellation latency.

**Status (2026-12-23):** Implemented by PR #199. `engine/worker_budgets.py` provides strict budget configuration, cgroup v1/v2 and Windows Job Object capability detection, fail-closed startup validation with an explicit non-production override, hard-limited process spawning (Job Object memory/CPU-rate on Windows; validated deployment cgroup as the hard boundary on Linux), a bounded worker admission gate with queue backpressure, a one-shot cancellation token checked before every pacing and host-request network boundary in both one-shot workers, and in-process peak-RSS/CPU-time/queue-wait/cancellation-latency telemetry reported as measurements, never as a hard cap. Cancellation stops subsequent network callbacks while the claimed run, its staged candidate, and the claimed child verification task stay lease-fenced and recoverable. Platform coverage: the Linux CI job validates cgroup-bounded spawning and the Windows CI job proves Job Object memory enforcement via a bounded-allocation kill test; both platforms prove off-mechanism fail-closed dispatch. Exact-head CI is the merge gate for PR #199.

## 3. Retry, partial failure, and clock policy — Issue #187

### Retry classification

- Retryable: bounded transient resolver/network errors, provider throttling, and explicitly transient storage contention.
- Terminal: scope denial, malformed input, credential rejection, incompatible schema, invalid lease/fencing token, and integrity/authentication failure.
- Partial: any collection where a required in-scope family/host/probe budget/deadline did not complete. Partial runs are terminally recorded as partial and cannot stage or commit a complete candidate.
- Retry attempts are explicit queue claims, bounded by configured attempts and total elapsed budget. Use capped exponential backoff with injected jitter and idempotency; no hidden infinite loop.

### Time semantics

- Use injected monotonic time for elapsed budgets, pacing, and in-process deadlines.
- Use wall time for persisted audit timestamps and externally meaningful lease expiry only with a persisted watermark and explicit skew policy.
- Backward wall-clock movement must not extend a lease or permit stale ownership. Large forward jumps must produce a classified clock anomaly and conservative lease handling rather than silently expiring/reclaiming work.
- Monotonic clock reset/reboot invalidates old in-memory pacing slots; it must not rewrite audit history or lower persisted lease watermarks.
- Revalidate owner, token, fencing generation, and expiry inside every durable mutation.

### Acceptance

Deterministic injected-clock tests cover backward/forward jumps, monotonic reset, lease expiry during collection/commit, retry exhaustion, duplicate retry, crash/reclaim, and partial DNS/HTTP outcomes. Invariants prove partial results cannot advance checkpoints or emit actionable removals.

## 4. SQLite archive and WAL recovery — Issue #188

### SQLite monitoring ledger

- Quiesce new work and drain/expire leases before archival.
- Use SQLite's online backup API or a documented consistent snapshot mechanism; do not copy only the main database file while WAL mode may be active.
- Verify the backup with `PRAGMA integrity_check`, expected schema version, row counts/checkpoint continuity, and a restore into a new isolated directory.
- Retain the source database and backup until restore verification succeeds. Archive and retention are operator-invoked; no silent deletion.

### Encrypted HELIOS WAL

- Preserve damaged/torn tails and original bytes.
- Diagnose frame boundaries, authentication/integrity failures, incomplete transaction envelopes, and commit-marker state without modifying the source.
- Recovery must be a separate operator-approved action that writes a recovered copy and records what was discarded or retained.
- Never truncate, rewrite, or regenerate keys automatically. Do not change current on-disk format or cryptographic construction in this work.
- Standard AEAD migration remains a separate independently reviewed and versioned migration.

### Acceptance

Fault-injection tests cover process termination during append/transaction, disk-full/write failure, torn final frame, incomplete transaction, backup during active writes, restore verification, and refusal to overwrite damaged source data. Runbooks include commands, expected outputs, stop conditions, backup retention, and explicit data-loss warnings.

**Status (2026-12-24):** Implemented by PR #200. `engine/monitoring_archive.py` delivers the ledger half: `check_quiesce()`/`wait_for_quiesce()` report active lease and queued/running run blockers with a bounded injectable-clock wait that fails closed (expired leases count as drained; non-ledger databases fail closed); `create_consistent_backup()` snapshots exclusively through SQLite's online backup API (never an ad-hoc file copy; existing destinations refused; failed copies removed); `verify_archive()` checks integrity_check, foreign_key_check, schema version, per-table row counts, and checkpoint continuity, optionally against the reference ledger so row loss or checkpoint regression cannot pass; `archive_ledger()` composes quiesce + backup + reference verification; `restore_archive()` restores into a new isolated directory and is verified against the backup before it is reported. No deletion, pruning, or rewriting of ledger history exists in the module; retention is an operator decision. `core/wal_recovery.py` delivers the WAL half: `diagnose_wal()` walks a damaged log read-only and classifies torn frame headers, invalid frame lengths, torn payloads, authentication failures, invalid payloads, transaction-envelope violations, and incomplete transaction tails, reporting the durable committed prefix and a source digest without ever modifying the source, its key file, or its lock file, and without minting keys; `recover_wal_copy()` is the separate operator-approved action (`operator_approval=True` required) that writes a recovered copy of the durable committed prefix, copies an existing key file verbatim, verifies the copy replays exactly the diagnosed committed records — by per-record digest comparison, not just the record count — and records the discarded byte range and reason in a sidecar report; the source is never truncated, rewritten, or re-keyed, its digest is re-verified after the copy, and recovery enforces artifact ownership end to end (the destination and every `.key`/`.lock`/sidecar artifact path must be absent before it starts, and failure cleanup removes only files the run created). A ledger that has never enqueued a run reports no run blockers while non-ledger databases still fail closed. `docs/OPERATIONS-ARCHIVE-RECOVERY.md` is the runbook with commands, expected outputs, stop conditions, retention policy, fault playbooks, and data-loss warnings. Fault-injection tests (`tests/test_monitoring_archive.py`, `tests/test_wal_recovery.py`, no skips, platform-neutral) cover process termination during transactions and mid-write, disk-full cleanup, power-loss truncation and page corruption, torn final frames, tampered ciphertext, backup during uncommitted writes, restore verification, reference row-loss detection, overwrite refusal, pre-existing-artifact preservation, content-mismatch rejection, and source-modification detection. Exact-head CI is the merge gate for PR #200; the WAL on-disk format and cryptographic construction are unchanged.

## Delivery order

1. **Completed:** PR #183 inline-credential rejection is merged.
2. **Partially implemented:** PR #190 adds explicit transient classification, capped exponential backoff with jitter, durable not-before scheduling, and bounded attempt/elapsed budgets. Retries are restricted to pre-discovery failures with no staged candidate. This does not complete #187.
3. **Completed:** #187 wall/monotonic clock semantics, backward/forward jump policy, partial-failure classification, and crash/lease-reclaim fault tests are closed by PR #196.
4. **Completed:** #186 runtime CPU/RSS limits and cancellation boundaries are implemented by PR #199.
5. **Completed:** #188 archive/restore and non-destructive WAL recovery procedures are implemented by PR #200, pending its exact-head CI merge gate.
6. **Implementation prepared:** #185 provider abstraction, idempotent SQLite reservations, optional Redis Lua coordinator, worker injection, and two-process/two-ledger Redis integration test are implemented on `feat/distributed-request-governance`; exact-head CI is pending.
7. Verify Redis service integration, SQLite v6→v7 migration, Linux/Windows worker suites, and all exact-head checks; update `docs/SESSION_HANDOFF.md` and `ROADMAP.md` with the final evidence.
8. Keep recurring scheduling disabled; do not claim strict HA/failover enforcement from asynchronous Redis replication.

A design document or passing unit test alone does not certify production readiness. Each workstream requires exact-head CI and documented operational evidence.
