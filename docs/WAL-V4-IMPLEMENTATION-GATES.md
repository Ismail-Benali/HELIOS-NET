# WAL v4 — Implementation and Release Gate Closure Plan

**Status:** Engineering plan; not a protocol approval or production authorization.  
**Tracking issue:** [#206](https://github.com/Ismail-Benali/HELIOS-NET/issues/206)  
**Design proposal:** [PR #207](https://github.com/Ismail-Benali/HELIOS-NET/pull/207)  
**Benchmark work:** [PR #209](https://github.com/Ismail-Benali/HELIOS-NET/pull/209)  
**Compatibility invariant:** existing WAL v1/v2/v3 readers and bytes remain unchanged.

## 1. Current evidence baseline

- The current v3 writer uses a custom HMAC-SHA256 counter keystream plus encrypt-then-MAC construction. It remains the active implementation; this plan does not approve it for new production deployments.
- PR #207 contains an isolated AES-256-GCM-SIV adapter and RFC 8452 known-answer / tamper tests. The adapter is not connected to `TransactionalWAL`, does not allocate nonces, derive keys, define persistent framing, or migrate files.
- PR #207 is still Draft and is based on an older master checkpoint. GitHub currently reports it as not mergeable. Reconcile it with current master using a reviewed merge/rebase; do not force-push or assume its old CI evidence applies to a new head.
- PR #209 is merged. Its benchmark is an AEAD payload microbenchmark, not an end-to-end WAL transaction, batching, fsync, storage, or recovery benchmark. The recorded initial measurements show AES-GCM-SIV materially slower than AES-GCM; this is a performance trade-off to measure, not grounds for an unreviewed fallback.
- No independent cryptographic review has been completed. Green CI and RFC test vectors establish API/vector conformance, not cryptographic assurance.

## 2. Non-negotiable compatibility and activation rules

1. A WAL file has exactly one format version. Never append v4 records to a v1/v2/v3 file.
2. Never rewrite legacy bytes in place. Legacy readers remain available for the documented compatibility period.
3. Opening or replaying a legacy file must not silently migrate it.
4. v4 writes remain disabled by default and require explicit operator opt-in only after all release gates pass.
5. Unknown version, algorithm, KDF, parameter, feature flag, malformed/non-canonical framing, wrong key, and authentication failure must fail closed.
6. No custom cipher, stream construction, MAC, KDF, nonce generator, or fallback negotiation may be introduced.
7. No change to RiskScorer, Anomaly Engine, TemporalAssetGraph, evidence correlation, ranking, or network-analysis behavior is in scope.

## 3. Gate register

| Gate | Required evidence | Current disposition |
|---|---|---|
| G0 — Branch reconciliation | PR #207 based on current master; conflict-reviewed diff; exact-head CI | **Open** — stale base / not mergeable |
| G1 — Independent cryptographic review | Named independent reviewer; threat model, primitive choice, AAD, key derivation, nonce policy and implementation findings; remediation record | **Blocked** — reviewer/review not yet available |
| G2 — Frozen wire format | Byte-exact header/frame grammar, canonical encoding, identifiers, bounds, error taxonomy, golden fixtures | **Open** — proposal only |
| G3 — Key lifecycle | 32-byte high-entropy master-key provisioning, HKDF context, key IDs, rotation/revocation, backup/restore/loss, platform protection | **Open** — requirements drafted, no v4 implementation |
| G4 — Nonce lifecycle | Chosen allocator and formal state invariants across concurrency, crash, torn writes, restart, snapshot rollback, backup restore and copied WALs | **Open / critical** |
| G5 — Standalone codec | Separate v4 reader/writer codec, fixed vectors, parser hardening, AAD coverage, fail-closed behavior | **Prototype only** |
| G6 — Legacy compatibility | Golden v1/v2/v3 fixtures, byte-for-byte preservation, unchanged replay semantics | **Open** — must be added to v4 integration suite |
| G7 — Recovery and migration | Offline migration, immutable source backup, semantic equivalence, fsync ordering, atomic switch, crash injection, rollback and idempotent resume | **Not implemented** |
| G8 — Representative performance | Repeated independent runs; transaction sizes and batch sizes; transaction + fsync latency; storage metadata; raw JSON; Linux/Windows | **Incomplete** — current benchmark is microbenchmark only |
| G9 — Release approval | Independent review resolved, all CI gates green on exact head, operator runbook, explicit opt-in and rollback exercise | **Blocked** |

## 4. Nonce policy decision work — no selection is made here

The design review must compare at least two implementable choices:

### A. Durable deterministic allocation

A per-file counter can make uniqueness auditable only if allocation is serialized across all writers and the reserved high-water mark is made durable before a nonce is used. Crash recovery must skip unused reserved values rather than roll the counter back.

The analysis must cover:
- Concurrent processes and duplicate writer instances.
- Crash before reservation, after reservation, after encryption, during write, and after WAL fsync.
- Torn/corrupt allocator metadata and lock-file replacement.
- Host restart and filesystem rollback.
- Snapshot/backup restore and cloned writable copies of the same WAL.
- Key rotation or a trusted external monotonic epoch before any write after a rollback-capable restore.

A counter derived only from the WAL LSN is not sufficient: restoring an older WAL snapshot can roll the LSN back while retaining the same key.

### B. Random 96-bit nonces

A CSPRNG-based scheme requires a reviewed per-key invocation and total-data budget, a collision analysis for the actual multi-file/multi-host deployment, enforcement and monitoring of that budget, and a rotation/failure policy. A generic birthday estimate alone is not a complete GCM-SIV security bound.

### C. Primitive-specific constraint

AES-256-GCM-SIV is the current prototype candidate, not an approved production decision. Nonce-misuse resistance reduces the impact of accidental reuse; it does not make reuse an acceptable operating policy. The final reviewer must evaluate the exact RFC/library limits, nonce construction, message sizes, invocation count, and deployment threat model.

**Required failure behavior:** if nonce uniqueness or the applicable per-key budget cannot be established, refuse encryption. Never guess, reset, or silently reuse a nonce.

## 5. Key lifecycle and AAD decisions

A detailed non-selection decision record is maintained in [WAL v4 Nonce and Key Lifecycle ADR](WAL-V4-NONCE-KEY-LIFECYCLE-ADR.md). It compares durable counter reservation and random 96-bit nonce candidates, records snapshot/restore/clone risks, defines key lifecycle requirements, and lists the deployment facts and tests required before a decision. Neither candidate is approved.


Before coding the persistent format, freeze:
- Master-key entropy and provisioning contract; reject password-like inputs unless a separately reviewed password KDF is explicitly selected.
- HKDF-SHA256 salt and exact domain-separation/context bytes.
- Key identifier semantics and authenticated binding between header, key ID, and derived file key.
- Rotation, revocation, backup/restore, key loss and recovery behavior.
- Canonical AAD byte encoding covering format/version, immutable header identity, algorithm/KDF identifiers, record type, flags, LSN, transaction ID/boundary, and ciphertext length.
- Length bounds and parser rejection rules for unknown or duplicate fields.

The exact binary grammar and cryptographic constants must be reviewed and frozen before the codec is connected to persistent WAL files.

## 6. Required test and migration matrix

- RFC/library known-answer vectors for every supported platform/backend.
- Empty, minimum, boundary and maximum-size payloads.
- Wrong key; modified nonce, AAD, ciphertext and tag; truncation; malformed and non-canonical headers/frames.
- Cross-record reorder, duplicate, splice and tamper attempts.
- Concurrent writers and allocator restart/crash tests.
- Key loss, backup/restore, rotation and revoked-key behavior.
- POSIX permission/ownership and Windows DACL enforcement.
- v1/v2/v3 golden fixture replay and byte-for-byte preservation.
- Offline migration checks for record count, ordering, LSNs, transaction boundaries and semantic payload equality.
- Destination fsync and parent-directory durability where supported; atomic switch; immutable source retention; crash injection at every migration stage; rollback and idempotent resume.
- Linux and Windows CI on the exact commit.

A test suite is conformance evidence, not a substitute for independent cryptographic review or power-loss validation.

## 7. Performance acceptance

Do not compare only raw AEAD calls. Measure representative WAL behavior:
- Small, median and large record distributions.
- Single-record and batched transactions.
- Encryption/decryption throughput and p50/p95/p99 latency.
- Commit latency including file flush/fsync and directory metadata operations.
- Startup replay and recovery scan time.
- CPU and memory use.
- Linux and Windows runner/storage metadata.
- Multiple independent repetitions with raw machine-readable results and variance.

AES-GCM may remain a benchmark comparator. It must not become an automatic fallback. Any final algorithm choice must be made on security suitability first, then acceptable measured performance.

## 8. Execution order

1. Reconcile PR #207 against current master and rerun all required workflows on the resulting exact head.
2. Obtain independent review of the threat model and candidate construction before finalizing protocol constants.
3. Resolve G2–G4 in a versioned ADR: format, key lifecycle, and nonce lifecycle.
4. Implement a standalone v4 codec behind a separate module and explicit opt-in; keep legacy code paths unchanged.
5. Add golden compatibility, adversarial, concurrency, crash/recovery and platform ACL tests.
6. Build the offline migration and rollback tool; never auto-migrate on open.
7. Run representative repeated WAL I/O benchmarks.
8. Resolve independent review findings and obtain explicit operator/release approval.

## 9. Current stop conditions

Do not:
- Connect the current prototype to `TransactionalWAL`.
- Enable v4 writes by default or in production.
- Alter the v1/v2/v3 byte layout or legacy reader behavior.
- Implement nonce allocation from LSN alone.
- Add silent AES-GCM fallback or a custom cryptographic construction.
- Build an automatic in-place migration.
- Claim WAL v4 is cryptographically reviewed, production-ready, or stable.

This plan is intentionally a gate-closure artifact. It records the remaining work and decision evidence without pretending that unresolved cryptographic decisions have been made.
