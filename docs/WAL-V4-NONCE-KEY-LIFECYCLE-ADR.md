# WAL v4 — Nonce and Key Lifecycle Decision Record

**Status:** Decision record in progress; no production policy approved.  
**Tracking:** Issue #206; implementation gates: `docs/WAL-V4-IMPLEMENTATION-GATES.md`.  
**Scope:** AES-256-GCM-SIV prototype candidate only. This record does not authorize connecting it to `TransactionalWAL`.

## 1. Decision status

No nonce allocator or key lifecycle is selected. The repository does not yet have enough deployment facts or independent cryptographic review to safely freeze these decisions. The following are mandatory invariants and candidate trade-offs for that review.

## 2. Mandatory invariants

1. Never encrypt a record unless the active key identity, key epoch, nonce policy, and per-key usage budget are known and valid.
2. A nonce allocation must be unique within its required scope for the active key. Misuse resistance is not permission to reuse nonces.
3. An allocator must be safe under concurrent writers, process crashes, host restart, partial/torn writes, filesystem rollback, snapshot restore, and copied writable WALs.
4. A committed LSN is not by itself a safe nonce counter. An encrypted but uncommitted tail or restored snapshot can roll logical state backwards.
5. A restored or cloned writable copy must not continue under the same key/nonce namespace unless a trusted monotonic external epoch or a newly provisioned key creates a provably disjoint namespace.
6. If uniqueness, key identity, allocator integrity, or usage budget cannot be established, encryption fails closed. No reset-to-zero, best-effort random fallback, or automatic algorithm fallback.
7. Nonce and key metadata must be authenticated as part of the frozen canonical header/AAD.
8. Existing v1/v2/v3 files remain read-only compatible and are never silently migrated.

## 3. Candidate A — durable counter reservation

**Model:** A per-file nonce prefix combined with a monotonic counter. The allocator reserves a range and durably persists the new high-water mark before any nonce in that range is used.

**Advantages**
- Uniqueness can be audited from reservation state.
- Counter exhaustion is explicit and measurable.
- Process restart can safely skip unused reserved values.

**Risks and conditions**
- Reservation must be serialized across every writer that can use the same key/namespace.
- The durable reservation must be atomic and survive the storage failure model being claimed.
- A torn/corrupt reservation record must stop writes, not trigger counter reset.
- A restored snapshot may roll the counter back. A local counter alone cannot detect this.
- Two cloned writable copies can allocate the same future values unless restore/clone is fenced by an external monotonic epoch or each copy receives a new key.
- Lock-file semantics, network filesystems, process fencing and Windows/Linux parity require explicit validation.

**Minimum evidence:** multi-process contention tests; crash injection before/during/after reservation; restart tests; torn metadata tests; snapshot rollback and clone tests; filesystem-specific durability evidence; independent review of the state machine.

## 4. Candidate B — random 96-bit nonces

**Model:** Generate a nonce using the operating system CSPRNG for every record and enforce a conservative, reviewed per-key invocation and total-data budget.

**Advantages**
- No mutable counter file or lock protocol.
- Independent writers do not coordinate nonce allocation.
- Snapshot rollback does not roll back the CSPRNG state under normal OS operation, although cloned VM/RNG-state and key cloning still require analysis.

**Risks and conditions**
- Collisions remain probabilistic, not impossible.
- The accepted per-key invocation/data limits must be derived from the selected primitive's standard and exact library implementation, not guessed from a birthday estimate alone.
- The application must persist and enforce usage budgets safely across restarts and replicas.
- VM snapshot cloning, weak entropy at early boot, RNG failure, and restored key copies must be in the threat model.
- A budget counter itself can roll back; if that can permit over-budget operation, a trusted external quota or key rotation on restore is required.

**Minimum evidence:** approved CSPRNG source and failure behavior; formal per-key limits; multi-process/multi-host collision and budget analysis; snapshot/clone tests; rotation and fail-closed behavior; independent review.

## 5. Candidate comparison

| Property | Durable counter | Random nonce |
|---|---|---|
| Coordination | Required for shared namespace | No per-record coordination |
| Uniqueness guarantee | Deterministic only with durable, non-rollbackable state | Probabilistic under reviewed usage limits |
| Crash handling | Reserve-before-use; skip gaps | CSPRNG plus durable budget handling |
| Snapshot rollback | Critical unless externally fenced | Still critical for key cloning, RNG cloning and budget rollback |
| Multi-host use | Requires shared serialization or disjoint namespaces | Requires fleet-wide per-key budget governance |
| Operational complexity | High allocator/storage complexity | High cryptographic budget/restore governance |
| Fail-closed trigger | Corrupt or stale reservation state | RNG failure, unknown key usage, or budget exhaustion |

Neither candidate is approved by this comparison. A hybrid is not automatically safer and would require its own reviewed construction.

## 6. Key lifecycle requirements

Before implementation, freeze the following in a versioned ADR:

- **Provisioning:** a high-entropy 32-byte master key from an approved secret-management source. Do not treat a human password as a 256-bit key.
- **Derivation:** HKDF-SHA256 with explicit salt and immutable domain-separation context. Record exact byte strings, not informal labels.
- **Identity:** immutable key ID and key epoch bound into authenticated header data. Key ID is an identifier, not secret material.
- **Storage:** keep key material outside the WAL directory where possible; define POSIX permissions and Windows DACL requirements. Prefer an OS-backed or external secret store for production.
- **Rotation:** no in-place key overwrite. Define how active writers are fenced, how new WAL files receive a new key epoch, and how retained old WALs remain readable.
- **Revocation/loss:** define behavior when a key is missing, revoked, or unavailable. Never skip encrypted records or silently create a replacement key.
- **Backup/restore:** key and WAL backups must be versioned and tested together. A restored writable copy must be fenced from the original nonce namespace.
- **Audit:** log key IDs and lifecycle events, never key bytes, plaintext, or secret-derived material.

## 7. Primitive-specific review

AES-256-GCM-SIV is only the isolated prototype candidate at this stage. Its nonce-misuse resistance reduces some consequences of accidental reuse; it does not make reuse an accepted policy. The independent reviewer must assess RFC 8452 requirements and bounds, exact implementation/library support, message-size limits, per-key invocation/data limits, nonce policy, and the complete deployment threat model.

AES-GCM remains a benchmark comparator only. It must never be selected automatically as a runtime fallback.

## 8. Required decision inputs

Before selecting a candidate, the project owner/reviewer must establish:

- Whether a WAL can be opened writable by more than one process.
- Whether multiple machines can write the same logical WAL or share the same key.
- Whether WAL directories are backed up, snapshotted, cloned, or restored into writable service.
- Supported filesystem and durability guarantees on Linux and Windows.
- Maximum records, bytes, record size, and expected key lifetime per WAL/key.
- Key storage/provisioning mechanism and operator restore workflow.
- Whether external monotonic fencing or a secret-manager-issued epoch is available.

Unknown answers remain explicit blockers, not assumptions.

## 9. Required tests before approval

- Concurrent allocator and writer tests across processes.
- Crash injection at every state transition.
- Torn/corrupt metadata and lock replacement.
- Snapshot rollback, clone, restore, and split-brain simulations.
- Key rotation, revocation, loss, and unavailable-secret behavior.
- Usage-budget exhaustion and accounting rollback tests.
- Linux and Windows filesystem/ACL tests.
- Authentication of nonce, key ID, key epoch, LSN, transaction ID, record type, flags, and frame length as canonical AAD.
- Fuzzing and malformed/non-canonical parser inputs.
- Independent review report and remediation evidence.

## 10. Stop conditions

Until the decision is approved:
- Do not implement a nonce allocator.
- Do not derive nonce values from LSN alone.
- Do not use a local counter as proof against snapshot rollback.
- Do not claim random nonces remove restore/clone risks.
- Do not connect the adapter to `TransactionalWAL`.
- Do not enable v4 writes or automatic migration.
- Do not change legacy v1/v2/v3 readers or writers.

**Outcome:** this record narrows the decision and defines evidence required. It intentionally does not choose a nonce policy or key lifecycle without the missing deployment facts and independent cryptographic review.
