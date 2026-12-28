# WAL v4 AEAD — Design Proposal and Cryptographic Change Control

**Status:** Proposal only — not an approved cryptographic specification  
**Tracking:** [Issue #206](https://github.com/Ismail-Benali/HELIOS-NET/issues/206)  
**Baseline:** `master` at `cd89cb49a0e7f38a4e1daf479d4d9ac91f3763ca`  
**Compatibility rule:** v1/v2/v3 bytes and readers are frozen.

## 1. Decision

HELIOS-NET will not invent or maintain a home-grown cipher, stream construction, MAC, KDF, or AEAD composition.

WAL v4 should use a maintained cryptographic library and a standard AEAD API. The preferred candidate for an isolated prototype is AES-256-GCM-SIV (RFC 8452) through Python's maintained `cryptography` AEAD API. AES-256-GCM is retained as a benchmark comparator, not as a silent fallback. The final primitive and parameters require a separate recorded decision and independent cryptographic review.

This document does not authorize implementation or production activation of v4.

## 2. Current format and compatibility boundary

The current `core/wal.py` supports legacy v1/v2 and v3. V3 uses a per-file salt, PBKDF2-HMAC-SHA256 (100,000 iterations) to derive separate 32-byte encryption and MAC keys, a random 128-bit per-record nonce, an HMAC-SHA256 counter keystream, and a separate HMAC-SHA256 authentication tag.

That construction is bespoke. This review does not claim it is broken; it is not a standard AEAD construction with an independent cryptographic review.

Rules:

- Never change v1/v2/v3 encryption, derivation, framing, or serialization in place.
- Keep legacy readers available for the documented compatibility period.
- Do not silently convert a v3 file when opening it.
- Do not append v4 records to a v3 file. A file has exactly one format version.
- Migration writes a new file, verifies it, retains the original, and only then performs an explicit operator-controlled switch.

## 3. Threat model

### Assets

- Confidentiality of WAL payloads at rest.
- Integrity and authenticity of records, including transaction boundaries.
- Monotonic LSN and transaction ordering.
- Recoverability after process crash, host restart, partial write, backup restore, or key rotation.
- Availability of the original journal during migration.

### Adversary capabilities in scope

- Read, copy, truncate, reorder, replace, or modify WAL bytes without possessing the key.
- Supply a wrong key or cause a key identifier mismatch.
- Replay old records or splice records from another WAL.
- Cause process interruption between nonce generation, record write, fsync, transaction commit, and metadata update.
- Observe public format metadata, record lengths, and timing.

### Out of scope / residual risks

- A compromised process while keys or plaintext are in memory.
- A privileged attacker who can read both the WAL and its active key material.
- Malicious or compromised cryptographic-library binaries or platform RNG.
- Side channels outside the guarantees of the selected library and platform.
- Availability against disk exhaustion or destructive filesystem compromise.

The key file adjacent to the WAL remains a material risk. Production deployment should prefer an externally managed secret or OS-backed secret store. File ACLs are defense in depth, not encryption-at-rest against an attacker who can read both files.

## 4. Candidate format requirements

The exact binary layout is deliberately not fixed here. The implementation ADR must define canonical byte encodings, maximum lengths, and parser behavior before code is written.

The header should be self-describing and authenticated, with at least:

- Magic and format version.
- AEAD algorithm identifier and tag length.
- KDF identifier and parameters.
- Salt and key identifier.
- Header length and reserved fields, which must be rejected unless defined.
- Any format feature flags.

Each record should encode a bounded frame and include as authenticated associated data (AAD):

- Format/version and immutable header identity.
- Record type and flags.
- LSN and transaction identifier.
- Transaction boundary semantics (begin, data, commit, rollback).
- Encoded ciphertext length and any immutable framing fields.

The parser must reject unknown algorithms, KDFs, parameters, flags, duplicate fields, non-canonical encodings, oversized values, and truncated headers before attempting decryption. Authentication failure is fatal and must never be treated as an empty log or skipped record.

## 5. Key derivation and lifecycle

Candidate:

- Require a high-entropy 32-byte master key for v4.
- Derive a per-file 32-byte key with HKDF-SHA256 using a random per-file salt and a domain-separation context containing the format and algorithm identifiers.
- Store a non-secret key identifier, not the key itself, in the authenticated header.
- Keep key material out of the WAL directory where operationally possible.

HKDF is not a password-hardening function and cannot add entropy to a weak human passphrase. If passphrases are ever supported, that requires a separate reviewed password-KDF design with explicit parameters and migration rules.

Key rotation is not automatic in the first v4 release. Define backup, restore, key loss, key replacement, and re-encryption procedures before exposing rotation controls. Never overwrite or discard the old key while any retained WAL/backup still depends on it.

## 6. Nonce strategy — unresolved gate

AES-GCM requires strict nonce uniqueness for each key. AES-GCM-SIV is nonce-misuse resistant, but repeated nonces still reveal equality relationships and degrade security bounds; operational reuse remains prohibited. The final design must choose and justify one of:

1. Random 96-bit nonces with a conservative per-key record limit, collision analysis, secure RNG requirements, and mandatory file/key rotation before the limit; or
2. A deterministic per-file nonce prefix plus a monotonically allocated counter, with a proven crash/restart/high-water-mark protocol that prevents reuse even for torn or uncommitted records.

Do not assume the committed LSN alone is a safe nonce counter: a crash can leave an encrypted but uncommitted record, and replay may otherwise reuse its sequence. Any deterministic scheme must reserve nonce space durably before encryption or recover the maximum allocated counter from all physical frames, including incomplete tails.

No nonce scheme is approved by this proposal. Nonce reuse under AES-GCM is a critical failure.

## 7. Library and primitive selection

Initial prototype candidate: AES-256-GCM-SIV through Python `cryptography` AEAD API. AES-256-GCM is a benchmark comparator only; no runtime fallback or negotiation is permitted.

Selection criteria:

- Maintained package with a stable, high-level AEAD API.
- Supported Python 3.12+ and the project's supported Windows/Linux targets.
- No custom cipher/mode/MAC implementation in HELIOS code.
- Published known-answer vectors and clear exception semantics.
- Explicit nonce and AAD handling.
- Reproducible dependency pinning/lock strategy and vulnerability monitoring.
- Benchmark of representative WAL record sizes and throughput on supported platforms.

AES-256-GCM-SIV is the preferred candidate for the WAL failure model; AES-256-GCM is measured only as a comparison baseline. The repository must select one primitive for a version, not negotiate algorithms silently at runtime. Algorithm agility means an explicitly versioned future format, not an unbounded algorithm menu in one version.

## 8. Required verification suite

### Codec and cryptographic API

- Known-answer tests from authoritative vectors for the exact selected AEAD.
- Encrypt/decrypt round trips: empty, small, boundary, and maximum permitted payloads.
- Wrong key, wrong nonce, modified ciphertext, modified tag, modified AAD, and truncated tag all fail closed.
- Tampering with LSN, transaction ID, record type, frame length, or header identity fails authentication.
- Unknown version/algorithm/KDF/flags and malformed/non-canonical headers are rejected.
- Nonce uniqueness policy is tested at allocation, restart, concurrency, and failure boundaries.
- No plaintext or key material appears in serialized records or logs.

### WAL semantics and compatibility

- Golden v1/v2/v3 fixtures continue to replay identically.
- Existing legacy bytes are not rewritten on open or replay.
- v4 replay preserves record order, LSN, transaction boundaries, and fail-closed semantics.
- Reordered, duplicated, cross-file-spliced, truncated, and middle-corrupted records fail closed.
- Process restart and concurrent writers cannot reuse a nonce or LSN.
- Torn final record and incomplete transaction recovery follows a documented operator policy; authenticated middle corruption is never silently truncated.

### Migration

- Offline-only by default; explicit input/output paths and explicit source/target keys.
- Immutable source backup and audit record.
- Verify source and destination record counts, ordering, LSNs, transaction boundaries, and semantic payload equality.
- fsync destination file and parent directory before atomic switch.
- Refuse overwrite, same-path migration, wrong key, partial source, unsupported version, and insufficient disk space.
- Crash injection at every migration stage, rollback procedure, and idempotent resume behavior.
- Never delete the source or old key automatically.

### Platform and release

- Linux and Windows CI.
- POSIX mode/owner checks and Windows DACL checks.
- Multi-process and crash/restart tests.
- Dependency/SBOM and vulnerability review.
- Independent cryptographic review of the format, nonce strategy, key lifecycle, and implementation before production enablement.

Passing these tests is evidence of implementation conformance, not a proof of cryptographic security.

## 9. Cryptographic change-control policy

After v4 is approved and frozen:

1. Algorithm, key size, KDF, nonce construction, tag size, AAD encoding, header layout, and record framing are treated as security-critical protocol constants.
2. Tests include fixed known-answer vectors and golden binary fixtures.
3. CI fails on unreviewed changes to these constants, vectors, or fixtures.
4. Any change requires a new format version or an explicitly compatible protocol amendment, a migration plan, security review, and an owner-approved PR.
5. Refactors may not alter cryptographic bytes. Differential tests must prove byte-for-byte equivalence.
6. No agent or automated maintenance task may modify the cryptographic codec or its frozen tests without explicit authorization.
7. Dependency upgrades are reviewed for cryptographic API/behavior changes and validated against the vectors and fixtures.

A test suite cannot prevent a maintainer with repository write access from changing both implementation and tests. Enforce this policy with branch protection, CODEOWNERS/reviews, protected CI checks, and restricted write permissions.

## 10. Delivery sequence

1. Review this threat model and select the AEAD, KDF, nonce strategy, and key lifecycle.
2. Implement a standalone v4 codec without changing the WAL writer or legacy readers.
3. Add known-answer, mutation, compatibility, and cross-platform tests.
4. Integrate v4 behind explicit opt-in; default behavior remains unchanged.
5. Build offline migration, verification, backup, and rollback tooling.
6. Obtain independent cryptographic review and resolve findings.
7. Enable v4 only after all release gates and operator documentation are complete.

## 11. Current disposition

This proposal does not define a production WAL v4 format, writer, migration, or activation. The isolated AES-256-GCM-SIV adapter and its RFC-vector tests exist in PR #223; the adapter is not imported by `TransactionalWAL`, does not allocate nonces, derive keys, or define frames, and does not change v1/v2/v3.

The prototype-level work completed on the PR branch is:

- RFC 8452 Appendix C.2: all 24 AES-256 vectors; Appendix C.3: both counter-wrap vectors.
- Authentication rejection for wrong key, nonce, AAD, ciphertext and tag, plus the empty-ciphertext/all-zero-tag forgery regression canary.
- Exact 12-byte nonce validation on both encrypt and decrypt paths, including 11-byte and 13-byte negative cases.
- Explicit rejection of ciphertext shorter than the 16-byte tag before calling the linked backend. Exactly 16 bytes remains valid for an authenticated empty plaintext.
- Repeated-nonce behavior characterization, with operational nonce reuse still prohibited.
- A primitive-only AES-GCM-SIV versus AES-GCM benchmark on Linux and Windows hosted runners.

The compatibility workflow now installs the exact `requirements-dev.txt` dependency set, reports the actual Python/cryptography/OpenSSL backend, executes the adapter, environment-verifier, and benchmark-methodology tests on both operating systems, and only then benchmarks. It runs three separate hosted-runner jobs per OS. Each job uses fresh independent CSPRNG keys for the two algorithms, warms both encryption and decryption, and collects at least 50 measured samples for 64 KiB and 1 MiB payloads. Exact-head CI evidence is required after any subsequent change; older runs do not validate a new head.

These results close prototype conformance and workflow consistency work only. They do not close protocol security gates. Anti-rollback/freshness, byte-exact framing/AAD, nonce allocation and per-key limits, key provisioning/lifecycle, application frame bounds, truncation/recovery semantics, migration, and independent applied-cryptography review remain open. No production writer/reader or migration is authorized.


## 12. Mathematics, physics, and research track

The WAL cryptographic design will use mathematics rigorously, but it will not replace reviewed primitives with a new cipher invented for this repository.

Mathematical work that is appropriate and valuable:

- Specify the security goals formally: confidentiality, ciphertext integrity, authenticity, nonce-respecting security, and explicit failure behavior.
- Model nonce collision/reuse risk and per-key data/invocation bounds quantitatively.
- Prove framing and state-machine invariants: unique record sequence allocation, transaction ordering, crash consistency, and no nonce reuse after recovery.
- Use domain separation and key derivation with precise byte-level definitions.
- Where feasible, model the protocol and adversary games in EasyCrypt or another established proof assistant; distinguish a model proof from proof that the production Python/native implementation refines that model.
- Use property-based and stateful testing to explore malformed frames, concurrency, crash points, and replay histories.

Physics is not a substitute for cryptographic analysis. Classical WAL encryption is grounded in mathematics, probability, information theory, and computer engineering. Quantum mechanics becomes relevant only if the threat model includes a future quantum adversary; that calls for a separate post-quantum cryptography assessment using standardized, reviewed algorithms, not a physics-inspired custom cipher.

A research-only track may explore post-quantum key establishment or signatures for future HELIOS components, but it must remain separate from the WAL data-encryption format until there is a concrete requirement, standards review, implementation support, and migration case.

## 13. Nonce decision record — intentionally not frozen

The design review must compare at least:

- Deterministic per-file counter allocation with a durable reservation/high-water mark that is persisted before encryption, including torn-write, restore-from-backup, concurrent-process, and filesystem rollback analysis.
- Random 96-bit nonces from the operating system CSPRNG with a formally justified per-key invocation/data cap, collision analysis, and mandatory key/file rotation.
- A standardized nonce-misuse-resistant AEAD option, but only if a maintained library supports it on all project platforms and an independent review approves the operational trade-offs.

Do not select a counter merely because LSNs are monotonic: a crash, rollback, copied backup, or concurrent writer can cause reuse unless allocation is durably coordinated. Do not select random nonces with an arbitrary record limit; derive the limit from the exact primitive's security bounds, data volume, and deployment model.

The Python `cryptography` AEAD documentation explicitly warns that a nonce must never be reused with a given key and describes the 12-byte nonce interface for AESGCM. This is an implementation constraint, not by itself a complete WAL nonce policy.

## 14. Research and verification deliverables

Before v4 implementation is enabled, the review package should contain:

1. A formal security-goal and adversary model.
2. A nonce collision/reuse analysis and crash/recovery state-machine argument.
3. A byte-exact format specification and independent parser review.
4. Known-answer tests and adversarial mutation tests.
5. A documented distinction between proofs about an abstract construction, tests of the library API, and tests of HELIOS integration.
6. A decision on whether formalization in EasyCrypt is proportionate to the threat model and available expertise.
7. An independent cryptographic review with findings and remediation evidence.

No claim of mathematical proof, physical security, or cryptographic assurance should be made solely because the test suite passes.


## 15. Quantitative nonce-risk analysis (illustrative, not a policy)

For uniformly random 96-bit nonces under one key, the birthday approximation for at least one collision after q encryptions is:

`P(collision) ≈ q(q−1) / 2^97`

Illustrative magnitudes:

| Encryptions under one key | Approximate collision probability |
|---:|---:|
| 2^20 | 2^-57 |
| 2^24 | 2^-49 |
| 2^32 | 2^-33 |

These values illustrate why a random-nonce design needs an explicit, conservative per-key invocation budget. They are not approved limits and do not account for all GCM security bounds, total processed blocks, multi-user deployments, or the exact applicable NIST requirements. The final limit must be derived from the selected standard, library, deployment scale, and acceptable risk, then enforced in code and operational monitoring.

For deterministic nonces, the analysis must establish a durable uniqueness invariant across: concurrent processes, process crash before/after encryption, torn writes, host restart, restoring an old filesystem snapshot, copying a WAL to another host, and key reuse. If a backup restore can roll the counter backwards while retaining the same key, the system must refuse encryption until it rotates to a fresh key or reconciles a trusted high-water mark.

The design review must explicitly choose the acceptable failure mode: fail closed when uniqueness cannot be established, rather than attempt a best-effort nonce guess.


## 16. Primitive-selection decision — preferred candidate, not production approval

**Preferred candidate for the isolated v4 prototype: AES-256-GCM-SIV (RFC 8452), via the maintained `cryptography` AEAD API.**

Reasoning:

- WAL has crash, restore, and multi-process failure modes that make strict nonce uniqueness operationally difficult.
- AES-GCM-SIV is specified as nonce-misuse resistant. Repeating a nonce is not catastrophic in the same way as ordinary GCM, although misuse still degrades security and must not become normal operation.
- The `AESGCMSIV` class is available in `cryptography` starting at version 42.0.0, accepts a 32-byte key and 12-byte nonce, and authenticates AAD with a 16-byte tag. However, version 42.0.0 is not a safe floor for this suite: on 44.x, encrypting an empty plaintext raises `ValueError`, and older linked OpenSSL backends accept the empty-ciphertext/all-zero-tag forgery (CVE-2026-45446). The documented and enforced minimum is `cryptography>=46.0.7`, which both fixes CVE-2026-39892 and rejects the zero-tag forgery; the zero-tag regression canary in `tests/test_wal_v4_aead.py` fails CI on any vulnerable backend.
- This is a better fit for the WAL failure model than choosing ordinary AES-GCM solely for familiarity.

Important qualifications:

- RFC 8452 is an IRTF Informational RFC, not an Internet Standards Track specification. The algorithm has a public specification and independent analysis, but this does not substitute for implementation review.
- The `cryptography` API may raise `UnsupportedAlgorithm` when the linked OpenSSL build lacks support. CI must verify actual availability on every supported OS/Python combination; do not silently fall back to AES-GCM or a custom implementation.
- A 96-bit random nonce remains the prototype default candidate. Nonce repetition under GCM-SIV is less catastrophic, not free: it can reveal equality relationships and degrades the security bound. Continue to monitor per-key invocations/data volume and rotate keys according to a reviewed policy.
- Prototype benchmarks must compare AES-256-GCM-SIV with AES-256-GCM on supported hardware and realistic WAL payload sizes. Performance alone cannot override the misuse-resistance requirement.
- If Windows/Linux support is inconsistent, evaluate the supported-library AES-SIV API as a separate candidate; do not change algorithms at runtime.

This decision authorizes only a throwaway/isolated compatibility and benchmark spike. It does not freeze the v4 wire format, authorize production code integration, or close the independent-review gate.

## 17. Prototype acceptance gates

### Completed on the isolated prototype branch (must be revalidated on the exact current head)

1. Exact `cryptography==46.0.7` development pin and AESGCMSIV availability check.
2. RFC 8452 AES-256 Appendix C.2 vectors (24/24) and Appendix C.3 counter-wrap vectors (2/2), including encrypt/decrypt comparison to published outputs.
3. Modified key, nonce, AAD, ciphertext and tag rejection, plus the empty-ciphertext/all-zero-tag forgery canary.
4. Exact 12-byte nonce validation on both API paths, including 11-byte and 13-byte rejection; short ciphertext rejection before backend invocation.
5. Repeated-nonce characterization, explicitly not a nonce reuse policy.
6. Primitive-only AES-GCM-SIV/AES-GCM benchmark artifacts on hosted Linux and Windows runners.
7. Adapter remains isolated; `core/wal.py`, `TransactionalWAL`, and legacy v1/v2/v3 behavior are unchanged.

### Workflow hardening in this PR update

- Install dependencies from `requirements-dev.txt`, not a separately hard-coded cryptography version.
- Fail if the exact cryptography pin is missing or duplicated, if the installed version differs, or if AES-GCM-SIV is unavailable.
- Record Python, platform, cryptography and actual linked OpenSSL versions in CI logs and benchmark output.
- Run the full adapter, environment-verifier, and benchmark-methodology test suites on Linux and Windows before benchmarking.
- Require exact-head green CI; earlier workflow runs are superseded by any new commit.

### Still open — not prototype acceptance claims

- Define application-level frame/AAD size limits and parser pre-allocation bounds.
- Approve a durable nonce lifecycle and per-key invocation/byte budget.
- Specify key provisioning, derivation, storage, rotation, backup, restore and revocation.
- Specify anti-rollback/freshness anchoring and atomicity with transaction commit/fsync.
- Specify canonical byte-exact framing/AAD and complete-frame golden vectors.
- Define tail truncation, torn-write and committed-prefix recovery semantics.
- Complete migration/rollback design and crash-injection tests.
- Obtain an attributable independent applied-cryptography review and resolve its findings.

Passing the prototype tests is evidence of API conformance on tested environments, not proof of protocol security or production readiness.


## 18. Internal assessment checkpoint — 2026-12-26

The internal assessment is recorded in [`WAL-V4-INTERNAL-CRYPTOGRAPHIC-ASSESSMENT.md`](WAL-V4-INTERNAL-CRYPTOGRAPHIC-ASSESSMENT.md). It is not an independent external audit and does not approve production use. Its Critical/High findings remain blocking. Keep this adapter isolated from `TransactionalWAL`; preserve v1/v2/v3 unchanged.

### RFC conformance follow-up — 2026-12-26

The replacement prototype PR #223 expands the primitive known-answer suite to all 24 AES-256 vectors from RFC 8452 Appendix C.2, including the five AAD=01 cases, three non-aligned-AAD cases, and eight randomized-key/nonce cases, plus both Appendix C.3 counter-wrap vectors. These tests validate the linked library API against published outputs; they do not prove the WAL protocol, anti-rollback, nonce lifecycle, or production integration.

### Conformance suite completion and safe floor — 2026-12-27

The committed suite now covers 24/24 AES-256 vectors from Appendix C.2 (parsed programmatically from the RFC text, not hand-copied) and 2/2 Appendix C.3 counter-wrap vectors, and adds a regression canary rejecting the empty-ciphertext/all-zero-tag forgery class (CVE-2026-45446). The development pin is raised to `cryptography==46.0.7` to clear CVE-2026-39892 (fixed in 46.0.7); verify the OpenSSL version bundled with each wheel on all supported platforms rather than relying on the Python package version alone. These additions advance the F-06 primitive-conformance gate only; the Critical/High protocol findings remain open.

## 19. Linked OpenSSL backend and advisory handling — 2026-12-28

The Python package version alone is not a complete backend identity. CI must record the actual linked OpenSSL version on every supported runner. The compatibility workflow now runs the environment verifier and full adapter tests before benchmarking; do not infer a fixed OpenSSL version from the `cryptography` pin.

Two advisory classes require separate treatment:

- The empty-ciphertext/all-zero-tag behavior is guarded by a negative regression canary. A passing canary establishes the tested high-level API behavior on that runner; it does not establish that every OpenSSL EVP path or every deployment backend is patched.
- The AES-GCM-SIV IV-length advisory concerns malformed nonce lengths. HELIOS' adapter validates exactly 12 bytes before invoking the backend on both encrypt and decrypt. The 11-byte and 13-byte regression cases exercise that application boundary. This is defense in depth for this adapter, not evidence that the linked OpenSSL build itself contains the upstream fix.

Do not claim that a Python package pin clears every vulnerability in its bundled or linked OpenSSL. Assess exposure against the actual API path, validated inputs, runner backend version, and deployment build. Any deployment using a different system or dynamically linked OpenSSL must repeat the backend verification and tests.


## 20. Hosted-runner primitive benchmark — 2026-12-28 (three-run matrix)

This section supersedes the earlier single-run, 15-sample exploratory snapshot. The updated workflow ran three separate GitHub-hosted jobs on each OS (six jobs total), each with a fresh process and independently generated ephemeral keys.

### Measurement method

- Python 3.12.16 on Ubuntu 24.04 and Python 3.12.10 on Windows.
- `cryptography==46.0.7`; both wheel backends reported `OpenSSL 3.5.6`.
- AES-GCM-SIV availability verified before tests and benchmarking; no fallback path exists.
- All 86 WAL v4 adapter, environment-verifier, and benchmark-methodology tests passed in each job.
- 150 measured operations per algorithm for 0, 64, 1,024 and 4,096-byte payloads; 50 measured operations per algorithm for 64 KiB and 1 MiB payloads.
- Ten warm-up operations per payload size, warming both encryption and decryption.
- Each benchmark process generates separate 256-bit CSPRNG keys for GCM-SIV and GCM. Keys are neither logged nor persisted. A per-key 96-bit counter nonce advances across all payload sizes and warm-up/measured operations.
- Reported medians and p95s below are the median of the three independent job-level statistics. The range column shows the minimum-to-maximum of the three job-level medians.

### 1 MiB primitive results

| OS | Algorithm | Encrypt median / p95 (ms) | Decrypt median / p95 (ms) | Run-to-run median range (encrypt / decrypt, ms) |
|---|---|---:|---:|---:|
| Ubuntu 24.04 | AES-256-GCM-SIV | 3.116 / 3.179 | 2.697 / 2.739 | 2.445–3.120 / 2.093–2.701 |
| Ubuntu 24.04 | AES-256-GCM comparator | 0.721 / 0.735 | 0.283 / 0.294 | 0.405–0.725 / 0.069–0.285 |
| Windows | AES-256-GCM-SIV | 3.345 / 4.563 | 3.401 / 3.962 | 3.251–3.362 / 3.396–3.406 |
| Windows | AES-256-GCM comparator | 0.392 / 0.427 | 0.329 / 0.372 | 0.299–0.444 / 0.322–0.624 |

On these hosted runners, the median GCM-SIV latency was approximately 4.3× the GCM comparator for encryption and 9.5× for decryption on Ubuntu; on Windows it was approximately 8.5× and 10.3×, respectively. The variation between jobs, especially in the GCM comparator, remains visible in the range column.

These are primitive-only microbenchmarks. They do not measure WAL framing, KDF, production nonce allocation, locks, fsync, transaction grouping, concurrency, storage latency, crash recovery, or end-to-end HELIOS throughput. Three jobs per OS improve repeatability but do not constitute controlled hardware benchmarking or a production workload study. GCM remains a comparator only and is not an authorized fallback. Do not change the selected prototype primitive based solely on these measurements.

### Linked backend advisory note

All six jobs reported `cryptography 46.0.7` with linked `OpenSSL 3.5.6`. That OpenSSL version is below the upstream fixed versions cited for the AES-GCM-SIV empty-tag and IV-length advisories. The zero-tag regression canary passed through the tested Python API, and the adapter rejects non-12-byte nonces before backend invocation. These are path-specific regression results and input guards; they do not establish that the bundled OpenSSL source itself is patched. Any deployment using a different wheel, system OpenSSL, or dynamically linked backend must record its actual backend and repeat the relevant tests.
