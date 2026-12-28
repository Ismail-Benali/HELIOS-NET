# WAL v4 Internal Cryptographic Assessment

**Assessment type:** Internal engineering/security review; not an independent external audit.  
**Assessment date:** 2026-12-26  
**Repository baseline:** `master` at `0f40df7659f9c655642c6db2b21502da644b9395`  
**Prototype reviewed:** PR #207, branch `security/wal-v4-aead-design`, head `e3cdebe74db8eba5c9e8b75fe017f5bb5d9bacef`  
**Scope:** Isolated AES-256-GCM-SIV adapter and proposal only.  
**Production status:** Not approved; no v4 writer/reader/nonce allocator/KDF is integrated into `TransactionalWAL`.

## Executive disposition

The primitive choice **AES-256-GCM-SIV via the maintained `cryptography` AEAD API is a reasonable prototype candidate** for a journal whose nonce state may be affected by crashes, restore, or multiple writers. RFC 8452 explicitly recommends random nonces and describes misuse resistance as a mitigation, not permission for intentional reuse.

The current adapter is small and delegates the cryptographic operation to the library. The local test environment used `cryptography 46.0.4`; three RFC 8452 AES-256-GCM-SIV vectors (empty plaintext, 8-byte plaintext, and an AAD-bearing vector) reproduced the expected ciphertext/tag exactly.

**However, WAL v4 is not cryptographically ready.** The most consequential unresolved issues are not a defect in AES-GCM-SIV itself. They are protocol-level: authenticated framing is not specified byte-for-byte, no nonce/key lifecycle is implemented, and AEAD alone cannot detect rollback or truncation of a previously valid journal. The current prototype cannot establish these properties because it only accepts caller-supplied key, nonce, plaintext, and AAD.

No change to the production WAL or legacy v1/v2/v3 code is recommended from this assessment.

## Evidence reviewed

- `core/crypto/wal_v4_aead.py` at PR #207 head.
- `tests/test_wal_v4_aead.py` at PR #207 head.
- `docs/WAL-V4-AEAD-DESIGN.md` and its nonce/key lifecycle sections.
- `requirements-dev.txt` pin for `cryptography==46.0.4`.
- RFC 8452, especially Sections 1, 4–6, 9 and Appendix C.2/C.3: https://www.rfc-editor.org/rfc/rfc8452.html
- `cryptography 46.0.4` AEAD API documentation: https://cryptography.io/en/46.0.4/hazmat/primitives/aead/
- RFC 5869 (HKDF): https://www.rfc-editor.org/rfc/rfc5869.html
- NIST SP 800-38D (GCM; comparator only): https://csrc.nist.gov/pubs/sp/800/38/d/final

## Experiment log

### E1 — Local backend availability

- Runtime: Python 3.13 in the assessment environment.
- Package: `cryptography 46.0.4`.
- `AESGCMSIV` imported and instantiated successfully.
- Result: PASS for this one environment only. This does not replace Windows/Linux CI or verify every supported OpenSSL/package build.

### E2 — RFC 8452 AES-256-GCM-SIV known-answer vectors

Verified exact output against RFC 8452 Appendix C.2:
- Test vector 1: empty plaintext and empty AAD.
- Test vector 2: 8-byte plaintext and empty AAD.
- AAD-bearing vector: 4-byte plaintext and 12-byte AAD.

All three ciphertext-plus-tag outputs matched the RFC values byte-for-byte.

Result: PASS for these three vectors in the local backend. The repository currently includes only the first two C.2 vectors. Expand coverage to the full applicable AES-256 C.2 set and Appendix C.3 counter-wrap tests before treating the primitive test suite as complete.

### E3 — Adapter behavior inspected

Observed:
- Enforces a 32-byte key and 12-byte nonce.
- Requires immutable `bytes` inputs for plaintext/AAD/ciphertext.
- Returns ciphertext with a 16-byte tag appended.
- Maps `InvalidTag` to a single authentication error.
- Does not return plaintext when the library raises `InvalidTag`.
- Does not allocate nonces, derive keys, encode AAD, parse records, or persist state.

Result: No direct cryptographic misuse found in the thin wrapper from source inspection. This is not a proof of memory safety, constant-time behavior, backend correctness, or protocol security; those responsibilities primarily belong to the maintained library and the future integration.

### E4 — Repeated-nonce test interpretation

The existing test confirms determinism for identical key/nonce/plaintext/AAD and confirms that a different plaintext produces a different output which still decrypts. This is a behavioral characterization only. It does not establish a nonce policy, quantify security bounds, or make nonce reuse acceptable.

RFC 8452 says nonce misuse resistance avoids catastrophic failure, but repeated nonces can reveal equality relationships; it recommends random nonces and provides message/size bounds. Intentional reuse remains prohibited by this project policy.

## Findings

### F-01 — No nonce allocation or per-key usage accounting exists

**Severity: High — release blocker.**

The adapter accepts arbitrary caller-provided nonces. There is no allocator, OS-CSPRNG call, per-key invocation counter, byte-volume counter, key epoch, or fail-closed limit enforcement.

RFC 8452 recommends randomly chosen 96-bit nonces. It provides example limits for a target distinguishing advantage of 2^-32; for random nonces, examples include 2^32 messages up to 8 GiB each, 2^48 up to 32 MiB each, or 2^64 up to 128 KiB each. These are theorem-bound examples under the RFC assumptions, not an automatic operational quota for HELIOS. The actual WAL record size and aggregate per-key volume must be bounded and monitored.

**Required:** define a per-file key scope, use OS CSPRNG 96-bit nonces for each record, account for messages and bytes per derived key, and rotate to a fresh derived key before a conservative approved limit. Do not build a deterministic LSN nonce. On RNG/entropy failure or usage-accounting uncertainty, fail closed.

### F-02 — AEAD does not provide journal freshness or anti-rollback

**Severity: Critical — protocol blocker.**

A valid older WAL snapshot remains cryptographically valid. Replacing the current WAL with a previously valid file, or restoring an older backup together with its valid metadata, can pass every per-record AEAD check. AAD binding of LSN and transaction IDs does not prove that the file contains the newest committed state.

**Required:** define a trusted freshness anchor outside the rollback domain (for example, an independently protected monotonic checkpoint or remote/OS-backed state) that binds file identity, key epoch, and highest committed sequence/hash. Specify how this anchor is updated atomically relative to WAL fsync and transaction commit. If no trusted anchor is available, document that whole-file rollback cannot be detected and do not claim rollback protection.

### F-03 — Tail truncation and crash recovery are underspecified

**Severity: High — protocol blocker.**

A final incomplete frame can result from a crash, but an attacker can also truncate a valid suffix. If replay simply ignores an incomplete final record, a valid committed transaction may disappear without an authentication error. Per-record AEAD does not distinguish accidental tail damage from malicious removal of the tail.

**Required:** specify durable commit/checkpoint semantics and tie the latest committed LSN/hash to the freshness anchor in F-02. Define exact treatment for: partial length prefix, partial ciphertext, invalid tag at tail, missing commit record, authenticated middle corruption, and valid but uncommitted records. Never silently truncate an authenticated middle record or silently accept a missing committed suffix.

### F-04 — No byte-exact framing/AAD contract exists

**Severity: High — protocol blocker.**

The design lists candidate AAD fields but has no frozen binary encoding. The prototype test uses a hand-written string such as `format=v4;lsn=7;kind=record`, not a canonical production encoder. Without a byte-exact format, ambiguity, field omission, cross-file splicing, downgrade, duplicate-field, and parser differential risks cannot be meaningfully tested.

**Required:** publish a canonical binary specification with fixed integer endianness, explicit field widths, bounded lengths, canonical reserved-field rules, immutable file identifier, key epoch, record type, LSN, transaction ID, and length. Authenticate the complete immutable header (directly in every record AAD or via a separately authenticated header commitment). Include file identity and format version in AAD. Define a deterministic test vector for the complete frame, not just the AEAD primitive.

### F-05 — Key lifecycle and HKDF are design notes only

**Severity: High — release blocker.**

No KDF, master-key provisioning, key identifier binding, key rotation, revocation, backup/restore, or key-loss implementation exists. HKDF is appropriate for deriving a per-file key from high-entropy key material, but it cannot turn a password into a strong key.

**Required:** define HKDF-SHA256 Extract/Expand inputs byte-for-byte: high-entropy input key material, per-file random salt, fixed versioned `info` domain string including algorithm and file identity, output length 32 bytes, and a key ID authenticated in the header/AAD. Specify secret-store integration, key epochs, backup/restore, revocation, and re-encryption. Never store the master key beside the WAL. Do not permit key ID alone to select an unauthenticated algorithm or downgrade path.

### F-06 — Prototype test suite is too small to be a complete primitive conformance suite

**Severity: Medium.**

Only two AES-256 RFC 8452 Appendix C.2 vectors are included. The test suite has useful round-trip, AAD/ciphertext/tag tampering, wrong-key, and boundary payload tests, but lacks the full applicable RFC vector set and Appendix C.3 counter-wrap coverage.

**Required:** import all AES-256 C.2 vectors and C.3 tests from the RFC into tests with provenance comments; test both encrypt and decrypt against expected outputs; keep independent vectors separate from round-trip tests.

### F-07 — Backend size limits and application frame limits are not defined

**Severity: Medium.**

RFC 8452 defines primitive maximum plaintext/AAD lengths of 2^36 bytes. The pinned `cryptography 46.0.4` documentation states its AEAD methods raise `OverflowError` above 2^31-1 bytes. A WAL parser must impose a much smaller application-specific maximum before allocating or calling the AEAD API. The adapter currently passes lengths through and exposes backend exceptions.

**Required:** define a practical WAL frame and AAD maximum far below both limits, validate lengths before allocation/decryption, handle `OverflowError` as a bounded input rejection, and test oversized length prefixes without allocating attacker-controlled memory.

### F-08 — Repeated-nonce characterization can be misread as policy approval

**Severity: Medium.**

The current test name includes “misuse resistance” and verifies expected deterministic behavior. It is useful as a characterization but could be misinterpreted as permission to reuse a nonce. It does not measure equality leakage or security-bound degradation.

**Required:** keep the test but add explicit documentation that nonce reuse is prohibited operationally; make the nonce allocator reject duplicate values in test/debug configurations; add a negative allocator test. Do not rely on a probabilistic runtime cache as the uniqueness guarantee.

## Design decisions from this assessment

| Topic | Disposition |
|---|---|
| AES-256-GCM-SIV primitive candidate | Accept for isolated prototype; not production approval |
| 32-byte key / 12-byte nonce / 16-byte tag | Matches RFC 8452 |
| Random 96-bit nonces | Preferred direction per RFC; limits and implementation still open |
| Deterministic LSN nonce | Reject |
| HKDF-SHA256 per-file key | Reasonable candidate; exact inputs and lifecycle open |
| Byte-exact frame/AAD | Not specified; blocker |
| Anti-rollback / freshness | Not provided by AEAD; blocker |
| Tail truncation recovery | Not specified; blocker |
| v1/v2/v3 compatibility | Keep frozen; no changes recommended |
| Production integration | Reject until blockers are closed |

## Required next engineering sequence

1. Write the threat model distinction between integrity and freshness; choose and specify the trusted anti-rollback anchor.
2. Define transaction commit/checkpoint and tail-truncation recovery against that anchor.
3. Freeze byte-exact header/record encoding and AAD with golden full-frame vectors.
4. Define random nonce generation and per-key message/byte budgets; do not implement a deterministic counter.
5. Specify and implement HKDF/key lifecycle only after the format/identity inputs are frozen.
6. Expand RFC primitive conformance tests and enforce application frame limits.
7. Build a standalone codec and state-machine tests with crash injection, multi-process concurrency, snapshot restore, rollback, truncation, reordering, splicing, and wrong-key scenarios.
8. Re-review the exact integrated implementation. Keep PR #207 Draft and do not change `TransactionalWAL` or legacy codecs before these gates pass.

## Limits of this assessment

This was source inspection, standards/documentation research, and a local primitive-vector experiment. It did not include a full repository checkout, production integration, fuzzing, formal proof, side-channel evaluation, Windows runner execution by this reviewer, independent human review, or review of every dependency binary/build artifact. No external audit has been performed.

**Final status: WAL v4 cryptographic design remains NOT APPROVED for production.**


## Addendum — 2026-12-28 prototype conformance status

This addendum supersedes only the historical F-06 primitive-vector coverage statement above; it does not change the protocol findings or approve production use.

- The isolated PR #223 prototype now covers all 24 AES-256 known-answer vectors in RFC 8452 Appendix C.2 and both Appendix C.3 counter-wrap vectors. The test data was parsed from the RFC text and checked byte-for-byte.
- A regression canary rejects the empty-ciphertext/all-zero-tag forgery class. The canary is evidence about the tested high-level `cryptography` API path on the CI backend, not a claim that every OpenSSL EVP path is patched.
- The adapter rejects non-12-byte nonces before backend invocation on encrypt and decrypt; the tests include 11-byte and 13-byte inputs. This mitigates malformed-IV exposure through this adapter but does not establish that the linked OpenSSL build is itself patched for the upstream IV-length advisory.
- The adapter rejects ciphertext shorter than the 16-byte authentication tag before backend invocation. A 16-byte tag-only ciphertext remains a valid input shape for empty plaintext and must be authenticated by the primitive.
- The compatibility workflow previously installed `cryptography==46.0.4` while the development pin was `46.0.7`. The PR update removes that mismatch by installing from `requirements-dev.txt`, checking the exact installed version, recording the linked OpenSSL version, and running the full primitive/environment test suites before benchmarking. Exact-head CI remains the required evidence after the update.

**F-06 disposition:** primitive vector coverage is closed for the isolated adapter, subject to exact-head CI. **F-01/F-02/F-03/F-04/F-05/F-07 and independent review remain blocking.** In particular, application frame limits are not established by the primitive adapter tests; the WAL parser and canonical frame/AAD contract do not yet exist.


### Exact CI backend observation — 2026-12-28

The PR #223 compatibility workflow recorded `cryptography 46.0.7` with linked `OpenSSL 3.5.6` on both Linux and Windows. The empty-ciphertext/all-zero-tag canary and the 11-/13-byte nonce rejection tests passed through the Python adapter on both runners. This is evidence for the adapter's tested API path only. OpenSSL 3.5.6 is below the upstream fixed versions for the cited AES-GCM-SIV advisories; the adapter's nonce-length guard reduces exposure through this code path but does not patch the linked library or protect unrelated direct EVP use. Keep this as a deployment/backend review item and do not claim a clean OpenSSL vulnerability status from the Python package pin.
