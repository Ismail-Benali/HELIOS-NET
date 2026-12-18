# HELIOS-NET WAL Cryptographic and Recovery Review

**Initial review date:** 2026-12-17  
**Remediation status verified:** 2026-12-18  
**Scope:** Static review of `core/wal.py` and `tests/test_wal.py` on the current master ancestry.  
**Disposition:** Remediation required before production use. No WAL code or on-disk format was changed by this review.

## Executive assessment

The current WAL has useful protections: a per-file salt, separate encryption and MAC keys derived with PBKDF2-HMAC-SHA256, a fresh 128-bit nonce per v3 record, HMAC-SHA256 authentication checked with `compare_digest`, and a key file intended to be owner-only on POSIX. The v3 record construction is a custom HMAC-counter keystream plus encrypt-then-MAC. This review does **not** establish that this construction is cryptographically broken; it does establish that it is non-standard and has not been independently reviewed as an AEAD construction.

The findings below describe the implementation at the initial review commit. Subsequent PRs have closed the integrity, transaction-atomicity, key-provisioning, cross-process serialization, and record-size findings. Operator recovery of incomplete tails and migration to a standard AEAD remain open.

**Current recommendation:** keep recurring monitoring and production use disabled until an operator-led incomplete-tail recovery procedure is implemented and independently reviewed, and a separately versioned standard-AEAD format plus offline migration is designed and verified. Preserve the v1/v2/v3 readers. Do not rewrite existing WAL records or change the format in place.

## Remediation status — 2026-12-18

The findings are retained as the original static-review record. Their current status is:

| Finding | Current status | Evidence / remaining work |
|---|---|---|
| WAL-01 integrity and wrong-key failures | **Resolved — PR #173** | Replay now raises `WALIntegrityError` on authentication/payload failures and refuses partial replay or append behind an integrity failure. |
| WAL-02 truncated/corrupt tails | **Partially mitigated — PRs #173 and #176** | Truncated frames/headers and incomplete transactions fail closed; future writes are blocked. There is still no operator recovery workflow to identify the last verified committed offset and safely recover a torn final tail. |
| WAL-03 transaction commit boundary | **Resolved — PR #176** | Authenticated begin/record/commit envelopes and a separate durable commit-marker barrier prevent replay from exposing an incomplete transaction. |
| WAL-04 key-file durability and ACLs | **Resolved for current provisioning path — PR #179** | Exclusive key creation, POSIX permissions/fsync, Windows protected owner+SYSTEM DACL verification, race serialization, and fail-closed initialization are covered. |
| WAL-05 cross-process writer serialization | **Resolved for cooperating HELIOS processes — PR #177** | A cross-platform advisory lock covers transaction lifetime, standalone append, and startup replay/LSN initialization. External writers that ignore the lock remain outside this guarantee. |
| WAL-06 record-size write bound | **Resolved — PR #173** | Write paths enforce the same maximum record-size bound that replay accepts. |
| WAL-07 standard AEAD | **Open production gate** | V3 remains a custom HMAC-counter keystream plus encrypt-then-MAC construction. Independent cryptographic review and a separately versioned standard-AEAD migration remain required. |
| WAL-08 self-describing KDF/key lifecycle | **Open production gate** | Algorithm/KDF/key identifiers, parameter agility, rotation, and recovery metadata require a new versioned format and migration plan. |

The PRs above did not change the existing v1/v2/v3 WAL bytes or the custom v3
cryptographic construction. CI success validates implementation tests; it is
not a cryptographic proof or an independent review.

## Findings

### WAL-01 — High: integrity and wrong-key failures are not surfaced as a distinct error
**Current status:** Resolved by PR #173 (fail-closed integrity handling). The details below document the original defect and are no longer a description of current replay behavior.



**Code locations:** `core/wal.py:282-294`, `387-425`, `_init_lsn()`.

- A v3 HMAC mismatch returns `None`.
- `replay()` silently omits records whose authentication fails and continues scanning later records.
- `_init_lsn()` derives the next sequence number from the records returned by `replay()`. If a wrong key causes every record to fail authentication, the log is indistinguishable from an empty log and the in-memory LSN starts at zero.
- The environment key takes precedence over the key file. A mistyped or rotated environment key can therefore make an existing log appear empty. A subsequent append can write records under the wrong key into the same file, creating a mixed-key log and losing the new records to the original key holder.

This is a data-integrity failure mode, not merely an inconvenient error message. A missing key, wrong key, corrupted record, and genuinely empty log must be distinguishable.

**Required remediation:** introduce an explicit integrity/key error (for example, `WALIntegrityError`) and fail closed on authentication failure. Do not permit append or LSN reset after a non-empty log fails authentication. Provide an explicit operator recovery/override path rather than silently treating failure as an empty log.

### WAL-02 — High: a truncated or corrupt tail is not repaired or quarantined before append
**Current status:** Partially mitigated by PRs #173 and #176. Corrupt/truncated frames and incomplete transactions now fail closed and block future writes. Operator-led tail recovery remains unimplemented; do not truncate or repair WAL files manually.



**Code locations:** `core/wal.py:180-194`, `240-255`, `393-425`, `append()`, `_write_disk()`.

- `replay()` stops at an incomplete frame header, an invalid record length, or a truncated encrypted payload.
- It does not record the last verified offset, truncate the invalid tail, or mark the log as requiring recovery.
- A later append writes at EOF, after the corrupt bytes. Future replay reaches the same bad frame and stops before the newly appended records.
- A partial v3 header (shorter than 20 bytes) is not recognized by `_load_v3_header()`; a full but corrupted v3 header is classified as legacy. In either case, `_encrypt()` can append v2 frames behind the invalid v3 header, while `replay()` interprets the initial bytes as a frame length and stops before those records.

A single interrupted write or header corruption can therefore make later writes permanently unreachable during replay.

**Required remediation:** distinguish a recoverable torn final frame from a mid-stream integrity failure. Under an explicit recovery procedure, truncate only an incomplete final tail to the last verified committed boundary; quarantine and fail closed on a mid-stream authentication failure. Never append behind an unrecovered corrupt tail.

### WAL-03 — High: transaction batches have no durable commit boundary
**Current status:** Resolved by PR #176 using authenticated transaction envelopes and a separate durable commit marker. The original finding is retained below for historical context.



**Code locations:** `core/wal.py:344-378`, `_write_disk()`, `replay()`.

`begin()` buffers records in memory and `commit()` writes the buffered frames sequentially before calling `fsync`. There is no transaction ID, begin marker, commit marker, or authenticated batch envelope in the file. A crash or I/O failure during the write can leave a valid prefix of the buffered records. Replay accepts each valid frame independently and cannot distinguish a fully committed batch from a partially persisted batch.

The current implementation provides in-process buffering, but the file format does not prove crash-atomic transaction commit.

**Required remediation:** in a new versioned format, add a transaction envelope with authenticated transaction identity and a durable commit record (or equivalent atomic batch framing). Replay must apply only complete, authenticated transactions. Add crash-injection tests at each write/fsync boundary.

### WAL-04 — High: key-file creation is not durably or consistently access-controlled
**Current status:** Resolved for the current provisioning path by PR #179. See `docs/WAL-KEY-SECURITY.md` for the implemented POSIX and Windows guarantees and their limits.



**Code locations:** `core/wal.py:106-168`.

- `_write_key()` uses `Path.open("xb")` with the process umask and only calls `chmod(0600)` after the key has already been created and written. With a permissive umask, there is a window in which the raw key may be accessible to other local users.
- If `chmod` fails, `_restrict_key_file()` returns silently. It does not log a warning or refuse to proceed.
- On Windows, `os.chmod(0600)` does not establish or verify a restrictive NTFS DACL. The current non-POSIX branch returns without checking who can read the key.
- The key file is closed after writing but is not explicitly `fsync`'d, and its parent directory is not synced. A crash can therefore leave a durable WAL without a durable key-file directory entry.
- The concurrent-create path can read the key file immediately after another process creates it; it may observe a partially written file and reject it or adopt an incomplete key.

The code documents that the default key is stored beside the WAL, but the filesystem-permission guarantee is not equivalent on POSIX and Windows.

**Required remediation:** create the file atomically with restrictive permissions at creation time (POSIX `O_CREAT|O_EXCL`, `O_NOFOLLOW` where available, mode `0600`), write all bytes, fsync the file and parent directory, and verify permissions. On Windows, use and verify an explicit owner/system-only DACL, or require an externally managed key and fail closed when ACL verification is unavailable. Serialize concurrent key creation with a lock or atomic temp-file/rename protocol.

### WAL-05 — High: no cross-process writer serialization
**Current status:** Resolved for cooperating HELIOS processes by PR #177. The advisory lock does not coordinate external programs that ignore the lock file.



**Code locations:** `core/wal.py:50-70`, `append()`, `commit()`, `_write_disk()`.

The only writer lock is a Python `threading.Lock` on each `TransactionalWAL` instance. It does not coordinate separate instances or processes. Concurrent writers can read the same last LSN, allocate duplicate sequence numbers, or interleave a multi-frame transaction. The key-creation code explicitly anticipates concurrent processes, but WAL append/LSN allocation has no corresponding inter-process lock.

**Required remediation:** use an OS-level lock or a single-writer process/service that owns LSN allocation and file writes. Add multi-process append and concurrent initialization tests on POSIX and Windows.

### WAL-06 — Medium: write path does not enforce the replay record-size limit
**Current status:** Resolved by PR #173; append/encoding enforce the replay size limit.



**Code locations:** `core/wal.py:31`, `append()`, `replay():407-412`.

Replay rejects any frame larger than `_MAX_RECORD_BYTES` (64 MiB), but append does not enforce that limit before writing. A caller can therefore write a record that the same implementation refuses to replay; replay stops at that frame and cannot reach later records.

**Required remediation:** enforce the same bound before allocating/writing a frame, with a clear exception and a test at the boundary.

### WAL-07 — Medium: custom encryption construction should be replaced by a standard AEAD
**Current status:** Open. No AEAD migration or independent cryptographic review has been completed.



**Code locations:** `core/wal.py:21-31`, `171-178`, `210-294`.

V3 uses an HMAC-SHA256 counter-mode keystream and a separate HMAC-SHA256 tag. It has key separation and a fresh random nonce, but it is a custom construction rather than a widely deployed AEAD interface. This review makes no claim that the construction is trivially breakable; the issue is the absence of a standard, independently reviewed AEAD primitive and the maintenance burden of preserving bespoke cryptographic code.

**Required remediation:** for a new format version, evaluate a standard AEAD such as AES-256-GCM or ChaCha20-Poly1305 using a maintained library. Authenticate the format version, record type, sequence/transaction metadata, and framing as associated data. Preserve legacy readers for migration; do not rewrite v1/v2/v3 in place.

### WAL-08 — Medium: KDF/key lifecycle parameters are not self-describing
**Current status:** Open. This requires a new versioned format and migration; no in-place change is authorized.



**Code locations:** `core/wal.py:31-34`, `171-178`, `_load_v3_header()`.

V3 stores a magic value and salt, while PBKDF2 algorithm, iteration count (100,000), output length, and key split are fixed in code. There is no key identifier or rotation metadata. The 16-byte minimum validates length, not entropy; a human-selected 16-byte key is not equivalent to a randomly generated 128-bit key.

**Required remediation:** in the next format version, encode algorithm/KDF identifiers and parameters plus a key identifier. Document that caller-managed keys should be generated randomly (preferably 32 bytes) and backed up securely. Define rotation and recovery procedures before enabling rotation.

## Test coverage gaps

The initial review identified the gaps below. PRs #173, #176, #177, and #179 subsequently added regression coverage for wrong-key/authentication failure, middle-record tampering, malformed/truncated headers and frames, append rejection after damaged tails, oversized writes, incomplete transaction tails, durable commit markers, multi-process serialization, short-write/fsync/key recovery, and Windows DACL enforcement. The earlier tautological key-separation assertion was also corrected.

Remaining test/recovery gaps:
1. There is still no operator recovery command or documented, tested procedure for recovering an incomplete final transaction tail to a verified committed boundary.
2. There is no v4 AEAD migration tool, legacy migration fixture suite, key rotation/loss recovery suite for a new versioned format, or independent cryptographic review.
3. The existing CI suite does not simulate actual power loss or prove filesystem durability on every supported filesystem/platform.

## Migration and remediation plan

Do not change the existing v1/v2/v3 on-disk layout in place. The first two remediation stages are implemented by PRs #173, #176, #177, and #179. The remaining sequence is:

1. **Operator tail recovery:** define a reviewed command/runbook that distinguishes an incomplete final frame/transaction from mid-stream authentication failure; recover only to the last verified committed boundary; preserve an immutable backup and audit record; never silently repair or discard authenticated history.
2. **Versioned v4 design:** use a maintained standard AEAD such as AES-256-GCM or ChaCha20-Poly1305; authenticate format version, record type, sequence/transaction metadata, and framing; encode KDF/algorithm/key identifiers and parameters.
3. **Independent cryptographic review:** review the v4 design and implementation before production use. This is separate from normal CI.
4. **Offline migration tool:** read v1/v2/v3 with the original key, write a new v4 file, fsync and verify record counts/LSNs/transaction boundaries, retain the original file as a backup, and switch files atomically only after verification. Provide rollback and key-backup instructions.
5. **Release gate:** crash-injection, tamper, wrong-key, key-loss, rotation, concurrent-process, Windows ACL, POSIX permission, torn-tail recovery, and legacy-migration tests must pass before the WAL is considered production-ready.

## Review limits

This was a static code review of the current implementation and tests. No cryptanalytic proof, filesystem ACL experiment on Windows, power-loss simulation, or multi-process stress test was run. The findings above are code-path risks supported by inspection; the migration design still requires implementation and verification.
