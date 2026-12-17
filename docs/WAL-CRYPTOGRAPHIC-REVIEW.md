# HELIOS-NET WAL Cryptographic and Recovery Review

**Review date:** 2026-12-17  
**Scope:** Static review of `core/wal.py` and `tests/test_wal.py` on the current master ancestry.  
**Disposition:** Remediation required before production use. No WAL code or on-disk format was changed by this review.

## Executive assessment

The current WAL has useful protections: a per-file salt, separate encryption and MAC keys derived with PBKDF2-HMAC-SHA256, a fresh 128-bit nonce per v3 record, HMAC-SHA256 authentication checked with `compare_digest`, and a key file intended to be owner-only on POSIX. The v3 record construction is a custom HMAC-counter keystream plus encrypt-then-MAC. This review does **not** establish that this construction is cryptographically broken; it does establish that it is non-standard and has not been independently reviewed as an AEAD construction.

The more immediate risks are recovery and integrity semantics. Several corruption, truncation, and wrong-key cases are silently treated as an empty or partial log, and the code can continue appending after the point where replay has already stopped. Transaction batches have no durable commit marker, so a crash during commit can expose a prefix of a transaction as committed.

**Recommendation:** keep recurring monitoring and production use disabled until the high-severity recovery, key-provisioning, and concurrency issues are addressed. Preserve the v1/v2/v3 readers. Do not rewrite existing WAL records or change the format in place.

## Findings

### WAL-01 — High: integrity and wrong-key failures are not surfaced as a distinct error

**Code locations:** `core/wal.py:282-294`, `387-425`, `_init_lsn()`.

- A v3 HMAC mismatch returns `None`.
- `replay()` silently omits records whose authentication fails and continues scanning later records.
- `_init_lsn()` derives the next sequence number from the records returned by `replay()`. If a wrong key causes every record to fail authentication, the log is indistinguishable from an empty log and the in-memory LSN starts at zero.
- The environment key takes precedence over the key file. A mistyped or rotated environment key can therefore make an existing log appear empty. A subsequent append can write records under the wrong key into the same file, creating a mixed-key log and losing the new records to the original key holder.

This is a data-integrity failure mode, not merely an inconvenient error message. A missing key, wrong key, corrupted record, and genuinely empty log must be distinguishable.

**Required remediation:** introduce an explicit integrity/key error (for example, `WALIntegrityError`) and fail closed on authentication failure. Do not permit append or LSN reset after a non-empty log fails authentication. Provide an explicit operator recovery/override path rather than silently treating failure as an empty log.

### WAL-02 — High: a truncated or corrupt tail is not repaired or quarantined before append

**Code locations:** `core/wal.py:180-194`, `240-255`, `393-425`, `append()`, `_write_disk()`.

- `replay()` stops at an incomplete frame header, an invalid record length, or a truncated encrypted payload.
- It does not record the last verified offset, truncate the invalid tail, or mark the log as requiring recovery.
- A later append writes at EOF, after the corrupt bytes. Future replay reaches the same bad frame and stops before the newly appended records.
- A partial v3 header (shorter than 20 bytes) is not recognized by `_load_v3_header()`; a full but corrupted v3 header is classified as legacy. In either case, `_encrypt()` can append v2 frames behind the invalid v3 header, while `replay()` interprets the initial bytes as a frame length and stops before those records.

A single interrupted write or header corruption can therefore make later writes permanently unreachable during replay.

**Required remediation:** distinguish a recoverable torn final frame from a mid-stream integrity failure. Under an explicit recovery procedure, truncate only an incomplete final tail to the last verified committed boundary; quarantine and fail closed on a mid-stream authentication failure. Never append behind an unrecovered corrupt tail.

### WAL-03 — High: transaction batches have no durable commit boundary

**Code locations:** `core/wal.py:344-378`, `_write_disk()`, `replay()`.

`begin()` buffers records in memory and `commit()` writes the buffered frames sequentially before calling `fsync`. There is no transaction ID, begin marker, commit marker, or authenticated batch envelope in the file. A crash or I/O failure during the write can leave a valid prefix of the buffered records. Replay accepts each valid frame independently and cannot distinguish a fully committed batch from a partially persisted batch.

The current implementation provides in-process buffering, but the file format does not prove crash-atomic transaction commit.

**Required remediation:** in a new versioned format, add a transaction envelope with authenticated transaction identity and a durable commit record (or equivalent atomic batch framing). Replay must apply only complete, authenticated transactions. Add crash-injection tests at each write/fsync boundary.

### WAL-04 — High: key-file creation is not durably or consistently access-controlled

**Code locations:** `core/wal.py:106-168`.

- `_write_key()` uses `Path.open("xb")` with the process umask and only calls `chmod(0600)` after the key has already been created and written. With a permissive umask, there is a window in which the raw key may be accessible to other local users.
- If `chmod` fails, `_restrict_key_file()` returns silently. It does not log a warning or refuse to proceed.
- On Windows, `os.chmod(0600)` does not establish or verify a restrictive NTFS DACL. The current non-POSIX branch returns without checking who can read the key.
- The key file is closed after writing but is not explicitly `fsync`'d, and its parent directory is not synced. A crash can therefore leave a durable WAL without a durable key-file directory entry.
- The concurrent-create path can read the key file immediately after another process creates it; it may observe a partially written file and reject it or adopt an incomplete key.

The code documents that the default key is stored beside the WAL, but the filesystem-permission guarantee is not equivalent on POSIX and Windows.

**Required remediation:** create the file atomically with restrictive permissions at creation time (POSIX `O_CREAT|O_EXCL`, `O_NOFOLLOW` where available, mode `0600`), write all bytes, fsync the file and parent directory, and verify permissions. On Windows, use and verify an explicit owner/system-only DACL, or require an externally managed key and fail closed when ACL verification is unavailable. Serialize concurrent key creation with a lock or atomic temp-file/rename protocol.

### WAL-05 — High: no cross-process writer serialization

**Code locations:** `core/wal.py:50-70`, `append()`, `commit()`, `_write_disk()`.

The only writer lock is a Python `threading.Lock` on each `TransactionalWAL` instance. It does not coordinate separate instances or processes. Concurrent writers can read the same last LSN, allocate duplicate sequence numbers, or interleave a multi-frame transaction. The key-creation code explicitly anticipates concurrent processes, but WAL append/LSN allocation has no corresponding inter-process lock.

**Required remediation:** use an OS-level lock or a single-writer process/service that owns LSN allocation and file writes. Add multi-process append and concurrent initialization tests on POSIX and Windows.

### WAL-06 — Medium: write path does not enforce the replay record-size limit

**Code locations:** `core/wal.py:31`, `append()`, `replay():407-412`.

Replay rejects any frame larger than `_MAX_RECORD_BYTES` (64 MiB), but append does not enforce that limit before writing. A caller can therefore write a record that the same implementation refuses to replay; replay stops at that frame and cannot reach later records.

**Required remediation:** enforce the same bound before allocating/writing a frame, with a clear exception and a test at the boundary.

### WAL-07 — Medium: custom encryption construction should be replaced by a standard AEAD

**Code locations:** `core/wal.py:21-31`, `171-178`, `210-294`.

V3 uses an HMAC-SHA256 counter-mode keystream and a separate HMAC-SHA256 tag. It has key separation and a fresh random nonce, but it is a custom construction rather than a widely deployed AEAD interface. This review makes no claim that the construction is trivially breakable; the issue is the absence of a standard, independently reviewed AEAD primitive and the maintenance burden of preserving bespoke cryptographic code.

**Required remediation:** for a new format version, evaluate a standard AEAD such as AES-256-GCM or ChaCha20-Poly1305 using a maintained library. Authenticate the format version, record type, sequence/transaction metadata, and framing as associated data. Preserve legacy readers for migration; do not rewrite v1/v2/v3 in place.

### WAL-08 — Medium: KDF/key lifecycle parameters are not self-describing

**Code locations:** `core/wal.py:31-34`, `171-178`, `_load_v3_header()`.

V3 stores a magic value and salt, while PBKDF2 algorithm, iteration count (100,000), output length, and key split are fixed in code. There is no key identifier or rotation metadata. The 16-byte minimum validates length, not entropy; a human-selected 16-byte key is not equivalent to a randomly generated 128-bit key.

**Required remediation:** in the next format version, encode algorithm/KDF identifiers and parameters plus a key identifier. Document that caller-managed keys should be generated randomly (preferably 32 bytes) and backed up securely. Define rotation and recovery procedures before enabling rotation.

## Test coverage gaps

The current tests cover ordinary replay, rollback in-process, key-file persistence, POSIX mode bits, explicit/environment keys, and a single-record ciphertext modification. Important gaps:

1. `test_a_different_key_cannot_read_the_log` constructs the impostor WAL at `other.wal`, not at the original `wal_path`; it does not test replay of an existing log with the wrong key.
2. `test_tampered_ciphertext_is_dropped_not_raised` tampers only the final record. It does not test a bad middle record followed by valid records or assert an integrity failure.
3. There are no tests for partial/corrupt v3 headers, truncated final frames, append after a truncated tail, or oversized writes.
4. There are no crash-injection tests for partial transaction commits or key-file durability.
5. There are no multi-process writer/LSN tests.
6. Windows tests assert only that the key file exists; they do not inspect or enforce its DACL.
7. `test_the_key_is_never_written_into_the_log` contains an assertion ending in `or True`, so that assertion is tautological and provides no protection.

## Migration and remediation plan

Do not change the existing v1/v2/v3 on-disk layout in place. The recommended sequence is:

1. **Immediate fail-closed hardening:** surface wrong-key and authentication failures; refuse appends after an integrity failure; detect malformed/truncated headers; refuse appends after a corrupt tail; enforce the 64 MiB write bound; fix the wrong-key and tautological tests.
2. **Durability and serialization:** secure and fsync key provisioning; verify POSIX permissions and Windows DACLs; add inter-process writer locking; define tail recovery and crash-atomic transaction semantics.
3. **Versioned v4 design:** use a standard AEAD; include explicit format/KDF/key identifiers and authenticated metadata; add transaction commit framing and monotonic sequence validation.
4. **Offline migration tool:** read v1/v2/v3 with the original key, write a new v4 file, fsync and verify record counts/LSNs/transaction boundaries, retain the original file as a backup, and switch files atomically only after verification. Provide rollback and key-backup instructions.
5. **Release gate:** crash-injection, tamper, wrong-key, key-loss, rotation, concurrent-process, Windows ACL, POSIX permission, and legacy-migration tests must pass before the WAL is considered production-ready.

## Review limits

This was a static code review of the current implementation and tests. No cryptanalytic proof, filesystem ACL experiment on Windows, power-loss simulation, or multi-process stress test was run. The findings above are code-path risks supported by inspection; the migration design still requires implementation and verification.
