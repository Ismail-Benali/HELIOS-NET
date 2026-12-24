# Monitoring Archive and WAL Recovery Runbook

**Status:** Implemented by PR #200 (Issue #188). These are operator-invoked
procedures; nothing here runs automatically, deletes history, prunes records,
or repairs a damaged file in place. The encrypted WAL on-disk format and
cryptographic construction are unchanged; the versioned standard-AEAD
migration remains a separately reviewed gate.

All commands run from the repository root. Ledger paths below assume a
state directory such as `state/monitoring/` containing `monitoring.sqlite3`.

## Guarantees and hard rules

1. **Nothing is deleted automatically.** The archive/restore module contains
   no deletion path at all. The source ledger, every backup, and every
   recovered WAL copy are retained until the operator removes them.
2. **The source is never overwritten.** Every destination (backup path,
   restore target, WAL recovery copy) must not exist; existing paths are
   refused with an error. For WAL recovery the destination **and all of its
   sibling artifacts** (`.key`, `.lock`, `.recovery.json`) must be absent,
   and failure cleanup removes only the files the recovery run created —
   never a file that predates it.
3. **Damage is evidence.** A torn or incomplete WAL tail is preserved
   byte-for-byte on the source. Recovery writes a separate copy and records
   what was discarded.
4. **No key material is ever regenerated.** WAL key files are copied verbatim
   or supplied through `HELIOS_WAL_MASTER_KEY` / an explicit `master_key`
   argument.
5. **Fail closed.** Active leases, queued/running work, a busy database, an
   unreadable ledger, or a failed verification stop the procedure with an
   error; there is no best-effort mode.

## 1. Preflight: quiesce and lease drain

Stop all monitoring workers (one-shot collectors and verification children)
first. Archival requires that no lease is inside its validity window and no
run is queued or running:

```bash
python - <<'PY'
import json
from engine.monitoring_archive import check_quiesce

print(json.dumps(
    check_quiesce("state/monitoring/monitoring.sqlite3", now_epoch=1767225600.0),
    indent=2,
))
PY
```

Expected output when quiesced:

```json
{
  "db_path": "state/monitoring/monitoring.sqlite3",
  "now_epoch": 1767225600.0,
  "quiesced": true,
  "active_leases": [],
  "active_runs": []
}
```

If `quiesced` is `false`, `active_leases` / `active_runs` list the blockers
(`monitoring_id`, `owner_id`, `expires_at` for leases; `run_id`, `state` for
runs). An expired lease (`expires_at <= now_epoch`) counts as drained. A
ledger that has never enqueued a run (the `monitoring_runs` table is created
on first queue use) reports no run blockers, while still failing closed on
databases that are not monitoring ledgers.

To wait bounded for the drain instead of checking once:

```bash
python - <<'PY'
import json
from engine.monitoring_archive import wait_for_quiesce

report = wait_for_quiesce(
    "state/monitoring/monitoring.sqlite3",
    timeout_seconds=600,
    poll_seconds=5.0,
)
print(json.dumps(report, indent=2))
PY
```

**Stop conditions:** `LedgerNotQuiescedError` (timeout with blockers still
listed — stop workers or raise the timeout), `ArchiveVerificationError`
`cannot inspect ledger` (the file is not a monitoring ledger or carries an
unrecoverable hot journal — see §7 before continuing).

## 2. Archive the ledger (online backup API)

Never copy the main database file or its `-journal` sidecar ad hoc. The
procedure below uses SQLite's online backup API through `archive_ledger`,
which gates on quiesce, creates the backup, and verifies it against the
source in one pass:

```bash
python - <<'PY'
import json
from engine.monitoring_archive import archive_ledger

report = archive_ledger(
    "state/monitoring/monitoring.sqlite3",
    "state/archive/monitoring-2026-12-24.sqlite3",
    now_epoch=1767225600.0,
)
print(json.dumps(report, indent=2))
PY
```

Expected output (abbreviated):

```json
{
  "db_path": "state/monitoring/monitoring.sqlite3",
  "now_epoch": 1767225600.0,
  "backup_path": "state/archive/monitoring-2026-12-24.sqlite3",
  "backup_bytes": 917504,
  "created_via": "sqlite3 online backup api",
  "quiesce": { "quiesced": true, "...": "..." },
  "verification": {
    "verified": true,
    "integrity_check": "ok",
    "schema_version": 7,
    "journal_mode": "delete",
    "row_counts": { "...": "..." },
    "checkpoints": { "lab-monitor-01": 2 },
    "foreign_key_violations": 0
  },
  "verified": true
}
```

**Stop conditions:** `LedgerNotQuiescedError` (new work arrived — re-run the
quiesce gate), `ValueError refusing to overwrite existing backup` (pick a new
path), `OSError` from the backup step (disk-full — the partial backup is
removed automatically; free space and retry).

**Data-loss warning:** the backup is a point-in-time snapshot. Any cycle
committed after the backup is not in it. Re-run the archive procedure when a
newer snapshot is required.

## 3. Verify a backup independently

`verify_archive` re-checks any database file (backup or restored copy),
optionally against a reference ledger:

```bash
python - <<'PY'
import json
from engine.monitoring_archive import verify_archive

print(json.dumps(
    verify_archive(
        "state/archive/monitoring-2026-12-24.sqlite3",
        reference_db_path="state/monitoring/monitoring.sqlite3",
    ),
    indent=2,
))
PY
```

Cross-check with the sqlite3 CLI if desired:

```bash
sqlite3 state/archive/monitoring-2026-12-24.sqlite3 "PRAGMA integrity_check;"
# expected: ok
sqlite3 state/archive/monitoring-2026-12-24.sqlite3 "PRAGMA user_version;"
# expected: 7
```

**Stop conditions:** `ArchiveVerificationError` names every failed check
(`integrity_check reported: [...]`, `foreign_key_check returned N row(s)`,
`schema version is N, expected 6`, `row counts differ from the reference
ledger`, `checkpoints differ from the reference ledger`). A backup that
fails any check must not be used for restore; keep the file for forensics and
archive again.

## 4. Restore to a new directory and roll back

Restore never writes into an existing directory and never touches the source
ledger or the backup:

```bash
python - <<'PY'
import json
from engine.monitoring_archive import restore_archive

report = restore_archive(
    "state/archive/monitoring-2026-12-24.sqlite3",
    "state/restored-001",
)
print(json.dumps(report, indent=2))
PY
```

Expected output (abbreviated):

```json
{
  "backup_path": "state/archive/monitoring-2026-12-24.sqlite3",
  "restored_path": "state/restored-001/monitoring.sqlite3",
  "restored_bytes": 917504,
  "verification": { "verified": true, "...": "..." },
  "verified": true
}
```

The restore is verified against the backup (row counts and checkpoints must
match exactly) before it is reported. Confirm the restored ledger is usable
by opening it read-only before any swap:

```bash
python - <<'PY'
from engine.monitoring_store import MonitoringStore

store = MonitoringStore("state/restored-001")
print(store.get_checkpoint("lab-monitor-01"))
PY
```

Rollback procedure (operator-owned swap, nothing automatic):

1. The live ledger stays untouched until the restored copy has been verified.
2. Swap by directory rename: move `state/monitoring` aside (for example
   `state/monitoring.pre-rollback`) and move `state/restored-001` into place.
3. The moved-aside original is retained evidence; delete nothing until the
   replacement has been re-verified and accepted.

**Data-loss warning:** rolling back replaces the live ledger with the state
frozen at backup time. Cycles committed after the backup exist only in the
moved-aside original. Keep both directories until the retention decision in
§5.

## 5. Retention

Retention is an operator decision made outside this module; there is no
automatic deletion and no silent history pruning. Guidance:

- Keep the source ledger and the newest verified backup until a verified
  restore (§4) has succeeded at least once.
- Keep damaged WAL files and their sidecar reports indefinitely, or until an
  incident record closes; they are the forensic evidence of the fault.
- Old backups may be removed by the operator after each newer backup passes
  `verify_archive` with a reference comparison; record the removal in the
  operations log.

## 6. Fault playbooks

These map to the offline fault-injection tests in `tests/test_monitoring_archive.py`
and `tests/test_wal_recovery.py`.

### Disk-full during archive or recovery
- Symptom: `OSError` / `sqlite3.OperationalError` from the backup or copy
  step. The partial destination is removed automatically; the source is
  untouched.
- Action: free space, re-run the procedure. Nothing was overwritten.

### Process kill during a write (SQLite)
- Symptom: an uncommitted write transaction died with the worker; SQLite may
  have left a hot `monitoring.sqlite3-journal`.
- Action: open the ledger once read-write (any `MonitoringStore` or
  `sqlite3.connect` + read) so SQLite completes the rollback, then re-run
  §1 and §2. Uncommitted rows never appear in the backup.

### Power loss / torn pages
- Symptom: page-level corruption; `verify_archive` raises with
  `integrity_check` findings, or the file cannot be opened at all.
- Action: do not repair in place. Restore the last verified backup per §4
  from a *copy* of it, keep the damaged original, and record the incident.

## 7. WAL torn-tail diagnosis (read-only)

`diagnose_wal` walks the encrypted transactional WAL without touching it.
Diagnose while writers are quiesced, otherwise a frame in flight can be
misread as a torn tail:

```bash
python - <<'PY'
import json
from core.wal_recovery import diagnose_wal

print(json.dumps(diagnose_wal("state/daemon.wal"), indent=2))
PY
```

Expected output for a healthy log (abbreviated):

```json
{
  "path": "state/daemon.wal",
  "file_bytes": 532,
  "sha256": "...",
  "format": "v3",
  "key_available": true,
  "key_source": "key-file",
  "frames_scanned": 5,
  "authenticated_frames": 5,
  "visible_records": 3,
  "last_committed_lsn": 3,
  "recoverable_prefix_bytes": 532,
  "incomplete_transaction": false,
  "incomplete_transaction_id": null,
  "damage": null,
  "source_modified": false
}
```

Damage classes (`damage.kind`, `damage.reason`):

| kind | reason | Meaning |
|---|---|---|
| `header` | `truncated WAL v3 header` / `corrupt or unsupported WAL header` | the 20-byte v3 header itself is torn or unrecognized |
| `frame-header` | `truncated WAL frame header` | fewer than 4 bytes of a length prefix remain |
| `frame-length` | `invalid WAL frame length: N` | length 0 or above the 64 MiB replay ceiling |
| `payload` | `truncated WAL record payload` | fewer bytes than the frame length declares (torn write / power loss) |
| `authentication` | `WAL record authentication failed` | ciphertext, nonce, or MAC does not verify (tampering, wrong key, decay) |
| `payload-json` | `authenticated WAL record contains invalid payload` / `... is not an object` | the MAC verifies but the plaintext is not a valid record |
| `envelope` | one of the transaction-envelope violations | e.g. a commit marker without a matching begin, a nested begin |
| `uncommitted` | `incomplete transaction envelope: begin marker without commit marker` | the log ends inside an open transaction (killed writer, lost commit marker) |

The diagnosis also reports the first damage offset, the byte count from that
offset to EOF, and `recoverable_prefix_bytes` — the byte length of the
durable committed prefix a recovered copy may retain.

**Without the key** (`key_available: false`, `key_source: "missing"` or
`"unusable-key-file"`): frames are still counted structurally and torn/
length damage is classified, but `authenticated_frames`, `visible_records`,
incomplete-transaction state, and the recoverable prefix are `null`.

**Stop conditions:** an `authentication` failure at offset 0 means the key
or the very first frame is wrong; recovery from that log would retain
nothing. Stop and investigate the key source instead of producing an empty
copy. A key file that is missing while the log has records cannot be
regenerated; see `docs/WAL-KEY-SECURITY.md`.

## 8. Operator-approved WAL recovery copy

Recovery is a separate, explicit action. It writes a **copy** containing the
durable committed prefix, plus a sidecar report; the source, its key file, and
its lock file are never modified:

```bash
python - <<'PY'
import json
from core.wal_recovery import diagnose_wal, recover_wal_copy

diagnosis = diagnose_wal("state/daemon.wal")
print(json.dumps(diagnosis, indent=2))  # review the discarded range first

report = recover_wal_copy(
    "state/daemon.wal",
    "state/recovered/daemon.wal",
    operator_approval=True,
)
print(json.dumps(report, indent=2))
PY
```

Expected output for a torn tail (abbreviated):

```json
{
  "recovered_path": "state/recovered/daemon.wal",
  "retained_bytes": 404,
  "discarded_bytes": 128,
  "retained_visible_records": 2,
  "source_sha256": "...",
  "recovered_sha256": "...",
  "source_reverified": true,
  "key_file_copied": true,
  "sidecar_report": "state/recovered/daemon.wal.recovery.json",
  "source_modified": false
}
```

The sidecar JSON (`.recovery.json`) records the full source diagnosis, the
retained byte range, and the discarded byte range with its reason. The
recovered copy is verified to replay exactly the diagnosed committed records
— each record is compared by content digest, not just by count — before it is
reported, and the source digest is re-verified after the copy so a
concurrently modified source cannot pass as recovered. A copy that fails any
verification is removed, together with the key copy, lock file, and sidecar
this run created.

When the source uses a key file, it is copied verbatim beside the recovered
copy (mode 0600) so the copy stays readable; keys supplied through the
environment or an argument are never written to disk.

**Data-loss warning:** everything after the durable prefix — an incomplete
transaction's begin/record frames, a torn final frame, or unauthenticated
bytes — is **discarded from the copy only** and recorded in the sidecar. If
the discarded range holds the only copy of a record, that record is lost;
the source still preserves the bytes for forensics. An incomplete
transaction is by definition not committed, so its records were never
visible to readers; a torn final frame may or may not correspond to a
committed record whose commit marker was never written.

**Stop conditions:** `WALRecoveryError requires explicit operator approval`
(called without the approval flag), `refusing to overwrite existing artifact`
(the destination or one of its `.key` / `.lock` / `.recovery.json` artifacts
already exists — clean up or move the stale artifacts first), `WAL key
unavailable` (supply `master_key` or restore the key file first), `source
WAL shrank during recovery` and `source WAL changed during recovery`
(another writer is active — quiesce writers first, then re-run diagnosis),
and `recovered copy does not replay the diagnosed committed records`
(verification failed; the artifacts are removed automatically).

After recovery, the copy is appendable in place of the damaged log (rename it
into the state directory only after the incident record is complete and the
damaged original has been preserved).

## 9. What this runbook does not cover

- The versioned standard-AEAD WAL migration and the independent
  cryptographic review (`docs/WAL-CRYPTOGRAPHIC-REVIEW.md`) remain separate
  gates.
- Recurring monitoring, scheduler activation, and any change to protected
  scoring, graph, anomaly, ranking, or correlation algorithms are out of
  scope.
