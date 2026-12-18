# WAL key-file security and recovery

## Scope

This document describes the key-file handling used by `core/wal.py`. It does
not certify the WAL's custom encryption construction, replace an independent
cryptographic review, or authorize a change to the WAL v1/v2/v3 byte format.
The key file remains separate from the journal and is named
`<wal filename>.key`.

## Key source precedence

The WAL resolves its master key in this order:

1. An explicit `master_key` argument supplied by the application.
2. `HELIOS_WAL_MASTER_KEY`, containing hexadecimal-encoded key bytes.
3. The adjacent key file.

An explicit or environment-supplied key is caller-managed and is not copied
into the state directory. Environment variables are convenient for deployment
integration, but operators must account for process inspection, crash dumps,
service configuration exposure, and secret-injection logs. A dedicated secret
manager or protected service credential store is preferable where available.

## Key-file creation and adoption

The WAL process lock is acquired before resolving an adjacent key. Cooperating
HELIOS processes therefore serialize key creation, adoption, and header
inspection.

A new key file is created exclusively. On POSIX, the file is created with
mode `0600`, its owner and effective permissions are verified, all key bytes
are written with short-write handling, and the file is fsynced before the
parent directory is fsynced where directory fsync is supported. The mode is
verified again after creation.

On Windows, the key file receives a protected DACL with Full Control allow
entries for the current owner and `NT AUTHORITY\SYSTEM` (one unique entry if
the process identity is SYSTEM). Inherited permissions are disabled, and the
owner, protection state, principals, access type, rights, and inheritance flags
are read back and verified. If the Win32 security-descriptor APIs are unavailable or verification fails,
WAL initialization fails closed before key bytes are written.

Existing key files are opened without following links where the platform
supports that operation. The path must identify a regular file and must not
change identity during open. On POSIX, the file must be owned by the current
effective user; its permissions are tightened to `0600` and verified. On
Windows, the protected owner+SYSTEM DACL is re-applied and verified using native Win32
security-descriptor APIs. An
existing key shorter than the minimum accepted length is replaced only when
the WAL is confirmed empty: a new restricted key is written and flushed to a
temporary file, then atomically renamed over the malformed key. If the WAL has
any bytes, replacement is refused with an explicit recovery error. A usable
existing key is never replaced.

If a newly-created key cannot be fully written, flushed, permission-verified,
or directory-synced, the initializer attempts to remove only the same file
identity it created and fails initialization. A failed cleanup is logged and
must be treated as an operator recovery event.

## Threat model and limitations

These controls protect against ordinary local users who do not have the key
file owner's privileges, and against accidental exposure through permissive
filesystem ACLs. They do not protect against compromise of the current user,
root/Administrator, SYSTEM, kernel, the running HELIOS process, or a malicious
process with equivalent privileges. POSIX advisory locks and the WAL lock file
coordinate cooperating HELIOS processes; external programs that ignore the
lock are outside that coordination guarantee.

The POSIX directory fsync is attempted to persist the new directory entry.
Filesystems that explicitly report directory fsync as unsupported are handled
as such; other I/O failures fail initialization. Windows durability relies on
the file flush and the filesystem's metadata guarantees; this implementation
does not claim a separately verified directory-handle flush on Windows.

## Backup, restore, and key loss

A recoverable backup must preserve the WAL and its corresponding key as one
consistent recovery set. Back up both securely, restrict backup access to the
same or stronger principals, and test restoration before relying on it.
Never place the key in source control, ordinary logs, issue comments, or
unprotected support bundles.

If an adjacent key is lost or corrupted, do not delete it and allow the WAL to
mint a replacement. Restore the matching key from a protected backup or supply
the original key through the explicit argument / environment integration.
If no matching key exists, preserve the WAL and escalate to an operator-led
recovery decision; the historical records cannot be authenticated or decrypted
with a newly generated key.

## Explicitly separate future work

This policy does not migrate the custom v3 encryption construction to a
standard AEAD, change any WAL header/frame bytes, or repair incomplete/torn
transaction tails. Those require separate security review, versioned format
design, offline migration, and operator recovery procedures.
