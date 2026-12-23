"""HELIOS-NET :: core/wal_recovery.py
Read-only diagnosis and operator-approved, non-destructive recovery for
encrypted transactional WAL files.

This module implements the Issue #188 operational contract:

- ``diagnose_wal`` walks a journal read-only and classifies torn or incomplete
  transaction tails. It never modifies the source log, its key file, or its
  lock file.
- ``recover_wal_copy`` is the separate, explicitly approved operator action:
  it writes a recovered copy containing only the durable committed prefix,
  copies an existing key file verbatim when one is used, and records what was
  discarded in a sidecar report. The source is never truncated, rewritten, or
  re-keyed, and key material is never regenerated.

The frame grammar mirrors ``core/wal.py`` (HWL3 header, length-prefixed
frames, transaction envelopes). ``core/wal.py`` replay remains the
authoritative reader; this module adds no new on-disk format and changes no
cryptographic construction.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import struct
from pathlib import Path
from typing import Any

from core import wal as _wal
from core.wal import TransactionalWAL

# Private constants from core.wal pin this module to the exact on-disk frame
# grammar and keystream labels replay() enforces. If that format is ever
# versioned again, both modules must move together.
_MAGIC = _wal._MAGIC
_MAGIC_V3 = _wal._MAGIC_V3
_KEYSTREAM_LABEL = _wal._KEYSTREAM_LABEL
_KEYSTREAM_LABEL_V3 = _wal._KEYSTREAM_LABEL_V3
_MAX_RECORD_BYTES = _wal._MAX_RECORD_BYTES
_V3_HEADER_LEN = _wal._V3_HEADER_LEN
_NONCE_LEN = 16
_SALT_LEN = 16
_MAC_LEN = 32
_COPY_CHUNK_BYTES = 65536


class WALRecoveryError(RuntimeError):
    """Raised when WAL recovery cannot proceed without an operator decision."""


def _fsync_file(handle: Any) -> None:
    """Durable flush used by recovery writes (module level for tests)."""
    os.fsync(handle.fileno())


def _resolve_key(
    wal_path: Path, master_key: bytes | None
) -> tuple[bytes | None, str | None]:
    """Resolve the WAL key like TransactionalWAL, but never create one.

    Diagnosis must not mint keys or repair permissions. Unusable or missing
    key material is reported instead of raised, so a damaged log can still be
    diagnosed structurally. An invalid operator-supplied or environment key
    fails closed exactly like TransactionalWAL.
    """
    if master_key is not None:
        if not isinstance(master_key, (bytes, bytearray)):
            raise TypeError("master_key must be bytes")
        if len(master_key) < TransactionalWAL.MIN_KEY_BYTES:
            raise ValueError(
                f"master_key must be at least {TransactionalWAL.MIN_KEY_BYTES} "
                f"bytes, got {len(master_key)}"
            )
        return bytes(master_key), "operator-argument"
    from_env = os.environ.get(TransactionalWAL.KEY_ENV_VAR)
    if from_env:
        try:
            env_key = bytes.fromhex(from_env.strip())
        except ValueError:
            raise ValueError(
                f"{TransactionalWAL.KEY_ENV_VAR} must be hex-encoded bytes"
            ) from None
        if len(env_key) < TransactionalWAL.MIN_KEY_BYTES:
            raise ValueError(
                f"{TransactionalWAL.KEY_ENV_VAR} must decode to at least "
                f"{TransactionalWAL.MIN_KEY_BYTES} bytes"
            )
        return env_key, "environment"
    key_path = wal_path.with_name(wal_path.name + ".key")
    try:
        data = key_path.read_bytes()
    except FileNotFoundError:
        return None, "missing"
    except OSError:
        return None, "unusable-key-file"
    if len(data) < TransactionalWAL.MIN_KEY_BYTES:
        return None, "unusable-key-file"
    return data, "key-file"


def _derive_keys(master_key: bytes, salt: bytes) -> tuple[bytes, bytes]:
    """Split one PBKDF2 stretch into encryption and MAC keys."""
    material = hashlib.pbkdf2_hmac("sha256", master_key, salt, 100000, 64)
    return material[:32], material[32:]


def _keystream(enc_key: bytes, label: bytes, nonce: bytes, length: int) -> bytes:
    """Expand the HMAC-SHA256 counter-mode keystream for one record."""
    keystream = bytearray()
    counter = 0
    while len(keystream) < length:
        block = hmac.new(
            enc_key, label + nonce + struct.pack("!Q", counter), hashlib.sha256
        ).digest()
        keystream.extend(block)
        counter += 1
    return bytes(keystream[:length])


def _decrypt_v3(raw: bytes, enc_key: bytes, mac_key: bytes) -> bytes | None:
    """Verify and decrypt one v3 record: nonce | mac | ciphertext."""
    if len(raw) < _NONCE_LEN + _MAC_LEN:
        return None
    nonce = raw[:_NONCE_LEN]
    signature = raw[_NONCE_LEN : _NONCE_LEN + _MAC_LEN]
    ciphertext = raw[_NONCE_LEN + _MAC_LEN :]
    expected = hmac.new(
        mac_key, _MAGIC_V3 + nonce + ciphertext, hashlib.sha256
    ).digest()
    if not hmac.compare_digest(signature, expected):
        return None
    stream = _keystream(enc_key, _KEYSTREAM_LABEL_V3, nonce, len(ciphertext))
    return bytes(b ^ stream[i] for i, b in enumerate(ciphertext))


def _decrypt_v2(raw: bytes, master_key: bytes) -> bytes | None:
    """Verify and decrypt a legacy record (v2, then pre-v2)."""
    if raw.startswith(_MAGIC):
        body = raw[len(_MAGIC) :]
        if len(body) < _MAC_LEN + _SALT_LEN:
            return None
        signature = body[:_MAC_LEN]
        salt = body[_MAC_LEN : _MAC_LEN + _SALT_LEN]
        ciphertext = body[_MAC_LEN + _SALT_LEN :]
        enc_key, mac_key = _derive_keys(master_key, salt)
        expected = hmac.new(
            mac_key, _MAGIC + salt + ciphertext, hashlib.sha256
        ).digest()
        if not hmac.compare_digest(signature, expected):
            return None
        stream = _keystream(enc_key, _KEYSTREAM_LABEL, salt, len(ciphertext))
        return bytes(b ^ stream[i] for i, b in enumerate(ciphertext))
    return _decrypt_pre_v2(raw, master_key)


def _decrypt_pre_v2(raw: bytes, master_key: bytes) -> bytes | None:
    """Verify a record written before the v2 PRF change."""
    if len(raw) < _MAC_LEN + _SALT_LEN:
        return None
    signature = raw[:_MAC_LEN]
    salt = raw[_MAC_LEN : _MAC_LEN + _SALT_LEN]
    ciphertext = raw[_MAC_LEN + _SALT_LEN :]
    derived = hashlib.pbkdf2_hmac("sha256", master_key, salt, 100000, 32)
    expected = hmac.new(derived, salt + ciphertext, hashlib.sha256).digest()
    if not hmac.compare_digest(signature, expected):
        return None
    keystream = bytearray()
    counter = 0
    while len(keystream) < len(ciphertext):
        keystream.extend(
            hashlib.sha256(derived + salt + struct.pack("!I", counter)).digest()
        )
        counter += 1
    stream = bytes(keystream[: len(ciphertext)])
    return bytes(b ^ stream[i] for i, b in enumerate(ciphertext))


def _damage(offset: int, file_size: int, reason: str, kind: str) -> dict[str, Any]:
    return {
        "offset": offset,
        "bytes_from_offset": file_size - offset,
        "reason": reason,
        "kind": kind,
    }


def _file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while True:
            chunk = handle.read(_COPY_CHUNK_BYTES)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def diagnose_wal(
    wal_path: str | Path, master_key: bytes | None = None
) -> dict[str, Any]:
    """Walk a WAL read-only and report damage, frames, and recovery facts.

    The report classifies the first damaged frame (torn header, invalid
    length, torn payload, authentication failure, invalid payload, or a
    transaction-envelope violation), states whether an incomplete
    transaction tail is present, and gives the byte offset of the durable
    committed prefix a recovered copy may retain. The source file is never
    modified.
    """
    path = Path(wal_path)
    if not path.exists():
        raise FileNotFoundError(f"WAL file not found: {path}")
    key, key_source = _resolve_key(path, master_key)
    size = path.stat().st_size

    frames_scanned = 0
    authenticated_frames: int | None = 0
    committed_lsns: list[int] = []
    pending: dict[str, Any] | None = None
    damage: dict[str, Any] | None = None
    format_name = "empty"
    salt = b""
    offset = 0
    last_durable_end = 0
    enc_key: bytes | None = None
    mac_key: bytes | None = None

    with path.open("rb") as handle:
        head = handle.read(_V3_HEADER_LEN)
        if head.startswith(_MAGIC_V3):
            format_name = "v3"
            offset = _V3_HEADER_LEN
            last_durable_end = _V3_HEADER_LEN
            if len(head) != _V3_HEADER_LEN:
                damage = _damage(
                    0, size, "truncated WAL v3 header", "header"
                )
            else:
                salt = head[4:]
        elif size == 0:
            format_name = "empty"
        elif head.startswith(b"HWL"):
            damage = _damage(
                0, size, "corrupt or unsupported WAL header", "header"
            )
        else:
            format_name = "legacy"
            handle.seek(0)

        if damage is None and format_name == "v3" and key is not None:
            enc_key, mac_key = _derive_keys(key, salt)
        if key is None:
            authenticated_frames = None

        while damage is None:
            frame_header = handle.read(4)
            if not frame_header:
                break
            if len(frame_header) != 4:
                damage = _damage(
                    offset, size, "truncated WAL frame header", "frame-header"
                )
                break
            length = struct.unpack("!I", frame_header)[0]
            if length == 0 or length > _MAX_RECORD_BYTES:
                damage = _damage(
                    offset,
                    size,
                    f"invalid WAL frame length: {length}",
                    "frame-length",
                )
                break
            payload = handle.read(length)
            if len(payload) != length:
                damage = _damage(
                    offset, size, "truncated WAL record payload", "payload"
                )
                break
            frames_scanned += 1
            if key is None:
                # Structural diagnosis only: frames are counted, but
                # authentication and envelope state remain unknown.
                offset += 4 + length
                continue
            plain = (
                _decrypt_v3(payload, enc_key, mac_key)
                if format_name == "v3"
                else _decrypt_v2(payload, key)
            )
            if plain is None:
                damage = _damage(
                    offset, size, "WAL record authentication failed", "authentication"
                )
                break
            try:
                record = json.loads(plain.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                damage = _damage(
                    offset,
                    size,
                    "authenticated WAL record contains invalid payload",
                    "payload-json",
                )
                break
            if not isinstance(record, dict):
                damage = _damage(
                    offset, size, "WAL record payload is not an object", "payload-json"
                )
                break
            authenticated_frames += 1
            envelope = record.get("_wal")
            frame_end = offset + 4 + length
            if envelope is None:
                if pending is not None:
                    damage = _damage(
                        offset,
                        size,
                        "unframed record encountered inside a WAL transaction",
                        "envelope",
                    )
                    break
                committed_lsns.append(int(record.get("lsn", 0)))
                last_durable_end = frame_end
            elif not isinstance(envelope, dict):
                damage = _damage(
                    offset, size, "invalid WAL transaction envelope", "envelope"
                )
                break
            else:
                kind = envelope.get("kind")
                transaction_id = envelope.get("transaction_id")
                if not isinstance(transaction_id, str) or not transaction_id:
                    damage = _damage(
                        offset,
                        size,
                        "WAL transaction marker has no identifier",
                        "envelope",
                    )
                    break
                if kind == "begin":
                    if pending is not None:
                        damage = _damage(
                            offset,
                            size,
                            "nested WAL transactions are invalid",
                            "envelope",
                        )
                        break
                    pending = {
                        "id": transaction_id,
                        "records": [],
                        "begin_offset": offset,
                    }
                elif kind == "record":
                    if pending is None or pending["id"] != transaction_id:
                        damage = _damage(
                            offset,
                            size,
                            "WAL transaction record has no matching begin marker",
                            "envelope",
                        )
                        break
                    wrapped = record.get("record")
                    if not isinstance(wrapped, dict):
                        damage = _damage(
                            offset, size, "invalid wrapped WAL record", "envelope"
                        )
                        break
                    pending["records"].append(wrapped)
                elif kind == "commit":
                    if pending is None or pending["id"] != transaction_id:
                        damage = _damage(
                            offset,
                            size,
                            "WAL commit marker has no matching begin marker",
                            "envelope",
                        )
                        break
                    for wrapped in pending["records"]:
                        committed_lsns.append(int(wrapped.get("lsn", 0)))
                    last_durable_end = frame_end
                    pending = None
                else:
                    damage = _damage(
                        offset, size, "unknown WAL transaction marker", "envelope"
                    )
                    break
            offset = frame_end

    incomplete_transaction = None if key is None else pending is not None
    incomplete_id = pending["id"] if pending is not None else None
    if pending is not None and key is not None and damage is None:
        damage = _damage(
            pending["begin_offset"],
            size,
            "incomplete transaction envelope: begin marker without commit marker",
            "uncommitted",
        )
    visible_records = None if key is None else len(committed_lsns)
    last_committed_lsn = max(committed_lsns, default=None)
    recoverable_prefix = None if key is None else last_durable_end
    return {
        "path": str(path),
        "file_bytes": size,
        "sha256": _file_sha256(path),
        "format": format_name,
        "key_available": key is not None,
        "key_source": key_source,
        "frames_scanned": frames_scanned,
        "authenticated_frames": authenticated_frames,
        "visible_records": visible_records,
        "last_committed_lsn": last_committed_lsn,
        "recoverable_prefix_bytes": recoverable_prefix,
        "incomplete_transaction": incomplete_transaction,
        "incomplete_transaction_id": incomplete_id,
        "damage": damage,
        "source_modified": False,
    }


def _write_all(fd: int, data: bytes) -> None:
    view = memoryview(data)
    offset = 0
    while offset < len(view):
        written = os.write(fd, view[offset:])
        if written <= 0:
            raise OSError("short write while copying WAL key file")
        offset += written


def _copy_key_file(source_key: Path, destination_key: Path) -> None:
    """Copy an existing key file verbatim; never regenerate key material."""
    data = source_key.read_bytes()
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_BINARY"):
        flags |= os.O_BINARY
    fd = os.open(destination_key, flags, 0o600)
    try:
        _write_all(fd, data)
        os.fsync(fd)
    finally:
        os.close(fd)


def _remove_recovery_artifacts(destination: Path, sidecar_path: Path) -> None:
    """Remove only artifacts this recovery created; never the source."""
    for candidate in (
        destination,
        destination.with_name(destination.name + ".key"),
        destination.with_name(destination.name + ".lock"),
        sidecar_path,
    ):
        try:
            candidate.unlink()
        except OSError:
            pass


def recover_wal_copy(
    wal_path: str | Path,
    destination: str | Path,
    *,
    operator_approval: bool = False,
    master_key: bytes | None = None,
) -> dict[str, Any]:
    """Write an operator-approved recovered copy of the durable prefix.

    Requires explicit operator approval; ``diagnose_wal`` is the read-only
    first step and recovery is the separate operator decision. The source
    WAL, its key file, and its lock file are never modified. A damaged or
    incomplete tail is discarded only from the recovered copy, and the
    sidecar report records the discarded byte range and reason. The recovered
    copy is verified to replay exactly the diagnosed committed records.
    """
    if operator_approval is not True:
        raise WALRecoveryError(
            "recover_wal_copy requires explicit operator approval; run "
            "diagnose_wal first and confirm the discarded-range report"
        )
    path = Path(wal_path)
    dest = Path(destination)
    if not path.exists():
        raise FileNotFoundError(f"WAL file not found: {path}")
    if dest.exists():
        raise WALRecoveryError(f"refusing to overwrite existing destination {dest}")
    key, key_source = _resolve_key(path, master_key)
    if key is None:
        raise WALRecoveryError(
            "WAL key unavailable; supply master_key or restore the original "
            f"key file before recovering {path}"
        )
    diagnosis = diagnose_wal(path, master_key=master_key)
    cut = diagnosis["recoverable_prefix_bytes"]
    size = diagnosis["file_bytes"]
    key_file_copied = False
    sidecar_path = dest.with_name(dest.name + ".recovery.json")
    dest.parent.mkdir(parents=True, exist_ok=True)
    try:
        with path.open("rb") as source_handle, dest.open("xb") as out:
            remaining = cut
            while remaining > 0:
                chunk = source_handle.read(min(_COPY_CHUNK_BYTES, remaining))
                if not chunk:
                    raise WALRecoveryError("source WAL shrank during recovery")
                out.write(chunk)
                remaining -= len(chunk)
            out.flush()
            _fsync_file(out)
        if key_source == "key-file":
            _copy_key_file(
                path.with_name(path.name + ".key"),
                dest.with_name(dest.name + ".key"),
            )
            key_file_copied = True
        replayed = TransactionalWAL(dest, master_key=key).replay()
        if len(replayed) != diagnosis["visible_records"]:
            raise WALRecoveryError(
                "recovered copy did not replay the diagnosed committed records"
            )
    except BaseException as exc:
        _remove_recovery_artifacts(dest, sidecar_path)
        if isinstance(exc, WALRecoveryError):
            raise
        raise WALRecoveryError(f"recovery copy failed: {exc}") from exc

    discarded_reason = None
    if diagnosis["damage"] is not None:
        discarded_reason = diagnosis["damage"]["reason"]
    elif diagnosis["incomplete_transaction"]:
        discarded_reason = (
            "incomplete transaction envelope: begin marker without commit marker"
        )
    sidecar = {
        "action": "wal-recovery-copy",
        "operator_approval": "explicit",
        "source": diagnosis,
        "retained": {
            "bytes": cut,
            "visible_records": diagnosis["visible_records"],
        },
        "discarded": {"offset": cut, "length": size - cut, "reason": discarded_reason},
        "source_sha256": diagnosis["sha256"],
        "recovered_sha256": _file_sha256(dest),
        "key_file_copied": key_file_copied,
        "source_modified": False,
    }
    with sidecar_path.open("x", encoding="utf-8") as handle:
        json.dump(sidecar, handle, indent=2, sort_keys=True)
        handle.flush()
        _fsync_file(handle)
    return {
        "recovered_path": str(dest),
        "retained_bytes": cut,
        "discarded_bytes": size - cut,
        "retained_visible_records": diagnosis["visible_records"],
        "source_sha256": diagnosis["sha256"],
        "recovered_sha256": sidecar["recovered_sha256"],
        "key_file_copied": key_file_copied,
        "sidecar_report": str(sidecar_path),
        "source_modified": False,
    }
