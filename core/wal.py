"""HELIOS-NET :: core/wal.py
Encrypted Transactional Write-Ahead Log (Secure Enterprise WAL).

Features:
  - At-rest encryption for WAL records using Python stdlib crypto primitives (HMAC-SHA256 & Stream Cipher).
  - Atomic transactions (BEGIN / COMMIT / ROLLBACK).
  - Automatic crash recovery and integrity verification.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import os
import struct
import threading
import uuid
from pathlib import Path
from typing import Any

log = logging.getLogger(__name__)

#: Marks the v2 record layout so legacy records remain readable.
_MAGIC = b"HWL2"
_KEYSTREAM_LABEL = b"helios-wal-v2-keystream"

#: v3 keeps one salt per log file, so PBKDF2 runs once per process instead of
#: once per record. Each record still gets a fresh nonce.
_MAGIC_V3 = b"HWL3"
_V3_HEADER_LEN = 20
_KEYSTREAM_LABEL_V3 = b"helios-wal-v3-keystream"
_MAX_RECORD_BYTES = 64 * 1024 * 1024


_PROCESS_LOCKS_GUARD = threading.Lock()
_PROCESS_LOCKS: dict[str, threading.RLock] = {}


class _ProcessFileLock:
    """Cross-process advisory lock shared by WAL instances for one path.

    The adjacent lock file is deliberately separate from the WAL so locking
    never changes the journal bytes or its on-disk format.
    """

    def __init__(self, wal_path: Path):
        self.path = wal_path.with_name(wal_path.name + ".lock")
        key = str(self.path.resolve())
        with _PROCESS_LOCKS_GUARD:
            self._thread_lock = _PROCESS_LOCKS.setdefault(key, threading.RLock())
        self._handle: Any = None

    def acquire(self) -> None:
        self._thread_lock.acquire()
        try:
            handle = self.path.open("a+b")
            self._handle = handle
            if os.name == "nt":
                import msvcrt

                # Do not read or initialize the lock byte here: Windows
                # denies even reads of a byte range held by another process.
                # LockFile-style byte-range locks may cover a range beyond EOF.
                handle.seek(0)
                lock_name = "locking"
                lock_mode = "LK_LOCK"
                lock = getattr(msvcrt, lock_name)
                lock(handle.fileno(), getattr(msvcrt, lock_mode), 1)
            else:
                import fcntl

                lock_name = "flock"
                lock_mode = "LOCK_EX"
                lock = getattr(fcntl, lock_name)
                lock(handle.fileno(), getattr(fcntl, lock_mode))
        except BaseException:
            if self._handle is not None:
                self._handle.close()
                self._handle = None
            self._thread_lock.release()
            raise

    def release(self) -> None:
        handle = self._handle
        if handle is None:
            return
        try:
            if os.name == "nt":
                import msvcrt

                handle.seek(0)
                unlock_name = "locking"
                unlock_mode = "LK_UNLCK"
                unlock = getattr(msvcrt, unlock_name)
                unlock(handle.fileno(), getattr(msvcrt, unlock_mode), 1)
            else:
                import fcntl

                unlock_name = "flock"
                unlock_mode = "LOCK_UN"
                unlock = getattr(fcntl, unlock_name)
                unlock(handle.fileno(), getattr(fcntl, unlock_mode))
        finally:
            handle.close()
            self._handle = None
            self._thread_lock.release()


class WALIntegrityError(RuntimeError):
    """Raised when a WAL cannot be replayed without losing integrity."""


class TransactionalWAL:
    """Secure encrypted transactional WAL.

    Key handling: the master key is never hardcoded. It is resolved in this
    order: an explicit `master_key` argument, then the `HELIOS_WAL_MASTER_KEY`
    environment variable (hex), then a key file kept beside the log.

    The key file is what makes the log recoverable. An earlier version minted a
    fresh random key per instance and never stored it, so every record was
    encrypted under a key that died with the process: `replay()` on a later run
    failed its HMAC check and returned an empty list, and the log sequence
    number restarted at zero. The log was write-only in practice.

    Threat model, stated plainly: storing the key beside the log means at-rest
    protection now rests on filesystem permissions (the key file is created
    0600 and a warning is logged if it is group- or world-accessible). Operators
    who cannot accept that should supply the key through the environment
    variable and keep it out of the state directory.
    """

    KEY_ENV_VAR = "HELIOS_WAL_MASTER_KEY"
    MIN_KEY_BYTES = 16

    def __init__(self, wal_path: str | Path, master_key: bytes | None = None):
        self.path = Path(wal_path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._process_lock = _ProcessFileLock(self.path)
        self._key = self._resolve_key(master_key)
        self._salt: bytes | None = None
        self._enc_key: bytes | None = None
        self._mac_key: bytes | None = None
        self._v3 = False
        self._legacy = False
        self._process_lock.acquire()
        try:
            self._load_v3_header()
        finally:
            self._process_lock.release()
        self._lsn = 0
        self._active_txn = False
        self._txn_buffer: list[bytes] = []
        self._txn_id: str | None = None
        self._incomplete_transaction = False
        self._lock = threading.RLock()
        self._init_lsn()

    @property
    def key_path(self) -> Path:
        """The key file that pairs with this log."""
        return self.path.with_name(self.path.name + ".key")

    def _resolve_key(self, master_key: bytes | None) -> bytes:
        if master_key is not None:
            if len(master_key) < self.MIN_KEY_BYTES:
                raise ValueError(
                    f"master_key must be at least {self.MIN_KEY_BYTES} bytes, "
                    f"got {len(master_key)}"
                )
            return master_key

        from_env = os.environ.get(self.KEY_ENV_VAR)
        if from_env:
            try:
                env_key = bytes.fromhex(from_env.strip())
            except ValueError:
                raise ValueError(
                    f"{self.KEY_ENV_VAR} must be hex-encoded bytes"
                ) from None
            if len(env_key) < self.MIN_KEY_BYTES:
                raise ValueError(
                    f"{self.KEY_ENV_VAR} must decode to at least "
                    f"{self.MIN_KEY_BYTES} bytes"
                )
            return env_key

        return self._load_or_create_key()

    def _load_or_create_key(self) -> bytes:
        if not self.key_path.exists():
            fresh = os.urandom(32)
            try:
                self._write_key(fresh, exclusive=True)
            except FileExistsError:
                return self._adopt_concurrent_key()
            self._restrict_key_file()
            return fresh

        # Read verbatim. A binary key is never stripped: os.urandom can put a
        # byte that bytes.strip() considers whitespace (space, tab, CR, LF) at
        # either end, and stripping it would silently shorten the key, so the
        # next run would fail its HMAC and the log would become unreadable.
        existing = self.key_path.read_bytes()
        if len(existing) >= self.MIN_KEY_BYTES:
            self._restrict_key_file()
            return existing
        if self.path.exists() and self.path.stat().st_size > 0:
            raise ValueError(
                f"key file {self.key_path} is unusable but {self.path} already "
                "holds records. Refusing to mint a new key, which would leave "
                "the existing log permanently unreadable. Restore the key file "
                f"or point {self.KEY_ENV_VAR} at the original key."
            )
        # An unusable key with an empty log: nothing can be lost, so the key
        # file is replaced rather than left to fail every subsequent start.
        replacement = os.urandom(32)
        self._write_key(replacement, exclusive=False)
        self._restrict_key_file()
        return replacement

    def _write_key(self, key: bytes, exclusive: bool) -> None:
        mode = "xb" if exclusive else "wb"
        with self.key_path.open(mode) as handle:
            handle.write(key)

    def _adopt_concurrent_key(self) -> bytes:
        raced = self.key_path.read_bytes()  # verbatim, never stripped
        if len(raced) < self.MIN_KEY_BYTES:
            raise ValueError(
                f"key file {self.key_path} was created concurrently but is "
                "unusable; refusing to overwrite a key another process may "
                "already be writing with"
            )
        self._restrict_key_file()
        return raced

    def _restrict_key_file(self) -> None:
        try:
            os.chmod(self.key_path, 0o600)
        except OSError:
            return
        if os.name != "posix":
            return
        mode = self.key_path.stat().st_mode & 0o077
        if mode:
            log.warning(
                "key file %s is readable by group/other (mode %o); at-rest "
                "protection of %s depends on that being tightened",
                self.key_path,
                mode,
                self.path,
            )

    def _derive_keys(self, salt: bytes) -> tuple[bytes, bytes]:
        """Splits one PBKDF2 stretch into independent encryption and MAC keys."""
        material = hashlib.pbkdf2_hmac("sha256", self._key, salt, 100000, 64)
        return material[:32], material[32:]

    def _install_salt(self, salt: bytes) -> None:
        self._salt = salt
        self._enc_key, self._mac_key = self._derive_keys(salt)

    def _load_v3_header(self) -> None:
        """Read the v3 salt, rejecting a visibly torn v3 header."""
        if not self.path.exists() or self.path.stat().st_size == 0:
            return
        with self.path.open("rb") as handle:
            header = handle.read(_V3_HEADER_LEN)
        if header.startswith(_MAGIC_V3):
            if len(header) != _V3_HEADER_LEN:
                raise WALIntegrityError("truncated WAL v3 header")
            self._install_salt(header[4:])
            self._v3 = True
        elif header.startswith(b"HWL"):
            raise WALIntegrityError("corrupt or unsupported WAL header")
        else:
            self._legacy = True

    def _start_v3(self) -> None:
        """Creates the v3 header and derives the log's keys exactly once."""
        salt = os.urandom(16)
        self._install_salt(salt)
        self._v3 = True
        with self.path.open("ab") as handle:
            handle.write(_MAGIC_V3 + salt)
            handle.flush()
            os.fsync(handle.fileno())

    def _generate_v3_keystream(self, nonce: bytes, length: int) -> bytes:
        if self._enc_key is None:
            raise RuntimeError("WAL keys are not initialized")
        keystream = bytearray()
        counter = 0
        while len(keystream) < length:
            block = hmac.new(
                self._enc_key,
                _KEYSTREAM_LABEL_V3 + nonce + struct.pack("!Q", counter),
                hashlib.sha256,
            ).digest()
            keystream.extend(block)
            counter += 1
        return bytes(keystream[:length])

    def _generate_keystream(self, enc_key: bytes, salt: bytes, length: int) -> bytes:
        """Expands an HMAC-SHA256 counter-mode keystream.

        The previous construction hashed ``key || salt || counter``, which is a
        plain hash of a known prefix and therefore a weaker PRF than HMAC; it
        also reused one derived key for both encryption and authentication.
        """
        keystream = bytearray()
        counter = 0
        while len(keystream) < length:
            block = hmac.new(
                enc_key,
                _KEYSTREAM_LABEL + salt + struct.pack("!Q", counter),
                hashlib.sha256,
            ).digest()
            keystream.extend(block)
            counter += 1
        return bytes(keystream[:length])

    def _encrypt(self, plaintext: bytes) -> bytes:
        """Encrypts one record under the log's single derived key.

        Layout: ``nonce(16) | mac(32) | ciphertext``. The file header holds the
        salt, so the derived keys are reused; the nonce makes every record's
        keystream unique. A log created by an older version keeps the v2 record
        layout so its records stay readable in place.
        """
        if self._legacy:
            return self._encrypt_v2(plaintext)
        if not self._v3:
            if self.path.exists() and self.path.stat().st_size:
                # A short or corrupt pre-v3 file must not receive a header in
                # the middle of its record stream; keep appending v2 records.
                self._legacy = True
                return self._encrypt_v2(plaintext)
            self._start_v3()
        if self._mac_key is None:
            raise RuntimeError("WAL keys are not initialized")
        nonce = os.urandom(16)
        stream = self._generate_v3_keystream(nonce, len(plaintext))
        ciphertext = bytes(b ^ stream[i] for i, b in enumerate(plaintext))
        sig = hmac.new(
            self._mac_key, _MAGIC_V3 + nonce + ciphertext, hashlib.sha256
        ).digest()
        return nonce + sig + ciphertext

    def _encrypt_v2(self, plaintext: bytes) -> bytes:
        """Legacy record layout, kept only for appending to an old log."""
        salt = os.urandom(16)
        enc_key, mac_key = self._derive_keys(salt)
        stream = self._generate_keystream(enc_key, salt, len(plaintext))
        ciphertext = bytes(b ^ stream[i] for i, b in enumerate(plaintext))
        sig = hmac.new(mac_key, _MAGIC + salt + ciphertext, hashlib.sha256).digest()
        return _MAGIC + sig + salt + ciphertext

    def _decrypt(self, raw_data: bytes) -> bytes | None:
        """Verifies and decrypts a legacy (v1/v2) record."""
        if raw_data.startswith(_MAGIC):
            return self._decrypt_v2(raw_data)
        return self._decrypt_legacy(raw_data)

    def _decrypt_v3(self, raw_data: bytes) -> bytes | None:
        if self._mac_key is None or self._enc_key is None or len(raw_data) < 48:
            return None
        nonce = raw_data[:16]
        sig = raw_data[16:48]
        ciphertext = raw_data[48:]
        expected_sig = hmac.new(
            self._mac_key, _MAGIC_V3 + nonce + ciphertext, hashlib.sha256
        ).digest()
        if not hmac.compare_digest(sig, expected_sig):
            return None
        stream = self._generate_v3_keystream(nonce, len(ciphertext))
        return bytes(b ^ stream[i] for i, b in enumerate(ciphertext))

    def _decrypt_v2(self, raw_data: bytes) -> bytes | None:
        body = raw_data[len(_MAGIC) :]
        if len(body) < 48:
            return None
        sig = body[:32]
        salt = body[32:48]
        ciphertext = body[48:]

        enc_key, mac_key = self._derive_keys(salt)
        expected_sig = hmac.new(
            mac_key, _MAGIC + salt + ciphertext, hashlib.sha256
        ).digest()
        if not hmac.compare_digest(sig, expected_sig):
            return None

        stream = self._generate_keystream(enc_key, salt, len(ciphertext))
        return bytes(b ^ stream[i] for i, b in enumerate(ciphertext))

    def _decrypt_legacy(self, raw_data: bytes) -> bytes | None:
        """Reads records written before the v2 PRF change.

        Removing this would make existing journals unreadable, so the old
        single-key construction is kept for verification only.
        """
        if len(raw_data) < 48:
            return None
        sig = raw_data[:32]
        salt = raw_data[32:48]
        ciphertext = raw_data[48:]

        derived_key = hashlib.pbkdf2_hmac("sha256", self._key, salt, 100000, 32)
        expected_sig = hmac.new(derived_key, salt + ciphertext, hashlib.sha256).digest()
        if not hmac.compare_digest(sig, expected_sig):
            return None

        keystream = bytearray()
        counter = 0
        while len(keystream) < len(ciphertext):
            keystream.extend(
                hashlib.sha256(derived_key + salt + struct.pack("!I", counter)).digest()
            )
            counter += 1
        stream = bytes(keystream[: len(ciphertext)])
        return bytes(b ^ stream[i] for i, b in enumerate(ciphertext))

    def _init_lsn(self) -> None:
        if self.path.exists():
            # Startup replay must not observe another process halfway through
            # appending a frame or its transaction commit marker.
            self._process_lock.acquire()
            try:
                records = self.replay()
                if records:
                    self._lsn = max(r.get("lsn", 0) for r in records)
            finally:
                self._process_lock.release()

    def begin(self) -> None:
        if self._active_txn:
            raise RuntimeError("a WAL transaction is already active")
        # Hold the OS lock from validation through commit/rollback. This keeps
        # another process from allocating the same LSN or appending between
        # this transaction's begin and durable commit marker.
        self._process_lock.acquire()
        try:
            self.replay()
            if self._incomplete_transaction:
                raise WALIntegrityError(
                    "WAL ends with an uncommitted transaction; refusing new transactions"
                )
            with self._lock:
                # Another thread using this same instance may have won the
                # process lock while this caller was waiting for it.
                if self._active_txn:
                    raise RuntimeError("a WAL transaction is already active")
                self._active_txn = True
                self._txn_id = uuid.uuid4().hex
                self._txn_buffer = []
        except BaseException:
            self._process_lock.release()
            raise

    def append(self, op: str, data: dict[str, Any]) -> int:
        owns_process_lock = not self._active_txn
        if owns_process_lock:
            self._process_lock.acquire()
        try:
            # Validate and allocate under the same cross-process critical
            # section as the write; never trust an instance's cached LSN.
            self.replay()
            if self._incomplete_transaction:
                raise WALIntegrityError(
                    "WAL ends with an uncommitted transaction; refusing further writes"
                )
            with self._lock:
                next_lsn = self._lsn + 1
                payload = {"lsn": next_lsn, "op": op, "data": data}
                raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
                overhead = 48 if self._v3 or not self._legacy else 52
                if len(raw) + overhead > _MAX_RECORD_BYTES:
                    raise ValueError(
                        f"WAL record exceeds maximum size of {_MAX_RECORD_BYTES} bytes"
                    )
                if self._active_txn:
                    if self._txn_id is None:
                        raise RuntimeError("active WAL transaction has no identifier")
                    stored_payload = {
                        "_wal": {"kind": "record", "transaction_id": self._txn_id},
                        "record": payload,
                    }
                else:
                    stored_payload = payload
                frame = self._encode_frame(stored_payload)
                if self._active_txn:
                    self._txn_buffer.append(frame)
                else:
                    self._write_disk([frame])
                self._lsn = next_lsn
                return self._lsn
        finally:
            if owns_process_lock:
                self._process_lock.release()

    def commit(self) -> None:
        if not self._active_txn:
            return
        try:
            # The process lock has been held continuously since begin().
            # Revalidate while no competing process can change the WAL.
            self.replay()
            if self._incomplete_transaction:
                raise WALIntegrityError(
                    "WAL ends with an uncommitted transaction; refusing further writes"
                )
            with self._lock:
                if self._txn_id is None:
                    raise RuntimeError("active WAL transaction has no identifier")
                begin_frame = self._encode_frame(
                    {"_wal": {"kind": "begin", "transaction_id": self._txn_id}}
                )
                commit_frame = self._encode_frame(
                    {"_wal": {"kind": "commit", "transaction_id": self._txn_id}}
                )
                # Phase 1: durable begin + all transaction records.
                self._write_disk([begin_frame, *self._txn_buffer])
                # Phase 2: the commit marker is a separate durability barrier.
                self._write_disk([commit_frame])
                self._active_txn = False
                self._txn_id = None
                self._txn_buffer = []
        except BaseException:
            # A failed commit may have left a durable incomplete tail. Drop the
            # in-memory transaction so this instance cannot append outside the
            # process lock; subsequent begin()/append() will fail closed on replay.
            with self._lock:
                self._active_txn = False
                self._txn_id = None
                self._txn_buffer = []
            raise
        finally:
            self._process_lock.release()

    def rollback(self) -> None:
        was_active = self._active_txn
        try:
            with self._lock:
                self._active_txn = False
                self._txn_id = None
                self._txn_buffer = []
        finally:
            if was_active:
                self._process_lock.release()

    def _encode_frame(self, payload: dict[str, Any]) -> bytes:
        raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        overhead = 48 if self._v3 or not self._legacy else 52
        if len(raw) + overhead > _MAX_RECORD_BYTES:
            raise ValueError(
                f"WAL record exceeds maximum size of {_MAX_RECORD_BYTES} bytes"
            )
        encrypted_payload = self._encrypt(raw)
        if len(encrypted_payload) > _MAX_RECORD_BYTES:
            raise ValueError(
                f"WAL record exceeds maximum size of {_MAX_RECORD_BYTES} bytes"
            )
        return struct.pack("!I", len(encrypted_payload)) + encrypted_payload

    def _write_disk(self, items: list[bytes]) -> None:
        with self.path.open("ab") as fh:
            for item in items:
                fh.write(item)
            fh.flush()
            os.fsync(fh.fileno())

    def replay(self) -> list[dict[str, Any]]:
        if not self.path.exists():
            return []

        valid_records: list[dict[str, Any]] = []
        pending_transaction: dict[str, Any] | None = None
        self._incomplete_transaction = False
        with self._lock, self.path.open("rb") as fh:
            head = fh.read(_V3_HEADER_LEN)
            if head.startswith(_MAGIC_V3):
                if len(head) != _V3_HEADER_LEN:
                    raise WALIntegrityError("truncated WAL v3 header")
                salt = head[4:]
                if self._salt != salt:
                    self._install_salt(salt)
                self._v3 = True
                v3 = True
            else:
                if head.startswith(b"HWL"):
                    raise WALIntegrityError("corrupt or unsupported WAL header")
                fh.seek(0)
                v3 = False

            while True:
                frame_header = fh.read(4)
                if not frame_header:
                    break
                if len(frame_header) != 4:
                    raise WALIntegrityError("truncated WAL frame header")
                length = struct.unpack("!I", frame_header)[0]
                if length == 0 or length > _MAX_RECORD_BYTES:
                    raise WALIntegrityError(f"invalid WAL frame length: {length}")
                encrypted_payload = fh.read(length)
                if len(encrypted_payload) != length:
                    raise WALIntegrityError("truncated WAL record payload")

                plain = (
                    self._decrypt_v3(encrypted_payload)
                    if v3
                    else self._decrypt(encrypted_payload)
                )
                if plain is None:
                    raise WALIntegrityError(
                        "WAL record authentication failed; refusing partial replay"
                    )
                try:
                    record = json.loads(plain.decode("utf-8"))
                except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                    raise WALIntegrityError(
                        "authenticated WAL record contains invalid payload"
                    ) from exc
                if not isinstance(record, dict):
                    raise WALIntegrityError("WAL record payload is not an object")

                envelope = record.get("_wal")
                if envelope is None:
                    if pending_transaction is not None:
                        raise WALIntegrityError(
                            "unframed record encountered inside a WAL transaction"
                        )
                    valid_records.append(record)
                    continue
                if not isinstance(envelope, dict):
                    raise WALIntegrityError("invalid WAL transaction envelope")

                kind = envelope.get("kind")
                transaction_id = envelope.get("transaction_id")
                if not isinstance(transaction_id, str) or not transaction_id:
                    raise WALIntegrityError("WAL transaction marker has no identifier")

                if kind == "begin":
                    if pending_transaction is not None:
                        raise WALIntegrityError("nested WAL transactions are invalid")
                    pending_transaction = {"id": transaction_id, "records": []}
                elif kind == "record":
                    if (
                        pending_transaction is None
                        or pending_transaction["id"] != transaction_id
                    ):
                        raise WALIntegrityError(
                            "WAL transaction record has no matching begin marker"
                        )
                    wrapped_record = record.get("record")
                    if not isinstance(wrapped_record, dict):
                        raise WALIntegrityError("invalid wrapped WAL record")
                    pending_transaction["records"].append(wrapped_record)
                elif kind == "commit":
                    if (
                        pending_transaction is None
                        or pending_transaction["id"] != transaction_id
                    ):
                        raise WALIntegrityError(
                            "WAL commit marker has no matching begin marker"
                        )
                    valid_records.extend(pending_transaction["records"])
                    pending_transaction = None
                else:
                    raise WALIntegrityError("unknown WAL transaction marker")
            self._incomplete_transaction = pending_transaction is not None
        if valid_records:
            self._lsn = max(self._lsn, max(int(r.get("lsn", 0)) for r in valid_records))
        return valid_records
