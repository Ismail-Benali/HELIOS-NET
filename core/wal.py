"""HELIOS-NET :: core/wal.py
Encrypted Transactional Write-Ahead Log (Secure Enterprise WAL).

Features:
  - At-rest encryption for WAL records using Python stdlib crypto primitives (HMAC-SHA256 & Stream Cipher).
  - Atomic transactions (BEGIN / COMMIT / ROLLBACK).
  - Automatic crash recovery and integrity verification.
"""

from __future__ import annotations

import errno
import hashlib
import hmac
import json
import logging
import os
import stat
import struct
import threading
import time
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
                deadline = time.monotonic() + 40.0
                retryable_errors = {
                    errno.EACCES,
                    errno.EAGAIN,
                    getattr(errno, "EDEADLK", errno.EACCES),
                    getattr(errno, "EDEADLOCK", errno.EACCES),
                }
                lock_function_name = "locking"
                lock_mode_name = "LK_NBLCK"
                lock = getattr(msvcrt, lock_function_name)
                windows_lock_mode = getattr(msvcrt, lock_mode_name)
                while True:
                    handle.seek(0)
                    try:
                        # LK_LOCK has a fixed ten-retry policy in the CRT. Under
                        # legitimate multi-process WAL contention it can raise
                        # EDEADLK even though the owner is making progress.
                        # LK_NBLCK lets HELIOS apply one explicit, bounded policy.
                        lock(handle.fileno(), windows_lock_mode, 1)
                        break
                    except OSError as exc:
                        if exc.errno not in retryable_errors:
                            raise
                        if time.monotonic() >= deadline:
                            raise TimeoutError(
                                "timed out waiting for the WAL process lock"
                            ) from exc
                        time.sleep(0.05)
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
        self._salt: bytes | None = None
        self._enc_key: bytes | None = None
        self._mac_key: bytes | None = None
        self._v3 = False
        self._legacy = False
        # Key creation/adoption and header inspection share the same process
        # lock. This prevents cooperating initializers from observing a
        # half-written key or pairing a log header with a different key.
        self._process_lock.acquire()
        try:
            self._key = self._resolve_key(master_key)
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
        """Create or adopt a durable, owner-restricted key file.

        The caller holds the WAL's cross-process lock. Creation is exclusive,
        permissions are established before key bytes are written, and a key
        is not replaced automatically if an existing file is malformed.
        """
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
        if hasattr(os, "O_BINARY"):
            flags |= os.O_BINARY
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        fresh = os.urandom(32)
        try:
            fd = os.open(self.key_path, flags, 0o600)
        except FileExistsError:
            return self._read_existing_key()

        open_fd = fd
        created_stat: os.stat_result | None = None
        try:
            created_stat = os.fstat(fd)
            self._verify_key_file_identity(created_stat)
            if os.name == "posix":
                # O_CREAT already limits the initial mode to 0600; fchmod
                # makes the intended mode independent of a restrictive umask.
                self._set_fd_mode(fd, 0o600)
                self._verify_posix_key_permissions(fd)
            else:
                # Establish and verify a protected Windows DACL before any
                # secret bytes are written to the newly-created file.
                self._secure_windows_key_file()
            self._write_all(fd, fresh)
            os.fsync(fd)
            os.close(fd)
            open_fd = -1
            self._fsync_parent_directory()
        except BaseException:
            if open_fd >= 0:
                try:
                    os.close(open_fd)
                except OSError:
                    log.exception(
                        "failed to close incomplete WAL key file %s", self.key_path
                    )
            if created_stat is not None:
                self._remove_created_key_if_same(created_stat)
            else:
                log.exception(
                    "could not identify incomplete WAL key file %s", self.key_path
                )
            raise
        return fresh

    def _read_existing_key(self) -> bytes:
        """Open an existing key without following links and repair its ACL."""
        flags = os.O_RDONLY
        if hasattr(os, "O_BINARY"):
            flags |= os.O_BINARY
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        fd = os.open(self.key_path, flags)
        try:
            file_stat = os.fstat(fd)
            self._verify_key_file_identity(file_stat)
            if os.name == "posix":
                self._verify_posix_key_owner(file_stat)
                self._set_fd_mode(fd, 0o600)
                self._verify_posix_key_permissions(fd)
            else:
                self._secure_windows_key_file()

            # Open a separate read/write descriptor after permissions have
            # been repaired. fsync on a read-only descriptor is not portable.
            sync_flags = os.O_RDWR
            if hasattr(os, "O_BINARY"):
                sync_flags |= os.O_BINARY
            if hasattr(os, "O_NOFOLLOW"):
                sync_flags |= os.O_NOFOLLOW
            sync_fd = os.open(self.key_path, sync_flags)
            try:
                sync_stat = os.fstat(sync_fd)
                self._verify_key_file_identity(sync_stat)
                if (file_stat.st_dev, file_stat.st_ino) != (
                    sync_stat.st_dev,
                    sync_stat.st_ino,
                ):
                    raise PermissionError(
                        "WAL key path changed while verifying durability"
                    )
                os.fsync(sync_fd)
            finally:
                os.close(sync_fd)

            os.lseek(fd, 0, os.SEEK_SET)
            chunks: list[bytes] = []
            while True:
                chunk = os.read(fd, 65536)
                if not chunk:
                    break
                chunks.append(chunk)
            existing = b"".join(chunks)
        finally:
            os.close(fd)

        if len(existing) < self.MIN_KEY_BYTES:
            if self.path.exists() and self.path.stat().st_size > 0:
                raise ValueError(
                    f"key file {self.key_path} is unusable while {self.path} contains "
                    "records. Replacing it would leave the existing log permanently "
                    "unreadable. Restore the original key or supply it through "
                    f"{self.KEY_ENV_VAR}."
                )
            return self._replace_corrupt_empty_key(file_stat)
        return existing

    def _replace_corrupt_empty_key(self, original_stat: os.stat_result) -> bytes:
        """Atomically replace an unusable key only when the WAL has no data."""
        if self.path.exists() and self.path.stat().st_size > 0:
            raise ValueError(
                f"refusing to replace {self.key_path}: WAL {self.path} is not empty"
            )
        current = os.stat(self.key_path, follow_symlinks=False)
        if (original_stat.st_dev, original_stat.st_ino) != (
            current.st_dev,
            current.st_ino,
        ) or current.st_size != original_stat.st_size:
            raise PermissionError(
                "WAL key path changed before empty-log key replacement"
            )

        fresh = os.urandom(32)
        temporary_path = self.key_path.with_name(
            f"{self.key_path.name}.tmp-{uuid.uuid4().hex}"
        )
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
        if hasattr(os, "O_BINARY"):
            flags |= os.O_BINARY
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        fd = os.open(temporary_path, flags, 0o600)
        open_fd = fd
        created_stat: os.stat_result | None = None
        try:
            created_stat = os.fstat(fd)
            self._verify_key_file_identity(created_stat, temporary_path)
            if os.name == "posix":
                self._set_fd_mode(fd, 0o600)
                self._verify_posix_key_permissions(fd)
            else:
                self._secure_windows_key_file(temporary_path)
            self._write_all(fd, fresh)
            os.fsync(fd)
            os.close(fd)
            open_fd = -1

            if self.path.exists() and self.path.stat().st_size > 0:
                raise ValueError(
                    f"refusing to replace {self.key_path}: WAL {self.path} is not empty"
                )
            current = os.stat(self.key_path, follow_symlinks=False)
            if (original_stat.st_dev, original_stat.st_ino) != (
                current.st_dev,
                current.st_ino,
            ) or current.st_size != original_stat.st_size:
                raise PermissionError(
                    "WAL key path changed before empty-log key replacement"
                )
            os.replace(temporary_path, self.key_path)
            self._fsync_parent_directory()
        except BaseException:
            if open_fd >= 0:
                try:
                    os.close(open_fd)
                except OSError:
                    log.exception(
                        "failed to close replacement WAL key %s", temporary_path
                    )
            if created_stat is not None:
                self._remove_created_key_if_same(created_stat, temporary_path)
            raise
        return fresh

    def _verify_key_file_identity(
        self, opened_stat: os.stat_result, path: Path | None = None
    ) -> None:
        """Reject links, non-regular files, and path swaps around open()."""
        target = path or self.key_path
        if not stat.S_ISREG(opened_stat.st_mode):
            raise PermissionError(f"WAL key path {target} is not a regular file")
        reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
        if getattr(opened_stat, "st_file_attributes", 0) & reparse_flag:
            raise PermissionError(f"WAL key path {target} is a reparse point")
        current = os.stat(target, follow_symlinks=False)
        if not stat.S_ISREG(current.st_mode):
            raise PermissionError(f"WAL key path {target} is not a regular file")
        if (opened_stat.st_dev, opened_stat.st_ino) != (current.st_dev, current.st_ino):
            raise PermissionError(f"WAL key path {target} changed during open")

    @staticmethod
    def _set_fd_mode(fd: int, mode: int) -> None:
        fchmod = getattr(os, "fchmod", None)
        if fchmod is None:
            raise OSError("descriptor-based POSIX permission changes are unavailable")
        fchmod(fd, mode)

    def _verify_posix_key_owner(self, file_stat: os.stat_result) -> None:
        get_effective_uid = getattr(os, "geteuid", None)
        if get_effective_uid is None:
            raise PermissionError(
                "cannot verify the effective owner of the WAL key file"
            )
        if file_stat.st_uid != get_effective_uid():
            raise PermissionError(
                f"WAL key file {self.key_path} is not owned by the current effective user"
            )

    def _verify_posix_key_permissions(self, fd: int) -> None:
        file_stat = os.fstat(fd)
        self._verify_posix_key_owner(file_stat)
        if file_stat.st_mode & 0o077:
            raise PermissionError(
                f"WAL key file {self.key_path} remains accessible to group/other "
                f"(mode {stat.S_IMODE(file_stat.st_mode):04o})"
            )

    @staticmethod
    def _write_all(fd: int, data: bytes) -> None:
        view = memoryview(data)
        offset = 0
        while offset < len(view):
            written = os.write(fd, view[offset:])
            if written <= 0:
                raise OSError("short write while creating WAL key file")
            offset += written

    def _fsync_parent_directory(self) -> None:
        """Persist the key directory entry on POSIX where directory fsync exists."""
        if os.name != "posix":
            return
        flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
        unsupported = {
            errno.EINVAL,
            getattr(errno, "ENOTSUP", errno.EINVAL),
            getattr(errno, "EOPNOTSUPP", errno.EINVAL),
            errno.EBADF,
        }
        try:
            directory_fd = os.open(self.path.parent, flags)
        except OSError as exc:
            if exc.errno in unsupported:
                return
            raise
        try:
            try:
                os.fsync(directory_fd)
            except OSError as exc:
                if exc.errno not in unsupported:
                    raise
        finally:
            os.close(directory_fd)

    def _remove_created_key_if_same(
        self, created_stat: os.stat_result, path: Path | None = None
    ) -> None:
        """Remove only the inode this initializer created after a failed write."""
        target = path or self.key_path
        try:
            current = os.stat(target, follow_symlinks=False)
            if (created_stat.st_dev, created_stat.st_ino) == (
                current.st_dev,
                current.st_ino,
            ):
                os.unlink(target)
                try:
                    self._fsync_parent_directory()
                except OSError:
                    log.exception(
                        "failed to persist cleanup of incomplete WAL key %s",
                        target,
                    )
        except FileNotFoundError:
            return
        except OSError:
            log.exception("failed to remove incomplete WAL key file %s", target)

    def _secure_windows_key_file(self, path: Path | None = None) -> None:
        """Apply and verify a protected owner+SYSTEM NTFS DACL via Win32 APIs."""
        import ctypes
        from ctypes import wintypes

        win_dll = getattr(ctypes, "WinDLL", None)
        if win_dll is None:
            raise PermissionError("Win32 security APIs are unavailable")
        advapi32 = win_dll("advapi32", use_last_error=True)
        kernel32 = win_dll("kernel32", use_last_error=True)
        get_last_error = getattr(ctypes, "get_last_error", lambda: 0)
        format_error = getattr(
            ctypes, "FormatError", lambda code: f"Windows error {code}"
        )
        target_path = path or self.key_path

        def fail(operation: str) -> None:
            error_code = get_last_error()
            detail = format_error(error_code)
            raise PermissionError(
                f"{operation} failed for WAL key {target_path} "
                f"(Windows error {error_code}: {detail})"
            )

        class _SID_AND_ATTRIBUTES(ctypes.Structure):
            _fields_ = [
                ("Sid", ctypes.c_void_p),
                ("Attributes", wintypes.DWORD),
            ]

        class _TOKEN_USER(ctypes.Structure):
            _fields_ = [("User", _SID_AND_ATTRIBUTES)]

        class _ACL_SIZE_INFORMATION(ctypes.Structure):
            _fields_ = [
                ("AceCount", wintypes.DWORD),
                ("AclBytesInUse", wintypes.DWORD),
                ("AclBytesFree", wintypes.DWORD),
            ]

        class _ACE_HEADER(ctypes.Structure):
            _fields_ = [
                ("AceType", wintypes.BYTE),
                ("AceFlags", wintypes.BYTE),
                ("AceSize", wintypes.WORD),
            ]

        class _ACCESS_ALLOWED_ACE(ctypes.Structure):
            _fields_ = [
                ("Header", _ACE_HEADER),
                ("Mask", wintypes.DWORD),
                ("SidStart", wintypes.DWORD),
            ]

        kernel32.GetCurrentProcess.restype = wintypes.HANDLE
        kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        kernel32.CloseHandle.restype = wintypes.BOOL
        kernel32.LocalFree.argtypes = [ctypes.c_void_p]
        kernel32.LocalFree.restype = ctypes.c_void_p

        advapi32.OpenProcessToken.argtypes = [
            wintypes.HANDLE,
            wintypes.DWORD,
            ctypes.POINTER(wintypes.HANDLE),
        ]
        advapi32.OpenProcessToken.restype = wintypes.BOOL
        advapi32.GetTokenInformation.argtypes = [
            wintypes.HANDLE,
            ctypes.c_int,
            ctypes.c_void_p,
            wintypes.DWORD,
            ctypes.POINTER(wintypes.DWORD),
        ]
        advapi32.GetTokenInformation.restype = wintypes.BOOL
        advapi32.ConvertSidToStringSidW.argtypes = [
            ctypes.c_void_p,
            ctypes.POINTER(wintypes.LPWSTR),
        ]
        advapi32.ConvertSidToStringSidW.restype = wintypes.BOOL
        advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = [
            wintypes.LPCWSTR,
            wintypes.DWORD,
            ctypes.POINTER(ctypes.c_void_p),
            ctypes.POINTER(wintypes.DWORD),
        ]
        advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW.restype = (
            wintypes.BOOL
        )
        advapi32.SetFileSecurityW.argtypes = [
            wintypes.LPCWSTR,
            wintypes.DWORD,
            ctypes.c_void_p,
        ]
        advapi32.SetFileSecurityW.restype = wintypes.BOOL
        advapi32.GetFileSecurityW.argtypes = [
            wintypes.LPCWSTR,
            wintypes.DWORD,
            ctypes.c_void_p,
            wintypes.DWORD,
            ctypes.POINTER(wintypes.DWORD),
        ]
        advapi32.GetFileSecurityW.restype = wintypes.BOOL
        advapi32.GetSecurityDescriptorOwner.argtypes = [
            ctypes.c_void_p,
            ctypes.POINTER(ctypes.c_void_p),
            ctypes.POINTER(wintypes.BOOL),
        ]
        advapi32.GetSecurityDescriptorOwner.restype = wintypes.BOOL
        advapi32.GetSecurityDescriptorDacl.argtypes = [
            ctypes.c_void_p,
            ctypes.POINTER(wintypes.BOOL),
            ctypes.POINTER(ctypes.c_void_p),
            ctypes.POINTER(wintypes.BOOL),
        ]
        advapi32.GetSecurityDescriptorDacl.restype = wintypes.BOOL
        advapi32.GetSecurityDescriptorControl.argtypes = [
            ctypes.c_void_p,
            ctypes.POINTER(wintypes.WORD),
            ctypes.POINTER(wintypes.DWORD),
        ]
        advapi32.GetSecurityDescriptorControl.restype = wintypes.BOOL
        advapi32.GetAclInformation.argtypes = [
            ctypes.c_void_p,
            ctypes.c_void_p,
            wintypes.DWORD,
            wintypes.DWORD,
        ]
        advapi32.GetAclInformation.restype = wintypes.BOOL
        advapi32.GetAce.argtypes = [
            ctypes.c_void_p,
            wintypes.DWORD,
            ctypes.POINTER(ctypes.c_void_p),
        ]
        advapi32.GetAce.restype = wintypes.BOOL
        advapi32.EqualSid.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
        advapi32.EqualSid.restype = wintypes.BOOL

        token = wintypes.HANDLE()
        if not advapi32.OpenProcessToken(
            kernel32.GetCurrentProcess(), 0x0008, ctypes.byref(token)
        ):
            fail("OpenProcessToken")

        security_descriptor = ctypes.c_void_p()
        sid_string = wintypes.LPWSTR()
        try:
            required = wintypes.DWORD()
            advapi32.GetTokenInformation(token, 1, None, 0, ctypes.byref(required))
            if required.value == 0:
                fail("GetTokenInformation(size)")
            token_buffer = ctypes.create_string_buffer(required.value)
            if not advapi32.GetTokenInformation(
                token,
                1,
                ctypes.cast(token_buffer, ctypes.c_void_p),
                required.value,
                ctypes.byref(required),
            ):
                fail("GetTokenInformation(TokenUser)")
            token_user = ctypes.cast(token_buffer, ctypes.POINTER(_TOKEN_USER)).contents
            owner_sid = token_user.User.Sid
            if not owner_sid:
                raise PermissionError("current Windows token has no user SID")

            if not advapi32.ConvertSidToStringSidW(owner_sid, ctypes.byref(sid_string)):
                fail("ConvertSidToStringSidW(owner)")
            owner_sid_text = sid_string.value
            kernel32.LocalFree(ctypes.cast(sid_string, ctypes.c_void_p))
            sid_string = wintypes.LPWSTR()
            if not owner_sid_text:
                raise PermissionError("could not identify the current Windows user SID")

            system_sid_text = "S-1-5-18"
            expected_sids = {owner_sid_text, system_sid_text}
            sddl_aces = "".join(f"(A;;FA;;;{sid})" for sid in sorted(expected_sids))
            sddl = f"O:{owner_sid_text}D:P{sddl_aces}"
            if not advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl, 1, ctypes.byref(security_descriptor), None
            ):
                fail("ConvertStringSecurityDescriptorToSecurityDescriptorW")

            set_security = 0x00000001 | 0x00000004 | 0x80000000
            if not advapi32.SetFileSecurityW(
                str(target_path), set_security, security_descriptor
            ):
                fail("SetFileSecurityW")

            needed = wintypes.DWORD()
            get_security = 0x00000001 | 0x00000004
            advapi32.GetFileSecurityW(
                str(target_path), get_security, None, 0, ctypes.byref(needed)
            )
            if needed.value == 0:
                fail("GetFileSecurityW(size)")
            verified_buffer = ctypes.create_string_buffer(needed.value)
            if not advapi32.GetFileSecurityW(
                str(target_path),
                get_security,
                ctypes.cast(verified_buffer, ctypes.c_void_p),
                needed.value,
                ctypes.byref(needed),
            ):
                fail("GetFileSecurityW")

            verified_descriptor = ctypes.cast(verified_buffer, ctypes.c_void_p)
            verified_owner = ctypes.c_void_p()
            owner_defaulted = wintypes.BOOL()
            if not advapi32.GetSecurityDescriptorOwner(
                verified_descriptor,
                ctypes.byref(verified_owner),
                ctypes.byref(owner_defaulted),
            ):
                fail("GetSecurityDescriptorOwner")
            if not advapi32.EqualSid(verified_owner, owner_sid):
                raise PermissionError("WAL key owner does not match the current user")

            control = wintypes.WORD()
            revision = wintypes.DWORD()
            if not advapi32.GetSecurityDescriptorControl(
                verified_descriptor, ctypes.byref(control), ctypes.byref(revision)
            ):
                fail("GetSecurityDescriptorControl")
            if not control.value & 0x1000:
                raise PermissionError("WAL key DACL still inherits parent permissions")

            dacl_present = wintypes.BOOL()
            dacl_defaulted = wintypes.BOOL()
            dacl = ctypes.c_void_p()
            if not advapi32.GetSecurityDescriptorDacl(
                verified_descriptor,
                ctypes.byref(dacl_present),
                ctypes.byref(dacl),
                ctypes.byref(dacl_defaulted),
            ):
                fail("GetSecurityDescriptorDacl")
            if not dacl_present.value or not dacl:
                raise PermissionError("WAL key has no explicit DACL")

            acl_info = _ACL_SIZE_INFORMATION()
            if not advapi32.GetAclInformation(
                dacl,
                ctypes.byref(acl_info),
                ctypes.sizeof(acl_info),
                2,
            ):
                fail("GetAclInformation")
            if acl_info.AceCount != len(expected_sids):
                raise PermissionError(
                    "WAL key DACL must contain only owner and SYSTEM entries"
                )

            seen_sids: set[str] = set()
            for index in range(acl_info.AceCount):
                ace_pointer = ctypes.c_void_p()
                if not advapi32.GetAce(dacl, index, ctypes.byref(ace_pointer)):
                    fail("GetAce")
                header = ctypes.cast(ace_pointer, ctypes.POINTER(_ACE_HEADER)).contents
                if header.AceType != 0 or header.AceFlags != 0:
                    raise PermissionError(
                        "WAL key DACL contains a non-allow or inheritable ACE"
                    )
                ace = ctypes.cast(
                    ace_pointer, ctypes.POINTER(_ACCESS_ALLOWED_ACE)
                ).contents
                if ace.Mask != 0x001F01FF:
                    raise PermissionError(
                        "WAL key DACL contains rights other than Full Control"
                    )
                sid_pointer = ctypes.c_void_p(
                    ctypes.addressof(ace) + _ACCESS_ALLOWED_ACE.SidStart.offset
                )
                ace_sid_string = wintypes.LPWSTR()
                if not advapi32.ConvertSidToStringSidW(
                    sid_pointer, ctypes.byref(ace_sid_string)
                ):
                    fail("ConvertSidToStringSidW(ACE)")
                ace_sid = ace_sid_string.value
                kernel32.LocalFree(ctypes.cast(ace_sid_string, ctypes.c_void_p))
                if not ace_sid:
                    raise PermissionError(
                        "WAL key DACL contains an unidentifiable principal"
                    )
                if ace_sid not in expected_sids or ace_sid in seen_sids:
                    raise PermissionError(
                        "WAL key DACL contains an unexpected or duplicate principal"
                    )
                seen_sids.add(ace_sid)

            if seen_sids != expected_sids:
                raise PermissionError("WAL key DACL is missing an expected principal")
        finally:
            if sid_string:
                kernel32.LocalFree(ctypes.cast(sid_string, ctypes.c_void_p))
            if security_descriptor:
                kernel32.LocalFree(security_descriptor)
            kernel32.CloseHandle(token)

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
