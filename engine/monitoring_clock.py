"""Host boot-epoch identity for durable monotonic deadlines.

The returned identifier is stable across processes in one OS boot and changes
when the operating system boots again. It is deliberately not a hostname or a
process identifier: neither is sufficient to decide whether a persisted
monotonic timestamp belongs to the current clock epoch.
"""

from __future__ import annotations

import ctypes
import math
import sys
import uuid
from pathlib import Path
from time import monotonic


_LINUX_BOOT_ID = Path("/proc/sys/kernel/random/boot_id")
_WINDOWS_SYSTEM_BOOT_ENVIRONMENT_INFORMATION = 90


def _linux_boot_id() -> str:
    try:
        raw = _LINUX_BOOT_ID.read_text(encoding="ascii").strip()
        parsed = uuid.UUID(raw)
    except (OSError, UnicodeError, ValueError) as exc:
        raise RuntimeError("cannot determine the Linux boot epoch") from exc
    if parsed.int == 0:
        raise RuntimeError("Linux returned an empty boot identifier")
    return str(parsed)


def _windows_boot_id() -> str:
    """Read SYSTEM_BOOT_ENVIRONMENT_INFORMATION.BootIdentifier.

    SystemInformationClass 90 returns a GUID generated for the current boot.
    Fail closed if the native query is unavailable or returns an error; never
    synthesize an epoch from wall-clock time and uptime.
    """
    if sys.platform != "win32":
        raise RuntimeError("Windows boot identity is only available on Windows")

    class _BootEnvironment(ctypes.Structure):
        _fields_ = [
            ("boot_identifier", ctypes.c_ubyte * 16),
            ("firmware_type", ctypes.c_uint32),
            ("boot_flags", ctypes.c_uint64),
        ]

    try:
        ntdll = ctypes.WinDLL("ntdll")
        query = ntdll.NtQuerySystemInformation
        query.argtypes = [
            ctypes.c_int,
            ctypes.c_void_p,
            ctypes.c_ulong,
            ctypes.c_void_p,
        ]
        query.restype = ctypes.c_long
        result = _BootEnvironment()
        status = query(
            _WINDOWS_SYSTEM_BOOT_ENVIRONMENT_INFORMATION,
            ctypes.byref(result),
            ctypes.sizeof(result),
            None,
        )
        if status != 0:
            raise OSError(f"NtQuerySystemInformation failed: 0x{status & 0xFFFFFFFF:08x}")
        identifier = uuid.UUID(bytes_le=bytes(result.boot_identifier))
    except (AttributeError, OSError, TypeError, ValueError) as exc:
        raise RuntimeError("cannot determine the Windows boot epoch") from exc

    if identifier.int == 0:
        raise RuntimeError("Windows returned an empty boot identifier")
    return str(identifier)


def system_boot_id() -> str:
    """Return a stable identifier for this OS boot, or fail closed.

    SQLite monitoring leases are a single-host coordination mechanism. A
    database shared by different hosts is outside this clock contract.
    """
    if sys.platform.startswith("linux"):
        return _linux_boot_id()
    if sys.platform == "win32":
        return _windows_boot_id()
    raise RuntimeError(
        f"durable monotonic deadlines are unsupported on platform {sys.platform!r}"
    )


def monotonic_now() -> float:
    """Return a validated monotonic timestamp for the current boot epoch."""
    value = monotonic()
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise RuntimeError("operating system returned an invalid monotonic timestamp")
    try:
        valid = math.isfinite(value) and value >= 0
    except (OverflowError, TypeError, ValueError):
        valid = False
    if not valid:
        raise RuntimeError("operating system returned an invalid monotonic timestamp")
    return float(value)
