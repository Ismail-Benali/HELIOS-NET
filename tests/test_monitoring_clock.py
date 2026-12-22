from __future__ import annotations

import uuid

import pytest

from engine import monitoring_clock


def test_linux_boot_id_is_normalized_and_stable(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    expected = uuid.uuid4()

    class _BootIdFile:
        def read_text(self, *, encoding: str) -> str:
            assert encoding == "ascii"
            return f"  {expected}  \n"

    monkeypatch.setattr(monitoring_clock.sys, "platform", "linux")
    monkeypatch.setattr(monitoring_clock, "_LINUX_BOOT_ID", _BootIdFile())
    assert monitoring_clock.system_boot_id() == str(expected)


@pytest.mark.parametrize(
    "contents", ["", "not-a-uuid", "00000000-0000-0000-0000-000000000000"]
)
def test_linux_boot_id_fails_closed(
    monkeypatch: pytest.MonkeyPatch, contents: str
) -> None:
    class _BootIdFile:
        def read_text(self, *, encoding: str) -> str:
            return contents

    monkeypatch.setattr(monitoring_clock.sys, "platform", "linux")
    monkeypatch.setattr(monitoring_clock, "_LINUX_BOOT_ID", _BootIdFile())
    with pytest.raises(RuntimeError, match="boot"):
        monitoring_clock.system_boot_id()


def test_windows_boot_id_dispatches_to_native_reader(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    expected = str(uuid.uuid4())
    monkeypatch.setattr(monitoring_clock.sys, "platform", "win32")
    monkeypatch.setattr(monitoring_clock, "_windows_boot_id", lambda: expected)
    assert monitoring_clock.system_boot_id() == expected


def test_unsupported_platform_fails_closed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(monitoring_clock.sys, "platform", "darwin")
    with pytest.raises(RuntimeError, match="unsupported"):
        monitoring_clock.system_boot_id()


def test_monotonic_now_returns_non_negative_float() -> None:
    value = monitoring_clock.monotonic_now()
    assert isinstance(value, float)
    assert value >= 0


@pytest.mark.parametrize("invalid", [float("nan"), float("inf"), -1.0, True, "1"])
def test_monotonic_now_rejects_invalid_values(
    monkeypatch: pytest.MonkeyPatch, invalid: object
) -> None:
    monkeypatch.setattr(monitoring_clock.time, "monotonic", lambda: invalid)
    with pytest.raises(RuntimeError, match="invalid monotonic"):
        monitoring_clock.monotonic_now()


def test_windows_boot_id_reads_native_guid_layout(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    expected = uuid.uuid4()

    class _Query:
        argtypes = None
        restype = None

        def __call__(self, _info_class, output, output_size, _returned_length):
            assert (
                _info_class
                == monitoring_clock._WINDOWS_SYSTEM_BOOT_ENVIRONMENT_INFORMATION
            )
            assert output_size == 24
            payload = (
                expected.bytes_le
                + (1).to_bytes(4, "little")
                + (0).to_bytes(4, "little")
            )
            monitoring_clock.ctypes.memmove(output, payload, len(payload))
            return 0

    class _Ntdll:
        NtQuerySystemInformation = _Query()

    monkeypatch.setattr(monitoring_clock.sys, "platform", "win32")
    monkeypatch.setattr(
        monitoring_clock.ctypes, "WinDLL", lambda _name: _Ntdll(), raising=False
    )
    assert monitoring_clock._windows_boot_id() == str(expected)


def test_windows_boot_id_fails_closed_on_native_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class _Query:
        argtypes = None
        restype = None

        def __call__(self, *_args):
            return -1

    class _Ntdll:
        NtQuerySystemInformation = _Query()

    monkeypatch.setattr(monitoring_clock.sys, "platform", "win32")
    monkeypatch.setattr(
        monitoring_clock.ctypes, "WinDLL", lambda _name: _Ntdll(), raising=False
    )
    with pytest.raises(RuntimeError, match="Windows boot epoch"):
        monitoring_clock._windows_boot_id()
