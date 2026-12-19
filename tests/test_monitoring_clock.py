from __future__ import annotations

import uuid

import pytest

from engine import monitoring_clock


def test_linux_boot_id_is_normalized_and_stable(monkeypatch: pytest.MonkeyPatch) -> None:
    expected = uuid.uuid4()

    class _BootIdFile:
        def read_text(self, *, encoding: str) -> str:
            assert encoding == "ascii"
            return f"  {expected}  \n"

    monkeypatch.setattr(monitoring_clock.sys, "platform", "linux")
    monkeypatch.setattr(monitoring_clock, "_LINUX_BOOT_ID", _BootIdFile())
    assert monitoring_clock.system_boot_id() == str(expected)


@pytest.mark.parametrize("contents", ["", "not-a-uuid", "00000000-0000-0000-0000-000000000000"])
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
