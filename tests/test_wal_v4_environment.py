"""Tests for strict WAL v4 backend dependency-pin verification."""

from __future__ import annotations

from pathlib import Path

import pytest

from tools.verify_wal_v4_environment import pinned_version


def test_pinned_version_accepts_single_exact_pin_with_comment(tmp_path: Path) -> None:
    requirements = tmp_path / "requirements-dev.txt"
    requirements.write_text(
        "pytest==9.2.0\ncryptography==46.0.7  # prototype only\nruff==0.17.8\n",
        encoding="utf-8",
    )
    assert pinned_version(requirements) == "46.0.7"


def test_pinned_version_rejects_missing_or_unbounded_pin(tmp_path: Path) -> None:
    requirements = tmp_path / "requirements-dev.txt"
    requirements.write_text("cryptography>=46.0.7\n", encoding="utf-8")
    with pytest.raises(SystemExit, match="No exact cryptography pin"):
        pinned_version(requirements)


def test_pinned_version_rejects_duplicate_exact_pins(tmp_path: Path) -> None:
    requirements = tmp_path / "requirements-dev.txt"
    requirements.write_text(
        "cryptography==46.0.7\ncryptography==46.0.8\n", encoding="utf-8"
    )
    with pytest.raises(SystemExit, match="Expected exactly one cryptography pin"):
        pinned_version(requirements)
