#!/usr/bin/env python3
"""Report and enforce the WAL v4 prototype backend environment.

Prints the Python, cryptography, and linked OpenSSL versions actually in
use, and fails closed if the installed cryptography version does not match
the pin recorded in requirements-dev.txt or if AES-GCM-SIV is unavailable.

The compatibility and benchmark workflow runs this before benchmarking so
that every green run carries explicit, recorded backend evidence instead of
an assumed package version.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

PIN_LINE = re.compile(
    r"^\s*cryptography\s*==\s*(\d+\.\d+(?:\.\d+)?)\s*(?:#.*)?$",
    re.IGNORECASE,
)
CRYPTOGRAPHY_DECLARATION = re.compile(
    r"^\s*cryptography(?:\s|[<=>!~])", re.IGNORECASE
)


def pinned_version(requirements: Path) -> str:
    matches: list[str] = []
    for line in requirements.read_text(encoding="utf-8").splitlines():
        if not CRYPTOGRAPHY_DECLARATION.match(line):
            continue
        match = PIN_LINE.fullmatch(line)
        if match is None:
            raise SystemExit(
                "The cryptography requirement must be one exact, unconditional pin "
                f"in {requirements}: {line.strip()}"
            )
        matches.append(match.group(1))

    if not matches:
        raise SystemExit(f"No exact cryptography pin found in {requirements}")
    if len(matches) != 1:
        raise SystemExit(
            f"Expected exactly one cryptography pin in {requirements}; "
            f"found {len(matches)}."
        )
    return matches[0]


def main() -> int:
    pin = pinned_version(Path("requirements-dev.txt"))
    try:
        import cryptography
        from cryptography.hazmat.backends.openssl.backend import backend
    except ImportError as exc:
        raise SystemExit("cryptography package is not installed") from exc

    installed = cryptography.__version__
    openssl_backend = backend.openssl_version_text()
    print(f"Python:       {sys.version.split()[0]}")
    print(f"Platform:     {sys.platform}")
    print(f"cryptography: {installed} (requirements-dev.txt pin: {pin})")
    print(f"OpenSSL:      {openssl_backend}")

    if installed != pin:
        raise SystemExit(
            f"cryptography {installed} does not match the requirements-dev.txt "
            f"pin {pin}; compatibility and benchmark evidence is not valid."
        )

    from cryptography.exceptions import UnsupportedAlgorithm
    from cryptography.hazmat.primitives.ciphers.aead import AESGCMSIV

    try:
        AESGCMSIV(bytes(32))
    except UnsupportedAlgorithm as exc:
        raise SystemExit(
            "AES-GCM-SIV is unavailable in the linked backend; failing "
            "closed rather than substituting another primitive."
        ) from exc

    print("AESGCMSIV:    available")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
