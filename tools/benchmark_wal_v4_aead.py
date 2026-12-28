#!/usr/bin/env python3
"""Reproducible, non-production WAL AEAD comparison benchmark.

Uses a fresh nonce for every operation. Results are descriptive measurements,
not a security proof or a production algorithm-selection decision.
"""

from __future__ import annotations

import argparse
import json
import platform
import secrets
import statistics
import sys
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

PAYLOAD_SIZES = (0, 64, 1024, 4096, 65536, 1048576)
AAD_PREFIX = b"HELIOS-NET-WAL-v4-benchmark;payload-size="


def percentile(values: list[float], quantile: float) -> float:
    ordered = sorted(values)
    index = min(len(ordered) - 1, max(0, round((len(ordered) - 1) * quantile)))
    return ordered[index]


def generate_benchmark_keys() -> tuple[bytes, bytes]:
    """Generate independent ephemeral keys; never reuse fixed keys across runs."""
    siv_key = secrets.token_bytes(32)
    gcm_key = secrets.token_bytes(32)
    while gcm_key == siv_key:
        gcm_key = secrets.token_bytes(32)
    return siv_key, gcm_key


def verify_rfc8452_vectors() -> None:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCMSIV

    # RFC 8452, Appendix C.2, AES-256-GCM-SIV Test Vectors 1 and 2.
    key = bytes.fromhex(
        "0100000000000000000000000000000000000000000000000000000000000000"
    )
    nonce = bytes.fromhex("030000000000000000000000")
    cipher = AESGCMSIV(key)
    empty_vector = bytes.fromhex("07f5f4169bbf55a8400cd47ea6fd400f")
    eight_byte_vector = bytes.fromhex(
        "c2ef328e5c71c83b843122130f7364b761e0b97427e3df28"
    )
    if cipher.encrypt(nonce, b"", b"") != empty_vector:
        raise RuntimeError("RFC 8452 AES-256-GCM-SIV empty vector mismatch")
    if (
        cipher.encrypt(nonce, bytes.fromhex("0100000000000000"), b"")
        != eight_byte_vector
    ):
        raise RuntimeError("RFC 8452 AES-256-GCM-SIV eight-byte vector mismatch")


def measure_algorithm(
    name: str,
    cipher: Any,
    iterations: int,
    warmup: int,
) -> list[dict[str, Any]]:
    results: list[dict[str, Any]] = []
    # One monotonically increasing nonce counter spans every payload size.
    # Resetting the counter inside the size loop would reuse nonces under the
    # same key during a single benchmark run.
    nonce_counter = 0
    for size in PAYLOAD_SIZES:
        # Large-payload timings are especially sensitive to scheduler noise;
        # collect at least 50 samples at the default 150-iteration setting.
        count = max(50, iterations // 3) if size >= 65536 else iterations
        payload = bytes(index % 251 for index in range(size))
        aad = AAD_PREFIX + str(size).encode("ascii")

        for _ in range(warmup):
            nonce = nonce_counter.to_bytes(12, "big")
            nonce_counter += 1
            ciphertext = cipher.encrypt(nonce, payload, aad)
            if cipher.decrypt(nonce, ciphertext, aad) != payload:
                raise RuntimeError(f"{name} failed its decryption warmup")

        encrypt_samples: list[float] = []
        ciphertexts: list[tuple[bytes, bytes]] = []
        start_all = time.perf_counter_ns()
        for _ in range(count):
            nonce = nonce_counter.to_bytes(12, "big")
            nonce_counter += 1
            start = time.perf_counter_ns()
            ciphertext = cipher.encrypt(nonce, payload, aad)
            encrypt_samples.append((time.perf_counter_ns() - start) / 1_000_000)
            ciphertexts.append((nonce, ciphertext))
        encrypt_elapsed = (time.perf_counter_ns() - start_all) / 1_000_000_000

        decrypt_samples: list[float] = []
        start_all = time.perf_counter_ns()
        for nonce, ciphertext in ciphertexts:
            start = time.perf_counter_ns()
            plaintext = cipher.decrypt(nonce, ciphertext, aad)
            decrypt_samples.append((time.perf_counter_ns() - start) / 1_000_000)
            if plaintext != payload:
                raise RuntimeError(f"{name} produced a non-matching plaintext")
        decrypt_elapsed = (time.perf_counter_ns() - start_all) / 1_000_000_000

        total_mib = (size * count) / (1024 * 1024)
        results.append(
            {
                "algorithm": name,
                "payload_bytes": size,
                "iterations": count,
                "encrypt_median_ms": statistics.median(encrypt_samples),
                "encrypt_p95_ms": percentile(encrypt_samples, 0.95),
                "encrypt_mib_per_second": (
                    total_mib / encrypt_elapsed if encrypt_elapsed else None
                ),
                "decrypt_median_ms": statistics.median(decrypt_samples),
                "decrypt_p95_ms": percentile(decrypt_samples, 0.95),
                "decrypt_mib_per_second": (
                    total_mib / decrypt_elapsed if decrypt_elapsed else None
                ),
            }
        )
    return results


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--iterations", type=int, default=150)
    parser.add_argument("--warmup", type=int, default=10)
    parser.add_argument(
        "--output", type=Path, default=Path("wal-v4-aead-benchmark.json")
    )
    args = parser.parse_args()
    if args.iterations < 10 or args.warmup < 0:
        parser.error("--iterations must be >= 10 and --warmup must be >= 0")

    # Keep the benchmark module importable in the base installation.
    # The cryptography package is an opt-in benchmark dependency, not a
    # runtime dependency of HELIOS-NET.
    try:
        from cryptography import __version__ as cryptography_version
        from cryptography.exceptions import UnsupportedAlgorithm
        from cryptography.hazmat.backends.openssl.backend import backend
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM, AESGCMSIV
    except ImportError as exc:
        raise SystemExit(
            "The WAL v4 benchmark requires the optional 'cryptography' package."
        ) from exc

    siv_key, gcm_key = generate_benchmark_keys()
    try:
        siv = AESGCMSIV(siv_key)
    except UnsupportedAlgorithm as exc:
        raise SystemExit(
            "AES-256-GCM-SIV is unavailable in the linked cryptography backend; "
            "the benchmark fails closed and will not substitute another primitive."
        ) from exc

    verify_rfc8452_vectors()
    gcm = AESGCM(gcm_key)
    report = {
        "generated_at_utc": datetime.now(UTC).isoformat(),
        "platform": platform.platform(),
        "machine": platform.machine(),
        "processor": platform.processor(),
        "python": sys.version,
        "cryptography": cryptography_version,
        "cryptography_openssl_backend": backend.openssl_version_text(),
        "methodology": {
            "payload_sizes_bytes": list(PAYLOAD_SIZES),
            "iterations": args.iterations,
            "warmup": args.warmup,
            "nonce_policy": "unique 96-bit counter nonce per key and operation",
            "key_policy": (
                "fresh independent 256-bit CSPRNG key per algorithm per process; "
                "key material is never logged or persisted"
            ),
            "notes": [
                "AES-256-GCM is a comparison baseline only, not a fallback.",
                "Measurements are local runner observations, not portable guarantees.",
                "No WAL framing, key derivation, nonce allocation, or production I/O is measured.",
            ],
        },
        "results": measure_algorithm(
            "AES-256-GCM-SIV", siv, args.iterations, args.warmup
        )
        + measure_algorithm("AES-256-GCM", gcm, args.iterations, args.warmup),
    }
    args.output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
