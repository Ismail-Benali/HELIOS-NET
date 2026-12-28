"""Tests for the isolated WAL v4 AEAD benchmark methodology."""

from __future__ import annotations

import pytest

from tools.benchmark_wal_v4_aead import (
    PAYLOAD_SIZES,
    generate_benchmark_keys,
    measure_algorithm,
)


class RecordingCipher:
    """Small deterministic stand-in that records encryption nonces."""

    def __init__(self) -> None:
        self.nonces: list[bytes] = []
        self.decrypt_nonces: list[bytes] = []

    def encrypt(self, nonce: bytes, plaintext: bytes, aad: bytes) -> bytes:
        self.nonces.append(nonce)
        return plaintext + bytes(16)

    def decrypt(self, nonce: bytes, ciphertext: bytes, aad: bytes) -> bytes:
        self.decrypt_nonces.append(nonce)
        return ciphertext[:-16]


def test_nonce_sequence_is_unique_across_payload_sizes() -> None:
    cipher = RecordingCipher()

    measure_algorithm("test", cipher, iterations=10, warmup=2)

    expected_operations = sum(
        2 + (max(50, 10 // 3) if size >= 65536 else 10) for size in PAYLOAD_SIZES
    )
    assert len(cipher.nonces) == expected_operations
    assert len(set(cipher.nonces)) == expected_operations
    assert all(len(nonce) == 12 for nonce in cipher.nonces)
    assert len(cipher.decrypt_nonces) == expected_operations
    assert set(cipher.decrypt_nonces) == set(cipher.nonces)



def test_large_payloads_use_at_least_fifty_measured_samples() -> None:
    cipher = RecordingCipher()

    results = measure_algorithm("test", cipher, iterations=10, warmup=0)

    large_results = [row for row in results if row["payload_bytes"] >= 65536]
    assert len(large_results) == 2
    assert all(row["iterations"] == 50 for row in large_results)


def test_benchmark_uses_distinct_ephemeral_keys(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    generated = iter([b"\x01" * 32, b"\x02" * 32])
    calls: list[int] = []

    def fake_token_bytes(length: int) -> bytes:
        calls.append(length)
        return next(generated)

    monkeypatch.setattr(
        "tools.benchmark_wal_v4_aead.secrets.token_bytes", fake_token_bytes
    )

    siv_key, gcm_key = generate_benchmark_keys()

    assert len(siv_key) == len(gcm_key) == 32
    assert siv_key != gcm_key
    assert calls == [32, 32]


def test_benchmark_retries_if_ephemeral_keys_collide(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    first = b"\x03" * 32
    generated = iter([first, first, b"\x04" * 32])

    def fake_token_bytes(length: int) -> bytes:
        return next(generated)

    monkeypatch.setattr(
        "tools.benchmark_wal_v4_aead.secrets.token_bytes", fake_token_bytes
    )

    siv_key, gcm_key = generate_benchmark_keys()

    assert siv_key == first
    assert gcm_key == b"\x04" * 32
