"""Tests for the isolated WAL v4 AEAD benchmark methodology."""

from __future__ import annotations

from tools.benchmark_wal_v4_aead import PAYLOAD_SIZES, measure_algorithm


class RecordingCipher:
    """Small deterministic stand-in that records encryption nonces."""

    def __init__(self) -> None:
        self.nonces: list[bytes] = []

    def encrypt(self, nonce: bytes, plaintext: bytes, aad: bytes) -> bytes:
        self.nonces.append(nonce)
        return plaintext + bytes(16)

    def decrypt(self, nonce: bytes, ciphertext: bytes, aad: bytes) -> bytes:
        return ciphertext[:-16]


def test_nonce_sequence_is_unique_across_payload_sizes() -> None:
    cipher = RecordingCipher()

    measure_algorithm("test", cipher, iterations=10, warmup=2)

    expected_operations = sum(
        2 + (max(5, 10 // 10) if size >= 65536 else 10)
        for size in PAYLOAD_SIZES
    )
    assert len(cipher.nonces) == expected_operations
    assert len(set(cipher.nonces)) == expected_operations
