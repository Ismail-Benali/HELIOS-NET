"""RFC 8452 and fail-closed tests for the isolated WAL v4 AEAD prototype."""

from __future__ import annotations

import pytest

from core.crypto.wal_v4_aead import (
    WalV4AEAD,
    WalV4AuthenticationError,
)


def test_rfc8452_aes256_gcm_siv_empty_plaintext_vector() -> None:
    # RFC 8452, Appendix C.2, Test Vector 1.
    key = bytes.fromhex(
        "0100000000000000000000000000000000000000000000000000000000000000"
    )
    nonce = bytes.fromhex("030000000000000000000000")
    expected = bytes.fromhex("07f5f4169bbf55a8400cd47ea6fd400f")

    aead = WalV4AEAD(key)
    assert aead.encrypt(nonce, b"", b"") == expected
    assert aead.decrypt(nonce, expected, b"") == b""


def test_rfc8452_aes256_gcm_siv_eight_byte_vector() -> None:
    # RFC 8452, Appendix C.2, Test Vector 2.
    key = bytes.fromhex(
        "0100000000000000000000000000000000000000000000000000000000000000"
    )
    nonce = bytes.fromhex("030000000000000000000000")
    plaintext = bytes.fromhex("0100000000000000")
    expected = bytes.fromhex("c2ef328e5c71c83b843122130f7364b761e0b97427e3df28")

    assert WalV4AEAD(key).encrypt(nonce, plaintext, b"") == expected


def test_round_trip_with_authenticated_metadata() -> None:
    aead = WalV4AEAD(bytes(range(32)))
    nonce = bytes.fromhex("00112233445566778899aabb")
    plaintext = b"wal record payload"
    aad = b"format=v4;lsn=7;kind=record"

    ciphertext = aead.encrypt(nonce, plaintext, aad)
    assert len(ciphertext) == len(plaintext) + WalV4AEAD.TAG_SIZE
    assert aead.decrypt(nonce, ciphertext, aad) == plaintext


@pytest.mark.parametrize(
    ("changed_nonce", "changed_aad", "changed_ciphertext"),
    [
        (bytes.fromhex("10112233445566778899aabb"), b"metadata", False),
        (bytes.fromhex("00112233445566778899aabb"), b"metadata-tampered", False),
        (bytes.fromhex("00112233445566778899aabb"), b"metadata", True),
    ],
)
def test_authentication_rejects_nonce_aad_and_ciphertext_tampering(
    changed_nonce: bytes, changed_aad: bytes, changed_ciphertext: bool
) -> None:
    aead = WalV4AEAD(bytes(range(32)))
    nonce = bytes.fromhex("00112233445566778899aabb")
    plaintext = b"authenticated wal payload"
    aad = b"metadata"
    ciphertext = bytearray(aead.encrypt(nonce, plaintext, aad))
    if changed_ciphertext:
        ciphertext[0] ^= 1

    with pytest.raises(WalV4AuthenticationError):
        aead.decrypt(changed_nonce, bytes(ciphertext), changed_aad)


def test_wrong_key_fails_authentication() -> None:
    nonce = bytes.fromhex("00112233445566778899aabb")
    ciphertext = WalV4AEAD(bytes(range(32))).encrypt(
        nonce, b"secret", b"record metadata"
    )
    with pytest.raises(WalV4AuthenticationError):
        WalV4AEAD(bytes(reversed(range(32)))).decrypt(
            nonce, ciphertext, b"record metadata"
        )


def test_rejects_invalid_key_and_nonce_lengths() -> None:
    with pytest.raises(ValueError, match="32-byte key"):
        WalV4AEAD(b"short")
    aead = WalV4AEAD(bytes(range(32)))
    with pytest.raises(ValueError, match="12-byte nonce"):
        aead.encrypt(b"short", b"data", b"aad")


def test_large_record_round_trip() -> None:
    aead = WalV4AEAD(bytes(range(32)))
    nonce = bytes.fromhex("00112233445566778899aabb")
    plaintext = bytes(range(256)) * 4096
    aad = b"format=v4;record=large"
    ciphertext = aead.encrypt(nonce, plaintext, aad)
    assert aead.decrypt(nonce, ciphertext, aad) == plaintext


@pytest.mark.parametrize("size", [0, 1, 15, 16, 17, 4095, 4096, 4097, 65536])
def test_boundary_payload_round_trip(size: int) -> None:
    aead = WalV4AEAD(bytes(range(32)))
    nonce = bytes.fromhex("102132435465768798a9bacb")
    plaintext = bytes((index % 251 for index in range(size)))
    ciphertext = aead.encrypt(nonce, plaintext, b"boundary-test")
    assert aead.decrypt(nonce, ciphertext, b"boundary-test") == plaintext


def test_authentication_rejects_modified_tag() -> None:
    aead = WalV4AEAD(bytes(range(32)))
    nonce = bytes.fromhex("00112233445566778899aabb")
    ciphertext = bytearray(aead.encrypt(nonce, b"wal payload", b"metadata"))
    ciphertext[-1] ^= 1

    with pytest.raises(WalV4AuthenticationError):
        aead.decrypt(nonce, bytes(ciphertext), b"metadata")


def test_gcm_siv_repeated_nonce_misuse_resistance_characterization() -> None:
    # This characterizes RFC 8452 behavior; it does not authorize nonce reuse.
    # Repeating a nonce with identical inputs is deterministic. Different
    # plaintexts remain independently authenticated, but equality leakage
    # and degraded security bounds make operational reuse prohibited.
    aead = WalV4AEAD(bytes(range(32)))
    nonce = bytes.fromhex("00112233445566778899aabb")
    first = aead.encrypt(nonce, b"first WAL record", b"record")
    replay = aead.encrypt(nonce, b"first WAL record", b"record")
    second = aead.encrypt(nonce, b"second WAL record", b"record")

    assert replay == first
    assert second != first
    assert aead.decrypt(nonce, first, b"record") == b"first WAL record"
    assert aead.decrypt(nonce, second, b"record") == b"second WAL record"
