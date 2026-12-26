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
    plaintext = bytes(index % 251 for index in range(size))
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

@pytest.mark.parametrize(
    ("plaintext_hex", "aad_hex", "expected_hex"),
    [
        (
            "010000000000000000000000",
            "",
            "9aab2aeb3faa0a34aea8e2b18ca50da9"
            "ae6559e48fd10f6e5c9ca17e",
        ),
        (
            "01000000000000000000000000000000",
            "",
            "85a01b63025ba19b7fd3ddfc033b3e76"
            "c9eac6fa700942702e90862383c6c366",
        ),
        (
            "01000000000000000000000000000000"
            "02000000000000000000000000000000",
            "",
            "4a6a9db4c8c6549201b9edb53006cba8"
            "21ec9cf850948a7c86c68ac7539d027f"
            "e819e63abcd020b006a976397632eb5d",
        ),
        (
            "01000000000000000000000000000000"
            "02000000000000000000000000000000"
            "03000000000000000000000000000000",
            "",
            "c00d121893a9fa603f48ccc1ca3c57ce"
            "7499245ea0046db16c53c7c66fe717e3"
            "9cf6c748837b61f6ee3adcee17534ed5"
            "790bc96880a99ba804bd12c0e6a22cc4",
        ),
        (
            "01000000000000000000000000000000"
            "02000000000000000000000000000000"
            "03000000000000000000000000000000"
            "04000000000000000000000000000000",
            "",
            "c2d5160a1f8683834910acdafc41fbb1"
            "632d4a353e8b905ec9a5499ac34f96c7"
            "e1049eb080883891a4db8caaa1f99dd0"
            "04d80487540735234e3744512c6f90ce"
            "112864c269fc0d9d88c61fa47e39aa08",
        ),
        (
            "0200000000000000",
            "01",
            "1de22967237a813291213f267e3b452f"
            "02d01ae33e4ec854",
        ),
    ],
)
def test_rfc8452_aes256_gcm_siv_remaining_c2_vectors(
    plaintext_hex: str, aad_hex: str, expected_hex: str
) -> None:
    # RFC 8452, Appendix C.2, remaining selected AES-256 vectors.
    key = bytes.fromhex(
        "0100000000000000000000000000000000000000000000000000000000000000"
    )
    nonce = bytes.fromhex("030000000000000000000000")
    plaintext = bytes.fromhex(plaintext_hex)
    aad = bytes.fromhex(aad_hex)
    expected = bytes.fromhex(expected_hex)
    aead = WalV4AEAD(key)

    assert aead.encrypt(nonce, plaintext, aad) == expected
    assert aead.decrypt(nonce, expected, aad) == plaintext


@pytest.mark.parametrize(
    ("plaintext_hex", "expected_hex"),
    [
        (
            "00000000000000000000000000000000"
            "4db923dc793ee6497c76dcc03a98e108",
            "f3f80f2cf0cb2dd9c5984fcda908456c"
            "c537703b5ba70324a6793a7bf218d3ea"
            "ffffffff000000000000000000000000",
        ),
        (
            "eb3640277c7ffd1303c7a542d02d3e4c"
            "0000000000000000",
            "18ce4f0b8cb4d0cac65fea8f79257b20"
            "888e53e72299e56dffffffff00000000"
            "0000000000000000",
        ),
    ],
)
def test_rfc8452_aes256_gcm_siv_counter_wrap_vectors(
    plaintext_hex: str, expected_hex: str
) -> None:
    # RFC 8452, Appendix C.3. These vectors exercise 32-bit CTR wraparound.
    nonce = bytes(12)
    plaintext = bytes.fromhex(plaintext_hex)
    expected = bytes.fromhex(expected_hex)
    aead = WalV4AEAD(bytes(32))

    assert aead.encrypt(nonce, plaintext, b"") == expected
    assert aead.decrypt(nonce, expected, b"") == plaintext
