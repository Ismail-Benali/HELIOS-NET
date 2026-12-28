"""RFC 8452 and fail-closed tests for the isolated WAL v4 AEAD prototype."""

from __future__ import annotations

import pytest

from core.crypto.wal_v4_aead import (
    WalV4AEAD,
    WalV4AuthenticationError,
)


class _BackendMustNotBeCalled:
    def encrypt(self, nonce: bytes, data: bytes, aad: bytes) -> bytes:
        raise AssertionError("invalid input reached the crypto backend")

    def decrypt(self, nonce: bytes, data: bytes, aad: bytes) -> bytes:
        raise AssertionError("invalid input reached the crypto backend")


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


@pytest.mark.parametrize("length", [0, 1, 11, 13, 16, 24, 32])
def test_nonce_length_is_enforced_before_backend_use(
    length: int, monkeypatch: pytest.MonkeyPatch
) -> None:
    # CVE-2026-95692 class: wrong-length IV/nonce inputs must never reach
    # the AES-GCM-SIV backend, where short lengths trigger out-of-bounds
    # reads and long lengths weaken nonce binding. The adapter rejects any
    # nonce that is not exactly 12 bytes on both the encrypt and decrypt
    # paths before the backend is invoked.
    aead = WalV4AEAD(bytes(range(32)))
    monkeypatch.setattr(aead, "_cipher", _BackendMustNotBeCalled())
    nonce = bytes(length)

    with pytest.raises(ValueError, match="12-byte nonce"):
        aead.encrypt(nonce, b"wal payload", b"aad")

    with pytest.raises(ValueError, match="12-byte nonce"):
        aead.decrypt(nonce, bytes(32), b"aad")


@pytest.mark.parametrize("length", list(range(0, 16)))
def test_decrypt_rejects_ciphertext_shorter_than_tag(
    length: int, monkeypatch: pytest.MonkeyPatch
) -> None:
    # A valid ciphertext is at least one payload byte plus the 16-byte tag;
    # anything shorter cannot carry an authentic tag and must fail closed
    # rather than being interpreted as an empty or truncated record.
    aead = WalV4AEAD(bytes(range(32)))
    monkeypatch.setattr(aead, "_cipher", _BackendMustNotBeCalled())
    nonce = bytes.fromhex("00112233445566778899aabb")

    with pytest.raises(WalV4AuthenticationError):
        aead.decrypt(nonce, bytes(length), b"")


@pytest.mark.parametrize(
    ("plaintext", "aad"),
    [
        (bytearray(b"payload"), b"aad"),
        (b"payload", bytearray(b"aad")),
        ("payload", b"aad"),
        (b"payload", "aad"),
    ],
)
def test_encrypt_rejects_non_bytes_inputs(plaintext: object, aad: object) -> None:
    aead = WalV4AEAD(bytes(range(32)))
    with pytest.raises(TypeError, match="plaintext and AAD must be bytes"):
        aead.encrypt(bytes(12), plaintext, aad)  # type: ignore[arg-type]


@pytest.mark.parametrize(
    ("ciphertext", "aad"),
    [
        (bytearray(16), b"aad"),
        (bytes(16), bytearray(b"aad")),
        ("ciphertext", b"aad"),
        (bytes(16), "aad"),
    ],
)
def test_decrypt_rejects_non_bytes_inputs(ciphertext: object, aad: object) -> None:
    aead = WalV4AEAD(bytes(range(32)))
    with pytest.raises(TypeError, match="ciphertext and AAD must be bytes"):
        aead.decrypt(bytes(12), ciphertext, aad)  # type: ignore[arg-type]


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
            "9aab2aeb3faa0a34aea8e2b18ca50da9ae6559e48fd10f6e5c9ca17e",
        ),
        (
            "01000000000000000000000000000000",
            "",
            "85a01b63025ba19b7fd3ddfc033b3e76c9eac6fa700942702e90862383c6c366",
        ),
        (
            "0100000000000000000000000000000002000000000000000000000000000000",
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
            "1de22967237a813291213f267e3b452f02d01ae33e4ec854",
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
            "000000000000000000000000000000004db923dc793ee6497c76dcc03a98e108",
            "f3f80f2cf0cb2dd9c5984fcda908456c"
            "c537703b5ba70324a6793a7bf218d3ea"
            "ffffffff000000000000000000000000",
        ),
        (
            "eb3640277c7ffd1303c7a542d02d3e4c0000000000000000",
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


@pytest.mark.parametrize(
    ("key_hex", "nonce_hex", "plaintext_hex", "aad_hex", "expected_hex"),
    [
        (
            "0100000000000000000000000000000000000000000000000000000000000000",
            "030000000000000000000000",
            "020000000000000000000000",
            "01",
            "163d6f9cc1b346cd453a2e4cc1a4a19ae800941ccdc57cc8413c277f",
        ),
        (
            "0100000000000000000000000000000000000000000000000000000000000000",
            "030000000000000000000000",
            "02000000000000000000000000000000",
            "01",
            "c91545823cc24f17dbb0e9e807d5ec17b292d28ff61189e8e49f3875ef91aff7",
        ),
        (
            "0100000000000000000000000000000000000000000000000000000000000000",
            "030000000000000000000000",
            "0200000000000000000000000000000003000000000000000000000000000000",
            "01",
            "07dad364bfc2b9da89116d7bef6daaaf"
            "6f255510aa654f920ac81b94e8bad365"
            "aea1bad12702e1965604374aab96dbbc",
        ),
        (
            "0100000000000000000000000000000000000000000000000000000000000000",
            "030000000000000000000000",
            "02000000000000000000000000000000"
            "03000000000000000000000000000000"
            "04000000000000000000000000000000",
            "01",
            "c67a1f0f567a5198aa1fcc8e3f213143"
            "36f7f51ca8b1af61feac35a86416fa47"
            "fbca3b5f749cdf564527f2314f42fe25"
            "03332742b228c647173616cfd44c54eb",
        ),
        (
            "0100000000000000000000000000000000000000000000000000000000000000",
            "030000000000000000000000",
            "02000000000000000000000000000000"
            "03000000000000000000000000000000"
            "04000000000000000000000000000000"
            "05000000000000000000000000000000",
            "01",
            "67fd45e126bfb9a79930c43aad2d3696"
            "7d3f0e4d217c1e551f59727870beefc9"
            "8cb933a8fce9de887b1e40799988db1f"
            "c3f91880ed405b2dd298318858467c89"
            "5bde0285037c5de81e5b570a049b62a0",
        ),
        (
            "0100000000000000000000000000000000000000000000000000000000000000",
            "030000000000000000000000",
            "02000000",
            "010000000000000000000000",
            "22b3f4cd1835e517741dfddccfa07fa4661b74cf",
        ),
        (
            "0100000000000000000000000000000000000000000000000000000000000000",
            "030000000000000000000000",
            "0300000000000000000000000000000004000000",
            "010000000000000000000000000000000200",
            "43dd0163cdb48f9fe3212bf61b201976067f342bb879ad976d8242acc188ab59cabfe307",
        ),
        (
            "0100000000000000000000000000000000000000000000000000000000000000",
            "030000000000000000000000",
            "030000000000000000000000000000000400",
            "0100000000000000000000000000000002000000",
            "462401724b5ce6588d5a54aae5375513a075cfcdf5042112aa29685c912fc2056543",
        ),
        (
            "e66021d5eb8e4f4066d4adb9c33560e4f46e44bb3da0015c94f7088736864200",
            "e0eaf5284d884a0e77d31646",
            "",
            "",
            "169fbb2fbf389a995f6390af22228a62",
        ),
        (
            "bae8e37fc83441b16034566b7a806c46bb91c3c5aedb64a6c590bc84d1a5e269",
            "e4b47801afc0577e34699b9e",
            "671fdd",
            "4fbdc66f14",
            "0eaccb93da9bb81333aee0c785b240d319719d",
        ),
        (
            "6545fc880c94a95198874296d5cc1fd161320b6920ce07787f86743b275d1ab3",
            "2f6d1f0434d8848c1177441f",
            "195495860f04",
            "6787f3ea22c127aaf195",
            "a254dad4f3f96b62b84dc40c84636a5ec12020ec8c2c",
        ),
        (
            "d1894728b3fed1473c528b8426a582995929a1499e9ad8780c8d63d0ab4149c0",
            "9f572c614b4745914474e7c7",
            "c9882e5386fd9f92ec",
            "489c8fde2be2cf97e74e932d4ed87d",
            "0df9e308678244c44bc0fd3dc6628dfe55ebb0b9fb2295c8c2",
        ),
        (
            "a44102952ef94b02b805249bac80e6f61455bfac8308a2d40d8c845117808235",
            "5c9e940fea2f582950a70d5a",
            "1db2316fd568378da107b52b",
            "0da55210cc1c1b0abde3b2f204d1e9f8b06bc47f",
            "8dbeb9f7255bf5769dd56692404099c2587f64979f21826706d497d5",
        ),
        (
            "9745b3d1ae06556fb6aa7890bebc18fe6b3db4da3d57aa94842b9803a96e07fb",
            "6de71860f762ebfbd08284e4",
            "21702de0de18baa9c9596291b08466",
            "f37de21c7ff901cfe8a69615a93fdf7a98cad481796245709f",
            "793576dfa5c0f88729a7ed3c2f1bffb3080d28f6ebb5d3648ce97bd5ba67fd",
        ),
        (
            "b18853f68d833640e42a3c02c25b64869e146d7b233987bddfc240871d7576f7",
            "028ec6eb5ea7e298342a94d4",
            "b202b370ef9768ec6561c4fe6b7e7296fa85",
            "9c2159058b1f0fe91433a5bdc20e214eab7fecef4454a10ef0657df21ac7",
            "857e16a64915a787637687db4a9519635cdd454fc2a154fea91f8363a39fec7d0a49",
        ),
        (
            "3c535de192eaed3822a2fbbe2ca9dfc88255e14a661b8aa82cc54236093bbc23",
            "688089e55540db1872504e1c",
            "ced532ce4159b035277d4dfbb7db62968b13cd4eec",
            "734320ccc9d9bbbb19cb81b2af4ecbc3e72834321f7aa0f70b7282b4f33df23f167541",
            "626660c26ea6612fb17ad91e8e767639"
            "edd6c9faee9d6c7029675b89eaf4ba1d"
            "ed1a286594",
        ),
    ],
)
def test_rfc8452_aes256_gcm_siv_remaining_c2_vectors_full(
    key_hex: str,
    nonce_hex: str,
    plaintext_hex: str,
    aad_hex: str,
    expected_hex: str,
) -> None:
    # RFC 8452, Appendix C.2 — remaining AES-256 vectors with per-row
    # key/nonce material: five AAD=01 sizes, the three non-aligned-AAD
    # vectors, and the eight randomized-key vectors. Together with the
    # suite above this covers 24/24 C.2 AES-256 vectors and 2/2 C.3
    # counter-wrap vectors.
    key = bytes.fromhex(key_hex)
    nonce = bytes.fromhex(nonce_hex)
    plaintext = bytes.fromhex(plaintext_hex)
    aad = bytes.fromhex(aad_hex)
    expected = bytes.fromhex(expected_hex)

    aead = WalV4AEAD(key)
    assert aead.encrypt(nonce, plaintext, aad) == expected
    assert aead.decrypt(nonce, expected, aad) == plaintext


def test_zero_tag_empty_ciphertext_forgery_is_rejected() -> None:
    # Regression canary for the empty-ciphertext / all-zero-tag
    # forgery class (CVE-2026-45446): an all-zeros 16-byte input with
    # arbitrary attacker-chosen AAD must never authenticate as an
    # empty record, under any key and nonce. Backends vulnerable to
    # the advisory accept this input and return b"" without raising.
    aead = WalV4AEAD(bytes(range(32)))
    nonce = bytes.fromhex("00112233445566778899aabb")

    for aad in (b"", b"attacker-chosen-aad"):
        with pytest.raises(WalV4AuthenticationError):
            aead.decrypt(nonce, bytes(16), aad)

    # A non-zero tag and a 17-byte all-zero input must also be rejected.
    with pytest.raises(WalV4AuthenticationError):
        aead.decrypt(nonce, bytes([1]) + bytes(15), b"")
    with pytest.raises(WalV4AuthenticationError):
        aead.decrypt(nonce, bytes(17), b"")
