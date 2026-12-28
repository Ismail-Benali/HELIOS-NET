"""Isolated WAL v4 AEAD prototype.

This module is deliberately not imported by TransactionalWAL. It provides a
thin adapter around the maintained AES-GCM-SIV implementation; it does not
allocate nonces, define the WAL wire format, derive keys, or migrate files.
"""

from __future__ import annotations

from cryptography.exceptions import InvalidTag, UnsupportedAlgorithm
from cryptography.hazmat.primitives.ciphers.aead import AESGCMSIV


class WalV4AEADUnavailable(RuntimeError):
    """Raised when the linked crypto backend does not provide AES-GCM-SIV."""


class WalV4AuthenticationError(ValueError):
    """Raised when ciphertext or its authenticated context fails validation."""


class WalV4AEAD:
    """Minimal AES-256-GCM-SIV adapter for isolated prototype testing."""

    KEY_SIZE = 32
    NONCE_SIZE = 12
    TAG_SIZE = 16

    def __init__(self, key: bytes) -> None:
        if not isinstance(key, bytes) or len(key) != self.KEY_SIZE:
            raise ValueError("WAL v4 AES-256-GCM-SIV requires a 32-byte key")
        try:
            self._cipher = AESGCMSIV(key)
        except UnsupportedAlgorithm as exc:
            raise WalV4AEADUnavailable(
                "AES-256-GCM-SIV is unavailable in the linked crypto backend"
            ) from exc

    @staticmethod
    def _validate_nonce(nonce: bytes) -> None:
        if not isinstance(nonce, bytes) or len(nonce) != WalV4AEAD.NONCE_SIZE:
            raise ValueError("WAL v4 AES-GCM-SIV requires a 12-byte nonce")

    def encrypt(self, nonce: bytes, plaintext: bytes, aad: bytes) -> bytes:
        """Return ciphertext || 16-byte tag; caller owns nonce uniqueness."""
        self._validate_nonce(nonce)
        if not isinstance(plaintext, bytes) or not isinstance(aad, bytes):
            raise TypeError("plaintext and AAD must be bytes")
        return self._cipher.encrypt(nonce, plaintext, aad)

    def decrypt(self, nonce: bytes, ciphertext: bytes, aad: bytes) -> bytes:
        """Authenticate before returning plaintext; never expose unauthenticated data."""
        self._validate_nonce(nonce)
        if not isinstance(ciphertext, bytes) or not isinstance(aad, bytes):
            raise TypeError("ciphertext and AAD must be bytes")
        # A GCM-SIV ciphertext always includes a 16-byte tag, even when
        # the plaintext is empty. Reject shorter inputs here so behavior is
        # stable across backend versions and no truncated value reaches EVP.
        if len(ciphertext) < self.TAG_SIZE:
            raise WalV4AuthenticationError("WAL v4 authentication failed")
        try:
            return self._cipher.decrypt(nonce, ciphertext, aad)
        except InvalidTag as exc:
            raise WalV4AuthenticationError("WAL v4 authentication failed") from exc
