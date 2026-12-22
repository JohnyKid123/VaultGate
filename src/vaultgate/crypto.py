"""AES-256-GCM envelope encryption primitives.

Plaintext secrets are encrypted with a unique 256-bit data encryption key (DEK).
The DEK is then wrapped by a versioned key encryption key (KEK). Only ciphertext,
nonces, and wrapped DEKs are persisted.
"""

from __future__ import annotations

import os
from dataclasses import dataclass

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

KEY_SIZE = 32
NONCE_SIZE = 12


class CryptoError(Exception):
    """Raised when encryption, decryption, or integrity checks fail."""


@dataclass(frozen=True, slots=True)
class EncryptedBlob:
    """AES-256-GCM ciphertext plus the nonce used to produce it."""

    nonce: bytes
    ciphertext: bytes


@dataclass(frozen=True, slots=True)
class Envelope:
    """A secret encrypted under a unique DEK, with that DEK wrapped by a KEK."""

    ciphertext: bytes
    nonce: bytes
    wrapped_dek: bytes
    wrap_nonce: bytes
    kek_version: int


def generate_key() -> bytes:
    """Return a cryptographically random 256-bit key."""
    return os.urandom(KEY_SIZE)


def generate_nonce() -> bytes:
    """Return a cryptographically random 96-bit GCM nonce."""
    return os.urandom(NONCE_SIZE)


def _require_key(key: bytes) -> None:
    if len(key) != KEY_SIZE:
        raise CryptoError(f"key must be {KEY_SIZE} bytes")


def encrypt(key: bytes, plaintext: bytes, aad: bytes | None = None) -> EncryptedBlob:
    """Encrypt ``plaintext`` with AES-256-GCM."""
    _require_key(key)
    nonce = generate_nonce()
    ciphertext = AESGCM(key).encrypt(nonce, plaintext, aad)
    return EncryptedBlob(nonce=nonce, ciphertext=ciphertext)


def decrypt(
    key: bytes,
    nonce: bytes,
    ciphertext: bytes,
    aad: bytes | None = None,
) -> bytes:
    """Decrypt AES-256-GCM ciphertext, raising ``CryptoError`` on tampering."""
    _require_key(key)
    if len(nonce) != NONCE_SIZE:
        raise CryptoError("nonce must be 12 bytes")
    try:
        return AESGCM(key).decrypt(nonce, ciphertext, aad)
    except InvalidTag as exc:
        raise CryptoError("ciphertext authentication failed") from exc


def wrap_dek(kek: bytes, dek: bytes, kek_version: int, aad: bytes | None = None) -> EncryptedBlob:
    """Wrap a DEK with the given KEK."""
    wrap_aad = aad if aad is not None else f"vaultgate:dek:v{kek_version}".encode()
    return encrypt(kek, dek, wrap_aad)


def unwrap_dek(
    kek: bytes,
    wrap_nonce: bytes,
    wrapped_dek: bytes,
    kek_version: int,
    aad: bytes | None = None,
) -> bytes:
    """Unwrap a DEK, raising ``CryptoError`` if the wrap is invalid."""
    wrap_aad = aad if aad is not None else f"vaultgate:dek:v{kek_version}".encode()
    dek = decrypt(kek, wrap_nonce, wrapped_dek, wrap_aad)
    if len(dek) != KEY_SIZE:
        raise CryptoError("unwrapped DEK has invalid length")
    return dek


def secret_aad(path: str, version: int) -> bytes:
    """Associated data binding ciphertext to a secret path and version."""
    return f"vaultgate:secret:{path}:v{version}".encode()


def dek_aad(path: str, version: int, kek_version: int) -> bytes:
    """Associated data binding a wrapped DEK to path, version, and KEK."""
    return f"vaultgate:dek:{path}:v{version}:kek{kek_version}".encode()


def kek_aad(kek_version: int) -> bytes:
    """Associated data binding a wrapped KEK to its version."""
    return f"vaultgate:kek:v{kek_version}".encode()


def seal_secret(
    kek: bytes, kek_version: int, path: str, version: int, plaintext: bytes
) -> Envelope:
    """Envelope-encrypt a secret version with a fresh DEK."""
    dek = generate_key()
    blob = encrypt(dek, plaintext, secret_aad(path, version))
    wrapped = wrap_dek(kek, dek, kek_version, dek_aad(path, version, kek_version))
    return Envelope(
        ciphertext=blob.ciphertext,
        nonce=blob.nonce,
        wrapped_dek=wrapped.ciphertext,
        wrap_nonce=wrapped.nonce,
        kek_version=kek_version,
    )


def open_secret(kek: bytes, path: str, version: int, envelope: Envelope) -> bytes:
    """Decrypt an envelope-encrypted secret version."""
    dek = unwrap_dek(
        kek,
        envelope.wrap_nonce,
        envelope.wrapped_dek,
        envelope.kek_version,
        dek_aad(path, version, envelope.kek_version),
    )
    return decrypt(dek, envelope.nonce, envelope.ciphertext, secret_aad(path, version))


def rewrap_dek(
    old_kek: bytes,
    new_kek: bytes,
    path: str,
    version: int,
    envelope: Envelope,
    new_kek_version: int,
) -> Envelope:
    """Re-wrap a DEK under a new KEK without touching the secret ciphertext."""
    dek = unwrap_dek(
        old_kek,
        envelope.wrap_nonce,
        envelope.wrapped_dek,
        envelope.kek_version,
        dek_aad(path, version, envelope.kek_version),
    )
    wrapped = wrap_dek(
        new_kek,
        dek,
        new_kek_version,
        dek_aad(path, version, new_kek_version),
    )
    return Envelope(
        ciphertext=envelope.ciphertext,
        nonce=envelope.nonce,
        wrapped_dek=wrapped.ciphertext,
        wrap_nonce=wrapped.nonce,
        kek_version=new_kek_version,
    )
