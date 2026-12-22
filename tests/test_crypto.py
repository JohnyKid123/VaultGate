"""AES-256-GCM and envelope-encryption unit tests."""

from __future__ import annotations

import os

import pytest

from vaultgate.crypto import (
    CryptoError,
    Envelope,
    decrypt,
    encrypt,
    generate_key,
    open_secret,
    rewrap_dek,
    seal_secret,
    unwrap_dek,
    wrap_dek,
)


def test_aes_gcm_roundtrip() -> None:
    key = generate_key()
    blob = encrypt(key, b"super-secret-value", b"aad")
    assert decrypt(key, blob.nonce, blob.ciphertext, b"aad") == b"super-secret-value"


def test_aes_gcm_rejects_tampered_ciphertext() -> None:
    key = generate_key()
    blob = encrypt(key, b"payload")
    tampered = blob.ciphertext[:-1] + bytes([blob.ciphertext[-1] ^ 0x01])
    with pytest.raises(CryptoError, match="authentication failed"):
        decrypt(key, blob.nonce, tampered)


def test_aes_gcm_rejects_tampered_nonce() -> None:
    key = generate_key()
    blob = encrypt(key, b"payload")
    bad_nonce = bytes([blob.nonce[0] ^ 0xFF]) + blob.nonce[1:]
    with pytest.raises(CryptoError, match="authentication failed"):
        decrypt(key, bad_nonce, blob.ciphertext)


def test_aes_gcm_rejects_wrong_key() -> None:
    blob = encrypt(generate_key(), b"payload")
    with pytest.raises(CryptoError, match="authentication failed"):
        decrypt(generate_key(), blob.nonce, blob.ciphertext)


def test_aes_gcm_rejects_wrong_aad() -> None:
    key = generate_key()
    blob = encrypt(key, b"payload", b"path-a")
    with pytest.raises(CryptoError, match="authentication failed"):
        decrypt(key, blob.nonce, blob.ciphertext, b"path-b")


def test_aes_gcm_rejects_short_key() -> None:
    with pytest.raises(CryptoError, match="32 bytes"):
        encrypt(os.urandom(16), b"payload")


def test_dek_wrap_unwrap_roundtrip() -> None:
    kek = generate_key()
    dek = generate_key()
    wrapped = wrap_dek(kek, dek, 1)
    assert unwrap_dek(kek, wrapped.nonce, wrapped.ciphertext, 1) == dek


def test_dek_unwrap_fails_with_wrong_kek() -> None:
    wrapped = wrap_dek(generate_key(), generate_key(), 1)
    with pytest.raises(CryptoError):
        unwrap_dek(generate_key(), wrapped.nonce, wrapped.ciphertext, 1)


def test_envelope_seal_open_roundtrip() -> None:
    kek = generate_key()
    envelope = seal_secret(kek, 1, "prod/payments/stripe_key", 1, b"sk_live_example")
    assert envelope.ciphertext != b"sk_live_example"
    assert open_secret(kek, "prod/payments/stripe_key", 1, envelope) == b"sk_live_example"


def test_envelope_uses_unique_deks() -> None:
    kek = generate_key()
    first = seal_secret(kek, 1, "prod/app/token", 1, b"same-plaintext")
    second = seal_secret(kek, 1, "prod/app/token", 2, b"same-plaintext")
    assert first.ciphertext != second.ciphertext
    assert first.wrapped_dek != second.wrapped_dek


def test_envelope_tamper_detection() -> None:
    kek = generate_key()
    envelope = seal_secret(kek, 1, "prod/app/token", 1, b"value")
    tampered = Envelope(
        ciphertext=envelope.ciphertext[:-1] + bytes([envelope.ciphertext[-1] ^ 0x7F]),
        nonce=envelope.nonce,
        wrapped_dek=envelope.wrapped_dek,
        wrap_nonce=envelope.wrap_nonce,
        kek_version=envelope.kek_version,
    )
    with pytest.raises(CryptoError):
        open_secret(kek, "prod/app/token", 1, tampered)


def test_envelope_rejects_path_mismatch() -> None:
    kek = generate_key()
    envelope = seal_secret(kek, 1, "prod/app/token", 1, b"value")
    with pytest.raises(CryptoError):
        open_secret(kek, "prod/app/other", 1, envelope)


def test_rewrap_preserves_ciphertext_and_plaintext() -> None:
    old_kek = generate_key()
    new_kek = generate_key()
    envelope = seal_secret(old_kek, 1, "prod/app/token", 1, b"rotate-me")
    rewrapped = rewrap_dek(old_kek, new_kek, "prod/app/token", 1, envelope, 2)
    assert rewrapped.ciphertext == envelope.ciphertext
    assert rewrapped.nonce == envelope.nonce
    assert rewrapped.wrapped_dek != envelope.wrapped_dek
    assert rewrapped.kek_version == 2
    assert open_secret(new_kek, "prod/app/token", 1, rewrapped) == b"rotate-me"
    with pytest.raises(CryptoError):
        open_secret(old_kek, "prod/app/token", 1, rewrapped)
