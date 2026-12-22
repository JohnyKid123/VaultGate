"""Configuration and master-key decoding tests."""

from __future__ import annotations

import base64

import pytest

from vaultgate.config import (
    Settings,
    decode_master_key,
    resolve_bootstrap_token,
    resolve_master_key,
)


def test_decode_master_key_base64() -> None:
    raw = base64.b64encode(b"a" * 32).decode("ascii")
    assert decode_master_key(raw) == b"a" * 32


def test_decode_master_key_hex() -> None:
    raw = (b"b" * 32).hex()
    assert decode_master_key(raw) == b"b" * 32


def test_decode_master_key_rejects_wrong_length() -> None:
    with pytest.raises(ValueError, match="32 bytes"):
        decode_master_key(base64.b64encode(b"short").decode("ascii"))


def test_resolve_master_key_from_settings(tmp_path_factory: pytest.TempPathFactory) -> None:
    settings = Settings(
        master_key=base64.b64encode(b"c" * 32).decode("ascii"),
        master_key_file=tmp_path_factory.mktemp("keys") / "master.key",
        allow_dev_defaults=False,
        bootstrap_token="prod-bootstrap-token-value",
    )
    assert resolve_master_key(settings) == b"c" * 32
    assert resolve_bootstrap_token(settings) == "prod-bootstrap-token-value"


def test_production_requires_master_key(tmp_path_factory: pytest.TempPathFactory) -> None:
    settings = Settings(
        master_key=None,
        master_key_file=tmp_path_factory.mktemp("missing") / "master.key",
        allow_dev_defaults=False,
        bootstrap_token="prod-bootstrap-token-value",
    )
    with pytest.raises(RuntimeError, match="VAULTGATE_MASTER_KEY"):
        resolve_master_key(settings)
