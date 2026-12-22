"""Application configuration loaded from environment variables."""

from __future__ import annotations

import base64
import logging
import os
import secrets
from pathlib import Path

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

logger = logging.getLogger("vaultgate.config")

MASTER_KEY_SIZE = 32
DEV_BOOTSTRAP_TOKEN = "dev-bootstrap-token"


class Settings(BaseSettings):
    """Runtime settings. Prefix every variable with ``VAULTGATE_``."""

    model_config = SettingsConfigDict(
        env_prefix="VAULTGATE_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    database_url: str = "sqlite+aiosqlite:///./vaultgate.db"
    master_key: str | None = None
    master_key_file: Path = Path(".vaultgate/master.key")
    bootstrap_token: str = DEV_BOOTSTRAP_TOKEN
    allow_dev_defaults: bool = True
    default_lease_ttl_seconds: int = Field(default=3600, ge=1)
    max_lease_ttl_seconds: int = Field(default=86400, ge=1)
    host: str = "0.0.0.0"
    port: int = Field(default=8000, ge=1, le=65535)
    log_level: str = "INFO"
    service_name: str = "vaultgate"

    @field_validator("database_url")
    @classmethod
    def _validate_database_url(cls, value: str) -> str:
        allowed_prefixes = (
            "sqlite+aiosqlite://",
            "postgresql+asyncpg://",
        )
        if not value.startswith(allowed_prefixes):
            msg = (
                "database_url must start with sqlite+aiosqlite:// or "
                "postgresql+asyncpg://"
            )
            raise ValueError(msg)
        return value


def decode_master_key(raw: str) -> bytes:
    """Decode a master key from base64, hex, or raw 32-byte text."""
    candidate = raw.strip()
    if not candidate:
        raise ValueError("master key is empty")

    decoded: bytes | None = None
    try:
        decoded = base64.b64decode(candidate, validate=True)
    except (ValueError, TypeError):
        decoded = None
    if decoded is not None and len(decoded) == MASTER_KEY_SIZE:
        return decoded

    try:
        decoded = bytes.fromhex(candidate)
    except ValueError:
        decoded = None
    if decoded is not None and len(decoded) == MASTER_KEY_SIZE:
        return decoded

    encoded = candidate.encode("utf-8")
    if len(encoded) == MASTER_KEY_SIZE:
        return encoded

    raise ValueError("master key must decode to exactly 32 bytes")


def _persist_dev_master_key(path: Path) -> bytes:
    path.parent.mkdir(parents=True, exist_ok=True)
    key = secrets.token_bytes(MASTER_KEY_SIZE)
    path.write_bytes(base64.b64encode(key) + b"\n")
    os.chmod(path, 0o600)
    logger.warning(
        "Generated a development master key at %s. "
        "Set VAULTGATE_MASTER_KEY for production deployments.",
        path,
    )
    return key


def resolve_master_key(settings: Settings) -> bytes:
    """Load the master key from settings, a local file, or a generated dev key."""
    if settings.master_key:
        return decode_master_key(settings.master_key)

    key_file = settings.master_key_file
    if key_file.is_file():
        return decode_master_key(key_file.read_text(encoding="utf-8"))

    if settings.allow_dev_defaults:
        return _persist_dev_master_key(key_file)

    raise RuntimeError(
        "VAULTGATE_MASTER_KEY is required when VAULTGATE_ALLOW_DEV_DEFAULTS is false"
    )


def resolve_bootstrap_token(settings: Settings) -> str:
    token = settings.bootstrap_token.strip()
    if token and token != DEV_BOOTSTRAP_TOKEN:
        return token
    if settings.allow_dev_defaults:
        if token == DEV_BOOTSTRAP_TOKEN:
            logger.warning(
                "Using the development bootstrap token. "
                "Set VAULTGATE_BOOTSTRAP_TOKEN for production deployments."
            )
        return token or DEV_BOOTSTRAP_TOKEN
    raise RuntimeError(
        "VAULTGATE_BOOTSTRAP_TOKEN must be set to a non-default value in production"
    )
