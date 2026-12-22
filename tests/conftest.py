"""Shared pytest fixtures for VaultGate."""

from __future__ import annotations

import base64
from collections.abc import AsyncIterator
from pathlib import Path

import pytest
from httpx import ASGITransport, AsyncClient

from vaultgate.config import Settings
from vaultgate.main import create_app

TEST_MASTER_KEY = base64.b64encode(b"0123456789abcdef0123456789abcdef").decode("ascii")
BOOTSTRAP = "test-bootstrap-token"


@pytest.fixture
def settings(tmp_path: Path) -> Settings:
    return Settings(
        database_url=f"sqlite+aiosqlite:///{tmp_path / 'vaultgate.db'}",
        master_key=TEST_MASTER_KEY,
        master_key_file=tmp_path / "master.key",
        bootstrap_token=BOOTSTRAP,
        allow_dev_defaults=True,
        default_lease_ttl_seconds=3600,
        max_lease_ttl_seconds=86400,
        log_level="WARNING",
    )


@pytest.fixture
async def app(settings: Settings) -> AsyncIterator[object]:
    application = create_app(settings)
    async with application.router.lifespan_context(application):
        yield application


@pytest.fixture
async def client(app: object) -> AsyncIterator[AsyncClient]:
    transport = ASGITransport(app=app)  # type: ignore[arg-type]
    async with AsyncClient(transport=transport, base_url="http://test") as async_client:
        yield async_client


@pytest.fixture
def auth_header() -> dict[str, str]:
    return {"Authorization": f"Bearer {BOOTSTRAP}"}


async def create_lease(
    client: AsyncClient,
    auth_header: dict[str, str],
    *,
    prefix: str = "*",
    permissions: list[str] | None = None,
    ttl_seconds: int = 3600,
) -> dict[str, object]:
    response = await client.post(
        "/api/leases",
        headers=auth_header,
        json={
            "namespace_prefix": prefix,
            "permissions": permissions or ["read", "write"],
            "ttl_seconds": ttl_seconds,
        },
    )
    assert response.status_code == 201, response.text
    payload = response.json()
    assert isinstance(payload, dict)
    return payload
