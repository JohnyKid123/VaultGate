"""Scoped lease RBAC, TTL, renewal, and revocation tests."""

from __future__ import annotations

import asyncio
from datetime import timedelta

from httpx import AsyncClient
from sqlalchemy import select

from tests.conftest import create_lease
from vaultgate.models import Lease
from vaultgate.timeutil import utcnow


async def test_create_lease_returns_token_once(
    client: AsyncClient, auth_header: dict[str, str]
) -> None:
    created = await create_lease(
        client, auth_header, prefix="prod", permissions=["read", "write"]
    )
    token = str(created["token"])
    assert token.startswith("vg_")
    fetched = await client.get(f"/api/leases/{created['id']}", headers=auth_header)
    assert fetched.status_code == 200
    assert "token" not in fetched.json()
    listed = await client.get("/api/leases", headers=auth_header)
    assert token not in listed.text


async def test_lease_token_is_stored_as_hash(
    client: AsyncClient, auth_header: dict[str, str], app: object
) -> None:
    created = await create_lease(client, auth_header, permissions=["read"])
    token = str(created["token"])
    session_factory = app.state.vaultgate.session_factory  # type: ignore[attr-defined]
    async with session_factory() as session:
        lease = (
            await session.execute(select(Lease).where(Lease.id == created["id"]))
        ).scalar_one()
        assert lease.token_hash != token
        assert token not in lease.token_hash
        assert len(lease.token_hash) == 64


async def test_lease_can_read_in_scope_secret(
    client: AsyncClient, auth_header: dict[str, str]
) -> None:
    await client.post(
        "/api/secrets",
        headers=auth_header,
        json={"path": "prod/payments/stripe_key", "value": "scoped"},
    )
    lease = await create_lease(client, auth_header, prefix="prod/payments", permissions=["read"])
    headers = {"Authorization": f"Bearer {lease['token']}"}
    response = await client.get(
        "/api/secrets/value",
        headers=headers,
        params={"path": "prod/payments/stripe_key"},
    )
    assert response.status_code == 200
    assert response.json()["value"] == "scoped"


async def test_lease_namespace_isolation(
    client: AsyncClient, auth_header: dict[str, str]
) -> None:
    await client.post(
        "/api/secrets",
        headers=auth_header,
        json={"path": "staging/payments/stripe_key", "value": "other"},
    )
    lease = await create_lease(client, auth_header, prefix="prod", permissions=["read"])
    headers = {"Authorization": f"Bearer {lease['token']}"}
    response = await client.get(
        "/api/secrets/value",
        headers=headers,
        params={"path": "staging/payments/stripe_key"},
    )
    assert response.status_code == 403


async def test_lease_ttl_expiration(
    client: AsyncClient, auth_header: dict[str, str], app: object
) -> None:
    lease = await create_lease(
        client, auth_header, prefix="*", permissions=["read"], ttl_seconds=1
    )
    session_factory = app.state.vaultgate.session_factory  # type: ignore[attr-defined]
    async with session_factory() as session:
        row = await session.get(Lease, lease["id"])
        assert row is not None
        row.expires_at = utcnow() - timedelta(seconds=5)
        await session.commit()
    headers = {"Authorization": f"Bearer {lease['token']}"}
    response = await client.get("/api/secrets", headers=headers)
    assert response.status_code == 401


async def test_lease_revocation(client: AsyncClient, auth_header: dict[str, str]) -> None:
    lease = await create_lease(client, auth_header, permissions=["read"])
    headers = {"Authorization": f"Bearer {lease['token']}"}
    assert (await client.get("/api/secrets", headers=headers)).status_code == 200
    revoked = await client.delete(f"/api/leases/{lease['id']}", headers=auth_header)
    assert revoked.status_code == 200
    assert revoked.json()["active"] is False
    denied = await client.get("/api/secrets", headers=headers)
    assert denied.status_code == 401


async def test_lease_renew_extends_ttl(
    client: AsyncClient, auth_header: dict[str, str]
) -> None:
    lease = await create_lease(
        client, auth_header, permissions=["read"], ttl_seconds=30
    )
    original_expiry = str(lease["expires_at"])
    await asyncio.sleep(0.05)
    renewed = await client.post(
        f"/api/leases/{lease['id']}/renew",
        headers=auth_header,
        json={"ttl_seconds": 120},
    )
    assert renewed.status_code == 200
    assert renewed.json()["expires_at"] != original_expiry
    assert renewed.json()["active"] is True


async def test_revoked_lease_cannot_be_renewed(
    client: AsyncClient, auth_header: dict[str, str]
) -> None:
    lease = await create_lease(client, auth_header, permissions=["read"])
    await client.delete(f"/api/leases/{lease['id']}", headers=auth_header)
    renewed = await client.post(
        f"/api/leases/{lease['id']}/renew",
        headers=auth_header,
        json={"ttl_seconds": 60},
    )
    assert renewed.status_code == 409


async def test_non_admin_cannot_create_leases(
    client: AsyncClient, auth_header: dict[str, str]
) -> None:
    lease = await create_lease(client, auth_header, permissions=["read", "write"])
    headers = {"Authorization": f"Bearer {lease['token']}"}
    response = await client.post(
        "/api/leases",
        headers=headers,
        json={"namespace_prefix": "prod", "permissions": ["read"], "ttl_seconds": 60},
    )
    assert response.status_code == 403


async def test_rotate_permission_required_for_rotation(
    client: AsyncClient, auth_header: dict[str, str]
) -> None:
    lease = await create_lease(client, auth_header, permissions=["read", "write"])
    headers = {"Authorization": f"Bearer {lease['token']}"}
    response = await client.post("/api/keys/rotate", headers=headers)
    assert response.status_code == 403


async def test_x_vaultgate_token_header(
    client: AsyncClient, auth_header: dict[str, str]
) -> None:
    lease = await create_lease(client, auth_header, permissions=["read"])
    response = await client.get(
        "/api/secrets", headers={"X-VaultGate-Token": str(lease["token"])}
    )
    assert response.status_code == 200
