"""HTTP integration tests for versioned secrets."""

from __future__ import annotations

from httpx import AsyncClient
from sqlalchemy import select

from tests.conftest import create_lease
from vaultgate.models import SecretVersion


async def test_health(client: AsyncClient) -> None:
    response = await client.get("/health")
    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "ok"
    assert body["service"] == "vaultgate"


async def test_openapi_available(client: AsyncClient) -> None:
    response = await client.get("/openapi.json")
    assert response.status_code == 200
    paths = response.json()["paths"]
    assert "/api/keys/rotate" in paths
    assert "/api/leases" in paths
    assert "/api/audit/verify" in paths


async def test_unauthenticated_secret_write_is_denied(
    client: AsyncClient,
) -> None:
    response = await client.post(
        "/api/secrets",
        json={"path": "prod/app/token", "value": "secret-value"},
    )
    assert response.status_code == 401


async def test_write_and_read_secret(client: AsyncClient, auth_header: dict[str, str]) -> None:
    write = await client.post(
        "/api/secrets",
        headers=auth_header,
        json={
            "path": "prod/payments/stripe_key",
            "value": "sk_live_123",
            "tags": {"owner": "payments"},
        },
    )
    assert write.status_code == 201
    assert write.json()["version"] == 1
    assert "sk_live_123" not in write.text

    read = await client.get(
        "/api/secrets/value",
        headers=auth_header,
        params={"path": "prod/payments/stripe_key"},
    )
    assert read.status_code == 200
    body = read.json()
    assert body["value"] == "sk_live_123"
    assert body["version"] == 1
    assert body["tags"]["owner"] == "payments"


async def test_secret_versions_are_immutable(
    client: AsyncClient, auth_header: dict[str, str]
) -> None:
    path = "prod/app/db_password"
    first = await client.post(
        "/api/secrets", headers=auth_header, json={"path": path, "value": "v1-secret"}
    )
    second = await client.post(
        "/api/secrets", headers=auth_header, json={"path": path, "value": "v2-secret"}
    )
    assert first.json()["version"] == 1
    assert second.json()["version"] == 2

    latest = await client.get("/api/secrets/value", headers=auth_header, params={"path": path})
    historic = await client.get(
        "/api/secrets/value", headers=auth_header, params={"path": path, "version": 1}
    )
    assert latest.json()["value"] == "v2-secret"
    assert historic.json()["value"] == "v1-secret"

    versions = await client.get(
        "/api/secrets/versions", headers=auth_header, params={"path": path}
    )
    assert [item["version"] for item in versions.json()] == [1, 2]


async def test_rollback_creates_new_version(
    client: AsyncClient, auth_header: dict[str, str]
) -> None:
    path = "prod/app/api_key"
    await client.post("/api/secrets", headers=auth_header, json={"path": path, "value": "one"})
    await client.post("/api/secrets", headers=auth_header, json={"path": path, "value": "two"})
    rollback = await client.post(
        "/api/secrets/rollback",
        headers=auth_header,
        json={"path": path, "version": 1},
    )
    assert rollback.status_code == 200
    assert rollback.json()["version"] == 3
    current = await client.get("/api/secrets/value", headers=auth_header, params={"path": path})
    assert current.json()["value"] == "one"


async def test_soft_delete_hides_secret(client: AsyncClient, auth_header: dict[str, str]) -> None:
    path = "prod/app/temp"
    await client.post("/api/secrets", headers=auth_header, json={"path": path, "value": "gone"})
    deleted = await client.delete("/api/secrets", headers=auth_header, params={"path": path})
    assert deleted.status_code == 200
    assert deleted.json()["deleted"] is True
    missing = await client.get("/api/secrets/value", headers=auth_header, params={"path": path})
    assert missing.status_code == 404
    listed = await client.get("/api/secrets", headers=auth_header)
    assert all(item["path"] != path for item in listed.json())


async def test_write_restores_soft_deleted_secret(
    client: AsyncClient, auth_header: dict[str, str]
) -> None:
    path = "prod/app/restore_me"
    await client.post("/api/secrets", headers=auth_header, json={"path": path, "value": "old"})
    await client.delete("/api/secrets", headers=auth_header, params={"path": path})
    restored = await client.post(
        "/api/secrets", headers=auth_header, json={"path": path, "value": "new"}
    )
    assert restored.status_code == 201
    assert restored.json()["version"] == 2
    read = await client.get("/api/secrets/value", headers=auth_header, params={"path": path})
    assert read.json()["value"] == "new"


async def test_update_tags(client: AsyncClient, auth_header: dict[str, str]) -> None:
    path = "prod/app/tagged"
    await client.post(
        "/api/secrets",
        headers=auth_header,
        json={"path": path, "value": "x", "tags": {"env": "prod"}},
    )
    patched = await client.patch(
        "/api/secrets/tags",
        headers=auth_header,
        json={"path": path, "tags": {"env": "prod", "team": "core"}},
    )
    assert patched.status_code == 200
    assert patched.json()["tags"]["team"] == "core"


async def test_list_secrets_returns_metadata_only(
    client: AsyncClient, auth_header: dict[str, str]
) -> None:
    await client.post(
        "/api/secrets",
        headers=auth_header,
        json={"path": "prod/app/listed", "value": "do-not-leak"},
    )
    listed = await client.get("/api/secrets", headers=auth_header)
    assert listed.status_code == 200
    assert listed.json()
    assert "do-not-leak" not in listed.text
    assert "value" not in listed.json()[0]


async def test_invalid_secret_path_rejected(
    client: AsyncClient, auth_header: dict[str, str]
) -> None:
    response = await client.post(
        "/api/secrets",
        headers=auth_header,
        json={"path": "../etc/passwd", "value": "nope"},
    )
    assert response.status_code == 422


async def test_plaintext_is_not_stored(
    client: AsyncClient, auth_header: dict[str, str], app: object
) -> None:
    secret_value = "plaintext-must-not-appear-in-db"
    await client.post(
        "/api/secrets",
        headers=auth_header,
        json={"path": "prod/app/db_check", "value": secret_value},
    )
    session_factory = app.state.vaultgate.session_factory  # type: ignore[attr-defined]
    async with session_factory() as session:
        rows = (await session.execute(select(SecretVersion))).scalars().all()
        assert rows
        for row in rows:
            blob = row.ciphertext + row.wrapped_dek + row.nonce + row.wrap_nonce
            assert secret_value.encode("utf-8") not in blob
            assert secret_value.encode("utf-8") not in row.ciphertext


async def test_read_lease_cannot_write(client: AsyncClient, auth_header: dict[str, str]) -> None:
    lease = await create_lease(client, auth_header, prefix="prod", permissions=["read"])
    headers = {"Authorization": f"Bearer {lease['token']}"}
    denied = await client.post(
        "/api/secrets",
        headers=headers,
        json={"path": "prod/app/token", "value": "nope"},
    )
    assert denied.status_code == 403
