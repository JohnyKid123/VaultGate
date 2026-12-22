"""KEK rotation and DEK re-wrap tests."""

from __future__ import annotations

from httpx import AsyncClient
from sqlalchemy import select

from vaultgate.models import SecretVersion


async def test_key_status_starts_at_version_one(
    client: AsyncClient, auth_header: dict[str, str]
) -> None:
    response = await client.get("/api/keys", headers=auth_header)
    assert response.status_code == 200
    body = response.json()
    assert body["active_kek_version"] == 1
    assert body["kek_versions"] == [1]


async def test_rotation_rewraps_deks_and_preserves_plaintext(
    client: AsyncClient, auth_header: dict[str, str], app: object
) -> None:
    path = "prod/payments/stripe_key"
    await client.post(
        "/api/secrets", headers=auth_header, json={"path": path, "value": "rotate-secret"}
    )
    session_factory = app.state.vaultgate.session_factory  # type: ignore[attr-defined]
    async with session_factory() as session:
        before = (await session.execute(select(SecretVersion))).scalar_one()
        old_wrapped = before.wrapped_dek
        old_ciphertext = before.ciphertext
        old_kek_version = before.kek_version

    rotated = await client.post("/api/keys/rotate", headers=auth_header)
    assert rotated.status_code == 200
    report = rotated.json()
    assert report["from_kek_version"] == 1
    assert report["to_kek_version"] == 2
    assert report["rewrapped_count"] == 1
    assert report["status"] == "completed"

    async with session_factory() as session:
        after = (await session.execute(select(SecretVersion))).scalar_one()
        assert after.ciphertext == old_ciphertext
        assert after.wrapped_dek != old_wrapped
        assert after.kek_version == 2
        assert old_kek_version == 1

    read = await client.get("/api/secrets/value", headers=auth_header, params={"path": path})
    assert read.json()["value"] == "rotate-secret"

    status = await client.get("/api/keys", headers=auth_header)
    assert status.json()["active_kek_version"] == 2
    assert status.json()["kek_versions"] == [1, 2]


async def test_secrets_written_after_rotation_use_new_kek(
    client: AsyncClient, auth_header: dict[str, str]
) -> None:
    await client.post("/api/keys/rotate", headers=auth_header)
    write = await client.post(
        "/api/secrets",
        headers=auth_header,
        json={"path": "prod/app/after_rotate", "value": "fresh"},
    )
    assert write.status_code == 201
    versions = await client.get(
        "/api/secrets/versions",
        headers=auth_header,
        params={"path": "prod/app/after_rotate"},
    )
    assert versions.json()[0]["kek_version"] == 2
    read = await client.get(
        "/api/secrets/value",
        headers=auth_header,
        params={"path": "prod/app/after_rotate"},
    )
    assert read.json()["value"] == "fresh"


async def test_rotation_reports_are_listed(
    client: AsyncClient, auth_header: dict[str, str]
) -> None:
    await client.post("/api/keys/rotate", headers=auth_header)
    await client.post("/api/keys/rotate", headers=auth_header)
    reports = await client.get("/api/keys/rotations", headers=auth_header)
    assert reports.status_code == 200
    assert len(reports.json()) == 2
    versions = {(item["from_kek_version"], item["to_kek_version"]) for item in reports.json()}
    assert versions == {(1, 2), (2, 3)}


async def test_historic_versions_remain_readable_after_rotation(
    client: AsyncClient, auth_header: dict[str, str]
) -> None:
    path = "prod/app/history"
    await client.post("/api/secrets", headers=auth_header, json={"path": path, "value": "one"})
    await client.post("/api/secrets", headers=auth_header, json={"path": path, "value": "two"})
    await client.post("/api/keys/rotate", headers=auth_header)
    first = await client.get(
        "/api/secrets/value", headers=auth_header, params={"path": path, "version": 1}
    )
    second = await client.get(
        "/api/secrets/value", headers=auth_header, params={"path": path, "version": 2}
    )
    assert first.json()["value"] == "one"
    assert second.json()["value"] == "two"
