"""Hash-chained audit log verification and tamper detection."""

from __future__ import annotations

from httpx import AsyncClient
from sqlalchemy import select

from vaultgate.audit import chain_hash
from vaultgate.models import AuditEntry


async def test_audit_records_reads_writes_and_denials(
    client: AsyncClient, auth_header: dict[str, str]
) -> None:
    await client.post(
        "/api/secrets",
        headers=auth_header,
        json={"path": "prod/app/audited", "value": "secret"},
    )
    await client.get(
        "/api/secrets/value", headers=auth_header, params={"path": "prod/app/audited"}
    )
    await client.get("/api/secrets/value", params={"path": "prod/app/audited"})
    entries = await client.get("/api/audit", headers=auth_header)
    assert entries.status_code == 200
    actions = [item["action"] for item in entries.json()]
    assert "secret.write" in actions
    assert "secret.read" in actions
    assert "auth.denied" in actions
    dumped = entries.text
    assert "secret" not in dumped or '"value"' not in dumped


async def test_audit_chain_verifies(client: AsyncClient, auth_header: dict[str, str]) -> None:
    await client.post(
        "/api/secrets",
        headers=auth_header,
        json={"path": "prod/app/chain", "value": "one"},
    )
    await client.post("/api/leases", headers=auth_header, json={"permissions": ["read"]})
    verified = await client.get("/api/audit/verify", headers=auth_header)
    assert verified.status_code == 200
    body = verified.json()
    assert body["valid"] is True
    assert body["checked"] >= 2
    assert body["head_hash"]
    assert len(body["head_hash"]) == 64


async def test_audit_chain_detects_tampering(
    client: AsyncClient, auth_header: dict[str, str], app: object
) -> None:
    await client.post(
        "/api/secrets",
        headers=auth_header,
        json={"path": "prod/app/tamper", "value": "one"},
    )
    session_factory = app.state.vaultgate.session_factory  # type: ignore[attr-defined]
    async with session_factory() as session:
        result = await session.execute(select(AuditEntry).order_by(AuditEntry.seq.asc()))
        entry = result.scalars().first()
        assert entry is not None
        entry.outcome = "deny"
        await session.commit()

    verified = await client.get("/api/audit/verify", headers=auth_header)
    assert verified.status_code == 200
    body = verified.json()
    assert body["valid"] is False
    assert body["broken_at"] == 1


async def test_audit_hash_links_previous_entry(
    client: AsyncClient, auth_header: dict[str, str], app: object
) -> None:
    await client.post(
        "/api/secrets",
        headers=auth_header,
        json={"path": "prod/app/link", "value": "one"},
    )
    session_factory = app.state.vaultgate.session_factory  # type: ignore[attr-defined]
    async with session_factory() as session:
        entries = list(
            (await session.execute(select(AuditEntry).order_by(AuditEntry.seq.asc()))).scalars()
        )
    assert len(entries) >= 1
    first = entries[0]
    assert first.prev_hash == "0" * 64
    assert first.entry_hash == chain_hash(first.prev_hash, first.payload)
    if len(entries) > 1:
        assert entries[1].prev_hash == first.entry_hash


async def test_rotation_and_revocation_are_audited(
    client: AsyncClient, auth_header: dict[str, str]
) -> None:
    lease = await client.post(
        "/api/leases",
        headers=auth_header,
        json={"namespace_prefix": "*", "permissions": ["read"], "ttl_seconds": 60},
    )
    await client.post("/api/keys/rotate", headers=auth_header)
    await client.delete(f"/api/leases/{lease.json()['id']}", headers=auth_header)
    entries = await client.get("/api/audit", headers=auth_header, params={"limit": 1000})
    actions = [item["action"] for item in entries.json()]
    assert "lease.grant" in actions
    assert "keys.rotate" in actions
    assert "lease.revoke" in actions
