"""Prometheus metrics endpoint tests."""

from __future__ import annotations

from httpx import AsyncClient


async def test_metrics_prometheus_text(client: AsyncClient, auth_header: dict[str, str]) -> None:
    await client.post(
        "/api/secrets",
        headers=auth_header,
        json={"path": "prod/app/metrics", "value": "counted"},
    )
    await client.get(
        "/api/secrets/value", headers=auth_header, params={"path": "prod/app/metrics"}
    )
    await client.post("/api/keys/rotate", headers=auth_header)
    await client.post(
        "/api/leases",
        headers=auth_header,
        json={"permissions": ["read"], "ttl_seconds": 60},
    )
    await client.get("/api/secrets")

    response = await client.get("/metrics")
    assert response.status_code == 200
    assert "text/plain" in response.headers["content-type"]
    body = response.text
    assert "vaultgate_secret_reads_total 1" in body
    assert "vaultgate_secret_writes_total 1" in body
    assert "vaultgate_key_rotations_total 1" in body
    assert "vaultgate_active_leases 1" in body
    assert "vaultgate_auth_denials_total 1" in body
