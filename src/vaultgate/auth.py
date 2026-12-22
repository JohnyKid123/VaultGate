"""Lease token hashing, bootstrap authentication, and RBAC helpers."""

from __future__ import annotations

import hashlib
import hmac
import secrets
from dataclasses import dataclass
from datetime import datetime

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from vaultgate.models import Lease
from vaultgate.paths import path_in_scope
from vaultgate.timeutil import ensure_aware, utcnow

PERMISSIONS = frozenset({"read", "write", "rotate", "admin"})
TOKEN_PREFIX = "vg_"


@dataclass(frozen=True, slots=True)
class Principal:
    actor_id: str
    namespace_prefix: str
    permissions: frozenset[str]
    lease_id: str | None
    is_bootstrap: bool = False

    def has(self, permission: str) -> bool:
        return "admin" in self.permissions or permission in self.permissions

    def can_access(self, path: str) -> bool:
        return path_in_scope(path, self.namespace_prefix)


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def generate_lease_token() -> str:
    return TOKEN_PREFIX + secrets.token_urlsafe(32)


def tokens_match(provided: str, expected: str) -> bool:
    return hmac.compare_digest(provided.encode("utf-8"), expected.encode("utf-8"))


def bootstrap_principal() -> Principal:
    return Principal(
        actor_id="bootstrap",
        namespace_prefix="*",
        permissions=PERMISSIONS,
        lease_id=None,
        is_bootstrap=True,
    )


def lease_is_active(lease: Lease, now: datetime | None = None) -> bool:
    current = now or utcnow()
    if lease.revoked_at is not None:
        return False
    return ensure_aware(lease.expires_at) > current


async def authenticate(
    session: AsyncSession,
    token: str | None,
    bootstrap_token: str,
) -> Principal | None:
    if not token:
        return None
    if tokens_match(token, bootstrap_token):
        return bootstrap_principal()

    token_digest = hash_token(token)
    result = await session.execute(select(Lease).where(Lease.token_hash == token_digest))
    lease = result.scalar_one_or_none()
    if lease is None or not lease_is_active(lease):
        return None
    return Principal(
        actor_id=f"lease:{lease.id}",
        namespace_prefix=lease.namespace_prefix,
        permissions=frozenset(lease.permissions),
        lease_id=lease.id,
        is_bootstrap=False,
    )


def extract_bearer(authorization: str | None, header_token: str | None) -> str | None:
    if header_token:
        return header_token.strip() or None
    if not authorization:
        return None
    scheme, _, remainder = authorization.partition(" ")
    if scheme.lower() != "bearer" or not remainder.strip():
        return None
    return remainder.strip()
