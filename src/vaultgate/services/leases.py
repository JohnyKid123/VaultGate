"""Scoped TTL lease issuance, renewal, and revocation."""

from __future__ import annotations

from datetime import timedelta

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from vaultgate.auth import generate_lease_token, hash_token, lease_is_active
from vaultgate.config import Settings
from vaultgate.models import Lease
from vaultgate.timeutil import ensure_aware, utcnow


class LeaseError(ValueError):
    """Raised when a lease cannot be issued, renewed, or revoked."""


class LeaseNotFoundError(LookupError):
    """Raised when a lease id does not exist."""


class LeaseService:
    def __init__(self, settings: Settings) -> None:
        self._settings = settings

    def _ttl(self, requested: int | None) -> int:
        ttl = requested if requested is not None else self._settings.default_lease_ttl_seconds
        if ttl > self._settings.max_lease_ttl_seconds:
            raise LeaseError(
                f"ttl_seconds exceeds maximum of {self._settings.max_lease_ttl_seconds}"
            )
        return ttl

    async def create(
        self,
        session: AsyncSession,
        *,
        namespace_prefix: str,
        permissions: list[str],
        ttl_seconds: int | None,
        actor: str,
    ) -> tuple[Lease, str]:
        ttl = self._ttl(ttl_seconds)
        token = generate_lease_token()
        now = utcnow()
        lease = Lease(
            token_hash=hash_token(token),
            namespace_prefix=namespace_prefix,
            permissions=list(permissions),
            expires_at=now + timedelta(seconds=ttl),
            created_at=now,
            created_by=actor,
        )
        session.add(lease)
        await session.flush()
        return lease, token

    async def get(self, session: AsyncSession, lease_id: str) -> Lease:
        lease = await session.get(Lease, lease_id)
        if lease is None:
            raise LeaseNotFoundError(f"lease {lease_id} was not found")
        return lease

    async def list_leases(self, session: AsyncSession) -> list[Lease]:
        result = await session.execute(select(Lease).order_by(Lease.created_at.desc()))
        return list(result.scalars().all())

    async def renew(
        self,
        session: AsyncSession,
        lease_id: str,
        ttl_seconds: int | None,
    ) -> Lease:
        lease = await self.get(session, lease_id)
        if lease.revoked_at is not None:
            raise LeaseError("revoked leases cannot be renewed")
        if not lease_is_active(lease):
            raise LeaseError("expired leases cannot be renewed")
        ttl = self._ttl(ttl_seconds)
        now = utcnow()
        lease.expires_at = now + timedelta(seconds=ttl)
        lease.renewed_at = now
        await session.flush()
        return lease

    async def revoke(self, session: AsyncSession, lease_id: str) -> Lease:
        lease = await self.get(session, lease_id)
        if lease.revoked_at is None:
            lease.revoked_at = utcnow()
            await session.flush()
        return lease

    async def count_active(self, session: AsyncSession) -> int:
        now = utcnow()
        result = await session.execute(select(Lease).where(Lease.revoked_at.is_(None)))
        leases = list(result.scalars().all())
        return sum(1 for lease in leases if ensure_aware(lease.expires_at) > now)

    async def count_all(self, session: AsyncSession) -> int:
        result = await session.execute(select(func.count()).select_from(Lease))
        return int(result.scalar_one())
