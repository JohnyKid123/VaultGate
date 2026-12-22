"""Versioned secret storage backed by envelope encryption."""

from __future__ import annotations

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from vaultgate.crypto import CryptoError, Envelope, open_secret, seal_secret
from vaultgate.keyring import load_active_kek, load_kek
from vaultgate.models import Secret, SecretVersion
from vaultgate.paths import path_in_scope
from vaultgate.timeutil import utcnow


class SecretNotFoundError(LookupError):
    """Raised when a secret or version does not exist or is soft-deleted."""


class SecretService:
    def __init__(self, master_key: bytes) -> None:
        self._master_key = master_key

    async def write(
        self,
        session: AsyncSession,
        *,
        path: str,
        value: str,
        tags: dict[str, str],
        actor: str,
    ) -> tuple[Secret, SecretVersion]:
        kek_version, kek = await load_active_kek(session, self._master_key)
        secret = await self._get_secret(session, path, include_deleted=True)
        now = utcnow()
        if secret is None:
            secret = Secret(
                path=path,
                current_version=0,
                tags=dict(tags),
                created_at=now,
                updated_at=now,
            )
            session.add(secret)
            await session.flush()
        else:
            secret.deleted_at = None
            if tags:
                secret.tags = dict(tags)
            secret.updated_at = now

        next_version = secret.current_version + 1
        envelope = seal_secret(kek, kek_version, path, next_version, value.encode("utf-8"))
        version = SecretVersion(
            secret_id=secret.id,
            version=next_version,
            ciphertext=envelope.ciphertext,
            nonce=envelope.nonce,
            wrapped_dek=envelope.wrapped_dek,
            wrap_nonce=envelope.wrap_nonce,
            kek_version=envelope.kek_version,
            created_at=now,
            created_by=actor,
        )
        secret.current_version = next_version
        session.add(version)
        await session.flush()
        return secret, version

    async def read(
        self,
        session: AsyncSession,
        *,
        path: str,
        version: int | None = None,
    ) -> tuple[Secret, SecretVersion, str]:
        secret = await self._require_live_secret(session, path)
        target = version if version is not None else secret.current_version
        record = await self._get_version(session, secret.id, target)
        if record is None:
            raise SecretNotFoundError(f"version {target} of {path} was not found")
        plaintext = await self._decrypt_version(session, path, record)
        return secret, record, plaintext

    async def list_secrets(
        self,
        session: AsyncSession,
        *,
        prefix: str,
        include_deleted: bool = False,
    ) -> list[Secret]:
        stmt = select(Secret).order_by(Secret.path.asc())
        if not include_deleted:
            stmt = stmt.where(Secret.deleted_at.is_(None))
        result = await session.execute(stmt)
        secrets = list(result.scalars().all())
        if prefix == "*":
            return secrets
        return [item for item in secrets if path_in_scope(item.path, prefix)]

    async def list_versions(self, session: AsyncSession, path: str) -> list[SecretVersion]:
        secret = await self._require_live_secret(session, path)
        result = await session.execute(
            select(SecretVersion)
            .where(SecretVersion.secret_id == secret.id)
            .order_by(SecretVersion.version.asc())
        )
        return list(result.scalars().all())

    async def rollback(
        self,
        session: AsyncSession,
        *,
        path: str,
        version: int,
        actor: str,
    ) -> tuple[Secret, SecretVersion]:
        _secret, _record, plaintext = await self.read(session, path=path, version=version)
        live = await self._require_live_secret(session, path)
        return await self.write(
            session,
            path=path,
            value=plaintext,
            tags=dict(live.tags),
            actor=actor,
        )

    async def soft_delete(self, session: AsyncSession, path: str) -> Secret:
        secret = await self._require_live_secret(session, path)
        now = utcnow()
        secret.deleted_at = now
        secret.updated_at = now
        await session.flush()
        return secret

    async def update_tags(
        self,
        session: AsyncSession,
        *,
        path: str,
        tags: dict[str, str],
    ) -> Secret:
        secret = await self._require_live_secret(session, path)
        secret.tags = dict(tags)
        secret.updated_at = utcnow()
        await session.flush()
        return secret

    async def count_versions(self, session: AsyncSession) -> int:
        result = await session.execute(select(func.count()).select_from(SecretVersion))
        return int(result.scalar_one())

    async def _decrypt_version(
        self,
        session: AsyncSession,
        path: str,
        record: SecretVersion,
    ) -> str:
        kek = await load_kek(session, self._master_key, record.kek_version)
        envelope = Envelope(
            ciphertext=record.ciphertext,
            nonce=record.nonce,
            wrapped_dek=record.wrapped_dek,
            wrap_nonce=record.wrap_nonce,
            kek_version=record.kek_version,
        )
        try:
            plaintext = open_secret(kek, path, record.version, envelope)
        except CryptoError as exc:
            raise SecretNotFoundError("secret ciphertext failed integrity checks") from exc
        return plaintext.decode("utf-8")

    async def _get_secret(
        self,
        session: AsyncSession,
        path: str,
        *,
        include_deleted: bool,
    ) -> Secret | None:
        stmt = select(Secret).options(selectinload(Secret.versions)).where(Secret.path == path)
        result = await session.execute(stmt)
        secret = result.scalar_one_or_none()
        if secret is None:
            return None
        if secret.deleted_at is not None and not include_deleted:
            return None
        return secret

    async def _require_live_secret(self, session: AsyncSession, path: str) -> Secret:
        secret = await self._get_secret(session, path, include_deleted=False)
        if secret is None:
            raise SecretNotFoundError(f"secret {path} was not found")
        return secret

    async def _get_version(
        self,
        session: AsyncSession,
        secret_id: str,
        version: int,
    ) -> SecretVersion | None:
        result = await session.execute(
            select(SecretVersion).where(
                SecretVersion.secret_id == secret_id,
                SecretVersion.version == version,
            )
        )
        return result.scalar_one_or_none()
