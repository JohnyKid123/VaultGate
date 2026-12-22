"""Master-key wrapping and versioned KEK lifecycle."""

from __future__ import annotations

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from vaultgate.crypto import decrypt, encrypt, generate_key, kek_aad
from vaultgate.models import KekRecord
from vaultgate.timeutil import utcnow


class KeyringError(RuntimeError):
    """Raised when KEK material cannot be loaded or initialized."""


async def get_active_kek_record(session: AsyncSession) -> KekRecord:
    result = await session.execute(select(KekRecord).where(KekRecord.is_active.is_(True)))
    record = result.scalar_one_or_none()
    if record is None:
        raise KeyringError("no active KEK is configured")
    return record


async def get_kek_record(session: AsyncSession, version: int) -> KekRecord:
    record = await session.get(KekRecord, version)
    if record is None:
        raise KeyringError(f"KEK version {version} is not available")
    return record


def unwrap_kek(master_key: bytes, record: KekRecord) -> bytes:
    return decrypt(master_key, record.wrap_nonce, record.wrapped_key, kek_aad(record.version))


def wrap_kek(master_key: bytes, kek: bytes, version: int) -> tuple[bytes, bytes]:
    blob = encrypt(master_key, kek, kek_aad(version))
    return blob.nonce, blob.ciphertext


async def initialize_keyring(session: AsyncSession, master_key: bytes) -> KekRecord:
    """Ensure KEK version 1 exists and exactly one KEK is marked active."""
    result = await session.execute(select(KekRecord).order_by(KekRecord.version.asc()))
    records = list(result.scalars().all())
    if records:
        active = [record for record in records if record.is_active]
        if len(active) != 1:
            raise KeyringError("keyring must contain exactly one active KEK")
        # Fail fast if the master key cannot unwrap the active KEK.
        unwrap_kek(master_key, active[0])
        return active[0]

    kek = generate_key()
    nonce, wrapped = wrap_kek(master_key, kek, 1)
    record = KekRecord(
        version=1,
        wrapped_key=wrapped,
        wrap_nonce=nonce,
        is_active=True,
        created_at=utcnow(),
    )
    session.add(record)
    await session.flush()
    return record


async def activate_new_kek(session: AsyncSession, master_key: bytes) -> tuple[KekRecord, KekRecord]:
    """Create the next KEK version, mark it active, and return (old, new)."""
    current = await get_active_kek_record(session)
    next_version = current.version + 1
    kek = generate_key()
    nonce, wrapped = wrap_kek(master_key, kek, next_version)
    current.is_active = False
    new_record = KekRecord(
        version=next_version,
        wrapped_key=wrapped,
        wrap_nonce=nonce,
        is_active=True,
        created_at=utcnow(),
    )
    session.add(new_record)
    await session.flush()
    return current, new_record


async def load_kek(session: AsyncSession, master_key: bytes, version: int) -> bytes:
    record = await get_kek_record(session, version)
    return unwrap_kek(master_key, record)


async def load_active_kek(session: AsyncSession, master_key: bytes) -> tuple[int, bytes]:
    record = await get_active_kek_record(session)
    return record.version, unwrap_kek(master_key, record)
