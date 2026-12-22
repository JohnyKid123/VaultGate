"""KEK rotation that re-wraps DEKs without exposing secret plaintext."""

from __future__ import annotations

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from vaultgate.crypto import Envelope, rewrap_dek
from vaultgate.keyring import activate_new_kek, load_kek, unwrap_kek
from vaultgate.models import KekRecord, RotationReport, Secret, SecretVersion
from vaultgate.timeutil import utcnow


class KeyService:
    def __init__(self, master_key: bytes) -> None:
        self._master_key = master_key

    async def status(self, session: AsyncSession) -> tuple[int, list[int], int]:
        result = await session.execute(select(KekRecord).order_by(KekRecord.version.asc()))
        records = list(result.scalars().all())
        active = next(record.version for record in records if record.is_active)
        versions = [record.version for record in records]
        count_result = await session.execute(select(SecretVersion))
        secret_versions = len(list(count_result.scalars().all()))
        return active, versions, secret_versions

    async def rotate(self, session: AsyncSession, *, actor: str) -> RotationReport:
        started = utcnow()
        old_record, new_record = await activate_new_kek(session, self._master_key)
        old_kek = unwrap_kek(self._master_key, old_record)
        new_kek = unwrap_kek(self._master_key, new_record)

        result = await session.execute(select(SecretVersion, Secret.path).join(Secret))
        rows = list(result.all())
        rewrapped = 0
        for version, path in rows:
            if version.kek_version == old_record.version:
                kek = old_kek
            else:
                kek = await load_kek(session, self._master_key, version.kek_version)
            envelope = Envelope(
                ciphertext=version.ciphertext,
                nonce=version.nonce,
                wrapped_dek=version.wrapped_dek,
                wrap_nonce=version.wrap_nonce,
                kek_version=version.kek_version,
            )
            updated = rewrap_dek(
                kek,
                new_kek,
                path,
                version.version,
                envelope,
                new_record.version,
            )
            version.wrapped_dek = updated.wrapped_dek
            version.wrap_nonce = updated.wrap_nonce
            version.kek_version = updated.kek_version
            rewrapped += 1

        completed = utcnow()
        report = RotationReport(
            from_kek_version=old_record.version,
            to_kek_version=new_record.version,
            rewrapped_count=rewrapped,
            status="completed",
            actor=actor,
            started_at=started,
            completed_at=completed,
            details={"rewrapped_versions": rewrapped},
        )
        session.add(report)
        await session.flush()
        return report

    async def list_reports(self, session: AsyncSession) -> list[RotationReport]:
        result = await session.execute(
            select(RotationReport).order_by(RotationReport.started_at.desc())
        )
        return list(result.scalars().all())

    async def get_report(self, session: AsyncSession, report_id: str) -> RotationReport | None:
        return await session.get(RotationReport, report_id)
