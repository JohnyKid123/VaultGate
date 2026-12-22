"""Tamper-evident SHA-256 hash-chained audit log."""

from __future__ import annotations

import hashlib
import json
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from vaultgate.models import AuditEntry
from vaultgate.timeutil import isoformat, utcnow

GENESIS_HASH = "0" * 64


def canonical_payload(payload: dict[str, Any]) -> str:
    """Serialize an audit payload with sorted keys and no extra whitespace."""
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str)


def chain_hash(prev_hash: str, payload: str) -> str:
    material = prev_hash.encode("ascii") + payload.encode("utf-8")
    return hashlib.sha256(material).hexdigest()


async def latest_entry(session: AsyncSession) -> AuditEntry | None:
    result = await session.execute(select(AuditEntry).order_by(AuditEntry.seq.desc()).limit(1))
    return result.scalar_one_or_none()


async def append_audit(
    session: AsyncSession,
    *,
    action: str,
    actor: str,
    resource: str,
    outcome: str,
    details: dict[str, Any] | None = None,
) -> AuditEntry:
    """Append a hash-chained audit entry. Caller is responsible for committing."""
    previous = await latest_entry(session)
    prev_hash = previous.entry_hash if previous is not None else GENESIS_HASH
    next_seq = (previous.seq + 1) if previous is not None else 1
    created_at = utcnow()
    safe_details = details or {}
    payload_obj = {
        "action": action,
        "actor": actor,
        "created_at": isoformat(created_at),
        "details": safe_details,
        "outcome": outcome,
        "resource": resource,
        "seq": next_seq,
    }
    payload = canonical_payload(payload_obj)
    entry = AuditEntry(
        seq=next_seq,
        prev_hash=prev_hash,
        entry_hash=chain_hash(prev_hash, payload),
        action=action,
        actor=actor,
        resource=resource,
        outcome=outcome,
        details=safe_details,
        created_at=created_at,
        payload=payload,
    )
    session.add(entry)
    await session.flush()
    return entry


async def list_audit(
    session: AsyncSession, *, limit: int = 100, offset: int = 0
) -> list[AuditEntry]:
    result = await session.execute(
        select(AuditEntry).order_by(AuditEntry.seq.asc()).offset(offset).limit(limit)
    )
    return list(result.scalars().all())


async def verify_chain(session: AsyncSession) -> dict[str, Any]:
    """Recompute the full hash chain and report the first break, if any."""
    result = await session.execute(select(AuditEntry).order_by(AuditEntry.seq.asc()))
    entries = list(result.scalars().all())
    expected_prev = GENESIS_HASH
    expected_seq = 1
    for entry in entries:
        if entry.seq != expected_seq:
            return {
                "valid": False,
                "checked": expected_seq - 1,
                "broken_at": entry.seq,
                "reason": "sequence gap",
            }
        if entry.prev_hash != expected_prev:
            return {
                "valid": False,
                "checked": expected_seq - 1,
                "broken_at": entry.seq,
                "reason": "previous hash mismatch",
            }
        try:
            parsed = json.loads(entry.payload)
        except json.JSONDecodeError:
            return {
                "valid": False,
                "checked": expected_seq - 1,
                "broken_at": entry.seq,
                "reason": "payload is not valid JSON",
            }
        if canonical_payload(parsed) != entry.payload:
            return {
                "valid": False,
                "checked": expected_seq - 1,
                "broken_at": entry.seq,
                "reason": "payload is not canonical",
            }
        if (
            parsed.get("seq") != entry.seq
            or parsed.get("action") != entry.action
            or parsed.get("actor") != entry.actor
            or parsed.get("resource") != entry.resource
            or parsed.get("outcome") != entry.outcome
            or parsed.get("details") != entry.details
        ):
            return {
                "valid": False,
                "checked": expected_seq - 1,
                "broken_at": entry.seq,
                "reason": "payload mismatch",
            }
        expected_hash = chain_hash(entry.prev_hash, entry.payload)
        if expected_hash != entry.entry_hash:
            return {
                "valid": False,
                "checked": expected_seq - 1,
                "broken_at": entry.seq,
                "reason": "entry hash mismatch",
            }
        expected_prev = entry.entry_hash
        expected_seq += 1
    return {
        "valid": True,
        "checked": len(entries),
        "head_hash": expected_prev if entries else GENESIS_HASH,
        "reason": None,
    }
