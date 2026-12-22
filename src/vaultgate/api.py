"""HTTP API routes for secrets, leases, keys, audit, health, and metrics."""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Query, Response, status
from sqlalchemy.ext.asyncio import AsyncSession

from vaultgate import __version__
from vaultgate.audit import append_audit, list_audit, verify_chain
from vaultgate.auth import Principal, lease_is_active
from vaultgate.deps import (
    AppState,
    deny,
    get_principal,
    get_session,
    get_state,
    require_permission,
)
from vaultgate.models import Lease, RotationReport, Secret
from vaultgate.paths import PathError, normalize_path
from vaultgate.schemas import (
    AuditEntryResponse,
    AuditVerifyResponse,
    HealthResponse,
    KeyStatusResponse,
    LeaseCreatedResponse,
    LeaseCreateRequest,
    LeaseRenewRequest,
    LeaseResponse,
    RotationReportResponse,
    SecretMetadata,
    SecretReadResponse,
    SecretRollbackRequest,
    SecretTagsRequest,
    SecretVersionInfo,
    SecretWriteRequest,
    SecretWriteResponse,
)
from vaultgate.services.keys import KeyService
from vaultgate.services.leases import LeaseError, LeaseNotFoundError, LeaseService
from vaultgate.services.secrets import SecretNotFoundError, SecretService

router = APIRouter()


def _secret_service(state: AppState) -> SecretService:
    return SecretService(state.master_key)


def _metadata(secret: Secret) -> SecretMetadata:
    return SecretMetadata(
        path=secret.path,
        current_version=secret.current_version,
        tags=secret.tags,
        deleted=secret.deleted_at is not None,
        created_at=secret.created_at,
        updated_at=secret.updated_at,
    )


def _lease_response(lease: Lease) -> LeaseResponse:
    return LeaseResponse(
        id=lease.id,
        namespace_prefix=lease.namespace_prefix,
        permissions=list(lease.permissions),
        expires_at=lease.expires_at,
        revoked_at=lease.revoked_at,
        created_at=lease.created_at,
        created_by=lease.created_by,
        renewed_at=lease.renewed_at,
        active=lease_is_active(lease),
    )


def _rotation_response(report: RotationReport) -> RotationReportResponse:
    return RotationReportResponse(
        id=report.id,
        from_kek_version=report.from_kek_version,
        to_kek_version=report.to_kek_version,
        rewrapped_count=report.rewrapped_count,
        status=report.status,
        actor=report.actor,
        started_at=report.started_at,
        completed_at=report.completed_at,
        details=report.details,
    )


def _normalize_query_path(path: str) -> str:
    try:
        return normalize_path(path)
    except PathError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(exc)
        ) from exc


@router.get("/health", response_model=HealthResponse, tags=["ops"])
async def health() -> HealthResponse:
    return HealthResponse(status="ok", service="vaultgate", version=__version__)


@router.get("/metrics", tags=["ops"])
async def metrics(
    session: Annotated[AsyncSession, Depends(get_session)],
    state: Annotated[AppState, Depends(get_state)],
) -> Response:
    active = await LeaseService(state.settings).count_active(session)
    body = state.metrics.render(active)
    return Response(content=body, media_type="text/plain; version=0.0.4; charset=utf-8")


@router.post(
    "/api/secrets",
    response_model=SecretWriteResponse,
    status_code=status.HTTP_201_CREATED,
    tags=["secrets"],
)
async def write_secret(
    payload: SecretWriteRequest,
    session: Annotated[AsyncSession, Depends(get_session)],
    state: Annotated[AppState, Depends(get_state)],
    principal: Annotated[Principal, Depends(get_principal)],
) -> SecretWriteResponse:
    await require_permission(
        session,
        state,
        principal,
        "write",
        action="secret.write",
        resource=payload.path,
        path=payload.path,
    )
    secret, version = await _secret_service(state).write(
        session,
        path=payload.path,
        value=payload.value,
        tags=payload.tags,
        actor=principal.actor_id,
    )
    await append_audit(
        session,
        action="secret.write",
        actor=principal.actor_id,
        resource=payload.path,
        outcome="allow",
        details={"version": version.version, "kek_version": version.kek_version},
    )
    await session.commit()
    state.metrics.inc_writes()
    return SecretWriteResponse(
        path=secret.path,
        version=version.version,
        tags=secret.tags,
        created_at=version.created_at,
    )


@router.get("/api/secrets", response_model=list[SecretMetadata], tags=["secrets"])
async def list_secrets(
    session: Annotated[AsyncSession, Depends(get_session)],
    state: Annotated[AppState, Depends(get_state)],
    principal: Annotated[Principal, Depends(get_principal)],
    prefix: str = Query(default="*"),
) -> list[SecretMetadata]:
    await require_permission(
        session, state, principal, "read", action="secret.list", resource=prefix
    )
    try:
        normalized = "*" if prefix in {"", "*"} else normalize_path(prefix.rstrip("/"))
    except PathError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    secrets = await _secret_service(state).list_secrets(
        session, prefix=principal.namespace_prefix if normalized == "*" else normalized
    )
    visible = [item for item in secrets if principal.can_access(item.path)]
    await append_audit(
        session,
        action="secret.list",
        actor=principal.actor_id,
        resource=normalized,
        outcome="allow",
        details={"count": len(visible)},
    )
    await session.commit()
    return [_metadata(item) for item in visible]


@router.get("/api/secrets/value", response_model=SecretReadResponse, tags=["secrets"])
async def read_secret(
    session: Annotated[AsyncSession, Depends(get_session)],
    state: Annotated[AppState, Depends(get_state)],
    principal: Annotated[Principal, Depends(get_principal)],
    path: str = Query(...),
    version: int | None = Query(default=None, ge=1),
) -> SecretReadResponse:
    normalized = _normalize_query_path(path)
    await require_permission(
        session,
        state,
        principal,
        "read",
        action="secret.read",
        resource=normalized,
        path=normalized,
    )
    try:
        secret, record, value = await _secret_service(state).read(
            session, path=normalized, version=version
        )
    except SecretNotFoundError as exc:
        await append_audit(
            session,
            action="secret.read",
            actor=principal.actor_id,
            resource=normalized,
            outcome="deny",
            details={"reason": "not_found"},
        )
        await session.commit()
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    await append_audit(
        session,
        action="secret.read",
        actor=principal.actor_id,
        resource=normalized,
        outcome="allow",
        details={"version": record.version},
    )
    await session.commit()
    state.metrics.inc_reads()
    return SecretReadResponse(
        path=secret.path,
        current_version=secret.current_version,
        tags=secret.tags,
        deleted=False,
        created_at=secret.created_at,
        updated_at=secret.updated_at,
        version=record.version,
        value=value,
    )


@router.get("/api/secrets/versions", response_model=list[SecretVersionInfo], tags=["secrets"])
async def list_secret_versions(
    session: Annotated[AsyncSession, Depends(get_session)],
    state: Annotated[AppState, Depends(get_state)],
    principal: Annotated[Principal, Depends(get_principal)],
    path: str = Query(...),
) -> list[SecretVersionInfo]:
    normalized = _normalize_query_path(path)
    await require_permission(
        session,
        state,
        principal,
        "read",
        action="secret.versions",
        resource=normalized,
        path=normalized,
    )
    try:
        versions = await _secret_service(state).list_versions(session, normalized)
    except SecretNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    await append_audit(
        session,
        action="secret.versions",
        actor=principal.actor_id,
        resource=normalized,
        outcome="allow",
        details={"count": len(versions)},
    )
    await session.commit()
    return [
        SecretVersionInfo(
            version=item.version,
            kek_version=item.kek_version,
            created_at=item.created_at,
            created_by=item.created_by,
        )
        for item in versions
    ]


@router.post("/api/secrets/rollback", response_model=SecretWriteResponse, tags=["secrets"])
async def rollback_secret(
    payload: SecretRollbackRequest,
    session: Annotated[AsyncSession, Depends(get_session)],
    state: Annotated[AppState, Depends(get_state)],
    principal: Annotated[Principal, Depends(get_principal)],
) -> SecretWriteResponse:
    await require_permission(
        session,
        state,
        principal,
        "write",
        action="secret.rollback",
        resource=payload.path,
        path=payload.path,
    )
    try:
        secret, version = await _secret_service(state).rollback(
            session, path=payload.path, version=payload.version, actor=principal.actor_id
        )
    except SecretNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    await append_audit(
        session,
        action="secret.rollback",
        actor=principal.actor_id,
        resource=payload.path,
        outcome="allow",
        details={"from_version": payload.version, "to_version": version.version},
    )
    await session.commit()
    state.metrics.inc_writes()
    return SecretWriteResponse(
        path=secret.path,
        version=version.version,
        tags=secret.tags,
        created_at=version.created_at,
    )


@router.patch("/api/secrets/tags", response_model=SecretMetadata, tags=["secrets"])
async def update_secret_tags(
    payload: SecretTagsRequest,
    session: Annotated[AsyncSession, Depends(get_session)],
    state: Annotated[AppState, Depends(get_state)],
    principal: Annotated[Principal, Depends(get_principal)],
) -> SecretMetadata:
    await require_permission(
        session,
        state,
        principal,
        "write",
        action="secret.tags",
        resource=payload.path,
        path=payload.path,
    )
    try:
        secret = await _secret_service(state).update_tags(
            session, path=payload.path, tags=payload.tags
        )
    except SecretNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    await append_audit(
        session,
        action="secret.tags",
        actor=principal.actor_id,
        resource=payload.path,
        outcome="allow",
        details={"tag_keys": sorted(payload.tags)},
    )
    await session.commit()
    return _metadata(secret)


@router.delete("/api/secrets", response_model=SecretMetadata, tags=["secrets"])
async def delete_secret(
    session: Annotated[AsyncSession, Depends(get_session)],
    state: Annotated[AppState, Depends(get_state)],
    principal: Annotated[Principal, Depends(get_principal)],
    path: str = Query(...),
) -> SecretMetadata:
    normalized = _normalize_query_path(path)
    await require_permission(
        session,
        state,
        principal,
        "write",
        action="secret.delete",
        resource=normalized,
        path=normalized,
    )
    try:
        secret = await _secret_service(state).soft_delete(session, normalized)
    except SecretNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    await append_audit(
        session,
        action="secret.delete",
        actor=principal.actor_id,
        resource=normalized,
        outcome="allow",
        details={"current_version": secret.current_version},
    )
    await session.commit()
    return _metadata(secret)


@router.post(
    "/api/leases",
    response_model=LeaseCreatedResponse,
    status_code=status.HTTP_201_CREATED,
    tags=["leases"],
)
async def create_lease(
    payload: LeaseCreateRequest,
    session: Annotated[AsyncSession, Depends(get_session)],
    state: Annotated[AppState, Depends(get_state)],
    principal: Annotated[Principal, Depends(get_principal)],
) -> LeaseCreatedResponse:
    await require_permission(
        session, state, principal, "admin", action="lease.grant", resource=payload.namespace_prefix
    )
    try:
        lease, token = await LeaseService(state.settings).create(
            session,
            namespace_prefix=payload.namespace_prefix,
            permissions=list(payload.permissions),
            ttl_seconds=payload.ttl_seconds,
            actor=principal.actor_id,
        )
    except LeaseError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    await append_audit(
        session,
        action="lease.grant",
        actor=principal.actor_id,
        resource=lease.id,
        outcome="allow",
        details={
            "namespace_prefix": lease.namespace_prefix,
            "permissions": lease.permissions,
        },
    )
    await session.commit()
    state.metrics.inc_lease_grants()
    return LeaseCreatedResponse(
        id=lease.id,
        token=token,
        namespace_prefix=lease.namespace_prefix,
        permissions=list(lease.permissions),
        expires_at=lease.expires_at,
        created_at=lease.created_at,
    )


@router.get("/api/leases", response_model=list[LeaseResponse], tags=["leases"])
async def list_leases(
    session: Annotated[AsyncSession, Depends(get_session)],
    state: Annotated[AppState, Depends(get_state)],
    principal: Annotated[Principal, Depends(get_principal)],
) -> list[LeaseResponse]:
    await require_permission(
        session, state, principal, "admin", action="lease.list", resource="leases"
    )
    leases = await LeaseService(state.settings).list_leases(session)
    await session.commit()
    return [_lease_response(item) for item in leases]


@router.get("/api/leases/{lease_id}", response_model=LeaseResponse, tags=["leases"])
async def get_lease(
    lease_id: str,
    session: Annotated[AsyncSession, Depends(get_session)],
    state: Annotated[AppState, Depends(get_state)],
    principal: Annotated[Principal, Depends(get_principal)],
) -> LeaseResponse:
    if not principal.has("admin") and principal.lease_id != lease_id:
        await deny(
            session,
            state,
            principal,
            action="lease.read",
            resource=lease_id,
            reason="missing admin permission",
        )
    try:
        lease = await LeaseService(state.settings).get(session, lease_id)
    except LeaseNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    return _lease_response(lease)


@router.post("/api/leases/{lease_id}/renew", response_model=LeaseResponse, tags=["leases"])
async def renew_lease(
    lease_id: str,
    session: Annotated[AsyncSession, Depends(get_session)],
    state: Annotated[AppState, Depends(get_state)],
    principal: Annotated[Principal, Depends(get_principal)],
    payload: LeaseRenewRequest | None = None,
) -> LeaseResponse:
    if not principal.has("admin") and principal.lease_id != lease_id:
        await deny(
            session,
            state,
            principal,
            action="lease.renew",
            resource=lease_id,
            reason="missing admin permission",
        )
    ttl = payload.ttl_seconds if payload is not None else None
    try:
        lease = await LeaseService(state.settings).renew(session, lease_id, ttl)
    except LeaseNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except LeaseError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    await append_audit(
        session,
        action="lease.renew",
        actor=principal.actor_id,
        resource=lease_id,
        outcome="allow",
        details={"expires_at": lease.expires_at.isoformat()},
    )
    await session.commit()
    return _lease_response(lease)


@router.delete("/api/leases/{lease_id}", response_model=LeaseResponse, tags=["leases"])
async def revoke_lease(
    lease_id: str,
    session: Annotated[AsyncSession, Depends(get_session)],
    state: Annotated[AppState, Depends(get_state)],
    principal: Annotated[Principal, Depends(get_principal)],
) -> LeaseResponse:
    if not principal.has("admin") and principal.lease_id != lease_id:
        await deny(
            session,
            state,
            principal,
            action="lease.revoke",
            resource=lease_id,
            reason="missing admin permission",
        )
    try:
        lease = await LeaseService(state.settings).revoke(session, lease_id)
    except LeaseNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    await append_audit(
        session,
        action="lease.revoke",
        actor=principal.actor_id,
        resource=lease_id,
        outcome="allow",
        details={},
    )
    await session.commit()
    state.metrics.inc_lease_revocations()
    return _lease_response(lease)


@router.get("/api/keys", response_model=KeyStatusResponse, tags=["keys"])
async def key_status(
    session: Annotated[AsyncSession, Depends(get_session)],
    state: Annotated[AppState, Depends(get_state)],
    principal: Annotated[Principal, Depends(get_principal)],
) -> KeyStatusResponse:
    await require_permission(
        session, state, principal, "rotate", action="keys.status", resource="keys"
    )
    active, versions, count = await KeyService(state.master_key).status(session)
    return KeyStatusResponse(
        active_kek_version=active, kek_versions=versions, secret_versions=count
    )


@router.post("/api/keys/rotate", response_model=RotationReportResponse, tags=["keys"])
async def rotate_keys(
    session: Annotated[AsyncSession, Depends(get_session)],
    state: Annotated[AppState, Depends(get_state)],
    principal: Annotated[Principal, Depends(get_principal)],
) -> RotationReportResponse:
    await require_permission(
        session, state, principal, "rotate", action="keys.rotate", resource="keys"
    )
    async with state.rotation_lock:
        report = await KeyService(state.master_key).rotate(session, actor=principal.actor_id)
        await append_audit(
            session,
            action="keys.rotate",
            actor=principal.actor_id,
            resource="keys",
            outcome="allow",
            details={
                "from_kek_version": report.from_kek_version,
                "to_kek_version": report.to_kek_version,
                "rewrapped_count": report.rewrapped_count,
            },
        )
        await session.commit()
    state.metrics.inc_rotations()
    return _rotation_response(report)


@router.get("/api/keys/rotations", response_model=list[RotationReportResponse], tags=["keys"])
async def list_rotations(
    session: Annotated[AsyncSession, Depends(get_session)],
    state: Annotated[AppState, Depends(get_state)],
    principal: Annotated[Principal, Depends(get_principal)],
) -> list[RotationReportResponse]:
    await require_permission(
        session, state, principal, "rotate", action="keys.rotations", resource="keys"
    )
    reports = await KeyService(state.master_key).list_reports(session)
    return [_rotation_response(item) for item in reports]


@router.get("/api/audit", response_model=list[AuditEntryResponse], tags=["audit"])
async def get_audit(
    session: Annotated[AsyncSession, Depends(get_session)],
    state: Annotated[AppState, Depends(get_state)],
    principal: Annotated[Principal, Depends(get_principal)],
    limit: int = Query(default=100, ge=1, le=1000),
    offset: int = Query(default=0, ge=0),
) -> list[AuditEntryResponse]:
    await require_permission(
        session, state, principal, "admin", action="audit.read", resource="audit"
    )
    entries = await list_audit(session, limit=limit, offset=offset)
    return [
        AuditEntryResponse(
            seq=item.seq,
            prev_hash=item.prev_hash,
            entry_hash=item.entry_hash,
            action=item.action,
            actor=item.actor,
            resource=item.resource,
            outcome=item.outcome,
            details=item.details,
            created_at=item.created_at,
        )
        for item in entries
    ]


@router.get("/api/audit/verify", response_model=AuditVerifyResponse, tags=["audit"])
async def verify_audit(
    session: Annotated[AsyncSession, Depends(get_session)],
    state: Annotated[AppState, Depends(get_state)],
    principal: Annotated[Principal, Depends(get_principal)],
) -> AuditVerifyResponse:
    await require_permission(
        session, state, principal, "admin", action="audit.verify", resource="audit"
    )
    result = await verify_chain(session)
    return AuditVerifyResponse(
        valid=bool(result["valid"]),
        checked=int(result["checked"]),
        head_hash=result.get("head_hash"),
        broken_at=result.get("broken_at"),
        reason=result.get("reason"),
    )
