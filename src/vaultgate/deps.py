"""FastAPI dependencies for settings, sessions, and authenticated principals."""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator
from typing import Annotated, cast

from fastapi import Depends, Header, HTTPException, Request, status
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from vaultgate.audit import append_audit
from vaultgate.auth import Principal, authenticate, extract_bearer
from vaultgate.config import Settings
from vaultgate.metrics import Metrics


class AppState:
    def __init__(
        self,
        *,
        session_factory: async_sessionmaker[AsyncSession],
        bootstrap_token: str,
        metrics: Metrics,
        master_key: bytes,
        settings: Settings,
    ) -> None:
        self.session_factory = session_factory
        self.bootstrap_token = bootstrap_token
        self.metrics = metrics
        self.master_key = master_key
        self.settings = settings
        self.rotation_lock = asyncio.Lock()
        self.audit_lock = asyncio.Lock()


def get_state(request: Request) -> AppState:
    return cast(AppState, request.app.state.vaultgate)


async def get_session(
    state: Annotated[AppState, Depends(get_state)],
) -> AsyncIterator[AsyncSession]:
    async with state.session_factory() as session:
        yield session


async def get_principal(
    request: Request,
    session: Annotated[AsyncSession, Depends(get_session)],
    state: Annotated[AppState, Depends(get_state)],
    authorization: Annotated[str | None, Header()] = None,
    x_vaultgate_token: Annotated[str | None, Header()] = None,
) -> Principal:
    token = extract_bearer(authorization, x_vaultgate_token)
    principal = await authenticate(session, token, state.bootstrap_token)
    if principal is None:
        state.metrics.inc_denials()
        await append_audit(
            session,
            action="auth.denied",
            actor="anonymous",
            resource=str(request.url.path),
            outcome="deny",
            details={"reason": "invalid_or_missing_token"},
        )
        await session.commit()
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="invalid or missing credentials",
            headers={"WWW-Authenticate": "Bearer"},
        )
    return principal


async def deny(
    session: AsyncSession,
    state: AppState,
    principal: Principal,
    *,
    action: str,
    resource: str,
    reason: str,
    status_code: int = status.HTTP_403_FORBIDDEN,
) -> None:
    state.metrics.inc_denials()
    await append_audit(
        session,
        action=action,
        actor=principal.actor_id,
        resource=resource,
        outcome="deny",
        details={"reason": reason},
    )
    await session.commit()
    raise HTTPException(status_code=status_code, detail=reason)


async def require_permission(
    session: AsyncSession,
    state: AppState,
    principal: Principal,
    permission: str,
    *,
    action: str,
    resource: str,
    path: str | None = None,
) -> None:
    if path is not None and not principal.can_access(path):
        await deny(
            session,
            state,
            principal,
            action=action,
            resource=resource,
            reason="namespace scope denied",
        )
    if not principal.has(permission):
        await deny(
            session,
            state,
            principal,
            action=action,
            resource=resource,
            reason=f"missing {permission} permission",
        )
