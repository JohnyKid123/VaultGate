"""FastAPI application factory and process entrypoint."""

from __future__ import annotations

import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI

from vaultgate.api import router
from vaultgate.config import Settings, resolve_bootstrap_token, resolve_master_key
from vaultgate.db import create_engine, create_session_factory, init_db
from vaultgate.deps import AppState
from vaultgate.keyring import initialize_keyring
from vaultgate.metrics import Metrics

logger = logging.getLogger("vaultgate")


def configure_logging(level: str) -> None:
    logging.basicConfig(
        level=getattr(logging, level.upper(), logging.INFO),
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    settings: Settings = app.state.settings
    master_key: bytes = app.state.master_key
    engine = create_engine(settings.database_url)
    session_factory = create_session_factory(engine)
    await init_db(engine)
    async with session_factory() as session:
        await initialize_keyring(session, master_key)
        await session.commit()
    app.state.engine = engine
    app.state.vaultgate = AppState(
        session_factory=session_factory,
        bootstrap_token=app.state.bootstrap_token,
        metrics=Metrics(),
        master_key=master_key,
        settings=settings,
    )
    logger.info("VaultGate started with database %s", settings.database_url.split("://", 1)[0])
    try:
        yield
    finally:
        await engine.dispose()


def create_app(settings: Settings | None = None) -> FastAPI:
    resolved = settings or Settings()
    configure_logging(resolved.log_level)
    master_key = resolve_master_key(resolved)
    bootstrap_token = resolve_bootstrap_token(resolved)

    app = FastAPI(
        title="VaultGate",
        description=(
            "Envelope-encrypted secrets and key rotation service with AES-256-GCM, "
            "versioned secrets, scoped TTL leases, and a hash-chained audit log."
        ),
        version="1.0.0",
        lifespan=lifespan,
    )
    app.state.settings = resolved
    app.state.master_key = master_key
    app.state.bootstrap_token = bootstrap_token
    app.include_router(router)
    return app


def run() -> None:
    import uvicorn

    settings = Settings()
    uvicorn.run(
        "vaultgate.main:create_app",
        factory=True,
        host=settings.host,
        port=settings.port,
        log_level=settings.log_level.lower(),
    )
