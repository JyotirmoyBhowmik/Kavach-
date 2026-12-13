from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api.health import probe_router
from app.api.v1.router import api_v1_router
from app.core.config import Settings, get_settings
from app.core.database import dispose_engine, get_session_factory
from app.core.errors import register_exception_handlers
from app.core.logging import configure_logging
from app.core.middleware import RequestContextLoggingMiddleware, SecurityHeadersMiddleware
from app.core.redis import close_redis_client
from app.core.security import AuditDenialCallback, get_denial_audit_recorder
from app.repositories.audit_repository import AuditRepository


@asynccontextmanager
async def _lifespan(_app: FastAPI) -> AsyncIterator[None]:
    yield
    await close_redis_client()
    await dispose_engine()


def _build_db_denial_recorder() -> AuditDenialCallback:
    async def _record(**kwargs: Any) -> None:
        session_factory = get_session_factory()
        async with session_factory() as session:
            repo = AuditRepository(session)
            await repo.create_event(**kwargs)
            await session.commit()

    return _record


def create_app(settings: Settings | None = None) -> FastAPI:
    """Application factory constructing a fully configured Kavach FastAPI instance."""
    cfg = settings or get_settings()
    configure_logging(cfg.log_level)

    application = FastAPI(
        title=f"{cfg.app_name} API",
        version=cfg.app_version,
        openapi_url=f"{cfg.api_v1_prefix}/openapi.json",
        docs_url=f"{cfg.api_v1_prefix}/docs",
        redoc_url=f"{cfg.api_v1_prefix}/redoc",
        lifespan=_lifespan,
    )

    application.add_middleware(
        CORSMiddleware,
        allow_origins=cfg.cors_origins,
        allow_credentials=True,
        allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type", "X-Request-ID", "X-Requested-With"],
        expose_headers=["X-Request-ID", "Retry-After"],
    )
    application.add_middleware(SecurityHeadersMiddleware)
    application.add_middleware(RequestContextLoggingMiddleware)

    register_exception_handlers(application)

    application.dependency_overrides[get_denial_audit_recorder] = _build_db_denial_recorder

    application.include_router(probe_router)
    application.include_router(api_v1_router, prefix=cfg.api_v1_prefix)

    return application


app = create_app()
