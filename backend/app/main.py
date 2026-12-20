from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api.agents import agent_machine_v1_router
from app.api.health import probe_router
from app.api.internal_jobs import internal_jobs_router
from app.api.metrics import metrics_router
from app.api.v1.router import api_v1_router
from app.core.config import Settings, get_settings
from app.core.database import dispose_engine, get_session_factory, set_rls_context
from app.core.errors import register_exception_handlers
from app.core.logging import configure_logging
from app.core.middleware import (
    API_VERSION_HEADER,
    ApiVersionMiddleware,
    RequestBodyLimitMiddleware,
    RequestContextLoggingMiddleware,
    SecurityHeadersMiddleware,
    UnhandledExceptionMiddleware,
)
from app.core.observability import init_sentry
from app.core.openapi import OPENAPI_TAGS, configure_openapi, generate_stable_operation_id
from app.core.redis import close_redis_client
from app.core.security import AuditDenialCallback, get_denial_audit_recorder
from app.core.tracing import init_opentelemetry
from app.repositories.audit_repository import AuditRepository


@asynccontextmanager
async def _lifespan(_app: FastAPI) -> AsyncIterator[None]:
    yield
    await close_redis_client()
    await dispose_engine()


def _build_db_denial_recorder() -> AuditDenialCallback:
    async def _record(**kwargs: Any) -> None:
        tenant_id = kwargs.get("tenant_id") or kwargs.get("organization_id")
        session_factory = get_session_factory()
        async with session_factory() as session:
            if tenant_id is not None:
                await set_rls_context(session, tenant_id=tenant_id)
            repo = AuditRepository(session)
            await repo.create_event(**kwargs)
            await session.commit()

    return _record


def create_app(settings: Settings | None = None) -> FastAPI:
    """Application factory constructing a fully configured Kavach FastAPI instance."""
    cfg = settings or get_settings()
    configure_logging(cfg.log_level, service=cfg.app_name, environment=cfg.app_env)
    init_sentry(cfg)

    expose_docs = cfg.app_env != "production" or cfg.enable_api_docs
    application = FastAPI(
        title=f"{cfg.app_name} API",
        version=cfg.app_version,
        openapi_url=f"{cfg.api_v1_prefix}/openapi.json" if expose_docs else None,
        docs_url=f"{cfg.api_v1_prefix}/docs" if expose_docs else None,
        redoc_url=f"{cfg.api_v1_prefix}/redoc" if expose_docs else None,
        openapi_tags=OPENAPI_TAGS,
        generate_unique_id_function=generate_stable_operation_id,
        lifespan=_lifespan,
    )

    # Starlette executes the last-added middleware outermost:
    # RequestContextLogging -> SecurityHeaders -> CORS -> RequestBodyLimit -> ApiVersion -> UnhandledException -> routes.
    # This ensures preflight OPTIONS, 413 body rejections, and 500 error responses carry security + CORS + request_id headers.
    application.add_middleware(UnhandledExceptionMiddleware)
    application.add_middleware(ApiVersionMiddleware, api_version=cfg.api_version)
    application.add_middleware(
        RequestBodyLimitMiddleware,
        default_max_bytes=cfg.max_request_body_bytes,
        upload_max_bytes=cfg.max_upload_request_body_bytes,
    )
    application.add_middleware(
        CORSMiddleware,
        allow_origins=cfg.cors_origins,
        allow_credentials=True,
        allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=[
            "Accept",
            "Authorization",
            "Content-Type",
            "If-None-Match",
            "X-API-Key",
            "X-CSRF-Token",
            "X-Request-ID",
            "X-Requested-With",
            "X-Client-Type",
            "X-Device-Name",
            "X-Device-OS",
            "X-App-Version",
            "X-Client-Cert-SHA256",
            "X-Kavach-Agent-Id",
            "Idempotency-Key",
            "Content-Encoding",
        ],
        expose_headers=[
            "ETag",
            "Content-Disposition",
            "X-Content-SHA256",
            "X-Assessment-Snapshot-SHA256",
            API_VERSION_HEADER,
            "Deprecation",
            "Sunset",
            "Link",
            "X-Request-ID",
            "Retry-After",
        ],
        max_age=600,
    )
    application.add_middleware(SecurityHeadersMiddleware)
    application.add_middleware(RequestContextLoggingMiddleware)

    register_exception_handlers(application)

    application.dependency_overrides[get_denial_audit_recorder] = _build_db_denial_recorder

    application.include_router(probe_router)
    application.include_router(metrics_router)
    application.include_router(internal_jobs_router)
    application.include_router(agent_machine_v1_router)
    application.include_router(api_v1_router, prefix=cfg.api_v1_prefix)
    init_opentelemetry(cfg, application)
    if expose_docs:
        configure_openapi(application, cfg)

    return application


app = create_app()
