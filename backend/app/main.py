from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any

from fastapi import FastAPI, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from starlette.middleware.base import BaseHTTPMiddleware

from app.api.agents import agent_machine_v1_router
from app.api.health import probe_router
from app.api.internal_jobs import internal_jobs_router
from app.api.metrics import metrics_router
from app.api.v1.router import api_v1_router
from app.core.config import Settings, get_settings
from app.core.database import dispose_engine, get_session_factory, set_rls_context
from app.core.errors import register_exception_handlers
from app.core.logging import configure_logging, request_id_ctx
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
from app.core.security import AuditDenialCallback, Principal, get_denial_audit_recorder
from app.core.tracing import init_opentelemetry
from app.models.platform import PlatformAuditLog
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


async def _record_acting_request_dual_audit(
    *,
    principal: Principal,
    method: str,
    path: str,
    status_code: int,
    ip_address: str | None,
    req_id: str | None,
) -> None:
    """Persist every request executed while acting into BOTH target tenant audit_logs and platform_audit_logs."""
    outcome = (
        "success" if status_code < 400 else ("denied" if status_code in (401, 403) else "failure")
    )
    target_id = f"{method} {path}"[:64]
    session_factory = get_session_factory()

    async with session_factory() as tenant_session:
        await set_rls_context(tenant_session, tenant_id=principal.tenant_id, bypass_rls=False)
        audit_repo = AuditRepository(tenant_session)
        await audit_repo.create_event(
            tenant_id=principal.tenant_id,
            actor_user_id=None,
            actor_email=principal.email,
            action="platform.act_as.request",
            target_type="acting_session",
            target_id=target_id,
            request_id=req_id,
            ip_address=ip_address,
            outcome=outcome,
            details={
                "acting_actor_user_id": str(principal.user_id),
                "acting_actor_email": principal.email,
                "acting_session_id": str(principal.acting_session_id),
                "target_tenant_id": str(principal.tenant_id),
                "reason": principal.acting_reason,
                "read_only": principal.acting_read_only,
                "http_method": method,
                "http_path": path,
                "status_code": status_code,
            },
        )
        await tenant_session.commit()

    async with session_factory() as platform_session:
        await set_rls_context(
            platform_session,
            tenant_id=principal.home_tenant_id,
            bypass_rls=True,
        )
        platform_session.add(
            PlatformAuditLog(
                actor_user_id=principal.user_id,
                actor_email=principal.email,
                target_tenant_id=principal.tenant_id,
                acting_session_id=principal.acting_session_id,
                action="platform.act_as.request",
                target_type="acting_session",
                target_id=f"{method} {path}"[:128],
                reason=principal.acting_reason,
                read_only=principal.acting_read_only,
                http_method=method[:16],
                http_path=path[:255],
                request_id=req_id,
                ip_address=ip_address,
                outcome=outcome,
                details={"status_code": status_code},
            )
        )
        await platform_session.commit()


class ActingAuditMiddleware(BaseHTTPMiddleware):
    """Records every API request executed under a platform_admin acting session in both audit logs."""

    async def dispatch(self, request: Request, call_next: Any) -> Response:
        response = await call_next(request)
        principal = getattr(request.state, "principal", None)
        if (
            isinstance(principal, Principal)
            and principal.is_acting
            and not request.url.path.rstrip("/").startswith("/api/v1/platform/act-as")
        ):
            recorder = getattr(
                request.app.state,
                "acting_audit_recorder",
                _record_acting_request_dual_audit,
            )
            await recorder(
                principal=principal,
                method=request.method.upper(),
                path=request.url.path,
                status_code=response.status_code,
                ip_address=request.client.host if request.client else None,
                req_id=request_id_ctx.get(),
            )
        return response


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
    # RequestContextLogging -> SecurityHeaders -> CORS -> UnhandledException -> RequestBodyLimit -> ApiVersion -> ActingAudit -> routes.
    # This ensures preflight OPTIONS, 413 body rejections, ActingAudit failures, and 500 error responses carry security + CORS + request_id headers.
    application.add_middleware(ActingAuditMiddleware)
    application.add_middleware(ApiVersionMiddleware, api_version=cfg.api_version)
    application.add_middleware(
        RequestBodyLimitMiddleware,
        default_max_bytes=cfg.max_request_body_bytes,
        upload_max_bytes=cfg.max_upload_request_body_bytes,
    )
    application.add_middleware(UnhandledExceptionMiddleware)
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
            "X-Kavach-Acting-Token",
            "X-Kavach-Acting-Tenant",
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
