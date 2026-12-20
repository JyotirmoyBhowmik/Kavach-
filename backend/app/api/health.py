from __future__ import annotations

from uuid import UUID

from fastapi import APIRouter, Depends, Response
from fastapi.responses import PlainTextResponse

from app.core.config import Settings, get_settings
from app.core.database import get_engine
from app.core.errors import ErrorEnvelope
from app.core.redis import get_redis_client
from app.core.security import Principal, Role, require_roles
from app.repositories.health_repository import HealthRepository
from app.schemas.health import (
    HealthResponse,
    LivenessResponse,
    OrganizationStatusResponse,
    ReadinessResponse,
)
from app.services.health_service import HealthService

probe_router = APIRouter(tags=["probes"])
system_v1_router = APIRouter(prefix="/system", tags=["system"])


def get_health_service(settings: Settings = Depends(get_settings)) -> HealthService:
    repository = HealthRepository(
        db_engine=get_engine(),
        redis_client=get_redis_client(settings),
        timeout_seconds=settings.readiness_timeout_seconds,
    )
    return HealthService(repository=repository, settings=settings)


@probe_router.get(
    "/live",
    response_model=LivenessResponse,
    summary="Liveness probe (zero-dependency)",
    description="Confirms the FastAPI process is alive without waking Neon compute or hitting Redis.",
)
async def liveness_check(
    response: Response,
    service: HealthService = Depends(get_health_service),
) -> LivenessResponse:
    response.headers["Cache-Control"] = "no-store"
    return service.get_liveness()


_SECURITY_TXT_BODY = (
    "Contact: mailto:security@kavach.jyotirmoyb.com\n"
    "Expires: 2027-12-20T00:00:00.000Z\n"
    "Preferred-Languages: en\n"
    "Canonical: https://api.kavach.jyotirmoyb.com/.well-known/security.txt\n"
    "Policy: https://kavach.jyotirmoyb.com/.well-known/vulnerability-disclosure\n"
)


@probe_router.get(
    "/.well-known/security.txt",
    response_class=PlainTextResponse,
    include_in_schema=False,
)
async def security_txt() -> PlainTextResponse:
    return PlainTextResponse(
        content=_SECURITY_TXT_BODY,
        media_type="text/plain; charset=utf-8",
        headers={"Cache-Control": "public, max-age=3600"},
    )


@probe_router.get(
    "/health",
    response_model=HealthResponse,
    responses={503: {"model": ErrorEnvelope, "description": "Database unavailable"}},
    summary="Health probe (verifies PostgreSQL quickly)",
    description=(
        "Executes a fast bounded PostgreSQL query and returns 200 OK when the API "
        "and database are healthy, even if Redis is briefly unreachable."
    ),
)
async def health_check(
    response: Response,
    service: HealthService = Depends(get_health_service),
) -> HealthResponse:
    response.headers["Cache-Control"] = "no-store"
    return await service.get_health()


@probe_router.get(
    "/ready",
    response_model=ReadinessResponse,
    responses={503: {"model": ErrorEnvelope, "description": "Backing dependency unavailable"}},
    summary="Readiness probe",
    description="Verifies PostgreSQL and Redis connectivity.",
)
async def readiness_check(
    response: Response,
    service: HealthService = Depends(get_health_service),
) -> ReadinessResponse:
    response.headers["Cache-Control"] = "no-store"
    return await service.get_readiness(raise_on_degraded=True)


@system_v1_router.get(
    "/organizations/{organization_id}/status",
    response_model=OrganizationStatusResponse,
    responses={
        401: {"model": ErrorEnvelope, "description": "Authentication required"},
        403: {"model": ErrorEnvelope, "description": "Forbidden by RBAC or tenant isolation"},
        422: {"model": ErrorEnvelope, "description": "Validation error"},
    },
    summary="Tenant-scoped system status",
    description=(
        "Returns readiness diagnostics scoped to an organization. "
        "Enforces RBAC (admin, analyst, auditor) and object-level tenant authorization."
    ),
)
async def organization_system_status(
    organization_id: UUID,
    principal: Principal = Depends(require_roles(Role.ADMIN, Role.ANALYST, Role.AUDITOR)),
    service: HealthService = Depends(get_health_service),
) -> OrganizationStatusResponse:
    return await service.get_organization_status(
        organization_id=organization_id,
        principal=principal,
    )
