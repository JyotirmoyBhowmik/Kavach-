"""FastAPI routes for the first-run onboarding wizard, demo tenants, and TTFV metrics."""

from __future__ import annotations

from uuid import UUID

from fastapi import APIRouter, Depends, Request, Response, status
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.database import get_db_session, get_tenant_db_session
from app.core.errors import ErrorEnvelope
from app.core.security import Principal, Role, require_role
from app.schemas.onboarding import (
    DemoTenantResponse,
    OnboardingStatusResponse,
    PlatformOnboardingMetricsResponse,
)
from app.services.onboarding_service import (
    create_synthetic_demo_tenant,
    delete_synthetic_demo_tenant,
    get_onboarding_status,
    list_platform_onboarding_metrics,
)

onboarding_v1_router = APIRouter(tags=["onboarding"])


@onboarding_v1_router.get(
    "/onboarding/status",
    operation_id="getOnboardingStatus",
    response_model=OnboardingStatusResponse,
    responses={401: {"model": ErrorEnvelope}, 403: {"model": ErrorEnvelope}},
    summary="Return live onboarding wizard steps, KB readiness gate, and agent install commands",
)
async def onboarding_status(
    request: Request,
    principal: Principal = Depends(
        require_role(
            Role.PLATFORM_ADMIN,
            Role.TENANT_ADMIN,
            Role.ANALYST,
            Role.AUDITOR,
        )
    ),
    session: AsyncSession = Depends(get_tenant_db_session),
) -> OnboardingStatusResponse:
    origin = str(request.base_url).rstrip("/")
    return await get_onboarding_status(
        session=session,
        tenant_id=principal.tenant_id,
        api_origin=origin,
    )


@onboarding_v1_router.post(
    "/onboarding/demo-tenant",
    operation_id="createDemoTenant",
    response_model=DemoTenantResponse,
    status_code=status.HTTP_201_CREATED,
    responses={401: {"model": ErrorEnvelope}, 403: {"model": ErrorEnvelope}},
    summary="Create an isolated, clearly labelled synthetic demo tenant for sales calls",
)
async def create_demo_tenant(
    _principal: Principal = Depends(require_role(Role.PLATFORM_ADMIN)),
    session: AsyncSession = Depends(get_db_session),
) -> DemoTenantResponse:
    res = await create_synthetic_demo_tenant(session=session)
    await session.commit()
    return res


@onboarding_v1_router.delete(
    "/onboarding/demo-tenant/{tenant_id}",
    operation_id="deleteDemoTenant",
    status_code=status.HTTP_204_NO_CONTENT,
    responses={
        401: {"model": ErrorEnvelope},
        403: {"model": ErrorEnvelope},
        404: {"model": ErrorEnvelope},
        409: {"model": ErrorEnvelope},
    },
    summary="Delete a synthetic demo tenant (refuses to delete real customer tenants)",
)
async def delete_demo_tenant(
    tenant_id: UUID,
    _principal: Principal = Depends(require_role(Role.PLATFORM_ADMIN)),
    session: AsyncSession = Depends(get_db_session),
) -> Response:
    await delete_synthetic_demo_tenant(session=session, tenant_id=tenant_id)
    await session.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@onboarding_v1_router.get(
    "/platform/onboarding-metrics",
    operation_id="getPlatformOnboardingMetrics",
    response_model=PlatformOnboardingMetricsResponse,
    responses={401: {"model": ErrorEnvelope}, 403: {"model": ErrorEnvelope}},
    summary="Privacy-respecting per-tenant time-to-first-agent/finding/closed-finding metrics",
)
async def platform_onboarding_metrics(
    _principal: Principal = Depends(require_role(Role.PLATFORM_ADMIN)),
    session: AsyncSession = Depends(get_db_session),
) -> PlatformOnboardingMetricsResponse:
    return await list_platform_onboarding_metrics(session=session)
