from __future__ import annotations

from typing import Literal
from uuid import UUID

from fastapi import APIRouter, Depends, Query, Request
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.database import get_tenant_db_session
from app.core.errors import ErrorEnvelope
from app.core.rate_limit import extract_client_ip, rate_limit_tenant
from app.core.security import Principal, Role, require_role
from app.repositories.audit_repository import AuditRepository
from app.repositories.rating_repository import RatingRepository
from app.schemas.rating import (
    AssetRatingDetailResponse,
    RatingRecomputeResponse,
    RatingSummaryResponse,
    RatingTrendResponse,
    TenantRatingConfigResponse,
    TenantRatingConfigUpdateRequest,
)
from app.services.rating_service import RatingService

ratings_v1_router = APIRouter(prefix="/ratings", tags=["ratings"])

_READ_ROLES = (
    Role.TENANT_ADMIN,
    Role.AUDITOR,
    Role.EXECUTIVE,
    Role.ANALYST,
    Role.REMEDIATOR,
)


def get_rating_service(
    session: AsyncSession = Depends(get_tenant_db_session),
) -> RatingService:
    return RatingService(
        rating_repo=RatingRepository(session),
        audit_repo=AuditRepository(session),
    )


@ratings_v1_router.get(
    "/config",
    response_model=TenantRatingConfigResponse,
    dependencies=[Depends(rate_limit_tenant("assets_read"))],
    responses={401: {"model": ErrorEnvelope}, 403: {"model": ErrorEnvelope}},
    summary="Read the tenant's security rating weights, diminishing caps, and A-F grade thresholds",
)
async def get_rating_config(
    principal: Principal = Depends(require_role(*_READ_ROLES)),
    service: RatingService = Depends(get_rating_service),
) -> TenantRatingConfigResponse:
    return await service.get_config(principal=principal)


@ratings_v1_router.put(
    "/config",
    response_model=TenantRatingConfigResponse,
    dependencies=[Depends(rate_limit_tenant("assets_write"))],
    responses={
        401: {"model": ErrorEnvelope},
        403: {"model": ErrorEnvelope},
        422: {"model": ErrorEnvelope},
    },
    summary="Update rating weights/thresholds and recompute all asset, group, domain, and tenant ratings (tenant_admin only)",
)
async def update_rating_config(
    payload: TenantRatingConfigUpdateRequest,
    request: Request,
    principal: Principal = Depends(require_role(Role.TENANT_ADMIN)),
    session: AsyncSession = Depends(get_tenant_db_session),
    service: RatingService = Depends(get_rating_service),
) -> TenantRatingConfigResponse:
    result = await service.update_config(
        payload=payload,
        principal=principal,
        ip_address=extract_client_ip(request),
    )
    await session.commit()
    return result


@ratings_v1_router.get(
    "/summary",
    response_model=RatingSummaryResponse,
    dependencies=[Depends(rate_limit_tenant("dashboards_read"))],
    responses={401: {"model": ErrorEnvelope}, 403: {"model": ErrorEnvelope}},
    summary="Get tenant, domain, and group security ratings plus the 90-day daily trend",
)
async def get_rating_summary(
    principal: Principal = Depends(require_role(*_READ_ROLES)),
    session: AsyncSession = Depends(get_tenant_db_session),
    service: RatingService = Depends(get_rating_service),
) -> RatingSummaryResponse:
    result = await service.get_summary(principal=principal)
    await session.commit()
    return result


@ratings_v1_router.get(
    "/assets/{asset_id}",
    response_model=AssetRatingDetailResponse,
    dependencies=[Depends(rate_limit_tenant("assets_read"))],
    responses={
        401: {"model": ErrorEnvelope},
        403: {"model": ErrorEnvelope},
        404: {"model": ErrorEnvelope},
    },
    summary="Get 0-100 posture rating, A-F grade, and contribution breakdown for a single asset",
)
async def get_asset_rating(
    asset_id: UUID,
    request: Request,
    principal: Principal = Depends(require_role(*_READ_ROLES)),
    session: AsyncSession = Depends(get_tenant_db_session),
    service: RatingService = Depends(get_rating_service),
) -> AssetRatingDetailResponse:
    result = await service.get_asset_rating(
        asset_id=asset_id,
        principal=principal,
        ip_address=extract_client_ip(request),
    )
    await session.commit()
    return result


@ratings_v1_router.get(
    "/trends",
    response_model=RatingTrendResponse,
    dependencies=[Depends(rate_limit_tenant("dashboards_read"))],
    responses={401: {"model": ErrorEnvelope}, 403: {"model": ErrorEnvelope}},
    summary="Get daily 30-day or 90-day rating trend snapshots for tenant, domain, or group scope",
)
async def get_rating_trends(
    scope_type: Literal["tenant", "domain", "group"] = Query(default="tenant"),
    scope_id: UUID | None = Query(default=None),
    days: int = Query(default=90, ge=7, le=365),
    principal: Principal = Depends(require_role(*_READ_ROLES)),
    service: RatingService = Depends(get_rating_service),
) -> RatingTrendResponse:
    return await service.get_trend(
        principal=principal,
        scope_type=scope_type,
        scope_id=scope_id,
        days=days,
    )


@ratings_v1_router.post(
    "/recompute",
    response_model=RatingRecomputeResponse,
    dependencies=[Depends(rate_limit_tenant("assets_write"))],
    responses={401: {"model": ErrorEnvelope}, 403: {"model": ErrorEnvelope}},
    summary="Force recomputation of all asset, group, domain, and tenant ratings and update today's snapshot",
)
async def recompute_ratings(
    request: Request,
    principal: Principal = Depends(require_role(Role.TENANT_ADMIN)),
    session: AsyncSession = Depends(get_tenant_db_session),
    service: RatingService = Depends(get_rating_service),
) -> RatingRecomputeResponse:
    result = await service.recompute(
        principal=principal,
        ip_address=extract_client_ip(request),
    )
    await session.commit()
    return result
