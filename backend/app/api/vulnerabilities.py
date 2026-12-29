from __future__ import annotations

from uuid import UUID

from fastapi import APIRouter, Depends, Query, Request, Response
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import Settings, get_settings
from app.core.database import get_tenant_db_session
from app.core.errors import ErrorEnvelope
from app.core.etag import apply_etag_or_304
from app.core.rate_limit import rate_limit_tenant
from app.core.security import Principal, Role, require_role
from app.models.scan import Severity
from app.repositories.audit_repository import AuditRepository
from app.repositories.enrichment_repository import EnrichmentRepository
from app.schemas.enrichment import (
    EnrichmentFeedStateResponse,
    EnrichmentSyncStepResult,
    EnrichmentSyncTriggerRequest,
    TenantRiskScoringConfigResponse,
    TenantRiskScoringConfigUpdateRequest,
    VulnerabilityCatalogListResponse,
    VulnerabilityDetailResponse,
)
from app.services.enrichment_service import VulnerabilityRiskService

vulnerabilities_v1_router = APIRouter(prefix="/vulnerabilities", tags=["vulnerabilities"])


def get_vulnerability_risk_service(
    session: AsyncSession = Depends(get_tenant_db_session),
    settings: Settings = Depends(get_settings),
) -> VulnerabilityRiskService:
    return VulnerabilityRiskService(
        enrichment_repo=EnrichmentRepository(session),
        audit_repo=AuditRepository(session),
        settings=settings,
    )


@vulnerabilities_v1_router.get(
    "",
    response_model=VulnerabilityCatalogListResponse,
    dependencies=[Depends(rate_limit_tenant("scans_read"))],
    responses={304: {"description": "Not Modified"}, 401: {"model": ErrorEnvelope}},
    summary="List tenant vulnerabilities enriched with NVD, CISA KEV, EPSS, and max finding risk scores",
)
async def list_vulnerabilities(
    request: Request,
    response: Response,
    search: str | None = Query(default=None, max_length=120),
    is_kev: bool | None = Query(default=None),
    min_epss: float | None = Query(default=None, ge=0.0, le=1.0),
    severity: Severity | None = Query(default=None),
    limit: int = Query(default=100, ge=1, le=200),
    principal: Principal = Depends(
        require_role(
            Role.PLATFORM_ADMIN,
            Role.TENANT_ADMIN,
            Role.AUDITOR,
            Role.ANALYST,
            Role.REMEDIATOR,
        )
    ),
    service: VulnerabilityRiskService = Depends(get_vulnerability_risk_service),
) -> VulnerabilityCatalogListResponse | Response:
    result = await service.list_vulnerabilities(
        principal=principal,
        search=search,
        is_kev=is_kev,
        min_epss=min_epss,
        severity=severity,
        limit=limit,
    )
    cached = apply_etag_or_304(request, response, result.model_dump(mode="json"))
    return cached if cached is not None else result


@vulnerabilities_v1_router.get(
    "/risk-scoring/config",
    response_model=TenantRiskScoringConfigResponse,
    dependencies=[Depends(rate_limit_tenant("assets_read"))],
    responses={401: {"model": ErrorEnvelope}, 403: {"model": ErrorEnvelope}},
    summary="Get the tenant's risk scoring weights and SLA thresholds",
)
async def get_risk_scoring_config(
    principal: Principal = Depends(
        require_role(
            Role.PLATFORM_ADMIN,
            Role.TENANT_ADMIN,
            Role.AUDITOR,
            Role.ANALYST,
            Role.REMEDIATOR,
        )
    ),
    service: VulnerabilityRiskService = Depends(get_vulnerability_risk_service),
) -> TenantRiskScoringConfigResponse:
    return await service.get_scoring_config(principal=principal)


@vulnerabilities_v1_router.put(
    "/risk-scoring/config",
    response_model=TenantRiskScoringConfigResponse,
    dependencies=[Depends(rate_limit_tenant("assets_write"))],
    responses={
        401: {"model": ErrorEnvelope},
        403: {"model": ErrorEnvelope},
        422: {"model": ErrorEnvelope},
    },
    summary="Update tenant risk scoring weights & SLA thresholds and recompute all findings (tenant_admin only)",
)
async def update_risk_scoring_config(
    payload: TenantRiskScoringConfigUpdateRequest,
    request: Request,
    principal: Principal = Depends(require_role(Role.PLATFORM_ADMIN, Role.TENANT_ADMIN)),
    session: AsyncSession = Depends(get_tenant_db_session),
    service: VulnerabilityRiskService = Depends(get_vulnerability_risk_service),
) -> TenantRiskScoringConfigResponse:
    client_ip = request.client.host if request.client else None
    result = await service.update_scoring_config(
        payload=payload,
        principal=principal,
        ip_address=client_ip,
    )
    await session.commit()
    return result


@vulnerabilities_v1_router.get(
    "/enrichment/status",
    response_model=list[EnrichmentFeedStateResponse],
    dependencies=[Depends(rate_limit_tenant("assets_read"))],
    responses={401: {"model": ErrorEnvelope}, 403: {"model": ErrorEnvelope}},
    summary="Inspect last-sync state and cursors for NVD, CISA KEV, and FIRST EPSS enrichment feeds",
)
async def get_enrichment_status(
    _principal: Principal = Depends(
        require_role(Role.PLATFORM_ADMIN, Role.TENANT_ADMIN, Role.AUDITOR, Role.ANALYST)
    ),
    service: VulnerabilityRiskService = Depends(get_vulnerability_risk_service),
) -> list[EnrichmentFeedStateResponse]:
    return await service.list_enrichment_status()


@vulnerabilities_v1_router.post(
    "/enrichment/sync",
    response_model=list[EnrichmentSyncStepResult],
    dependencies=[Depends(rate_limit_tenant("assets_write"))],
    responses={401: {"model": ErrorEnvelope}, 403: {"model": ErrorEnvelope}},
    summary="Trigger an on-demand NVD, CISA KEV, or EPSS enrichment sync and recompute findings (tenant_admin only)",
)
async def trigger_enrichment_sync(
    payload: EnrichmentSyncTriggerRequest,
    request: Request,
    principal: Principal = Depends(require_role(Role.PLATFORM_ADMIN, Role.TENANT_ADMIN)),
    session: AsyncSession = Depends(get_tenant_db_session),
    service: VulnerabilityRiskService = Depends(get_vulnerability_risk_service),
) -> list[EnrichmentSyncStepResult]:
    client_ip = request.client.host if request.client else None
    results = await service.trigger_enrichment_sync(
        feeds=payload.feeds,
        force=payload.force,
        principal=principal,
        ip_address=client_ip,
    )
    await session.commit()
    return results


@vulnerabilities_v1_router.get(
    "/{vulnerability_id}",
    response_model=VulnerabilityDetailResponse,
    dependencies=[Depends(rate_limit_tenant("scans_read"))],
    responses={
        401: {"model": ErrorEnvelope},
        403: {"model": ErrorEnvelope},
        404: {"model": ErrorEnvelope},
    },
    summary="Get full vulnerability detail with NVD/KEV/EPSS metadata and per-finding 0-100 risk score breakdowns",
)
async def get_vulnerability_detail(
    vulnerability_id: UUID,
    principal: Principal = Depends(
        require_role(
            Role.PLATFORM_ADMIN,
            Role.TENANT_ADMIN,
            Role.AUDITOR,
            Role.ANALYST,
            Role.REMEDIATOR,
        )
    ),
    service: VulnerabilityRiskService = Depends(get_vulnerability_risk_service),
) -> VulnerabilityDetailResponse:
    return await service.get_vulnerability_detail(
        vulnerability_id=vulnerability_id,
        principal=principal,
    )
