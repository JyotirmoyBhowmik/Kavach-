from __future__ import annotations

from uuid import UUID

from fastapi import APIRouter, Depends, Query, Request, Response
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.database import get_tenant_db_session
from app.core.errors import ErrorEnvelope
from app.core.etag import apply_etag_or_304
from app.core.rate_limit import rate_limit_tenant
from app.core.security import Principal, Role, require_role
from app.models.connector import AssetMatchCandidateStatus
from app.models.scan import FindingStatus
from app.repositories.audit_repository import AuditRepository
from app.repositories.identity_repository import IdentityRepository
from app.schemas.identity import (
    AssetIdentifierItem,
    AssetMatchCandidateListResponse,
    AssetMatchCandidateResponse,
    AssetMergeEventResponse,
    AssetMergeResponse,
    AssetSplitRequest,
    AssetSplitResponse,
    DeduplicatedFindingListResponse,
    DeduplicatedFindingResponse,
    ManualAssetMergeRequest,
    ResolveMatchCandidateRequest,
    TenantSourcePriorityResponse,
    TenantSourcePriorityUpdateRequest,
)
from app.services.identity_service import IdentityService

identity_v1_router = APIRouter(prefix="/identity", tags=["identity"])


def get_identity_service(
    session: AsyncSession = Depends(get_tenant_db_session),
) -> IdentityService:
    return IdentityService(
        identity_repo=IdentityRepository(session),
        audit_repo=AuditRepository(session),
    )


@identity_v1_router.get(
    "/match-candidates",
    response_model=AssetMatchCandidateListResponse,
    dependencies=[Depends(rate_limit_tenant("assets_read"))],
    responses={304: {"description": "Not Modified"}, 401: {"model": ErrorEnvelope}},
    summary="List low-confidence asset match candidates flagged for manual merge review",
)
async def list_match_candidates(
    request: Request,
    response: Response,
    status_filter: AssetMatchCandidateStatus | None = Query(default=None, alias="status"),
    limit: int = Query(default=50, ge=1, le=100),
    principal: Principal = Depends(
        require_role(Role.TENANT_ADMIN, Role.AUDITOR, Role.ANALYST)
    ),
    service: IdentityService = Depends(get_identity_service),
) -> AssetMatchCandidateListResponse | Response:
    result = await service.list_match_candidates(
        principal=principal,
        status_filter=status_filter,
        limit=limit,
    )
    cached = apply_etag_or_304(request, response, result.model_dump(mode="json"))
    return cached if cached is not None else result


@identity_v1_router.post(
    "/match-candidates/{candidate_id}/resolve",
    response_model=AssetMatchCandidateResponse,
    dependencies=[Depends(rate_limit_tenant("assets_write"))],
    responses={
        401: {"model": ErrorEnvelope},
        403: {"model": ErrorEnvelope},
        404: {"model": ErrorEnvelope},
        409: {"model": ErrorEnvelope},
    },
    summary="Approve (merge) or dismiss a flagged low-confidence asset match candidate",
)
async def resolve_match_candidate(
    candidate_id: UUID,
    payload: ResolveMatchCandidateRequest,
    request: Request,
    principal: Principal = Depends(require_role(Role.TENANT_ADMIN, Role.ANALYST)),
    session: AsyncSession = Depends(get_tenant_db_session),
    service: IdentityService = Depends(get_identity_service),
) -> AssetMatchCandidateResponse:
    client_ip = request.client.host if request.client else None
    result = await service.resolve_match_candidate(
        candidate_id=candidate_id,
        payload=payload,
        principal=principal,
        ip_address=client_ip,
    )
    await session.commit()
    return result


@identity_v1_router.get(
    "/assets/{asset_id}/identifiers",
    response_model=list[AssetIdentifierItem],
    dependencies=[Depends(rate_limit_tenant("assets_read"))],
    responses={
        401: {"model": ErrorEnvelope},
        403: {"model": ErrorEnvelope},
        404: {"model": ErrorEnvelope},
    },
    summary="List canonical cross-source asset_identifiers linked to an asset",
)
async def list_asset_identifiers(
    asset_id: UUID,
    request: Request,
    principal: Principal = Depends(
        require_role(Role.TENANT_ADMIN, Role.AUDITOR, Role.ANALYST, Role.REMEDIATOR)
    ),
    service: IdentityService = Depends(get_identity_service),
) -> list[AssetIdentifierItem]:
    client_ip = request.client.host if request.client else None
    return await service.list_asset_identifiers(
        asset_id=asset_id,
        principal=principal,
        ip_address=client_ip,
    )


@identity_v1_router.post(
    "/assets/merge",
    response_model=AssetMergeResponse,
    dependencies=[Depends(rate_limit_tenant("assets_write"))],
    responses={
        401: {"model": ErrorEnvelope},
        403: {"model": ErrorEnvelope},
        404: {"model": ErrorEnvelope},
        409: {"model": ErrorEnvelope},
    },
    summary="Manually merge one or more assets into a target asset with full audit logging",
)
async def merge_assets(
    payload: ManualAssetMergeRequest,
    request: Request,
    principal: Principal = Depends(require_role(Role.TENANT_ADMIN, Role.ANALYST)),
    session: AsyncSession = Depends(get_tenant_db_session),
    service: IdentityService = Depends(get_identity_service),
) -> AssetMergeResponse:
    client_ip = request.client.host if request.client else None
    result = await service.merge_assets(
        payload=payload,
        principal=principal,
        ip_address=client_ip,
    )
    await session.commit()
    return result


@identity_v1_router.post(
    "/assets/{asset_id}/split",
    response_model=AssetSplitResponse,
    dependencies=[Depends(rate_limit_tenant("assets_write"))],
    responses={
        401: {"model": ErrorEnvelope},
        403: {"model": ErrorEnvelope},
        404: {"model": ErrorEnvelope},
        409: {"model": ErrorEnvelope},
    },
    summary="Split selected identifiers and sources off an asset into a new distinct asset",
)
async def split_asset(
    asset_id: UUID,
    payload: AssetSplitRequest,
    request: Request,
    principal: Principal = Depends(require_role(Role.TENANT_ADMIN, Role.ANALYST)),
    session: AsyncSession = Depends(get_tenant_db_session),
    service: IdentityService = Depends(get_identity_service),
) -> AssetSplitResponse:
    client_ip = request.client.host if request.client else None
    result = await service.split_asset(
        asset_id=asset_id,
        payload=payload,
        principal=principal,
        ip_address=client_ip,
    )
    await session.commit()
    return result


@identity_v1_router.get(
    "/merge-events",
    response_model=list[AssetMergeEventResponse],
    dependencies=[Depends(rate_limit_tenant("assets_read"))],
    responses={401: {"model": ErrorEnvelope}, 403: {"model": ErrorEnvelope}},
    summary="List tenant-scoped asset merge and split lineage events",
)
async def list_merge_events(
    limit: int = Query(default=50, ge=1, le=100),
    principal: Principal = Depends(
        require_role(Role.TENANT_ADMIN, Role.AUDITOR, Role.ANALYST)
    ),
    service: IdentityService = Depends(get_identity_service),
) -> list[AssetMergeEventResponse]:
    return await service.list_merge_events(principal=principal, limit=limit)


@identity_v1_router.get(
    "/findings",
    response_model=DeduplicatedFindingListResponse,
    dependencies=[Depends(rate_limit_tenant("scans_read"))],
    responses={304: {"description": "Not Modified"}, 401: {"model": ErrorEnvelope}},
    summary="List deduplicated findings per (asset, vulnerability) with source attribution and conflicts",
)
async def list_deduplicated_findings(
    request: Request,
    response: Response,
    asset_id: UUID | None = Query(default=None),
    source: str | None = Query(default=None, max_length=64),
    only_conflicts: bool = Query(default=False),
    status_filter: FindingStatus | None = Query(default=None, alias="status"),
    limit: int = Query(default=100, ge=1, le=200),
    principal: Principal = Depends(
        require_role(Role.TENANT_ADMIN, Role.AUDITOR, Role.ANALYST, Role.REMEDIATOR)
    ),
    service: IdentityService = Depends(get_identity_service),
) -> DeduplicatedFindingListResponse | Response:
    result = await service.list_deduplicated_findings(
        principal=principal,
        asset_id=asset_id,
        source_filter=source,
        only_conflicts=only_conflicts,
        status_filter=status_filter,
        limit=limit,
    )
    cached = apply_etag_or_304(request, response, result.model_dump(mode="json"))
    return cached if cached is not None else result


@identity_v1_router.get(
    "/findings/{finding_id}",
    response_model=DeduplicatedFindingResponse,
    dependencies=[Depends(rate_limit_tenant("scans_read"))],
    responses={
        401: {"model": ErrorEnvelope},
        403: {"model": ErrorEnvelope},
        404: {"model": ErrorEnvelope},
    },
    summary="Inspect a single canonical finding with all finding_sources provenance and conflicts",
)
async def get_deduplicated_finding(
    finding_id: UUID,
    request: Request,
    principal: Principal = Depends(
        require_role(Role.TENANT_ADMIN, Role.AUDITOR, Role.ANALYST, Role.REMEDIATOR)
    ),
    service: IdentityService = Depends(get_identity_service),
) -> DeduplicatedFindingResponse:
    client_ip = request.client.host if request.client else None
    return await service.get_deduplicated_finding(
        finding_id=finding_id,
        principal=principal,
        ip_address=client_ip,
    )


@identity_v1_router.get(
    "/source-priority",
    response_model=TenantSourcePriorityResponse,
    dependencies=[Depends(rate_limit_tenant("assets_read"))],
    responses={401: {"model": ErrorEnvelope}, 403: {"model": ErrorEnvelope}},
    summary="Retrieve the tenant's configured source priority order for finding deduplication",
)
async def get_source_priority(
    principal: Principal = Depends(
        require_role(Role.TENANT_ADMIN, Role.AUDITOR, Role.ANALYST)
    ),
    service: IdentityService = Depends(get_identity_service),
) -> TenantSourcePriorityResponse:
    return await service.get_source_priority(principal=principal)


@identity_v1_router.put(
    "/source-priority",
    response_model=TenantSourcePriorityResponse,
    dependencies=[Depends(rate_limit_tenant("assets_write"))],
    responses={
        401: {"model": ErrorEnvelope},
        403: {"model": ErrorEnvelope},
        422: {"model": ErrorEnvelope},
    },
    summary="Update the tenant's source priority order and re-reconcile deduplicated findings (admin only)",
)
async def update_source_priority(
    payload: TenantSourcePriorityUpdateRequest,
    request: Request,
    principal: Principal = Depends(require_role(Role.TENANT_ADMIN)),
    session: AsyncSession = Depends(get_tenant_db_session),
    service: IdentityService = Depends(get_identity_service),
) -> TenantSourcePriorityResponse:
    client_ip = request.client.host if request.client else None
    result = await service.update_source_priority(
        payload=payload,
        principal=principal,
        ip_address=client_ip,
    )
    await session.commit()
    return result
