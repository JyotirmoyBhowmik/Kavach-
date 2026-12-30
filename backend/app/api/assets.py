from __future__ import annotations

from typing import Any
from uuid import UUID

from fastapi import APIRouter, Depends, File, Query, Request, Response, UploadFile, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.database import get_tenant_db_session
from app.core.errors import ErrorEnvelope, KavachError
from app.core.etag import apply_etag_or_304
from app.core.rate_limit import rate_limit_tenant
from app.core.security import Principal, Role, require_role
from app.models.agent import Agent
from app.models.asset import Asset, AssetType, Environment
from app.repositories.agent_repository import AgentRepository
from app.repositories.agent_snapshot_repository import AgentSnapshotRepository
from app.repositories.asset_repository import AssetRepository
from app.repositories.audit_repository import AuditRepository
from app.repositories.enrichment_repository import EnrichmentRepository
from app.repositories.finding_repository import FindingRepository
from app.repositories.iam_repository import IamRepository
from app.schemas.agent import AssetAgentInventoryResponse
from app.schemas.asset import (
    AssetBulkDeleteRequest,
    AssetBulkDeleteResponse,
    AssetCreateRequest,
    AssetDeleteResponse,
    AssetListResponse,
    AssetResponse,
    AssetSortField,
    AssetUpdateRequest,
    CsvImportResult,
    SortDirection,
)
from app.schemas.patch_plan import AssetPatchPlanResponse
from app.services.agent_inventory_read_service import AgentInventoryReadService
from app.services.asset_service import MAX_CSV_BYTES, AssetService
from app.services.coverage_report import build_coverage_report
from app.services.patch_plan_service import PatchPlanService

assets_v1_router = APIRouter(prefix="/assets", tags=["assets"])


def get_asset_service(session: AsyncSession = Depends(get_tenant_db_session)) -> AssetService:
    return AssetService(
        asset_repo=AssetRepository(session),
        iam_repo=IamRepository(session),
        audit_repo=AuditRepository(session),
        enrichment_repo=EnrichmentRepository(session),
        agent_repo=AgentRepository(session),
    )


def get_asset_inventory_service(
    session: AsyncSession = Depends(get_tenant_db_session),
) -> AgentInventoryReadService:
    return AgentInventoryReadService(
        snapshot_repo=AgentSnapshotRepository(session),
        asset_repo=AssetRepository(session),
        audit_repo=AuditRepository(session),
    )


@assets_v1_router.get(
    "/coverage-report",
    operation_id="getAssetsCoverageReport",
    dependencies=[Depends(rate_limit_tenant("assets_read"))],
    responses={401: {"model": ErrorEnvelope}, 403: {"model": ErrorEnvelope}},
    summary="Fleet asset coverage by collection method, freshness, and visibility matrix",
)
async def get_assets_coverage_report(
    principal: Principal = Depends(
        require_role(
            Role.PLATFORM_ADMIN,
            Role.TENANT_ADMIN,
            Role.ANALYST,
            Role.REMEDIATOR,
            Role.AUDITOR,
            Role.EXECUTIVE,
        )
    ),
    session: AsyncSession = Depends(get_tenant_db_session),
) -> dict[str, Any]:
    assets = (
        (
            await session.execute(
                select(Asset).where(
                    Asset.tenant_id == principal.tenant_id,
                    Asset.deleted_at.is_(None),
                )
            )
        )
        .scalars()
        .all()
    )
    agent_asset_ids = set(
        (
            await session.execute(
                select(Agent.asset_id).where(Agent.tenant_id == principal.tenant_id)
            )
        )
        .scalars()
        .all()
    )
    items = [
        {
            "collection_method": "agent" if a.id in agent_asset_ids else "imported",
            "last_inventory_at": a.last_inventory_at,
        }
        for a in assets
    ]
    return build_coverage_report(items)


@assets_v1_router.get(
    "",
    response_model=AssetListResponse,
    dependencies=[Depends(rate_limit_tenant("assets_read"))],
    responses={
        304: {"description": "Not Modified (ETag matched If-None-Match)"},
        400: {"model": ErrorEnvelope, "description": "Malformed pagination cursor"},
        401: {"model": ErrorEnvelope},
        403: {"model": ErrorEnvelope},
    },
    summary="List active tenant assets with cursor/page pagination, filtering, sorting, and search",
)
async def list_assets(
    request: Request,
    response: Response,
    type: AssetType | None = Query(default=None),
    environment: Environment | None = Query(default=None),
    criticality: int | None = Query(default=None, ge=1, le=5),
    internet_exposed: bool | None = Query(default=None),
    owner_team_id: UUID | None = Query(default=None),
    owner_group_id: UUID | None = Query(default=None),
    tag_key: str | None = Query(default=None, max_length=64),
    tag_value: str | None = Query(default=None, max_length=128),
    search: str | None = Query(default=None, max_length=160),
    sort_by: AssetSortField = Query(default=AssetSortField.UPDATED_AT),
    sort_dir: SortDirection = Query(default=SortDirection.DESC),
    cursor: str | None = Query(default=None, max_length=512),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=20, ge=1, le=100),
    principal: Principal = Depends(
        require_role(Role.TENANT_ADMIN, Role.ANALYST, Role.REMEDIATOR, Role.AUDITOR)
    ),
    service: AssetService = Depends(get_asset_service),
) -> AssetListResponse | Response:
    result = await service.list_assets(
        principal=principal,
        asset_type=type,
        environment=environment,
        criticality=criticality,
        internet_exposed=internet_exposed,
        owner_team_id=owner_group_id or owner_team_id,
        tag_key=tag_key,
        tag_value=tag_value,
        search=search,
        sort_by=sort_by,
        sort_dir=sort_dir,
        page=page,
        page_size=page_size,
        cursor=cursor,
    )
    return apply_etag_or_304(request, response, result)


@assets_v1_router.post(
    "",
    response_model=AssetResponse,
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(rate_limit_tenant("assets_write"))],
    responses={
        401: {"model": ErrorEnvelope},
        403: {"model": ErrorEnvelope},
        404: {"model": ErrorEnvelope},
        409: {"model": ErrorEnvelope},
        422: {"model": ErrorEnvelope},
    },
    summary="Create a new technical asset inside the caller's tenant",
)
async def create_asset(
    payload: AssetCreateRequest,
    request: Request,
    principal: Principal = Depends(require_role(Role.TENANT_ADMIN, Role.ANALYST)),
    session: AsyncSession = Depends(get_tenant_db_session),
    service: AssetService = Depends(get_asset_service),
) -> AssetResponse:
    client_ip = request.client.host if request.client else None
    try:
        result = await service.create_asset(
            payload=payload,
            principal=principal,
            ip_address=client_ip,
        )
        await session.commit()
        return result
    except Exception:
        await session.commit()
        raise


@assets_v1_router.post(
    "/import",
    response_model=CsvImportResult,
    dependencies=[Depends(rate_limit_tenant("assets_import"))],
    responses={
        400: {"model": ErrorEnvelope},
        401: {"model": ErrorEnvelope},
        403: {"model": ErrorEnvelope},
        413: {"model": ErrorEnvelope},
        422: {"model": ErrorEnvelope},
    },
    summary="Bulk import assets from a UTF-8 CSV file strictly inside the caller's tenant",
)
async def import_assets_csv(
    request: Request,
    file: UploadFile = File(...),
    principal: Principal = Depends(require_role(Role.TENANT_ADMIN, Role.ANALYST)),
    session: AsyncSession = Depends(get_tenant_db_session),
    service: AssetService = Depends(get_asset_service),
) -> CsvImportResult:
    raw_bytes = await file.read(MAX_CSV_BYTES + 1)
    if len(raw_bytes) > MAX_CSV_BYTES:
        raise KavachError(
            code="CSV_TOO_LARGE",
            message="CSV upload exceeds the maximum 2 MiB size limit.",
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
        )

    client_ip = request.client.host if request.client else None
    try:
        result = await service.import_csv(
            raw_bytes=raw_bytes,
            principal=principal,
            ip_address=client_ip,
        )
        await session.commit()
        return result
    except Exception:
        await session.commit()
        raise


@assets_v1_router.post(
    "/bulk-delete",
    response_model=AssetBulkDeleteResponse,
    dependencies=[Depends(rate_limit_tenant("assets_write"))],
    responses={
        401: {"model": ErrorEnvelope},
        403: {"model": ErrorEnvelope},
        422: {"model": ErrorEnvelope},
    },
    summary="Bulk soft-delete assets strictly within the caller's tenant and group scope",
)
async def bulk_delete_assets(
    payload: AssetBulkDeleteRequest,
    request: Request,
    principal: Principal = Depends(require_role(Role.TENANT_ADMIN, Role.ANALYST)),
    session: AsyncSession = Depends(get_tenant_db_session),
    service: AssetService = Depends(get_asset_service),
) -> AssetBulkDeleteResponse:
    client_ip = request.client.host if request.client else None
    result = await service.bulk_soft_delete(
        asset_ids=payload.asset_ids,
        principal=principal,
        ip_address=client_ip,
    )
    await session.commit()
    return result


@assets_v1_router.get(
    "/{asset_id}",
    response_model=AssetResponse,
    dependencies=[Depends(rate_limit_tenant("assets_read"))],
    responses={
        304: {"description": "Not Modified (ETag matched If-None-Match)"},
        401: {"model": ErrorEnvelope},
        403: {"model": ErrorEnvelope},
        404: {"model": ErrorEnvelope},
    },
    summary="Retrieve an active asset with strict tenant and group authorization",
)
async def get_asset(
    asset_id: UUID,
    request: Request,
    response: Response,
    principal: Principal = Depends(
        require_role(Role.TENANT_ADMIN, Role.ANALYST, Role.REMEDIATOR, Role.AUDITOR)
    ),
    session: AsyncSession = Depends(get_tenant_db_session),
    service: AssetService = Depends(get_asset_service),
) -> AssetResponse | Response:
    client_ip = request.client.host if request.client else None
    try:
        result = await service.get_asset(
            asset_id=asset_id,
            principal=principal,
            ip_address=client_ip,
        )
        return apply_etag_or_304(request, response, result)
    except Exception:
        await session.commit()
        raise


@assets_v1_router.patch(
    "/{asset_id}",
    response_model=AssetResponse,
    dependencies=[Depends(rate_limit_tenant("assets_write"))],
    responses={
        401: {"model": ErrorEnvelope},
        403: {"model": ErrorEnvelope},
        404: {"model": ErrorEnvelope},
        409: {"model": ErrorEnvelope},
        422: {"model": ErrorEnvelope},
    },
    summary="Update asset fields inside the caller's tenant and append an audit diff entry",
)
async def update_asset(
    asset_id: UUID,
    payload: AssetUpdateRequest,
    request: Request,
    principal: Principal = Depends(require_role(Role.TENANT_ADMIN, Role.ANALYST)),
    session: AsyncSession = Depends(get_tenant_db_session),
    service: AssetService = Depends(get_asset_service),
) -> AssetResponse:
    client_ip = request.client.host if request.client else None
    try:
        result = await service.update_asset(
            asset_id=asset_id,
            payload=payload,
            principal=principal,
            ip_address=client_ip,
        )
        await session.commit()
        return result
    except Exception:
        await session.commit()
        raise


@assets_v1_router.delete(
    "/{asset_id}",
    response_model=AssetDeleteResponse,
    dependencies=[Depends(rate_limit_tenant("assets_write"))],
    responses={
        401: {"model": ErrorEnvelope},
        403: {"model": ErrorEnvelope},
        404: {"model": ErrorEnvelope},
        409: {"model": ErrorEnvelope},
    },
    summary="Soft-delete an asset inside the caller's tenant (requires enrolled agents decommissioned)",
)
async def delete_asset(
    asset_id: UUID,
    request: Request,
    principal: Principal = Depends(require_role(Role.TENANT_ADMIN, Role.ANALYST)),
    session: AsyncSession = Depends(get_tenant_db_session),
    service: AssetService = Depends(get_asset_service),
) -> AssetDeleteResponse:
    client_ip = request.client.host if request.client else None
    try:
        result = await service.soft_delete_asset(
            asset_id=asset_id,
            principal=principal,
            ip_address=client_ip,
        )
        await session.commit()
        return result
    except Exception:
        await session.commit()
        raise


@assets_v1_router.get(
    "/{asset_id}/inventory",
    response_model=AssetAgentInventoryResponse,
    dependencies=[Depends(rate_limit_tenant("assets_read"))],
    responses={
        304: {"description": "Not Modified (ETag matched If-None-Match)"},
        401: {"model": ErrorEnvelope},
        403: {"model": ErrorEnvelope},
        404: {"model": ErrorEnvelope},
    },
    summary="List installed software packages, listening ports, and config checks collected by endpoint agent",
)
async def get_asset_inventory(
    asset_id: UUID,
    request: Request,
    response: Response,
    search: str | None = Query(default=None, max_length=120),
    ecosystem: str | None = Query(default=None, max_length=32),
    package_limit: int = Query(default=200, ge=1, le=500),
    principal: Principal = Depends(
        require_role(Role.TENANT_ADMIN, Role.ANALYST, Role.REMEDIATOR, Role.AUDITOR)
    ),
    session: AsyncSession = Depends(get_tenant_db_session),
    service: AgentInventoryReadService = Depends(get_asset_inventory_service),
) -> AssetAgentInventoryResponse | Response:
    result = await service.get_asset_inventory(
        asset_id=asset_id,
        principal=principal,
        search=search,
        ecosystem=ecosystem,
        package_limit=package_limit,
        ip_address=request.client.host if request.client else None,
    )
    await session.commit()
    return apply_etag_or_304(request, response, result)


@assets_v1_router.get(
    "/{asset_id}/patch-plan",
    response_model=AssetPatchPlanResponse,
    dependencies=[Depends(rate_limit_tenant("assets_read"))],
    responses={
        401: {"model": ErrorEnvelope},
        403: {"model": ErrorEnvelope},
        404: {"model": ErrorEnvelope},
    },
    summary="Group open findings for an asset into a suggested per-package patch plan",
)
async def get_asset_patch_plan(
    asset_id: UUID,
    principal: Principal = Depends(
        require_role(Role.TENANT_ADMIN, Role.ANALYST, Role.REMEDIATOR, Role.AUDITOR)
    ),
    session: AsyncSession = Depends(get_tenant_db_session),
) -> AssetPatchPlanResponse:
    service = PatchPlanService(
        finding_repo=FindingRepository(session),
        asset_repo=AssetRepository(session),
    )
    return await service.get_asset_patch_plan(principal=principal, asset_id=asset_id)
