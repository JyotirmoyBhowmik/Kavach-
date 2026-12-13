from __future__ import annotations

from uuid import UUID

from fastapi import APIRouter, Depends, File, Query, Request, UploadFile, status
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.database import get_db_session
from app.core.errors import ErrorEnvelope, KavachError
from app.core.security import Principal, Role, require_role
from app.models.asset import AssetType, Environment
from app.repositories.asset_repository import AssetRepository
from app.repositories.audit_repository import AuditRepository
from app.repositories.iam_repository import IamRepository
from app.schemas.asset import (
    AssetCreateRequest,
    AssetDeleteResponse,
    AssetListResponse,
    AssetResponse,
    AssetSortField,
    AssetUpdateRequest,
    CsvImportResult,
    SortDirection,
)
from app.services.asset_service import MAX_CSV_BYTES, AssetService

assets_v1_router = APIRouter(prefix="/assets", tags=["assets"])


def get_asset_service(session: AsyncSession = Depends(get_db_session)) -> AssetService:
    return AssetService(
        asset_repo=AssetRepository(session),
        iam_repo=IamRepository(session),
        audit_repo=AuditRepository(session),
    )


@assets_v1_router.get(
    "",
    response_model=AssetListResponse,
    responses={401: {"model": ErrorEnvelope}, 403: {"model": ErrorEnvelope}},
    summary="List active assets with pagination, filtering, sorting, and search",
)
async def list_assets(
    type: AssetType | None = Query(default=None),
    environment: Environment | None = Query(default=None),
    criticality: int | None = Query(default=None, ge=1, le=5),
    internet_exposed: bool | None = Query(default=None),
    owner_team_id: UUID | None = Query(default=None),
    tag_key: str | None = Query(default=None, max_length=64),
    tag_value: str | None = Query(default=None, max_length=128),
    search: str | None = Query(default=None, max_length=160),
    sort_by: AssetSortField = Query(default=AssetSortField.UPDATED_AT),
    sort_dir: SortDirection = Query(default=SortDirection.DESC),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=20, ge=1, le=100),
    principal: Principal = Depends(
        require_role(Role.ADMIN, Role.ANALYST, Role.REMEDIATOR, Role.AUDITOR)
    ),
    service: AssetService = Depends(get_asset_service),
) -> AssetListResponse:
    return await service.list_assets(
        principal=principal,
        asset_type=type,
        environment=environment,
        criticality=criticality,
        internet_exposed=internet_exposed,
        owner_team_id=owner_team_id,
        tag_key=tag_key,
        tag_value=tag_value,
        search=search,
        sort_by=sort_by,
        sort_dir=sort_dir,
        page=page,
        page_size=page_size,
    )


@assets_v1_router.post(
    "",
    response_model=AssetResponse,
    status_code=status.HTTP_201_CREATED,
    responses={
        401: {"model": ErrorEnvelope},
        403: {"model": ErrorEnvelope},
        404: {"model": ErrorEnvelope},
        409: {"model": ErrorEnvelope},
        422: {"model": ErrorEnvelope},
    },
    summary="Create a new technical asset (admin org-wide; analyst within assigned teams)",
)
async def create_asset(
    payload: AssetCreateRequest,
    request: Request,
    principal: Principal = Depends(require_role(Role.ADMIN, Role.ANALYST)),
    session: AsyncSession = Depends(get_db_session),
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
    responses={
        400: {"model": ErrorEnvelope},
        401: {"model": ErrorEnvelope},
        403: {"model": ErrorEnvelope},
        413: {"model": ErrorEnvelope},
        422: {"model": ErrorEnvelope},
    },
    summary="Bulk import assets from a UTF-8 CSV file with row-level validation and error report",
)
async def import_assets_csv(
    request: Request,
    file: UploadFile = File(...),
    principal: Principal = Depends(require_role(Role.ADMIN, Role.ANALYST)),
    session: AsyncSession = Depends(get_db_session),
    service: AssetService = Depends(get_asset_service),
) -> CsvImportResult:
    # Read bounded bytes (+1 sentinel) to guard against oversized payloads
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


@assets_v1_router.get(
    "/{asset_id}",
    response_model=AssetResponse,
    responses={
        401: {"model": ErrorEnvelope},
        403: {"model": ErrorEnvelope},
        404: {"model": ErrorEnvelope},
    },
    summary="Retrieve an active asset with organization and team object-level authorization",
)
async def get_asset(
    asset_id: UUID,
    request: Request,
    principal: Principal = Depends(
        require_role(Role.ADMIN, Role.ANALYST, Role.REMEDIATOR, Role.AUDITOR)
    ),
    session: AsyncSession = Depends(get_db_session),
    service: AssetService = Depends(get_asset_service),
) -> AssetResponse:
    client_ip = request.client.host if request.client else None
    try:
        return await service.get_asset(
            asset_id=asset_id,
            principal=principal,
            ip_address=client_ip,
        )
    except Exception:
        await session.commit()
        raise


@assets_v1_router.patch(
    "/{asset_id}",
    response_model=AssetResponse,
    responses={
        401: {"model": ErrorEnvelope},
        403: {"model": ErrorEnvelope},
        404: {"model": ErrorEnvelope},
        409: {"model": ErrorEnvelope},
        422: {"model": ErrorEnvelope},
    },
    summary="Update asset fields and append an audit diff entry",
)
async def update_asset(
    asset_id: UUID,
    payload: AssetUpdateRequest,
    request: Request,
    principal: Principal = Depends(require_role(Role.ADMIN, Role.ANALYST)),
    session: AsyncSession = Depends(get_db_session),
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
    responses={
        401: {"model": ErrorEnvelope},
        403: {"model": ErrorEnvelope},
        404: {"model": ErrorEnvelope},
    },
    summary="Soft-delete an asset (preserves audit trail and historical integrity)",
)
async def delete_asset(
    asset_id: UUID,
    request: Request,
    principal: Principal = Depends(require_role(Role.ADMIN, Role.ANALYST)),
    session: AsyncSession = Depends(get_db_session),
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
