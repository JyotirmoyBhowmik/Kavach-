from __future__ import annotations

from uuid import UUID

from fastapi import APIRouter, Depends, File, Form, Query, Request, Response, UploadFile, status
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import Settings, get_settings
from app.core.database import get_tenant_db_session
from app.core.errors import ErrorEnvelope, KavachError
from app.core.etag import apply_etag_or_304
from app.core.rate_limit import rate_limit_tenant
from app.core.security import Principal, Role, require_role
from app.models.asset import Environment
from app.models.scan import ScannerType, ScanStatus, ScanType
from app.repositories.asset_repository import AssetRepository
from app.repositories.audit_repository import AuditRepository
from app.repositories.iam_repository import IamRepository
from app.repositories.scan_repository import ScanRepository
from app.schemas.scan import ScanFindingsResponse, ScanListResponse, ScanResponse
from app.services.jobs import build_scan_task_dispatcher
from app.services.scan_service import ScanService
from app.services.scan_storage import format_upload_limit

scans_v1_router = APIRouter(prefix="/scans", tags=["scans"])


def get_scan_service(
    session: AsyncSession = Depends(get_tenant_db_session),
    settings: Settings = Depends(get_settings),
) -> ScanService:
    return ScanService(
        scan_repo=ScanRepository(session),
        asset_repo=AssetRepository(session),
        iam_repo=IamRepository(session),
        audit_repo=AuditRepository(session),
        max_upload_bytes=settings.scan_max_upload_bytes,
        task_dispatcher=build_scan_task_dispatcher(settings.jobs_mode),
    )


@scans_v1_router.post(
    "/upload",
    response_model=ScanResponse,
    status_code=status.HTTP_202_ACCEPTED,
    dependencies=[Depends(rate_limit_tenant("scans_upload"))],
    responses={
        400: {"model": ErrorEnvelope},
        401: {"model": ErrorEnvelope},
        403: {"model": ErrorEnvelope},
        404: {"model": ErrorEnvelope},
        413: {"model": ErrorEnvelope},
        422: {"model": ErrorEnvelope},
    },
    summary="Upload and ingest a vulnerability scan report inside the caller's tenant",
    description=(
        "Validates the uploaded scan in memory (bounded by SCAN_MAX_UPLOAD_BYTES), "
        "parses and persists normalized findings inline when JOBS_MODE=inline (default), "
        "and never writes raw scan files to local disk."
    ),
)
async def upload_scan(
    request: Request,
    file: UploadFile = File(...),
    scanner: ScannerType = Form(...),
    owner_team_id: UUID | None = Form(default=None),
    owner_group_id: UUID | None = Form(default=None),
    scan_type: ScanType = Form(default=ScanType.FULL),
    default_environment: Environment = Form(default=Environment.PROD),
    principal: Principal = Depends(require_role(Role.TENANT_ADMIN, Role.ANALYST)),
    session: AsyncSession = Depends(get_tenant_db_session),
    settings: Settings = Depends(get_settings),
    service: ScanService = Depends(get_scan_service),
) -> ScanResponse:
    resolved_group_id = owner_group_id or owner_team_id
    if resolved_group_id is None:
        raise KavachError(
            code="VALIDATION_ERROR",
            message="Either owner_group_id or owner_team_id is required.",
            status_code=422,
        )

    max_bytes = settings.scan_max_upload_bytes
    raw_bytes = await file.read(max_bytes + 1)
    if len(raw_bytes) > max_bytes:
        raise KavachError(
            code="SCAN_FILE_TOO_LARGE",
            message=f"Scan file exceeds the maximum {format_upload_limit(max_bytes)} upload limit.",
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
        )

    client_ip = request.client.host if request.client else None
    try:
        result = await service.upload_scan(
            filename=file.filename,
            raw_bytes=raw_bytes,
            scanner=scanner,
            owner_team_id=resolved_group_id,
            scan_type=scan_type,
            default_environment=default_environment,
            principal=principal,
            ip_address=client_ip,
        )
        await session.commit()
        return result
    except Exception:
        await session.commit()
        raise


@scans_v1_router.get(
    "",
    response_model=ScanListResponse,
    dependencies=[Depends(rate_limit_tenant("scans_read"))],
    responses={
        304: {"description": "Not Modified (ETag matched If-None-Match)"},
        400: {"model": ErrorEnvelope, "description": "Malformed pagination cursor"},
        401: {"model": ErrorEnvelope},
        403: {"model": ErrorEnvelope},
    },
    summary="List tenant scan ingestion history with cursor/page pagination and filters",
)
async def list_scans(
    request: Request,
    response: Response,
    scanner: ScannerType | None = Query(default=None),
    status_filter: ScanStatus | None = Query(default=None, alias="status"),
    owner_team_id: UUID | None = Query(default=None),
    owner_group_id: UUID | None = Query(default=None),
    cursor: str | None = Query(default=None, max_length=512),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=20, ge=1, le=100),
    principal: Principal = Depends(
        require_role(Role.TENANT_ADMIN, Role.ANALYST, Role.REMEDIATOR, Role.AUDITOR)
    ),
    service: ScanService = Depends(get_scan_service),
) -> ScanListResponse | Response:
    result = await service.list_scans(
        principal=principal,
        scanner=scanner,
        status=status_filter,
        owner_team_id=owner_group_id or owner_team_id,
        page=page,
        page_size=page_size,
        cursor=cursor,
    )
    return apply_etag_or_304(request, response, result)


@scans_v1_router.get(
    "/{scan_id}",
    response_model=ScanResponse,
    dependencies=[Depends(rate_limit_tenant("scans_read"))],
    responses={
        304: {"description": "Not Modified (ETag matched If-None-Match)"},
        401: {"model": ErrorEnvelope},
        403: {"model": ErrorEnvelope},
        404: {"model": ErrorEnvelope},
    },
    summary="Retrieve scan ingestion status, counts, and error log inside the caller's tenant",
)
async def get_scan(
    scan_id: UUID,
    request: Request,
    response: Response,
    principal: Principal = Depends(
        require_role(Role.TENANT_ADMIN, Role.ANALYST, Role.REMEDIATOR, Role.AUDITOR)
    ),
    session: AsyncSession = Depends(get_tenant_db_session),
    service: ScanService = Depends(get_scan_service),
) -> ScanResponse | Response:
    client_ip = request.client.host if request.client else None
    try:
        result = await service.get_scan(
            scan_id=scan_id,
            principal=principal,
            ip_address=client_ip,
        )
        return apply_etag_or_304(request, response, result)
    except Exception:
        await session.commit()
        raise


@scans_v1_router.get(
    "/{scan_id}/findings",
    response_model=ScanFindingsResponse,
    dependencies=[Depends(rate_limit_tenant("scans_read"))],
    responses={
        304: {"description": "Not Modified (ETag matched If-None-Match)"},
        401: {"model": ErrorEnvelope},
        403: {"model": ErrorEnvelope},
        404: {"model": ErrorEnvelope},
    },
    summary="List deduplicated findings created or updated by a scan inside the caller's tenant",
)
async def list_scan_findings(
    scan_id: UUID,
    request: Request,
    response: Response,
    principal: Principal = Depends(
        require_role(Role.TENANT_ADMIN, Role.ANALYST, Role.REMEDIATOR, Role.AUDITOR)
    ),
    session: AsyncSession = Depends(get_tenant_db_session),
    service: ScanService = Depends(get_scan_service),
) -> ScanFindingsResponse | Response:
    client_ip = request.client.host if request.client else None
    try:
        result = await service.list_scan_findings(
            scan_id=scan_id,
            principal=principal,
            ip_address=client_ip,
        )
        return apply_etag_or_304(request, response, result)
    except Exception:
        await session.commit()
        raise
