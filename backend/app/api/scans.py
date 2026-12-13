from __future__ import annotations

from uuid import UUID

from fastapi import APIRouter, Depends, File, Form, Query, Request, UploadFile, status
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import Settings, get_settings
from app.core.database import get_db_session
from app.core.errors import ErrorEnvelope, KavachError
from app.core.security import Principal, Role, require_role
from app.models.asset import Environment
from app.models.scan import ScannerType, ScanStatus, ScanType
from app.repositories.asset_repository import AssetRepository
from app.repositories.audit_repository import AuditRepository
from app.repositories.iam_repository import IamRepository
from app.repositories.scan_repository import ScanRepository
from app.schemas.scan import ScanFindingsResponse, ScanListResponse, ScanResponse
from app.services.scan_service import ScanService
from app.services.scan_storage import ScanFileStorage

scans_v1_router = APIRouter(prefix="/scans", tags=["scans"])


def get_scan_service(
    session: AsyncSession = Depends(get_db_session),
    settings: Settings = Depends(get_settings),
) -> ScanService:
    return ScanService(
        scan_repo=ScanRepository(session),
        asset_repo=AssetRepository(session),
        iam_repo=IamRepository(session),
        audit_repo=AuditRepository(session),
        storage=ScanFileStorage(settings.scan_storage_dir),
        max_upload_bytes=settings.scan_max_upload_bytes,
    )


@scans_v1_router.post(
    "/upload",
    response_model=ScanResponse,
    status_code=status.HTTP_202_ACCEPTED,
    responses={
        400: {"model": ErrorEnvelope},
        401: {"model": ErrorEnvelope},
        403: {"model": ErrorEnvelope},
        404: {"model": ErrorEnvelope},
        413: {"model": ErrorEnvelope},
        422: {"model": ErrorEnvelope},
    },
    summary="Upload a vulnerability scan artifact for asynchronous Celery ingestion",
)
async def upload_scan(
    request: Request,
    file: UploadFile = File(...),
    scanner: ScannerType = Form(...),
    owner_team_id: UUID = Form(...),
    scan_type: ScanType = Form(default=ScanType.FULL),
    default_environment: Environment = Form(default=Environment.PROD),
    principal: Principal = Depends(require_role(Role.ADMIN, Role.ANALYST)),
    session: AsyncSession = Depends(get_db_session),
    settings: Settings = Depends(get_settings),
    service: ScanService = Depends(get_scan_service),
) -> ScanResponse:
    max_bytes = settings.scan_max_upload_bytes
    # Bounded read (+1 sentinel byte) to prevent memory exhaustion on oversized files
    raw_bytes = await file.read(max_bytes + 1)
    if len(raw_bytes) > max_bytes:
        raise KavachError(
            code="SCAN_FILE_TOO_LARGE",
            message=f"Scan file exceeds the maximum {max_bytes // (1024 * 1024)} MiB upload limit.",
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
        )

    client_ip = request.client.host if request.client else None
    try:
        result = await service.upload_scan(
            filename=file.filename,
            raw_bytes=raw_bytes,
            scanner=scanner,
            owner_team_id=owner_team_id,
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
    responses={401: {"model": ErrorEnvelope}, 403: {"model": ErrorEnvelope}},
    summary="List scan ingestion history with pagination and filters",
)
async def list_scans(
    scanner: ScannerType | None = Query(default=None),
    status_filter: ScanStatus | None = Query(default=None, alias="status"),
    owner_team_id: UUID | None = Query(default=None),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=20, ge=1, le=100),
    principal: Principal = Depends(
        require_role(Role.ADMIN, Role.ANALYST, Role.REMEDIATOR, Role.AUDITOR)
    ),
    service: ScanService = Depends(get_scan_service),
) -> ScanListResponse:
    return await service.list_scans(
        principal=principal,
        scanner=scanner,
        status=status_filter,
        owner_team_id=owner_team_id,
        page=page,
        page_size=page_size,
    )


@scans_v1_router.get(
    "/{scan_id}",
    response_model=ScanResponse,
    responses={
        401: {"model": ErrorEnvelope},
        403: {"model": ErrorEnvelope},
        404: {"model": ErrorEnvelope},
    },
    summary="Retrieve scan ingestion status, counts, and error log",
)
async def get_scan(
    scan_id: UUID,
    request: Request,
    principal: Principal = Depends(
        require_role(Role.ADMIN, Role.ANALYST, Role.REMEDIATOR, Role.AUDITOR)
    ),
    session: AsyncSession = Depends(get_db_session),
    service: ScanService = Depends(get_scan_service),
) -> ScanResponse:
    client_ip = request.client.host if request.client else None
    try:
        return await service.get_scan(
            scan_id=scan_id,
            principal=principal,
            ip_address=client_ip,
        )
    except Exception:
        await session.commit()
        raise


@scans_v1_router.get(
    "/{scan_id}/findings",
    response_model=ScanFindingsResponse,
    responses={
        401: {"model": ErrorEnvelope},
        403: {"model": ErrorEnvelope},
        404: {"model": ErrorEnvelope},
    },
    summary="List deduplicated findings created or updated by a specific scan",
)
async def list_scan_findings(
    scan_id: UUID,
    request: Request,
    principal: Principal = Depends(
        require_role(Role.ADMIN, Role.ANALYST, Role.REMEDIATOR, Role.AUDITOR)
    ),
    session: AsyncSession = Depends(get_db_session),
    service: ScanService = Depends(get_scan_service),
) -> ScanFindingsResponse:
    client_ip = request.client.host if request.client else None
    try:
        return await service.list_scan_findings(
            scan_id=scan_id,
            principal=principal,
            ip_address=client_ip,
        )
    except Exception:
        await session.commit()
        raise
