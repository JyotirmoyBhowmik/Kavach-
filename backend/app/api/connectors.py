from __future__ import annotations

from uuid import UUID

from fastapi import APIRouter, Depends, Query, Request, Response, status
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import Settings, get_settings
from app.core.database import get_tenant_db_session
from app.core.encryption import CredentialEncryptionService
from app.core.errors import ErrorEnvelope
from app.core.etag import apply_etag_or_304
from app.core.rate_limit import rate_limit_tenant
from app.core.security import Principal, Role, require_role
from app.models.connector import ConnectorAlertStatus, ConnectorStatus, SyncRunStatus
from app.repositories.audit_repository import AuditRepository
from app.repositories.connector_repository import ConnectorRepository
from app.repositories.iam_repository import IamRepository
from app.repositories.scheduler_repository import SchedulerRepository
from app.schemas.connector import (
    ConnectorCreateRequest,
    ConnectorDescriptorResponse,
    ConnectorListResponse,
    ConnectorResponse,
    ConnectorRotateCredentialsRequest,
    ConnectorTestResponse,
    ConnectorUpdateRequest,
    GenericMappingPreviewRequest,
    GenericMappingPreviewResponse,
    KeyRotationResponse,
    MappingTemplateCreateRequest,
    MappingTemplateExportResponse,
    MappingTemplateImportRequest,
    MappingTemplateListResponse,
    MappingTemplateResponse,
    SyncRunListResponse,
    SyncRunResponse,
    SyncRunTriggerRequest,
)
from app.schemas.scheduler import ConnectorAlertListResponse, ConnectorAlertResponse
from app.services.connector_service import ConnectorService
from app.services.scheduler_service import ConnectorAlertService

connectors_v1_router = APIRouter(prefix="/connectors", tags=["connectors"])


def get_connector_service(
    session: AsyncSession = Depends(get_tenant_db_session),
    settings: Settings = Depends(get_settings),
) -> ConnectorService:
    return ConnectorService(
        connector_repo=ConnectorRepository(session),
        iam_repo=IamRepository(session),
        audit_repo=AuditRepository(session),
        encryption_service=CredentialEncryptionService.from_settings(settings),
        time_budget_seconds=settings.connector_time_budget_seconds,
    )


def get_connector_alert_service(
    session: AsyncSession = Depends(get_tenant_db_session),
) -> ConnectorAlertService:
    return ConnectorAlertService(
        scheduler_repo=SchedulerRepository(session),
        audit_repo=AuditRepository(session),
    )


@connectors_v1_router.get(
    "/types",
    response_model=list[ConnectorDescriptorResponse],
    dependencies=[Depends(rate_limit_tenant("connectors_read"))],
    responses={
        304: {"description": "Not Modified"},
        401: {"model": ErrorEnvelope},
        403: {"model": ErrorEnvelope},
    },
    summary="List registered connector types and read-only configuration guidance",
)
async def list_connector_types(
    request: Request,
    response: Response,
    _principal: Principal = Depends(
        require_role(Role.TENANT_ADMIN, Role.AUDITOR, Role.ANALYST)
    ),
    service: ConnectorService = Depends(get_connector_service),
) -> list[ConnectorDescriptorResponse] | Response:
    descriptors = service.list_supported_types()
    payload = [item.model_dump(mode="json") for item in descriptors]
    cached = apply_etag_or_304(request, response, payload)
    if cached is not None:
        return cached
    return descriptors


@connectors_v1_router.get(
    "",
    response_model=ConnectorListResponse,
    dependencies=[Depends(rate_limit_tenant("connectors_read"))],
    responses={
        304: {"description": "Not Modified"},
        400: {"model": ErrorEnvelope},
        401: {"model": ErrorEnvelope},
        403: {"model": ErrorEnvelope},
    },
    summary="List tenant connectors with cursor pagination (credentials never returned)",
)
async def list_connectors(
    request: Request,
    response: Response,
    connector_type: str | None = Query(default=None, alias="type"),
    status_filter: ConnectorStatus | None = Query(default=None, alias="status"),
    limit: int = Query(default=25, ge=1, le=100),
    cursor: str | None = Query(default=None, max_length=512),
    principal: Principal = Depends(
        require_role(Role.TENANT_ADMIN, Role.AUDITOR, Role.ANALYST)
    ),
    service: ConnectorService = Depends(get_connector_service),
) -> ConnectorListResponse | Response:
    result = await service.list_connectors(
        principal=principal,
        connector_type=connector_type,
        status_filter=status_filter,
        limit=limit,
        cursor=cursor,
    )
    cached = apply_etag_or_304(request, response, result.model_dump(mode="json"))
    if cached is not None:
        return cached
    return result


@connectors_v1_router.post(
    "",
    response_model=ConnectorResponse,
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(rate_limit_tenant("connectors_write"))],
    responses={
        400: {"model": ErrorEnvelope},
        401: {"model": ErrorEnvelope},
        403: {"model": ErrorEnvelope},
        404: {"model": ErrorEnvelope},
        409: {"model": ErrorEnvelope},
        422: {"model": ErrorEnvelope},
    },
    summary="Create a tenant-scoped connector with write-only encrypted credentials",
)
async def create_connector(
    request: Request,
    payload: ConnectorCreateRequest,
    principal: Principal = Depends(require_role(Role.TENANT_ADMIN)),
    session: AsyncSession = Depends(get_tenant_db_session),
    service: ConnectorService = Depends(get_connector_service),
) -> ConnectorResponse:
    client_ip = request.client.host if request.client else None
    result = await service.create_connector(
        payload=payload,
        principal=principal,
        ip_address=client_ip,
    )
    await session.commit()
    return result


@connectors_v1_router.post(
    "/{connector_id}/rotate-credentials",
    response_model=ConnectorResponse,
    dependencies=[Depends(rate_limit_tenant("connectors_write"))],
    responses={
        400: {"model": ErrorEnvelope},
        401: {"model": ErrorEnvelope},
        403: {"model": ErrorEnvelope},
        404: {"model": ErrorEnvelope},
        422: {"model": ErrorEnvelope},
    },
    summary="Rotate write-only encrypted credentials for a connector and reset failure state",
)
async def rotate_connector_credentials(
    connector_id: UUID,
    payload: ConnectorRotateCredentialsRequest,
    request: Request,
    principal: Principal = Depends(require_role(Role.TENANT_ADMIN)),
    session: AsyncSession = Depends(get_tenant_db_session),
    service: ConnectorService = Depends(get_connector_service),
) -> ConnectorResponse:
    client_ip = request.client.host if request.client else None
    result = await service.rotate_single_connector_credentials(
        connector_id=connector_id,
        payload=payload,
        principal=principal,
        ip_address=client_ip,
    )
    await session.commit()
    return result


@connectors_v1_router.post(
    "/rotate-keys",
    response_model=KeyRotationResponse,
    dependencies=[Depends(rate_limit_tenant("connectors_write"))],
    responses={
        401: {"model": ErrorEnvelope},
        403: {"model": ErrorEnvelope},
        500: {"model": ErrorEnvelope},
    },
    summary="Re-encrypt tenant connector credentials under the active ENCRYPTION_KEY",
)
async def rotate_connector_keys(
    request: Request,
    principal: Principal = Depends(require_role(Role.TENANT_ADMIN)),
    session: AsyncSession = Depends(get_tenant_db_session),
    service: ConnectorService = Depends(get_connector_service),
) -> KeyRotationResponse:
    client_ip = request.client.host if request.client else None
    result = await service.rotate_tenant_credentials(
        principal=principal,
        ip_address=client_ip,
    )
    await session.commit()
    return result


@connectors_v1_router.get(
    "/alerts",
    response_model=ConnectorAlertListResponse,
    dependencies=[Depends(rate_limit_tenant("connectors_read"))],
    responses={
        304: {"description": "Not Modified"},
        401: {"model": ErrorEnvelope},
        403: {"model": ErrorEnvelope},
    },
    summary="List tenant-scoped connector repeated-failure and stuck-run alerts",
)
async def list_connector_alerts(
    request: Request,
    response: Response,
    status_filter: ConnectorAlertStatus | None = Query(default=None, alias="status"),
    connector_id: UUID | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=100),
    principal: Principal = Depends(
        require_role(Role.TENANT_ADMIN, Role.AUDITOR, Role.ANALYST)
    ),
    alert_service: ConnectorAlertService = Depends(get_connector_alert_service),
) -> ConnectorAlertListResponse | Response:
    result = await alert_service.list_alerts(
        principal=principal,
        status_filter=status_filter,
        connector_id=connector_id,
        limit=limit,
    )
    cached = apply_etag_or_304(request, response, result.model_dump(mode="json"))
    if cached is not None:
        return cached
    return result


@connectors_v1_router.post(
    "/alerts/{alert_id}/acknowledge",
    response_model=ConnectorAlertResponse,
    dependencies=[Depends(rate_limit_tenant("connectors_write"))],
    responses={
        401: {"model": ErrorEnvelope},
        403: {"model": ErrorEnvelope},
        404: {"model": ErrorEnvelope},
    },
    summary="Acknowledge an open connector failure or stuck-run alert (tenant admin only)",
)
async def acknowledge_connector_alert(
    alert_id: UUID,
    request: Request,
    principal: Principal = Depends(require_role(Role.TENANT_ADMIN)),
    session: AsyncSession = Depends(get_tenant_db_session),
    alert_service: ConnectorAlertService = Depends(get_connector_alert_service),
) -> ConnectorAlertResponse:
    client_ip = request.client.host if request.client else None
    result = await alert_service.acknowledge_alert(
        alert_id=alert_id,
        principal=principal,
        ip_address=client_ip,
    )
    await session.commit()
    return result


@connectors_v1_router.post(
    "/generic/preview",
    response_model=GenericMappingPreviewResponse,
    dependencies=[Depends(rate_limit_tenant("connectors_read"))],
    responses={
        400: {"model": ErrorEnvelope},
        401: {"model": ErrorEnvelope},
        403: {"model": ErrorEnvelope},
        422: {"model": ErrorEnvelope},
    },
    summary="Dry-run a safe JSONPath generic connector mapping against sample JSON or CSV data",
)
async def preview_generic_connector_mapping(
    payload: GenericMappingPreviewRequest,
    principal: Principal = Depends(require_role(Role.TENANT_ADMIN, Role.ANALYST)),
    service: ConnectorService = Depends(get_connector_service),
) -> GenericMappingPreviewResponse:
    return service.preview_generic_mapping_dry_run(payload=payload, principal=principal)


@connectors_v1_router.get(
    "/mapping-templates",
    response_model=MappingTemplateListResponse,
    dependencies=[Depends(rate_limit_tenant("connectors_read"))],
    responses={
        304: {"description": "Not Modified"},
        401: {"model": ErrorEnvelope},
        403: {"model": ErrorEnvelope},
    },
    summary="List tenant-scoped reusable generic connector mapping templates",
)
async def list_mapping_templates(
    request: Request,
    response: Response,
    mode_filter: str | None = Query(default=None, alias="mode"),
    limit: int = Query(default=50, ge=1, le=100),
    cursor: str | None = Query(default=None, max_length=512),
    principal: Principal = Depends(
        require_role(Role.TENANT_ADMIN, Role.AUDITOR, Role.ANALYST)
    ),
    service: ConnectorService = Depends(get_connector_service),
) -> MappingTemplateListResponse | Response:
    result = await service.list_mapping_templates(
        principal=principal,
        mode_filter=mode_filter,
        limit=limit,
        cursor=cursor,
    )
    cached = apply_etag_or_304(request, response, result.model_dump(mode="json"))
    if cached is not None:
        return cached
    return result


@connectors_v1_router.post(
    "/mapping-templates",
    response_model=MappingTemplateResponse,
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(rate_limit_tenant("connectors_write"))],
    responses={
        400: {"model": ErrorEnvelope},
        401: {"model": ErrorEnvelope},
        403: {"model": ErrorEnvelope},
        409: {"model": ErrorEnvelope},
    },
    summary="Save a tenant-scoped generic connector mapping template",
)
async def create_mapping_template(
    request: Request,
    payload: MappingTemplateCreateRequest,
    principal: Principal = Depends(require_role(Role.TENANT_ADMIN)),
    session: AsyncSession = Depends(get_tenant_db_session),
    service: ConnectorService = Depends(get_connector_service),
) -> MappingTemplateResponse:
    client_ip = request.client.host if request.client else None
    result = await service.create_mapping_template(
        payload=payload,
        principal=principal,
        ip_address=client_ip,
    )
    await session.commit()
    return result


@connectors_v1_router.post(
    "/mapping-templates/import",
    response_model=MappingTemplateResponse,
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(rate_limit_tenant("connectors_write"))],
    responses={
        400: {"model": ErrorEnvelope},
        401: {"model": ErrorEnvelope},
        403: {"model": ErrorEnvelope},
        409: {"model": ErrorEnvelope},
    },
    summary="Import a portable credential-free generic mapping template into the active tenant",
)
async def import_mapping_template(
    request: Request,
    payload: MappingTemplateImportRequest,
    principal: Principal = Depends(require_role(Role.TENANT_ADMIN)),
    session: AsyncSession = Depends(get_tenant_db_session),
    service: ConnectorService = Depends(get_connector_service),
) -> MappingTemplateResponse:
    client_ip = request.client.host if request.client else None
    result = await service.import_mapping_template(
        payload=payload,
        principal=principal,
        ip_address=client_ip,
    )
    await session.commit()
    return result


@connectors_v1_router.get(
    "/mapping-templates/{template_id}/export",
    response_model=MappingTemplateExportResponse,
    dependencies=[Depends(rate_limit_tenant("connectors_read"))],
    responses={
        401: {"model": ErrorEnvelope},
        403: {"model": ErrorEnvelope},
        404: {"model": ErrorEnvelope},
    },
    summary="Export a tenant-scoped generic mapping template as portable JSON (strictly without credentials)",
)
async def export_mapping_template(
    template_id: UUID,
    principal: Principal = Depends(
        require_role(Role.TENANT_ADMIN, Role.AUDITOR, Role.ANALYST)
    ),
    service: ConnectorService = Depends(get_connector_service),
) -> MappingTemplateExportResponse:
    return await service.export_mapping_template(
        template_id=template_id,
        principal=principal,
    )


@connectors_v1_router.delete(
    "/mapping-templates/{template_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    dependencies=[Depends(rate_limit_tenant("connectors_write"))],
    responses={
        401: {"model": ErrorEnvelope},
        403: {"model": ErrorEnvelope},
        404: {"model": ErrorEnvelope},
    },
    summary="Delete a tenant-scoped generic mapping template",
)
async def delete_mapping_template(
    template_id: UUID,
    request: Request,
    principal: Principal = Depends(require_role(Role.TENANT_ADMIN)),
    session: AsyncSession = Depends(get_tenant_db_session),
    service: ConnectorService = Depends(get_connector_service),
) -> Response:
    client_ip = request.client.host if request.client else None
    await service.delete_mapping_template(
        template_id=template_id,
        principal=principal,
        ip_address=client_ip,
    )
    await session.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@connectors_v1_router.get(
    "/{connector_id}",
    response_model=ConnectorResponse,
    dependencies=[Depends(rate_limit_tenant("connectors_read"))],
    responses={
        304: {"description": "Not Modified"},
        401: {"model": ErrorEnvelope},
        403: {"model": ErrorEnvelope},
        404: {"model": ErrorEnvelope},
    },
    summary="Get a single connector's non-secret metadata",
)
async def get_connector(
    connector_id: UUID,
    request: Request,
    response: Response,
    principal: Principal = Depends(
        require_role(Role.TENANT_ADMIN, Role.AUDITOR, Role.ANALYST)
    ),
    service: ConnectorService = Depends(get_connector_service),
) -> ConnectorResponse | Response:
    client_ip = request.client.host if request.client else None
    result = await service.get_connector(
        connector_id=connector_id,
        principal=principal,
        ip_address=client_ip,
    )
    cached = apply_etag_or_304(request, response, result.model_dump(mode="json"))
    if cached is not None:
        return cached
    return result


@connectors_v1_router.patch(
    "/{connector_id}",
    response_model=ConnectorResponse,
    dependencies=[Depends(rate_limit_tenant("connectors_write"))],
    responses={
        401: {"model": ErrorEnvelope},
        403: {"model": ErrorEnvelope},
        404: {"model": ErrorEnvelope},
        409: {"model": ErrorEnvelope},
        422: {"model": ErrorEnvelope},
    },
    summary="Update connector metadata, schedule, or replace write-only credentials",
)
async def update_connector(
    connector_id: UUID,
    payload: ConnectorUpdateRequest,
    request: Request,
    principal: Principal = Depends(require_role(Role.TENANT_ADMIN)),
    session: AsyncSession = Depends(get_tenant_db_session),
    service: ConnectorService = Depends(get_connector_service),
) -> ConnectorResponse:
    client_ip = request.client.host if request.client else None
    result = await service.update_connector(
        connector_id=connector_id,
        payload=payload,
        principal=principal,
        ip_address=client_ip,
    )
    await session.commit()
    return result


@connectors_v1_router.post(
    "/{connector_id}/test",
    response_model=ConnectorTestResponse,
    dependencies=[Depends(rate_limit_tenant("connectors_write"))],
    responses={
        401: {"model": ErrorEnvelope},
        403: {"model": ErrorEnvelope},
        404: {"model": ErrorEnvelope},
    },
    summary="Validate read-only connector credentials without mutating vendor state",
)
async def test_connector(
    connector_id: UUID,
    request: Request,
    principal: Principal = Depends(require_role(Role.TENANT_ADMIN)),
    session: AsyncSession = Depends(get_tenant_db_session),
    service: ConnectorService = Depends(get_connector_service),
) -> ConnectorTestResponse:
    client_ip = request.client.host if request.client else None
    result = await service.test_connector(
        connector_id=connector_id,
        principal=principal,
        ip_address=client_ip,
    )
    await session.commit()
    return result


@connectors_v1_router.post(
    "/{connector_id}/disable",
    response_model=ConnectorResponse,
    dependencies=[Depends(rate_limit_tenant("connectors_write"))],
    responses={
        401: {"model": ErrorEnvelope},
        403: {"model": ErrorEnvelope},
        404: {"model": ErrorEnvelope},
    },
    summary="Disable a connector so scheduled and manual sync runs are blocked",
)
async def disable_connector(
    connector_id: UUID,
    request: Request,
    principal: Principal = Depends(require_role(Role.TENANT_ADMIN)),
    session: AsyncSession = Depends(get_tenant_db_session),
    service: ConnectorService = Depends(get_connector_service),
) -> ConnectorResponse:
    client_ip = request.client.host if request.client else None
    result = await service.set_connector_status(
        connector_id=connector_id,
        status_target=ConnectorStatus.DISABLED,
        principal=principal,
        ip_address=client_ip,
    )
    await session.commit()
    return result


@connectors_v1_router.post(
    "/{connector_id}/enable",
    response_model=ConnectorResponse,
    dependencies=[Depends(rate_limit_tenant("connectors_write"))],
    responses={
        401: {"model": ErrorEnvelope},
        403: {"model": ErrorEnvelope},
        404: {"model": ErrorEnvelope},
    },
    summary="Re-enable a previously disabled connector",
)
async def enable_connector(
    connector_id: UUID,
    request: Request,
    principal: Principal = Depends(require_role(Role.TENANT_ADMIN)),
    session: AsyncSession = Depends(get_tenant_db_session),
    service: ConnectorService = Depends(get_connector_service),
) -> ConnectorResponse:
    client_ip = request.client.host if request.client else None
    result = await service.set_connector_status(
        connector_id=connector_id,
        status_target=ConnectorStatus.ACTIVE,
        principal=principal,
        ip_address=client_ip,
    )
    await session.commit()
    return result


@connectors_v1_router.post(
    "/{connector_id}/runs",
    response_model=SyncRunResponse,
    status_code=status.HTTP_202_ACCEPTED,
    dependencies=[Depends(rate_limit_tenant("connectors_run"))],
    responses={
        401: {"model": ErrorEnvelope},
        403: {"model": ErrorEnvelope},
        404: {"model": ErrorEnvelope},
        409: {"model": ErrorEnvelope},
    },
    summary="Run or resume an idempotent connector sync within the serverless time budget",
)
async def trigger_connector_sync(
    connector_id: UUID,
    request: Request,
    payload: SyncRunTriggerRequest | None = None,
    principal: Principal = Depends(require_role(Role.TENANT_ADMIN)),
    session: AsyncSession = Depends(get_tenant_db_session),
    service: ConnectorService = Depends(get_connector_service),
) -> SyncRunResponse:
    client_ip = request.client.host if request.client else None
    result = await service.run_or_resume_sync(
        connector_id=connector_id,
        request=payload or SyncRunTriggerRequest(),
        principal=principal,
        ip_address=client_ip,
    )
    await session.commit()
    return result


@connectors_v1_router.get(
    "/{connector_id}/runs",
    response_model=SyncRunListResponse,
    dependencies=[Depends(rate_limit_tenant("connectors_read"))],
    responses={
        304: {"description": "Not Modified"},
        400: {"model": ErrorEnvelope},
        401: {"model": ErrorEnvelope},
        403: {"model": ErrorEnvelope},
        404: {"model": ErrorEnvelope},
    },
    summary="List cursor-paginated sync history with counts and error summaries",
)
async def list_connector_runs(
    connector_id: UUID,
    request: Request,
    response: Response,
    status_filter: SyncRunStatus | None = Query(default=None, alias="status"),
    limit: int = Query(default=25, ge=1, le=100),
    cursor: str | None = Query(default=None, max_length=512),
    principal: Principal = Depends(
        require_role(Role.TENANT_ADMIN, Role.AUDITOR, Role.ANALYST)
    ),
    service: ConnectorService = Depends(get_connector_service),
) -> SyncRunListResponse | Response:
    client_ip = request.client.host if request.client else None
    result = await service.list_sync_runs(
        connector_id=connector_id,
        principal=principal,
        status_filter=status_filter,
        limit=limit,
        cursor=cursor,
        ip_address=client_ip,
    )
    cached = apply_etag_or_304(request, response, result.model_dump(mode="json"))
    if cached is not None:
        return cached
    return result


@connectors_v1_router.get(
    "/{connector_id}/runs/{run_id}",
    response_model=SyncRunResponse,
    dependencies=[Depends(rate_limit_tenant("connectors_read"))],
    responses={
        304: {"description": "Not Modified"},
        401: {"model": ErrorEnvelope},
        403: {"model": ErrorEnvelope},
        404: {"model": ErrorEnvelope},
    },
    summary="Inspect a single sync run including resumable cursor state and counts",
)
async def get_connector_run(
    connector_id: UUID,
    run_id: UUID,
    request: Request,
    response: Response,
    principal: Principal = Depends(
        require_role(Role.TENANT_ADMIN, Role.AUDITOR, Role.ANALYST)
    ),
    service: ConnectorService = Depends(get_connector_service),
) -> SyncRunResponse | Response:
    client_ip = request.client.host if request.client else None
    result = await service.get_sync_run(
        connector_id=connector_id,
        run_id=run_id,
        principal=principal,
        ip_address=client_ip,
    )
    cached = apply_etag_or_304(request, response, result.model_dump(mode="json"))
    if cached is not None:
        return cached
    return result
