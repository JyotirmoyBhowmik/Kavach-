from __future__ import annotations

from uuid import UUID

from fastapi import APIRouter, Depends, File, Query, Request, Response, UploadFile, status
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import get_settings
from app.core.database import get_tenant_db_session
from app.core.encoding import build_content_disposition
from app.core.encryption import CredentialEncryptionService
from app.core.errors import AuthorizationError, ErrorEnvelope
from app.core.etag import apply_etag_or_304
from app.core.rate_limit import extract_client_ip, rate_limit_tenant
from app.core.security import Principal, Role, require_role
from app.repositories.audit_repository import AuditRepository
from app.repositories.finding_repository import FindingRepository
from app.repositories.integration_repository import IntegrationRepository
from app.schemas.finding import (
    FindingAssignRequest,
    FindingAttachmentResponse,
    FindingBulkActionRequest,
    FindingBulkActionResponse,
    FindingCommentCreateRequest,
    FindingCommentResponse,
    FindingDetailResponse,
    FindingExceptionDecisionRequest,
    FindingExceptionRequest,
    FindingExceptionResponse,
    FindingListResponse,
    FindingSavedFilterCreateRequest,
    FindingSavedFilterListResponse,
    FindingSavedFilterResponse,
    FindingTransitionRequest,
    RemediationSweepSummaryResponse,
    TenantSlaPolicyResponse,
    TenantSlaPolicyUpdateRequest,
)
from app.schemas.patch_plan import FleetPatchPlanResponse, FleetSortKeyLiteral
from app.services.finding_service import FindingService
from app.services.outbound_webhook_service import OutboundWebhookService
from app.services.patch_plan_service import PatchPlanService
from app.services.remediation_notifications import NotificationDispatcher
from app.services.ticketing_service import TicketingIntegrationService

findings_v1_router = APIRouter(prefix="/findings", tags=["findings"])


def get_finding_service(
    session: AsyncSession = Depends(get_tenant_db_session),
) -> FindingService:
    settings = get_settings()
    finding_repo = FindingRepository(session)
    audit_repo = AuditRepository(session)
    integration_repo = IntegrationRepository(session)
    encryption = CredentialEncryptionService.from_settings(settings)
    webhook_service = OutboundWebhookService(
        integration_repo=integration_repo,
        audit_repo=audit_repo,
        settings=settings,
        encryption_service=encryption,
    )
    ticketing_service = TicketingIntegrationService(
        integration_repo=integration_repo,
        finding_repo=finding_repo,
        audit_repo=audit_repo,
        settings=settings,
        encryption_service=encryption,
        outbound_webhook_service=webhook_service,
    )
    return FindingService(
        finding_repo=finding_repo,
        audit_repo=audit_repo,
        settings=settings,
        dispatcher=NotificationDispatcher(settings=settings),
        ticketing_service=ticketing_service,
        outbound_webhook_service=webhook_service,
    )


@findings_v1_router.get(
    "",
    response_model=FindingListResponse,
    dependencies=[Depends(rate_limit_tenant("findings_read"))],
    responses={
        304: {"description": "Not Modified (ETag matched If-None-Match)"},
        401: {"model": ErrorEnvelope},
    },
    summary="List tenant- and group-scoped findings with remediation metadata and SLA status",
)
async def list_findings(
    request: Request,
    response: Response,
    status_filter: list[str] | None = Query(default=None, alias="status"),
    severity: list[str] | None = Query(default=None),
    asset_id: UUID | None = Query(default=None),
    assigned_to_user_id: UUID | None = Query(default=None),
    assigned_to_group_id: UUID | None = Query(default=None),
    unassigned_only: bool = Query(default=False),
    scanner: str | None = Query(default=None, max_length=64),
    is_kev: bool | None = Query(default=None),
    overdue_only: bool = Query(default=False),
    search: str | None = Query(default=None, max_length=120),
    limit: int = Query(default=100, ge=1, le=250),
    offset: int = Query(default=0, ge=0),
    principal: Principal = Depends(
        require_role(
            Role.TENANT_ADMIN,
            Role.ANALYST,
            Role.REMEDIATOR,
            Role.AUDITOR,
            required_scopes=("findings:read",),
        )
    ),
    service: FindingService = Depends(get_finding_service),
) -> FindingListResponse | Response:
    result = await service.list_findings(
        principal=principal,
        statuses=status_filter,
        severities=severity,
        asset_id=asset_id,
        assigned_to_user_id=assigned_to_user_id,
        assigned_to_group_id=assigned_to_group_id,
        unassigned_only=unassigned_only,
        scanner=scanner,
        is_kev=is_kev,
        overdue_only=overdue_only,
        search=search,
        limit=limit,
        offset=offset,
    )
    return apply_etag_or_304(request, response, result)


@findings_v1_router.get(
    "/patch-plan",
    response_model=FleetPatchPlanResponse,
    dependencies=[Depends(rate_limit_tenant("findings_read"))],
    summary="Aggregate open findings into a fleet-level suggested patch plan sorted by risk reduction",
)
async def get_fleet_patch_plan(
    sort_by: FleetSortKeyLiteral = Query(default="risk_reduction"),
    limit: int = Query(default=500, ge=1, le=1000),
    principal: Principal = Depends(
        require_role(
            Role.TENANT_ADMIN,
            Role.ANALYST,
            Role.REMEDIATOR,
            Role.AUDITOR,
            Role.EXECUTIVE,
            required_scopes=("findings:read",),
        )
    ),
    session: AsyncSession = Depends(get_tenant_db_session),
) -> FleetPatchPlanResponse:
    service = PatchPlanService(finding_repo=FindingRepository(session))
    return await service.get_fleet_patch_plan(
        principal=principal,
        sort_by=sort_by,
        limit=limit,
    )


@findings_v1_router.get(
    "/sla-policy",
    response_model=TenantSlaPolicyResponse,
    dependencies=[Depends(rate_limit_tenant("findings_read"))],
    summary="Get tenant remediation SLA windows by severity",
)
async def get_sla_policy(
    principal: Principal = Depends(
        require_role(
            Role.TENANT_ADMIN,
            Role.ANALYST,
            Role.REMEDIATOR,
            Role.AUDITOR,
            required_scopes=("findings:read",),
        )
    ),
    service: FindingService = Depends(get_finding_service),
) -> TenantSlaPolicyResponse:
    return await service.get_sla_policy(principal=principal)


@findings_v1_router.put(
    "/sla-policy",
    response_model=TenantSlaPolicyResponse,
    dependencies=[Depends(rate_limit_tenant("findings_write"))],
    responses={
        401: {"model": ErrorEnvelope},
        403: {"model": ErrorEnvelope},
        422: {"model": ErrorEnvelope},
    },
    summary="Update tenant remediation SLA policy by severity and recompute SLA deadlines (tenant_admin)",
)
async def update_sla_policy(
    payload: TenantSlaPolicyUpdateRequest,
    request: Request,
    principal: Principal = Depends(
        require_role(Role.TENANT_ADMIN, required_scopes=("findings:write",))
    ),
    session: AsyncSession = Depends(get_tenant_db_session),
    service: FindingService = Depends(get_finding_service),
) -> TenantSlaPolicyResponse:
    client_ip = request.client.host if request.client else None
    try:
        result = await service.update_sla_policy(
            payload=payload,
            principal=principal,
            ip_address=client_ip,
        )
        await session.commit()
        return result
    except Exception:
        await session.commit()
        raise


@findings_v1_router.post(
    "/{finding_id}/verify-check",
    response_model=FindingDetailResponse,
    dependencies=[Depends(rate_limit_tenant("findings_write"))],
    responses={
        401: {"model": ErrorEnvelope},
        403: {"model": ErrorEnvelope},
        404: {"model": ErrorEnvelope},
        409: {"model": ErrorEnvelope},
    },
    summary="Schedule or re-trigger targeted verification (agent inventory or authorized rescan) for a fixed finding",
)
async def trigger_finding_verification_check(
    finding_id: UUID,
    request: Request,
    principal: Principal = Depends(
        require_role(
            Role.TENANT_ADMIN,
            Role.ANALYST,
            Role.REMEDIATOR,
            required_scopes=("findings:write",),
        )
    ),
    session: AsyncSession = Depends(get_tenant_db_session),
    service: FindingService = Depends(get_finding_service),
) -> FindingDetailResponse:
    client_ip = extract_client_ip(request)
    try:
        result = await service.trigger_verification_check(
            finding_id=finding_id,
            principal=principal,
            ip_address=client_ip,
        )
        await session.commit()
        return result
    except Exception:
        await session.commit()
        raise


@findings_v1_router.get(
    "/saved-filters",
    response_model=FindingSavedFilterListResponse,
    dependencies=[Depends(rate_limit_tenant("findings_read"))],
    summary="List personal and shared saved filter presets for findings",
)
async def list_saved_filters(
    principal: Principal = Depends(
        require_role(
            Role.TENANT_ADMIN,
            Role.ANALYST,
            Role.REMEDIATOR,
            Role.AUDITOR,
            required_scopes=("findings:read",),
        )
    ),
    service: FindingService = Depends(get_finding_service),
) -> FindingSavedFilterListResponse:
    return await service.list_saved_filters(principal=principal)


@findings_v1_router.post(
    "/saved-filters",
    response_model=FindingSavedFilterResponse,
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(rate_limit_tenant("findings_write"))],
    summary="Save a findings filter preset",
)
async def create_saved_filter(
    payload: FindingSavedFilterCreateRequest,
    request: Request,
    principal: Principal = Depends(
        require_role(
            Role.TENANT_ADMIN,
            Role.ANALYST,
            Role.REMEDIATOR,
            required_scopes=("findings:write",),
        )
    ),
    session: AsyncSession = Depends(get_tenant_db_session),
    service: FindingService = Depends(get_finding_service),
) -> FindingSavedFilterResponse:
    client_ip = extract_client_ip(request)
    result = await service.create_saved_filter(
        payload=payload,
        principal=principal,
        ip_address=client_ip,
    )
    await session.commit()
    return result


@findings_v1_router.delete(
    "/saved-filters/{filter_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    dependencies=[Depends(rate_limit_tenant("findings_write"))],
    summary="Delete a saved findings filter preset",
)
async def delete_saved_filter(
    filter_id: UUID,
    request: Request,
    principal: Principal = Depends(
        require_role(
            Role.TENANT_ADMIN,
            Role.ANALYST,
            Role.REMEDIATOR,
            required_scopes=("findings:write",),
        )
    ),
    session: AsyncSession = Depends(get_tenant_db_session),
    service: FindingService = Depends(get_finding_service),
) -> Response:
    client_ip = extract_client_ip(request)
    await service.delete_saved_filter(
        filter_id=filter_id,
        principal=principal,
        ip_address=client_ip,
    )
    await session.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@findings_v1_router.post(
    "/bulk",
    response_model=FindingBulkActionResponse,
    dependencies=[Depends(rate_limit_tenant("findings_write"))],
    summary="Perform bulk status transition or assignment across findings",
)
async def bulk_finding_action(
    payload: FindingBulkActionRequest,
    request: Request,
    principal: Principal = Depends(
        require_role(
            Role.TENANT_ADMIN,
            Role.ANALYST,
            Role.REMEDIATOR,
            required_scopes=("findings:write",),
        )
    ),
    session: AsyncSession = Depends(get_tenant_db_session),
    service: FindingService = Depends(get_finding_service),
) -> FindingBulkActionResponse:
    client_ip = extract_client_ip(request)
    result = await service.bulk_action(
        payload=payload,
        principal=principal,
        ip_address=client_ip,
    )
    await session.commit()
    return result


@findings_v1_router.post(
    "/sweep-sla-exceptions",
    response_model=RemediationSweepSummaryResponse,
    dependencies=[Depends(rate_limit_tenant("findings_write"))],
    summary="Run SLA approaching/breach and expired-exception auto-reopen sweep for the tenant (tenant_admin)",
)
async def sweep_sla_and_exceptions(
    principal: Principal = Depends(
        require_role(Role.TENANT_ADMIN, required_scopes=("findings:write",))
    ),
    session: AsyncSession = Depends(get_tenant_db_session),
    service: FindingService = Depends(get_finding_service),
) -> RemediationSweepSummaryResponse:
    if not principal.is_tenant_admin:
        raise AuthorizationError("Only tenant_admin users can trigger a tenant remediation sweep.")
    result = await service.sweep_tenant_remediation(tenant_id=principal.tenant_id)
    await session.commit()
    return result


@findings_v1_router.get(
    "/{finding_id}",
    response_model=FindingDetailResponse,
    dependencies=[Depends(rate_limit_tenant("findings_read"))],
    responses={
        304: {"description": "Not Modified (ETag matched If-None-Match)"},
        401: {"model": ErrorEnvelope},
        403: {"model": ErrorEnvelope},
        404: {"model": ErrorEnvelope},
    },
    summary="Get full remediation detail, timeline, sources, comments, attachments, and exceptions for a finding",
)
async def get_finding_detail(
    finding_id: UUID,
    request: Request,
    response: Response,
    principal: Principal = Depends(
        require_role(
            Role.TENANT_ADMIN,
            Role.ANALYST,
            Role.REMEDIATOR,
            Role.AUDITOR,
            required_scopes=("findings:read",),
        )
    ),
    session: AsyncSession = Depends(get_tenant_db_session),
    service: FindingService = Depends(get_finding_service),
) -> FindingDetailResponse | Response:
    client_ip = request.client.host if request.client else None
    try:
        result = await service.get_finding_detail(
            finding_id=finding_id,
            principal=principal,
            ip_address=client_ip,
        )
        return apply_etag_or_304(request, response, result)
    except AuthorizationError:
        await session.commit()
        raise


@findings_v1_router.post(
    "/{finding_id}/transition",
    response_model=FindingDetailResponse,
    dependencies=[Depends(rate_limit_tenant("findings_write"))],
    responses={
        401: {"model": ErrorEnvelope},
        403: {"model": ErrorEnvelope},
        404: {"model": ErrorEnvelope},
        409: {"model": ErrorEnvelope},
        422: {"model": ErrorEnvelope},
    },
    summary="Transition a finding through the server-enforced remediation state machine",
)
async def transition_finding(
    finding_id: UUID,
    payload: FindingTransitionRequest,
    request: Request,
    principal: Principal = Depends(
        require_role(
            Role.TENANT_ADMIN,
            Role.ANALYST,
            Role.REMEDIATOR,
            required_scopes=("findings:write",),
        )
    ),
    session: AsyncSession = Depends(get_tenant_db_session),
    service: FindingService = Depends(get_finding_service),
) -> FindingDetailResponse:
    client_ip = request.client.host if request.client else None
    try:
        result = await service.transition_finding(
            finding_id=finding_id,
            payload=payload,
            principal=principal,
            ip_address=client_ip,
        )
        await session.commit()
        return result
    except Exception:
        await session.commit()
        raise


@findings_v1_router.post(
    "/{finding_id}/assign",
    response_model=FindingDetailResponse,
    dependencies=[Depends(rate_limit_tenant("findings_write"))],
    responses={
        401: {"model": ErrorEnvelope},
        403: {"model": ErrorEnvelope},
        404: {"model": ErrorEnvelope},
    },
    summary="Assign or unassign a finding to a tenant user or group",
)
async def assign_finding(
    finding_id: UUID,
    payload: FindingAssignRequest,
    request: Request,
    principal: Principal = Depends(
        require_role(
            Role.TENANT_ADMIN,
            Role.ANALYST,
            Role.REMEDIATOR,
            required_scopes=("findings:write",),
        )
    ),
    session: AsyncSession = Depends(get_tenant_db_session),
    service: FindingService = Depends(get_finding_service),
) -> FindingDetailResponse:
    client_ip = request.client.host if request.client else None
    try:
        result = await service.assign_finding(
            finding_id=finding_id,
            payload=payload,
            principal=principal,
            ip_address=client_ip,
        )
        await session.commit()
        return result
    except Exception:
        await session.commit()
        raise


@findings_v1_router.post(
    "/{finding_id}/comments",
    response_model=FindingCommentResponse,
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(rate_limit_tenant("findings_write"))],
    summary="Post a remediation comment on a finding",
)
async def add_finding_comment(
    finding_id: UUID,
    payload: FindingCommentCreateRequest,
    request: Request,
    principal: Principal = Depends(
        require_role(
            Role.TENANT_ADMIN,
            Role.ANALYST,
            Role.REMEDIATOR,
            required_scopes=("findings:write",),
        )
    ),
    session: AsyncSession = Depends(get_tenant_db_session),
    service: FindingService = Depends(get_finding_service),
) -> FindingCommentResponse:
    client_ip = extract_client_ip(request)
    try:
        result = await service.add_comment(
            finding_id=finding_id,
            payload=payload,
            principal=principal,
            ip_address=client_ip,
        )
        await session.commit()
        return result
    except Exception:
        await session.commit()
        raise


@findings_v1_router.post(
    "/{finding_id}/attachments",
    response_model=FindingAttachmentResponse,
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(rate_limit_tenant("findings_write"))],
    responses={
        401: {"model": ErrorEnvelope},
        403: {"model": ErrorEnvelope},
        404: {"model": ErrorEnvelope},
        413: {"model": ErrorEnvelope},
        422: {"model": ErrorEnvelope},
    },
    summary="Upload size-limited remediation evidence attachment (<= 2 MiB)",
)
async def upload_finding_attachment(
    finding_id: UUID,
    request: Request,
    file: UploadFile = File(...),
    principal: Principal = Depends(
        require_role(
            Role.TENANT_ADMIN,
            Role.ANALYST,
            Role.REMEDIATOR,
            required_scopes=("findings:write",),
        )
    ),
    session: AsyncSession = Depends(get_tenant_db_session),
    service: FindingService = Depends(get_finding_service),
) -> FindingAttachmentResponse:
    client_ip = extract_client_ip(request)
    max_bytes = int(get_settings().remediation_attachment_max_bytes)
    content = await file.read(max_bytes + 1)
    try:
        result = await service.upload_attachment(
            finding_id=finding_id,
            filename=file.filename,
            content_type=file.content_type,
            content_bytes=content,
            principal=principal,
            ip_address=client_ip,
        )
        await session.commit()
        return result
    except Exception:
        await session.commit()
        raise


@findings_v1_router.get(
    "/{finding_id}/attachments/{attachment_id}/download",
    dependencies=[Depends(rate_limit_tenant("findings_read"))],
    summary="Download an evidence attachment with safe attachment disposition headers",
)
async def download_finding_attachment(
    finding_id: UUID,
    attachment_id: UUID,
    request: Request,
    principal: Principal = Depends(
        require_role(
            Role.TENANT_ADMIN,
            Role.ANALYST,
            Role.REMEDIATOR,
            Role.AUDITOR,
            required_scopes=("findings:read",),
        )
    ),
    session: AsyncSession = Depends(get_tenant_db_session),
    service: FindingService = Depends(get_finding_service),
) -> Response:
    client_ip = extract_client_ip(request)
    try:
        att = await service.download_attachment(
            finding_id=finding_id,
            attachment_id=attachment_id,
            principal=principal,
            ip_address=client_ip,
        )
        return Response(
            content=att.content_bytes,
            media_type="application/octet-stream",
            headers={
                "Content-Disposition": build_content_disposition(
                    att.filename, fallback="attachment.bin"
                ),
                "Content-Security-Policy": "sandbox; default-src 'none'",
                "X-Content-Type-Options": "nosniff",
            },
        )
    except AuthorizationError:
        await session.commit()
        raise


@findings_v1_router.post(
    "/{finding_id}/exceptions",
    response_model=FindingExceptionResponse,
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(rate_limit_tenant("findings_write"))],
    summary="Request a time-bound risk_accepted or false_positive exception",
)
async def request_finding_exception(
    finding_id: UUID,
    payload: FindingExceptionRequest,
    request: Request,
    principal: Principal = Depends(
        require_role(
            Role.TENANT_ADMIN,
            Role.ANALYST,
            Role.REMEDIATOR,
            required_scopes=("findings:write",),
        )
    ),
    session: AsyncSession = Depends(get_tenant_db_session),
    service: FindingService = Depends(get_finding_service),
) -> FindingExceptionResponse:
    client_ip = extract_client_ip(request)
    try:
        result = await service.request_exception(
            finding_id=finding_id,
            payload=payload,
            principal=principal,
            ip_address=client_ip,
        )
        await session.commit()
        return result
    except Exception:
        await session.commit()
        raise


@findings_v1_router.post(
    "/{finding_id}/exceptions/{exception_id}/decide",
    response_model=FindingExceptionResponse,
    dependencies=[Depends(rate_limit_tenant("findings_write"))],
    responses={
        401: {"model": ErrorEnvelope},
        403: {"model": ErrorEnvelope},
        404: {"model": ErrorEnvelope},
        409: {"model": ErrorEnvelope},
    },
    summary="Approve or reject a finding exception (enforces 4-eyes approver != requester)",
)
async def decide_finding_exception(
    finding_id: UUID,
    exception_id: UUID,
    payload: FindingExceptionDecisionRequest,
    request: Request,
    principal: Principal = Depends(
        require_role(Role.TENANT_ADMIN, Role.ANALYST, required_scopes=("findings:write",))
    ),
    session: AsyncSession = Depends(get_tenant_db_session),
    service: FindingService = Depends(get_finding_service),
) -> FindingExceptionResponse:
    client_ip = extract_client_ip(request)
    try:
        result = await service.decide_exception(
            finding_id=finding_id,
            exception_id=exception_id,
            payload=payload,
            principal=principal,
            ip_address=client_ip,
        )
        await session.commit()
        return result
    except Exception:
        await session.commit()
        raise
