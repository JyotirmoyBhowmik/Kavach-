"""Tenant- and scope-enforced FastAPI endpoints for vulnerability assessments and reports."""

from __future__ import annotations

from uuid import UUID

from fastapi import APIRouter, Depends, Query, Request, Response, status
from fastapi.responses import StreamingResponse
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import Settings, get_settings
from app.core.database import get_tenant_db_session
from app.core.encoding import build_content_disposition
from app.core.errors import ErrorEnvelope
from app.core.rate_limit import extract_client_ip, rate_limit_tenant
from app.core.security import Principal, Role, require_role
from app.models.assessment import AssessmentReportType
from app.repositories.assessment_repository import AssessmentRepository
from app.repositories.audit_repository import AuditRepository
from app.schemas.assessments import (
    AssessmentCreateRequest,
    AssessmentDetailResponse,
    AssessmentDiffResponse,
    AssessmentListResponse,
    AssessmentReportCreateRequest,
    AssessmentReportListResponse,
    AssessmentReportSummaryResponse,
)
from app.schemas.reporting import (
    ReportEmailDeliverRequest,
    ReportEmailDeliverResponse,
    ReportEmailDeliveryItem,
    ReportShareLinkRequest,
    ReportShareLinkResponse,
)
from app.services.assessment_service import AssessmentService

assessments_v1_router = APIRouter(tags=["assessments-and-reports"])

_READ_ROLES = (
    Role.PLATFORM_ADMIN,
    Role.TENANT_ADMIN,
    Role.ANALYST,
    Role.REMEDIATOR,
    Role.AUDITOR,
    Role.EXECUTIVE,
)

_CREATE_ASSESSMENT_ROLES = (
    Role.PLATFORM_ADMIN,
    Role.TENANT_ADMIN,
    Role.ANALYST,
)

_GENERATE_REPORT_ROLES = (
    Role.PLATFORM_ADMIN,
    Role.TENANT_ADMIN,
    Role.ANALYST,
    Role.REMEDIATOR,
    Role.AUDITOR,
    Role.EXECUTIVE,
)


def get_assessment_service(
    session: AsyncSession = Depends(get_tenant_db_session),
    settings: Settings = Depends(get_settings),
) -> AssessmentService:
    return AssessmentService(
        assessment_repo=AssessmentRepository(session),
        audit_repo=AuditRepository(session),
        settings=settings,
    )


@assessments_v1_router.get(
    "/assessments",
    response_model=AssessmentListResponse,
    dependencies=[Depends(rate_limit_tenant("assessments_read"))],
    responses={401: {"model": ErrorEnvelope}, 403: {"model": ErrorEnvelope}},
    summary="List point-in-time vulnerability assessments visible in caller scope",
)
async def list_assessments(
    limit: int = Query(default=50, ge=1, le=200),
    principal: Principal = Depends(require_role(*_READ_ROLES, required_scopes=("reports:read",))),
    service: AssessmentService = Depends(get_assessment_service),
) -> AssessmentListResponse:
    return await service.list_assessments(principal=principal, limit=limit)


@assessments_v1_router.post(
    "/assessments",
    response_model=AssessmentDetailResponse,
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(rate_limit_tenant("assessments_write"))],
    responses={
        401: {"model": ErrorEnvelope},
        403: {"model": ErrorEnvelope},
        404: {"model": ErrorEnvelope},
        422: {"model": ErrorEnvelope},
    },
    summary="Capture an immutable point-in-time vulnerability and configuration assessment snapshot",
)
async def create_assessment(
    payload: AssessmentCreateRequest,
    request: Request,
    principal: Principal = Depends(
        require_role(*_CREATE_ASSESSMENT_ROLES, required_scopes=("reports:write",))
    ),
    session: AsyncSession = Depends(get_tenant_db_session),
    settings: Settings = Depends(get_settings),
    service: AssessmentService = Depends(get_assessment_service),
) -> AssessmentDetailResponse:
    result = await service.create_assessment(
        principal=principal,
        payload=payload,
        ip_address=extract_client_ip(request, settings),
    )
    await session.commit()
    return result


@assessments_v1_router.get(
    "/assessments/reports/download-signed",
    dependencies=[Depends(rate_limit_tenant("reports_read"))],
    responses={
        401: {"model": ErrorEnvelope},
        403: {"model": ErrorEnvelope},
        404: {"model": ErrorEnvelope},
        410: {"model": ErrorEnvelope},
    },
    summary="Download an assessment report via HMAC-signed, expiring, tenant-scoped token (audit-logged)",
)
async def download_assessment_report_signed(
    request: Request,
    token: str = Query(..., min_length=16, max_length=2048),
    principal: Principal = Depends(require_role(*_READ_ROLES, required_scopes=("reports:read",))),
    session: AsyncSession = Depends(get_tenant_db_session),
    settings: Settings = Depends(get_settings),
    service: AssessmentService = Depends(get_assessment_service),
) -> Response:
    record, payload = await service.download_report_signed(
        principal=principal,
        token=token,
        ip_address=extract_client_ip(request, settings),
    )
    await session.commit()
    return Response(
        content=payload,
        media_type=record.content_type,
        headers={
            "Content-Disposition": build_content_disposition(
                record.filename, fallback="kavach-assessment-report.bin"
            ),
            "Content-Security-Policy": "sandbox; default-src 'none'",
            "Content-Length": str(len(payload)),
            "X-Content-SHA256": record.content_sha256,
            "Cache-Control": "no-store",
            "X-Content-Type-Options": "nosniff",
        },
    )


@assessments_v1_router.post(
    "/assessments/reports/{report_id}/share-link",
    response_model=ReportShareLinkResponse,
    dependencies=[Depends(rate_limit_tenant("reports_write"))],
    responses={
        401: {"model": ErrorEnvelope},
        403: {"model": ErrorEnvelope},
        404: {"model": ErrorEnvelope},
    },
    summary="Mint a tenant-scoped, HMAC-signed, expiring download link for an assessment report",
)
async def create_assessment_report_share_link(
    report_id: UUID,
    payload: ReportShareLinkRequest,
    request: Request,
    principal: Principal = Depends(require_role(*_READ_ROLES, required_scopes=("reports:write",))),
    session: AsyncSession = Depends(get_tenant_db_session),
    settings: Settings = Depends(get_settings),
    service: AssessmentService = Depends(get_assessment_service),
) -> ReportShareLinkResponse:
    url, exp_dt = await service.create_share_link(
        principal=principal,
        report_id=report_id,
        ttl_hours=payload.ttl_hours,
        recipient_email=payload.recipient_email,
        ip_address=extract_client_ip(request, settings),
    )
    await session.commit()
    return ReportShareLinkResponse(
        report_id=report_id,
        report_kind="assessment",
        download_url=url,
        expires_at=exp_dt,
    )


@assessments_v1_router.post(
    "/assessments/reports/{report_id}/email",
    response_model=ReportEmailDeliverResponse,
    dependencies=[Depends(rate_limit_tenant("reports_write"))],
    responses={
        401: {"model": ErrorEnvelope},
        403: {"model": ErrorEnvelope},
        404: {"model": ErrorEnvelope},
    },
    summary="Deliver an assessment report by email with signed, expiring download links",
)
async def email_assessment_report(
    report_id: UUID,
    payload: ReportEmailDeliverRequest,
    request: Request,
    principal: Principal = Depends(
        require_role(*_GENERATE_REPORT_ROLES, required_scopes=("reports:write",))
    ),
    session: AsyncSession = Depends(get_tenant_db_session),
    settings: Settings = Depends(get_settings),
    service: AssessmentService = Depends(get_assessment_service),
) -> ReportEmailDeliverResponse:
    deliveries = await service.email_report(
        principal=principal,
        report_id=report_id,
        recipients=payload.recipients,
        ttl_hours=payload.ttl_hours,
        ip_address=extract_client_ip(request, settings),
    )
    await session.commit()
    items = [ReportEmailDeliveryItem.model_validate(d) for d in deliveries]
    return ReportEmailDeliverResponse(
        report_id=report_id,
        report_kind="assessment",
        deliveries=items,
        sent_count=sum(1 for i in items if i.status == "sent"),
        failed_count=sum(1 for i in items if i.status == "failed"),
    )


@assessments_v1_router.get(
    "/assessments/reports/{report_id}/download",
    dependencies=[Depends(rate_limit_tenant("reports_read"))],
    responses={
        401: {"model": ErrorEnvelope},
        403: {"model": ErrorEnvelope},
        404: {"model": ErrorEnvelope},
        410: {"model": ErrorEnvelope},
    },
    summary="Download an audit-logged assessment report (PDF, CSV, JSON, or SARIF) with SHA-256 verification",
)
async def download_assessment_report(
    report_id: UUID,
    request: Request,
    principal: Principal = Depends(require_role(*_READ_ROLES, required_scopes=("reports:read",))),
    session: AsyncSession = Depends(get_tenant_db_session),
    settings: Settings = Depends(get_settings),
    service: AssessmentService = Depends(get_assessment_service),
) -> Response:
    record, payload = await service.download_report(
        principal=principal,
        report_id=report_id,
        ip_address=extract_client_ip(request, settings),
    )
    await session.commit()
    return Response(
        content=payload,
        media_type=record.content_type,
        headers={
            "Content-Disposition": build_content_disposition(
                record.filename, fallback="kavach-assessment-report.bin"
            ),
            "Content-Security-Policy": "sandbox; default-src 'none'",
            "Content-Length": str(len(payload)),
            "X-Content-SHA256": record.content_sha256,
            "Cache-Control": "no-store",
            "X-Content-Type-Options": "nosniff",
        },
    )


@assessments_v1_router.get(
    "/assessments/{assessment_id}",
    response_model=AssessmentDetailResponse,
    dependencies=[Depends(rate_limit_tenant("assessments_read"))],
    responses={
        401: {"model": ErrorEnvelope},
        403: {"model": ErrorEnvelope},
        404: {"model": ErrorEnvelope},
    },
    summary="Fetch full point-in-time assessment detail including inputs, findings with evidence, and config compliance",
)
async def get_assessment_detail(
    assessment_id: UUID,
    request: Request,
    principal: Principal = Depends(require_role(*_READ_ROLES, required_scopes=("reports:read",))),
    settings: Settings = Depends(get_settings),
    service: AssessmentService = Depends(get_assessment_service),
) -> AssessmentDetailResponse:
    return await service.get_assessment_detail(
        principal=principal,
        assessment_id=assessment_id,
        ip_address=extract_client_ip(request, settings),
    )


@assessments_v1_router.get(
    "/assessments/{assessment_id}/diff",
    response_model=AssessmentDiffResponse,
    dependencies=[Depends(rate_limit_tenant("assessments_read"))],
    responses={
        401: {"model": ErrorEnvelope},
        403: {"model": ErrorEnvelope},
        404: {"model": ErrorEnvelope},
    },
    summary="Compare vulnerability findings against the previous or a chosen baseline assessment",
)
async def get_assessment_diff(
    assessment_id: UUID,
    request: Request,
    against_assessment_id: UUID | None = Query(default=None),
    principal: Principal = Depends(require_role(*_READ_ROLES, required_scopes=("reports:read",))),
    settings: Settings = Depends(get_settings),
    service: AssessmentService = Depends(get_assessment_service),
) -> AssessmentDiffResponse:
    return await service.get_assessment_diff(
        principal=principal,
        assessment_id=assessment_id,
        against_assessment_id=against_assessment_id,
        ip_address=extract_client_ip(request, settings),
    )


@assessments_v1_router.get(
    "/assessments/{assessment_id}/reports",
    response_model=AssessmentReportListResponse,
    dependencies=[Depends(rate_limit_tenant("reports_read"))],
    responses={
        401: {"model": ErrorEnvelope},
        403: {"model": ErrorEnvelope},
        404: {"model": ErrorEnvelope},
    },
    summary="List generated reports and content SHA-256 hashes for an assessment",
)
async def list_assessment_reports(
    assessment_id: UUID,
    request: Request,
    principal: Principal = Depends(require_role(*_READ_ROLES, required_scopes=("reports:read",))),
    settings: Settings = Depends(get_settings),
    service: AssessmentService = Depends(get_assessment_service),
) -> AssessmentReportListResponse:
    return await service.list_reports(
        principal=principal,
        assessment_id=assessment_id,
        ip_address=extract_client_ip(request, settings),
    )


@assessments_v1_router.post(
    "/assessments/{assessment_id}/reports",
    response_model=AssessmentReportSummaryResponse,
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(rate_limit_tenant("reports_write"))],
    responses={
        401: {"model": ErrorEnvelope},
        403: {"model": ErrorEnvelope},
        404: {"model": ErrorEnvelope},
        422: {"model": ErrorEnvelope},
    },
    summary="Generate and audit-log an executive, technical, or compliance assessment report (PDF, CSV, JSON, or SARIF)",
)
async def create_assessment_report(
    assessment_id: UUID,
    payload: AssessmentReportCreateRequest,
    request: Request,
    principal: Principal = Depends(
        require_role(*_GENERATE_REPORT_ROLES, required_scopes=("reports:write",))
    ),
    session: AsyncSession = Depends(get_tenant_db_session),
    settings: Settings = Depends(get_settings),
    service: AssessmentService = Depends(get_assessment_service),
) -> AssessmentReportSummaryResponse:
    created = await service.create_report(
        principal=principal,
        assessment_id=assessment_id,
        payload=payload,
        ip_address=extract_client_ip(request, settings),
    )
    await session.commit()
    return created


@assessments_v1_router.get(
    "/assessments/{assessment_id}/reports/stream.csv",
    dependencies=[Depends(rate_limit_tenant("reports_read"))],
    responses={
        401: {"model": ErrorEnvelope},
        403: {"model": ErrorEnvelope},
        404: {"model": ErrorEnvelope},
    },
    summary="Stream an assessment report as CSV within serverless execution and memory bounds",
)
async def stream_assessment_csv_report(
    assessment_id: UUID,
    request: Request,
    report_type: AssessmentReportType = Query(default=AssessmentReportType.TECHNICAL_ASSET),
    principal: Principal = Depends(require_role(*_READ_ROLES, required_scopes=("reports:read",))),
    session: AsyncSession = Depends(get_tenant_db_session),
    settings: Settings = Depends(get_settings),
    service: AssessmentService = Depends(get_assessment_service),
) -> StreamingResponse:
    filename, snapshot_sha256, chunk_iter = await service.stream_csv_report(
        principal=principal,
        assessment_id=assessment_id,
        report_type=report_type,
        ip_address=extract_client_ip(request, settings),
    )
    await session.commit()
    return StreamingResponse(
        chunk_iter,
        media_type="text/csv; charset=utf-8",
        headers={
            "Content-Disposition": build_content_disposition(
                filename, fallback="kavach-assessment-report.csv"
            ),
            "Content-Security-Policy": "sandbox; default-src 'none'",
            "X-Assessment-Snapshot-SHA256": snapshot_sha256,
            "Cache-Control": "no-store",
            "X-Content-Type-Options": "nosniff",
        },
    )
