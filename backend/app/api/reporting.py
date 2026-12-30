from __future__ import annotations

from uuid import UUID

from fastapi import APIRouter, Depends, Query, Request, Response, status
from fastapi.responses import StreamingResponse
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import get_settings
from app.core.database import get_tenant_db_session
from app.core.encoding import build_content_disposition
from app.core.errors import ErrorEnvelope
from app.core.rate_limit import extract_client_ip, rate_limit_tenant
from app.core.redis import CacheService, get_redis_client
from app.core.security import Principal, Role, require_role, require_scope
from app.models.reporting import ReportType
from app.repositories.audit_repository import AuditRepository
from app.repositories.reporting_repository import ReportingRepository
from app.schemas.reporting import (
    AgentCoverageResponse,
    ConnectorHealthResponse,
    DashboardMetricsResponse,
    FindingsByGroupResponse,
    MttrBySeverityResponse,
    OpenFindingsBySeverityResponse,
    OpenKevResponse,
    ReopenRateResponse,
    ReportEmailDeliverRequest,
    ReportEmailDeliverResponse,
    ReportEmailDeliveryItem,
    ReportExportCreateRequest,
    ReportExportListResponse,
    ReportExportSummary,
    ReportShareLinkRequest,
    ReportShareLinkResponse,
    SlaComplianceResponse,
    SourceCoverageResponse,
    TopRiskyAssetsResponse,
    Trend90dResponse,
)
from app.services.reporting_service import ReportingService

reporting_v1_router = APIRouter(tags=["dashboards-and-reporting"])

_DASHBOARD_ROLES = (
    Role.TENANT_ADMIN,
    Role.AUDITOR,
    Role.EXECUTIVE,
    Role.ANALYST,
    Role.REMEDIATOR,
)


def get_reporting_service(
    session: AsyncSession = Depends(get_tenant_db_session),
) -> ReportingService:
    settings = get_settings()
    redis_client = get_redis_client(settings)
    return ReportingService(
        reporting_repo=ReportingRepository(session),
        audit_repo=AuditRepository(session),
        cache=CacheService(redis_client=redis_client),
        settings=settings,
    )


@reporting_v1_router.get(
    "/dashboards/metrics",
    response_model=DashboardMetricsResponse,
    dependencies=[
        Depends(require_role(*_DASHBOARD_ROLES, required_scopes=("dashboards:read",))),
        Depends(rate_limit_tenant("dashboards_read")),
    ],
    responses={401: {"model": ErrorEnvelope}, 403: {"model": ErrorEnvelope}},
    summary="Fetch Redis-cached tenant security posture and analyst operations dashboard metrics",
)
async def get_dashboard_metrics(
    refresh: bool = Query(
        default=False, description="Bypass Redis cache and recompute from database"
    ),
    principal: Principal = Depends(require_scope("dashboards:read")),
    service: ReportingService = Depends(get_reporting_service),
) -> DashboardMetricsResponse:
    return await service.get_dashboard_metrics(principal=principal, refresh=refresh)


@reporting_v1_router.get(
    "/dashboards/open-by-severity",
    response_model=OpenFindingsBySeverityResponse,
    dependencies=[
        Depends(require_role(*_DASHBOARD_ROLES, required_scopes=("dashboards:read",))),
        Depends(rate_limit_tenant("dashboards_read")),
    ],
    summary="Open findings grouped by severity (Redis-cached, keyed by tenant)",
)
async def get_open_by_severity(
    refresh: bool = Query(default=False),
    principal: Principal = Depends(require_scope("dashboards:read")),
    service: ReportingService = Depends(get_reporting_service),
) -> OpenFindingsBySeverityResponse:
    return await service.get_open_by_severity(principal=principal, refresh=refresh)


@reporting_v1_router.get(
    "/dashboards/mttr",
    response_model=MttrBySeverityResponse,
    dependencies=[
        Depends(require_role(*_DASHBOARD_ROLES, required_scopes=("dashboards:read",))),
        Depends(rate_limit_tenant("dashboards_read")),
    ],
    summary="Mean Time To Remediate (MTTR) by severity (Redis-cached, keyed by tenant)",
)
async def get_mttr_by_severity(
    refresh: bool = Query(default=False),
    principal: Principal = Depends(require_scope("dashboards:read")),
    service: ReportingService = Depends(get_reporting_service),
) -> MttrBySeverityResponse:
    return await service.get_mttr_by_severity(principal=principal, refresh=refresh)


@reporting_v1_router.get(
    "/dashboards/sla",
    response_model=SlaComplianceResponse,
    dependencies=[
        Depends(require_role(*_DASHBOARD_ROLES, required_scopes=("dashboards:read",))),
        Depends(rate_limit_tenant("dashboards_read")),
    ],
    summary="SLA compliance percentage and overdue finding count (Redis-cached, keyed by tenant)",
)
async def get_sla_compliance(
    refresh: bool = Query(default=False),
    principal: Principal = Depends(require_scope("dashboards:read")),
    service: ReportingService = Depends(get_reporting_service),
) -> SlaComplianceResponse:
    return await service.get_sla_compliance(principal=principal, refresh=refresh)


@reporting_v1_router.get(
    "/dashboards/top-risky-assets",
    response_model=TopRiskyAssetsResponse,
    dependencies=[
        Depends(require_role(*_DASHBOARD_ROLES, required_scopes=("dashboards:read",))),
        Depends(rate_limit_tenant("dashboards_read")),
    ],
    summary="Top 10 risky assets ranked by aggregate open risk score (Redis-cached, keyed by tenant)",
)
async def get_top_risky_assets(
    refresh: bool = Query(default=False),
    principal: Principal = Depends(require_scope("dashboards:read")),
    service: ReportingService = Depends(get_reporting_service),
) -> TopRiskyAssetsResponse:
    return await service.get_top_risky_assets(principal=principal, refresh=refresh)


@reporting_v1_router.get(
    "/dashboards/trend-90d",
    response_model=Trend90dResponse,
    dependencies=[
        Depends(require_role(*_DASHBOARD_ROLES, required_scopes=("dashboards:read",))),
        Depends(rate_limit_tenant("dashboards_read")),
    ],
    summary="90-day new vs closed findings trend (Redis-cached, keyed by tenant)",
)
async def get_trend_90d(
    refresh: bool = Query(default=False),
    principal: Principal = Depends(require_scope("dashboards:read")),
    service: ReportingService = Depends(get_reporting_service),
) -> Trend90dResponse:
    return await service.get_trend_90d(principal=principal, refresh=refresh)


@reporting_v1_router.get(
    "/dashboards/open-kev",
    response_model=OpenKevResponse,
    dependencies=[
        Depends(require_role(*_DASHBOARD_ROLES, required_scopes=("dashboards:read",))),
        Depends(rate_limit_tenant("dashboards_read")),
    ],
    summary="Open CISA KEV findings summary (Redis-cached, keyed by tenant)",
)
async def get_open_kev(
    refresh: bool = Query(default=False),
    principal: Principal = Depends(require_scope("dashboards:read")),
    service: ReportingService = Depends(get_reporting_service),
) -> OpenKevResponse:
    return await service.get_open_kev(principal=principal, refresh=refresh)


@reporting_v1_router.get(
    "/dashboards/by-group",
    response_model=FindingsByGroupResponse,
    dependencies=[
        Depends(require_role(*_DASHBOARD_ROLES, required_scopes=("dashboards:read",))),
        Depends(rate_limit_tenant("dashboards_read")),
    ],
    summary="Open findings grouped by owning group (Redis-cached, keyed by tenant)",
)
async def get_findings_by_group(
    refresh: bool = Query(default=False),
    principal: Principal = Depends(require_scope("dashboards:read")),
    service: ReportingService = Depends(get_reporting_service),
) -> FindingsByGroupResponse:
    return await service.get_findings_by_group(principal=principal, refresh=refresh)


@reporting_v1_router.get(
    "/dashboards/source-coverage",
    response_model=SourceCoverageResponse,
    dependencies=[
        Depends(require_role(*_DASHBOARD_ROLES, required_scopes=("dashboards:read",))),
        Depends(rate_limit_tenant("dashboards_read")),
    ],
    summary="Asset and finding coverage by scanner/connector source (Redis-cached, keyed by tenant)",
)
async def get_source_coverage(
    refresh: bool = Query(default=False),
    principal: Principal = Depends(require_scope("dashboards:read")),
    service: ReportingService = Depends(get_reporting_service),
) -> SourceCoverageResponse:
    return await service.get_source_coverage(principal=principal, refresh=refresh)


@reporting_v1_router.get(
    "/dashboards/connector-health",
    response_model=ConnectorHealthResponse,
    dependencies=[
        Depends(require_role(*_DASHBOARD_ROLES, required_scopes=("dashboards:read",))),
        Depends(rate_limit_tenant("dashboards_read")),
    ],
    summary="Connector and collector operational health summary (Redis-cached, keyed by tenant)",
)
async def get_connector_health(
    refresh: bool = Query(default=False),
    principal: Principal = Depends(require_scope("dashboards:read")),
    service: ReportingService = Depends(get_reporting_service),
) -> ConnectorHealthResponse:
    return await service.get_connector_health(principal=principal, refresh=refresh)


@reporting_v1_router.get(
    "/dashboards/reopen-rate",
    response_model=ReopenRateResponse,
    dependencies=[
        Depends(require_role(*_DASHBOARD_ROLES, required_scopes=("dashboards:read",))),
        Depends(rate_limit_tenant("dashboards_read")),
    ],
    summary="Closed-loop regression and reopen rate metrics (Redis-cached, keyed by tenant)",
)
async def get_reopen_rate(
    refresh: bool = Query(default=False),
    principal: Principal = Depends(require_scope("dashboards:read")),
    service: ReportingService = Depends(get_reporting_service),
) -> ReopenRateResponse:
    return await service.get_reopen_rate(principal=principal, refresh=refresh)


@reporting_v1_router.get(
    "/dashboards/agent-coverage",
    operation_id="getDashboardAgentCoverage",
    response_model=AgentCoverageResponse,
    dependencies=[
        Depends(require_role(*_DASHBOARD_ROLES, required_scopes=("dashboards:read",))),
        Depends(rate_limit_tenant("dashboards_read")),
    ],
    summary="Asset coverage with and without enrolled Kavach endpoint agents (Redis-cached, keyed by tenant)",
)
async def get_agent_coverage(
    refresh: bool = Query(default=False),
    principal: Principal = Depends(require_scope("dashboards:read")),
    service: ReportingService = Depends(get_reporting_service),
) -> AgentCoverageResponse:
    return await service.get_agent_coverage(principal=principal, refresh=refresh)


@reporting_v1_router.get(
    "/reports",
    response_model=ReportExportListResponse,
    dependencies=[
        Depends(require_role(*_DASHBOARD_ROLES, required_scopes=("reports:read",))),
        Depends(rate_limit_tenant("reports_read")),
    ],
    summary="List CSV/PDF report exports requested by the current authenticated user",
)
async def list_my_reports(
    principal: Principal = Depends(require_scope("reports:read")),
    service: ReportingService = Depends(get_reporting_service),
) -> ReportExportListResponse:
    return await service.list_my_reports(principal=principal)


@reporting_v1_router.post(
    "/reports",
    response_model=ReportExportSummary,
    status_code=status.HTTP_201_CREATED,
    dependencies=[
        Depends(require_role(*_DASHBOARD_ROLES, required_scopes=("reports:write",))),
        Depends(rate_limit_tenant("reports_write")),
    ],
    responses={401: {"model": ErrorEnvelope}, 403: {"model": ErrorEnvelope}},
    summary="Generate a requester-only CSV or compact PDF dashboard report",
)
async def create_report_export(
    payload: ReportExportCreateRequest,
    request: Request,
    principal: Principal = Depends(require_scope("reports:write")),
    service: ReportingService = Depends(get_reporting_service),
    session: AsyncSession = Depends(get_tenant_db_session),
) -> ReportExportSummary:
    result = await service.create_report_export(
        principal=principal,
        payload=payload,
        ip_address=extract_client_ip(request, get_settings()),
    )
    await session.commit()
    return result


@reporting_v1_router.get(
    "/reports/stream.csv",
    dependencies=[
        Depends(require_role(*_DASHBOARD_ROLES, required_scopes=("reports:read",))),
        Depends(rate_limit_tenant("reports_read")),
    ],
    summary="Stream a security posture dashboard CSV report within serverless execution limits",
)
async def stream_csv_report(
    request: Request,
    report_type: ReportType = Query(default=ReportType.EXECUTIVE),
    principal: Principal = Depends(require_scope("reports:read")),
    service: ReportingService = Depends(get_reporting_service),
    session: AsyncSession = Depends(get_tenant_db_session),
) -> StreamingResponse:
    filename, chunk_iter = await service.stream_csv_report(
        principal=principal,
        report_type=report_type,
        ip_address=extract_client_ip(request, get_settings()),
    )
    await session.commit()
    return StreamingResponse(
        chunk_iter,
        media_type="text/csv; charset=utf-8",
        headers={
            "Content-Disposition": build_content_disposition(
                filename, fallback="kavach-report.csv"
            ),
            "Content-Security-Policy": "sandbox; default-src 'none'",
            "Cache-Control": "no-store",
            "X-Content-Type-Options": "nosniff",
        },
    )


@reporting_v1_router.get(
    "/reports/{report_id}/download",
    dependencies=[
        Depends(require_role(*_DASHBOARD_ROLES, required_scopes=("reports:read",))),
        Depends(rate_limit_tenant("reports_read")),
    ],
    responses={
        401: {"model": ErrorEnvelope},
        403: {"model": ErrorEnvelope},
        404: {"model": ErrorEnvelope},
        410: {"model": ErrorEnvelope},
    },
    summary="Download a generated CSV or PDF report (strictly restricted to the original requester)",
)
async def download_report_export(
    report_id: UUID,
    request: Request,
    principal: Principal = Depends(require_scope("reports:read")),
    service: ReportingService = Depends(get_reporting_service),
    session: AsyncSession = Depends(get_tenant_db_session),
) -> Response:
    record = await service.download_report(
        principal=principal,
        report_id=report_id,
        ip_address=extract_client_ip(request),
    )
    await session.commit()
    return Response(
        content=record.payload_bytes,
        media_type=record.content_type,
        headers={
            "Content-Disposition": build_content_disposition(
                record.filename, fallback="kavach-report.bin"
            ),
            "Content-Security-Policy": "sandbox; default-src 'none'",
            "Content-Length": str(record.size_bytes),
            "X-Report-SHA256": record.sha256,
            "Cache-Control": "no-store",
            "X-Content-Type-Options": "nosniff",
        },
    )


@reporting_v1_router.get(
    "/reports/download-signed",
    dependencies=[
        Depends(require_role(*_DASHBOARD_ROLES, required_scopes=("reports:read",))),
        Depends(rate_limit_tenant("reports_read")),
    ],
    responses={
        401: {"model": ErrorEnvelope},
        403: {"model": ErrorEnvelope},
        404: {"model": ErrorEnvelope},
        410: {"model": ErrorEnvelope},
    },
    summary="Download a report via HMAC-signed, expiring, tenant-scoped download token (audit-logged)",
)
async def download_report_signed(
    request: Request,
    token: str = Query(..., min_length=16, max_length=2048),
    principal: Principal = Depends(require_scope("reports:read")),
    service: ReportingService = Depends(get_reporting_service),
    session: AsyncSession = Depends(get_tenant_db_session),
) -> Response:
    settings = get_settings()
    record = await service.download_report_signed(
        principal=principal,
        token=token,
        ip_address=extract_client_ip(request, settings),
    )
    await session.commit()
    return Response(
        content=record.payload_bytes,
        media_type=record.content_type,
        headers={
            "Content-Disposition": build_content_disposition(
                record.filename, fallback="kavach-report.bin"
            ),
            "Content-Security-Policy": "sandbox; default-src 'none'",
            "Content-Length": str(record.size_bytes),
            "X-Report-SHA256": record.sha256,
            "Cache-Control": "no-store",
            "X-Content-Type-Options": "nosniff",
        },
    )


@reporting_v1_router.post(
    "/reports/{report_id}/share-link",
    response_model=ReportShareLinkResponse,
    dependencies=[
        Depends(require_role(*_DASHBOARD_ROLES, required_scopes=("reports:write",))),
        Depends(rate_limit_tenant("reports_write")),
    ],
    responses={
        401: {"model": ErrorEnvelope},
        403: {"model": ErrorEnvelope},
        404: {"model": ErrorEnvelope},
    },
    summary="Mint a tenant-scoped, HMAC-signed, expiring download link for a dashboard report",
)
async def create_report_share_link(
    report_id: UUID,
    payload: ReportShareLinkRequest,
    request: Request,
    principal: Principal = Depends(require_scope("reports:write")),
    service: ReportingService = Depends(get_reporting_service),
    session: AsyncSession = Depends(get_tenant_db_session),
) -> ReportShareLinkResponse:
    settings = get_settings()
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
        report_kind="dashboard",
        download_url=url,
        expires_at=exp_dt,
    )


@reporting_v1_router.post(
    "/reports/{report_id}/email",
    response_model=ReportEmailDeliverResponse,
    dependencies=[
        Depends(require_role(*_DASHBOARD_ROLES, required_scopes=("reports:write",))),
        Depends(rate_limit_tenant("reports_write")),
    ],
    responses={
        401: {"model": ErrorEnvelope},
        403: {"model": ErrorEnvelope},
        404: {"model": ErrorEnvelope},
    },
    summary="Deliver a report by email with signed, expiring download links to chosen recipients",
)
async def email_report_export(
    report_id: UUID,
    payload: ReportEmailDeliverRequest,
    request: Request,
    principal: Principal = Depends(require_scope("reports:write")),
    service: ReportingService = Depends(get_reporting_service),
    session: AsyncSession = Depends(get_tenant_db_session),
) -> ReportEmailDeliverResponse:
    settings = get_settings()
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
        report_kind="dashboard",
        deliveries=items,
        sent_count=sum(1 for i in items if i.status == "sent"),
        failed_count=sum(1 for i in items if i.status == "failed"),
    )
