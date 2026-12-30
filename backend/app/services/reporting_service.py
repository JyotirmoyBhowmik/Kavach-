from __future__ import annotations

import hashlib
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from typing import Protocol
from uuid import UUID

from app.core.config import Settings
from app.core.errors import AuthorizationError, ErrorCode, KavachError, NotFoundError
from app.core.logging import request_id_ctx
from app.core.redis import CacheService
from app.core.security import Principal, Role
from app.models.reporting import ReportExport, ReportFormat, ReportType
from app.repositories.audit_repository import AuditRepository
from app.schemas.reporting import (
    AgentCoverageResponse,
    ConnectorHealthResponse,
    DashboardMetricsResponse,
    FindingsByGroupResponse,
    MttrBySeverityResponse,
    OpenFindingsBySeverityResponse,
    OpenKevResponse,
    ReopenRateResponse,
    ReportExportCreateRequest,
    ReportExportListResponse,
    ReportExportSummary,
    SlaComplianceResponse,
    SourceCoverageResponse,
    TopRiskyAssetsResponse,
    Trend90dResponse,
)
from app.services.dashboard_metrics import DashboardMetricSnapshotInput, compute_dashboard_metrics
from app.services.report_generator import (
    build_compact_security_pdf,
    build_dashboard_csv_bytes,
    iter_dashboard_csv_chunks,
)

DASHBOARD_READ_ROLES: frozenset[Role] = frozenset(
    {
        Role.PLATFORM_ADMIN,
        Role.TENANT_ADMIN,
        Role.AUDITOR,
        Role.EXECUTIVE,
        Role.ANALYST,
        Role.REMEDIATOR,
    }
)


class ReportingRepositoryProtocol(Protocol):
    async def resolve_domain_group_ids(
        self,
        *,
        tenant_id: UUID,
        domain_ids: tuple[UUID, ...] | list[UUID],
    ) -> list[UUID]: ...

    async def load_metric_snapshot(
        self,
        *,
        tenant_id: UUID,
        group_ids: list[UUID] | None = None,
        scope_key: str = "tenant",
    ) -> DashboardMetricSnapshotInput: ...

    async def create_report_export(self, record: ReportExport) -> ReportExport: ...

    async def list_report_exports_for_requester(
        self,
        *,
        tenant_id: UUID,
        requested_by_user_id: UUID,
        now: datetime,
        limit: int = 50,
    ) -> list[ReportExport]: ...

    async def get_report_export(
        self,
        *,
        tenant_id: UUID,
        report_id: UUID,
    ) -> ReportExport | None: ...


class CacheProtocol(Protocol):
    async def get(self, key: str) -> str | None: ...

    async def set(self, key: str, value: str, *, ttl_seconds: int = 300) -> bool: ...

    async def delete(self, key: str) -> bool: ...


class ReportingService:
    """Tenant-keyed Redis-cached dashboard metrics and requester-only CSV/PDF report exports."""

    def __init__(
        self,
        *,
        reporting_repo: ReportingRepositoryProtocol,
        audit_repo: AuditRepository,
        cache: CacheProtocol | CacheService,
        settings: Settings,
    ) -> None:
        self._repo = reporting_repo
        self._audit = audit_repo
        self._cache = cache
        self._settings = settings

    @staticmethod
    def _build_scope_key(group_ids: list[UUID] | None) -> str:
        if group_ids is None:
            return "tenant"
        if not group_ids:
            return "groups:none"
        canonical = ",".join(sorted(str(gid) for gid in set(group_ids)))
        digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:16]
        return f"groups:{digest}"

    @staticmethod
    def _cache_key(*, tenant_id: UUID, scope_key: str, metric: str) -> str:
        return f"dashboard:{tenant_id}:{scope_key}:{metric}"

    async def _resolve_scope(self, principal: Principal) -> tuple[list[UUID] | None, str]:
        if principal.has_tenant_wide_read or principal.role == Role.EXECUTIVE:
            return None, "tenant"
        effective_groups: set[UUID] = set(principal.group_ids)
        if principal.domain_ids:
            domain_groups = await self._repo.resolve_domain_group_ids(
                tenant_id=principal.tenant_id,
                domain_ids=list(principal.domain_ids),
            )
            effective_groups.update(domain_groups)
        sorted_groups = sorted(effective_groups, key=str)
        return sorted_groups, self._build_scope_key(sorted_groups)

    async def get_dashboard_metrics(
        self,
        *,
        principal: Principal,
        refresh: bool = False,
    ) -> DashboardMetricsResponse:
        group_ids, scope_key = await self._resolve_scope(principal)
        cache_key = self._cache_key(
            tenant_id=principal.tenant_id,
            scope_key=scope_key,
            metric="all",
        )

        if not refresh:
            cached_raw = await self._cache.get(cache_key)
            if cached_raw is not None:
                try:
                    parsed = DashboardMetricsResponse.model_validate_json(cached_raw)
                    if parsed.tenant_id == principal.tenant_id and parsed.scope_key == scope_key:
                        return parsed.model_copy(update={"cache_hit": True})
                except Exception:  # noqa: S110
                    pass

        snapshot = await self._repo.load_metric_snapshot(
            tenant_id=principal.tenant_id,
            group_ids=group_ids,
            scope_key=scope_key,
        )
        computed = compute_dashboard_metrics(snapshot, now=datetime.now(UTC), cache_hit=False)
        await self._cache.set(
            cache_key,
            computed.model_dump_json(),
            ttl_seconds=self._settings.dashboard_cache_ttl_seconds,
        )
        return computed

    async def get_open_by_severity(
        self, *, principal: Principal, refresh: bool = False
    ) -> OpenFindingsBySeverityResponse:
        metrics = await self.get_dashboard_metrics(principal=principal, refresh=refresh)
        return metrics.open_findings_by_severity.model_copy(update={"cache_hit": metrics.cache_hit})

    async def get_mttr_by_severity(
        self, *, principal: Principal, refresh: bool = False
    ) -> MttrBySeverityResponse:
        metrics = await self.get_dashboard_metrics(principal=principal, refresh=refresh)
        return metrics.mttr_by_severity.model_copy(update={"cache_hit": metrics.cache_hit})

    async def get_sla_compliance(
        self, *, principal: Principal, refresh: bool = False
    ) -> SlaComplianceResponse:
        metrics = await self.get_dashboard_metrics(principal=principal, refresh=refresh)
        return metrics.sla_compliance.model_copy(update={"cache_hit": metrics.cache_hit})

    async def get_top_risky_assets(
        self, *, principal: Principal, refresh: bool = False
    ) -> TopRiskyAssetsResponse:
        metrics = await self.get_dashboard_metrics(principal=principal, refresh=refresh)
        return TopRiskyAssetsResponse(
            items=metrics.top_risky_assets,
            cache_hit=metrics.cache_hit,
            generated_at=metrics.generated_at,
        )

    async def get_trend_90d(
        self, *, principal: Principal, refresh: bool = False
    ) -> Trend90dResponse:
        metrics = await self.get_dashboard_metrics(principal=principal, refresh=refresh)
        return metrics.trend_90d.model_copy(update={"cache_hit": metrics.cache_hit})

    async def get_open_kev(self, *, principal: Principal, refresh: bool = False) -> OpenKevResponse:
        metrics = await self.get_dashboard_metrics(principal=principal, refresh=refresh)
        return metrics.open_kev_findings.model_copy(update={"cache_hit": metrics.cache_hit})

    async def get_findings_by_group(
        self, *, principal: Principal, refresh: bool = False
    ) -> FindingsByGroupResponse:
        metrics = await self.get_dashboard_metrics(principal=principal, refresh=refresh)
        return FindingsByGroupResponse(
            items=metrics.findings_by_group,
            cache_hit=metrics.cache_hit,
            generated_at=metrics.generated_at,
        )

    async def get_source_coverage(
        self, *, principal: Principal, refresh: bool = False
    ) -> SourceCoverageResponse:
        metrics = await self.get_dashboard_metrics(principal=principal, refresh=refresh)
        return metrics.coverage_by_source.model_copy(update={"cache_hit": metrics.cache_hit})

    async def get_connector_health(
        self, *, principal: Principal, refresh: bool = False
    ) -> ConnectorHealthResponse:
        metrics = await self.get_dashboard_metrics(principal=principal, refresh=refresh)
        return metrics.connector_health.model_copy(update={"cache_hit": metrics.cache_hit})

    async def get_reopen_rate(
        self, *, principal: Principal, refresh: bool = False
    ) -> ReopenRateResponse:
        metrics = await self.get_dashboard_metrics(principal=principal, refresh=refresh)
        return metrics.reopen_metrics.model_copy(update={"cache_hit": metrics.cache_hit})

    async def get_agent_coverage(
        self, *, principal: Principal, refresh: bool = False
    ) -> AgentCoverageResponse:
        metrics = await self.get_dashboard_metrics(principal=principal, refresh=refresh)
        return metrics.agent_coverage.model_copy(update={"cache_hit": metrics.cache_hit})

    def _to_export_summary(self, record: ReportExport) -> ReportExportSummary:
        prefix = self._settings.api_v1_prefix.rstrip("/")
        return ReportExportSummary(
            id=record.id,
            tenant_id=record.tenant_id,
            requested_by_user_id=record.requested_by_user_id,
            report_type=record.report_type,
            format=record.format,
            title=record.title,
            filename=record.filename,
            content_type=record.content_type,
            size_bytes=record.size_bytes,
            sha256=record.sha256,
            scope_key=record.scope_key,
            download_url=f"{prefix}/reports/{record.id}/download",
            expires_at=record.expires_at,
            created_at=record.created_at,
        )

    async def list_my_reports(self, *, principal: Principal) -> ReportExportListResponse:
        now = datetime.now(UTC)
        rows = await self._repo.list_report_exports_for_requester(
            tenant_id=principal.tenant_id,
            requested_by_user_id=principal.user_id,
            now=now,
        )
        items = [self._to_export_summary(row) for row in rows]
        return ReportExportListResponse(items=items, total=len(items))

    async def create_report_export(
        self,
        *,
        principal: Principal,
        payload: ReportExportCreateRequest,
        ip_address: str | None = None,
    ) -> ReportExportSummary:
        if payload.report_type == ReportType.ANALYST and principal.role == Role.EXECUTIVE:
            # Executive read-only users still get their tenant posture report; keep executive type clean.
            effective_type = ReportType.EXECUTIVE
        else:
            effective_type = payload.report_type

        metrics = await self.get_dashboard_metrics(principal=principal, refresh=False)
        now = datetime.now(UTC)
        date_stamp = now.strftime("%Y-%m-%d")

        default_title = (
            "Kavach Executive Security Posture Report"
            if effective_type == ReportType.EXECUTIVE
            else "Kavach Analyst Risk & SLA Report"
        )
        title = (payload.title or "").strip() or default_title

        if payload.format == ReportFormat.CSV:
            raw_bytes = build_dashboard_csv_bytes(metrics, report_type=effective_type.value)
            content_type = "text/csv; charset=utf-8"
            ext = "csv"
        else:
            raw_bytes = build_compact_security_pdf(
                metrics,
                report_type=effective_type.value,
                title=title,
            )
            content_type = "application/pdf"
            ext = "pdf"

        digest = hashlib.sha256(raw_bytes).hexdigest()
        filename = f"kavach-{effective_type.value}-report-{date_stamp}.{ext}"
        expires_at = now + timedelta(hours=self._settings.report_export_ttl_hours)

        record = ReportExport(
            tenant_id=principal.tenant_id,
            requested_by_user_id=principal.user_id,
            report_type=effective_type.value,
            format=payload.format.value,
            title=title[:160],
            filename=filename,
            content_type=content_type,
            size_bytes=len(raw_bytes),
            sha256=digest,
            scope_key=metrics.scope_key,
            summary_json={
                "total_open": metrics.open_findings_by_severity.total_open,
                "open_kev": metrics.open_kev_findings.total_open_kev,
                "sla_compliance_pct": metrics.sla_compliance.compliance_pct,
                "overdue_count": metrics.sla_compliance.overdue_count,
                "security_rating_score": (
                    metrics.security_rating.score if metrics.security_rating is not None else None
                ),
                "security_rating_grade": (
                    metrics.security_rating.grade if metrics.security_rating is not None else None
                ),
            },
            payload_bytes=raw_bytes,
            expires_at=expires_at,
        )
        saved = await self._repo.create_report_export(record)

        await self._audit.create_event(
            tenant_id=principal.tenant_id,
            actor_user_id=principal.user_id,
            actor_email=principal.email,
            action="report.generated",
            target_type="report_export",
            target_id=str(saved.id),
            request_id=request_id_ctx.get(),
            ip_address=ip_address,
            outcome="success",
            details={
                "report_type": saved.report_type,
                "format": saved.format,
                "size_bytes": saved.size_bytes,
                "scope_key": saved.scope_key,
            },
        )
        return self._to_export_summary(saved)

    async def download_report(
        self,
        *,
        principal: Principal,
        report_id: UUID,
        ip_address: str | None = None,
    ) -> ReportExport:
        record = await self._repo.get_report_export(
            tenant_id=principal.tenant_id,
            report_id=report_id,
        )
        if record is None:
            raise NotFoundError("Requested report export was not found.")

        if record.requested_by_user_id != principal.user_id:
            await self._audit.create_event(
                tenant_id=principal.tenant_id,
                actor_user_id=principal.user_id,
                actor_email=principal.email,
                action="permission.denied",
                target_type="report_export",
                target_id=str(report_id),
                request_id=request_id_ctx.get(),
                ip_address=ip_address,
                outcome="denied",
                details={
                    "reason": "requester_only_report_access",
                    "requested_by_user_id": str(record.requested_by_user_id),
                },
            )
            raise AuthorizationError(
                "Only the requester who generated this report may download it."
            )

        now = datetime.now(UTC)
        exp = (
            record.expires_at.replace(tzinfo=UTC)
            if record.expires_at.tzinfo is None
            else record.expires_at
        )
        if exp <= now:
            raise KavachError(
                status_code=410,
                code=ErrorCode.NOT_FOUND,
                message="Report export has expired. Generate a new export.",
            )

        await self._audit.create_event(
            tenant_id=principal.tenant_id,
            actor_user_id=principal.user_id,
            actor_email=principal.email,
            action="report.downloaded",
            target_type="report_export",
            target_id=str(record.id),
            request_id=request_id_ctx.get(),
            ip_address=ip_address,
            outcome="success",
            details={
                "format": record.format,
                "filename": record.filename,
                "size_bytes": record.size_bytes,
            },
        )
        return record

    async def stream_csv_report(
        self,
        *,
        principal: Principal,
        report_type: ReportType = ReportType.EXECUTIVE,
        ip_address: str | None = None,
    ) -> tuple[str, Iterator[bytes]]:
        effective_type = (
            ReportType.EXECUTIVE
            if report_type == ReportType.ANALYST and principal.role == Role.EXECUTIVE
            else report_type
        )
        metrics = await self.get_dashboard_metrics(principal=principal, refresh=False)
        now = datetime.now(UTC)
        filename = f"kavach-{effective_type.value}-report-{now.strftime('%Y-%m-%d')}.csv"

        await self._audit.create_event(
            tenant_id=principal.tenant_id,
            actor_user_id=principal.user_id,
            actor_email=principal.email,
            action="report.csv_streamed",
            target_type="dashboard_report",
            target_id=metrics.scope_key,
            request_id=request_id_ctx.get(),
            ip_address=ip_address,
            outcome="success",
            details={
                "report_type": effective_type.value,
                "scope_key": metrics.scope_key,
            },
        )
        return filename, iter_dashboard_csv_chunks(metrics, report_type=effective_type.value)

    async def create_share_link(
        self,
        *,
        principal: Principal,
        report_id: UUID,
        ttl_hours: int | None = None,
        recipient_email: str | None = None,
        ip_address: str | None = None,
    ) -> tuple[str, datetime]:
        from app.services.report_delivery import (
            ReportDeliveryError,
            create_signed_download_token,
        )

        record = await self._repo.get_report_export(
            tenant_id=principal.tenant_id,
            report_id=report_id,
        )
        if record is None:
            raise NotFoundError("Requested report export was not found.")
        if record.requested_by_user_id != principal.user_id and not principal.has_tenant_wide_read:
            raise AuthorizationError("Only the requester or tenant admin may create a share link.")

        try:
            token, exp_dt = create_signed_download_token(
                secret_key=self._settings.secret_key.get_secret_value(),
                report_kind="dashboard",
                report_id=str(record.id),
                tenant_id=str(principal.tenant_id),
                recipient_email=recipient_email,
                ttl_hours=ttl_hours or self._settings.report_download_link_ttl_hours,
            )
        except ReportDeliveryError as exc:
            raise KavachError(
                status_code=422,
                code=ErrorCode.VALIDATION_ERROR,
                message=str(exc),
            ) from exc

        prefix = self._settings.api_v1_prefix.rstrip("/")
        url = f"{self._settings.frontend_url.rstrip('/')}{prefix}/reports/download-signed?token={token}"
        await self._audit.create_event(
            tenant_id=principal.tenant_id,
            actor_user_id=principal.user_id,
            actor_email=principal.email,
            action="report.share_link_created",
            target_type="report_export",
            target_id=str(record.id),
            request_id=request_id_ctx.get(),
            ip_address=ip_address,
            outcome="success",
            details={
                "recipient_email": recipient_email,
                "expires_at": exp_dt.isoformat(),
                "scope_key": record.scope_key,
            },
        )
        return url, exp_dt

    async def download_report_signed(
        self,
        *,
        principal: Principal,
        token: str,
        ip_address: str | None = None,
    ) -> ReportExport:
        from app.services.report_delivery import (
            ReportDeliveryError,
            verify_signed_download_token,
        )

        try:
            claims = verify_signed_download_token(
                token=token,
                secret_key=self._settings.secret_key.get_secret_value(),
                expected_report_kind="dashboard",
                expected_tenant_id=str(principal.tenant_id),
            )
        except ReportDeliveryError as exc:
            await self._audit.create_event(
                tenant_id=principal.tenant_id,
                actor_user_id=principal.user_id,
                actor_email=principal.email,
                action="permission.denied",
                target_type="report_export",
                target_id="signed_link",
                request_id=request_id_ctx.get(),
                ip_address=ip_address,
                outcome="denied",
                details={"reason": str(exc)},
            )
            status_code = 410 if "expired" in str(exc).lower() else 403
            raise KavachError(
                status_code=status_code,
                code=ErrorCode.VALIDATION_ERROR,
                message=str(exc),
            ) from exc

        record = await self._repo.get_report_export(
            tenant_id=principal.tenant_id,
            report_id=UUID(claims.report_id),
        )
        if record is None:
            raise NotFoundError("Requested report export was not found.")
        now = datetime.now(UTC)
        exp = (
            record.expires_at.replace(tzinfo=UTC)
            if record.expires_at.tzinfo is None
            else record.expires_at
        )
        if exp <= now:
            raise KavachError(
                status_code=410,
                code=ErrorCode.NOT_FOUND,
                message="Report export has expired. Generate a new export.",
            )
        if hashlib.sha256(record.payload_bytes).hexdigest() != record.sha256:
            raise KavachError(
                status_code=500,
                code=ErrorCode.INTERNAL_SERVER_ERROR,
                message="Report integrity verification failed.",
            )
        await self._audit.create_event(
            tenant_id=principal.tenant_id,
            actor_user_id=principal.user_id,
            actor_email=principal.email,
            action="report.downloaded_signed",
            target_type="report_export",
            target_id=str(record.id),
            request_id=request_id_ctx.get(),
            ip_address=ip_address,
            outcome="success",
            details={
                "recipient_email": claims.recipient_email,
                "format": record.format,
                "size_bytes": record.size_bytes,
                "sha256": record.sha256,
            },
        )
        return record

    async def email_report(
        self,
        *,
        principal: Principal,
        report_id: UUID,
        recipients: list[str],
        ttl_hours: int | None = None,
        ip_address: str | None = None,
    ) -> list[dict[str, object]]:
        from app.services.report_delivery import (
            ReportDeliveryError,
            build_report_email_message,
            send_report_email_async,
            validate_report_recipients,
        )

        record = await self._repo.get_report_export(
            tenant_id=principal.tenant_id,
            report_id=report_id,
        )
        if record is None:
            raise NotFoundError("Requested report export was not found.")
        if record.requested_by_user_id != principal.user_id and not principal.has_tenant_wide_read:
            raise AuthorizationError("Only the requester or tenant admin may email this report.")

        try:
            safe_recipients = validate_report_recipients(recipients)
        except ReportDeliveryError as exc:
            raise KavachError(
                status_code=422,
                code=ErrorCode.VALIDATION_ERROR,
                message=str(exc),
            ) from exc

        smtp_pwd = (
            self._settings.smtp_password.get_secret_value()
            if self._settings.smtp_password is not None
            else None
        )
        deliveries: list[dict[str, object]] = []
        summary = dict(record.summary_json or {})
        highlights = [
            f"Open findings: {summary.get('total_open', 'n/a')}",
            f"Open KEV: {summary.get('open_kev', 'n/a')}",
            f"SLA compliance: {summary.get('sla_compliance_pct', 'n/a')}%",
        ]
        if summary.get("security_rating_grade"):
            highlights.append(
                f"Security rating: {summary.get('security_rating_score')} ({summary.get('security_rating_grade')})"
            )

        for email in safe_recipients:
            url, exp_dt = await self.create_share_link(
                principal=principal,
                report_id=report_id,
                ttl_hours=ttl_hours,
                recipient_email=email,
                ip_address=ip_address,
            )
            msg = build_report_email_message(
                from_email=self._settings.smtp_from_email,
                to_email=email,
                report_title=record.title,
                report_type=record.report_type,
                export_format=record.format,
                download_url=url,
                expires_at=exp_dt,
                content_sha256=record.sha256,
                summary_highlights=highlights,
            )
            status_str, err = await send_report_email_async(
                message=msg,
                smtp_host=self._settings.smtp_host,
                smtp_port=self._settings.smtp_port,
                smtp_username=self._settings.smtp_username,
                smtp_password=smtp_pwd,
                smtp_use_tls=self._settings.smtp_use_tls,
            )
            await self._audit.create_event(
                tenant_id=principal.tenant_id,
                actor_user_id=principal.user_id,
                actor_email=principal.email,
                action="report.email_delivered",
                target_type="report_export",
                target_id=str(record.id),
                request_id=request_id_ctx.get(),
                ip_address=ip_address,
                outcome="success" if status_str == "sent" else status_str,
                details={
                    "recipient": email,
                    "status": status_str,
                    "error": err,
                    "expires_at": exp_dt.isoformat(),
                },
            )
            deliveries.append(
                {
                    "recipient": email,
                    "status": status_str,
                    "error_message": err,
                    "expires_at": exp_dt,
                }
            )
        return deliveries
