from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any
from uuid import UUID

from sqlalchemy import desc, func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.agent import Agent, AgentStatus
from app.models.assessment import AssessmentReportExport
from app.models.asset import Asset
from app.models.connector import Connector, ConnectorStatus
from app.models.iam import Tenant, User
from app.models.platform import PlatformActingSession, PlatformAlert, PlatformAuditLog
from app.models.reporting import ReportExport
from app.models.scan import Finding, FindingStatus, Severity, Vulnerability

_OPEN_FINDING_STATUSES: tuple[str, ...] = (
    FindingStatus.OPEN.value,
    FindingStatus.ASSIGNED.value,
    FindingStatus.IN_PROGRESS.value,
    FindingStatus.REOPENED.value,
)


@dataclass(frozen=True, slots=True)
class TenantWithCounts:
    tenant: Tenant
    user_count: int
    asset_count: int
    agent_count: int
    open_finding_count: int


class PlatformRepository:
    """Platform-admin data access executed inside platform RLS context (never inside tenant requests)."""

    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def list_tenants_with_counts(self) -> list[TenantWithCounts]:
        tenants_result = await self._session.execute(
            select(Tenant).order_by(desc(Tenant.created_at))
        )
        tenants = list(tenants_result.scalars().all())
        if not tenants:
            return []

        user_counts_res = await self._session.execute(
            select(User.tenant_id, func.count(User.id)).group_by(User.tenant_id)
        )
        user_counts = {row[0]: int(row[1]) for row in user_counts_res.all()}

        asset_counts_res = await self._session.execute(
            select(Asset.tenant_id, func.count(Asset.id))
            .where(Asset.deleted_at.is_(None))
            .group_by(Asset.tenant_id)
        )
        asset_counts = {row[0]: int(row[1]) for row in asset_counts_res.all()}

        agent_counts_res = await self._session.execute(
            select(Agent.tenant_id, func.count(Agent.id))
            .where(
                Agent.status.notin_(
                    (AgentStatus.DECOMMISSIONED.value, AgentStatus.SUPERSEDED.value)
                )
            )
            .group_by(Agent.tenant_id)
        )
        agent_counts = {row[0]: int(row[1]) for row in agent_counts_res.all()}

        finding_counts_res = await self._session.execute(
            select(Finding.tenant_id, func.count(Finding.id))
            .where(Finding.status.in_(_OPEN_FINDING_STATUSES))
            .group_by(Finding.tenant_id)
        )
        finding_counts = {row[0]: int(row[1]) for row in finding_counts_res.all()}

        return [
            TenantWithCounts(
                tenant=t,
                user_count=user_counts.get(t.id, 0),
                asset_count=asset_counts.get(t.id, 0),
                agent_count=agent_counts.get(t.id, 0),
                open_finding_count=finding_counts.get(t.id, 0),
            )
            for t in tenants
        ]

    async def get_tenant_by_id(self, tenant_id: UUID) -> Tenant | None:
        res = await self._session.execute(select(Tenant).where(Tenant.id == tenant_id))
        return res.scalar_one_or_none()

    async def get_tenant_by_slug_active(self, slug: str) -> Tenant | None:
        res = await self._session.execute(
            select(Tenant).where(
                Tenant.slug == slug.strip().lower(),
                Tenant.deleted_at.is_(None),
            )
        )
        return res.scalar_one_or_none()

    async def has_recent_tenant_export(
        self,
        tenant_id: UUID,
        *,
        now: datetime,
    ) -> tuple[bool, datetime | None]:
        cutoff = now - timedelta(days=30)
        report_res = await self._session.execute(
            select(func.max(ReportExport.created_at)).where(
                ReportExport.tenant_id == tenant_id,
                or_(ReportExport.expires_at > now, ReportExport.created_at >= cutoff),
            )
        )
        latest_report = report_res.scalar_one_or_none()
        assess_res = await self._session.execute(
            select(func.max(AssessmentReportExport.created_at)).where(
                AssessmentReportExport.tenant_id == tenant_id,
                or_(
                    AssessmentReportExport.expires_at > now,
                    AssessmentReportExport.created_at >= cutoff,
                ),
            )
        )
        latest_assess = assess_res.scalar_one_or_none()
        candidates = [ts for ts in (latest_report, latest_assess) if ts is not None]
        if not candidates:
            return False, None
        return True, max(candidates)

    async def get_tenant_health_snapshot(
        self,
        tenant_id: UUID,
        *,
        now: datetime,
    ) -> dict[str, Any]:
        total_users = int(
            (
                await self._session.execute(
                    select(func.count(User.id)).where(User.tenant_id == tenant_id)
                )
            ).scalar_one()
            or 0
        )
        active_users = int(
            (
                await self._session.execute(
                    select(func.count(User.id)).where(
                        User.tenant_id == tenant_id, User.is_active.is_(True)
                    )
                )
            ).scalar_one()
            or 0
        )
        mfa_enrolled_users = int(
            (
                await self._session.execute(
                    select(func.count(User.id)).where(
                        User.tenant_id == tenant_id,
                        User.is_active.is_(True),
                        User.mfa_enabled.is_(True),
                    )
                )
            ).scalar_one()
            or 0
        )
        total_assets = int(
            (
                await self._session.execute(
                    select(func.count(Asset.id)).where(
                        Asset.tenant_id == tenant_id, Asset.deleted_at.is_(None)
                    )
                )
            ).scalar_one()
            or 0
        )
        agent_rows = (
            await self._session.execute(
                select(Agent.status, func.count(Agent.id), func.max(Agent.last_seen))
                .where(Agent.tenant_id == tenant_id)
                .group_by(Agent.status)
            )
        ).all()
        agent_counts: dict[str, int] = {}
        agent_seens: list[datetime] = []
        for status_val, cnt, max_seen in agent_rows:
            agent_counts[str(status_val)] = int(cnt or 0)
            if max_seen is not None:
                agent_seens.append(max_seen)

        conn_total = int(
            (
                await self._session.execute(
                    select(func.count(Connector.id)).where(Connector.tenant_id == tenant_id)
                )
            ).scalar_one()
            or 0
        )
        conn_err = int(
            (
                await self._session.execute(
                    select(func.count(Connector.id)).where(
                        Connector.tenant_id == tenant_id,
                        Connector.status == ConnectorStatus.ERROR.value,
                    )
                )
            ).scalar_one()
            or 0
        )
        last_conn_sync = (
            await self._session.execute(
                select(func.max(Connector.last_success_at)).where(Connector.tenant_id == tenant_id)
            )
        ).scalar_one_or_none()

        open_findings = int(
            (
                await self._session.execute(
                    select(func.count(Finding.id)).where(
                        Finding.tenant_id == tenant_id,
                        Finding.status.in_(_OPEN_FINDING_STATUSES),
                    )
                )
            ).scalar_one()
            or 0
        )
        crit_high_findings = int(
            (
                await self._session.execute(
                    select(func.count(Finding.id)).where(
                        Finding.tenant_id == tenant_id,
                        Finding.status.in_(_OPEN_FINDING_STATUSES),
                        Finding.severity.in_((Severity.CRITICAL.value, Severity.HIGH.value)),
                    )
                )
            ).scalar_one()
            or 0
        )
        kev_findings = int(
            (
                await self._session.execute(
                    select(func.count(Finding.id))
                    .join(
                        Vulnerability,
                        (Vulnerability.tenant_id == Finding.tenant_id)
                        & (Vulnerability.id == Finding.vulnerability_id),
                    )
                    .where(
                        Finding.tenant_id == tenant_id,
                        Finding.status.in_(_OPEN_FINDING_STATUSES),
                        Vulnerability.is_kev.is_(True),
                    )
                )
            ).scalar_one()
            or 0
        )
        has_recent_export, last_export_at = await self.has_recent_tenant_export(
            tenant_id, now=now
        )
        mfa_cov = round((mfa_enrolled_users / active_users) * 100.0, 1) if active_users > 0 else 0.0
        return {
            "total_users": total_users,
            "active_users": active_users,
            "mfa_enrolled_users": mfa_enrolled_users,
            "mfa_coverage_percent": mfa_cov,
            "total_assets": total_assets,
            "active_agents": agent_counts.get(AgentStatus.ACTIVE.value, 0),
            "offline_agents": agent_counts.get(AgentStatus.OFFLINE.value, 0),
            "revoked_agents": agent_counts.get(AgentStatus.REVOKED.value, 0),
            "connectors_total": conn_total,
            "connectors_error": conn_err,
            "open_findings": open_findings,
            "critical_high_findings": crit_high_findings,
            "kev_findings": kev_findings,
            "last_agent_checkin_at": max(agent_seens) if agent_seens else None,
            "last_connector_sync_at": last_conn_sync,
            "last_export_at": last_export_at,
            "has_recent_export": has_recent_export,
        }

    async def get_tenant_counts(self, tenant_id: UUID) -> tuple[int, int, int, int]:
        u = await self._session.execute(
            select(func.count(User.id)).where(User.tenant_id == tenant_id)
        )
        a = await self._session.execute(
            select(func.count(Asset.id)).where(
                Asset.tenant_id == tenant_id, Asset.deleted_at.is_(None)
            )
        )
        ag = await self._session.execute(
            select(func.count(Agent.id)).where(
                Agent.tenant_id == tenant_id,
                Agent.status.notin_(
                    (AgentStatus.DECOMMISSIONED.value, AgentStatus.SUPERSEDED.value)
                ),
            )
        )
        f = await self._session.execute(
            select(func.count(Finding.id)).where(
                Finding.tenant_id == tenant_id,
                Finding.status.in_(_OPEN_FINDING_STATUSES),
            )
        )
        return (
            int(u.scalar_one() or 0),
            int(a.scalar_one() or 0),
            int(ag.scalar_one() or 0),
            int(f.scalar_one() or 0),
        )

    async def save_tenant(self, tenant: Tenant) -> Tenant:
        self._session.add(tenant)
        await self._session.flush()
        return tenant

    async def create_acting_session(
        self,
        *,
        actor_user_id: UUID,
        actor_email: str,
        actor_tenant_id: UUID,
        target_tenant_id: UUID,
        reason: str,
        read_only: bool,
        ip_address: str | None,
        expires_at: datetime,
    ) -> PlatformActingSession:
        record = PlatformActingSession(
            actor_user_id=actor_user_id,
            actor_email=actor_email,
            actor_tenant_id=actor_tenant_id,
            target_tenant_id=target_tenant_id,
            reason=reason,
            read_only=read_only,
            ip_address=ip_address,
            expires_at=expires_at,
        )
        self._session.add(record)
        await self._session.flush()
        return record

    async def get_acting_session_by_id(self, session_id: UUID) -> PlatformActingSession | None:
        res = await self._session.execute(
            select(PlatformActingSession).where(PlatformActingSession.id == session_id)
        )
        return res.scalar_one_or_none()

    async def end_acting_session(
        self,
        record: PlatformActingSession,
        *,
        ended_at: datetime,
    ) -> PlatformActingSession:
        record.ended_at = ended_at
        self._session.add(record)
        await self._session.flush()
        return record

    async def create_platform_audit_log(
        self,
        *,
        actor_user_id: UUID | None,
        actor_email: str | None,
        target_tenant_id: UUID | None,
        acting_session_id: UUID | None,
        action: str,
        target_type: str,
        target_id: str | None = None,
        reason: str | None = None,
        read_only: bool | None = None,
        http_method: str | None = None,
        http_path: str | None = None,
        request_id: str | None = None,
        ip_address: str | None = None,
        outcome: str = "success",
        details: dict[str, Any] | None = None,
    ) -> PlatformAuditLog:
        entry = PlatformAuditLog(
            actor_user_id=actor_user_id,
            actor_email=actor_email,
            target_tenant_id=target_tenant_id,
            acting_session_id=acting_session_id,
            action=action,
            target_type=target_type,
            target_id=target_id,
            reason=reason,
            read_only=read_only,
            http_method=http_method,
            http_path=http_path,
            request_id=request_id,
            ip_address=ip_address,
            outcome=outcome,
            details=dict(details or {}),
        )
        self._session.add(entry)
        await self._session.flush()
        return entry

    async def list_platform_audit_logs(
        self,
        *,
        target_tenant_id: UUID | None = None,
        action: str | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> tuple[list[PlatformAuditLog], int]:
        stmt = select(PlatformAuditLog)
        count_stmt = select(func.count()).select_from(PlatformAuditLog)
        if target_tenant_id is not None:
            stmt = stmt.where(PlatformAuditLog.target_tenant_id == target_tenant_id)
            count_stmt = count_stmt.where(PlatformAuditLog.target_tenant_id == target_tenant_id)
        if action:
            stmt = stmt.where(PlatformAuditLog.action == action)
            count_stmt = count_stmt.where(PlatformAuditLog.action == action)

        stmt = stmt.order_by(desc(PlatformAuditLog.created_at), desc(PlatformAuditLog.id)).limit(
            limit
        ).offset(offset)
        rows = (await self._session.execute(stmt)).scalars().all()
        total = int((await self._session.execute(count_stmt)).scalar_one() or 0)
        return list(rows), total

    async def create_platform_alert(
        self,
        *,
        alert_type: str,
        severity: str,
        title: str,
        detail: str,
        actor_user_id: UUID | None = None,
        actor_email: str | None = None,
        target_tenant_id: UUID | None = None,
        acting_session_id: UUID | None = None,
    ) -> PlatformAlert:
        alert = PlatformAlert(
            alert_type=alert_type,
            severity=severity,
            title=title[:200],
            detail=detail[:500],
            actor_user_id=actor_user_id,
            actor_email=actor_email,
            target_tenant_id=target_tenant_id,
            acting_session_id=acting_session_id,
        )
        self._session.add(alert)
        await self._session.flush()
        return alert

    async def list_platform_alerts(
        self,
        *,
        unacknowledged_only: bool = False,
        limit: int = 50,
    ) -> tuple[list[PlatformAlert], int]:
        stmt = select(PlatformAlert)
        count_stmt = select(func.count()).select_from(PlatformAlert)
        if unacknowledged_only:
            stmt = stmt.where(PlatformAlert.acknowledged_at.is_(None))
            count_stmt = count_stmt.where(PlatformAlert.acknowledged_at.is_(None))
        stmt = stmt.order_by(desc(PlatformAlert.created_at), desc(PlatformAlert.id)).limit(limit)
        rows = (await self._session.execute(stmt)).scalars().all()
        total = int((await self._session.execute(count_stmt)).scalar_one() or 0)
        return list(rows), total

    async def get_platform_alert_by_id(self, alert_id: UUID) -> PlatformAlert | None:
        res = await self._session.execute(
            select(PlatformAlert).where(PlatformAlert.id == alert_id)
        )
        return res.scalar_one_or_none()

    async def acknowledge_platform_alert(
        self,
        alert: PlatformAlert,
        *,
        user_id: UUID,
        acknowledged_at: datetime,
    ) -> PlatformAlert:
        alert.acknowledged_at = acknowledged_at
        alert.acknowledged_by_user_id = user_id
        self._session.add(alert)
        await self._session.flush()
        return alert
