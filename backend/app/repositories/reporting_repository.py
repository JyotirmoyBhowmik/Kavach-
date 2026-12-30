from __future__ import annotations

from collections import defaultdict
from collections.abc import Sequence
from datetime import datetime
from uuid import UUID

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.agent import Agent, AgentStatus
from app.models.asset import Asset
from app.models.collector import Collector
from app.models.connector import (
    Connector,
    ConnectorAlert,
    ConnectorAlertStatus,
    FindingSource,
)
from app.models.iam import Group
from app.models.reporting import ReportExport
from app.models.scan import Finding, Vulnerability
from app.repositories.base import TenantScopedRepository
from app.repositories.rating_repository import RatingRepository, rating_config_from_row
from app.services.dashboard_metrics import (
    DashboardMetricSnapshotInput,
    MetricAgentRecord,
    MetricAssetRecord,
    MetricCollectorRecord,
    MetricConnectorRecord,
    MetricFindingRecord,
    MetricGroupRecord,
    MetricSourceLinkRecord,
)


class ReportingRepository(TenantScopedRepository):
    """Tenant- and group-scoped repository for dashboard metrics and requester-only report exports."""

    def __init__(self, session: AsyncSession) -> None:
        super().__init__(session)

    async def resolve_domain_group_ids(
        self,
        *,
        tenant_id: UUID,
        domain_ids: Sequence[UUID],
    ) -> list[UUID]:
        tid = self._require_tenant_id(tenant_id)
        cleaned = [did for did in set(domain_ids) if did is not None]
        if not cleaned:
            return []
        stmt = select(Group.id).where(Group.tenant_id == tid, Group.domain_id.in_(cleaned))
        return list((await self._session.execute(stmt)).scalars().all())

    async def load_metric_snapshot(
        self,
        *,
        tenant_id: UUID,
        group_ids: Sequence[UUID] | None = None,
        scope_key: str = "tenant",
    ) -> DashboardMetricSnapshotInput:
        tid = self._require_tenant_id(tenant_id)
        scoped_groups = list(dict.fromkeys(group_ids)) if group_ids is not None else None

        if scoped_groups is not None and len(scoped_groups) == 0:
            return DashboardMetricSnapshotInput(tenant_id=tid, scope_key=scope_key)

        group_stmt = select(Group.id, Group.name).where(Group.tenant_id == tid)
        if scoped_groups is not None:
            group_stmt = group_stmt.where(Group.id.in_(scoped_groups))
        groups = [
            MetricGroupRecord(id=gid, name=name)
            for gid, name in (await self._session.execute(group_stmt)).all()
        ]

        asset_stmt = select(
            Asset.id,
            Asset.name,
            Asset.environment,
            Asset.criticality,
            Asset.internet_exposed,
            Asset.owner_group_id,
        ).where(
            Asset.tenant_id == tid,
            Asset.deleted_at.is_(None),
            Asset.merged_into_asset_id.is_(None),
        )
        if scoped_groups is not None:
            asset_stmt = asset_stmt.where(Asset.owner_group_id.in_(scoped_groups))
        assets = [
            MetricAssetRecord(
                id=aid,
                name=name,
                environment=env,
                criticality=int(crit),
                internet_exposed=bool(exposed),
                owner_group_id=gid,
            )
            for aid, name, env, crit, exposed, gid in (
                await self._session.execute(asset_stmt)
            ).all()
        ]
        asset_ids = [a.id for a in assets]

        findings: list[MetricFindingRecord] = []
        source_links: list[MetricSourceLinkRecord] = []
        if asset_ids:
            finding_stmt = (
                select(
                    Finding.id,
                    Finding.asset_id,
                    Finding.vulnerability_id,
                    Finding.severity,
                    Finding.status,
                    Finding.risk_score,
                    Finding.first_seen_at,
                    Finding.last_seen_at,
                    Finding.updated_at,
                    Finding.sla_due,
                    Finding.fixed_at,
                    Finding.verified_at,
                    Finding.scanner,
                    Finding.seen_sources,
                    Finding.assigned_to_group_id,
                    Finding.reopened_count,
                    Vulnerability.cve_id,
                    Vulnerability.title,
                    Vulnerability.is_kev,
                    Vulnerability.kev_due_date,
                )
                .join(
                    Asset,
                    (Asset.tenant_id == Finding.tenant_id) & (Asset.id == Finding.asset_id),
                )
                .join(
                    Vulnerability,
                    (Vulnerability.tenant_id == Finding.tenant_id)
                    & (Vulnerability.id == Finding.vulnerability_id),
                )
                .where(
                    Finding.tenant_id == tid,
                    Asset.deleted_at.is_(None),
                    Asset.merged_into_asset_id.is_(None),
                )
            )
            if scoped_groups is not None:
                finding_stmt = finding_stmt.where(Asset.owner_group_id.in_(scoped_groups))

            finding_rows = (await self._session.execute(finding_stmt)).all()
            finding_asset_map: dict[UUID, UUID] = {}
            for row in finding_rows:
                finding_asset_map[row.id] = row.asset_id
                findings.append(
                    MetricFindingRecord(
                        id=row.id,
                        asset_id=row.asset_id,
                        vulnerability_id=row.vulnerability_id,
                        severity=row.severity,
                        status=row.status,
                        risk_score=float(row.risk_score),
                        first_seen_at=row.first_seen_at,
                        last_seen_at=row.last_seen_at,
                        updated_at=row.updated_at,
                        sla_due=row.sla_due,
                        fixed_at=row.fixed_at,
                        verified_at=row.verified_at,
                        cve_id=row.cve_id,
                        title=row.title,
                        is_kev=bool(row.is_kev),
                        kev_due_date=row.kev_due_date,
                        scanner=row.scanner,
                        seen_sources=tuple(row.seen_sources or ()),
                        assigned_to_group_id=row.assigned_to_group_id,
                        reopened_count=int(row.reopened_count or 0),
                    )
                )

            if finding_asset_map:
                src_stmt = (
                    select(
                        FindingSource.finding_id,
                        Finding.asset_id,
                        FindingSource.source,
                        FindingSource.state,
                    )
                    .join(
                        Finding,
                        (Finding.tenant_id == FindingSource.tenant_id)
                        & (Finding.id == FindingSource.finding_id),
                    )
                    .join(
                        Asset,
                        (Asset.tenant_id == Finding.tenant_id) & (Asset.id == Finding.asset_id),
                    )
                    .where(
                        FindingSource.tenant_id == tid,
                        Asset.deleted_at.is_(None),
                        Asset.merged_into_asset_id.is_(None),
                    )
                )
                if scoped_groups is not None:
                    src_stmt = src_stmt.where(Asset.owner_group_id.in_(scoped_groups))
                for fid, aid, source, state in (await self._session.execute(src_stmt)).all():
                    source_links.append(
                        MetricSourceLinkRecord(
                            finding_id=fid,
                            asset_id=aid,
                            source=source,
                            state=state,
                        )
                    )

        alert_stmt = (
            select(ConnectorAlert.connector_id, func.count(ConnectorAlert.id))
            .where(
                ConnectorAlert.tenant_id == tid,
                ConnectorAlert.status.in_(
                    [ConnectorAlertStatus.OPEN.value, ConnectorAlertStatus.ACKNOWLEDGED.value]
                ),
            )
            .group_by(ConnectorAlert.connector_id)
        )
        alerts_by_connector: dict[UUID, int] = defaultdict(int)
        for cid, cnt in (await self._session.execute(alert_stmt)).all():
            alerts_by_connector[cid] = int(cnt)

        conn_stmt = select(Connector).where(Connector.tenant_id == tid)
        if scoped_groups is not None:
            conn_stmt = conn_stmt.where(Connector.owner_group_id.in_(scoped_groups))
        connectors = [
            MetricConnectorRecord(
                id=c.id,
                name=c.name,
                type=c.type,
                status=c.status,
                schedule=c.schedule,
                consecutive_failures=c.consecutive_failures,
                last_success_at=c.last_success_at,
                last_error=c.last_error,
                open_alerts_count=alerts_by_connector[c.id],
            )
            for c in (await self._session.execute(conn_stmt)).scalars().all()
        ]

        coll_stmt = select(Collector).where(Collector.tenant_id == tid)
        if scoped_groups is not None:
            coll_stmt = coll_stmt.where(Collector.owner_group_id.in_(scoped_groups))
        collectors = [
            MetricCollectorRecord(
                id=c.id,
                name=c.name,
                status=c.status,
                last_heartbeat=c.last_heartbeat,
                queue_depth=c.queue_depth,
            )
            for c in (await self._session.execute(coll_stmt)).scalars().all()
        ]

        agents: list[MetricAgentRecord] = []
        if asset_ids:
            agent_stmt = select(Agent.id, Agent.asset_id, Agent.status).where(
                Agent.tenant_id == tid,
                Agent.asset_id.in_(asset_ids),
                Agent.status.in_([AgentStatus.ACTIVE.value, AgentStatus.OFFLINE.value]),
            )
            agents = [
                MetricAgentRecord(id=ag_id, asset_id=ag_asset_id, status=ag_status)
                for ag_id, ag_asset_id, ag_status in (await self._session.execute(agent_stmt)).all()
            ]

        rating_repo = RatingRepository(self._session)
        rating_cfg = rating_config_from_row(await rating_repo.get_config(tenant_id=tid))
        rating_snaps = await rating_repo.list_snapshots(
            tenant_id=tid,
            scope_key="tenant",
            days=90,
        )

        return DashboardMetricSnapshotInput(
            tenant_id=tid,
            scope_key=scope_key,
            groups=groups,
            assets=assets,
            findings=findings,
            source_links=source_links,
            connectors=connectors,
            collectors=collectors,
            agents=agents,
            rating_config=rating_cfg,
            rating_snapshots=rating_snaps,
        )

    async def create_report_export(self, record: ReportExport) -> ReportExport:
        self._session.add(record)
        await self._session.flush()
        return record

    async def list_report_exports_for_requester(
        self,
        *,
        tenant_id: UUID,
        requested_by_user_id: UUID,
        now: datetime,
        limit: int = 50,
    ) -> list[ReportExport]:
        tid = self._require_tenant_id(tenant_id)
        stmt = (
            select(ReportExport)
            .where(
                ReportExport.tenant_id == tid,
                ReportExport.requested_by_user_id == requested_by_user_id,
                ReportExport.expires_at > now,
            )
            .order_by(ReportExport.created_at.desc())
            .limit(limit)
        )
        return list((await self._session.execute(stmt)).scalars().all())

    async def get_report_export(
        self,
        *,
        tenant_id: UUID,
        report_id: UUID,
    ) -> ReportExport | None:
        tid = self._require_tenant_id(tenant_id)
        stmt = select(ReportExport).where(
            ReportExport.tenant_id == tid,
            ReportExport.id == report_id,
        )
        return (await self._session.execute(stmt)).scalar_one_or_none()
