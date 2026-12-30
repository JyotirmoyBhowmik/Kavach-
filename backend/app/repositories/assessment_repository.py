"""Tenant-scoped SQLAlchemy repository for vulnerability assessments and reports."""

from __future__ import annotations

from collections.abc import Sequence
from datetime import datetime
from uuid import UUID

from sqlalchemy import desc, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.agent import Agent
from app.models.agent_inventory import AssetConfigResult, InventorySnapshot
from app.models.assessment import (
    AssessmentReportExport,
    VulnerabilityAssessment,
)
from app.models.asset import Asset
from app.models.iam import Domain, Group
from app.models.knowledge_base import KbSyncState
from app.models.scan import Finding, Vulnerability
from app.repositories.base import TenantScopedRepository
from app.services.assessments.engine import (
    AssessmentAssetInput,
    AssessmentConfigResultInput,
    AssessmentFindingInput,
    AssessmentInventoryInput,
    AssessmentKbFeedInput,
)


class AssessmentRepository(TenantScopedRepository):
    """Tenant-scoped persistence and input loader for assessments and audit-tracked reports."""

    def __init__(self, session: AsyncSession) -> None:
        super().__init__(session)

    async def resolve_domain_exists(self, *, tenant_id: UUID, domain_id: UUID) -> bool:
        tid = self._require_tenant_id(tenant_id)
        stmt = select(Domain.id).where(Domain.tenant_id == tid, Domain.id == domain_id)
        return (await self._session.execute(stmt)).scalar_one_or_none() is not None

    async def resolve_group_domain(self, *, tenant_id: UUID, group_id: UUID) -> UUID | None:
        tid = self._require_tenant_id(tenant_id)
        stmt = select(Group.domain_id).where(Group.tenant_id == tid, Group.id == group_id)
        return (await self._session.execute(stmt)).scalar_one_or_none()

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

    async def list_tenant_group_ids(self, *, tenant_id: UUID) -> list[UUID]:
        tid = self._require_tenant_id(tenant_id)
        stmt = select(Group.id).where(Group.tenant_id == tid)
        return list((await self._session.execute(stmt)).scalars().all())

    async def load_scoped_inputs(
        self,
        *,
        tenant_id: UUID,
        group_ids: Sequence[UUID] | None = None,
        asset_ids: Sequence[UUID] | None = None,
    ) -> tuple[
        list[AssessmentAssetInput],
        list[AssessmentInventoryInput],
        list[AssessmentKbFeedInput],
        list[AssessmentFindingInput],
        list[AssessmentConfigResultInput],
    ]:
        tid = self._require_tenant_id(tenant_id)
        scoped_groups = list(dict.fromkeys(group_ids)) if group_ids is not None else None
        scoped_assets = list(dict.fromkeys(asset_ids)) if asset_ids is not None else None

        if scoped_groups is not None and len(scoped_groups) == 0:
            return [], [], [], [], []
        if scoped_assets is not None and len(scoped_assets) == 0:
            return [], [], [], [], []

        asset_stmt = (
            select(
                Asset.id,
                Asset.name,
                Asset.environment,
                Asset.type,
                Asset.criticality,
                Asset.internet_exposed,
                Asset.owner_group_id,
                Group.name.label("group_name"),
            )
            .join(
                Group,
                (Group.tenant_id == Asset.tenant_id) & (Group.id == Asset.owner_group_id),
            )
            .where(
                Asset.tenant_id == tid,
                Asset.deleted_at.is_(None),
                Asset.merged_into_asset_id.is_(None),
            )
        )
        if scoped_groups is not None:
            asset_stmt = asset_stmt.where(Asset.owner_group_id.in_(scoped_groups))
        if scoped_assets is not None:
            asset_stmt = asset_stmt.where(Asset.id.in_(scoped_assets))

        asset_rows = (await self._session.execute(asset_stmt)).all()
        target_asset_ids = [row.id for row in asset_rows]

        # Latest enrolled agent OS context per asset (prefer non-revoked)
        agent_os_by_asset: dict[UUID, tuple[str | None, str | None, str | None]] = {}
        if target_asset_ids:
            agent_stmt = (
                select(
                    Agent.asset_id,
                    Agent.os_family,
                    Agent.os_name,
                    Agent.os_version,
                    Agent.last_seen,
                )
                .where(
                    Agent.tenant_id == tid,
                    Agent.asset_id.in_(target_asset_ids),
                    Agent.status.in_(["active", "offline"]),
                )
                .order_by(Agent.last_seen.desc().nullslast())
            )
            for aid, os_fam, os_name, os_ver, _seen in (
                await self._session.execute(agent_stmt)
            ).all():
                if aid not in agent_os_by_asset:
                    agent_os_by_asset[aid] = (os_fam, os_name, os_ver)

        assets: list[AssessmentAssetInput] = []
        for row in asset_rows:
            os_fam, os_name, os_ver = agent_os_by_asset.get(row.id, (None, None, None))
            assets.append(
                AssessmentAssetInput(
                    id=row.id,
                    name=row.name,
                    environment=row.environment,
                    asset_type=row.type,
                    criticality=int(row.criticality),
                    internet_exposed=bool(row.internet_exposed),
                    owner_group_id=row.owner_group_id,
                    owner_group_name=row.group_name,
                    os_family=os_fam,
                    os_name=os_name,
                    os_version=os_ver,
                )
            )

        inventory_inputs: list[AssessmentInventoryInput] = []
        findings: list[AssessmentFindingInput] = []
        config_results: list[AssessmentConfigResultInput] = []
        if target_asset_ids:
            snap_stmt = (
                select(InventorySnapshot)
                .where(
                    InventorySnapshot.tenant_id == tid,
                    InventorySnapshot.asset_id.in_(target_asset_ids),
                    InventorySnapshot.is_latest.is_(True),
                )
                .order_by(desc(InventorySnapshot.taken_at))
            )
            for snap in (await self._session.execute(snap_stmt)).scalars().all():
                inventory_inputs.append(
                    AssessmentInventoryInput(
                        agent_id=snap.agent_id,
                        asset_id=snap.asset_id,
                        snapshot_id=snap.snapshot_id,
                        sequence=int(snap.sequence),
                        state_hash=snap.state_hash,
                        taken_at=snap.taken_at,
                        package_count=int(snap.package_count),
                        port_count=int(snap.port_count),
                        config_check_count=int(snap.config_check_count),
                    )
                )

            finding_stmt = (
                select(
                    Finding,
                    Vulnerability.external_id,
                    Vulnerability.cve_id,
                    Vulnerability.title,
                    Vulnerability.cvss_score,
                    Vulnerability.epss_score,
                    Vulnerability.is_kev,
                    Vulnerability.remediation,
                )
                .join(
                    Vulnerability,
                    (Vulnerability.tenant_id == Finding.tenant_id)
                    & (Vulnerability.id == Finding.vulnerability_id),
                )
                .where(
                    Finding.tenant_id == tid,
                    Finding.asset_id.in_(target_asset_ids),
                )
            )
            for finding_row in (await self._session.execute(finding_stmt)).all():
                f: Finding = finding_row[0]
                findings.append(
                    AssessmentFindingInput(
                        id=f.id,
                        asset_id=f.asset_id,
                        vulnerability_id=f.vulnerability_id,
                        external_id=finding_row.external_id,
                        cve_id=finding_row.cve_id,
                        title=finding_row.title,
                        severity=f.severity,
                        status=f.status,
                        risk_score=float(f.risk_score),
                        scanner=f.scanner,
                        first_seen_at=f.first_seen_at,
                        last_seen_at=f.last_seen_at,
                        sla_due=f.sla_due,
                        cvss_score=(
                            float(finding_row.cvss_score)
                            if finding_row.cvss_score is not None
                            else None
                        ),
                        epss_score=(
                            float(finding_row.epss_score)
                            if finding_row.epss_score is not None
                            else None
                        ),
                        is_kev=bool(finding_row.is_kev),
                        match_confidence=f.match_confidence,
                        match_explanation=f.match_explanation,
                        match_evidence=dict(f.match_evidence) if f.match_evidence else None,
                        evidence=f.evidence,
                        remediation_text=finding_row.remediation,
                        location=f.location,
                        port=f.port,
                        protocol=f.protocol,
                    )
                )

            cfg_stmt = select(AssetConfigResult).where(
                AssetConfigResult.tenant_id == tid,
                AssetConfigResult.asset_id.in_(target_asset_ids),
            )
            for cfg in (await self._session.execute(cfg_stmt)).scalars().all():
                config_results.append(
                    AssessmentConfigResultInput(
                        asset_id=cfg.asset_id,
                        check_id=cfg.check_id,
                        benchmark=cfg.benchmark,
                        title=cfg.title,
                        status=cfg.status,
                        expected=cfg.expected,
                        observed_summary=cfg.observed_summary,
                        checked_at=cfg.checked_at,
                    )
                )

        # KB feed watermark metadata (global table)
        kb_stmt = select(KbSyncState).order_by(KbSyncState.feed_key)
        kb_feeds = [
            AssessmentKbFeedInput(
                feed_key=state.feed_key,
                source=state.source,
                status=state.status,
                etag=state.etag,
                last_modified=state.last_modified,
                last_success_at=state.last_success_at,
                items_upserted=int(state.items_upserted),
            )
            for state in (await self._session.execute(kb_stmt)).scalars().all()
        ]

        return assets, inventory_inputs, kb_feeds, findings, config_results

    async def create_assessment(self, record: VulnerabilityAssessment) -> VulnerabilityAssessment:
        self._session.add(record)
        await self._session.flush()
        return record

    async def get_assessment(
        self,
        *,
        tenant_id: UUID,
        assessment_id: UUID,
    ) -> VulnerabilityAssessment | None:
        tid = self._require_tenant_id(tenant_id)
        stmt = select(VulnerabilityAssessment).where(
            VulnerabilityAssessment.tenant_id == tid,
            VulnerabilityAssessment.id == assessment_id,
        )
        return (await self._session.execute(stmt)).scalar_one_or_none()

    async def list_assessments(
        self,
        *,
        tenant_id: UUID,
        limit: int = 50,
    ) -> list[VulnerabilityAssessment]:
        tid = self._require_tenant_id(tenant_id)
        stmt = (
            select(VulnerabilityAssessment)
            .where(VulnerabilityAssessment.tenant_id == tid)
            .order_by(
                desc(VulnerabilityAssessment.captured_at), desc(VulnerabilityAssessment.created_at)
            )
            .limit(limit)
        )
        return list((await self._session.execute(stmt)).scalars().all())

    async def find_latest_comparable_assessment(
        self,
        *,
        tenant_id: UUID,
        scope_type: str,
        scope_id: UUID | None,
        normalized_asset_ids: list[str],
    ) -> VulnerabilityAssessment | None:
        tid = self._require_tenant_id(tenant_id)
        stmt = (
            select(VulnerabilityAssessment)
            .where(
                VulnerabilityAssessment.tenant_id == tid,
                VulnerabilityAssessment.scope_type == scope_type,
                VulnerabilityAssessment.status == "completed",
            )
            .order_by(desc(VulnerabilityAssessment.captured_at))
            .limit(20)
        )
        candidates = list((await self._session.execute(stmt)).scalars().all())
        for cand in candidates:
            if scope_type in {"domain", "group"} and cand.scope_id == scope_id:
                return cand
            if scope_type == "tenant":
                return cand
            if scope_type == "assets" and sorted(cand.asset_ids or []) == sorted(
                normalized_asset_ids
            ):
                return cand
        return None

    async def create_report(self, record: AssessmentReportExport) -> AssessmentReportExport:
        self._session.add(record)
        await self._session.flush()
        return record

    async def list_reports_for_assessment(
        self,
        *,
        tenant_id: UUID,
        assessment_id: UUID,
        now: datetime,
        limit: int = 50,
    ) -> list[AssessmentReportExport]:
        tid = self._require_tenant_id(tenant_id)
        stmt = (
            select(AssessmentReportExport)
            .where(
                AssessmentReportExport.tenant_id == tid,
                AssessmentReportExport.assessment_id == assessment_id,
                AssessmentReportExport.expires_at > now,
            )
            .order_by(desc(AssessmentReportExport.created_at))
            .limit(limit)
        )
        return list((await self._session.execute(stmt)).scalars().all())

    async def get_report(
        self,
        *,
        tenant_id: UUID,
        report_id: UUID,
    ) -> AssessmentReportExport | None:
        tid = self._require_tenant_id(tenant_id)
        stmt = select(AssessmentReportExport).where(
            AssessmentReportExport.tenant_id == tid,
            AssessmentReportExport.id == report_id,
        )
        return (await self._session.execute(stmt)).scalar_one_or_none()
