"""Tenant-scoped SQLAlchemy 2.0 repository for incremental vulnerability matching & VEX suppressions."""

from __future__ import annotations

import hashlib
from collections.abc import Sequence
from datetime import UTC, datetime
from typing import Any
from uuid import UUID

from sqlalchemy import and_, func, or_, select, text
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.agent import Agent, AgentStatus
from app.models.agent_inventory import AssetPackage, InventorySnapshot
from app.models.asset import Asset
from app.models.connector import FindingSource, FindingSourceState, TenantSourcePriority
from app.models.iam import Tenant
from app.models.knowledge_base import KbAdvisory, KbAffectedPackage
from app.models.matching import (
    FindingAccuracyFeedback,
    MatchJobStatus,
    MatchTriggerType,
    VexSuppression,
    VulnerabilityMatchJob,
)
from app.models.remediation import FindingActivity, FindingVerification, TenantSlaPolicy
from app.models.scan import Finding, FindingStatus, TenantRiskScoringConfig, Vulnerability
from app.repositories.base import TenantScopedRepository
from app.services.cvss import should_replace_cvss
from app.services.identity_engine import DEFAULT_SOURCE_PRIORITY


def matching_lock_key(tenant_id: UUID) -> int:
    """Derive a deterministic signed 64-bit PostgreSQL advisory lock key for one tenant's matching."""
    digest = hashlib.sha256(f"kavach:vuln-match:{tenant_id}".encode()).digest()
    return int.from_bytes(digest[:8], byteorder="big", signed=True)


class MatchingRepository(TenantScopedRepository):
    """Persistence helpers for loading inventory, KB ranges, VEX rules, and upserting findings."""

    def __init__(self, session: AsyncSession) -> None:
        super().__init__(session)

    async def try_acquire_matching_lock(self, *, tenant_id: UUID) -> bool:
        """Acquire a transaction-scoped PgBouncer-safe advisory lock for one tenant's matcher."""
        lock_key = matching_lock_key(tenant_id)
        res = await self._session.execute(
            text("SELECT pg_try_advisory_xact_lock(:lock_key)"),
            {"lock_key": lock_key},
        )
        return bool(res.scalar())

    async def get_or_create_match_job(self, *, tenant_id: UUID) -> VulnerabilityMatchJob:
        tid = self._require_tenant_id(tenant_id)
        stmt = self._scoped_select(VulnerabilityMatchJob, tid)
        row = (await self._session.execute(stmt)).scalar_one_or_none()
        if row is None:
            row = VulnerabilityMatchJob(
                tenant_id=tid,
                status=MatchJobStatus.IDLE.value,
                trigger_type=MatchTriggerType.SCHEDULER.value,
                pending_rematch=False,
                pending_asset_ids=[],
                summary={},
            )
            self._session.add(row)
            await self._session.flush()
        return row

    async def save_match_job(self, job: VulnerabilityMatchJob) -> VulnerabilityMatchJob:
        self._session.add(job)
        await self._session.flush()
        return job

    async def enqueue_tenant_rematch(
        self,
        *,
        tenant_id: UUID,
        trigger_type: str,
        asset_id: UUID | None = None,
    ) -> VulnerabilityMatchJob:
        job = await self.get_or_create_match_job(tenant_id=tenant_id)
        job.trigger_type = trigger_type
        if asset_id is not None:
            pending = list(job.pending_asset_ids or [])
            aid_str = str(asset_id)
            if aid_str not in pending:
                pending.append(aid_str)
            job.pending_asset_ids = pending
        else:
            job.pending_rematch = True
            job.cursor_asset_id = None
        if job.status in (
            MatchJobStatus.IDLE.value,
            MatchJobStatus.COMPLETED.value,
            MatchJobStatus.FAILED.value,
        ):
            job.status = MatchJobStatus.PENDING.value
        job.updated_at = datetime.now(UTC)
        return await self.save_match_job(job)

    async def mark_all_tenants_pending_rematch(
        self,
        *,
        trigger_type: str = MatchTriggerType.KB_UPDATE.value,
        kb_watermark_at: datetime | None = None,
    ) -> int:
        """Flag all active tenants having enrolled agent assets for incremental rematch (bypass RLS)."""
        tenant_ids = (
            (
                await self._session.execute(
                    select(func.distinct(Agent.tenant_id)).where(
                        Agent.status.in_([AgentStatus.ACTIVE.value, AgentStatus.OFFLINE.value])
                    )
                )
            )
            .scalars()
            .all()
        )
        if not tenant_ids:
            tenant_ids = (
                (await self._session.execute(select(Tenant.id).where(Tenant.is_active.is_(True))))
                .scalars()
                .all()
            )

        now = datetime.now(UTC)
        count = 0
        for tid in tenant_ids:
            job = (
                await self._session.execute(
                    select(VulnerabilityMatchJob).where(VulnerabilityMatchJob.tenant_id == tid)
                )
            ).scalar_one_or_none()
            if job is None:
                job = VulnerabilityMatchJob(
                    tenant_id=tid,
                    status=MatchJobStatus.PENDING.value,
                    trigger_type=trigger_type,
                    pending_rematch=True,
                    cursor_asset_id=None,
                    pending_asset_ids=[],
                    last_kb_watermark_at=kb_watermark_at or now,
                    summary={},
                )
                self._session.add(job)
            else:
                job.pending_rematch = True
                job.cursor_asset_id = None
                job.trigger_type = trigger_type
                if kb_watermark_at is not None:
                    job.last_kb_watermark_at = kb_watermark_at
                if job.status in (
                    MatchJobStatus.IDLE.value,
                    MatchJobStatus.COMPLETED.value,
                    MatchJobStatus.FAILED.value,
                ):
                    job.status = MatchJobStatus.PENDING.value
                job.updated_at = now
                self._session.add(job)
            count += 1
        await self._session.flush()
        return count

    async def list_tenants_needing_matching(self, *, limit: int = 25) -> list[UUID]:
        """Discover tenants with pending/partial matching work (system bypass-RLS query)."""
        stmt = (
            select(VulnerabilityMatchJob.tenant_id)
            .where(
                or_(
                    VulnerabilityMatchJob.pending_rematch.is_(True),
                    VulnerabilityMatchJob.status.in_(
                        [MatchJobStatus.PENDING.value, MatchJobStatus.PARTIAL.value]
                    ),
                    func.jsonb_array_length(VulnerabilityMatchJob.pending_asset_ids) > 0,
                )
            )
            .order_by(VulnerabilityMatchJob.updated_at.asc())
            .limit(limit)
        )
        return list((await self._session.execute(stmt)).scalars().all())

    async def list_asset_ids_for_batch(
        self,
        *,
        tenant_id: UUID,
        after_asset_id: UUID | None = None,
        limit: int = 25,
    ) -> list[UUID]:
        """Return ordered asset UUIDs that have active agent inventory packages or OS data."""
        tid = self._require_tenant_id(tenant_id)
        stmt = (
            select(Asset.id)
            .where(
                Asset.tenant_id == tid,
                or_(
                    Asset.id.in_(
                        select(Agent.asset_id).where(
                            Agent.tenant_id == tid,
                            Agent.status.in_([AgentStatus.ACTIVE.value, AgentStatus.OFFLINE.value]),
                        )
                    ),
                    Asset.id.in_(
                        select(AssetPackage.asset_id).where(AssetPackage.tenant_id == tid)
                    ),
                ),
            )
            .order_by(Asset.id.asc())
            .limit(limit)
        )
        if after_asset_id is not None:
            stmt = stmt.where(Asset.id > after_asset_id)
        return list((await self._session.execute(stmt)).scalars().all())

    async def load_asset_inventory_context(
        self,
        *,
        tenant_id: UUID,
        asset_id: UUID,
    ) -> tuple[Asset | None, Agent | None, InventorySnapshot | None, list[AssetPackage]]:
        tid = self._require_tenant_id(tenant_id)
        asset = (
            await self._session.execute(self._scoped_select(Asset, tid).where(Asset.id == asset_id))
        ).scalar_one_or_none()
        if asset is None:
            return None, None, None, []

        agent = (
            await self._session.execute(
                self._scoped_select(Agent, tid)
                .where(Agent.asset_id == asset_id)
                .order_by(Agent.last_seen.desc().nullslast())
                .limit(1)
            )
        ).scalar_one_or_none()

        snapshot = (
            await self._session.execute(
                self._scoped_select(InventorySnapshot, tid)
                .where(InventorySnapshot.asset_id == asset_id)
                .order_by(InventorySnapshot.taken_at.desc())
                .limit(1)
            )
        ).scalar_one_or_none()

        packages = list(
            (
                await self._session.execute(
                    self._scoped_select(AssetPackage, tid).where(AssetPackage.asset_id == asset_id)
                )
            )
            .scalars()
            .all()
        )
        return asset, agent, snapshot, packages

    async def fetch_candidate_kb_ranges(
        self,
        *,
        package_names: Sequence[str],
        include_windows_updates: bool,
    ) -> list[tuple[KbAdvisory, KbAffectedPackage]]:
        """Fetch KB advisories + ranges matching any installed package name/source or Windows OS updates."""
        cleaned_names = sorted({n.strip().lower() for n in package_names if n and n.strip()})
        clauses: list[Any] = []
        if cleaned_names:
            clauses.append(func.lower(KbAffectedPackage.package_name).in_(cleaned_names))
        if include_windows_updates:
            clauses.append(KbAffectedPackage.ecosystem == "windows_update")

        if not clauses:
            return []

        stmt = (
            select(KbAdvisory, KbAffectedPackage)
            .join(KbAffectedPackage, KbAffectedPackage.advisory_row_id == KbAdvisory.id)
            .where(or_(*clauses))
        )
        rows = (await self._session.execute(stmt)).all()
        return [(adv, pkg) for adv, pkg in rows]  # noqa: C416

    async def list_active_vex_suppressions(
        self,
        *,
        tenant_id: UUID,
        asset_id: UUID | None = None,
    ) -> list[VexSuppression]:
        tid = self._require_tenant_id(tenant_id)
        stmt = self._scoped_select(VexSuppression, tid).where(VexSuppression.active.is_(True))
        if asset_id is not None:
            stmt = stmt.where(
                or_(VexSuppression.asset_id.is_(None), VexSuppression.asset_id == asset_id)
            )
        return list((await self._session.execute(stmt)).scalars().all())

    async def list_vex_suppressions(
        self,
        *,
        tenant_id: UUID,
        cve_or_advisory_id: str | None = None,
        asset_id: UUID | None = None,
        active_only: bool = False,
        limit: int = 100,
    ) -> list[VexSuppression]:
        tid = self._require_tenant_id(tenant_id)
        stmt = self._scoped_select(VexSuppression, tid).order_by(VexSuppression.created_at.desc())
        if active_only:
            stmt = stmt.where(VexSuppression.active.is_(True))
        if cve_or_advisory_id:
            stmt = stmt.where(
                func.upper(VexSuppression.cve_or_advisory_id) == cve_or_advisory_id.strip().upper()
            )
        if asset_id is not None:
            stmt = stmt.where(VexSuppression.asset_id == asset_id)
        return list((await self._session.execute(stmt.limit(limit))).scalars().all())

    async def get_vex_suppression(
        self,
        *,
        tenant_id: UUID,
        vex_id: UUID,
    ) -> VexSuppression | None:
        tid = self._require_tenant_id(tenant_id)
        stmt = self._scoped_select(VexSuppression, tid).where(VexSuppression.id == vex_id)
        return (await self._session.execute(stmt)).scalar_one_or_none()

    async def save_vex_suppression(self, row: VexSuppression) -> VexSuppression:
        self._session.add(row)
        await self._session.flush()
        return row

    async def get_tenant_risk_and_sla(
        self, *, tenant_id: UUID
    ) -> tuple[TenantRiskScoringConfig | None, TenantSlaPolicy | None, tuple[str, ...]]:
        tid = self._require_tenant_id(tenant_id)
        risk_cfg = (
            await self._session.execute(self._scoped_select(TenantRiskScoringConfig, tid))
        ).scalar_one_or_none()
        sla_cfg = (
            await self._session.execute(self._scoped_select(TenantSlaPolicy, tid))
        ).scalar_one_or_none()
        prio_row = (
            await self._session.execute(self._scoped_select(TenantSourcePriority, tid))
        ).scalar_one_or_none()
        priority = (
            tuple(prio_row.source_order)
            if prio_row and prio_row.source_order
            else DEFAULT_SOURCE_PRIORITY
        )
        return risk_cfg, sla_cfg, priority

    async def get_or_upsert_vulnerability(
        self,
        *,
        tenant_id: UUID,
        external_id: str,
        cve_id: str | None,
        title: str,
        description: str | None,
        severity: str,
        cvss_score: float | None,
        cvss_vector: str | None,
        cvss_version: str | None = None,
        cvss_source: str | None = None,
        cvss_retrieved_at: datetime | None = None,
        cvss_status: str = "pending",
        cvss_mismatch: bool = False,
        cvss_calculated_score: float | None = None,
        cvss_v4_score: float | None = None,
        cvss_v4_vector: str | None = None,
        distro_severity: str | None = None,
        distro_severity_source: str | None = None,
        cwe: str | None,
        epss_score: float | None,
        epss_percentile: float | None,
        is_kev: bool,
        kev_due_date: Any,
        kev_date_added: Any,
        references: list[str],
        now: datetime,
    ) -> Vulnerability:
        tid = self._require_tenant_id(tenant_id)
        stmt = self._scoped_select(Vulnerability, tid).where(
            Vulnerability.external_id == external_id[:160]
        )
        if cve_id:
            stmt = self._scoped_select(Vulnerability, tid).where(
                or_(
                    Vulnerability.external_id == external_id[:160],
                    Vulnerability.cve_id == cve_id[:32],
                )
            )
        vuln = (await self._session.execute(stmt.limit(1))).scalar_one_or_none()
        resolved_status = cvss_status
        if resolved_status == "pending" and cvss_score is not None:
            resolved_status = "scored"
        if vuln is None:
            vuln = Vulnerability(
                tenant_id=tid,
                external_id=external_id[:160],
                cve_id=cve_id[:32] if cve_id else None,
                title=(title or external_id)[:300],
                description=description,
                severity=severity,
                cvss_score=cvss_score,
                cvss_vector=cvss_vector[:128] if cvss_vector else None,
                cvss_version=cvss_version[:16] if cvss_version else None,
                cvss_source=cvss_source[:64] if cvss_source else None,
                cvss_retrieved_at=cvss_retrieved_at or (now if cvss_score is not None else None),
                cvss_status=resolved_status,
                cvss_mismatch=bool(cvss_mismatch),
                cvss_calculated_score=cvss_calculated_score,
                cvss_v4_score=cvss_v4_score,
                cvss_v4_vector=cvss_v4_vector[:128] if cvss_v4_vector else None,
                distro_severity=distro_severity[:32] if distro_severity else None,
                distro_severity_source=(
                    distro_severity_source[:64] if distro_severity_source else None
                ),
                cwe=cwe[:64] if cwe else None,
                cwe_id=cwe[:32] if cwe else None,
                epss_score=epss_score,
                epss_percentile=epss_percentile,
                is_kev=is_kev,
                kev_due_date=kev_due_date,
                kev_date_added=kev_date_added,
                enriched_at=now,
                references=references[:25],
            )
        else:
            if cve_id and not vuln.cve_id:
                vuln.cve_id = cve_id[:32]
            if description and (not vuln.description or len(description) > len(vuln.description)):
                vuln.description = description
            if distro_severity and not vuln.distro_severity:
                vuln.distro_severity = distro_severity[:32]
                vuln.distro_severity_source = (
                    distro_severity_source[:64] if distro_severity_source else None
                )
            if should_replace_cvss(
                existing_source=vuln.cvss_source,
                existing_score=vuln.cvss_score,
                existing_status=vuln.cvss_status,
                new_source=cvss_source,
                new_score=cvss_score,
                new_status=resolved_status,
            ):
                vuln.cvss_score = cvss_score
                vuln.cvss_vector = cvss_vector[:128] if cvss_vector else None
                vuln.cvss_version = cvss_version[:16] if cvss_version else None
                vuln.cvss_source = cvss_source[:64] if cvss_source else None
                vuln.cvss_retrieved_at = cvss_retrieved_at or now
                vuln.cvss_status = resolved_status
                vuln.cvss_mismatch = bool(cvss_mismatch)
                vuln.cvss_calculated_score = cvss_calculated_score
            if cvss_v4_score is not None and (vuln.cvss_v4_score is None or cvss_source == "nvd"):
                vuln.cvss_v4_score = cvss_v4_score
                vuln.cvss_v4_vector = cvss_v4_vector[:128] if cvss_v4_vector else None
            if cwe and not vuln.cwe:
                vuln.cwe = cwe[:64]
            if epss_score is not None:
                vuln.epss_score = epss_score
            if epss_percentile is not None:
                vuln.epss_percentile = epss_percentile
            if is_kev:
                vuln.is_kev = True
                if kev_due_date:
                    vuln.kev_due_date = kev_due_date
                if kev_date_added:
                    vuln.kev_date_added = kev_date_added
            existing_refs = list(vuln.references or [])
            merged_refs = list(dict.fromkeys([*existing_refs, *references]))[:25]
            vuln.references = merged_refs
            vuln.enriched_at = now
            vuln.updated_at = now
        self._session.add(vuln)
        await self._session.flush()
        return vuln

    async def get_finding_by_asset_vuln(
        self,
        *,
        tenant_id: UUID,
        asset_id: UUID,
        vulnerability_id: UUID,
    ) -> Finding | None:
        tid = self._require_tenant_id(tenant_id)
        stmt = self._scoped_select(Finding, tid).where(
            Finding.asset_id == asset_id,
            Finding.vulnerability_id == vulnerability_id,
        )
        return (await self._session.execute(stmt)).scalar_one_or_none()

    async def list_finding_sources(
        self,
        *,
        tenant_id: UUID,
        finding_id: UUID,
    ) -> list[FindingSource]:
        tid = self._require_tenant_id(tenant_id)
        stmt = self._scoped_select(FindingSource, tid).where(FindingSource.finding_id == finding_id)
        return list((await self._session.execute(stmt)).scalars().all())

    async def list_active_matcher_findings_for_asset(
        self,
        *,
        tenant_id: UUID,
        asset_id: UUID,
    ) -> list[tuple[Finding, FindingSource]]:
        tid = self._require_tenant_id(tenant_id)
        stmt = (
            select(Finding, FindingSource)
            .join(
                FindingSource,
                and_(
                    FindingSource.finding_id == Finding.id,
                    FindingSource.tenant_id == Finding.tenant_id,
                ),
            )
            .where(
                Finding.tenant_id == tid,
                Finding.asset_id == asset_id,
                FindingSource.source == "kavach_matcher",
                FindingSource.state.in_(
                    [
                        FindingSourceState.OPEN.value,
                        FindingSourceState.REOPENED.value,
                        FindingSourceState.SUPPRESSED.value,
                    ]
                ),
            )
        )
        return [(f, fs) for f, fs in (await self._session.execute(stmt)).all()]  # noqa: C416

    async def list_matcher_reconcile_candidates_for_asset(
        self,
        *,
        tenant_id: UUID,
        asset_id: UUID,
    ) -> list[tuple[Finding, FindingSource | None]]:
        """Load findings on an asset eligible for auto-close or auto-verification."""
        tid = self._require_tenant_id(tenant_id)
        stmt = (
            select(Finding, FindingSource)
            .outerjoin(
                FindingSource,
                and_(
                    FindingSource.finding_id == Finding.id,
                    FindingSource.tenant_id == Finding.tenant_id,
                    FindingSource.source == "kavach_matcher",
                ),
            )
            .where(
                Finding.tenant_id == tid,
                Finding.asset_id == asset_id,
                or_(
                    Finding.status == FindingStatus.FIXED.value,
                    FindingSource.state.in_(
                        [
                            FindingSourceState.OPEN.value,
                            FindingSourceState.REOPENED.value,
                            FindingSourceState.SUPPRESSED.value,
                        ]
                    ),
                ),
            )
        )
        return [(f, fs) for f, fs in (await self._session.execute(stmt)).all()]  # noqa: C416

    async def get_vulnerability_by_id(
        self,
        *,
        tenant_id: UUID,
        vulnerability_id: UUID,
    ) -> Vulnerability | None:
        tid = self._require_tenant_id(tenant_id)
        stmt = self._scoped_select(Vulnerability, tid).where(Vulnerability.id == vulnerability_id)
        return (await self._session.execute(stmt)).scalar_one_or_none()

    async def create_activity(self, activity: FindingActivity) -> FindingActivity:
        self._session.add(activity)
        await self._session.flush()
        return activity

    async def complete_open_verifications_for_finding(
        self,
        *,
        tenant_id: UUID,
        finding_id: UUID,
        status: str,
        evidence: dict[str, Any],
        now: datetime,
    ) -> int:
        tid = self._require_tenant_id(tenant_id)
        stmt = select(FindingVerification).where(
            FindingVerification.tenant_id == tid,
            FindingVerification.finding_id == finding_id,
            FindingVerification.status.in_(["scheduled", "verifying"]),
        )
        rows = list((await self._session.execute(stmt)).scalars().all())
        for row in rows:
            row.status = status
            row.completed_at = now
            row.evidence = dict(evidence)
            row.updated_at = now
            self._session.add(row)
        await self._session.flush()
        return len(rows)

    async def save_finding(self, finding: Finding) -> Finding:
        self._session.add(finding)
        await self._session.flush()
        return finding

    async def save_finding_source(self, source_row: FindingSource) -> FindingSource:
        self._session.add(source_row)
        await self._session.flush()
        return source_row

    async def get_finding_with_vuln(
        self,
        *,
        tenant_id: UUID,
        finding_id: UUID,
    ) -> tuple[Finding, Vulnerability] | None:
        tid = self._require_tenant_id(tenant_id)
        stmt = (
            select(Finding, Vulnerability)
            .join(
                Vulnerability,
                and_(
                    Vulnerability.tenant_id == Finding.tenant_id,
                    Vulnerability.id == Finding.vulnerability_id,
                ),
            )
            .where(Finding.tenant_id == tid, Finding.id == finding_id)
        )
        row = (await self._session.execute(stmt)).first()
        if row is None:
            return None
        return (row[0], row[1])

    async def save_accuracy_feedback(
        self, feedback: FindingAccuracyFeedback
    ) -> FindingAccuracyFeedback:
        self._session.add(feedback)
        await self._session.flush()
        return feedback

    async def get_accuracy_feedback(
        self,
        *,
        tenant_id: UUID,
        feedback_id: UUID,
    ) -> FindingAccuracyFeedback | None:
        tid = self._require_tenant_id(tenant_id)
        stmt = self._scoped_select(FindingAccuracyFeedback, tid).where(
            FindingAccuracyFeedback.id == feedback_id
        )
        return (await self._session.execute(stmt)).scalar_one_or_none()

    async def list_accuracy_feedback(
        self,
        *,
        tenant_id: UUID,
        status: str | None = None,
        limit: int = 100,
    ) -> list[FindingAccuracyFeedback]:
        tid = self._require_tenant_id(tenant_id)
        stmt = self._scoped_select(FindingAccuracyFeedback, tid)
        if status:
            stmt = stmt.where(FindingAccuracyFeedback.status == status)
        stmt = stmt.order_by(FindingAccuracyFeedback.created_at.desc()).limit(limit)
        return list((await self._session.execute(stmt)).scalars().all())
