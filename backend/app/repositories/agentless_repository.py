"""Tenant-scoped SQLAlchemy 2.0 repository for agentless scan scopes, schedules, jobs, and controls."""

from __future__ import annotations

from collections.abc import Iterable
from datetime import UTC, datetime
from uuid import UUID

from sqlalchemy import desc, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.agentless import (
    PlatformScanControl,
    ScanJob,
    ScanJobStatus,
    ScanSchedule,
    ScanScope,
    TenantScanControl,
)
from app.repositories.base import TenantScopedRepository


class AgentlessRepository(TenantScopedRepository):
    """Persistence helpers for scan scopes, schedules, signed jobs, and kill switches."""

    def __init__(self, session: AsyncSession) -> None:
        super().__init__(session)

    # --- Platform & Tenant Kill Switches ---

    async def get_platform_control(self) -> PlatformScanControl:
        stmt = select(PlatformScanControl).where(PlatformScanControl.control_key == "global")
        row = (await self._session.execute(stmt)).scalar_one_or_none()
        if row is None:
            row = PlatformScanControl(control_key="global", global_kill_switch=False)
            self._session.add(row)
            await self._session.flush()
        return row

    async def save_platform_control(self, row: PlatformScanControl) -> PlatformScanControl:
        row.updated_at = datetime.now(UTC)
        self._session.add(row)
        await self._session.flush()
        return row

    async def get_or_create_tenant_control(self, *, tenant_id: UUID) -> TenantScanControl:
        tid = self._require_tenant_id(tenant_id)
        stmt = self._scoped_select(TenantScanControl, tid)
        row = (await self._session.execute(stmt)).scalar_one_or_none()
        if row is None:
            row = TenantScanControl(
                tenant_id=tid,
                kill_switch_active=False,
                default_denylist_cidrs=[],
                default_denylist_hostnames=[],
            )
            self._session.add(row)
            await self._session.flush()
        return row

    async def save_tenant_control(self, row: TenantScanControl) -> TenantScanControl:
        row.updated_at = datetime.now(UTC)
        self._session.add(row)
        await self._session.flush()
        return row

    # --- Scan Scopes ---

    async def list_scopes(
        self,
        *,
        tenant_id: UUID,
        allowed_group_ids: Iterable[UUID] | None = None,
        status_filter: str | None = None,
    ) -> list[ScanScope]:
        tid = self._require_tenant_id(tenant_id)
        stmt = self._scoped_select(ScanScope, tid)
        if allowed_group_ids is not None:
            group_set = set(allowed_group_ids)
            if not group_set:
                return []
            stmt = stmt.where(ScanScope.owner_group_id.in_(group_set))
        if status_filter is not None:
            stmt = stmt.where(ScanScope.status == status_filter)
        stmt = stmt.order_by(desc(ScanScope.created_at), desc(ScanScope.id))
        return list((await self._session.execute(stmt)).scalars().all())

    async def get_scope_by_id(self, *, tenant_id: UUID, scope_id: UUID) -> ScanScope | None:
        tid = self._require_tenant_id(tenant_id)
        stmt = self._scoped_select(ScanScope, tid).where(ScanScope.id == scope_id)
        return (await self._session.execute(stmt)).scalar_one_or_none()

    async def get_scope_by_name(self, *, tenant_id: UUID, name: str) -> ScanScope | None:
        tid = self._require_tenant_id(tenant_id)
        stmt = self._scoped_select(ScanScope, tid).where(ScanScope.name.ilike(name.strip()))
        return (await self._session.execute(stmt)).scalar_one_or_none()

    async def save_scope(self, scope: ScanScope) -> ScanScope:
        scope.updated_at = datetime.now(UTC)
        self._session.add(scope)
        await self._session.flush()
        return scope

    # --- Scan Schedules ---

    async def list_schedules(self, *, tenant_id: UUID) -> list[ScanSchedule]:
        tid = self._require_tenant_id(tenant_id)
        stmt = self._scoped_select(ScanSchedule, tid).order_by(
            desc(ScanSchedule.created_at), desc(ScanSchedule.id)
        )
        return list((await self._session.execute(stmt)).scalars().all())

    async def get_schedule_by_id(
        self, *, tenant_id: UUID, schedule_id: UUID
    ) -> ScanSchedule | None:
        tid = self._require_tenant_id(tenant_id)
        stmt = self._scoped_select(ScanSchedule, tid).where(ScanSchedule.id == schedule_id)
        return (await self._session.execute(stmt)).scalar_one_or_none()

    async def get_schedule_by_name(self, *, tenant_id: UUID, name: str) -> ScanSchedule | None:
        tid = self._require_tenant_id(tenant_id)
        stmt = self._scoped_select(ScanSchedule, tid).where(ScanSchedule.name.ilike(name.strip()))
        return (await self._session.execute(stmt)).scalar_one_or_none()

    async def save_schedule(self, schedule: ScanSchedule) -> ScanSchedule:
        schedule.updated_at = datetime.now(UTC)
        self._session.add(schedule)
        await self._session.flush()
        return schedule

    # --- Signed Scan Jobs ---

    async def list_jobs(
        self,
        *,
        tenant_id: UUID,
        status_filter: str | None = None,
        collector_id: UUID | None = None,
        limit: int = 50,
    ) -> list[ScanJob]:
        tid = self._require_tenant_id(tenant_id)
        stmt = self._scoped_select(ScanJob, tid)
        if status_filter is not None:
            stmt = stmt.where(ScanJob.status == status_filter)
        if collector_id is not None:
            stmt = stmt.where(ScanJob.collector_id == collector_id)
        stmt = stmt.order_by(desc(ScanJob.created_at), desc(ScanJob.id)).limit(limit)
        return list((await self._session.execute(stmt)).scalars().all())

    async def get_job_by_id(self, *, tenant_id: UUID, job_id: UUID) -> ScanJob | None:
        tid = self._require_tenant_id(tenant_id)
        stmt = self._scoped_select(ScanJob, tid).where(ScanJob.id == job_id)
        return (await self._session.execute(stmt)).scalar_one_or_none()

    async def list_queued_jobs_for_collector(
        self,
        *,
        tenant_id: UUID,
        collector_id: UUID,
        now: datetime,
        limit: int = 10,
    ) -> list[ScanJob]:
        tid = self._require_tenant_id(tenant_id)
        stmt = (
            self._scoped_select(ScanJob, tid)
            .where(
                ScanJob.collector_id == collector_id,
                ScanJob.status == ScanJobStatus.QUEUED.value,
                ScanJob.expires_at > now,
            )
            .order_by(ScanJob.created_at)
            .limit(limit)
        )
        return list((await self._session.execute(stmt)).scalars().all())

    async def cancel_active_jobs_for_tenant(self, *, tenant_id: UUID, reason: str) -> int:
        tid = self._require_tenant_id(tenant_id)
        now = datetime.now(UTC)
        stmt = (
            update(ScanJob)
            .where(
                ScanJob.tenant_id == tid,
                ScanJob.status.in_(
                    (
                        ScanJobStatus.QUEUED.value,
                        ScanJobStatus.DISPATCHED.value,
                        ScanJobStatus.RUNNING.value,
                    )
                ),
            )
            .values(
                status=ScanJobStatus.CANCELLED.value,
                error_message=reason[:2000],
                completed_at=now,
                updated_at=now,
            )
        )
        result = await self._session.execute(stmt)
        await self._session.flush()
        return int(result.rowcount or 0)

    async def cancel_all_active_jobs_global(self, *, reason: str) -> int:
        now = datetime.now(UTC)
        stmt = (
            update(ScanJob)
            .where(
                ScanJob.status.in_(
                    (
                        ScanJobStatus.QUEUED.value,
                        ScanJobStatus.DISPATCHED.value,
                        ScanJobStatus.RUNNING.value,
                    )
                )
            )
            .values(
                status=ScanJobStatus.CANCELLED.value,
                error_message=reason[:2000],
                completed_at=now,
                updated_at=now,
            )
        )
        result = await self._session.execute(stmt)
        await self._session.flush()
        return int(result.rowcount or 0)

    async def save_job(self, job: ScanJob) -> ScanJob:
        job.updated_at = datetime.now(UTC)
        self._session.add(job)
        await self._session.flush()
        return job
