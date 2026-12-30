from __future__ import annotations

from collections.abc import Iterable
from datetime import datetime
from uuid import UUID

from sqlalchemy import desc, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.agent import Agent, AgentRelease, AgentStatus
from app.models.agent_operations import AgentGroupSchedule, AgentScanRequest
from app.models.asset import Asset
from app.models.iam import Group
from app.repositories.base import TenantScopedRepository


class AgentOperationsRepository(TenantScopedRepository):
    """Tenant-scoped data access for group schedules, scan_now directives, and coverage."""

    def __init__(self, session: AsyncSession) -> None:
        super().__init__(session)

    # --- Group Schedules ---

    async def get_group_schedule(
        self, *, tenant_id: UUID, owner_group_id: UUID
    ) -> AgentGroupSchedule | None:
        tid = self._require_tenant_id(tenant_id)
        stmt = self._scoped_select(AgentGroupSchedule, tid).where(
            AgentGroupSchedule.owner_group_id == owner_group_id
        )
        return (await self._session.execute(stmt)).scalar_one_or_none()

    async def list_group_schedules(
        self, *, tenant_id: UUID, allowed_group_ids: Iterable[UUID] | None = None
    ) -> list[AgentGroupSchedule]:
        tid = self._require_tenant_id(tenant_id)
        stmt = self._scoped_select(AgentGroupSchedule, tid)
        if allowed_group_ids is not None:
            gset = set(allowed_group_ids)
            if not gset:
                return []
            stmt = stmt.where(AgentGroupSchedule.owner_group_id.in_(gset))
        return list((await self._session.execute(stmt)).scalars().all())

    async def upsert_group_schedule(
        self,
        *,
        tenant_id: UUID,
        owner_group_id: UUID,
        inventory_interval_seconds: int,
        snapshot_interval_hours: int,
        heartbeat_interval_seconds: int,
        jitter_percent: int,
        offline_threshold_seconds: int,
        bulk_offline_min_count: int,
        bulk_offline_percent: int,
        enabled: bool,
        updated_by_user_id: UUID | None,
        now: datetime,
    ) -> AgentGroupSchedule:
        tid = self._require_tenant_id(tenant_id)
        row = await self.get_group_schedule(tenant_id=tid, owner_group_id=owner_group_id)
        if row is None:
            row = AgentGroupSchedule(
                tenant_id=tid,
                owner_group_id=owner_group_id,
                inventory_interval_seconds=inventory_interval_seconds,
                snapshot_interval_hours=snapshot_interval_hours,
                heartbeat_interval_seconds=heartbeat_interval_seconds,
                jitter_percent=jitter_percent,
                offline_threshold_seconds=offline_threshold_seconds,
                bulk_offline_min_count=bulk_offline_min_count,
                bulk_offline_percent=bulk_offline_percent,
                enabled=enabled,
                config_version=2,
                updated_by_user_id=updated_by_user_id,
            )
        else:
            row.inventory_interval_seconds = inventory_interval_seconds
            row.snapshot_interval_hours = snapshot_interval_hours
            row.heartbeat_interval_seconds = heartbeat_interval_seconds
            row.jitter_percent = jitter_percent
            row.offline_threshold_seconds = offline_threshold_seconds
            row.bulk_offline_min_count = bulk_offline_min_count
            row.bulk_offline_percent = bulk_offline_percent
            row.enabled = enabled
            row.config_version = int(row.config_version or 1) + 1
            row.updated_by_user_id = updated_by_user_id
            row.updated_at = now
        self._session.add(row)
        await self._session.flush()
        return row

    async def bump_group_agents_config_version(
        self, *, tenant_id: UUID, owner_group_id: UUID, min_version: int, now: datetime
    ) -> None:
        tid = self._require_tenant_id(tenant_id)
        stmt = (
            update(Agent)
            .where(
                Agent.tenant_id == tid,
                Agent.owner_group_id == owner_group_id,
                Agent.status.in_([AgentStatus.ACTIVE.value, AgentStatus.OFFLINE.value]),
                Agent.config_version < min_version,
            )
            .values(config_version=min_version, updated_at=now)
        )
        await self._session.execute(stmt)

    # --- Signed One-Time scan_now Directives ---

    async def create_scan_request(self, row: AgentScanRequest) -> AgentScanRequest:
        self._require_tenant_id(row.tenant_id)
        self._session.add(row)
        await self._session.flush()
        return row

    async def expire_stale_scan_requests(
        self, *, tenant_id: UUID, agent_id: UUID, now: datetime
    ) -> None:
        tid = self._require_tenant_id(tenant_id)
        stmt = (
            update(AgentScanRequest)
            .where(
                AgentScanRequest.tenant_id == tid,
                AgentScanRequest.agent_id == agent_id,
                AgentScanRequest.status == "pending",
                AgentScanRequest.expires_at <= now,
            )
            .values(status="expired", updated_at=now)
        )
        await self._session.execute(stmt)

    async def claim_next_pending_scan_request(
        self, *, tenant_id: UUID, agent_id: UUID, now: datetime
    ) -> AgentScanRequest | None:
        tid = self._require_tenant_id(tenant_id)
        await self.expire_stale_scan_requests(tenant_id=tid, agent_id=agent_id, now=now)
        stmt = (
            self._scoped_select(AgentScanRequest, tid)
            .where(
                AgentScanRequest.agent_id == agent_id,
                AgentScanRequest.status == "pending",
                AgentScanRequest.expires_at > now,
            )
            .order_by(AgentScanRequest.issued_at.asc())
            .limit(1)
        )
        row = (await self._session.execute(stmt)).scalar_one_or_none()
        if row is None:
            return None
        upd = (
            update(AgentScanRequest)
            .where(
                AgentScanRequest.tenant_id == tid,
                AgentScanRequest.id == row.id,
                AgentScanRequest.status == "pending",
                AgentScanRequest.expires_at > now,
            )
            .values(status="delivered", delivered_at=now, updated_at=now)
            .returning(AgentScanRequest.id)
        )
        claimed = (await self._session.execute(upd)).scalar_one_or_none()
        if claimed is None:
            return None
        row.status = "delivered"
        row.delivered_at = now
        return row

    async def mark_scan_request_consumed(
        self, *, tenant_id: UUID, agent_id: UUID, nonce: str, now: datetime
    ) -> bool:
        tid = self._require_tenant_id(tenant_id)
        stmt = (
            update(AgentScanRequest)
            .where(
                AgentScanRequest.tenant_id == tid,
                AgentScanRequest.agent_id == agent_id,
                AgentScanRequest.nonce == nonce,
                AgentScanRequest.status.in_(["pending", "delivered"]),
            )
            .values(status="consumed", consumed_at=now, updated_at=now)
            .returning(AgentScanRequest.id)
        )
        return (await self._session.execute(stmt)).scalar_one_or_none() is not None

    async def get_latest_scan_request(
        self, *, tenant_id: UUID, agent_id: UUID
    ) -> AgentScanRequest | None:
        tid = self._require_tenant_id(tenant_id)
        stmt = (
            self._scoped_select(AgentScanRequest, tid)
            .where(AgentScanRequest.agent_id == agent_id)
            .order_by(desc(AgentScanRequest.issued_at))
            .limit(1)
        )
        return (await self._session.execute(stmt)).scalar_one_or_none()

    # --- Freshness & Coverage Lookups ---

    async def touch_asset_last_inventory(
        self, *, tenant_id: UUID, asset_id: UUID, collected_at: datetime
    ) -> None:
        tid = self._require_tenant_id(tenant_id)
        stmt = (
            update(Asset)
            .where(Asset.tenant_id == tid, Asset.id == asset_id)
            .values(last_inventory_at=collected_at)
        )
        await self._session.execute(stmt)

    async def list_active_assets_for_coverage(
        self, *, tenant_id: UUID, allowed_group_ids: Iterable[UUID] | None = None
    ) -> list[Asset]:
        tid = self._require_tenant_id(tenant_id)
        stmt = self._scoped_select(Asset, tid).where(
            Asset.deleted_at.is_(None),
            Asset.merged_into_asset_id.is_(None),
        )
        if allowed_group_ids is not None:
            gset = set(allowed_group_ids)
            if not gset:
                return []
            stmt = stmt.where(Asset.owner_group_id.in_(gset))
        return list((await self._session.execute(stmt)).scalars().all())

    async def list_groups_map(
        self, *, tenant_id: UUID, allowed_group_ids: Iterable[UUID] | None = None
    ) -> dict[UUID, str]:
        tid = self._require_tenant_id(tenant_id)
        stmt = select(Group.id, Group.name).where(Group.tenant_id == tid)
        if allowed_group_ids is not None:
            gset = set(allowed_group_ids)
            if not gset:
                return {}
            stmt = stmt.where(Group.id.in_(gset))
        return {  # noqa: C416
            gid: gname for gid, gname in (await self._session.execute(stmt)).all()
        }

    async def list_active_release_versions(self, *, tenant_id: UUID) -> list[str]:
        tid = self._require_tenant_id(tenant_id)
        stmt = select(AgentRelease.version).where(
            AgentRelease.tenant_id == tid,
            AgentRelease.is_active.is_(True),
            AgentRelease.halted_at.is_(None),
        )
        return list((await self._session.execute(stmt)).scalars().all())
