"""Tenant-scoped SQLAlchemy repository for retention policies and bounded expired-row purges."""

from __future__ import annotations

from datetime import datetime
from typing import Any
from uuid import UUID

from sqlalchemy import and_, delete, func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.agent_inventory import InventorySnapshot
from app.models.collector import CollectorBatch
from app.models.connector import SyncRun
from app.models.iam import AuditLog, RefreshToken
from app.models.remediation import InAppNotification
from app.models.reporting import ReportExport
from app.models.retention import TenantRetentionPolicy
from app.repositories.base import TenantScopedRepository


class RetentionRepository(TenantScopedRepository):
    """Strictly tenant-scoped data access for retention policies and safe row pruning."""

    def __init__(self, session: AsyncSession) -> None:
        super().__init__(session)

    async def get_policy(self, tenant_id: UUID) -> TenantRetentionPolicy | None:
        tid = self._require_tenant_id(tenant_id)
        stmt = self._scoped_select(TenantRetentionPolicy, tid)
        result = await self._session.execute(stmt)
        return result.scalar_one_or_none()

    async def upsert_policy(
        self,
        *,
        tenant_id: UUID,
        values: dict[str, Any],
    ) -> TenantRetentionPolicy:
        tid = self._require_tenant_id(tenant_id)
        policy = await self.get_policy(tid)
        if policy is None:
            policy = TenantRetentionPolicy(tenant_id=tid, **values)
            self._session.add(policy)
        else:
            for key, val in values.items():
                setattr(policy, key, val)
        await self._session.flush()
        await self._session.refresh(policy)
        return policy

    async def record_purge_metadata(
        self,
        *,
        tenant_id: UUID,
        executed_at: datetime,
        summary: dict[str, Any],
    ) -> TenantRetentionPolicy:
        tid = self._require_tenant_id(tenant_id)
        policy = await self.get_policy(tid)
        if policy is None:
            policy = TenantRetentionPolicy(
                tenant_id=tid,
                last_purge_at=executed_at,
                last_purge_summary=summary,
            )
            self._session.add(policy)
        else:
            policy.last_purge_at = executed_at
            policy.last_purge_summary = summary
        await self._session.flush()
        await self._session.refresh(policy)
        return policy

    def _category_predicate(
        self,
        category: str,
        *,
        tenant_id: UUID,
        cutoff_at: datetime,
        now: datetime,
    ) -> tuple[Any, Any]:
        """Return (Model, SQLAlchemy filter expression) scoped strictly to tenant_id."""
        if category == "inventory_snapshots":
            # Never prune the latest active snapshot for an agent.
            return (
                InventorySnapshot,
                and_(
                    InventorySnapshot.tenant_id == tenant_id,
                    InventorySnapshot.is_latest.is_(False),
                    InventorySnapshot.taken_at < cutoff_at,
                ),
            )
        if category == "collector_batches":
            return (
                CollectorBatch,
                and_(
                    CollectorBatch.tenant_id == tenant_id,
                    CollectorBatch.received_at < cutoff_at,
                ),
            )
        if category == "report_exports":
            return (
                ReportExport,
                and_(
                    ReportExport.tenant_id == tenant_id,
                    or_(
                        ReportExport.expires_at < now,
                        ReportExport.created_at < cutoff_at,
                    ),
                ),
            )
        if category == "sync_runs":
            return (
                SyncRun,
                and_(
                    SyncRun.tenant_id == tenant_id,
                    SyncRun.created_at < cutoff_at,
                ),
            )
        if category == "refresh_tokens":
            return (
                RefreshToken,
                and_(
                    RefreshToken.tenant_id == tenant_id,
                    or_(
                        and_(
                            RefreshToken.revoked_at.is_not(None),
                            RefreshToken.revoked_at < cutoff_at,
                        ),
                        RefreshToken.expires_at < cutoff_at,
                    ),
                ),
            )
        if category == "in_app_notifications":
            return (
                InAppNotification,
                and_(
                    InAppNotification.tenant_id == tenant_id,
                    InAppNotification.created_at < cutoff_at,
                ),
            )
        if category == "audit_logs":
            # Read-only count for archival handoff; audit_logs are append-only in app DB.
            return (
                AuditLog,
                and_(
                    AuditLog.tenant_id == tenant_id,
                    AuditLog.created_at < cutoff_at,
                ),
            )
        raise ValueError(f"Unsupported retention category: {category}")

    async def count_expired_rows(
        self,
        *,
        tenant_id: UUID,
        category: str,
        cutoff_at: datetime,
        now: datetime,
    ) -> int:
        tid = self._require_tenant_id(tenant_id)
        model, predicate = self._category_predicate(
            category, tenant_id=tid, cutoff_at=cutoff_at, now=now
        )
        stmt = select(func.count()).select_from(model).where(predicate)
        result = await self._session.execute(stmt)
        return int(result.scalar_one())

    async def purge_expired_rows(
        self,
        *,
        tenant_id: UUID,
        category: str,
        cutoff_at: datetime,
        now: datetime,
        batch_limit: int = 500,
    ) -> int:
        """Delete up to batch_limit expired rows for a mutable tenant category.

        Refuses to delete append-only audit_logs rows (returns 0).
        """
        if category == "audit_logs":
            return 0
        tid = self._require_tenant_id(tenant_id)
        model, predicate = self._category_predicate(
            category, tenant_id=tid, cutoff_at=cutoff_at, now=now
        )
        ids_stmt = select(model.id).where(predicate).limit(batch_limit)
        id_rows = (await self._session.execute(ids_stmt)).scalars().all()
        if not id_rows:
            return 0
        del_stmt = delete(model).where(and_(model.tenant_id == tid, model.id.in_(id_rows)))
        result = await self._session.execute(del_stmt)
        return int(result.rowcount or 0)
