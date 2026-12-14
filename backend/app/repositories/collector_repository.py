from __future__ import annotations

from collections.abc import Iterable
from datetime import UTC, datetime
from typing import Any
from uuid import UUID

from sqlalchemy import desc, func, select, tuple_
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.database import set_rls_context
from app.core.pagination import decode_cursor
from app.models.collector import Collector, CollectorBatch, CollectorStatus
from app.repositories.base import TenantScopedRepository


class CollectorRepository(TenantScopedRepository):
    """Data-access layer for tenant-scoped Kavach Collectors and idempotent ingest batches."""

    def __init__(self, session: AsyncSession) -> None:
        super().__init__(session)

    async def bind_tenant_rls(self, tenant_id: UUID) -> None:
        """Lock the current transaction strictly to ``tenant_id`` after unauthenticated lookup."""
        await set_rls_context(
            self._session,
            tenant_id=tenant_id,
            bypass_rls=False,
            auth_lookup=False,
        )

    async def list_collectors(
        self,
        *,
        tenant_id: UUID,
        allowed_group_ids: Iterable[UUID] | None = None,
        status_filter: CollectorStatus | None = None,
        limit: int = 25,
        cursor: str | None = None,
    ) -> tuple[list[Collector], int, bool]:
        tid = self._require_tenant_id(tenant_id)
        stmt = self._scoped_select(Collector, tid)

        if allowed_group_ids is not None:
            group_set = set(allowed_group_ids)
            if not group_set:
                return [], 0, False
            stmt = stmt.where(Collector.owner_group_id.in_(group_set))

        if status_filter is not None:
            stmt = stmt.where(Collector.status == status_filter.value)

        count_stmt = select(func.count()).select_from(stmt.subquery())
        total = int((await self._session.execute(count_stmt)).scalar_one())

        if cursor:
            decoded = decode_cursor(cursor, expected_sort_by="created_at", expected_sort_dir="desc")
            stmt = stmt.where(
                tuple_(Collector.created_at, Collector.id) < (decoded.sort_value, decoded.item_id)
            )

        stmt = stmt.order_by(desc(Collector.created_at), desc(Collector.id)).limit(limit + 1)
        rows = list((await self._session.execute(stmt)).scalars().all())
        has_more = len(rows) > limit
        return rows[:limit], total, has_more

    async def list_all_for_alerts(
        self,
        *,
        tenant_id: UUID,
        allowed_group_ids: Iterable[UUID] | None = None,
    ) -> list[Collector]:
        tid = self._require_tenant_id(tenant_id)
        stmt = self._scoped_select(Collector, tid).where(
            Collector.status.in_([CollectorStatus.ACTIVE.value, CollectorStatus.OFFLINE.value])
        )
        if allowed_group_ids is not None:
            group_set = set(allowed_group_ids)
            if not group_set:
                return []
            stmt = stmt.where(Collector.owner_group_id.in_(group_set))
        stmt = stmt.order_by(desc(Collector.created_at))
        return list((await self._session.execute(stmt)).scalars().all())

    async def get_by_id(self, *, tenant_id: UUID, collector_id: UUID) -> Collector | None:
        tid = self._require_tenant_id(tenant_id)
        stmt = self._scoped_select(Collector, tid).where(Collector.id == collector_id)
        return (await self._session.execute(stmt)).scalar_one_or_none()

    async def get_by_name(self, *, tenant_id: UUID, name: str) -> Collector | None:
        tid = self._require_tenant_id(tenant_id)
        stmt = self._scoped_select(Collector, tid).where(func.lower(Collector.name) == name.lower())
        return (await self._session.execute(stmt)).scalar_one_or_none()

    async def get_by_enrollment_token_hash(self, token_hash: str) -> Collector | None:
        """Auth-lookup query (requires ``app.auth_lookup = 'on'``) before tenant RLS binding."""
        stmt = select(Collector).where(Collector.enrollment_token_hash == token_hash)
        return (await self._session.execute(stmt)).scalar_one_or_none()

    async def get_by_id_for_auth(self, collector_id: UUID) -> Collector | None:
        """Auth-lookup query (requires ``app.auth_lookup = 'on'``) before tenant RLS binding."""
        stmt = select(Collector).where(Collector.id == collector_id)
        return (await self._session.execute(stmt)).scalar_one_or_none()

    async def create_collector(
        self,
        *,
        tenant_id: UUID,
        owner_group_id: UUID,
        name: str,
        config: dict[str, Any],
        enrollment_token_hash: str,
        enrollment_token_expires_at: datetime,
        rate_limit_per_minute: int,
        mtls_cert_sha256: str | None,
        created_by_user_id: UUID | None,
    ) -> Collector:
        tid = self._require_tenant_id(tenant_id)
        collector = Collector(
            tenant_id=tid,
            owner_group_id=owner_group_id,
            name=name,
            status=CollectorStatus.PENDING_ENROLLMENT.value,
            config=dict(config),
            config_version=1,
            enrollment_token_hash=enrollment_token_hash,
            enrollment_token_expires_at=enrollment_token_expires_at,
            rate_limit_per_minute=rate_limit_per_minute,
            mtls_cert_sha256=mtls_cert_sha256,
            created_by_user_id=created_by_user_id,
        )
        self._session.add(collector)
        await self._session.flush()
        return collector

    async def save_collector(self, collector: Collector) -> Collector:
        collector.updated_at = datetime.now(UTC)
        self._session.add(collector)
        await self._session.flush()
        return collector

    async def get_batch_by_idempotency_key(
        self,
        *,
        tenant_id: UUID,
        collector_id: UUID,
        idempotency_key: str,
    ) -> CollectorBatch | None:
        tid = self._require_tenant_id(tenant_id)
        stmt = self._scoped_select(CollectorBatch, tid).where(
            CollectorBatch.collector_id == collector_id,
            CollectorBatch.idempotency_key == idempotency_key,
        )
        return (await self._session.execute(stmt)).scalar_one_or_none()

    async def create_batch(
        self,
        *,
        tenant_id: UUID,
        collector_id: UUID,
        idempotency_key: str,
        batch_type: str,
        payload_sha256: str,
        source: str,
        new_count: int,
        updated_count: int,
        closed_count: int,
        failed_count: int,
        scan_id: UUID | None = None,
        received_at: datetime | None = None,
    ) -> CollectorBatch:
        tid = self._require_tenant_id(tenant_id)
        batch = CollectorBatch(
            tenant_id=tid,
            collector_id=collector_id,
            idempotency_key=idempotency_key,
            batch_type=batch_type,
            payload_sha256=payload_sha256,
            source=source[:64],
            new_count=new_count,
            updated_count=updated_count,
            closed_count=closed_count,
            failed_count=failed_count,
            scan_id=scan_id,
            received_at=received_at or datetime.now(UTC),
        )
        self._session.add(batch)
        await self._session.flush()
        return batch
