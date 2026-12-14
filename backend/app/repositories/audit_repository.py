from __future__ import annotations

from datetime import datetime
from typing import Any
from uuid import UUID

from sqlalchemy import and_, desc, func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.pagination import decode_cursor
from app.models.iam import AuditLog
from app.repositories.base import TenantScopedRepository


class AuditRepository(TenantScopedRepository):
    """Append-only, tenant-scoped repository for security audit_logs (no update or delete)."""

    def __init__(self, session: AsyncSession) -> None:
        super().__init__(session)

    async def create_event(
        self,
        *,
        tenant_id: UUID | None = None,
        organization_id: UUID | None = None,
        actor_user_id: UUID | None,
        actor_email: str | None,
        action: str,
        target_type: str,
        target_id: str | None = None,
        request_id: str | None = None,
        ip_address: str | None = None,
        outcome: str = "success",
        details: dict[str, Any] | None = None,
    ) -> AuditLog:
        tid = self._require_tenant_id(tenant_id or organization_id)
        entry = AuditLog(
            tenant_id=tid,
            actor_user_id=actor_user_id,
            actor_email=actor_email,
            action=action,
            target_type=target_type,
            target_id=target_id,
            request_id=request_id,
            ip_address=ip_address,
            outcome=outcome,
            details=details or {},
        )
        self._session.add(entry)
        await self._session.flush()
        return entry

    async def list_for_tenant(
        self,
        *,
        tenant_id: UUID,
        action: str | None = None,
        limit: int = 50,
        offset: int = 0,
        cursor: str | None = None,
    ) -> tuple[list[AuditLog], int]:
        tid = self._require_tenant_id(tenant_id)
        stmt = self._scoped_select(AuditLog, tid)
        count_stmt = select(func.count()).select_from(AuditLog).where(AuditLog.tenant_id == tid)
        if action:
            stmt = stmt.where(AuditLog.action == action)
            count_stmt = count_stmt.where(AuditLog.action == action)

        if cursor is not None:
            decoded = decode_cursor(
                cursor,
                expected_sort_by="created_at",
                expected_sort_dir="desc",
                value_type=datetime,
            )
            stmt = stmt.where(
                or_(
                    AuditLog.created_at < decoded.sort_value,
                    and_(AuditLog.created_at == decoded.sort_value, AuditLog.id < decoded.item_id),
                )
            )
            stmt = stmt.order_by(desc(AuditLog.created_at), desc(AuditLog.id)).limit(limit + 1)
        else:
            stmt = (
                stmt.order_by(desc(AuditLog.created_at), desc(AuditLog.id))
                .limit(limit + 1)
                .offset(offset)
            )
        result = await self._session.execute(stmt)
        total_result = await self._session.execute(count_stmt)
        return list(result.scalars().all()), int(total_result.scalar_one())

    async def list_for_organization(
        self,
        *,
        organization_id: UUID,
        action: str | None = None,
        limit: int = 50,
        offset: int = 0,
        cursor: str | None = None,
    ) -> tuple[list[AuditLog], int]:
        return await self.list_for_tenant(
            tenant_id=organization_id,
            action=action,
            limit=limit,
            offset=offset,
            cursor=cursor,
        )
