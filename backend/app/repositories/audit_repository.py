from __future__ import annotations

from datetime import datetime
from typing import Any
from uuid import UUID

from sqlalchemy import and_, desc, func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.logging import acting_context_ctx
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
        merged_details: dict[str, Any] = dict(details or {})
        effective_actor_user_id = actor_user_id
        effective_actor_email = actor_email

        acting_ctx = acting_context_ctx.get()
        if (
            acting_ctx is not None
            and str(acting_ctx.get("target_tenant_id")) == str(tid)
            and str(acting_ctx.get("actor_tenant_id")) != str(tid)
        ):
            if effective_actor_user_id is not None and str(effective_actor_user_id) == str(
                acting_ctx.get("actor_user_id")
            ):
                # Cross-tenant actor belongs to home/platform tenant, not target tenant's users table
                effective_actor_user_id = None
            if not effective_actor_email:
                effective_actor_email = str(acting_ctx.get("actor_email") or "") or None
            merged_details.setdefault(
                "acting_actor_user_id", str(acting_ctx.get("actor_user_id") or "")
            )
            merged_details.setdefault(
                "acting_actor_email", str(acting_ctx.get("actor_email") or "")
            )
            merged_details.setdefault(
                "acting_session_id", str(acting_ctx.get("acting_session_id") or "")
            )
            merged_details.setdefault(
                "acting_reason", str(acting_ctx.get("acting_reason") or "")
            )
            merged_details.setdefault(
                "acting_read_only", bool(acting_ctx.get("acting_read_only", True))
            )

        entry = AuditLog(
            tenant_id=tid,
            actor_user_id=effective_actor_user_id,
            actor_email=effective_actor_email,
            action=action,
            target_type=target_type,
            target_id=target_id,
            request_id=request_id,
            ip_address=ip_address,
            outcome=outcome,
            details=merged_details,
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
