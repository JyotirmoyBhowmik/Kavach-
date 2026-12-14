from __future__ import annotations

from datetime import UTC, datetime
from typing import Any
from uuid import UUID

from sqlalchemy import and_, desc, func, or_, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.pagination import decode_cursor, encode_cursor
from app.models.mobile import ClientType, DeviceSession
from app.repositories.base import TenantScopedRepository


class SessionRepository(TenantScopedRepository):
    """Tenant-scoped SQLAlchemy 2.0 repository for active web/mobile device sessions."""

    def __init__(self, session: AsyncSession) -> None:
        super().__init__(session)

    async def create_session(
        self,
        *,
        tenant_id: UUID,
        user_id: UUID,
        family_id: UUID,
        client_type: str = ClientType.WEB.value,
        device_name: str | None = None,
        device_os: str | None = None,
        app_version: str | None = None,
        user_agent: str | None = None,
        ip_address: str | None = None,
    ) -> DeviceSession:
        tid = self._require_tenant_id(tenant_id)
        now = datetime.now(UTC)
        record = DeviceSession(
            tenant_id=tid,
            user_id=user_id,
            family_id=family_id,
            client_type=client_type,
            device_name=device_name[:120] if device_name else None,
            device_os=device_os[:64] if device_os else None,
            app_version=app_version[:32] if app_version else None,
            user_agent=user_agent[:255] if user_agent else None,
            ip_address=ip_address[:64] if ip_address else None,
            last_seen_at=now,
        )
        self._session.add(record)
        await self._session.flush()
        return record

    async def get_by_id(self, *, tenant_id: UUID, session_id: UUID) -> DeviceSession | None:
        stmt = self._scoped_select(DeviceSession, tenant_id).where(DeviceSession.id == session_id)
        result = await self._session.execute(stmt)
        return result.scalar_one_or_none()

    async def get_by_family_id(self, *, tenant_id: UUID, family_id: UUID) -> DeviceSession | None:
        stmt = self._scoped_select(DeviceSession, tenant_id).where(
            DeviceSession.family_id == family_id
        )
        result = await self._session.execute(stmt)
        return result.scalar_one_or_none()

    async def list_sessions(
        self,
        *,
        tenant_id: UUID,
        user_id: UUID | None = None,
        active_only: bool = True,
        cursor: str | None = None,
        limit: int = 20,
    ) -> tuple[list[DeviceSession], int, str | None, bool]:
        tid = self._require_tenant_id(tenant_id)
        base_filters: list[Any] = [DeviceSession.tenant_id == tid]
        if user_id is not None:
            base_filters.append(DeviceSession.user_id == user_id)
        if active_only:
            base_filters.append(DeviceSession.revoked_at.is_(None))

        count_stmt = select(func.count()).select_from(DeviceSession).where(*base_filters)
        filters = list(base_filters)
        if cursor is not None:
            decoded = decode_cursor(
                cursor,
                expected_sort_by="last_seen_at",
                expected_sort_dir="desc",
                value_type=datetime,
            )
            filters.append(
                or_(
                    DeviceSession.last_seen_at < decoded.sort_value,
                    and_(
                        DeviceSession.last_seen_at == decoded.sort_value,
                        DeviceSession.id < decoded.item_id,
                    ),
                )
            )

        stmt = (
            select(DeviceSession)
            .where(*filters)
            .order_by(desc(DeviceSession.last_seen_at), desc(DeviceSession.id))
            .limit(limit + 1)
        )
        rows_res = await self._session.execute(stmt)
        total_res = await self._session.execute(count_stmt)
        fetched = list(rows_res.scalars().all())
        has_more = len(fetched) > limit
        items = fetched[:limit]
        next_cursor = (
            encode_cursor(
                sort_by="last_seen_at",
                sort_dir="desc",
                sort_value=items[-1].last_seen_at,
                item_id=items[-1].id,
            )
            if has_more and items
            else None
        )
        return items, int(total_res.scalar_one()), next_cursor, has_more

    async def touch_session(
        self,
        session_record: DeviceSession,
        *,
        ip_address: str | None = None,
        user_agent: str | None = None,
        app_version: str | None = None,
    ) -> DeviceSession:
        now = datetime.now(UTC)
        session_record.last_seen_at = now
        session_record.updated_at = now
        if ip_address:
            session_record.ip_address = ip_address[:64]
        if user_agent:
            session_record.user_agent = user_agent[:255]
        if app_version:
            session_record.app_version = app_version[:32]
        self._session.add(session_record)
        await self._session.flush()
        return session_record

    async def revoke_session(
        self,
        session_record: DeviceSession,
        *,
        reason: str = "user_revoked",
    ) -> DeviceSession:
        now = datetime.now(UTC)
        if session_record.revoked_at is None:
            session_record.revoked_at = now
            session_record.revoked_reason = reason[:64]
            session_record.updated_at = now
            self._session.add(session_record)
            await self._session.flush()
        return session_record

    async def revoke_by_family_id(
        self,
        *,
        tenant_id: UUID,
        family_id: UUID,
        reason: str = "user_revoked",
    ) -> DeviceSession | None:
        record = await self.get_by_family_id(tenant_id=tenant_id, family_id=family_id)
        if record is None:
            return None
        return await self.revoke_session(record, reason=reason)

    async def revoke_other_sessions(
        self,
        *,
        tenant_id: UUID,
        user_id: UUID,
        keep_session_id: UUID | None = None,
        reason: str = "revoked_other_sessions",
    ) -> list[DeviceSession]:
        tid = self._require_tenant_id(tenant_id)
        filters: list[Any] = [
            DeviceSession.tenant_id == tid,
            DeviceSession.user_id == user_id,
            DeviceSession.revoked_at.is_(None),
        ]
        if keep_session_id is not None:
            filters.append(DeviceSession.id != keep_session_id)

        result = await self._session.execute(select(DeviceSession).where(*filters))
        targets = list(result.scalars().all())
        now = datetime.now(UTC)
        for target in targets:
            target.revoked_at = now
            target.revoked_reason = reason[:64]
            target.updated_at = now
            self._session.add(target)
        await self._session.flush()
        return targets

    async def revoke_all_user_sessions(
        self,
        *,
        tenant_id: UUID,
        user_id: UUID,
        reason: str = "security_reset",
    ) -> int:
        tid = self._require_tenant_id(tenant_id)
        now = datetime.now(UTC)
        stmt = (
            update(DeviceSession)
            .where(
                DeviceSession.tenant_id == tid,
                DeviceSession.user_id == user_id,
                DeviceSession.revoked_at.is_(None),
            )
            .values(revoked_at=now, revoked_reason=reason[:64], updated_at=now)
            .returning(DeviceSession.id)
        )
        result = await self._session.execute(stmt)
        return len(result.scalars().all())
