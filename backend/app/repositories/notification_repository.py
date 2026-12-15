from __future__ import annotations

from collections.abc import Sequence
from datetime import UTC, datetime
from typing import Any
from uuid import UUID

from sqlalchemy import desc, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.mobile import DigestFrequency, NotificationPreference, PushToken
from app.repositories.base import TenantScopedRepository


class NotificationRepository(TenantScopedRepository):
    """Tenant-scoped SQLAlchemy 2.0 repository for push tokens and notification preferences."""

    def __init__(self, session: AsyncSession) -> None:
        super().__init__(session)

    async def upsert_push_token(
        self,
        *,
        tenant_id: UUID,
        user_id: UUID,
        platform: str,
        provider: str,
        token: str,
        device_session_id: UUID | None = None,
        device_name: str | None = None,
        app_version: str | None = None,
    ) -> PushToken:
        tid = self._require_tenant_id(tenant_id)
        cleaned_token = token.strip()
        stmt = self._scoped_select(PushToken, tid).where(PushToken.token == cleaned_token)
        result = await self._session.execute(stmt)
        existing = result.scalar_one_or_none()
        now = datetime.now(UTC)

        if existing is not None:
            existing.user_id = user_id
            existing.device_session_id = device_session_id
            existing.platform = platform
            existing.provider = provider
            existing.device_name = device_name[:120] if device_name else existing.device_name
            existing.app_version = app_version[:32] if app_version else existing.app_version
            existing.is_active = True
            existing.last_seen_at = now
            existing.updated_at = now
            self._session.add(existing)
            await self._session.flush()
            return existing

        record = PushToken(
            tenant_id=tid,
            user_id=user_id,
            device_session_id=device_session_id,
            platform=platform,
            provider=provider,
            token=cleaned_token,
            device_name=device_name[:120] if device_name else None,
            app_version=app_version[:32] if app_version else None,
            is_active=True,
            last_seen_at=now,
        )
        self._session.add(record)
        await self._session.flush()
        return record

    async def list_push_tokens(
        self,
        *,
        tenant_id: UUID,
        user_id: UUID,
        active_only: bool = True,
    ) -> list[PushToken]:
        stmt = self._scoped_select(PushToken, tenant_id).where(PushToken.user_id == user_id)
        if active_only:
            stmt = stmt.where(PushToken.is_active.is_(True))
        stmt = stmt.order_by(desc(PushToken.last_seen_at), desc(PushToken.id))
        result = await self._session.execute(stmt)
        return list(result.scalars().all())

    async def get_push_token_by_id(self, *, tenant_id: UUID, token_id: UUID) -> PushToken | None:
        stmt = self._scoped_select(PushToken, tenant_id).where(PushToken.id == token_id)
        result = await self._session.execute(stmt)
        return result.scalar_one_or_none()

    async def delete_push_token(self, push_token: PushToken) -> None:
        await self._session.delete(push_token)
        await self._session.flush()

    async def deactivate_tokens_for_session(
        self,
        *,
        tenant_id: UUID,
        device_session_id: UUID,
    ) -> int:
        tid = self._require_tenant_id(tenant_id)
        now = datetime.now(UTC)
        stmt = (
            update(PushToken)
            .where(
                PushToken.tenant_id == tid,
                PushToken.device_session_id == device_session_id,
                PushToken.is_active.is_(True),
            )
            .values(is_active=False, updated_at=now)
            .returning(PushToken.id)
        )
        result = await self._session.execute(stmt)
        return len(result.scalars().all())

    async def get_preferences(
        self,
        *,
        tenant_id: UUID,
        user_id: UUID,
    ) -> NotificationPreference | None:
        stmt = self._scoped_select(NotificationPreference, tenant_id).where(
            NotificationPreference.user_id == user_id
        )
        result = await self._session.execute(stmt)
        return result.scalar_one_or_none()

    async def get_preferences_for_users(
        self,
        *,
        tenant_id: UUID,
        user_ids: Sequence[UUID],
    ) -> dict[UUID, NotificationPreference]:
        ids = [uid for uid in set(user_ids) if uid is not None]
        if not ids:
            return {}
        tid = self._require_tenant_id(tenant_id)
        stmt = select(NotificationPreference).where(
            NotificationPreference.tenant_id == tid,
            NotificationPreference.user_id.in_(ids),
        )
        rows = (await self._session.execute(stmt)).scalars().all()
        return {row.user_id: row for row in rows}

    async def get_or_create_preferences(
        self,
        *,
        tenant_id: UUID,
        user_id: UUID,
    ) -> NotificationPreference:
        existing = await self.get_preferences(tenant_id=tenant_id, user_id=user_id)
        if existing is not None:
            return existing
        tid = self._require_tenant_id(tenant_id)
        record = NotificationPreference(
            tenant_id=tid,
            user_id=user_id,
            push_enabled=True,
            email_enabled=True,
            slack_enabled=False,
            slack_handle=None,
            slack_dm_enabled=False,
            critical_findings_enabled=True,
            high_findings_enabled=True,
            scan_completed_enabled=True,
            remediation_assigned_enabled=True,
            digest_frequency=DigestFrequency.REALTIME.value,
            quiet_hours_start=None,
            quiet_hours_end=None,
            timezone="UTC",
        )
        self._session.add(record)
        await self._session.flush()
        return record

    async def update_preferences(
        self,
        record: NotificationPreference,
        updates: dict[str, Any],
    ) -> NotificationPreference:
        for field_name, value in updates.items():
            if field_name in ("id", "tenant_id", "user_id", "created_at"):
                continue
            setattr(record, field_name, value)
        record.updated_at = datetime.now(UTC)
        self._session.add(record)
        await self._session.flush()
        return record
