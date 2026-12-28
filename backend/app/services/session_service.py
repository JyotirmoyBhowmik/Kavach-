from __future__ import annotations

from datetime import UTC, datetime
from uuid import UUID

from app.core.errors import AuthorizationError, NotFoundError
from app.core.logging import request_id_ctx
from app.core.security import Principal
from app.models.mobile import ClientType, DeviceSession
from app.repositories.audit_repository import AuditRepository
from app.repositories.auth_repository import AuthRepository
from app.repositories.notification_repository import NotificationRepository
from app.repositories.session_repository import SessionRepository
from app.schemas.mobile import (
    DeviceSessionListResponse,
    DeviceSessionResponse,
    RevokeOtherSessionsResponse,
    RevokeSessionResponse,
)


def _session_to_response(record: DeviceSession) -> DeviceSessionResponse:
    return DeviceSessionResponse(
        id=record.id,
        tenant_id=record.tenant_id,
        user_id=record.user_id,
        client_type=ClientType(record.client_type),
        device_name=record.device_name,
        device_os=record.device_os,
        app_version=record.app_version,
        user_agent=record.user_agent,
        ip_address=record.ip_address,
        is_active=record.revoked_at is None,
        last_seen_at=record.last_seen_at,
        created_at=record.created_at,
        revoked_at=record.revoked_at,
        revoked_reason=record.revoked_reason,
    )


class SessionService:
    """Tenant- and user-scoped management of active web and mobile device sessions."""

    def __init__(
        self,
        *,
        session_repo: SessionRepository,
        auth_repo: AuthRepository,
        notification_repo: NotificationRepository,
        audit_repo: AuditRepository,
    ) -> None:
        self._session_repo = session_repo
        self._auth_repo = auth_repo
        self._notification_repo = notification_repo
        self._audit_repo = audit_repo

    async def list_sessions(
        self,
        *,
        principal: Principal,
        user_id: UUID | None = None,
        active_only: bool = True,
        cursor: str | None = None,
        limit: int = 20,
    ) -> DeviceSessionListResponse:
        if user_id is not None and user_id != principal.user_id and not principal.is_tenant_admin:
            raise AuthorizationError("You can only view your own active device sessions.")

        target_user_id: UUID | None
        if user_id is not None:
            target_user_id = user_id
        elif principal.is_tenant_admin:
            target_user_id = principal.user_id
        else:
            target_user_id = principal.user_id

        rows, total, next_cursor, has_more = await self._session_repo.list_sessions(
            tenant_id=principal.home_tenant_id,
            user_id=target_user_id,
            active_only=active_only,
            cursor=cursor,
            limit=limit,
        )
        return DeviceSessionListResponse(
            items=[_session_to_response(row) for row in rows],
            total=total,
            limit=limit,
            next_cursor=next_cursor,
            has_more=has_more,
        )

    async def revoke_session(
        self,
        *,
        session_id: UUID,
        principal: Principal,
        ip_address: str | None = None,
    ) -> RevokeSessionResponse:
        home_tenant_id = principal.home_tenant_id
        record = await self._session_repo.get_by_id(
            tenant_id=home_tenant_id,
            session_id=session_id,
        )
        if record is None:
            raise NotFoundError("Device session not found.")

        if record.user_id != principal.user_id and not principal.is_tenant_admin:
            await self._audit_repo.create_event(
                tenant_id=home_tenant_id,
                actor_user_id=principal.user_id,
                actor_email=principal.email,
                action="permission.denied",
                target_type="device_session",
                target_id=str(session_id),
                request_id=request_id_ctx.get(),
                ip_address=ip_address,
                outcome="denied",
                details={"reason": "cross_user_session_revoke"},
            )
            raise AuthorizationError("You can only revoke your own device sessions.")

        reason = (
            "admin_revoked"
            if record.user_id != principal.user_id and principal.is_tenant_admin
            else "user_revoked"
        )
        revoked = await self._session_repo.revoke_session(record, reason=reason)
        await self._auth_repo.revoke_token_family(
            tenant_id=home_tenant_id,
            family_id=record.family_id,
        )
        await self._notification_repo.deactivate_tokens_for_session(
            tenant_id=home_tenant_id,
            device_session_id=record.id,
        )

        await self._audit_repo.create_event(
            tenant_id=home_tenant_id,
            actor_user_id=principal.user_id,
            actor_email=principal.email,
            action="session.revoked",
            target_type="device_session",
            target_id=str(record.id),
            request_id=request_id_ctx.get(),
            ip_address=ip_address,
            outcome="success",
            details={
                "target_user_id": str(record.user_id),
                "client_type": record.client_type,
                "reason": reason,
            },
        )
        return RevokeSessionResponse(
            id=revoked.id,
            revoked=True,
            revoked_at=revoked.revoked_at or datetime.now(UTC),
        )

    async def revoke_other_sessions(
        self,
        *,
        principal: Principal,
        keep_session_id: UUID | None = None,
        ip_address: str | None = None,
    ) -> RevokeOtherSessionsResponse:
        home_tenant_id = principal.home_tenant_id
        if keep_session_id is not None:
            keep = await self._session_repo.get_by_id(
                tenant_id=home_tenant_id,
                session_id=keep_session_id,
            )
            if keep is None or keep.user_id != principal.user_id:
                raise NotFoundError("Device session to keep was not found.")

        revoked_records = await self._session_repo.revoke_other_sessions(
            tenant_id=home_tenant_id,
            user_id=principal.user_id,
            keep_session_id=keep_session_id,
        )
        for rec in revoked_records:
            await self._auth_repo.revoke_token_family(
                tenant_id=home_tenant_id,
                family_id=rec.family_id,
            )
            await self._notification_repo.deactivate_tokens_for_session(
                tenant_id=home_tenant_id,
                device_session_id=rec.id,
            )

        revoked_ids = [rec.id for rec in revoked_records]
        await self._audit_repo.create_event(
            tenant_id=home_tenant_id,
            actor_user_id=principal.user_id,
            actor_email=principal.email,
            action="session.revoked_others",
            target_type="user",
            target_id=str(principal.user_id),
            request_id=request_id_ctx.get(),
            ip_address=ip_address,
            outcome="success",
            details={
                "revoked_count": len(revoked_ids),
                "keep_session_id": str(keep_session_id) if keep_session_id else None,
            },
        )
        return RevokeOtherSessionsResponse(
            revoked_count=len(revoked_ids),
            revoked_session_ids=revoked_ids,
        )
