from __future__ import annotations

from typing import Any
from uuid import UUID

from app.core.errors import AuthorizationError, ErrorCode, KavachError, NotFoundError
from app.core.logging import request_id_ctx
from app.core.security import Principal
from app.models.mobile import DigestFrequency, NotificationPreference, PushPlatform, PushProvider, PushToken
from app.repositories.audit_repository import AuditRepository
from app.repositories.notification_repository import NotificationRepository
from app.repositories.session_repository import SessionRepository
from app.schemas.mobile import (
    NotificationPreferencesResponse,
    NotificationPreferencesUpdateRequest,
    PushTokenDeleteResponse,
    PushTokenListResponse,
    PushTokenRegisterRequest,
    PushTokenResponse,
)


def _mask_push_token(raw: str) -> str:
    cleaned = raw.strip()
    if len(cleaned) <= 10:
        return "***"
    return f"{cleaned[:6]}...{cleaned[-4:]}"


def _push_token_to_response(record: PushToken) -> PushTokenResponse:
    return PushTokenResponse(
        id=record.id,
        tenant_id=record.tenant_id,
        user_id=record.user_id,
        device_session_id=record.device_session_id,
        platform=PushPlatform(record.platform),
        provider=PushProvider(record.provider),
        token_preview=_mask_push_token(record.token),
        device_name=record.device_name,
        app_version=record.app_version,
        is_active=record.is_active,
        last_seen_at=record.last_seen_at,
        created_at=record.created_at,
    )


def _preferences_to_response(record: NotificationPreference) -> NotificationPreferencesResponse:
    return NotificationPreferencesResponse(
        id=record.id,
        tenant_id=record.tenant_id,
        user_id=record.user_id,
        push_enabled=record.push_enabled,
        email_enabled=record.email_enabled,
        critical_findings_enabled=record.critical_findings_enabled,
        high_findings_enabled=record.high_findings_enabled,
        scan_completed_enabled=record.scan_completed_enabled,
        remediation_assigned_enabled=record.remediation_assigned_enabled,
        digest_frequency=DigestFrequency(record.digest_frequency),
        quiet_hours_start=record.quiet_hours_start,
        quiet_hours_end=record.quiet_hours_end,
        timezone=record.timezone,
        updated_at=record.updated_at,
    )


class NotificationService:
    """Tenant- and user-scoped push token registry and notification preferences (no sending yet)."""

    def __init__(
        self,
        *,
        notification_repo: NotificationRepository,
        session_repo: SessionRepository,
        audit_repo: AuditRepository,
    ) -> None:
        self._notification_repo = notification_repo
        self._session_repo = session_repo
        self._audit_repo = audit_repo

    async def register_push_token(
        self,
        *,
        payload: PushTokenRegisterRequest,
        principal: Principal,
        ip_address: str | None = None,
    ) -> PushTokenResponse:
        if payload.device_session_id is not None:
            session_record = await self._session_repo.get_by_id(
                tenant_id=principal.tenant_id,
                session_id=payload.device_session_id,
            )
            if session_record is None or session_record.user_id != principal.user_id:
                raise NotFoundError("Linked device session not found.")

        record = await self._notification_repo.upsert_push_token(
            tenant_id=principal.tenant_id,
            user_id=principal.user_id,
            platform=payload.platform.value,
            provider=payload.provider.value,
            token=payload.token,
            device_session_id=payload.device_session_id,
            device_name=payload.device_name,
            app_version=payload.app_version,
        )

        await self._audit_repo.create_event(
            tenant_id=principal.tenant_id,
            actor_user_id=principal.user_id,
            actor_email=principal.email,
            action="notification.push_token.registered",
            target_type="push_token",
            target_id=str(record.id),
            request_id=request_id_ctx.get(),
            ip_address=ip_address,
            outcome="success",
            details={
                "platform": record.platform,
                "provider": record.provider,
                "device_session_id": str(record.device_session_id)
                if record.device_session_id
                else None,
            },
        )
        return _push_token_to_response(record)

    async def list_push_tokens(
        self,
        *,
        principal: Principal,
        active_only: bool = True,
    ) -> PushTokenListResponse:
        records = await self._notification_repo.list_push_tokens(
            tenant_id=principal.tenant_id,
            user_id=principal.user_id,
            active_only=active_only,
        )
        items = [_push_token_to_response(r) for r in records]
        return PushTokenListResponse(items=items, total=len(items))

    async def delete_push_token(
        self,
        *,
        token_id: UUID,
        principal: Principal,
        ip_address: str | None = None,
    ) -> PushTokenDeleteResponse:
        record = await self._notification_repo.get_push_token_by_id(
            tenant_id=principal.tenant_id,
            token_id=token_id,
        )
        if record is None:
            raise NotFoundError("Push token not found.")

        if record.user_id != principal.user_id and not principal.is_tenant_admin:
            await self._audit_repo.create_event(
                tenant_id=principal.tenant_id,
                actor_user_id=principal.user_id,
                actor_email=principal.email,
                action="permission.denied",
                target_type="push_token",
                target_id=str(token_id),
                request_id=request_id_ctx.get(),
                ip_address=ip_address,
                outcome="denied",
                details={"reason": "cross_user_push_token_delete"},
            )
            raise AuthorizationError("You can only remove your own registered push tokens.")

        await self._notification_repo.delete_push_token(record)
        await self._audit_repo.create_event(
            tenant_id=principal.tenant_id,
            actor_user_id=principal.user_id,
            actor_email=principal.email,
            action="notification.push_token.deleted",
            target_type="push_token",
            target_id=str(token_id),
            request_id=request_id_ctx.get(),
            ip_address=ip_address,
            outcome="success",
            details={"platform": record.platform, "provider": record.provider},
        )
        return PushTokenDeleteResponse(id=token_id, deleted=True)

    async def get_preferences(
        self,
        *,
        principal: Principal,
    ) -> NotificationPreferencesResponse:
        record = await self._notification_repo.get_or_create_preferences(
            tenant_id=principal.tenant_id,
            user_id=principal.user_id,
        )
        return _preferences_to_response(record)

    async def update_preferences(
        self,
        *,
        payload: NotificationPreferencesUpdateRequest,
        principal: Principal,
        ip_address: str | None = None,
    ) -> NotificationPreferencesResponse:
        record = await self._notification_repo.get_or_create_preferences(
            tenant_id=principal.tenant_id,
            user_id=principal.user_id,
        )

        raw_updates: dict[str, Any] = payload.model_dump(exclude_unset=True)
        if not raw_updates:
            return _preferences_to_response(record)

        if "digest_frequency" in raw_updates and raw_updates["digest_frequency"] is not None:
            raw_updates["digest_frequency"] = DigestFrequency(
                raw_updates["digest_frequency"]
            ).value

        next_start = raw_updates.get("quiet_hours_start", record.quiet_hours_start)
        next_end = raw_updates.get("quiet_hours_end", record.quiet_hours_end)
        if (next_start is None) != (next_end is None):
            raise KavachError(
                code=ErrorCode.VALIDATION_ERROR,
                message="Both quiet_hours_start and quiet_hours_end must be set together or cleared together.",
                status_code=422,
            )

        updated = await self._notification_repo.update_preferences(record, raw_updates)
        await self._audit_repo.create_event(
            tenant_id=principal.tenant_id,
            actor_user_id=principal.user_id,
            actor_email=principal.email,
            action="notification.preferences.updated",
            target_type="notification_preferences",
            target_id=str(updated.id),
            request_id=request_id_ctx.get(),
            ip_address=ip_address,
            outcome="success",
            details={"updated_fields": sorted(raw_updates.keys())},
        )
        return _preferences_to_response(updated)
