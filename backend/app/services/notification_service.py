from __future__ import annotations

from typing import Any
from uuid import UUID

from app.core.config import Settings, get_settings
from app.core.encryption import CredentialEncryptionService
from app.core.errors import AuthorizationError, ErrorCode, KavachError, NotFoundError
from app.core.logging import request_id_ctx
from app.core.security import Principal, Role
from app.models.mobile import (
    DigestFrequency,
    NotificationPreference,
    PushPlatform,
    PushProvider,
    PushToken,
)
from app.models.remediation import NotificationEventType, TenantNotificationChannel
from app.repositories.audit_repository import AuditRepository
from app.repositories.finding_repository import FindingRepository
from app.repositories.notification_repository import NotificationRepository
from app.repositories.session_repository import SessionRepository
from app.schemas.finding import (
    InAppNotificationListResponse,
    InAppNotificationResponse,
    NotificationReadResponse,
    NotificationSlackTestResponse,
    TenantNotificationChannelResponse,
    TenantNotificationChannelUpdateRequest,
)
from app.schemas.mobile import (
    NotificationPreferencesResponse,
    NotificationPreferencesUpdateRequest,
    PushTokenDeleteResponse,
    PushTokenListResponse,
    PushTokenRegisterRequest,
    PushTokenResponse,
)
from app.services.remediation_notifications import (
    NotificationDispatcher,
    validate_slack_webhook_url,
)


def _mask_push_token(raw: str) -> str:
    cleaned = raw.strip()
    if len(cleaned) <= 10:
        return "***"
    return f"{cleaned[:6]}...{cleaned[-4:]}"


def _mask_slack_url(url: str | None) -> str | None:
    if not url:
        return None
    parts = url.rstrip("/").split("/")
    tail = parts[-1][-4:] if parts and len(parts[-1]) >= 4 else "****"
    return f"https://hooks.slack.com/services/.../{tail}"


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
        slack_enabled=bool(getattr(record, "slack_enabled", False)),
        slack_handle=getattr(record, "slack_handle", None),
        slack_dm_enabled=bool(getattr(record, "slack_dm_enabled", False)),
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
    """Tenant- and user-scoped push token registry, preferences, in-app inbox, and Slack/email channels."""

    def __init__(
        self,
        *,
        notification_repo: NotificationRepository,
        session_repo: SessionRepository,
        audit_repo: AuditRepository,
        finding_repo: FindingRepository | None = None,
        settings: Settings | None = None,
        dispatcher: NotificationDispatcher | None = None,
    ) -> None:
        self._notification_repo = notification_repo
        self._session_repo = session_repo
        self._audit_repo = audit_repo
        self._finding_repo = finding_repo
        self._settings = settings or get_settings()
        self._dispatcher = dispatcher

    def _require_finding_repo(self) -> FindingRepository:
        if self._finding_repo is None:
            raise RuntimeError(
                "FindingRepository is required for remediation notification operations."
            )
        return self._finding_repo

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
                "device_session_id": (
                    str(record.device_session_id) if record.device_session_id else None
                ),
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
            raw_updates["digest_frequency"] = DigestFrequency(raw_updates["digest_frequency"]).value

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

    async def list_in_app_notifications(
        self,
        *,
        principal: Principal,
        unread_only: bool = False,
        limit: int = 50,
    ) -> InAppNotificationListResponse:
        repo = self._require_finding_repo()
        rows, unread_count = await repo.list_in_app_notifications(
            tenant_id=principal.tenant_id,
            user_id=principal.user_id,
            unread_only=unread_only,
            limit=limit,
        )
        items = [
            InAppNotificationResponse(
                id=n.id,
                tenant_id=n.tenant_id,
                user_id=n.user_id,
                finding_id=n.finding_id,
                event_type=n.event_type,
                title=n.title,
                body=n.body,
                severity=n.severity,
                read_at=n.read_at,
                details=dict(n.details or {}),
                created_at=n.created_at,
            )
            for n in rows
        ]
        return InAppNotificationListResponse(
            items=items,
            total=len(items),
            unread_count=unread_count,
        )

    async def mark_in_app_read(
        self,
        *,
        notification_id: UUID,
        principal: Principal,
    ) -> NotificationReadResponse:
        repo = self._require_finding_repo()
        count = await repo.mark_notification_read(
            tenant_id=principal.tenant_id,
            user_id=principal.user_id,
            notification_id=notification_id,
        )
        return NotificationReadResponse(updated_count=count)

    async def mark_all_in_app_read(
        self,
        *,
        principal: Principal,
    ) -> NotificationReadResponse:
        repo = self._require_finding_repo()
        count = await repo.mark_all_notifications_read(
            tenant_id=principal.tenant_id,
            user_id=principal.user_id,
        )
        return NotificationReadResponse(updated_count=count)

    def _channel_to_response(
        self,
        *,
        tenant_id: UUID,
        channel: TenantNotificationChannel | None,
    ) -> TenantNotificationChannelResponse:
        if channel is None:
            return TenantNotificationChannelResponse(tenant_id=tenant_id)
        masked: str | None = None
        configured = bool(channel.slack_webhook_encrypted)
        if configured and channel.slack_webhook_encrypted:
            try:
                enc = CredentialEncryptionService.from_settings(self._settings)
                decrypted = enc.decrypt_dict(
                    channel.slack_webhook_encrypted,
                    tenant_id=str(tenant_id),
                )
                masked = _mask_slack_url(str(decrypted.get("webhook_url") or ""))
            except Exception:
                masked = "https://hooks.slack.com/services/..."
        return TenantNotificationChannelResponse(
            tenant_id=tenant_id,
            in_app_enabled=bool(channel.in_app_enabled),
            email_enabled=bool(channel.email_enabled),
            slack_enabled=bool(channel.slack_enabled),
            slack_webhook_configured=configured,
            slack_webhook_masked=masked,
            slack_channel_label=channel.slack_channel_label,
            notify_on_assignment=bool(channel.notify_on_assignment),
            notify_on_sla_approaching=bool(channel.notify_on_sla_approaching),
            notify_on_sla_breach=bool(channel.notify_on_sla_breach),
            notify_on_exception_expiry=bool(channel.notify_on_exception_expiry),
            updated_at=channel.updated_at,
        )

    async def get_channel_config(
        self,
        *,
        principal: Principal,
    ) -> TenantNotificationChannelResponse:
        if not (principal.is_tenant_admin or principal.role == Role.AUDITOR):
            raise AuthorizationError(
                "Only tenant_admin or auditor users can view tenant notification channel configuration."
            )
        repo = self._require_finding_repo()
        row = await repo.get_notification_channel(tenant_id=principal.tenant_id)
        return self._channel_to_response(tenant_id=principal.tenant_id, channel=row)

    async def update_channel_config(
        self,
        *,
        payload: TenantNotificationChannelUpdateRequest,
        principal: Principal,
        ip_address: str | None = None,
    ) -> TenantNotificationChannelResponse:
        if not principal.is_tenant_admin:
            await self._audit_repo.create_event(
                tenant_id=principal.tenant_id,
                actor_user_id=principal.user_id,
                actor_email=principal.email,
                action="permission.denied",
                target_type="tenant_notification_channel",
                target_id=str(principal.tenant_id),
                request_id=request_id_ctx.get(),
                ip_address=ip_address,
                outcome="denied",
                details={"reason": "tenant_admin_required"},
            )
            raise AuthorizationError("Only tenant_admin users can configure notification channels.")

        repo = self._require_finding_repo()
        existing = await repo.get_notification_channel(tenant_id=principal.tenant_id)
        if existing is None:
            existing = TenantNotificationChannel(tenant_id=principal.tenant_id)

        existing.in_app_enabled = payload.in_app_enabled
        existing.email_enabled = payload.email_enabled
        existing.slack_enabled = payload.slack_enabled
        existing.slack_channel_label = (payload.slack_channel_label or "").strip() or None
        existing.notify_on_assignment = payload.notify_on_assignment
        existing.notify_on_sla_approaching = payload.notify_on_sla_approaching
        existing.notify_on_sla_breach = payload.notify_on_sla_breach
        existing.notify_on_exception_expiry = payload.notify_on_exception_expiry
        existing.updated_by_user_id = principal.user_id

        if payload.clear_slack_webhook:
            existing.slack_webhook_encrypted = None
        elif payload.slack_webhook_url and payload.slack_webhook_url.strip():
            safe_url = validate_slack_webhook_url(payload.slack_webhook_url)
            enc = CredentialEncryptionService.from_settings(self._settings)
            ciphertext, _kid = enc.encrypt_dict(
                {"webhook_url": safe_url},
                tenant_id=str(principal.tenant_id),
            )
            existing.slack_webhook_encrypted = ciphertext

        saved = await repo.upsert_notification_channel(existing)
        await self._audit_repo.create_event(
            tenant_id=principal.tenant_id,
            actor_user_id=principal.user_id,
            actor_email=principal.email,
            action="notification.channels.updated",
            target_type="tenant_notification_channel",
            target_id=str(saved.id),
            request_id=request_id_ctx.get(),
            ip_address=ip_address,
            outcome="success",
            details={
                "in_app_enabled": saved.in_app_enabled,
                "email_enabled": saved.email_enabled,
                "slack_enabled": saved.slack_enabled,
                "slack_webhook_configured": bool(saved.slack_webhook_encrypted),
            },
        )
        return self._channel_to_response(tenant_id=principal.tenant_id, channel=saved)

    async def test_slack_webhook(
        self,
        *,
        principal: Principal,
    ) -> NotificationSlackTestResponse:
        if not principal.is_tenant_admin:
            raise AuthorizationError("Only tenant_admin users can trigger a test Slack alert.")
        repo = self._require_finding_repo()
        channel = await repo.get_notification_channel(tenant_id=principal.tenant_id)
        if channel is None or not channel.slack_webhook_encrypted:
            raise KavachError(
                code=ErrorCode.VALIDATION_ERROR,
                message="Configure and save a Slack incoming webhook URL first.",
                status_code=422,
            )
        dispatcher = self._dispatcher or NotificationDispatcher(settings=self._settings)
        enc = CredentialEncryptionService.from_settings(self._settings)
        decrypted = enc.decrypt_dict(
            channel.slack_webhook_encrypted,
            tenant_id=str(principal.tenant_id),
        )
        webhook_url = str(decrypted.get("webhook_url") or "")
        delivery_status, err = await dispatcher._post_slack_webhook(
            webhook_url=webhook_url,
            title="Test remediation notification",
            body=f"Slack integration verified by {principal.email}.",
            severity="info",
            event_type=NotificationEventType.FINDING_ASSIGNED.value,
            finding_id=None,
        )
        if delivery_status == "sent":
            return NotificationSlackTestResponse(
                delivered=True,
                status="sent",
                message="Test notification delivered to Slack webhook.",
            )
        return NotificationSlackTestResponse(
            delivered=False,
            status=delivery_status,
            message=err or "Slack webhook test delivery failed.",
        )
