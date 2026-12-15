from __future__ import annotations

import uuid
from datetime import datetime
from enum import StrEnum

from sqlalchemy import (
    Boolean,
    DateTime,
    ForeignKey,
    ForeignKeyConstraint,
    Index,
    String,
    UniqueConstraint,
    func,
)
from sqlalchemy.dialects.postgresql import UUID as PG_UUID
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import Base, TimestampMixin, UUIDPrimaryKeyMixin


class ClientType(StrEnum):
    WEB = "web"
    MOBILE = "mobile"


class PushPlatform(StrEnum):
    IOS = "ios"
    ANDROID = "android"
    WEB = "web"


class PushProvider(StrEnum):
    APNS = "apns"
    FCM = "fcm"
    WEBPUSH = "webpush"


class DigestFrequency(StrEnum):
    REALTIME = "realtime"
    DAILY = "daily"
    WEEKLY = "weekly"
    OFF = "off"


class DeviceSession(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """Tenant-scoped active web or mobile device session tied to a rotating refresh token family."""

    __tablename__ = "device_sessions"
    __table_args__ = (
        UniqueConstraint("tenant_id", "id", name="uq_device_sessions_tenant_id"),
        UniqueConstraint("tenant_id", "family_id", name="uq_device_sessions_tenant_family"),
        ForeignKeyConstraint(
            ["tenant_id", "user_id"],
            ["users.tenant_id", "users.id"],
            name="fk_device_sessions_tenant_user",
            ondelete="CASCADE",
        ),
        Index("ix_device_sessions_tenant_id", "tenant_id"),
        Index("ix_device_sessions_tenant_user_active", "tenant_id", "user_id", "revoked_at"),
        Index("ix_device_sessions_tenant_last_seen", "tenant_id", "last_seen_at"),
    )

    tenant_id: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("tenants.id", ondelete="CASCADE"),
        nullable=False,
    )
    user_id: Mapped[uuid.UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    family_id: Mapped[uuid.UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    client_type: Mapped[str] = mapped_column(
        String(16), nullable=False, default=ClientType.WEB.value
    )
    device_name: Mapped[str | None] = mapped_column(String(120), nullable=True)
    device_os: Mapped[str | None] = mapped_column(String(64), nullable=True)
    app_version: Mapped[str | None] = mapped_column(String(32), nullable=True)
    user_agent: Mapped[str | None] = mapped_column(String(255), nullable=True)
    ip_address: Mapped[str | None] = mapped_column(String(64), nullable=True)
    last_seen_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    revoked_reason: Mapped[str | None] = mapped_column(String(64), nullable=True)

    @property
    def organization_id(self) -> uuid.UUID:
        return self.tenant_id

    @property
    def is_active(self) -> bool:
        return self.revoked_at is None


class PushToken(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """Tenant-scoped push notification token registry (APNs, FCM, WebPush; delivery wired later)."""

    __tablename__ = "push_tokens"
    __table_args__ = (
        UniqueConstraint("tenant_id", "token", name="uq_push_tokens_tenant_token"),
        ForeignKeyConstraint(
            ["tenant_id", "user_id"],
            ["users.tenant_id", "users.id"],
            name="fk_push_tokens_tenant_user",
            ondelete="CASCADE",
        ),
        ForeignKeyConstraint(
            ["tenant_id", "device_session_id"],
            ["device_sessions.tenant_id", "device_sessions.id"],
            name="fk_push_tokens_tenant_session",
        ),
        Index("ix_push_tokens_tenant_id", "tenant_id"),
        Index("ix_push_tokens_tenant_user_active", "tenant_id", "user_id", "is_active"),
        Index("ix_push_tokens_tenant_session", "tenant_id", "device_session_id"),
    )

    tenant_id: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("tenants.id", ondelete="CASCADE"),
        nullable=False,
    )
    user_id: Mapped[uuid.UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    device_session_id: Mapped[uuid.UUID | None] = mapped_column(
        PG_UUID(as_uuid=True), nullable=True
    )
    platform: Mapped[str] = mapped_column(String(16), nullable=False)
    provider: Mapped[str] = mapped_column(String(16), nullable=False)
    token: Mapped[str] = mapped_column(String(512), nullable=False)
    device_name: Mapped[str | None] = mapped_column(String(120), nullable=True)
    app_version: Mapped[str | None] = mapped_column(String(32), nullable=True)
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    last_seen_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )

    @property
    def organization_id(self) -> uuid.UUID:
        return self.tenant_id


class NotificationPreference(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """Per-user tenant-scoped notification channel and quiet-hours preferences."""

    __tablename__ = "notification_preferences"
    __table_args__ = (
        UniqueConstraint("tenant_id", "user_id", name="uq_notification_preferences_tenant_user"),
        ForeignKeyConstraint(
            ["tenant_id", "user_id"],
            ["users.tenant_id", "users.id"],
            name="fk_notification_preferences_tenant_user",
            ondelete="CASCADE",
        ),
        Index("ix_notification_preferences_tenant_id", "tenant_id"),
    )

    tenant_id: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("tenants.id", ondelete="CASCADE"),
        nullable=False,
    )
    user_id: Mapped[uuid.UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    push_enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    email_enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    slack_enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    slack_handle: Mapped[str | None] = mapped_column(String(120), nullable=True)
    slack_dm_enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    critical_findings_enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    high_findings_enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    scan_completed_enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    remediation_assigned_enabled: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=True
    )
    digest_frequency: Mapped[str] = mapped_column(
        String(16), nullable=False, default=DigestFrequency.REALTIME.value
    )
    quiet_hours_start: Mapped[str | None] = mapped_column(String(5), nullable=True)
    quiet_hours_end: Mapped[str | None] = mapped_column(String(5), nullable=True)
    timezone: Mapped[str] = mapped_column(String(64), nullable=False, default="UTC")

    @property
    def organization_id(self) -> uuid.UUID:
        return self.tenant_id
