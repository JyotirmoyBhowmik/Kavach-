from __future__ import annotations

import uuid
from datetime import datetime
from enum import StrEnum
from typing import Any

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    DateTime,
    ForeignKey,
    ForeignKeyConstraint,
    Index,
    Integer,
    LargeBinary,
    String,
    Text,
    UniqueConstraint,
    func,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.dialects.postgresql import UUID as PG_UUID
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import Base, TimestampMixin, UUIDPrimaryKeyMixin


class ExceptionType(StrEnum):
    """Supported finding exception categories."""

    RISK_ACCEPTED = "risk_accepted"
    FALSE_POSITIVE = "false_positive"


class ExceptionStatus(StrEnum):
    """Lifecycle states for finding exception requests."""

    PENDING = "pending"
    APPROVED = "approved"
    REJECTED = "rejected"
    EXPIRED = "expired"
    REVOKED = "revoked"


class NotificationEventType(StrEnum):
    """Remediation lifecycle notification events."""

    FINDING_ASSIGNED = "finding_assigned"
    SLA_APPROACHING = "sla_approaching"
    SLA_BREACHED = "sla_breached"
    EXCEPTION_REQUESTED = "exception_requested"
    EXCEPTION_DECIDED = "exception_decided"
    EXCEPTION_EXPIRED = "exception_expired"
    REGRESSION_REOPENED = "regression_reopened"
    VERIFICATION_PASSED = "verification_passed"


class FindingComment(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """Tenant-scoped comment on a finding."""

    __tablename__ = "finding_comments"
    __table_args__ = (
        ForeignKeyConstraint(
            ["tenant_id", "finding_id"],
            ["findings.tenant_id", "findings.id"],
            name="fk_finding_comments_tenant_finding",
            ondelete="CASCADE",
        ),
        ForeignKeyConstraint(
            ["tenant_id", "author_user_id"],
            ["users.tenant_id", "users.id"],
            name="fk_finding_comments_tenant_author",
            ondelete="SET NULL",
        ),
        Index("ix_finding_comments_tenant_finding", "tenant_id", "finding_id", "created_at"),
    )

    tenant_id: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("tenants.id", ondelete="CASCADE"),
        nullable=False,
    )
    finding_id: Mapped[uuid.UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    author_user_id: Mapped[uuid.UUID | None] = mapped_column(PG_UUID(as_uuid=True), nullable=True)
    author_email: Mapped[str] = mapped_column(String(255), nullable=False)
    body: Mapped[str] = mapped_column(Text, nullable=False)


class FindingAttachment(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """Tenant-scoped size-bounded remediation evidence attachment stored in PostgreSQL BYTEA."""

    __tablename__ = "finding_attachments"
    __table_args__ = (
        ForeignKeyConstraint(
            ["tenant_id", "finding_id"],
            ["findings.tenant_id", "findings.id"],
            name="fk_finding_attachments_tenant_finding",
            ondelete="CASCADE",
        ),
        ForeignKeyConstraint(
            ["tenant_id", "uploaded_by_user_id"],
            ["users.tenant_id", "users.id"],
            name="fk_finding_attachments_tenant_uploader",
            ondelete="SET NULL",
        ),
        CheckConstraint(
            "size_bytes > 0 AND size_bytes <= 4194304",
            name="ck_finding_attachments_size_bounds",
        ),
        Index("ix_finding_attachments_tenant_finding", "tenant_id", "finding_id", "created_at"),
    )

    tenant_id: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("tenants.id", ondelete="CASCADE"),
        nullable=False,
    )
    finding_id: Mapped[uuid.UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    uploaded_by_user_id: Mapped[uuid.UUID | None] = mapped_column(
        PG_UUID(as_uuid=True), nullable=True
    )
    uploaded_by_email: Mapped[str] = mapped_column(String(255), nullable=False)
    filename: Mapped[str] = mapped_column(String(255), nullable=False)
    content_type: Mapped[str] = mapped_column(String(128), nullable=False)
    size_bytes: Mapped[int] = mapped_column(Integer, nullable=False)
    sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    content_bytes: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)


class FindingActivity(UUIDPrimaryKeyMixin, Base):
    """Immutable per-finding timeline event for remediation, assignments, exceptions, and SLA alerts."""

    __tablename__ = "finding_activities"
    __table_args__ = (
        ForeignKeyConstraint(
            ["tenant_id", "finding_id"],
            ["findings.tenant_id", "findings.id"],
            name="fk_finding_activities_tenant_finding",
            ondelete="CASCADE",
        ),
        Index("ix_finding_activities_tenant_finding", "tenant_id", "finding_id", "created_at"),
    )

    tenant_id: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("tenants.id", ondelete="CASCADE"),
        nullable=False,
    )
    finding_id: Mapped[uuid.UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    actor_user_id: Mapped[uuid.UUID | None] = mapped_column(PG_UUID(as_uuid=True), nullable=True)
    actor_email: Mapped[str | None] = mapped_column(String(255), nullable=True)
    event_type: Mapped[str] = mapped_column(String(48), nullable=False)
    from_status: Mapped[str | None] = mapped_column(String(32), nullable=True)
    to_status: Mapped[str | None] = mapped_column(String(32), nullable=True)
    summary: Mapped[str] = mapped_column(String(500), nullable=False)
    details: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, default=dict)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


class FindingException(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """Time-bound risk acceptance or false-positive exception with 4-eyes approval enforcement."""

    __tablename__ = "finding_exceptions"
    __table_args__ = (
        ForeignKeyConstraint(
            ["tenant_id", "finding_id"],
            ["findings.tenant_id", "findings.id"],
            name="fk_finding_exceptions_tenant_finding",
            ondelete="CASCADE",
        ),
        ForeignKeyConstraint(
            ["tenant_id", "requested_by_user_id"],
            ["users.tenant_id", "users.id"],
            name="fk_finding_exceptions_tenant_requester",
            ondelete="CASCADE",
        ),
        ForeignKeyConstraint(
            ["tenant_id", "approved_by_user_id"],
            ["users.tenant_id", "users.id"],
            name="fk_finding_exceptions_tenant_approver",
            ondelete="SET NULL",
        ),
        CheckConstraint(
            "exception_type IN ('risk_accepted', 'false_positive')",
            name="ck_finding_exceptions_type_valid",
        ),
        CheckConstraint(
            "status IN ('pending', 'approved', 'rejected', 'expired', 'revoked')",
            name="ck_finding_exceptions_status_valid",
        ),
        CheckConstraint(
            "approved_by_user_id IS NULL OR approved_by_user_id <> requested_by_user_id",
            name="ck_finding_exceptions_four_eyes",
        ),
        Index("ix_finding_exceptions_tenant_finding", "tenant_id", "finding_id", "created_at"),
        Index("ix_finding_exceptions_tenant_status_exp", "tenant_id", "status", "expires_at"),
    )

    tenant_id: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("tenants.id", ondelete="CASCADE"),
        nullable=False,
    )
    finding_id: Mapped[uuid.UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    exception_type: Mapped[str] = mapped_column(String(32), nullable=False)
    status: Mapped[str] = mapped_column(
        String(24), nullable=False, default=ExceptionStatus.PENDING.value
    )
    reason: Mapped[str] = mapped_column(Text, nullable=False)
    requested_by_user_id: Mapped[uuid.UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    requested_by_email: Mapped[str] = mapped_column(String(255), nullable=False)
    approved_by_user_id: Mapped[uuid.UUID | None] = mapped_column(
        PG_UUID(as_uuid=True), nullable=True
    )
    approved_by_email: Mapped[str | None] = mapped_column(String(255), nullable=True)
    decision_note: Mapped[str | None] = mapped_column(Text, nullable=True)
    decided_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    expired_reopened_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )


class TenantSlaPolicy(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """Per-tenant configurable remediation SLA windows by finding severity."""

    __tablename__ = "tenant_sla_policies"
    __table_args__ = (
        UniqueConstraint("tenant_id", name="uq_tenant_sla_policies_tenant"),
        CheckConstraint(
            "critical_days >= 1 AND high_days >= 1 AND medium_days >= 1 "
            "AND low_days >= 1 AND info_days >= 1 AND approaching_threshold_hours >= 1",
            name="ck_tenant_sla_policies_positive_bounds",
        ),
        Index("ix_tenant_sla_policies_tenant", "tenant_id"),
    )

    tenant_id: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("tenants.id", ondelete="CASCADE"),
        nullable=False,
    )
    critical_days: Mapped[int] = mapped_column(Integer, nullable=False, default=7)
    high_days: Mapped[int] = mapped_column(Integer, nullable=False, default=30)
    medium_days: Mapped[int] = mapped_column(Integer, nullable=False, default=90)
    low_days: Mapped[int] = mapped_column(Integer, nullable=False, default=180)
    info_days: Mapped[int] = mapped_column(Integer, nullable=False, default=365)
    approaching_threshold_hours: Mapped[int] = mapped_column(Integer, nullable=False, default=48)
    kev_sla_override: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    updated_by_user_id: Mapped[uuid.UUID | None] = mapped_column(
        PG_UUID(as_uuid=True), nullable=True
    )


class FindingSavedFilter(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """Tenant- and user-scoped saved filter preset for findings triage."""

    __tablename__ = "finding_saved_filters"
    __table_args__ = (
        UniqueConstraint("tenant_id", "owner_user_id", "name", name="uq_finding_saved_filter_name"),
        ForeignKeyConstraint(
            ["tenant_id", "owner_user_id"],
            ["users.tenant_id", "users.id"],
            name="fk_finding_saved_filters_tenant_owner",
            ondelete="CASCADE",
        ),
        Index("ix_finding_saved_filters_tenant_owner", "tenant_id", "owner_user_id"),
    )

    tenant_id: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("tenants.id", ondelete="CASCADE"),
        nullable=False,
    )
    owner_user_id: Mapped[uuid.UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    name: Mapped[str] = mapped_column(String(80), nullable=False)
    is_shared: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    filters: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, default=dict)


class InAppNotification(UUIDPrimaryKeyMixin, Base):
    """Tenant- and user-scoped in-app remediation notification inbox record."""

    __tablename__ = "in_app_notifications"
    __table_args__ = (
        Index("ix_in_app_notifications_tenant_user_created", "tenant_id", "user_id", "created_at"),
        Index("ix_in_app_notifications_tenant_finding", "tenant_id", "finding_id"),
    )

    tenant_id: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("tenants.id", ondelete="CASCADE"),
        nullable=False,
    )
    user_id: Mapped[uuid.UUID | None] = mapped_column(PG_UUID(as_uuid=True), nullable=True)
    finding_id: Mapped[uuid.UUID | None] = mapped_column(PG_UUID(as_uuid=True), nullable=True)
    event_type: Mapped[str] = mapped_column(String(48), nullable=False)
    title: Mapped[str] = mapped_column(String(200), nullable=False)
    body: Mapped[str] = mapped_column(Text, nullable=False)
    severity: Mapped[str] = mapped_column(String(16), nullable=False, default="info")
    read_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    details: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, default=dict)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


class TenantNotificationChannel(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """Per-tenant notification routing config including encrypted Slack webhook URL."""

    __tablename__ = "tenant_notification_channels"
    __table_args__ = (
        UniqueConstraint("tenant_id", name="uq_tenant_notification_channels_tenant"),
        Index("ix_tenant_notification_channels_tenant", "tenant_id"),
    )

    tenant_id: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("tenants.id", ondelete="CASCADE"),
        nullable=False,
    )
    in_app_enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    email_enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    slack_enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    slack_webhook_encrypted: Mapped[str | None] = mapped_column(Text, nullable=True)
    slack_channel_label: Mapped[str | None] = mapped_column(String(120), nullable=True)
    notify_on_assignment: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    notify_on_sla_approaching: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    notify_on_sla_breach: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    notify_on_exception_expiry: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    updated_by_user_id: Mapped[uuid.UUID | None] = mapped_column(
        PG_UUID(as_uuid=True), nullable=True
    )


class NotificationDeliveryLog(UUIDPrimaryKeyMixin, Base):
    """Audit/delivery trace of multi-channel notifications (in_app, email, slack)."""

    __tablename__ = "notification_delivery_logs"
    __table_args__ = (
        Index("ix_notification_delivery_logs_tenant_created", "tenant_id", "created_at"),
    )

    tenant_id: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("tenants.id", ondelete="CASCADE"),
        nullable=False,
    )
    finding_id: Mapped[uuid.UUID | None] = mapped_column(PG_UUID(as_uuid=True), nullable=True)
    channel: Mapped[str] = mapped_column(String(24), nullable=False)
    event_type: Mapped[str] = mapped_column(String(48), nullable=False)
    recipient: Mapped[str] = mapped_column(String(255), nullable=False)
    status: Mapped[str] = mapped_column(String(24), nullable=False)
    error_message: Mapped[str | None] = mapped_column(String(500), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


class FindingVerification(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """Tenant-scoped targeted verification schedule and outcome record for fixed findings."""

    __tablename__ = "finding_verifications"
    __table_args__ = (
        ForeignKeyConstraint(
            ["tenant_id", "finding_id"],
            ["findings.tenant_id", "findings.id"],
            name="fk_finding_verifications_tenant_finding",
            ondelete="CASCADE",
        ),
        ForeignKeyConstraint(
            ["tenant_id", "asset_id"],
            ["assets.tenant_id", "assets.id"],
            name="fk_finding_verifications_tenant_asset",
            ondelete="CASCADE",
        ),
        CheckConstraint(
            "method IN ('agent_inventory', 'agentless_rescan', 'next_scan', 'manual')",
            name="ck_finding_verifications_method_valid",
        ),
        CheckConstraint(
            "status IN ('scheduled', 'verifying', 'verified', 'regressed', 'not_verified', 'cancelled')",
            name="ck_finding_verifications_status_valid",
        ),
        Index(
            "ix_finding_verifications_tenant_finding",
            "tenant_id",
            "finding_id",
            "scheduled_at",
        ),
        Index(
            "ix_finding_verifications_tenant_asset_status",
            "tenant_id",
            "asset_id",
            "status",
        ),
    )

    tenant_id: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("tenants.id", ondelete="CASCADE"),
        nullable=False,
    )
    finding_id: Mapped[uuid.UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    asset_id: Mapped[uuid.UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    method: Mapped[str] = mapped_column(String(32), nullable=False)
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="scheduled")
    target_summary: Mapped[str] = mapped_column(String(255), nullable=False)
    scan_job_id: Mapped[uuid.UUID | None] = mapped_column(PG_UUID(as_uuid=True), nullable=True)
    agent_id: Mapped[uuid.UUID | None] = mapped_column(PG_UUID(as_uuid=True), nullable=True)
    triggered_by_user_id: Mapped[uuid.UUID | None] = mapped_column(
        PG_UUID(as_uuid=True), nullable=True
    )
    triggered_by_email: Mapped[str | None] = mapped_column(String(255), nullable=True)
    scheduled_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    evidence: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, default=dict)
