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
    String,
    Text,
    UniqueConstraint,
    func,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.dialects.postgresql import UUID as PG_UUID
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import Base, TimestampMixin, UUIDPrimaryKeyMixin


class TicketingProvider(StrEnum):
    JIRA = "jira"
    SERVICENOW = "servicenow"


class WebhookDeliveryStatus(StrEnum):
    PENDING = "pending"
    RETRYING = "retrying"
    DELIVERED = "delivered"
    DEAD_LETTER = "dead_letter"


class TenantIntegration(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """Tenant-scoped Jira or ServiceNow ticketing integration with AES-GCM encrypted secrets."""

    __tablename__ = "tenant_integrations"
    __table_args__ = (
        UniqueConstraint("tenant_id", "id", name="uq_tenant_integrations_tenant_id"),
        UniqueConstraint("tenant_id", "provider", name="uq_tenant_integrations_tenant_provider"),
        CheckConstraint(
            "provider IN ('jira', 'servicenow')",
            name="ck_tenant_integrations_provider_valid",
        ),
        Index("ix_tenant_integrations_tenant_id", "tenant_id"),
    )

    tenant_id: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("tenants.id", ondelete="CASCADE"),
        nullable=False,
    )
    provider: Mapped[str] = mapped_column(String(32), nullable=False)
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    base_url: Mapped[str] = mapped_column(String(512), nullable=False)
    project_or_table: Mapped[str] = mapped_column(String(120), nullable=False)
    default_issue_type: Mapped[str] = mapped_column(String(80), nullable=False, default="Task")
    is_enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    two_way_sync_enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    status_mapping: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, default=dict)
    config: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, default=dict)
    credentials_encrypted: Mapped[str | None] = mapped_column(Text, nullable=True)
    webhook_secret_prefix: Mapped[str | None] = mapped_column(String(16), nullable=True)
    created_by_user_id: Mapped[uuid.UUID | None] = mapped_column(
        PG_UUID(as_uuid=True), nullable=True
    )
    updated_by_user_id: Mapped[uuid.UUID | None] = mapped_column(
        PG_UUID(as_uuid=True), nullable=True
    )
    last_sync_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_error: Mapped[str | None] = mapped_column(String(500), nullable=True)


class FindingTicket(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """Link between a Kavach finding and a Jira issue or ServiceNow ticket."""

    __tablename__ = "finding_tickets"
    __table_args__ = (
        ForeignKeyConstraint(
            ["tenant_id", "finding_id"],
            ["findings.tenant_id", "findings.id"],
            name="fk_finding_tickets_tenant_finding",
            ondelete="CASCADE",
        ),
        ForeignKeyConstraint(
            ["tenant_id", "integration_id"],
            ["tenant_integrations.tenant_id", "tenant_integrations.id"],
            name="fk_finding_tickets_tenant_integration",
            ondelete="CASCADE",
        ),
        UniqueConstraint(
            "tenant_id",
            "finding_id",
            "provider",
            name="uq_finding_tickets_tenant_finding_provider",
        ),
        UniqueConstraint(
            "tenant_id",
            "provider",
            "external_ticket_key",
            name="uq_finding_tickets_tenant_provider_key",
        ),
        CheckConstraint(
            "provider IN ('jira', 'servicenow')",
            name="ck_finding_tickets_provider_valid",
        ),
        Index("ix_finding_tickets_tenant_finding", "tenant_id", "finding_id"),
        Index(
            "ix_finding_tickets_tenant_provider_key",
            "tenant_id",
            "provider",
            "external_ticket_key",
        ),
    )

    tenant_id: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("tenants.id", ondelete="CASCADE"),
        nullable=False,
    )
    finding_id: Mapped[uuid.UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    integration_id: Mapped[uuid.UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    provider: Mapped[str] = mapped_column(String(32), nullable=False)
    external_ticket_id: Mapped[str] = mapped_column(String(128), nullable=False)
    external_ticket_key: Mapped[str] = mapped_column(String(128), nullable=False)
    external_url: Mapped[str | None] = mapped_column(String(512), nullable=True)
    external_status: Mapped[str] = mapped_column(String(80), nullable=False)
    kavach_status: Mapped[str] = mapped_column(String(32), nullable=False)
    sync_direction: Mapped[str] = mapped_column(String(16), nullable=False, default="outbound")
    last_synced_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    last_error: Mapped[str | None] = mapped_column(String(500), nullable=True)
    created_by_user_id: Mapped[uuid.UUID | None] = mapped_column(
        PG_UUID(as_uuid=True), nullable=True
    )


class TenantApiKey(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """Scoped automation API key stored exclusively as SHA-256 hash."""

    __tablename__ = "tenant_api_keys"
    __table_args__ = (
        UniqueConstraint("key_hash", name="uq_tenant_api_keys_hash"),
        Index("ix_tenant_api_keys_tenant_id", "tenant_id"),
        Index("ix_tenant_api_keys_tenant_active", "tenant_id", "revoked_at"),
    )

    tenant_id: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("tenants.id", ondelete="CASCADE"),
        nullable=False,
    )
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    description: Mapped[str | None] = mapped_column(String(300), nullable=True)
    key_prefix: Mapped[str] = mapped_column(String(24), nullable=False)
    key_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    role: Mapped[str] = mapped_column(String(32), nullable=False)
    scopes: Mapped[list[str]] = mapped_column(JSONB, nullable=False, default=list)
    created_by_user_id: Mapped[uuid.UUID | None] = mapped_column(
        PG_UUID(as_uuid=True), nullable=True
    )
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    revoked_by_user_id: Mapped[uuid.UUID | None] = mapped_column(
        PG_UUID(as_uuid=True), nullable=True
    )
    last_used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_used_ip: Mapped[str | None] = mapped_column(String(64), nullable=True)


class OutboundWebhook(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """Tenant-scoped outbound HMAC-signed webhook endpoint subscription."""

    __tablename__ = "outbound_webhooks"
    __table_args__ = (
        UniqueConstraint("tenant_id", "id", name="uq_outbound_webhooks_tenant_id"),
        CheckConstraint(
            "max_retries >= 0 AND max_retries <= 10 AND timeout_seconds >= 1 AND timeout_seconds <= 30",
            name="ck_outbound_webhooks_bounds",
        ),
        Index("ix_outbound_webhooks_tenant_id", "tenant_id"),
    )

    tenant_id: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("tenants.id", ondelete="CASCADE"),
        nullable=False,
    )
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    target_url: Mapped[str] = mapped_column(String(512), nullable=False)
    events: Mapped[list[str]] = mapped_column(JSONB, nullable=False, default=list)
    secret_encrypted: Mapped[str] = mapped_column(Text, nullable=False)
    secret_prefix: Mapped[str] = mapped_column(String(16), nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    max_retries: Mapped[int] = mapped_column(Integer, nullable=False, default=5)
    timeout_seconds: Mapped[int] = mapped_column(Integer, nullable=False, default=5)
    created_by_user_id: Mapped[uuid.UUID | None] = mapped_column(
        PG_UUID(as_uuid=True), nullable=True
    )
    last_delivered_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    last_status_code: Mapped[int | None] = mapped_column(Integer, nullable=True)
    last_error: Mapped[str | None] = mapped_column(String(500), nullable=True)


class OutboundWebhookDelivery(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """Queued and retried HMAC-signed outbound webhook delivery log."""

    __tablename__ = "outbound_webhook_deliveries"
    __table_args__ = (
        ForeignKeyConstraint(
            ["tenant_id", "webhook_id"],
            ["outbound_webhooks.tenant_id", "outbound_webhooks.id"],
            name="fk_outbound_webhook_deliveries_tenant_webhook",
            ondelete="CASCADE",
        ),
        CheckConstraint(
            "status IN ('pending', 'retrying', 'delivered', 'dead_letter')",
            name="ck_outbound_webhook_deliveries_status_valid",
        ),
        Index(
            "ix_outbound_webhook_deliveries_tenant_webhook",
            "tenant_id",
            "webhook_id",
            "created_at",
        ),
        Index("ix_outbound_webhook_deliveries_due", "status", "next_attempt_at"),
    )

    tenant_id: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("tenants.id", ondelete="CASCADE"),
        nullable=False,
    )
    webhook_id: Mapped[uuid.UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    event_type: Mapped[str] = mapped_column(String(64), nullable=False)
    event_id: Mapped[str] = mapped_column(String(64), nullable=False)
    payload: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, default=dict)
    status: Mapped[str] = mapped_column(
        String(24), nullable=False, default=WebhookDeliveryStatus.PENDING.value
    )
    attempt_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    max_attempts: Mapped[int] = mapped_column(Integer, nullable=False, default=5)
    next_attempt_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    last_http_status: Mapped[int | None] = mapped_column(Integer, nullable=True)
    last_error: Mapped[str | None] = mapped_column(String(500), nullable=True)
    delivered_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
