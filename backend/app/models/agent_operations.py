from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    DateTime,
    ForeignKey,
    ForeignKeyConstraint,
    Index,
    Integer,
    String,
    UniqueConstraint,
)
from sqlalchemy.dialects.postgresql import UUID as PG_UUID
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import Base, TimestampMixin, UUIDPrimaryKeyMixin


class AgentGroupSchedule(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """Per-group inventory collection schedule, jitter, and offline alerting thresholds."""

    __tablename__ = "agent_group_schedules"
    __table_args__ = (
        UniqueConstraint(
            "tenant_id",
            "owner_group_id",
            name="uq_agent_group_schedules_tenant_group",
        ),
        ForeignKeyConstraint(
            ["tenant_id", "owner_group_id"],
            ["groups.tenant_id", "groups.id"],
            name="fk_agent_group_schedules_tenant_group",
            ondelete="CASCADE",
        ),
        ForeignKeyConstraint(
            ["tenant_id", "updated_by_user_id"],
            ["users.tenant_id", "users.id"],
            name="fk_agent_group_schedules_updated_by",
        ),
        CheckConstraint(
            "inventory_interval_seconds >= 300 AND inventory_interval_seconds <= 86400",
            name="ck_agent_group_schedules_inv_interval",
        ),
        CheckConstraint(
            "snapshot_interval_hours >= 6 AND snapshot_interval_hours <= 168",
            name="ck_agent_group_schedules_snap_hours",
        ),
        CheckConstraint(
            "heartbeat_interval_seconds >= 30 AND heartbeat_interval_seconds <= 900",
            name="ck_agent_group_schedules_hb_interval",
        ),
        CheckConstraint(
            "jitter_percent >= 0 AND jitter_percent <= 30",
            name="ck_agent_group_schedules_jitter",
        ),
        CheckConstraint(
            "offline_threshold_seconds >= 60 AND offline_threshold_seconds <= 3600",
            name="ck_agent_group_schedules_offline_threshold",
        ),
        CheckConstraint(
            "bulk_offline_min_count >= 2 AND bulk_offline_min_count <= 500",
            name="ck_agent_group_schedules_bulk_count",
        ),
        CheckConstraint(
            "bulk_offline_percent >= 10 AND bulk_offline_percent <= 100",
            name="ck_agent_group_schedules_bulk_pct",
        ),
        Index("ix_agent_group_schedules_tenant_id", "tenant_id"),
    )

    tenant_id: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("tenants.id", ondelete="CASCADE"),
        nullable=False,
    )
    owner_group_id: Mapped[uuid.UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    inventory_interval_seconds: Mapped[int] = mapped_column(Integer, nullable=False, default=21600)
    snapshot_interval_hours: Mapped[int] = mapped_column(Integer, nullable=False, default=24)
    heartbeat_interval_seconds: Mapped[int] = mapped_column(Integer, nullable=False, default=60)
    jitter_percent: Mapped[int] = mapped_column(Integer, nullable=False, default=15)
    offline_threshold_seconds: Mapped[int] = mapped_column(Integer, nullable=False, default=300)
    bulk_offline_min_count: Mapped[int] = mapped_column(Integer, nullable=False, default=3)
    bulk_offline_percent: Mapped[int] = mapped_column(Integer, nullable=False, default=50)
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    config_version: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    updated_by_user_id: Mapped[uuid.UUID | None] = mapped_column(
        PG_UUID(as_uuid=True), nullable=True
    )


class AgentScanRequest(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """Signed one-time read-only scan_now directive picked up on an agent's next heartbeat."""

    __tablename__ = "agent_scan_requests"
    __table_args__ = (
        UniqueConstraint("nonce", name="uq_agent_scan_requests_nonce"),
        ForeignKeyConstraint(
            ["tenant_id", "agent_id"],
            ["agents.tenant_id", "agents.id"],
            name="fk_agent_scan_requests_tenant_agent",
            ondelete="CASCADE",
        ),
        ForeignKeyConstraint(
            ["tenant_id", "requested_by_user_id"],
            ["users.tenant_id", "users.id"],
            name="fk_agent_scan_requests_requested_by",
        ),
        CheckConstraint(
            "status IN ('pending', 'delivered', 'consumed', 'expired')",
            name="ck_agent_scan_requests_status",
        ),
        CheckConstraint(
            "collector_profile = 'readonly_default'",
            name="ck_agent_scan_requests_readonly",
        ),
        Index(
            "ix_agent_scan_requests_agent_status",
            "tenant_id",
            "agent_id",
            "status",
            "expires_at",
        ),
    )

    tenant_id: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("tenants.id", ondelete="CASCADE"),
        nullable=False,
    )
    agent_id: Mapped[uuid.UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    owner_group_id: Mapped[uuid.UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    requested_by_user_id: Mapped[uuid.UUID | None] = mapped_column(
        PG_UUID(as_uuid=True), nullable=True
    )
    nonce: Mapped[str] = mapped_column(String(128), nullable=False)
    collector_profile: Mapped[str] = mapped_column(
        String(32), nullable=False, default="readonly_default"
    )
    key_id: Mapped[str] = mapped_column(String(64), nullable=False)
    signature: Mapped[str] = mapped_column(String(256), nullable=False)
    status: Mapped[str] = mapped_column(String(16), nullable=False, default="pending")
    issued_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    delivered_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    consumed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
