"""Per-tenant data retention policy and legal hold configuration model."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    DateTime,
    ForeignKey,
    Integer,
    UniqueConstraint,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.dialects.postgresql import UUID as PG_UUID
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import Base, TimestampMixin, UUIDPrimaryKeyMixin


class TenantRetentionPolicy(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """Per-tenant data retention windows, legal hold switch, and last purge metadata."""

    __tablename__ = "tenant_retention_policies"
    __table_args__ = (
        UniqueConstraint("tenant_id", name="uq_tenant_retention_policies_tenant_id"),
        CheckConstraint(
            "audit_logs_days >= 90 AND audit_logs_days <= 3650",
            name="ck_tenant_retention_audit_logs_days",
        ),
        CheckConstraint(
            "agent_snapshots_days >= 7 AND agent_snapshots_days <= 730",
            name="ck_tenant_retention_agent_snapshots_days",
        ),
        CheckConstraint(
            "scan_raw_artifacts_days >= 7 AND scan_raw_artifacts_days <= 730",
            name="ck_tenant_retention_scan_raw_artifacts_days",
        ),
        CheckConstraint(
            "report_exports_days >= 1 AND report_exports_days <= 365",
            name="ck_tenant_retention_report_exports_days",
        ),
        CheckConstraint(
            "sync_runs_days >= 14 AND sync_runs_days <= 730",
            name="ck_tenant_retention_sync_runs_days",
        ),
        CheckConstraint(
            "revoked_sessions_days >= 7 AND revoked_sessions_days <= 365",
            name="ck_tenant_retention_revoked_sessions_days",
        ),
        CheckConstraint(
            "notifications_days >= 7 AND notifications_days <= 365",
            name="ck_tenant_retention_notifications_days",
        ),
    )

    tenant_id: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("tenants.id", ondelete="CASCADE"),
        nullable=False,
    )
    audit_logs_days: Mapped[int] = mapped_column(
        Integer, nullable=False, default=365, server_default=text("365")
    )
    agent_snapshots_days: Mapped[int] = mapped_column(
        Integer, nullable=False, default=90, server_default=text("90")
    )
    scan_raw_artifacts_days: Mapped[int] = mapped_column(
        Integer, nullable=False, default=90, server_default=text("90")
    )
    report_exports_days: Mapped[int] = mapped_column(
        Integer, nullable=False, default=7, server_default=text("7")
    )
    sync_runs_days: Mapped[int] = mapped_column(
        Integer, nullable=False, default=90, server_default=text("90")
    )
    revoked_sessions_days: Mapped[int] = mapped_column(
        Integer, nullable=False, default=30, server_default=text("30")
    )
    notifications_days: Mapped[int] = mapped_column(
        Integer, nullable=False, default=90, server_default=text("90")
    )
    legal_hold_enabled: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default=text("false")
    )
    auto_purge_enabled: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=True, server_default=text("true")
    )
    pseudonymize_erased_users: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=True, server_default=text("true")
    )
    last_purge_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    last_purge_summary: Mapped[dict[str, Any] | None] = mapped_column(
        JSONB, nullable=True
    )
