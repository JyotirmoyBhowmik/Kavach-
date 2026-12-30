"""SQLAlchemy 2.0 models for authorized, signed agentless scanning (Nmap, Nuclei, Trivy)."""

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
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.dialects.postgresql import UUID as PG_UUID
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import Base, TimestampMixin, UUIDPrimaryKeyMixin


class AgentlessEngine(StrEnum):
    """Supported customer-network agentless scanning engines orchestrated by Kavach Collector."""

    NMAP = "nmap"
    NUCLEI = "nuclei"
    TRIVY = "trivy"


class ScanScopeStatus(StrEnum):
    """Authorization lifecycle for an agentless scan scope."""

    PENDING_APPROVAL = "pending_approval"
    APPROVED = "approved"
    REJECTED = "rejected"
    REVOKED = "revoked"


class ScanJobStatus(StrEnum):
    """Lifecycle states of a cryptographically signed agentless collector scan job."""

    QUEUED = "queued"
    DISPATCHED = "dispatched"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"
    REJECTED = "rejected"


class PlatformScanControl(TimestampMixin, Base):
    """Platform-wide global kill switch for agentless scanning across all tenants."""

    __tablename__ = "platform_scan_controls"
    __table_args__ = (
        CheckConstraint("control_key = 'global'", name="ck_platform_scan_controls_singleton"),
    )

    control_key: Mapped[str] = mapped_column(String(32), primary_key=True, default="global")
    global_kill_switch: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    kill_switch_reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    activated_by_email: Mapped[str | None] = mapped_column(String(320), nullable=True)
    activated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class TenantScanControl(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """Per-tenant agentless kill switch and global tenant deny-list policy (RLS-isolated)."""

    __tablename__ = "tenant_scan_controls"
    __table_args__ = (
        UniqueConstraint("tenant_id", name="uq_tenant_scan_controls_tenant"),
        ForeignKeyConstraint(
            ["tenant_id", "updated_by_user_id"],
            ["users.tenant_id", "users.id"],
            name="fk_tenant_scan_controls_updated_by",
        ),
        Index("ix_tenant_scan_controls_tenant_id", "tenant_id"),
    )

    tenant_id: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("tenants.id", ondelete="CASCADE"),
        nullable=False,
    )
    kill_switch_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    kill_switch_reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    kill_switch_activated_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    default_denylist_cidrs: Mapped[list[str]] = mapped_column(JSONB, nullable=False, default=list)
    default_denylist_hostnames: Mapped[list[str]] = mapped_column(
        JSONB, nullable=False, default=list
    )
    updated_by_user_id: Mapped[uuid.UUID | None] = mapped_column(
        PG_UUID(as_uuid=True), nullable=True
    )
    updated_by_email: Mapped[str | None] = mapped_column(String(320), nullable=True)


class ScanScope(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """Tenant-admin approved boundary, allowlist/deny-list, scan window, and authorization statement."""

    __tablename__ = "scan_scopes"
    __table_args__ = (
        UniqueConstraint("tenant_id", "id", name="uq_scan_scopes_tenant_id"),
        UniqueConstraint("tenant_id", "name", name="uq_scan_scopes_tenant_name"),
        ForeignKeyConstraint(
            ["tenant_id", "owner_group_id"],
            ["groups.tenant_id", "groups.id"],
            name="fk_scan_scopes_tenant_group",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["tenant_id", "created_by_user_id"],
            ["users.tenant_id", "users.id"],
            name="fk_scan_scopes_created_by",
        ),
        ForeignKeyConstraint(
            ["tenant_id", "approved_by_user_id"],
            ["users.tenant_id", "users.id"],
            name="fk_scan_scopes_approved_by",
        ),
        ForeignKeyConstraint(
            ["tenant_id", "revoked_by_user_id"],
            ["users.tenant_id", "users.id"],
            name="fk_scan_scopes_revoked_by",
        ),
        CheckConstraint(
            "status IN ('pending_approval', 'approved', 'rejected', 'revoked')",
            name="ck_scan_scopes_status_valid",
        ),
        CheckConstraint(
            "max_rate_limit_rps >= 1 AND max_rate_limit_rps <= 1000",
            name="ck_scan_scopes_rate_limit_range",
        ),
        CheckConstraint(
            "max_concurrency >= 1 AND max_concurrency <= 100",
            name="ck_scan_scopes_concurrency_range",
        ),
        Index("ix_scan_scopes_tenant_id", "tenant_id"),
        Index("ix_scan_scopes_tenant_status", "tenant_id", "status"),
        Index("ix_scan_scopes_tenant_group", "tenant_id", "owner_group_id"),
    )

    tenant_id: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("tenants.id", ondelete="CASCADE"),
        nullable=False,
    )
    owner_group_id: Mapped[uuid.UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)

    cidrs: Mapped[list[str]] = mapped_column(JSONB, nullable=False, default=list)
    hostnames: Mapped[list[str]] = mapped_column(JSONB, nullable=False, default=list)
    container_images: Mapped[list[str]] = mapped_column(JSONB, nullable=False, default=list)
    filesystem_paths: Mapped[list[str]] = mapped_column(JSONB, nullable=False, default=list)

    allowlist_cidrs: Mapped[list[str]] = mapped_column(JSONB, nullable=False, default=list)
    denylist_cidrs: Mapped[list[str]] = mapped_column(JSONB, nullable=False, default=list)
    allowlist_hostnames: Mapped[list[str]] = mapped_column(JSONB, nullable=False, default=list)
    denylist_hostnames: Mapped[list[str]] = mapped_column(JSONB, nullable=False, default=list)

    allow_public_targets: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    public_ownership_attestation: Mapped[str | None] = mapped_column(Text, nullable=True)

    allowed_engines: Mapped[list[str]] = mapped_column(JSONB, nullable=False, default=list)
    allow_intrusive_nuclei: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    max_rate_limit_rps: Mapped[int] = mapped_column(Integer, nullable=False, default=25)
    max_concurrency: Mapped[int] = mapped_column(Integer, nullable=False, default=5)
    scan_window: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, default=dict)

    status: Mapped[str] = mapped_column(
        String(24), nullable=False, default=ScanScopeStatus.PENDING_APPROVAL.value
    )
    authorization_statement: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_by_user_id: Mapped[uuid.UUID | None] = mapped_column(
        PG_UUID(as_uuid=True), nullable=True
    )
    created_by_email: Mapped[str | None] = mapped_column(String(320), nullable=True)
    approved_by_user_id: Mapped[uuid.UUID | None] = mapped_column(
        PG_UUID(as_uuid=True), nullable=True
    )
    approved_by_email: Mapped[str | None] = mapped_column(String(320), nullable=True)
    approved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    rejection_reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    revoked_by_user_id: Mapped[uuid.UUID | None] = mapped_column(
        PG_UUID(as_uuid=True), nullable=True
    )
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class ScanSchedule(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """Recurring agentless scan schedule bound to an approved scope and private-network collector."""

    __tablename__ = "scan_schedules"
    __table_args__ = (
        UniqueConstraint("tenant_id", "id", name="uq_scan_schedules_tenant_id"),
        UniqueConstraint("tenant_id", "name", name="uq_scan_schedules_tenant_name"),
        ForeignKeyConstraint(
            ["tenant_id", "scope_id"],
            ["scan_scopes.tenant_id", "scan_scopes.id"],
            name="fk_scan_schedules_tenant_scope",
            ondelete="CASCADE",
        ),
        ForeignKeyConstraint(
            ["tenant_id", "collector_id"],
            ["collectors.tenant_id", "collectors.id"],
            name="fk_scan_schedules_tenant_collector",
            ondelete="CASCADE",
        ),
        ForeignKeyConstraint(
            ["tenant_id", "created_by_user_id"],
            ["users.tenant_id", "users.id"],
            name="fk_scan_schedules_created_by",
        ),
        CheckConstraint(
            "engine IN ('nmap', 'nuclei', 'trivy')",
            name="ck_scan_schedules_engine_valid",
        ),
        CheckConstraint(
            "interval_minutes >= 15 AND interval_minutes <= 43200",
            name="ck_scan_schedules_interval_range",
        ),
        CheckConstraint(
            "rate_limit_rps >= 1 AND rate_limit_rps <= 1000",
            name="ck_scan_schedules_rate_limit_range",
        ),
        CheckConstraint(
            "concurrency >= 1 AND concurrency <= 100",
            name="ck_scan_schedules_concurrency_range",
        ),
        Index("ix_scan_schedules_tenant_id", "tenant_id"),
        Index("ix_scan_schedules_tenant_enabled", "tenant_id", "enabled", "next_run_at"),
        Index("ix_scan_schedules_tenant_collector", "tenant_id", "collector_id"),
    )

    tenant_id: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("tenants.id", ondelete="CASCADE"),
        nullable=False,
    )
    scope_id: Mapped[uuid.UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    collector_id: Mapped[uuid.UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    engine: Mapped[str] = mapped_column(String(24), nullable=False)
    targets: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, default=dict)
    options: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, default=dict)
    allow_intrusive: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    interval_minutes: Mapped[int] = mapped_column(Integer, nullable=False, default=1440)
    rate_limit_rps: Mapped[int] = mapped_column(Integer, nullable=False, default=20)
    concurrency: Mapped[int] = mapped_column(Integer, nullable=False, default=5)
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    next_run_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_run_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_by_user_id: Mapped[uuid.UUID | None] = mapped_column(
        PG_UUID(as_uuid=True), nullable=True
    )


class ScanJob(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """Cryptographically signed, time-bounded scan job executed by a customer-network collector."""

    __tablename__ = "scan_jobs"
    __table_args__ = (
        UniqueConstraint("tenant_id", "id", name="uq_scan_jobs_tenant_id"),
        UniqueConstraint("tenant_id", "job_nonce", name="uq_scan_jobs_tenant_nonce"),
        ForeignKeyConstraint(
            ["tenant_id", "scope_id"],
            ["scan_scopes.tenant_id", "scan_scopes.id"],
            name="fk_scan_jobs_tenant_scope",
            ondelete="CASCADE",
        ),
        ForeignKeyConstraint(
            ["tenant_id", "collector_id"],
            ["collectors.tenant_id", "collectors.id"],
            name="fk_scan_jobs_tenant_collector",
            ondelete="CASCADE",
        ),
        ForeignKeyConstraint(
            ["tenant_id", "schedule_id"],
            ["scan_schedules.tenant_id", "scan_schedules.id"],
            name="fk_scan_jobs_tenant_schedule",
            ondelete="SET NULL",
        ),
        ForeignKeyConstraint(
            ["tenant_id", "scan_id"],
            ["scans.tenant_id", "scans.id"],
            name="fk_scan_jobs_tenant_scan",
            ondelete="SET NULL",
        ),
        ForeignKeyConstraint(
            ["tenant_id", "requested_by_user_id"],
            ["users.tenant_id", "users.id"],
            name="fk_scan_jobs_requested_by",
        ),
        CheckConstraint(
            "engine IN ('nmap', 'nuclei', 'trivy')",
            name="ck_scan_jobs_engine_valid",
        ),
        CheckConstraint(
            "status IN ('queued', 'dispatched', 'running', 'completed', 'failed', 'cancelled', 'rejected')",
            name="ck_scan_jobs_status_valid",
        ),
        CheckConstraint(
            "rate_limit_rps >= 1 AND rate_limit_rps <= 1000",
            name="ck_scan_jobs_rate_limit_range",
        ),
        CheckConstraint(
            "concurrency >= 1 AND concurrency <= 100",
            name="ck_scan_jobs_concurrency_range",
        ),
        Index("ix_scan_jobs_tenant_id", "tenant_id"),
        Index("ix_scan_jobs_tenant_collector_status", "tenant_id", "collector_id", "status"),
        Index("ix_scan_jobs_tenant_created", "tenant_id", "created_at"),
    )

    tenant_id: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("tenants.id", ondelete="CASCADE"),
        nullable=False,
    )
    scope_id: Mapped[uuid.UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    collector_id: Mapped[uuid.UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    schedule_id: Mapped[uuid.UUID | None] = mapped_column(PG_UUID(as_uuid=True), nullable=True)
    engine: Mapped[str] = mapped_column(String(24), nullable=False)
    targets: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, default=dict)
    options: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, default=dict)
    allow_intrusive: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    rate_limit_rps: Mapped[int] = mapped_column(Integer, nullable=False, default=20)
    concurrency: Mapped[int] = mapped_column(Integer, nullable=False, default=5)
    status: Mapped[str] = mapped_column(
        String(24), nullable=False, default=ScanJobStatus.QUEUED.value
    )
    job_nonce: Mapped[str] = mapped_column(String(64), nullable=False)
    issued_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    signed_envelope: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, default=dict)
    dispatched_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    rejection_reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    error_message: Mapped[str | None] = mapped_column(Text, nullable=True)
    findings_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    scan_id: Mapped[uuid.UUID | None] = mapped_column(PG_UUID(as_uuid=True), nullable=True)
    requested_by_user_id: Mapped[uuid.UUID | None] = mapped_column(
        PG_UUID(as_uuid=True), nullable=True
    )
    requested_by_email: Mapped[str | None] = mapped_column(String(320), nullable=True)
