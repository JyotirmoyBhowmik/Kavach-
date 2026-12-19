"""ORM models for VEX suppressions and incremental vulnerability matching job state."""

from __future__ import annotations

import uuid
from datetime import datetime
from enum import StrEnum
from typing import Any

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    DateTime,
    Float,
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


class MatchConfidence(StrEnum):
    """Confidence rating of a package/advisory vulnerability match."""

    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class VexState(StrEnum):
    """Standard CycloneDX / CSAF VEX vulnerability exploitability states."""

    NOT_AFFECTED = "not_affected"
    FIXED = "fixed"
    AFFECTED = "affected"
    UNDER_INVESTIGATION = "under_investigation"


class VexJustification(StrEnum):
    """Standard CSAF/OpenVEX justifications for ``not_affected`` statements."""

    COMPONENT_NOT_PRESENT = "component_not_present"
    VULNERABLE_CODE_NOT_PRESENT = "vulnerable_code_not_present"
    VULNERABLE_CODE_NOT_IN_EXECUTE_PATH = "vulnerable_code_not_in_execute_path"
    VULNERABLE_CODE_CANNOT_BE_CONTROLLED_BY_ADVERSARY = (
        "vulnerable_code_cannot_be_controlled_by_adversary"
    )
    INLINE_MITIGATIONS_ALREADY_EXIST = "inline_mitigations_already_exist"
    WONT_FIX = "wont_fix"


class MatchJobStatus(StrEnum):
    """Execution states of an incremental vulnerability matching job."""

    IDLE = "idle"
    PENDING = "pending"
    RUNNING = "running"
    PARTIAL = "partial"
    COMPLETED = "completed"
    FAILED = "failed"


class MatchTriggerType(StrEnum):
    """Event source triggering an incremental matching pass."""

    KB_UPDATE = "kb_update"
    INVENTORY_CHANGE = "inventory_change"
    VEX_CHANGE = "vex_change"
    MANUAL = "manual"
    SCHEDULER = "scheduler"


class VexSuppression(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """Tenant-scoped VEX suppression / exploitability statement applied during matching."""

    __tablename__ = "vex_suppressions"
    __table_args__ = (
        UniqueConstraint("tenant_id", "id", name="uq_vex_suppressions_tenant_id"),
        ForeignKeyConstraint(
            ["tenant_id", "asset_id"],
            ["assets.tenant_id", "assets.id"],
            name="fk_vex_suppressions_tenant_asset",
            ondelete="CASCADE",
        ),
        ForeignKeyConstraint(
            ["tenant_id", "created_by_user_id"],
            ["users.tenant_id", "users.id"],
            name="fk_vex_suppressions_tenant_creator",
        ),
        CheckConstraint(
            "state IN ('not_affected', 'fixed', 'affected', 'under_investigation')",
            name="ck_vex_suppressions_state_valid",
        ),
        Index("ix_vex_suppressions_tenant_active", "tenant_id", "active"),
        Index("ix_vex_suppressions_tenant_cve", "tenant_id", "cve_or_advisory_id"),
        Index("ix_vex_suppressions_tenant_asset", "tenant_id", "asset_id"),
    )

    tenant_id: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("tenants.id", ondelete="CASCADE"),
        nullable=False,
    )
    cve_or_advisory_id: Mapped[str] = mapped_column(String(96), nullable=False)
    state: Mapped[str] = mapped_column(
        String(32), nullable=False, default=VexState.NOT_AFFECTED.value
    )
    justification: Mapped[str | None] = mapped_column(String(96), nullable=True)
    impact_statement: Mapped[str | None] = mapped_column(Text, nullable=True)
    asset_id: Mapped[uuid.UUID | None] = mapped_column(PG_UUID(as_uuid=True), nullable=True)
    package_name: Mapped[str | None] = mapped_column(String(255), nullable=True)
    ecosystem: Mapped[str | None] = mapped_column(String(64), nullable=True)
    active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_by_user_id: Mapped[uuid.UUID | None] = mapped_column(
        PG_UUID(as_uuid=True), nullable=True
    )
    created_by_email: Mapped[str | None] = mapped_column(String(320), nullable=True)


class VulnerabilityMatchJob(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """Per-tenant resumable incremental state & cursor for KB/inventory vulnerability matching."""

    __tablename__ = "vulnerability_match_jobs"
    __table_args__ = (
        UniqueConstraint("tenant_id", name="uq_vulnerability_match_jobs_tenant_id"),
        CheckConstraint(
            "status IN ('idle', 'pending', 'running', 'partial', 'completed', 'failed')",
            name="ck_vulnerability_match_jobs_status_valid",
        ),
        CheckConstraint(
            "trigger_type IN ('kb_update', 'inventory_change', 'vex_change', 'manual', 'scheduler')",
            name="ck_vulnerability_match_jobs_trigger_valid",
        ),
        Index("ix_vulnerability_match_jobs_status", "status", "updated_at"),
    )

    tenant_id: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("tenants.id", ondelete="CASCADE"),
        nullable=False,
    )
    status: Mapped[str] = mapped_column(
        String(24), nullable=False, default=MatchJobStatus.IDLE.value
    )
    trigger_type: Mapped[str] = mapped_column(
        String(24), nullable=False, default=MatchTriggerType.SCHEDULER.value
    )
    pending_rematch: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    pending_asset_ids: Mapped[list[str]] = mapped_column(JSONB, nullable=False, default=list)
    cursor_asset_id: Mapped[uuid.UUID | None] = mapped_column(
        PG_UUID(as_uuid=True), nullable=True
    )
    last_kb_watermark_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    last_started_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    last_completed_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    last_duration_seconds: Mapped[float | None] = mapped_column(Float, nullable=True)
    assets_evaluated: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    findings_created: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    findings_updated: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    findings_closed: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    findings_suppressed: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    last_error: Mapped[str | None] = mapped_column(Text, nullable=True)
    summary: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, default=dict)
