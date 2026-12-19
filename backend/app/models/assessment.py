from __future__ import annotations

import uuid
from datetime import datetime
from enum import StrEnum
from typing import Any

from sqlalchemy import (
    CheckConstraint,
    DateTime,
    ForeignKey,
    ForeignKeyConstraint,
    Index,
    Integer,
    LargeBinary,
    String,
    UniqueConstraint,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.dialects.postgresql import UUID as PG_UUID
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import Base, TimestampMixin, UUIDPrimaryKeyMixin


class AssessmentScopeType(StrEnum):
    """Target boundary of a point-in-time vulnerability assessment."""

    TENANT = "tenant"
    DOMAIN = "domain"
    GROUP = "group"
    ASSETS = "assets"


class AssessmentStatus(StrEnum):
    """Execution lifecycle state of a captured vulnerability assessment."""

    COMPLETED = "completed"
    FAILED = "failed"


class AssessmentReportType(StrEnum):
    """Supported assessment report deliverables."""

    EXECUTIVE_SUMMARY = "executive_summary"
    TECHNICAL_ASSET = "technical_asset"
    COMPLIANCE_CONFIG = "compliance_config"


class AssessmentReportFormat(StrEnum):
    """Supported export serialization formats for assessment reports."""

    PDF = "pdf"
    CSV = "csv"
    JSON = "json"
    SARIF = "sarif"


class VulnerabilityAssessment(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """Immutable point-in-time vulnerability & configuration posture snapshot for a tenant scope."""

    __tablename__ = "vulnerability_assessments"
    __table_args__ = (
        UniqueConstraint("tenant_id", "id", name="uq_vulnerability_assessments_tenant_id"),
        ForeignKeyConstraint(
            ["tenant_id", "created_by_user_id"],
            ["users.tenant_id", "users.id"],
            name="fk_vulnerability_assessments_creator",
        ),
        ForeignKeyConstraint(
            ["tenant_id", "previous_assessment_id"],
            ["vulnerability_assessments.tenant_id", "vulnerability_assessments.id"],
            name="fk_vulnerability_assessments_previous",
            ondelete="SET NULL",
        ),
        CheckConstraint(
            "scope_type IN ('tenant', 'domain', 'group', 'assets')",
            name="ck_vulnerability_assessments_scope_valid",
        ),
        CheckConstraint(
            "status IN ('completed', 'failed')",
            name="ck_vulnerability_assessments_status_valid",
        ),
        Index("ix_vulnerability_assessments_tenant_id", "tenant_id"),
        Index("ix_vulnerability_assessments_tenant_captured", "tenant_id", "captured_at"),
        Index("ix_vulnerability_assessments_tenant_scope", "tenant_id", "scope_type", "scope_id"),
    )

    tenant_id: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("tenants.id", ondelete="CASCADE"),
        nullable=False,
    )
    title: Mapped[str] = mapped_column(String(200), nullable=False)
    scope_type: Mapped[str] = mapped_column(String(24), nullable=False)
    scope_id: Mapped[uuid.UUID | None] = mapped_column(PG_UUID(as_uuid=True), nullable=True)
    asset_ids: Mapped[list[str]] = mapped_column(JSONB, nullable=False, default=list)
    scope_group_ids: Mapped[list[str]] = mapped_column(JSONB, nullable=False, default=list)
    status: Mapped[str] = mapped_column(
        String(24), nullable=False, default=AssessmentStatus.COMPLETED.value
    )
    created_by_user_id: Mapped[uuid.UUID | None] = mapped_column(
        PG_UUID(as_uuid=True), nullable=True
    )
    created_by_email: Mapped[str | None] = mapped_column(String(320), nullable=True)
    previous_assessment_id: Mapped[uuid.UUID | None] = mapped_column(
        PG_UUID(as_uuid=True), nullable=True
    )
    inputs_snapshot: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, default=dict)
    risk_summary: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, default=dict)
    config_summary: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, default=dict)
    findings_snapshot: Mapped[list[dict[str, Any]]] = mapped_column(
        JSONB, nullable=False, default=list
    )
    config_results_snapshot: Mapped[list[dict[str, Any]]] = mapped_column(
        JSONB, nullable=False, default=list
    )
    diff_summary: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, default=dict)
    snapshot_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    captured_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)


class AssessmentReportExport(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """Audit-tracked assessment report export with SHA-256 content hash and generation metadata."""

    __tablename__ = "assessment_reports"
    __table_args__ = (
        UniqueConstraint("tenant_id", "id", name="uq_assessment_reports_tenant_id"),
        ForeignKeyConstraint(
            ["tenant_id", "assessment_id"],
            ["vulnerability_assessments.tenant_id", "vulnerability_assessments.id"],
            name="fk_assessment_reports_assessment",
            ondelete="CASCADE",
        ),
        ForeignKeyConstraint(
            ["tenant_id", "requested_by_user_id"],
            ["users.tenant_id", "users.id"],
            name="fk_assessment_reports_requester",
        ),
        CheckConstraint(
            "report_type IN ('executive_summary', 'technical_asset', 'compliance_config')",
            name="ck_assessment_reports_type_valid",
        ),
        CheckConstraint(
            "format IN ('pdf', 'csv', 'json', 'sarif')",
            name="ck_assessment_reports_format_valid",
        ),
        Index("ix_assessment_reports_tenant_id", "tenant_id"),
        Index("ix_assessment_reports_assessment", "tenant_id", "assessment_id"),
        Index("ix_assessment_reports_expires", "expires_at"),
    )

    tenant_id: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("tenants.id", ondelete="CASCADE"),
        nullable=False,
    )
    assessment_id: Mapped[uuid.UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    requested_by_user_id: Mapped[uuid.UUID | None] = mapped_column(
        PG_UUID(as_uuid=True), nullable=True
    )
    requested_by_email: Mapped[str] = mapped_column(String(320), nullable=False)
    report_type: Mapped[str] = mapped_column(String(32), nullable=False)
    format: Mapped[str] = mapped_column(String(16), nullable=False)
    title: Mapped[str] = mapped_column(String(200), nullable=False)
    filename: Mapped[str] = mapped_column(String(255), nullable=False)
    content_type: Mapped[str] = mapped_column(String(96), nullable=False)
    size_bytes: Mapped[int] = mapped_column(Integer, nullable=False)
    content_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    generation_metadata: Mapped[dict[str, Any]] = mapped_column(
        JSONB, nullable=False, default=dict
    )
    payload_bytes: Mapped[bytes | None] = mapped_column(LargeBinary, nullable=True)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
