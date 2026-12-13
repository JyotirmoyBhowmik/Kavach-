from __future__ import annotations

import uuid
from datetime import datetime
from enum import StrEnum
from typing import Any

from sqlalchemy import (
    CheckConstraint,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.dialects.postgresql import JSONB, UUID as PG_UUID
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import Base, TimestampMixin, UUIDPrimaryKeyMixin


class ScannerType(StrEnum):
    """Supported vulnerability scanner ingestion formats."""

    CSV = "csv"
    NESSUS = "nessus"
    TRIVY = "trivy"
    NUCLEI = "nuclei"
    SARIF = "sarif"


class ScanType(StrEnum):
    """Full scans reconcile unseen findings as possibly_fixed; incremental scans do not."""

    FULL = "full"
    INCREMENTAL = "incremental"


class ScanStatus(StrEnum):
    """Lifecycle states of a scan ingestion job."""

    QUEUED = "queued"
    PROCESSING = "processing"
    COMPLETED = "completed"
    COMPLETED_WITH_ERRORS = "completed_with_errors"
    FAILED = "failed"


class Severity(StrEnum):
    """Normalized severity levels across all scanner plugins."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class FindingStatus(StrEnum):
    """Lifecycle states of a deduplicated asset-vulnerability finding."""

    OPEN = "open"
    IN_PROGRESS = "in_progress"
    FIXED = "fixed"
    REOPENED = "reopened"
    POSSIBLY_FIXED = "possibly_fixed"
    ACCEPTED_RISK = "accepted_risk"
    FALSE_POSITIVE = "false_positive"


class Vulnerability(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """Normalized vulnerability catalog record (CVE, plugin ID, template ID, or rule ID)."""

    __tablename__ = "vulnerabilities"
    __table_args__ = (
        UniqueConstraint("organization_id", "external_id", name="uq_vulnerabilities_org_external"),
        CheckConstraint(
            "severity IN ('critical', 'high', 'medium', 'low', 'info')",
            name="ck_vulnerabilities_severity_valid",
        ),
        Index("ix_vulnerabilities_org_severity", "organization_id", "severity"),
    )

    organization_id: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("organizations.id", ondelete="CASCADE"),
        nullable=False,
    )
    external_id: Mapped[str] = mapped_column(String(160), nullable=False)
    title: Mapped[str] = mapped_column(String(300), nullable=False)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    severity: Mapped[str] = mapped_column(String(16), nullable=False, default=Severity.INFO.value)
    cvss_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    cwe_id: Mapped[str | None] = mapped_column(String(32), nullable=True)
    remediation: Mapped[str | None] = mapped_column(Text, nullable=True)
    references: Mapped[list[str]] = mapped_column(JSONB, nullable=False, default=list)


class Scan(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """Audit-tracked scan upload and Celery ingestion job state."""

    __tablename__ = "scans"
    __table_args__ = (
        CheckConstraint(
            "scanner IN ('csv', 'nessus', 'trivy', 'nuclei', 'sarif')",
            name="ck_scans_scanner_valid",
        ),
        CheckConstraint(
            "scan_type IN ('full', 'incremental')",
            name="ck_scans_scan_type_valid",
        ),
        CheckConstraint(
            "status IN ('queued', 'processing', 'completed', 'completed_with_errors', 'failed')",
            name="ck_scans_status_valid",
        ),
        Index("ix_scans_org_created", "organization_id", "created_at"),
        Index("ix_scans_org_team", "organization_id", "owner_team_id"),
        Index("ix_scans_org_status", "organization_id", "status"),
    )

    organization_id: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("organizations.id", ondelete="CASCADE"),
        nullable=False,
    )
    owner_team_id: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("teams.id", ondelete="RESTRICT"),
        nullable=False,
    )
    uploaded_by_user_id: Mapped[uuid.UUID | None] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
    )
    scanner: Mapped[str] = mapped_column(String(32), nullable=False)
    scan_type: Mapped[str] = mapped_column(String(16), nullable=False, default=ScanType.FULL.value)
    default_environment: Mapped[str] = mapped_column(String(16), nullable=False, default="prod")
    status: Mapped[str] = mapped_column(String(32), nullable=False, default=ScanStatus.QUEUED.value)
    original_filename: Mapped[str] = mapped_column(String(255), nullable=False)
    stored_path: Mapped[str] = mapped_column(String(512), nullable=False)
    file_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    file_size_bytes: Mapped[int] = mapped_column(Integer, nullable=False)

    total_records: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    new_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    updated_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    reopened_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    possibly_fixed_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    failed_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    assets_created_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)

    error_log: Mapped[list[dict[str, Any]]] = mapped_column(JSONB, nullable=False, default=list)
    celery_task_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class Finding(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """Deduplicated vulnerability instance on an asset from a given scanner."""

    __tablename__ = "findings"
    __table_args__ = (
        UniqueConstraint("asset_id", "vulnerability_id", "scanner", name="uq_findings_dedup"),
        CheckConstraint(
            "status IN ('open', 'in_progress', 'fixed', 'reopened', 'possibly_fixed', 'accepted_risk', 'false_positive')",
            name="ck_findings_status_valid",
        ),
        CheckConstraint(
            "severity IN ('critical', 'high', 'medium', 'low', 'info')",
            name="ck_findings_severity_valid",
        ),
        Index("ix_findings_org_status_sev", "organization_id", "status", "severity"),
        Index("ix_findings_asset_scanner", "asset_id", "scanner"),
        Index("ix_findings_last_scan", "last_scan_id"),
    )

    organization_id: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("organizations.id", ondelete="CASCADE"),
        nullable=False,
    )
    asset_id: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("assets.id", ondelete="CASCADE"),
        nullable=False,
    )
    vulnerability_id: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("vulnerabilities.id", ondelete="RESTRICT"),
        nullable=False,
    )
    scanner: Mapped[str] = mapped_column(String(32), nullable=False)
    status: Mapped[str] = mapped_column(String(32), nullable=False, default=FindingStatus.OPEN.value)
    severity: Mapped[str] = mapped_column(String(16), nullable=False, default=Severity.INFO.value)
    port: Mapped[int | None] = mapped_column(Integer, nullable=True)
    protocol: Mapped[str | None] = mapped_column(String(16), nullable=True)
    location: Mapped[str | None] = mapped_column(String(512), nullable=True)
    evidence: Mapped[str | None] = mapped_column(Text, nullable=True)
    first_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    last_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    last_scan_id: Mapped[uuid.UUID | None] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("scans.id", ondelete="SET NULL"),
        nullable=True,
    )
    reopened_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
