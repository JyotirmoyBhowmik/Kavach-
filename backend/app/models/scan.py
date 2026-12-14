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
    ForeignKeyConstraint,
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
    """Tenant-scoped normalized vulnerability catalog record (CVE, plugin ID, template ID, or rule ID)."""

    __tablename__ = "vulnerabilities"
    __table_args__ = (
        UniqueConstraint("tenant_id", "id", name="uq_vulnerabilities_tenant_id"),
        UniqueConstraint("tenant_id", "external_id", name="uq_vulnerabilities_tenant_external"),
        CheckConstraint(
            "severity IN ('critical', 'high', 'medium', 'low', 'info')",
            name="ck_vulnerabilities_severity_valid",
        ),
        Index("ix_vulnerabilities_tenant_id", "tenant_id"),
        Index("ix_vulnerabilities_tenant_severity", "tenant_id", "severity"),
    )

    tenant_id: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("tenants.id", ondelete="CASCADE"),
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

    @property
    def organization_id(self) -> uuid.UUID:
        return self.tenant_id


class Scan(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """Tenant- and group-scoped audit-tracked scan upload and ingestion job state."""

    __tablename__ = "scans"
    __table_args__ = (
        UniqueConstraint("tenant_id", "id", name="uq_scans_tenant_id"),
        ForeignKeyConstraint(
            ["tenant_id", "owner_group_id"],
            ["groups.tenant_id", "groups.id"],
            name="fk_scans_tenant_group",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["tenant_id", "uploaded_by_user_id"],
            ["users.tenant_id", "users.id"],
            name="fk_scans_tenant_uploader",
        ),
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
        Index("ix_scans_tenant_id", "tenant_id"),
        Index("ix_scans_tenant_created", "tenant_id", "created_at"),
        Index("ix_scans_tenant_group", "tenant_id", "owner_group_id"),
        Index("ix_scans_tenant_status", "tenant_id", "status"),
    )

    tenant_id: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("tenants.id", ondelete="CASCADE"),
        nullable=False,
    )
    owner_group_id: Mapped[uuid.UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    uploaded_by_user_id: Mapped[uuid.UUID | None] = mapped_column(
        PG_UUID(as_uuid=True), nullable=True
    )
    scanner: Mapped[str] = mapped_column(String(32), nullable=False)
    scan_type: Mapped[str] = mapped_column(String(16), nullable=False, default=ScanType.FULL.value)
    default_environment: Mapped[str] = mapped_column(String(16), nullable=False, default="prod")
    status: Mapped[str] = mapped_column(String(32), nullable=False, default=ScanStatus.QUEUED.value)
    original_filename: Mapped[str] = mapped_column(String(255), nullable=False)
    stored_path: Mapped[str | None] = mapped_column(String(512), nullable=True)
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

    @property
    def organization_id(self) -> uuid.UUID:
        return self.tenant_id

    @property
    def owner_team_id(self) -> uuid.UUID:
        return self.owner_group_id


class Finding(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """Tenant-scoped deduplicated vulnerability instance on an asset from a given scanner."""

    __tablename__ = "findings"
    __table_args__ = (
        UniqueConstraint("tenant_id", "id", name="uq_findings_tenant_id"),
        UniqueConstraint(
            "tenant_id",
            "asset_id",
            "vulnerability_id",
            "scanner",
            name="uq_findings_tenant_dedup",
        ),
        ForeignKeyConstraint(
            ["tenant_id", "asset_id"],
            ["assets.tenant_id", "assets.id"],
            name="fk_findings_tenant_asset",
            ondelete="CASCADE",
        ),
        ForeignKeyConstraint(
            ["tenant_id", "vulnerability_id"],
            ["vulnerabilities.tenant_id", "vulnerabilities.id"],
            name="fk_findings_tenant_vulnerability",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["tenant_id", "last_scan_id"],
            ["scans.tenant_id", "scans.id"],
            name="fk_findings_tenant_last_scan",
        ),
        CheckConstraint(
            "status IN ('open', 'in_progress', 'fixed', 'reopened', 'possibly_fixed', 'accepted_risk', 'false_positive')",
            name="ck_findings_status_valid",
        ),
        CheckConstraint(
            "severity IN ('critical', 'high', 'medium', 'low', 'info')",
            name="ck_findings_severity_valid",
        ),
        Index("ix_findings_tenant_id", "tenant_id"),
        Index("ix_findings_tenant_status_sev", "tenant_id", "status", "severity"),
        Index("ix_findings_tenant_asset_scanner", "tenant_id", "asset_id", "scanner"),
        Index("ix_findings_tenant_last_scan", "tenant_id", "last_scan_id"),
    )

    tenant_id: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("tenants.id", ondelete="CASCADE"),
        nullable=False,
    )
    asset_id: Mapped[uuid.UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    vulnerability_id: Mapped[uuid.UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    scanner: Mapped[str] = mapped_column(String(32), nullable=False)
    status: Mapped[str] = mapped_column(String(32), nullable=False, default=FindingStatus.OPEN.value)
    severity: Mapped[str] = mapped_column(String(16), nullable=False, default=Severity.INFO.value)
    port: Mapped[int | None] = mapped_column(Integer, nullable=True)
    protocol: Mapped[str | None] = mapped_column(String(16), nullable=True)
    location: Mapped[str | None] = mapped_column(String(512), nullable=True)
    evidence: Mapped[str | None] = mapped_column(Text, nullable=True)
    first_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    last_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    last_scan_id: Mapped[uuid.UUID | None] = mapped_column(PG_UUID(as_uuid=True), nullable=True)
    reopened_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)

    @property
    def organization_id(self) -> uuid.UUID:
        return self.tenant_id
