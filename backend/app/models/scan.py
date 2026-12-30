from __future__ import annotations

import uuid
from datetime import date, datetime
from enum import StrEnum
from typing import Any

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    Date,
    DateTime,
    Float,
    ForeignKey,
    ForeignKeyConstraint,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.dialects.postgresql import UUID as PG_UUID
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import Base, TimestampMixin, UUIDPrimaryKeyMixin


class ScannerType(StrEnum):
    """Supported vulnerability scanner ingestion formats."""

    CSV = "csv"
    NESSUS = "nessus"
    TRIVY = "trivy"
    NUCLEI = "nuclei"
    SARIF = "sarif"
    NMAP = "nmap"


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
    ASSIGNED = "assigned"
    IN_PROGRESS = "in_progress"
    FIXED = "fixed"
    VERIFIED = "verified"
    REOPENED = "reopened"
    POSSIBLY_FIXED = "possibly_fixed"
    STALE = "stale"
    RISK_ACCEPTED = "risk_accepted"
    ACCEPTED_RISK = "accepted_risk"
    FALSE_POSITIVE = "false_positive"


class EnrichmentFeed(StrEnum):
    """Supported external threat-intelligence enrichment feeds."""

    NVD = "nvd"
    CISA_KEV = "cisa_kev"
    EPSS = "epss"


class EnrichmentSyncStatus(StrEnum):
    """Execution states for global enrichment feed sync jobs."""

    IDLE = "idle"
    RUNNING = "running"
    COMPLETED = "completed"
    PARTIAL = "partial"
    FAILED = "failed"


class Vulnerability(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """Tenant-scoped normalized vulnerability catalog record enriched with NVD, CISA KEV, and EPSS."""

    __tablename__ = "vulnerabilities"
    __table_args__ = (
        UniqueConstraint("tenant_id", "id", name="uq_vulnerabilities_tenant_id"),
        UniqueConstraint("tenant_id", "external_id", name="uq_vulnerabilities_tenant_external"),
        CheckConstraint(
            "severity IN ('critical', 'high', 'medium', 'low', 'info')",
            name="ck_vulnerabilities_severity_valid",
        ),
        CheckConstraint(
            "cvss_score IS NULL OR (cvss_score >= 0.0 AND cvss_score <= 10.0)",
            name="ck_vulnerabilities_cvss_range",
        ),
        CheckConstraint(
            "cvss_status IN ('scored', 'pending', 'rejected')",
            name="ck_vulnerabilities_cvss_status_valid",
        ),
        CheckConstraint(
            "cvss_v4_score IS NULL OR (cvss_v4_score >= 0.0 AND cvss_v4_score <= 10.0)",
            name="ck_vulnerabilities_cvss_v4_range",
        ),
        CheckConstraint(
            "cvss_calculated_score IS NULL OR (cvss_calculated_score >= 0.0 AND cvss_calculated_score <= 10.0)",
            name="ck_vulnerabilities_cvss_calc_range",
        ),
        CheckConstraint(
            "epss_score IS NULL OR (epss_score >= 0.0 AND epss_score <= 1.0)",
            name="ck_vulnerabilities_epss_score_range",
        ),
        CheckConstraint(
            "epss_percentile IS NULL OR (epss_percentile >= 0.0 AND epss_percentile <= 1.0)",
            name="ck_vulnerabilities_epss_percentile_range",
        ),
        Index("ix_vulnerabilities_tenant_id", "tenant_id"),
        Index("ix_vulnerabilities_tenant_severity", "tenant_id", "severity"),
        Index("ix_vulnerabilities_tenant_cve_id", "tenant_id", "cve_id"),
        Index("ix_vulnerabilities_tenant_is_kev", "tenant_id", "is_kev"),
    )

    tenant_id: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("tenants.id", ondelete="CASCADE"),
        nullable=False,
    )
    external_id: Mapped[str] = mapped_column(String(160), nullable=False)
    cve_id: Mapped[str | None] = mapped_column(String(32), nullable=True)
    title: Mapped[str] = mapped_column(String(300), nullable=False)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    severity: Mapped[str] = mapped_column(String(16), nullable=False, default=Severity.INFO.value)
    cvss_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    cvss_vector: Mapped[str | None] = mapped_column(String(128), nullable=True)
    cvss_version: Mapped[str | None] = mapped_column(String(16), nullable=True)
    cvss_source: Mapped[str | None] = mapped_column(String(64), nullable=True)
    cvss_retrieved_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    cvss_status: Mapped[str] = mapped_column(String(24), nullable=False, default="pending")
    cvss_mismatch: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    cvss_calculated_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    cvss_v4_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    cvss_v4_vector: Mapped[str | None] = mapped_column(String(128), nullable=True)
    distro_severity: Mapped[str | None] = mapped_column(String(32), nullable=True)
    distro_severity_source: Mapped[str | None] = mapped_column(String(64), nullable=True)
    cwe_id: Mapped[str | None] = mapped_column(String(32), nullable=True)
    cwe: Mapped[str | None] = mapped_column(String(64), nullable=True)
    epss_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    epss_percentile: Mapped[float | None] = mapped_column(Float, nullable=True)
    epss_trend_30d: Mapped[float | None] = mapped_column(Float, nullable=True)
    epss_retrieved_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    public_exploit_indicators: Mapped[list[dict[str, Any]]] = mapped_column(
        JSONB, nullable=False, default=list
    )
    adjusted_cvss_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    adjusted_cvss_vector: Mapped[str | None] = mapped_column(String(256), nullable=True)
    adjusted_cvss_provenance: Mapped[dict[str, Any] | None] = mapped_column(
        JSONB, nullable=True
    )
    is_kev: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    kev_due_date: Mapped[date | None] = mapped_column(Date, nullable=True)
    kev_date_added: Mapped[date | None] = mapped_column(Date, nullable=True)
    kev_ransomware_use: Mapped[str | None] = mapped_column(String(32), nullable=True)
    nvd_published_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    nvd_last_modified_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    enriched_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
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
    """Tenant-scoped deduplicated vulnerability instance on an asset with computed risk score & SLA."""

    __tablename__ = "findings"
    __table_args__ = (
        UniqueConstraint("tenant_id", "id", name="uq_findings_tenant_id"),
        UniqueConstraint(
            "tenant_id",
            "asset_id",
            "vulnerability_id",
            name="uq_findings_tenant_asset_vuln",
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
        ForeignKeyConstraint(
            ["tenant_id", "assigned_to_user_id"],
            ["users.tenant_id", "users.id"],
            name="fk_findings_tenant_assignee_user",
        ),
        ForeignKeyConstraint(
            ["tenant_id", "assigned_to_group_id"],
            ["groups.tenant_id", "groups.id"],
            name="fk_findings_tenant_assignee_group",
        ),
        ForeignKeyConstraint(
            ["tenant_id", "vex_suppression_id"],
            ["vex_suppressions.tenant_id", "vex_suppressions.id"],
            name="fk_findings_tenant_vex_suppression",
            ondelete="SET NULL",
        ),
        CheckConstraint(
            "status IN ('open', 'assigned', 'in_progress', 'fixed', 'verified', 'reopened', 'possibly_fixed', 'stale', 'risk_accepted', 'accepted_risk', 'false_positive')",
            name="ck_findings_status_valid",
        ),
        CheckConstraint(
            "match_confidence IS NULL OR match_confidence IN ('high', 'medium', 'low')",
            name="ck_findings_match_confidence_valid",
        ),
        CheckConstraint(
            "severity IN ('critical', 'high', 'medium', 'low', 'info')",
            name="ck_findings_severity_valid",
        ),
        CheckConstraint(
            "risk_score >= 0.0 AND risk_score <= 100.0",
            name="ck_findings_risk_score_range",
        ),
        CheckConstraint(
            "verification_status IN ('none', 'scheduled', 'verifying', 'verified', 'regressed', 'not_verified')",
            name="ck_findings_verification_status_valid",
        ),
        Index("ix_findings_tenant_id", "tenant_id"),
        Index("ix_findings_tenant_status_sev", "tenant_id", "status", "severity"),
        Index("ix_findings_tenant_risk_score", "tenant_id", "risk_score"),
        Index("ix_findings_tenant_sla_due", "tenant_id", "sla_due"),
        Index("ix_findings_tenant_asset_scanner", "tenant_id", "asset_id", "scanner"),
        Index("ix_findings_tenant_last_scan", "tenant_id", "last_scan_id"),
        Index("ix_findings_tenant_assignee_user", "tenant_id", "assigned_to_user_id"),
        Index("ix_findings_tenant_assignee_group", "tenant_id", "assigned_to_group_id"),
        Index("ix_findings_tenant_scanner", "tenant_id", "scanner"),
        Index(
            "ix_findings_tenant_risk_last_seen_id",
            "tenant_id",
            text("risk_score DESC"),
            text("last_seen_at DESC"),
            "id",
        ),
        Index(
            "ix_findings_tenant_status_risk_last_seen",
            "tenant_id",
            "status",
            text("risk_score DESC"),
            text("last_seen_at DESC"),
        ),
        Index(
            "ix_findings_tenant_open_sla_due",
            "tenant_id",
            "sla_due",
            text("risk_score DESC"),
            postgresql_where=text(
                "sla_due IS NOT NULL AND status NOT IN ('fixed', 'verified', 'risk_accepted', 'accepted_risk', 'false_positive')"
            ),
        ),
    )

    tenant_id: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("tenants.id", ondelete="CASCADE"),
        nullable=False,
    )
    asset_id: Mapped[uuid.UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    vulnerability_id: Mapped[uuid.UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    scanner: Mapped[str] = mapped_column(String(64), nullable=False)
    status: Mapped[str] = mapped_column(
        String(32), nullable=False, default=FindingStatus.OPEN.value
    )
    severity: Mapped[str] = mapped_column(String(16), nullable=False, default=Severity.INFO.value)
    port: Mapped[int | None] = mapped_column(Integer, nullable=True)
    protocol: Mapped[str | None] = mapped_column(String(16), nullable=True)
    location: Mapped[str | None] = mapped_column(String(512), nullable=True)
    evidence: Mapped[str | None] = mapped_column(Text, nullable=True)
    first_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    last_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    last_scan_id: Mapped[uuid.UUID | None] = mapped_column(PG_UUID(as_uuid=True), nullable=True)
    reopened_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    winning_source: Mapped[str | None] = mapped_column(String(64), nullable=True)
    seen_sources: Mapped[list[str]] = mapped_column(JSONB, nullable=False, default=list)
    has_source_conflict: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    conflict_summary: Mapped[str | None] = mapped_column(Text, nullable=True)
    risk_score: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    risk_breakdown: Mapped[dict[str, Any] | None] = mapped_column(JSONB, nullable=True)
    sla_due: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    risk_scored_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    assigned_to_user_id: Mapped[uuid.UUID | None] = mapped_column(
        PG_UUID(as_uuid=True), nullable=True
    )
    assigned_to_group_id: Mapped[uuid.UUID | None] = mapped_column(
        PG_UUID(as_uuid=True), nullable=True
    )
    assigned_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    assigned_by_user_id: Mapped[uuid.UUID | None] = mapped_column(
        PG_UUID(as_uuid=True), nullable=True
    )
    fixed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    verified_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    verified_by_user_id: Mapped[uuid.UUID | None] = mapped_column(
        PG_UUID(as_uuid=True), nullable=True
    )
    sla_approaching_notified_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    sla_breached_notified_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    match_confidence: Mapped[str | None] = mapped_column(String(16), nullable=True)
    match_explanation: Mapped[str | None] = mapped_column(Text, nullable=True)
    match_evidence: Mapped[dict[str, Any] | None] = mapped_column(JSONB, nullable=True)
    vex_suppression_id: Mapped[uuid.UUID | None] = mapped_column(
        PG_UUID(as_uuid=True), nullable=True
    )
    verification_status: Mapped[str] = mapped_column(String(24), nullable=False, default="none")
    verification_method: Mapped[str | None] = mapped_column(String(32), nullable=True)
    verification_scheduled_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    verification_completed_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    verification_scan_job_id: Mapped[uuid.UUID | None] = mapped_column(
        PG_UUID(as_uuid=True), nullable=True
    )
    verification_evidence: Mapped[dict[str, Any] | None] = mapped_column(JSONB, nullable=True)

    @property
    def organization_id(self) -> uuid.UUID:
        return self.tenant_id


class EnrichmentSyncState(TimestampMixin, Base):
    """Global last-sync state and resumable cursor for NVD, CISA KEV, and EPSS enrichment feeds."""

    __tablename__ = "enrichment_sync_states"
    __table_args__ = (
        CheckConstraint(
            "feed_name IN ('nvd', 'cisa_kev', 'epss')",
            name="ck_enrichment_sync_states_feed_valid",
        ),
        CheckConstraint(
            "status IN ('idle', 'running', 'completed', 'partial', 'failed')",
            name="ck_enrichment_sync_states_status_valid",
        ),
    )

    feed_name: Mapped[str] = mapped_column(String(32), primary_key=True)
    status: Mapped[str] = mapped_column(
        String(32), nullable=False, default=EnrichmentSyncStatus.IDLE.value
    )
    last_sync_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_success_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    cursor: Mapped[dict[str, Any] | None] = mapped_column(JSONB, nullable=True)
    items_synced: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    findings_recomputed: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    consecutive_failures: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    next_retry_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_error: Mapped[str | None] = mapped_column(Text, nullable=True)


class TenantRiskScoringConfig(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """Tenant-configurable weights and SLA thresholds for finding risk scoring (tenant_admin only)."""

    __tablename__ = "tenant_risk_scoring_configs"
    __table_args__ = (
        UniqueConstraint("tenant_id", name="uq_tenant_risk_scoring_configs_tenant"),
        CheckConstraint(
            "cvss_weight >= 0 AND epss_weight >= 0 AND kev_weight >= 0 "
            "AND vendor_score_weight >= 0 AND asset_criticality_weight >= 0 "
            "AND internet_exposure_weight >= 0 "
            "AND (cvss_weight + epss_weight + kev_weight + vendor_score_weight "
            "+ asset_criticality_weight + internet_exposure_weight) > 0",
            name="ck_tenant_risk_scoring_weights_positive",
        ),
        CheckConstraint(
            "sla_critical_days >= 1 AND sla_high_days >= 1 "
            "AND sla_medium_days >= 1 AND sla_low_days >= 1",
            name="ck_tenant_risk_scoring_sla_positive",
        ),
        Index("ix_tenant_risk_scoring_configs_tenant", "tenant_id"),
    )

    tenant_id: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("tenants.id", ondelete="CASCADE"),
        nullable=False,
    )
    cvss_weight: Mapped[float] = mapped_column(Float, nullable=False, default=25.0)
    epss_weight: Mapped[float] = mapped_column(Float, nullable=False, default=20.0)
    kev_weight: Mapped[float] = mapped_column(Float, nullable=False, default=15.0)
    vendor_score_weight: Mapped[float] = mapped_column(Float, nullable=False, default=15.0)
    asset_criticality_weight: Mapped[float] = mapped_column(Float, nullable=False, default=15.0)
    internet_exposure_weight: Mapped[float] = mapped_column(Float, nullable=False, default=10.0)
    sla_critical_days: Mapped[int] = mapped_column(Integer, nullable=False, default=7)
    sla_high_days: Mapped[int] = mapped_column(Integer, nullable=False, default=14)
    sla_medium_days: Mapped[int] = mapped_column(Integer, nullable=False, default=30)
    sla_low_days: Mapped[int] = mapped_column(Integer, nullable=False, default=90)
    kev_sla_override: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    updated_by_user_id: Mapped[uuid.UUID | None] = mapped_column(
        PG_UUID(as_uuid=True), nullable=True
    )
