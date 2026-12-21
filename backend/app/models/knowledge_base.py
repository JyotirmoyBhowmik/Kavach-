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
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.dialects.postgresql import UUID as PG_UUID
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import Base, TimestampMixin, UUIDPrimaryKeyMixin


class KbSource(StrEnum):
    """Supported upstream vulnerability knowledge base feeds."""

    OSV = "osv"
    NVD = "nvd"
    CISA_KEV = "cisa_kev"
    EPSS = "epss"
    DEBIAN = "debian"
    UBUNTU = "ubuntu"
    REDHAT = "redhat"
    ROCKY = "rocky"
    ALPINE = "alpine"
    MSRC = "msrc"


class KbRangeType(StrEnum):
    """Version comparison semantics for normalized affected package ranges."""

    SEMVER = "SEMVER"
    ECOSYSTEM = "ECOSYSTEM"
    DPKG = "DPKG"
    RPM = "RPM"
    APK = "APK"
    MSRC_KB = "MSRC_KB"
    GIT = "GIT"


class KbPackageStatus(StrEnum):
    """Package remediation status within an advisory."""

    AFFECTED = "affected"
    FIXED = "fixed"
    UNAFFECTED = "unaffected"
    WONT_FIX = "wont_fix"


class KbSyncStatus(StrEnum):
    """Execution status of an individual KB feed sync target."""

    IDLE = "idle"
    RUNNING = "running"
    COMPLETED = "completed"
    NOT_MODIFIED = "not_modified"
    SKIPPED_INACTIVE = "skipped_inactive"
    FAILED = "failed"


class KbAlertStatus(StrEnum):
    """Alert lifecycle status for repeated KB sync failures."""

    OPEN = "open"
    ACKNOWLEDGED = "acknowledged"
    RESOLVED = "resolved"


class KbAdvisory(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """Global normalized vulnerability advisory catalog merged across upstream threat feeds."""

    __tablename__ = "kb_advisories"
    __table_args__ = (
        UniqueConstraint("advisory_id", name="uq_kb_advisories_advisory_id"),
        CheckConstraint(
            "severity IN ('critical', 'high', 'medium', 'low', 'info')",
            name="ck_kb_advisories_severity_valid",
        ),
        CheckConstraint(
            "cvss_score IS NULL OR (cvss_score >= 0.0 AND cvss_score <= 10.0)",
            name="ck_kb_advisories_cvss_range",
        ),
        CheckConstraint(
            "cvss_status IN ('scored', 'pending', 'rejected')",
            name="ck_kb_advisories_cvss_status_valid",
        ),
        CheckConstraint(
            "cvss_v4_score IS NULL OR (cvss_v4_score >= 0.0 AND cvss_v4_score <= 10.0)",
            name="ck_kb_advisories_cvss_v4_range",
        ),
        CheckConstraint(
            "cvss_calculated_score IS NULL OR (cvss_calculated_score >= 0.0 AND cvss_calculated_score <= 10.0)",
            name="ck_kb_advisories_cvss_calc_range",
        ),
        CheckConstraint(
            "epss_score IS NULL OR (epss_score >= 0.0 AND epss_score <= 1.0)",
            name="ck_kb_advisories_epss_range",
        ),
        CheckConstraint(
            "epss_percentile IS NULL OR (epss_percentile >= 0.0 AND epss_percentile <= 1.0)",
            name="ck_kb_advisories_epss_pct_range",
        ),
        Index("ix_kb_advisories_source_modified", "source", "modified_at"),
        Index("ix_kb_advisories_severity_kev", "severity", "is_kev"),
        Index("ix_kb_advisories_cve_ids_gin", "cve_ids", postgresql_using="gin"),
        Index("ix_kb_advisories_aliases_gin", "aliases", postgresql_using="gin"),
    )

    advisory_id: Mapped[str] = mapped_column(String(96), nullable=False)
    aliases: Mapped[list[str]] = mapped_column(JSONB, nullable=False, default=list)
    cve_ids: Mapped[list[str]] = mapped_column(JSONB, nullable=False, default=list)
    title: Mapped[str] = mapped_column(String(300), nullable=False)
    summary: Mapped[str | None] = mapped_column(Text, nullable=True)
    severity: Mapped[str] = mapped_column(String(16), nullable=False, default="info")
    cvss_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    cvss_vector: Mapped[str | None] = mapped_column(String(128), nullable=True)
    cvss_version: Mapped[str | None] = mapped_column(String(16), nullable=True)
    cvss_source: Mapped[str | None] = mapped_column(String(64), nullable=True)
    cvss_retrieved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    cvss_status: Mapped[str] = mapped_column(String(24), nullable=False, default="pending")
    cvss_mismatch: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    cvss_calculated_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    cvss_v4_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    cvss_v4_vector: Mapped[str | None] = mapped_column(String(128), nullable=True)
    distro_severity: Mapped[str | None] = mapped_column(String(32), nullable=True)
    distro_severity_source: Mapped[str | None] = mapped_column(String(64), nullable=True)
    cwe: Mapped[str | None] = mapped_column(String(64), nullable=True)
    epss_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    epss_percentile: Mapped[float | None] = mapped_column(Float, nullable=True)
    is_kev: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    kev_date_added: Mapped[date | None] = mapped_column(Date, nullable=True)
    kev_due_date: Mapped[date | None] = mapped_column(Date, nullable=True)
    kev_ransomware_use: Mapped[str | None] = mapped_column(String(32), nullable=True)
    published_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    modified_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    source: Mapped[str] = mapped_column(String(32), nullable=False)
    references: Mapped[list[str]] = mapped_column(JSONB, nullable=False, default=list)


class KbAffectedPackage(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """Normalized affected package version range and remediation target per ecosystem/distro."""

    __tablename__ = "kb_affected_packages"
    __table_args__ = (
        UniqueConstraint(
            "advisory_row_id",
            "dedup_hash",
            name="uq_kb_affected_packages_advisory_dedup",
        ),
        CheckConstraint(
            "range_type IN ('SEMVER', 'ECOSYSTEM', 'DPKG', 'RPM', 'APK', 'MSRC_KB', 'GIT')",
            name="ck_kb_affected_packages_range_type_valid",
        ),
        CheckConstraint(
            "status IN ('affected', 'fixed', 'unaffected', 'wont_fix')",
            name="ck_kb_affected_packages_status_valid",
        ),
        Index("ix_kb_affected_packages_ecosystem_pkg", "ecosystem", "package_name"),
        Index("ix_kb_affected_packages_distro_pkg", "distro", "package_name"),
        Index("ix_kb_affected_packages_advisory", "advisory_row_id"),
    )

    advisory_row_id: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("kb_advisories.id", ondelete="CASCADE"),
        nullable=False,
    )
    ecosystem: Mapped[str] = mapped_column(String(64), nullable=False)
    distro: Mapped[str | None] = mapped_column(String(64), nullable=True)
    package_name: Mapped[str] = mapped_column(String(255), nullable=False)
    package_arch: Mapped[str | None] = mapped_column(String(32), nullable=True)
    range_type: Mapped[str] = mapped_column(String(24), nullable=False)
    introduced_version: Mapped[str | None] = mapped_column(String(128), nullable=True)
    fixed_version: Mapped[str | None] = mapped_column(String(128), nullable=True)
    last_affected_version: Mapped[str | None] = mapped_column(String(128), nullable=True)
    status: Mapped[str] = mapped_column(
        String(24), nullable=False, default=KbPackageStatus.AFFECTED.value
    )
    kb_article_ids: Mapped[list[str]] = mapped_column(JSONB, nullable=False, default=list)
    target_products: Mapped[list[str]] = mapped_column(JSONB, nullable=False, default=list)
    raw_events: Mapped[list[dict[str, Any]]] = mapped_column(JSONB, nullable=False, default=list)
    dedup_hash: Mapped[str] = mapped_column(String(64), nullable=False)


class KbAdvisoryProvenance(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """Per-source provenance and payload integrity trail for every ingested KB record."""

    __tablename__ = "kb_advisory_provenance"
    __table_args__ = (
        UniqueConstraint(
            "advisory_row_id",
            "source",
            "source_record_id",
            "feed_key",
            name="uq_kb_provenance_source_record",
        ),
        Index("ix_kb_provenance_source_record", "source", "source_record_id"),
        Index("ix_kb_provenance_advisory", "advisory_row_id"),
    )

    advisory_row_id: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("kb_advisories.id", ondelete="CASCADE"),
        nullable=False,
    )
    source: Mapped[str] = mapped_column(String(32), nullable=False)
    source_record_id: Mapped[str] = mapped_column(String(128), nullable=False)
    feed_key: Mapped[str] = mapped_column(String(96), nullable=False)
    source_url: Mapped[str] = mapped_column(String(512), nullable=False)
    source_license: Mapped[str | None] = mapped_column(String(128), nullable=True)
    payload_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    source_published_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    source_modified_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    fetched_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    raw_metadata: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, default=dict)


class KbSyncState(TimestampMixin, Base):
    """Conditional HTTP ETag/Last-Modified, cursor, and backoff state for KB sync feeds."""

    __tablename__ = "kb_sync_states"
    __table_args__ = (
        CheckConstraint(
            "status IN ('idle', 'running', 'completed', 'not_modified', 'skipped_inactive', 'failed')",
            name="ck_kb_sync_states_status_valid",
        ),
        Index("ix_kb_sync_states_source_status", "source", "status"),
    )

    feed_key: Mapped[str] = mapped_column(String(96), primary_key=True)
    source: Mapped[str] = mapped_column(String(32), nullable=False)
    scope: Mapped[str] = mapped_column(String(64), nullable=False, default="global")
    status: Mapped[str] = mapped_column(
        String(24), nullable=False, default=KbSyncStatus.IDLE.value
    )
    etag: Mapped[str | None] = mapped_column(String(256), nullable=True)
    last_modified: Mapped[str | None] = mapped_column(String(128), nullable=True)
    cursor: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, default=dict)
    last_sync_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_success_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    items_processed: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    items_upserted: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    records_malformed: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    records_duplicate: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    consecutive_failures: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    next_retry_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_error: Mapped[str | None] = mapped_column(Text, nullable=True)


class KbSyncAlert(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """Failure alert raised when a KB feed exceeds consecutive failure threshold."""

    __tablename__ = "kb_sync_alerts"
    __table_args__ = (
        CheckConstraint(
            "status IN ('open', 'acknowledged', 'resolved')",
            name="ck_kb_sync_alerts_status_valid",
        ),
        Index("ix_kb_sync_alerts_feed_status", "feed_key", "status"),
    )

    feed_key: Mapped[str] = mapped_column(String(96), nullable=False)
    source: Mapped[str] = mapped_column(String(32), nullable=False)
    status: Mapped[str] = mapped_column(
        String(24), nullable=False, default=KbAlertStatus.OPEN.value
    )
    consecutive_failures: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    message: Mapped[str] = mapped_column(Text, nullable=False)
    details: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, default=dict)
    first_triggered_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    last_triggered_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    acknowledged_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    acknowledged_by_user_id: Mapped[uuid.UUID | None] = mapped_column(
        PG_UUID(as_uuid=True), nullable=True
    )
    resolved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class KbIngestionConfig(TimestampMixin, Base):
    """Platform-wide configurable KB sync scope and storage-pruning settings."""

    __tablename__ = "kb_ingestion_configs"

    config_key: Mapped[str] = mapped_column(String(32), primary_key=True, default="default")
    auto_discover_from_inventory: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=True
    )
    enabled_sources: Mapped[list[str]] = mapped_column(JSONB, nullable=False, default=list)
    configured_ecosystems: Mapped[list[str]] = mapped_column(JSONB, nullable=False, default=list)
    configured_distros: Mapped[list[str]] = mapped_column(JSONB, nullable=False, default=list)
    prune_unused_ranges: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    epss_store_all: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    source_intervals_hours: Mapped[dict[str, int]] = mapped_column(
        JSONB, nullable=False, default=dict
    )
    updated_by_user_id: Mapped[uuid.UUID | None] = mapped_column(
        PG_UUID(as_uuid=True), nullable=True
    )


class TenantKbConfig(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """Strict tenant-scoped KB pinning configuration (protected by PostgreSQL RLS)."""

    __tablename__ = "tenant_kb_configs"
    __table_args__ = (
        UniqueConstraint("tenant_id", name="uq_tenant_kb_configs_tenant_id"),
        ForeignKeyConstraint(
            ["tenant_id", "updated_by_user_id"],
            ["users.tenant_id", "users.id"],
            name="fk_tenant_kb_configs_updated_by",
        ),
        Index("ix_tenant_kb_configs_tenant_id", "tenant_id"),
    )

    tenant_id: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("tenants.id", ondelete="CASCADE"),
        nullable=False,
    )
    pinned_ecosystems: Mapped[list[str]] = mapped_column(JSONB, nullable=False, default=list)
    pinned_distros: Mapped[list[str]] = mapped_column(JSONB, nullable=False, default=list)
    disabled_sources: Mapped[list[str]] = mapped_column(JSONB, nullable=False, default=list)
    updated_by_user_id: Mapped[uuid.UUID | None] = mapped_column(
        PG_UUID(as_uuid=True), nullable=True
    )
