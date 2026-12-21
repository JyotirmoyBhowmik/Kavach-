from __future__ import annotations

from datetime import date, datetime
from typing import Any
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field

from app.models.knowledge_base import (
    KbAlertStatus,
    KbPackageStatus,
    KbRangeType,
    KbSource,
    KbSyncStatus,
)


class KbAffectedPackageResponse(BaseModel):
    """Normalized affected package range and remediation fix version."""

    id: UUID
    ecosystem: str
    distro: str | None = None
    package_name: str
    package_arch: str | None = None
    range_type: KbRangeType
    introduced_version: str | None = None
    fixed_version: str | None = None
    last_affected_version: str | None = None
    status: KbPackageStatus
    kb_article_ids: list[str] = Field(default_factory=list)
    target_products: list[str] = Field(default_factory=list)


class KbProvenanceResponse(BaseModel):
    """Provenance record linking an advisory back to an upstream source feed."""

    id: UUID
    source: KbSource
    source_record_id: str
    feed_key: str
    source_url: str
    source_license: str | None = None
    payload_sha256: str
    source_published_at: datetime | None = None
    source_modified_at: datetime | None = None
    fetched_at: datetime


class KbAdvisorySummaryResponse(BaseModel):
    """Compact normalized advisory item for KB catalog listing & search."""

    id: UUID
    advisory_id: str
    aliases: list[str] = Field(default_factory=list)
    cve_ids: list[str] = Field(default_factory=list)
    title: str
    summary: str | None = None
    severity: str
    cvss_score: float | None = None
    cvss_vector: str | None = None
    cvss_version: str | None = None
    cvss_source: str | None = None
    cvss_retrieved_at: datetime | None = None
    cvss_status: str = "pending"
    cvss_display: str = "CVSS pending"
    cvss_mismatch: bool = False
    cvss_calculated_score: float | None = None
    cvss_v4_score: float | None = None
    cvss_v4_vector: str | None = None
    distro_severity: str | None = None
    distro_severity_source: str | None = None
    cwe: str | None = None
    epss_score: float | None = None
    epss_percentile: float | None = None
    is_kev: bool = False
    kev_date_added: date | None = None
    kev_due_date: date | None = None
    kev_ransomware_use: str | None = None
    published_at: datetime | None = None
    modified_at: datetime | None = None
    source: str
    references: list[str] = Field(default_factory=list)
    affected_range_count: int = 0
    provenance_sources: list[str] = Field(default_factory=list)


class KbAdvisoryDetailResponse(KbAdvisorySummaryResponse):
    """Full normalized advisory including affected package ranges and per-source provenance."""

    affected_packages: list[KbAffectedPackageResponse] = Field(default_factory=list)
    provenance: list[KbProvenanceResponse] = Field(default_factory=list)


class KbAdvisoryListResponse(BaseModel):
    """Paginated normalized KB advisory search response."""

    items: list[KbAdvisorySummaryResponse]
    total: int


class KbSyncStateResponse(BaseModel):
    """Conditional HTTP & backoff sync state for a single KB feed/scope."""

    feed_key: str
    source: str
    scope: str
    status: KbSyncStatus
    etag: str | None = None
    last_modified: str | None = None
    cursor: dict[str, Any] = Field(default_factory=dict)
    last_sync_at: datetime | None = None
    last_success_at: datetime | None = None
    items_processed: int = 0
    items_upserted: int = 0
    records_malformed: int = 0
    records_duplicate: int = 0
    consecutive_failures: int = 0
    next_retry_at: datetime | None = None
    last_error: str | None = None


class KbSyncAlertResponse(BaseModel):
    """Alert generated when a KB feed hits repeated consecutive sync failures."""

    id: UUID
    feed_key: str
    source: str
    status: KbAlertStatus
    consecutive_failures: int
    message: str
    details: dict[str, Any] = Field(default_factory=dict)
    first_triggered_at: datetime
    last_triggered_at: datetime
    acknowledged_at: datetime | None = None
    acknowledged_by_user_id: UUID | None = None
    resolved_at: datetime | None = None


class KbSyncAlertListResponse(BaseModel):
    """List of KB sync failure alerts."""

    items: list[KbSyncAlertResponse]
    total: int
    open_count: int


class KbEffectiveScopeResponse(BaseModel):
    """Computed minimal active ecosystems and distros selected for KB storage."""

    enabled_sources: list[str] = Field(default_factory=list)
    osv_ecosystems: list[str] = Field(default_factory=list)
    normalized_ecosystems: list[str] = Field(default_factory=list)
    active_distros: list[str] = Field(default_factory=list)
    debian_codenames: list[str] = Field(default_factory=list)
    ubuntu_codenames: list[str] = Field(default_factory=list)
    redhat_majors: list[str] = Field(default_factory=list)
    rocky_majors: list[str] = Field(default_factory=list)
    alpine_branches: list[str] = Field(default_factory=list)
    windows_enabled: bool = False


class KbIngestionConfigResponse(BaseModel):
    """Configurable platform KB sync and storage-pruning policy alongside active scope."""

    auto_discover_from_inventory: bool = True
    enabled_sources: list[str] = Field(default_factory=list)
    configured_ecosystems: list[str] = Field(default_factory=list)
    configured_distros: list[str] = Field(default_factory=list)
    prune_unused_ranges: bool = True
    epss_store_all: bool = False
    source_intervals_hours: dict[str, int] = Field(default_factory=dict)
    effective_scope: KbEffectiveScopeResponse


class KbIngestionConfigUpdateRequest(BaseModel):
    """Update request for platform KB sync configuration (admin only)."""

    model_config = ConfigDict(extra="forbid")

    auto_discover_from_inventory: bool = True
    enabled_sources: list[KbSource] = Field(min_length=1, max_length=20)
    configured_ecosystems: list[str] = Field(default_factory=list, max_length=100)
    configured_distros: list[str] = Field(default_factory=list, max_length=100)
    prune_unused_ranges: bool = True
    epss_store_all: bool = False
    source_intervals_hours: dict[str, int] = Field(default_factory=dict)


class TenantKbConfigResponse(BaseModel):
    """Tenant-level pinned ecosystems/distros for targeted KB ingestion."""

    tenant_id: UUID
    pinned_ecosystems: list[str] = Field(default_factory=list)
    pinned_distros: list[str] = Field(default_factory=list)
    disabled_sources: list[str] = Field(default_factory=list)
    updated_at: datetime | None = None


class TenantKbConfigUpdateRequest(BaseModel):
    """Update request for a tenant's pinned KB ecosystems/distros."""

    model_config = ConfigDict(extra="forbid")

    pinned_ecosystems: list[str] = Field(default_factory=list, max_length=64)
    pinned_distros: list[str] = Field(default_factory=list, max_length=64)
    disabled_sources: list[KbSource] = Field(default_factory=list, max_length=16)


class KbSyncStepResult(BaseModel):
    """Outcome of syncing one KB feed/scope target."""

    feed_key: str
    source: str
    scope: str
    status: KbSyncStatus
    not_modified: bool = False
    items_processed: int = 0
    items_upserted: int = 0
    records_malformed: int = 0
    records_duplicate: int = 0
    ranges_pruned: int = 0
    alert_raised: bool = False
    next_retry_at: datetime | None = None
    error_message: str | None = None


class KbSyncTriggerRequest(BaseModel):
    """Optional overrides for triggering an on-demand KB feed sync."""

    model_config = ConfigDict(extra="forbid")

    sources: list[KbSource] | None = None
    force: bool = False
    prune_unused: bool = True
