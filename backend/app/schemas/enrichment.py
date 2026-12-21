from __future__ import annotations

from datetime import date, datetime
from typing import Any
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, model_validator

from app.models.scan import EnrichmentFeed, EnrichmentSyncStatus, FindingStatus, Severity


class RiskFactorBreakdownResponse(BaseModel):
    """Single factor contribution in a finding's 0-100 composite risk score."""

    factor: str
    label: str
    raw_value: str
    normalized_score: float
    weight: float
    effective_weight_pct: float
    contribution: float
    available: bool
    excluded: bool = False
    explanation: str


class CvssMetricBreakdownItem(BaseModel):
    """Single parsed metric from a CVSS v3.x or v4.0 vector string."""

    metric: str
    label: str
    code: str
    value: str


class VendorScoreBadge(BaseModel):
    """Normalized vendor-specific threat score (Tenable VPR, AWS Inspector, CrowdStrike ExPRT)."""

    source: str
    label: str
    raw_value: str
    normalized_score: float


class RiskScoreBreakdownResponse(BaseModel):
    """Full 0-100 risk score with per-factor breakdown and vendor score provenance."""

    score: float
    tier: str
    factors: list[RiskFactorBreakdownResponse] = Field(default_factory=list)
    vendor_scores: list[VendorScoreBadge] = Field(default_factory=list)


class TenantRiskScoringConfigResponse(BaseModel):
    """Tenant-scoped risk scoring weights and SLA thresholds."""

    tenant_id: UUID
    cvss_weight: float
    epss_weight: float
    kev_weight: float
    vendor_score_weight: float
    asset_criticality_weight: float
    internet_exposure_weight: float
    sla_critical_days: int
    sla_high_days: int
    sla_medium_days: int
    sla_low_days: int
    kev_sla_override: bool
    is_custom: bool
    updated_at: datetime | None = None
    recomputed_findings_count: int = 0


class TenantRiskScoringConfigUpdateRequest(BaseModel):
    """Admin-only update payload for tenant risk scoring weights and SLA thresholds."""

    model_config = ConfigDict(extra="forbid")

    cvss_weight: float = Field(ge=0.0, le=100.0)
    epss_weight: float = Field(ge=0.0, le=100.0)
    kev_weight: float = Field(ge=0.0, le=100.0)
    vendor_score_weight: float = Field(ge=0.0, le=100.0)
    asset_criticality_weight: float = Field(ge=0.0, le=100.0)
    internet_exposure_weight: float = Field(ge=0.0, le=100.0)
    sla_critical_days: int = Field(default=7, ge=1, le=365)
    sla_high_days: int = Field(default=14, ge=1, le=365)
    sla_medium_days: int = Field(default=30, ge=1, le=365)
    sla_low_days: int = Field(default=90, ge=1, le=730)
    kev_sla_override: bool = True

    @model_validator(mode="after")
    def _validate_positive_total(self) -> TenantRiskScoringConfigUpdateRequest:
        total = (
            self.cvss_weight
            + self.epss_weight
            + self.kev_weight
            + self.vendor_score_weight
            + self.asset_criticality_weight
            + self.internet_exposure_weight
        )
        if total <= 0:
            raise ValueError("At least one risk scoring weight must be greater than zero.")
        return self


class VulnerabilityAffectedFindingResponse(BaseModel):
    """Affected asset finding attached to a vulnerability, including its computed risk breakdown & SLA."""

    finding_id: UUID
    asset_id: UUID
    asset_name: str
    asset_environment: str
    asset_criticality: int
    internet_exposed: bool
    owner_group_id: UUID
    status: FindingStatus
    severity: Severity
    risk_score: float
    risk_tier: str
    risk_breakdown: RiskScoreBreakdownResponse
    sla_due: datetime | None = None
    sla_overdue: bool = False
    seen_sources: list[str] = Field(default_factory=list)
    seen_by_label: str
    has_source_conflict: bool = False
    conflict_summary: str | None = None
    first_seen_at: datetime
    last_seen_at: datetime


class VulnerabilityCatalogItemResponse(BaseModel):
    """Summary row for the tenant vulnerability catalog list."""

    id: UUID
    tenant_id: UUID
    external_id: str
    cve_id: str | None = None
    title: str
    severity: Severity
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
    kev_due_date: date | None = None
    affected_findings_count: int = 0
    open_findings_count: int = 0
    max_risk_score: float = 0.0
    max_risk_tier: str = "low"
    earliest_sla_due: datetime | None = None
    enriched_at: datetime | None = None
    updated_at: datetime


class VulnerabilityCatalogListResponse(BaseModel):
    items: list[VulnerabilityCatalogItemResponse]
    total: int
    kev_count: int


class VulnerabilityDetailResponse(BaseModel):
    """Complete vulnerability detail view with NVD/KEV/EPSS enrichment and per-finding risk score breakdowns."""

    id: UUID
    tenant_id: UUID
    external_id: str
    cve_id: str | None = None
    title: str
    description: str | None = None
    severity: Severity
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
    cvss_breakdown: list[CvssMetricBreakdownItem] = Field(default_factory=list)
    distro_severity: str | None = None
    distro_severity_source: str | None = None
    cwe: str | None = None
    epss_score: float | None = None
    epss_percentile: float | None = None
    is_kev: bool = False
    kev_due_date: date | None = None
    kev_date_added: date | None = None
    kev_ransomware_use: str | None = None
    nvd_published_at: datetime | None = None
    nvd_last_modified_at: datetime | None = None
    enriched_at: datetime | None = None
    remediation: str | None = None
    references: list[str] = Field(default_factory=list)
    max_risk_score: float = 0.0
    max_risk_tier: str = "low"
    affected_findings: list[VulnerabilityAffectedFindingResponse] = Field(default_factory=list)
    scoring_config: TenantRiskScoringConfigResponse


class EnrichmentFeedStateResponse(BaseModel):
    """Last-sync status and cursor metadata for a threat-intelligence enrichment feed."""

    feed_name: EnrichmentFeed
    status: EnrichmentSyncStatus
    last_sync_at: datetime | None = None
    last_success_at: datetime | None = None
    items_synced: int = 0
    findings_recomputed: int = 0
    consecutive_failures: int = 0
    next_retry_at: datetime | None = None
    last_error: str | None = None
    cursor: dict[str, Any] | None = None


class EnrichmentSyncTriggerRequest(BaseModel):
    """Optional feed filter when manually triggering enrichment sync."""

    model_config = ConfigDict(extra="forbid")

    feeds: list[EnrichmentFeed] | None = None
    force: bool = True


class EnrichmentSyncStepResult(BaseModel):
    """Outcome of one scheduled or manual enrichment feed sync step."""

    feed_name: EnrichmentFeed
    status: str
    skipped_locked: bool = False
    not_modified: bool = False
    cves_enriched: int = 0
    vulnerabilities_updated: int = 0
    findings_recomputed: int = 0
    error_summary: str | None = None
    last_sync_at: datetime | None = None
