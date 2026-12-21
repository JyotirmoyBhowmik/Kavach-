from __future__ import annotations

from datetime import date, datetime
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field

from app.models.reporting import ReportFormat, ReportType
from app.schemas.rating import RatingTrendPointResponse, ScopeRatingItemResponse


class SeverityCountItem(BaseModel):
    severity: str
    count: int = Field(ge=0)


class OpenFindingsBySeverityResponse(BaseModel):
    total_open: int = Field(ge=0)
    items: list[SeverityCountItem]
    cache_hit: bool = False
    generated_at: datetime


class MttrSeverityItem(BaseModel):
    severity: str
    resolved_count: int = Field(ge=0)
    avg_mttr_hours: float | None = None
    avg_mttr_days: float | None = None


class MttrBySeverityResponse(BaseModel):
    overall_resolved_count: int = Field(ge=0)
    overall_avg_mttr_hours: float | None = None
    overall_avg_mttr_days: float | None = None
    items: list[MttrSeverityItem]
    cache_hit: bool = False
    generated_at: datetime


class SlaComplianceResponse(BaseModel):
    total_evaluated: int = Field(ge=0)
    compliant_count: int = Field(ge=0)
    overdue_count: int = Field(ge=0)
    approaching_count: int = Field(ge=0)
    compliance_pct: float = Field(ge=0.0, le=100.0)
    cache_hit: bool = False
    generated_at: datetime


class ReopenRateResponse(BaseModel):
    ever_resolved_count: int = Field(ge=0)
    reopened_findings_count: int = Field(ge=0)
    total_reopened_events: int = Field(ge=0)
    reopen_rate_pct: float = Field(ge=0.0, le=100.0)
    cache_hit: bool = False
    generated_at: datetime


class AgentCoverageResponse(BaseModel):
    total_assets: int = Field(ge=0)
    assets_with_agent: int = Field(ge=0)
    assets_without_agent: int = Field(ge=0)
    active_agents: int = Field(ge=0)
    offline_agents: int = Field(ge=0)
    coverage_pct: float = Field(ge=0.0, le=100.0)
    cache_hit: bool = False
    generated_at: datetime


class RiskyAssetItem(BaseModel):
    asset_id: UUID
    asset_name: str
    environment: str
    criticality: int = Field(ge=1, le=5)
    internet_exposed: bool
    owner_group_id: UUID
    owner_group_name: str
    open_count: int = Field(ge=0)
    critical_high_count: int = Field(ge=0)
    kev_count: int = Field(ge=0)
    max_risk_score: float = Field(ge=0.0, le=100.0)
    avg_risk_score: float = Field(ge=0.0, le=100.0)
    aggregate_risk_score: float = Field(ge=0.0)
    rating_score: float | None = Field(default=None, ge=0.0, le=100.0)
    rating_grade: str | None = None


class TopRiskyAssetsResponse(BaseModel):
    items: list[RiskyAssetItem]
    cache_hit: bool = False
    generated_at: datetime


class TrendPoint(BaseModel):
    date: str
    new_count: int = Field(ge=0)
    closed_count: int = Field(ge=0)


class Trend90dResponse(BaseModel):
    days: int = Field(ge=1)
    total_new: int = Field(ge=0)
    total_closed: int = Field(ge=0)
    items: list[TrendPoint]
    cache_hit: bool = False
    generated_at: datetime


class OpenKevItem(BaseModel):
    finding_id: UUID
    asset_id: UUID
    asset_name: str
    cve_id: str | None = None
    title: str
    severity: str
    status: str
    risk_score: float = Field(ge=0.0, le=100.0)
    sla_due: datetime | None = None
    is_overdue: bool = False
    kev_due_date: date | None = None


class OpenKevResponse(BaseModel):
    total_open_kev: int = Field(ge=0)
    overdue_kev_count: int = Field(ge=0)
    items: list[OpenKevItem]
    cache_hit: bool = False
    generated_at: datetime


class GroupFindingsItem(BaseModel):
    group_id: UUID
    group_name: str
    open_count: int = Field(ge=0)
    critical_high_count: int = Field(ge=0)
    overdue_count: int = Field(ge=0)
    kev_count: int = Field(ge=0)
    avg_risk_score: float = Field(ge=0.0, le=100.0)
    rating_score: float | None = Field(default=None, ge=0.0, le=100.0)
    rating_grade: str | None = None


class FindingsByGroupResponse(BaseModel):
    items: list[GroupFindingsItem]
    cache_hit: bool = False
    generated_at: datetime


class SourceCoverageItem(BaseModel):
    source: str
    findings_count: int = Field(ge=0)
    open_count: int = Field(ge=0)
    assets_count: int = Field(ge=0)


class SourceCoverageResponse(BaseModel):
    total_assets: int = Field(ge=0)
    covered_assets: int = Field(ge=0)
    items: list[SourceCoverageItem]
    cache_hit: bool = False
    generated_at: datetime


class ConnectorHealthItem(BaseModel):
    connector_id: UUID
    name: str
    type: str
    status: str
    schedule: str
    consecutive_failures: int = Field(ge=0)
    last_success_at: datetime | None = None
    last_error: str | None = None
    open_alerts_count: int = Field(ge=0)


class CollectorHealthItem(BaseModel):
    collector_id: UUID
    name: str
    status: str
    last_heartbeat: datetime | None = None
    queue_depth: int = Field(ge=0)


class ConnectorHealthResponse(BaseModel):
    connectors_total: int = Field(ge=0)
    healthy_count: int = Field(ge=0)
    error_count: int = Field(ge=0)
    disabled_count: int = Field(ge=0)
    open_alerts_count: int = Field(ge=0)
    collectors_total: int = Field(ge=0)
    collectors_online: int = Field(ge=0)
    collectors_offline: int = Field(ge=0)
    connectors: list[ConnectorHealthItem]
    collectors: list[CollectorHealthItem]
    cache_hit: bool = False
    generated_at: datetime


class DashboardMetricsResponse(BaseModel):
    tenant_id: UUID
    scope_key: str
    generated_at: datetime
    cache_hit: bool = False
    open_findings_by_severity: OpenFindingsBySeverityResponse
    mttr_by_severity: MttrBySeverityResponse
    sla_compliance: SlaComplianceResponse
    top_risky_assets: list[RiskyAssetItem]
    trend_90d: Trend90dResponse
    open_kev_findings: OpenKevResponse
    findings_by_group: list[GroupFindingsItem]
    coverage_by_source: SourceCoverageResponse
    connector_health: ConnectorHealthResponse
    reopen_metrics: ReopenRateResponse
    agent_coverage: AgentCoverageResponse
    security_rating: ScopeRatingItemResponse | None = None
    rating_trend_90d: list[RatingTrendPointResponse] = Field(default_factory=list)


class ReportExportCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    report_type: ReportType = ReportType.EXECUTIVE
    format: ReportFormat = ReportFormat.PDF
    title: str | None = Field(default=None, max_length=160)


class ReportExportSummary(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    tenant_id: UUID
    requested_by_user_id: UUID
    report_type: str
    format: str
    title: str
    filename: str
    content_type: str
    size_bytes: int = Field(ge=0)
    sha256: str
    scope_key: str
    download_url: str
    expires_at: datetime
    created_at: datetime


class ReportExportListResponse(BaseModel):
    items: list[ReportExportSummary]
    total: int = Field(ge=0)


class ReportShareLinkRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    ttl_hours: int = Field(default=24, ge=1, le=168)
    recipient_email: str | None = Field(default=None, max_length=254)


class ReportShareLinkResponse(BaseModel):
    report_id: UUID
    report_kind: str
    download_url: str
    expires_at: datetime


class ReportEmailDeliverRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    recipients: list[str] = Field(min_length=1, max_length=25)
    ttl_hours: int = Field(default=24, ge=1, le=168)


class ReportEmailDeliveryItem(BaseModel):
    recipient: str
    status: str
    error_message: str | None = None
    expires_at: datetime


class ReportEmailDeliverResponse(BaseModel):
    report_id: UUID
    report_kind: str
    deliveries: list[ReportEmailDeliveryItem]
    sent_count: int = Field(ge=0)
    failed_count: int = Field(ge=0)

