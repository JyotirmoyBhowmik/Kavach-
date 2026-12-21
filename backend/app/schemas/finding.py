from __future__ import annotations

from datetime import date, datetime
from typing import Any, Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.models.remediation import ExceptionStatus, ExceptionType
from app.models.scan import FindingStatus, Severity
from app.schemas.enrichment import CvssMetricBreakdownItem, RiskScoreBreakdownResponse


class FindingSourceSummaryResponse(BaseModel):
    """Per-scanner evidence contributing to a canonical deduplicated finding."""

    id: UUID
    source: str
    source_finding_id: str
    state: str
    severity: str
    scanner_status: str | None = None
    source_score: float | None = None
    first_seen_at: datetime
    last_seen_at: datetime
    verified_fix_at: datetime | None = None


class FindingCommentCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    body: str = Field(min_length=1, max_length=4000)

    @field_validator("body")
    @classmethod
    def _strip_body(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("Comment body cannot be blank.")
        return cleaned


class FindingCommentResponse(BaseModel):
    id: UUID
    tenant_id: UUID
    finding_id: UUID
    author_user_id: UUID | None = None
    author_email: str
    body: str
    created_at: datetime
    updated_at: datetime


class FindingAttachmentResponse(BaseModel):
    id: UUID
    tenant_id: UUID
    finding_id: UUID
    uploaded_by_user_id: UUID | None = None
    uploaded_by_email: str
    filename: str
    content_type: str
    size_bytes: int
    sha256: str
    download_url: str
    created_at: datetime


class FindingActivityResponse(BaseModel):
    id: UUID
    tenant_id: UUID
    finding_id: UUID
    actor_user_id: UUID | None = None
    actor_email: str | None = None
    event_type: str
    from_status: str | None = None
    to_status: str | None = None
    summary: str
    details: dict[str, Any] = Field(default_factory=dict)
    created_at: datetime


class FindingVerificationResponse(BaseModel):
    id: UUID
    tenant_id: UUID
    finding_id: UUID
    asset_id: UUID
    method: str
    status: str
    target_summary: str
    scan_job_id: UUID | None = None
    agent_id: UUID | None = None
    triggered_by_user_id: UUID | None = None
    triggered_by_email: str | None = None
    scheduled_at: datetime
    completed_at: datetime | None = None
    evidence: dict[str, Any] = Field(default_factory=dict)
    created_at: datetime
    updated_at: datetime


class FindingExceptionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    exception_type: ExceptionType
    reason: str = Field(min_length=5, max_length=4000)
    expires_at: datetime

    @field_validator("reason")
    @classmethod
    def _clean_reason(cls, value: str) -> str:
        cleaned = value.strip()
        if len(cleaned) < 5:
            raise ValueError("Exception reason must be at least 5 characters.")
        return cleaned


class FindingExceptionDecisionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    decision: Literal["approve", "reject"]
    note: str | None = Field(default=None, max_length=2000)


class FindingExceptionResponse(BaseModel):
    id: UUID
    tenant_id: UUID
    finding_id: UUID
    exception_type: ExceptionType
    status: ExceptionStatus
    reason: str
    requested_by_user_id: UUID
    requested_by_email: str
    approved_by_user_id: UUID | None = None
    approved_by_email: str | None = None
    decision_note: str | None = None
    decided_at: datetime | None = None
    expires_at: datetime
    expired_reopened_at: datetime | None = None
    created_at: datetime
    updated_at: datetime


class FindingTransitionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    status: FindingStatus
    note: str | None = Field(default=None, max_length=2000)


class FindingAssignRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    assigned_to_user_id: UUID | None = None
    assigned_to_group_id: UUID | None = None
    note: str | None = Field(default=None, max_length=2000)


class FindingBulkActionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    finding_ids: list[UUID] = Field(min_length=1, max_length=100)
    action: Literal["transition", "assign"]
    status: FindingStatus | None = None
    assigned_to_user_id: UUID | None = None
    assigned_to_group_id: UUID | None = None
    note: str | None = Field(default=None, max_length=2000)


class FindingBulkActionItemResult(BaseModel):
    finding_id: UUID
    success: bool
    status: str | None = None
    error: str | None = None


class FindingBulkActionResponse(BaseModel):
    action: str
    requested_count: int
    succeeded_count: int
    failed_count: int
    results: list[FindingBulkActionItemResult]


class FindingListItemResponse(BaseModel):
    id: UUID
    tenant_id: UUID
    asset_id: UUID
    asset_name: str
    asset_environment: str
    asset_criticality: int
    internet_exposed: bool
    owner_group_id: UUID
    vulnerability_id: UUID
    external_id: str
    cve_id: str | None = None
    title: str
    severity: Severity
    status: FindingStatus
    scanner: str
    seen_sources: list[str] = Field(default_factory=list)
    seen_by_label: str
    has_source_conflict: bool = False
    conflict_summary: str | None = None
    risk_score: float = 0.0
    risk_tier: str = "low"
    sla_due: datetime | None = None
    sla_status: str = "none"
    is_overdue: bool = False
    hours_remaining: float | None = None
    assigned_to_user_id: UUID | None = None
    assigned_to_email: str | None = None
    assigned_to_group_id: UUID | None = None
    assigned_to_group_name: str | None = None
    assigned_at: datetime | None = None
    fixed_at: datetime | None = None
    verified_at: datetime | None = None
    first_seen_at: datetime
    last_seen_at: datetime
    last_inventory_at: datetime | None = None
    reopened_count: int = 0
    port: int | None = None
    protocol: str | None = None
    location: str | None = None
    is_kev: bool = False
    epss_score: float | None = None
    cvss_score: float | None = None
    cvss_source: str | None = None
    cvss_status: str = "pending"
    cvss_display: str = "CVSS pending"
    distro_severity: str | None = None
    distro_severity_source: str | None = None
    comments_count: int = 0
    attachments_count: int = 0
    pending_exceptions_count: int = 0
    allowed_transitions: list[str] = Field(default_factory=list)
    match_confidence: str | None = None
    fix_status: str = "no_fix_available"
    mitigation_guidance: str | None = None
    match_evidence: dict[str, Any] | None = None
    vex_suppression_id: UUID | None = None
    verification_status: str = "none"
    verification_method: str | None = None
    verification_scheduled_at: datetime | None = None
    verification_completed_at: datetime | None = None
    verification_scan_job_id: UUID | None = None
    verification_evidence: dict[str, Any] | None = None
    created_at: datetime
    updated_at: datetime


class FindingListResponse(BaseModel):
    items: list[FindingListItemResponse]
    total: int
    overdue_count: int = 0
    approaching_count: int = 0
    by_status: dict[str, int] = Field(default_factory=dict)


class FindingDetailResponse(FindingListItemResponse):
    vulnerability_description: str | None = None
    cvss_vector: str | None = None
    cvss_version: str | None = None
    cvss_retrieved_at: datetime | None = None
    cvss_mismatch: bool = False
    cvss_calculated_score: float | None = None
    cvss_v4_score: float | None = None
    cvss_v4_vector: str | None = None
    cvss_breakdown: list[CvssMetricBreakdownItem] = Field(default_factory=list)
    cwe: str | None = None
    references: list[str] = Field(default_factory=list)
    kev_due_date: date | None = None
    evidence: str | None = None
    match_explanation: str | None = None
    match_evidence: dict[str, Any] | None = None
    risk_breakdown: RiskScoreBreakdownResponse | None = None
    sources: list[FindingSourceSummaryResponse] = Field(default_factory=list)
    comments: list[FindingCommentResponse] = Field(default_factory=list)
    attachments: list[FindingAttachmentResponse] = Field(default_factory=list)
    exceptions: list[FindingExceptionResponse] = Field(default_factory=list)
    activities: list[FindingActivityResponse] = Field(default_factory=list)
    verifications: list[FindingVerificationResponse] = Field(default_factory=list)
    can_comment: bool = False
    can_assign: bool = False
    can_request_exception: bool = False
    can_decide_exception: bool = False


class TenantSlaPolicyResponse(BaseModel):
    tenant_id: UUID
    critical_days: int
    high_days: int
    medium_days: int
    low_days: int
    info_days: int
    approaching_threshold_hours: int
    kev_sla_override: bool
    is_custom: bool = False
    updated_at: datetime | None = None


class TenantSlaPolicyUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    critical_days: int = Field(default=7, ge=1, le=365)
    high_days: int = Field(default=30, ge=1, le=365)
    medium_days: int = Field(default=90, ge=1, le=730)
    low_days: int = Field(default=180, ge=1, le=730)
    info_days: int = Field(default=365, ge=1, le=1095)
    approaching_threshold_hours: int = Field(default=48, ge=1, le=336)
    kev_sla_override: bool = True


class FindingSavedFilterCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1, max_length=80)
    is_shared: bool = False
    filters: dict[str, Any] = Field(default_factory=dict)

    @field_validator("name")
    @classmethod
    def _clean_name(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("Saved filter name cannot be blank.")
        return cleaned


class FindingSavedFilterResponse(BaseModel):
    id: UUID
    tenant_id: UUID
    owner_user_id: UUID
    name: str
    is_shared: bool
    filters: dict[str, Any] = Field(default_factory=dict)
    created_at: datetime
    updated_at: datetime


class FindingSavedFilterListResponse(BaseModel):
    items: list[FindingSavedFilterResponse]
    total: int


class InAppNotificationResponse(BaseModel):
    id: UUID
    tenant_id: UUID
    user_id: UUID | None = None
    finding_id: UUID | None = None
    event_type: str
    title: str
    body: str
    severity: str
    read_at: datetime | None = None
    details: dict[str, Any] = Field(default_factory=dict)
    created_at: datetime


class InAppNotificationListResponse(BaseModel):
    items: list[InAppNotificationResponse]
    total: int
    unread_count: int


class NotificationReadResponse(BaseModel):
    updated_count: int


class TenantNotificationChannelResponse(BaseModel):
    tenant_id: UUID
    in_app_enabled: bool = True
    email_enabled: bool = True
    slack_enabled: bool = False
    slack_webhook_configured: bool = False
    slack_webhook_masked: str | None = None
    slack_channel_label: str | None = None
    notify_on_assignment: bool = True
    notify_on_sla_approaching: bool = True
    notify_on_sla_breach: bool = True
    notify_on_exception_expiry: bool = True
    updated_at: datetime | None = None


class TenantNotificationChannelUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    in_app_enabled: bool = True
    email_enabled: bool = True
    slack_enabled: bool = False
    slack_webhook_url: str | None = Field(default=None, max_length=512)
    clear_slack_webhook: bool = False
    slack_channel_label: str | None = Field(default=None, max_length=120)
    notify_on_assignment: bool = True
    notify_on_sla_approaching: bool = True
    notify_on_sla_breach: bool = True
    notify_on_exception_expiry: bool = True


class NotificationSlackTestResponse(BaseModel):
    delivered: bool
    status: str
    message: str


class RemediationSweepSummaryResponse(BaseModel):
    tenants_swept: int = 0
    expired_exceptions_reopened: int = 0
    sla_approaching_notified: int = 0
    sla_breached_notified: int = 0
