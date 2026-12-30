"""Pydantic v2 request and response contracts for agentless network and container scanning."""

from __future__ import annotations

from datetime import datetime
from typing import Any
from uuid import UUID

from pydantic import BaseModel, Field

from app.models.agentless import AgentlessEngine, ScanJobStatus, ScanScopeStatus


class ScanWindowConfig(BaseModel):
    """Approved UTC schedule window for agentless scanning."""

    always_open: bool = True
    allowed_days: list[int] = Field(
        default_factory=lambda: [0, 1, 2, 3, 4, 5, 6],
        description="ISO weekday integers (0=Mon .. 6=Sun) in UTC.",
    )
    start_utc_hhmm: str = Field(default="00:00", pattern=r"^\d{2}:\d{2}$")
    end_utc_hhmm: str = Field(default="23:59", pattern=r"^\d{2}:\d{2}$")


class ScanTargetsPayload(BaseModel):
    """Authorized or requested scan targets."""

    cidrs: list[str] = Field(default_factory=list, max_length=100)
    hostnames: list[str] = Field(default_factory=list, max_length=200)
    container_images: list[str] = Field(default_factory=list, max_length=100)
    filesystem_paths: list[str] = Field(default_factory=list, max_length=50)


class ScanScopeCreateRequest(BaseModel):
    """Create a pending scan scope awaiting tenant_admin approval and statement of authorization."""

    name: str = Field(min_length=2, max_length=120)
    owner_group_id: UUID
    description: str | None = Field(default=None, max_length=1000)
    cidrs: list[str] = Field(default_factory=list, max_length=100)
    hostnames: list[str] = Field(default_factory=list, max_length=200)
    container_images: list[str] = Field(default_factory=list, max_length=100)
    filesystem_paths: list[str] = Field(default_factory=list, max_length=50)
    allowlist_cidrs: list[str] = Field(default_factory=list, max_length=100)
    denylist_cidrs: list[str] = Field(default_factory=list, max_length=100)
    allowlist_hostnames: list[str] = Field(default_factory=list, max_length=200)
    denylist_hostnames: list[str] = Field(default_factory=list, max_length=200)
    allow_public_targets: bool = False
    public_ownership_attestation: str | None = Field(default=None, max_length=1000)
    allowed_engines: list[AgentlessEngine] = Field(
        default_factory=lambda: [
            AgentlessEngine.NMAP,
            AgentlessEngine.NUCLEI,
            AgentlessEngine.TRIVY,
        ],
        min_length=1,
    )
    allow_intrusive_nuclei: bool = False
    max_rate_limit_rps: int = Field(default=25, ge=1, le=1000)
    max_concurrency: int = Field(default=5, ge=1, le=100)
    scan_window: ScanWindowConfig = Field(default_factory=ScanWindowConfig)


class ScanScopeApproveRequest(BaseModel):
    """Tenant-admin approval payload requiring an explicit Statement of Authorization."""

    authorization_statement: str = Field(min_length=12, max_length=2000)
    allow_intrusive_nuclei: bool | None = None


class ScanScopeRejectRequest(BaseModel):
    """Tenant-admin rejection or revocation payload."""

    reason: str = Field(min_length=4, max_length=1000)


class ScanScopeResponse(BaseModel):
    id: UUID
    tenant_id: UUID
    owner_group_id: UUID
    name: str
    description: str | None = None
    cidrs: list[str] = Field(default_factory=list)
    hostnames: list[str] = Field(default_factory=list)
    container_images: list[str] = Field(default_factory=list)
    filesystem_paths: list[str] = Field(default_factory=list)
    allowlist_cidrs: list[str] = Field(default_factory=list)
    denylist_cidrs: list[str] = Field(default_factory=list)
    allowlist_hostnames: list[str] = Field(default_factory=list)
    denylist_hostnames: list[str] = Field(default_factory=list)
    allow_public_targets: bool = False
    public_ownership_attestation: str | None = None
    allowed_engines: list[AgentlessEngine] = Field(default_factory=list)
    allow_intrusive_nuclei: bool = False
    max_rate_limit_rps: int
    max_concurrency: int
    scan_window: dict[str, Any] = Field(default_factory=dict)
    status: ScanScopeStatus
    authorization_statement: str | None = None
    created_by_email: str | None = None
    approved_by_email: str | None = None
    approved_at: datetime | None = None
    rejection_reason: str | None = None
    revoked_at: datetime | None = None
    created_at: datetime
    updated_at: datetime


class ScanScopeListResponse(BaseModel):
    items: list[ScanScopeResponse]
    total: int


class KillSwitchToggleRequest(BaseModel):
    active: bool
    reason: str | None = Field(default=None, max_length=1000)


class TenantDenylistUpdateRequest(BaseModel):
    default_denylist_cidrs: list[str] = Field(default_factory=list, max_length=100)
    default_denylist_hostnames: list[str] = Field(default_factory=list, max_length=100)


class ScanControlStatusResponse(BaseModel):
    tenant_id: UUID
    global_kill_switch: bool = False
    global_kill_switch_reason: str | None = None
    global_kill_switch_activated_at: datetime | None = None
    tenant_kill_switch: bool = False
    tenant_kill_switch_reason: str | None = None
    tenant_kill_switch_activated_at: datetime | None = None
    effective_kill_switch: bool = False
    default_denylist_cidrs: list[str] = Field(default_factory=list)
    default_denylist_hostnames: list[str] = Field(default_factory=list)
    always_forbidden_cidrs: list[str] = Field(default_factory=list)


class ScanScheduleCreateRequest(BaseModel):
    name: str = Field(min_length=2, max_length=120)
    scope_id: UUID
    collector_id: UUID
    engine: AgentlessEngine
    targets: ScanTargetsPayload
    options: dict[str, Any] = Field(default_factory=dict)
    allow_intrusive: bool = False
    interval_minutes: int = Field(default=1440, ge=15, le=43200)
    rate_limit_rps: int = Field(default=20, ge=1, le=1000)
    concurrency: int = Field(default=5, ge=1, le=100)
    enabled: bool = True


class ScanScheduleToggleRequest(BaseModel):
    enabled: bool


class ScanScheduleResponse(BaseModel):
    id: UUID
    tenant_id: UUID
    scope_id: UUID
    collector_id: UUID
    name: str
    engine: AgentlessEngine
    targets: dict[str, Any] = Field(default_factory=dict)
    options: dict[str, Any] = Field(default_factory=dict)
    allow_intrusive: bool = False
    interval_minutes: int
    rate_limit_rps: int
    concurrency: int
    enabled: bool
    next_run_at: datetime | None = None
    last_run_at: datetime | None = None
    created_at: datetime
    updated_at: datetime


class ScanScheduleListResponse(BaseModel):
    items: list[ScanScheduleResponse]
    total: int


class ScanJobTriggerRequest(BaseModel):
    scope_id: UUID
    collector_id: UUID
    engine: AgentlessEngine
    targets: ScanTargetsPayload
    options: dict[str, Any] = Field(default_factory=dict)
    allow_intrusive: bool = False
    rate_limit_rps: int = Field(default=20, ge=1, le=1000)
    concurrency: int = Field(default=5, ge=1, le=100)


class ScanJobResponse(BaseModel):
    id: UUID
    tenant_id: UUID
    scope_id: UUID
    collector_id: UUID
    schedule_id: UUID | None = None
    engine: AgentlessEngine
    targets: dict[str, Any] = Field(default_factory=dict)
    options: dict[str, Any] = Field(default_factory=dict)
    allow_intrusive: bool = False
    rate_limit_rps: int
    concurrency: int
    status: ScanJobStatus
    job_nonce: str
    issued_at: datetime
    expires_at: datetime
    signed_envelope: dict[str, Any] = Field(default_factory=dict)
    dispatched_at: datetime | None = None
    started_at: datetime | None = None
    completed_at: datetime | None = None
    rejection_reason: str | None = None
    error_message: str | None = None
    findings_count: int = 0
    scan_id: UUID | None = None
    requested_by_email: str | None = None
    created_at: datetime
    updated_at: datetime


class ScanJobListResponse(BaseModel):
    items: list[ScanJobResponse]
    total: int


class CollectorPollJobsResponse(BaseModel):
    """Signed scan-job batch returned to an authenticated private-network collector."""

    collector_id: UUID
    tenant_id: UUID
    kill_switch_active: bool = False
    kill_switch_reason: str | None = None
    server_time: datetime
    jobs: list[dict[str, Any]] = Field(default_factory=list)


class CollectorJobResultRequest(BaseModel):
    """Signed execution outcome or collector-side rejection reported for a dispatched scan job."""

    status: ScanJobStatus  # completed | failed | rejected
    output_format: str | None = Field(
        default=None, max_length=32
    )  # nmap_xml | nuclei_jsonl | trivy_json
    content_base64: str | None = None
    rejection_reason: str | None = Field(default=None, max_length=1000)
    error_message: str | None = Field(default=None, max_length=2000)


class CollectorJobResultResponse(BaseModel):
    job_id: UUID
    status: ScanJobStatus
    scan_id: UUID | None = None
    findings_count: int = 0
    new_count: int = 0
    updated_count: int = 0
    reopened_count: int = 0
    failed_count: int = 0
    received_at: datetime
