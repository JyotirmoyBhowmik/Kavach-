from __future__ import annotations

from datetime import datetime
from typing import Any
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field


class PlatformTenantCountsResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: UUID
    name: str
    slug: str
    is_active: bool
    status: str
    suspended_at: datetime | None = None
    suspended_reason: str | None = None
    deleted_at: datetime | None = None
    purge_after: datetime | None = None
    user_count: int = 0
    asset_count: int = 0
    agent_count: int = 0
    open_finding_count: int = 0
    created_at: datetime
    updated_at: datetime


class PlatformTenantListResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    items: list[PlatformTenantCountsResponse]
    total: int


class TenantSuspendRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    reason: str = Field(min_length=3, max_length=400)


class TenantReactivateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    reason: str | None = Field(default=None, max_length=400)


class ActAsStartRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    tenant_id: UUID
    reason: str = Field(min_length=3, max_length=500)
    read_only: bool = True


class ActAsSessionResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    acting_session_id: UUID
    acting_token: str
    target_tenant_id: UUID
    target_tenant_name: str
    target_tenant_slug: str
    reason: str
    read_only: bool
    expires_at: datetime
    expires_in: int
    actor_user_id: UUID
    actor_email: str


class ActAsStatusResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    is_acting: bool
    acting_session_id: UUID | None = None
    target_tenant_id: UUID | None = None
    target_tenant_name: str | None = None
    read_only: bool = True
    reason: str | None = None
    expires_at: datetime | None = None


class ActAsExitResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    ended: bool = True
    acting_session_id: UUID | None = None


class PlatformAuditLogEntry(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: UUID
    actor_user_id: UUID | None = None
    actor_email: str | None = None
    target_tenant_id: UUID | None = None
    acting_session_id: UUID | None = None
    action: str
    target_type: str
    target_id: str | None = None
    reason: str | None = None
    read_only: bool | None = None
    http_method: str | None = None
    http_path: str | None = None
    request_id: str | None = None
    ip_address: str | None = None
    outcome: str
    details: dict[str, Any] = Field(default_factory=dict)
    created_at: datetime


class PlatformAuditLogListResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    items: list[PlatformAuditLogEntry]
    total: int


class PlatformAlertEntry(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: UUID
    alert_type: str
    severity: str
    title: str
    detail: str
    actor_user_id: UUID | None = None
    actor_email: str | None = None
    target_tenant_id: UUID | None = None
    acting_session_id: UUID | None = None
    acknowledged_at: datetime | None = None
    acknowledged_by_user_id: UUID | None = None
    created_at: datetime


class PlatformAlertListResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    items: list[PlatformAlertEntry]
    total: int


class PlatformAlertAckResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: UUID
    acknowledged_at: datetime
    acknowledged_by_user_id: UUID


class PlatformTenantHealthResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    tenant_id: UUID
    tenant_name: str
    tenant_slug: str
    status: str
    is_active: bool
    deleted_at: datetime | None = None
    purge_after: datetime | None = None
    total_users: int = 0
    active_users: int = 0
    mfa_enrolled_users: int = 0
    mfa_coverage_percent: float = 0.0
    total_assets: int = 0
    active_agents: int = 0
    offline_agents: int = 0
    revoked_agents: int = 0
    connectors_total: int = 0
    connectors_error: int = 0
    open_findings: int = 0
    critical_high_findings: int = 0
    kev_findings: int = 0
    last_agent_checkin_at: datetime | None = None
    last_connector_sync_at: datetime | None = None
    last_export_at: datetime | None = None
    has_recent_export: bool = False
    evaluated_at: datetime
