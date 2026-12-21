from __future__ import annotations

from datetime import datetime
from typing import Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field


class AgentGroupScheduleResponse(BaseModel):
    owner_group_id: UUID
    group_name: str | None = None
    inventory_interval_seconds: int = Field(default=21600, ge=300, le=86400)
    snapshot_interval_hours: int = Field(default=24, ge=6, le=168)
    heartbeat_interval_seconds: int = Field(default=60, ge=30, le=900)
    jitter_percent: int = Field(default=15, ge=0, le=30)
    offline_threshold_seconds: int = Field(default=300, ge=60, le=3600)
    bulk_offline_min_count: int = Field(default=3, ge=2, le=500)
    bulk_offline_percent: int = Field(default=50, ge=10, le=100)
    enabled: bool = True
    config_version: int = 1
    is_custom: bool = False
    updated_at: datetime | None = None


class AgentGroupScheduleUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    inventory_interval_seconds: int = Field(default=21600, ge=300, le=86400)
    snapshot_interval_hours: int = Field(default=24, ge=6, le=168)
    heartbeat_interval_seconds: int = Field(default=60, ge=30, le=900)
    jitter_percent: int = Field(default=15, ge=0, le=30)
    offline_threshold_seconds: int = Field(default=300, ge=60, le=3600)
    bulk_offline_min_count: int = Field(default=3, ge=2, le=500)
    bulk_offline_percent: int = Field(default=50, ge=10, le=100)
    enabled: bool = True


class AgentGroupScheduleListResponse(BaseModel):
    items: list[AgentGroupScheduleResponse]
    total: int


class SignedScanNowDirective(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: str = Field(default="1.0")
    action: Literal["scan_now"] = "scan_now"
    collector_profile: Literal["readonly_default"] = "readonly_default"
    agent_id: UUID
    tenant_id: UUID
    owner_group_id: UUID
    nonce: str = Field(min_length=16, max_length=128)
    issued_at: datetime
    expires_at: datetime
    algorithm: Literal["ed25519"] = "ed25519"
    key_id: str = Field(min_length=4, max_length=64)
    signature: str = Field(min_length=64, max_length=256)


class AgentScanNowRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    ttl_seconds: int = Field(default=600, ge=60, le=3600)


class AgentScanNowResponse(BaseModel):
    id: UUID
    agent_id: UUID
    owner_group_id: UUID
    status: Literal["pending", "delivered", "consumed", "expired"]
    collector_profile: Literal["readonly_default"] = "readonly_default"
    nonce: str
    issued_at: datetime
    expires_at: datetime
    delivered_at: datetime | None = None
    consumed_at: datetime | None = None
    directive: SignedScanNowDirective


class BulkOfflineAlertItem(BaseModel):
    scope: Literal["tenant", "group"]
    group_id: UUID | None = None
    group_name: str | None = None
    offline_count: int
    total_count: int
    offline_pct: float
    threshold_count: int
    threshold_pct: int
    severity: Literal["high", "critical"]
    message: str
    affected_agent_ids: list[UUID] = Field(default_factory=list)


class UncoveredAssetItem(BaseModel):
    asset_id: UUID
    name: str
    owner_group_id: UUID
    environment: str
    criticality: int
    source: str
    last_inventory_at: datetime | None = None


class OfflineAgentSummaryItem(BaseModel):
    agent_id: UUID
    asset_id: UUID
    owner_group_id: UUID
    hostname: str
    version: str
    last_seen: datetime | None = None
    offline_seconds: int
    threshold_seconds: int


class OutdatedAgentItem(BaseModel):
    agent_id: UUID
    asset_id: UUID
    owner_group_id: UUID
    hostname: str
    current_version: str
    latest_version: str
    last_seen: datetime | None = None


class FailedCollectorItem(BaseModel):
    agent_id: UUID
    asset_id: UUID
    owner_group_id: UUID
    hostname: str
    collector: str
    error_code: str
    last_seen: datetime | None = None


class AgentOperationsCoverageResponse(BaseModel):
    total_assets: int
    assets_with_agent: int
    assets_without_agent: int
    coverage_pct: float
    active_agents: int
    offline_agents_count: int
    offline_threshold_seconds: int
    latest_agent_version: str | None = None
    outdated_agents_count: int
    failed_collectors_count: int
    uncovered_by_source: dict[str, int] = Field(default_factory=dict)
    uncovered_assets: list[UncoveredAssetItem] = Field(default_factory=list)
    offline_agents: list[OfflineAgentSummaryItem] = Field(default_factory=list)
    outdated_agents: list[OutdatedAgentItem] = Field(default_factory=list)
    failed_collectors: list[FailedCollectorItem] = Field(default_factory=list)
    bulk_offline_alerts: list[BulkOfflineAlertItem] = Field(default_factory=list)
    generated_at: datetime
