from __future__ import annotations

import ipaddress
from datetime import datetime
from typing import Any, Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.models.agent import AgentReleaseChannel, AgentStatus, PackageEcosystem
from app.schemas.agent_inventory import (
    HEX64_PATTERN,
    SCHEMA_V1_PATTERN,
    AgentConfigCheckItem,
    AgentInventoryDeltaPayload,
    AgentInventoryIngestResponse,
    AgentInventorySnapshotPayload,
    AgentListeningPortItem,
    AgentPackageItem,
    AgentServiceItem,
    AssetAgentInventoryResponse,
    AssetConfigResultResponse,
    AssetInventorySnapshotSummary,
    AssetListeningPortResponse,
    AssetPackageResponse,
    CloudIdentityInfo,
    ConfigCheckSectionDiff,
    IdentitySignals,
    KernelBuildInfo,
    OSInfo,
    PackageSectionDiff,
    PortSectionDiff,
    ServiceSectionDiff,
)
from app.schemas.agent_operations import BulkOfflineAlertItem, SignedScanNowDirective

__all__ = [
    "AgentCollectorErrorItem",
    "AgentConfigCheckItem",
    "AgentEnrollRequest",
    "AgentEnrollResponse",
    "AgentHeartbeatHealth",
    "AgentHeartbeatRequest",
    "AgentHeartbeatResponse",
    "AgentHeartbeatResourceUse",
    "AgentHeartbeatUpdateStatus",
    "AgentInventoryDeltaPayload",
    "AgentInventoryIngestResponse",
    "AgentInventorySnapshotPayload",
    "AgentListResponse",
    "AgentListeningPortItem",
    "AgentOfflineAlert",
    "AgentOfflineAlertListResponse",
    "AgentPackageItem",
    "AgentPolicyConfig",
    "AgentReleaseArtifact",
    "AgentReleaseCreateRequest",
    "AgentReleaseHaltRequest",
    "AgentReleaseListResponse",
    "AgentReleaseResponse",
    "AgentReleaseUpdateRequest",
    "AgentResourceLimitsConfig",
    "AgentRevokeRequest",
    "AgentRotateRequest",
    "AgentRotateResponse",
    "AgentScheduleConfig",
    "AgentServiceItem",
    "AgentSummaryResponse",
    "AgentUpdateManifestPollResponse",
    "AgentUpdatePolicyConfig",
    "AgentUpdateRequest",
    "AssetAgentInventoryResponse",
    "AssetConfigResultResponse",
    "AssetInventorySnapshotSummary",
    "AssetListeningPortResponse",
    "AssetPackageResponse",
    "CloudIdentityInfo",
    "ConfigCheckSectionDiff",
    "EnabledCollectorsConfig",
    "EnrollmentTokenCreateRequest",
    "EnrollmentTokenCreateResponse",
    "EnrollmentTokenListResponse",
    "EnrollmentTokenResponse",
    "IdentitySignals",
    "KernelBuildInfo",
    "OSInfo",
    "PackageSectionDiff",
    "PortSectionDiff",
    "ServiceSectionDiff",
    "SignedAgentConfigEnvelope",
    "SignedAgentReleaseManifest",
]


class AgentScheduleConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    heartbeat_interval_seconds: int = Field(default=60, ge=30, le=900)
    delta_interval_seconds: int = Field(default=900, ge=300, le=86400)
    snapshot_interval_hours: int = Field(default=24, ge=6, le=168)
    jitter_percent: int = Field(default=15, ge=0, le=30)


class EnabledCollectorsConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    os: bool = Field(default=True)
    packages: bool = Field(default=True)
    package_ecosystems: list[PackageEcosystem] = Field(
        default_factory=lambda: [
            PackageEcosystem.DEB,
            PackageEcosystem.RPM,
            PackageEcosystem.APK,
            PackageEcosystem.SNAP,
            PackageEcosystem.FLATPAK,
            PackageEcosystem.HOMEBREW,
            PackageEcosystem.WINDOWS_MSI,
            PackageEcosystem.WINDOWS_APPX,
            PackageEcosystem.WINDOWS_UPDATE,
            PackageEcosystem.OS_KERNEL,
        ]
    )
    listening_ports: bool = Field(default=True)
    services: bool = Field(default=True)
    configuration_checks: bool = Field(default=True)
    configuration_benchmarks: list[str] = Field(
        default_factory=lambda: ["cis_level_1"], max_length=16
    )


class AgentResourceLimitsConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    max_cpu_percent: int = Field(default=5, ge=1, le=25)
    max_memory_mb: int = Field(default=128, ge=32, le=512)
    max_spool_mb: int = Field(default=100, ge=16, le=512)


class AgentUpdatePolicyConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    channel: Literal["canary", "early", "stable", "pinned"] = "stable"
    pinned_version: str | None = Field(default=None, max_length=64)
    auto_update: bool = True


class AgentPolicyConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    min_agent_version: str | None = Field(default=None, max_length=64)
    schedule: AgentScheduleConfig = Field(default_factory=AgentScheduleConfig)
    enabled_collectors: EnabledCollectorsConfig = Field(default_factory=EnabledCollectorsConfig)
    resource_limits: AgentResourceLimitsConfig = Field(default_factory=AgentResourceLimitsConfig)
    update_policy: AgentUpdatePolicyConfig = Field(default_factory=AgentUpdatePolicyConfig)


class SignedAgentConfigEnvelope(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: str = Field(default="1.0", pattern=SCHEMA_V1_PATTERN)
    agent_id: UUID
    tenant_id: UUID
    owner_group_id: UUID
    config_version: int = Field(ge=1)
    issued_at: datetime
    expires_at: datetime
    algorithm: Literal["ed25519"] = "ed25519"
    key_id: str = Field(min_length=4, max_length=64)
    signature: str = Field(min_length=64, max_length=256)
    config: AgentPolicyConfig


class AgentEnrollRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: str = Field(pattern=SCHEMA_V1_PATTERN)
    enrollment_token: str = Field(min_length=20, max_length=256)
    csr_pem: str = Field(min_length=100, max_length=8192)
    auth_mode_preference: Literal["mtls", "jwt_pop_fallback"] = "mtls"
    pop_public_key_jwk: dict[str, Any] | None = None
    agent_version: str = Field(pattern=r"^[0-9]+\.[0-9]+\.[0-9]+(-[A-Za-z0-9.]+)?$", max_length=64)
    os: OSInfo
    identity_signals: IdentitySignals


class AgentEnrollResponse(BaseModel):
    agent_id: UUID
    tenant_id: UUID
    owner_group_id: UUID
    asset_id: UUID
    client_certificate_pem: str
    ca_chain_pem: str
    certificate_fingerprint_sha256: str
    certificate_expires_at: datetime
    config_public_keys: list[dict[str, str]]
    signed_config: SignedAgentConfigEnvelope
    replayed: bool = False


class AgentRotateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: str = Field(default="1.0", pattern=SCHEMA_V1_PATTERN)
    csr_pem: str = Field(min_length=100, max_length=8192)
    pop_public_key_jwk: dict[str, Any] | None = None


class AgentRotateResponse(BaseModel):
    agent_id: UUID
    client_certificate_pem: str
    ca_chain_pem: str
    certificate_fingerprint_sha256: str
    certificate_expires_at: datetime
    previous_cert_grace_until: datetime | None
    signed_config: SignedAgentConfigEnvelope


class AgentHeartbeatResourceUse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    cpu_percent_avg: float = Field(ge=0.0, le=100.0)
    memory_rss_bytes: int = Field(ge=0)
    spool_queue_depth: int = Field(ge=0, le=100000)
    spool_bytes_used: int = Field(ge=0)
    dropped_items_count: int = Field(default=0, ge=0)
    last_collection_duration_ms: int | None = Field(default=None, ge=0)


class AgentCollectorErrorItem(BaseModel):
    model_config = ConfigDict(extra="forbid")

    collector: Literal["os", "packages", "listening_ports", "services", "configuration_checks"]
    error_code: str = Field(min_length=1, max_length=64)


class AgentHeartbeatHealth(BaseModel):
    model_config = ConfigDict(extra="forbid")

    status: Literal["healthy", "degraded"]
    collector_errors: list[AgentCollectorErrorItem] = Field(default_factory=list, max_length=16)


class AgentHeartbeatUpdateStatus(BaseModel):
    model_config = ConfigDict(extra="forbid")

    state: Literal["idle", "downloading", "staged", "verified", "rolled_back", "failed"]
    target_version: str | None = Field(default=None, max_length=64)
    last_error_code: str | None = Field(default=None, max_length=64)


class AgentHeartbeatRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: str = Field(pattern=SCHEMA_V1_PATTERN)
    sent_at: datetime
    agent_version: str = Field(min_length=1, max_length=64)
    uptime_seconds: int = Field(ge=0)
    config_version: int = Field(ge=1)
    last_inventory_sequence: int = Field(ge=0)
    last_snapshot_sha256: str | None = Field(default=None, pattern=HEX64_PATTERN)
    completed_scan_now_nonce: str | None = Field(default=None, min_length=16, max_length=128)
    update_status: AgentHeartbeatUpdateStatus | None = None
    resource_use: AgentHeartbeatResourceUse
    health: AgentHeartbeatHealth


class AgentHeartbeatResponse(BaseModel):
    agent_id: UUID
    status: AgentStatus
    server_time: datetime
    rotation_recommended: bool
    resync_snapshot_required: bool
    signed_config: SignedAgentConfigEnvelope
    scan_now: SignedScanNowDirective | None = None


class EnrollmentTokenCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    owner_group_id: UUID
    label: str = Field(min_length=2, max_length=120)
    expires_in_minutes: int = Field(default=15, ge=5, le=1440)
    max_uses: int = Field(default=1, ge=1, le=100)
    allowed_cidr: str | None = Field(default=None, max_length=64)
    config: AgentPolicyConfig = Field(default_factory=AgentPolicyConfig)


class EnrollmentTokenUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    owner_group_id: UUID | None = None
    label: str | None = Field(default=None, min_length=2, max_length=120)
    expires_in_minutes: int | None = Field(default=None, ge=5, le=1440)
    max_uses: int | None = Field(default=None, ge=1, le=100)
    allowed_cidr: str | None = Field(default=None, max_length=64)

    @field_validator("allowed_cidr")
    @classmethod
    def validate_allowed_cidr(cls, value: str | None) -> str | None:
        if value is None:
            return None
        cleaned = value.strip()
        if not cleaned:
            return None
        ipaddress.ip_network(cleaned, strict=False)
        return cleaned


class EnrollmentTokenResponse(BaseModel):
    id: UUID
    tenant_id: UUID
    owner_group_id: UUID
    label: str
    max_uses: int
    uses_remaining: int
    expires_at: datetime
    used_at: datetime | None
    revoked_at: datetime | None
    allowed_cidr: str | None
    is_active: bool
    created_at: datetime


class EnrollmentTokenCreateResponse(BaseModel):
    token: EnrollmentTokenResponse
    enrollment_token: str


class EnrollmentTokenListResponse(BaseModel):
    items: list[EnrollmentTokenResponse]
    total: int


class AgentSummaryResponse(BaseModel):
    id: UUID
    tenant_id: UUID
    owner_group_id: UUID
    asset_id: UUID
    hostname: str
    status: AgentStatus
    is_offline: bool
    version: str
    os_family: str
    os_name: str
    os_version: str
    os_arch: str
    kernel_release: str | None
    credential_fingerprint: str | None
    credential_expires_at: datetime | None
    last_seen: datetime | None
    uptime_seconds: int
    health_status: str
    config_version: int
    config: AgentPolicyConfig
    last_inventory_sequence: int
    last_inventory_at: datetime | None = None
    collector_errors: list[AgentCollectorErrorItem] = Field(default_factory=list)
    last_state_digest_sha256: str | None
    update_status: AgentHeartbeatUpdateStatus | None = None
    update_reported_at: datetime | None = None
    offline_alerted_at: datetime | None
    revoked_at: datetime | None
    created_at: datetime
    updated_at: datetime


class AgentListResponse(BaseModel):
    items: list[AgentSummaryResponse]
    total: int
    limit: int
    next_cursor: str | None = None
    has_more: bool = False
    offline_count: int = 0


class AgentOfflineAlert(BaseModel):
    agent_id: UUID
    tenant_id: UUID
    asset_id: UUID
    hostname: str
    version: str
    last_seen: datetime | None
    offline_seconds: int
    message: str


class AgentOfflineAlertListResponse(BaseModel):
    items: list[AgentOfflineAlert]
    total: int
    threshold_seconds: int
    bulk_offline_alerts: list[BulkOfflineAlertItem] = Field(default_factory=list)


class AgentRevokeRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    reason: str | None = Field(default=None, max_length=240)


class AgentUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    hostname: str | None = Field(default=None, min_length=1, max_length=255)
    owner_group_id: UUID | None = None
    config: AgentPolicyConfig | None = None
    status: Literal["active", "decommissioned"] | None = None


class AgentDecommissionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    reason: str | None = Field(default=None, max_length=240)


class AgentBulkActionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    agent_ids: list[UUID] = Field(min_length=1, max_length=200)
    action: Literal["move_group", "decommission", "revoke", "scan_now"]
    owner_group_id: UUID | None = None
    reason: str | None = Field(default=None, max_length=240)


class AgentBulkFailureItem(BaseModel):
    model_config = ConfigDict(extra="forbid")

    agent_id: UUID
    code: str
    message: str


class AgentBulkActionResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    action: Literal["move_group", "decommission", "revoke", "scan_now"]
    succeeded_ids: list[UUID]
    skipped_ids: list[UUID] = Field(default_factory=list)
    failed: list[AgentBulkFailureItem] = Field(default_factory=list)
    processed_count: int


_SEMVER_FIELD_PATTERN = r"^v?[0-9]+\.[0-9]+\.[0-9]+(-[A-Za-z0-9.]+)?$"


class AgentReleaseArtifact(BaseModel):
    model_config = ConfigDict(extra="forbid")

    os: Literal["linux", "windows"]
    arch: Literal["amd64", "arm64"]
    package_type: Literal["binary", "tar.gz", "zip", "deb", "rpm", "msi"] = "binary"
    download_url: str = Field(min_length=12, max_length=1024)
    sha256: str = Field(pattern=HEX64_PATTERN)
    size_bytes: int = Field(ge=1024, le=256 * 1024 * 1024)
    signature: str | None = Field(default=None, min_length=64, max_length=256)
    cosign_bundle_url: str | None = Field(default=None, max_length=1024)


class SignedAgentReleaseManifest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: str = Field(default="1.0", pattern=SCHEMA_V1_PATTERN)
    version: str = Field(pattern=_SEMVER_FIELD_PATTERN, max_length=64)
    channel: AgentReleaseChannel
    min_supported_version: str | None = Field(
        default=None, pattern=_SEMVER_FIELD_PATTERN, max_length=64
    )
    issued_at: datetime
    expires_at: datetime
    algorithm: Literal["ed25519"] = "ed25519"
    key_id: str = Field(min_length=4, max_length=64)
    signature: str = Field(min_length=64, max_length=256)
    artifacts: list[AgentReleaseArtifact] = Field(min_length=1, max_length=16)


class AgentUpdateManifestPollResponse(BaseModel):
    schema_version: str = Field(default="1.0", pattern=SCHEMA_V1_PATTERN)
    agent_id: UUID
    current_version: str
    update_available: bool
    update_required: bool
    min_supported_version: str | None = None
    channel: Literal["canary", "early", "stable", "pinned"]
    rollout_cohort_bucket: int = Field(ge=0, le=99)
    manifest: SignedAgentReleaseManifest | None = None


class AgentReleaseCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    version: str = Field(pattern=_SEMVER_FIELD_PATTERN, max_length=64)
    channel: AgentReleaseChannel = AgentReleaseChannel.STABLE
    rollout_percent: int = Field(default=10, ge=0, le=100)
    target_group_ids: list[UUID] = Field(default_factory=list, max_length=64)
    min_supported_version: str | None = Field(
        default=None, pattern=_SEMVER_FIELD_PATTERN, max_length=64
    )
    artifacts: list[AgentReleaseArtifact] = Field(min_length=1, max_length=16)
    release_notes: str | None = Field(default=None, max_length=4000)
    valid_days: int = Field(default=30, ge=1, le=365)
    issued_at: datetime | None = None
    expires_at: datetime | None = None
    key_id: str | None = Field(default=None, min_length=4, max_length=64)
    signature: str | None = Field(default=None, min_length=64, max_length=256)


class AgentReleaseUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    channel: AgentReleaseChannel | None = None
    rollout_percent: int | None = Field(default=None, ge=0, le=100)
    target_group_ids: list[UUID] | None = Field(default=None, max_length=64)
    min_supported_version: str | None = Field(
        default=None, pattern=_SEMVER_FIELD_PATTERN, max_length=64
    )
    is_active: bool | None = None


class AgentReleaseHaltRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    reason: str = Field(min_length=3, max_length=240)


class AgentReleaseResponse(BaseModel):
    id: UUID
    tenant_id: UUID
    version: str
    channel: AgentReleaseChannel
    rollout_percent: int
    target_group_ids: list[UUID]
    min_supported_version: str | None
    artifacts: list[AgentReleaseArtifact]
    key_id: str
    signature: str
    release_notes: str | None
    issued_at: datetime
    expires_at: datetime
    is_active: bool
    halted_at: datetime | None
    halted_reason: str | None
    created_at: datetime
    updated_at: datetime


class AgentReleaseListResponse(BaseModel):
    items: list[AgentReleaseResponse]
    total: int
