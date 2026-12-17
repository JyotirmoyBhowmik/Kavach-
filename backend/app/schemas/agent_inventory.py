from __future__ import annotations

from datetime import datetime
from typing import Any, Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from app.models.agent import (
    ConfigCheckStatus,
    ListeningProtocol,
    PackageEcosystem,
)

HEX64_PATTERN = r"^[0-9a-f]{64}$"
SCHEMA_V1_PATTERN = r"^1\.[0-9]+$"


class OSInfo(BaseModel):
    model_config = ConfigDict(extra="forbid")

    family: Literal["linux", "darwin", "windows"]
    name: str = Field(min_length=1, max_length=80)
    version: str = Field(min_length=1, max_length=64)
    codename: str | None = Field(default=None, max_length=64)
    arch: Literal["amd64", "arm64"]
    cpe: str | None = Field(default=None, max_length=256)


class KernelBuildInfo(BaseModel):
    model_config = ConfigDict(extra="forbid")

    release: str = Field(min_length=1, max_length=128)
    version: str | None = Field(default=None, max_length=256)
    build_number: str | None = Field(default=None, max_length=64)
    patch_level: str | None = Field(default=None, max_length=64)


class CloudIdentityInfo(BaseModel):
    model_config = ConfigDict(extra="forbid")

    provider: Literal["aws", "azure", "gcp", "other"]
    instance_id: str = Field(min_length=1, max_length=255)
    account_or_project_id: str | None = Field(default=None, max_length=128)
    region: str | None = Field(default=None, max_length=64)
    autoscaling_group: str | None = Field(default=None, max_length=160)


class IdentitySignals(BaseModel):
    model_config = ConfigDict(extra="forbid")

    hostname: str = Field(min_length=1, max_length=255)
    fqdn: str | None = Field(default=None, max_length=255)
    machine_id_sha256: str = Field(pattern=HEX64_PATTERN)
    bios_system_uuid: str | None = Field(default=None, max_length=64)
    boot_id: str = Field(min_length=1, max_length=64)
    mac_addresses: list[str] = Field(default_factory=list, max_length=16)
    primary_ips: list[str] = Field(default_factory=list, max_length=16)
    cloud: CloudIdentityInfo | None = None

    @field_validator("mac_addresses")
    @classmethod
    def validate_macs(cls, values: list[str]) -> list[str]:
        return [v.strip().lower() for v in values if v.strip()]

    @field_validator("primary_ips")
    @classmethod
    def validate_ips(cls, values: list[str]) -> list[str]:
        return [v.strip()[:45] for v in values if v.strip()]


class AgentPackageItem(BaseModel):
    model_config = ConfigDict(extra="forbid")

    ecosystem: PackageEcosystem
    name: str = Field(min_length=1, max_length=255)
    version: str = Field(min_length=1, max_length=128)
    release: str | None = Field(default=None, max_length=64)
    epoch: str | None = Field(default=None, max_length=16)
    architecture: str = Field(min_length=1, max_length=32)
    source: str = Field(min_length=1, max_length=128)
    purl: str | None = Field(default=None, max_length=512)


class AgentListeningPortItem(BaseModel):
    model_config = ConfigDict(extra="forbid")

    protocol: ListeningProtocol
    bind_address: str = Field(min_length=1, max_length=45)
    port: int = Field(ge=0, le=65535)
    process_name: str | None = Field(default=None, max_length=128)
    pid: int | None = Field(default=None, ge=0)
    loopback_only: bool = Field(default=False)


class AgentServiceItem(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1, max_length=160)
    display_name: str | None = Field(default=None, max_length=200)
    status: Literal["running", "stopped", "paused", "failed", "unknown"]
    start_mode: Literal["auto", "manual", "disabled", "static", "unknown"]
    binary_path: str | None = Field(default=None, max_length=256)


class AgentConfigCheckItem(BaseModel):
    model_config = ConfigDict(extra="forbid")

    check_id: str = Field(min_length=1, max_length=64)
    benchmark: str = Field(min_length=1, max_length=64)
    title: str = Field(min_length=1, max_length=240)
    status: ConfigCheckStatus
    expected: str | None = Field(default=None, max_length=160)
    observed_summary: str | None = Field(default=None, max_length=160)
    checked_at: datetime | None = None


class PackageSectionDiff(BaseModel):
    model_config = ConfigDict(extra="forbid")

    added: list[AgentPackageItem] = Field(default_factory=list, max_length=5000)
    updated: list[AgentPackageItem] = Field(default_factory=list, max_length=5000)
    removed: list[AgentPackageItem] = Field(default_factory=list, max_length=5000)


class PortSectionDiff(BaseModel):
    model_config = ConfigDict(extra="forbid")

    added: list[AgentListeningPortItem] = Field(default_factory=list, max_length=5000)
    updated: list[AgentListeningPortItem] = Field(default_factory=list, max_length=5000)
    removed: list[AgentListeningPortItem] = Field(default_factory=list, max_length=5000)


class ServiceSectionDiff(BaseModel):
    model_config = ConfigDict(extra="forbid")

    added: list[AgentServiceItem] = Field(default_factory=list, max_length=5000)
    updated: list[AgentServiceItem] = Field(default_factory=list, max_length=5000)
    removed: list[AgentServiceItem] = Field(default_factory=list, max_length=5000)


class ConfigCheckSectionDiff(BaseModel):
    model_config = ConfigDict(extra="forbid")

    added: list[AgentConfigCheckItem] = Field(default_factory=list, max_length=5000)
    updated: list[AgentConfigCheckItem] = Field(default_factory=list, max_length=5000)
    removed: list[AgentConfigCheckItem] = Field(default_factory=list, max_length=5000)


class AgentInventorySnapshotPayload(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: str = Field(pattern=SCHEMA_V1_PATTERN)
    mode: Literal["full"] = "full"
    snapshot_id: UUID
    sequence: int = Field(ge=1)
    collected_at: datetime
    identity_signals: IdentitySignals
    os: OSInfo
    kernel_build: KernelBuildInfo
    packages: list[AgentPackageItem] = Field(default_factory=list, max_length=25000)
    listening_ports: list[AgentListeningPortItem] = Field(default_factory=list, max_length=2048)
    services: list[AgentServiceItem] = Field(default_factory=list, max_length=2048)
    configuration_checks: list[AgentConfigCheckItem] = Field(default_factory=list, max_length=1000)
    state_digest_sha256: str = Field(pattern=HEX64_PATTERN)


class AgentInventoryDeltaPayload(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: str = Field(pattern=SCHEMA_V1_PATTERN)
    mode: Literal["delta"] = "delta"
    snapshot_id: UUID | None = None
    base_snapshot_id: UUID
    base_sequence: int = Field(ge=1)
    sequence: int = Field(ge=2)
    collected_at: datetime
    base_state_digest_sha256: str = Field(pattern=HEX64_PATTERN)
    new_state_digest_sha256: str = Field(pattern=HEX64_PATTERN)
    os: OSInfo | None = None
    kernel_build: KernelBuildInfo | None = None
    packages: PackageSectionDiff | None = None
    listening_ports: PortSectionDiff | None = None
    services: ServiceSectionDiff | None = None
    configuration_checks: ConfigCheckSectionDiff | None = None

    @model_validator(mode="after")
    def validate_sequence_and_digest(self) -> AgentInventoryDeltaPayload:
        if self.sequence <= self.base_sequence:
            raise ValueError("sequence must be strictly greater than base_sequence.")
        return self


class AgentInventoryIngestResponse(BaseModel):
    agent_id: UUID
    asset_id: UUID
    snapshot_id: UUID
    mode: Literal["full", "delta"]
    sequence: int
    state_digest_sha256: str
    deduplicated: bool = False
    replayed: bool = False
    packages_total: int = 0
    ports_total: int = 0
    config_checks_total: int = 0
    retained_snapshots: int = 0
    received_at: datetime


class AssetPackageResponse(BaseModel):
    id: UUID
    ecosystem: str
    name: str
    version: str
    release: str | None
    epoch: str | None
    arch: str
    source: str
    purl: str | None
    first_seen: datetime
    last_seen: datetime


class AssetListeningPortResponse(BaseModel):
    id: UUID
    protocol: str
    bind_address: str
    port: int
    process_name: str | None
    pid: int | None
    loopback_only: bool
    first_seen: datetime
    last_seen: datetime


class AssetConfigResultResponse(BaseModel):
    id: UUID
    check_id: str
    benchmark: str
    title: str
    status: str
    expected: str | None
    observed_summary: str | None
    checked_at: datetime


class AssetInventorySnapshotSummary(BaseModel):
    snapshot_id: UUID
    agent_id: UUID
    sequence: int
    snapshot_kind: str
    state_hash: str
    taken_at: datetime
    package_count: int
    port_count: int
    service_count: int
    config_check_count: int
    os_info: dict[str, Any]
    kernel_info: dict[str, Any]


class AssetAgentInventoryResponse(BaseModel):
    asset_id: UUID
    latest_snapshot: AssetInventorySnapshotSummary | None
    packages: list[AssetPackageResponse]
    listening_ports: list[AssetListeningPortResponse]
    config_results: list[AssetConfigResultResponse]
    packages_total: int
    ports_total: int
    config_results_total: int
