from __future__ import annotations

import re
from datetime import datetime
from typing import Any
from uuid import UUID

from pydantic import BaseModel, Field, field_validator

from app.models.asset import AssetType
from app.models.asset import Environment as AssetEnvironment
from app.models.collector import CollectorBatchType, CollectorStatus
from app.models.connector import AssetIdentifierKind, FindingSourceState
from app.models.scan import ScannerType, ScanType, Severity

_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
_SAFE_IDEMPOTENCY_KEY_RE = re.compile(r"^[A-Za-z0-9._:@/-]{8,128}$")


class CollectorWatchConfig(BaseModel):
    """Server-managed folder-watcher job config executed inside the private network."""

    enabled: bool = True
    poll_interval_seconds: int = Field(default=15, ge=5, le=300)
    default_scan_type: ScanType = ScanType.INCREMENTAL
    default_environment: AssetEnvironment = AssetEnvironment.PROD
    allowed_scanners: list[ScannerType] = Field(
        default_factory=lambda: [
            ScannerType.NESSUS,
            ScannerType.TRIVY,
            ScannerType.NUCLEI,
            ScannerType.SARIF,
            ScannerType.CSV,
        ]
    )


class CollectorLocalConnectorJob(BaseModel):
    """Server-managed private-network connector job executed locally by the collector."""

    job_id: str = Field(min_length=2, max_length=64, pattern=r"^[a-z0-9][a-z0-9_-]{1,63}$")
    name: str = Field(min_length=2, max_length=100)
    kind: str = Field(default="generic_rest", pattern=r"^(generic_rest|file_fetch)$")
    base_url: str = Field(min_length=8, max_length=512)
    endpoint_path: str = Field(default="/", max_length=256)
    interval_seconds: int = Field(default=300, ge=30, le=86400)
    auth_env_var: str | None = Field(default=None, max_length=64, pattern=r"^[A-Z0-9_]{2,64}$")
    auth_header: str = Field(default="Authorization", max_length=64)
    mapping: dict[str, Any] = Field(default_factory=dict)
    enabled: bool = True


class CollectorConfigPayload(BaseModel):
    """Typed collector configuration signed by Kavach and verified by the collector agent."""

    heartbeat_interval_seconds: int = Field(default=60, ge=15, le=300)
    max_batch_size: int = Field(default=200, ge=1, le=500)
    watch_folder: CollectorWatchConfig = Field(default_factory=CollectorWatchConfig)
    local_connectors: list[CollectorLocalConnectorJob] = Field(default_factory=list, max_length=20)


class SignedCollectorConfigEnvelope(BaseModel):
    """HMAC-SHA256 signed collector configuration delivered by the Kavach server."""

    collector_id: UUID
    tenant_id: UUID
    config_version: int = Field(ge=1)
    issued_at: datetime
    config: dict[str, Any]
    algorithm: str = "hmac-sha256"
    signature: str = Field(min_length=16, max_length=128)


class CollectorCreateRequest(BaseModel):
    """Admin request to register a private-network Kavach Collector and mint a one-time enrollment token."""

    name: str = Field(min_length=2, max_length=120)
    owner_group_id: UUID
    rate_limit_per_minute: int = Field(default=60, ge=1, le=1000)
    mtls_cert_sha256: str | None = Field(default=None, max_length=64)
    config: CollectorConfigPayload = Field(default_factory=CollectorConfigPayload)

    @field_validator("name", mode="before")
    @classmethod
    def strip_name(cls, value: object) -> object:
        if isinstance(value, str):
            return value.strip()
        return value

    @field_validator("mtls_cert_sha256", mode="before")
    @classmethod
    def validate_mtls_fingerprint(cls, value: object) -> str | None:
        if value is None:
            return None
        cleaned = str(value).strip().lower().replace(":", "")
        if not cleaned:
            return None
        if not _SHA256_HEX_RE.match(cleaned):
            raise ValueError(
                "mtls_cert_sha256 must be a 64-character lowercase SHA-256 hex digest."
            )
        return cleaned


class CollectorUpdateRequest(BaseModel):
    """Admin request to update collector name, rate limit, mTLS pin, or signed remote config."""

    name: str | None = Field(default=None, min_length=2, max_length=120)
    rate_limit_per_minute: int | None = Field(default=None, ge=1, le=1000)
    mtls_cert_sha256: str | None = Field(default=None, max_length=64)
    clear_mtls_pin: bool = False
    config: CollectorConfigPayload | None = None

    @field_validator("name", mode="before")
    @classmethod
    def strip_name(cls, value: object) -> object:
        if isinstance(value, str):
            return value.strip()
        return value

    @field_validator("mtls_cert_sha256", mode="before")
    @classmethod
    def validate_mtls_fingerprint(cls, value: object) -> str | None:
        if value is None:
            return None
        cleaned = str(value).strip().lower().replace(":", "")
        if not cleaned:
            return None
        if not _SHA256_HEX_RE.match(cleaned):
            raise ValueError(
                "mtls_cert_sha256 must be a 64-character lowercase SHA-256 hex digest."
            )
        return cleaned


class CollectorResponse(BaseModel):
    """Tenant-scoped collector summary (never exposes tokens, hashes, or signing secrets)."""

    id: UUID
    tenant_id: UUID
    owner_group_id: UUID
    name: str
    status: CollectorStatus
    version: str | None = None
    last_heartbeat: datetime | None = None
    host_info: dict[str, Any] = Field(default_factory=dict)
    queue_depth: int = 0
    config: dict[str, Any] = Field(default_factory=dict)
    config_version: int = 1
    credential_id: str | None = None
    credential_expires_at: datetime | None = None
    enrollment_token_expires_at: datetime | None = None
    mtls_required: bool = False
    mtls_cert_sha256: str | None = None
    rate_limit_per_minute: int = 60
    is_offline: bool = False
    offline_since: datetime | None = None
    offline_alerted_at: datetime | None = None
    revoked_at: datetime | None = None
    created_by_user_id: UUID | None = None
    created_at: datetime
    updated_at: datetime


class CollectorCreateResponse(BaseModel):
    """Returned ONCE when creating a collector; includes the one-time enrollment token."""

    collector: CollectorResponse
    enrollment_token: str
    enrollment_token_expires_at: datetime
    notice: str = (
        "Store this one-time enrollment token securely and pass it to the Kavach Collector container. "
        "It cannot be retrieved again after this response."
    )


class CollectorListResponse(BaseModel):
    items: list[CollectorResponse]
    total: int
    limit: int
    next_cursor: str | None = None
    has_more: bool = False
    offline_count: int = 0


class CollectorOfflineAlert(BaseModel):
    collector_id: UUID
    tenant_id: UUID
    name: str
    version: str | None = None
    last_heartbeat: datetime | None = None
    offline_seconds: int
    offline_alerted_at: datetime | None = None
    queue_depth: int = 0
    message: str


class CollectorAlertListResponse(BaseModel):
    items: list[CollectorOfflineAlert]
    total: int
    threshold_seconds: int


class CollectorEnrollRequest(BaseModel):
    """Collector agent request exchanging a one-time enrollment token for scoped rotating credentials."""

    enrollment_token: str = Field(min_length=16, max_length=256)
    version: str = Field(min_length=1, max_length=64)
    host_info: dict[str, Any] = Field(default_factory=dict)


class CollectorEnrollResponse(BaseModel):
    """Issued once upon enrollment exchange; contains rotating API credential + signed config."""

    collector_id: UUID
    tenant_id: UUID
    name: str
    credential_id: str
    api_key: str
    signing_secret: str
    config_verification_key: str
    credential_expires_at: datetime
    rate_limit_per_minute: int
    signed_config: SignedCollectorConfigEnvelope


class CollectorRotateResponse(BaseModel):
    """Response from credential rotation endpoint returning fresh rotating key + signing secret."""

    collector_id: UUID
    credential_id: str
    api_key: str
    signing_secret: str
    config_verification_key: str
    credential_expires_at: datetime
    previous_credential_grace_until: datetime | None = None
    signed_config: SignedCollectorConfigEnvelope


class CollectorHeartbeatRequest(BaseModel):
    """Signed 1-minute heartbeat sent by the private-network collector."""

    version: str = Field(min_length=1, max_length=64)
    host_info: dict[str, Any] = Field(default_factory=dict)
    queue_depth: int = Field(default=0, ge=0, le=1_000_000)
    active_jobs: list[str] = Field(default_factory=list, max_length=32)


class CollectorHeartbeatResponse(BaseModel):
    collector_id: UUID
    status: CollectorStatus
    server_time: datetime
    rotation_recommended: bool = False
    signed_config: SignedCollectorConfigEnvelope


class CollectorBatchIdentifierInput(BaseModel):
    kind: AssetIdentifierKind
    value: str = Field(min_length=1, max_length=255)


class CollectorBatchAssetInput(BaseModel):
    name: str = Field(min_length=1, max_length=255)
    asset_type: AssetType = AssetType.HOST
    hostname: str | None = Field(default=None, max_length=255)
    ip: str | None = Field(default=None, max_length=64)
    environment: AssetEnvironment = AssetEnvironment.PROD
    criticality: int = Field(default=3, ge=1, le=5)
    internet_exposed: bool = False
    tags: dict[str, str] = Field(default_factory=dict)
    identifiers: list[CollectorBatchIdentifierInput] = Field(default_factory=list, max_length=25)


class CollectorBatchFindingInput(BaseModel):
    source_finding_id: str = Field(min_length=1, max_length=255)
    vulnerability_external_id: str = Field(min_length=1, max_length=160)
    title: str = Field(min_length=1, max_length=300)
    description: str | None = Field(default=None, max_length=4000)
    severity: Severity = Severity.INFO
    cvss_score: float | None = Field(default=None, ge=0.0, le=10.0)
    cve_ids: list[str] = Field(default_factory=list, max_length=32)
    solution: str | None = Field(default=None, max_length=4000)
    source_severity: str | None = Field(default=None, max_length=32)
    source_score: float | None = Field(default=None, ge=0.0, le=100.0)
    state: FindingSourceState = FindingSourceState.OPEN
    port: int | None = Field(default=None, ge=0, le=65535)
    protocol: str | None = Field(default=None, max_length=16)
    first_seen: datetime | None = None
    last_seen: datetime | None = None
    asset: CollectorBatchAssetInput


class CollectorBatchIngestRequest(BaseModel):
    """Normalized canonical findings batch pushed from a private-network collector."""

    source: str = Field(default="collector_local", min_length=2, max_length=64)
    findings: list[CollectorBatchFindingInput] = Field(min_length=1, max_length=500)


class CollectorBatchIngestResponse(BaseModel):
    batch_id: UUID
    collector_id: UUID
    tenant_id: UUID
    idempotency_key: str
    replayed: bool = False
    batch_type: CollectorBatchType = CollectorBatchType.FINDINGS
    new_count: int = 0
    updated_count: int = 0
    closed_count: int = 0
    failed_count: int = 0
    errors: list[str] = Field(default_factory=list)
    payload_sha256: str
    received_at: datetime


class CollectorScanIngestRequest(BaseModel):
    """Signed scan-file upload pushed from the collector's folder watcher."""

    scanner: ScannerType
    scan_type: ScanType = ScanType.INCREMENTAL
    default_environment: AssetEnvironment = AssetEnvironment.PROD
    filename: str = Field(min_length=1, max_length=255)
    content_base64: str = Field(min_length=1)


class CollectorScanIngestResponse(BaseModel):
    batch_id: UUID
    collector_id: UUID
    tenant_id: UUID
    idempotency_key: str
    replayed: bool = False
    scan_id: UUID | None = None
    scanner: ScannerType
    filename: str
    new_count: int = 0
    updated_count: int = 0
    closed_count: int = 0
    failed_count: int = 0
    payload_sha256: str
    received_at: datetime


def validate_idempotency_key(raw: str | None) -> str:
    cleaned = (raw or "").strip()
    if not cleaned or not _SAFE_IDEMPOTENCY_KEY_RE.match(cleaned):
        raise ValueError(
            "Idempotency-Key header is required (8-128 chars, alphanumeric and ._:@/- only)."
        )
    return cleaned
