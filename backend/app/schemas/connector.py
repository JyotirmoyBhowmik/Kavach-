from __future__ import annotations

from datetime import datetime
from typing import Any
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.models.connector import (
    AssetIdentifierKind,
    ConnectorStatus,
    FindingSourceState,
    SyncRunStatus,
)

ALLOWED_SCHEDULES: frozenset[str] = frozenset(
    {"manual", "every_15m", "hourly", "every_6h", "every_12h", "daily", "weekly"}
)


class ConnectorDescriptorResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    type: str
    display_name: str
    description: str
    allowed_hosts: list[str]
    required_credential_fields: list[str]
    optional_config_fields: list[str]
    read_only_guidance: str
    implemented: bool = True


class ConnectorCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    type: str = Field(min_length=2, max_length=32)
    name: str = Field(min_length=2, max_length=120)
    owner_group_id: UUID
    config: dict[str, Any] = Field(default_factory=dict)
    credentials: dict[str, Any] = Field(
        description="Write-only read-only vendor credentials; encrypted at rest and never returned.",
    )
    schedule: str = Field(default="manual", min_length=2, max_length=64)

    @field_validator("type", mode="before")
    @classmethod
    def normalize_type(cls, value: object) -> object:
        if isinstance(value, str):
            return value.strip().lower()
        return value

    @field_validator("name", mode="before")
    @classmethod
    def strip_name(cls, value: object) -> object:
        if isinstance(value, str):
            return value.strip()
        return value

    @field_validator("credentials")
    @classmethod
    def require_non_empty_credentials(cls, value: dict[str, Any]) -> dict[str, Any]:
        if not value:
            raise ValueError("Credentials object must contain at least one key.")
        return value

    @field_validator("schedule", mode="before")
    @classmethod
    def normalize_schedule(cls, value: object) -> object:
        if isinstance(value, str):
            cleaned = value.strip().lower()
            if cleaned not in ALLOWED_SCHEDULES:
                allowed = ", ".join(sorted(ALLOWED_SCHEDULES))
                raise ValueError(f"Unsupported schedule '{cleaned}'. Allowed: {allowed}.")
            return cleaned
        return value


class ConnectorUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str | None = Field(default=None, min_length=2, max_length=120)
    owner_group_id: UUID | None = None
    config: dict[str, Any] | None = None
    credentials: dict[str, Any] | None = Field(
        default=None,
        description="Optional write-only credential replacement; omit to preserve existing encrypted credentials.",
    )
    schedule: str | None = Field(default=None, min_length=2, max_length=64)
    status: ConnectorStatus | None = None

    @field_validator("name", mode="before")
    @classmethod
    def strip_optional_name(cls, value: object) -> object:
        if isinstance(value, str):
            return value.strip()
        return value

    @field_validator("credentials")
    @classmethod
    def validate_optional_credentials(cls, value: dict[str, Any] | None) -> dict[str, Any] | None:
        if value is not None and not value:
            raise ValueError("When provided, credentials must contain at least one key.")
        return value

    @field_validator("schedule", mode="before")
    @classmethod
    def validate_optional_schedule(cls, value: object) -> object:
        if value is None:
            return None
        if isinstance(value, str):
            cleaned = value.strip().lower()
            if cleaned not in ALLOWED_SCHEDULES:
                allowed = ", ".join(sorted(ALLOWED_SCHEDULES))
                raise ValueError(f"Unsupported schedule '{cleaned}'. Allowed: {allowed}.")
            return cleaned
        return value


class ConnectorResponse(BaseModel):
    """Connector projection returned by APIs. Credentials are strictly omitted (write-only)."""

    model_config = ConfigDict(extra="forbid")

    id: UUID
    tenant_id: UUID
    owner_group_id: UUID
    type: str
    name: str
    config: dict[str, Any]
    has_credentials: bool = True
    credentials_key_id: str
    status: ConnectorStatus
    schedule: str
    last_success_at: datetime | None = None
    last_error: str | None = None
    consecutive_failures: int = 0
    next_retry_at: datetime | None = None
    failure_alerted_at: datetime | None = None
    created_by_user_id: UUID | None = None
    created_at: datetime
    updated_at: datetime


class ConnectorListResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    items: list[ConnectorResponse]
    total: int
    limit: int
    next_cursor: str | None = None
    has_more: bool = False


class ConnectorTestResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    connector_id: UUID
    ok: bool
    message: str
    checked_host: str | None = None
    latency_ms: int = 0
    tested_at: datetime


class SyncRunTriggerRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    resume_run_id: UUID | None = Field(
        default=None,
        description="Optional ID of an interrupted/partial sync run to resume from its persisted cursor.",
    )
    max_batches: int | None = Field(
        default=None,
        ge=1,
        le=50,
        description="Optional cap on batches processed in this single serverless invocation.",
    )
    sources: list[str] | None = Field(
        default=None,
        max_length=10,
        description="Optional subset of connector sources to sync independently (e.g. ['defender_cloud'] or ['defender_endpoint']).",
    )


class SyncRunResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: UUID
    tenant_id: UUID
    connector_id: UUID
    triggered_by_user_id: UUID | None = None
    status: SyncRunStatus
    started_at: datetime | None = None
    finished_at: datetime | None = None
    cursor: dict[str, Any] | None = None
    new_count: int
    updated_count: int
    closed_count: int
    failed_count: int
    error_summary: str | None = None
    last_payload_sha256: str | None = None
    created_at: datetime
    updated_at: datetime


class SyncRunListResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    items: list[SyncRunResponse]
    total: int
    limit: int
    next_cursor: str | None = None
    has_more: bool = False


class AssetIdentifierResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: UUID
    tenant_id: UUID
    asset_id: UUID
    kind: AssetIdentifierKind
    value: str
    source: str
    created_at: datetime
    updated_at: datetime


class FindingSourceResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: UUID
    tenant_id: UUID
    finding_id: UUID
    connector_id: UUID | None = None
    source: str
    source_finding_id: str
    source_severity: str
    source_score: float | None = None
    first_seen: datetime
    last_seen: datetime
    state: FindingSourceState
    payload_sha256: str
    created_at: datetime
    updated_at: datetime


class KeyRotationResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    tenant_id: UUID
    active_key_id: str
    evaluated_count: int
    rotated_count: int
    rotated_at: datetime


class ConnectorRotateCredentialsRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    credentials: dict[str, Any] = Field(
        description="Write-only replacement vendor credentials to encrypt under active ENCRYPTION_KEY."
    )
    clear_last_error: bool = True

    @field_validator("credentials")
    @classmethod
    def require_non_empty_rotation_credentials(cls, value: dict[str, Any]) -> dict[str, Any]:
        if not value:
            raise ValueError("Credentials object must contain at least one key.")
        return value


class AwsInspectorWebhookResponse(BaseModel):
    """Response returned after verifying and ingesting a signed EventBridge Inspector2 finding."""

    model_config = ConfigDict(extra="forbid")

    connector_id: UUID
    tenant_id: UUID
    finding_arn: str
    outcome: str
    payload_sha256: str
    received_at: datetime


class GenericWebhookResponse(BaseModel):
    """Response returned after verifying and ingesting a signed generic connector webhook payload."""

    model_config = ConfigDict(extra="forbid")

    connector_id: UUID
    tenant_id: UUID
    ingested_count: int
    new_count: int
    updated_count: int
    closed_count: int
    failed_count: int
    errors: list[str] = Field(default_factory=list)
    payload_sha256: str
    received_at: datetime


class GenericMappingPreviewRequest(BaseModel):
    """Dry-run mapping preview request using sample JSON or CSV data (no persistence, no HTTP calls)."""

    model_config = ConfigDict(extra="forbid")

    mapping: dict[str, Any]
    sample_payload: Any
    payload_format: str = Field(default="json", pattern="^(json|csv)$")
    csv_delimiter: str = Field(default=",", min_length=1, max_length=1)


class GenericMappingPreviewResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    total_extracted: int
    preview_count: int
    failed_count: int
    findings: list[dict[str, Any]]
    errors: list[str]
    payload_sha256: str


class MappingTemplateCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=2, max_length=120)
    description: str | None = Field(default=None, max_length=1000)
    mode: str = Field(default="rest_pull", pattern="^(rest_pull|webhook|file_fetch)$")
    vendor_hint: str | None = Field(default=None, max_length=80)
    definition: dict[str, Any]

    @field_validator("name", mode="before")
    @classmethod
    def strip_template_name(cls, value: object) -> object:
        return value.strip() if isinstance(value, str) else value


class MappingTemplateImportRequest(BaseModel):
    """Portable tenant-scoped mapping template import payload (strictly credential-free)."""

    model_config = ConfigDict(extra="forbid")

    schema_version: str = Field(default="1.0", min_length=1, max_length=16)
    name: str = Field(min_length=2, max_length=120)
    description: str | None = Field(default=None, max_length=1000)
    mode: str = Field(default="rest_pull", pattern="^(rest_pull|webhook|file_fetch)$")
    vendor_hint: str | None = Field(default=None, max_length=80)
    definition: dict[str, Any]
    exported_at: datetime | None = None

    @field_validator("name", mode="before")
    @classmethod
    def strip_import_name(cls, value: object) -> object:
        return value.strip() if isinstance(value, str) else value


class MappingTemplateResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: UUID
    tenant_id: UUID
    name: str
    description: str | None = None
    mode: str
    vendor_hint: str | None = None
    schema_version: str
    definition: dict[str, Any]
    created_by_user_id: UUID | None = None
    created_at: datetime
    updated_at: datetime


class MappingTemplateExportResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: str
    exported_at: datetime
    name: str
    description: str | None = None
    mode: str
    vendor_hint: str | None = None
    definition: dict[str, Any]


class MappingTemplateListResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    items: list[MappingTemplateResponse]
    total: int
    limit: int
    next_cursor: str | None = None
    has_more: bool = False


