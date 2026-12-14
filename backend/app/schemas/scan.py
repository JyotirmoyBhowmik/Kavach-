from __future__ import annotations

from datetime import datetime
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field

from app.models.asset import Environment
from app.models.scan import FindingStatus, ScannerType, ScanStatus, ScanType, Severity


class ScanErrorEntryResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    record_index: int
    message: str
    context: str | None = None


class ScanResponse(BaseModel):
    """Public scan job status and metrics (stored filesystem path is intentionally excluded)."""

    model_config = ConfigDict(extra="forbid")

    id: UUID
    tenant_id: UUID
    organization_id: UUID
    owner_group_id: UUID
    owner_team_id: UUID
    uploaded_by_user_id: UUID | None
    scanner: ScannerType
    scan_type: ScanType
    default_environment: Environment
    status: ScanStatus
    original_filename: str
    file_sha256: str
    file_size_bytes: int
    total_records: int
    new_count: int
    updated_count: int
    reopened_count: int
    possibly_fixed_count: int
    failed_count: int
    assets_created_count: int
    error_log: list[ScanErrorEntryResponse]
    celery_task_id: str | None
    started_at: datetime | None
    completed_at: datetime | None
    created_at: datetime
    updated_at: datetime


class ScanListResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    items: list[ScanResponse]
    total: int
    page: int
    page_size: int
    total_pages: int
    next_cursor: str | None = None
    has_more: bool = False


class IngestedFindingSummary(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: UUID
    asset_id: UUID
    asset_name: str
    vulnerability_id: UUID
    vulnerability_external_id: str
    title: str
    scanner: str
    winning_source: str | None = None
    seen_sources: list[str] = Field(default_factory=list)
    seen_by_label: str | None = None
    has_source_conflict: bool = False
    conflict_summary: str | None = None
    status: FindingStatus
    severity: Severity
    port: int | None
    protocol: str | None
    location: str | None
    first_seen_at: datetime
    last_seen_at: datetime
    reopened_count: int


class ScanFindingsResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    scan_id: UUID
    items: list[IngestedFindingSummary]
    total: int
