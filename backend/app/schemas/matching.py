"""Pydantic v2 request and response schemas for vulnerability matching & VEX suppressions."""

from __future__ import annotations

from datetime import datetime
from typing import Any
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.models.matching import MatchJobStatus, MatchTriggerType, VexJustification, VexState


class MatchRunRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    asset_ids: list[UUID] | None = Field(default=None, max_length=100)
    full_rescan: bool = False
    max_assets: int | None = Field(default=None, ge=1, le=200)
    time_budget_seconds: float | None = Field(default=None, ge=0.25, le=45.0)


class MatchRunSummaryResponse(BaseModel):
    tenant_id: UUID
    status: MatchJobStatus
    trigger_type: MatchTriggerType
    assets_evaluated: int = 0
    findings_created: int = 0
    findings_updated: int = 0
    findings_closed: int = 0
    findings_suppressed: int = 0
    has_more_work: bool = False
    elapsed_seconds: float = 0.0


class MatchJobStatusResponse(BaseModel):
    tenant_id: UUID
    status: MatchJobStatus
    trigger_type: MatchTriggerType
    pending_rematch: bool = False
    pending_assets_count: int = 0
    cursor_asset_id: UUID | None = None
    last_kb_watermark_at: datetime | None = None
    last_started_at: datetime | None = None
    last_completed_at: datetime | None = None
    last_duration_seconds: float | None = None
    assets_evaluated: int = 0
    findings_created: int = 0
    findings_updated: int = 0
    findings_closed: int = 0
    findings_suppressed: int = 0
    last_error: str | None = None
    summary: dict[str, Any] = Field(default_factory=dict)


class VexSuppressionCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    cve_or_advisory_id: str = Field(min_length=3, max_length=96)
    state: VexState = VexState.NOT_AFFECTED
    justification: VexJustification | None = None
    impact_statement: str | None = Field(default=None, max_length=4000)
    asset_id: UUID | None = None
    package_name: str | None = Field(default=None, max_length=255)
    ecosystem: str | None = Field(default=None, max_length=64)
    expires_at: datetime | None = None

    @field_validator("cve_or_advisory_id")
    @classmethod
    def _clean_cve_or_adv(cls, value: str) -> str:
        cleaned = value.strip().upper()
        if len(cleaned) < 3:
            raise ValueError("CVE or advisory identifier must be at least 3 characters.")
        return cleaned

    @field_validator("impact_statement", "package_name", "ecosystem")
    @classmethod
    def _strip_optional_text(cls, value: str | None) -> str | None:
        if value is None:
            return None
        cleaned = value.strip()
        return cleaned or None


class VexSuppressionResponse(BaseModel):
    id: UUID
    tenant_id: UUID
    cve_or_advisory_id: str
    state: VexState
    justification: str | None = None
    impact_statement: str | None = None
    asset_id: UUID | None = None
    package_name: str | None = None
    ecosystem: str | None = None
    active: bool
    expires_at: datetime | None = None
    created_by_user_id: UUID | None = None
    created_by_email: str | None = None
    created_at: datetime
    updated_at: datetime


class VexSuppressionListResponse(BaseModel):
    items: list[VexSuppressionResponse]
    total: int
