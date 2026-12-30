"""Pydantic request and response schemas for vulnerability assessments & audit-tracked reports."""

from __future__ import annotations

from datetime import datetime
from typing import Any
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, model_validator

from app.models.assessment import (
    AssessmentReportFormat,
    AssessmentReportType,
    AssessmentScopeType,
    AssessmentStatus,
)


class AssessmentCreateRequest(BaseModel):
    """Capture a point-in-time vulnerability and configuration posture snapshot over a scope."""

    model_config = ConfigDict(extra="forbid")

    title: str = Field(min_length=2, max_length=200)
    scope_type: AssessmentScopeType
    scope_id: UUID | None = None
    asset_ids: list[UUID] = Field(default_factory=list, max_length=500)
    previous_assessment_id: UUID | None = None

    @model_validator(mode="after")
    def _validate_scope_fields(self) -> AssessmentCreateRequest:
        if self.scope_type in {AssessmentScopeType.DOMAIN, AssessmentScopeType.GROUP}:
            if self.scope_id is None:
                raise ValueError(
                    f"scope_id is required when scope_type is '{self.scope_type.value}'."
                )
        elif self.scope_type == AssessmentScopeType.ASSETS:
            if not self.asset_ids:
                raise ValueError(
                    "asset_ids must contain at least one asset ID when scope_type is 'assets'."
                )
            if self.scope_id is not None:
                raise ValueError("scope_id must be omitted when scope_type is 'assets'.")
        elif self.scope_type == AssessmentScopeType.TENANT and self.scope_id is not None:
            raise ValueError("scope_id must be omitted when scope_type is 'tenant'.")
        return self


class AssessmentSummaryResponse(BaseModel):
    """Compact summary representation of an immutable vulnerability assessment snapshot."""

    model_config = ConfigDict(from_attributes=True)

    id: UUID
    tenant_id: UUID
    title: str
    scope_type: AssessmentScopeType
    scope_id: UUID | None
    asset_ids: list[str]
    scope_group_ids: list[str]
    status: AssessmentStatus
    created_by_user_id: UUID | None
    created_by_email: str | None
    previous_assessment_id: UUID | None
    risk_summary: dict[str, Any]
    config_summary: dict[str, Any]
    diff_summary: dict[str, Any]
    snapshot_sha256: str
    captured_at: datetime
    created_at: datetime


class AssessmentListResponse(BaseModel):
    items: list[AssessmentSummaryResponse]
    total: int


class AssessmentDetailResponse(AssessmentSummaryResponse):
    """Full point-in-time assessment snapshot including inputs metadata, findings, and config checks."""

    inputs_snapshot: dict[str, Any]
    findings_snapshot: list[dict[str, Any]]
    config_results_snapshot: list[dict[str, Any]]


class AssessmentDiffResponse(BaseModel):
    """Deterministic comparison between a target assessment and a baseline assessment."""

    assessment_id: UUID
    against_assessment_id: UUID | None
    has_baseline: bool
    previous_open_count: int
    current_open_count: int
    net_open_delta: int
    new_count: int
    fixed_count: int
    unchanged_count: int
    items: list[dict[str, Any]]


class AssessmentReportCreateRequest(BaseModel):
    """Generate and audit-log an executive, technical, or compliance assessment report."""

    model_config = ConfigDict(extra="forbid")

    report_type: AssessmentReportType
    format: AssessmentReportFormat
    title: str | None = Field(default=None, max_length=200)


class AssessmentReportSummaryResponse(BaseModel):
    """Metadata and cryptographic digest for a generated assessment report."""

    model_config = ConfigDict(from_attributes=True)

    id: UUID
    assessment_id: UUID
    requested_by_user_id: UUID | None
    requested_by_email: str
    report_type: AssessmentReportType
    format: AssessmentReportFormat
    title: str
    filename: str
    content_type: str
    size_bytes: int
    content_sha256: str
    generation_metadata: dict[str, Any]
    expires_at: datetime
    created_at: datetime


class AssessmentReportListResponse(BaseModel):
    items: list[AssessmentReportSummaryResponse]
    total: int
