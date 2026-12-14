from __future__ import annotations

from datetime import datetime
from typing import Any, Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.models.connector import (
    AssetMatchCandidateStatus,
    FindingSourceState,
    MatchConfidenceTier,
)
from app.models.scan import FindingStatus, Severity


class AssetIdentifierItem(BaseModel):
    """Canonical asset identifier linked to an asset."""

    id: UUID
    asset_id: UUID
    kind: str
    value: str
    source: str
    source_display_name: str
    created_at: datetime
    updated_at: datetime


class AssetSummaryCompact(BaseModel):
    """Compact asset snapshot embedded in match-review candidates."""

    id: UUID
    name: str
    hostname: str | None = None
    ip: str | None = None
    environment: str
    owner_group_id: UUID
    identifiers: list[AssetIdentifierItem] = Field(default_factory=list)


class AssetMatchCandidateResponse(BaseModel):
    """Flagged low-confidence asset match awaiting manual merge or dismissal."""

    id: UUID
    tenant_id: UUID
    source_asset_id: UUID
    target_asset_id: UUID
    source_asset: AssetSummaryCompact | None = None
    target_asset: AssetSummaryCompact | None = None
    match_kind: str
    match_value: str
    confidence_tier: MatchConfidenceTier
    confidence_score: int
    status: AssetMatchCandidateStatus
    reason: str
    detected_source: str
    detected_source_display_name: str
    resolved_by_user_id: UUID | None = None
    resolved_at: datetime | None = None
    created_at: datetime
    updated_at: datetime


class AssetMatchCandidateListResponse(BaseModel):
    items: list[AssetMatchCandidateResponse]
    total: int
    pending_count: int


class ResolveMatchCandidateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    action: Literal["approve_merge", "dismiss"]
    target_asset_id: UUID | None = None
    reason: str | None = Field(default=None, max_length=500)


class ManualAssetMergeRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    source_asset_ids: list[UUID] = Field(min_length=1, max_length=20)
    target_asset_id: UUID
    reason: str | None = Field(default=None, max_length=500)


class AssetMergeResponse(BaseModel):
    event_id: UUID
    target_asset_id: UUID
    merged_asset_ids: list[UUID]
    identifiers_moved: int
    finding_sources_relinked: int
    findings_consolidated: int
    conflicts_detected: int
    merged_at: datetime


class AssetSplitRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    new_asset_name: str = Field(min_length=2, max_length=160)
    identifier_ids: list[UUID] = Field(default_factory=list, max_length=100)
    sources_to_move: list[str] = Field(default_factory=list, max_length=25)
    hostname: str | None = Field(default=None, max_length=255)
    ip: str | None = Field(default=None, max_length=45)
    reason: str | None = Field(default=None, max_length=500)


class AssetSplitResponse(BaseModel):
    event_id: UUID
    original_asset_id: UUID
    new_asset_id: UUID
    new_asset_name: str
    identifiers_moved: int
    finding_sources_moved: int
    findings_recalculated: int
    split_at: datetime


class AssetMergeEventResponse(BaseModel):
    id: UUID
    tenant_id: UUID
    action: Literal["merge", "split"]
    primary_asset_id: UUID
    secondary_asset_id: UUID
    moved_identifiers: list[dict[str, Any]] = Field(default_factory=list)
    moved_finding_sources: list[dict[str, Any]] = Field(default_factory=list)
    actor_user_id: UUID | None = None
    reason: str | None = None
    created_at: datetime


class FindingSourceDetailResponse(BaseModel):
    """Per-source provenance row preserved under a canonical deduplicated finding."""

    id: UUID
    finding_id: UUID
    source: str
    source_display_name: str
    source_finding_id: str
    source_severity: str
    source_score: float | None = None
    state: FindingSourceState
    first_seen: datetime
    last_seen: datetime
    verified_fix_at: datetime | None = None
    source_asset_id: UUID | None = None


class DeduplicatedFindingResponse(BaseModel):
    """Canonical finding deduplicated per (asset, vulnerability) with full source attribution & conflicts."""

    id: UUID
    tenant_id: UUID
    asset_id: UUID
    asset_name: str
    owner_group_id: UUID
    vulnerability_id: UUID
    vulnerability_external_id: str
    title: str
    status: FindingStatus
    severity: Severity
    cvss_score: float | None = None
    winning_source: str
    winning_source_display_name: str
    seen_sources: list[str] = Field(default_factory=list)
    seen_by_label: str
    has_source_conflict: bool = False
    conflict_summary: str | None = None
    first_seen_at: datetime
    last_seen_at: datetime
    reopened_count: int = 0
    sources: list[FindingSourceDetailResponse] = Field(default_factory=list)


class DeduplicatedFindingListResponse(BaseModel):
    items: list[DeduplicatedFindingResponse]
    total: int
    conflict_count: int
    multi_source_count: int


class TenantSourcePriorityResponse(BaseModel):
    tenant_id: UUID
    source_order: list[str]
    display_labels: dict[str, str]
    is_custom: bool
    updated_at: datetime | None = None


class TenantSourcePriorityUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    source_order: list[str] = Field(min_length=1, max_length=32)

    @field_validator("source_order")
    @classmethod
    def _validate_source_order(cls, values: list[str]) -> list[str]:
        cleaned: list[str] = []
        for raw in values:
            item = raw.strip().lower()
            if not item or len(item) > 64:
                raise ValueError("Each source identifier must be 1-64 characters.")
            if item not in cleaned:
                cleaned.append(item)
        if not cleaned:
            raise ValueError("source_order must contain at least one source.")
        return cleaned
