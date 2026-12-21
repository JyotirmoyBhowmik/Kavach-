from __future__ import annotations

from datetime import datetime
from typing import Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, model_validator


class RatingContributionResponse(BaseModel):
    component: str
    label: str
    finding_count: int = Field(ge=0)
    raw_strength: float = Field(ge=0.0)
    cap: float = Field(ge=0.0)
    penalty_points: float = Field(ge=0.0)
    explanation: str


class TenantRatingConfigResponse(BaseModel):
    tenant_id: UUID
    risk_score_weight: float = Field(ge=0.0, le=5.0)
    kev_extra_weight: float = Field(ge=0.0, le=60.0)
    exposure_extra_weight: float = Field(ge=0.0, le=40.0)
    low_diminishing_cap: float = Field(ge=1.0, le=40.0)
    medium_diminishing_cap: float = Field(ge=1.0, le=60.0)
    high_diminishing_cap: float = Field(ge=1.0, le=80.0)
    critical_diminishing_cap: float = Field(ge=1.0, le=100.0)
    grade_a_min: float = Field(ge=1.0, le=100.0)
    grade_b_min: float = Field(ge=1.0, le=99.0)
    grade_c_min: float = Field(ge=1.0, le=98.0)
    grade_d_min: float = Field(ge=1.0, le=97.0)
    is_custom: bool = False
    updated_at: datetime | None = None
    recomputed_assets_count: int = 0


class TenantRatingConfigUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    risk_score_weight: float = Field(default=1.0, ge=0.0, le=5.0)
    kev_extra_weight: float = Field(default=30.0, ge=0.0, le=60.0)
    exposure_extra_weight: float = Field(default=15.0, ge=0.0, le=40.0)
    low_diminishing_cap: float = Field(default=12.0, ge=1.0, le=40.0)
    medium_diminishing_cap: float = Field(default=25.0, ge=1.0, le=60.0)
    high_diminishing_cap: float = Field(default=45.0, ge=1.0, le=80.0)
    critical_diminishing_cap: float = Field(default=70.0, ge=1.0, le=100.0)
    grade_a_min: float = Field(default=90.0, ge=1.0, le=100.0)
    grade_b_min: float = Field(default=80.0, ge=1.0, le=99.0)
    grade_c_min: float = Field(default=70.0, ge=1.0, le=98.0)
    grade_d_min: float = Field(default=60.0, ge=1.0, le=97.0)

    @model_validator(mode="after")
    def _validate_ordering(self) -> TenantRatingConfigUpdateRequest:
        if (
            self.risk_score_weight <= 0.0
            and self.kev_extra_weight <= 0.0
            and self.exposure_extra_weight <= 0.0
        ):
            raise ValueError("At least one rating weight must be strictly positive.")
        if not (
            self.low_diminishing_cap
            <= self.medium_diminishing_cap
            <= self.high_diminishing_cap
            <= self.critical_diminishing_cap
        ):
            raise ValueError(
                "Diminishing caps must be non-decreasing: low <= medium <= high <= critical."
            )
        if not (self.grade_a_min > self.grade_b_min > self.grade_c_min > self.grade_d_min > 0.0):
            raise ValueError("Grade thresholds must strictly decrease: A > B > C > D > 0.")
        return self


class AssetRatingDetailResponse(BaseModel):
    asset_id: UUID
    asset_name: str
    owner_group_id: UUID
    owner_group_name: str
    domain_id: UUID | None = None
    domain_name: str | None = None
    score: float = Field(ge=0.0, le=100.0)
    grade: str
    open_findings_count: int = Field(ge=0)
    kev_count: int = Field(ge=0)
    internet_exposed_count: int = Field(ge=0)
    total_penalty: float = Field(ge=0.0, le=100.0)
    raw_penalty: float = Field(ge=0.0)
    contributions: list[RatingContributionResponse]
    computed_at: datetime


class ScopeRatingItemResponse(BaseModel):
    scope_type: Literal["tenant", "domain", "group"]
    scope_id: UUID | None = None
    scope_name: str
    score: float = Field(ge=0.0, le=100.0)
    grade: str
    asset_count: int = Field(ge=0)
    open_findings_count: int = Field(ge=0)
    kev_count: int = Field(ge=0)
    internet_exposed_count: int = Field(ge=0)
    worst_asset_score: float | None = None
    grade_distribution: dict[str, int] = Field(default_factory=dict)


class RatingTrendPointResponse(BaseModel):
    date: str
    score: float = Field(ge=0.0, le=100.0)
    grade: str
    asset_count: int = Field(ge=0)
    open_findings_count: int = Field(ge=0)
    kev_count: int = Field(ge=0)
    observed: bool = True


class RatingTrendResponse(BaseModel):
    scope_type: Literal["tenant", "domain", "group"]
    scope_id: UUID | None = None
    days: int = Field(ge=1, le=365)
    items: list[RatingTrendPointResponse]


class RatingSummaryResponse(BaseModel):
    tenant: ScopeRatingItemResponse
    domains: list[ScopeRatingItemResponse]
    groups: list[ScopeRatingItemResponse]
    trend_90d: list[RatingTrendPointResponse]
    generated_at: datetime


class RatingRecomputeResponse(BaseModel):
    recomputed_assets_count: int = Field(ge=0)
    snapshots_updated: int = Field(ge=0)
    tenant_score: float = Field(ge=0.0, le=100.0)
    tenant_grade: str
    computed_at: datetime
