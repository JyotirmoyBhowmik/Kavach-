"""Pydantic response schemas for per-asset and fleet-level suggested patch plans."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field

FixStatusLiteral = Literal["fix_available", "no_fix_available", "wont_fix"]
FleetSortKeyLiteral = Literal["risk_reduction", "cves_resolved", "hosts_affected", "highest_cvss"]


class PatchPlanItemResponse(BaseModel):
    package_name: str
    ecosystem: str
    installed_versions: list[str] = Field(default_factory=list)
    target_version: str | None = None
    suggested_command: str
    package_manager: str
    command_disclaimer: str
    reboot_required: bool = False
    reboot_reason: str | None = None
    cves_resolved: list[str] = Field(default_factory=list)
    cves_remaining_unfixed: list[str] = Field(default_factory=list)
    highest_cvss: float | None = None
    total_risk_reduction: float = 0.0
    has_kev: bool = False
    finding_ids: list[str] = Field(default_factory=list)
    kb_article_ids: list[str] = Field(default_factory=list)


class UnfixableFindingActionResponse(BaseModel):
    finding_id: str
    asset_id: str
    asset_name: str
    cve_or_id: str
    title: str
    fix_status: FixStatusLiteral
    package_name: str | None = None
    ecosystem: str | None = None
    installed_version: str | None = None
    severity: str
    cvss_score: float | None = None
    risk_score: float = 0.0
    is_kev: bool = False
    mitigation_guidance: str


class AssetPatchPlanResponse(BaseModel):
    asset_id: str
    asset_name: str
    os_label: str
    total_fixable_cves: int = 0
    total_unfixable_findings: int = 0
    total_risk_reduction: float = 0.0
    reboot_required: bool = False
    command_disclaimer: str
    items: list[PatchPlanItemResponse] = Field(default_factory=list)
    unfixable_items: list[UnfixableFindingActionResponse] = Field(default_factory=list)


class FleetPatchActionResponse(BaseModel):
    package_name: str
    ecosystem: str
    summary: str
    hosts_affected: int = 0
    asset_ids: list[str] = Field(default_factory=list)
    asset_names: list[str] = Field(default_factory=list)
    target_versions: list[str] = Field(default_factory=list)
    cves_resolved_count: int = 0
    cves_resolved: list[str] = Field(default_factory=list)
    highest_cvss: float | None = None
    total_risk_reduction: float = 0.0
    has_kev: bool = False
    reboot_required: bool = False
    suggested_command: str
    command_disclaimer: str


class FleetPatchPlanResponse(BaseModel):
    total_hosts_with_actions: int = 0
    total_unique_cves_fixable: int = 0
    total_risk_reduction: float = 0.0
    total_no_fix_available: int = 0
    total_wont_fix: int = 0
    sort_by: FleetSortKeyLiteral = "risk_reduction"
    command_disclaimer: str
    actions: list[FleetPatchActionResponse] = Field(default_factory=list)
    unfixable_items: list[UnfixableFindingActionResponse] = Field(default_factory=list)
