"""Service adapter loading scoped findings to generate per-asset and fleet patch plans."""

from __future__ import annotations

from dataclasses import asdict
from typing import Any
from uuid import UUID

from app.core.errors import NotFoundError
from app.core.security import Principal, Role
from app.repositories.asset_repository import AssetRepository
from app.repositories.finding_repository import FindingRepository
from app.schemas.patch_plan import (
    AssetPatchPlanResponse,
    FleetPatchPlanResponse,
    FleetSortKeyLiteral,
)
from app.services.patch_plan import (
    PatchFindingInput,
    build_asset_patch_plan,
    build_fleet_patch_plan,
)

ACTIONABLE_STATUSES: tuple[str, ...] = (
    "open",
    "assigned",
    "in_progress",
    "reopened",
    "possibly_fixed",
)


class PatchPlanService:
    def __init__(
        self,
        *,
        finding_repo: FindingRepository,
        asset_repo: AssetRepository | None = None,
    ) -> None:
        self._finding_repo = finding_repo
        self._asset_repo = asset_repo

    def _entry_to_input(self, entry: dict[str, Any]) -> PatchFindingInput:
        finding = entry["finding"]
        asset = entry["asset"]
        vuln = entry["vulnerability"]
        return PatchFindingInput(
            finding_id=str(finding.id),
            asset_id=str(asset.id),
            asset_name=asset.name,
            cve_or_id=vuln.cve_id or vuln.external_id,
            title=vuln.title,
            severity=str(finding.severity),
            risk_score=float(finding.risk_score or 0.0),
            cvss_score=float(vuln.cvss_score) if vuln.cvss_score is not None else None,
            is_kev=bool(vuln.is_kev),
            internet_exposed=bool(asset.internet_exposed),
            status=str(finding.status),
            os_family=getattr(asset, "os", None),
            os_name=getattr(asset, "os", None),
            os_version=getattr(asset, "os_version", None),
            match_evidence=dict(getattr(finding, "match_evidence", None) or {}) or None,
        )

    def _allowed_groups(self, principal: Principal) -> set[UUID] | None:
        if principal.role in (Role.PLATFORM_ADMIN, Role.TENANT_ADMIN, Role.AUDITOR, Role.EXECUTIVE):
            return None
        return set(principal.group_ids or ())

    async def get_asset_patch_plan(
        self,
        *,
        principal: Principal,
        asset_id: UUID,
    ) -> AssetPatchPlanResponse:
        asset = None
        if self._asset_repo is not None:
            asset = await self._asset_repo.get_by_id(
                tenant_id=principal.tenant_id,
                asset_id=asset_id,
            )
            if asset is None:
                raise NotFoundError("Asset not found.")
        rows, _, _ = await self._finding_repo.list_findings(
            tenant_id=principal.tenant_id,
            allowed_group_ids=self._allowed_groups(principal),
            asset_id=asset_id,
            statuses=ACTIONABLE_STATUSES,
            limit=500,
            offset=0,
        )
        inputs = [self._entry_to_input(r) for r in rows]
        asset_name = (
            asset.name if asset is not None else (inputs[0].asset_name if inputs else str(asset_id))
        )
        os_name = (
            getattr(asset, "os", None)
            if asset is not None
            else (inputs[0].os_name if inputs else None)
        )
        os_ver = (
            getattr(asset, "os_version", None)
            if asset is not None
            else (inputs[0].os_version if inputs else None)
        )
        plan = build_asset_patch_plan(
            asset_id=str(asset_id),
            asset_name=asset_name,
            findings=inputs,
            os_family=os_name,
            os_name=os_name,
            os_version=os_ver,
        )
        return AssetPatchPlanResponse.model_validate(asdict(plan))

    async def get_fleet_patch_plan(
        self,
        *,
        principal: Principal,
        sort_by: FleetSortKeyLiteral = "risk_reduction",
        limit: int = 500,
    ) -> FleetPatchPlanResponse:
        rows, _, _ = await self._finding_repo.list_findings(
            tenant_id=principal.tenant_id,
            allowed_group_ids=self._allowed_groups(principal),
            statuses=ACTIONABLE_STATUSES,
            limit=max(1, min(limit, 1000)),
            offset=0,
        )
        inputs = [self._entry_to_input(r) for r in rows]
        plan = build_fleet_patch_plan(inputs, sort_by=sort_by)
        return FleetPatchPlanResponse.model_validate(asdict(plan))
