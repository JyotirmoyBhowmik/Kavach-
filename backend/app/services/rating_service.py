from __future__ import annotations

from datetime import UTC, datetime
from typing import Literal
from uuid import UUID

from app.core.errors import NotFoundError
from app.core.logging import request_id_ctx
from app.core.security import Principal, Role, enforce_object_access_with_audit
from app.models.rating import TenantRatingConfig
from app.repositories.audit_repository import AuditRepository
from app.repositories.rating_repository import RatingRepository, rating_config_from_row
from app.schemas.rating import (
    AssetRatingDetailResponse,
    RatingContributionResponse,
    RatingRecomputeResponse,
    RatingSummaryResponse,
    RatingTrendPointResponse,
    RatingTrendResponse,
    ScopeRatingItemResponse,
    TenantRatingConfigResponse,
    TenantRatingConfigUpdateRequest,
)
from app.services.ratings import (
    DEFAULT_RATING_CONFIG,
    build_rating_trend_90d,
    compute_asset_rating,
    rating_scope_key,
)


def _config_response(
    *,
    tenant_id: UUID,
    row: TenantRatingConfig | None,
    recomputed_assets_count: int = 0,
) -> TenantRatingConfigResponse:
    cfg = rating_config_from_row(row) if row is not None else DEFAULT_RATING_CONFIG
    return TenantRatingConfigResponse(
        tenant_id=tenant_id,
        risk_score_weight=cfg.risk_score_weight,
        kev_extra_weight=cfg.kev_extra_weight,
        exposure_extra_weight=cfg.exposure_extra_weight,
        low_diminishing_cap=cfg.low_diminishing_cap,
        medium_diminishing_cap=cfg.medium_diminishing_cap,
        high_diminishing_cap=cfg.high_diminishing_cap,
        critical_diminishing_cap=cfg.critical_diminishing_cap,
        grade_a_min=cfg.grade_a_min,
        grade_b_min=cfg.grade_b_min,
        grade_c_min=cfg.grade_c_min,
        grade_d_min=cfg.grade_d_min,
        is_custom=row is not None,
        updated_at=getattr(row, "updated_at", None),
        recomputed_assets_count=recomputed_assets_count,
    )


class RatingService:
    """Service managing configurable security ratings, asset breakdowns, and 90-day trends."""

    def __init__(self, *, rating_repo: RatingRepository, audit_repo: AuditRepository) -> None:
        self._repo = rating_repo
        self._audit = audit_repo

    async def get_config(self, *, principal: Principal) -> TenantRatingConfigResponse:
        row = await self._repo.get_config(tenant_id=principal.tenant_id)
        return _config_response(tenant_id=principal.tenant_id, row=row)

    async def update_config(
        self,
        *,
        payload: TenantRatingConfigUpdateRequest,
        principal: Principal,
        ip_address: str | None = None,
    ) -> TenantRatingConfigResponse:
        values = payload.model_dump()
        saved = await self._repo.upsert_config(
            tenant_id=principal.tenant_id,
            values=values,
            updated_by_user_id=principal.user_id,
        )
        recomputed, _, tenant_sum, _, _ = await self._repo.recompute_tenant_ratings(
            tenant_id=principal.tenant_id,
            record_snapshots=True,
        )
        await self._audit.create_event(
            tenant_id=principal.tenant_id,
            actor_user_id=principal.user_id,
            actor_email=principal.email,
            action="tenant.rating_config_updated",
            target_type="tenant_rating_config",
            target_id=str(principal.tenant_id),
            request_id=request_id_ctx.get(),
            ip_address=ip_address,
            outcome="success",
            details={
                "recomputed_assets_count": recomputed,
                "tenant_score": tenant_sum.score,
                "tenant_grade": tenant_sum.grade,
                "weights": {
                    "risk_score_weight": payload.risk_score_weight,
                    "kev_extra_weight": payload.kev_extra_weight,
                    "exposure_extra_weight": payload.exposure_extra_weight,
                },
            },
        )
        return _config_response(
            tenant_id=principal.tenant_id,
            row=saved,
            recomputed_assets_count=recomputed,
        )

    async def get_asset_rating(
        self,
        *,
        asset_id: UUID,
        principal: Principal,
        ip_address: str | None = None,
    ) -> AssetRatingDetailResponse:
        ctx = await self._repo.get_asset_with_context(
            tenant_id=principal.tenant_id,
            asset_id=asset_id,
        )
        if ctx is None:
            raise NotFoundError("Asset not found.")
        asset, group, domain = ctx
        await enforce_object_access_with_audit(
            principal,
            asset,
            target_type="asset",
            target_id=str(asset_id),
            record_denial=self._audit.create_event,
            ip_address=ip_address,
        )
        stored = await self._repo.get_asset_rating(
            tenant_id=principal.tenant_id,
            asset_id=asset_id,
        )
        if stored is None:
            await self._repo.recompute_tenant_ratings(
                tenant_id=principal.tenant_id,
                record_snapshots=True,
            )
            stored = await self._repo.get_asset_rating(
                tenant_id=principal.tenant_id,
                asset_id=asset_id,
            )

        now = datetime.now(UTC)
        if stored is None:
            fallback = compute_asset_rating((), internet_exposed=bool(asset.internet_exposed))
            breakdown = fallback.to_dict()
            computed_at = now
            score, grade = fallback.score, fallback.grade
            open_cnt = kev_cnt = exp_cnt = 0
        else:
            breakdown = stored.breakdown_json or {}
            computed_at = stored.computed_at
            score = float(stored.score)
            grade = str(stored.grade)
            open_cnt = int(stored.open_findings_count)
            kev_cnt = int(stored.kev_count)
            exp_cnt = int(stored.internet_exposed_count)

        raw_contribs = breakdown.get("contributions") or []
        contribs = [
            RatingContributionResponse(**item) for item in raw_contribs if isinstance(item, dict)
        ]
        return AssetRatingDetailResponse(
            asset_id=asset.id,
            asset_name=asset.name,
            owner_group_id=asset.owner_group_id,
            owner_group_name=group.name if group else str(asset.owner_group_id),
            domain_id=domain.id if domain else None,
            domain_name=domain.name if domain else None,
            score=score,
            grade=grade,
            open_findings_count=open_cnt,
            kev_count=kev_cnt,
            internet_exposed_count=exp_cnt,
            total_penalty=float(breakdown.get("total_penalty", round(100.0 - score, 2))),
            raw_penalty=float(breakdown.get("raw_penalty", round(100.0 - score, 2))),
            contributions=contribs,
            computed_at=computed_at,
        )

    async def get_summary(self, *, principal: Principal) -> RatingSummaryResponse:
        now = datetime.now(UTC)
        cfg = rating_config_from_row(await self._repo.get_config(tenant_id=principal.tenant_id))
        _, _, tenant_sum, domain_sums, group_sums = await self._repo.recompute_tenant_ratings(
            tenant_id=principal.tenant_id,
            now=now,
            record_snapshots=True,
        )
        domains = await self._repo.list_domains(tenant_id=principal.tenant_id)
        groups = await self._repo.list_groups(tenant_id=principal.tenant_id)

        tenant_wide = principal.has_tenant_wide_read or principal.role == Role.EXECUTIVE
        allowed_groups = set(principal.group_ids)
        if not tenant_wide:
            groups = [g for g in groups if g.id in allowed_groups]
            allowed_domain_ids = {g.domain_id for g in groups}
            domains = [d for d in domains if d.id in allowed_domain_ids]

        domain_items = [
            ScopeRatingItemResponse(
                scope_type="domain",
                scope_id=d.id,
                scope_name=d.name,
                score=domain_sums[d.id].score if d.id in domain_sums else 100.0,
                grade=domain_sums[d.id].grade if d.id in domain_sums else "A",
                asset_count=domain_sums[d.id].asset_count if d.id in domain_sums else 0,
                open_findings_count=(
                    domain_sums[d.id].open_findings_count if d.id in domain_sums else 0
                ),
                kev_count=domain_sums[d.id].kev_count if d.id in domain_sums else 0,
                internet_exposed_count=(
                    domain_sums[d.id].internet_exposed_count if d.id in domain_sums else 0
                ),
                worst_asset_score=(
                    domain_sums[d.id].worst_asset_score if d.id in domain_sums else None
                ),
                grade_distribution=(
                    domain_sums[d.id].grade_distribution
                    if d.id in domain_sums
                    else {"A": 0, "B": 0, "C": 0, "D": 0, "F": 0}
                ),
            )
            for d in domains
        ]
        group_items = [
            ScopeRatingItemResponse(
                scope_type="group",
                scope_id=g.id,
                scope_name=g.name,
                score=group_sums[g.id].score if g.id in group_sums else 100.0,
                grade=group_sums[g.id].grade if g.id in group_sums else "A",
                asset_count=group_sums[g.id].asset_count if g.id in group_sums else 0,
                open_findings_count=(
                    group_sums[g.id].open_findings_count if g.id in group_sums else 0
                ),
                kev_count=group_sums[g.id].kev_count if g.id in group_sums else 0,
                internet_exposed_count=(
                    group_sums[g.id].internet_exposed_count if g.id in group_sums else 0
                ),
                worst_asset_score=(
                    group_sums[g.id].worst_asset_score if g.id in group_sums else None
                ),
                grade_distribution=(
                    group_sums[g.id].grade_distribution
                    if g.id in group_sums
                    else {"A": 0, "B": 0, "C": 0, "D": 0, "F": 0}
                ),
            )
            for g in groups
        ]

        snaps = await self._repo.list_snapshots(
            tenant_id=principal.tenant_id,
            scope_key="tenant",
            days=90,
            today=now.date(),
        )
        trend = build_rating_trend_90d(
            snaps,
            today=now.date(),
            days=90,
            fallback_score=tenant_sum.score,
            fallback_grade=tenant_sum.grade,
            fallback_asset_count=tenant_sum.asset_count,
            fallback_open_count=tenant_sum.open_findings_count,
            fallback_kev_count=tenant_sum.kev_count,
            config=cfg,
        )

        return RatingSummaryResponse(
            tenant=ScopeRatingItemResponse(
                scope_type="tenant",
                scope_id=None,
                scope_name="Organization",
                score=tenant_sum.score,
                grade=tenant_sum.grade,
                asset_count=tenant_sum.asset_count,
                open_findings_count=tenant_sum.open_findings_count,
                kev_count=tenant_sum.kev_count,
                internet_exposed_count=tenant_sum.internet_exposed_count,
                worst_asset_score=tenant_sum.worst_asset_score,
                grade_distribution=tenant_sum.grade_distribution,
            ),
            domains=domain_items,
            groups=group_items,
            trend_90d=[
                RatingTrendPointResponse(
                    date=p.snapshot_date.isoformat(),
                    score=p.score,
                    grade=p.grade,
                    asset_count=p.asset_count,
                    open_findings_count=p.open_findings_count,
                    kev_count=p.kev_count,
                    observed=p.observed,
                )
                for p in trend
            ],
            generated_at=now,
        )

    async def get_trend(
        self,
        *,
        principal: Principal,
        scope_type: Literal["tenant", "domain", "group"] = "tenant",
        scope_id: UUID | None = None,
        days: int = 90,
    ) -> RatingTrendResponse:
        now = datetime.now(UTC)
        key = rating_scope_key(scope_type, scope_id)
        cfg = rating_config_from_row(await self._repo.get_config(tenant_id=principal.tenant_id))
        snaps = await self._repo.list_snapshots(
            tenant_id=principal.tenant_id,
            scope_key=key,
            days=days,
            today=now.date(),
        )
        fallback_score = snaps[-1].score if snaps else 100.0
        trend = build_rating_trend_90d(
            snaps,
            today=now.date(),
            days=days,
            fallback_score=fallback_score,
            config=cfg,
        )
        return RatingTrendResponse(
            scope_type=scope_type,
            scope_id=scope_id if scope_type != "tenant" else None,
            days=days,
            items=[
                RatingTrendPointResponse(
                    date=p.snapshot_date.isoformat(),
                    score=p.score,
                    grade=p.grade,
                    asset_count=p.asset_count,
                    open_findings_count=p.open_findings_count,
                    kev_count=p.kev_count,
                    observed=p.observed,
                )
                for p in trend
            ],
        )

    async def recompute(
        self,
        *,
        principal: Principal,
        ip_address: str | None = None,
    ) -> RatingRecomputeResponse:
        now = datetime.now(UTC)
        recomputed, snaps_updated, tenant_sum, _, _ = await self._repo.recompute_tenant_ratings(
            tenant_id=principal.tenant_id,
            now=now,
            record_snapshots=True,
        )
        await self._audit.create_event(
            tenant_id=principal.tenant_id,
            actor_user_id=principal.user_id,
            actor_email=principal.email,
            action="tenant.ratings_recomputed",
            target_type="tenant_rating",
            target_id=str(principal.tenant_id),
            request_id=request_id_ctx.get(),
            ip_address=ip_address,
            outcome="success",
            details={
                "recomputed_assets_count": recomputed,
                "snapshots_updated": snaps_updated,
                "tenant_score": tenant_sum.score,
                "tenant_grade": tenant_sum.grade,
            },
        )
        return RatingRecomputeResponse(
            recomputed_assets_count=recomputed,
            snapshots_updated=snaps_updated,
            tenant_score=tenant_sum.score,
            tenant_grade=tenant_sum.grade,
            computed_at=now,
        )
