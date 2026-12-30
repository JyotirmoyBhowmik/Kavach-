from __future__ import annotations

from collections import defaultdict
from collections.abc import Sequence
from datetime import UTC, date, datetime, timedelta
from typing import Any
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.asset import Asset
from app.models.iam import Domain, Group
from app.models.rating import AssetRating, RatingSnapshot, TenantRatingConfig
from app.models.scan import Finding, Vulnerability
from app.repositories.base import TenantScopedRepository
from app.services.ratings import (
    DEFAULT_RATING_CONFIG,
    DailyRatingSnapshotPoint,
    RatingConfig,
    RatingFindingInput,
    ScopeAssetRatingInput,
    ScopeRatingSummary,
    compute_asset_rating,
    compute_scope_rating,
    rating_scope_key,
)


def rating_config_from_row(row: TenantRatingConfig | None) -> RatingConfig:
    """Convert an optional ORM row to a validated pure RatingConfig dataclass."""
    if row is None:
        return DEFAULT_RATING_CONFIG
    return RatingConfig(
        risk_score_weight=float(row.risk_score_weight),
        kev_extra_weight=float(row.kev_extra_weight),
        exposure_extra_weight=float(row.exposure_extra_weight),
        low_diminishing_cap=float(row.low_diminishing_cap),
        medium_diminishing_cap=float(row.medium_diminishing_cap),
        high_diminishing_cap=float(row.high_diminishing_cap),
        critical_diminishing_cap=float(row.critical_diminishing_cap),
        grade_a_min=float(row.grade_a_min),
        grade_b_min=float(row.grade_b_min),
        grade_c_min=float(row.grade_c_min),
        grade_d_min=float(row.grade_d_min),
    )


class RatingRepository(TenantScopedRepository):
    """Tenant-scoped persistence and recomputation for asset, group, domain, and tenant ratings."""

    def __init__(self, session: AsyncSession) -> None:
        super().__init__(session)

    async def get_config(self, *, tenant_id: UUID) -> TenantRatingConfig | None:
        tid = self._require_tenant_id(tenant_id)
        stmt = select(TenantRatingConfig).where(TenantRatingConfig.tenant_id == tid)
        return (await self._session.execute(stmt)).scalar_one_or_none()

    async def upsert_config(
        self,
        *,
        tenant_id: UUID,
        values: dict[str, Any],
        updated_by_user_id: UUID | None,
    ) -> TenantRatingConfig:
        tid = self._require_tenant_id(tenant_id)
        existing = await self.get_config(tenant_id=tid)
        now = datetime.now(UTC)
        if existing is None:
            record = TenantRatingConfig(
                tenant_id=tid,
                updated_by_user_id=updated_by_user_id,
                **values,
            )
            self._session.add(record)
            await self._session.flush()
            return record
        for key, val in values.items():
            setattr(existing, key, val)
        existing.updated_by_user_id = updated_by_user_id
        existing.updated_at = now
        self._session.add(existing)
        await self._session.flush()
        return existing

    async def get_asset_with_context(
        self, *, tenant_id: UUID, asset_id: UUID
    ) -> tuple[Asset, Group | None, Domain | None] | None:
        tid = self._require_tenant_id(tenant_id)
        stmt = (
            select(Asset, Group, Domain)
            .outerjoin(
                Group,
                (Group.tenant_id == Asset.tenant_id) & (Group.id == Asset.owner_group_id),
            )
            .outerjoin(
                Domain,
                (Domain.tenant_id == Group.tenant_id) & (Domain.id == Group.domain_id),
            )
            .where(
                Asset.tenant_id == tid,
                Asset.id == asset_id,
                Asset.deleted_at.is_(None),
            )
        )
        row = (await self._session.execute(stmt)).one_or_none()
        if row is None:
            return None
        return (row[0], row[1], row[2])

    async def get_asset_rating(self, *, tenant_id: UUID, asset_id: UUID) -> AssetRating | None:
        tid = self._require_tenant_id(tenant_id)
        stmt = select(AssetRating).where(
            AssetRating.tenant_id == tid,
            AssetRating.asset_id == asset_id,
        )
        return (await self._session.execute(stmt)).scalar_one_or_none()

    async def list_domains(self, *, tenant_id: UUID) -> list[Domain]:
        tid = self._require_tenant_id(tenant_id)
        stmt = select(Domain).where(Domain.tenant_id == tid).order_by(Domain.name.asc())
        return list((await self._session.execute(stmt)).scalars().all())

    async def list_groups(
        self, *, tenant_id: UUID, group_ids: Sequence[UUID] | None = None
    ) -> list[Group]:
        tid = self._require_tenant_id(tenant_id)
        stmt = select(Group).where(Group.tenant_id == tid).order_by(Group.name.asc())
        if group_ids is not None:
            if not group_ids:
                return []
            stmt = stmt.where(Group.id.in_(list(set(group_ids))))
        return list((await self._session.execute(stmt)).scalars().all())

    async def list_snapshots(
        self,
        *,
        tenant_id: UUID,
        scope_key: str,
        days: int = 90,
        today: date | None = None,
    ) -> list[DailyRatingSnapshotPoint]:
        tid = self._require_tenant_id(tenant_id)
        ref_day = today or datetime.now(UTC).date()
        start = ref_day - timedelta(days=max(1, days))
        stmt = (
            select(RatingSnapshot)
            .where(
                RatingSnapshot.tenant_id == tid,
                RatingSnapshot.scope_key == scope_key,
                RatingSnapshot.snapshot_date >= start - timedelta(days=30),
                RatingSnapshot.snapshot_date <= ref_day,
            )
            .order_by(RatingSnapshot.snapshot_date.asc())
        )
        rows = (await self._session.execute(stmt)).scalars().all()
        return [
            DailyRatingSnapshotPoint(
                snapshot_date=r.snapshot_date,
                score=float(r.score),
                grade=str(r.grade),
                asset_count=int(r.asset_count),
                open_findings_count=int(r.open_findings_count),
                kev_count=int(r.kev_count),
                observed=True,
            )
            for r in rows
        ]

    async def _upsert_snapshot(
        self,
        *,
        tenant_id: UUID,
        scope_type: str,
        scope_id: UUID | None,
        snapshot_date: date,
        summary: ScopeRatingSummary,
    ) -> None:
        key = rating_scope_key(scope_type, scope_id)
        stmt = select(RatingSnapshot).where(
            RatingSnapshot.tenant_id == tenant_id,
            RatingSnapshot.scope_key == key,
            RatingSnapshot.snapshot_date == snapshot_date,
        )
        existing = (await self._session.execute(stmt)).scalar_one_or_none()
        if existing is None:
            self._session.add(
                RatingSnapshot(
                    tenant_id=tenant_id,
                    scope_type=scope_type,
                    scope_id=scope_id,
                    scope_key=key,
                    snapshot_date=snapshot_date,
                    score=summary.score,
                    grade=summary.grade,
                    asset_count=summary.asset_count,
                    open_findings_count=summary.open_findings_count,
                    kev_count=summary.kev_count,
                    grade_distribution_json=dict(summary.grade_distribution),
                )
            )
        else:
            existing.score = summary.score
            existing.grade = summary.grade
            existing.asset_count = summary.asset_count
            existing.open_findings_count = summary.open_findings_count
            existing.kev_count = summary.kev_count
            existing.grade_distribution_json = dict(summary.grade_distribution)
            existing.updated_at = datetime.now(UTC)
            self._session.add(existing)

    async def recompute_tenant_ratings(
        self,
        *,
        tenant_id: UUID,
        now: datetime | None = None,
        record_snapshots: bool = True,
    ) -> tuple[
        int, int, ScopeRatingSummary, dict[UUID, ScopeRatingSummary], dict[UUID, ScopeRatingSummary]
    ]:
        """Recompute all active asset ratings, group/domain/tenant rollups, and daily snapshots."""
        tid = self._require_tenant_id(tenant_id)
        ts = now or datetime.now(UTC)
        snap_date = ts.astimezone(UTC).date()
        cfg = rating_config_from_row(await self.get_config(tenant_id=tid))

        group_stmt = select(Group.id, Group.domain_id).where(Group.tenant_id == tid)
        group_domain_map: dict[UUID, UUID | None] = {  # noqa: C416
            gid: did for gid, did in (await self._session.execute(group_stmt)).all()  # noqa: C416
        }

        asset_stmt = select(Asset).where(
            Asset.tenant_id == tid,
            Asset.deleted_at.is_(None),
            Asset.merged_into_asset_id.is_(None),
        )
        assets = list((await self._session.execute(asset_stmt)).scalars().all())
        asset_ids = [a.id for a in assets]

        findings_by_asset: dict[UUID, list[RatingFindingInput]] = defaultdict(list)
        if asset_ids:
            f_stmt = (
                select(Finding.asset_id, Finding.risk_score, Finding.status, Vulnerability.is_kev)
                .join(
                    Vulnerability,
                    (Vulnerability.tenant_id == Finding.tenant_id)
                    & (Vulnerability.id == Finding.vulnerability_id),
                )
                .where(Finding.tenant_id == tid, Finding.asset_id.in_(asset_ids))
            )
            assets_exposed = {a.id: bool(a.internet_exposed) for a in assets}
            for aid, risk_score, status, is_kev in (await self._session.execute(f_stmt)).all():
                findings_by_asset[aid].append(
                    RatingFindingInput(
                        risk_score=float(risk_score or 0.0),
                        status=str(status),
                        is_kev=bool(is_kev),
                        internet_exposed=assets_exposed.get(aid, False),
                    )
                )

        existing_stmt = select(AssetRating).where(AssetRating.tenant_id == tid)
        existing_map = {
            r.asset_id: r for r in (await self._session.execute(existing_stmt)).scalars().all()
        }

        all_inputs: list[ScopeAssetRatingInput] = []
        by_group: dict[UUID, list[ScopeAssetRatingInput]] = defaultdict(list)
        by_domain: dict[UUID, list[ScopeAssetRatingInput]] = defaultdict(list)

        for asset in assets:
            domain_id = group_domain_map.get(asset.owner_group_id)
            res = compute_asset_rating(
                findings_by_asset.get(asset.id, ()),
                config=cfg,
                internet_exposed=bool(asset.internet_exposed),
            )
            row = existing_map.get(asset.id)
            if row is None:
                self._session.add(
                    AssetRating(
                        tenant_id=tid,
                        asset_id=asset.id,
                        owner_group_id=asset.owner_group_id,
                        domain_id=domain_id,
                        score=res.score,
                        grade=res.grade,
                        open_findings_count=res.open_findings_count,
                        kev_count=res.kev_count,
                        internet_exposed_count=res.internet_exposed_count,
                        breakdown_json=res.to_dict(),
                        computed_at=ts,
                    )
                )
            else:
                row.owner_group_id = asset.owner_group_id
                row.domain_id = domain_id
                row.score = res.score
                row.grade = res.grade
                row.open_findings_count = res.open_findings_count
                row.kev_count = res.kev_count
                row.internet_exposed_count = res.internet_exposed_count
                row.breakdown_json = res.to_dict()
                row.computed_at = ts
                row.updated_at = ts
                self._session.add(row)

            scope_entry = ScopeAssetRatingInput(
                score=res.score,
                grade=res.grade,
                criticality=int(asset.criticality),
                open_findings_count=res.open_findings_count,
                kev_count=res.kev_count,
                internet_exposed_count=res.internet_exposed_count,
            )
            all_inputs.append(scope_entry)
            by_group[asset.owner_group_id].append(scope_entry)
            if domain_id is not None:
                by_domain[domain_id].append(scope_entry)

        tenant_summary = compute_scope_rating(all_inputs, config=cfg)
        group_summaries = {
            gid: compute_scope_rating(items, config=cfg) for gid, items in by_group.items()
        }
        domain_summaries = {
            did: compute_scope_rating(items, config=cfg) for did, items in by_domain.items()
        }

        snapshots_updated = 0
        if record_snapshots:
            await self._upsert_snapshot(
                tenant_id=tid,
                scope_type="tenant",
                scope_id=None,
                snapshot_date=snap_date,
                summary=tenant_summary,
            )
            snapshots_updated += 1
            for gid, gsum in group_summaries.items():
                await self._upsert_snapshot(
                    tenant_id=tid,
                    scope_type="group",
                    scope_id=gid,
                    snapshot_date=snap_date,
                    summary=gsum,
                )
                snapshots_updated += 1
            for did, dsum in domain_summaries.items():
                await self._upsert_snapshot(
                    tenant_id=tid,
                    scope_type="domain",
                    scope_id=did,
                    snapshot_date=snap_date,
                    summary=dsum,
                )
                snapshots_updated += 1

        await self._session.flush()
        return len(assets), snapshots_updated, tenant_summary, domain_summaries, group_summaries
