from __future__ import annotations

from datetime import UTC, datetime
from typing import Any
from uuid import UUID

from sqlalchemy import asc, desc, func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.asset import Asset
from app.schemas.asset import AssetSortField, SortDirection

_SORT_COLUMN_MAP = {
    AssetSortField.NAME: Asset.name,
    AssetSortField.TYPE: Asset.type,
    AssetSortField.ENVIRONMENT: Asset.environment,
    AssetSortField.CRITICALITY: Asset.criticality,
    AssetSortField.INTERNET_EXPOSED: Asset.internet_exposed,
    AssetSortField.CREATED_AT: Asset.created_at,
    AssetSortField.UPDATED_AT: Asset.updated_at,
}


def _escape_like(term: str) -> str:
    """Escape SQL LIKE wildcard characters so user search input is treated literally."""
    return term.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


class AssetRepository:
    """Parameterized SQLAlchemy 2.0 data-access layer for technical assets with soft delete."""

    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def list_assets(
        self,
        *,
        organization_id: UUID,
        team_scope: tuple[UUID, ...] | None = None,
        asset_type: str | None = None,
        environment: str | None = None,
        criticality: int | None = None,
        internet_exposed: bool | None = None,
        owner_team_id: UUID | None = None,
        tag_key: str | None = None,
        tag_value: str | None = None,
        search: str | None = None,
        sort_by: AssetSortField = AssetSortField.UPDATED_AT,
        sort_dir: SortDirection = SortDirection.DESC,
        page: int = 1,
        page_size: int = 20,
    ) -> tuple[list[Asset], int]:
        if team_scope is not None and len(team_scope) == 0:
            return [], 0

        filters: list[Any] = [
            Asset.organization_id == organization_id,
            Asset.deleted_at.is_(None),
        ]

        if team_scope is not None:
            filters.append(Asset.owner_team_id.in_(team_scope))
        if asset_type is not None:
            filters.append(Asset.type == asset_type)
        if environment is not None:
            filters.append(Asset.environment == environment)
        if criticality is not None:
            filters.append(Asset.criticality == criticality)
        if internet_exposed is not None:
            filters.append(Asset.internet_exposed.is_(internet_exposed))
        if owner_team_id is not None:
            filters.append(Asset.owner_team_id == owner_team_id)
        if tag_key is not None and tag_value is not None:
            filters.append(Asset.tags.contains({tag_key: tag_value}))
        elif tag_key is not None:
            filters.append(Asset.tags.has_key(tag_key))

        if search:
            cleaned = search.strip()
            if cleaned:
                pattern = f"%{_escape_like(cleaned)}%"
                filters.append(
                    or_(
                        Asset.name.ilike(pattern, escape="\\"),
                        Asset.hostname.ilike(pattern, escape="\\"),
                        Asset.ip.ilike(pattern, escape="\\"),
                    )
                )

        sort_column = _SORT_COLUMN_MAP[sort_by]
        order_expr = asc(sort_column) if sort_dir == SortDirection.ASC else desc(sort_column)
        offset = (page - 1) * page_size

        stmt = (
            select(Asset)
            .where(*filters)
            .order_by(order_expr, asc(Asset.id))
            .limit(page_size)
            .offset(offset)
        )
        count_stmt = select(func.count()).select_from(Asset).where(*filters)

        rows_result = await self._session.execute(stmt)
        total_result = await self._session.execute(count_stmt)
        return list(rows_result.scalars().all()), int(total_result.scalar_one())

    async def get_by_id(self, asset_id: UUID) -> Asset | None:
        stmt = select(Asset).where(Asset.id == asset_id, Asset.deleted_at.is_(None))
        result = await self._session.execute(stmt)
        return result.scalar_one_or_none()

    async def get_active_by_name_in_org(self, *, organization_id: UUID, name: str) -> Asset | None:
        stmt = select(Asset).where(
            Asset.organization_id == organization_id,
            Asset.name == name.strip(),
            Asset.deleted_at.is_(None),
        )
        result = await self._session.execute(stmt)
        return result.scalar_one_or_none()

    async def create_asset(
        self,
        *,
        organization_id: UUID,
        owner_team_id: UUID,
        name: str,
        asset_type: str,
        hostname: str | None,
        ip: str | None,
        environment: str,
        criticality: int,
        internet_exposed: bool,
        tags: dict[str, str],
    ) -> Asset:
        asset = Asset(
            organization_id=organization_id,
            owner_team_id=owner_team_id,
            name=name,
            type=asset_type,
            hostname=hostname,
            ip=ip,
            environment=environment,
            criticality=criticality,
            internet_exposed=internet_exposed,
            tags=tags,
        )
        self._session.add(asset)
        await self._session.flush()
        return asset

    async def update_asset(self, asset: Asset, changes: dict[str, Any]) -> Asset:
        for field_name, value in changes.items():
            setattr(asset, field_name, value)
        asset.updated_at = datetime.now(UTC)
        self._session.add(asset)
        await self._session.flush()
        return asset

    async def soft_delete_asset(self, asset: Asset) -> Asset:
        now = datetime.now(UTC)
        asset.deleted_at = now
        asset.updated_at = now
        self._session.add(asset)
        await self._session.flush()
        return asset
