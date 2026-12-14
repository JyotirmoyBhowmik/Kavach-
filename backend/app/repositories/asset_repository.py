from __future__ import annotations

from datetime import UTC, datetime
from typing import Any
from uuid import UUID

from sqlalchemy import and_, asc, desc, func, or_, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.pagination import decode_cursor
from app.models.asset import Asset
from app.repositories.base import TenantScopedRepository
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

_SORT_VALUE_TYPE_MAP: dict[AssetSortField, type] = {
    AssetSortField.NAME: str,
    AssetSortField.TYPE: str,
    AssetSortField.ENVIRONMENT: str,
    AssetSortField.CRITICALITY: int,
    AssetSortField.INTERNET_EXPOSED: bool,
    AssetSortField.CREATED_AT: datetime,
    AssetSortField.UPDATED_AT: datetime,
}


def _escape_like(term: str) -> str:
    """Escape SQL LIKE wildcard characters so user search input is treated literally."""
    return term.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


class AssetRepository(TenantScopedRepository):
    """Tenant-scoped SQLAlchemy 2.0 repository for technical assets with soft delete and bulk ops."""

    def __init__(self, session: AsyncSession) -> None:
        super().__init__(session)

    async def list_assets(
        self,
        *,
        tenant_id: UUID | None = None,
        organization_id: UUID | None = None,
        group_scope: tuple[UUID, ...] | None = None,
        team_scope: tuple[UUID, ...] | None = None,
        asset_type: str | None = None,
        environment: str | None = None,
        criticality: int | None = None,
        internet_exposed: bool | None = None,
        owner_group_id: UUID | None = None,
        owner_team_id: UUID | None = None,
        tag_key: str | None = None,
        tag_value: str | None = None,
        search: str | None = None,
        sort_by: AssetSortField = AssetSortField.UPDATED_AT,
        sort_dir: SortDirection = SortDirection.DESC,
        page: int = 1,
        page_size: int = 20,
        cursor: str | None = None,
    ) -> tuple[list[Asset], int]:
        tid = self._require_tenant_id(tenant_id or organization_id)
        effective_scope = group_scope if group_scope is not None else team_scope
        if effective_scope is not None and len(effective_scope) == 0:
            return [], 0

        resolved_owner_group = owner_group_id or owner_team_id

        base_filters: list[Any] = [
            Asset.tenant_id == tid,
            Asset.deleted_at.is_(None),
        ]

        if effective_scope is not None:
            base_filters.append(Asset.owner_group_id.in_(effective_scope))
        if asset_type is not None:
            base_filters.append(Asset.type == asset_type)
        if environment is not None:
            base_filters.append(Asset.environment == environment)
        if criticality is not None:
            base_filters.append(Asset.criticality == criticality)
        if internet_exposed is not None:
            base_filters.append(Asset.internet_exposed.is_(internet_exposed))
        if resolved_owner_group is not None:
            base_filters.append(Asset.owner_group_id == resolved_owner_group)
        if tag_key is not None and tag_value is not None:
            base_filters.append(Asset.tags.contains({tag_key: tag_value}))
        elif tag_key is not None:
            base_filters.append(Asset.tags.has_key(tag_key))

        if search:
            cleaned = search.strip()
            if cleaned:
                pattern = f"%{_escape_like(cleaned)}%"
                base_filters.append(
                    or_(
                        Asset.name.ilike(pattern, escape="\\"),
                        Asset.hostname.ilike(pattern, escape="\\"),
                        Asset.ip.ilike(pattern, escape="\\"),
                    )
                )

        sort_column = _SORT_COLUMN_MAP[sort_by]
        is_asc = sort_dir == SortDirection.ASC
        order_expr = asc(sort_column) if is_asc else desc(sort_column)

        query_filters = list(base_filters)
        if cursor is not None:
            decoded = decode_cursor(
                cursor,
                expected_sort_by=sort_by.value,
                expected_sort_dir=sort_dir.value,
                value_type=_SORT_VALUE_TYPE_MAP[sort_by],
            )
            if is_asc:
                query_filters.append(
                    or_(
                        sort_column > decoded.sort_value,
                        and_(sort_column == decoded.sort_value, Asset.id > decoded.item_id),
                    )
                )
            else:
                query_filters.append(
                    or_(
                        sort_column < decoded.sort_value,
                        and_(sort_column == decoded.sort_value, Asset.id > decoded.item_id),
                    )
                )
            stmt = (
                select(Asset)
                .where(*query_filters)
                .order_by(order_expr, asc(Asset.id))
                .limit(page_size + 1)
            )
        else:
            offset = (page - 1) * page_size
            stmt = (
                select(Asset)
                .where(*query_filters)
                .order_by(order_expr, asc(Asset.id))
                .limit(page_size + 1)
                .offset(offset)
            )

        count_stmt = select(func.count()).select_from(Asset).where(*base_filters)

        rows_result = await self._session.execute(stmt)
        total_result = await self._session.execute(count_stmt)
        return list(rows_result.scalars().all()), int(total_result.scalar_one())

    async def get_by_id(self, *, tenant_id: UUID, asset_id: UUID) -> Asset | None:
        stmt = self._scoped_select(Asset, tenant_id).where(
            Asset.id == asset_id,
            Asset.deleted_at.is_(None),
        )
        result = await self._session.execute(stmt)
        return result.scalar_one_or_none()

    async def get_active_by_name_in_tenant(self, *, tenant_id: UUID, name: str) -> Asset | None:
        stmt = self._scoped_select(Asset, tenant_id).where(
            Asset.name == name.strip(),
            Asset.deleted_at.is_(None),
        )
        result = await self._session.execute(stmt)
        return result.scalar_one_or_none()

    async def get_active_by_name_in_org(self, *, organization_id: UUID, name: str) -> Asset | None:
        return await self.get_active_by_name_in_tenant(tenant_id=organization_id, name=name)

    async def create_asset(
        self,
        *,
        tenant_id: UUID | None = None,
        organization_id: UUID | None = None,
        owner_group_id: UUID | None = None,
        owner_team_id: UUID | None = None,
        name: str,
        asset_type: str,
        hostname: str | None,
        ip: str | None,
        environment: str,
        criticality: int,
        internet_exposed: bool,
        tags: dict[str, str],
    ) -> Asset:
        tid = self._require_tenant_id(tenant_id or organization_id)
        gid = owner_group_id or owner_team_id
        if gid is None:
            raise ValueError("owner_group_id is required when creating an asset.")

        asset = Asset(
            tenant_id=tid,
            owner_group_id=gid,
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
            if field_name == "owner_team_id":
                field_name = "owner_group_id"
            if field_name in ("tenant_id", "organization_id"):
                continue  # Never allow mutating tenant ownership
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

    async def bulk_soft_delete(
        self,
        *,
        tenant_id: UUID,
        asset_ids: list[UUID],
        group_scope: tuple[UUID, ...] | None = None,
    ) -> list[UUID]:
        """Soft-delete matching active assets strictly inside tenant_id (and optional group_scope)."""
        tid = self._require_tenant_id(tenant_id)
        if not asset_ids or (group_scope is not None and len(group_scope) == 0):
            return []

        now = datetime.now(UTC)
        filters: list[Any] = [
            Asset.tenant_id == tid,
            Asset.id.in_(asset_ids),
            Asset.deleted_at.is_(None),
        ]
        if group_scope is not None:
            filters.append(Asset.owner_group_id.in_(group_scope))

        stmt = (
            update(Asset)
            .where(*filters)
            .values(deleted_at=now, updated_at=now)
            .returning(Asset.id)
        )
        result = await self._session.execute(stmt)
        return list(result.scalars().all())
