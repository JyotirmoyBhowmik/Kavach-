from __future__ import annotations

from typing import Any
from uuid import UUID

from sqlalchemy import delete, desc, func, or_, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.agent_inventory import (
    AssetConfigResult,
    AssetListeningPort,
    AssetPackage,
    InventorySnapshot,
)
from app.repositories.base import TenantScopedRepository


class AgentSnapshotRepository(TenantScopedRepository):
    """Snapshot history, bounded pruning, and asset inventory query repository."""

    def __init__(self, session: AsyncSession) -> None:
        super().__init__(session)

    async def get_latest_snapshot(
        self, *, tenant_id: UUID, agent_id: UUID
    ) -> InventorySnapshot | None:
        tid = self._require_tenant_id(tenant_id)
        stmt = (
            self._scoped_select(InventorySnapshot, tid)
            .where(InventorySnapshot.agent_id == agent_id)
            .order_by(desc(InventorySnapshot.sequence), desc(InventorySnapshot.taken_at))
            .limit(1)
        )
        return (await self._session.execute(stmt)).scalar_one_or_none()

    async def get_latest_snapshot_for_asset(
        self, *, tenant_id: UUID, asset_id: UUID
    ) -> InventorySnapshot | None:
        tid = self._require_tenant_id(tenant_id)
        stmt = (
            self._scoped_select(InventorySnapshot, tid)
            .where(InventorySnapshot.asset_id == asset_id)
            .order_by(desc(InventorySnapshot.taken_at), desc(InventorySnapshot.sequence))
            .limit(1)
        )
        return (await self._session.execute(stmt)).scalar_one_or_none()

    async def record_snapshot_and_prune(
        self,
        *,
        snapshot: InventorySnapshot,
        max_retained: int,
    ) -> int:
        tid = self._require_tenant_id(snapshot.tenant_id)
        await self._session.execute(
            update(InventorySnapshot)
            .where(
                InventorySnapshot.tenant_id == tid,
                InventorySnapshot.agent_id == snapshot.agent_id,
                InventorySnapshot.is_latest.is_(True),
            )
            .values(is_latest=False)
        )
        snapshot.is_latest = True
        self._session.add(snapshot)
        await self._session.flush()

        keep_stmt = (
            self._scoped_select(InventorySnapshot, tid)
            .where(InventorySnapshot.agent_id == snapshot.agent_id)
            .order_by(desc(InventorySnapshot.sequence), desc(InventorySnapshot.taken_at))
        )
        all_rows = list((await self._session.execute(keep_stmt)).scalars().all())
        if len(all_rows) > max_retained:
            to_delete_ids = [r.id for r in all_rows[max_retained:]]
            await self._session.execute(
                delete(InventorySnapshot).where(
                    InventorySnapshot.tenant_id == tid,
                    InventorySnapshot.id.in_(to_delete_ids),
                )
            )
            return max_retained
        return len(all_rows)

    async def list_asset_inventory(
        self,
        *,
        tenant_id: UUID,
        asset_id: UUID,
        search: str | None = None,
        ecosystem: str | None = None,
        package_limit: int = 200,
    ) -> dict[str, Any]:
        tid = self._require_tenant_id(tenant_id)
        latest = await self.get_latest_snapshot_for_asset(tenant_id=tid, asset_id=asset_id)

        pkg_stmt = self._scoped_select(AssetPackage, tid).where(AssetPackage.asset_id == asset_id)
        if ecosystem:
            pkg_stmt = pkg_stmt.where(AssetPackage.ecosystem == ecosystem.strip().lower())
        if search and search.strip():
            term = f"%{search.strip()}%"
            pkg_stmt = pkg_stmt.where(
                or_(AssetPackage.name.ilike(term), AssetPackage.version.ilike(term))
            )
        pkg_total = int(
            (
                await self._session.execute(select(func.count()).select_from(pkg_stmt.subquery()))
            ).scalar_one()
        )
        pkgs = list(
            (
                await self._session.execute(
                    pkg_stmt.order_by(AssetPackage.ecosystem, AssetPackage.name).limit(
                        package_limit
                    )
                )
            )
            .scalars()
            .all()
        )
        ports = list(
            (
                await self._session.execute(
                    self._scoped_select(AssetListeningPort, tid)
                    .where(AssetListeningPort.asset_id == asset_id)
                    .order_by(AssetListeningPort.port, AssetListeningPort.protocol)
                )
            )
            .scalars()
            .all()
        )
        checks = list(
            (
                await self._session.execute(
                    self._scoped_select(AssetConfigResult, tid)
                    .where(AssetConfigResult.asset_id == asset_id)
                    .order_by(AssetConfigResult.benchmark, AssetConfigResult.check_id)
                )
            )
            .scalars()
            .all()
        )
        return {
            "latest_snapshot": latest,
            "packages": pkgs,
            "listening_ports": ports,
            "config_results": checks,
            "packages_total": pkg_total,
            "ports_total": len(ports),
            "config_results_total": len(checks),
        }
