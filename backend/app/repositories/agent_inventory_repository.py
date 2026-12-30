from __future__ import annotations

from datetime import datetime
from uuid import UUID

from sqlalchemy import delete, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.agent_inventory import (
    AssetConfigResult,
    AssetListeningPort,
    AssetPackage,
)
from app.repositories.base import TenantScopedRepository
from app.schemas.agent_inventory import (
    AgentConfigCheckItem,
    AgentListeningPortItem,
    AgentPackageItem,
    ConfigCheckSectionDiff,
    PackageSectionDiff,
    PortSectionDiff,
)


class AgentInventoryRepository(TenantScopedRepository):
    """Full and incremental delta reconciliation repository for asset packages, ports, and config checks."""

    def __init__(self, session: AsyncSession) -> None:
        super().__init__(session)

    async def replace_full_inventory(
        self,
        *,
        tenant_id: UUID,
        asset_id: UUID,
        packages: list[AgentPackageItem],
        listening_ports: list[AgentListeningPortItem],
        config_checks: list[AgentConfigCheckItem],
        collected_at: datetime,
    ) -> tuple[int, int, int]:
        tid = self._require_tenant_id(tenant_id)
        pkg_count = await self._reconcile_packages(tid, asset_id, packages, collected_at)
        port_count = await self._reconcile_ports(tid, asset_id, listening_ports, collected_at)
        chk_count = await self._reconcile_checks(tid, asset_id, config_checks, collected_at)
        return pkg_count, port_count, chk_count

    async def _reconcile_packages(
        self, tenant_id: UUID, asset_id: UUID, packages: list[AgentPackageItem], now: datetime
    ) -> int:
        existing_rows = list(
            (
                await self._session.execute(
                    self._scoped_select(AssetPackage, tenant_id).where(
                        AssetPackage.asset_id == asset_id
                    )
                )
            )
            .scalars()
            .all()
        )
        existing_by_key = {(r.ecosystem, r.name, r.version, r.arch): r for r in existing_rows}
        incoming_keys: set[tuple[str, str, str, str]] = set()
        for item in packages:
            key = (item.ecosystem.value, item.name, item.version, item.architecture)
            incoming_keys.add(key)
            existing = existing_by_key.get(key)
            if existing is not None:
                existing.last_seen, existing.release, existing.epoch = now, item.release, item.epoch
                existing.source, existing.purl, existing.updated_at = item.source, item.purl, now
                self._session.add(existing)
            else:
                self._session.add(
                    AssetPackage(
                        tenant_id=tenant_id,
                        asset_id=asset_id,
                        ecosystem=item.ecosystem.value,
                        name=item.name,
                        version=item.version,
                        release=item.release,
                        epoch=item.epoch,
                        arch=item.architecture,
                        source=item.source,
                        purl=item.purl,
                        first_seen=now,
                        last_seen=now,
                    )
                )
        stale_ids = [r.id for k, r in existing_by_key.items() if k not in incoming_keys]
        if stale_ids:
            await self._session.execute(
                delete(AssetPackage).where(
                    AssetPackage.tenant_id == tenant_id, AssetPackage.id.in_(stale_ids)
                )
            )
        await self._session.flush()
        return len(incoming_keys)

    async def _reconcile_ports(
        self, tenant_id: UUID, asset_id: UUID, ports: list[AgentListeningPortItem], now: datetime
    ) -> int:
        existing_rows = list(
            (
                await self._session.execute(
                    self._scoped_select(AssetListeningPort, tenant_id).where(
                        AssetListeningPort.asset_id == asset_id
                    )
                )
            )
            .scalars()
            .all()
        )
        existing_by_key = {(r.protocol, r.bind_address, r.port): r for r in existing_rows}
        incoming_keys: set[tuple[str, str, int]] = set()
        for item in ports:
            key = (item.protocol.value, item.bind_address, item.port)
            incoming_keys.add(key)
            existing = existing_by_key.get(key)
            if existing is not None:
                existing.last_seen, existing.process_name = now, item.process_name
                existing.pid, existing.loopback_only, existing.updated_at = (
                    item.pid,
                    item.loopback_only,
                    now,
                )
                self._session.add(existing)
            else:
                self._session.add(
                    AssetListeningPort(
                        tenant_id=tenant_id,
                        asset_id=asset_id,
                        protocol=item.protocol.value,
                        bind_address=item.bind_address,
                        port=item.port,
                        process_name=item.process_name,
                        pid=item.pid,
                        loopback_only=item.loopback_only,
                        first_seen=now,
                        last_seen=now,
                    )
                )
        stale_ids = [r.id for k, r in existing_by_key.items() if k not in incoming_keys]
        if stale_ids:
            await self._session.execute(
                delete(AssetListeningPort).where(
                    AssetListeningPort.tenant_id == tenant_id, AssetListeningPort.id.in_(stale_ids)
                )
            )
        await self._session.flush()
        return len(incoming_keys)

    async def _reconcile_checks(
        self, tenant_id: UUID, asset_id: UUID, checks: list[AgentConfigCheckItem], now: datetime
    ) -> int:
        existing_rows = list(
            (
                await self._session.execute(
                    self._scoped_select(AssetConfigResult, tenant_id).where(
                        AssetConfigResult.asset_id == asset_id
                    )
                )
            )
            .scalars()
            .all()
        )
        existing_by_key = {(r.check_id, r.benchmark): r for r in existing_rows}
        incoming_keys: set[tuple[str, str]] = set()
        for item in checks:
            key = (item.check_id, item.benchmark)
            incoming_keys.add(key)
            existing = existing_by_key.get(key)
            checked_at = item.checked_at or now
            if existing is not None:
                existing.title, existing.status = item.title, item.status.value
                existing.expected, existing.observed_summary = item.expected, item.observed_summary
                existing.checked_at, existing.updated_at = checked_at, now
                self._session.add(existing)
            else:
                self._session.add(
                    AssetConfigResult(
                        tenant_id=tenant_id,
                        asset_id=asset_id,
                        check_id=item.check_id,
                        benchmark=item.benchmark,
                        title=item.title,
                        status=item.status.value,
                        expected=item.expected,
                        observed_summary=item.observed_summary,
                        checked_at=checked_at,
                    )
                )
        stale_ids = [r.id for k, r in existing_by_key.items() if k not in incoming_keys]
        if stale_ids:
            await self._session.execute(
                delete(AssetConfigResult).where(
                    AssetConfigResult.tenant_id == tenant_id, AssetConfigResult.id.in_(stale_ids)
                )
            )
        await self._session.flush()
        return len(incoming_keys)

    async def apply_inventory_delta(
        self,
        *,
        tenant_id: UUID,
        asset_id: UUID,
        packages_diff: PackageSectionDiff | None,
        ports_diff: PortSectionDiff | None,
        checks_diff: ConfigCheckSectionDiff | None,
        collected_at: datetime,
    ) -> tuple[int, int, int]:
        tid = self._require_tenant_id(tenant_id)
        if packages_diff is not None:
            await self._apply_package_diff(tid, asset_id, packages_diff, collected_at)
        if ports_diff is not None:
            await self._apply_port_diff(tid, asset_id, ports_diff, collected_at)
        if checks_diff is not None:
            await self._apply_check_diff(tid, asset_id, checks_diff, collected_at)

        pkg_total = int(
            (
                await self._session.execute(
                    select(func.count())
                    .select_from(AssetPackage)
                    .where(AssetPackage.tenant_id == tid, AssetPackage.asset_id == asset_id)
                )
            ).scalar_one()
        )
        port_total = int(
            (
                await self._session.execute(
                    select(func.count())
                    .select_from(AssetListeningPort)
                    .where(
                        AssetListeningPort.tenant_id == tid, AssetListeningPort.asset_id == asset_id
                    )
                )
            ).scalar_one()
        )
        chk_total = int(
            (
                await self._session.execute(
                    select(func.count())
                    .select_from(AssetConfigResult)
                    .where(
                        AssetConfigResult.tenant_id == tid, AssetConfigResult.asset_id == asset_id
                    )
                )
            ).scalar_one()
        )
        return pkg_total, port_total, chk_total

    async def _apply_package_diff(
        self, tenant_id: UUID, asset_id: UUID, diff: PackageSectionDiff, now: datetime
    ) -> None:
        for rem in diff.removed:
            await self._session.execute(
                delete(AssetPackage).where(
                    AssetPackage.tenant_id == tenant_id,
                    AssetPackage.asset_id == asset_id,
                    AssetPackage.ecosystem == rem.ecosystem.value,
                    AssetPackage.name == rem.name,
                    AssetPackage.version == rem.version,
                    AssetPackage.arch == rem.architecture,
                )
            )
        for item in [*diff.added, *diff.updated]:
            row = (
                await self._session.execute(
                    self._scoped_select(AssetPackage, tenant_id).where(
                        AssetPackage.asset_id == asset_id,
                        AssetPackage.ecosystem == item.ecosystem.value,
                        AssetPackage.name == item.name,
                        AssetPackage.version == item.version,
                        AssetPackage.arch == item.architecture,
                    )
                )
            ).scalar_one_or_none()
            if row is not None:
                row.release, row.epoch, row.source, row.purl, row.last_seen, row.updated_at = (
                    item.release,
                    item.epoch,
                    item.source,
                    item.purl,
                    now,
                    now,
                )
                self._session.add(row)
            else:
                self._session.add(
                    AssetPackage(
                        tenant_id=tenant_id,
                        asset_id=asset_id,
                        ecosystem=item.ecosystem.value,
                        name=item.name,
                        version=item.version,
                        release=item.release,
                        epoch=item.epoch,
                        arch=item.architecture,
                        source=item.source,
                        purl=item.purl,
                        first_seen=now,
                        last_seen=now,
                    )
                )
        await self._session.flush()

    async def _apply_port_diff(
        self, tenant_id: UUID, asset_id: UUID, diff: PortSectionDiff, now: datetime
    ) -> None:
        for rem in diff.removed:
            await self._session.execute(
                delete(AssetListeningPort).where(
                    AssetListeningPort.tenant_id == tenant_id,
                    AssetListeningPort.asset_id == asset_id,
                    AssetListeningPort.protocol == rem.protocol.value,
                    AssetListeningPort.bind_address == rem.bind_address,
                    AssetListeningPort.port == rem.port,
                )
            )
        for item in [*diff.added, *diff.updated]:
            row = (
                await self._session.execute(
                    self._scoped_select(AssetListeningPort, tenant_id).where(
                        AssetListeningPort.asset_id == asset_id,
                        AssetListeningPort.protocol == item.protocol.value,
                        AssetListeningPort.bind_address == item.bind_address,
                        AssetListeningPort.port == item.port,
                    )
                )
            ).scalar_one_or_none()
            if row is not None:
                row.process_name, row.pid, row.loopback_only, row.last_seen, row.updated_at = (
                    item.process_name,
                    item.pid,
                    item.loopback_only,
                    now,
                    now,
                )
                self._session.add(row)
            else:
                self._session.add(
                    AssetListeningPort(
                        tenant_id=tenant_id,
                        asset_id=asset_id,
                        protocol=item.protocol.value,
                        bind_address=item.bind_address,
                        port=item.port,
                        process_name=item.process_name,
                        pid=item.pid,
                        loopback_only=item.loopback_only,
                        first_seen=now,
                        last_seen=now,
                    )
                )
        await self._session.flush()

    async def _apply_check_diff(
        self, tenant_id: UUID, asset_id: UUID, diff: ConfigCheckSectionDiff, now: datetime
    ) -> None:
        for rem in diff.removed:
            await self._session.execute(
                delete(AssetConfigResult).where(
                    AssetConfigResult.tenant_id == tenant_id,
                    AssetConfigResult.asset_id == asset_id,
                    AssetConfigResult.check_id == rem.check_id,
                    AssetConfigResult.benchmark == rem.benchmark,
                )
            )
        for item in [*diff.added, *diff.updated]:
            row = (
                await self._session.execute(
                    self._scoped_select(AssetConfigResult, tenant_id).where(
                        AssetConfigResult.asset_id == asset_id,
                        AssetConfigResult.check_id == item.check_id,
                        AssetConfigResult.benchmark == item.benchmark,
                    )
                )
            ).scalar_one_or_none()
            checked_at = item.checked_at or now
            if row is not None:
                (
                    row.title,
                    row.status,
                    row.expected,
                    row.observed_summary,
                    row.checked_at,
                    row.updated_at,
                ) = (
                    item.title,
                    item.status.value,
                    item.expected,
                    item.observed_summary,
                    checked_at,
                    now,
                )
                self._session.add(row)
            else:
                self._session.add(
                    AssetConfigResult(
                        tenant_id=tenant_id,
                        asset_id=asset_id,
                        check_id=item.check_id,
                        benchmark=item.benchmark,
                        title=item.title,
                        status=item.status.value,
                        expected=item.expected,
                        observed_summary=item.observed_summary,
                        checked_at=checked_at,
                    )
                )
        await self._session.flush()
