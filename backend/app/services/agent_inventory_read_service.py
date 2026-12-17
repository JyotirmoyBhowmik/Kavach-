from __future__ import annotations

from typing import Any
from uuid import UUID

from app.core.errors import NotFoundError
from app.core.logging import request_id_ctx
from app.core.security import Principal, enforce_object_access_with_audit
from app.repositories.agent_snapshot_repository import AgentSnapshotRepository
from app.repositories.asset_repository import AssetRepository
from app.repositories.audit_repository import AuditRepository
from app.schemas.agent import (
    AssetAgentInventoryResponse,
    AssetConfigResultResponse,
    AssetInventorySnapshotSummary,
    AssetListeningPortResponse,
    AssetPackageResponse,
)


class AgentInventoryReadService:
    """Tenant- and group-authorized read service for endpoint agent asset inventory."""

    def __init__(
        self,
        *,
        snapshot_repo: AgentSnapshotRepository,
        asset_repo: AssetRepository,
        audit_repo: AuditRepository,
    ) -> None:
        self._snapshot_repo = snapshot_repo
        self._asset_repo = asset_repo
        self._audit_repo = audit_repo

    async def get_asset_inventory(
        self,
        *,
        asset_id: UUID,
        principal: Principal,
        search: str | None = None,
        ecosystem: str | None = None,
        package_limit: int = 200,
        ip_address: str | None = None,
    ) -> AssetAgentInventoryResponse:
        asset = await self._asset_repo.get_active_by_id(
            tenant_id=principal.tenant_id, asset_id=asset_id
        )
        if asset is None:
            raise NotFoundError("Asset was not found.")
        await enforce_object_access_with_audit(
            principal=principal,
            resource_tenant_id=asset.tenant_id,
            owner_group_id=asset.owner_group_id,
            target_type="asset",
            target_id=str(asset.id),
            action="asset.inventory.read",
            audit_recorder=self._audit_repo.create_event,
            ip_address=ip_address,
            request_id=request_id_ctx.get(),
        )

        data: dict[str, Any] = await self._snapshot_repo.list_asset_inventory(
            tenant_id=principal.tenant_id,
            asset_id=asset.id,
            search=search,
            ecosystem=ecosystem,
            package_limit=package_limit,
        )
        latest = data["latest_snapshot"]
        latest_summary = (
            AssetInventorySnapshotSummary(
                snapshot_id=latest.snapshot_id,
                agent_id=latest.agent_id,
                sequence=latest.sequence,
                snapshot_kind=latest.snapshot_kind,
                state_hash=latest.state_hash,
                taken_at=latest.taken_at,
                package_count=latest.package_count,
                port_count=latest.port_count,
                service_count=latest.service_count,
                config_check_count=latest.config_check_count,
                os_info=latest.os_info or {},
                kernel_info=latest.kernel_info or {},
            )
            if latest is not None
            else None
        )
        return AssetAgentInventoryResponse(
            asset_id=asset.id,
            latest_snapshot=latest_summary,
            packages=[
                AssetPackageResponse(
                    id=p.id,
                    ecosystem=p.ecosystem,
                    name=p.name,
                    version=p.version,
                    release=p.release,
                    epoch=p.epoch,
                    arch=p.arch,
                    source=p.source,
                    purl=p.purl,
                    first_seen=p.first_seen,
                    last_seen=p.last_seen,
                )
                for p in data["packages"]
            ],
            listening_ports=[
                AssetListeningPortResponse(
                    id=lp.id,
                    protocol=lp.protocol,
                    bind_address=lp.bind_address,
                    port=lp.port,
                    process_name=lp.process_name,
                    pid=lp.pid,
                    loopback_only=lp.loopback_only,
                    first_seen=lp.first_seen,
                    last_seen=lp.last_seen,
                )
                for lp in data["listening_ports"]
            ],
            config_results=[
                AssetConfigResultResponse(
                    id=cr.id,
                    check_id=cr.check_id,
                    benchmark=cr.benchmark,
                    title=cr.title,
                    status=cr.status,
                    expected=cr.expected,
                    observed_summary=cr.observed_summary,
                    checked_at=cr.checked_at,
                )
                for cr in data["config_results"]
            ],
            packages_total=int(data["packages_total"]),
            ports_total=int(data["ports_total"]),
            config_results_total=int(data["config_results_total"]),
        )
