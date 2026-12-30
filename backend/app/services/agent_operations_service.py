from __future__ import annotations

from datetime import UTC, datetime
from typing import Any
from uuid import UUID

from app.core.agent_auth import get_agent_config_key_id, sign_agent_scan_now_ed25519
from app.core.config import Settings
from app.core.errors import AuthorizationError, ConflictError, NotFoundError
from app.core.logging import request_id_ctx
from app.core.security import Principal, Role, enforce_object_access_with_audit
from app.models.agent import AgentStatus
from app.models.agent_operations import AgentGroupSchedule, AgentScanRequest
from app.repositories.agent_operations_repository import AgentOperationsRepository
from app.repositories.agent_repository import AgentRepository
from app.repositories.audit_repository import AuditRepository
from app.repositories.iam_repository import IamRepository
from app.schemas.agent_operations import (
    AgentGroupScheduleListResponse,
    AgentGroupScheduleResponse,
    AgentGroupScheduleUpdateRequest,
    AgentOperationsCoverageResponse,
    AgentScanNowResponse,
    SignedScanNowDirective,
)
from app.services.agent_identity import get_config_signing_secret
from app.services.agent_operations import (
    AgentSnapshot,
    AssetSnapshot,
    GroupScheduleSpec,
    build_signed_scan_now_directive,
    compare_agent_versions,
    derive_asset_discovery_source,
    summarize_agent_coverage,
)


def schedule_spec_from_row(row: AgentGroupSchedule | None) -> GroupScheduleSpec | None:
    if row is None:
        return None
    return GroupScheduleSpec(
        inventory_interval_seconds=int(row.inventory_interval_seconds),
        snapshot_interval_hours=int(row.snapshot_interval_hours),
        heartbeat_interval_seconds=int(row.heartbeat_interval_seconds),
        jitter_percent=int(row.jitter_percent),
        offline_threshold_seconds=int(row.offline_threshold_seconds),
        bulk_offline_min_count=int(row.bulk_offline_min_count),
        bulk_offline_percent=int(row.bulk_offline_percent),
        enabled=bool(row.enabled),
        config_version=int(row.config_version),
    )


def scan_request_to_directive(row: AgentScanRequest) -> SignedScanNowDirective:
    return SignedScanNowDirective(
        schema_version="1.0",
        action="scan_now",
        collector_profile="readonly_default",
        agent_id=row.agent_id,
        tenant_id=row.tenant_id,
        owner_group_id=row.owner_group_id,
        nonce=row.nonce,
        issued_at=row.issued_at,
        expires_at=row.expires_at,
        algorithm="ed25519",
        key_id=row.key_id,
        signature=row.signature,
    )


class AgentOperationsService:
    """Per-group schedules, signed one-time scan_now triggers, coverage dashboard, and alerts."""

    def __init__(
        self,
        *,
        ops_repo: AgentOperationsRepository,
        agent_repo: AgentRepository,
        iam_repo: IamRepository,
        audit_repo: AuditRepository,
        settings: Settings,
    ) -> None:
        self._ops = ops_repo
        self._agents = agent_repo
        self._iam = iam_repo
        self._audit = audit_repo
        self._settings = settings

    async def list_schedules(self, *, principal: Principal) -> AgentGroupScheduleListResponse:
        allowed_groups = None if principal.has_tenant_wide_read else set(principal.group_ids)
        groups_map = await self._ops.list_groups_map(
            tenant_id=principal.tenant_id, allowed_group_ids=allowed_groups
        )
        rows = await self._ops.list_group_schedules(
            tenant_id=principal.tenant_id, allowed_group_ids=allowed_groups
        )
        by_group = {r.owner_group_id: r for r in rows}
        items: list[AgentGroupScheduleResponse] = []
        for gid, gname in sorted(groups_map.items(), key=lambda kv: kv[1].lower()):
            row = by_group.get(gid)
            if row is not None:
                items.append(
                    AgentGroupScheduleResponse(
                        owner_group_id=gid,
                        group_name=gname,
                        inventory_interval_seconds=row.inventory_interval_seconds,
                        snapshot_interval_hours=row.snapshot_interval_hours,
                        heartbeat_interval_seconds=row.heartbeat_interval_seconds,
                        jitter_percent=row.jitter_percent,
                        offline_threshold_seconds=row.offline_threshold_seconds,
                        bulk_offline_min_count=row.bulk_offline_min_count,
                        bulk_offline_percent=row.bulk_offline_percent,
                        enabled=row.enabled,
                        config_version=row.config_version,
                        is_custom=True,
                        updated_at=row.updated_at,
                    )
                )
            else:
                items.append(
                    AgentGroupScheduleResponse(
                        owner_group_id=gid,
                        group_name=gname,
                        offline_threshold_seconds=self._settings.agent_offline_threshold_seconds,
                        is_custom=False,
                    )
                )
        return AgentGroupScheduleListResponse(items=items, total=len(items))

    async def update_schedule(
        self,
        *,
        owner_group_id: UUID,
        payload: AgentGroupScheduleUpdateRequest,
        principal: Principal,
        ip_address: str | None = None,
    ) -> AgentGroupScheduleResponse:
        if principal.role not in (Role.PLATFORM_ADMIN, Role.TENANT_ADMIN):
            raise AuthorizationError(
                "Administrator privileges are required to edit agent schedules."
            )
        group = await self._iam.get_group_by_id(
            tenant_id=principal.tenant_id, group_id=owner_group_id
        )
        if group is None:
            raise NotFoundError("Owner group was not found in the active tenant.")
        now = datetime.now(UTC)
        row = await self._ops.upsert_group_schedule(
            tenant_id=principal.tenant_id,
            owner_group_id=owner_group_id,
            inventory_interval_seconds=payload.inventory_interval_seconds,
            snapshot_interval_hours=payload.snapshot_interval_hours,
            heartbeat_interval_seconds=payload.heartbeat_interval_seconds,
            jitter_percent=payload.jitter_percent,
            offline_threshold_seconds=payload.offline_threshold_seconds,
            bulk_offline_min_count=payload.bulk_offline_min_count,
            bulk_offline_percent=payload.bulk_offline_percent,
            enabled=payload.enabled,
            updated_by_user_id=principal.audit_actor_user_id,
            now=now,
        )
        await self._ops.bump_group_agents_config_version(
            tenant_id=principal.tenant_id,
            owner_group_id=owner_group_id,
            min_version=row.config_version,
            now=now,
        )
        await self._audit.create_event(
            tenant_id=principal.tenant_id,
            actor_user_id=principal.audit_actor_user_id,
            actor_email=principal.email,
            action="agent.group_schedule_updated",
            target_type="group",
            target_id=str(owner_group_id),
            request_id=request_id_ctx.get(),
            ip_address=ip_address,
            outcome="success",
            details={
                "inventory_interval_seconds": row.inventory_interval_seconds,
                "jitter_percent": row.jitter_percent,
                "offline_threshold_seconds": row.offline_threshold_seconds,
                "bulk_offline_min_count": row.bulk_offline_min_count,
                "bulk_offline_percent": row.bulk_offline_percent,
                "config_version": row.config_version,
                "enabled": row.enabled,
            },
        )
        return AgentGroupScheduleResponse(
            owner_group_id=row.owner_group_id,
            group_name=group.name,
            inventory_interval_seconds=row.inventory_interval_seconds,
            snapshot_interval_hours=row.snapshot_interval_hours,
            heartbeat_interval_seconds=row.heartbeat_interval_seconds,
            jitter_percent=row.jitter_percent,
            offline_threshold_seconds=row.offline_threshold_seconds,
            bulk_offline_min_count=row.bulk_offline_min_count,
            bulk_offline_percent=row.bulk_offline_percent,
            enabled=row.enabled,
            config_version=row.config_version,
            is_custom=True,
            updated_at=row.updated_at,
        )

    async def trigger_scan_now(
        self,
        *,
        agent_id: UUID,
        ttl_seconds: int,
        principal: Principal,
        ip_address: str | None = None,
    ) -> AgentScanNowResponse:
        if principal.role not in (Role.PLATFORM_ADMIN, Role.TENANT_ADMIN, Role.ANALYST):
            raise AuthorizationError(
                "Analyst or administrator privileges are required to trigger scan-now."
            )
        agent = await self._agents.get_agent_by_id(tenant_id=principal.tenant_id, agent_id=agent_id)
        if agent is None:
            raise NotFoundError("Agent was not found.")
        await enforce_object_access_with_audit(
            principal=principal,
            resource=agent,
            target_type="agent",
            target_id=str(agent.id),
            record_denial=self._audit.create_event,
            ip_address=ip_address,
        )
        if agent.status not in (AgentStatus.ACTIVE.value, AgentStatus.OFFLINE.value):
            raise ConflictError(f"Cannot queue scan-now for agent in status '{agent.status}'.")

        now = datetime.now(UTC)
        secret = get_config_signing_secret(self._settings)
        kid = get_agent_config_key_id(secret)

        def _sign(raw: bytes) -> tuple[str, str]:
            return sign_agent_scan_now_ed25519(master_secret=secret, canonical_bytes=raw)

        signed = build_signed_scan_now_directive(
            agent_id=str(agent.id),
            tenant_id=str(agent.tenant_id),
            owner_group_id=str(agent.owner_group_id),
            now=now,
            sign_fn=_sign,
            ttl_seconds=ttl_seconds,
            key_id=kid,
        )
        row = AgentScanRequest(
            tenant_id=agent.tenant_id,
            agent_id=agent.id,
            owner_group_id=agent.owner_group_id,
            requested_by_user_id=principal.audit_actor_user_id,
            nonce=signed["nonce"],
            collector_profile="readonly_default",
            key_id=signed["key_id"],
            signature=signed["signature"],
            status="pending",
            issued_at=datetime.fromisoformat(signed["issued_at"]),
            expires_at=datetime.fromisoformat(signed["expires_at"]),
        )
        await self._ops.expire_stale_scan_requests(
            tenant_id=agent.tenant_id, agent_id=agent.id, now=now
        )
        saved = await self._ops.create_scan_request(row)
        await self._audit.create_event(
            tenant_id=principal.tenant_id,
            actor_user_id=principal.audit_actor_user_id,
            actor_email=principal.email,
            action="agent.scan_now_requested",
            target_type="agent",
            target_id=str(agent.id),
            request_id=request_id_ctx.get(),
            ip_address=ip_address,
            outcome="success",
            details={
                "request_id": str(saved.id),
                "expires_at": saved.expires_at.isoformat(),
                "collector_profile": saved.collector_profile,
            },
        )
        return AgentScanNowResponse(
            id=saved.id,
            agent_id=saved.agent_id,
            owner_group_id=saved.owner_group_id,
            status="pending",
            collector_profile="readonly_default",
            nonce=saved.nonce,
            issued_at=saved.issued_at,
            expires_at=saved.expires_at,
            delivered_at=saved.delivered_at,
            consumed_at=saved.consumed_at,
            directive=scan_request_to_directive(saved),
        )

    async def get_coverage(
        self, *, principal: Principal, now: datetime | None = None
    ) -> AgentOperationsCoverageResponse:
        allowed_groups = None if principal.has_tenant_wide_read else set(principal.group_ids)
        current_time = now or datetime.now(UTC)
        assets = await self._ops.list_active_assets_for_coverage(
            tenant_id=principal.tenant_id, allowed_group_ids=allowed_groups
        )
        agents = await self._agents.list_all_for_alerts(
            tenant_id=principal.tenant_id, allowed_group_ids=allowed_groups
        )
        schedules = await self._ops.list_group_schedules(
            tenant_id=principal.tenant_id, allowed_group_ids=allowed_groups
        )
        group_names_raw = await self._ops.list_groups_map(
            tenant_id=principal.tenant_id, allowed_group_ids=allowed_groups
        )
        release_versions = await self._ops.list_active_release_versions(
            tenant_id=principal.tenant_id
        )
        latest_release: str | None = None
        for ver in release_versions:
            if latest_release is None or compare_agent_versions(ver, latest_release) > 0:
                latest_release = ver.strip().lstrip("v")

        live_asset_ids = {a.asset_id for a in agents if a.status in ("active", "offline")}
        group_thresholds: dict[str, tuple[int, int, int]] = {
            str(s.owner_group_id): (
                int(s.offline_threshold_seconds),
                int(s.bulk_offline_min_count),
                int(s.bulk_offline_percent),
            )
            for s in schedules
        }
        group_names = {str(gid): name for gid, name in group_names_raw.items()}

        asset_snaps = [
            AssetSnapshot(
                asset_id=str(a.id),
                name=a.name,
                owner_group_id=str(a.owner_group_id),
                environment=a.environment,
                criticality=int(a.criticality),
                source=derive_asset_discovery_source(a.tags, a.id in live_asset_ids),
                last_inventory_at=getattr(a, "last_inventory_at", None),
            )
            for a in assets
        ]
        agent_snaps = [
            AgentSnapshot(
                agent_id=str(ag.id),
                asset_id=str(ag.asset_id),
                owner_group_id=str(ag.owner_group_id),
                hostname=ag.hostname,
                status=ag.status,
                version=ag.version,
                last_seen=ag.last_seen,
                created_at=ag.created_at,
                collector_errors=tuple(
                    {
                        "collector": str(e.get("collector", "")),
                        "error_code": str(e.get("error_code", "")),
                    }
                    for e in (getattr(ag, "collector_errors", None) or [])
                    if isinstance(e, dict)
                ),
                last_inventory_at=getattr(ag, "last_inventory_at", None),
            )
            for ag in agents
        ]
        payload: dict[str, Any] = summarize_agent_coverage(
            assets=asset_snaps,
            agents=agent_snaps,
            now=current_time,
            latest_version=latest_release,
            default_threshold_seconds=self._settings.agent_offline_threshold_seconds,
            group_thresholds=group_thresholds,
            group_names=group_names,
        )
        return AgentOperationsCoverageResponse.model_validate(payload)
