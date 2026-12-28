from __future__ import annotations

from datetime import UTC, datetime
from uuid import UUID

from app.core.errors import AuthorizationError, NotFoundError
from app.core.security import Principal, Role
from app.repositories.platform_repository import PlatformRepository
from app.schemas.platform import PlatformTenantHealthResponse


async def execute_get_tenant_health(
    *,
    platform_repo: PlatformRepository,
    tenant_id: UUID,
    principal: Principal,
) -> PlatformTenantHealthResponse:
    if principal.role != Role.PLATFORM_ADMIN or principal.api_key_id is not None:
        raise AuthorizationError("Only platform administrators can inspect tenant health.")

    tenant = await platform_repo.get_tenant_by_id(tenant_id)
    if tenant is None:
        raise NotFoundError("Tenant not found.")

    now = datetime.now(UTC)
    metrics = await platform_repo.get_tenant_health_snapshot(tenant_id, now=now)
    return PlatformTenantHealthResponse(
        tenant_id=tenant.id,
        tenant_name=tenant.name,
        tenant_slug=tenant.slug,
        status=getattr(tenant, "status", "active"),
        is_active=tenant.is_active,
        deleted_at=getattr(tenant, "deleted_at", None),
        purge_after=getattr(tenant, "purge_after", None),
        total_users=metrics["total_users"],
        active_users=metrics["active_users"],
        mfa_enrolled_users=metrics["mfa_enrolled_users"],
        mfa_coverage_percent=metrics["mfa_coverage_percent"],
        total_assets=metrics["total_assets"],
        active_agents=metrics["active_agents"],
        offline_agents=metrics["offline_agents"],
        revoked_agents=metrics["revoked_agents"],
        connectors_total=metrics["connectors_total"],
        connectors_error=metrics["connectors_error"],
        open_findings=metrics["open_findings"],
        critical_high_findings=metrics["critical_high_findings"],
        kev_findings=metrics["kev_findings"],
        last_agent_checkin_at=metrics["last_agent_checkin_at"],
        last_connector_sync_at=metrics["last_connector_sync_at"],
        last_export_at=metrics["last_export_at"],
        has_recent_export=metrics["has_recent_export"],
        evaluated_at=now,
    )
