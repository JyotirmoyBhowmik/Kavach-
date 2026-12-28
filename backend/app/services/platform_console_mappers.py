from __future__ import annotations

from app.models.platform import PlatformAlert, PlatformAuditLog
from app.repositories.platform_repository import TenantWithCounts
from app.schemas.platform import (
    PlatformAlertEntry,
    PlatformAuditLogEntry,
    PlatformTenantCountsResponse,
)


def tenant_counts_to_response(item: TenantWithCounts) -> PlatformTenantCountsResponse:
    t = item.tenant
    return PlatformTenantCountsResponse(
        id=t.id,
        name=t.name,
        slug=t.slug,
        is_active=t.is_active,
        status=getattr(t, "status", "active"),
        suspended_at=getattr(t, "suspended_at", None),
        suspended_reason=getattr(t, "suspended_reason", None),
        deleted_at=getattr(t, "deleted_at", None),
        purge_after=getattr(t, "purge_after", None),
        user_count=item.user_count,
        asset_count=item.asset_count,
        agent_count=item.agent_count,
        open_finding_count=item.open_finding_count,
        created_at=t.created_at,
        updated_at=t.updated_at,
    )


def audit_to_entry(entry: PlatformAuditLog) -> PlatformAuditLogEntry:
    return PlatformAuditLogEntry(
        id=entry.id,
        actor_user_id=entry.actor_user_id,
        actor_email=entry.actor_email,
        target_tenant_id=entry.target_tenant_id,
        acting_session_id=entry.acting_session_id,
        action=entry.action,
        target_type=entry.target_type,
        target_id=entry.target_id,
        reason=entry.reason,
        read_only=entry.read_only,
        http_method=entry.http_method,
        http_path=entry.http_path,
        request_id=entry.request_id,
        ip_address=entry.ip_address,
        outcome=entry.outcome,
        details=dict(entry.details or {}),
        created_at=entry.created_at,
    )


def alert_to_entry(alert: PlatformAlert) -> PlatformAlertEntry:
    return PlatformAlertEntry(
        id=alert.id,
        alert_type=alert.alert_type,
        severity=alert.severity,
        title=alert.title,
        detail=alert.detail,
        actor_user_id=alert.actor_user_id,
        actor_email=alert.actor_email,
        target_tenant_id=alert.target_tenant_id,
        acting_session_id=alert.acting_session_id,
        acknowledged_at=alert.acknowledged_at,
        acknowledged_by_user_id=alert.acknowledged_by_user_id,
        created_at=alert.created_at,
    )
