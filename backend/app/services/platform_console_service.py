from __future__ import annotations

from datetime import UTC, datetime
from typing import Any
from uuid import UUID

from app.core.config import Settings
from app.core.errors import AuthorizationError, ConflictError, KavachError, NotFoundError
from app.core.logging import request_id_ctx
from app.core.security import Principal, Role
from app.models.iam import Tenant
from app.models.platform import TenantStatus
from app.repositories.audit_repository import AuditRepository
from app.repositories.platform_repository import PlatformRepository, TenantWithCounts
from app.schemas.platform import (
    ActAsExitResponse,
    ActAsSessionResponse,
    ActAsStartRequest,
    ActAsStatusResponse,
    PlatformAlertAckResponse,
    PlatformAlertListResponse,
    PlatformAuditLogListResponse,
    PlatformTenantCountsResponse,
    PlatformTenantHealthResponse,
    PlatformTenantListResponse,
)
from app.services.platform_console_acting import (
    execute_exit_acting_session,
    execute_get_acting_status,
    execute_start_acting_session,
)
from app.services.platform_console_mappers import (
    alert_to_entry,
    audit_to_entry,
    tenant_counts_to_response,
)
from app.services.platform_health_service import execute_get_tenant_health


class PlatformConsoleService:
    """Platform-admin console operations: tenant counts, suspension, act-as sessions, and dual auditing."""

    def __init__(
        self,
        *,
        platform_repo: PlatformRepository,
        audit_repo: AuditRepository,
        settings: Settings,
    ) -> None:
        self._platform_repo = platform_repo
        self._audit_repo = audit_repo
        self._settings = settings

    @staticmethod
    def _ensure_platform_admin(principal: Principal) -> None:
        if principal.role != Role.PLATFORM_ADMIN:
            raise AuthorizationError(
                "Only platform administrators can access the platform console."
            )
        if principal.api_key_id is not None:
            raise AuthorizationError("Platform console endpoints do not accept API keys.")

    async def _build_tenant_counts_response(self, tenant: Tenant) -> PlatformTenantCountsResponse:
        u, a, ag, f = await self._platform_repo.get_tenant_counts(tenant.id)
        return tenant_counts_to_response(
            TenantWithCounts(
                tenant=tenant,
                user_count=u,
                asset_count=a,
                agent_count=ag,
                open_finding_count=f,
            )
        )

    async def _record_dual_audit(
        self,
        *,
        principal: Principal,
        target_tenant_id: UUID,
        acting_session_id: UUID | None,
        action: str,
        target_type: str,
        target_id: str,
        reason: str,
        read_only: bool | None = None,
        http_method: str | None = None,
        http_path: str | None = None,
        ip_address: str | None = None,
        platform_details: dict[str, Any] | None = None,
        tenant_details: dict[str, Any] | None = None,
    ) -> None:
        req_id = request_id_ctx.get()
        await self._platform_repo.create_platform_audit_log(
            actor_user_id=principal.user_id,
            actor_email=principal.email,
            target_tenant_id=target_tenant_id,
            acting_session_id=acting_session_id,
            action=action,
            target_type=target_type,
            target_id=target_id,
            reason=reason,
            read_only=read_only,
            http_method=http_method,
            http_path=http_path,
            request_id=req_id,
            ip_address=ip_address,
            outcome="success",
            details=platform_details or {},
        )
        merged_tenant_details: dict[str, Any] = {
            "acting_actor_user_id": str(principal.user_id),
            "acting_actor_email": principal.email,
            "reason": reason,
        }
        if tenant_details:
            merged_tenant_details.update(tenant_details)
        await self._audit_repo.create_event(
            tenant_id=target_tenant_id,
            actor_user_id=None,
            actor_email=principal.email,
            action=action,
            target_type=target_type,
            target_id=target_id,
            request_id=req_id,
            ip_address=ip_address,
            outcome="success",
            details=merged_tenant_details,
        )

    async def list_tenants(self, *, principal: Principal) -> PlatformTenantListResponse:
        self._ensure_platform_admin(principal)
        rows = await self._platform_repo.list_tenants_with_counts()
        return PlatformTenantListResponse(
            items=[tenant_counts_to_response(row) for row in rows],
            total=len(rows),
        )

    async def suspend_tenant(
        self,
        *,
        tenant_id: UUID,
        reason: str,
        principal: Principal,
        ip_address: str | None = None,
    ) -> PlatformTenantCountsResponse:
        self._ensure_platform_admin(principal)
        if not principal.mfa_verified:
            raise AuthorizationError("MFA verification is required to suspend a tenant.")
        clean_reason = reason.strip()
        if len(clean_reason) < 3:
            raise KavachError(
                code="VALIDATION_ERROR",
                message="Suspension reason must be at least 3 characters.",
                status_code=422,
            )
        if tenant_id == principal.home_tenant_id:
            raise ConflictError("Cannot suspend the platform administrator home tenant.")

        tenant = await self._platform_repo.get_tenant_by_id(tenant_id)
        if tenant is None:
            raise NotFoundError("Tenant not found.")
        if (
            getattr(tenant, "status", "active") == TenantStatus.SUSPENDED.value
            or not tenant.is_active
        ):
            raise ConflictError("Tenant is already suspended.")

        tenant.status = TenantStatus.SUSPENDED.value
        tenant.is_active = False
        tenant.suspended_at = datetime.now(UTC)
        tenant.suspended_reason = clean_reason[:400]
        tenant.suspended_by_user_id = principal.user_id
        await self._platform_repo.save_tenant(tenant)

        await self._platform_repo.create_platform_alert(
            alert_type="tenant.suspended",
            severity="high",
            title=f"Tenant suspended: {tenant.name}",
            detail=f"{principal.email} suspended {tenant.slug}. Reason: {clean_reason}",
            actor_user_id=principal.user_id,
            actor_email=principal.email,
            target_tenant_id=tenant.id,
        )
        await self._record_dual_audit(
            principal=principal,
            target_tenant_id=tenant.id,
            acting_session_id=principal.acting_session_id,
            action="tenant.suspended",
            target_type="tenant",
            target_id=str(tenant.id),
            reason=clean_reason,
            ip_address=ip_address,
            platform_details={"tenant_slug": tenant.slug, "tenant_name": tenant.name},
        )
        return await self._build_tenant_counts_response(tenant)

    async def get_tenant_health(
        self,
        *,
        tenant_id: UUID,
        principal: Principal,
    ) -> PlatformTenantHealthResponse:
        self._ensure_platform_admin(principal)
        return await execute_get_tenant_health(
            platform_repo=self._platform_repo,
            tenant_id=tenant_id,
            principal=principal,
        )

    async def reactivate_tenant(
        self,
        *,
        tenant_id: UUID,
        reason: str | None,
        principal: Principal,
        ip_address: str | None = None,
    ) -> PlatformTenantCountsResponse:
        self._ensure_platform_admin(principal)
        if not principal.mfa_verified:
            raise AuthorizationError("MFA verification is required to reactivate a tenant.")

        tenant = await self._platform_repo.get_tenant_by_id(tenant_id)
        if tenant is None:
            raise NotFoundError("Tenant not found.")
        if getattr(tenant, "status", "active") == TenantStatus.PENDING_DELETE.value:
            raise ConflictError("Tenant is pending deletion; use restore instead of reactivate.")
        if getattr(tenant, "status", "active") == TenantStatus.ACTIVE.value and tenant.is_active:
            raise ConflictError("Tenant is already active.")

        clean_reason = (reason or "Operator reactivation").strip()[:400]
        tenant.status = TenantStatus.ACTIVE.value
        tenant.is_active = True
        tenant.suspended_at = None
        tenant.suspended_reason = None
        tenant.suspended_by_user_id = None
        await self._platform_repo.save_tenant(tenant)

        await self._platform_repo.create_platform_alert(
            alert_type="tenant.reactivated",
            severity="info",
            title=f"Tenant reactivated: {tenant.name}",
            detail=f"{principal.email} reactivated {tenant.slug}. Reason: {clean_reason}",
            actor_user_id=principal.user_id,
            actor_email=principal.email,
            target_tenant_id=tenant.id,
        )
        await self._record_dual_audit(
            principal=principal,
            target_tenant_id=tenant.id,
            acting_session_id=principal.acting_session_id,
            action="tenant.reactivated",
            target_type="tenant",
            target_id=str(tenant.id),
            reason=clean_reason,
            ip_address=ip_address,
            platform_details={"tenant_slug": tenant.slug, "tenant_name": tenant.name},
        )
        return await self._build_tenant_counts_response(tenant)

    async def start_acting_session(
        self,
        *,
        payload: ActAsStartRequest,
        principal: Principal,
        ip_address: str | None = None,
    ) -> ActAsSessionResponse:
        self._ensure_platform_admin(principal)
        return await execute_start_acting_session(
            platform_repo=self._platform_repo,
            settings=self._settings,
            record_dual_audit=self._record_dual_audit,
            payload=payload,
            principal=principal,
            ip_address=ip_address,
        )

    async def exit_acting_session(
        self,
        *,
        principal: Principal,
        session_id_override: UUID | None = None,
        ip_address: str | None = None,
    ) -> ActAsExitResponse:
        self._ensure_platform_admin(principal)
        return await execute_exit_acting_session(
            platform_repo=self._platform_repo,
            record_dual_audit=self._record_dual_audit,
            principal=principal,
            session_id_override=session_id_override,
            ip_address=ip_address,
        )

    async def get_acting_status(self, *, principal: Principal) -> ActAsStatusResponse:
        self._ensure_platform_admin(principal)
        return await execute_get_acting_status(
            platform_repo=self._platform_repo,
            principal=principal,
        )

    async def list_audit_logs(
        self,
        *,
        principal: Principal,
        target_tenant_id: UUID | None = None,
        action: str | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> PlatformAuditLogListResponse:
        self._ensure_platform_admin(principal)
        rows, total = await self._platform_repo.list_platform_audit_logs(
            target_tenant_id=target_tenant_id,
            action=action,
            limit=limit,
            offset=offset,
        )
        return PlatformAuditLogListResponse(
            items=[audit_to_entry(r) for r in rows],
            total=total,
        )

    async def list_alerts(
        self,
        *,
        principal: Principal,
        unacknowledged_only: bool = False,
        limit: int = 50,
    ) -> PlatformAlertListResponse:
        self._ensure_platform_admin(principal)
        rows, total = await self._platform_repo.list_platform_alerts(
            unacknowledged_only=unacknowledged_only,
            limit=limit,
        )
        return PlatformAlertListResponse(
            items=[alert_to_entry(r) for r in rows],
            total=total,
        )

    async def acknowledge_alert(
        self,
        *,
        alert_id: UUID,
        principal: Principal,
    ) -> PlatformAlertAckResponse:
        self._ensure_platform_admin(principal)
        alert = await self._platform_repo.get_platform_alert_by_id(alert_id)
        if alert is None:
            raise NotFoundError("Platform alert not found.")
        now = alert.acknowledged_at or datetime.now(UTC)
        if alert.acknowledged_at is None:
            alert = await self._platform_repo.acknowledge_platform_alert(
                alert,
                user_id=principal.user_id,
                acknowledged_at=now,
            )
        return PlatformAlertAckResponse(
            id=alert.id,
            acknowledged_at=alert.acknowledged_at or now,
            acknowledged_by_user_id=alert.acknowledged_by_user_id or principal.user_id,
        )
