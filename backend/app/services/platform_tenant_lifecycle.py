from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import UUID

from app.core.errors import AuthorizationError, ConflictError, KavachError, NotFoundError
from app.core.logging import request_id_ctx
from app.core.security import Principal, Role
from app.models.iam import Tenant
from app.models.platform import TenantStatus
from app.repositories.audit_repository import AuditRepository
from app.repositories.platform_repository import PlatformRepository
from app.schemas.tenant import (
    TenantDeleteResponse,
    TenantResponse,
    TenantUpdateRequest,
)
from app.services.platform_admin_bootstrap import execute_create_first_tenant_admin

__all__ = [
    "execute_create_first_tenant_admin",
]


def _tenant_to_response(tenant: Tenant) -> TenantResponse:
    return TenantResponse(
        id=tenant.id,
        name=tenant.name,
        slug=tenant.slug,
        is_active=tenant.is_active,
        status=getattr(tenant, "status", TenantStatus.ACTIVE.value),
        suspended_at=getattr(tenant, "suspended_at", None),
        suspended_reason=getattr(tenant, "suspended_reason", None),
        deleted_at=getattr(tenant, "deleted_at", None),
        purge_after=getattr(tenant, "purge_after", None),
        settings=dict(tenant.settings or {}),
        created_at=tenant.created_at,
        updated_at=tenant.updated_at,
    )


async def execute_update_tenant(
    *,
    platform_repo: PlatformRepository,
    audit_repo: AuditRepository,
    tenant_id: UUID,
    payload: TenantUpdateRequest,
    principal: Principal,
    ip_address: str | None = None,
) -> TenantResponse:
    if principal.role != Role.PLATFORM_ADMIN or principal.api_key_id is not None:
        raise AuthorizationError("Only platform administrators can update tenant metadata.")

    tenant = await platform_repo.get_tenant_by_id(tenant_id)
    if tenant is None:
        raise NotFoundError("Tenant not found.")
    if getattr(tenant, "status", TenantStatus.ACTIVE.value) == TenantStatus.PENDING_DELETE.value:
        raise ConflictError("Cannot edit a tenant queued for deletion; restore it first.")

    changes: dict[str, Any] = {}
    if payload.name is not None:
        cleaned_name = payload.name.strip()
        if len(cleaned_name) < 2:
            raise KavachError(
                code="VALIDATION_ERROR",
                message="Tenant name must be at least 2 characters.",
                status_code=422,
            )
        if cleaned_name != tenant.name:
            changes["name"] = {"from": tenant.name, "to": cleaned_name}
            tenant.name = cleaned_name

    if payload.slug is not None:
        cleaned_slug = payload.slug.strip().lower()
        if cleaned_slug != tenant.slug:
            existing = await platform_repo.get_tenant_by_slug_active(cleaned_slug)
            if existing is not None and existing.id != tenant.id:
                raise ConflictError(f"A tenant with slug '{cleaned_slug}' already exists.")
            changes["slug"] = {"from": tenant.slug, "to": cleaned_slug}
            tenant.slug = cleaned_slug

    if payload.status is not None and payload.status != tenant.status:
        if payload.status == TenantStatus.SUSPENDED.value:
            if tenant_id == principal.home_tenant_id:
                raise ConflictError("Cannot suspend the platform administrator home tenant.")
            if not principal.mfa_verified:
                raise AuthorizationError("MFA verification is required to suspend a tenant.")
            reason = (payload.reason or "").strip()
            if len(reason) < 3:
                raise KavachError(
                    code="VALIDATION_ERROR",
                    message="Suspension reason must be at least 3 characters.",
                    status_code=422,
                )
            changes["status"] = {"from": tenant.status, "to": TenantStatus.SUSPENDED.value}
            tenant.status = TenantStatus.SUSPENDED.value
            tenant.is_active = False
            tenant.suspended_at = datetime.now(UTC)
            tenant.suspended_reason = reason[:400]
            tenant.suspended_by_user_id = principal.user_id
        elif payload.status == TenantStatus.ACTIVE.value:
            if not principal.mfa_verified:
                raise AuthorizationError("MFA verification is required to reactivate a tenant.")
            changes["status"] = {"from": tenant.status, "to": TenantStatus.ACTIVE.value}
            tenant.status = TenantStatus.ACTIVE.value
            tenant.is_active = True
            tenant.suspended_at = None
            tenant.suspended_reason = None
            tenant.suspended_by_user_id = None

    tenant.updated_at = datetime.now(UTC)
    await platform_repo.save_tenant(tenant)

    req_id = request_id_ctx.get()
    reason_text = (payload.reason or "Tenant metadata update").strip()[:400]
    await platform_repo.create_platform_audit_log(
        actor_user_id=principal.user_id,
        actor_email=principal.email,
        target_tenant_id=tenant.id,
        acting_session_id=principal.acting_session_id,
        action="tenant.updated",
        target_type="tenant",
        target_id=str(tenant.id),
        reason=reason_text,
        http_method="PATCH",
        http_path=f"/api/v1/tenants/{tenant.id}",
        request_id=req_id,
        ip_address=ip_address,
        details={"changes": changes},
    )
    await audit_repo.create_event(
        tenant_id=tenant.id,
        actor_user_id=None,
        actor_email=principal.email,
        action="tenant.updated",
        target_type="tenant",
        target_id=str(tenant.id),
        request_id=req_id,
        ip_address=ip_address,
        outcome="success",
        details={"changes": changes, "acting_actor_email": principal.email},
    )
    return _tenant_to_response(tenant)


async def execute_soft_delete_tenant(
    *,
    platform_repo: PlatformRepository,
    audit_repo: AuditRepository,
    tenant_id: UUID,
    reason: str,
    principal: Principal,
    ip_address: str | None = None,
) -> TenantDeleteResponse:
    if principal.role != Role.PLATFORM_ADMIN or principal.api_key_id is not None:
        raise AuthorizationError("Only platform administrators can schedule tenant deletion.")
    if not principal.mfa_verified:
        raise AuthorizationError("MFA verification is required to delete a tenant.")
    if tenant_id == principal.home_tenant_id:
        raise ConflictError("Cannot delete the platform administrator home tenant.")

    clean_reason = reason.strip()
    if len(clean_reason) < 3:
        raise KavachError(
            code="VALIDATION_ERROR",
            message="Deletion reason must be at least 3 characters.",
            status_code=422,
        )

    tenant = await platform_repo.get_tenant_by_id(tenant_id)
    if tenant is None:
        raise NotFoundError("Tenant not found.")
    if getattr(tenant, "status", "active") == TenantStatus.PENDING_DELETE.value:
        raise ConflictError("Tenant is already scheduled for deletion.")

    now = datetime.now(UTC)
    has_export, latest_export_at = await platform_repo.has_recent_tenant_export(tenant.id, now=now)
    if not has_export:
        raise ConflictError(
            "Export required before tenant deletion: generate a tenant report or assessment "
            "export within the last 30 days before scheduling soft deletion."
        )

    purge_after = now + timedelta(days=30)
    tenant.status = TenantStatus.PENDING_DELETE.value
    tenant.is_active = False
    tenant.deleted_at = now
    tenant.purge_after = purge_after
    tenant.deleted_by_user_id = principal.user_id
    tenant.updated_at = now
    await platform_repo.save_tenant(tenant)

    await platform_repo.create_platform_alert(
        alert_type="tenant.soft_deleted",
        severity="high",
        title=f"Tenant scheduled for deletion (30d grace): {tenant.name}",
        detail=f"{principal.email} soft-deleted {tenant.slug}. Purge after {purge_after.date().isoformat()}. Reason: {clean_reason}",
        actor_user_id=principal.user_id,
        actor_email=principal.email,
        target_tenant_id=tenant.id,
    )
    req_id = request_id_ctx.get()
    details = {
        "tenant_slug": tenant.slug,
        "deleted_at": now.isoformat(),
        "purge_after": purge_after.isoformat(),
        "latest_export_at": latest_export_at.isoformat() if latest_export_at else None,
    }
    await platform_repo.create_platform_audit_log(
        actor_user_id=principal.user_id,
        actor_email=principal.email,
        target_tenant_id=tenant.id,
        acting_session_id=principal.acting_session_id,
        action="tenant.soft_deleted",
        target_type="tenant",
        target_id=str(tenant.id),
        reason=clean_reason,
        http_method="DELETE",
        http_path=f"/api/v1/tenants/{tenant.id}",
        request_id=req_id,
        ip_address=ip_address,
        details=details,
    )
    await audit_repo.create_event(
        tenant_id=tenant.id,
        actor_user_id=None,
        actor_email=principal.email,
        action="tenant.soft_deleted",
        target_type="tenant",
        target_id=str(tenant.id),
        request_id=req_id,
        ip_address=ip_address,
        outcome="success",
        details={**details, "reason": clean_reason, "acting_actor_email": principal.email},
    )
    return TenantDeleteResponse(
        id=tenant.id,
        status=TenantStatus.PENDING_DELETE.value,
        deleted_at=now,
        purge_after=purge_after,
        grace_period_days=30,
    )


async def execute_restore_tenant(
    *,
    platform_repo: PlatformRepository,
    audit_repo: AuditRepository,
    tenant_id: UUID,
    reason: str | None,
    principal: Principal,
    ip_address: str | None = None,
) -> TenantResponse:
    if principal.role != Role.PLATFORM_ADMIN or principal.api_key_id is not None:
        raise AuthorizationError("Only platform administrators can restore a deleted tenant.")
    if not principal.mfa_verified:
        raise AuthorizationError("MFA verification is required to restore a tenant.")

    tenant = await platform_repo.get_tenant_by_id(tenant_id)
    if tenant is None:
        raise NotFoundError("Tenant not found.")
    if getattr(tenant, "status", "active") != TenantStatus.PENDING_DELETE.value:
        raise ConflictError("Tenant is not pending deletion.")

    now = datetime.now(UTC)
    if tenant.purge_after is not None and tenant.purge_after <= now:
        raise ConflictError("Tenant 30-day deletion grace period has expired.")

    clean_reason = (reason or "Restored within 30-day grace period").strip()[:400]
    tenant.status = TenantStatus.ACTIVE.value
    tenant.is_active = True
    tenant.deleted_at = None
    tenant.purge_after = None
    tenant.deleted_by_user_id = None
    tenant.suspended_at = None
    tenant.suspended_reason = None
    tenant.suspended_by_user_id = None
    tenant.updated_at = now
    await platform_repo.save_tenant(tenant)

    await platform_repo.create_platform_alert(
        alert_type="tenant.restored",
        severity="medium",
        title=f"Tenant restored: {tenant.name}",
        detail=f"{principal.email} restored {tenant.slug}. Reason: {clean_reason}",
        actor_user_id=principal.user_id,
        actor_email=principal.email,
        target_tenant_id=tenant.id,
    )
    req_id = request_id_ctx.get()
    await platform_repo.create_platform_audit_log(
        actor_user_id=principal.user_id,
        actor_email=principal.email,
        target_tenant_id=tenant.id,
        acting_session_id=principal.acting_session_id,
        action="tenant.restored",
        target_type="tenant",
        target_id=str(tenant.id),
        reason=clean_reason,
        http_method="POST",
        http_path=f"/api/v1/tenants/{tenant.id}/restore",
        request_id=req_id,
        ip_address=ip_address,
        details={"tenant_slug": tenant.slug},
    )
    await audit_repo.create_event(
        tenant_id=tenant.id,
        actor_user_id=None,
        actor_email=principal.email,
        action="tenant.restored",
        target_type="tenant",
        target_id=str(tenant.id),
        request_id=req_id,
        ip_address=ip_address,
        outcome="success",
        details={"reason": clean_reason, "acting_actor_email": principal.email},
    )
    return _tenant_to_response(tenant)
