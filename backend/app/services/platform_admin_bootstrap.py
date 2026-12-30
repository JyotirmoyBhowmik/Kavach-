from __future__ import annotations

from typing import Any
from uuid import UUID

from app.core.crypto import hash_password
from app.core.errors import AuthorizationError, ConflictError, NotFoundError
from app.core.logging import request_id_ctx
from app.core.security import Principal, Role
from app.models.iam import User
from app.models.platform import TenantStatus
from app.repositories.audit_repository import AuditRepository
from app.repositories.iam_repository import IamRepository
from app.repositories.platform_repository import PlatformRepository
from app.repositories.tenant_repository import TenantRepository
from app.schemas.auth import UserSummary
from app.schemas.tenant import TenantFirstAdminCreateRequest


async def execute_create_first_tenant_admin(
    *,
    platform_repo: PlatformRepository,
    tenant_repo: TenantRepository,
    iam_repo: IamRepository,
    audit_repo: AuditRepository,
    tenant_id: UUID,
    payload: TenantFirstAdminCreateRequest,
    principal: Principal,
    user_to_summary: Any,
    ip_address: str | None = None,
) -> UserSummary:
    if principal.role != Role.PLATFORM_ADMIN or principal.api_key_id is not None:
        raise AuthorizationError(
            "Only platform administrators can provision the first tenant admin."
        )

    tenant = await platform_repo.get_tenant_by_id(tenant_id)
    if tenant is None or getattr(tenant, "deleted_at", None) is not None:
        raise NotFoundError("Tenant not found.")
    if not tenant.is_active or getattr(tenant, "status", "active") == TenantStatus.SUSPENDED.value:
        raise ConflictError("Cannot create an administrator in an inactive or suspended tenant.")

    existing_users = await iam_repo.list_users_for_tenant(tenant_id=tenant_id)
    if any(u.role_name == Role.TENANT_ADMIN.value and u.is_active for u in existing_users):
        raise ConflictError(
            "An active tenant_admin already exists for this tenant. Use invites to add more admins."
        )

    existing_email = await iam_repo.get_user_by_email_in_tenant(
        tenant_id=tenant_id,
        email=str(payload.email),
    )
    if existing_email is not None:
        raise ConflictError("A user with this email already exists in this tenant.")

    role_record = await iam_repo.get_role_by_name(Role.TENANT_ADMIN.value)
    if role_record is None:
        raise NotFoundError("Role 'tenant_admin' is not configured.")

    default_domain = await tenant_repo.get_or_create_default_domain(tenant_id=tenant_id)
    groups = await tenant_repo.list_groups(tenant_id=tenant_id, domain_id=default_domain.id)
    default_group = (
        groups[0]
        if groups
        else await tenant_repo.create_group(
            tenant_id=tenant_id,
            domain_id=default_domain.id,
            name="Default Group",
            slug="default",
            description="Initial security/engineering group",
        )
    )

    user = User(
        tenant_id=tenant_id,
        role_id=role_record.id,
        email=str(payload.email).strip().lower(),
        full_name=payload.full_name.strip(),
        password_hash=hash_password(payload.password),
        auth_provider="local",
        is_active=True,
        mfa_enrollment_required=bool((tenant.settings or {}).get("mfa_required_for_admins", True)),
        must_change_password=payload.must_change_password,
    )
    if hasattr(role_record, "_sa_instance_state"):
        user.role_record = role_record
    saved = await iam_repo.save_user(user)
    await tenant_repo.upsert_domain_member(
        tenant_id=tenant_id,
        domain_id=default_domain.id,
        user_id=saved.id,
        role=Role.TENANT_ADMIN.value,
    )
    await tenant_repo.upsert_group_member(
        tenant_id=tenant_id,
        group_id=default_group.id,
        user_id=saved.id,
        role=Role.TENANT_ADMIN.value,
    )
    refreshed = await iam_repo.get_user_by_id(tenant_id=tenant_id, user_id=saved.id) or saved

    req_id = request_id_ctx.get()
    await platform_repo.create_platform_audit_log(
        actor_user_id=principal.user_id,
        actor_email=principal.email,
        target_tenant_id=tenant_id,
        acting_session_id=principal.acting_session_id,
        action="tenant.first_admin.created",
        target_type="user",
        target_id=str(refreshed.id),
        reason="Platform admin provisioned initial tenant_admin",
        http_method="POST",
        http_path=f"/api/v1/tenants/{tenant_id}/first-admin",
        request_id=req_id,
        ip_address=ip_address,
        details={"email": refreshed.email, "tenant_slug": tenant.slug},
    )
    await audit_repo.create_event(
        tenant_id=tenant_id,
        actor_user_id=None,
        actor_email=principal.email,
        action="tenant.first_admin.created",
        target_type="user",
        target_id=str(refreshed.id),
        request_id=req_id,
        ip_address=ip_address,
        outcome="success",
        details={"email": refreshed.email, "acting_actor_email": principal.email},
    )
    return user_to_summary(refreshed)
