from __future__ import annotations

from datetime import UTC, datetime
from typing import Any
from uuid import UUID

from app.core.errors import AuthorizationError, ConflictError, KavachError, NotFoundError
from app.core.logging import request_id_ctx
from app.core.security import Principal, Role, enforce_object_access_with_audit
from app.repositories.audit_repository import AuditRepository
from app.repositories.auth_repository import AuthRepository
from app.repositories.iam_repository import IamRepository
from app.repositories.session_repository import SessionRepository
from app.schemas.auth import UserSummary
from app.schemas.iam import (
    UserGroupsUpdateRequest,
    UserProfileUpdateRequest,
    UserSecurityActionResponse,
)


async def _load_authorized_user(
    *,
    iam_repo: IamRepository,
    audit_repo: AuditRepository,
    user_id: UUID,
    principal: Principal,
    ip_address: str | None,
) -> Any:
    target = await iam_repo.get_user_by_id(
        tenant_id=principal.tenant_id,
        user_id=user_id,
    )
    if target is None:
        raise NotFoundError("User not found.")

    await enforce_object_access_with_audit(
        principal,
        target,
        target_type="user",
        target_id=str(user_id),
        record_denial=audit_repo.create_event,
        ip_address=ip_address,
    )
    return target


async def _revoke_user_sessions_and_tokens(
    *,
    auth_repo: AuthRepository,
    session_repo: SessionRepository | None,
    tenant_id: UUID,
    user_id: UUID,
    reason: str,
) -> int:
    await auth_repo.revoke_all_user_tokens(
        tenant_id=tenant_id,
        user_id=user_id,
    )
    if session_repo is not None:
        return await session_repo.revoke_all_user_sessions(
            tenant_id=tenant_id,
            user_id=user_id,
            reason=reason,
        )
    return 0


async def execute_update_user_profile(
    *,
    iam_repo: IamRepository,
    audit_repo: AuditRepository,
    user_id: UUID,
    payload: UserProfileUpdateRequest,
    principal: Principal,
    user_to_summary: Any,
    ip_address: str | None = None,
) -> UserSummary:
    target = await _load_authorized_user(
        iam_repo=iam_repo,
        audit_repo=audit_repo,
        user_id=user_id,
        principal=principal,
        ip_address=ip_address,
    )

    changes: dict[str, Any] = {}
    if payload.full_name is not None:
        cleaned_name = payload.full_name.strip()
        if len(cleaned_name) < 2:
            raise KavachError(
                code="VALIDATION_ERROR",
                message="Full name must be at least 2 characters.",
                status_code=422,
            )
        if cleaned_name != target.full_name:
            changes["full_name"] = {"from": target.full_name, "to": cleaned_name}
            target.full_name = cleaned_name

    if payload.email is not None:
        cleaned_email = str(payload.email).strip().lower()
        if cleaned_email != target.email:
            existing = await iam_repo.get_user_by_email_in_tenant(
                tenant_id=principal.tenant_id,
                email=cleaned_email,
            )
            if existing is not None and existing.id != target.id:
                raise ConflictError("A user with this email already exists in the tenant.")
            changes["email"] = {"from": target.email, "to": cleaned_email}
            target.email = cleaned_email

    if not changes:
        return user_to_summary(target)

    updated = await iam_repo.save_user(target)
    await audit_repo.create_event(
        tenant_id=principal.tenant_id,
        actor_user_id=principal.audit_actor_user_id,
        actor_email=principal.email,
        action="user.profile.updated",
        target_type="user",
        target_id=str(updated.id),
        request_id=request_id_ctx.get(),
        ip_address=ip_address,
        outcome="success",
        details={"changes": changes},
    )
    return user_to_summary(updated)


async def execute_reset_user_mfa(
    *,
    iam_repo: IamRepository,
    auth_repo: AuthRepository,
    session_repo: SessionRepository | None,
    audit_repo: AuditRepository,
    user_id: UUID,
    principal: Principal,
    ip_address: str | None = None,
) -> UserSecurityActionResponse:
    target = await _load_authorized_user(
        iam_repo=iam_repo,
        audit_repo=audit_repo,
        user_id=user_id,
        principal=principal,
        ip_address=ip_address,
    )

    now = datetime.now(UTC)
    target.mfa_enabled = False
    target.mfa_secret_encrypted = None
    target.mfa_enrollment_required = target.role_name in (
        Role.PLATFORM_ADMIN.value,
        Role.TENANT_ADMIN.value,
    )
    await auth_repo.replace_recovery_codes(
        tenant_id=principal.tenant_id,
        user_id=target.id,
        code_hashes=[],
    )
    updated = await iam_repo.save_user(target)
    revoked_count = await _revoke_user_sessions_and_tokens(
        auth_repo=auth_repo,
        session_repo=session_repo,
        tenant_id=principal.tenant_id,
        user_id=updated.id,
        reason="admin_mfa_reset",
    )

    await audit_repo.create_event(
        tenant_id=principal.tenant_id,
        actor_user_id=principal.audit_actor_user_id,
        actor_email=principal.email,
        action="user.mfa.reset",
        target_type="user",
        target_id=str(updated.id),
        request_id=request_id_ctx.get(),
        ip_address=ip_address,
        outcome="success",
        details={
            "target_email": updated.email,
            "mfa_enrollment_required": updated.mfa_enrollment_required,
            "revoked_sessions": revoked_count,
        },
    )
    return UserSecurityActionResponse(
        user_id=updated.id,
        action="mfa_reset",
        revoked_sessions=revoked_count,
        mfa_enabled=updated.mfa_enabled,
        mfa_enrollment_required=updated.mfa_enrollment_required,
        must_change_password=updated.must_change_password,
        executed_at=now,
    )


async def execute_force_password_reset(
    *,
    iam_repo: IamRepository,
    auth_repo: AuthRepository,
    session_repo: SessionRepository | None,
    audit_repo: AuditRepository,
    user_id: UUID,
    principal: Principal,
    ip_address: str | None = None,
) -> UserSecurityActionResponse:
    target = await _load_authorized_user(
        iam_repo=iam_repo,
        audit_repo=audit_repo,
        user_id=user_id,
        principal=principal,
        ip_address=ip_address,
    )

    now = datetime.now(UTC)
    target.must_change_password = True
    updated = await iam_repo.save_user(target)
    revoked_count = await _revoke_user_sessions_and_tokens(
        auth_repo=auth_repo,
        session_repo=session_repo,
        tenant_id=principal.tenant_id,
        user_id=updated.id,
        reason="admin_forced_password_reset",
    )

    await audit_repo.create_event(
        tenant_id=principal.tenant_id,
        actor_user_id=principal.audit_actor_user_id,
        actor_email=principal.email,
        action="user.password_reset.forced",
        target_type="user",
        target_id=str(updated.id),
        request_id=request_id_ctx.get(),
        ip_address=ip_address,
        outcome="success",
        details={"target_email": updated.email, "revoked_sessions": revoked_count},
    )
    return UserSecurityActionResponse(
        user_id=updated.id,
        action="force_password_reset",
        revoked_sessions=revoked_count,
        mfa_enabled=updated.mfa_enabled,
        mfa_enrollment_required=updated.mfa_enrollment_required,
        must_change_password=updated.must_change_password,
        executed_at=now,
    )


async def execute_revoke_all_user_sessions(
    *,
    iam_repo: IamRepository,
    auth_repo: AuthRepository,
    session_repo: SessionRepository | None,
    audit_repo: AuditRepository,
    user_id: UUID,
    principal: Principal,
    ip_address: str | None = None,
) -> UserSecurityActionResponse:
    target = await _load_authorized_user(
        iam_repo=iam_repo,
        audit_repo=audit_repo,
        user_id=user_id,
        principal=principal,
        ip_address=ip_address,
    )

    now = datetime.now(UTC)
    revoked_count = await _revoke_user_sessions_and_tokens(
        auth_repo=auth_repo,
        session_repo=session_repo,
        tenant_id=principal.tenant_id,
        user_id=target.id,
        reason="admin_revoked_all_sessions",
    )

    await audit_repo.create_event(
        tenant_id=principal.tenant_id,
        actor_user_id=principal.audit_actor_user_id,
        actor_email=principal.email,
        action="user.sessions.revoked",
        target_type="user",
        target_id=str(target.id),
        request_id=request_id_ctx.get(),
        ip_address=ip_address,
        outcome="success",
        details={"target_email": target.email, "revoked_sessions": revoked_count},
    )
    return UserSecurityActionResponse(
        user_id=target.id,
        action="sessions_revoked",
        revoked_sessions=revoked_count,
        mfa_enabled=target.mfa_enabled,
        mfa_enrollment_required=target.mfa_enrollment_required,
        must_change_password=target.must_change_password,
        executed_at=now,
    )


async def execute_replace_user_groups(
    *,
    iam_repo: IamRepository,
    audit_repo: AuditRepository,
    user_id: UUID,
    payload: UserGroupsUpdateRequest,
    principal: Principal,
    user_to_summary: Any,
    ip_address: str | None = None,
) -> UserSummary:
    target = await _load_authorized_user(
        iam_repo=iam_repo,
        audit_repo=audit_repo,
        user_id=user_id,
        principal=principal,
        ip_address=ip_address,
    )

    if payload.role == Role.PLATFORM_ADMIN and not principal.is_platform_admin:
        raise AuthorizationError("Cannot assign platform_admin role at group scope.")

    deduped_group_ids = list(dict.fromkeys(payload.group_ids))
    for group_id in deduped_group_ids:
        group = await iam_repo.get_group_by_id(
            tenant_id=principal.tenant_id,
            group_id=group_id,
        )
        if group is None:
            raise NotFoundError(f"Group '{group_id}' was not found in your tenant.")

    membership_role = payload.role.value if payload.role is not None else target.role_name
    if membership_role == Role.PLATFORM_ADMIN.value:
        membership_role = Role.TENANT_ADMIN.value

    previous_group_ids = [str(m.group_id) for m in (target.group_memberships or [])]
    await iam_repo.replace_user_groups(
        tenant_id=principal.tenant_id,
        user_id=target.id,
        group_ids=deduped_group_ids,
        role=membership_role,
    )
    refreshed = (
        await iam_repo.get_user_by_id(
            tenant_id=principal.tenant_id,
            user_id=target.id,
        )
        or target
    )

    await audit_repo.create_event(
        tenant_id=principal.tenant_id,
        actor_user_id=principal.audit_actor_user_id,
        actor_email=principal.email,
        action="user.groups.updated",
        target_type="user",
        target_id=str(target.id),
        request_id=request_id_ctx.get(),
        ip_address=ip_address,
        outcome="success",
        details={
            "previous_group_ids": previous_group_ids,
            "group_ids": [str(gid) for gid in deduped_group_ids],
            "membership_role": membership_role,
        },
    )
    return user_to_summary(refreshed)
