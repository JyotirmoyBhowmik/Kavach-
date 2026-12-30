from __future__ import annotations

from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any, TypeVar
from uuid import UUID

from app.core.errors import AuthorizationError, ConflictError, KavachError, NotFoundError
from app.core.logging import request_id_ctx
from app.core.security import Principal, Role
from app.repositories.audit_repository import AuditRepository
from app.repositories.tenant_repository import TenantRepository
from app.schemas.tenant import (
    GroupDeleteResponse,
    GroupMemberRoleUpdateRequest,
    GroupUpdateRequest,
)

_GroupResponseT = TypeVar("_GroupResponseT")


async def execute_update_group(
    *,
    tenant_repo: TenantRepository,
    audit_repo: AuditRepository,
    group_id: UUID,
    payload: GroupUpdateRequest,
    principal: Principal,
    group_to_response: Callable[[Any], _GroupResponseT],
    ip_address: str | None = None,
) -> _GroupResponseT:
    group = await tenant_repo.get_group_by_id(
        tenant_id=principal.tenant_id,
        group_id=group_id,
    )
    if group is None:
        raise NotFoundError("Group not found.")

    changes: dict[str, Any] = {}
    if payload.domain_id is not None and payload.domain_id != group.domain_id:
        target_domain = await tenant_repo.get_domain_by_id(
            tenant_id=principal.tenant_id,
            domain_id=payload.domain_id,
        )
        if target_domain is None:
            raise NotFoundError("Target domain not found in your tenant.")
        changes["domain_id"] = {"from": str(group.domain_id), "to": str(target_domain.id)}
        group.domain_id = target_domain.id

    if payload.name is not None:
        cleaned = payload.name.strip()
        if len(cleaned) < 2:
            raise KavachError(
                code="VALIDATION_ERROR",
                message="Group name must be at least 2 characters.",
                status_code=422,
            )
        if cleaned != group.name:
            changes["name"] = {"from": group.name, "to": cleaned}
            group.name = cleaned

    if payload.slug is not None:
        cleaned_slug = payload.slug.strip().lower()
        if cleaned_slug != group.slug:
            existing = await tenant_repo.get_group_by_slug(
                tenant_id=principal.tenant_id,
                slug=cleaned_slug,
            )
            if existing is not None and existing.id != group.id:
                raise ConflictError("A group with this slug already exists in your tenant.")
            changes["slug"] = {"from": group.slug, "to": cleaned_slug}
            group.slug = cleaned_slug

    if payload.description is not None:
        cleaned_desc = payload.description.strip() or None
        if cleaned_desc != group.description:
            changes["description"] = {"from": group.description, "to": cleaned_desc}
            group.description = cleaned_desc

    group.updated_at = datetime.now(UTC)
    updated = await tenant_repo.save_group(group)
    await audit_repo.create_event(
        tenant_id=principal.tenant_id,
        actor_user_id=principal.audit_actor_user_id,
        actor_email=principal.email,
        action="group.updated",
        target_type="group",
        target_id=str(updated.id),
        request_id=request_id_ctx.get(),
        ip_address=ip_address,
        outcome="success",
        details={"changes": changes},
    )
    return group_to_response(updated)


async def execute_update_group_member_role(
    *,
    tenant_repo: TenantRepository,
    audit_repo: AuditRepository,
    group_id: UUID,
    user_id: UUID,
    payload: GroupMemberRoleUpdateRequest,
    principal: Principal,
    group_to_response: Callable[[Any], _GroupResponseT],
    ip_address: str | None = None,
) -> _GroupResponseT:
    if payload.role == Role.PLATFORM_ADMIN and not principal.is_platform_admin:
        raise AuthorizationError("Cannot assign platform_admin role at group scope.")
    group = await tenant_repo.get_group_by_id(
        tenant_id=principal.tenant_id,
        group_id=group_id,
    )
    if group is None:
        raise NotFoundError("Group not found.")
    if not any(m.user_id == user_id for m in (group.memberships or [])):
        raise NotFoundError("User is not a member of this group.")

    await tenant_repo.upsert_group_member(
        tenant_id=principal.tenant_id,
        group_id=group.id,
        user_id=user_id,
        role=payload.role.value,
    )
    refreshed = (
        await tenant_repo.get_group_by_id(
            tenant_id=principal.tenant_id,
            group_id=group.id,
        )
        or group
    )
    await audit_repo.create_event(
        tenant_id=principal.tenant_id,
        actor_user_id=principal.audit_actor_user_id,
        actor_email=principal.email,
        action="group.member.role_updated",
        target_type="group",
        target_id=str(group.id),
        request_id=request_id_ctx.get(),
        ip_address=ip_address,
        outcome="success",
        details={"user_id": str(user_id), "role": payload.role.value},
    )
    return group_to_response(refreshed)


async def execute_remove_group_member(
    *,
    tenant_repo: TenantRepository,
    audit_repo: AuditRepository,
    group_id: UUID,
    user_id: UUID,
    principal: Principal,
    group_to_response: Callable[[Any], _GroupResponseT],
    ip_address: str | None = None,
) -> _GroupResponseT:
    group = await tenant_repo.get_group_by_id(
        tenant_id=principal.tenant_id,
        group_id=group_id,
    )
    if group is None:
        raise NotFoundError("Group not found.")
    removed = await tenant_repo.remove_group_member(
        tenant_id=principal.tenant_id,
        group_id=group.id,
        user_id=user_id,
    )
    if not removed:
        raise NotFoundError("User is not a member of this group.")
    refreshed = (
        await tenant_repo.get_group_by_id(
            tenant_id=principal.tenant_id,
            group_id=group.id,
        )
        or group
    )
    await audit_repo.create_event(
        tenant_id=principal.tenant_id,
        actor_user_id=principal.audit_actor_user_id,
        actor_email=principal.email,
        action="group.member.removed",
        target_type="group",
        target_id=str(group.id),
        request_id=request_id_ctx.get(),
        ip_address=ip_address,
        outcome="success",
        details={"user_id": str(user_id)},
    )
    return group_to_response(refreshed)


async def execute_soft_delete_group(
    *,
    tenant_repo: TenantRepository,
    audit_repo: AuditRepository,
    group_id: UUID,
    reassign_to_group_id: UUID | None,
    principal: Principal,
    ip_address: str | None = None,
) -> GroupDeleteResponse:
    group = await tenant_repo.get_group_by_id(
        tenant_id=principal.tenant_id,
        group_id=group_id,
    )
    if group is None:
        raise NotFoundError("Group not found.")

    blockers = await tenant_repo.count_group_blockers(
        tenant_id=principal.tenant_id,
        group_id=group.id,
    )
    total_blockers = sum(blockers.values())
    if total_blockers > 0 and reassign_to_group_id is None:
        parts = [f"{cnt} {label}" for label, cnt in blockers.items() if cnt > 0]
        raise ConflictError(
            f"Group still has active dependencies ({', '.join(parts)}). "
            "Supply reassign_to_group_id to reassign them before deleting."
        )

    if reassign_to_group_id is not None:
        if reassign_to_group_id == group.id:
            raise ConflictError("Reassignment target group cannot be the same group.")
        target = await tenant_repo.get_group_by_id(
            tenant_id=principal.tenant_id,
            group_id=reassign_to_group_id,
        )
        if target is None:
            raise NotFoundError("Target reassignment group not found in your tenant.")

    now = datetime.now(UTC)
    await tenant_repo.reassign_and_soft_delete_group(
        tenant_id=principal.tenant_id,
        group=group,
        reassign_to_group_id=reassign_to_group_id,
        deleted_at=now,
    )
    await audit_repo.create_event(
        tenant_id=principal.tenant_id,
        actor_user_id=principal.audit_actor_user_id,
        actor_email=principal.email,
        action="group.deleted",
        target_type="group",
        target_id=str(group.id),
        request_id=request_id_ctx.get(),
        ip_address=ip_address,
        outcome="success",
        details={
            "slug": group.slug,
            "reassigned_to_group_id": str(reassign_to_group_id) if reassign_to_group_id else None,
            "blockers_moved": blockers,
        },
    )
    return GroupDeleteResponse(
        id=group.id,
        deleted=True,
        deleted_at=now,
        reassigned_to_group_id=reassign_to_group_id,
    )
