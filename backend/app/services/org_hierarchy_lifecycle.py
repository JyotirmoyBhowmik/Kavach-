from __future__ import annotations

from datetime import UTC, datetime
from typing import Any
from uuid import UUID

from app.core.errors import AuthorizationError, ConflictError, KavachError, NotFoundError
from app.core.logging import request_id_ctx
from app.core.security import Principal, Role
from app.repositories.audit_repository import AuditRepository
from app.repositories.tenant_repository import TenantRepository
from app.schemas.tenant import (
    DomainDeleteResponse,
    DomainMemberRoleUpdateRequest,
    DomainResponse,
    DomainUpdateRequest,
)
from app.services.org_group_lifecycle import (
    execute_remove_group_member,
    execute_soft_delete_group,
    execute_update_group,
    execute_update_group_member_role,
)

__all__ = [
    "execute_remove_group_member",
    "execute_soft_delete_group",
    "execute_update_domain",
    "execute_update_domain_member_role",
    "execute_update_group",
    "execute_update_group_member_role",
]


async def execute_update_domain(
    *,
    tenant_repo: TenantRepository,
    audit_repo: AuditRepository,
    domain_id: UUID,
    payload: DomainUpdateRequest,
    principal: Principal,
    domain_to_response: Any,
    ip_address: str | None = None,
) -> DomainResponse:
    domain = await tenant_repo.get_domain_by_id(
        tenant_id=principal.tenant_id,
        domain_id=domain_id,
    )
    if domain is None:
        raise NotFoundError("Domain not found.")

    changes: dict[str, Any] = {}
    if payload.name is not None:
        cleaned = payload.name.strip()
        if len(cleaned) < 2:
            raise KavachError(
                code="VALIDATION_ERROR",
                message="Domain name must be at least 2 characters.",
                status_code=422,
            )
        if cleaned != domain.name:
            changes["name"] = {"from": domain.name, "to": cleaned}
            domain.name = cleaned
    if payload.slug is not None:
        cleaned_slug = payload.slug.strip().lower()
        if cleaned_slug != domain.slug:
            existing = await tenant_repo.get_domain_by_slug(
                tenant_id=principal.tenant_id,
                slug=cleaned_slug,
            )
            if existing is not None and existing.id != domain.id:
                raise ConflictError("A domain with this slug already exists in your tenant.")
            changes["slug"] = {"from": domain.slug, "to": cleaned_slug}
            domain.slug = cleaned_slug
    if payload.description is not None:
        cleaned_desc = payload.description.strip() or None
        if cleaned_desc != domain.description:
            changes["description"] = {"from": domain.description, "to": cleaned_desc}
            domain.description = cleaned_desc

    domain.updated_at = datetime.now(UTC)
    updated = await tenant_repo.save_domain(domain)
    await audit_repo.create_event(
        tenant_id=principal.tenant_id,
        actor_user_id=principal.audit_actor_user_id,
        actor_email=principal.email,
        action="domain.updated",
        target_type="domain",
        target_id=str(updated.id),
        request_id=request_id_ctx.get(),
        ip_address=ip_address,
        outcome="success",
        details={"changes": changes},
    )
    return domain_to_response(updated)


async def execute_update_domain_member_role(
    *,
    tenant_repo: TenantRepository,
    audit_repo: AuditRepository,
    domain_id: UUID,
    user_id: UUID,
    payload: DomainMemberRoleUpdateRequest,
    principal: Principal,
    domain_to_response: Any,
    ip_address: str | None = None,
) -> DomainResponse:
    if payload.role == Role.PLATFORM_ADMIN and not principal.is_platform_admin:
        raise AuthorizationError("Cannot assign platform_admin role at domain scope.")
    domain = await tenant_repo.get_domain_by_id(
        tenant_id=principal.tenant_id,
        domain_id=domain_id,
    )
    if domain is None:
        raise NotFoundError("Domain not found.")
    if not any(m.user_id == user_id for m in (domain.memberships or [])):
        raise NotFoundError("User is not a member of this domain.")

    await tenant_repo.upsert_domain_member(
        tenant_id=principal.tenant_id,
        domain_id=domain.id,
        user_id=user_id,
        role=payload.role.value,
    )
    refreshed = (
        await tenant_repo.get_domain_by_id(
            tenant_id=principal.tenant_id,
            domain_id=domain.id,
        )
        or domain
    )
    await audit_repo.create_event(
        tenant_id=principal.tenant_id,
        actor_user_id=principal.audit_actor_user_id,
        actor_email=principal.email,
        action="domain.member.role_updated",
        target_type="domain",
        target_id=str(domain.id),
        request_id=request_id_ctx.get(),
        ip_address=ip_address,
        outcome="success",
        details={"user_id": str(user_id), "role": payload.role.value},
    )
    return domain_to_response(refreshed)


async def execute_remove_domain_member(
    *,
    tenant_repo: TenantRepository,
    audit_repo: AuditRepository,
    domain_id: UUID,
    user_id: UUID,
    principal: Principal,
    domain_to_response: Any,
    ip_address: str | None = None,
) -> DomainResponse:
    domain = await tenant_repo.get_domain_by_id(
        tenant_id=principal.tenant_id,
        domain_id=domain_id,
    )
    if domain is None:
        raise NotFoundError("Domain not found.")
    removed = await tenant_repo.remove_domain_member(
        tenant_id=principal.tenant_id,
        domain_id=domain.id,
        user_id=user_id,
    )
    if not removed:
        raise NotFoundError("User is not a member of this domain.")
    refreshed = (
        await tenant_repo.get_domain_by_id(
            tenant_id=principal.tenant_id,
            domain_id=domain.id,
        )
        or domain
    )
    await audit_repo.create_event(
        tenant_id=principal.tenant_id,
        actor_user_id=principal.audit_actor_user_id,
        actor_email=principal.email,
        action="domain.member.removed",
        target_type="domain",
        target_id=str(domain.id),
        request_id=request_id_ctx.get(),
        ip_address=ip_address,
        outcome="success",
        details={"user_id": str(user_id)},
    )
    return domain_to_response(refreshed)


async def execute_soft_delete_domain(
    *,
    tenant_repo: TenantRepository,
    audit_repo: AuditRepository,
    domain_id: UUID,
    reassign_to_domain_id: UUID | None,
    principal: Principal,
    ip_address: str | None = None,
) -> DomainDeleteResponse:
    domain = await tenant_repo.get_domain_by_id(
        tenant_id=principal.tenant_id,
        domain_id=domain_id,
    )
    if domain is None:
        raise NotFoundError("Domain not found.")

    blockers = await tenant_repo.count_domain_blockers(
        tenant_id=principal.tenant_id,
        domain_id=domain.id,
    )
    has_blockers = blockers["groups"] > 0 or blockers["members"] > 0
    if has_blockers and reassign_to_domain_id is None:
        raise ConflictError(
            f"Domain still contains {blockers['groups']} groups and {blockers['members']} members. "
            "Supply reassign_to_domain_id to reassign them before deleting."
        )

    if reassign_to_domain_id is not None:
        if reassign_to_domain_id == domain.id:
            raise ConflictError("Reassignment target domain cannot be the same domain.")
        target = await tenant_repo.get_domain_by_id(
            tenant_id=principal.tenant_id,
            domain_id=reassign_to_domain_id,
        )
        if target is None:
            raise NotFoundError("Target reassignment domain not found in your tenant.")

    now = datetime.now(UTC)
    await tenant_repo.reassign_and_soft_delete_domain(
        tenant_id=principal.tenant_id,
        domain=domain,
        reassign_to_domain_id=reassign_to_domain_id,
        deleted_at=now,
    )
    await audit_repo.create_event(
        tenant_id=principal.tenant_id,
        actor_user_id=principal.audit_actor_user_id,
        actor_email=principal.email,
        action="domain.deleted",
        target_type="domain",
        target_id=str(domain.id),
        request_id=request_id_ctx.get(),
        ip_address=ip_address,
        outcome="success",
        details={
            "slug": domain.slug,
            "reassigned_to_domain_id": (
                str(reassign_to_domain_id) if reassign_to_domain_id else None
            ),
            "blockers_moved": blockers,
        },
    )
    return DomainDeleteResponse(
        id=domain.id,
        deleted=True,
        deleted_at=now,
        reassigned_to_domain_id=reassign_to_domain_id,
    )
