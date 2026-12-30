from __future__ import annotations

from uuid import UUID

from app.core.crypto import hash_password
from app.core.errors import AuthorizationError, ConflictError, NotFoundError
from app.core.logging import request_id_ctx
from app.core.pagination import encode_cursor
from app.core.security import (
    Principal,
    Role,
    enforce_object_access_with_audit,
)
from app.models.iam import AuditLog, Group
from app.repositories.audit_repository import AuditRepository
from app.repositories.auth_repository import AuthRepository
from app.repositories.iam_repository import IamRepository
from app.repositories.session_repository import SessionRepository
from app.repositories.tenant_repository import TenantRepository
from app.schemas.auth import UserSummary
from app.schemas.iam import (
    AuditLogListResponse,
    AuditLogResponse,
    TeamCreateRequest,
    TeamDeleteResponse,
    TeamListResponse,
    TeamMemberRoleUpdateRequest,
    TeamResponse,
    TeamUpdateRequest,
    UserCreateRequest,
    UserGroupsUpdateRequest,
    UserListResponse,
    UserProfileUpdateRequest,
    UserSecurityActionResponse,
)
from app.schemas.tenant import (
    GroupMemberRoleUpdateRequest,
    GroupUpdateRequest,
    MembershipRoleEntry,
)
from app.services.auth_service import user_to_summary
from app.services.iam_user_lifecycle import (
    execute_force_password_reset,
    execute_replace_user_groups,
    execute_reset_user_mfa,
    execute_revoke_all_user_sessions,
    execute_update_user_profile,
)
from app.services.org_hierarchy_lifecycle import (
    execute_remove_group_member,
    execute_soft_delete_group,
    execute_update_group,
    execute_update_group_member_role,
)


def _group_to_team_response(group: Group) -> TeamResponse:
    members = [
        MembershipRoleEntry(user_id=m.user_id, role=Role(getattr(m, "role", "remediator")))
        for m in (group.memberships or [])
    ]
    return TeamResponse(
        id=group.id,
        tenant_id=group.tenant_id,
        organization_id=group.tenant_id,
        domain_id=group.domain_id,
        name=group.name,
        slug=group.slug,
        description=group.description,
        member_ids=[m.user_id for m in members],
        members=members,
        created_at=group.created_at,
    )


def _audit_to_response(entry: AuditLog) -> AuditLogResponse:
    return AuditLogResponse(
        id=entry.id,
        tenant_id=entry.tenant_id,
        organization_id=entry.tenant_id,
        actor_user_id=entry.actor_user_id,
        actor_email=entry.actor_email,
        action=entry.action,
        target_type=entry.target_type,
        target_id=entry.target_id,
        request_id=entry.request_id,
        ip_address=entry.ip_address,
        outcome=entry.outcome,
        details=entry.details,
        created_at=entry.created_at,
    )


class IamService:
    """Manages tenant-scoped users, roles, groups/teams, memberships, and audit log queries."""

    def __init__(
        self,
        *,
        iam_repo: IamRepository,
        auth_repo: AuthRepository,
        audit_repo: AuditRepository,
        session_repo: SessionRepository | None = None,
        tenant_repo: TenantRepository | None = None,
    ) -> None:
        self._iam_repo = iam_repo
        self._auth_repo = auth_repo
        self._audit_repo = audit_repo
        self._session_repo = session_repo
        self._tenant_repo = tenant_repo

    async def list_users(self, *, principal: Principal) -> UserListResponse:
        group_scope = None if principal.has_tenant_wide_read else principal.group_ids
        users = await self._iam_repo.list_users_for_tenant(
            tenant_id=principal.tenant_id,
            group_ids=group_scope,
        )
        items = [user_to_summary(u) for u in users]
        return UserListResponse(items=items, total=len(items))

    async def create_user(
        self,
        *,
        payload: UserCreateRequest,
        principal: Principal,
        ip_address: str | None = None,
    ) -> UserSummary:
        if payload.role == Role.PLATFORM_ADMIN and not principal.is_platform_admin:
            raise AuthorizationError(
                "Only platform administrators can create platform_admin users."
            )

        existing = await self._iam_repo.get_user_by_email_in_tenant(
            tenant_id=principal.tenant_id,
            email=str(payload.email),
        )
        if existing is not None:
            raise ConflictError("A user with this email already exists in the tenant.")

        role_record = await self._iam_repo.get_role_by_name(payload.role.value)
        if role_record is None:
            raise NotFoundError(f"Role '{payload.role.value}' is not configured.")

        requested_group_ids = list(dict.fromkeys([*payload.group_ids, *payload.team_ids]))
        for group_id in requested_group_ids:
            group = await self._iam_repo.get_group_by_id(
                tenant_id=principal.tenant_id,
                group_id=group_id,
            )
            if group is None:
                raise NotFoundError(f"Group '{group_id}' was not found in your tenant.")

        user = await self._iam_repo.create_user(
            tenant_id=principal.tenant_id,
            role=role_record,
            email=str(payload.email),
            full_name=payload.full_name,
            password_hash=hash_password(payload.password),
            domain_ids=payload.domain_ids,
            group_ids=requested_group_ids,
        )

        await self._audit_repo.create_event(
            tenant_id=principal.tenant_id,
            actor_user_id=principal.audit_actor_user_id,
            actor_email=principal.email,
            action="user.created",
            target_type="user",
            target_id=str(user.id),
            request_id=request_id_ctx.get(),
            ip_address=ip_address,
            outcome="success",
            details={"assigned_role": payload.role.value, "email": user.email},
        )
        return user_to_summary(user)

    async def update_user_profile(
        self,
        *,
        user_id: UUID,
        payload: UserProfileUpdateRequest,
        principal: Principal,
        ip_address: str | None = None,
    ) -> UserSummary:
        return await execute_update_user_profile(
            iam_repo=self._iam_repo,
            audit_repo=self._audit_repo,
            user_id=user_id,
            payload=payload,
            principal=principal,
            user_to_summary=user_to_summary,
            ip_address=ip_address,
        )

    async def reset_user_mfa(
        self,
        *,
        user_id: UUID,
        principal: Principal,
        ip_address: str | None = None,
    ) -> UserSecurityActionResponse:
        return await execute_reset_user_mfa(
            iam_repo=self._iam_repo,
            auth_repo=self._auth_repo,
            session_repo=self._session_repo,
            audit_repo=self._audit_repo,
            user_id=user_id,
            principal=principal,
            ip_address=ip_address,
        )

    async def force_password_reset(
        self,
        *,
        user_id: UUID,
        principal: Principal,
        ip_address: str | None = None,
    ) -> UserSecurityActionResponse:
        return await execute_force_password_reset(
            iam_repo=self._iam_repo,
            auth_repo=self._auth_repo,
            session_repo=self._session_repo,
            audit_repo=self._audit_repo,
            user_id=user_id,
            principal=principal,
            ip_address=ip_address,
        )

    async def revoke_all_user_sessions(
        self,
        *,
        user_id: UUID,
        principal: Principal,
        ip_address: str | None = None,
    ) -> UserSecurityActionResponse:
        return await execute_revoke_all_user_sessions(
            iam_repo=self._iam_repo,
            auth_repo=self._auth_repo,
            session_repo=self._session_repo,
            audit_repo=self._audit_repo,
            user_id=user_id,
            principal=principal,
            ip_address=ip_address,
        )

    async def replace_user_groups(
        self,
        *,
        user_id: UUID,
        payload: UserGroupsUpdateRequest,
        principal: Principal,
        ip_address: str | None = None,
    ) -> UserSummary:
        return await execute_replace_user_groups(
            iam_repo=self._iam_repo,
            audit_repo=self._audit_repo,
            user_id=user_id,
            payload=payload,
            principal=principal,
            user_to_summary=user_to_summary,
            ip_address=ip_address,
        )

    async def update_user_role(
        self,
        *,
        user_id: UUID,
        new_role: Role,
        principal: Principal,
        ip_address: str | None = None,
    ) -> UserSummary:
        if new_role == Role.PLATFORM_ADMIN and not principal.is_platform_admin:
            raise AuthorizationError("Only platform administrators can assign platform_admin role.")

        # Strict tenant-filtered lookup: cross-tenant guessed user_id returns 404 (no enumeration)
        target = await self._iam_repo.get_user_by_id(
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
            record_denial=self._audit_repo.create_event,
            ip_address=ip_address,
        )

        role_record = await self._iam_repo.get_role_by_name(new_role.value)
        if role_record is None:
            raise NotFoundError(f"Role '{new_role.value}' is not configured.")

        previous_role = target.role_name
        updated = await self._iam_repo.update_user_role(target, role_record)
        await self._auth_repo.revoke_all_user_tokens(
            tenant_id=principal.tenant_id,
            user_id=updated.id,
        )
        if self._session_repo is not None:
            await self._session_repo.revoke_all_user_sessions(
                tenant_id=principal.tenant_id,
                user_id=updated.id,
                reason="role_changed",
            )

        await self._audit_repo.create_event(
            tenant_id=principal.tenant_id,
            actor_user_id=principal.audit_actor_user_id,
            actor_email=principal.email,
            action="user.role.changed",
            target_type="user",
            target_id=str(updated.id),
            request_id=request_id_ctx.get(),
            ip_address=ip_address,
            outcome="success",
            details={
                "target_email": updated.email,
                "previous_role": previous_role,
                "new_role": new_role.value,
            },
        )
        return user_to_summary(updated)

    async def update_user_status(
        self,
        *,
        user_id: UUID,
        is_active: bool,
        principal: Principal,
        ip_address: str | None = None,
    ) -> UserSummary:
        if user_id == principal.user_id and not is_active:
            raise ConflictError("Administrators cannot deactivate their own account.")

        target = await self._iam_repo.get_user_by_id(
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
            record_denial=self._audit_repo.create_event,
            ip_address=ip_address,
        )

        updated = await self._iam_repo.update_user_status(target, is_active=is_active)
        if not is_active:
            await self._auth_repo.revoke_all_user_tokens(
                tenant_id=principal.tenant_id,
                user_id=updated.id,
            )
            if self._session_repo is not None:
                await self._session_repo.revoke_all_user_sessions(
                    tenant_id=principal.tenant_id,
                    user_id=updated.id,
                    reason="user_deactivated",
                )

        await self._audit_repo.create_event(
            tenant_id=principal.tenant_id,
            actor_user_id=principal.audit_actor_user_id,
            actor_email=principal.email,
            action="user.status.changed",
            target_type="user",
            target_id=str(updated.id),
            request_id=request_id_ctx.get(),
            ip_address=ip_address,
            outcome="success",
            details={"target_email": updated.email, "is_active": is_active},
        )
        return user_to_summary(updated)

    async def list_teams(self, *, principal: Principal) -> TeamListResponse:
        group_scope = None if principal.has_tenant_wide_read else principal.group_ids
        groups = await self._iam_repo.list_groups_for_tenant(
            tenant_id=principal.tenant_id,
            group_ids=group_scope,
        )
        items = [_group_to_team_response(g) for g in groups]
        return TeamListResponse(items=items, total=len(items))

    async def get_team(
        self,
        *,
        team_id: UUID,
        principal: Principal,
        ip_address: str | None = None,
    ) -> TeamResponse:
        group = await self._iam_repo.get_group_by_id(
            tenant_id=principal.tenant_id,
            group_id=team_id,
        )
        if group is None:
            raise NotFoundError("Team not found.")

        await enforce_object_access_with_audit(
            principal,
            group,
            target_type="group",
            target_id=str(team_id),
            record_denial=self._audit_repo.create_event,
            ip_address=ip_address,
        )
        return _group_to_team_response(group)

    async def create_team(
        self,
        *,
        payload: TeamCreateRequest,
        principal: Principal,
        ip_address: str | None = None,
    ) -> TeamResponse:
        existing = await self._iam_repo.get_group_by_slug_in_tenant(
            tenant_id=principal.tenant_id,
            slug=payload.slug,
        )
        if existing is not None:
            raise ConflictError("A group with this slug already exists in your tenant.")

        group = await self._iam_repo.create_group(
            tenant_id=principal.tenant_id,
            domain_id=payload.domain_id,
            name=payload.name,
            slug=payload.slug,
            description=payload.description,
        )
        await self._audit_repo.create_event(
            tenant_id=principal.tenant_id,
            actor_user_id=principal.audit_actor_user_id,
            actor_email=principal.email,
            action="team.created",
            target_type="group",
            target_id=str(group.id),
            request_id=request_id_ctx.get(),
            ip_address=ip_address,
            outcome="success",
            details={"slug": group.slug, "domain_id": str(group.domain_id)},
        )
        return _group_to_team_response(group)

    async def update_team(
        self,
        *,
        team_id: UUID,
        payload: TeamUpdateRequest,
        principal: Principal,
        ip_address: str | None = None,
    ) -> TeamResponse:
        if self._tenant_repo is None:
            raise RuntimeError("TenantRepository is required for team lifecycle updates.")
        res = await execute_update_group(
            tenant_repo=self._tenant_repo,
            audit_repo=self._audit_repo,
            group_id=team_id,
            payload=GroupUpdateRequest(
                name=payload.name,
                slug=payload.slug,
                description=payload.description,
                domain_id=payload.domain_id,
            ),
            principal=principal,
            group_to_response=_group_to_team_response,
            ip_address=ip_address,
        )
        return res

    async def soft_delete_team(
        self,
        *,
        team_id: UUID,
        reassign_to_team_id: UUID | None,
        principal: Principal,
        ip_address: str | None = None,
    ) -> TeamDeleteResponse:
        if self._tenant_repo is None:
            raise RuntimeError("TenantRepository is required for team lifecycle deletion.")
        res = await execute_soft_delete_group(
            tenant_repo=self._tenant_repo,
            audit_repo=self._audit_repo,
            group_id=team_id,
            reassign_to_group_id=reassign_to_team_id,
            principal=principal,
            ip_address=ip_address,
        )
        return TeamDeleteResponse(
            id=res.id,
            deleted=res.deleted,
            deleted_at=res.deleted_at,
            reassigned_to_team_id=res.reassigned_to_group_id,
        )

    async def update_team_member_role(
        self,
        *,
        team_id: UUID,
        user_id: UUID,
        payload: TeamMemberRoleUpdateRequest,
        principal: Principal,
        ip_address: str | None = None,
    ) -> TeamResponse:
        if self._tenant_repo is None:
            raise RuntimeError("TenantRepository is required for team membership updates.")
        res = await execute_update_group_member_role(
            tenant_repo=self._tenant_repo,
            audit_repo=self._audit_repo,
            group_id=team_id,
            user_id=user_id,
            payload=GroupMemberRoleUpdateRequest(role=payload.role),
            principal=principal,
            group_to_response=_group_to_team_response,
            ip_address=ip_address,
        )
        return res

    async def remove_team_member(
        self,
        *,
        team_id: UUID,
        user_id: UUID,
        principal: Principal,
        ip_address: str | None = None,
    ) -> TeamResponse:
        if self._tenant_repo is None:
            raise RuntimeError("TenantRepository is required for team membership removal.")
        res = await execute_remove_group_member(
            tenant_repo=self._tenant_repo,
            audit_repo=self._audit_repo,
            group_id=team_id,
            user_id=user_id,
            principal=principal,
            group_to_response=_group_to_team_response,
            ip_address=ip_address,
        )
        return res

    async def assign_team_member(
        self,
        *,
        team_id: UUID,
        user_id: UUID,
        role: Role = Role.REMEDIATOR,
        principal: Principal,
        ip_address: str | None = None,
    ) -> TeamResponse:
        if role == Role.PLATFORM_ADMIN and not principal.is_platform_admin:
            raise AuthorizationError("Cannot assign platform_admin role at group scope.")

        group = await self._iam_repo.get_group_by_id(
            tenant_id=principal.tenant_id,
            group_id=team_id,
        )
        if group is None:
            raise NotFoundError("Team not found.")

        user = await self._iam_repo.get_user_by_id(
            tenant_id=principal.tenant_id,
            user_id=user_id,
        )
        if user is None:
            raise NotFoundError("User not found.")

        await self._iam_repo.add_group_member(
            tenant_id=principal.tenant_id,
            group_id=group.id,
            user_id=user.id,
            role=role.value,
        )
        refreshed = (
            await self._iam_repo.get_group_by_id(
                tenant_id=principal.tenant_id,
                group_id=group.id,
            )
            or group
        )
        await self._audit_repo.create_event(
            tenant_id=principal.tenant_id,
            actor_user_id=principal.audit_actor_user_id,
            actor_email=principal.email,
            action="team.member.added",
            target_type="group",
            target_id=str(group.id),
            request_id=request_id_ctx.get(),
            ip_address=ip_address,
            outcome="success",
            details={"added_user_id": str(user.id), "role": role.value},
        )
        return _group_to_team_response(refreshed)

    async def list_audit_logs(
        self,
        *,
        principal: Principal,
        action: str | None = None,
        limit: int = 50,
        offset: int = 0,
        cursor: str | None = None,
    ) -> AuditLogListResponse:
        fetched, total = await self._audit_repo.list_for_tenant(
            tenant_id=principal.tenant_id,
            action=action,
            limit=limit,
            offset=offset,
            cursor=cursor,
        )
        has_more = len(fetched) > limit
        rows = fetched[:limit]
        next_cursor = (
            encode_cursor(
                sort_by="created_at",
                sort_dir="desc",
                sort_value=rows[-1].created_at,
                item_id=rows[-1].id,
            )
            if has_more and rows
            else None
        )
        return AuditLogListResponse(
            items=[_audit_to_response(r) for r in rows],
            total=total,
            limit=limit,
            next_cursor=next_cursor,
            has_more=has_more,
        )
