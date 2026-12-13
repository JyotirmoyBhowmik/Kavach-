from __future__ import annotations

from uuid import UUID

from app.core.crypto import hash_password
from app.core.errors import ConflictError, NotFoundError
from app.core.logging import request_id_ctx
from app.core.security import (
    Principal,
    Role,
    enforce_object_access_with_audit,
)
from app.models.iam import AuditLog, Team
from app.repositories.audit_repository import AuditRepository
from app.repositories.auth_repository import AuthRepository
from app.repositories.iam_repository import IamRepository
from app.schemas.auth import UserSummary
from app.schemas.iam import (
    AuditLogListResponse,
    AuditLogResponse,
    TeamCreateRequest,
    TeamListResponse,
    TeamResponse,
    UserCreateRequest,
    UserListResponse,
)
from app.services.auth_service import user_to_summary


def _team_to_response(team: Team) -> TeamResponse:
    return TeamResponse(
        id=team.id,
        organization_id=team.organization_id,
        name=team.name,
        slug=team.slug,
        description=team.description,
        member_ids=[m.user_id for m in team.memberships],
        created_at=team.created_at,
    )


def _audit_to_response(entry: AuditLog) -> AuditLogResponse:
    return AuditLogResponse(
        id=entry.id,
        organization_id=entry.organization_id,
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
    """Manages users, roles, teams, memberships, and audit log queries with IDOR + RBAC enforcement."""

    def __init__(
        self,
        *,
        iam_repo: IamRepository,
        auth_repo: AuthRepository,
        audit_repo: AuditRepository,
    ) -> None:
        self._iam_repo = iam_repo
        self._auth_repo = auth_repo
        self._audit_repo = audit_repo

    async def list_users(self, *, principal: Principal) -> UserListResponse:
        team_scope = None if principal.role in (Role.ADMIN, Role.AUDITOR) else principal.team_ids
        users = await self._iam_repo.list_users_for_organization(
            organization_id=principal.organization_id,
            team_ids=team_scope,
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
        existing = await self._iam_repo.get_user_by_email_in_org(
            organization_id=principal.organization_id,
            email=str(payload.email),
        )
        if existing is not None:
            raise ConflictError("A user with this email already exists in the organization.")

        role_record = await self._iam_repo.get_role_by_name(payload.role.value)
        if role_record is None:
            raise NotFoundError(f"Role '{payload.role.value}' is not configured.")

        for team_id in payload.team_ids:
            team = await self._iam_repo.get_team_by_id(team_id)
            if team is None or team.organization_id != principal.organization_id:
                raise NotFoundError(f"Team '{team_id}' was not found in your organization.")

        user = await self._iam_repo.create_user(
            organization_id=principal.organization_id,
            role=role_record,
            email=str(payload.email),
            full_name=payload.full_name,
            password_hash=hash_password(payload.password),
            team_ids=payload.team_ids,
        )

        await self._audit_repo.create_event(
            organization_id=principal.organization_id,
            actor_user_id=principal.user_id,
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

    async def update_user_role(
        self,
        *,
        user_id: UUID,
        new_role: Role,
        principal: Principal,
        ip_address: str | None = None,
    ) -> UserSummary:
        target = await self._iam_repo.get_user_by_id(user_id)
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
        # Revoke active refresh tokens so updated privileges take effect immediately
        await self._auth_repo.revoke_all_user_tokens(updated.id)

        await self._audit_repo.create_event(
            organization_id=principal.organization_id,
            actor_user_id=principal.user_id,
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

        target = await self._iam_repo.get_user_by_id(user_id)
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
            await self._auth_repo.revoke_all_user_tokens(updated.id)

        await self._audit_repo.create_event(
            organization_id=principal.organization_id,
            actor_user_id=principal.user_id,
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
        team_scope = None if principal.role in (Role.ADMIN, Role.AUDITOR) else principal.team_ids
        teams = await self._iam_repo.list_teams_for_organization(
            organization_id=principal.organization_id,
            team_ids=team_scope,
        )
        items = [_team_to_response(t) for t in teams]
        return TeamListResponse(items=items, total=len(items))

    async def get_team(
        self,
        *,
        team_id: UUID,
        principal: Principal,
        ip_address: str | None = None,
    ) -> TeamResponse:
        team = await self._iam_repo.get_team_by_id(team_id)
        if team is None:
            raise NotFoundError("Team not found.")

        await enforce_object_access_with_audit(
            principal,
            team,
            target_type="team",
            target_id=str(team_id),
            record_denial=self._audit_repo.create_event,
            ip_address=ip_address,
        )
        return _team_to_response(team)

    async def create_team(
        self,
        *,
        payload: TeamCreateRequest,
        principal: Principal,
        ip_address: str | None = None,
    ) -> TeamResponse:
        existing = await self._iam_repo.get_team_by_slug_in_org(
            organization_id=principal.organization_id,
            slug=payload.slug,
        )
        if existing is not None:
            raise ConflictError("A team with this slug already exists in your organization.")

        team = await self._iam_repo.create_team(
            organization_id=principal.organization_id,
            name=payload.name,
            slug=payload.slug,
            description=payload.description,
        )
        await self._audit_repo.create_event(
            organization_id=principal.organization_id,
            actor_user_id=principal.user_id,
            actor_email=principal.email,
            action="team.created",
            target_type="team",
            target_id=str(team.id),
            request_id=request_id_ctx.get(),
            ip_address=ip_address,
            outcome="success",
            details={"slug": team.slug},
        )
        return _team_to_response(team)

    async def assign_team_member(
        self,
        *,
        team_id: UUID,
        user_id: UUID,
        principal: Principal,
        ip_address: str | None = None,
    ) -> TeamResponse:
        team = await self._iam_repo.get_team_by_id(team_id)
        if team is None:
            raise NotFoundError("Team not found.")

        await enforce_object_access_with_audit(
            principal,
            team,
            target_type="team",
            target_id=str(team_id),
            record_denial=self._audit_repo.create_event,
            ip_address=ip_address,
        )

        user = await self._iam_repo.get_user_by_id(user_id)
        if user is None:
            raise NotFoundError("User not found.")

        await enforce_object_access_with_audit(
            principal,
            user,
            target_type="user",
            target_id=str(user_id),
            record_denial=self._audit_repo.create_event,
            ip_address=ip_address,
        )

        await self._iam_repo.add_team_member(
            organization_id=principal.organization_id,
            team_id=team.id,
            user_id=user.id,
        )
        refreshed = await self._iam_repo.get_team_by_id(team.id) or team
        await self._audit_repo.create_event(
            organization_id=principal.organization_id,
            actor_user_id=principal.user_id,
            actor_email=principal.email,
            action="team.member.added",
            target_type="team",
            target_id=str(team.id),
            request_id=request_id_ctx.get(),
            ip_address=ip_address,
            outcome="success",
            details={"added_user_id": str(user.id)},
        )
        return _team_to_response(refreshed)

    async def list_audit_logs(
        self,
        *,
        principal: Principal,
        action: str | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> AuditLogListResponse:
        rows, total = await self._audit_repo.list_for_organization(
            organization_id=principal.organization_id,
            action=action,
            limit=limit,
            offset=offset,
        )
        return AuditLogListResponse(items=[_audit_to_response(r) for r in rows], total=total)
