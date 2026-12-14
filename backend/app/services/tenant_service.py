from __future__ import annotations

from datetime import UTC, datetime, timedelta
from urllib.parse import urlencode
from uuid import UUID

from app.core.config import Settings
from app.core.crypto import generate_opaque_token, hash_opaque_token, hash_password
from app.core.errors import AuthorizationError, ConflictError, KavachError, NotFoundError
from app.core.logging import request_id_ctx
from app.core.security import Principal, Role
from app.models.iam import Domain, Group, Tenant, TenantInvite
from app.repositories.audit_repository import AuditRepository
from app.repositories.iam_repository import IamRepository
from app.repositories.tenant_repository import TenantRepository
from app.schemas.auth import UserSummary
from app.schemas.tenant import (
    AcceptInviteRequest,
    DomainCreateRequest,
    DomainListResponse,
    DomainMemberAssignRequest,
    DomainResponse,
    GroupCreateRequest,
    GroupListResponse,
    GroupMemberAssignRequest,
    GroupResponse,
    MembershipRoleEntry,
    TenantCreateRequest,
    TenantInviteCreateRequest,
    TenantInviteResponse,
    TenantListResponse,
    TenantOnboardResponse,
    TenantResponse,
    TenantSettingsPayload,
)
from app.services.auth_service import user_to_summary


def _tenant_to_response(tenant: Tenant) -> TenantResponse:
    return TenantResponse(
        id=tenant.id,
        name=tenant.name,
        slug=tenant.slug,
        is_active=tenant.is_active,
        settings=dict(tenant.settings or {}),
        created_at=tenant.created_at,
        updated_at=tenant.updated_at,
    )


def _domain_to_response(domain: Domain) -> DomainResponse:
    return DomainResponse(
        id=domain.id,
        tenant_id=domain.tenant_id,
        name=domain.name,
        slug=domain.slug,
        description=domain.description,
        members=[
            MembershipRoleEntry(user_id=m.user_id, role=Role(m.role))
            for m in (domain.memberships or [])
        ],
        group_ids=[g.id for g in (domain.groups or [])],
        created_at=domain.created_at,
    )


def _group_to_response(group: Group) -> GroupResponse:
    members = [
        MembershipRoleEntry(user_id=m.user_id, role=Role(m.role))
        for m in (group.memberships or [])
    ]
    return GroupResponse(
        id=group.id,
        tenant_id=group.tenant_id,
        domain_id=group.domain_id,
        name=group.name,
        slug=group.slug,
        description=group.description,
        members=members,
        member_ids=[m.user_id for m in members],
        created_at=group.created_at,
    )


def _invite_to_response(
    invite: TenantInvite,
    *,
    invite_url: str | None = None,
) -> TenantInviteResponse:
    return TenantInviteResponse(
        id=invite.id,
        tenant_id=invite.tenant_id,
        email=invite.email,
        full_name=invite.full_name,
        role=Role(invite.role),
        invite_url=invite_url,
        expires_at=invite.expires_at,
        accepted_at=invite.accepted_at,
        created_at=invite.created_at,
    )


def build_invite_url(frontend_url: str, raw_token: str) -> str:
    """Build a frontend onboarding link using FRONTEND_URL."""
    base = frontend_url.rstrip("/")
    query = urlencode({"token": raw_token})
    return f"{base}/accept-invite?{query}"


class TenantService:
    """Manages tenant onboarding, invites, tenant settings, and Tenant -> Domain -> Group hierarchy."""

    def __init__(
        self,
        *,
        tenant_repo: TenantRepository,
        iam_repo: IamRepository,
        audit_repo: AuditRepository,
        settings: Settings,
    ) -> None:
        self._tenant_repo = tenant_repo
        self._iam_repo = iam_repo
        self._audit_repo = audit_repo
        self._settings = settings

    # ------------------------------------------------------------------
    # Platform-admin tenant provisioning & onboarding
    # ------------------------------------------------------------------
    async def list_tenants(self, *, principal: Principal) -> TenantListResponse:
        if not principal.is_platform_admin:
            raise AuthorizationError("Only platform administrators can list all tenants.")
        tenants = await self._tenant_repo.list_tenants()
        return TenantListResponse(
            items=[_tenant_to_response(t) for t in tenants],
            total=len(tenants),
        )

    async def onboard_tenant(
        self,
        *,
        payload: TenantCreateRequest,
        principal: Principal,
        ip_address: str | None = None,
    ) -> TenantOnboardResponse:
        if not principal.is_platform_admin:
            raise AuthorizationError("Only platform administrators can provision new tenants.")

        existing = await self._tenant_repo.get_tenant_by_slug(payload.slug)
        if existing is not None:
            raise ConflictError(f"A tenant with slug '{payload.slug}' already exists.")

        tenant_settings = (
            payload.settings.model_dump()
            if payload.settings is not None
            else TenantSettingsPayload().model_dump()
        )
        tenant = await self._tenant_repo.create_tenant(
            name=payload.name,
            slug=payload.slug,
            settings=tenant_settings,
        )
        default_domain = await self._tenant_repo.create_domain(
            tenant_id=tenant.id,
            name="Default Domain",
            slug="default",
            description="Initial business unit domain",
        )
        default_group = await self._tenant_repo.create_group(
            tenant_id=tenant.id,
            domain_id=default_domain.id,
            name="Default Group",
            slug="default",
            description="Initial security/engineering group",
        )

        raw_token = generate_opaque_token(36)
        expires_at = datetime.now(UTC) + timedelta(
            hours=self._settings.tenant_invite_expire_hours
        )
        invite = await self._tenant_repo.create_invite(
            tenant_id=tenant.id,
            email=str(payload.admin_email),
            full_name=payload.admin_full_name,
            role=Role.TENANT_ADMIN.value,
            token_hash=hash_opaque_token(raw_token),
            invited_by_user_id=None,  # Platform admin belongs to platform tenant, not the new tenant
            expires_at=expires_at,
        )
        invite_url = build_invite_url(self._settings.frontend_url, raw_token)

        await self._audit_repo.create_event(
            tenant_id=tenant.id,
            actor_user_id=None,
            actor_email=principal.email,
            action="tenant.onboarded",
            target_type="tenant",
            target_id=str(tenant.id),
            request_id=request_id_ctx.get(),
            ip_address=ip_address,
            outcome="success",
            details={
                "slug": tenant.slug,
                "initial_admin_email": invite.email,
                "default_domain_id": str(default_domain.id),
                "default_group_id": str(default_group.id),
            },
        )
        return TenantOnboardResponse(
            tenant=_tenant_to_response(tenant),
            default_domain_id=default_domain.id,
            default_group_id=default_group.id,
            invite=_invite_to_response(invite, invite_url=invite_url),
        )

    async def create_invite(
        self,
        *,
        tenant_id: UUID,
        payload: TenantInviteCreateRequest,
        principal: Principal,
        ip_address: str | None = None,
    ) -> TenantInviteResponse:
        if not principal.is_platform_admin and tenant_id != principal.tenant_id:
            raise NotFoundError("Tenant not found.")
        if payload.role == Role.PLATFORM_ADMIN and not principal.is_platform_admin:
            raise AuthorizationError("Only platform administrators can invite a platform_admin.")

        tenant = await self._tenant_repo.get_tenant_by_id(tenant_id)
        if tenant is None or not tenant.is_active:
            raise NotFoundError("Tenant not found.")

        existing_user = await self._iam_repo.get_user_by_email_in_tenant(
            tenant_id=tenant_id,
            email=str(payload.email),
        )
        if existing_user is not None:
            raise ConflictError("A user with this email already exists in this tenant.")

        raw_token = generate_opaque_token(36)
        expires_at = datetime.now(UTC) + timedelta(
            hours=self._settings.tenant_invite_expire_hours
        )
        inviter_id = principal.user_id if tenant_id == principal.tenant_id else None
        invite = await self._tenant_repo.create_invite(
            tenant_id=tenant_id,
            email=str(payload.email),
            full_name=payload.full_name,
            role=payload.role.value,
            token_hash=hash_opaque_token(raw_token),
            invited_by_user_id=inviter_id,
            expires_at=expires_at,
        )
        invite_url = build_invite_url(self._settings.frontend_url, raw_token)

        await self._audit_repo.create_event(
            tenant_id=tenant_id,
            actor_user_id=inviter_id,
            actor_email=principal.email,
            action="tenant.invite.created",
            target_type="tenant_invite",
            target_id=str(invite.id),
            request_id=request_id_ctx.get(),
            ip_address=ip_address,
            outcome="success",
            details={"email": invite.email, "role": invite.role},
        )
        return _invite_to_response(invite, invite_url=invite_url)

    async def accept_invite(
        self,
        *,
        payload: AcceptInviteRequest,
        ip_address: str | None = None,
    ) -> UserSummary:
        token_hash = hash_opaque_token(payload.token)
        invite = await self._tenant_repo.get_invite_by_token_hash(token_hash)
        now = datetime.now(UTC)

        if invite is None:
            raise KavachError(
                code="INVALID_INVITE",
                message="Invitation token is invalid or has already been used.",
                status_code=400,
            )
        if invite.accepted_at is not None:
            raise ConflictError("This invitation has already been accepted.")
        if invite.expires_at <= now:
            raise KavachError(
                code="INVITE_EXPIRED",
                message="This invitation link has expired.",
                status_code=410,
            )

        tenant = await self._tenant_repo.get_tenant_by_id(invite.tenant_id)
        if tenant is None or not tenant.is_active:
            raise KavachError(
                code="TENANT_INACTIVE",
                message="The target tenant is no longer active.",
                status_code=403,
            )

        existing = await self._iam_repo.get_user_by_email_in_tenant(
            tenant_id=invite.tenant_id,
            email=invite.email,
        )
        if existing is not None:
            raise ConflictError("An account for this invitation already exists.")

        role_record = await self._iam_repo.get_role_by_name(invite.role)
        if role_record is None:
            raise NotFoundError(f"Role '{invite.role}' is not configured.")

        user = await self._iam_repo.create_user(
            tenant_id=invite.tenant_id,
            role=role_record,
            email=invite.email,
            full_name=payload.full_name or invite.full_name,
            password_hash=hash_password(payload.password),
        )
        if Role(invite.role) in (Role.TENANT_ADMIN, Role.PLATFORM_ADMIN):
            user.mfa_enrollment_required = bool(
                (tenant.settings or {}).get("mfa_required_for_admins", True)
            )
        await self._tenant_repo.mark_invite_accepted(invite)

        await self._audit_repo.create_event(
            tenant_id=invite.tenant_id,
            actor_user_id=user.id,
            actor_email=user.email,
            action="tenant.invite.accepted",
            target_type="user",
            target_id=str(user.id),
            request_id=request_id_ctx.get(),
            ip_address=ip_address,
            outcome="success",
            details={"invite_id": str(invite.id), "role": invite.role},
        )
        return user_to_summary(user)

    # ------------------------------------------------------------------
    # Tenant-scoped settings (current caller's JWT tenant only)
    # ------------------------------------------------------------------
    async def get_current_tenant_settings(self, *, principal: Principal) -> TenantResponse:
        tenant = await self._tenant_repo.get_tenant_by_id(principal.tenant_id)
        if tenant is None:
            raise NotFoundError("Tenant not found.")
        return _tenant_to_response(tenant)

    async def update_current_tenant_settings(
        self,
        *,
        payload: TenantSettingsPayload,
        principal: Principal,
        ip_address: str | None = None,
    ) -> TenantResponse:
        tenant = await self._tenant_repo.get_tenant_by_id(principal.tenant_id)
        if tenant is None:
            raise NotFoundError("Tenant not found.")
        updated = await self._tenant_repo.update_tenant_settings(
            tenant,
            settings=payload.model_dump(),
        )
        await self._audit_repo.create_event(
            tenant_id=principal.tenant_id,
            actor_user_id=principal.user_id,
            actor_email=principal.email,
            action="tenant.settings.updated",
            target_type="tenant",
            target_id=str(tenant.id),
            request_id=request_id_ctx.get(),
            ip_address=ip_address,
            outcome="success",
            details={"settings": payload.model_dump()},
        )
        return _tenant_to_response(updated)

    # ------------------------------------------------------------------
    # Domains (business units inside caller's tenant)
    # ------------------------------------------------------------------
    async def list_domains(self, *, principal: Principal) -> DomainListResponse:
        domain_scope = None if principal.has_tenant_wide_read else principal.domain_ids
        domains = await self._tenant_repo.list_domains(
            tenant_id=principal.tenant_id,
            domain_ids=domain_scope,
        )
        items = [_domain_to_response(d) for d in domains]
        return DomainListResponse(items=items, total=len(items))

    async def get_domain(
        self,
        *,
        domain_id: UUID,
        principal: Principal,
    ) -> DomainResponse:
        domain = await self._tenant_repo.get_domain_by_id(
            tenant_id=principal.tenant_id,
            domain_id=domain_id,
        )
        if domain is None:
            raise NotFoundError("Domain not found.")
        if not principal.has_tenant_wide_read and domain.id not in principal.domain_ids:
            raise AuthorizationError("Access to domains outside your membership is forbidden.")
        return _domain_to_response(domain)

    async def create_domain(
        self,
        *,
        payload: DomainCreateRequest,
        principal: Principal,
        ip_address: str | None = None,
    ) -> DomainResponse:
        existing = await self._tenant_repo.get_domain_by_slug(
            tenant_id=principal.tenant_id,
            slug=payload.slug,
        )
        if existing is not None:
            raise ConflictError("A domain with this slug already exists in your tenant.")
        domain = await self._tenant_repo.create_domain(
            tenant_id=principal.tenant_id,
            name=payload.name,
            slug=payload.slug,
            description=payload.description,
        )
        await self._audit_repo.create_event(
            tenant_id=principal.tenant_id,
            actor_user_id=principal.user_id,
            actor_email=principal.email,
            action="domain.created",
            target_type="domain",
            target_id=str(domain.id),
            request_id=request_id_ctx.get(),
            ip_address=ip_address,
            outcome="success",
            details={"slug": domain.slug},
        )
        return _domain_to_response(domain)

    async def assign_domain_member(
        self,
        *,
        domain_id: UUID,
        payload: DomainMemberAssignRequest,
        principal: Principal,
        ip_address: str | None = None,
    ) -> DomainResponse:
        if payload.role == Role.PLATFORM_ADMIN and not principal.is_platform_admin:
            raise AuthorizationError("Cannot assign platform_admin role at domain scope.")

        domain = await self._tenant_repo.get_domain_by_id(
            tenant_id=principal.tenant_id,
            domain_id=domain_id,
        )
        if domain is None:
            raise NotFoundError("Domain not found.")

        user = await self._iam_repo.get_user_by_id(
            tenant_id=principal.tenant_id,
            user_id=payload.user_id,
        )
        if user is None:
            raise NotFoundError("User not found.")

        await self._tenant_repo.upsert_domain_member(
            tenant_id=principal.tenant_id,
            domain_id=domain.id,
            user_id=user.id,
            role=payload.role.value,
        )
        refreshed = await self._tenant_repo.get_domain_by_id(
            tenant_id=principal.tenant_id,
            domain_id=domain.id,
        ) or domain
        await self._audit_repo.create_event(
            tenant_id=principal.tenant_id,
            actor_user_id=principal.user_id,
            actor_email=principal.email,
            action="domain.member.assigned",
            target_type="domain",
            target_id=str(domain.id),
            request_id=request_id_ctx.get(),
            ip_address=ip_address,
            outcome="success",
            details={"user_id": str(user.id), "role": payload.role.value},
        )
        return _domain_to_response(refreshed)

    # ------------------------------------------------------------------
    # Groups (teams inside Domains inside caller's tenant)
    # ------------------------------------------------------------------
    async def list_groups(
        self,
        *,
        principal: Principal,
        domain_id: UUID | None = None,
    ) -> GroupListResponse:
        group_scope = None if principal.has_tenant_wide_read else principal.group_ids
        groups = await self._tenant_repo.list_groups(
            tenant_id=principal.tenant_id,
            domain_id=domain_id,
            group_ids=group_scope,
        )
        items = [_group_to_response(g) for g in groups]
        return GroupListResponse(items=items, total=len(items))

    async def get_group(
        self,
        *,
        group_id: UUID,
        principal: Principal,
    ) -> GroupResponse:
        group = await self._tenant_repo.get_group_by_id(
            tenant_id=principal.tenant_id,
            group_id=group_id,
        )
        if group is None:
            raise NotFoundError("Group not found.")
        if not principal.has_group_scope(group.id, domain_id=group.domain_id):
            raise AuthorizationError("Access to groups outside your membership is forbidden.")
        return _group_to_response(group)

    async def create_group(
        self,
        *,
        payload: GroupCreateRequest,
        principal: Principal,
        ip_address: str | None = None,
    ) -> GroupResponse:
        if payload.domain_id is not None:
            domain = await self._tenant_repo.get_domain_by_id(
                tenant_id=principal.tenant_id,
                domain_id=payload.domain_id,
            )
            if domain is None:
                raise NotFoundError("Domain not found in your tenant.")
            resolved_domain_id = domain.id
        else:
            default_domain = await self._tenant_repo.get_or_create_default_domain(
                tenant_id=principal.tenant_id
            )
            resolved_domain_id = default_domain.id

        existing = await self._tenant_repo.get_group_by_slug(
            tenant_id=principal.tenant_id,
            slug=payload.slug,
        )
        if existing is not None:
            raise ConflictError("A group with this slug already exists in your tenant.")

        group = await self._tenant_repo.create_group(
            tenant_id=principal.tenant_id,
            domain_id=resolved_domain_id,
            name=payload.name,
            slug=payload.slug,
            description=payload.description,
        )
        await self._audit_repo.create_event(
            tenant_id=principal.tenant_id,
            actor_user_id=principal.user_id,
            actor_email=principal.email,
            action="group.created",
            target_type="group",
            target_id=str(group.id),
            request_id=request_id_ctx.get(),
            ip_address=ip_address,
            outcome="success",
            details={"slug": group.slug, "domain_id": str(group.domain_id)},
        )
        return _group_to_response(group)

    async def assign_group_member(
        self,
        *,
        group_id: UUID,
        payload: GroupMemberAssignRequest,
        principal: Principal,
        ip_address: str | None = None,
    ) -> GroupResponse:
        if payload.role == Role.PLATFORM_ADMIN and not principal.is_platform_admin:
            raise AuthorizationError("Cannot assign platform_admin role at group scope.")

        group = await self._tenant_repo.get_group_by_id(
            tenant_id=principal.tenant_id,
            group_id=group_id,
        )
        if group is None:
            raise NotFoundError("Group not found.")

        user = await self._iam_repo.get_user_by_id(
            tenant_id=principal.tenant_id,
            user_id=payload.user_id,
        )
        if user is None:
            raise NotFoundError("User not found.")

        await self._tenant_repo.upsert_group_member(
            tenant_id=principal.tenant_id,
            group_id=group.id,
            user_id=user.id,
            role=payload.role.value,
        )
        refreshed = await self._tenant_repo.get_group_by_id(
            tenant_id=principal.tenant_id,
            group_id=group.id,
        ) or group
        await self._audit_repo.create_event(
            tenant_id=principal.tenant_id,
            actor_user_id=principal.user_id,
            actor_email=principal.email,
            action="group.member.assigned",
            target_type="group",
            target_id=str(group.id),
            request_id=request_id_ctx.get(),
            ip_address=ip_address,
            outcome="success",
            details={"user_id": str(user.id), "role": payload.role.value},
        )
        return _group_to_response(refreshed)
