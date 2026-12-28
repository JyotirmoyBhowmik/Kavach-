from __future__ import annotations

from datetime import UTC, datetime
from uuid import UUID

from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.models.iam import (
    Domain,
    DomainMembership,
    Group,
    GroupMembership,
    RoleModel,
    User,
)
from app.repositories.base import TenantScopedRepository


class IamRepository(TenantScopedRepository):
    """Tenant-scoped SQLAlchemy 2.0 repository for roles, users, groups, and memberships."""

    def __init__(self, session: AsyncSession) -> None:
        super().__init__(session)

    async def get_role_by_name(self, name: str) -> RoleModel | None:
        stmt = select(RoleModel).where(RoleModel.name == name)
        result = await self._session.execute(stmt)
        return result.scalar_one_or_none()

    async def list_users_for_tenant(
        self,
        *,
        tenant_id: UUID,
        group_ids: tuple[UUID, ...] | None = None,
    ) -> list[User]:
        stmt = (
            self._scoped_select(User, tenant_id)
            .options(
                selectinload(User.role_record),
                selectinload(User.domain_memberships),
                selectinload(User.group_memberships),
            )
            .order_by(User.created_at.desc())
        )
        if group_ids is not None:
            if not group_ids:
                return []
            stmt = (
                stmt.join(
                    GroupMembership,
                    (GroupMembership.tenant_id == User.tenant_id)
                    & (GroupMembership.user_id == User.id),
                )
                .where(GroupMembership.group_id.in_(group_ids))
                .distinct()
            )
        result = await self._session.execute(stmt)
        return list(result.scalars().all())

    async def list_users_for_organization(
        self,
        *,
        organization_id: UUID,
        team_ids: tuple[UUID, ...] | None = None,
    ) -> list[User]:
        return await self.list_users_for_tenant(tenant_id=organization_id, group_ids=team_ids)

    async def get_user_by_id(self, *, tenant_id: UUID, user_id: UUID) -> User | None:
        stmt = (
            self._scoped_select(User, tenant_id)
            .options(
                selectinload(User.role_record),
                selectinload(User.domain_memberships),
                selectinload(User.group_memberships),
            )
            .where(User.id == user_id)
        )
        result = await self._session.execute(stmt)
        return result.scalar_one_or_none()

    async def get_user_by_email_in_tenant(self, *, tenant_id: UUID, email: str) -> User | None:
        stmt = self._scoped_select(User, tenant_id).where(User.email == email.strip().lower())
        result = await self._session.execute(stmt)
        return result.scalar_one_or_none()

    async def get_user_by_email_in_org(self, *, organization_id: UUID, email: str) -> User | None:
        return await self.get_user_by_email_in_tenant(tenant_id=organization_id, email=email)

    async def create_user(
        self,
        *,
        tenant_id: UUID | None = None,
        organization_id: UUID | None = None,
        role: RoleModel,
        email: str,
        full_name: str,
        password_hash: str,
        group_ids: list[UUID] | None = None,
        team_ids: list[UUID] | None = None,
        domain_ids: list[UUID] | None = None,
        membership_role: str | None = None,
    ) -> User:
        tid = self._require_tenant_id(tenant_id or organization_id)
        resolved_group_ids = list(dict.fromkeys((group_ids or []) + (team_ids or [])))
        resolved_domain_ids = list(dict.fromkeys(domain_ids or []))
        member_role = membership_role or role.name

        user = User(
            tenant_id=tid,
            role_id=role.id,
            role_record=role,
            email=email.strip().lower(),
            full_name=full_name.strip(),
            password_hash=password_hash,
            auth_provider="local",
            is_active=True,
        )
        self._session.add(user)
        await self._session.flush()

        for domain_id in resolved_domain_ids:
            self._session.add(
                DomainMembership(
                    tenant_id=tid,
                    domain_id=domain_id,
                    user_id=user.id,
                    role=member_role,
                )
            )

        for group_id in resolved_group_ids:
            self._session.add(
                GroupMembership(
                    tenant_id=tid,
                    group_id=group_id,
                    user_id=user.id,
                    role=member_role,
                )
            )
        await self._session.flush()
        return await self.get_user_by_id(tenant_id=tid, user_id=user.id) or user

    async def update_user_role(self, user: User, role: RoleModel) -> User:
        user.role_id = role.id
        user.role_record = role
        user.updated_at = datetime.now(UTC)
        self._session.add(user)
        await self._session.flush()
        return user

    async def update_user_status(self, user: User, *, is_active: bool) -> User:
        user.is_active = is_active
        user.updated_at = datetime.now(UTC)
        self._session.add(user)
        await self._session.flush()
        return user

    async def save_user(self, user: User) -> User:
        user.updated_at = datetime.now(UTC)
        self._session.add(user)
        await self._session.flush()
        return await self.get_user_by_id(tenant_id=user.tenant_id, user_id=user.id) or user

    async def replace_user_groups(
        self,
        *,
        tenant_id: UUID,
        user_id: UUID,
        group_ids: list[UUID],
        role: str,
    ) -> list[GroupMembership]:
        tid = self._require_tenant_id(tenant_id)
        await self._session.execute(
            delete(GroupMembership).where(
                GroupMembership.tenant_id == tid,
                GroupMembership.user_id == user_id,
            )
        )
        created: list[GroupMembership] = []
        for gid in dict.fromkeys(group_ids):
            row = GroupMembership(
                tenant_id=tid,
                group_id=gid,
                user_id=user_id,
                role=role,
            )
            self._session.add(row)
            created.append(row)
        await self._session.flush()
        return created

    async def get_default_domain_for_tenant(self, *, tenant_id: UUID) -> Domain:
        tid = self._require_tenant_id(tenant_id)
        stmt = (
            self._scoped_select(Domain, tid)
            .where(Domain.slug == "default", Domain.deleted_at.is_(None))
            .limit(1)
        )
        existing = (await self._session.execute(stmt)).scalar_one_or_none()
        if existing is not None:
            return existing
        any_stmt = (
            self._scoped_select(Domain, tid)
            .where(Domain.deleted_at.is_(None))
            .order_by(Domain.created_at.asc())
            .limit(1)
        )
        first = (await self._session.execute(any_stmt)).scalar_one_or_none()
        if first is not None:
            return first
        domain = Domain(
            tenant_id=tid,
            name="Default Domain",
            slug="default",
            description="Default business unit domain",
        )
        self._session.add(domain)
        await self._session.flush()
        return domain

    async def list_groups_for_tenant(
        self,
        *,
        tenant_id: UUID,
        group_ids: tuple[UUID, ...] | None = None,
        domain_id: UUID | None = None,
    ) -> list[Group]:
        stmt = (
            self._scoped_select(Group, tenant_id)
            .where(Group.deleted_at.is_(None))
            .options(selectinload(Group.memberships))
            .order_by(Group.name.asc())
        )
        if domain_id is not None:
            stmt = stmt.where(Group.domain_id == domain_id)
        if group_ids is not None:
            if not group_ids:
                return []
            stmt = stmt.where(Group.id.in_(group_ids))
        result = await self._session.execute(stmt)
        return list(result.scalars().all())

    async def list_teams_for_organization(
        self,
        *,
        organization_id: UUID,
        team_ids: tuple[UUID, ...] | None = None,
    ) -> list[Group]:
        return await self.list_groups_for_tenant(tenant_id=organization_id, group_ids=team_ids)

    async def get_group_by_id(self, *, tenant_id: UUID, group_id: UUID) -> Group | None:
        stmt = (
            self._scoped_select(Group, tenant_id)
            .options(selectinload(Group.memberships))
            .where(Group.id == group_id, Group.deleted_at.is_(None))
        )
        result = await self._session.execute(stmt)
        return result.scalar_one_or_none()

    async def get_team_by_id(self, *, tenant_id: UUID, team_id: UUID) -> Group | None:
        return await self.get_group_by_id(tenant_id=tenant_id, group_id=team_id)

    async def get_group_by_slug_in_tenant(self, *, tenant_id: UUID, slug: str) -> Group | None:
        stmt = self._scoped_select(Group, tenant_id).where(
            Group.slug == slug.strip().lower(),
            Group.deleted_at.is_(None),
        )
        result = await self._session.execute(stmt)
        return result.scalar_one_or_none()

    async def get_team_by_slug_in_org(self, *, organization_id: UUID, slug: str) -> Group | None:
        return await self.get_group_by_slug_in_tenant(tenant_id=organization_id, slug=slug)

    async def create_group(
        self,
        *,
        tenant_id: UUID,
        domain_id: UUID | None = None,
        name: str,
        slug: str,
        description: str | None = None,
    ) -> Group:
        tid = self._require_tenant_id(tenant_id)
        resolved_domain_id = domain_id
        if resolved_domain_id is None:
            default_domain = await self.get_default_domain_for_tenant(tenant_id=tid)
            resolved_domain_id = default_domain.id
        group = Group(
            tenant_id=tid,
            domain_id=resolved_domain_id,
            name=name.strip(),
            slug=slug.strip().lower(),
            description=description.strip() if description else None,
        )
        self._session.add(group)
        await self._session.flush()
        return await self.get_group_by_id(tenant_id=tid, group_id=group.id) or group

    async def create_team(
        self,
        *,
        organization_id: UUID,
        name: str,
        slug: str,
        description: str | None,
        domain_id: UUID | None = None,
    ) -> Group:
        return await self.create_group(
            tenant_id=organization_id,
            domain_id=domain_id,
            name=name,
            slug=slug,
            description=description,
        )

    async def add_group_member(
        self,
        *,
        tenant_id: UUID,
        group_id: UUID,
        user_id: UUID,
        role: str = "remediator",
    ) -> GroupMembership:
        tid = self._require_tenant_id(tenant_id)
        existing_stmt = self._scoped_select(GroupMembership, tid).where(
            GroupMembership.group_id == group_id,
            GroupMembership.user_id == user_id,
        )
        existing = (await self._session.execute(existing_stmt)).scalar_one_or_none()
        if existing is not None:
            existing.role = role
            existing.updated_at = datetime.now(UTC)
            self._session.add(existing)
            await self._session.flush()
            return existing
        membership = GroupMembership(
            tenant_id=tid,
            group_id=group_id,
            user_id=user_id,
            role=role,
        )
        self._session.add(membership)
        await self._session.flush()
        return membership

    async def add_team_member(
        self,
        *,
        organization_id: UUID,
        team_id: UUID,
        user_id: UUID,
        role: str = "remediator",
    ) -> GroupMembership:
        return await self.add_group_member(
            tenant_id=organization_id,
            group_id=team_id,
            user_id=user_id,
            role=role,
        )
