from __future__ import annotations

from datetime import UTC, datetime
from typing import Any
from uuid import UUID

from sqlalchemy import delete, func, select, update
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.models.agent import Agent, AgentStatus, EnrollmentToken
from app.models.agent_operations import AgentGroupSchedule
from app.models.agentless import ScanScope
from app.models.asset import Asset
from app.models.collector import Collector
from app.models.connector import Connector, ConnectorAlert
from app.models.iam import (
    Domain,
    DomainMembership,
    Group,
    GroupMembership,
    Tenant,
    TenantInvite,
)
from app.models.rating import AssetRating
from app.models.scan import Scan
from app.repositories.base import TenantScopedRepository


class TenantRepository(TenantScopedRepository):
    """Repository for Tenant lifecycle, settings, Domains, Groups, memberships, and invites."""

    def __init__(self, session: AsyncSession) -> None:
        super().__init__(session)

    # ------------------------------------------------------------------
    # Tenants (platform_admin provisioning + current-tenant settings)
    # ------------------------------------------------------------------
    async def list_tenants(self) -> list[Tenant]:
        stmt = select(Tenant).order_by(Tenant.created_at.desc())
        result = await self._session.execute(stmt)
        return list(result.scalars().all())

    async def get_tenant_by_id(self, tenant_id: UUID) -> Tenant | None:
        stmt = select(Tenant).where(Tenant.id == tenant_id)
        result = await self._session.execute(stmt)
        return result.scalar_one_or_none()

    async def get_tenant_by_slug(self, slug: str) -> Tenant | None:
        stmt = select(Tenant).where(
            Tenant.slug == slug.strip().lower(),
            Tenant.deleted_at.is_(None),
        )
        result = await self._session.execute(stmt)
        return result.scalar_one_or_none()

    async def create_tenant(
        self,
        *,
        name: str,
        slug: str,
        settings: dict[str, Any] | None = None,
    ) -> Tenant:
        tenant = Tenant(
            name=name.strip(),
            slug=slug.strip().lower(),
            is_active=True,
            settings=settings or {},
        )
        self._session.add(tenant)
        await self._session.flush()
        return tenant

    async def update_tenant_settings(self, tenant: Tenant, *, settings: dict[str, Any]) -> Tenant:
        tenant.settings = dict(settings)
        tenant.updated_at = datetime.now(UTC)
        self._session.add(tenant)
        await self._session.flush()
        return tenant

    # ------------------------------------------------------------------
    # Domains (Tenant -> Domain)
    # ------------------------------------------------------------------
    async def list_domains(
        self,
        *,
        tenant_id: UUID,
        domain_ids: tuple[UUID, ...] | None = None,
    ) -> list[Domain]:
        stmt = (
            self._scoped_select(Domain, tenant_id)
            .where(Domain.deleted_at.is_(None))
            .options(selectinload(Domain.memberships), selectinload(Domain.groups))
            .order_by(Domain.name.asc())
        )
        if domain_ids is not None:
            if not domain_ids:
                return []
            stmt = stmt.where(Domain.id.in_(domain_ids))
        result = await self._session.execute(stmt)
        return list(result.scalars().all())

    async def get_domain_by_id(self, *, tenant_id: UUID, domain_id: UUID) -> Domain | None:
        stmt = (
            self._scoped_select(Domain, tenant_id)
            .options(selectinload(Domain.memberships), selectinload(Domain.groups))
            .where(Domain.id == domain_id, Domain.deleted_at.is_(None))
        )
        result = await self._session.execute(stmt)
        return result.scalar_one_or_none()

    async def get_domain_by_slug(self, *, tenant_id: UUID, slug: str) -> Domain | None:
        stmt = self._scoped_select(Domain, tenant_id).where(
            Domain.slug == slug.strip().lower(),
            Domain.deleted_at.is_(None),
        )
        result = await self._session.execute(stmt)
        return result.scalar_one_or_none()

    async def create_domain(
        self,
        *,
        tenant_id: UUID,
        name: str,
        slug: str,
        description: str | None = None,
    ) -> Domain:
        tid = self._require_tenant_id(tenant_id)
        domain = Domain(
            tenant_id=tid,
            name=name.strip(),
            slug=slug.strip().lower(),
            description=description.strip() if description else None,
        )
        self._session.add(domain)
        await self._session.flush()
        return await self.get_domain_by_id(tenant_id=tid, domain_id=domain.id) or domain

    async def get_or_create_default_domain(self, *, tenant_id: UUID) -> Domain:
        existing = await self.get_domain_by_slug(tenant_id=tenant_id, slug="default")
        if existing is not None:
            return existing
        return await self.create_domain(
            tenant_id=tenant_id,
            name="Default Domain",
            slug="default",
            description="Default business unit domain",
        )

    async def upsert_domain_member(
        self,
        *,
        tenant_id: UUID,
        domain_id: UUID,
        user_id: UUID,
        role: str,
    ) -> DomainMembership:
        tid = self._require_tenant_id(tenant_id)
        stmt = self._scoped_select(DomainMembership, tid).where(
            DomainMembership.domain_id == domain_id,
            DomainMembership.user_id == user_id,
        )
        existing = (await self._session.execute(stmt)).scalar_one_or_none()
        if existing is not None:
            existing.role = role
            existing.updated_at = datetime.now(UTC)
            self._session.add(existing)
            await self._session.flush()
            return existing

        membership = DomainMembership(
            tenant_id=tid,
            domain_id=domain_id,
            user_id=user_id,
            role=role,
        )
        self._session.add(membership)
        await self._session.flush()
        return membership

    async def remove_domain_member(
        self,
        *,
        tenant_id: UUID,
        domain_id: UUID,
        user_id: UUID,
    ) -> bool:
        tid = self._require_tenant_id(tenant_id)
        stmt = self._scoped_select(DomainMembership, tid).where(
            DomainMembership.domain_id == domain_id,
            DomainMembership.user_id == user_id,
        )
        existing = (await self._session.execute(stmt)).scalar_one_or_none()
        if existing is None:
            return False
        await self._session.delete(existing)
        await self._session.flush()
        return True

    async def count_domain_blockers(self, *, tenant_id: UUID, domain_id: UUID) -> dict[str, int]:
        tid = self._require_tenant_id(tenant_id)
        groups_cnt = int(
            (
                await self._session.execute(
                    select(func.count(Group.id)).where(
                        Group.tenant_id == tid,
                        Group.domain_id == domain_id,
                        Group.deleted_at.is_(None),
                    )
                )
            ).scalar_one()
            or 0
        )
        members_cnt = int(
            (
                await self._session.execute(
                    select(func.count(DomainMembership.id)).where(
                        DomainMembership.tenant_id == tid,
                        DomainMembership.domain_id == domain_id,
                    )
                )
            ).scalar_one()
            or 0
        )
        return {"groups": groups_cnt, "members": members_cnt}

    async def reassign_and_soft_delete_domain(
        self,
        *,
        tenant_id: UUID,
        domain: Domain,
        reassign_to_domain_id: UUID | None,
        deleted_at: datetime,
    ) -> None:
        tid = self._require_tenant_id(tenant_id)
        if reassign_to_domain_id is not None:
            await self._session.execute(
                update(Group)
                .where(Group.tenant_id == tid, Group.domain_id == domain.id)
                .values(domain_id=reassign_to_domain_id, updated_at=deleted_at)
            )
            src_members = (
                (
                    await self._session.execute(
                        select(DomainMembership).where(
                            DomainMembership.tenant_id == tid,
                            DomainMembership.domain_id == domain.id,
                        )
                    )
                )
                .scalars()
                .all()
            )
            existing_target_users = set(
                (
                    await self._session.execute(
                        select(DomainMembership.user_id).where(
                            DomainMembership.tenant_id == tid,
                            DomainMembership.domain_id == reassign_to_domain_id,
                        )
                    )
                )
                .scalars()
                .all()
            )
            for member in src_members:
                if member.user_id not in existing_target_users:
                    self._session.add(
                        DomainMembership(
                            tenant_id=tid,
                            domain_id=reassign_to_domain_id,
                            user_id=member.user_id,
                            role=member.role,
                        )
                    )
            await self._session.execute(
                delete(DomainMembership).where(
                    DomainMembership.tenant_id == tid,
                    DomainMembership.domain_id == domain.id,
                )
            )
            await self._session.execute(
                update(AssetRating)
                .where(AssetRating.tenant_id == tid, AssetRating.domain_id == domain.id)
                .values(domain_id=reassign_to_domain_id)
            )
        domain.deleted_at = deleted_at
        domain.updated_at = deleted_at
        self._session.add(domain)
        await self._session.flush()

    async def save_domain(self, domain: Domain) -> Domain:
        self._session.add(domain)
        await self._session.flush()
        return (
            await self.get_domain_by_id(tenant_id=domain.tenant_id, domain_id=domain.id) or domain
        )

    # ------------------------------------------------------------------
    # Groups (Domain -> Group) & effective hierarchy resolution
    # ------------------------------------------------------------------
    async def list_groups(
        self,
        *,
        tenant_id: UUID,
        domain_id: UUID | None = None,
        group_ids: tuple[UUID, ...] | None = None,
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

    async def get_group_by_id(self, *, tenant_id: UUID, group_id: UUID) -> Group | None:
        stmt = (
            self._scoped_select(Group, tenant_id)
            .options(selectinload(Group.memberships))
            .where(Group.id == group_id, Group.deleted_at.is_(None))
        )
        result = await self._session.execute(stmt)
        return result.scalar_one_or_none()

    async def get_group_by_slug(self, *, tenant_id: UUID, slug: str) -> Group | None:
        stmt = self._scoped_select(Group, tenant_id).where(
            Group.slug == slug.strip().lower(),
            Group.deleted_at.is_(None),
        )
        result = await self._session.execute(stmt)
        return result.scalar_one_or_none()

    async def create_group(
        self,
        *,
        tenant_id: UUID,
        domain_id: UUID,
        name: str,
        slug: str,
        description: str | None = None,
    ) -> Group:
        tid = self._require_tenant_id(tenant_id)
        group = Group(
            tenant_id=tid,
            domain_id=domain_id,
            name=name.strip(),
            slug=slug.strip().lower(),
            description=description.strip() if description else None,
        )
        self._session.add(group)
        await self._session.flush()
        return await self.get_group_by_id(tenant_id=tid, group_id=group.id) or group

    async def upsert_group_member(
        self,
        *,
        tenant_id: UUID,
        group_id: UUID,
        user_id: UUID,
        role: str,
    ) -> GroupMembership:
        tid = self._require_tenant_id(tenant_id)
        stmt = self._scoped_select(GroupMembership, tid).where(
            GroupMembership.group_id == group_id,
            GroupMembership.user_id == user_id,
        )
        existing = (await self._session.execute(stmt)).scalar_one_or_none()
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

    async def remove_group_member(
        self,
        *,
        tenant_id: UUID,
        group_id: UUID,
        user_id: UUID,
    ) -> bool:
        tid = self._require_tenant_id(tenant_id)
        stmt = self._scoped_select(GroupMembership, tid).where(
            GroupMembership.group_id == group_id,
            GroupMembership.user_id == user_id,
        )
        existing = (await self._session.execute(stmt)).scalar_one_or_none()
        if existing is None:
            return False
        await self._session.delete(existing)
        await self._session.flush()
        return True

    async def count_group_blockers(self, *, tenant_id: UUID, group_id: UUID) -> dict[str, int]:
        tid = self._require_tenant_id(tenant_id)
        members = int(
            (
                await self._session.execute(
                    select(func.count(GroupMembership.id)).where(
                        GroupMembership.tenant_id == tid,
                        GroupMembership.group_id == group_id,
                    )
                )
            ).scalar_one()
            or 0
        )
        assets = int(
            (
                await self._session.execute(
                    select(func.count(Asset.id)).where(
                        Asset.tenant_id == tid,
                        Asset.owner_group_id == group_id,
                        Asset.deleted_at.is_(None),
                    )
                )
            ).scalar_one()
            or 0
        )
        agents = int(
            (
                await self._session.execute(
                    select(func.count(Agent.id)).where(
                        Agent.tenant_id == tid,
                        Agent.owner_group_id == group_id,
                        Agent.status.notin_(
                            (AgentStatus.DECOMMISSIONED.value, AgentStatus.SUPERSEDED.value)
                        ),
                    )
                )
            ).scalar_one()
            or 0
        )
        tokens = int(
            (
                await self._session.execute(
                    select(func.count(EnrollmentToken.id)).where(
                        EnrollmentToken.tenant_id == tid,
                        EnrollmentToken.owner_group_id == group_id,
                        EnrollmentToken.revoked_at.is_(None),
                    )
                )
            ).scalar_one()
            or 0
        )
        connectors = int(
            (
                await self._session.execute(
                    select(func.count(Connector.id)).where(
                        Connector.tenant_id == tid,
                        Connector.owner_group_id == group_id,
                    )
                )
            ).scalar_one()
            or 0
        )
        collectors = int(
            (
                await self._session.execute(
                    select(func.count(Collector.id)).where(
                        Collector.tenant_id == tid,
                        Collector.owner_group_id == group_id,
                    )
                )
            ).scalar_one()
            or 0
        )
        scopes = int(
            (
                await self._session.execute(
                    select(func.count(ScanScope.id)).where(
                        ScanScope.tenant_id == tid,
                        ScanScope.owner_group_id == group_id,
                    )
                )
            ).scalar_one()
            or 0
        )
        return {
            "members": members,
            "assets": assets,
            "agents": agents,
            "enrollment_tokens": tokens,
            "connectors": connectors,
            "collectors": collectors,
            "scan_scopes": scopes,
        }

    async def reassign_and_soft_delete_group(
        self,
        *,
        tenant_id: UUID,
        group: Group,
        reassign_to_group_id: UUID | None,
        deleted_at: datetime,
    ) -> None:
        tid = self._require_tenant_id(tenant_id)
        if reassign_to_group_id is not None:
            src_members = (
                (
                    await self._session.execute(
                        select(GroupMembership).where(
                            GroupMembership.tenant_id == tid,
                            GroupMembership.group_id == group.id,
                        )
                    )
                )
                .scalars()
                .all()
            )
            existing_target_users = set(
                (
                    await self._session.execute(
                        select(GroupMembership.user_id).where(
                            GroupMembership.tenant_id == tid,
                            GroupMembership.group_id == reassign_to_group_id,
                        )
                    )
                )
                .scalars()
                .all()
            )
            for member in src_members:
                if member.user_id not in existing_target_users:
                    self._session.add(
                        GroupMembership(
                            tenant_id=tid,
                            group_id=reassign_to_group_id,
                            user_id=member.user_id,
                            role=member.role,
                        )
                    )
            await self._session.execute(
                delete(GroupMembership).where(
                    GroupMembership.tenant_id == tid,
                    GroupMembership.group_id == group.id,
                )
            )
            for model in (
                Asset,
                Agent,
                EnrollmentToken,
                Connector,
                ConnectorAlert,
                Collector,
                Scan,
                ScanScope,
                AssetRating,
            ):
                await self._session.execute(
                    update(model)
                    .where(model.tenant_id == tid, model.owner_group_id == group.id)
                    .values(owner_group_id=reassign_to_group_id)
                )
            # AgentGroupSchedule has a unique constraint on (tenant_id, owner_group_id); move or drop duplicate.
            target_sched = (
                await self._session.execute(
                    select(AgentGroupSchedule.id).where(
                        AgentGroupSchedule.tenant_id == tid,
                        AgentGroupSchedule.owner_group_id == reassign_to_group_id,
                    )
                )
            ).scalar_one_or_none()
            if target_sched is not None:
                await self._session.execute(
                    delete(AgentGroupSchedule).where(
                        AgentGroupSchedule.tenant_id == tid,
                        AgentGroupSchedule.owner_group_id == group.id,
                    )
                )
            else:
                await self._session.execute(
                    update(AgentGroupSchedule)
                    .where(
                        AgentGroupSchedule.tenant_id == tid,
                        AgentGroupSchedule.owner_group_id == group.id,
                    )
                    .values(owner_group_id=reassign_to_group_id)
                )

        group.deleted_at = deleted_at
        group.updated_at = deleted_at
        self._session.add(group)
        await self._session.flush()

    async def save_group(self, group: Group) -> Group:
        self._session.add(group)
        await self._session.flush()
        return await self.get_group_by_id(tenant_id=group.tenant_id, group_id=group.id) or group

    async def resolve_effective_group_ids(
        self,
        *,
        tenant_id: UUID,
        direct_group_ids: tuple[UUID, ...],
        domain_ids: tuple[UUID, ...],
    ) -> tuple[UUID, ...]:
        """Return union of direct group memberships and all active groups belonging to caller's domains."""
        tid = self._require_tenant_id(tenant_id)
        resolved = set(direct_group_ids)
        if domain_ids:
            stmt = select(Group.id).where(
                Group.tenant_id == tid,
                Group.domain_id.in_(domain_ids),
                Group.deleted_at.is_(None),
            )
            result = await self._session.execute(stmt)
            resolved.update(result.scalars().all())
        return tuple(resolved)

    # ------------------------------------------------------------------
    # Tenant onboarding invites
    # ------------------------------------------------------------------
    async def create_invite(
        self,
        *,
        tenant_id: UUID,
        email: str,
        full_name: str,
        role: str,
        token_hash: str,
        invited_by_user_id: UUID | None,
        expires_at: datetime,
    ) -> TenantInvite:
        tid = self._require_tenant_id(tenant_id)
        invite = TenantInvite(
            tenant_id=tid,
            email=email.strip().lower(),
            full_name=full_name.strip(),
            role=role,
            token_hash=token_hash,
            invited_by_user_id=invited_by_user_id,
            expires_at=expires_at,
        )
        self._session.add(invite)
        await self._session.flush()
        return invite

    async def get_invite_by_token_hash(self, token_hash: str) -> TenantInvite | None:
        stmt = select(TenantInvite).where(TenantInvite.token_hash == token_hash)
        result = await self._session.execute(stmt)
        return result.scalar_one_or_none()

    async def mark_invite_accepted(self, invite: TenantInvite) -> TenantInvite:
        invite.accepted_at = datetime.now(UTC)
        invite.updated_at = datetime.now(UTC)
        self._session.add(invite)
        await self._session.flush()
        return invite

    async def list_invites(self, *, tenant_id: UUID) -> list[TenantInvite]:
        stmt = self._scoped_select(TenantInvite, tenant_id).order_by(TenantInvite.created_at.desc())
        result = await self._session.execute(stmt)
        return list(result.scalars().all())

    async def get_invite_by_id(self, *, tenant_id: UUID, invite_id: UUID) -> TenantInvite | None:
        stmt = self._scoped_select(TenantInvite, tenant_id).where(TenantInvite.id == invite_id)
        result = await self._session.execute(stmt)
        return result.scalar_one_or_none()

    async def save_invite(self, invite: TenantInvite) -> TenantInvite:
        self._session.add(invite)
        await self._session.flush()
        return invite
