from __future__ import annotations

from uuid import UUID

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.models.iam import RoleModel, Team, TeamMembership, User


class IamRepository:
    """Tenant-scoped SQLAlchemy 2.0 repository for roles, users, teams, and memberships."""

    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def get_role_by_name(self, name: str) -> RoleModel | None:
        stmt = select(RoleModel).where(RoleModel.name == name)
        result = await self._session.execute(stmt)
        return result.scalar_one_or_none()

    async def list_users_for_organization(
        self,
        *,
        organization_id: UUID,
        team_ids: tuple[UUID, ...] | None = None,
    ) -> list[User]:
        stmt = (
            select(User)
            .options(selectinload(User.role_record), selectinload(User.team_memberships))
            .where(User.organization_id == organization_id)
            .order_by(User.created_at.desc())
        )
        if team_ids is not None:
            if not team_ids:
                return []
            stmt = stmt.join(TeamMembership, TeamMembership.user_id == User.id).where(
                TeamMembership.team_id.in_(team_ids)
            ).distinct()
        result = await self._session.execute(stmt)
        return list(result.scalars().all())

    async def get_user_by_id(self, user_id: UUID) -> User | None:
        stmt = (
            select(User)
            .options(selectinload(User.role_record), selectinload(User.team_memberships))
            .where(User.id == user_id)
        )
        result = await self._session.execute(stmt)
        return result.scalar_one_or_none()

    async def get_user_by_email_in_org(self, *, organization_id: UUID, email: str) -> User | None:
        stmt = select(User).where(
            User.organization_id == organization_id,
            User.email == email.strip().lower(),
        )
        result = await self._session.execute(stmt)
        return result.scalar_one_or_none()

    async def create_user(
        self,
        *,
        organization_id: UUID,
        role: RoleModel,
        email: str,
        full_name: str,
        password_hash: str,
        team_ids: list[UUID],
    ) -> User:
        user = User(
            organization_id=organization_id,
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

        for team_id in team_ids:
            self._session.add(
                TeamMembership(
                    organization_id=organization_id,
                    team_id=team_id,
                    user_id=user.id,
                )
            )
        await self._session.flush()
        return await self.get_user_by_id(user.id) or user

    async def update_user_role(self, user: User, role: RoleModel) -> User:
        user.role_id = role.id
        user.role_record = role
        self._session.add(user)
        await self._session.flush()
        return user

    async def update_user_status(self, user: User, *, is_active: bool) -> User:
        user.is_active = is_active
        self._session.add(user)
        await self._session.flush()
        return user

    async def list_teams_for_organization(
        self,
        *,
        organization_id: UUID,
        team_ids: tuple[UUID, ...] | None = None,
    ) -> list[Team]:
        stmt = (
            select(Team)
            .options(selectinload(Team.memberships))
            .where(Team.organization_id == organization_id)
            .order_by(Team.name.asc())
        )
        if team_ids is not None:
            if not team_ids:
                return []
            stmt = stmt.where(Team.id.in_(team_ids))
        result = await self._session.execute(stmt)
        return list(result.scalars().all())

    async def get_team_by_id(self, team_id: UUID) -> Team | None:
        stmt = select(Team).options(selectinload(Team.memberships)).where(Team.id == team_id)
        result = await self._session.execute(stmt)
        return result.scalar_one_or_none()

    async def get_team_by_slug_in_org(self, *, organization_id: UUID, slug: str) -> Team | None:
        stmt = select(Team).where(Team.organization_id == organization_id, Team.slug == slug)
        result = await self._session.execute(stmt)
        return result.scalar_one_or_none()

    async def create_team(
        self,
        *,
        organization_id: UUID,
        name: str,
        slug: str,
        description: str | None,
    ) -> Team:
        team = Team(
            organization_id=organization_id,
            name=name.strip(),
            slug=slug.strip().lower(),
            description=description.strip() if description else None,
        )
        self._session.add(team)
        await self._session.flush()
        return await self.get_team_by_id(team.id) or team

    async def add_team_member(
        self,
        *,
        organization_id: UUID,
        team_id: UUID,
        user_id: UUID,
    ) -> TeamMembership:
        existing_stmt = select(TeamMembership).where(
            TeamMembership.team_id == team_id,
            TeamMembership.user_id == user_id,
        )
        existing = (await self._session.execute(existing_stmt)).scalar_one_or_none()
        if existing is not None:
            return existing
        membership = TeamMembership(
            organization_id=organization_id,
            team_id=team_id,
            user_id=user_id,
        )
        self._session.add(membership)
        await self._session.flush()
        return membership
