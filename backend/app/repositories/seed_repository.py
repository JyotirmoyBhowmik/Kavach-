from __future__ import annotations

from datetime import UTC, datetime
from uuid import UUID

from sqlalchemy import func, select, update
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import joinedload

from app.models.iam import Domain, Group, RefreshToken, RoleModel, Tenant, User


def _escape_like_literal(value: str) -> str:
    """Escape LIKE metacharacters so domain suffixes are matched literally."""
    return value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


class SeedRepository:
    """Parameterized SQLAlchemy 2.0 repository for safe, idempotent user seeding operations."""

    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def get_organization_by_slug(self, slug: str) -> Tenant | None:
        stmt = select(Tenant).where(func.lower(Tenant.slug) == slug.strip().lower())
        result = await self._session.execute(stmt)
        return result.scalar_one_or_none()

    async def get_organization_by_name(self, name: str) -> Tenant | None:
        stmt = select(Tenant).where(func.lower(Tenant.name) == name.strip().lower())
        result = await self._session.execute(stmt)
        return result.scalar_one_or_none()

    async def create_organization(self, *, name: str, slug: str) -> Tenant:
        tenant = Tenant(
            name=name.strip(),
            slug=slug.strip().lower(),
            is_active=True,
            settings={"mfa_required_for_admins": True},
        )
        self._session.add(tenant)
        await self._session.flush()
        domain = Domain(
            tenant_id=tenant.id,
            name="Default Domain",
            slug="default",
            description="Default business unit domain",
        )
        self._session.add(domain)
        await self._session.flush()
        group = Group(
            tenant_id=tenant.id,
            domain_id=domain.id,
            name="Default Group",
            slug="default",
            description="Default engineering group",
        )
        self._session.add(group)
        await self._session.flush()
        return tenant

    async def get_role_by_name(self, name: str) -> RoleModel | None:
        stmt = select(RoleModel).where(RoleModel.name == name.strip().lower())
        result = await self._session.execute(stmt)
        return result.scalar_one_or_none()

    async def create_role(
        self,
        *,
        role_id: UUID,
        name: str,
        description: str,
        is_read_only: bool,
    ) -> RoleModel:
        role = RoleModel(
            id=role_id,
            name=name.strip().lower(),
            description=description,
            is_read_only=is_read_only,
        )
        self._session.add(role)
        await self._session.flush()
        return role

    async def get_user_by_email_in_org(
        self, *, organization_id: UUID, email: str
    ) -> User | None:
        stmt = (
            select(User)
            .options(joinedload(User.role_record))
            .where(
                User.tenant_id == organization_id,
                func.lower(User.email) == email.strip().lower(),
            )
        )
        result = await self._session.execute(stmt)
        return result.scalar_one_or_none()

    async def get_user_by_email(self, email: str) -> User | None:
        stmt = (
            select(User)
            .options(joinedload(User.role_record))
            .where(func.lower(User.email) == email.strip().lower())
            .limit(1)
        )
        result = await self._session.execute(stmt)
        return result.scalar_one_or_none()

    async def create_seeded_user(
        self,
        *,
        organization_id: UUID,
        role: RoleModel,
        email: str,
        full_name: str,
        password_hash: str,
        must_change_password: bool,
        mfa_enrollment_required: bool,
    ) -> User:
        user = User(
            tenant_id=organization_id,
            role_id=role.id,
            email=email.strip().lower(),
            full_name=full_name.strip(),
            password_hash=password_hash,
            auth_provider="local",
            mfa_enabled=False,
            mfa_enrollment_required=mfa_enrollment_required,
            must_change_password=must_change_password,
            is_active=True,
            failed_login_attempts=0,
            locked_until=None,
        )
        user.role_record = role
        self._session.add(user)
        await self._session.flush()
        return user

    async def update_user_temporary_password(
        self,
        user: User,
        *,
        password_hash: str,
        must_change_password: bool,
        mfa_enrollment_required: bool,
    ) -> User:
        user.password_hash = password_hash
        user.must_change_password = must_change_password
        user.mfa_enrollment_required = mfa_enrollment_required
        user.failed_login_attempts = 0
        user.locked_until = None
        self._session.add(user)
        await self._session.flush()
        return user

    async def revoke_all_user_tokens(self, user_id: UUID) -> None:
        stmt = (
            update(RefreshToken)
            .where(RefreshToken.user_id == user_id, RefreshToken.revoked_at.is_(None))
            .values(revoked_at=datetime.now(UTC))
        )
        await self._session.execute(stmt)

    async def list_users_by_email_domain(self, domain: str) -> list[User]:
        cleaned_domain = domain.strip().lower().lstrip("@")
        pattern = f"%@{_escape_like_literal(cleaned_domain)}"
        stmt = (
            select(User)
            .options(joinedload(User.role_record))
            .where(func.lower(User.email).like(pattern, escape="\\"))
            .order_by(User.email.asc())
        )
        result = await self._session.execute(stmt)
        return list(result.scalars().all())

    async def delete_user(self, user: User) -> None:
        await self._session.delete(user)
        await self._session.flush()
