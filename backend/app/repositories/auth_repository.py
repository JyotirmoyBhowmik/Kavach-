from __future__ import annotations

from datetime import UTC, datetime
from uuid import UUID

from sqlalchemy import delete, select, update
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.models.iam import Group, MfaRecoveryCode, RefreshToken, Tenant, User
from app.repositories.base import TenantScopedRepository


class AuthRepository(TenantScopedRepository):
    """Parameterized SQLAlchemy 2.0 data-access layer for authentication, MFA, and refresh tokens."""

    def __init__(self, session: AsyncSession) -> None:
        super().__init__(session)

    async def get_tenant_by_id(self, tenant_id: UUID) -> Tenant | None:
        stmt = select(Tenant).where(Tenant.id == tenant_id)
        result = await self._session.execute(stmt)
        return result.scalar_one_or_none()

    async def get_tenant_by_slug(self, slug: str) -> Tenant | None:
        stmt = (
            select(Tenant)
            .where(Tenant.slug == slug.strip().lower())
            .order_by(Tenant.deleted_at.is_(None).desc(), Tenant.created_at.desc())
            .limit(1)
        )
        result = await self._session.execute(stmt)
        return result.scalars().first()

    async def get_user_by_email(
        self,
        email: str,
        *,
        tenant_id: UUID | None = None,
    ) -> User | None:
        """Resolve a user for login. Optionally narrows to a specific tenant_id."""
        normalized = email.strip().lower()
        stmt = (
            select(User)
            .options(
                selectinload(User.role_record),
                selectinload(User.domain_memberships),
                selectinload(User.group_memberships),
            )
            .where(User.email == normalized)
        )
        if tenant_id is not None:
            stmt = stmt.where(User.tenant_id == tenant_id)
        result = await self._session.execute(stmt)
        return result.scalars().first()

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

    async def get_user_by_external_subject(
        self,
        *,
        tenant_id: UUID,
        auth_provider: str,
        external_subject: str,
    ) -> User | None:
        stmt = (
            self._scoped_select(User, tenant_id)
            .options(
                selectinload(User.role_record),
                selectinload(User.domain_memberships),
                selectinload(User.group_memberships),
            )
            .where(
                User.auth_provider == auth_provider,
                User.external_subject == external_subject,
            )
        )
        result = await self._session.execute(stmt)
        return result.scalar_one_or_none()

    async def resolve_effective_group_ids(
        self,
        *,
        tenant_id: UUID,
        direct_group_ids: tuple[UUID, ...],
        domain_ids: tuple[UUID, ...],
    ) -> tuple[UUID, ...]:
        """Expand a user's domain memberships into effective group IDs inside the same tenant."""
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

    async def save_user(self, user: User) -> User:
        self._session.add(user)
        await self._session.flush()
        return user

    async def create_refresh_token(
        self,
        *,
        tenant_id: UUID | None = None,
        organization_id: UUID | None = None,
        user_id: UUID,
        family_id: UUID,
        token_hash: str,
        expires_at: datetime,
        device_session_id: UUID | None = None,
    ) -> RefreshToken:
        tid = self._require_tenant_id(tenant_id or organization_id)
        record = RefreshToken(
            tenant_id=tid,
            user_id=user_id,
            device_session_id=device_session_id,
            family_id=family_id,
            token_hash=token_hash,
            expires_at=expires_at,
        )
        self._session.add(record)
        await self._session.flush()
        return record

    async def get_refresh_token_by_hash(self, token_hash: str) -> RefreshToken | None:
        stmt = select(RefreshToken).where(RefreshToken.token_hash == token_hash)
        result = await self._session.execute(stmt)
        return result.scalar_one_or_none()

    async def revoke_refresh_token(
        self,
        token: RefreshToken,
        *,
        replaced_by_token_id: UUID | None = None,
    ) -> None:
        token.revoked_at = datetime.now(UTC)
        token.replaced_by_token_id = replaced_by_token_id
        self._session.add(token)
        await self._session.flush()

    async def revoke_token_family(self, *, tenant_id: UUID, family_id: UUID) -> None:
        tid = self._require_tenant_id(tenant_id)
        now = datetime.now(UTC)
        stmt = (
            update(RefreshToken)
            .where(
                RefreshToken.tenant_id == tid,
                RefreshToken.family_id == family_id,
                RefreshToken.revoked_at.is_(None),
            )
            .values(revoked_at=now)
        )
        await self._session.execute(stmt)

    async def revoke_all_user_tokens(self, *, tenant_id: UUID, user_id: UUID) -> None:
        tid = self._require_tenant_id(tenant_id)
        now = datetime.now(UTC)
        stmt = (
            update(RefreshToken)
            .where(
                RefreshToken.tenant_id == tid,
                RefreshToken.user_id == user_id,
                RefreshToken.revoked_at.is_(None),
            )
            .values(revoked_at=now)
        )
        await self._session.execute(stmt)

    async def replace_recovery_codes(
        self,
        *,
        tenant_id: UUID,
        user_id: UUID,
        code_hashes: list[str],
    ) -> None:
        tid = self._require_tenant_id(tenant_id)
        await self._session.execute(
            delete(MfaRecoveryCode).where(
                MfaRecoveryCode.tenant_id == tid,
                MfaRecoveryCode.user_id == user_id,
            )
        )
        for digest in code_hashes:
            self._session.add(
                MfaRecoveryCode(tenant_id=tid, user_id=user_id, code_hash=digest)
            )
        await self._session.flush()

    async def list_unused_recovery_codes(
        self,
        *,
        tenant_id: UUID,
        user_id: UUID,
    ) -> list[MfaRecoveryCode]:
        stmt = self._scoped_select(MfaRecoveryCode, tenant_id).where(
            MfaRecoveryCode.user_id == user_id,
            MfaRecoveryCode.used_at.is_(None),
        )
        result = await self._session.execute(stmt)
        return list(result.scalars().all())

    async def mark_recovery_code_used(self, code: MfaRecoveryCode) -> None:
        code.used_at = datetime.now(UTC)
        self._session.add(code)
        await self._session.flush()
