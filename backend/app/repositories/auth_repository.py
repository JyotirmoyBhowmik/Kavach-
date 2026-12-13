from __future__ import annotations

from datetime import UTC, datetime
from uuid import UUID

from sqlalchemy import delete, select, update
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.models.iam import MfaRecoveryCode, RefreshToken, User


class AuthRepository:
    """Parameterized SQLAlchemy 2.0 data-access layer for authentication, MFA, and refresh tokens."""

    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def get_user_by_email(self, email: str) -> User | None:
        normalized = email.strip().lower()
        stmt = (
            select(User)
            .options(selectinload(User.role_record), selectinload(User.team_memberships))
            .where(User.email == normalized)
        )
        result = await self._session.execute(stmt)
        return result.scalar_one_or_none()

    async def get_user_by_id(self, user_id: UUID) -> User | None:
        stmt = (
            select(User)
            .options(selectinload(User.role_record), selectinload(User.team_memberships))
            .where(User.id == user_id)
        )
        result = await self._session.execute(stmt)
        return result.scalar_one_or_none()

    async def save_user(self, user: User) -> User:
        self._session.add(user)
        await self._session.flush()
        return user

    async def create_refresh_token(
        self,
        *,
        organization_id: UUID,
        user_id: UUID,
        family_id: UUID,
        token_hash: str,
        expires_at: datetime,
    ) -> RefreshToken:
        record = RefreshToken(
            organization_id=organization_id,
            user_id=user_id,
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

    async def revoke_token_family(self, family_id: UUID) -> None:
        now = datetime.now(UTC)
        stmt = (
            update(RefreshToken)
            .where(RefreshToken.family_id == family_id, RefreshToken.revoked_at.is_(None))
            .values(revoked_at=now)
        )
        await self._session.execute(stmt)

    async def revoke_all_user_tokens(self, user_id: UUID) -> None:
        now = datetime.now(UTC)
        stmt = (
            update(RefreshToken)
            .where(RefreshToken.user_id == user_id, RefreshToken.revoked_at.is_(None))
            .values(revoked_at=now)
        )
        await self._session.execute(stmt)

    async def replace_recovery_codes(self, *, user_id: UUID, code_hashes: list[str]) -> None:
        await self._session.execute(
            delete(MfaRecoveryCode).where(MfaRecoveryCode.user_id == user_id)
        )
        for digest in code_hashes:
            self._session.add(MfaRecoveryCode(user_id=user_id, code_hash=digest))
        await self._session.flush()

    async def list_unused_recovery_codes(self, user_id: UUID) -> list[MfaRecoveryCode]:
        stmt = select(MfaRecoveryCode).where(
            MfaRecoveryCode.user_id == user_id,
            MfaRecoveryCode.used_at.is_(None),
        )
        result = await self._session.execute(stmt)
        return list(result.scalars().all())

    async def mark_recovery_code_used(self, code: MfaRecoveryCode) -> None:
        code.used_at = datetime.now(UTC)
        self._session.add(code)
        await self._session.flush()
