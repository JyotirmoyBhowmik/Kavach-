from __future__ import annotations

from datetime import UTC, datetime
from uuid import UUID

from sqlalchemy import desc, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.agent import AgentRelease
from app.repositories.base import TenantScopedRepository


class AgentReleaseRepository(TenantScopedRepository):
    """Tenant-scoped data access for signed agent releases and staged rollout policies."""

    def __init__(self, session: AsyncSession) -> None:
        super().__init__(session)

    async def create_release(self, release: AgentRelease) -> AgentRelease:
        self._require_tenant_id(release.tenant_id)
        self._session.add(release)
        await self._session.flush()
        return release

    async def list_releases(self, *, tenant_id: UUID) -> list[AgentRelease]:
        tid = self._require_tenant_id(tenant_id)
        stmt = self._scoped_select(AgentRelease, tid).order_by(
            desc(AgentRelease.created_at), desc(AgentRelease.id)
        )
        return list((await self._session.execute(stmt)).scalars().all())

    async def list_active_releases(
        self, *, tenant_id: UUID, now: datetime | None = None
    ) -> list[AgentRelease]:
        tid = self._require_tenant_id(tenant_id)
        current = now or datetime.now(UTC)
        stmt = (
            self._scoped_select(AgentRelease, tid)
            .where(
                AgentRelease.is_active.is_(True),
                AgentRelease.halted_at.is_(None),
                AgentRelease.expires_at > current,
            )
            .order_by(desc(AgentRelease.issued_at), desc(AgentRelease.id))
        )
        return list((await self._session.execute(stmt)).scalars().all())

    async def get_release_by_id(
        self, *, tenant_id: UUID, release_id: UUID
    ) -> AgentRelease | None:
        tid = self._require_tenant_id(tenant_id)
        stmt = self._scoped_select(AgentRelease, tid).where(AgentRelease.id == release_id)
        return (await self._session.execute(stmt)).scalar_one_or_none()

    async def get_release_by_version(
        self, *, tenant_id: UUID, version: str
    ) -> AgentRelease | None:
        tid = self._require_tenant_id(tenant_id)
        stmt = select(AgentRelease).where(
            AgentRelease.tenant_id == tid,
            AgentRelease.version == version.strip(),
        )
        return (await self._session.execute(stmt)).scalar_one_or_none()

    async def save_release(self, release: AgentRelease) -> AgentRelease:
        release.updated_at = datetime.now(UTC)
        self._session.add(release)
        await self._session.flush()
        return release
