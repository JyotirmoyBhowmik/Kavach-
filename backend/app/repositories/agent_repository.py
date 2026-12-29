from __future__ import annotations

from collections.abc import Iterable
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import UUID

from sqlalchemy import desc, func, or_, select, tuple_, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.database import set_rls_context
from app.core.pagination import decode_cursor
from app.models.agent import (
    Agent,
    AgentIngestRecord,
    AgentStatus,
    EnrollmentToken,
)
from app.repositories.base import TenantScopedRepository


class AgentRepository(TenantScopedRepository):
    """Tenant-scoped data access for endpoint agent enrollment tokens, identities, and idempotency."""

    def __init__(self, session: AsyncSession) -> None:
        super().__init__(session)

    async def bind_tenant_rls(self, tenant_id: UUID) -> None:
        await set_rls_context(
            self._session,
            tenant_id=tenant_id,
            bypass_rls=False,
            auth_lookup=False,
        )

    async def get_tenant_by_id_for_auth(self, tenant_id: UUID):  # type: ignore[no-untyped-def]
        from app.models.iam import Tenant

        stmt = select(Tenant).where(Tenant.id == tenant_id)
        return (await self._session.execute(stmt)).scalar_one_or_none()

    # --- Enrollment Tokens ---

    async def create_enrollment_token(
        self,
        *,
        tenant_id: UUID,
        owner_group_id: UUID,
        label: str,
        token_hash: str,
        max_uses: int,
        expires_at: datetime,
        allowed_cidr: str | None,
        scope_config: dict[str, Any],
        created_by_user_id: UUID | None,
    ) -> EnrollmentToken:
        tid = self._require_tenant_id(tenant_id)
        row = EnrollmentToken(
            tenant_id=tid,
            owner_group_id=owner_group_id,
            label=label,
            token_hash=token_hash,
            max_uses=max_uses,
            uses_remaining=max_uses,
            expires_at=expires_at,
            allowed_cidr=allowed_cidr,
            scope_config=dict(scope_config),
            created_by_user_id=created_by_user_id,
        )
        self._session.add(row)
        await self._session.flush()
        return row

    async def list_enrollment_tokens(
        self,
        *,
        tenant_id: UUID,
        allowed_group_ids: Iterable[UUID] | None = None,
    ) -> list[EnrollmentToken]:
        tid = self._require_tenant_id(tenant_id)
        stmt = self._scoped_select(EnrollmentToken, tid)
        if allowed_group_ids is not None:
            gset = set(allowed_group_ids)
            if not gset:
                return []
            stmt = stmt.where(EnrollmentToken.owner_group_id.in_(gset))
        stmt = stmt.order_by(desc(EnrollmentToken.created_at), desc(EnrollmentToken.id))
        return list((await self._session.execute(stmt)).scalars().all())

    async def get_enrollment_token_by_id(
        self, *, tenant_id: UUID, token_id: UUID
    ) -> EnrollmentToken | None:
        tid = self._require_tenant_id(tenant_id)
        stmt = self._scoped_select(EnrollmentToken, tid).where(EnrollmentToken.id == token_id)
        return (await self._session.execute(stmt)).scalar_one_or_none()

    async def get_enrollment_token_by_hash_for_auth(
        self, token_hash: str
    ) -> EnrollmentToken | None:
        """Auth-lookup query requiring app.auth_lookup = 'on' before tenant RLS binding."""
        stmt = select(EnrollmentToken).where(EnrollmentToken.token_hash == token_hash)
        return (await self._session.execute(stmt)).scalar_one_or_none()

    async def consume_enrollment_token(
        self, *, tenant_id: UUID, token_id: UUID, now: datetime
    ) -> bool:
        """Atomically decrement uses_remaining only while token is active & unrevoked."""
        tid = self._require_tenant_id(tenant_id)
        stmt = (
            update(EnrollmentToken)
            .where(
                EnrollmentToken.tenant_id == tid,
                EnrollmentToken.id == token_id,
                EnrollmentToken.revoked_at.is_(None),
                EnrollmentToken.expires_at > now,
                EnrollmentToken.uses_remaining > 0,
            )
            .values(
                uses_remaining=EnrollmentToken.uses_remaining - 1,
                used_at=now,
                updated_at=now,
            )
            .returning(EnrollmentToken.id)
        )
        updated = (await self._session.execute(stmt)).scalar_one_or_none()
        return updated is not None

    async def revoke_enrollment_token(
        self,
        *,
        token: EnrollmentToken,
        revoked_by_user_id: UUID | None,
        now: datetime,
    ) -> EnrollmentToken:
        token.revoked_at = now
        token.revoked_by_user_id = revoked_by_user_id
        token.uses_remaining = 0
        token.updated_at = now
        self._session.add(token)
        await self._session.flush()
        return token

    async def save_enrollment_token(self, token: EnrollmentToken) -> EnrollmentToken:
        self._session.add(token)
        await self._session.flush()
        return token

    async def count_agents_for_token(self, *, tenant_id: UUID, token_id: UUID) -> int:
        tid = self._require_tenant_id(tenant_id)
        stmt = (
            select(func.count())
            .select_from(Agent)
            .where(Agent.tenant_id == tid, Agent.enrollment_token_id == token_id)
        )
        return int((await self._session.execute(stmt)).scalar_one())

    async def delete_enrollment_token(self, *, token: EnrollmentToken) -> None:
        await self._session.delete(token)
        await self._session.flush()

    # --- Agents ---

    async def get_agent_by_id(self, *, tenant_id: UUID, agent_id: UUID) -> Agent | None:
        tid = self._require_tenant_id(tenant_id)
        stmt = self._scoped_select(Agent, tid).where(Agent.id == agent_id)
        return (await self._session.execute(stmt)).scalar_one_or_none()

    async def get_agent_by_id_for_auth(self, agent_id: UUID) -> Agent | None:
        """Auth-lookup query requiring app.auth_lookup = 'on' before tenant RLS binding."""
        stmt = select(Agent).where(Agent.id == agent_id)
        return (await self._session.execute(stmt)).scalar_one_or_none()

    async def get_agent_by_cert_fingerprint_for_auth(
        self, cert_sha256: str
    ) -> Agent | None:
        """Auth-lookup query resolving agent by active or grace-window mTLS cert fingerprint."""
        stmt = select(Agent).where(
            or_(
                Agent.credential_fingerprint == cert_sha256,
                Agent.previous_credential_fingerprint == cert_sha256,
            )
        )
        return (await self._session.execute(stmt)).scalar_one_or_none()

    async def list_agents(
        self,
        *,
        tenant_id: UUID,
        allowed_group_ids: Iterable[UUID] | None = None,
        status_filter: AgentStatus | None = None,
        limit: int = 25,
        cursor: str | None = None,
    ) -> tuple[list[Agent], int, bool]:
        tid = self._require_tenant_id(tenant_id)
        stmt = self._scoped_select(Agent, tid)
        if allowed_group_ids is not None:
            gset = set(allowed_group_ids)
            if not gset:
                return [], 0, False
            stmt = stmt.where(Agent.owner_group_id.in_(gset))
        if status_filter is not None:
            stmt = stmt.where(Agent.status == status_filter.value)

        total_stmt = select(func.count()).select_from(stmt.subquery())
        total = int((await self._session.execute(total_stmt)).scalar_one())

        if cursor:
            decoded = decode_cursor(cursor, expected_sort_by="created_at", expected_sort_dir="desc")
            stmt = stmt.where(tuple_(Agent.created_at, Agent.id) < (decoded.sort_value, decoded.item_id))

        stmt = stmt.order_by(desc(Agent.created_at), desc(Agent.id)).limit(limit + 1)
        rows = list((await self._session.execute(stmt)).scalars().all())
        has_more = len(rows) > limit
        return rows[:limit], total, has_more

    async def list_all_for_alerts(
        self,
        *,
        tenant_id: UUID,
        allowed_group_ids: Iterable[UUID] | None = None,
    ) -> list[Agent]:
        tid = self._require_tenant_id(tenant_id)
        stmt = self._scoped_select(Agent, tid).where(
            Agent.status.in_([AgentStatus.ACTIVE.value, AgentStatus.OFFLINE.value])
        )
        if allowed_group_ids is not None:
            gset = set(allowed_group_ids)
            if not gset:
                return []
            stmt = stmt.where(Agent.owner_group_id.in_(gset))
        stmt = stmt.order_by(desc(Agent.created_at))
        return list((await self._session.execute(stmt)).scalars().all())

    async def list_active_by_machine_id(
        self, *, tenant_id: UUID, machine_id_sha256: str
    ) -> list[Agent]:
        tid = self._require_tenant_id(tenant_id)
        stmt = self._scoped_select(Agent, tid).where(
            Agent.machine_id_sha256 == machine_id_sha256,
            Agent.status.in_([AgentStatus.ACTIVE.value, AgentStatus.OFFLINE.value]),
        )
        return list((await self._session.execute(stmt)).scalars().all())

    async def list_agents_for_asset(self, *, tenant_id: UUID, asset_id: UUID) -> list[Agent]:
        tid = self._require_tenant_id(tenant_id)
        stmt = self._scoped_select(Agent, tid).where(
            Agent.asset_id == asset_id,
            Agent.status.in_([AgentStatus.ACTIVE.value, AgentStatus.OFFLINE.value]),
        )
        return list((await self._session.execute(stmt)).scalars().all())

    async def list_non_decommissioned_agents_for_asset(
        self, *, tenant_id: UUID, asset_id: UUID
    ) -> list[Agent]:
        tid = self._require_tenant_id(tenant_id)
        stmt = self._scoped_select(Agent, tid).where(
            Agent.asset_id == asset_id,
            Agent.status.notin_(
                [AgentStatus.DECOMMISSIONED.value, AgentStatus.SUPERSEDED.value]
            ),
        )
        return list((await self._session.execute(stmt)).scalars().all())

    async def list_non_decommissioned_asset_ids(
        self, *, tenant_id: UUID, asset_ids: list[UUID]
    ) -> set[UUID]:
        if not asset_ids:
            return set()
        tid = self._require_tenant_id(tenant_id)
        stmt = (
            select(Agent.asset_id)
            .where(
                Agent.tenant_id == tid,
                Agent.asset_id.in_(asset_ids),
                Agent.status.notin_(
                    [AgentStatus.DECOMMISSIONED.value, AgentStatus.SUPERSEDED.value]
                ),
            )
            .distinct()
        )
        return set((await self._session.execute(stmt)).scalars().all())

    async def create_agent(self, agent: Agent) -> Agent:
        self._require_tenant_id(agent.tenant_id)
        self._session.add(agent)
        await self._session.flush()
        return agent

    async def save_agent(self, agent: Agent) -> Agent:
        agent.updated_at = datetime.now(UTC)
        self._session.add(agent)
        await self._session.flush()
        return agent

    # --- Idempotency Ledger ---

    async def get_ingest_record(
        self, *, tenant_id: UUID, agent_id: UUID, idempotency_key: str
    ) -> AgentIngestRecord | None:
        tid = self._require_tenant_id(tenant_id)
        stmt = self._scoped_select(AgentIngestRecord, tid).where(
            AgentIngestRecord.agent_id == agent_id,
            AgentIngestRecord.idempotency_key == idempotency_key,
        )
        return (await self._session.execute(stmt)).scalar_one_or_none()

    async def create_ingest_record(
        self,
        *,
        tenant_id: UUID,
        agent_id: UUID,
        idempotency_key: str,
        endpoint_type: str,
        payload_sha256: str,
        snapshot_id: UUID | None,
        response_summary: dict[str, Any],
        ttl_hours: int = 72,
    ) -> AgentIngestRecord:
        tid = self._require_tenant_id(tenant_id)
        now = datetime.now(UTC)
        row = AgentIngestRecord(
            tenant_id=tid,
            agent_id=agent_id,
            idempotency_key=idempotency_key,
            endpoint_type=endpoint_type,
            payload_sha256=payload_sha256,
            snapshot_id=snapshot_id,
            response_summary=dict(response_summary),
            expires_at=now + timedelta(hours=ttl_hours),
        )
        self._session.add(row)
        await self._session.flush()
        return row
