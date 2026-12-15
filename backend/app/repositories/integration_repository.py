from __future__ import annotations

from datetime import UTC, datetime
from uuid import UUID

from sqlalchemy import desc, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.integration import (
    FindingTicket,
    OutboundWebhook,
    OutboundWebhookDelivery,
    TenantApiKey,
    TenantIntegration,
    WebhookDeliveryStatus,
)
from app.repositories.base import TenantScopedRepository


class IntegrationRepository(TenantScopedRepository):
    """Tenant-scoped SQLAlchemy 2.0 repository for Jira/ServiceNow, API keys, and outbound webhooks."""

    def __init__(self, session: AsyncSession) -> None:
        super().__init__(session)

    # ------------------------------------------------------------------
    # Ticketing Integrations (Jira / ServiceNow)
    # ------------------------------------------------------------------
    async def list_integrations(self, *, tenant_id: UUID) -> list[TenantIntegration]:
        stmt = self._scoped_select(TenantIntegration, tenant_id).order_by(
            TenantIntegration.provider.asc()
        )
        return list((await self._session.execute(stmt)).scalars().all())

    async def get_integration_by_id(
        self, *, tenant_id: UUID, integration_id: UUID
    ) -> TenantIntegration | None:
        stmt = self._scoped_select(TenantIntegration, tenant_id).where(
            TenantIntegration.id == integration_id
        )
        return (await self._session.execute(stmt)).scalar_one_or_none()

    async def get_integration_by_provider(
        self, *, tenant_id: UUID, provider: str
    ) -> TenantIntegration | None:
        stmt = self._scoped_select(TenantIntegration, tenant_id).where(
            TenantIntegration.provider == provider.strip().lower()
        )
        return (await self._session.execute(stmt)).scalar_one_or_none()

    async def save_integration(self, integration: TenantIntegration) -> TenantIntegration:
        integration.updated_at = datetime.now(UTC)
        self._session.add(integration)
        await self._session.flush()
        return integration

    async def delete_integration(self, integration: TenantIntegration) -> None:
        await self._session.delete(integration)
        await self._session.flush()

    # ------------------------------------------------------------------
    # Finding Tickets
    # ------------------------------------------------------------------
    async def list_tickets_for_finding(
        self, *, tenant_id: UUID, finding_id: UUID
    ) -> list[FindingTicket]:
        stmt = (
            self._scoped_select(FindingTicket, tenant_id)
            .where(FindingTicket.finding_id == finding_id)
            .order_by(FindingTicket.created_at.desc())
        )
        return list((await self._session.execute(stmt)).scalars().all())

    async def get_ticket_by_finding_and_provider(
        self, *, tenant_id: UUID, finding_id: UUID, provider: str
    ) -> FindingTicket | None:
        stmt = self._scoped_select(FindingTicket, tenant_id).where(
            FindingTicket.finding_id == finding_id,
            FindingTicket.provider == provider.strip().lower(),
        )
        return (await self._session.execute(stmt)).scalar_one_or_none()

    async def get_ticket_by_external_key(
        self, *, tenant_id: UUID, provider: str, external_ticket_key: str
    ) -> FindingTicket | None:
        stmt = self._scoped_select(FindingTicket, tenant_id).where(
            FindingTicket.provider == provider.strip().lower(),
            FindingTicket.external_ticket_key == external_ticket_key.strip(),
        )
        return (await self._session.execute(stmt)).scalar_one_or_none()

    async def save_ticket(self, ticket: FindingTicket) -> FindingTicket:
        ticket.updated_at = datetime.now(UTC)
        self._session.add(ticket)
        await self._session.flush()
        return ticket

    # ------------------------------------------------------------------
    # Tenant API Keys
    # ------------------------------------------------------------------
    async def list_api_keys(self, *, tenant_id: UUID) -> list[TenantApiKey]:
        stmt = self._scoped_select(TenantApiKey, tenant_id).order_by(
            desc(TenantApiKey.created_at)
        )
        return list((await self._session.execute(stmt)).scalars().all())

    async def get_api_key_by_id(
        self, *, tenant_id: UUID, key_id: UUID
    ) -> TenantApiKey | None:
        stmt = self._scoped_select(TenantApiKey, tenant_id).where(TenantApiKey.id == key_id)
        return (await self._session.execute(stmt)).scalar_one_or_none()

    async def get_api_key_by_hash(self, *, key_hash: str) -> TenantApiKey | None:
        """Auth-lookup query (relies on ``app.auth_lookup = 'on'`` RLS context)."""
        stmt = select(TenantApiKey).where(TenantApiKey.key_hash == key_hash)
        return (await self._session.execute(stmt)).scalar_one_or_none()

    async def save_api_key(self, api_key: TenantApiKey) -> TenantApiKey:
        api_key.updated_at = datetime.now(UTC)
        self._session.add(api_key)
        await self._session.flush()
        return api_key

    # ------------------------------------------------------------------
    # Outbound Webhooks & Deliveries
    # ------------------------------------------------------------------
    async def list_webhooks(self, *, tenant_id: UUID) -> list[OutboundWebhook]:
        stmt = self._scoped_select(OutboundWebhook, tenant_id).order_by(
            desc(OutboundWebhook.created_at)
        )
        return list((await self._session.execute(stmt)).scalars().all())

    async def list_active_webhooks_for_event(
        self, *, tenant_id: UUID, event_type: str
    ) -> list[OutboundWebhook]:
        stmt = self._scoped_select(OutboundWebhook, tenant_id).where(
            OutboundWebhook.is_active.is_(True)
        )
        rows = list((await self._session.execute(stmt)).scalars().all())
        return [w for w in rows if event_type in (w.events or [])]

    async def get_webhook_by_id(
        self, *, tenant_id: UUID, webhook_id: UUID
    ) -> OutboundWebhook | None:
        stmt = self._scoped_select(OutboundWebhook, tenant_id).where(
            OutboundWebhook.id == webhook_id
        )
        return (await self._session.execute(stmt)).scalar_one_or_none()

    async def save_webhook(self, webhook: OutboundWebhook) -> OutboundWebhook:
        webhook.updated_at = datetime.now(UTC)
        self._session.add(webhook)
        await self._session.flush()
        return webhook

    async def delete_webhook(self, webhook: OutboundWebhook) -> None:
        await self._session.delete(webhook)
        await self._session.flush()

    async def list_deliveries_for_webhook(
        self,
        *,
        tenant_id: UUID,
        webhook_id: UUID,
        limit: int = 50,
    ) -> list[OutboundWebhookDelivery]:
        stmt = (
            self._scoped_select(OutboundWebhookDelivery, tenant_id)
            .where(OutboundWebhookDelivery.webhook_id == webhook_id)
            .order_by(desc(OutboundWebhookDelivery.created_at))
            .limit(limit)
        )
        return list((await self._session.execute(stmt)).scalars().all())

    async def get_delivery_by_id(
        self, *, tenant_id: UUID, webhook_id: UUID, delivery_id: UUID
    ) -> OutboundWebhookDelivery | None:
        stmt = self._scoped_select(OutboundWebhookDelivery, tenant_id).where(
            OutboundWebhookDelivery.webhook_id == webhook_id,
            OutboundWebhookDelivery.id == delivery_id,
        )
        return (await self._session.execute(stmt)).scalar_one_or_none()

    async def save_delivery(
        self, delivery: OutboundWebhookDelivery
    ) -> OutboundWebhookDelivery:
        delivery.updated_at = datetime.now(UTC)
        self._session.add(delivery)
        await self._session.flush()
        return delivery

    async def list_due_deliveries(
        self,
        *,
        tenant_id: UUID,
        now: datetime,
        limit: int = 50,
    ) -> list[tuple[OutboundWebhookDelivery, OutboundWebhook]]:
        tid = self._require_tenant_id(tenant_id)
        stmt = (
            select(OutboundWebhookDelivery, OutboundWebhook)
            .join(
                OutboundWebhook,
                (OutboundWebhook.id == OutboundWebhookDelivery.webhook_id)
                & (OutboundWebhook.tenant_id == OutboundWebhookDelivery.tenant_id),
            )
            .where(
                OutboundWebhookDelivery.tenant_id == tid,
                OutboundWebhook.is_active.is_(True),
                or_(
                    OutboundWebhookDelivery.status == WebhookDeliveryStatus.PENDING.value,
                    OutboundWebhookDelivery.status == WebhookDeliveryStatus.RETRYING.value,
                ),
                OutboundWebhookDelivery.next_attempt_at <= now,
            )
            .order_by(OutboundWebhookDelivery.next_attempt_at.asc())
            .limit(limit)
        )
        return list((await self._session.execute(stmt)).all())

    async def list_tenants_with_due_webhook_deliveries(self, *, now: datetime) -> list[UUID]:
        """Cross-tenant discovery used by internal scheduler Phase 6."""
        stmt = (
            select(OutboundWebhookDelivery.tenant_id)
            .where(
                or_(
                    OutboundWebhookDelivery.status == WebhookDeliveryStatus.PENDING.value,
                    OutboundWebhookDelivery.status == WebhookDeliveryStatus.RETRYING.value,
                ),
                OutboundWebhookDelivery.next_attempt_at <= now,
            )
            .distinct()
        )
        return list((await self._session.execute(stmt)).scalars().all())
