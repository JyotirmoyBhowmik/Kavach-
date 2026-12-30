from __future__ import annotations

from uuid import UUID

from fastapi import APIRouter, Depends, Query, Request, Response, status
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import get_settings
from app.core.database import get_tenant_db_session
from app.core.encryption import CredentialEncryptionService
from app.core.errors import ErrorEnvelope
from app.core.rate_limit import rate_limit_tenant
from app.core.security import Principal, Role, require_role
from app.models.integration import TicketingProvider
from app.repositories.audit_repository import AuditRepository
from app.repositories.finding_repository import FindingRepository
from app.repositories.integration_repository import IntegrationRepository
from app.schemas.integration import (
    ApiKeyCreatedResponse,
    ApiKeyCreateRequest,
    ApiKeyListResponse,
    ApiKeyResponse,
    ApiKeyUpdateRequest,
    FindingTicketCreateRequest,
    FindingTicketListResponse,
    FindingTicketResponse,
    OutboundWebhookCreatedResponse,
    OutboundWebhookCreateRequest,
    OutboundWebhookDeliveryListResponse,
    OutboundWebhookDeliveryResponse,
    OutboundWebhookListResponse,
    OutboundWebhookResponse,
    OutboundWebhookUpdateRequest,
    TicketingIntegrationListResponse,
    TicketingIntegrationResponse,
    TicketingIntegrationUpsertRequest,
)
from app.services.api_key_service import ApiKeyService
from app.services.outbound_webhook_service import OutboundWebhookService
from app.services.ticketing_service import TicketingIntegrationService

integrations_v1_router = APIRouter(prefix="/integrations", tags=["integrations"])


def get_api_key_service(
    session: AsyncSession = Depends(get_tenant_db_session),
) -> ApiKeyService:
    return ApiKeyService(
        integration_repo=IntegrationRepository(session),
        audit_repo=AuditRepository(session),
    )


def get_outbound_webhook_service(
    session: AsyncSession = Depends(get_tenant_db_session),
) -> OutboundWebhookService:
    settings = get_settings()
    return OutboundWebhookService(
        integration_repo=IntegrationRepository(session),
        audit_repo=AuditRepository(session),
        settings=settings,
        encryption_service=CredentialEncryptionService.from_settings(settings),
    )


def get_ticketing_service(
    session: AsyncSession = Depends(get_tenant_db_session),
) -> TicketingIntegrationService:
    settings = get_settings()
    integration_repo = IntegrationRepository(session)
    audit_repo = AuditRepository(session)
    enc = CredentialEncryptionService.from_settings(settings)
    webhook_service = OutboundWebhookService(
        integration_repo=integration_repo,
        audit_repo=audit_repo,
        settings=settings,
        encryption_service=enc,
    )
    return TicketingIntegrationService(
        integration_repo=integration_repo,
        finding_repo=FindingRepository(session),
        audit_repo=audit_repo,
        settings=settings,
        encryption_service=enc,
        outbound_webhook_service=webhook_service,
    )


# ------------------------------------------------------------------
# Jira & ServiceNow Ticketing Integrations
# ------------------------------------------------------------------
@integrations_v1_router.get(
    "/ticketing",
    response_model=TicketingIntegrationListResponse,
    dependencies=[Depends(rate_limit_tenant("integrations_read"))],
    responses={401: {"model": ErrorEnvelope}, 403: {"model": ErrorEnvelope}},
    summary="List configured Jira and ServiceNow integrations (secrets are never returned)",
)
async def list_ticketing_integrations(
    principal: Principal = Depends(
        require_role(Role.TENANT_ADMIN, Role.AUDITOR, required_scopes=("integrations:read",))
    ),
    service: TicketingIntegrationService = Depends(get_ticketing_service),
) -> TicketingIntegrationListResponse:
    return await service.list_integrations(principal=principal)


@integrations_v1_router.put(
    "/ticketing/{provider}",
    response_model=TicketingIntegrationResponse,
    dependencies=[Depends(rate_limit_tenant("integrations_write"))],
    responses={
        401: {"model": ErrorEnvelope},
        403: {"model": ErrorEnvelope},
        422: {"model": ErrorEnvelope},
    },
    summary="Configure or update Jira / ServiceNow integration (encrypts secrets at rest)",
)
async def upsert_ticketing_integration(
    provider: TicketingProvider,
    payload: TicketingIntegrationUpsertRequest,
    request: Request,
    response: Response,
    principal: Principal = Depends(
        require_role(Role.TENANT_ADMIN, required_scopes=("integrations:write",))
    ),
    session: AsyncSession = Depends(get_tenant_db_session),
    service: TicketingIntegrationService = Depends(get_ticketing_service),
) -> TicketingIntegrationResponse:
    client_ip = request.client.host if request.client else None
    try:
        result = await service.upsert_integration(
            provider=provider,
            payload=payload,
            principal=principal,
            ip_address=client_ip,
        )
        await session.commit()
        response.headers["Cache-Control"] = "no-store"
        response.headers["Pragma"] = "no-cache"
        return result
    except Exception:
        await session.commit()
        raise


@integrations_v1_router.patch(
    "/api-keys/{key_id}",
    response_model=ApiKeyResponse,
    dependencies=[Depends(rate_limit_tenant("integrations_write"))],
    responses={
        401: {"model": ErrorEnvelope},
        403: {"model": ErrorEnvelope},
        404: {"model": ErrorEnvelope},
        409: {"model": ErrorEnvelope},
        422: {"model": ErrorEnvelope},
    },
    summary="Update automation API key name, role, description, or scopes",
)
async def update_api_key(
    key_id: UUID,
    payload: ApiKeyUpdateRequest,
    request: Request,
    principal: Principal = Depends(
        require_role(Role.TENANT_ADMIN, required_scopes=("integrations:write",))
    ),
    session: AsyncSession = Depends(get_tenant_db_session),
    service: ApiKeyService = Depends(get_api_key_service),
) -> ApiKeyResponse:
    client_ip = request.client.host if request.client else None
    try:
        result = await service.update_api_key(
            key_id=key_id,
            payload=payload,
            principal=principal,
            ip_address=client_ip,
        )
        await session.commit()
        return result
    except Exception:
        await session.commit()
        raise


@integrations_v1_router.delete(
    "/ticketing/{provider}",
    status_code=status.HTTP_204_NO_CONTENT,
    dependencies=[Depends(rate_limit_tenant("integrations_write"))],
    responses={
        401: {"model": ErrorEnvelope},
        403: {"model": ErrorEnvelope},
        404: {"model": ErrorEnvelope},
    },
    summary="Remove a configured Jira or ServiceNow integration",
)
async def delete_ticketing_integration(
    provider: TicketingProvider,
    request: Request,
    principal: Principal = Depends(
        require_role(Role.TENANT_ADMIN, required_scopes=("integrations:write",))
    ),
    session: AsyncSession = Depends(get_tenant_db_session),
    service: TicketingIntegrationService = Depends(get_ticketing_service),
) -> Response:
    client_ip = request.client.host if request.client else None
    await service.delete_integration(
        provider=provider,
        principal=principal,
        ip_address=client_ip,
    )
    await session.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@integrations_v1_router.get(
    "/findings/{finding_id}/tickets",
    response_model=FindingTicketListResponse,
    dependencies=[Depends(rate_limit_tenant("findings_read"))],
    responses={
        401: {"model": ErrorEnvelope},
        403: {"model": ErrorEnvelope},
        404: {"model": ErrorEnvelope},
    },
    summary="List Jira and ServiceNow tickets linked to a finding",
)
async def list_finding_tickets(
    finding_id: UUID,
    principal: Principal = Depends(
        require_role(
            Role.TENANT_ADMIN,
            Role.ANALYST,
            Role.REMEDIATOR,
            Role.AUDITOR,
            required_scopes=("findings:read",),
        )
    ),
    service: TicketingIntegrationService = Depends(get_ticketing_service),
) -> FindingTicketListResponse:
    return await service.list_tickets_for_finding(finding_id=finding_id, principal=principal)


@integrations_v1_router.post(
    "/findings/{finding_id}/tickets",
    response_model=FindingTicketResponse,
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(rate_limit_tenant("findings_write"))],
    responses={
        401: {"model": ErrorEnvelope},
        403: {"model": ErrorEnvelope},
        404: {"model": ErrorEnvelope},
        409: {"model": ErrorEnvelope},
        422: {"model": ErrorEnvelope},
    },
    summary="Create a linked Jira issue or ServiceNow ticket from a finding",
)
async def create_finding_ticket(
    finding_id: UUID,
    payload: FindingTicketCreateRequest,
    request: Request,
    principal: Principal = Depends(
        require_role(
            Role.TENANT_ADMIN,
            Role.ANALYST,
            Role.REMEDIATOR,
            required_scopes=("tickets:write", "findings:write"),
        )
    ),
    session: AsyncSession = Depends(get_tenant_db_session),
    service: TicketingIntegrationService = Depends(get_ticketing_service),
) -> FindingTicketResponse:
    client_ip = request.client.host if request.client else None
    result = await service.create_ticket_for_finding(
        finding_id=finding_id,
        payload=payload,
        principal=principal,
        ip_address=client_ip,
    )
    await session.commit()
    return result


# ------------------------------------------------------------------
# Automation API Keys
# ------------------------------------------------------------------
@integrations_v1_router.get(
    "/api-keys",
    response_model=ApiKeyListResponse,
    dependencies=[Depends(rate_limit_tenant("integrations_read"))],
    responses={401: {"model": ErrorEnvelope}, 403: {"model": ErrorEnvelope}},
    summary="List scoped automation API keys (key hashes and plaintext secrets are never exposed)",
)
async def list_api_keys(
    principal: Principal = Depends(
        require_role(Role.TENANT_ADMIN, Role.AUDITOR, required_scopes=("integrations:read",))
    ),
    service: ApiKeyService = Depends(get_api_key_service),
) -> ApiKeyListResponse:
    return await service.list_api_keys(principal=principal)


@integrations_v1_router.post(
    "/api-keys",
    response_model=ApiKeyCreatedResponse,
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(rate_limit_tenant("integrations_write"))],
    responses={
        401: {"model": ErrorEnvelope},
        403: {"model": ErrorEnvelope},
        422: {"model": ErrorEnvelope},
    },
    summary="Create a scoped automation API key (plaintext key returned once)",
)
async def create_api_key(
    payload: ApiKeyCreateRequest,
    request: Request,
    response: Response,
    principal: Principal = Depends(
        require_role(Role.TENANT_ADMIN, required_scopes=("integrations:write",))
    ),
    session: AsyncSession = Depends(get_tenant_db_session),
    service: ApiKeyService = Depends(get_api_key_service),
) -> ApiKeyCreatedResponse:
    client_ip = request.client.host if request.client else None
    try:
        result = await service.create_api_key(
            payload=payload,
            principal=principal,
            ip_address=client_ip,
        )
        await session.commit()
        response.headers["Cache-Control"] = "no-store"
        response.headers["Pragma"] = "no-cache"
        return result
    except Exception:
        await session.commit()
        raise


@integrations_v1_router.post(
    "/api-keys/{key_id}/revoke",
    response_model=ApiKeyResponse,
    dependencies=[Depends(rate_limit_tenant("integrations_write"))],
    responses={
        401: {"model": ErrorEnvelope},
        403: {"model": ErrorEnvelope},
        404: {"model": ErrorEnvelope},
        409: {"model": ErrorEnvelope},
    },
    summary="Revoke an automation API key immediately",
)
async def revoke_api_key(
    key_id: UUID,
    request: Request,
    principal: Principal = Depends(
        require_role(Role.TENANT_ADMIN, required_scopes=("integrations:write",))
    ),
    session: AsyncSession = Depends(get_tenant_db_session),
    service: ApiKeyService = Depends(get_api_key_service),
) -> ApiKeyResponse:
    client_ip = request.client.host if request.client else None
    try:
        result = await service.revoke_api_key(
            key_id=key_id,
            principal=principal,
            ip_address=client_ip,
        )
        await session.commit()
        return result
    except Exception:
        await session.commit()
        raise


# ------------------------------------------------------------------
# Outbound HMAC Webhooks & Retries
# ------------------------------------------------------------------
@integrations_v1_router.get(
    "/webhooks",
    response_model=OutboundWebhookListResponse,
    dependencies=[Depends(rate_limit_tenant("integrations_read"))],
    responses={401: {"model": ErrorEnvelope}, 403: {"model": ErrorEnvelope}},
    summary="List tenant outbound webhooks (signing secrets are encrypted at rest and never returned)",
)
async def list_outbound_webhooks(
    principal: Principal = Depends(
        require_role(Role.TENANT_ADMIN, Role.AUDITOR, required_scopes=("integrations:read",))
    ),
    service: OutboundWebhookService = Depends(get_outbound_webhook_service),
) -> OutboundWebhookListResponse:
    return await service.list_webhooks(principal=principal)


@integrations_v1_router.post(
    "/webhooks",
    response_model=OutboundWebhookCreatedResponse,
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(rate_limit_tenant("integrations_write"))],
    responses={
        401: {"model": ErrorEnvelope},
        403: {"model": ErrorEnvelope},
        422: {"model": ErrorEnvelope},
    },
    summary="Create an SSRF-validated outbound HMAC-SHA256 webhook subscription",
)
async def create_outbound_webhook(
    payload: OutboundWebhookCreateRequest,
    request: Request,
    response: Response,
    principal: Principal = Depends(
        require_role(Role.TENANT_ADMIN, required_scopes=("integrations:write",))
    ),
    session: AsyncSession = Depends(get_tenant_db_session),
    service: OutboundWebhookService = Depends(get_outbound_webhook_service),
) -> OutboundWebhookCreatedResponse:
    client_ip = request.client.host if request.client else None
    try:
        result = await service.create_webhook(
            payload=payload,
            principal=principal,
            ip_address=client_ip,
        )
        await session.commit()
        response.headers["Cache-Control"] = "no-store"
        response.headers["Pragma"] = "no-cache"
        return result
    except Exception:
        await session.commit()
        raise


@integrations_v1_router.patch(
    "/webhooks/{webhook_id}",
    response_model=OutboundWebhookCreatedResponse | OutboundWebhookResponse,
    dependencies=[Depends(rate_limit_tenant("integrations_write"))],
    summary="Update or rotate signing secret for an outbound webhook",
)
async def update_outbound_webhook(
    webhook_id: UUID,
    payload: OutboundWebhookUpdateRequest,
    request: Request,
    response: Response,
    principal: Principal = Depends(
        require_role(Role.TENANT_ADMIN, required_scopes=("integrations:write",))
    ),
    session: AsyncSession = Depends(get_tenant_db_session),
    service: OutboundWebhookService = Depends(get_outbound_webhook_service),
) -> OutboundWebhookCreatedResponse | OutboundWebhookResponse:
    client_ip = request.client.host if request.client else None
    try:
        result = await service.update_webhook(
            webhook_id=webhook_id,
            payload=payload,
            principal=principal,
            ip_address=client_ip,
        )
        await session.commit()
        response.headers["Cache-Control"] = "no-store"
        response.headers["Pragma"] = "no-cache"
        return result
    except Exception:
        await session.commit()
        raise


@integrations_v1_router.delete(
    "/webhooks/{webhook_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    dependencies=[Depends(rate_limit_tenant("integrations_write"))],
    summary="Delete an outbound webhook subscription",
)
async def delete_outbound_webhook(
    webhook_id: UUID,
    request: Request,
    principal: Principal = Depends(
        require_role(Role.TENANT_ADMIN, required_scopes=("integrations:write",))
    ),
    session: AsyncSession = Depends(get_tenant_db_session),
    service: OutboundWebhookService = Depends(get_outbound_webhook_service),
) -> Response:
    client_ip = request.client.host if request.client else None
    await service.delete_webhook(
        webhook_id=webhook_id,
        principal=principal,
        ip_address=client_ip,
    )
    await session.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@integrations_v1_router.get(
    "/webhooks/{webhook_id}/deliveries",
    response_model=OutboundWebhookDeliveryListResponse,
    dependencies=[Depends(rate_limit_tenant("integrations_read"))],
    summary="Inspect recent delivery attempts and retry states for an outbound webhook",
)
async def list_outbound_webhook_deliveries(
    webhook_id: UUID,
    limit: int = Query(default=50, ge=1, le=200),
    principal: Principal = Depends(
        require_role(Role.TENANT_ADMIN, Role.AUDITOR, required_scopes=("integrations:read",))
    ),
    service: OutboundWebhookService = Depends(get_outbound_webhook_service),
) -> OutboundWebhookDeliveryListResponse:
    return await service.list_deliveries(
        webhook_id=webhook_id,
        principal=principal,
        limit=limit,
    )


@integrations_v1_router.post(
    "/webhooks/{webhook_id}/test",
    response_model=OutboundWebhookDeliveryResponse,
    dependencies=[Depends(rate_limit_tenant("integrations_write"))],
    summary="Dispatch a signed test delivery event to an outbound webhook",
)
async def test_outbound_webhook(
    webhook_id: UUID,
    request: Request,
    principal: Principal = Depends(
        require_role(Role.TENANT_ADMIN, required_scopes=("integrations:write",))
    ),
    session: AsyncSession = Depends(get_tenant_db_session),
    service: OutboundWebhookService = Depends(get_outbound_webhook_service),
) -> OutboundWebhookDeliveryResponse:
    client_ip = request.client.host if request.client else None
    result = await service.trigger_test_delivery(
        webhook_id=webhook_id,
        principal=principal,
        ip_address=client_ip,
    )
    await session.commit()
    return result


@integrations_v1_router.post(
    "/webhooks/{webhook_id}/deliveries/{delivery_id}/retry",
    response_model=OutboundWebhookDeliveryResponse,
    dependencies=[Depends(rate_limit_tenant("integrations_write"))],
    summary="Manually retry a failed or dead-lettered outbound webhook delivery",
)
async def retry_outbound_webhook_delivery(
    webhook_id: UUID,
    delivery_id: UUID,
    request: Request,
    principal: Principal = Depends(
        require_role(Role.TENANT_ADMIN, required_scopes=("integrations:write",))
    ),
    session: AsyncSession = Depends(get_tenant_db_session),
    service: OutboundWebhookService = Depends(get_outbound_webhook_service),
) -> OutboundWebhookDeliveryResponse:
    client_ip = request.client.host if request.client else None
    result = await service.retry_single_delivery(
        webhook_id=webhook_id,
        delivery_id=delivery_id,
        principal=principal,
        ip_address=client_ip,
    )
    await session.commit()
    return result
