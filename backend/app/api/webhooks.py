from __future__ import annotations

from collections.abc import AsyncGenerator
from uuid import UUID

from fastapi import APIRouter, Depends, Header, Request, status
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import Settings, get_settings
from app.core.database import get_session_factory, set_rls_context
from app.core.encryption import CredentialEncryptionService
from app.core.errors import ConnectorError, ErrorCode, ErrorEnvelope
from app.repositories.audit_repository import AuditRepository
from app.repositories.connector_repository import ConnectorRepository
from app.repositories.iam_repository import IamRepository
from app.schemas.connector import AwsInspectorWebhookResponse, GenericWebhookResponse
from app.services.connector_service import ConnectorService

MAX_WEBHOOK_BODY_BYTES: int = 256 * 1024  # 256 KiB ceiling per EventBridge finding delivery
MAX_GENERIC_WEBHOOK_BODY_BYTES: int = 512 * 1024  # 512 KiB ceiling per generic signed webhook batch

webhooks_v1_router = APIRouter(prefix="/webhooks", tags=["webhooks"])


async def get_webhook_db_session(tenant_id: UUID) -> AsyncGenerator[AsyncSession, None]:
    """Bind PostgreSQL transaction-local RLS strictly to the path ``tenant_id`` before any query."""
    session_factory = get_session_factory()
    async with session_factory() as session:
        await set_rls_context(
            session,
            tenant_id=tenant_id,
            bypass_rls=False,
            auth_lookup=False,
        )
        yield session


def get_webhook_connector_service(
    session: AsyncSession = Depends(get_webhook_db_session),
    settings: Settings = Depends(get_settings),
) -> ConnectorService:
    return ConnectorService(
        connector_repo=ConnectorRepository(session),
        iam_repo=IamRepository(session),
        audit_repo=AuditRepository(session),
        encryption_service=CredentialEncryptionService.from_settings(settings),
        time_budget_seconds=settings.connector_time_budget_seconds,
    )


@webhooks_v1_router.post(
    "/aws-inspector/{tenant_id}/{connector_id}",
    response_model=AwsInspectorWebhookResponse,
    status_code=status.HTTP_202_ACCEPTED,
    responses={
        400: {"model": ErrorEnvelope},
        401: {"model": ErrorEnvelope},
        403: {"model": ErrorEnvelope},
        404: {"model": ErrorEnvelope},
        409: {"model": ErrorEnvelope},
        413: {"model": ErrorEnvelope},
    },
    summary="Ingest a signed AWS EventBridge Inspector2 Finding push event",
    description=(
        "Accepts EventBridge ``Inspector2 Finding`` events signed with HMAC-SHA256 using the "
        "connector's encrypted ``webhook_secret``. Required headers: ``X-Kavach-Timestamp`` "
        "(Unix epoch seconds, ±300s replay window) and ``X-Kavach-Signature`` "
        "(``sha256=<hex(HMAC_SHA256(secret, f'{timestamp}.{raw_body}'))>``). "
        "Note: Because AWS EventBridge API Destinations natively support API Key/Basic/OAuth headers "
        "rather than dynamic HMAC body signing, route the EventBridge Rule through a lightweight "
        "signing Lambda forwarder (or EventBridge Pipe) to compute ``X-Kavach-Timestamp`` and "
        "``X-Kavach-Signature`` before POSTing to this endpoint."
    ),
)
async def ingest_aws_inspector_eventbridge_webhook(
    tenant_id: UUID,
    connector_id: UUID,
    request: Request,
    x_kavach_timestamp: str | None = Header(default=None, alias="X-Kavach-Timestamp"),
    x_kavach_signature: str | None = Header(default=None, alias="X-Kavach-Signature"),
    session: AsyncSession = Depends(get_webhook_db_session),
    service: ConnectorService = Depends(get_webhook_connector_service),
) -> AwsInspectorWebhookResponse:
    raw_body = await request.body()
    if len(raw_body) > MAX_WEBHOOK_BODY_BYTES:
        raise ConnectorError(
            f"Webhook payload exceeds maximum allowed size of {MAX_WEBHOOK_BODY_BYTES} bytes.",
            code=ErrorCode.VALIDATION_ERROR,
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
        )

    client_ip = request.client.host if request.client else None
    result = await service.ingest_aws_inspector_webhook(
        tenant_id=tenant_id,
        connector_id=connector_id,
        raw_body=raw_body,
        timestamp_header=x_kavach_timestamp,
        signature_header=x_kavach_signature,
        ip_address=client_ip,
    )
    await session.commit()
    return result


@webhooks_v1_router.post(
    "/generic/{tenant_id}/{connector_id}",
    response_model=GenericWebhookResponse,
    status_code=status.HTTP_202_ACCEPTED,
    responses={
        400: {"model": ErrorEnvelope},
        401: {"model": ErrorEnvelope},
        403: {"model": ErrorEnvelope},
        404: {"model": ErrorEnvelope},
        409: {"model": ErrorEnvelope},
        413: {"model": ErrorEnvelope},
    },
    summary="Ingest a signed generic connector webhook payload (single finding or batch)",
    description=(
        "Accepts JSON finding payloads signed with HMAC-SHA256 using the generic connector's "
        "encrypted ``webhook_secret``. Required headers: ``X-Kavach-Timestamp`` (Unix epoch seconds, "
        "±300s replay window) and ``X-Kavach-Signature`` "
        "(``sha256=<hex(HMAC_SHA256(secret, f'{timestamp}.{raw_body}'))>``)."
    ),
)
async def ingest_generic_connector_webhook(
    tenant_id: UUID,
    connector_id: UUID,
    request: Request,
    x_kavach_timestamp: str | None = Header(default=None, alias="X-Kavach-Timestamp"),
    x_kavach_signature: str | None = Header(default=None, alias="X-Kavach-Signature"),
    session: AsyncSession = Depends(get_webhook_db_session),
    service: ConnectorService = Depends(get_webhook_connector_service),
) -> GenericWebhookResponse:
    raw_body = await request.body()
    if len(raw_body) > MAX_GENERIC_WEBHOOK_BODY_BYTES:
        raise ConnectorError(
            f"Webhook payload exceeds maximum allowed size of {MAX_GENERIC_WEBHOOK_BODY_BYTES} bytes.",
            code=ErrorCode.VALIDATION_ERROR,
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
        )

    client_ip = request.client.host if request.client else None
    result = await service.ingest_generic_webhook(
        tenant_id=tenant_id,
        connector_id=connector_id,
        raw_body=raw_body,
        timestamp_header=x_kavach_timestamp,
        signature_header=x_kavach_signature,
        ip_address=client_ip,
    )
    await session.commit()
    return result

