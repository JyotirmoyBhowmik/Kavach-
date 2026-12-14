from __future__ import annotations

from uuid import UUID

from fastapi import APIRouter, Depends, Query, Request, Response, status
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.database import get_tenant_db_session
from app.core.errors import ErrorEnvelope
from app.core.etag import apply_etag_or_304
from app.core.rate_limit import rate_limit_tenant
from app.core.security import Principal, get_current_principal
from app.repositories.audit_repository import AuditRepository
from app.repositories.notification_repository import NotificationRepository
from app.repositories.session_repository import SessionRepository
from app.schemas.mobile import (
    NotificationPreferencesResponse,
    NotificationPreferencesUpdateRequest,
    PushTokenDeleteResponse,
    PushTokenListResponse,
    PushTokenRegisterRequest,
    PushTokenResponse,
)
from app.services.notification_service import NotificationService

notifications_v1_router = APIRouter(prefix="/notifications", tags=["notifications"])


def get_notification_service(
    session: AsyncSession = Depends(get_tenant_db_session),
) -> NotificationService:
    return NotificationService(
        notification_repo=NotificationRepository(session),
        session_repo=SessionRepository(session),
        audit_repo=AuditRepository(session),
    )


@notifications_v1_router.get(
    "/push-tokens",
    response_model=PushTokenListResponse,
    dependencies=[Depends(rate_limit_tenant("notifications_read"))],
    responses={
        304: {"description": "Not Modified (ETag matched If-None-Match)"},
        401: {"model": ErrorEnvelope},
    },
    summary="List registered push notification tokens for the authenticated user",
)
async def list_push_tokens(
    request: Request,
    response: Response,
    active_only: bool = Query(default=True),
    principal: Principal = Depends(get_current_principal),
    service: NotificationService = Depends(get_notification_service),
) -> PushTokenListResponse | Response:
    result = await service.list_push_tokens(
        principal=principal,
        active_only=active_only,
    )
    return apply_etag_or_304(request, response, result)


@notifications_v1_router.post(
    "/push-tokens",
    response_model=PushTokenResponse,
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(rate_limit_tenant("notifications_write"))],
    responses={
        401: {"model": ErrorEnvelope},
        404: {"model": ErrorEnvelope},
        422: {"model": ErrorEnvelope},
    },
    summary="Register or refresh a mobile/web push notification token (storage only; no sending yet)",
)
async def register_push_token(
    payload: PushTokenRegisterRequest,
    request: Request,
    principal: Principal = Depends(get_current_principal),
    session: AsyncSession = Depends(get_tenant_db_session),
    service: NotificationService = Depends(get_notification_service),
) -> PushTokenResponse:
    client_ip = request.client.host if request.client else None
    result = await service.register_push_token(
        payload=payload,
        principal=principal,
        ip_address=client_ip,
    )
    await session.commit()
    return result


@notifications_v1_router.delete(
    "/push-tokens/{token_id}",
    response_model=PushTokenDeleteResponse,
    dependencies=[Depends(rate_limit_tenant("notifications_write"))],
    responses={
        401: {"model": ErrorEnvelope},
        403: {"model": ErrorEnvelope},
        404: {"model": ErrorEnvelope},
    },
    summary="Remove a registered push notification token",
)
async def delete_push_token(
    token_id: UUID,
    request: Request,
    principal: Principal = Depends(get_current_principal),
    session: AsyncSession = Depends(get_tenant_db_session),
    service: NotificationService = Depends(get_notification_service),
) -> PushTokenDeleteResponse:
    client_ip = request.client.host if request.client else None
    try:
        result = await service.delete_push_token(
            token_id=token_id,
            principal=principal,
            ip_address=client_ip,
        )
        await session.commit()
        return result
    except Exception:
        await session.commit()
        raise


@notifications_v1_router.get(
    "/preferences",
    response_model=NotificationPreferencesResponse,
    dependencies=[Depends(rate_limit_tenant("notifications_read"))],
    responses={
        304: {"description": "Not Modified (ETag matched If-None-Match)"},
        401: {"model": ErrorEnvelope},
    },
    summary="Retrieve notification preferences for the authenticated user",
)
async def get_notification_preferences(
    request: Request,
    response: Response,
    principal: Principal = Depends(get_current_principal),
    session: AsyncSession = Depends(get_tenant_db_session),
    service: NotificationService = Depends(get_notification_service),
) -> NotificationPreferencesResponse | Response:
    result = await service.get_preferences(principal=principal)
    await session.commit()
    return apply_etag_or_304(request, response, result)


@notifications_v1_router.patch(
    "/preferences",
    response_model=NotificationPreferencesResponse,
    dependencies=[Depends(rate_limit_tenant("notifications_write"))],
    responses={
        401: {"model": ErrorEnvelope},
        422: {"model": ErrorEnvelope},
    },
    summary="Update notification channels, alert filters, digest cadence, and quiet hours",
)
async def update_notification_preferences(
    payload: NotificationPreferencesUpdateRequest,
    request: Request,
    principal: Principal = Depends(get_current_principal),
    session: AsyncSession = Depends(get_tenant_db_session),
    service: NotificationService = Depends(get_notification_service),
) -> NotificationPreferencesResponse:
    client_ip = request.client.host if request.client else None
    result = await service.update_preferences(
        payload=payload,
        principal=principal,
        ip_address=client_ip,
    )
    await session.commit()
    return result
