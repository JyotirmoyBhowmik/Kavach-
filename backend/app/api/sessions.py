from __future__ import annotations

from uuid import UUID

from fastapi import APIRouter, Body, Depends, Query, Request, Response
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.database import get_tenant_db_session
from app.core.errors import ErrorEnvelope
from app.core.etag import apply_etag_or_304
from app.core.rate_limit import rate_limit_tenant
from app.core.security import Principal, Role, require_role
from app.repositories.audit_repository import AuditRepository
from app.repositories.auth_repository import AuthRepository
from app.repositories.notification_repository import NotificationRepository
from app.repositories.session_repository import SessionRepository
from app.schemas.mobile import (
    DeviceSessionListResponse,
    RevokeOtherSessionsRequest,
    RevokeOtherSessionsResponse,
    RevokeSessionResponse,
)
from app.services.session_service import SessionService

sessions_v1_router = APIRouter(prefix="/sessions", tags=["sessions"])


def get_session_service(
    session: AsyncSession = Depends(get_tenant_db_session),
) -> SessionService:
    return SessionService(
        session_repo=SessionRepository(session),
        auth_repo=AuthRepository(session),
        notification_repo=NotificationRepository(session),
        audit_repo=AuditRepository(session),
    )


_SESSION_ROLES = (
    Role.TENANT_ADMIN,
    Role.ANALYST,
    Role.REMEDIATOR,
    Role.AUDITOR,
    Role.EXECUTIVE,
)


@sessions_v1_router.get(
    "",
    response_model=DeviceSessionListResponse,
    dependencies=[Depends(rate_limit_tenant("sessions_read"))],
    responses={
        304: {"description": "Not Modified (ETag matched If-None-Match)"},
        400: {"model": ErrorEnvelope, "description": "Malformed pagination cursor"},
        401: {"model": ErrorEnvelope},
        403: {"model": ErrorEnvelope},
    },
    summary="List active or historical web and mobile device sessions",
)
async def list_sessions(
    request: Request,
    response: Response,
    user_id: UUID | None = Query(default=None),
    active_only: bool = Query(default=True),
    cursor: str | None = Query(default=None, max_length=512),
    limit: int = Query(default=20, ge=1, le=100),
    principal: Principal = Depends(
        require_role(*_SESSION_ROLES, required_scopes=("sessions:read",))
    ),
    service: SessionService = Depends(get_session_service),
) -> DeviceSessionListResponse | Response:
    result = await service.list_sessions(
        principal=principal,
        user_id=user_id,
        active_only=active_only,
        cursor=cursor,
        limit=limit,
    )
    return apply_etag_or_304(request, response, result)


@sessions_v1_router.delete(
    "/{session_id}",
    response_model=RevokeSessionResponse,
    dependencies=[Depends(rate_limit_tenant("sessions_write"))],
    responses={
        401: {"model": ErrorEnvelope},
        403: {"model": ErrorEnvelope},
        404: {"model": ErrorEnvelope},
    },
    summary="Revoke a single device session, its refresh token family, and linked push tokens",
)
async def revoke_session(
    session_id: UUID,
    request: Request,
    principal: Principal = Depends(
        require_role(*_SESSION_ROLES, required_scopes=("sessions:write",))
    ),
    session: AsyncSession = Depends(get_tenant_db_session),
    service: SessionService = Depends(get_session_service),
) -> RevokeSessionResponse:
    client_ip = request.client.host if request.client else None
    try:
        result = await service.revoke_session(
            session_id=session_id,
            principal=principal,
            ip_address=client_ip,
        )
        await session.commit()
        return result
    except Exception:
        await session.commit()
        raise


@sessions_v1_router.post(
    "/revoke-others",
    response_model=RevokeOtherSessionsResponse,
    dependencies=[Depends(rate_limit_tenant("sessions_write"))],
    responses={
        401: {"model": ErrorEnvelope},
        404: {"model": ErrorEnvelope},
    },
    summary="Revoke all other active device sessions for the authenticated user",
)
async def revoke_other_sessions(
    request: Request,
    payload: RevokeOtherSessionsRequest | None = Body(default=None),
    principal: Principal = Depends(
        require_role(*_SESSION_ROLES, required_scopes=("sessions:write",))
    ),
    session: AsyncSession = Depends(get_tenant_db_session),
    service: SessionService = Depends(get_session_service),
) -> RevokeOtherSessionsResponse:
    client_ip = request.client.host if request.client else None
    keep_session_id = payload.keep_session_id if payload is not None else None
    result = await service.revoke_other_sessions(
        principal=principal,
        keep_session_id=keep_session_id,
        ip_address=client_ip,
    )
    await session.commit()
    return result
