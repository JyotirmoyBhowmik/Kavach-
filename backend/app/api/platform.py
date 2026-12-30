from __future__ import annotations

from uuid import UUID

from fastapi import APIRouter, Depends, Query, Request
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import Settings, get_settings
from app.core.database import get_platform_db_session
from app.core.errors import AuthorizationError, ErrorEnvelope
from app.core.rate_limit import extract_client_ip, rate_limit_tenant
from app.core.security import Principal, Role, require_role
from app.repositories.audit_repository import AuditRepository
from app.repositories.platform_repository import PlatformRepository
from app.schemas.platform import (
    ActAsExitResponse,
    ActAsSessionResponse,
    ActAsStartRequest,
    ActAsStatusResponse,
    PlatformAlertAckResponse,
    PlatformAlertListResponse,
    PlatformAuditLogListResponse,
    PlatformTenantCountsResponse,
    PlatformTenantHealthResponse,
    PlatformTenantListResponse,
    TenantReactivateRequest,
    TenantSuspendRequest,
)
from app.services.platform_console_service import PlatformConsoleService

platform_v1_router = APIRouter(prefix="/platform", tags=["platform"])


def _require_human_platform_admin(
    principal: Principal = Depends(require_role(Role.PLATFORM_ADMIN, required_scopes=())),
) -> Principal:
    if principal.api_key_id is not None:
        raise AuthorizationError("Platform console endpoints do not accept API keys.")
    return principal


def get_platform_console_service(
    session: AsyncSession = Depends(get_platform_db_session),
    settings: Settings = Depends(get_settings),
) -> PlatformConsoleService:
    return PlatformConsoleService(
        platform_repo=PlatformRepository(session),
        audit_repo=AuditRepository(session),
        settings=settings,
    )


@platform_v1_router.get(
    "/tenants",
    response_model=PlatformTenantListResponse,
    dependencies=[Depends(rate_limit_tenant("platform_tenants_read"))],
    responses={401: {"model": ErrorEnvelope}, 403: {"model": ErrorEnvelope}},
    summary="List all tenants with user, asset, agent, and open finding counts (platform_admin only)",
)
async def list_platform_tenants(
    principal: Principal = Depends(_require_human_platform_admin),
    service: PlatformConsoleService = Depends(get_platform_console_service),
) -> PlatformTenantListResponse:
    return await service.list_tenants(principal=principal)


@platform_v1_router.get(
    "/tenants/{tenant_id}/health",
    response_model=PlatformTenantHealthResponse,
    dependencies=[Depends(rate_limit_tenant("platform_tenants_read"))],
    responses={
        401: {"model": ErrorEnvelope},
        403: {"model": ErrorEnvelope},
        404: {"model": ErrorEnvelope},
    },
    summary="Read-only tenant health summary (users/MFA, agents, connectors, findings, exports)",
)
async def get_platform_tenant_health(
    tenant_id: UUID,
    principal: Principal = Depends(_require_human_platform_admin),
    service: PlatformConsoleService = Depends(get_platform_console_service),
) -> PlatformTenantHealthResponse:
    return await service.get_tenant_health(tenant_id=tenant_id, principal=principal)


@platform_v1_router.post(
    "/tenants/{tenant_id}/suspend",
    response_model=PlatformTenantCountsResponse,
    dependencies=[
        Depends(
            rate_limit_tenant(
                "platform_tenants_write", max_requests_override=20, window_seconds_override=60
            )
        )
    ],
    responses={
        401: {"model": ErrorEnvelope},
        403: {"model": ErrorEnvelope},
        404: {"model": ErrorEnvelope},
        409: {"model": ErrorEnvelope},
    },
    summary="Suspend a tenant (blocks user logins and agent check-ins while retaining data)",
)
async def suspend_tenant(
    tenant_id: UUID,
    payload: TenantSuspendRequest,
    request: Request,
    principal: Principal = Depends(_require_human_platform_admin),
    session: AsyncSession = Depends(get_platform_db_session),
    service: PlatformConsoleService = Depends(get_platform_console_service),
    settings: Settings = Depends(get_settings),
) -> PlatformTenantCountsResponse:
    result = await service.suspend_tenant(
        tenant_id=tenant_id,
        reason=payload.reason,
        principal=principal,
        ip_address=extract_client_ip(request, settings),
    )
    await session.commit()
    return result


@platform_v1_router.post(
    "/tenants/{tenant_id}/reactivate",
    response_model=PlatformTenantCountsResponse,
    dependencies=[
        Depends(
            rate_limit_tenant(
                "platform_tenants_write", max_requests_override=20, window_seconds_override=60
            )
        )
    ],
    responses={
        401: {"model": ErrorEnvelope},
        403: {"model": ErrorEnvelope},
        404: {"model": ErrorEnvelope},
        409: {"model": ErrorEnvelope},
    },
    summary="Reactivate a suspended tenant",
)
async def reactivate_tenant(
    tenant_id: UUID,
    request: Request,
    payload: TenantReactivateRequest | None = None,
    principal: Principal = Depends(_require_human_platform_admin),
    session: AsyncSession = Depends(get_platform_db_session),
    service: PlatformConsoleService = Depends(get_platform_console_service),
    settings: Settings = Depends(get_settings),
) -> PlatformTenantCountsResponse:
    result = await service.reactivate_tenant(
        tenant_id=tenant_id,
        reason=payload.reason if payload is not None else None,
        principal=principal,
        ip_address=extract_client_ip(request, settings),
    )
    await session.commit()
    return result


@platform_v1_router.post(
    "/act-as",
    response_model=ActAsSessionResponse,
    dependencies=[
        Depends(
            rate_limit_tenant(
                "platform_act_as", max_requests_override=20, window_seconds_override=60
            )
        )
    ],
    responses={
        401: {"model": ErrorEnvelope},
        403: {"model": ErrorEnvelope},
        404: {"model": ErrorEnvelope},
        429: {"model": ErrorEnvelope},
    },
    summary="Start a short-lived (30 min) scoped acting session inside a target tenant",
)
async def start_acting_session(
    payload: ActAsStartRequest,
    request: Request,
    principal: Principal = Depends(_require_human_platform_admin),
    session: AsyncSession = Depends(get_platform_db_session),
    service: PlatformConsoleService = Depends(get_platform_console_service),
    settings: Settings = Depends(get_settings),
) -> ActAsSessionResponse:
    result = await service.start_acting_session(
        payload=payload,
        principal=principal,
        ip_address=extract_client_ip(request, settings),
    )
    await session.commit()
    return result


@platform_v1_router.post(
    "/act-as/exit",
    response_model=ActAsExitResponse,
    dependencies=[Depends(rate_limit_tenant("platform_act_as"))],
    responses={
        401: {"model": ErrorEnvelope},
        403: {"model": ErrorEnvelope},
        404: {"model": ErrorEnvelope},
    },
    summary="Explicitly end the current platform_admin acting session",
)
async def exit_acting_session_post(
    request: Request,
    acting_session_id: UUID | None = Query(default=None),
    principal: Principal = Depends(_require_human_platform_admin),
    session: AsyncSession = Depends(get_platform_db_session),
    service: PlatformConsoleService = Depends(get_platform_console_service),
    settings: Settings = Depends(get_settings),
) -> ActAsExitResponse:
    result = await service.exit_acting_session(
        principal=principal,
        session_id_override=acting_session_id,
        ip_address=extract_client_ip(request, settings),
    )
    await session.commit()
    return result


@platform_v1_router.delete(
    "/act-as",
    response_model=ActAsExitResponse,
    dependencies=[Depends(rate_limit_tenant("platform_act_as"))],
    responses={
        401: {"model": ErrorEnvelope},
        403: {"model": ErrorEnvelope},
        404: {"model": ErrorEnvelope},
    },
    summary="Explicitly end the current platform_admin acting session",
)
async def exit_acting_session_delete(
    request: Request,
    acting_session_id: UUID | None = Query(default=None),
    principal: Principal = Depends(_require_human_platform_admin),
    session: AsyncSession = Depends(get_platform_db_session),
    service: PlatformConsoleService = Depends(get_platform_console_service),
    settings: Settings = Depends(get_settings),
) -> ActAsExitResponse:
    result = await service.exit_acting_session(
        principal=principal,
        session_id_override=acting_session_id,
        ip_address=extract_client_ip(request, settings),
    )
    await session.commit()
    return result


@platform_v1_router.get(
    "/act-as/status",
    response_model=ActAsStatusResponse,
    dependencies=[Depends(rate_limit_tenant("platform_act_as"))],
    responses={401: {"model": ErrorEnvelope}, 403: {"model": ErrorEnvelope}},
    summary="Inspect current platform_admin acting session state",
)
async def get_acting_status(
    principal: Principal = Depends(_require_human_platform_admin),
    service: PlatformConsoleService = Depends(get_platform_console_service),
) -> ActAsStatusResponse:
    return await service.get_acting_status(principal=principal)


@platform_v1_router.get(
    "/audit-logs",
    response_model=PlatformAuditLogListResponse,
    dependencies=[Depends(rate_limit_tenant("platform_audit_read"))],
    responses={401: {"model": ErrorEnvelope}, 403: {"model": ErrorEnvelope}},
    summary="List append-only platform audit logs (platform_admin only, hidden from tenant admins)",
)
async def list_platform_audit_logs(
    target_tenant_id: UUID | None = Query(default=None),
    action: str | None = Query(default=None, max_length=80),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    principal: Principal = Depends(_require_human_platform_admin),
    service: PlatformConsoleService = Depends(get_platform_console_service),
) -> PlatformAuditLogListResponse:
    return await service.list_audit_logs(
        principal=principal,
        target_tenant_id=target_tenant_id,
        action=action,
        limit=limit,
        offset=offset,
    )


@platform_v1_router.get(
    "/alerts",
    response_model=PlatformAlertListResponse,
    dependencies=[Depends(rate_limit_tenant("platform_alerts_read"))],
    responses={401: {"model": ErrorEnvelope}, 403: {"model": ErrorEnvelope}},
    summary="List platform security alerts including acting-session and suspension alerts",
)
async def list_platform_alerts(
    unacknowledged_only: bool = Query(default=False),
    limit: int = Query(default=50, ge=1, le=200),
    principal: Principal = Depends(_require_human_platform_admin),
    service: PlatformConsoleService = Depends(get_platform_console_service),
) -> PlatformAlertListResponse:
    return await service.list_alerts(
        principal=principal,
        unacknowledged_only=unacknowledged_only,
        limit=limit,
    )


@platform_v1_router.post(
    "/alerts/{alert_id}/acknowledge",
    response_model=PlatformAlertAckResponse,
    dependencies=[Depends(rate_limit_tenant("platform_alerts_write"))],
    responses={
        401: {"model": ErrorEnvelope},
        403: {"model": ErrorEnvelope},
        404: {"model": ErrorEnvelope},
    },
    summary="Acknowledge a platform alert",
)
async def acknowledge_platform_alert(
    alert_id: UUID,
    principal: Principal = Depends(_require_human_platform_admin),
    session: AsyncSession = Depends(get_platform_db_session),
    service: PlatformConsoleService = Depends(get_platform_console_service),
) -> PlatformAlertAckResponse:
    result = await service.acknowledge_alert(alert_id=alert_id, principal=principal)
    await session.commit()
    return result
