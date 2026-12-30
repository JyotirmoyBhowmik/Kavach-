from __future__ import annotations

from uuid import UUID

from fastapi import APIRouter, Body, Depends, Query, Request, Response, status
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.agents_lifecycle import agents_lifecycle_router
from app.core.config import Settings, get_settings
from app.core.database import get_tenant_db_session
from app.core.errors import ErrorEnvelope
from app.core.etag import apply_etag_or_304
from app.core.rate_limit import extract_client_ip, rate_limit_tenant
from app.core.security import Principal, Role, require_roles
from app.models.agent import AgentStatus
from app.repositories.agent_operations_repository import AgentOperationsRepository
from app.repositories.agent_release_repository import AgentReleaseRepository
from app.repositories.agent_repository import AgentRepository
from app.repositories.audit_repository import AuditRepository
from app.repositories.iam_repository import IamRepository
from app.schemas.agent import (
    AgentListResponse,
    AgentOfflineAlertListResponse,
    AgentReleaseCreateRequest,
    AgentReleaseHaltRequest,
    AgentReleaseListResponse,
    AgentReleaseResponse,
    AgentReleaseUpdateRequest,
    AgentRevokeRequest,
    AgentSummaryResponse,
    AgentUpdateRequest,
    EnrollmentTokenCreateRequest,
    EnrollmentTokenCreateResponse,
    EnrollmentTokenListResponse,
    EnrollmentTokenResponse,
    EnrollmentTokenUpdateRequest,
)
from app.schemas.agent_operations import (
    AgentGroupScheduleListResponse,
    AgentGroupScheduleResponse,
    AgentGroupScheduleUpdateRequest,
    AgentOperationsCoverageResponse,
    AgentScanNowRequest,
    AgentScanNowResponse,
)
from app.services.agent_admin_service import AgentAdminService
from app.services.agent_operations_service import AgentOperationsService
from app.services.agent_release_service import AgentReleaseService

agents_admin_v1_router = APIRouter(prefix="/agents", tags=["agents"])


def get_agent_admin_service(
    session: AsyncSession = Depends(get_tenant_db_session),
    settings: Settings = Depends(get_settings),
) -> AgentAdminService:
    return AgentAdminService(
        agent_repo=AgentRepository(session),
        iam_repo=IamRepository(session),
        audit_repo=AuditRepository(session),
        settings=settings,
    )


def get_agent_release_admin_service(
    session: AsyncSession = Depends(get_tenant_db_session),
    settings: Settings = Depends(get_settings),
) -> AgentReleaseService:
    return AgentReleaseService(
        release_repo=AgentReleaseRepository(session),
        iam_repo=IamRepository(session),
        audit_repo=AuditRepository(session),
        settings=settings,
    )


def get_agent_operations_service(
    session: AsyncSession = Depends(get_tenant_db_session),
    settings: Settings = Depends(get_settings),
) -> AgentOperationsService:
    return AgentOperationsService(
        ops_repo=AgentOperationsRepository(session),
        agent_repo=AgentRepository(session),
        iam_repo=IamRepository(session),
        audit_repo=AuditRepository(session),
        settings=settings,
    )


@agents_admin_v1_router.post(
    "/enrollment-tokens",
    response_model=EnrollmentTokenCreateResponse,
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(rate_limit_tenant("agent_tokens_create"))],
    responses={
        401: {"model": ErrorEnvelope},
        403: {"model": ErrorEnvelope},
        404: {"model": ErrorEnvelope},
    },
    summary="Create a short-lived, group-scoped enrollment token for endpoint agents (admin only)",
)
async def create_agent_enrollment_token(
    payload: EnrollmentTokenCreateRequest,
    request: Request,
    principal: Principal = Depends(require_roles(Role.PLATFORM_ADMIN, Role.TENANT_ADMIN)),
    session: AsyncSession = Depends(get_tenant_db_session),
    settings: Settings = Depends(get_settings),
    service: AgentAdminService = Depends(get_agent_admin_service),
) -> EnrollmentTokenCreateResponse:
    result = await service.create_enrollment_token(
        payload=payload,
        principal=principal,
        ip_address=extract_client_ip(request, settings),
    )
    await session.commit()
    return result


@agents_admin_v1_router.get(
    "/enrollment-tokens",
    response_model=EnrollmentTokenListResponse,
    dependencies=[Depends(rate_limit_tenant("agent_tokens_list"))],
    responses={401: {"model": ErrorEnvelope}, 403: {"model": ErrorEnvelope}},
    summary="List tenant-scoped endpoint agent enrollment tokens",
)
async def list_agent_enrollment_tokens(
    principal: Principal = Depends(
        require_roles(Role.PLATFORM_ADMIN, Role.TENANT_ADMIN, Role.AUDITOR)
    ),
    session: AsyncSession = Depends(get_tenant_db_session),
    service: AgentAdminService = Depends(get_agent_admin_service),
) -> EnrollmentTokenListResponse:
    result = await service.list_enrollment_tokens(principal=principal)
    await session.commit()
    return result


@agents_admin_v1_router.patch(
    "/enrollment-tokens/{token_id}",
    response_model=EnrollmentTokenResponse,
    dependencies=[Depends(rate_limit_tenant("agent_tokens_update"))],
    responses={
        401: {"model": ErrorEnvelope},
        403: {"model": ErrorEnvelope},
        404: {"model": ErrorEnvelope},
        409: {"model": ErrorEnvelope},
    },
    summary="Update enrollment token label, owner group, CIDR scope, max uses, or expiry (admin only)",
)
async def update_agent_enrollment_token(
    token_id: UUID,
    payload: EnrollmentTokenUpdateRequest,
    request: Request,
    principal: Principal = Depends(require_roles(Role.PLATFORM_ADMIN, Role.TENANT_ADMIN)),
    session: AsyncSession = Depends(get_tenant_db_session),
    settings: Settings = Depends(get_settings),
    service: AgentAdminService = Depends(get_agent_admin_service),
) -> EnrollmentTokenResponse:
    result = await service.update_enrollment_token(
        token_id=token_id,
        payload=payload,
        principal=principal,
        ip_address=extract_client_ip(request, settings),
    )
    await session.commit()
    return result


@agents_admin_v1_router.post(
    "/enrollment-tokens/{token_id}/revoke",
    response_model=EnrollmentTokenResponse,
    dependencies=[Depends(rate_limit_tenant("agent_tokens_revoke"))],
    responses={
        401: {"model": ErrorEnvelope},
        403: {"model": ErrorEnvelope},
        404: {"model": ErrorEnvelope},
    },
    summary="Immediately revoke an endpoint agent enrollment token (admin only)",
)
async def revoke_agent_enrollment_token(
    token_id: UUID,
    request: Request,
    principal: Principal = Depends(require_roles(Role.PLATFORM_ADMIN, Role.TENANT_ADMIN)),
    session: AsyncSession = Depends(get_tenant_db_session),
    settings: Settings = Depends(get_settings),
    service: AgentAdminService = Depends(get_agent_admin_service),
) -> EnrollmentTokenResponse:
    result = await service.revoke_enrollment_token(
        token_id=token_id,
        principal=principal,
        ip_address=extract_client_ip(request, settings),
    )
    await session.commit()
    return result


@agents_admin_v1_router.delete(
    "/enrollment-tokens/{token_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    dependencies=[Depends(rate_limit_tenant("agent_tokens_delete"))],
    responses={
        401: {"model": ErrorEnvelope},
        403: {"model": ErrorEnvelope},
        404: {"model": ErrorEnvelope},
        409: {"model": ErrorEnvelope},
    },
    summary="Delete an unused endpoint agent enrollment token (admin only)",
)
async def delete_agent_enrollment_token(
    token_id: UUID,
    request: Request,
    principal: Principal = Depends(require_roles(Role.PLATFORM_ADMIN, Role.TENANT_ADMIN)),
    session: AsyncSession = Depends(get_tenant_db_session),
    settings: Settings = Depends(get_settings),
    service: AgentAdminService = Depends(get_agent_admin_service),
) -> Response:
    await service.delete_enrollment_token(
        token_id=token_id,
        principal=principal,
        ip_address=extract_client_ip(request, settings),
    )
    await session.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@agents_admin_v1_router.get(
    "/alerts",
    response_model=AgentOfflineAlertListResponse,
    dependencies=[Depends(rate_limit_tenant("agents_alerts"))],
    responses={401: {"model": ErrorEnvelope}, 403: {"model": ErrorEnvelope}},
    summary="List active offline-agent alerts in the caller's tenant",
)
async def list_agent_offline_alerts(
    principal: Principal = Depends(
        require_roles(Role.PLATFORM_ADMIN, Role.TENANT_ADMIN, Role.ANALYST, Role.AUDITOR)
    ),
    session: AsyncSession = Depends(get_tenant_db_session),
    service: AgentAdminService = Depends(get_agent_admin_service),
) -> AgentOfflineAlertListResponse:
    result = await service.list_offline_alerts(principal=principal)
    await session.commit()
    return result


@agents_admin_v1_router.get(
    "/coverage",
    response_model=AgentOperationsCoverageResponse,
    dependencies=[Depends(rate_limit_tenant("agents_coverage"))],
    responses={401: {"model": ErrorEnvelope}, 403: {"model": ErrorEnvelope}},
    summary="Agent coverage dashboard: covered/uncovered assets, offline, outdated, failed collectors, bulk-offline alerts",
)
async def get_agent_coverage(
    principal: Principal = Depends(
        require_roles(
            Role.PLATFORM_ADMIN, Role.TENANT_ADMIN, Role.ANALYST, Role.AUDITOR, Role.EXECUTIVE
        )
    ),
    session: AsyncSession = Depends(get_tenant_db_session),
    service: AgentOperationsService = Depends(get_agent_operations_service),
) -> AgentOperationsCoverageResponse:
    result = await service.get_coverage(principal=principal)
    await session.commit()
    return result


@agents_admin_v1_router.get(
    "/schedules",
    response_model=AgentGroupScheduleListResponse,
    dependencies=[Depends(rate_limit_tenant("agents_schedules_list"))],
    responses={401: {"model": ErrorEnvelope}, 403: {"model": ErrorEnvelope}},
    summary="List per-group inventory schedules and jitter policies",
)
async def list_agent_group_schedules(
    principal: Principal = Depends(
        require_roles(Role.PLATFORM_ADMIN, Role.TENANT_ADMIN, Role.ANALYST, Role.AUDITOR)
    ),
    session: AsyncSession = Depends(get_tenant_db_session),
    service: AgentOperationsService = Depends(get_agent_operations_service),
) -> AgentGroupScheduleListResponse:
    result = await service.list_schedules(principal=principal)
    await session.commit()
    return result


@agents_admin_v1_router.put(
    "/schedules/{owner_group_id}",
    response_model=AgentGroupScheduleResponse,
    dependencies=[Depends(rate_limit_tenant("agents_schedules_update"))],
    responses={
        401: {"model": ErrorEnvelope},
        403: {"model": ErrorEnvelope},
        404: {"model": ErrorEnvelope},
    },
    summary="Create or update per-group inventory schedule, jitter, and bulk-offline alert thresholds (admin only)",
)
async def upsert_agent_group_schedule(
    owner_group_id: UUID,
    payload: AgentGroupScheduleUpdateRequest,
    request: Request,
    principal: Principal = Depends(require_roles(Role.PLATFORM_ADMIN, Role.TENANT_ADMIN)),
    session: AsyncSession = Depends(get_tenant_db_session),
    settings: Settings = Depends(get_settings),
    service: AgentOperationsService = Depends(get_agent_operations_service),
) -> AgentGroupScheduleResponse:
    result = await service.update_schedule(
        owner_group_id=owner_group_id,
        payload=payload,
        principal=principal,
        ip_address=extract_client_ip(request, settings),
    )
    await session.commit()
    return result


@agents_admin_v1_router.get(
    "",
    response_model=AgentListResponse,
    dependencies=[Depends(rate_limit_tenant("agents_list"))],
    responses={401: {"model": ErrorEnvelope}, 403: {"model": ErrorEnvelope}},
    summary="List enrolled endpoint agents with cursor pagination and ETag support",
)
async def list_agents(
    request: Request,
    response: Response,
    status_filter: AgentStatus | None = Query(default=None, alias="status"),
    limit: int = Query(default=25, ge=1, le=100),
    cursor: str | None = Query(default=None),
    principal: Principal = Depends(
        require_roles(Role.PLATFORM_ADMIN, Role.TENANT_ADMIN, Role.ANALYST, Role.AUDITOR)
    ),
    session: AsyncSession = Depends(get_tenant_db_session),
    service: AgentAdminService = Depends(get_agent_admin_service),
) -> AgentListResponse | Response:
    result = await service.list_agents(
        principal=principal, status_filter=status_filter, limit=limit, cursor=cursor
    )
    await session.commit()
    maybe_304 = apply_etag_or_304(request, response, result.model_dump(mode="json"))
    return maybe_304 if maybe_304 is not None else result


@agents_admin_v1_router.post(
    "/releases",
    response_model=AgentReleaseResponse,
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(rate_limit_tenant("agent_releases_create"))],
    responses={
        401: {"model": ErrorEnvelope},
        403: {"model": ErrorEnvelope},
        404: {"model": ErrorEnvelope},
        409: {"model": ErrorEnvelope},
        422: {"model": ErrorEnvelope},
    },
    summary="Publish a signed endpoint agent release and staged rollout policy (admin only)",
)
async def create_agent_release(
    payload: AgentReleaseCreateRequest,
    request: Request,
    principal: Principal = Depends(require_roles(Role.PLATFORM_ADMIN, Role.TENANT_ADMIN)),
    session: AsyncSession = Depends(get_tenant_db_session),
    settings: Settings = Depends(get_settings),
    service: AgentReleaseService = Depends(get_agent_release_admin_service),
) -> AgentReleaseResponse:
    result = await service.create_release(
        payload=payload,
        principal=principal,
        ip_address=extract_client_ip(request, settings),
    )
    await session.commit()
    return result


@agents_admin_v1_router.get(
    "/releases",
    response_model=AgentReleaseListResponse,
    dependencies=[Depends(rate_limit_tenant("agent_releases_list"))],
    responses={
        304: {"description": "Not Modified (ETag matched If-None-Match)"},
        401: {"model": ErrorEnvelope},
        403: {"model": ErrorEnvelope},
    },
    summary="List endpoint agent releases and rollout percentages",
)
async def list_agent_releases(
    request: Request,
    response: Response,
    principal: Principal = Depends(
        require_roles(Role.PLATFORM_ADMIN, Role.TENANT_ADMIN, Role.ANALYST, Role.AUDITOR)
    ),
    session: AsyncSession = Depends(get_tenant_db_session),
    service: AgentReleaseService = Depends(get_agent_release_admin_service),
) -> AgentReleaseListResponse | Response:
    result = await service.list_releases(principal=principal)
    await session.commit()
    maybe_304 = apply_etag_or_304(request, response, result.model_dump(mode="json"))
    return maybe_304 if maybe_304 is not None else result


@agents_admin_v1_router.patch(
    "/releases/{release_id}",
    response_model=AgentReleaseResponse,
    dependencies=[Depends(rate_limit_tenant("agent_releases_update"))],
    responses={
        401: {"model": ErrorEnvelope},
        403: {"model": ErrorEnvelope},
        404: {"model": ErrorEnvelope},
        422: {"model": ErrorEnvelope},
    },
    summary="Adjust staged rollout percentage, group scope, or min supported version (admin only)",
)
async def update_agent_release(
    release_id: UUID,
    payload: AgentReleaseUpdateRequest,
    request: Request,
    principal: Principal = Depends(require_roles(Role.PLATFORM_ADMIN, Role.TENANT_ADMIN)),
    session: AsyncSession = Depends(get_tenant_db_session),
    settings: Settings = Depends(get_settings),
    service: AgentReleaseService = Depends(get_agent_release_admin_service),
) -> AgentReleaseResponse:
    result = await service.update_release(
        release_id=release_id,
        payload=payload,
        principal=principal,
        ip_address=extract_client_ip(request, settings),
    )
    await session.commit()
    return result


@agents_admin_v1_router.post(
    "/releases/{release_id}/halt",
    response_model=AgentReleaseResponse,
    dependencies=[Depends(rate_limit_tenant("agent_releases_halt"))],
    responses={
        401: {"model": ErrorEnvelope},
        403: {"model": ErrorEnvelope},
        404: {"model": ErrorEnvelope},
    },
    summary="Immediately halt an active agent release rollout (admin only)",
)
async def halt_agent_release(
    release_id: UUID,
    payload: AgentReleaseHaltRequest,
    request: Request,
    principal: Principal = Depends(require_roles(Role.PLATFORM_ADMIN, Role.TENANT_ADMIN)),
    session: AsyncSession = Depends(get_tenant_db_session),
    settings: Settings = Depends(get_settings),
    service: AgentReleaseService = Depends(get_agent_release_admin_service),
) -> AgentReleaseResponse:
    result = await service.halt_release(
        release_id=release_id,
        reason=payload.reason,
        principal=principal,
        ip_address=extract_client_ip(request, settings),
    )
    await session.commit()
    return result


agents_admin_v1_router.include_router(agents_lifecycle_router)


@agents_admin_v1_router.get(
    "/{agent_id}",
    response_model=AgentSummaryResponse,
    dependencies=[Depends(rate_limit_tenant("agents_read"))],
    responses={
        401: {"model": ErrorEnvelope},
        403: {"model": ErrorEnvelope},
        404: {"model": ErrorEnvelope},
    },
    summary="Get a single endpoint agent record",
)
async def get_agent(
    agent_id: UUID,
    request: Request,
    principal: Principal = Depends(
        require_roles(Role.PLATFORM_ADMIN, Role.TENANT_ADMIN, Role.ANALYST, Role.AUDITOR)
    ),
    session: AsyncSession = Depends(get_tenant_db_session),
    settings: Settings = Depends(get_settings),
    service: AgentAdminService = Depends(get_agent_admin_service),
) -> AgentSummaryResponse:
    result = await service.get_agent(
        agent_id=agent_id,
        principal=principal,
        ip_address=extract_client_ip(request, settings),
    )
    await session.commit()
    return result


@agents_admin_v1_router.patch(
    "/{agent_id}",
    response_model=AgentSummaryResponse,
    dependencies=[Depends(rate_limit_tenant("agents_update"))],
    responses={
        401: {"model": ErrorEnvelope},
        403: {"model": ErrorEnvelope},
        404: {"model": ErrorEnvelope},
        409: {"model": ErrorEnvelope},
    },
    summary="Update endpoint agent read-only policy config or lifecycle status (admin only)",
)
async def update_agent(
    agent_id: UUID,
    payload: AgentUpdateRequest,
    request: Request,
    principal: Principal = Depends(require_roles(Role.PLATFORM_ADMIN, Role.TENANT_ADMIN)),
    session: AsyncSession = Depends(get_tenant_db_session),
    settings: Settings = Depends(get_settings),
    service: AgentAdminService = Depends(get_agent_admin_service),
) -> AgentSummaryResponse:
    result = await service.update_agent(
        agent_id=agent_id,
        payload=payload,
        principal=principal,
        ip_address=extract_client_ip(request, settings),
    )
    await session.commit()
    return result


@agents_admin_v1_router.post(
    "/{agent_id}/revoke",
    response_model=AgentSummaryResponse,
    dependencies=[Depends(rate_limit_tenant("agents_revoke"))],
    responses={
        401: {"model": ErrorEnvelope},
        403: {"model": ErrorEnvelope},
        404: {"model": ErrorEnvelope},
    },
    summary="Revoke an endpoint agent and blocklist its client certificate immediately (admin only)",
)
async def revoke_agent(
    agent_id: UUID,
    request: Request,
    payload: AgentRevokeRequest | None = Body(default=None),
    principal: Principal = Depends(require_roles(Role.PLATFORM_ADMIN, Role.TENANT_ADMIN)),
    session: AsyncSession = Depends(get_tenant_db_session),
    settings: Settings = Depends(get_settings),
    service: AgentAdminService = Depends(get_agent_admin_service),
) -> AgentSummaryResponse:
    result = await service.revoke_agent(
        agent_id=agent_id,
        principal=principal,
        reason=payload.reason if payload else None,
        ip_address=extract_client_ip(request, settings),
    )
    await session.commit()
    return result


@agents_admin_v1_router.post(
    "/{agent_id}/scan-now",
    response_model=AgentScanNowResponse,
    status_code=status.HTTP_202_ACCEPTED,
    dependencies=[Depends(rate_limit_tenant("agents_scan_now"))],
    responses={
        401: {"model": ErrorEnvelope},
        403: {"model": ErrorEnvelope},
        404: {"model": ErrorEnvelope},
        409: {"model": ErrorEnvelope},
    },
    summary="Queue a signed one-time read-only scan-now flag picked up on the agent's next heartbeat",
)
async def trigger_agent_scan_now(
    agent_id: UUID,
    request: Request,
    payload: AgentScanNowRequest | None = Body(default=None),
    principal: Principal = Depends(
        require_roles(Role.PLATFORM_ADMIN, Role.TENANT_ADMIN, Role.ANALYST)
    ),
    session: AsyncSession = Depends(get_tenant_db_session),
    settings: Settings = Depends(get_settings),
    service: AgentOperationsService = Depends(get_agent_operations_service),
) -> AgentScanNowResponse:
    result = await service.trigger_scan_now(
        agent_id=agent_id,
        ttl_seconds=payload.ttl_seconds if payload else 600,
        principal=principal,
        ip_address=extract_client_ip(request, settings),
    )
    await session.commit()
    return result
