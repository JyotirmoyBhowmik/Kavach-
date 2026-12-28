from __future__ import annotations

from uuid import UUID

from fastapi import APIRouter, Body, Depends, Request, status
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import Settings, get_settings
from app.core.database import get_tenant_db_session
from app.core.errors import ErrorEnvelope
from app.core.rate_limit import extract_client_ip, rate_limit_tenant
from app.core.security import Principal, Role, require_roles
from app.repositories.agent_operations_repository import AgentOperationsRepository
from app.repositories.agent_repository import AgentRepository
from app.repositories.audit_repository import AuditRepository
from app.repositories.iam_repository import IamRepository
from app.schemas.agent import (
    AgentBulkActionRequest,
    AgentBulkActionResponse,
    AgentDecommissionRequest,
    AgentSummaryResponse,
)
from app.services.agent_admin_service import AgentAdminService
from app.services.agent_bulk_ops import (
    execute_bulk_agent_action,
    execute_decommission_agent,
)
from app.services.agent_operations_service import AgentOperationsService

agents_lifecycle_router = APIRouter()


def _get_admin_service(
    session: AsyncSession = Depends(get_tenant_db_session),
    settings: Settings = Depends(get_settings),
) -> AgentAdminService:
    return AgentAdminService(
        agent_repo=AgentRepository(session),
        iam_repo=IamRepository(session),
        audit_repo=AuditRepository(session),
        settings=settings,
    )


def _get_ops_service(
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


@agents_lifecycle_router.post(
    "/bulk",
    response_model=AgentBulkActionResponse,
    dependencies=[Depends(rate_limit_tenant("agents_update"))],
    responses={
        401: {"model": ErrorEnvelope},
        403: {"model": ErrorEnvelope},
        404: {"model": ErrorEnvelope},
        422: {"model": ErrorEnvelope},
    },
    summary="Execute bulk move_group, decommission, revoke, or scan_now across endpoint agents (admin only)",
)
async def bulk_agent_action(
    payload: AgentBulkActionRequest,
    request: Request,
    principal: Principal = Depends(require_roles(Role.PLATFORM_ADMIN, Role.TENANT_ADMIN)),
    session: AsyncSession = Depends(get_tenant_db_session),
    settings: Settings = Depends(get_settings),
    service: AgentAdminService = Depends(_get_admin_service),
    ops_service: AgentOperationsService = Depends(_get_ops_service),
) -> AgentBulkActionResponse:
    result = await execute_bulk_agent_action(
        service=service,
        ops_service=ops_service,
        payload=payload,
        principal=principal,
        ip_address=extract_client_ip(request, settings),
    )
    await session.commit()
    return result


@agents_lifecycle_router.post(
    "/{agent_id}/decommission",
    response_model=AgentSummaryResponse,
    status_code=status.HTTP_200_OK,
    dependencies=[Depends(rate_limit_tenant("agents_update"))],
    responses={
        401: {"model": ErrorEnvelope},
        403: {"model": ErrorEnvelope},
        404: {"model": ErrorEnvelope},
        409: {"model": ErrorEnvelope},
    },
    summary="Decommission an endpoint agent so check-ins stop while preserving asset history (admin only)",
)
async def decommission_agent(
    agent_id: UUID,
    request: Request,
    payload: AgentDecommissionRequest | None = Body(default=None),
    principal: Principal = Depends(require_roles(Role.PLATFORM_ADMIN, Role.TENANT_ADMIN)),
    session: AsyncSession = Depends(get_tenant_db_session),
    settings: Settings = Depends(get_settings),
    service: AgentAdminService = Depends(_get_admin_service),
) -> AgentSummaryResponse:
    result = await execute_decommission_agent(
        service=service,
        agent_id=agent_id,
        principal=principal,
        reason=payload.reason if payload else None,
        ip_address=extract_client_ip(request, settings),
    )
    await session.commit()
    return result
