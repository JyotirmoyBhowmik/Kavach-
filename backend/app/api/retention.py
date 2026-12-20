"""Tenant-scoped governance API endpoints for data retention policies and purge runs."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Request
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import Settings, get_settings
from app.core.database import get_tenant_db_session
from app.core.errors import ErrorEnvelope
from app.core.rate_limit import extract_client_ip, rate_limit_tenant
from app.core.security import Principal, Role, require_role
from app.repositories.audit_repository import AuditRepository
from app.repositories.retention_repository import RetentionRepository
from app.schemas.retention import (
    RetentionPolicyResponse,
    RetentionPolicyUpdateRequest,
    RetentionPurgeRequest,
    RetentionPurgeResponse,
)
from app.services.retention_service import RetentionService

retention_v1_router = APIRouter(prefix="/settings/retention", tags=["governance"])

_READ_ROLES = (Role.PLATFORM_ADMIN, Role.TENANT_ADMIN, Role.AUDITOR)
_WRITE_ROLES = (Role.PLATFORM_ADMIN, Role.TENANT_ADMIN)


def get_retention_service(
    session: AsyncSession = Depends(get_tenant_db_session),
) -> RetentionService:
    return RetentionService(
        retention_repo=RetentionRepository(session),
        audit_repo=AuditRepository(session),
    )


@retention_v1_router.get(
    "",
    response_model=RetentionPolicyResponse,
    dependencies=[Depends(rate_limit_tenant("retention_read"))],
    responses={401: {"model": ErrorEnvelope}, 403: {"model": ErrorEnvelope}},
    summary="Get the active tenant data retention policy and last purge summary",
)
async def get_retention_policy(
    principal: Principal = Depends(require_role(*_READ_ROLES)),
    service: RetentionService = Depends(get_retention_service),
) -> RetentionPolicyResponse:
    return await service.get_policy(principal=principal)


@retention_v1_router.put(
    "",
    response_model=RetentionPolicyResponse,
    dependencies=[Depends(rate_limit_tenant("retention_write"))],
    responses={
        401: {"model": ErrorEnvelope},
        403: {"model": ErrorEnvelope},
        422: {"model": ErrorEnvelope},
    },
    summary="Update per-tenant retention windows and legal hold settings (audit-logged)",
)
async def update_retention_policy(
    payload: RetentionPolicyUpdateRequest,
    request: Request,
    principal: Principal = Depends(require_role(*_WRITE_ROLES)),
    session: AsyncSession = Depends(get_tenant_db_session),
    settings: Settings = Depends(get_settings),
    service: RetentionService = Depends(get_retention_service),
) -> RetentionPolicyResponse:
    result = await service.update_policy(
        principal=principal,
        payload=payload,
        ip_address=extract_client_ip(request, settings),
    )
    await session.commit()
    return result


@retention_v1_router.post(
    "/run",
    response_model=RetentionPurgeResponse,
    dependencies=[Depends(rate_limit_tenant("retention_write"))],
    responses={
        401: {"model": ErrorEnvelope},
        403: {"model": ErrorEnvelope},
        422: {"model": ErrorEnvelope},
    },
    summary="Preview (dry_run=true default) or execute tenant retention purge (respects legal hold)",
)
async def run_retention_purge(
    payload: RetentionPurgeRequest,
    request: Request,
    principal: Principal = Depends(require_role(*_WRITE_ROLES)),
    session: AsyncSession = Depends(get_tenant_db_session),
    settings: Settings = Depends(get_settings),
    service: RetentionService = Depends(get_retention_service),
) -> RetentionPurgeResponse:
    result = await service.run_retention_purge(
        principal=principal,
        payload=payload,
        ip_address=extract_client_ip(request, settings),
        is_scheduled=False,
    )
    await session.commit()
    return result
