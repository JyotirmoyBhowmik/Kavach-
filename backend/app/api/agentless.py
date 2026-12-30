"""Tenant-scoped FastAPI routes for authorized agentless scanning governance & scheduling."""

from __future__ import annotations

from uuid import UUID

from fastapi import APIRouter, Depends, Query, Request, status
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import Settings, get_settings
from app.core.database import get_platform_db_session, get_tenant_db_session
from app.core.errors import ErrorEnvelope
from app.core.rate_limit import extract_client_ip, rate_limit_tenant
from app.core.security import Principal, Role, require_roles
from app.models.agentless import ScanJobStatus, ScanScopeStatus
from app.repositories.agentless_repository import AgentlessRepository
from app.repositories.asset_repository import AssetRepository
from app.repositories.audit_repository import AuditRepository
from app.repositories.collector_repository import CollectorRepository
from app.repositories.iam_repository import IamRepository
from app.repositories.scan_repository import ScanRepository
from app.schemas.agentless import (
    KillSwitchToggleRequest,
    ScanControlStatusResponse,
    ScanJobListResponse,
    ScanJobResponse,
    ScanJobTriggerRequest,
    ScanScheduleCreateRequest,
    ScanScheduleListResponse,
    ScanScheduleResponse,
    ScanScheduleToggleRequest,
    ScanScopeApproveRequest,
    ScanScopeCreateRequest,
    ScanScopeListResponse,
    ScanScopeRejectRequest,
    ScanScopeResponse,
    TenantDenylistUpdateRequest,
)
from app.services.agentless_service import AgentlessService
from app.services.jobs import InlineScanTaskDispatcher
from app.services.scan_service import ScanService

agentless_v1_router = APIRouter(prefix="/agentless", tags=["agentless"])


def get_agentless_service(
    session: AsyncSession = Depends(get_tenant_db_session),
    settings: Settings = Depends(get_settings),
) -> AgentlessService:
    scan_service = ScanService(
        scan_repo=ScanRepository(session),
        asset_repo=AssetRepository(session),
        iam_repo=IamRepository(session),
        audit_repo=AuditRepository(session),
        max_upload_bytes=settings.scan_max_upload_bytes,
        task_dispatcher=InlineScanTaskDispatcher(),
    )
    return AgentlessService(
        agentless_repo=AgentlessRepository(session),
        collector_repo=CollectorRepository(session),
        iam_repo=IamRepository(session),
        audit_repo=AuditRepository(session),
        settings=settings,
        scan_service=scan_service,
    )


def get_platform_agentless_service(
    session: AsyncSession = Depends(get_platform_db_session),
    settings: Settings = Depends(get_settings),
) -> AgentlessService:
    scan_service = ScanService(
        scan_repo=ScanRepository(session),
        asset_repo=AssetRepository(session),
        iam_repo=IamRepository(session),
        audit_repo=AuditRepository(session),
        max_upload_bytes=settings.scan_max_upload_bytes,
        task_dispatcher=InlineScanTaskDispatcher(),
    )
    return AgentlessService(
        agentless_repo=AgentlessRepository(session),
        collector_repo=CollectorRepository(session),
        iam_repo=IamRepository(session),
        audit_repo=AuditRepository(session),
        settings=settings,
        scan_service=scan_service,
    )


@agentless_v1_router.get(
    "/controls",
    response_model=ScanControlStatusResponse,
    dependencies=[Depends(rate_limit_tenant("agentless_read"))],
    summary="Read global/tenant kill switch status and deny-list guardrails",
)
async def get_agentless_controls(
    principal: Principal = Depends(
        require_roles(Role.PLATFORM_ADMIN, Role.TENANT_ADMIN, Role.ANALYST, Role.AUDITOR)
    ),
    service: AgentlessService = Depends(get_agentless_service),
) -> ScanControlStatusResponse:
    return await service.get_controls(tenant_id=principal.tenant_id)


@agentless_v1_router.post(
    "/controls/tenant-kill-switch",
    response_model=ScanControlStatusResponse,
    dependencies=[Depends(rate_limit_tenant("agentless_write"))],
    responses={403: {"model": ErrorEnvelope}},
    summary="Activate or clear the tenant-wide agentless scanning kill switch (tenant_admin only)",
)
async def toggle_tenant_kill_switch(
    payload: KillSwitchToggleRequest,
    request: Request,
    principal: Principal = Depends(require_roles(Role.PLATFORM_ADMIN, Role.TENANT_ADMIN)),
    session: AsyncSession = Depends(get_tenant_db_session),
    settings: Settings = Depends(get_settings),
    service: AgentlessService = Depends(get_agentless_service),
) -> ScanControlStatusResponse:
    result = await service.toggle_tenant_kill_switch(
        principal=principal,
        payload=payload,
        ip_address=extract_client_ip(request, settings),
    )
    await session.commit()
    return result


@agentless_v1_router.post(
    "/controls/global-kill-switch",
    response_model=ScanControlStatusResponse,
    dependencies=[Depends(rate_limit_tenant("agentless_write"))],
    responses={403: {"model": ErrorEnvelope}},
    summary="Activate or clear the platform-wide global kill switch (platform_admin only)",
)
async def toggle_global_kill_switch(
    payload: KillSwitchToggleRequest,
    request: Request,
    principal: Principal = Depends(require_roles(Role.PLATFORM_ADMIN)),
    session: AsyncSession = Depends(get_platform_db_session),
    settings: Settings = Depends(get_settings),
    service: AgentlessService = Depends(get_platform_agentless_service),
) -> ScanControlStatusResponse:
    result = await service.toggle_global_kill_switch(
        principal=principal,
        payload=payload,
        ip_address=extract_client_ip(request, settings),
    )
    await session.commit()
    return result


@agentless_v1_router.put(
    "/controls/denylist",
    response_model=ScanControlStatusResponse,
    dependencies=[Depends(rate_limit_tenant("agentless_write"))],
    responses={403: {"model": ErrorEnvelope}, 422: {"model": ErrorEnvelope}},
    summary="Configure tenant-wide default deny-listed CIDRs and hostnames (tenant_admin only)",
)
async def update_tenant_denylist(
    payload: TenantDenylistUpdateRequest,
    request: Request,
    principal: Principal = Depends(require_roles(Role.PLATFORM_ADMIN, Role.TENANT_ADMIN)),
    session: AsyncSession = Depends(get_tenant_db_session),
    settings: Settings = Depends(get_settings),
    service: AgentlessService = Depends(get_agentless_service),
) -> ScanControlStatusResponse:
    result = await service.update_tenant_denylist(
        principal=principal,
        payload=payload,
        ip_address=extract_client_ip(request, settings),
    )
    await session.commit()
    return result


@agentless_v1_router.get(
    "/scopes",
    response_model=ScanScopeListResponse,
    dependencies=[Depends(rate_limit_tenant("agentless_read"))],
    summary="List tenant-scoped agentless scan scopes",
)
async def list_scan_scopes(
    status_filter: ScanScopeStatus | None = Query(default=None, alias="status"),
    principal: Principal = Depends(
        require_roles(Role.PLATFORM_ADMIN, Role.TENANT_ADMIN, Role.ANALYST, Role.AUDITOR)
    ),
    service: AgentlessService = Depends(get_agentless_service),
) -> ScanScopeListResponse:
    return await service.list_scopes(principal=principal, status_filter=status_filter)


@agentless_v1_router.post(
    "/scopes",
    response_model=ScanScopeResponse,
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(rate_limit_tenant("agentless_write"))],
    responses={
        403: {"model": ErrorEnvelope},
        409: {"model": ErrorEnvelope},
        422: {"model": ErrorEnvelope},
    },
    summary="Submit a scan scope proposal awaiting tenant_admin approval",
)
async def create_scan_scope(
    payload: ScanScopeCreateRequest,
    request: Request,
    principal: Principal = Depends(
        require_roles(Role.PLATFORM_ADMIN, Role.TENANT_ADMIN, Role.ANALYST)
    ),
    session: AsyncSession = Depends(get_tenant_db_session),
    settings: Settings = Depends(get_settings),
    service: AgentlessService = Depends(get_agentless_service),
) -> ScanScopeResponse:
    result = await service.create_scope(
        principal=principal,
        payload=payload,
        ip_address=extract_client_ip(request, settings),
    )
    await session.commit()
    return result


@agentless_v1_router.post(
    "/scopes/{scope_id}/approve",
    response_model=ScanScopeResponse,
    dependencies=[Depends(rate_limit_tenant("agentless_write"))],
    responses={403: {"model": ErrorEnvelope}, 404: {"model": ErrorEnvelope}},
    summary="Approve a scan scope with a recorded statement of authorization (tenant_admin only)",
)
async def approve_scan_scope(
    scope_id: UUID,
    payload: ScanScopeApproveRequest,
    request: Request,
    principal: Principal = Depends(require_roles(Role.PLATFORM_ADMIN, Role.TENANT_ADMIN)),
    session: AsyncSession = Depends(get_tenant_db_session),
    settings: Settings = Depends(get_settings),
    service: AgentlessService = Depends(get_agentless_service),
) -> ScanScopeResponse:
    result = await service.approve_scope(
        scope_id=scope_id,
        principal=principal,
        payload=payload,
        ip_address=extract_client_ip(request, settings),
    )
    await session.commit()
    return result


@agentless_v1_router.post(
    "/scopes/{scope_id}/reject",
    response_model=ScanScopeResponse,
    dependencies=[Depends(rate_limit_tenant("agentless_write"))],
    responses={403: {"model": ErrorEnvelope}, 404: {"model": ErrorEnvelope}},
    summary="Reject a proposed scan scope (tenant_admin only)",
)
async def reject_scan_scope(
    scope_id: UUID,
    payload: ScanScopeRejectRequest,
    request: Request,
    principal: Principal = Depends(require_roles(Role.PLATFORM_ADMIN, Role.TENANT_ADMIN)),
    session: AsyncSession = Depends(get_tenant_db_session),
    settings: Settings = Depends(get_settings),
    service: AgentlessService = Depends(get_agentless_service),
) -> ScanScopeResponse:
    result = await service.reject_scope(
        scope_id=scope_id,
        principal=principal,
        payload=payload,
        ip_address=extract_client_ip(request, settings),
    )
    await session.commit()
    return result


@agentless_v1_router.post(
    "/scopes/{scope_id}/revoke",
    response_model=ScanScopeResponse,
    dependencies=[Depends(rate_limit_tenant("agentless_write"))],
    responses={403: {"model": ErrorEnvelope}, 404: {"model": ErrorEnvelope}},
    summary="Revoke an approved scan scope (tenant_admin only)",
)
async def revoke_scan_scope(
    scope_id: UUID,
    payload: ScanScopeRejectRequest,
    request: Request,
    principal: Principal = Depends(require_roles(Role.PLATFORM_ADMIN, Role.TENANT_ADMIN)),
    session: AsyncSession = Depends(get_tenant_db_session),
    settings: Settings = Depends(get_settings),
    service: AgentlessService = Depends(get_agentless_service),
) -> ScanScopeResponse:
    result = await service.revoke_scope(
        scope_id=scope_id,
        principal=principal,
        payload=payload,
        ip_address=extract_client_ip(request, settings),
    )
    await session.commit()
    return result


@agentless_v1_router.get(
    "/schedules",
    response_model=ScanScheduleListResponse,
    dependencies=[Depends(rate_limit_tenant("agentless_read"))],
    summary="List tenant-scoped recurring agentless scan schedules",
)
async def list_scan_schedules(
    principal: Principal = Depends(
        require_roles(Role.PLATFORM_ADMIN, Role.TENANT_ADMIN, Role.ANALYST, Role.AUDITOR)
    ),
    service: AgentlessService = Depends(get_agentless_service),
) -> ScanScheduleListResponse:
    return await service.list_schedules(principal=principal)


@agentless_v1_router.post(
    "/schedules",
    response_model=ScanScheduleResponse,
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(rate_limit_tenant("agentless_write"))],
    responses={
        403: {"model": ErrorEnvelope},
        404: {"model": ErrorEnvelope},
        409: {"model": ErrorEnvelope},
    },
    summary="Create a recurring scan schedule bound to an approved scope and collector",
)
async def create_scan_schedule(
    payload: ScanScheduleCreateRequest,
    request: Request,
    principal: Principal = Depends(
        require_roles(Role.PLATFORM_ADMIN, Role.TENANT_ADMIN, Role.ANALYST)
    ),
    session: AsyncSession = Depends(get_tenant_db_session),
    settings: Settings = Depends(get_settings),
    service: AgentlessService = Depends(get_agentless_service),
) -> ScanScheduleResponse:
    result = await service.create_schedule(
        principal=principal,
        payload=payload,
        ip_address=extract_client_ip(request, settings),
    )
    await session.commit()
    return result


@agentless_v1_router.post(
    "/schedules/{schedule_id}/toggle",
    response_model=ScanScheduleResponse,
    dependencies=[Depends(rate_limit_tenant("agentless_write"))],
    summary="Enable or pause a recurring scan schedule",
)
async def toggle_scan_schedule(
    schedule_id: UUID,
    payload: ScanScheduleToggleRequest,
    request: Request,
    principal: Principal = Depends(
        require_roles(Role.PLATFORM_ADMIN, Role.TENANT_ADMIN, Role.ANALYST)
    ),
    session: AsyncSession = Depends(get_tenant_db_session),
    settings: Settings = Depends(get_settings),
    service: AgentlessService = Depends(get_agentless_service),
) -> ScanScheduleResponse:
    result = await service.toggle_schedule(
        schedule_id=schedule_id,
        principal=principal,
        payload=payload,
        ip_address=extract_client_ip(request, settings),
    )
    await session.commit()
    return result


@agentless_v1_router.get(
    "/jobs",
    response_model=ScanJobListResponse,
    dependencies=[Depends(rate_limit_tenant("agentless_read"))],
    summary="List cryptographically signed agentless scan jobs and execution outcomes",
)
async def list_scan_jobs(
    status_filter: ScanJobStatus | None = Query(default=None, alias="status"),
    collector_id: UUID | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=100),
    principal: Principal = Depends(
        require_roles(Role.PLATFORM_ADMIN, Role.TENANT_ADMIN, Role.ANALYST, Role.AUDITOR)
    ),
    service: AgentlessService = Depends(get_agentless_service),
) -> ScanJobListResponse:
    return await service.list_jobs(
        principal=principal,
        status_filter=status_filter,
        collector_id=collector_id,
        limit=limit,
    )


@agentless_v1_router.post(
    "/jobs",
    response_model=ScanJobResponse,
    status_code=status.HTTP_202_ACCEPTED,
    dependencies=[Depends(rate_limit_tenant("agentless_write"))],
    responses={403: {"model": ErrorEnvelope}, 404: {"model": ErrorEnvelope}},
    summary="Authorize, sign, and queue an agentless scan job for a customer collector",
)
async def trigger_scan_job(
    payload: ScanJobTriggerRequest,
    request: Request,
    principal: Principal = Depends(
        require_roles(Role.PLATFORM_ADMIN, Role.TENANT_ADMIN, Role.ANALYST)
    ),
    session: AsyncSession = Depends(get_tenant_db_session),
    settings: Settings = Depends(get_settings),
    service: AgentlessService = Depends(get_agentless_service),
) -> ScanJobResponse:
    result = await service.trigger_job(
        principal=principal,
        payload=payload,
        ip_address=extract_client_ip(request, settings),
    )
    await session.commit()
    return result
