from __future__ import annotations

from uuid import UUID

from fastapi import APIRouter, Depends, Query, Request
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import Settings, get_settings
from app.core.database import get_tenant_db_session
from app.core.errors import ErrorEnvelope
from app.core.rate_limit import rate_limit_tenant
from app.core.security import Principal, Role, require_role
from app.repositories.audit_repository import AuditRepository
from app.repositories.iam_repository import IamRepository
from app.repositories.tenant_repository import TenantRepository
from app.schemas.tenant import (
    DomainDeleteResponse,
    DomainMemberRoleUpdateRequest,
    DomainResponse,
    DomainUpdateRequest,
    GroupDeleteResponse,
    GroupMemberRoleUpdateRequest,
    GroupResponse,
    GroupUpdateRequest,
)
from app.services.tenant_service import TenantService

org_hierarchy_router = APIRouter()


def _get_tenant_service(
    session: AsyncSession = Depends(get_tenant_db_session),
    settings: Settings = Depends(get_settings),
) -> TenantService:
    return TenantService(
        tenant_repo=TenantRepository(session),
        iam_repo=IamRepository(session),
        audit_repo=AuditRepository(session),
        settings=settings,
    )


@org_hierarchy_router.patch(
    "/domains/{domain_id}",
    response_model=DomainResponse,
    dependencies=[Depends(rate_limit_tenant("domains_write"))],
    responses={
        401: {"model": ErrorEnvelope},
        403: {"model": ErrorEnvelope},
        404: {"model": ErrorEnvelope},
        409: {"model": ErrorEnvelope},
    },
    summary="Update a domain's name, slug, or description (tenant_admin or acting platform_admin)",
)
async def update_domain(
    domain_id: UUID,
    payload: DomainUpdateRequest,
    request: Request,
    principal: Principal = Depends(require_role(Role.TENANT_ADMIN)),
    session: AsyncSession = Depends(get_tenant_db_session),
    service: TenantService = Depends(_get_tenant_service),
) -> DomainResponse:
    client_ip = request.client.host if request.client else None
    result = await service.update_domain(
        domain_id=domain_id,
        payload=payload,
        principal=principal,
        ip_address=client_ip,
    )
    await session.commit()
    return result


@org_hierarchy_router.delete(
    "/domains/{domain_id}",
    response_model=DomainDeleteResponse,
    dependencies=[Depends(rate_limit_tenant("domains_write"))],
    responses={
        401: {"model": ErrorEnvelope},
        403: {"model": ErrorEnvelope},
        404: {"model": ErrorEnvelope},
        409: {"model": ErrorEnvelope},
    },
    summary="Soft-delete a domain (refuses if groups/members remain unless reassign_to_domain_id is given)",
)
async def delete_domain(
    domain_id: UUID,
    request: Request,
    reassign_to_domain_id: UUID | None = Query(default=None),
    principal: Principal = Depends(require_role(Role.TENANT_ADMIN)),
    session: AsyncSession = Depends(get_tenant_db_session),
    service: TenantService = Depends(_get_tenant_service),
) -> DomainDeleteResponse:
    client_ip = request.client.host if request.client else None
    result = await service.delete_domain(
        domain_id=domain_id,
        reassign_to_domain_id=reassign_to_domain_id,
        principal=principal,
        ip_address=client_ip,
    )
    await session.commit()
    return result


@org_hierarchy_router.patch(
    "/domains/{domain_id}/members/{user_id}",
    response_model=DomainResponse,
    dependencies=[Depends(rate_limit_tenant("domains_write"))],
    responses={
        401: {"model": ErrorEnvelope},
        403: {"model": ErrorEnvelope},
        404: {"model": ErrorEnvelope},
    },
    summary="Update a user's per-membership role in a domain (tenant_admin or acting platform_admin)",
)
async def update_domain_member_role(
    domain_id: UUID,
    user_id: UUID,
    payload: DomainMemberRoleUpdateRequest,
    request: Request,
    principal: Principal = Depends(require_role(Role.TENANT_ADMIN)),
    session: AsyncSession = Depends(get_tenant_db_session),
    service: TenantService = Depends(_get_tenant_service),
) -> DomainResponse:
    client_ip = request.client.host if request.client else None
    result = await service.update_domain_member_role(
        domain_id=domain_id,
        user_id=user_id,
        payload=payload,
        principal=principal,
        ip_address=client_ip,
    )
    await session.commit()
    return result


@org_hierarchy_router.delete(
    "/domains/{domain_id}/members/{user_id}",
    response_model=DomainResponse,
    dependencies=[Depends(rate_limit_tenant("domains_write"))],
    responses={
        401: {"model": ErrorEnvelope},
        403: {"model": ErrorEnvelope},
        404: {"model": ErrorEnvelope},
    },
    summary="Remove a user from a domain (tenant_admin or acting platform_admin)",
)
async def remove_domain_member(
    domain_id: UUID,
    user_id: UUID,
    request: Request,
    principal: Principal = Depends(require_role(Role.TENANT_ADMIN)),
    session: AsyncSession = Depends(get_tenant_db_session),
    service: TenantService = Depends(_get_tenant_service),
) -> DomainResponse:
    client_ip = request.client.host if request.client else None
    result = await service.remove_domain_member(
        domain_id=domain_id,
        user_id=user_id,
        principal=principal,
        ip_address=client_ip,
    )
    await session.commit()
    return result


@org_hierarchy_router.patch(
    "/groups/{group_id}",
    response_model=GroupResponse,
    dependencies=[Depends(rate_limit_tenant("groups_write"))],
    responses={
        401: {"model": ErrorEnvelope},
        403: {"model": ErrorEnvelope},
        404: {"model": ErrorEnvelope},
        409: {"model": ErrorEnvelope},
    },
    summary="Update a group's name, slug, description, or domain (tenant_admin or acting platform_admin)",
)
async def update_group(
    group_id: UUID,
    payload: GroupUpdateRequest,
    request: Request,
    principal: Principal = Depends(require_role(Role.TENANT_ADMIN)),
    session: AsyncSession = Depends(get_tenant_db_session),
    service: TenantService = Depends(_get_tenant_service),
) -> GroupResponse:
    client_ip = request.client.host if request.client else None
    result = await service.update_group(
        group_id=group_id,
        payload=payload,
        principal=principal,
        ip_address=client_ip,
    )
    await session.commit()
    return result


@org_hierarchy_router.delete(
    "/groups/{group_id}",
    response_model=GroupDeleteResponse,
    dependencies=[Depends(rate_limit_tenant("groups_write"))],
    responses={
        401: {"model": ErrorEnvelope},
        403: {"model": ErrorEnvelope},
        404: {"model": ErrorEnvelope},
        409: {"model": ErrorEnvelope},
    },
    summary="Soft-delete a group (refuses if members/assets/agents remain unless reassign_to_group_id is given)",
)
async def delete_group(
    group_id: UUID,
    request: Request,
    reassign_to_group_id: UUID | None = Query(default=None),
    principal: Principal = Depends(require_role(Role.TENANT_ADMIN)),
    session: AsyncSession = Depends(get_tenant_db_session),
    service: TenantService = Depends(_get_tenant_service),
) -> GroupDeleteResponse:
    client_ip = request.client.host if request.client else None
    result = await service.delete_group(
        group_id=group_id,
        reassign_to_group_id=reassign_to_group_id,
        principal=principal,
        ip_address=client_ip,
    )
    await session.commit()
    return result


@org_hierarchy_router.patch(
    "/groups/{group_id}/members/{user_id}",
    response_model=GroupResponse,
    dependencies=[Depends(rate_limit_tenant("groups_write"))],
    responses={
        401: {"model": ErrorEnvelope},
        403: {"model": ErrorEnvelope},
        404: {"model": ErrorEnvelope},
    },
    summary="Update a user's per-membership role in a group (tenant_admin or acting platform_admin)",
)
async def update_group_member_role(
    group_id: UUID,
    user_id: UUID,
    payload: GroupMemberRoleUpdateRequest,
    request: Request,
    principal: Principal = Depends(require_role(Role.TENANT_ADMIN)),
    session: AsyncSession = Depends(get_tenant_db_session),
    service: TenantService = Depends(_get_tenant_service),
) -> GroupResponse:
    client_ip = request.client.host if request.client else None
    result = await service.update_group_member_role(
        group_id=group_id,
        user_id=user_id,
        payload=payload,
        principal=principal,
        ip_address=client_ip,
    )
    await session.commit()
    return result


@org_hierarchy_router.delete(
    "/groups/{group_id}/members/{user_id}",
    response_model=GroupResponse,
    dependencies=[Depends(rate_limit_tenant("groups_write"))],
    responses={
        401: {"model": ErrorEnvelope},
        403: {"model": ErrorEnvelope},
        404: {"model": ErrorEnvelope},
    },
    summary="Remove a user from a group (tenant_admin or acting platform_admin)",
)
async def remove_group_member(
    group_id: UUID,
    user_id: UUID,
    request: Request,
    principal: Principal = Depends(require_role(Role.TENANT_ADMIN)),
    session: AsyncSession = Depends(get_tenant_db_session),
    service: TenantService = Depends(_get_tenant_service),
) -> GroupResponse:
    client_ip = request.client.host if request.client else None
    result = await service.remove_group_member(
        group_id=group_id,
        user_id=user_id,
        principal=principal,
        ip_address=client_ip,
    )
    await session.commit()
    return result
