from __future__ import annotations

from uuid import UUID

from fastapi import APIRouter, Depends, Query, Request, Response, status
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.org_hierarchy import org_hierarchy_router
from app.core.config import Settings, get_settings
from app.core.database import get_platform_db_session, get_tenant_db_session
from app.core.errors import ErrorEnvelope
from app.core.etag import apply_etag_or_304
from app.core.rate_limit import rate_limit_tenant
from app.core.security import Principal, Role, require_role
from app.repositories.audit_repository import AuditRepository
from app.repositories.iam_repository import IamRepository
from app.repositories.platform_repository import PlatformRepository
from app.repositories.tenant_repository import TenantRepository
from app.schemas.auth import UserSummary
from app.schemas.platform import TenantReactivateRequest
from app.schemas.tenant import (
    DomainCreateRequest,
    DomainListResponse,
    DomainMemberAssignRequest,
    DomainResponse,
    GroupCreateRequest,
    GroupListResponse,
    GroupMemberAssignRequest,
    GroupResponse,
    TenantCreateRequest,
    TenantDeleteRequest,
    TenantDeleteResponse,
    TenantFirstAdminCreateRequest,
    TenantInviteCreateRequest,
    TenantInviteListResponse,
    TenantInviteResponse,
    TenantListResponse,
    TenantOnboardResponse,
    TenantResponse,
    TenantSettingsPayload,
    TenantUpdateRequest,
)
from app.services.tenant_service import TenantService

tenants_v1_router = APIRouter(tags=["tenants"])
tenants_v1_router.include_router(org_hierarchy_router)


def get_tenant_service(
    session: AsyncSession = Depends(get_tenant_db_session),
    settings: Settings = Depends(get_settings),
) -> TenantService:
    return TenantService(
        tenant_repo=TenantRepository(session),
        iam_repo=IamRepository(session),
        audit_repo=AuditRepository(session),
        settings=settings,
    )


def get_platform_tenant_service(
    session: AsyncSession = Depends(get_platform_db_session),
    settings: Settings = Depends(get_settings),
) -> TenantService:
    return TenantService(
        tenant_repo=TenantRepository(session),
        iam_repo=IamRepository(session),
        audit_repo=AuditRepository(session),
        settings=settings,
        platform_repo=PlatformRepository(session),
    )


# ------------------------------------------------------------------
# Platform-admin tenant provisioning & onboarding
# ------------------------------------------------------------------
@tenants_v1_router.get(
    "/tenants",
    response_model=TenantListResponse,
    responses={401: {"model": ErrorEnvelope}, 403: {"model": ErrorEnvelope}},
    summary="List all tenants (platform_admin only)",
)
async def list_tenants(
    principal: Principal = Depends(require_role(Role.PLATFORM_ADMIN)),
    service: TenantService = Depends(get_platform_tenant_service),
) -> TenantListResponse:
    return await service.list_tenants(principal=principal)


@tenants_v1_router.post(
    "/tenants",
    response_model=TenantOnboardResponse,
    status_code=status.HTTP_201_CREATED,
    responses={
        401: {"model": ErrorEnvelope},
        403: {"model": ErrorEnvelope},
        409: {"model": ErrorEnvelope},
        422: {"model": ErrorEnvelope},
    },
    summary="Onboard a new tenant, default domain/group, and initial tenant_admin invite link",
)
async def onboard_tenant(
    payload: TenantCreateRequest,
    request: Request,
    principal: Principal = Depends(require_role(Role.PLATFORM_ADMIN)),
    session: AsyncSession = Depends(get_platform_db_session),
    service: TenantService = Depends(get_platform_tenant_service),
) -> TenantOnboardResponse:
    client_ip = request.client.host if request.client else None
    result = await service.onboard_tenant(
        payload=payload,
        principal=principal,
        ip_address=client_ip,
    )
    await session.commit()
    return result


@tenants_v1_router.patch(
    "/tenants/{tenant_id}",
    response_model=TenantResponse,
    responses={
        401: {"model": ErrorEnvelope},
        403: {"model": ErrorEnvelope},
        404: {"model": ErrorEnvelope},
        409: {"model": ErrorEnvelope},
        422: {"model": ErrorEnvelope},
    },
    summary="Update a tenant's name, slug, or status (platform_admin only)",
)
async def update_tenant(
    tenant_id: UUID,
    payload: TenantUpdateRequest,
    request: Request,
    principal: Principal = Depends(require_role(Role.PLATFORM_ADMIN)),
    session: AsyncSession = Depends(get_platform_db_session),
    service: TenantService = Depends(get_platform_tenant_service),
) -> TenantResponse:
    client_ip = request.client.host if request.client else None
    result = await service.update_tenant(
        tenant_id=tenant_id,
        payload=payload,
        principal=principal,
        ip_address=client_ip,
    )
    await session.commit()
    return result


@tenants_v1_router.delete(
    "/tenants/{tenant_id}",
    response_model=TenantDeleteResponse,
    responses={
        401: {"model": ErrorEnvelope},
        403: {"model": ErrorEnvelope},
        404: {"model": ErrorEnvelope},
        409: {"model": ErrorEnvelope},
    },
    summary="Soft-delete a tenant with a 30-day grace period after verifying a recent export exists (platform_admin only)",
)
async def delete_tenant(
    tenant_id: UUID,
    payload: TenantDeleteRequest,
    request: Request,
    principal: Principal = Depends(require_role(Role.PLATFORM_ADMIN)),
    session: AsyncSession = Depends(get_platform_db_session),
    service: TenantService = Depends(get_platform_tenant_service),
) -> TenantDeleteResponse:
    client_ip = request.client.host if request.client else None
    result = await service.soft_delete_tenant(
        tenant_id=tenant_id,
        reason=payload.reason,
        principal=principal,
        ip_address=client_ip,
    )
    await session.commit()
    return result


@tenants_v1_router.post(
    "/tenants/{tenant_id}/restore",
    response_model=TenantResponse,
    responses={
        401: {"model": ErrorEnvelope},
        403: {"model": ErrorEnvelope},
        404: {"model": ErrorEnvelope},
        409: {"model": ErrorEnvelope},
    },
    summary="Restore a pending_delete tenant within the 30-day grace period (platform_admin only)",
)
async def restore_tenant(
    tenant_id: UUID,
    request: Request,
    payload: TenantReactivateRequest | None = None,
    principal: Principal = Depends(require_role(Role.PLATFORM_ADMIN)),
    session: AsyncSession = Depends(get_platform_db_session),
    service: TenantService = Depends(get_platform_tenant_service),
) -> TenantResponse:
    client_ip = request.client.host if request.client else None
    result = await service.restore_tenant(
        tenant_id=tenant_id,
        reason=payload.reason if payload is not None else None,
        principal=principal,
        ip_address=client_ip,
    )
    await session.commit()
    return result


@tenants_v1_router.post(
    "/tenants/{tenant_id}/first-admin",
    response_model=UserSummary,
    status_code=status.HTTP_201_CREATED,
    responses={
        401: {"model": ErrorEnvelope},
        403: {"model": ErrorEnvelope},
        404: {"model": ErrorEnvelope},
        409: {"model": ErrorEnvelope},
        422: {"model": ErrorEnvelope},
    },
    summary="Create the initial active tenant_admin for a tenant that has none (platform_admin only)",
)
async def create_first_tenant_admin(
    tenant_id: UUID,
    payload: TenantFirstAdminCreateRequest,
    request: Request,
    principal: Principal = Depends(require_role(Role.PLATFORM_ADMIN)),
    session: AsyncSession = Depends(get_platform_db_session),
    service: TenantService = Depends(get_platform_tenant_service),
) -> UserSummary:
    client_ip = request.client.host if request.client else None
    result = await service.create_first_admin(
        tenant_id=tenant_id,
        payload=payload,
        principal=principal,
        ip_address=client_ip,
    )
    await session.commit()
    return result


@tenants_v1_router.get(
    "/tenants/{tenant_id}/invites",
    response_model=TenantInviteListResponse,
    responses={
        401: {"model": ErrorEnvelope},
        403: {"model": ErrorEnvelope},
        404: {"model": ErrorEnvelope},
    },
    summary="List invitations for a tenant (platform_admin only)",
)
async def list_tenant_invites_platform(
    tenant_id: UUID,
    principal: Principal = Depends(require_role(Role.PLATFORM_ADMIN)),
    service: TenantService = Depends(get_platform_tenant_service),
) -> TenantInviteListResponse:
    return await service.list_invites(tenant_id=tenant_id, principal=principal)


@tenants_v1_router.post(
    "/tenants/{tenant_id}/invites",
    response_model=TenantInviteResponse,
    status_code=status.HTTP_201_CREATED,
    responses={
        401: {"model": ErrorEnvelope},
        403: {"model": ErrorEnvelope},
        404: {"model": ErrorEnvelope},
        409: {"model": ErrorEnvelope},
    },
    summary="Issue an onboarding invite link built from FRONTEND_URL (platform_admin only)",
)
async def create_tenant_invite_platform(
    tenant_id: UUID,
    payload: TenantInviteCreateRequest,
    request: Request,
    principal: Principal = Depends(require_role(Role.PLATFORM_ADMIN)),
    session: AsyncSession = Depends(get_platform_db_session),
    service: TenantService = Depends(get_platform_tenant_service),
) -> TenantInviteResponse:
    client_ip = request.client.host if request.client else None
    result = await service.create_invite(
        tenant_id=tenant_id,
        payload=payload,
        principal=principal,
        ip_address=client_ip,
    )
    await session.commit()
    return result


@tenants_v1_router.post(
    "/tenants/{tenant_id}/invites/{invite_id}/resend",
    response_model=TenantInviteResponse,
    responses={
        401: {"model": ErrorEnvelope},
        403: {"model": ErrorEnvelope},
        404: {"model": ErrorEnvelope},
        409: {"model": ErrorEnvelope},
    },
    summary="Rotate token and extend expiry on a pending tenant invitation (platform_admin only)",
)
async def resend_tenant_invite_platform(
    tenant_id: UUID,
    invite_id: UUID,
    request: Request,
    principal: Principal = Depends(require_role(Role.PLATFORM_ADMIN)),
    session: AsyncSession = Depends(get_platform_db_session),
    service: TenantService = Depends(get_platform_tenant_service),
) -> TenantInviteResponse:
    client_ip = request.client.host if request.client else None
    result = await service.resend_invite(
        tenant_id=tenant_id,
        invite_id=invite_id,
        principal=principal,
        ip_address=client_ip,
    )
    await session.commit()
    return result


# ------------------------------------------------------------------
# Tenant-scoped settings & member invites (derived strictly from JWT tenant_id)
# ------------------------------------------------------------------
@tenants_v1_router.get(
    "/tenants/current/settings",
    response_model=TenantResponse,
    dependencies=[Depends(rate_limit_tenant("tenant_settings_read"))],
    responses={
        304: {"description": "Not Modified (ETag matched If-None-Match)"},
        401: {"model": ErrorEnvelope},
        403: {"model": ErrorEnvelope},
    },
    summary="Retrieve settings for the authenticated caller's tenant",
)
async def get_current_tenant_settings(
    request: Request,
    response: Response,
    principal: Principal = Depends(require_role(Role.TENANT_ADMIN, Role.AUDITOR)),
    service: TenantService = Depends(get_tenant_service),
) -> TenantResponse | Response:
    result = await service.get_current_tenant_settings(principal=principal)
    return apply_etag_or_304(request, response, result)


@tenants_v1_router.patch(
    "/tenants/current/settings",
    response_model=TenantResponse,
    dependencies=[Depends(rate_limit_tenant("tenant_settings_write"))],
    responses={401: {"model": ErrorEnvelope}, 403: {"model": ErrorEnvelope}},
    summary="Update settings for the authenticated caller's tenant (tenant_admin only)",
)
async def update_current_tenant_settings(
    payload: TenantSettingsPayload,
    request: Request,
    principal: Principal = Depends(require_role(Role.TENANT_ADMIN)),
    session: AsyncSession = Depends(get_tenant_db_session),
    service: TenantService = Depends(get_tenant_service),
) -> TenantResponse:
    client_ip = request.client.host if request.client else None
    result = await service.update_current_tenant_settings(
        payload=payload,
        principal=principal,
        ip_address=client_ip,
    )
    await session.commit()
    return result


@tenants_v1_router.get(
    "/tenants/current/invites",
    response_model=TenantInviteListResponse,
    dependencies=[Depends(rate_limit_tenant("tenant_invites_read"))],
    responses={401: {"model": ErrorEnvelope}, 403: {"model": ErrorEnvelope}},
    summary="List invitations in the caller's tenant (tenant_admin or acting platform_admin)",
)
async def list_current_tenant_invites(
    principal: Principal = Depends(require_role(Role.TENANT_ADMIN)),
    service: TenantService = Depends(get_tenant_service),
) -> TenantInviteListResponse:
    return await service.list_invites(tenant_id=principal.tenant_id, principal=principal)


@tenants_v1_router.post(
    "/tenants/current/invites",
    response_model=TenantInviteResponse,
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(rate_limit_tenant("tenant_invites"))],
    responses={
        401: {"model": ErrorEnvelope},
        403: {"model": ErrorEnvelope},
        409: {"model": ErrorEnvelope},
    },
    summary="Invite a user into the caller's own tenant using FRONTEND_URL",
)
async def create_current_tenant_invite(
    payload: TenantInviteCreateRequest,
    request: Request,
    principal: Principal = Depends(require_role(Role.TENANT_ADMIN)),
    session: AsyncSession = Depends(get_tenant_db_session),
    service: TenantService = Depends(get_tenant_service),
) -> TenantInviteResponse:
    client_ip = request.client.host if request.client else None
    result = await service.create_invite(
        tenant_id=principal.tenant_id,
        payload=payload,
        principal=principal,
        ip_address=client_ip,
    )
    await session.commit()
    return result


@tenants_v1_router.post(
    "/tenants/current/invites/{invite_id}/resend",
    response_model=TenantInviteResponse,
    dependencies=[Depends(rate_limit_tenant("tenant_invites"))],
    responses={
        401: {"model": ErrorEnvelope},
        403: {"model": ErrorEnvelope},
        404: {"model": ErrorEnvelope},
        409: {"model": ErrorEnvelope},
    },
    summary="Rotate token and extend expiry on a pending invite in the caller's tenant",
)
async def resend_current_tenant_invite(
    invite_id: UUID,
    request: Request,
    principal: Principal = Depends(require_role(Role.TENANT_ADMIN)),
    session: AsyncSession = Depends(get_tenant_db_session),
    service: TenantService = Depends(get_tenant_service),
) -> TenantInviteResponse:
    client_ip = request.client.host if request.client else None
    result = await service.resend_invite(
        tenant_id=principal.tenant_id,
        invite_id=invite_id,
        principal=principal,
        ip_address=client_ip,
    )
    await session.commit()
    return result


# ------------------------------------------------------------------
# Domains (Tenant -> Domain)
# ------------------------------------------------------------------
@tenants_v1_router.get(
    "/domains",
    response_model=DomainListResponse,
    dependencies=[Depends(rate_limit_tenant("domains_read"))],
    responses={401: {"model": ErrorEnvelope}, 403: {"model": ErrorEnvelope}},
    summary="List business-unit domains visible within the caller's tenant",
)
async def list_domains(
    principal: Principal = Depends(
        require_role(Role.TENANT_ADMIN, Role.ANALYST, Role.REMEDIATOR, Role.AUDITOR)
    ),
    service: TenantService = Depends(get_tenant_service),
) -> DomainListResponse:
    return await service.list_domains(principal=principal)


@tenants_v1_router.get(
    "/domains/{domain_id}",
    response_model=DomainResponse,
    dependencies=[Depends(rate_limit_tenant("domains_read"))],
    responses={
        401: {"model": ErrorEnvelope},
        403: {"model": ErrorEnvelope},
        404: {"model": ErrorEnvelope},
    },
    summary="Retrieve a business-unit domain inside the caller's tenant",
)
async def get_domain(
    domain_id: UUID,
    principal: Principal = Depends(
        require_role(Role.TENANT_ADMIN, Role.ANALYST, Role.REMEDIATOR, Role.AUDITOR)
    ),
    service: TenantService = Depends(get_tenant_service),
) -> DomainResponse:
    return await service.get_domain(domain_id=domain_id, principal=principal)


@tenants_v1_router.post(
    "/domains",
    response_model=DomainResponse,
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(rate_limit_tenant("domains_write"))],
    responses={
        401: {"model": ErrorEnvelope},
        403: {"model": ErrorEnvelope},
        409: {"model": ErrorEnvelope},
    },
    summary="Create a business-unit domain inside the caller's tenant (tenant_admin only)",
)
async def create_domain(
    payload: DomainCreateRequest,
    request: Request,
    principal: Principal = Depends(require_role(Role.TENANT_ADMIN)),
    session: AsyncSession = Depends(get_tenant_db_session),
    service: TenantService = Depends(get_tenant_service),
) -> DomainResponse:
    client_ip = request.client.host if request.client else None
    result = await service.create_domain(
        payload=payload,
        principal=principal,
        ip_address=client_ip,
    )
    await session.commit()
    return result


@tenants_v1_router.post(
    "/domains/{domain_id}/members",
    response_model=DomainResponse,
    dependencies=[Depends(rate_limit_tenant("domains_write"))],
    responses={
        401: {"model": ErrorEnvelope},
        403: {"model": ErrorEnvelope},
        404: {"model": ErrorEnvelope},
    },
    summary="Assign a tenant user to a domain with a per-membership role (tenant_admin only)",
)
async def assign_domain_member(
    domain_id: UUID,
    payload: DomainMemberAssignRequest,
    request: Request,
    principal: Principal = Depends(require_role(Role.TENANT_ADMIN)),
    session: AsyncSession = Depends(get_tenant_db_session),
    service: TenantService = Depends(get_tenant_service),
) -> DomainResponse:
    client_ip = request.client.host if request.client else None
    result = await service.assign_domain_member(
        domain_id=domain_id,
        payload=payload,
        principal=principal,
        ip_address=client_ip,
    )
    await session.commit()
    return result


# ------------------------------------------------------------------
# Groups (Domain -> Group)
# ------------------------------------------------------------------
@tenants_v1_router.get(
    "/groups",
    response_model=GroupListResponse,
    dependencies=[Depends(rate_limit_tenant("groups_read"))],
    responses={401: {"model": ErrorEnvelope}, 403: {"model": ErrorEnvelope}},
    summary="List groups visible within the caller's tenant and domain/group scope",
)
async def list_groups(
    domain_id: UUID | None = Query(default=None),
    principal: Principal = Depends(
        require_role(Role.TENANT_ADMIN, Role.ANALYST, Role.REMEDIATOR, Role.AUDITOR)
    ),
    service: TenantService = Depends(get_tenant_service),
) -> GroupListResponse:
    return await service.list_groups(principal=principal, domain_id=domain_id)


@tenants_v1_router.get(
    "/groups/{group_id}",
    response_model=GroupResponse,
    dependencies=[Depends(rate_limit_tenant("groups_read"))],
    responses={
        401: {"model": ErrorEnvelope},
        403: {"model": ErrorEnvelope},
        404: {"model": ErrorEnvelope},
    },
    summary="Retrieve a group inside the caller's tenant",
)
async def get_group(
    group_id: UUID,
    principal: Principal = Depends(
        require_role(Role.TENANT_ADMIN, Role.ANALYST, Role.REMEDIATOR, Role.AUDITOR)
    ),
    service: TenantService = Depends(get_tenant_service),
) -> GroupResponse:
    return await service.get_group(group_id=group_id, principal=principal)


@tenants_v1_router.post(
    "/groups",
    response_model=GroupResponse,
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(rate_limit_tenant("groups_write"))],
    responses={
        401: {"model": ErrorEnvelope},
        403: {"model": ErrorEnvelope},
        404: {"model": ErrorEnvelope},
        409: {"model": ErrorEnvelope},
    },
    summary="Create a group inside a domain in the caller's tenant (tenant_admin only)",
)
async def create_group(
    payload: GroupCreateRequest,
    request: Request,
    principal: Principal = Depends(require_role(Role.TENANT_ADMIN)),
    session: AsyncSession = Depends(get_tenant_db_session),
    service: TenantService = Depends(get_tenant_service),
) -> GroupResponse:
    client_ip = request.client.host if request.client else None
    result = await service.create_group(
        payload=payload,
        principal=principal,
        ip_address=client_ip,
    )
    await session.commit()
    return result


@tenants_v1_router.post(
    "/groups/{group_id}/members",
    response_model=GroupResponse,
    dependencies=[Depends(rate_limit_tenant("groups_write"))],
    responses={
        401: {"model": ErrorEnvelope},
        403: {"model": ErrorEnvelope},
        404: {"model": ErrorEnvelope},
    },
    summary="Assign a tenant user to a group with a per-membership role (tenant_admin only)",
)
async def assign_group_member(
    group_id: UUID,
    payload: GroupMemberAssignRequest,
    request: Request,
    principal: Principal = Depends(require_role(Role.TENANT_ADMIN)),
    session: AsyncSession = Depends(get_tenant_db_session),
    service: TenantService = Depends(get_tenant_service),
) -> GroupResponse:
    client_ip = request.client.host if request.client else None
    result = await service.assign_group_member(
        group_id=group_id,
        payload=payload,
        principal=principal,
        ip_address=client_ip,
    )
    await session.commit()
    return result
