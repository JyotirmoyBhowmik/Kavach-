from __future__ import annotations

from uuid import UUID

from fastapi import APIRouter, Depends, Query, Request, Response, status
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.database import get_tenant_db_session
from app.core.errors import ErrorEnvelope
from app.core.etag import apply_etag_or_304
from app.core.rate_limit import rate_limit_tenant
from app.core.security import Principal, Role, require_role
from app.repositories.audit_repository import AuditRepository
from app.repositories.auth_repository import AuthRepository
from app.repositories.iam_repository import IamRepository
from app.repositories.session_repository import SessionRepository
from app.repositories.tenant_repository import TenantRepository
from app.schemas.auth import UserSummary
from app.schemas.iam import (
    AuditLogListResponse,
    TeamCreateRequest,
    TeamDeleteResponse,
    TeamListResponse,
    TeamMemberAssignRequest,
    TeamMemberRoleUpdateRequest,
    TeamResponse,
    TeamUpdateRequest,
    UserCreateRequest,
    UserGroupsUpdateRequest,
    UserListResponse,
    UserProfileUpdateRequest,
    UserRoleUpdateRequest,
    UserSecurityActionResponse,
    UserStatusUpdateRequest,
)
from app.services.iam_service import IamService

iam_v1_router = APIRouter(tags=["iam"])


def get_iam_service(session: AsyncSession = Depends(get_tenant_db_session)) -> IamService:
    return IamService(
        iam_repo=IamRepository(session),
        auth_repo=AuthRepository(session),
        audit_repo=AuditRepository(session),
        session_repo=SessionRepository(session),
        tenant_repo=TenantRepository(session),
    )


@iam_v1_router.get(
    "/users",
    response_model=UserListResponse,
    dependencies=[Depends(rate_limit_tenant("iam_users_read"))],
    responses={401: {"model": ErrorEnvelope}, 403: {"model": ErrorEnvelope}},
    summary="List tenant users (tenant_admin/auditor tenant-wide; analyst/remediator group-scoped)",
)
async def list_users(
    principal: Principal = Depends(
        require_role(Role.TENANT_ADMIN, Role.ANALYST, Role.REMEDIATOR, Role.AUDITOR)
    ),
    service: IamService = Depends(get_iam_service),
) -> UserListResponse:
    return await service.list_users(principal=principal)


@iam_v1_router.post(
    "/users",
    response_model=UserSummary,
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(rate_limit_tenant("iam_users_write"))],
    responses={
        401: {"model": ErrorEnvelope},
        403: {"model": ErrorEnvelope},
        409: {"model": ErrorEnvelope},
        422: {"model": ErrorEnvelope},
    },
    summary="Create a new user inside the caller's tenant (tenant_admin only)",
)
async def create_user(
    payload: UserCreateRequest,
    request: Request,
    principal: Principal = Depends(require_role(Role.TENANT_ADMIN)),
    session: AsyncSession = Depends(get_tenant_db_session),
    service: IamService = Depends(get_iam_service),
) -> UserSummary:
    client_ip = request.client.host if request.client else None
    result = await service.create_user(
        payload=payload,
        principal=principal,
        ip_address=client_ip,
    )
    await session.commit()
    return result


@iam_v1_router.patch(
    "/users/{user_id}/role",
    response_model=UserSummary,
    dependencies=[Depends(rate_limit_tenant("iam_users_write"))],
    responses={
        401: {"model": ErrorEnvelope},
        403: {"model": ErrorEnvelope},
        404: {"model": ErrorEnvelope},
    },
    summary="Update a user's RBAC role inside the caller's tenant (tenant_admin only)",
)
async def update_user_role(
    user_id: UUID,
    payload: UserRoleUpdateRequest,
    request: Request,
    principal: Principal = Depends(require_role(Role.TENANT_ADMIN)),
    session: AsyncSession = Depends(get_tenant_db_session),
    service: IamService = Depends(get_iam_service),
) -> UserSummary:
    client_ip = request.client.host if request.client else None
    try:
        result = await service.update_user_role(
            user_id=user_id,
            new_role=payload.role,
            principal=principal,
            ip_address=client_ip,
        )
        await session.commit()
        return result
    except Exception:
        await session.commit()
        raise


@iam_v1_router.patch(
    "/teams/{team_id}",
    response_model=TeamResponse,
    dependencies=[Depends(rate_limit_tenant("iam_teams_write"))],
    responses={
        401: {"model": ErrorEnvelope},
        403: {"model": ErrorEnvelope},
        404: {"model": ErrorEnvelope},
        409: {"model": ErrorEnvelope},
    },
    summary="Update a group/team name, slug, description, or domain (tenant_admin only)",
)
async def update_team(
    team_id: UUID,
    payload: TeamUpdateRequest,
    request: Request,
    principal: Principal = Depends(require_role(Role.TENANT_ADMIN)),
    session: AsyncSession = Depends(get_tenant_db_session),
    service: IamService = Depends(get_iam_service),
) -> TeamResponse:
    client_ip = request.client.host if request.client else None
    result = await service.update_team(
        team_id=team_id,
        payload=payload,
        principal=principal,
        ip_address=client_ip,
    )
    await session.commit()
    return result


@iam_v1_router.delete(
    "/teams/{team_id}",
    response_model=TeamDeleteResponse,
    dependencies=[Depends(rate_limit_tenant("iam_teams_write"))],
    responses={
        401: {"model": ErrorEnvelope},
        403: {"model": ErrorEnvelope},
        404: {"model": ErrorEnvelope},
        409: {"model": ErrorEnvelope},
    },
    summary="Soft-delete a group/team; refuses if members/assets exist unless reassign_to_team_id is given",
)
async def delete_team(
    team_id: UUID,
    request: Request,
    reassign_to_team_id: UUID | None = Query(default=None),
    principal: Principal = Depends(require_role(Role.TENANT_ADMIN)),
    session: AsyncSession = Depends(get_tenant_db_session),
    service: IamService = Depends(get_iam_service),
) -> TeamDeleteResponse:
    client_ip = request.client.host if request.client else None
    result = await service.soft_delete_team(
        team_id=team_id,
        reassign_to_team_id=reassign_to_team_id,
        principal=principal,
        ip_address=client_ip,
    )
    await session.commit()
    return result


@iam_v1_router.patch(
    "/teams/{team_id}/members/{user_id}",
    response_model=TeamResponse,
    dependencies=[Depends(rate_limit_tenant("iam_teams_write"))],
    responses={
        401: {"model": ErrorEnvelope},
        403: {"model": ErrorEnvelope},
        404: {"model": ErrorEnvelope},
    },
    summary="Update a user's per-membership role within a group/team (tenant_admin only)",
)
async def update_team_member_role(
    team_id: UUID,
    user_id: UUID,
    payload: TeamMemberRoleUpdateRequest,
    request: Request,
    principal: Principal = Depends(require_role(Role.TENANT_ADMIN)),
    session: AsyncSession = Depends(get_tenant_db_session),
    service: IamService = Depends(get_iam_service),
) -> TeamResponse:
    client_ip = request.client.host if request.client else None
    result = await service.update_team_member_role(
        team_id=team_id,
        user_id=user_id,
        payload=payload,
        principal=principal,
        ip_address=client_ip,
    )
    await session.commit()
    return result


@iam_v1_router.delete(
    "/teams/{team_id}/members/{user_id}",
    response_model=TeamResponse,
    dependencies=[Depends(rate_limit_tenant("iam_teams_write"))],
    responses={
        401: {"model": ErrorEnvelope},
        403: {"model": ErrorEnvelope},
        404: {"model": ErrorEnvelope},
    },
    summary="Remove a user from a group/team (tenant_admin only)",
)
async def remove_team_member(
    team_id: UUID,
    user_id: UUID,
    request: Request,
    principal: Principal = Depends(require_role(Role.TENANT_ADMIN)),
    session: AsyncSession = Depends(get_tenant_db_session),
    service: IamService = Depends(get_iam_service),
) -> TeamResponse:
    client_ip = request.client.host if request.client else None
    result = await service.remove_team_member(
        team_id=team_id,
        user_id=user_id,
        principal=principal,
        ip_address=client_ip,
    )
    await session.commit()
    return result


@iam_v1_router.patch(
    "/users/{user_id}",
    response_model=UserSummary,
    dependencies=[Depends(rate_limit_tenant("iam_users_write"))],
    responses={
        401: {"model": ErrorEnvelope},
        403: {"model": ErrorEnvelope},
        404: {"model": ErrorEnvelope},
        409: {"model": ErrorEnvelope},
        422: {"model": ErrorEnvelope},
    },
    summary="Update a user's profile (full_name or email) inside the caller's tenant (tenant_admin only)",
)
async def update_user_profile(
    user_id: UUID,
    payload: UserProfileUpdateRequest,
    request: Request,
    principal: Principal = Depends(require_role(Role.TENANT_ADMIN)),
    session: AsyncSession = Depends(get_tenant_db_session),
    service: IamService = Depends(get_iam_service),
) -> UserSummary:
    client_ip = request.client.host if request.client else None
    result = await service.update_user_profile(
        user_id=user_id,
        payload=payload,
        principal=principal,
        ip_address=client_ip,
    )
    await session.commit()
    return result


@iam_v1_router.post(
    "/users/{user_id}/mfa/reset",
    response_model=UserSecurityActionResponse,
    dependencies=[Depends(rate_limit_tenant("iam_users_write"))],
    responses={
        401: {"model": ErrorEnvelope},
        403: {"model": ErrorEnvelope},
        404: {"model": ErrorEnvelope},
    },
    summary="Reset a user's TOTP MFA enrollment and recovery codes and revoke sessions (tenant_admin only)",
)
async def reset_user_mfa(
    user_id: UUID,
    request: Request,
    principal: Principal = Depends(require_role(Role.TENANT_ADMIN)),
    session: AsyncSession = Depends(get_tenant_db_session),
    service: IamService = Depends(get_iam_service),
) -> UserSecurityActionResponse:
    client_ip = request.client.host if request.client else None
    result = await service.reset_user_mfa(
        user_id=user_id,
        principal=principal,
        ip_address=client_ip,
    )
    await session.commit()
    return result


@iam_v1_router.post(
    "/users/{user_id}/force-password-reset",
    response_model=UserSecurityActionResponse,
    dependencies=[Depends(rate_limit_tenant("iam_users_write"))],
    responses={
        401: {"model": ErrorEnvelope},
        403: {"model": ErrorEnvelope},
        404: {"model": ErrorEnvelope},
    },
    summary="Require password rotation on next login and revoke active sessions (tenant_admin only)",
)
async def force_user_password_reset(
    user_id: UUID,
    request: Request,
    principal: Principal = Depends(require_role(Role.TENANT_ADMIN)),
    session: AsyncSession = Depends(get_tenant_db_session),
    service: IamService = Depends(get_iam_service),
) -> UserSecurityActionResponse:
    client_ip = request.client.host if request.client else None
    result = await service.force_password_reset(
        user_id=user_id,
        principal=principal,
        ip_address=client_ip,
    )
    await session.commit()
    return result


@iam_v1_router.post(
    "/users/{user_id}/sessions/revoke",
    response_model=UserSecurityActionResponse,
    dependencies=[Depends(rate_limit_tenant("iam_users_write"))],
    responses={
        401: {"model": ErrorEnvelope},
        403: {"model": ErrorEnvelope},
        404: {"model": ErrorEnvelope},
    },
    summary="Revoke all active web and mobile sessions and refresh tokens for a user (tenant_admin only)",
)
async def revoke_all_user_sessions(
    user_id: UUID,
    request: Request,
    principal: Principal = Depends(require_role(Role.TENANT_ADMIN)),
    session: AsyncSession = Depends(get_tenant_db_session),
    service: IamService = Depends(get_iam_service),
) -> UserSecurityActionResponse:
    client_ip = request.client.host if request.client else None
    result = await service.revoke_all_user_sessions(
        user_id=user_id,
        principal=principal,
        ip_address=client_ip,
    )
    await session.commit()
    return result


@iam_v1_router.put(
    "/users/{user_id}/groups",
    response_model=UserSummary,
    dependencies=[Depends(rate_limit_tenant("iam_users_write"))],
    responses={
        401: {"model": ErrorEnvelope},
        403: {"model": ErrorEnvelope},
        404: {"model": ErrorEnvelope},
    },
    summary="Replace a user's group memberships inside the caller's tenant (tenant_admin only)",
)
async def replace_user_groups(
    user_id: UUID,
    payload: UserGroupsUpdateRequest,
    request: Request,
    principal: Principal = Depends(require_role(Role.TENANT_ADMIN)),
    session: AsyncSession = Depends(get_tenant_db_session),
    service: IamService = Depends(get_iam_service),
) -> UserSummary:
    client_ip = request.client.host if request.client else None
    result = await service.replace_user_groups(
        user_id=user_id,
        payload=payload,
        principal=principal,
        ip_address=client_ip,
    )
    await session.commit()
    return result


@iam_v1_router.patch(
    "/users/{user_id}/status",
    response_model=UserSummary,
    dependencies=[Depends(rate_limit_tenant("iam_users_write"))],
    responses={
        401: {"model": ErrorEnvelope},
        403: {"model": ErrorEnvelope},
        404: {"model": ErrorEnvelope},
        409: {"model": ErrorEnvelope},
    },
    summary="Activate or deactivate a user inside the caller's tenant (tenant_admin only)",
)
async def update_user_status(
    user_id: UUID,
    payload: UserStatusUpdateRequest,
    request: Request,
    principal: Principal = Depends(require_role(Role.TENANT_ADMIN)),
    session: AsyncSession = Depends(get_tenant_db_session),
    service: IamService = Depends(get_iam_service),
) -> UserSummary:
    client_ip = request.client.host if request.client else None
    try:
        result = await service.update_user_status(
            user_id=user_id,
            is_active=payload.is_active,
            principal=principal,
            ip_address=client_ip,
        )
        await session.commit()
        return result
    except Exception:
        await session.commit()
        raise


@iam_v1_router.get(
    "/teams",
    response_model=TeamListResponse,
    dependencies=[Depends(rate_limit_tenant("iam_teams_read"))],
    responses={401: {"model": ErrorEnvelope}, 403: {"model": ErrorEnvelope}},
    summary="List groups/teams visible to caller inside their tenant",
)
async def list_teams(
    principal: Principal = Depends(
        require_role(Role.TENANT_ADMIN, Role.ANALYST, Role.REMEDIATOR, Role.AUDITOR)
    ),
    service: IamService = Depends(get_iam_service),
) -> TeamListResponse:
    return await service.list_teams(principal=principal)


@iam_v1_router.get(
    "/teams/{team_id}",
    response_model=TeamResponse,
    dependencies=[Depends(rate_limit_tenant("iam_teams_read"))],
    responses={
        401: {"model": ErrorEnvelope},
        403: {"model": ErrorEnvelope},
        404: {"model": ErrorEnvelope},
    },
    summary="Retrieve a group/team with strict tenant and group object-level authorization",
)
async def get_team(
    team_id: UUID,
    request: Request,
    principal: Principal = Depends(
        require_role(Role.TENANT_ADMIN, Role.ANALYST, Role.REMEDIATOR, Role.AUDITOR)
    ),
    session: AsyncSession = Depends(get_tenant_db_session),
    service: IamService = Depends(get_iam_service),
) -> TeamResponse:
    client_ip = request.client.host if request.client else None
    try:
        return await service.get_team(
            team_id=team_id,
            principal=principal,
            ip_address=client_ip,
        )
    except Exception:
        await session.commit()
        raise


@iam_v1_router.post(
    "/teams",
    response_model=TeamResponse,
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(rate_limit_tenant("iam_teams_write"))],
    responses={
        401: {"model": ErrorEnvelope},
        403: {"model": ErrorEnvelope},
        409: {"model": ErrorEnvelope},
    },
    summary="Create a group/team inside the caller's tenant (tenant_admin only)",
)
async def create_team(
    payload: TeamCreateRequest,
    request: Request,
    principal: Principal = Depends(require_role(Role.TENANT_ADMIN)),
    session: AsyncSession = Depends(get_tenant_db_session),
    service: IamService = Depends(get_iam_service),
) -> TeamResponse:
    client_ip = request.client.host if request.client else None
    result = await service.create_team(
        payload=payload,
        principal=principal,
        ip_address=client_ip,
    )
    await session.commit()
    return result


@iam_v1_router.post(
    "/teams/{team_id}/members",
    response_model=TeamResponse,
    dependencies=[Depends(rate_limit_tenant("iam_teams_write"))],
    responses={
        401: {"model": ErrorEnvelope},
        403: {"model": ErrorEnvelope},
        404: {"model": ErrorEnvelope},
    },
    summary="Assign a tenant user to a group/team with a per-membership role (tenant_admin only)",
)
async def assign_team_member(
    team_id: UUID,
    payload: TeamMemberAssignRequest,
    request: Request,
    principal: Principal = Depends(require_role(Role.TENANT_ADMIN)),
    session: AsyncSession = Depends(get_tenant_db_session),
    service: IamService = Depends(get_iam_service),
) -> TeamResponse:
    client_ip = request.client.host if request.client else None
    try:
        result = await service.assign_team_member(
            team_id=team_id,
            user_id=payload.user_id,
            role=payload.role,
            principal=principal,
            ip_address=client_ip,
        )
        await session.commit()
        return result
    except Exception:
        await session.commit()
        raise


@iam_v1_router.get(
    "/audit-logs",
    response_model=AuditLogListResponse,
    dependencies=[Depends(rate_limit_tenant("iam_audit_read"))],
    responses={
        304: {"description": "Not Modified (ETag matched If-None-Match)"},
        400: {"model": ErrorEnvelope, "description": "Malformed pagination cursor"},
        401: {"model": ErrorEnvelope},
        403: {"model": ErrorEnvelope},
    },
    summary="Query append-only tenant-scoped audit_logs with cursor pagination (tenant_admin and auditor only)",
)
async def list_audit_logs(
    request: Request,
    response: Response,
    action: str | None = Query(default=None, max_length=80),
    cursor: str | None = Query(default=None, max_length=512),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    principal: Principal = Depends(require_role(Role.TENANT_ADMIN, Role.AUDITOR)),
    service: IamService = Depends(get_iam_service),
) -> AuditLogListResponse | Response:
    result = await service.list_audit_logs(
        principal=principal,
        action=action,
        limit=limit,
        offset=offset,
        cursor=cursor,
    )
    return apply_etag_or_304(request, response, result)
