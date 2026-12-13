from __future__ import annotations

from uuid import UUID

from fastapi import APIRouter, Depends, Query, Request, status
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.database import get_db_session
from app.core.errors import ErrorEnvelope
from app.core.security import Principal, Role, require_role
from app.repositories.audit_repository import AuditRepository
from app.repositories.auth_repository import AuthRepository
from app.repositories.iam_repository import IamRepository
from app.schemas.auth import UserSummary
from app.schemas.iam import (
    AuditLogListResponse,
    TeamCreateRequest,
    TeamListResponse,
    TeamMemberAssignRequest,
    TeamResponse,
    UserCreateRequest,
    UserListResponse,
    UserRoleUpdateRequest,
    UserStatusUpdateRequest,
)
from app.services.iam_service import IamService

iam_v1_router = APIRouter(tags=["iam"])


def get_iam_service(session: AsyncSession = Depends(get_db_session)) -> IamService:
    return IamService(
        iam_repo=IamRepository(session),
        auth_repo=AuthRepository(session),
        audit_repo=AuditRepository(session),
    )


@iam_v1_router.get(
    "/users",
    response_model=UserListResponse,
    responses={401: {"model": ErrorEnvelope}, 403: {"model": ErrorEnvelope}},
    summary="List organization users (admin/auditor org-wide; analyst/remediator team-scoped)",
)
async def list_users(
    principal: Principal = Depends(
        require_role(Role.ADMIN, Role.ANALYST, Role.REMEDIATOR, Role.AUDITOR)
    ),
    service: IamService = Depends(get_iam_service),
) -> UserListResponse:
    return await service.list_users(principal=principal)


@iam_v1_router.post(
    "/users",
    response_model=UserSummary,
    status_code=status.HTTP_201_CREATED,
    responses={
        401: {"model": ErrorEnvelope},
        403: {"model": ErrorEnvelope},
        409: {"model": ErrorEnvelope},
        422: {"model": ErrorEnvelope},
    },
    summary="Create a new organization user (admin only)",
)
async def create_user(
    payload: UserCreateRequest,
    request: Request,
    principal: Principal = Depends(require_role(Role.ADMIN)),
    session: AsyncSession = Depends(get_db_session),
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
    responses={
        401: {"model": ErrorEnvelope},
        403: {"model": ErrorEnvelope},
        404: {"model": ErrorEnvelope},
    },
    summary="Update a user's RBAC role and record an audit log entry (admin only)",
)
async def update_user_role(
    user_id: UUID,
    payload: UserRoleUpdateRequest,
    request: Request,
    principal: Principal = Depends(require_role(Role.ADMIN)),
    session: AsyncSession = Depends(get_db_session),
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
    "/users/{user_id}/status",
    response_model=UserSummary,
    responses={
        401: {"model": ErrorEnvelope},
        403: {"model": ErrorEnvelope},
        404: {"model": ErrorEnvelope},
        409: {"model": ErrorEnvelope},
    },
    summary="Activate or deactivate a user account (admin only)",
)
async def update_user_status(
    user_id: UUID,
    payload: UserStatusUpdateRequest,
    request: Request,
    principal: Principal = Depends(require_role(Role.ADMIN)),
    session: AsyncSession = Depends(get_db_session),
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
    responses={401: {"model": ErrorEnvelope}, 403: {"model": ErrorEnvelope}},
    summary="List teams visible to caller (admin/auditor all org teams; others assigned teams)",
)
async def list_teams(
    principal: Principal = Depends(
        require_role(Role.ADMIN, Role.ANALYST, Role.REMEDIATOR, Role.AUDITOR)
    ),
    service: IamService = Depends(get_iam_service),
) -> TeamListResponse:
    return await service.list_teams(principal=principal)


@iam_v1_router.get(
    "/teams/{team_id}",
    response_model=TeamResponse,
    responses={
        401: {"model": ErrorEnvelope},
        403: {"model": ErrorEnvelope},
        404: {"model": ErrorEnvelope},
    },
    summary="Retrieve a team with strict team/organization object-level authorization",
)
async def get_team(
    team_id: UUID,
    request: Request,
    principal: Principal = Depends(
        require_role(Role.ADMIN, Role.ANALYST, Role.REMEDIATOR, Role.AUDITOR)
    ),
    session: AsyncSession = Depends(get_db_session),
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
    responses={
        401: {"model": ErrorEnvelope},
        403: {"model": ErrorEnvelope},
        409: {"model": ErrorEnvelope},
    },
    summary="Create a team inside the caller's organization (admin only)",
)
async def create_team(
    payload: TeamCreateRequest,
    request: Request,
    principal: Principal = Depends(require_role(Role.ADMIN)),
    session: AsyncSession = Depends(get_db_session),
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
    responses={
        401: {"model": ErrorEnvelope},
        403: {"model": ErrorEnvelope},
        404: {"model": ErrorEnvelope},
    },
    summary="Assign an organization user to a team (admin only)",
)
async def assign_team_member(
    team_id: UUID,
    payload: TeamMemberAssignRequest,
    request: Request,
    principal: Principal = Depends(require_role(Role.ADMIN)),
    session: AsyncSession = Depends(get_db_session),
    service: IamService = Depends(get_iam_service),
) -> TeamResponse:
    client_ip = request.client.host if request.client else None
    try:
        result = await service.assign_team_member(
            team_id=team_id,
            user_id=payload.user_id,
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
    responses={401: {"model": ErrorEnvelope}, 403: {"model": ErrorEnvelope}},
    summary="Query append-only organization audit_logs (admin and auditor only)",
)
async def list_audit_logs(
    action: str | None = Query(default=None, max_length=80),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    principal: Principal = Depends(require_role(Role.ADMIN, Role.AUDITOR)),
    service: IamService = Depends(get_iam_service),
) -> AuditLogListResponse:
    return await service.list_audit_logs(
        principal=principal,
        action=action,
        limit=limit,
        offset=offset,
    )
