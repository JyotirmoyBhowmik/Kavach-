from __future__ import annotations

import logging
from collections.abc import Awaitable, Callable
from enum import StrEnum
from typing import Any, Protocol
from uuid import UUID

from fastapi import Depends, Request
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel, ConfigDict

from app.core.config import Settings, get_settings
from app.core.errors import AuthenticationError, AuthorizationError
from app.core.identity_provider import get_identity_provider
from app.core.logging import actor_id_ctx, request_id_ctx

logger = logging.getLogger("kavach.security")

_bearer_scheme = HTTPBearer(auto_error=False)


class Role(StrEnum):
    """Canonical RBAC roles across Kavach."""

    ADMIN = "admin"
    ANALYST = "analyst"
    REMEDIATOR = "remediator"
    AUDITOR = "auditor"
    EXECUTIVE = "executive"


class Principal(BaseModel):
    """Authenticated caller identity attached to every protected request."""

    model_config = ConfigDict(frozen=True)

    user_id: UUID
    organization_id: UUID
    email: str
    role: Role
    team_ids: tuple[UUID, ...] = ()
    mfa_verified: bool = False
    auth_provider: str = "local"


class ScopedResource(Protocol):
    """Protocol implemented by domain objects subject to object-level authorization."""

    organization_id: UUID
    owner_team_id: UUID | None


AuditDenialCallback = Callable[..., Awaitable[None]]


async def _noop_denial_recorder(**_kwargs: Any) -> None:
    return None


def get_denial_audit_recorder() -> AuditDenialCallback:
    """Dependency hook overridden by the app/tests to persist 403 denials into audit_logs."""
    return _noop_denial_recorder


async def get_current_principal(
    request: Request,
    credentials: HTTPAuthorizationCredentials | None = Depends(_bearer_scheme),
    settings: Settings = Depends(get_settings),
) -> Principal:
    """Verify Bearer access token via the active IdentityProvider (Local JWT or OIDC)."""
    if credentials is None or credentials.scheme.lower() != "bearer" or not credentials.credentials:
        raise AuthenticationError("Authentication credentials were not provided.")

    provider = get_identity_provider(settings)
    claims = provider.verify_bearer_token(credentials.credentials)

    if claims.user_id is None or claims.organization_id is None:
        raise AuthenticationError("Token is missing required user or organization bindings.")

    try:
        role = Role(claims.role)
    except ValueError as exc:
        raise AuthenticationError("Token carries an unrecognized role.") from exc

    principal = Principal(
        user_id=claims.user_id,
        organization_id=claims.organization_id,
        email=claims.email,
        role=role,
        team_ids=claims.team_ids,
        mfa_verified=claims.mfa_verified,
        auth_provider=claims.provider,
    )
    actor_id_ctx.set(str(principal.user_id))
    request.state.principal = principal
    return principal


def require_role(*allowed_roles: Role) -> Callable[..., Awaitable[Principal]]:
    """Reusable FastAPI dependency enforcing RBAC role membership and auditing denials."""

    allowed = frozenset(allowed_roles)

    async def _checker(
        request: Request,
        principal: Principal = Depends(get_current_principal),
        record_denial: AuditDenialCallback = Depends(get_denial_audit_recorder),
    ) -> Principal:
        actor_id_ctx.set(str(principal.user_id))
        if principal.role not in allowed:
            reason = f"Role '{principal.role.value}' is not authorized to perform this action."
            logger.warning(
                "RBAC permission denied",
                extra={
                    "role": principal.role.value,
                    "required_roles": sorted(r.value for r in allowed),
                    "path": request.url.path,
                    "method": request.method,
                },
            )
            await record_denial(
                organization_id=principal.organization_id,
                actor_user_id=principal.user_id,
                actor_email=principal.email,
                action="permission.denied",
                target_type="endpoint",
                target_id=f"{request.method} {request.url.path}",
                request_id=request_id_ctx.get(),
                ip_address=request.client.host if request.client else None,
                outcome="denied",
                details={
                    "reason": "insufficient_role",
                    "caller_role": principal.role.value,
                    "allowed_roles": sorted(r.value for r in allowed),
                },
            )
            raise AuthorizationError(reason)
        return principal

    return _checker


# Backward-compatible alias used in Module 1 routes
require_roles = require_role


def can_access_team_resource(principal: Principal, resource: ScopedResource) -> bool:
    """Return True if principal is allowed to access resource under org + team boundaries.

    Rules:
    - All roles are strictly isolated to their own organization_id.
    - Admin and Auditor have organization-wide visibility across all teams.
    - Other roles (analyst, remediator, executive) only access team-owned assets/findings
      belonging to one of their assigned teams.
    """
    if resource.organization_id != principal.organization_id:
        return False

    if principal.role in (Role.ADMIN, Role.AUDITOR):
        return True

    if resource.owner_team_id is None:
        return True

    return resource.owner_team_id in principal.team_ids


def enforce_object_access(
    principal: Principal,
    resource: ScopedResource,
    *,
    require_team_membership_for_remediator: bool = True,
) -> None:
    """Enforce tenant and team-level object authorization to prevent IDOR."""
    if resource.organization_id != principal.organization_id:
        raise AuthorizationError("Access to resources outside your organization is forbidden.")

    if principal.role in (Role.ADMIN, Role.AUDITOR):
        return

    if (
        require_team_membership_for_remediator
        and resource.owner_team_id is not None
        and resource.owner_team_id not in principal.team_ids
    ):
        raise AuthorizationError("Access to resources outside your assigned teams is forbidden.")


async def enforce_object_access_with_audit(
    principal: Principal,
    resource: ScopedResource,
    *,
    target_type: str,
    target_id: str,
    record_denial: AuditDenialCallback | None = None,
    ip_address: str | None = None,
) -> None:
    """Enforce object-level authorization and append a permission.denied audit record on failure."""
    if not can_access_team_resource(principal, resource):
        reason = (
            "cross_organization_idor"
            if resource.organization_id != principal.organization_id
            else "cross_team_idor"
        )
        if record_denial is not None:
            await record_denial(
                organization_id=principal.organization_id,
                actor_user_id=principal.user_id,
                actor_email=principal.email,
                action="permission.denied",
                target_type=target_type,
                target_id=target_id,
                request_id=request_id_ctx.get(),
                ip_address=ip_address,
                outcome="denied",
                details={
                    "reason": reason,
                    "caller_role": principal.role.value,
                    "resource_org_id": str(resource.organization_id),
                    "resource_team_id": str(resource.owner_team_id)
                    if resource.owner_team_id
                    else None,
                },
            )
        if resource.organization_id != principal.organization_id:
            raise AuthorizationError("Access to resources outside your organization is forbidden.")
        raise AuthorizationError("Access to resources outside your assigned teams is forbidden.")
