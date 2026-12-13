from __future__ import annotations

from collections.abc import Callable
from enum import StrEnum
from typing import Protocol
from uuid import UUID

from fastapi import Depends
from pydantic import BaseModel, ConfigDict

from app.core.errors import AuthenticationError, AuthorizationError
from app.core.logging import actor_id_ctx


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


class ScopedResource(Protocol):
    """Protocol implemented by domain objects subject to object-level authorization."""

    organization_id: UUID
    owner_team_id: UUID | None


async def get_current_principal() -> Principal:
    """Authentication dependency contract.

    Fail-closed by default in the scaffold module until the Authentication module
    wires JWT / session verification. Override via FastAPI dependency_overrides in tests.
    """
    raise AuthenticationError("Authentication credentials were not provided.")


def require_roles(*allowed_roles: Role) -> Callable[..., Principal]:
    """Dependency factory enforcing RBAC role membership on every protected route."""

    allowed = frozenset(allowed_roles)

    async def _checker(principal: Principal = Depends(get_current_principal)) -> Principal:
        actor_id_ctx.set(str(principal.user_id))
        if principal.role not in allowed:
            raise AuthorizationError(
                f"Role '{principal.role.value}' is not authorized to perform this action."
            )
        return principal

    return _checker


def enforce_object_access(
    principal: Principal,
    resource: ScopedResource,
    *,
    require_team_membership_for_remediator: bool = True,
) -> None:
    """Enforce tenant and team-level object authorization to prevent IDOR.

    - All roles are strictly isolated to their own organization_id.
    - Remediators may only access resources assigned to one of their teams when scoped.
    """
    if resource.organization_id != principal.organization_id:
        raise AuthorizationError("Access to resources outside your organization is forbidden.")

    if (
        require_team_membership_for_remediator
        and principal.role == Role.REMEDIATOR
        and resource.owner_team_id is not None
        and resource.owner_team_id not in principal.team_ids
    ):
        raise AuthorizationError("Access to resources outside your assigned teams is forbidden.")
