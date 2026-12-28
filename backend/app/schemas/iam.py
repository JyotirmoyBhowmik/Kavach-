from __future__ import annotations

import re
from datetime import datetime
from typing import Any
from uuid import UUID

from pydantic import BaseModel, ConfigDict, EmailStr, Field, field_validator

from app.core.security import Role
from app.schemas.auth import UserSummary
from app.schemas.tenant import MembershipRoleEntry

_PASSWORD_UPPER_RE = re.compile(r"[A-Z]")
_PASSWORD_LOWER_RE = re.compile(r"[a-z]")
_PASSWORD_DIGIT_RE = re.compile(r"\d")
_PASSWORD_SYMBOL_RE = re.compile(r"[^A-Za-z0-9]")


class UserCreateRequest(BaseModel):
    """Create a user inside the caller's JWT tenant (client-supplied tenant_id is forbidden)."""

    model_config = ConfigDict(extra="forbid")

    email: EmailStr
    full_name: str = Field(min_length=2, max_length=160)
    password: str = Field(min_length=12, max_length=128)
    role: Role = Role.REMEDIATOR
    domain_ids: list[UUID] = Field(default_factory=list)
    group_ids: list[UUID] = Field(default_factory=list)
    team_ids: list[UUID] = Field(default_factory=list)

    @field_validator("password")
    @classmethod
    def validate_password_strength(cls, value: str) -> str:
        if not (
            _PASSWORD_UPPER_RE.search(value)
            and _PASSWORD_LOWER_RE.search(value)
            and _PASSWORD_DIGIT_RE.search(value)
            and _PASSWORD_SYMBOL_RE.search(value)
        ):
            raise ValueError(
                "Password must be at least 12 characters and include uppercase, lowercase, "
                "number, and special characters."
            )
        return value


class UserRoleUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    role: Role


class UserStatusUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    is_active: bool


class UserProfileUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    full_name: str | None = Field(default=None, min_length=2, max_length=160)
    email: EmailStr | None = None


class UserGroupsUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    group_ids: list[UUID] = Field(default_factory=list, max_length=50)
    role: Role | None = None


class UserSecurityActionResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    user_id: UUID
    action: str
    revoked_sessions: int = 0
    mfa_enabled: bool | None = None
    mfa_enrollment_required: bool | None = None
    must_change_password: bool | None = None
    executed_at: datetime


class UserListResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    items: list[UserSummary]
    total: int


class TeamCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=2, max_length=120)
    slug: str = Field(pattern=r"^[a-z0-9][a-z0-9-]{1,78}[a-z0-9]$")
    description: str | None = Field(default=None, max_length=400)
    domain_id: UUID | None = None


class TeamResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: UUID
    tenant_id: UUID
    organization_id: UUID
    domain_id: UUID
    name: str
    slug: str
    description: str | None = None
    member_ids: list[UUID] = Field(default_factory=list)
    members: list[MembershipRoleEntry] = Field(default_factory=list)
    created_at: datetime


class TeamListResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    items: list[TeamResponse]
    total: int


class TeamUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str | None = Field(default=None, min_length=2, max_length=120)
    slug: str | None = Field(default=None, pattern=r"^[a-z0-9][a-z0-9-]{1,78}[a-z0-9]$")
    description: str | None = Field(default=None, max_length=400)
    domain_id: UUID | None = None


class TeamDeleteResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: UUID
    deleted: bool = True
    deleted_at: datetime
    reassigned_to_team_id: UUID | None = None


class TeamMemberAssignRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    user_id: UUID
    role: Role = Role.REMEDIATOR


class TeamMemberRoleUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    role: Role


class AuditLogResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: UUID
    tenant_id: UUID
    organization_id: UUID
    actor_user_id: UUID | None
    actor_email: str | None
    action: str
    target_type: str
    target_id: str | None
    request_id: str | None
    ip_address: str | None
    outcome: str
    details: dict[str, Any]
    created_at: datetime


class AuditLogListResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    items: list[AuditLogResponse]
    total: int
    limit: int = 50
    next_cursor: str | None = None
    has_more: bool = False
