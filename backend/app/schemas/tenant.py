from __future__ import annotations

import re
from datetime import datetime
from typing import Any
from uuid import UUID

from pydantic import BaseModel, ConfigDict, EmailStr, Field, field_validator

from app.core.security import Role

_PASSWORD_UPPER_RE = re.compile(r"[A-Z]")
_PASSWORD_LOWER_RE = re.compile(r"[a-z]")
_PASSWORD_DIGIT_RE = re.compile(r"\d")
_PASSWORD_SYMBOL_RE = re.compile(r"[^A-Za-z0-9]")
_SLUG_PATTERN = r"^[a-z0-9][a-z0-9-]{1,78}[a-z0-9]$"


def _validate_strong_password(value: str) -> str:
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


class TenantSettingsPayload(BaseModel):
    """Per-tenant configurable security and operational policy settings."""

    model_config = ConfigDict(extra="forbid")

    mfa_required_for_admins: bool = True
    session_timeout_minutes: int = Field(default=15, ge=5, le=120)
    rate_limit_requests_per_minute: int = Field(default=120, ge=10, le=5000)
    allowed_email_domains: list[str] = Field(default_factory=list, max_length=25)
    default_environment: str = Field(default="prod", pattern=r"^(prod|staging|dev)$")


class TenantCreateRequest(BaseModel):
    """Platform-admin request to onboard a new tenant and issue its initial tenant_admin invite."""

    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=2, max_length=160)
    slug: str = Field(pattern=_SLUG_PATTERN)
    admin_email: EmailStr
    admin_full_name: str = Field(min_length=2, max_length=160)
    settings: TenantSettingsPayload | None = None


class TenantResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: UUID
    name: str
    slug: str
    is_active: bool
    status: str = "active"
    suspended_at: datetime | None = None
    suspended_reason: str | None = None
    deleted_at: datetime | None = None
    purge_after: datetime | None = None
    settings: dict[str, Any] = Field(default_factory=dict)
    created_at: datetime
    updated_at: datetime


class TenantUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str | None = Field(default=None, min_length=2, max_length=160)
    slug: str | None = Field(default=None, pattern=_SLUG_PATTERN)
    status: str | None = Field(default=None, pattern=r"^(active|suspended)$")
    reason: str | None = Field(default=None, min_length=3, max_length=400)


class TenantDeleteRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    reason: str = Field(min_length=3, max_length=400)


class TenantDeleteResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: UUID
    status: str = "pending_delete"
    deleted_at: datetime
    purge_after: datetime
    grace_period_days: int = 30


class TenantFirstAdminCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    email: EmailStr
    full_name: str = Field(min_length=2, max_length=160)
    password: str = Field(min_length=12, max_length=128)
    must_change_password: bool = True

    @field_validator("password")
    @classmethod
    def validate_password(cls, value: str) -> str:
        return _validate_strong_password(value)


class TenantListResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    items: list[TenantResponse]
    total: int


class TenantInviteCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    email: EmailStr
    full_name: str = Field(min_length=2, max_length=160)
    role: Role = Role.TENANT_ADMIN


class TenantInviteResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: UUID
    tenant_id: UUID
    email: EmailStr
    full_name: str
    role: Role
    invite_url: str | None = None
    expires_at: datetime
    accepted_at: datetime | None = None
    created_at: datetime


class TenantInviteListResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    items: list[TenantInviteResponse]
    total: int


class TenantOnboardResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    tenant: TenantResponse
    default_domain_id: UUID
    default_group_id: UUID
    invite: TenantInviteResponse


class AcceptInviteRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    token: str = Field(min_length=16, max_length=512)
    password: str = Field(min_length=12, max_length=128)
    full_name: str | None = Field(default=None, min_length=2, max_length=160)

    @field_validator("password")
    @classmethod
    def validate_password(cls, value: str) -> str:
        return _validate_strong_password(value)


class DomainCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=2, max_length=160)
    slug: str = Field(pattern=_SLUG_PATTERN)
    description: str | None = Field(default=None, max_length=400)


class DomainUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str | None = Field(default=None, min_length=2, max_length=160)
    slug: str | None = Field(default=None, pattern=_SLUG_PATTERN)
    description: str | None = Field(default=None, max_length=400)


class DomainDeleteResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: UUID
    deleted: bool = True
    deleted_at: datetime
    reassigned_to_domain_id: UUID | None = None


class MembershipRoleEntry(BaseModel):
    model_config = ConfigDict(extra="forbid")

    user_id: UUID
    role: Role


class DomainResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: UUID
    tenant_id: UUID
    name: str
    slug: str
    description: str | None = None
    members: list[MembershipRoleEntry] = Field(default_factory=list)
    group_ids: list[UUID] = Field(default_factory=list)
    created_at: datetime


class DomainListResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    items: list[DomainResponse]
    total: int


class DomainMemberAssignRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    user_id: UUID
    role: Role = Role.ANALYST


class DomainMemberRoleUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    role: Role


class GroupCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    domain_id: UUID | None = None
    name: str = Field(min_length=2, max_length=120)
    slug: str = Field(pattern=_SLUG_PATTERN)
    description: str | None = Field(default=None, max_length=400)


class GroupUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    domain_id: UUID | None = None
    name: str | None = Field(default=None, min_length=2, max_length=120)
    slug: str | None = Field(default=None, pattern=_SLUG_PATTERN)
    description: str | None = Field(default=None, max_length=400)


class GroupDeleteResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: UUID
    deleted: bool = True
    deleted_at: datetime
    reassigned_to_group_id: UUID | None = None


class GroupResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: UUID
    tenant_id: UUID
    domain_id: UUID
    name: str
    slug: str
    description: str | None = None
    members: list[MembershipRoleEntry] = Field(default_factory=list)
    member_ids: list[UUID] = Field(default_factory=list)
    created_at: datetime


class GroupListResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    items: list[GroupResponse]
    total: int


class GroupMemberAssignRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    user_id: UUID
    role: Role = Role.REMEDIATOR


class GroupMemberRoleUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    role: Role
