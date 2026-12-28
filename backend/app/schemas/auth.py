from __future__ import annotations

from datetime import datetime
from typing import Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, EmailStr, Field

from app.core.security import Role
from app.models.mobile import ClientType


class UserSummary(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: UUID
    tenant_id: UUID
    organization_id: UUID
    email: EmailStr
    full_name: str
    role: Role
    domain_ids: list[UUID] = Field(default_factory=list)
    group_ids: list[UUID] = Field(default_factory=list)
    team_ids: list[UUID] = Field(default_factory=list)
    domain_roles: dict[UUID, Role] = Field(default_factory=dict)
    group_roles: dict[UUID, Role] = Field(default_factory=dict)
    mfa_enabled: bool
    mfa_enrollment_required: bool = False
    must_change_password: bool = False
    is_active: bool
    auth_provider: str = "local"
    last_login_at: datetime | None = None


class SessionTenantSummary(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: UUID
    name: str
    slug: str
    is_active: bool
    status: str = "active"


class AuthSessionResponse(BaseModel):
    """Current authenticated user, tenant, and roles payload for frontend page loads."""

    model_config = ConfigDict(extra="forbid")

    authenticated: Literal[True] = True
    user: UserSummary
    tenant: SessionTenantSummary
    role: Role
    roles: list[Role] = Field(default_factory=list)
    domain_roles: dict[UUID, Role] = Field(default_factory=dict)
    group_roles: dict[UUID, Role] = Field(default_factory=dict)
    mfa_enabled: bool
    mfa_enrollment_required: bool = False
    must_change_password: bool = False


class LoginRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    email: EmailStr
    password: str = Field(min_length=1, max_length=256)
    tenant_slug: str | None = Field(default=None, min_length=2, max_length=80)
    client_type: ClientType = ClientType.WEB
    device_name: str | None = Field(default=None, max_length=120)
    device_os: str | None = Field(default=None, max_length=64)
    app_version: str | None = Field(default=None, max_length=32)


class LoginResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    mfa_required: bool
    mfa_enrollment_required: bool = False
    must_change_password: bool = False
    mfa_challenge_token: str | None = None
    access_token: str | None = None
    refresh_token: str | None = None
    session_id: UUID | None = None
    token_type: Literal["bearer"] = "bearer"
    expires_in: int
    user: UserSummary | None = None


class ChangePasswordRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    current_password: str = Field(min_length=1, max_length=256)
    new_password: str = Field(min_length=12, max_length=256)


class ChangePasswordResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    must_change_password: bool = False


class MfaVerifyLoginRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    mfa_challenge_token: str = Field(min_length=16, max_length=4096)
    code: str = Field(min_length=6, max_length=32)
    client_type: ClientType = ClientType.WEB
    device_name: str | None = Field(default=None, max_length=120)
    device_os: str | None = Field(default=None, max_length=64)
    app_version: str | None = Field(default=None, max_length=32)


class RefreshRequest(BaseModel):
    """Optional request body used by mobile clients passing refresh_token from secure storage."""

    model_config = ConfigDict(extra="forbid")

    refresh_token: str | None = Field(default=None, min_length=16, max_length=512)
    client_type: ClientType | None = None
    app_version: str | None = Field(default=None, max_length=32)


class LogoutRequest(BaseModel):
    """Optional request body used by mobile clients revoking a body-stored refresh token."""

    model_config = ConfigDict(extra="forbid")

    refresh_token: str | None = Field(default=None, min_length=16, max_length=512)
    client_type: ClientType | None = None


class TokenResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    access_token: str
    refresh_token: str | None = None
    session_id: UUID | None = None
    token_type: Literal["bearer"] = "bearer"
    expires_in: int
    user: UserSummary


class MfaEnrollResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    secret: str
    provisioning_uri: str
    recovery_codes: list[str]


class MfaConfirmRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    code: str = Field(pattern=r"^\d{6}$")


class MfaConfirmResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    mfa_enabled: bool


class LogoutResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    revoked: bool = True
