from __future__ import annotations

from datetime import datetime
from typing import Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, EmailStr, Field

from app.core.security import Role


class UserSummary(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: UUID
    organization_id: UUID
    email: EmailStr
    full_name: str
    role: Role
    team_ids: list[UUID]
    mfa_enabled: bool
    mfa_enrollment_required: bool = False
    must_change_password: bool = False
    is_active: bool
    auth_provider: str = "local"
    last_login_at: datetime | None = None


class LoginRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    email: EmailStr
    password: str = Field(min_length=1, max_length=256)


class LoginResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    mfa_required: bool
    mfa_enrollment_required: bool = False
    must_change_password: bool = False
    mfa_challenge_token: str | None = None
    access_token: str | None = None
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


class TokenResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    access_token: str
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
