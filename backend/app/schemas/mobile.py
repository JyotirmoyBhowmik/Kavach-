from __future__ import annotations

import re
from datetime import datetime
from typing import Literal
from uuid import UUID
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from app.models.mobile import ClientType, DigestFrequency, PushPlatform, PushProvider

_HH_MM_RE = re.compile(r"^([01]\d|2[0-3]):[0-5]\d$")
_PKCE_CHARSET_RE = re.compile(r"^[A-Za-z0-9._~-]{43,128}$")


# ------------------------------------------------------------------
# OIDC Authorization Code + PKCE (S256) schemas
# ------------------------------------------------------------------
class OidcPkceStartRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    tenant_slug: str = Field(min_length=2, max_length=80)
    redirect_uri: str = Field(min_length=8, max_length=512)
    code_challenge: str = Field(min_length=43, max_length=128)
    code_challenge_method: Literal["S256"] = "S256"
    client_type: ClientType = ClientType.MOBILE

    @field_validator("code_challenge")
    @classmethod
    def validate_code_challenge(cls, value: str) -> str:
        cleaned = value.strip()
        if not _PKCE_CHARSET_RE.fullmatch(cleaned):
            raise ValueError("code_challenge must be a valid 43-128 char base64url S256 digest.")
        return cleaned


class OidcPkceStartResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    authorization_url: str
    state: str
    nonce: str
    code_challenge_method: Literal["S256"] = "S256"
    expires_in: int


class OidcPkceExchangeRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    code: str = Field(min_length=4, max_length=2048)
    state: str = Field(min_length=16, max_length=4096)
    code_verifier: str = Field(min_length=43, max_length=128)
    redirect_uri: str = Field(min_length=8, max_length=512)
    device_name: str | None = Field(default=None, max_length=120)
    device_os: str | None = Field(default=None, max_length=64)
    app_version: str | None = Field(default=None, max_length=32)

    @field_validator("code_verifier")
    @classmethod
    def validate_code_verifier(cls, value: str) -> str:
        cleaned = value.strip()
        if not _PKCE_CHARSET_RE.fullmatch(cleaned):
            raise ValueError("code_verifier must be 43-128 RFC 7636 unreserved characters.")
        return cleaned


# ------------------------------------------------------------------
# Device Session schemas
# ------------------------------------------------------------------
class DeviceSessionResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: UUID
    tenant_id: UUID
    user_id: UUID
    client_type: ClientType
    device_name: str | None = None
    device_os: str | None = None
    app_version: str | None = None
    user_agent: str | None = None
    ip_address: str | None = None
    is_active: bool
    last_seen_at: datetime
    created_at: datetime
    revoked_at: datetime | None = None
    revoked_reason: str | None = None


class DeviceSessionListResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    items: list[DeviceSessionResponse]
    total: int
    limit: int
    next_cursor: str | None = None
    has_more: bool = False


class RevokeSessionResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: UUID
    revoked: bool = True
    revoked_at: datetime


class RevokeOtherSessionsRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    keep_session_id: UUID | None = None


class RevokeOtherSessionsResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    revoked_count: int
    revoked_session_ids: list[UUID] = Field(default_factory=list)


# ------------------------------------------------------------------
# Push Token & Notification Preferences schemas
# ------------------------------------------------------------------
class PushTokenRegisterRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    platform: PushPlatform
    provider: PushProvider
    token: str = Field(min_length=16, max_length=512)
    device_session_id: UUID | None = None
    device_name: str | None = Field(default=None, max_length=120)
    app_version: str | None = Field(default=None, max_length=32)

    @field_validator("token")
    @classmethod
    def strip_token(cls, value: str) -> str:
        cleaned = value.strip()
        if len(cleaned) < 16:
            raise ValueError("Push token must be at least 16 characters.")
        return cleaned

    @model_validator(mode="after")
    def validate_platform_provider_pair(self) -> PushTokenRegisterRequest:
        allowed: dict[PushPlatform, set[PushProvider]] = {
            PushPlatform.IOS: {PushProvider.APNS, PushProvider.FCM},
            PushPlatform.ANDROID: {PushProvider.FCM},
            PushPlatform.WEB: {PushProvider.WEBPUSH, PushProvider.FCM},
        }
        if self.provider not in allowed[self.platform]:
            raise ValueError(
                f"Provider '{self.provider.value}' is not supported for platform '{self.platform.value}'."
            )
        return self


class PushTokenResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: UUID
    tenant_id: UUID
    user_id: UUID
    device_session_id: UUID | None = None
    platform: PushPlatform
    provider: PushProvider
    token_preview: str
    device_name: str | None = None
    app_version: str | None = None
    is_active: bool
    last_seen_at: datetime
    created_at: datetime


class PushTokenListResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    items: list[PushTokenResponse]
    total: int


class PushTokenDeleteResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: UUID
    deleted: bool = True


class NotificationPreferencesResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: UUID
    tenant_id: UUID
    user_id: UUID
    push_enabled: bool
    email_enabled: bool
    slack_enabled: bool = False
    slack_handle: str | None = None
    slack_dm_enabled: bool = False
    critical_findings_enabled: bool
    high_findings_enabled: bool
    scan_completed_enabled: bool
    remediation_assigned_enabled: bool
    digest_frequency: DigestFrequency
    quiet_hours_start: str | None = None
    quiet_hours_end: str | None = None
    timezone: str
    updated_at: datetime


class NotificationPreferencesUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    push_enabled: bool | None = None
    email_enabled: bool | None = None
    slack_enabled: bool | None = None
    slack_handle: str | None = Field(default=None, max_length=120)
    slack_dm_enabled: bool | None = None
    critical_findings_enabled: bool | None = None
    high_findings_enabled: bool | None = None
    scan_completed_enabled: bool | None = None
    remediation_assigned_enabled: bool | None = None
    digest_frequency: DigestFrequency | None = None
    quiet_hours_start: str | None = None
    quiet_hours_end: str | None = None
    timezone: str | None = Field(default=None, min_length=2, max_length=64)

    @field_validator("slack_handle")
    @classmethod
    def clean_slack_handle(cls, value: str | None) -> str | None:
        if value is None:
            return None
        cleaned = value.strip()
        if not cleaned:
            return None
        if len(cleaned) > 120:
            raise ValueError("Slack handle must be 120 characters or fewer.")
        return cleaned

    @field_validator("quiet_hours_start", "quiet_hours_end")
    @classmethod
    def validate_hh_mm(cls, value: str | None) -> str | None:
        if value is None:
            return None
        cleaned = value.strip()
        if not cleaned:
            return None
        if not _HH_MM_RE.fullmatch(cleaned):
            raise ValueError("Quiet hours time must use 24-hour HH:MM format (e.g., 22:00).")
        return cleaned

    @field_validator("timezone")
    @classmethod
    def validate_timezone(cls, value: str | None) -> str | None:
        if value is None:
            return None
        cleaned = value.strip()
        try:
            ZoneInfo(cleaned)
        except (ZoneInfoNotFoundError, KeyError, ValueError) as exc:
            raise ValueError(f"Unsupported IANA timezone '{cleaned}'.") from exc
        return cleaned
