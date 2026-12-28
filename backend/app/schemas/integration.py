from __future__ import annotations

from datetime import datetime
from typing import Any, Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.models.integration import TicketingProvider, WebhookDeliveryStatus

ALLOWED_API_KEY_SCOPES: tuple[str, ...] = (
    "findings:read",
    "findings:write",
    "assets:read",
    "assets:write",
    "scans:read",
    "scans:write",
    "tickets:write",
    "integrations:read",
    "integrations:write",
    "dashboards:read",
    "reports:read",
)

ALLOWED_WEBHOOK_EVENTS: tuple[str, ...] = (
    "finding.created",
    "finding.status_changed",
    "finding.assigned",
    "finding.sla_approaching",
    "finding.sla_breached",
    "finding.exception_expired",
    "ticket.created",
    "ticket.synced",
)


# ------------------------------------------------------------------
# Jira & ServiceNow Ticketing Integration Schemas
# ------------------------------------------------------------------
class TicketingIntegrationUpsertRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=2, max_length=120)
    base_url: str = Field(min_length=10, max_length=512)
    project_or_table: str = Field(min_length=1, max_length=120)
    default_issue_type: str = Field(default="Task", min_length=1, max_length=80)
    is_enabled: bool = True
    two_way_sync_enabled: bool = True
    auth_email_or_username: str | None = Field(default=None, max_length=200)
    api_token_or_password: str | None = Field(default=None, max_length=1024)
    clear_api_token: bool = False
    webhook_secret: str | None = Field(default=None, max_length=256)
    rotate_webhook_secret: bool = False
    inbound_status_map: dict[str, str] = Field(default_factory=dict)
    outbound_status_map: dict[str, str] = Field(default_factory=dict)

    @field_validator("name", "base_url", "project_or_table", "default_issue_type")
    @classmethod
    def strip_text(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("Field cannot be blank.")
        return cleaned


class TicketingIntegrationResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: UUID
    tenant_id: UUID
    provider: TicketingProvider
    name: str
    base_url: str
    project_or_table: str
    default_issue_type: str
    is_enabled: bool
    two_way_sync_enabled: bool
    auth_email_or_username: str | None = None
    credentials_configured: bool = False
    webhook_secret_configured: bool = False
    webhook_secret_prefix: str | None = None
    inbound_webhook_url: str
    inbound_status_map: dict[str, str] = Field(default_factory=dict)
    outbound_status_map: dict[str, str] = Field(default_factory=dict)
    last_sync_at: datetime | None = None
    last_error: str | None = None
    created_at: datetime
    updated_at: datetime
    # Shown-once only immediately after rotate_webhook_secret=True or initial auto-generated secret
    generated_webhook_secret_once: str | None = None


class TicketingIntegrationListResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    items: list[TicketingIntegrationResponse]
    total: int


class FindingTicketCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    provider: TicketingProvider
    summary_override: str | None = Field(default=None, max_length=220)
    issue_type_override: str | None = Field(default=None, max_length=80)
    priority: str | None = Field(default=None, max_length=40)


class FindingTicketResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: UUID
    tenant_id: UUID
    finding_id: UUID
    integration_id: UUID
    provider: TicketingProvider
    external_ticket_id: str
    external_ticket_key: str
    external_url: str | None = None
    external_status: str
    kavach_status: str
    sync_direction: str
    last_synced_at: datetime
    last_error: str | None = None
    created_at: datetime
    updated_at: datetime


class FindingTicketListResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    items: list[FindingTicketResponse]
    total: int


class TicketingWebhookAckResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    accepted: bool
    provider: TicketingProvider
    external_ticket_key: str
    finding_id: UUID | None = None
    previous_status: str | None = None
    new_status: str | None = None
    transitioned: bool = False
    message: str


# ------------------------------------------------------------------
# Automation API Key Schemas
# ------------------------------------------------------------------
class ApiKeyCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=2, max_length=120)
    description: str | None = Field(default=None, max_length=300)
    role: Literal["tenant_admin", "analyst", "remediator", "auditor"] = "analyst"
    scopes: list[str] = Field(min_length=1, max_length=20)
    expires_in_days: int | None = Field(default=90, ge=1, le=365)

    @field_validator("name")
    @classmethod
    def clean_name(cls, value: str) -> str:
        cleaned = value.strip()
        if len(cleaned) < 2:
            raise ValueError("API key name must be at least 2 characters.")
        return cleaned

    @field_validator("scopes")
    @classmethod
    def validate_scopes(cls, value: list[str]) -> list[str]:
        deduped = list(dict.fromkeys(s.strip() for s in value if s and s.strip()))
        invalid = [s for s in deduped if s not in ALLOWED_API_KEY_SCOPES]
        if invalid:
            raise ValueError(
                f"Unsupported API key scopes: {', '.join(invalid)}. "
                f"Allowed: {', '.join(ALLOWED_API_KEY_SCOPES)}."
            )
        if not deduped:
            raise ValueError("At least one scope must be specified.")
        return deduped


class ApiKeyUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str | None = Field(default=None, min_length=2, max_length=120)
    description: str | None = Field(default=None, max_length=300)
    role: Literal["tenant_admin", "analyst", "remediator", "auditor"] | None = None
    scopes: list[str] | None = Field(default=None, min_length=1, max_length=20)

    @field_validator("name")
    @classmethod
    def clean_optional_name(cls, value: str | None) -> str | None:
        if value is None:
            return None
        cleaned = value.strip()
        if len(cleaned) < 2:
            raise ValueError("API key name must be at least 2 characters.")
        return cleaned

    @field_validator("scopes")
    @classmethod
    def validate_optional_scopes(cls, value: list[str] | None) -> list[str] | None:
        if value is None:
            return None
        deduped = list(dict.fromkeys(s.strip() for s in value if s and s.strip()))
        invalid = [s for s in deduped if s not in ALLOWED_API_KEY_SCOPES]
        if invalid:
            raise ValueError(
                f"Unsupported API key scopes: {', '.join(invalid)}. "
                f"Allowed: {', '.join(ALLOWED_API_KEY_SCOPES)}."
            )
        if not deduped:
            raise ValueError("At least one scope must be specified.")
        return deduped


class ApiKeyResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: UUID
    tenant_id: UUID
    name: str
    description: str | None = None
    key_prefix: str
    role: str
    scopes: list[str]
    created_by_user_id: UUID | None = None
    expires_at: datetime | None = None
    revoked_at: datetime | None = None
    is_active: bool
    last_used_at: datetime | None = None
    last_used_ip: str | None = None
    created_at: datetime
    updated_at: datetime


class ApiKeyCreatedResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    api_key: ApiKeyResponse
    plaintext_key: str
    notice: str = (
        "Store this API key securely now. It is hashed at rest and will not be displayed again."
    )


class ApiKeyListResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    items: list[ApiKeyResponse]
    total: int
    available_scopes: list[str] = Field(default_factory=lambda: list(ALLOWED_API_KEY_SCOPES))


# ------------------------------------------------------------------
# Outbound HMAC Webhook Schemas
# ------------------------------------------------------------------
class OutboundWebhookCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=2, max_length=120)
    target_url: str = Field(min_length=12, max_length=512)
    events: list[str] = Field(min_length=1, max_length=20)
    signing_secret: str | None = Field(default=None, min_length=16, max_length=256)
    is_active: bool = True
    max_retries: int = Field(default=5, ge=0, le=10)
    timeout_seconds: int = Field(default=5, ge=1, le=30)

    @field_validator("events")
    @classmethod
    def validate_events(cls, value: list[str]) -> list[str]:
        deduped = list(dict.fromkeys(e.strip() for e in value if e and e.strip()))
        invalid = [e for e in deduped if e not in ALLOWED_WEBHOOK_EVENTS]
        if invalid:
            raise ValueError(
                f"Unsupported webhook events: {', '.join(invalid)}. "
                f"Allowed: {', '.join(ALLOWED_WEBHOOK_EVENTS)}."
            )
        if not deduped:
            raise ValueError("Select at least one webhook event.")
        return deduped


class OutboundWebhookUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str | None = Field(default=None, min_length=2, max_length=120)
    target_url: str | None = Field(default=None, min_length=12, max_length=512)
    events: list[str] | None = Field(default=None, min_length=1, max_length=20)
    is_active: bool | None = None
    max_retries: int | None = Field(default=None, ge=0, le=10)
    timeout_seconds: int | None = Field(default=None, ge=1, le=30)
    rotate_secret: bool = False

    @field_validator("events")
    @classmethod
    def validate_events(cls, value: list[str] | None) -> list[str] | None:
        if value is None:
            return None
        deduped = list(dict.fromkeys(e.strip() for e in value if e and e.strip()))
        invalid = [e for e in deduped if e not in ALLOWED_WEBHOOK_EVENTS]
        if invalid:
            raise ValueError(f"Unsupported webhook events: {', '.join(invalid)}.")
        if not deduped:
            raise ValueError("Select at least one webhook event.")
        return deduped


class OutboundWebhookResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: UUID
    tenant_id: UUID
    name: str
    target_url: str
    events: list[str]
    secret_prefix: str
    secret_configured: bool = True
    is_active: bool
    max_retries: int
    timeout_seconds: int
    last_delivered_at: datetime | None = None
    last_status_code: int | None = None
    last_error: str | None = None
    created_at: datetime
    updated_at: datetime


class OutboundWebhookCreatedResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    webhook: OutboundWebhookResponse
    signing_secret_once: str
    notice: str = (
        "Save this HMAC signing secret now to verify X-Kavach-Signature headers. "
        "It is encrypted at rest and never returned again."
    )


class OutboundWebhookListResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    items: list[OutboundWebhookResponse]
    total: int
    available_events: list[str] = Field(default_factory=lambda: list(ALLOWED_WEBHOOK_EVENTS))


class OutboundWebhookDeliveryResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: UUID
    tenant_id: UUID
    webhook_id: UUID
    event_type: str
    event_id: str
    payload: dict[str, Any]
    status: WebhookDeliveryStatus
    attempt_count: int
    max_attempts: int
    next_attempt_at: datetime
    last_http_status: int | None = None
    last_error: str | None = None
    delivered_at: datetime | None = None
    created_at: datetime
    updated_at: datetime


class OutboundWebhookDeliveryListResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    items: list[OutboundWebhookDeliveryResponse]
    total: int


class OutboundWebhookRetrySummaryResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    attempted: int = 0
    delivered: int = 0
    retrying: int = 0
    dead_lettered: int = 0
