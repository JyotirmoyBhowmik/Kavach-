"""FastAPI routes for SSO validation, SIEM audit streaming, DPDP deletion & plan quota checks."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends
from pydantic import BaseModel, Field

from app.core.errors import ErrorEnvelope
from app.core.security import Principal, Role, require_role
from app.services.enterprise_mssp import (
    check_plan_limit,
    plan_verified_tenant_deletion,
    sign_siem_event,
    validate_sso_config,
)

enterprise_v1_router = APIRouter(prefix="/enterprise", tags=["enterprise"])


class SsoValidateRequest(BaseModel):
    protocol: str
    provider: str
    issuer_url: str
    acs_or_redirect_url: str
    jit_role_map: dict[str, str] = Field(default_factory=dict)
    ip_allowlist: list[str] = Field(default_factory=list)
    enforce_mfa: bool = True


class SiemPreviewRequest(BaseModel):
    sink: str = "webhook"
    secret: str = "preview-signing-key"
    event: dict[str, Any] = Field(default_factory=dict)


class DeletionPlanRequest(BaseModel):
    residual_counts: dict[str, int] = Field(default_factory=dict)


class QuotaCheckRequest(BaseModel):
    resource: str
    current_count: int
    requested_delta: int = 1
    max_limit: int


@enterprise_v1_router.post(
    "/sso/validate",
    operation_id="validateTenantSsoConfig",
    responses={401: {"model": ErrorEnvelope}, 403: {"model": ErrorEnvelope}},
    summary="Validate SAML 2.0 / OIDC SSO config, JIT role mapping, and IP allow-list CIDRs",
)
async def sso_validate(
    payload: SsoValidateRequest,
    _principal: Principal = Depends(require_role(Role.PLATFORM_ADMIN, Role.TENANT_ADMIN)),
) -> dict[str, Any]:
    ok, errors = validate_sso_config(payload.model_dump())
    return {"valid": ok, "errors": errors}


@enterprise_v1_router.post(
    "/siem/preview",
    operation_id="previewSiemAuditEvent",
    responses={401: {"model": ErrorEnvelope}, 403: {"model": ErrorEnvelope}},
    summary="Preview HMAC-signed SIEM audit log envelope (syslog, webhook, S3)",
)
async def siem_preview(
    payload: SiemPreviewRequest,
    _principal: Principal = Depends(require_role(Role.PLATFORM_ADMIN, Role.TENANT_ADMIN)),
) -> dict[str, Any]:
    return sign_siem_event(sink=payload.sink, secret=payload.secret, event=payload.event)


@enterprise_v1_router.post(
    "/governance/deletion-plan",
    operation_id="planTenantDeletion",
    responses={401: {"model": ErrorEnvelope}, 403: {"model": ErrorEnvelope}},
    summary="Generate DPDP/GDPR verified tenant deletion order & completeness receipt",
)
async def deletion_plan(
    payload: DeletionPlanRequest,
    principal: Principal = Depends(require_role(Role.PLATFORM_ADMIN, Role.TENANT_ADMIN)),
) -> dict[str, Any]:
    return plan_verified_tenant_deletion(
        tenant_id=str(principal.tenant_id),
        residual_counts=payload.residual_counts,
    )


@enterprise_v1_router.post(
    "/plans/check",
    operation_id="checkTenantPlanQuota",
    responses={401: {"model": ErrorEnvelope}, 403: {"model": ErrorEnvelope}},
    summary="Check tenant usage metering against configured plan limits",
)
async def quota_check(
    payload: QuotaCheckRequest,
    _principal: Principal = Depends(
        require_role(Role.PLATFORM_ADMIN, Role.TENANT_ADMIN, Role.ANALYST)
    ),
) -> dict[str, Any]:
    allowed, reason = check_plan_limit(**payload.model_dump())
    return {"allowed": allowed, "reason": reason}
