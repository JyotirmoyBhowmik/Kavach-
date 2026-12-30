"""FastAPI routes for remediation automation, rules engine dry-run, and webhook event types."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field

from app.core.errors import ErrorEnvelope
from app.core.security import Principal, Role, require_role
from app.services.remediation_automation import (
    authorize_patch_execution,
    build_chatops_message,
    build_patch_plan_ticket_payload,
    compute_mttr_report,
    verify_webhook_signature,
)
from app.services.rules_engine import AutomationRule, RuleAction, RuleCondition, evaluate_rules
from app.services.webhook_events import RETRY_BACKOFF_SECONDS, WEBHOOK_EVENT_TYPES

programmable_v1_router = APIRouter(tags=["programmable"])
_SEEN_WEBHOOK_NONCES: set[str] = set()


class TicketPreviewRequest(BaseModel):
    provider: str
    package_name: str
    ecosystem: str
    target_version: str | None = None
    cves_resolved: list[str] = Field(default_factory=list)
    affected_hosts: list[str] = Field(default_factory=list)
    evidence_summary: str
    owner_team: str
    priority: str = "high"


class ChatopsCardRequest(BaseModel):
    channel: str
    action_id: str
    title: str
    summary: str
    owner_team: str


class PatchAuthorizeRequest(BaseModel):
    provider: str
    explicitly_approved: bool
    in_maintenance_window: bool
    canary_group: str | None = None
    rollback_plan: str | None = None


class MttrSampleItem(BaseModel):
    team: str
    severity: str
    opened_at: datetime
    closed_at: datetime


class RuleConditionSchema(BaseModel):
    field: str
    op: str
    value: Any


class RuleActionSchema(BaseModel):
    type: str
    params: dict[str, Any] = Field(default_factory=dict)


class RuleSchema(BaseModel):
    id: str
    name: str
    enabled: bool = True
    conditions: list[RuleConditionSchema]
    actions: list[RuleActionSchema]


class EvaluateRulesRequest(BaseModel):
    rules: list[RuleSchema]
    context: dict[str, Any]
    dry_run: bool = True


@programmable_v1_router.post(
    "/remediation/tickets/preview",
    operation_id="previewPatchPlanTicket",
    responses={401: {"model": ErrorEnvelope}, 403: {"model": ErrorEnvelope}},
    summary="Build one grouped ticket payload per patch-plan item for Jira/SNOW/GitHub/ADO",
)
async def preview_ticket(
    payload: TicketPreviewRequest,
    _principal: Principal = Depends(
        require_role(Role.PLATFORM_ADMIN, Role.TENANT_ADMIN, Role.ANALYST)
    ),
) -> dict[str, Any]:
    return build_patch_plan_ticket_payload(**payload.model_dump())


@programmable_v1_router.post(
    "/remediation/webhooks/{provider}",
    operation_id="receiveRemediationWebhook",
    responses={401: {"model": ErrorEnvelope}, 422: {"model": ErrorEnvelope}},
    summary="Signature-verified webhook receiver with timestamp skew & nonce replay protection",
)
async def receive_remediation_webhook(
    provider: str,
    request: Request,
) -> dict[str, Any]:
    raw_body = await request.body()
    sig = request.headers.get("X-Kavach-Signature", "")
    ts = request.headers.get("X-Kavach-Timestamp", "")
    nonce = request.headers.get("X-Kavach-Nonce", "")
    secret = (
        request.app.state.webhook_secret
        if hasattr(request.app.state, "webhook_secret")
        else ""
    )
    ok, err = verify_webhook_signature(
        secret=str(secret),
        raw_body=raw_body,
        signature_header=sig,
        timestamp_header=ts,
        nonce=nonce,
        seen_nonces=_SEEN_WEBHOOK_NONCES,
    )
    if not ok:
        raise HTTPException(status_code=401, detail=err or "Invalid webhook signature.")
    return {"accepted": True, "provider": provider, "nonce": nonce}


@programmable_v1_router.post(
    "/remediation/chatops/card",
    operation_id="buildChatopsCard",
    responses={401: {"model": ErrorEnvelope}, 403: {"model": ErrorEnvelope}},
    summary="Generate Slack Block Kit or Teams Adaptive Card with Approve/Snooze/Exception",
)
async def chatops_card(
    payload: ChatopsCardRequest,
    _principal: Principal = Depends(
        require_role(Role.PLATFORM_ADMIN, Role.TENANT_ADMIN, Role.ANALYST)
    ),
) -> dict[str, Any]:
    return build_chatops_message(**payload.model_dump())


@programmable_v1_router.post(
    "/remediation/patch/authorize",
    operation_id="authorizePatchExecution",
    responses={401: {"model": ErrorEnvelope}, 403: {"model": ErrorEnvelope}},
    summary="Evaluate hard safety gates for Intune/WSUS/AUM/Ansible/AWS SSM patch execution",
)
async def patch_authorize(
    payload: PatchAuthorizeRequest,
    _principal: Principal = Depends(require_role(Role.PLATFORM_ADMIN, Role.TENANT_ADMIN)),
) -> dict[str, Any]:
    allowed, reason = authorize_patch_execution(**payload.model_dump())
    return {"allowed": allowed, "reason": reason}


@programmable_v1_router.post(
    "/remediation/mttr",
    operation_id="computeMttrReport",
    responses={401: {"model": ErrorEnvelope}, 403: {"model": ErrorEnvelope}},
    summary="Compute mean time to remediate (hours) grouped by team and severity",
)
async def mttr_report(
    records: list[MttrSampleItem],
    _principal: Principal = Depends(
        require_role(Role.PLATFORM_ADMIN, Role.TENANT_ADMIN, Role.ANALYST, Role.AUDITOR)
    ),
) -> dict[str, Any]:
    return compute_mttr_report([r.model_dump() for r in records])


@programmable_v1_router.post(
    "/rules/evaluate",
    operation_id="evaluateAutomationRules",
    responses={401: {"model": ErrorEnvelope}, 403: {"model": ErrorEnvelope}},
    summary="Evaluate declarative tenant automation rules with dry-run mode and audit trail",
)
async def rules_evaluate(
    payload: EvaluateRulesRequest,
    principal: Principal = Depends(
        require_role(Role.PLATFORM_ADMIN, Role.TENANT_ADMIN, Role.ANALYST)
    ),
) -> dict[str, Any]:
    compiled = [
        AutomationRule(
            id=r.id,
            name=r.name,
            enabled=r.enabled,
            conditions=tuple(RuleCondition(c.field, c.op, c.value) for c in r.conditions),
            actions=tuple(RuleAction(a.type, dict(a.params)) for a in r.actions),
        )
        for r in payload.rules
    ]
    return evaluate_rules(
        tenant_id=str(principal.tenant_id),
        rules=compiled,
        context=payload.context,
        dry_run=payload.dry_run,
    )


@programmable_v1_router.get(
    "/webhooks/event-types",
    operation_id="listWebhookEventTypes",
    responses={401: {"model": ErrorEnvelope}},
    summary="List canonical outbound webhook event types and retry backoff policy",
)
async def list_webhook_event_types(
    _principal: Principal = Depends(
        require_role(Role.PLATFORM_ADMIN, Role.TENANT_ADMIN, Role.ANALYST, Role.AUDITOR)
    ),
) -> dict[str, Any]:
    return {
        "event_types": list(WEBHOOK_EVENT_TYPES),
        "retry_backoff_seconds": list(RETRY_BACKOFF_SECONDS),
        "signature_header": "X-Kavach-Signature",
    }
