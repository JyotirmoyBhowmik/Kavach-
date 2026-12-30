"""Orchestration service for Kavach's safe, opt-in AI Security Assistant."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from app.services.assistant.guardrails import (
    check_refusal_policy,
    redact_secrets,
    sanitize_untrusted_text,
)
from app.services.assistant.provider import (
    AssistantProvider,
    CostLatencyBudget,
    DeterministicLocalProvider,
)
from app.services.assistant.tools import (
    ToolCall,
    select_tool_for_query,
    validate_tool_call,
)


def run_assistant_query(
    *,
    tenant_id: str,
    user_query: str,
    tenant_opt_in: bool,
    provider: AssistantProvider | None = None,
    budget: CostLatencyBudget | None = None,
    untrusted_context: str = "",
) -> dict[str, Any]:
    """Answer a natural-language question via fixed read-only tools with full guardrails."""
    if not tenant_opt_in:
        return {
            "status": "disabled",
            "answer": "AI Assistant is disabled for this tenant. Enable it in tenant settings.",
            "structured_query": None,
            "citations": [],
            "requires_confirmation": False,
            "refused": False,
            "injection_detected": False,
            "audit_log": {
                "tenant_id": tenant_id,
                "outcome": "disabled",
                "recorded_at": datetime.now(UTC).isoformat(),
            },
        }

    refusal = check_refusal_policy(user_query)
    if refusal is not None:
        return {
            "status": "refused",
            "answer": refusal,
            "structured_query": None,
            "citations": [],
            "requires_confirmation": False,
            "refused": True,
            "injection_detected": False,
            "audit_log": {
                "tenant_id": tenant_id,
                "outcome": "refused",
                "recorded_at": datetime.now(UTC).isoformat(),
            },
        }

    redacted_query = redact_secrets(user_query)
    safe_ctx, inj_detected = (
        sanitize_untrusted_text(untrusted_context) if untrusted_context else ("", False)
    )

    tool_name, params = select_tool_for_query(redacted_query)
    call = ToolCall(tool_name=tool_name, params=params, tenant_id=tenant_id)
    allowed, block_reason = validate_tool_call(call, active_tenant_id=tenant_id)
    if not allowed:
        return {
            "status": "blocked",
            "answer": block_reason or "Tool call blocked.",
            "structured_query": None,
            "citations": [],
            "requires_confirmation": False,
            "refused": True,
            "injection_detected": inj_detected,
            "audit_log": {
                "tenant_id": tenant_id,
                "outcome": "blocked",
                "tool": tool_name,
                "recorded_at": datetime.now(UTC).isoformat(),
            },
        }

    active_provider = provider or DeterministicLocalProvider()
    active_budget = budget or CostLatencyBudget()
    if not active_provider.zero_data_training:
        raise ValueError("Provider must enforce zero customer-data training.")

    composed = (
        f"Executed read-only tool `{tool_name}` with filters {params} "
        f"for tenant-scoped query: {redacted_query}"
    )
    if safe_ctx:
        composed = f"{composed}\nContext: {safe_ctx}"

    resp = active_provider.complete(
        system_prompt="Kavach read-only security assistant. Never run SQL or disclose secrets.",
        user_prompt=composed,
        tenant_id=tenant_id,
        budget=active_budget,
    )
    within_budget = (
        resp.latency_ms <= active_budget.max_latency_ms
        and resp.estimated_cost_usd <= active_budget.max_cost_usd
    )

    return {
        "status": "ok" if within_budget else "budget_exceeded",
        "answer": resp.text,
        "structured_query": {"tool": tool_name, "params": params, "read_only": True},
        "citations": [{"type": "tool", "name": tool_name}],
        "requires_confirmation": tool_name == "get_patch_plan",
        "refused": False,
        "injection_detected": inj_detected,
        "provider": resp.provider_name,
        "model": resp.model_name,
        "tokens_used": resp.tokens_used,
        "latency_ms": resp.latency_ms,
        "estimated_cost_usd": resp.estimated_cost_usd,
        # Metadata-only audit log (no sensitive prompt contents stored)
        "audit_log": {
            "tenant_id": tenant_id,
            "tool": tool_name,
            "provider": resp.provider_name,
            "tokens_used": resp.tokens_used,
            "latency_ms": resp.latency_ms,
            "estimated_cost_usd": resp.estimated_cost_usd,
            "refused": False,
            "injection_detected": inj_detected,
            "recorded_at": datetime.now(UTC).isoformat(),
        },
    }
