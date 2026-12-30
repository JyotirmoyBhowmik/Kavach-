"""Fixed read-only tenant-scoped assistant tools and safe drafting helpers (zero raw SQL)."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from app.services.assistant.guardrails import sanitize_untrusted_text

READONLY_TOOLS: tuple[str, ...] = (
    "query_findings",
    "get_asset_details",
    "get_patch_plan",
    "get_posture_trends",
)


@dataclass(frozen=True)
class ToolCall:
    tool_name: str
    params: dict[str, Any]
    tenant_id: str


def validate_tool_call(call: ToolCall, *, active_tenant_id: str) -> tuple[bool, str | None]:
    """Enforce fixed read-only tool allowlist and strict tenant isolation."""
    if not active_tenant_id or call.tenant_id != active_tenant_id:
        return False, "Cross-tenant tool call blocked by tenant isolation policy."
    if call.tool_name not in READONLY_TOOLS:
        return False, f"Tool '{call.tool_name}' is not in the fixed read-only allowlist."
    req_tenant = call.params.get("tenant_id")
    if req_tenant is not None and str(req_tenant) != active_tenant_id:
        return False, "Cross-tenant parameter override blocked."
    return True, None


def select_tool_for_query(user_query: str) -> tuple[str, dict[str, Any]]:
    """Deterministically route natural-language questions to a fixed read-only tool."""
    q = user_query.strip().lower()
    if any(k in q for k in ("trend", "weekly", "summary", "executive", "month", "progress")):
        return "get_posture_trends", {"days": 7 if "week" in q else 30}
    if any(k in q for k in ("patch", "upgrade", "fix first", "remediat", "ticket")):
        return "get_patch_plan", {"limit": 10}
    if any(k in q for k in ("asset", "host", "server", "machine", "inventory")):
        return "get_asset_details", {"include_ports": True}
    params: dict[str, Any] = {"limit": 20}
    if "kev" in q:
        params["is_kev"] = True
    for sev in ("critical", "high", "medium", "low"):
        if sev in q:
            params["severity"] = sev
            break
    if "open" in q:
        params["status"] = "open"
    return "query_findings", params


def explain_finding_plain_language(finding: dict[str, Any]) -> dict[str, Any]:
    """Generate a cited plain-language explanation treating advisory text as untrusted."""
    cve = str(finding.get("cve_id") or finding.get("external_id") or "unknown")
    adv_id = str(finding.get("advisory_id") or cve)
    raw_summary = str(finding.get("summary") or finding.get("title") or "")
    safe_summary, injection_flagged = sanitize_untrusted_text(raw_summary)
    installed = str(finding.get("installed_version") or "unknown")
    fixed = str(finding.get("fixed_version") or "unpatched")
    return {
        "explanation": (
            f"{cve} affects package version {installed} (fixed in {fixed}). "
            f"Advisory summary: {safe_summary}"
        ),
        "citations": [
            {"type": "advisory", "id": adv_id},
            {"type": "evidence", "detail": f"installed={installed}, fixed={fixed}"},
        ],
        "injection_detected": injection_flagged,
        "requires_confirmation": False,
    }


def draft_remediation_and_ticket(patch_item: dict[str, Any]) -> dict[str, Any]:
    """Draft remediation steps & ticket text (always marked requires_confirmation=True)."""
    pkg = str(patch_item.get("package_name") or "package")
    target = str(patch_item.get("target_version") or "latest vendor patch")
    cves = ", ".join(patch_item.get("cves_resolved") or [])
    return {
        "ticket_title": f"Upgrade {pkg} to {target}",
        "steps": [
            f"Back up affected host configuration and snapshot state for {pkg}.",
            f"Test upgrade of {pkg} to {target} in staging.",
            "Deploy to canary group and monitor service health.",
            "Roll out to remaining hosts and re-run Kavach inventory verification.",
        ],
        "cves_resolved": cves,
        "requires_confirmation": True,
    }


def summarize_weekly_posture(metrics: dict[str, Any]) -> str:
    """Produce a concise executive weekly posture summary."""
    return (
        f"Weekly Posture Summary: {metrics.get('open_critical', 0)} open critical, "
        f"{metrics.get('open_kev', 0)} active KEV, "
        f"{metrics.get('closed_this_week', 0)} remediated this week, "
        f"MTTR {metrics.get('mttr_hours', 'n/a')}h."
    )


def suggest_exception_wording(finding: dict[str, Any], reason: str) -> dict[str, Any]:
    """Draft exception justification wording for human review (never auto-approved)."""
    safe_reason, flagged = sanitize_untrusted_text(reason)
    cve = str(finding.get("cve_id") or "finding")
    return {
        "draft_statement": (
            f"Temporary risk exception requested for {cve}. "
            f"Compensating rationale: {safe_reason}. Review before expiry."
        ),
        "injection_detected": flagged,
        "requires_confirmation": True,
    }
