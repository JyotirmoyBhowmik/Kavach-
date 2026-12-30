"""Closed-loop remediation automation: ticketing, routing, ChatOps, patch orchestration & MTTR.

Guarantees:
- One ticket created per patch-plan item (never one noisy ticket per CVE).
- HMAC-SHA256 webhook signature verification with timestamp skew & nonce replay protection.
- Kavach itself NEVER runs arbitrary commands on endpoints; optional patch execution delegates
  strictly to Intune, WSUS/Azure Update Manager, Ansible, or AWS Systems Manager behind
  explicit approval, maintenance window, canary group, verification, and rollback guidance.
"""

from __future__ import annotations

import hashlib
import hmac
from collections import defaultdict
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

SUPPORTED_TICKET_PROVIDERS: frozenset[str] = frozenset(
    {"jira", "servicenow", "github_issues", "azure_devops"}
)
SUPPORTED_PATCH_PROVIDERS: frozenset[str] = frozenset(
    {"intune", "wsus", "azure_update_manager", "ansible", "aws_ssm"}
)


def build_patch_plan_ticket_payload(
    *,
    provider: str,
    package_name: str,
    ecosystem: str,
    target_version: str | None,
    cves_resolved: list[str],
    affected_hosts: list[str],
    evidence_summary: str,
    owner_team: str,
    priority: str = "high",
) -> dict[str, Any]:
    """Build ONE normalized ticket payload per patch-plan item (grouping all resolved CVEs)."""
    prov = provider.strip().lower()
    if prov not in SUPPORTED_TICKET_PROVIDERS:
        raise ValueError(f"Unsupported ticketing provider: {provider}")
    title = f"[Kavach] Upgrade {package_name} ({ecosystem})" + (
        f" to {target_version}" if target_version else ""
    )
    body = "\n".join(
        [
            f"Owner Team: {owner_team}",
            f"Priority: {priority.upper()}",
            f"Affected Hosts ({len(affected_hosts)}): {', '.join(affected_hosts[:20])}",
            f"CVEs Resolved ({len(cves_resolved)}): {', '.join(sorted(set(cves_resolved)))}",
            f"Evidence: {evidence_summary}",
        ]
    )
    if prov == "jira":
        return {
            "fields": {
                "summary": title,
                "description": body,
                "priority": {"name": priority.title()},
                "labels": ["kavach", "patch-plan", ecosystem],
            }
        }
    if prov == "servicenow":
        return {
            "short_description": title,
            "description": body,
            "assignment_group": owner_team,
            "category": "security",
        }
    if prov == "github_issues":
        return {
            "title": title,
            "body": body,
            "labels": ["security", "kavach", f"priority:{priority}"],
        }
    # azure_devops JSON Patch ops
    return {
        "operations": [
            {"op": "add", "path": "/fields/System.Title", "value": title},
            {"op": "add", "path": "/fields/System.Description", "value": body},
            {"op": "add", "path": "/fields/System.Tags", "value": f"kavach; {ecosystem}"},
        ]
    }


def map_ticket_status_to_finding(provider: str, external_status: str) -> str:
    """Two-way status mapping from external ticket states back to Kavach finding states."""
    st = external_status.strip().lower()
    if st in ("done", "resolved", "closed", "completed", "fixed"):
        return "fixed"
    if st in ("in progress", "in_progress", "active", "doing", "assigned"):
        return "in_progress"
    if st in ("won't fix", "wont fix", "cancelled", "rejected"):
        return "risk_accepted"
    return "open"


def verify_webhook_signature(
    *,
    secret: str,
    raw_body: bytes,
    signature_header: str,
    timestamp_header: str,
    nonce: str,
    seen_nonces: set[str],
    now: datetime | None = None,
    max_skew_seconds: int = 300,
) -> tuple[bool, str | None]:
    """Verify HMAC-SHA256 webhook signature with timestamp skew & nonce replay protection."""
    if not secret or not signature_header or not timestamp_header or not nonce:
        return False, "Missing webhook signature, timestamp, or nonce."
    if nonce in seen_nonces:
        return False, "Replay detected: webhook nonce already processed."
    try:
        ts_val = int(timestamp_header)
    except ValueError:
        return False, "Invalid webhook timestamp header."
    ref_ts = int((now or datetime.now(UTC)).timestamp())
    if abs(ref_ts - ts_val) > max_skew_seconds:
        return False, "Webhook timestamp outside allowed skew window."

    signed_payload = f"{ts_val}.{nonce}.".encode() + raw_body
    expected = hmac.new(secret.encode("utf-8"), signed_payload, hashlib.sha256).hexdigest()
    provided = signature_header.removeprefix("sha256=").strip().lower()
    if not hmac.compare_digest(expected, provided):
        return False, "Invalid webhook HMAC signature."
    seen_nonces.add(nonce)
    return True, None


@dataclass(frozen=True)
class OwnershipRule:
    name: str
    priority: int
    owner_team: str
    match_tag_key: str | None = None
    match_tag_value: str | None = None
    match_group: str | None = None
    match_domain: str | None = None
    match_software_type: str | None = None


def resolve_owner_team(
    *,
    rules: list[OwnershipRule],
    asset_tags: dict[str, str] | None = None,
    group: str | None = None,
    domain: str | None = None,
    software_type: str | None = None,
    fallback_team: str = "security-triage",
) -> str:
    """Route remediation work by asset tag, group, domain, or software type."""
    tags = asset_tags or {}
    for rule in sorted(rules, key=lambda r: r.priority):
        if rule.match_tag_key and tags.get(rule.match_tag_key) != rule.match_tag_value:
            continue
        if rule.match_group and (group or "").lower() != rule.match_group.lower():
            continue
        if rule.match_domain and (domain or "").lower() != rule.match_domain.lower():
            continue
        if rule.match_software_type and (
            (software_type or "").lower() != rule.match_software_type.lower()
        ):
            continue
        return rule.owner_team
    return fallback_team


def evaluate_sla_alert(
    *,
    severity: str,
    hours_open: float,
    sla_hours_by_severity: dict[str, float],
    escalate_at_ratio: float = 0.8,
) -> str:
    """Return 'breach', 'escalate', or 'ok' for an active finding against severity SLA."""
    limit = sla_hours_by_severity.get(severity.strip().lower(), 720.0)
    if hours_open >= limit:
        return "breach"
    if hours_open >= limit * escalate_at_ratio:
        return "escalate"
    return "ok"


def build_chatops_message(
    *,
    channel: str,  # "slack" | "teams"
    action_id: str,
    title: str,
    summary: str,
    owner_team: str,
) -> dict[str, Any]:
    """Build interactive Slack Block Kit or MS Teams Adaptive Card with Approve/Snooze/Exception."""
    if channel.strip().lower() == "slack":
        return {
            "blocks": [
                {"type": "section", "text": {"type": "mrkdwn", "text": f"*{title}*\n{summary}"}},
                {
                    "type": "actions",
                    "elements": [
                        {
                            "type": "button",
                            "text": {"type": "plain_text", "text": "Approve"},
                            "action_id": f"approve:{action_id}",
                            "style": "primary",
                        },
                        {
                            "type": "button",
                            "text": {"type": "plain_text", "text": "Snooze 7d"},
                            "action_id": f"snooze:{action_id}",
                        },
                        {
                            "type": "button",
                            "text": {"type": "plain_text", "text": "Request Exception"},
                            "action_id": f"exception:{action_id}",
                        },
                    ],
                },
            ],
            "owner_team": owner_team,
        }
    return {
        "type": "AdaptiveCard",
        "version": "1.4",
        "body": [
            {"type": "TextBlock", "text": title, "weight": "Bolder"},
            {"type": "TextBlock", "text": summary, "wrap": True},
        ],
        "actions": [
            {
                "type": "Action.Submit",
                "title": "Approve",
                "data": {"op": "approve", "id": action_id},
            },
            {
                "type": "Action.Submit",
                "title": "Snooze 7d",
                "data": {"op": "snooze", "id": action_id},
            },
            {
                "type": "Action.Submit",
                "title": "Request Exception",
                "data": {"op": "exception", "id": action_id},
            },
        ],
        "owner_team": owner_team,
    }


def authorize_patch_execution(
    *,
    provider: str,
    explicitly_approved: bool,
    in_maintenance_window: bool,
    canary_group: str | None,
    rollback_plan: str | None,
) -> tuple[bool, str | None]:
    """Hard safety gate for delegating patching to Intune/WSUS/AUM/Ansible/AWS SSM."""
    prov = provider.strip().lower()
    if prov not in SUPPORTED_PATCH_PROVIDERS:
        return False, f"Unsupported patch execution provider: {provider}"
    if not explicitly_approved:
        return False, "Explicit human approval is required before patch execution."
    if not in_maintenance_window:
        return False, "Execution blocked outside configured maintenance window."
    if not (canary_group or "").strip():
        return False, "A canary target group is required for staged rollout."
    if not (rollback_plan or "").strip():
        return False, "Rollback guidance must be attached before execution."
    return True, None


def compute_mttr_report(records: list[dict[str, Any]]) -> dict[str, Any]:
    """Compute mean time to remediate (hours) grouped by team and by severity."""
    by_team: dict[str, list[float]] = defaultdict(list)
    by_sev: dict[str, list[float]] = defaultdict(list)
    for rec in records:
        opened = rec.get("opened_at")
        closed = rec.get("closed_at")
        if not isinstance(opened, datetime) or not isinstance(closed, datetime):
            continue
        hours = max(0.0, (closed - opened).total_seconds() / 3600.0)
        by_team[str(rec.get("team") or "unassigned")].append(hours)
        by_sev[str(rec.get("severity") or "unknown").lower()].append(hours)

    return {
        "by_team_hours": {k: round(sum(v) / len(v), 2) for k, v in sorted(by_team.items())},
        "by_severity_hours": {k: round(sum(v) / len(v), 2) for k, v in sorted(by_sev.items())},
    }
