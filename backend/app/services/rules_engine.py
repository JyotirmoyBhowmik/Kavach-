"""Safe, declarative tenant-scoped automation rules engine with dry-run & audit trail.

Never uses eval/exec: conditions are strictly evaluated against an allowlisted operator set.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

ALLOWED_OPERATORS: frozenset[str] = frozenset({"eq", "neq", "in", "gte", "lte", "contains"})
ALLOWED_ACTIONS: frozenset[str] = frozenset(
    {"create_ticket", "notify_owner", "auto_accept_risk", "escalate_sla"}
)


@dataclass(frozen=True)
class RuleCondition:
    field: str
    op: str
    value: Any


@dataclass(frozen=True)
class RuleAction:
    action_type: str
    params: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class AutomationRule:
    id: str
    name: str
    enabled: bool
    conditions: tuple[RuleCondition, ...]
    actions: tuple[RuleAction, ...]


def _eval_condition(cond: RuleCondition, context: dict[str, Any]) -> bool:
    op = cond.op.strip().lower()
    if op not in ALLOWED_OPERATORS:
        raise ValueError(f"Unsupported rule operator: {cond.op}")
    actual = context.get(cond.field)
    if op == "eq":
        return actual == cond.value
    if op == "neq":
        return actual != cond.value
    if op == "in":
        return actual in (cond.value or ())
    if op == "contains":
        return str(cond.value) in str(actual or "")
    if actual is None or cond.value is None:
        return False
    if op == "gte":
        return float(actual) >= float(cond.value)
    return float(actual) <= float(cond.value)


def evaluate_rules(
    *,
    tenant_id: str,
    rules: list[AutomationRule],
    context: dict[str, Any],
    dry_run: bool = True,
) -> dict[str, Any]:
    """Evaluate declarative rules and return planned/executed actions plus audit trail."""
    now = datetime.now(UTC).isoformat()
    matched_rules: list[dict[str, Any]] = []
    audit_events: list[dict[str, Any]] = []

    for rule in rules:
        if not rule.enabled:
            continue
        if all(_eval_condition(c, context) for c in rule.conditions):
            validated_actions: list[dict[str, Any]] = []
            for act in rule.actions:
                if act.action_type not in ALLOWED_ACTIONS:
                    raise ValueError(f"Unsupported rule action: {act.action_type}")
                validated_actions.append({"type": act.action_type, "params": dict(act.params)})
            matched_rules.append(
                {
                    "rule_id": rule.id,
                    "rule_name": rule.name,
                    "dry_run": dry_run,
                    "actions": validated_actions,
                }
            )
            audit_events.append(
                {
                    "action": "rule.dry_run_matched" if dry_run else "rule.executed",
                    "tenant_id": tenant_id,
                    "rule_id": rule.id,
                    "rule_name": rule.name,
                    "planned_actions": validated_actions,
                    "recorded_at": now,
                }
            )

    return {
        "tenant_id": tenant_id,
        "dry_run": dry_run,
        "matched_count": len(matched_rules),
        "matched_rules": matched_rules,
        "audit_events": audit_events,
    }
