"""Tests for declarative rules engine dry-run/audit and outbound webhook signing/retries."""

from __future__ import annotations

import pytest

from app.services.rules_engine import AutomationRule, RuleAction, RuleCondition, evaluate_rules
from app.services.webhook_events import (
    WEBHOOK_EVENT_TYPES,
    next_retry_delay_seconds,
    sign_outbound_webhook,
)


def test_rules_engine_kev_and_dev_auto_accept_with_dry_run_audit() -> None:
    rules = [
        AutomationRule(
            id="r-kev-exposed",
            name="KEV on internet-facing asset -> ticket + notify",
            enabled=True,
            conditions=(
                RuleCondition("is_kev", "eq", True),
                RuleCondition("internet_exposed", "eq", True),
            ),
            actions=(
                RuleAction("create_ticket", {"provider": "jira"}),
                RuleAction("notify_owner", {"channel": "slack"}),
            ),
        ),
        AutomationRule(
            id="r-dev-low",
            name="Auto-accept low risk on dev for 30 days",
            enabled=True,
            conditions=(
                RuleCondition("environment", "eq", "dev"),
                RuleCondition("severity", "eq", "low"),
            ),
            actions=(RuleAction("auto_accept_risk", {"days": 30}),),
        ),
    ]

    res = evaluate_rules(
        tenant_id="t-1",
        rules=rules,
        context={"is_kev": True, "internet_exposed": True, "environment": "prod"},
        dry_run=True,
    )
    assert res["matched_count"] == 1
    assert res["matched_rules"][0]["rule_id"] == "r-kev-exposed"
    assert res["audit_events"][0]["action"] == "rule.dry_run_matched"

    res_dev = evaluate_rules(
        tenant_id="t-1",
        rules=rules,
        context={
            "is_kev": False,
            "internet_exposed": False,
            "environment": "dev",
            "severity": "low",
        },
        dry_run=False,
    )
    assert res_dev["matched_count"] == 1
    assert res_dev["audit_events"][0]["action"] == "rule.executed"


def test_rules_engine_rejects_unknown_operator() -> None:
    bad = [
        AutomationRule(
            id="r-bad",
            name="Invalid op",
            enabled=True,
            conditions=(RuleCondition("x", "eval", "1+1"),),
            actions=(RuleAction("notify_owner"),),
        )
    ]
    with pytest.raises(ValueError, match="Unsupported rule operator"):
        evaluate_rules(tenant_id="t-1", rules=bad, context={"x": 1}, dry_run=True)


def test_webhook_signing_event_catalog_and_retries() -> None:
    assert "finding.created" in WEBHOOK_EVENT_TYPES
    assert "sla.breached" in WEBHOOK_EVENT_TYPES
    signed = sign_outbound_webhook(
        secret="whsec_123",
        event_type="finding.created",
        payload={"id": "f-1"},
        timestamp=1700000000,
    )
    assert signed["headers"]["X-Kavach-Signature"].startswith("sha256=")
    assert signed["headers"]["X-Kavach-Event"] == "finding.created"
    assert next_retry_delay_seconds(0) == 30
    assert next_retry_delay_seconds(99) is None
