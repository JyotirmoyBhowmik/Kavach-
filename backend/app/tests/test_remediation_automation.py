"""Tests for ticketing, webhook replay/tamper, routing, ChatOps, patch gates & MTTR reports."""

from __future__ import annotations

import hashlib
import hmac
from datetime import UTC, datetime, timedelta

from app.services.remediation_automation import (
    OwnershipRule,
    authorize_patch_execution,
    build_chatops_message,
    build_patch_plan_ticket_payload,
    compute_mttr_report,
    evaluate_sla_alert,
    map_ticket_status_to_finding,
    resolve_owner_team,
    verify_webhook_signature,
)


def test_one_ticket_per_patch_plan_across_providers() -> None:
    for prov in ("jira", "servicenow", "github_issues", "azure_devops"):
        payload = build_patch_plan_ticket_payload(
            provider=prov,
            package_name="openssl",
            ecosystem="deb",
            target_version="3.0.2-0ubuntu1.18",
            cves_resolved=["CVE-2024-0727", "CVE-2024-2511"],
            affected_hosts=["web-01", "web-02"],
            evidence_summary="installed=3.0.2-0ubuntu1.15 < fixed=3.0.2-0ubuntu1.18",
            owner_team="platform-sre",
        )
        assert payload
    assert map_ticket_status_to_finding("jira", "Done") == "fixed"
    assert map_ticket_status_to_finding("servicenow", "In Progress") == "in_progress"


def test_webhook_signature_tamper_and_replay_protection() -> None:
    now = datetime(2026, 12, 31, 0, 0, 0, tzinfo=UTC)
    ts = str(int(now.timestamp()))
    nonce = "n-abc123"
    body = b'{"ticket":"KAV-1","status":"Done"}'
    secret = "whsec_test_secret"
    sig = hmac.new(secret.encode(), f"{ts}.{nonce}.".encode() + body, hashlib.sha256).hexdigest()
    seen: set[str] = set()

    ok, err = verify_webhook_signature(
        secret=secret,
        raw_body=body,
        signature_header=f"sha256={sig}",
        timestamp_header=ts,
        nonce=nonce,
        seen_nonces=seen,
        now=now,
    )
    assert ok is True and err is None

    # Replay must be rejected
    ok_r, err_r = verify_webhook_signature(
        secret=secret,
        raw_body=body,
        signature_header=f"sha256={sig}",
        timestamp_header=ts,
        nonce=nonce,
        seen_nonces=seen,
        now=now,
    )
    assert ok_r is False and "Replay" in (err_r or "")

    # Tampered body must be rejected
    ok_t, err_t = verify_webhook_signature(
        secret=secret,
        raw_body=b'{"ticket":"KAV-1","status":"Open"}',
        signature_header=f"sha256={sig}",
        timestamp_header=ts,
        nonce="n-fresh",
        seen_nonces=seen,
        now=now,
    )
    assert ok_t is False and "signature" in (err_t or "").lower()


def test_ownership_routing_sla_chatops_and_patch_gates() -> None:
    rules = [
        OwnershipRule(
            name="db-prod",
            priority=1,
            owner_team="dba-team",
            match_tag_key="role",
            match_tag_value="db",
        ),
        OwnershipRule(
            name="java-apps", priority=2, owner_team="jvm-team", match_software_type="java"
        ),
    ]
    assert resolve_owner_team(rules=rules, asset_tags={"role": "db"}) == "dba-team"
    assert resolve_owner_team(rules=rules, software_type="java") == "jvm-team"
    assert resolve_owner_team(rules=rules) == "security-triage"

    sla = {"critical": 24.0, "high": 72.0}
    assert (
        evaluate_sla_alert(severity="critical", hours_open=10.0, sla_hours_by_severity=sla) == "ok"
    )
    assert (
        evaluate_sla_alert(severity="critical", hours_open=20.0, sla_hours_by_severity=sla)
        == "escalate"
    )
    assert (
        evaluate_sla_alert(severity="critical", hours_open=30.0, sla_hours_by_severity=sla)
        == "breach"
    )

    slack = build_chatops_message(
        channel="slack", action_id="p1", title="Upgrade openssl", summary="2 CVEs", owner_team="sre"
    )
    teams = build_chatops_message(
        channel="teams", action_id="p1", title="Upgrade openssl", summary="2 CVEs", owner_team="sre"
    )
    assert "blocks" in slack and teams["type"] == "AdaptiveCard"

    ok, _ = authorize_patch_execution(
        provider="aws_ssm",
        explicitly_approved=False,
        in_maintenance_window=True,
        canary_group="canary-1",
        rollback_plan="Revert package version via snapshot.",
    )
    assert ok is False
    ok2, _ = authorize_patch_execution(
        provider="ansible",
        explicitly_approved=True,
        in_maintenance_window=True,
        canary_group="canary-1",
        rollback_plan="Restore prior RPM package.",
    )
    assert ok2 is True


def test_mttr_report_by_team_and_severity() -> None:
    t0 = datetime(2026, 12, 1, 0, 0, 0, tzinfo=UTC)
    report = compute_mttr_report(
        [
            {
                "team": "sre",
                "severity": "critical",
                "opened_at": t0,
                "closed_at": t0 + timedelta(hours=12),
            },
            {
                "team": "sre",
                "severity": "critical",
                "opened_at": t0,
                "closed_at": t0 + timedelta(hours=24),
            },
            {
                "team": "app",
                "severity": "high",
                "opened_at": t0,
                "closed_at": t0 + timedelta(hours=48),
            },
        ]
    )
    assert report["by_team_hours"] == {"app": 48.0, "sre": 18.0}
    assert report["by_severity_hours"] == {"critical": 18.0, "high": 48.0}
