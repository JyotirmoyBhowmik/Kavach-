"""Tests for MSSP partner isolation, SSO misconfiguration, SIEM signing, DPDP deletion & quotas."""

from __future__ import annotations

from app.services.enterprise_mssp import (
    build_consolidated_partner_summary,
    can_partner_access_customer,
    check_plan_limit,
    has_permission,
    is_ip_allowed,
    plan_verified_tenant_deletion,
    sign_siem_event,
    validate_branding_config,
    validate_sso_config,
)


def test_partner_customer_isolation_and_consolidated_aggregates() -> None:
    links = {"partner-a": {"cust-1", "cust-2"}, "partner-b": {"cust-3"}}
    assert (
        can_partner_access_customer(
            partner_tenant_id="partner-a", customer_tenant_id="cust-1", partner_links=links
        )
        is True
    )
    assert (
        can_partner_access_customer(
            partner_tenant_id="partner-a", customer_tenant_id="cust-3", partner_links=links
        )
        is False
    )

    summary = build_consolidated_partner_summary(
        partner_tenant_id="partner-a",
        partner_links=links,
        customer_metrics={
            "cust-1": {"open_critical": 2, "open_kev": 1, "assets": 50},
            "cust-2": {"open_critical": 1, "open_kev": 0, "assets": 30},
            "cust-3": {"open_critical": 99, "open_kev": 99, "assets": 999},
        },
    )
    assert summary["totals"] == {"customers": 2, "open_critical": 3, "open_kev": 1, "assets": 80}


def test_sso_misconfiguration_rejected_and_valid_accepted() -> None:
    ok, errs = validate_sso_config(
        {
            "protocol": "saml2",
            "provider": "okta",
            "issuer_url": "http://insecure.example.com",
            "acs_or_redirect_url": "http://app.example.com/acs",
            "jit_role_map": {},
            "ip_allowlist": ["not-a-cidr"],
        }
    )
    assert ok is False and len(errs) >= 4

    ok2, errs2 = validate_sso_config(
        {
            "protocol": "oidc",
            "provider": "entra_id",
            "issuer_url": "https://login.microsoftonline.com/tenant/v2.0",
            "acs_or_redirect_url": "https://app.kavach.example/auth/callback",
            "jit_role_map": {"SecOps": "analyst"},
            "ip_allowlist": ["10.0.0.0/8"],
        }
    )
    assert ok2 is True and errs2 == []
    assert is_ip_allowed("10.1.2.3", ["10.0.0.0/8"]) is True
    assert is_ip_allowed("203.0.113.5", ["10.0.0.0/8"]) is False


def test_branding_rbac_siem_deletion_completeness_and_quotas() -> None:
    b_ok, _ = validate_branding_config(
        {"logo_url": "https://cdn.example/logo.png", "primary_color": "#0F172A"}
    )
    assert b_ok is True
    assert has_permission(["findings:*"], "findings:write") is True
    assert has_permission(["findings:read"], "findings:write") is False

    signed = sign_siem_event(sink="syslog", secret="s", event={"action": "user.login"})
    assert signed["sink"] == "syslog" and signed["signature"].startswith("sha256=")

    incomplete = plan_verified_tenant_deletion(tenant_id="t-1", residual_counts={"findings": 3})
    assert incomplete["verified_complete"] is False
    complete = plan_verified_tenant_deletion(tenant_id="t-1", residual_counts={"findings": 0})
    assert complete["verified_complete"] is True
    assert len(complete["receipt_sha256"]) == 64

    allowed, _ = check_plan_limit(
        current_count=10, requested_delta=1, max_limit=10, resource="agents"
    )
    assert allowed is False
