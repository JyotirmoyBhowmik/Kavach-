"""Tests for cloud exposure posture, EASM authorization gates, scope guards & risk feed-in."""

from __future__ import annotations

from datetime import UTC, datetime

from app.services.exposure.cloud_inventory import evaluate_cloud_inventory, get_cloud_policy_docs
from app.services.exposure.easm import (
    DomainAuthorization,
    authorize_external_scan,
    exposure_to_risk_context,
    extract_subdomains_from_ct_json,
    generate_txt_challenge,
    is_hostname_in_domain_scope,
    verify_txt_records,
)
from app.services.risk_scoring import RiskScoreInputs, compute_finding_risk_score


def test_cloud_inventory_flags_risky_settings_across_providers() -> None:
    policies = get_cloud_policy_docs()
    assert "aws" in policies and "azure" in policies and "gcp" in policies

    findings = evaluate_cloud_inventory(
        provider="aws",
        buckets=[{"name": "prod-logs", "public": True, "encrypted": False}],
        security_groups=[
            {
                "id": "sg-123",
                "ingress_rules": [{"cidr": "0.0.0.0/0", "from_port": 22, "to_port": 22}],
            }
        ],
        volumes=[{"id": "vol-1", "encrypted": False}],
        compute_instances=[{"id": "i-1", "public_ip": "198.51.100.10"}],
        load_balancers=[{"name": "edge-alb", "internet_facing": True}],
    )
    issue_types = {f["issue_type"] for f in findings}
    assert "public_storage_bucket" in issue_types
    assert "unencrypted_storage" in issue_types
    assert "open_management_port" in issue_types
    assert "internet_exposed_compute" in issue_types
    assert "internet_exposed_load_balancer" in issue_types


def test_easm_ownership_approval_kill_switch_and_scope_guards() -> None:
    token, txt_val = generate_txt_challenge("example.com")
    assert verify_txt_records(token, [txt_val]) is True
    assert verify_txt_records(token, ["kavach-verify=wrong"]) is False

    # Lookalike domain must be rejected!
    assert is_hostname_in_domain_scope("api.example.com", "example.com") is True
    assert is_hostname_in_domain_scope("evil-example.com", "example.com") is False

    unverified = DomainAuthorization(
        domain="example.com",
        txt_challenge_token=token,
        verified_at=None,
        approved_for_scan=True,
    )
    ok, reason = authorize_external_scan(auth=unverified, target_host="api.example.com")
    assert ok is False and "not DNS-TXT verified" in (reason or "")

    unapproved = DomainAuthorization(
        domain="example.com",
        txt_challenge_token=token,
        verified_at=datetime.now(UTC),
        approved_for_scan=False,
    )
    ok, reason = authorize_external_scan(auth=unapproved, target_host="api.example.com")
    assert ok is False and "approval is missing" in (reason or "")

    killed = DomainAuthorization(
        domain="example.com",
        txt_challenge_token=token,
        verified_at=datetime.now(UTC),
        approved_for_scan=True,
        kill_switch_active=True,
    )
    ok, reason = authorize_external_scan(auth=killed, target_host="api.example.com")
    assert ok is False and "Kill switch" in (reason or "")

    valid = DomainAuthorization(
        domain="example.com",
        txt_challenge_token=token,
        verified_at=datetime.now(UTC),
        approved_for_scan=True,
    )
    ok, _ = authorize_external_scan(auth=valid, target_host="evil-example.com")
    assert ok is False
    ok, _ = authorize_external_scan(auth=valid, target_host="api.example.com")
    assert ok is True
    ok, _ = authorize_external_scan(
        auth=valid, target_host="api.example.com", global_kill_switch=True
    )
    assert ok is False


def test_ct_subdomain_extraction_filters_out_of_scope() -> None:
    entries = [
        {"name_value": "*.api.example.com\nevil-example.com\nwww.example.com"},
    ]
    assert extract_subdomains_from_ct_json(entries, "example.com") == [
        "api.example.com",
        "www.example.com",
    ]


def test_exposure_feeds_into_risk_scoring_engine() -> None:
    ctx, prov = exposure_to_risk_context(internet_exposed=True, source="cloud_aws")
    assert prov["source"] == "cloud_aws"
    exposed = compute_finding_risk_score(
        RiskScoreInputs(cvss_score=6.0, internet_exposed=False, runtime_context=ctx)
    )
    internal = compute_finding_risk_score(
        RiskScoreInputs(cvss_score=6.0, internet_exposed=False)
    )
    assert exposed.score > internal.score
    assert "internet-exposed" in exposed.reasons
