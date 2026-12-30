from __future__ import annotations

import hashlib
import json
import secrets
from datetime import UTC, datetime, timedelta
from uuid import UUID, uuid4

import pytest
from httpx import AsyncClient

from app.core.config import Settings
from app.core.security import Role
from app.models.integration import WebhookDeliveryStatus
from app.models.scan import FindingStatus
from app.services.outbound_webhook_service import verify_outbound_webhook_signature
from app.services.scheduler_service import compute_internal_job_signature
from app.services.ticketing_service import compute_ticketing_webhook_signature
from app.tests.conftest import (
    FakeAsset,
    FakeFinding,
    FakeVulnerability,
    InMemoryStore,
    auth_headers_for,
    seed_asset,
    seed_group,
    seed_user,
)


def _signed_internal_headers(body: bytes, *, secret: str) -> dict[str, str]:
    ts = str(int(datetime.now(UTC).timestamp()))
    nonce = f"nonce-{secrets.token_urlsafe(16)}"
    sig = compute_internal_job_signature(
        secret=secret,
        timestamp=ts,
        nonce=nonce,
        raw_body=body,
    )
    return {
        "Content-Type": "application/json",
        "X-Kavach-Timestamp": ts,
        "X-Kavach-Nonce": nonce,
        "X-Kavach-Signature": sig,
    }


def _seed_finding(
    store: InMemoryStore,
    *,
    tenant_id: UUID,
    asset: FakeAsset,
    cve_id: str = "CVE-2024-3094",
    status: str = FindingStatus.OPEN.value,
) -> FakeFinding:
    now = datetime.now(UTC)
    vuln = FakeVulnerability(
        id=uuid4(),
        tenant_id=tenant_id,
        external_id=cve_id,
        cve_id=cve_id,
        title="OpenSSH Remote Code Execution",
        severity="critical",
        description="Remote attacker can execute arbitrary code.",
        cvss_score=9.8,
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        cwe="CWE-787",
        epss_score=0.91,
        epss_percentile=0.99,
        is_kev=True,
    )
    store.vulnerabilities[vuln.id] = vuln
    finding = FakeFinding(
        id=uuid4(),
        tenant_id=tenant_id,
        asset_id=asset.id,
        vulnerability_id=vuln.id,
        scanner="tenable",
        status=status,
        severity="critical",
        port=22,
        protocol="tcp",
        location="sshd",
        evidence="Banner OpenSSH_8.9",
        first_seen_at=now - timedelta(days=2),
        last_seen_at=now,
        seen_sources=["tenable"],
        risk_score=94.0,
        sla_due=now + timedelta(days=5),
    )
    store.findings[finding.id] = finding
    return finding


# ------------------------------------------------------------------
# 1. Ticketing Config, Secrets Protection & Two-Way Sync
# ------------------------------------------------------------------
@pytest.mark.asyncio
async def test_ticketing_config_secret_encryption_and_rbac(
    client: AsyncClient,
    store: InMemoryStore,
    test_settings: Settings,
    org_id: UUID,
) -> None:
    grp = seed_group(store, tenant_id=org_id, name="Platform", slug="platform")
    admin = seed_user(
        store,
        tenant_id=org_id,
        email="admin@alpha.example.com",
        role=Role.TENANT_ADMIN,
        group_ids=[grp.id],
    )
    analyst = seed_user(
        store,
        tenant_id=org_id,
        email="analyst@alpha.example.com",
        role=Role.ANALYST,
        group_ids=[grp.id],
    )
    auditor = seed_user(
        store,
        tenant_id=org_id,
        email="auditor@alpha.example.com",
        role=Role.AUDITOR,
        group_ids=[grp.id],
    )

    payload = {
        "name": "Jira Cloud Prod",
        "base_url": "https://acme-sec.atlassian.net",
        "project_or_table": "SEC",
        "default_issue_type": "Security Bug",
        "is_enabled": True,
        "two_way_sync_enabled": True,
        "auth_email_or_username": "jira-bot@alpha.example.com",
        "api_token_or_password": "ATATT3xFfGF0-super-secret-jira-token",
        "inbound_status_map": {"done": "fixed", "in progress": "in_progress"},
        "outbound_status_map": {"in_progress": "In Progress", "fixed": "Done"},
    }

    # Non-admin denied write
    deny_res = await client.put(
        "/api/v1/integrations/ticketing/jira",
        json=payload,
        headers=auth_headers_for(analyst, test_settings),
    )
    assert deny_res.status_code == 403

    # SSRF internal URL rejected
    ssrf_payload = {**payload, "base_url": "http://169.254.169.254/latest"}
    ssrf_res = await client.put(
        "/api/v1/integrations/ticketing/jira",
        json=ssrf_payload,
        headers=auth_headers_for(admin, test_settings),
    )
    assert ssrf_res.status_code in (400, 422)

    # Admin saves integration -> gets generated webhook secret once; API token never returned
    ok_res = await client.put(
        "/api/v1/integrations/ticketing/jira",
        json=payload,
        headers=auth_headers_for(admin, test_settings),
    )
    assert ok_res.status_code == 200, ok_res.text
    body = ok_res.json()
    assert body["credentials_configured"] is True
    assert body["webhook_secret_configured"] is True
    once_secret = body["generated_webhook_secret_once"]
    assert once_secret and len(once_secret) >= 24
    assert "ATATT3xFfGF0-super-secret-jira-token" not in ok_res.text

    # Auditor can read config, secrets NEVER returned
    list_res = await client.get(
        "/api/v1/integrations/ticketing",
        headers=auth_headers_for(auditor, test_settings),
    )
    assert list_res.status_code == 200
    assert "ATATT3xFfGF0-super-secret-jira-token" not in list_res.text
    assert once_secret not in list_res.text
    assert list_res.json()["items"][0]["generated_webhook_secret_once"] is None


@pytest.mark.asyncio
async def test_jira_servicenow_ticket_creation_and_signed_two_way_sync(
    client: AsyncClient,
    store: InMemoryStore,
    test_settings: Settings,
    org_id: UUID,
) -> None:
    grp = seed_group(store, tenant_id=org_id, name="AppSec", slug="appsec")
    admin = seed_user(
        store,
        tenant_id=org_id,
        email="admin@alpha.example.com",
        role=Role.TENANT_ADMIN,
        group_ids=[grp.id],
    )
    analyst = seed_user(
        store,
        tenant_id=org_id,
        email="analyst@alpha.example.com",
        role=Role.ANALYST,
        group_ids=[grp.id],
    )
    asset = seed_asset(
        store, tenant_id=org_id, owner_group_id=grp.id, name="payments-api-01", environment="prod"
    )
    finding = _seed_finding(store, tenant_id=org_id, asset=asset)

    # Configure Jira & ServiceNow with explicit webhook secrets
    jira_secret = "jira-hmac-secret-at-least-32-characters!!"
    sn_secret = "servicenow-hmac-secret-at-least-32-chars!!"
    jira_cfg = await client.put(
        "/api/v1/integrations/ticketing/jira",
        json={
            "name": "Jira",
            "base_url": "https://acme.atlassian.net",
            "project_or_table": "SEC",
            "default_issue_type": "Bug",
            "is_enabled": True,
            "two_way_sync_enabled": True,
            "auth_email_or_username": "svc@alpha.example.com",
            "api_token_or_password": "jira-token-123",
            "webhook_secret": jira_secret,
            "inbound_status_map": {"done": "fixed", "in progress": "in_progress"},
            "outbound_status_map": {
                "in_progress": "In Progress",
                "fixed": "Done",
                "assigned": "To Do",
            },
        },
        headers=auth_headers_for(admin, test_settings),
    )
    assert jira_cfg.status_code == 200
    jira_integration_id = jira_cfg.json()["id"]

    sn_cfg = await client.put(
        "/api/v1/integrations/ticketing/servicenow",
        json={
            "name": "ServiceNow",
            "base_url": "https://acme.service-now.com",
            "project_or_table": "incident",
            "default_issue_type": "Security",
            "is_enabled": True,
            "two_way_sync_enabled": True,
            "auth_email_or_username": "kavach_sn",
            "api_token_or_password": "sn-password-123",
            "webhook_secret": sn_secret,
            "inbound_status_map": {"7": "verified", "closed": "verified"},
            "outbound_status_map": {"in_progress": "2", "fixed": "6", "verified": "7"},
        },
        headers=auth_headers_for(admin, test_settings),
    )
    assert sn_cfg.status_code == 200
    sn_integration_id = sn_cfg.json()["id"]

    # Create Jira & ServiceNow tickets from finding
    t1 = await client.post(
        f"/api/v1/integrations/findings/{finding.id}/tickets",
        json={"provider": "jira"},
        headers=auth_headers_for(analyst, test_settings),
    )
    assert t1.status_code == 201, t1.text
    jira_key = t1.json()["external_ticket_key"]
    assert jira_key.startswith("SEC-")

    # Duplicate Jira ticket blocked
    t1_dup = await client.post(
        f"/api/v1/integrations/findings/{finding.id}/tickets",
        json={"provider": "jira"},
        headers=auth_headers_for(analyst, test_settings),
    )
    assert t1_dup.status_code == 409

    t2 = await client.post(
        f"/api/v1/integrations/findings/{finding.id}/tickets",
        json={"provider": "servicenow"},
        headers=auth_headers_for(analyst, test_settings),
    )
    assert t2.status_code == 201, t2.text
    sn_key = t2.json()["external_ticket_key"]
    assert sn_key.startswith("INC")

    # Kavach transition open -> in_progress pushes outbound updates to both Jira and ServiceNow
    pre_reqs = len(store.ticketing_http_requests)
    tr = await client.post(
        f"/api/v1/findings/{finding.id}/transition",
        json={"status": "in_progress", "note": "Work started"},
        headers=auth_headers_for(analyst, test_settings),
    )
    assert tr.status_code == 200
    pushed = store.ticketing_http_requests[pre_reqs:]
    assert any("/transitions" in req["url"] for req in pushed)
    assert any(
        "/api/now/table/incident/" in req["url"] and req["method"] == "PATCH" for req in pushed
    )

    # Tampered / invalid signature rejected (401)
    bad_body = json.dumps(
        {"issue": {"key": jira_key, "fields": {"status": {"name": "Done"}}}}
    ).encode()
    bad_sig_res = await client.post(
        f"/api/v1/webhooks/jira/{org_id}/{jira_integration_id}",
        content=bad_body,
        headers={
            "Content-Type": "application/json",
            "X-Kavach-Signature": "sha256=" + "0" * 64,
        },
    )
    assert bad_sig_res.status_code == 401

    # Expired timestamp rejected (401)
    old_ts = str(int((datetime.now(UTC) - timedelta(minutes=15)).timestamp()))
    expired_sig = compute_ticketing_webhook_signature(
        secret=jira_secret, raw_body=bad_body, timestamp=old_ts
    )
    exp_res = await client.post(
        f"/api/v1/webhooks/jira/{org_id}/{jira_integration_id}",
        content=bad_body,
        headers={
            "Content-Type": "application/json",
            "X-Kavach-Timestamp": old_ts,
            "X-Kavach-Signature": expired_sig,
        },
    )
    assert exp_res.status_code == 401

    # Valid signed Jira webhook transitions finding -> fixed WITHOUT pushing back to Jira (no ping-pong)
    before_inbound_req_count = len(store.ticketing_http_requests)
    now_ts = str(int(datetime.now(UTC).timestamp()))
    valid_sig = compute_ticketing_webhook_signature(
        secret=jira_secret, raw_body=bad_body, timestamp=now_ts
    )
    jira_in = await client.post(
        f"/api/v1/webhooks/jira/{org_id}/{jira_integration_id}",
        content=bad_body,
        headers={
            "Content-Type": "application/json",
            "X-Kavach-Timestamp": now_ts,
            "X-Kavach-Signature": valid_sig,
        },
    )
    assert jira_in.status_code == 202, jira_in.text
    assert jira_in.json()["transitioned"] is True
    assert jira_in.json()["new_status"] == "fixed"
    assert store.findings[finding.id].status == "fixed"
    # Verify NO outbound ticket push was triggered by inbound sync
    assert len(store.ticketing_http_requests) == before_inbound_req_count

    # Valid signed ServiceNow webhook transitions fixed -> verified
    sn_body = json.dumps({"result": {"number": sn_key, "state": "7"}}).encode()
    sn_sig = compute_ticketing_webhook_signature(secret=sn_secret, raw_body=sn_body)
    sn_in = await client.post(
        f"/api/v1/webhooks/servicenow/{org_id}/{sn_integration_id}",
        content=sn_body,
        headers={
            "Content-Type": "application/json",
            "X-ServiceNow-Signature": sn_sig,
        },
    )
    assert sn_in.status_code == 202, sn_in.text
    assert sn_in.json()["transitioned"] is True
    assert sn_in.json()["new_status"] == "verified"
    assert store.findings[finding.id].status == "verified"


# ------------------------------------------------------------------
# 2. Per-User Slack & Email Notification Settings
# ------------------------------------------------------------------
@pytest.mark.asyncio
async def test_user_slack_and_email_preferences_enforced_on_assignment(
    client: AsyncClient,
    store: InMemoryStore,
    test_settings: Settings,
    org_id: UUID,
) -> None:
    grp = seed_group(store, tenant_id=org_id, name="SecOps", slug="secops")
    admin = seed_user(
        store,
        tenant_id=org_id,
        email="admin@alpha.example.com",
        role=Role.TENANT_ADMIN,
        group_ids=[grp.id],
    )
    alice = seed_user(
        store,
        tenant_id=org_id,
        email="alice@alpha.example.com",
        role=Role.REMEDIATOR,
        group_ids=[grp.id],
    )
    bob = seed_user(
        store,
        tenant_id=org_id,
        email="bob@alpha.example.com",
        role=Role.REMEDIATOR,
        group_ids=[grp.id],
    )
    asset = seed_asset(
        store, tenant_id=org_id, owner_group_id=grp.id, name="db-01", environment="prod"
    )
    finding = _seed_finding(store, tenant_id=org_id, asset=asset)

    # Enable tenant Slack & Email channels
    ch_res = await client.put(
        "/api/v1/findings/settings/notifications",
        json={
            "in_app_enabled": True,
            "email_enabled": True,
            "slack_enabled": True,
            "slack_webhook_url": "https://hooks.slack.com/services/T000/B000/SECRET",
            "slack_channel_label": "#secops-alerts",
            "notify_on_assignment": True,
            "notify_on_sla_approaching": True,
            "notify_on_sla_breach": True,
            "notify_on_exception_expiry": True,
        },
        headers=auth_headers_for(admin, test_settings),
    )
    assert ch_res.status_code == 200

    # Alice disables email, enables Slack with handle @alice-sec
    p_alice = await client.patch(
        "/api/v1/notifications/preferences",
        json={
            "email_enabled": False,
            "slack_enabled": True,
            "slack_handle": "@alice-sec",
            "slack_dm_enabled": True,
            "remediation_assigned_enabled": True,
        },
        headers=auth_headers_for(alice, test_settings),
    )
    assert p_alice.status_code == 200, p_alice.text
    assert p_alice.json()["slack_enabled"] is True
    assert p_alice.json()["slack_handle"] == "@alice-sec"

    # Bob keeps email enabled, opts out of Slack
    p_bob = await client.patch(
        "/api/v1/notifications/preferences",
        json={"email_enabled": True, "slack_enabled": False, "remediation_assigned_enabled": True},
        headers=auth_headers_for(bob, test_settings),
    )
    assert p_bob.status_code == 200

    # Assign finding to Alice -> 0 emails sent to Alice, Slack dispatched with @alice-sec
    store.sent_emails.clear()
    store.sent_slack_webhooks.clear()
    a1 = await client.post(
        f"/api/v1/findings/{finding.id}/assign",
        json={"assigned_to_user_id": str(alice.id)},
        headers=auth_headers_for(admin, test_settings),
    )
    assert a1.status_code == 200
    assert not any(e["to_email"] == "alice@alpha.example.com" for e in store.sent_emails)
    assert len(store.sent_slack_webhooks) == 1
    assert "@alice-sec" in store.sent_slack_webhooks[0]["payload"]["text"]

    # Re-assign finding to Bob -> email sent to Bob, Slack skipped due to Bob's opt-out
    store.sent_emails.clear()
    store.sent_slack_webhooks.clear()
    a2 = await client.post(
        f"/api/v1/findings/{finding.id}/assign",
        json={"assigned_to_user_id": str(bob.id)},
        headers=auth_headers_for(admin, test_settings),
    )
    assert a2.status_code == 200
    assert any(e["to_email"] == "bob@alpha.example.com" for e in store.sent_emails)
    assert len(store.sent_slack_webhooks) == 0


# ------------------------------------------------------------------
# 3. API Keys: Hashed Storage, Scopes, Tracking, Revoke & Expiry
# ------------------------------------------------------------------
@pytest.mark.asyncio
async def test_api_key_lifecycle_hashed_storage_scopes_and_revocation(
    client: AsyncClient,
    store: InMemoryStore,
    test_settings: Settings,
    org_id: UUID,
    other_org_id: UUID,
) -> None:
    grp = seed_group(store, tenant_id=org_id, name="Infra", slug="infra")
    other_grp = seed_group(store, tenant_id=other_org_id, name="Beta", slug="beta")
    admin = seed_user(
        store,
        tenant_id=org_id,
        email="admin@alpha.example.com",
        role=Role.TENANT_ADMIN,
        group_ids=[grp.id],
    )
    asset_a = seed_asset(
        store, tenant_id=org_id, owner_group_id=grp.id, name="web-a", environment="prod"
    )
    finding_a = _seed_finding(store, tenant_id=org_id, asset=asset_a)
    asset_b = seed_asset(
        store, tenant_id=other_org_id, owner_group_id=other_grp.id, name="web-b", environment="prod"
    )
    finding_b = _seed_finding(store, tenant_id=other_org_id, asset=asset_b)

    # Create read-only scoped key
    create_res = await client.post(
        "/api/v1/integrations/api-keys",
        json={
            "name": "CI Compliance Reader",
            "description": "Reads findings only",
            "role": "analyst",
            "scopes": ["findings:read"],
            "expires_in_days": 30,
        },
        headers=auth_headers_for(admin, test_settings),
    )
    assert create_res.status_code == 201, create_res.text
    assert create_res.headers.get("cache-control") == "no-store"
    created = create_res.json()
    raw_key = created["plaintext_key"]
    key_id = UUID(created["api_key"]["id"])
    assert raw_key.startswith("kvc_")

    # Verify DB record stores SHA-256 hash, NEVER plaintext key
    stored_rec = store.tenant_api_keys[key_id]
    assert stored_rec.key_hash == hashlib.sha256(raw_key.encode("utf-8")).hexdigest()
    assert raw_key not in stored_rec.key_prefix

    # List endpoint never leaks plaintext_key or key_hash
    list_res = await client.get(
        "/api/v1/integrations/api-keys",
        headers=auth_headers_for(admin, test_settings),
    )
    assert list_res.status_code == 200
    assert raw_key not in list_res.text
    assert stored_rec.key_hash not in list_res.text

    # X-API-Key read succeeds & updates last_used_at
    read_res = await client.get("/api/v1/findings", headers={"X-API-Key": raw_key})
    assert read_res.status_code == 200
    assert stored_rec.last_used_at is not None

    # Bearer kvc_... also works for read
    bearer_res = await client.get(
        f"/api/v1/findings/{finding_a.id}",
        headers={"Authorization": f"Bearer {raw_key}"},
    )
    assert bearer_res.status_code == 200

    # Cross-tenant isolation enforced
    cross_res = await client.get(
        f"/api/v1/findings/{finding_b.id}",
        headers={"X-API-Key": raw_key},
    )
    assert cross_res.status_code == 404

    # Missing findings:write scope denied with 403
    write_deny = await client.post(
        f"/api/v1/findings/{finding_a.id}/transition",
        json={"status": "assigned"},
        headers={"X-API-Key": raw_key},
    )
    assert write_deny.status_code == 403

    # Revoke key -> subsequent auth fails with 401
    rev_res = await client.post(
        f"/api/v1/integrations/api-keys/{key_id}/revoke",
        headers=auth_headers_for(admin, test_settings),
    )
    assert rev_res.status_code == 200
    assert rev_res.json()["is_active"] is False

    revoked_auth = await client.get("/api/v1/findings", headers={"X-API-Key": raw_key})
    assert revoked_auth.status_code == 401

    # Expired key rejected with 401; also verify dashboards:read & reports:read scopes are accepted
    exp_create = await client.post(
        "/api/v1/integrations/api-keys",
        json={
            "name": "Short Key",
            "role": "auditor",
            "scopes": ["findings:read", "dashboards:read", "reports:read"],
            "expires_in_days": 1,
        },
        headers=auth_headers_for(admin, test_settings),
    )
    assert exp_create.status_code == 201
    assert exp_create.headers.get("cache-control") == "no-store"
    exp_raw = exp_create.json()["plaintext_key"]
    exp_id = UUID(exp_create.json()["api_key"]["id"])
    store.tenant_api_keys[exp_id].expires_at = datetime.now(UTC) - timedelta(minutes=1)
    exp_auth = await client.get("/api/v1/findings", headers={"X-API-Key": exp_raw})
    assert exp_auth.status_code == 401


# ------------------------------------------------------------------
# 4. Outbound Webhooks: SSRF Guard, HMAC Signing, Retry & Rotation
# ------------------------------------------------------------------
@pytest.mark.asyncio
async def test_outbound_webhooks_ssrf_hmac_and_scheduler_retry(
    client: AsyncClient,
    store: InMemoryStore,
    test_settings: Settings,
    org_id: UUID,
) -> None:
    grp = seed_group(store, tenant_id=org_id, name="SOC", slug="soc")
    admin = seed_user(
        store,
        tenant_id=org_id,
        email="admin@alpha.example.com",
        role=Role.TENANT_ADMIN,
        group_ids=[grp.id],
    )

    # SSRF targets rejected
    for bad_url in (
        "http://hooks.example.com/events",
        "https://localhost/events",
        "https://127.0.0.1/events",
        "https://169.254.169.254/latest",
        "https://collector.internal/hook",
    ):
        bad_res = await client.post(
            "/api/v1/integrations/webhooks",
            json={
                "name": "Bad Hook",
                "target_url": bad_url,
                "events": ["finding.status_changed"],
                "is_active": True,
                "max_retries": 3,
                "timeout_seconds": 5,
            },
            headers=auth_headers_for(admin, test_settings),
        )
        assert bad_res.status_code in (400, 422), f"Expected 400/422 for {bad_url}"

    # Create valid webhook -> signing_secret_once returned once and hidden on GET
    create_res = await client.post(
        "/api/v1/integrations/webhooks",
        json={
            "name": "SIEM Forwarder",
            "target_url": "https://hooks.example.com/kavach",
            "events": ["finding.status_changed"],
            "is_active": True,
            "max_retries": 3,
            "timeout_seconds": 5,
        },
        headers=auth_headers_for(admin, test_settings),
    )
    assert create_res.status_code == 201, create_res.text
    assert create_res.headers.get("cache-control") == "no-store"
    wh_id = create_res.json()["webhook"]["id"]
    signing_secret = create_res.json()["signing_secret_once"]

    list_res = await client.get(
        "/api/v1/integrations/webhooks",
        headers=auth_headers_for(admin, test_settings),
    )
    assert list_res.status_code == 200
    assert signing_secret not in list_res.text

    # Successful test delivery carries valid X-Kavach-Signature HMAC
    store.mock_webhook_status_code = 200
    store.outbound_webhook_requests.clear()
    test_res = await client.post(
        f"/api/v1/integrations/webhooks/{wh_id}/test",
        headers=auth_headers_for(admin, test_settings),
    )
    assert test_res.status_code == 200, test_res.text
    assert test_res.json()["status"] == "delivered"
    sent = store.outbound_webhook_requests[-1]
    assert verify_outbound_webhook_signature(
        secret=signing_secret,
        timestamp=sent["headers"]["X-Kavach-Timestamp"],
        delivery_id=sent["headers"]["X-Kavach-Delivery"],
        raw_body=sent["raw_body"],
        signature_header=sent["headers"]["X-Kavach-Signature"],
    )

    # Simulate remote 500 failure -> transitions delivery to "retrying"
    store.mock_webhook_status_code = 500
    fail_res = await client.post(
        f"/api/v1/integrations/webhooks/{wh_id}/test",
        headers=auth_headers_for(admin, test_settings),
    )
    assert fail_res.status_code == 200
    failed_delivery_id = UUID(fail_res.json()["id"])
    assert fail_res.json()["status"] == WebhookDeliveryStatus.RETRYING.value
    assert fail_res.json()["attempt_count"] == 1

    # Make due & restore 200 -> Phase 6 internal scheduler retries and delivers it
    store.outbound_webhook_deliveries[failed_delivery_id].next_attempt_at = datetime.now(
        UTC
    ) - timedelta(seconds=5)
    store.mock_webhook_status_code = 200
    sched_body = json.dumps(
        {
            "dry_run": False,
            "include_enrichment": False,
            "include_remediation_sweep": False,
            "include_webhook_retries": True,
        }
    ).encode("utf-8")
    sched_res = await client.post(
        "/internal/jobs/run",
        content=sched_body,
        headers=_signed_internal_headers(
            sched_body, secret=test_settings.internal_job_secret.get_secret_value()
        ),
    )
    assert sched_res.status_code == 200, sched_res.text
    assert sched_res.json()["webhook_retries"]["delivered"] == 1
    assert (
        store.outbound_webhook_deliveries[failed_delivery_id].status
        == WebhookDeliveryStatus.DELIVERED.value
    )

    # Rotate secret -> new secret signs subsequent test delivery
    rot_res = await client.patch(
        f"/api/v1/integrations/webhooks/{wh_id}",
        json={"rotate_secret": True},
        headers=auth_headers_for(admin, test_settings),
    )
    assert rot_res.status_code == 200
    assert rot_res.headers.get("cache-control") == "no-store"
    new_secret = rot_res.json()["signing_secret_once"]
    assert new_secret != signing_secret

    store.outbound_webhook_requests.clear()
    post_rot = await client.post(
        f"/api/v1/integrations/webhooks/{wh_id}/test",
        headers=auth_headers_for(admin, test_settings),
    )
    assert post_rot.status_code == 200
    latest = store.outbound_webhook_requests[-1]
    assert verify_outbound_webhook_signature(
        secret=new_secret,
        timestamp=latest["headers"]["X-Kavach-Timestamp"],
        delivery_id=latest["headers"]["X-Kavach-Delivery"],
        raw_body=latest["raw_body"],
        signature_header=latest["headers"]["X-Kavach-Signature"],
    )
