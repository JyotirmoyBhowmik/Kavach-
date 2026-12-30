from __future__ import annotations

import json
from uuid import UUID

import httpx
import pytest
from fastapi import FastAPI
from httpx import AsyncClient

from app.api.connectors import get_connector_service
from app.connectors.http_client import SafeVendorHttpClient, validate_outbound_url
from app.core.config import Settings
from app.core.encryption import CredentialEncryptionService, redact_sensitive_dict
from app.core.errors import ConnectorHostNotAllowedError, EncryptionError
from app.core.security import Role
from app.services.connector_service import ConnectorService
from app.tests.conftest import (
    FakeAuditRepository,
    FakeConnectorRepository,
    FakeIamRepository,
    InMemoryStore,
    auth_headers_for,
    seed_group,
    seed_user,
)

# ---------------------------------------------------------------------------
# 1. Credential Encryption & Zero-Downtime Key Rotation
# ---------------------------------------------------------------------------


def test_credential_encryption_roundtrip_key_rotation_and_tenant_aad_binding() -> None:
    tenant_a = "11111111-1111-4111-8111-111111111111"
    tenant_b = "22222222-2222-4222-8222-222222222222"

    key_v1 = "k1:first-generation-secret-material-at-least-32-chars!!"
    key_v2 = "k2:second-generation-secret-material-at-least-32-chars!"

    svc_v1 = CredentialEncryptionService(primary_key_spec=key_v1)
    envelope, kid = svc_v1.encrypt_dict({"api_token": "ro_secret_abc123"}, tenant_id=tenant_a)
    assert kid == "k1"
    assert envelope.startswith("v1:k1:")
    assert "ro_secret_abc123" not in envelope

    # Decrypt succeeds with matching tenant AAD
    assert svc_v1.decrypt_dict(envelope, tenant_id=tenant_a) == {"api_token": "ro_secret_abc123"}

    # Ciphertext replayed under another tenant's AAD MUST fail
    with pytest.raises(EncryptionError):
        svc_v1.decrypt_dict(envelope, tenant_id=tenant_b)

    # Rotate to key_v2 while keeping key_v1 in previous keys
    svc_v2 = CredentialEncryptionService(primary_key_spec=key_v2, previous_key_specs=[key_v1])
    assert svc_v2.needs_rotation(envelope) is True
    assert svc_v2.decrypt_dict(envelope, tenant_id=tenant_a) == {"api_token": "ro_secret_abc123"}

    rotated_envelope, rotated_kid, did_rotate = svc_v2.rotate_ciphertext(
        envelope, tenant_id=tenant_a
    )
    assert did_rotate is True
    assert rotated_kid == "k2"
    assert rotated_envelope.startswith("v1:k2:")
    assert svc_v2.needs_rotation(rotated_envelope) is False

    # After retiring key_v1, rotated ciphertext still decrypts cleanly with key_v2 alone
    svc_v2_only = CredentialEncryptionService(primary_key_spec=key_v2)
    assert svc_v2_only.decrypt_dict(rotated_envelope, tenant_id=tenant_a) == {
        "api_token": "ro_secret_abc123"
    }

    # Redaction strips sensitive keys recursively
    redacted = redact_sensitive_dict(
        {"api_token": "secret", "nested": {"client_secret": "xyz"}, "page": 1}
    )
    assert redacted == {
        "api_token": "[REDACTED]",
        "nested": {"client_secret": "[REDACTED]"},
        "page": 1,
    }


# ---------------------------------------------------------------------------
# 2. SSRF-Protected Outbound Vendor HTTP Client
# ---------------------------------------------------------------------------


def test_ssrf_url_validator_blocks_non_https_private_ips_and_disallowed_hosts() -> None:
    allowed = ("api.vendor.example", "*.scanner.example")
    public_dns = lambda _host: ["93.184.216.34"]  # noqa: E731

    # Valid allowlisted HTTPS URLs pass
    assert (
        validate_outbound_url(
            "https://api.vendor.example/v1/findings",
            allowed_hosts=allowed,
            dns_resolver=public_dns,
        )
        == "https://api.vendor.example/v1/findings"
    )
    assert (
        validate_outbound_url(
            "https://us.scanner.example/export",
            allowed_hosts=allowed,
            dns_resolver=public_dns,
        )
        == "https://us.scanner.example/export"
    )

    # HTTP scheme blocked
    with pytest.raises(ConnectorHostNotAllowedError):
        validate_outbound_url(
            "http://api.vendor.example/v1/findings",
            allowed_hosts=allowed,
            dns_resolver=public_dns,
        )

    # Non-allowlisted host blocked
    with pytest.raises(ConnectorHostNotAllowedError):
        validate_outbound_url(
            "https://evil.attacker.example/v1/findings",
            allowed_hosts=allowed,
            dns_resolver=public_dns,
        )

    # Cloud metadata literal IP blocked
    with pytest.raises(ConnectorHostNotAllowedError):
        validate_outbound_url(
            "https://169.254.169.254/latest/meta-data/",
            allowed_hosts=("169.254.169.254",),
            dns_resolver=public_dns,
        )

    # Localhost and internal domains blocked
    with pytest.raises(ConnectorHostNotAllowedError):
        validate_outbound_url(
            "https://localhost/admin",
            allowed_hosts=("localhost",),
            dns_resolver=public_dns,
        )

    # DNS rebinding to private RFC1918 / link-local IP blocked
    with pytest.raises(ConnectorHostNotAllowedError):
        validate_outbound_url(
            "https://api.vendor.example/v1/findings",
            allowed_hosts=allowed,
            dns_resolver=lambda _host: ["10.0.0.5"],
        )


@pytest.mark.asyncio
async def test_safe_vendor_http_client_retries_429_respects_retry_after_and_blocks_redirects() -> (
    None
):
    attempts = 0
    slept: list[float] = []

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal attempts
        attempts += 1
        if request.url.path == "/redirect":
            return httpx.Response(302, headers={"Location": "https://169.254.169.254/"})
        if attempts == 1:
            return httpx.Response(429, headers={"Retry-After": "0.25"})
        return httpx.Response(200, json={"status": "ok"})

    async def fake_sleep(seconds: float) -> None:
        slept.append(seconds)

    client = SafeVendorHttpClient(
        allowed_hosts=("api.vendor.example",),
        dns_resolver=lambda _host: ["93.184.216.34"],
        transport=httpx.MockTransport(handler),
        sleep_fn=fake_sleep,
        max_retries=2,
    )

    resp = await client.request("GET", "https://api.vendor.example/findings")
    assert resp.status_code == 200
    assert attempts == 2
    assert slept == [0.25]

    # Redirects must be blocked outright
    with pytest.raises(ConnectorHostNotAllowedError):
        await client.request("GET", "https://api.vendor.example/redirect")


# ---------------------------------------------------------------------------
# 3. End-to-End Fake Connector Lifecycle, Resume After Interruption & Idempotency
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_connector_crud_write_only_credentials_test_disable_and_audit_logs(
    client: AsyncClient,
    store: InMemoryStore,
    test_settings: Settings,
    org_id: UUID,
) -> None:
    group_a = seed_group(store, tenant_id=org_id, name="Platform Sec", slug="platform-sec")
    admin = seed_user(
        store,
        tenant_id=org_id,
        role=Role.TENANT_ADMIN,
        email="conn-admin@alpha.test",
        group_ids=(group_a.id,),
    )
    headers = auth_headers_for(admin, test_settings, store=store)

    # 1. List supported connector types
    types_resp = await client.get("/api/v1/connectors/types", headers=headers)
    assert types_resp.status_code == 200
    assert any(item["type"] == "fake" for item in types_resp.json())

    # 2. Create connector with write-only secret token
    secret_token = "ro_super_secret_token_9911"
    create_resp = await client.post(
        "/api/v1/connectors",
        headers=headers,
        json={
            "type": "fake",
            "name": "Alpha Fake Feed",
            "owner_group_id": str(group_a.id),
            "schedule": "daily",
            "config": {"total_pages": 2, "page_size": 2, "environment": "prod"},
            "credentials": {"api_token": secret_token},
        },
    )
    assert create_resp.status_code == 201
    created = create_resp.json()
    connector_id = created["id"]
    assert created["has_credentials"] is True
    assert "credentials" not in created
    assert "credentials_encrypted" not in created
    assert secret_token not in json.dumps(created)

    # Stored credentials are encrypted ciphertext, never plaintext
    stored_conn = store.connectors[UUID(connector_id)]
    assert stored_conn.credentials_encrypted.startswith("v1:")
    assert secret_token not in stored_conn.credentials_encrypted

    # 3. Test valid read-only credentials
    test_resp = await client.post(f"/api/v1/connectors/{connector_id}/test", headers=headers)
    assert test_resp.status_code == 200
    assert test_resp.json()["ok"] is True

    # 4. Replace credentials with invalid write-scoped token and verify test fails
    patch_resp = await client.patch(
        f"/api/v1/connectors/{connector_id}",
        headers=headers,
        json={"schedule": "hourly", "credentials": {"api_token": "write_forbidden_token"}},
    )
    assert patch_resp.status_code == 200
    assert patch_resp.json()["schedule"] == "hourly"
    assert "write_forbidden_token" not in json.dumps(patch_resp.json())

    bad_test = await client.post(f"/api/v1/connectors/{connector_id}/test", headers=headers)
    assert bad_test.status_code == 200
    assert bad_test.json()["ok"] is False

    # Restore valid token
    await client.patch(
        f"/api/v1/connectors/{connector_id}",
        headers=headers,
        json={"credentials": {"api_token": secret_token}},
    )

    # 5. Disable connector -> sync run rejected with 409; enable restores active status
    disable_resp = await client.post(f"/api/v1/connectors/{connector_id}/disable", headers=headers)
    assert disable_resp.status_code == 200
    assert disable_resp.json()["status"] == "disabled"

    blocked_run = await client.post(
        f"/api/v1/connectors/{connector_id}/runs", headers=headers, json={}
    )
    assert blocked_run.status_code == 409

    enable_resp = await client.post(f"/api/v1/connectors/{connector_id}/enable", headers=headers)
    assert enable_resp.status_code == 200
    assert enable_resp.json()["status"] == "active"

    # 6. Verify audit logs recorded every change and NEVER contain secret values
    actions = {entry.action for entry in store.audit_logs if entry.tenant_id == org_id}
    assert {
        "connector.created",
        "connector.tested",
        "connector.updated",
        "connector.disabled",
        "connector.enabled",
    }.issubset(actions)
    serialized_audits = json.dumps([entry.details for entry in store.audit_logs])
    assert secret_token not in serialized_audits
    assert "write_forbidden_token" not in serialized_audits


@pytest.mark.asyncio
async def test_fake_connector_resume_after_interruption_idempotency_and_closure(
    client: AsyncClient,
    store: InMemoryStore,
    test_settings: Settings,
    org_id: UUID,
) -> None:
    group_a = seed_group(store, tenant_id=org_id, name="Cloud Ops", slug="cloud-ops")
    admin = seed_user(
        store,
        tenant_id=org_id,
        role=Role.TENANT_ADMIN,
        email="sync-admin@alpha.test",
        group_ids=(group_a.id,),
    )
    headers = auth_headers_for(admin, test_settings, store=store)

    # 3 pages x 2 findings = 6 total findings; interrupt after page 1 to test cursor persistence
    create_resp = await client.post(
        "/api/v1/connectors",
        headers=headers,
        json={
            "type": "fake",
            "name": "Resumable Feed",
            "owner_group_id": str(group_a.id),
            "schedule": "manual",
            "config": {
                "total_pages": 3,
                "page_size": 2,
                "environment": "prod",
                "dataset_prefix": "resumable",
                "interrupt_after_pages": 1,
            },
            "credentials": {"api_token": "ro_valid_resume_token"},
        },
    )
    assert create_resp.status_code == 201
    connector_id = create_resp.json()["id"]

    # First invocation pauses after 1 batch with persisted cursor next_page=2
    first_run = await client.post(
        f"/api/v1/connectors/{connector_id}/runs",
        headers=headers,
        json={},
    )
    assert first_run.status_code == 202
    first_data = first_run.json()
    assert first_data["status"] == "partial"
    assert first_data["cursor"] == {"next_page": 2, "total_pages": 3}
    assert first_data["new_count"] == 2
    assert first_data["finished_at"] is None
    assert first_data["last_payload_sha256"] is not None

    # Resume from persisted cursor -> finishes pages 2 & 3 -> completed!
    resumed_run = await client.post(
        f"/api/v1/connectors/{connector_id}/runs",
        headers=headers,
        json={"resume_run_id": first_data["id"]},
    )
    assert resumed_run.status_code == 202
    resumed_data = resumed_run.json()
    assert resumed_data["id"] == first_data["id"]
    assert resumed_data["status"] == "completed"
    assert resumed_data["cursor"] is None
    assert resumed_data["new_count"] == 6
    assert resumed_data["finished_at"] is not None

    # Verify canonical asset_identifiers and finding_sources were created with payload hashes
    assert len(store.assets) == 6
    assert len(store.asset_identifiers) == 6 * 5  # hostname, fqdn, ip, cloud_instance_id, agent_id
    assert len(store.findings) == 6
    assert len(store.finding_sources) == 6
    assert all(len(fs.payload_sha256) == 64 for fs in store.finding_sources.values())

    # Connector last_success_at updated
    conn_get = await client.get(f"/api/v1/connectors/{connector_id}", headers=headers)
    assert conn_get.status_code == 200
    assert conn_get.json()["last_success_at"] is not None

    # Re-run full sync with closure of 1 finding -> idempotent (0 new duplicates, 6 updated, 1 closed)
    await client.patch(
        f"/api/v1/connectors/{connector_id}",
        headers=headers,
        json={
            "config": {
                "total_pages": 3,
                "page_size": 2,
                "environment": "prod",
                "dataset_prefix": "resumable",
                "close_finding_ids": ["resumable-finding-0001"],
            }
        },
    )
    replay_run = await client.post(
        f"/api/v1/connectors/{connector_id}/runs",
        headers=headers,
        json={},
    )
    assert replay_run.status_code == 202
    replay_data = replay_run.json()
    assert replay_data["status"] == "completed"
    assert replay_data["new_count"] == 0
    assert replay_data["updated_count"] == 6
    assert replay_data["closed_count"] == 1
    assert len(store.assets) == 6
    assert len(store.findings) == 6

    closed_source = next(
        fs
        for fs in store.finding_sources.values()
        if fs.source_finding_id == "resumable-finding-0001"
    )
    assert closed_source.state == "closed"
    assert store.findings[closed_source.finding_id].status == "fixed"

    # Sync history endpoint returns cursor-paginated runs + ETag 304 support
    history_resp = await client.get(
        f"/api/v1/connectors/{connector_id}/runs?limit=1", headers=headers
    )
    assert history_resp.status_code == 200
    history = history_resp.json()
    assert history["total"] == 2
    assert len(history["items"]) == 1
    assert history["has_more"] is True
    assert history["next_cursor"] is not None
    etag = history_resp.headers.get("ETag")
    assert etag is not None

    not_modified = await client.get(
        f"/api/v1/connectors/{connector_id}/runs?limit=1",
        headers={**headers, "If-None-Match": etag},
    )
    assert not_modified.status_code == 304


# ---------------------------------------------------------------------------
# 4. Credential Key Rotation API Endpoint
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_rotate_connector_keys_endpoint_reencrypts_legacy_credentials(
    app: FastAPI,
    client: AsyncClient,
    store: InMemoryStore,
    test_settings: Settings,
    org_id: UUID,
) -> None:
    group_a = seed_group(store, tenant_id=org_id, name="SecOps", slug="secops")
    admin = seed_user(
        store,
        tenant_id=org_id,
        role=Role.TENANT_ADMIN,
        email="rot-admin@alpha.test",
        group_ids=(group_a.id,),
    )
    headers = auth_headers_for(admin, test_settings, store=store)

    create_resp = await client.post(
        "/api/v1/connectors",
        headers=headers,
        json={
            "type": "fake",
            "name": "Rotation Target",
            "owner_group_id": str(group_a.id),
            "credentials": {"api_token": "ro_rotate_me_01"},
        },
    )
    assert create_resp.status_code == 201
    connector_id = create_resp.json()["id"]
    old_kid = create_resp.json()["credentials_key_id"]
    old_ciphertext = store.connectors[UUID(connector_id)].credentials_encrypted

    # Simulate deploying a new primary ENCRYPTION_KEY with old key in ENCRYPTION_PREVIOUS_KEYS
    old_key_spec = (
        test_settings.encryption_key.get_secret_value() if test_settings.encryption_key else ""
    )
    new_enc_svc = CredentialEncryptionService(
        primary_key_spec="k2:brand-new-rotated-connector-encryption-key-32ch!!",
        previous_key_specs=[old_key_spec],
    )
    app.dependency_overrides[get_connector_service] = lambda: ConnectorService(
        connector_repo=FakeConnectorRepository(store),  # type: ignore[arg-type]
        iam_repo=FakeIamRepository(store),  # type: ignore[arg-type]
        audit_repo=FakeAuditRepository(store),  # type: ignore[arg-type]
        encryption_service=new_enc_svc,
    )

    rot_resp = await client.post("/api/v1/connectors/rotate-keys", headers=headers)
    assert rot_resp.status_code == 200
    rot_body = rot_resp.json()
    assert rot_body["active_key_id"] == "k2"
    assert rot_body["rotated_count"] == 1
    assert old_kid != "k2"

    updated_conn = store.connectors[UUID(connector_id)]
    assert updated_conn.credentials_key_id == "k2"
    assert updated_conn.credentials_encrypted != old_ciphertext
    assert new_enc_svc.decrypt_dict(updated_conn.credentials_encrypted, tenant_id=str(org_id)) == {
        "api_token": "ro_rotate_me_01"
    }


# ---------------------------------------------------------------------------
# 5. Cross-Tenant Isolation & RBAC / Group-Scoped Authorization
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_cross_tenant_isolation_and_rbac_on_connectors(
    client: AsyncClient,
    store: InMemoryStore,
    test_settings: Settings,
    org_id: UUID,
    other_org_id: UUID,
) -> None:
    group_a1 = seed_group(store, tenant_id=org_id, name="Alpha Core", slug="alpha-core")
    group_a2 = seed_group(store, tenant_id=org_id, name="Alpha Payments", slug="alpha-payments")
    group_b = seed_group(store, tenant_id=other_org_id, name="Beta Core", slug="beta-core")

    admin_a = seed_user(
        store,
        tenant_id=org_id,
        role=Role.TENANT_ADMIN,
        email="admin@alpha.sec",
        group_ids=(group_a1.id,),
    )
    auditor_a = seed_user(
        store,
        tenant_id=org_id,
        role=Role.AUDITOR,
        email="auditor@alpha.sec",
    )
    analyst_a2 = seed_user(
        store,
        tenant_id=org_id,
        role=Role.ANALYST,
        email="analyst@alpha.sec",
        group_ids=(group_a2.id,),
    )
    remediator_a = seed_user(
        store,
        tenant_id=org_id,
        role=Role.REMEDIATOR,
        email="rem@alpha.sec",
        group_ids=(group_a1.id,),
    )
    admin_b = seed_user(
        store,
        tenant_id=other_org_id,
        role=Role.TENANT_ADMIN,
        email="admin@beta.sec",
        group_ids=(group_b.id,),
    )

    h_admin_a = auth_headers_for(admin_a, test_settings, store=store)
    h_auditor_a = auth_headers_for(auditor_a, test_settings, store=store)
    h_analyst_a2 = auth_headers_for(analyst_a2, test_settings, store=store)
    h_rem_a = auth_headers_for(remediator_a, test_settings, store=store)
    h_admin_b = auth_headers_for(admin_b, test_settings, store=store)

    # Tenant A admin creates a connector owned by group_a1
    created = await client.post(
        "/api/v1/connectors",
        headers=h_admin_a,
        json={
            "type": "fake",
            "name": "Alpha Private Connector",
            "owner_group_id": str(group_a1.id),
            "credentials": {"api_token": "ro_alpha_only"},
        },
    )
    assert created.status_code == 201
    connector_id = created.json()["id"]

    # Cross-tenant access attempts by Tenant B admin MUST fail across every endpoint
    assert (
        await client.get(f"/api/v1/connectors/{connector_id}", headers=h_admin_b)
    ).status_code == 404
    assert (
        await client.patch(
            f"/api/v1/connectors/{connector_id}",
            headers=h_admin_b,
            json={"name": "Hijacked"},
        )
    ).status_code == 404
    assert (
        await client.post(f"/api/v1/connectors/{connector_id}/test", headers=h_admin_b)
    ).status_code == 404
    assert (
        await client.post(f"/api/v1/connectors/{connector_id}/disable", headers=h_admin_b)
    ).status_code == 404
    assert (
        await client.post(f"/api/v1/connectors/{connector_id}/runs", headers=h_admin_b, json={})
    ).status_code == 404
    assert (
        await client.get(f"/api/v1/connectors/{connector_id}/runs", headers=h_admin_b)
    ).status_code == 404

    # Tenant B list sees zero connectors from Tenant A
    list_b = await client.get("/api/v1/connectors", headers=h_admin_b)
    assert list_b.status_code == 200
    assert list_b.json()["items"] == []

    # Auditor can read Tenant A connectors & history, but cannot mutate or run
    assert (
        await client.get(f"/api/v1/connectors/{connector_id}", headers=h_auditor_a)
    ).status_code == 200
    assert (
        await client.get(f"/api/v1/connectors/{connector_id}/runs", headers=h_auditor_a)
    ).status_code == 200
    assert (
        await client.post(f"/api/v1/connectors/{connector_id}/runs", headers=h_auditor_a, json={})
    ).status_code == 403
    assert (
        await client.post(f"/api/v1/connectors/{connector_id}/disable", headers=h_auditor_a)
    ).status_code == 403

    # Group-scoped Analyst (only in group_a2) cannot read group_a1's connector (IDOR prevented + audited)
    idor_resp = await client.get(f"/api/v1/connectors/{connector_id}", headers=h_analyst_a2)
    assert idor_resp.status_code == 403
    assert any(
        entry.action == "permission.denied" and entry.target_id == connector_id
        for entry in store.audit_logs
    )

    # Remediator cannot read or manage connectors
    assert (await client.get("/api/v1/connectors", headers=h_rem_a)).status_code == 403
