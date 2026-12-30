from __future__ import annotations

import hashlib
from collections.abc import AsyncIterator
from datetime import UTC, datetime
from typing import Any
from uuid import UUID

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from fastapi import FastAPI
from httpx import ASGITransport, AsyncClient

from app.api.agents import (
    get_agent_machine_service,
    get_agent_release_machine_service,
)
from app.api.agents_admin import (
    get_agent_admin_service,
    get_agent_release_admin_service,
)
from app.core.agent_release_signing import compute_rollout_cohort_bucket
from app.core.config import Settings
from app.core.rate_limit import AuthRateLimiter
from app.core.security import Role
from app.services.agent_admin_service import AgentAdminService
from app.services.agent_release_service import AgentReleaseService
from app.services.agent_service import AgentService
from app.tests.agent_test_fakes import (
    AgentMemorySpace,
    FakeAgentReleaseRepository,
    FakeAgentRepository,
)
from app.tests.conftest import (
    FakeAuditRepository,
    FakeConnectorRepository,
    FakeIamRepository,
    InMemoryStore,
    auth_headers_for,
    seed_group,
    seed_tenant,
    seed_user,
)


def _generate_csr_pem(common_name: str = "upd-host-01.internal") -> str:
    key = ec.generate_private_key(ec.SECP256R1())
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)]))
        .sign(key, hashes.SHA256())
    )
    return csr.public_bytes(serialization.Encoding.PEM).decode("utf-8")


@pytest.fixture
def release_mem(store: InMemoryStore) -> AgentMemorySpace:
    return AgentMemorySpace(store)


@pytest.fixture
async def release_client(
    app: FastAPI,
    store: InMemoryStore,
    test_settings: Settings,
    rate_limiter: AuthRateLimiter,
    release_mem: AgentMemorySpace,
) -> AsyncIterator[AsyncClient]:
    agent_repo = FakeAgentRepository(release_mem)
    release_repo = FakeAgentReleaseRepository(release_mem)
    audit_repo = FakeAuditRepository(store)
    iam_repo = FakeIamRepository(store)
    conn_repo = FakeConnectorRepository(store)

    app.dependency_overrides[get_agent_admin_service] = lambda: AgentAdminService(
        agent_repo=agent_repo, iam_repo=iam_repo, audit_repo=audit_repo, settings=test_settings  # type: ignore[arg-type]
    )
    app.dependency_overrides[get_agent_machine_service] = lambda: AgentService(
        agent_repo=agent_repo, connector_repo=conn_repo, audit_repo=audit_repo, rate_limiter=rate_limiter, settings=test_settings  # type: ignore[arg-type]
    )
    app.dependency_overrides[get_agent_release_admin_service] = lambda: AgentReleaseService(
        release_repo=release_repo, iam_repo=iam_repo, audit_repo=audit_repo, settings=test_settings  # type: ignore[arg-type]
    )
    app.dependency_overrides[get_agent_release_machine_service] = lambda: AgentReleaseService(
        release_repo=release_repo, iam_repo=iam_repo, audit_repo=audit_repo, settings=test_settings  # type: ignore[arg-type]
    )

    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://testserver") as async_client:
        yield async_client


async def _enroll_agent(
    client: AsyncClient,
    headers: dict[str, str],
    group_id: UUID,
    *,
    hostname: str,
    version: str = "1.0.0",
    machine_seed: str = "host-1",
    update_policy: dict[str, Any] | None = None,
) -> dict[str, Any]:
    tok_payload: dict[str, Any] = {"owner_group_id": str(group_id), "label": hostname}
    if update_policy is not None:
        tok_payload["config"] = {"update_policy": update_policy}
    tok = (
        await client.post("/api/v1/agents/enrollment-tokens", headers=headers, json=tok_payload)
    ).json()
    digest = hashlib.sha256(machine_seed.encode("utf-8")).hexdigest()
    enroll_resp = await client.post(
        "/agent/v1/enroll",
        json={
            "schema_version": "1.0",
            "enrollment_token": tok["enrollment_token"],
            "csr_pem": _generate_csr_pem(hostname),
            "auth_mode_preference": "mtls",
            "agent_version": version,
            "os": {"family": "linux", "name": "ubuntu", "version": "24.04", "arch": "amd64"},
            "identity_signals": {
                "hostname": hostname,
                "machine_id_sha256": digest,
                "boot_id": f"boot-{machine_seed}",
                "primary_ips": ["10.40.0.10"],
            },
        },
    )
    assert enroll_resp.status_code == 200
    return enroll_resp.json()


def _release_payload(
    *,
    version: str = "1.1.0",
    channel: str = "stable",
    rollout_percent: int = 100,
    target_group_ids: list[str] | None = None,
    min_supported_version: str | None = None,
) -> dict[str, Any]:
    return {
        "version": version,
        "channel": channel,
        "rollout_percent": rollout_percent,
        "target_group_ids": target_group_ids or [],
        "min_supported_version": min_supported_version,
        "artifacts": [
            {
                "os": "linux",
                "arch": "amd64",
                "package_type": "tar.gz",
                "download_url": f"https://github.com/jyotirmoyb/kavach/releases/download/agent-v{version}/kavach-agent_{version}_linux_amd64.tar.gz",
                "sha256": "a" * 64,
                "size_bytes": 4_200_000,
            },
            {
                "os": "windows",
                "arch": "amd64",
                "package_type": "zip",
                "download_url": f"https://github.com/jyotirmoyb/kavach/releases/download/agent-v{version}/kavach-agent_{version}_windows_amd64.zip",
                "sha256": "b" * 64,
                "size_bytes": 4_500_000,
            },
        ],
    }


@pytest.mark.asyncio
async def test_staged_rollout_group_targeting_min_version_and_halt(
    release_client: AsyncClient, store: InMemoryStore, test_settings: Settings
) -> None:
    t_a = seed_tenant(store, name="Alpha Co", slug="alpha-upd")
    g_canary = seed_group(store, tenant_id=t_a.id, name="Canary", slug="canary")
    g_prod = seed_group(store, tenant_id=t_a.id, name="Prod", slug="prod")
    admin_a = seed_user(
        store,
        tenant_id=t_a.id,
        role=Role.TENANT_ADMIN,
        email="adm@alpha.test",
        group_ids=(g_canary.id, g_prod.id),
    )
    h_a = auth_headers_for(admin_a, test_settings, store=store)

    t_b = seed_tenant(store, name="Beta Co", slug="beta-upd")
    g_b = seed_group(store, tenant_id=t_b.id, name="OpsB", slug="opsb")
    admin_b = seed_user(
        store, tenant_id=t_b.id, role=Role.TENANT_ADMIN, email="adm@beta.test", group_ids=(g_b.id,)
    )
    h_b = auth_headers_for(admin_b, test_settings, store=store)

    ag_canary = await _enroll_agent(
        release_client,
        h_a,
        g_canary.id,
        hostname="canary-01.internal",
        machine_seed="canary-01",
        update_policy={"channel": "canary", "auto_update": True},
    )
    ag_prod = await _enroll_agent(
        release_client,
        h_a,
        g_prod.id,
        hostname="prod-01.internal",
        machine_seed="prod-01",
        update_policy={"channel": "stable", "auto_update": True},
    )
    ag_pinned = await _enroll_agent(
        release_client,
        h_a,
        g_prod.id,
        hostname="pinned-01.internal",
        machine_seed="pinned-01",
        update_policy={"channel": "pinned", "pinned_version": "1.0.0", "auto_update": True},
    )

    # 1. Publish a canary release targeted strictly to g_canary at 100%
    pub = await release_client.post(
        "/api/v1/agents/releases",
        headers=h_a,
        json=_release_payload(
            version="1.1.0",
            channel="canary",
            rollout_percent=100,
            target_group_ids=[str(g_canary.id)],
        ),
    )
    assert pub.status_code == 201
    rel_id = pub.json()["id"]
    assert pub.json()["signature"]
    assert pub.json()["key_id"].startswith("rel-")

    # Cross-tenant isolation: Tenant B cannot view or mutate Tenant A release
    assert (
        await release_client.patch(
            f"/api/v1/agents/releases/{rel_id}", headers=h_b, json={"rollout_percent": 50}
        )
    ).status_code == 404
    assert (await release_client.get("/api/v1/agents/releases", headers=h_b)).json()["total"] == 0

    # Canary agent gets the update; prod (stable + wrong group) and pinned do not
    poll_c = await release_client.get(
        "/agent/v1/update-manifest?os=linux&arch=amd64",
        headers={"X-Client-Cert-SHA256": ag_canary["certificate_fingerprint_sha256"]},
    )
    assert poll_c.status_code == 200
    assert poll_c.json()["update_available"] is True
    assert poll_c.json()["manifest"]["version"] == "1.1.0"

    poll_p = await release_client.get(
        "/agent/v1/update-manifest?os=linux&arch=amd64",
        headers={"X-Client-Cert-SHA256": ag_prod["certificate_fingerprint_sha256"]},
    )
    assert poll_p.status_code == 200
    assert poll_p.json()["update_available"] is False

    # 2. Publish 1.2.0 on stable with deterministic bucket threshold below ag_prod's bucket
    prod_bucket = compute_rollout_cohort_bucket(agent_id=UUID(ag_prod["agent_id"]), version="1.2.0")
    low_pct = prod_bucket  # strictly excludes ag_prod since cohort < rollout_percent is required
    pub_stable = await release_client.post(
        "/api/v1/agents/releases",
        headers=h_a,
        json=_release_payload(version="1.2.0", channel="stable", rollout_percent=low_pct),
    )
    assert pub_stable.status_code == 201
    rel_stable_id = pub_stable.json()["id"]

    poll_p2 = await release_client.get(
        "/agent/v1/update-manifest?os=linux&arch=amd64",
        headers={"X-Client-Cert-SHA256": ag_prod["certificate_fingerprint_sha256"]},
    )
    assert poll_p2.json()["update_available"] is False
    assert poll_p2.json()["rollout_cohort_bucket"] == prod_bucket

    # Bump rollout_percent to prod_bucket + 1 -> ag_prod now included!
    bump = await release_client.patch(
        f"/api/v1/agents/releases/{rel_stable_id}",
        headers=h_a,
        json={"rollout_percent": min(100, prod_bucket + 1)},
    )
    assert bump.status_code == 200
    poll_p3 = await release_client.get(
        "/agent/v1/update-manifest?os=linux&arch=amd64",
        headers={"X-Client-Cert-SHA256": ag_prod["certificate_fingerprint_sha256"]},
    )
    assert poll_p3.json()["update_available"] is True
    assert poll_p3.json()["manifest"]["version"] == "1.2.0"

    # Pinned agent stays on 1.0.0 until min_supported_version >= 1.2.0 forces upgrade
    poll_pin1 = await release_client.get(
        "/agent/v1/update-manifest?os=linux&arch=amd64",
        headers={"X-Client-Cert-SHA256": ag_pinned["certificate_fingerprint_sha256"]},
    )
    assert poll_pin1.json()["update_available"] is False

    enforce_floor = await release_client.patch(
        f"/api/v1/agents/releases/{rel_stable_id}",
        headers=h_a,
        json={"min_supported_version": "1.2.0"},
    )
    assert enforce_floor.status_code == 200
    poll_pin2 = await release_client.get(
        "/agent/v1/update-manifest?os=linux&arch=amd64",
        headers={"X-Client-Cert-SHA256": ag_pinned["certificate_fingerprint_sha256"]},
    )
    assert poll_pin2.json()["update_required"] is True
    assert poll_pin2.json()["update_available"] is True
    assert poll_pin2.json()["min_supported_version"] == "1.2.0"

    # Emergency halt stops rollout immediately
    halted = await release_client.post(
        f"/api/v1/agents/releases/{rel_stable_id}/halt",
        headers=h_a,
        json={"reason": "Elevated crash loop reported on Ubuntu 24.04"},
    )
    assert halted.status_code == 200
    assert halted.json()["is_active"] is False
    assert halted.json()["rollout_percent"] == 0

    poll_after_halt = await release_client.get(
        "/agent/v1/update-manifest?os=linux&arch=amd64",
        headers={"X-Client-Cert-SHA256": ag_prod["certificate_fingerprint_sha256"]},
    )
    assert poll_after_halt.json()["update_available"] is False


@pytest.mark.asyncio
async def test_release_validation_and_heartbeat_rollback_telemetry(
    release_client: AsyncClient, store: InMemoryStore, test_settings: Settings
) -> None:
    tenant = seed_tenant(store, name="Delta Sec", slug="delta-sec")
    group = seed_group(store, tenant_id=tenant.id, name="SecOps", slug="secops")
    admin = seed_user(
        store,
        tenant_id=tenant.id,
        role=Role.TENANT_ADMIN,
        email="sec@delta.test",
        group_ids=(group.id,),
    )
    headers = auth_headers_for(admin, test_settings, store=store)

    ag = await _enroll_agent(
        release_client, headers, group.id, hostname="sec-01.internal", machine_seed="sec-01"
    )
    fp = ag["certificate_fingerprint_sha256"]
    agent_id = ag["agent_id"]

    # Reject forged pre-signed signature
    forged = _release_payload(version="1.3.0")
    forged["key_id"] = "rel-forgedkey"
    forged["signature"] = "A" * 86
    resp_forged = await release_client.post("/api/v1/agents/releases", headers=headers, json=forged)
    assert resp_forged.status_code == 422
    assert resp_forged.json()["code"] == "AGENT_RELEASE_INVALID"

    # Reject non-HTTPS download URL outside test localhost
    bad_url = _release_payload(version="1.3.1")
    bad_url["artifacts"][0]["download_url"] = "http://evil.example.com/agent.tar.gz"
    resp_url = await release_client.post("/api/v1/agents/releases", headers=headers, json=bad_url)
    assert resp_url.status_code == 422
    assert resp_url.json()["code"] == "AGENT_RELEASE_INVALID"

    # Heartbeat reporting rolled_back telemetry updates agent summary and logs audit event
    hb = await release_client.post(
        "/agent/v1/heartbeat",
        headers={"X-Client-Cert-SHA256": fp},
        json={
            "schema_version": "1.0",
            "sent_at": datetime.now(UTC).isoformat(),
            "agent_version": "1.0.0",
            "uptime_seconds": 45,
            "config_version": 1,
            "last_inventory_sequence": 0,
            "update_status": {
                "state": "rolled_back",
                "target_version": "1.2.0",
                "last_error_code": "HEALTH_CHECK_FAILED",
            },
            "resource_use": {
                "cpu_percent_avg": 0.4,
                "memory_rss_bytes": 16_000_000,
                "spool_queue_depth": 0,
                "spool_bytes_used": 0,
            },
            "health": {"status": "healthy", "collector_errors": []},
        },
    )
    assert hb.status_code == 200

    summary = await release_client.get(f"/api/v1/agents/{agent_id}", headers=headers)
    assert summary.status_code == 200
    assert summary.json()["update_status"]["state"] == "rolled_back"
    assert summary.json()["update_status"]["target_version"] == "1.2.0"
    assert any(ev.action == "agent.update_rolled_back" for ev in store.audit_logs)
