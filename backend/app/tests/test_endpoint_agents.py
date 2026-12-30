from __future__ import annotations

import gzip
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import UUID, uuid4

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from fastapi import FastAPI
from httpx import ASGITransport, AsyncClient

from app.api.agents import get_agent_inventory_machine_service, get_agent_machine_service
from app.api.agents_admin import get_agent_admin_service
from app.api.assets import get_asset_inventory_service
from app.core.config import Settings
from app.core.rate_limit import AuthRateLimiter
from app.core.security import Role
from app.services.agent_admin_service import AgentAdminService
from app.services.agent_inventory_read_service import AgentInventoryReadService
from app.services.agent_inventory_service import AgentInventoryService
from app.services.agent_service import AgentService
from app.tests.agent_test_fakes import (
    AgentMemorySpace,
    FakeAgentInventoryAndSnapshotRepo,
    FakeAgentRepository,
)
from app.tests.conftest import (
    FakeAssetRepository,
    FakeAuditRepository,
    FakeConnectorRepository,
    FakeIamRepository,
    InMemoryStore,
    auth_headers_for,
    seed_group,
    seed_tenant,
    seed_user,
)


def _generate_csr_pem(common_name: str = "srv-prod-01.internal") -> str:
    key = ec.generate_private_key(ec.SECP256R1())
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)]))
        .sign(key, hashes.SHA256())
    )
    return csr.public_bytes(serialization.Encoding.PEM).decode("utf-8")


@pytest.fixture
def agent_mem(store: InMemoryStore) -> AgentMemorySpace:
    return AgentMemorySpace(store)


@pytest.fixture
async def agent_client(
    app: FastAPI,
    store: InMemoryStore,
    test_settings: Settings,
    rate_limiter: AuthRateLimiter,
    agent_mem: AgentMemorySpace,
) -> AsyncIterator[AsyncClient]:
    agent_repo = FakeAgentRepository(agent_mem)
    inv_repo = FakeAgentInventoryAndSnapshotRepo(agent_mem)
    audit_repo = FakeAuditRepository(store)
    iam_repo = FakeIamRepository(store)
    conn_repo = FakeConnectorRepository(store)
    asset_repo = FakeAssetRepository(store)

    app.dependency_overrides[get_agent_admin_service] = lambda: AgentAdminService(
        agent_repo=agent_repo, iam_repo=iam_repo, audit_repo=audit_repo, settings=test_settings  # type: ignore[arg-type]
    )
    app.dependency_overrides[get_agent_machine_service] = lambda: AgentService(
        agent_repo=agent_repo, connector_repo=conn_repo, audit_repo=audit_repo, rate_limiter=rate_limiter, settings=test_settings  # type: ignore[arg-type]
    )
    app.dependency_overrides[get_agent_inventory_machine_service] = lambda: AgentInventoryService(
        agent_repo=agent_repo, inventory_repo=inv_repo, snapshot_repo=inv_repo, audit_repo=audit_repo, settings=test_settings  # type: ignore[arg-type]
    )
    app.dependency_overrides[get_asset_inventory_service] = lambda: AgentInventoryReadService(
        snapshot_repo=inv_repo, asset_repo=asset_repo, audit_repo=audit_repo  # type: ignore[arg-type]
    )

    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://testserver") as async_client:
        yield async_client


def _enroll_body(token: str, *, hostname: str = "api-host-01.internal") -> dict[str, Any]:
    return {
        "schema_version": "1.0",
        "enrollment_token": token,
        "csr_pem": _generate_csr_pem(hostname),
        "auth_mode_preference": "mtls",
        "agent_version": "1.0.0",
        "os": {"family": "linux", "name": "ubuntu", "version": "24.04", "arch": "amd64"},
        "identity_signals": {
            "hostname": hostname,
            "fqdn": hostname,
            "machine_id_sha256": "a" * 64,
            "bios_system_uuid": "11111111-2222-3333-4444-555555555555",
            "boot_id": "boot-001",
            "primary_ips": ["10.20.0.15"],
        },
    }


def _snapshot_body(
    *, snapshot_id: UUID, sequence: int, digest: str, pkg_ver: str = "3.0.13-1ubuntu3.4"
) -> dict[str, Any]:
    return {
        "schema_version": "1.0",
        "mode": "full",
        "snapshot_id": str(snapshot_id),
        "sequence": sequence,
        "collected_at": datetime.now(UTC).isoformat(),
        "identity_signals": {
            "hostname": "api-host-01.internal",
            "machine_id_sha256": "a" * 64,
            "boot_id": "boot-001",
            "primary_ips": ["10.20.0.15"],
        },
        "os": {"family": "linux", "name": "ubuntu", "version": "24.04", "arch": "amd64"},
        "kernel_build": {"release": "6.8.0-45-generic"},
        "packages": [
            {
                "ecosystem": "deb",
                "name": "openssl",
                "version": pkg_ver,
                "architecture": "amd64",
                "source": "apt",
            }
        ],
        "listening_ports": [
            {
                "protocol": "tcp",
                "bind_address": "0.0.0.0",
                "port": 443,
                "process_name": "nginx",
                "pid": 1200,
                "loopback_only": False,
            }
        ],
        "services": [{"name": "nginx", "status": "running", "start_mode": "auto"}],
        "configuration_checks": [
            {
                "check_id": "CIS-5.2.8",
                "benchmark": "cis_ubuntu_24_04",
                "title": "Ensure SSH root login is disabled",
                "status": "pass",
            }
        ],
        "state_digest_sha256": digest,
    }


@pytest.mark.asyncio
async def test_enrollment_token_security_cases(
    agent_client: AsyncClient,
    store: InMemoryStore,
    test_settings: Settings,
    agent_mem: AgentMemorySpace,
) -> None:
    tenant = seed_tenant(store, name="Acme Agents", slug="acme-ag")
    group = seed_group(store, tenant_id=tenant.id, name="Infra", slug="infra")
    admin = seed_user(
        store,
        tenant_id=tenant.id,
        role=Role.TENANT_ADMIN,
        email="adm@acme.test",
        group_ids=(group.id,),
    )
    headers = auth_headers_for(admin, test_settings, store=store)

    # 1. Create single-use token, enroll once, second attempt rejected (used)
    t_resp = await agent_client.post(
        "/api/v1/agents/enrollment-tokens",
        headers=headers,
        json={"owner_group_id": str(group.id), "label": "single-use", "max_uses": 1},
    )
    assert t_resp.status_code == 201
    raw_token = t_resp.json()["enrollment_token"]

    ok_enroll = await agent_client.post("/agent/v1/enroll", json=_enroll_body(raw_token))
    assert ok_enroll.status_code == 200
    assert ok_enroll.json()["client_certificate_pem"].startswith("-----BEGIN CERTIFICATE-----")

    reuse_enroll = await agent_client.post(
        "/agent/v1/enroll", json=_enroll_body(raw_token, hostname="clone-02")
    )
    assert reuse_enroll.status_code == 401
    assert reuse_enroll.json()["code"] == "AGENT_ENROLLMENT_INVALID"

    # 2. Expired token -> 401
    exp_resp = await agent_client.post(
        "/api/v1/agents/enrollment-tokens",
        headers=headers,
        json={"owner_group_id": str(group.id), "label": "expiring"},
    )
    exp_data = exp_resp.json()
    agent_mem.tokens[UUID(exp_data["token"]["id"])].expires_at = datetime.now(UTC) - timedelta(
        minutes=1
    )
    assert (
        await agent_client.post("/agent/v1/enroll", json=_enroll_body(exp_data["enrollment_token"]))
    ).status_code == 401

    # 3. Revoked token -> 401
    rev_resp = await agent_client.post(
        "/api/v1/agents/enrollment-tokens",
        headers=headers,
        json={"owner_group_id": str(group.id), "label": "revokable"},
    )
    rev_id = rev_resp.json()["token"]["id"]
    assert (
        await agent_client.post(
            f"/api/v1/agents/enrollment-tokens/{rev_id}/revoke", headers=headers
        )
    ).status_code == 200
    assert (
        await agent_client.post(
            "/agent/v1/enroll", json=_enroll_body(rev_resp.json()["enrollment_token"])
        )
    ).status_code == 401

    # 4. CIDR allowlist mismatch -> 403
    cidr_resp = await agent_client.post(
        "/api/v1/agents/enrollment-tokens",
        headers=headers,
        json={"owner_group_id": str(group.id), "label": "cidr", "allowed_cidr": "192.0.2.0/24"},
    )
    cidr_enroll = await agent_client.post(
        "/agent/v1/enroll", json=_enroll_body(cidr_resp.json()["enrollment_token"])
    )
    assert cidr_enroll.status_code == 403


@pytest.mark.asyncio
async def test_user_jwt_rejected_revoked_agent_and_cross_tenant_isolation(
    agent_client: AsyncClient, store: InMemoryStore, test_settings: Settings
) -> None:
    t_a = seed_tenant(store, name="Tenant A", slug="ta")
    g_a = seed_group(store, tenant_id=t_a.id, name="GA", slug="ga")
    admin_a = seed_user(
        store, tenant_id=t_a.id, role=Role.TENANT_ADMIN, email="a@ta.test", group_ids=(g_a.id,)
    )
    t_b = seed_tenant(store, name="Tenant B", slug="tb")
    g_b = seed_group(store, tenant_id=t_b.id, name="GB", slug="gb")
    admin_b = seed_user(
        store, tenant_id=t_b.id, role=Role.TENANT_ADMIN, email="b@tb.test", group_ids=(g_b.id,)
    )

    h_a = auth_headers_for(admin_a, test_settings, store=store)
    h_b = auth_headers_for(admin_b, test_settings, store=store)

    tok = (
        await agent_client.post(
            "/api/v1/agents/enrollment-tokens",
            headers=h_a,
            json={"owner_group_id": str(g_a.id), "label": "a1"},
        )
    ).json()
    enrolled = (
        await agent_client.post("/agent/v1/enroll", json=_enroll_body(tok["enrollment_token"]))
    ).json()
    agent_id = enrolled["agent_id"]
    asset_id = enrolled["asset_id"]
    fp = enrolled["certificate_fingerprint_sha256"]

    # User JWT MUST never be accepted on /agent/v1/* endpoints
    jwt_on_agent = await agent_client.get("/agent/v1/config", headers=h_a)
    assert jwt_on_agent.status_code == 401

    # Cross-tenant admin attempt on agents, tokens, and asset inventory -> 404
    assert (await agent_client.get(f"/api/v1/agents/{agent_id}", headers=h_b)).status_code == 404
    assert (
        await agent_client.post(f"/api/v1/agents/{agent_id}/revoke", headers=h_b)
    ).status_code == 404
    assert (
        await agent_client.get(f"/api/v1/assets/{asset_id}/inventory", headers=h_b)
    ).status_code == 404

    # Heartbeat works up to per-agent rate limit (4/60s), then 429 RATE_LIMIT_EXCEEDED
    hb_body = {
        "schema_version": "1.0",
        "sent_at": datetime.now(UTC).isoformat(),
        "agent_version": "1.0.0",
        "uptime_seconds": 120,
        "config_version": 1,
        "last_inventory_sequence": 0,
        "health": {"status": "healthy"},
        "resource_use": {
            "cpu_percent_avg": 1.2,
            "memory_rss_bytes": 12_000_000,
            "spool_queue_depth": 0,
            "spool_bytes_used": 0,
        },
    }
    for _ in range(4):
        assert (
            await agent_client.post(
                "/agent/v1/heartbeat", headers={"X-Client-Cert-SHA256": fp}, json=hb_body
            )
        ).status_code == 200
    hb_limited = await agent_client.post(
        "/agent/v1/heartbeat", headers={"X-Client-Cert-SHA256": fp}, json=hb_body
    )
    assert hb_limited.status_code == 429
    assert hb_limited.json()["code"] == "RATE_LIMIT_EXCEEDED"

    # Cert rotation keeps old cert during grace window, invalidates revoked agent immediately
    rot = await agent_client.post(
        "/agent/v1/rotate",
        headers={"X-Client-Cert-SHA256": fp},
        json={"schema_version": "1.0", "csr_pem": _generate_csr_pem()},
    )
    assert rot.status_code == 200
    assert (
        await agent_client.get("/agent/v1/config", headers={"X-Client-Cert-SHA256": fp})
    ).status_code == 200

    assert (
        await agent_client.post(
            f"/api/v1/agents/{agent_id}/revoke", headers=h_a, json={"reason": "host compromised"}
        )
    ).status_code == 200
    revoked_call = await agent_client.get(
        "/agent/v1/config",
        headers={"X-Client-Cert-SHA256": rot.json()["certificate_fingerprint_sha256"]},
    )
    assert revoked_call.status_code == 401
    assert revoked_call.json()["code"] == "AGENT_REVOKED"


@pytest.mark.asyncio
async def test_inventory_idempotency_dedup_delta_size_limits_and_malformed(
    agent_client: AsyncClient,
    store: InMemoryStore,
    test_settings: Settings,
    agent_mem: AgentMemorySpace,
) -> None:
    tenant = seed_tenant(store, name="Gamma", slug="gamma")
    group = seed_group(store, tenant_id=tenant.id, name="Ops", slug="ops")
    admin = seed_user(
        store,
        tenant_id=tenant.id,
        role=Role.TENANT_ADMIN,
        email="adm@gamma.test",
        group_ids=(group.id,),
    )
    headers = auth_headers_for(admin, test_settings, store=store)

    tok = (
        await agent_client.post(
            "/api/v1/agents/enrollment-tokens",
            headers=headers,
            json={"owner_group_id": str(group.id), "label": "prod"},
        )
    ).json()
    enrolled = (
        await agent_client.post("/agent/v1/enroll", json=_enroll_body(tok["enrollment_token"]))
    ).json()
    fp = enrolled["certificate_fingerprint_sha256"]
    asset_id = enrolled["asset_id"]

    snap1_id = uuid4()
    digest1 = "1" * 64
    snap1 = _snapshot_body(snapshot_id=snap1_id, sequence=1, digest=digest1)

    # 1. Valid full snapshot
    r1 = await agent_client.post(
        "/agent/v1/inventory",
        headers={"X-Client-Cert-SHA256": fp, "Idempotency-Key": "inv:full:000000000001"},
        json=snap1,
    )
    assert r1.status_code == 202
    assert r1.json()["packages_total"] == 1

    # 2. Replay same Idempotency-Key -> replayed=True; same key different payload -> 409
    r_replay = await agent_client.post(
        "/agent/v1/inventory",
        headers={"X-Client-Cert-SHA256": fp, "Idempotency-Key": "inv:full:000000000001"},
        json=snap1,
    )
    assert r_replay.status_code == 202 and r_replay.json()["replayed"] is True

    snap_diff = _snapshot_body(snapshot_id=snap1_id, sequence=2, digest="2" * 64)
    assert (
        await agent_client.post(
            "/agent/v1/inventory",
            headers={"X-Client-Cert-SHA256": fp, "Idempotency-Key": "inv:full:000000000001"},
            json=snap_diff,
        )
    ).status_code == 409

    # 3. Same state digest -> deduplicated=True
    r_dedup = await agent_client.post(
        "/agent/v1/inventory",
        headers={"X-Client-Cert-SHA256": fp, "Idempotency-Key": "inv:full:000000000002"},
        json=_snapshot_body(snapshot_id=uuid4(), sequence=2, digest=digest1),
    )
    assert r_dedup.status_code == 202 and r_dedup.json()["deduplicated"] is True

    # 4. Delta base mismatch -> 409 AGENT_DELTA_BASE_MISMATCH
    bad_delta = {
        "schema_version": "1.0",
        "mode": "delta",
        "base_snapshot_id": str(uuid4()),
        "base_sequence": 1,
        "sequence": 3,
        "collected_at": datetime.now(UTC).isoformat(),
        "base_state_digest_sha256": "0" * 64,
        "new_state_digest_sha256": "3" * 64,
    }
    r_bad_delta = await agent_client.post(
        "/agent/v1/inventory/delta",
        headers={"X-Client-Cert-SHA256": fp, "Idempotency-Key": "inv:delta:bad000000001"},
        json=bad_delta,
    )
    assert r_bad_delta.status_code == 409
    assert r_bad_delta.json()["code"] == "AGENT_DELTA_BASE_MISMATCH"

    # 5. Valid delta updates asset packages & snapshot history stays bounded
    good_delta = {
        "schema_version": "1.0",
        "mode": "delta",
        "base_snapshot_id": str(snap1_id),
        "base_sequence": 2,
        "sequence": 3,
        "collected_at": datetime.now(UTC).isoformat(),
        "base_state_digest_sha256": digest1,
        "new_state_digest_sha256": "4" * 64,
        "packages": {
            "added": [
                {
                    "ecosystem": "deb",
                    "name": "curl",
                    "version": "8.5.0-2ubuntu10",
                    "architecture": "amd64",
                    "source": "apt",
                }
            ],
            "updated": [],
            "removed": [],
        },
    }
    r_delta = await agent_client.post(
        "/agent/v1/inventory/delta",
        headers={"X-Client-Cert-SHA256": fp, "Idempotency-Key": "inv:delta:good00000001"},
        json=good_delta,
    )
    assert r_delta.status_code == 202 and r_delta.json()["packages_total"] == 2
    assert len(agent_mem.snapshots) <= test_settings.agent_max_retained_snapshots

    # Asset detail UI endpoint returns packages, ports, config checks
    asset_inv = await agent_client.get(f"/api/v1/assets/{asset_id}/inventory", headers=headers)
    assert asset_inv.status_code == 200
    assert asset_inv.json()["packages_total"] == 2

    # 6. Oversized wire payload + gzip zip bomb -> 413; malformed JSON schema -> 422; schema 2.0 -> 400
    oversized = b'{"x":"' + (b"a" * (600 * 1024)) + b'"}'
    assert (
        await agent_client.post(
            "/agent/v1/inventory/delta",
            headers={
                "X-Client-Cert-SHA256": fp,
                "Idempotency-Key": "inv:big:000000000001",
                "Content-Type": "application/json",
            },
            content=oversized,
        )
    ).status_code == 413

    bomb = gzip.compress(b'{"a":"' + (b"b" * (5 * 1024 * 1024)) + b'"}')
    assert (
        await agent_client.post(
            "/agent/v1/inventory/delta",
            headers={
                "X-Client-Cert-SHA256": fp,
                "Idempotency-Key": "inv:bomb:00000000001",
                "Content-Encoding": "gzip",
                "Content-Type": "application/json",
            },
            content=bomb,
        )
    ).status_code == 413

    malformed = await agent_client.post(
        "/agent/v1/inventory",
        headers={"X-Client-Cert-SHA256": fp, "Idempotency-Key": "inv:bad:000000000001"},
        json={"schema_version": "1.0", "unexpected_field": True},
    )
    assert malformed.status_code == 422

    unsupported = await agent_client.post(
        "/agent/v1/inventory",
        headers={"X-Client-Cert-SHA256": fp, "Idempotency-Key": "inv:v2:0000000000001"},
        json={"schema_version": "2.0"},
    )
    assert unsupported.status_code == 400
    assert unsupported.json()["code"] == "UNSUPPORTED_SCHEMA_VERSION"
