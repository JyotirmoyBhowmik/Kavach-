from __future__ import annotations

import json
from typing import Any
from uuid import UUID

import httpx
import pytest
from httpx import AsyncClient

from app.connectors import registry as connector_registry
from app.connectors.tenable import TenableConnector
from app.core.config import Settings
from app.core.security import Role
from app.models.connector import SyncRunStatus
from app.tests.conftest import (
    InMemoryStore,
    auth_headers_for,
    seed_group,
    seed_user,
)

PUBLIC_TENABLE_DNS = lambda _host: ["93.184.216.34"]  # noqa: E731


def _recorded_assets_chunk_1() -> list[dict[str, Any]]:
    return [
        {
            "id": "11111111-aaaa-4111-8111-111111111101",
            "fqdns": ["edge-gw-01.prod.example.com"],
            "hostnames": ["edge-gw-01"],
            "ipv4s": ["203.0.113.10"],
            "ipv6s": ["2001:db8::10"],
            "mac_addresses": ["00:16:3e:11:22:33"],
            "agent_uuid": "agent-uuid-0001",
            "aws_ec2_instance_id": "i-0abc123def4567890",
            "azure_resource_id": "",
            "has_agent": True,
            "acr_score": 9,
            "tags": [
                {"key": "env", "value": "prod"},
                {"key": "owner", "value": "platform-sec"},
            ],
        }
    ]


def _recorded_assets_chunk_2() -> list[dict[str, Any]]:
    return [
        {
            "id": "11111111-aaaa-4111-8111-111111111102",
            "fqdns": ["billing-stg-01.staging.example.com"],
            "hostnames": ["billing-stg-01"],
            "ipv4s": ["10.24.8.55"],
            "mac_addresses": ["00:16:3e:44:55:66"],
            "azure_vm_id": "/subscriptions/sub-1/resourceGroups/rg-1/providers/Microsoft.Compute/virtualMachines/vm1",
            "has_agent": False,
            "acr_score": 4,
            "tags": [{"key": "environment", "value": "staging"}],
        }
    ]


def _recorded_vulns_chunk_1_full() -> list[dict[str, Any]]:
    return [
        {
            "asset": {
                "uuid": "11111111-aaaa-4111-8111-111111111101",
                "fqdn": "edge-gw-01.prod.example.com",
                "hostname": "edge-gw-01",
                "ipv4": "203.0.113.10",
                "mac_address": "00:16:3e:11:22:33",
                "agent_uuid": "agent-uuid-0001",
            },
            "plugin": {
                "id": 195061,
                "name": "OpenSSL TLS Buffer Overflow",
                "cve": ["CVE-2024-0001", "CVE-2024-0002"],
                "cvss3_base_score": 9.8,
                "cvss_base_score": 7.5,
                "vpr": {"score": 9.2},
                "synopsis": "Remote TLS library overflow.",
                "description": "Upgrade OpenSSL to 3.2.1 or newer.",
                "solution": "Install vendor security update openssl-3.2.1.",
            },
            "port": {"port": 443, "protocol": "TCP"},
            "severity": "critical",
            "state": "OPEN",
            "first_found": "2026-12-01T00:00:00Z",
            "last_found": "2026-12-13T06:00:00Z",
        },
        {
            "asset": {
                "uuid": "11111111-aaaa-4111-8111-111111111102",
                "fqdn": "billing-stg-01.staging.example.com",
                "hostname": "billing-stg-01",
                "ipv4": "10.24.8.55",
            },
            "plugin": {
                "id": 70658,
                "name": "SSH Server CBC Mode Ciphers Enabled",
                "cve": [],
                "cvss_base_score": 4.3,
                "synopsis": "Weak SSH ciphers enabled.",
                "description": "Disable CBC mode ciphers in sshd_config.",
                "solution": "Update Ciphers in /etc/ssh/sshd_config.",
            },
            "port": {"port": 22, "protocol": "TCP"},
            "severity": "medium",
            "state": "FIXED",
            "first_found": "2026-11-20T00:00:00Z",
            "last_found": "2026-12-01T00:00:00Z",
            "last_fixed": "2026-12-12T10:00:00Z",
        },
    ]


def _recorded_vulns_chunk_incremental() -> list[dict[str, Any]]:
    return [
        {
            "asset": {
                "uuid": "11111111-aaaa-4111-8111-111111111101",
                "fqdn": "edge-gw-01.prod.example.com",
                "hostname": "edge-gw-01",
                "ipv4": "203.0.113.10",
            },
            "plugin": {
                "id": 195061,
                "name": "OpenSSL TLS Buffer Overflow",
                "cve": ["CVE-2024-0001", "CVE-2024-0002"],
                "cvss3_base_score": 9.8,
                "vpr": {"score": 9.2},
                "solution": "Install vendor security update openssl-3.2.1.",
            },
            "port": {"port": 443, "protocol": "TCP"},
            "severity": "critical",
            "state": "FIXED",
            "first_found": "2026-12-01T00:00:00Z",
            "last_found": "2026-12-13T06:00:00Z",
            "last_fixed": "2026-12-14T00:00:00Z",
        },
        {
            "asset": {
                "uuid": "11111111-aaaa-4111-8111-111111111102",
                "fqdn": "billing-stg-01.staging.example.com",
                "hostname": "billing-stg-01",
                "ipv4": "10.24.8.55",
            },
            "plugin": {
                "id": 70658,
                "name": "SSH Server CBC Mode Ciphers Enabled",
                "cvss_base_score": 4.3,
                "solution": "Update Ciphers in /etc/ssh/sshd_config.",
            },
            "port": {"port": 22, "protocol": "TCP"},
            "severity": "medium",
            "state": "REOPENED",
            "first_found": "2026-11-20T00:00:00Z",
            "last_found": "2026-12-14T00:10:00Z",
        },
    ]


# ---------------------------------------------------------------------------
# 1. Credential Validation (X-ApiKeys via /server/status) & SSRF Protection
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_tenable_validate_credentials_and_ssrf_allowlist() -> None:
    seen_headers: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen_headers.append(request.headers.get("X-ApiKeys", ""))
        assert request.url.path == "/server/status"
        if "accessKey=good_ak; secretKey=good_sk;" in request.headers.get("X-ApiKeys", ""):
            return httpx.Response(200, json={"code": 200, "status": "ready"})
        return httpx.Response(401, json={"message": "Unauthorized"})

    async def noop_sleep(_seconds: float) -> None:
        return None

    connector = TenableConnector(
        transport=httpx.MockTransport(handler),
        dns_resolver=PUBLIC_TENABLE_DNS,
        sleep_fn=noop_sleep,
    )

    ok_res = await connector.validate_credentials(
        {"access_key": "good_ak", "secret_key": "good_sk"},
        {},
    )
    assert ok_res.ok is True
    assert ok_res.checked_host == "cloud.tenable.com"
    assert seen_headers[0] == "accessKey=good_ak; secretKey=good_sk;"

    bad_res = await connector.validate_credentials(
        {"access_key": "bad_ak", "secret_key": "bad_sk"},
        {},
    )
    assert bad_res.ok is False
    assert "401" in bad_res.message

    missing_res = await connector.validate_credentials({"access_key": "only_ak"}, {})
    assert missing_res.ok is False

    from app.core.errors import ConnectorHostNotAllowedError

    with pytest.raises(ConnectorHostNotAllowedError):
        await connector.validate_credentials(
            {"access_key": "good_ak", "secret_key": "good_sk"},
            {"base_url": "https://169.254.169.254"},
        )

    with pytest.raises(ConnectorHostNotAllowedError):
        await connector.validate_credentials(
            {"access_key": "good_ak", "secret_key": "good_sk"},
            {"base_url": "http://cloud.tenable.com"},
        )


# ---------------------------------------------------------------------------
# 2. Full + Incremental Export Lifecycle (Assets + Vulns + States + Metadata)
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_tenable_full_and_incremental_sync_lifecycle(
    client: AsyncClient,
    store: InMemoryStore,
    test_settings: Settings,
    org_id: UUID,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    group_a = seed_group(store, tenant_id=org_id, name="Platform Sec", slug="platform-sec")
    admin = seed_user(
        store,
        tenant_id=org_id,
        role=Role.TENANT_ADMIN,
        email="tenable-admin@alpha.test",
        group_ids=(group_a.id,),
    )
    headers = auth_headers_for(admin, test_settings, store=store)

    call_log: list[tuple[str, str, dict[str, Any] | None]] = []
    asset_status_polls = 0
    vuln_status_polls = 0
    sync_round = 1

    def tenable_handler(request: httpx.Request) -> httpx.Response:
        assert (
            request.headers.get("X-ApiKeys")
            == "accessKey=ro_tenable_ak_01; secretKey=ro_tenable_sk_01;"
        )
        body = json.loads(request.content.decode("utf-8")) if request.content else None
        path = request.url.path
        call_log.append((request.method, path, body))

        nonlocal asset_status_polls, vuln_status_polls

        if request.method == "GET" and path == "/server/status":
            return httpx.Response(200, json={"code": 200, "status": "ready"})

        if request.method == "POST" and path == "/assets/v2/export":
            return httpx.Response(200, json={"export_uuid": f"asset-exp-{sync_round}"})

        if request.method == "GET" and path == f"/assets/export/asset-exp-{sync_round}/status":
            asset_status_polls += 1
            # Chunk 1 becomes available BEFORE export finishes -> ingested immediately!
            if asset_status_polls == 1:
                return httpx.Response(200, json={"status": "PROCESSING", "chunks_available": [1]})
            return httpx.Response(200, json={"status": "FINISHED", "chunks_available": [1, 2]})

        if request.method == "GET" and path == f"/assets/export/asset-exp-{sync_round}/chunks/1":
            return httpx.Response(200, json=_recorded_assets_chunk_1())

        if request.method == "GET" and path == f"/assets/export/asset-exp-{sync_round}/chunks/2":
            return httpx.Response(200, json=_recorded_assets_chunk_2())

        if request.method == "POST" and path == "/vulns/export":
            return httpx.Response(200, json={"export_uuid": f"vuln-exp-{sync_round}"})

        if request.method == "GET" and path == f"/vulns/export/vuln-exp-{sync_round}/status":
            vuln_status_polls += 1
            return httpx.Response(200, json={"status": "FINISHED", "chunks_available": [1]})

        if request.method == "GET" and path == f"/vulns/export/vuln-exp-{sync_round}/chunks/1":
            payload = (
                _recorded_vulns_chunk_1_full()
                if sync_round == 1
                else _recorded_vulns_chunk_incremental()
            )
            return httpx.Response(200, json=payload)

        return httpx.Response(404, json={"message": "Unexpected route"})

    async def noop_sleep(_seconds: float) -> None:
        return None

    monkeypatch.setitem(
        connector_registry._CONNECTOR_REGISTRY,
        "tenable",
        lambda: TenableConnector(
            transport=httpx.MockTransport(tenable_handler),
            dns_resolver=PUBLIC_TENABLE_DNS,
            sleep_fn=noop_sleep,
        ),
    )

    # Create Tenable connector with write-only keys
    create_resp = await client.post(
        "/api/v1/connectors",
        headers=headers,
        json={
            "type": "tenable",
            "name": "Tenable Prod Cloud",
            "owner_group_id": str(group_a.id),
            "schedule": "every_6h",
            "config": {"asset_chunk_size": 1000, "vuln_num_assets": 200, "environment": "prod"},
            "credentials": {
                "access_key": "ro_tenable_ak_01",
                "secret_key": "ro_tenable_sk_01",
            },
        },
    )
    assert create_resp.status_code == 201
    created = create_resp.json()
    connector_id = created["id"]
    assert "ro_tenable_ak_01" not in json.dumps(created)
    assert "ro_tenable_sk_01" not in json.dumps(created)

    # Test credentials
    test_resp = await client.post(f"/api/v1/connectors/{connector_id}/test", headers=headers)
    assert test_resp.status_code == 200
    assert test_resp.json()["ok"] is True

    # Trigger Round 1 (full sync)
    run1_resp = await client.post(
        f"/api/v1/connectors/{connector_id}/runs", headers=headers, json={}
    )
    assert run1_resp.status_code == 202
    run1 = run1_resp.json()
    assert run1["status"] == "completed"
    assert run1["cursor"] is None
    assert run1["new_count"] == 1  # plugin 195061 OPEN
    assert run1["closed_count"] == 1  # plugin 70658 FIXED
    assert run1["failed_count"] == 0

    # Assets export completed BEFORE vulns export started (never concurrent exports)
    paths_round1 = [path for _, path, _ in call_log]
    assert paths_round1.index("/assets/export/asset-exp-1/chunks/2") < paths_round1.index(
        "/vulns/export"
    )
    # Asset chunk 1 was downloaded immediately after poll 1 before chunk 2 became available
    assert paths_round1.index("/assets/export/asset-exp-1/chunks/1") < paths_round1.index(
        "/assets/export/asset-exp-1/chunks/2"
    )

    # Verify assets, ACR criticality mapping, tags, and multi-kind identifiers
    assert len(store.assets) == 2
    assets_by_name = {a.name: a for a in store.assets.values()}
    edge_asset = assets_by_name["edge-gw-01.prod.example.com"]
    assert edge_asset.criticality == 5  # ACR 9 -> ceil(9/2) = 5
    assert edge_asset.environment == "prod"
    assert edge_asset.tags["tag:env"] == "prod"
    assert edge_asset.tags["tenable_acr_score"] == "9"
    assert edge_asset.tags["tenable_has_agent"] == "true"

    stg_asset = assets_by_name["billing-stg-01.staging.example.com"]
    assert stg_asset.criticality == 2  # ACR 4 -> 2
    assert stg_asset.environment == "staging"

    edge_kinds = {
        (ident.kind, ident.value)
        for ident in store.asset_identifiers.values()
        if ident.asset_id == edge_asset.id
    }
    assert ("tenable_asset_uuid", "11111111-aaaa-4111-8111-111111111101") in edge_kinds
    assert ("ip", "203.0.113.10") in edge_kinds
    assert ("ip", "2001:db8::10") in edge_kinds
    assert ("fqdn", "edge-gw-01.prod.example.com") in edge_kinds
    assert ("hostname", "edge-gw-01") in edge_kinds
    assert ("agent_id", "agent-uuid-0001") in edge_kinds
    assert ("cloud_instance_id", "i-0abc123def4567890") in edge_kinds
    assert any(
        ident.kind == "azure_resource_id" and ident.asset_id == stg_asset.id
        for ident in store.asset_identifiers.values()
    )

    # Verify plugin -> vulnerability & finding normalization (CVE list, CVSS, VPR, solution, plugin id)
    vuln_by_ext = {v.external_id: v for v in store.vulnerabilities.values()}
    openssl_vuln = vuln_by_ext["CVE-2024-0001"]
    assert openssl_vuln.cvss_score == 9.8
    assert "CVE-2024-0001" in openssl_vuln.references
    assert "CVE-2024-0002" in openssl_vuln.references
    assert "tenable:plugin:195061" in openssl_vuln.references
    assert "vpr:9.2" in openssl_vuln.references
    assert openssl_vuln.remediation == "Install vendor security update openssl-3.2.1."

    fs_by_source_id = {fs.source_finding_id: fs for fs in store.finding_sources.values()}
    openssl_fs = fs_by_source_id["11111111-aaaa-4111-8111-111111111101:195061:443:tcp"]
    assert openssl_fs.source_score == 9.2
    assert store.findings[openssl_fs.finding_id].status == "open"
    assert len(openssl_fs.payload_sha256) == 64

    ssh_fs = fs_by_source_id["11111111-aaaa-4111-8111-111111111102:70658:22:tcp"]
    assert store.findings[ssh_fs.finding_id].status == "fixed"

    # Trigger Round 2 (incremental sync using last_success_at)
    sync_round = 2
    call_log.clear()
    asset_status_polls = 0
    vuln_status_polls = 0

    run2_resp = await client.post(
        f"/api/v1/connectors/{connector_id}/runs", headers=headers, json={}
    )
    assert run2_resp.status_code == 202
    run2 = run2_resp.json()
    assert run2["status"] == "completed"
    assert run2["closed_count"] == 1  # plugin 195061 transitioned OPEN -> FIXED
    assert run2["updated_count"] == 1  # plugin 70658 transitioned FIXED -> REOPENED

    assets_start_req = next(body for _, path, body in call_log if path == "/assets/v2/export")
    vulns_start_req = next(body for _, path, body in call_log if path == "/vulns/export")
    assert assets_start_req is not None and "updated_at" in assets_start_req["filters"]
    assert vulns_start_req is not None and "since" in vulns_start_req["filters"]
    assert vulns_start_req["filters"]["state"] == ["OPEN", "REOPENED", "FIXED"]

    # Verify FIXED & REOPENED transitions applied on canonical Finding
    assert store.findings[openssl_fs.finding_id].status == "fixed"
    assert openssl_fs.state == "fixed"
    assert store.findings[ssh_fs.finding_id].status == "reopened"
    assert store.findings[ssh_fs.finding_id].reopened_count == 1

    # Write-only keys must not appear in audit logs either
    serialized_audits = json.dumps([a.details for a in store.audit_logs])
    assert "ro_tenable_ak_01" not in serialized_audits
    assert "ro_tenable_sk_01" not in serialized_audits


# ---------------------------------------------------------------------------
# 3. Cursor Resumability, Single Active Export Lock, & HTTP 429 Retry-After
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_tenable_cursor_resume_single_active_export_and_429_retry_after(
    client: AsyncClient,
    store: InMemoryStore,
    test_settings: Settings,
    org_id: UUID,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    group_a = seed_group(store, tenant_id=org_id, name="Cloud Sec", slug="cloud-sec")
    admin = seed_user(
        store,
        tenant_id=org_id,
        role=Role.TENANT_ADMIN,
        email="resume-admin@alpha.test",
        group_ids=(group_a.id,),
    )
    headers = auth_headers_for(admin, test_settings, store=store)

    export_starts = {"assets": 0, "vulns": 0}
    chunk2_attempts = 0
    slept: list[float] = []

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal chunk2_attempts
        path = request.url.path

        if request.method == "POST" and path == "/assets/v2/export":
            export_starts["assets"] += 1
            return httpx.Response(200, json={"export_uuid": "asset-resume-uuid"})
        if request.method == "GET" and path == "/assets/export/asset-resume-uuid/status":
            return httpx.Response(200, json={"status": "FINISHED", "chunks_available": [1, 2]})
        if request.method == "GET" and path == "/assets/export/asset-resume-uuid/chunks/1":
            return httpx.Response(200, json=_recorded_assets_chunk_1())
        if request.method == "GET" and path == "/assets/export/asset-resume-uuid/chunks/2":
            chunk2_attempts += 1
            if chunk2_attempts == 1:
                return httpx.Response(429, headers={"Retry-After": "0.25"})
            return httpx.Response(200, json=_recorded_assets_chunk_2())

        if request.method == "POST" and path == "/vulns/export":
            export_starts["vulns"] += 1
            return httpx.Response(200, json={"export_uuid": "vuln-resume-uuid"})
        if request.method == "GET" and path == "/vulns/export/vuln-resume-uuid/status":
            return httpx.Response(200, json={"status": "FINISHED", "chunks_available": [1]})
        if request.method == "GET" and path == "/vulns/export/vuln-resume-uuid/chunks/1":
            return httpx.Response(200, json=_recorded_vulns_chunk_1_full())

        return httpx.Response(404)

    async def record_sleep(seconds: float) -> None:
        slept.append(seconds)

    monkeypatch.setitem(
        connector_registry._CONNECTOR_REGISTRY,
        "tenable",
        lambda: TenableConnector(
            transport=httpx.MockTransport(handler),
            dns_resolver=PUBLIC_TENABLE_DNS,
            sleep_fn=record_sleep,
        ),
    )

    created = await client.post(
        "/api/v1/connectors",
        headers=headers,
        json={
            "type": "tenable",
            "name": "Resumable Tenable",
            "owner_group_id": str(group_a.id),
            "credentials": {"access_key": "ak_res", "secret_key": "sk_res"},
        },
    )
    assert created.status_code == 201
    connector_id = created.json()["id"]

    # Invocation 1 stops after 1 chunk (max_batches=1), persisting export_uuid + processed_chunks=[1]
    paused_resp = await client.post(
        f"/api/v1/connectors/{connector_id}/runs",
        headers=headers,
        json={"max_batches": 1},
    )
    assert paused_resp.status_code == 202
    paused = paused_resp.json()
    assert paused["status"] == "partial"
    assert paused["cursor"]["phase"] == "assets"
    assert paused["cursor"]["export_uuid"] == "asset-resume-uuid"
    assert paused["cursor"]["processed_chunks"] == [1]

    # Single active export guard: starting a NEW run while export_uuid is active must return 409
    duplicate_start = await client.post(
        f"/api/v1/connectors/{connector_id}/runs",
        headers=headers,
        json={},
    )
    assert duplicate_start.status_code == 409

    # Also simulate an actively RUNNING run -> blocked with 409 even if resume is attempted
    store.sync_runs[UUID(paused["id"])].status = SyncRunStatus.RUNNING.value
    concurrent_blocked = await client.post(
        f"/api/v1/connectors/{connector_id}/runs",
        headers=headers,
        json={},
    )
    assert concurrent_blocked.status_code == 409
    store.sync_runs[UUID(paused["id"])].status = SyncRunStatus.PARTIAL.value

    # Invocation 2 resumes from cursor -> hits 429 once on chunk 2 (honors Retry-After=0.25) -> completes vulns!
    resumed_resp = await client.post(
        f"/api/v1/connectors/{connector_id}/runs",
        headers=headers,
        json={"resume_run_id": paused["id"]},
    )
    assert resumed_resp.status_code == 202
    resumed = resumed_resp.json()
    assert resumed["id"] == paused["id"]
    assert resumed["status"] == "completed"
    assert resumed["cursor"] is None
    assert export_starts == {"assets": 1, "vulns": 1}
    assert chunk2_attempts == 2
    assert 0.25 in slept


# ---------------------------------------------------------------------------
# 4. Malformed Chunk, Expired Chunk (404), & Cross-Tenant Isolation
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_tenable_malformed_and_expired_chunks_and_cross_tenant_isolation(
    client: AsyncClient,
    store: InMemoryStore,
    test_settings: Settings,
    org_id: UUID,
    other_org_id: UUID,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    group_a = seed_group(store, tenant_id=org_id, name="Alpha Sec", slug="alpha-sec")
    group_b = seed_group(store, tenant_id=other_org_id, name="Beta Sec", slug="beta-sec")

    admin_a = seed_user(
        store,
        tenant_id=org_id,
        role=Role.TENANT_ADMIN,
        email="tenable-a@alpha.test",
        group_ids=(group_a.id,),
    )
    admin_b = seed_user(
        store,
        tenant_id=other_org_id,
        role=Role.TENANT_ADMIN,
        email="tenable-b@beta.test",
        group_ids=(group_b.id,),
    )
    h_a = auth_headers_for(admin_a, test_settings, store=store)
    h_b = auth_headers_for(admin_b, test_settings, store=store)

    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if request.method == "POST" and path == "/assets/v2/export":
            return httpx.Response(200, json={"export_uuid": "asset-edge-uuid"})
        if request.method == "GET" and path == "/assets/export/asset-edge-uuid/status":
            return httpx.Response(200, json={"status": "FINISHED", "chunks_available": []})

        if request.method == "POST" and path == "/vulns/export":
            return httpx.Response(200, json={"export_uuid": "vuln-edge-uuid"})
        if request.method == "GET" and path == "/vulns/export/vuln-edge-uuid/status":
            return httpx.Response(200, json={"status": "FINISHED", "chunks_available": [1, 2, 3]})
        if request.method == "GET" and path == "/vulns/export/vuln-edge-uuid/chunks/1":
            # Mix of 1 valid finding + 1 malformed item missing plugin.id
            return httpx.Response(
                200,
                json=[
                    _recorded_vulns_chunk_1_full()[0],
                    {"asset": {"uuid": "11111111-aaaa-4111-8111-111111111101"}, "plugin": {}},
                ],
            )
        if request.method == "GET" and path == "/vulns/export/vuln-edge-uuid/chunks/2":
            # Malformed non-JSON chunk body
            return httpx.Response(
                200,
                content=b"{corrupted-tenable-chunk",
                headers={"Content-Type": "application/json"},
            )
        if request.method == "GET" and path == "/vulns/export/vuln-edge-uuid/chunks/3":
            # Expired chunk (>24h -> HTTP 404)
            return httpx.Response(404, json={"message": "Chunk expired or not found"})

        return httpx.Response(404)

    async def noop_sleep(_seconds: float) -> None:
        return None

    monkeypatch.setitem(
        connector_registry._CONNECTOR_REGISTRY,
        "tenable",
        lambda: TenableConnector(
            transport=httpx.MockTransport(handler),
            dns_resolver=PUBLIC_TENABLE_DNS,
            sleep_fn=noop_sleep,
        ),
    )

    created = await client.post(
        "/api/v1/connectors",
        headers=h_a,
        json={
            "type": "tenable",
            "name": "Edge-Cases Tenable",
            "owner_group_id": str(group_a.id),
            "credentials": {"access_key": "ak_edge", "secret_key": "sk_edge"},
        },
    )
    assert created.status_code == 201
    connector_id = created.json()["id"]

    run_resp = await client.post(f"/api/v1/connectors/{connector_id}/runs", headers=h_a, json={})
    assert run_resp.status_code == 202
    run_data = run_resp.json()
    assert run_data["status"] == "completed"
    # Valid finding from chunk 1 WAS ingested despite item/chunk errors in chunks 1, 2, 3
    assert run_data["new_count"] == 1
    assert run_data["failed_count"] == 3
    assert "malformed" in run_data["error_summary"].lower()
    assert "expired" in run_data["error_summary"].lower()

    # Do NOT advance incremental watermark (last_success_at) when chunks failed/expired
    conn_get = await client.get(f"/api/v1/connectors/{connector_id}", headers=h_a)
    assert conn_get.status_code == 200
    assert conn_get.json()["last_success_at"] is None
    assert conn_get.json()["last_error"] is not None

    # Cross-tenant isolation: Tenant B cannot inspect or run Tenant A's Tenable connector
    assert (await client.get(f"/api/v1/connectors/{connector_id}", headers=h_b)).status_code == 404
    assert (
        await client.post(f"/api/v1/connectors/{connector_id}/runs", headers=h_b, json={})
    ).status_code == 404
    assert (await client.get("/api/v1/connectors", headers=h_b)).json()["items"] == []


# ---------------------------------------------------------------------------
# 5. Nested v2 Asset Schema, VPR v2, chunks_failed/cancelled, & UUID Hardening
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_tenable_v2_nested_schema_chunks_failed_and_export_uuid_validation(
    client: AsyncClient,
    store: InMemoryStore,
    test_settings: Settings,
    org_id: UUID,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    group_a = seed_group(store, tenant_id=org_id, name="SecOps V2", slug="secops-v2")
    admin = seed_user(
        store,
        tenant_id=org_id,
        role=Role.TENANT_ADMIN,
        email="tenable-v2@alpha.test",
        group_ids=(group_a.id,),
    )
    headers = auth_headers_for(admin, test_settings, store=store)

    recorded_asset_start_bodies: list[dict[str, Any]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if request.method == "POST" and path == "/assets/v2/export":
            recorded_asset_start_bodies.append(json.loads(request.content.decode("utf-8")))
            return httpx.Response(200, json={"export_uuid": "12345678-aaaa-4111-8111-1234567890ab"})
        if (
            request.method == "GET"
            and path == "/assets/export/12345678-aaaa-4111-8111-1234567890ab/status"
        ):
            return httpx.Response(
                200,
                json={
                    "status": "FINISHED",
                    "chunks_available": [1],
                    "chunks_failed": [2],
                    "chunks_cancelled": [3],
                },
            )
        if (
            request.method == "GET"
            and path == "/assets/export/12345678-aaaa-4111-8111-1234567890ab/chunks/1"
        ):
            return httpx.Response(
                200,
                json=[
                    {
                        "id": "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee",
                        "netbios_names": ["APP-NODE-09"],
                        "network": {
                            "ipv4s": ["10.99.1.9"],
                            "fqdns": ["app-node-09.corp.example.com"],
                            "network_interfaces": [
                                {"mac_addresses": ["aa:bb:cc:dd:ee:09"], "ipv6s": ["2001:db8::99"]}
                            ],
                        },
                        "ratings": {"acr": {"score": 7}},
                        "aws": {"ec2_instance_id": "i-0fedcba9876543210"},
                        "agent": {"uuid": "agent-nested-0009"},
                        "tags": [{"key": "Environment", "value": "Production"}],
                    }
                ],
            )
        if request.method == "POST" and path == "/vulns/export":
            return httpx.Response(200, json={"export_uuid": "87654321-bbbb-4222-8222-1234567890cd"})
        if (
            request.method == "GET"
            and path == "/vulns/export/87654321-bbbb-4222-8222-1234567890cd/status"
        ):
            return httpx.Response(200, json={"status": "FINISHED", "chunks_available": [1]})
        if (
            request.method == "GET"
            and path == "/vulns/export/87654321-bbbb-4222-8222-1234567890cd/chunks/1"
        ):
            return httpx.Response(
                200,
                json=[
                    {
                        "asset": {"uuid": "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"},
                        "plugin": {
                            "id": 200001,
                            "name": "Kernel Privilege Escalation",
                            "cve": ["CVE-2025-1111"],
                            "cvss4_base_score": 8.7,
                            "vpr_v2": {"score": 8.4},
                            "solution": "Upgrade kernel package.",
                        },
                        "severity": "high",
                        "state": "OPEN",
                        "first_found": "2026-12-10T00:00:00Z",
                        "last_found": "2026-12-14T00:00:00Z",
                    }
                ],
            )
        return httpx.Response(404)

    async def noop_sleep(_seconds: float) -> None:
        return None

    monkeypatch.setitem(
        connector_registry._CONNECTOR_REGISTRY,
        "tenable",
        lambda: TenableConnector(
            transport=httpx.MockTransport(handler),
            dns_resolver=PUBLIC_TENABLE_DNS,
            sleep_fn=noop_sleep,
        ),
    )

    # include_resource_tags=True must cap asset_chunk_size to 1000 per Tenable docs
    created = await client.post(
        "/api/v1/connectors",
        headers=headers,
        json={
            "type": "tenable",
            "name": "Tenable V2 Nested",
            "owner_group_id": str(group_a.id),
            "config": {"asset_chunk_size": 5000, "include_resource_tags": True},
            "credentials": {"access_key": "ak_v2", "secret_key": "sk_v2"},
        },
    )
    assert created.status_code == 201
    connector_id = created.json()["id"]

    run_resp = await client.post(
        f"/api/v1/connectors/{connector_id}/runs", headers=headers, json={}
    )
    assert run_resp.status_code == 202
    run_data = run_resp.json()
    assert run_data["status"] == "completed"
    assert run_data["new_count"] == 1
    # Failed chunk [2] + cancelled chunk [3] reported by Tenable status endpoint
    assert run_data["failed_count"] == 2
    assert "failed chunk 2" in run_data["error_summary"].lower()
    assert "cancelled chunk 3" in run_data["error_summary"].lower()
    assert recorded_asset_start_bodies[0]["chunk_size"] == 1000
    assert recorded_asset_start_bodies[0]["include_resource_tags"] is True

    nested_asset = next(
        a for a in store.assets.values() if a.name == "app-node-09.corp.example.com"
    )
    assert nested_asset.criticality == 4  # ACR 7 -> ceil(7/2) = 4
    nested_kinds = {
        (i.kind, i.value) for i in store.asset_identifiers.values() if i.asset_id == nested_asset.id
    }
    assert ("ip", "10.99.1.9") in nested_kinds
    assert ("ip", "2001:db8::99") in nested_kinds
    assert ("mac", "aa:bb:cc:dd:ee:09") in nested_kinds
    assert ("hostname", "APP-NODE-09") in nested_kinds
    assert ("agent_id", "agent-nested-0009") in nested_kinds
    assert ("cloud_instance_id", "i-0fedcba9876543210") in nested_kinds

    vpr_fs = next(
        fs
        for fs in store.finding_sources.values()
        if fs.source_finding_id.startswith("aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee:200001")
    )
    assert vpr_fs.source_score == 8.4

    # Reject path-traversal export_uuid values from tampered upstream responses or cursors
    def bad_uuid_handler(request: httpx.Request) -> httpx.Response:
        if request.method == "POST" and request.url.path == "/assets/v2/export":
            return httpx.Response(200, json={"export_uuid": "../../admin/secret?x=1"})
        return httpx.Response(404)

    bad_connector = TenableConnector(
        transport=httpx.MockTransport(bad_uuid_handler),
        dns_resolver=PUBLIC_TENABLE_DNS,
        sleep_fn=noop_sleep,
    )
    with pytest.raises(Exception) as exc_info:
        await bad_connector.start_or_resume(
            None,
            {"access_key": "ak", "secret_key": "sk"},
            {},
            deadline_monotonic=9999999999.0,
        )
    assert "invalid 'export_uuid'" in str(exc_info.value).lower()
