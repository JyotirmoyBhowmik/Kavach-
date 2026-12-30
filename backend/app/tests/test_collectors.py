from __future__ import annotations

import base64
import json
import logging
import sys
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from uuid import UUID

import pytest
from httpx import AsyncClient

from app.core.config import Settings
from app.core.security import Role
from app.services.collector_service import compute_collector_request_signature
from app.tests.conftest import (
    InMemoryStore,
    auth_headers_for,
    seed_group,
    seed_tenant,
    seed_user,
)

# Make the standalone collector package importable for agent unit tests
_COLLECTOR_ROOT = Path(__file__).resolve().parents[3] / "collector"
if str(_COLLECTOR_ROOT) not in sys.path:
    sys.path.insert(0, str(_COLLECTOR_ROOT))

from kavach_collector.buffer import DiskBuffer  # noqa: E402
from kavach_collector.client import validate_server_url  # noqa: E402
from kavach_collector.crypto import ConfigVerificationError, verify_signed_config  # noqa: E402
from kavach_collector.local_runner import build_normalized_batch_payload  # noqa: E402
from kavach_collector.logging_redaction import SecretRedactingFilter  # noqa: E402
from kavach_collector.watcher import FolderWatcher, detect_scanner_type  # noqa: E402


def _signed_headers(
    *,
    collector_id: str,
    api_key: str,
    signing_secret: str,
    raw_body: bytes,
    idempotency_key: str = "",
    timestamp: int | None = None,
    extra: dict[str, str] | None = None,
) -> dict[str, str]:
    ts = str(int(timestamp if timestamp is not None else time.time()))
    sig = compute_collector_request_signature(
        signing_secret=signing_secret,
        timestamp=ts,
        idempotency_key=idempotency_key,
        raw_body=raw_body,
    )
    headers = {
        "Authorization": f"Bearer {api_key}",
        "Content-Type": "application/json",
        "X-Kavach-Collector-Id": collector_id,
        "X-Kavach-Timestamp": ts,
        "X-Kavach-Signature": sig,
    }
    if idempotency_key:
        headers["Idempotency-Key"] = idempotency_key
    if extra:
        headers.update(extra)
    return headers


async def _create_and_enroll_collector(
    client: AsyncClient,
    admin_headers: dict[str, str],
    group_id: UUID,
    *,
    name: str = "dc-eu-collector-01",
    rate_limit_per_minute: int = 60,
    mtls_cert_sha256: str | None = None,
) -> tuple[dict[str, Any], dict[str, Any]]:
    create_resp = await client.post(
        "/api/v1/collectors",
        headers=admin_headers,
        json={
            "name": name,
            "owner_group_id": str(group_id),
            "rate_limit_per_minute": rate_limit_per_minute,
            "mtls_cert_sha256": mtls_cert_sha256,
        },
    )
    assert create_resp.status_code == 201, create_resp.text
    created = create_resp.json()

    enroll_headers = {"X-Client-Cert-SHA256": mtls_cert_sha256} if mtls_cert_sha256 else {}
    enroll_resp = await client.post(
        "/api/v1/collectors/enroll",
        headers=enroll_headers,
        json={
            "enrollment_token": created["enrollment_token"],
            "version": "0.1.0",
            "host_info": {"hostname": "priv-host-01", "os": "Linux", "arch": "x86_64"},
        },
    )
    assert enroll_resp.status_code == 200, enroll_resp.text
    return created, enroll_resp.json()


def _sample_batch_bytes(source_finding_id: str = "lan-finding-101") -> bytes:
    payload = {
        "source": "lan_openvas",
        "findings": [
            {
                "source_finding_id": source_finding_id,
                "vulnerability_external_id": "CVE-2025-12345",
                "title": "OpenSSH private network authentication bypass",
                "description": "Detected on internal management bastion.",
                "severity": "high",
                "cvss_score": 8.1,
                "cve_ids": ["CVE-2025-12345"],
                "solution": "Upgrade OpenSSH to 9.9p2.",
                "state": "open",
                "port": 22,
                "protocol": "tcp",
                "asset": {
                    "name": "bastion-eu-01.corp.local",
                    "asset_type": "host",
                    "hostname": "bastion-eu-01.corp.local",
                    "ip": "10.42.0.18",
                    "environment": "prod",
                    "criticality": 5,
                    "identifiers": [
                        {"kind": "hostname", "value": "bastion-eu-01.corp.local"},
                        {"kind": "ip", "value": "10.42.0.18"},
                    ],
                },
            }
        ],
    }
    return json.dumps(payload, separators=(",", ":")).encode("utf-8")


@pytest.mark.asyncio
async def test_collector_enrollment_one_time_token_and_signed_config(
    client: AsyncClient,
    store: InMemoryStore,
    test_settings: Settings,
) -> None:
    tenant = seed_tenant(store, name="Acme Corp", slug="acme")
    group = seed_group(store, tenant_id=tenant.id, name="SecOps", slug="secops")
    admin = seed_user(
        store,
        tenant_id=tenant.id,
        role=Role.TENANT_ADMIN,
        email="admin@acme.test",
        group_ids=(group.id,),
    )
    headers = auth_headers_for(admin, test_settings, store=store)

    created, enrolled = await _create_and_enroll_collector(client, headers, group.id)
    assert created["enrollment_token"].startswith("kvc_enroll_")
    assert enrolled["api_key"].startswith("kvc_key_")
    assert enrolled["signing_secret"]
    assert enrolled["config_verification_key"]

    # Collector verifies the server-signed config envelope using its verification key
    verified_cfg = verify_signed_config(
        enrolled["signed_config"],
        expected_collector_id=enrolled["collector_id"],
        expected_tenant_id=enrolled["tenant_id"],
        config_verification_key=enrolled["config_verification_key"],
        min_version=1,
    )
    assert verified_cfg["heartbeat_interval_seconds"] == 60

    # Reusing the one-time enrollment token MUST fail
    replay_enroll = await client.post(
        "/api/v1/collectors/enroll",
        json={
            "enrollment_token": created["enrollment_token"],
            "version": "0.1.0",
            "host_info": {},
        },
    )
    assert replay_enroll.status_code == 401
    assert replay_enroll.json()["code"] == "COLLECTOR_ENROLLMENT_INVALID"

    # Admin GET must never expose enrollment token, API key, or signing secret
    get_resp = await client.get(f"/api/v1/collectors/{enrolled['collector_id']}", headers=headers)
    assert get_resp.status_code == 200
    body_text = get_resp.text
    assert created["enrollment_token"] not in body_text
    assert enrolled["api_key"] not in body_text
    assert enrolled["signing_secret"] not in body_text


@pytest.mark.asyncio
async def test_collector_replayed_batch_idempotency_and_conflict(
    client: AsyncClient,
    store: InMemoryStore,
    test_settings: Settings,
) -> None:
    tenant = seed_tenant(store, name="Beta Org", slug="beta")
    group = seed_group(store, tenant_id=tenant.id, name="Infra", slug="infra")
    admin = seed_user(
        store,
        tenant_id=tenant.id,
        role=Role.TENANT_ADMIN,
        email="admin@beta.test",
        group_ids=(group.id,),
    )
    headers = auth_headers_for(admin, test_settings, store=store)
    _, enrolled = await _create_and_enroll_collector(client, headers, group.id)

    raw_body = _sample_batch_bytes("lan-finding-001")
    idem_key = "batch:lan_openvas:1111222233334444"
    req_headers = _signed_headers(
        collector_id=enrolled["collector_id"],
        api_key=enrolled["api_key"],
        signing_secret=enrolled["signing_secret"],
        raw_body=raw_body,
        idempotency_key=idem_key,
    )

    first = await client.post(
        "/api/v1/collectors/ingest/batch", content=raw_body, headers=req_headers
    )
    assert first.status_code == 202, first.text
    first_data = first.json()
    assert first_data["replayed"] is False
    assert first_data["new_count"] == 1
    assert len(store.findings) == 1

    # Replaying the exact same batch with the same Idempotency-Key returns replayed=True without double-inserting
    replay = await client.post(
        "/api/v1/collectors/ingest/batch", content=raw_body, headers=req_headers
    )
    assert replay.status_code == 202
    replay_data = replay.json()
    assert replay_data["replayed"] is True
    assert replay_data["batch_id"] == first_data["batch_id"]
    assert len(store.findings) == 1

    # Reusing the same Idempotency-Key with a DIFFERENT payload must return 409 Conflict
    different_body = _sample_batch_bytes("lan-finding-999")
    different_headers = _signed_headers(
        collector_id=enrolled["collector_id"],
        api_key=enrolled["api_key"],
        signing_secret=enrolled["signing_secret"],
        raw_body=different_body,
        idempotency_key=idem_key,
    )
    conflict = await client.post(
        "/api/v1/collectors/ingest/batch",
        content=different_body,
        headers=different_headers,
    )
    assert conflict.status_code == 409


@pytest.mark.asyncio
async def test_collector_tampered_payload_and_tampered_config_rejected(
    client: AsyncClient,
    store: InMemoryStore,
    test_settings: Settings,
) -> None:
    tenant = seed_tenant(store, name="Gamma Org", slug="gamma")
    group = seed_group(store, tenant_id=tenant.id, name="Cloud", slug="cloud")
    admin = seed_user(
        store,
        tenant_id=tenant.id,
        role=Role.TENANT_ADMIN,
        email="admin@gamma.test",
        group_ids=(group.id,),
    )
    headers = auth_headers_for(admin, test_settings, store=store)
    _, enrolled = await _create_and_enroll_collector(client, headers, group.id)

    raw_body = _sample_batch_bytes("lan-finding-tamper")
    idem_key = "batch:tamper:abcdef0123456789"
    signed_headers = _signed_headers(
        collector_id=enrolled["collector_id"],
        api_key=enrolled["api_key"],
        signing_secret=enrolled["signing_secret"],
        raw_body=raw_body,
        idempotency_key=idem_key,
    )

    # Tamper with payload body after signing
    tampered_body = raw_body.replace(b"high", b"info")
    resp = await client.post(
        "/api/v1/collectors/ingest/batch",
        content=tampered_body,
        headers=signed_headers,
    )
    assert resp.status_code == 401
    assert resp.json()["code"] == "COLLECTOR_SIGNATURE_INVALID"

    # Stale timestamp (> 5 minutes old) must also fail
    stale_headers = _signed_headers(
        collector_id=enrolled["collector_id"],
        api_key=enrolled["api_key"],
        signing_secret=enrolled["signing_secret"],
        raw_body=raw_body,
        idempotency_key=idem_key,
        timestamp=int(time.time()) - 600,
    )
    stale_resp = await client.post(
        "/api/v1/collectors/ingest/batch",
        content=raw_body,
        headers=stale_headers,
    )
    assert stale_resp.status_code == 401

    # Tampered server-signed config envelope must be rejected by collector verifier
    tampered_env = dict(enrolled["signed_config"])
    tampered_env["config"] = {**tampered_env["config"], "heartbeat_interval_seconds": 1}
    with pytest.raises(ConfigVerificationError):
        verify_signed_config(
            tampered_env,
            expected_collector_id=enrolled["collector_id"],
            expected_tenant_id=enrolled["tenant_id"],
            config_verification_key=enrolled["config_verification_key"],
            min_version=1,
        )

    # Downgraded config_version must be rejected
    with pytest.raises(ConfigVerificationError):
        verify_signed_config(
            enrolled["signed_config"],
            expected_collector_id=enrolled["collector_id"],
            expected_tenant_id=enrolled["tenant_id"],
            config_verification_key=enrolled["config_verification_key"],
            min_version=2,
        )


@pytest.mark.asyncio
async def test_revoked_collector_rejected_immediately(
    client: AsyncClient,
    store: InMemoryStore,
    test_settings: Settings,
) -> None:
    tenant = seed_tenant(store, name="Delta Org", slug="delta")
    group = seed_group(store, tenant_id=tenant.id, name="Ops", slug="ops")
    admin = seed_user(
        store,
        tenant_id=tenant.id,
        role=Role.TENANT_ADMIN,
        email="admin@delta.test",
        group_ids=(group.id,),
    )
    headers = auth_headers_for(admin, test_settings, store=store)
    _, enrolled = await _create_and_enroll_collector(client, headers, group.id)

    revoke_resp = await client.post(
        f"/api/v1/collectors/{enrolled['collector_id']}/revoke",
        headers=headers,
    )
    assert revoke_resp.status_code == 200
    assert revoke_resp.json()["status"] == "revoked"

    hb_body = json.dumps({"version": "0.1.0", "host_info": {}, "queue_depth": 0}).encode("utf-8")
    hb_headers = _signed_headers(
        collector_id=enrolled["collector_id"],
        api_key=enrolled["api_key"],
        signing_secret=enrolled["signing_secret"],
        raw_body=hb_body,
    )
    hb_resp = await client.post("/api/v1/collectors/heartbeat", content=hb_body, headers=hb_headers)
    assert hb_resp.status_code == 401
    assert hb_resp.json()["code"] == "COLLECTOR_REVOKED"

    batch_body = _sample_batch_bytes("lan-after-revoke")
    batch_headers = _signed_headers(
        collector_id=enrolled["collector_id"],
        api_key=enrolled["api_key"],
        signing_secret=enrolled["signing_secret"],
        raw_body=batch_body,
        idempotency_key="batch:revoked:9988776655443322",
    )
    batch_resp = await client.post(
        "/api/v1/collectors/ingest/batch",
        content=batch_body,
        headers=batch_headers,
    )
    assert batch_resp.status_code == 401
    assert batch_resp.json()["code"] == "COLLECTOR_REVOKED"


@pytest.mark.asyncio
async def test_collector_rate_limit_offline_alert_mtls_and_cross_tenant_isolation(
    client: AsyncClient,
    store: InMemoryStore,
    test_settings: Settings,
) -> None:
    tenant_a = seed_tenant(store, name="Tenant A", slug="tenant-a")
    group_a = seed_group(store, tenant_id=tenant_a.id, name="Team A", slug="team-a")
    admin_a = seed_user(
        store,
        tenant_id=tenant_a.id,
        role=Role.TENANT_ADMIN,
        email="admin@a.test",
        group_ids=(group_a.id,),
    )
    tenant_b = seed_tenant(store, name="Tenant B", slug="tenant-b")
    group_b = seed_group(store, tenant_id=tenant_b.id, name="Team B", slug="team-b")
    admin_b = seed_user(
        store,
        tenant_id=tenant_b.id,
        role=Role.TENANT_ADMIN,
        email="admin@b.test",
        group_ids=(group_b.id,),
    )
    headers_a = auth_headers_for(admin_a, test_settings, store=store)
    headers_b = auth_headers_for(admin_b, test_settings, store=store)

    cert_pin = "a" * 64
    _, enrolled = await _create_and_enroll_collector(
        client,
        headers_a,
        group_a.id,
        name="pinned-collector",
        rate_limit_per_minute=2,
        mtls_cert_sha256=cert_pin,
    )

    # Cross-tenant access attempt by Tenant B admin MUST return 404
    cross_get = await client.get(
        f"/api/v1/collectors/{enrolled['collector_id']}",
        headers=headers_b,
    )
    assert cross_get.status_code == 404

    # Missing mTLS client certificate header MUST fail with 403
    hb_body = json.dumps({"version": "0.1.0", "host_info": {}, "queue_depth": 3}).encode("utf-8")
    no_mtls_headers = _signed_headers(
        collector_id=enrolled["collector_id"],
        api_key=enrolled["api_key"],
        signing_secret=enrolled["signing_secret"],
        raw_body=hb_body,
    )
    mtls_denied = await client.post(
        "/api/v1/collectors/heartbeat",
        content=hb_body,
        headers=no_mtls_headers,
    )
    assert mtls_denied.status_code == 403
    assert mtls_denied.json()["code"] == "COLLECTOR_MTLS_REQUIRED"

    # Per-collector rate limit = 2/min: 1st and 2nd succeed, 3rd returns 429 + Retry-After
    valid_headers = _signed_headers(
        collector_id=enrolled["collector_id"],
        api_key=enrolled["api_key"],
        signing_secret=enrolled["signing_secret"],
        raw_body=hb_body,
        extra={"X-Client-Cert-SHA256": cert_pin},
    )
    assert (
        await client.post("/api/v1/collectors/heartbeat", content=hb_body, headers=valid_headers)
    ).status_code == 200
    assert (
        await client.post("/api/v1/collectors/heartbeat", content=hb_body, headers=valid_headers)
    ).status_code == 200
    throttled = await client.post(
        "/api/v1/collectors/heartbeat", content=hb_body, headers=valid_headers
    )
    assert throttled.status_code == 429
    assert "Retry-After" in throttled.headers

    # Simulate stale heartbeat -> offline alert fires
    collector_record = store.collectors[UUID(enrolled["collector_id"])]
    collector_record.last_heartbeat = datetime.now(UTC) - timedelta(minutes=10)

    alerts_resp = await client.get("/api/v1/collectors/alerts", headers=headers_a)
    assert alerts_resp.status_code == 200
    alerts_data = alerts_resp.json()
    assert alerts_data["total"] == 1
    assert alerts_data["items"][0]["collector_id"] == enrolled["collector_id"]
    assert any(log.action == "collector.offline_alert" for log in store.audit_logs)


@pytest.mark.asyncio
async def test_collector_signed_scan_upload_and_credential_rotation(
    client: AsyncClient,
    store: InMemoryStore,
    test_settings: Settings,
) -> None:
    tenant = seed_tenant(store, name="Epsilon Org", slug="epsilon")
    group = seed_group(store, tenant_id=tenant.id, name="AppSec", slug="appsec")
    admin = seed_user(
        store,
        tenant_id=tenant.id,
        role=Role.TENANT_ADMIN,
        email="admin@epsilon.test",
        group_ids=(group.id,),
    )
    headers = auth_headers_for(admin, test_settings, store=store)
    _, enrolled = await _create_and_enroll_collector(client, headers, group.id)

    # Rotate collector credentials
    rot_headers = _signed_headers(
        collector_id=enrolled["collector_id"],
        api_key=enrolled["api_key"],
        signing_secret=enrolled["signing_secret"],
        raw_body=b"{}",
    )
    rot_resp = await client.post("/api/v1/collectors/rotate", content=b"{}", headers=rot_headers)
    assert rot_resp.status_code == 200, rot_resp.text
    rotated = rot_resp.json()
    assert rotated["api_key"] != enrolled["api_key"]
    assert rotated["signing_secret"] != enrolled["signing_secret"]

    # Upload a signed CSV scan file using the newly rotated credentials
    csv_bytes = (
        b"asset_name,hostname,ip,vulnerability_id,title,severity,cvss_score\n"
        b"int-db-01,int-db-01.corp.local,10.10.2.5,CVE-2025-99999,Weak TLS cipher,medium,5.9\n"
    )
    scan_body = json.dumps(
        {
            "scanner": "csv",
            "scan_type": "incremental",
            "default_environment": "prod",
            "filename": "nightly.csv",
            "content_base64": base64.b64encode(csv_bytes).decode("ascii"),
        },
        separators=(",", ":"),
    ).encode("utf-8")
    scan_headers = _signed_headers(
        collector_id=enrolled["collector_id"],
        api_key=rotated["api_key"],
        signing_secret=rotated["signing_secret"],
        raw_body=scan_body,
        idempotency_key="scan:csv:deadbeef0123456789abcdef",
    )
    upload_resp = await client.post(
        "/api/v1/collectors/ingest/scan",
        content=scan_body,
        headers=scan_headers,
    )
    assert upload_resp.status_code == 202, upload_resp.text
    assert upload_resp.json()["replayed"] is False
    assert upload_resp.json()["scan_id"] is not None

    # Replay same scan idempotency key -> idempotent replay
    replay_scan = await client.post(
        "/api/v1/collectors/ingest/scan",
        content=scan_body,
        headers=scan_headers,
    )
    assert replay_scan.status_code == 202
    assert replay_scan.json()["replayed"] is True


def test_collector_agent_buffer_watcher_local_runner_and_redaction(tmp_path: Path) -> None:
    # 1. DiskBuffer persists across instances, deduplicates idempotency keys, and backs off on nack
    buf_path = tmp_path / "buffer" / "spool.sqlite3"
    buf = DiskBuffer(buf_path, max_items=10)
    assert buf.enqueue(
        endpoint="/api/v1/collectors/ingest/batch",
        idempotency_key="k1-12345678",
        payload_bytes=b'{"a":1}',
    )
    assert not buf.enqueue(
        endpoint="/api/v1/collectors/ingest/batch",
        idempotency_key="k1-12345678",
        payload_bytes=b'{"a":1}',
    )
    assert buf.depth() == 1

    reopened = DiskBuffer(buf_path, max_items=10)
    due = reopened.fetch_due(now=time.time() + 1)
    assert len(due) == 1
    delay = reopened.nack(due[0].item_id, error="network_timeout", now=1000.0)
    assert delay >= 2.0
    assert reopened.fetch_due(now=1000.5) == []
    reopened.ack(due[0].item_id)
    assert reopened.depth() == 0

    # 2. FolderWatcher detects Nessus, Trivy, Nuclei, SARIF, CSV and rejects symlinks
    watch_dir = tmp_path / "watch"
    watch_dir.mkdir()
    outside_file = tmp_path / "secret.csv"
    outside_file.write_text("a,b\n1,2\n", encoding="utf-8")
    (watch_dir / "escape.csv").symlink_to(outside_file)
    (watch_dir / "scan.nessus").write_text(
        "<NessusClientData_v2></NessusClientData_v2>", encoding="utf-8"
    )
    (watch_dir / "trivy.json").write_text('{"SchemaVersion":2,"Results":[]}', encoding="utf-8")
    (watch_dir / "nuclei.jsonl").write_text(
        '{"template-id":"http-missing-headers"}\n', encoding="utf-8"
    )
    (watch_dir / "app.sarif").write_text('{"version":"2.1.0","runs":[]}', encoding="utf-8")
    (watch_dir / "export.csv").write_text("asset_name,title\nhost1,vuln\n", encoding="utf-8")

    watcher = FolderWatcher(watch_dir=watch_dir, state_db_path=tmp_path / "watcher.sqlite3")
    found = watcher.scan_once()
    found_scanners = {item.scanner for item in found}
    assert found_scanners == {"nessus", "trivy", "nuclei", "sarif", "csv"}
    assert all(item.filename != "escape.csv" for item in found)
    # Second scan returns empty because SHA-256 hashes were recorded
    assert watcher.scan_once() == []

    # 3. Local connector normalizer extracts safe paths without raw vendor payload leakage
    batches = build_normalized_batch_payload(
        job_id="lan-scanner",
        raw_json={
            "items": [
                {
                    "id": "L-1",
                    "title": "Internal Redis unauthenticated",
                    "severity": "critical",
                    "cve": "CVE-2025-11111",
                    "host": {"name": "redis-01.internal", "ip": "10.0.0.5"},
                    "raw_secret_blob": "should-not-appear",
                }
            ]
        },
        mapping={
            "records_path": "$.items",
            "fields": {
                "source_finding_id": "id",
                "title": "title",
                "severity": "severity",
                "cve_id": "cve",
                "hostname": "host.name",
                "ip": "host.ip",
            },
        },
    )
    assert len(batches) == 1
    idem_key, payload_bytes = batches[0]
    assert idem_key.startswith("batch:lan-scanner:")
    assert b"should-not-appear" not in payload_bytes

    # 4. SecretRedactingFilter strips enrollment tokens, API keys, and Bearer headers
    redactor = SecretRedactingFilter()
    redactor.register_secret("super_signing_secret_value_12345")
    record = logging.LogRecord(
        name="test",
        level=logging.INFO,
        pathname=__file__,
        lineno=1,
        msg="Token=%s Auth=Bearer kvc_key_abc1234567890 enroll=kvc_enroll_xyz9876543210",
        args=("super_signing_secret_value_12345",),
        exc_info=None,
    )
    redactor.filter(record)
    rendered = record.getMessage()
    assert "super_signing_secret_value_12345" not in rendered
    assert "kvc_key_abc1234567890" not in rendered
    assert "kvc_enroll_xyz9876543210" not in rendered
    assert "[REDACTED]" in rendered

    # 5. Outbound HTTPS enforcement rejects non-HTTPS remote URLs
    assert (
        validate_server_url("https://api.kavach.example.com/") == "https://api.kavach.example.com"
    )
    with pytest.raises(ValueError):
        validate_server_url("http://api.kavach.example.com")
    assert detect_scanner_type("report.xml", b"<NessusClientData_v2/>") == "nessus"
