from __future__ import annotations

import json
import secrets
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import UUID, uuid4

import pytest
from fastapi import FastAPI
from httpx import AsyncClient

from app.api.internal_jobs import get_scheduler_service
from app.connectors.base import (
    ConnectorBatch,
    ConnectorValidationResult,
    NormalizedAsset,
    NormalizedAssetIdentifier,
    NormalizedFinding,
)
from app.connectors.registry import _CONNECTOR_REGISTRY
from app.core.config import Settings
from app.core.crypto import create_access_token
from app.core.encryption import CredentialEncryptionService
from app.core.errors import ConnectorError
from app.core.security import Role
from app.models.connector import (
    AssetIdentifierKind,
    ConnectorAlertStatus,
    ConnectorAlertType,
    ConnectorStatus,
    FindingSourceState,
    SyncRunStatus,
)
from app.models.scan import Severity
from app.repositories.scheduler_repository import connector_advisory_lock_key
from app.schemas.scheduler import InternalJobRunRequest
from app.services.scheduler_service import (
    SchedulerService,
    compute_backoff_delay,
    compute_internal_job_signature,
)
from app.tests.conftest import (
    FakeAuditRepository,
    FakeConnectorRecord,
    FakeIamRepository,
    FakeSchedulerSessionProvider,
    FakeSyncRunRecord,
    InMemoryStore,
    seed_group,
    seed_user,
)

TEST_INTERNAL_SECRET = "test-only-internal-job-hmac-secret-at-least-32-chars!!"


def _signed_headers(
    body: bytes,
    *,
    secret: str = TEST_INTERNAL_SECRET,
    timestamp: int | None = None,
    nonce: str | None = None,
) -> dict[str, str]:
    ts = str(int(datetime.now(UTC).timestamp()) if timestamp is None else timestamp)
    nonce_val = nonce or f"nonce-{secrets.token_urlsafe(18)}"
    sig = compute_internal_job_signature(
        secret=secret,
        timestamp=ts,
        nonce=nonce_val,
        raw_body=body,
    )
    return {
        "Content-Type": "application/json",
        "X-Kavach-Timestamp": ts,
        "X-Kavach-Nonce": nonce_val,
        "X-Kavach-Signature": sig,
    }


def _bearer_for(user: Any, settings: Settings) -> dict[str, str]:
    user_role = getattr(user, "role", None)
    if user_role is None and getattr(user, "role_record", None) is not None:
        user_role = Role(user.role_record.name)
    role_val = user_role.value if hasattr(user_role, "value") else str(user_role)
    token, _ = create_access_token(
        user_id=user.id,
        tenant_id=user.tenant_id,
        email=user.email,
        role=role_val,
        domain_ids=tuple(user.domain_ids),
        group_ids=tuple(user.group_ids),
        mfa_verified=bool(getattr(user, "mfa_enabled", False)),
        settings=settings,
    )
    return {"Authorization": f"Bearer {token}"}


class _StubResumableConnector:
    """Deterministic two-page test connector that supports pause/resume and injected failures."""

    type = "stub_scheduler"
    display_name = "Stub Scheduler Connector"
    description = "In-memory test connector for scheduler tests."
    allowed_hosts = ("stub.example.test",)
    required_credential_fields = ("api_token",)
    optional_config_fields = ("fail_mode",)
    read_only_guidance = "Read-only test stub."
    implemented = True

    def validate_credentials_and_config(
        self, credentials: dict[str, Any], config: dict[str, Any]
    ) -> None:
        return None

    async def test(
        self, credentials: dict[str, Any], config: dict[str, Any]
    ) -> ConnectorValidationResult:
        return ConnectorValidationResult(
            ok=True,
            message="ok",
            checked_host="stub.example.test",
            latency_ms=1,
        )

    async def start_or_resume(
        self,
        cursor: dict[str, Any] | None,
        credentials: dict[str, Any],
        config: dict[str, Any],
        *,
        deadline_monotonic: float,
    ) -> ConnectorBatch:
        if config.get("fail_mode") == "always_fail":
            raise ConnectorError("Upstream vendor API 503 Service Unavailable")

        now = datetime.now(UTC)
        page = int((cursor or {}).get("page", 0))
        if page == 0:
            finding = NormalizedFinding(
                source_finding_id="stub-f-1",
                title="Page 1 finding",
                severity=Severity.HIGH,
                source_severity="HIGH",
                first_seen=now,
                last_seen=now,
                payload_sha256="sha-finding-1",
                state=FindingSourceState.OPEN,
                asset=NormalizedAsset(
                    name="srv-sched-01",
                    hostname="srv-sched-01.prod.internal",
                    ip_address="10.42.0.10",
                    identifiers=(
                        NormalizedAssetIdentifier(
                            kind=AssetIdentifierKind.HOSTNAME,
                            value="srv-sched-01",
                        ),
                    ),
                ),
            )
            return ConnectorBatch(
                findings=[finding],
                next_cursor={"page": 1},
                has_more=True,
                batch_payload_sha256="sha-page-1",
            )

        finding2 = NormalizedFinding(
            source_finding_id="stub-f-2",
            title="Page 2 finding",
            severity=Severity.MEDIUM,
            source_severity="MEDIUM",
            first_seen=now,
            last_seen=now,
            payload_sha256="sha-finding-2",
            state=FindingSourceState.OPEN,
            asset=NormalizedAsset(
                name="srv-sched-02",
                hostname="srv-sched-02.prod.internal",
                ip_address="10.42.0.11",
                identifiers=(
                    NormalizedAssetIdentifier(
                        kind=AssetIdentifierKind.HOSTNAME,
                        value="srv-sched-02",
                    ),
                ),
            ),
        )
        return ConnectorBatch(
            findings=[finding2],
            next_cursor={"page": 2, "completed": True},
            has_more=False,
            batch_payload_sha256="sha-page-2",
        )


@pytest.fixture(autouse=True)
def register_stub_connector():
    _stub_instance = _StubResumableConnector()
    _CONNECTOR_REGISTRY["stub_scheduler"] = lambda: _stub_instance
    try:
        yield
    finally:
        _CONNECTOR_REGISTRY.pop("stub_scheduler", None)


def _seed_connector(
    store: InMemoryStore,
    settings: Settings,
    *,
    tenant_id: UUID,
    owner_group_id: UUID,
    name: str,
    schedule: str = "every_15m",
    config: dict[str, Any] | None = None,
    status: str = ConnectorStatus.ACTIVE.value,
    last_success_at: datetime | None = None,
    consecutive_failures: int = 0,
    next_retry_at: datetime | None = None,
) -> FakeConnectorRecord:
    enc = CredentialEncryptionService.from_settings(settings)
    encrypted, key_id = enc.encrypt_dict(
        {"api_token": "stub-secret-token"}, tenant_id=str(tenant_id)
    )
    connector = FakeConnectorRecord(
        id=uuid4(),
        tenant_id=tenant_id,
        owner_group_id=owner_group_id,
        type="stub_scheduler",
        name=name,
        config=dict(config or {}),
        credentials_encrypted=encrypted,
        credentials_key_id=key_id,
        status=status,
        schedule=schedule,
        last_success_at=last_success_at,
        consecutive_failures=consecutive_failures,
        next_retry_at=next_retry_at,
    )
    store.connectors[connector.id] = connector
    return connector


@pytest.mark.asyncio
async def test_internal_job_signature_failures_and_replay_protection(
    client: AsyncClient,
    app: FastAPI,
    store: InMemoryStore,
    test_settings: Settings,
) -> None:
    body = b"{}"

    # 1. Missing signature headers -> 401
    resp_missing = await client.post("/internal/jobs/run", content=body)
    assert resp_missing.status_code == 401
    assert resp_missing.json()["code"] == "INTERNAL_JOB_SIGNATURE_INVALID"

    # 2. Invalid signature (wrong secret) -> 401
    bad_headers = _signed_headers(body, secret="wrong-secret-key-that-is-over-32-characters-long!")
    resp_bad = await client.post("/internal/jobs/run", content=body, headers=bad_headers)
    assert resp_bad.status_code == 401
    assert resp_bad.json()["code"] == "INTERNAL_JOB_SIGNATURE_INVALID"

    job_secret = test_settings.internal_job_secret.get_secret_value()
    # 3. Tampered payload after signing -> 401
    headers_for_empty = _signed_headers(body, secret=job_secret)
    resp_tampered = await client.post(
        "/internal/jobs/run",
        content=b'{"max_connectors": 1}',
        headers=headers_for_empty,
    )
    assert resp_tampered.status_code == 401
    assert resp_tampered.json()["code"] == "INTERNAL_JOB_SIGNATURE_INVALID"

    # 4. Stale timestamp outside replay window (>300s) -> 401
    stale_ts = int((datetime.now(UTC) - timedelta(seconds=600)).timestamp())
    stale_headers = _signed_headers(body, secret=job_secret, timestamp=stale_ts)
    resp_stale = await client.post("/internal/jobs/run", content=body, headers=stale_headers)
    assert resp_stale.status_code == 401
    assert resp_stale.json()["code"] == "INTERNAL_JOB_SIGNATURE_INVALID"

    # 5. Valid signed call succeeds -> 200, then exact replay with same nonce -> 401 REPLAY_DETECTED
    replay_headers = _signed_headers(body, secret=job_secret, nonce="unique-replay-test-nonce-0001")
    resp_ok = await client.post("/internal/jobs/run", content=body, headers=replay_headers)
    assert resp_ok.status_code == 200

    resp_replay = await client.post("/internal/jobs/run", content=body, headers=replay_headers)
    assert resp_replay.status_code == 401
    assert resp_replay.json()["code"] == "INTERNAL_JOB_REPLAY_DETECTED"

    # 6. Missing INTERNAL_JOB_SECRET fails closed with 503
    unconfigured_settings = test_settings.model_copy(update={"internal_job_secret": ""})
    app.dependency_overrides[get_scheduler_service] = lambda: SchedulerService(
        settings=unconfigured_settings,
        session_provider=FakeSchedulerSessionProvider(
            store=store,
            iam_repo=FakeIamRepository(store),
            audit_repo=FakeAuditRepository(store),
            settings=unconfigured_settings,
        ),
    )
    resp_unconfigured = await client.post(
        "/internal/jobs/run",
        content=body,
        headers=_signed_headers(body, secret=job_secret),
    )
    assert resp_unconfigured.status_code == 503
    assert resp_unconfigured.json()["code"] == "INTERNAL_JOB_NOT_CONFIGURED"


@pytest.mark.asyncio
async def test_postgres_advisory_locking_skips_locked_connector_without_blocking(
    client: AsyncClient,
    store: InMemoryStore,
    org_id: UUID,
    test_settings: Settings,
) -> None:
    group = seed_group(store, tenant_id=org_id, name="SecOps")
    locked_conn = _seed_connector(
        store, test_settings, tenant_id=org_id, owner_group_id=group.id, name="Locked Connector"
    )
    free_conn = _seed_connector(
        store, test_settings, tenant_id=org_id, owner_group_id=group.id, name="Free Connector"
    )

    # Verify deterministic 64-bit signed PostgreSQL bigint lock key
    lock_key = connector_advisory_lock_key(locked_conn.id)
    assert -(2**63) <= lock_key <= (2**63) - 1
    assert lock_key == connector_advisory_lock_key(locked_conn.id)
    assert lock_key != connector_advisory_lock_key(free_conn.id)

    # Simulate another concurrent invocation holding the Postgres advisory lock for locked_conn
    store.held_advisory_locks.add(lock_key)

    job_secret = test_settings.internal_job_secret.get_secret_value()
    body = json.dumps({"max_connectors": 5}).encode("utf-8")
    resp = await client.post(
        "/internal/jobs/run", content=body, headers=_signed_headers(body, secret=job_secret)
    )
    assert resp.status_code == 200
    data = resp.json()

    assert data["skipped_locked"] == 1
    statuses_by_id = {item["connector_id"]: item["status"] for item in data["processed"]}
    assert statuses_by_id[str(locked_conn.id)] == "skipped_locked"
    assert statuses_by_id[str(free_conn.id)] == "completed"
    # Lock on free_conn was automatically released when its transaction committed
    assert connector_advisory_lock_key(free_conn.id) not in store.held_advisory_locks
    assert lock_key in store.held_advisory_locks

    # Release the advisory lock -> next tick picks up locked_conn cleanly
    store.held_advisory_locks.remove(lock_key)
    resp2 = await client.post(
        "/internal/jobs/run", content=body, headers=_signed_headers(body, secret=job_secret)
    )
    assert resp2.status_code == 200
    data2 = resp2.json()
    assert data2["skipped_locked"] == 0
    assert any(
        item["connector_id"] == str(locked_conn.id) and item["status"] == "completed"
        for item in data2["processed"]
    )
    assert lock_key not in store.held_advisory_locks


@pytest.mark.asyncio
async def test_scheduler_resumes_unfinished_partial_run_across_calls(
    client: AsyncClient,
    store: InMemoryStore,
    org_id: UUID,
    test_settings: Settings,
) -> None:
    group = seed_group(store, tenant_id=org_id, name="CloudSec")
    connector = _seed_connector(
        store,
        test_settings,
        tenant_id=org_id,
        owner_group_id=group.id,
        name="Multi-Page Connector",
        schedule="daily",
    )

    # Call 1: capped to 1 batch -> saves cursor {"page": 1} and marks run PARTIAL
    job_secret = test_settings.internal_job_secret.get_secret_value()
    body = json.dumps({"max_batches_per_connector": 1}).encode("utf-8")
    resp1 = await client.post(
        "/internal/jobs/run", content=body, headers=_signed_headers(body, secret=job_secret)
    )
    assert resp1.status_code == 200
    data1 = resp1.json()

    assert len(data1["processed"]) == 1
    step1 = data1["processed"][0]
    assert step1["connector_id"] == str(connector.id)
    assert step1["resumed"] is False
    assert step1["status"] == "partial"
    assert step1["new_count"] == 1
    assert step1["has_more_work"] is True
    assert data1["remaining_due"] >= 1

    run_id = UUID(step1["sync_run_id"])
    assert store.sync_runs[run_id].status == SyncRunStatus.PARTIAL.value
    assert store.sync_runs[run_id].cursor == {"page": 1}
    assert store.connectors[connector.id].consecutive_failures == 0

    # Call 2: immediately picks up unfinished partial run and completes page 2
    resp2 = await client.post(
        "/internal/jobs/run", content=body, headers=_signed_headers(body, secret=job_secret)
    )
    assert resp2.status_code == 200
    data2 = resp2.json()

    assert len(data2["processed"]) == 1
    step2 = data2["processed"][0]
    assert step2["connector_id"] == str(connector.id)
    assert step2["sync_run_id"] == str(run_id)
    assert step2["resumed"] is True
    assert step2["status"] == "completed"
    assert step2["new_count"] == 2
    assert step2["has_more_work"] is False
    assert data2["remaining_due"] == 0
    assert store.sync_runs[run_id].status == SyncRunStatus.COMPLETED.value
    assert store.connectors[connector.id].last_success_at is not None


@pytest.mark.asyncio
async def test_stuck_run_reaper_reaps_stale_runs_preserves_cursor_and_alerts_admins(
    client: AsyncClient,
    store: InMemoryStore,
    org_id: UUID,
    test_settings: Settings,
) -> None:
    group = seed_group(store, tenant_id=org_id, name="Platform")
    admin = seed_user(
        store,
        tenant_id=org_id,
        email="tenant-admin@alpha.example",
        role=Role.TENANT_ADMIN,
        group_ids=[group.id],
    )
    stale_conn = _seed_connector(
        store,
        test_settings,
        tenant_id=org_id,
        owner_group_id=group.id,
        name="Stuck Tenable Export",
        schedule="hourly",
    )
    fresh_conn = _seed_connector(
        store,
        test_settings,
        tenant_id=org_id,
        owner_group_id=group.id,
        name="Active Recent Export",
        schedule="hourly",
    )

    now = datetime.now(UTC)
    stale_run = FakeSyncRunRecord(
        id=uuid4(),
        tenant_id=org_id,
        connector_id=stale_conn.id,
        status=SyncRunStatus.RUNNING.value,
        started_at=now - timedelta(minutes=25),
        cursor={"export_uuid": "exp-999", "processed_chunks": [1, 2]},
    )
    fresh_run = FakeSyncRunRecord(
        id=uuid4(),
        tenant_id=org_id,
        connector_id=fresh_conn.id,
        status=SyncRunStatus.RUNNING.value,
        started_at=now - timedelta(seconds=60),
        cursor={"export_uuid": "exp-1000"},
    )
    store.sync_runs[stale_run.id] = stale_run
    store.sync_runs[fresh_run.id] = fresh_run

    job_secret = test_settings.internal_job_secret.get_secret_value()
    body = b"{}"
    resp = await client.post(
        "/internal/jobs/run", content=body, headers=_signed_headers(body, secret=job_secret)
    )
    assert resp.status_code == 200
    data = resp.json()

    assert len(data["reaped_runs"]) == 1
    reaped = data["reaped_runs"][0]
    assert reaped["sync_run_id"] == str(stale_run.id)
    assert reaped["connector_id"] == str(stale_conn.id)
    assert reaped["preserved_cursor"] is True
    assert reaped["consecutive_failures"] == 1
    assert reaped["alert_raised"] is True
    assert reaped["next_retry_at"] is not None

    # Stale run marked failed with cursor preserved; fresh running run untouched
    assert store.sync_runs[stale_run.id].status == SyncRunStatus.FAILED.value
    assert store.sync_runs[stale_run.id].cursor == {
        "export_uuid": "exp-999",
        "processed_chunks": [1, 2],
    }
    assert store.sync_runs[fresh_run.id].status == SyncRunStatus.RUNNING.value

    # Audit events logged and tenant admin alert created
    audit_actions = [entry.action for entry in store.audit_logs]
    assert "connector.sync_reaped" in audit_actions
    assert "connector.failure_alert_sent" in audit_actions

    alerts_resp = await client.get(
        "/api/v1/connectors/alerts",
        headers=_bearer_for(admin, test_settings),
    )
    assert alerts_resp.status_code == 200
    alerts_data = alerts_resp.json()
    assert alerts_data["open_count"] == 1
    assert alerts_data["items"][0]["alert_type"] == ConnectorAlertType.STUCK_RUN.value
    assert admin.email in alerts_data["items"][0]["notified_emails"]


@pytest.mark.asyncio
async def test_exponential_backoff_repeated_failure_alerts_tenant_isolation_and_auto_resolve(
    client: AsyncClient,
    store: InMemoryStore,
    org_id: UUID,
    other_org_id: UUID,
    test_settings: Settings,
) -> None:
    # Verify backoff formula progression (15m -> 30m -> 60m -> ... -> 24h cap)
    assert compute_backoff_delay(1, base_minutes=15, max_hours=24) == timedelta(minutes=15)
    assert compute_backoff_delay(2, base_minutes=15, max_hours=24) == timedelta(minutes=30)
    assert compute_backoff_delay(3, base_minutes=15, max_hours=24) == timedelta(minutes=60)
    assert compute_backoff_delay(12, base_minutes=15, max_hours=24) == timedelta(hours=24)

    group_a = seed_group(store, tenant_id=org_id, name="AppSec")
    group_b = seed_group(store, tenant_id=other_org_id, name="OtherSec")
    admin_a = seed_user(
        store,
        tenant_id=org_id,
        email="admin-a@alpha.example",
        role=Role.TENANT_ADMIN,
        group_ids=[group_a.id],
    )
    auditor_a = seed_user(
        store,
        tenant_id=org_id,
        email="auditor-a@alpha.example",
        role=Role.AUDITOR,
        group_ids=[group_a.id],
    )
    admin_b = seed_user(
        store,
        tenant_id=other_org_id,
        email="admin-b@beta.example",
        role=Role.TENANT_ADMIN,
        group_ids=[group_b.id],
    )

    failing_conn = _seed_connector(
        store,
        test_settings,
        tenant_id=org_id,
        owner_group_id=group_a.id,
        name="Failing Vendor API",
        schedule="every_15m",
        config={"fail_mode": "always_fail"},
    )

    scheduler = SchedulerService(
        settings=test_settings,
        session_provider=FakeSchedulerSessionProvider(
            store=store,
            iam_repo=FakeIamRepository(store),
            audit_repo=FakeAuditRepository(store),
            settings=test_settings,
        ),
    )

    t0 = datetime(2026, 6, 1, 12, 0, 0, tzinfo=UTC)

    # Failure 1 at t0 -> backoff 15m, no repeated_failure alert yet (threshold = 3)
    res1 = await scheduler.run_scheduled_tick(payload=InternalJobRunRequest(), now=t0)
    assert res1.processed[0].status == "failed"
    assert res1.processed[0].consecutive_failures == 1
    assert res1.processed[0].alert_raised is False
    assert failing_conn.next_retry_at == t0 + timedelta(minutes=15)

    # Tick at t0 + 5m -> skipped because connector is in backoff window
    res_backoff = await scheduler.run_scheduled_tick(
        payload=InternalJobRunRequest(),
        now=t0 + timedelta(minutes=5),
    )
    assert res_backoff.processed == []

    # Failure 2 at t0 + 16m -> backoff 30m, still below threshold
    t2 = t0 + timedelta(minutes=16)
    res2 = await scheduler.run_scheduled_tick(payload=InternalJobRunRequest(), now=t2)
    assert res2.processed[0].consecutive_failures == 2
    assert res2.processed[0].alert_raised is False
    assert failing_conn.next_retry_at == t2 + timedelta(minutes=30)

    # Failure 3 at t2 + 31m -> backoff 60m AND repeated_failure alert raised for tenant admins!
    t3 = t2 + timedelta(minutes=31)
    res3 = await scheduler.run_scheduled_tick(payload=InternalJobRunRequest(), now=t3)
    assert res3.processed[0].consecutive_failures == 3
    assert res3.processed[0].alert_raised is True
    assert res3.alerts_raised == 1
    assert failing_conn.next_retry_at == t3 + timedelta(minutes=60)

    # Tenant A admin sees the alert; Tenant B admin sees 0 alerts (strict tenant isolation)
    resp_a = await client.get(
        "/api/v1/connectors/alerts",
        headers=_bearer_for(admin_a, test_settings),
    )
    assert resp_a.status_code == 200
    assert resp_a.json()["open_count"] == 1
    alert_id = resp_a.json()["items"][0]["id"]
    assert admin_a.email in resp_a.json()["items"][0]["notified_emails"]

    resp_b = await client.get(
        "/api/v1/connectors/alerts",
        headers=_bearer_for(admin_b, test_settings),
    )
    assert resp_b.status_code == 200
    assert resp_b.json()["total"] == 0

    # Auditor cannot acknowledge (403); tenant admin can acknowledge (200)
    ack_forbidden = await client.post(
        f"/api/v1/connectors/alerts/{alert_id}/acknowledge",
        headers=_bearer_for(auditor_a, test_settings),
    )
    assert ack_forbidden.status_code == 403

    ack_ok = await client.post(
        f"/api/v1/connectors/alerts/{alert_id}/acknowledge",
        headers=_bearer_for(admin_a, test_settings),
    )
    assert ack_ok.status_code == 200
    assert ack_ok.json()["status"] == ConnectorAlertStatus.ACKNOWLEDGED.value

    # Vendor recovers -> after backoff elapses, clean completion resets failures & auto-resolves alert
    failing_conn.config = {}
    t4 = t3 + timedelta(minutes=61)
    res4 = await scheduler.run_scheduled_tick(payload=InternalJobRunRequest(), now=t4)
    assert res4.processed[0].status == "completed"
    assert failing_conn.consecutive_failures == 0
    assert failing_conn.next_retry_at is None

    resolved_resp = await client.get(
        "/api/v1/connectors/alerts?status=resolved",
        headers=_bearer_for(admin_a, test_settings),
    )
    assert resolved_resp.status_code == 200
    assert resolved_resp.json()["open_count"] == 0
    assert resolved_resp.json()["total"] == 1
    assert resolved_resp.json()["items"][0]["status"] == ConnectorAlertStatus.RESOLVED.value
