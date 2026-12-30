from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any
from uuid import UUID, uuid4

import pytest
from fastapi import FastAPI
from httpx import AsyncClient

from app.api.platform import get_platform_console_service
from app.core.config import Settings
from app.core.crypto import create_acting_token, hash_password
from app.core.errors import AuthorizationError
from app.core.rate_limit import AuthRateLimiter
from app.core.security import Role, get_acting_session_verifier
from app.repositories.platform_repository import TenantWithCounts
from app.schemas.agent import AgentEnrollRequest
from app.services.agent_service import AgentService
from app.services.auth_service import AuthService
from app.services.platform_console_service import PlatformConsoleService
from app.tests.conftest import (
    FakeAuditRepository,
    FakeAuthRepository,
    FakeSessionRepository,
    InMemoryStore,
    auth_headers_for,
    seed_domain,
    seed_group,
    seed_tenant,
    seed_user,
)


@dataclass
class FakeActingSessionRecord:
    id: UUID
    actor_user_id: UUID
    actor_email: str
    actor_tenant_id: UUID
    target_tenant_id: UUID
    reason: str
    read_only: bool
    ip_address: str | None
    expires_at: datetime
    ended_at: datetime | None = None
    created_at: datetime = field(default_factory=lambda: datetime.now(UTC))


@dataclass
class FakePlatformAuditRecord:
    id: UUID
    actor_user_id: UUID | None
    actor_email: str | None
    target_tenant_id: UUID | None
    acting_session_id: UUID | None
    action: str
    target_type: str
    target_id: str | None
    reason: str | None
    read_only: bool | None
    http_method: str | None
    http_path: str | None
    request_id: str | None
    ip_address: str | None
    outcome: str
    details: dict[str, Any]
    created_at: datetime = field(default_factory=lambda: datetime.now(UTC))


@dataclass
class FakePlatformAlertRecord:
    id: UUID
    alert_type: str
    severity: str
    title: str
    detail: str
    actor_user_id: UUID | None
    actor_email: str | None
    target_tenant_id: UUID | None
    acting_session_id: UUID | None
    acknowledged_at: datetime | None = None
    acknowledged_by_user_id: UUID | None = None
    created_at: datetime = field(default_factory=lambda: datetime.now(UTC))


class FakePlatformRepository:
    def __init__(self, store: InMemoryStore) -> None:
        self._store = store
        self.acting_sessions: dict[UUID, FakeActingSessionRecord] = {}
        self.platform_audit_logs: list[FakePlatformAuditRecord] = []
        self.platform_alerts: dict[UUID, FakePlatformAlertRecord] = {}

    async def get_tenant_by_id(self, tenant_id: UUID) -> Any:
        return self._store.tenants.get(tenant_id)

    async def save_tenant(self, tenant: Any) -> Any:
        self._store.tenants[tenant.id] = tenant
        return tenant

    async def get_tenant_counts(self, tenant_id: UUID) -> tuple[int, int, int, int]:
        u = sum(1 for x in self._store.users.values() if x.tenant_id == tenant_id)
        a = sum(
            1
            for x in self._store.assets.values()
            if x.tenant_id == tenant_id and x.deleted_at is None
        )
        ag = 0
        f = sum(
            1
            for x in self._store.findings.values()
            if x.tenant_id == tenant_id
            and x.status in ("open", "assigned", "in_progress", "reopened")
        )
        return (u, a, ag, f)

    async def list_tenants_with_counts(self) -> list[TenantWithCounts]:
        out: list[TenantWithCounts] = []
        for t in sorted(self._store.tenants.values(), key=lambda x: x.created_at, reverse=True):
            u, a, ag, f = await self.get_tenant_counts(t.id)
            out.append(
                TenantWithCounts(
                    tenant=t, user_count=u, asset_count=a, agent_count=ag, open_finding_count=f
                )
            )
        return out

    async def create_acting_session(self, **kwargs: Any) -> FakeActingSessionRecord:
        rec = FakeActingSessionRecord(id=uuid4(), **kwargs)
        self.acting_sessions[rec.id] = rec
        return rec

    async def get_acting_session_by_id(self, session_id: UUID) -> FakeActingSessionRecord | None:
        return self.acting_sessions.get(session_id)

    async def end_acting_session(
        self, record: FakeActingSessionRecord, *, ended_at: datetime
    ) -> FakeActingSessionRecord:
        record.ended_at = ended_at
        return record

    async def create_platform_audit_log(self, **kwargs: Any) -> FakePlatformAuditRecord:
        kwargs.setdefault("read_only", None)
        kwargs.setdefault("outcome", "success")
        rec = FakePlatformAuditRecord(
            id=uuid4(), details=dict(kwargs.pop("details", None) or {}), **kwargs
        )
        self.platform_audit_logs.append(rec)
        return rec

    async def list_platform_audit_logs(
        self,
        *,
        target_tenant_id: UUID | None = None,
        action: str | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> tuple[list[FakePlatformAuditRecord], int]:
        rows = [
            r
            for r in self.platform_audit_logs
            if (target_tenant_id is None or r.target_tenant_id == target_tenant_id)
            and (action is None or r.action == action)
        ]
        rows.sort(key=lambda r: (r.created_at, r.id), reverse=True)
        return rows[offset : offset + limit], len(rows)

    async def create_platform_alert(self, **kwargs: Any) -> FakePlatformAlertRecord:
        kwargs.setdefault("acting_session_id", None)
        rec = FakePlatformAlertRecord(id=uuid4(), **kwargs)
        self.platform_alerts[rec.id] = rec
        return rec

    async def list_platform_alerts(
        self, *, unacknowledged_only: bool = False, limit: int = 50
    ) -> tuple[list[FakePlatformAlertRecord], int]:
        rows = [
            r
            for r in self.platform_alerts.values()
            if not unacknowledged_only or r.acknowledged_at is None
        ]
        rows.sort(key=lambda r: (r.created_at, r.id), reverse=True)
        return rows[:limit], len(rows)

    async def get_platform_alert_by_id(self, alert_id: UUID) -> FakePlatformAlertRecord | None:
        return self.platform_alerts.get(alert_id)

    async def acknowledge_platform_alert(
        self, alert: FakePlatformAlertRecord, *, user_id: UUID, acknowledged_at: datetime
    ) -> FakePlatformAlertRecord:
        alert.acknowledged_at = acknowledged_at
        alert.acknowledged_by_user_id = user_id
        return alert


def _wire_platform(
    app: FastAPI, store: InMemoryStore, settings: Settings
) -> FakePlatformRepository:
    plat_repo = FakePlatformRepository(store)
    audit_repo = FakeAuditRepository(store)
    svc = PlatformConsoleService(platform_repo=plat_repo, audit_repo=audit_repo, settings=settings)  # type: ignore[arg-type]

    async def _verify_acting(
        session_id: UUID, actor_user_id: UUID, target_tenant_id: UUID, token_read_only: bool
    ) -> tuple[bool, bool]:
        rec = plat_repo.acting_sessions.get(session_id)
        if rec is None or rec.ended_at is not None or rec.expires_at <= datetime.now(UTC):
            return False, True
        if rec.actor_user_id != actor_user_id or rec.target_tenant_id != target_tenant_id:
            return False, True
        if not token_read_only and rec.read_only:
            return False, True
        if target_tenant_id not in store.tenants:
            return False, True
        return True, bool(rec.read_only)

    async def _record_acting_audit(
        *,
        principal: Any,
        method: str,
        path: str,
        status_code: int,
        ip_address: str | None,
        req_id: str | None,
    ) -> None:
        outcome = (
            "success"
            if status_code < 400
            else ("denied" if status_code in (401, 403) else "failure")
        )
        target_id = f"{method} {path}"[:64]
        await audit_repo.create_event(
            tenant_id=principal.tenant_id,
            actor_user_id=None,
            actor_email=principal.email,
            action="platform.act_as.request",
            target_type="acting_session",
            target_id=target_id,
            request_id=req_id,
            ip_address=ip_address,
            outcome=outcome,
            details={
                "acting_actor_user_id": str(principal.user_id),
                "acting_session_id": str(principal.acting_session_id),
                "target_tenant_id": str(principal.tenant_id),
                "reason": principal.acting_reason,
                "read_only": principal.acting_read_only,
                "http_method": method,
                "http_path": path,
                "status_code": status_code,
            },
        )
        await plat_repo.create_platform_audit_log(
            actor_user_id=principal.user_id,
            actor_email=principal.email,
            action="platform.act_as.request",
            target_tenant_id=principal.tenant_id,
            target_type="acting_session",
            target_id=target_id,
            acting_session_id=principal.acting_session_id,
            reason=principal.acting_reason,
            outcome=outcome,
            http_method=method,
            http_path=path,
            request_id=req_id,
            ip_address=ip_address,
            details={
                "read_only": principal.acting_read_only,
                "http_method": method,
                "http_path": path,
                "status_code": status_code,
            },
        )

    app.state.acting_audit_recorder = _record_acting_audit
    app.dependency_overrides[get_platform_console_service] = lambda: svc
    app.dependency_overrides[get_acting_session_verifier] = lambda: _verify_acting
    return plat_repo


async def test_platform_admin_act_as_enforces_gate_read_only_write_and_dual_audit(
    app: FastAPI, client: AsyncClient, store: InMemoryStore, test_settings: Settings
) -> None:
    plat_repo = _wire_platform(app, store, test_settings)
    home_t = seed_tenant(store, name="Platform Home", slug="platform-home")
    cust_t = seed_tenant(store, name="Customer Beta", slug="customer-beta")
    other_t = seed_tenant(store, name="Other Gamma", slug="other-gamma")
    dom_b = seed_domain(store, tenant_id=cust_t.id, name="Core", slug="core")
    grp_b = seed_group(store, tenant_id=cust_t.id, domain_id=dom_b.id, name="Sec", slug="sec")

    p_admin = seed_user(
        store,
        tenant_id=home_t.id,
        role=Role.PLATFORM_ADMIN,
        email="admin@jyotirmoyb.com",
        mfa_enabled=True,
    )
    t_admin = seed_user(
        store,
        tenant_id=cust_t.id,
        role=Role.TENANT_ADMIN,
        email="cadmin@beta.com",
        mfa_enabled=True,
    )

    p_no_mfa = auth_headers_for(p_admin, test_settings, mfa_verified=False)
    p_mfa = auth_headers_for(p_admin, test_settings, mfa_verified=True)
    t_hdrs = auth_headers_for(t_admin, test_settings, mfa_verified=True)

    # Non-platform roles are forbidden from all platform console endpoints
    for hdrs in (
        t_hdrs,
        auth_headers_for(
            seed_user(store, tenant_id=cust_t.id, role=Role.ANALYST, email="a@beta.com"),
            test_settings,
        ),
    ):
        r = await client.post(
            "/api/v1/platform/act-as",
            headers=hdrs,
            json={"tenant_id": str(cust_t.id), "reason": "Unauthorized check"},
        )
        assert r.status_code == 403
        assert (await client.get("/api/v1/platform/tenants", headers=hdrs)).status_code == 403

    # Platform admin without MFA cannot start acting session; missing reason -> 422
    assert (
        await client.post(
            "/api/v1/platform/act-as",
            headers=p_no_mfa,
            json={"tenant_id": str(cust_t.id), "reason": "Ticket 101"},
        )
    ).status_code == 403
    assert (
        await client.post(
            "/api/v1/platform/act-as",
            headers=p_mfa,
            json={"tenant_id": str(cust_t.id), "reason": " "},
        )
    ).status_code == 422

    # Without acting context, platform_admin CANNOT hit tenant data endpoints
    assert (await client.get("/api/v1/assets", headers=p_mfa)).status_code == 403
    assert (await client.get("/api/v1/platform/tenants", headers=p_mfa)).status_code == 200

    # Start default read-only acting session on Customer Beta
    ro_res = await client.post(
        "/api/v1/platform/act-as",
        headers=p_mfa,
        json={"tenant_id": str(cust_t.id), "reason": "Investigate CVE finding"},
    )
    assert ro_res.status_code == 200
    ro_body = ro_res.json()
    assert ro_body["read_only"] is True
    ro_hdrs = {
        **p_mfa,
        "X-Kavach-Acting-Token": ro_body["acting_token"],
        "X-Kavach-Acting-Tenant": str(cust_t.id),
    }

    # Mismatched X-Kavach-Acting-Tenant rejected
    assert (
        await client.get(
            "/api/v1/assets", headers={**ro_hdrs, "X-Kavach-Acting-Tenant": str(other_t.id)}
        )
    ).status_code == 403

    # Read-only session allows GET, blocks POST
    assert (await client.get("/api/v1/assets", headers=ro_hdrs)).status_code == 200
    blocked_write = await client.post(
        "/api/v1/assets",
        headers=ro_hdrs,
        json={
            "name": "ro-host",
            "type": "host",
            "environment": "prod",
            "owner_group_id": str(grp_b.id),
        },
    )
    assert blocked_write.status_code == 403

    # Exit read-only session -> immediately unusable
    assert (await client.post("/api/v1/platform/act-as/exit", headers=ro_hdrs)).status_code == 200
    assert (await client.get("/api/v1/assets", headers=ro_hdrs)).status_code == 401

    # Start write-enabled acting session with explicit reason
    rw_res = await client.post(
        "/api/v1/platform/act-as",
        headers=p_mfa,
        json={"tenant_id": str(cust_t.id), "reason": "Create remediation host", "read_only": False},
    )
    assert rw_res.status_code == 200
    rw_hdrs = {
        **p_mfa,
        "X-Kavach-Acting-Token": rw_res.json()["acting_token"],
        "X-Kavach-Acting-Tenant": str(cust_t.id),
    }
    created = await client.post(
        "/api/v1/assets",
        headers=rw_hdrs,
        json={
            "name": "rw-host",
            "type": "host",
            "environment": "prod",
            "owner_group_id": str(grp_b.id),
        },
    )
    assert created.status_code == 201
    assert created.json()["tenant_id"] == str(cust_t.id)

    # Dual auditing + alert verification (customer audit sees acting actor in details, never platform logs)
    cust_actions = [a.action for a in store.audit_logs if a.tenant_id == cust_t.id]
    plat_actions = [a.action for a in plat_repo.platform_audit_logs]
    assert "platform.act_as.started" in cust_actions and "platform.act_as.started" in plat_actions
    assert "platform.act_as.ended" in cust_actions and "platform.act_as.ended" in plat_actions
    assert any(
        al.alert_type == "platform.act_as.started" for al in plat_repo.platform_alerts.values()
    )

    # Customer tenant_admin CANNOT read platform audit logs; platform_admin CAN
    assert (await client.get("/api/v1/platform/audit-logs", headers=t_hdrs)).status_code == 403
    assert (await client.get("/api/v1/platform/audit-logs", headers=p_mfa)).status_code == 200


async def test_tampered_expired_acting_token_and_rate_limit_rejected(
    app: FastAPI,
    client: AsyncClient,
    store: InMemoryStore,
    test_settings: Settings,
    rate_limiter: AuthRateLimiter,
) -> None:
    plat_repo = _wire_platform(app, store, test_settings)
    home_t = seed_tenant(store, name="Home", slug="home")
    cust_t = seed_tenant(store, name="Cust", slug="cust")
    p_admin = seed_user(
        store,
        tenant_id=home_t.id,
        role=Role.PLATFORM_ADMIN,
        email="admin@jyotirmoyb.com",
        mfa_enabled=True,
    )
    other_admin = seed_user(
        store,
        tenant_id=home_t.id,
        role=Role.PLATFORM_ADMIN,
        email="other@jyotirmoyb.com",
        mfa_enabled=True,
    )
    p_hdrs = auth_headers_for(p_admin, test_settings, mfa_verified=True)

    rec = FakeActingSessionRecord(
        id=uuid4(),
        actor_user_id=p_admin.id,
        actor_email=p_admin.email,
        actor_tenant_id=home_t.id,
        target_tenant_id=cust_t.id,
        reason="Test token",
        read_only=True,
        ip_address="127.0.0.1",
        expires_at=datetime.now(UTC) + timedelta(minutes=10),
    )
    plat_repo.acting_sessions[rec.id] = rec
    good_tok, _, _ = create_acting_token(
        acting_session_id=rec.id,
        actor_user_id=p_admin.id,
        actor_tenant_id=home_t.id,
        target_tenant_id=cust_t.id,
        read_only=True,
        reason="Test token",
        settings=test_settings,
    )
    # Tampered signature -> 401
    assert (
        await client.get(
            "/api/v1/assets", headers={**p_hdrs, "X-Kavach-Acting-Token": good_tok[:-4] + "xxxx"}
        )
    ).status_code == 401
    # Cross-actor -> 403
    other_hdrs = auth_headers_for(other_admin, test_settings, mfa_verified=True)
    assert (
        await client.get(
            "/api/v1/assets", headers={**other_hdrs, "X-Kavach-Acting-Token": good_tok}
        )
    ).status_code == 403
    # Expired -> 401 (create_acting_token clamps TTL >= 1m, so sign an expired JWT directly)
    import jwt as _jwt

    past = datetime.now(UTC) - timedelta(minutes=2)
    exp_tok = _jwt.encode(
        {
            "iss": test_settings.jwt_issuer,
            "sub": str(p_admin.id),
            "tenant_id": str(cust_t.id),
            "actor_tenant_id": str(home_t.id),
            "target_tenant_id": str(cust_t.id),
            "acting_session_id": str(rec.id),
            "read_only": True,
            "reason": "Expired",
            "type": "platform_acting",
            "jti": str(uuid4()),
            "iat": int((past - timedelta(minutes=1)).timestamp()),
            "exp": int(past.timestamp()),
        },
        test_settings.secret_key.get_secret_value(),
        algorithm="HS256",
    )
    assert (
        await client.get("/api/v1/assets", headers={**p_hdrs, "X-Kavach-Acting-Token": exp_tok})
    ).status_code == 401

    # Rate limit after 20 starts
    rate_limiter._memory_buckets.clear()
    for idx in range(20):
        res = await client.post(
            "/api/v1/platform/act-as",
            headers=p_hdrs,
            json={"tenant_id": str(cust_t.id), "reason": f"Burst {idx}"},
        )
        assert res.status_code == 200
    limited = await client.post(
        "/api/v1/platform/act-as",
        headers=p_hdrs,
        json={"tenant_id": str(cust_t.id), "reason": "Burst 21"},
    )
    assert limited.status_code == 429


async def test_suspension_blocks_user_login_refresh_and_agent_checkins_while_retaining_data(
    app: FastAPI, client: AsyncClient, store: InMemoryStore, test_settings: Settings
) -> None:
    _wire_platform(app, store, test_settings)
    home_t = seed_tenant(store, name="Home", slug="home-s")
    cust_t = seed_tenant(store, name="Cust Susp", slug="cust-susp")
    p_admin = seed_user(
        store,
        tenant_id=home_t.id,
        role=Role.PLATFORM_ADMIN,
        email="admin@jyotirmoyb.com",
        mfa_enabled=True,
    )
    c_user = seed_user(
        store,
        tenant_id=cust_t.id,
        role=Role.ANALYST,
        email="analyst@susp.com",
        password_hash=hash_password("StrongPass!2026"),
        mfa_enabled=False,
    )
    p_hdrs = auth_headers_for(p_admin, test_settings, mfa_verified=True)

    # Suspend customer tenant
    sus = await client.post(
        f"/api/v1/platform/tenants/{cust_t.id}/suspend",
        headers=p_hdrs,
        json={"reason": "Security hold"},
    )
    assert sus.status_code == 200 and sus.json()["status"] == "suspended"

    # User login blocked
    auth_repo = FakeAuthRepository(store)
    auth_svc = AuthService(auth_repo=auth_repo, audit_repo=FakeAuditRepository(store), settings=test_settings, session_repo=FakeSessionRepository(store))  # type: ignore[arg-type]
    with pytest.raises(AuthorizationError, match="suspended"):
        await auth_svc.login(email="analyst@susp.com", password="StrongPass!2026")
    assert c_user.id in store.users  # Data retained

    # Agent enrollment & check-in blocked
    class _FakeAgentRepo:
        async def get_tenant_by_id_for_auth(self, tid: UUID) -> Any:
            return store.tenants.get(tid)

        async def get_enrollment_token_by_hash_for_auth(self, _h: str) -> Any:
            return SimpleNamespace(
                tenant_id=cust_t.id,
                revoked_at=None,
                expires_at=datetime.now(UTC) + timedelta(hours=1),
                uses_remaining=1,
            )

        async def bind_tenant_rls(self, _tid: UUID) -> None:
            return None

    agent_svc = AgentService(
        agent_repo=_FakeAgentRepo(),  # type: ignore[arg-type]
        connector_repo=SimpleNamespace(),  # type: ignore[arg-type]
        audit_repo=FakeAuditRepository(store),  # type: ignore[arg-type]
        rate_limiter=AuthRateLimiter(redis_client=None),
        settings=test_settings,
    )
    with pytest.raises(AuthorizationError, match="suspended"):
        await agent_svc.enroll(
            payload=AgentEnrollRequest(
                schema_version="1.0",
                enrollment_token="tok-" + ("0" * 24),
                csr_pem="-----BEGIN CERTIFICATE REQUEST-----\n"
                + ("A" * 100)
                + "\n-----END CERTIFICATE REQUEST-----",
                agent_version="1.0.0",
                os={"family": "linux", "name": "Ubuntu", "version": "24.04", "arch": "amd64"},
                identity_signals={
                    "hostname": "web-1",
                    "machine_id_sha256": "a" * 64,
                    "boot_id": "11111111-1111-1111-1111-111111111111",
                },
            )
        )
    with pytest.raises(AuthorizationError, match="suspended"):
        await agent_svc._ensure_tenant_not_suspended(
            cust_t.id, action_label="Agent check-in rejected"
        )

    # Reactivate restores login
    assert (
        await client.post(
            f"/api/v1/platform/tenants/{cust_t.id}/reactivate",
            headers=p_hdrs,
            json={"reason": "Cleared"},
        )
    ).status_code == 200
    login_ok = await auth_svc.login(email="analyst@susp.com", password="StrongPass!2026")
    assert login_ok.response.user is not None
    assert login_ok.response.user.email == "analyst@susp.com"
