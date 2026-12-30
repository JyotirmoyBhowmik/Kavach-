"""HTTP/API integration tests for tenant, org, user, agent, API key, and connector lifecycle routes."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from uuid import UUID, uuid4

from fastapi import FastAPI
from httpx import AsyncClient

from app.api.agents_admin import get_agent_admin_service, get_agent_operations_service
from app.api.agents_lifecycle import _get_admin_service, _get_ops_service
from app.api.assets import get_asset_service
from app.api.platform import get_platform_console_service
from app.api.tenants import get_platform_tenant_service, get_tenant_service
from app.core.config import Settings
from app.core.crypto import hash_password
from app.core.security import Role, get_acting_session_verifier
from app.models.agent import AgentStatus
from app.models.connector import ConnectorStatus
from app.services.agent_admin_service import AgentAdminService
from app.services.agent_operations_service import AgentOperationsService
from app.services.asset_service import AssetService
from app.services.platform_console_service import PlatformConsoleService
from app.services.tenant_service import TenantService
from app.tests.conftest import (
    FakeAuditRepository,
    FakeConnectorRecord,
    FakeEnrichmentRepository,
    FakeIamRepository,
    FakeTenantRepository,
    InMemoryStore,
    auth_headers_for,
    seed_asset,
    seed_domain,
    seed_group,
    seed_tenant,
    seed_user,
)
from app.tests.test_platform_act_as_unit import FakePlatformRepository


class _LifecyclePlatformRepo(FakePlatformRepository):
    def __init__(self, store: InMemoryStore) -> None:
        super().__init__(store)
        self.recent_exports: set[UUID] = set()

    async def get_tenant_by_slug_active(self, slug: str):
        for t in self._store.tenants.values():
            if t.slug == slug and getattr(t, "deleted_at", None) is None:
                return t
        return None

    async def has_recent_tenant_export(self, tenant_id: UUID, *, now: datetime | None = None):
        return (
            tenant_id in self.recent_exports,
            (now or datetime.now(UTC)) if tenant_id in self.recent_exports else None,
        )

    async def get_tenant_health_snapshot(self, tenant_id: UUID, *, now: datetime | None = None):
        users = [u for u in self._store.users.values() if u.tenant_id == tenant_id]
        active_users = [u for u in users if u.is_active]
        mfa_users = [u for u in active_users if u.mfa_enabled]
        return {
            "total_users": len(users),
            "active_users": len(active_users),
            "mfa_enrolled_users": len(mfa_users),
            "mfa_coverage_percent": (
                int(round(100 * len(mfa_users) / len(active_users))) if active_users else 0
            ),
            "total_assets": sum(
                1
                for a in self._store.assets.values()
                if a.tenant_id == tenant_id and a.deleted_at is None
            ),
            "active_agents": 0,
            "offline_agents": 0,
            "revoked_agents": 0,
            "connectors_total": sum(
                1 for c in self._store.connectors.values() if c.tenant_id == tenant_id
            ),
            "connectors_error": 0,
            "open_findings": 0,
            "critical_high_findings": 0,
            "kev_findings": 0,
            "last_agent_checkin_at": None,
            "last_connector_sync_at": None,
            "last_export_at": None,
            "has_recent_export": tenant_id in self.recent_exports,
        }


class _InMemoryAgentRepo:
    def __init__(self, store: InMemoryStore) -> None:
        self._store = store
        self.agents: dict[UUID, SimpleNamespace] = {}

    async def get_by_id(self, *, tenant_id: UUID, agent_id: UUID):
        ag = self.agents.get(agent_id)
        return ag if ag is not None and ag.tenant_id == tenant_id else None

    async def get_agent_by_id(self, *, tenant_id: UUID, agent_id: UUID):
        return await self.get_by_id(tenant_id=tenant_id, agent_id=agent_id)

    async def save_agent(self, agent):
        self.agents[agent.id] = agent
        return agent

    async def list_non_decommissioned_agents_for_asset(self, *, tenant_id: UUID, asset_id: UUID):
        return [
            a
            for a in self.agents.values()
            if a.tenant_id == tenant_id
            and a.asset_id == asset_id
            and a.status not in (AgentStatus.DECOMMISSIONED.value, AgentStatus.SUPERSEDED.value)
        ]

    async def list_non_decommissioned_asset_ids(self, *, tenant_id: UUID, asset_ids: list[UUID]):
        wanted = set(asset_ids)
        return {
            a.asset_id
            for a in self.agents.values()
            if a.tenant_id == tenant_id
            and a.asset_id in wanted
            and a.status not in (AgentStatus.DECOMMISSIONED.value, AgentStatus.SUPERSEDED.value)
        }


def _wire_lifecycle_deps(
    app: FastAPI, store: InMemoryStore, settings: Settings
) -> tuple[_LifecyclePlatformRepo, _InMemoryAgentRepo]:
    plat_repo = _LifecyclePlatformRepo(store)
    tenant_repo = FakeTenantRepository(store)
    iam_repo = FakeIamRepository(store)
    audit_repo = FakeAuditRepository(store)
    agent_repo = _InMemoryAgentRepo(store)

    p_svc = PlatformConsoleService(platform_repo=plat_repo, audit_repo=audit_repo, settings=settings)  # type: ignore[arg-type]
    t_svc = TenantService(
        tenant_repo=tenant_repo,  # type: ignore[arg-type]
        iam_repo=iam_repo,  # type: ignore[arg-type]
        audit_repo=audit_repo,  # type: ignore[arg-type]
        settings=settings,
        platform_repo=plat_repo,  # type: ignore[arg-type]
    )
    a_svc = AgentAdminService(agent_repo=agent_repo, iam_repo=iam_repo, audit_repo=audit_repo, settings=settings)  # type: ignore[arg-type]
    ops_svc = AgentOperationsService(ops_repo=SimpleNamespace(), agent_repo=agent_repo, iam_repo=iam_repo, audit_repo=audit_repo, settings=settings)  # type: ignore[arg-type]
    asset_svc = AssetService(
        asset_repo=app.dependency_overrides[get_asset_service]()._asset_repo,
        iam_repo=iam_repo,  # type: ignore[arg-type]
        audit_repo=audit_repo,  # type: ignore[arg-type]
        enrichment_repo=FakeEnrichmentRepository(store),
        agent_repo=agent_repo,  # type: ignore[arg-type]
    )

    async def _verify_acting(
        session_id: UUID, actor_user_id: UUID, target_tenant_id: UUID, token_read_only: bool
    ):
        rec = plat_repo.acting_sessions.get(session_id)
        if rec is None or rec.ended_at is not None or rec.expires_at <= datetime.now(UTC):
            return False, True
        if rec.actor_user_id != actor_user_id or rec.target_tenant_id != target_tenant_id:
            return False, True
        return True, bool(rec.read_only)

    app.dependency_overrides[get_platform_console_service] = lambda: p_svc
    app.dependency_overrides[get_tenant_service] = lambda: t_svc
    app.dependency_overrides[get_platform_tenant_service] = lambda: t_svc
    app.dependency_overrides[get_agent_admin_service] = lambda: a_svc
    app.dependency_overrides[_get_admin_service] = lambda: a_svc
    app.dependency_overrides[get_agent_operations_service] = lambda: ops_svc
    app.dependency_overrides[_get_ops_service] = lambda: ops_svc
    app.dependency_overrides[get_asset_service] = lambda: asset_svc
    app.dependency_overrides[get_acting_session_verifier] = lambda: _verify_acting
    return plat_repo, agent_repo


async def test_tenant_lifecycle_first_admin_and_health_endpoints(
    app: FastAPI, client: AsyncClient, store: InMemoryStore, test_settings: Settings
) -> None:
    plat_repo, _ = _wire_lifecycle_deps(app, store, test_settings)
    home_t = seed_tenant(store, name="Home", slug="home-lc")
    cust_t = seed_tenant(store, name="Cust", slug="cust-lc")
    cust_t.status = "active"  # type: ignore[attr-defined]
    p_admin = seed_user(
        store,
        tenant_id=home_t.id,
        role=Role.PLATFORM_ADMIN,
        email="admin@jyotirmoyb.com",
        mfa_enabled=True,
    )
    analyst = seed_user(
        store,
        tenant_id=cust_t.id,
        role=Role.ANALYST,
        email="analyst@cust-lc.test",
        mfa_enabled=True,
    )
    p_hdrs = auth_headers_for(p_admin, test_settings, mfa_verified=True)
    a_hdrs = auth_headers_for(analyst, test_settings, mfa_verified=True)

    # Non-platform roles forbidden on tenant management & health routes
    assert (
        await client.patch(f"/api/v1/tenants/{cust_t.id}", headers=a_hdrs, json={"name": "Nope"})
    ).status_code == 403
    assert (
        await client.get(f"/api/v1/platform/tenants/{cust_t.id}/health", headers=a_hdrs)
    ).status_code == 403
    assert (
        await client.post(
            f"/api/v1/tenants/{cust_t.id}/first-admin",
            headers=a_hdrs,
            json={
                "email": "boss@cust.example.com",
                "full_name": "Boss",
                "password": "VeryStrongPassword!99",
            },
        )
    ).status_code == 403

    # Platform admin updates tenant metadata & inspects health
    upd = await client.patch(
        f"/api/v1/tenants/{cust_t.id}",
        headers=p_hdrs,
        json={"name": "Cust Renamed", "slug": "cust-renamed"},
    )
    assert upd.status_code == 200 and upd.json()["slug"] == "cust-renamed"
    health = await client.get(f"/api/v1/platform/tenants/{cust_t.id}/health", headers=p_hdrs)
    assert health.status_code == 200 and health.json()["has_recent_export"] is False

    # Soft delete fails without recent export (409), succeeds after export is present, restores cleanly
    blocked = await client.request(
        "DELETE",
        f"/api/v1/tenants/{cust_t.id}",
        headers=p_hdrs,
        json={"reason": "Customer churned"},
    )
    assert blocked.status_code == 409
    plat_repo.recent_exports.add(cust_t.id)
    deleted = await client.request(
        "DELETE", f"/api/v1/tenants/{cust_t.id}", headers=p_hdrs, json={"reason": "Export archived"}
    )
    assert deleted.status_code == 200 and deleted.json()["status"] == "pending_delete"
    restored = await client.post(
        f"/api/v1/tenants/{cust_t.id}/restore", headers=p_hdrs, json={"reason": "Renewed"}
    )
    assert restored.status_code == 200 and restored.json()["status"] == "active"

    # First tenant admin bootstrap succeeds once then conflicts (409)
    fa = await client.post(
        f"/api/v1/tenants/{cust_t.id}/first-admin",
        headers=p_hdrs,
        json={
            "email": "first@cust-renamed.example.com",
            "full_name": "First Admin",
            "password": "VeryStrongPassword!99",
        },
    )
    assert fa.status_code == 201 and fa.json()["email"] == "first@cust-renamed.example.com"
    fa2 = await client.post(
        f"/api/v1/tenants/{cust_t.id}/first-admin",
        headers=p_hdrs,
        json={
            "email": "second@cust-renamed.example.com",
            "full_name": "Second Admin",
            "password": "VeryStrongPassword!99",
        },
    )
    assert fa2.status_code == 409


async def test_user_agent_asset_apikey_and_connector_lifecycle_and_cross_tenant_isolation(
    app: FastAPI, client: AsyncClient, store: InMemoryStore, test_settings: Settings
) -> None:
    _, agent_repo = _wire_lifecycle_deps(app, store, test_settings)
    tid_a = seed_tenant(store, name="Tenant A", slug="ta-lc").id
    tid_b = seed_tenant(store, name="Tenant B", slug="tb-lc").id
    dom_a = seed_domain(store, tenant_id=tid_a, name="Dom A", slug="dom-a")
    dom_b = seed_domain(store, tenant_id=tid_b, name="Dom B", slug="dom-b")
    grp_a1 = seed_group(store, tenant_id=tid_a, domain_id=dom_a.id, name="G1", slug="g1")
    grp_a2 = seed_group(store, tenant_id=tid_a, domain_id=dom_a.id, name="G2", slug="g2")
    grp_b = seed_group(store, tenant_id=tid_b, domain_id=dom_b.id, name="GB", slug="gb")

    ta_a = seed_user(
        store,
        tenant_id=tid_a,
        role=Role.TENANT_ADMIN,
        email="ta@a.example.com",
        mfa_enabled=True,
        group_ids=(grp_a1.id,),
    )
    target_u = seed_user(
        store,
        tenant_id=tid_a,
        role=Role.ANALYST,
        email="u@a.example.com",
        password_hash=hash_password("StrongPass!123"),
        mfa_enabled=True,
        group_ids=(grp_a1.id,),
    )
    ta_b = seed_user(
        store,
        tenant_id=tid_b,
        role=Role.TENANT_ADMIN,
        email="ta@b.example.com",
        mfa_enabled=True,
        group_ids=(grp_b.id,),
    )
    hdr_a = auth_headers_for(ta_a, test_settings, mfa_verified=True)
    hdr_u = auth_headers_for(target_u, test_settings, mfa_verified=True)
    hdr_b = auth_headers_for(ta_b, test_settings, mfa_verified=True)

    # User lifecycle: non-admin 403, cross-tenant 404, valid admin mutations 200
    assert (
        await client.patch(
            f"/api/v1/users/{target_u.id}", headers=hdr_u, json={"full_name": "Self"}
        )
    ).status_code == 403
    assert (
        await client.patch(
            f"/api/v1/users/{target_u.id}", headers=hdr_b, json={"full_name": "Cross"}
        )
    ).status_code == 404
    assert (
        await client.patch(
            f"/api/v1/users/{target_u.id}", headers=hdr_a, json={"full_name": "Analyst Updated"}
        )
    ).status_code == 200
    assert (
        await client.post(f"/api/v1/users/{target_u.id}/mfa/reset", headers=hdr_a)
    ).status_code == 200
    assert (
        await client.post(f"/api/v1/users/{target_u.id}/force-password-reset", headers=hdr_a)
    ).status_code == 200
    assert (
        await client.post(f"/api/v1/users/{target_u.id}/sessions/revoke", headers=hdr_a)
    ).status_code == 200
    grp_res = await client.put(
        f"/api/v1/users/{target_u.id}/groups",
        headers=hdr_a,
        json={"group_ids": [str(grp_a2.id)], "role": "analyst"},
    )
    assert grp_res.status_code == 200 and str(grp_a2.id) in grp_res.json()["group_ids"]

    # Asset deletion blocked while agent is active, allowed after agent decommission; bulk move works
    asset_a = seed_asset(store, tenant_id=tid_a, owner_group_id=grp_a1.id, name="web-01")
    ag_id = uuid4()
    agent_repo.agents[ag_id] = SimpleNamespace(
        id=ag_id,
        tenant_id=tid_a,
        owner_group_id=grp_a1.id,
        asset_id=asset_a.id,
        hostname="web-01",
        platform="linux",
        arch="amd64",
        agent_version="1.2.0",
        version="1.2.0",
        os_family="linux",
        os_name="Ubuntu",
        os_version="24.04",
        os_arch="amd64",
        kernel_release="6.8.0",
        uptime_seconds=120,
        health_status="healthy",
        last_inventory_sequence=1,
        collector_errors=[],
        last_state_digest_sha256=None,
        update_status=None,
        update_reported_at=None,
        status=AgentStatus.ACTIVE.value,
        config={},
        config_version=1,
        credential_fingerprint="fp-1",
        previous_credential_fingerprint=None,
        credential_grace_until=None,
        credential_expires_at=datetime.now(UTC) + timedelta(days=30),
        pop_public_key_jwk=None,
        enrolled_at=datetime.now(UTC),
        created_at=datetime.now(UTC),
        updated_at=datetime.now(UTC),
        last_seen=datetime.now(UTC),
        last_heartbeat_at=datetime.now(UTC),
        last_inventory_at=None,
        last_ip="10.0.0.1",
        offline_alerted_at=None,
        revoked_at=None,
        revoked_reason=None,
        revoked_by_user_id=None,
    )
    assert (await client.delete(f"/api/v1/assets/{asset_a.id}", headers=hdr_a)).status_code == 409
    assert (await client.delete(f"/api/v1/assets/{asset_a.id}", headers=hdr_b)).status_code == 404
    bulk_mv = await client.post(
        "/api/v1/agents/bulk",
        headers=hdr_a,
        json={"agent_ids": [str(ag_id)], "action": "move_group", "owner_group_id": str(grp_a2.id)},
    )
    assert bulk_mv.status_code == 200 and bulk_mv.json()["processed_count"] == 1
    dec = await client.post(
        f"/api/v1/agents/{ag_id}/decommission", headers=hdr_a, json={"reason": "Host retired"}
    )
    assert dec.status_code == 200 and dec.json()["status"] == "decommissioned"
    assert (await client.delete(f"/api/v1/assets/{asset_a.id}", headers=hdr_a)).status_code == 200

    # API key edit/revoke + Connector credential rotation (incl. cross-tenant isolation)
    k_create = await client.post(
        "/api/v1/integrations/api-keys",
        headers=hdr_a,
        json={
            "name": "ci-bot",
            "role": "analyst",
            "scopes": ["findings:read"],
            "expires_in_days": 30,
        },
    )
    assert k_create.status_code == 201
    key_id = k_create.json()["api_key"]["id"]
    assert (
        await client.patch(
            f"/api/v1/integrations/api-keys/{key_id}", headers=hdr_b, json={"name": "hijack"}
        )
    ).status_code == 404
    k_upd = await client.patch(
        f"/api/v1/integrations/api-keys/{key_id}",
        headers=hdr_a,
        json={"name": "ci-bot-v2", "scopes": ["findings:read", "reports:read"]},
    )
    assert k_upd.status_code == 200 and k_upd.json()["scopes"] == ["findings:read", "reports:read"]

    conn_id = uuid4()
    store.connectors[conn_id] = FakeConnectorRecord(
        id=conn_id,
        tenant_id=tid_a,
        owner_group_id=grp_a1.id,
        type="generic",
        name="Gen",
        config={
            "mode": "rest_pull",
            "allowed_hosts": ["api.example.com"],
            "base_url": "https://api.example.com",
            "endpoint_path": "/vulns",
            "mapping": {
                "records_path": "$",
                "field_mapping": {
                    "source_finding_id": "$.finding_id",
                    "title": "$.title",
                    "severity": "$.severity",
                    "asset_name": "$.host",
                },
            },
        },
        credentials_encrypted="enc",
        credentials_key_id="k1",
        status=ConnectorStatus.ERROR.value,
        last_error="401 unauthorized",
        consecutive_failures=2,
    )
    assert (
        await client.post(
            f"/api/v1/connectors/{conn_id}/rotate-credentials",
            headers=hdr_b,
            json={"credentials": {"bearer_token": "secret"}},
        )
    ).status_code == 404
    rot = await client.post(
        f"/api/v1/connectors/{conn_id}/rotate-credentials",
        headers=hdr_a,
        json={
            "credentials": {"bearer_token": "new-secret-token-value"},
            "clear_last_error": True,
        },
    )
    assert (
        rot.status_code == 200
        and rot.json()["status"] == "active"
        and rot.json()["last_error"] is None
    )
