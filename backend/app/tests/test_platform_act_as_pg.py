"""Real PostgreSQL 16 integration tests for platform_admin act-as RLS, dual audits, and suspension as kavach_app."""

from __future__ import annotations

import os
from datetime import UTC, datetime, timedelta
from uuid import UUID, uuid4

import asyncpg
import pytest

pytestmark = [
    pytest.mark.pg,
    pytest.mark.skipif(
        os.environ.get("RUN_PG_TESTS") != "1",
        reason="Requires live PostgreSQL 16 (set RUN_PG_TESTS=1).",
    ),
]


def _normalize_dsn(raw: str) -> str:
    return raw.replace("postgresql+asyncpg://", "postgresql://", 1)


async def _bind_rls(
    conn: asyncpg.Connection,
    *,
    tenant_id: UUID | None = None,
    bypass_rls: bool = False,
    auth_lookup: bool = False,
) -> None:
    await conn.execute(
        "SELECT set_config('app.tenant_id', $1, true), "
        "set_config('app.bypass_rls', $2, true), "
        "set_config('app.auth_lookup', $3, true)",
        str(tenant_id) if tenant_id is not None else "",
        "on" if bypass_rls else "off",
        "on" if auth_lookup else "off",
    )


@pytest.mark.asyncio
async def test_kavach_app_act_as_rls_dual_audit_and_suspension_pg() -> None:
    admin_dsn = _normalize_dsn(
        os.environ.get("MIGRATION_DATABASE_URL") or os.environ["DATABASE_URL"]
    )
    app_dsn = _normalize_dsn(os.environ.get("KAVACH_APP_DATABASE_URL") or admin_dsn)
    admin_conn = await asyncpg.connect(admin_dsn)
    app_conn: asyncpg.Connection | None = None

    home_tid, tid_a, tid_b = uuid4(), uuid4(), uuid4()
    dom_a, dom_b = uuid4(), uuid4()
    grp_a, grp_b = uuid4(), uuid4()
    p_uid, u_b = uuid4(), uuid4()
    asset_a, asset_b = uuid4(), uuid4()
    act_sess_id = uuid4()
    plat_audit_id = uuid4()
    plat_alert_id = uuid4()
    tenant_audit_id = uuid4()

    try:
        async with admin_conn.transaction():
            await _bind_rls(admin_conn, bypass_rls=True)
            role_plat = await admin_conn.fetchval(
                "SELECT id FROM roles WHERE name = 'platform_admin' LIMIT 1"
            )
            role_ta = await admin_conn.fetchval(
                "SELECT id FROM roles WHERE name = 'tenant_admin' LIMIT 1"
            )
            assert role_plat is not None and role_ta is not None

            for tid, name, slug in (
                (home_tid, "PG Home", f"pg-home-{home_tid.hex[:6]}"),
                (tid_a, "PG Tenant A", f"pg-a-{tid_a.hex[:6]}"),
                (tid_b, "PG Tenant B", f"pg-b-{tid_b.hex[:6]}"),
            ):
                await admin_conn.execute(
                    "INSERT INTO tenants (id, name, slug, is_active, status) VALUES ($1, $2, $3, true, 'active')",
                    tid,
                    name,
                    slug,
                )

            await admin_conn.execute(
                "INSERT INTO users (id, tenant_id, role_id, email, full_name, mfa_enabled) "
                "VALUES ($1, $2, $3, $4, 'Platform Admin', true)",
                p_uid,
                home_tid,
                role_plat,
                f"padmin-{home_tid.hex[:6]}@jyotirmoyb.com",
            )
            await admin_conn.execute(
                "INSERT INTO users (id, tenant_id, role_id, email, full_name) "
                "VALUES ($1, $2, $3, $4, 'Tenant B Admin')",
                u_b,
                tid_b,
                role_ta,
                f"admin-b-{tid_b.hex[:6]}@custb.com",
            )
            await admin_conn.execute(
                "INSERT INTO domains (id, tenant_id, name, slug) VALUES ($1, $2, 'Dom A', 'dom-a')",
                dom_a,
                tid_a,
            )
            await admin_conn.execute(
                "INSERT INTO domains (id, tenant_id, name, slug) VALUES ($1, $2, 'Dom B', 'dom-b')",
                dom_b,
                tid_b,
            )
            await admin_conn.execute(
                "INSERT INTO groups (id, tenant_id, domain_id, name, slug) VALUES ($1, $2, $3, 'Grp A', 'grp-a')",
                grp_a,
                tid_a,
                dom_a,
            )
            await admin_conn.execute(
                "INSERT INTO groups (id, tenant_id, domain_id, name, slug) VALUES ($1, $2, $3, 'Grp B', 'grp-b')",
                grp_b,
                tid_b,
                dom_b,
            )
            await admin_conn.execute(
                "INSERT INTO assets (id, tenant_id, owner_group_id, name, type, environment) VALUES ($1, $2, $3, 'asset-a', 'host', 'prod')",
                asset_a,
                tid_a,
                grp_a,
            )
            await admin_conn.execute(
                "INSERT INTO assets (id, tenant_id, owner_group_id, name, type, environment) VALUES ($1, $2, $3, 'asset-b', 'host', 'prod')",
                asset_b,
                tid_b,
                grp_b,
            )
            await admin_conn.execute(
                "INSERT INTO platform_acting_sessions (id, actor_user_id, actor_email, actor_tenant_id, target_tenant_id, reason, read_only, expires_at) "
                "VALUES ($1, $2, $3, $4, $5, 'PG verification', false, $6)",
                act_sess_id,
                p_uid,
                "admin@jyotirmoyb.com",
                home_tid,
                tid_b,
                datetime.now(UTC) + timedelta(minutes=30),
            )
            await admin_conn.execute(
                "INSERT INTO platform_audit_logs (id, actor_user_id, actor_email, target_tenant_id, acting_session_id, action, target_type, target_id, reason, read_only, outcome) "
                "VALUES ($1, $2, 'admin@jyotirmoyb.com', $3, $4, 'platform.act_as.started', 'acting_session', $5, 'PG verification', false, 'success')",
                plat_audit_id,
                p_uid,
                tid_b,
                act_sess_id,
                str(act_sess_id),
            )
            await admin_conn.execute(
                "INSERT INTO platform_alerts (id, alert_type, severity, title, detail, actor_user_id, actor_email, target_tenant_id, acting_session_id) "
                "VALUES ($1, 'platform.act_as.started', 'high', 'Acting PG B', 'Reason PG verification', $2, 'admin@jyotirmoyb.com', $3, $4)",
                plat_alert_id,
                p_uid,
                tid_b,
                act_sess_id,
            )

        app_conn = await asyncpg.connect(app_dsn)
        async with app_conn.transaction():
            if not os.environ.get("KAVACH_APP_DATABASE_URL"):
                await app_conn.execute("SET LOCAL ROLE kavach_app")

            # 1. Without acting context (app.tenant_id='', bypass_rls='off'): 0 tenant rows + 0 platform audit/alert rows
            await _bind_rls(app_conn, tenant_id=None, bypass_rls=False, auth_lookup=False)
            assert await app_conn.fetchval("SELECT count(*) FROM assets") == 0
            assert await app_conn.fetchval("SELECT count(*) FROM platform_audit_logs") == 0
            assert await app_conn.fetchval("SELECT count(*) FROM platform_alerts") == 0

            # 2. Acting context bound to Tenant B (bypass_rls='off'): sees/modifies ONLY Tenant B, never Tenant A
            await _bind_rls(app_conn, tenant_id=tid_b, bypass_rls=False, auth_lookup=False)
            visible_assets = await app_conn.fetch("SELECT id, tenant_id FROM assets")
            assert [r["id"] for r in visible_assets] == [asset_b]
            assert (
                await app_conn.execute("UPDATE assets SET name = 'hijack' WHERE id = $1", asset_a)
                == "UPDATE 0"
            )

            # 3. Cross-tenant audit insert with actor_user_id=NULL + acting actor metadata works under composite FK
            await app_conn.execute(
                "INSERT INTO audit_logs (id, tenant_id, actor_user_id, actor_email, action, target_type, target_id, details) "
                "VALUES ($1, $2, NULL, 'admin@jyotirmoyb.com', 'platform.act_as.started', 'acting_session', $3, $4::jsonb)",
                tenant_audit_id,
                tid_b,
                str(act_sess_id),
                f'{{"acting_actor_user_id":"{p_uid}","acting_reason":"PG verification"}}',
            )
            b_audits = await app_conn.fetch(
                "SELECT action FROM audit_logs WHERE id = $1", tenant_audit_id
            )
            assert len(b_audits) == 1

            # 4. Tenant A cannot see Tenant B audit logs OR any platform_audit_logs
            await _bind_rls(app_conn, tenant_id=tid_a, bypass_rls=False, auth_lookup=False)
            assert (
                await app_conn.fetchval(
                    "SELECT count(*) FROM audit_logs WHERE id = $1", tenant_audit_id
                )
                == 0
            )
            assert (
                await app_conn.fetchval(
                    "SELECT count(*) FROM platform_audit_logs WHERE id = $1", plat_audit_id
                )
                == 0
            )

            # 5. Auth lookup allows reading platform_acting_sessions server-side
            await _bind_rls(app_conn, tenant_id=None, bypass_rls=False, auth_lookup=True)
            assert (
                await app_conn.fetchval(
                    "SELECT reason FROM platform_acting_sessions WHERE id = $1", act_sess_id
                )
                == "PG verification"
            )

            # 6. Platform audit log is append-only even for kavach_app
            with pytest.raises(asyncpg.InsufficientPrivilegeError):
                async with app_conn.transaction():
                    await _bind_rls(app_conn, bypass_rls=True)
                    await app_conn.execute(
                        "DELETE FROM platform_audit_logs WHERE id = $1", plat_audit_id
                    )

        # 7. Suspension retains data and reactivation restores status
        async with admin_conn.transaction():
            await _bind_rls(admin_conn, bypass_rls=True)
            await admin_conn.execute(
                "UPDATE tenants SET status = 'suspended', is_active = false, suspended_reason = 'Hold' WHERE id = $1",
                tid_b,
            )
            row_s = await admin_conn.fetchrow(
                "SELECT status, is_active FROM tenants WHERE id = $1", tid_b
            )
            assert row_s["status"] == "suspended" and row_s["is_active"] is False
            assert (
                await admin_conn.fetchval("SELECT count(*) FROM assets WHERE id = $1", asset_b) == 1
            )
            await admin_conn.execute(
                "UPDATE tenants SET status = 'active', is_active = true, suspended_reason = NULL WHERE id = $1",
                tid_b,
            )
            row_r = await admin_conn.fetchrow(
                "SELECT status, is_active FROM tenants WHERE id = $1", tid_b
            )
            assert row_r["status"] == "active" and row_r["is_active"] is True
    finally:
        if app_conn is not None:
            await app_conn.close()
        async with admin_conn.transaction():
            await _bind_rls(admin_conn, bypass_rls=True)
            await admin_conn.execute(
                "ALTER TABLE audit_logs DISABLE TRIGGER trg_audit_logs_append_only"
            )
            await admin_conn.execute(
                "ALTER TABLE platform_audit_logs DISABLE TRIGGER trg_platform_audit_logs_append_only"
            )
            try:
                await admin_conn.execute("DELETE FROM platform_alerts WHERE id = $1", plat_alert_id)
                await admin_conn.execute(
                    "DELETE FROM platform_audit_logs WHERE id = $1", plat_audit_id
                )
                await admin_conn.execute(
                    "DELETE FROM platform_acting_sessions WHERE id = $1", act_sess_id
                )
                await admin_conn.execute("DELETE FROM audit_logs WHERE id = $1", tenant_audit_id)
                await admin_conn.execute(
                    "DELETE FROM assets WHERE id IN ($1, $2)", asset_a, asset_b
                )
                await admin_conn.execute("DELETE FROM groups WHERE id IN ($1, $2)", grp_a, grp_b)
                await admin_conn.execute("DELETE FROM domains WHERE id IN ($1, $2)", dom_a, dom_b)
                await admin_conn.execute("DELETE FROM users WHERE id IN ($1, $2)", p_uid, u_b)
                await admin_conn.execute(
                    "DELETE FROM tenants WHERE id IN ($1, $2, $3)", home_tid, tid_a, tid_b
                )
            finally:
                await admin_conn.execute(
                    "ALTER TABLE audit_logs ENABLE TRIGGER trg_audit_logs_append_only"
                )
                await admin_conn.execute(
                    "ALTER TABLE platform_audit_logs ENABLE TRIGGER trg_platform_audit_logs_append_only"
                )
        await admin_conn.close()
