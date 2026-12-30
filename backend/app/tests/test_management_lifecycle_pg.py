"""Real PostgreSQL 16 verification for migration 0035 soft-delete indexes & kavach_app RLS isolation."""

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
    conn: asyncpg.Connection, *, tenant_id: UUID | None = None, bypass: bool = False
) -> None:
    await conn.execute(
        "SELECT set_config('app.tenant_id', $1, true), set_config('app.bypass_rls', $2, true), set_config('app.auth_lookup', 'off', true)",
        str(tenant_id) if tenant_id else "",
        "on" if bypass else "off",
    )


@pytest.mark.asyncio
async def test_migration_0035_soft_delete_and_rls_as_kavach_app_pg() -> None:
    admin_dsn = _normalize_dsn(
        os.environ.get("MIGRATION_DATABASE_URL") or os.environ["DATABASE_URL"]
    )
    app_dsn = _normalize_dsn(os.environ.get("KAVACH_APP_DATABASE_URL") or admin_dsn)
    admin_conn = await asyncpg.connect(admin_dsn)
    app_conn: asyncpg.Connection | None = None

    tid_a, tid_b = uuid4(), uuid4()
    dom_a1, dom_a2, dom_b = uuid4(), uuid4(), uuid4()
    grp_a1, grp_b = uuid4(), uuid4()
    now = datetime.now(UTC)

    try:
        async with admin_conn.transaction():
            await _bind_rls(admin_conn, bypass=True)
            await admin_conn.execute(
                "INSERT INTO tenants (id, name, slug, is_active, status, deleted_at, purge_after) "
                "VALUES ($1, 'SoftDeleted A', $2, false, 'pending_delete', $3, $4)",
                tid_a,
                f"reuse-slug-{tid_a.hex[:6]}",
                now,
                now + timedelta(days=30),
            )
            # Partial unique index ux_tenants_active_slug allows reusing slug of a soft-deleted tenant
            await admin_conn.execute(
                "INSERT INTO tenants (id, name, slug, is_active, status) VALUES ($1, 'Active B', $2, true, 'active')",
                tid_b,
                f"reuse-slug-{tid_a.hex[:6]}",
            )
            await admin_conn.execute(
                "INSERT INTO domains (id, tenant_id, name, slug, deleted_at) VALUES ($1, $2, 'Old', 'eng', $3)",
                dom_a1,
                tid_a,
                now,
            )
            await admin_conn.execute(
                "INSERT INTO domains (id, tenant_id, name, slug) VALUES ($1, $2, 'New', 'eng')",
                dom_a2,
                tid_a,
            )
            await admin_conn.execute(
                "INSERT INTO domains (id, tenant_id, name, slug) VALUES ($1, $2, 'B Dom', 'eng')",
                dom_b,
                tid_b,
            )
            await admin_conn.execute(
                "INSERT INTO groups (id, tenant_id, domain_id, name, slug) VALUES ($1, $2, $3, 'Grp A', 'sec')",
                grp_a1,
                tid_a,
                dom_a2,
            )
            await admin_conn.execute(
                "INSERT INTO groups (id, tenant_id, domain_id, name, slug) VALUES ($1, $2, $3, 'Grp B', 'sec')",
                grp_b,
                tid_b,
                dom_b,
            )

        app_conn = await asyncpg.connect(app_dsn)
        async with app_conn.transaction():
            if not os.environ.get("KAVACH_APP_DATABASE_URL"):
                await app_conn.execute("SET LOCAL ROLE kavach_app")

            # Acting/tenant context isolated as kavach_app: Tenant B cannot modify or see Tenant A's domains or groups
            await _bind_rls(app_conn, tenant_id=tid_b, bypass=False)
            assert (
                await app_conn.execute("UPDATE domains SET name = 'hijacked' WHERE id = $1", dom_a2)
                == "UPDATE 0"
            )
            assert (
                await app_conn.execute("UPDATE groups SET name = 'hijacked' WHERE id = $1", grp_a1)
                == "UPDATE 0"
            )
            assert (
                await app_conn.fetchval("SELECT count(*) FROM domains WHERE tenant_id = $1", tid_a)
                == 0
            )

            # Tenant A sees its own domain/group records strictly
            await _bind_rls(app_conn, tenant_id=tid_a, bypass=False)
            assert (
                await app_conn.fetchval("SELECT count(*) FROM domains WHERE deleted_at IS NULL")
                == 1
            )
            assert await app_conn.fetchval("SELECT count(*) FROM groups WHERE id = $1", grp_b) == 0
    finally:
        if app_conn is not None:
            await app_conn.close()
        async with admin_conn.transaction():
            await _bind_rls(admin_conn, bypass=True)
            await admin_conn.execute("DELETE FROM groups WHERE id IN ($1, $2)", grp_a1, grp_b)
            await admin_conn.execute(
                "DELETE FROM domains WHERE id IN ($1, $2, $3)", dom_a1, dom_a2, dom_b
            )
            await admin_conn.execute("DELETE FROM tenants WHERE id IN ($1, $2)", tid_a, tid_b)
        await admin_conn.close()
