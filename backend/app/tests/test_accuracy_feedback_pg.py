"""Real PostgreSQL 16 RLS tests for finding_accuracy_feedback as non-owner kavach_app."""

from __future__ import annotations

import os
from datetime import UTC, datetime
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


async def _bind_tenant(conn: asyncpg.Connection, tenant_id: UUID | None) -> None:
    await conn.execute(
        "SELECT set_config('app.tenant_id', $1, true), "
        "set_config('app.bypass_rls', 'off', true), "
        "set_config('app.auth_lookup', 'off', true)",
        str(tenant_id) if tenant_id is not None else "",
    )


async def _seed_feedback(conn: asyncpg.Connection, tag: str) -> tuple[UUID, UUID]:
    now = datetime.now(UTC)
    tid = uuid4()
    dom_id = uuid4()
    grp_id = uuid4()
    asset_id = uuid4()
    vuln_id = uuid4()
    finding_id = uuid4()
    fb_id = uuid4()
    hx = tid.hex[:8]

    await conn.execute(
        "INSERT INTO tenants (id, name, slug, is_active) VALUES ($1, $2, $3, true)",
        tid,
        f"Acc {tag}",
        f"acc-{tag}-{hx}",
    )
    await conn.execute(
        "INSERT INTO domains (id, tenant_id, name, slug) VALUES ($1, $2, $3, $4)",
        dom_id,
        tid,
        f"Dom {tag}",
        f"dom-{tag}-{hx}",
    )
    await conn.execute(
        "INSERT INTO groups (id, tenant_id, domain_id, name, slug) VALUES ($1, $2, $3, $4, $5)",
        grp_id,
        tid,
        dom_id,
        f"Grp {tag}",
        f"grp-{tag}-{hx}",
    )
    await conn.execute(
        "INSERT INTO assets (id, tenant_id, owner_group_id, name, type, environment) "
        "VALUES ($1, $2, $3, $4, 'host', 'prod')",
        asset_id,
        tid,
        grp_id,
        f"host-{tag}-{hx}",
    )
    await conn.execute(
        "INSERT INTO vulnerabilities (id, tenant_id, external_id, title, severity) "
        "VALUES ($1, $2, $3, $4, 'high')",
        vuln_id,
        tid,
        f"CVE-2026-{hx}",
        f"Vuln {tag}",
    )
    await conn.execute(
        "INSERT INTO findings (id, tenant_id, asset_id, vulnerability_id, scanner, "
        "first_seen_at, last_seen_at) VALUES ($1, $2, $3, $4, 'kavach_kb', $5, $5)",
        finding_id,
        tid,
        asset_id,
        vuln_id,
        now,
    )
    await conn.execute(
        "INSERT INTO finding_accuracy_feedback "
        "(id, tenant_id, finding_id, asset_id, cve_or_advisory_id, reason, status) "
        "VALUES ($1, $2, $3, $4, $5, $6, 'pending_review')",
        fb_id,
        tid,
        finding_id,
        asset_id,
        f"CVE-2026-{hx}",
        f"Backported fix verified for {tag}",
    )
    return tid, fb_id


@pytest.mark.asyncio
async def test_accuracy_feedback_rls_isolates_tenants_as_kavach_app() -> None:
    admin_dsn = _normalize_dsn(
        os.environ.get("MIGRATION_DATABASE_URL") or os.environ["DATABASE_URL"]
    )
    app_dsn = _normalize_dsn(os.environ.get("APP_DATABASE_URL") or os.environ["DATABASE_URL"])

    admin = await asyncpg.connect(admin_dsn)
    app_conn = await asyncpg.connect(app_dsn)
    t1: UUID | None = None
    t2: UUID | None = None
    try:
        t1, fb1 = await _seed_feedback(admin, "a")
        t2, fb2 = await _seed_feedback(admin, "b")

        async with app_conn.transaction():
            await app_conn.execute("SET LOCAL ROLE kavach_app")
            await _bind_tenant(app_conn, t1)
            rows = await app_conn.fetch(
                "SELECT id FROM finding_accuracy_feedback WHERE id = ANY($1::uuid[])",
                [fb1, fb2],
            )
            assert [r["id"] for r in rows] == [fb1]

            await _bind_tenant(app_conn, t2)
            rows2 = await app_conn.fetch(
                "SELECT id FROM finding_accuracy_feedback WHERE id = ANY($1::uuid[])",
                [fb1, fb2],
            )
            assert [r["id"] for r in rows2] == [fb2]

            await _bind_tenant(app_conn, None)
            rows_none = await app_conn.fetch(
                "SELECT id FROM finding_accuracy_feedback WHERE id = ANY($1::uuid[])",
                [fb1, fb2],
            )
            assert rows_none == []
    finally:
        for tid in (t1, t2):
            if tid is not None:
                await admin.execute("DELETE FROM tenants WHERE id = $1", tid)
        await app_conn.close()
        await admin.close()
