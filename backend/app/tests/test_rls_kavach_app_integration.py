"""Real PostgreSQL 16 integration tests for migration 0022 RLS policies and kavach_app grants."""

from __future__ import annotations

import os
from datetime import UTC, datetime, timedelta
from typing import Any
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

# Tables standardized by migration 0022_fix_rls_and_app_grants.py
MIGRATION_0022_TABLES: tuple[str, ...] = (
    "connectors",
    "sync_runs",
    "asset_identifiers",
    "finding_sources",
    "connector_mapping_templates",
    "asset_match_candidates",
    "asset_merge_events",
    "tenant_source_priorities",
    "tenant_risk_scoring_configs",
    "finding_comments",
    "finding_attachments",
    "finding_activities",
    "finding_exceptions",
    "tenant_sla_policies",
    "finding_saved_filters",
    "in_app_notifications",
    "tenant_notification_channels",
    "notification_delivery_logs",
)
APPEND_ONLY_TABLES = frozenset({"audit_logs"})


def _normalize_dsn(raw: str) -> str:
    return raw.replace("postgresql+asyncpg://", "postgresql://", 1)


async def _bind_tenant(conn: asyncpg.Connection, tenant_id: UUID | None) -> None:
    await conn.execute(
        "SELECT set_config('app.tenant_id', $1, true), "
        "set_config('app.bypass_rls', 'off', true), "
        "set_config('app.auth_lookup', 'off', true)",
        str(tenant_id) if tenant_id is not None else "",
    )


async def _seed_tenant_rows(conn: asyncpg.Connection, tag: str) -> list[tuple[str, UUID]]:
    """Seed one isolated row per core and 0022 table; return (table, id) in insert order."""
    now = datetime.now(UTC)
    i = {
        k: uuid4()
        for k in (
            "tenant",
            "domain",
            "group",
            "user",
            "asset",
            "asset2",
            "vuln",
            "scan",
            "finding",
            "conn",
            "sync",
            "ident",
            "fsrc",
            "tpl",
            "match",
            "merge",
            "prio",
            "risk",
            "cmt",
            "att",
            "act",
            "exc",
            "sla",
            "flt",
            "notif",
            "nchan",
            "nlog",
            "audit",
            "ret",
        )
    }
    tid, hx = i["tenant"], i["tenant"].hex[:8]
    role_id = await conn.fetchval("SELECT id FROM roles WHERE name = 'tenant_admin' LIMIT 1")
    assert role_id is not None, "Expected seeded tenant_admin role"

    stmts: list[tuple[str, tuple[Any, ...]]] = [
        (
            "INSERT INTO tenants (id, name, slug, is_active) VALUES ($1, $2, $3, true)",
            (tid, f"RLS {tag}", f"rls-{tag}-{hx}"),
        ),
        (
            "INSERT INTO domains (id, tenant_id, name, slug) VALUES ($1, $2, $3, $4)",
            (i["domain"], tid, f"Dom {tag}", f"dom-{tag}-{hx}"),
        ),
        (
            "INSERT INTO groups (id, tenant_id, domain_id, name, slug) VALUES ($1, $2, $3, $4, $5)",
            (i["group"], tid, i["domain"], f"Grp {tag}", f"grp-{tag}-{hx}"),
        ),
        (
            "INSERT INTO users (id, tenant_id, role_id, email, full_name) "
            "VALUES ($1, $2, $3, $4, $5)",
            (i["user"], tid, role_id, f"u-{tag}-{hx}@rls.test", f"User {tag}"),
        ),
        (
            "INSERT INTO assets (id, tenant_id, owner_group_id, name, type, environment) "
            "VALUES ($1, $2, $3, $4, 'host', 'prod')",
            (i["asset"], tid, i["group"], f"host1-{tag}-{hx}"),
        ),
        (
            "INSERT INTO assets (id, tenant_id, owner_group_id, name, type, environment) "
            "VALUES ($1, $2, $3, $4, 'host', 'prod')",
            (i["asset2"], tid, i["group"], f"host2-{tag}-{hx}"),
        ),
        (
            "INSERT INTO vulnerabilities (id, tenant_id, external_id, title, severity) "
            "VALUES ($1, $2, $3, $4, 'high')",
            (i["vuln"], tid, f"CVE-2026-{hx}", f"Vuln {tag}"),
        ),
        (
            "INSERT INTO scans (id, tenant_id, owner_group_id, scanner, original_filename, "
            "file_sha256, file_size_bytes) VALUES ($1, $2, $3, 'csv', $4, $5, 10)",
            (i["scan"], tid, i["group"], f"scan-{tag}.csv", "a" * 64),
        ),
        (
            "INSERT INTO findings (id, tenant_id, asset_id, vulnerability_id, scanner, "
            "first_seen_at, last_seen_at) VALUES ($1, $2, $3, $4, 'csv', $5, $5)",
            (i["finding"], tid, i["asset"], i["vuln"], now),
        ),
        (
            "INSERT INTO connectors (id, tenant_id, owner_group_id, type, name, "
            "credentials_encrypted) VALUES ($1, $2, $3, 'generic_rest', $4, 'enc:test')",
            (i["conn"], tid, i["group"], f"conn-{tag}-{hx}"),
        ),
        (
            "INSERT INTO sync_runs (id, tenant_id, connector_id, status) "
            "VALUES ($1, $2, $3, 'queued')",
            (i["sync"], tid, i["conn"]),
        ),
        (
            "INSERT INTO asset_identifiers (id, tenant_id, asset_id, kind, value, source) "
            "VALUES ($1, $2, $3, 'hostname', $4, 'agent')",
            (i["ident"], tid, i["asset"], f"id-{tag}-{hx}.local"),
        ),
        (
            "INSERT INTO finding_sources (id, tenant_id, finding_id, source, source_finding_id, "
            "source_severity, first_seen, last_seen, payload_sha256) "
            "VALUES ($1, $2, $3, 'csv', $4, 'high', $5, $5, $6)",
            (i["fsrc"], tid, i["finding"], f"sf-{hx}", now, "b" * 64),
        ),
        (
            "INSERT INTO connector_mapping_templates (id, tenant_id, name, mode) "
            "VALUES ($1, $2, $3, 'rest_pull')",
            (i["tpl"], tid, f"tpl-{tag}-{hx}"),
        ),
        (
            "INSERT INTO asset_match_candidates (id, tenant_id, source_asset_id, target_asset_id, "
            "match_kind, match_value, reason, detected_source, status) "
            "VALUES ($1, $2, $3, $4, 'hostname', $5, 'dup', 'agent', 'pending')",
            (i["match"], tid, i["asset"], i["asset2"], f"m-{tag}.local"),
        ),
        (
            "INSERT INTO asset_merge_events (id, tenant_id, action, primary_asset_id, "
            "secondary_asset_id) VALUES ($1, $2, 'merge', $3, $4)",
            (i["merge"], tid, i["asset"], i["asset2"]),
        ),
        (
            "INSERT INTO tenant_source_priorities (id, tenant_id) VALUES ($1, $2)",
            (i["prio"], tid),
        ),
        (
            "INSERT INTO tenant_risk_scoring_configs (id, tenant_id) VALUES ($1, $2)",
            (i["risk"], tid),
        ),
        (
            "INSERT INTO finding_comments (id, tenant_id, finding_id, author_email, body) "
            "VALUES ($1, $2, $3, $4, 'note')",
            (i["cmt"], tid, i["finding"], f"u-{tag}@rls.test"),
        ),
        (
            "INSERT INTO finding_attachments (id, tenant_id, finding_id, uploaded_by_email, "
            "filename, content_type, size_bytes, sha256, content_bytes) "
            "VALUES ($1, $2, $3, $4, 'p.txt', 'text/plain', 5, $5, $6)",
            (i["att"], tid, i["finding"], f"u-{tag}@rls.test", "c" * 64, b"proof"),
        ),
        (
            "INSERT INTO finding_activities (id, tenant_id, finding_id, event_type, summary) "
            "VALUES ($1, $2, $3, 'status_change', 'opened')",
            (i["act"], tid, i["finding"]),
        ),
        (
            "INSERT INTO finding_exceptions (id, tenant_id, finding_id, exception_type, reason, "
            "requested_by_user_id, requested_by_email, expires_at, status) "
            "VALUES ($1, $2, $3, 'risk_accepted', 'rls', $4, $5, $6, 'pending')",
            (i["exc"], tid, i["finding"], i["user"], f"u-{tag}@rls.test", now + timedelta(days=30)),
        ),
        ("INSERT INTO tenant_sla_policies (id, tenant_id) VALUES ($1, $2)", (i["sla"], tid)),
        (
            "INSERT INTO finding_saved_filters (id, tenant_id, owner_user_id, name) "
            "VALUES ($1, $2, $3, $4)",
            (i["flt"], tid, i["user"], f"flt-{tag}"),
        ),
        (
            "INSERT INTO in_app_notifications (id, tenant_id, event_type, title, body) "
            "VALUES ($1, $2, 'sla_breach', 'Alert', 'Body')",
            (i["notif"], tid),
        ),
        (
            "INSERT INTO tenant_notification_channels (id, tenant_id) VALUES ($1, $2)",
            (i["nchan"], tid),
        ),
        (
            "INSERT INTO notification_delivery_logs (id, tenant_id, channel, event_type, "
            "recipient, status) VALUES ($1, $2, 'email', 'sla_breach', 'ops@rls.test', 'sent')",
            (i["nlog"], tid),
        ),
        (
            "INSERT INTO audit_logs (id, tenant_id, action, target_type) "
            "VALUES ($1, $2, 'rls.seed', 'tenant')",
            (i["audit"], tid),
        ),
        ("INSERT INTO tenant_retention_policies (id, tenant_id) VALUES ($1, $2)", (i["ret"], tid)),
    ]
    for sql, params in stmts:
        await conn.execute(sql, *params)

    return [
        ("tenants", tid),
        ("domains", i["domain"]),
        ("groups", i["group"]),
        ("users", i["user"]),
        ("assets", i["asset"]),
        ("assets", i["asset2"]),
        ("vulnerabilities", i["vuln"]),
        ("scans", i["scan"]),
        ("findings", i["finding"]),
        ("connectors", i["conn"]),
        ("sync_runs", i["sync"]),
        ("asset_identifiers", i["ident"]),
        ("finding_sources", i["fsrc"]),
        ("connector_mapping_templates", i["tpl"]),
        ("asset_match_candidates", i["match"]),
        ("asset_merge_events", i["merge"]),
        ("tenant_source_priorities", i["prio"]),
        ("tenant_risk_scoring_configs", i["risk"]),
        ("finding_comments", i["cmt"]),
        ("finding_attachments", i["att"]),
        ("finding_activities", i["act"]),
        ("finding_exceptions", i["exc"]),
        ("tenant_sla_policies", i["sla"]),
        ("finding_saved_filters", i["flt"]),
        ("in_app_notifications", i["notif"]),
        ("tenant_notification_channels", i["nchan"]),
        ("notification_delivery_logs", i["nlog"]),
        ("audit_logs", i["audit"]),
        ("tenant_retention_policies", i["ret"]),
    ]


@pytest.mark.asyncio
async def test_kavach_app_role_and_all_tenant_tables_have_forced_rls() -> None:
    admin_dsn = _normalize_dsn(
        os.environ.get("MIGRATION_DATABASE_URL") or os.environ["DATABASE_URL"]
    )
    conn = await asyncpg.connect(admin_dsn)
    try:
        role = await conn.fetchrow(
            "SELECT rolsuper, rolbypassrls, rolcreatedb, rolcreaterole "
            "FROM pg_roles WHERE rolname = 'kavach_app'"
        )
        assert role is not None, "Role kavach_app must exist after migrations"
        assert not any(
            role[k] for k in ("rolsuper", "rolbypassrls", "rolcreatedb", "rolcreaterole")
        )

        rows = await conn.fetch(
            """
            SELECT c.relname AS table_name,
                   c.relrowsecurity AS rls_enabled,
                   c.relforcerowsecurity AS rls_forced,
                   (SELECT count(*) FROM pg_policies p
                    WHERE p.schemaname = 'public' AND p.tablename = c.relname) AS policy_count,
                   has_table_privilege('kavach_app', c.oid, 'SELECT') AS can_select,
                   has_table_privilege('kavach_app', c.oid, 'INSERT') AS can_insert,
                   has_table_privilege('kavach_app', c.oid, 'UPDATE') AS can_update,
                   has_table_privilege('kavach_app', c.oid, 'DELETE') AS can_delete
            FROM pg_class c
            JOIN pg_namespace n ON n.oid = c.relnamespace
            WHERE n.nspname = 'public'
              AND c.relkind = 'r'
              AND EXISTS (
                  SELECT 1 FROM information_schema.columns col
                  WHERE col.table_schema = 'public'
                    AND col.table_name = c.relname
                    AND col.column_name = 'tenant_id'
              )
            ORDER BY c.relname
            """
        )
        assert len(rows) >= len(MIGRATION_0022_TABLES)
        for row in rows:
            tname = row["table_name"]
            assert row["rls_enabled"], f"{tname}: ENABLE ROW LEVEL SECURITY missing"
            assert row["rls_forced"], f"{tname}: FORCE ROW LEVEL SECURITY missing"
            assert row["policy_count"] >= 1, f"{tname}: missing RLS policy"
            assert row["can_select"], f"{tname}: kavach_app missing SELECT grant"
            assert row["can_insert"], f"{tname}: kavach_app missing INSERT grant"
            if tname in APPEND_ONLY_TABLES:
                assert not row["can_update"] and not row["can_delete"], f"{tname}: not append-only"
            else:
                assert row["can_update"], f"{tname}: kavach_app missing UPDATE grant"
                assert row["can_delete"], f"{tname}: kavach_app missing DELETE grant"
    finally:
        await conn.close()


@pytest.mark.asyncio
async def test_kavach_app_tenant_isolation_read_write_all_0022_and_core_tables() -> None:
    admin_dsn = _normalize_dsn(
        os.environ.get("MIGRATION_DATABASE_URL") or os.environ["DATABASE_URL"]
    )
    app_dsn_raw = os.environ.get("KAVACH_APP_DATABASE_URL")
    admin_conn = await asyncpg.connect(admin_dsn)
    app_conn: asyncpg.Connection | None = None
    rows_a: list[tuple[str, UUID]] = []
    rows_b: list[tuple[str, UUID]] = []
    try:
        async with admin_conn.transaction():
            await admin_conn.execute("SELECT set_config('app.bypass_rls', 'on', true)")
            rows_a = await _seed_tenant_rows(admin_conn, "a")
            rows_b = await _seed_tenant_rows(admin_conn, "b")

        tid_a, tid_b = rows_a[0][1], rows_b[0][1]
        app_conn = await asyncpg.connect(_normalize_dsn(app_dsn_raw) if app_dsn_raw else admin_dsn)
        async with app_conn.transaction():
            if not app_dsn_raw:
                await app_conn.execute("SET LOCAL ROLE kavach_app")

            await _bind_tenant(app_conn, None)
            all_tenant_tables = [
                r["table_name"]
                for r in await app_conn.fetch(
                    "SELECT table_name FROM information_schema.columns "
                    "WHERE table_schema = 'public' AND column_name = 'tenant_id' "
                    "ORDER BY table_name"
                )
            ]
            for tbl in all_tenant_tables:
                cnt = await app_conn.fetchval(f'SELECT count(*) FROM "{tbl}"')
                assert cnt == 0, f"{tbl}: leaked {cnt} row(s) with empty app.tenant_id"

            await _bind_tenant(app_conn, tid_a)
            for tbl, row_b_id in rows_b:
                if tbl == "tenants":
                    continue
                leaked = await app_conn.fetchval(
                    f'SELECT count(*) FROM "{tbl}" WHERE id = $1', row_b_id
                )
                assert leaked == 0, f"{tbl}: Tenant A read Tenant B row {row_b_id}"
                if tbl not in APPEND_ONLY_TABLES:
                    upd = await app_conn.execute(
                        f'UPDATE "{tbl}" SET tenant_id = $1 WHERE id = $2', tid_b, row_b_id
                    )
                    assert upd == "UPDATE 0", f"{tbl}: Tenant A updated Tenant B row"
                    deleted = await app_conn.execute(f'DELETE FROM "{tbl}" WHERE id = $1', row_b_id)
                    assert deleted == "DELETE 0", f"{tbl}: Tenant A deleted Tenant B row"

            for sql, params in (
                (
                    "INSERT INTO tenant_sla_policies (id, tenant_id) VALUES ($1, $2)",
                    (uuid4(), tid_b),
                ),
                (
                    "INSERT INTO audit_logs (id, tenant_id, action, target_type) "
                    "VALUES ($1, $2, 'spoof', 'tenant')",
                    (uuid4(), tid_b),
                ),
            ):
                with pytest.raises(asyncpg.InsufficientPrivilegeError):
                    async with app_conn.transaction():
                        await app_conn.execute(sql, *params)
    finally:
        if app_conn is not None:
            await app_conn.close()
        if rows_a or rows_b:
            async with admin_conn.transaction():
                await admin_conn.execute("SELECT set_config('app.bypass_rls', 'on', true)")
                await admin_conn.execute(
                    "ALTER TABLE audit_logs DISABLE TRIGGER trg_audit_logs_append_only"
                )
                try:
                    for rows in (rows_a, rows_b):
                        for tbl, row_id in reversed(rows):
                            await admin_conn.execute(f'DELETE FROM "{tbl}" WHERE id = $1', row_id)
                finally:
                    await admin_conn.execute(
                        "ALTER TABLE audit_logs ENABLE TRIGGER trg_audit_logs_append_only"
                    )
        await admin_conn.close()
