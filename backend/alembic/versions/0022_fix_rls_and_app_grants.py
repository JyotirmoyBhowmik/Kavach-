"""Standardize PostgreSQL RLS GUCs across 0009/0013/0016-0018 and ensure kavach_app grants.

Revision ID: 0022_fix_rls_and_app_grants
Revises: 0021_performance_indexes
Create Date: 2026-12-16 01:50:00+00:00
"""

from __future__ import annotations

from collections.abc import Sequence

from alembic import op

revision: str = "0022_fix_rls_and_app_grants"
down_revision: str | None = "0021_performance_indexes"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_P_STYLE_TABLES: tuple[str, ...] = (
    "connectors",
    "sync_runs",
    "asset_identifiers",
    "finding_sources",
    "connector_mapping_templates",
)

_TENANT_ISOLATION_STYLE_TABLES: tuple[str, ...] = (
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

_GRANT_TABLES: tuple[str, ...] = (
    *_TENANT_ISOLATION_STYLE_TABLES,
    "enrichment_sync_states",
)


def _apply_canonical_policy(table_name: str, policy_name: str) -> None:
    op.execute(f"DROP POLICY IF EXISTS {policy_name} ON {table_name};")
    op.execute(
        f"""
        CREATE POLICY {policy_name} ON {table_name}
        USING (
            current_setting('app.bypass_rls', true) = 'on'
            OR tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid
        )
        WITH CHECK (
            current_setting('app.bypass_rls', true) = 'on'
            OR tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid
        );
        """
    )


def upgrade() -> None:
    for table_name in _P_STYLE_TABLES:
        _apply_canonical_policy(table_name, f"p_{table_name}_tenant_isolation")

    for table_name in _TENANT_ISOLATION_STYLE_TABLES:
        _apply_canonical_policy(table_name, f"tenant_isolation_{table_name}")

    for table_name in _GRANT_TABLES:
        op.execute(
            f"""
            DO $$
            BEGIN
                IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'kavach_app') THEN
                    GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE {table_name} TO kavach_app;
                END IF;
            END
            $$;
            """
        )

    op.execute(
        """
        DO $$
        BEGIN
            IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'kavach_app') THEN
                ALTER DEFAULT PRIVILEGES IN SCHEMA public
                    GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO kavach_app;
            END IF;
        END
        $$;
        """
    )


def downgrade() -> None:
    for table_name in _GRANT_TABLES:
        op.execute(
            f"""
            DO $$
            BEGIN
                IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'kavach_app') THEN
                    REVOKE SELECT, INSERT, UPDATE, DELETE ON TABLE {table_name} FROM kavach_app;
                END IF;
            END
            $$;
            """
        )

    for table_name in _P_STYLE_TABLES:
        policy_name = f"p_{table_name}_tenant_isolation"
        op.execute(f"DROP POLICY IF EXISTS {policy_name} ON {table_name};")
        op.execute(
            f"""
            CREATE POLICY {policy_name} ON {table_name}
            USING (
                current_setting('app.platform_admin', true) = 'true'
                OR tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid
            )
            WITH CHECK (
                current_setting('app.platform_admin', true) = 'true'
                OR tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid
            );
            """
        )

    for table_name in _TENANT_ISOLATION_STYLE_TABLES:
        policy_name = f"tenant_isolation_{table_name}"
        op.execute(f"DROP POLICY IF EXISTS {policy_name} ON {table_name};")
        op.execute(
            f"""
            CREATE POLICY {policy_name} ON {table_name}
            USING (
                current_setting('app.bypass_rls', true) = 'true'
                OR tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid
            )
            WITH CHECK (
                current_setting('app.bypass_rls', true) = 'true'
                OR tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid
            );
            """
        )

    # Default privileges granted in upgrade() survive table drops; without this a later re-upgrade
    # would give kavach_app UPDATE/DELETE on append-only tables such as audit_logs.
    op.execute(
        """
        DO $$
        BEGIN
            IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'kavach_app') THEN
                ALTER DEFAULT PRIVILEGES IN SCHEMA public
                    REVOKE SELECT, INSERT, UPDATE, DELETE ON TABLES FROM kavach_app;
            END IF;
        END
        $$;
        """
    )
