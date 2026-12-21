"""Add agent_group_schedules, agent_scan_requests, collector_errors, and last_inventory_at.

Revision ID: 0033_agent_schedules_and_scan_now
Revises: 0032_security_ratings_and_trends
Create Date: 2026-12-21 16:00:00+00:00
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0033_agent_schedules_and_scan_now"
down_revision: str | None = "0032_security_ratings_and_trends"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_TABLES = ("agent_group_schedules", "agent_scan_requests")


def _enable_rls_and_grants(table: str) -> None:
    policy = f"p_{table}_tenant_isolation"
    op.execute(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY;")
    op.execute(f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY;")
    op.execute(f"DROP POLICY IF EXISTS {policy} ON {table};")
    op.execute(
        f"""
        CREATE POLICY {policy} ON {table}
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
    op.execute(
        f"""
        DO $$
        BEGIN
            IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'kavach_app') THEN
                GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE {table} TO kavach_app;
            END IF;
        END
        $$;
        """
    )


def _drop_rls_and_grants(table: str) -> None:
    policy = f"p_{table}_tenant_isolation"
    op.execute(f"DROP POLICY IF EXISTS {policy} ON {table};")
    op.execute(
        f"""
        DO $$
        BEGIN
            IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'kavach_app') THEN
                REVOKE SELECT, INSERT, UPDATE, DELETE ON TABLE {table} FROM kavach_app;
            END IF;
        END
        $$;
        """
    )


def upgrade() -> None:
    # 1. Track freshness & latest collector errors on agents and assets.
    op.add_column(
        "agents",
        sa.Column("last_inventory_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.add_column(
        "agents",
        sa.Column(
            "collector_errors",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
            server_default=sa.text("'[]'::jsonb"),
        ),
    )
    op.add_column(
        "assets",
        sa.Column("last_inventory_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.create_index(
        "ix_assets_tenant_last_inventory",
        "assets",
        ["tenant_id", "last_inventory_at"],
    )

    # 2. Per-group inventory schedule & offline/bulk-offline alerting policy.
    op.create_table(
        "agent_group_schedules",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True, nullable=False),
        sa.Column(
            "tenant_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("tenants.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("owner_group_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column(
            "inventory_interval_seconds",
            sa.Integer(),
            nullable=False,
            server_default=sa.text("21600"),
        ),
        sa.Column(
            "snapshot_interval_hours",
            sa.Integer(),
            nullable=False,
            server_default=sa.text("24"),
        ),
        sa.Column(
            "heartbeat_interval_seconds",
            sa.Integer(),
            nullable=False,
            server_default=sa.text("60"),
        ),
        sa.Column(
            "jitter_percent",
            sa.Integer(),
            nullable=False,
            server_default=sa.text("15"),
        ),
        sa.Column(
            "offline_threshold_seconds",
            sa.Integer(),
            nullable=False,
            server_default=sa.text("300"),
        ),
        sa.Column(
            "bulk_offline_min_count",
            sa.Integer(),
            nullable=False,
            server_default=sa.text("3"),
        ),
        sa.Column(
            "bulk_offline_percent",
            sa.Integer(),
            nullable=False,
            server_default=sa.text("50"),
        ),
        sa.Column(
            "enabled",
            sa.Boolean(),
            nullable=False,
            server_default=sa.text("true"),
        ),
        sa.Column(
            "config_version",
            sa.Integer(),
            nullable=False,
            server_default=sa.text("1"),
        ),
        sa.Column("updated_by_user_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
        sa.UniqueConstraint(
            "tenant_id",
            "owner_group_id",
            name="uq_agent_group_schedules_tenant_group",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "owner_group_id"],
            ["groups.tenant_id", "groups.id"],
            name="fk_agent_group_schedules_tenant_group",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "updated_by_user_id"],
            ["users.tenant_id", "users.id"],
            name="fk_agent_group_schedules_updated_by",
        ),
        sa.CheckConstraint(
            "inventory_interval_seconds >= 300 AND inventory_interval_seconds <= 86400",
            name="ck_agent_group_schedules_inv_interval",
        ),
        sa.CheckConstraint(
            "snapshot_interval_hours >= 6 AND snapshot_interval_hours <= 168",
            name="ck_agent_group_schedules_snap_hours",
        ),
        sa.CheckConstraint(
            "heartbeat_interval_seconds >= 30 AND heartbeat_interval_seconds <= 900",
            name="ck_agent_group_schedules_hb_interval",
        ),
        sa.CheckConstraint(
            "jitter_percent >= 0 AND jitter_percent <= 30",
            name="ck_agent_group_schedules_jitter",
        ),
        sa.CheckConstraint(
            "offline_threshold_seconds >= 60 AND offline_threshold_seconds <= 3600",
            name="ck_agent_group_schedules_offline_threshold",
        ),
        sa.CheckConstraint(
            "bulk_offline_min_count >= 2 AND bulk_offline_min_count <= 500",
            name="ck_agent_group_schedules_bulk_count",
        ),
        sa.CheckConstraint(
            "bulk_offline_percent >= 10 AND bulk_offline_percent <= 100",
            name="ck_agent_group_schedules_bulk_pct",
        ),
    )
    op.create_index(
        "ix_agent_group_schedules_tenant_id",
        "agent_group_schedules",
        ["tenant_id"],
    )

    # 3. Signed one-time scan_now directives with single-use nonce and expiry.
    op.create_table(
        "agent_scan_requests",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True, nullable=False),
        sa.Column(
            "tenant_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("tenants.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("agent_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("owner_group_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("requested_by_user_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("nonce", sa.String(length=128), nullable=False),
        sa.Column(
            "collector_profile",
            sa.String(length=32),
            nullable=False,
            server_default=sa.text("'readonly_default'"),
        ),
        sa.Column("key_id", sa.String(length=64), nullable=False),
        sa.Column("signature", sa.String(length=256), nullable=False),
        sa.Column(
            "status",
            sa.String(length=16),
            nullable=False,
            server_default=sa.text("'pending'"),
        ),
        sa.Column("issued_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("delivered_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("consumed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
        sa.UniqueConstraint("nonce", name="uq_agent_scan_requests_nonce"),
        sa.ForeignKeyConstraint(
            ["tenant_id", "agent_id"],
            ["agents.tenant_id", "agents.id"],
            name="fk_agent_scan_requests_tenant_agent",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "requested_by_user_id"],
            ["users.tenant_id", "users.id"],
            name="fk_agent_scan_requests_requested_by",
        ),
        sa.CheckConstraint(
            "status IN ('pending', 'delivered', 'consumed', 'expired')",
            name="ck_agent_scan_requests_status",
        ),
        sa.CheckConstraint(
            "collector_profile = 'readonly_default'",
            name="ck_agent_scan_requests_readonly",
        ),
    )
    op.create_index(
        "ix_agent_scan_requests_agent_status",
        "agent_scan_requests",
        ["tenant_id", "agent_id", "status", "expires_at"],
    )

    for tbl in _TABLES:
        _enable_rls_and_grants(tbl)


def downgrade() -> None:
    for tbl in reversed(_TABLES):
        _drop_rls_and_grants(tbl)
        op.drop_table(tbl)
    op.drop_index("ix_assets_tenant_last_inventory", table_name="assets")
    op.drop_column("assets", "last_inventory_at")
    op.drop_column("agents", "collector_errors")
    op.drop_column("agents", "last_inventory_at")
