"""Add tenant suspension fields and platform_acting_sessions, platform_audit_logs, platform_alerts.

Revision ID: 0034_platform_console_act_as_and_suspension
Revises: 0033_agent_schedules_and_scan_now
Create Date: 2026-12-27 10:00:00+00:00
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0034_platform_console_act_as_and_suspension"
down_revision: str | None = "0033_agent_schedules_and_scan_now"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    # ------------------------------------------------------------------
    # 1. Tenant suspension lifecycle columns (retain data on suspend)
    # ------------------------------------------------------------------
    op.add_column(
        "tenants",
        sa.Column("status", sa.String(length=24), nullable=False, server_default="active"),
    )
    op.add_column(
        "tenants",
        sa.Column("suspended_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.add_column(
        "tenants",
        sa.Column("suspended_reason", sa.String(length=400), nullable=True),
    )
    op.add_column(
        "tenants",
        sa.Column("suspended_by_user_id", postgresql.UUID(as_uuid=True), nullable=True),
    )
    op.create_check_constraint(
        "ck_tenants_status",
        "tenants",
        "status IN ('active', 'suspended')",
    )
    op.execute(
        "UPDATE tenants SET status = CASE WHEN is_active THEN 'active' ELSE 'suspended' END;"
    )

    # ------------------------------------------------------------------
    # 2. platform_acting_sessions (time-boxed server-tracked act-as tokens)
    # ------------------------------------------------------------------
    op.create_table(
        "platform_acting_sessions",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            primary_key=True,
            server_default=sa.text("gen_random_uuid()"),
        ),
        sa.Column("actor_user_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("actor_email", sa.String(length=255), nullable=False),
        sa.Column(
            "actor_tenant_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("tenants.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "target_tenant_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("tenants.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("reason", sa.String(length=500), nullable=False),
        sa.Column("read_only", sa.Boolean(), nullable=False, server_default=sa.text("true")),
        sa.Column("ip_address", sa.String(length=64), nullable=True),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("ended_at", sa.DateTime(timezone=True), nullable=True),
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
    )
    op.create_index(
        "ix_platform_acting_sessions_actor",
        "platform_acting_sessions",
        ["actor_user_id", "expires_at"],
    )
    op.create_index(
        "ix_platform_acting_sessions_target",
        "platform_acting_sessions",
        ["target_tenant_id", "created_at"],
    )

    op.execute("ALTER TABLE platform_acting_sessions ENABLE ROW LEVEL SECURITY;")
    op.execute("ALTER TABLE platform_acting_sessions FORCE ROW LEVEL SECURITY;")
    op.execute(
        """
        CREATE POLICY p_platform_acting_sessions_isolation ON platform_acting_sessions
        USING (
            current_setting('app.bypass_rls', true) = 'on'
            OR current_setting('app.auth_lookup', true) = 'on'
        )
        WITH CHECK (
            current_setting('app.bypass_rls', true) = 'on'
        );
        """
    )
    op.execute(
        """
        DO $$
        BEGIN
            IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'kavach_app') THEN
                REVOKE ALL ON TABLE platform_acting_sessions FROM PUBLIC, kavach_app;
                GRANT SELECT, INSERT, UPDATE ON TABLE platform_acting_sessions TO kavach_app;
            END IF;
        END
        $$;
        """
    )

    # ------------------------------------------------------------------
    # 3. platform_audit_logs (append-only, strictly platform_admin visibility)
    # ------------------------------------------------------------------
    op.create_table(
        "platform_audit_logs",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            primary_key=True,
            server_default=sa.text("gen_random_uuid()"),
        ),
        sa.Column("actor_user_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("actor_email", sa.String(length=255), nullable=True),
        sa.Column("target_tenant_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("acting_session_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("action", sa.String(length=80), nullable=False),
        sa.Column("target_type", sa.String(length=64), nullable=False),
        sa.Column("target_id", sa.String(length=128), nullable=True),
        sa.Column("reason", sa.String(length=500), nullable=True),
        sa.Column("read_only", sa.Boolean(), nullable=True),
        sa.Column("http_method", sa.String(length=16), nullable=True),
        sa.Column("http_path", sa.String(length=255), nullable=True),
        sa.Column("request_id", sa.String(length=64), nullable=True),
        sa.Column("ip_address", sa.String(length=64), nullable=True),
        sa.Column("outcome", sa.String(length=32), nullable=False, server_default="success"),
        sa.Column(
            "details",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
            server_default=sa.text("'{}'::jsonb"),
        ),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
    )
    op.create_index(
        "ix_platform_audit_logs_created_id_desc",
        "platform_audit_logs",
        [sa.text("created_at DESC"), sa.text("id DESC")],
    )
    op.create_index(
        "ix_platform_audit_logs_target_created",
        "platform_audit_logs",
        ["target_tenant_id", sa.text("created_at DESC")],
    )
    op.create_index(
        "ix_platform_audit_logs_action",
        "platform_audit_logs",
        ["action", sa.text("created_at DESC")],
    )

    op.execute(
        """
        CREATE OR REPLACE FUNCTION prevent_platform_audit_logs_mutation()
        RETURNS TRIGGER AS $$
        BEGIN
            RAISE EXCEPTION 'platform_audit_logs is append-only; UPDATE and DELETE operations are forbidden';
        END;
        $$ LANGUAGE plpgsql;
        """
    )
    op.execute(
        """
        CREATE TRIGGER trg_platform_audit_logs_append_only
        BEFORE UPDATE OR DELETE ON platform_audit_logs
        FOR EACH ROW EXECUTE FUNCTION prevent_platform_audit_logs_mutation();
        """
    )
    op.execute("ALTER TABLE platform_audit_logs ENABLE ROW LEVEL SECURITY;")
    op.execute("ALTER TABLE platform_audit_logs FORCE ROW LEVEL SECURITY;")
    op.execute(
        """
        CREATE POLICY p_platform_audit_logs_platform_only ON platform_audit_logs
        USING (current_setting('app.bypass_rls', true) = 'on')
        WITH CHECK (current_setting('app.bypass_rls', true) = 'on');
        """
    )
    op.execute(
        """
        DO $$
        BEGIN
            IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'kavach_app') THEN
                REVOKE ALL ON TABLE platform_audit_logs FROM PUBLIC, kavach_app;
                GRANT SELECT, INSERT ON TABLE platform_audit_logs TO kavach_app;
            END IF;
        END
        $$;
        """
    )

    # ------------------------------------------------------------------
    # 4. platform_alerts (alerts raised on acting sessions & suspensions)
    # ------------------------------------------------------------------
    op.create_table(
        "platform_alerts",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            primary_key=True,
            server_default=sa.text("gen_random_uuid()"),
        ),
        sa.Column("alert_type", sa.String(length=64), nullable=False),
        sa.Column("severity", sa.String(length=16), nullable=False, server_default="medium"),
        sa.Column("title", sa.String(length=200), nullable=False),
        sa.Column("detail", sa.String(length=500), nullable=False),
        sa.Column("actor_user_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("actor_email", sa.String(length=255), nullable=True),
        sa.Column("target_tenant_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("acting_session_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("acknowledged_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("acknowledged_by_user_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
    )
    op.create_index(
        "ix_platform_alerts_created_desc",
        "platform_alerts",
        [sa.text("created_at DESC"), sa.text("id DESC")],
    )
    op.execute("ALTER TABLE platform_alerts ENABLE ROW LEVEL SECURITY;")
    op.execute("ALTER TABLE platform_alerts FORCE ROW LEVEL SECURITY;")
    op.execute(
        """
        CREATE POLICY p_platform_alerts_platform_only ON platform_alerts
        USING (current_setting('app.bypass_rls', true) = 'on')
        WITH CHECK (current_setting('app.bypass_rls', true) = 'on');
        """
    )
    op.execute(
        """
        DO $$
        BEGIN
            IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'kavach_app') THEN
                REVOKE ALL ON TABLE platform_alerts FROM PUBLIC, kavach_app;
                GRANT SELECT, INSERT, UPDATE ON TABLE platform_alerts TO kavach_app;
            END IF;
        END
        $$;
        """
    )


def downgrade() -> None:
    op.execute("DROP POLICY IF EXISTS p_platform_alerts_platform_only ON platform_alerts;")
    op.drop_index("ix_platform_alerts_created_desc", table_name="platform_alerts")
    op.drop_table("platform_alerts")

    op.execute("DROP POLICY IF EXISTS p_platform_audit_logs_platform_only ON platform_audit_logs;")
    op.execute("DROP TRIGGER IF EXISTS trg_platform_audit_logs_append_only ON platform_audit_logs;")
    op.execute("DROP FUNCTION IF EXISTS prevent_platform_audit_logs_mutation();")
    op.drop_index("ix_platform_audit_logs_action", table_name="platform_audit_logs")
    op.drop_index("ix_platform_audit_logs_target_created", table_name="platform_audit_logs")
    op.drop_index("ix_platform_audit_logs_created_id_desc", table_name="platform_audit_logs")
    op.drop_table("platform_audit_logs")

    op.execute(
        "DROP POLICY IF EXISTS p_platform_acting_sessions_isolation ON platform_acting_sessions;"
    )
    op.drop_index("ix_platform_acting_sessions_target", table_name="platform_acting_sessions")
    op.drop_index("ix_platform_acting_sessions_actor", table_name="platform_acting_sessions")
    op.drop_table("platform_acting_sessions")

    op.drop_constraint("ck_tenants_status", "tenants", type_="check")
    op.drop_column("tenants", "suspended_by_user_id")
    op.drop_column("tenants", "suspended_reason")
    op.drop_column("tenants", "suspended_at")
    op.drop_column("tenants", "status")
