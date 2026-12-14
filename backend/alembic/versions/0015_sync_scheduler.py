"""Add serverless sync scheduler fields, connector_alerts (with RLS), and internal_job_nonces.

Revision ID: 0015_sync_scheduler
Revises: 0014_collectors
Create Date: 2026-12-14 08:25:00+00:00
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0015_sync_scheduler"
down_revision: str | None = "0014_collectors"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    # 1. Backoff & failure alert tracking columns on connectors
    op.add_column(
        "connectors",
        sa.Column("consecutive_failures", sa.Integer(), nullable=False, server_default="0"),
    )
    op.add_column(
        "connectors",
        sa.Column("next_retry_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.add_column(
        "connectors",
        sa.Column("failure_alerted_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.create_index(
        "ix_connectors_scheduler_due",
        "connectors",
        ["status", "schedule", "next_retry_at", "last_success_at"],
    )

    # 2. Tenant-scoped connector_alerts table (with PostgreSQL RLS)
    op.create_table(
        "connector_alerts",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True, nullable=False),
        sa.Column(
            "tenant_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("tenants.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("connector_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("owner_group_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column(
            "alert_type",
            sa.String(length=32),
            nullable=False,
            server_default="repeated_failure",
        ),
        sa.Column("severity", sa.String(length=16), nullable=False, server_default="critical"),
        sa.Column("status", sa.String(length=24), nullable=False, server_default="open"),
        sa.Column("consecutive_failures", sa.Integer(), nullable=False, server_default="1"),
        sa.Column("message", sa.Text(), nullable=False),
        sa.Column("last_error", sa.Text(), nullable=True),
        sa.Column(
            "notified_admin_emails",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
            server_default=sa.text("'[]'::jsonb"),
        ),
        sa.Column("acknowledged_by_user_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("acknowledged_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("resolved_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("NOW()"),
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("NOW()"),
        ),
        sa.UniqueConstraint("tenant_id", "id", name="uq_connector_alerts_tenant_id"),
        sa.ForeignKeyConstraint(
            ["tenant_id", "connector_id"],
            ["connectors.tenant_id", "connectors.id"],
            name="fk_connector_alerts_tenant_connector",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "owner_group_id"],
            ["groups.tenant_id", "groups.id"],
            name="fk_connector_alerts_tenant_group",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "acknowledged_by_user_id"],
            ["users.tenant_id", "users.id"],
            name="fk_connector_alerts_tenant_ack_by",
        ),
        sa.CheckConstraint(
            "alert_type IN ('repeated_failure', 'stuck_run')",
            name="ck_connector_alerts_type_valid",
        ),
        sa.CheckConstraint(
            "severity IN ('warning', 'critical')",
            name="ck_connector_alerts_severity_valid",
        ),
        sa.CheckConstraint(
            "status IN ('open', 'acknowledged', 'resolved')",
            name="ck_connector_alerts_status_valid",
        ),
    )
    op.create_index("ix_connector_alerts_tenant_id", "connector_alerts", ["tenant_id"])
    op.create_index(
        "ix_connector_alerts_tenant_status", "connector_alerts", ["tenant_id", "status"]
    )
    op.create_index(
        "ix_connector_alerts_tenant_connector", "connector_alerts", ["tenant_id", "connector_id"]
    )

    op.execute("ALTER TABLE connector_alerts ENABLE ROW LEVEL SECURITY;")
    op.execute("ALTER TABLE connector_alerts FORCE ROW LEVEL SECURITY;")
    op.execute("DROP POLICY IF EXISTS p_connector_alerts_tenant_isolation ON connector_alerts;")
    op.execute(
        """
        CREATE POLICY p_connector_alerts_tenant_isolation ON connector_alerts
        USING (
            current_setting('app.bypass_rls', true) = 'on'
            OR current_setting('app.platform_admin', true) = 'true'
            OR tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid
        )
        WITH CHECK (
            current_setting('app.bypass_rls', true) = 'on'
            OR current_setting('app.platform_admin', true) = 'true'
            OR tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid
        );
        """
    )

    # 3. Replay-protection nonce ledger for /internal/jobs/run
    op.create_table(
        "internal_job_nonces",
        sa.Column("nonce", sa.String(length=128), primary_key=True, nullable=False),
        sa.Column("endpoint", sa.String(length=128), nullable=False),
        sa.Column("received_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_internal_job_nonces_expires_at", "internal_job_nonces", ["expires_at"])

    # 4. Ensure kavach_app has privileges on the new tables
    op.execute(
        """
        DO $$
        BEGIN
            IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'kavach_app') THEN
                GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE connector_alerts, internal_job_nonces TO kavach_app;
            END IF;
        END
        $$;
        """
    )


def downgrade() -> None:
    op.drop_table("internal_job_nonces")
    op.execute("DROP POLICY IF EXISTS p_connector_alerts_tenant_isolation ON connector_alerts;")
    op.drop_table("connector_alerts")
    op.drop_index("ix_connectors_scheduler_due", table_name="connectors")
    op.drop_column("connectors", "failure_alerted_at")
    op.drop_column("connectors", "next_retry_at")
    op.drop_column("connectors", "consecutive_failures")
