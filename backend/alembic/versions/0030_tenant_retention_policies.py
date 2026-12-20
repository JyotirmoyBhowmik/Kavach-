"""Add tenant_retention_policies table with FORCE ROW LEVEL SECURITY.

Revision ID: 0030_tenant_retention_policies
Revises: 0029_remediation_verification_loop
Create Date: 2026-12-20 08:30:00+00:00
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0030_tenant_retention_policies"
down_revision: str | None = "0029_remediation_verification_loop"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "tenant_retention_policies",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True, nullable=False),
        sa.Column(
            "tenant_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("tenants.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("audit_logs_days", sa.Integer(), nullable=False, server_default=sa.text("365")),
        sa.Column(
            "agent_snapshots_days", sa.Integer(), nullable=False, server_default=sa.text("90")
        ),
        sa.Column(
            "scan_raw_artifacts_days", sa.Integer(), nullable=False, server_default=sa.text("90")
        ),
        sa.Column("report_exports_days", sa.Integer(), nullable=False, server_default=sa.text("7")),
        sa.Column("sync_runs_days", sa.Integer(), nullable=False, server_default=sa.text("90")),
        sa.Column(
            "revoked_sessions_days", sa.Integer(), nullable=False, server_default=sa.text("30")
        ),
        sa.Column("notifications_days", sa.Integer(), nullable=False, server_default=sa.text("90")),
        sa.Column(
            "legal_hold_enabled",
            sa.Boolean(),
            nullable=False,
            server_default=sa.text("false"),
        ),
        sa.Column(
            "auto_purge_enabled",
            sa.Boolean(),
            nullable=False,
            server_default=sa.text("true"),
        ),
        sa.Column(
            "pseudonymize_erased_users",
            sa.Boolean(),
            nullable=False,
            server_default=sa.text("true"),
        ),
        sa.Column("last_purge_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_purge_summary", postgresql.JSONB(), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.UniqueConstraint("tenant_id", name="uq_tenant_retention_policies_tenant_id"),
        sa.CheckConstraint(
            "audit_logs_days >= 90 AND audit_logs_days <= 3650",
            name="ck_tenant_retention_audit_logs_days",
        ),
        sa.CheckConstraint(
            "agent_snapshots_days >= 7 AND agent_snapshots_days <= 730",
            name="ck_tenant_retention_agent_snapshots_days",
        ),
        sa.CheckConstraint(
            "scan_raw_artifacts_days >= 7 AND scan_raw_artifacts_days <= 730",
            name="ck_tenant_retention_scan_raw_artifacts_days",
        ),
        sa.CheckConstraint(
            "report_exports_days >= 1 AND report_exports_days <= 365",
            name="ck_tenant_retention_report_exports_days",
        ),
        sa.CheckConstraint(
            "sync_runs_days >= 14 AND sync_runs_days <= 730",
            name="ck_tenant_retention_sync_runs_days",
        ),
        sa.CheckConstraint(
            "revoked_sessions_days >= 7 AND revoked_sessions_days <= 365",
            name="ck_tenant_retention_revoked_sessions_days",
        ),
        sa.CheckConstraint(
            "notifications_days >= 7 AND notifications_days <= 365",
            name="ck_tenant_retention_notifications_days",
        ),
    )

    op.execute("ALTER TABLE tenant_retention_policies ENABLE ROW LEVEL SECURITY;")
    op.execute("ALTER TABLE tenant_retention_policies FORCE ROW LEVEL SECURITY;")
    op.execute(
        "DROP POLICY IF EXISTS p_tenant_retention_policies_tenant_isolation "
        "ON tenant_retention_policies;"
    )
    op.execute(
        """
        CREATE POLICY p_tenant_retention_policies_tenant_isolation ON tenant_retention_policies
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
        """
        DO $$
        BEGIN
            IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'kavach_app') THEN
                GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE tenant_retention_policies TO kavach_app;
            END IF;
        END
        $$;
        """
    )


def downgrade() -> None:
    op.execute(
        "DROP POLICY IF EXISTS p_tenant_retention_policies_tenant_isolation "
        "ON tenant_retention_policies;"
    )
    op.execute(
        """
        DO $$
        BEGIN
            IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'kavach_app') THEN
                REVOKE SELECT, INSERT, UPDATE, DELETE ON TABLE tenant_retention_policies FROM kavach_app;
            END IF;
        END
        $$;
        """
    )
    op.drop_table("tenant_retention_policies")
