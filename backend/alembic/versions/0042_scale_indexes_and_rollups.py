"""Add hot-path findings indexes and dashboard_daily_rollups pre-aggregated table.

Revision ID: 0042_scale_indexes_and_rollups
Revises: 0041_enterprise_mssp_governance
Create Date: 2026-12-30 22:20:00+00:00
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0042_scale_indexes_and_rollups"
down_revision: str | None = "0041_enterprise_mssp_governance"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "dashboard_daily_rollups",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True, nullable=False),
        sa.Column(
            "tenant_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("tenants.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("bucket_date", sa.Date(), nullable=False),
        sa.Column("open_critical", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("open_high", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("open_kev", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("closed_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("assets_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
        sa.UniqueConstraint("tenant_id", "bucket_date", name="uq_dashboard_rollups_tenant_day"),
    )
    op.create_index(
        "ix_dashboard_rollups_tenant_day",
        "dashboard_daily_rollups",
        ["tenant_id", "bucket_date"],
    )
    op.execute("ALTER TABLE dashboard_daily_rollups ENABLE ROW LEVEL SECURITY;")
    op.execute("ALTER TABLE dashboard_daily_rollups FORCE ROW LEVEL SECURITY;")
    op.execute(
        """
        CREATE POLICY tenant_isolation ON dashboard_daily_rollups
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
                GRANT SELECT, INSERT, UPDATE, DELETE
                ON TABLE dashboard_daily_rollups TO kavach_app;
            END IF;
        END $$;
        """
    )

    # Expand-safe hot-path composite indexes for 5M+ findings queries.
    op.create_index(
        "ix_findings_tenant_status_risk",
        "findings",
        ["tenant_id", "status", "risk_score"],
    )


def downgrade() -> None:
    op.execute("DROP INDEX IF EXISTS ix_findings_tenant_status_risk;")
    op.execute("DROP POLICY IF EXISTS tenant_isolation ON dashboard_daily_rollups;")
    op.execute("DROP INDEX IF EXISTS ix_dashboard_rollups_tenant_day;")
    op.drop_table("dashboard_daily_rollups")
