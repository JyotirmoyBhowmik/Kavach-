"""Add tenants.is_demo and tenant_onboarding_metrics table with RLS and kavach_app grants.

Revision ID: 0039_onboarding_and_ttfv_metrics
Revises: 0038_exploit_context_persistence
Create Date: 2026-12-30 21:20:00+00:00
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0039_onboarding_and_ttfv_metrics"
down_revision: str | None = "0038_exploit_context_persistence"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column(
        "tenants",
        sa.Column(
            "is_demo",
            sa.Boolean(),
            nullable=False,
            server_default=sa.text("false"),
        ),
    )

    op.create_table(
        "tenant_onboarding_metrics",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True, nullable=False),
        sa.Column(
            "tenant_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("tenants.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("tenant_created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("kb_ready_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("first_agent_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("first_inventory_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("first_finding_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("first_closed_finding_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("wizard_completed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "onboarding_step",
            sa.String(length=48),
            nullable=False,
            server_default="kb_readiness",
        ),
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
        sa.UniqueConstraint("tenant_id", name="uq_tenant_onboarding_metrics_tenant"),
    )
    op.create_index(
        "ix_tenant_onboarding_metrics_tenant",
        "tenant_onboarding_metrics",
        ["tenant_id"],
    )

    op.execute("ALTER TABLE tenant_onboarding_metrics ENABLE ROW LEVEL SECURITY;")
    op.execute("ALTER TABLE tenant_onboarding_metrics FORCE ROW LEVEL SECURITY;")
    op.execute(
        """
        CREATE POLICY tenant_isolation ON tenant_onboarding_metrics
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
                ON TABLE tenant_onboarding_metrics TO kavach_app;
            END IF;
        END $$;
        """
    )


def downgrade() -> None:
    op.execute("DROP POLICY IF EXISTS tenant_isolation ON tenant_onboarding_metrics;")
    op.execute("DROP INDEX IF EXISTS ix_tenant_onboarding_metrics_tenant;")
    op.drop_table("tenant_onboarding_metrics")
    op.drop_column("tenants", "is_demo")
