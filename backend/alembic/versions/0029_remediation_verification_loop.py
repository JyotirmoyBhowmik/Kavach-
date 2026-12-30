"""Add finding verification loop columns and finding_verifications table with RLS.

Revision ID: 0029_remediation_verification_loop
Revises: 0028_agentless_scanning
Create Date: 2026-12-19 08:10:00+00:00
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0029_remediation_verification_loop"
down_revision: str | None = "0028_agentless_scanning"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column(
        "findings",
        sa.Column(
            "verification_status",
            sa.String(24),
            nullable=False,
            server_default="none",
        ),
    )
    op.add_column(
        "findings",
        sa.Column("verification_method", sa.String(32), nullable=True),
    )
    op.add_column(
        "findings",
        sa.Column("verification_scheduled_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.add_column(
        "findings",
        sa.Column("verification_completed_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.add_column(
        "findings",
        sa.Column("verification_scan_job_id", postgresql.UUID(as_uuid=True), nullable=True),
    )
    op.add_column(
        "findings",
        sa.Column("verification_evidence", postgresql.JSONB(), nullable=True),
    )
    op.create_check_constraint(
        "ck_findings_verification_status_valid",
        "findings",
        "verification_status IN ('none', 'scheduled', 'verifying', 'verified', 'regressed', 'not_verified')",
    )

    op.create_table(
        "finding_verifications",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True, nullable=False),
        sa.Column(
            "tenant_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("tenants.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("finding_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("asset_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("method", sa.String(32), nullable=False),
        sa.Column("status", sa.String(24), nullable=False, server_default="scheduled"),
        sa.Column("target_summary", sa.String(255), nullable=False),
        sa.Column("scan_job_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("agent_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("triggered_by_user_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("triggered_by_email", sa.String(255), nullable=True),
        sa.Column(
            "scheduled_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.Column("completed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "evidence",
            postgresql.JSONB(),
            nullable=False,
            server_default=sa.text("'{}'::jsonb"),
        ),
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
        sa.ForeignKeyConstraint(
            ["tenant_id", "finding_id"],
            ["findings.tenant_id", "findings.id"],
            name="fk_finding_verifications_tenant_finding",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "asset_id"],
            ["assets.tenant_id", "assets.id"],
            name="fk_finding_verifications_tenant_asset",
            ondelete="CASCADE",
        ),
        sa.CheckConstraint(
            "method IN ('agent_inventory', 'agentless_rescan', 'next_scan', 'manual')",
            name="ck_finding_verifications_method_valid",
        ),
        sa.CheckConstraint(
            "status IN ('scheduled', 'verifying', 'verified', 'regressed', 'not_verified', 'cancelled')",
            name="ck_finding_verifications_status_valid",
        ),
    )
    op.create_index(
        "ix_finding_verifications_tenant_finding",
        "finding_verifications",
        ["tenant_id", "finding_id", "scheduled_at"],
    )
    op.create_index(
        "ix_finding_verifications_tenant_asset_status",
        "finding_verifications",
        ["tenant_id", "asset_id", "status"],
    )

    op.execute("ALTER TABLE finding_verifications ENABLE ROW LEVEL SECURITY;")
    op.execute("ALTER TABLE finding_verifications FORCE ROW LEVEL SECURITY;")
    op.execute(
        "DROP POLICY IF EXISTS p_finding_verifications_tenant_isolation ON finding_verifications;"
    )
    op.execute(
        """
        CREATE POLICY p_finding_verifications_tenant_isolation ON finding_verifications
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
                GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE finding_verifications TO kavach_app;
            END IF;
        END
        $$;
        """
    )


def downgrade() -> None:
    op.execute(
        "DROP POLICY IF EXISTS p_finding_verifications_tenant_isolation ON finding_verifications;"
    )
    op.execute(
        """
        DO $$
        BEGIN
            IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'kavach_app') THEN
                REVOKE SELECT, INSERT, UPDATE, DELETE ON TABLE finding_verifications FROM kavach_app;
            END IF;
        END
        $$;
        """
    )
    op.drop_table("finding_verifications")

    op.drop_constraint("ck_findings_verification_status_valid", "findings", type_="check")
    op.drop_column("findings", "verification_evidence")
    op.drop_column("findings", "verification_scan_job_id")
    op.drop_column("findings", "verification_completed_at")
    op.drop_column("findings", "verification_scheduled_at")
    op.drop_column("findings", "verification_method")
    op.drop_column("findings", "verification_status")
