"""Add tenant-scoped finding_accuracy_feedback table with RLS and kavach_app grants.

Revision ID: 0037_accuracy_feedback
Revises: 0036_drop_legacy_asset_id_ck
Create Date: 2026-12-30 20:30:00+00:00
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0037_accuracy_feedback"
down_revision: str | None = "0036_drop_legacy_asset_id_ck"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "finding_accuracy_feedback",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True, nullable=False),
        sa.Column(
            "tenant_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("tenants.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("finding_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("asset_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("vex_suppression_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("cve_or_advisory_id", sa.String(length=96), nullable=False),
        sa.Column("package_name", sa.String(length=255), nullable=True),
        sa.Column("installed_version", sa.String(length=128), nullable=True),
        sa.Column("fixed_version", sa.String(length=128), nullable=True),
        sa.Column("distro", sa.String(length=96), nullable=True),
        sa.Column("ecosystem", sa.String(length=64), nullable=True),
        sa.Column("reason", sa.Text(), nullable=False),
        sa.Column("status", sa.String(length=32), nullable=False, server_default="pending_review"),
        sa.Column("reported_by_user_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("reported_by_email", sa.String(length=320), nullable=True),
        sa.Column("reviewed_by_user_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("reviewed_by_email", sa.String(length=320), nullable=True),
        sa.Column("review_note", sa.Text(), nullable=True),
        sa.Column("reviewed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "corpus_case",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=True,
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
        sa.UniqueConstraint("tenant_id", "id", name="uq_finding_accuracy_feedback_tenant_id"),
        sa.ForeignKeyConstraint(
            ["tenant_id", "finding_id"],
            ["findings.tenant_id", "findings.id"],
            name="fk_accuracy_feedback_tenant_finding",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "asset_id"],
            ["assets.tenant_id", "assets.id"],
            name="fk_accuracy_feedback_tenant_asset",
            ondelete="SET NULL",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "vex_suppression_id"],
            ["vex_suppressions.tenant_id", "vex_suppressions.id"],
            name="fk_accuracy_feedback_tenant_vex",
            ondelete="SET NULL",
        ),
        sa.CheckConstraint(
            "status IN ('pending_review', 'confirmed_error', 'rejected')",
            name="ck_accuracy_feedback_status_valid",
        ),
    )
    op.create_index(
        "ix_accuracy_feedback_tenant_status",
        "finding_accuracy_feedback",
        ["tenant_id", "status", "created_at"],
    )
    op.create_index(
        "ix_accuracy_feedback_tenant_finding",
        "finding_accuracy_feedback",
        ["tenant_id", "finding_id"],
    )

    op.execute("ALTER TABLE finding_accuracy_feedback ENABLE ROW LEVEL SECURITY;")
    op.execute("ALTER TABLE finding_accuracy_feedback FORCE ROW LEVEL SECURITY;")
    op.execute(
        """
        CREATE POLICY tenant_isolation ON finding_accuracy_feedback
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
                ON TABLE finding_accuracy_feedback TO kavach_app;
            END IF;
        END $$;
        """
    )


def downgrade() -> None:
    op.execute("DROP POLICY IF EXISTS tenant_isolation ON finding_accuracy_feedback;")
    op.execute("DROP INDEX IF EXISTS ix_accuracy_feedback_tenant_finding;")
    op.execute("DROP INDEX IF EXISTS ix_accuracy_feedback_tenant_status;")
    op.drop_table("finding_accuracy_feedback")
