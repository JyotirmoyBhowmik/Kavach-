"""Dashboards and requester-scoped CSV/PDF report exports.

Revision ID: 0020_dashboards_and_report_exports
Revises: 0019_integrations_api_keys_webhooks
Create Date: 2026-12-14 22:05:00
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0020_dashboards_and_report_exports"
down_revision = "0019_integrations_api_keys_webhooks"
branch_labels = None
depends_on = None


def _enable_tenant_rls(table_name: str) -> None:
    op.execute(f"ALTER TABLE {table_name} ENABLE ROW LEVEL SECURITY")
    op.execute(f"ALTER TABLE {table_name} FORCE ROW LEVEL SECURITY")
    op.execute(f"DROP POLICY IF EXISTS p_{table_name}_tenant_isolation ON {table_name}")
    op.execute(
        f"""
        CREATE POLICY p_{table_name}_tenant_isolation ON {table_name}
        USING (
            current_setting('app.bypass_rls', true) = 'on'
            OR tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid
        )
        WITH CHECK (
            current_setting('app.bypass_rls', true) = 'on'
            OR tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid
        )
        """
    )


def upgrade() -> None:
    op.create_table(
        "report_exports",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("tenant_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("requested_by_user_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("report_type", sa.String(length=24), nullable=False, server_default="executive"),
        sa.Column("format", sa.String(length=16), nullable=False, server_default="pdf"),
        sa.Column("title", sa.String(length=160), nullable=False),
        sa.Column("filename", sa.String(length=180), nullable=False),
        sa.Column("content_type", sa.String(length=96), nullable=False),
        sa.Column("size_bytes", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("sha256", sa.String(length=64), nullable=False),
        sa.Column("scope_key", sa.String(length=96), nullable=False, server_default="tenant"),
        sa.Column(
            "summary_json",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
            server_default=sa.text("'{}'::jsonb"),
        ),
        sa.Column("payload_bytes", sa.LargeBinary(), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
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
        sa.PrimaryKeyConstraint("id", name="pk_report_exports"),
        sa.ForeignKeyConstraint(
            ["tenant_id"],
            ["tenants.id"],
            name="fk_report_exports_tenant",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "requested_by_user_id"],
            ["users.tenant_id", "users.id"],
            name="fk_report_exports_tenant_requester",
            ondelete="CASCADE",
        ),
        sa.UniqueConstraint("tenant_id", "id", name="uq_report_exports_tenant_id"),
        sa.CheckConstraint(
            "format IN ('csv', 'pdf')",
            name="ck_report_exports_format_valid",
        ),
        sa.CheckConstraint(
            "report_type IN ('executive', 'analyst')",
            name="ck_report_exports_type_valid",
        ),
        sa.CheckConstraint(
            "size_bytes >= 0",
            name="ck_report_exports_size_non_negative",
        ),
    )
    op.create_index(
        "ix_report_exports_tenant_requester",
        "report_exports",
        ["tenant_id", "requested_by_user_id", "created_at"],
    )
    op.create_index("ix_report_exports_expires_at", "report_exports", ["expires_at"])
    _enable_tenant_rls("report_exports")

    op.execute(
        """
        DO $$
        BEGIN
            IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'kavach_app') THEN
                GRANT SELECT, INSERT, UPDATE, DELETE ON report_exports TO kavach_app;
            END IF;
        END $$;
        """
    )


def downgrade() -> None:
    op.execute("DROP POLICY IF EXISTS p_report_exports_tenant_isolation ON report_exports")
    op.drop_table("report_exports")
