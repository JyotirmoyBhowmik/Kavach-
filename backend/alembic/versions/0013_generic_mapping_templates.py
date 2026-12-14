"""Create tenant-scoped connector_mapping_templates table with PostgreSQL RLS.

Revision ID: 0013_generic_mapping_templates
Revises: 0012_crowdstrike_stale_status
Create Date: 2026-12-14 05:35:00+00:00
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0013_generic_mapping_templates"
down_revision: str | None = "0012_crowdstrike_stale_status"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_TABLE = "connector_mapping_templates"


def upgrade() -> None:
    op.create_table(
        _TABLE,
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True, nullable=False),
        sa.Column(
            "tenant_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("tenants.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("name", sa.String(length=120), nullable=False),
        sa.Column("description", sa.Text(), nullable=True),
        sa.Column("mode", sa.String(length=24), nullable=False, server_default="rest_pull"),
        sa.Column("vendor_hint", sa.String(length=80), nullable=True),
        sa.Column("schema_version", sa.String(length=16), nullable=False, server_default="1.0"),
        sa.Column(
            "definition",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
            server_default=sa.text("'{}'::jsonb"),
        ),
        sa.Column("created_by_user_id", postgresql.UUID(as_uuid=True), nullable=True),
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
        sa.UniqueConstraint("tenant_id", "id", name="uq_connector_mapping_templates_tenant_id"),
        sa.UniqueConstraint("tenant_id", "name", name="uq_connector_mapping_templates_tenant_name"),
        sa.ForeignKeyConstraint(
            ["tenant_id", "created_by_user_id"],
            ["users.tenant_id", "users.id"],
            name="fk_connector_mapping_templates_tenant_created_by",
        ),
        sa.CheckConstraint(
            "mode IN ('rest_pull', 'webhook', 'file_fetch')",
            name="ck_connector_mapping_templates_mode_valid",
        ),
    )
    op.create_index("ix_connector_mapping_templates_tenant_id", _TABLE, ["tenant_id"])
    op.create_index("ix_connector_mapping_templates_tenant_mode", _TABLE, ["tenant_id", "mode"])

    op.execute(f"ALTER TABLE {_TABLE} ENABLE ROW LEVEL SECURITY;")
    op.execute(f"ALTER TABLE {_TABLE} FORCE ROW LEVEL SECURITY;")
    op.execute(f"DROP POLICY IF EXISTS p_{_TABLE}_tenant_isolation ON {_TABLE};")
    op.execute(
        f"""
        CREATE POLICY p_{_TABLE}_tenant_isolation ON {_TABLE}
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
    op.execute(
        f"""
        DO $$
        BEGIN
            IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'kavach_app') THEN
                GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE {_TABLE} TO kavach_app;
            END IF;
        END
        $$;
        """
    )


def downgrade() -> None:
    op.execute(f"DROP POLICY IF EXISTS p_{_TABLE}_tenant_isolation ON {_TABLE};")
    op.drop_table(_TABLE)
