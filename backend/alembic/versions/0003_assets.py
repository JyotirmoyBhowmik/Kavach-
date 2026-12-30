"""Create assets table with JSONB tags, criticality/type/environment constraints, and soft delete.

Revision ID: 0003_assets
Revises: 0002_auth_iam_audit
Create Date: 2026-12-13 05:35:00+00:00
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0003_assets"
down_revision: str | Sequence[str] | None = "0002_auth_iam_audit"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "assets",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True, nullable=False),
        sa.Column("organization_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("owner_team_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("name", sa.String(length=160), nullable=False),
        sa.Column("type", sa.String(length=32), nullable=False),
        sa.Column("hostname", sa.String(length=255), nullable=True),
        sa.Column("ip", sa.String(length=45), nullable=True),
        sa.Column("environment", sa.String(length=16), nullable=False),
        sa.Column("criticality", sa.SmallInteger(), nullable=False, server_default=sa.text("3")),
        sa.Column(
            "internet_exposed", sa.Boolean(), nullable=False, server_default=sa.text("false")
        ),
        sa.Column(
            "tags",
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
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
        sa.Column("deleted_at", sa.DateTime(timezone=True), nullable=True),
        sa.ForeignKeyConstraint(
            ["organization_id"],
            ["organizations.id"],
            name="fk_assets_organization_id",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["owner_team_id"],
            ["teams.id"],
            name="fk_assets_owner_team_id",
            ondelete="RESTRICT",
        ),
        sa.CheckConstraint(
            "criticality >= 1 AND criticality <= 5", name="ck_assets_criticality_range"
        ),
        sa.CheckConstraint(
            "type IN ('host', 'application', 'container', 'cloud_resource')",
            name="ck_assets_type_valid",
        ),
        sa.CheckConstraint(
            "environment IN ('prod', 'staging', 'dev')",
            name="ck_assets_environment_valid",
        ),
    )

    op.create_index("ix_assets_org_active", "assets", ["organization_id", "deleted_at"])
    op.create_index("ix_assets_org_team", "assets", ["organization_id", "owner_team_id"])
    op.create_index(
        "ix_assets_org_env_crit",
        "assets",
        ["organization_id", "environment", "criticality"],
    )
    op.create_index(
        "ix_assets_tags_gin",
        "assets",
        ["tags"],
        postgresql_using="gin",
    )
    op.create_index(
        "uq_assets_org_name_active",
        "assets",
        ["organization_id", "name"],
        unique=True,
        postgresql_where=sa.text("deleted_at IS NULL"),
    )


def downgrade() -> None:
    op.execute("DROP INDEX IF EXISTS uq_assets_org_name_active")
    op.execute("DROP INDEX IF EXISTS ix_assets_tags_gin")
    op.execute("DROP INDEX IF EXISTS ix_assets_org_env_crit")
    op.execute("DROP INDEX IF EXISTS ix_assets_org_team")
    op.execute("DROP INDEX IF EXISTS ix_assets_org_active")
    op.drop_table("assets")
