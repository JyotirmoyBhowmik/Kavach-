"""Add tenant soft-delete grace period, domain/group soft-delete columns, and active-slug indexes.

Revision ID: 0035_management_gaps_lifecycle
Revises: 0034_platform_console_act_as_and_suspension
Create Date: 2026-12-27 11:00:00+00:00
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0035_management_gaps_lifecycle"
down_revision: str | None = "0034_platform_console_act_as_and_suspension"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    # ------------------------------------------------------------------
    # 1. Tenants: soft-delete 30-day grace window & pending_delete status
    # ------------------------------------------------------------------
    op.add_column(
        "tenants",
        sa.Column("deleted_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.add_column(
        "tenants",
        sa.Column("purge_after", sa.DateTime(timezone=True), nullable=True),
    )
    op.add_column(
        "tenants",
        sa.Column("deleted_by_user_id", postgresql.UUID(as_uuid=True), nullable=True),
    )

    op.drop_constraint("ck_tenants_status", "tenants", type_="check")
    op.create_check_constraint(
        "ck_tenants_status",
        "tenants",
        "status IN ('active', 'suspended', 'pending_delete')",
    )

    op.execute("ALTER TABLE tenants DROP CONSTRAINT IF EXISTS uq_organizations_slug;")
    op.execute("ALTER TABLE tenants DROP CONSTRAINT IF EXISTS uq_tenants_slug;")
    op.execute("DROP INDEX IF EXISTS ix_organizations_slug;")
    op.execute("DROP INDEX IF EXISTS ix_tenants_slug;")
    op.create_index(
        "ux_tenants_active_slug",
        "tenants",
        ["slug"],
        unique=True,
        postgresql_where=sa.text("deleted_at IS NULL"),
    )
    op.create_index(
        "ix_tenants_status_deleted",
        "tenants",
        ["status", "deleted_at"],
    )

    # ------------------------------------------------------------------
    # 2. Domains: soft-delete & partial active slug uniqueness
    # ------------------------------------------------------------------
    op.add_column(
        "domains",
        sa.Column("deleted_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.execute("ALTER TABLE domains DROP CONSTRAINT IF EXISTS uq_domains_tenant_slug;")
    op.create_index(
        "ux_domains_tenant_active_slug",
        "domains",
        ["tenant_id", "slug"],
        unique=True,
        postgresql_where=sa.text("deleted_at IS NULL"),
    )
    op.create_index(
        "ix_domains_tenant_deleted",
        "domains",
        ["tenant_id", "deleted_at"],
    )

    # ------------------------------------------------------------------
    # 3. Groups: soft-delete & partial active slug uniqueness
    # ------------------------------------------------------------------
    op.add_column(
        "groups",
        sa.Column("deleted_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.execute("ALTER TABLE groups DROP CONSTRAINT IF EXISTS uq_groups_tenant_slug;")
    op.create_index(
        "ux_groups_tenant_active_slug",
        "groups",
        ["tenant_id", "slug"],
        unique=True,
        postgresql_where=sa.text("deleted_at IS NULL"),
    )
    op.create_index(
        "ix_groups_tenant_deleted",
        "groups",
        ["tenant_id", "deleted_at"],
    )


def downgrade() -> None:
    # Groups
    op.drop_index("ix_groups_tenant_deleted", table_name="groups")
    op.drop_index("ux_groups_tenant_active_slug", table_name="groups")
    op.create_unique_constraint("uq_groups_tenant_slug", "groups", ["tenant_id", "slug"])
    op.drop_column("groups", "deleted_at")

    # Domains
    op.drop_index("ix_domains_tenant_deleted", table_name="domains")
    op.drop_index("ux_domains_tenant_active_slug", table_name="domains")
    op.create_unique_constraint("uq_domains_tenant_slug", "domains", ["tenant_id", "slug"])
    op.drop_column("domains", "deleted_at")

    # Tenants
    op.execute(
        "UPDATE tenants SET status = 'suspended', is_active = false WHERE status = 'pending_delete';"
    )
    op.drop_index("ix_tenants_status_deleted", table_name="tenants")
    op.drop_index("ux_tenants_active_slug", table_name="tenants")
    op.create_unique_constraint("uq_organizations_slug", "tenants", ["slug"])
    op.create_index("ix_organizations_slug", "tenants", ["slug"], unique=True)
    op.drop_constraint("ck_tenants_status", "tenants", type_="check")
    op.create_check_constraint(
        "ck_tenants_status",
        "tenants",
        "status IN ('active', 'suspended')",
    )
    op.drop_column("tenants", "deleted_by_user_id")
    op.drop_column("tenants", "purge_after")
    op.drop_column("tenants", "deleted_at")
