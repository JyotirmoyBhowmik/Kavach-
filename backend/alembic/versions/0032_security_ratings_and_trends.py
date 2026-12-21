"""Add tenant_rating_configs, asset_ratings, and rating_snapshots with FORCE RLS.

Revision ID: 0032_security_ratings_and_trends
Revises: 0031_cvss_authority_and_distro_severity
Create Date: 2026-12-21 13:10:00+00:00
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0032_security_ratings_and_trends"
down_revision: str | None = "0031_cvss_authority_and_distro_severity"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_TABLES = ("tenant_rating_configs", "asset_ratings", "rating_snapshots")


def _enable_rls_and_grants(table: str) -> None:
    policy = f"p_{table}_tenant_isolation"
    op.execute(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY;")
    op.execute(f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY;")
    op.execute(f"DROP POLICY IF EXISTS {policy} ON {table};")
    op.execute(
        f"""
        CREATE POLICY {policy} ON {table}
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
        f"""
        DO $$
        BEGIN
            IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'kavach_app') THEN
                GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE {table} TO kavach_app;
            END IF;
        END
        $$;
        """
    )


def _drop_rls_and_grants(table: str) -> None:
    policy = f"p_{table}_tenant_isolation"
    op.execute(f"DROP POLICY IF EXISTS {policy} ON {table};")
    op.execute(
        f"""
        DO $$
        BEGIN
            IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'kavach_app') THEN
                REVOKE SELECT, INSERT, UPDATE, DELETE ON TABLE {table} FROM kavach_app;
            END IF;
        END
        $$;
        """
    )


def upgrade() -> None:
    op.create_table(
        "tenant_rating_configs",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True, nullable=False),
        sa.Column(
            "tenant_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("tenants.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("risk_score_weight", sa.Float(), nullable=False, server_default=sa.text("1.0")),
        sa.Column("kev_extra_weight", sa.Float(), nullable=False, server_default=sa.text("30.0")),
        sa.Column(
            "exposure_extra_weight", sa.Float(), nullable=False, server_default=sa.text("15.0")
        ),
        sa.Column("low_diminishing_cap", sa.Float(), nullable=False, server_default=sa.text("12.0")),
        sa.Column(
            "medium_diminishing_cap", sa.Float(), nullable=False, server_default=sa.text("25.0")
        ),
        sa.Column(
            "high_diminishing_cap", sa.Float(), nullable=False, server_default=sa.text("45.0")
        ),
        sa.Column(
            "critical_diminishing_cap", sa.Float(), nullable=False, server_default=sa.text("70.0")
        ),
        sa.Column("grade_a_min", sa.Float(), nullable=False, server_default=sa.text("90.0")),
        sa.Column("grade_b_min", sa.Float(), nullable=False, server_default=sa.text("80.0")),
        sa.Column("grade_c_min", sa.Float(), nullable=False, server_default=sa.text("70.0")),
        sa.Column("grade_d_min", sa.Float(), nullable=False, server_default=sa.text("60.0")),
        sa.Column("updated_by_user_id", postgresql.UUID(as_uuid=True), nullable=True),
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
        sa.UniqueConstraint("tenant_id", name="uq_tenant_rating_configs_tenant_id"),
        sa.CheckConstraint(
            "risk_score_weight >= 0 AND kev_extra_weight >= 0 AND exposure_extra_weight >= 0 "
            "AND (risk_score_weight + kev_extra_weight + exposure_extra_weight) > 0",
            name="ck_tenant_rating_configs_weights_positive",
        ),
        sa.CheckConstraint(
            "low_diminishing_cap >= 1 AND low_diminishing_cap <= medium_diminishing_cap "
            "AND medium_diminishing_cap <= high_diminishing_cap "
            "AND high_diminishing_cap <= critical_diminishing_cap "
            "AND critical_diminishing_cap <= 100",
            name="ck_tenant_rating_configs_caps_ordered",
        ),
        sa.CheckConstraint(
            "grade_a_min <= 100 AND grade_a_min > grade_b_min AND grade_b_min > grade_c_min "
            "AND grade_c_min > grade_d_min AND grade_d_min > 0",
            name="ck_tenant_rating_configs_grades_ordered",
        ),
    )

    op.create_table(
        "asset_ratings",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True, nullable=False),
        sa.Column(
            "tenant_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("tenants.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("asset_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("owner_group_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("domain_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("score", sa.Float(), nullable=False, server_default=sa.text("100.0")),
        sa.Column("grade", sa.String(1), nullable=False, server_default=sa.text("'A'")),
        sa.Column(
            "open_findings_count", sa.Integer(), nullable=False, server_default=sa.text("0")
        ),
        sa.Column("kev_count", sa.Integer(), nullable=False, server_default=sa.text("0")),
        sa.Column(
            "internet_exposed_count", sa.Integer(), nullable=False, server_default=sa.text("0")
        ),
        sa.Column(
            "breakdown_json",
            postgresql.JSONB(),
            nullable=False,
            server_default=sa.text("'{}'::jsonb"),
        ),
        sa.Column(
            "computed_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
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
        sa.UniqueConstraint("tenant_id", "asset_id", name="uq_asset_ratings_tenant_asset"),
        sa.ForeignKeyConstraint(
            ["tenant_id", "asset_id"],
            ["assets.tenant_id", "assets.id"],
            name="fk_asset_ratings_tenant_asset",
            ondelete="CASCADE",
        ),
        sa.CheckConstraint("score >= 0 AND score <= 100", name="ck_asset_ratings_score_range"),
        sa.CheckConstraint(
            "grade IN ('A', 'B', 'C', 'D', 'F')",
            name="ck_asset_ratings_grade_valid",
        ),
    )
    op.create_index("ix_asset_ratings_tenant_group", "asset_ratings", ["tenant_id", "owner_group_id"])
    op.create_index("ix_asset_ratings_tenant_domain", "asset_ratings", ["tenant_id", "domain_id"])

    op.create_table(
        "rating_snapshots",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True, nullable=False),
        sa.Column(
            "tenant_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("tenants.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("scope_type", sa.String(16), nullable=False),
        sa.Column("scope_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("scope_key", sa.String(64), nullable=False),
        sa.Column("snapshot_date", sa.Date(), nullable=False),
        sa.Column("score", sa.Float(), nullable=False, server_default=sa.text("100.0")),
        sa.Column("grade", sa.String(1), nullable=False, server_default=sa.text("'A'")),
        sa.Column("asset_count", sa.Integer(), nullable=False, server_default=sa.text("0")),
        sa.Column(
            "open_findings_count", sa.Integer(), nullable=False, server_default=sa.text("0")
        ),
        sa.Column("kev_count", sa.Integer(), nullable=False, server_default=sa.text("0")),
        sa.Column(
            "grade_distribution_json",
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
        sa.UniqueConstraint(
            "tenant_id",
            "scope_key",
            "snapshot_date",
            name="uq_rating_snapshots_tenant_scope_date",
        ),
        sa.CheckConstraint(
            "scope_type IN ('tenant', 'domain', 'group')",
            name="ck_rating_snapshots_scope_type_valid",
        ),
        sa.CheckConstraint("score >= 0 AND score <= 100", name="ck_rating_snapshots_score_range"),
        sa.CheckConstraint(
            "grade IN ('A', 'B', 'C', 'D', 'F')",
            name="ck_rating_snapshots_grade_valid",
        ),
    )
    op.create_index(
        "ix_rating_snapshots_lookup",
        "rating_snapshots",
        ["tenant_id", "scope_key", "snapshot_date"],
    )

    for table in _TABLES:
        _enable_rls_and_grants(table)


def downgrade() -> None:
    for table in reversed(_TABLES):
        _drop_rls_and_grants(table)
    op.drop_index("ix_rating_snapshots_lookup", table_name="rating_snapshots")
    op.drop_table("rating_snapshots")
    op.drop_index("ix_asset_ratings_tenant_domain", table_name="asset_ratings")
    op.drop_index("ix_asset_ratings_tenant_group", table_name="asset_ratings")
    op.drop_table("asset_ratings")
    op.drop_table("tenant_rating_configs")
