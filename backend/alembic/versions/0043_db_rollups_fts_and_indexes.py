"""DB performance & analytics: rollups, FTS tsvector, BRIN, partial indexes, autovacuum.

Revision ID: 0043_db_rollups_fts_and_indexes
Revises: 0042_scale_indexes_and_rollups
Create Date: 2027-01-02 22:35:00+00:00
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0043_db_rollups_fts_and_indexes"
down_revision: str | None = "0042_scale_indexes_and_rollups"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def _enable_tenant_rls_and_grants(table_name: str) -> None:
    op.execute(f"ALTER TABLE {table_name} ENABLE ROW LEVEL SECURITY;")
    op.execute(f"ALTER TABLE {table_name} FORCE ROW LEVEL SECURITY;")
    op.execute(
        f"""
        CREATE POLICY tenant_isolation ON {table_name}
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
                GRANT SELECT, INSERT, UPDATE, DELETE
                ON TABLE {table_name} TO kavach_app;
            END IF;
        END $$;
        """
    )


def upgrade() -> None:
    # 1. Group-level & severity/aging daily rollup table for fast team leaderboards & burn-down.
    op.create_table(
        "group_daily_rollups",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True, nullable=False),
        sa.Column(
            "tenant_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("tenants.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("owner_group_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("bucket_date", sa.Date(), nullable=False),
        sa.Column("open_critical", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("open_high", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("open_medium", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("open_low", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("open_kev", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("overdue_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("closed_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("avg_risk_score", sa.Float(), nullable=False, server_default="0"),
        sa.Column("age_0_7d", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("age_8_30d", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("age_31_90d", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("age_90_plus_d", sa.Integer(), nullable=False, server_default="0"),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "owner_group_id"],
            ["groups.tenant_id", "groups.id"],
            name="fk_group_daily_rollups_tenant_group",
            ondelete="CASCADE",
        ),
        sa.UniqueConstraint(
            "tenant_id",
            "owner_group_id",
            "bucket_date",
            name="uq_group_daily_rollups_tenant_group_day",
        ),
        sa.CheckConstraint(
            "open_critical >= 0 AND open_high >= 0 AND open_medium >= 0 AND open_low >= 0 "
            "AND open_kev >= 0 AND overdue_count >= 0 AND closed_count >= 0 "
            "AND age_0_7d >= 0 AND age_8_30d >= 0 AND age_31_90d >= 0 AND age_90_plus_d >= 0",
            name="ck_group_daily_rollups_counts_non_negative",
        ),
        sa.CheckConstraint(
            "avg_risk_score >= 0.0 AND avg_risk_score <= 100.0",
            name="ck_group_daily_rollups_avg_risk_range",
        ),
    )
    op.create_index(
        "ix_group_daily_rollups_tenant_day_group",
        "group_daily_rollups",
        ["tenant_id", "bucket_date", "owner_group_id"],
    )
    _enable_tenant_rls_and_grants("group_daily_rollups")

    # 2. Pre-aggregated package remediation rollup table for sub-10ms Fix-First & What-If queries.
    op.create_table(
        "package_patch_rollups",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True, nullable=False),
        sa.Column(
            "tenant_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("tenants.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("ecosystem", sa.String(48), nullable=False),
        sa.Column("package_name", sa.String(255), nullable=False),
        sa.Column("hosts_affected", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("cves_resolved_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("total_risk_reduction", sa.Float(), nullable=False, server_default="0"),
        sa.Column("highest_cvss", sa.Float(), nullable=True),
        sa.Column("has_kev", sa.Boolean(), nullable=False, server_default=sa.text("false")),
        sa.Column("reboot_required", sa.Boolean(), nullable=False, server_default=sa.text("false")),
        sa.Column("suggested_command", sa.Text(), nullable=True),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
        sa.UniqueConstraint(
            "tenant_id",
            "ecosystem",
            "package_name",
            name="uq_package_patch_rollups_tenant_eco_pkg",
        ),
        sa.CheckConstraint(
            "hosts_affected >= 0 AND cves_resolved_count >= 0 AND total_risk_reduction >= 0.0",
            name="ck_package_patch_rollups_non_negative",
        ),
        sa.CheckConstraint(
            "highest_cvss IS NULL OR (highest_cvss >= 0.0 AND highest_cvss <= 10.0)",
            name="ck_package_patch_rollups_cvss_range",
        ),
    )
    op.create_index(
        "ix_package_patch_rollups_tenant_risk_desc",
        "package_patch_rollups",
        ["tenant_id", sa.text("total_risk_reduction DESC")],
    )
    _enable_tenant_rls_and_grants("package_patch_rollups")

    # 3. Drop redundant index from 0042 (strict leading prefix of 0021 index).
    op.execute("DROP INDEX IF EXISTS ix_findings_tenant_status_risk;")

    # 4. Partial indexes for unassigned open triage queues and KEV-only lookups.
    op.execute(
        """
        CREATE INDEX IF NOT EXISTS ix_findings_tenant_open_unassigned
        ON findings (tenant_id, risk_score DESC, id ASC)
        WHERE assigned_to_user_id IS NULL
          AND status NOT IN (
              'fixed', 'verified', 'risk_accepted', 'accepted_risk', 'false_positive'
          )
        """
    )
    op.execute(
        """
        CREATE INDEX IF NOT EXISTS ix_vulnerabilities_tenant_kev_only
        ON vulnerabilities (tenant_id, id)
        WHERE is_kev = true
        """
    )

    # 5. Keyset pagination composite indexes for deep listing without O(N) OFFSET decay.
    op.execute(
        """
        CREATE INDEX IF NOT EXISTS ix_assets_tenant_active_created_id_desc
        ON assets (tenant_id, created_at DESC, id DESC)
        WHERE deleted_at IS NULL
        """
    )
    op.execute(
        """
        CREATE INDEX IF NOT EXISTS ix_sync_runs_tenant_created_id_desc
        ON sync_runs (tenant_id, created_at DESC, id DESC)
        """
    )
    op.execute(
        """
        CREATE INDEX IF NOT EXISTS ix_scans_tenant_created_id_desc
        ON scans (tenant_id, created_at DESC, id DESC)
        """
    )

    # 6. Compact BRIN indexes for append-heavy time-series history & archival sweeps.
    op.execute(
        """
        CREATE INDEX IF NOT EXISTS ix_audit_logs_created_at_brin
        ON audit_logs USING BRIN (created_at)
        """
    )
    op.execute(
        """
        CREATE INDEX IF NOT EXISTS ix_finding_activities_created_at_brin
        ON finding_activities USING BRIN (created_at)
        """
    )
    op.execute(
        """
        CREATE INDEX IF NOT EXISTS ix_sync_runs_created_at_brin
        ON sync_runs USING BRIN (created_at)
        """
    )
    op.execute(
        """
        CREATE INDEX IF NOT EXISTS ix_inventory_snapshots_taken_at_brin
        ON inventory_snapshots USING BRIN (taken_at)
        """
    )

    # 7. Stored generated tsvector (immutable 2-arg form) + GIN index for ranked FTS.
    op.execute(
        """
        ALTER TABLE vulnerabilities
        ADD COLUMN IF NOT EXISTS search_vector tsvector
        GENERATED ALWAYS AS (
            to_tsvector(
                'english',
                coalesce(cve_id, '') || ' ' ||
                coalesce(external_id, '') || ' ' ||
                coalesce(title, '') || ' ' ||
                coalesce(description, '')
            )
        ) STORED
        """
    )
    op.execute(
        """
        CREATE INDEX IF NOT EXISTS ix_vulnerabilities_search_vector_gin
        ON vulnerabilities USING GIN (search_vector)
        """
    )

    # 8. Per-table autovacuum tuning for write-heavy churn tables.
    for table_name in ("findings", "assets", "finding_sources"):
        op.execute(
            f"""
            ALTER TABLE {table_name} SET (
                autovacuum_vacuum_scale_factor = 0.02,
                autovacuum_analyze_scale_factor = 0.01
            )
            """
        )


def downgrade() -> None:
    for table_name in ("findings", "assets", "finding_sources"):
        op.execute(
            f"""
            ALTER TABLE {table_name} RESET (
                autovacuum_vacuum_scale_factor,
                autovacuum_analyze_scale_factor
            )
            """
        )

    op.execute("DROP INDEX IF EXISTS ix_vulnerabilities_search_vector_gin;")
    op.execute("ALTER TABLE vulnerabilities DROP COLUMN IF EXISTS search_vector;")

    op.execute("DROP INDEX IF EXISTS ix_inventory_snapshots_taken_at_brin;")
    op.execute("DROP INDEX IF EXISTS ix_sync_runs_created_at_brin;")
    op.execute("DROP INDEX IF EXISTS ix_finding_activities_created_at_brin;")
    op.execute("DROP INDEX IF EXISTS ix_audit_logs_created_at_brin;")

    op.execute("DROP INDEX IF EXISTS ix_scans_tenant_created_id_desc;")
    op.execute("DROP INDEX IF EXISTS ix_sync_runs_tenant_created_id_desc;")
    op.execute("DROP INDEX IF EXISTS ix_assets_tenant_active_created_id_desc;")

    op.execute("DROP INDEX IF EXISTS ix_vulnerabilities_tenant_kev_only;")
    op.execute("DROP INDEX IF EXISTS ix_findings_tenant_open_unassigned;")

    op.execute(
        """
        CREATE INDEX IF NOT EXISTS ix_findings_tenant_status_risk
        ON findings (tenant_id, status, risk_score)
        """
    )

    op.execute("DROP POLICY IF EXISTS tenant_isolation ON package_patch_rollups;")
    op.execute("DROP INDEX IF EXISTS ix_package_patch_rollups_tenant_risk_desc;")
    op.drop_table("package_patch_rollups")

    op.execute("DROP POLICY IF EXISTS tenant_isolation ON group_daily_rollups;")
    op.execute("DROP INDEX IF EXISTS ix_group_daily_rollups_tenant_day_group;")
    op.drop_table("group_daily_rollups")
