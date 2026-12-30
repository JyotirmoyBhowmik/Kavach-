"""Add composite, partial, covering, and pg_trgm GIN performance indexes for 100k+ finding workloads.

Revision ID: 0021_performance_indexes
Revises: 0020_dashboards_and_report_exports
Create Date: 2026-12-15 03:30:00
"""

from __future__ import annotations

from alembic import op

revision = "0021_performance_indexes"
down_revision = "0020_dashboards_and_report_exports"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # Enable trigram indexing for leading-wildcard ILIKE '%term%' searches
    op.execute("CREATE EXTENSION IF NOT EXISTS pg_trgm")

    # 1. Findings default risk-ordered pagination:
    #    ORDER BY risk_score DESC, last_seen_at DESC, id ASC LIMIT N OFFSET M
    op.execute(
        """
        CREATE INDEX IF NOT EXISTS ix_findings_tenant_risk_last_seen_id
        ON findings (tenant_id, risk_score DESC, last_seen_at DESC, id ASC)
        """
    )

    # 2. Findings filtered by status (Kanban / open queue) ordered by risk
    op.execute(
        """
        CREATE INDEX IF NOT EXISTS ix_findings_tenant_status_risk_last_seen
        ON findings (tenant_id, status, risk_score DESC, last_seen_at DESC)
        """
    )

    # 3. Partial index for overdue & approaching SLA sweeps and overdue_only filter
    op.execute(
        """
        CREATE INDEX IF NOT EXISTS ix_findings_tenant_open_sla_due
        ON findings (tenant_id, sla_due ASC, risk_score DESC)
        WHERE sla_due IS NOT NULL
          AND status NOT IN ('fixed', 'verified', 'risk_accepted', 'accepted_risk', 'false_positive')
        """
    )

    # 4. Findings by tenant + scanner & covering index for finding_sources joins
    op.execute(
        """
        CREATE INDEX IF NOT EXISTS ix_findings_tenant_scanner
        ON findings (tenant_id, scanner)
        """
    )
    op.execute(
        """
        CREATE INDEX IF NOT EXISTS ix_finding_sources_tenant_finding_cov
        ON finding_sources (tenant_id, finding_id)
        INCLUDE (source, state)
        """
    )

    # 5. Active assets pagination + group-scoped reporting joins + JSONB tag filters
    op.execute(
        """
        CREATE INDEX IF NOT EXISTS ix_assets_tenant_active_updated_id
        ON assets (tenant_id, updated_at DESC, id ASC)
        WHERE deleted_at IS NULL
        """
    )
    op.execute(
        """
        CREATE INDEX IF NOT EXISTS ix_assets_tenant_active_unmerged_group
        ON assets (tenant_id, owner_group_id, id)
        WHERE deleted_at IS NULL AND merged_into_asset_id IS NULL
        """
    )
    op.execute(
        """
        CREATE INDEX IF NOT EXISTS ix_assets_tags_gin
        ON assets USING GIN (tags jsonb_path_ops)
        WHERE deleted_at IS NULL
        """
    )

    # 6. Audit log keyset pagination: ORDER BY created_at DESC, id DESC
    op.execute(
        """
        CREATE INDEX IF NOT EXISTS ix_audit_logs_tenant_created_id_desc
        ON audit_logs (tenant_id, created_at DESC, id DESC)
        """
    )
    op.execute(
        """
        CREATE INDEX IF NOT EXISTS ix_audit_logs_tenant_action_created_id_desc
        ON audit_logs (tenant_id, action, created_at DESC, id DESC)
        """
    )

    # 7. Pending exception badge counts per finding page
    op.execute(
        """
        CREATE INDEX IF NOT EXISTS ix_finding_exceptions_tenant_finding_pending
        ON finding_exceptions (tenant_id, finding_id)
        WHERE status = 'pending'
        """
    )

    # 8. Trigram GIN indexes eliminating sequential scans on ILIKE '%search%'
    op.execute(
        """
        CREATE INDEX IF NOT EXISTS ix_vulnerabilities_title_trgm
        ON vulnerabilities USING GIN (title gin_trgm_ops)
        """
    )
    op.execute(
        """
        CREATE INDEX IF NOT EXISTS ix_vulnerabilities_external_cve_trgm
        ON vulnerabilities USING GIN (external_id gin_trgm_ops, cve_id gin_trgm_ops)
        """
    )
    op.execute(
        """
        CREATE INDEX IF NOT EXISTS ix_assets_name_hostname_trgm
        ON assets USING GIN (name gin_trgm_ops, hostname gin_trgm_ops)
        """
    )
    op.execute(
        """
        CREATE INDEX IF NOT EXISTS ix_findings_location_scanner_trgm
        ON findings USING GIN (location gin_trgm_ops, scanner gin_trgm_ops)
        """
    )


def downgrade() -> None:
    op.execute("DROP INDEX IF EXISTS ix_findings_location_scanner_trgm")
    op.execute("DROP INDEX IF EXISTS ix_assets_name_hostname_trgm")
    op.execute("DROP INDEX IF EXISTS ix_vulnerabilities_external_cve_trgm")
    op.execute("DROP INDEX IF EXISTS ix_vulnerabilities_title_trgm")
    op.execute("DROP INDEX IF EXISTS ix_finding_exceptions_tenant_finding_pending")
    op.execute("DROP INDEX IF EXISTS ix_audit_logs_tenant_action_created_id_desc")
    op.execute("DROP INDEX IF EXISTS ix_audit_logs_tenant_created_id_desc")
    op.execute("DROP INDEX IF EXISTS ix_assets_tags_gin")
    op.execute("DROP INDEX IF EXISTS ix_assets_tenant_active_unmerged_group")
    op.execute("DROP INDEX IF EXISTS ix_assets_tenant_active_updated_id")
    op.execute("DROP INDEX IF EXISTS ix_finding_sources_tenant_finding_cov")
    op.execute("DROP INDEX IF EXISTS ix_findings_tenant_scanner")
    op.execute("DROP INDEX IF EXISTS ix_findings_tenant_open_sla_due")
    op.execute("DROP INDEX IF EXISTS ix_findings_tenant_status_risk_last_seen")
    op.execute("DROP INDEX IF EXISTS ix_findings_tenant_risk_last_seen_id")
