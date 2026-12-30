"""Create vulnerabilities, scans, and findings tables with deduplication unique constraint.

Revision ID: 0004_scans_and_findings
Revises: 0003_assets
Create Date: 2026-12-13 05:50:00+00:00
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0004_scans_and_findings"
down_revision: str | Sequence[str] | None = "0003_assets"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "vulnerabilities",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True, nullable=False),
        sa.Column("organization_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("external_id", sa.String(length=160), nullable=False),
        sa.Column("title", sa.String(length=300), nullable=False),
        sa.Column("description", sa.Text(), nullable=True),
        sa.Column(
            "severity", sa.String(length=16), nullable=False, server_default=sa.text("'info'")
        ),
        sa.Column("cvss_score", sa.Float(), nullable=True),
        sa.Column("cwe_id", sa.String(length=32), nullable=True),
        sa.Column("remediation", sa.Text(), nullable=True),
        sa.Column(
            "references",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
            server_default=sa.text("'[]'::jsonb"),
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
        sa.ForeignKeyConstraint(
            ["organization_id"],
            ["organizations.id"],
            name="fk_vulnerabilities_organization_id",
            ondelete="CASCADE",
        ),
        sa.UniqueConstraint(
            "organization_id", "external_id", name="uq_vulnerabilities_org_external"
        ),
        sa.CheckConstraint(
            "severity IN ('critical', 'high', 'medium', 'low', 'info')",
            name="ck_vulnerabilities_severity_valid",
        ),
    )
    op.create_index(
        "ix_vulnerabilities_org_severity",
        "vulnerabilities",
        ["organization_id", "severity"],
    )

    op.create_table(
        "scans",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True, nullable=False),
        sa.Column("organization_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("owner_team_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("uploaded_by_user_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("scanner", sa.String(length=32), nullable=False),
        sa.Column(
            "scan_type", sa.String(length=16), nullable=False, server_default=sa.text("'full'")
        ),
        sa.Column(
            "default_environment",
            sa.String(length=16),
            nullable=False,
            server_default=sa.text("'prod'"),
        ),
        sa.Column(
            "status", sa.String(length=32), nullable=False, server_default=sa.text("'queued'")
        ),
        sa.Column("original_filename", sa.String(length=255), nullable=False),
        sa.Column("stored_path", sa.String(length=512), nullable=False),
        sa.Column("file_sha256", sa.String(length=64), nullable=False),
        sa.Column("file_size_bytes", sa.Integer(), nullable=False),
        sa.Column("total_records", sa.Integer(), nullable=False, server_default=sa.text("0")),
        sa.Column("new_count", sa.Integer(), nullable=False, server_default=sa.text("0")),
        sa.Column("updated_count", sa.Integer(), nullable=False, server_default=sa.text("0")),
        sa.Column("reopened_count", sa.Integer(), nullable=False, server_default=sa.text("0")),
        sa.Column(
            "possibly_fixed_count", sa.Integer(), nullable=False, server_default=sa.text("0")
        ),
        sa.Column("failed_count", sa.Integer(), nullable=False, server_default=sa.text("0")),
        sa.Column(
            "assets_created_count", sa.Integer(), nullable=False, server_default=sa.text("0")
        ),
        sa.Column(
            "error_log",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
            server_default=sa.text("'[]'::jsonb"),
        ),
        sa.Column("celery_task_id", sa.String(length=128), nullable=True),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("completed_at", sa.DateTime(timezone=True), nullable=True),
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
        sa.ForeignKeyConstraint(
            ["organization_id"],
            ["organizations.id"],
            name="fk_scans_organization_id",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["owner_team_id"],
            ["teams.id"],
            name="fk_scans_owner_team_id",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["uploaded_by_user_id"],
            ["users.id"],
            name="fk_scans_uploaded_by_user_id",
            ondelete="SET NULL",
        ),
        sa.CheckConstraint(
            "scanner IN ('csv', 'nessus', 'trivy', 'nuclei', 'sarif')",
            name="ck_scans_scanner_valid",
        ),
        sa.CheckConstraint(
            "scan_type IN ('full', 'incremental')",
            name="ck_scans_scan_type_valid",
        ),
        sa.CheckConstraint(
            "status IN ('queued', 'processing', 'completed', 'completed_with_errors', 'failed')",
            name="ck_scans_status_valid",
        ),
    )
    op.create_index("ix_scans_org_created", "scans", ["organization_id", "created_at"])
    op.create_index("ix_scans_org_team", "scans", ["organization_id", "owner_team_id"])
    op.create_index("ix_scans_org_status", "scans", ["organization_id", "status"])

    op.create_table(
        "findings",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True, nullable=False),
        sa.Column("organization_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("asset_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("vulnerability_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("scanner", sa.String(length=32), nullable=False),
        sa.Column("status", sa.String(length=32), nullable=False, server_default=sa.text("'open'")),
        sa.Column(
            "severity", sa.String(length=16), nullable=False, server_default=sa.text("'info'")
        ),
        sa.Column("port", sa.Integer(), nullable=True),
        sa.Column("protocol", sa.String(length=16), nullable=True),
        sa.Column("location", sa.String(length=512), nullable=True),
        sa.Column("evidence", sa.Text(), nullable=True),
        sa.Column("first_seen_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_seen_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_scan_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("reopened_count", sa.Integer(), nullable=False, server_default=sa.text("0")),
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
        sa.ForeignKeyConstraint(
            ["organization_id"],
            ["organizations.id"],
            name="fk_findings_organization_id",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["asset_id"],
            ["assets.id"],
            name="fk_findings_asset_id",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["vulnerability_id"],
            ["vulnerabilities.id"],
            name="fk_findings_vulnerability_id",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["last_scan_id"],
            ["scans.id"],
            name="fk_findings_last_scan_id",
            ondelete="SET NULL",
        ),
        sa.UniqueConstraint("asset_id", "vulnerability_id", "scanner", name="uq_findings_dedup"),
        sa.CheckConstraint(
            "status IN ('open', 'in_progress', 'fixed', 'reopened', 'possibly_fixed', 'accepted_risk', 'false_positive')",
            name="ck_findings_status_valid",
        ),
        sa.CheckConstraint(
            "severity IN ('critical', 'high', 'medium', 'low', 'info')",
            name="ck_findings_severity_valid",
        ),
    )
    op.create_index(
        "ix_findings_org_status_sev",
        "findings",
        ["organization_id", "status", "severity"],
    )
    op.create_index("ix_findings_asset_scanner", "findings", ["asset_id", "scanner"])
    op.create_index("ix_findings_last_scan", "findings", ["last_scan_id"])


def downgrade() -> None:
    op.execute("DROP INDEX IF EXISTS ix_findings_last_scan")
    op.execute("DROP INDEX IF EXISTS ix_findings_asset_scanner")
    op.execute("DROP INDEX IF EXISTS ix_findings_org_status_sev")
    op.drop_table("findings")

    op.execute("DROP INDEX IF EXISTS ix_scans_org_status")
    op.execute("DROP INDEX IF EXISTS ix_scans_org_team")
    op.execute("DROP INDEX IF EXISTS ix_scans_org_created")
    op.drop_table("scans")

    op.execute("DROP INDEX IF EXISTS ix_vulnerabilities_org_severity")
    op.drop_table("vulnerabilities")
