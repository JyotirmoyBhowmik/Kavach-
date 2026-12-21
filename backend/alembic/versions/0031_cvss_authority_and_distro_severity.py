"""Add authoritative CVSS provenance and separate distro severity fields.

Revision ID: 0031_cvss_authority_and_distro_severity
Revises: 0030_tenant_retention_policies
Create Date: 2026-12-21 00:00:00.000000
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0031_cvss_authority_and_distro_severity"
down_revision = "0030_tenant_retention_policies"
branch_labels = None
depends_on = None

_TABLES = ("kb_advisories", "vulnerabilities")


def upgrade() -> None:
    for table in _TABLES:
        op.add_column(table, sa.Column("cvss_version", sa.String(length=16), nullable=True))
        op.add_column(table, sa.Column("cvss_source", sa.String(length=64), nullable=True))
        op.add_column(
            table,
            sa.Column("cvss_retrieved_at", sa.DateTime(timezone=True), nullable=True),
        )
        op.add_column(
            table,
            sa.Column(
                "cvss_status",
                sa.String(length=24),
                nullable=False,
                server_default="pending",
            ),
        )
        op.add_column(
            table,
            sa.Column(
                "cvss_mismatch",
                sa.Boolean(),
                nullable=False,
                server_default=sa.text("false"),
            ),
        )
        op.add_column(table, sa.Column("cvss_calculated_score", sa.Float(), nullable=True))
        op.add_column(table, sa.Column("cvss_v4_score", sa.Float(), nullable=True))
        op.add_column(table, sa.Column("cvss_v4_vector", sa.String(length=128), nullable=True))
        op.add_column(table, sa.Column("distro_severity", sa.String(length=32), nullable=True))
        op.add_column(
            table,
            sa.Column("distro_severity_source", sa.String(length=64), nullable=True),
        )
        op.create_check_constraint(
            f"ck_{table}_cvss_status_valid",
            table,
            "cvss_status IN ('scored', 'pending', 'rejected')",
        )
        op.create_check_constraint(
            f"ck_{table}_cvss_v4_range",
            table,
            "cvss_v4_score IS NULL OR (cvss_v4_score >= 0.0 AND cvss_v4_score <= 10.0)",
        )
        op.create_check_constraint(
            f"ck_{table}_cvss_calc_range",
            table,
            "cvss_calculated_score IS NULL OR (cvss_calculated_score >= 0.0 AND cvss_calculated_score <= 10.0)",
        )

    # Mark rows that already hold a numeric cvss_score as scored (leaving source NULL if unknown).
    op.execute("UPDATE kb_advisories SET cvss_status = 'scored' WHERE cvss_score IS NOT NULL")
    op.execute("UPDATE vulnerabilities SET cvss_status = 'scored' WHERE cvss_score IS NOT NULL")


def downgrade() -> None:
    for table in _TABLES:
        op.drop_constraint(f"ck_{table}_cvss_calc_range", table, type_="check")
        op.drop_constraint(f"ck_{table}_cvss_v4_range", table, type_="check")
        op.drop_constraint(f"ck_{table}_cvss_status_valid", table, type_="check")
        op.drop_column(table, "distro_severity_source")
        op.drop_column(table, "distro_severity")
        op.drop_column(table, "cvss_v4_vector")
        op.drop_column(table, "cvss_v4_score")
        op.drop_column(table, "cvss_calculated_score")
        op.drop_column(table, "cvss_mismatch")
        op.drop_column(table, "cvss_status")
        op.drop_column(table, "cvss_retrieved_at")
        op.drop_column(table, "cvss_source")
        op.drop_column(table, "cvss_version")
