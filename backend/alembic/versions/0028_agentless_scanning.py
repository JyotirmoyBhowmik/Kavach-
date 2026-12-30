"""Create agentless scanning scopes, schedules, signed jobs, and kill switches with PostgreSQL RLS.

Revision ID: 0028_agentless_scanning
Revises: 0027_vulnerability_assessments_and_reports
Create Date: 2026-12-19 06:45:00+00:00
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0028_agentless_scanning"
down_revision: str | None = "0027_vulnerability_assessments_and_reports"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_TENANT_TABLES: tuple[str, ...] = (
    "tenant_scan_controls",
    "scan_scopes",
    "scan_schedules",
    "scan_jobs",
)


def upgrade() -> None:
    # Allow 'nmap' alongside existing scanner ingestion formats.
    op.drop_constraint("ck_scans_scanner_valid", "scans", type_="check")
    op.create_check_constraint(
        "ck_scans_scanner_valid",
        "scans",
        "scanner IN ('csv', 'nessus', 'trivy', 'nuclei', 'sarif', 'nmap')",
    )

    op.create_table(
        "platform_scan_controls",
        sa.Column("control_key", sa.String(32), primary_key=True, nullable=False),
        sa.Column(
            "global_kill_switch", sa.Boolean(), nullable=False, server_default=sa.text("false")
        ),
        sa.Column("kill_switch_reason", sa.Text(), nullable=True),
        sa.Column("activated_by_email", sa.String(320), nullable=True),
        sa.Column("activated_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()
        ),
        sa.Column(
            "updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()
        ),
        sa.CheckConstraint("control_key = 'global'", name="ck_platform_scan_controls_singleton"),
    )
    op.execute(
        """
        DO $$
        BEGIN
            IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'kavach_app') THEN
                GRANT SELECT, INSERT, UPDATE ON TABLE platform_scan_controls TO kavach_app;
            END IF;
        END
        $$;
        """
    )

    op.create_table(
        "tenant_scan_controls",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True, nullable=False),
        sa.Column(
            "tenant_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("tenants.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "kill_switch_active", sa.Boolean(), nullable=False, server_default=sa.text("false")
        ),
        sa.Column("kill_switch_reason", sa.Text(), nullable=True),
        sa.Column("kill_switch_activated_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "default_denylist_cidrs",
            postgresql.JSONB(),
            nullable=False,
            server_default=sa.text("'[]'::jsonb"),
        ),
        sa.Column(
            "default_denylist_hostnames",
            postgresql.JSONB(),
            nullable=False,
            server_default=sa.text("'[]'::jsonb"),
        ),
        sa.Column("updated_by_user_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("updated_by_email", sa.String(320), nullable=True),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()
        ),
        sa.Column(
            "updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()
        ),
        sa.UniqueConstraint("tenant_id", name="uq_tenant_scan_controls_tenant"),
        sa.ForeignKeyConstraint(
            ["tenant_id", "updated_by_user_id"],
            ["users.tenant_id", "users.id"],
            name="fk_tenant_scan_controls_updated_by",
        ),
    )
    op.create_index("ix_tenant_scan_controls_tenant_id", "tenant_scan_controls", ["tenant_id"])

    op.create_table(
        "scan_scopes",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True, nullable=False),
        sa.Column(
            "tenant_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("tenants.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("owner_group_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("name", sa.String(120), nullable=False),
        sa.Column("description", sa.Text(), nullable=True),
        sa.Column(
            "cidrs", postgresql.JSONB(), nullable=False, server_default=sa.text("'[]'::jsonb")
        ),
        sa.Column(
            "hostnames", postgresql.JSONB(), nullable=False, server_default=sa.text("'[]'::jsonb")
        ),
        sa.Column(
            "container_images",
            postgresql.JSONB(),
            nullable=False,
            server_default=sa.text("'[]'::jsonb"),
        ),
        sa.Column(
            "filesystem_paths",
            postgresql.JSONB(),
            nullable=False,
            server_default=sa.text("'[]'::jsonb"),
        ),
        sa.Column(
            "allowlist_cidrs",
            postgresql.JSONB(),
            nullable=False,
            server_default=sa.text("'[]'::jsonb"),
        ),
        sa.Column(
            "denylist_cidrs",
            postgresql.JSONB(),
            nullable=False,
            server_default=sa.text("'[]'::jsonb"),
        ),
        sa.Column(
            "allowlist_hostnames",
            postgresql.JSONB(),
            nullable=False,
            server_default=sa.text("'[]'::jsonb"),
        ),
        sa.Column(
            "denylist_hostnames",
            postgresql.JSONB(),
            nullable=False,
            server_default=sa.text("'[]'::jsonb"),
        ),
        sa.Column(
            "allow_public_targets", sa.Boolean(), nullable=False, server_default=sa.text("false")
        ),
        sa.Column("public_ownership_attestation", sa.Text(), nullable=True),
        sa.Column(
            "allowed_engines",
            postgresql.JSONB(),
            nullable=False,
            server_default=sa.text("'[]'::jsonb"),
        ),
        sa.Column(
            "allow_intrusive_nuclei", sa.Boolean(), nullable=False, server_default=sa.text("false")
        ),
        sa.Column("max_rate_limit_rps", sa.Integer(), nullable=False, server_default="25"),
        sa.Column("max_concurrency", sa.Integer(), nullable=False, server_default="5"),
        sa.Column(
            "scan_window", postgresql.JSONB(), nullable=False, server_default=sa.text("'{}'::jsonb")
        ),
        sa.Column("status", sa.String(24), nullable=False, server_default="pending_approval"),
        sa.Column("authorization_statement", sa.Text(), nullable=True),
        sa.Column("created_by_user_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("created_by_email", sa.String(320), nullable=True),
        sa.Column("approved_by_user_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("approved_by_email", sa.String(320), nullable=True),
        sa.Column("approved_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("rejection_reason", sa.Text(), nullable=True),
        sa.Column("revoked_by_user_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()
        ),
        sa.Column(
            "updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()
        ),
        sa.UniqueConstraint("tenant_id", "id", name="uq_scan_scopes_tenant_id"),
        sa.UniqueConstraint("tenant_id", "name", name="uq_scan_scopes_tenant_name"),
        sa.ForeignKeyConstraint(
            ["tenant_id", "owner_group_id"],
            ["groups.tenant_id", "groups.id"],
            name="fk_scan_scopes_tenant_group",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "created_by_user_id"],
            ["users.tenant_id", "users.id"],
            name="fk_scan_scopes_created_by",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "approved_by_user_id"],
            ["users.tenant_id", "users.id"],
            name="fk_scan_scopes_approved_by",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "revoked_by_user_id"],
            ["users.tenant_id", "users.id"],
            name="fk_scan_scopes_revoked_by",
        ),
        sa.CheckConstraint(
            "status IN ('pending_approval', 'approved', 'rejected', 'revoked')",
            name="ck_scan_scopes_status_valid",
        ),
        sa.CheckConstraint(
            "max_rate_limit_rps >= 1 AND max_rate_limit_rps <= 1000",
            name="ck_scan_scopes_rate_limit_range",
        ),
        sa.CheckConstraint(
            "max_concurrency >= 1 AND max_concurrency <= 100",
            name="ck_scan_scopes_concurrency_range",
        ),
    )
    op.create_index("ix_scan_scopes_tenant_id", "scan_scopes", ["tenant_id"])
    op.create_index("ix_scan_scopes_tenant_status", "scan_scopes", ["tenant_id", "status"])
    op.create_index("ix_scan_scopes_tenant_group", "scan_scopes", ["tenant_id", "owner_group_id"])

    op.create_table(
        "scan_schedules",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True, nullable=False),
        sa.Column(
            "tenant_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("tenants.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("scope_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("collector_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("name", sa.String(120), nullable=False),
        sa.Column("engine", sa.String(24), nullable=False),
        sa.Column(
            "targets", postgresql.JSONB(), nullable=False, server_default=sa.text("'{}'::jsonb")
        ),
        sa.Column(
            "options", postgresql.JSONB(), nullable=False, server_default=sa.text("'{}'::jsonb")
        ),
        sa.Column("allow_intrusive", sa.Boolean(), nullable=False, server_default=sa.text("false")),
        sa.Column("interval_minutes", sa.Integer(), nullable=False, server_default="1440"),
        sa.Column("rate_limit_rps", sa.Integer(), nullable=False, server_default="20"),
        sa.Column("concurrency", sa.Integer(), nullable=False, server_default="5"),
        sa.Column("enabled", sa.Boolean(), nullable=False, server_default=sa.text("true")),
        sa.Column("next_run_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_run_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_by_user_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()
        ),
        sa.Column(
            "updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()
        ),
        sa.UniqueConstraint("tenant_id", "id", name="uq_scan_schedules_tenant_id"),
        sa.UniqueConstraint("tenant_id", "name", name="uq_scan_schedules_tenant_name"),
        sa.ForeignKeyConstraint(
            ["tenant_id", "scope_id"],
            ["scan_scopes.tenant_id", "scan_scopes.id"],
            name="fk_scan_schedules_tenant_scope",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "collector_id"],
            ["collectors.tenant_id", "collectors.id"],
            name="fk_scan_schedules_tenant_collector",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "created_by_user_id"],
            ["users.tenant_id", "users.id"],
            name="fk_scan_schedules_created_by",
        ),
        sa.CheckConstraint(
            "engine IN ('nmap', 'nuclei', 'trivy')", name="ck_scan_schedules_engine_valid"
        ),
        sa.CheckConstraint(
            "interval_minutes >= 15 AND interval_minutes <= 43200",
            name="ck_scan_schedules_interval_range",
        ),
        sa.CheckConstraint(
            "rate_limit_rps >= 1 AND rate_limit_rps <= 1000",
            name="ck_scan_schedules_rate_limit_range",
        ),
        sa.CheckConstraint(
            "concurrency >= 1 AND concurrency <= 100",
            name="ck_scan_schedules_concurrency_range",
        ),
    )
    op.create_index("ix_scan_schedules_tenant_id", "scan_schedules", ["tenant_id"])
    op.create_index(
        "ix_scan_schedules_tenant_enabled",
        "scan_schedules",
        ["tenant_id", "enabled", "next_run_at"],
    )
    op.create_index(
        "ix_scan_schedules_tenant_collector",
        "scan_schedules",
        ["tenant_id", "collector_id"],
    )

    op.create_table(
        "scan_jobs",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True, nullable=False),
        sa.Column(
            "tenant_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("tenants.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("scope_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("collector_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("schedule_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("engine", sa.String(24), nullable=False),
        sa.Column(
            "targets", postgresql.JSONB(), nullable=False, server_default=sa.text("'{}'::jsonb")
        ),
        sa.Column(
            "options", postgresql.JSONB(), nullable=False, server_default=sa.text("'{}'::jsonb")
        ),
        sa.Column("allow_intrusive", sa.Boolean(), nullable=False, server_default=sa.text("false")),
        sa.Column("rate_limit_rps", sa.Integer(), nullable=False, server_default="20"),
        sa.Column("concurrency", sa.Integer(), nullable=False, server_default="5"),
        sa.Column("status", sa.String(24), nullable=False, server_default="queued"),
        sa.Column("job_nonce", sa.String(64), nullable=False),
        sa.Column("issued_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column(
            "signed_envelope",
            postgresql.JSONB(),
            nullable=False,
            server_default=sa.text("'{}'::jsonb"),
        ),
        sa.Column("dispatched_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("completed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("rejection_reason", sa.Text(), nullable=True),
        sa.Column("error_message", sa.Text(), nullable=True),
        sa.Column("findings_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("scan_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("requested_by_user_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("requested_by_email", sa.String(320), nullable=True),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()
        ),
        sa.Column(
            "updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()
        ),
        sa.UniqueConstraint("tenant_id", "id", name="uq_scan_jobs_tenant_id"),
        sa.UniqueConstraint("tenant_id", "job_nonce", name="uq_scan_jobs_tenant_nonce"),
        sa.ForeignKeyConstraint(
            ["tenant_id", "scope_id"],
            ["scan_scopes.tenant_id", "scan_scopes.id"],
            name="fk_scan_jobs_tenant_scope",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "collector_id"],
            ["collectors.tenant_id", "collectors.id"],
            name="fk_scan_jobs_tenant_collector",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "schedule_id"],
            ["scan_schedules.tenant_id", "scan_schedules.id"],
            name="fk_scan_jobs_tenant_schedule",
            ondelete="SET NULL",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "scan_id"],
            ["scans.tenant_id", "scans.id"],
            name="fk_scan_jobs_tenant_scan",
            ondelete="SET NULL",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "requested_by_user_id"],
            ["users.tenant_id", "users.id"],
            name="fk_scan_jobs_requested_by",
        ),
        sa.CheckConstraint(
            "engine IN ('nmap', 'nuclei', 'trivy')", name="ck_scan_jobs_engine_valid"
        ),
        sa.CheckConstraint(
            "status IN ('queued', 'dispatched', 'running', 'completed', 'failed', 'cancelled', 'rejected')",
            name="ck_scan_jobs_status_valid",
        ),
        sa.CheckConstraint(
            "rate_limit_rps >= 1 AND rate_limit_rps <= 1000",
            name="ck_scan_jobs_rate_limit_range",
        ),
        sa.CheckConstraint(
            "concurrency >= 1 AND concurrency <= 100",
            name="ck_scan_jobs_concurrency_range",
        ),
    )
    op.create_index("ix_scan_jobs_tenant_id", "scan_jobs", ["tenant_id"])
    op.create_index(
        "ix_scan_jobs_tenant_collector_status",
        "scan_jobs",
        ["tenant_id", "collector_id", "status"],
    )
    op.create_index("ix_scan_jobs_tenant_created", "scan_jobs", ["tenant_id", "created_at"])

    for table_name in _TENANT_TABLES:
        op.execute(f"ALTER TABLE {table_name} ENABLE ROW LEVEL SECURITY;")
        op.execute(f"ALTER TABLE {table_name} FORCE ROW LEVEL SECURITY;")
        op.execute(f"DROP POLICY IF EXISTS p_{table_name}_tenant_isolation ON {table_name};")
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
            );
            """
        )
        op.execute(
            f"""
            DO $$
            BEGIN
                IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'kavach_app') THEN
                    GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE {table_name} TO kavach_app;
                END IF;
            END
            $$;
            """
        )


def downgrade() -> None:
    for table_name in _TENANT_TABLES:
        op.execute(f"DROP POLICY IF EXISTS p_{table_name}_tenant_isolation ON {table_name};")
        op.execute(
            f"""
            DO $$
            BEGIN
                IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'kavach_app') THEN
                    REVOKE SELECT, INSERT, UPDATE, DELETE ON TABLE {table_name} FROM kavach_app;
                END IF;
            END
            $$;
            """
        )

    op.drop_table("scan_jobs")
    op.drop_table("scan_schedules")
    op.drop_table("scan_scopes")
    op.drop_table("tenant_scan_controls")
    op.drop_table("platform_scan_controls")

    op.drop_constraint("ck_scans_scanner_valid", "scans", type_="check")
    op.create_check_constraint(
        "ck_scans_scanner_valid",
        "scans",
        "scanner IN ('csv', 'nessus', 'trivy', 'nuclei', 'sarif')",
    )
