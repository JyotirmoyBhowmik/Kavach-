"""Create tenant-scoped collectors and collector_batches tables with PostgreSQL RLS.

Revision ID: 0014_collectors
Revises: 0013_generic_mapping_templates
Create Date: 2026-12-14 07:50:00+00:00
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0014_collectors"
down_revision: str | None = "0013_generic_mapping_templates"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "collectors",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True, nullable=False),
        sa.Column(
            "tenant_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("tenants.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("owner_group_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("name", sa.String(length=120), nullable=False),
        sa.Column(
            "status",
            sa.String(length=24),
            nullable=False,
            server_default="pending_enrollment",
        ),
        sa.Column("version", sa.String(length=64), nullable=True),
        sa.Column("last_heartbeat", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "host_info",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
            server_default=sa.text("'{}'::jsonb"),
        ),
        sa.Column("queue_depth", sa.Integer(), nullable=False, server_default="0"),
        sa.Column(
            "config",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
            server_default=sa.text("'{}'::jsonb"),
        ),
        sa.Column("config_version", sa.Integer(), nullable=False, server_default="1"),
        sa.Column("enrollment_token_hash", sa.String(length=64), nullable=True),
        sa.Column("enrollment_token_expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("credential_id", sa.String(length=64), nullable=True),
        sa.Column("credential_hash", sa.String(length=64), nullable=True),
        sa.Column("signing_secret_encrypted", sa.Text(), nullable=True),
        sa.Column("signing_secret_key_id", sa.String(length=64), nullable=True),
        sa.Column("credential_expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("previous_credential_hash", sa.String(length=64), nullable=True),
        sa.Column("previous_signing_secret_encrypted", sa.Text(), nullable=True),
        sa.Column("previous_credential_grace_until", sa.DateTime(timezone=True), nullable=True),
        sa.Column("mtls_cert_sha256", sa.String(length=64), nullable=True),
        sa.Column("rate_limit_per_minute", sa.Integer(), nullable=False, server_default="60"),
        sa.Column("offline_alerted_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("revoked_by_user_id", postgresql.UUID(as_uuid=True), nullable=True),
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
        sa.UniqueConstraint("tenant_id", "id", name="uq_collectors_tenant_id"),
        sa.UniqueConstraint("tenant_id", "name", name="uq_collectors_tenant_name"),
        sa.UniqueConstraint("enrollment_token_hash", name="uq_collectors_enrollment_token_hash"),
        sa.ForeignKeyConstraint(
            ["tenant_id", "owner_group_id"],
            ["groups.tenant_id", "groups.id"],
            name="fk_collectors_tenant_group",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "created_by_user_id"],
            ["users.tenant_id", "users.id"],
            name="fk_collectors_tenant_created_by",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "revoked_by_user_id"],
            ["users.tenant_id", "users.id"],
            name="fk_collectors_tenant_revoked_by",
        ),
        sa.CheckConstraint(
            "status IN ('pending_enrollment', 'active', 'offline', 'revoked')",
            name="ck_collectors_status_valid",
        ),
        sa.CheckConstraint(
            "rate_limit_per_minute >= 1 AND rate_limit_per_minute <= 1000",
            name="ck_collectors_rate_limit_valid",
        ),
        sa.CheckConstraint(
            "queue_depth >= 0",
            name="ck_collectors_queue_depth_non_negative",
        ),
    )
    op.create_index("ix_collectors_tenant_id", "collectors", ["tenant_id"])
    op.create_index("ix_collectors_tenant_status", "collectors", ["tenant_id", "status"])
    op.create_index("ix_collectors_tenant_group", "collectors", ["tenant_id", "owner_group_id"])
    op.create_index("ix_collectors_tenant_heartbeat", "collectors", ["tenant_id", "last_heartbeat"])

    op.create_table(
        "collector_batches",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True, nullable=False),
        sa.Column(
            "tenant_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("tenants.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("collector_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("idempotency_key", sa.String(length=128), nullable=False),
        sa.Column(
            "batch_type",
            sa.String(length=24),
            nullable=False,
            server_default="findings",
        ),
        sa.Column("payload_sha256", sa.String(length=64), nullable=False),
        sa.Column("source", sa.String(length=64), nullable=False, server_default="collector"),
        sa.Column("new_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("updated_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("closed_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("failed_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("scan_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("received_at", sa.DateTime(timezone=True), nullable=False),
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
        sa.UniqueConstraint("tenant_id", "id", name="uq_collector_batches_tenant_id"),
        sa.UniqueConstraint(
            "tenant_id",
            "collector_id",
            "idempotency_key",
            name="uq_collector_batches_idempotency",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "collector_id"],
            ["collectors.tenant_id", "collectors.id"],
            name="fk_collector_batches_tenant_collector",
            ondelete="CASCADE",
        ),
        sa.CheckConstraint(
            "batch_type IN ('findings', 'scan_file')",
            name="ck_collector_batches_type_valid",
        ),
    )
    op.create_index("ix_collector_batches_tenant_id", "collector_batches", ["tenant_id"])
    op.create_index(
        "ix_collector_batches_tenant_collector",
        "collector_batches",
        ["tenant_id", "collector_id"],
    )
    op.create_index(
        "ix_collector_batches_received_at",
        "collector_batches",
        ["tenant_id", "received_at"],
    )

    # Enable & force PostgreSQL RLS on collectors (with SELECT auth_lookup for enrollment/token resolution)
    op.execute("ALTER TABLE collectors ENABLE ROW LEVEL SECURITY;")
    op.execute("ALTER TABLE collectors FORCE ROW LEVEL SECURITY;")
    op.execute("DROP POLICY IF EXISTS p_collectors_tenant_isolation ON collectors;")
    op.execute(
        """
        CREATE POLICY p_collectors_tenant_isolation ON collectors
        USING (
            current_setting('app.bypass_rls', true) = 'on'
            OR current_setting('app.platform_admin', true) = 'true'
            OR current_setting('app.auth_lookup', true) = 'on'
            OR tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid
        )
        WITH CHECK (
            current_setting('app.bypass_rls', true) = 'on'
            OR current_setting('app.platform_admin', true) = 'true'
            OR tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid
        );
        """
    )

    # Enable & force strict tenant-only RLS on collector_batches
    op.execute("ALTER TABLE collector_batches ENABLE ROW LEVEL SECURITY;")
    op.execute("ALTER TABLE collector_batches FORCE ROW LEVEL SECURITY;")
    op.execute("DROP POLICY IF EXISTS p_collector_batches_tenant_isolation ON collector_batches;")
    op.execute(
        """
        CREATE POLICY p_collector_batches_tenant_isolation ON collector_batches
        USING (
            current_setting('app.bypass_rls', true) = 'on'
            OR current_setting('app.platform_admin', true) = 'true'
            OR tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid
        )
        WITH CHECK (
            current_setting('app.bypass_rls', true) = 'on'
            OR current_setting('app.platform_admin', true) = 'true'
            OR tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid
        );
        """
    )

    op.execute(
        """
        DO $$
        BEGIN
            IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'kavach_app') THEN
                GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE collectors, collector_batches TO kavach_app;
            END IF;
        END
        $$;
        """
    )


def downgrade() -> None:
    op.execute("DROP POLICY IF EXISTS p_collector_batches_tenant_isolation ON collector_batches;")
    op.drop_table("collector_batches")
    op.execute("DROP POLICY IF EXISTS p_collectors_tenant_isolation ON collectors;")
    op.drop_table("collectors")
