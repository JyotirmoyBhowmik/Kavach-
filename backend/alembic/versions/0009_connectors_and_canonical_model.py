"""Connector framework and canonical asset/finding normalization tables with PostgreSQL RLS.

Revision ID: 0009_connectors_and_canonical_model
Revises: 0008_mobile_api_readiness
Create Date: 2026-12-13 23:05:00+00:00
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0009_connectors_and_canonical_model"
down_revision: str | None = "0008_mobile_api_readiness"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

CONNECTOR_RLS_TABLES: tuple[str, ...] = (
    "connectors",
    "sync_runs",
    "asset_identifiers",
    "finding_sources",
)


def _enable_tenant_rls(table: str) -> None:
    op.execute(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY;")
    op.execute(f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY;")
    op.execute(f"DROP POLICY IF EXISTS p_{table}_tenant_isolation ON {table};")
    op.execute(
        f"""
        CREATE POLICY p_{table}_tenant_isolation ON {table}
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
                GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE {table} TO kavach_app;
            END IF;
        END
        $$;
        """
    )


def upgrade() -> None:
    # Ensure findings exposes composite (tenant_id, id) unique target for tenant-safe FKs
    op.execute(
        """
        DO $$
        BEGIN
            IF NOT EXISTS (
                SELECT 1
                FROM pg_constraint
                WHERE conname = 'uq_findings_tenant_id'
            ) THEN
                ALTER TABLE findings ADD CONSTRAINT uq_findings_tenant_id UNIQUE (tenant_id, id);
            END IF;
        END
        $$;
        """
    )

    op.create_table(
        "connectors",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True, nullable=False),
        sa.Column(
            "tenant_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("tenants.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("owner_group_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("type", sa.String(length=32), nullable=False),
        sa.Column("name", sa.String(length=120), nullable=False),
        sa.Column(
            "config",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
            server_default=sa.text("'{}'::jsonb"),
        ),
        sa.Column("credentials_encrypted", sa.Text(), nullable=False),
        sa.Column(
            "credentials_key_id",
            sa.String(length=64),
            nullable=False,
            server_default="primary",
        ),
        sa.Column("status", sa.String(length=24), nullable=False, server_default="active"),
        sa.Column("schedule", sa.String(length=64), nullable=False, server_default="manual"),
        sa.Column("last_success_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_error", sa.Text(), nullable=True),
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
        sa.UniqueConstraint("tenant_id", "id", name="uq_connectors_tenant_id"),
        sa.UniqueConstraint("tenant_id", "name", name="uq_connectors_tenant_name"),
        sa.ForeignKeyConstraint(
            ["tenant_id", "owner_group_id"],
            ["groups.tenant_id", "groups.id"],
            name="fk_connectors_tenant_group",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "created_by_user_id"],
            ["users.tenant_id", "users.id"],
            name="fk_connectors_tenant_created_by",
        ),
        sa.CheckConstraint(
            "status IN ('active', 'disabled', 'error')",
            name="ck_connectors_status_valid",
        ),
    )
    op.create_index("ix_connectors_tenant_id", "connectors", ["tenant_id"])
    op.create_index("ix_connectors_tenant_type", "connectors", ["tenant_id", "type"])
    op.create_index("ix_connectors_tenant_group", "connectors", ["tenant_id", "owner_group_id"])
    op.create_index("ix_connectors_tenant_status", "connectors", ["tenant_id", "status"])

    op.create_table(
        "sync_runs",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True, nullable=False),
        sa.Column(
            "tenant_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("tenants.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("connector_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("triggered_by_user_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("status", sa.String(length=24), nullable=False, server_default="queued"),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("finished_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("cursor", postgresql.JSONB(astext_type=sa.Text()), nullable=True),
        sa.Column("new_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("updated_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("closed_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("failed_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("error_summary", sa.Text(), nullable=True),
        sa.Column("last_payload_sha256", sa.String(length=64), nullable=True),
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
        sa.UniqueConstraint("tenant_id", "id", name="uq_sync_runs_tenant_id"),
        sa.ForeignKeyConstraint(
            ["tenant_id", "connector_id"],
            ["connectors.tenant_id", "connectors.id"],
            name="fk_sync_runs_tenant_connector",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "triggered_by_user_id"],
            ["users.tenant_id", "users.id"],
            name="fk_sync_runs_tenant_triggered_by",
        ),
        sa.CheckConstraint(
            "status IN ('queued', 'running', 'partial', 'completed', 'failed')",
            name="ck_sync_runs_status_valid",
        ),
    )
    op.create_index("ix_sync_runs_tenant_id", "sync_runs", ["tenant_id"])
    op.create_index(
        "ix_sync_runs_tenant_connector_created",
        "sync_runs",
        ["tenant_id", "connector_id", "created_at"],
    )
    op.create_index("ix_sync_runs_tenant_status", "sync_runs", ["tenant_id", "status"])

    op.create_table(
        "asset_identifiers",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True, nullable=False),
        sa.Column(
            "tenant_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("tenants.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("asset_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("kind", sa.String(length=32), nullable=False),
        sa.Column("value", sa.String(length=512), nullable=False),
        sa.Column("source", sa.String(length=64), nullable=False),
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
        sa.UniqueConstraint(
            "tenant_id",
            "kind",
            "value",
            "source",
            name="uq_asset_identifiers_tenant_kind_value_source",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "asset_id"],
            ["assets.tenant_id", "assets.id"],
            name="fk_asset_identifiers_tenant_asset",
            ondelete="CASCADE",
        ),
        sa.CheckConstraint(
            "kind IN ('hostname', 'ip', 'fqdn', 'mac', 'cloud_instance_id', "
            "'azure_resource_id', 'tenable_asset_uuid', 'crowdstrike_aid', 'agent_id')",
            name="ck_asset_identifiers_kind_valid",
        ),
    )
    op.create_index("ix_asset_identifiers_tenant_id", "asset_identifiers", ["tenant_id"])
    op.create_index(
        "ix_asset_identifiers_tenant_asset", "asset_identifiers", ["tenant_id", "asset_id"]
    )
    op.create_index(
        "ix_asset_identifiers_tenant_lookup",
        "asset_identifiers",
        ["tenant_id", "kind", "value"],
    )

    op.create_table(
        "finding_sources",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True, nullable=False),
        sa.Column(
            "tenant_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("tenants.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("finding_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("connector_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("source", sa.String(length=64), nullable=False),
        sa.Column("source_finding_id", sa.String(length=255), nullable=False),
        sa.Column("source_severity", sa.String(length=32), nullable=False),
        sa.Column("source_score", sa.Float(), nullable=True),
        sa.Column("first_seen", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_seen", sa.DateTime(timezone=True), nullable=False),
        sa.Column("state", sa.String(length=24), nullable=False, server_default="open"),
        sa.Column("payload_sha256", sa.String(length=64), nullable=False),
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
        sa.UniqueConstraint(
            "tenant_id",
            "source",
            "source_finding_id",
            name="uq_finding_sources_tenant_source_external_id",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "finding_id"],
            ["findings.tenant_id", "findings.id"],
            name="fk_finding_sources_tenant_finding",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "connector_id"],
            ["connectors.tenant_id", "connectors.id"],
            name="fk_finding_sources_tenant_connector",
            ondelete="SET NULL",
        ),
        sa.CheckConstraint(
            "state IN ('open', 'fixed', 'reopened', 'suppressed', 'closed')",
            name="ck_finding_sources_state_valid",
        ),
    )
    op.create_index("ix_finding_sources_tenant_id", "finding_sources", ["tenant_id"])
    op.create_index(
        "ix_finding_sources_tenant_finding", "finding_sources", ["tenant_id", "finding_id"]
    )
    op.create_index(
        "ix_finding_sources_tenant_connector",
        "finding_sources",
        ["tenant_id", "connector_id"],
    )
    op.create_index("ix_finding_sources_tenant_state", "finding_sources", ["tenant_id", "state"])

    for table in CONNECTOR_RLS_TABLES:
        _enable_tenant_rls(table)


def downgrade() -> None:
    for table in reversed(CONNECTOR_RLS_TABLES):
        op.execute(f"DROP POLICY IF EXISTS p_{table}_tenant_isolation ON {table};")
        op.drop_table(table)
    op.execute("ALTER TABLE findings DROP CONSTRAINT IF EXISTS uq_findings_tenant_id;")
