"""Create endpoint agent tables, inventory asset tables, RLS policies, and kavach_app grants.

Revision ID: 0023_endpoint_agents
Revises: 0022_fix_rls_and_app_grants
Create Date: 2026-12-17 03:32:00+00:00
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0023_endpoint_agents"
down_revision: str | None = "0022_fix_rls_and_app_grants"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_AUTH_LOOKUP_TABLES: tuple[str, ...] = ("enrollment_tokens", "agents")
_STRICT_TENANT_TABLES: tuple[str, ...] = (
    "inventory_snapshots",
    "agent_ingest_records",
    "asset_packages",
    "asset_listening_ports",
    "asset_config_results",
)
_ALL_NEW_TABLES: tuple[str, ...] = (*_AUTH_LOOKUP_TABLES, *_STRICT_TENANT_TABLES)


def _enable_rls_with_auth_lookup(table_name: str) -> None:
    op.execute(f"ALTER TABLE {table_name} ENABLE ROW LEVEL SECURITY;")
    op.execute(f"ALTER TABLE {table_name} FORCE ROW LEVEL SECURITY;")
    op.execute(f"DROP POLICY IF EXISTS p_{table_name}_tenant_isolation ON {table_name};")
    op.execute(
        f"""
        CREATE POLICY p_{table_name}_tenant_isolation ON {table_name}
        USING (
            current_setting('app.bypass_rls', true) = 'on'
            OR current_setting('app.auth_lookup', true) = 'on'
            OR tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid
        )
        WITH CHECK (
            current_setting('app.bypass_rls', true) = 'on'
            OR tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid
        );
        """
    )


def _enable_strict_rls(table_name: str) -> None:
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


def upgrade() -> None:
    op.execute(
        "ALTER TABLE asset_identifiers DROP CONSTRAINT IF EXISTS ck_asset_identifiers_kind_valid;"
    )
    op.execute(
        """
        ALTER TABLE asset_identifiers ADD CONSTRAINT ck_asset_identifiers_kind_valid
        CHECK (
            kind IN (
                'hostname', 'ip', 'fqdn', 'mac', 'cloud_instance_id',
                'azure_resource_id', 'tenable_asset_uuid', 'crowdstrike_aid', 'agent_id',
                'container_image_digest', 'aws_resource_arn', 'mde_device_id',
                'machine_id_hash', 'bios_uuid'
            )
        );
        """
    )

    op.create_table(
        "enrollment_tokens",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True, nullable=False),
        sa.Column(
            "tenant_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("tenants.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("owner_group_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("label", sa.String(120), nullable=False),
        sa.Column("token_hash", sa.String(64), nullable=False),
        sa.Column("max_uses", sa.Integer(), nullable=False, server_default="1"),
        sa.Column("uses_remaining", sa.Integer(), nullable=False, server_default="1"),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("used_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("revoked_by_user_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("created_by_user_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("allowed_cidr", sa.String(64), nullable=True),
        sa.Column(
            "scope_config",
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
        sa.UniqueConstraint("tenant_id", "id", name="uq_enrollment_tokens_tenant_id"),
        sa.UniqueConstraint("token_hash", name="uq_enrollment_tokens_token_hash"),
        sa.ForeignKeyConstraint(
            ["tenant_id", "owner_group_id"],
            ["groups.tenant_id", "groups.id"],
            name="fk_enrollment_tokens_tenant_group",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "created_by_user_id"],
            ["users.tenant_id", "users.id"],
            name="fk_enrollment_tokens_created_by",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "revoked_by_user_id"],
            ["users.tenant_id", "users.id"],
            name="fk_enrollment_tokens_revoked_by",
        ),
        sa.CheckConstraint(
            "max_uses >= 1 AND max_uses <= 100", name="ck_enrollment_tokens_max_uses"
        ),
        sa.CheckConstraint(
            "uses_remaining >= 0 AND uses_remaining <= max_uses",
            name="ck_enrollment_tokens_uses_remaining",
        ),
    )
    op.create_index("ix_enrollment_tokens_tenant_id", "enrollment_tokens", ["tenant_id"])
    op.create_index(
        "ix_enrollment_tokens_tenant_group", "enrollment_tokens", ["tenant_id", "owner_group_id"]
    )
    op.create_index(
        "ix_enrollment_tokens_expires_at", "enrollment_tokens", ["tenant_id", "expires_at"]
    )

    op.create_table(
        "agents",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True, nullable=False),
        sa.Column(
            "tenant_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("tenants.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("owner_group_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("asset_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("enrollment_token_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("hostname", sa.String(255), nullable=False),
        sa.Column("status", sa.String(24), nullable=False, server_default="active"),
        sa.Column("version", sa.String(64), nullable=False),
        sa.Column("os_family", sa.String(16), nullable=False),
        sa.Column("os_name", sa.String(80), nullable=False),
        sa.Column("os_version", sa.String(64), nullable=False),
        sa.Column("os_arch", sa.String(16), nullable=False),
        sa.Column("kernel_release", sa.String(128), nullable=True),
        sa.Column("machine_id_sha256", sa.String(64), nullable=True),
        sa.Column("bios_system_uuid", sa.String(64), nullable=True),
        sa.Column("boot_id", sa.String(64), nullable=True),
        sa.Column("last_seen", sa.DateTime(timezone=True), nullable=True),
        sa.Column("uptime_seconds", sa.Integer(), nullable=False, server_default="0"),
        sa.Column(
            "resource_use",
            postgresql.JSONB(),
            nullable=False,
            server_default=sa.text("'{}'::jsonb"),
        ),
        sa.Column("health_status", sa.String(24), nullable=False, server_default="healthy"),
        sa.Column("credential_fingerprint", sa.String(64), nullable=True),
        sa.Column("previous_credential_fingerprint", sa.String(64), nullable=True),
        sa.Column("credential_expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("credential_grace_until", sa.DateTime(timezone=True), nullable=True),
        sa.Column("pop_public_key_jwk", postgresql.JSONB(), nullable=True),
        sa.Column("config_version", sa.Integer(), nullable=False, server_default="1"),
        sa.Column(
            "config",
            postgresql.JSONB(),
            nullable=False,
            server_default=sa.text("'{}'::jsonb"),
        ),
        sa.Column("last_snapshot_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("last_inventory_sequence", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("last_state_digest_sha256", sa.String(64), nullable=True),
        sa.Column("offline_alerted_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("revoked_by_user_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("revoked_reason", sa.Text(), nullable=True),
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
        sa.UniqueConstraint("tenant_id", "id", name="uq_agents_tenant_id"),
        sa.ForeignKeyConstraint(
            ["tenant_id", "owner_group_id"],
            ["groups.tenant_id", "groups.id"],
            name="fk_agents_tenant_group",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "asset_id"],
            ["assets.tenant_id", "assets.id"],
            name="fk_agents_tenant_asset",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "enrollment_token_id"],
            ["enrollment_tokens.tenant_id", "enrollment_tokens.id"],
            name="fk_agents_tenant_enrollment_token",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "revoked_by_user_id"],
            ["users.tenant_id", "users.id"],
            name="fk_agents_tenant_revoked_by",
        ),
        sa.CheckConstraint(
            "status IN ('active', 'offline', 'revoked', 'decommissioned', 'superseded')",
            name="ck_agents_status_valid",
        ),
    )
    op.create_index("ix_agents_tenant_id", "agents", ["tenant_id"])
    op.create_index("ix_agents_tenant_asset", "agents", ["tenant_id", "asset_id"])
    op.create_index("ix_agents_tenant_group", "agents", ["tenant_id", "owner_group_id"])
    op.create_index("ix_agents_tenant_status", "agents", ["tenant_id", "status"])
    op.create_index("ix_agents_cert_fingerprint", "agents", ["credential_fingerprint"])
    op.create_index(
        "ix_agents_prev_cert_fingerprint", "agents", ["previous_credential_fingerprint"]
    )
    op.create_index("ix_agents_tenant_machine_id", "agents", ["tenant_id", "machine_id_sha256"])

    op.create_table(
        "inventory_snapshots",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True, nullable=False),
        sa.Column(
            "tenant_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("tenants.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("agent_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("asset_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("snapshot_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("sequence", sa.Integer(), nullable=False),
        sa.Column("snapshot_kind", sa.String(16), nullable=False, server_default="full"),
        sa.Column("base_snapshot_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("state_hash", sa.String(64), nullable=False),
        sa.Column("taken_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column(
            "os_info",
            postgresql.JSONB(),
            nullable=False,
            server_default=sa.text("'{}'::jsonb"),
        ),
        sa.Column(
            "kernel_info",
            postgresql.JSONB(),
            nullable=False,
            server_default=sa.text("'{}'::jsonb"),
        ),
        sa.Column(
            "services",
            postgresql.JSONB(),
            nullable=False,
            server_default=sa.text("'[]'::jsonb"),
        ),
        sa.Column("package_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("port_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("service_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("config_check_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column(
            "delta_summary",
            postgresql.JSONB(),
            nullable=False,
            server_default=sa.text("'{}'::jsonb"),
        ),
        sa.Column("is_latest", sa.Boolean(), nullable=False, server_default="true"),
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
        sa.UniqueConstraint("tenant_id", "id", name="uq_inventory_snapshots_tenant_id"),
        sa.UniqueConstraint(
            "tenant_id",
            "agent_id",
            "sequence",
            name="uq_inventory_snapshots_agent_sequence",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "agent_id"],
            ["agents.tenant_id", "agents.id"],
            name="fk_inventory_snapshots_tenant_agent",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "asset_id"],
            ["assets.tenant_id", "assets.id"],
            name="fk_inventory_snapshots_tenant_asset",
            ondelete="CASCADE",
        ),
        sa.CheckConstraint(
            "snapshot_kind IN ('full', 'delta')",
            name="ck_inventory_snapshots_kind_valid",
        ),
    )
    op.create_index("ix_inventory_snapshots_tenant_id", "inventory_snapshots", ["tenant_id"])
    op.create_index(
        "ix_inventory_snapshots_agent_taken",
        "inventory_snapshots",
        ["tenant_id", "agent_id", sa.text("taken_at DESC")],
    )
    op.create_index(
        "ix_inventory_snapshots_tenant_hash",
        "inventory_snapshots",
        ["tenant_id", "agent_id", "state_hash"],
    )

    op.create_table(
        "agent_ingest_records",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True, nullable=False),
        sa.Column(
            "tenant_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("tenants.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("agent_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("idempotency_key", sa.String(128), nullable=False),
        sa.Column("endpoint_type", sa.String(32), nullable=False),
        sa.Column("payload_sha256", sa.String(64), nullable=False),
        sa.Column("snapshot_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column(
            "response_summary",
            postgresql.JSONB(),
            nullable=False,
            server_default=sa.text("'{}'::jsonb"),
        ),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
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
            "agent_id",
            "idempotency_key",
            name="uq_agent_ingest_records_idempotency",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "agent_id"],
            ["agents.tenant_id", "agents.id"],
            name="fk_agent_ingest_records_tenant_agent",
            ondelete="CASCADE",
        ),
    )
    op.create_index("ix_agent_ingest_records_tenant_id", "agent_ingest_records", ["tenant_id"])
    op.create_index("ix_agent_ingest_records_expires_at", "agent_ingest_records", ["expires_at"])

    op.create_table(
        "asset_packages",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True, nullable=False),
        sa.Column(
            "tenant_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("tenants.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("asset_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("ecosystem", sa.String(32), nullable=False),
        sa.Column("name", sa.String(255), nullable=False),
        sa.Column("version", sa.String(128), nullable=False),
        sa.Column("release", sa.String(64), nullable=True),
        sa.Column("epoch", sa.String(16), nullable=True),
        sa.Column("arch", sa.String(32), nullable=False),
        sa.Column("source", sa.String(128), nullable=False),
        sa.Column("purl", sa.String(512), nullable=True),
        sa.Column("first_seen", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_seen", sa.DateTime(timezone=True), nullable=False),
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
            "asset_id",
            "ecosystem",
            "name",
            "version",
            "arch",
            name="uq_asset_packages_identity",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "asset_id"],
            ["assets.tenant_id", "assets.id"],
            name="fk_asset_packages_tenant_asset",
            ondelete="CASCADE",
        ),
    )
    op.create_index("ix_asset_packages_tenant_id", "asset_packages", ["tenant_id"])
    op.create_index("ix_asset_packages_tenant_asset", "asset_packages", ["tenant_id", "asset_id"])
    op.create_index(
        "ix_asset_packages_tenant_pkg_lookup", "asset_packages", ["tenant_id", "ecosystem", "name"]
    )

    op.create_table(
        "asset_listening_ports",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True, nullable=False),
        sa.Column(
            "tenant_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("tenants.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("asset_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("protocol", sa.String(8), nullable=False),
        sa.Column("bind_address", sa.String(45), nullable=False),
        sa.Column("port", sa.Integer(), nullable=False),
        sa.Column("process_name", sa.String(128), nullable=True),
        sa.Column("pid", sa.Integer(), nullable=True),
        sa.Column("loopback_only", sa.Boolean(), nullable=False, server_default="false"),
        sa.Column("first_seen", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_seen", sa.DateTime(timezone=True), nullable=False),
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
            "asset_id",
            "protocol",
            "bind_address",
            "port",
            name="uq_asset_listening_ports_identity",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "asset_id"],
            ["assets.tenant_id", "assets.id"],
            name="fk_asset_listening_ports_tenant_asset",
            ondelete="CASCADE",
        ),
        sa.CheckConstraint(
            "protocol IN ('tcp', 'tcp6', 'udp', 'udp6')",
            name="ck_asset_listening_ports_protocol_valid",
        ),
        sa.CheckConstraint(
            "port >= 0 AND port <= 65535",
            name="ck_asset_listening_ports_port_range",
        ),
    )
    op.create_index("ix_asset_listening_ports_tenant_id", "asset_listening_ports", ["tenant_id"])
    op.create_index(
        "ix_asset_listening_ports_tenant_asset",
        "asset_listening_ports",
        ["tenant_id", "asset_id"],
    )

    op.create_table(
        "asset_config_results",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True, nullable=False),
        sa.Column(
            "tenant_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("tenants.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("asset_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("check_id", sa.String(64), nullable=False),
        sa.Column("benchmark", sa.String(64), nullable=False),
        sa.Column("title", sa.String(240), nullable=False),
        sa.Column("status", sa.String(24), nullable=False),
        sa.Column("expected", sa.String(160), nullable=True),
        sa.Column("observed_summary", sa.String(160), nullable=True),
        sa.Column("checked_at", sa.DateTime(timezone=True), nullable=False),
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
            "asset_id",
            "check_id",
            "benchmark",
            name="uq_asset_config_results_identity",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "asset_id"],
            ["assets.tenant_id", "assets.id"],
            name="fk_asset_config_results_tenant_asset",
            ondelete="CASCADE",
        ),
        sa.CheckConstraint(
            "status IN ('pass', 'fail', 'warn', 'not_applicable', 'error')",
            name="ck_asset_config_results_status_valid",
        ),
    )
    op.create_index("ix_asset_config_results_tenant_id", "asset_config_results", ["tenant_id"])
    op.create_index(
        "ix_asset_config_results_tenant_asset",
        "asset_config_results",
        ["tenant_id", "asset_id"],
    )

    for tbl in _AUTH_LOOKUP_TABLES:
        _enable_rls_with_auth_lookup(tbl)
    for tbl in _STRICT_TENANT_TABLES:
        _enable_strict_rls(tbl)

    for tbl in _ALL_NEW_TABLES:
        op.execute(
            f"""
            DO $$
            BEGIN
                IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'kavach_app') THEN
                    GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE {tbl} TO kavach_app;
                END IF;
            END
            $$;
            """
        )


def downgrade() -> None:
    for tbl in reversed(_ALL_NEW_TABLES):
        op.drop_table(tbl)

    op.execute(
        "ALTER TABLE asset_identifiers DROP CONSTRAINT IF EXISTS ck_asset_identifiers_kind_valid;"
    )
    op.execute(
        """
        ALTER TABLE asset_identifiers ADD CONSTRAINT ck_asset_identifiers_kind_valid
        CHECK (
            kind IN (
                'hostname', 'ip', 'fqdn', 'mac', 'cloud_instance_id',
                'azure_resource_id', 'tenable_asset_uuid', 'crowdstrike_aid', 'agent_id',
                'container_image_digest', 'aws_resource_arn', 'mde_device_id'
            )
        );
        """
    )
