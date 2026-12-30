"""Create agent_releases staged rollout table and agent update telemetry columns.

Revision ID: 0024_agent_releases_rollouts
Revises: 0023_endpoint_agents
Create Date: 2026-12-17 11:00:00+00:00
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0024_agent_releases_rollouts"
down_revision: str | None = "0023_endpoint_agents"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column(
        "agents",
        sa.Column(
            "update_status",
            postgresql.JSONB(),
            nullable=False,
            server_default=sa.text("'{}'::jsonb"),
        ),
    )
    op.add_column(
        "agents",
        sa.Column("update_reported_at", sa.DateTime(timezone=True), nullable=True),
    )

    op.create_table(
        "agent_releases",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True, nullable=False),
        sa.Column(
            "tenant_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("tenants.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("version", sa.String(64), nullable=False),
        sa.Column("channel", sa.String(16), nullable=False, server_default="stable"),
        sa.Column("rollout_percent", sa.Integer(), nullable=False, server_default="0"),
        sa.Column(
            "target_group_ids",
            postgresql.JSONB(),
            nullable=False,
            server_default=sa.text("'[]'::jsonb"),
        ),
        sa.Column("min_supported_version", sa.String(64), nullable=True),
        sa.Column(
            "artifacts",
            postgresql.JSONB(),
            nullable=False,
            server_default=sa.text("'[]'::jsonb"),
        ),
        sa.Column("key_id", sa.String(64), nullable=False),
        sa.Column("signature", sa.String(256), nullable=False),
        sa.Column("release_notes", sa.Text(), nullable=True),
        sa.Column("issued_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("is_active", sa.Boolean(), nullable=False, server_default="true"),
        sa.Column("halted_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("halted_reason", sa.String(240), nullable=True),
        sa.Column("created_by_user_id", postgresql.UUID(as_uuid=True), nullable=True),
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
        sa.UniqueConstraint("tenant_id", "id", name="uq_agent_releases_tenant_id"),
        sa.UniqueConstraint("tenant_id", "version", name="uq_agent_releases_tenant_version"),
        sa.ForeignKeyConstraint(
            ["tenant_id", "created_by_user_id"],
            ["users.tenant_id", "users.id"],
            name="fk_agent_releases_created_by",
        ),
        sa.CheckConstraint(
            "channel IN ('canary', 'early', 'stable')",
            name="ck_agent_releases_channel_valid",
        ),
        sa.CheckConstraint(
            "rollout_percent >= 0 AND rollout_percent <= 100",
            name="ck_agent_releases_rollout_range",
        ),
    )
    op.create_index("ix_agent_releases_tenant_id", "agent_releases", ["tenant_id"])
    op.create_index(
        "ix_agent_releases_tenant_active",
        "agent_releases",
        ["tenant_id", "is_active", "channel"],
    )

    op.execute("ALTER TABLE agent_releases ENABLE ROW LEVEL SECURITY;")
    op.execute("ALTER TABLE agent_releases FORCE ROW LEVEL SECURITY;")
    op.execute("DROP POLICY IF EXISTS p_agent_releases_tenant_isolation ON agent_releases;")
    op.execute(
        """
        CREATE POLICY p_agent_releases_tenant_isolation ON agent_releases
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
        """
        DO $$
        BEGIN
            IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'kavach_app') THEN
                GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE agent_releases TO kavach_app;
            END IF;
        END
        $$;
        """
    )


def downgrade() -> None:
    op.drop_table("agent_releases")
    op.drop_column("agents", "update_reported_at")
    op.drop_column("agents", "update_status")
