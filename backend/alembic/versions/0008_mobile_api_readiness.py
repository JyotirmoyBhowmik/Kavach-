"""Add tenant-scoped device_sessions, push_tokens, and notification_preferences with PostgreSQL RLS.

Revision ID: 0008_mobile_api_readiness
Revises: 0007_multi_tenancy_rls
Create Date: 2026-12-14 00:00:00.000000
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0008_mobile_api_readiness"
down_revision = "0007_multi_tenancy_rls"
branch_labels = None
depends_on = None

STRICT_RLS_TABLES: tuple[str, ...] = (
    "push_tokens",
    "notification_preferences",
)
AUTH_LOOKUP_RLS_TABLES: tuple[str, ...] = (
    "device_sessions",
)
ALL_NEW_RLS_TABLES: tuple[str, ...] = STRICT_RLS_TABLES + AUTH_LOOKUP_RLS_TABLES


def upgrade() -> None:
    # ------------------------------------------------------------------
    # 1. device_sessions: tenant-scoped active web/mobile sessions
    # ------------------------------------------------------------------
    op.create_table(
        "device_sessions",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True, nullable=False),
        sa.Column("tenant_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("user_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("family_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column(
            "client_type",
            sa.String(length=16),
            nullable=False,
            server_default=sa.text("'web'"),
        ),
        sa.Column("device_name", sa.String(length=120), nullable=True),
        sa.Column("device_os", sa.String(length=64), nullable=True),
        sa.Column("app_version", sa.String(length=32), nullable=True),
        sa.Column("user_agent", sa.String(length=255), nullable=True),
        sa.Column("ip_address", sa.String(length=64), nullable=True),
        sa.Column(
            "last_seen_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("revoked_reason", sa.String(length=64), nullable=True),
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
            ["tenant_id"], ["tenants.id"], name="fk_device_sessions_tenant", ondelete="CASCADE"
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "user_id"],
            ["users.tenant_id", "users.id"],
            name="fk_device_sessions_tenant_user",
            ondelete="CASCADE",
        ),
        sa.UniqueConstraint("tenant_id", "id", name="uq_device_sessions_tenant_id"),
        sa.UniqueConstraint("tenant_id", "family_id", name="uq_device_sessions_tenant_family"),
    )
    op.create_index("ix_device_sessions_tenant_id", "device_sessions", ["tenant_id"])
    op.create_index(
        "ix_device_sessions_tenant_user_active",
        "device_sessions",
        ["tenant_id", "user_id", "revoked_at"],
    )
    op.create_index(
        "ix_device_sessions_tenant_last_seen",
        "device_sessions",
        ["tenant_id", "last_seen_at"],
    )

    # ------------------------------------------------------------------
    # 2. Link refresh_tokens -> device_sessions via tenant-scoped composite FK
    # ------------------------------------------------------------------
    op.add_column(
        "refresh_tokens",
        sa.Column("device_session_id", postgresql.UUID(as_uuid=True), nullable=True),
    )
    op.execute(
        """
        ALTER TABLE refresh_tokens
        ADD CONSTRAINT fk_refresh_tokens_tenant_session
        FOREIGN KEY (tenant_id, device_session_id)
        REFERENCES device_sessions (tenant_id, id)
        ON DELETE SET NULL (device_session_id);
        """
    )
    op.create_index(
        "ix_refresh_tokens_device_session",
        "refresh_tokens",
        ["tenant_id", "device_session_id"],
    )

    # ------------------------------------------------------------------
    # 3. push_tokens: tenant-scoped APNs / FCM / WebPush token registry
    # ------------------------------------------------------------------
    op.create_table(
        "push_tokens",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True, nullable=False),
        sa.Column("tenant_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("user_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("device_session_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("platform", sa.String(length=16), nullable=False),
        sa.Column("provider", sa.String(length=16), nullable=False),
        sa.Column("token", sa.String(length=512), nullable=False),
        sa.Column("device_name", sa.String(length=120), nullable=True),
        sa.Column("app_version", sa.String(length=32), nullable=True),
        sa.Column(
            "is_active",
            sa.Boolean(),
            nullable=False,
            server_default=sa.text("true"),
        ),
        sa.Column(
            "last_seen_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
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
            ["tenant_id"], ["tenants.id"], name="fk_push_tokens_tenant", ondelete="CASCADE"
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "user_id"],
            ["users.tenant_id", "users.id"],
            name="fk_push_tokens_tenant_user",
            ondelete="CASCADE",
        ),
        sa.UniqueConstraint("tenant_id", "token", name="uq_push_tokens_tenant_token"),
    )
    op.execute(
        """
        ALTER TABLE push_tokens
        ADD CONSTRAINT fk_push_tokens_tenant_session
        FOREIGN KEY (tenant_id, device_session_id)
        REFERENCES device_sessions (tenant_id, id)
        ON DELETE SET NULL (device_session_id);
        """
    )
    op.create_index("ix_push_tokens_tenant_id", "push_tokens", ["tenant_id"])
    op.create_index(
        "ix_push_tokens_tenant_user_active",
        "push_tokens",
        ["tenant_id", "user_id", "is_active"],
    )
    op.create_index(
        "ix_push_tokens_tenant_session",
        "push_tokens",
        ["tenant_id", "device_session_id"],
    )

    # ------------------------------------------------------------------
    # 4. notification_preferences: per-user tenant-scoped channel preferences
    # ------------------------------------------------------------------
    op.create_table(
        "notification_preferences",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True, nullable=False),
        sa.Column("tenant_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("user_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("push_enabled", sa.Boolean(), nullable=False, server_default=sa.text("true")),
        sa.Column("email_enabled", sa.Boolean(), nullable=False, server_default=sa.text("true")),
        sa.Column(
            "critical_findings_enabled",
            sa.Boolean(),
            nullable=False,
            server_default=sa.text("true"),
        ),
        sa.Column(
            "high_findings_enabled",
            sa.Boolean(),
            nullable=False,
            server_default=sa.text("true"),
        ),
        sa.Column(
            "scan_completed_enabled",
            sa.Boolean(),
            nullable=False,
            server_default=sa.text("true"),
        ),
        sa.Column(
            "remediation_assigned_enabled",
            sa.Boolean(),
            nullable=False,
            server_default=sa.text("true"),
        ),
        sa.Column(
            "digest_frequency",
            sa.String(length=16),
            nullable=False,
            server_default=sa.text("'realtime'"),
        ),
        sa.Column("quiet_hours_start", sa.String(length=5), nullable=True),
        sa.Column("quiet_hours_end", sa.String(length=5), nullable=True),
        sa.Column(
            "timezone",
            sa.String(length=64),
            nullable=False,
            server_default=sa.text("'UTC'"),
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
            ["tenant_id"],
            ["tenants.id"],
            name="fk_notification_preferences_tenant",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "user_id"],
            ["users.tenant_id", "users.id"],
            name="fk_notification_preferences_tenant_user",
            ondelete="CASCADE",
        ),
        sa.UniqueConstraint(
            "tenant_id", "user_id", name="uq_notification_preferences_tenant_user"
        ),
    )
    op.create_index(
        "ix_notification_preferences_tenant_id", "notification_preferences", ["tenant_id"]
    )

    # ------------------------------------------------------------------
    # 5. Enable and FORCE PostgreSQL Row-Level Security on all 3 new tables
    # ------------------------------------------------------------------
    for table in STRICT_RLS_TABLES:
        op.execute(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY;")
        op.execute(f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY;")
        op.execute(f"DROP POLICY IF EXISTS p_{table}_tenant_isolation ON {table};")
        op.execute(
            f"""
            CREATE POLICY p_{table}_tenant_isolation ON {table}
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

    for table in AUTH_LOOKUP_RLS_TABLES:
        op.execute(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY;")
        op.execute(f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY;")
        op.execute(f"DROP POLICY IF EXISTS p_{table}_tenant_isolation ON {table};")
        op.execute(
            f"""
            CREATE POLICY p_{table}_tenant_isolation ON {table}
            USING (
                current_setting('app.bypass_rls', true) = 'on'
                OR current_setting('app.auth_lookup', true) = 'on'
                OR tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid
            )
            WITH CHECK (
                current_setting('app.bypass_rls', true) = 'on'
                OR current_setting('app.auth_lookup', true) = 'on'
                OR tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid
            );
            """
        )

    # ------------------------------------------------------------------
    # 6. Grant table privileges to non-owner RLS role (kavach_app)
    # ------------------------------------------------------------------
    op.execute(
        """
        DO $$
        BEGIN
            IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'kavach_app') THEN
                GRANT SELECT, INSERT, UPDATE, DELETE ON
                    device_sessions,
                    push_tokens,
                    notification_preferences
                TO kavach_app;
            END IF;
        END $$;
        """
    )


def downgrade() -> None:
    for table in ALL_NEW_RLS_TABLES:
        op.execute(f"DROP POLICY IF EXISTS p_{table}_tenant_isolation ON {table};")
        op.execute(f"ALTER TABLE {table} NO FORCE ROW LEVEL SECURITY;")
        op.execute(f"ALTER TABLE {table} DISABLE ROW LEVEL SECURITY;")

    op.drop_table("notification_preferences")
    op.drop_table("push_tokens")

    op.execute("DROP INDEX IF EXISTS ix_refresh_tokens_device_session;")
    op.execute(
        "ALTER TABLE refresh_tokens DROP CONSTRAINT IF EXISTS fk_refresh_tokens_tenant_session;"
    )
    op.drop_column("refresh_tokens", "device_session_id")

    op.drop_table("device_sessions")
