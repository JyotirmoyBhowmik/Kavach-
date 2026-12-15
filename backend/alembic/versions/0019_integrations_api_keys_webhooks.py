"""Integrations: Jira/ServiceNow ticketing & two-way sync, API keys, outbound HMAC webhooks, and user Slack/email prefs.

Revision ID: 0019_integrations_api_keys_webhooks
Revises: 0018_findings_remediation_workflow
Create Date: 2026-12-14 20:20:00
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0019_integrations_api_keys_webhooks"
down_revision = "0018_findings_remediation_workflow"
branch_labels = None
depends_on = None


def _enable_tenant_rls(table_name: str, *, allow_auth_lookup: bool = False) -> None:
    op.execute(f"ALTER TABLE {table_name} ENABLE ROW LEVEL SECURITY")
    op.execute(f"ALTER TABLE {table_name} FORCE ROW LEVEL SECURITY")
    auth_clause = (
        "OR current_setting('app.auth_lookup', true) = 'on'\n            "
        if allow_auth_lookup
        else ""
    )
    op.execute(f"DROP POLICY IF EXISTS p_{table_name}_tenant_isolation ON {table_name}")
    op.execute(
        f"""
        CREATE POLICY p_{table_name}_tenant_isolation ON {table_name}
        USING (
            current_setting('app.bypass_rls', true) = 'on'
            {auth_clause}OR tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid
        )
        WITH CHECK (
            current_setting('app.bypass_rls', true) = 'on'
            {auth_clause}OR tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid
        )
        """
    )


def upgrade() -> None:
    # 1. Per-user Slack & email notification preferences
    op.add_column(
        "notification_preferences",
        sa.Column(
            "slack_enabled",
            sa.Boolean(),
            nullable=False,
            server_default=sa.text("false"),
        ),
    )
    op.add_column(
        "notification_preferences",
        sa.Column("slack_handle", sa.String(length=120), nullable=True),
    )
    op.add_column(
        "notification_preferences",
        sa.Column(
            "slack_dm_enabled",
            sa.Boolean(),
            nullable=False,
            server_default=sa.text("false"),
        ),
    )

    # 2. tenant_integrations (Jira & ServiceNow encrypted configurations)
    op.create_table(
        "tenant_integrations",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("tenant_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("provider", sa.String(length=32), nullable=False),
        sa.Column("name", sa.String(length=120), nullable=False),
        sa.Column("base_url", sa.String(length=512), nullable=False),
        sa.Column("project_or_table", sa.String(length=120), nullable=False),
        sa.Column(
            "default_issue_type",
            sa.String(length=80),
            nullable=False,
            server_default="Task",
        ),
        sa.Column(
            "is_enabled",
            sa.Boolean(),
            nullable=False,
            server_default=sa.text("true"),
        ),
        sa.Column(
            "two_way_sync_enabled",
            sa.Boolean(),
            nullable=False,
            server_default=sa.text("true"),
        ),
        sa.Column(
            "status_mapping",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
            server_default=sa.text("'{}'::jsonb"),
        ),
        sa.Column(
            "config",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
            server_default=sa.text("'{}'::jsonb"),
        ),
        sa.Column("credentials_encrypted", sa.Text(), nullable=True),
        sa.Column("webhook_secret_prefix", sa.String(length=16), nullable=True),
        sa.Column("created_by_user_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("updated_by_user_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("last_sync_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_error", sa.String(length=500), nullable=True),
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
        sa.PrimaryKeyConstraint("id", name="pk_tenant_integrations"),
        sa.ForeignKeyConstraint(
            ["tenant_id"],
            ["tenants.id"],
            name="fk_tenant_integrations_tenant",
            ondelete="CASCADE",
        ),
        sa.UniqueConstraint("tenant_id", "id", name="uq_tenant_integrations_tenant_id"),
        sa.UniqueConstraint(
            "tenant_id", "provider", name="uq_tenant_integrations_tenant_provider"
        ),
        sa.CheckConstraint(
            "provider IN ('jira', 'servicenow')",
            name="ck_tenant_integrations_provider_valid",
        ),
    )
    op.create_index("ix_tenant_integrations_tenant_id", "tenant_integrations", ["tenant_id"])
    _enable_tenant_rls("tenant_integrations")

    # 3. finding_tickets (linked Jira/ServiceNow issues for two-way sync)
    op.create_table(
        "finding_tickets",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("tenant_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("finding_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("integration_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("provider", sa.String(length=32), nullable=False),
        sa.Column("external_ticket_id", sa.String(length=128), nullable=False),
        sa.Column("external_ticket_key", sa.String(length=128), nullable=False),
        sa.Column("external_url", sa.String(length=512), nullable=True),
        sa.Column("external_status", sa.String(length=80), nullable=False),
        sa.Column("kavach_status", sa.String(length=32), nullable=False),
        sa.Column(
            "sync_direction",
            sa.String(length=16),
            nullable=False,
            server_default="outbound",
        ),
        sa.Column(
            "last_synced_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
        sa.Column("last_error", sa.String(length=500), nullable=True),
        sa.Column("created_by_user_id", postgresql.UUID(as_uuid=True), nullable=True),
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
        sa.PrimaryKeyConstraint("id", name="pk_finding_tickets"),
        sa.ForeignKeyConstraint(
            ["tenant_id"],
            ["tenants.id"],
            name="fk_finding_tickets_tenant",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "finding_id"],
            ["findings.tenant_id", "findings.id"],
            name="fk_finding_tickets_tenant_finding",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "integration_id"],
            ["tenant_integrations.tenant_id", "tenant_integrations.id"],
            name="fk_finding_tickets_tenant_integration",
            ondelete="CASCADE",
        ),
        sa.UniqueConstraint(
            "tenant_id",
            "finding_id",
            "provider",
            name="uq_finding_tickets_tenant_finding_provider",
        ),
        sa.UniqueConstraint(
            "tenant_id",
            "provider",
            "external_ticket_key",
            name="uq_finding_tickets_tenant_provider_key",
        ),
        sa.CheckConstraint(
            "provider IN ('jira', 'servicenow')",
            name="ck_finding_tickets_provider_valid",
        ),
    )
    op.create_index("ix_finding_tickets_tenant_finding", "finding_tickets", ["tenant_id", "finding_id"])
    op.create_index(
        "ix_finding_tickets_tenant_provider_key",
        "finding_tickets",
        ["tenant_id", "provider", "external_ticket_key"],
    )
    _enable_tenant_rls("finding_tickets")

    # 4. tenant_api_keys (automation API keys: hashed storage, scopes, expiry, revoke, last-used)
    op.create_table(
        "tenant_api_keys",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("tenant_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("name", sa.String(length=120), nullable=False),
        sa.Column("description", sa.String(length=300), nullable=True),
        sa.Column("key_prefix", sa.String(length=24), nullable=False),
        sa.Column("key_hash", sa.String(length=64), nullable=False),
        sa.Column("role", sa.String(length=32), nullable=False),
        sa.Column(
            "scopes",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
            server_default=sa.text("'[]'::jsonb"),
        ),
        sa.Column("created_by_user_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("revoked_by_user_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("last_used_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_used_ip", sa.String(length=64), nullable=True),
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
        sa.PrimaryKeyConstraint("id", name="pk_tenant_api_keys"),
        sa.ForeignKeyConstraint(
            ["tenant_id"],
            ["tenants.id"],
            name="fk_tenant_api_keys_tenant",
            ondelete="CASCADE",
        ),
        sa.UniqueConstraint("key_hash", name="uq_tenant_api_keys_hash"),
    )
    op.create_index("ix_tenant_api_keys_tenant_id", "tenant_api_keys", ["tenant_id"])
    op.create_index(
        "ix_tenant_api_keys_tenant_active",
        "tenant_api_keys",
        ["tenant_id", "revoked_at"],
    )
    _enable_tenant_rls("tenant_api_keys", allow_auth_lookup=True)

    # 5. outbound_webhooks (HMAC-signed webhook subscriptions)
    op.create_table(
        "outbound_webhooks",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("tenant_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("name", sa.String(length=120), nullable=False),
        sa.Column("target_url", sa.String(length=512), nullable=False),
        sa.Column(
            "events",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
            server_default=sa.text("'[]'::jsonb"),
        ),
        sa.Column("secret_encrypted", sa.Text(), nullable=False),
        sa.Column("secret_prefix", sa.String(length=16), nullable=False),
        sa.Column(
            "is_active",
            sa.Boolean(),
            nullable=False,
            server_default=sa.text("true"),
        ),
        sa.Column("max_retries", sa.Integer(), nullable=False, server_default="5"),
        sa.Column("timeout_seconds", sa.Integer(), nullable=False, server_default="5"),
        sa.Column("created_by_user_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("last_delivered_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_status_code", sa.Integer(), nullable=True),
        sa.Column("last_error", sa.String(length=500), nullable=True),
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
        sa.PrimaryKeyConstraint("id", name="pk_outbound_webhooks"),
        sa.ForeignKeyConstraint(
            ["tenant_id"],
            ["tenants.id"],
            name="fk_outbound_webhooks_tenant",
            ondelete="CASCADE",
        ),
        sa.UniqueConstraint("tenant_id", "id", name="uq_outbound_webhooks_tenant_id"),
        sa.CheckConstraint(
            "max_retries >= 0 AND max_retries <= 10 AND timeout_seconds >= 1 AND timeout_seconds <= 30",
            name="ck_outbound_webhooks_bounds",
        ),
    )
    op.create_index("ix_outbound_webhooks_tenant_id", "outbound_webhooks", ["tenant_id"])
    _enable_tenant_rls("outbound_webhooks")

    # 6. outbound_webhook_deliveries (exponential backoff retry log)
    op.create_table(
        "outbound_webhook_deliveries",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("tenant_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("webhook_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("event_type", sa.String(length=64), nullable=False),
        sa.Column("event_id", sa.String(length=64), nullable=False),
        sa.Column(
            "payload",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
            server_default=sa.text("'{}'::jsonb"),
        ),
        sa.Column(
            "status",
            sa.String(length=24),
            nullable=False,
            server_default="pending",
        ),
        sa.Column("attempt_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("max_attempts", sa.Integer(), nullable=False, server_default="5"),
        sa.Column(
            "next_attempt_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
        sa.Column("last_http_status", sa.Integer(), nullable=True),
        sa.Column("last_error", sa.String(length=500), nullable=True),
        sa.Column("delivered_at", sa.DateTime(timezone=True), nullable=True),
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
        sa.PrimaryKeyConstraint("id", name="pk_outbound_webhook_deliveries"),
        sa.ForeignKeyConstraint(
            ["tenant_id"],
            ["tenants.id"],
            name="fk_outbound_webhook_deliveries_tenant",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "webhook_id"],
            ["outbound_webhooks.tenant_id", "outbound_webhooks.id"],
            name="fk_outbound_webhook_deliveries_tenant_webhook",
            ondelete="CASCADE",
        ),
        sa.CheckConstraint(
            "status IN ('pending', 'retrying', 'delivered', 'dead_letter')",
            name="ck_outbound_webhook_deliveries_status_valid",
        ),
    )
    op.create_index(
        "ix_outbound_webhook_deliveries_tenant_webhook",
        "outbound_webhook_deliveries",
        ["tenant_id", "webhook_id", "created_at"],
    )
    op.create_index(
        "ix_outbound_webhook_deliveries_due",
        "outbound_webhook_deliveries",
        ["status", "next_attempt_at"],
    )
    _enable_tenant_rls("outbound_webhook_deliveries")

    op.execute(
        """
        DO $$
        BEGIN
            IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'kavach_app') THEN
                GRANT SELECT, INSERT, UPDATE, DELETE ON
                    tenant_integrations,
                    finding_tickets,
                    tenant_api_keys,
                    outbound_webhooks,
                    outbound_webhook_deliveries
                TO kavach_app;
            END IF;
        END $$;
        """
    )


def downgrade() -> None:
    for table_name in (
        "outbound_webhook_deliveries",
        "outbound_webhooks",
        "tenant_api_keys",
        "finding_tickets",
        "tenant_integrations",
    ):
        op.execute(f"DROP POLICY IF EXISTS p_{table_name}_tenant_isolation ON {table_name}")
        op.drop_table(table_name)

    op.drop_column("notification_preferences", "slack_dm_enabled")
    op.drop_column("notification_preferences", "slack_handle")
    op.drop_column("notification_preferences", "slack_enabled")
