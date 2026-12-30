"""Findings remediation workflow, SLA policy, exceptions, attachments, and notifications.

Revision ID: 0018_findings_remediation_workflow
Revises: 0017_vulnerability_enrichment_and_risk_scoring
Create Date: 2026-12-14 14:30:00
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0018_findings_remediation_workflow"
down_revision = "0017_vulnerability_enrichment_and_risk_scoring"
branch_labels = None
depends_on = None

_OLD_FINDING_STATUSES = (
    "'open', 'in_progress', 'fixed', 'reopened', 'possibly_fixed', "
    "'stale', 'accepted_risk', 'false_positive'"
)
_NEW_FINDING_STATUSES = (
    "'open', 'assigned', 'in_progress', 'fixed', 'verified', 'reopened', "
    "'possibly_fixed', 'stale', 'risk_accepted', 'accepted_risk', 'false_positive'"
)


def _enable_tenant_rls(table_name: str) -> None:
    op.execute(f"ALTER TABLE {table_name} ENABLE ROW LEVEL SECURITY")
    op.execute(f"ALTER TABLE {table_name} FORCE ROW LEVEL SECURITY")
    op.execute(
        f"""
        CREATE POLICY tenant_isolation_{table_name} ON {table_name}
        USING (
            current_setting('app.bypass_rls', true) = 'true'
            OR tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid
        )
        WITH CHECK (
            current_setting('app.bypass_rls', true) = 'true'
            OR tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid
        )
        """
    )


def upgrade() -> None:
    # 1. Extend findings with remediation assignment, verification, SLA notification dedup, and workflow states
    op.add_column(
        "findings",
        sa.Column("assigned_to_user_id", postgresql.UUID(as_uuid=True), nullable=True),
    )
    op.add_column(
        "findings",
        sa.Column("assigned_to_group_id", postgresql.UUID(as_uuid=True), nullable=True),
    )
    op.add_column(
        "findings",
        sa.Column("assigned_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.add_column(
        "findings",
        sa.Column("assigned_by_user_id", postgresql.UUID(as_uuid=True), nullable=True),
    )
    op.add_column(
        "findings",
        sa.Column("fixed_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.add_column(
        "findings",
        sa.Column("verified_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.add_column(
        "findings",
        sa.Column("verified_by_user_id", postgresql.UUID(as_uuid=True), nullable=True),
    )
    op.add_column(
        "findings",
        sa.Column("sla_approaching_notified_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.add_column(
        "findings",
        sa.Column("sla_breached_notified_at", sa.DateTime(timezone=True), nullable=True),
    )

    op.execute(
        """
        ALTER TABLE findings
        ADD CONSTRAINT fk_findings_tenant_assignee_user
        FOREIGN KEY (tenant_id, assigned_to_user_id)
        REFERENCES users (tenant_id, id)
        ON DELETE SET NULL (assigned_to_user_id);
        """
    )
    op.execute(
        """
        ALTER TABLE findings
        ADD CONSTRAINT fk_findings_tenant_assignee_group
        FOREIGN KEY (tenant_id, assigned_to_group_id)
        REFERENCES groups (tenant_id, id)
        ON DELETE SET NULL (assigned_to_group_id);
        """
    )
    op.create_index(
        "ix_findings_tenant_assignee_user",
        "findings",
        ["tenant_id", "assigned_to_user_id"],
    )
    op.create_index(
        "ix_findings_tenant_assignee_group",
        "findings",
        ["tenant_id", "assigned_to_group_id"],
    )

    op.drop_constraint("ck_findings_status_valid", "findings", type_="check")
    op.create_check_constraint(
        "ck_findings_status_valid",
        "findings",
        f"status IN ({_NEW_FINDING_STATUSES})",
    )

    # 2. finding_comments
    op.create_table(
        "finding_comments",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("tenant_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("finding_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("author_user_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("author_email", sa.String(length=255), nullable=False),
        sa.Column("body", sa.Text(), nullable=False),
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
        sa.PrimaryKeyConstraint("id", name="pk_finding_comments"),
        sa.ForeignKeyConstraint(
            ["tenant_id"], ["tenants.id"], name="fk_finding_comments_tenant", ondelete="CASCADE"
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "finding_id"],
            ["findings.tenant_id", "findings.id"],
            name="fk_finding_comments_tenant_finding",
            ondelete="CASCADE",
        ),
    )
    op.execute(
        """
        ALTER TABLE finding_comments
        ADD CONSTRAINT fk_finding_comments_tenant_author
        FOREIGN KEY (tenant_id, author_user_id)
        REFERENCES users (tenant_id, id)
        ON DELETE SET NULL (author_user_id);
        """
    )
    op.create_index(
        "ix_finding_comments_tenant_finding",
        "finding_comments",
        ["tenant_id", "finding_id", "created_at"],
    )
    _enable_tenant_rls("finding_comments")

    # 3. finding_attachments
    op.create_table(
        "finding_attachments",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("tenant_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("finding_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("uploaded_by_user_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("uploaded_by_email", sa.String(length=255), nullable=False),
        sa.Column("filename", sa.String(length=255), nullable=False),
        sa.Column("content_type", sa.String(length=128), nullable=False),
        sa.Column("size_bytes", sa.Integer(), nullable=False),
        sa.Column("sha256", sa.String(length=64), nullable=False),
        sa.Column("content_bytes", sa.LargeBinary(), nullable=False),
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
        sa.PrimaryKeyConstraint("id", name="pk_finding_attachments"),
        sa.ForeignKeyConstraint(
            ["tenant_id"],
            ["tenants.id"],
            name="fk_finding_attachments_tenant",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "finding_id"],
            ["findings.tenant_id", "findings.id"],
            name="fk_finding_attachments_tenant_finding",
            ondelete="CASCADE",
        ),
        sa.CheckConstraint(
            "size_bytes > 0 AND size_bytes <= 4194304",
            name="ck_finding_attachments_size_bounds",
        ),
    )
    op.execute(
        """
        ALTER TABLE finding_attachments
        ADD CONSTRAINT fk_finding_attachments_tenant_uploader
        FOREIGN KEY (tenant_id, uploaded_by_user_id)
        REFERENCES users (tenant_id, id)
        ON DELETE SET NULL (uploaded_by_user_id);
        """
    )
    op.create_index(
        "ix_finding_attachments_tenant_finding",
        "finding_attachments",
        ["tenant_id", "finding_id", "created_at"],
    )
    _enable_tenant_rls("finding_attachments")

    # 4. finding_activities
    op.create_table(
        "finding_activities",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("tenant_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("finding_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("actor_user_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("actor_email", sa.String(length=255), nullable=True),
        sa.Column("event_type", sa.String(length=48), nullable=False),
        sa.Column("from_status", sa.String(length=32), nullable=True),
        sa.Column("to_status", sa.String(length=32), nullable=True),
        sa.Column("summary", sa.String(length=500), nullable=False),
        sa.Column(
            "details",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
            server_default=sa.text("'{}'::jsonb"),
        ),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
        sa.PrimaryKeyConstraint("id", name="pk_finding_activities"),
        sa.ForeignKeyConstraint(
            ["tenant_id"],
            ["tenants.id"],
            name="fk_finding_activities_tenant",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "finding_id"],
            ["findings.tenant_id", "findings.id"],
            name="fk_finding_activities_tenant_finding",
            ondelete="CASCADE",
        ),
    )
    op.create_index(
        "ix_finding_activities_tenant_finding",
        "finding_activities",
        ["tenant_id", "finding_id", "created_at"],
    )
    _enable_tenant_rls("finding_activities")

    # 5. finding_exceptions (4-eyes enforced at SQL check constraint level too)
    op.create_table(
        "finding_exceptions",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("tenant_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("finding_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("exception_type", sa.String(length=32), nullable=False),
        sa.Column("status", sa.String(length=24), nullable=False, server_default="pending"),
        sa.Column("reason", sa.Text(), nullable=False),
        sa.Column("requested_by_user_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("requested_by_email", sa.String(length=255), nullable=False),
        sa.Column("approved_by_user_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("approved_by_email", sa.String(length=255), nullable=True),
        sa.Column("decision_note", sa.Text(), nullable=True),
        sa.Column("decided_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expired_reopened_at", sa.DateTime(timezone=True), nullable=True),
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
        sa.PrimaryKeyConstraint("id", name="pk_finding_exceptions"),
        sa.ForeignKeyConstraint(
            ["tenant_id"],
            ["tenants.id"],
            name="fk_finding_exceptions_tenant",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "finding_id"],
            ["findings.tenant_id", "findings.id"],
            name="fk_finding_exceptions_tenant_finding",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "requested_by_user_id"],
            ["users.tenant_id", "users.id"],
            name="fk_finding_exceptions_tenant_requester",
            ondelete="CASCADE",
        ),
        sa.CheckConstraint(
            "exception_type IN ('risk_accepted', 'false_positive')",
            name="ck_finding_exceptions_type_valid",
        ),
        sa.CheckConstraint(
            "status IN ('pending', 'approved', 'rejected', 'expired', 'revoked')",
            name="ck_finding_exceptions_status_valid",
        ),
        sa.CheckConstraint(
            "approved_by_user_id IS NULL OR approved_by_user_id <> requested_by_user_id",
            name="ck_finding_exceptions_four_eyes",
        ),
    )
    op.execute(
        """
        ALTER TABLE finding_exceptions
        ADD CONSTRAINT fk_finding_exceptions_tenant_approver
        FOREIGN KEY (tenant_id, approved_by_user_id)
        REFERENCES users (tenant_id, id)
        ON DELETE SET NULL (approved_by_user_id);
        """
    )
    op.create_index(
        "ix_finding_exceptions_tenant_finding",
        "finding_exceptions",
        ["tenant_id", "finding_id", "created_at"],
    )
    op.create_index(
        "ix_finding_exceptions_tenant_status_exp",
        "finding_exceptions",
        ["tenant_id", "status", "expires_at"],
    )
    _enable_tenant_rls("finding_exceptions")

    # 6. tenant_sla_policies
    op.create_table(
        "tenant_sla_policies",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("tenant_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("critical_days", sa.Integer(), nullable=False, server_default="7"),
        sa.Column("high_days", sa.Integer(), nullable=False, server_default="30"),
        sa.Column("medium_days", sa.Integer(), nullable=False, server_default="90"),
        sa.Column("low_days", sa.Integer(), nullable=False, server_default="180"),
        sa.Column("info_days", sa.Integer(), nullable=False, server_default="365"),
        sa.Column("approaching_threshold_hours", sa.Integer(), nullable=False, server_default="48"),
        sa.Column(
            "kev_sla_override",
            sa.Boolean(),
            nullable=False,
            server_default=sa.text("true"),
        ),
        sa.Column("updated_by_user_id", postgresql.UUID(as_uuid=True), nullable=True),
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
        sa.PrimaryKeyConstraint("id", name="pk_tenant_sla_policies"),
        sa.ForeignKeyConstraint(
            ["tenant_id"],
            ["tenants.id"],
            name="fk_tenant_sla_policies_tenant",
            ondelete="CASCADE",
        ),
        sa.UniqueConstraint("tenant_id", name="uq_tenant_sla_policies_tenant"),
        sa.CheckConstraint(
            "critical_days >= 1 AND high_days >= 1 AND medium_days >= 1 "
            "AND low_days >= 1 AND info_days >= 1 AND approaching_threshold_hours >= 1",
            name="ck_tenant_sla_policies_positive_bounds",
        ),
    )
    op.create_index("ix_tenant_sla_policies_tenant", "tenant_sla_policies", ["tenant_id"])
    _enable_tenant_rls("tenant_sla_policies")

    # 7. finding_saved_filters
    op.create_table(
        "finding_saved_filters",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("tenant_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("owner_user_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("name", sa.String(length=80), nullable=False),
        sa.Column("is_shared", sa.Boolean(), nullable=False, server_default=sa.text("false")),
        sa.Column(
            "filters",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
            server_default=sa.text("'{}'::jsonb"),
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
        sa.PrimaryKeyConstraint("id", name="pk_finding_saved_filters"),
        sa.ForeignKeyConstraint(
            ["tenant_id"],
            ["tenants.id"],
            name="fk_finding_saved_filters_tenant",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "owner_user_id"],
            ["users.tenant_id", "users.id"],
            name="fk_finding_saved_filters_tenant_owner",
            ondelete="CASCADE",
        ),
        sa.UniqueConstraint(
            "tenant_id", "owner_user_id", "name", name="uq_finding_saved_filter_name"
        ),
    )
    op.create_index(
        "ix_finding_saved_filters_tenant_owner",
        "finding_saved_filters",
        ["tenant_id", "owner_user_id"],
    )
    _enable_tenant_rls("finding_saved_filters")

    # 8. in_app_notifications
    op.create_table(
        "in_app_notifications",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("tenant_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("user_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("finding_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("event_type", sa.String(length=48), nullable=False),
        sa.Column("title", sa.String(length=200), nullable=False),
        sa.Column("body", sa.Text(), nullable=False),
        sa.Column("severity", sa.String(length=16), nullable=False, server_default="info"),
        sa.Column("read_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "details",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
            server_default=sa.text("'{}'::jsonb"),
        ),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
        sa.PrimaryKeyConstraint("id", name="pk_in_app_notifications"),
        sa.ForeignKeyConstraint(
            ["tenant_id"],
            ["tenants.id"],
            name="fk_in_app_notifications_tenant",
            ondelete="CASCADE",
        ),
    )
    op.create_index(
        "ix_in_app_notifications_tenant_user_created",
        "in_app_notifications",
        ["tenant_id", "user_id", "created_at"],
    )
    op.create_index(
        "ix_in_app_notifications_tenant_finding",
        "in_app_notifications",
        ["tenant_id", "finding_id"],
    )
    _enable_tenant_rls("in_app_notifications")

    # 9. tenant_notification_channels
    op.create_table(
        "tenant_notification_channels",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("tenant_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("in_app_enabled", sa.Boolean(), nullable=False, server_default=sa.text("true")),
        sa.Column("email_enabled", sa.Boolean(), nullable=False, server_default=sa.text("true")),
        sa.Column("slack_enabled", sa.Boolean(), nullable=False, server_default=sa.text("false")),
        sa.Column("slack_webhook_encrypted", sa.Text(), nullable=True),
        sa.Column("slack_channel_label", sa.String(length=120), nullable=True),
        sa.Column(
            "notify_on_assignment",
            sa.Boolean(),
            nullable=False,
            server_default=sa.text("true"),
        ),
        sa.Column(
            "notify_on_sla_approaching",
            sa.Boolean(),
            nullable=False,
            server_default=sa.text("true"),
        ),
        sa.Column(
            "notify_on_sla_breach",
            sa.Boolean(),
            nullable=False,
            server_default=sa.text("true"),
        ),
        sa.Column(
            "notify_on_exception_expiry",
            sa.Boolean(),
            nullable=False,
            server_default=sa.text("true"),
        ),
        sa.Column("updated_by_user_id", postgresql.UUID(as_uuid=True), nullable=True),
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
        sa.PrimaryKeyConstraint("id", name="pk_tenant_notification_channels"),
        sa.ForeignKeyConstraint(
            ["tenant_id"],
            ["tenants.id"],
            name="fk_tenant_notification_channels_tenant",
            ondelete="CASCADE",
        ),
        sa.UniqueConstraint("tenant_id", name="uq_tenant_notification_channels_tenant"),
    )
    op.create_index(
        "ix_tenant_notification_channels_tenant",
        "tenant_notification_channels",
        ["tenant_id"],
    )
    _enable_tenant_rls("tenant_notification_channels")

    # 10. notification_delivery_logs
    op.create_table(
        "notification_delivery_logs",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("tenant_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("finding_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("channel", sa.String(length=24), nullable=False),
        sa.Column("event_type", sa.String(length=48), nullable=False),
        sa.Column("recipient", sa.String(length=255), nullable=False),
        sa.Column("status", sa.String(length=24), nullable=False),
        sa.Column("error_message", sa.String(length=500), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
        sa.PrimaryKeyConstraint("id", name="pk_notification_delivery_logs"),
        sa.ForeignKeyConstraint(
            ["tenant_id"],
            ["tenants.id"],
            name="fk_notification_delivery_logs_tenant",
            ondelete="CASCADE",
        ),
    )
    op.create_index(
        "ix_notification_delivery_logs_tenant_created",
        "notification_delivery_logs",
        ["tenant_id", "created_at"],
    )
    _enable_tenant_rls("notification_delivery_logs")


def downgrade() -> None:
    for table_name in (
        "notification_delivery_logs",
        "tenant_notification_channels",
        "in_app_notifications",
        "finding_saved_filters",
        "tenant_sla_policies",
        "finding_exceptions",
        "finding_activities",
        "finding_attachments",
        "finding_comments",
    ):
        op.execute(f"DROP POLICY IF EXISTS tenant_isolation_{table_name} ON {table_name}")
        op.drop_table(table_name)

    op.drop_constraint("ck_findings_status_valid", "findings", type_="check")
    op.create_check_constraint(
        "ck_findings_status_valid",
        "findings",
        f"status IN ({_OLD_FINDING_STATUSES})",
    )
    op.drop_index("ix_findings_tenant_assignee_group", table_name="findings")
    op.drop_index("ix_findings_tenant_assignee_user", table_name="findings")
    op.drop_constraint("fk_findings_tenant_assignee_group", "findings", type_="foreignkey")
    op.drop_constraint("fk_findings_tenant_assignee_user", "findings", type_="foreignkey")
    for col in (
        "sla_breached_notified_at",
        "sla_approaching_notified_at",
        "verified_by_user_id",
        "verified_at",
        "fixed_at",
        "assigned_by_user_id",
        "assigned_at",
        "assigned_to_group_id",
        "assigned_to_user_id",
    ):
        op.drop_column("findings", col)
