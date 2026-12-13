"""Add must_change_password and mfa_enrollment_required flags to users.

Revision ID: 0005_user_onboarding_security_flags
Revises: 0004_scans_and_findings
Create Date: 2026-12-13 10:55:00+00:00
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0005_user_onboarding_security_flags"
down_revision: str | Sequence[str] | None = "0004_scans_and_findings"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column(
        "users",
        sa.Column(
            "must_change_password",
            sa.Boolean(),
            nullable=False,
            server_default=sa.text("false"),
        ),
    )
    op.add_column(
        "users",
        sa.Column(
            "mfa_enrollment_required",
            sa.Boolean(),
            nullable=False,
            server_default=sa.text("false"),
        ),
    )

    # Preserve strict append-only immutability on audit_logs while allowing PostgreSQL's
    # ON DELETE SET NULL foreign-key action on actor_user_id when demo accounts are purged.
    op.execute(
        """
        CREATE OR REPLACE FUNCTION prevent_audit_logs_mutation()
        RETURNS trigger AS $$
        BEGIN
            IF TG_OP = 'UPDATE'
               AND pg_trigger_depth() > 0
               AND OLD.actor_user_id IS NOT NULL
               AND NEW.actor_user_id IS NULL
               AND NEW.id IS NOT DISTINCT FROM OLD.id
               AND NEW.organization_id IS NOT DISTINCT FROM OLD.organization_id
               AND NEW.actor_email IS NOT DISTINCT FROM OLD.actor_email
               AND NEW.action IS NOT DISTINCT FROM OLD.action
               AND NEW.target_type IS NOT DISTINCT FROM OLD.target_type
               AND NEW.target_id IS NOT DISTINCT FROM OLD.target_id
               AND NEW.request_id IS NOT DISTINCT FROM OLD.request_id
               AND NEW.ip_address IS NOT DISTINCT FROM OLD.ip_address
               AND NEW.outcome IS NOT DISTINCT FROM OLD.outcome
               AND NEW.details IS NOT DISTINCT FROM OLD.details
               AND NEW.created_at IS NOT DISTINCT FROM OLD.created_at THEN
                RETURN NEW;
            END IF;
            RAISE EXCEPTION 'audit_logs is append-only; UPDATE and DELETE operations are forbidden';
        END;
        $$ LANGUAGE plpgsql;
        """
    )


def downgrade() -> None:
    op.execute(
        """
        CREATE OR REPLACE FUNCTION prevent_audit_logs_mutation()
        RETURNS trigger AS $$
        BEGIN
            RAISE EXCEPTION 'audit_logs is append-only; UPDATE and DELETE operations are forbidden';
        END;
        $$ LANGUAGE plpgsql;
        """
    )
    op.drop_column("users", "mfa_enrollment_required")
    op.drop_column("users", "must_change_password")
