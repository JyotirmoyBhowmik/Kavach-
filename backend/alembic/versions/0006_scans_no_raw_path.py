"""Allow scans.stored_path to be NULL for raw-file-free serverless ingestion.

Revision ID: 0006_scans_no_raw_path
Revises: 0005_user_onboarding_flags
Create Date: 2026-12-13 12:00:00+00:00
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0006_scans_no_raw_path"
down_revision: str | Sequence[str] | None = "0005_user_onboarding_flags"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.alter_column(
        "scans",
        "stored_path",
        existing_type=sa.String(length=512),
        nullable=True,
    )


def downgrade() -> None:
    op.execute(sa.text("UPDATE scans SET stored_path = '' WHERE stored_path IS NULL"))
    op.alter_column(
        "scans",
        "stored_path",
        existing_type=sa.String(length=512),
        nullable=False,
    )
