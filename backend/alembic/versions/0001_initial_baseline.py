"""Initial baseline revision for Kavach.

Revision ID: 0001_initial_baseline
Revises:
Create Date: 2026-12-13 00:00:00+00:00
"""

from __future__ import annotations

from collections.abc import Sequence

# revision identifiers, used by Alembic.
revision: str = "0001_initial_baseline"
down_revision: str | Sequence[str] | None = None
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    """Establish the initial Alembic revision anchor."""
    pass


def downgrade() -> None:
    """Revert the initial Alembic revision anchor."""
    pass
