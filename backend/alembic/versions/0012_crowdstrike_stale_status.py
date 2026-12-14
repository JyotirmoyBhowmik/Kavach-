"""Add stale status to findings and finding_sources for expired offline-host findings.

Revision ID: 0012_crowdstrike_stale_status
Revises: 0011_defender_identifiers
Create Date: 2026-12-14 05:10:00+00:00
"""

from __future__ import annotations

from collections.abc import Sequence

from alembic import op

revision: str = "0012_crowdstrike_stale_status"
down_revision: str | None = "0011_defender_identifiers"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_NEW_FINDING_STATUSES = (
    "'open', 'in_progress', 'fixed', 'reopened', 'possibly_fixed', "
    "'stale', 'accepted_risk', 'false_positive'"
)
_OLD_FINDING_STATUSES = (
    "'open', 'in_progress', 'fixed', 'reopened', 'possibly_fixed', "
    "'accepted_risk', 'false_positive'"
)

_NEW_SOURCE_STATES = "'open', 'fixed', 'reopened', 'suppressed', 'closed', 'stale'"
_OLD_SOURCE_STATES = "'open', 'fixed', 'reopened', 'suppressed', 'closed'"


def upgrade() -> None:
    op.drop_constraint("ck_findings_status_valid", "findings", type_="check")
    op.create_check_constraint(
        "ck_findings_status_valid",
        "findings",
        f"status IN ({_NEW_FINDING_STATUSES})",
    )

    op.drop_constraint("ck_finding_sources_state_valid", "finding_sources", type_="check")
    op.create_check_constraint(
        "ck_finding_sources_state_valid",
        "finding_sources",
        f"state IN ({_NEW_SOURCE_STATES})",
    )


def downgrade() -> None:
    op.drop_constraint("ck_finding_sources_state_valid", "finding_sources", type_="check")
    op.create_check_constraint(
        "ck_finding_sources_state_valid",
        "finding_sources",
        f"state IN ({_OLD_SOURCE_STATES})",
    )

    op.drop_constraint("ck_findings_status_valid", "findings", type_="check")
    op.create_check_constraint(
        "ck_findings_status_valid",
        "findings",
        f"status IN ({_OLD_FINDING_STATUSES})",
    )
