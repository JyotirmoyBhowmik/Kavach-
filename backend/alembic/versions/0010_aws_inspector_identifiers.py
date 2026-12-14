"""Extend asset_identifiers.kind constraint for AWS Inspector2 identifiers.

Revision ID: 0010_aws_inspector_identifiers
Revises: 0009_connectors_and_canonical_model
Create Date: 2026-12-14 01:55:00+00:00
"""

from __future__ import annotations

from collections.abc import Sequence

from alembic import op

revision: str = "0010_aws_inspector_identifiers"
down_revision: str | None = "0009_connectors_and_canonical_model"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_NEW_KINDS = (
    "'hostname', 'ip', 'fqdn', 'mac', 'cloud_instance_id', "
    "'azure_resource_id', 'tenable_asset_uuid', 'crowdstrike_aid', 'agent_id', "
    "'container_image_digest', 'aws_resource_arn'"
)
_OLD_KINDS = (
    "'hostname', 'ip', 'fqdn', 'mac', 'cloud_instance_id', "
    "'azure_resource_id', 'tenable_asset_uuid', 'crowdstrike_aid', 'agent_id'"
)


def upgrade() -> None:
    op.drop_constraint(
        "ck_asset_identifiers_kind_valid",
        "asset_identifiers",
        type_="check",
    )
    op.create_check_constraint(
        "ck_asset_identifiers_kind_valid",
        "asset_identifiers",
        f"kind IN ({_NEW_KINDS})",
    )


def downgrade() -> None:
    op.drop_constraint(
        "ck_asset_identifiers_kind_valid",
        "asset_identifiers",
        type_="check",
    )
    op.create_check_constraint(
        "ck_asset_identifiers_kind_valid",
        "asset_identifiers",
        f"kind IN ({_OLD_KINDS})",
    )
