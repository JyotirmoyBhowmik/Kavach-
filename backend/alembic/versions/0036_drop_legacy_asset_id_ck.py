"""Drop legacy double-prefixed asset_identifiers check constraint from 0009.

Revision ID: 0036_drop_legacy_asset_id_ck
Revises: 0035_management_gaps_lifecycle
Create Date: 2026-12-29 12:05:00+00:00
"""

from __future__ import annotations

from collections.abc import Sequence

from alembic import op

revision: str = "0036_drop_legacy_asset_id_ck"
down_revision: str | None = "0035_management_gaps_lifecycle"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    # 0009 created the constraint with SQLAlchemy's naming convention prefix, producing
    # `ck_asset_identifiers_ck_asset_identifiers_kind_valid`. Later migrations (0010, 0011, 0023)
    # dropped `ck_asset_identifiers_kind_valid` without dropping the double-prefixed constraint,
    # causing agent enrollment (`machine_id_hash` / `bios_uuid`) to fail with CheckViolationError.
    op.execute(
        "ALTER TABLE asset_identifiers "
        "DROP CONSTRAINT IF EXISTS ck_asset_identifiers_ck_asset_identifiers_kind_valid;"
    )
    op.execute(
        "ALTER TABLE asset_identifiers "
        "DROP CONSTRAINT IF EXISTS ck_asset_identifiers_kind_valid;"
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


def downgrade() -> None:
    # Do not re-introduce the broken legacy double-prefixed constraint on downgrade.
    pass
