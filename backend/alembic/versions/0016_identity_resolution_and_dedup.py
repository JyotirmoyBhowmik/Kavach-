"""Identity resolution, cross-source finding deduplication, merge/split lineage, and tenant source priority.

Revision ID: 0016_identity_resolution_and_dedup
Revises: 0015_sync_scheduler
Create Date: 2026-12-14 08:40:00
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0016_identity_resolution_and_dedup"
down_revision = "0015_sync_scheduler"
branch_labels = None
depends_on = None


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
    # 1. Track merge target on soft-deleted merged assets
    op.add_column(
        "assets",
        sa.Column("merged_into_asset_id", postgresql.UUID(as_uuid=True), nullable=True),
    )
    op.create_index(
        "ix_assets_tenant_merged_into",
        "assets",
        ["tenant_id", "merged_into_asset_id"],
    )

    # 2. Enrich finding_sources with explicit verified fix timestamp & original asset provenance
    op.add_column(
        "finding_sources",
        sa.Column("verified_fix_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.add_column(
        "finding_sources",
        sa.Column("source_asset_id", postgresql.UUID(as_uuid=True), nullable=True),
    )

    # 3. Enrich findings with cross-source attribution & conflict metadata
    op.alter_column(
        "findings",
        "scanner",
        existing_type=sa.String(length=32),
        type_=sa.String(length=64),
        existing_nullable=False,
    )
    op.add_column(
        "findings",
        sa.Column("winning_source", sa.String(length=64), nullable=True),
    )
    op.add_column(
        "findings",
        sa.Column(
            "seen_sources",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
            server_default=sa.text("'[]'::jsonb"),
        ),
    )
    op.add_column(
        "findings",
        sa.Column(
            "has_source_conflict",
            sa.Boolean(),
            nullable=False,
            server_default=sa.text("false"),
        ),
    )
    op.add_column(
        "findings",
        sa.Column("conflict_summary", sa.Text(), nullable=True),
    )

    # Backfill seen_sources / winning_source and consolidate any existing multi-scanner duplicates
    op.execute(
        """
        WITH ranked AS (
            SELECT
                id,
                tenant_id,
                asset_id,
                vulnerability_id,
                FIRST_VALUE(id) OVER (
                    PARTITION BY tenant_id, asset_id, vulnerability_id
                    ORDER BY last_seen_at DESC, created_at ASC, id ASC
                ) AS canonical_id
            FROM findings
        )
        UPDATE finding_sources fs
        SET finding_id = r.canonical_id
        FROM ranked r
        WHERE fs.finding_id = r.id
          AND fs.tenant_id = r.tenant_id
          AND r.id <> r.canonical_id
        """
    )
    op.execute(
        """
        WITH ranked AS (
            SELECT
                id,
                ROW_NUMBER() OVER (
                    PARTITION BY tenant_id, asset_id, vulnerability_id
                    ORDER BY last_seen_at DESC, created_at ASC, id ASC
                ) AS rn
            FROM findings
        )
        DELETE FROM findings f
        USING ranked r
        WHERE f.id = r.id AND r.rn > 1
        """
    )
    op.execute(
        """
        UPDATE findings
        SET winning_source = COALESCE(winning_source, scanner),
            seen_sources = CASE
                WHEN jsonb_array_length(seen_sources) = 0 THEN jsonb_build_array(scanner)
                ELSE seen_sources
            END
        """
    )

    op.drop_constraint("uq_findings_tenant_dedup", "findings", type_="unique")
    op.create_unique_constraint(
        "uq_findings_tenant_asset_vuln",
        "findings",
        ["tenant_id", "asset_id", "vulnerability_id"],
    )
    op.create_index(
        "ix_findings_tenant_conflict",
        "findings",
        ["tenant_id", "has_source_conflict"],
    )

    # 4. Low-confidence asset match candidates (manual review queue)
    op.create_table(
        "asset_match_candidates",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True, nullable=False),
        sa.Column(
            "tenant_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("tenants.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("source_asset_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("target_asset_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("match_kind", sa.String(length=32), nullable=False),
        sa.Column("match_value", sa.String(length=512), nullable=False),
        sa.Column(
            "confidence_tier", sa.String(length=32), nullable=False, server_default="ip_only"
        ),
        sa.Column("confidence_score", sa.Integer(), nullable=False, server_default="35"),
        sa.Column("status", sa.String(length=24), nullable=False, server_default="pending"),
        sa.Column("reason", sa.Text(), nullable=False),
        sa.Column("detected_source", sa.String(length=64), nullable=False),
        sa.Column("resolved_by_user_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("resolved_at", sa.DateTime(timezone=True), nullable=True),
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
        sa.UniqueConstraint("tenant_id", "id", name="uq_asset_match_candidates_tenant_id"),
        sa.ForeignKeyConstraint(
            ["tenant_id", "source_asset_id"],
            ["assets.tenant_id", "assets.id"],
            name="fk_asset_match_candidates_source_asset",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "target_asset_id"],
            ["assets.tenant_id", "assets.id"],
            name="fk_asset_match_candidates_target_asset",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "resolved_by_user_id"],
            ["users.tenant_id", "users.id"],
            name="fk_asset_match_candidates_resolved_by",
        ),
        sa.CheckConstraint(
            "status IN ('pending', 'merged', 'dismissed')",
            name="ck_asset_match_candidates_status_valid",
        ),
        sa.CheckConstraint(
            "source_asset_id <> target_asset_id",
            name="ck_asset_match_candidates_distinct_assets",
        ),
    )
    op.create_index(
        "ix_asset_match_candidates_tenant_status",
        "asset_match_candidates",
        ["tenant_id", "status"],
    )
    op.create_index(
        "ix_asset_match_candidates_tenant_assets",
        "asset_match_candidates",
        ["tenant_id", "source_asset_id", "target_asset_id"],
    )
    _enable_tenant_rls("asset_match_candidates")

    # 5. Asset merge / split immutable lineage table
    op.create_table(
        "asset_merge_events",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True, nullable=False),
        sa.Column(
            "tenant_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("tenants.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("action", sa.String(length=16), nullable=False),
        sa.Column("primary_asset_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("secondary_asset_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column(
            "moved_identifiers",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
            server_default=sa.text("'[]'::jsonb"),
        ),
        sa.Column(
            "moved_finding_sources",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
            server_default=sa.text("'[]'::jsonb"),
        ),
        sa.Column("actor_user_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("reason", sa.Text(), nullable=True),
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
        sa.UniqueConstraint("tenant_id", "id", name="uq_asset_merge_events_tenant_id"),
        sa.ForeignKeyConstraint(
            ["tenant_id", "primary_asset_id"],
            ["assets.tenant_id", "assets.id"],
            name="fk_asset_merge_events_primary_asset",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "secondary_asset_id"],
            ["assets.tenant_id", "assets.id"],
            name="fk_asset_merge_events_secondary_asset",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "actor_user_id"],
            ["users.tenant_id", "users.id"],
            name="fk_asset_merge_events_actor",
        ),
        sa.CheckConstraint(
            "action IN ('merge', 'split')",
            name="ck_asset_merge_events_action_valid",
        ),
    )
    op.create_index(
        "ix_asset_merge_events_tenant_created",
        "asset_merge_events",
        ["tenant_id", "created_at"],
    )
    _enable_tenant_rls("asset_merge_events")

    # 6. Per-tenant configurable source priority table
    op.create_table(
        "tenant_source_priorities",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True, nullable=False),
        sa.Column(
            "tenant_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("tenants.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "source_order",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
            server_default=sa.text("'[]'::jsonb"),
        ),
        sa.Column("updated_by_user_id", postgresql.UUID(as_uuid=True), nullable=True),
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
        sa.UniqueConstraint("tenant_id", name="uq_tenant_source_priorities_tenant_id"),
        sa.ForeignKeyConstraint(
            ["tenant_id", "updated_by_user_id"],
            ["users.tenant_id", "users.id"],
            name="fk_tenant_source_priorities_updated_by",
        ),
    )
    op.create_index(
        "ix_tenant_source_priorities_tenant_id",
        "tenant_source_priorities",
        ["tenant_id"],
    )
    _enable_tenant_rls("tenant_source_priorities")


def downgrade() -> None:
    op.drop_table("tenant_source_priorities")
    op.drop_table("asset_merge_events")
    op.drop_table("asset_match_candidates")

    op.drop_index("ix_findings_tenant_conflict", table_name="findings")
    op.drop_constraint("uq_findings_tenant_asset_vuln", "findings", type_="unique")
    op.create_unique_constraint(
        "uq_findings_tenant_dedup",
        "findings",
        ["tenant_id", "asset_id", "vulnerability_id", "scanner"],
    )
    op.drop_column("findings", "conflict_summary")
    op.drop_column("findings", "has_source_conflict")
    op.drop_column("findings", "seen_sources")
    op.drop_column("findings", "winning_source")
    op.alter_column(
        "findings",
        "scanner",
        existing_type=sa.String(length=64),
        type_=sa.String(length=32),
        existing_nullable=False,
    )

    op.drop_column("finding_sources", "source_asset_id")
    op.drop_column("finding_sources", "verified_fix_at")

    op.drop_index("ix_assets_tenant_merged_into", table_name="assets")
    op.drop_column("assets", "merged_into_asset_id")
