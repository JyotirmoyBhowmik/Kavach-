"""Retrofit full multi-tenancy (Tenant -> Domain -> Group), composite tenant FKs, and PostgreSQL RLS.

Revision ID: 0007_multi_tenancy_rls
Revises: 0006_scans_no_raw_path
Create Date: 2026-12-13
"""

from __future__ import annotations

import uuid

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision = "0007_multi_tenancy_rls"
down_revision = "0006_scans_no_raw_path"
branch_labels = None
depends_on = None

DEFAULT_TENANT_ID = uuid.UUID("00000000-0000-4000-8000-000000000001")
DEFAULT_DOMAIN_ID = uuid.UUID("00000000-0000-4000-8000-000000000002")

STRICT_RLS_TABLES: tuple[str, ...] = (
    "domains",
    "groups",
    "assets",
    "vulnerabilities",
    "scans",
    "findings",
)

AUTH_LOOKUP_RLS_TABLES: tuple[str, ...] = (
    "users",
    "domain_memberships",
    "group_memberships",
    "mfa_recovery_codes",
    "refresh_tokens",
    "tenant_invites",
    "audit_logs",
)

ALL_RLS_TABLES: tuple[str, ...] = STRICT_RLS_TABLES + AUTH_LOOKUP_RLS_TABLES


def _drop_all_fks_on_table(table_name: str) -> None:
    """Drop all existing foreign key constraints on a table idempotently before replacing with composite FKs."""
    op.execute(
        f"""
        DO $$
        DECLARE
            r RECORD;
        BEGIN
            FOR r IN
                SELECT conname
                FROM pg_constraint
                WHERE conrelid = '{table_name}'::regclass
                  AND contype = 'f'
            LOOP
                EXECUTE format('ALTER TABLE %I DROP CONSTRAINT IF EXISTS %I', '{table_name}', r.conname);
            END LOOP;
        END $$;
        """
    )


def upgrade() -> None:
    # ------------------------------------------------------------------
    # 1. Roles: add platform_admin and tenant_admin; migrate legacy 'admin' -> 'tenant_admin'
    # ------------------------------------------------------------------
    op.execute(
        """
        INSERT INTO roles (id, name, description, is_read_only, created_at, updated_at)
        VALUES
            (gen_random_uuid(), 'platform_admin', 'Platform administrator above tenants (provisioning & invites)', false, now(), now()),
            (gen_random_uuid(), 'tenant_admin', 'Full tenant administrator within a single tenant', false, now(), now())
        ON CONFLICT (name) DO NOTHING;
        """
    )
    op.execute(
        """
        UPDATE users
        SET role_id = (SELECT id FROM roles WHERE name = 'tenant_admin')
        WHERE role_id IN (SELECT id FROM roles WHERE name = 'admin');
        """
    )
    op.execute("DELETE FROM roles WHERE name = 'admin';")

    # ------------------------------------------------------------------
    # 2. Rename organizations -> tenants, add settings JSONB, ensure default tenant exists
    # ------------------------------------------------------------------
    op.rename_table("organizations", "tenants")
    op.add_column(
        "tenants",
        sa.Column(
            "settings",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
            server_default=sa.text("'{}'::jsonb"),
        ),
    )
    op.execute(
        f"""
        INSERT INTO tenants (id, name, slug, is_active, settings, created_at, updated_at)
        VALUES (
            '{DEFAULT_TENANT_ID}'::uuid,
            'Default Tenant',
            'default',
            true,
            '{{"mfa_required_for_admins": true}}'::jsonb,
            now(),
            now()
        )
        ON CONFLICT (slug) DO NOTHING;
        """
    )

    # ------------------------------------------------------------------
    # 3. Create domains table and backfill a default domain for every tenant
    # ------------------------------------------------------------------
    op.create_table(
        "domains",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True, nullable=False),
        sa.Column("tenant_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("name", sa.String(length=160), nullable=False),
        sa.Column("slug", sa.String(length=80), nullable=False),
        sa.Column("description", sa.String(length=400), nullable=True),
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
            ["tenant_id"], ["tenants.id"], name="fk_domains_tenant", ondelete="CASCADE"
        ),
        sa.UniqueConstraint("tenant_id", "id", name="uq_domains_tenant_id"),
        sa.UniqueConstraint("tenant_id", "slug", name="uq_domains_tenant_slug"),
    )
    op.create_index("ix_domains_tenant_id", "domains", ["tenant_id"])

    op.execute(
        f"""
        INSERT INTO domains (id, tenant_id, name, slug, description, created_at, updated_at)
        SELECT
            CASE WHEN t.slug = 'default' THEN '{DEFAULT_DOMAIN_ID}'::uuid ELSE gen_random_uuid() END,
            t.id,
            'Default Domain',
            'default',
            'Auto-backfilled default business unit domain',
            now(),
            now()
        FROM tenants t
        WHERE NOT EXISTS (
            SELECT 1 FROM domains d WHERE d.tenant_id = t.id AND d.slug = 'default'
        );
        """
    )

    # ------------------------------------------------------------------
    # 4. Rename teams -> groups, backfill domain_id, add composite tenant constraints
    # ------------------------------------------------------------------
    _drop_all_fks_on_table("teams")
    op.execute("ALTER TABLE teams DROP CONSTRAINT IF EXISTS uq_teams_org_slug;")
    op.execute("DROP INDEX IF EXISTS ix_teams_org_id;")
    op.rename_table("teams", "groups")
    op.alter_column("groups", "organization_id", new_column_name="tenant_id")
    op.add_column("groups", sa.Column("domain_id", postgresql.UUID(as_uuid=True), nullable=True))
    op.execute(
        """
        UPDATE groups g
        SET domain_id = d.id
        FROM domains d
        WHERE d.tenant_id = g.tenant_id AND d.slug = 'default' AND g.domain_id IS NULL;
        """
    )
    op.alter_column("groups", "domain_id", nullable=False)
    op.create_unique_constraint("uq_groups_tenant_id", "groups", ["tenant_id", "id"])
    op.create_unique_constraint("uq_groups_tenant_slug", "groups", ["tenant_id", "slug"])
    op.create_foreign_key(
        "fk_groups_tenant", "groups", "tenants", ["tenant_id"], ["id"], ondelete="CASCADE"
    )
    op.create_foreign_key(
        "fk_groups_tenant_domain",
        "groups",
        "domains",
        ["tenant_id", "domain_id"],
        ["tenant_id", "id"],
        ondelete="RESTRICT",
    )
    op.create_index("ix_groups_tenant_id", "groups", ["tenant_id"])
    op.create_index("ix_groups_tenant_domain", "groups", ["tenant_id", "domain_id"])

    # ------------------------------------------------------------------
    # 5. Users: organization_id -> tenant_id, tenant-scoped unique constraints
    # ------------------------------------------------------------------
    _drop_all_fks_on_table("users")
    op.execute("ALTER TABLE users DROP CONSTRAINT IF EXISTS uq_users_org_email;")
    op.execute("ALTER TABLE users DROP CONSTRAINT IF EXISTS uq_users_provider_subject;")
    op.execute("DROP INDEX IF EXISTS ix_users_org_role;")
    op.alter_column("users", "organization_id", new_column_name="tenant_id")
    op.create_unique_constraint("uq_users_tenant_id", "users", ["tenant_id", "id"])
    op.create_unique_constraint("uq_users_tenant_email", "users", ["tenant_id", "email"])
    op.create_unique_constraint(
        "uq_users_tenant_provider_subject",
        "users",
        ["tenant_id", "auth_provider", "external_subject"],
    )
    op.create_foreign_key(
        "fk_users_tenant", "users", "tenants", ["tenant_id"], ["id"], ondelete="CASCADE"
    )
    op.create_foreign_key(
        "fk_users_role", "users", "roles", ["role_id"], ["id"], ondelete="RESTRICT"
    )
    op.create_index("ix_users_tenant_id", "users", ["tenant_id"])
    op.create_index("ix_users_tenant_role", "users", ["tenant_id", "role_id"])

    # ------------------------------------------------------------------
    # 6. Create domain_memberships (many-to-many with role per membership)
    # ------------------------------------------------------------------
    op.create_table(
        "domain_memberships",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True, nullable=False),
        sa.Column("tenant_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("domain_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("user_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column(
            "role",
            sa.String(length=32),
            nullable=False,
            server_default=sa.text("'remediator'"),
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
            ["tenant_id"], ["tenants.id"], name="fk_domain_memberships_tenant", ondelete="CASCADE"
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "domain_id"],
            ["domains.tenant_id", "domains.id"],
            name="fk_domain_memberships_tenant_domain",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "user_id"],
            ["users.tenant_id", "users.id"],
            name="fk_domain_memberships_tenant_user",
            ondelete="CASCADE",
        ),
        sa.UniqueConstraint(
            "tenant_id", "domain_id", "user_id", name="uq_domain_memberships_tenant_domain_user"
        ),
    )
    op.create_index("ix_domain_memberships_tenant_id", "domain_memberships", ["tenant_id"])
    op.create_index("ix_domain_memberships_user_id", "domain_memberships", ["tenant_id", "user_id"])

    # ------------------------------------------------------------------
    # 7. Rename team_memberships -> group_memberships, add role column & composite FKs
    # ------------------------------------------------------------------
    _drop_all_fks_on_table("team_memberships")
    op.execute(
        "ALTER TABLE team_memberships DROP CONSTRAINT IF EXISTS uq_team_memberships_team_user;"
    )
    op.execute("DROP INDEX IF EXISTS ix_team_memberships_user_id;")
    op.rename_table("team_memberships", "group_memberships")
    op.alter_column("group_memberships", "organization_id", new_column_name="tenant_id")
    op.alter_column("group_memberships", "team_id", new_column_name="group_id")
    op.add_column(
        "group_memberships",
        sa.Column(
            "role",
            sa.String(length=32),
            nullable=False,
            server_default=sa.text("'remediator'"),
        ),
    )
    op.execute(
        """
        UPDATE group_memberships gm
        SET role = r.name
        FROM users u
        JOIN roles r ON r.id = u.role_id
        WHERE gm.user_id = u.id AND gm.tenant_id = u.tenant_id;
        """
    )
    op.create_unique_constraint(
        "uq_group_memberships_tenant_group_user",
        "group_memberships",
        ["tenant_id", "group_id", "user_id"],
    )
    op.create_foreign_key(
        "fk_group_memberships_tenant",
        "group_memberships",
        "tenants",
        ["tenant_id"],
        ["id"],
        ondelete="CASCADE",
    )
    op.create_foreign_key(
        "fk_group_memberships_tenant_group",
        "group_memberships",
        "groups",
        ["tenant_id", "group_id"],
        ["tenant_id", "id"],
        ondelete="CASCADE",
    )
    op.create_foreign_key(
        "fk_group_memberships_tenant_user",
        "group_memberships",
        "users",
        ["tenant_id", "user_id"],
        ["tenant_id", "id"],
        ondelete="CASCADE",
    )
    op.create_index("ix_group_memberships_tenant_id", "group_memberships", ["tenant_id"])
    op.create_index("ix_group_memberships_user_id", "group_memberships", ["tenant_id", "user_id"])

    # ------------------------------------------------------------------
    # 8. mfa_recovery_codes: add & backfill tenant_id + composite FK
    # ------------------------------------------------------------------
    _drop_all_fks_on_table("mfa_recovery_codes")
    op.execute("DROP INDEX IF EXISTS ix_mfa_recovery_codes_user_id;")
    op.add_column(
        "mfa_recovery_codes",
        sa.Column("tenant_id", postgresql.UUID(as_uuid=True), nullable=True),
    )
    op.execute(
        """
        UPDATE mfa_recovery_codes m
        SET tenant_id = u.tenant_id
        FROM users u
        WHERE m.user_id = u.id AND m.tenant_id IS NULL;
        """
    )
    op.execute(
        f"""
        UPDATE mfa_recovery_codes
        SET tenant_id = (SELECT id FROM tenants WHERE slug = 'default' LIMIT 1)
        WHERE tenant_id IS NULL;
        """
    )
    op.alter_column("mfa_recovery_codes", "tenant_id", nullable=False)
    op.create_foreign_key(
        "fk_mfa_recovery_codes_tenant",
        "mfa_recovery_codes",
        "tenants",
        ["tenant_id"],
        ["id"],
        ondelete="CASCADE",
    )
    op.create_foreign_key(
        "fk_mfa_recovery_codes_tenant_user",
        "mfa_recovery_codes",
        "users",
        ["tenant_id", "user_id"],
        ["tenant_id", "id"],
        ondelete="CASCADE",
    )
    op.create_index("ix_mfa_recovery_codes_tenant_id", "mfa_recovery_codes", ["tenant_id"])
    op.create_index(
        "ix_mfa_recovery_codes_tenant_user", "mfa_recovery_codes", ["tenant_id", "user_id"]
    )

    # ------------------------------------------------------------------
    # 9. refresh_tokens: organization_id -> tenant_id + composite FK + tenant-scoped unique
    # ------------------------------------------------------------------
    _drop_all_fks_on_table("refresh_tokens")
    op.execute(
        "ALTER TABLE refresh_tokens DROP CONSTRAINT IF EXISTS refresh_tokens_token_hash_key;"
    )
    op.execute("DROP INDEX IF EXISTS ix_refresh_tokens_family_id;")
    op.execute("DROP INDEX IF EXISTS ix_refresh_tokens_user_active;")
    op.alter_column("refresh_tokens", "organization_id", new_column_name="tenant_id")
    op.create_unique_constraint(
        "uq_refresh_tokens_tenant_hash", "refresh_tokens", ["tenant_id", "token_hash"]
    )
    op.create_foreign_key(
        "fk_refresh_tokens_tenant",
        "refresh_tokens",
        "tenants",
        ["tenant_id"],
        ["id"],
        ondelete="CASCADE",
    )
    op.create_foreign_key(
        "fk_refresh_tokens_tenant_user",
        "refresh_tokens",
        "users",
        ["tenant_id", "user_id"],
        ["tenant_id", "id"],
        ondelete="CASCADE",
    )
    op.create_index("ix_refresh_tokens_tenant_id", "refresh_tokens", ["tenant_id"])
    op.create_index("ix_refresh_tokens_family_id", "refresh_tokens", ["tenant_id", "family_id"])
    op.create_index(
        "ix_refresh_tokens_user_active", "refresh_tokens", ["tenant_id", "user_id", "revoked_at"]
    )

    # ------------------------------------------------------------------
    # 10. audit_logs: backfill NULL tenant_id while temporarily pausing append-only trigger
    # ------------------------------------------------------------------
    op.execute("ALTER TABLE audit_logs DISABLE TRIGGER trg_audit_logs_append_only;")
    _drop_all_fks_on_table("audit_logs")
    op.execute("DROP INDEX IF EXISTS ix_audit_logs_org_created;")
    op.execute("DROP INDEX IF EXISTS ix_audit_logs_action;")
    op.alter_column("audit_logs", "organization_id", new_column_name="tenant_id")
    op.execute(
        """
        UPDATE audit_logs a
        SET tenant_id = u.tenant_id
        FROM users u
        WHERE a.tenant_id IS NULL AND a.actor_user_id = u.id;
        """
    )
    op.execute(
        """
        UPDATE audit_logs
        SET tenant_id = (SELECT id FROM tenants WHERE slug = 'default' LIMIT 1)
        WHERE tenant_id IS NULL;
        """
    )
    op.alter_column("audit_logs", "tenant_id", nullable=False)
    op.create_foreign_key(
        "fk_audit_logs_tenant",
        "audit_logs",
        "tenants",
        ["tenant_id"],
        ["id"],
        ondelete="RESTRICT",
    )
    # PostgreSQL 15+ column-specific SET NULL preserves tenant_id if an actor user is deleted
    op.execute(
        """
        ALTER TABLE audit_logs
        ADD CONSTRAINT fk_audit_logs_tenant_actor
        FOREIGN KEY (tenant_id, actor_user_id)
        REFERENCES users (tenant_id, id)
        ON DELETE SET NULL (actor_user_id);
        """
    )
    op.create_index("ix_audit_logs_tenant_id", "audit_logs", ["tenant_id"])
    op.create_index("ix_audit_logs_tenant_created", "audit_logs", ["tenant_id", "created_at"])
    op.create_index("ix_audit_logs_action", "audit_logs", ["tenant_id", "action"])
    op.execute(
        """
        CREATE OR REPLACE FUNCTION prevent_audit_logs_mutation()
        RETURNS trigger AS $$
        BEGIN
            RAISE EXCEPTION 'audit_logs is append-only; UPDATE and DELETE are prohibited for tenant %', OLD.tenant_id;
        END;
        $$ LANGUAGE plpgsql;
        """
    )
    op.execute("ALTER TABLE audit_logs ENABLE TRIGGER trg_audit_logs_append_only;")

    # ------------------------------------------------------------------
    # 11. assets: tenant_id + owner_group_id + composite FK to groups
    # ------------------------------------------------------------------
    _drop_all_fks_on_table("assets")
    op.execute("DROP INDEX IF EXISTS ix_assets_org_active;")
    op.execute("DROP INDEX IF EXISTS ix_assets_org_team;")
    op.execute("DROP INDEX IF EXISTS ix_assets_org_env_crit;")
    op.execute("DROP INDEX IF EXISTS ux_assets_org_active_name;")
    op.alter_column("assets", "organization_id", new_column_name="tenant_id")
    op.alter_column("assets", "owner_team_id", new_column_name="owner_group_id")
    op.create_unique_constraint("uq_assets_tenant_id", "assets", ["tenant_id", "id"])
    op.create_foreign_key(
        "fk_assets_tenant", "assets", "tenants", ["tenant_id"], ["id"], ondelete="CASCADE"
    )
    op.create_foreign_key(
        "fk_assets_tenant_group",
        "assets",
        "groups",
        ["tenant_id", "owner_group_id"],
        ["tenant_id", "id"],
        ondelete="RESTRICT",
    )
    op.create_index("ix_assets_tenant_id", "assets", ["tenant_id"])
    op.create_index("ix_assets_tenant_active", "assets", ["tenant_id", "deleted_at"])
    op.create_index("ix_assets_tenant_group", "assets", ["tenant_id", "owner_group_id"])
    op.create_index(
        "ix_assets_tenant_env_crit", "assets", ["tenant_id", "environment", "criticality"]
    )
    op.execute(
        """
        CREATE UNIQUE INDEX ux_assets_tenant_active_name
        ON assets (tenant_id, name)
        WHERE deleted_at IS NULL;
        """
    )

    # ------------------------------------------------------------------
    # 12. vulnerabilities: tenant_id + composite unique key
    # ------------------------------------------------------------------
    _drop_all_fks_on_table("vulnerabilities")
    op.execute(
        "ALTER TABLE vulnerabilities DROP CONSTRAINT IF EXISTS uq_vulnerabilities_org_external;"
    )
    op.execute("DROP INDEX IF EXISTS ix_vulnerabilities_org_severity;")
    op.alter_column("vulnerabilities", "organization_id", new_column_name="tenant_id")
    op.create_unique_constraint(
        "uq_vulnerabilities_tenant_id", "vulnerabilities", ["tenant_id", "id"]
    )
    op.create_unique_constraint(
        "uq_vulnerabilities_tenant_external", "vulnerabilities", ["tenant_id", "external_id"]
    )
    op.create_foreign_key(
        "fk_vulnerabilities_tenant",
        "vulnerabilities",
        "tenants",
        ["tenant_id"],
        ["id"],
        ondelete="CASCADE",
    )
    op.create_index("ix_vulnerabilities_tenant_id", "vulnerabilities", ["tenant_id"])
    op.create_index(
        "ix_vulnerabilities_tenant_severity", "vulnerabilities", ["tenant_id", "severity"]
    )

    # ------------------------------------------------------------------
    # 13. scans: tenant_id + owner_group_id + composite FKs
    # ------------------------------------------------------------------
    _drop_all_fks_on_table("scans")
    op.execute("DROP INDEX IF EXISTS ix_scans_org_created;")
    op.execute("DROP INDEX IF EXISTS ix_scans_org_team;")
    op.execute("DROP INDEX IF EXISTS ix_scans_org_status;")
    op.alter_column("scans", "organization_id", new_column_name="tenant_id")
    op.alter_column("scans", "owner_team_id", new_column_name="owner_group_id")
    op.create_unique_constraint("uq_scans_tenant_id", "scans", ["tenant_id", "id"])
    op.create_foreign_key(
        "fk_scans_tenant", "scans", "tenants", ["tenant_id"], ["id"], ondelete="CASCADE"
    )
    op.create_foreign_key(
        "fk_scans_tenant_group",
        "scans",
        "groups",
        ["tenant_id", "owner_group_id"],
        ["tenant_id", "id"],
        ondelete="RESTRICT",
    )
    op.execute(
        """
        ALTER TABLE scans
        ADD CONSTRAINT fk_scans_tenant_uploader
        FOREIGN KEY (tenant_id, uploaded_by_user_id)
        REFERENCES users (tenant_id, id)
        ON DELETE SET NULL (uploaded_by_user_id);
        """
    )
    op.create_index("ix_scans_tenant_id", "scans", ["tenant_id"])
    op.create_index("ix_scans_tenant_created", "scans", ["tenant_id", "created_at"])
    op.create_index("ix_scans_tenant_group", "scans", ["tenant_id", "owner_group_id"])
    op.create_index("ix_scans_tenant_status", "scans", ["tenant_id", "status"])

    # ------------------------------------------------------------------
    # 14. findings: tenant_id + tenant-scoped dedup + composite FKs
    # ------------------------------------------------------------------
    _drop_all_fks_on_table("findings")
    op.execute("ALTER TABLE findings DROP CONSTRAINT IF EXISTS uq_findings_dedup;")
    op.execute("DROP INDEX IF EXISTS ix_findings_org_status_sev;")
    op.execute("DROP INDEX IF EXISTS ix_findings_asset_scanner;")
    op.execute("DROP INDEX IF EXISTS ix_findings_last_scan;")
    op.alter_column("findings", "organization_id", new_column_name="tenant_id")
    op.create_unique_constraint(
        "uq_findings_tenant_dedup",
        "findings",
        ["tenant_id", "asset_id", "vulnerability_id", "scanner"],
    )
    op.create_foreign_key(
        "fk_findings_tenant", "findings", "tenants", ["tenant_id"], ["id"], ondelete="CASCADE"
    )
    op.create_foreign_key(
        "fk_findings_tenant_asset",
        "findings",
        "assets",
        ["tenant_id", "asset_id"],
        ["tenant_id", "id"],
        ondelete="CASCADE",
    )
    op.create_foreign_key(
        "fk_findings_tenant_vulnerability",
        "findings",
        "vulnerabilities",
        ["tenant_id", "vulnerability_id"],
        ["tenant_id", "id"],
        ondelete="RESTRICT",
    )
    op.execute(
        """
        ALTER TABLE findings
        ADD CONSTRAINT fk_findings_tenant_last_scan
        FOREIGN KEY (tenant_id, last_scan_id)
        REFERENCES scans (tenant_id, id)
        ON DELETE SET NULL (last_scan_id);
        """
    )
    op.create_index("ix_findings_tenant_id", "findings", ["tenant_id"])
    op.create_index(
        "ix_findings_tenant_status_sev", "findings", ["tenant_id", "status", "severity"]
    )
    op.create_index(
        "ix_findings_tenant_asset_scanner", "findings", ["tenant_id", "asset_id", "scanner"]
    )
    op.create_index("ix_findings_tenant_last_scan", "findings", ["tenant_id", "last_scan_id"])

    # ------------------------------------------------------------------
    # 15. Create tenant_invites table for tenant admin onboarding links
    # ------------------------------------------------------------------
    op.create_table(
        "tenant_invites",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True, nullable=False),
        sa.Column("tenant_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("email", sa.String(length=255), nullable=False),
        sa.Column("full_name", sa.String(length=160), nullable=False),
        sa.Column(
            "role",
            sa.String(length=32),
            nullable=False,
            server_default=sa.text("'tenant_admin'"),
        ),
        sa.Column("token_hash", sa.String(length=64), nullable=False),
        sa.Column("invited_by_user_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("accepted_at", sa.DateTime(timezone=True), nullable=True),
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
            ["tenant_id"], ["tenants.id"], name="fk_tenant_invites_tenant", ondelete="CASCADE"
        ),
        sa.UniqueConstraint("tenant_id", "token_hash", name="uq_tenant_invites_tenant_hash"),
    )
    op.execute(
        """
        ALTER TABLE tenant_invites
        ADD CONSTRAINT fk_tenant_invites_tenant_inviter
        FOREIGN KEY (tenant_id, invited_by_user_id)
        REFERENCES users (tenant_id, id)
        ON DELETE SET NULL (invited_by_user_id);
        """
    )
    op.create_index("ix_tenant_invites_tenant_id", "tenant_invites", ["tenant_id"])
    op.create_index("ix_tenant_invites_token_hash", "tenant_invites", ["token_hash"])
    op.create_index("ix_tenant_invites_tenant_email", "tenant_invites", ["tenant_id", "email"])

    # ------------------------------------------------------------------
    # 16. Enable and FORCE PostgreSQL Row-Level Security on ALL 13 tenant tables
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
    # 17. Provision non-owner NOBYPASSRLS application role (kavach_app)
    # ------------------------------------------------------------------
    op.execute(
        """
        DO $$
        BEGIN
            IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'kavach_app') THEN
                CREATE ROLE kavach_app NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
            ELSE
                ALTER ROLE kavach_app NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
            END IF;
        EXCEPTION
            WHEN insufficient_privilege THEN
                -- On managed hosts (e.g., Neon) where role creation requires the console,
                -- create the non-owner role via Neon console and grant kavach_app privileges.
                RAISE NOTICE 'Skipping CREATE ROLE kavach_app due to managed host privileges';
        END $$;
        """
    )
    op.execute(
        """
        DO $$
        BEGIN
            IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'kavach_app') THEN
                GRANT USAGE ON SCHEMA public TO kavach_app;
                GRANT SELECT, INSERT, UPDATE, DELETE ON
                    tenants,
                    roles,
                    domains,
                    groups,
                    users,
                    domain_memberships,
                    group_memberships,
                    mfa_recovery_codes,
                    refresh_tokens,
                    assets,
                    vulnerabilities,
                    scans,
                    findings,
                    tenant_invites
                TO kavach_app;
                GRANT SELECT, INSERT ON audit_logs TO kavach_app;
            END IF;
        END $$;
        """
    )


def downgrade() -> None:
    # Disable RLS policies
    for table in ALL_RLS_TABLES:
        op.execute(f"DROP POLICY IF EXISTS p_{table}_tenant_isolation ON {table};")
        op.execute(f"ALTER TABLE {table} NO FORCE ROW LEVEL SECURITY;")
        op.execute(f"ALTER TABLE {table} DISABLE ROW LEVEL SECURITY;")

    op.drop_table("tenant_invites")
    op.drop_table("domain_memberships")

    # Findings
    _drop_all_fks_on_table("findings")
    op.execute("ALTER TABLE findings DROP CONSTRAINT IF EXISTS uq_findings_tenant_dedup;")
    op.execute("DROP INDEX IF EXISTS ix_findings_tenant_id;")
    op.execute("DROP INDEX IF EXISTS ix_findings_tenant_status_sev;")
    op.execute("DROP INDEX IF EXISTS ix_findings_tenant_asset_scanner;")
    op.execute("DROP INDEX IF EXISTS ix_findings_tenant_last_scan;")
    op.alter_column("findings", "tenant_id", new_column_name="organization_id")

    # Scans
    _drop_all_fks_on_table("scans")
    op.execute("ALTER TABLE scans DROP CONSTRAINT IF EXISTS uq_scans_tenant_id;")
    op.execute("DROP INDEX IF EXISTS ix_scans_tenant_id;")
    op.execute("DROP INDEX IF EXISTS ix_scans_tenant_created;")
    op.execute("DROP INDEX IF EXISTS ix_scans_tenant_group;")
    op.execute("DROP INDEX IF EXISTS ix_scans_tenant_status;")
    op.alter_column("scans", "tenant_id", new_column_name="organization_id")
    op.alter_column("scans", "owner_group_id", new_column_name="owner_team_id")

    # Vulnerabilities
    _drop_all_fks_on_table("vulnerabilities")
    op.execute(
        "ALTER TABLE vulnerabilities DROP CONSTRAINT IF EXISTS uq_vulnerabilities_tenant_id;"
    )
    op.execute(
        "ALTER TABLE vulnerabilities DROP CONSTRAINT IF EXISTS uq_vulnerabilities_tenant_external;"
    )
    op.execute("DROP INDEX IF EXISTS ix_vulnerabilities_tenant_id;")
    op.execute("DROP INDEX IF EXISTS ix_vulnerabilities_tenant_severity;")
    op.alter_column("vulnerabilities", "tenant_id", new_column_name="organization_id")

    # Assets
    _drop_all_fks_on_table("assets")
    op.execute("ALTER TABLE assets DROP CONSTRAINT IF EXISTS uq_assets_tenant_id;")
    op.execute("DROP INDEX IF EXISTS ix_assets_tenant_id;")
    op.execute("DROP INDEX IF EXISTS ix_assets_tenant_active;")
    op.execute("DROP INDEX IF EXISTS ix_assets_tenant_group;")
    op.execute("DROP INDEX IF EXISTS ix_assets_tenant_env_crit;")
    op.execute("DROP INDEX IF EXISTS ux_assets_tenant_active_name;")
    op.alter_column("assets", "tenant_id", new_column_name="organization_id")
    op.alter_column("assets", "owner_group_id", new_column_name="owner_team_id")

    # Audit logs
    op.execute("ALTER TABLE audit_logs DISABLE TRIGGER trg_audit_logs_append_only;")
    _drop_all_fks_on_table("audit_logs")
    op.execute("DROP INDEX IF EXISTS ix_audit_logs_tenant_id;")
    op.execute("DROP INDEX IF EXISTS ix_audit_logs_tenant_created;")
    op.execute("DROP INDEX IF EXISTS ix_audit_logs_action;")
    op.alter_column("audit_logs", "tenant_id", new_column_name="organization_id", nullable=True)
    op.execute("ALTER TABLE audit_logs ENABLE TRIGGER trg_audit_logs_append_only;")

    # Refresh tokens & MFA recovery codes
    _drop_all_fks_on_table("refresh_tokens")
    op.execute(
        "ALTER TABLE refresh_tokens DROP CONSTRAINT IF EXISTS uq_refresh_tokens_tenant_hash;"
    )
    op.alter_column("refresh_tokens", "tenant_id", new_column_name="organization_id")

    _drop_all_fks_on_table("mfa_recovery_codes")
    op.drop_column("mfa_recovery_codes", "tenant_id")

    # Group memberships -> team_memberships
    _drop_all_fks_on_table("group_memberships")
    op.execute(
        "ALTER TABLE group_memberships DROP CONSTRAINT IF EXISTS uq_group_memberships_tenant_group_user;"
    )
    op.drop_column("group_memberships", "role")
    op.alter_column("group_memberships", "tenant_id", new_column_name="organization_id")
    op.alter_column("group_memberships", "group_id", new_column_name="team_id")
    op.rename_table("group_memberships", "team_memberships")

    # Users
    _drop_all_fks_on_table("users")
    op.execute("ALTER TABLE users DROP CONSTRAINT IF EXISTS uq_users_tenant_id;")
    op.execute("ALTER TABLE users DROP CONSTRAINT IF EXISTS uq_users_tenant_email;")
    op.execute("ALTER TABLE users DROP CONSTRAINT IF EXISTS uq_users_tenant_provider_subject;")
    op.alter_column("users", "tenant_id", new_column_name="organization_id")

    # Groups -> teams
    _drop_all_fks_on_table("groups")
    op.execute("ALTER TABLE groups DROP CONSTRAINT IF EXISTS uq_groups_tenant_id;")
    op.execute("ALTER TABLE groups DROP CONSTRAINT IF EXISTS uq_groups_tenant_slug;")
    op.drop_column("groups", "domain_id")
    op.alter_column("groups", "tenant_id", new_column_name="organization_id")
    op.rename_table("groups", "teams")

    op.drop_table("domains")

    # Tenants -> organizations
    op.drop_column("tenants", "settings")
    op.rename_table("tenants", "organizations")

    # Restore legacy admin role
    op.execute(
        """
        INSERT INTO roles (id, name, description, is_read_only, created_at, updated_at)
        VALUES (gen_random_uuid(), 'admin', 'Full tenant administrator', false, now(), now())
        ON CONFLICT (name) DO NOTHING;
        """
    )
    op.execute(
        """
        UPDATE users
        SET role_id = (SELECT id FROM roles WHERE name = 'admin')
        WHERE role_id IN (SELECT id FROM roles WHERE name IN ('tenant_admin', 'platform_admin'));
        """
    )
    op.execute("DELETE FROM roles WHERE name IN ('tenant_admin', 'platform_admin');")
