# ADR-0003: Shared-Schema Multi-Tenancy with PostgreSQL `FORCE ROW LEVEL SECURITY`

- **Status**: Accepted
- **Date**: 2026-11-12

## Context
Kavach stores sensitive vulnerability inventories, network topologies, and encrypted vendor credentials for multiple isolated organizations ("tenants"). We evaluated:
1. Database-per-tenant (operationally prohibitive on Neon Free's 10-branch / 0.5 GB limits).
2. Schema-per-tenant (complex Alembic migrations and poor connection pool sharing across PgBouncer).
3. Shared-schema with application `WHERE tenant_id = ?` only (vulnerable to a single missing filter causing cross-tenant data leakage).

## Decision
Use **shared-schema multi-tenancy enforced in depth at both the repository layer and PostgreSQL Row-Level Security (RLS)**:
1. Every tenant-owned table includes `tenant_id UUID NOT NULL` and enables **`ALTER TABLE ... ENABLE ROW LEVEL SECURITY`** plus **`FORCE ROW LEVEL SECURITY`**.
2. Every cross-table foreign key uses composite **`(tenant_id, id)`** constraints (`fk_findings_tenant_asset`, `fk_assets_tenant_group`, etc.), making cross-tenant foreign-key linking mathematically impossible in the database.
3. The runtime application connects via `DATABASE_URL` as a dedicated non-owner role (`kavach_app`) with **`NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS`**. Schema migrations run separately via `MIGRATION_DATABASE_URL` (`neondb_owner`).
4. Every authenticated request binds the tenant context transactionally using **`SET LOCAL app.tenant_id = '<uuid>'`** (transaction-scoped so PgBouncer connection reuse can never leak a tenant context to another request).
5. RLS policies evaluate `tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid` (fail-closed when unset!). Only explicit platform maintenance paths (migrations, backup dump, controlled scheduler) use `app.bypass_rls = 'on'` via privileged connection/context.

## Consequences
- **Positive**: Zero-cost horizontal tenant scaling on Neon Free; single Alembic migration path; defense-in-depth stops IDOR and accidental missing `WHERE` clauses at the database engine layer.
- **Negative**: Every composite index must lead with `tenant_id` (addressed in migration `0021_performance_indexes`); operators must maintain separate runtime (`kavach_app`) and migration (`neondb_owner`) roles.
