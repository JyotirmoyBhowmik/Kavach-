# Backup, Restore & Neon History Retention Guide

Kavach VMS uses a **two-layer backup strategy** designed for the free tier:
1. **Neon Built-in Branching & History Retention** (fast Point-in-Time Recovery within 24 hours).
2. **Nightly Encrypted Logical `pg_dump`** via GitHub Actions to private off-vendor storage (Cloudflare R2 Free / AWS S3) with **30-day retention** and an **automated weekly restore drill**.

---

## 1. What Neon's Built-In History Retention Covers (Free Plan vs. Paid)

Neon separates storage from compute and retains WAL history continuously, enabling instant **Point-in-Time Restore (PITR)** and **Time Travel** queries without taking down production:

| Capability | Neon Free Plan | Neon Launch Plan | Neon Scale Plan |
| --- | --- | --- | --- |
| **History Retention Window (PITR)** | **24 hours** (configurable down to 0h; max 24h on Free, capped by 0.5 GB storage quota) | Up to **7 days** | Up to **30 days** |
| **Branching Limit** | **10 branches** (including `main`, preview PR branches, and recovery branches) | 10+ branches (usage-based) | Unlimited |
| **Instant Branch Restore** | Yes — create a child branch at any timestamp/LSN within the last 24 hours | Yes (within 7 days) | Yes (within 30 days) |
| **Protects Against** | Accidental `DELETE`/`DROP`, bad Alembic migration, short-term logic bug discovered within **< 24 hours** | Same, up to 7 days | Same, up to 30 days |
| **Does NOT Protect Against** | Corruptions discovered > 24h later, Neon account takeover/deletion, regional Neon outage, compliance audit archival | Same (off-vendor / >7d) | Same (off-vendor / >30d) |

**Why nightly encrypted `pg_dump` is still mandatory on Neon Free:**
- A bad background job or subtle corruption discovered on Monday morning from Friday evening is **already outside Neon Free's 24-hour history window**.
- Neon's history lives inside the same Neon account and region; off-vendor encrypted archives in Cloudflare R2 / S3 protect against Neon account compromise, accidental project deletion, or multi-day vendor outages.

---

## 2. Nightly Encrypted Logical Backup Architecture

Implemented in `.github/workflows/nightly-db-backup.yml` and `scripts/backup_and_restore.sh`:

- **Schedule**: Nightly at `03:15 UTC` (`15 3 * * *`) plus manual `workflow_dispatch`.
- **Encryption**: Asymmetric **`age`** (`age -r "$BACKUP_AGE_PUBLIC_KEY"`).
  - Generate the keypair **once offline** on an operator workstation:
    ```bash
    age-keygen -o kavach-backup-private.key
    # Public key (age1...) -> GitHub Actions Environment 'backup-writer' secret BACKUP_AGE_PUBLIC_KEY
    # Private key (AGE-SECRET-KEY-1...) -> Offline password manager (1Password/Bitwarden)
    #   + optionally GitHub Environment 'backup-restore-drill' (branch-protected to main)
    ```
  - Because `backup-writer` only holds the **public key**, compromise of the nightly backup runner or storage bucket cannot decrypt backup archives.
- **Storage**: Private **Cloudflare R2** bucket (Free Tier: 10 GB storage, 1M Class A ops, 10M Class B ops, $0 egress) or private AWS S3 bucket with `BlockPublicAccess=ALL` and a **30-day object expiration lifecycle rule** on prefix `postgres/nightly/`.
- **Database Role**: Use a direct (non-pooled) Neon connection URI (`PROD_BACKUP_DATABASE_URL`) with `sslmode=require` and a read-only/owner role that has `BYPASSRLS` (or `neondb_owner` solely for `pg_dump`) so every tenant's rows are captured in the backup.

### Required GitHub Secrets
- Environment `backup-writer`:
  - `PROD_BACKUP_DATABASE_URL` (direct non-pooled Neon URI, `sslmode=require`)
  - `BACKUP_AGE_PUBLIC_KEY` (`age1...`)
  - `BACKUP_S3_ENDPOINT` (e.g. `https://<accountid>.r2.cloudflarestorage.com`)
  - `BACKUP_S3_BUCKET` (private bucket name, e.g. `kavach-prod-backups`)
  - `BACKUP_S3_ACCESS_KEY_ID` / `BACKUP_S3_SECRET_ACCESS_KEY` (bucket-scoped R2/S3 credentials)
- Environment `backup-restore-drill` (protected to `main`):
  - Same bucket secrets (read-only token preferred) + `BACKUP_AGE_PRIVATE_KEY` (`AGE-SECRET-KEY-1...`)

---

## 3. Tested Restore Procedure

### Option A: Fast Restore (< 24 hours ago) via Neon PITR Branch
1. In the Neon Console (or Neon CLI):
   ```bash
   neonctl branches create \
     --project-id "$NEON_PROJECT_ID" \
     --parent main \
     --name "recovery-$(date -u +%Y%m%d-%H%M)" \
     --timestamp "2026-12-15T02:00:00Z"
   ```
2. Inspect data on the recovery branch using `psql` to confirm the exact pre-incident state.
3. Either promote/reset `main` to the recovery branch timestamp (`neonctl branches restore main --source <recovery-branch>`) or point `DATABASE_URL` in Vercel to the recovery branch's pooled endpoint and redeploy.

### Option B: Restore from Encrypted Nightly `pg_dump` (Any Day in Last 30 Days)
1. **Create a clean target database or fresh Neon branch** (never overwrite a live DB blindly before verifying):
   ```bash
   neonctl branches create --project-id "$NEON_PROJECT_ID" --name "restore-target-$(date -u +%Y%m%d)"
   ```
2. **Download the target encrypted archive and checksum** from private R2/S3:
   ```bash
   aws s3 cp "s3://${BACKUP_S3_BUCKET}/postgres/nightly/kavach-prod-YYYYMMDDTHHMMSSZ.dump.age" ./ \
     --endpoint-url "${BACKUP_S3_ENDPOINT}"
   aws s3 cp "s3://${BACKUP_S3_BUCKET}/postgres/nightly/kavach-prod-YYYYMMDDTHHMMSSZ.dump.age.sha256" ./ \
     --endpoint-url "${BACKUP_S3_ENDPOINT}"
   ```
3. **Verify SHA-256, decrypt, restore, and run integrity + RLS checks**:
   ```bash
   export BACKUP_AGE_PRIVATE_KEY="$(cat /secure/path/kavach-backup-private.key)"
   export RESTORE_DATABASE_URL="postgresql://neondb_owner:<pass>@<target-direct-host>/neondb?sslmode=require"
   ./scripts/backup_and_restore.sh restore ./kavach-prod-YYYYMMDDTHHMMSSZ.dump.age
   ```
4. **Re-verify application role grants** (`kavach_app` non-owner `NOBYPASSRLS` role):
   ```sql
   GRANT USAGE ON SCHEMA public TO kavach_app;
   GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO kavach_app;
   GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO kavach_app;
   ```
5. **Run smoke tests** against the restored branch (`/health`, `/ready`, login, findings list, cross-tenant RLS check) before cutting over `DATABASE_URL` in Vercel Production.

---

## 4. Automated Weekly Restore Testing

Every **Sunday at 04:30 UTC** (and on demand via `workflow_dispatch` with `run_restore_drill=true`), `.github/workflows/nightly-db-backup.yml` runs the `weekly-restore-drill` job:
1. Spins up a clean ephemeral `postgres:16-alpine` container.
2. Downloads `LATEST` from R2/S3, verifies its `.sha256` checksum, and decrypts with `age`.
3. Runs `pg_restore --exit-on-error`.
4. Asserts `alembic_version` exists, prints row counts for `tenants`, `users`, `assets`, `findings`, and `audit_logs`, and **fails the workflow** if any critical tenant table lacks `ENABLE` + `FORCE ROW LEVEL SECURITY`.

---

## 5. Rehearsed Restore Log

Record every quarterly live DR rehearsal (and any actual restore event) here to satisfy SOC 2 / ISO 27001 backup-verification audits:

| Date (UTC) | Environment | Operator | Source Archive / PITR Timestamp | Restore Elapsed (RTO) | RLS + Schema Verified | Notes / Follow-ups |
| --- | --- | --- | --- | --- | --- | --- |
| *YYYY-MM-DD* | *Staging / Ephemeral* | *Name* | *`kavach-prod-...dump.age` or PITR UTC* | *XXm YYs* | *PASS / FAIL* | *Initial baseline rehearsal pending first live production cluster* |

**Rehearsal Pass Criteria:**
1. Archive SHA-256 checksum matches before decryption.
2. `pg_restore --exit-on-error` completes with zero errors.
3. `alembic_version` matches the target release head.
4. `FORCE ROW LEVEL SECURITY` verified active on all tenant-scoped tables.
5. Synthetic cross-tenant isolation check confirms Tenant A cannot read Tenant B rows.
6. Elapsed wall-clock time is within target RTO (≤ 25 min PITR / ≤ 60 min encrypted dump restore).
