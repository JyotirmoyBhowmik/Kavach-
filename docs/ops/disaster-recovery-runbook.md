# Kavach VMS Disaster Recovery (DR) Runbook

## 1. Recovery Objectives (RPO & RTO Targets)

### Production (AWS ECS Fargate + RDS PostgreSQL 16 Multi-AZ + ElastiCache Redis 7)

| Failure Scenario | Primary Recovery Mechanism | Target RPO | Target RTO |
| --- | --- | --- | --- |
| Bad application deployment | One-click `.github/workflows/rollback.yml` or ECS circuit-breaker auto-rollback | **0** | **< 3 minutes** |
| Single AZ outage | Automatic RDS Multi-AZ + ElastiCache failover + multi-AZ ECS tasks | **0 (synchronous)** | **< 2 minutes** |
| Bad Alembic migration / accidental deletion | RDS Point-in-Time Recovery (35-day WAL retention) to new instance + secret swap | **<= 5 minutes** | **< 25 minutes** |
| Corruption discovered > 35d / cross-account loss | Off-site `age`-encrypted `pg_dump` restore from S3/R2 (`scripts/backup_and_restore.sh`) | **<= 24 hours** | **< 60 minutes** |
| Redis outage | Graceful fallback on `/health`; automatic failover or fresh replication group swap | **0 (cache/rate-limit)** | **< 10 minutes** |
| Primary AWS region outage | Recreate via `infra/terraform/environments/production` in DR region + restore encrypted off-site backup | **<= 24 hours** | **< 90 minutes** |

### Development / Pilot Baseline (Free Tier)

| Failure Scenario | Primary Recovery Mechanism | Target RPO | Target RTO |
| --- | --- | --- | --- |
| Bad application deployment (code regression) | Vercel Instant Rollback to previous deployment | **0 (no data loss)** | **< 5 minutes** |
| Bad Alembic schema migration | Rollback Vercel + Neon PITR branch (`pre-deploy-<run_id>`) | **< 5 minutes** | **< 15 minutes** |
| Accidental data deletion / corruption (< 24h) | Neon Point-in-Time Restore (24h Free history) | **< 1 minute** | **< 20 minutes** |
| Data corruption discovered > 24h later | Nightly encrypted `pg_dump` restore from R2/S3 | **<= 24 hours** | **< 45 minutes** |
| Upstash Redis outage | App degrades gracefully (`/health` stays 200; dashboard cache falls back to DB; swap `REDIS_URL` to fresh Upstash DB) | **0 (cache/rate-limit only)** | **< 15 minutes** |
| Neon regional outage or account loss | Provision PostgreSQL 16 in alternate region/provider + restore encrypted `pg_dump` from R2/S3 | **<= 24 hours** | **< 60 minutes** |
| Vercel outage | Redeploy Dockerized `backend/Dockerfile` + `frontend/Dockerfile` to Render/Fly.io/Railway with existing Neon & Upstash URLs | **0** | **< 60 minutes** |

---

## 2. Scenario Playbooks

### Scenario A: Bad Application Deploy (5xx Spike After Merge)
1. Confirm elevated 5xx rate in Sentry or Uptime monitor (`/health` or `/api/v1/*`).
2. Open Vercel Dashboard → **Kavach Backend** (and **Frontend** if UI change) → **Deployments** → select previous green Production deployment → click **Instant Rollback**.
3. Verify `GET /live`, `GET /health`, and `GET /ready` return HTTP `200` with the previous `release` SHA.
4. Open a post-incident ticket and revert the offending commit on `main`.

### Scenario B: Failed or Destructive Database Migration
1. **Pause traffic / rollback API** to previous Vercel deployment if the new schema broke live queries.
2. Locate the automatic `pre-deploy-<run_id>` Neon branch created by `.github/workflows/ci.yml` immediately before `alembic upgrade head` ran (or create a PITR branch from 1 minute before migration start).
3. Restore `main` from the pre-deploy branch via Neon Console (**Branches → `main` → Restore**) or CLI:
   ```bash
   neonctl branches restore main --project-id "$NEON_PROJECT_ID" --source "pre-deploy-<run_id>"
   ```
4. Verify `SELECT version_num FROM alembic_version;` matches the previous release.
5. Re-verify `/health` and `/ready`.

### Scenario C: Upstash Redis Outage
1. Confirm `/health` is still HTTP `200` (PostgreSQL healthy) while `/ready` reports `redis: error`.
2. Note impact: dashboard cache bypasses Redis (slightly higher Postgres load) and distributed rate-limit counters fall back to per-instance in-memory counters; **authentication and core remediation remain operational**.
3. If Upstash outage exceeds 15 minutes, provision a backup Upstash Redis database in a second region, update `REDIS_URL` in Vercel Production, and redeploy.

### Scenario D: Full Neon Region Outage or Project Loss
1. Provision a new PostgreSQL 16 database in a healthy Neon region (or Supabase/RDS/Railway Postgres 16).
2. Create the non-owner application role (`kavach_app` with `NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS`).
3. Retrieve the offline `age` private key from the team password vault and run:
   ```bash
   export BACKUP_AGE_PRIVATE_KEY="..."
   export RESTORE_DATABASE_URL="postgresql://<owner>@<new-host>/kavach?sslmode=require"
   ./scripts/backup_and_restore.sh verify-latest
   ```
4. Re-apply `GRANT` permissions to `kavach_app` (see `docs/ops/backup-and-restore.md`).
5. Update `DATABASE_URL` (pooled `kavach_app`) and `MIGRATION_DATABASE_URL` in Vercel Production & GitHub Actions Secrets, trigger Vercel Production redeploy, and verify `/ready` + cross-tenant login isolation.

### Scenario E: Complete Credential / Platform Compromise
1. Immediately execute **all** rotations in `docs/ops/secrets-rotation-runbook.md` starting with `DATABASE_URL` password, `SECRET_KEY`, `ENCRYPTION_KEY`, and `INTERNAL_JOB_SECRET`.
2. Revoke all active refresh tokens (`UPDATE refresh_tokens SET revoked_at = NOW() WHERE revoked_at IS NULL;`) and compromised tenant API keys.
3. Follow `docs/ops/incident-response-checklist.md` for forensic audit log preservation and notification.

---

## 3. DR Drill Schedule
- **Weekly (Automated)**: GitHub Actions `weekly-restore-drill` restores the latest encrypted backup into Postgres 16 and asserts schema + `FORCE ROW LEVEL SECURITY`.
- **Quarterly (Manual Tabletop + Live Drill)**: Operator performs a full restore into a throwaway Neon branch, points a staging Vercel deployment at it, and runs Playwright E2E smoke tests (`01-login-mfa`, `06-cross-tenant-isolation`). Record elapsed RTO in the ops log.
