# Deployment Readiness & Rehearsal Report

**Date:** 2026-12-21  
**Environment Audited:** Offline local container (Python 3.11 stdlib only; no live PostgreSQL, Docker, AWS ECS, `age`, `psql`/`pg_restore`, Sentry DSN, or Prometheus stack present).

This report separates **what has been verified locally in code and unit tests** from **live staging rehearsals that still require cloud credentials and PostgreSQL 16**.

---

## 1. Readiness Summary Matrix

| Area | Local Verification Status | Live Staging Status | Notes |
| --- | :---: | :---: | --- |
| **Solo / Free Tier** (Vercel Hobby + Neon Free + Upstash Free) | **PASS** | N/A | Limits documented in [free-tier-scaling-guide.md](./free-tier-scaling-guide.md). Cold-start retry (`db_retry.py`) wired into `set_rls_context` and `HealthRepository.check_postgres`. `InlineJobBudget` wired into `SchedulerService.run_scheduled_tick`. |
| **Customer / Production Tier** (Container platform + managed PG PITR) | **PASS** | Pending infra | Full ADR-0007 migration plan, platform comparison, and monthly cost estimates (Small ~$303/mo, Medium ~$1,248/mo, Large ~$4,260/mo; Render interim ~$75–$150/mo) in [infrastructure.md](../infrastructure.md). |
| **Migrations as deploy step (never at app start)** | **PASS** | Pending deploy | Static scan confirms zero `alembic`, `create_all`, or `command.upgrade` calls in `backend/app/`. `vercel_migrate.py` runs only on `VERCEL_ENV=production` builds; `deploy-staging.yml` and `deploy-production.yml` run one-shot ECS migration tasks before rollout. Single Alembic head verified (`('head', [])`). |
| **Health-checked rolling release & rollback workflow** | **PASS** (static) | **NOT RUN LIVE** | `/live`, `/health`, `/ready` verified in `backend/app/api/health.py`. `.github/workflows/rollback.yml` verified to re-point ECS task defs, wait `services-stable`, smoke-test `/health` & `/ready`, and never run destructive `alembic downgrade`. |
| **Nightly encrypted backup & restore rehearsal** | **PASS** (syntax + workflow) | **NOT RUN LIVE** | `bash -n scripts/backup_and_restore.sh` passes; optional dead-man's-switch heartbeat step (`BACKUP_HEARTBEAT_URL`) added to `.github/workflows/nightly-db-backup.yml`. Cannot run live `pg_dump`/`age`/`pg_restore` here (tools absent). |
| **Sentry, uptime checks & Prometheus alerts** | **PASS** (static + rules) | **NOT FIRED LIVE** | `init_sentry`, `sanitize_sentry_event`, `MetricsRegistry`, and `infra/monitoring/prometheus/alerts.yml` cross-checked. Live firing requires staging `SENTRY_DSN`, uptime monitors, and Prometheus/Alertmanager. |

---

## 2. Audience-Specific Notes

### A. Solo / Personal Use ($0/month)
- **Vercel Hobby:** ~4.5 MB request body ceiling (`MAX_UPLOAD_REQUEST_BODY_BYTES=4500000`, `SCAN_MAX_UPLOAD_BYTES=2097152`), 10–60s execution limit, non-commercial use only.
- **Neon Free:** 0.5–1 GB storage (`KB_DB_SIZE_LIMIT_MB=1024` default, warn at 70%, block at 92%; set `512` on 0.5 GB projects), 100 CU-hours/mo, scales to zero after 5 min idle.
  - **Cold-start retry added:** `backend/app/core/db_retry.py` retries transient connection/wake errors up to 3 times with exponential backoff + jitter and bounded total elapsed budget (`8s` on `set_rls_context`, `min(10s, max(2.5×timeout, 5s))` on `/health`). Permanent SQL/auth/RLS errors fail immediately.
- **Upstash Free:** 500,000 Redis commands/month. If briefly unreachable, `/health` remains `200` while `/ready` returns `503`.
- **Inline jobs:** `InlineJobBudget` keeps every `SchedulerService.run_scheduled_tick()` phase strictly under the 40s default (clamped ≤ 55s) with resumable cursors.

### B. Customer / Production Use
- Follow **ADR-0007** in [docs/infrastructure.md](../infrastructure.md): static SPA on Vercel Pro + API/worker/scheduler containers on AWS ECS Fargate (or Render as an interim step for 1–3 pilots) + managed PostgreSQL 16 with PITR (14d staging / 35d prod) + TLS Redis.
- Monthly cost reference: Small **~$303/mo**, Medium **~$1,248/mo** (~$920 w/ 1-yr Savings Plan), Large **~$4,260/mo** (~$3,050 w/ 1-yr Savings Plan).

---

## 3. Expand/Contract Migration Guard Result

Ran locally against `backend/alembic/versions/`:
- `resolve_target_revision()` → `('head', [])` (single clean head).
- `python3 scripts/check_expand_contract.py backend/alembic/versions` flags 6 historical revisions (`0007`, `0010`, `0011`, `0012`, `0016`, `0018`, `0028` — 11 lines total) for `nullable=False`, `drop_constraint`, or `alter_column(type_=...)`. CI runs this check only on **new/modified** revisions (`git diff --diff-filter=AM`), so historical migrations do not block deploys; new migrations must follow expand/contract or include `# allow-contract-phase: <reason>`.

---

## 4. Pending Live Staging Rehearsals (Run Before First Customer)

### 4.1 Rollback Rehearsal (AWS ECS Staging)
```bash
# 1. Confirm current staging task definition revisions
aws ecs describe-services --cluster kavach-staging-cluster \
  --services kavach-staging-api kavach-staging-worker kavach-staging-scheduler \
  --query 'services[].{name:serviceName,taskDef:taskDefinition}'

# 2. Trigger one-click rollback workflow on staging
gh workflow run rollback.yml -f environment=staging -f service=all

# 3. Verify rollback completed and probes pass
gh run watch
curl -fsS "${STAGING_API_BASE_URL%/}/health"
curl -fsS "${STAGING_API_BASE_URL%/}/ready"
```
Record elapsed rollback time and confirm schema compatibility with previous revision.

### 4.2 Nightly Backup Restore Rehearsal (Fresh PostgreSQL 16)
```bash
# Option 1: Trigger automated GitHub Actions weekly restore drill
gh workflow run nightly-db-backup.yml -f run_restore_drill=true
gh run watch

# Option 2: Run locally against a fresh PostgreSQL 16 database
export BACKUP_S3_ENDPOINT="https://<accountid>.r2.cloudflarestorage.com"
export BACKUP_S3_BUCKET="kavach-prod-backups"
export BACKUP_AGE_PRIVATE_KEY="$(cat /secure/path/kavach-backup-private.key)"
export RESTORE_DATABASE_URL="postgresql://neondb_owner:<pass>@<fresh-db-host>/kavach_restore_rehearsal?sslmode=require"
time ./scripts/backup_and_restore.sh verify-latest
```
Record result, SHA-256 verification, row counts, `FORCE ROW LEVEL SECURITY` check, and elapsed wall-clock time (RTO target ≤ 60 min) in Section 5 of [backup-and-restore.md](./backup-and-restore.md).

### 4.3 Sentry, Uptime & Alert Firing Test (Staging)
1. **Sentry:** Trigger an unhandled 500 in staging (e.g., temporary test route or forced exception in a staging-only smoke script) and confirm:
   - Event arrives in Sentry with `environment=staging`, `release=git-<sha>`, and opaque `request_id`/`tenant_id` tags.
   - `Authorization`, `Cookie`, `X-API-Key`, user `email`, and `ip_address` are scrubbed (`[REDACTED]` / absent).
   - Expected `401`/`403`/`404`/`422`/`429` responses are **dropped** and do not consume quota.
   - **New Unhandled 5xx Issue** alert reaches Slack/email.
2. **Uptime & Heartbeat:**
   - Configure UptimeRobot / Better Stack monitors per [observability-and-uptime.md](./observability-and-uptime.md): `/live` (5m), `/health` (15m), `/ready` (30m), frontend `/` (5m), TLS expiry (daily).
   - Set GitHub secret `BACKUP_HEARTBEAT_URL` in environment `backup-writer` so `.github/workflows/nightly-db-backup.yml` pings the dead-man's-switch after every successful nightly dump.
   - Briefly pause/block one staging probe target and confirm alert fires within 2 consecutive failures and recovers cleanly.
3. **Prometheus Alerts:**
   - Validate alert rules syntax: `promtool check rules infra/monitoring/prometheus/alerts.yml`.
   - Confirm staging Prometheus scrapes `GET /metrics` with `Authorization: Bearer $METRICS_AUTH_TOKEN` (unauthenticated request must return `403`, unset token in prod must return `503`).
   - Run `promtool test rules` or verify `KavachEndpointDown`, `KavachHighApiErrorRate`, `KavachAgentsOfflineSpike`, and `KavachPostgresDown` in Alertmanager test receiver.
