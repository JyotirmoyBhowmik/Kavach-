# Free-Tier Limits & Scaling Upgrade Guide

Kavach VMS is architected to run cleanly at **$0/month** during early adoption and pilot deployments using **Vercel Hobby + Neon Free + Upstash Free + GitHub Actions Free + Sentry Developer + Cloudflare R2 Free**.

This document defines the **exact resource ceilings**, the **early-warning signals** to monitor, and **when you must upgrade** each component.

---

## 1. Free-Tier Ceiling Matrix & Upgrade Triggers

| Component | Free-Tier Plan & Hard Limits | Warning Trigger (Plan Upgrade Now) | Hard Upgrade Trigger (Must Upgrade) | Recommended Next Tier |
| --- | --- | --- | --- | --- |
| **Vercel (Frontend + API)** | **Hobby** (non-commercial personal/eval only): 100 GB bandwidth/mo, 1M edge requests, **10s–60s** serverless timeout, **4.5 MB** request body limit, **1-hour** runtime log retention, no native log drains, 1 team seat | Commercial production launch, > 70 GB/mo transfer, > 30s function duration on large scans/exports, or need > 1h log drains | **Commercial/company production use** (Vercel Hobby ToS prohibits commercial production!), team collaboration, or > 60s background/export jobs | **Vercel Pro ($20/user/mo)** — or move API to **Fly.io / Render / Railway** ($7–$25/mo) for persistent workers + > 4.5 MB scan uploads |
| **Neon PostgreSQL** | **Free**: **0.5 GB–1 GB storage** *(varies by Neon Free plan allowance; Kavach defaults `KB_DB_SIZE_LIMIT_MB=1024`, warn 70%, block 92% — set `512` on 0.5 GB projects)*, **100 CU-hours/mo** compute (0.25–2 CU autoscaling), **10 branches**, **24-hour** PITR history retention, **scales to zero after 5 min idle** | DB size reaches **70%** of your Neon limit (350 MB on 0.5 GB / 716 MB on 1 GB), monthly compute hits **75 CU-hours**, or active tenants need > 24h PITR | DB approaches **92%** of your Neon limit (writes fail at hard cap!), compute nears **100 CU-hours** (~13 hrs/day active at 0.25 CU), or > 8 concurrent PR branches | **Neon Launch (~$19+/mo)** — 10 GB storage, 300 CU-hours, 7-day PITR history, no surprise hard write cutoff |
| **Upstash Redis** | **Free**: **500,000 commands/month** (or 10,000/day legacy cap), **256 MB** storage, 100 max concurrent connections | Monthly Redis commands reach **350,000/mo** (~11.5k/day) — every authenticated API request uses 1–3 rate-limit + cache commands | > 15k authenticated API requests/day (~450k+ Redis commands/mo) or frequent rate-limit fallback logs | **Upstash Pay-As-You-Go ($0.20 per 100k commands)** — pennies/month before needing dedicated Redis |
| **GitHub Actions** | **Free** (private repo: **2,000 min/mo**, 500 MB artifacts; public repo: unlimited) | Private repo usage reaches **1,400 min/mo** (`sync-scheduler.yml` every 15m ≈ 96 runs/day × ~0.5 min = ~1,440 min/mo!) | Private repo exceeds **1,800 min/mo** | Move 15-min scheduler trigger to **Vercel Cron / Cloudflare Workers Cron** ($0) or **GitHub Team / self-hosted runner** |
| **Sentry** | **Developer Free**: **5,000 errors/mo**, **10,000 performance units/mo**, 1 user seat, 30-day retention | Monthly error volume > **3,500** or need > 1 engineer seat / Slack alert integrations | Quota drops occur during incidents or team grows > 1 operator | **Sentry Team ($26/mo)** |
| **Cloudflare R2 (Backups)** | **Free**: **10 GB storage/mo**, 1M Class A ops, 10M Class B ops, $0 egress | Encrypted 30-day nightly backups exceed **7 GB** (~235 MB/dump × 30 days) | Storage approaches **9.5 GB** | **R2 Paid ($0.015/GB-month)** — negligible cost |

---

## 2. Specific Architectural Thresholds in Kavach VMS

Watch these application-level metrics (tracked via k6 benchmarks, `/ready`, and `audit_logs`):

1. **Finding Volume > ~150,000–200,000 rows**:
   - With `findings`, `finding_sources`, `finding_activities`, `audit_logs`, and migration `0021` GIN trigram indexes (`pg_trgm`), storage approaches Neon Free's **0.5 GB** ceiling around ~150k–200k findings (or ~300k–400k on 1 GB allowances).
   - **Action**: Keep `KB_AUTO_DISCOVER_FROM_INVENTORY=true`, `KB_PRUNE_UNUSED_RANGES=true`, and `KB_DROP_RAW_PAYLOADS=true`. Set `KB_DB_SIZE_LIMIT_MB=512` if your Neon project is capped at 0.5 GB (default is `1024`). Upgrade to **Neon Launch (10 GB)** once nearing 70%.
2. **Sustained API Traffic > 20–25 Concurrent VUs (~40–50 req/s)**:
   - On Neon Free (0.25–1 vCPU), p95 latency on complex filtered queries and uncached dashboard recomputations will climb above the **300 ms** target beyond ~20–25 concurrent users.
   - **Action**: Upgrade Neon compute ceiling to **2–4 CU** and raise `DASHBOARD_CACHE_TTL_SECONDS` from `120` to `300`.
3. **Scan Uploads > 4 MB or Connector Syncs > 40 Seconds**:
   - Vercel Hobby enforces a hard **4.5 MB** request payload ceiling (`MAX_UPLOAD_REQUEST_BODY_BYTES=4500000`, `SCAN_MAX_UPLOAD_BYTES=2097152`) and tight serverless execution limits (`SCHEDULER_INVOCATION_BUDGET_SECONDS=40`).
   - **Action**: Move the FastAPI backend + Celery worker (`JOBS_MODE=celery`) to a persistent container host (AWS ECS Fargate, Render, or Fly.io — see [docs/infrastructure.md](../infrastructure.md)) and stream large scan files directly to R2/S3 via pre-signed upload URLs.
4. **Private Repo Scheduler Minutes**:
   - Running `.github/workflows/sync-scheduler.yml` every 15 minutes in a **private** GitHub repository consumes ~1,400–1,600 of the 2,000 free monthly minutes by itself (leaving tight headroom for CI/CD and nightly backups).
   - **Action**: Either reduce scheduler cadence to every 30 minutes (`*/30 * * * *`) on free tier or invoke `/internal/jobs/run` from a free **Cloudflare Worker Cron Trigger** (100,000 free invocations/day) using the same `INTERNAL_JOB_SECRET` HMAC signature.
5. **Commercial Launch Requirement**:
   - Even if traffic is tiny, **Vercel Hobby forbids commercial use**. Upgrading Vercel to **Pro** (or hosting the API on ECS Fargate / Render) is mandatory before onboarding paying customers.

---

## 3. Solo / Free-Tier Runtime Protections (Already Built In)

1. **Neon Cold-Start Retry (`backend/app/core/db_retry.py`)**:
   - Because Neon Free suspends compute after 5 minutes of idle time, the first request or probe can hit a transient wake error (`ConnectionRefusedError`, `CannotConnectNowError`, `ConnectionDoesNotExistError`, `TimeoutError`, or SQLAlchemy `OperationalError` / `InterfaceError`).
   - `set_rls_context()` (`backend/app/core/database.py`) retries up to **3 attempts** with exponential backoff (`0.35s` base, `2.5s` max delay, `8.0s` total elapsed budget, ±20% jitter) and rolls back the session safely before retrying.
   - `HealthRepository.check_postgres()` (`backend/app/repositories/health_repository.py`) retries transient wake errors within a bounded cold-start budget (`min(10.0, max(timeout_seconds * 2.5, 5.0))`) so `/health` does not flap during Neon wake-up.
   - Permanent errors (`InvalidPasswordError`, `InsufficientPrivilegeError`, `ProgrammingError`, `IntegrityError`, `DataError`, syntax/RLS failures) are **never retried**.
2. **Inline Job Time Budgets (`InlineJobBudget` in `backend/app/core/db_retry.py`)**:
   - With `JOBS_MODE=inline`, `SchedulerService.run_scheduled_tick()` clamps every invocation budget to `[0.5, 55.0]` seconds (default `SCHEDULER_INVOCATION_BUDGET_SECONDS=40.0`, `CONNECTOR_TIME_BUDGET_SECONDS=40.0`, `MATCHING_INVOCATION_BUDGET_SECONDS=8.0`), reserves headroom (`0.15s`), and stops cleanly between phases (reaper, connectors, enrichment, KB sync, matching, remediation sweep, webhook retries). Unfinished work persists its cursor and resumes on the next tick.
3. **Migrations as a Build Step Only (Never at App Start)**:
   - `backend/scripts/vercel_migrate.py` runs via `[tool.vercel.scripts] build` only when `VERCEL_ENV=production` (never on preview deploys unless `ALLOW_PREVIEW_MIGRATIONS=true`).
   - `backend/app/main.py` does not import or execute Alembic at startup.
4. **Uptime Polling Without Exhausting Neon Compute**:
   - Poll `GET /live` every **5 min** (zero DB I/O; never wakes Neon).
   - Poll `GET /health` every **15 min** (allows Neon to scale to zero between checks) and `GET /ready` every **30 min** (see [observability-and-uptime.md](./observability-and-uptime.md)).
