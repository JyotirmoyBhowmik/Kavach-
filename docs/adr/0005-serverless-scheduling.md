# ADR-0005: Serverless Job Scheduling via Signed `/internal/jobs/run` & Advisory Locks

- **Status**: Accepted
- **Date**: 2026-11-22

## Context
Kavach needs periodic background execution for connector syncs, threat-intelligence feed refreshes (NVD, CISA KEV, FIRST EPSS), SLA breach/approaching alerts, expired exception auto-reopening, and offline collector sweeps. Running dedicated Celery workers + Redis brokers 24/7 violates our $0 free-tier target (Vercel Hobby + Neon Free + Upstash Free).

## Decision
Execute periodic jobs via an authenticated serverless endpoint **`POST /internal/jobs/run`** triggered every 15 minutes by **GitHub Actions Cron** (`.github/workflows/sync-scheduler.yml`) or **Vercel Cron / Cloudflare Workers Cron**:
1. **Cryptographic Authentication & Replay Defense**: Callers must send `X-Kavach-Timestamp` (enforced within ±300 seconds), a unique `X-Kavach-Nonce` persisted in PostgreSQL `internal_job_nonces` (rejecting replays), and `X-Kavach-Signature: sha256=<HMAC-SHA256(INTERNAL_JOB_SECRET, timestamp.nonce.raw_body)>` verified in constant time.
2. **PgBouncer-Safe Distributed Locking**: Each connector and enrichment feed acquires a deterministic 64-bit transaction-scoped PostgreSQL advisory lock (`pg_try_advisory_xact_lock`) so overlapping cron invocations never double-run the same connector.
3. **Time-Budgeted Checkpointing**: Each invocation caps work to `SCHEDULER_INVOCATION_BUDGET_SECONDS` (default 40s, safely under Vercel's function timeout). Multi-page syncs persist `sync_runs.cursor` with `status = partial` and resume seamlessly on the next tick.
4. **Self-Healing Reaper & Backoff**: A stuck-run reaper marks runs stuck in `running` past `SCHEDULER_STUCK_RUN_TIMEOUT_SECONDS` (600s) as `failed`, applies exponential backoff (`15m -> 30m -> 1h ... 24h`), and alerts tenant admins after 3 consecutive failures.

## Consequences
- **Positive**: Zero always-on worker cost; deterministic idempotency; survives serverless cold starts and timeouts without losing pagination progress; clean upgrade path to `JOBS_MODE=celery` when scaling beyond free tier.
- **Negative**: Minimum schedule granularity is ~15 minutes on GitHub Actions; private repos must watch GitHub Actions' 2,000-minute free monthly quota (documented in `docs/ops/free-tier-scaling-guide.md`).
