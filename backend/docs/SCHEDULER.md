# Kavach Serverless Sync Scheduler (Vercel + PostgreSQL)

Kavach runs scheduled connector syncs on **Vercel serverless without Celery or Redis**. Each invocation of `POST /internal/jobs/run` performs one time-budgeted scheduling tick, saves resumable cursors to PostgreSQL, and exits cleanly before the serverless function timeout.

---

## How It Works

1. **Authenticated Internal Trigger (`POST /internal/jobs/run`)**
   - Protected by **HMAC-SHA256** (`INTERNAL_JOB_SECRET`, minimum 32 chars), a Unix timestamp (`X-Kavach-Timestamp`, ±300 s window), and a single-use nonce (`X-Kavach-Nonce`) stored in PostgreSQL (`internal_job_nonces`).
   - Signing string: `f"{timestamp}.{nonce}.".encode("utf-8") + raw_request_body`
   - Signature header: `X-Kavach-Signature: sha256=<lowercase hex HMAC-SHA256>`
   - Replayed nonces within the window are rejected with `401 INTERNAL_JOB_REPLAY_DETECTED`.
   - If `INTERNAL_JOB_SECRET` is missing or shorter than 32 characters, the endpoint fails closed with `503 INTERNAL_JOB_NOT_CONFIGURED`.

2. **Stuck-Run Reaper**
   - Before scheduling new work, the tick finds any `sync_runs` stuck in `status = 'running'` longer than `SCHEDULER_STUCK_RUN_TIMEOUT_SECONDS` (default `600` seconds).
   - For each stale run, it acquires the connector's PostgreSQL advisory lock, marks the run `failed` while **preserving `sync_runs.cursor`**, increments `connectors.consecutive_failures`, computes an exponential backoff window, audits `connector.sync_reaped`, and opens a `stuck_run` alert for tenant admins.

3. **PostgreSQL Advisory Locking (No Redis, PgBouncer-Safe)**
   - Each connector runs in its own tenant-RLS-bound transaction (`app.current_tenant_id = connector.tenant_id`, `bypass_rls = false`).
   - At the start of that transaction, Kavach acquires a deterministic 64-bit transaction-scoped PostgreSQL advisory lock:
     ```sql
     SELECT pg_try_advisory_xact_lock(:connector_lock_key);
     ```
   - Using `pg_try_advisory_xact_lock` (rather than session locks) is safe with **Neon PgBouncer transaction pooling** and automatically releases the lock on `COMMIT`, `ROLLBACK`, or connection drop.
   - If another invocation already holds the lock for a connector, that connector is skipped cleanly (`skipped_locked`) without blocking.

4. **Resumable Time-Budgeted Steps**
   - Connectors with an unfinished `partial` `sync_runs` row are prioritized first so multi-page exports (Tenable.io, AWS Inspector2, Microsoft Defender, CrowdStrike Falcon, Generic connectors) resume seamlessly on the very next tick.
   - Each connector step runs within a bounded slice of `SCHEDULER_INVOCATION_BUDGET_SECONDS`, checkpoints its cursor in `sync_runs.cursor`, and returns `has_more_work: true` when more batches remain.

5. **Exponential Backoff & Tenant Admin Alerts**
   - Failed syncs increment `connectors.consecutive_failures` and set:
     `next_retry_at = now + min(SCHEDULER_BACKOFF_MAX_HOURS, SCHEDULER_BACKOFF_BASE_MINUTES * 2^(failures - 1))`
     (default progression: 15 m → 30 m → 1 h → 2 h → 4 h → 8 h → 16 h → 24 h cap).
   - Once `consecutive_failures >= SCHEDULER_FAILURE_ALERT_THRESHOLD` (default `3`), Kavach persists an open `ConnectorAlert` in `connector_alerts` (RLS-isolated per tenant), resolves active tenant admin emails, writes `connector.failure_alert_sent` to `audit_logs`, and surfaces the alert in the **Connectors** page (`GET /api/v1/connectors/alerts` and `POST /api/v1/connectors/alerts/{id}/acknowledge`).
   - A subsequent clean `completed` sync resets `consecutive_failures = 0`, clears `next_retry_at`, and automatically resolves open alerts for that connector.

---

## Option A: GitHub Actions Cron (Works on Every Vercel Plan, Including Hobby)

The repository includes `.github/workflows/sync-scheduler.yml` configured to run every 15 minutes (`*/15 * * * *`) plus manual `workflow_dispatch`.

### Setup Steps
1. Generate a strong secret (at least 32 bytes):
   ```bash
   python3 -c "import secrets; print(secrets.token_urlsafe(48))"
   ```
2. Set `INTERNAL_JOB_SECRET` in your Vercel project environment variables (Production / Preview).
3. In your GitHub repository → **Settings → Secrets and variables → Actions**, add:
   - `KAVACH_API_BASE_URL`: e.g. `https://api.kavach.example.com` (must use `https://`, no trailing slash)
   - `INTERNAL_JOB_SECRET`: the exact same secret set in Vercel
4. Tune invocation budget for your Vercel plan:
   - **Vercel Hobby (`maxDuration: 10` s)**: set `SCHEDULER_INVOCATION_BUDGET_SECONDS=7` and `SCHEDULER_MAX_CONNECTORS_PER_CALL=2`.
   - **Vercel Pro (`maxDuration: 60` s)**: raise `maxDuration` in `backend/vercel.json` to `60`, and set `SCHEDULER_INVOCATION_BUDGET_SECONDS=40` and `SCHEDULER_MAX_CONNECTORS_PER_CALL=5`.
5. Run the workflow once manually via **Actions → Kavach Serverless Sync Scheduler → Run workflow** (you can toggle `dry_run: true` first to verify signatures and see due connectors).

---

## Option B: Vercel Cron (If Available on Your Vercel Plan)

Vercel Cron sends a `GET` request authenticated with `Authorization: Bearer $CRON_SECRET` rather than custom HMAC headers. To keep `/internal/jobs/run` strictly protected by HMAC-SHA256 + replay nonces, add a tiny cron relay route on your frontend/BFF (or Vercel serverless function) that verifies `CRON_SECRET` and forwards a freshly signed `POST /internal/jobs/run` request.

### 1. Configure `vercel.json`
Add a `crons` array to your Vercel project's `vercel.json`:
```json
{
  "crons": [
    {
      "path": "/api/cron/sync-scheduler",
      "schedule": "*/15 * * * *"
    }
  ]
}
```
*(Note: Vercel Hobby limits cron frequency to once per day; Vercel Pro supports `*/15 * * * *` and `maxDuration: 60`.)*

### 2. Add the Signed Relay Handler (`api/cron/sync-scheduler.ts`)
Set `CRON_SECRET`, `KAVACH_API_BASE_URL`, and `INTERNAL_JOB_SECRET` in Vercel Environment Variables, then deploy a minimal handler:
```ts
import crypto from 'node:crypto';
import type { VercelRequest, VercelResponse } from '@vercel/node';

export default async function handler(req: VercelRequest, res: VercelResponse) {
  const cronSecret = process.env.CRON_SECRET || '';
  const authHeader = req.headers.authorization || '';
  if (!cronSecret || authHeader !== `Bearer ${cronSecret}`) {
    return res.status(401).json({ error: 'Unauthorized' });
  }

  const baseUrl = (process.env.KAVACH_API_BASE_URL || '').replace(/\/+$/, '');
  const jobSecret = process.env.INTERNAL_JOB_SECRET || '';
  if (!baseUrl.startsWith('https://') || jobSecret.length < 32) {
    return res.status(503).json({ error: 'Scheduler relay is not configured' });
  }

  const rawBody = JSON.stringify({});
  const timestamp = String(Math.floor(Date.now() / 1000));
  const nonce = crypto.randomBytes(24).toString('base64url');
  const signature =
    'sha256=' +
    crypto
      .createHmac('sha256', jobSecret)
      .update(`${timestamp}.${nonce}.${rawBody}`)
      .digest('hex');

  const upstream = await fetch(`${baseUrl}/internal/jobs/run`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'X-Kavach-Timestamp': timestamp,
      'X-Kavach-Nonce': nonce,
      'X-Kavach-Signature': signature,
    },
    body: rawBody,
  });

  const data = await upstream.text();
  return res.status(upstream.status).setHeader('Content-Type', 'application/json').send(data);
}
```

---

## Local Verification & Migration Commands

Run the Alembic migration before enabling the scheduler:
```bash
cd backend
alembic upgrade head
```

Run the scheduler test suite locally:
```bash
cd backend
pytest app/tests/test_scheduler.py -v
```
