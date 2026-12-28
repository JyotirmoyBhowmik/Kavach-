# Deploying Kavach on Vercel

This guide covers the verified Vercel project configuration for the FastAPI backend and React SPA frontend, every required production environment variable, one-off database migrations against Neon, and first-time setup from an empty database to a verified finding with CVSS.

> **Never run migrations at app start.** Neither `backend/app/main.py` nor `backend/api/index.py` imports or executes Alembic. Run schema migrations strictly as an explicit one-off deploy step using the direct (non-pooled) Neon connection URL.

---

## 1. Verified Vercel Project Settings

### Backend Project (`api.kavach.jyotirmoyb.com`)

Verified against `backend/vercel.json` and `backend/api/index.py` (enforced by `backend/app/tests/test_serverless.py`):

| Setting | Value | Notes |
| --- | --- | --- |
| **Root Directory** | `backend` | Contains `requirements.txt`, `pyproject.toml`, `vercel.json`, `app/main.py` |
| **Runtime / Framework** | Python (FastAPI / Other) | `backend/vercel.json` configures `app/main.py` (`backend/api/index.py` also re-exports `app`) |
| **Region** | `sin1` (Singapore) | Set in `backend/vercel.json` (`"regions": ["sin1"]`) — colocate Neon DB in Singapore (`ap-southeast-1`) |
| **Function `maxDuration`** | `10` (Hobby) / raise to `60` (Pro) | Currently `10` in `backend/vercel.json`; raise to `60` on Pro and set `SCHEDULER_INVOCATION_BUDGET_SECONDS=40` |
| **Install Command** | Default (`pip install -r requirements.txt`) | Pinned runtime dependencies in `backend/requirements.txt` |
| **Build Command** | Leave blank (or explicit deploy migration step) | `backend/pyproject.toml` references `python scripts/vercel_migrate.py`, which skips non-production builds unless `ALLOW_PREVIEW_MIGRATIONS=true`. Prefer running `backend/scripts/run-migrations.sh` explicitly from CI or locally before shifting traffic. |
| **Custom Domain** | `api.kavach.jyotirmoyb.com` | Must match `connect-src` in `frontend/vercel.json` and `VITE_API_BASE_URL` |

### Frontend Project (`kavach.jyotirmoyb.com`)

Verified against `frontend/package.json` and `frontend/vercel.json` (enforced by `backend/app/tests/test_web_api_trust.py`):

| Setting | Value | Notes |
| --- | --- | --- |
| **Root Directory** | `frontend` | Independent `package-lock.json` (`workspaces` removed from repo root) |
| **Framework Preset** | Vite | Static SPA build |
| **Install Command** | `npm ci` | Verified clean install (`frontend/package-lock.json`) |
| **Build Command** | `npm run build` | Runs `tsc --noEmit && vite build` |
| **Output Directory** | `dist` | Served with immutable caching for `/assets/*` |
| **Environment Variable** | `VITE_API_BASE_URL=https://api.kavach.jyotirmoyb.com/api/v1` | API origin (`VITE_DEMO_MODE` must remain unset or `false`) |
| **Custom Domain** | `kavach.jyotirmoyb.com` | Matches `FRONTEND_URL` and `CORS_ORIGINS` on backend |
| **Security Headers** | Defined in `frontend/vercel.json` | Strict CSP (`connect-src 'self' https://api.kavach.jyotirmoyb.com`), HSTS, `X-Frame-Options: DENY`, `nosniff`, COOP, CORP, SPA rewrite excluding `/.well-known/` |

---

## 2. Production Environment Variables

In `APP_ENV=production`, `validate_production_env()` in `backend/app/core/config.py` fails fast at startup if any required variable is missing or invalid.

### Backend Required Variables

| Variable | Example | How to Generate / Obtain |
| --- | --- | --- |
| `APP_ENV` | `production` | Literal value; enables HTTPS/cookie/CORS checks and disables the `fake` connector |
| `SECRET_KEY` | `<64-char base64url>` | `python3 -c "import secrets; print(secrets.token_urlsafe(48))"` (minimum 32 chars; signs JWTs and encrypts MFA secrets) |
| `ENCRYPTION_KEY` | `k1:<64-char base64url>` | `python3 -c "import secrets; print('k1:' + secrets.token_urlsafe(48))"` (key-ID prefix `k1:` followed by ≥32 random chars; encrypts connector credentials) |
| `DATABASE_URL` | `postgresql+asyncpg://kavach_app:<pw>@ep-pooler.ap-southeast-1.aws.neon.tech/neondb?ssl=require` | Neon **pooled** connection string using the non-owner `kavach_app` role (`NOBYPASSRLS`) with `postgresql+asyncpg://` scheme (also auto-normalized by `config.py`) |
| `REDIS_URL` | `rediss://default:<token>@<db>.upstash.io:6379` | Upstash Redis TLS URI (used for rate limiting and dashboard cache) |
| `CORS_ORIGINS` | `https://kavach.jyotirmoyb.com` | Explicit HTTPS frontend origin(s), comma-separated; wildcards (`*`) and `http://` are rejected |
| `FRONTEND_URL` | `https://kavach.jyotirmoyb.com` | Public HTTPS SPA origin used in onboarding invites and report links |
| `JOBS_MODE` | `inline` | Required value for Vercel serverless (no Celery broker needed) |

### Backend Strongly Recommended / Feature Variables

| Variable | Example / Default | How to Generate / Purpose |
| --- | --- | --- |
| `INTERNAL_JOB_SECRET` | `<64-char base64url>` | `python3 -c "import secrets; print(secrets.token_urlsafe(48))"` — HMAC-SHA256 secret protecting `POST /internal/jobs/run` for scheduled syncs |
| `NVD_API_KEY` | `<uuid from nvd.nist.gov>` | Request free key at `https://nvd.nist.gov/developers/request-an-api-key` — required for reliable CVSS enrichment without heavy rate limiting |
| `AGENT_RELEASE_REPO` | `JyotirmoyBhowmik/Kavach-` | Default in `config.py`; GitHub repo queried by `GET /api/v1/agent/downloads/{asset}` |
| `ENABLE_API_DOCS` | `false` | Keeps `/docs`, `/redoc`, and `/api/v1/openapi.json` disabled in production |
| `REFRESH_COOKIE_SECURE` | `true` | Required `true` in production (rejected if `false`) |
| `REFRESH_COOKIE_SAMESITE` | `lax` | Must be `lax` or `strict` in production |
| `REFRESH_COOKIE_PATH` | `/api/v1/auth` | Must be scoped under `<API_V1_PREFIX>/auth` |

### Deploy-Step-Only Variable (Never Set on App Runtime)

| Variable | Example | Purpose |
| --- | --- | --- |
| `MIGRATION_DATABASE_URL` | `postgresql+asyncpg://neondb_owner:<pw>@ep-direct.ap-southeast-1.aws.neon.tech/neondb?ssl=require` | Neon **direct (non-pooled)** owner connection string used strictly for one-off Alembic migrations |

### Frontend Build-Time Variables

| Variable | Example | Notes |
| --- | --- | --- |
| `VITE_API_BASE_URL` | `https://api.kavach.jyotirmoyb.com/api/v1` | Normalized automatically; agents also derive the API origin from this value |
| `VITE_DEMO_MODE` | `false` (or unset) | Never set to `true` in production |
| `VITE_SENTRY_DSN` | *(optional)* | Public client-safe Sentry ingest DSN |

---

## 3. Running One-Off Database Migrations

The repository ships `backend/scripts/run-migrations.sh`. It requires `MIGRATION_DATABASE_URL`, verifies there is **exactly 1 Alembic head**, prints the current revision, executes `alembic upgrade head`, and prints the resulting revision without logging database URLs.

```bash
cd backend
export MIGRATION_DATABASE_URL="postgresql+asyncpg://neondb_owner:<PASSWORD>@<DIRECT_NEON_HOST>/neondb?ssl=require"
sh scripts/run-migrations.sh
```

> **Use the direct (non-pooled) Neon host**, never the `-pooler` host. PgBouncer transaction pooling breaks advisory locks and DDL operations used by Alembic. Also confirm `kavach_app` has `LOGIN` and `NOBYPASSRLS` configured after the initial migration before pointing `DATABASE_URL` at `kavach_app`.

---

## 4. First-Time Production Setup Guide

Run these steps once on a fresh Neon production database after deploying both Vercel projects:

### Step 1 — Run Alembic migrations
```bash
cd backend
export MIGRATION_DATABASE_URL="postgresql+asyncpg://neondb_owner:<PASSWORD>@<DIRECT_NEON_HOST>/neondb?ssl=require"
sh scripts/run-migrations.sh
```
Verify single head (`0035_management_gaps_lifecycle`) is printed as the active revision.

### Step 2 — Seed the platform administrator with a one-time temporary password
`backend/scripts/users.production.json` defines `admin@jyotirmoyb.com` as `platform_admin` (with mandatory MFA enrollment) alongside `jyotu@jyotirmoyb.com` (`analyst`) and `me@jyotirmoyb.com` (`remediator`):
```bash
cd backend
export APP_ENV="production"
export DATABASE_URL="postgresql+asyncpg://kavach_app:<PASSWORD>@<POOLED_NEON_HOST>/neondb?ssl=require"
python3 scripts/seed_users.py --users-file scripts/users.production.json --confirm
```
Copy the printed one-time temporary passwords immediately — they are shown **once** and never logged or written to disk.

### Step 3 — Sign in, rotate password, and enroll MFA
1. Open `https://kavach.jyotirmoyb.com` and sign in as `admin@jyotirmoyb.com` using the temporary password.
2. Complete the forced password change.
3. Complete mandatory TOTP MFA enrollment and store the single-use recovery codes offline.

### Step 4 — Create the first customer tenant
- In the web UI: open **Platform Console** → **Create tenant**, fill in name, slug, initial `tenant_admin` email and full name.
- Or via API (with MFA-verified `platform_admin` Bearer JWT `$PLATFORM_JWT`):
  ```bash
  curl -fsS -X POST "https://api.kavach.jyotirmoyb.com/api/v1/tenants" \
    -H "Authorization: Bearer $PLATFORM_JWT" \
    -H "Content-Type: application/json" \
    -d '{"name":"First Org","slug":"first-org","admin_email":"admin@first-org.example","admin_full_name":"Org Admin"}'
  ```

### Step 5 — Load the Vulnerability Knowledge Base (seed bundle, then NVD sync)
1. Import the bundled offline CVSS seed (`backend/app/data/cvss_seed_bundle.json`) so the first scan is never empty:
   ```bash
   curl -fsS -X POST "https://api.kavach.jyotirmoyb.com/api/v1/kb/seed-bundle" \
     -H "Authorization: Bearer $PLATFORM_JWT"
   ```
2. Trigger an NVD sync (requires `NVD_API_KEY` set on the backend):
   ```bash
   curl -fsS -X POST "https://api.kavach.jyotirmoyb.com/api/v1/kb/sync" \
     -H "Authorization: Bearer $PLATFORM_JWT" \
     -H "Content-Type: application/json" \
     -d '{"sources":["nvd"],"force":true}'
   ```
3. Confirm freshness via `GET https://api.kavach.jyotirmoyb.com/api/v1/kb/freshness` (or **Vulnerabilities → Knowledge Base Freshness** in the UI).

### Step 6 — Create a scoped agent enrollment token
1. Enter an acting session for the target tenant in **Platform Console → Open as tenant** (set `read_only` off and provide a reason), or sign in as the tenant's `tenant_admin`.
2. Navigate to **Endpoint Agents → Enrollment Tokens** and create a short-lived, group-scoped token (or call `POST /api/v1/agents/enrollment-tokens`). Copy the one-time token shown inline.

### Step 7 — Install one endpoint agent
From **Endpoint Agents → Download Agent**, copy the generated command (uses `https://api.kavach.jyotirmoyb.com` as `SERVER_URL` and `/api/v1/agent/downloads/{asset}`):

- **Linux (Debian/Ubuntu/RHEL/Rocky/Alpine):**
  ```bash
  curl -fsSL https://api.kavach.jyotirmoyb.com/api/v1/agent/downloads/install-sh | \
    sudo sh -s -- --server-url "https://api.kavach.jyotirmoyb.com" --enrollment-token "<ONE_TIME_TOKEN>"
  ```
- **Windows (PowerShell as Administrator):**
  ```powershell
  iwr -useb https://api.kavach.jyotirmoyb.com/api/v1/agent/downloads/install-ps1 -OutFile install.ps1
  .\install.ps1 -ServerUrl "https://api.kavach.jyotirmoyb.com" -EnrollmentToken "<ONE_TIME_TOKEN>"
  ```

### Step 8 — Confirm a finding appears with CVSS
1. Check **Endpoint Agents** until the host status is **Online** with a current `last_inventory_at`.
2. Open **Findings & SLA** (or query `GET https://api.kavach.jyotirmoyb.com/api/v1/findings?limit=10`).
3. Verify at least one real finding displays a `cve_id`, `cvss_score`, `cvss_vector`, installed version, and fixed version, and spot-check it against the upstream vendor advisory.
