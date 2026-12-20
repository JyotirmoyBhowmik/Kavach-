# Kavach VMS k6 Load Test Suite

Load tests designed to validate API latency, tenant isolation under concurrency, Redis dashboard caching, and database index effectiveness against the **100,000-finding multi-tenant dataset** (`backend/scripts/seed_load_data.py`).

## Documented Performance Targets

| Environment Profile | Infrastructure Assumptions | Sustained Load | List Endpoints p95 | Search (`ILIKE`) p95 | Cached Dashboard p95 | Error Rate |
| --- | --- | --- | --- | --- | --- | --- |
| **`free_tier` (Default)** | Vercel Hobby serverless (warm), Neon Free Postgres (0.25–1 vCPU, 1 GB RAM), Upstash Free Redis | 15–20 VUs (~30–45 req/s) | **< 300 ms** (p50 < 120 ms) | **< 300 ms** | **< 300 ms** (Redis hit < 90 ms) | **< 1.0%** |
| **`production`** | 2+ dedicated FastAPI workers, 4 vCPU Postgres (8 GB RAM), dedicated Redis | 100 VUs (~250+ req/s) | **< 150 ms** (p50 < 50 ms) | **< 220 ms** | **< 150 ms** | **< 0.1%** |

> **Free-tier cold-start note:** The first 30-second ramp stage warms serverless functions, Neon compute auto-resume, and PostgreSQL `shared_buffers`. Keep Neon pooled connection strings (`-pooler`) enabled so connection setup does not erode the 300 ms budget.

## Prerequisites

1. Run Alembic migrations including `0021_performance_indexes`:
   ```bash
   alembic -c backend/alembic.ini upgrade head
   ```
2. Seed 100,000 findings across 4 tenants:
   ```bash
   python3 backend/scripts/seed_load_data.py --findings 100000
   ```
3. Provision one or more scoped API keys (`findings:read`, `assets:read`, `reports:read`) or JWT tokens.

## Running the Load Tests

### 1. List Endpoints Gate (`p95 < 300 ms`)
```bash
KAVACH_API_BASE_URL=https://api.your-kavach-host.com \
KAVACH_API_KEY="kvk_live_..." \
k6 run loadtests/k6/list_endpoints_load.js
```

Multi-tenant round-robin (comma-separated keys from different tenants):
```bash
KAVACH_API_BASE_URL=http://127.0.0.1:8000 \
KAVACH_API_KEYS="kvk_tenant_a,kvk_tenant_b,kvk_tenant_c,kvk_tenant_d" \
K6_PROFILE=free_tier \
k6 run loadtests/k6/list_endpoints_load.js
```

### 2. Mixed Workload & Spike Test (List + Detail + CSV Stream)
```bash
KAVACH_API_BASE_URL=http://127.0.0.1:8000 \
KAVACH_API_KEY="kvk_live_..." \
k6 run loadtests/k6/spike_and_mixed_workload.js
```

### 3. Production Profile Gate (`p95 < 150 ms`, 100 VUs)
```bash
KAVACH_API_BASE_URL=https://api.prod.kavach.example \
KAVACH_API_KEYS="kvk_t1,kvk_t2,kvk_t3,kvk_t4" \
K6_PROFILE=production \
k6 run loadtests/k6/list_endpoints_load.js
```

### 4. 10,000-Agent Check-In Simulation (`p95 < 250 ms`, `< 1%` error)
```bash
KAVACH_API_BASE_URL=https://api-staging.kavach.example.com \
KAVACH_PROXY_SECRET="$TRUSTED_MTLS_PROXY_SECRET" \
AGENT_CREDENTIALS_JSON='[{"agent_id":"...","cert_sha256":"..."}]' \
AGENT_COUNT=10000 \
DURATION_SECONDS=60 \
k6 run --summary-export=agents-10k-summary.json loadtests/k6/agents_10k_checkin.js
```

### 5. Large Inventory Ingest (`1,000 packages/host`, `p95 < 1500 ms`, `< 1%` error)
```bash
KAVACH_API_BASE_URL=https://api-staging.kavach.example.com \
KAVACH_PROXY_SECRET="$TRUSTED_MTLS_PROXY_SECRET" \
AGENT_CREDENTIALS_JSON='[{"agent_id":"...","cert_sha256":"..."}]' \
PACKAGE_COUNT=1000 \
k6 run --summary-export=large-inventory-summary.json loadtests/k6/large_inventory_ingest.js
```

> **Nightly CI Gate:** `.github/workflows/nightly-load-tests.yml` runs both agent/ingest load suites nightly at `02:30 UTC` against **staging only**, enforces pass/fail thresholds, and uploads JSON summaries as build artifacts.
