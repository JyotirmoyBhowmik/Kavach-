# Kavach Production Infrastructure, ADR & Operations Guide

> **Core Principle:** Free tiers (Vercel Serverless Python, Neon Free, Upstash Free, GitHub Actions cron) are for development, demos, and early pilots. Production deployments handling customer security telemetry, paying SLAs, or sustained fleet traffic require dedicated, fault-tolerant infrastructure with point-in-time recovery, private networking, managed secrets, WAF protection, and zero-downtime releases.
>
> **Which guide applies to you?**
> - **Solo / personal / evaluation use ($0/mo):** See [docs/ops/free-tier-scaling-guide.md](./ops/free-tier-scaling-guide.md) (Vercel Hobby + Neon Free + Upstash Free, ~4.5 MB body cap, 0.5–1 GB DB, 500k Redis cmds/mo, cold-start retry, and inline time-budgeted jobs).
> - **External paying customers / SLA production:** Follow this document (container platform for API, worker & scheduler + managed PostgreSQL with PITR) and track verification in [docs/ops/deployment-rehearsal-report.md](./ops/deployment-rehearsal-report.md).

---

## 1. Architecture Decision Record (ADR-0007): Hybrid Vercel + Container Platform

- **Status:** Accepted
- **Date:** 2026-12-20
- **Supersedes (for production scale):** [ADR-0005](./adr/0005-serverless-scheduling.md) (Vercel-only API + GitHub Actions cron)

### Context

Kavach currently runs well on a zero-cost stack during development:
- Static React SPA (`frontend/`) on Vercel.
- FastAPI (`backend/`) as Vercel Python Serverless Functions with 40–55s execution ceilings and ~4.5 MB request body caps.
- Serverless PostgreSQL (Neon free tier) and Redis (Upstash free tier).
- Periodic sync ticks invoked by `.github/workflows/sync-scheduler.yml`.

That topology breaks down under production workloads because:
1. **Execution budgets** block full vulnerability KB syncs (NVD/OSV/MSRC/distro advisories), large inventory re-matching batches, bulk connector exports (Tenable/Inspector/CrowdStrike), and large PDF/SARIF assessment exports.
2. **Cold starts & connection churn** degrade p95 latency for hundreds/thousands of endpoint agents sending heartbeats and inventory deltas concurrently.
3. **Reliability & compliance** require deterministic SLA guarantees, Multi-AZ failover, PITR backups, private database/Redis networking, VPC-scoped egress, immutable container deployments, and instant rollbacks.

### Decision

1. **Keep the frontend on Vercel (Static SPA).**
   - `frontend/` compiles to immutable static assets (`dist/`) served over Vercel's global edge CDN with zero origin compute cost, built-in preview deployments, instant rollback, and strict security headers defined in `frontend/vercel.json`.
   - It communicates exclusively with the API origin configured via `VITE_API_BASE_URL` (no secrets ever enter the frontend bundle).
2. **Move the API, job worker, and scheduler to a container platform** (recommended primary target: **AWS ECS Fargate**).
   - **API service (`api`)**: Long-running FastAPI (`uvicorn`) fleet behind an ALB + CloudFront/WAF with autoscaling, connection pooling to RDS PostgreSQL, and persistent TLS connections to ElastiCache Redis.
   - **Background job worker (`worker`)**: Container service executing long-running connector syncs, KB ingestion, vulnerability matching, report generation, and scan parsing without 45s serverless timeouts (`JOBS_MODE=celery` when Celery task queues are enabled, or isolated background worker process).
   - **Scheduler (`scheduler`)**: Single-writer EventBridge Scheduler trigger (or single-replica daemon inside private subnets) calling the HMAC-signed `/internal/jobs/run` endpoint with existing PostgreSQL transaction-scoped advisory locks to guarantee idempotency across deployments.
   - **Migrations (`migrations`)**: Dedicated one-shot ECS task running `scripts/run-migrations.sh` (`alembic upgrade head`) using `MIGRATION_DATABASE_URL` as an explicit CI/CD pipeline step *before* container rollout.

### Migration Trigger Thresholds

Move the backend (`api`, `worker`, `scheduler`) off Vercel Serverless Functions to the container platform as soon as **any one** of the following becomes true:

| Trigger | Threshold | Operational Signal |
| --- | --- | --- |
| **Long-running jobs** | Any job regularly needs **> 45 seconds** or **> 512 MB RAM** | KB advisory syncs, full tenant re-matching, assessment PDF/SARIF generation, or Tenable/CrowdStrike exports hitting HTTP 504 or slicing across too many resumable ticks. |
| **Agent / Collector fleet size** | **> 300–500 enrolled agents** (or > 10 concurrent collectors) | Sustained heartbeat/inventory ingest causing cold-start spikes, DB connection pool exhaustion, or elevated Redis fallback cache usage. |
| **Paying customers / SLA** | **First paying customer** or contractual uptime SLA (≥ 99.5% / 99.9%) | Need for Multi-AZ failover, PITR restores (RPO ≤ 5 min), guaranteed VPC isolation, WAF rate-limiting, audit-grade KMS secrets, and deterministic one-click rollbacks. |
| **Payload or egress limits** | Uploads **> 4 MB** or static egress IP required | Enterprise scan XML/JSON uploads, or customer firewalls requiring a fixed outbound NAT IP for connector/IdP allowlisting. |

### Container Platform Comparison

| Platform | Pros | Cons | Best Fit |
| --- | --- | --- | --- |
| **AWS ECS Fargate** *(Recommended)* | Native VPC isolation, RDS PostgreSQL (Multi-AZ, PITR), ElastiCache Redis, Secrets Manager + KMS, CloudFront + WAFv2, EventBridge Scheduler, ALB circuit-breaker rollbacks, predictable Enterprise/SOC 2 posture. | Higher initial Terraform setup compared to PaaS options. | **Primary production target** for paying B2B security SaaS, compliance audits, and AWS Inspector2 co-location. |
| **Render** | Very fast setup, managed Postgres + Redis, private network, blueprint IaC (`render.yaml`). | Less granular WAF/VPC/KMS controls; higher per-GB egress and managed DB cost at large scale. | Fast transitional step (first 1–3 paying pilot customers) before full AWS ECS adoption. |
| **Fly.io** | Low-latency multi-region containers, fast deploys, good agent ingest locality. | Managed Postgres requires extra operational attention (backup/HA) compared to RDS; fewer native enterprise WAF/IAM primitives. | Globally distributed edge ingest gateways. |
| **Railway** | Minimal ops overhead, fast preview environments. | Weaker enterprise compliance story, private networking/KMS/WAF limitations for SOC 2/ISO 27001 customers. | Early staging/internal sandboxes only. |

### Production Reference Architecture

```mermaid
flowchart TB
    Browser["Browser / Mobile App"] -->|HTTPS TLS 1.3| Vercel["Vercel Global CDN<br/>(Static React SPA)"]
    Browser -->|HTTPS API + HttpOnly Cookie| CF["CloudFront CDN + AWS WAFv2<br/>(CRS, SQLi, IP Reputation, Rate Limits)"]
    Agents["Endpoint Agents &<br/>Kavach Collectors"] -->|HTTPS TLS 1.2+ / mTLS<br/>+ X-Kavach-Proxy-Secret| CF

    CF -->|Origin Prefix List Only<br/>+ Custom Proxy Header| ALB["Application Load Balancer<br/>(Public Subnets, Multi-AZ)"]

    subgraph VPC["VPC (Isolated per Environment: Staging / Production)"]
        direction TB
        ALB -->|HTTP 8000 /health| API["ECS Fargate: api<br/>(Private Subnets, Autoscaled)"]
        EB["EventBridge Scheduler"] -->|Signed /internal/jobs/run| Sched["ECS Fargate: scheduler<br/>(Single-Writer, Private Subnet)"]
        Sched --> API
        Worker["ECS Fargate: worker<br/>(Private Subnets, Autoscaled)"]
        Migrate["ECS One-Shot Task: migrations<br/>(CI/CD Pipeline Step Only)"]

        API --> RDS[("RDS PostgreSQL 16<br/>(Isolated Subnets, KMS, PITR,<br/>Multi-AZ in Prod, rds.force_ssl=1)")]
        Worker --> RDS
        Sched --> RDS
        Migrate -->|"MIGRATION_DATABASE_URL<br/>(owner/DDL role)"| RDS

        API --> Redis[("ElastiCache Redis 7<br/>(Isolated Subnets, TLS, Auth Token,<br/>Multi-AZ Failover in Prod)")]
        Worker --> Redis

        API --> SM["AWS Secrets Manager + KMS CMK"]
        Worker --> SM
        Sched --> SM
        Migrate --> SM
        VPCe["VPC Endpoints<br/>(ECR, S3, CloudWatch Logs, Secrets Manager)"]
    end
```

---

## 2. Monthly Cost Estimate (USD)

Estimates reflect **AWS `ap-southeast-1` (Singapore)** or **`us-east-1` (N. Virginia)** on-demand pricing (Savings Plans / 1-year Reserved Instances reduce compute + RDS costs by ~25–35%). Network egress and WAF requests vary with scan/report volume.

| Line Item | Small<br/>*(1–5 tenants, ~200 agents, light HA / single-AZ)* | Medium<br/>*(15–50 tenants, ~2,500 agents, Multi-AZ HA)* | Large<br/>*(100+ tenants, ~15,000+ agents, Multi-AZ + Replica)* |
| --- | ---: | ---: | ---: |
| **Vercel (Frontend Static SPA)** | $20 *(Pro, 1 seat)* | $60 *(Pro, 3 seats)* | $250 *(Pro/Enterprise + bandwidth)* |
| **ECS Fargate — API Service** | $35 *(2 × 0.25 vCPU / 0.5 GB)* | $140 *(2–6 × 0.5 vCPU / 1 GB)* | $560 *(4–12 × 1 vCPU / 2 GB)* |
| **ECS Fargate — Worker Service** | $20 *(1 × 0.25 vCPU / 0.5 GB)* | $110 *(2 × 0.5 vCPU / 1 GB)* | $420 *(4–8 × 1 vCPU / 2 GB)* |
| **ECS Fargate — Scheduler** | $5 *(EventBridge + tiny task)* | $10 *(EventBridge + task)* | $20 *(EventBridge + dedicated tick)* |
| **RDS PostgreSQL 16 (Paid, PITR)** | $45 *(db.t4g.small Single-AZ, 50 GB gp3, 14d PITR)* | $360 *(db.r6g.large Multi-AZ, 200 GB gp3, 35d PITR)* | $1,350 *(db.r6g.xlarge Multi-AZ + 1 read replica, 1 TB gp3, 35d PITR)* |
| **ElastiCache Redis 7 (TLS)** | $25 *(1 × cache.t4g.small)* | $145 *(2 × cache.t4g.medium Multi-AZ)* | $520 *(2 × cache.r6g.large Multi-AZ)* |
| **ALB + NAT Gateways + VPC Endpoints** | $75 *(1 ALB, 1 NAT, minimal VPCe)* | $165 *(1 ALB, 2 NATs, ECR/S3/Logs/SM VPCe)* | $280 *(1 ALB, 3 NATs, VPCe + data processing)* |
| **CloudFront CDN + AWS WAFv2** | $25 *(WAF ACL + 4 rules + low reqs)* | $95 *(WAF + bot/rate rules + moderate reqs)* | $320 *(high API/agent request volume)* |
| **Secrets Manager + KMS CMK** | $12 *(~2 keys, ~12 secrets)* | $18 *(separate env keys + rotation)* | $30 *(extra tenant/audit keys)* |
| **CloudWatch Logs / Alarms / Backups** | $15 *(30d retention + S3 export)* | $65 *(90d retention + RDS snapshots)* | $240 *(90d+ retention + log archive)* |
| **Observability (Sentry + Uptime)** | $26 *(Team tier)* | $80 *(Business/scaled events)* | $250 *(High event/trace volume)* |
| **Estimated Monthly Total** | **~$303 / mo** | **~$1,248 / mo** | **~$4,260 / mo** |

> **Cost Optimization Notes:**
> - **VPC Interface Endpoints** (ECR, S3, CloudWatch Logs, Secrets Manager) eliminate NAT Gateway per-GB charges for container pulls and log shipping.
> - **1-Year Compute Savings Plan + RDS Reserved Instances** cut Medium to **~$920/mo** and Large to **~$3,050/mo**.
> - **Staging Environment** mirrors production topology at Small/minimal sizing (~$160–$220/mo, optional scheduled scale-to-zero for worker/extra API task outside business hours).
> - **Transitional PaaS Option (1–3 pilot customers before AWS ECS):** Render Starter/Standard services (API + worker + cron + managed Postgres with PITR + Key Value) run roughly **$55–$130/mo** plus **$20/mo** Vercel Pro, avoiding initial VPC/ALB/NAT overhead while removing serverless payload/timeout ceilings.

---

## 3. Environment Isolation (`staging` vs `production`)

Staging and production **never** share databases, Redis clusters, KMS keys, Terraform state, IAM credentials, or cryptographic signing keys.

| Dimension | Staging (`infra/terraform/environments/staging`) | Production (`infra/terraform/environments/production`) |
| --- | --- | --- |
| **AWS Account / State** | Dedicated AWS account (or isolated state prefix `staging/terraform.tfstate`) with separate DynamoDB lock table | Dedicated AWS account (recommended) and separate encrypted S3 state bucket + lock table |
| **VPC CIDR** | `10.20.0.0/16` (2 AZs, 1 NAT Gateway) | `10.10.0.0/16` (2–3 AZs, 1 NAT per AZ) |
| **RDS PostgreSQL 16** | `db.t4g.small`, Single-AZ, 14-day PITR, KMS CMK (staging), `rds.force_ssl=1` | `db.r6g.large`, **Multi-AZ**, **35-day PITR**, **deletion protection enabled**, Performance Insights, KMS CMK (prod), `rds.force_ssl=1` |
| **ElastiCache Redis 7** | `cache.t4g.small`, 1 node, TLS + auth token | `cache.t4g.medium`, **2-node Multi-AZ automatic failover**, TLS + auth token, daily snapshots |
| **ECS Services** | API min 1 / max 3, Worker min 1 / max 2, ECS logs 30 days | API **min 2 / max 10**, Worker min 1 / max 6, ECS logs **90 days**, ECS Exec disabled |
| **Database Roles** | Separate `kavach_app` (`NOBYPASSRLS`) & owner role | Separate `kavach_app` (`NOBYPASSRLS`) & owner role |
| **Secrets & Keys** | Staging-only `SECRET_KEY`, `ENCRYPTION_KEY`, `INTERNAL_JOB_SECRET`, `TRUSTED_MTLS_PROXY_SECRET` | Prod-only secrets in KMS-encrypted Secrets Manager; offline CI Ed25519 agent release key |
| **CloudFront / WAF** | WAF enabled (`count` optional for testing, rate rules active) | WAF **block mode** (`CRS`, `KnownBadInputs`, `SQLi`, `IPReputation`, rate rules) |
| **Vercel Frontend** | Preview/Staging deployment pointing to `https://api-staging.kavach.example.com` | Production deployment pointing to `https://api.kavach.example.com` |

---

## 4. Zero-Downtime Deployments

### 4.1 Expand / Contract Database Migrations

Because rolling ECS deployments briefly run **version `N` and version `N+1` simultaneously** against the same PostgreSQL schema, **all migrations must be backwards-compatible** with the currently running API/worker code:

| Change Type | Safe (Expand Phase) | Unsafe (Requires Separate Contract Phase) |
| --- | --- | --- |
| **Add column** | Nullable column, or `DEFAULT` without locking large table rewrite | `NOT NULL` column with no default |
| **Rename column** | Add new column → dual-write in app → backfill → switch reads → drop old in later release | `ALTER TABLE ... RENAME COLUMN` |
| **Drop column / table** | Stop referencing in app release `N`, drop in contract release `N+1` | Dropping while running containers still `SELECT`/reference it |
| **Change column type** | Add new column + backfill + swap reads | `ALTER COLUMN ... TYPE` (table rewrite + lock) |
| **Add index** | `CREATE INDEX CONCURRENTLY` (with `autocommit_block()`) | Blocking `CREATE INDEX` on hot tables |
| **Add RLS policy** | `ENABLE ROW LEVEL SECURITY` + `FORCE ROW LEVEL SECURITY` + policies in same transaction as table creation | Disabling or loosening existing tenant policies |

Automated CI guard: `scripts/check_expand_contract.py` statically scans new Alembic revisions in `backend/alembic/versions/` and fails the build if destructive DDL (`drop_table`, `drop_column`, `DROP TABLE`, `DROP COLUMN`, `RENAME COLUMN`, `ALTER COLUMN ... TYPE`) appears without an explicit `# allow-contract-phase: <reason>` annotation.

### 4.2 Dedicated Pipeline Migration Step

Migrations **never** run at container startup (which causes race conditions across multiple API replicas and violates least privilege because `kavach_app` has `NOBYPASSRLS` and no DDL rights).

Instead, CI/CD runs:
1. Build & push immutable Docker image tagged `git-<sha>` (and digest) to ECR.
2. Execute `scripts/check_expand_contract.py` against changed migration files.
3. Run a **one-shot ECS Fargate task** (`migrations` task definition) overriding the container command with `scripts/run-migrations.sh` and injecting **`MIGRATION_DATABASE_URL`** (owner/DDL role from Secrets Manager).
4. Wait for task exit code `0`. If migration fails, **abort deployment immediately** — running API/worker/scheduler services are untouched.

### 4.3 Health-Checked Rolling Releases & Circuit Breaker

All three probe endpoints in `backend/app/api/health.py` serve distinct roles:
- **`/live`**: Zero-dependency process liveness check (container healthcheck inside Docker / ECS).
- **`/health`**: Fast DB connectivity check returning `503` on failure (used by the **ALB target group** so a transient Redis blip does not drain healthy API containers).
- **`/ready`**: Checks **both** PostgreSQL and Redis (used by post-deploy CI/CD smoke tests).

ECS Deployment Configuration:
- `minimum_healthy_percent = 100` (never terminate an old healthy task until a new task passes `/health`).
- `maximum_percent = 200` (start new task wave alongside old tasks).
- `deregistration_delay = 30s` (matches uvicorn `--timeout-graceful-shutdown 30` so in-flight requests drain cleanly on `SIGTERM`).
- `deployment_circuit_breaker { enable = true, rollback = true }` (ECS automatically rolls back to the previous task definition if new tasks fail to stabilize).

### 4.4 One-Click Rollback Procedure

- **Workflow:** `.github/workflows/rollback.yml` (`workflow_dispatch`).
- **Inputs:** `environment` (`staging` or `production`), `service` (`all`, `api`, `worker`, or `scheduler`), and optional `image_tag` / `task_definition_revision` (defaults to the previous ACTIVE revision).
- **Behavior:**
  1. Re-points selected ECS service(s) to the previous known-good task definition revision.
  2. Waits for `aws ecs wait services-stable`.
  3. Runs post-rollback smoke tests against `/health` and `/ready`.
  4. **Never runs destructive `alembic downgrade` automatically.** Because migrations follow expand/contract, the previous image remains schema-compatible.
- **Catastrophic Data Loss Recovery:** Use **RDS Point-in-Time Recovery (PITR)** to restore to a new DB instance at any second within the 35-day retention window, verify RLS and schema counts, then update the Secrets Manager DB endpoint (see [docs/ops/disaster-recovery-runbook.md](./ops/disaster-recovery-runbook.md)).
- **Rehearsal Status:** See [docs/ops/deployment-rehearsal-report.md](./ops/deployment-rehearsal-report.md) for local verification checks and live staging rehearsal commands.

### 4.5 GitHub Actions Workflows Summary

| Workflow | Trigger | Purpose |
| --- | --- | --- |
| `.github/workflows/deploy-staging.yml` | Push to `main` (backend/infra) or manual | Build & push immutable SHA image → expand/contract check → ECS migration task → rolling deploy (`api`, `worker`, `scheduler`) → `/health` & `/ready` smoke test. |
| `.github/workflows/deploy-production.yml` | Release tag `v*` or manual (protected by GitHub `production` environment approval) | Verify image in ECR → expand/contract check → ECS migration task → rolling deploy → `/health` & `/ready` smoke test. |
| `.github/workflows/rollback.yml` | Manual (`workflow_dispatch`) | One-click ECS rollback to previous known-good task definition (no DB downgrade). |
| `.github/workflows/nightly-db-backup.yml` | Cron (nightly + weekly drill) | Secondary encrypted off-site logical backup (`age` + S3/R2) & automated weekly restore drill. |

---

## 5. Production Configuration Checklist

Every environment variable read by Kavach backend (`backend/app/core/config.py`), migrations (`backend/alembic/env.py`, `backend/scripts/vercel_migrate.py`), and frontend (`frontend/` / `src/`) is cataloged below.

**Ownership Legend:**
- **Platform/SRE:** VPC, RDS, Redis, ECS, CloudFront/WAF, Secrets Manager, DNS, Observability.
- **Security:** Cryptographic signing keys, encryption keys, OIDC/mTLS secrets, RBAC/rate-limit policy, release signing keys.
- **Product/Ops:** Business tuning intervals, SMTP notifications, KB feed selection, feature limits.
- **CI/CD:** Build-time injected version/release metadata and deployment gates.

### 5.1 Core Application & API Metadata

| Variable | Required in Prod | Secret | Owner | Rotation Cadence & Procedure |
| --- | :---: | :---: | --- | --- |
| `APP_NAME` | No (default `Kavach`) | No | Product/Ops | Static. Update via Terraform/task def if rebranded. |
| `APP_VERSION` | No (default `0.1.0`) | No | CI/CD | Updated per release tag during image build/deploy. |
| `API_VERSION` | No (default `2026-12-01`) | No | Product/Ops | Date-stamped contract header (`X-API-Version`); bump only on breaking API contract changes. |
| `APP_ENV` | **Yes** (`production`) | No | Platform/SRE | Static per environment (`staging` vs `production`). Enforces strict fail-fast startup validation. |
| `API_V1_PREFIX` | No (default `/api/v1`) | No | Platform/SRE | Static (`/api/v1`). |
| `LOG_LEVEL` | No (default `INFO`) | No | Platform/SRE | Keep `INFO` in prod; change temporarily to `DEBUG` via task def update during incident triage. |
| `ENABLE_API_DOCS` | **Yes** (`false`) | No | Security | Static `false` in production (hides `/docs` and `/openapi.json`). |

### 5.2 Security, JWT, Encryption & Cookies

| Variable | Required in Prod | Secret | Owner | Rotation Cadence & Procedure |
| --- | :---: | :---: | --- | --- |
| `SECRET_KEY` | **Yes** (≥32 chars) | **Yes** | Security | **Every 90 days** or immediately on suspected leak. Update in Secrets Manager & force ECS redeploy. Active JWT access tokens & TOTP ciphertext re-encryption handled per [secrets-rotation-runbook.md](./ops/secrets-rotation-runbook.md). |
| `ENCRYPTION_KEY` | **Yes** (≥32 chars or `kid:secret`) | **Yes** | Security | **Every 90–180 days.** Zero-downtime dual-key rotation: move old value to `ENCRYPTION_PREVIOUS_KEYS`, set new `kid:secret` in `ENCRYPTION_KEY`, redeploy, run `backend/scripts/rotate_secrets.py` to re-encrypt connector credentials, then remove old key. |
| `ENCRYPTION_PREVIOUS_KEYS` | No (rotation only) | **Yes** | Security | Populated temporarily during `ENCRYPTION_KEY` rotation; clear once all rows use the active `kid`. |
| `JWT_ISSUER` | No (default `kavach-api`) | No | Security | Static per environment (e.g. `kavach-api-prod`). Changing invalidates all active tokens. |
| `ACCESS_TOKEN_EXPIRE_MINUTES` | No (default `15`) | No | Security | Review semi-annually (range 1–60; keep ≤15 in prod). |
| `MFA_CHALLENGE_EXPIRE_MINUTES` | No (default `5`) | No | Security | Review semi-annually (range 1–15; keep ≤5 in prod). |
| `REFRESH_TOKEN_EXPIRE_DAYS` | No (default `7`) | No | Security | Review semi-annually (range 1–30). |
| `REFRESH_COOKIE_NAME` | No (default `kavach_refresh_token`) | No | Security | Static; prefix with `__Host-` if same-origin path `/`. |
| `CSRF_COOKIE_NAME` | No (default `kavach_csrf_token`) | No | Security | Static companion cookie for double-submit CSRF protection. |
| `REFRESH_COOKIE_SECURE` | **Yes** (`true`) | No | Security | Static `true` in staging/production (HTTPS enforced). |
| `REFRESH_COOKIE_SAMESITE` | No (default `lax`) | No | Security | Static `lax` (or `strict` if same-site; `none` only if required cross-site with `Secure=true`). |
| `REFRESH_COOKIE_PATH` | No (default `/api/v1/auth`) | No | Security | Static; scoped strictly under `{API_V1_PREFIX}/auth`. |

### 5.3 CORS, Origin, Proxy Trust & Request Limits

| Variable | Required in Prod | Secret | Owner | Rotation Cadence & Procedure |
| --- | :---: | :---: | --- | --- |
| `CORS_ORIGINS` | **Yes** (HTTPS, no `*`) | No | Security | Static allowlist of frontend origins (e.g. `https://app.kavach.example.com`). Update via Terraform on domain changes. |
| `FRONTEND_URL` | **Yes** (HTTPS) | No | Platform/SRE | Static public SPA origin used for onboarding invite links. |
| `TENANT_INVITE_EXPIRE_HOURS` | No (default `48`) | No | Security | Review annually (range 1–168). |
| `TRUST_PROXY_HEADERS` | **Yes** (`true` behind ALB/CloudFront) | No | Platform/SRE | Set `true` **only** when ALB/CloudFront overwrites `X-Forwarded-For` and direct ECS ingress is blocked by Security Group. |
| `TRUSTED_MTLS_PROXY_SECRET` | **Yes** (for mTLS headers, ≥32 bytes) | **Yes** | Security | **Every 90 days.** Rotate using dual-step or synchronized update across Secrets Manager (ECS origin) and CloudFront/edge proxy origin custom header (`X-Kavach-Proxy-Secret`). |
| `MAX_REQUEST_BODY_BYTES` | No (default `1048576`) | No | Platform/SRE | Static 1 MiB JSON cap; adjust only after DoS load review. |
| `MAX_UPLOAD_REQUEST_BODY_BYTES` | No (default `4500000`) | No | Platform/SRE | Raise on ECS when large offline scan XML/JSON uploads are enabled. |

### 5.4 Database & Redis

| Variable | Required in Prod | Secret | Owner | Rotation Cadence & Procedure |
| --- | :---: | :---: | --- | --- |
| `DATABASE_URL` | **Yes** (`kavach_app` `NOBYPASSRLS`) | **Yes** | Platform/SRE | **Every 90 days** (or automatic RDS secret rotation). Must use non-owner `NOBYPASSRLS` role so PostgreSQL RLS cannot be bypassed; enforce `?sslmode=require`. |
| `MIGRATION_DATABASE_URL` | **Yes** (migrations task only) | **Yes** | Platform/SRE | **Every 90 days** / RDS `manage_master_user_password` automatic rotation. Injected **only** into the one-shot `migrations` ECS task definition — **never** into `api` or `worker`. |
| `DATABASE_URL_UNPOOLED` | No (legacy Vercel fallback) | **Yes** | Platform/SRE | Used by `backend/scripts/vercel_migrate.py` when `MIGRATION_DATABASE_URL` is absent; omit on ECS. |
| `REDIS_URL` | **Yes** (`rediss://`) | **Yes** | Platform/SRE | **Every 90 days.** Update ElastiCache auth token (`transit_encryption_enabled=true`) and Secrets Manager secret, then roll ECS tasks. |
| `READINESS_TIMEOUT_SECONDS` | No (default `2.0`) | No | Platform/SRE | Static fast-fail timeout for `/health` and `/ready` probes. |

### 5.5 Brute-Force Lockout & Rate Limiting

| Variable | Required in Prod | Secret | Owner | Rotation Cadence & Procedure |
| --- | :---: | :---: | --- | --- |
| `MAX_FAILED_LOGIN_ATTEMPTS` | No (default `5`) | No | Security | Review annually. |
| `ACCOUNT_LOCKOUT_MINUTES` | No (default `15`) | No | Security | Review annually. |
| `AUTH_RATE_LIMIT_REQUESTS` | No (default `10`) | No | Security | Review after pen-test / auth traffic baseline. |
| `AUTH_RATE_LIMIT_WINDOW_SECONDS` | No (default `60`) | No | Security | Paired with `AUTH_RATE_LIMIT_REQUESTS`. |
| `TENANT_API_RATE_LIMIT_REQUESTS` | No (default `120`) | No | Platform/SRE | Tune per tier / fleet burst characteristics. |
| `TENANT_API_RATE_LIMIT_WINDOW_SECONDS` | No (default `60`) | No | Platform/SRE | Paired with `TENANT_API_RATE_LIMIT_REQUESTS`. |
| `IP_API_RATE_LIMIT_REQUESTS` | No (default `240`) | No | Security | Aligned with AWS WAFv2 IP rate-based rules. |
| `IP_API_RATE_LIMIT_WINDOW_SECONDS` | No (default `60`) | No | Security | Paired with `IP_API_RATE_LIMIT_REQUESTS`. |

### 5.6 OIDC Identity Provider (Optional, Required When `AUTH_PROVIDER=oidc`)

| Variable | Required in Prod | Secret | Owner | Rotation Cadence & Procedure |
| --- | :---: | :---: | --- | --- |
| `AUTH_PROVIDER` | No (default `local`) | No | Security | `local` (Argon2id + TOTP MFA) or `oidc`. |
| `OIDC_ISSUER_URL` | Conditional (`oidc`) | No | Security | Update only on IdP tenant migration. |
| `OIDC_CLIENT_ID` | Conditional (`oidc`) | No | Security | Public/PKCE client identifier registered at IdP. |
| `OIDC_AUDIENCE` | Conditional (`oidc`) | No | Security | Expected JWT `aud` claim from IdP. |
| `OIDC_JWKS_URL` | Conditional (`oidc`) | No | Security | IdP JWKS HTTPS endpoint; key rollover happens automatically via JWKS cache. |
| `OIDC_AUTHORIZE_URL` | Conditional (`oidc`) | No | Security | IdP OAuth2 authorization endpoint. |
| `OIDC_TOKEN_URL` | Conditional (`oidc`) | No | Security | IdP token exchange endpoint. |
| `OIDC_REDIRECT_URIS` | Conditional (`oidc`) | No | Security | Exact comma-separated allowlist (web + mobile deep link). |
| `OIDC_SCOPES` | No (default `openid email profile`) | No | Security | Least-privilege identity scopes. |
| `OIDC_PKCE_STATE_EXPIRE_MINUTES` | No (default `10`) | No | Security | Range 1–30. |

### 5.7 AWS Cross-Account STS & Connectors

| Variable | Required in Prod | Secret | Owner | Rotation Cadence & Procedure |
| --- | :---: | :---: | --- | --- |
| `CONNECTOR_TIME_BUDGET_SECONDS` | No (default `40.0`) | No | Platform/SRE | Range 5–55s for serverless ticks; may increase on dedicated workers once code supports larger ceiling. |
| `AWS_ACCESS_KEY_ID` | No *(prefer ECS Task Role!)* | **Yes** | Platform/SRE | **Prefer IAM ECS Task Role (zero static keys).** If static keys are ever required outside AWS, rotate every 90 days via IAM. |
| `AWS_SECRET_ACCESS_KEY` | No *(prefer ECS Task Role!)* | **Yes** | Platform/SRE | Omit on ECS Fargate (IAM Task Role provides short-lived rotating STS credentials). |
| `AWS_SESSION_TOKEN` | No | **Yes** | Platform/SRE | Ephemeral federated token only; leave empty on ECS. |
| `AWS_KAVACH_PRINCIPAL_ARN` | Recommended | No | Platform/SRE | ECS Task Role ARN shown to customers in AWS Inspector2 trust policy instructions. |
| `AWS_STS_DEFAULT_REGION` | No (default `ap-southeast-1`) | No | Platform/SRE | Match primary AWS deployment region. |

### 5.8 Background Jobs & Scans

| Variable | Required in Prod | Secret | Owner | Rotation Cadence & Procedure |
| --- | :---: | :---: | --- | --- |
| `JOBS_MODE` | No (`inline` default; `celery` with broker) | No | Platform/SRE | Switch to `celery` only after worker Celery entrypoint is active; keep aligned with `worker` service command. |
| `CELERY_BROKER_URL` | Conditional (`celery`) | **Yes** | Platform/SRE | Points to dedicated Redis DB index or ElastiCache endpoint (`rediss://`); rotate with `REDIS_URL`. |
| `CELERY_RESULT_BACKEND` | Conditional (`celery`) | **Yes** | Platform/SRE | Paired with `CELERY_BROKER_URL`; rotate with `REDIS_URL`. |
| `SCAN_MAX_UPLOAD_BYTES` | No (default `2097152`) | No | Product/Ops | Default 2 MiB; keep ≤ `MAX_UPLOAD_REQUEST_BODY_BYTES`. |

### 5.9 Kavach Collector & Endpoint Agent Channel

| Variable | Required in Prod | Secret | Owner | Rotation Cadence & Procedure |
| --- | :---: | :---: | --- | --- |
| `COLLECTOR_OFFLINE_THRESHOLD_SECONDS` | No (default `180`) | No | Platform/SRE | Alerting threshold for offline collector heartbeat. |
| `COLLECTOR_ENROLLMENT_TTL_HOURS` | No (default `24`) | No | Security | Single-use collector bootstrap token TTL. |
| `COLLECTOR_CREDENTIAL_TTL_DAYS` | No (default `30`) | No | Security | Short-lived collector cert/credential TTL; auto-rotates before expiry. |
| `COLLECTOR_ROTATION_GRACE_MINUTES` | No (default `15`) | No | Security | Dual-cred overlap window during collector rotation. |
| `COLLECTOR_DEFAULT_RATE_LIMIT_PER_MINUTE` | No (default `60`) | No | Security | Per-collector request ceiling. |
| `COLLECTOR_CONFIG_SIGNING_KEY` | **Recommended** | **Yes** | Security | **Every 180 days.** HMAC/signing key for collector job & config envelopes; rotate alongside `AGENT_CONFIG_SIGNING_KEY` with planned grace window. |
| `AGENT_ENROLLMENT_DEFAULT_TTL_MINUTES` | No (default `15`) | No | Security | Keep tight (≤15 min) for stolen-token blast-radius control. |
| `AGENT_ENROLLMENT_MAX_TTL_HOURS` | No (default `24`) | No | Security | Hard ceiling on enrollment token lifetime. |
| `AGENT_CERT_TTL_DAYS` | No (default `7`) | No | Security | Short-lived mTLS/PoP agent leaf identity TTL. |
| `AGENT_ROTATION_GRACE_MINUTES` | No (default `15`) | No | Security | Overlap window during automated agent key rotation. |
| `AGENT_OFFLINE_THRESHOLD_SECONDS` | No (default `300`) | No | Platform/SRE | Fleet health dashboard offline threshold. |
| `AGENT_MAX_RETAINED_SNAPSHOTS` | No (default `5`) | No | Product/Ops | Storage bounding per enrolled agent. |
| `AGENT_CONFIG_SIGNING_KEY` | **Recommended** | **Yes** | Security | **Every 180 days.** Signs agent remote config payloads; schedule grace period for fleet poll. |
| `AGENT_RELEASE_SIGNING_PRIVATE_KEY` | **Must be EMPTY in API prod** | **Yes** | Security | **Offline CI/CD HSM or GitHub Actions `agent-release` environment secret ONLY.** Rotate annually via new key ID (`kid`) published first in `AGENT_RELEASE_SIGNING_PUBLIC_KEYS`. |
| `AGENT_RELEASE_SIGNING_PUBLIC_KEYS` | **Yes** (when auto-update enabled) | No | Security | Comma-separated `<kid>:<base64url_pubkey>`. To rotate: append new `kid`, wait for fleet upgrade, then retire old `kid`. |
| `AGENT_RELEASE_ALLOWED_DOWNLOAD_HOSTS` | No (default GitHub + Kavach CDN) | No | Security | Strict allowlist preventing SSRF / untrusted binary redirect attacks. |
| `AGENT_MIN_SUPPORTED_VERSION` | No | No | Security | Emergency minimum semver floor enforced during agent heartbeat/update checks. |

### 5.10 Scheduler (`/internal/jobs/run`)

| Variable | Required in Prod | Secret | Owner | Rotation Cadence & Procedure |
| --- | :---: | :---: | --- | --- |
| `INTERNAL_JOB_SECRET` | **Yes** (≥32 chars) | **Yes** | Security | **Every 90 days.** Update identically in Secrets Manager (API) and EventBridge/scheduler caller (or GitHub secret for fallback workflow); redeploy atomically. |
| `SCHEDULER_INVOCATION_BUDGET_SECONDS` | No (default `40.0`) | No | Platform/SRE | Time budget per tick (range 5–55s). |
| `SCHEDULER_MAX_CONNECTORS_PER_CALL` | No (default `5`) | No | Platform/SRE | Tune based on connector concurrency & DB pool size. |
| `SCHEDULER_STUCK_RUN_TIMEOUT_SECONDS` | No (default `600`) | No | Platform/SRE | Threshold to reap orphaned `running` sync runs. |
| `SCHEDULER_FAILURE_ALERT_THRESHOLD` | No (default `3`) | No | Product/Ops | Consecutive failures before opening alert. |
| `SCHEDULER_BACKOFF_BASE_MINUTES` | No (default `15`) | No | Platform/SRE | Exponential retry backoff floor. |
| `SCHEDULER_BACKOFF_MAX_HOURS` | No (default `24`) | No | Platform/SRE | Exponential retry backoff cap. |
| `SCHEDULER_REPLAY_WINDOW_SECONDS` | No (default `300`) | No | Security | HMAC timestamp skew window (range 30–900s). |

### 5.11 Threat Intelligence, Knowledge Base & Matching Engine

| Variable | Required in Prod | Secret | Owner | Rotation Cadence & Procedure |
| --- | :---: | :---: | --- | --- |
| `NVD_API_KEY` | Recommended | **Yes** | Product/Ops | **Annually** or on revocation (raises NVD rate limit 10×). Rotate in Secrets Manager + force ECS reload. |
| `ENRICHMENT_NVD_SYNC_INTERVAL_HOURS` | No (default `6`) | No | Product/Ops | Tune based on advisory freshness SLA. |
| `ENRICHMENT_KEV_SYNC_INTERVAL_HOURS` | No (default `12`) | No | Product/Ops | CISA KEV catalog sync cadence. |
| `ENRICHMENT_EPSS_SYNC_INTERVAL_HOURS` | No (default `24`) | No | Product/Ops | FIRST EPSS daily score update cadence. |
| `KB_AUTO_DISCOVER_FROM_INVENTORY` | No (default `true`) | No | Product/Ops | Keeps DB footprint compact by tracking active ecosystems/distros. |
| `KB_ENABLED_SOURCES` | No (all enabled) | No | Product/Ops | Comma-separated active feed identifiers. |
| `KB_ENABLED_ECOSYSTEMS` | No (empty = auto) | No | Product/Ops | Pin mandatory ecosystems before first agent reports them. |
| `KB_ENABLED_DISTROS` | No (empty = auto) | No | Product/Ops | Pin mandatory OS distros before first agent reports them. |
| `KB_PRUNE_UNUSED_RANGES` | No (default `true`) | No | Platform/SRE | Set `false` if pre-warming KB for offline/new tenants. |
| `KB_EPSS_STORE_ALL` | No (default `false`) | No | Platform/SRE | Set `true` only on Medium/Large RDS tiers if full ~260k EPSS dataset is desired. |
| `KB_FAILURE_ALERT_THRESHOLD` | No (default `3`) | No | Product/Ops | Alert threshold for broken upstream advisory feeds. |
| `KB_OSV_SYNC_INTERVAL_HOURS` | No (default `2`) | No | Product/Ops | OSV feed cadence. |
| `KB_DISTRO_SYNC_INTERVAL_HOURS` | No (default `6`) | No | Product/Ops | Debian/Ubuntu/RHEL/Rocky/Alpine feed cadence. |
| `KB_MSRC_SYNC_INTERVAL_HOURS` | No (default `12`) | No | Product/Ops | Microsoft MSRC feed cadence. |
| `KB_MAX_DOWNLOAD_BYTES` | No (default `32 MiB`) | No | Security | Hard download cap protecting against zip/feed bombs. |
| `KB_MAX_DECOMPRESSED_BYTES` | No (default `96 MiB`) | No | Security | Hard decompression cap protecting container memory. |
| `MATCHING_INVOCATION_BUDGET_SECONDS` | No (default `8.0`) | No | Platform/SRE | Inline matching budget (increase for dedicated worker runs). |
| `MATCHING_ASSET_BATCH_SIZE` | No (default `25`) | No | Platform/SRE | Assets evaluated per transaction batch. |
| `MATCHING_AUTO_MATCH_ON_INGEST` | No (default `true`) | No | Product/Ops | Disables automatic re-match on ingest only during bulk DB imports. |

### 5.12 Remediation, SMTP, Dashboards & Reporting

| Variable | Required in Prod | Secret | Owner | Rotation Cadence & Procedure |
| --- | :---: | :---: | --- | --- |
| `REMEDIATION_ATTACHMENT_MAX_BYTES` | No (default `2 MiB`) | No | Product/Ops | Evidence attachment byte ceiling. |
| `SMTP_HOST` | Recommended | No | Platform/SRE | SES / Postmark / SendGrid relay hostname. |
| `SMTP_PORT` | No (default `587`) | No | Platform/SRE | `587` (STARTTLS) or `465` (SMTPS). |
| `SMTP_USERNAME` | Conditional (SMTP) | **Yes** | Platform/SRE | **Every 180 days.** Regenerate SMTP IAM credentials (SES) or API key username. |
| `SMTP_PASSWORD` | Conditional (SMTP) | **Yes** | Platform/SRE | **Every 180 days.** Update in Secrets Manager, trigger ECS reload, verify test email. |
| `SMTP_FROM_EMAIL` | Recommended | No | Product/Ops | SPF/DKIM/DMARC-verified sender (e.g. `alerts@kavach.example.com`). |
| `SMTP_USE_TLS` | No (default `true`) | No | Security | Keep `true` in production. |
| `DASHBOARD_CACHE_TTL_SECONDS` | No (default `120`) | No | Platform/SRE | Redis dashboard aggregate cache lifetime. |
| `REPORT_EXPORT_TTL_HOURS` | No (default `168`) | No | Product/Ops | Audit/export artifact retention TTL (default 7 days). |

### 5.13 Observability (Sentry)

| Variable | Required in Prod | Secret | Owner | Rotation Cadence & Procedure |
| --- | :---: | :---: | --- | --- |
| `SENTRY_DSN` | Recommended | **Yes** *(treat as sensitive)* | Platform/SRE | Rotate immediately in Sentry Project Settings if abused/flooded; update Secrets Manager. |
| `SENTRY_ENVIRONMENT` | Recommended | No | Platform/SRE | Set to `staging` or `production`. |
| `SENTRY_RELEASE` | Recommended | No | CI/CD | Set to immutable image tag / `git-<sha>` per deploy for regression tracking. |
| `SENTRY_TRACES_SAMPLE_RATE` | No (default `0.05`) | No | Platform/SRE | 5% in prod to control quota; temporarily raise during perf diagnosis. |
| `SENTRY_PROFILES_SAMPLE_RATE` | No (default `0.0`) | No | Platform/SRE | Enable temporarily (e.g. `0.05`) during CPU profiling. |
| `METRICS_ENABLED` | No (default `true`) | No | Platform/SRE | Toggle Prometheus `/metrics` exposition endpoint. |
| `METRICS_AUTH_TOKEN` | **Yes** (≥32 chars) | **Yes** | Security | **Every 90 days.** Rotate in Secrets Manager and Prometheus `credentials_file`; `/metrics` fails closed in production when unset. |
| `OTEL_EXPORTER_OTLP_ENDPOINT` | No (optional APM) | No | Platform/SRE | OTLP HTTP trace collector endpoint (e.g. Tempo / Grafana Cloud / Datadog). |
| `OTEL_SERVICE_NAME` | No (default `kavach-api`) | No | Platform/SRE | OpenTelemetry `service.name` resource attribute. |
| `OTEL_TRACES_SAMPLE_RATE` | No (default `0.05`) | No | Platform/SRE | Ratio-based trace sampling rate (0.0–1.0). |

### 5.14 Frontend (Vercel Static SPA Build-Time Variables)

| Variable | Required in Prod | Secret | Owner | Rotation Cadence & Procedure |
| --- | :---: | :---: | --- | --- |
| `VITE_API_BASE_URL` | **Yes** (HTTPS origin only) | No | Platform/SRE | Origin of CloudFront/API endpoint (e.g. `https://api.kavach.example.com`). Update in Vercel project settings + redeploy SPA. |
| `VITE_SENTRY_DSN` | Recommended | No *(public ingest DSN)* | Platform/SRE | Rotate in Sentry if spam/quota abuse occurs; redeploy SPA. |
| `VITE_DEMO_MODE` | **Must be EMPTY / unset** | No | Security | Never set `"true"` in staging/production builds (compiles out dev login demo helpers). |

### 5.15 Migration & Deployment Tooling Variables

| Variable | Required in Prod | Secret | Owner | Rotation Cadence & Procedure |
| --- | :---: | :---: | --- | --- |
| `ALEMBIC_TARGET_REVISION` | No (defaults to `head`) | No | CI/CD | Optional pinned revision override for controlled phased rollouts. |
| `VERCEL_ENV` | Legacy Vercel only | No | CI/CD | Set automatically by Vercel (`production`/`preview`). Unused on ECS. |
| `ALLOW_PREVIEW_MIGRATIONS` | **Must be `false`/unset** | No | Security | Legacy Vercel preview guard; never enable against shared databases. |
