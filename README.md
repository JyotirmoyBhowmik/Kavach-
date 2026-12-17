# Kavach — Multi-Tenant Vulnerability Management Platform

**Kavach** is an end-to-end, multi-tenant Vulnerability Management System (VMS) designed for cloud-native and hybrid environments. It unifies findings from cloud security posture/workload tools, endpoint vulnerability management platforms, manual scan reports, custom REST/webhook feeds, and outbound-only private-network collectors into a single deduplicated, threat-intelligence-enriched, risk-scored asset and remediation inventory.

---

## Table of Contents

1. [Architecture & Tech Stack](#architecture--tech-stack)
2. [Core Features](#core-features)
   - [Multi-Tenancy, PostgreSQL RLS & RBAC](#multi-tenancy-postgresql-rls--rbac)
   - [Authentication, MFA, OIDC PKCE & Mobile Readiness](#authentication-mfa-oidc-pkce--mobile-readiness)
   - [Connectors & Ingestion Pipelines](#connectors--ingestion-pipelines)
   - [Kavach Collector (Private-Network Agent)](#kavach-collector-private-network-agent)
   - [Serverless Sync Scheduler (Vercel + PostgreSQL)](#serverless-sync-scheduler-vercel--postgresql)
   - [Asset Identity Resolution & Finding Deduplication](#asset-identity-resolution--finding-deduplication)
   - [Threat Intelligence Enrichment & 0–100 Risk Scoring](#threat-intelligence-enrichment--0100-risk-scoring)
   - [Web Management Console](#web-management-console)
3. [Repository Layout](#repository-layout)
4. [Database Schema & Migrations](#database-schema--migrations)
5. [REST API Reference](#rest-api-reference)
6. [Getting Started](#getting-started)
   - [Option 1: Docker Compose (Full Local Stack)](#option-1-docker-compose-full-local-stack)
   - [Option 2: Local Development (Backend & Frontend)](#option-2-local-development-backend--frontend)
7. [Configuration & Environment Variables](#configuration--environment-variables)
8. [Serverless Deployment (Vercel + Neon + Upstash)](#serverless-deployment-vercel--neon--upstash)
9. [Security Design & Verification](#security-design--verification)
10. [Testing, Linting & CI/CD](#testing-linting--cicd)

---

## Architecture & Tech Stack

| Layer | Technology | Notes |
| --- | --- | --- |
| **API & Workers** | FastAPI (`>=0.115`), Python 3.12+, Pydantic v2, SQLAlchemy 2 Async (`asyncpg`) | Modular monolith deployed on Vercel Python Serverless (`backend/api/index.py`) or Docker/Uvicorn; optional Celery worker (`JOBS_MODE=celery`) |
| **Database** | PostgreSQL 16+ / Neon Serverless Postgres | 21 Alembic migrations with **`FORCE ROW LEVEL SECURITY`** via a `NOBYPASSRLS` application role (`kavach_app`) and `pg_trgm` performance indexes |
| **Cache & Rate Limiting** | Redis 7 / Upstash TLS Redis (`rediss://`) | Tenant-keyed dashboard metric cache and sliding-window per-IP/per-tenant rate limits with graceful fallback |
| **Web Console** | React 19, TypeScript, Vite, Tailwind CSS v4, TanStack Query, Recharts | Read-only executive dashboard, analyst dashboard, remediation Kanban, admin integration console, and accessible data-table toggles |
| **Private Collector** | Python Docker agent (`collector/`) | Outbound HTTPS only, zero inbound ports, optional mTLS, local SQLite WAL buffer |
| **Scheduler, Ops & CI/CD** | GitHub Actions (CI/CD + Cron + Nightly `age`-encrypted `pg_dump`) + Sentry + Trivy | Signed `/internal/jobs/run` execution, isolated Neon PR preview branches, weekly automated restore drills |

```mermaid
flowchart TB
  subgraph Sources["Ingestion Sources"]
    S1["Cloud & Endpoint Connectors<br/>Tenable.io · AWS Inspector2<br/>MS Defender · CrowdStrike · Generic"]
    S2["Private Network Agent<br/>Kavach Collector (Docker)<br/>Outbound HTTPS + Optional mTLS"]
    S3["Direct Scan Uploads<br/>Nessus · Trivy · Nuclei · SARIF · CSV"]
  end

  subgraph Edge["Edge & Web Console (Vercel)"]
    UI["React 19 + TypeScript SPA<br/>Executive & Analyst Dashboards<br/>Findings Kanban & Admin UI"]
  end

  subgraph API["Kavach FastAPI Modular Monolith"]
    AUTH["Auth & RBAC Layer<br/>Argon2id · TOTP MFA · OIDC PKCE<br/>Rotating Refresh Cookies · API Keys"]
    INGEST["Normalization & Identity Engine<br/>Asset Confidence Graph · Multi-Source Dedup"]
    ENRICH["Threat Intel & Risk Engine<br/>NVD 2.0 · CISA KEV · FIRST EPSS<br/>0-100 Risk Score · SLA & Exceptions"]
    WORKFLOW["Remediation, Integrations & Reporting<br/>State Machine · Jira/ServiceNow · Webhooks<br/>Streaming CSV & PDF Exports"]
    SCHED["Serverless Scheduler<br/>POST /internal/jobs/run (HMAC + Nonce)"]
  end

  subgraph Data["Backing Infrastructure"]
    PG[("Neon PostgreSQL 16<br/>FORCE Row-Level Security<br/>pg_trgm + Composite Indexes")]
    REDIS[("Upstash TLS Redis<br/>Dashboard Cache & Rate Limits")]
    SENTRY["Sentry + Structured JSON Logs"]
    R2[("Private R2 / S3 Storage<br/>Nightly age-Encrypted pg_dump")]
  end

  S1 --> INGEST
  S2 --> INGEST
  S3 --> INGEST
  UI -->|HTTPS + JWT / Cookie + CSRF| AUTH
  AUTH --> INGEST
  AUTH --> WORKFLOW
  INGEST --> ENRICH
  ENRICH --> PG
  WORKFLOW --> PG
  WORKFLOW --> REDIS
  SCHED -->|PgBouncer-Safe Advisory Locks| INGEST
  SCHED --> ENRICH
  API --> SENTRY
  PG -.->|GitHub Action Nightly Backup| R2
```

### Documentation Map

| Category | Document |
| --- | --- |
| **Architecture Decisions (ADRs)** | [`docs/adr/README.md`](./docs/adr/README.md) · [0001 Modular Monolith](./docs/adr/0001-modular-monolith.md) · [0002 FastAPI](./docs/adr/0002-fastapi-async-python.md) · [0003 PostgreSQL RLS](./docs/adr/0003-postgresql-rls-multitenancy.md) · [0004 Connector Framework](./docs/adr/0004-connector-framework.md) · [0005 Serverless Scheduling](./docs/adr/0005-serverless-scheduling.md) · [0006 Auth & RBAC](./docs/adr/0006-authentication-and-rbac.md) |
| **API Reference (Auto-Generated)** | [`docs/api/API-REFERENCE.md`](./docs/api/API-REFERENCE.md) · Generators: `backend/scripts/generate_api_docs.py` & `backend/scripts/export_openapi.py` |
| **Guides** | [Admin Guide](./docs/guides/admin-guide.md) · [User Guide by Role](./docs/guides/user-guide-by-role.md) · [Vendor Connector Setup Guides](./docs/guides/connector-setup-guides.md) |
| **Compliance & Governance** | [DPDP Act Compliance Checklist](./docs/compliance/dpdp-act-compliance-checklist.md) · [ISO 27001 Annex A & SOC 2 Control Mapping](./docs/compliance/iso27001-soc2-control-mapping.md) |
| **Operations & Performance** | [Branch Protection & Quality Gates](./docs/ops/branch-protection-and-quality-gates.md) · [Observability & Uptime](./docs/ops/observability-and-uptime.md) · [Backup & Restore](./docs/ops/backup-and-restore.md) · [Disaster Recovery](./docs/ops/disaster-recovery-runbook.md) · [Secrets Rotation](./docs/ops/secrets-rotation-runbook.md) · [Incident Response](./docs/ops/incident-response-checklist.md) · [Free-Tier Scaling Guide](./docs/ops/free-tier-scaling-guide.md) · [Performance & EXPLAIN Tuning](./docs/performance-and-load-testing.md) |

---

## Core Features

### Multi-Tenancy, PostgreSQL RLS & RBAC

- **Database-Enforced Isolation**: Every tenant-owned table enforces PostgreSQL Row-Level Security bound transactionally via `SET LOCAL app.current_tenant_id`. The runtime database role uses `NOBYPASSRLS`, while migrations run separately via `MIGRATION_DATABASE_URL`.
- **Organizational Hierarchy**: Tenants (`tenants`) contain **Domains** (`domains`) and **Groups** (`groups`). Assets and connectors are owned by groups (`owner_group_id`).
- **Role-Based Access Control (RBAC)**:
  - `tenant_admin`: Full tenant administration (users, groups, connectors, collectors, risk scoring weights, manual enrichment syncs, merge/split approvals).
  - `analyst`: Triage vulnerabilities, inspect asset/finding details, upload scans, manage remediation workflows within authorized groups.
  - `remediator`: View assigned group assets/findings and update remediation state.
  - `auditor`: Read-only access across compliance views, connector configuration metadata, alerts, and immutable audit logs.
  - `executive`: Tenant-wide posture metrics and executive dashboard summaries.
- **Immutable Audit Trail (`audit_logs`)**: Logs authentication events, access denials, connector credential changes, collector enrollment/revocation, asset merges/splits, risk scoring weight updates, and manual feed sync triggers—with automatic secret redaction.

### Authentication, MFA, OIDC PKCE & Mobile Readiness

- **Local Authentication**: Argon2id password hashing (`argon2-cffi`), account lockout after configurable failed attempts, single-use tenant admin invite tokens, and forced password rotation flags.
- **MFA & Recovery**: Time-based OTP (`pyotp`) setup, verification challenges, and hashed single-use recovery codes.
- **Pluggable OIDC + PKCE (`S256`)**: Supports enterprise IdPs (Keycloak, Auth0, etc.) via JWKS signature verification and strict redirect URI allowlisting (`https://` and custom mobile deep-link schemes like `kavach://auth/callback`).
- **Device Sessions & Push Notifications**: Rotating `HttpOnly` refresh cookies (for web) alongside token family tracking (`device_sessions`), FCM/APNs push token registration (`push_tokens`), per-user notification preferences, quiet hours, and `X-API-Version` / `ETag` (`304 Not Modified`) headers for mobile clients.

### Connectors & Ingestion Pipelines

All connector credentials are encrypted at rest with **AES-256-GCM** (`ENCRYPTION_KEY`) supporting key-ID rotation (`ENCRYPTION_PREVIOUS_KEYS`) and never returned in API responses:

1. **Tenable Vulnerability Management (`tenable`)**:
   - Uses `access_key` + `secret_key` against allowlisted `cloud.tenable.com`.
   - Exports findings and assets with paginated cursors (`export_uuid` / chunk state) and extracts Tenable `asset_uuid` + VPR scores.
2. **AWS Inspector2 (`aws_inspector`)**:
   - Assumes cross-account read-only IAM roles via `sts:AssumeRole` with `ExternalId` (never stores long-lived customer IAM user keys) using AWS SigV4 (`aws_sigv4.py`).
   - Supports multiple AWS accounts and regions per connector, polling `ListFindings` across **EC2**, **ECR**, and **Lambda** resources with resumable `nextToken` cursors.
   - Maps CVE IDs, CVSS, Inspector scores, affected packages, fixed-in versions, instance IDs, image digests, and Lambda ARNs, marking closed findings as `fixed`.
   - Includes a signed EventBridge webhook endpoint (`/api/v1/webhooks/aws-inspector/{tenant_id}/{connector_id}`) plus copy-paste least-privilege IAM & trust policies in the UI.
3. **Microsoft Defender (`microsoft_defender`)**:
   - Entra ID client credentials (`tenant_id`, `client_id`, `client_secret`) with token caching/refresh and read-only permission guidance in the UI.
   - Syncs two independent sources with resumable cursors and throttling backoff:
     - **Defender for Cloud**: Azure Resource Graph queries for vulnerability sub-assessments across readable subscriptions.
     - **Defender Vulnerability Management / Endpoint**: Device software vulnerabilities, CVE mappings, fix statuses, resource groups, and tags.
4. **CrowdStrike Falcon Spotlight (`crowdstrike`)**:
   - OAuth2 client-credentials auth locked strictly to CrowdStrike's four cloud hosts (`US-1`, `US-2`, `EU-1`, `US-GovCloud`) with read-only Spotlight/Hosts scopes and automatic token refresh + `429` backoff.
   - Queries the Spotlight combined vulnerabilities endpoint with FQL `updated_timestamp` incremental filtering, `after` pagination tokens, and host/CVE facets.
   - Maps ExPRT ratings, remediation info, `crowdstrike_aid`, and explicitly distinguishes **`expired` → `stale`** (host stopped reporting; does not falsely close a vulnerability) from **`closed` → `fixed`**.
5. **Configurable Generic Connector (`generic`)**:
   - **REST Pull**: Allowlisted HTTPS base URL, selectable auth (`API Key header`, `Bearer token`, `Basic auth`, `OAuth2 client credentials`), configurable pagination (`cursor`, `offset`, `page`, `link_header`), and safe read-only JSONPath field mapping (`safe_jsonpath.py`—no `eval`/code execution, blocks prototype/internal SSRF targets).
   - **Signed Webhook Receiver**: `POST /api/v1/webhooks/generic/{tenant_id}/{connector_id}` with HMAC-SHA256 verification and replay protection.
   - **Scheduled CSV / JSON File Fetch**: Periodic remote file pull from allowlisted HTTPS sources.
   - **Mapping Templates**: UI mapping builder with live sample preview, dry-run validation, and per-tenant JSON export/import (`connector_mapping_templates`).
6. **Direct Scan File Uploads (`POST /api/v1/scans`)**:
   - Streams and parses **Nessus (`.nessus` via `defusedxml`)**, **Trivy JSON**, **Nuclei JSON/JSONL**, **SARIF 2.1.0**, and **CSV** in memory (`SCAN_MAX_UPLOAD_BYTES`) with full vs. incremental scan reconciliation.

### Kavach Collector (Private-Network Agent)

Located in [`collector/`](./collector), the **Kavach Collector** lets customers ingest scan files and internal scanner APIs without exposing inbound firewall ports:

- **One-Time Enrollment & Credential Rotation**: Admins generate a single-use enrollment token in the UI (`POST /api/v1/collectors`); the agent exchanges it once (`POST /api/v1/collectors/enroll`) for a rotating API key + HMAC signing secret (`0600` permissions) and supports overlap grace periods during rotation.
- **Signed Config Verification**: Validates the server's HMAC signature and monotonic `config_version` before applying updated schedules or local connector definitions.
- **Jobs**:
  - **Folder Watcher**: Watches `/watch` (path-confined, symlinks rejected) for new `.nessus`, `.trivy`/`.json`, `.nuclei`, `.sarif`, and `.csv` files.
  - **Local Connector Runner**: Executes configured connectors inside the private network and pushes normalized batches via signed ingestion endpoints with `Idempotency-Key` deduplication and per-collector rate limiting.
  - **1-Minute Heartbeat**: Sends agent version, host info, and queue depth; stale heartbeats beyond `COLLECTOR_OFFLINE_THRESHOLD_SECONDS` mark the collector offline and alert admins.
- **Resilience & Security**: SQLite WAL disk buffer (`KAVACH_BUFFER_DIR`) for offline retries with `Retry-After` backoff, secret-redacted logging, and optional **mTLS** client certificate authentication (`KAVACH_MTLS_CERT_PATH`, `KAVACH_MTLS_KEY_PATH`, `KAVACH_CA_BUNDLE_PATH`). See [`collector/README.md`](./collector/README.md).

### Serverless Sync Scheduler (Vercel + PostgreSQL)

Detailed in [`backend/docs/SCHEDULER.md`](./backend/docs/SCHEDULER.md), `POST /internal/jobs/run` executes periodic work reliably in stateless serverless environments without Celery or Redis workers:

- **Cryptographic Request Verification**: Requires `X-Kavach-Timestamp` (±300 s window), unique `X-Kavach-Nonce` (persisted in `internal_job_nonces` to block replays), and `X-Kavach-Signature: sha256=<HMAC_SHA256(INTERNAL_JOB_SECRET, f"{timestamp}.{nonce}." + raw_body)>`.
- **Stuck-Run Reaper**: Marks `sync_runs` stuck in `running` past `SCHEDULER_STUCK_RUN_TIMEOUT_SECONDS` as `failed`, preserves `sync_runs.cursor`, advances backoff, and raises `stuck_run` alerts.
- **PgBouncer-Safe Locking**: Acquires deterministic 64-bit transaction-scoped PostgreSQL advisory locks (`pg_try_advisory_xact_lock`) per connector and per enrichment feed.
- **Time-Budgeted Resumption**: Caps execution under `SCHEDULER_INVOCATION_BUDGET_SECONDS`; unfinished multi-page runs checkpoint `cursor` with `status = partial` and resume on the next 15-minute tick.
- **Backoff & Alerting**: Exponential retry backoff (`15m → 30m → 1h … 24h`) and tenant-admin `ConnectorAlert` notifications after `SCHEDULER_FAILURE_ALERT_THRESHOLD` consecutive failures, auto-resolving upon recovery.

### Asset Identity Resolution & Finding Deduplication

Implemented in [`backend/app/services/identity_engine.py`](./backend/app/services/identity_engine.py):

- **Confidence-Ordered Asset Matching (`asset_identifiers`)**:
  1. **Cloud Resource IDs (`100`)**: `cloud_instance_id`, `azure_resource_id`, `aws_resource_arn`, `container_image_digest` (auto-merge)
  2. **Scanner/Agent UUIDs (`90`)**: `tenable_asset_uuid`, `crowdstrike_aid`, `mde_device_id`, `agent_id` (auto-merge)
  3. **FQDN (`80`)** & **Hostname + IP (`70`)** (auto-merge; protects against ephemeral cloud IP reuse)
  4. **Hostname Only (`45`)** & **IP Only (`35`)**: Never auto-merged—queued in `asset_match_candidates` for manual analyst/admin review.
- **Manual Merge & Split with Audit**: Admins can merge duplicate assets or split wrongly merged sources/identifiers via `/api/v1/identity/merge` and `/api/v1/identity/split`, recording `asset_merge_events` and recalculating findings.
- **Multi-Source Finding Deduplication (`finding_sources`)**:
  - Guarantees one canonical finding per `(asset, vulnerability)` while preserving every observation in `finding_sources` (e.g., *"Seen by Tenable, CrowdStrike"*).
  - **Conflict & Stale Rules**: Keeps a finding `open` if any source reports it open without a strictly newer verified fix; marks disagreements (`has_source_conflict`); prevents `stale` observations (such as CrowdStrike `expired`) from closing an active finding; resolves timestamp ties via configurable `tenant_source_priorities`.

### Threat Intelligence Enrichment & 0–100 Risk Scoring

Implemented in [`backend/app/services/enrichment_clients.py`](./backend/app/services/enrichment_clients.py), [`enrichment_service.py`](./backend/app/services/enrichment_service.py), and [`risk_scoring.py`](./backend/app/services/risk_scoring.py):

- **Threat Feeds (via B8 Scheduler & Manual Admin Sync)**:
  - **NVD CVE 2.0** (`services.nvd.nist.gov`): Enriches `cvss_score`, `cvss_vector`, `cwe`, descriptions, published/modified dates, and sanitized `http(s)` references; respects NVD rate limits (with optional server-side `NVD_API_KEY`).
  - **CISA KEV** (`www.cisa.gov`): Syncs `is_kev`, `kev_date_added`, `kev_due_date`, `kev_ransomware_use`, and remediation actions using `If-None-Match` ETag (`304 Not Modified`) caching.
  - **FIRST EPSS** (`api.first.org`): Batched lookup for `epss_score` (30-day exploitation probability) and `epss_percentile` with `429 Retry-After` exponential backoff.
  - All feed URLs strictly enforce HTTPS and host allowlisting; unsafe reference schemes (`javascript:`, `data:`) are stripped.
- **Deterministic 0–100 Risk Score Formula**:

| Factor | Default Weight | Normalization |
| --- | --- | --- |
| **CVSS Base Score** | `25` | `cvss_score * 10` (0–100) |
| **EPSS Exploit Probability** | `20` | `epss_score * 100` (0–100) |
| **CISA KEV Exploitation** | `15` | `100` if in CISA KEV catalog, else `0` |
| **Vendor Threat Score** | `15` | Highest normalized score across Tenable VPR (`0–10`), AWS Inspector (`0–10`), CrowdStrike ExPRT (`CRITICAL=95, HIGH=75, MEDIUM=50, LOW=25`), and Defender |
| **Asset Criticality** | `15` | Tier `1–5` → `20, 40, 60, 80, 100` |
| **Internet Exposure** | `10` | `100` if `internet_exposed = true`, else `0` |

- **Factor Breakdown & Risk Tiers**: Produces a 0–100 composite score, tier (`critical ≥ 80`, `high ≥ 60`, `medium ≥ 40`, `low < 40`), and an auditable 6-factor breakdown stored on every finding (`findings.risk_breakdown`).
- **Automated SLA & Recomputation**: Calculates `findings.sla_due` from `first_seen_at` + per-tier SLA days (default `7 / 14 / 30 / 90`), optionally capped by `kev_due_date`, and automatically recomputes affected findings whenever feeds sync, asset `criticality`/`internet_exposed` changes, new findings arrive, or a `tenant_admin` updates weights via `PUT /api/v1/vulnerabilities/risk-scoring/config`.

### Web Management Console

Built in `frontend/src/` (and mirrored in `src/` for root applet builds), providing role-aware views:

- **Overview & Executive Dashboard**: Risk posture KPIs, severity distributions, SLA compliance, and top remediation priorities.
- **Vulnerabilities**: Enriched CVE catalog (KEV/EPSS/CVSS filters), **Vulnerability Detail** page with per-asset risk score breakdown bars, NVD/KEV metadata, safe external advisories, affected assets, enrichment feed sync controls, and `tenant_admin` scoring weight & SLA editor.
- **Assets & Detail View**: Asset inventory, CSV import wizard, criticality/internet-exposure management, and identity merge/split review queue (`IdentityResolutionPanel`).
- **Scans & Ingestion**: Direct upload wizard for Nessus, Trivy, Nuclei, SARIF, and CSV scans plus ingestion job history.
- **Connectors & Generic Builder**: Setup wizards for Tenable, AWS Inspector2 (IAM policy/EventBridge generators), Microsoft Defender, CrowdStrike Falcon, and the live JSONPath Generic Connector builder with test runs and template import/export.
- **Collectors**: Agent provisioning with one-time enrollment tokens, config signing verification, live heartbeat/queue status, offline alerts, and instant revocation.
- **Access Control, Users & Audit Logs**: Domain/group RBAC management, MFA enrollment, user invitations, and searchable audit trail.

---

## Repository Layout

```text
.
├── backend/
│   ├── alembic/versions/            # Migrations 0001 through 0021 (schema, Postgres RLS, integrations, pg_trgm indexes)
│   ├── api/index.py                 # Vercel serverless ASGI entrypoint
│   ├── app/
│   │   ├── api/                     # FastAPI v1 routers, webhooks, health & /internal/jobs/run (161 endpoints)
│   │   ├── connectors/              # tenable, aws_inspector, microsoft_defender, crowdstrike_falcon, generic, safe_jsonpath
│   │   ├── core/                    # config, database/RLS, AES-256-GCM encryption, JWT/Argon2/PKCE, CSRF, rate limiting, Sentry
│   │   ├── models/                  # SQLAlchemy ORM definitions (iam, asset, scan, finding, integration, connector, collector, mobile)
│   │   ├── parsers/                 # CSV, Nessus XML, Trivy, Nuclei, SARIF scan parsers
│   │   ├── repositories/            # Async tenant-bound data access layer
│   │   ├── schemas/                 # Pydantic v2 API & connector validation contracts
│   │   ├── services/                # Risk scoring, enrichment, identity engine, remediation, integrations, reporting, scheduler, collector
│   │   └── tests/                   # 26 pytest test modules + fixtures + security & multi-tenant test harness
│   ├── docs/SCHEDULER.md            # GitHub Actions & Vercel Cron scheduler setup guide
│   ├── scripts/                     # Seed (100k findings), OpenAPI/API-doc generators, secret rotation scripts
│   ├── .env.example                 # Backend/Vercel environment variable reference
│   ├── pyproject.toml               # Python 3.12 dependencies + ruff, black, mypy, pytest config
│   └── vercel.json                  # Vercel Python function config
├── collector/
│   ├── kavach_collector/            # Enrollment, signed config, watcher, local connector runner, SQLite buffer
│   ├── Dockerfile                   # Hardened non-root Python agent container
│   └── README.md
├── docs/
│   ├── adr/                         # 6 Architecture Decision Records (0001–0006)
│   ├── api/                         # Auto-generated REST API reference (API-REFERENCE.md)
│   ├── compliance/                  # India DPDP Act checklist & ISO 27001 / SOC 2 control mapping
│   ├── guides/                      # Admin guide, per-role user guide, and 4 vendor connector guides
│   └── ops/                         # Observability, backup/restore, DR, secrets rotation, IR, scaling runbooks
├── frontend/
│   ├── src/                         # Components, AuthContext, TanStack Query client, Recharts dashboards, pure domain modules
│   ├── tests/                       # Node native test runner suite (tsx --test) + Playwright E2E tests
│   ├── package.json                 # Standalone frontend scripts (lint, typecheck, build, test:bundle)
│   └── vercel.json                  # Frontend Vercel config
├── loadtests/                       # k6 load tests with free-tier p95 < 300ms thresholds
├── scripts/                         # Operational scripts (age-encrypted pg_dump & restore drill)
├── src/                             # Root applet source mirror used by root Vite/tsc commands
├── .github/workflows/
│   ├── ci.yml                       # Ruff, Black, Mypy, Pytest, pip-audit, ESLint, Prettier, tsc, npm audit, Trivy, Vercel deploy + Neon PR branches
│   ├── neon-branch-cleanup.yml      # Automatic cleanup of ephemeral Neon preview branches on PR close
│   ├── nightly-backup.yml           # Nightly age-encrypted pg_dump + weekly restore verification drill
│   └── sync-scheduler.yml           # 15-minute signed POST /internal/jobs/run cron job
├── docker-compose.yml               # Local Postgres 16, Redis 7, FastAPI API, Celery worker, Frontend Nginx
├── Makefile                         # Unified developer commands
├── .env.example                     # Root local/serverless configuration template
└── package.json                     # Root Vite + TypeScript applet scripts
```

---

## Database Schema & Migrations

Migrations (`backend/alembic/versions/0001_*` through `0021_*`) manage PostgreSQL tables with foreign keys, composite & `pg_trgm` performance indexes, and `FORCE ROW LEVEL SECURITY`:

- **IAM & Auditing**: `tenants`, `roles`, `domains`, `groups`, `users`, `domain_memberships`, `group_memberships`, `tenant_invites`, `mfa_recovery_codes`, `refresh_tokens`, `audit_logs`
- **Mobile & Notifications**: `device_sessions`, `push_tokens`, `notification_preferences`, `user_notification_settings`
- **Assets & Identity Resolution**: `assets`, `asset_identifiers`, `asset_match_candidates`, `asset_merge_events`, `tenant_source_priorities`
- **Scans, Vulnerabilities, Remediation & SLA**: `scans`, `vulnerabilities`, `findings`, `finding_sources`, `finding_comments`, `finding_exceptions`, `finding_status_events`, `enrichment_sync_states`, `tenant_risk_scoring_configs`, `tenant_sla_policies`
- **Integrations, API Keys & Reporting**: `ticketing_integrations`, `finding_tickets`, `api_keys`, `outbound_webhooks`, `webhook_deliveries`, `report_exports`
- **Connectors, Collectors & Scheduler**: `connectors`, `sync_runs`, `connector_mapping_templates`, `connector_alerts`, `collectors`, `collector_batches`, `internal_job_nonces`

---

## REST API Reference

All versioned endpoints are mounted under `/api/v1` (plus root health probes and `/internal/jobs/run`). See the auto-generated endpoint catalog in [`docs/api/API-REFERENCE.md`](./docs/api/API-REFERENCE.md) for all 161 routes:

| Router Prefix | Purpose |
| --- | --- |
| `/live`, `/health`, `/ready`, `/api/v1/system/*` | Liveness/readiness probes (Postgres & Redis status) |
| `/api/v1/auth/*` | Login, refresh rotation, logout, MFA setup/verify, OIDC PKCE authorize/callback |
| `/api/v1/sessions/*`, `/api/v1/notifications/*` | Active mobile/web device session revocation, push tokens, Slack/email preferences |
| `/api/v1/tenants/*`, `/api/v1/iam/*` | Tenant onboarding/invites, Domains, Groups, Users, Role assignments, Audit logs |
| `/api/v1/assets/*` | Asset CRUD, CSV bulk import, criticality/internet-exposure updates (triggers risk recomputation) |
| `/api/v1/scans/*` | Multipart scan uploads (CSV/Nessus/Trivy/Nuclei/SARIF), scan status, finding status/triage |
| `/api/v1/findings/*` | Remediation workflow state machine, assignment, comments, exception requests/approvals, SLA policies |
| `/api/v1/integrations/*` | Jira & ServiceNow ticket creation/sync, scoped API keys, HMAC outbound webhooks |
| `/api/v1/reporting/*` | Redis-cached dashboard metrics (10 endpoints), streaming CSV & PDF exports |
| `/api/v1/connectors/*` | Connector lifecycle, credential rotation, test connections, trigger sync, alerts, Generic mapping templates |
| `/api/v1/collectors/*` | Collector provisioning, enrollment exchange, signed config fetch, heartbeats, batch ingest, revocation |
| `/api/v1/identity/*` | Match candidates queue, manual asset merge/split, merge audit history, deduplicated findings & source priority |
| `/api/v1/vulnerabilities/*` | Enriched CVE catalog, vulnerability detail + 6-factor score breakdown, `tenant_admin` scoring config & feed status/sync |
| `/api/v1/webhooks/*` | Signed HMAC push ingestion for AWS EventBridge Inspector2, Generic connectors, Jira, and ServiceNow |
| `/internal/jobs/run` | Signed internal scheduler tick for connector syncs, stuck-run reaping, and NVD/KEV/EPSS enrichment |

---

## Getting Started

### Option 1: Docker Compose (Full Local Stack)

Requires **Docker** and **Docker Compose v2**. Start the entire stack (`postgres`, `redis`, automatic `migrate`, `api`, `worker`, `frontend`) with one command—no `.env` setup required for local development (optional `.env` overrides are still honored):

```bash
docker compose up --build
# or detached via Makefile:
make up
```

The `migrate` init container automatically runs `alembic upgrade head` before `api` and `worker` start.

- **Web Console**: `http://localhost:5173`
- **FastAPI Docs / OpenAPI (non-production)**: `http://localhost:8000/api/v1/docs`
- **Readiness probe**: `http://localhost:8000/ready`
- **Optional E2E / dev seed**: `docker compose exec api python scripts/seed_e2e.py`
- **Tear down**: `make down` (preserves DB/Redis volumes; add `-v` to wipe)

---

### Option 2: Local Development (Backend & Frontend)

#### Backend (Python 3.12+ & PostgreSQL 16+)

```bash
cd backend
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"

cp .env.example .env
# Edit backend/.env with your local DATABASE_URL, SECRET_KEY, ENCRYPTION_KEY, INTERNAL_JOB_SECRET

alembic upgrade head
uvicorn app.main:app --reload --port 8000
```

#### Frontend (Node.js 20+)

- **Root Vite workspace** (port `3000`):

  ```bash
  npm install
  npm run dev
  ```

- **Standalone frontend workspace** (`frontend/`, port `5173`):

  ```bash
  cd frontend
  npm install
  npm run dev
  ```

> **Note**: When editing client code, `frontend/src/` and `src/` are kept in sync so both the standalone frontend deployment and the root Vite build compile identically.

---

## Configuration & Environment Variables

Never commit `.env` files or embed credentials in source code. Full annotated templates live in [`.env.example`](./.env.example) and [`backend/.env.example`](./backend/.env.example).

| Group | Key Variables | Purpose |
| --- | --- | --- |
| **Core & Security** | `APP_ENV`, `SECRET_KEY`, `ENCRYPTION_KEY`, `ENCRYPTION_PREVIOUS_KEYS`, `CORS_ORIGINS`, `FRONTEND_URL` | Fail-fast production validation, JWT signing, AES-256-GCM connector secret encryption & zero-downtime key rotation |
| **PostgreSQL & RLS** | `DATABASE_URL`, `MIGRATION_DATABASE_URL` | Pooled non-owner `NOBYPASSRLS` runtime role vs. DDL owner role for `alembic upgrade head` |
| **Redis & Rate Limiting** | `REDIS_URL`, `AUTH_RATE_LIMIT_REQUESTS`, `TENANT_API_RATE_LIMIT_REQUESTS` | Upstash/Redis sliding-window rate limits and brute-force lockout protection |
| **Auth / OIDC** | `AUTH_PROVIDER`, `OIDC_ISSUER_URL`, `OIDC_CLIENT_ID`, `OIDC_JWKS_URL`, `OIDC_REDIRECT_URIS` | Local Argon2 + TOTP or external OIDC PKCE (`S256`) login |
| **AWS Inspector2** | `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `AWS_KAVACH_PRINCIPAL_ARN`, `AWS_STS_DEFAULT_REGION` | Platform STS caller used strictly to `sts:AssumeRole` into customer read-only roles with `ExternalId` |
| **Collector** | `COLLECTOR_OFFLINE_THRESHOLD_SECONDS`, `COLLECTOR_ENROLLMENT_TTL_HOURS`, `COLLECTOR_CREDENTIAL_TTL_DAYS`, `COLLECTOR_CONFIG_SIGNING_KEY` | Collector credential lifetimes, signed config HMAC key, and offline detection thresholds |
| **Serverless Scheduler** | `INTERNAL_JOB_SECRET`, `SCHEDULER_INVOCATION_BUDGET_SECONDS`, `SCHEDULER_MAX_CONNECTORS_PER_CALL`, `SCHEDULER_STUCK_RUN_TIMEOUT_SECONDS`, `SCHEDULER_FAILURE_ALERT_THRESHOLD` | HMAC trigger authentication, Vercel time-slicing, stuck-run reaping, and admin alerting |
| **Enrichment Feeds** | `NVD_API_KEY`, `ENRICHMENT_NVD_SYNC_INTERVAL_HOURS`, `ENRICHMENT_KEV_SYNC_INTERVAL_HOURS`, `ENRICHMENT_EPSS_SYNC_INTERVAL_HOURS` | Server-side NVD API 2.0 rate-limit upgrade (5 → 50 req/30s) and feed sync cadence |
| **Frontend** | `VITE_API_BASE_URL`, `VITE_DEMO_MODE` | Target backend origin (`VITE_DEMO_MODE` left unset in production) |

---

## Serverless Deployment (Vercel + Neon + Upstash)

Kavach runs cleanly on **Vercel Serverless** without managing Celery workers or Redis queues:

1. **PostgreSQL (Neon)**: Create a database with two roles—an owner role for `alembic upgrade head` (`MIGRATION_DATABASE_URL`) and a `NOBYPASSRLS` runtime role (`DATABASE_URL` via the Neon pooler).
2. **Backend Vercel Project**: Set root directory to `backend/` (uses `backend/vercel.json` routing to `api/index.py`). Set `JOBS_MODE=inline` and all production secrets.
3. **Frontend Vercel Project**: Set root directory to `frontend/` (uses `frontend/vercel.json`) and configure `VITE_API_BASE_URL` to the backend HTTPS URL.
4. **Scheduled Syncs**: Configure GitHub Actions secrets `KAVACH_API_BASE_URL` and `INTERNAL_JOB_SECRET` so [`.github/workflows/sync-scheduler.yml`](./.github/workflows/sync-scheduler.yml) invokes `POST /internal/jobs/run` every 15 minutes (or configure Vercel Cron on Pro plans). Tune `SCHEDULER_INVOCATION_BUDGET_SECONDS` based on `maxDuration` (`7s` for Hobby 10 s limit; `40s` for Pro 60 s limit). See [`backend/docs/SCHEDULER.md`](./backend/docs/SCHEDULER.md).

---

## Security Design & Verification

- **Strict Multi-Tenant Boundary**: All tenant queries execute inside RLS-bound transactions; cross-tenant lookups return `404` without leaking object existence.
- **SSRF & Injection Hardening**: Outbound connectors and threat feeds enforce HTTPS + explicit host allowlists (blocking loopback, link-local metadata `169.254.169.254`, and RFC1918 targets); generic JSONPath evaluation uses a strict AST/path evaluator without code execution; XML scan ingestion uses `defusedxml`; vulnerability references reject non-`http(s)` schemes (`javascript:`, `data:`).
- **Write-Only Secrets**: Encrypted connector credentials, webhook secrets, collector signing secrets, `INTERNAL_JOB_SECRET`, and `NVD_API_KEY` are never logged or returned in API payloads.

---

## Testing, Linting & CI/CD

### Backend Suite (`pytest`, `ruff`, `black`, `mypy`)

```bash
cd backend
pytest                              # Runs all 26 unit, API integration & security suites in app/tests/
ruff check .                        # Lint & security rules (S, B, ASYNC, etc.)
black --check .                     # Formatting verification
mypy app                            # Strict Typechecking (strict = true)
pip-audit --strict --desc           # Python dependency vulnerability scan
```

Covered backend suites include multi-tenancy & RLS (`test_multi_tenancy.py`), RBAC matrix (`test_rbac_matrix.py`), auth/MFA/sessions (`test_auth.py`, `test_mobile_api.py`), security hardening (`test_security_hardening.py`), scan parsing (`test_scans.py`), every connector (`test_tenable_connector.py`, `test_aws_inspector_connector.py`, `test_microsoft_defender_connector.py`, `test_crowdstrike_falcon_connector.py`, `test_generic_connector.py`), collectors (`test_collectors.py`), serverless scheduler (`test_scheduler.py`, `test_serverless.py`), identity merge/split (`test_identity_resolution.py`), enrichment/risk scoring (`test_enrichment_and_risk_scoring.py`), remediation workflow (`test_findings_workflow.py`), integrations (`test_integrations.py`), and reporting metrics (`test_reporting.py`).

### Frontend & Domain Suites

```bash
# Standalone frontend workspace checks + Vitest + bundle safety audit
cd frontend
npm run typecheck
npm run lint
npm run format:check
npm test                    # Runs Vitest unit, contract, and bundle-exclusion tests
npm run build
npm run test:bundle         # Fails if acme.sec, demoFixtures, or fixtures appear in dist/
npm audit --audit-level=high
```

### CI Pipeline, Branch Protection & Makefile Shortcuts

GitHub Actions ([`.github/workflows/ci.yml`](./.github/workflows/ci.yml)) runs on **every push and pull request** with four required gate jobs:
1. **Backend**: `ruff`, `black`, `mypy`, `app.main` import smoke test, `alembic upgrade head` from empty DB + `downgrade`/`upgrade` cycle, and `pytest` against PostgreSQL 16 + Redis 7 service containers.
2. **Frontend**: `tsc --noEmit`, `eslint`, `prettier --check`, `vitest`, production `vite build`, and bundle leak guard (`acme.sec`, `demoFixtures`, `fixtures`).
3. **E2E**: Playwright suite against the full `docker compose` stack (`postgres`, `redis`, `migrate`, `api`, `worker`, `frontend`).
4. **Security**: `pip-audit`, `npm audit --audit-level=high`, Gitleaks secret scan, and Trivy filesystem + container scans.

Required GitHub branch protection rules and the PR Definition-of-Done checklist are documented in [`docs/ops/branch-protection-and-quality-gates.md`](./docs/ops/branch-protection-and-quality-gates.md) and [`.github/pull_request_template.md`](./.github/pull_request_template.md). Locally, use `Makefile` targets:

```bash
make test       # Backend pytest + frontend typecheck, vitest, build & bundle audit
make lint       # ruff + black + mypy + eslint + prettier
make format     # Auto-format backend and frontend
make audit      # pip-audit + npm audit
```
