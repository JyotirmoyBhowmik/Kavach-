# Kavach Repository Audit (`AUDIT.md`)

> **Status Update (2026-12-20 — historical baseline below from 2026-12-15):**
> Several findings in the original 2026-12-15 snapshot below have since been superseded:
> - **Migrations & RLS:** Migrations now extend through `0030_tenant_retention_policies` (including `0022_fix_rls_and_app_grants.py`). Real-PostgreSQL integration tests now exist in `backend/app/tests/test_postgres_smoke.py`, `test_rls_kavach_app_integration.py`, and `test_pg_e2e_workflows.py` (marked `pg` and wired into `.github/workflows/ci.yml` with `RUN_PG_TESTS=1`). Note: `0014_collectors.py` and `0015_sync_scheduler.py` still reference `app.platform_admin`.
> - **Endpoint Agent:** A Go endpoint agent now exists under `agent/` (`go.mod`, `cmd/`, `internal/`, `tests/`, `packaging/`), alongside the Python `collector/`.
> - **Single Frontend:** The duplicate root frontend (`src/`, `index.html`, `package.json`, `vite.config.ts`, `tsconfig.json`) has been removed; only `frontend/` remains. `frontend` `tsc --noEmit`, `vitest run` (`19/19`, `83/83`), `vite build`, and `verify-prod-bundle.mjs` pass (ESLint still has 93 pre-existing errors / 3 warnings in `frontend/src/`).
> - **FakeConnector gating:** `backend/app/connectors/registry.py` now disables `FakeConnector` when `APP_ENV == "production"`.
> - **API client & proxy header:** Frontend API client is now `frontend/src/api/client.ts` (origin helpers in `frontend/src/lib/apiOrigin.ts`); mTLS proxy header is `X-Kavach-Proxy-Secret` (`TRUSTED_MTLS_PROXY_SECRET`).
> - **Generated artifacts:** `artifacts/sessions/`, `.playwright-cli/`, and `backend/kavach_backend.egg-info/` have been removed and ignored in `.gitignore`.
> - **Still open:** `backend/app/services/matching_service.py:755` (`FindingSource` kwargs bug) and the unverified live-PG execution in CI.

---

**Audit Date:** 2026-12-15  
**Scope:** Full read-only audit of backend (`/backend`), frontend (`/frontend` and duplicate root `/src`), collector (`/collector`), migrations (`/backend/alembic`), CI/CD (`.github/workflows`), scripts, and build/test tooling. No application source files were modified.

---

## Executive Summary (Blunt Findings)

1. **Zero real PostgreSQL, Alembic, or RLS tests exist.** All 23 backend test files run against in-memory `Fake*Repository` dataclasses and `DummyAsyncSession` (`backend/app/tests/conftest.py`, 6,678 lines). CI (`.github/workflows/ci.yml`) provisions **no PostgreSQL or Redis service container**. Every backend SQLAlchemy repository, migration, and RLS policy is untested against Postgres.
2. **Migrations `0016`, `0017`, and `0018` silently break PostgreSQL RLS and fail permissions under `kavach_app`.**
   - `backend/app/core/database.py` (`set_rls_context`) only sets `app.tenant_id`, `app.bypass_rls` (`'on'`/`'off'`), and `app.auth_lookup` (`'on'`/`'off'`).
   - Migrations `0016`, `0017`, and `0018` create 13 tenant tables whose RLS policies check `app.current_tenant_id` (always `NULL`) and `app.bypass_rls = 'true'` (never `'true'`; code sets `'on'`), AND omit `GRANT SELECT, INSERT, UPDATE, DELETE ... TO kavach_app`. Under the non-owner `kavach_app` role, **all reads return 0 rows and all writes fail with `permission denied` / RLS violations**.
   - Migrations `0009` and `0013` check `app.platform_admin = 'true'` (never set anywhere), breaking `bypass_rls=True` scheduler queries on `connectors`, `sync_runs`, `asset_identifiers`, `finding_sources`, and `connector_mapping_templates` under `kavach_app`.
3. **Architecture & stack drift:** The stated stack specifies a **Go endpoint agent**, but **zero `.go` / `go.mod` files exist**; the collector is implemented in Python (`collector/kavach_collector/`). Meanwhile, the repository maintains a **complete duplicate frontend** at root (`/src`, `/index.html`, `/package.json`, `/vite.config.ts`) alongside `/frontend/`, and `backend/app/workers/tasks.py` (`JOBS_MODE=celery`) calls `process_scan(scan_id, raw_bytes=None)` with no object-storage fetch implemented, making Celery scan ingestion non-functional.
4. **Multiple frontend screens never load backend data or are 100% static mocks:**
   - `AccessControlSection.tsx` and `ArchitectureSection.tsx` are **100% `MOCK`** (static matrices/simulators, zero API calls).
   - `AuditLogsSection.tsx` never calls `GET /api/v1/audit-logs` (renders only local React array, empty in live mode).
   - `AssetsSection.tsx`, `ScansSection.tsx`, and `UsersTeamsSection.tsx` **never call their primary list endpoints** (`GET /api/v1/assets`, `GET /api/v1/scans`, `GET /api/v1/scans/{id}/findings`, `GET /api/v1/users`, `GET /api/v1/teams`) on mount; in live mode their tables start empty until local mutations or unrelated tabs (`ConnectorsSection`) populate partial state.
5. **`FakeConnector` is registered unconditionally in production** (`backend/app/connectors/registry.py`), allowing any tenant admin in production to create and sync a simulated `fake` connector generating dummy findings.
6. **This workspace cannot run backend tests, linters, or frontend ESLint/Prettier:** Python is `3.11.2` (project requires `>=3.12`) with no `pip`, `pytest`, `ruff`, `black`, `mypy`, `alembic`, or `fastapi` installed, and `/frontend/node_modules` does not exist.

---

## 1. Module & Screen Classifications

Strict rubric:
- **`REAL`**: Database-backed, authorized (tenant + RBAC), and actually tested end-to-end against its real backing dependency.
- **`PARTIAL`**: Real DB/API implementation exists, **OR** partially wired, **AND/OR** fails the `REAL` bar due to: (a) tests running solely on in-memory `Fake*` mocks instead of PostgreSQL/RLS, (b) broken RLS/`GRANT`s in migrations `0009`/`0013`/`0016`–`0018`, (c) missing auth/scope checks, or (d) missing frontend list/data hydration.
- **`MOCK`**: Hardcoded data, static blueprints, simulated results, or demo-only fixtures.

### 1.1 Backend Modules

> **Critical Global Finding:** Under the strict requirement *"tested against a real PostgreSQL (not mocks or SQLite)"*, **0 database-backed backend modules have real Postgres integration tests** (`backend/app/tests/conftest.py` overrides all DB sessions and injects 19 `Fake*` repository/cache classes). Below, modules with real SQLAlchemy/service/auth code are marked **`PARTIAL`** (noting whether DB/auth/RLS actually works or is broken), pure stateless/crypto modules with unit tests are marked **`REAL`**, and fake/unimplemented modules are marked **`MOCK`** or **`PARTIAL (Broken)`**.

| Module | Classification | Justification & Concrete Gaps |
|---|---|---|
| **Core & Infrastructure** | | |
| `backend/app/main.py` | **PARTIAL** | Real FastAPI factory, middleware stack, CORS, error handlers, DB denial audit recorder; untested against real DB/ASGI lifecycle in CI without Postgres/Redis. |
| `backend/app/core/config.py` | **REAL** | Real Pydantic settings + production validation guards (`validate_production_readiness`); unit tested in `test_config.py`. |
| `backend/app/core/crypto.py` | **REAL** | Real Argon2id, JWT HS256, TOTP/HMAC, opaque token hashing; unit tested without mocks in `test_auth.py` / `test_security_hardening.py`. |
| `backend/app/core/encryption.py` | **REAL** | Real AES-256-GCM multi-key (`KID`) envelope encryption bound to `tenant_id` AAD; unit tested. |
| `backend/app/core/security.py` | **PARTIAL** | Real JWT/API-key auth (`Principal`, `require_role`, `require_scope`, `enforce_object_access_with_audit`); however `get_current_principal` accepts `X-API-Key` without enforcing `api_key_scopes` on routes that omit `require_role`/`require_scope`. Tested only with fake auth overrides. |
| `backend/app/core/database.py` | **PARTIAL** | Real asyncpg engine (`NullPool`, `statement_cache_size=0`) and `set_rls_context` setting `app.tenant_id`, `app.bypass_rls='on'/'off'`, `app.auth_lookup='on'/'off'`. **Contradicts `test_multi_tenancy.py:730-737`** (test asserts old 2-param dict + `ValueError`); `app.current_tenant_id` / `app.platform_admin` expected by migrations `0009`/`0013`/`0016`–`0018` are never set. |
| `backend/app/core/rate_limit.py` | **PARTIAL** | Redis-backed sliding window (`AuthRateLimiter`), but silently falls back to per-process `_memory_buckets` (`defaultdict(deque)`) on Redis failure/serverless cold starts (ineffective across Vercel invocations). |
| `backend/app/core/redis.py` | **PARTIAL** | Real async Redis client + `CacheService`; silently degrades to no-op when Redis is unreachable (consistent with prompt #2 `/ready` Redis failure). |
| `backend/app/core/identity_provider.py` | **PARTIAL** | Local JWT provider + external OIDC JWKS validation; OIDC JWKS tested only with mocked HTTP/keys. |
| `backend/app/core/middleware.py`, `errors.py`, `etag.py`, `encoding.py`, `logging.py`, `observability.py`, `openapi.py`, `pagination.py` | **REAL** | Real middleware/utility implementations (`RequestBodyLimitMiddleware`, `SecurityHeadersMiddleware`, ETag 304, CSV formula neutralization, keyset cursor HMAC, Sentry). |
| **API Routers (`backend/app/api/*`)** | | |
| `backend/app/api/health.py` | **PARTIAL** | Real `/live`, `/health`, `/ready`, `/api/v1/system/organizations/{organization_id}/status`; tested only against `FakeHealthRepository`. |
| `backend/app/api/auth.py` | **PARTIAL** | Real login, MFA enroll/confirm/verify, refresh cookie rotation, logout, invite accept, OIDC PKCE, change-password, `/me`, `/session`. Authenticated routes (`/mfa/enroll`, `/mfa/confirm`, `/change-password`, `/session`, `/me`) use `get_current_principal` (allow scoped API keys to bypass scope checks). Tested via `FakeAuthRepository`. |
| `backend/app/api/sessions.py` | **PARTIAL** | Real `DeviceSession` listing/revocation; all 3 routes use `get_current_principal` only (API key scope bypass). Tested via `FakeSessionRepository`. |
| `backend/app/api/iam.py` | **PARTIAL** | Real `/users`, `/teams`, `/audit-logs` with `require_role`; tested via `FakeIamRepository` + `FakeAuditRepository`. |
| `backend/app/api/tenants.py` | **PARTIAL** | Real `/tenants`, `/tenants/current/*`, `/domains`, `/groups` with `require_role`; tested via `FakeTenantRepository`. |
| `backend/app/api/assets.py` | **PARTIAL** | Real CRUD, CSV import, bulk-delete with `require_role` + group scoping; tested via `FakeAssetRepository`. |
| `backend/app/api/scans.py` | **PARTIAL** | Real scan upload, list, get, scan findings with `require_role`; tested via `FakeScanRepository`. |
| `backend/app/api/connectors.py` | **PARTIAL** | Real connector CRUD, test, sync, alerts, mapping templates, key rotation with `require_role`; exposes `fake` connector type in production. Tested via `FakeConnectorRepository`. |
| `backend/app/api/collectors.py` | **PARTIAL** | Real collector enroll/rotate/heartbeat/ingest (HMAC + API key) & admin CRUD; tested via `FakeCollectorRepository`. |
| `backend/app/api/identity.py` | **PARTIAL** | Real match candidates, merge/split, source priority, deduplicated findings; **blocked in real Postgres under `kavach_app`** by broken RLS + missing `GRANT`s in migration `0016`. Tested via `FakeIdentityRepository`. |
| `backend/app/api/vulnerabilities.py` | **PARTIAL** | Real catalog, risk config, enrichment sync; **`/vulnerabilities/risk-scoring/config` and `/enrichment/sync` fail in real Postgres under `kavach_app`** due to broken RLS + missing `GRANT`s in migration `0017`. Tested via `FakeEnrichmentRepository`. |
| `backend/app/api/findings.py` | **PARTIAL** | Real workflow, comments, attachments, exceptions, SLA policy, saved filters; uses `require_scope(...)` (no route-level `require_role`; relies on service checks), and **all workflow tables fail in real Postgres under `kavach_app`** due to broken RLS + missing `GRANT`s in migration `0018`. Tested via `FakeFindingRepository`. |
| `backend/app/api/notifications.py` | **PARTIAL** | Real push tokens, prefs, in-app notifications, Slack channels; all 11 routes use `get_current_principal` (no `require_scope`/`require_role`), `GET /channels` has **no role check**, and `in_app_notifications` / `tenant_notification_channels` / `notification_delivery_logs` **fail in real Postgres** due to migration `0018`. |
| `backend/app/api/integrations.py` | **PARTIAL** | Real Jira/ServiceNow ticketing, API keys, outbound webhooks; uses `require_scope(...)` (relies on service role checks); `0019` has valid `app.tenant_id` RLS + `GRANT`s, but zero Postgres tests. |
| `backend/app/api/reporting.py` | **PARTIAL** | Real dashboard metrics & CSV/PDF report exports; **`POST /api/v1/reports` incorrectly checks `reports:read` instead of `reports:write`**. Tested via `FakeReportingRepository` & `FakeDashboardCache`. |
| `backend/app/api/internal_jobs.py` | **PARTIAL** | Real HMAC + timestamp + replay-nonce scheduler trigger; fails against Postgres on `connectors`/`sync_runs` under `kavach_app` if `bypass_rls=True` hits migration `0009` (`app.platform_admin` bug). Tested via `FakeSchedulerRepository`. |
| `backend/app/api/webhooks.py` | **PARTIAL** | Real AWS EventBridge, Generic HMAC, Jira, ServiceNow inbound webhooks; tested only with `Fake*Repository`. |
| **Connectors (`backend/app/connectors/*`)** | | |
| `backend/app/connectors/fake.py` | **MOCK** | Deliberate fake/deterministic test connector generating dummy assets & findings. **Defect:** unconditionally registered in `registry.py` for production use. |
| `backend/app/connectors/registry.py` | **PARTIAL** | Real connector factory, but unconditionally imports and exposes `FakeConnector` in production `_CONNECTOR_REGISTRY`. |
| `backend/app/connectors/http_client.py`, `safe_jsonpath.py`, `aws_sigv4.py`, `base.py` | **REAL** | Real SSRF-hardened `httpx` client (DNS resolution + IP blocklist + redirect validation), SigV4 signer, safe path evaluator. |
| `backend/app/connectors/aws_inspector.py` | **PARTIAL** | Real AWS STS AssumeRole + Inspector2 SigV4 API client (`httpx`); tested only with `httpx.MockTransport` and `FakeConnectorRepository`. |
| `backend/app/connectors/crowdstrike_falcon.py` | **PARTIAL** | Real CrowdStrike OAuth2 + Spotlight API client; contains 2 `TODO` comments regarding optional facets/app keys; tested only with `MockTransport`. |
| `backend/app/connectors/microsoft_defender.py` | **PARTIAL** | Real Azure AD OAuth2 + Resource Graph / Defender TVM client; contains 1 `TODO` comment regarding `cvedetails` join; tested only with `MockTransport`. |
| `backend/app/connectors/tenable.py` | **PARTIAL** | Real Tenable.io chunked export client (`httpx`); contains 1 `TODO(tenable-custom-roles)` comment; tested only with `MockTransport`. |
| `backend/app/connectors/generic.py` | **PARTIAL** | Real configurable REST/file generic connector (cursor/page/offset/link pagination, bearer/basic/API-key/OAuth2); tested only with `MockTransport`. |
| **Services, Parsers & Workers** | | |
| `backend/app/services/parsers/{base,csv,nessus,nuclei,sarif,trivy}_parser.py` | **REAL** | Real scanner parsers with XXE protection (`defusedxml`) and CSV formula escaping; unit tested on real sample payloads in `test_scans.py`. |
| `backend/app/services/risk_scoring.py`, `finding_workflow.py`, `report_generator.py`, `identity_engine.py` | **REAL** | Real pure-domain scoring, SLA state machine, CSV/PDF binary generation, and identity correlation logic; unit tested. |
| `backend/app/services/enrichment_clients.py` | **PARTIAL** | Real `httpx` clients for NVD 2.0, CISA KEV, FIRST EPSS; tested only with `MockTransport`. |
| `backend/app/services/remediation_notifications.py` | **PARTIAL** | Real `smtplib` SMTP and `httpx` Slack webhook dispatcher; tested with fake senders / mock transport. |
| `backend/app/services/outbound_webhook_service.py`, `ticketing_service.py`, `oidc_pkce_service.py` | **PARTIAL** | Real SSRF-safe `httpx` outbound integrations (webhooks, Jira/ServiceNow, OIDC PKCE); tested via `Fake*Repository` and mock HTTP. |
| `backend/app/services/{auth,iam,tenant,asset,scan,connector,collector,identity,enrichment,finding,notification,session,api_key,reporting,dashboard_metrics,scheduler,health,seed_users}_service.py` & `scan_storage.py` & `jobs.py` | **PARTIAL** | Real business logic and validation, but **zero tests run them against real PostgreSQL/Redis** (all tested against `Fake*` repositories). `notification_service.get_channel_config` lacks role check; `seed_users_service.py` hardcodes `DEMO_EMAIL_DOMAIN = "acme.sec"` for `--purge-demo`. |
| `backend/app/workers/tasks.py` & `celery_app.py` | **PARTIAL (Broken)** | `ingest_scan_task` calls `service.process_scan(scan_id, raw_bytes=None)` because raw files are never persisted (`stored_path` is `NULL` per migration `0006`) and object-storage retrieval is unimplemented. Raises error if `JOBS_MODE=celery` is used. |
| **Repositories (`backend/app/repositories/*.py`, 19 files)** | **PARTIAL** | Real SQLAlchemy 2.0 async queries exist across all 19 repositories (`asset`, `audit`, `auth`, `base`, `collector`, `connector`, `enrichment`, `finding`, `health`, `iam`, `identity`, `integration`, `notification`, `reporting`, `scan`, `scheduler`, `seed`, `session`, `tenant`), **but 0% are executed in tests** (completely bypassed by `Fake*` repositories in `conftest.py`). |
| **Endpoint Collector (`collector/kavach_collector/*.py`)** | | **Stack gap:** Prompt specifies a Go agent; this is a Python agent (`httpx` + `sqlite3` disk spool + `hmac` signing + folder watcher). Real implementation, though `client.py` has no dedicated unit test suite (`collector/` has 0 test files). |

### 1.2 Frontend Screens (`/frontend/src` & Identical Duplicate `/src`)

> Note: When `VITE_DEMO_MODE=true`, `AuthContext.tsx` dynamically loads `demoFixtures.ts` and every screen operates in-memory. The classifications below evaluate **production / live-API mode** (`VITE_DEMO_MODE` unset).

| Screen / Component | Classification | Concrete Findings (Live Production Mode) |
|---|---|---|
| `LoginPage.tsx` | **REAL** | Calls `POST /api/v1/auth/login`. Demo panel is compiled out unless `VITE_DEMO_MODE === 'true'`. |
| `MfaVerifyStep.tsx` | **REAL** | Calls `POST /api/v1/auth/mfa/verify` (TOTP & recovery code). Demo hint is compiled out unless `VITE_DEMO_MODE === 'true'`. |
| `ProtectedRoute.tsx` | **REAL** | Enforces frontend route RBAC via `isRoleAllowedOnRoute` and records client denial event. |
| `OverviewSection.tsx` | **PARTIAL** | Calls `GET /health` and `GET /ready` (`runSystemProbe`), **but** falls back to `buildPreviewProbeSnapshot` (`http://localhost:8000`) when `!forceLive && !normalizedBase`, and displays hardcoded obsolete copy: `"Alembic 0001"`, `"Redis 7 & Celery Broker"`, `"make up"`. Never calls `GET /live`. |
| `ExecutiveDashboardSection.tsx` | **PARTIAL** | Calls `GET /api/v1/dashboards/metrics`, `GET /api/v1/reports`, `POST /api/v1/reports`, `GET /api/v1/reports/{id}/download`, `GET /api/v1/reports/stream.csv`. **Defect:** "Identity Governance & MFA Coverage" panel reads in-memory `users` & `teams` from `AuthContext`, which are `[]` in live mode (shows `0% (0/0 users) · 0 scoped teams`). |
| `AnalystDashboardSection.tsx` | **REAL** | Hydrates via `refreshDashboardMetrics` (`GET /api/v1/dashboards/metrics`) and `refreshMyReports` + CSV/PDF exports on mount. |
| `AssetsSection.tsx` (incl. `AssetDetailView.tsx`, `AssetForm.tsx`, `AssetCsvImportWizard.tsx`) | **PARTIAL** | `POST/PATCH/DELETE /api/v1/assets*` and `POST /api/v1/assets/import` are wired, **but `AssetsSection` has zero `useEffect` and never calls `GET /api/v1/assets` or `GET /api/v1/assets/{id}`**. In live mode, asset list starts empty (`[]`) on reload, `importAssetsCsv` never refreshes the list from DB, and `teams` is empty unless `ConnectorsSection` was visited first. |
| `IdentityResolutionPanel.tsx` | **PARTIAL** | Hydrates `matchCandidates`, `mergeEvents`, `deduplicatedFindings`, `sourcePriority` from `/api/v1/identity/*`, **but** depends on `AssetsSection`'s `assets` state (which is `[]` unless created in-session), never calls `GET /api/v1/identity/findings/{id}`, and fails in real Postgres under `kavach_app` due to migration `0016` RLS/GRANT bugs. |
| `ScansSection.tsx` (incl. `ScanImportWizard.tsx`) | **PARTIAL** | Calls `POST /api/v1/scans/upload` and polls `GET /api/v1/scans/{id}`, **but has zero `useEffect` and never calls `GET /api/v1/scans` or `GET /api/v1/scans/{scan_id}/findings`**. Scan history is lost on reload; also renders hardcoded `"Celery Task ID"` label. |
| `FindingsSection.tsx` | **PARTIAL** | Real API calls for findings list, detail, transition, assign, comment, attachments, exceptions, SLA policy, saved filters, in-app notifications, channels, and sweep on mount. **Blocked in real Postgres under `kavach_app`** by migration `0018` RLS/GRANT bugs; depends on `users` & `teams` for assignee/team dropdowns, which are `[]` because `GET /api/v1/users` is never called (`GET /api/v1/teams` only loads inside `ConnectorsSection`). |
| `VulnerabilitiesSection.tsx` | **PARTIAL** | Real API calls to `/api/v1/vulnerabilities*` on mount; **writes (`PUT risk-scoring/config`, `POST enrichment/sync`) fail in real Postgres under `kavach_app`** due to migration `0017` RLS/GRANT bugs. |
| `ConnectorsSection.tsx` (incl. `GenericConnectorBuilder.tsx`) | **PARTIAL** | Real API calls for connectors, `GET /api/v1/connectors/types`, `GET /api/v1/teams`, alerts, sync runs, mapping templates; exposes `fake` connector in UI descriptors (`DEFAULT_CONNECTOR_DESCRIPTORS` + backend `registry.py`); never calls `GET /api/v1/connectors/{id}`, `GET /api/v1/connectors/{id}/runs/{run_id}`, `POST /connectors/{id}/enable|disable`, or `POST /connectors/rotate-keys`. |
| `CollectorsSection.tsx` | **PARTIAL** | Calls `/api/v1/collectors`, `/alerts`, create, update, revoke on mount; never calls `GET /api/v1/collectors/{id}`; falls back to `'https://api.kavach.example.com'` if `VITE_API_BASE_URL` unset. |
| `IntegrationsSection.tsx` | **REAL** | Calls ticketing CRUD, API keys CRUD/revoke, webhooks CRUD/test/deliveries/retry, notification channels, and preferences on mount (relies on migration `0018` for notification channels). |
| `UsersTeamsSection.tsx` | **PARTIAL** | Calls `POST /users`, `PATCH /users/{id}/role`, `PATCH /users/{id}/status`, **but has zero `useEffect` and never calls `GET /api/v1/users`, `POST /api/v1/teams`, `POST /api/v1/teams/{id}/members`, or `/tenants/current/invites`** (`GET /api/v1/teams` is only fetched inside `ConnectorsSection`). Directory starts empty on reload in live mode. |
| `AuditLogsSection.tsx` | **MOCK** | Zero `useEffect`, zero API calls (`useAuth()` only reads in-memory `auditLogs`, which is `[]` in live mode except local `permission.denied` stubs). Never calls `GET /api/v1/audit-logs`. |
| `AccessControlSection.tsx` | **MOCK** | 100% static capability matrix (5 legacy roles; omits `platform_admin` vs `tenant_admin`) + local IDOR simulator (`org-acme`, `org-globex`). Zero API calls. |
| `MfaSetupSection.tsx` | **PARTIAL** | Calls `POST /auth/mfa/enroll`, `POST /auth/mfa/confirm`, `POST /auth/refresh`, `GET/PATCH /notifications/preferences`. **Never calls `POST /auth/change-password`, `GET /sessions`, `DELETE /sessions/{id}`, or `POST /sessions/revoke-others`** despite section title `"MFA, Session & Notification Settings"`. |
| `ArchitectureSection.tsx` | **MOCK** | 100% static architectural blueprint (`ARCHITECTURE_ENTRIES`, `"Module 1"`, `make up`, Celery worker). Zero API calls. |

---

## 2. Credentials, Hardcoded URLs, Production Bundle, `TODO`s, Unused Files, >400-Line Files, Dead Routes

### 2.1 Demo Users, Emails & Hardcoded Test/Demo Credentials

- **Production User Manifest (passwordless, real org):**
  - `backend/scripts/users.production.json` & `scripts/users.production.json`: `admin@jyotirmoyb.com` (`admin`), `jyotu@jyotirmoyb.com` (`analyst`), `me@jyotirmoyb.com` (`remediator`).
- **`@acme.sec` References:**
  - `backend/app/services/seed_users_service.py:20` (`DEMO_EMAIL_DOMAIN = "acme.sec"`), `:204` (`purge_demo_accounts` default domain).
  - `backend/scripts/seed_users.py` & `scripts/seed_users.py` (`--purge-demo` CLI help/flags).
  - `backend/app/tests/test_seed_users.py` (`@acme.sec` purge test fixtures).
  - `frontend/tests/opsAssets.test.ts` & `src/lib/assetDomain.test.ts`, `authDomain.test.ts`, `kavachDomain.test.ts`, `scanDomain.test.ts` (`@acme.sec` test fixtures).
  - `frontend/scripts/verify-prod-bundle.mjs:11` & `src/lib/productionBundle.test.ts:23` (forbidden string guard).
- **Dev-Only Demo Fixtures (`frontend/src/lib/demoFixtures.ts` & duplicate `src/lib/demoFixtures.ts`):**
  - `DEMO_TOTP_CODE = '482910'` (line 52), `DEMO_RECOVERY_CODES = ['K7M2-P9Q4', ...]` (lines 53-62).
  - Demo accounts (`@example.local`, lines 98-200): `admin@example.local`, `analyst@example.local`, `remediator@example.local`, `payments.eng@example.local`, `auditor@example.local`, `executive@example.local`, `jira-bot@example.local`.
  - Placeholder integrations in `demoFixtures.ts`: `https://secops-demo.atlassian.net`, `https://acme-sec.service-now.com`, `https://soar.example.com/hooks/kavach-events`, `https://events.example.com/v2/kavach-escalation`.
- **E2E Test Credentials (`frontend/e2e/helpers/kavachFixtures.ts`):**
  - `admin@acme-fintech.kavach.test` / `KavachE2E!Admin#2026` / TOTP `JBSWY3DPEHPK3PXP`
  - `analyst@acme-fintech.kavach.test` / `KavachE2E!Analyst#2026` / TOTP `KRSXG5CTMVRXEZLU`
  - `admin@meridian-health.kavach.test` / `KavachE2E!TenantB#2026` / TOTP `MFRGGZDFMZTWQ2LK`
- **Backend Test Password (`backend/app/tests/conftest.py:6535`):** `KavachStrong!2026`.

### 2.2 Hardcoded URLs (Non-Test Application Code & Config)

| Location | Hardcoded URL(s) | Notes |
|---|---|---|
| `frontend/src/lib/apiClient.ts:353` & `src/lib/apiClient.ts:353` | `https://kavach.jyotirmoyb.com` | Fallback origin in `normalizeApiBaseUrl`. |
| `frontend/src/lib/apiClient.ts:444,472,475` | `http://localhost:8000` | Default probe target when `VITE_API_BASE_URL` unset. |
| `frontend/src/components/OverviewSection.tsx:21,165` | `http://localhost:8000` | Initial/placeholder probe input. |
| `frontend/src/components/ConnectorsSection.tsx:120` | `https://api.kavach.jyotirmoyb.com` | Hardcoded fallback for webhook URL display when `VITE_API_BASE_URL` unset. |
| `frontend/src/lib/connectorDomain.ts:390,800` | `https://api.kavach.jyotirmoyb.com` | Hardcoded fallback in AWS/Generic webhook URL builder. |
| `frontend/src/lib/connectorDomain.ts:82-101,531,570,583,639-640` | CrowdStrike/Defender API URLs, `https://api.scanner.example.com` | Vendor base URLs + example default for Generic connector. |
| `frontend/src/components/CollectorsSection.tsx:222` & `collectorDomain.ts:92` | `https://api.kavach.example.com` | Fallback Docker run command server URL. |
| `frontend/src/components/GenericConnectorBuilder.tsx:173,196,532,564,884` | `https://api.scanner.example.com`, `https://exports.scanner.example.com/reports/latest.csv`, `https://api.vendor.example.com...` | Default/placeholder URLs injected into form state (`173`, `196`). |
| `frontend/src/components/IntegrationsSection.tsx:84,99,1341,1798` | `https://your-org.atlassian.net`, `https://your-instance.service-now.com`, `https://hooks.slack.com/services/...`, `https://hooks.example.com/kavach-events` | Input placeholders. |
| `frontend/.env.example:6` | `https://api.kavach.jyotirmoyb.com/api/v1` | Production-domain example env. |
| `backend/.env.example:39,41` & `.env.example:20-23,136` | `https://kavach.jyotirmoyb.com`, `http://localhost:5173`, `http://localhost:3000`, `http://localhost:8000` | Env templates. |
| `backend/app/core/config.py:311,323` & `conftest.py:29` | `http://localhost:5173`, `https://kavach.jyotirmoyb.com` | Dev defaults (`config.py`) / test env (`conftest.py`, `export_openapi.py:31`). |
| `backend/app/services/enrichment_clients.py:18-22` | `https://services.nvd.nist.gov/rest/json/cves/2.0`, `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json`, `https://api.first.org/data/v1/epss` | Official enrichment feed endpoints. |
| `backend/app/connectors/{aws_inspector,aws_sigv4,crowdstrike_falcon,microsoft_defender}.py` | Official AWS, CrowdStrike, Azure/Defender API URLs | Vendor API endpoints. |
| `backend/scripts/seed_load_data.py:487` | `https://nvd.nist.gov/vuln/detail/{cve_id}` | Synthetic load-seed script reference URL. |
| `collector/README.md:25,36` | `https://api.kavach.example.com` | Docs example. |

### 2.3 Fixtures Bundled Into the Production Build

- **Frontend JS Bundle (`dist/` and `frontend/dist/`):**
  - Verified by building both (`vite build`) and running `frontend/scripts/verify-prod-bundle.mjs` + `grep`: **`demoFixtures.ts` is NOT bundled into the production JS bundle** (`AuthContext.tsx:574` guards dynamic `import('../lib/demoFixtures')` with `import.meta.env.VITE_DEMO_MODE !== 'true'`, which Vite dead-code eliminates). Zero matches for `acme.sec`, `example.local`, `KavachAdmin!2026`, or `demoFixtures` in `dist/` or `frontend/dist/`.
  - **HOWEVER, client-side defaults & static mock datasets ARE bundled into production JS:**
    - `AuthContext.tsx:29-30` imports `DEFAULT_CONNECTOR_DESCRIPTORS` (which includes the **`fake`** connector descriptor) and `runLocalDemoGenericPreview` directly into the bundle.
    - `AccessControlSection.tsx` (`CAPABILITIES` + `org-acme`/`org-globex` IDOR simulator) and `ArchitectureSection.tsx` (`ARCHITECTURE_ENTRIES`) are bundled unconditionally.
    - `buildPreviewProbeSnapshot` (`apiClient.ts:440-463`) is bundled unconditionally.
- **Backend Production Code:**
  - `backend/app/connectors/fake.py` (`FakeConnector`) is imported and registered unconditionally in `backend/app/connectors/registry.py:6,15` with no `APP_ENV` guard.

### 2.4 `TODO` / `FIXME` Comments

4 `TODO` comments exist across the entire repo (0 `FIXME`/`XXX`/`HACK`):
1. `backend/app/connectors/crowdstrike_falcon.py:52` — `# TODO: Verify against your CrowdStrike tenant OpenAPI spec if evaluation_logic facet is ever needed`
2. `backend/app/connectors/crowdstrike_falcon.py:551` — `# TODO: CrowdStrike Spotlight apps[] objects vary slightly across OS/app sensors`
3. `backend/app/connectors/microsoft_defender.py:73` — `# TODO: Microsoft Defender for Cloud is transitioning selected workloads from grouped sub-assessments to individual recommendations plus tenant-scoped microsoft.security/cvedetails`
4. `backend/app/connectors/tenable.py:274` — `# TODO(tenable-custom-roles): Verify if minimal custom export roles lacking /server/status should fall back to GET /vulns/export/status`

### 2.5 Unused / Duplicate / Orphan Files

1. **Entire duplicate frontend at repo root** (byte-for-byte identical copy of `/frontend/src` except `vite-env.d.ts` and 5 extra root test files):
   - `/src/` (all 42 `.ts`/`.tsx` files — duplicate of `/frontend/src/`), `/index.html`, `/tsconfig.json`, `/vite.config.ts`, `/package.json` (contains unused `"@google/genai": "^2.4.0"`, `"express": "^4.21.2"`, `"@types/express": "^4.17.21"`, and Vite 8 / TS 7 vs `/frontend/package.json`'s Vite 6 / TS 5.7.3), `/bun.lock`.
2. **Duplicate root scripts:** `/scripts/seed_users.py` and `/scripts/users.production.json` duplicate `/backend/scripts/seed_users.py` and `/backend/scripts/users.production.json`.
3. **Committed build artifact:** `/backend/kavach_backend.egg-info/` (`PKG-INFO`, `SOURCES.txt`, `dependency_links.txt`, `requires.txt`, `top_level.txt`) is checked into the repository.
4. **Empty placeholder asset directory:** `/public/assets/aistudio/` (empty directory).
5. **Dormant / non-functional worker modules in serverless prod:** `backend/app/workers/celery_app.py`, `backend/app/workers/tasks.py` (`ingest_scan_task` cannot fetch raw files), `backend/app/services/jobs.py` (stubbed Celery dispatch helper).
6. **Generated docs out of sync / wrong auth labels:** `docs/api/API-REFERENCE.md` mislabels authenticated endpoints (`assets`, `connectors`, `findings`, `iam`, `identity`, `integrations`, `scans`, `tenants`, `dashboards`) as `Public / Signed Webhook` because `backend/scripts/generate_api_docs.py:55,69` only checks for the string `"require_roles"`, missing `"require_role"` and `"require_scope"`. No committed `backend/openapi.json` exists.

### 2.6 Files Over 400 Lines (89 files total; 55 excluding duplicate `/src/` and tests)

Exact `wc -l` counts (excluding `node_modules/`, `dist/`, `.git/`):

| Lines | File | Category |
|---:|---|---|
| 6678 | `backend/app/tests/conftest.py` | Backend Test (God fixture) |
| 5955 | `frontend/src/context/AuthContext.tsx` *(+5955 duplicate `src/context/AuthContext.tsx`)* | Frontend God-Object |
| 2524 | `frontend/src/components/ConnectorsSection.tsx` *(+2524 duplicate `src/...`)* | Frontend Component |
| 2260 | `frontend/src/lib/demoFixtures.ts` *(+2260 duplicate `src/...`)* | Frontend Dev Fixtures |
| 2247 | `frontend/src/components/FindingsSection.tsx` *(+2247 duplicate `src/...`)* | Frontend Component |
| 2043 | `frontend/src/components/IntegrationsSection.tsx` *(+2043 duplicate `src/...`)* | Frontend Component |
| 1886 | `backend/app/connectors/generic.py` | Backend Connector |
| 1838 | `backend/app/services/finding_service.py` | Backend Service |
| 1790 | `frontend/src/lib/connectorDomain.ts` *(+1790 duplicate `src/...`)* | Frontend Domain |
| 1683 | `backend/app/connectors/microsoft_defender.py` | Backend Connector |
| 1537 | `backend/app/services/connector_service.py` | Backend Service |
| 1532 | `frontend/src/types/api.ts` *(+1532 duplicate `src/...`)* | Frontend Types |
| 1382 | `backend/app/services/collector_service.py` | Backend Service |
| 1321 | `frontend/src/components/GenericConnectorBuilder.tsx` *(+1321 duplicate `src/...`)* | Frontend Component |
| 1318 | `frontend/src/components/VulnerabilitiesSection.tsx` *(+1318 duplicate `src/...`)* | Frontend Component |
| 1251 | `frontend/src/lib/scanDomain.ts` *(+1251 duplicate `src/...`)* | Frontend Domain |
| 1189 | `backend/app/connectors/tenable.py` | Backend Connector |
| 1149 | `backend/app/connectors/aws_inspector.py` | Backend Connector |
| 1126 | `backend/app/connectors/crowdstrike_falcon.py` | Backend Connector |
| 1120 | `frontend/src/components/IdentityResolutionPanel.tsx` *(+1120 duplicate `src/...`)* | Frontend Component |
| 1092 | `backend/app/services/ticketing_service.py` | Backend Service |
| 1003 | `backend/app/services/scheduler_service.py` | Backend Service |
| 1002 | `backend/app/repositories/identity_repository.py` | Backend Repository |
| 951 | `backend/app/tests/test_findings_remediation.py` | Backend Test |
| 884 | `backend/app/tests/test_enrichment_and_risk_scoring.py` | Backend Test |
| 879 | `backend/app/repositories/connector_repository.py` | Backend Repository |
| 870 | `backend/app/tests/test_identity_resolution.py` | Backend Test |
| 866 | `backend/app/tests/test_generic_connector.py` | Backend Test |
| 864 | `backend/alembic/versions/0007_multi_tenancy_rls.py` | Alembic Migration |
| 846 | `backend/app/services/auth_service.py` | Backend Service |
| 845 | `backend/app/tests/test_tenable_connector.py` | Backend Test |
| 842 | `backend/scripts/seed_load_data.py` | Backend Script |
| 840 | `frontend/tests/connectorDomain.test.ts` | Frontend Test |
| 812 | `frontend/src/components/CollectorsSection.tsx` *(+812 duplicate `src/...`)* | Frontend Component |
| 791 | `frontend/src/lib/reportingDomain.ts` *(+791 duplicate `src/...`)* | Frontend Domain |
| 787 | `frontend/src/components/AssetsSection.tsx` *(+787 duplicate `src/...`)* | Frontend Component |
| 775 | `backend/app/repositories/finding_repository.py` | Backend Repository |
| 763 | `backend/app/tests/test_multi_tenancy.py` | Backend Test |
| 758 | `backend/app/services/identity_engine.py` | Backend Service |
| 752 | `frontend/src/components/AnalystDashboardSection.tsx` *(+752 duplicate `src/...`)* | Frontend Component |
| 740 | `backend/app/services/asset_service.py` | Backend Service |
| 731 | `backend/app/tests/test_aws_inspector_connector.py` | Backend Test |
| 711 | `backend/app/tests/test_mobile_api.py` | Backend Test |
| 708 | `backend/app/tests/test_microsoft_defender_connector.py` | Backend Test |
| 684 | `backend/app/tests/test_integrations.py` | Backend Test |
| 683 | `backend/app/tests/test_dashboards_reporting.py` | Backend Test |
| 673 | `backend/app/api/connectors.py` | Backend API |
| 663 | `backend/app/services/outbound_webhook_service.py` | Backend Service |
| 645 | `backend/app/api/auth.py` | Backend API |
| 638 | `backend/app/services/enrichment_service.py` | Backend Service |
| 635 | `backend/app/tests/test_collectors.py` | Backend Test |
| 631 | `backend/app/repositories/scan_repository.py` | Backend Repository |
| 629 | `backend/alembic/versions/0018_findings_remediation_workflow.py` | Alembic Migration |
| 627 | `backend/app/services/scan_service.py` | Backend Service |
| 625 | `backend/app/services/identity_service.py` | Backend Service |
| 617 | `backend/app/services/tenant_service.py` | Backend Service |
| 614 | `backend/app/tests/test_seed_users.py` | Backend Test |
| 614 | `backend/app/services/enrichment_clients.py` | Backend Service |
| 613 | `backend/app/tests/test_crowdstrike_falcon_connector.py` | Backend Test |
| 610 | `backend/app/tests/test_scheduler.py` | Backend Test |
| 602 | `backend/app/tests/test_connectors.py` | Backend Test |
| 594 | `frontend/src/components/ExecutiveDashboardSection.tsx` *(+594 duplicate `src/...`)* | Frontend Component |
| 590 | `backend/app/repositories/enrichment_repository.py` | Backend Repository |
| 583 | `frontend/src/components/ScanImportWizard.tsx` *(+583 duplicate `src/...`)* | Frontend Component |
| 569 | `backend/app/core/config.py` | Backend Core |
| 558 | `backend/app/models/iam.py` | Backend ORM Models |
| 556 | `backend/app/models/connector.py` | Backend ORM Models |
| 553 | `backend/app/services/dashboard_metrics.py` | Backend Service |
| 544 | `frontend/src/lib/assetDomain.ts` *(+544 duplicate `src/...`)* | Frontend Domain |
| 544 | `backend/app/api/findings.py` | Backend API |
| 535 | `frontend/src/components/ScansSection.tsx` *(+535 duplicate `src/...`)* | Frontend Component |
| 535 | `frontend/src/components/MfaSetupSection.tsx` *(+535 duplicate `src/...`)* | Frontend Component |
| 526 | `backend/app/tests/test_security_hardening.py` | Backend Test |
| 513 | `frontend/src/components/AssetCsvImportWizard.tsx` *(+513 duplicate `src/...`)* | Frontend Component |
| 509 | `frontend/src/lib/apiClient.ts` *(+509 duplicate `src/...`)* | Frontend Core |
| 507 | `backend/app/services/seed_users_service.py` | Backend Service |
| 505 | `backend/app/api/collectors.py` | Backend API |
| 493 | `backend/app/core/security.py` | Backend Core |
| 492 | `backend/app/services/notification_service.py` | Backend Service |
| 484 | `backend/app/services/remediation_notifications.py` | Backend Service |
| 478 | `backend/app/tests/test_web_api_trust.py` | Backend Test |
| 466 | `backend/app/services/risk_scoring.py` | Backend Service |
| 464 | `backend/app/api/integrations.py` | Backend API |
| 446 | `frontend/src/components/AssetForm.tsx` *(+446 duplicate `src/...`)* | Frontend Component |
| 445 | `backend/app/models/scan.py` | Backend ORM Models |
| 444 | `backend/app/tests/test_scans.py` | Backend Test |
| 441 | `frontend/src/lib/kavachDomain.ts` *(+441 duplicate `src/...`)* | Frontend Domain |
| 438 | `backend/alembic/versions/0019_integrations_api_keys_webhooks.py` | Alembic Migration |
| 436 | `backend/app/services/reporting_service.py` | Backend Service |
| 429 | `frontend/src/components/UsersTeamsSection.tsx` *(+429 duplicate `src/...`)* | Frontend Component |
| 416 | `collector/kavach_collector/client.py` | Collector Agent |
| 414 | `backend/app/api/tenants.py` | Backend API |
| 413 | `backend/app/tests/test_assets.py` | Backend Test |
| 408 | `frontend/src/lib/riskScoringDomain.ts` *(+408 duplicate `src/...`)* | Frontend Domain |
| 403 | `backend/app/services/iam_service.py` | Backend Service |

### 2.7 Dead Routes

- **Frontend:** All 15 `AppRouteId` entries in `ROUTE_POLICIES` (`frontend/src/lib/authDomain.ts`) are rendered in `App.tsx`, and navigation works via React state (`activeSection`). However, **there is no URL router**: deep-linking (`/assets`, `/findings`, etc.) always lands on the role's default route (`overview`, `executive`, or `users-teams`) and reloads lose page position. `AccessControlSection` and `ArchitectureSection` are functional dead ends (static mock screens).
- **Backend:** 53 user-facing/admin/ops/dashboard/session/audit endpoints (plus 10 machine/collector/webhook/cron endpoints = 63 total) exist in the backend with **zero frontend callers** (listed in Section 3.2), including the entire multi-tenant/domain/group/invite UI surface (`/tenants*`, `/domains*`, `/groups*`), OIDC PKCE (`/auth/oidc/pkce/*`), invite acceptance (`/auth/invites/accept`), and session management (`/sessions*`).

---

## 3. Backend OpenAPI Schema vs. Frontend API Calls

Extracted statically across all 15 backend route modules + `main.py` (`161` endpoints total) and all `apiClient` / `fetch` calls in `frontend/src/` (`98` unique `(METHOD, PATH)` calls).

### 3.1 Frontend Calls NOT Implemented by Backend

**0 unimplemented calls.** Every endpoint called by `frontend/src/` exists in the backend with matching HTTP method and path.  
*(Note: `GET /health` and `GET /ready` are served on unprefixed `probe_router`, not under `/api/v1` — `apiClient.ts` strips any `/api/v1` suffix on `VITE_API_BASE_URL` before probing them.)*

### 3.2 Backend Endpoints NEVER Called by Frontend (`63` of `161`)

#### A. Unwired User / Admin / Operations Endpoints (`53`)
- **Auth & Sessions (8):**
  - `GET /api/v1/auth/me` (`auth.py:get_me`)
  - `POST /api/v1/auth/change-password` (`auth.py:change_password`)
  - `POST /api/v1/auth/invites/accept` (`auth.py:accept_invite`)
  - `POST /api/v1/auth/oidc/pkce/start` (`auth.py:start_oidc_pkce`)
  - `POST /api/v1/auth/oidc/pkce/exchange` (`auth.py:exchange_oidc_pkce`)
  - `GET /api/v1/sessions`, `DELETE /api/v1/sessions/{session_id}`, `POST /api/v1/sessions/revoke-others` (`sessions.py` — 3)
- **Tenants, Domains, Groups, Invites, IAM & Audit (19):**
  - `GET /api/v1/tenants`, `POST /api/v1/tenants`, `POST /api/v1/tenants/{tenant_id}/invites` (`tenants.py` — 3; no Platform Admin UI exists)
  - `GET /api/v1/tenants/current/settings`, `PATCH /api/v1/tenants/current/settings`, `POST /api/v1/tenants/current/invites` (`tenants.py` — 3)
  - `GET /api/v1/domains`, `GET /api/v1/domains/{domain_id}`, `POST /api/v1/domains`, `POST /api/v1/domains/{domain_id}/members` (`tenants.py` — 4)
  - `GET /api/v1/groups`, `GET /api/v1/groups/{group_id}`, `POST /api/v1/groups`, `POST /api/v1/groups/{group_id}/members` (`tenants.py` — 4)
  - `GET /api/v1/users`, `GET /api/v1/teams/{team_id}`, `POST /api/v1/teams`, `POST /api/v1/teams/{team_id}/members` (`iam.py` — 4; note `GET /api/v1/teams` *is* called in `AuthContext.tsx:1631` inside `refreshConnectors`, never in `UsersTeamsSection`)
  - `GET /api/v1/audit-logs` (`iam.py:list_audit_logs` — 1; `AuditLogsSection.tsx` is mock-only)
- **Assets, Scans, Identity, Connectors, Collectors (12):**
  - `GET /api/v1/assets`, `GET /api/v1/assets/{asset_id}`, `POST /api/v1/assets/bulk-delete` (`assets.py` — 3)
  - `GET /api/v1/scans`, `GET /api/v1/scans/{scan_id}/findings` (`scans.py` — 2)
  - `GET /api/v1/identity/findings/{finding_id}` (`identity.py` — 1)
  - `GET /api/v1/connectors/{connector_id}`, `GET /api/v1/connectors/{connector_id}/runs/{run_id}`, `POST /api/v1/connectors/rotate-keys`, `POST /api/v1/connectors/{connector_id}/enable`, `POST /api/v1/connectors/{connector_id}/disable` (`connectors.py` — 5)
  - `GET /api/v1/collectors/{collector_id}` (`collectors.py` — 1)
- **Granular Dashboards, Push Notifications, Probes (14):**
  - `GET /api/v1/dashboards/open-by-severity`, `/mttr`, `/sla`, `/top-risky-assets`, `/trend-90d`, `/open-kev`, `/by-group`, `/source-coverage`, `/connector-health` (`reporting.py` — 9; UI only calls `/dashboards/metrics`)
  - `GET /api/v1/notifications/push-tokens`, `POST /api/v1/notifications/push-tokens`, `DELETE /api/v1/notifications/push-tokens/{token_id}` (`notifications.py` — 3 mobile endpoints)
  - `GET /live`, `GET /api/v1/system/organizations/{organization_id}/status` (`health.py` — 2)

#### B. Non-Frontend Machine / Cron / Webhook Endpoints (`10`)
- **Collector Agent Endpoints (`collectors.py` — 5):** `POST /api/v1/collectors/enroll`, `/rotate`, `/heartbeat`, `/ingest/batch`, `/ingest/scan` (called by `collector/kavach_collector/client.py`).
- **Inbound Webhooks (`webhooks.py` — 4):** `POST /api/v1/webhooks/aws-inspector/{tenant_id}/{connector_id}`, `/generic/{tenant_id}/{connector_id}`, `/jira/{tenant_id}/{integration_id}`, `/servicenow/{tenant_id}/{integration_id}`.
- **Internal Cron Scheduler (`internal_jobs.py` — 1):** `POST /api/v1/internal/jobs/run` (called by `.github/workflows/sync-scheduler.yml`).

---

## 4. Security, Schema & Migration Defects

### 4.1 Endpoints Lacking Authorization / Scope / Role Enforcement

1. **Public / Unauthenticated Endpoints (intended, rate-limited):**
   - `GET /live`, `GET /health`, `GET /ready` (`health.py`).
   - `POST /api/v1/auth/login`, `/mfa/verify`, `/refresh`, `/logout`, `/invites/accept`, `/oidc/pkce/start`, `/oidc/pkce/exchange` (`auth.py`).
   - `POST /api/v1/collectors/enroll` (enrollment token auth), `/rotate`, `/heartbeat`, `/ingest/batch`, `/ingest/scan` (collector API key + HMAC-SHA256) (`collectors.py`).
   - `POST /api/v1/webhooks/*` (4 endpoints, vendor/HMAC signature verification) (`webhooks.py`).
   - `POST /api/v1/internal/jobs/run` (HMAC-SHA256 + timestamp + nonce replay check) (`internal_jobs.py`).
2. **CRITICAL — API-Key Scope Bypass on `get_current_principal`-only Routes (`19` endpoints):**
   `get_current_principal` authenticates both JWTs **and** `X-API-Key: kvc_...` automation keys, but **never checks `api_key_scopes`**. Because `notifications.py` (11 routes), `sessions.py` (3 routes), and 5 authenticated routes in `auth.py` (`/mfa/enroll`, `/mfa/confirm`, `/change-password`, `/session`, `/me`) depend only on `get_current_principal` (not `require_role` or `require_scope`), a narrowly scoped API key (e.g., `findings:read`) can call `PUT /api/v1/notifications/channels`, `POST /api/v1/notifications/channels/test-slack`, `DELETE /api/v1/sessions/{id}`, `POST /api/v1/auth/change-password`, etc.
3. **CRITICAL — Missing Role Check on `GET /api/v1/notifications/channels`:**
   `backend/app/api/notifications.py:246-256` uses `get_current_principal` and `NotificationService.get_channel_config` (`notification_service.py:375-382`) performs **zero role check**. Any authenticated `remediator`, `analyst`, or `executive` can read the tenant's notification channel config (`slack_webhook_masked`, `slack_channel_label`).
4. **HIGH — Scope Mismatch on `POST /api/v1/reports`:**
   `backend/app/api/reporting.py:252,261` uses `required_scopes=("reports:read",)` on a **`POST`** mutation endpoint (`create_report_export`) instead of `"reports:write"`, allowing read-only API keys to create persisted `ReportExport` rows.
5. **MEDIUM — Missing Route-Level `require_role` on `findings.py` and `integrations.py`:**
   All 16 routes in `findings.py` and all 15 routes in `integrations.py` use `require_scope(...)` only at the FastAPI router level, deferring all human RBAC enforcement into service methods (`finding_service.py`, `api_key_service.py`, `outbound_webhook_service.py`, `ticketing_service.py`). Any new service method or refactor omitting the manual `if not principal.is_tenant_admin:` guard fails open.
6. **HIGH — `FakeConnector` Enabled in Production:**
   `backend/app/connectors/registry.py:15` registers `FakeConnector` without checking `APP_ENV`, allowing `POST /api/v1/connectors` with `connector_type="fake"` in production.

### 4.2 Business Tables Without `tenant_id` (4 of 43 ORM Models)

| Table | Model (`backend/app/models/*`) | Has `tenant_id`? | Assessment |
|---|---|---|---|
| `tenants` | `Tenant` (`iam.py`) | No (is root `id`) | Root tenant table; RLS enabled (`0007`). |
| `roles` | `RoleModel` (`iam.py`) | No | Global canonical RBAC lookup table; RLS enabled (`0007`). |
| `internal_job_nonces` | `InternalJobNonce` (`connector.py`) | No | System-wide cron replay-protection ledger (`0015`); **no RLS**, `GRANT`ed to `kavach_app` (`0015`). |
| `enrichment_sync_states` | `EnrichmentSyncState` (`scan.py`) | No | Global NVD/KEV/EPSS feed state (`0017`); **no RLS, and missing `GRANT ... TO kavach_app`**. |
| *All other 39 tables* | `assets`, `users`, `findings`, `scans`, `connectors`, etc. | **Yes** | All 39 business tables carry `tenant_id` + composite `(tenant_id, ...)` FKs. |

### 4.3 Alembic Migrations That Fail or Break RLS

- **Multi-statement `op.execute()` check:** **0** migrations contain multiple SQL statements inside a single `op.execute()` outside valid PostgreSQL `DO $$ ... $$` PL/pgSQL blocks.
- **Migrations that fail / break under non-owner `kavach_app` role (as deployed to Neon):**

| Migration | Concrete Defect | Runtime Impact in PostgreSQL (`kavach_app`) |
|---|---|---|
| `0016_identity_resolution_and_dedup.py` | 1) RLS policies on `asset_match_candidates`, `asset_merge_events`, `tenant_source_priorities` read `current_setting('app.current_tenant_id', true)` (never set — `database.py` sets `app.tenant_id`) and `current_setting('app.bypass_rls', true) = 'true'` (`database.py` sets `'on'`).<br>2) **Missing `GRANT SELECT, INSERT, UPDATE, DELETE ... TO kavach_app`.** | **Total outage** on Identity Resolution (`permission denied` + 0 rows returned + `WITH CHECK` failure). |
| `0017_vulnerability_enrichment_and_risk_scoring.py` | 1) Same broken RLS on `tenant_risk_scoring_configs` (`app.current_tenant_id` + `'true'`).<br>2) **Missing `GRANT` to `kavach_app`** on `tenant_risk_scoring_configs` and `enrichment_sync_states`. | **Total outage** on Risk Scoring config & Enrichment sync state under `kavach_app`. |
| `0018_findings_remediation_workflow.py` | 1) Same broken RLS (`app.current_tenant_id` + `'true'`) on all 9 tables: `finding_comments`, `finding_attachments`, `finding_activities`, `finding_exceptions`, `tenant_sla_policies`, `finding_saved_filters`, `in_app_notifications`, `tenant_notification_channels`, `notification_delivery_logs`.<br>2) **Missing `GRANT` to `kavach_app`** on all 9 tables. | **Total outage** on Findings workflow, SLA policies, saved filters, and in-app/Slack/email notifications under `kavach_app`. |
| `0009_connectors_and_canonical_model.py` | RLS policies on `connectors`, `sync_runs`, `asset_identifiers`, `finding_sources` check `current_setting('app.platform_admin', true) = 'true'` instead of `app.bypass_rls = 'on'`. | `bypass_rls=True` queries (e.g., `scheduler_service.py` finding due connectors across tenants) return **0 rows** under `kavach_app`. |
| `0013_generic_mapping_templates.py` | RLS policy on `connector_mapping_templates` checks `app.platform_admin = 'true'` instead of `app.bypass_rls = 'on'`. | `bypass_rls=True` reads fail to bypass RLS under `kavach_app`. |
| `0021_performance_indexes.py` | Runs `CREATE EXTENSION IF NOT EXISTS pg_trgm` (requires extension-creation privilege) and creates 15 indexes **without `CONCURRENTLY`**. | Fails if migration user lacks `CREATE EXTENSION` privilege; locks production tables during index build. |
| *Remote head drift (`vercel_migrate.py`)* | Production Neon DB / synced branch previously contained an orphan `0005_user_onboarding_security_flags` head not present in `/backend/alembic/versions/` (only 21 local files exist). | `alembic upgrade head` fails with `Multiple head revisions` if the orphan file exists unless `scripts/vercel_migrate.py` bypasses it by targeting `0021_performance_indexes`. |

---

## 5. Exact Test, Typecheck, Lint & Build Results

All commands were executed read-only against the current workspace on **2026-12-15**.

### 5.1 Root Workspace (`/app/applet`)

| Command | Exit | Result |
|---|---|---|
| `npm run lint` (`tsc --noEmit`) | `0` | **PASS** (typechecks duplicate `/src` only). |
| `npm run build` (`vite build`) | `0` | **PASS** (builds `dist/assets/index-DF92klOl.js` — 1,868.85 kB, >500 kB chunk warning; Vite `__dirname` deprecation warning in `vite.config.ts:22`). |
| `npx --yes tsx --test src/lib/*.test.ts` *(concurrent with `vite build`)* | `1` | **FAIL (1/24):** `productionBundle.test.ts:31` failed with Vite build lock conflict (`Found another Vite build process for this project`). |
| `npx --yes tsx --test src/lib/*.test.ts` *(standalone)* | `0` | **PASS (24/24)** in 4.43s. |
| `node frontend/scripts/verify-prod-bundle.mjs dist` | `0` | **PASS** (`4 files scanned, 0 forbidden strings`). |

### 5.2 Frontend (`/app/applet/frontend`)

> `/frontend/node_modules` is **not installed** in this container; `tsc` and `vite` resolved via root `/node_modules`, while `eslint` and `prettier` are missing.

| Command | Exit | Result |
|---|---|---|
| `npm run typecheck` (`tsc --noEmit`) | `0` | **PASS** |
| `npm run build` (`tsc --noEmit && vite build`) | `0` | **PASS** (`frontend/dist/assets/index-Db4gkuHo.js` — 1,869.10 kB, >500 kB chunk warning). |
| `npm run lint` (`eslint .`) | `127` | **FAIL:** `sh: 1: eslint: not found` |
| `npm run format:check` (`prettier --check ...`) | `127` | **FAIL:** `sh: 1: prettier: not found` |
| `npx --yes tsx --test <each file in frontend/tests/*.test.ts>` | `0` | **PASS (61/61 across all 12 test files):** `apiClient` (6), `collectorDomain` (4), `connectorDomain` (13), `findingDomain` (4), `identityDomain` (6), `integrationDomain` (6), `opsAssets` (5), `reportingDomain` (2), `riskScoringDomain` (4), `schedulerDomain` (3), `securityHardening` (4), `testSuiteContracts` (4). *(Note: `cd frontend && npx tsx --test tests/*.test.ts` reported `0` tests when shell-expanded under Node test runner flags unless invoked per-file or from root.)* |
| `node frontend/scripts/verify-prod-bundle.mjs frontend/dist` | `0` | **PASS** (`4 files scanned, 0 forbidden strings`). |
| `npm run test:e2e` (Playwright) | — | **NOT RUN** (`@playwright/test` and backend/DB stack not installed). |

### 5.3 Backend & Collector (`/app/applet/backend`, `/app/applet/collector`)

| Command | Exit | Result |
|---|---|---|
| `python3 -m compileall -q backend/app backend/alembic backend/scripts collector/kavach_collector` | `0` | **PASS** (syntax only). |
| `python3 -m pytest` | `1` | **FAIL:** `/usr/bin/python3: No module named pytest` (`ruff`, `black`, `mypy`, `pip-audit`, `alembic`, `uv`, `pip` are all absent; container Python is `3.11.2`, whereas `backend/pyproject.toml` requires `>=3.12`). |
| `python3 -c "import sys; sys.path.insert(0, 'backend'); import app.main"` | `1` | **FAIL:** `ModuleNotFoundError: No module named 'fastapi'`. |
| `python3 backend/scripts/export_openapi.py --help` | `0` | **PASS** (`argparse` only; running without `--help` fails on missing `fastapi`). |

---

## 6. Prioritized Remediation Plan

| Priority | Effort | Area | Exact Action |
|---|---|---|---|
| **P0** | **M** | **Fix broken PostgreSQL RLS & missing `kavach_app` `GRANT`s (`0009`, `0013`, `0016`–`0018`, `enrichment_sync_states`)** | Add migration `0022` that: (1) replaces `app.current_tenant_id` and `'true'` with `app.tenant_id` and `app.bypass_rls = 'on'` on all 13 tables in `0016`–`0018`; (2) replaces `app.platform_admin = 'true'` with `app.bypass_rls = 'on'` on `0009`/`0013` tables; (3) grants `SELECT, INSERT, UPDATE, DELETE` to `kavach_app` on all tables from `0016`–`0018` + `enrichment_sync_states` (and adds `ALTER DEFAULT PRIVILEGES` for future tables). |
| **P0** | **S** | **Close API-key scope bypass & RBAC gaps** | Replace `get_current_principal` with explicit `require_scope(...)` / `require_role(...)` on `notifications.py` (all 11 routes), `sessions.py` (all 3 routes), and authenticated routes in `auth.py` (5 routes). Enforce `is_tenant_admin` / `has_tenant_wide_read` on `GET /api/v1/notifications/channels`. Change `POST /api/v1/reports` from `reports:read` to `reports:write`. Add route-level `require_role` to `findings.py` and `integrations.py`. |
| **P0** | **S** | **Remove `FakeConnector` from production registry & bundle** | Gate `FakeConnector` registration in `backend/app/connectors/registry.py` behind `settings.app_env != "production"` and strip `fake` from `DEFAULT_CONNECTOR_DESCRIPTORS` in production frontend builds. |
| **P1** | **L** | **Add real PostgreSQL + Alembic + Redis integration test suite & CI service containers** | Add `postgres:16` and `redis:7` services to `.github/workflows/ci.yml`. Run `alembic upgrade head` from empty DB, execute repository/API/RLS isolation tests as the non-owner `kavach_app` role against real Postgres, and fix the stale `set_rls_context` assertions in `test_multi_tenancy.py:730-737`. |
| **P1** | **M** | **Wire missing live-mode data fetching in frontend screens** | Add initial fetch + refresh hooks for `GET /api/v1/assets` (`AssetsSection`), `GET /api/v1/scans` & `/scans/{id}/findings` (`ScansSection`), `GET /api/v1/users` & `/teams` (`UsersTeamsSection` + `ExecutiveDashboardSection`), `GET /api/v1/audit-logs` (`AuditLogsSection`), and `/auth/change-password` + `/sessions*` (`MfaSetupSection`). |
| **P1** | **M** | **Remove duplicate root frontend/scripts & unused artifacts** | Delete duplicate `/src`, `/index.html`, `/package.json`, `/tsconfig.json`, `/vite.config.ts`, `/bun.lock`, `/scripts/seed_users.py`, `/scripts/users.production.json`, `/backend/kavach_backend.egg-info/`, and empty `/public/assets/`. Point root tooling/AI Studio runtime explicitly at `/frontend` or consolidate into one workspace. |
| **P1** | **M** | **Replace/remove static mock screens & stale infrastructure copy** | Wire `AccessControlSection.tsx` to real `/api/v1/tenants/current/settings`, `/domains`, `/groups`, `/tenants/current/invites` (or remove the fake IDOR simulator); remove or replace static `ArchitectureSection.tsx`; remove stale `"Alembic 0001"` / `"Celery Broker"` / `"make up"` strings in `OverviewSection.tsx` & `ScansSection.tsx`. |
| **P2** | **L** | **Refactor god-objects & files >400 lines** | Split `AuthContext.tsx` (5,955 lines) into domain-scoped React Query hooks (`useAssets`, `useFindings`, `useConnectors`, `useSession`, etc.); split `conftest.py` (6,678 lines), `ConnectorsSection.tsx` (2,524), `FindingsSection.tsx` (2,247), `IntegrationsSection.tsx` (2,043), `finding_service.py` (1,838), `connector_service.py` (1,537), `collector_service.py` (1,382), `generic.py` (1,886). |
| **P2** | **M** | **Resolve Celery vs serverless worker mismatch & Redis rate-limit fallback** | Either implement encrypted object-storage upload/fetch for `JOBS_MODE=celery` in `workers/tasks.py` or remove the broken Celery path cleanly. Monitor/enforce Redis availability for distributed rate limiting (`rate_limit.py`) in production. |
| **P2** | **S** | **Reconcile collector stack decision & add collector tests** | Decide whether the Python `collector/kavach_collector` replaces the Go-agent requirement or build/test the Go agent per spec; add automated unit/integration tests for `collector/kavach_collector/`. |
| **P2** | **S** | **Fix API reference generator & `0021` migration safety** | Fix `backend/scripts/generate_api_docs.py` to recognize `require_role` and `require_scope`, regenerate `docs/api/API-REFERENCE.md` and `backend/openapi.json` in CI, and guard `0021` index creation / `pg_trgm` extension checks for restricted DB roles. |
