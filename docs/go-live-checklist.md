# Kavach VMS — Production Go-Live Checklist

Every item below must remain **checked with recorded proof** (command output, CI run URL, or screenshot of the referenced screen) before onboarding external production customers.

**Reference Runbooks:**
- [Vercel Deployment & First-Time Setup](./deploy-vercel.md)
- [Infrastructure & Env Checklist](./infrastructure.md)
- [Free-Tier & Cold-Start Guide](./ops/free-tier-scaling-guide.md)
- [Backup & Restore Guide](./ops/backup-and-restore.md)
- [Deployment Rehearsal Report](./ops/deployment-rehearsal-report.md)
- [Observability & Uptime Guide](./ops/observability-and-uptime.md)
- [Secrets Rotation Runbook](./ops/secrets-rotation-runbook.md)
- [Pentest Scope & Brief](./security/pentest-scope-and-brief.md)

---

## 1. CI/CD, Golden-Path E2E & Schema Readiness

- [ ] **All CI workflow jobs green on the target release commit/tag (including golden-path E2E)**
  - **Status:** `not verifiable here` — GitHub Actions, Docker Compose, PostgreSQL 16, and Go are not available in this container. Frontend `npm ci && npm run build`, Vitest (111 tests), and 42 stdlib Python tests passed locally; CI config now includes the `audit_logs` privilege-diff gate and `pytest-xdist`.
  - **Proof (Command):** Verify all required jobs (`backend-quality`, `frontend-quality`, `e2e-docker-compose`, `e2e-full-product` golden-path suite, `security-scans`, `agent-quality`, `agent-install-matrix`, `agent-integration`, `agent-windows-msi`) succeeded in `.github/workflows/ci.yml`:
    ```bash
    gh run list --workflow=ci.yml --branch main --limit 5
    gh run view <RUN_ID> --exit-status
    ```
  - **Local / Standalone Proof (Golden-Path E2E & Agent Integration):**
    ```bash
    python3 scripts/e2e_full_product.py
    python3 -m unittest -v backend/app/tests/test_report_exporters_and_delivery.py backend/app/tests/test_deployment_readiness_unittest.py backend/app/tests/test_security_verification_unittest.py
    ```

- [ ] **Single Alembic head verified and applied to the production database**
  - **Status:** `not done` — Repository has 1 Alembic head (`0035_management_gaps_lifecycle`, checked statically via AST across 35 revisions); applying `backend/scripts/run-migrations.sh` against the live Neon production DB has not been executed from here.
  - **Proof (Command — Code & Production DB):**
    ```bash
    # Confirm repo has exactly 1 Alembic head
    cd backend && HEADS=$(alembic heads) && echo "$HEADS" && test "$(echo "$HEADS" | grep -c '(head)')" -eq 1

    # Confirm production database schema matches that exact head revision
    MIGRATION_DATABASE_URL="$PROD_MIGRATION_DATABASE_URL" alembic -c alembic.ini current
    psql "$PROD_MIGRATION_DATABASE_URL" --set=ON_ERROR_STOP=1 -c "SELECT version_num FROM alembic_version;"
    ```
  - **Proof (Deploy Pipeline):** Confirm the migration step exited `0` prior to service rollout via `backend/scripts/run-migrations.sh` (using direct non-pooled `MIGRATION_DATABASE_URL`), `.github/workflows/deploy-production.yml` (ECS), or `backend/scripts/vercel_migrate.py` (`VERCEL_ENV=production`). Confirm `backend/app/main.py` and `backend/api/index.py` execute zero startup migrations.

---

## 2. Production Environment Variables & Owners

- [ ] **Every required production environment variable is set, non-placeholder, and assigned an owner**
  - **Status:** `not done` — All required variables, formats, and generation commands are documented in `docs/deploy-vercel.md` and `backend/.env.example`, but live Vercel Production / Secrets Manager values cannot be configured or inspected here.
  - **Proof (Command):** Compare deployed Vercel Production settings / AWS Secrets Manager keys against `docs/infrastructure.md` §5 and run startup config validation against the production env set:
    ```bash
    # On AWS ECS / Secrets Manager
    aws secretsmanager list-secrets --query 'SecretList[].{Name:Name,LastRotated:LastRotatedDate}' --output table

    # On Vercel Backend / Frontend Projects
    vercel env ls production --cwd backend
    vercel env ls production --cwd frontend

    # Validate required production env constraints (fails fast if missing/weak)
    python3 -c "from app.core.config import validate_production_env; validate_production_env(); print('PROD_CONFIG_OK')"
    ```
  - **Production Variable & Owner Sign-Off Table:**

| Variable | Owner | Required In Prod | Purpose / Verification |
| --- | --- | :---: | --- |
| `APP_ENV` | Platform/SRE | **Yes** (`production`) | Enforces HTTPS, fail-fast config validation, and disables `fake` connector |
| `ENABLE_API_DOCS` | Security | **Yes** (`false`) | Disables `/api/v1/openapi.json`, `/docs`, `/redoc` in production |
| `SECRET_KEY` | Security | **Yes** (≥32 chars) | JWT signing & MFA encryption key |
| `ENCRYPTION_KEY` | Security | **Yes** (`k1:<≥32 chars>`) | Field-level encryption for connector/integration credentials |
| `ENCRYPTION_PREVIOUS_KEYS` | Security | Rotation only | Dual-key overlap during zero-downtime key rotation |
| `DATABASE_URL` | Platform/SRE | **Yes** (`kavach_app` `NOBYPASSRLS`) | App runtime PostgreSQL connection with enforced RLS (`?sslmode=require`) |
| `MIGRATION_DATABASE_URL` | Platform/SRE | **Yes** (deploy task only) | Owner/DDL URI injected strictly into deploy migration step (never app runtime) |
| `REDIS_URL` | Platform/SRE | **Yes** (`rediss://`) | TLS Redis / Upstash for rate limiting and dashboard cache |
| `CORS_ORIGINS` | Security | **Yes** (HTTPS, no `*`) | Explicit frontend SPA origin allowlist |
| `FRONTEND_URL` | Platform/SRE | **Yes** (HTTPS) | Public SPA base URL for onboarding invites & links |
| `TRUST_PROXY_HEADERS` | Platform/SRE | **Yes** (behind ALB/CF) | Trusts `X-Forwarded-For` only from edge proxy |
| `TRUSTED_MTLS_PROXY_SECRET` | Security | **Yes** (≥32 bytes) | Shared secret (`X-Kavach-Proxy-Secret`) authenticating edge mTLS forwarding |
| `INTERNAL_JOB_SECRET` | Security | **Yes** (≥32 chars) | HMAC-SHA256 key guarding `POST /internal/jobs/run` |
| `NVD_API_KEY` | Product/Ops | **Yes** | Authenticated NVD API v2 sync (prevents anonymous rate throttling) |
| `AGENT_CONFIG_SIGNING_KEY` | Security | Recommended | Signs endpoint agent schedules & one-time scan flags |
| `COLLECTOR_CONFIG_SIGNING_KEY` | Security | Recommended | Signs collector configuration & job envelopes |
| `AGENT_RELEASE_SIGNING_PUBLIC_KEYS` | Security | **Yes** (if auto-update) | Ed25519 `<kid>:<base64url>` public keys trusting agent updates |
| `AGENT_RELEASE_SIGNING_PRIVATE_KEY` | Security | **Must be EMPTY in API** | Held offline / in CI `agent-release` environment only |
| `AGENT_RELEASE_ALLOWED_DOWNLOAD_HOSTS` | Security | **Yes** | SSRF allowlist for agent update downloads |
| `SENTRY_DSN` & `SENTRY_ENVIRONMENT` | Platform/SRE | Recommended | Error tracking without PII (`SENTRY_TRACES_SAMPLE_RATE=0.05`) |
| `METRICS_AUTH_TOKEN` | Security | **Yes** (ECS/Prom) | Bearer token protecting `GET /metrics` (fails closed with 503 if unset) |
| `SMTP_HOST`, `SMTP_USERNAME`, `SMTP_PASSWORD`, `SMTP_FROM_EMAIL` | Platform/SRE | Recommended | Scheduled PDF/CSV report delivery & remediation alerts |
| `VITE_API_BASE_URL` | Platform/SRE | **Yes** (HTTPS) | Frontend build-time API origin |
| `VITE_DEMO_MODE` | Security | **Must be EMPTY / unset** | Ensures no dev/demo login helpers compile into frontend bundle |

---

## 3. Clean Production State (No Demo Data or Fake Connector)

- [ ] **No `@acme.sec` demo users, demo fixtures, or `fake` connector active in production**
  - **Status:** `not verifiable here` — Frontend production bundle audit passed (`0 forbidden strings`). Production DB query and runtime `APP_ENV=production` backend connector registry check require production DB / installed backend deps.
  - **Proof (Command — Frontend Bundle Audit):**
    ```bash
    cd frontend && NODE_ENV=production npm run build && npm run test:bundle
    # Must report: "0 forbidden strings" (checks acme.sec, demoFixtures, fixtures, fake connector labels/types)
    ```
  - **Proof (Command — Backend Registry & Production DB):**
    ```bash
    # Confirm 'fake' connector is excluded when APP_ENV=production
    APP_ENV=production SECRET_KEY=verify-32-chars-minimum-placeholder!! \
      ENCRYPTION_KEY=v1:verify-32-chars-minimum-placeholder!! \
      DATABASE_URL=postgresql://kavach_app:x@localhost/neondb \
      REDIS_URL=rediss://default:x@localhost:6379 \
      CORS_ORIGINS=https://kavach.jyotirmoyb.com \
      FRONTEND_URL=https://kavach.jyotirmoyb.com \
      python3 -c "from app.connectors.registry import list_supported_connectors; types = [c.connector_type for c in list_supported_connectors()]; assert 'fake' not in types, types; print('Active connectors:', types)"

    # Purge any leftover demo accounts and verify zero fake connectors or @acme.sec users exist in prod DB
    APP_ENV=production python3 backend/scripts/seed_users.py --purge-demo --confirm
    psql "$PROD_BACKUP_DATABASE_URL" --set=ON_ERROR_STOP=1 -c "
      SET app.bypass_rls = 'on';
      SELECT COUNT(*) AS demo_users FROM users WHERE email ILIKE '%@acme.sec' OR email ILIKE '%@example.local';
      SELECT COUNT(*) AS fake_connectors FROM connectors WHERE type = 'fake';
    "
    ```
  - **Proof (Screen):** Log into the production web UI → **Connectors** (`#connectors`) → **Add Connector** dropdown must list only real connectors (`aws_inspector`, `tenable`, `microsoft_defender`, `crowdstrike_falcon`, `generic`) and zero simulated/fake types.

---

## 4. Real Users & Enforced MFA

- [ ] **Real production users seeded/onboarded with enforced TOTP MFA (or production OIDC MFA)**
  - **Status:** `not done` — `backend/scripts/users.production.json` configures `admin@jyotirmoyb.com` as `platform_admin` with mandatory MFA enrollment; running `seed_users.py` against production and enrolling real TOTP authenticators remains to be done.
  - **Proof (Command):**
    ```bash
    # Seed initial production users from manifest if not already provisioned
    APP_ENV=production python3 backend/scripts/seed_users.py --users-file backend/scripts/users.production.json --confirm

    # Verify every active production user has MFA enabled (or enrollment required before first use) and real corporate domain
    psql "$PROD_BACKUP_DATABASE_URL" --set=ON_ERROR_STOP=1 -c "
      SET app.bypass_rls = 'on';
      SELECT email, role, is_active, mfa_enabled, mfa_enrollment_required, must_change_password
      FROM users
      ORDER BY created_at;
    "
    ```
  - **Proof (Screen):** Web UI → **Users & Teams** (`#users-teams`) and **MFA & Session** (`#mfa-security`) confirm every active human account shows MFA **Enabled** and TOTP login verification succeeds end-to-end.

---

## 5. Vulnerability Knowledge Base & NVD API Key

- [ ] **`NVD_API_KEY` configured in production runtime and scheduler**
  - **Status:** `not verifiable here` — Live production secrets cannot be inspected from this container.
  - **Proof (Command):**
    ```bash
    # Verify NVD_API_KEY is present and recognized by Settings (prints boolean only, never secret value)
    python3 -c "from app.core.config import get_settings; s = get_settings(); assert s.nvd_api_key and len(s.nvd_api_key.get_secret_value().strip()) > 0; print('NVD_API_KEY configured: true')"
    ```

- [ ] **Vulnerability Knowledge Base feeds synced, scoped, within DB size limits, and fresh**
  - **Status:** `not verifiable here` — Offline seed bundle `backend/app/data/cvss_seed_bundle.json` exists in repo; live production `POST /api/v1/kb/seed-bundle`, `POST /api/v1/kb/sync`, and `GET /api/v1/kb/freshness` must be executed against the deployed API.
  - **Proof (Command):** Query `GET /api/v1/kb/freshness` with a production admin JWT and confirm `stale_feed_count == 0`, `failing_feed_count == 0`, and `db_size_guard.status == "ok"`:
    ```bash
    curl -fsS -H "Authorization: Bearer $PROD_ADMIN_JWT" \
      "https://<PROD_API_HOST>/api/v1/kb/freshness" | jq '{
        db_size_guard,
        stale_feed_count,
        failing_feed_count,
        feeds: [.feeds[] | {source, status, freshness_status, last_success_at, lag_hours, record_count}]
      }'
    ```
  - **Proof (Screen):** Web UI → **Vulnerabilities** (`#vulnerabilities`) → **Knowledge Base Freshness** tab (`KnowledgeBasePanel`) shows every enabled feed (`nvd`, `osv`, `cisa_kev`, `epss`, active distros/MSRC) as **Fresh** with zero unacknowledged stale-feed alerts.

---

## 6. First Agent Enrolled & Hand-Verified Real Finding

- [ ] **First production endpoint agent enrolled and heartbeat/inventory healthy**
  - **Status:** `not done` — Requires deployed production API, enrolled host, and live `/api/v1/agent-operations/coverage` check.
  - **Proof (Command — Host & API):**
    ```bash
    # On enrolled host (Linux systemd example)
    systemctl status kavach-agent --no-pager
    journalctl -u kavach-agent -n 30 --no-pager

    # Against production API
    curl -fsS -H "Authorization: Bearer $PROD_ADMIN_JWT" \
      "https://<PROD_API_HOST>/api/v1/agent-operations/coverage" | jq '{total_assets, agent_covered_assets, offline_agents, failed_collector_agents}'
    ```
  - **Proof (Screen):** Web UI → **Endpoint Agents** (`#agents`) shows the host **Online** with a current `last_inventory_at` timestamp and zero failed collectors.

- [ ] **At least one real matched finding verified by hand against the upstream vendor advisory**
  - **Status:** `not done` — Depends on completing live agent enrollment and KB sync above.
  - **Proof (Command + Manual Audit):** Pick one open finding from the newly enrolled host via API and cross-check installed package version, fixed version, CVE ID, CVSS vector, and advisory URL directly against the upstream vendor tracker (e.g., Debian Security Tracker, Ubuntu CVE Tracker, Red Hat/Rocky Errata, Alpine SecDB, or NVD/MSRC):
    ```bash
    curl -fsS -H "Authorization: Bearer $PROD_ADMIN_JWT" \
      "https://<PROD_API_HOST>/api/v1/findings?limit=10" | jq '.items[] | {
        id, asset_name, package_name, installed_version, fixed_version,
        cve_id, severity, cvss_score, last_inventory_at, source_advisory_id
      }'
    ```
  - **Proof (Screen & Record):** Open the finding in **Findings & SLA** (`#findings`) → **Finding Detail** and record the CVE ID, package/version pair, vendor advisory URL, and verifier initials in the sign-off log below.

---

## 7. Backup Restore & Rollback Rehearsal

- [ ] **Nightly encrypted backup restored once into a fresh database and verified**
  - **Status:** `not verifiable here` — Requires a live encrypted backup archive and PostgreSQL 16.
  - **Proof (Command):** Trigger `.github/workflows/nightly-db-backup.yml` with `run_restore_drill=true` (or run `./scripts/backup_and_restore.sh verify-latest` against a clean PostgreSQL 16 DB), confirming SHA-256 verification, zero `pg_restore --exit-on-error` errors, matching `alembic_version`, populated core counts, active `FORCE ROW LEVEL SECURITY`, and elapsed RTO recorded in [docs/ops/backup-and-restore.md](./ops/backup-and-restore.md) §5:
    ```bash
    gh workflow run nightly-db-backup.yml -f run_restore_drill=true
    gh run watch
    ```

- [ ] **Rollback workflow rehearsed cleanly without database downgrade**
  - **Status:** `not verifiable here` — Requires staging/production deployment workflow access via GitHub Actions.
  - **Proof (Command):** Rehearse `.github/workflows/rollback.yml` in staging (or verify rollback revision + probes in production target) and confirm `/health` and `/ready` return `200`:
    ```bash
    gh workflow run rollback.yml -f environment=staging -f service=all
    gh run watch
    curl -fsS "https://<API_HOST>/health" && curl -fsS "https://<API_HOST>/ready"
    ```

---

## 8. Domains, TLS, CORS & Health Probes

- [ ] **Production custom domains, TLS certificates, CORS allowlist, and probes verified**
  - **Status:** `not verifiable here` — Repo config verified (`frontend/vercel.json` CSP/HSTS/SPA rewrite, `backend/vercel.json` `sin1`); live TLS, CORS preflight, and `/live`/`/health`/`/ready` probes require deployed custom domains.
  - **Proof (Command):**
    ```bash
    # TLS certificate subject & expiry check
    echo | openssl s_client -servername "<PROD_API_HOST>" -connect "<PROD_API_HOST>:443" 2>/dev/null \
      | openssl x509 -noout -subject -issuer -dates

    # Allowed origin receives exact Access-Control-Allow-Origin + credentials; untrusted origin is rejected
    curl -fsS -I -X OPTIONS -H "Origin: https://<PROD_FRONTEND_HOST>" \
      -H "Access-Control-Request-Method: GET" "https://<PROD_API_HOST>/api/v1/auth/me" | grep -iE 'access-control-allow|strict-transport-security'

    UNTRUSTED_HDR=$(curl -sS -I -X OPTIONS -H "Origin: https://evil.example" \
      -H "Access-Control-Request-Method: GET" "https://<PROD_API_HOST>/api/v1/auth/me")
    ! echo "$UNTRUSTED_HDR" | grep -qi "evil.example"

    # Liveness, DB health, and full DB+Redis readiness probes
    curl -fsS "https://<PROD_API_HOST>/live"
    curl -fsS "https://<PROD_API_HOST>/health"
    curl -fsS "https://<PROD_API_HOST>/ready"
    ```
  - **Proof (Screen):** Browser DevTools Network tab on `https://<PROD_FRONTEND_HOST>` shows valid HTTPS lock, `200` API responses with `HttpOnly; Secure` refresh cookies, and zero CORS console errors.

---

## 9. Secrets Rotation & Penetration Testing

- [ ] **All secrets rotated after any suspected exposure, CI leak, or handoff (and routine baseline established)**
  - **Status:** `not done` — Gitleaks is not installed in this container and live provider secret rotation cannot be performed here.
  - **Proof (Command):** Audit git history with Gitleaks and confirm rotation timestamps/key IDs per [docs/ops/secrets-rotation-runbook.md](./ops/secrets-rotation-runbook.md):
    ```bash
    # Confirm zero leaked secrets in git history
    docker run --rm -v "${PWD}:/repo" ghcr.io/gitleaks/gitleaks:v8.24.0 detect --source=/repo --verbose --redact

    # Confirm no stale encrypted connector rows remain on retired key IDs after ENCRYPTION_KEY rotation
    python3 backend/scripts/rotate_secrets.py rotate-encryption-key --dry-run
    ```

- [ ] **Independent penetration test scheduled (and Critical/High findings remediated) before onboarding paying customers**
  - **Status:** `not done` — Requires scheduling an external/independent engagement prior to onboarding paying customers.
  - **Proof (Record & Command):** Confirm engagement dates, vendor/team assignment, isolated pentest staging environment (`backend/scripts/seed_pentest.py` — refuses `APP_ENV=production`), and open tracking sheet in [docs/security/pentest-scope-and-brief.md](./security/pentest-scope-and-brief.md) and [docs/security/pentest-remediation-tracker.md](./security/pentest-remediation-tracker.md):
    ```bash
    # Provision isolated staging pentest tenants (never production)
    APP_ENV=staging python3 backend/scripts/seed_pentest.py
    ```

---

## Go-Live Sign-Off Log

| Gate | Verifier Name / Initials | Date (UTC) | Evidence Link (CI Run / Screenshot / Advisory URL) |
| --- | --- | --- | --- |
| CI + Golden-Path E2E Green | | | |
| Single Alembic Head Applied | | | |
| Prod Env Vars + Owners Verified | | | |
| Demo Data & Fake Connector Purged | | | |
| Real Users + MFA Verified | | | |
| KB Synced & `NVD_API_KEY` Active | | | |
| First Agent + Hand-Verified Finding | | | |
| Backup Restore & Rollback Rehearsed | | | |
| Domains, TLS & CORS Verified | | | |
| Secrets Hygiene + Pentest Scheduled | | | |
