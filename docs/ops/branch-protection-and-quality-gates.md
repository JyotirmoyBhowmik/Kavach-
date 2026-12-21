# GitHub Branch Protection & Quality Gates Runbook

This document defines the mandatory repository settings and CI/CD quality gates required so unverified, insecure, or mock-polluted code cannot reach `main` or production.

---

## 1. Required GitHub Branch Protection Settings (`main`)

Configure in **GitHub Repository Settings → Branches → Branch protection rules** (or **Repository Rulesets**) targeting `main`:

1. **Block direct pushes to `main`**
   - Enable **Require a pull request before merging**
   - Enable **Require approvals** (minimum **1** approval from a repository maintainer/codeowner)
   - Enable **Dismiss stale pull request approvals when new commits are pushed**
   - Enable **Require conversation resolution before merging**
   - Enable **Do not allow bypassing the above settings** (also applies to repository administrators)
   - Disable **Allow force pushes** and **Allow deletions**

2. **Require all CI quality gate checks to pass**
   - Enable **Require status checks to pass before merging**
   - Enable **Require branches to be up to date before merging**
   - Mark the following exact GitHub Actions job names from [`.github/workflows/ci.yml`](../../.github/workflows/ci.yml) as **Required**:
     - `Backend (Ruff, Mypy, Alembic, Smoke & Pytest)`
     - `Frontend (Typecheck, ESLint, Vitest, Build & Bundle Guard)`
     - `E2E (Playwright on Docker Compose)`
     - `Security (pip-audit, npm audit, Trivy & Gitleaks)`

3. **Deployment Environments**
   - `preview`: Triggered only on `pull_request` events after all 4 quality gate jobs succeed; provisions an isolated Neon PR branch (`preview/pr-<number>`).
   - `production`: Triggered only on `push` to `refs/heads/main` after all 4 quality gate jobs succeed; protect the `production` GitHub Environment with required reviewers if manual release sign-off is desired.

---

## 2. Automated Quality Gate Matrix

Every `push` and `pull_request` triggers `.github/workflows/ci.yml`:

| Gate Job | Checks Enforced | Failure Condition |
| --- | --- | --- |
| **Backend (Ruff, Mypy, Alembic, Smoke & Pytest)** | `ruff check .`, `black --check .`, `mypy app`, `python -c "from app.main import app"`, `alembic upgrade head` (empty DB), `alembic downgrade -1 && alembic upgrade head`, `alembic downgrade base && alembic upgrade head`, `RUN_PG_TESTS=1 pytest -q` against `postgres:16-alpine` + `redis:7-alpine` | Any lint/type error, broken import, failed up/down migration, or failing unit/PostgreSQL test |
| **Frontend (Typecheck, ESLint, Vitest, Build & Bundle Guard)** | `tsc --noEmit`, `npm run lint` (ESLint), `npm run format:check`, `npm test` (Vitest), `npm run build`, `npm run test:bundle` (`verify-prod-bundle.mjs`) | Any type/lint/format/test/build error or any trace of `acme.sec`, `demoFixtures`, `fixtures`, or dev credentials in `dist/` |
| **E2E (Playwright on Docker Compose)** | `docker compose up -d --build --wait`, `scripts/seed_e2e.py`, `/ready` health probe, Playwright suite (`01`–`06`) against live `api` + `postgres` + `redis` + `frontend` | Any unhealthy container, failed DB seed, or E2E journey regression |
| **Security (pip-audit, npm audit, Trivy & Gitleaks)** | `pip-audit --strict`, `npm audit --audit-level=high`, Gitleaks full-history secret scan, Trivy FS scan (`CRITICAL,HIGH`), Trivy backend container image scan | Known high/critical CVE, misconfiguration, or leaked secret anywhere in git history |

---

## 3. One-Command Local Development Stack

Start the complete stack (`postgres`, `redis`, automatic `migrate` (`alembic upgrade head`), `api`, `worker`, and `frontend`) with one command:

```bash
docker compose up --build
```

Services started automatically with local development defaults (optional `.env` overrides supported):

- **Frontend Console:** `http://localhost:5173`
- **Backend FastAPI + OpenAPI:** `http://localhost:8000/api/v1/docs`
- **Readiness Probe:** `http://localhost:8000/ready`
- **PostgreSQL 16:** `127.0.0.1:5432`
- **Redis 7:** `127.0.0.1:6379`

To seed non-production E2E accounts and baseline findings locally:

```bash
docker compose exec api python scripts/seed_e2e.py
```

---

## 4. Production Bundle Leak Guard

Both `frontend/scripts/verify-prod-bundle.mjs` (`npm run test:bundle`) and `frontend/tests/productionBundle.test.ts` (run inside `npm test` / Vitest) scan every compiled asset in the production Vite build and fail immediately if any of the following appear:

- `acme.sec`
- `demoFixtures` / `demo-fixtures` / `demo_fixtures`
- Any `fixtures` module path or symbol
- `example.local`, `Role test accounts`, `KavachAdmin!2026`, `KavachUser!2026`, `KavachE2E!`, `DEMO_TOTP_CODE`, or `DEMO_RECOVERY_CODES`
- `Demo preview simulator`, `Fake Connector`, `type: 'fake'` / `fake_connector`, or `connectorFixtures`
