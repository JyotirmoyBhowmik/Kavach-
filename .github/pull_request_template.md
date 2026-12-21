## Summary

<!-- Describe what changed, why, and any architectural or security trade-offs. -->

## Linked Issue / Step

- Closes #

## Type of Change

- [ ] Bug fix (non-breaking)
- [ ] Feature (database-backed + authorized + tested)
- [ ] Security / RLS / Auth hardening
- [ ] Database migration (`backend/alembic/versions/`)
- [ ] CI/CD, Docker, or documentation

## Definition of Done (Required Before Merge)

### Code Quality & Size
- [ ] Zero mock data or demo fixtures (`acme.sec`, `demoFixtures`, `example.local`) in production code paths
- [ ] No file exceeds 400 lines (or refactor justification documented)
- [ ] Zero `TODO` / `FIXME` placeholders left in shipped code
- [ ] No secrets, tokens, or private keys committed (`.env`, API keys, PEM keys)

### Backend Verification
- [ ] `cd backend && ruff check .` passes
- [ ] `cd backend && black --check .` passes
- [ ] `cd backend && mypy app` passes (`strict = true`)
- [ ] `python -c "from app.main import app; assert app.routes"` import smoke test passes
- [ ] Alembic `upgrade head` from empty PostgreSQL DB + `downgrade` / `upgrade` cycle passes
- [ ] `cd backend && RUN_PG_TESTS=1 pytest -m pg -v && pytest -m "not pg" -q` passes against real PostgreSQL (with `tenant_id` + RLS verified where applicable)
- [ ] OpenAPI schema / API docs updated if endpoints changed (`backend/scripts/export_openapi.py`, `docs/api/API-REFERENCE.md`)

### Frontend Verification
- [ ] `cd frontend && npx tsc --noEmit` passes
- [ ] `cd frontend && npm run lint` passes
- [ ] `cd frontend && npm run format:check` passes
- [ ] `cd frontend && npm test` (Vitest) passes
- [ ] `cd frontend && npm run build && npm run test:bundle` passes (zero `acme.sec` / `demoFixtures` / `fixtures` / fake connector UI in `dist/`)

### End-to-End & Security Verification
- [ ] Playwright E2E passes against live `docker compose` stack (`backend` + `postgres` + `redis` + `frontend`)
- [ ] `pip-audit`, `npm audit --audit-level=high`, Trivy FS scan, and Gitleaks secret scan pass
- [ ] Documentation updated (`README.md`, `docs/`, runbooks) if behavior or configuration changed
