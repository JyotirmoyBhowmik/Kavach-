#!/usr/bin/env bash
set -euo pipefail

# Run inside your GitHub Codespace after `git pull origin main` to execute every check
# that could not be run on the Windows host without Python/Node/Go/Docker.

echo "=== 1. Sync latest main ==="
git pull --rebase origin main

echo "=== 2. Backend quality, migrations, evals & tests ==="
(
  cd backend
  ruff check .
  mypy app
  python -m app.tests.accuracy.harness --check-thresholds
  python -m app.services.assistant.eval_runner
  pytest -m "not pg" -q
)

echo "=== 3. Frontend OpenAPI codegen, typecheck, tests & build ==="
(
  cd frontend
  npm run codegen
  npm run typecheck
  npm run lint
  npm test
  npm run build
)

echo "=== 4. Go agent tests ==="
(
  cd agent
  go test ./...
)

echo "=== 5. Done ==="
echo "Next manual steps:"
echo "  - Run /graphify . --update in your IDE/Codespace"
echo "  - Run k6 run load/k6_scale_test.js against staging"
echo "  - Run EXPLAIN (ANALYZE, BUFFERS) on a 5M-row staging DB (see ops/container-deployment.md)"
echo "  - Execute PITR disaster-recovery rehearsal (see docs/slo-and-dr-runbook.md)"
