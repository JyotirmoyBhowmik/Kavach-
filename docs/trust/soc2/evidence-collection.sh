#!/usr/bin/env bash
set -euo pipefail

# Read-only SOC 2 Type I evidence collector (run inside Codespace or CI runner).
OUT_DIR="${1:-soc2-evidence-$(date -u +%Y%m%d)}"
mkdir -p "$OUT_DIR"

echo "Collecting git change-management log..."
git log -n 50 --stat > "$OUT_DIR/change-management-git-log.txt"

echo "Collecting Alembic head check..."
ls -1 backend/alembic/versions/*.py | sort > "$OUT_DIR/migrations-list.txt"

echo "Collecting CI workflow definitions..."
cp .github/workflows/*.yml "$OUT_DIR/"

echo "Done. Review and attach PR approvals, quarterly access review CSVs, and pen-test report."
