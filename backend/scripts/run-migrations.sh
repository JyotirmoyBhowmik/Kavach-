#!/bin/sh
set -eu

# Dedicated one-shot migration runner executed as a CI/CD pipeline step
# before rolling out new ECS task definitions. Never leaks database URLs.

if [ -z "${MIGRATION_DATABASE_URL:-}" ]; then
  echo "[kavach-migrate] ERROR: MIGRATION_DATABASE_URL must be set for schema migrations." >&2
  exit 1
fi

echo "[kavach-migrate] Current Alembic revision:"
alembic -c alembic.ini current || true

echo "[kavach-migrate] Verifying single Alembic head:"
HEAD_COUNT=$(alembic -c alembic.ini heads | grep -c '[^[:space:]]' || true)
if [ "$HEAD_COUNT" -ne 1 ]; then
  echo "[kavach-migrate] ERROR: Expected exactly 1 Alembic head, found ${HEAD_COUNT}." >&2
  alembic -c alembic.ini heads >&2 || true
  exit 1
fi

TARGET_REV="${ALEMBIC_TARGET_REVISION:-head}"
echo "[kavach-migrate] Running: alembic upgrade ${TARGET_REV}"
alembic -c alembic.ini upgrade "${TARGET_REV}"

echo "[kavach-migrate] Schema upgrade complete. Active revision:"
alembic -c alembic.ini current
