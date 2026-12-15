#!/usr/bin/env bash
# Kavach VMS Encrypted Logical Backup & Verified Restore Tool
#
# Uses asymmetric `age` encryption so the nightly backup runner only holds the
# public key (BACKUP_AGE_PUBLIC_KEY), never the decryption private key.
#
# Subcommands:
#   backup          Dump PROD_BACKUP_DATABASE_URL -> encrypt with age -> upload to R2/S3
#   restore <file>  Verify SHA-256 -> decrypt .dump.age -> pg_restore to RESTORE_DATABASE_URL
#   verify-latest   Download latest backup from R2/S3 -> restore -> verify schema, rows & RLS

set -euo pipefail
umask 077

COMMAND="${1:-}"
TIMESTAMP="$(date -u +%Y%m%dT%H%M%SZ)"
AWS_ENDPOINT_ARGS=()
if [[ -n "${BACKUP_S3_ENDPOINT:-}" ]]; then
  AWS_ENDPOINT_ARGS=(--endpoint-url "${BACKUP_S3_ENDPOINT}")
fi

require_env() {
  local name="$1"
  if [[ -z "${!name:-}" ]]; then
    echo "ERROR: Required environment variable '${name}' is not set." >&2
    exit 2
  fi
}

verify_restored_database() {
  local db_url="$1"
  echo "[verify] Checking alembic_version, core table counts, and PostgreSQL RLS enforcement..."
  psql "${db_url}" --set=ON_ERROR_STOP=1 --no-psqlrc <<'SQL'
SET app.bypass_rls = 'on';

SELECT 'alembic_version' AS check_name, version_num AS value
FROM alembic_version;

SELECT
  'core_table_counts' AS check_name,
  (SELECT COUNT(*) FROM tenants) AS tenants,
  (SELECT COUNT(*) FROM users) AS users,
  (SELECT COUNT(*) FROM assets) AS assets,
  (SELECT COUNT(*) FROM findings) AS findings,
  (SELECT COUNT(*) FROM audit_logs) AS audit_logs;

DO $$
DECLARE
  unprotected_count INTEGER;
BEGIN
  SELECT COUNT(*) INTO unprotected_count
  FROM pg_class c
  JOIN pg_namespace n ON n.oid = c.relnamespace
  WHERE n.nspname = 'public'
    AND c.relname IN ('assets', 'findings', 'vulnerabilities', 'connectors', 'audit_logs')
    AND (NOT c.relrowsecurity OR NOT c.relforcerowsecurity);

  IF unprotected_count > 0 THEN
    RAISE EXCEPTION 'Restore integrity failure: % critical tenant tables lack FORCE ROW LEVEL SECURITY', unprotected_count;
  END IF;
END $$;
SQL
  echo "[verify] Database schema, core tables, and FORCE RLS verified successfully."
}

cmd_backup() {
  require_env PROD_BACKUP_DATABASE_URL
  require_env BACKUP_AGE_PUBLIC_KEY
  require_env BACKUP_S3_BUCKET

  local workdir
  workdir="$(mktemp -d /tmp/kavach-backup-XXXXXX)"
  trap 'rm -rf "${workdir}"' EXIT

  local base_name="kavach-prod-${TIMESTAMP}"
  local raw_dump="${workdir}/${base_name}.dump"
  local enc_dump="${workdir}/${base_name}.dump.age"
  local sha_file="${workdir}/${base_name}.dump.age.sha256"

  echo "[backup] Starting logical pg_dump (${base_name})..."
  pg_dump "${PROD_BACKUP_DATABASE_URL}" \
    --format=custom \
    --compress=9 \
    --no-owner \
    --no-privileges \
    --lock-wait-timeout=30000 \
    --file="${raw_dump}"

  if [[ ! -s "${raw_dump}" ]]; then
    echo "ERROR: pg_dump produced an empty archive." >&2
    exit 1
  fi

  echo "[backup] Encrypting archive with age public key..."
  age -r "${BACKUP_AGE_PUBLIC_KEY}" -o "${enc_dump}" "${raw_dump}"
  rm -f "${raw_dump}"

  (cd "${workdir}" && sha256sum "${base_name}.dump.age" > "${sha_file}")

  local s3_prefix="s3://${BACKUP_S3_BUCKET}/postgres/nightly"
  echo "[backup] Uploading encrypted archive and SHA-256 manifest to ${s3_prefix}/..."
  aws s3 cp "${enc_dump}" "${s3_prefix}/${base_name}.dump.age" "${AWS_ENDPOINT_ARGS[@]}" --only-show-errors
  aws s3 cp "${sha_file}" "${s3_prefix}/${base_name}.dump.age.sha256" "${AWS_ENDPOINT_ARGS[@]}" --only-show-errors

  # Maintain a pointer to the latest backup object name for automated restore drills
  printf '%s\n' "${base_name}.dump.age" > "${workdir}/LATEST"
  aws s3 cp "${workdir}/LATEST" "${s3_prefix}/LATEST" "${AWS_ENDPOINT_ARGS[@]}" --only-show-errors

  echo "[backup] Completed successfully: ${base_name}.dump.age"
}

cmd_restore() {
  local enc_file="${1:-}"
  if [[ -z "${enc_file}" || ! -f "${enc_file}" ]]; then
    echo "Usage: $0 restore <path/to/backup.dump.age>" >&2
    exit 2
  fi
  require_env BACKUP_AGE_PRIVATE_KEY
  require_env RESTORE_DATABASE_URL

  local workdir
  workdir="$(mktemp -d /tmp/kavach-restore-XXXXXX)"
  trap 'rm -rf "${workdir}"' EXIT

  local key_file="${workdir}/age.key"
  local raw_dump="${workdir}/restored.dump"
  printf '%s\n' "${BACKUP_AGE_PRIVATE_KEY}" > "${key_file}"
  chmod 600 "${key_file}"

  if [[ -f "${enc_file}.sha256" ]]; then
    echo "[restore] Verifying SHA-256 checksum..."
    (cd "$(dirname "${enc_file}")" && sha256sum -c "$(basename "${enc_file}").sha256")
  fi

  echo "[restore] Decrypting archive..."
  age -d -i "${key_file}" -o "${raw_dump}" "${enc_file}"

  echo "[restore] Enabling required extensions and restoring with pg_restore..."
  psql "${RESTORE_DATABASE_URL}" --set=ON_ERROR_STOP=1 -c "CREATE EXTENSION IF NOT EXISTS pgcrypto; CREATE EXTENSION IF NOT EXISTS pg_trgm;"
  pg_restore \
    --dbname="${RESTORE_DATABASE_URL}" \
    --clean \
    --if-exists \
    --no-owner \
    --no-privileges \
    --exit-on-error \
    "${raw_dump}"

  verify_restored_database "${RESTORE_DATABASE_URL}"
}

cmd_verify_latest() {
  require_env BACKUP_S3_BUCKET
  require_env BACKUP_AGE_PRIVATE_KEY
  require_env RESTORE_DATABASE_URL

  local workdir
  workdir="$(mktemp -d /tmp/kavach-restore-XXXXXX)"
  trap 'rm -rf "${workdir}"' EXIT

  local s3_prefix="s3://${BACKUP_S3_BUCKET}/postgres/nightly"
  echo "[verify-latest] Fetching LATEST pointer from ${s3_prefix}/LATEST..."
  aws s3 cp "${s3_prefix}/LATEST" "${workdir}/LATEST" "${AWS_ENDPOINT_ARGS[@]}" --only-show-errors
  local latest_name
  latest_name="$(tr -d '[:space:]' < "${workdir}/LATEST")"
  if [[ -z "${latest_name}" ]]; then
    echo "ERROR: LATEST backup pointer is empty." >&2
    exit 1
  fi

  echo "[verify-latest] Downloading ${latest_name} and checksum..."
  aws s3 cp "${s3_prefix}/${latest_name}" "${workdir}/${latest_name}" "${AWS_ENDPOINT_ARGS[@]}" --only-show-errors
  aws s3 cp "${s3_prefix}/${latest_name}.sha256" "${workdir}/${latest_name}.sha256" "${AWS_ENDPOINT_ARGS[@]}" --only-show-errors

  cmd_restore "${workdir}/${latest_name}"
}

case "${COMMAND}" in
  backup)
    cmd_backup
    ;;
  restore)
    shift
    cmd_restore "${1:-}"
    ;;
  verify-latest)
    cmd_verify_latest
    ;;
  *)
    echo "Usage: $0 {backup|restore <file.dump.age>|verify-latest}" >&2
    exit 2
    ;;
esac
