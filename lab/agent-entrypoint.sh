#!/bin/sh
set -eu

CONFIG_DIR="/etc/kavach-agent"
CONFIG_PATH="${CONFIG_DIR}/agent.conf"
TOKEN_PATH="${CONFIG_DIR}/enrollment.token"
STATE_DIR="/var/lib/kavach-agent"
SPOOL_DIR="${STATE_DIR}/spool"
SERVER_URL="${KAVACH_SERVER_URL:-http://api:8000}"
LOG_LEVEL="${KAVACH_LOG_LEVEL:-INFO}"
ALLOW_INSECURE_HTTP="${KAVACH_ALLOW_INSECURE_HTTP_FOR_DEV:-true}"

umask 077
mkdir -p "${CONFIG_DIR}" "${STATE_DIR}" "${SPOOL_DIR}"
chmod 700 "${CONFIG_DIR}" "${STATE_DIR}" "${SPOOL_DIR}"

if [ ! -f "${CONFIG_PATH}" ]; then
  cat > "${CONFIG_PATH}" <<EOF
{
  "server_url": "${SERVER_URL}",
  "enrollment_token_file": "${TOKEN_PATH}",
  "state_dir": "${STATE_DIR}",
  "spool_dir": "${SPOOL_DIR}",
  "allow_insecure_http_for_dev": ${ALLOW_INSECURE_HTTP},
  "log_level": "${LOG_LEVEL}",
  "max_memory_mb": 128,
  "max_cpu_percent": 5,
  "max_spool_mb": 64,
  "enable_snap": false,
  "enable_flatpak": false,
  "enable_wua": false
}
EOF
  chmod 600 "${CONFIG_PATH}"
fi

# Wait cleanly until either enrolled state exists or lab/run_lab.py writes an enrollment token.
if [ ! -f "${STATE_DIR}/state.json" ] && [ ! -f "${TOKEN_PATH}" ]; then
  echo "kavach-lab: awaiting enrollment token at ${TOKEN_PATH} (run: python3 lab/run_lab.py)" >&2
  while [ ! -f "${STATE_DIR}/state.json" ] && [ ! -f "${TOKEN_PATH}" ]; do
    sleep 2
  done
fi

exec /usr/local/bin/kavach-agent \
  --config "${CONFIG_PATH}" \
  --enroll-token-file "${TOKEN_PATH}"
