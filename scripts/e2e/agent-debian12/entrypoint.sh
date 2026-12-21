#!/bin/sh
# Configures strict-permission agent config & optional enrollment token, then runs
# the real kavach-agent binary with --once (or a custom command such as upgrade).
set -eu

if [ "${1:-}" = "upgrade" ]; then
  TARGET_VERSION="${2:-3.0.11-1~deb12u2}"
  /opt/kavach-e2e/set-openssl-version.sh "$TARGET_VERSION"
  exit 0
fi

if [ -n "${KAVACH_SET_OPENSSL_VERSION:-}" ]; then
  /opt/kavach-e2e/set-openssl-version.sh "$KAVACH_SET_OPENSSL_VERSION"
fi

CFG_PATH="/etc/kavach-agent/config.json"
TOKEN_PATH="/etc/kavach-agent/enrollment-token"
SERVER_URL="${KAVACH_SERVER_URL:-http://api:8000}"

umask 077
mkdir -p /etc/kavach-agent /var/lib/kavach-agent/spool
chmod 0700 /etc/kavach-agent /var/lib/kavach-agent /var/lib/kavach-agent/spool

cat > "$CFG_PATH" <<EOF
{
  "server_url": "${SERVER_URL}",
  "state_dir": "/var/lib/kavach-agent",
  "spool_dir": "/var/lib/kavach-agent/spool",
  "allow_jwt_pop_fallback": true,
  "allow_insecure_http_for_dev": true,
  "log_level": "INFO",
  "max_memory_mb": 128,
  "max_cpu_percent": 10,
  "max_spool_mb": 32,
  "enable_snap": false,
  "enable_flatpak": false,
  "enable_wua": false
}
EOF
chmod 0600 "$CFG_PATH"

if [ -n "${KAVACH_ENROLLMENT_TOKEN:-}" ] && [ ! -f /var/lib/kavach-agent/state.json ]; then
  printf '%s' "$KAVACH_ENROLLMENT_TOKEN" > "$TOKEN_PATH"
  chmod 0600 "$TOKEN_PATH"
  exec /usr/local/bin/kavach-agent --config "$CFG_PATH" --enroll-token-file "$TOKEN_PATH" --once
fi

exec /usr/local/bin/kavach-agent --config "$CFG_PATH" --once
