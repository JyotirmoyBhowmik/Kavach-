#!/usr/bin/env bash
set -euo pipefail

# Read-only Kavach macOS Agent installer (LaunchDaemon).
# Usage: sudo ./install-macos.sh --server https://api.example.com --token <ENROLL_TOKEN>

SERVER=""
TOKEN=""
ARCH="$(uname -m)"
if [[ "$ARCH" == "arm64" ]]; then
  BIN_NAME="darwin-arm64"
else
  BIN_NAME="darwin-amd64"
fi

while [[ $# -gt 0 ]]; do
  case "$1" in
    --server) SERVER="$2"; shift 2 ;;
    --token) TOKEN="$2"; shift 2 ;;
    *) echo "Unknown flag: $1" >&2; exit 2 ;;
  esac
done

if [[ -z "$SERVER" || -z "$TOKEN" ]]; then
  echo "Usage: sudo $0 --server <URL> --token <TOKEN>" >&2
  exit 2
fi

INSTALL_PATH="/usr/local/bin/kavach-agent"
curl -fsSL "${SERVER%/}/api/v1/agents/downloads/${BIN_NAME}" -o "$INSTALL_PATH"
chmod 755 "$INSTALL_PATH"
"$INSTALL_PATH" install --server "$SERVER" --token "$TOKEN"
echo "Kavach macOS agent installed cleanly (read-only mode)."
