#!/bin/sh
set -eu

# Kavach Endpoint Agent verifiable installer for Linux (amd64 / arm64).
# Always verifies SHA-256 (and optional Cosign bundle / pinned checksums hash) BEFORE extracting or installing.

DEFAULT_REPO="jyotirmoyb/kavach"
VERSION="latest"
BASE_URL=""
SERVER_URL=""
ENROLLMENT_TOKEN=""
ENROLLMENT_TOKEN_FILE=""
PROXY_URL=""
CA_BUNDLE=""
METHOD="auto"
EXPECTED_SHA256=""
EXPECTED_CHECKSUMS_SHA256=""
REQUIRE_COSIGN="0"
COSIGN_ID_REGEX="^https://github.com/${DEFAULT_REPO}/.github/workflows/agent-release.yml@.*$"
COSIGN_ISSUER="https://token.actions.githubusercontent.com"
VERIFY_ONLY="0"
DRY_RUN="0"
RELEASE_KEY_ID=""
RELEASE_PUBKEY=""

usage() {
  cat <<'EOF'
Usage: install.sh [OPTIONS]
  --server-url URL                  Kavach API base URL (https://...)
  --enrollment-token TOKEN          One-time enrollment token (or set KAVACH_ENROLLMENT_TOKEN)
  --version TAG                     Release version tag (default: latest)
  --base-url URL                    Override artifact download base URL
  --method auto|deb|rpm|tarball     Installation method (default: auto)
  --expected-sha256 HEX             Pin expected SHA-256 of the downloaded package/tarball
  --expected-checksums-sha256 HEX   Pin expected SHA-256 of checksums.txt for end-to-end verification
  --require-cosign                  Require Cosign signature verification on checksums.txt
  --verify-only                     Download and verify checksums/signatures without installing
  --dry-run                         Print actions without modifying the host
  --proxy-url URL                   Optional HTTP/HTTPS proxy URL
  --ca-bundle PATH                  Optional custom CA bundle PEM path
  --release-key-id KID              Optional extra release Ed25519 key ID
  --release-pubkey B64              Optional extra release Ed25519 public key (base64url)
EOF
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --server-url) SERVER_URL="$2"; shift 2 ;;
    --enrollment-token) ENROLLMENT_TOKEN="$2"; shift 2 ;;
    --enrollment-token-file) ENROLLMENT_TOKEN_FILE="$2"; shift 2 ;;
    --version) VERSION="$2"; shift 2 ;;
    --base-url) BASE_URL="$2"; shift 2 ;;
    --method) METHOD="$2"; shift 2 ;;
    --expected-sha256) EXPECTED_SHA256="$2"; shift 2 ;;
    --expected-checksums-sha256) EXPECTED_CHECKSUMS_SHA256="$2"; shift 2 ;;
    --require-cosign) REQUIRE_COSIGN="1"; shift ;;
    --cosign-identity-regex) COSIGN_ID_REGEX="$2"; shift 2 ;;
    --cosign-oidc-issuer) COSIGN_ISSUER="$2"; shift 2 ;;
    --verify-only) VERIFY_ONLY="1"; shift ;;
    --dry-run) DRY_RUN="1"; shift ;;
    --proxy-url) PROXY_URL="$2"; shift 2 ;;
    --ca-bundle) CA_BUNDLE="$2"; shift 2 ;;
    --release-key-id) RELEASE_KEY_ID="$2"; shift 2 ;;
    --release-pubkey) RELEASE_PUBKEY="$2"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown argument: $1" >&2; usage >&2; exit 2 ;;
  esac
done

if [ -z "$ENROLLMENT_TOKEN" ] && [ -n "${KAVACH_ENROLLMENT_TOKEN:-}" ]; then
  ENROLLMENT_TOKEN="$KAVACH_ENROLLMENT_TOKEN"
fi

OS_NAME=$(uname -s | tr '[:upper:]' '[:lower:]')
if [ "$OS_NAME" != "linux" ]; then
  echo "Error: install.sh supports Linux only (detected $OS_NAME). Use install.ps1 on Windows." >&2
  exit 1
fi

RAW_ARCH=$(uname -m)
case "$RAW_ARCH" in
  x86_64|amd64) ARCH="amd64" ;;
  aarch64|arm64) ARCH="arm64" ;;
  *) echo "Error: unsupported architecture $RAW_ARCH" >&2; exit 1 ;;
esac

if [ "$METHOD" = "auto" ]; then
  if command -v dpkg >/dev/null 2>&1 && command -v apt-get >/dev/null 2>&1; then
    METHOD="deb"
  elif command -v rpm >/dev/null 2>&1; then
    METHOD="rpm"
  else
    METHOD="tarball"
  fi
fi

sha256_file() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print tolower($1)}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$1" | awk '{print tolower($1)}'
  else
    echo "Error: neither sha256sum nor shasum is available" >&2
    exit 1
  fi
}

fetch_file() {
  url="$1"
  out="$2"
  if command -v curl >/dev/null 2>&1; then
    curl -fsSL --proto '=https' --tlsv1.2 -o "$out" "$url"
  elif command -v wget >/dev/null 2>&1; then
    wget -q --https-only -O "$out" "$url"
  else
    echo "Error: curl or wget is required" >&2
    exit 1
  fi
}

if [ "$VERSION" = "latest" ]; then
  if [ -n "$BASE_URL" ]; then
    echo "Error: --version is required when specifying custom --base-url" >&2
    exit 1
  fi
  TAG=$(curl -fsSL --proto '=https' --tlsv1.2 "https://api.github.com/repos/${DEFAULT_REPO}/releases" \
    | sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\(agent-v[^"]*\)".*/\1/p' | head -n 1)
  if [ -z "$TAG" ]; then
    echo "Error: unable to determine latest agent-v* release tag; pass --version explicitly" >&2
    exit 1
  fi
else
  case "$VERSION" in
    agent-v*) TAG="$VERSION" ;;
    v*) TAG="agent-$VERSION" ;;
    *) TAG="agent-v$VERSION" ;;
  esac
fi

CLEAN_VER=${TAG#agent-v}
CLEAN_VER=${CLEAN_VER#v}
if [ -z "$BASE_URL" ]; then
  BASE_URL="https://github.com/${DEFAULT_REPO}/releases/download/${TAG}"
fi

case "$METHOD" in
  deb) ARTIFACT="kavach-agent_${CLEAN_VER}_linux_${ARCH}.deb" ;;
  rpm) ARTIFACT="kavach-agent_${CLEAN_VER}_linux_${ARCH}.rpm" ;;
  tarball) ARTIFACT="kavach-agent_${CLEAN_VER}_linux_${ARCH}.tar.gz" ;;
  *) echo "Error: unsupported install method $METHOD" >&2; exit 1 ;;
esac

if [ "$DRY_RUN" = "1" ]; then
  echo "[dry-run] OS=linux ARCH=$ARCH METHOD=$METHOD VERSION=$CLEAN_VER"
  echo "[dry-run] Download checksums: ${BASE_URL}/checksums.txt"
  echo "[dry-run] Download artifact:  ${BASE_URL}/${ARTIFACT}"
  [ "$VERIFY_ONLY" = "1" ] && echo "[dry-run] Verify-only mode enabled"
  exit 0
fi

TMP_DIR=$(mktemp -d "${TMPDIR:-/tmp}/kavach-install.XXXXXX")
trap 'rm -rf "$TMP_DIR"' EXIT INT TERM

echo "Fetching release checksums from ${BASE_URL}/checksums.txt ..."
fetch_file "${BASE_URL}/checksums.txt" "${TMP_DIR}/checksums.txt"

if [ -n "$EXPECTED_CHECKSUMS_SHA256" ]; then
  ACTUAL_SUM_FILE=$(sha256_file "${TMP_DIR}/checksums.txt")
  WANT_SUM_FILE=$(printf '%s' "$EXPECTED_CHECKSUMS_SHA256" | tr '[:upper:]' '[:lower:]')
  if [ "$ACTUAL_SUM_FILE" != "$WANT_SUM_FILE" ]; then
    echo "Error: checksums.txt SHA-256 mismatch! got=$ACTUAL_SUM_FILE expected=$WANT_SUM_FILE" >&2
    exit 1
  fi
  echo "Verified checksums.txt SHA-256: $ACTUAL_SUM_FILE"
fi

if command -v cosign >/dev/null 2>&1; then
  if fetch_file "${BASE_URL}/checksums.txt.sigstore.json" "${TMP_DIR}/checksums.txt.sigstore.json" 2>/dev/null; then
    cosign verify-blob \
      --bundle "${TMP_DIR}/checksums.txt.sigstore.json" \
      --certificate-identity-regexp "$COSIGN_ID_REGEX" \
      --certificate-oidc-issuer "$COSIGN_ISSUER" \
      "${TMP_DIR}/checksums.txt" >/dev/null
    echo "Verified checksums.txt Cosign signature bundle."
  elif [ "$REQUIRE_COSIGN" = "1" ]; then
    echo "Error: --require-cosign specified but checksums.txt.sigstore.json was not available" >&2
    exit 1
  fi
elif [ "$REQUIRE_COSIGN" = "1" ]; then
  echo "Error: --require-cosign specified but cosign CLI is not installed" >&2
  exit 1
fi

EXPECTED_FROM_MANIFEST=$(awk -v target="$ARTIFACT" '$2 == target || $2 == ("./" target) {print tolower($1)}' "${TMP_DIR}/checksums.txt" | head -n 1)
if [ -z "$EXPECTED_FROM_MANIFEST" ]; then
  echo "Error: artifact $ARTIFACT not found in checksums.txt" >&2
  exit 1
fi
if [ -n "$EXPECTED_SHA256" ]; then
  PINNED=$(printf '%s' "$EXPECTED_SHA256" | tr '[:upper:]' '[:lower:]')
  if [ "$PINNED" != "$EXPECTED_FROM_MANIFEST" ]; then
    echo "Error: --expected-sha256 ($PINNED) does not match checksums.txt ($EXPECTED_FROM_MANIFEST)" >&2
    exit 1
  fi
fi

echo "Downloading ${ARTIFACT} ..."
fetch_file "${BASE_URL}/${ARTIFACT}" "${TMP_DIR}/${ARTIFACT}"
ACTUAL_SHA=$(sha256_file "${TMP_DIR}/${ARTIFACT}")
if [ "$ACTUAL_SHA" != "$EXPECTED_FROM_MANIFEST" ]; then
  echo "Error: SHA-256 verification failed for ${ARTIFACT}! got=$ACTUAL_SHA expected=$EXPECTED_FROM_MANIFEST" >&2
  exit 1
fi
echo "SHA-256 verified: ${ARTIFACT} (${ACTUAL_SHA})"

if [ "$VERIFY_ONLY" = "1" ]; then
  echo "Verification complete (--verify-only); no system files modified."
  exit 0
fi

if [ "$(id -u)" -ne 0 ]; then
  echo "Error: installing packages/systemd service requires root privileges (re-run with sudo)" >&2
  exit 1
fi

case "$METHOD" in
  deb)
    dpkg -i "${TMP_DIR}/${ARTIFACT}"
    ;;
  rpm)
    rpm -Uvh --replacepkgs "${TMP_DIR}/${ARTIFACT}"
    ;;
  tarball)
    mkdir -p "${TMP_DIR}/unpack"
    tar -xzf "${TMP_DIR}/${ARTIFACT}" -C "${TMP_DIR}/unpack"
    if ! getent group kavach-agent >/dev/null 2>&1; then
      groupadd --system kavach-agent 2>/dev/null || addgroup -S kavach-agent
    fi
    if ! id kavach-agent >/dev/null 2>&1; then
      useradd --system --gid kavach-agent --home-dir /var/lib/kavach-agent --shell /sbin/nologin kavach-agent 2>/dev/null || \
      adduser -S -D -H -h /var/lib/kavach-agent -G kavach-agent -s /sbin/nologin kavach-agent
    fi
    install -d -m 0750 -o root -g kavach-agent /etc/kavach-agent
    install -d -m 0700 -o kavach-agent -g kavach-agent /var/lib/kavach-agent /var/lib/kavach-agent/spool
    install -d -m 0755 -o kavach-agent -g kavach-agent /usr/local/lib/kavach-agent
    install -m 0755 -o kavach-agent -g kavach-agent "${TMP_DIR}/unpack/kavach-agent" /usr/local/lib/kavach-agent/kavach-agent
    ln -sf /usr/local/lib/kavach-agent/kavach-agent /usr/local/bin/kavach-agent
    if [ -f "${TMP_DIR}/unpack/packaging/kavach-agent.service" ]; then
      install -m 0644 "${TMP_DIR}/unpack/packaging/kavach-agent.service" /etc/systemd/system/kavach-agent.service
    fi
    ;;
esac

if [ -n "$SERVER_URL" ]; then
  EXTRA_KEYS="[]"
  if [ -n "$RELEASE_KEY_ID" ] && [ -n "$RELEASE_PUBKEY" ]; then
    EXTRA_KEYS="[{\"key_id\":\"${RELEASE_KEY_ID}\",\"public_key_base64\":\"${RELEASE_PUBKEY}\"}]"
  fi
  TOKEN_FILE="/etc/kavach-agent/enrollment.token"
  if [ -n "$ENROLLMENT_TOKEN_FILE" ]; then
    TOKEN_FILE="$ENROLLMENT_TOKEN_FILE"
  elif [ -n "$ENROLLMENT_TOKEN" ]; then
    printf '%s\n' "$ENROLLMENT_TOKEN" > "$TOKEN_FILE"
    chown kavach-agent:kavach-agent "$TOKEN_FILE"
    chmod 0600 "$TOKEN_FILE"
  fi
  cat > /etc/kavach-agent/agent.conf <<EOF
{
  "server_url": "${SERVER_URL}",
  "enrollment_token_file": "${TOKEN_FILE}",
  "state_dir": "/var/lib/kavach-agent",
  "spool_dir": "/var/lib/kavach-agent/spool",
  "proxy_url": "${PROXY_URL}",
  "ca_bundle_path": "${CA_BUNDLE}",
  "allow_jwt_pop_fallback": true,
  "log_level": "INFO",
  "max_memory_mb": 128,
  "max_cpu_percent": 5,
  "max_spool_mb": 100,
  "enable_snap": true,
  "enable_flatpak": true,
  "release_public_keys": ${EXTRA_KEYS}
}
EOF
  chown kavach-agent:kavach-agent /etc/kavach-agent/agent.conf
  chmod 0600 /etc/kavach-agent/agent.conf
fi

if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
  systemctl daemon-reload
  if [ -f /etc/kavach-agent/agent.conf ]; then
    systemctl enable --now kavach-agent.service
  fi
fi

echo "Kavach Agent ${CLEAN_VER} installed and verified successfully."
