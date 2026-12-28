#!/bin/sh
set -eu

# Kavach Endpoint Agent verifiable installer for Linux (amd64 / arm64).
# Always verifies SHA-256 (and optional Cosign bundle / pinned checksums hash) BEFORE extracting or installing.

DEFAULT_REPO="${KAVACH_AGENT_RELEASE_REPO:-JyotirmoyBhowmik/Kavach-}"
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
COSIGN_ID_REGEX=""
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
  --repo OWNER/REPO                 GitHub release repository (default: JyotirmoyBhowmik/Kavach-)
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

require_arg() {
  if [ "$#" -lt 2 ] || [ -z "${2:-}" ]; then
    echo "Error: option $1 requires a value" >&2
    usage >&2
    exit 2
  fi
}

json_escape() {
  printf '%s' "$1" | sed 's/\\/\\\\/g; s/"/\\"/g' | tr -d '\r\n'
}

has_group() {
  if command -v getent >/dev/null 2>&1; then
    getent group "$1" >/dev/null 2>&1
  else
    grep -q "^${1}:" /etc/group
  fi
}

has_user() {
  if command -v id >/dev/null 2>&1; then
    id "$1" >/dev/null 2>&1
  elif command -v getent >/dev/null 2>&1; then
    getent passwd "$1" >/dev/null 2>&1
  else
    grep -q "^${1}:" /etc/passwd
  fi
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --server-url) require_arg "$1" "${2:-}"; SERVER_URL="$2"; shift 2 ;;
    --enrollment-token) require_arg "$1" "${2:-}"; ENROLLMENT_TOKEN="$2"; shift 2 ;;
    --enrollment-token-file) require_arg "$1" "${2:-}"; ENROLLMENT_TOKEN_FILE="$2"; shift 2 ;;
    --version) require_arg "$1" "${2:-}"; VERSION="$2"; shift 2 ;;
    --repo) require_arg "$1" "${2:-}"; DEFAULT_REPO="$2"; shift 2 ;;
    --base-url) require_arg "$1" "${2:-}"; BASE_URL="$2"; shift 2 ;;
    --method) require_arg "$1" "${2:-}"; METHOD="$2"; shift 2 ;;
    --expected-sha256) require_arg "$1" "${2:-}"; EXPECTED_SHA256="$2"; shift 2 ;;
    --expected-checksums-sha256) require_arg "$1" "${2:-}"; EXPECTED_CHECKSUMS_SHA256="$2"; shift 2 ;;
    --require-cosign) REQUIRE_COSIGN="1"; shift ;;
    --cosign-identity-regex) require_arg "$1" "${2:-}"; COSIGN_ID_REGEX="$2"; shift 2 ;;
    --cosign-oidc-issuer) require_arg "$1" "${2:-}"; COSIGN_ISSUER="$2"; shift 2 ;;
    --verify-only) VERIFY_ONLY="1"; shift ;;
    --dry-run) DRY_RUN="1"; shift ;;
    --proxy-url) require_arg "$1" "${2:-}"; PROXY_URL="$2"; shift 2 ;;
    --ca-bundle) require_arg "$1" "${2:-}"; CA_BUNDLE="$2"; shift 2 ;;
    --release-key-id) require_arg "$1" "${2:-}"; RELEASE_KEY_ID="$2"; shift 2 ;;
    --release-pubkey) require_arg "$1" "${2:-}"; RELEASE_PUBKEY="$2"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown argument: $1" >&2; usage >&2; exit 2 ;;
  esac
done

if [ -z "$COSIGN_ID_REGEX" ]; then
  COSIGN_ID_REGEX="^https://github.com/${DEFAULT_REPO}/.github/workflows/agent-release.yml@.*$"
fi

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
  case "$url" in
    https://*) ;;
    *)
      echo "Error: refusing non-HTTPS download URL: $url" >&2
      exit 1
      ;;
  esac
  if command -v curl >/dev/null 2>&1; then
    curl -fsSL --proto '=https' --tlsv1.2 -o "$out" "$url"
  elif command -v wget >/dev/null 2>&1; then
    if wget --help 2>&1 | grep -q -- '--https-only'; then
      wget -q --https-only -O "$out" "$url"
    else
      # BusyBox wget (Alpine) lacks --https-only; scheme already enforced above.
      wget -q -O "$out" "$url"
    fi
  else
    echo "Error: curl or wget is required" >&2
    exit 1
  fi
}

fetch_stdout() {
  url="$1"
  case "$url" in
    https://*) ;;
    *)
      echo "Error: refusing non-HTTPS URL: $url" >&2
      exit 1
      ;;
  esac
  if command -v curl >/dev/null 2>&1; then
    curl -fsSL --proto '=https' --tlsv1.2 "$url"
  elif command -v wget >/dev/null 2>&1; then
    if wget --help 2>&1 | grep -q -- '--https-only'; then
      wget -q --https-only -O - "$url"
    else
      wget -q -O - "$url"
    fi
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
  TAG=$(fetch_stdout "https://api.github.com/repos/${DEFAULT_REPO}/releases" \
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
BASE_URL=${BASE_URL%/}

case "$METHOD" in
  deb) ARTIFACT="kavach-agent_${CLEAN_VER}_linux_${ARCH}.deb" ;;
  rpm) ARTIFACT="kavach-agent_${CLEAN_VER}_linux_${ARCH}.rpm" ;;
  tarball) ARTIFACT="kavach-agent_${CLEAN_VER}_linux_${ARCH}.tar.gz" ;;
  *) echo "Error: unsupported install method $METHOD" >&2; exit 1 ;;
esac

render_agent_conf() {
  token_path="$1"
  extra_keys="[]"
  if [ -n "$RELEASE_KEY_ID" ] && [ -n "$RELEASE_PUBKEY" ]; then
    esc_kid=$(json_escape "$RELEASE_KEY_ID")
    esc_pub=$(json_escape "$RELEASE_PUBKEY")
    extra_keys="[{\"key_id\":\"${esc_kid}\",\"public_key_base64\":\"${esc_pub}\"}]"
  fi
  cat <<EOF
{
  "server_url": "$(json_escape "$SERVER_URL")",
  "enrollment_token_file": "$(json_escape "$token_path")",
  "state_dir": "/var/lib/kavach-agent",
  "spool_dir": "/var/lib/kavach-agent/spool",
  "proxy_url": "$(json_escape "$PROXY_URL")",
  "ca_bundle_path": "$(json_escape "$CA_BUNDLE")",
  "allow_jwt_pop_fallback": true,
  "log_level": "INFO",
  "max_memory_mb": 128,
  "max_cpu_percent": 5,
  "max_spool_mb": 100,
  "enable_snap": true,
  "enable_flatpak": true,
  "release_public_keys": ${extra_keys}
}
EOF
}

if [ "$DRY_RUN" = "1" ]; then
  echo "[dry-run] OS=linux ARCH=$ARCH METHOD=$METHOD VERSION=$CLEAN_VER"
  echo "[dry-run] Download checksums: ${BASE_URL}/checksums.txt"
  echo "[dry-run] Download artifact:  ${BASE_URL}/${ARTIFACT}"
  [ "$REQUIRE_COSIGN" = "1" ] && echo "[dry-run] Cosign verification: required (issuer=${COSIGN_ISSUER})"
  [ -n "$EXPECTED_CHECKSUMS_SHA256" ] && echo "[dry-run] Pinned checksums SHA-256: $EXPECTED_CHECKSUMS_SHA256"
  [ -n "$EXPECTED_SHA256" ] && echo "[dry-run] Pinned artifact SHA-256: $EXPECTED_SHA256"
  if [ "$VERIFY_ONLY" = "1" ]; then
    echo "[dry-run] Verify-only mode enabled (no install, no config writes, no service changes)"
  else
    case "$METHOD" in
      deb) echo "[dry-run] Install command: dpkg -i <tmp>/${ARTIFACT}" ;;
      rpm) echo "[dry-run] Install command: rpm -Uvh --replacepkgs <tmp>/${ARTIFACT}" ;;
      tarball) echo "[dry-run] Install target: /usr/local/lib/kavach-agent/kavach-agent (symlink /usr/local/bin/kavach-agent)" ;;
    esac
    if [ -n "$SERVER_URL" ]; then
      DRY_TOKEN_FILE="/etc/kavach-agent/enrollment.token"
      if [ -n "$ENROLLMENT_TOKEN_FILE" ]; then
        DRY_TOKEN_FILE="$ENROLLMENT_TOKEN_FILE"
        echo "[dry-run] Token source: existing file $DRY_TOKEN_FILE"
      elif [ -n "$ENROLLMENT_TOKEN" ]; then
        echo "[dry-run] Would write $DRY_TOKEN_FILE (mode 0600, kavach-agent:kavach-agent): <redacted>"
      fi
      echo "[dry-run] Would write /etc/kavach-agent/agent.conf (mode 0600, kavach-agent:kavach-agent):"
      render_agent_conf "$DRY_TOKEN_FILE"
      echo "[dry-run] Service action: systemctl daemon-reload && systemctl enable kavach-agent.service && systemctl restart kavach-agent.service (when systemd is PID 1)"
    else
      echo "[dry-run] No --server-url provided; /etc/kavach-agent/agent.conf would not be written"
    fi
  fi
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
    if ! has_group kavach-agent; then
      if command -v groupadd >/dev/null 2>&1; then
        groupadd --system kavach-agent
      else
        addgroup -S kavach-agent
      fi
    fi
    if ! has_user kavach-agent; then
      if command -v useradd >/dev/null 2>&1; then
        useradd --system --gid kavach-agent --home-dir /var/lib/kavach-agent --shell /usr/sbin/nologin kavach-agent 2>/dev/null || \
        useradd --system --gid kavach-agent --home-dir /var/lib/kavach-agent --shell /sbin/nologin kavach-agent
      else
        adduser -S -D -H -h /var/lib/kavach-agent -G kavach-agent -s /sbin/nologin kavach-agent
      fi
    fi
    AGENT_BIN_SRC=$(find "${TMP_DIR}/unpack" -maxdepth 2 -type f -name 'kavach-agent' | head -n 1)
    if [ -z "$AGENT_BIN_SRC" ]; then
      echo "Error: kavach-agent binary not found inside ${ARTIFACT}" >&2
      exit 1
    fi
    UNIT_SRC=$(find "${TMP_DIR}/unpack" -maxdepth 3 -type f -name 'kavach-agent.service' | head -n 1)
    install -d -m 0750 -o root -g kavach-agent /etc/kavach-agent
    install -d -m 0700 -o kavach-agent -g kavach-agent /var/lib/kavach-agent /var/lib/kavach-agent/spool
    install -d -m 0755 -o kavach-agent -g kavach-agent /usr/local/lib/kavach-agent
    install -m 0755 -o kavach-agent -g kavach-agent "$AGENT_BIN_SRC" /usr/local/lib/kavach-agent/kavach-agent
    ln -sf /usr/local/lib/kavach-agent/kavach-agent /usr/local/bin/kavach-agent
    if [ -n "$UNIT_SRC" ] && [ -d /etc/systemd/system ]; then
      install -m 0644 "$UNIT_SRC" /etc/systemd/system/kavach-agent.service
    fi
    ;;
esac

if [ -n "$SERVER_URL" ]; then
  TOKEN_FILE="/etc/kavach-agent/enrollment.token"
  if [ -n "$ENROLLMENT_TOKEN_FILE" ]; then
    TOKEN_FILE="$ENROLLMENT_TOKEN_FILE"
  elif [ -n "$ENROLLMENT_TOKEN" ]; then
    umask 077
    printf '%s\n' "$ENROLLMENT_TOKEN" > "$TOKEN_FILE"
    chown kavach-agent:kavach-agent "$TOKEN_FILE"
    chmod 0600 "$TOKEN_FILE"
  fi
  umask 077
  render_agent_conf "$TOKEN_FILE" > /etc/kavach-agent/agent.conf
  chown kavach-agent:kavach-agent /etc/kavach-agent/agent.conf
  chmod 0600 /etc/kavach-agent/agent.conf
fi

if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
  systemctl daemon-reload
  if [ -f /etc/kavach-agent/agent.conf ]; then
    systemctl enable kavach-agent.service
    # Restart ensures re-enroll config/token updates take effect even if already running.
    systemctl restart kavach-agent.service
  fi
fi

echo "Kavach Agent ${CLEAN_VER} installed and verified successfully."
