#!/bin/sh
# Deterministically sets installed dpkg version metadata for openssl / Source: openssl
# in /var/lib/dpkg/status so offline E2E runs test pre-patch and post-patch states
# reliably without exploit code or external Debian mirror drift.
set -eu

TARGET_VERSION="${1:?usage: set-openssl-version.sh <debian-version>}"
STATUS_FILE="${DPKG_STATUS_FILE:-/var/lib/dpkg/status}"
TMP_FILE="${STATUS_FILE}.kavach.tmp"

if [ ! -f "$STATUS_FILE" ]; then
  touch "$STATUS_FILE"
fi

awk -v target_ver="$TARGET_VERSION" '
BEGIN {
  RS = ""
  ORS = "\n\n"
  found_openssl = 0
}
{
  is_target = 0
  if ($0 ~ /(^|\n)Package:[[:space:]]*openssl([[:space:]]|$)/) {
    is_target = 1
    found_openssl = 1
  } else if ($0 ~ /(^|\n)Source:[[:space:]]*openssl([[:space:]]|\(|$)/) {
    is_target = 1
  }
  if (is_target) {
    n = split($0, lines, "\n")
    out = ""
    replaced = 0
    for (i = 1; i <= n; i++) {
      line = lines[i]
      if (line ~ /^Version:/) {
        line = "Version: " target_ver
        replaced = 1
      }
      out = (i == 1) ? line : out "\n" line
    }
    if (!replaced) {
      out = out "\nVersion: " target_ver
    }
    print out
  } else {
    print $0
  }
}
END {
  if (!found_openssl) {
    printf "Package: openssl\nStatus: install ok installed\nPriority: optional\nSection: utils\nSource: openssl\nArchitecture: amd64\nVersion: %s\nDescription: Secure Sockets Layer toolkit - offline E2E dpkg fixture\n\n", target_ver
  }
}
' "$STATUS_FILE" > "$TMP_FILE"

mv "$TMP_FILE" "$STATUS_FILE"
chmod 0644 "$STATUS_FILE"
