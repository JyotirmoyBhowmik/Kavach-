#!/bin/sh
set -eu

# Stop and disable service only on complete uninstall ("remove" on deb, "0" on rpm).
case "${1:-}" in
  remove|0)
    if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
      systemctl stop kavach-agent.service 2>/dev/null || true
      systemctl disable kavach-agent.service 2>/dev/null || true
    fi
    rm -f /usr/local/bin/kavach-agent /usr/local/lib/kavach-agent/kavach-agent.prev
    ;;
  *)
    ;;
esac
