#!/bin/sh
set -eu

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

if ! has_group kavach-agent; then
  if command -v groupadd >/dev/null 2>&1; then
    groupadd --system kavach-agent
  elif command -v addgroup >/dev/null 2>&1; then
    addgroup -S kavach-agent
  fi
fi

if ! has_user kavach-agent; then
  if command -v useradd >/dev/null 2>&1; then
    useradd --system --gid kavach-agent --home-dir /var/lib/kavach-agent --shell /usr/sbin/nologin --comment "Kavach Read-Only Endpoint Agent" kavach-agent 2>/dev/null || \
    useradd --system --gid kavach-agent --home-dir /var/lib/kavach-agent --shell /sbin/nologin kavach-agent
  elif command -v adduser >/dev/null 2>&1; then
    adduser -S -D -H -h /var/lib/kavach-agent -G kavach-agent -s /sbin/nologin kavach-agent
  fi
fi

install -d -m 0750 -o root -g kavach-agent /etc/kavach-agent
install -d -m 0700 -o kavach-agent -g kavach-agent /var/lib/kavach-agent /var/lib/kavach-agent/spool
install -d -m 0755 -o kavach-agent -g kavach-agent /usr/local/lib/kavach-agent

if [ -f /usr/local/lib/kavach-agent/kavach-agent ]; then
  chown kavach-agent:kavach-agent /usr/local/lib/kavach-agent/kavach-agent
  chmod 0755 /usr/local/lib/kavach-agent/kavach-agent
  ln -sf /usr/local/lib/kavach-agent/kavach-agent /usr/local/bin/kavach-agent
fi

if [ ! -f /etc/kavach-agent/agent.conf ] && [ -f /etc/kavach-agent/agent.conf.example ]; then
  install -m 0600 -o kavach-agent -g kavach-agent /etc/kavach-agent/agent.conf.example /etc/kavach-agent/agent.conf
fi

if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
  systemctl daemon-reload || true
  if systemctl is-enabled --quiet kavach-agent.service 2>/dev/null; then
    systemctl restart kavach-agent.service || true
  fi
fi
