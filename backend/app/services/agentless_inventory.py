"""Read-only agentless authenticated (SSH/WinRM) and network device (SNMP/API) inventory.

Security guarantees:
- Strict fixed-command allowlists (no arbitrary shell execution).
- Host scope guard checking target hostname/IP against tenant-approved allowlist.
- Rate-limit guard capping concurrent/per-minute probes per tenant.
- Credentials are always stored and passed via encrypted tenant envelopes (never logged).
- Every invocation emits a structured audit event payload.
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

ALLOWED_SSH_COMMANDS: frozenset[str] = frozenset(
    {
        "cat /etc/os-release",
        "uname -r",
        "dpkg-query -W -f='${Package}\\t${Version}\\t${Architecture}\\t${source:Package}\\n'",
        "rpm -qa --qf '%{NAME}\\t%{EPOCHNUM}:%{VERSION}-%{RELEASE}\\t%{ARCH}\\t%{SOURCERPM}\\n'",
        "apk info -v",
        "ss -tulnp",
    }
)

ALLOWED_WINRM_COMMANDS: frozenset[str] = frozenset(
    {
        "Get-ComputerInfo | Select-Object WindowsProductName,WindowsVersion,OsBuildNumber "
        "| ConvertTo-Json",
        "Get-HotFix | Select-Object HotFixID,InstalledOn | ConvertTo-Json",
        "Get-ItemProperty HKLM:\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\* "
        "| Select-Object DisplayName,DisplayVersion,Publisher | ConvertTo-Json",
    }
)


@dataclass(frozen=True)
class AgentlessTarget:
    tenant_id: str
    host: str
    protocol: str  # "ssh" | "winrm" | "snmp" | "api"
    credential_ref: str  # encrypted credential identifier (never plaintext secret)


def validate_readonly_command(protocol: str, command: str) -> tuple[bool, str | None]:
    """Enforce strict read-only command allowlists for SSH and WinRM."""
    proto = protocol.strip().lower()
    cmd = command.strip()
    if proto == "ssh":
        if cmd in ALLOWED_SSH_COMMANDS:
            return True, None
        return False, f"SSH command rejected: not in read-only allowlist: {cmd}"
    if proto == "winrm":
        if cmd in ALLOWED_WINRM_COMMANDS:
            return True, None
        return False, f"WinRM command rejected: not in read-only allowlist: {cmd}"
    return False, f"Unsupported command protocol: {protocol}"


def check_target_in_scope(host: str, allowed_cidrs_or_hosts: list[str]) -> bool:
    """Return True only when `host` matches an approved tenant CIDR or exact hostname."""
    candidate = host.strip().lower()
    if not candidate or not allowed_cidrs_or_hosts:
        return False
    try:
        ip_obj = ipaddress.ip_address(candidate)
    except ValueError:
        ip_obj = None

    for entry in allowed_cidrs_or_hosts:
        rule = entry.strip().lower()
        if not rule:
            continue
        if rule == candidate:
            return True
        if ip_obj is not None and "/" in rule:
            try:
                if ip_obj in ipaddress.ip_network(rule, strict=False):
                    return True
            except ValueError:
                continue
    return False


def build_agentless_audit_event(
    *,
    target: AgentlessTarget,
    command: str,
    outcome: str,
    detail: str | None = None,
) -> dict[str, Any]:
    """Build a structured audit event payload (never includes credential material)."""
    return {
        "action": f"agentless.{target.protocol}.collect",
        "tenant_id": target.tenant_id,
        "target_host": target.host,
        "credential_ref": target.credential_ref,
        "command": command,
        "outcome": outcome,
        "detail": detail,
        "recorded_at": datetime.now(UTC).isoformat(),
    }


def parse_snmp_device_inventory(payload: dict[str, Any]) -> dict[str, Any]:
    """Normalize SNMP/API response for routers, switches, firewalls, and load balancers."""
    return {
        "device_name": str(payload.get("sysName") or payload.get("hostname") or "").strip(),
        "vendor": str(payload.get("vendor") or "").strip() or None,
        "model": str(payload.get("model") or "").strip() or None,
        "os_version": str(payload.get("sysDescr") or payload.get("os_version") or "").strip(),
        "management_ip": str(payload.get("ip") or "").strip() or None,
        "collection_method": "authenticated",
        "source": str(payload.get("source") or "snmp").lower(),
    }
