"""Openly licensed configuration assessment check catalog (no proprietary CIS content).

All check definitions are authored by Kavach with references strictly to openly licensed
upstream guidance:
- ComplianceAsCode / OpenSCAP SCAP Security Guide (BSD-3-Clause)
- Microsoft Security Baselines documentation (public docs / MIT baseline scripts)
- Lynis rule concepts (GPL-3.0 upstream reference; original Kavach check text)

Framework mappings cover:
- PCI DSS v4.0 (`pci_dss`)
- ISO/IEC 27001:2022 (`iso_27001`)
- NIST SP 800-53 Rev 5 (`nist_800_53`)
- India Digital Personal Data Protection Act 2023 (`india_dpdp`)
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class ComplianceCheckDef:
    id: str
    platform: str  # "linux" | "windows"
    severity: str  # "critical" | "high" | "medium" | "low"
    title: str
    rationale: str
    remediation: str
    source_name: str
    source_license: str
    source_ref: str
    frameworks: dict[str, tuple[str, ...]]

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "platform": self.platform,
            "severity": self.severity,
            "title": self.title,
            "rationale": self.rationale,
            "remediation": self.remediation,
            "source_name": self.source_name,
            "source_license": self.source_license,
            "source_ref": self.source_ref,
            "frameworks": {k: list(v) for k, v in self.frameworks.items()},
        }


COMPLIANCE_CHECKS: tuple[ComplianceCheckDef, ...] = (
    ComplianceCheckDef(
        id="KVC-LNX-SSH-001",
        platform="linux",
        severity="high",
        title="Disable direct SSH root login",
        rationale=(
            "Preventing direct root logins forces operators to authenticate as named users, "
            "preserving accountability and blocking brute-force attacks on the root account."
        ),
        remediation="Set 'PermitRootLogin no' in /etc/ssh/sshd_config and reload sshd.",
        source_name="ComplianceAsCode SCAP Security Guide",
        source_license="BSD-3-Clause",
        source_ref="sshd_disable_root_login",
        frameworks={
            "pci_dss": ("2.2.7", "8.2.2"),
            "iso_27001": ("A.5.15", "A.8.2"),
            "nist_800_53": ("AC-6", "IA-2"),
            "india_dpdp": ("Sec.8(5)-AccessControl",),
        },
    ),
    ComplianceCheckDef(
        id="KVC-LNX-SSH-002",
        platform="linux",
        severity="high",
        title="Disable SSH password authentication",
        rationale=(
            "Key-based or certificate authentication mitigates credential stuffing and weak "
            "password reuse on remotely reachable Linux servers."
        ),
        remediation="Set 'PasswordAuthentication no' in /etc/ssh/sshd_config and reload sshd.",
        source_name="ComplianceAsCode SCAP Security Guide",
        source_license="BSD-3-Clause",
        source_ref="sshd_disable_empty_passwords",
        frameworks={
            "pci_dss": ("8.3.1", "8.4.2"),
            "iso_27001": ("A.5.17", "A.8.5"),
            "nist_800_53": ("IA-2(1)", "IA-5"),
            "india_dpdp": ("Sec.8(5)-AuthSafeguards",),
        },
    ),
    ComplianceCheckDef(
        id="KVC-LNX-FW-001",
        platform="linux",
        severity="high",
        title="Enable host-based firewall",
        rationale=(
            "A local packet filter limits lateral movement and blocks unintended listeners "
            "even when network perimeter rules change."
        ),
        remediation="Enable ufw, firewalld, or nftables with a default-deny inbound policy.",
        source_name="Lynis",
        source_license="GPL-3.0",
        source_ref="FIRE-4512",
        frameworks={
            "pci_dss": ("1.2.1", "1.3.1"),
            "iso_27001": ("A.8.20", "A.8.22"),
            "nist_800_53": ("SC-7",),
            "india_dpdp": ("Sec.8(5)-NetworkSecurity",),
        },
    ),
    ComplianceCheckDef(
        id="KVC-LNX-AUTH-001",
        platform="linux",
        severity="medium",
        title="Enforce maximum password lifetime <= 90 days",
        rationale="Bounding password age reduces the exposure window of compromised credentials.",
        remediation="Set 'PASS_MAX_DAYS 90' in /etc/login.defs.",
        source_name="ComplianceAsCode SCAP Security Guide",
        source_license="BSD-3-Clause",
        source_ref="accounts_maximum_age_login_defs",
        frameworks={
            "pci_dss": ("8.3.9",),
            "iso_27001": ("A.5.17",),
            "nist_800_53": ("IA-5(1)",),
            "india_dpdp": ("Sec.8(5)-AuthSafeguards",),
        },
    ),
    ComplianceCheckDef(
        id="KVC-WIN-ENC-001",
        platform="windows",
        severity="high",
        title="Enable BitLocker full-disk encryption on OS volume",
        rationale=(
            "Encrypting data at rest prevents offline extraction from stolen or retired disks."
        ),
        remediation="Enable BitLocker on the OS drive and escrow the recovery key securely.",
        source_name="Microsoft Security Baselines",
        source_license="MIT",
        source_ref="ms-baseline-bitlocker-os",
        frameworks={
            "pci_dss": ("3.5.1",),
            "iso_27001": ("A.8.24",),
            "nist_800_53": ("SC-28",),
            "india_dpdp": ("Sec.8(5)-EncryptionAtRest",),
        },
    ),
    ComplianceCheckDef(
        id="KVC-WIN-FW-001",
        platform="windows",
        severity="high",
        title="Enable Windows Defender Firewall on all profiles",
        rationale="Consistent firewall enforcement protects domain, private, and public networks.",
        remediation=(
            "Enable Domain, Private, and Public profiles via GPO or Set-NetFirewallProfile."
        ),
        source_name="Microsoft Security Baselines",
        source_license="MIT",
        source_ref="ms-baseline-firewall-profiles",
        frameworks={
            "pci_dss": ("1.2.1", "1.4.1"),
            "iso_27001": ("A.8.20",),
            "nist_800_53": ("SC-7",),
            "india_dpdp": ("Sec.8(5)-NetworkSecurity",),
        },
    ),
    ComplianceCheckDef(
        id="KVC-WIN-SMB-001",
        platform="windows",
        severity="critical",
        title="Disable legacy SMBv1 protocol",
        rationale="SMBv1 lacks modern security features and is heavily abused by ransomware worms.",
        remediation="Run Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol.",
        source_name="Microsoft Security Baselines",
        source_license="MIT",
        source_ref="ms-baseline-disable-smbv1",
        frameworks={
            "pci_dss": ("2.2.7", "11.3"),
            "iso_27001": ("A.8.9", "A.8.23"),
            "nist_800_53": ("CM-7", "SC-8"),
            "india_dpdp": ("Sec.8(5)-Hardening",),
        },
    ),
    ComplianceCheckDef(
        id="KVC-WIN-EDR-001",
        platform="windows",
        severity="high",
        title="Ensure real-time anti-malware / Defender protection is active",
        rationale="Real-time protection detects and blocks malware execution before persistence.",
        remediation="Enable Microsoft Defender real-time monitoring or deploy an approved EDR.",
        source_name="Microsoft Security Baselines",
        source_license="MIT",
        source_ref="ms-baseline-defender-realtime",
        frameworks={
            "pci_dss": ("5.2.1", "5.3.1"),
            "iso_27001": ("A.8.7",),
            "nist_800_53": ("SI-3",),
            "india_dpdp": ("Sec.8(5)-MalwareProtection",),
        },
    ),
)

SUPPORTED_FRAMEWORKS: tuple[str, ...] = ("pci_dss", "iso_27001", "nist_800_53", "india_dpdp")
