# Kavach Agent Data Collection Transparency

**Audience:** Security engineering, IT operations, privacy/DPO teams, legal counsel, and employees whose managed devices run `kavach-agent`.  
**Scope:** Exact telemetry collected by the open-protocol `kavach-agent` binary (Linux and Windows) during enrollment, heartbeat, and inventory sync.

> **Principle of Data Minimization:** `kavach-agent` collects only system metadata required for asset identification, vulnerability matching, and configuration posture checks. It operates strictly read-only on endpoint state and never reads user documents, credentials, or network traffic payloads.

---

## 1. Verify Locally Before Deploying (`--dry-run`)

Administrators and privacy reviewers can inspect the exact JSON payload `kavach-agent` would transmit—without enrolling or sending any data over the network:

```bash
# Linux
sudo kavach-agent collect --dry-run | jq .

# Windows (elevated PowerShell)
& "C:\Program Files\Kavach\kavach-agent.exe" collect --dry-run
```

Every field in that output corresponds to the strict server-side schemas defined in `backend/app/schemas/agent.py` and `backend/app/schemas/agent_inventory.py` (additional unknown keys are rejected by Pydantic `extra="forbid"`).

---

## 2. Exact Fields Collected

### 2.1 Operating System & Kernel Build (`os`, `kernel`)

| Field | Example | Purpose |
|---|---|---|
| `os.family` | `linux`, `windows` | Select OS-specific advisory feed & remediation commands |
| `os.name` | `Ubuntu`, `Windows Server 2022` | Asset inventory & vulnerability scoping |
| `os.version` | `24.04`, `10.0.20348` | Exact OS vulnerability matching |
| `os.codename` | `noble` | Distro-specific package advisory matching |
| `os.arch` | `x86_64`, `arm64` | Architecture-scoped CVE matching |
| `os.cpe` | `cpe:2.3:o:canonical:ubuntu_linux:24.04` | Canonical CPE matching |
| `kernel.release` | `6.8.0-45-generic` | Kernel CVE matching |
| `kernel.version` | `#45-Ubuntu SMP` | Backport & build verification |
| `kernel.build_number` | `20348` | Windows build matching |
| `kernel.patch_level` | `2762` | Windows UBR (Update Build Revision) matching |

### 2.2 Asset Identity Signals (`identity`)

| Field | Privacy Safeguard | Purpose |
|---|---|---|
| `hostname` | Asset metadata | Display name & correlation |
| `fqdn` | Asset metadata | DNS/network scope correlation |
| `machine_id_sha256` | **SHA-256 hashed locally on endpoint.** Raw `/etc/machine-id` or Windows `MachineGuid` never leaves the device. | Deduplicate re-enrolled or renamed assets |
| `bios_system_uuid` | Hardware/VM identifier | Cross-source reconciliation (agent vs. scanner/cloud) |
| `boot_id` | Ephemeral per-boot UUID | Detect reboots and cloned VMs |
| `mac_addresses` | Network interface hardware addresses | Deduplicate multi-NIC assets |
| `primary_ips` | Active local IPv4/IPv6 addresses | Correlate with network scan findings & CIDR scopes |
| `cloud.provider` | Optional (`aws`, `azure`, `gcp`) | Cloud metadata reconciliation |
| `cloud.instance_id` | Optional | Deduplicate against cloud security connectors |
| `cloud.account_or_project_id` | Optional | Map asset to cloud account |
| `cloud.region` | Optional | Operational grouping |
| `cloud.autoscaling_group` | Optional | Detect ephemeral fleet churn |

### 2.3 Installed Software & Packages (`packages[]`)

| Field | Collector Sources | Purpose |
|---|---|---|
| `ecosystem` | `deb`, `rpm`, `apk`, `snap`, `flatpak`, `homebrew`, `windows_msi`, `windows_appx`, `windows_update`, `os_kernel` | Match against ecosystem-specific advisory feeds |
| `name` | Package database / Windows registry / Update history | Vulnerable software matching |
| `version` | Installed version string | Fixed-version comparison |
| `release` | Distro release suffix (e.g. `1ubuntu1.4`) | Backport-aware matching (prevents false positives) |
| `epoch` | Package epoch integer | Accurate version ordering |
| `architecture` | Package CPU architecture | Architecture-specific CVE matching |
| `source` | Source package name (when available) | Match upstream CVE advisories |
| `purl` | Package URL (`pkg:deb/ubuntu/openssl@...`) | Canonical software identifier |

### 2.4 Listening Network Ports (`listening_ports[]`)

| Field | Purpose |
|---|---|
| `protocol` | `tcp` or `udp` |
| `bind_address` | Local interface IP (`0.0.0.0`, `127.0.0.1`, `::`, etc.) |
| `port` | Listening port number |
| `process_name` | Name of owning process (no command-line arguments) |
| `pid` | Process ID at snapshot time |
| `loopback_only` | Boolean used to adjust exposure score for risk ranking |

### 2.5 System Services (`services[]`)

| Field | Privacy Safeguard | Purpose |
|---|---|---|
| `name` | Service unit / Windows service name | Attack-surface correlation |
| `display_name` | Friendly service title | Analyst readability |
| `status` | `running`, `stopped`, etc. | Determine if vulnerable software is actively running |
| `start_mode` | `auto`, `manual`, `disabled` | Exposure & persistence context |
| `binary_path` | Executable path only. **All CLI arguments, flags, and tokens are stripped locally before transmission.** | Verify running binary & remediation context |

### 2.6 Configuration Checks (`config_checks[]`)

Only pass/fail/unknown posture summaries are sent—never raw configuration file contents or keys.

| Check ID | Platform | Summary |
|---|---|---|
| `KAVACH-LIN-SSH-001` | Linux | SSH root login disabled |
| `KAVACH-LIN-SSH-002` | Linux | SSH password authentication policy |
| `KAVACH-LIN-FW-001` | Linux | Host firewall enabled |
| `KAVACH-LIN-UPD-001` | Linux | Automatic security updates configured |
| `KAVACH-LIN-ENC-001` | Linux | Disk encryption enabled |
| `KAVACH-WIN-DEF-001` | Windows | Microsoft Defender real-time protection |
| `KAVACH-WIN-FW-001` | Windows | Windows Firewall active across profiles |
| `KAVACH-WIN-ENC-001` | Windows | BitLocker / volume encryption status |
| `KAVACH-WIN-SMB-001` | Windows | SMBv1 disabled |
| `KAVACH-WIN-PWD-001` | Windows | Local password policy baseline |
| `KAVACH-WIN-UAC-001` | Windows | User Account Control (UAC) enabled |
| `KAVACH-WIN-WUA-001` | Windows | Windows Update automatic service active |

Reported fields per check: `check_id`, `benchmark`, `title`, `status`, `expected`, `observed_summary`, `checked_at`.

### 2.7 Agent Heartbeat & Health Telemetry

| Field | Purpose |
|---|---|
| `sent_at` | Heartbeat timestamp (skew & freshness checks) |
| `agent_version` | Track fleet version and verify auto-updates |
| `uptime_seconds` | Host availability metric |
| `config_version` | Confirm applied policy revision |
| `last_inventory_sequence` | Detect missed/replayed snapshots |
| `last_snapshot_sha256` | Detect drift without re-sending full inventory |
| `update_status` | Self-update state (`idle`, `applying`, `failed`, etc.) |
| `resource_use.cpu_percent_avg` | Confirm low-overhead agent behavior |
| `resource_use.memory_rss_bytes` | Monitor agent memory footprint |
| `resource_use.spool_queue_depth` | Disk spool queue health |
| `resource_use.spool_bytes_used` | Disk quota enforcement |
| `resource_use.dropped_items_count` | Backpressure indicator |
| `resource_use.last_collection_duration_ms` | Collection timing metric |
| `health.status`, `health.collector_errors` | Diagnostic health summary (no secret values) |

---

## 3. What Kavach Agent Never Collects

`kavach-agent` has **no code paths** to read, store, or transmit any of the following:

- User files, documents, source code, downloads, or desktop contents
- Keystrokes, clipboard contents, screenshots, webcam, or microphone audio
- Browser history, bookmarks, saved passwords, cookies, or active session tokens
- Passwords, SSH private keys, TLS private keys, API keys, cloud credentials, or environment variables
- Process or service command-line arguments (stripped locally before building payloads)
- Email, chat, or messaging application contents
- Inbound or outbound network packet payloads, DNS query logs, or URLs visited
- Raw `/etc/machine-id` or raw Windows `MachineGuid` (SHA-256 hashed locally prior to upload)

---

## 4. Transport, Storage, Retention & Employee Notice

- **In transit:** TLS 1.2+ with optional custom CA bundle and SPKI certificate pinning (`server_spki_pins`). Requests are cryptographically authenticated per agent (mTLS or ES256 proof-of-possession signature with replay nonces and sequence numbers).
- **At rest & isolation:** Every snapshot is stored under the owning `tenant_id` with PostgreSQL Row-Level Security (`FORCE ROW LEVEL SECURITY`) enforced on every query.
- **Retention & deletion:** Administrators configure per-tenant snapshot retention via `GET / PUT /api/v1/settings/retention` (default `90 days`, configurable between `7` and `730` days). Expired snapshots are purged automatically or on demand via `POST /api/v1/settings/retention/run` unless a legal hold is enabled.
- **Local uninstallation:** Removing `kavach-agent` (see [Agent Deployment Guide](../guides/agent-deployment-guide.md)) stops all collection immediately and deletes the local disk spool and agent identity key.
- **Related documents:** [DPDP Act Compliance Checklist](dpdp-act-compliance-checklist.md) · [DPA Template Outline](dpa-template.md) · [Subprocessors](subprocessors.md) · [Agent Deployment Guide](../guides/agent-deployment-guide.md)
