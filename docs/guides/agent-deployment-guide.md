# Kavach Endpoint Agent Deployment Guide (Linux & Windows)

`kavach-agent` is a **strictly read-only**, single static Go binary (`CGO_ENABLED=0`) with **zero** inbound listening sockets, **zero** remote command execution, and **zero** third-party runtime dependencies. For the exact telemetry fields collected, see [`docs/compliance/data-collection-transparency.md`](../compliance/data-collection-transparency.md).

---

## 1. Prerequisites

1. **Outbound Network Access**: Allow outbound HTTPS (`TCP 443`) from target hosts to your Kavach API origin (e.g., `https://api.kavach.example.com`) — directly or through a corporate HTTP/HTTPS proxy.
2. **Short-Lived Enrollment Token**:
   - In Kavach UI → **Agents → Create Enrollment Token** (or `POST /api/v1/agents/enrollment-tokens`).
   - Select the target **Owner Group**, token TTL (default 15 min, max 24h), `max_uses`, and optional `allowed_cidr`.
   - Enrollment tokens are single-use (or capped at `max_uses`) and shredded from disk immediately after enrollment.
3. **Supported OS Matrix**:
   - **Linux (`amd64`, `arm64`)**: Debian 11/12, Ubuntu 20.04/22.04/24.04, RHEL/Rocky/Alma 8/9, Alpine 3.18+ (`systemd` or OpenRC).
   - **Windows (`amd64`, `arm64`)**: Windows 10, Windows 11, Windows Server 2019/2022/2025.

---

## 2. Verify Data Locally Before Enrolling (`--dry-run`)

Run `--dry-run` on any host to inspect every single byte the agent collects with zero network calls and zero disk writes:

```bash
# Linux
kavach-agent --dry-run | jq .

# Windows (PowerShell)
.\kavach-agent-amd64.exe --dry-run > C:\Temp\kavach-dry-run.json
.\kavach-agent-amd64.exe --dry-run --enable-wua > C:\Temp\kavach-dry-run-wua.json
```

---

## 3. Linux Deployment (`systemd`)

### Option A: Automated Verifiable Installer (`install.sh`)
```bash
curl -fsSLO https://releases.kavach.example.com/agent/install.sh
curl -fsSLO https://releases.kavach.example.com/agent/install.sh.sha256
sha256sum -c install.sh.sha256

sudo bash install.sh \
  --server-url "https://api.kavach.example.com" \
  --enrollment-token "kvt_live_REPLACE_ME"
```

### Option B: Package Install (`.deb` / `.rpm`) & Silent Provisioning
```bash
# Debian / Ubuntu
sudo dpkg -i kavach-agent_<version>_amd64.deb

# RHEL / Rocky / Alma
sudo rpm -Uvh kavach-agent-<version>.x86_64.rpm

# Configure /etc/kavach-agent/agent.conf (mode 0600, owned by root:kavach-agent)
sudo cp /etc/kavach-agent/agent.conf.example /etc/kavach-agent/agent.conf
sudo chmod 0600 /etc/kavach-agent/agent.conf

# Place one-time enrollment token (shredded automatically after enrollment)
sudo sh -c 'umask 077 && printf "%s" "kvt_live_REPLACE_ME" > /etc/kavach-agent/enrollment.token'

# Enable and start the hardened systemd service
sudo systemctl daemon-reload
sudo systemctl enable --now kavach-agent.service
```

### Verify Linux Health
```bash
sudo systemctl status kavach-agent.service
sudo journalctl -u kavach-agent.service -n 50 --no-pager
sudo test ! -f /etc/kavach-agent/enrollment.token && echo "Enrollment token shredded OK"
```

### Least-Privilege Linux Runtime Notes
- Runs as unprivileged user `kavach-agent` with `NoNewPrivileges=true`, `SocketBindDeny=any`, `MemoryMax=128M`, and `CPUQuota=5%`.
- Optional ambient capabilities `CAP_DAC_READ_SEARCH` + `CAP_SYS_PTRACE` resolve owning PIDs/names for listening sockets owned by other UIDs. Without them, listening ports are still reported cleanly with `pid: null`.

---

## 4. Windows Deployment (MSI & Silent Install)

### Silent Install via MSI (Intune / Group Policy / SCCM)
```powershell
# Standard silent install
msiexec /i kavach-agent-1.0.0-amd64.msi /qn /l*v C:\Temp\kavach-msi.log `
  SERVER_URL="https://api.kavach.example.com" `
  ENROLLMENT_TOKEN="kvt_live_REPLACE_ME"

# Silent install with corporate proxy & read-only Windows Update Agent (WUA) check enabled
msiexec /i kavach-agent-1.0.0-amd64.msi /qn /l*v C:\Temp\kavach-msi.log `
  SERVER_URL="https://api.kavach.example.com" `
  ENROLLMENT_TOKEN="kvt_live_REPLACE_ME" `
  ENABLE_WUA="true" `
  PROXY_URL="http://proxy.corp.internal:8080"
```

### Automated PowerShell Installer (`install.ps1`)
```powershell
.\install.ps1 `
  -ServerUrl "https://api.kavach.example.com" `
  -EnrollmentToken "kvt_live_REPLACE_ME"
```

### Verify Windows Health
```powershell
sc.exe query KavachAgent
Get-Content C:\ProgramData\Kavach\agent\state\kavach-agent.log -Tail 30
Test-Path C:\ProgramData\Kavach\agent\enrollment.token   # Expect: False (shredded)
```

### Windows Security & Privilege Notes
- Service runs as `NT AUTHORITY\SYSTEM` strictly to query BitLocker protection state, all-user Appx packages, and protected service executable paths (CLI args stripped).
- `C:\ProgramData\Kavach\agent\` is locked with protected DACLs (`SY` + `BA` full control only; denied to standard users).

---

## 5. Proxy, Custom CA Bundle & SPKI Certificate Pinning

Configure these keys in `/etc/kavach-agent/agent.conf` (Linux) or `C:\ProgramData\Kavach\agent\agent.conf` (Windows):

```json
{
  "server_url": "https://api.kavach.example.com",
  "enrollment_token_file": "/etc/kavach-agent/enrollment.token",
  "state_dir": "/var/lib/kavach-agent",
  "spool_dir": "/var/lib/kavach-agent/spool",
  "proxy_url": "http://proxy.corp.internal:8080",
  "ca_bundle_path": "/etc/kavach-agent/corp-root-ca.pem",
  "server_spki_pins": ["sha256/REPLACE_WITH_BASE64_SPKI_HASH"],
  "allow_jwt_pop_fallback": true,
  "allow_insecure_http_for_dev": false,
  "log_level": "INFO",
  "max_memory_mb": 128,
  "max_cpu_percent": 5,
  "max_spool_mb": 100
}
```

| Field | Guidance |
| --- | --- |
| `proxy_url` | Explicit outbound HTTP/HTTPS proxy URL (`http://user:pass@proxy:8080` or `http://proxy:8080`). Keep config file `0600` if proxy auth is embedded. |
| `ca_bundle_path` | PEM root CA bundle for TLS-inspecting corporate proxies or private internal PKI. |
| `server_spki_pins` | Optional SHA-256 SPKI pins for strict origin pinning (include both primary and backup/next-rotation pin to avoid lockouts). |
| `allow_jwt_pop_fallback` | Allows signed Ed25519/ECDSA PoP-JWT auth when a corporate proxy terminates TLS without client-cert passthrough. |
| `allow_insecure_http_for_dev` | **MUST remain `false` in production.** |

After editing `agent.conf`:
```bash
# Linux
sudo systemctl restart kavach-agent.service

# Windows
Restart-Service KavachAgent
```

---

## 6. Clean Uninstall

### Linux
```bash
# Stop and disable service
sudo systemctl disable --now kavach-agent.service

# Remove package (Debian/Ubuntu or RHEL/Rocky)
sudo dpkg -P kavach-agent    # or: sudo rpm -e kavach-agent

# Remove residual config, keys, and offline spool securely
sudo rm -rf /etc/kavach-agent /var/lib/kavach-agent
sudo userdel kavach-agent 2>/dev/null || true
```

### Windows
```powershell
# Silent MSI uninstall (stops KavachAgent, removes binaries, deletes config/keys/spool)
msiexec /x kavach-agent-1.0.0-amd64.msi /qn /l*v C:\Temp\kavach-uninstall.log

# Confirm service removed (expect error 1060: specified service does not exist)
sc.exe query KavachAgent
```

> **Server-Side Revocation:** After uninstalling or decommissioning a host, revoke the agent in **Kavach UI → Agents → Revoke** (or `POST /api/v1/agents/{id}/revoke`) so any archived certificate or key cannot re-authenticate.

---

## 7. Quick Troubleshooting

| Symptom | Likely Cause | Fix |
| --- | --- | --- |
| Enrollment fails with `401`/`403` | Token expired, exhausted `max_uses`, or client IP outside `allowed_cidr` | Generate a fresh token and verify `proxy_url` / NAT egress IP. |
| TLS handshake error through proxy | Missing corporate Root CA | Set `ca_bundle_path` to PEM bundle and restart service. |
| Agent shows `offline` in UI | Outbound `TCP 443` blocked, clock skew, or revoked credential | Check `journalctl` / `kavach-agent.log`, verify NTP sync (`< 5 min` skew), and confirm agent is not revoked. |
| `pid: null` on Linux listening ports | Ambient caps omitted | Safe to ignore if PID attribution isn't required; otherwise enable `CAP_DAC_READ_SEARCH` + `CAP_SYS_PTRACE` in systemd unit. |
