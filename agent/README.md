# Kavach Endpoint Agent (`kavach-agent`) — Linux & Windows

`kavach-agent` is a **strictly read-only**, single static Go binary (`CGO_ENABLED=0`) implementing the Kavach endpoint protocol (`docs/agent-protocol.md`) for both **Linux** (`systemd` service) and **Windows** (`KavachAgent` Windows Service + MSI installer).

It contains **zero** remote shell execution, **zero** dynamic plugin loading, **zero** inbound listening sockets, and **zero** third-party runtime or Go module dependencies (pure Go standard library).

---

## Collectors & Data Auditable with `--dry-run`

Customers can inspect every byte the agent collects before connecting to any server:

```bash
kavach-agent --dry-run
```

### Linux Collectors (`internal/collectors/`)
1. **OS Release & Kernel**: `/etc/os-release` and `/proc/sys/kernel/{osrelease,version}`.
2. **Installed Packages**: `deb` (`/var/lib/dpkg/status`), `rpm` (`rpm -qa`), `apk` (`/lib/apk/db/installed`), and optional `snap` / `flatpak`.
3. **Listening Ports & Owning Process**: `/proc/net/{tcp,tcp6,udp,udp6}` + `/proc/<pid>/fd/*` + `/proc/<pid>/comm`.
4. **Running Services**: `systemctl list-units` + `ExecStart=` binary paths (CLI args stripped) and Alpine OpenRC fallback.
5. **Host Identity Signals**: Hostname, `boot_id`, interface MACs/IPs, DMI `product_uuid`, and **SHA-256 hashed** `/etc/machine-id`.
6. **Configuration Checks**: `KAVACH-LIN-SSH-001`, `KAVACH-LIN-SSH-002`, `KAVACH-LIN-FW-001`, `KAVACH-LIN-UPD-001`, `KAVACH-LIN-ENC-001`.

### Windows Collectors (`internal/collectors/windows_*.go`)
1. **OS Version, Build & Update Revision**: Reads `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion` (`ProductName`, `DisplayVersion`, `CurrentBuildNumber`, `UBR` update build revision) natively via Win32 Registry APIs (normalizes build `>= 22000` client SKUs to `windows_11`).
2. **Installed Software**:
   - **64-bit & 32-bit Uninstall keys** (`HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall`, `HKLM\SOFTWARE\WOW6432Node\...\Uninstall`, `HKCU\...\Uninstall`) + `Installer\Products` -> `windows_msi`.
   - **Microsoft Store / Appx packages** (`Get-AppxPackage`) -> `windows_appx`.
   - **Installed Updates (KB list)**: `Win32_QuickFixEngineering` / `Get-HotFix` + Component Based Servicing (`CBS\Packages` `KB*`) -> `windows_update`.
   - **Optional Missing Updates (WUA)**: When `"enable_wua": true` (default `false`), queries read-only `Microsoft.Update.Session` (`IUpdateSearcher::Search("IsInstalled=0 and Type='Software' and IsHidden=0")`) — never downloads or installs patches.
3. **Listening Ports & Process Names**: Native Win32 `iphlpapi.dll` (`GetExtendedTcpTable`, `GetExtendedUdpTable`) + `OpenProcess` / `QueryFullProcessImageNameW`.
4. **Windows Services**: Native Win32 SCM (`OpenSCManagerW`, `EnumServicesStatusExW`, `QueryServiceConfigW`) with CLI arguments stripped from `BinaryPath`.
5. **Host Identity Signals**: Hostname/Domain FQDN, SMBIOS UUID, boot timestamp, interface MACs/IPs, and **SHA-256 hashed** `HKLM\SOFTWARE\Microsoft\Cryptography\MachineGuid`.
6. **Security Posture Checks** (`kavach_windows_baseline`):
   - `KAVACH-WIN-DEF-001` — Windows Defender Antivirus & Real-Time Protection enabled
   - `KAVACH-WIN-FW-001` — Windows Defender Firewall enabled across Domain, Private, and Public profiles
   - `KAVACH-WIN-ENC-001` — BitLocker Drive Encryption active on OS volume
   - `KAVACH-WIN-SMB-001` — Legacy SMBv1 protocol disabled (`SMB1=0` & `mrxsmb10` disabled)
   - `KAVACH-WIN-PWD-001` — Local password length (`>= 12`) and lockout threshold (`1..10`) via `NetUserModalsGet`
   - `KAVACH-WIN-UAC-001` — User Account Control (`EnableLUA=1`) enabled
   - `KAVACH-WIN-WUA-001` — Windows Update Agent missing-update check (when `enable_wua=true`; `not_applicable` when disabled)

---

## Required Privileges & Least-Privilege Rationale

### Linux (`kavach-agent.service`)
Runs as unprivileged user `kavach-agent` with `NoNewPrivileges=true` and `SocketBindDeny=any`. Optional ambient `CAP_DAC_READ_SEARCH` + `CAP_SYS_PTRACE` permit resolving PIDs/names for sockets owned by other UIDs via `/proc/<pid>/fd`; without them, the agent gracefully still reports ports with `pid: null`.

### Windows (`KavachAgent` Service)
Installs as `NT AUTHORITY\SYSTEM` because querying `C:\` BitLocker protection state (`manage-bde` / `Get-BitLockerVolume`), resolving `SYSTEM`/protected service executable paths (`QueryFullProcessImageNameW`), and querying all-user Appx packages require `SYSTEM` or elevated privilege. All configuration, keys, and offline spool directories under `C:\ProgramData\Kavach\agent\` are locked with protected Windows DACLs (`D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)`) denying read/write access to standard users.

---

## Resource Limits (Bounded CPU, Memory & Disk Spool)

- **Memory**: `debug.SetMemoryLimit` (`GOMEMLIMIT`, 85% of configurable `32–512 MiB`, default `128 MiB`) + `SetGCPercent(50)`; systemd `MemoryMax=128M`.
- **CPU**: `GOMAXPROCS=1` for `<= 15%` cap (configurable `1–25%`, default `5%`); Windows process priority `BELOW_NORMAL_PRIORITY_CLASS`; systemd `CPUQuota=5%`.
- **Disk Spool**: Transactional `0700` / protected-ACL queue (`16–512 MiB`, default `100 MiB`, 7-day TTL) with delta-first eviction and automatic full-snapshot resync.

---

## Building & Windows MSI Deployment

### Cross-compile static binaries from Linux or Windows

```bash
cd agent
make build-all      # builds Linux static ELF + Windows amd64 & arm64 .exe
make vet
make vet-windows
make test-race
```

### Build the Windows MSI (`packaging/windows/build-msi.ps1`)

On a Windows host (or Windows CI runner) with Go and WiX Toolset v4 (`dotnet tool install --global wix --version 4.*`):

```powershell
cd agent\packaging\windows
.\build-msi.ps1 -Version 1.0.0 -Arch amd64
```

### Silent MSI Install (Group Policy / Microsoft Intune) & Uninstall

```powershell
# Silent install via Intune / GPO / SCCM
msiexec /i kavach-agent-1.0.0-amd64.msi /qn SERVER_URL="https://api.kavach.example.com" ENROLLMENT_TOKEN="kvt_live_..."

# Optional: enable read-only Windows Update Agent missing-update search & HTTP proxy
msiexec /i kavach-agent-1.0.0-amd64.msi /qn SERVER_URL="https://api.kavach.example.com" ENROLLMENT_TOKEN="kvt_live_..." ENABLE_WUA="true" PROXY_URL="http://proxy.corp:8080"

# Silent uninstall (stops service, removes binaries, shreds config/keys/spool)
msiexec /x kavach-agent-1.0.0-amd64.msi /qn
```

---

## How to Test on a Windows VM

1. **Copy binary / MSI to the Windows VM**:
   - Copy `agent\bin\kavach-agent-amd64.exe` (or build `kavach-agent-1.0.0-amd64.msi` via `build-msi.ps1`) onto a Windows 11 or Windows Server 2022 VM.
2. **Audit local telemetry with zero network or disk changes (`--dry-run`)**:
   ```powershell
   .\kavach-agent-amd64.exe --version
   .\kavach-agent-amd64.exe --dry-run > C:\Temp\dry-run.json
   .\kavach-agent-amd64.exe --dry-run --enable-wua > C:\Temp\dry-run-wua.json
   ```
   Inspect `os` (`windows_11` / `windows_server_2022`, `version`, `kernel_build.build_number`, `kernel_build.patch_level` UBR), `packages` (`windows_msi`, `windows_appx`, `windows_update`), `listening_ports`, `services`, and `configuration_checks` (`KAVACH-WIN-DEF-001` through `KAVACH-WIN-UAC-001`).
3. **Test against a Kavach server**:
   - Create an enrollment token in the Kavach UI or via `POST /api/v1/agents/enrollment-tokens`.
   - Install silently with the MSI (or run `--provision` + `--once` interactively):
     ```powershell
     msiexec /i kavach-agent-1.0.0-amd64.msi /qn /l*v C:\Temp\kavach-msi.log SERVER_URL="https://your-kavach-api.example.com" ENROLLMENT_TOKEN="kvt_..."
     ```
   - Verify the service is running and logs clean structured JSON:
     ```powershell
     sc.exe query KavachAgent
     Get-Content C:\ProgramData\Kavach\agent\state\kavach-agent.log -Tail 30
     ```
   - Confirm `C:\ProgramData\Kavach\agent\enrollment.token` has been shredded and confirm packages, listening ports, and Windows security posture checks appear on the Asset Detail page in Kavach.
   - Verify clean uninstall:
     ```powershell
     msiexec /x kavach-agent-1.0.0-amd64.msi /qn /l*v C:\Temp\kavach-uninstall.log
     sc.exe query KavachAgent   # expect 1060: specified service does not exist
     ```

---

## Releases, Code Signing & Auto-Update

See [`docs/RELEASE-AND-SIGNING.md`](docs/RELEASE-AND-SIGNING.md) for:

- Reproducible GoReleaser v2 builds (`.deb`, `.rpm`, `.msi`, `.tar.gz`, `.zip`, SPDX SBOM, SHA-256 `checksums.txt`, Cosign blobs).
- Obtaining and configuring a Windows OV/EV code-signing certificate (Azure Trusted Signing, DigiCert KeyLocker, or enterprise PKI).
- Offline Ed25519 manifest signing, staged rollouts by percentage and group, `min_supported_version`, atomic A/B binary swap, and automatic health-check rollback.
- Verifiable one-line installers (`agent/scripts/install.sh` and `agent/scripts/install.ps1`).
