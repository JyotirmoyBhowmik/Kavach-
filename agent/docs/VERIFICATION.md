# Kavach Go Agent Verification & Test Guide

This document records exactly what was verified statically in this review, every defect fixed, how to run live verification across Linux containers and Windows VMs, and what remains untested until executed on runners/VMs with Go, Docker, WiX v4, and target OS images.

---

## 1. Current Verification Status (Honest Summary)

In the review container (`Linux x86_64`, gVisor), `go`, `golangci-lint`, `docker`, `podman`, `shellcheck`, and WiX (`wix`/`candle`/`light`) were **not installed**. Therefore:

| Area | Status in Review Container | Verified by CI Job |
|---|---|---|
| `go vet`, `golangci-lint`, `go test -race ./...` | **NOT RUN** (`go` & `golangci-lint` missing) | `.github/workflows/ci.yml` → `agent-quality` |
| Cross-compile (`linux/amd64`, `linux/arm64`, `windows/amd64`) | **NOT RUN** (`go` missing) | `.github/workflows/ci.yml` → `agent-quality` |
| `agent/tests/integration` against real Docker API | **NOT RUN** (`go` & `docker` missing) | `.github/workflows/ci.yml` → `agent-integration` |
| Linux `install.sh --dry-run` syntax & output | **VERIFIED** locally with `sh -n` and live `--dry-run` execution | `.github/workflows/ci.yml` → `agent-install-matrix` |
| Linux full install / uninstall / re-enroll (`debian:12`, `ubuntu:24.04`, `rockylinux:9`, `alpine:3.20`) | **NOT RUN** (`docker` missing) | `.github/workflows/ci.yml` → `agent-install-matrix` |
| Windows MSI build (`build-msi.ps1` + `kavach-agent.wxs`) | **NOT RUN** (no Windows / WiX v4) | `.github/workflows/ci.yml` → `agent-windows-msi` |
| Windows 11 & Server 2022 silent MSI install/upgrade/uninstall | **UNTESTED** (requires real Win11 & Server 2022 VMs) | Manual VM test steps below |
| Signed update tests (tamper, downgrade, interrupt, rollback, boot-loop, timeout) | Tests written & audited; **NOT EXECUTED** (`go` missing) | `agent-quality` (`go test -race -v ./...`) |
| Command-execution allowlist audit & AST test | Manually audited via grep + AST test added; **NOT EXECUTED** (`go` missing) | `agent-quality` (`TestNoUnallowlistedCommandExecution`) |
| Inventory cycle CPU, memory & network measurement | Benchmark/profile test added; **NOT EXECUTED** (`go` missing) | `agent-quality` (`TestInventoryCycleResourceProfile`) |

---

## 2. Defects Found & Fixed in This Review

1. **`.github/workflows/ci.yml` had no Go agent CI jobs.** Added:
   - `agent-quality`: `go vet` (`linux/amd64`, `linux/arm64`, `windows/amd64`), `golangci-lint` (pinned `v1.64.8` with `agent/.golangci.yml`), `go test -race -v ./...`, `TestInventoryCycleResourceProfile`, static cross-compiles (`linux/amd64`, `linux/arm64`, `windows/amd64`), and `shellcheck` on Linux shell scripts.
   - `agent-install-matrix`: clean `debian:12`, `ubuntu:24.04`, `rockylinux:9`, and `alpine:3.20` containers testing `install.sh --dry-run` (verifying token redaction and exact config preview), `postinstall.sh`, `--version`, `--dry-run`, `--uninstall-cleanup --purge-state`, `preremove.sh remove`, and re-provision.
   - `agent-integration`: runs `go test -tags=integration -v ./tests/integration/...` against the real `docker compose` stack seeded by `scripts/seed_e2e.py`.
   - `agent-windows-msi`: builds `kavach-agent-0.0.0-amd64.msi` on `windows-latest` with WiX v4 on every push/PR.
   - Added `agent-quality`, `agent-install-matrix`, and `agent-integration` to `deploy-preview` and `deploy-production` `needs:`.
2. **`agent/scripts/install.sh`:**
   - Fixed **Alpine BusyBox `wget` failure**: BusyBox `wget` lacks `--https-only`; the script now enforces `https://` scheme in POSIX `sh` and conditionally passes `--https-only` only when supported.
   - Fixed **hardcoded `curl`** during `--version latest` release lookup (now uses `fetch_stdout`, supporting `wget` on minimal Alpine).
   - Added `has_group` / `has_user` fallback to `/etc/group` and `/etc/passwd` when `getent` is absent.
   - Added `require_arg` validation before `shift 2` and POSIX `json_escape` for all JSON fields written to `agent.conf`.
   - Expanded `--dry-run` to print **exact planned download URLs, install target/command, redacted token write action, complete `agent.conf` JSON payload, and systemd restart action**.
   - Updated tarball install to locate `kavach-agent` and `kavach-agent.service` even when nested in a release archive directory.
   - Changed systemd activation to `enable` + `restart` so re-enroll config/token updates take effect even when the service is already running.
3. **`agent/packaging/scripts/postinstall.sh`:** Added `has_group` / `has_user` fallback for minimal containers lacking `getent`.
4. **`agent/packaging/kavach-agent.service`:** Prefixed distro-specific package DB paths in `ReadOnlyPaths=` with `-` (`-/var/lib/dpkg -/var/lib/rpm -/lib/apk/db`) so missing DB paths on another distro do not trigger systemd `226/NAMESPACE` startup failures, and removed redundant `/etc` (already read-only under `ProtectSystem=strict`) so `ConfigurationDirectory=kavach-agent` retains write access to shred `enrollment.token` post-enrollment.
5. **`agent/packaging/windows/kavach-agent.wxs`:**
   - Added `HideTarget="yes"` on both `SetProvisionCmd` and `RunProvisionCA` so `ENROLLMENT_TOKEN` is redacted from MSI verbose logs (`/l*v`).
   - Added `<?if $(sys.BUILDARCH) = arm64 ?>` switch to select `Wix4UtilCA_ARM64` vs `Wix4UtilCA_X64`.
   - Replaced hardcoded `C:\ProgramData\Kavach\agent\agent.conf` in `<ServiceInstall Arguments=...>` with `[DATA_DIR]agent.conf`.
6. **`agent/internal/updater/updater_test.go`:** Added `TestBootLoopHealthTimeoutAndManifestHardening` covering expired manifests, unknown signing `key_id`, boot-loop detection (`BootAttempts > 2`), and health-check deadline expiry rollback (complementing existing tamper, downgrade, replay, `min_supported_version`, unallowlisted host, interrupted download, startup self-check failure, and interrupted mid-swap recovery tests).

---

## 3. Command-Execution Audit (Zero Server-Supplied Commands)

Static search across every non-test `.go` file in `agent/` confirms only **two** files import `os/exec`:

- `agent/internal/collectors/types.go` (`Env.RunReadCmd` — 10 s timeout, restricted `PATH`, `LC_ALL=C`):
  - `checks.go`: `firewall-cmd --state`
  - `packages_optional.go`: `snap list`, `flatpak list --app --columns=application,version,arch,origin`
  - `packages_rpm.go`: `rpm -qa --nosignature --nodigest --qf ...`
  - `services.go`: `systemctl list-units ...`, `systemctl list-unit-files ...`
  - `windows_live_windows.go`: `manage-bde.exe -status <SystemDrive>`, and fixed constant read-only `powershell.exe`/`pwsh.exe` scripts (`Win32_ComputerSystemProduct.UUID`, `Get-AppxPackage`, `Get-HotFix`, `Get-MpComputerStatus`, `Get-BitLockerVolume`, and optional read-only WUA `CreateUpdateSearcher().Search(...)`).
- `agent/internal/updater/updater.go` (`runStagedSelfCheck`): invokes **only** the downloaded, signature- and SHA-256-verified staged agent binary with fixed flags `--self-check` / `--dry-run`.

Enforced automatically in CI by `agent/internal/collectors/command_allowlist_test.go` (`TestNoUnallowlistedCommandExecution`).

---

## 4. Testing Windows MSI & Silent Parameters (Windows 11 & Windows Server 2022)

The following **cannot** run on Linux CI runners and remain **untested** until executed on target VMs:

1. **Build MSI** (or download the `kavach-agent-msi-ci` artifact from the `agent-windows-msi` job):
   ```powershell
   cd agent\packaging\windows
   .\build-msi.ps1 -Version 1.0.0 -Arch amd64
   ```
2. **Test silent install on both Windows 11 (23H2/24H2) and Windows Server 2022:**
   ```powershell
   msiexec /i kavach-agent-1.0.0-amd64.msi /qn /l*v C:\Temp\kavach-install.log `
     SERVER_URL="https://api.kavach.example.com" `
     ENROLLMENT_TOKEN="kvt_test_token" `
     ENABLE_WUA="false"
   ```
   Verify:
   - Exit code is `0` (`ECHO %ERRORLEVEL%`).
   - `C:\Temp\kavach-install.log` does **NOT** contain `kvt_test_token` (`Select-String -Path C:\Temp\kavach-install.log -Pattern "kvt_test_token"` returns zero hits).
   - `sc.exe query KavachAgent` reports `RUNNING`.
   - `C:\ProgramData\Kavach\agent\agent.conf` exists with protected DACLs (`icacls C:\ProgramData\Kavach\agent\agent.conf` shows only `SYSTEM` and `Administrators`).
   - `C:\ProgramData\Kavach\agent\enrollment.token` is shredded after first successful enrollment.
   - Verify `--dry-run` output matches server-ingested OS (`windows_11` vs `windows_server_2022`), installed software, listening ports, services, and `KAVACH-WIN-*` checks.
3. **Test silent install with optional proxy, custom CA bundle, and `ENABLE_WUA="true"`:**
   Confirm `agent.conf` records `proxy_url`, `ca_bundle_path`, and `"enable_wua": true`.
4. **Test major upgrade preserving enrolled state** (install `1.0.1` over `1.0.0`):
   Verify `RunUninstallCleanupCA` does **not** run (`NOT UPGRADINGPRODUCTCODE`), `state.json` and keys persist, and `KavachAgent` restarts on `1.0.1`.
5. **Test silent uninstall (`PURGE_STATE=1` default vs `PURGE_STATE=0` preserve):**
   ```powershell
   msiexec /x kavach-agent-1.0.0-amd64.msi /qn /l*v C:\Temp\kavach-uninstall.log
   sc.exe query KavachAgent   # expect 1060: service does not exist
   Test-Path C:\ProgramData\Kavach\agent\state\state.json   # expect False
   ```
6. **What is still untested on Windows:**
   - ARM64 Windows MSI build & install (`Wix4UtilCA_ARM64` preprocessor branch).
   - GPO/Intune deployment under `SYSTEM` with non-default `CommonAppDataFolder`.
   - Authenticode-signed upgrade flow with `signtool.exe` when `WINDOWS_CODESIGN_PFX_BASE64` is configured.
   - Live `manage-bde.exe` / BitLocker and WUA COM search latency on heavily patched Windows Server 2022 hosts.

---

## 5. Measuring CPU, Memory & Network Usage of One Inventory Cycle

No live Go runtime numbers are claimed here because `go` is not installed in the review container. Once Go is available (or in the `agent-quality` CI job), run:

```bash
cd agent
# Fixture profile: wall time, TotalAlloc, Mallocs, raw JSON bytes, gzip upload bytes
go test -v -run TestInventoryCycleResourceProfile ./internal/daemon

# Repeated microbenchmark
go test -bench=BenchmarkInventoryCycle -benchmem -benchtime=5s ./internal/daemon

# Live host single-cycle measurement (Linux)
/usr/bin/time -v ./bin/kavach-agent --dry-run | gzip -c | wc -c
```

On Windows, measure peak working set and elapsed time with:

```powershell
Measure-Command {
  .\kavach-agent-amd64.exe --dry-run | Out-File -Encoding utf8 C:\Temp\dry-run.json
}
(Get-Item C:\Temp\dry-run.json).Length
```

Configured runtime ceilings enforced by `internal/daemon/limits*.go` and `packaging/kavach-agent.service`:
- Memory: `GOMEMLIMIT=96MiB`, systemd `MemoryHigh=96M` / `MemoryMax=128M` (configurable `32–512 MiB`, default `128 MiB`).
- CPU: `GOMAXPROCS=1`, systemd `CPUQuota=5%` (configurable `1–25%`, default `5%`).
- Disk spool: bounded `16–512 MiB` (default `100 MiB`, 7-day TTL).

Note: `TestInventoryCycleResourceProfile` runs against the small `internal/collectors/testdata/debian12` fixture (328-byte `dpkg/status`) as a CI regression guard. Measure typical-host CPU, RSS, and compressed payload size on a real host using the `/usr/bin/time -v` command above.
