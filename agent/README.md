# Kavach Endpoint Agent for Linux (`kavach-agent`)

`kavach-agent` is a **strictly read-only**, single static Go binary (`CGO_ENABLED=0`) implementing the Kavach endpoint protocol (`docs/agent-protocol.md`). It reports software packages, listening sockets, running services, host identity signals, and baseline security configuration posture over outbound-only TLS 1.3.

It contains **zero** remote shell execution, **zero** dynamic plugin loading, **zero** inbound listening sockets, and **zero** third-party runtime or Go module dependencies (pure Go standard library).

---

## Collectors & Data Auditable with `--dry-run`

Customers can inspect every byte the agent collects before connecting to any server:

```bash
kavach-agent --dry-run
```

Implemented read-only collectors (`internal/collectors/`):

1. **OS Release & Kernel**: Reads `/etc/os-release` and `/proc/sys/kernel/{osrelease,version}` (`os_family`, `os_name`, `os_version`, `arch`, kernel release/build).
2. **Installed Packages**:
   - **Debian / Ubuntu (`deb`)**: Parses `/var/lib/dpkg/status` natively (name, version, arch, `Source:` package, PURL) — no shell invocation required.
   - **RHEL / Rocky / Alma / Fedora (`rpm`)**: Queries local RPM database read-only via `rpm -qa --qf ...` (fallback to `/usr/lib/sysimage/rpm` presence detection).
   - **Alpine (`apk`)**: Parses `/lib/apk/db/installed` natively (name, version, arch, `o:` origin source package, PURL).
   - **Optional (`snap`, `flatpak`)**: Reads `snap list` / `/var/lib/snapd/snaps` and `flatpak list` / `/var/lib/flatpak/app` when `enable_snap` / `enable_flatpak` are enabled.
3. **Listening Ports & Owning Process**: Reads `/proc/net/{tcp,tcp6,udp,udp6}` and maps socket inodes via `/proc/<pid>/fd/*` + `/proc/<pid>/comm` (loopback vs exposed flag, process name, PID).
4. **Running Services**: Queries active services via read-only `systemctl list-units` + unit `ExecStart=` binary paths with CLI arguments stripped (and Alpine OpenRC `/run/openrc/started` fallback).
5. **Host Identity Signals**: Collects hostname, `/proc/sys/kernel/random/boot_id`, interface MACs/IPs (filtered to non-loopback), optional DMI `product_uuid`, and **locally SHA-256 hashes** `/etc/machine-id` before leaving the host.
6. **Configuration Checks** (each tagged with stable `check_id` and concise description):
   - `KAVACH-LIN-SSH-001` — SSH root login disabled (`PermitRootLogin no` / `prohibit-password`)
   - `KAVACH-LIN-SSH-002` — SSH password authentication disabled (`PasswordAuthentication no`)
   - `KAVACH-LIN-FW-001` — Host firewall active (`ufw`, `firewalld`, `nftables`, or `iptables` non-empty filter table)
   - `KAVACH-LIN-UPD-001` — Unattended security updates enabled (`apt` `20auto-upgrades`, `dnf-automatic`, `yum-cron`, `apk` cron)
   - `KAVACH-LIN-ENC-001` — Disk encryption present (`LUKS` via `/etc/crypttab` and `/sys/block/*/dm/uuid`)

---

## Required Privileges & Least-Privilege Rationale

The packaged `kavach-agent.service` runs as a dedicated unprivileged user (`kavach-agent:kavach-agent`) with `NoNewPrivileges=true` and `SocketBindDeny=any`:

| Resource / Action | Privilege Needed | Why & Graceful Degradation |
|---|---|---|
| `/etc/os-release`, `/var/lib/dpkg/status`, `/lib/apk/db/installed`, `/proc/net/*`, `/etc/ssh/sshd_config`, `/etc/crypttab`, `/sys/block/*/dm/uuid`, `/etc/machine-id` | Unprivileged read (`0644`/`0444`) | Standard world-readable Linux metadata; no root required. |
| Correlating listening sockets in `/proc/net/*` to PIDs owned by other UIDs (`/proc/<pid>/fd/*`) and `/sys/class/dmi/id/product_uuid` | Optional ambient `CAP_DAC_READ_SEARCH` + `CAP_SYS_PTRACE` | The kernel blocks reading another UID's `/proc/<pid>/fd` symlinks without `CAP_SYS_PTRACE`/`CAP_DAC_READ_SEARCH`. If a hardened host removes both capabilities from the unit file, the agent still reports all listening ports and addresses with `process_name: null` and `pid: null`. |
| Firewall active status (`nft` / `iptables`) & systemd service list | Unprivileged read-only queries (`nft list tables`, `/sys/fs/bpf`, `systemctl list-units`, or `/etc/ufw/ufw.conf`) | Uses read-only config/unit inspection first and non-mutating system queries; gracefully marks unknown/inactive if blocked by MAC/LSM. |
| Agent state, mTLS keys, and offline spool (`/var/lib/kavach-agent`) | Owner-only `0700` dir / `0600` files (`kavach-agent`) | Holds ECDSA P-256 mTLS private key, Ed25519 PoP private key, and spooled telemetry snapshots. |
| Config file (`/etc/kavach-agent/agent.conf`) & bootstrap token | Regular file, `0600` or `0400`, no symlinks, owned by `root` or `kavach-agent` | Enforced at startup by `config.Load`; agent refuses to start if group/world bits are set. |

---

## Resource Limits (Bounded CPU, Memory & Disk Spool)

Both in-process Go runtime guardrails and systemd cgroup quotas enforce strict upper bounds:

- **Memory**: `GOMEMLIMIT=96MiB` (`debug.SetMemoryLimit`) in-process (clamped configurable ceiling `32–512 MiB`, default `128 MiB`) + systemd `MemoryHigh=96M`, `MemoryMax=128M`, `MemoryDenyWriteExecute=true`.
- **CPU**: `GOMAXPROCS=1` (1 OS scheduler thread; clamped configurable `1–25%`, default `5%`) + systemd `CPUQuota=5%`, `Nice=15`, `IOSchedulingClass=best-effort`.
- **Disk Spool**: Transactional `0700` directory with `0600` fsynced entries, clamped `16–512 MiB` (default `100 MiB`) and 7-day TTL. When full, queued **deltas are evicted before full snapshots** and the agent marks `needs_full_snapshot=true` so the server never reconstructs corrupted state.

---

## Building & Running

### Build a single static Linux binary

```bash
cd agent
make build-static
make verify-static
```

### CLI flags

```bash
kavach-agent --version                                 # Print agent and protocol schema versions
kavach-agent --dry-run                                 # Collect once and print exact JSON payload (no disk/network)
kavach-agent --self-check --config /etc/kavach-agent/agent.conf
kavach-agent --once --config /etc/kavach-agent/agent.conf --enroll-token-file /etc/kavach-agent/enrollment.token
kavach-agent --config /etc/kavach-agent/agent.conf     # Run continuous daemon (logs structured JSON to journald)
```

---

## Testing

### Unit tests (with multi-distro fixture trees: Debian 12, Ubuntu 24.04, Rocky 9, Alpine 3.20)

```bash
cd agent
make vet
make test-race
```

### Integration test against live Kavach server (`docker-compose.yml`)

Start the Kavach stack (`postgres`, `redis`, `api` seeded via `backend/scripts/seed_e2e.py`), then run:

```bash
cd agent
KAVACH_INTEGRATION_API_URL=http://localhost:8000 make test-integration
```

The integration test logs in as the seeded tenant admin (with RFC 6238 TOTP MFA), creates an enrollment token, runs enrollment, heartbeat, full snapshot, package delta upload, ETag config caching (`304 Not Modified`), server-side asset inventory verification, and immediate `401 AGENT_REVOKED` credential wipe.
