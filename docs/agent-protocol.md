# Kavach Endpoint Agent & Server Protocol Design

- **Status**: Proposed Design Specification (no code written yet)
- **Target Agent**: Static Go daemon (`linux`/`darwin`/`windows`, `amd64`/`arm64`)
- **Backend Surface**: FastAPI (`/api/v1/agents/*`), PostgreSQL (`FORCE ROW LEVEL SECURITY`), Redis
- **Standards**: OpenAPI 3.1 (`backend/openapi.json`), RFC 9457 (`application/problem+json`), `X-API-Version: 2026-12-01`
- **Related**: [ADR-0003](./adr/0003-postgresql-rls-multitenancy.md), [ADR-0004](./adr/0004-connector-framework.md), [API Versioning](./api/VERSIONING-AND-DEPRECATION.md), [DPDP Checklist](./compliance/dpdp-act-compliance-checklist.md)

## 1. Goals and Non-Goals

The Kavach Endpoint Agent complements the existing private-network scanner **Collector** (`collector/`, `/api/v1/collectors/*`) by inspecting individual endpoints directly and streaming normalized host posture to Kavach, where all CVE/KEV matching, risk scoring, and alerting occur.

### 1.1 Strictly READ-ONLY Invariant

The agent is **strictly READ-ONLY**:
- It observes and reports host inventory and configuration posture only.
- It **never executes arbitrary commands, scripts, shells, or dynamic SQL** sent by the server; signed server config may only toggle compiled-in read-only collector modules and intervals.
- It **never exploits anything** (no exploit payloads, credential probing, or lateral network scanning) and **never mutates host state** outside its own state, spool, and staged update directories.

### 1.2 Goals & Non-Goals

- **Goals**: Single static Go binary (`< 35 MiB` idle RAM, `< 1%` avg CPU); least-privilege service account (e.g., `kavach-agent`, minimal read capabilities); strict `(tenant_id, owner_group_id)` isolation; outbound-only TLS 1.3 with proxy/CA support and bounded disk spool; mTLS cryptographic identity with rotation and sub-second revocation; versioned JSON schemas with `Idempotency-Key` and compression.
- **Non-Goals**: No EDR/XDR kernel drivers, process blocking, quarantine, remote live-response shell, automated OS patching, file-content/user-document scanning, or inbound listening sockets.

## 2. Enrollment, Credentials, Rotation, and Revocation

### 2.1 Auth Choice: mTLS Client Certificates (Preferred) vs. Signed JWT

1. **Primary (Preferred): mTLS Client Certificates (`ECDSA P-256`)**
   - Private key is generated locally inside the agent (stored in OS Keychain / Windows CNG-TPM / `0600` service-owned file) and **never leaves the endpoint**.
   - Server's Tenant-scoped Intermediate CA signs a short-lived X.509 certificate (`7d` default TTL; configurable `24h–30d`) with `EKU = id-kp-clientAuth`, `CN = agent:<agent_id>`, and SAN URI `spiffe://kavach.internal/tenants/<tenant_id>/groups/<owner_group_id>/agents/<agent_id>`.
   - **Why mTLS**: Proof-of-possession happens at the TLS 1.3 handshake before HTTP/JSON parsing, blocking unauthenticated payload/DoS attacks at the edge and avoiding per-request asymmetric signing over multi-megabyte snapshots. Behind a TLS-terminating L7 proxy, the proxy verifies the client cert against the Kavach Client CA and forwards `X-Client-Cert-SHA256` + `X-Client-Cert-Serial` over the trusted internal hop.
2. **Fallback Only: Key-Bound Ed25519 Signed JWT (`kavach-agent-pop+jwt`)**
   - Permitted only when explicitly enabled (`allow_jwt_pop_fallback = true`) for environments with TLS-inspecting proxies that strip client certs. Agent registers an Ed25519 public key at enrollment and signs a `<= 60s` per-request JWT binding `tid`, `gid`, `sub`, `jti`, `htm`, `htu`, and body SHA-256 (`ath`)—never a static bearer token.

### 2.2 Enrollment Flow

1. **Token Creation**: `tenant_admin` or `platform_admin` calls `POST /api/v1/agents/enrollment-tokens` with `owner_group_id` (validated against `principal.tenant_id`), short expiry (`15m` default, max `24h`), and `max_uses` (`1` default single-use; bounded short-lived group profiles `<= 100` uses for autoscaling). Server returns `kva_enroll_<random>` once and persists only `SHA-256(token)`.
2. **Exchange (`POST /api/v1/agents/enroll`)**: Agent reads token, shreds any bootstrap token file, generates local ECDSA P-256 keypair + PKCS#10 CSR, and submits token + CSR + host identity signals over TLS 1.3.
3. **Atomic Server Provisioning**: Server resolves token hash under `app.auth_lookup = 'on'`, immediately executes `SET LOCAL app.tenant_id = '<tenant_id>'`, atomically decrements `uses_remaining` (`UPDATE ... WHERE uses_remaining > 0`), creates `agents` + resolves `Asset` (§6), signs the mTLS cert, stores `(cert_serial, cert_sha256, expires_at)` in `agent_credentials`, audits `agent.enrolled`, and returns the cert chain + initial Ed25519-signed config.

### 2.3 Rotation & Revocation

- **Rotation (`POST /api/v1/agents/rotate`)**: Triggered automatically at `<= 40%` remaining cert TTL (day 4 of 7) or when heartbeat returns `rotation_recommended: true`. Agent generates a fresh keypair + CSR and posts over the existing mTLS session. Server issues the new cert, keeps the previous `cert_sha256` valid for a `15m` overlap (`grace_until`), and retires the old cert as soon as the new cert authenticates (or grace expires). Audits `agent.credential_rotated`.
- **Revocation (`POST /api/v1/agents/{agent_id}/revoke`)**: Admin action sets `agents.status = 'revoked'`, invalidates all `agent_credentials`, audits `agent.revoked`, and inserts `cert_sha256` into Redis (`kavach:agent:revoked:<sha256>`, TTL = remaining cert lifetime) for `< 1s` enforcement across API workers (`401 AGENT_REVOKED`). Upon seeing `401 AGENT_REVOKED`, an agent wipes its local key/cert and halts uploads.

## 3. Transport, Proxy, Backoff, and Offline Spool

- **Outbound HTTPS Only & TLS 1.3**: Zero listening sockets (`net.Listen` prohibited). Go `tls.Config{MinVersion: tls.VersionTLS13}` with AEAD ciphers (`AES-GCM` / `ChaCha20-Poly1305`) and optional SPKI pinning (`server_spki_pins`, primary + backup).
- **Proxy Support**: Honors `HTTPS_PROXY` / `NO_PROXY` and explicit `proxy_url` + custom corporate `ca_bundle_path`. Standard `CONNECT` tunnels pass mTLS end-to-end. Proxy credentials stay strictly local.
- **Retry with Exponential Backoff & Jitter**: On network error, `429`, or `5xx`, wait `rand_uniform(0, min(900s, 2s * 2^attempt))`, honoring `Retry-After` headers when larger. Non-retryable `400`/`401`/`403`/`413`/`422` are never blindly retried; `409 DELTA_BASE_MISMATCH` drops queued deltas and schedules a full snapshot.
- **Offline Disk Spool**: Transactional local store (`bbolt` or SQLite WAL, `0700` dir `/var/lib/kavach-agent/spool`, `%ProgramData%\Kavach\Agent\spool`), `fsync` per commit, `100 MiB` default cap (configurable `16–512 MiB`), `7d` max age. When full, oldest `inventory_delta` entries are evicted first (setting `needs_full_snapshot = true`) while preserving the newest `inventory_snapshot`. Drains FIFO within server rate limits on reconnect.

## 4. Message Types, JSON Schemas, and Compatibility

All agent routes use `/api/v1/agents/*`, support `Content-Encoding: zstd` (preferred) or `gzip`, emit `X-API-Version: 2026-12-01` and `X-Request-ID`, and return RFC 9457 `application/problem+json` errors.

### 4.1 Schema Versioning & Compatibility Rules

Every message carries `schema_version` (`MAJOR.MINOR`, initially `"1.0"`):
- **Minor bumps (`1.0 -> 1.1`)**: Additive optional fields or new enum values only; backward and forward compatible. Receivers ignore unknown optional metadata fields (`extra="ignore"` on non-critical metadata), except agents **fail closed** if `signed_config` specifies `min_agent_version > current_version`.
- **Major bumps (`1.x -> 2.0`)**: Breaking removals/renames/type changes require a versioned route or explicit major rejection (`400 UNSUPPORTED_SCHEMA_VERSION`) following Kavach's 90/180-day deprecation policy.

### 4.2 `enroll` (`POST /api/v1/agents/enroll`)

```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "title": "AgentEnrollRequest", "type": "object", "additionalProperties": false,
  "required": ["schema_version", "enrollment_token", "csr_pem", "agent_version", "os", "identity_signals"],
  "properties": {
    "schema_version": { "type": "string", "pattern": "^1\\.[0-9]+$" },
    "enrollment_token": { "type": "string", "minLength": 20, "maxLength": 256 },
    "csr_pem": { "type": "string", "minLength": 100, "maxLength": 8192 },
    "auth_mode_preference": { "type": "string", "enum": ["mtls", "jwt_pop_fallback"], "default": "mtls" },
    "pop_public_key_jwk": { "type": ["object", "null"] },
    "agent_version": { "type": "string", "pattern": "^[0-9]+\\.[0-9]+\\.[0-9]+(-[A-Za-z0-9.]+)?$", "maxLength": 64 },
    "os": {
      "type": "object", "additionalProperties": false, "required": ["family", "name", "version", "arch"],
      "properties": {
        "family": { "type": "string", "enum": ["linux", "darwin", "windows"] },
        "name": { "type": "string", "maxLength": 80 }, "version": { "type": "string", "maxLength": 64 },
        "arch": { "type": "string", "enum": ["amd64", "arm64"] }
      }
    },
    "identity_signals": { "$ref": "#/$defs/IdentitySignals" }
  },
  "$defs": {
    "IdentitySignals": {
      "type": "object", "additionalProperties": false, "required": ["hostname", "machine_id_sha256", "boot_id"],
      "properties": {
        "hostname": { "type": "string", "minLength": 1, "maxLength": 255 },
        "fqdn": { "type": ["string", "null"], "maxLength": 255 },
        "machine_id_sha256": { "type": "string", "pattern": "^[0-9a-f]{64}$" },
        "bios_system_uuid": { "type": ["string", "null"], "maxLength": 64 },
        "boot_id": { "type": "string", "minLength": 1, "maxLength": 64 },
        "mac_addresses": { "type": "array", "maxItems": 16, "items": { "type": "string", "pattern": "^([0-9a-f]{2}:){5}[0-9a-f]{2}$" } },
        "primary_ips": { "type": "array", "maxItems": 16, "items": { "type": "string", "maxLength": 45 } },
        "cloud": {
          "type": ["object", "null"], "additionalProperties": false,
          "properties": {
            "provider": { "type": "string", "enum": ["aws", "azure", "gcp", "other"] },
            "instance_id": { "type": "string", "maxLength": 255 }, "account_or_project_id": { "type": ["string", "null"], "maxLength": 128 },
            "region": { "type": ["string", "null"], "maxLength": 64 }, "autoscaling_group": { "type": ["string", "null"], "maxLength": 160 }
          }
        }
      }
    }
  }
}
```
Response (`200 OK`) returns `agent_id`, `tenant_id`, `owner_group_id`, `asset_id`, `client_certificate_pem`, `ca_chain_pem`, `certificate_expires_at`, pinned `config_public_keys`, `rate_limits`, and `signed_config`.

### 4.3 `heartbeat` (`POST /api/v1/agents/heartbeat`)

```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "title": "AgentHeartbeatRequest", "type": "object", "additionalProperties": false,
  "required": ["schema_version", "sent_at", "agent_version", "uptime_seconds", "config_version", "last_inventory_sequence", "resource_use", "health"],
  "properties": {
    "schema_version": { "type": "string", "pattern": "^1\\.[0-9]+$" },
    "sent_at": { "type": "string", "format": "date-time" },
    "agent_version": { "type": "string", "maxLength": 64 },
    "uptime_seconds": { "type": "integer", "minimum": 0 },
    "config_version": { "type": "integer", "minimum": 1 },
    "last_inventory_sequence": { "type": "integer", "minimum": 0 },
    "last_snapshot_sha256": { "type": ["string", "null"], "pattern": "^[0-9a-f]{64}$" },
    "update_status": {
      "type": ["object", "null"], "additionalProperties": false,
      "properties": {
        "state": { "type": "string", "enum": ["idle", "downloading", "staged", "verified", "rolled_back", "failed"] },
        "target_version": { "type": ["string", "null"], "maxLength": 64 }, "last_error_code": { "type": ["string", "null"], "maxLength": 64 }
      }
    },
    "resource_use": {
      "type": "object", "additionalProperties": false,
      "required": ["cpu_percent_avg", "memory_rss_bytes", "spool_queue_depth", "spool_bytes_used"],
      "properties": {
        "cpu_percent_avg": { "type": "number", "minimum": 0.0, "maximum": 100.0 },
        "memory_rss_bytes": { "type": "integer", "minimum": 0 },
        "spool_queue_depth": { "type": "integer", "minimum": 0, "maximum": 100000 },
        "spool_bytes_used": { "type": "integer", "minimum": 0 },
        "dropped_items_count": { "type": "integer", "minimum": 0, "default": 0 },
        "last_collection_duration_ms": { "type": "integer", "minimum": 0 }
      }
    },
    "health": {
      "type": "object", "additionalProperties": false, "required": ["status"],
      "properties": {
        "status": { "type": "string", "enum": ["healthy", "degraded"] },
        "collector_errors": {
          "type": "array", "maxItems": 16,
          "items": {
            "type": "object", "additionalProperties": false, "required": ["collector", "error_code"],
            "properties": {
              "collector": { "type": "string", "enum": ["os", "packages", "listening_ports", "services", "configuration_checks"] },
              "error_code": { "type": "string", "maxLength": 64 }
            }
          }
        }
      }
    }
  }
}
```
Response (`200 OK`) returns `agent_id`, `status`, `server_time`, `rotation_recommended`, `resync_snapshot_required`, `signed_config`, and optional `signed_update_manifest`.

### 4.4 `inventory_snapshot` (`POST /api/v1/agents/inventory/snapshot`)

```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "title": "AgentInventorySnapshotRequest", "type": "object", "additionalProperties": false,
  "required": ["schema_version", "snapshot_id", "sequence", "collected_at", "identity_signals", "os", "kernel_build", "packages", "listening_ports", "services", "configuration_checks", "state_digest_sha256"],
  "properties": {
    "schema_version": { "type": "string", "pattern": "^1\\.[0-9]+$" },
    "snapshot_id": { "type": "string", "format": "uuid" },
    "sequence": { "type": "integer", "minimum": 1 },
    "collected_at": { "type": "string", "format": "date-time" },
    "identity_signals": { "$ref": "enroll-request#/$defs/IdentitySignals" },
    "os": {
      "type": "object", "additionalProperties": false, "required": ["family", "name", "version", "arch"],
      "properties": {
        "family": { "type": "string", "enum": ["linux", "darwin", "windows"] }, "name": { "type": "string", "maxLength": 80 },
        "version": { "type": "string", "maxLength": 64 }, "codename": { "type": ["string", "null"], "maxLength": 64 },
        "arch": { "type": "string", "enum": ["amd64", "arm64"] }, "cpe": { "type": ["string", "null"], "maxLength": 256 }
      }
    },
    "kernel_build": {
      "type": "object", "additionalProperties": false, "required": ["release"],
      "properties": {
        "release": { "type": "string", "maxLength": 128 }, "version": { "type": ["string", "null"], "maxLength": 256 },
        "build_number": { "type": ["string", "null"], "maxLength": 64 }, "patch_level": { "type": ["string", "null"], "maxLength": 64 }
      }
    },
    "packages": {
      "type": "array", "maxItems": 25000,
      "items": {
        "type": "object", "additionalProperties": false, "required": ["ecosystem", "name", "version", "architecture", "source"],
        "properties": {
          "ecosystem": { "type": "string", "enum": ["deb", "rpm", "apk", "snap", "flatpak", "arch", "homebrew", "pkgutil", "windows_msi", "windows_appx", "windows_update", "winget", "pypi", "npm", "go", "cargo", "maven", "nuget", "gem", "os_kernel"] },
          "name": { "type": "string", "minLength": 1, "maxLength": 255 }, "version": { "type": "string", "minLength": 1, "maxLength": 128 },
          "release": { "type": ["string", "null"], "maxLength": 64 }, "epoch": { "type": ["string", "null"], "maxLength": 16 },
          "architecture": { "type": "string", "minLength": 1, "maxLength": 32 }, "source": { "type": "string", "minLength": 1, "maxLength": 128 },
          "purl": { "type": ["string", "null"], "maxLength": 512 }
        }
      }
    },
    "listening_ports": {
      "type": "array", "maxItems": 2048,
      "items": {
        "type": "object", "additionalProperties": false, "required": ["protocol", "bind_address", "port"],
        "properties": {
          "protocol": { "type": "string", "enum": ["tcp", "tcp6", "udp", "udp6"] }, "bind_address": { "type": "string", "maxLength": 45 },
          "port": { "type": "integer", "minimum": 0, "maximum": 65535 }, "process_name": { "type": ["string", "null"], "maxLength": 128 },
          "pid": { "type": ["integer", "null"], "minimum": 0 }, "loopback_only": { "type": "boolean", "default": false }
        }
      }
    },
    "services": {
      "type": "array", "maxItems": 2048,
      "items": {
        "type": "object", "additionalProperties": false, "required": ["name", "status", "start_mode"],
        "properties": {
          "name": { "type": "string", "minLength": 1, "maxLength": 160 }, "display_name": { "type": ["string", "null"], "maxLength": 200 },
          "status": { "type": "string", "enum": ["running", "stopped", "paused", "failed", "unknown"] },
          "start_mode": { "type": "string", "enum": ["auto", "manual", "disabled", "static", "unknown"] },
          "binary_path": { "type": ["string", "null"], "maxLength": 256 }
        }
      }
    },
    "configuration_checks": {
      "type": "array", "maxItems": 1000,
      "items": {
        "type": "object", "additionalProperties": false, "required": ["check_id", "benchmark", "title", "status"],
        "properties": {
          "check_id": { "type": "string", "maxLength": 64 }, "benchmark": { "type": "string", "maxLength": 64 },
          "title": { "type": "string", "maxLength": 240 }, "status": { "type": "string", "enum": ["pass", "fail", "warn", "not_applicable", "error"] },
          "expected": { "type": ["string", "null"], "maxLength": 160 }, "observed_summary": { "type": ["string", "null"], "maxLength": 160 },
          "checked_at": { "type": ["string", "null"], "format": "date-time" }
        }
      }
    },
    "state_digest_sha256": { "type": "string", "pattern": "^[0-9a-f]{64}$" }
  }
}
```
Hosts exceeding 25,000 packages or 16 MiB decompressed upload via chunked `POST /api/v1/agents/inventory/snapshot/parts` (`snapshot_id`, `part_index`, `total_parts`).

### 4.5 `inventory_delta` (`POST /api/v1/agents/inventory/delta`)

Sent only when `new_state_digest_sha256 != base_state_digest_sha256`. Server rejects with `409 AGENT_DELTA_BASE_MISMATCH` if `base_sequence` or `base_state_digest_sha256` diverges from server state.

```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "title": "AgentInventoryDeltaRequest", "type": "object", "additionalProperties": false,
  "required": ["schema_version", "base_snapshot_id", "base_sequence", "sequence", "collected_at", "base_state_digest_sha256", "new_state_digest_sha256"],
  "properties": {
    "schema_version": { "type": "string", "pattern": "^1\\.[0-9]+$" },
    "base_snapshot_id": { "type": "string", "format": "uuid" },
    "base_sequence": { "type": "integer", "minimum": 1 }, "sequence": { "type": "integer", "minimum": 2 },
    "collected_at": { "type": "string", "format": "date-time" },
    "base_state_digest_sha256": { "type": "string", "pattern": "^[0-9a-f]{64}$" },
    "new_state_digest_sha256": { "type": "string", "pattern": "^[0-9a-f]{64}$" },
    "os": { "type": ["object", "null"] }, "kernel_build": { "type": ["object", "null"] },
    "packages": { "$ref": "#/$defs/SectionDiff" }, "listening_ports": { "$ref": "#/$defs/SectionDiff" },
    "services": { "$ref": "#/$defs/SectionDiff" }, "configuration_checks": { "$ref": "#/$defs/SectionDiff" }
  },
  "$defs": {
    "SectionDiff": {
      "type": "object", "additionalProperties": false,
      "properties": {
        "added": { "type": "array", "maxItems": 5000, "items": { "type": "object" } },
        "updated": { "type": "array", "maxItems": 5000, "items": { "type": "object" } },
        "removed": { "type": "array", "maxItems": 5000, "items": { "type": "object" } }
      }
    }
  }
}
```

### 4.6 `server_to_agent_signed_config`

Delivered in `/enroll`, `/heartbeat`, `/rotate`, and `GET /api/v1/agents/config` (with strong `ETag` + `If-None-Match` -> `304`). Signed with an **asymmetric Ed25519** server key (`kid` verified against agent-pinned public keys) over RFC 8785 (JCS) canonical JSON. Agent validates `key_id`, Ed25519 signature, matching `(agent_id, tenant_id, owner_group_id)`, `config_version >= last_applied_config_version`, and `now <= expires_at`.

```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "title": "SignedAgentConfigEnvelope", "type": "object", "additionalProperties": false,
  "required": ["schema_version", "agent_id", "tenant_id", "owner_group_id", "config_version", "issued_at", "expires_at", "algorithm", "key_id", "signature", "config"],
  "properties": {
    "schema_version": { "type": "string", "pattern": "^1\\.[0-9]+$" },
    "agent_id": { "type": "string", "format": "uuid" }, "tenant_id": { "type": "string", "format": "uuid" },
    "owner_group_id": { "type": "string", "format": "uuid" }, "config_version": { "type": "integer", "minimum": 1 },
    "issued_at": { "type": "string", "format": "date-time" }, "expires_at": { "type": "string", "format": "date-time" },
    "algorithm": { "type": "string", "enum": ["ed25519"] },
    "key_id": { "type": "string", "minLength": 4, "maxLength": 64 },
    "signature": { "type": "string", "minLength": 64, "maxLength": 256 },
    "config": {
      "type": "object", "additionalProperties": false,
      "required": ["schedule", "enabled_collectors", "resource_limits", "update_policy"],
      "properties": {
        "min_agent_version": { "type": ["string", "null"], "maxLength": 64 },
        "schedule": {
          "type": "object", "additionalProperties": false,
          "required": ["heartbeat_interval_seconds", "delta_interval_seconds", "snapshot_interval_hours", "jitter_percent"],
          "properties": {
            "heartbeat_interval_seconds": { "type": "integer", "minimum": 30, "maximum": 900 },
            "delta_interval_seconds": { "type": "integer", "minimum": 300, "maximum": 86400 },
            "snapshot_interval_hours": { "type": "integer", "minimum": 6, "maximum": 168 },
            "jitter_percent": { "type": "integer", "minimum": 0, "maximum": 30 }
          }
        },
        "enabled_collectors": {
          "type": "object", "additionalProperties": false,
          "required": ["os", "packages", "listening_ports", "services", "configuration_checks"],
          "properties": {
            "os": { "type": "boolean" }, "packages": { "type": "boolean" },
            "package_ecosystems": { "type": "array", "items": { "type": "string" } },
            "listening_ports": { "type": "boolean" }, "services": { "type": "boolean" },
            "configuration_checks": { "type": "boolean" },
            "configuration_benchmarks": { "type": "array", "items": { "type": "string", "maxLength": 64 } }
          }
        },
        "resource_limits": {
          "type": "object", "additionalProperties": false,
          "properties": {
            "max_cpu_percent": { "type": "integer", "minimum": 1, "maximum": 25, "default": 5 },
            "max_memory_mb": { "type": "integer", "minimum": 32, "maximum": 512, "default": 128 },
            "max_spool_mb": { "type": "integer", "minimum": 16, "maximum": 512, "default": 100 }
          }
        },
        "update_policy": {
          "type": "object", "additionalProperties": false,
          "properties": {
            "channel": { "type": "string", "enum": ["canary", "early", "stable", "pinned"] },
            "pinned_version": { "type": ["string", "null"], "maxLength": 64 },
            "auto_update": { "type": "boolean", "default": true }
          }
        }
      }
    }
  }
}
```

## 5. Idempotency, Limits, Compression, and Rate Limits

| Control | Rule |
| --- | --- |
| **Idempotency** | Mandatory `Idempotency-Key` (`8–128` chars `[A-Za-z0-9._:@/-]`, formatted `<agent_id>:<type>:<seq>:<sha256[:16]>`) on `enroll`, `inventory/snapshot`, `inventory/delta`. Ledger `(tenant_id, agent_id, idempotency_key)` stores `payload_sha256` (72h TTL): identical retry returns `200/202` (`replayed: true`), digest mismatch returns `409 CONFLICT`. |
| **Compression** | `Content-Encoding: zstd` (preferred) or `gzip` for uploads; `Accept-Encoding: zstd, gzip` on responses. |
| **Payload Limits** | Streaming ASGI cap **before buffering** + bounded streaming decompressor (zip-bomb defense) -> `413 REQUEST_BODY_TOO_LARGE`:<br>`enroll`/`rotate`: `32 KiB` wire/raw; `heartbeat`: `64 KiB` wire / `128 KiB` raw; `delta`: `512 KiB` wire / `4 MiB` raw; `snapshot`: `2 MiB` wire / `16 MiB` raw. |
| **Per-Agent Rate Limits** | Redis buckets `tenant:{tenant_id}:agent:{agent_id}:{scope}` (+ IP limit on `/enroll`) -> `429 RATE_LIMIT_EXCEEDED` + `Retry-After`:<br>`enroll`: `10/min/IP`; `heartbeat`: `4/min`; `rotate`: `6/hour`; `delta`: `30/hour`; `snapshot`: `6/hour` (burst `2`). |

## 6. Asset Identity Across Reinstalls, Clones, and Autoscaling

All correlation executes inside `(tenant_id, owner_group_id)` via `assets` and `asset_identifiers` (`UNIQUE (tenant_id, kind, value)`). Because VM/container golden images frequently leave duplicate `/etc/machine-id` or Windows `MachineGuid` values, **`machine_id_sha256` is never treated as a sole unique key**:

- **Steady State**: Verified mTLS `agent_id` binds 1:1 to `agents.asset_id`.
- **OS / Agent Reinstall**: Newly enrolled `agent_id_new` matching an existing asset's `cloud_instance_id` / `azure_resource_id` **or** `(bios_system_uuid + >=1 mac_address)` re-associates to that `Asset`, marks `agent_id_old` as `superseded`, preserves finding/SLA history, and logs `asset.agent_reassociated`.
- **Clone Detection**: If a new agent submits `machine_id_sha256 = X` already active on Agent A, **but** reports a differing `cloud_instance_id`, `bios_system_uuid`, `mac_addresses`, or concurrent active `boot_id`, the server **never merges**. It creates a distinct `Asset`, marks `machine_id_hash = X` non-unique, and emits an `asset.clone_detected` alert.
- **Cloud Autoscaling (Ephemeral Nodes)**: Distinct `cloud_instance_id` values create separate `ephemeral=true` assets tagged with `autoscaling_group`. On graceful shutdown (`POST /api/v1/agents/decommission`) or missed heartbeats past ephemeral TTL (`24h`), the asset transitions to `decommissioned` rather than merging new ASG nodes onto dead records.

## 7. Privacy and Data Minimization (DPDP Act 2023 & GDPR)

- **Strictly Collected**: OS/kernel metadata, package names/versions/ecosystems/architectures/sources, listening ports + executable basename, service status/binary path (**no CLI arguments**), normalized config check `pass/fail` + summary (`<= 160` chars), hashed `machine_id_sha256`/hardware/cloud IDs, and agent CPU/RAM/spool health.
- **Strictly Never Collected**: File contents, user documents, home directory listings, environment variables, shell histories, browser data, outbound connection logs/packets, logged-in user PII, keystrokes, or screenshots.
- **DPDP / GDPR Alignment**: Raw OS machine IDs are SHA-256 hashed on-device; CLI arguments and raw config snippets are stripped so embedded secrets are never transmitted; employee workstation monitoring relies on organizational cybersecurity governance (DPDP Sec. 7(i) / GDPR Art. 6(1)(f)) and revoking/decommissioning an employee device purges agent credentials while preserving immutable security audit integrity.

## 8. Update Model: Signed Updates, Staged Rollout, and Rollback

1. **Signed Releases**: Reproducible CI artifacts with TUF-style detached **Ed25519 release signatures** (separate offline/HSM key from TLS and config keys). Agent verifies manifest signature, pinned `download_url` host, exact `size_bytes` + `sha256`, binary signature, and monotonic `target_version >= min_supported_version` (blocking downgrade attacks) before modifying disk binaries.
2. **Staged Rollout**: Driven by `update_policy.channel` (`canary` 1–5% -> `early` 20% -> `stable` deterministic hash ramp -> `pinned` change-freeze).
3. **A/B Atomic Swap & Automatic Rollback**: Keeps `kavach-agent.prev` alongside active binary. Post-upgrade watchdog requires `--self-check` pass **plus** one successful mTLS `/heartbeat` within `120s`; on crash loop (`>= 2` exits) or heartbeat timeout, watchdog restores `kavach-agent.prev`, suppresses retries for that `target_version`, and reports `update_status.state = "rolled_back"`.

## 9. Failure Modes and Abuse-Case Matrix

| Scenario / Abuse Case | Mitigation |
| --- | --- |
| **Network Partition / Server `429`/`503`** | Bounded `100 MiB` disk spool with delta coalescing; `Retry-After` + full-jitter backoff (`<= 15m`); server marks `offline` after `> 5m` missed heartbeats. |
| **Stolen Enrollment Token** | Single-use (`max_uses=1`), `15m` default TTL, atomic `uses_remaining` DB decrement, IP rate limits, optional hostname/CIDR binding, audit alert + 1-click revoke. |
| **Compromised / Cloned Agent Key** | OS Keychain/TPM storage (`0600` fallback), mTLS handshake proof-of-possession, concurrent `boot_id`/IP/UUID anomaly detection, `7d` cert TTL, `< 1s` Redis blocklist on revoke. |
| **Rogue Unenrolled Agent** | TLS 1.3 mTLS rejects invalid certs before JSON parsing; `/enroll` requires valid unconsumed token hash; `FORCE RLS` prevents untrusted tenant binding. |
| **Replay Attack** | TLS 1.3 anti-wire-replay; `Idempotency-Key` + `payload_sha256` ledger (`409` on mismatch); monotonic delta `sequence` + `base_state_digest`; monotonic `config_version` + `expires_at` + Ed25519 signature. |
| **Oversized Payload / Zip Bomb** | Pre-buffer streaming `RequestBodyLimitMiddleware`, bounded streaming `zstd`/`gzip` decompression ceiling (`16 MiB` max raw), schema `maxItems` caps, per-agent rate limits -> `413`/`429`. |
| **Poisoned Inventory / Tenant Escalation** | `tenant_id`, `owner_group_id`, and `asset_id` derived solely from verified mTLS cert + DB; composite FKs + PostgreSQL `FORCE RLS` isolate tenants; multi-source finding reconciliation (`tenant_source_priorities`) prevents an endpoint from suppressing scanner-verified CVEs. |
