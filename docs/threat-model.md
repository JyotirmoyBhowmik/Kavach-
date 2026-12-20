# Kavach Platform — STRIDE Threat Model

**Document Version:** 1.0  
**Last Reviewed:** 2026-12-20  
**Scope:** Full Kavach multi-tenant vulnerability management platform (`backend/`, `frontend/`, `agent/`, `collector/`, database RLS, background scheduler, external vulnerability KB feeds, and CI/CD update pipeline), with focused deep-dives on the **Endpoint Agent Channel** and **Multi-Tenant Isolation**.

---

## 1. Architecture & Trust Boundaries

```mermaid
flowchart TB
  subgraph Untrusted["TB-1: Untrusted Public Internet"]
    Browser["Browser / SPA (React + Vite)"]
    Attacker["Unauthenticated / External Actor"]
    ExtFeeds["External KB Feeds<br/>(OSV, NVD, KEV, EPSS, Debian, Ubuntu, RHEL, Rocky, Alpine, MSRC)"]
    ExtAPIs["Third-Party SaaS APIs & Webhooks<br/>(Tenable, CrowdStrike, Defender, AWS, Jira, ServiceNow)"]
  end

  subgraph Edge["TB-2: Reverse Proxy / TLS Termination Edge"]
    Proxy["TLS / mTLS Edge Proxy<br/>(sets X-Client-Cert-SHA256 + X-Kavach-Proxy-Secret)"]
  end

  subgraph ControlPlane["TB-3: Kavach Serverless Control Plane (FastAPI)"]
    Middleware["Middleware Stack<br/>(RequestID, SecurityHeaders, Strict CORS, BodyLimit, Version, ErrorHandler)"]
    UserAPI["Tenant REST API (/api/v1/*)<br/>JWT / Scoped API Key + RBAC"]
    AgentAPI["Agent Machine API (/agent/v1/*)<br/>mTLS Fingerprint or Ed25519 PoP-JWT"]
    CollectorAPI["Collector API (/api/v1/collectors/*)<br/>HMAC + Optional mTLS"]
    WebhookAPI["Inbound Webhooks (/api/v1/webhooks/*)<br/>HMAC + Replay Window"]
    InternalAPI["Internal Scheduler (/internal/jobs/run)<br/>HMAC + Timestamp + DB Nonce"]
  end

  subgraph CustomerNet["TB-4: Customer Private Network"]
    Agent["Kavach Endpoint Agent (Go, stdlib-only)<br/>A/B Updater + Ed25519 Key Pinning"]
    Collector["Kavach Collector (Python)<br/>Nmap / Nuclei / Trivy"]
  end

  subgraph DataTier["TB-5: Data & Cache Tier"]
    PG["PostgreSQL (Neon Pooled)<br/>Role: kavach_app (NOBYPASSRLS) + FORCE RLS"]
    Redis["Redis / Upstash (TLS)<br/>Rate Limits, Revocation Blocklist, Replay Nonces"]
  end

  subgraph SupplyChain["TB-6: Build & Release Pipeline"]
    CI["CI Offline Release Signer<br/>(Ed25519 Private Key)"]
    ArtifactHost["HTTPS Artifact Hosting<br/>(Allowlisted Domains)"]
  end

  Browser -->|HTTPS + Bearer JWT / Secure HttpOnly Cookie + CSRF| Proxy
  Agent -->|HTTPS + mTLS or Ed25519 PoP-JWT| Proxy
  Collector -->|HTTPS + HMAC-SHA256 + Optional mTLS| Proxy
  ExtAPIs -->|HTTPS Signed Webhooks| Proxy
  Attacker -.->|Probes / Spoofing / Floods| Proxy
  Proxy --> Middleware
  Middleware --> UserAPI
  Middleware --> AgentAPI
  Middleware --> CollectorAPI
  Middleware --> WebhookAPI
  Middleware --> InternalAPI
  UserAPI -->|SET LOCAL app.tenant_id| PG
  AgentAPI -->|SET LOCAL app.tenant_id after auth| PG
  CollectorAPI -->|SET LOCAL app.tenant_id after auth| PG
  InternalAPI -->|System discovery -> per-tenant RLS tx| PG
  AgentAPI --> Redis
  UserAPI --> Redis
  ControlPlane -->|Allowlisted HTTPS + ETag + Byte Caps| ExtFeeds
  ControlPlane -->|AES-256-GCM Decrypted Creds + SSRF Guard| ExtAPIs
  CI -->|Ed25519 Signed Manifests & SHA-256| ArtifactHost
  Agent -->|HTTPS Allowlisted Download + Signature & Anti-Downgrade Verify| ArtifactHost
```

### Trust Boundaries
| Boundary | Description | Key Assets Protected |
| :--- | :--- | :--- |
| **TB-1 → TB-2** | Public internet to TLS/mTLS termination edge | Availability, origin confidentiality, cookie/CSRF integrity |
| **TB-2 → TB-3** | Reverse proxy to FastAPI application | `X-Client-Cert-SHA256` integrity, client IP trust (`TRUST_PROXY_HEADERS`) |
| **TB-3 ↔ TB-4** | Control plane to endpoint agents & collectors | Enrollment tokens, mTLS/PoP keys, inventory integrity, signed configs, scan scopes |
| **TB-3 ↔ TB-5** | FastAPI workers to PostgreSQL (RLS) & Redis | Cross-tenant isolation, replay nonces, revocation lists, encrypted connector secrets |
| **TB-3 → External** | Control plane to KB feeds & SaaS connectors | SSRF protection, feed integrity, encrypted credential confidentiality |
| **TB-6 → TB-4** | Release pipeline to endpoint agent auto-updater | Binary authenticity, anti-downgrade, rollback safety |

---

## 2. STRIDE Summary Matrix

| ID | Threat | STRIDE | Focus Area | Impact | Likelihood | Status | Primary Verification Test |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **TM-AGT-01** | Stolen enrollment token | S, E | Agent Channel | High | Medium | Mitigated (Hardened) | `test_endpoint_agents.py`, `test_threat_model_security.py::test_enrollment_token_reuse_expiry_and_cidr_enforcement` |
| **TM-AGT-02** | Rogue or cloned agent | S, T, R | Agent Channel | High | Medium | Mitigated (Hardened) | `test_endpoint_agents.py`, `test_threat_model_security.py::test_agent_mtls_header_spoofing_and_weak_crypto_rejected` |
| **TM-AGT-03** | Replayed or tampered inventory | T, R | Agent Channel | Medium–High | Medium | Mitigated (Hardened) | `test_endpoint_agents.py`, `test_threat_model_security.py::test_agent_pop_jwt_replay_and_inventory_tamper_rejected` |
| **TM-AGT-04** | Spoofed `X-Client-Cert-SHA256` bypassing mTLS | S, E | Agent Channel | Critical | Medium | **Fixed in Hardening Pass** | `test_threat_model_security.py::test_agent_mtls_header_spoofing_and_weak_crypto_rejected` |
| **TM-AGT-05** | Weak CSR keys / private PoP JWK / long-lived PoP-JWT | S, T | Agent Channel | High | Low–Medium | **Fixed in Hardening Pass** | `test_threat_model_security.py::test_agent_mtls_header_spoofing_and_weak_crypto_rejected` |
| **TM-TEN-01** | Cross-tenant access via API endpoint / IDOR | I, T, E | Tenant Isolation | Critical | Medium | Mitigated | `test_multi_tenancy.py`, `test_rbac_matrix.py`, `test_threat_model_security.py::test_idor_and_cross_tenant_boundaries_enforced` |
| **TM-TEN-02** | Cross-tenant escalation via global KB endpoints | E, T, D | Tenant Isolation | Critical | High | **Fixed in Hardening Pass** | `test_threat_model_security.py::test_tenant_admin_blocked_from_global_kb_mutation_routes` |
| **TM-TEN-03** | Cross-tenant leakage in background jobs / inline matching | I, T | Tenant Isolation | Critical | Low–Medium | **Fixed in Hardening Pass** | `test_scheduler.py`, `test_threat_model_security.py::test_scheduler_and_inline_matching_bind_strict_tenant_rls` |
| **TM-KB-01** | Poisoned advisory feeds (false CVEs, XXE, zip bombs, SSRF) | T, D, I | KB Ingestion | High | Medium | Mitigated (Verified) | `test_vulnerability_kb.py`, `test_security_hardening.py::test_parsers_block_xml_bombs_deep_json_and_malicious_references` |
| **TM-UPD-01** | Malicious or downgraded agent update | T, E, S | Auto-Update | Critical | Low–Medium | **Fixed in Hardening Pass** | `test_agent_updates.py`, `agent/internal/updater/updater_test.go`, `test_threat_model_security.py::test_release_channel_isolation_on_min_supported_version` |
| **TM-DOS-01** | Denial of service on ingest (bombs, floods, memory growth) | D | Availability | High | High | **Fixed in Hardening Pass** | `test_threat_model_security.py::test_agent_ingest_preauth_dos_tenant_and_memory_bounds` |
| **TM-SEC-01** | Credential leakage from connectors | I, S | Secrets | Critical | Low–Medium | Mitigated | `test_connectors.py`, `test_security_hardening.py::test_field_level_encryption_prevents_cross_tenant_replay_and_rotates_keys` |
| **TM-INS-01** | Insider abuse (admin privilege misuse, tamper audit trail) | R, E, I, T | Governance | High | Low–Medium | Mitigated (Hardened) | `test_rbac_matrix.py`, `test_threat_model_security.py::test_scoped_api_key_and_kb_privilege_separation` |
| **TM-COL-01** | Collector out-of-scope or unsigned scan job | T, E, S | Collector | High | Low–Medium | Mitigated | `test_agentless_scanning.py`, `collector/tests/` |
| **TM-WHK-01** | Webhook forgery, replay, or outbound SSRF | S, T, I | Integrations | High | Medium | Mitigated (Hardened) | `test_security_hardening.py::test_ssrf_allowlist_and_webhook_validation_blocks_all_bypass_vectors` |
| **TM-INJ-01** | SQL, CSV formula, CRLF header, HTML/URL, JSON/XML injection | T, I, D | Input/Output | High | Medium | **Fixed in Hardening Pass** | `test_security_hardening.py::test_output_encoding_neutralizes_injection_payloads`, `test_threat_model_security.py::test_agent_inventory_rejects_deep_json_bomb` |
| **TM-API-01** | Missing security headers, permissive CORS, CSRF, docs exposure | S, T, I | Web/API | Medium–High | Medium | Mitigated | `test_security_hardening.py::test_security_headers_strict_cors_and_prod_docs_disabled`, `test_cookie_csrf_verification_blocks_cross_site_and_mismatched_tokens` |
| **TM-DEP-01** | Supply-chain compromise via unpinned dependencies | T, E | Build/Ops | High | Low–Medium | **Fixed in Hardening Pass** | `collector/requirements.txt`, `backend/requirements.txt`, `frontend/package.json`, `bun audit` |

---

## 3. Deep-Dive: Endpoint Agent Channel

The agent channel (`/agent/v1/*`) accepts machine traffic from thousands of distributed endpoints running across untrusted networks. Because agents operate autonomously without a human user session, this surface receives heightened controls.

### TM-AGT-01 — Stolen Enrollment Token
- **STRIDE:** Spoofing, Elevation of Privilege
- **Attack Vector:** An attacker intercepts or extracts an enrollment token from deployment scripts, CI logs, or terminal history and attempts to enroll a rogue device into a victim tenant/group.
- **Impact:** **High** — Unauthorized agent joins the target tenant/group, pollutes asset inventory, receives tenant agent configuration, and consumes enrollment quota.
- **Likelihood:** **Medium** — Tokens are frequently distributed via MDM/Terraform/Ansible automation.
- **Mitigation:**
  - **Existing:** Tokens are hashed with SHA-256 at rest (`hash_enrollment_token` in `backend/app/core/agent_auth.py`), never stored in plaintext. Single-use or strictly bounded `max_uses` with atomic consume (`consume_enrollment_token`), short TTL (`expires_at`), instant admin revocation (`POST /api/v1/agents/enrollment-tokens/{id}/revoke`), group-scoped (`owner_group_id`), optional source CIDR restriction (`allowed_cidr` via `check_cidr_allowlist`), and human JWTs are rejected on `/agent/v1/*` (`reject_if_user_jwt_presented`).
  - **Existing:** Pre-auth per-IP rate limiting (`10 req/min`) on `POST /agent/v1/enroll`.
  - **Implemented in Hardening Pass:** `agents_admin.py` now uses `extract_client_ip(request, settings)` so audit events accurately capture client IPs behind trusted proxies; CSR weak-key checks and PoP JWK public-key-only validation apply at enrollment time (`issue_agent_mtls_certificate`, `validate_agent_pop_jwk`).
  - **Operational / Required:** Distribute enrollment tokens via secret managers (not baked into container images or public shell histories), set short TTLs, and configure `allowed_cidr` for corporate egress ranges.
- **Test:** `backend/app/tests/test_endpoint_agents.py` and `backend/app/tests/test_threat_model_security.py::test_enrollment_token_reuse_expiry_and_cidr_enforcement`.

### TM-AGT-02 — Rogue or Cloned Agent
- **STRIDE:** Spoofing, Tampering, Repudiation
- **Attack Vector:** A VM golden image or disk snapshot containing an enrolled agent's private key/cert and `machine_id` is cloned, or an attacker tries to reuse a revoked certificate or present forged hardware identity signals to impersonate an existing asset.
- **Impact:** **High** — Two machines fight over the same asset record, overwrite inventory with conflicting states, or hide true vulnerabilities on one host.
- **Likelihood:** **Medium** — Routine in auto-scaling cloud fleets when VM images are mis-baked after enrollment.
- **Mitigation:**
  - **Existing:** Each agent receives a unique X.509 mTLS certificate signed by a tenant-derived EC P-256 CA (`_derive_tenant_ca`) with a SPIFFE URI SAN (`spiffe://kavach.internal/tenants/{tid}/groups/{gid}/agents/{aid}`). Revoked fingerprints are immediately placed in a Redis blocklist (`blocklist_revoked_fingerprints` / `is_fingerprint_blocklisted` in `backend/app/services/agent_identity.py`). Identity collision detection flags cloned `machine_id_sha256` signals during enrollment (`resolve_or_create_asset_for_agent`, setting `clone_detected=True` and recording an audit event).
  - **Existing:** Rotation supports a bounded grace window (`agent_rotation_grace_minutes`) after which old certificates fail with `TOKEN_EXPIRED`.
  - **Implemented in Hardening Pass:** `verify_agent_pop_jwt_claims` strictly requires `htm`, `htu`, `jti`, `ath`, `iat`, `exp`, `sub`, `tid` and rejects `jti` replay via `AuthRateLimiter.claim_nonce`.
- **Test:** `backend/app/tests/test_endpoint_agents.py` and `backend/app/tests/test_threat_model_security.py::test_agent_mtls_header_spoofing_and_weak_crypto_rejected`.

### TM-AGT-03 — Replayed or Tampered Inventory
- **STRIDE:** Tampering, Repudiation
- **Attack Vector:** A MITM or compromised host replays an older clean inventory payload (hiding newly installed vulnerable packages), swaps payload bodies under a previously accepted `Idempotency-Key`, or alters a PoP-JWT-authenticated request body in transit.
- **Impact:** **Medium–High** — False negatives in vulnerability matching; security dashboards report an endpoint as patched when vulnerable packages remain.
- **Likelihood:** **Medium** — Possible on compromised networks or misconfigured proxies.
- **Mitigation:**
  - **Existing:** Mandatory `Idempotency-Key` header (`validate_agent_idempotency_key`); server stores SHA-256 of the raw body per `(tenant_id, agent_id, idempotency_key)` and returns HTTP `409 Conflict` if a reused key carries a different digest (`backend/app/services/agent_inventory_service.py`). Delta snapshots validate `base_state_digest_sha256` and flag `resync_snapshot_required` on divergence. PoP-JWT verifies `ath` (SHA-256 of uncompressed body) using constant-time `hmac.compare_digest`.
  - **Implemented in Hardening Pass:** PoP-JWT now enforces strict lifetime (`exp - iat <= 300s`, clock skew `<= 60s`), mandatory `htm`/`htu` binding, and single-use `jti` replay rejection (`claim_nonce` in `backend/app/core/rate_limit.py`). `parse_inventory_payload` now calls `validate_json_depth(parsed, max_depth=16, max_nodes=100_000)` to stop structural bombs before Pydantic validation.
- **Test:** `backend/app/tests/test_endpoint_agents.py` and `backend/app/tests/test_threat_model_security.py::test_agent_pop_jwt_replay_and_inventory_tamper_rejected`.

### TM-AGT-04 — Spoofed `X-Client-Cert-SHA256` Header Bypassing mTLS
- **STRIDE:** Spoofing, Elevation of Privilege
- **Attack Vector:** An attacker who learns an agent's certificate SHA-256 fingerprint (from logs or monitoring) sends HTTP requests directly to the FastAPI origin with a forged `X-Client-Cert-SHA256` header, bypassing edge mTLS termination.
- **Impact:** **Critical** — Complete agent impersonation without possessing the private key.
- **Likelihood:** **Medium** (previously **High** when backend was reachable outside the proxy).
- **Mitigation:**
  - **Existing (Collector only):** `CollectorService._verify_optional_mtls` verified `X-Kavach-Proxy-Secret` against `TRUSTED_MTLS_PROXY_SECRET`.
  - **Implemented in Hardening Pass (Agent parity):** All six authenticated `/agent/v1/*` routes (`rotate`, `heartbeat`, `inventory`, `inventory/delta`, `config`, `update-manifest`) in `backend/app/api/agents.py` now accept `X-Kavach-Proxy-Secret` and pass it to `AgentService.authenticate_agent_request` and `preflight_mtls_auth`. When `TRUSTED_MTLS_PROXY_SECRET` is configured — or whenever `APP_ENV=production` — missing or mismatched secrets fail closed with HTTP `403` using constant-time `hmac.compare_digest`. The proxy secret header is intentionally omitted from browser CORS `allow_headers`.
  - **Operational / Required:** Always set `TRUSTED_MTLS_PROXY_SECRET` in production and restrict origin network ingress to the TLS/mTLS proxy.
- **Test:** `backend/app/tests/test_threat_model_security.py::test_agent_mtls_header_spoofing_and_weak_crypto_rejected`.

### TM-AGT-05 — Weak CSR Keys, Private-Key JWK Upload, or Long-Lived PoP-JWTs
- **STRIDE:** Spoofing, Tampering
- **Attack Vector:** An agent or attacker submits a weak RSA-1024 / unsupported CSR during enrollment or rotation, supplies a JWK containing a private key component (`"d"`), or mints a PoP-JWT valid for days without `htm`/`htu` method/path binding.
- **Impact:** **High** — Weak cryptography enables key forgery; missing `htm`/`htu` enables cross-endpoint token forwarding.
- **Likelihood:** **Low–Medium**.
- **Mitigation:**
  - **Implemented in Hardening Pass:** `issue_agent_mtls_certificate` (`backend/app/core/agent_auth.py`) enforces minimum key strength: RSA `>= 2048` bits, EC curves in `{SECP256R1, SECP384R1, SECP521R1}`, or `Ed25519` (rejects DSA and weak keys with HTTP `422`). `validate_agent_pop_jwk` restricts PoP JWKs strictly to public `OKP`/`Ed25519` keys with a 32-byte `x` coordinate and rejects any private parameter (`d`, `p`, `q`, `dp`, `dq`, `qi`, `oth`, `k`). `verify_agent_pop_jwt_claims` enforces `iat`/`exp` max TTL (`300s`), `60s` clock leeway, `jti` length `16–128`, and exact `htm`/`htu` matching.
- **Test:** `backend/app/tests/test_threat_model_security.py::test_agent_mtls_header_spoofing_and_weak_crypto_rejected`.

---

## 4. Deep-Dive: Multi-Tenant Isolation

### TM-TEN-01 — Cross-Tenant Access via Any API Endpoint (IDOR / BOLA)
- **STRIDE:** Information Disclosure, Tampering, Elevation of Privilege
- **Attack Vector:** An authenticated user or scoped API key in Tenant A guesses or enumerates UUIDs belonging to Tenant B across `/api/v1/{assets,findings,assessments,connectors,collectors,agents,scans,reports,integrations,identity,sessions,iam}`.
- **Impact:** **Critical** — Unauthorized disclosure of vulnerability posture, host inventory, scan outputs, or destructive actions on another customer's tenant.
- **Likelihood:** **Medium** — Primary risk class in every multi-tenant SaaS platform.
- **Mitigation:**
  - **Existing:** Defense-in-depth across three layers:
    1. **PostgreSQL Row-Level Security (RLS):** Every tenant-owned table enforces `FORCE ROW LEVEL SECURITY` using the non-owner `kavach_app` role (`NOBYPASSRLS`). `get_tenant_db_session` (`backend/app/core/database.py`) executes `set_config('app.tenant_id', :tenant_id, true)` transaction-locally (PgBouncer-safe).
    2. **Repository Scoping:** Queries explicitly filter by `tenant_id = principal.tenant_id` (and `owner_group_id` for non-tenant-wide roles).
    3. **Object Access & Denial Auditing:** `enforce_object_access_with_audit` (`backend/app/core/security.py`) denies cross-tenant/cross-group IDOR attempts and writes `cross_tenant_idor` / `cross_group_idor` audit records.
  - **Existing:** Scoped API keys cannot bypass `require_role` to reach admin endpoints even if minted by a `tenant_admin` (`backend/app/core/security.py`).
- **Test:** `backend/app/tests/test_multi_tenancy.py`, `backend/app/tests/test_rbac_matrix.py`, `backend/app/tests/test_security_hardening.py::test_scoped_api_key_cannot_escalate_to_require_role_or_write_endpoints`, `backend/app/tests/test_threat_model_security.py::test_idor_and_cross_tenant_boundaries_enforced`.

### TM-TEN-02 — Cross-Tenant Privilege Escalation via Global Knowledge Base Endpoints
- **STRIDE:** Elevation of Privilege, Tampering, Denial of Service
- **Attack Vector:** A `tenant_admin` calls `PUT /api/v1/kb/config`, `POST /api/v1/kb/sync`, or `POST /api/v1/kb/alerts/{alert_id}/acknowledge` — all backed by `get_platform_db_session` (`bypass_rls=True`) — to disable feeds or prune ecosystems used by other tenants, trigger sync floods, or silence global feed alerts.
- **Impact:** **Critical** — One tenant can blind vulnerability detection across every other tenant on the platform.
- **Likelihood:** **High** (previously exploitable by any `tenant_admin`).
- **Mitigation:**
  - **Implemented in Hardening Pass:** In `backend/app/api/knowledge_base.py`, `PUT /api/v1/kb/config`, `POST /api/v1/kb/sync`, and `POST /api/v1/kb/alerts/{alert_id}/acknowledge` are now strictly restricted to `Role.PLATFORM_ADMIN`. Tenants manage only their own pinned ecosystems/distros via `GET/PUT /api/v1/kb/tenant-config` (bound to `get_tenant_db_session` and `principal.tenant_id`). Added `Path(..., min_length=1, max_length=128)` bounds on `advisory_id` and switched client IP extraction to `extract_client_ip(request, settings)`.
- **Test:** `backend/app/tests/test_threat_model_security.py::test_tenant_admin_blocked_from_global_kb_mutation_routes`.

### TM-TEN-03 — Cross-Tenant Leakage in Background Jobs & Inline Matching
- **STRIDE:** Information Disclosure, Tampering
- **Attack Vector:** During multi-tenant scheduler ticks (`/internal/jobs/run`) or inline post-ingest vulnerability matching, a database session retains `bypass_rls=on` or `auth_lookup=on` or carries a previous tenant's `app.tenant_id` GUC into the next tenant's transaction.
- **Impact:** **Critical** — Cross-tenant findings, webhooks, or remediation notifications could leak across tenant boundaries.
- **Likelihood:** **Low–Medium** (classic PgBouncer pooled-session hazard).
- **Mitigation:**
  - **Existing:** `SchedulerService` (`backend/app/services/scheduler_service.py`) uses `set_config(..., is_local=true)` so GUCs reset automatically on every `COMMIT`/`ROLLBACK`. Cross-tenant discovery runs inside short read-only `open_system_session()` blocks, and every mutation (reaper, connector sync step, matching slice, remediation sweep, webhook retry sweep) executes in a fresh `open_tenant_session(tenant_id)` with `bypass_rls=False, auth_lookup=False` and per-connector PostgreSQL transaction advisory locks.
  - **Implemented in Hardening Pass:** Fixed `_run_inline_inventory_matching` in `backend/app/api/agents.py` to set `auth_lookup=False` (previously `auth_lookup=True`) when entering the nested tenant matching transaction, ensuring strict tenant RLS enforcement during matching.
- **Test:** `backend/app/tests/test_scheduler.py`, `backend/app/tests/test_threat_model_security.py::test_scheduler_and_inline_matching_bind_strict_tenant_rls`.

---

## 5. Platform-Wide Threat Coverage

### TM-KB-01 — Poisoned Advisory Feeds
- **STRIDE:** Tampering, Denial of Service, Information Disclosure
- **Attack Vector:** A compromised upstream feed or DNS hijack injects XXE / Billion Laughs XML, gzip/bz2/zip bombs, path-traversal ZIP entries, `javascript:` reference URLs, SSRF redirect targets, malformed records, or poisoned severity scores.
- **Impact:** **High** — Worker OOM/CPU exhaustion, SSRF into internal metadata services, XSS via advisory links, or mass false positives/negatives.
- **Likelihood:** **Medium**.
- **Mitigation:**
  - **Existing:** `backend/app/services/kb/http_client.py` enforces HTTPS-only URLs, strict per-source domain allowlists, no embedded credentials, max 3 allowlisted redirects, response byte caps, ETag/Last-Modified conditional fetches, and rate-limit backoff. `backend/app/services/kb/types.py` provides `safe_xml_fromstring` (rejects `DOCTYPE`/`ENTITY` and uses `defusedxml`), `safe_decompress_gzip`, `safe_decompress_bz2`, `safe_iter_zip_entries` (entry-count, path-traversal, and total uncompressed byte caps), `sanitize_http_urls` (blocks `javascript:`/`data:` schemes), and canonical SHA-256 provenance hashing (`NormalizedProvenance.payload_sha256`).
  - **Operational / Required:** Monitor `kb_sync_alerts` for sudden feed anomalies or repeated parse/malformed spikes; prefer distro advisories over upstream ranges (already enforced by matching engine).
- **Test:** `backend/app/tests/test_vulnerability_kb.py`, `backend/app/tests/test_kb_parsers_unittest.py`, `backend/app/tests/test_security_hardening.py::test_parsers_block_xml_bombs_deep_json_and_malicious_references`.

### TM-UPD-01 — Malicious or Downgraded Agent Update
- **STRIDE:** Tampering, Elevation of Privilege, Spoofing
- **Attack Vector:** An attacker compromises the API database, CDN, or MITMs the update poll to push a trojanized binary, a downgraded vulnerable version, a non-HTTPS URL, an archive containing path-traversal symlinks, or forces an unapproved `canary` build onto `stable` production agents by raising `min_supported_version`.
- **Impact:** **Critical** — Remote code execution across the entire endpoint fleet.
- **Likelihood:** **Low–Medium**.
- **Mitigation:**
  - **Existing:** Ed25519 manifest and per-artifact signing (`backend/app/core/agent_release_signing.py`). On the endpoint side, `agent/internal/updater/manifest.go` verifies signatures against pinned public keys, rejects expired/future manifests, rejects downgrades (`CompareSemver(target, current) <= 0`), suppresses previously rolled-back versions, enforces HTTPS + `allowed_download_hosts` allowlist, caps artifact size (`128 MiB`), verifies SHA-256, extracts safely, runs `--self-check`, performs atomic A/B swap, and automatically rolls back to `.prev` on startup crash/timeout (`updater.go`).
  - **Implemented in Hardening Pass:** Tightened `AgentReleaseService.poll_update_manifest` (`backend/app/services/agent_release_service.py`) so `update_required` (`min_supported_version`) **never** forces a `canary` or non-allowed-channel release onto a `stable` or `early` agent (pinned agents may still be upgraded to a `stable` release when required by the minimum supported version floor).
  - **Operational / Required:** Keep the Ed25519 release signing private key offline in CI HSM/OIDC-gated secret storage; never store signing private keys on API servers in production.
- **Test:** `backend/app/tests/test_agent_updates.py`, `agent/internal/updater/updater_test.go`, `backend/app/tests/test_threat_model_security.py::test_release_channel_isolation_on_min_supported_version`.

### TM-DOS-01 — Denial of Service on Ingest
- **STRIDE:** Denial of Service
- **Attack Vector:** Unauthenticated or compromised agents/tenants flood `/agent/v1/*`, `/api/v1/webhooks/*`, or upload endpoints with chunked oversized bodies, gzip/zstd decompression bombs, deeply nested JSON, or unique source IPs designed to exhaust Redis-fallback memory buckets.
- **Impact:** **High** — Serverless function OOM, exhausted DB connections, noisy-neighbor starvation across tenants.
- **Likelihood:** **High**.
- **Mitigation:**
  - **Existing:** `RequestBodyLimitMiddleware` (`backend/app/core/middleware.py`) is pure ASGI and enforces byte ceilings *before* buffering (handles both `Content-Length` and chunked streams) with strict per-route limits (`16 KB` internal jobs, `32 KB` enroll/rotate, `64 KB` heartbeat, `512 KB` delta, `2 MB` full inventory). `decompress_agent_payload` enforces bounded streaming decompression for gzip/zstd.
  - **Implemented in Hardening Pass:**
    1. Added pre-auth `rate_limit_ip` dependencies on **all** `/agent/v1/*` routes (`rotate`, `heartbeat`, `inventory`, `inventory/delta`, `config`, `update-manifest` alongside `enroll`).
    2. Added pre-decompression authentication guards on `/agent/v1/*`: invalid/user Bearer JWTs and missing credentials are rejected before decompression, and mTLS requests execute `AgentService.preflight_mtls_auth` (proxy secret + revocation check + cert lookup + rate limits) **before** decompressing up to 16 MB.
    3. Added **aggregate per-tenant** agent rate limiting (`tenant:{tenant_id}:agent_tenant:{scope}`) alongside per-agent (`agent:{agent.id}:{scope}`) rate limiting so one compromised tenant cannot starve others.
    4. Bounded `AuthRateLimiter._memory_buckets` (`10,000` keys) and `_memory_nonces` (`20,000` keys) in `backend/app/core/rate_limit.py` with expired-entry eviction to prevent memory exhaustion during Redis outages.
    5. Added JSON depth/node bomb guard (`validate_json_depth`) in `parse_inventory_payload`.
- **Test:** `backend/app/tests/test_security_hardening.py::test_request_body_limit_middleware_blocks_oversized_content_length_and_stream`, `test_rate_limit_isolates_tenants_and_ignores_spoofed_xff`, `backend/app/tests/test_threat_model_security.py::test_agent_ingest_preauth_dos_tenant_and_memory_bounds`.

### TM-SEC-01 — Credential Leakage from Connectors
- **STRIDE:** Information Disclosure, Spoofing
- **Attack Vector:** Connector API keys (Tenable, CrowdStrike, Microsoft Defender, AWS, Jira/ServiceNow) are exposed via API GET responses, logs, audit events, database backups, or cross-tenant ciphertext replay.
- **Impact:** **Critical** — Lateral compromise into customer cloud/EDR/scanner accounts.
- **Likelihood:** **Low–Medium**.
- **Mitigation:**
  - **Existing:** AES-256-GCM envelope encryption with versioned `kid` key rotation (`CredentialEncryptionService` in `backend/app/core/encryption.py`) and tenant-bound AAD (`kavach:connector-creds:v1:{tenant_id}`) so ciphertext copied from Tenant A cannot decrypt under Tenant B. Connector credentials are write-only on API schemas (`ConnectorResponse` never returns secrets). Audit payloads and logs pass through `redact_sensitive_dict`. Config export templates strip credentials strictly. Production validator requires `ENCRYPTION_KEY >= 32` characters.
  - **Operational / Required:** Provision dedicated read-only API users in third-party systems; rotate `ENCRYPTION_KEY` periodically via `ENCRYPTION_PREVIOUS_KEYS` + `POST /api/v1/connectors/rotate-keys`.
- **Test:** `backend/app/tests/test_connectors.py`, `backend/app/tests/test_security_hardening.py::test_field_level_encryption_prevents_cross_tenant_replay_and_rotates_keys`.

### TM-INS-01 — Insider Abuse
- **STRIDE:** Repudiation, Elevation of Privilege, Information Disclosure, Tampering
- **Attack Vector:** A malicious or compromised tenant employee/admin disables security controls, exports sensitive reports quietly, approves unauthorized scan targets, abuses a read-only API key to modify policy, or alters global KB config across tenants.
- **Impact:** **High** — Undetected exfiltration, unauthorized scanning, or degraded security posture.
- **Likelihood:** **Low–Medium**.
- **Mitigation:**
  - **Existing:** Fine-grained RBAC (`PLATFORM_ADMIN`, `TENANT_ADMIN`, `ANALYST`, `REMEDIATOR`, `AUDITOR`). Scoped API keys cannot escalate to `require_role` admin routes. Every connector mutation, enrollment token issuance/revocation, report export (with content hash), agent revocation, release halt, exception approval, and access denial writes an append-oriented tenant-scoped audit event (`AuditRepository.create_event`) with actor, timestamp, request ID, and client IP. Scan scopes require explicit `tenant_admin` authorization statement and kill switch support.
  - **Implemented in Hardening Pass:** `tenant_admin` can no longer mutate global KB settings, trigger platform-wide KB syncs, or acknowledge platform-wide KB alerts (restricted to `PLATFORM_ADMIN` in `backend/app/api/knowledge_base.py`). Client IP audit logging now uses `extract_client_ip` in `agents_admin.py`, `knowledge_base.py`, `webhooks.py`, and `connectors.py`.
  - **Operational / Required:** Export audit logs to an immutable external SIEM with retention alerts on mass exports, repeated `cross_tenant_idor` denials, and admin role changes.
- **Test:** `backend/app/tests/test_rbac_matrix.py`, `backend/app/tests/test_security_hardening.py::test_scoped_api_key_cannot_escalate_to_require_role_or_write_endpoints`, `backend/app/tests/test_threat_model_security.py::test_tenant_admin_blocked_from_global_kb_mutation_routes`.

### TM-COL-01 — Collector Out-of-Scope or Unsigned Scan Job
- **STRIDE:** Tampering, Elevation of Privilege, Spoofing
- **Attack Vector:** A tampered control-plane response or rogue queue item instructs the Kavach Collector to scan unauthorized public IP ranges or execute intrusive exploit templates.
- **Impact:** **High** — Unauthorized scanning, legal exposure, service disruption.
- **Likelihood:** **Low–Medium**.
- **Mitigation:**
  - **Existing:** Scan scopes require `tenant_admin` approval with authorization statement, allowlist/deny-list enforcement (public ranges blocked by default), scan windows, rate limits, global kill switch, and server-signed job verification (`collector/` refuses unsigned or out-of-scope jobs). Collector mTLS requires `TRUSTED_MTLS_PROXY_SECRET`.
- **Test:** `backend/app/tests/test_agentless_scanning.py`, `backend/app/tests/test_security_hardening.py::test_collector_mtls_requires_trusted_proxy_secret_when_configured`, `collector/tests/`.

### TM-WHK-01 — Webhook Forgery, Replay, or Outbound SSRF
- **STRIDE:** Spoofing, Tampering, Information Disclosure
- **Attack Vector:** External caller sends unsigned/replayed inbound webhooks to inject fake findings or close tickets; or an admin configures an outbound webhook/connector URL targeting `169.254.169.254`, RFC1918, CGNAT, or IPv6-mapped loopback.
- **Impact:** **High** — Corrupted finding state or cloud metadata theft via SSRF.
- **Likelihood:** **Medium**.
- **Mitigation:**
  - **Existing:** Inbound webhooks require HMAC-SHA256 verification and `±300s` replay window plus per-IP rate limiting (`120 req/min`). Outbound connector and webhook URLs pass fail-closed DNS + HTTPS + port + private/CGNAT/metadata/IPv6-mapped blocking (`validate_outbound_url`, `validate_webhook_target_url`).
  - **Implemented in Hardening Pass:** `backend/app/api/webhooks.py` now uses `extract_client_ip(request, settings)` for audit logging.
- **Test:** `backend/app/tests/test_security_hardening.py::test_ssrf_allowlist_and_webhook_validation_blocks_all_bypass_vectors`, `test_internal_job_secret_str_verification_and_replay_rejection`.

### TM-INJ-01 — Injection Attacks (SQL, CSV Formula, CRLF, HTML/URL, JSON/XML Bombs)
- **STRIDE:** Tampering, Information Disclosure, Denial of Service
- **Attack Vector:** Malicious package names, filenames, advisory references, `X-Request-ID` headers, or deeply nested JSON/XML payloads attempt SQL injection, log/header injection, spreadsheet formula execution, or parser DoS.
- **Impact:** **High**.
- **Likelihood:** **Medium**.
- **Mitigation:**
  - **Existing:** SQLAlchemy 2.0 parameterized queries throughout (no string-interpolated SQL; `set_config` uses bound parameters). `backend/app/core/encoding.py` provides `sanitize_csv_cell`, `sanitize_download_filename`, `build_content_disposition`, `sanitize_reference_url`, `encode_html_text`, `validate_json_depth`, and `validate_xml_limits`. `sanitize_request_id` restricts `X-Request-ID` to `^[A-Za-z0-9_-]{1,64}$`.
  - **Implemented in Hardening Pass:** Added `validate_json_depth(parsed, max_depth=16, max_nodes=100_000)` to `parse_inventory_payload` in `backend/app/services/agent_inventory_service.py` and `Path(..., min_length=1, max_length=128)` to `get_kb_advisory_detail`.
- **Test:** `backend/app/tests/test_security_hardening.py::test_output_encoding_neutralizes_injection_payloads`, `test_parsers_block_xml_bombs_deep_json_and_malicious_references`, `test_threat_model_security.py::test_agent_inventory_rejects_deep_json_bomb`.

### TM-API-01 — Security Headers, Strict CORS, CSRF & Docs Exposure
- **STRIDE:** Spoofing, Tampering, Information Disclosure
- **Attack Vector:** Cross-site request forgery against cookie-based token refresh, clickjacking, MIME sniffing, wildcard CORS credential leaks, or production API schema enumeration.
- **Impact:** **Medium–High**.
- **Likelihood:** **Medium**.
- **Mitigation:**
  - **Existing:** `SecurityHeadersMiddleware` sets HSTS (`max-age=63072000; includeSubDomains; preload`), `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: strict-origin-when-cross-origin`, `Permissions-Policy`, COOP (`same-origin`), CORP (`same-site`), `X-Permitted-Cross-Domain-Policies: none`, `X-DNS-Prefetch-Control: off`, strict CSP (`default-src 'none'; frame-ancestors 'none'`), and `Cache-Control: no-store` on `/api/`, `/internal/`, and `/agent/`. `parse_and_validate_cors_origins` forbids `*` wildcards and requires explicit HTTPS origins in production. Double-submit CSRF + Origin/Referer validation protects refresh cookies. `/docs`, `/redoc`, and `/openapi.json` are disabled by default in production.
- **Test:** `backend/app/tests/test_security_hardening.py::test_security_headers_strict_cors_and_prod_docs_disabled`, `test_cookie_csrf_verification_blocks_cross_site_and_mismatched_tokens`.

### TM-DEP-01 — Supply-Chain Compromise via Unpinned Dependencies
- **STRIDE:** Tampering, Elevation of Privilege
- **Attack Vector:** Floating version ranges pull a compromised or incompatible transitive release during builds.
- **Impact:** **High**.
- **Likelihood:** **Low–Medium**.
- **Mitigation:**
  - **Existing:** `backend/requirements.txt`, `backend/pyproject.toml`, and `frontend/package.json` use exact version pins; `agent/go.mod` has **zero external dependencies** (Go `1.24` stdlib only); `bun.lock` locks JS dependency resolution (`bun audit` reports 0 vulnerabilities across 303 packages).
  - **Implemented in Hardening Pass:** Pinned `collector/requirements.txt` from `httpx>=0.27.2,<1.0.0` to exact `httpx==0.28.1` (matching `backend/requirements.txt`).
- **Test:** CI lockfile/audit checks (`bun audit`, exact pin audit across `requirements.txt` / `frontend/package.json`).

---

## 6. Hardening Checklist & Residual Operational Actions

| Control | Status | Reference |
| :--- | :--- | :--- |
| OWASP Security Headers (HSTS, CSP, COOP, CORP, `no-store`, `nosniff`, `DENY`) | Enforced | `backend/app/core/middleware.py` |
| Strict CORS (no wildcards, explicit HTTPS origins in prod, allowlisted headers) | Enforced | `backend/app/core/config.py`, `backend/app/main.py` |
| Dual rate limiting (per-tenant + per-IP) on tenant APIs | Enforced | `backend/app/core/rate_limit.py` |
| Agent rate limiting (pre-auth per-IP + per-agent + aggregate per-tenant) | Enforced (Added) | `backend/app/api/agents.py`, `backend/app/services/agent_service.py` |
| Bounded memory fallback buckets & PoP-JWT `jti` replay cache | Enforced (Added) | `backend/app/core/rate_limit.py`, `backend/app/core/agent_auth.py` |
| Trusted mTLS proxy secret required on `/agent/v1/*` and collectors | Enforced (Added) | `backend/app/api/agents.py`, `backend/app/services/agent_service.py` |
| Dependency pinning (`backend/`, `collector/`, `frontend/`, zero-dep `agent/`) | Enforced (Added) | `collector/requirements.txt`, `backend/requirements.txt`, `frontend/package.json`, `agent/go.mod` |

### Residual Operational Requirements
1. Configure `TRUSTED_MTLS_PROXY_SECRET` (>=32 random bytes) at both the edge proxy and FastAPI runtime whenever mTLS client certificate headers are used.
2. Run the application database connection strictly as the non-owner `kavach_app` (`NOBYPASSRLS`) role; reserve `MIGRATION_DATABASE_URL` for CI migrations only.
3. Keep `AGENT_RELEASE_SIGNING_PRIVATE_KEY` offline in CI secret storage/HSM and populate only `AGENT_RELEASE_SIGNING_PUBLIC_KEYS` on API servers.
4. Execute full FastAPI/PostgreSQL pytest suites (`test_threat_model_security.py`, `test_security_hardening.py`, `test_multi_tenancy.py`, `test_endpoint_agents.py`, `test_agent_updates.py`) against a real Postgres instance with RLS enabled in CI before every production release.
5. Note on root `package.json`: retained compatible semver ranges for the workspace Vite runtime while keeping `bun.lock` committed and audited (0 known vulnerabilities); `frontend/package.json` uses exact pins.
