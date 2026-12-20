# Kavach — OWASP ASVS 4.0.3 Level 2 Self-Assessment

**Assessment Date:** 2026-12-20  
**Standard:** OWASP Application Security Verification Standard (ASVS) v4.0.3, Level 2 (Standard)  
**Scope:** `backend/` (FastAPI control plane, PostgreSQL RLS, Redis), `frontend/` (React + Vite SPA, Vercel/Nginx), `agent/` (Go endpoint agent), `collector/` (Python agentless scanner collector), and CI/CD release pipeline.  
**Reviewer Note:** Independent penetration testers should treat this document as the baseline self-assessment and independently verify all **Pass** and **Remediated** items.

---

## Summary Scorecard

| ASVS Chapter | Pass | Remediated in This Pass | Partial / Manual Follow-Up | N/A |
|---|---:|---:|---:|---:|
| V1 — Architecture, Design & Threat Modeling | 5 | 0 | 0 | 0 |
| V2 — Authentication | 9 | 0 | 1 | 0 |
| V3 — Session Management | 6 | 1 | 0 | 0 |
| V4 — Access Control | 7 | 0 | 0 | 0 |
| V5 — Validation, Sanitization & Encoding | 6 | 0 | 0 | 0 |
| V6 — Stored Cryptography | 5 | 0 | 0 | 0 |
| V7 — Error Handling & Logging | 4 | 1 | 0 | 0 |
| V8 — Data Protection | 4 | 0 | 0 | 0 |
| V9 — Communication | 3 | 0 | 0 | 0 |
| V10 — Malicious Code | 2 | 1 | 0 | 0 |
| V11 — Business Logic | 3 | 0 | 0 | 0 |
| V12 — Files & Resources | 4 | 0 | 0 | 0 |
| V13 — API & Web Service | 5 | 0 | 0 | 0 |
| V14 — Configuration & Build Security | 2 | 5 | 1 | 0 |
| **Total** | **65** | **8** | **2** | **0** |

---

## Detailed Verification Matrix

### V1 — Architecture, Design & Threat Modeling

| ID | Requirement Summary | Status | Evidence / Notes |
|---|---|---|---|
| V1.1.2 | Threat modeling performed for every major change / high-risk component | **Pass** | STRIDE threat model covers full platform, agent channel, and tenant isolation (`docs/threat-model.md`). |
| V1.2.1 | Unique/least-privilege OS accounts for all services | **Pass** | Non-root `kavach` (UID 10001) in `backend/Dockerfile`, `collector` (UID 10001) in `collector/Dockerfile`, `nginx-unprivileged` in `frontend/Dockerfile`. |
| V1.2.2 | Communications between components authenticated | **Pass** | Agent mTLS/Ed25519 PoP-JWT, collector HMAC+optional mTLS, internal scheduler HMAC+nonce, TLS DB/Redis. |
| V1.4.1 | Trusted server-side enforcement of access control | **Pass** | RBAC + PostgreSQL `FORCE ROW LEVEL SECURITY` (`kavach_app` role has `NOBYPASSRLS`) + composite `(tenant_id, id)` FKs. |
| V1.14.2 | Build/release pipeline separates signing keys and validates artifacts | **Pass** | Keyless Cosign image signing + SBOM generation (`.github/workflows/sbom-and-sign.yml`, `agent-release.yml`) and offline Ed25519 agent release manifests. |

### V2 — Authentication

| ID | Requirement Summary | Status | Evidence / Notes |
|---|---|---|---|
| V2.1.1 | Password length & strength controls | **Pass** | Enforced on invite accept & password change schemas (`backend/app/schemas/auth.py`). |
| V2.1.7 | Check submitted passwords against breached password corpus (HIBP k-anonymity) | **Partial / Manual Follow-Up** | Recommended post-pentest enhancement: add optional k-anonymity breached-password lookup or tenant SSO-only policy (`AUTH_PROVIDER=oidc`). |
| V2.2.1 | Anti-automation / lockout on authentication endpoints | **Pass** | Per-IP/account rate limits (`rate_limit_auth`) + account lockout after repeated failures (`backend/app/services/auth_service.py`). |
| V2.2.2 | Constant-time response for non-existent accounts | **Pass** | `_DUMMY_ARGON2_HASH` in `backend/app/core/crypto.py` mitigates username enumeration timing side channels. |
| V2.4.1 | Passwords stored using Argon2id with strong parameters | **Pass** | `PasswordHasher(time_cost=3, memory_cost=65536, parallelism=2, hash_len=32, salt_len=16)` in `backend/app/core/crypto.py`. |
| V2.5.1 | System-generated recovery codes hashed & single-use | **Pass** | Keyed HMAC-SHA256 via `hash_recovery_code()` in `backend/app/core/crypto.py`; single-use DB records. |
| V2.7.1 | Multi-factor authentication (TOTP) supported & encrypted at rest | **Pass** | `pyotp` TOTP with Fernet-encrypted secret (`encrypt_totp_secret`) and recovery codes (`backend/app/core/crypto.py`). |
| V2.8.1 | Time-based OTP verification enforces strict digit/window checks | **Pass** | `verify_totp_code()` checks 6 ASCII digits and `valid_window=1`. |
| V2.9.2 | OIDC PKCE (`S256`) verified with constant-time compare | **Pass** | `verify_pkce_s256()` uses `hmac.compare_digest` (`backend/app/core/crypto.py`); RS256/ES256 pinned in `oidc_pkce_service.py`. |
| V2.10.4 | Service credentials / API keys hashed & shown once | **Pass** | Prefixed API keys (`kvc_...`) SHA-256 hashed at rest with scopes, expiry, and revocation (`backend/app/core/security.py`). |

### V3 — Session Management

| ID | Requirement Summary | Status | Evidence / Notes |
|---|---|---|---|
| V3.2.1 | High-entropy CSPRNG session/refresh tokens | **Pass** | `secrets.token_urlsafe(48)` hashed with SHA-256 at rest (`backend/app/core/crypto.py`). |
| V3.3.1 | Logout & password change revoke refresh tokens / sessions | **Pass** | Rotating refresh families with reuse detection and revocation endpoint (`backend/app/api/auth.py`). |
| V3.4.1 | Cookies set `Secure` in production | **Pass** | `validate_production_env()` refuses `REFRESH_COOKIE_SECURE=false` in production (`backend/app/core/config.py`). |
| V3.4.2 | Refresh cookies set `HttpOnly` | **Pass** | `httponly=True` on refresh cookie (`backend/app/api/auth.py`). |
| V3.4.3 | Cookies set `SameSite` attribute & CSRF defense | **Pass** | `SameSite=lax`/`strict` enforced in production + Origin/Referer + double-submit `X-CSRF-Token` constant-time check (`_verify_cookie_csrf`). |
| V3.4.5 | Refresh cookie scoped to narrow auth path | **Pass** | `REFRESH_COOKIE_PATH` enforced under `/api/v1/auth` (`backend/app/core/config.py`). |
| V3.5.3 | Stateless JWT validation pins algorithm, issuer, expiry, and token ID (`jti`) | **Fail → Fixed** | `decode_jwt_token()` previously omitted `jti` from `options={"require": ...}`. **Fix:** Added `"jti"` to required claims in `backend/app/core/crypto.py` alongside `algorithms=["HS256"]`, `issuer`, `exp`, `iat`, `sub`, `tenant_id`, and `type`. |

### V4 — Access Control

| ID | Requirement Summary | Status | Evidence / Notes |
|---|---|---|---|
| V4.1.1 | Access control enforced centrally at trusted backend | **Pass** | `require_role()` / `require_roles()` + `Principal` derived solely from verified server-signed JWT or API key. |
| V4.1.2 | Multi-tenant isolation at database layer | **Pass** | PostgreSQL `FORCE ROW LEVEL SECURITY` + `SET LOCAL app.tenant_id` on every tenant transaction (`backend/app/core/database.py`). |
| V4.1.3 | Principle of least privilege across roles | **Pass** | 6 roles (`platform_admin`, `tenant_admin`, `analyst`, `remediator`, `auditor`, `executive`) with domain/group scope checks. |
| V4.2.1 | Protection against IDOR on tenant/object IDs | **Pass** | Composite `(tenant_id, id)` FKs + `TenantScopedRepository` scoping + `test_multi_tenancy.py` / `test_threat_model_security.py`. |
| V4.2.2 | CSRF protection on cookie-authenticated state-changing endpoints | **Pass** | `_verify_cookie_csrf()` blocks cross-site/missing/mismatched tokens (`backend/app/api/auth.py`). |
| V4.3.1 | Administrative & retention mutation endpoints restricted | **Pass** | Retention updates/purges require `TENANT_ADMIN` (`AUDITOR` read-only) (`backend/app/api/retention.py`); global KB mutations require `PLATFORM_ADMIN`. |
| V4.3.2 | Segregation of duties (4-eyes approval) on risk exceptions | **Pass** | `approved_by_user_id <> requested_by_user_id` enforced in service and DB `CHECK` constraint (`ck_finding_exceptions_four_eyes`). |

### V5 — Validation, Sanitization & Encoding

| ID | Requirement Summary | Status | Evidence / Notes |
|---|---|---|---|
| V5.1.1 | Strict schema validation rejecting unexpected fields | **Pass** | Pydantic v2 schemas (`extra="forbid"` on security-critical endpoints including retention, agent, and connector schemas). |
| V5.2.2 | Parameterized database queries (SQLi prevention) | **Pass** | SQLAlchemy 2.0 ORM and parameterized bindings throughout; zero raw string-interpolated SQL. |
| V5.2.4 | Output encoding & CSV formula injection protection | **Pass** | CSV formula escaping verified in `test_security_hardening.py::test_output_encoding_neutralizes_injection_payloads`. |
| V5.2.6 | SSRF defense on outbound webhooks/connectors | **Pass** | Allowlist/private-IP/metadata blocking verified in `test_security_hardening.py::test_ssrf_allowlist_and_webhook_validation_blocks_all_bypass_vectors`. |
| V5.3.3 | Safe frontend rendering (no raw HTML injection sinks) | **Pass** | Zero `dangerouslySetInnerHTML`, `innerHTML`, `outerHTML`, or `document.write` in `frontend/src/`. |
| V5.5.2 | XML external entity / bomb defense | **Pass** | `defusedxml==0.7.1` used for XML scan parsing; deep JSON depth/size bounds enforced. |

### V6 — Stored Cryptography

| ID | Requirement Summary | Status | Evidence / Notes |
|---|---|---|---|
| V6.1.1 | Regulated/sensitive data encrypted at rest | **Pass** | AES-256-GCM envelope encryption for connector credentials with `tenant_id` AAD (`backend/app/core/encryption.py`). |
| V6.2.1 | Strong CSPRNG for all security tokens/nonces | **Pass** | Python `secrets` module used exclusively for tokens, nonces, recovery codes, and key generation. |
| V6.2.2 | Authenticated encryption with unique nonces | **Pass** | 12-byte random nonce per AES-GCM encryption (`NONCE_SIZE_BYTES = 12` in `backend/app/core/encryption.py`). |
| V6.3.1 | Key rotation supported without downtime | **Pass** | `ENCRYPTION_PREVIOUS_KEYS` + `key_id` prefix support in `backend/app/core/encryption.py` and `backend/scripts/rotate_secrets.py`. |
| V6.4.1 | Secrets never hardcoded; fail-fast validation in production | **Pass** | `validate_production_env()` rejects missing/short `<32`-char `SECRET_KEY` and `ENCRYPTION_KEY` (`backend/app/core/config.py`). |

### V7 — Error Handling & Logging

| ID | Requirement Summary | Status | Evidence / Notes |
|---|---|---|---|
| V7.1.1 | Logs never record credentials, tokens, or secrets | **Pass** | Secret redaction in `JsonLogFormatter` (`backend/app/core/logging.py`) and Sentry `sanitize_sentry_event()`. |
| V7.1.2 | Request ID sanitization against log injection | **Pass** | `sanitize_request_id()` enforces `^[A-Za-z0-9_-]{1,64}$` (`backend/app/core/middleware.py`). |
| V7.1.3 | Accurate client IP attribution behind trusted proxies | **Fail → Fixed** | `accept_invite` and `login` in `backend/app/api/auth.py` read raw `request.client.host`. **Fix:** Switched both to `extract_client_ip(request, settings)`; remaining routers receive proxy-validated `request.client.host` from Uvicorn once `FORWARDED_ALLOW_IPS` is restricted in `backend/Dockerfile` (follow-up ticket to standardize remaining routers onto `extract_client_ip()`). |
| V7.2.1 | Append-only security audit trail | **Pass** | `AuditRepository` is strictly append-only (no update/delete); retention purge marks `audit_logs` as `archive_only`. |
| V7.4.1 | Generic error responses without stack traces | **Pass** | `UnhandledExceptionMiddleware` returns RFC 7807 `application/problem+json` generic 500 inside CORS/security headers (`backend/app/core/middleware.py`). |

### V8 — Data Protection

| ID | Requirement Summary | Status | Evidence / Notes |
|---|---|---|---|
| V8.1.1 | Client/API caching disabled on sensitive responses | **Pass** | `Cache-Control: no-store` and `Pragma: no-cache` enforced on `/api/*`, `/internal/*`, `/agent/*`, and probe endpoints. |
| V8.2.2 | Write-only secrets never returned in API responses | **Pass** | Connector credentials stored encrypted and redacted via `redact_sensitive_dict()` (`backend/app/core/encryption.py`). |
| V8.3.4 | Retention policy & legal hold enforced in code | **Pass** | `tenant_retention_policies` (`FORCE RLS`), statutory floors (e.g. `audit_logs_days >= 90`), legal hold purge block (`backend/app/api/retention.py`). |
| V8.3.8 | Data minimization on endpoint agent telemetry | **Pass** | Machine IDs SHA-256 hashed locally; CLI arguments stripped; documented in `docs/compliance/data-collection-transparency.md`. |

### V9 — Communication

| ID | Requirement Summary | Status | Evidence / Notes |
|---|---|---|---|
| V9.1.1 | TLS enforced for browser, API, DB, Redis, and agent traffic | **Pass** | Production env validator enforces `https://` for `CORS_ORIGINS` and `FRONTEND_URL`; `sslmode=require` & `rediss://` normalization. |
| V9.1.2 | Strict HSTS header with preload | **Pass** | `max-age=63072000; includeSubDomains; preload` on API, Vercel, and Nginx. |
| V9.2.1 | Certificate pinning / custom CA support on endpoint agent | **Pass** | `server_spki_pins` and `ca_bundle_path` supported in `kavach-agent` (`docs/guides/agent-deployment-guide.md`). |

### V10 — Malicious Code

| ID | Requirement Summary | Status | Evidence / Notes |
|---|---|---|---|
| V10.2.1 | Source & container supply chain integrity checks | **Pass** | Gitleaks, `pip-audit`, `npm audit`, Trivy FS + container image scans in `.github/workflows/ci.yml`. |
| V10.3.2 | Cryptographic verification of agent auto-updates & anti-downgrade | **Pass** | Offline Ed25519 signed update manifests, SHA-256 digests, and min-version anti-downgrade in `agent/internal/updater/`. |
| V10.3.3 | Signed container images & SBOMs for platform services | **Fail → Fixed** | Previously only agent binaries had Syft SBOM + Cosign signing. **Fix:** Added `.github/workflows/sbom-and-sign.yml` generating CycloneDX & SPDX SBOMs for `backend`, `frontend`, `collector`, and `agent`, plus keyless Sigstore Cosign signing of container images. |

### V11 — Business Logic

| ID | Requirement Summary | Status | Evidence / Notes |
|---|---|---|---|
| V11.1.1 | Anti-replay & idempotency on machine ingest | **Pass** | Mandatory `Idempotency-Key`, sequence numbers, PoP-JWT replay nonces, and DB `internal_job_nonces`. |
| V11.1.4 | Scan authorization, CIDR allow/deny-list, and kill switch | **Pass** | Agentless scopes require `tenant_admin` approval, recorded authorization, global kill switch, and signed scan jobs. |
| V11.1.6 | Atomic consumption of single-use enrollment tokens | **Pass** | `consume_enrollment_token` enforces TTL, `max_uses`, CIDR allowlist, and revocation. |

### V12 — Files & Resources

| ID | Requirement Summary | Status | Evidence / Notes |
|---|---|---|---|
| V12.1.1 | Pre-buffering request body byte caps | **Pass** | Pure ASGI `RequestBodyLimitMiddleware` caps both `Content-Length` and chunked streams (`16 KB`–`4.5 MB` per route). |
| V12.1.2 | Zip-bomb / decompression bomb defense | **Pass** | Chunked `zlib.decompressobj` with `max_length` ceiling in `decompress_agent_payload()` (`backend/app/core/agent_auth.py`). |
| V12.3.1 | Safe export filenames & content integrity hashes | **Pass** | `build_content_disposition()` + `X-Content-SHA256` / `X-Assessment-Snapshot-SHA256` exposed headers. |
| V12.4.2 | Report downloads restricted to authorized tenant/role and audit-logged | **Pass** | RBAC + tenant-scoped download handler + audit event per export (`backend/app/api/assessments.py`, `reporting.py`). |

### V13 — API & Web Service

| ID | Requirement Summary | Status | Evidence / Notes |
|---|---|---|---|
| V13.1.1 | Strict explicit CORS allowlist (no wildcard with credentials) | **Pass** | `parse_and_validate_cors_origins()` rejects `*` and non-origin URLs (`backend/app/core/config.py`). |
| V13.1.4 | Interactive API docs disabled in production by default | **Pass** | `expose_docs = cfg.app_env != "production" or cfg.enable_api_docs` (`backend/app/main.py`). |
| V13.2.1 | Rate limiting per IP, tenant, and agent | **Pass** | `rate_limit_auth` / `rate_limit_tenant` / agent pre-auth limits across REST and machine APIs. |
| V13.2.2 | Safe JSON parsing with strict type validation | **Pass** | Pydantic v2 validation + zero `eval`/`pickle`/`yaml.load`. |
| V13.2.3 | Authenticated metrics endpoint (fails closed in prod) | **Pass** | `/metrics` protected by bearer token (`backend/app/api/metrics.py`). |

### V14 — Configuration & Build Security

| ID | Requirement Summary | Status | Evidence / Notes |
|---|---|---|---|
| V14.1.2 | Trusted proxy header allowlist restricted in container runtime | **Fail → Fixed** | `backend/Dockerfile` passed `--forwarded-allow-ips "*"`. **Fix:** Changed to `${FORWARDED_ALLOW_IPS:-127.0.0.1}` via `exec uvicorn`. |
| V14.2.1 | Deterministic pinned dependency installs in container builds | **Fail → Fixed** | `backend/Dockerfile` ran `pip install .` without `requirements.txt`, and `frontend/Dockerfile` ran `npm install` without `package-lock.json`. **Fix:** Backend installs pinned `requirements.txt` first (`--no-deps .`); frontend copies `package-lock.json` and runs `npm ci`. |
| V14.2.2 | Automated dependency update tooling & policy | **Fail → Fixed** | Added `.github/dependabot.yml` (pip, npm, go, docker, github-actions) and `docs/security/dependency-update-policy.md`. |
| V14.4.3 | Tight CSP (`frame-ancestors 'none'`, `object-src 'none'`, `base-uri 'self'`) across all origins | **Fail → Fixed** | `frontend/nginx.conf` lacked `frame-ancestors`, `base-uri`, `form-action`, `object-src`, and dropped headers inside static asset location block. **Fix:** Hardened `frontend/nginx.conf` with full ASVS V14.4 headers and `server_tokens off`. |
| V14.4.4 | Complete browser isolation headers (`X-Frame-Options`, `COOP`, `CORP`, `Permissions-Policy`) on Vercel | **Fail → Fixed** | Added `X-Frame-Options: DENY`, `COOP: same-origin`, `CORP: same-site`, `X-Permitted-Cross-Domain-Policies: none`, `payment=(), usb=()` to `frontend/vercel.json`. |
| V14.4.5 | RFC 9116 `/.well-known/security.txt` & public vulnerability disclosure policy | **Fail → Fixed** | Added `frontend/public/.well-known/security.txt`, API route `GET /.well-known/security.txt` (`backend/app/api/health.py`), and `SECURITY.md`. |
| V14.4.6 | Production base images pinned by immutable SHA-256 digest | **Partial / Manual Follow-Up** | Base images use version tags (`python:3.12-slim`, `node:22-alpine`, `nginxinc/nginx-unprivileged:1.27-alpine`). Recommended CI follow-up: pin `@sha256:...` digests via Dependabot Docker updates once verified against ECR pull-through cache. |
| V14.4.7 | `X-Content-Type-Options: nosniff` on all HTTP responses | **Pass** | Set in `SecurityHeadersMiddleware`, `frontend/vercel.json`, and `frontend/nginx.conf`. |
