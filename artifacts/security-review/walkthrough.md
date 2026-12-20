# Security Summary

## Scope & Methodology
Full codebase security review of the Kavach Vulnerability Management System (FastAPI/PostgreSQL/Redis backend and React/TypeScript frontend) against the **OWASP Top 10 (2021)** and **OWASP ASVS v4.0**, with targeted deep dives into:
1. Tenant isolation & PostgreSQL Row-Level Security (RLS) bypass resistance
2. Connector & collector credential handling and field-level encryption with key rotation
3. Outbound SSRF allowlist & webhook target validation
4. Collector enrollment, credential rotation, and mTLS header trust
5. Internal serverless scheduler endpoint (`/internal/jobs/run`)
6. File upload parsing (XML bombs, deep JSON bombs, huge CSVs, malicious URLs)
7. Refresh-token rotation, channel binding, and cookie CSRF protection

## Summary of Findings & Fixes Implemented

| # | Severity | OWASP / ASVS | Area & File | Fix Implemented |
|---|----------|--------------|-------------|-----------------|
| 1 | Critical | A01 / ASVS V6.2 | Collector signing-secret encryption missing `tenant_id` AAD (`backend/app/services/collector_service.py`) | Bound all collector `encrypt_dict` / `decrypt_dict` calls to `tenant_id=str(collector.tenant_id)` preventing cross-tenant ciphertext replay and runtime `TypeError`. |
| 2 | High | A01 / ASVS V4.1 | Scoped API key privilege escalation on `require_role` & `findings.py` routes + `dashboards_read` scope typos (`backend/app/core/security.py`, `findings.py`, `reporting.py`) | Enforced API-key scope checks inside `require_role`, replaced bare `get_current_principal` with `require_scope(...)` across findings endpoints, and fixed `dashboards_read` -> `dashboards:read`. |
| 3 | High | A07 / ASVS V5.2 | `SecretStr.strip()` crash & missing IP rate limit on `/internal/jobs/run` (`backend/app/services/scheduler_service.py`, `internal_jobs.py`) | Unwrapped `SecretStr.get_secret_value()` safely and added per-IP rate limiting (`rate_limit_ip("internal_jobs")`). |
| 4 | High | A10 / ASVS V12.6 | SSRF DNS-resolution fail-open & unrestricted ports/metadata hosts (`backend/app/services/outbound_webhook_service.py`, `backend/app/connectors/http_client.py`) | Changed webhook DNS resolution to fail-closed on `OSError`/empty results, restricted outbound ports strictly to `443`, and blocked CGNAT (`100.64.0.0/10`), EC2 IPv6 metadata (`fd00:ec2::/32`), and cloud metadata hostnames. |
| 5 | High | A05 / ASVS V13.1 | Unbounded request body buffering prior to size checks (`backend/app/core/middleware.py`, `main.py`, `collectors.py`) | Added pure-ASGI `RequestBodyLimitMiddleware` rejecting oversized `Content-Length` and chunked streams with HTTP `413` before buffering, plus 64 KiB caps on collector heartbeat/rotate. |
| 6 | High | A07 / ASVS V3.4 | Refresh-token channel-binding gap, lost cookie-clear headers on 401, missing `/logout` rate limit, and single-layer CSRF (`backend/app/api/auth.py`, `auth_service.py`, `errors.py`, `src/lib/apiClient.ts`) | Added double-submit `kavach_csrf_token` cookie + `X-CSRF-Token` verification + `Referer` origin fallback, enforced web-vs-mobile channel binding, wired `request.state.clear_cookies` into `KavachError` handler, and rate-limited `/logout`. |
| 7 | High | A07 / ASVS V2.1 | Collector `X-Client-Cert-SHA256` header spoofing & unthrottled machine endpoints (`backend/app/api/collectors.py`, `collector_service.py`, `webhooks.py`) | Added optional `TRUSTED_MTLS_PROXY_SECRET` (`X-Kavach-Proxy-Auth`) verification and added pre-auth per-IP rate limiting (`rate_limit_ip`) on all collector and webhook routes. |
| 8 | Medium | A03 / ASVS V5.5 | Structural XML/JSON DoS bombs, CSV decode 500s, `javascript:` reference URLs, and raw `Content-Disposition` filenames (`backend/app/core/encoding.py`, `parsers/*`, `findings.py`, `reporting.py`) | Added centralized `encoding.py` (`validate_xml_limits`, `validate_json_depth`, `sanitize_reference_urls`, `build_content_disposition`, `sanitize_csv_cell`, `encode_html_text`), 10,000-record caps, and `Content-Security-Policy: sandbox` on downloads. |
| 9 | Medium | A05 / ASVS V14.4 | Missing API CSP/COOP/CORP/X-Frame-Options, exposed production Swagger/OpenAPI, single-key tenant rate limit, spoofable `X-Forwarded-For` (`middleware.py`, `main.py`, `rate_limit.py`) | Added full OWASP ASVS security headers, disabled `/docs`/`/redoc`/`/openapi.json` in `production` by default, added dual per-tenant + per-IP rate limiting, and gated `X-Forwarded-For` behind `TRUST_PROXY_HEADERS`. |
| 10 | Medium | A06 / ASVS V14.2 | Unpinned range dependencies & missing `httpx` in `requirements.txt` (`backend/requirements.txt`, `backend/pyproject.toml`, `frontend/package.json`) | Pinned exact runtime & dev dependency versions across backend and frontend manifests. |

## PoC Verification

- **Dependency Audit**: `bun audit` checked 301 packages with **0 vulnerabilities found**.
- **Backend Static Verification**: `python3 -m py_compile` succeeded on all 24 modified/created Python modules including `backend/app/tests/test_security_hardening.py`.
- **Frontend Automated Tests**: `npx --yes tsx --test frontend/tests/*.test.ts` executed all test suites including `frontend/tests/securityHardening.test.ts` (CSRF double-submit header propagation, RBAC isolation, CSV formula injection neutralization, and static DOM XSS sink check).
- **Production Build & Typecheck**: `compile_applet` and `lint_applet` verified cleanly.
