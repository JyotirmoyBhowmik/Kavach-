# Kavach Security Verification Report

**Verification Date:** 2026-12-21  
**Baseline Documents Audited:** `docs/threat-model.md`, `docs/security/owasp-asvs-l2-self-assessment.md`, `docs/security/pentest-remediation-tracker.md`  
**Verification Environment:** Linux container with Python 3.11.2 (stdlib only), Node v22.24.0, npm 10.9.9, Bun (root `bun.lock`).  
**Unavailable Tools / Runtimes in This Container:** `pytest`, PostgreSQL (`psql`/`postgres`/`pg_isready`), `docker`, `go`, `govulncheck`, `pip-audit`, `trivy`, `gitleaks`. Items depending on those tools are marked **NOT RUN** below with the exact CI command required to verify them.

---

## 1. Executive Pass / Fail Summary

| Check Category | Result | Notes |
|---|---|---|
| **API Key Scope Enforcement (249 routes AST audit)** | **PASS (after fix)** | Fixed 2 `POST .../share-link` endpoints that accepted `reports:read` instead of `reports:write`. Zero direct `get_current_principal` bypasses; all 131 unscoped `require_role` routes fail closed to wildcard `*` for API keys. |
| **Report Creation `reports:write` Check** | **PASS (after fix)** | Verified `reports:write` on `POST /reports`, `POST /reports/{id}/share-link`, `POST /reports/{id}/email`, `POST /assessments`, `POST /assessments/{id}/reports`, `POST /assessments/reports/{id}/share-link`, and `POST /assessments/reports/{id}/email`. |
| **Threat Model Test Execution (stdlib-runnable suite)** | **PASS** | 34 unittest cases executed: **32 passed, 2 skipped** (requiring FastAPI/`defusedxml`), including 6 new checks in `backend/app/tests/test_security_verification_unittest.py`. |
| **Real PostgreSQL RLS (`kavach_app` role)** | **NOT RUN** | PostgreSQL and `pytest`/`asyncpg` are unavailable in this container. Existing integration test (`test_rls_kavach_app_integration.py`) verified present; static RLS invariants passed. |
| **Production Frontend Dependencies (`npm audit --omit=dev`)** | **PASS** | `0 vulnerabilities` in `frontend/package-lock.json` runtime dependencies. |
| **Dev/Test JS Dependencies (`bun audit` / `npm audit`)** | **FAIL** | **Discrepancy vs `docs/threat-model.md`:** `bun audit` reported **29 vulnerabilities (4 critical, 3 high, 18 moderate, 4 low)** and `npm audit --prefix frontend` reported **16 vulnerabilities (3 critical, 2 high, 9 moderate, 2 low)** in dev/test tooling (`tinypool`, `vite`, `vitest`, `playwright`, `esbuild`, `minimatch`, `@eslint/plugin-kit`). |
| **`pip-audit` (Python deps)** | **NOT RUN** | `pip-audit` not installed. Exact pins verified in `backend/requirements.txt` and `collector/requirements.txt`. |
| **`govulncheck` (Go agent)** | **NOT RUN** | `go`/`govulncheck` not installed. Confirmed `agent/go.mod` declares zero external dependencies (Go 1.24 stdlib only). |
| **Trivy (FS / container scan)** | **NOT RUN** | `trivy` not installed. |
| **Gitleaks (secret scan)** | **NOT RUN (heuristic scan PASS)** | `gitleaks` not installed. Pure-Python regex scan across 901 text files found **0 real secrets** (2 synthetic test placeholders in `backend/app/tests/test_aws_inspector_connector.py`: `AKIAPLATFORMTEST0001`, `AKIAFORBIDDENKEY0001`). |

---

## 2. Threat-Model Verification Table (`docs/threat-model.md`)

| Threat ID | Threat | Mitigation Verified in Code | Test(s) Found / Added | Verified Status |
|---|---|---|---|---|
| **TM-AGT-01** | Stolen enrollment token | `backend/app/core/agent_auth.py` (`hash_enrollment_token`, `check_cidr_allowlist`, `hmac.compare_digest`, `reject_if_user_jwt_presented`), `backend/app/api/agents.py` (pre-auth rate limit) | `test_endpoint_agents.py::test_enrollment_token_security_cases`, `test_threat_model_security.py::test_enrollment_token_reuse_expiry_and_cidr_enforcement`, `test_security_verification_unittest.py::test_enrollment_and_inventory_source_guards` | **PARTIAL (Static PASS; pytest NOT RUN)** |
| **TM-AGT-02** | Rogue or cloned agent | `backend/app/services/agent_identity.py` (`resolve_or_create_asset_for_agent` sets `clone_detected=True` and logs `asset.clone_detected`; BIOS UUID match supersedes old agent) | **GAP FIXED:** Previously no test exercised `clone_detected=True`. Added `test_security_verification_unittest.py::test_cloned_agent_detection_and_bios_reassociation` (ran & passed) and `test_threat_model_security.py::test_cloned_agent_detection_and_audit_event` (pytest). | **PASS (stdlib); pytest NOT RUN** |
| **TM-AGT-03** | Replayed or tampered inventory | `backend/app/services/agent_inventory_service.py` (`validate_agent_idempotency_key`, `hmac.compare_digest` + `ConflictError` on digest mismatch, `validate_json_depth`), PoP-JWT `ath`/`jti` checks | `test_endpoint_agents.py::test_inventory_idempotency_dedup_delta_size_limits_and_malformed`, `test_threat_model_security.py::test_agent_pop_jwt_replay_and_inventory_tamper_rejected`, `test_security_verification_unittest.py::test_enrollment_and_inventory_source_guards` | **PARTIAL (Static PASS; pytest NOT RUN)** |
| **TM-AGT-04** | Spoofed `X-Client-Cert-SHA256` bypassing mTLS | `backend/app/api/agents.py` passes `x_kavach_proxy_secret` on all 6 authenticated `/agent/v1/*` routes; fails closed when `TRUSTED_MTLS_PROXY_SECRET` set or in production | `test_threat_model_security.py::test_agent_mtls_header_spoofing_and_weak_crypto_rejected`, `test_security_verification_unittest.py::test_enrollment_and_inventory_source_guards` | **PARTIAL (Static PASS; pytest NOT RUN)** |
| **TM-AGT-05** | Weak CSR / private PoP JWK / long-lived PoP-JWT | `backend/app/core/agent_auth.py` (`issue_agent_mtls_certificate`, `validate_agent_pop_jwk`, `verify_agent_pop_jwt_claims`) | `test_threat_model_security.py::test_agent_mtls_header_spoofing_and_weak_crypto_rejected` | **NOT RUN (needs pytest/cryptography)** |
| **TM-TEN-01** | Cross-tenant access via API / IDOR | `FORCE ROW LEVEL SECURITY` + `set_config('app.tenant_id', ..., true)` (`database.py`), `enforce_object_access_with_audit` (`security.py`), composite tenant scoping | `test_multi_tenancy.py`, `test_rls_kavach_app_integration.py`, `test_threat_model_security.py::test_idor_and_cross_tenant_boundaries_enforced`. **Gap noted:** Newer routes (`agentless`, `kb/tenant-config`, `retention`, `reports/share-link`) should be added to live PG cross-tenant E2E tests. | **NOT RUN (needs PostgreSQL/pytest)** |
| **TM-TEN-02** | Global KB mutation by `tenant_admin` | `backend/app/api/knowledge_base.py` restricts global config/sync/ack to `Role.PLATFORM_ADMIN`; tenant config stays on `get_tenant_db_session` | `test_threat_model_security.py::test_tenant_admin_blocked_from_global_kb_mutation_routes` | **NOT RUN (needs pytest/FastAPI)** |
| **TM-TEN-03** | Cross-tenant leakage in background jobs / inline matching | `agents.py::_run_inline_inventory_matching` and `scheduler_service.py::PostgresSchedulerSessionProvider.open_tenant_session` both bind `bypass_rls=False, auth_lookup=False`; `database.py` uses `set_config(..., is_local=true)` | `test_scheduler.py`, `test_threat_model_security.py::test_scheduler_and_inline_matching_bind_strict_tenant_rls`, `test_security_verification_unittest.py::test_background_jobs_and_db_bind_strict_local_rls` | **PASS (static invariant); PG E2E NOT RUN** |
| **TM-KB-01** | Poisoned advisory feeds (XXE, bombs, SSRF, bad URLs) | `backend/app/services/kb/http_client.py` & `types.py` (`safe_xml_fromstring`, `safe_decompress_gzip/bz2`, `safe_iter_zip_entries`, `sanitize_http_urls`) | `test_kb_parsers_unittest.py` (8 tests **PASSED** in this container), `test_security_hardening.py::test_parsers_block_xml_bombs_deep_json_and_malicious_references` | **PASS (stdlib parser suite)** |
| **TM-UPD-01** | Malicious or downgraded agent update | `agent/internal/updater/manifest.go` + `updater.go` (Ed25519, anti-downgrade, A/B rollback); `agent_release_service.py` channel isolation | `agent/internal/updater/updater_test.go` (4 tests present: tampered, downgrade, interrupted/rollback, boot-loop), `test_threat_model_security.py::test_release_channel_isolation_on_min_supported_version` | **NOT RUN (needs `go` / `pytest`)** |
| **TM-DOS-01** | Ingest DoS (bombs, floods, memory growth) | `RequestBodyLimitMiddleware`, `MAX_SNAPSHOT_WIRE_BYTES`/`MAX_SNAPSHOT_RAW_BYTES` (`agents.py`), `validate_json_depth` (`encoding.py`), bounded memory buckets (`rate_limit.py`) | `test_security_verification_unittest.py::test_encoding_and_json_depth_bomb_guards` (**PASSED**), `test_threat_model_security.py::test_agent_ingest_preauth_dos_tenant_and_memory_bounds` | **PASS (JSON depth & source bounds); HTTP middleware NOT RUN** |
| **TM-SEC-01** | Connector credential leakage | `CredentialEncryptionService` AES-256-GCM with tenant AAD (`encryption.py`), write-only API schemas, `redact_sensitive_dict` | `test_connectors.py`, `test_security_hardening.py::test_field_level_encryption_prevents_cross_tenant_replay_and_rotates_keys` | **NOT RUN (needs `cryptography`/`pytest`)** |
| **TM-INS-01** | Insider abuse & API key scope escalation | `require_role` defaults to `effective_scopes = required_scopes or ("*",)` (`security.py`); audit events on mutations/denials | **GAP FIXED:** `POST /reports/{id}/share-link` & `POST /assessments/reports/{id}/share-link` tightened from `reports:read` to `reports:write`; `reporting.py` creation/stream switched to `extract_client_ip`. Verified by `test_security_verification_unittest.py::test_all_api_routes_enforce_scopes_or_explicit_machine_auth` (**PASSED**) + new pytest `test_report_creation_and_share_links_require_reports_write_scope`. | **PASS (AST audit); pytest NOT RUN** |
| **TM-COL-01** | Collector out-of-scope / unsigned scan job | `backend/app/services/agentless.py` (admin approval, IMDS/loopback/denylist/public IP gate, kill switch, HMAC job envelope) | `test_agentless_scanning.py` (4 stdlib tests **PASSED**; 2 skipped needing FastAPI/`defusedxml`) | **PASS (stdlib authorization & HMAC)** |
| **TM-WHK-01** | Webhook forgery, replay, or outbound SSRF | `backend/app/connectors/http_client.py` (`_is_disallowed_ip`, `_host_matches_allowlist`, fail-closed DNS) & `outbound_webhook_service.py` | `test_security_verification_unittest.py::test_ssrf_ip_and_allowlist_guards` (**PASSED**), `test_security_hardening.py::test_ssrf_allowlist_and_webhook_validation_blocks_all_bypass_vectors` | **PASS (IP/allowlist helpers); full DNS/webhook pytest NOT RUN** |
| **TM-INJ-01** | SQL, CSV formula, CRLF header, HTML/URL, XML/JSON injection | SQLAlchemy parameterized queries; `backend/app/core/encoding.py` | `test_security_verification_unittest.py::test_encoding_and_json_depth_bomb_guards` (**PASSED**), `test_report_exporters_and_delivery.py::test_csv_schemas_and_formula_injection_defense` (**PASSED**) | **PASS (encoding & formula defense)** |
| **TM-API-01** | Missing security headers, permissive CORS, CSRF, docs exposure | `SecurityHeadersMiddleware`, `parse_and_validate_cors_origins`, `_verify_cookie_csrf`, `expose_docs` gate | `test_security_hardening.py::test_security_headers_strict_cors_and_prod_docs_disabled`, `test_cookie_csrf_verification_blocks_cross_site_and_mismatched_tokens` | **NOT RUN (needs FastAPI/`pytest`)** |
| **TM-DEP-01** | Supply-chain / unpinned or vulnerable dependencies | Exact pins in `backend/requirements.txt`, `collector/requirements.txt`, `frontend/package.json`; zero external deps in `agent/go.mod` | `npm audit --prefix frontend --omit=dev` (**0 vulns**); `bun audit` (**29 vulns** in dev deps); `npm audit --prefix frontend` (**16 vulns** in dev deps) | **FAIL (dev-dep advisories open; claim in `threat-model.md` is stale)** |

---

## 3. Code Fixes Applied During Verification

1. **`backend/app/api/reporting.py`**
   - Tightened `POST /api/v1/reports/{report_id}/share-link` from `reports:read` to `reports:write` on both `require_role(...)` and `require_scope(...)` so read-only API keys cannot mint signed expiring external download links.
   - Standardized `create_report_export` (`POST /reports`) and `stream_csv_report` (`GET /reports/stream.csv`) audit IP logging onto `extract_client_ip(request, get_settings())` instead of raw `request.client.host`.
2. **`backend/app/api/assessments.py`**
   - Tightened `POST /api/v1/assessments/reports/{report_id}/share-link` from `reports:read` to `reports:write`.
3. **New & Updated Security Tests**
   - Added `backend/app/tests/test_security_verification_unittest.py` (6 stdlib-runnable tests verifying all 249 API routes, `reports:write` enforcement, cloned-agent detection + `asset.clone_detected` audit logging, SSRF IP/allowlist blocks, encoding/JSON depth guards, and background RLS bindings).
   - Added `test_cloned_agent_detection_and_audit_event` and `test_report_creation_and_share_links_require_reports_write_scope` to `backend/app/tests/test_threat_model_security.py`.

---

## 4. Dependency Audit Findings (High & Critical)

### Production Runtime (`frontend/package-lock.json` via `npm audit --omit=dev`)
- **0 vulnerabilities.**

### Dev / Build / Test Tooling (`bun audit` on root `bun.lock` and `npm audit --prefix frontend`)
> Note: These packages are **not** bundled into the production frontend runtime, but they affect local/CI developer environments and contradicted the earlier `0 vulnerabilities` claim in `docs/threat-model.md`.

| Package | Installed | Severity | Advisory | Fix Path |
|---|---|---|---|---|
| `tinypool` (via `vitest`) | `1.1.1` | **Critical** | `GHSA-5gmw-xhrv-c9v3`, `GHSA-85c8-ppgw-ccpr` (prototype pollution to RCE in worker options) | Upgrade `vitest` to `>=3.2.7` / `>=4.x` (note: dev tooling; major bump recommended in CI PR) |
| `vite` | `6.1.0` | **Critical / High** | `GHSA-p4f5-76q4-ffq7` (network-exposed dev server RCE), `GHSA-p9ff-h696-f583` (arbitrary file read via dev WS), `GHSA-587h-7wmj-h5pm` (Windows `launch-editor`) | Upgrade `vite` to `>=6.4.6` (and verify `@vitejs/plugin-react` / `@tailwindcss/vite`) |
| `vitest` | `3.0.7` | **Critical** | `GHSA-5xrq-8626-4rwp` (Vitest UI server arbitrary file read/exec) | Upgrade `vitest` to `>=3.2.7` |
| `playwright` (via `@playwright/test`) | `1.50.1` | **High** | `GHSA-7mvr-c777-76hp` (browser download SSL verification bypass) | Upgrade `@playwright/test` to `>=1.55.1` |
| `esbuild`, `@eslint/plugin-kit`, `minimatch`, `@vitest/mocker` | various | **Moderate / Low** | Dev server request smuggling, ReDoS, glob amplification, redirect mock traversal | Upgrade alongside `vite` / `eslint` / `vitest` / `typescript-eslint` |

*No npm/bun upgrades were applied automatically in this pass because they involve dev-dependency version bumps outside the security verification scope and `npm audit fix --force` introduces breaking major upgrades (`eslint`, `vitest`, `@playwright/test`, `typescript-eslint`).*

---

## 5. Exact CI Commands Required to Complete Unrun Checks

```bash
# 1. Real PostgreSQL 16 RLS tests as non-owner kavach_app role
RUN_PG_TESTS=1 MIGRATION_DATABASE_URL="postgresql+asyncpg://..." KAVACH_APP_DATABASE_URL="postgresql+asyncpg://kavach_app:..." \
  pytest -m pg backend/app/tests/test_rls_kavach_app_integration.py

# 2. Full FastAPI / crypto / threat-model pytest suite
pytest backend/app/tests/test_threat_model_security.py backend/app/tests/test_security_hardening.py \
  backend/app/tests/test_multi_tenancy.py backend/app/tests/test_endpoint_agents.py \
  backend/app/tests/test_agent_updates.py backend/app/tests/test_rbac_matrix.py \
  backend/app/tests/test_assessments_and_reports.py backend/app/tests/test_dashboards_reporting.py

# 3. Go agent updater & govulncheck
cd agent && go test -race ./... && govulncheck ./...

# 4. Dependency, container, and secret scanners
pip-audit -r backend/requirements.txt -r collector/requirements.txt
trivy fs --severity HIGH,CRITICAL .
gitleaks detect --source . --redact
```

---

## 6. Residual Follow-Ups
1. Update `docs/threat-model.md` (TM-DEP-01) so it no longer states `bun audit reports 0 vulnerabilities`, and upgrade devDependencies (`vite >= 6.4.6`, `vitest >= 3.2.7`, `@playwright/test >= 1.55.1`, `eslint >= 9.39.5`) in a dedicated tested PR.
2. Extend `backend/app/tests/test_multi_tenancy.py` (or PG E2E suite) to hit newer endpoints (`agentless`, `kb/tenant-config`, `retention`, `reports/share-link`, `reports/download-signed`) under live PostgreSQL RLS.
3. Run the commands in Section 5 in CI before every production release.
