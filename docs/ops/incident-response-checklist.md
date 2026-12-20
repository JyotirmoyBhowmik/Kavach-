# Incident Response Checklist

## 1. Severity Classification

| Severity | Definition | Ack Target | Status Update Cadence | Paging / Channel | Escalation | Examples |
| --- | --- | --- | --- | --- | --- | --- |
| **SEV-1 (Critical)** | Active security breach, cross-tenant data exposure, credential leak, or full production outage | **< 15 min** | Every **30 min** until resolved | PagerDuty (phone + SMS) + `#inc-*` | Engineering Lead + Security Lead + Exec | Suspected RLS bypass, leaked `ENCRYPTION_KEY`/`DATABASE_URL`, `/health` down > 5 min, 5xx > 5%, > 25% agents offline |
| **SEV-2 (High)** | Degraded core functionality, backup failure > 48h, or single-tenant credential compromise | **< 1 hour** | Every **2 hours** | PagerDuty (push) + `#kavach-ops` | On-call SRE + Service Owner | Redis outage, ingest lag > 30s, queue depth > 500, sync failure spike, DB pool > 80% |
| **SEV-3 (Medium)** | Non-critical feature defect, elevated p95 latency (> 500 ms), cert < 30 days | **Next business day** | Daily until closed | `#kavach-ops` Slack | Owning Team | Report PDF export timeout, slow query regression, cert warning |
| **SEV-4 (Low)** | Minor UI issue, documentation drift, single noisy alert | **Planned sprint** | Ticket update | Issue tracker | Backlog triage | Non-breaking deprecation warning |

---

## 2. Phase 1 — Triage & Declaration (T+0 to T+15 min)
- [ ] Assign an **Incident Commander (IC)** and **Scribe**; open a dedicated incident channel (`#inc-YYYYMMDD-<slug>`).
- [ ] Record exact UTC start timestamp, symptoms, affected tenants, and detection source (Sentry, Uptime monitor, audit log, customer report).
- [ ] Check `GET /live`, `GET /health`, and `GET /ready`; inspect Vercel Deployments (did a recent deploy precede the issue?), Sentry Errors, and Neon/Upstash/Vercel status pages.
- [ ] Classify severity (`SEV-1`..`SEV-4`) and post initial status update.

## 3. Phase 2 — Containment (T+15 to T+60 min)
- [ ] **Availability incident**: Execute Vercel Instant Rollback or DR playbook (`docs/ops/disaster-recovery-runbook.md`).
- [ ] **Compromised user account**:
  - [ ] Disable account (`is_active = false`) and revoke all user refresh tokens (`UPDATE refresh_tokens SET revoked_at = NOW() WHERE user_id = ...`).
  - [ ] Force password reset and TOTP MFA re-enrollment (`must_change_password = true, mfa_enrollment_required = true`).
- [ ] **Compromised automation API key or collector**:
  - [ ] Revoke API key via Integrations Admin UI (`DELETE /api/v1/integrations/api-keys/{id}`) or revoke collector credential immediately.
- [ ] **Suspected platform secret leak (`SECRET_KEY`, `ENCRYPTION_KEY`, `DATABASE_URL`, `INTERNAL_JOB_SECRET`)**:
  - [ ] Rotate leaked secret(s) immediately per `docs/ops/secrets-rotation-runbook.md`.
  - [ ] Revoke all active refresh tokens globally if `SECRET_KEY` was exposed.
- [ ] **Suspected cross-tenant access / SSRF / injection**:
  - [ ] Temporarily disable offending connector/webhook or put Vercel frontend in maintenance mode while patching and deploying a hotfix.

## 4. Phase 3 — Evidence Preservation (Before Modifying Forensic Data)
- [ ] Create an immutable **Neon forensic snapshot branch** from the current `main` branch (`neonctl branches create --name forensic-inc-YYYYMMDD`) before running destructive cleanup.
- [ ] Export relevant `audit_logs` rows (filtering by `tenant_id`, `actor_user_id`, `ip_address`, `request_id`, `created_at`) to a secured offline evidence folder.
- [ ] Export Vercel Runtime Logs (remember: **Vercel Hobby retains logs for only 1 hour!** Capture them immediately!) and Sentry event JSON payloads.
- [ ] Record all correlated `X-Request-ID` values and SHA-256 hashes of any suspicious uploaded scan files.

## 5. Phase 4 — Eradication & Recovery
- [ ] Identify root cause (code bug, misconfiguration, compromised credential, upstream dependency).
- [ ] Write a regression test reproducing the bug or security bypass in `backend/app/tests/` or `frontend/tests/`.
- [ ] Deploy fix through CI/CD (lint, tests, `pip-audit`, `npm audit`, Trivy) and verify `/live`, `/health`, `/ready`.
- [ ] Monitor Sentry error rate, `audit_logs` denial events, and API p95 latency for at least 60 minutes post-recovery.

## 6. Phase 5 — Notification & Postmortem (T+24h to T+72h)
- [ ] If customer or tenant security data was exposed, notify affected tenant administrators and legal/compliance contacts within contractual/regulatory timelines (e.g., 72 hours for GDPR).
- [ ] Publish a **blameless postmortem** within 3 business days covering:
  - Exact UTC timeline (detection → containment → recovery)
  - Root cause & contributing factors (5 Whys)
  - What worked well / what slowed response
  - Tracked remediation action items with owners and due dates
- [ ] Delete temporary forensic Neon branches only after legal/compliance sign-off (remember Neon Free's 10-branch limit).
