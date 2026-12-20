# Digital Personal Data Protection (DPDP) Act, 2023 — Compliance Checklist

> **Scope & Role Clarification**: Kavach VMS is a B2B enterprise vulnerability management platform. For customer tenant deployments, the **Customer Organization** is typically the **Data Fiduciary** (under India's Digital Personal Data Protection Act, 2023) and the **Kavach Platform Operator** acts as the **Data Processor** (or Data Fiduciary for its own direct account administration/billing contacts). This checklist documents how Kavach minimizes personal data and supports DPDP Act obligations.

---

## 1. Personal Data Inventory (Data Minimization Map)

Kavach intentionally avoids storing end-consumer PII. The only personal data processed is **workforce identity and operational accountability metadata**:

| Data Category | Tables / Storage | Specific Fields | Sensitive / Special Category? | Encryption & Access Control |
| --- | --- | --- | --- | --- |
| **Workforce Identity** | `users`, `tenant_invites` | Work `email`, `full_name`, `role`, `external_subject` (OIDC sub) | No (business contact) | TLS 1.2+ in transit; Postgres encryption at rest; tenant-isolated via `FORCE RLS` |
| **Authentication Credentials** | `users`, `mfa_recovery_codes`, `refresh_tokens`, `api_keys` | Argon2id `password_hash`, Fernet-encrypted `mfa_secret_encrypted`, SHA-256 token/key hashes | Security credentials | Never stored in plaintext; never returned in API responses or logs |
| **Session & Security Telemetry** | `audit_logs`, `device_sessions`, `push_tokens` | `actor_email`, `ip_address`, `device_name`, `device_os`, FCM/APNs push token | Operational security metadata | Immutable append-only `audit_logs`; IP & email scrubbed from Sentry telemetry |
| **Remediation Collaboration** | `finding_comments`, `finding_attachments`, `finding_exceptions`, `finding_activities` | `author_email`, `requested_by_email`, `approved_by_email`, free-text comments/attachments | Potential incidental PII if typed in comments | Scoped to tenant + owning group; tenant admins advise users not to paste customer PII in comments |
| **Asset & Vulnerability Data** | `assets`, `vulnerabilities`, `findings` | Hostnames, private/public IPs, cloud ARNs, CVEs, package versions | Non-personal technical infrastructure metadata (except employee workstation hostnames in MDE/CrowdStrike) | Tenant `FORCE RLS`, group RBAC scoping |

---

## 2. Lawful Basis & Notice / Consent Controls (Sections 4–7)

- [x] **Certain Legitimate Uses — Employment & Security Administration (Section 7(i))**: Processing employee work emails, roles, MFA status, and security audit trails strictly for enterprise employment/cybersecurity governance and safeguarding organizational assets.
- [x] **Explicit Consent & Notice (Sections 5–6)**: For non-employment direct signups or optional notification preferences (email/push/Slack), clear purpose notice is presented at onboarding (`tenant_invites` acceptance) and notification channels can be toggled/withdrawn per user (`PATCH /api/v1/notifications/preferences`).
- [x] **Purpose Limitation**: Personal data in `users` and `audit_logs` is used strictly for authentication, authorization, vulnerability assignment, notifications, and compliance auditing—never for advertising, profiling, or third-party data brokerage.
- [x] **No Children's Data (Section 9)**: Kavach is strictly a B2B enterprise security tool; accounts are provisioned only by authorized organization administrators.
- [x] **Data Processor Agreement (DPA)**: Execute a DPDP-aligned Data Processing Addendum using the [DPA Template Outline](dpa-template.md) referencing the current [Subprocessors List](subprocessors.md) (production AWS/Vercel/Sentry/SMTP/GitHub; dev-only Neon/Upstash/R2) and [Agent Data Collection Transparency](data-collection-transparency.md).

---

## 3. Data Retention & Erasure Schedule (Section 8(7))

Per-tenant retention windows, legal holds, and purge execution are **enforced in code** via `tenant_retention_policies` (`GET / PUT /api/v1/settings/retention` and `POST /api/v1/settings/retention/run`; `dry_run=true` by default). All retention updates and purge runs are audit-logged (`retention.policy_updated`, `retention.purge_executed`), and statutory minimums prevent unsafe truncation of audit logs.

| Data Asset | Default / Configurable Window | Automated / Operational Enforcement |
| --- | --- | --- |
| **Active User Accounts (`users`)** | Duration of employment / tenant subscription | Deactivated immediately upon offboarding (`is_active = false`); anonymized or deleted upon tenant offboarding or verified erasure request |
| **Agent Inventory Snapshots (`inventory_snapshots`)** | **90 days** (`agent_snapshots_days`, `7–730`) | Per-tenant retention policy purge (`is_latest = false` only); blocked automatically when `legal_hold_enabled = true` |
| **Scan Raw Artifacts (`collector_batches`)** | **90 days** (`scan_raw_artifacts_days`, `7–730`) | Per-tenant retention policy purge; canonical deduplicated findings remain intact |
| **Connector Sync Runs (`sync_runs`)** | **90 days** (`sync_runs_days`, `14–730`) | Per-tenant retention policy purge |
| **Notifications (`in_app_notifications`)** | **90 days** (`notifications_days`, `7–365`) | Per-tenant retention policy purge |
| **Revoked Sessions & Refresh Tokens (`refresh_tokens`)** | **30 days** (`revoked_sessions_days`, `7–365`; active token TTL 7 days) | Revoked on logout/rotation; expired/revoked rows pruned per tenant policy |
| **Tenant Invites (`tenant_invites`)** | 48 hours (`TENANT_INVITE_EXPIRE_HOURS`) | Single-use hashed tokens; invalid immediately upon acceptance or expiry |
| **Report Exports (`report_exports`)** | **7 days** (`report_exports_days`, `1–365`) | Requester-only downloads; expired exports purged per tenant policy |
| **Immutable Audit Logs (`audit_logs`)** | **365 days** (`audit_logs_days`, `90–3650`, hard minimum 90 days) | Retained for legal/regulatory security audit obligations (e.g., CERT-In / ISO 27001 / SOC 2); `pseudonymize_erased_users = true` pseudonymizes `actor_email` after erasure while keeping audit integrity |
| **Vercel Runtime Logs** | **1 hour** (Vercel Hobby) / 30 days if drained | Sensitive headers, tokens, passwords, and DB URIs automatically redacted in `JsonLogFormatter` |
| **Sentry Error Events** | **30 days** (Sentry Developer) | `send_default_pii=False`; emails, IPs, cookies, and auth headers scrubbed in `sanitize_sentry_event()` |
| **Nightly Encrypted DB Backups (R2/S3)** | **30 days** (bucket lifecycle expiration) | `age`-encrypted / KMS-encrypted off-vendor archives automatically expire after 30 days |

---

## 4. Personal Data Breach Notification Procedure (Section 8(6) & CERT-In Alignment)

1. **Detection & Triage (T+0 to T+1 hour)**: Follow `docs/ops/incident-response-checklist.md`. Classify any unauthorized disclosure, alteration, or loss of personal data (e.g., `users` table exposure, credential leak, cross-tenant RLS breach) as **SEV-1**.
2. **Containment & Forensic Preservation (T+1 to T+4 hours)**: Revoke compromised credentials/sessions, rotate platform keys (`docs/ops/secrets-rotation-runbook.md`), and snapshot a Neon forensic branch plus `audit_logs`.
3. **CERT-In 6-Hour Reporting Window (India Cyber Incident Directions, 2022)**: For qualifying cybersecurity incidents (unauthorized access to IT systems/data, data breach/leak), submit an initial incident report to **CERT-In** (`incident@cert-in.org.in`) within **6 hours** of noticing the incident, even while investigation continues.
4. **Data Protection Board of India (DPBI) & Affected Data Principals Notification (DPDP Act Section 8(6))**:
   - **If Kavach is acting as Data Processor**: Notify the affected Tenant's Data Fiduciary / Security Contact **without undue delay** (target **< 24 hours**) with scope, affected records, timeline, and mitigation steps.
   - **If Kavach is acting as Data Fiduciary**: Notify the **Data Protection Board of India** and each affected **Data Principal** in the prescribed form and manner without delay, detailing the nature of the breach, likely impact, containment actions taken, and Data Protection Officer (DPO) contact details.
5. **Post-Incident Record**: Preserve incident timeline, remediation evidence, and notification receipts for at least 3 years.

---

## 5. Data Subject (Data Principal) Request Handling (Sections 11–14)

All Data Principal requests (Access, Correction, Erasure, Grievance Redressal) are tracked via the Tenant Administrator / DPO channel and fulfilled within statutory timelines (**target <= 15 business days**):

| Right (DPDP Act) | Technical Fulfillment in Kavach VMS |
| --- | --- |
| **Right to Access Information (Sec. 11)** | Export the user's profile (`users`), group memberships (`group_memberships`), device sessions (`device_sessions`), and activity/audit summary scoped to `user_id` + `tenant_id` in JSON/CSV. |
| **Right to Correction & Updating (Sec. 12)** | Tenant Admin updates `full_name`, `email`, or group assignments via IAM administration (`/api/v1/iam/users/{id}`); user updates notification preferences via `/api/v1/notifications/preferences`. |
| **Right to Erasure (Sec. 12(3))** | Verify no statutory/audit hold overrides deletion (e.g., active security investigation or mandatory audit log retention). Revoke all `refresh_tokens`, `device_sessions`, `push_tokens`, and `api_keys`; disable/delete the user record and pseudonymize historical `actor_email`/`author_email` to `redacted-user-<hash>@deleted.invalid` while preserving foreign-key audit integrity. Note: encrypted backups roll off automatically within 30 days. |
| **Right of Grievance Redressal (Sec. 13)** | Publish a dedicated Grievance Officer / DPO email (`privacy@<your-domain>`) in the workspace footer and tenant onboarding notice; log every ticket with acknowledgment within 48 hours and resolution tracking. |
| **Cross-Border Transfer Check (Sec. 16)** | Verify hosting regions (Vercel `sin1` Singapore / Neon region / Upstash / R2) do not fall under any Central Government restricted-country notification; if India data residency is required by an enterprise customer, deploy Neon + API in `ap-south-1` (Mumbai). |
