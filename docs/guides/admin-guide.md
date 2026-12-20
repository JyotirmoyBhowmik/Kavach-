# Kavach VMS Administrator Guide

This guide is for **Platform Operators** and **Tenant Administrators (`tenant_admin`)** responsible for deploying, configuring, securing, and maintaining Kavach VMS.

---

## 1. Initial Tenant Onboarding & Organization Hierarchy

Kavach structures every tenant into three layers:
1. **Tenant (`tenants`)**: Hard database-level isolation boundary enforced by PostgreSQL `FORCE ROW LEVEL SECURITY`.
2. **Domains (`domains`)**: Business units or engineering portfolios (e.g., *Payments*, *Core Infrastructure*).
3. **Groups (`groups`)**: Owning squads assigned to assets, connectors, and finding remediation queues.

### Onboarding Checklist
1. **Bootstrap the initial admin** via `backend/scripts/seed_users.py` or a single-use Tenant Admin Invite link (`POST /api/v1/tenants/{id}/invites`).
2. **Enforce TOTP MFA** on every administrator and analyst account (forced on first login when `mfa_enrollment_required=true`).
3. **Create Domains and Groups** under **Administration → Domains & Groups**, then assign users to their scoped groups (`analyst`, `remediator`, `auditor`, `executive`).
4. **Configure Tenant SLA Policies** under **Findings → Settings** (defaults: Critical **7 days**, High **30 days**, Medium **90 days**, Low **180 days**; CISA KEV due dates automatically cap SLA deadlines when earlier).

---

## 2. Managing Connectors, Collectors & Mapping Templates

- **Cloud & SaaS Connectors**: Configure Tenable.io, AWS Inspector2, Microsoft Defender, CrowdStrike Falcon, or Generic REST/Webhook feeds under **Connectors → Add Connector**. Follow [`docs/guides/connector-setup-guides.md`](./connector-setup-guides.md) for least-privilege credentials.
- **Credential Security**: Secrets are AES-256-GCM encrypted at rest using `ENCRYPTION_KEY` (bound to `tenant_id` AAD) and are never returned by the API. Use **Test Connection** before enabling scheduled syncs.
- **Private-Network Collectors**: Under **Collectors → Enroll Collector**, generate a one-time 24-hour enrollment token for the customer Docker agent (`collector/`). Monitor heartbeats; collectors silent past `COLLECTOR_OFFLINE_THRESHOLD_SECONDS` (180s) raise alerts automatically.
- **Asset Identity & Source Priority**: Under **Identity & Risk**, review low-confidence `asset_match_candidates` (hostname-only / IP-only), approve manual merges/splits, and configure `tenant_source_priorities` (used to break exact-timestamp ties between overlapping scanners).

---

## 3. Risk Scoring Weights & Threat-Intel Feeds

Under **Identity & Risk → Risk Scoring**:
- Tune weights across **CVSS**, **FIRST EPSS**, **CISA KEV**, **Vendor Score (VPR/Inspector/ExPRT)**, **Asset Criticality (1–5)**, and **Internet Exposure**.
- Changes apply to future scoring runs or can be recalculated immediately across tenant findings.
- Platform admins can inspect and trigger manual NVD 2.0, CISA KEV, and FIRST EPSS enrichment syncs (`POST /api/v1/vulnerabilities/enrichment/sync`).

---

## 4. Integrations, Automation API Keys & Outbound Webhooks

Under **Integrations** (accessible to `tenant_admin`; read-only for `auditor`):
1. **Jira & ServiceNow**: Configure instance URL (HTTPS allowlisted), project/table, credentials (encrypted at rest), and inbound webhook signing secret for two-way status sync.
2. **Slack & Email Notifications**: Configure tenant Slack webhook (`https://hooks.slack.com/services/...`) and SMTP settings for assignment, approaching SLA, SLA breach, and exception expiry alerts.
3. **Scoped Automation API Keys**: Issue keys with the minimum required scopes (e.g., `findings:read`, `reports:read`) and an explicit expiry date (<= 365 days). Keys are shown **once** at creation and stored strictly as SHA-256 hashes. Revoke immediately when unused or rotated.
4. **Outbound Webhooks**: Subscribe external SIEM/SOAR tools to finding/exception/SLA events with HMAC-SHA256 signatures (`X-Kavach-Signature`) and automatic retries.

---

## 5. Governance, Audits & Operations

- **4-Eyes Exception Governance**: Even `tenant_admin` accounts cannot self-approve their own risk-acceptance or false-positive requests (`ck_finding_exceptions_four_eyes` enforced in PostgreSQL). Ensure at least two reviewers exist per tenant.
- **Endpoint Agent Fleet**: Deploy Linux and Windows agents using [`docs/guides/agent-deployment-guide.md`](./agent-deployment-guide.md). Monitor fleet health, staged update rollouts, and revoked hosts under **Agents**.
- **Per-Tenant Data Retention Policy**: Configure retention periods (audit logs, agent snapshots, raw scan artifacts, report exports, sync run history, revoked sessions, notifications) and legal hold via `GET /api/v1/settings/retention` and `PUT /api/v1/settings/retention`. Preview or run purging via `POST /api/v1/settings/retention/run` (`dry_run=true` by default).
- **Immutable Audit Logs**: Export and review `/api/v1/audit-logs` regularly for failed logins, RBAC denials, credential updates, retention policy changes, and exception approvals.
- **Compliance & Operations**: See [`docs/compliance/data-collection-transparency.md`](../compliance/data-collection-transparency.md), [`docs/compliance/dpdp-act-compliance-checklist.md`](../compliance/dpdp-act-compliance-checklist.md), [`docs/ops/observability-and-uptime.md`](../ops/observability-and-uptime.md), [`docs/ops/backup-and-restore.md`](../ops/backup-and-restore.md), and [`docs/ops/secrets-rotation-runbook.md`](../ops/secrets-rotation-runbook.md).
