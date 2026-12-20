# Data Processing Agreement (DPA) — Template Outline

> **Legal Notice:** This document is a structured **template outline** for legal counsel review and customization. It does **not** constitute legal advice and must be reviewed, populated with entity details, and executed by authorized signatories of both parties before processing production personal data.

---

## Parties

- **Data Fiduciary / Controller ("Customer"):** `[Customer Legal Entity Name]`, registered at `[Address]`, Jurisdiction: `[Country/State]`.
- **Data Processor ("Kavach"):** `[Kavach Legal Entity Name]`, registered at `[Address]`, Jurisdiction: `[Country/State]`.
- **Effective Date:** `[YYYY-MM-DD]` (incorporating by reference the Master Services Agreement / Subscription Terms dated `[YYYY-MM-DD]`).

---

## 1. Definitions

Define key terms in alignment with the **Digital Personal Data Protection Act, 2023 (India)** ("DPDP Act"), **GDPR** (where applicable), and relevant cybersecurity regulations:
- *Personal Data*, *Data Principal / Data Subject*, *Data Fiduciary / Controller*, *Data Processor*, *Personal Data Breach*, *Subprocessor*, *Security Incident*, *Services*, *Standard Contractual Clauses (SCCs)*.

## 2. Subject Matter, Duration, Nature, and Purpose

- **Subject Matter:** Provision of the Kavach vulnerability management and exposure monitoring platform.
- **Duration:** Term of the active subscription plus the agreed post-termination deletion/return window (default: 30 days, subject to statutory audit retention obligations).
- **Nature & Purpose:** Authentication and RBAC access control, audit logging, vulnerability finding assignment and remediation workflow, agent fleet telemetry ingestion, and compliance reporting strictly on documented Customer instructions.

## 3. Categories of Personal Data and Data Principals

- **Data Principals:** Customer employees, contractors, security analysts, IT administrators, and auditors; optionally technical owners of managed endpoints/servers.
- **Categories of Personal Data:**
  - Account identity: name, work email address, role/group assignment, hashed password / SSO subject identifier.
  - Security & session metadata: source IP address, user agent, login timestamps, MFA enrollment status, revoked session IDs, immutable audit log entries.
  - Technical endpoint metadata: hostnames, FQDNs, internal IPs, MAC addresses, OS/package inventory, and SHA-256 hashed machine IDs (see [Agent Data Collection Transparency](data-collection-transparency.md)).
- **Special Category / Sensitive Personal Data:** Explicitly **excluded**; Customer agrees not to upload government IDs, health records, financial payment instruments, or end-user content into findings or comments.

## 4. Processor Obligations & Confidentiality

1. Process Personal Data solely on documented instructions from Customer (including tenant configuration and API calls).
2. Ensure all personnel authorized to process Personal Data are bound by written confidentiality obligations and receive annual security and privacy training.
3. Never sell, monetize, or use Customer Personal Data to train third-party general-purpose AI models.
4. Maintain strict multi-tenant isolation using database-level PostgreSQL Row-Level Security (`FORCE ROW LEVEL SECURITY`), tenant-scoped encryption, and tenant-scoped API authorization.

## 5. Technical and Organizational Security Measures (Annex I)

Cross-reference implemented controls detailed in [ISO 27001 Annex A & SOC 2 Control Mapping](iso27001-soc2-control-mapping.md):
- **Encryption:** TLS 1.2+/1.3 in transit; AES-256 at rest for databases, backups, and object storage; envelope encryption (with key rotation) for connector credentials.
- **Access Control:** Role-Based Access Control (`tenant_admin`, `analyst`, `remediator`, `auditor`, `executive`), least privilege, short-lived JWTs + refresh rotation, SSO/OIDC support, MFA enforcement options.
- **Auditability:** Append-only tenant-scoped audit trail recording logins, RBAC changes, connector modifications, report exports, scan approvals, and retention policy changes.
- **Availability & Recovery:** Automated encrypted backups, point-in-time recovery (PITR), documented RPO/RTO targets, and rehearsed disaster recovery procedures (`docs/ops/`).
- **Vulnerability Management:** Dependency pinning, CI security scanning, zero-downtime rolling releases, and regular penetration testing (`docs/threat-model.md`).

## 6. Subprocessor Authorization

1. Customer provides general written authorization for the subprocessors listed in [Subprocessors List](subprocessors.md) as of the Effective Date.
2. Kavach flows down equivalent data-protection and security obligations in writing to every subprocessor and remains liable for subprocessor performance.
3. **Change Notification:** Kavach provides at least **30 calendar days' advance notice** before adding or replacing a production subprocessor. Customer may submit reasonable written data-protection objections within 15 days.

## 7. Cross-Border Data Transfers

1. Data hosting region(s) selected by Customer are recorded in the Order Form (e.g., India `ap-south-1`, EU, or US).
2. For India DPDP Act compliance: transfers comply with **Section 16** (no transfers to notified restricted territories).
3. For EEA/UK/Swiss personal data: incorporate EU Standard Contractual Clauses (Module Two: Controller-to-Processor) and UK IDTA Addendum as applicable, plus Transfer Impact Assessment support.

## 8. Personal Data Breach & Security Incident Notification

- **Processor Notification:** Kavach notifies Customer **without undue delay and no later than 24 hours** after confirming a Personal Data Breach affecting Customer data.
- **Regulatory Alignment:** Notification supplies initial facts (nature, affected data categories, approximate records/principals, containment steps, point of contact) to help Customer meet statutory timelines, including **CERT-In 6-hour incident reporting** (India) and **DPDP Board / 72-hour GDPR notification** obligations.
- **Cooperation:** Regular status updates until containment, root-cause analysis (postmortem) summary, and remediation confirmation.

## 9. Assistance with Data Principal / Data Subject Requests (DSR)

- Kavach provides API and admin controls to export, correct, or erase/pseudonymize user records (while preserving statutory security audit trail integrity where legally required).
- If a Data Principal contacts Kavach directly, Kavach redirects the request to Customer without responding directly unless legally compelled.

## 10. Retention, Deletion, and Return of Data

- **During Subscription:** Customer configures per-tenant retention windows and legal holds via `GET / PUT /api/v1/settings/retention` (see [DPDP Act Compliance Checklist](dpdp-act-compliance-checklist.md)).
- **On Termination:** Customer may export data (JSON, CSV, SARIF, PDF reports) for `[30]` days post-termination. After that window, Kavach irreversibly deletes Customer tenant data from active systems and purges backups according to the backup rotation schedule (`[30–90]` days), providing written deletion certification on request.

## 11. Audits and Compliance Evidence

- Upon reasonable written request (up to once per 12 months, or following a confirmed breach), Kavach provides independent audit reports (e.g., SOC 2 Type II, ISO 27001 certificate once certified), penetration test executive summaries, and questionnaire responses.
- On-site/virtual audits are subject to 30 days' notice, confidentiality, non-disruption of other tenants, and cost allocation terms agreed by counsel.

## 12. Liability, Indemnity, Governing Law & Signatures

- Liability caps, indemnities, and dispute resolution follow the Master Services Agreement unless prohibited by applicable data protection law.
- **Governing Law & Jurisdiction:** `[Specify Governing Law — e.g., Laws of India / Courts of Bengaluru]`.

| For Customer (Data Fiduciary / Controller) | For Kavach (Data Processor) |
|---|---|
| Signature: ___________________________ | Signature: ___________________________ |
| Name & Title: `[Name, Title]` | Name & Title: `[Name, Title]` |
| Date: `[YYYY-MM-DD]` | Date: `[YYYY-MM-DD]` |
