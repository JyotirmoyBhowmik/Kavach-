# Kavach Subprocessors List

**Last Updated:** 2026-12-20  
**Change Notice Policy:** Kavach provides at least **30 calendar days' advance written notice** (via email to registered `tenant_admin` contacts and changelog publication) before authorizing a new production subprocessor or replacing an existing one. Customers may raise reasonable, documented data-protection objections within **15 calendar days** of notice.

---

## 1. Production Infrastructure Subprocessors

These providers may process or store Customer account data, security telemetry, encrypted connector credentials, logs, or exported report artifacts when operating in a dedicated production deployment (see [Infrastructure Architecture & ADR-0007](../infrastructure.md)).

| Subprocessor | Role / Processing Activity | Data Categories | Region / Residency | Transfer Safeguard |
|---|---|---|---|---|
| **Amazon Web Services (AWS)** — ECS/Fargate, RDS PostgreSQL, ElastiCache Redis, S3, CloudFront, WAF, Secrets Manager, KMS | Core API, worker, scheduler compute, managed database, PITR backups, encrypted object storage, CDN/WAF, KMS envelope encryption | All tenant platform data, encrypted credentials, reports, backups | Customer-selected region (e.g. `ap-south-1` Mumbai, `eu-central-1`, `us-east-1`) | DPA + SOC 2 / ISO 27001 + SCCs / DPDP Sec. 16 |
| **Vercel Inc.** | Static frontend SPA hosting and edge delivery | Static UI assets, request metadata (IP/headers); no database storage | Global edge CDN | DPA + SOC 2 + SCCs |
| **Functional Software, Inc. (Sentry)** *(optional, if enabled)* | Application error tracking and stack trace diagnostics | Scrubbed error events, request IDs, tenant IDs (PII & secrets stripped) | US / EU (configured per deployment) | DPA + SOC 2 + SCCs |
| **Email / SMTP Relay Provider** *(e.g. AWS SES or customer-configured SMTP)* | Transactional notifications (SLA breaches, verification alerts, password resets) | Recipient work email, notification subject/summary | Same as deployment region | DPA + TLS in transit |
| **GitHub, Inc. (GitHub Actions)** | CI/CD build, test, and deployment orchestration (source code & container builds only; no customer DB data processed) | Source code, CI runner metadata, deployment tokens | US | DPA + SOC 2 (no customer tenant data) |

---

## 2. Development / Optional Free-Tier Subprocessors

Used **only** in non-production, sandbox, or early-stage free-tier development environments—never for paying production customers without explicit notice and update to Section 1.

| Subprocessor | Role / Processing Activity | Notes |
|---|---|---|
| **Neon, Inc.** | Managed serverless PostgreSQL (dev/staging) | Replaced by managed AWS RDS PostgreSQL with PITR in production |
| **Upstash, Inc.** | Managed serverless Redis (dev/staging) | Replaced by AWS ElastiCache Redis in production |
| **Cloudflare, Inc. (R2)** | S3-compatible object storage for ephemeral report exports (dev/staging) | Replaced by KMS-encrypted S3 in production |

---

## 3. Customer-Controlled Integrations (Not Kavach Subprocessors)

The following third-party services are contracted, configured, and controlled directly by the **Customer** under the Customer's own agreements. Kavach connects only using Customer-supplied, least-privilege credentials (encrypted at rest via KMS/envelope encryption) when explicitly enabled by a `tenant_admin`:

- **Vulnerability & Cloud Connectors:** Tenable.io / Tenable Vulnerability Management, AWS Inspector2, Microsoft Defender for Endpoint / Cloud, CrowdStrike Falcon (see [Connector Setup Guides](../guides/connector-setup-guides.md)).
- **Ticketing & Alerting:** Jira, ServiceNow, Slack, PagerDuty, or Customer-supplied Webhook endpoints.
- **Identity Providers (SSO/OIDC):** Microsoft Entra ID, Okta, Google Workspace, or Customer-managed OIDC provider.
- **Open-Source Collector Engines:** Nmap, Nuclei, Trivy (executed locally inside the Customer network by the Kavach Collector; no telemetry sent to engine vendors).

---

## 4. Subprocessor Governance & Related Material

- Every subprocessor processing production Customer data is reviewed annually for security certifications (SOC 2 Type II / ISO 27001), encryption standards, incident-response SLAs, and data-residency alignment.
- For contractual flow-down obligations, see the [Data Processing Agreement (DPA) Template Outline](dpa-template.md).
- For statutory compliance mapping, see [DPDP Act Compliance Checklist](dpdp-act-compliance-checklist.md) and [ISO 27001 & SOC 2 Control Mapping](iso27001-soc2-control-mapping.md).
